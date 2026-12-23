## Trusted activation boundary for the native single-writer service.
## No state initialization, process discovery, service control or
## credential access. A separately managed root-owned record is mandatory.
import std/[json,options]
import "../labwc-appearance/bounded_json"
import "../labwc-appearance/safe_fs"
import ../session/account
import ./[identity,journal]

const
  ProvisioningRoot = "__INSTALLER_PATH_DIR_ETC__/labwc/calendar-native"
  WorkerRoot* = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__"
  CoordinatorLabel* = "labwc-calendar-native-coordinator"
  NotifierName* = "labwc-calendar-native-notifier"
  SoundName* = "labwc-calendar-native-sound"
  NetworkName* = "labwc-calendar-native-network"
  PhoneName* = "labwc-calendar-native-phone"
  CalixName* = "labwc-calendar-native-calix"
  ProvisioningLimit = 1024

type ProvisioningIdentity* = object
  store*:OperationId
  binding*:string

{.emit: """
#include <fcntl.h>
#include <signal.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <unistd.h>
static int lc_service_enforcing(void) {
    const char expected[]="labwc-calendar-native-coordinator (enforce)";
    char text[256];
    int fd=open("/proc/self/attr/current",O_RDONLY|O_CLOEXEC);
    if(fd<0) return 0;
    ssize_t n=read(fd,text,sizeof text);
    close(fd);
    if(n==(ssize_t)sizeof expected && text[n-1]==10) --n;
    return n==(ssize_t)(sizeof expected-1) && !memcmp(text,expected,sizeof expected-1);
}
static int lc_service_cancel(void) {
    sigset_t mask;
    /* A user-unit seccomp option can silently set no_new_privs even if the
     * unit's explicit setting is no. Refuse that configuration at startup.
     * MDWE does not set no_new_privs and is inherited by the fixed workers. */
    if(prctl(PR_GET_NO_NEW_PRIVS,0UL,0UL,0UL,0UL)!=0 ||
       prctl(PR_SET_MDWE,PR_MDWE_REFUSE_EXEC_GAIN,0UL,0UL,0UL)!=0) return -1;
    if(sigemptyset(&mask)||sigaddset(&mask,SIGTERM)||sigaddset(&mask,SIGINT)||
       sigaddset(&mask,SIGHUP)||sigprocmask(SIG_BLOCK,&mask,NULL)||
       prctl(PR_SET_DUMPABLE,0)) return -1;
    return signalfd(-1,&mask,SFD_CLOEXEC|SFD_NONBLOCK);
}
static int lc_service_executable(const char *path) {
    struct stat s;
    return !lstat(path,&s) && S_ISREG(s.st_mode) && s.st_uid==0 && s.st_gid==0 &&
        s.st_nlink==1 && (s.st_mode&07777)==0755 && s.st_size>0;
}
""".}
proc enforcingRaw():cint {.importc:"lc_service_enforcing",nodecl.}
proc cancelRaw():cint {.importc:"lc_service_cancel",nodecl.}
proc executableRaw(path:cstring):cint {.importc:"lc_service_executable",nodecl.}

proc refuse() {.noreturn.} =
  raise newException(ValueError,"native calendar activation refused")

proc decodeProvisioning*(raw:string; uid:uint32):ProvisioningIdentity =
  let n=strictJson(raw,JsonLimits(bytes:ProvisioningLimit,depth:3,nodes:16,members:8,stringBytes:128))
  exactKeys(n,["version","uid","journal_schema","store_id","installation_binding"])
  discard requireInt(n["version"],1,1)
  if uid==0 or requireInt(n["uid"],1,int(high(uint32)))!=int(uid):refuse()
  discard requireInt(n["journal_schema"],JournalSchema,JournalSchema)
  result.store=operationId(requireText(n["store_id"],32,32))
  result.binding=requireText(n["installation_binding"],64,64)
  for ch in result.binding:
    if ch notin {'0'..'9','a'..'f'}:refuse()

proc readProvisioning*(account:DesktopAccount):ProvisioningIdentity =
  var root=openTree(ProvisioningRoot,0)
  let record=root.read($account.uid & ".json",ProvisioningLimit,exactMode=0o644,nonExecutable=true)
  if record.isNone:refuse()
  decodeProvisioning(record.get(),account.uid)

proc requireEnforcement*() =
  # Never accept complain mode, unconfined execution or a different label.
  if enforcingRaw()!=1:refuse()

proc cancellationDescriptor*():cint =
  result=cancelRaw()
  if result<0:
    raise newException(ValueError,"calendar coordinator hardening unavailable or inherited no_new_privs blocks worker transitions")

proc trustedWorker*(name:string):string =
  if name notin [NotifierName,SoundName,NetworkName,PhoneName,CalixName]:refuse()
  # Root-only ancestry and leaf identity, never an ambient PATH lookup.
  var root=openTree(WorkerRoot,0)
  let size=root.probeSize(name,MaxReadBytes)
  result=WorkerRoot & "/" & name
  if size.isNone or size.get()==0 or executableRaw(result.cstring)!=1:refuse()
