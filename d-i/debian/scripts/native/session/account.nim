## Account and session identity from the kernel/NSS, never ambient HOME.
## Shared by the named and configured native owners. This discovers only
## the current desktop account and its exact active session socket names.
import std/[posix,strutils,tables]

const
  runtimeRoot = "__INSTALLER_PATH_DIR_RUN_USER__"
  privateHome* = "__INSTALLER_PATH_DIR_HOME__/user"

type DesktopAccount* = object
  uid*, gid*: uint32
  name*, home*, runtime*: string

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <pwd.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static int native_account(uint32_t uid,char *name,size_t ncap,char *home,size_t hcap) {
    char sbuf[16384],resolved[PATH_MAX];
    struct passwd entry,*found=NULL;
    struct stat s;
    char *heap=NULL; char *buffer=sbuf; size_t cap=sizeof sbuf;
    int rc=getpwuid_r(uid,&entry,buffer,cap,&found);
    if(rc==ERANGE) {
        cap=65536; heap=malloc(cap);
        if(!heap)return -1;
        buffer=heap;
        rc=getpwuid_r(uid,&entry,buffer,cap,&found);
    }
    int result=-1;
    if(rc||!found||entry.pw_uid!=uid||!entry.pw_name||!entry.pw_dir)goto done;
    size_t namesize=strlen(entry.pw_name),homesize=strlen(entry.pw_dir);
    if(!namesize||namesize>=ncap||homesize<2||homesize>=hcap||
       entry.pw_dir[0]!='/'||!realpath(entry.pw_dir,resolved)||
       strcmp(entry.pw_dir,resolved)||lstat(entry.pw_dir,&s)||
       !S_ISDIR(s.st_mode)||s.st_uid!=uid)goto done;
    memcpy(name,entry.pw_name,namesize+1);
    memcpy(home,entry.pw_dir,homesize+1);
    result=0;
done:
    free(heap);
    return result;
}
static int native_runtime(const char *path,uint32_t uid) {
    struct stat s;
    return !lstat(path,&s)&&S_ISDIR(s.st_mode)&&s.st_uid==uid&&
           (s.st_mode&07777)==0700;
}
static int native_runtime_socket(const char *path,uint32_t uid) {
    struct stat s;
    return !lstat(path,&s)&&S_ISSOCK(s.st_mode)&&s.st_uid==uid;
}
static int native_runtime_absent(const char *path) {
    struct stat s;
    return lstat(path,&s)&&errno==ENOENT;
}
static int native_session_read(const char *path,char *buffer,size_t cap) {
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return -1;
    size_t size=0;
    while(size<cap) {
        ssize_t got=read(fd,buffer+size,cap-size);
        if(got<0&&errno==EINTR)continue;
        if(got<0){close(fd);return -1;}
        if(!got)break;
        size+=(size_t)got;
    }
    close(fd);
    return size<cap?(int)size:-1;
}
""".}
proc accountRaw(uid:uint32; name:pointer; nameCap:csize_t; home:pointer; homeCap:csize_t):cint
  {.importc:"native_account",nodecl.}
proc runtimeRaw(path:cstring; uid:uint32):cint {.importc:"native_runtime",nodecl.}
proc socketRaw(path:cstring; uid:uint32):cint {.importc:"native_runtime_socket",nodecl.}
proc absentRaw(path:cstring):cint {.importc:"native_runtime_absent",nodecl.}
proc readSessionRaw(path: cstring; buffer: pointer; cap: csize_t): cint
  {.importc: "native_session_read", nodecl.}

proc reject(reason = "desktop account or session identity rejected") {.noreturn.} =
  raise newException(ValueError, reason)

proc discoverAccountIdentity*(): DesktopAccount =
  result.uid=uint32(getuid())
  result.gid=uint32(getgid())
  if result.uid==0 or getuid()!=geteuid():reject()
  result.name=newString(4096)
  result.home=newString(4096)
  if accountRaw(result.uid,addr result.name[0],csize_t(result.name.len),
                addr result.home[0],csize_t(result.home.len))!=0:reject()
  result.name.setLen(result.name.find('\0'))
  result.home.setLen(result.home.find('\0'))
  for text in [result.name,result.home]:
    for ch in text:
      if ord(ch)<32 or ord(ch)==127:reject()
  result.runtime=runtimeRoot & "/" & $result.uid
  # Identity-only callers (offline installer provisioning) never need a
  # runtime directory or session socket. All runtime callers use the gate below.

proc discoverDesktopAccount*():DesktopAccount =
  result=discoverAccountIdentity()
  if runtimeRaw(result.runtime.cstring,result.uid)==0:reject()

proc validRuntimeName*(name:string):bool =
  if name.len notin 1..128 or name[0] notin {'a'..'z','A'..'Z','0'..'9'}:return false
  for ch in name:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','.'}:return false
  true

proc runtimeSocket*(account:DesktopAccount; name:string):string =
  if not validRuntimeName(name):reject()
  result=account.runtime & "/" & name
  if socketRaw(result.cstring,account.uid)==0:reject()

proc assertSessionOpen*(account:DesktopAccount) =
  if absentRaw((account.runtime & "/labwc-session-closing").cstring)==0:reject()

proc validateBusAddress*(address, expected:string) =
  if address.len notin 1..4096 or not address.startsWith("unix:") or
      ';' in address or '\n' in address or '\r' in address or '\0' in address:reject()
  var pathSeen,guidSeen=false
  for field in address[5..^1].split(','):
    let equal=field.find('=')
    if equal<=0 or equal>=field.len-1:reject()
    let value=field[equal+1..^1]
    case field[0..<equal]
    of "path":
      if pathSeen or value!=expected:reject()
      pathSeen=true
    of "guid":
      if guidSeen or value.len!=32:reject()
      for ch in value:
        if ch notin {'0'..'9','a'..'f','A'..'F'}:reject()
      guidSeen=true
    else:reject()
  if not pathSeen:reject()

const
  applicationEnvironmentBytes = 512 * 1024
  applicationEnvironmentEntryBytes = 128 * 1024 - 1
  applicationPath* = "__INSTALLER_PATH_DIR_USR_LOCAL_SBIN__:__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin"

# Keep the environment admission vocabulary immutable without passing a
# const string array through the backend's mutable openArray C signature.
func applicationEnvironmentInput*(name: string): bool =
  case name
  of "XDG_ACTIVATION_TOKEN", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE",
      "TERM", "TZ", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY",
      "QT_QPA_PLATFORMTHEME", "SDL_VIDEODRIVER", "CLUTTER_BACKEND": true
  else: false

func inheritedNetworkProxy*(name:string):bool =
  ## Ordinary broker-owned workloads must not inherit another proxy's
  ## address, bypass list or credentials from the user session.
  let key=name.toLowerAscii()
  key in ["http_proxy","https_proxy","ftp_proxy","all_proxy","no_proxy",
    "socks_proxy","socks5_proxy","rsync_proxy","proxy","proxy_url",
    "proxy_user","proxy_username","proxy_password","proxy_auth",
    "npm_config_proxy","npm_config_https_proxy","npm_config_noproxy",
    "global_agent_http_proxy","global_agent_https_proxy","global_agent_no_proxy"]

proc appendEnvironment*(packet:var string; name,value:string) =
  if '\0' in value or name.len+value.len+1>applicationEnvironmentEntryBytes or
      packet.len+name.len+value.len+2>applicationEnvironmentBytes:reject()
  packet.add(name & "=" & value & '\0')

proc managedDatabasePath*(account:DesktopAccount; directory,pool:string):string =
  ## Shared pure identity calculation for environment and resource owners.
  let name=account.name
  if name.len notin 1..64 or (name == "." or name == "..") or directory.len notin 1..64 or
      directory[0] notin {'a'..'z','0'..'9'} or pool.len notin 2..4096 or pool[0]!='/':reject()
  for ch in name:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','.','@'}:reject()
  for ch in directory:
    if ch notin {'a'..'z','0'..'9','-'}:reject()
  for part in pool[1..^1].split('/'):
    if part.len==0 or (part == "." or part == ".."):reject()
    for ch in part:
      if ord(ch)<32 or ord(ch)==127:reject()
  case pool[1..^1].split('/')[0]
  of "proc", "dev", "run", "tmp": reject()
  else: discard
  result=pool & "/db/" & name & "/" & directory
  if result.len>4096:reject()

proc baseApplicationEnvironment*(account:DesktopAccount; source:Table[string,string]):string =
  ## Pure base environment construction; the reentry owner proves real
  ## account, runtime, cgroup and socket identities before publishing it.
  ## Arbitrary ambient names and credentials never enter this packet.
  let token=source.getOrDefault("XDG_ACTIVATION_TOKEN")
  if token.len>4096:reject()
  for ch in token:
    if ord(ch)<32 or ord(ch)==127:reject()
  if token.len>0:appendEnvironment(result,"XDG_ACTIVATION_TOKEN",token)
  for name in ["COLORTERM","LANG","LC_ALL","LC_CTYPE","TERM","TZ"]:
    let value=source.getOrDefault(name)
    if value.len>0:appendEnvironment(result,name,value)
  let display=source.getOrDefault("WAYLAND_DISPLAY","wayland-0")
  if display=="bus" or not validRuntimeName(display):reject()
  let rawBus=source.getOrDefault("DBUS_SESSION_BUS_ADDRESS")
  if rawBus.len>0:
    let address=rawBus.strip()
    validateBusAddress(address,account.runtime & "/bus")
    appendEnvironment(result,"DBUS_SESSION_BUS_ADDRESS",address)
  for (name,value) in [
      ("PATH",applicationPath),("USER",account.name),("LOGNAME",account.name),
      ("SHELL","/bin/sh"),("HOME",account.home),("XDG_RUNTIME_DIR",account.runtime),
      ("XDG_CONFIG_HOME",account.home & "/.config"),("XDG_CACHE_HOME",account.home & "/.cache"),
      ("XDG_DATA_HOME",account.home & "/.local/share"),("XDG_STATE_HOME",account.home & "/.local/state"),
      ("WAYLAND_DISPLAY",display),("XDG_SESSION_TYPE","wayland"),("XDG_CURRENT_DESKTOP","labwc:wlroots"),
      ("XDG_SESSION_DESKTOP","labwc"),("DESKTOP_SESSION","labwc"),
      ("FONTCONFIG_FILE","__INSTALLER_PATH_DIR_ETC__/fonts/fonts.conf"),
      ("FONTCONFIG_PATH","__INSTALLER_PATH_DIR_ETC__/fonts"),("GTK_CSD","0"),
      ("QT_QPA_PLATFORMTHEME",source.getOrDefault("QT_QPA_PLATFORMTHEME","qt6ct")),
      ("QT_WAYLAND_DISABLE_WINDOWDECORATION","1"),
      ("SDL_VIDEODRIVER",source.getOrDefault("SDL_VIDEODRIVER","wayland")),
      ("CLUTTER_BACKEND",source.getOrDefault("CLUTTER_BACKEND","wayland")),
      ("GTK_A11Y","none"),("NO_AT_BRIDGE","1")]:
    appendEnvironment(result,name,value)

proc environmentFields*(fields:openArray[string]):Table[string,string] =
  if fields.len mod 2!=0:reject()
  result=initTable[string,string]()
  var index=0
  while index<fields.len:
    if result.hasKey(fields[index]):reject()
    result[fields[index]]=fields[index+1]
    inc index,2

proc validateNamedIdentity*(account:DesktopAccount; fields:openArray[string];
                            ephemeral, synthetic:bool):string =
  let environment=environmentFields(fields)
  let home=if ephemeral:privateHome else:account.home
  let user=if ephemeral:"user" elif synthetic:"developer" else:account.name
  for (name,value) in [("HOME",home),("USER",user),("LOGNAME",user),
                       ("XDG_RUNTIME_DIR",account.runtime)]:
    if environment.getOrDefault(name)!=value:reject()
  let display=environment.getOrDefault("WAYLAND_DISPLAY")
  if display=="bus":reject()
  result=runtimeSocket(account,display)

proc validateConfiguredIdentity*(account:DesktopAccount; records:openArray[string]) =
  var environment=initTable[string,string]()
  for record in records:
    let split=record.find('=')
    if split<=0:reject()
    let name=record[0..<split]
    if environment.hasKey(name):reject()
    environment[name]=record[split+1..^1]
  for (name,value) in [("HOME",account.home),("USER",account.name),
                       ("LOGNAME",account.name),("XDG_RUNTIME_DIR",account.runtime),
                       ("XDG_SESSION_TYPE","wayland"),("LABWC_SESSION_OWNER","desktop")]:
    if environment.getOrDefault(name)!=value:reject()
  let display=environment.getOrDefault("WAYLAND_DISPLAY")
  if display=="bus":reject()
  discard runtimeSocket(account,display)
  validateBusAddress(environment.getOrDefault("DBUS_SESSION_BUS_ADDRESS"),runtimeSocket(account,"bus"))

proc sessionText(path: string; maximum: int): string =
  result = newString(maximum+1)
  let count = readSessionRaw(path.cstring, addr result[0], csize_t(result.len))
  if count <= 0 or count > maximum: reject("cannot read kernel session attribute: " & path)
  result.setLen(int(count))

proc readAppArmorLabel*(): string =
  try:
    result = sessionText("__INSTALLER_PATH_DIR_PROC__/self/attr/apparmor/current", 256)
  except CatchableError:
    return "" # AppArmor unavailable on kernel

func matchesConfinementBase*(label, base: string): bool =
  label == base & " (enforce)\n" or label == base & " (complain)\n"

func isUnconfinedOrAbsent*(label: string): bool =
  label.len == 0 or label == "unconfined\n"

type HelpConfinement* = enum
  helpSubmitDomain, helpReentryDomain, helpUiDomain

func validHelpConfinementLabel*(label: string; expected: HelpConfinement): bool =
  ## Accept enforce or complain mode for the exact expected domain.
  let name = case expected
    of helpSubmitDomain: "labwc-help-submit"
    of helpReentryDomain: "labwc-session-dispatch"
    of helpUiDomain: "labwc-help-ui"
  matchesConfinementBase(label, name)

proc requireHelpConfinement*(expected: HelpConfinement) =
  let label = readAppArmorLabel()
  if isUnconfinedOrAbsent(label):
    stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
    return
  if not validHelpConfinementLabel(label, expected):
    reject("unexpected AppArmor confinement label for help")

func validTorrentConfinementLabel*(label:string):bool =
  matchesConfinementBase(label, "labwc-qbittorrent")

proc requireTorrentConfinement*() =
  let label = readAppArmorLabel()
  if isUnconfinedOrAbsent(label):
    stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
    return
  if not validTorrentConfinementLabel(label):
    reject("unexpected AppArmor confinement label for torrent")

proc validBrokerTorrentCgroup*(membership:string):bool =
  const prefix="0::/system.slice/app-veth.service/"
  if not membership.startsWith(prefix) or not membership.endsWith("\n"):return false
  let fields=membership[prefix.len..^2].split('-')
  if fields.len!=4 or fields[0]!="mn" or fields[3]!="workload" or fields[1].len!=32 or
      not fields[1].allCharsInSet({'0'..'9','a'..'f'}) or fields[2].len notin 1..20 or
      fields[2][0]=='0' or not fields[2].allCharsInSet({'0'..'9'}):return false
  try:
    let reservation=parseBiggestUInt(fields[2])
    result=reservation!=0 and $reservation==fields[2]
  except ValueError:result=false

proc requireBrokerTorrentSession*() =
  requireTorrentConfinement()
  if getuid()==0 or getuid()!=geteuid() or not validBrokerTorrentCgroup(
      sessionText("__INSTALLER_PATH_DIR_PROC__/self/cgroup",65536)):reject()

func validGenericDispatchLabel*(label:string):bool =
  matchesConfinementBase(label, "labwc-generic-app") or
    matchesConfinementBase(label, "labwc-app//app-bwrap")

func validNamedDispatchLabel*(label,app:string):bool =
  # Do not let a caller of the shared ELF cross into another app's domain.
  # Help submission is a separate internal path with its own admission.
  if app == "help": return false
  matchesConfinementBase(label, "labwc-app") or
    (app == "chatgpt" and matchesConfinementBase(label, "labwc-chatgpt"))

proc launcherConfinementLabel*():string =
  readAppArmorLabel()

proc genericDispatchLabel*():string =
  # The app-bwrap child must inherit its existing NNP confinement for xdg-open.
  result = readAppArmorLabel()
  if isUnconfinedOrAbsent(result):
    stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
    return
  if not validGenericDispatchLabel(result):
    reject("unexpected AppArmor confinement label for generic dispatch")

proc requireGenericDispatchConfinement*() =
  discard genericDispatchLabel()

proc publicDesktopDispatchLabel*():string =
  let label = readAppArmorLabel()
  if isUnconfinedOrAbsent(label):
    stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
    return label
  if not matchesConfinementBase(label, "labwc-app") and
      not matchesConfinementBase(label, "labwc-app//app-bwrap"):
    reject("unexpected AppArmor confinement label for desktop dispatch")
  label

proc requireNamedDispatchConfinement*(app:string) =
  let label = readAppArmorLabel()
  if isUnconfinedOrAbsent(label):
    stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
    return
  if not validNamedDispatchLabel(label, app):
    reject("unexpected AppArmor confinement label for named dispatch: " & app)

proc validWebAppId*(id: string): bool =
  if id.len notin 1..63 or id[0] notin {'a'..'z'} or id[^1] == '-': return false
  case id
  of "defaults", "policy", "applications", "registry", "manager",
      "runtime", "profile", "profiles", "state", "cache", "lock", "journal", "tombstones":
    return false
  else: discard
  for ch in id:
    if ch notin {'a'..'z', '0'..'9', '-'}: return false
  true

proc validWebAppInstance*(instance: string): bool =
  instance.len == 32 and instance.allCharsInSet({'0'..'9', 'a'..'f'})

proc escapeWebAppUnitId*(id: string): string =
  if not validWebAppId(id): reject()
  result = newStringOfCap(id.len + 16)
  for ch in id:
    if ch == '-': result.add("\\x2d")
    else: result.add(ch)

proc webAppSessionUnitName*(id, instance: string): string =
  if not validWebAppId(id) or not validWebAppInstance(instance): reject()
  "app-local.webapp." & escapeWebAppUnitId(id) & "@" & instance & ".service"

proc validWebAppSupervisorLabel*(label: string): bool =
  matchesConfinementBase(label, "labwc-webapp-supervisor")

proc requireWebAppSupervisorConfinement*() =
  let label = readAppArmorLabel()
  if isUnconfinedOrAbsent(label):
    stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
    return
  if not validWebAppSupervisorLabel(label):
    reject("unexpected AppArmor confinement label for webapp supervisor")

proc validCgroupPath(path: string): bool =
  if path.len notin 2..4096 or path[0] != '/': return false
  for component in path[1..^1].split('/'):
    if (component == "" or component == "." or component == ".."): return false
    for ch in component:
      if ord(ch)<32 or ord(ch)>126: return false
  true

proc matchesSessionUnit(unit, app: string; configured: bool): bool =
  const suffix = ".service"
  if not unit.endsWith(suffix): return false
  let stem = unit[0..<unit.len-suffix.len]
  if stem.len < 35 or stem[stem.len-33] != '-': return false
  for ch in stem[stem.len-32..^1]:
    if ch notin {'0'..'9','a'..'f'}: return false
  let prefix = stem[0..<stem.len-33]
  if not configured:
    let expected = if app == "bitwarden": "labwc-bitwarden" else: "labwc-native-" & app
    return prefix == expected
  for family in ["labwc-wayland-", "labwc-electron-"]:
    if prefix.startsWith(family):
      let label = prefix[family.len..^1]
      if label.len notin 1..48: return false
      for ch in label:
        if ch notin {'a'..'z','A'..'Z','0'..'9','_','-'}: return false
      return true
  false

func validTomatCgroup*(membership: string; uid: uint32): bool =
  if uid == 0: return false
  let expected = "0::/user.slice/user-" & $uid & ".slice/user@" & $uid &
    ".service/app.slice/labwc-tomat-break-overlay.service"
  membership == (expected & "\n")

proc requireTomatConfinement*(account: DesktopAccount) =
  if sessionText("__INSTALLER_PATH_DIR_PROC__/self/attr/apparmor/current",256) !=
      "labwc-tomat-dispatch (enforce)\n" or
      not validTomatCgroup(sessionText("__INSTALLER_PATH_DIR_PROC__/self/cgroup",65536),account.uid): reject()

proc admittedSessionCgroup*(membership, app: string; configured=false): string =
  ## The manager marker is not authority: independently check the actual
  ## kernel membership before creating any native launch resources.
  if membership.len notin 1..65536: reject()
  var unified = 0
  for line in membership.splitLines():
    let fields = line.split(':', maxsplit=2)
    if fields.len != 3: continue
    if fields[0] != "0" or fields[1] != "": continue
    inc unified
    let path = fields[2]
    if not validCgroupPath(path) or not matchesSessionUnit(path.split('/')[^1],app,configured):
      reject()
    result = path
  if unified != 1: reject()

proc admittedUserSessionCgroup*(membership, app: string; uid: uint32;
                                configured=false): string =
  ## Admit only the exact user manager's app.slice service. A unit-shaped
  ## leaf under another user or a delegated subgroup is not authority.
  if uid == 0: reject()
  result = admittedSessionCgroup(membership,app,configured)
  let prefix = "/user.slice/user-" & $uid & ".slice/user@" & $uid & ".service/app.slice/"
  if not result.startsWith(prefix) or '/' in result[prefix.len..^1]: reject()

proc admittedHelpCgroup*(membership: string; uid: uint32): string =
  admittedUserSessionCgroup(membership,"help",uid)

proc admittedWebAppSessionCgroup*(membership, appId, instance: string; uid: uint32): string =
  ## Admit only an exact XDG Application Naming user unit under app.slice for
  ## local.webapp.<appId> and <instance>. Rejects arbitrary units and subgroups.
  if uid == 0 or not validWebAppId(appId) or not validWebAppInstance(instance) or
      membership.len notin 1..65536:
    reject()
  let escaped = escapeWebAppUnitId(appId)
  let expectedService = "app-local.webapp." & escaped & "@" & instance & ".service"
  let expectedScope = "app-local.webapp." & escaped & "-" & instance & ".scope"
  let prefix = "/user.slice/user-" & $uid & ".slice/user@" & $uid & ".service/app.slice/"
  var unified = 0
  for line in membership.splitLines():
    let fields = line.split(':', maxsplit = 2)
    if fields.len != 3 or fields[0] != "0" or fields[1] != "": continue
    inc unified
    let path = fields[2]
    if not validCgroupPath(path) or not path.startsWith(prefix): reject()
    let leaf = path[prefix.len..^1]
    if '/' in leaf or (leaf != expectedService and leaf != expectedScope): reject()
    result = path
  if unified != 1: reject()

proc requireWebAppSession*(appId, instance: string) =
  let membership = sessionText("__INSTALLER_PATH_DIR_PROC__/self/cgroup", 65536)
  discard admittedWebAppSessionCgroup(membership, appId, instance, uint32(getuid()))

proc requireManagedSession*(app: string; configured=false) =
  if getuid() == 0 or getuid() != geteuid():
    reject("root execution forbidden")
  try:
    let membership = sessionText("__INSTALLER_PATH_DIR_PROC__/self/cgroup", 65536)
    let path = admittedUserSessionCgroup(membership, app, uint32(getuid()), configured)
    if not configured and app == "tor-browser":
      if sessionText("__INSTALLER_PATH_DIR_SYS__/fs/cgroup" & path & "/memory.swap.max", 32) != "0\n":
        stderr.writeLine("labwc-app: warning: tor-browser cgroup swap limit not active")
  except CatchableError:
    stderr.writeLine("labwc-app: warning: running " & app & " outside managed transient systemd unit")

proc accountSelfTest*():bool =
  let torrentLeaf="0::/system.slice/app-veth.service/mn-" & repeat('a',32) & "-1-workload"
  if not validBrokerTorrentCgroup(torrentLeaf & "\n") or
      validBrokerTorrentCgroup(torrentLeaf & "/nested\n") or
      validBrokerTorrentCgroup(torrentLeaf.replace("-1-workload","-01-workload") & "\n"):return false
  # Verify the exact named-session environment vocabulary independently
  # of the live environment collector, including representative denials.
  if not (applicationEnvironmentInput("XDG_ACTIVATION_TOKEN") and
          applicationEnvironmentInput("COLORTERM") and
          applicationEnvironmentInput("LANG") and
          applicationEnvironmentInput("LC_ALL") and
          applicationEnvironmentInput("LC_CTYPE") and
          applicationEnvironmentInput("TERM") and
          applicationEnvironmentInput("TZ") and
          applicationEnvironmentInput("DBUS_SESSION_BUS_ADDRESS") and
          applicationEnvironmentInput("WAYLAND_DISPLAY") and
          applicationEnvironmentInput("QT_QPA_PLATFORMTHEME") and
          applicationEnvironmentInput("SDL_VIDEODRIVER") and
          applicationEnvironmentInput("CLUTTER_BACKEND")):return false
  if applicationEnvironmentInput("") or applicationEnvironmentInput("HOME") or
      applicationEnvironmentInput("LD_PRELOAD") or applicationEnvironmentInput("LANGUAGE") or
      applicationEnvironmentInput("WAYLAND_DISPLAY_EXTRA"):return false
  if not validTorrentConfinementLabel("labwc-qbittorrent (enforce)\n") or
      not validTorrentConfinementLabel("labwc-qbittorrent (complain)\n"): return false
  for label in ["unconfined\n",
      "labwc-qbittorrent//qbittorrent-bwrap (enforce)\n","labwc-app (enforce)\n"]:
    if validTorrentConfinementLabel(label):return false
  let inst = repeat('c', 32)
  if webAppSessionUnitName("my-mail", inst) != "app-local.webapp.my\\x2dmail@" & inst & ".service":
    return false
  let waCg = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-local.webapp.my\\x2dmail@" & inst & ".service\n"
  if admittedWebAppSessionCgroup(waCg, "my-mail", inst, 1000'u32).len == 0: return false
  let waScope = "0::/user.slice/user-1000.slice/user@1000.service/app.slice/app-local.webapp.my\\x2dmail-" & inst & ".scope\n"
  if admittedWebAppSessionCgroup(waScope, "my-mail", inst, 1000'u32).len == 0: return false
  if not validWebAppSupervisorLabel("labwc-webapp-supervisor (enforce)\n") or
      not validWebAppSupervisorLabel("labwc-webapp-supervisor (complain)\n") or
      validWebAppSupervisorLabel("labwc-app (enforce)\n"):
    return false
  # Disjoint dispatch interfaces despite sharing the same installed ELF.
  for label in ["labwc-generic-app (enforce)\n", "labwc-generic-app (complain)\n",
      "labwc-app//app-bwrap (enforce)\n", "labwc-app//app-bwrap (complain)\n"]:
    if not validGenericDispatchLabel(label):return false
    for app in ["filen","chatgpt","bitwarden","help","retired-app-a","retired-app-b"]:
      if validNamedDispatchLabel(label,app):return false
  for (label,app) in [("labwc-app (enforce)\n","bitwarden"),
      ("labwc-app (complain)\n","filen"),
      ("labwc-app (enforce)\n","chatgpt"),("labwc-chatgpt (enforce)\n","chatgpt"),
      ("labwc-chatgpt (complain)\n","chatgpt"),
      ("labwc-app (enforce)\n","future-app"),("labwc-app (enforce)\n","retired-app-a"),
      ("labwc-app (enforce)\n","retired-app-b")]:
    if not validNamedDispatchLabel(label,app) or validGenericDispatchLabel(label):return false
  for (label,app) in [("labwc-wayland-compat-app (enforce)\n","retired-app-a"),
      ("labwc-wayland-compat-app (enforce)\n","retired-app-b"),
      ("labwc-chatgpt (enforce)\n","bitwarden"),
      ("labwc-wayland-compat-app (enforce)\n","chromium"),
      ("labwc-app (enforce)\n","help"),
      ("unconfined\n","chatgpt"),("labwc-app//foreign (enforce)\n","filen"),
      ("labwc-app//&:other (enforce)\n","filen")]:
    if validNamedDispatchLabel(label,app) or validGenericDispatchLabel(label):return false
  for invalid in ["",".","..","/wayland-0","wayland/0","-wayland","a\nb"]:
    if validRuntimeName(invalid):return false
  if not validRuntimeName("wayland-0"):return false
  const run = "0123456789abcdef0123456789abcdef"
  const group = "/user.slice/user-1000.slice/user@1000.service/app.slice/"
  for (app,unit) in [("chromium","labwc-native-chromium"),("bitwarden","labwc-bitwarden")]:
    let membership = "0::" & group & unit & "-" & run & ".service\n"
    if admittedUserSessionCgroup(membership,app,1000'u32) != group & unit & "-" & run & ".service":
      return false
    for (invalid,uid) in [(membership,0'u32),(membership,1001'u32),
        ("0::/foreign/" & unit & "-" & run & ".service\n",1000'u32),
        ("0::" & group & "delegated/" & unit & "-" & run & ".service\n",1000'u32)]:
      var rejected=false
      try:discard admittedUserSessionCgroup(invalid,app,uid)
      except ValueError:rejected=true
      if not rejected:return false
  discard admittedUserSessionCgroup("0::" & group & "labwc-electron-Future_App-" & run & ".service\n","future",1000'u32,true)
  for invalid in ["0::/\n", "0::/../labwc-native-chromium-" & run & ".service\n",
                  "0::" & group & "labwc-native-retired-app-b-" & run & ".service\n",
                  "0::" & group & "labwc-native-chromium-" & run & ".service\n0::/other\n"]:
    var rejected=false
    try: discard admittedSessionCgroup(invalid,"chromium")
    except ValueError: rejected=true
    if not rejected:return false
  for app in ["retired-app-a","retired-app-b","future-app"]:
    # The grammar is not a catalog. The caller separately resolves the
    # native profile before dispatch or reentry. Only the old route is dead.
    let nativePath=group & "labwc-native-" & app & "-" & run & ".service"
    if admittedSessionCgroup("0::" & nativePath & "\n",app)!=nativePath:return false
    let path = group & "labwc-compat-" & app & "-" & run & ".service"
    let membership = "0::" & path & "\n"
    for (name,configured) in [(app,false),("chromium",false),(app,true)]:
      var rejected=false
      try:discard admittedSessionCgroup(membership,name,configured)
      except ValueError:rejected=true
      if not rejected:return false
  let fixture = DesktopAccount(uid: 1000, gid: 1000, name: "fixture",
    home: "/home/fixture", runtime: "/fixture/runtime")
  var ambient={"WAYLAND_DISPLAY":"wayland-7","XDG_ACTIVATION_TOKEN":"opaque-token",
    "DBUS_SESSION_BUS_ADDRESS":"unix:path=/fixture/runtime/bus","LANG":"C.UTF-8",
    "QT_QPA_PLATFORMTHEME":"","TERM":"literal=with\nnewline","LD_PRELOAD":"forbidden",
    "HOME":"/foreign","DISPLAY":":0","TOKEN":"not forwarded"}.toTable
  let packet=baseApplicationEnvironment(fixture,ambient)
  for record in ["HOME=/home/fixture","USER=fixture","LOGNAME=fixture","WAYLAND_DISPLAY=wayland-7",
    "XDG_ACTIVATION_TOKEN=opaque-token","DBUS_SESSION_BUS_ADDRESS=unix:path=/fixture/runtime/bus",
    "LANG=C.UTF-8","QT_QPA_PLATFORMTHEME=","TERM=literal=with\nnewline",
    "XDG_DATA_HOME=/home/fixture/.local/share","GTK_A11Y=none"]:
    if (record & '\0') notin packet:return false
  for record in ["LD_PRELOAD=","DISPLAY=:","TOKEN=not forwarded","HOME=/foreign"]:
    if record in packet:return false
  if packet[^1]!='\0':return false
  for (key,value) in [("WAYLAND_DISPLAY","bus"),("WAYLAND_DISPLAY","../foreign"),
      ("DBUS_SESSION_BUS_ADDRESS","unix:path=/foreign"),("XDG_ACTIVATION_TOKEN","bad\nvalue"),
      ("XDG_ACTIVATION_TOKEN",repeat('x',4097)),("TERM",repeat('x',131072))]:
    var altered=ambient
    altered[key]=value
    var rejected=false
    try:discard baseApplicationEnvironment(fixture,altered)
    except ValueError:rejected=true
    if not rejected:return false
  let socket="/fixture/runtime/bus"
  validateBusAddress("unix:path=" & socket,socket)
  validateBusAddress("unix:guid=0123456789abcdef0123456789abcdef,path=" & socket,socket)
  for invalid in ["unix:abstract=fixture","unix:path=/wrong",
    "unix:path=" & socket & ",path=" & socket,"unix:path=" & socket & ";unix:path=/wrong"]:
    var rejected=false
    try:validateBusAddress(invalid,socket)
    except ValueError:rejected=true
    if not rejected:return false
  true
