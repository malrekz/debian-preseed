## Native desktop/server client. No direct hardware, policy or privileged
## exec authority. Every action is a closed broker request or a fixed picker,
## notification or DevOps lifetime operation.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported hardware tuning client target".}
import std/[json,os,posix,strutils]
import selection, transaction, state_store, broker_protocol, local_socket,
       client_report, client_menu, desktop_picker_runtime

const
  clientPath="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-hardware-tuning"
  leasePath="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/hardware-tuning-lease-wait"
  socketPath="__INSTALLER_PATH_DIR_RUN__/hardware-tuning/control.sock"
  procRoot="__INSTALLER_PATH_DIR_PROC__"
  picker="__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  notifyPath="__INSTALLER_PATH_DIR_USR__/bin/notify-send"
  systemdRun="__INSTALLER_PATH_DIR_USR__/bin/systemd-run"


{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int ht_parent_pin(int pid) {return (int)syscall(SYS_pidfd_open,pid,0);}
static int ht_parent_read(const char *path,void *buffer,size_t size) {
    int dir=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(dir<0)return -1;
    struct stat st;
    if(fstat(dir,&st) || st.st_uid!=getuid()){close(dir);return -1;}
    int fd=openat(dir,"stat",O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    close(dir);
    if(fd<0)return -1;
    size_t used=0;
    while(used<size){
        ssize_t n=read(fd,(char *)buffer+used,size-used);
        if(n<0 && errno==EINTR)continue;
        if(n<0){close(fd);return -1;}
        if(!n)break;
        used+=(size_t)n;
    }
    close(fd);
    return (int)used;
}
static int ht_client_fds(void) {
    for(int fd=0;fd<3;fd++)if(fcntl(fd,F_GETFD)<0)return -1;
    return close_range(3,UINT_MAX,0);
}
""".}
proc parentPin(pid:cint):cint {.importc:"ht_parent_pin",nodecl.}
proc parentRead(path:cstring; data:pointer; size:csize_t):cint {.importc:"ht_parent_read",nodecl.}
proc closeExtra():cint {.importc:"ht_client_fds",nodecl.}

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc cancellation():int =
  if dpOutcomeUnknown(): return 125
  let signal=dpCancel()
  if signal<0: return 125
  if signal>0: return 128+int(signal)
  0

proc request(action:Action; vendor=intel; profile=noProfile; confirmed=false):JsonNode =
  var node= %*{"action":actionName(action)}
  if action in {Action.manual,Action.lease}:
    node["vendor"]= %($vendor)
    node["profile"]= %profileName(profile)
  if confirmed: node["confirm_policy_owner"]= %true
  let data= $node & "\n"
  discard parseRequest(data,{intel,nvidia}) # validate CLI before sending
  let deadline=nowMillis()+(if action==Action.status: 15000'i64 else: 360000'i64)
  let fd=connectRoot(socketPath)
  defer: discard posix.close(fd)
  sendFrame(fd,data,deadline,dpSignalFd())
  let reply=strictJson(readFrame(fd,maxBytes,deadline,dpSignalFd()))
  if reply.kind!=JObject or not reply.hasKey("ok") or reply["ok"].kind!=JBool:
    fail("invalid hardware response")
  if not reply["ok"].getBool():
    if reply.hasKey("error") and reply["error"].kind==JString: fail(reply["error"].getStr())
    fail("broker rejected request")
  if not reply.hasKey("result") or reply["result"].kind!=JObject: fail("invalid hardware result")
  reply["result"]

proc notify(message:string; error=false) =
  let text=message[0..<min(message.len,4000)].replace("\0"," ")
  if error: stderr.writeLine(message)
  else: stdout.writeLine(message)
  if cancellation()!=0 or getuid()==0: return
  discard dpRun(@[notifyPath,"--app-name=Hardware tuning",
    "--urgency=" & (if error: "critical" else: "normal"),"--","Hardware tuning",text],
    outputMode=2,quiet=true,timeout=5000,limit=0)

proc choose(entries:seq[string]; prompt:string):tuple[status:int,value:string] =
  let status=cancellation()
  if status!=0: return (status,"")
  putEnv("LABWC_FUZZEL_MANAGED_ICONS","1")
  putEnv("LABWC_FUZZEL_ROOT_MENU","0")
  let reply=dpRun(@[picker,"menu","--dmenu","--prompt",prompt],
    input=entries.join("\n") & "\n",inputMode=1,limit=4096,timeout=0)
  if dpOutcomeUnknown(): return (125,"")
  pickerReply(entries,reply.status,reply.output)

proc menu():int =
  if getuid()==0 or getuid()!=geteuid(): fail("menu requires the desktop account")
  let effects=MenuEffects(
    choose:proc(entries:seq[string]; prompt:string):tuple[status:int,value:string] = choose(entries,prompt),
    request:proc(action:Action; vendor:Vendor; profile:Profile; confirmed:bool):JsonNode =
      request(action,vendor,profile,confirmed),
    notify:proc(message:string; error:bool) = notify(message,error),
    save:proc(value:JsonNode):tuple[jsonPath,textPath:string] = saveReport(dpHome(),value))
  runMenu(effects)

proc digits(value:string; maximum:int):bool =
  if value.len notin 1..maximum: return false
  for ch in value:
    if ch notin {'0'..'9'}: return false
  true

proc parentStart(pid:cint):string =
  var data=newString(16385)
  let n=parentRead((procRoot / $pid).cstring,addr data[0],csize_t(data.len))
  if n<=0 or n>16384: fail("DevOps parent exited or not owned by account")
  data.setLen(int(n))
  let endAt=data.rfind(')')
  if endAt<0 or endAt+1>=data.len: fail("invalid parent stat")
  let fields=data[endAt+1..^1].splitWhitespace()
  if fields.len<20 or fields[0]=="Z" or not digits(fields[19],20): fail("invalid or exited DevOps parent")
  fields[19]

proc watchParent(pid:cint; started:string):int =
  let fd=parentPin(pid)
  if fd<0:
    if errno==ESRCH: return 0
    fail("could not pin DevOps parent")
  defer: discard posix.close(fd)
  try:
    if parentStart(pid)!=started: return 0
  except CatchableError: return 0
  while true:
    var rows=[PollRow(fd:fd,events:readable),PollRow(fd:dpSignalFd(),events:readable)]
    discard pollSockets(rows,-1)
    if rows[1].revents!=0: return cancellation()
    if rows[0].revents!=0: return 0

proc devopsStart():int =
  if getuid()==0: fail("DevOps sidecar requires a desktop account")
  let pid=cint(getppid())
  if pid<=1: fail("DevOps activation parent exited")
  let started=parentStart(pid)
  let unit="labwc-devops-" & $pid & "-" & started & "-" & randomId() & ".service"
  let response=dpRun(@[systemdRun,"--user","--quiet","--collect","--service-type=exec",
    "--expand-environment=no","--slice=app.slice","--unit=" & unit,
    "--property=Requisite=labwc-session.target","--property=After=labwc-session.target",
    "--property=PartOf=labwc-session.target","--property=KillMode=control-group",
    "--property=TimeoutStopSec=3s","--property=Restart=no","--property=UMask=0077",
    "--",clientPath,"watch-parent",$pid,started],timeout=15000,outputMode=0,limit=0)
  if response.status!=0: fail("DevOps sidecar could not start; shell remains usable")
  0

proc runLease(args:seq[string]):int =
  if not dpExecutable(leasePath): fail("native lease owner unavailable")
  let argv=allocCStringArray(@[leasePath] & args)
  defer: deallocCStringArray(argv)
  # This is the same process, not a second service owner.
  discard execv(leasePath.cstring,argv)
  fail("native lease owner exec failed")

proc main():int =
  var args=commandLineParams()
  if args == @["autostart-marker"]: return (if getuid()==0 and geteuid()==0: 0 else: 2)
  if getuid()!=geteuid() or closeExtra()!=0: return 2
  if args.len==3 and args[0]=="lease":
    discard parseVendor(args[1])
    discard parseProfile(args[2])
    return runLease(args)
  if dpInit()!=0: return 2
  if args == @["menu"]:
    try: return menu()
    except CatchableError as exc:
      notify(exc.msg,true)
      let pending=cancellation()
      return (if pending!=0: pending else: 1)
  if args == @["devops-start"]: return devopsStart()
  if args.len==3 and args[0]=="watch-parent" and digits(args[1],10) and digits(args[2],20):
    let pid=parseBiggestInt(args[1])
    if pid notin 2'i64..int64(system.high(cint)): return 2
    return watchParent(cint(pid),args[2])
  var confirmed=false
  if args.len>0 and args[^1]=="--confirm-policy-owner":
    args.setLen(args.len-1)
    if args.len==0 or args[0] notin ["auto-start","boot-enable","manual"]: return 2
    confirmed=true
  if args.len==0: return 2
  var node= %*{"action":args[0]}
  if args.len==3 and args[0]=="manual":
    node["vendor"]= %args[1]
    node["profile"]= %args[2]
  elif args.len!=1 or args[0] notin ["status","report","auto-start","auto-stop",
      "profiles-reset","reset","boot-enable","boot-disable","pause","resume"]: return 2
  if confirmed: node["confirm_policy_owner"]= %true
  let control=parseRequest($node & "\n",{intel,nvidia})
  let value=request(control.action,control.vendor,control.profile,confirmed)
  stdout.writeLine(value.pretty(2))
  if control.action in {Action.pause,Action.resume}:
    if not value.hasKey("recovery_pending") or value["recovery_pending"].kind!=JArray or
        value["recovery_pending"].len!=0: return 1
    if control.action==Action.pause:
      if not value.hasKey("owns_controls") or value["owns_controls"].kind!=JObject: return 1
      for key,owned in value["owns_controls"].pairs:
        if owned.kind!=JBool or owned.getBool(): return 1
    return 0
  if control.action==Action.report: return 0
  ord(hasFaults(value))

when isMainModule:
  try: quit(main())
  except CatchableError as exc:
    stderr.writeLine("hardware tuning: " & exc.msg[0..<min(exc.msg.len,8192)])
    let pending=cancellation()
    quit(if pending!=0: pending else: 1)
