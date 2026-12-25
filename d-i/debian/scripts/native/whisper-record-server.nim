## Fixed native owner of the optional persistent Whisper service.
## The user manager owns restarts, lifetime and the runtime marker directory.
import std/[cpuinfo,monotimes,os,posix,tables]
import ai_runtime_config,native_trusted_paths,native_process,child_runner

# Resolve the Linux flag from libc, not a hard-coded ABI value.
var linuxOpenNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

const
  RuntimeRoot="__INSTALLER_PATH_DIR_RUN_USER__"
  Curl="__INSTALLER_PATH_DIR_USR__/bin/curl"
  NullDevice="__INSTALLER_PATH_DIR_DEV__/null"
  ServerHost="127.0.0.1"
  Actions=["server-enabled","server-ready","server-stopped","server"]

proc clockMs():int64=getMonoTime().ticks div 1000000

proc runtime():string =
  if getuid()==Uid(0) or getuid()!=geteuid():reject("invalid Whisper user")
  result=RuntimeRoot & "/" & $getuid()
  var st:Stat
  if getEnv("XDG_RUNTIME_DIR")!=result or lstat(result.cstring,st)!=0 or
      not S_ISDIR(st.st_mode) or st.st_uid!=getuid() or
      (st.st_mode and Mode(0o7777))!=Mode(0o700):
    reject("invalid Whisper runtime directory")

proc backendPath(userRuntime:string):string =
  let directory=userRuntime & "/whisper-server"
  var st:Stat
  if getEnv("RUNTIME_DIRECTORY")!=directory or lstat(directory.cstring,st)!=0 or
      not S_ISDIR(st.st_mode) or st.st_uid!=getuid() or
      (st.st_mode and Mode(0o7777))!=Mode(0o700):
    reject("invalid Whisper service directory")
  directory & "/backend"

proc cpuBackend(path:string):bool =
  var st:Stat
  if lstat(path.cstring,st)!=0:
    if errno==ENOENT:return false
    raiseOSError(osLastError())
  if readPrivateFile(path,4)!="cpu\n":reject("invalid Whisper recovery marker")
  true

proc recoveryRequired(resultName:string):bool =
  resultName in ["exit-code","signal","core-dump","oom-kill","timeout"]

proc serverStopped(userRuntime:string; resultName:string) =
  if not recoveryRequired(resultName):return
  let marker=backendPath(userRuntime)
  if cpuBackend(marker):return
  let fd=posix.open(marker.cstring,O_WRONLY or O_CREAT or O_EXCL or linuxOpenNoFollow or O_NONBLOCK or O_CLOEXEC,Mode(0o600))
  if fd<0:raiseOSError(osLastError())
  var ok=false
  try:
    let content="cpu\n"
    var offset=0
    while offset<content.len:
      let n=posix.write(fd,unsafeAddr content[offset],content.len-offset)
      if n<0 and errno==EINTR:continue
      if n<=0:raiseOSError(osLastError())
      offset+=n
    while fsync(fd)!=0:
      if errno!=EINTR:raiseOSError(osLastError())
    ok=true
  finally:
    discard posix.close(fd)
    if not ok:discard posix.unlink(marker.cstring)
  stderr.writeLine("Whisper server failed; systemd restart will try CPU for this lifecycle")

proc enabled(config:Table[string,string]):bool=config["WHISPER_PERSISTENT_MEM"]=="1"

proc command(config:Table[string,string]; processors:int; cpu:bool):seq[string] =
  if not enabled(config):reject("persistent Whisper memory disabled")
  let threads=if config["WHISPER_RUNTIME_THREADS"]=="auto":max(1,min(processors,256))
    else:decimal(config["WHISPER_RUNTIME_THREADS"],1,256)
  let port=decimal(config["WHISPER_SERVER_PORT"],1024,65535)
  result= @[config["WHISPER_SERVER"],"--host",ServerHost,"--port",$port,
    "--model",config["WHISPER_MODEL"],"--threads",$threads,"--no-timestamps"]
  if cpu:result.add("--no-gpu")

proc waitReady(config:Table[string,string]) =
  if not enabled(config):reject("persistent Whisper memory disabled")
  let url="http://" & ServerHost & ":" & $decimal(config["WHISPER_SERVER_PORT"],1024,65535) & "/health"
  let deadline=clockMs()+105000
  let argv= @[Curl,"--disable","--fail","--silent","--output",NullDevice,
    "--noproxy","*","--proto","=http","--connect-timeout","1","--max-time","2",url]
  let environment= @["PATH=__INSTALLER_PATH_DIR_USR__/bin:/bin","LANG=C","LC_ALL=C"]
  while clockMs()<deadline:
    let remaining=deadline-clockMs()
    if remaining<=0:break
    let response=runChild(argv,environment,int(min(3000'i64,remaining)),maximum=4096)
    if response.outcome==childExited and response.status==0:
      stderr.writeLine("persistent local Whisper server is ready")
      return
    if response.outcome!=childExited:reject("Whisper health client outcome unknown")
    let delay=deadline-clockMs()
    if delay>0:sleep(int(min(delay,500'i64)))
  reject("Whisper server did not become ready before startup deadline")

proc selfTest():bool =
  if not configSelfTest():return false
  let config={"WHISPER_SERVER":"/vendor/whisper-server","WHISPER_MODEL":"/model.bin",
    "WHISPER_SERVER_PORT":"8080","WHISPER_RUNTIME_THREADS":"auto","WHISPER_PERSISTENT_MEM":"1"}.toTable
  if command(config,8,false) != @["/vendor/whisper-server","--host","127.0.0.1","--port","8080",
      "--model","/model.bin","--threads","8","--no-timestamps"]:return false
  if command(config,0,true)[^3..^1] != @["1","--no-timestamps","--no-gpu"]:return false
  for value in ["exit-code","signal","core-dump","oom-kill","timeout"]:
    if not recoveryRequired(value):return false
  for value in ["success","start-limit-hit","exec-condition",""]:
    if recoveryRequired(value):return false
  true

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return (if selfTest():0 else:1)
  if args.len!=1 or args[0] notin Actions:return 64
  discard umask(Mode(0o077))
  let userRuntime=runtime()
  if args[0]=="server-stopped":
    serverStopped(userRuntime,getEnv("SERVICE_RESULT"))
    return 0
  let config=whisperConfig()
  case args[0]
  of "server-enabled":return (if enabled(config):0 else:1)
  of "server-ready":waitReady(config)
  of "server":execInherited(command(config,countProcessors(),cpuBackend(backendPath(userRuntime))))
  else:return 64
  0

try:quit(main())
except CatchableError as error:
  stderr.writeLine("whisper-record-server: " & error.msg)
  quit(1)
