# The diagnostics executable shares read-only inventory and the protocol
# grammar with the owner, but has no daemon entrypoint or sysfs write rules.
{.emit: """
#include <string.h>
static int zr_connect_owner(const char *path, int timeout) {
    struct sockaddr_un a;
    struct stat before, after;
    size_t n = strlen(path);
    if (!n || n >= sizeof(a.sun_path) || lstat(path,&before) ||
        !S_ISSOCK(before.st_mode) || before.st_uid || before.st_gid ||
        (before.st_mode & 07777) != 0600) return -1;
    int fd = socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd < 0) return -1;
    memset(&a,0,sizeof(a)); a.sun_family=AF_UNIX;
    memcpy(a.sun_path,path,n+1);
    if (connect(fd,(struct sockaddr *)&a,(socklen_t)(offsetof(struct sockaddr_un,sun_path)+n+1))) {
        if (errno != EINPROGRESS && errno != EAGAIN && errno != EINTR) goto fail;
        if (zr_wait_fd(fd,1,timeout) != 1) goto fail;
        int err=0; socklen_t len=sizeof(err);
        if (getsockopt(fd,SOL_SOCKET,SO_ERROR,&err,&len) || err) goto fail;
    }
    struct ucred cred;
    socklen_t len=sizeof(cred);
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&cred,&len) || len != sizeof(cred) ||
        cred.uid || lstat(path,&after) || !S_ISSOCK(after.st_mode) ||
        after.st_uid || after.st_gid || (after.st_mode & 07777) != 0600 ||
        after.st_dev != before.st_dev || after.st_ino != before.st_ino) goto fail;
    return fd;
fail:
    close(fd); return -1;
}
""".}
proc clientConnect(path: cstring, timeout: cint): cint {.importc:"zr_connect_owner",nodecl.}

proc clientRequest(cfg: policy.ZramConfig, request: string): string =
  ownerRequire(request.len in 1..4096,"invalid request length")
  ownerRequire(safeStateParent(cfg["ZRAM_CONTROL_SOCKET"]),"unsafe control directory")
  for ch in request:
    ownerRequire(ch in {'a'..'z','A'..'Z','0'..'9','_','.','-',':','=',' '},
      "invalid request character")
  let deadline = monoMs()+3000
  let fd=clientConnect(cfg["ZRAM_CONTROL_SOCKET"].cstring,3000)
  ownerRequire(fd>=0,"cannot connect to authenticated controller")
  defer: discard posix.close(fd)
  let wire=request & "\n"
  var offset=0
  while offset < wire.len:
    let left=deadline-monoMs()
    ownerRequire(left>0,"controller send deadline")
    let ready=ownerWait(fd,1,cint(left))
    ownerRequire(ready>=0,"controller send poll failed")
    if ready==0: continue
    let n=ownerSend(fd,unsafeAddr wire[offset],csize_t(wire.len-offset))
    if n<0 and osLastError() in [OSErrorCode(EINTR),OSErrorCode(EAGAIN)]: continue
    ownerRequire(n>0,"controller send failed")
    offset+=n
  var buffer: array[4096,char]
  while result.len < 65536:
    let left=deadline-monoMs()
    ownerRequire(left>0,"controller response deadline")
    let ready=ownerWait(fd,0,cint(left))
    ownerRequire(ready>=0,"controller read poll failed")
    if ready==0: continue
    let n=posix.read(fd,addr buffer[0],min(buffer.len,65536-result.len))
    if n<0 and osLastError() in [OSErrorCode(EINTR),OSErrorCode(EAGAIN)]: continue
    ownerRequire(n>0,"incomplete controller response")
    let previous=result.len
    result.setLen(previous+n)
    copyMem(addr result[previous],addr buffer[0],n)
    let newline=result.find('\n',previous)
    if newline>=0:
      ownerRequire(newline==result.high,"multiple controller response frames")
      result.setLen(newline)
      ownerRequire(result=="ok" or result.startsWith("ok "),"request rejected: " & result)
      return
  raise newException(ValueError,"controller response exceeds limit")

proc clientPrint(node: JsonNode, prefix="") =
  case node.kind
  of JObject:
    for key, value in node:
      clientPrint(value,if prefix.len==0: key else: prefix & "." & key)
  of JArray:
    for i, value in node.elems: clientPrint(value,prefix & "." & $i)
  of JString: stdout.writeLine(prefix & "=" & node.getStr())
  else: stdout.writeLine(prefix & "=" & $node)

proc clientMetricsPath(cfg: policy.ZramConfig): string =
  result=cfg["ZRAM_METRICS_FILE"]
  if result.len==0: result=cfg["ZRAM_RUNTIME_DIR"] / (cfg["ZRAM_SWAP_DEVICE_NAME"] & ".metrics")

proc clientReset(cfg: policy.ZramConfig) =
  # Never remove the durable identity or wear ledger. Reset only named
  # transient artifacts while holding the same lock as both native owners.
  for path in [clientMetricsPath(cfg),cfg["ZRAM_RUNTIME_DIR"]/"controller.state",
      cfg["ZRAM_RUNTIME_DIR"]/"native-compaction.state",cfg["ZRAM_RUNTIME_DIR"]/"compact.state"]:
    ownerRequire(path notin [cfg["ZRAM_LEDGER_FILE"],cfg["ZRAM_IDENTITY_FILE"],
      cfg["ZRAM_LOCK_FILE"],cfg["ZRAM_CONTROL_SOCKET"]],"state path collision")
    ownerRequire(safeStateParent(path),"unsafe reset directory")
    var info: Stat
    if lstat(path.cstring,info)!=0:
      ownerRequire(osLastError()==OSErrorCode(ENOENT),"cannot inspect state")
      continue
    ownerRequire(S_ISREG(info.st_mode) and info.st_uid==Uid(0) and
      info.st_gid==Gid(0) and info.st_nlink==1 and
      (info.st_mode and Mode(0o7777))==Mode(0o600),"unsafe reset state")
    ownerRequire(posix.unlink(path.cstring)==0,"cannot reset transient state")

proc clientMain(): int =
  try:
    if paramCount()==1 and paramStr(1)=="--installer-self-test":
      selfTest()
      ownerSelfTest()
      return 0
    if paramCount()==1 and paramStr(1)=="--version":
      stdout.writeLine("zram-writeback 1.0")
      return 0
    if paramCount()==0: return 64
    var path=getEnv("ZRAM_WRITEBACK_CONFIG","__INSTALLER_PATH_DIR_ETC__/zram-writeback/policy.conf")
    var start=1
    if paramStr(1)=="--config":
      if paramCount()<3: return 64
      path=paramStr(2)
      start=3
    let action=paramStr(start)
    if action notin ["status","metrics","snapshot","maintenance","run","idle","idle-writeback","cold-tier",
        "writeback","writeback-spec","apply","validate-runtime","reset-state"]: return 64
    var args: seq[string]
    for i in start+1..paramCount(): args.add(paramStr(i))
    let cfg=policy.loadPolicy(path)
    ownerRequire(geteuid()==Uid(0),"root required")
    ownerRequire(cfg["ZRAM_SYSFS_ROOT"]=="/sys" and cfg["ZRAM_PROCFS_ROOT"]=="/proc" and
      cfg["ZRAM_DEBUGFS_ROOT"]=="/sys/kernel/debug" and cfg["ZRAM_RUNTIME_DIR"]=="/run/zram",
      "nonproduction roots")
    case action
    of "status":
      if args.len>1 or (args.len==1 and args[0] notin ["--json","--plain"]): return 64
      let info=ownerStatus(cfg)
      if args == @["--json"]: stdout.writeLine($info)
      else: clientPrint(info)
    of "metrics","snapshot":
      if args.len!=0: return 64
      ownerRequire(safeStateParent(cfg["ZRAM_LOCK_FILE"]),"unsafe runtime directory")
      let fd=ownerLock(cfg["ZRAM_LOCK_FILE"].cstring)
      if fd>=0:
        try:
          ownerRequire(ownerMetrics(cfg,"client-query",RuntimePass(reason:"inventory")),"metrics publication failed")
        finally: discard posix.close(fd)
      else: discard clientRequest(cfg,"metrics")
      if action=="metrics":
        let metrics=privateStateRead(clientMetricsPath(cfg),16384)
        ownerRequire(metrics.reason=="ok","metrics unavailable")
        stdout.write(metrics.text)
    of "reset-state","validate-runtime":
      if args.len!=0: return 64
      ownerRequire(safeStateParent(cfg["ZRAM_LOCK_FILE"]),"unsafe runtime directory")
      let fd=ownerLock(cfg["ZRAM_LOCK_FILE"].cstring)
      if fd<0: return 75
      defer: discard posix.close(fd)
      if action=="reset-state": clientReset(cfg)
      else: discard ownerValidate(cfg)
    else:
      let canonical=if action in ["run","idle","idle-writeback","cold-tier"]: "maintenance"
                    elif action=="writeback": "writeback-spec" else: action
      let request=canonical & (if args.len>0: " " & args.join(" ") else: "")
      ownerRequire(ownerRequest(request,int(rnum(cfg,"ZRAM_WRITEBACK_SPEC_MAX_BYTES"))).kind!="",
        "unsupported maintenance request")
      discard clientRequest(cfg,request)
    return 0
  except CatchableError as err:
    stderr.writeLine(err.msg)
    return 65
