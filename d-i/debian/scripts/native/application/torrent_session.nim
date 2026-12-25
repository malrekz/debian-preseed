## Dedicated torrent client and broker-spawned owner. The storage transaction
## precedes the dedicated five-descriptor admission; the broker alone selects
## topology, resolver and network policy, and retains the locked OFD.
from std/unicode import validateUtf8

const
  torrentStorage = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-qbittorrent-storage"
  torrentDiscover = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-discover"
  torrentCredential = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-credential-gate"
  torrentBinary = "__INSTALLER_PATH_DIR_USR__/bin/qbittorrent"
  torrentLaunchProtocol = "torrent-launch-v1\0"

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <unistd.h>
static int torrent_lock_receipt(int fd, char *out, size_t cap, int *right) {
    union {struct cmsghdr align; char bytes[CMSG_SPACE(4*sizeof(int))];} c={0};
    struct iovec iov={out,cap}; struct msghdr m={0};
    m.msg_iov=&iov; m.msg_iovlen=1; m.msg_control=c.bytes; m.msg_controllen=sizeof c.bytes;
    ssize_t n=recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
    if(n<=0)return -1;
    int count=0,invalid=0,got=-1;
    for(struct cmsghdr *h=CMSG_FIRSTHDR(&m);h;h=CMSG_NXTHDR(&m,h)) {
        if(h->cmsg_level!=SOL_SOCKET||h->cmsg_type!=SCM_RIGHTS||h->cmsg_len<CMSG_LEN(0)) {
            invalid=1;continue;
        }
        size_t len=h->cmsg_len-CMSG_LEN(0);
        if(len%sizeof(int))invalid=1;
        int *fds=(int*)CMSG_DATA(h);
        for(size_t i=0;i<len/sizeof(int);i++) {
            if(count++==0)got=fds[i];else close(fds[i]);
        }
    }
    if(invalid||count>1||m.msg_flags&(MSG_TRUNC|MSG_CTRUNC)) {
        if(got>=0)close(got);
        return -1;
    }
    *right=got;return (int)n;
}
static int torrent_lock_current(int fd,const char *path) {
    struct stat s,p;
    return fd>=3&&!fstat(fd,&s)&&!lstat(path,&p)&&S_ISREG(s.st_mode)&&
        S_ISREG(p.st_mode)&&s.st_uid==getuid()&&s.st_nlink==1&&
        (s.st_mode&07777)==0600&&s.st_dev==p.st_dev&&s.st_ino==p.st_ino&&
        fcntl(fd,F_GETFD)>=0&&(fcntl(fd,F_GETFD)&FD_CLOEXEC);
}
static int torrent_resolver_create(const char *dir,const char *data,size_t size,uint64_t dev,uint64_t ino) {
    int root=open(dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(root<0)return -1;
    struct stat s;
    if(fstat(root,&s)||s.st_uid!=getuid()||(s.st_mode&07777)!=0700||
       (uint64_t)s.st_dev!=dev||(uint64_t)s.st_ino!=ino){close(root);return -1;}
    int fd=openat(root,"resolv.conf",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    int rc=-1;
    if(fd>=0) {
        size_t used=0;
        while(used<size) {
            ssize_t n=write(fd,data+used,size-used);
            if(n<0&&errno==EINTR)continue;
            if(n<=0)break;
            used+=(size_t)n;
        }
        rc=(used==size)?0:-1;
        if(close(fd))rc=-1;
        if(rc)unlinkat(root,"resolv.conf",0);
    }
    close(root);return rc;
}
static int torrent_resolver_remove(const char *dir,uint64_t dev,uint64_t ino) {
    struct stat s;
    int root=open(dir,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(root<0)return -1;
    int rc=-1;
    if(!fstat(root,&s)&&s.st_uid==getuid()&&(uint64_t)s.st_dev==dev&&(uint64_t)s.st_ino==ino)
        rc=unlinkat(root,"resolv.conf",0);
    close(root);return rc;
}
""".}
proc torrentReceipt(fd:cint; data:pointer; cap:csize_t; right:ptr cint):cint
  {.importc:"torrent_lock_receipt",nodecl.}
proc torrentLockCurrent(fd:cint; path:cstring):cint {.importc:"torrent_lock_current",nodecl.}
proc torrentResolverCreate(dir,data:cstring; size:csize_t; dev,ino:uint64):cint {.importc:"torrent_resolver_create",nodecl.}
proc torrentResolverRemove(dir:cstring; dev,ino:uint64):cint {.importc:"torrent_resolver_remove",nodecl.}

proc torrentAlias*(arguments:openArray[string]):seq[string] =
  result = @["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app","org.qbittorrent.qBittorrent.desktop"]
  var action=""
  var literal=false
  var payload:seq[string]
  for argument in arguments:
    if not literal and argument=="--":literal=true
    elif not literal and argument.startsWith("--acceleration="):
      if action.len!=0:reject()
      action=case argument[15..^1]
        of "launch":"Launch"
        of "intel":"IntelAccelerated"
        of "nvidia":"NvidiaAccelerated"
        else:reject()
    else:payload.add(argument)
  if action.len>0:result.add("--action=" & action)
  result.add("--")
  result.add(payload)

proc torrentModePacket(requested:string; cancel:cint):string =
  var pipes=pipePair()
  var child=emptyChild()
  var nullFd = -1.cint
  try:
    var env = @["PATH=" & applicationPath]
    for name,value in envPairs():
      if applicationEnvironmentInput(name):env.add(name & "=" & value)
    nullFd=posix.open("/dev/null",O_RDWR or O_CLOEXEC)
    if nullFd<3 or pollUntil([cancel],0)!=0:reject()
    var streams=[nullFd,pipes[1],nullFd]
    child=spawnOwned(@[torrentDiscover,"--prepare-torrent-mode",requested],env,[],false,stdio=addr streams)
    closeOwned(pipes[1])
    let deadline=deadlineAfter(7000)
    while true:
      if pollUntil([cancel,pipes[0]],deadline)!=2'u64:reject()
      let amount=min(4096,16385-result.len)
      if amount<=0:reject()
      if appendChunk(pipes[0],result,amount)==0:break
    if result.len notin 1..16384 or pollUntil([cancel,child.monitor],deadline)!=2'u64 or reapChild(child)!=0:reject()
  finally:
    closeOwned(pipes[0]);closeOwned(pipes[1]);closeOwned(nullFd)
    if not retireChild(child):raise newException(CleanupError,"torrent policy child retirement uncertain")

proc torrentStorageLock(root:string; raw:seq[string]; cancel:cint;
                        lock:var cint):seq[string] =
  if raw.len>64:reject()
  var total=0
  for argument in raw:
    if argument.len notin 1..8192 or validateUtf8(argument) != -1 or '|' in argument:reject()
    for ch in argument:
      if ord(ch)<32 or ord(ch)==127:reject()
    total+=argument.len+1
  if total>65535:reject()
  var sockets=socketPair()
  var child=emptyChild()
  var right = -1.cint
  var nullFd = -1.cint
  try:
    nullFd=posix.open("/dev/null",O_RDWR or O_CLOEXEC)
    if nullFd<3 or pollUntil([cancel],0)!=0:reject()
    var streams=[nullFd,nullFd,-1.cint]
    child=spawnOwned(@[torrentStorage,"prepare-native",root,
      $sockets[1],"--"] & raw,managedEnvironment(),[sockets[1]],false,stdio=addr streams)
    closeOwned(sockets[1])
    let deadline=deadlineAfter(210000)
    let bits=pollUntil([cancel,sockets[0],child.monitor],deadline)
    if bits==0 or marked(bits,0):reject()
    var receipt=newString(65567)
    let size=torrentReceipt(sockets[0],addr receipt[0],csize_t(receipt.len),addr right)
    if size<=0:reject()
    receipt.setLen(int(size))
    closeOwned(sockets[0])
    if pollUntil([cancel,child.monitor],min(deadline,deadlineAfter(2000)))!=2'u64 or reapChild(child)!=0:reject()
    let prefix=torrentLaunchProtocol & "L\0"
    if right<3 or not receipt.startsWith(prefix) or receipt[^1]!='\0':reject()
    let payload=receipt[prefix.len..^1]
    if payload.len>65535:reject()
    if payload.len>0:result=payload[0..^2].split('\0')
    if result.len!=raw.len:reject()
    for value in result:
      if value.len notin 1..8192 or validateUtf8(value) != -1 or '|' in value:reject()
      for ch in value:
        if ord(ch)<32 or ord(ch)==127:reject()
    if torrentLockCurrent(right,(root & "/.qbittorrent-profile/.launcher.lock").cstring)==0:reject()
    lock = right; right = -1
  finally:
    closeOwned(sockets[0]);closeOwned(sockets[1]);closeOwned(right);closeOwned(nullFd)
    if not retireChild(child,1000):raise newException(CleanupError,"torrent storage child retirement uncertain")

proc torrentRecipe(account:DesktopAccount; root,resolver:string; selection:GpuSelection;
                   source:Table[string,string]; hostNetwork:bool;
                   preferences = ApplicationPreferences();
                   gfx = EffectiveGraphics(acceleration:true, opengl:true,
                     renderer:"opengl", fallbackSoftware:true);
                   vulkanIcd = ""):seq[string] =
  let display=source.getOrDefault("WAYLAND_DISPLAY","wayland-0")
  let wayland=runtimeSocket(account,display)
  let home=privateHome
  let useGpu = selection.available and gfx.acceleration and
               gfx.renderer notin ["software","cairo"] and
               (gfx.opengl or (gfx.vulkan and vulkanIcd.len > 0))
  let useVulkan = useGpu and gfx.vulkan
  result = @["--unshare-all","--cap-drop","ALL","--new-session","--die-with-parent","--clearenv",
    "--uid",$account.uid,"--gid",$account.gid,"--hostname","qbittorrent-" & $account.uid,
    "--proc","__INSTALLER_PATH_DIR_PROC__","--dev","__INSTALLER_PATH_DIR_DEV__",
    "--ro-bind","__INSTALLER_PATH_DIR_SYS__","__INSTALLER_PATH_DIR_SYS__",
    "--dir","__INSTALLER_PATH_DIR_HOME__","--bind",root & "/.qbittorrent-profile",home,
    "--dir","__INSTALLER_PATH_DIR_RUN__","--dir","__INSTALLER_PATH_DIR_RUN_USER__","--dir",account.runtime,
    "--dir","__INSTALLER_PATH_DIR_RUN__/media","--dir","__INSTALLER_PATH_DIR_RUN__/media/" & account.name,
    "--bind",root,root,"--dir","__INSTALLER_PATH_DIR_ETC__","--dir","__INSTALLER_PATH_DIR_VAR__",
    "--dir","__INSTALLER_PATH_DIR_VAR_LIB__","--dir","__INSTALLER_PATH_DIR_VAR_LIB__/dbus"]
  if hostNetwork:result.insert("--share-net",1)
  for path in ["__INSTALLER_PATH_DIR_TMP__","__INSTALLER_PATH_DIR_VAR__/tmp","__INSTALLER_PATH_DIR_DEV__/shm"]:
    result.add(["--tmpfs",path,"--chmod","01777",path])
  result.add(["--bind",wayland,wayland,"--chdir",home])
  for path in ["__INSTALLER_PATH_DIR_USR__","/bin","/lib"]:result.add(["--ro-bind",path,path])
  for path in ["/sbin","/lib64","/lib32","__INSTALLER_PATH_DIR_OPT__"]:
    if dirExists(path):result.add(["--ro-bind",path,path])
  if useGpu:
    result.add(gpuMountArguments(selection,gpuRoots.dev))
  for leaf in ["alternatives","ca-certificates","fonts","group","hosts","ld.so.cache","ld.so.conf",
               "ld.so.conf.d","localtime","machine-id","mime.types","nsswitch.conf","passwd","pki","ssl","timezone","xdg"]:
    let path="__INSTALLER_PATH_DIR_ETC__/" & leaf
    if fileExists(path) or dirExists(path):result.add(["--ro-bind",path,path])
  let machine="__INSTALLER_PATH_DIR_VAR_LIB__/dbus/machine-id"
  if fileExists(machine):result.add(["--ro-bind",machine,machine])
  result.add(["--ro-bind",resolver,"__INSTALLER_PATH_DIR_ETC__/resolv.conf"])
  var env=initTable[string,string]()
  for (key,value) in [("PATH",applicationPath),("USER",account.name),("LOGNAME",account.name),("HOME",home),
    ("LANG",source.getOrDefault("LANG","C.UTF-8")),("LC_ALL",source.getOrDefault("LC_ALL")),("XDG_RUNTIME_DIR",account.runtime),
    ("XDG_CONFIG_HOME",home & "/.config"),("XDG_CACHE_HOME",home & "/.cache"),
    ("XDG_DATA_HOME",home & "/.local/share"),("XDG_STATE_HOME",home & "/.local/state"),
    ("WAYLAND_DISPLAY",display),("XDG_SESSION_TYPE","wayland"),("XDG_CURRENT_DESKTOP","labwc:wlroots"),
    ("QT_QPA_PLATFORM","wayland"),("QT_QPA_PLATFORMTHEME",source.getOrDefault("QT_QPA_PLATFORMTHEME","qt6ct")),
    ("QT_STYLE_OVERRIDE","Fusion"),
    ("QSG_RHI_BACKEND",(if useVulkan: "vulkan" elif useGpu: "opengl" else: "software")),
    ("TMPDIR","__INSTALLER_PATH_DIR_TMP__")]:env[key]=value
  if useGpu:
    for key,value in gpuEnvironment(selection,gpuRoots.dev,gpuRoots.egl,
        vulkan = useVulkan, vulkanIcd = vulkanIcd):
      if not gfx.videoDecode and key in ["LIBVA_DRIVER_NAME","NVD_BACKEND"]: continue
      env[key]=value.getStr()
  else:
    env["LIBGL_ALWAYS_SOFTWARE"]="1"
    env["QT_OPENGL"]="software"
    env["QT_QUICK_BACKEND"]="software"
  for key in ["LABWC_DEBUG_PROFILE","LABWC_DEBUG_SESSION","LABWC_DEBUG_DESKTOP_ID","LABWC_DEBUG_EXECUTABLE"]:
    env[key]=source.getOrDefault(key)
  let diagPolicy = supervisorDiagPolicy(preferences, "qbittorrent")
  let sessionDiag = diagnosticSession(env).len > 0
  let effectiveProfile = if sessionDiag: env["LABWC_DEBUG_PROFILE"]
    elif preferences.diagnostics.enabled == gateTrue:
      case preferences.diagnostics.profile
      of diagGraphics: "wayland-graphics"
      of diagGtk: "gtk"
      of diagQt: "qt"
      of diagElectron: "electron"
      of diagXwayland: "xwayland"
      of diagFull: "full"
      else: "none"
    else: "none"
  if effectiveProfile notin ["", "none", "xwayland"]:
    for (key,value) in [("WAYLAND_DEBUG","client"),("LIBGL_DEBUG","verbose"),("MESA_DEBUG","1"),
        ("EGL_LOG_LEVEL","debug"),("__NV_GBM_TRACE_ENABLED","1"),("VK_LOADER_DEBUG","error,warn,info,driver")]:env[key]=value
    if effectiveProfile in ["full","qt"]:
      for (key,value) in [("QT_DEBUG_PLUGINS","1"),("QT_LOGGING_RULES","*.debug=true"),("QML_IMPORT_TRACE","1"),("QSG_INFO","1")]:env[key]=value
    if effectiveProfile in ["full","gtk"]:
      for (key,value) in [("GTK_DEBUG","interactive"),("G_MESSAGES_DEBUG","all"),("GDK_DEBUG","misc"),("GSK_DEBUG","renderer")]:env[key]=value
    if effectiveProfile in ["full","electron"]:
      env["ELECTRON_ENABLE_LOGGING"]="1";env["ELECTRON_ENABLE_STACK_DUMPING"]="1"
  if not sessionDiag:
    for key in ["LABWC_DEBUG_PROFILE","LABWC_DEBUG_SESSION","LABWC_DEBUG_DESKTOP_ID","LABWC_DEBUG_EXECUTABLE"]:env.del(key)
  if sessionDiag or diagPolicy.enabled:
    recordGpuSelection(account.runtime,env,(if useGpu: selection else: GpuSelection()),gpuRoots.dev,diagPolicy)
    recordFinalEnvironment(account.runtime,env,diagPolicy)
  var keys:seq[string]
  for key in env.keys:keys.add(key)
  keys.sort()
  for key in keys:
    if env[key].len>0:result.add(["--setenv",key,env[key]])

func torrentEnvironmentInput(name:string):bool =
  applicationEnvironmentInput(name) or name in
    ["LABWC_DEBUG_PROFILE","LABWC_DEBUG_SESSION","LABWC_DEBUG_DESKTOP_ID","LABWC_DEBUG_EXECUTABLE"]

proc decodeTorrentPlan(packet:openArray[string]; account:DesktopAccount):
    tuple[mode, policyRevision:string, environment:Table[string,string], prepared:seq[string]] =
  if packet.len<4 or packet[0]!="native-torrent-supervisor-v2" or
      packet[1] notin ["launch","intel","nvidia"] or
      not validPolicyRevision(packet[2]):reject()
  result.mode=packet[1]
  result.policyRevision=packet[2]
  let count=countField(packet[3],32)
  let first=4+2*count
  if packet.len<first or packet.len-first>64:reject()
  result.environment=initTable[string,string]()
  var total=0
  for i in 0..<count:
    let name=packet[4+2*i]
    let value=packet[5+2*i]
    if not torrentEnvironmentInput(name) or result.environment.hasKey(name) or value.len>16384 or
        validateUtf8(value) != -1 or '\0' in value:reject()
    total+=name.len+value.len+2
    if total>65535:reject()
    result.environment[name]=value
  discard baseApplicationEnvironment(account,result.environment)
  result.prepared= @packet[first..^1]
  discard materializeNamedSandbox("qbittorrent",result.mode,"dedicated-torrent",
    "qbittorrent","broker-isolated",@[torrentBinary] & result.prepared)

proc superviseDedicatedTorrent*(arguments:seq[string]):int =
  ## The manager-owned client alone imports torrent data and claims the
  ## storage lock. No desktop process acquires a network namespace or lease.
  if arguments.len<4 or arguments[0]!="--managed-session" or not arguments[1].startsWith("--requested-mode=") or
      not arguments[2].startsWith("--selected-mode=") or arguments[3]!="--":reject()
  let requested=arguments[1][17..^1]
  let mode=arguments[2][16..^1]
  if requested notin ["auto","launch","intel","nvidia"] or mode notin ["launch","intel","nvidia"] or
      (requested!="auto" and requested!=mode):reject()
  requireTorrentConfinement();requireManagedSession("qbittorrent")
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  let root="__INSTALLER_PATH_DIR_RUN__/media/" & account.name & "/bittorrent"
  let systemUid=systemOwnerUid(ownerAnchor)
  for executable in [torrentStorage,torrentDiscover,torrentCredential,bwrap,gate,torrentBinary]:
    if not trustedExecutable(executable,systemUid):reject()
  var signalFd = -1.cint
  var channel = -1.cint
  var lock = -1.cint
  var planFd = -1.cint
  var rights:WorkloadRights
  try:
    signalFd=cancellationFd()
    if signalFd<3 or torrentModePacket(requested,signalFd)!=mode:reject()
    let preferences=applicationPreferences(ownerAnchor,
      "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps","qbittorrent")
    if not validPolicyRevision(preferences.policyRevision):reject()
    let admitted=runQuietBounded(@[torrentCredential],managedEnvironment(),145000,signalFd)
    if admitted.kind!=childExited or admitted.status!=0:reject()
    let prepared=torrentStorageLock(root,arguments[4..^1],signalFd,lock)
    if lock<3:reject()
    var fields:seq[string]
    for name,value in envPairs():
      if torrentEnvironmentInput(name):fields.add([name,value])
    let packet = @["native-torrent-supervisor-v2",mode,preferences.policyRevision,$(fields.len div 2)] & fields & prepared
    discard decodeTorrentPlan(packet,account)
    planFd=createSealedArguments(packet)
    assertSessionOpen(account)
    let deadline=deadlineAfter(workloadClientHandoffTimeoutMs)
    channel=connectWorkload(deadline,@[signalFd])
    sendWorkloadUntil(channel,WorkloadFrame(operation:woQuery,identity:"qbittorrent"),[],deadline,[signalFd])
    let generation=awaitWorkload(channel,deadline,[signalFd])
    if generation.operation!=woGeneration or generation.identity!="qbittorrent" or
        generation.policyRevision!=preferences.policyRevision:reject()
    if torrentLockCurrent(lock,(root & "/.qbittorrent-profile/.launcher.lock").cstring)==0:reject()
    sendWorkloadUntil(channel,WorkloadFrame(operation:woTorrentLaunch,identity:"qbittorrent",
      generation:generation.generation,policyRevision:generation.policyRevision),
      [planFd,0.cint,1.cint,2.cint,lock],deadline,[signalFd])
    closeOwned(planFd)
    closeOwned(lock) # Broker now retains the exact locked open file description.
    while true:
      let bits=pollUntil([channel,signalFd],-1)
      if marked(bits,1):
        let signum=stopSignal(signalFd)
        if signum notin [int(SIGHUP),int(SIGINT),int(SIGTERM)]:reject()
        return 128+signum
      if not marked(bits,0):reject()
      var reply:WorkloadFrame
      let state=readWorkload(channel,reply,rights)
      if state == -2:continue
      if state!=1 or rights.count!=0 or reply.operation!=woExit:reject()
      return reply.status
  finally:
    closeWorkloadRights(rights)
    closeOwned(channel);closeOwned(signalFd);closeOwned(planFd);closeOwned(lock)

proc superviseBrokerTorrent*(planDescriptor,channelDescriptor,storageDescriptor:cint; generation:string):int =
  ## Only the broker-spawned dedicated owner can construct and release
  ## this sandbox. The same lock is retained by the root lifecycle owner.
  requireBrokerTorrentSession()
  if planDescriptor!=3 or channelDescriptor!=4 or storageDescriptor!=7 or
      not verifiedWorkloadChannel(channelDescriptor):reject()
  var planFd=planDescriptor
  var lock=storageDescriptor
  var owner=Owner(plan:SupervisorPlan(app:"qbittorrent",backend:"dedicated-torrent",networkId:"qbittorrent",
      brokerOwned:true,generationDigest:generation),
    signalFd: -1,parentFd:channelDescriptor,initFd: -1,namespaceFd: -1,sandbox:emptyChild())
  var info=[-1.cint,-1.cint];var blocked=[-1.cint,-1.cint];var auth=[-1.cint,-1.cint]
  var recipeFd = -1.cint
  var directory:ProxyDirectory
  var resolverCreated=false
  var graceful=false
  var clean=true
  let account=discoverDesktopAccount()
  let root="__INSTALLER_PATH_DIR_RUN__/media/" & account.name & "/bittorrent"
  let lockPath=root & "/.qbittorrent-profile/.launcher.lock"
  let systemUid=systemOwnerUid(ownerAnchor)
  try:
    if fcntl(lock,F_SETFD,FD_CLOEXEC)<0 or torrentLockCurrent(lock,lockPath.cstring)==0:reject()
    let packet=decodeTorrentPlan(parseArgumentBlock(readSealedArguments(planFd)),account)
    closeOwned(planFd)
    owner.plan.mode=packet.mode
    owner.signalFd=cancellationFd()
    if owner.signalFd<3:reject()
    assertSessionOpen(account)
    let receipt=awaitWorkload(owner.parentFd,deadlineAfter(15000),[owner.signalFd])
    if receipt.operation!=woPrepare or receipt.identity!="qbittorrent" or
        receipt.generation!=generation or receipt.policyRevision!=packet.policyRevision:reject()
    owner.plan.hostNetwork=receipt.topology=="host"
    owner.plan.online=receipt.topology!="isolated"
    owner.plan.brokerDns=receipt.dns
    let preferences=applicationPreferences(ownerAnchor,
      "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps","qbittorrent")
    if preferences.policyRevision != packet.policyRevision: reject()
    let profile=profileFor(scopeManaged,"qbittorrent")
    if admittedMode(preferences,profile,packet.mode)!=packet.mode or
        (owner.plan.online and preferences.networkDisabled()):reject()
    for executable in [bwrap,gate,torrentBinary]:
      if not trustedExecutable(executable,systemUid):reject()
    let resolver=workloadResolverContents(receipt.dns,receipt.topology,receipt.dnsMode)
    var path=account.runtime & "/labwc-qbittorrent-sandbox-XXXXXX"
    if namedProxyDirectory(addr path[0],account.uid,addr directory.device,addr directory.inode)!=0:reject()
    directory.path=path
    if torrentResolverCreate(path.cstring,resolver.cstring,csize_t(resolver.len),directory.device,directory.inode)!=0:reject()
    resolverCreated=true
    let gfx = preferences.effectiveGraphics(profile.defaultRenderer, supervisorModeEnum(packet.mode))
    var gpu = GpuSelection()
    if gfx.acceleration:
      try:
        gpu = discoverGpu(packet.mode,gpuRoots,systemUid)
      except ValueError:
        if not gfx.fallbackSoftware: raise
    if gfx.acceleration and not gpu.available and not gfx.fallbackSoftware and
        (packet.mode in ["intel","nvidia"] or gfx.explicitRenderer): reject()
    var vulkanIcd = ""
    if gpu.available and gfx.acceleration and gfx.vulkan:
      vulkanIcd = resolveVulkanIcd(gpuRoots, systemUid, gpu.vendor)
      if vulkanIcd.len == 0 and not gfx.fallbackSoftware: reject()
    var options=torrentRecipe(account,root,path & "/resolv.conf",gpu,packet.environment,
      owner.plan.hostNetwork,preferences,gfx,vulkanIcd)
    info=pipePair();blocked=pipePair();auth=pipePair()
    options.add(["--info-fd",$info[1],"--block-fd",$blocked[0],"--",gate,"--named-graceful",$auth[0],
      "qbittorrent",packet.mode,"dedicated-torrent","qbittorrent",networkFlag(owner.plan)])
    options.add(@[torrentBinary] & packet.prepared)
    recipeFd=createSealedArguments(options)
    validateNamedCommand(options,[bwrap],$account.uid,$account.gid,recipeFd,true,true)
    assertSessionOpen(account)
    if readPrivateFile(path & "/resolv.conf",16384)!=resolver:reject()
    verifyGpuSelection(gpu,gpuRoots,systemUid)
    discard owner.watch([],0,true)
    owner.sandbox=spawnOwned(@[gate,"--prepare-torrent-sandbox",$recipeFd,bwrap,$owner.parentFd],
      managedEnvironment(),@[recipeFd,info[1],blocked[0],auth[0],owner.parentFd],true)
    closeOwned(recipeFd);closeOwned(info[1]);closeOwned(blocked[0]);closeOwned(auth[0])
    let pid=owner.readSandboxPid(info[0])
    pinInit(procRoot,pid,owner.plan.online and not owner.plan.hostNetwork,owner.initFd,owner.namespaceFd,
      owner.plan.hostNetwork,retainNetwork=true)
    closeOwned(info[0])
    let deadline=deadlineAfter(15000)
    let cancel = @[owner.sandbox.monitor,owner.signalFd]
    sendWorkloadUntil(owner.parentFd,WorkloadFrame(operation:woAttach,generation:generation,
      policyRevision:packet.policyRevision),[owner.initFd,owner.namespaceFd],deadline,cancel)
    let ready=awaitWorkload(owner.parentFd,deadline,cancel)
    if ready.operation!=woReady or ready.generation!=generation or
        ready.policyRevision!=packet.policyRevision:reject()
    assertSessionOpen(account)
    if torrentLockCurrent(lock,lockPath.cstring)==0:reject()
    discard owner.watch([],0,true)
    authorize(blocked[1]);authorize(auth[1]);owner.authorized=true
    closeOwned(blocked[1]);closeOwned(auth[1])
    while true:discard owner.watch([],-1,false)
  except SupervisorExit as outcome:
    result=outcome.status;graceful=outcome.graceful
  except CleanupError:
    clean=false;result=1
  except CatchableError:
    result=1
    stderr.writeLine("native broker torrent session rejected")
  finally:
    let deadline=if owner.shutdownDeadline>0:owner.shutdownDeadline else:deadlineAfter(6000)
    if graceful and owner.authorized and owner.sandbox.pid>1:
      discard waitChild(owner.sandbox,deadline-2000)
    if not killPinned(owner.initFd):clean=false
    closeOwned(owner.initFd)
    if not retireChildUntil(owner.sandbox,deadline):clean=false
    closeOwned(owner.namespaceFd);closeOwned(recipeFd);closeOwned(planFd)
    for pair in [info,blocked,auth]:
      for fd in pair:
        if fd>=0:discard posix.close(fd)
    if resolverCreated and torrentResolverRemove(directory.path.cstring,directory.device,directory.inode)!=0:clean=false
    if not closeProxyDirectory(directory,account.uid):clean=false
    closeOwned(lock);closeOwned(owner.signalFd);closeOwned(owner.parentFd)
    if not clean:
      stderr.writeLine("native torrent session cleanup uncertain")
      result=1

proc torrentLauncherSelfTest*():bool =
  if torrentAlias(["--acceleration=intel","--","magnet:?xt=fixture"])[2..^1]!=
      @["--action=IntelAccelerated","--","magnet:?xt=fixture"]:return false
  let good = @[torrentBinary,"magnet:?xt=fixture",
    "__INSTALLER_PATH_DIR_HOME__/user/imports/" & repeat('a',64) & ".torrent"]
  for topology in ["broker-host","broker-private","broker-isolated"]:
    if materializeNamedSandbox("qbittorrent","launch","dedicated-torrent","qbittorrent",topology,good)!=good:return false
  for badArgument in ["--help","file:///tmp/fixture.torrent",
      "__INSTALLER_PATH_DIR_HOME__/user/imports/../fixture.torrent","magnet:?","https://"]:
    var rejected=false
    try:discard materializeNamedSandbox("qbittorrent","launch","dedicated-torrent","qbittorrent",
      "broker-private",@[torrentBinary,badArgument])
    except ValueError:rejected=true
    if not rejected:return false
  for bad in ["online","offline","transparent"]:
    var rejected=false
    try:discard materializeNamedSandbox("qbittorrent","launch","dedicated-torrent","qbittorrent",bad,@[torrentBinary])
    except ValueError:rejected=true
    if not rejected:return false
  true
