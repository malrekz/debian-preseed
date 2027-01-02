## Native named sandbox owner. The admitted launcher supplies application
## arguments and environment, never mount data or D-Bus permissions. This owner alone
## starts Bubblewrap, pins the private PID/network namespace, authorizes
## payload execution, owns the network lease and required filtered proxies.
import std/[json, posix, strutils, tables]
import native_child_process, native_deadlines, native_sandbox_process
import native_serialization, native_sandbox_command, native_trusted_paths
import native_dbus_lifecycle
import native_session_account, native_app_capabilities, native_app_plan, native_app_preferences
import managed_network_workload_ipc
when defined(configuredSupervisor):
  import std/os
  import native_configured_scope
else:
  import std/[algorithm, os, sets]
  import native_dbus_proxy, native_descriptors, native_resolver, native_persistent_resources
  import native_gpu_selection, native_sandbox_admission, native_diagnostic_records
  import native_private_display, native_document_portal
  when defined(webappEnabled):
    import native_webapp_supervisor
    export native_webapp_supervisor

const
  bwrap = "__INSTALLER_PATH_DIR_USR__/bin/bwrap"
  aaExec = "__INSTALLER_PATH_DIR_USR__/bin/aa-exec"
  gate = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"
  procRoot = "__INSTALLER_PATH_DIR_PROC__"
  ownerAnchor = "__INSTALLER_PATH_DIR_USR__"

when not defined(configuredSupervisor):
  const
    proxyLauncher = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-dbus-proxy-start"
    proxyBinary = "__INSTALLER_PATH_DIR_USR__/bin/xdg-dbus-proxy"
    runtimeRoot = "__INSTALLER_PATH_DIR_RUN_USER__"
    systemBus = "__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket"
    gpuRoots = GpuRoots(dev: "__INSTALLER_PATH_DIR_DEV__", sys: "__INSTALLER_PATH_DIR_SYS__",
      procfs: "__INSTALLER_PATH_DIR_PROC__", egl: "__INSTALLER_PATH_DIR_USR_SHARE__/glvnd/egl_vendor.d",
      vulkanIcd: "__INSTALLER_PATH_DIR_USR_SHARE__/vulkan/icd.d")

type
  SupervisorPlan* = object
    app*, mode*, backend*, policyRevision*, networkId*, chdir*, hostname*: string
    online*, hostNetwork*, transparent*: bool
    brokerOwned*:bool
    brokerDns,brokerDnsMode:string
    generationDigest*: string
    prefix*, mounts*, environment*, payload*: seq[string]
    proxies*: seq[ProxySpec]
    when defined(configuredSupervisor):
      configured*: ConfiguredPlan
    elif defined(webappEnabled):
      isWebApp*: bool
      webapp*: WebAppPlan
  Owner = object
    plan: SupervisorPlan
    parentFd, signalFd, initFd, namespaceFd: cint
    sandbox: OwnedChild
    proxies: seq[OwnedProxy]
    pollFds: seq[cint]
    authorized: bool
    shutdownDeadline: int64
  SupervisorExit = object of CatchableError
    status: int
    graceful: bool

proc reject(reason = "native named supervisor plan rejected") {.noreturn.} =
  raise newException(ValueError, reason)

proc countField(value: string; maximum: int): int =
  if value.len == 0 or value.len > 4 or (value.len > 1 and value[0]=='0'): reject()
  for ch in value:
    if ch notin {'0'..'9'}: reject()
    result = result*10 + ord(ch)-ord('0')
  if result > maximum: reject()

proc safePath(value: string): bool =
  if value.len < 2 or value.len > 4096 or value[0] != '/': return false
  for ch in value:
    if ord(ch)<32 or ord(ch)==127: return false
  for part in value[1..^1].split('/'):
    if part in ["", ".", ".."]: return false
  true

proc parseSupervisorPlan*(packet: openArray[string]): SupervisorPlan =
  if packet.len < 9 or packet[0] != "named-supervisor-v7": reject()
  when not defined(configuredSupervisor) and defined(webappEnabled):
    if packet[1] == "webapp":
      let wp = parseWebAppSupervisorPlan(packet)
      result.isWebApp = true
      result.webapp = wp
      result.app = "webapp"
      result.mode = wp.gpuMode
      result.backend = wp.profileMode
      result.policyRevision = wp.policyRevision
      result.networkId = "webapp"
      return
  result.app = packet[1]
  result.mode = packet[2]
  result.backend = packet[3]
  result.policyRevision = packet[4]
  if not validPolicyRevision(result.policyRevision): reject()
  let profile=profileFor(scopeManaged,result.app)
  case result.backend
  of "persistent":
    if profile.normalBackend!=backendPersistent or result.mode notin ["launch","intel","nvidia"]:reject()
    result.networkId=profile.id
  of "privacy":
    if not profile.purePrivacy or profile.normalBackend==backendRam or result.mode!="pure-privacy":reject()
    result.networkId=profile.id
  of "ram":
    if profile.normalBackend!=backendRam or result.mode notin ["launch","intel","nvidia","pure-privacy"] or
        (result.mode=="pure-privacy" and not profile.purePrivacy):reject()
    result.networkId=profile.id
  of "temporary":
    if result.mode notin ["launch","intel"]:reject()
    result.networkId=profile.id
  of "direct":
    if profile.normalBackend!=backendDirect or profile.id notin ["agenda","calix"] or
        result.mode notin ["launch","intel","nvidia"]:reject()
    result.networkId=profile.id
  else:reject()
  if result.networkId.len==0 or result.networkId in ["podman","codex"]:reject()
  # The sealed request no longer supplies network state or synthetic hostname.
  result.chdir = packet[5]
  let envCount = countField(packet[6],1024)
  const envStart = 7
  let payloadStart=envStart+envCount*2
  if payloadStart+1>=packet.len:reject()
  result.prefix = if result.backend=="temporary" and result.app!="chatgpt":
                    @[aaExec,"--profile=labwc-app//temporary-bwrap","--",bwrap]
                  elif result.app == "code": @[aaExec, "--profile=labwc-app//code-bwrap", "--", bwrap]
                  elif result.app == "tor-browser": @[aaExec, "--profile=labwc-app//tor-bwrap", "--", bwrap]
                  else: @[bwrap]
  result.environment=packet[envStart..<payloadStart]
  let fields=environmentFields(result.environment)
  for name in fields.keys:
    if name.startsWith("DBUS_") or inheritedNetworkProxy(name):reject()
  result.payload=packet[payloadStart..^1]
  if result.payload[1]!="--":reject()
  let candidates=if result.mode=="pure-privacy":profile.privacyCandidates else:profile.candidates
  let executable=if result.mode=="pure-privacy":profile.privacyExecutable else:profile.executable
  if result.payload[0]!=executable and result.payload[0] notin candidates:reject()
  if result.chdir!="/" and not safePath(result.chdir):reject()
  if result.backend in ["privacy","ram"] and result.chdir!=privateHome:reject()

proc networkFlag(plan: SupervisorPlan): string =
  if plan.brokerOwned:
    if plan.hostNetwork: return "broker-host"
    return (if plan.online: "broker-private" else: "broker-isolated")
  if not plan.online and not plan.hostNetwork:
    return "local-isolated"
  reject("online or host network requires broker ownership")

proc sandboxArguments*(plan: SupervisorPlan; uid, gid: string;
                       info, blockRead, gateRead, packetFd: cint): seq[string] =
  let networkMode = networkFlag(plan)
  result = buildNamedMounts(plan.mounts, uid, gid, plan.chdir, plan.hostname, plan.hostNetwork, plan.brokerOwned) &
    namedEnvironmentArguments(plan.environment) & @["--info-fd", $info, "--block-fd", $blockRead,
    "--", gate, "--named-graceful", $gateRead, plan.app, plan.mode, plan.backend,
    plan.networkId, networkMode] & plan.payload
  validateNamedCommand(result, plan.prefix, uid, gid, packetFd,plan.brokerOwned)

when not defined(configuredSupervisor):
  proc proxyPaths(uid: uint32): ProxyPaths =
    ProxyPaths(binary: proxyBinary, ownerAnchor: ownerAnchor,
      sessionSocket: runtimeRoot & "/" & $uid & "/bus",
      systemSocket: systemBus, managedPath: managedPath)

  type
    BusRequirement = enum busDisabled, busOptional, busRequired
    NamedProxyPolicy = object
      session, system: BusRequirement
      sessionRules, systemRules: seq[string]
    ProxyDirectory = object
      path: string
      device, inode: uint64

  proc namedProxyPolicy(profile: AppProfile; backend, mode: string): NamedProxyPolicy =
    ## This is executable policy, not a caller-provided D-Bus rule list.
    ## Preserve the previous named policy, including Tor's empty session filter.
    case backend
    of "ram":
      if profile.id != "tor-browser": reject("ram backend reserved for tor-browser")
      result.session = busRequired
      if mode != "pure-privacy":
        if mode notin ["launch", "intel", "nvidia"]: reject("invalid ram launch mode")
        result.system = busOptional
        result.systemRules = readOnlyUPowerRules()
    of "privacy":
      if not profile.purePrivacy or profile.id == "tor-browser" or mode != "pure-privacy":
        reject("invalid privacy proxy policy")
      result.session = busOptional
      result.sessionRules = portalRules()
    of "persistent":
      if profile.normalBackend != backendPersistent or mode notin ["launch", "intel", "nvidia"]:
        reject("invalid persistent proxy policy")
      result.session = busRequired
      result.system = busOptional
      result.sessionRules = portalRules()
      result.sessionRules.add("--talk=org.freedesktop.secrets")
      if profile.id != "chatgpt": result.sessionRules.add("--talk=org.kde.StatusNotifierWatcher")
      # MPRIS names are app-specific. Electron tray ownership is limited to
      # the one PID-2 item inside its private PID namespace.
      case profile.id
      of "vivaldi": result.sessionRules.add("--own=org.mpris.MediaPlayer2.vivaldi.*")
      of "bitwarden", "tutanota": result.sessionRules.add("--own=org.freedesktop.StatusNotifierItem-2-1")
      of "spotify": result.sessionRules.add("--own=org.mpris.MediaPlayer2.spotify")
      else: discard
      if profile.id == "code":
        # Delay-inhibitor acquisition and the two matching lifecycle signals,
        # not general login1 control.
        result.systemRules.add(loginInhibitorRules())
      result.systemRules.add("--talk=org.freedesktop.UPower")
    else: reject()

  {.emit: """
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <sys/stat.h>
#include <unistd.h>
static int named_bus_status(const char *path,unsigned uid,int single) {
    struct stat s;
    if(lstat(path,&s))return errno==ENOENT?0:-1;
    return S_ISSOCK(s.st_mode)&&s.st_uid==uid&&(!single||s.st_nlink==1)?1:-1;
}
static int named_proxy_directory(char *path,unsigned uid,uint64_t *dev,uint64_t *ino) {
    struct stat s;
    if(!mkdtemp(path))return -1;
    if(lstat(path,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=uid||(s.st_mode&07777)!=0700) {
        rmdir(path);return -1;
    }
    *dev=s.st_dev;*ino=s.st_ino;return 0;
}
static int named_proxy_directory_close(const char *path,unsigned uid,uint64_t dev,uint64_t ino) {
    struct stat s;
    if(lstat(path,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=uid||s.st_dev!=dev||s.st_ino!=ino)return -1;
    return rmdir(path); /* empty only; never recursively delete */
}
""".}
  proc namedBusStatus(path:cstring; uid:uint32; single:cint):cint
    {.importc:"named_bus_status",nodecl.}
  proc namedProxyDirectory(path:pointer; uid:uint32; device,inode:ptr uint64):cint
    {.importc:"named_proxy_directory",nodecl.}
  proc closeProxyDirectoryRaw(path:cstring; uid:uint32; device,inode:uint64):cint
    {.importc:"named_proxy_directory_close",nodecl.}

  proc availableBus(path:string; uid:uint32; requirement:BusRequirement; single:cint):bool =
    if requirement == busDisabled: return false
    let status=namedBusStatus(path.cstring,uid,single)
    if status < 0:
      reject("unsafe D-Bus socket: " & path)
    if status == 0 and requirement == busRequired:
      stderr.writeLine("labwc-app: error: required D-Bus socket missing: " & path &
        " (ensure $XDG_RUNTIME_DIR/bus is active)")
      reject("missing required D-Bus socket: " & path)
    status == 1

  proc coversBus(path,target:string):bool =
    path==target or path=="/" or target.startsWith(path & "/")

  proc rejectCallerBusMounts(plan:SupervisorPlan; paths:ProxyPaths) =
    let fields=environmentFields(plan.environment)
    for name in fields.keys:
      if name.startsWith("DBUS_"): reject()
    if plan.proxies.len!=0: reject()
    var i=0
    while i<plan.mounts.len:
      case plan.mounts[i]
      of "--bind","--bind-try","--ro-bind","--ro-bind-try","--dev-bind","--dev-bind-try":
        if i+2>=plan.mounts.len: reject()
        for operand in plan.mounts[i+1..i+2]:
          for socket in [paths.sessionSocket,paths.systemSocket]:
            if coversBus(operand,socket): reject()
        inc i,3
      of "--chmod":
        if i+2>=plan.mounts.len: reject()
        inc i,3
      of "--dir","--tmpfs":
        if i+1>=plan.mounts.len: reject()
        inc i,2
      else: reject()

  proc namedProxyAllowed(profile: AppProfile; backend, mode: string): set[DbusPermission] =
    case backend
    of "ram":
      if mode == "pure-privacy": result = {}
      else: result = {dbusPortals, dbusNotifications, dbusUPower}
    of "privacy":
      result = {dbusPortals, dbusNotifications}
    of "persistent":
      result = {dbusPortals, dbusNotifications, dbusSecrets, dbusStatusNotifier, dbusUPower}
      if hasReviewedMpris(profile.id): result.incl(dbusMediaPlayer)
      if profile.id == "code": result.incl(dbusLoginInhibitor)
    else: result = {}

  proc prepareNamedProxies(plan:var SupervisorPlan; profile:AppProfile;
                           account:DesktopAccount; directory:var ProxyDirectory; systemUid:uint32;
                           preferences: ApplicationPreferences) =
    let paths=proxyPaths(account.uid)
    rejectCallerBusMounts(plan,paths)
    var policy=namedProxyPolicy(profile,plan.backend,plan.mode)
    let allowed=namedProxyAllowed(profile,plan.backend,plan.mode)
    policy.sessionRules=configuredDbusRules(policy.sessionRules,preferences,profile.id,false,allowed)
    policy.systemRules=configuredDbusRules(policy.systemRules,preferences,profile.id,true,allowed)
    if policy.session != busDisabled and (preferences.enabledDbus * sessionPermissions * allowed) != {}:
      policy.session=busRequired
    if policy.system != busDisabled and (preferences.enabledDbus * systemPermissions * allowed) != {}:
      policy.system=busRequired
    if policy.systemRules.len == 0:
      policy.system = busDisabled
    if plan.backend == "persistent" and policy.sessionRules.len == 0:
      policy.session = busDisabled
    let session=availableBus(paths.sessionSocket,account.uid,policy.session,0)
    let systemAvailable=availableBus(paths.systemSocket,0,policy.system,1)
    if not session and not systemAvailable: return
    if not trustedExecutable(proxyLauncher,systemUid): reject()
    # Allocate under the admitted account runtime, never the caller's scratch.
    let kind=if plan.backend=="persistent":"sandbox" else:"privacy"
    var path=account.runtime & "/labwc-" & profile.id & "-" & kind & "-XXXXXX"
    if path.len+1+"session-bus".len>107: reject()
    if namedProxyDirectory(addr path[0],account.uid,addr directory.device,addr directory.inode)!=0: reject()
    directory.path=path
    if session:
      plan.proxies.add(ProxySpec(root:path,name:"session-bus",address:"unix:path=" & paths.sessionSocket,rules:policy.sessionRules))
      plan.mounts.add(["--bind",path & "/session-bus",paths.sessionSocket])
      plan.environment.add(["DBUS_SESSION_BUS_ADDRESS","unix:path=" & paths.sessionSocket])
    if systemAvailable:
      plan.proxies.add(ProxySpec(root:path,name:"system-bus",address:"unix:path=" & paths.systemSocket,rules:policy.systemRules))
      plan.mounts.add(["--dir","__INSTALLER_PATH_DIR_RUN__","--dir","__INSTALLER_PATH_DIR_RUN__/dbus",
        "--bind",path & "/system-bus",paths.systemSocket])
      plan.environment.add(["DBUS_SYSTEM_BUS_ADDRESS","unix:path=" & paths.systemSocket])

  proc closeProxyDirectory(directory:ProxyDirectory; uid:uint32):bool =
    directory.path.len==0 or closeProxyDirectoryRaw(directory.path.cstring,uid,directory.device,directory.inode)==0

  proc validateProxyMounts(plan: SupervisorPlan; uid: uint32; waylandSocket: string) =
    # The command grammar has already been validated. Inspect only actual
    # bind operands, never an environment value that resembles an option.
    let paths = proxyPaths(uid)
    var found = initHashSet[string]()
    var displayFound = false
    var index = 0
    while index < plan.mounts.len:
      let option = plan.mounts[index]
      case option
      of "--bind", "--bind-try", "--ro-bind", "--ro-bind-try", "--dev-bind", "--dev-bind-try":
        let source = plan.mounts[index+1]
        let destination = plan.mounts[index+2]
        for socket in [paths.sessionSocket, paths.systemSocket]:
          if coversBus(source,socket): reject()
          if destination != socket and coversBus(destination,socket): reject()
        if source==waylandSocket or destination==waylandSocket:
          if displayFound or option!="--bind" or source!=waylandSocket or destination!=waylandSocket:reject()
          displayFound=true
        for proxy in plan.proxies:
          if source == endpoint(proxy):
            let expected = if proxy.name == "system-bus": paths.systemSocket else: paths.sessionSocket
            if option!="--bind" or destination!=expected or proxy.name in found: reject()
            found.incl(proxy.name)
        # No other bind may overwrite a proxy's fixed destination.
        if destination in [paths.sessionSocket, paths.systemSocket]:
          var matched = false
          for proxy in plan.proxies:
            let expected = if proxy.name == "system-bus": paths.systemSocket else: paths.sessionSocket
            if destination == expected and source == endpoint(proxy): matched = true
          if not matched: reject()
        inc index, 3
      of "--chmod": inc index, 3
      of "--dir", "--tmpfs": inc index, 2
      else: reject()
    if found.len != plan.proxies.len or not displayFound: reject()
    # A bus address must correspond to an admitted filtered endpoint, never
    # merely an inherited environment value from the desktop session.
    var buses = initHashSet[string]()
    for index in countup(0, plan.environment.len-2, 2):
      let key = plan.environment[index]
      if key notin ["DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS"]:
        if key.startsWith("DBUS_"): reject()
        continue
      let name = if key == "DBUS_SESSION_BUS_ADDRESS": "session-bus" else: "system-bus"
      let path = if name == "session-bus": paths.sessionSocket else: paths.systemSocket
      if name notin found or plan.environment[index+1] != "unix:path=" & path: reject()
      buses.incl(name)
    if buses != found: reject()

proc exitWith(status: int; graceful=false) {.noreturn.} =
  var failure = newException(SupervisorExit, "managed sandbox lifecycle ended")
  failure.status = status
  failure.graceful = graceful
  raise failure

proc shutdownBudget(app: string; timeoutStopSec = 0): int =
  # The ChatGPT capture owner escalates at 5s; ordinary log capture at
  # 15s. Reserve margin inside both and the 20s systemd stop window, honoring
  # tighter configured transient.timeout_stop_sec without exceeding the cap.
  let hardCap = if app == "chatgpt": 4000 else: 12000
  if timeoutStopSec > 0:
    min(hardCap, timeoutStopSec * 1000)
  else:
    hardCap

proc watch(owner: var Owner; extra: openArray[cint]; deadline: int64;
           startup: bool): uint64 =
  owner.pollFds.setLen(0)
  owner.pollFds.add(owner.sandbox.monitor)
  var parentIdx = -1
  if owner.parentFd >= 3:
    parentIdx = owner.pollFds.len
    owner.pollFds.add(owner.parentFd)
  let sigIdx = owner.pollFds.len
  owner.pollFds.add(owner.signalFd)
  let proxyStart = owner.pollFds.len
  for proxy in owner.proxies:
    owner.pollFds.add(proxy.child.monitor)
    if proxy.ready: owner.pollFds.add(proxy.lifecycle)
  let offset = owner.pollFds.len
  owner.pollFds.add(extra)
  var bits: uint64
  try: bits = pollUntil(owner.pollFds, deadline)
  except IOError: exitWith(1)
  # Preserve an observed payload result ahead of concurrent infrastructure
  # shutdown. Startup exit is never equivalent to readiness.
  if marked(bits, 0):
    let status = reapChild(owner.sandbox)
    if status < 0 or startup: reject("sandbox exited before readiness")
    exitWith(status)
  if parentIdx >= 0 and marked(bits, parentIdx):
    owner.shutdownDeadline = deadlineAfter(min(4000, shutdownBudget(owner.plan.app)))
    exitWith(1)
  if marked(bits, sigIdx):
    owner.shutdownDeadline = deadlineAfter(shutdownBudget(owner.plan.app))
    let signum = stopSignal(owner.signalFd)
    if signum notin [int(SIGHUP),int(SIGINT),int(SIGTERM)]: reject("unexpected stop signal")
    exitWith(128+signum, owner.authorized and not defined(configuredSupervisor))
  for index in proxyStart..<offset:
    if marked(bits, index):
      stderr.writeLine("managed sandbox required filtered proxy ended")
      exitWith(1)
  bits shr offset

when not defined(configuredSupervisor):
  proc startProxies(owner: var Owner; uid: uint32) =
    if owner.plan.proxies.len == 0: return
    let paths = proxyPaths(uid)
    let deadline = deadlineAfter(5000)
    for spec in owner.plan.proxies:
      owner.proxies.add(startOwnedProxy(spec, paths, proxyLauncher, managedEnvironment()))
    var pending = newSeqOfCap[cint](owner.proxies.len)
    var positions = newSeqOfCap[int](owner.proxies.len)
    while true:
      pending.setLen(0)
      positions.setLen(0)
      for index, proxy in owner.proxies:
        if not proxy.ready:
          pending.add(proxy.lifecycle)
          positions.add(index)
      if pending.len == 0: break
      let bits = owner.watch(pending, deadline, true)
      if bits == 0: raise newException(IOError, "filtered proxy readiness deadline expired")
      for index, position in positions:
        if marked(bits,index): admitReadiness(owner.proxies[position],uid)

when not defined(configuredSupervisor):
  proc prepareDocumentPortal(owner:var Owner; profile:AppProfile; account:DesktopAccount; systemUid:uint32): bool =
    if owner.plan.backend!="persistent":return false
    var available=false
    try:
      available=activateDocumentPortal(account,false,systemUid,owner.signalFd,owner.parentFd)
    except PortalInterrupted:
      discard owner.watch([],0,true)
      reject("document portal activation interrupted")
    if available and profile.browserProxy:
      var found=false
      for index in countup(0,owner.plan.environment.len-2,2):
        if owner.plan.environment[index]=="GTK_USE_PORTAL":
          owner.plan.environment[index+1]="1"
          found=true
          break
      if not found:
        owner.plan.environment.add(["GTK_USE_PORTAL","1"])
    available

proc readSandboxPid(owner: var Owner; fd: cint): cint =
  let deadline = deadlineAfter(15000)
  var payload = newStringOfCap(512)
  while true:
    if owner.watch([fd], deadline, true) == 0:
      raise newException(IOError, "Bubblewrap readiness deadline expired")
    if appendChunk(fd, payload, min(4096, 16385-payload.len)) == 0: break
    if payload.len > 16384: reject()
  let record = parseManagedJson(payload, 16384)
  if record.kind != JObject or not record.hasKey("child-pid") or record["child-pid"].kind != JInt: reject()
  let pid = record["child-pid"].getBiggestInt()
  if pid <= 1 or pid > int64(high(cint)): reject()
  cint(pid)

const namedProxySession="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-proxy-session"

when not defined(configuredSupervisor):
  proc decimalSuffix(value, prefix: string; maximum: int): bool =
    if not value.startsWith(prefix) or value.len <= prefix.len or
        value.len-prefix.len > maximum: return false
    for ch in value[prefix.len..^1]:
      if ch notin {'0'..'9'}: return false
    true

  proc projectDeviceMounts(mounts: openArray[string]; profile: AppProfile;
                          backend: string; preferences: ApplicationPreferences;
                          nativePeripherals = true): seq[string] =
    ## GPU and peripheral operations are exclusively produced by the native
    ## owner. Lua can remove, never add, a peripheral grant.
    ## Keep complete mount operations intact and reject device aliases.
    const dev = "__INSTALLER_PATH_DIR_DEV__"
    let prefix = dev & "/"
    var i = 0
    var destinations = initHashSet[string]()
    while i < mounts.len:
      let option = mounts[i]
      let width = case option
        of "--dir","--tmpfs": 2
        of "--chmod","--bind","--bind-try","--ro-bind","--ro-bind-try",
           "--dev-bind","--dev-bind-try": 3
        else: reject()
      if i + width > mounts.len: reject()
      var remove = false
      if option in ["--bind","--bind-try","--ro-bind","--ro-bind-try","--dev-bind","--dev-bind-try"]:
        let source = mounts[i+1]
        let destination = mounts[i+2]
        let device = source == dev or destination == dev or
          source.startsWith(prefix) or destination.startsWith(prefix)
        if device or option in ["--dev-bind","--dev-bind-try"]:
          if not nativePeripherals or source != destination or
              not source.startsWith(prefix) or source in destinations: reject()
          destinations.incl(source)
          let leaf = source[prefix.len..^1]
          if decimalSuffix(leaf,"dri/card",3):
            if option != "--ro-bind": reject()
            remove = preferences.resources[resGpuDevices] == gateFalse or
                     preferences.graphics.acceleration == gateFalse
          elif decimalSuffix(leaf,"dri/renderD",6):
            if option notin ["--ro-bind","--dev-bind"]: reject()
            remove = preferences.resources[resGpuDevices] == gateFalse or
                     preferences.graphics.acceleration == gateFalse
          elif leaf == "nvidiactl" or decimalSuffix(leaf,"nvidia",3):
            if option != "--dev-bind": reject()
            remove = preferences.resources[resGpuDevices] == gateFalse or
                     preferences.graphics.acceleration == gateFalse
          else:
            if not nativePeripherals or backend != "persistent" or option != "--dev-bind": reject()
            if decimalSuffix(leaf,"video",6) or decimalSuffix(leaf,"media",6) or
                decimalSuffix(leaf,"v4l-subdev",6):
              if needCamera notin profile.needs: reject()
              remove = preferences.resources[resCamera] == gateFalse
            elif leaf == "bus/usb":
              if needUsbHotplug notin profile.needs or needUsb notin profile.needs: reject()
              remove = preferences.resources[resUsb] == gateFalse or
                       preferences.resources[resUsbHotplug] == gateFalse
            elif leaf == "hidraw":
              if needUsbHotplug notin profile.needs or needHidraw notin profile.needs: reject()
              remove = preferences.resources[resHidraw] == gateFalse or
                       preferences.resources[resUsbHotplug] == gateFalse
            elif leaf.startsWith("bus/usb/"):
              let parts = leaf.split('/')
              if parts.len != 4 or parts[2].len != 3 or parts[3].len != 3 or
                  not decimalSuffix(parts[2],"",3) or not decimalSuffix(parts[3],"",3) or
                  needUsb notin profile.needs: reject()
              remove = preferences.resources[resUsb] == gateFalse
            elif decimalSuffix(leaf,"hidraw",6):
              if needHidraw notin profile.needs: reject()
              remove = preferences.resources[resHidraw] == gateFalse
            elif leaf == "uinput" or decimalSuffix(leaf,"input/event",6) or
                decimalSuffix(leaf,"input/js",6):
              if needGameDevices notin profile.needs: reject()
              remove = preferences.resources[resGameDevices] == gateFalse
            else:
              reject()
      if not remove: result.add(mounts[i..<i+width])
      inc i,width

  proc supervisorModeEnum(mode: string): LaunchMode =
    case mode
    of "launch": modeLaunch
    of "intel": modeIntel
    of "nvidia": modeNvidia
    of "pure-privacy": modePurePrivacy
    else: reject()

  proc setEnvField(env: var seq[string]; key, value: string) =
    for i in countup(0, env.len - 2, 2):
      if env[i] == key:
        env[i+1] = value
        return
    env.add([key, value])

  proc prepareGraphics(plan: var SupervisorPlan; selection: GpuSelection;
                       preferences = ApplicationPreferences();
                       defaultRenderer = "opengl") =
    let fields = environmentFields(plan.environment)
    if fields.hasKey("MOZ_DRM_DEVICE") or fields.hasKey("NVD_DRM_DEVICE"): reject()
    let qtFlags = fields.getOrDefault("QTWEBENGINE_CHROMIUM_FLAGS")
    if "render-node-override" in qtFlags or "hardware-video-device-path" in qtFlags: reject()
    var gfx = preferences.effectiveGraphics(defaultRenderer, supervisorModeEnum(plan.mode))
    if gfx.acceleration and not selection.available:
      if not gfx.fallbackSoftware and (plan.mode in ["intel", "nvidia"] or gfx.explicitRenderer):
        reject()
      gfx.acceleration = false
      gfx.opengl = false
      gfx.vulkan = false
      gfx.renderer = if defaultRenderer == "cairo": "cairo" else: "software"
      gfx.videoDecode = false
      gfx.videoEncode = false
      gfx.webgpu = false
    var vulkanIcd = ""
    if selection.available and gfx.acceleration:
      vulkanIcd = resolveVulkanIcd(gpuRoots, 0, selection.vendor)
      if gfx.vulkan and vulkanIcd.len == 0:
        if not gfx.fallbackSoftware:
          reject()
        gfx.acceleration = false
        gfx.opengl = false
        gfx.vulkan = false
        gfx.renderer = if defaultRenderer == "cairo": "cairo" else: "software"
        gfx.videoDecode = false
        gfx.videoEncode = false
        gfx.webgpu = false
    let useGpu = selection.available and gfx.acceleration and
                 gfx.renderer notin ["software", "cairo"] and (gfx.opengl or gfx.vulkan)
    let renderer = if useGpu: gpuRoots.dev / selection.node else: ""
    if plan.backend=="temporary":
      discard materializeUnleased(plan.app,plan.mode,"temporary",plan.payload,true,gfx)
    else:
      plan.payload = prepareNamedRendererArguments(plan.app, plan.mode, plan.backend,
        plan.networkId, networkFlag(plan), plan.payload, renderer)
    var environment = newSeqOfCap[string](plan.environment.len + 16)
    for i in countup(0, plan.environment.len - 2, 2):
      let name = plan.environment[i]
      if name in gpuSelectorNames: continue
      if name == "LABWC_GRAPHICS_POLICY": continue
      var value = plan.environment[i+1]
      if name == "QTWEBENGINE_CHROMIUM_FLAGS":
        if useGpu:
          value = "--render-node-override=" & renderer & " --hardware-video-device-path=" &
            renderer & (if value.len > 0: " " & value else: "")
        elif not gfx.acceleration or gfx.renderer in ["software", "cairo"]:
          value = "--ozone-platform=wayland --disable-gpu --disable-vulkan " &
            "--disable-features=Vulkan,DefaultANGLEVulkan,VulkanFromANGLE,ForceEnableWebGpuInterop"
      environment.add([name, value])
    if useGpu:
      for name, value in gpuEnvironment(selection, gpuRoots.dev, gpuRoots.egl,
          vulkan = gfx.vulkan, vulkanIcd = vulkanIcd):
        if not gfx.videoDecode and name in ["LIBVA_DRIVER_NAME", "NVD_BACKEND"]: continue
        environment.add([name, value.getStr()])
      if gfx.vulkan:
        setEnvField(environment, "GSK_RENDERER", "vulkan")
        setEnvField(environment, "QSG_RHI_BACKEND", "vulkan")
        setEnvField(environment, "SDL_RENDER_DRIVER", "vulkan")
      else:
        setEnvField(environment, "GSK_RENDERER", "gl")
        setEnvField(environment, "GDK_DISABLE", "vulkan")
        setEnvField(environment, "QSG_RHI_BACKEND", "opengl")
        setEnvField(environment, "SDL_RENDER_DRIVER", "opengl")
      plan.mounts.add(gpuMountArguments(selection, gpuRoots.dev))
    elif plan.mode != "pure-privacy" and (not gfx.acceleration or gfx.renderer in ["software", "cairo"]):
      setEnvField(environment, "LIBGL_ALWAYS_SOFTWARE", "1")
      setEnvField(environment, "MOZ_WEBRENDER_SOFTWARE", "1")
      if gfx.renderer == "cairo":
        setEnvField(environment, "GSK_RENDERER", "cairo")
        setEnvField(environment, "GDK_DISABLE", "vulkan,gl,egl")
      else:
        setEnvField(environment, "GSK_RENDERER", "cairo")
        setEnvField(environment, "GDK_DISABLE", "vulkan,gl,egl")
        setEnvField(environment, "QT_OPENGL", "software")
        setEnvField(environment, "QT_QUICK_BACKEND", "software")
        setEnvField(environment, "SDL_RENDER_DRIVER", "software")
    setEnvField(environment, "LABWC_GRAPHICS_POLICY", encodeGraphicsPolicy(gfx))
    plan.environment = environment

  proc temporaryDataDirectory(path:string; uid:uint32; media=false; writable=true):bool =
    var info:Stat
    if lstat(path.cstring,info)!=0 or not S_ISDIR(info.st_mode) or
        (uint32(info.st_uid)!=uid and not (media and info.st_uid==0)) or
        (media and (info.st_mode and Mode(0o022))!=0):return false
    access(path.cstring,(if media or not writable:R_OK or X_OK else:R_OK or W_OK or X_OK))==0

  proc documentPortalAllowed(preferences: ApplicationPreferences): bool =
    (dbusPortals notin preferences.restrictedDbus) and
      (preferences.portalServices[portalDocuments] != gateFalse) and
      (preferences.storage.documentPortal != gateFalse)

  proc temporaryBrowserTransfers(owner:var Owner; account:DesktopAccount; systemOwner:uint32;
                                 preferences:ApplicationPreferences):TemporaryBrowserResources =
    if not temporaryBrowser(owner.plan.app):return
    result.home=account.home
    for name in temporaryBrowserDataDirs:
      if name == "Workspace" and preferences.storage.integration.workspace == mountDeny: continue
      if preferences.storage.homeMounts.hasKey(name):
        if preferences.storage.homeMounts[name] == mountDeny: continue
      elif preferences.storage.homeMountsExplicit:
        continue
      let writable = not (preferences.storage.homeMounts.hasKey(name) and
                          preferences.storage.homeMounts[name] == mountRo) and
                     not (name == "Workspace" and preferences.storage.integration.workspace == mountRo)
      if temporaryDataDirectory(account.home & "/" & name, account.uid, writable = writable):
        result.directories.add(name)
    if documentPortalAllowed(preferences):
      try:
        result.documents=activateDocumentPortal(account,false,systemOwner,owner.signalFd,owner.parentFd) and
          temporaryDataDirectory(account.runtime & "/doc",account.uid,writable=false)
      except PortalInterrupted:
        discard owner.watch([],0,true)
        reject()
    if validRuntimeName(account.name) and
        preferences.storage.integration.media != gateFalse and
        preferences.resources[resRemovableMedia] != gateFalse:
      result.media=temporaryDataDirectory("__INSTALLER_PATH_DIR_RUN__/media/" & account.name,account.uid,media=true)

  proc prepareBrokerTemporary(owner:var Owner; account:DesktopAccount; preferences:ApplicationPreferences;
                              systemOwner:uint32; info,blockRead,authorization:cint; graphics:var GpuSelection;
                              buses:var TemporaryBuses; browser:var BrowserResources;
                              resolverFd:var cint):BubblewrapInvocation =
    const resolveRoot="__INSTALLER_PATH_DIR_RUN__/systemd/resolve"
    const stubFile=resolveRoot & "/stub-resolv.conf"
    if not symlinkExists(resolverDestination) or expandFilename(resolverDestination)!=stubFile:reject()
    discard validateNamedIdentity(account,owner.plan.environment,false,false)
    let profile = profileFor(scopeManaged, owner.plan.app)
    let tmpGfx = preferences.effectiveGraphics(profile.defaultRenderer, modeIntel)
    if tmpGfx.acceleration and owner.plan.mode == "intel":
      try:
        graphics=discoverGpu(owner.plan.mode,gpuRoots,systemOwner)
      except ValueError:
        if not tmpGfx.fallbackSoftware: raise
      if not graphics.available:
        if not tmpGfx.fallbackSoftware: reject()
        owner.plan.mode = "launch"
    prepareGraphics(owner.plan,graphics,preferences,profile.defaultRenderer)
    let resources=temporaryBrowserTransfers(owner,account,systemOwner,preferences)
    let fields=environmentFields(owner.plan.environment)
    let display=fields["WAYLAND_DISPLAY"]
    let mounts=owner.plan.mounts
    let packet = @["temporary-v1",owner.plan.app,owner.plan.mode,display,account.name,
      $mounts.len,$fields.len] & mounts & owner.plan.environment & owner.plan.payload
    let tmpLbl = launcherConfinementLabel()
    buses=startTemporaryBuses(account.uid,owner.signalFd,preferences,owner.plan.app,
      matchesConfinementBase(tmpLbl, "labwc-app"))
    owner.proxies=takeProxies(buses)
    let parts=splitBubblewrapCommand(buildTemporaryCommand(packet,$account.uid,$account.gid,
      buses.sessionEndpoint,buses.systemEndpoint,resources))
    let resolver=workloadResolverContents(owner.plan.brokerDns,
      (if owner.plan.hostNetwork:"host" elif owner.plan.online:"private" else:"isolated"),
      owner.plan.brokerDnsMode)
    resolverFd=createSealedData(resolver,maxResolverBytes)
    var options=parts.options
    if not owner.plan.hostNetwork:options.add("--unshare-net")
    options.add(prepareBrowserResources(browser,profileFor(scopeManaged,owner.plan.app),account,
      "temporary",ownerAnchor,systemOwner))
    # The disposable /run hides the systemd-resolved stub. Place the sealed
    # resolver at the target of the installed /etc/resolv.conf symlink.
    options.add(["--dir","__INSTALLER_PATH_DIR_RUN__/systemd","--dir",resolveRoot,
      "--ro-bind-data",$resolverFd,stubFile,"--info-fd",$info,"--block-fd",$blockRead])
    let payload = @["--",gate,"--named-graceful",$authorization,owner.plan.app,owner.plan.mode,
      "temporary",owner.plan.networkId,networkFlag(owner.plan)] & owner.plan.payload
    assertSessionOpen(account)
    result=sealBubblewrapInvocation(owner.plan.prefix,options & payload)

  proc directSandboxArguments*(plan: SupervisorPlan; uid, gid: string;
                               info, blocked, authorization, resolverFd: cint;
                               resolverTarget = resolverDestination): seq[string] =
    if uid == "0" or not validResolverMountTarget(resolverTarget): reject()
    let descriptors = [info, blocked, authorization, resolverFd]
    for i, fd in descriptors:
      if fd < 3: reject()
      for j in 0 ..< i:
        if descriptors[j] == fd: reject()
    result = @[
      "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid",
      "--unshare-ipc", "--unshare-uts"]
    if not plan.hostNetwork:
      result.add("--unshare-net")
    result.add([
      "--uid", uid, "--gid", gid, "--cap-drop", "ALL", "--clearenv",
      "--dev-bind", "/", "/", "--proc", "__INSTALLER_PATH_DIR_PROC__"])
    if resolverTarget == resolverDestination:
      result.add(["--ro-bind-data", $resolverFd, resolverDestination])
    else:
      # Host /etc/resolv.conf is a symlink into /run/systemd/resolve/*.
      # Cover /run/systemd/resolve with a private tmpfs so host upstream
      # resolver files stay hidden and Bubblewrap mounts onto a regular file.
      result.add(["--tmpfs", resolverDirectory,
        "--ro-bind-data", $resolverFd, resolverTarget])
    result.add(["--chdir", plan.chdir])
    result.add(namedEnvironmentArguments(plan.environment))
    result.add(["--info-fd", $info, "--block-fd", $blocked,
      "--", gate, "--named-graceful", $authorization,
      plan.app, plan.mode, plan.backend,
      plan.networkId, networkFlag(plan)])
    result.add(plan.payload)

  proc supervisorDiagPolicy(preferences: ApplicationPreferences; app: string): DiagnosticPolicy =
    if preferences.diagnostics.enabled != gateTrue: return
    DiagnosticPolicy(
      enabled: true,
      recordEnvironment: preferences.diagnostics.recordEnvironment == gateTrue,
      recordGpu: preferences.diagnostics.recordGpu == gateTrue,
      recordLifecycle: preferences.diagnostics.recordLifecycle == gateTrue,
      maxBytes: preferences.diagnostics.maxBytes,
      retentionCount: preferences.diagnostics.retentionCount,
      label: app)

  proc recordGraphics(account: DesktopAccount; plan: SupervisorPlan; selection: GpuSelection;
                      preferences = ApplicationPreferences()) =
    let fields = environmentFields(plan.environment)
    let policy = supervisorDiagPolicy(preferences, plan.app)
    if fields.getOrDefault("LABWC_DEBUG_PROFILE").len == 0 and not policy.enabled: return
    recordGpuSelection(account.runtime,fields,selection,gpuRoots.dev,policy)
    recordFinalEnvironment(account.runtime, fields, policy)

  proc peripheralSelection(profile: AppProfile; backend: string;
                           preferences: ApplicationPreferences): tuple[camera,usb,hotplug,game,hid:bool] =
    if backend != "persistent": return
    result.camera = needCamera in profile.needs and preferences.resources[resCamera] != gateFalse
    result.usb = needUsb in profile.needs and preferences.resources[resUsb] != gateFalse
    result.hotplug = result.usb and needUsbHotplug in profile.needs and
                     preferences.resources[resUsbHotplug] != gateFalse
    result.game = needGameDevices in profile.needs and preferences.resources[resGameDevices] != gateFalse
    result.hid = needHidraw in profile.needs and preferences.resources[resHidraw] != gateFalse

  proc deviceDirectory(path: string; systemUid: uint32): bool =
    var metadata: Stat
    if posix.lstat(path.cstring,metadata)!=0:
      if errno==ENOENT:return false
      reject()
    if not S_ISDIR(metadata.st_mode) or uint32(metadata.st_uid)!=systemUid or
        (metadata.st_mode and Mode(0o022))!=0:reject()
    true

  proc deviceChildren(path: string; systemUid: uint32; budget: var int): seq[string] =
    if not deviceDirectory(path,systemUid):return
    for entry in walkDir(path,relative=true,checkDir=true):
      let leaf = entry.path
      if result.len>=4096 or budget<=0:reject()
      dec budget
      result.add(leaf)
    result.sort()

  proc admitDeviceNode(path: string; requiredType: bool): bool =
    var metadata: Stat
    if posix.lstat(path.cstring,metadata)!=0:
      if errno==ENOENT:return false # ordinary hot-unplug
      reject()
    if not S_ISCHR(metadata.st_mode):
      if requiredType:reject()
      return false
    # Camera discovery preserves the previous device recipe; USB/HID/input
    # additionally retain active-seat DAC/ACL checks. No node is opened.
    requiredType or posix.access(path.cstring,R_OK or W_OK)==0

  {.emit: """
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/sysmacros.h>
static int native_read_sysfs_small(const char *path, char *out, size_t cap) {
    int fd = open(path, O_RDONLY | O_NOFOLLOW | O_NONBLOCK | O_CLOEXEC);
    if (fd < 0) return -1;
    size_t used = 0;
    while (used + 1 < cap) {
        ssize_t n = read(fd, out + used, cap - 1 - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) break;
        used += (size_t)n;
    }
    close(fd);
    out[used] = '\0';
    return (int)used;
}
static int native_hex_eq4(const char *a, const char *b) {
    for (int i = 0; i < 4; ++i) {
        char ca = a[i], cb = b[i];
        if (ca >= 'A' && ca <= 'Z') ca = (char)(ca - 'A' + 'a');
        if (cb >= 'A' && cb <= 'Z') cb = (char)(cb - 'A' + 'a');
        if (ca != cb) return 0;
    }
    return 1;
}
static int native_ledger_ids(const char *vid, const char *pid) {
    if (native_hex_eq4(vid, "2c97")) return 1;
    if (native_hex_eq4(vid, "2581")) {
        return native_hex_eq4(pid, "1b7c") || native_hex_eq4(pid, "2b7c") ||
               native_hex_eq4(pid, "3b7c") || native_hex_eq4(pid, "4b7c");
    }
    return 0;
}
static int native_is_ledger_usb(const char *devpath) {
    struct stat st;
    if (lstat(devpath, &st) || !S_ISCHR(st.st_mode)) return 0;
    char pvid[128], ppid[128], vid[16], pid[16];
    snprintf(pvid, sizeof pvid, "__INSTALLER_PATH_DIR_SYS__/dev/char/%u:%u/idVendor",
             major(st.st_rdev), minor(st.st_rdev));
    snprintf(ppid, sizeof ppid, "__INSTALLER_PATH_DIR_SYS__/dev/char/%u:%u/idProduct",
             major(st.st_rdev), minor(st.st_rdev));
    if (native_read_sysfs_small(pvid, vid, sizeof vid) < 4 ||
        native_read_sysfs_small(ppid, pid, sizeof pid) < 4) return 0;
    return native_ledger_ids(vid, pid);
}
static int native_is_ledger_hidraw(const char *devpath) {
    struct stat st;
    if (lstat(devpath, &st) || !S_ISCHR(st.st_mode)) return 0;
    char path[160], buf[1024];
    snprintf(path, sizeof path, "__INSTALLER_PATH_DIR_SYS__/dev/char/%u:%u/device/uevent",
             major(st.st_rdev), minor(st.st_rdev));
    if (native_read_sysfs_small(path, buf, sizeof buf) <= 0) return 0;
    const char *hit = strstr(buf, "HID_ID=");
    if (!hit) return 0;
    /* Format: HID_ID=BBBB:VVVVVVVV:PPPPPPPP */
    hit += 7;
    const char *c1 = strchr(hit, ':');
    if (!c1) return 0;
    const char *c2 = strchr(c1 + 1, ':');
    if (!c2 || (c2 - (c1 + 1)) < 8 || strlen(c2 + 1) < 8) return 0;
    return native_ledger_ids(c1 + 5, c2 + 5);
}
""".}
  proc isLedgerUsbRaw(path: cstring): cint {.importc: "native_is_ledger_usb", nodecl.}
  proc isLedgerHidrawRaw(path: cstring): cint {.importc: "native_is_ledger_hidraw", nodecl.}

  proc discoverPeripheralMounts(profile: AppProfile; backend: string;
                                preferences: ApplicationPreferences; systemUid:uint32): seq[string] =
    let selection=peripheralSelection(profile,backend,preferences)
    if not (selection.camera or selection.usb or selection.game or selection.hid):return
    const dev="__INSTALLER_PATH_DIR_DEV__"
    let bus=dev & "/bus"
    let usb=bus & "/usb"
    let input=dev & "/input"
    if not deviceDirectory(dev,systemUid):reject()
    let ledgerOnly = profile.id == "ledger-live"
    var candidates:seq[string]
    var cameraCount=0
    # Bound total enumeration, not only each individual USB bus directory.
    var scanBudget=8192
    if selection.camera or selection.hid:
      for leaf in deviceChildren(dev,systemUid,scanBudget):
        if selection.camera and (decimalSuffix(leaf,"video",6) or
            decimalSuffix(leaf,"media",6) or decimalSuffix(leaf,"v4l-subdev",6)):
          inc cameraCount
          if cameraCount>64:reject()
          if admitDeviceNode(dev & "/" & leaf,true):candidates.add(dev & "/" & leaf)
        elif selection.hid and decimalSuffix(leaf,"hidraw",6):
          let node = dev & "/" & leaf
          if admitDeviceNode(node,false) and (not ledgerOnly or isLedgerHidrawRaw(node.cstring) != 0):
            candidates.add(node)
    if selection.usb and deviceDirectory(bus,systemUid):
      # Never bind whole /dev/bus/usb or /dev/hidraw directories even when
      # hotplug is enabled: admit only exact filtered active-seat device nodes.
      for directory in deviceChildren(usb,systemUid,scanBudget):
        if directory.len!=3 or not decimalSuffix(directory,"",3):continue
        let parent=usb & "/" & directory
        for leaf in deviceChildren(parent,systemUid,scanBudget):
          let node = parent & "/" & leaf
          if leaf.len==3 and decimalSuffix(leaf,"",3) and admitDeviceNode(node,false) and
              (not ledgerOnly or isLedgerUsbRaw(node.cstring) != 0):
            if candidates.len>=256:reject()
            candidates.add(node)
    if selection.game:
      for leaf in deviceChildren(input,systemUid,scanBudget):
        if (decimalSuffix(leaf,"event",6) or decimalSuffix(leaf,"js",6)) and
            admitDeviceNode(input & "/" & leaf,false):
          if candidates.len>=256:reject()
          candidates.add(input & "/" & leaf)
      if admitDeviceNode(dev & "/uinput",false):candidates.add(dev & "/uinput")
    if candidates.len>256:reject()
    candidates.sort()
    var parents=initHashSet[string]()
    for path in candidates:
      var directory=dev
      let components=path[dev.len+1..^1].split('/')
      for index in 0..<components.len-1:
        directory.add("/" & components[index])
        if directory notin parents:
          parents.incl(directory)
          result.add(["--dir",directory])
      result.add(["--dev-bind",path,path])

proc superviseSandbox(plan: SupervisorPlan; parentFd, inputFd: cint;
                      cleanupConfirmed: var bool): int =
  cleanupConfirmed = false
  if getuid()==0 or getuid()!=geteuid(): reject("root execution forbidden")
  # Online or host-networked scopes require a verified native MN2 broker channel.
  # Offline isolated apps may run locally inside Bubblewrap --unshare-all without app-veth.
  if plan.brokerOwned:
    if parentFd<3 or not verifiedWorkloadChannel(parentFd):
      reject("verified broker channel required")
  elif plan.online or plan.hostNetwork:
    reject("local supervision allowed only for offline isolated apps")
  var owner = Owner(plan: plan,
                    parentFd: parentFd, signalFd: -1, initFd: -1,
                    namespaceFd: -1, sandbox: emptyChild())
  var info = [-1.cint,-1.cint]
  var blockPipe = [-1.cint,-1.cint]
  var authorization = [-1.cint,-1.cint]
  var invocation = BubblewrapInvocation(optionsFd: -1, payloadFd: -1)
  var chatLock = -1.cint
  when defined(configuredSupervisor):
    var resources = PrivateResources(files: [-1.cint,-1.cint])
    var configuredBuses: TemporaryBuses
    var configuredResolverPath = ""
  else:
    var share = FreeRdpShare(descriptor: -1)
    var resolver: NamedResolver
    var temporaryBuses: TemporaryBuses
    var temporaryResolverFd = -1.cint
    var proxyDirectory: ProxyDirectory
    var graphics: GpuSelection
    var outerDisplayFd = -1.cint
    var projectIdFd = -1.cint
    var browser = BrowserResources(rootFd: -1, overlayFd: -1, runtimeFd: -1)
  var graceful=false
  var cleanupOk=true
  var stage="admission"
  result=1
  try:
    let uid=uint32(getuid())
    let systemOwner=systemOwnerUid(ownerAnchor)
    for path in [bwrap,gate]:
      if not trustedExecutable(path,systemOwner): reject()
    if plan.prefix.len==4 and not trustedExecutable(aaExec,systemOwner): reject()
    owner.signalFd=cancellationFd()
    if owner.signalFd<0: reject()
    info=pipePair()
    blockPipe=pipePair()
    authorization=pipePair()
    # The input descriptor has already been consumed. Use a distinct,
    # non-colliding packet sentinel for the admission check before sealing.
    when defined(configuredSupervisor):
      let preferences=genericPreferences(ownerAnchor,
        "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps",plan.configured.desktopId,
        allowEnrolledProfile=true)
      if preferences.policyRevision != plan.policyRevision:
        stderr.writeLine("labwc-app: warning: configured policy revision changed; using fresh root-owned policy")
      configuredBuses=startTemporaryBuses(uid,owner.signalFd,preferences,plan.configured.desktopId)
      owner.proxies=takeProxies(configuredBuses)
      configuredResolverPath=parentDir(configuredBuses.sessionEndpoint) / "resolv.conf"
      initConfiguredResolver(configuredResolverPath)
      resources=createResources(plan.configured,configuredBuses.systemEndpoint)
      invocation=sealBubblewrapInvocation(plan.prefix,configuredArguments(plan.configured,resources.files,$getuid(),$getgid(),
        info[1],blockPipe[0],authorization[0],dirExists("__INSTALLER_PATH_DIR_OPT__/xwayland"),
        configuredBuses.sessionEndpoint,configuredBuses.systemEndpoint,configuredResolverPath,
        resolveHostResolverMountTarget()))
    else:
      let account=discoverDesktopAccount()
      assertSessionOpen(account)
      let profile=profileFor(scopeManaged,plan.app)
      if plan.backend=="persistent" and profile.id!="chatgpt":
        owner.plan.chdir=admitPersistentWorkingDirectory(profile,account,plan.chdir)

      # Independent administrator policy snapshot, not an argv permission.
      let preferences=applicationPreferences(ownerAnchor,
        "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps",plan.app)
      if preferences.policyRevision != plan.policyRevision:
        stderr.writeLine("labwc-app: warning: managed policy revision changed; using fresh root-owned policy")
      let privateDisplay = preferences.xwaylandEnabled()
      if privateDisplay and (not privateDisplayEligible(profile,plan.mode) or
          plan.backend!="persistent" or plan.hostNetwork or
          not trustedExecutable(aaExec,systemOwner)): reject()
      admitResourcePreferences(preferences,profile,plan.mode)
      # The authenticated broker already selected the exact generation.
      # Local restrictions can deny but cannot select another transport.
      if preferences.networkDisabled() and plan.online:reject()
      if plan.transparent:reject()
      if plan.backend=="temporary":
        stage="temporary-resources"
        invocation=prepareBrokerTemporary(owner,account,preferences,systemOwner,info[1],blockPipe[0],
          authorization[0],graphics,temporaryBuses,browser,temporaryResolverFd)
        recordGraphics(account,owner.plan,graphics,preferences)
      elif plan.backend=="direct":
        stage="direct-resources"
        let directGfx = preferences.effectiveGraphics(profile.defaultRenderer, supervisorModeEnum(plan.mode))
        if directGfx.acceleration:
          try:
            graphics = discoverGpu(plan.mode, gpuRoots, systemOwner)
          except ValueError:
            if not directGfx.fallbackSoftware: raise
        prepareGraphics(owner.plan, graphics, preferences, profile.defaultRenderer)
        let resolverContent=workloadResolverContents(plan.brokerDns,
          (if plan.hostNetwork:"host" elif plan.online:"private" else:"isolated"),
          plan.brokerDnsMode)
        temporaryResolverFd=createSealedData(resolverContent,4096)
        setEnvField(owner.plan.environment, "DBUS_SESSION_BUS_ADDRESS",
          "unix:path=" & account.runtime & "/bus")
        let directCommand = directSandboxArguments(owner.plan, $getuid(), $getgid(),
          info[1], blockPipe[0], authorization[0], temporaryResolverFd,
          resolveHostResolverMountTarget())
        invocation=sealBubblewrapInvocation(plan.prefix, directCommand)
        recordGraphics(account,owner.plan,graphics,preferences)
      else:
        let waylandSocket=validateNamedIdentity(account,plan.environment,
          plan.backend in ["privacy","ram"],profile.syntheticIdentity)
        let privateTmpfs = plan.backend == "persistent" and preferences.storage.mode == storagePrefPrivateTmpfs
        if plan.backend == "persistent" and profile.sharedTemp.len > 0 and
            (preferences.storage.shareTemp == gateFalse or privateTmpfs):
          setEnvField(owner.plan.environment, "TMPDIR", "__INSTALLER_PATH_DIR_TMP__")
        share=resolveFreeRdpShare(profile,account,plan.backend,plan.payload,systemOwner,
          preferences = preferences)
        if profile.id=="freerdp":owner.plan.payload=share.payload
        let allowDocPortal = documentPortalAllowed(preferences)
        var docPortalMounted = false
        stage="document-portal-preparation"
        if allowDocPortal:
          docPortalMounted = prepareDocumentPortal(owner,profile,account,systemOwner)
        stage="browser-policy-preparation"
        var layout=expandNamedLayout(profile,account,plan.backend,plan.mode,owner.plan.environment,
          waylandSocket,preferences)
        layout.add(prepareBrowserResources(browser,profile,account,plan.backend,ownerAnchor,systemOwner))
        let resources=preparePersistentResources(profile,account,plan.backend,layout,owner.plan.environment,
          waylandSocket,systemOwner,rdpShare=share.source,
          documentPortal=docPortalMounted,preferences=preferences)
        if profile.id=="chatgpt" and plan.backend=="persistent":
          owner.plan.chdir=chatgptWorkingDirectory(account,plan.chdir,resources.mounts)
          projectChatgptTools(account,resources.mounts,owner.plan.environment)
        stage="peripheral-admission"
        owner.plan.mounts=projectDeviceMounts(resources.mounts,profile,plan.backend,
          preferences,nativePeripherals=false)
        let devices=discoverPeripheralMounts(profile,plan.backend,preferences,systemOwner)
        owner.plan.mounts.add(projectDeviceMounts(devices,profile,plan.backend,preferences))
        stage="graphics-preparation"
        let namedGfx = preferences.effectiveGraphics(profile.defaultRenderer, supervisorModeEnum(plan.mode))
        if plan.mode != "pure-privacy" and namedGfx.acceleration:
          try:
            graphics = discoverGpu(plan.mode, gpuRoots, systemOwner)
          except ValueError:
            if not namedGfx.fallbackSoftware: raise
        prepareGraphics(owner.plan, graphics, preferences, profile.defaultRenderer)
        stage="resolver-preparation"
        let resolverContent=workloadResolverContents(plan.brokerDns,
          (if plan.hostNetwork:"host" elif plan.online:"private" else:"isolated"),
          plan.brokerDnsMode)
        resolver=createNamedResolver(resolverContent)
        if plan.backend in ["privacy","ram"]:
          stage="privacy-identity"
          owner.plan.hostname=preparePrivacyIdentity(resolver,account.uid,account.gid,privateHome)
        elif profile.syntheticIdentity:
          if profile.id!="chatgpt" or plan.backend!="persistent":reject()
          stage="stable-identity"
          let fields=environmentFields(plan.environment)
          var masks:seq[string]
          for target in chatgptProcMasks:
            if fileExists(target):masks.add(target)
          owner.plan.hostname=prepareChatgptIdentity(resolver,
            readTrustedFile(ownerAnchor,"__INSTALLER_PATH_DIR_ETC__/machine-id",64),
            account.uid,account.gid,account.home,fields.getOrDefault("SHELL"),masks)
        if owner.plan.hostname.len>0:
          # Keep the payload environment consistent with the namespace hostname.
          var hostnameFound=false
          for index in countup(0,owner.plan.environment.len-2,2):
            if owner.plan.environment[index]=="HOSTNAME":
              if hostnameFound:reject()
              hostnameFound=true
              owner.plan.environment[index+1]=owner.plan.hostname
          if not hostnameFound:owner.plan.environment.add(["HOSTNAME",owner.plan.hostname])
        stage="proxy-preparation"
        discard owner.watch([],0,true)
        prepareNamedProxies(owner.plan,profile,account,proxyDirectory,systemOwner,preferences)
        let admittedCommand=sandboxArguments(owner.plan,$getuid(),$getgid(),
          info[1],blockPipe[0],authorization[0],-1)
        # Keep the mount grammar closed. Append only the fixed native
        # data mounts after independent command and destination admission.
        let parts=splitBubblewrapCommand(admittedCommand)
        var dataMounts=namedResourceArguments(resolver,owner.plan.mounts)
        if plan.app=="chatgpt" and plan.backend=="persistent" and not privateTmpfs and
            preferences.storage.integration.vendorState != gateFalse and
            integrationMemberEnabled(preferences, "chatgpt_project_identity"):
          stage="project-identity"
          var identity=""
          if hasWritableBind(owner.plan.mounts,"__INSTALLER_PATH_DIR_DATA__/codex"):
            try:identity=prepareProjectInstallationId(profile,account,owner.plan.chdir)
            except ValueError, OSError:
              # Invalid or unavailable optional identity is never mounted.
              # The normal synthetic desktop identity remains mandatory.
              stderr.writeLine("ChatGPT: optional project identity unavailable")
          if identity.len>0:
            projectIdFd=createSealedData(identity,64)
            # Bubblewrap copies immutable input into a disposable writable
            # 0644 file. Never bind the stored project record itself.
            dataMounts.add(["--perms","0644","--bind-data",$projectIdFd,codexInstallationId])
        validateProxyMounts(owner.plan,uid,waylandSocket)
        if privateDisplay:
          # Project only after the existing complete resource and command
          # admission. The peer connection is never a bind in the payload.
          let projected = privateMountProjection(owner.plan.mounts,waylandSocket,uid)
          outerDisplayFd=connectOuterWayland(waylandSocket,uid)
          let privateOptions = buildNamedMounts(projected,$getuid(),$getgid(),
            owner.plan.chdir,owner.plan.hostname,false) &
            namedEnvironmentArguments(owner.plan.environment) &
            privateDisplayMounts() & namedResourceArguments(resolver,projected) &
            @["--info-fd",$info[1],"--block-fd",$blockPipe[0]]
          let privatePayload = @["--named-private-display",$authorization[0],
            $outerDisplayFd,waylandSocket] & parts.payload[2..^1]
          invocation=sealBubblewrapInvocation(
            @[aaExec,"--profile=" & privateDisplayProfile(profile),"--",bwrap],
            privateOptions & @["--",gate] & privatePayload)
        else:
          invocation=sealBubblewrapInvocation(plan.prefix,
            parts.options & dataMounts & @["--",gate] & parts.payload)
        recordGraphics(account, owner.plan, graphics, preferences)
        stage="persistent-resources"
        ensurePersistentResources(resources,account)
        if not privateTmpfs and plan.app=="bitwarden" and plan.backend=="persistent" and
            preferences.storage.integration.nativeMessaging != gateFalse and
            integrationMemberEnabled(preferences, "bitwarden_native_messaging"):
          stage="bitwarden-integration"
          prepareBitwardenIntegration(profile,account,systemOwner)
        if not privateTmpfs and plan.app=="obsidian" and plan.backend=="persistent" and
            preferences.storage.integration.vendorState != gateFalse and
            integrationMemberEnabled(preferences, "obsidian_vault_registry") and
            hasWritableBind(owner.plan.mounts, account.home & "/Syncthing/obsidian-md"):
          stage="obsidian-registry"
          prepareObsidianRegistry(profile,account)
        if not privateTmpfs and plan.app=="tutanota" and plan.backend=="persistent" and
            preferences.storage.integration.vendorState != gateFalse and
            integrationMemberEnabled(preferences, "tuta_integration_config") and
            integrationMemberEnabled(preferences, "tuta_integration_apps"):
          stage="tuta-integration"
          prepareTutaIntegration(profile,account)
        if not privateTmpfs and plan.app=="chatgpt" and plan.backend=="persistent":
          # The process that owns the actual sandbox holds the lock until its
          # final teardown. Only the exclusive first owner may clean stale
          # singleton links; subsequent concurrent launches join as readers.
          stage="chatgpt-lifecycle"
          chatLock=openChatgptLock(account)
          let hadExclusive=tryChatgptLock(chatLock,true)
          if hadExclusive:
            cleanChatgptSingletons(account,chatLock)
          let lockDeadline=deadlineAfter(5000)
          if hadExclusive:
            if not tryChatgptLock(chatLock,false): reject()
            notifyChatgptLockReady(chatLock)
          elif not tryChatgptLock(chatLock,false):
            let lockWatch=openChatgptLockWatch(account)
            if lockWatch<0: reject()
            defer: discard posix.close(lockWatch)
            while not tryChatgptLock(chatLock,false):
              if remainingMillis(lockDeadline)<=0: reject()
              discard owner.watch([lockWatch],lockDeadline,true)
              drainChatgptLockWatch(lockWatch)
          verifyChatgptLock(account,chatLock)
        assertSessionOpen(account)
        stage="proxy-readiness"
        owner.startProxies(uid)
    discard owner.watch([],0,true)
    stage="bubblewrap-spawn"
    when defined(configuredSupervisor):
      owner.sandbox=spawnOwned(invocation.argv,managedEnvironment(),
        [invocation.optionsFd,invocation.payloadFd,info[1],blockPipe[0],authorization[0],
         resources.files[1]],false)
      # The bound resolver file is updated in-place after woReady; the fixed
      # payload executor consumes only the sealed environment descriptor.
      if not closeResources(resources):reject()
    else:
      verifyGpuSelection(graphics, gpuRoots, systemOwner)
      verifyBrowserResources(browser,uid)
      var passed = @[invocation.optionsFd,invocation.payloadFd,info[1],blockPipe[0],authorization[0]]
      if plan.backend in ["temporary","direct"]:
        passed.add(temporaryResolverFd)
        if plan.backend=="temporary":
          let nullFd=posix.open("__INSTALLER_PATH_DIR_DEV__/null",O_RDONLY or O_CLOEXEC)
          if nullFd<3:reject()
          try:
            var streams=[nullFd,-1.cint,-1.cint]
            owner.sandbox=spawnOwned(invocation.argv,managedEnvironment(),passed,true,stdio=addr streams)
          finally:
            discard posix.close(nullFd)
            closeOwned(temporaryResolverFd)
        else:
          try:
            owner.sandbox=spawnOwned(invocation.argv,managedEnvironment(),passed,true)
          finally:
            closeOwned(temporaryResolverFd)
      else:
        verifyFreeRdpShare(share)
        passed.add(namedResourceDescriptors(resolver))
        if outerDisplayFd>=0: passed.add(outerDisplayFd)
        if projectIdFd>=0:passed.add(projectIdFd)
        owner.sandbox=spawnOwned(invocation.argv,managedEnvironment(),passed,true)
        closeOwned(outerDisplayFd)
        closeOwned(projectIdFd)
        if not closeNamedResolver(resolver):reject()
    closeBubblewrapInvocation(invocation)
    closeOwned(info[1])
    closeOwned(blockPipe[0])
    closeOwned(authorization[0])
    stage="bubblewrap-readiness"
    let pid=owner.readSandboxPid(info[0])
    when not defined(configuredSupervisor):
      closeFreeRdpShare(share)
    stage="namespace-pin"
    pinInit(procRoot,pid,owner.plan.online and not plan.hostNetwork,owner.initFd,owner.namespaceFd,
      plan.hostNetwork,retainNetwork=plan.brokerOwned)
    closeOwned(info[0])
    if plan.brokerOwned:
      stage="broker-attachment"
      var cancel = @[owner.sandbox.monitor,owner.signalFd]
      for proxy in owner.proxies:
        cancel.add(proxy.child.monitor)
        if proxy.ready:cancel.add(proxy.lifecycle)
      let deadline=deadlineAfter(15000)
      when defined(configuredSupervisor):
        sendWorkloadUntil(parentFd,WorkloadFrame(operation:woConfiguredEnroll,
          identity:plan.configured.desktopId,generation:plan.generationDigest,
          policyRevision:plan.policyRevision),
          [owner.initFd,owner.namespaceFd],deadline,cancel)
        let receipt=awaitWorkload(parentFd,deadline,cancel)
        if receipt.operation!=woReady or receipt.generation!=plan.generationDigest or
            receipt.policyRevision!=plan.policyRevision:reject("invalid configured broker ready receipt")
        commitConfiguredResolver(configuredResolverPath,
          workloadResolverContents(receipt.dns,receipt.topology,receipt.dnsMode))
      else:
        sendWorkloadUntil(parentFd,WorkloadFrame(operation:woAttach,
          generation:plan.generationDigest,policyRevision:plan.policyRevision),
          [owner.initFd,owner.namespaceFd],deadline,cancel)
        let receipt=awaitWorkload(parentFd,deadline,cancel)
        if receipt.operation!=woReady or receipt.generation!=plan.generationDigest or
            receipt.policyRevision!=plan.policyRevision:reject("invalid named broker ready receipt")
    else:
      when defined(configuredSupervisor):
        commitConfiguredResolver(configuredResolverPath, "# Networking is disabled.\n")
    stage="authorization"
    for proxy in owner.proxies: verifyReady(proxy,uid)
    discard owner.watch([],0,true)
    authorize(blockPipe[1])
    authorize(authorization[1])
    owner.authorized=true
    closeOwned(blockPipe[1])
    closeOwned(authorization[1])
    stage="runtime"
    # Broker channel loss is terminal for both named and configured owners.
    # No legacy JSON lease worker or 5-second reconnect loop.
    while true:
      discard owner.watch([],-1,false)
  except SupervisorExit as outcome:
    result=outcome.status
    graceful=outcome.graceful
  except CleanupError:
    # A worker whose retirement could not be proven must not be reported as
    # clean merely because its descriptor was closed during stack unwinding.
    cleanupOk=false
    stderr.writeLine("managed sandbox native cleanup uncertain stage=" & stage)
    result=1
  except CatchableError as exc:
    stderr.writeLine("managed sandbox native supervision failed stage=" & stage & ": " & exc.msg)
    result=1
  finally:
    var deadline = owner.shutdownDeadline
    try:
      if deadline == 0: deadline = deadlineAfter(min(6000, shutdownBudget(plan.app)))
      if graceful and owner.authorized and owner.sandbox.pid>1:
        # A service-wide stop has already reached the authorized payload.
        # Keep a share of the same absolute budget for namespace teardown,
        # proxy lifecycle EOF and all child reaping.
        let reserve = if plan.app == "chatgpt": 2000'i64 else: 4000'i64
        discard waitChild(owner.sandbox, deadline - reserve)
    except CatchableError:
      cleanupOk=false
    if not killPinned(owner.initFd): cleanupOk=false
    closeOwned(owner.initFd)
    closeBubblewrapInvocation(invocation)
    for fd in [info[0],info[1],blockPipe[0],blockPipe[1],authorization[0],authorization[1]]:
      if fd>=0: discard posix.close(fd)
    var sandboxDeadline = deadline
    try: sandboxDeadline = min(deadline, deadlineAfter(1000))
    except CatchableError: cleanupOk = false
    let sandboxReaped = retireChildUntil(owner.sandbox, sandboxDeadline)
    if not sandboxReaped: cleanupOk=false
    closeOwned(owner.namespaceFd)
    if not stopOwnedProxies(owner.proxies,uint32(getuid()),deadline): cleanupOk=false
    closeOwned(chatLock)
    when defined(configuredSupervisor):
      if not closeResources(resources):cleanupOk=false
      if configuredResolverPath.len>0:
        discard posix.unlink(configuredResolverPath.cstring)
        configuredResolverPath=""
      if cleanupOk and not stopTemporaryBuses(configuredBuses,deadline):cleanupOk=false
    else:
      closeOwned(outerDisplayFd)
      closeOwned(projectIdFd)
      closeOwned(temporaryResolverFd)
      closeFreeRdpShare(share)
      if not closeNamedResolver(resolver):cleanupOk=false
      if cleanupOk and not stopTemporaryBuses(temporaryBuses,deadline):cleanupOk=false
      if cleanupOk and not closeProxyDirectory(proxyDirectory,uint32(getuid())):cleanupOk=false
      if not closeBrowserResources(browser,uint32(getuid()),cleanupOk):cleanupOk=false
    closeOwned(owner.signalFd)
    closeOwned(owner.parentFd)
    cleanupConfirmed = cleanupOk
    if not cleanupOk:
      stderr.writeLine("managed sandbox native cleanup warning: secondary teardown incomplete")
      if result==0 and not sandboxReaped: result=1

when defined(configuredSupervisor):
  proc superviseConfigured*(requested: ConfiguredPlan): int =
    # One native policy snapshot determines network admission and resolver.
    var configured=requested
    let admission=admitConfigured(configured)
    var cleanupConfirmed=false
    let plan=SupervisorPlan(app: configured.desktopId, networkId: configured.desktopId,
      online: configured.online, hostNetwork: configured.hostNetwork,
      brokerOwned: configured.brokerFd >= 3,
      generationDigest: admission.generation, policyRevision: admission.policyRevision,
      prefix: @[bwrap], configured: configured)
    result=superviseSandbox(plan, configured.brokerFd, -1, cleanupConfirmed)
else:
  proc superviseNativeClient*(identity:string; sealedPlan:cint):int =
    ## The caller has already checked its application-specific launch
    ## domain and session. Transfer exactly one immutable plan and retain
    ## only the authenticated broker channel as the service lifetime.
    var planFd=sealedPlan
    var signalFd = -1.cint
    var channel = -1.cint
    var rights:WorkloadRights
    try:
      signalFd=cancellationFd()
      if signalFd<3 or planFd<3:reject()
      let deadline=deadlineAfter(workloadClientHandoffTimeoutMs)
      channel=connectWorkload(deadline,[signalFd])
      sendWorkloadUntil(channel,WorkloadFrame(operation:woQuery,identity:identity),[],deadline,[signalFd])
      let generation=awaitWorkload(channel,deadline,[signalFd])
      if generation.operation!=woGeneration or generation.identity!=identity:reject()
      sendWorkloadUntil(channel,WorkloadFrame(operation:woLaunch,identity:identity,
        generation:generation.generation,policyRevision:generation.policyRevision),
        [planFd,0.cint,1.cint,2.cint],deadline,[signalFd])
      closeOwned(planFd)
      # No post-admission retry or fallback. A signal closes this exact
      # channel, so the broker retires its owners even if admission is
      # still in progress. EAGAIN/EINTR after readiness is not an exit.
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
      closeOwned(channel)
      closeOwned(signalFd)
      closeOwned(planFd)

  proc superviseLocalOfflineNamed*(plan: SupervisorPlan): int =
    var selected = plan
    selected.brokerOwned = false
    selected.online = false
    selected.hostNetwork = false
    selected.brokerDns = "-"
    selected.brokerDnsMode = "none"
    var cleanupConfirmed = false
    superviseSandbox(selected, -1.cint, -1.cint, cleanupConfirmed)

  proc superviseBrokerNamed*(plan:SupervisorPlan; channel:cint; generation:string):int =
    # The caller is the fixed broker-exec entrypoint; the peer must
    # authenticate as the root native owner before any preparation.
    if channel<3 or not verifiedWorkloadChannel(channel):reject()
    let receipt=awaitWorkload(channel,deadlineAfter(15000),[])
    if receipt.operation!=woPrepare or receipt.generation!=generation or
        receipt.identity!=plan.app or receipt.policyRevision!=plan.policyRevision:reject()
    var selected=plan
    selected.brokerOwned=true
    selected.generationDigest=generation
    selected.hostNetwork=receipt.topology=="host"
    selected.online=receipt.topology!="isolated"
    selected.brokerDns=receipt.dns
    selected.brokerDnsMode=receipt.dnsMode
    var cleanupConfirmed=false
    superviseSandbox(selected,channel,-1,cleanupConfirmed)

proc supervisorSelfTest*(): bool =
  if not accountSelfTest() or shutdownBudget("chatgpt") >= 5000 or shutdownBudget("chromium") >= 15000:
    return false
  let mounts = @["--ro-bind","__INSTALLER_PATH_DIR_USR__","__INSTALLER_PATH_DIR_USR__",
                  "--tmpfs","/home/fixture","--chmod","0700","/home/fixture"]
  if hasWritableBind(mounts,"/home/fixture") or
      not hasWritableBind(mounts & @["--bind","/pool","/pool"],"/pool") or
      hasWritableBind(mounts & @["--ro-bind","/pool","/pool"],"/pool") or
      hasWritableBind(mounts & @["--bind","/other","/pool"],"/pool"):return false
  let fixtureRev = repeat('e', 64)
  let environment = @["HOME","/home/fixture","LD_LIBRARY_PATH","/fixture/lib",
                      "LITERAL","--unshare-all"]
  let payload = @["__INSTALLER_PATH_DIR_USR__/bin/chromium","--","literal; $HOME",""]
  let packet = @["named-supervisor-v7","chromium","launch","persistent",fixtureRev,
                 "/home/fixture",$(environment.len div 2)] & environment & payload
  var plan=parseSupervisorPlan(packet)
  if plan.mounts.len!=0 or plan.policyRevision!=fixtureRev:return false
  for key in ["HTTP_PROXY","https_proxy","ALL_PROXY","proxy_password","npm_config_https_proxy"]:
    var injected=packet[0..^1]
    injected[6] = $(environment.len div 2 + 1)
    injected=injected[0..<7+environment.len] & @[key,"fixture"] & payload
    var denied=false
    try:discard parseSupervisorPlan(injected)
    except ValueError:denied=true
    if not denied:return false
  var obsolete=packet
  obsolete[0]="named-supervisor-v6"
  var obsoleteRejected=false
  try:discard parseSupervisorPlan(obsolete)
  except ValueError:obsoleteRejected=true
  if not obsoleteRejected:return false
  plan.mounts=mounts
  # The broker-selected command is still subject to the same mandatory
  # PID/user/mount/IPC/UTS isolation and sealed executable admission.
  # Only the authenticated host topology can use --share-net.
  for topology in ["broker-private","broker-host","broker-isolated"]:
    var brokerPlan=plan
    brokerPlan.brokerOwned=true
    brokerPlan.online=topology!="broker-isolated"
    brokerPlan.hostNetwork=topology=="broker-host"
    let command=sandboxArguments(brokerPlan,"1000","1000",10,11,12,13)
    if ("--share-net" in command)!=brokerPlan.hostNetwork:return false
    if networkFlag(brokerPlan)!=topology:return false
    if "--unshare-all" notin command or "--cap-drop" notin command:return false
    var denied=false
    try:validateNamedCommand(command,brokerPlan.prefix,"1000","1000",13)
    except ValueError:denied=true
    if not denied:return false
  var localOfflinePlan = plan
  localOfflinePlan.brokerOwned = false
  localOfflinePlan.online = false
  localOfflinePlan.hostNetwork = false
  let localOfflineCmd = sandboxArguments(localOfflinePlan, "1000", "1000", 10, 11, 12, 13)
  if networkFlag(localOfflinePlan) != "local-isolated" or
      "--unshare-all" notin localOfflineCmd or "--share-net" in localOfflineCmd or
      "--cap-drop" notin localOfflineCmd:
    return false
  for badLocal in [(true, false), (false, true)]:
    var invalidLocal = plan
    invalidLocal.brokerOwned = false
    invalidLocal.online = badLocal[0]
    invalidLocal.hostNetwork = badLocal[1]
    var deniedLocal = false
    try: discard sandboxArguments(invalidLocal, "1000", "1000", 10, 11, 12, 13)
    except ValueError: deniedLocal = true
    if not deniedLocal: return false
  let chromium=profileFor(scopeManaged,"chromium")
  if plan.online or plan.hostNetwork or plan.brokerOwned:return false
  plan.brokerOwned=true
  plan.online=true
  let offline=profileFor(scopeManaged,"keepassxc")
  if chromium.id != "chromium" or offline.id != "keepassxc": return false
  when not defined(configuredSupervisor):
    var directPlan = localOfflinePlan
    directPlan.app = "agenda"
    directPlan.backend = "direct"
    let directRegular = directSandboxArguments(directPlan, "1000", "1000", 10, 11, 12, 13, resolverDestination)
    let directSymlink = directSandboxArguments(directPlan, "1000", "1000", 10, 11, 12, 13, resolverStubTarget)
    let regularIdx = directRegular.find("--ro-bind-data")
    let symlinkIdx = directSymlink.find("--ro-bind-data")
    if regularIdx < 0 or directRegular[regularIdx..regularIdx+2] != @["--ro-bind-data", "13", resolverDestination] or
        symlinkIdx < 2 or directSymlink[symlinkIdx-2..symlinkIdx+2] !=
          @["--tmpfs", resolverDirectory, "--ro-bind-data", "13", resolverStubTarget] or
        "--unshare-net" notin directSymlink:
      return false
    # Retired ordinary transport flags and app-local proxy prefixes cannot
    # select a different network path at either argument materializer.
    for retiredMode in ["online","offline","transparent"]:
      for bad in [payload,@[namedProxySession,"chromium"] & payload]:
        var rejected=false
        try:discard materializeNamedSandbox("chromium","launch","persistent","chromium",retiredMode,bad)
        except ValueError:rejected=true
        if not rejected:return false
    for topology in ["broker-private","broker-isolated","broker-host"]:
      var rejected=false
      try:discard materializeNamedSandbox("chromium","launch","persistent","chromium",topology,
          @[namedProxySession,"chromium"] & payload)
      except ValueError:rejected=true
      if not rejected:return false
    for browserId in ["chromium","microsoft-edge","vivaldi"]:
      let browserPolicy=projectBrowserPolicy(browserId, """{"ProxySettings":{"ProxyMode":"fixed_servers","ProxyServer":"old","ProxyBypassList":"*"},"DnsOverHttpsMode":"secure","DnsOverHttpsTemplates":"https://old.invalid/dns-query","UnrelatedPolicy":true}""")
      if browserPolicy["ProxySettings"] != (%*{"ProxyMode":"direct"}) or
          browserPolicy["DnsOverHttpsMode"].getStr!="off" or
          browserPolicy.hasKey("DnsOverHttpsTemplates") or
          not browserPolicy["UnrelatedPolicy"].getBool:return false
      let freshPolicy=projectBrowserPolicy(browserId,"{}")
      if freshPolicy["DnsOverHttpsMode"].getStr!="off":return false
    requireChromiumSupplementalPolicy("""{"UnrelatedPolicy":true}""")
    for bad in ["[]","{broken", """{"DnsOverHttpsMode":"secure"}""",
                """{"DnsOverHttpsMode":"off"}""", """{"DnsOverHttpsTemplates":"https://old.invalid/dns-query"}"""]:
      var rejected=false
      try:requireChromiumSupplementalPolicy(bad)
      except CatchableError:rejected=true
      if not rejected:return false
    let mullvad=projectBrowserPolicy("mullvad-browser", """{"policies":{"Proxy":{"Mode":"manual","Locked":true,"SSLProxy":"old","Passthrough":"*"},"DNSOverHTTPS":{"Enabled":true,"ProviderURL":"https://old.invalid/dns-query"},"Preferences":{"managed":true,"network.trr.mode":{"Value":3,"Status":"locked"}}}}""")
    let off=(%*{"Enabled":false,"Locked":true})
    if mullvad["policies"]["DNSOverHTTPS"]!=off or
        mullvad["policies"]["Preferences"].hasKey("network.trr.mode"):return false
    let merged=mergeMullvadPolicy(parseJson("""{"policies":{"Proxy":{"Mode":"manual","HTTPProxy":"vendor"},"DNSOverHTTPS":{"Enabled":true,"Locked":false},"Preferences":{"vendor":true,"managed":false,"network.trr.mode":{"Value":3,"Status":"locked"}}}}"""),mullvad)
    if not merged["policies"]["Preferences"]["vendor"].getBool or
        not merged["policies"]["Preferences"]["managed"].getBool or
        merged["policies"]["Preferences"].hasKey("network.trr.mode") or
        merged["policies"]["DNSOverHTTPS"]!=off or
        merged["policies"]["Proxy"] != (%*{"Mode":"none","Locked":true}):return false
    for bad in ["[]","{broken", """{"policies":[]}""",
                """{"policies":{"Preferences":[]}}"""]:
      var rejected=false
      try:discard projectBrowserPolicy("mullvad-browser",bad)
      except CatchableError:rejected=true
      if not rejected:return false
    if vivaldiVersions("FFMPEG_VERSIONS=\"8.3-153-S 8.2-152-Z\"\n") != @["8.3-153-S","8.2-152-Z"]:return false
    for invalid in ["FFMPEG_VERSIONS=\"../escape\"\n", "FFMPEG_VERSIONS=\"one\"\nFFMPEG_VERSIONS=\"two\"\n", "FFMPEG_VERSIONS=\"$(touch marker)\"\n"]:
      if vivaldiVersions(invalid).len!=0:return false
    var portalBytes=newJArray()
    for c in "/run/user/1000/doc":portalBytes.add(%(ord(c)))
    portalBytes.add(%0)
    let portal = %*{"type":"ay","data":[]}
    portal["data"].add(portalBytes)
    if not validDocumentResponse($portal,"/run/user/1000/doc") or
        validDocumentResponse($portal,"/run/user/1001/doc"):return false
    portalBytes.add(%65)
    if validDocumentResponse($portal,"/run/user/1000/doc"):return false
    const uuid="12345678-1234-4234-8234-123456789abc"
    let projectRecord="{\"version\":1,\"directory\":\"/home/fixture/Workspace\",\"installation_id\":\"" & uuid & "\"}"
    if projectInstallationUuid(projectRecord,"/home/fixture/Workspace")!=uuid:return false
    for bad in [projectRecord.replace("4234-8234","1234-8234"),
                projectRecord.replace("4234-8234","4234-7234"),
                projectRecord.replace("\"version\":1","\"version\":1,\"version\":1"),
                projectRecord.replace("/home/fixture/Workspace","/other")]:
      var rejected=false
      try:discard projectInstallationUuid(bad,"/home/fixture/Workspace")
      except CatchableError:rejected=true
      if not rejected:return false
    let normalBus=namedProxyPolicy(chromium,"persistent","launch")
    if normalBus.session!=busRequired or normalBus.system!=busOptional or
        "--talk=org.freedesktop.secrets" notin normalBus.sessionRules:return false
    let chatBus=namedProxyPolicy(profileFor(scopeManaged,"chatgpt"),"persistent","intel")
    if chatBus.system!=busOptional or "--talk=org.kde.StatusNotifierWatcher" in chatBus.sessionRules:return false
    for id in ["bitwarden","tutanota","vivaldi","spotify"]:
      let policy=namedProxyPolicy(profileFor(scopeManaged,id),"persistent","launch")
      let name=case id
        of "vivaldi":"org.mpris.MediaPlayer2.vivaldi.*"
        of "spotify":"org.mpris.MediaPlayer2.spotify"
        else:"org.freedesktop.StatusNotifierItem-2-1"
      if ("--own=" & name) notin policy.sessionRules:return false
      for rule in policy.sessionRules:
        if rule.startsWith("--own=") and rule!=("--own=" & name):return false
      if id=="tutanota" and policy.system!=busOptional:return false
    let codeBus=namedProxyPolicy(profileFor(scopeManaged,"code"),"persistent","launch")
    if "--talk=org.freedesktop.login1" in codeBus.systemRules or
        "--call=org.freedesktop.login1=org.freedesktop.login1.Manager.Inhibit@/org/freedesktop/login1" notin codeBus.systemRules or
        "--broadcast=org.freedesktop.login1=org.freedesktop.login1.Manager.PrepareForShutdown@/org/freedesktop/login1" notin codeBus.systemRules:return false
    let tor=profileFor(scopeManaged,"tor-browser")
    let torPrivate=namedProxyPolicy(tor,"ram","pure-privacy")
    let torNormal=namedProxyPolicy(tor,"ram","intel")
    if torPrivate.session!=busRequired or torPrivate.sessionRules.len!=0 or torPrivate.system!=busDisabled or
        torNormal.system!=busOptional or "--talk=org.freedesktop.UPower" in torNormal.systemRules:return false
    let privacyBus=namedProxyPolicy(chromium,"privacy","pure-privacy")
    if privacyBus.session!=busOptional or privacyBus.system!=busDisabled or
        "--talk=org.freedesktop.secrets" in privacyBus.sessionRules:return false
    let paths=ProxyPaths(sessionSocket:"/fixture/runtime/bus",systemSocket:"/fixture/system/bus")
    for bad in [@["--bind","/fixture/runtime/bus","/other"],
                @["--ro-bind","/fixture/runtime","/other"],
                @["--bind","/other","/fixture/system/bus"]]:
      var caller=plan
      caller.mounts=bad
      var rejected=false
      try:rejectCallerBusMounts(caller,paths)
      except ValueError:rejected=true
      if not rejected:return false
    var caller=plan
    caller.environment.add(["DBUS_SESSION_BUS_ADDRESS","unix:path=/other"])
    var rejectedBus=false
    try:rejectCallerBusMounts(caller,paths)
    except ValueError:rejectedBus=true
    if not rejectedBus:return false
    var restricted=parseSupervisorPlan(packet)
    restricted.mounts=mounts
    restricted.brokerOwned=true
    if restricted.online or restricted.payload!=payload or networkFlag(restricted)!="broker-isolated":return false
    discard sandboxArguments(restricted,"1000","1000",100,101,102,103)
    let camera="__INSTALLER_PATH_DIR_DEV__/video0"
    let hid="__INSTALLER_PATH_DIR_DEV__/hidraw0"
    let deviceMounts = @["--dir","__INSTALLER_PATH_DIR_DEV__/input",
      "--dev-bind",camera,camera,"--dev-bind",hid,hid]
    var noCamUsbHid = ApplicationPreferences()
    noCamUsbHid.resources[resCamera] = gateFalse
    noCamUsbHid.resources[resUsb] = gateFalse
    noCamUsbHid.resources[resHidraw] = gateFalse
    var noUsb = ApplicationPreferences()
    noUsb.resources[resUsb] = gateFalse
    var noGame = ApplicationPreferences()
    noGame.resources[resGameDevices] = gateFalse
    let emptyPrefs = ApplicationPreferences()
    if projectDeviceMounts(deviceMounts,chromium,"persistent",noCamUsbHid) !=
        deviceMounts[0..1]:return false
    if projectDeviceMounts(deviceMounts,chromium,"persistent",emptyPrefs) != deviceMounts:return false
    let usb="__INSTALLER_PATH_DIR_DEV__/bus/usb"
    let game="__INSTALLER_PATH_DIR_DEV__/input/event0"
    let gpu="__INSTALLER_PATH_DIR_DEV__/dri/renderD128"
    let controller=profileFor(scopeManaged,"retroarch")
    let wallet=profileFor(scopeManaged,"ledger-live")
    let browserDevices=peripheralSelection(chromium,"persistent",emptyPrefs)
    if not browserDevices.camera or not browserDevices.usb or not browserDevices.hotplug or
        not browserDevices.hid or browserDevices.game:return false
    let blocked=peripheralSelection(chromium,"persistent",noCamUsbHid)
    if blocked.camera or blocked.usb or blocked.hotplug or blocked.hid:return false
    let privacy=peripheralSelection(chromium,"privacy",emptyPrefs)
    if privacy.camera or privacy.usb or privacy.hotplug or privacy.hid or privacy.game:return false
    let controllerDevices=peripheralSelection(controller,"persistent",noUsb)
    if not controllerDevices.game or not controllerDevices.hid:return false
    var callerPeripheralRejected=false
    try:discard projectDeviceMounts(deviceMounts,chromium,"persistent",emptyPrefs,nativePeripherals=false)
    except ValueError:callerPeripheralRejected=true
    if not callerPeripheralRejected:return false
    var callerGpuRejected=false
    try:discard projectDeviceMounts(@["--dev-bind",gpu,gpu],chromium,"persistent",emptyPrefs,nativePeripherals=false)
    except ValueError:callerGpuRejected=true
    if not callerGpuRejected:return false
    var graphicsPlan=parseSupervisorPlan(packet)
    graphicsPlan.mounts=mounts
    graphicsPlan.online=true
    graphicsPlan.brokerOwned=true
    let fixtureGpu=GpuSelection(available:true,vendor:"intel",pci:"0000:00:02.0",
      node:"dri/renderD128",bindings: @[GpuNode(name:"dri/renderD128")])
    prepareGraphics(graphicsPlan, fixtureGpu)
    if graphicsPlan.payload[1..3] != @["--render-node-override=" & gpu,
        "--hardware-video-device-path=" & gpu, "--"] or
        environmentFields(graphicsPlan.environment).getOrDefault("MOZ_DRM_DEVICE") != gpu:return false
    discard sandboxArguments(graphicsPlan,"1000","1000",100,101,102,103)
    var duplicateRejected=false
    try:prepareGraphics(graphicsPlan, fixtureGpu)
    except ValueError:duplicateRejected=true
    if not duplicateRejected:return false
    let usbNode=usb & "/001/002"
    if projectDeviceMounts(@["--dev-bind",usb,usb],chromium,"persistent",noUsb).len != 0:return false
    if projectDeviceMounts(@["--dev-bind",usbNode,usbNode],wallet,"persistent",emptyPrefs) !=
        @["--dev-bind",usbNode,usbNode]:return false
    if projectDeviceMounts(@["--dev-bind",game,game],controller,"persistent",noGame).len != 0:return false
    if projectDeviceMounts(@["--dev-bind",gpu,gpu],chromium,"persistent",noCamUsbHid) !=
        @["--dev-bind",gpu,gpu]:return false
    for (deviceProfile,backend,badMounts) in [
        (offline,"persistent",@["--dev-bind",camera,camera]),
        (chromium,"privacy",@["--dev-bind",camera,camera]),
        (chromium,"persistent",@["--dev-bind",game,game]),
        (chromium,"persistent",@["--dev-bind",camera,"/fixture/alias"]),
        (chromium,"persistent",@["--dev-bind","/fixture/device","/fixture/device"]),
        (chromium,"persistent",@["--bind",camera,camera]),
        (controller,"persistent",@["--dev-bind","__INSTALLER_PATH_DIR_DEV__/input","__INSTALLER_PATH_DIR_DEV__/input"]),
        (chromium,"persistent",@["--dev-bind",camera,camera,"--dev-bind",camera,camera]),
        (chromium,"persistent",@["--dev-bind",camera])]:
      var rejected=false
      try:discard projectDeviceMounts(badMounts,deviceProfile,backend,emptyPrefs)
      except ValueError:rejected=true
      if not rejected:return false
  let prepared=sandboxArguments(plan,"1000","1000",100,101,102,103)
  var chatPacket = packet[0..<7] & environment &
    @[profileFor(scopeManaged,"chatgpt").executable,"--"]
  chatPacket[1]="chatgpt"
  var chatPlan=parseSupervisorPlan(chatPacket)
  chatPlan.mounts=mounts
  chatPlan.brokerOwned=true
  let chatPrepared=sandboxArguments(chatPlan,"1000","1000",100,101,102,103)
  if chatPlan.hostNetwork or chatPlan.online or "--share-net" in chatPrepared:return false
  chatPlan.brokerOwned=false
  chatPlan.online=false
  chatPlan.hostNetwork=false
  chatPlan.brokerDns="-"
  chatPlan.brokerDnsMode="none"
  let localOfflinePrepared=sandboxArguments(chatPlan,"1000","1000",100,101,102,103)
  if "--unshare-all" notin localOfflinePrepared or "--share-net" in localOfflinePrepared or
      "local-isolated" notin localOfflinePrepared or
      workloadResolverContents(chatPlan.brokerDns,"isolated",chatPlan.brokerDnsMode).len==0:
    return false
  chatPlan.hostNetwork=true
  var hostDenied=false
  try:discard sandboxArguments(chatPlan,"1000","1000",100,101,102,103)
  except ValueError:hostDenied=true
  if not hostDenied:return false
  var altered=packet
  altered[5]="host"
  var rejectedHost=false
  try:discard parseSupervisorPlan(altered)
  except ValueError:rejectedHost=true
  if not rejectedHost:return false
  var prefixed=packet[0..<(packet.len-payload.len)] & @[namedProxySession,"chromium"] & payload
  var rejectedPrefix=false
  try:discard parseSupervisorPlan(prefixed)
  except ValueError:rejectedPrefix=true
  if not rejectedPrefix:return false
  if prepared[^1]!="" or not plan.online or plan.proxies.len!=0: return false
  if "--unshare-all" notin prepared or "LABWC_PAYLOAD_LD_LIBRARY_PATH" notin prepared or
      "LD_LIBRARY_PATH" in prepared: return false
  for index in [0,2,3,4,5,6]:
    var altered=packet
    altered[index]="invalid"
    var rejected=false
    try: discard parseSupervisorPlan(altered)
    except ValueError: rejected=true
    if not rejected:return false
  for bad in [@["--share-net"], @["--setenv","X","y"], @["--uid","0"],
              @["--tmpfs","__INSTALLER_PATH_DIR_TMP__"], @["--bind","/fixture"],
              @["--bind","/fixture","__INSTALLER_PATH_DIR_TMP__"],
              @["--ro-bind","/fixture","__INSTALLER_PATH_DIR_VAR__"],
              @["--chmod","0700","__INSTALLER_PATH_DIR_DEV__/shm"]]:
    var rejected=false
    try: discard buildNamedMounts(bad,"1000","1000","/home/fixture","")
    except ValueError: rejected=true
    if not rejected: return false
  for bad in [@["LD_AUDIT","x"], @["LABWC_PAYLOAD_LD_PRELOAD","x"],
              @["A","1","A","2"], @["BAD-NAME","x"], @["A"]]:
    var rejected=false
    try: discard namedEnvironmentArguments(bad)
    except ValueError: rejected=true
    if not rejected: return false
  true

when defined(torrentLauncher) and not defined(configuredSupervisor):
  include native_torrent_session
