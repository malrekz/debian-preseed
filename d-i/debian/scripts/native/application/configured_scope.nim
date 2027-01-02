## Configured package-client scope, not a named application backend.
## The existing user-manager service owns the cgroup. Only explicitly
## configured, system-owned executables receive this fixed private network
## and PID namespace; arbitrary command prefixes and mount options are absent.
import std/[os, posix, strutils, tables]
import native_environment, native_trusted_paths, native_session_account
import native_resolver, native_descriptors, native_app_plan, native_app_registry, native_dbus_proxy
import native_app_preferences, native_deadlines, managed_network_workload_ipc
export native_resolver

const
  tmpRoot = "__INSTALLER_PATH_DIR_TMP__"
  ownerAnchor = "__INSTALLER_PATH_DIR_USR__"
  policyRoot = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps"
  defaultsPath = "__INSTALLER_PATH_DIR_ETC__/labwc/desktop.conf"
  forwardedNames = "LABWC_CONFIGURED_ENVIRONMENT_NAMES"
  gatePath = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"
  executorPath* = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-configured-payload"
  xwaylandRoot = "__INSTALLER_PATH_DIR_OPT__/xwayland"

type
  ConfiguredPlan* = object
    app*, desktopId*, kind*, mode*, cwd*, resolver*, environment*, runtime*, wayland*: string
    policyRevision*, generationDigest*, profile*: string
    brokerFd*: cint
    online*, hostNetwork*: bool
    payload*: seq[string]
  ConfiguredAdmission* = object
    preferences*: ApplicationPreferences
    generation*: string
    policyRevision*: string
    profile*: string
  PrivateResources* = object
    files*: array[2,cint]

proc reject(reason = "configured client scope rejected") {.noreturn.} =
  raise newException(ValueError, reason)

proc normalizedPath(path: string): bool =
  if path.len == 0 or path.len > 4096 or path[0] != '/': return false
  if path == "/": return true
  for ch in path:
    if ord(ch)<32 or ord(ch)==127: return false
  for part in path[1..^1].split('/'):
    if part in ["", ".", ".."]: return false
  true

proc validForwardedName(name:string):bool =
  if name.len notin 1..1024 or name[0] notin {'a'..'z','A'..'Z','_'}:return false
  for ch in name:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_'}:return false
  if name.startsWith("LD_") or name.startsWith("BASH_FUNC_") or
      name.startsWith("LABWC_PAYLOAD_") or
      (name.startsWith("DBUS_") and name != "DBUS_SESSION_BUS_ADDRESS") or
      (name.startsWith("SYSTEMD_") and name!="SYSTEMD_COLORS") or
      (name.startsWith("VK_") and name notin ["VK_LOADER_DEBUG", "VK_DRIVER_FILES", "VK_ICD_FILENAMES"]) or
      (name.startsWith("__VK_") and name != "__VK_LAYER_NV_optimus"):return false
  name notin ["DISPLAY","XAUTHORITY","GTK_THEME","LABWC_MENU_ACTION_WAIT",
    "PYTHONPATH","PYTHONHOME","BASH_ENV","ENV","ELECTRON_RUN_AS_NODE",
    "ELECTRON_NO_SANDBOX","NODE_OPTIONS",forwardedNames,"DBUS_SYSTEM_BUS_ADDRESS",
    "GLIBC_TUNABLES","GCONV_PATH","LOCPATH",
    "LABWC_NATIVE_APP_SESSION_UNIT","LABWC_MANAGED_APP_SESSION_UNIT",
    "LABWC_MANAGED_WAYLAND_COMPAT_SESSION_UNIT","LABWC_SESSION_NESTED",
    "LABWC_WAYBAR_STATE_BUTTON","LABWC_WAYBAR_ACTION_ID","LABWC_TERMINAL_TITLE"]

const validConfiguredVulkanIcds = [
  ownerAnchor & "/share/vulkan/icd.d/nvidia_icd.json",
  ownerAnchor & "/share/vulkan/icd.d/intel_icd.json",
  ownerAnchor & "/share/vulkan/icd.d/intel_icd.x86_64.json",
  ownerAnchor & "/share/vulkan/icd.d/intel_hasvk_icd.json",
  ownerAnchor & "/share/vulkan/icd.d/intel_hasvk_icd.x86_64.json",
  ownerAnchor & "/share/vulkan/icd.d/radeon_icd.json",
  ownerAnchor & "/share/vulkan/icd.d/radeon_icd.x86_64.json",
]

proc validateConfiguredEnvironment*(records: openArray[string]) =
  for record in records:
    let split=record.find('=')
    if split<=0: reject()
    let name = record[0..<split]
    let value = record[split+1..^1]
    if not validForwardedName(name): reject()
    if name in ["VK_DRIVER_FILES", "VK_ICD_FILENAMES"]:
      if value notin validConfiguredVulkanIcds: reject()
    elif name == "__VK_LAYER_NV_optimus":
      if value != "NVIDIA_only": reject()

proc configuredEnvironmentNames(raw:string):seq[string] =
  if raw.len notin 1..8192:reject()
  result=raw.split(' ')
  if result.len notin 1..128:reject()
  var previous=""
  for name in result:
    # The dispatcher publishes one sorted canonical list, not arbitrary
    # manager state, duplicate names or an unbounded environment enumeration.
    if not validForwardedName(name) or name<=previous:reject()
    previous=name

proc forwardedEnvironment*(raw:string; source:Table[string,string]):string =
  var total=0
  for name in configuredEnvironmentNames(raw):
    if not source.hasKey(name):reject()
    let value=source[name]
    total+=value.len
    if value.len>65536 or total>262144:reject()
    appendEnvironment(result,name,value)
  validateConfiguredEnvironment(parseEnvironmentBlock(result))

proc readConfiguredEnvironment*():string =
  let raw=getEnv(forwardedNames)
  var source=initTable[string,string]()
  for name in configuredEnvironmentNames(raw):
    if not existsEnv(name):reject()
    source[name]=getEnv(name)
  forwardedEnvironment(raw,source)

proc parseConfiguredRequest*(arguments:openArray[string]; cwd,environment:string):ConfiguredPlan =
  if arguments.len notin 5..4096 or arguments[0] notin ["wayland","electron"] or
      arguments[1] notin ["launch","intel","nvidia"] or arguments[3]!="--":reject()
  result.kind=arguments[0]
  result.mode=arguments[1]
  result.desktopId=arguments[2]
  result.brokerFd= -1.cint
  if not validDesktopId(result.desktopId):reject()
  let stem=result.desktopId[0..^9].toLowerAscii()
  if stem in ["podman","codex","chatgpt","discord","zoom","qbittorrent"]:reject()
  result.app=result.desktopId
  result.cwd=cwd
  if not normalizedPath(cwd):reject()
  let records=parseEnvironmentBlock(environment)
  validateConfiguredEnvironment(records)
  if "LABWC_SESSION_APP=1" notin records:reject()
  result.environment=environment
  result.payload = @arguments[4..^1]
  let executable=result.payload[0]
  if executable.len notin 2..4096 or executable[0]!='/':reject()
  for ch in executable:
    if ord(ch)<32 or ord(ch)==127:reject()
  if result.kind=="electron":
    for argument in result.payload[1..^1]:
      var key=argument.split('=',maxsplit=1)[0].toLowerAscii()
      if key.startsWith("-") and not key.startsWith("--"):key="-" & key
      if key in ["--no-sandbox","--no-zygote","--single-process","--disable-gpu-sandbox",
          "--disable-namespace-sandbox","--disable-seccomp-filter-sandbox","--disable-sandbox",
          "--in-process-gpu"]:reject()
  var bytes=0
  for argument in result.payload:
    if '\0' in argument or argument.len>131071:reject()
    bytes+=argument.len+1
    if bytes>maxSandboxArgumentBytes:reject()

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int configured_executable(const char *path,uid_t owner) {
    char real[PATH_MAX],parent[PATH_MAX];
    struct stat s;
    if(!realpath(path,real)||strcmp(real,path)||lstat(path,&s)||
       !S_ISREG(s.st_mode)||s.st_uid!=owner||(s.st_mode&0022)||access(path,X_OK)) return 0;
    size_t len=strnlen(path,sizeof parent);
    if(len>=sizeof parent) return 0;
    memcpy(parent,path,len+1);
    for(char *slash=strrchr(parent,'/');slash;slash=strrchr(parent,'/')) {
        if(slash==parent) {
            if(lstat("/",&s)||!S_ISDIR(s.st_mode)||s.st_uid!=owner||(s.st_mode&0022))return 0;
            break;
        }
        *slash=0;
        if(lstat(parent,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=owner||(s.st_mode&0022))return 0;
    }
    return 1;
}
static int configured_same_file(const char *candidate,const char *path) {
    char real[PATH_MAX];
    return realpath(candidate,real)&&!strcmp(real,path);
}

""".}
proc executableRaw(path: cstring; owner: uint32): cint {.importc: "configured_executable", nodecl.}
proc sameFileRaw(candidate,path: cstring): cint {.importc: "configured_same_file", nodecl.}

proc admitConfigured*(plan: var ConfiguredPlan): ConfiguredAdmission =
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  requireManagedSession(plan.desktopId,configured=true)
  validateConfiguredIdentity(account,parseEnvironmentBlock(plan.environment))
  plan.runtime = account.runtime
  for record in parseEnvironmentBlock(plan.environment):
    if record.startsWith("WAYLAND_DISPLAY="):
      plan.wayland = account.runtime & "/" & record["WAYLAND_DISPLAY=".len..^1]
  let owner = systemOwnerUid(ownerAnchor)
  # Reject named/service-reserved identities and aliases into named routes.
  if optionalApplicationFromDesktop(ownerAnchor, policyRoot, plan.desktopId).len > 0:
    reject()
  let prefs = genericPreferences(ownerAnchor, policyRoot, plan.desktopId,
    allowEnrolledProfile = true)
  if not prefs.overlayPresent or (not hasNetworkSelectors(prefs) and not prefs.networkDisabled()):
    reject("configured generic app missing overlay or network policy")
  if admittedGenericMode(prefs, plan.mode, allowEnrolledProfile = true) != plan.mode:
    reject()
  admitConfiguredAcceleration(readTrustedFile(ownerAnchor,defaultsPath,65536),plan.mode)
  # Resolve aliases again in the actual user-service filesystem. An
  # executable chosen by a desktop entry is not authority for this scope.
  plan.payload[0]=expandFilename(plan.payload[0])
  if plan.kind=="electron" and extractFilename(plan.payload[0]) in
      ["sh","bash","dash","zsh","fish"]:reject()
  if executableRaw(plan.payload[0].cstring,owner)==0 or
      executableRaw(executorPath.cstring,owner)==0: reject()
  for profile in applicationProfiles:
    for candidate in @[profile.executable,profile.privacyExecutable] &
        profile.candidates & profile.privacyCandidates:
      if candidate.len>0 and sameFileRaw(candidate.cstring,plan.payload[0].cstring)!=0:reject()
  if prefs.networkDisabled():
    plan.online = false
    plan.hostNetwork = false
    plan.policyRevision = prefs.policyRevision
    plan.generationDigest = ""
    plan.profile = "isolated"
    plan.brokerFd = -1.cint
    plan.resolver = "# Networking is disabled.\n"
    return ConfiguredAdmission(
      preferences: prefs,
      generation: "",
      policyRevision: prefs.policyRevision,
      profile: "isolated",
    )
  let deadline = deadlineAfter(workloadClientHandoffTimeoutMs)
  var broker = -1.cint
  try:
    broker = connectWorkload(deadline, [])
  except BrokerUnavailableError:
    stderr.writeLine("managed sandbox native supervisor: broker unavailable; launching " &
      plan.desktopId & " in isolated offline sandbox")
    plan.online = false
    plan.hostNetwork = false
    plan.policyRevision = prefs.policyRevision
    plan.generationDigest = ""
    plan.profile = "isolated"
    plan.brokerFd = -1.cint
    plan.resolver = "# Networking is disabled.\n"
    return ConfiguredAdmission(
      preferences: prefs,
      generation: "",
      policyRevision: prefs.policyRevision,
      profile: "isolated",
    )
  var transferred = false
  defer:
    if not transferred and broker >= 3: discard posix.close(broker)
  sendWorkloadUntil(broker, WorkloadFrame(operation: woConfiguredQuery, identity: plan.desktopId),
    [], deadline, [])
  let genFrame = awaitWorkload(broker, deadline, [])
  if genFrame.operation != woGeneration or genFrame.identity != plan.desktopId or
      genFrame.policyRevision != prefs.policyRevision:
    reject()
  plan.online = not prefs.networkDisabled() and genFrame.topology != "isolated"
  plan.hostNetwork = genFrame.topology == "host"
  plan.policyRevision = prefs.policyRevision
  plan.generationDigest = genFrame.generation
  plan.profile = prefs.network.profile
  plan.brokerFd = broker
  plan.resolver = "# Pending broker DNS receipt.\n"
  transferred = true
  result = ConfiguredAdmission(
    preferences: prefs,
    generation: genFrame.generation,
    policyRevision: prefs.policyRevision,
    profile: prefs.network.profile,
  )

proc closeResources*(resources: var PrivateResources): bool =
  result=true
  for fd in resources.files.mitems:
    if fd>=3:
      if posix.close(fd)!=0:result=false
      fd = -1

proc filteredConfiguredEnvironment*(plan: ConfiguredPlan; systemEndpoint: string): string =
  let records = parseEnvironmentBlock(plan.environment)
  validateConfiguredEnvironment(records)
  for record in records:
    if not record.startsWith("DBUS_"):
      result.add(record & '\0')
  appendEnvironment(result, "DBUS_SESSION_BUS_ADDRESS", "unix:path=" & plan.runtime & "/bus")
  appendEnvironment(result, "DBUS_SYSTEM_BUS_ADDRESS", temporarySystemAddress(plan.runtime, systemEndpoint))

proc createResources*(plan: ConfiguredPlan; systemEndpoint: string): PrivateResources =
  ## No host pathname ever contains the configured resolver or environment.
  ## Bubblewrap consumes the resolver bytes; the payload executor consumes
  ## the separately sealed environment directly without a filesystem copy.
  if plan.resolver.len==0 or plan.resolver.len>maxResolverBytes:reject()
  validateConfiguredEnvironment(parseEnvironmentBlock(plan.environment))
  result.files = [-1.cint,-1.cint]
  try:
    result.files[0]=createSealedData(plan.resolver,maxResolverBytes)
    result.files[1]=createSealedData(filteredConfiguredEnvironment(plan,systemEndpoint),MaxEnvironmentBytes)
  except CatchableError:
    discard closeResources(result)
    raise

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <sys/stat.h>
#include <unistd.h>
static int configured_resolver_init(const char *path) {
    int fd = open(path, O_CREAT | O_EXCL | O_WRONLY | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    const char initial[] = "# Networking is disabled.\n";
    ssize_t n = write(fd, initial, sizeof(initial) - 1);
    int rc = (n == (ssize_t)(sizeof(initial) - 1)) ? 0 : -1;
    if (close(fd) != 0) rc = -1;
    return rc;
}
static int configured_resolver_commit(const char *path, const char *data, size_t len) {
    int fd = open(path, O_WRONLY | O_TRUNC | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) != 0 || !S_ISREG(st.st_mode) || st.st_uid != getuid() ||
        st.st_nlink != 1 || fchmod(fd, 0600) != 0) {
        close(fd);
        return -1;
    }
    size_t written = 0;
    while (written < len) {
        ssize_t n = write(fd, data + written, len - written);
        if (n <= 0) {
            if (n < 0 && errno == EINTR) continue;
            close(fd);
            return -1;
        }
        written += (size_t)n;
    }
    return close(fd) == 0 ? 0 : -1;
}
""".}
proc configuredResolverInitRaw(path: cstring): cint {.importc: "configured_resolver_init", nodecl.}
proc configuredResolverCommitRaw(path, data: cstring; len: csize_t): cint {.importc: "configured_resolver_commit", nodecl.}

proc initConfiguredResolver*(path: string) =
  ## Create a private 0600 fail-closed resolver file inside the per-launch
  ## sandbox directory before Bubblewrap bind-mounts its exact inode.
  if not normalizedPath(path) or configuredResolverInitRaw(path.cstring) != 0: reject()

proc commitConfiguredResolver*(path, content: string) =
  ## Atomically update the already-bound resolver inode with the broker-issued
  ## MN2 receipt before unblocking the payload.
  if not normalizedPath(path) or content.len == 0 or content.len > maxResolverBytes or
      configuredResolverCommitRaw(path.cstring, content.cstring, csize_t(content.len)) != 0:
    reject()

proc configuredArguments*(plan: ConfiguredPlan; files: array[2,cint]; uid, gid: string;
                          info, blocked, authorization: cint; maskXwayland: bool;
                          sessionEndpoint, systemEndpoint: string;
                          resolverPath = "";
                          resolverTarget = resolverDestination): seq[string] =
  if uid=="0" or not validResolverMountTarget(resolverTarget): reject()
  let descriptors = [files[0],files[1],info,blocked,authorization]
  for i,fd in descriptors:
    if fd<3:reject()
    for j in 0..<i:
      if descriptors[j]==fd:reject()
  result = @["--die-with-parent","--new-session","--unshare-user","--unshare-pid",
    (if plan.hostNetwork: "--share-net" else: "--unshare-net"),
    "--unshare-ipc","--unshare-uts","--uid",uid,"--gid",gid,
    "--bind","/","/","--proc","__INSTALLER_PATH_DIR_PROC__","--tmpfs",tmpRoot,
    "--chdir",plan.cwd,"--cap-drop","ALL","--clearenv"]
  if plan.runtime != "__INSTALLER_PATH_DIR_RUN_USER__/" & uid or
      not plan.wayland.startsWith(plan.runtime & "/wayland-") or
      not normalizedPath(plan.wayland) or
      not validRuntimeName(plan.wayland[plan.runtime.len+1..^1]): reject()
  result.add(temporaryBusMounts(plan.runtime, sessionEndpoint, systemEndpoint))
  # Mount the resolver after temporaryBusMounts (--tmpfs /run) so symlinked
  # /etc/resolv.conf targets under /run/systemd/resolve/ land inside the fresh
  # private /run tmpfs instead of failing on Bubblewrap's symlink guard.
  if resolverTarget != resolverDestination:
    result.add(["--dir", "__INSTALLER_PATH_DIR_RUN__/systemd", "--dir", resolverDirectory])
  if resolverPath.len > 0:
    if not normalizedPath(resolverPath): reject()
    result.add(["--ro-bind", resolverPath, resolverTarget])
  else:
    result.add(["--ro-bind-data", $files[0], resolverTarget])
  result.add(["--bind", plan.wayland, plan.wayland])
  if maskXwayland: result.add(["--tmpfs",xwaylandRoot])
  result.add(["--info-fd",$info,"--block-fd",$blocked,"--",gatePath,"--normal",$authorization,
    executorPath,$files[1]])
  result.add(plan.payload)

proc configuredSelfTest*(): bool =
  if not accountSelfTest():return false
  let request = @["wayland","launch","fixture.desktop","--","/usr/bin/true","literal",""]
  let source = {"LABWC_SESSION_APP":"1","PATH":"/usr/bin:/bin",
    "TOKEN":"literal; $HOME\nvalue","UNRELATED_MANAGER_SECRET":"private"}.toTable
  let environment=forwardedEnvironment("LABWC_SESSION_APP PATH TOKEN",source)
  if environment!="LABWC_SESSION_APP=1\0PATH=/usr/bin:/bin\0TOKEN=literal; $HOME\nvalue\0":return false
  for names in ["","TOKEN TOKEN","TOKEN PATH","TOKEN  PATH","MISSING",
      "bad-name","LD_PRELOAD","DISPLAY",forwardedNames]:
    var rejected=false
    try:discard forwardedEnvironment(names,source)
    except ValueError:rejected=true
    if not rejected:return false
  var plan=parseConfiguredRequest(request,"/home/fixture",environment)
  plan.resolver="# Networking is disabled.\n"
  validateResolver(plan.resolver,false,"")
  let defaults="LABWC_INTEL_ACCELERATION_AVAILABLE='true'\nLABWC_NVIDIA_ACCELERATION_AVAILABLE=false\n"
  admitConfiguredAcceleration(defaults,"intel")
  admitConfiguredAcceleration(defaults,"launch")
  for data in [defaults,defaults & "LABWC_NVIDIA_ACCELERATION_AVAILABLE=true\n",""]:
    var rejected=false
    try:admitConfiguredAcceleration(data,"nvidia")
    except ValueError:rejected=true
    if not rejected:return false
  plan.runtime="__INSTALLER_PATH_DIR_RUN_USER__/1000"
  plan.wayland=plan.runtime & "/wayland-0"
  let session=plan.runtime & "/labwc-temporary-sandbox-Ab1234/session-bus"
  let system=plan.runtime & "/labwc-temporary-sandbox-Ab1234/system-bus"
  let command=configuredArguments(plan,[20.cint,21.cint],"1000","1000",10,11,12,true,session,system)
  if session notin command or system notin command or plan.runtime & "/bus" notin command:return false
  let filtered=filteredConfiguredEnvironment(plan,system)
  if ("DBUS_SESSION_BUS_ADDRESS=unix:path=" & plan.runtime & "/bus\0") notin filtered:return false
  let resolverIndex=command.find("--ro-bind-data")
  let executorIndex=command.find(executorPath)
  if resolverIndex<0 or command[resolverIndex..resolverIndex+2]!=
      @["--ro-bind-data","20","__INSTALLER_PATH_DIR_ETC__/resolv.conf"] or
      executorIndex<0 or command[executorIndex+1]!="21":return false
  let symlinkCmd=configuredArguments(plan,[20.cint,21.cint],"1000","1000",10,11,12,true,session,system,
    resolverTarget=resolverStubTarget)
  let runTmpfsIndex=symlinkCmd.find("__INSTALLER_PATH_DIR_RUN__")
  let stubIndex=symlinkCmd.find(resolverStubTarget)
  if runTmpfsIndex<0 or stubIndex<=runTmpfsIndex or
      symlinkCmd[stubIndex-6..stubIndex]!=
        @["--dir","__INSTALLER_PATH_DIR_RUN__/systemd","--dir",resolverDirectory,
          "--ro-bind-data","20",resolverStubTarget]:return false
  if classifyResolverLinkTarget("../run/systemd/resolve/stub-resolv.conf")!=resolverStubTarget or
      classifyResolverLinkTarget(resolverDirectTarget)!=resolverDirectTarget:return false
  for badLink in ["","../etc/shadow","/tmp/evil","stub-resolv.conf"]:
    var rejected=false
    try:discard classifyResolverLinkTarget(badLink)
    except ValueError:rejected=true
    if not rejected:return false
  var badTargetRejected=false
  try:discard configuredArguments(plan,[20.cint,21.cint],"1000","1000",10,11,12,true,session,system,
    resolverTarget="/tmp/evil")
  except ValueError:badTargetRejected=true
  if not badTargetRejected:return false
  for bad in [[2.cint,21.cint],[20.cint,20.cint],[10.cint,21.cint],
              [20.cint,11.cint],[12.cint,21.cint]]:
    var rejected=false
    try:discard configuredArguments(plan,bad,"1000","1000",10,11,12,true,session,system)
    except ValueError:rejected=true
    if not rejected:return false
  if command[^1]!="" or "--unshare-pid" notin command or "--unshare-net" notin command or
      "--share-net" in command or xwaylandRoot notin command or
      "TOKEN=literal; $HOME\nvalue" in command:return false
  let aliasRequest = @["wayland","launch","fixture.desktop","--","/usr/bin/../bin/true"]
  if parseConfiguredRequest(aliasRequest,"/home/fixture",environment).payload[0]!=aliasRequest[4]:
    return false
  for bad in ["--no-sandbox","-disable-gpu-sandbox=false","--NO-ZYGOTE"]:
    var rejected=false
    try:discard parseConfiguredRequest(@["electron","launch","fixture.desktop","--","/usr/bin/true",bad],
      "/home/fixture",environment)
    except ValueError:rejected=true
    if not rejected:return false
  for index in 0..4:
    var altered=request
    altered[index]="invalid/relative"
    var rejected=false
    try:discard parseConfiguredRequest(altered,"/home/fixture",environment)
    except ValueError:rejected=true
    if not rejected:return false
  for bad in ["DISPLAY=:0","XAUTHORITY=/fixture","LD_PRELOAD=/fixture","LD_LIBRARY_PATH=/fixture",
              "BASH_FUNC_test=bad","PYTHONPATH=/fixture","ELECTRON_RUN_AS_NODE=1","NODE_OPTIONS=--inspect",
              "LABWC_CONFIGURED_ENVIRONMENT_NAMES=TOKEN","DBUS_STARTER_ADDRESS=unix:abstract=bad","GLIBC_TUNABLES=bad","GCONV_PATH=/foreign",
              "VK_INSTANCE_LAYERS=bad","VK_DRIVER_FILES=/tmp/evil.json",
              "VK_ICD_FILENAMES=" & ownerAnchor & "/share/vulkan/icd.d/evil.json",
              "__VK_LAYER_NV_optimus=bad"]:
    var rejected=false
    try:discard parseConfiguredRequest(request,"/home/fixture",environment & bad & '\0')
    except ValueError:rejected=true
    if not rejected:return false
  let vkEnv = environment &
    "VK_DRIVER_FILES=" & ownerAnchor & "/share/vulkan/icd.d/intel_icd.x86_64.json\0" &
    "VK_ICD_FILENAMES=" & ownerAnchor & "/share/vulkan/icd.d/intel_icd.x86_64.json\0" &
    "__VK_LAYER_NV_optimus=NVIDIA_only\0"
  discard parseConfiguredRequest(request,"/home/fixture",vkEnv)
  let vkForkyEnv = environment &
    "VK_DRIVER_FILES=" & ownerAnchor & "/share/vulkan/icd.d/intel_icd.json\0" &
    "VK_ICD_FILENAMES=" & ownerAnchor & "/share/vulkan/icd.d/intel_icd.json\0"
  discard parseConfiguredRequest(request,"/home/fixture",vkForkyEnv)
  for app in ["podman","codex","discord","zoom","qbittorrent","chatgpt","../other"]:
    var altered=request
    altered[2]=app
    var rejected=false
    try:discard parseConfiguredRequest(altered,"/home/fixture",environment)
    except ValueError:rejected=true
    if not rejected:return false
  for bad in ["nameserver 1.1.1.1\n","nameserver 10.1.1.1\noptions timeout:2 attempts:3\nsearch bad\nnameserver 8.8.8.8\n",
              "nameserver 10.1.1.1\noptions timeout:2 attempts:3\nsearch -bad\n"]:
    var rejected=false
    try: validateResolver(bad,true,"10.1.1.1")
    except ValueError: rejected=true
    if not rejected:return false
  validateResolver("nameserver 10.1.1.1\noptions timeout:2 attempts:3\nsearch home.arpa .\n",true,"10.1.1.1")
  let base="nameserver 10.1.1.1\noptions timeout:2 attempts:3\n"
  if resolverFromSnapshot("nameserver 8.8.8.8\noptions edns0\n","10.1.1.1")!=base:return false
  if resolverFromSnapshot("search initial.example\nnameserver 127.0.0.53\nsearch home.arpa . # local\n","10.1.1.1")!=
      base & "search home.arpa .\n":return false
  if resolverFromSnapshot("search b\xC3\xBCro.example\n","10.1.1.1")!=base & "search xn--bro-hoa.example\n":return false
  for bad in ["search ../escape\n","search ~vpn.example\n","search lan..\n",
      "search -bad\n","search " & repeat("a ",33),repeat('x',65537),"search bad\0name\n"]:
    var rejected=false
    try:discard resolverFromSnapshot(bad,"10.1.1.1")
    except ValueError:rejected=true
    if not rejected:return false
  true
