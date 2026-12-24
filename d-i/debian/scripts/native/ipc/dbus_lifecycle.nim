## Direct filtered proxy ownership, readiness and shared cleanup deadlines.
## The packaged xdg-dbus-proxy process remains the only persistent proxy.
import std/[posix, strutils]
import native_dbus_proxy, native_sandbox_process, native_deadlines, native_trusted_paths
import native_app_preferences
export native_dbus_proxy

type
  ProxySpec* = object
    root*, name*, address*: string
    rules*: seq[string]
  OwnedProxy* = object
    spec*: ProxySpec
    child*: OwnedChild
    lifecycle*: cint
    identity*: SocketIdentity
    ready*, retired*: bool

proc endpoint*(spec: ProxySpec): string = spec.root & "/" & spec.name

proc startOwnedProxy*(spec: ProxySpec; paths: ProxyPaths; launcher: string;
                      environment: seq[string]; prefix: seq[string] = @[]): OwnedProxy =
  # Pure grammar admission before starting a process. The fixed launcher
  # independently verifies real upstream, directory, socket and executable.
  discard proxyCommand(paths, 3, spec.root, spec.name, spec.address, spec.rules)
  var pair = streamPair()
  defer:
    closeOwned(pair[0])
    closeOwned(pair[1])
  result = OwnedProxy(spec: spec, child: emptyChild(), lifecycle: -1)
  result.child = spawnOwned(prefix & @[launcher, $pair[1], spec.root, spec.name, spec.address] & spec.rules,
                            environment, [pair[1]], false)
  closeOwned(pair[1])
  result.lifecycle = pair[0]
  pair[0] = -1

proc admitReadiness*(proxy: var OwnedProxy; uid: uint32) =
  if proxy.ready or readChunk(proxy.lifecycle, 1).len != 1:
    raise newException(IOError, "filtered proxy readiness failed")
  proxy.identity = socketIdentity(endpoint(proxy.spec), uid)
  proxy.ready = true

proc verifyReady*(proxy: OwnedProxy; uid: uint32) =
  if not proxy.ready or not proxy.identity.known:
    raise newException(ValueError, "filtered proxy is not ready")
  let current = socketIdentity(endpoint(proxy.spec), uid)
  if current.device != proxy.identity.device or current.inode != proxy.identity.inode:
    raise newException(ValueError, "filtered proxy endpoint identity changed")

proc waitPhase(proxies: var seq[OwnedProxy]; deadline: int64; ok: var bool) =
  for proxy in proxies.mitems:
    if proxy.retired or proxy.child.pid <= 1: continue
    let status = waitChild(proxy.child, deadline)
    if status >= 0: proxy.retired = true
    elif status == -2: ok = false

proc stopOwnedProxies*(proxies: var seq[OwnedProxy]; uid: uint32; absoluteDeadline = -1'i64): bool =
  # EOF every lifecycle before any wait. The phases share absolute
  # deadlines; one slow child cannot multiply the shutdown budget.
  result = true
  for proxy in proxies.mitems: closeOwned(proxy.lifecycle)
  try:
    if proxies.len == 0: return true
    let deadline = if absoluteDeadline < 0: deadlineAfter(6000) else: absoluteDeadline
    # Reserve time for escalation, even when the owner has little budget
    # left. Every child sees the same phase deadlines.
    let now = monotonicMillis()
    let third = max(0'i64, deadline - now) div 3
    waitPhase(proxies, min(deadline, now + third), result)
    for index, signum in [SIGTERM, SIGKILL]:
      var survivors = false
      for proxy in proxies.mitems:
        if proxy.child.pid > 1:
          survivors = true
          if not signalOwned(proxy.child, signum): result = false
      if not survivors: break
      waitPhase(proxies, if index == 0: min(deadline, now + 2*third) else: deadline, result)
  except CatchableError:
    result = false
    # Clock or wait failure is not permission for an unbounded retry.
    for proxy in proxies.mitems:
      if proxy.child.pid > 1: discard signalOwned(proxy.child, SIGKILL)
  finally:
    for proxy in proxies.mitems:
      if not proxy.retired:
        # One final nonblocking reap, never another per-child deadline.
        if proxy.child.pid > 1 and reapChild(proxy.child) >= 0:
          proxy.retired = true
        else: result = false
      if proxy.retired:
        if not removeProxySocket(endpoint(proxy.spec), uid, proxy.identity):
          result = false
      closeOwned(proxy.child.monitor)

# Ephemeral profiles use the same direct-child proxy owner as persistent
# applications. No inherited host bus address or optional unfiltered fallback.
const
  temporaryLauncher = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-dbus-proxy-start"
  temporaryRuntimeRoot = "__INSTALLER_PATH_DIR_RUN_USER__"
  temporarySystemSocket = "__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket"
  temporaryPath = "__INSTALLER_PATH_DIR_USR_LOCAL_SBIN__:__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin"

type TemporaryBuses* = object
  root: string
  device, inode: uint64
  uid: uint32
  proxies: seq[OwnedProxy]
  sessionEndpoint*, systemEndpoint*: string

{.emit: """
#include <errno.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static int temporary_bus_directory(char *path, unsigned uid, uint64_t *dev, uint64_t *ino) {
    struct stat s, parent, after;
    char *slash = strrchr(path, '/');
    if (!slash) return -1;
    *slash = 0;
    int valid = !lstat(path, &parent) && S_ISDIR(parent.st_mode) &&
        parent.st_uid == uid && (parent.st_mode & 07777) == 0700;
    *slash = '/';
    if (!valid || !mkdtemp(path)) return -1;
    *slash = 0;
    valid = !lstat(path, &after) && S_ISDIR(after.st_mode) &&
        after.st_uid == uid && (after.st_mode & 07777) == 0700 &&
        parent.st_dev == after.st_dev && parent.st_ino == after.st_ino;
    *slash = '/';
    if (!valid) return -1;
    if (lstat(path, &s) || !S_ISDIR(s.st_mode) || s.st_uid != uid ||
        (s.st_mode & 07777) != 0700) { rmdir(path); return -1; }
    *dev = s.st_dev; *ino = s.st_ino; return 0;
}
static int temporary_bus_directory_close(const char *path, unsigned uid, uint64_t dev, uint64_t ino) {
    struct stat s;
    if (lstat(path, &s) || !S_ISDIR(s.st_mode) || s.st_uid != uid ||
        s.st_dev != dev || s.st_ino != ino) return -1;
    return rmdir(path);
}
static int temporary_bus_status(const char *path, unsigned uid) {
    struct stat s;
    if (lstat(path, &s)) return errno == ENOENT ? 0 : -1;
    return S_ISSOCK(s.st_mode) && s.st_uid == uid && s.st_nlink == 1 ? 1 : -1;
}
""".}
proc temporaryDirectoryRaw(path: pointer; uid: uint32; device, inode: ptr uint64): cint
  {.importc: "temporary_bus_directory", nodecl.}
proc closeTemporaryDirectoryRaw(path: cstring; uid: uint32; device, inode: uint64): cint
  {.importc: "temporary_bus_directory_close", nodecl.}
proc temporaryBusStatus(path: cstring; uid: uint32): cint {.importc: "temporary_bus_status", nodecl.}

proc takeProxies*(buses: var TemporaryBuses): seq[OwnedProxy] =
  result = move(buses.proxies)

proc stopTemporaryBuses*(buses: var TemporaryBuses; deadline = -1'i64): bool =
  result = stopOwnedProxies(buses.proxies, buses.uid, deadline)
  if buses.root.len != 0 and result:
    result = closeTemporaryDirectoryRaw(buses.root.cstring, buses.uid, buses.device, buses.inode) == 0
    if result: buses.root.setLen(0)

const systemPermissions* = {dbusUPower, dbusLoginInhibitor}
const sessionPermissions* = {low(DbusPermission)..high(DbusPermission)} - systemPermissions

proc hasGranularPortalPolicy(preferences: ApplicationPreferences): bool =
  if preferences.storage.documentPortal == gateFalse or
      preferences.resources[resScreenCapture] == gateFalse or
      preferences.resources[resPrinting] == gateFalse or
      preferences.resources[resCamera] == gateFalse:
    return true
  for ps in PortalService:
    if preferences.portalServices[ps] in {gateFalse, gateTrue}:
      return true
  false

proc granularPortalRules(preferences: ApplicationPreferences): seq[string] =
  var services: seq[string]
  if preferences.portalServices[portalFileChooser] != gateFalse:
    services.add("org.freedesktop.portal.FileChooser")
  if preferences.portalServices[portalDocuments] != gateFalse and
      preferences.storage.documentPortal != gateFalse:
    services.add("org.freedesktop.portal.Documents")
  if preferences.portalServices[portalOpenUri] != gateFalse:
    services.add("org.freedesktop.portal.OpenURI")
  if preferences.portalServices[portalScreenCast] == gateTrue and
      preferences.resources[resScreenCapture] != gateFalse:
    services.add("org.freedesktop.portal.ScreenCast")
  if preferences.portalServices[portalScreenshot] == gateTrue and
      preferences.resources[resScreenCapture] != gateFalse:
    services.add("org.freedesktop.portal.Screenshot")
  if preferences.portalServices[portalPrint] == gateTrue and
      preferences.resources[resPrinting] != gateFalse:
    services.add("org.freedesktop.portal.Print")
  if preferences.portalServices[portalNotification] != gateFalse and
      dbusNotifications notin preferences.restrictedDbus:
    services.add("org.freedesktop.portal.Notification")
  if preferences.portalServices[portalCamera] == gateTrue and
      preferences.resources[resCamera] != gateFalse:
    services.add("org.freedesktop.portal.Camera")
  if services.len == 0 and preferences.portalServices[portalSettings] != gateTrue: return
  for rule in portalBaseRules():
    if preferences.portalServices[portalSettings] == gateFalse and
        "org.freedesktop.portal.Settings." in rule:
      continue
    result.add(rule)
  for service in services:
    for rule in portalServiceRules(service):
      if rule notin result: result.add(rule)

proc grantDbusRules*(permission: DbusPermission; application: string;
                     preferences = ApplicationPreferences()): seq[string] =
  ## Explicit root policy can grant a supported service even if it is absent
  ## from the backend's historical defaults. No arbitrary rule strings or
  ## host bus mounts are accepted. MPRIS ownership remains identity-specific.
  case permission
  of dbusPortals:
    if hasGranularPortalPolicy(preferences):
      result = granularPortalRules(preferences)
    else:
      result = restrictDbusRules(portalRules(), {dbusNotifications})
  of dbusNotifications: result = @["--talk=org.freedesktop.Notifications"]
  of dbusSecrets: result = @["--talk=org.freedesktop.secrets"]
  of dbusStatusNotifier:
    result = @["--talk=org.kde.StatusNotifierWatcher"]
    if application in ["bitwarden", "tutanota"]:
      result.add("--own=org.freedesktop.StatusNotifierItem-2-1")
  of dbusMediaPlayer:
    result = mediaPlayerRules(application)
    if result.len == 0:
      raise newException(ValueError, "no reviewed MPRIS identity for application")
  of dbusUPower: result = readOnlyUPowerRules()
  of dbusLoginInhibitor: result = loginInhibitorRules()

proc configuredDbusRules*(baseline: openArray[string]; preferences: ApplicationPreferences;
                          application: string; systemBus: bool;
                          allowed: set[DbusPermission] = {low(DbusPermission)..high(DbusPermission)}): seq[string] =
  let selected = (if systemBus: systemPermissions else: sessionPermissions) * allowed
  if (preferences.enabledDbus * preferences.restrictedDbus) != {}:
    raise newException(ValueError, "conflicting D-Bus permission state")
  let effectiveEnabled = preferences.enabledDbus * allowed
  # Replace a configured category with the exact grant projection, rather
  # than merging an explicit grant into broader historic rules.
  var replace = preferences.restrictedDbus + effectiveEnabled
  var keepGranularPortals = false
  if not systemBus and dbusPortals in selected and
      dbusPortals notin replace and hasGranularPortalPolicy(preferences):
    for rule in baseline:
      if dbusPermission(rule) == dbusPortals:
        replace.incl(dbusPortals)
        keepGranularPortals = true
        break
  result = restrictDbusRules(baseline, replace)
  if keepGranularPortals:
    for rule in granularPortalRules(preferences):
      if rule notin result: result.add(rule)
  for permission in selected:
    if permission in effectiveEnabled:
      for rule in grantDbusRules(permission, application, preferences):
        if rule notin result: result.add(rule)

proc dbusPermissionSelfTest*(): bool =
  let baseline = portalRules()
  let policy = preferencesFromSource(
    "return {schema=2, named={dbus={portals=true,services={['org.freedesktop.secrets']=false}}}}",
    "return {schema=2, dbus={portals=false,services={['org.freedesktop.secrets']=true,['org.freedesktop.UPower']=true}}}")
  let session = configuredDbusRules(baseline, policy, "chromium", false)
  if session != @["--talk=org.freedesktop.Notifications", "--talk=org.freedesktop.secrets"]: return false
  let system = configuredDbusRules(@[], policy, "chromium", true)
  if system != readOnlyUPowerRules(): return false
  let tor = configuredDbusRules(@[], preferencesFromSource("return {schema=2}",
    "return {schema=2, dbus={portals=true}}"), "tor-browser", false)
  if tor != restrictDbusRules(portalRules(), {dbusNotifications}): return false
  for rule in configuredDbusRules(baseline, preferencesFromSource("return {schema=2, named={dbus={portals=true}}}",
      "return {schema=2, dbus={portals=false}}"), "chromium", false):
    if dbusPermission(rule) == dbusPortals: return false
  let cameraPolicy = preferencesFromSource("return {schema=2}",
    "return {schema=2, resources={camera=true}, dbus={portals=true,portal_services={['org.freedesktop.portal.Camera']=true}}}")
  let cameraRules = configuredDbusRules(baseline, cameraPolicy, "chromium", false)
  if "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Camera.*@/org/freedesktop/portal/desktop" notin cameraRules:
    return false
  true

proc startTemporaryBuses*(uid: uint32; cancel: cint; preferences: ApplicationPreferences;
                          application: string; namedProfile = false): TemporaryBuses =
  if uid == 0 or uid != uint32(getuid()) or uid != uint32(geteuid()) or cancel < 3 or
      not trustedExecutable(temporaryLauncher, systemOwnerUid("__INSTALLER_PATH_DIR_USR__")):
    raise newException(ValueError, "temporary filtered bus admission rejected")
  let runtime = temporaryRuntimeRoot & "/" & $uid
  let paths = ProxyPaths(binary: "__INSTALLER_PATH_DIR_USR__/bin/xdg-dbus-proxy",
    ownerAnchor: "__INSTALLER_PATH_DIR_USR__", sessionSocket: runtime & "/bus",
    systemSocket: temporarySystemSocket, managedPath: temporaryPath)
  let tempAllowed = if application == "qbittorrent":
    {dbusPortals, dbusNotifications, dbusStatusNotifier, dbusUPower}
  else:
    {dbusPortals, dbusNotifications, dbusUPower}
  let systemStatus = temporaryBusStatus(paths.systemSocket.cstring, 0)
  if temporaryBusStatus(paths.sessionSocket.cstring, uid) != 1 or systemStatus < 0 or
      (systemStatus != 1 and (preferences.enabledDbus * systemPermissions * tempAllowed) != {}):
    raise newException(ValueError, "temporary filtered bus upstream unavailable")
  result.uid = uid
  var root = runtime & "/labwc-temporary-sandbox-XXXXXX"
  if temporaryDirectoryRaw(addr root[0], uid, addr result.device, addr result.inode) != 0:
    raise newException(IOError, "temporary filtered bus directory failed")
  result.root = root
  try:
    let prefix = if namedProfile:
      @["__INSTALLER_PATH_DIR_USR__/bin/aa-exec", "--profile=labwc-app//temporary-dbus-proxy", "--"]
    else: newSeq[string]()
    let environment = @["PATH=" & temporaryPath, "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC"]
    let session = ProxySpec(root: root, name: "session-bus", address: "unix:path=" & paths.sessionSocket,
      rules: configuredDbusRules(portalRules(),preferences,application,false,tempAllowed))
    result.proxies.add(startOwnedProxy(session, paths, temporaryLauncher, environment, prefix))
    if systemStatus == 1:
      let sysRules = configuredDbusRules(readOnlyUPowerRules(),preferences,application,true,tempAllowed)
      if sysRules.len > 0:
        let system = ProxySpec(root: root, name: "system-bus", address: "unix:path=" & paths.systemSocket,
          rules: sysRules)
        result.proxies.add(startOwnedProxy(system, paths, temporaryLauncher, environment, prefix))
        result.systemEndpoint = endpoint(system)
    let deadline = deadlineAfter(5000)
    for proxy in result.proxies.mitems:
      let ready = pollUntil([cancel, proxy.child.monitor, proxy.lifecycle], deadline)
      if ready.marked(0) or ready.marked(1) or not ready.marked(2):
        raise newException(IOError, "temporary filtered bus readiness interrupted")
      admitReadiness(proxy, uid)
    for proxy in result.proxies:
      verifyReady(proxy, uid)
      if pollUntil([cancel, proxy.child.monitor, proxy.lifecycle], 0) != 0:
        raise newException(IOError, "filtered bus exited during startup")
    result.sessionEndpoint = endpoint(session)
  except CatchableError:
    if not stopTemporaryBuses(result):
      raise newException(CleanupError, "temporary filtered bus retirement uncertain")
    raise

proc superviseTemporaryPayload*(buses: var TemporaryBuses; child: var OwnedChild;
                                cancel: cint; timeout: int): int =
  ## Readiness and every transport death are part of the same wait set.
  ## Cancellation wins over simultaneous completion. The caller owns cleanup
  ## in payload-before-proxy order, even if a filtered proxy fails.
  var descriptors = @[cancel, child.monitor]
  for proxy in buses.proxies:
    verifyReady(proxy, buses.uid)
    descriptors.add([proxy.child.monitor, proxy.lifecycle])
  let ready = pollUntil(descriptors, -1)
  if ready.marked(0):
    let signum = stopSignal(cancel)
    if signum notin [int(SIGHUP), int(SIGINT), int(SIGTERM)] or not signalOwned(child, SIGTERM):
      raise newException(IOError, "temporary payload cancellation failed")
    if not retireChildUntil(child, deadlineAfter(timeout), max(0, timeout-1500)):
      raise newException(CleanupError, "temporary payload retirement uncertain")
    return 128+signum
  for index in 2..<descriptors.len:
    if ready.marked(index): raise newException(IOError, "temporary filtered bus exited")
  if not ready.marked(1): raise newException(IOError, "temporary payload readiness failed")
  result = reapChild(child)
  if result < 0: raise newException(IOError, "temporary payload wait failed")
