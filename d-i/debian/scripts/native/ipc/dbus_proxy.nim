## Fixed filtered-proxy startup. Policy comes from the existing scoped
## launcher, not a generic command interface. The direct child execs the
## packaged proxy, preserving the parent's readiness and reaping ownership.
import std/strutils
import native_process, native_trusted_paths

type ProxyPaths* = object
  binary*, ownerAnchor*, sessionSocket*, systemSocket*, managedPath*: string

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdio.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/prctl.h>
#include <signal.h>
#include <sys/stat.h>
#include <unistd.h>
static int native_proxy_root(const char *path,uint32_t uid) {
    struct stat s;
    char resolved[PATH_MAX];
    return !lstat(path,&s) && S_ISDIR(s.st_mode) && s.st_uid==uid &&
        (s.st_mode&07777)==0700 && realpath(path,resolved) && !strcmp(path,resolved);
}
static int native_proxy_absent(const char *path) {
    struct stat s;
    return lstat(path,&s) && errno==ENOENT;
}
static int native_proxy_socket(const char *path,uint32_t uid,int single) {
    struct stat s;
    return !lstat(path,&s) && S_ISSOCK(s.st_mode) && s.st_uid==uid &&
        (!single || s.st_nlink==1);
}
static int native_proxy_executable(const char *path,uint32_t owner) {
    struct stat s;
    return !lstat(path,&s) && S_ISREG(s.st_mode) && s.st_uid==owner &&
        !(s.st_mode&0022) && !access(path,X_OK);
}
static int native_proxy_lifecycle(int fd,uint32_t uid) {
    struct sockaddr_storage peer;
    struct ucred owner;
    socklen_t length=sizeof(peer), size=sizeof(int), credentials=sizeof owner;
    int flags=fcntl(fd,F_GETFD), type=0;
    /* The socketpair was created by the native supervisor before spawning
     * this fixed helper. The kernel identity ties PDEATHSIG to that owner,
     * not to an arbitrary parent or a caller-selected numeric PID. */
    return fd>=3 && flags>=0 && !(flags&FD_CLOEXEC) &&
        !getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&size) && type==SOCK_STREAM &&
        !getpeername(fd,(struct sockaddr *)&peer,&length) && peer.ss_family==AF_UNIX &&
        !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&owner,&credentials) &&
        credentials==sizeof owner && owner.uid==uid && owner.pid>1 &&
        owner.pid==getppid() && !prctl(PR_SET_PDEATHSIG,SIGKILL,0,0,0) &&
        owner.pid==getppid();
}
/* This endpoint has a separate, exact supervisor domain. Merely knowing
 * its name or supplying an ordinary user-owned socketpair cannot start it.
 * The WPE-family supervisor must enter this domain before creating the
 * lifecycle pair. Existing applications keep their original contract. */
static int native_webapp_parent(int fd, const char *executable) {
    struct ucred owner;
    socklen_t len=sizeof owner;
    struct stat expected, actual;
    char path[128], label[128];
    const char required[]="labwc-app//webapp-supervisor (enforce)\n";
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&owner,&len) ||
        len!=sizeof owner || owner.pid!=getppid() ||
        stat(executable,&expected) || !S_ISREG(expected.st_mode) ||
        expected.st_uid!=0 || (expected.st_mode&0022)) return 0;
    int n=snprintf(path,sizeof path,"__INSTALLER_PATH_DIR_PROC__/%ld/exe",(long)owner.pid);
    if(n<=0 || (size_t)n>=sizeof path || stat(path,&actual) ||
        actual.st_dev!=expected.st_dev || actual.st_ino!=expected.st_ino) return 0;
    n=snprintf(path,sizeof path,"__INSTALLER_PATH_DIR_PROC__/%ld/attr/current",(long)owner.pid);
    if(n<=0 || (size_t)n>=sizeof path) return 0;
    int attr=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(attr<0) return 0;
    ssize_t used=read(attr,label,sizeof label);
    close(attr);
    return used==(ssize_t)(sizeof required-1) &&
        !memcmp(label,required,sizeof required-1) && owner.pid==getppid();
}
static int native_proxy_prepare(void) {
    umask(0077);
    return chdir("/");
}
""".}
proc rootRaw(path: cstring; uid: uint32): cint {.importc: "native_proxy_root", nodecl.}
proc absentRaw(path: cstring): cint {.importc: "native_proxy_absent", nodecl.}
proc socketRaw(path: cstring; uid: uint32; single: cint): cint {.importc: "native_proxy_socket", nodecl.}
proc executableRaw(path: cstring; uid: uint32): cint {.importc: "native_proxy_executable", nodecl.}
proc lifecycleRaw(fd: cint; uid: uint32): cint {.importc: "native_proxy_lifecycle", nodecl.}
proc webappParentRaw(fd: cint; executable: cstring): cint {.importc: "native_webapp_parent", nodecl.}
proc prepareRaw(): cint {.importc: "native_proxy_prepare", nodecl.}

proc reject() {.noreturn.} =
  raise newException(ValueError, "filtered D-Bus proxy startup rejected")

proc normalizedPath(path: string): bool =
  if path.len < 2 or path.len > 4096 or path[0] != '/': return false
  for ch in path:
    if ord(ch) < 32 or ord(ch) == 127: return false
  for part in path[1..^1].split('/'):
    if part in ["", ".", ".."]: return false
  true

proc validateAddress(address, expected: string; system: bool) =
  if not normalizedPath(expected) or address.len > 4096 or
      not address.startsWith("unix:") or ';' in address: reject()
  if system:
    if address != "unix:path=" & expected: reject()
    return
  var pathSeen, guidSeen = false
  for item in address[5..^1].split(','):
    let equal = item.find('=')
    if equal <= 0 or equal >= item.len-1: reject()
    let key = item[0..<equal]
    let value = item[equal+1..^1]
    case key
    of "path":
      if pathSeen or value != expected: reject()
      pathSeen = true
    of "guid":
      if guidSeen or value.len != 32: reject()
      for ch in value:
        if ch notin {'0'..'9','a'..'f','A'..'F'}: reject()
      guidSeen = true
    else: reject()
  if not pathSeen: reject()

proc portalBaseRules*(): seq[string] =
  @["--see=org.freedesktop.portal.Desktop",
    "--call=org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.*@/org/freedesktop/portal/desktop",
    "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*@/org/freedesktop/portal/desktop",
    "--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*@/org/freedesktop/portal/desktop",
    "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Request.*@/org/freedesktop/portal/desktop/request/*",
    "--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Request.*@/org/freedesktop/portal/desktop/request/*"]

proc portalServiceRules*(service: string): seq[string] =
  case service
  of "org.freedesktop.portal.FileChooser":
    @["--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.FileChooser.*@/org/freedesktop/portal/desktop"]
  of "org.freedesktop.portal.Documents":
    @["--see=org.freedesktop.portal.Documents",
      "--call=org.freedesktop.portal.Documents=org.freedesktop.portal.Documents.*@/org/freedesktop/portal/documents",
      "--call=org.freedesktop.portal.Documents=org.freedesktop.DBus.Properties.*@/org/freedesktop/portal/documents"]
  of "org.freedesktop.portal.OpenURI":
    @["--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.OpenURI.*@/org/freedesktop/portal/desktop"]
  of "org.freedesktop.portal.ScreenCast":
    @["--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.ScreenCast.*@/org/freedesktop/portal/desktop",
      "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Session.*@/org/freedesktop/portal/desktop/session/*",
      "--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Session.*@/org/freedesktop/portal/desktop/session/*"]
  of "org.freedesktop.portal.Screenshot":
    @["--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Screenshot.*@/org/freedesktop/portal/desktop"]
  of "org.freedesktop.portal.Print":
    @["--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Print.*@/org/freedesktop/portal/desktop"]
  of "org.freedesktop.portal.Notification":
    @["--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Notification.*@/org/freedesktop/portal/desktop",
      "--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Notification.*@/org/freedesktop/portal/desktop"]
  of "org.freedesktop.portal.Camera":
    @["--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Camera.*@/org/freedesktop/portal/desktop"]
  of "org.freedesktop.portal.Settings":
    @["--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.Read@/org/freedesktop/portal/desktop",
      "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.ReadAll@/org/freedesktop/portal/desktop",
      "--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.SettingChanged@/org/freedesktop/portal/desktop"]
  else: @[]

type WebPortal* = enum
  webSettings, webFileChooser, webDocuments, webOpenUri, webNotification,
  webScreenCast, webCamera

const desktopPortal = "org.freedesktop.portal.Desktop"
const desktopPortalPath = "/org/freedesktop/portal/desktop"

proc webappPortalRules*(services: set[WebPortal]): seq[string] =
  ## This is a D-Bus transport ceiling, not website permission or consent.
  ## The web supervisor must select services after effective policy and
  ## actual portal identity admission; argument/origin checks belong to
  ## the trusted request owner. No service is enabled by ambient defaults.
  if services == {}: return
  result = @["--see=" & desktopPortal]
  template call(iface, member, path: string) =
    result.add("--call=" & desktopPortal & "=" & iface & "." & member & "@" & path)
  template signal(iface, member, path: string) =
    result.add("--broadcast=" & desktopPortal & "=" & iface & "." & member & "@" & path)
  for member in ["Get", "GetAll"]:
    call("org.freedesktop.DBus.Properties", member, desktopPortalPath)
  if webSettings in services:
    for member in ["Read", "ReadAll"]:
      call("org.freedesktop.portal.Settings", member, desktopPortalPath)
    signal("org.freedesktop.portal.Settings", "SettingChanged", desktopPortalPath)
  if webFileChooser in services:
    for member in ["OpenFile", "SaveFile"]:
      call("org.freedesktop.portal.FileChooser", member, desktopPortalPath)
  if webDocuments in services:
    # Only the existing document mount. Do not expose Add, List, Info,
    # GrantPermissions, RevokePermissions, Delete or other global authority.
    result.add("--see=org.freedesktop.portal.Documents")
    result.add("--call=org.freedesktop.portal.Documents=org.freedesktop.portal.Documents.GetMountPoint@/org/freedesktop/portal/documents")
  if webOpenUri in services:
    call("org.freedesktop.portal.OpenURI", "OpenURI", desktopPortalPath)
  if webNotification in services:
    for member in ["AddNotification", "RemoveNotification"]:
      call("org.freedesktop.portal.Notification", member, desktopPortalPath)
    signal("org.freedesktop.portal.Notification", "ActionInvoked", desktopPortalPath)
  if webScreenCast in services:
    for member in ["CreateSession", "SelectSources", "Start", "OpenPipeWireRemote"]:
      call("org.freedesktop.portal.ScreenCast", member, desktopPortalPath)
    call("org.freedesktop.portal.Session", "Close", desktopPortalPath & "/session/*")
    signal("org.freedesktop.portal.Session", "Closed", desktopPortalPath & "/session/*")
  if webCamera in services:
    for member in ["AccessCamera", "OpenPipeWireRemote"]:
      call("org.freedesktop.portal.Camera", member, desktopPortalPath)
  if (services * {webFileChooser, webOpenUri, webScreenCast, webCamera}) != {}:
    call("org.freedesktop.portal.Request", "Close", desktopPortalPath & "/request/*")
    signal("org.freedesktop.portal.Request", "Response", desktopPortalPath & "/request/*")

proc portalRules*(): seq[string] =
  ## Baseline default portal projection: narrow exact interfaces, never blanket portal talk.
  result = @["--talk=org.freedesktop.Notifications"] & portalBaseRules()
  for service in ["org.freedesktop.portal.FileChooser", "org.freedesktop.portal.Documents",
                  "org.freedesktop.portal.OpenURI", "org.freedesktop.portal.Notification"]:
    for rule in portalServiceRules(service):
      if rule notin result: result.add(rule)

proc readOnlyUPowerRules*(): seq[string] =
  result = @["--see=org.freedesktop.UPower",
    "--call=org.freedesktop.UPower=org.freedesktop.UPower.EnumerateDevices@/org/freedesktop/UPower",
    "--call=org.freedesktop.UPower=org.freedesktop.UPower.GetDisplayDevice@/org/freedesktop/UPower"]
  for methodName in ["Get", "GetAll"]:
    for path in ["/org/freedesktop/UPower", "/org/freedesktop/UPower/devices/*"]:
      result.add("--call=org.freedesktop.UPower=org.freedesktop.DBus.Properties." & methodName & "@" & path)
  result.add([
    "--broadcast=org.freedesktop.UPower=org.freedesktop.DBus.Properties.PropertiesChanged@/org/freedesktop/UPower/*",
    "--broadcast=org.freedesktop.UPower=org.freedesktop.UPower.DeviceAdded@/org/freedesktop/UPower",
    "--broadcast=org.freedesktop.UPower=org.freedesktop.UPower.DeviceRemoved@/org/freedesktop/UPower"])

proc loginInhibitorRules*(): seq[string] =
  @["--see=org.freedesktop.login1",
    "--call=org.freedesktop.login1=org.freedesktop.login1.Manager.Inhibit@/org/freedesktop/login1",
    "--broadcast=org.freedesktop.login1=org.freedesktop.login1.Manager.PrepareForSleep@/org/freedesktop/login1",
    "--broadcast=org.freedesktop.login1=org.freedesktop.login1.Manager.PrepareForShutdown@/org/freedesktop/login1"]

proc mediaPlayerRules*(application: string): seq[string] =
  # Reviewed well-known names. Identity-specific grants never give one
  # application another application's bus name.
  case application
  of "vivaldi": @["--own=org.mpris.MediaPlayer2.vivaldi.*"]
  of "spotify": @["--own=org.mpris.MediaPlayer2.spotify"]
  of "chromium": @["--own=org.mpris.MediaPlayer2.chromium.*"]
  of "microsoft-edge": @["--own=org.mpris.MediaPlayer2.microsoft-edge.*"]
  of "mpv": @["--own=org.mpris.MediaPlayer2.mpv"]
  else: @[]

proc admittedRules(systemBus: bool): seq[string] =
  ## The exec boundary accepts only the union of reviewed launcher rules.
  ## The session owner still selects the narrower app-specific subset.
  if systemBus:
    result = readOnlyUPowerRules() & loginInhibitorRules() & @["--talk=org.freedesktop.UPower"]
  else:
    result = portalBaseRules() & @["--talk=org.freedesktop.Notifications",
      "--talk=org.freedesktop.secrets",
      "--talk=org.kde.StatusNotifierWatcher", "--own=org.freedesktop.StatusNotifierItem-2-1"]
    for service in ["org.freedesktop.portal.FileChooser", "org.freedesktop.portal.Documents",
                    "org.freedesktop.portal.OpenURI", "org.freedesktop.portal.ScreenCast",
                    "org.freedesktop.portal.Screenshot", "org.freedesktop.portal.Print",
                    "org.freedesktop.portal.Notification", "org.freedesktop.portal.Camera"]:
      result.add(portalServiceRules(service))
    for application in ["vivaldi", "spotify", "chromium", "microsoft-edge", "mpv"]:
      result.add(mediaPlayerRules(application))

proc proxyCommand*(paths: ProxyPaths; fd: cint; root, name, address: string;
                   rules: openArray[string]): seq[string] =
  if fd < 3 or not normalizedPath(root) or name notin ["session-bus", "system-bus", "webapp-session-bus"] or
      not normalizedPath(paths.binary) or rules.len > 128: reject()
  let target = root & "/" & name
  if target.len > 107: reject()
  let systemBus = name == "system-bus"
  let upstream = if systemBus: paths.systemSocket else: paths.sessionSocket
  validateAddress(address, upstream, systemBus)
  result = @[paths.binary, "--fd=" & $fd, address, target, "--filter"]
  let allowed = if name == "webapp-session-bus": webappPortalRules({low(WebPortal)..high(WebPortal)})
                else: admittedRules(systemBus)
  for rule in rules:
    if rule notin allowed or rule in result: reject()
    result.add(rule)

proc executeProxy*(paths: ProxyPaths; uid: uint32; fd: cint; root, name, address: string;
                   rules: openArray[string]) {.noreturn.} =
  let command = proxyCommand(paths, fd, root, name, address, rules)
  let systemBus = name == "system-bus"
  let upstream = if systemBus: paths.systemSocket else: paths.sessionSocket
  let upstreamOwner = if systemBus: 0'u32 else: uid
  let single = if systemBus: 1.cint else: 0.cint
  if rootRaw(root.cstring, uid) == 0 or absentRaw(command[3].cstring) == 0 or
      socketRaw(upstream.cstring, upstreamOwner, single) == 0 or
      executableRaw(paths.binary.cstring, systemOwnerUid(paths.ownerAnchor)) == 0 or
      lifecycleRaw(fd, uid) == 0 or prepareRaw() != 0: reject()
  if name == "webapp-session-bus" and webappParentRaw(fd,
      "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-sandbox-supervisor") != 1: reject()
  # Direct replacement, no second resident supervisor or policy fallback.
  execExplicit(command, @["PATH=" & paths.managedPath, "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC"])

# The mount source is a freshly created, owner-verified filtered socket.
# Neither an ambient bus address nor the original runtime bus is admissible.
proc filteredBusBindings*(runtime, sessionEndpoint, systemEndpoint: string): seq[string] =
  let prefix = runtime & "/labwc-temporary-sandbox-"
  if not normalizedPath(runtime) or not sessionEndpoint.startsWith(prefix) or
      not sessionEndpoint.endsWith("/session-bus"): reject()
  let root = sessionEndpoint[0..<sessionEndpoint.len-"/session-bus".len]
  if root.len != prefix.len+6: reject()
  for ch in root[prefix.len..^1]:
    if ch notin {'0'..'9','a'..'z','A'..'Z'}: reject()
  if systemEndpoint.len != 0 and systemEndpoint != root & "/system-bus": reject()
  result = @["--bind", sessionEndpoint, runtime & "/bus"]
  if systemEndpoint.len != 0:
    result.add(["--dir", "__INSTALLER_PATH_DIR_RUN__/dbus", "--bind", systemEndpoint,
      "__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket"])

proc temporaryBusMounts*(runtime, sessionEndpoint, systemEndpoint: string): seq[string] =
  # Hide the host runtime, including both buses and systemd/private.
  result = @["--tmpfs", "__INSTALLER_PATH_DIR_RUN__", "--dir", "__INSTALLER_PATH_DIR_RUN_USER__",
    "--dir", runtime, "--chmod", "0700", runtime,
    "--tmpfs", "__INSTALLER_PATH_DIR_VAR__/tmp", "--chmod", "01777", "__INSTALLER_PATH_DIR_VAR__/tmp"]
  result.add(filteredBusBindings(runtime, sessionEndpoint, systemEndpoint))

proc temporarySystemAddress*(runtime, endpoint: string): string =
  if endpoint.len != 0: "unix:path=__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket"
  else: "unix:path=" & runtime & "/no-system-bus"

proc proxySelfTest*(): bool =
  let paths = ProxyPaths(binary: "/fixture/xdg-dbus-proxy", sessionSocket: "/fixture/session",
                         systemSocket: "/fixture/system")
  let address = "unix:path=/fixture/session,guid=0123456789abcdef0123456789abcdef"
  let rules = @["--talk=org.freedesktop.Notifications",
    "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.FileChooser.*@/org/freedesktop/portal/desktop",
    "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Camera.*@/org/freedesktop/portal/desktop"]
  if proxyCommand(paths, 3, "/fixture", "session-bus", address, rules) !=
      (@[paths.binary, "--fd=3", address, "/fixture/session-bus", "--filter"] & rules):
    return false
  for invalid in ["unix:abstract=/fixture/session", "unix:path=/fixture/session,path=/fixture/other",
                  "unix:path=/fixture/session;unix:path=/fixture/other", "unix:path=/fixture/other"]:
    var rejected = false
    try: discard proxyCommand(paths, 3, "/fixture", "session-bus", invalid, rules)
    except ValueError: rejected = true
    if not rejected: return false
  for invalidRules in [@["--talk=*"], @["--talk=org.freedesktop.DBus"],
                       @["--talk=org.freedesktop.UPower"], @[rules[0], rules[0]],
                       @["--own=org.freedesktop.portal.Desktop"]]:
    var rejected = false
    try: discard proxyCommand(paths, 3, "/fixture", "session-bus", address, invalidRules)
    except ValueError: rejected = true
    if not rejected: return false
  let sysAddress = "unix:path=/fixture/system"
  let sysRules = readOnlyUPowerRules() & loginInhibitorRules()
  if proxyCommand(paths, 3, "/fixture", "system-bus", sysAddress, sysRules).len != 5+sysRules.len:
    return false
  for invalidRules in [@["--talk=*"], @["--talk=org.freedesktop.login1"],
                       @["--talk=org.freedesktop.secrets"]]:
    var rejected = false
    try: discard proxyCommand(paths, 3, "/fixture", "system-bus", sysAddress, invalidRules)
    except ValueError: rejected = true
    if not rejected: return false
  let webRules = webappPortalRules({webSettings, webFileChooser, webDocuments,
    webOpenUri, webNotification, webScreenCast, webCamera})
  if proxyCommand(paths, 3, "/fixture", "webapp-session-bus", address,
      webRules).len != 5 + webRules.len: return false
  if proxyCommand(paths, 3, "/fixture", "webapp-session-bus", address,
      webappPortalRules({})).len != 5: return false
  let settings = webappPortalRules({webSettings})
  for rule in settings:
    if "ScreenCast" in rule or "Camera" in rule or "Request." in rule or ".*@" in rule:
      return false
  for invalidRules in [rules, @["--talk=org.freedesktop.portal.Desktop"],
      @["--talk=org.freedesktop.Notifications"], @["--talk=org.freedesktop.secrets"],
      @["--own=org.mpris.MediaPlayer2.webapp"],
      @["--call=org.freedesktop.portal.Documents=org.freedesktop.portal.Documents.GrantPermissions@/org/freedesktop/portal/documents"],
      @["--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.*@/org/freedesktop/portal/desktop"]]:
    var rejected = false
    try: discard proxyCommand(paths, 3, "/fixture", "webapp-session-bus", address, invalidRules)
    except ValueError: rejected = true
    if not rejected: return false
  var wrongBus = false
  try: discard proxyCommand(paths, 3, "/fixture", "webapp-session-bus", sysAddress, webRules)
  except ValueError: wrongBus = true
  if not wrongBus: return false
  let runtime = "/fixture/runtime"
  let session = runtime & "/labwc-temporary-sandbox-aB1234/session-bus"
  let system = runtime & "/labwc-temporary-sandbox-aB1234/system-bus"
  let mounts = temporaryBusMounts(runtime, session, system)
  if mounts[^3..^1] != @["--bind", system, "__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket"]: return false
  for invalid in [runtime & "/bus", "/fixture/other/labwc-temporary-sandbox-aB1234/session-bus"]:
    var rejected = false
    try: discard temporaryBusMounts(runtime, invalid, system)
    except ValueError: rejected = true
    if not rejected: return false
  true
