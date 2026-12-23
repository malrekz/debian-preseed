## Bounded headless worker I/O and exact system-service actions.
## Never call from GTK's main thread. Not a cgroup or Lua sandbox; the
## coordinator must reconcile uncertain transaction effects before retrying.
import std/[os, strutils]
import posix

{.compile: "bounded_transport.c".}
{.push importc, cdecl, header: "\"bounded_transport.h\"".}
proc ap_read_request(fd: cint; bytes: cstring; limit: csize_t;
                     length: ptr csize_t; timeoutMs: cint): cint
proc ap_capture_command(argv, envp: cstringArray; input: cstring; inputLen: csize_t;
                         output: cstring; outputLen: ptr csize_t;
                         errors: cstring; errorLen: ptr csize_t;
                         outputLimit: csize_t; timeoutMs: cint;
                         exitStatus: ptr cint): cint
proc ap_account_home(uid: uint32; home: cstring; capacity: csize_t): cint
{.pop.}

type
  TransportKind* = enum transportFailed, transportDeadline, transportLimit, transportUnknown
  TransportFailure* = object of CatchableError
    kind*: TransportKind
  CommandResult* = object
    status*: int
    output*, diagnostics*: string
  DesktopUnit* = enum dockUnit, waybarUnit, calendarPopupUnit, webappManagerUnit, makoUnit, compositorUnit
  UnitAction* = enum probeActive, stopUnit, startUnit, reloadUnit, reloadCompositor
  SettingKey* = enum colorSchemeKey, gtkThemeKey
  PrivilegedAction* = enum prepareThemeAction, prepareFieldsAction, commitAction,
    rollbackAction, cacheIconsAction, wallpaperAction

const
  MaxRequestBytes* = 32 * 1024 * 1024
  MaxCaptureBytes* = 1024 * 1024
  UnitNames = ["crystal-dock.service", "waybar.service", "labwc-calendar-popup.service",
    "labwc-webapp-manager.service", "mako.service", "labwc-compositor.service"]

proc fail(code: cint; message: string) {.noreturn.} =
  var error = newException(TransportFailure, message)
  case code
  of -4097: error.kind = transportUnknown
  of -110: error.kind = transportDeadline
  of -27: error.kind = transportLimit
  else: error.kind = transportFailed
  raise error

proc accountHome*(uid: uint32): string =
  var bytes = newString(4096)
  let rc = ap_account_home(uid, bytes.cstring, csize_t(bytes.len))
  if rc != 0: fail(rc, "cannot resolve authenticated account")
  let finish = bytes.find('\0')
  if finish < 1: fail(-22, "invalid account home")
  bytes.setLen(finish)
  result = move(bytes)

proc authenticatedCaller*(): uint32 =
  ## The installed Polkit action/executable policy must still be verified.
  ## This is the existing helper's identity check, not a new auth mechanism.
  if getuid() != 0 or geteuid() != 0:
    fail(-1, "administrator authentication is required")
  let value = getEnv("PKEXEC_UID")
  if value.len < 1 or value.len > 10 or value[0] == '0':
    fail(-22, "invalid authenticated account identity")
  var uid: uint64
  for ch in value:
    if ch notin {'0'..'9'}: fail(-22, "invalid authenticated account identity")
    uid = uid * 10 + uint64(ord(ch) - ord('0'))
  if uid >= uint64(high(uint32)): fail(-22, "invalid authenticated account identity")
  result = uint32(uid)
  discard accountHome(result)

proc readRequest*(fd: cint; limit: int; timeoutMs = 15000): string =
  if limit < 1 or limit > MaxRequestBytes or timeoutMs < 1 or timeoutMs > 180000:
    fail(-22, "invalid request budget")
  result = newString(limit)
  var length: csize_t
  let rc = ap_read_request(fd, result.cstring, csize_t(limit), addr length, cint(timeoutMs))
  if rc != 0: fail(rc, "request input failed or exceeded its budget")
  result.setLen(int(length))

proc capture(argv, env: seq[string]; input: string;
             timeoutMs, outputLimit: int): CommandResult =
  if argv.len < 1 or argv.len > 16 or argv[0].len == 0 or argv[0][0] != '/' or
      env.len > 16 or input.len > MaxRequestBytes or timeoutMs < 1 or timeoutMs > 180000 or
      outputLimit < 1 or outputLimit > MaxCaptureBytes:
    fail(-22, "invalid command budget")
  for value in argv:
    if value.len > 4096 or value.find('\0') >= 0: fail(-22, "invalid command argument")
  for value in env:
    if value.len > 8192 or value.find('\0') >= 0: fail(-22, "invalid command environment")
  let args = allocCStringArray(argv)
  defer: deallocCStringArray(args)
  let environment = allocCStringArray(env)
  defer: deallocCStringArray(environment)
  result.output = newString(outputLimit)
  result.diagnostics = newString(outputLimit)
  var outLen, errLen: csize_t
  var status: cint
  let rc = ap_capture_command(args, environment, input.cstring, csize_t(input.len),
    result.output.cstring, addr outLen, result.diagnostics.cstring, addr errLen,
    csize_t(outputLimit), cint(timeoutMs), addr status)
  if rc != 0: fail(rc, "command transport failed; reconcile any pending effects")
  result.output.setLen(int(outLen))
  result.diagnostics.setLen(int(errLen))
  result.status = int(status)

proc extensionCommand*(trustedWorker, source: string): CommandResult =
  ## The path is compiled by the installer, not provided by extension data.
  if getuid() == 0 or getuid() != geteuid() or trustedWorker.len > 4096 or
      not trustedWorker.startsWith("/") or
      not trustedWorker.endsWith("/labwc-appearance-extension-worker") or
      source.len < 1 or source.len > 64 * 1024 or source.find('\0') >= 0:
    fail(-22, "invalid appearance extension request")
  for part in trustedWorker[1 .. ^1].split('/'):
    if part in ["", ".", ".."]: fail(-22, "invalid extension worker identity")
  capture(@[trustedWorker], @["PATH=/usr/bin:/bin", "LC_ALL=C"],
    source, 5000, 256 * 1024)

proc desktopEnvironment(): seq[string] =
  let uid = uint32(getuid())
  if uid == 0 or getuid() != geteuid(): fail(-1, "ordinary session account required")
  let runtime = "/run/user/" & $uid
  # The target uses the ordinary systemd user bus. No inherited loader,
  # interpreter, shell, module-search or configuration environment.
  result = @["PATH=/usr/bin:/bin", "LC_ALL=C", "HOME=" & accountHome(uid),
    "XDG_RUNTIME_DIR=" & runtime, "DBUS_SESSION_BUS_ADDRESS=unix:path=" & runtime & "/bus"]

proc serviceCommand*(unit: DesktopUnit; action: UnitAction): CommandResult =
  var argv = @["/usr/bin/systemctl", "--user", "--no-pager"]
  var deadline = 45000
  case action
  of probeActive:
    argv.add(@["show", "--property=ActiveState", "--value"])
    deadline = 15000
  of stopUnit:
    if unit notin {dockUnit, calendarPopupUnit, webappManagerUnit}: fail(-22, "unapproved service stop")
    argv.add("stop")
    deadline = 30000
  of startUnit:
    if unit != dockUnit: fail(-22, "unapproved service start")
    argv.add("start")
  of reloadUnit:
    if unit notin {waybarUnit, makoUnit}: fail(-22, "unapproved service reload")
    argv.add("reload")
  of reloadCompositor:
    if unit != compositorUnit: fail(-22, "unapproved compositor reload")
    argv.add(@["kill", "--kill-whom=main", "--signal=SIGHUP"])
  argv.add(UnitNames[ord(unit)])
  capture(argv, desktopEnvironment(), "", deadline, 65536)

proc settingName(key: SettingKey): string =
  case key
  of colorSchemeKey: "color-scheme"
  of gtkThemeKey: "gtk-theme"

when defined(appearanceInstallerCapture):
  proc installerSetting*(key: SettingKey): CommandResult =
    ## Only the private installer capture binary gets this root-only operation.
    ## Read compiled schema defaults; never start dconf or a session bus.
    if getuid() != 0 or geteuid() != 0:
      fail(-1, "installation-only settings capture")
    capture(@["/usr/bin/gsettings", "get", "org.gnome.desktop.interface", settingName(key)],
      @["PATH=/usr/bin:/bin", "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "GSETTINGS_BACKEND=memory"],
      "", 15000, 65536)

proc settingCommand*(key: SettingKey; writeValue = false; value = ""): CommandResult =
  var argv = @["/usr/bin/gsettings", (if writeValue: "set" else: "get"),
    "org.gnome.desktop.interface", settingName(key)]
  if writeValue:
    if value.len < 3 or value.len > 102 or value[0] != '\'' or value[^1] != '\'':
      fail(-22, "invalid GSettings value")
    for i in 1 ..< value.len - 1:
      if value[i] notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '.', ' ', '+', ':', '-'}:
        fail(-22, "invalid GSettings value")
    if key == colorSchemeKey and value notin ["'default'", "'prefer-dark'", "'prefer-light'"]:
      fail(-22, "invalid desktop color scheme")
    argv.add(value)
  elif value != "":
    fail(-22, "unexpected GSettings read value")
  capture(argv, desktopEnvironment(), "", 15000, 65536)

proc validAbsolute(path: string): bool =
  if path.len < 2 or path.len > 4096 or path[0] != '/': return false
  for component in path[1 .. ^1].split('/'):
    if component.len == 0 or component in [".", ".."]: return false
    for ch in component:
      if ord(ch) < 32 or ord(ch) == 127: return false
  true

proc safeArgument(value: string; maximum: int): bool =
  if value.len < 1 or value.len > maximum: return false
  for ch in value:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '-', '_', '.', '+'}:
      return false
  true

proc tokenOk(token: string): bool =
  if token.len != 32: return false
  for ch in token:
    if ch notin {'0'..'9', 'a'..'f'}: return false
  true

proc privilegedCommand*(trustedHelper: string; action: PrivilegedAction;
                        token = ""; name = ""; mode = ""; input = ""): CommandResult =
  ## The path is from the installer-owned runtime contract, not the UI,
  ## configuration files, PATH or the operation envelope. Keep the existing
  ## Polkit executable/action ABI during staged migration.
  if not validAbsolute(trustedHelper) or
      not trustedHelper.endsWith("/labwc-appearance-greeter"):
    fail(-22, "invalid trusted appearance helper")
  if action != wallpaperAction and not tokenOk(token):
    fail(-22, "invalid appearance transaction token")
  var argv = @["/usr/bin/pkexec", trustedHelper]
  case action
  of prepareThemeAction:
    if not safeArgument(name, 80) or mode notin ["dark", "light"] or input.len != 0:
      fail(-22, "invalid privileged theme request")
    argv.add(@["apply", name, mode, token])
  of prepareFieldsAction:
    if name != "" or mode != "" or input.len == 0 or input.len > 2 * 1024 * 1024:
      fail(-22, "invalid privileged field request")
    argv.add(@["fields", token])
  of commitAction, rollbackAction:
    if name != "" or mode != "" or input.len != 0:
      fail(-22, "invalid privileged finalization request")
    argv.add(@[(if action == commitAction: "commit" else: "rollback"), token])
  of cacheIconsAction:
    if not safeArgument(name, 128) or mode != "" or input.len != 0:
      fail(-22, "invalid privileged icon cache request")
    argv.add(@["cache-icons", name, token])
  of wallpaperAction:
    if name != "" or mode != "" or token != "" or input.len < 8 or input.len > MaxRequestBytes:
      fail(-22, "invalid privileged wallpaper request")
    argv.add("wallpaper")
  capture(argv, desktopEnvironment(), input, 180000, 65536)

proc iconCacheCommand*(verifiedDirectory: string): CommandResult =
  ## Only the independently validated catalog directory may reach this
  ## root-only packaged tool. There is no arbitrary command selector.
  if getuid() != 0 or geteuid() != 0 or not validAbsolute(verifiedDirectory):
    fail(-1, "invalid privileged icon cache directory")
  capture(@["/usr/bin/gtk-update-icon-cache", "--force", "--index-only", verifiedDirectory],
    @["PATH=/usr/bin:/bin", "LC_ALL=C"], "", 30000, 65536)

when defined(appearanceTransportFixture):
  proc fixtureCommand*(action, input: string; timeoutMs, outputLimit: int): CommandResult =
    ## Only the separately compiled disposable fixture exposes this function.
    ## No arbitrary executable, environment or argument list enters the API.
    if action notin ["--child-echo", "--child-overflow", "--child-timeout", "--child-exit", "--child-descendant", "--child-success-early"]:
      fail(-22, "unknown fixture action")
    capture(@[getAppFilename(), action], @["PATH=/usr/bin:/bin", "LC_ALL=C"],
      input, timeoutMs, outputLimit)
