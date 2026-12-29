# Authenticated desktop lifetime owner. The one-shot Python login performs
# PAM/account, broker and greeter readiness preparation. The user manager
# remains the only compositor/session-unit owner.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native desktop session target".}
import std/[json, os, posix, strutils]
import desktop_picker_runtime

const
  systemctl = "__INSTALLER_PATH_DIR_USR__/bin/systemctl"
  runtimeBase = "__INSTALLER_PATH_DIR_RUN_USER__"
  units = ["labwc-session.target","labwc-compositor.service"]
  renderer = "WLR_EGL_NO_MODIFIERS WLR_DRM_NO_MODIFIERS WLR_DRM_NO_ATOMIC WLR_RENDERER GSK_RENDERER WLR_NO_HARDWARE_CURSORS WLR_SCENE_DISABLE_DIRECT_SCANOUT"
  x11 = "DISPLAY XAUTHORITY WLR_XWAYLAND XWAYLAND XWAYLAND_PATH XWAYLAND_NO_GLAMOR XWAYLAND_FORCE_SCALE XWAYLAND_RESTART_DELAY _XWAYLAND_GLOBAL_OUTPUT_SCALE WINDOWID SESSION_MANAGER DESKTOP_STARTUP_ID"
  cleanupNames = (renderer & " LABWC_SESSION_OWNER LABWC_SESSION_UID LABWC_PID WAYLAND_DISPLAY SWAYSOCK XDG_SESSION_TYPE XDG_SESSION_DESKTOP DESKTOP_SESSION XDG_CURRENT_DESKTOP SSH_AUTH_SOCK SSH_AGENT_PID GTK_THEME " & x11).splitWhitespace()
  activationNames = ("PATH LABWC_SESSION_UID LABWC_SESSION_OWNER DESKTOP_SESSION XDG_CURRENT_DESKTOP XDG_SESSION_DESKTOP XDG_SESSION_TYPE XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS XDG_CONFIG_DIRS XDG_CONFIG_HOME XDG_DATA_HOME XDG_DATA_DIRS MOZ_ENABLE_WAYLAND ELECTRON_OZONE_PLATFORM_HINT QT_QPA_PLATFORM QT_QPA_PLATFORMTHEME QT_WAYLAND_DISABLE_WINDOWDECORATION QT_OPENGL QSG_RHI_BACKEND GDK_BACKEND GDK_DISABLE SDL_VIDEODRIVER SDL_RENDER_DRIVER CLUTTER_BACKEND ANGLE_DEFAULT_PLATFORM WGPU_BACKEND XCURSOR_THEME XCURSOR_SIZE GTK_A11Y NO_AT_BRIDGE " & renderer & " SSH_AUTH_SOCK").splitWhitespace()

type Waiter = object
  pid: Pid
  status: cint
  uncertain: bool

proc nowMs(): int64 = dpNow() div 1_000_000

proc observe(w: var Waiter): bool =
  if w.pid <= 0: return not w.uncertain
  let rc = dpSessionReap(w.pid,addr w.status)
  if rc == 0: return true
  w.pid = 0
  if rc < 0:
    w.uncertain = true
    return false
  true

proc cancelled(): int =
  let number = dpCancel()
  if number < 0: return 125
  if number > 0: return 128+int(number)
  0

proc manager(args: seq[string], timeout: int, capture = false): DesktopResult =
  dpRun(@[systemctl,"--user"] & args,inputMode=2,
        outputMode=(if capture: 1 else: 2),limit=4096,timeout=timeout)

proc clearState(runtime: string): bool =
  if manager(@["unset-environment"] & cleanupNames,10000).status != 0: return false
  if posix.unlink((runtime / "labwc-idle.json").cstring) != 0 and
      osLastError() != OSErrorCode(ENOENT): return false
  true

proc ready(value: string): bool =
  value.splitWhitespace() == @["active","active"]

proc begin(w: var Waiter): bool =
  let argv = allocCStringArray(@[systemctl,"--user","--wait","start","labwc-compositor.service"])
  defer: deallocCStringArray(argv)
  var pid: Pid
  if dpSessionStart(argv,addr pid) != 0: return false
  w.pid = pid
  true

proc terminate(w: var Waiter): bool =
  # Never signal a PID after wait ownership has been lost. The systemd
  # manager owns compositor descendants; only this waiter is ours.
  for phase in 0..1:
    if not w.observe(): return false
    if w.pid == 0: return true
    let number = if phase == 0: SIGTERM else: SIGKILL
    if kill(w.pid,number) != 0 and osLastError() != OSErrorCode(ESRCH): return false
    let deadline = nowMs() + (if phase == 0: 3000'i64 else: 2000'i64)
    while nowMs() < deadline:
      discard dpCancel()
      if not w.observe(): return false
      if w.pid == 0: return true
      if dpSessionEvent(cint(max(0'i64,deadline-nowMs()))) != 0:
        dpSessionWaitExit(w.pid, cint(max(0'i64,deadline-nowMs())))
  w.observe() and w.pid == 0

proc startSession(w: var Waiter): int =
  if not w.begin():
    let status = cancelled()
    return if status != 0: status else: 1
  let deadline = nowMs()+75000
  while nowMs() < deadline:
    let status = cancelled()
    if status != 0: return status
    if not w.observe(): return 125
    if w.pid == 0: return 1
    let remaining = max(1'i64,deadline-nowMs())
    let response = manager(@["show","--property=ActiveState","--value"] & @units,
                           int(min(3000'i64,remaining)),true)
    if dpOutcomeUnknown(): return 125
    let pending = cancelled()
    if pending != 0: return pending
    if response.status == 0 and ready(response.output):
      if not w.observe(): return 125
      if w.pid == 0: return 1
      stderr.writeLine("labwc-session: authenticated desktop target active")
      while true:
        let stopping = cancelled()
        if stopping != 0: return stopping
        if not w.observe(): return 125
        if w.pid == 0: return int(dpSessionStatus(w.status))
        # Healthy lifetime: no timer, no periodic unit or process poll.
        if dpSessionEvent(-1) != 0: return 125
    # Startup alone has bounded retries. Do not lose a pending child exit
    # between the manager query and the event wait.
    let stop = cancelled()
    if stop != 0: return stop
    if not w.observe(): return 125
    if w.pid == 0: return 1
    if dpSessionEvent(cint(min(500'i64,max(0'i64,deadline-nowMs())))) != 0: return 125
  stderr.writeLine("labwc-session: desktop activation deadline expired")
  1

proc lifecycle(runtime: string): int =
  var w: Waiter
  var imported: seq[string]
  for key in activationNames:
    if existsEnv(key): imported.add(key)
  if imported.len == 0: return 1
  # Recover an orphaned manager session before importing new state.
  let recovered = manager(@["stop"] & @units,90000).status
  if recovered != 0: return recovered
  result = 1
  try:
    if not clearState(runtime): return 1
    let activated = manager(@["import-environment"] & imported,10000).status
    if activated != 0: return activated
    result = startSession(w)
  finally:
    # Ignore subsequent shutdown requests during the bounded cleanup just
    # as the reference did. Keep the session lock until this finally ends.
    dpSessionCleanupMode()
    let stopped = manager(@["stop"] & @units,90000).status
    if stopped != 0:
      stderr.writeLine("labwc-session: manager stop failed; activation environment retained")
      result = 1
    elif not clearState(runtime):
      stderr.writeLine("labwc-session: activation cleanup failed")
      result = 1
    if not w.terminate():
      stderr.writeLine("labwc-session: compositor waiter cleanup outcome unknown")
      result = 125

proc main(): int =
  let args = commandLineParams()
  if args == @["--installer-contract"]:
    # Data-only inspection by the isolated parity fixture. No session
    # admission, manager connection or filesystem access.
    stdout.writeLine($( %*{"cleanup":cleanupNames,"activation":activationNames}))
    return 0
  if args.len != 1 or args[0].len notin 1..10 or getuid() == 0 or getuid() != geteuid(): return 2
  for ch in args[0]:
    if ch notin {'0'..'9'}: return 2
  let fd = parseBiggestUInt(args[0])
  if fd < 3 or fd > BiggestUInt(high(cint)): return 2
  let runtime = runtimeBase / $getuid()
  if getEnv("XDG_RUNTIME_DIR") != runtime or getEnv("LABWC_SESSION_UID") != $getuid() or
      getEnv("LABWC_SESSION_OWNER") != "desktop" or
      getEnv("DBUS_SESSION_BUS_ADDRESS") != "unix:path=" & runtime / "bus": return 2
  if dpSessionAdmit(runtime.cstring,(runtime / "labwc-session.lock").cstring,cint(fd)) != 0: return 2
  defer: discard posix.close(cint(fd))
  lifecycle(runtime)

try:
  quit(main())
except CatchableError:
  stderr.writeLine("labwc-session: native lifecycle failure")
  quit(1)
