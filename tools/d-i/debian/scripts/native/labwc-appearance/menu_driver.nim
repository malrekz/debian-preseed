## Production-shaped but uninstalled menu adapter. Reuse the repository's
## existing picker lifetime/interactive wait contract instead of imposing a
## timeout on a human navigating Fuzzel. The supervisor owns picker children.
import std/[options, os, tables]
import posix
import desktop_picker_runtime
import bounded_json, bounded_transport, catalog_data, menu_model, safe_fs, providers

type MenuRuntime* = object
  providers*: ProviderRoots
  localBin*: string

proc menuEnvironment*(localBin: string; help = false): seq[string] =
  let uid = uint32(getuid())
  if uid == 0 or getuid() != geteuid(): invalid("ordinary desktop account required")
  let runtime = "/run/user/" & $uid
  let display = getEnv("WAYLAND_DISPLAY")
  if display.len < 1 or display.len > 128: invalid("missing Wayland session display")
  for ch in display:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '-', '_', '.'}:
      invalid("unsupported Wayland display identity")
  result = @["PATH=" & localBin & ":/usr/bin:/bin", "HOME=" & accountHome(uid),
    "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "GDK_BACKEND=wayland", "QT_QPA_PLATFORM=wayland",
    "XDG_RUNTIME_DIR=" & runtime, "DBUS_SESSION_BUS_ADDRESS=unix:path=" & runtime & "/bus",
    "WAYLAND_DISPLAY=" & display, "XDG_SESSION_TYPE=wayland"]
  for key in ["TERM", "COLORTERM", "XDG_CURRENT_DESKTOP"]:
    let value = getEnv(key)
    var valid = value.len in 1 .. 80
    for ch in value:
      if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '.', '_', '+', '-', ':'}: valid = false
    if valid: result.add(key & "=" & value)
  if not help:
    let wait = getEnv("LABWC_MENU_ACTION_WAIT")
    if wait in ["0", "1"]: result.add("LABWC_MENU_ACTION_WAIT=" & wait)
    result.add(@["LABWC_FUZZEL_MANAGED_ICONS=0", "LABWC_FUZZEL_ROOT_MENU=0"])

proc finishPicker(status: int) =
  if dpOutcomeUnknown(): invalid("picker process outcome unknown")
  if status in [3, 130, 143, 129]: raise newException(MenuCancelled, "appearance menu cancelled")
  if not dpRelease(): invalid("could not release picker signal ownership")

proc menuIcons(roots: ProviderRoots): MenuIcons =
  try:
    var tree = openTree(roots.registry, 0)
    let raw = tree.read("menu-icons.json", 16384, exactMode = 0o644)
    if raw.isSome: return parseMenuIcons(raw.get())
  except CatchableError: discard
  initTable[string, string]()

proc driveMenu*(catalog: Catalog; roots: MenuRuntime;
                apply: proc(args: seq[string]): seq[string] {.closure.}) =
  let icons = menuIcons(roots.providers)
  let env = menuEnvironment(roots.localBin)
  var ops: MenuOps
  ops.choose = proc(labels: seq[string]; prompt: string): Option[string] =
    let response = dpRun(@[roots.localBin & "/labwc-fuzzel", "computer-management",
      "--dmenu", "--prompt", prompt & " > "], input = menuRows(labels, icons),
      inputMode = 1, limit = 4096, environment = env)
    finishPicker(response.status)
    selectedLabel(labels, response.output, response.status)
  ops.help = proc() =
    let response = dpRun(@[roots.localBin & "/labwc-help", "--topic", "desktop.appearance"],
      outputMode = 2, quiet = true, timeout = 120000, environment = menuEnvironment(roots.localBin, help = true))
    finishPicker(response.status)
    if response.status != 0: invalid("appearance Help launch failed")
  ops.apply = apply
  ops.available = proc(name: string; pointer: bool): bool =
    try:
      discard installedAsset(catalog, roots.providers, name, pointer)
      true
    except DataError: false
    except FsFailure: false
  ops.report = proc(message: string; error: bool) =
    if error: stderr.writeLine(message)
    else: stdout.writeLine(message)
  runMenu(catalog, ops)
