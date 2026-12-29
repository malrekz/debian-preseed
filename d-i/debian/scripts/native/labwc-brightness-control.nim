# Hot keys and scroll actions exec the fixed device helper directly.
# Menu and status use the shared bounded native child supervisor; appearance
# is read from the user's current configuration, never compiled into ELF.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native brightness target".}

import std/[json, os, posix, strutils, unicode]
import desktop_picker_runtime
# Fixed Debian executable interfaces, rendered by the installer. Theme
# values remain in brightness-status.json and never enter the compiler.
const
  brightnessCtl = "__INSTALLER_PATH_DIR_USR__/bin/brightnessctl"
  runtimePrefix = "__INSTALLER_PATH_DIR_RUN_USER__/"
  brightnessPicker = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"

proc closeRange(first, last: cuint, flags: cint): cint
  {.importc: "close_range", header: "<unistd.h>".}

proc fail(message: string) {.noreturn.} =
  stderr.writeLine("fatal: " & message)
  quit(1)

proc requireDesktop() =
  let runtime = getEnv("XDG_RUNTIME_DIR")
  if getEnv("LABWC_SESSION_OWNER") != "desktop" or not runtime.startsWith(runtimePrefix):
    fail("labwc-brightness-control requires the managed desktop runtime")
  let suffix = runtime[runtimePrefix.len ..< runtime.len]
  if suffix.len == 0 or suffix[0] notin {'1'..'9'}:
    fail("labwc-brightness-control requires the managed desktop runtime")
  for ch in suffix:
    if ch notin {'0'..'9'}:
      fail("labwc-brightness-control requires the managed desktop runtime")

proc fixedExec(path: string, args: seq[string]) {.noreturn.} =
  # Preserve only standard descriptors; never pass caller-owned sockets or
  # file handles to the fixed device helper.
  if closeRange(3.cuint, high(cuint), 0.cint) != 0:
    fail("cannot close inherited brightness descriptors")
  let argv = allocCStringArray(args)
  defer: deallocCStringArray(argv)
  discard posix.execv(path.cstring, argv)
  fail("brightness helper could not be executed")

proc percentage(raw: string): string =
  var value = raw
  if value.endsWith("%"): value.setLen(value.len - 1)
  if value.len < 1 or value.len > 3:
    fail("set requires one brightness percentage")
  var number = 0
  for ch in value:
    if ch notin {'0'..'9'}:
      fail("set requires one brightness percentage")
    number = number * 10 + ord(ch) - ord('0')
  if number < 1 or number > 100:
    fail("brightness percentage must be between 1 and 100")
  return $number & "%"

const labels = ["Increase +10%", "Decrease -10%", "Night 15%", "Dim 30%",
                "Balanced 55%", "Bright 80%", "Maximum 100%"]
const values = ["+10%", "10%-", "15%", "30%", "55%", "80%", "100%"]

proc readPercent(raw: string): int =
  let lines = raw.splitLines()
  if lines.len == 0: return -1
  let fields = lines[0].split(',')
  if fields.len < 4: return -1
  let text = fields[3]
  if text.len < 2 or text.len > 4 or text[^1] != '%': return -1
  result = 0
  for c in text[0..^2]:
    if c notin {'0'..'9'}: return -1
    result = result * 10 + ord(c) - ord('0')
  if result > 100: return -1

proc statusText(percent: int): string =
  let home = getEnv("HOME")
  if not home.isAbsolute(): raise newException(ValueError, "brightness appearance home unavailable")
  var data: string
  if not dpRead(home / ".config/waybar/brightness-status.json", getuid(), 16384, data,
                exact = 0, forbidden = 0o022):
    raise newException(IOError, "invalid brightness status configuration")
  let settings = parseJson(data)
  if settings.kind != JObject or settings.len != 2 or
      not settings.hasKey("available") or not settings.hasKey("unavailable"):
    raise newException(ValueError, "invalid brightness status keys")
  for key in ["available", "unavailable"]:
    let node = settings[key]
    if node.kind != JString: raise newException(ValueError, "invalid brightness status text")
    let text = node.getStr()
    if text.len == 0 or text.len > 4096 or validateUtf8(text) != -1:
      raise newException(ValueError, "invalid brightness status text")
    for ch in text.runes:
      if dpControl(ch): raise newException(ValueError, "brightness status control character")
    if text.count("{percent}") != (if key == "available": 1 else: 0):
      raise newException(ValueError, "invalid brightness status percent marker")
  if percent < 0: return settings["unavailable"].getStr()
  settings["available"].getStr().replace("{percent}", $percent)

proc present(action: string): int =
  if closeRange(3.cuint, high(cuint), 0.cint) != 0: return 1
  let observed = dpRun(@[brightnessCtl, "--class=backlight", "-m"],
                       limit = 16384, timeout = 5000)
  if dpOutcomeUnknown(): return 125
  if observed.status >= 124: return observed.status
  let percent = if observed.status == 0: readPercent(observed.output) else: -1
  if action == "status":
    let text = statusText(percent)
    if percent < 0:
      echo $(%*{"text": text, "tooltip": "No controllable display backlight was detected",
                 "class": "unavailable"})
    else:
      echo $(%*{"text": text, "tooltip": "Display brightness " & $percent &
                 "%\nScroll or use the brightness keys to adjust", "class": "available",
                 "percentage": percent})
    return 0
  if posix.access(brightnessPicker.cstring, X_OK) != 0:
    fail("labwc-fuzzel is not installed")
  putEnv("LABWC_MENU_ACTION_WAIT", "1")
  let prompt = "Brightness (" & (if percent < 0: "current unknown" else: "current " & $percent & "%") & ")"
  let selected = dpRun(@[brightnessPicker, "menu", "--dmenu", "--prompt", prompt],
                       input = labels.join("\n") & "\n", inputMode = 1,
                       limit = 16384, timeout = 120000)
  if dpOutcomeUnknown(): return 125
  if selected.status == 1: return 0
  if selected.status != 0: return selected.status
  var label = selected.output
  if label.endsWith("\n"): label.setLen(label.len - 1)
  for i, candidate in labels:
    if label == candidate:
      return dpRun(@[brightnessCtl, "--class=backlight", "--min-value=1", "-q",
                     "set", values[i]], inputMode = 0, outputMode = 0, timeout = 15000).status
  return 0

proc main() =
  let args = commandLineParams()
  requireDesktop()
  if posix.access(brightnessCtl.cstring, X_OK) != 0:
    fail("brightnessctl is not installed")
  let action = if args.len == 0: "menu" else: args[0]
  var value: string
  case action
  of "set":
    if args.len != 2: fail("set requires one brightness percentage")
    value = percentage(args[1])
  of "up", "down":
    if args.len != 1: fail("unexpected brightness operands")
    value = if action == "up": "+10%" else: "10%-"
  of "menu", "status":
    if args.len > 1: fail("unexpected brightness operands")
    quit(present(action))
  else:
    fail("unsupported brightness action")
  fixedExec(brightnessCtl, @[brightnessCtl, "--class=backlight", "--min-value=1",
                             "-q", "set", value])

when isMainModule:
  try:
    main()
  except CatchableError as exc:
    stderr.writeLine("fatal: " & exc.msg)
    quit(1)
