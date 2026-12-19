## Native GTK4/layer-shell renderer. The C bridge owns GTK/GObject/GLib
## resources and signals; Nim owns argument admission, the bounded stylesheet
## handoff and the allocation-free countdown. No app or configuration authority.
import std/[os, strutils, unicode]
import posix

{.compile: "tomat_surface_gtk4.c".}

type
  ClockCallback = proc(output: cstring; capacity: csize_t; data: pointer): cint {.cdecl, raises: [].}
  ClockState = object
    deadline: int64
    lastSeconds: int

{.push importc, cdecl, header: "tomat_surface_gtk4.h".}
proc tomat_monotonic_us(): int64 {.raises: [].}
proc tomat_surface_run(css: cstring; cssSize: csize_t; title, help: cstring;
                       deadlineUs: int64; clock: ClockCallback; data: pointer): cint
{.pop.}

const maxCss = 65536

proc decimal(value: string; maximum: int): bool =
  if value.len notin 1..maximum: return false
  for ch in value:
    if ch notin {'0'..'9'}: return false
  true

proc invocationId(value: string): bool =
  if value.len != 32: return false
  for ch in value:
    if ch notin {'0'..'9', 'a'..'f'}: return false
  true

proc readStylesheet(): string =
  # The controller closes stdin at EOF. Never accept a short or truncated
  # transfer as the whole stylesheet; read one extra byte to detect overflow.
  result = newString(maxCss + 1)
  var offset = 0
  while offset < result.len:
    let count = posix.read(STDIN_FILENO, addr(result[offset]), result.len - offset)
    if count < 0:
      if osLastError() == OSErrorCode(EINTR): continue
      raise newException(IOError, "overlay stylesheet read failed")
    if count == 0: break
    offset += count
  if offset notin 1..maxCss:
    raise newException(ValueError, "invalid overlay stylesheet size")
  result.setLen(offset)
  if '\0' in result or validateUtf8(result) != -1:
    raise newException(ValueError, "invalid overlay stylesheet encoding")

type ClockBuffer = array[9, char]

proc writePair(output: ptr ClockBuffer; offset, value: int) {.inline, raises: [].} =
  output[][offset] = char(ord('0') + value div 10)
  output[][offset + 1] = char(ord('0') + value mod 10)

proc clockAt(state: var ClockState; now: int64; buffer: ptr ClockBuffer): cint {.raises: [].} =
  if now < 0 or state.deadline < 0: return -1
  if now >= state.deadline: return 0
  let delta = state.deadline - now
  if delta > 36000000000'i64: return -1
  let remaining = int((delta + 999999'i64) div 1000000'i64)
  if remaining == state.lastSeconds: return 2
  state.lastSeconds = remaining
  let hours = remaining div 3600
  let minutes = (remaining mod 3600) div 60
  let seconds = remaining mod 60
  var offset = 0
  if hours != 0:
    writePair(buffer, 0, hours)
    buffer[][2] = ':'
    offset = 3
  writePair(buffer, offset, minutes)
  buffer[][offset + 2] = ':'
  writePair(buffer, offset + 3, seconds)
  buffer[][offset + 5] = '\0'
  return 1

proc clockText(output: cstring; capacity: csize_t; data: pointer): cint {.cdecl, raises: [].} =
  if output == nil or capacity < 9 or data == nil: return -1
  # Preserve the borrowed C buffer address. Passing a dereferenced cast as
  # var array makes Nim 2.4.2 emit a pointer to the callback argument itself.
  clockAt(cast[ptr ClockState](data)[], tomat_monotonic_us(), cast[ptr ClockBuffer](output))

proc selfTest(): int =
  var state = ClockState(deadline: 36000000000'i64, lastSeconds: -1)
  var buffer: ClockBuffer
  for (now, expected) in [(0'i64, "10:00:00"), (1'i64, "10:00:00"),
      (1000000'i64, "09:59:59"), (32400000001'i64, "01:00:00"),
      (32401000000'i64, "59:59"), (35999000000'i64, "00:01"),
      (35999999999'i64, "00:01")]:
    let previous = state.lastSeconds
    let rc = clockAt(state, now, addr buffer)
    if rc != (if previous == state.lastSeconds: 2.cint else: 1.cint) or
        $cast[cstring](addr buffer[0]) != expected: return 1
  if clockAt(state, state.deadline, addr buffer) != 0 or
      clockAt(state, state.deadline + 1, addr buffer) != 0 or
      clockAt(state, -1, addr buffer) != -1: return 1
  state.deadline = 36000000001'i64
  if clockAt(state, 0, addr buffer) != -1 or
      clockText(nil, 9, addr state) != -1 or
      clockText(cast[cstring](addr buffer[0]), 8, addr state) != -1 or
      clockText(cast[cstring](addr buffer[0]), 9, nil) != -1: return 1
  # Exercise the actual C-compatible callback, not just the formatter. Keep
  # the surrounding storage intact and require a terminated label in-place.
  var guarded = (before: 'L', text: default(ClockBuffer), after: 'R')
  for ch in guarded.text.mitems: ch = 'x'
  let output = cast[cstring](addr guarded.text[0])
  state = ClockState(deadline: tomat_monotonic_us() + 36000000000'i64, lastSeconds: -1)
  if clockText(output, 8, addr state) != -1 or guarded.text[0] != 'x' or
      state.lastSeconds != -1: return 1
  if clockText(output, 9, addr state) != 1 or guarded.before != 'L' or
      guarded.after != 'R' or guarded.text[2] != ':' or
      (guarded.text[5] != '\0' and (guarded.text[5] != ':' or guarded.text[8] != '\0')): return 1
  0

proc main(): int =
  if paramCount() == 1 and paramStr(1) == "--installer-self-test": return selfTest()
  if paramCount() != 5 or getuid() == 0 or getuid() != geteuid(): return 2
  let kind = paramStr(1)
  let secondsText = paramStr(2)
  let deadlineText = paramStr(3)
  if kind notin ["break", "long-break"] or not decimal(secondsText, 5) or
      not decimal(deadlineText, 18): return 2
  let seconds = parseInt(secondsText)
  let deadline = parseBiggestInt(deadlineText)
  if seconds notin 1..36000 or getEnv("GDK_BACKEND") != "wayland" or
      getEnv("XDG_SESSION_TYPE") != "wayland" or
      not invocationId(getEnv("INVOCATION_ID")): return 2
  let now = tomat_monotonic_us()
  if deadline <= 0 or deadline > now + int64(seconds) * 1000000'i64: return 2
  if deadline <= now: return 0
  let css = readStylesheet()
  # Like the small native calendar popup, prefer CPU rendering for this
  # static surface; actual target latency and PSS remain acceptance gates.
  putEnv("GSK_RENDERER", "cairo")
  putEnv("GDK_DISABLE", "gl,vulkan,dmabuf")
  var clock = ClockState(deadline: deadline, lastSeconds: -1)
  let title = paramStr(4)
  let help = paramStr(5)
  if title.len > 128 or help.len > 256 or validateUtf8(title) != -1 or validateUtf8(help) != -1: return 2
  for text in [title, help]:
    for ch in text:
      if ord(ch) < 32 or ord(ch) == 127: return 2
  return int(tomat_surface_run(css.cstring, csize_t(css.len), title.cstring, help.cstring,
    deadline, clockText, addr(clock)))

when isMainModule:
  try:
    quit(main())
  except CatchableError as error:
    stderr.writeLine("labwc-tomat-surface: ", error.msg)
    quit(1)
