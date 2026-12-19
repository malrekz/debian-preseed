## Fixed native popup lifecycle controller.  It owns only a typed handoff
## file and the exact labwc-calendar-popup.service unit.  No shell, arbitrary
## unit, network, calendar read, credential or GTK operation is admitted.
import std/[os, strutils]
import posix

{.compile: "popup_control.c".}
{.push importc, cdecl, header: "popup_control.h".}
proc lc_popup_write_handoff(path, output, topMargin: cstring): cint
proc lc_popup_user_manager(action: cstring; timeoutMs: cint): cint
{.pop.}

const
  DefaultOutput = "primary"
  DefaultTopMargin = "6"

proc invalid() {.noreturn.} = quit(64)

proc checkedOutput(value: string): string =
  if value.len < 1 or value.len > 128: invalid()
  for ch in value:
    if ch notin {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '.', '_', '-'}: invalid()
  value

proc checkedMargin(value: string): string =
  if value.len notin 1 .. 3 or value[0] notin {'0' .. '9'}: invalid()
  for ch in value:
    if ch notin {'0' .. '9'}: invalid()
  let number = parseInt(value)
  if number < 0 or number > 512: invalid()
  $number

proc runtimeDirectory(): string =
  let uid = getuid()
  if uid == 0 or getuid() != geteuid(): invalid()
  result = getEnv("XDG_RUNTIME_DIR")
  let expected = "/run/user/" & $uid
  if result != expected or result.len > 64: invalid()
  var info: Stat
  if posix.lstat(result.cstring, info) != 0 or not S_ISDIR(info.st_mode) or
      info.st_uid != uid or (info.st_mode and 0o077) != 0: invalid()

proc manager(action: string): int =
  let status = lc_popup_user_manager(action.cstring, 15000)
  if status != 0: return 1
  0

proc writeHandoff(output, margin: string) =
  let path = runtimeDirectory() & "/labwc-calendar-popup.env"
  let status = lc_popup_write_handoff(path.cstring, output.cstring, margin.cstring)
  if status != 0: invalid()

proc main*(): int =
  if paramCount() < 1 or paramCount() > 5: return 64
  let action = paramStr(1)
  if action notin ["open", "close", "toggle"]: return 64
  var output = DefaultOutput
  var margin = DefaultTopMargin
  var index = 2
  while index <= paramCount():
    if index + 1 > paramCount(): return 64
    case paramStr(index)
    of "--output": output = checkedOutput(paramStr(index + 1))
    of "--top-margin": margin = checkedMargin(paramStr(index + 1))
    else: return 64
    index += 2
  try:
    # Close must pass the same account/runtime admission as open. Never
    # allow an invalid account or caller-selected manager address to dispatch.
    discard runtimeDirectory()
    if action in ["open", "toggle"]:
      writeHandoff(output, margin)
      result = manager("start")
    else:
      result = manager("stop")
  except CatchableError:
    result = 1

when isMainModule:
  quit(main())
