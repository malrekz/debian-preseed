# Closed CPU power-profile menu. Never changes the SCX scheduler or
# invokes a privileged power action. The existing provider owns mutation.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native power-profile target".}

import std/[os, posix, strutils]
import desktop_picker_runtime
include power_profile_contract

proc closeRange(first, last: cuint, flags: cint): cint
  {.importc: "close_range", header: "<unistd.h>".}

proc snapshot(listing: string): tuple[current: string, available: array[3, bool]] =
  for raw in listing.split('\n'):
    var line = raw.strip(chars = {' ', '\t'})
    let marked = line.startsWith("*")
    if marked: line = line[1..^1].strip(chars = {' ', '\t'})
    if not line.endsWith(":"): continue
    line.setLen(line.len - 1)
    for index, name in powerProfiles:
      if line != name: continue
      if result.available[index] or (marked and result.current.len != 0):
        raise newException(ValueError, "ambiguous power profile inventory")
      result.available[index] = true
      if marked: result.current = name

proc query(action: string): DesktopResult =
  dpRun(@[profileProvider, action], limit = 65536, timeout = 5000)

proc pick(prompt, rows: string): DesktopResult =
  let existed = existsEnv("LABWC_MENU_ACTION_WAIT")
  let previous = getEnv("LABWC_MENU_ACTION_WAIT")
  putEnv("LABWC_MENU_ACTION_WAIT", "1")
  defer:
    if existed: putEnv("LABWC_MENU_ACTION_WAIT", previous)
    else: delEnv("LABWC_MENU_ACTION_WAIT")
  dpRun(@[profilePicker, "menu", "--dmenu", "--prompt", prompt],
        input = rows, inputMode = 1, limit = 16384, timeout = 120000)

proc main(): int =
  if paramCount() != 0: return 64
  for path in [profilePicker, profileProvider]:
    if posix.access(path.cstring, X_OK) != 0:
      raise newException(IOError, "required desktop command is unavailable")
  if closeRange(3.cuint, high(cuint), 0.cint) != 0: return 1
  let listing = query("list")
  if listing.status != 0:
    if listing.status >= 128: return listing.status
    raise newException(IOError, "no power profiles are available")
  var state = snapshot(listing.output)
  if state.current.len == 0 and true in state.available:
    let observed = query("get")
    if observed.status >= 128: return observed.status
    if dpOutcomeUnknown(): return 125
    if observed.status == 0:
      let value = observed.output.strip()
      for index, profile in powerProfiles:
        if state.available[index] and value == profile: state.current = value
  var rows = ""
  var labels: array[3, string]
  for index, profile in powerProfiles:
    if not state.available[index]: continue
    labels[index] = profile & (if profile == state.current: " (current)" else: "")
    rows.add(labels[index] & "\n")
  if rows.len == 0:
    raise newException(IOError, "no power profiles are available")
  let selected = pick("CPU power profile (" &
    (if state.current.len == 0: "unknown" else: state.current) & ")", rows)
  if selected.status == 1: return 0
  if selected.status != 0: return selected.status
  var value = selected.output
  if value.endsWith("\n"): value.setLen(value.len - 1)
  for index, label in labels:
    if label.len == 0 or value != label: continue
    let profile = powerProfiles[index]
    if profile == state.current: return 0
    # One foreground provider operation; no automatic retry after dispatch.
    # The shared supervisor restores the child signal mask and bounds cleanup.
    return dpRun(@[profileProvider, "set", profile], inputMode = 0,
                 outputMode = 0, timeout = 15000).status
  return 0

when isMainModule:
  try:
    quit(main())
  except CatchableError as exc:
    stderr.writeLine("fatal: " & exc.msg)
    quit(1)
