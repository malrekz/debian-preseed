# Account navigation only. The existing security action owns authorization.
import std/[os, posix, strutils]
import desktop_picker_runtime

const
  picker = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel"
  worker = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-security-action"
  back = "← Back"
  routes = [
    ("List User Accounts", "list-users"),
    ("List Non-Sudo Users", "list-non-sudo-users"),
    ("List Groups", "list-groups"),
    ("List Sudo Administrators", "list-sudo-administrators"),
    ("List Accounts Without Password", "list-passwordless-accounts"),
    ("Audit Sudo Access", "audit-sudo-access")]
proc closeRange(first,last: cuint; flags: cint): cint {.importc: "close_range",header: "<unistd.h>".}

proc main(): int =
  if paramCount() != 0: return 64
  if getuid() == 0 or geteuid() != getuid() or posix.access(worker.cstring, X_OK) != 0: return 1
  if closeRange(3,high(cuint),0) != 0 or dpInit() != 0: return 125
  putEnv("LABWC_MENU_ACTION_WAIT","1")
  var rows: seq[string]
  for route in routes: rows.add(route[0])
  rows.add(back)
  while true:
    let selection = dpRun(@[picker,"menu","--dmenu","--prompt","Users & Groups"],
        input=rows.join("\n") & "\n",inputMode=1,timeout=120000,limit=16384)
    if selection.status == 1: return 0
    if selection.status != 0: return selection.status
    var selected=selection.output
    if selected.endsWith("\n"): selected.setLen(selected.len-1)
    if selected == back or selected notin rows: return 0
    for route in routes:
      if selected != route[0]: continue
      let action=dpRun(@[worker,route[1]],inputMode=0,outputMode=0,limit=0,timeout=0)
      if action.status in [3,75,125] or action.status >= 128: return action.status
      if action.status != 0: stderr.writeLine("account action failed: ",route[1]," status=",action.status)
      break
try:
  quit(main())
except CatchableError:
  stderr.writeLine("account menu failed")
  quit(1)
