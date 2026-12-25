# Fixed Waybar descriptor trampoline. The generated allowlists have one
# owner: the rendered data-only status contract. Direct scroll/calendar callbacks are separate
# from read-only status calls; no generic command, shell or PATH search.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native Waybar status target".}

import std/os
when defined(waybarStatusContractTest):
  import std/json
else:
  import std/posix

include status_contract

proc reject(message: string) {.noreturn.} =
  raise newException(ValueError, message)

when defined(webappEnabled):
  proc isWebAppToggle(args: seq[string]): bool =
    if (args.len != 2 and args.len != 4) or
        args[0] != "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-webapp-manager" or
        args[1] != "--toggle":
      return false
    if args.len == 2: return true
    if args[2] != "--output" or args[3].len notin 1..128: return false
    for ch in args[3]:
      if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '-', '_', '.'}: return false
    true

proc normalize(arguments: seq[string]): seq[string] =
  let direct = arguments.len > 0 and arguments[0] == "--direct"
  let limit = if direct: 7 else: 3
  if arguments.len == 0 or arguments.len > limit or (direct and arguments.len == 1):
    reject("exactly one managed Waybar command is required")
  result = if direct: arguments[1..^1] else: arguments
  if '/' notin result[0]:
    result[0] = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/" & result[0]
  when defined(webappEnabled):
    let permitted = if direct: (fixedDirect(result) or isWebAppToggle(result)) else: fixedStatus(result)
  else:
    let permitted = if direct: fixedDirect(result) else: fixedStatus(result)
  if not permitted:
    reject("unapproved Waybar command")

when not defined(waybarStatusContractTest):
  proc closeRange(first, last: cuint, flags: cint): cint
    {.importc: "close_range", header: "<unistd.h>".}

  proc filteredEnvironment(): seq[string] =
    for key, value in envPairs():
      if not isBlockedEnvironment(key):
        result.add(key & "=" & value)

const markerReader = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state-read"

proc isMarkerStatus(command: seq[string]): bool =
  command.len == 3 and
    command[0] == "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state" and
    command[1] == "status"

proc markerReaderTarget(command: seq[string]; admitted: bool): seq[string] =
  if not isMarkerStatus(command): return command
  # A status poll must never enter the writable marker-owner domain, even
  # when publication of the separate read-only executable is incomplete.
  if not admitted: reject("read-only Waybar marker reader is unavailable")
  @[markerReader, command[2]]

when not defined(waybarStatusContractTest):
  proc nativeMarkerReader(command: seq[string]): seq[string] =
    if not isMarkerStatus(command): return command
    var info, anchor: Stat
    let admitted = lstat(markerReader.cstring, info) == 0 and
      lstat("__INSTALLER_PATH_DIR_USR__".cstring, anchor) == 0 and
      S_ISREG(info.st_mode) and S_ISDIR(anchor.st_mode) and
      info.st_uid == anchor.st_uid and info.st_gid == anchor.st_gid and
      info.st_nlink == 1 and (info.st_mode and Mode(0o7777)) == Mode(0o755) and
      (anchor.st_mode and Mode(0o022)) == Mode(0)
    markerReaderTarget(command, admitted)

proc main() =
  if paramCount() > 7: reject("too many Waybar arguments")
  let arguments = commandLineParams()
  when defined(waybarStatusContractTest):
    # Test the exact production routing decision without probing host paths
    # or executing any status helper. This interface is not built in release.
    if arguments.len >= 3 and arguments[0] == "--marker-route-fixture":
      if arguments[1] != "admitted" and arguments[1] != "missing":
        reject("invalid route fixture")
      echo $(%markerReaderTarget(normalize(arguments[2..^1]),
                                 arguments[1] == "admitted"))
      return
  let command = normalize(arguments)
  when defined(waybarStatusContractTest):
    # This independent test executable cannot exec a status command.
    echo $(%command)
  else:
    let uid = getuid()
    if uid == 0 or geteuid() != uid:
      reject("status helpers require an unprivileged desktop user")
    let environment = filteredEnvironment()
    let target = nativeMarkerReader(command)
    let argv = allocCStringArray(target)
    let env = allocCStringArray(environment)
    # This is the descriptor handoff boundary, under the existing Waybar
    # AppArmor domain. Enter a narrower profile only after closing FDs.
    if closeRange(3.cuint, high(cuint), 0.cint) != 0:
      reject("cannot close inherited descriptors")
    discard execve(target[0].cstring, argv, env)
    deallocCStringArray(argv)
    deallocCStringArray(env)
    reject("cannot execute the managed status command")

when isMainModule:
  try:
    main()
  except CatchableError as exc:
    stderr.writeLine("labwc-waybar-exec: " & exc.msg)
    quit(1)
