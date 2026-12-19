# Ahead-of-time Waybar click dispatcher. The installer compiles the prepared
# source inside the target; the build adapter emits the command table from
# the existing rendered Python contract.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported Waybar dispatcher target".}

import std/[os, strutils, posix]
when defined(waybarContractTest):
  import std/json
else:
  import std/sysrand

include waybar_contract

const
  menuExe = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-menu"
  systemMenuExe = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-system-menu-action"
  mainMenuExe = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-main-menu"
  networkMenuExe = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-network-control-menu"
  terminalExe = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal"
  systemActionExe = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-system-action"
  switcherExe = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-window-switcher"
  wayscriberToggleExe = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-wayscriber-toggle"
  wayscriberExe = "__INSTALLER_PATH_DIR_USR__/bin/wayscriber"
  calendarExe = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-calendar-actions"
  stateExe = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state"

type Action = tuple[command: seq[string], outputClass: string]

proc reject(message: string) {.noreturn.} =
  raise newException(ValueError, message)

proc identifier(value: string): bool =
  if value.len == 0: return false
  for ch in value:
    if ch notin {'a'..'z', '0'..'9', '_'}: return false
  true

proc normalize(arguments: seq[string]): Action =
  if arguments.len == 1 and arguments[0].startsWith("--menu="):
    if arguments[0].len <= 7: reject("invalid Waybar popup button")
    let button = arguments[0][7..^1]
    if not isMenuButton(button): reject("invalid Waybar popup button")
    return (@[menuExe, button], "")
  let separator = arguments.find("--")
  if separator < 0: reject("missing Waybar command separator")
  if separator > 1 or separator + 1 >= arguments.len or
      arguments.len - separator - 1 > 8:
    reject("invalid Waybar action command")
  var outputClass = ""
  if separator == 1:
    let option = arguments[0]
    if not option.startsWith("--output-class=") or option.len <= 15:
      reject("unsupported Waybar wrapper option")
    outputClass = option[15..^1]
    if outputClass != "INTERNAL" and outputClass != "EXTERNAL":
      reject("invalid Waybar output class")
  var command = arguments[separator + 1..^1]
  command[0] = commandAlias(command[0])
  for value in command:
    if value.len == 0 or value.len > 256:
      reject("invalid Waybar action argument")
  let executable = command[0]
  let args = if command.len > 1: command[1..^1] else: newSeq[string]()
  let permitted =
    if executable == menuExe:
      args.len == 1 and isMenuButton(args[0])
    elif executable == systemMenuExe:
      args.len == 1 and identifier(args[0])
    else:
      fixedAction(executable, args)
  if not permitted: reject("unapproved Waybar action command")
  if (outputClass != "") != (executable == mainMenuExe):
    reject("invalid main-menu output class")
  (command, outputClass)

when not defined(waybarContractTest):
  proc sessionEnvironment(uid: Uid): seq[string] =
    if uid == 0 or geteuid() != uid or getEnv("LABWC_SESSION_OWNER") != "desktop":
      reject("Waybar actions require the ordinary desktop account")
    let runtime = runtimeRoot & "/" & $uid
    let bus = runtime & "/bus"
    var runtimeInfo, busInfo: Stat
    if lstat(runtime.cstring, runtimeInfo) != 0 or
        lstat(bus.cstring, busInfo) != 0 or
        not S_ISDIR(runtimeInfo.st_mode) or runtimeInfo.st_uid != uid or
        (runtimeInfo.st_mode and Mode(0o7777)) != Mode(0o700) or
        not S_ISSOCK(busInfo.st_mode) or busInfo.st_uid != uid or
        busInfo.st_nlink != 1:
      reject("unsafe desktop runtime")
    for key, value in envPairs():
      if not isBlockedEnvironment(key) and key != "XDG_RUNTIME_DIR" and
          key != "DBUS_SESSION_BUS_ADDRESS":
        result.add(key & "=" & value)
    result.add("XDG_RUNTIME_DIR=" & runtime)
    result.add("DBUS_SESSION_BUS_ADDRESS=unix:path=" & bus)

  proc invocationId(): string =
    var bytes: array[16, byte]
    if not urandom(bytes): reject("cannot obtain action identity")
    bytes[6] = (bytes[6] and 0x0f'u8) or 0x40'u8
    bytes[8] = (bytes[8] and 0x3f'u8) or 0x80'u8
    for value in bytes:
      result.add(toHex(int(value), 2).toLowerAscii())

proc systemdCommand(action: Action, uid: Uid, id: string): seq[string] =
  let command = action.command
  let executable = command[0]
  let sessionClosing = runtimeRoot & "/" & $uid & "/labwc-session-closing"
  var label = executable.extractFilename()
  if label.startsWith("labwc-"): label = label[6..^1]
  if executable == systemMenuExe: label = command[1]
  elif executable == menuExe: label = "menu-" & command[1]
  label = label.toLowerAscii()
  for ch in label.mitems:
    if ch notin {'a'..'z', '0'..'9', '-'}: ch = '-'
  if label.len > 64: label.setLen(64)
  let popupOwner = executable == menuExe
  let btop = command.len == 5 and executable == terminalExe and
             command[1] == "-e" and command[2] == "btop" and command[3] == "--config"
  var stateButton = ""
  if btop:
    stateButton = if command[^1].endsWith("btop-cpu.conf"): "cpu" else: "memory"
  elif command.len == 2 and executable == systemActionExe and command[1] == "storage-overview": stateButton = "storage"
  elif command.len == 1 and executable == switcherExe: stateButton = "taskview"
  elif command.len == 1 and executable == wayscriberToggleExe: stateButton = "wayscriber"
  elif popupOwner: stateButton = command[1]
  let nestedState = stateButton == "cpu" or stateButton == "memory" or stateButton == "storage"

  result = @[systemdRun, "--user", "--quiet", "--collect",
    "--unit=labwc-waybar-" & label &
      (if popupOwner: ".service" else: "-" & id & ".service"),
    "--description=Waybar action: " & label,
    "--service-type=exec", "--expand-environment=no", "--slice=app.slice",
    "--property=Requisite=labwc-session.target",
    "--property=After=labwc-session.target",
    "--property=PartOf=labwc-session.target waybar.service",
    "--property=ExitType=cgroup", "--property=KillMode=control-group",
    "--property=TimeoutStartSec=10s", "--property=TimeoutStopSec=20s",
    "--property=ConditionPathExists=!" & sessionClosing,
    "--property=UnsetEnvironment=" & blockedEnvironmentProperty,
    "--property=StandardInput=null", "--property=StandardError=journal",
    "--property=SyslogIdentifier=labwc-waybar-" & label]
  if stateButton != "" and not nestedState:
    result.add("--property=ExecStartPre=" & stateExe & " start " & stateButton & " " & id)
    result.add("--property=ExecStopPost=" & stateExe & " cleanup " & stateButton & " " & id)
  if nestedState:
    result.add("--setenv=LABWC_WAYBAR_ACTION_ID=" & id)
    result.add("--setenv=LABWC_WAYBAR_STATE_BUTTON=" & stateButton)
  if popupOwner: result.add("--setenv=LABWC_WAYBAR_ACTION_ID=" & id)
  if btop:
    let monitor = if stateButton == "cpu": "CPU" else: "Memory"
    result.add("--setenv=LABWC_TERMINAL_TITLE=Labwc-" & monitor & "-" & id[0..7])
  elif stateButton == "storage":
    result.add("--setenv=LABWC_TERMINAL_TITLE=Labwc-Storage-" & id[0..7])

  if executable == menuExe:
    result[result.find("--property=TimeoutStartSec=10s")] = "--property=TimeoutStartSec=5s"
    result[result.find("--property=TimeoutStopSec=20s")] = "--property=TimeoutStopSec=3s"
    result.add(@["--property=RuntimeMaxSec=15s", "--property=StandardInput=null",
                 "--property=StandardOutput=null", "--property=StandardError=journal"])
  if executable == mainMenuExe:
    result.add("--property=SuccessExitStatus=3")
    result.add("--setenv=LABWC_FUZZEL_OUTPUT_CLASS=" & action.outputClass)
  elif executable == networkMenuExe:
    # Status 3 is the menu's deliberate dismissal protocol.
    result.add("--property=SuccessExitStatus=3")
  elif executable == switcherExe:
    result[result.find("--property=TimeoutStartSec=10s")] = "--property=TimeoutStartSec=3s"
    result[result.find("--property=TimeoutStopSec=20s")] = "--property=TimeoutStopSec=1s"
    result.add(@["--property=RuntimeMaxSec=3s", "--property=StandardInput=null",
                 "--property=StandardOutput=null", "--property=StandardError=journal"])
  elif executable == wayscriberToggleExe:
    result[result.find("--property=TimeoutStartSec=10s")] = "--property=TimeoutStartSec=5s"
    result[result.find("--property=TimeoutStopSec=20s")] = "--property=TimeoutStopSec=2s"
    result.add(@["--property=RuntimeMaxSec=30s", "--property=StandardInput=null",
                 "--property=StandardOutput=null", "--property=StandardError=journal"])
  elif executable == wayscriberExe:
    result.add("--setenv=WAYSCRIBER_DISABLE_UPDATE_CHECK=1")
  elif executable == calendarExe:
    result.add("--property=SuccessExitStatus=2 3")
  result.add("--")
  result.add(command)

when not defined(waybarContractTest):
  proc closeRange(first, last: cuint, flags: cint): cint
    {.importc: "close_range", header: "<unistd.h>".}

proc main() =
  if paramCount() > 10: reject("too many Waybar action arguments")
  let action = normalize(commandLineParams())
  when defined(waybarContractTest):
    # This branch exists only in the separately compiled test executable.
    # It cannot contact systemd, inspect the user's runtime or execute actions.
    let predicted = systemdCommand(action, Uid(1000), "0123456789ab4def8123456789abcdef")
    echo $(%predicted)
  else:
    let uid = getuid()
    let environment = sessionEnvironment(uid)
    let argv = systemdCommand(action, uid, invocationId())
    let argvC = allocCStringArray(argv)
    let envC = allocCStringArray(environment)
    if closeRange(3.cuint, high(cuint), 0.cint) != 0:
      reject("cannot close inherited descriptors")
    discard execve(systemdRun.cstring, argvC, envC)
    # No retry or interpreted fallback after a possible mutation.
    deallocCStringArray(argvC)
    deallocCStringArray(envC)
    reject("cannot execute the user-manager client")

when isMainModule:
  try:
    main()
  except CatchableError as exc:
    stderr.writeLine("labwc-waybar-run: " & exc.msg)
    quit(1)
