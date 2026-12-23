## Fixed read-only user-manager discovery entrypoint.
when not defined(linux):
  {.error: "Linux desktop session discovery required".}
import std/os
import native_session_discovery

let arguments=commandLineParams()
if arguments == @["--installer-self-test"]:quit(if discoverySelfTest():0 else:1)
if arguments.len==0:quit(1)
try:
  case arguments[0]
  of "--prepare-generic":
    if arguments.len notin 3..4:quit(1)
    stdout.write(prepareGenericLaunch(arguments[1],arguments[2],if arguments.len==4:arguments[3] else:""))
  of "--recover-wayland":
    if arguments.len!=2:quit(1)
    echo recoverActivationDisplay(arguments[1])
  of "--resolve-desktop":
    if arguments.len!=2:quit(1)
    stdout.write(resolveDesktopApplication(arguments[1]))
  of "--resolve-application-desktop":
    if arguments.len!=2:quit(1)
    stdout.write(resolveApplicationDesktop(arguments[1]))
  of "--resolve-desktop-launch":
    if arguments.len!=3:quit(1)
    stdout.write(resolveDesktopLaunch(arguments[1],arguments[2]))
  of "--desktop-launcher-policy":
    if arguments.len notin 2..513:quit(1)
    stdout.write(desktopLauncherPolicy(arguments[1..^1]))
  of "--desktop-action-policy":
    if arguments.len notin 2..65:quit(1)
    stdout.write(desktopActionPolicy(arguments[1..^1]))
  of "--prepare-torrent-mode":
    if arguments.len!=2:quit(1)
    stdout.write(prepareTorrentMode(arguments[1]))
  of "--prepare-reentry":
    if arguments.len!=3:quit(1)
    stdout.write(prepareSessionReentry(arguments[1],arguments[2]))
  else:quit(1)
except OSError:
  stderr.writeLine("labwc-session-discover: desktop session admission failed (operating-system interface)")
  quit(1)
except ValueError:
  stderr.writeLine("labwc-session-discover: desktop session admission failed (identity or policy contract)")
  quit(1)
except CatchableError:
  stderr.writeLine("labwc-session-discover: desktop session admission failed (native interface)")
  quit(1)
