## Domain-gated named transient-service owner. Generic submission is linked
## privately into the native generic preparation owner.
## Each externally selected interface independently validates its confinement.
when not defined(linux):
  {.error: "Linux managed session dispatcher required".}
import std/os
import native_session_dispatch
let arguments = commandLineParams()
if arguments == @["--installer-self-test"]: quit(if dispatchSelfTest(): 0 else: 1)
if arguments.len == 0: quit(1)
try:
  case arguments[0]
  of "--help-launch": runHelpLaunch(arguments)
  of "--help-reentry": runHelpReentry(arguments)
  of "--dispatch": runSessionDispatch(arguments)
  of "--tomat-plan": runTomatPlan(arguments)
  of "--tomat-dispatch": runSessionDispatch(arguments,tomatSubmission=true)
  else: quit(1)
except OSError:
  stderr.writeLine("labwc-session-dispatch: managed session admission failed (operating-system interface)")
  quit(1)
except ValueError:
  stderr.writeLine("labwc-session-dispatch: managed session admission failed (identity or policy contract)")
  quit(1)
except CatchableError:
  stderr.writeLine("labwc-session-dispatch: managed session admission failed (native interface)")
  quit(1)
