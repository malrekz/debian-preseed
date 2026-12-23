## Actual one-shot desktop provider entrypoint. No journal/GTK/CalDAV.
## The inherited channel and account are independently checked before use.
import std/os
import ../core/deadlines
import ../session/account
import ./[private_worker,desktop_notify,notification_worker]

proc notificationMain*(args:seq[string]):int =
  let watch=args == @["--private-worker","local-readiness"]
  if not watch and args != @["--private-worker","local-notification"]:return 64
  try:
    var channel=adoptWorkerChannel()
    let desktop=discoverDesktopAccount()
    desktop.assertSessionOpen()
    discard desktop.runtimeSocket("bus")
    if watch:return watchReadiness(desktop.runtime,desktop.uid,channel.descriptor(),deadlineAfter(28000))
    var provider=openNotifier(desktop.runtime,desktop.uid)
    serveNotification(provider,channel,deadlineAfter(20000))
    return 0
  except CatchableError:
    return 1

when isMainModule:
  quit(notificationMain(commandLineParams()))
