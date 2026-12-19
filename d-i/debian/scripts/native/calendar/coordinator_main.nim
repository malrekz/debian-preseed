## Fixed systemd entrypoint for the native coordinator. Only a journal
## explicitly provisioned for this fresh installation may be opened.
import std/os
import posix
import ../session/account
import ./[service_gate,ui_endpoint,journal_store,coordinator_loop]

proc coordinatorMain*(args:seq[string]):int =
  if args != @["--service"]:return 64
  if getuid()==0 or getuid()!=geteuid() or getgid()!=getegid():return 4
  try:
    requireEnforcement()
    let cancel=cancellationDescriptor()
    defer:discard posix.close(cancel)
    let account=discoverDesktopAccount()
    account.assertSessionOpen()
    if getEnv("LABWC_SESSION_OWNER")!="desktop":return 4
    let display=getEnv("WAYLAND_DISPLAY")
    if display.len==0 or display=="bus":return 4
    discard account.runtimeSocket(display)
    discard account.runtimeSocket("bus")
    let activation=readProvisioning(account)
    let notifier=trustedWorker(NotifierName)
    let sound=trustedWorker(SoundName)
    let network=trustedWorker(NetworkName)
    let phone=trustedWorker(PhoneName)
    let calix=trustedWorker(CalixName)
    var listener=activatedUiListener(account.runtime,account.uid)
    var owner=openJournal(account.home & "/.local/state/labwc-calendar-native",account.uid,
      activation.store,activation.binding)
    let stopped=runLocalCoordinator(owner,listener,account,notifier,sound,cancel,network,phone,calix)
    if stopped==coordinatorStopped:0 else:4
  except CatchableError:
    # Keep credential and filesystem details out of the service journal.
    stderr.writeLine("native calendar coordinator: activation or worker hardening rejected")
    4

when isMainModule:quit(coordinatorMain(commandLineParams()))
