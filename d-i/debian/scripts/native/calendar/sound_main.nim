## Dedicated private sound role. No calendar data, notification bus, network
## credentials or journal access. The executable replaces itself with the
## fixed packaged player after receiving a single private admission permit.
import std/os
import ../core/deadlines
import ../session/account
import ./[private_worker,sound_owner]

{.compile:"sound_exec.c".}
proc lc_sound_exec(player,asset,home,runtime:cstring; uid:uint32):cint
  {.importc,cdecl,header:"\"sound_exec.h\"".}
const
  Player="__INSTALLER_PATH_DIR_USR__/bin/paplay"
  AlarmSound="__INSTALLER_PATH_DIR_USR_SHARE__/sounds/freedesktop/stereo/alarm-clock-elapsed.oga"

proc soundMain*(args:seq[string]):int =
  if args != @["--private-worker","local-sound"]:return 64
  try:
    var channel=adoptWorkerChannel()
    let desktop=discoverDesktopAccount()
    desktop.assertSessionOpen()
    if channel.receive(deadlineAfter(2000),limit=64)!=SoundPermit:return 64
    channel.close()
    desktop.assertSessionOpen()
    discard lc_sound_exec(Player.cstring,AlarmSound.cstring,desktop.home.cstring,
      desktop.runtime.cstring,desktop.uid)
    return 1
  except CatchableError:
    return 1

when isMainModule:quit(soundMain(commandLineParams()))
