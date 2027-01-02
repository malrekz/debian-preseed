## Desktop-base login privacy owner. Never unmute a capture source.
## Speaker failure cannot bypass microphone muting; both locks coordinate
## with recording without introducing a long-lived daemon.
import std/[os,posix]
import native_session_account,whisper_state,whisper_audio,whisper_speakers

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:
    return (if stateSelfTest() and audioSelfTest() and speakersSelfTest():0 else:1)
  if args.len!=0:return 64
  discard umask(Mode(0o077))
  let account=discoverDesktopAccount()
  if getEnv("XDG_RUNTIME_DIR")!=account.runtime:fail("invalid audio runtime")
  var control=acquire(account,false)
  if control<0:return 0
  defer:closeFd(control)
  var recording=acquire(account,true)
  if recording<0:return 0
  defer:closeFd(recording)
  # Do not delay the first privacy attempt behind speaker discovery.
  # Card/profile changes can recreate capture nodes, so reconcile again below.
  try:audioCommand(account,@["set-mute","@DEFAULT_AUDIO_SOURCE@","1"])
  except CatchableError:discard
  var speakerError=""
  try:selectSpeakers(account)
  except CatchableError as error:speakerError=error.msg
  let deadline=clockMs()+60000
  var found:seq[Source]
  var backoff=50'i64
  while clockMs()<deadline:
    let remaining=deadline-clockMs()
    if remaining<=0:break
    found=sources(account,int(min(2000'i64,remaining)))
    if found.len>0:break
    let delay=min(backoff,deadline-clockMs())
    if delay>0:sleep(int(delay))
    backoff=if backoff<100:100'i64 elif backoff<250:250'i64 else:500'i64
  var failed=found.len==0
  for source in found:
    try:audioCommand(account,@["set-mute",source.id,"1"])
    except CatchableError:failed=true
  try:audioCommand(account,@["set-mute","@DEFAULT_AUDIO_SOURCE@","1"])
  except CatchableError:failed=true
  if failed:fail("cannot confirm microphone privacy")
  if speakerError.len>0:fail(speakerError)
  0

try:quit(main())
except CatchableError as error:
  stderr.writeLine("labwc-mute-default-microphone: " & error.msg)
  quit(1)
