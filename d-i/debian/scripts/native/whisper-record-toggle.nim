## Native one-shot controller. Service ownership and locks are independent:
## the control lock serializes requests, the lifetime lock guards the WAV.
import std/[os,posix,strutils]
import native_session_account,native_process,whisper_state,whisper_audio,child_runner

const
  Systemctl="__INSTALLER_PATH_DIR_USR__/bin/systemctl"
  Notify="__INSTALLER_PATH_DIR_USR__/bin/notify-send"
  Libexec="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/"
  Record="whisper-record.service"
  Transcribe="whisper-transcribe.service"
  Session="labwc-session.target"
  Actions=["start","stop","toggle","mute-default-source","finalize-recording","record-worker",
    "transcribe","server-enabled","server-ready","server-stopped","server"]

proc running(state:string):bool =
  state in ["active","activating","deactivating","reloading","refreshing"]

proc unitCommand(account:DesktopAccount; args:seq[string]; timeout=25000):string =
  let response=runChild(@[Systemctl,"--user","--no-pager"] & args,
    audioEnvironment(account),timeout,maximum=65536)
  if response.outcome!=childExited or response.status!=0:
    fail("systemd request failed: " & args.join(" "))
  response.output.strip()

proc activeState(account:DesktopAccount; unit:string; timeout=3000):string =
  if unit notin [Record,Transcribe,Session]:fail("unsupported unit")
  result=unitCommand(account,@["show","--property=ActiveState","--value",unit],timeout)
  if result notin ["active","activating","inactive","deactivating","failed","reloading","refreshing","maintenance"]:
    fail("invalid systemd unit state")

proc waitState(account:DesktopAccount; unit:string; active:bool) =
  let deadline=clockMs()+5000
  var backoff=25'i64
  while clockMs()<deadline:
    let remaining=deadline-clockMs()
    if remaining<=0:break
    let state=activeState(account,unit,int(min(3000'i64,remaining)))
    if (active and state=="active") or (not active and state in ["inactive","failed"]):return
    if active and state=="failed":break
    let delay=min(backoff,deadline-clockMs())
    if delay>0:sleep(int(delay))
    backoff=if backoff<50:50'i64 else:100'i64
  fail("unit did not reach requested state: " & unit)

proc resetFailed(account:DesktopAccount; unit:string) =
  if activeState(account,unit)=="failed":
    discard unitCommand(account,@["reset-failed",unit])

proc requireSession(account:DesktopAccount) =
  account.assertSessionOpen()
  if activeState(account,Session)!="active":fail("desktop session is stopping")
  account.assertSessionOpen()

proc stopService(account:DesktopAccount) =
  discard unitCommand(account,@["stop",Record])
  waitState(account,Record,false)

proc queueTranscription(account:DesktopAccount):bool =
  if activeState(account,Session)!="active":return false
  resetFailed(account,Transcribe)
  if activeState(account,Session)!="active":return false
  account.assertSessionOpen()
  discard unitCommand(account,@["--no-block","start",Transcribe])
  true

proc notify(account:DesktopAccount; summary,body:string) =
  let response=runChild(@[Notify,"--app-name=Whisper","--urgency=low","--category=audio.whisper",
    "--",summary,body],audioEnvironment(account),3000,maximum=4096)
  if response.outcome!=childExited or response.status!=0:
    stderr.writeLine("Whisper notification unavailable")

proc finalize(account:DesktopAccount):bool =
  var lease=acquire(account,true)
  if lease<0:fail("cannot finalize while recording or transcription owns the WAV")
  defer:closeFd(lease)
  let recording=readRecording(account)
  muteSource(account,recording.sourceName)
  if recording.stem.len==0:return false
  let size=recordingSize(account,recording)
  if size<=44:
    clearRecording(account)
    return false
  if not completedWav(recording.wav):
    stderr.writeLine("incomplete Whisper capture retained: " & recording.stem)
    clearRecording(account)
    return false
  stderr.writeLine("stopped Whisper recording " & recording.stem)
  true

proc stopRecording(account:DesktopAccount):bool =
  try:stopService(account)
  except CatchableError:
    try:muteSource(account,readRecording(account).sourceName)
    except CatchableError:discard
    raise
  finalize(account)

proc startRecording(account:DesktopAccount) =
  let existing=readRecording(account)
  if running(activeState(account,Record)):
    if existing.stem.len==0 or recordingSize(account,existing)<0:
      fail("recording service lacks managed state")
    return
  var lease=acquire(account,true)
  if lease<0:fail("recording or transcription already in progress")
  defer:closeFd(lease)
  if existing.stem.len>0:
    if recordingSize(account,existing)>44:fail("completed recording pending transcription")
    muteSource(account,existing.sourceName)
    clearRecording(account)
  requireSession(account)
  let recording=reserveRecording(account)
  try:
    writeRecording(account,recording)
    closeFd(lease)
    resetFailed(account,Record)
    requireSession(account)
    discard unitCommand(account,@["start",Record])
    waitState(account,Record,true)
  except CatchableError:
    closeFd(lease)
    var stopped=false
    try:
      stopService(account)
      stopped=true
    except CatchableError:discard
    try:muteSource(account,readRecording(account).sourceName)
    except CatchableError:discard
    if stopped:
      var guard=acquire(account,true)
      if guard>=0:
        defer:closeFd(guard)
        try:
          let current=readRecording(account)
          let size=recordingSize(account,recording)
          if current.stem==recording.stem and size<=44:
            clearRecording(account)
            if size>=0:discard posix.unlink(recording.wav.cstring)
        except CatchableError:discard
    raise
  stderr.writeLine("started Whisper recording " & recording.stem)

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:
    return (if stateSelfTest() and audioSelfTest() and running("active") and
      running("deactivating") and not running("failed"):0 else:1)
  if args == @["--help"]:
    stderr.writeLine("usage: whisper-record-toggle [" & Actions.join("|") & "]")
    return 0
  if args.len>1:return 64
  let action=if args.len==0:"toggle" else:args[0]
  if action notin Actions:return 64
  discard umask(Mode(0o077))
  let account=discoverDesktopAccount()
  if getEnv("XDG_RUNTIME_DIR")!=account.runtime:fail("invalid recording runtime")
  case action
  of "server-enabled","server-ready","server-stopped","server":
    execInherited(@[Libexec & "whisper-record-server",action])
  of "record-worker":execInherited(@[Libexec & "whisper-record-timed"])
  of "transcribe":execInherited(@[Libexec & "whisper-record-transcribe"])
  else:discard
  var control=acquire(account,false)
  if control<0:
    if action in ["finalize-recording","mute-default-source"]:return 0
    fail("another Whisper control action is in progress")
  defer:closeFd(control)
  if action=="mute-default-source":
    var lease=acquire(account,true)
    if lease<0:return 0
    defer:closeFd(lease)
    if activeState(account,Record)!="active":
      audioCommand(account,@["set-mute","@DEFAULT_AUDIO_SOURCE@","1"])
    return 0
  var pending=false
  var message=""
  if action=="finalize-recording":
    if activeState(account,Record)=="active":return 0
    pending=finalize(account)
    if pending:message="Whisper recording finished"
  else:
    if running(activeState(account,Transcribe)):return 0
    if action=="stop" or (action=="toggle" and running(activeState(account,Record))):
      pending=stopRecording(account)
      message="Whisper recording disabled"
    elif action=="toggle" and readRecording(account).stem.len>0:
      pending=finalize(account)
      message="Whisper recording disabled"
    else:
      startRecording(account)
      message="Whisper recording enabled"
  # Keep enqueueing inside the same control transaction as finalization.
  # The worker waits for this lock before claiming the recording lease.
  let queued=pending and queueTranscription(account)
  closeFd(control)
  if message.len>0:notify(account,message,
    (if queued:"Transcription has been queued."
     elif pending:"Recording retained; transcription deferred."
     else:message & "."))
  0

try:quit(main())
except CatchableError as error:
  stderr.writeLine("whisper-record-toggle: " & error.msg)
  quit(1)
