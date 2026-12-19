## Native one-shot transcription owner. All retries are bounded and
## only unambiguous failures are retried. Persistent state survives a stop.
import std/[os,posix,strutils,tables,cpuinfo]
import ai_runtime_config,native_session_account,whisper_state,whisper_audio,whisper_artifacts,child_runner

const
  Systemctl="__INSTALLER_PATH_DIR_USR__/bin/systemctl"
  Curl="__INSTALLER_PATH_DIR_USR__/bin/curl"
  Notify="__INSTALLER_PATH_DIR_USR__/bin/notify-send"
  Whisper="whisper-server.service"
  Session="labwc-session.target"

{.emit: """
#include <signal.h>
static volatile sig_atomic_t wt_stopping=0;
static void wt_stop(int signal){(void)signal;wt_stopping=1;}
static int wt_install(void){
    struct sigaction action={0};
    action.sa_handler=wt_stop;
    if(sigemptyset(&action.sa_mask))return -1;
    return sigaction(SIGTERM,&action,NULL)||sigaction(SIGINT,&action,NULL)||
           sigaction(SIGHUP,&action,NULL)?-1:0;
}
static int wt_cancelled(void){return wt_stopping!=0;}
""".}
proc installSignals():cint {.importc:"wt_install",nodecl.}
proc cancelledRaw():cint {.importc:"wt_cancelled",nodecl.}
proc cancelled():bool=cancelledRaw()!=0

proc capture(account:DesktopAccount; args:seq[string]; timeout:int; maximum=65536):ChildResult =
  runChild(args,audioEnvironment(account),timeout,maximum=maximum,cancelled=cancelled,longRunning=timeout>60000 or maximum>4*1024*1024)

proc activeState(account:DesktopAccount; unit:string):string =
  let response=capture(account,@[Systemctl,"--user","--no-pager","show","--property=ActiveState","--value",unit],3000)
  if response.outcome!=childExited or response.status!=0:fail("cannot query unit state")
  result=response.output.strip()
  if result notin ["active","activating","inactive","deactivating","failed","reloading","refreshing","maintenance"]:
    fail("invalid systemd unit state")

proc active(account:DesktopAccount; unit:string):bool = activeState(account,unit)=="active"

proc ensureServer(account:DesktopAccount; timeout:int):bool =
  let state=activeState(account,Whisper)
  if state=="active":return true
  if state=="deactivating" or not active(account,Session) or timeout<=0:return false
  let response=capture(account,@[Systemctl,"--user","--no-pager","start",Whisper],min(timeout,125000))
  response.outcome==childExited and response.status==0 and active(account,Whisper)

proc acceleratorError(response:ChildResult):bool =
  if response.outcome!=childExited or response.status notin 1..123:return false
  let errors=response.errors.toLowerAscii()
  "cuda error" in errors or "failed to initialize cuda" in errors or "no kernel image" in errors or
    ("cuda" in errors and ("out of memory" in errors or "not supported" in errors))

proc remaining(deadline:int64):int =
  let value=deadline-clockMs()
  if value<=0 or cancelled():fail("Whisper transcription deadline or cancellation")
  int(value)

proc infer(account:DesktopAccount; config:Table[string,string]; wav,temporary:string):string =
  let deadline=clockMs()+1700000
  if config["WHISPER_PERSISTENT_MEM"]=="1":
    result=temporary
    let url="http://127.0.0.1:" & $decimal(config["WHISPER_SERVER_PORT"],1024,65535) & "/inference"
    let quoted=wav.replace("\\","\\\\").replace("\"","\\\"")
    for attempt in 0..<2:
      if not ensureServer(account,remaining(deadline)):fail("Whisper server deferred or unavailable")
      let seconds=(remaining(deadline)-2000) div 1000
      if seconds<=0:fail("Whisper inference deadline exhausted")
      let response=capture(account,@[Curl,"--disable","--fail","--silent","--show-error",
        "--noproxy","*","--proto","=http","--connect-timeout","10","--max-time",$seconds,
        "--request","POST","--form","file=@\"" & quoted & "\";type=audio/wav",
        "--form","response_format=json","--output",result,url],(seconds+1)*1000)
      if response.outcome==childExited and response.status==0:return
      # Curl 7 means no connection was established. Never repeat an
      # ambiguous POST or consume the remaining deadline in a second start.
      if attempt!=0 or response.outcome!=childExited or response.status!=7 or remaining(deadline)<130000:break
    fail("Whisper server inference failed; recording retained")
  result=temporary & ".json"
  let threads=if config["WHISPER_RUNTIME_THREADS"]=="auto":max(1,min(countProcessors(),256))
    else:decimal(config["WHISPER_RUNTIME_THREADS"],1,256)
  let command= @[config["WHISPER_CLI"],"--model",config["WHISPER_MODEL"],"--file",wav,
    "--threads",$threads,"--output-json","--no-timestamps","--output-file",temporary]
  var response=capture(account,command,remaining(deadline),maximum=TranscriptLimit)
  if acceleratorError(response):
    if fileExists(result) or symlinkExists(result):
      if posix.unlink(result.cstring)!=0:raiseOSError(osLastError())
    stderr.writeLine("Whisper accelerator failed; retrying on CPU within original deadline")
    response=capture(account,command & @["--no-gpu"],remaining(deadline),maximum=TranscriptLimit)
  if response.outcome!=childExited or response.status!=0:fail("Whisper CLI inference failed; recording retained")

proc notify(account:DesktopAccount) =
  let response=runChild(@[Notify,"--app-name=Whisper","--urgency=low","--category=audio.whisper",
    "--","Whisper transcription completed","The transcription has been saved and delivered to your task lists."],
    audioEnvironment(account),3000,maximum=4096)
  if response.outcome!=childExited or response.status!=0:
    stderr.writeLine("Whisper notification unavailable")

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:
    return (if configSelfTest() and stateSelfTest() and audioSelfTest() and artifactsSelfTest() and
      acceleratorError(ChildResult(outcome:childExited,status:1,errors:"CUDA error")) and
      not acceleratorError(ChildResult(outcome:childUnknown,status:1,errors:"CUDA error")) and
      not acceleratorError(ChildResult(outcome:childExited,status:137,errors:"CUDA error")):0 else:1)
  if args.len!=0:return 64
  discard umask(Mode(0o077))
  if installSignals()!=0:fail("cannot initialize transcription cancellation")
  let account=discoverDesktopAccount()
  if getEnv("XDG_RUNTIME_DIR")!=account.runtime:fail("invalid transcription runtime")
  # A no-block systemd start can dispatch before its controller releases
  # the control lock. Wait briefly, then acquire the lifetime lease in
  # the same order as the recording worker and other control operations.
  var control=acquire(account,false,5000)
  if control<0:fail("recording state busy")
  defer:closeFd(control)
  var lease=acquire(account,true)
  if lease<0:fail("recording or transcription busy")
  defer:closeFd(lease)
  let recording=readRecording(account)
  if recording.stem.len==0:return 0
  discard recordingSize(account,recording)
  closeFd(control)
  let directory=transcriptDirectory(account)
  let published=directory & "/" & recording.stem & ".json"
  var text:string
  if fileExists(published) or symlinkExists(published):
    text=transcriptText(readArtifact(published,TranscriptLimit))
  else:
    if not completedWav(recording.wav):fail("incomplete WAV retained for inspection")
    let temporary=newTemporary(account.runtime,".whisper-transcript")
    defer:
      for path in [temporary,temporary & ".json"]:
        if fileExists(path) or symlinkExists(path):
          if posix.unlink(path.cstring)!=0:stderr.writeLine("cannot remove transient transcription output")
    let generated=infer(account,whisperConfig(),recording.wav,temporary)
    text=transcriptText(readArtifact(generated,TranscriptLimit))
    if cancelled():fail("transcription interrupted; recording retained")
    storeTranscript(account,recording.stem,text)
  if cancelled():fail("transcription interrupted; recording retained")
  appendSleek(account,recording.stem,text)
  appendAgenda(account,recording.stem,text)
  control=acquire(account,false)
  if control<0:fail("recording state busy; delivery will be retried")
  let current=readRecording(account)
  if current.stem!=recording.stem or current.wav!=recording.wav:fail("recording state changed during transcription")
  clearRecording(account)
  closeFd(control)
  try:
    pruneArtifacts(account.home & "/Music/Whisper/audio","wav")
    pruneArtifacts(directory,"json")
  except CatchableError:stderr.writeLine("Whisper artifact pruning deferred")
  closeFd(lease)
  notify(account)
  stderr.writeLine("transcribed Whisper recording " & recording.stem)
  0

try:quit(main())
except CatchableError as error:
  stderr.writeLine("whisper-record-transcribe: " & error.msg)
  quit(1)
