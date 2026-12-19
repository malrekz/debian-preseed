## Short-lived native recording worker, directly owned by the user unit.
## signalfd drives graceful shutdown and child exit; the capture child
## inherits only its lifetime lease, not the controller's other descriptors.
import std/[os,posix]
import whisper_state,whisper_audio,native_session_account

const PwRecord="__INSTALLER_PATH_DIR_USR__/bin/pw-record"

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <sys/signalfd.h>
#include <sys/wait.h>
#include <unistd.h>
static int wr_signals(void) {
    struct sigaction action={0};
    action.sa_handler=SIG_DFL;
    if(sigemptyset(&action.sa_mask)||sigaction(SIGCHLD,&action,NULL))return -1;
    sigset_t set;
    if(sigemptyset(&set)||sigaddset(&set,SIGINT)||sigaddset(&set,SIGTERM)||
       sigaddset(&set,SIGHUP)||sigaddset(&set,SIGCHLD)||sigprocmask(SIG_BLOCK,&set,NULL))
        return -1;
    return signalfd(-1,&set,SFD_CLOEXEC|SFD_NONBLOCK);
}
/* 1=stop requested, 0=child/deadline wake, -1=transport failure. */
static int wr_poll(int fd,int timeout) {
    struct pollfd row={fd,POLLIN,0};
    int ready=poll(&row,1,timeout);
    if(ready<0)return errno==EINTR?0:-1;
    if(!ready)return 0;
    if(row.revents&(POLLERR|POLLNVAL|POLLHUP))return -1;
    struct signalfd_siginfo messages[8];
    ssize_t n=read(fd,messages,sizeof messages);
    if(n<0)return errno==EAGAIN||errno==EINTR?0:-1;
    if(n==0||n%(ssize_t)sizeof messages[0])return -1;
    for(size_t i=0;i<(size_t)n/sizeof messages[0];i++)
        if(messages[i].ssi_signo!=SIGCHLD)return 1;
    return 0;
}
static int wr_spawn(char **argv,char **env,int lease,int *pid) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    int rc,init=0;
    pid_t child;
    *pid=-1;
    if((rc=posix_spawn_file_actions_init(&actions)))return rc;
    if((rc=posix_spawnattr_init(&attr)))goto done;
    init=1;
    sigset_t empty,defaults;
    if(sigemptyset(&empty)||sigemptyset(&defaults)||sigaddset(&defaults,SIGINT)||
       sigaddset(&defaults,SIGTERM)||sigaddset(&defaults,SIGHUP)||
       sigaddset(&defaults,SIGCHLD)||sigaddset(&defaults,SIGPIPE)){rc=EINVAL;goto done;}
    if((rc=posix_spawnattr_setsigmask(&attr,&empty))||
       (rc=posix_spawnattr_setsigdefault(&attr,&defaults))||
       (rc=posix_spawnattr_setflags(&attr,POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF))||
       (rc=posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0))||
       (rc=posix_spawn_file_actions_adddup2(&actions,lease,3))||
       (rc=posix_spawn_file_actions_addclosefrom_np(&actions,4)))goto done;
    rc=posix_spawn(&child,argv[0],&actions,&attr,argv,env);
    if(!rc)*pid=child;
done:
    if(init)posix_spawnattr_destroy(&attr);
    posix_spawn_file_actions_destroy(&actions);
    return rc;
}
static int wr_wait(int pid,int *status) {
    int raw;
    pid_t rc=waitpid((pid_t)pid,&raw,WNOHANG);
    if(rc==0||(rc<0&&errno==EINTR))return 0;
    if(rc!=pid)return -1;
    *status=WIFEXITED(raw)?WEXITSTATUS(raw):WIFSIGNALED(raw)?128+WTERMSIG(raw):125;
    return 1;
}
""".}
proc signalFd():cint {.importc:"wr_signals",nodecl.}
proc pollSignals(fd,timeout:cint):cint {.importc:"wr_poll",nodecl.}
proc spawn(argv,environment:cstringArray; lease:cint; pid:ptr cint):cint
  {.importc:"wr_spawn",nodecl.}
proc reap(pid:cint; status:ptr cint):cint {.importc:"wr_wait",nodecl.}

proc stopRequested(fd:cint; timeout=0):bool =
  let status=pollSignals(fd,cint(timeout))
  if status<0:fail("recording signal channel failed")
  status==1

proc acceptedCapture(status:int; intentional,escalated,complete:bool):bool =
  not escalated and complete and (status==0 or (intentional and status==1))

proc superviseCapture(recording:Recording; lease,signals:cint; argv,environment:seq[string]) =
  let args=allocCStringArray(argv)
  defer:deallocCStringArray(args)
  let env=allocCStringArray(environment)
  defer:deallocCStringArray(env)
  var pid:cint
  if spawn(args,env,lease,addr pid)!=0 or pid<=1:fail("cannot start pw-record")
  var owned=true
  var status:cint
  defer:
    if owned:
      # PID belongs to this unreaped direct child only. On wait ownership
      # loss the unit cgroup, not a possibly reused PID, owns reconciliation.
      let checked=reap(pid,addr status)
      if checked==0:
        discard posix.kill(Pid(pid),SIGKILL)
        let deadline=clockMs()+2000
        while clockMs()<deadline:
          if reap(pid,addr status)!=0:break
          discard pollSignals(signals,20)
  var requested=false
  var sent=false
  var killed=false
  var deadline=clockMs()+15000
  while true:
    let waited=reap(pid,addr status)
    if waited<0:
      owned=false
      fail("recording child wait ownership lost")
    if waited>0:
      owned=false
      break
    let now=clockMs()
    if not sent and (requested or now>=deadline):
      if posix.kill(Pid(pid),SIGINT)!=0 and errno!=ESRCH:fail("cannot interrupt recorder")
      sent=true
      deadline=now+5000
    elif sent and now>=deadline:
      if killed:fail("recorder termination outcome unknown")
      if posix.kill(Pid(pid),SIGKILL)!=0 and errno!=ESRCH:fail("cannot terminate recorder")
      killed=true
      deadline=now+2000
    let remaining=deadline-clockMs()
    if remaining>0 and stopRequested(signals,int(remaining)):requested=true
  if not acceptedCapture(int(status),sent,killed,completedWav(recording.wav)):
    fail("recording failed or WAV incomplete; capture retained")

proc supervise(account:DesktopAccount; recording:Recording; lease,signals:cint) =
  superviseCapture(recording,lease,signals,@[PwRecord,"--target=" & recording.sourceName,
    "--rate=16000","--channels=1","--format=s16",recording.wav],audioEnvironment(account))

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:
    return (if stateSelfTest() and audioSelfTest() and
      acceptedCapture(1,true,false,true) and not acceptedCapture(1,false,false,true) and
      not acceptedCapture(1,true,true,true) and not acceptedCapture(0,true,false,false):0 else:1)
  if args.len!=0:return 64
  discard umask(Mode(0o077))
  let account=discoverDesktopAccount()
  if getEnv("XDG_RUNTIME_DIR")!=account.runtime:fail("invalid recording runtime")
  var signals=signalFd()
  if signals<0:fail("cannot initialize recording shutdown channel")
  defer:closeFd(signals)
  var control=acquire(account,false,10000)
  if control<0:fail("recording control lock busy")
  defer:closeFd(control)
  var recording=readRecording(account)
  if recording.stem.len==0:fail("recording state absent")
  var lease=acquire(account,true)
  if lease<0:fail("recording lifetime lock busy")
  defer:closeFd(lease)
  requireReservation(account,recording)
  closeFd(control)
  let deadline=clockMs()+10000
  var found:seq[Source]
  while clockMs()<deadline:
    if stopRequested(signals):return 0
    let remaining=deadline-clockMs()
    if remaining<=0:break
    found=sources(account,int(min(2000'i64,remaining)))
    if found.len>0:break
    if stopRequested(signals,500):return 0
  if stopRequested(signals):return 0
  if found.len==0:fail("no usable capture source")
  let selected=found[0]
  recording.sourceId=selected.id
  recording.sourceName=selected.name
  # Persist the selected stable node identity before any unmute. The unit's
  # ExecStopPost can recover it even if this process is killed.
  writeRecording(account,recording)
  audioCommand(account,@["set-default",selected.id])
  if stopRequested(signals):return 0
  try:
    audioCommand(account,@["set-mute",selected.id,"0"])
    if not stopRequested(signals):supervise(account,recording,lease,signals)
  finally:
    muteSource(account,selected.name)
  0

try:quit(main())
except CatchableError as error:
  stderr.writeLine("whisper-record-timed: " & error.msg)
  quit(1)
