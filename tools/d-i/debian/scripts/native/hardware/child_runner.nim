## Fixed-caller child transport. No shell, PATH lookup, ambient environment,
## or descriptor inheritance beyond standard streams. A timed-out/malformed
## privileged operation has unknown outcome even after the child is reaped.
import std/[monotimes,posix]

type
  ChildOutcome* = enum childExited, childNotStarted, childUnknown
  ChildResult* = object
    outcome*:ChildOutcome
    status*:int
    output*,errors*:string
  Pump* = proc() {.closure.}
  Cancelled* = proc():bool {.closure.}

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <sys/socket.h>
#include <sys/wait.h>
#include <unistd.h>
static void ht_drop(int fd) { if (fd>=0) close(fd); }
/* Standard descriptors may be closed by a caller. Keep the pipe ends above
   them so addopen/dup2 cannot overwrite a later spawn action's source. */
static int ht_child_pipe(int fds[2]) {
    if (pipe2(fds,O_CLOEXEC)) return -1;
    for (int i=0;i<2;i++) {
        if (fds[i]>=3) continue;
        int next=fcntl(fds[i],F_DUPFD_CLOEXEC,3);
        if (next<0) return -1; /* caller owns and closes both ends */
        close(fds[i]);
        fds[i]=next;
    }
    return fcntl(fds[0],F_SETFL,O_NONBLOCK);
}
static int ht_child_input(int fds[2]) {
    if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,fds)) return -1;
    for (int i=0;i<2;i++) {
        if (fds[i]>=3) continue;
        int next=fcntl(fds[i],F_DUPFD_CLOEXEC,3);
        if (next<0) return -1;
        close(fds[i]); fds[i]=next;
    }
    return fcntl(fds[0],F_SETFL,O_NONBLOCK);
}
/* Every caller owns waitpid for its direct children. Reject auto-reaping
   or a competing SIGCHLD handler before dispatching any mutation. */
static inline int ht_child_owns_wait(void) {
    struct sigaction action;
    return !sigaction(SIGCHLD,NULL,&action) && action.sa_handler==SIG_DFL &&
           !(action.sa_flags&SA_NOCLDWAIT);
}
static int ht_child_spawn(char **argv,char **env,int *pid,int *out,int *err,int *pin,
                          int with_input,int *writer) {
    int a[2]={-1,-1},b[2]={-1,-1},in[2]={-1,-1},files=0,attrs=0,rc=EIO;
    int reservation=-1;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attr;
    pid_t child;
    *pid=*out=*err=*pin=*writer=-1;
    if (!ht_child_owns_wait()) return ECHILD;
    if (ht_child_pipe(a) || ht_child_pipe(b) || (with_input && ht_child_input(in))) { rc=errno;goto done; }
    if ((rc=posix_spawn_file_actions_init(&actions))) goto done;
    files=1;
    if ((rc=posix_spawnattr_init(&attr))) goto done;
    attrs=1;
    sigset_t empty,defaults;
    if (sigemptyset(&empty) || sigemptyset(&defaults) ||
        sigaddset(&defaults,SIGINT) || sigaddset(&defaults,SIGTERM) ||
        sigaddset(&defaults,SIGHUP) || sigaddset(&defaults,SIGPIPE) ||
        sigaddset(&defaults,SIGCHLD)) { rc=EINVAL; goto done; }
    if ((rc=posix_spawnattr_setsigmask(&attr,&empty)) ||
        (rc=posix_spawnattr_setsigdefault(&attr,&defaults)) ||
        (rc=posix_spawnattr_setflags(&attr,POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF)) ||
        (rc=(with_input ? posix_spawn_file_actions_adddup2(&actions,in[1],0) :
                              posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0))) ||
        (rc=posix_spawn_file_actions_adddup2(&actions,a[1],1)) ||
        (rc=posix_spawn_file_actions_adddup2(&actions,b[1],2)) ||
        (rc=posix_spawn_file_actions_addchdir_np(&actions,"/")) ||
        (rc=posix_spawn_file_actions_addclosefrom_np(&actions,3))) goto done;
    /* Refuse before dispatch when pidfds are unavailable or the descriptor
       table is full. Reserve the child's monitor slot until spawn completes. */
    do { reservation=(int)syscall(SYS_pidfd_open,getpid(),0); }
    while (reservation<0 && errno==EINTR);
    if (reservation<0) { rc=errno; goto done; }
    rc=posix_spawn(&child,argv[0],&actions,&attr,argv,env);
    close(reservation); reservation=-1;
    if (!rc) {
        *pid=child; *out=a[0]; a[0]=-1; *err=b[0]; b[0]=-1;
        do { *pin=(int)syscall(SYS_pidfd_open,child,0); }
        while (*pin<0 && errno==EINTR);
        /* Prove this descriptor refers to our waitable direct child, not
           an unrelated process after unexpected loss of wait ownership.
           WNOWAIT preserves the exit status for the existing reap path. */
        if (*pin>=0) {
            siginfo_t info={0};
            int observed;
            do { observed=waitid(P_PIDFD,(id_t)*pin,&info,WEXITED|WNOHANG|WNOWAIT); }
            while (observed<0 && errno==EINTR);
            if (observed<0) { close(*pin); *pin=-1; }
        }
        *writer=in[0]; in[0]=-1;
    }
done:
    ht_drop(reservation);
    if (attrs) posix_spawnattr_destroy(&attr);
    if (files) posix_spawn_file_actions_destroy(&actions);
    ht_drop(a[0]);ht_drop(a[1]);ht_drop(b[0]);ht_drop(b[1]);ht_drop(in[0]);ht_drop(in[1]);
    return rc;
}
/* A short write or full socket never blocks the owner or its output drains.
   MSG_NOSIGNAL confines a closed evaluator input to an ordinary error. */
static int ht_child_feed(int fd,const char *data,size_t size) {
    ssize_t n=send(fd,data,size,MSG_NOSIGNAL);
    if (n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK)) return 0;
    return n>0 ? (int)n : -1;
}
static int ht_child_poll(int out,int err,int pin,int writer,int timeout) {
    struct pollfd rows[4]={{out,POLLIN,0},{err,POLLIN,0},{pin,POLLIN,0},{writer,POLLOUT,0}};
    int rc=poll(rows,4,timeout);
    if (rc<0) return errno==EINTR?0:-1;
    int mask=0;
    for (int i=0;i<4;i++) {
        if (rows[i].revents & POLLNVAL) return -1;
        if (rows[i].revents) mask|=1<<i;
    }
    return mask;
}
/* The renderer needs a real cancellation event, not periodic polling.
   Keep the existing short-command transport's poll contract unchanged. */
static inline int ht_ready_poll(int out,int err,int pin,int writer,int cancel,int timeout) {
    struct pollfd rows[5]={{out,POLLIN,0},{err,POLLIN,0},{pin,POLLIN,0},
                          {writer,POLLOUT,0},{cancel,POLLIN,0}};
    int rc=poll(rows,5,timeout);
    if (rc<0) return errno==EINTR?0:-1;
    int mask=0;
    for (int i=0;i<5;i++) {
        if (rows[i].revents & POLLNVAL) return -1;
        if (rows[i].revents) mask|=1<<i;
    }
    return mask;
}
static int ht_child_reap(int pid,int *status) {
    int raw;
    pid_t rc=waitpid((pid_t)pid,&raw,WNOHANG);
    if (rc==0 || (rc<0 && errno==EINTR)) return 0;
    if (rc!=pid) return -1;
    *status=WIFEXITED(raw)?WEXITSTATUS(raw):WIFSIGNALED(raw)?128+WTERMSIG(raw):125;
    return 1;
}
static int ht_child_signal(int pin,int signal) {
    /* Only the validated pidfd can prove identity after an unexpected
       loss of wait ownership. Never signal a numeric PID. */
    if (pin<0) { errno=ESRCH; return -1; }
    return (int)syscall(SYS_pidfd_send_signal,pin,signal,NULL,0);
}
""".}
proc spawn(argv,env:cstringArray; pid,outfd,errfd,pin:ptr cint;
           withInput:cint; writer:ptr cint):cint {.importc:"ht_child_spawn",nodecl.}
proc feed(fd:cint; data:pointer; size:csize_t):cint {.importc:"ht_child_feed",nodecl.}
proc pollChild(outfd,errfd,pin,writer,timeout:cint):cint {.importc:"ht_child_poll",nodecl.}
proc childOwnsWait():cint {.importc:"ht_child_owns_wait",nodecl.}
proc pollReady(outfd,errfd,pin,writer,cancelFd,timeout:cint):cint {.importc:"ht_ready_poll",nodecl.}
proc reap(pid:cint; status:ptr cint):cint {.importc:"ht_child_reap",nodecl.}
proc signalChild(pin,signal:cint):cint {.importc:"ht_child_signal",nodecl.}

proc nowMs():int64 = getMonoTime().ticks div 1_000_000

proc closeFd(fd:var cint) =
  if fd>=0:
    discard posix.close(fd)
    fd= -1

proc drain(fd:var cint; data:var string; maximum:int):bool =
  if fd<0: return true
  var buffer:array[16384,char]
  # A continuously writing child must not starve deadlines or the broker.
  var attempts=4
  while attempts>0:
    dec attempts
    let n=posix.read(fd,addr buffer[0],min(buffer.len,maximum+1-data.len))
    if n<0:
      if errno==EINTR: continue
      if errno in [EAGAIN,EWOULDBLOCK]: return true
      return false
    if n==0:
      fd.closeFd()
      return true
    let previous=data.len
    data.setLen(previous+n)
    copyMem(addr data[previous],addr buffer[0],n)
    if data.len>maximum: return false
  true

proc runChild*(argv,environment:seq[string]; timeoutMs:int; maximum=4*1024*1024;
               pump:Pump=nil; cancelled:Cancelled=nil; longRunning=false; modelDownload=false;
               input=""; cleanupMs=2000):ChildResult =
  result=ChildResult(outcome:childNotStarted,status:125)
  # Explicitly opted-in service inference and model publication have separate
  # deadlines. Existing short-command clients retain their original bounds.
  let timeoutLimit=if modelDownload:14400000 elif longRunning:1800000 else:60000
  let outputLimit=if longRunning:8*1024*1024 else:4*1024*1024
  let errorLimit=if longRunning:maximum else:65536
  if argv.len notin 1..128 or argv[0].len==0 or argv[0][0]!='/' or
      timeoutMs notin 1..timeoutLimit or maximum notin 0..outputLimit or
      environment.len notin 1..32 or input.len>65544 or cleanupMs notin 40..2000: return
  for arg in argv:
    if arg.len>8192 or '\0' in arg: return
  for entry in environment:
    if entry.len>8192 or '\0' in entry or '=' notin entry: return
  if cancelled!=nil and cancelled(): return
  let args=allocCStringArray(argv)
  defer: deallocCStringArray(args)
  let env=allocCStringArray(environment)
  defer: deallocCStringArray(env)
  var pid,outfd,errfd,pin,writer:cint= -1
  if spawn(args,env,addr pid,addr outfd,addr errfd,addr pin,
           cint(input.len>0),addr writer)!=0: return
  var offset=0
  result.outcome=childUnknown
  var reaped=false
  var cleanupDeadline=0'i64
  var status:cint
  defer:
    outfd.closeFd();errfd.closeFd();writer.closeFd()
    if not reaped:
      discard signalChild(pin,SIGKILL)
      let endAt=if cleanupDeadline>0: cleanupDeadline else: nowMs()+int64(cleanupMs)
      while nowMs()<endAt:
        let r=reap(pid,addr status)
        if r!=0: break
        let remaining=max(0'i64,endAt-nowMs())
        let interval=if pin>=0: remaining else: min(20'i64,remaining)
        if pollChild(-1,-1,pin,-1,cint(interval))<0: break
    pin.closeFd()
  # A successfully dispatched child without a pidfd remains an unknown
  # outcome. The owning service cgroup must reconcile before another mutation.
  if pin<0: return
  let expires=nowMs()+int64(timeoutMs)
  try:
    while true:
      if pump!=nil: pump()
      if (cancelled!=nil and cancelled()) or nowMs()>=expires: break
      if not drain(outfd,result.output,maximum) or not drain(errfd,result.errors,errorLimit): break
      if writer>=0:
        let n=feed(writer,unsafeAddr input[offset],csize_t(input.len-offset))
        if n<0: break
        offset+=int(n)
        if offset==input.len: writer.closeFd()
      if not reaped:
        let r=reap(pid,addr status)
        if r<0:
          # Ownership is unproven; preserve childUnknown and never signal by PID.
          break
        if r>0:
          reaped=true
          pin.closeFd()
      if reaped and writer>=0: break
      if reaped and outfd<0 and errfd<0:
        result.outcome=childExited
        result.status=int(status)
        return
      let remaining=expires-nowMs()
      if remaining<=0: break
      # After reaping, pipe readiness still wakes us. Do not poll every
      # 50 ms unless a caller actually needs cooperative callbacks.
      let interval=if pump!=nil or cancelled!=nil: min(remaining,50'i64) else: remaining
      if pollChild(outfd,errfd,pin,writer,cint(interval))<0: break
  except CatchableError: discard
  # The outcome of a dispatched operation is unknown. Give a confined worker
  # a bounded opportunity to journal/rollback on TERM, then reap it.
  outfd.closeFd();errfd.closeFd();writer.closeFd()
  if not reaped:
    discard signalChild(pin,SIGTERM)
    cleanupDeadline=nowMs()+int64(cleanupMs)
    let expires=cleanupDeadline-int64(cleanupMs div 2)
    while nowMs()<expires:
      let r=reap(pid,addr status)
      if r>0:
        reaped=true
        break
      if r<0: break
      # A validated pidfd wakes immediately when the direct child exits.
      if pollChild(-1,-1,pin,-1,cint(max(0'i64,expires-nowMs())))<0: break


type
  ReadyCallback* = proc(alive: Cancelled) {.closure.}
  ReadyResult* = object
    status*: int
    acknowledged*, cancelled*, cleanupProven*: bool
    failure*: string

proc runReadyChild*(argv,environment:seq[string]; input:string;
                    deadlineMs:int64; cancelFd:cint; onReady:ReadyCallback):ReadyResult =
  ## Fixed one-byte readiness protocol for an owned foreground renderer.
  ## The caller owns a blocked-signal signalfd and an absolute monotonic
  ## deadline. No periodic wakeups after readiness; no arbitrary commands
  ## are derived from child output. The callback may issue bounded commands.
  result.status=1
  let started=nowMs()
  if cancelFd<0 or childOwnsWait()!=1 or deadlineMs<=0 or
      deadlineMs-started>36000000 or onReady==nil or argv.len notin 1..16 or argv[0].len==0 or argv[0][0]!='/' or
      environment.len notin 1..32 or input.len notin 1..65536:
    result.cleanupProven=true
    return
  for arg in argv:
    if arg.len>8192 or '\0' in arg:
      result.cleanupProven=true
      return
  for entry in environment:
    if entry.len>8192 or '\0' in entry or '=' notin entry:
      result.cleanupProven=true
      return
  let pending=pollReady(-1,-1,-1,-1,cancelFd,0)
  if pending<0:
    result.cleanupProven=true
    return
  if pending!=0 or deadlineMs<=started:
    result.cancelled=pending!=0
    result.cleanupProven=true
    result.status=0
    return
  let args=allocCStringArray(argv)
  defer: deallocCStringArray(args)
  let env=allocCStringArray(environment)
  defer: deallocCStringArray(env)
  var pid,outfd,errfd,pin,writer:cint= -1
  if spawn(args,env,addr pid,addr outfd,addr errfd,addr pin,1,addr writer)!=0:
    result.cleanupProven=true
    return
  var reaped=false
  var status:cint
  var offset=0
  var output,errors:string
  let readyDeadline=min(deadlineMs,started+8000)
  let finalDeadline=deadlineMs+1000
  let alive: Cancelled = proc():bool =
    pin>=0 and pollReady(-1,-1,pin,-1,cancelFd,0)==0 and nowMs()<deadlineMs
  defer:
    outfd.closeFd();errfd.closeFd();writer.closeFd()
    if not reaped:
      # SIGCHLD is owned exclusively by the caller. Never signal a
      # numeric PID after losing wait ownership.
      for number in [SIGTERM,SIGKILL]:
        let existing=reap(pid,addr status)
        if existing>0:
          reaped=true
          break
        if existing<0: break
        if pin<0:
          # No pidfd is an uncertain dispatch; systemd owns final cleanup.
          break
        discard signalChild(pin,number)
        let until=nowMs()+1000
        while nowMs()<until:
          let observed=reap(pid,addr status)
          if observed>0:
            reaped=true
            break
          if observed<0: break
          if pollReady(-1,-1,pin,-1,-1,cint(max(0'i64,until-nowMs())))<0: break
        if reaped: break
    pin.closeFd()
    result.cleanupProven=reaped
    if not reaped: result.status=3
  if pin<0: return
  while true:
    let pending=pollReady(-1,-1,-1,-1,cancelFd,0)
    if pending<0: return
    if pending!=0:
      result.cancelled=true
      result.status=0
      return
    if not drain(outfd,output,1) or not drain(errfd,errors,65536): return
    if output.len!=0 and output!="R": return
    if writer>=0:
      let count=feed(writer,unsafeAddr input[offset],csize_t(input.len-offset))
      if count<0: return
      offset+=int(count)
      if offset==input.len: writer.closeFd()
    let observed=reap(pid,addr status)
    if observed<0: return
    if observed>0:
      reaped=true
      # Reap can race the last pipe write. Admit the complete final streams,
      # not only the prefix observed before waitpid returned.
      if not drain(outfd,output,1) or not drain(errfd,errors,65536) or
          outfd>=0 or errfd>=0 or writer>=0 or (output.len!=0 and output!="R"):
        return
      result.status=int(status)
      if result.status==0 and not result.acknowledged and nowMs()<deadlineMs: result.status=1
      return
    if not result.acknowledged and output=="R":
      if writer>=0 or not alive(): return
      result.acknowledged=true
      try: onReady(alive)
      except CatchableError as e:
        # Return the callback failure together with cleanup evidence. Do not
        # misreport a possibly dispatched app mutation as a clean cancellation.
        result.failure=e.msg
        return
    if nowMs()>=deadlineMs and not result.acknowledged:
      # A very short break can expire before the first full-output frame.
      # No application or marker publication has been authorized.
      result.status=0
      return
    let until=if result.acknowledged: finalDeadline else: readyDeadline
    let remaining=until-nowMs()
    if remaining<=0: return
    if pollReady(outfd,errfd,pin,writer,cancelFd,cint(remaining))<0: return
