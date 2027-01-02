# Two independently compiled capture entrypoints. No socket/command selector
# can switch the ChatGPT domain into the generic capture domain. The existing
# diagnostic-only helpers own the optional authorized JSONL capture protocol.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native application capture target".}
import std/[monotimes, os, posix, strutils]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stddef.h>
#include <stdio.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/time.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
static sigset_t capture_signals, capture_previous;

static int capture_initialize(void) {
    if (getuid() == 0 || getuid() != geteuid()) return -1;
    if (close_range(3,~0U,0)) return -1;
    /* Preserve stdin when present. Never emit application or interpreter
       diagnostics into inherited journal streams. */
    int fd = open("/dev/null",O_RDWR|O_CLOEXEC);
    if (fd < 0) return -1;
    for (int i=0;i<3;i++) {
        if (i == 0 && fcntl(0,F_GETFD) >= 0 && fd != 0) continue;
        if (fd == i) {
            if (fcntl(i,F_SETFD,0)) goto fail;
        } else if (dup2(fd,i) < 0) goto fail;
    }
    if (fd >= 3) close(fd);
    return 0;
fail:
    if (fd >= 3) close(fd);
    return -1;
}
static int capture_signalfd(int chat) {
    const int signals[] = {SIGCHLD,SIGHUP,SIGINT,SIGTERM,SIGPIPE,SIGUSR1,SIGUSR2};
    sigemptyset(&capture_signals);
    for (unsigned i=0;i<(chat?5U:7U);i++)
        sigaddset(&capture_signals,signals[i]);
    if (sigprocmask(SIG_BLOCK,&capture_signals,&capture_previous)) return -1;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    for (unsigned i=0;i<(chat?5U:7U);i++)
        if (sigaction(signals[i],&action,NULL)) return -1;
    return signalfd(-1,&capture_signals,SFD_NONBLOCK|SFD_CLOEXEC);
}
static int capture_next(int fd) {
    struct signalfd_siginfo info;
    ssize_t n=read(fd,&info,sizeof info);
    if (n==sizeof info) return (int)info.ssi_signo;
    if (n<0 && (errno==EAGAIN || errno==EINTR)) return 0;
    return -1;
}
static int capture_spawn(char *const argv[], int chat, int *out, pid_t *pid) {
    int p[2][2]={{-1,-1},{-1,-1}};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int a=0,b=0,rc=0;
    for (int i=0;i<2;i++) {
        if (pipe2(p[i],O_CLOEXEC)) { rc=errno; goto done; }
        int f=fcntl(p[i][0],F_GETFL);
        if (f<0 || fcntl(p[i][0],F_SETFL,f|O_NONBLOCK)) { rc=errno; goto done; }
    }
    if ((rc=posix_spawn_file_actions_init(&actions))) goto done;
    a=1;
    if ((rc=posix_spawnattr_init(&attrs))) goto done;
    b=1;
    sigset_t child=capture_previous;
    const int signals[]={SIGCHLD,SIGHUP,SIGINT,SIGTERM,SIGPIPE,SIGUSR1,SIGUSR2};
    for (unsigned i=0;i<(chat?5U:7U);i++) sigdelset(&child,signals[i]);
    short flags=POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF;
    /* The former setsid(1) handoff is a session flag on the same child,
       without another package process or a process-group cleanup sweep. */
    if (chat) flags|=POSIX_SPAWN_SETSID;
    if ((rc=posix_spawnattr_setsigmask(&attrs,&child)) ||
        (rc=posix_spawnattr_setsigdefault(&attrs,&capture_signals)) ||
        (rc=posix_spawnattr_setflags(&attrs,flags))) goto done;
    if (chat && (rc=posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0))) goto done;
    if ((rc=posix_spawn_file_actions_adddup2(&actions,p[0][1],1)) ||
        (rc=posix_spawn_file_actions_adddup2(&actions,p[1][1],2)) ||
        (rc=posix_spawn_file_actions_addclosefrom_np(&actions,3))) goto done;
    rc=posix_spawn(pid,argv[0],&actions,&attrs,argv,environ);
done:
    if (b) posix_spawnattr_destroy(&attrs);
    if (a) posix_spawn_file_actions_destroy(&actions);
    for (int i=0;i<2;i++) {
        if (p[i][1]>=0) close(p[i][1]);
        if (!rc) out[i]=p[i][0];
        else if (p[i][0]>=0) close(p[i][0]);
    }
    return rc;
}
static int capture_reap(pid_t pid, int *status) {
    pid_t rc=-1;
    for (unsigned i=0;i<64;i++) {
        rc=waitpid(pid,status,WNOHANG);
        if (rc>=0 || errno!=EINTR) break;
    }
    return rc==pid?1:rc==0?0:-1;
}
static void capture_wait_exit(pid_t pid, int timeout_ms) {
    if (timeout_ms <= 0) return;
    if (pid > 0) {
        int pfd = (int)syscall(SYS_pidfd_open, pid, 0);
        if (pfd >= 0) {
            struct pollfd pf = {pfd, POLLIN, 0};
            int prc = poll(&pf, 1, timeout_ms);
            close(pfd);
            if (prc >= 0 || errno == EINTR) return;
        } else if (errno == ESRCH) {
            return;
        }
    }
    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    int sfd = signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK);
    if (sfd >= 0) {
        struct pollfd pf = {sfd, POLLIN, 0};
        int prc = poll(&pf, 1, timeout_ms);
        if (prc > 0 && (pf.revents & POLLIN)) {
            struct signalfd_siginfo info;
            while (read(sfd, &info, sizeof info) == (ssize_t)sizeof info) {}
        }
        close(sfd);
        if (prc >= 0 || errno == EINTR) return;
    }
    struct timespec ts = {timeout_ms / 1000, (long)(timeout_ms % 1000) * 1000000L};
    (void)sigtimedwait(&chld, NULL, &ts);
}
static int capture_status(int status) {
    return WIFEXITED(status)?WEXITSTATUS(status):
           WIFSIGNALED(status)?-WTERMSIG(status):255;
}
static void capture_reraise(int number) {
    struct sigaction action={0};
    action.sa_handler=SIG_DFL;
    sigemptyset(&action.sa_mask);
    sigaction(number,&action,NULL);
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask,number);
    sigprocmask(SIG_UNBLOCK,&mask,NULL);
    raise(number);
}
static int capture_poll(int signal_fd,int stdout_fd,int stderr_fd,int timeout) {
    struct pollfd fds[3]={{signal_fd,POLLIN,0},{stdout_fd,POLLIN,0},{stderr_fd,POLLIN,0}};
    int rc=poll(fds,3,timeout);
    if (rc<0) return errno==EINTR?0:-1;
    if ((fds[0].revents&(POLLERR|POLLHUP|POLLNVAL)) ||
        ((fds[1].revents|fds[2].revents)&(POLLERR|POLLNVAL))) return -1;
    return (fds[0].revents?1:0)|(fds[1].revents?2:0)|(fds[2].revents?4:0);
}
static int capture_transport(int chat) {
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC|(chat?SOCK_NONBLOCK:0),0);
    if (fd<0) return -1;
    if (!chat) {
        struct timeval tv={0,50000};
        if (setsockopt(fd,SOL_SOCKET,SO_SNDTIMEO,&tv,sizeof tv)) {
            close(fd); return -1;
        }
    }
    return fd;
}
static int capture_packet(int fd,const char *path,const char *tag,int priority,
                          const char *message,int chat) {
    if (fd<0) return -1;
    struct sockaddr_un address={0};
    address.sun_family=AF_UNIX;
    size_t length=strlen(path);
    if (!length || length>=sizeof address.sun_path) return -1;
    memcpy(address.sun_path,path,length+1);
    static const char *months[]={"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    time_t now=time(NULL);
    struct tm tm;
    if (!localtime_r(&now,&tm) || tm.tm_mon<0 || tm.tm_mon>11) return -1;
    char packet[2048];
    int n=snprintf(packet,sizeof packet,"<%d>%s %2d %02d:%02d:%02d %s[%ld]: %s%s",
        priority,months[tm.tm_mon],tm.tm_mday,tm.tm_hour,tm.tm_min,tm.tm_sec,
        tag,(long)getpid(),message,chat?"\n":"");
    /* ChatGPT's existing wire format ends with LF/NUL, generic does not. */
    if (n<0 || (size_t)n>=sizeof packet) return -1;
    size_t size=(size_t)n+(chat?1:0);
    return sendto(fd,packet,size,MSG_NOSIGNAL,
        (struct sockaddr *)&address,(socklen_t)(offsetof(struct sockaddr_un,sun_path)+length+1))==(ssize_t)size?0:-1;
}
""".}
proc initialize(): cint {.importc: "capture_initialize", nodecl.}
proc signalFd(chat: cint): cint {.importc: "capture_signalfd", nodecl.}
proc nextSignal(fd: cint): cint {.importc: "capture_next", nodecl.}
proc spawn(argv: cstringArray, chat: cint, output: ptr cint, pid: ptr Pid): cint {.importc: "capture_spawn", nodecl.}
proc reap(pid: Pid, status: ptr cint): cint {.importc: "capture_reap", nodecl.}
proc waitExitFallback(pid: Pid, timeout: cint) {.importc: "capture_wait_exit", nodecl.}
proc exitStatus(status: cint): cint {.importc: "capture_status", nodecl.}
proc reraise(number: cint) {.importc: "capture_reraise", nodecl.}
proc events(sigfd, output, errors, timeout: cint): cint {.importc: "capture_poll", nodecl.}
proc transport(chat: cint): cint {.importc: "capture_transport", nodecl.}
proc packet(fd: cint, path, tag: cstring, priority: cint, message: cstring, chat: cint): cint {.importc: "capture_packet", nodecl.}

when defined(chatgptCapture):
  const
    chat = 1.cint
    sink = "__INSTALLER_LOG_CHATGPT_SOCKET__"
    diagnostic = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-chatgpt-log-runner-diagnostic"
    executable = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
    grace = 5000'i64
    lineLimit = 1800
    badArgument = 70
    failure = 70
    unknown = 70
else:
  const
    chat = 0.cint
    sink = "__INSTALLER_LOG_APPS_SOCKET__"
    diagnostic = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/rsyslog-app-run-diagnostic"
    grace = 15000'i64
    lineLimit = 8192
    badArgument = 2
    failure = 1
    unknown = 3

const never = high(int64)
type Capture = object
  pid: Pid
  status: cint
  output: array[2, cint]
  frames: array[2, seq[byte]]
  sigfd, logfd: cint
  identifier: string
  stopping, drainUntil, killUntil, retryAt: int64
  ownershipLost, completed: bool

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000
proc waitMs(deadline: int64): cint =
  if deadline == never: -1.cint
  else: cint(min(int64(high(cint)), max(0'i64, deadline - nowMs())))

proc hexSession(s: string): bool =
  if s.len != 24: return false
  for ch in s:
    if ch notin {'0'..'9','a'..'f'}: return false
  true

when chat == 0:
  proc safeIdentifier(s: string): bool =
    const alphaNum = {'a'..'z','A'..'Z','0'..'9'}
    if s.len notin 1..64 or s[0] notin alphaNum: return false
    for ch in s:
      if ch notin alphaNum + {'_','.','-'}: return false
    true

proc severity(line: string, stream: int): cint =
  if line.len >= 3 and line[0] == '<' and line[1] in {'0'..'7'} and line[2] == '>':
    return cint(ord(line[1]) - ord('0') + 8)
  let header = line[0..<min(160,line.len)].toUpperAscii()
  proc includes(word: string): bool =
    var start = 0
    while start < header.len:
      let at = header.find(word,start)
      if at < 0: break
      let after = at + word.len
      if (at == 0 or header[at-1] in Whitespace + {'[',':','='}) and
          (after == header.len or header[after] in Whitespace + {']',':'}):
        return true
      start = at+1
    false
  for word in ["ERROR","FATAL","CRITICAL"]:
    if includes(word): return 11
  for word in ["WARN","WARNING"]:
    if includes(word): return 12
  for word in ["INFO","NOTICE"]:
    if includes(word): return 14
  for word in ["DEBUG","TRACE"]:
    if includes(word):
      when chat == 1: return 14
      else: return 15
  if stream == 1: 12 else: 14

proc escape(line: string): string =
  when chat == 1:
    const digits = "0123456789ABCDEF"
  else:
    const digits = "0123456789abcdef"
  result = newStringOfCap(line.len)
  for ch in line:
    if ch in {' '..'~'}: result.add(ch)
    else:
      result.add("\\x")
      result.add(digits[ord(ch) shr 4])
      result.add(digits[ord(ch) and 15])
  if result.len == 0: result = "(empty line)"

proc emit(c: var Capture, priority: cint, message: string, event = false) =
  let now = nowMs()
  if not event and (now >= c.stopping or now >= c.drainUntil): return
  if now < c.retryAt: return
  if packet(c.logfd,sink.cstring,c.identifier.cstring,priority,message.cstring,chat) != 0:
    when chat == 0: c.retryAt = nowMs() + 1000

proc deliver(c: var Capture, stream: int, line: string) =
  let name = if stream == 0: "stdout" else: "stderr"
  let priority = severity(line,stream)
  var last = line.len
  when chat == 1:
    if last > 0 and line[last-1] == '\r': dec last
  else:
    while last > 0 and line[last-1] == '\r': dec last
  let text = escape(line[0..<last])
  let prefix = "stream=" & name & " message="
  var offset = 0
  while offset < text.len:
    when chat == 1:
      let available = lineLimit - prefix.len
      let remaining = text.len - offset
      let count = if remaining > available: available - " continued=true".len else: remaining
      let suffix = if remaining > available: " continued=true" else: ""
      c.emit(priority,prefix & text[offset..<offset+count] & suffix)
    else:
      let count = min(1600,text.len-offset)
      c.emit(priority,prefix & text[offset..<offset+count])
    offset += count

proc sliceBytesToString(data: seq[byte], first, lastExclusive: int): string =
  let count = lastExclusive - first
  if count <= 0: return ""
  result = newString(count)
  for i in 0..<count:
    result[i] = char(data[first + i])

proc consume(c: var Capture, stream: int, data: openArray[byte]) =
  # Keep a bounded incomplete record; complete lines retain the reference
  # order. A continuous unterminated stream never grows with app lifetime.
  # Match the diagnostic reference's read-sized framing: a complete line
  # arriving in this read precedes fragmentation of the unterminated tail.
  if data.len > 0:
    let prevLen = c.frames[stream].len
    c.frames[stream].setLen(prevLen + data.len)
    copyMem(addr c.frames[stream][prevLen], unsafeAddr data[0], data.len)
  var start = 0
  while start < c.frames[stream].len:
    var at = -1
    for i in start..<c.frames[stream].len:
      if c.frames[stream][i] == byte('\n'):
        at = i
        break
    if at < 0: break
    c.deliver(stream, sliceBytesToString(c.frames[stream], start, at))
    start = at+1
  if start > 0:
    let rem = c.frames[stream].len - start
    if rem > 0: moveMem(addr c.frames[stream][0], addr c.frames[stream][start], rem)
    c.frames[stream].setLen(rem)
  when chat == 1:
    var cut = 0
    while c.frames[stream].len - cut > lineLimit:
      c.deliver(stream, sliceBytesToString(c.frames[stream], cut, cut+lineLimit))
      cut += lineLimit
    if cut > 0:
      let rem = c.frames[stream].len - cut
      if rem > 0: moveMem(addr c.frames[stream][0], addr c.frames[stream][cut], rem)
      c.frames[stream].setLen(rem)
  else:
    if c.frames[stream].len >= lineLimit:
      c.deliver(stream, sliceBytesToString(c.frames[stream], 0, c.frames[stream].len))
      c.frames[stream].setLen(0)

proc closeStream(c: var Capture, stream: int) =
  if c.output[stream] >= 0:
    if c.frames[stream].len > 0:
      c.deliver(stream, sliceBytesToString(c.frames[stream], 0, c.frames[stream].len))
      c.frames[stream].setLen(0)
    discard posix.close(c.output[stream])
    c.output[stream] = -1

proc observe(c: var Capture): bool =
  if c.pid <= 0: return not c.ownershipLost
  let state = reap(c.pid,addr c.status)
  if state == 0: return true
  c.pid = 0
  if state < 0:
    c.ownershipLost = true
    return false
  c.drainUntil = nowMs()+200
  true

proc sendOwned(c: var Capture, number: cint): bool =
  result = false
  if not c.observe(): return false
  if c.pid <= 0: return true
  # The unreaped direct child pins its numeric PID. Never signal other
  # process groups, sessions or a child whose wait ownership was lost.
  result = kill(c.pid,number) == 0 or osLastError() == OSErrorCode(ESRCH)

proc controls(c: var Capture): bool =
  var sigRem = 32
  while sigRem > 0:
    dec sigRem
    let number = nextSignal(c.sigfd)
    if number < 0: return false
    if number == 0: break
    if number in [SIGTERM,SIGINT,SIGHUP,SIGUSR1,SIGUSR2]:
      var forwarded = number
      when chat == 0:
        if c.identifier == "labwc-help":
          # The reader owns TERM/INT close barriers, not the default HUP
          # or USR dispositions. Do not bypass its private state writer.
          if number in [SIGUSR1,SIGUSR2]: continue
          if number == SIGHUP: forwarded = SIGTERM
      if forwarded in [SIGTERM,SIGINT,SIGHUP] and c.stopping == never:
        c.stopping = nowMs()+grace
      if not c.sendOwned(forwarded): return false
  true

proc cleanup(c: var Capture): bool =
  if not c.observe(): return false
  if c.pid <= 0: return true
  # An unexpected supervisor error starts one bounded graceful shutdown.
  # A forwarded shutdown or previous escalation keeps its original deadline.
  if c.stopping == never and c.killUntil == never:
    if not c.sendOwned(SIGTERM): return false
    # Help has a two-second final-state barrier followed by a one-second
    # worker drain. A capture fault must allow both, with scheduling margin.
    # This is still shorter than the unit's existing 20-second stop budget.
    let budget = when chat == 1: grace
                 else: (if c.identifier == "labwc-help": 5000'i64 else: 2000'i64)
    c.stopping = nowMs() + budget
  while c.pid > 0:
    if not c.observe(): return false
    if c.pid <= 0: return true
    if c.killUntil == never and nowMs() >= c.stopping:
      if not c.sendOwned(SIGKILL): return false
      c.killUntil = nowMs()+2000
    if nowMs() >= c.killUntil: break
    let deadline = if c.killUntil == never: c.stopping else: c.killUntil
    let rc = events(c.sigfd,-1,-1,waitMs(deadline))
    if rc < 0:
      waitExitFallback(c.pid, waitMs(deadline))
    elif (rc and 1) != 0:
      # Drain without forwarding again during final cleanup.
      var drainRem = 32
      while drainRem > 0:
        dec drainRem
        if nextSignal(c.sigfd) <= 0: break
  c.observe() and c.pid <= 0

proc monitor(c: var Capture): int =
  while true:
    if not c.controls() or not c.observe(): return failure
    let now = nowMs()
    if c.pid <= 0 and (now >= c.drainUntil or (c.output[0]<0 and c.output[1]<0)):
      c.completed = true
      return int(exitStatus(c.status))
    if c.pid > 0 and now >= c.stopping and c.killUntil == never:
      if not c.sendOwned(SIGKILL): return unknown
      c.killUntil = nowMs()+2000
    if c.pid > 0 and now >= c.killUntil: return unknown
    let deadline = if c.pid <= 0: c.drainUntil
                   elif c.killUntil != never: c.killUntil
                   else: c.stopping
    let rc = events(c.sigfd,c.output[0],c.output[1],waitMs(deadline))
    if rc < 0: return failure
    if (rc and 1) != 0:
      # Give stop/exit precedence over continuously readable log pipes.
      if not c.controls() or not c.observe(): return failure
    for stream in 0..1:
      if c.output[stream] < 0 or (rc and cint(2 shl stream)) == 0: continue
      var data: array[8192, byte]
      let n = posix.read(c.output[stream],addr data[0],data.len)
      if n == 0: c.closeStream(stream)
      elif n > 0: c.consume(stream,data.toOpenArray(0,n-1))
      elif osLastError() notin [OSErrorCode(EAGAIN),OSErrorCode(EINTR)]: return failure

proc run(identifier: string, command: seq[string], mode: string): int =
  var c = Capture(output: [-1.cint,-1.cint], sigfd: -1, logfd: -1,
                  identifier: identifier, stopping: never, drainUntil: never, killUntil: never)
  c.sigfd = signalFd(chat)
  if c.sigfd < 0: return failure
  defer: discard posix.close(c.sigfd)
  c.logfd = transport(chat)
  defer:
    if c.logfd >= 0: discard posix.close(c.logfd)
  let argv = allocCStringArray(command)
  defer: deallocCStringArray(argv)
  when chat == 1: c.emit(14,"event=started mode=" & mode,true)
  if spawn(argv,chat,addr c.output[0],addr c.pid) != 0:
    when chat == 1: c.emit(11,"event=failed",true)
    else:
      c.identifier = "managed-app-capture"
      c.emit(11,"event=capture-failed error=OSError",true)
    return failure
  result = failure
  try:
    result = c.monitor()
  except CatchableError:
    result = failure
  finally:
    for stream in 0..1: c.closeStream(stream)
    if not c.cleanup(): result = unknown
  when chat == 1:
    if c.completed and not c.ownershipLost:
      let status = if result < 0: 128-result else: result
      c.emit(if status == 0: 14 else: 12,"event=completed status=" & $status,true)
    else: c.emit(11,"event=failed",true)
    if result < 0: result = 128-result
  else:
    if c.ownershipLost or c.pid > 0:
      c.identifier = "managed-app-capture"
      c.emit(11,"event=capture-failed error=CaptureCleanupUnknown",true)
    elif not c.completed:
      c.identifier = "managed-app-capture"
      c.emit(11,"event=capture-failed error=OSError",true)

proc main(): int =
  let args = commandLineParams()
  var identifier, mode: string
  var command: seq[string]
  when chat == 1:
    if args.len notin 1..129 or args[0] notin ["auto","launch","intel","nvidia"]: return badArgument
    for arg in args:
      if arg.len > 16384: return badArgument
    mode = args[0]
    identifier = "openai-chatgpt"
    command = @[executable,"--chatgpt-capture","--mode=" & mode,"--"] & args[1..^1]
  else:
    if args == @["--help"] or args == @["-h"]: return 0
    if args.len < 2 or not safeIdentifier(args[0]): return badArgument
    identifier = args[0]
    let start = if args[1] == "--": 2 else: 1
    if args.len <= start or not args[start].startsWith("/"): return badArgument
    command = args[start..^1]
  if initialize() != 0: return failure
  # Help is informational and offline; a retained debug session must not
  # redirect its ordinary native supervision to the diagnostic interpreter.
  if identifier != "labwc-help" and hexSession(getEnv("LABWC_DEBUG_SESSION")):
    # Preserve the existing separately reviewed capture-limit/redaction
    # protocol. The helper is fixed and exec occurs before any child exists.
    let argv = allocCStringArray(@[diagnostic] & args)
    discard posix.execv(diagnostic.cstring,argv)
    deallocCStringArray(argv)
    return failure
  run(identifier,command,mode)

let status = main()
if status < 0:
  reraise(cint(-status))
  quit(128-status)
quit(status)
