# Native Filen service owner. The parent validates non-secret settings and
# waits for clock readiness. Only the forked worker loads credentials, obtains
# the OTP and execs the vendor CLI. The resident monitor never holds secrets.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native Filen monitor target".}
import std/[monotimes, os, posix, strutils]
import native_filen_bootstrap

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <stdio.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static int filen_identity(const char *account) {
    char name[32];
    int n = snprintf(name, sizeof name, "filen-%s", account);
    if (n < 0 || (size_t)n >= sizeof name) return 0;
    struct passwd *p = getpwnam(name);
    return p && getuid() != 0 && getuid() == geteuid() &&
        p->pw_uid == getuid() && p->pw_gid == getgid() && getgid() == getegid();
}
static int filen_pipe(int fd, struct stat *s) {
    int flags = fcntl(fd, F_GETFL);
    return fd >= 3 && flags >= 0 && (flags & O_ACCMODE) == O_RDONLY &&
           !fstat(fd, s) && S_ISFIFO(s->st_mode);
}
static int filen_block_signals(void) {
    const int signals[] = {SIGCHLD, SIGHUP, SIGINT, SIGTERM};
    sigset_t mask;
    sigemptyset(&mask);
    for (unsigned i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        sigaddset(&mask, signals[i]);
    if (sigprocmask(SIG_BLOCK, &mask, NULL)) return -1;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    for (unsigned i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        if (sigaction(signals[i], &action, NULL)) return -1;
    return signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
}
/* Adopt only the two anonymous read pipes. Dup both before replacing 3/4,
 * then close all other inherited descriptors, including unintended sockets. */
static int filen_adopt(int output, int spec) {
    struct stat a, b;
    if (output == spec || !filen_pipe(output, &a) || !filen_pipe(spec, &b) ||
        (a.st_dev == b.st_dev && a.st_ino == b.st_ino)) return -1;
    for (int i = 0; i < 3; ++i)
        if (fcntl(i, F_GETFD) < 0) return -1;
    int x = fcntl(output, F_DUPFD_CLOEXEC, 5);
    if (x < 0) return -1;
    int y = fcntl(spec, F_DUPFD_CLOEXEC, 5);
    if (y < 0) { close(x); return -1; }
    int rc = dup3(x, 3, O_CLOEXEC) < 0 || dup3(y, 4, O_CLOEXEC) < 0 ||
             close_range(5, ~0U, 0);
    if (rc) { close(x); close(y); return -1; }
    for (int fd = 3; fd <= 4; ++fd) {
        int flags = fcntl(fd, F_GETFL);
        if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK)) return -1;
    }
    return filen_block_signals();
}
static int filen_signal(int fd) {
    struct signalfd_siginfo info;
    ssize_t n = read(fd, &info, sizeof info);
    if (n == sizeof info) return (int)info.ssi_signo;
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
    return -1;
}
static int filen_events(int sigfd, int output, int spec, int timeout) {
    struct pollfd fds[3] = {{sigfd,POLLIN,0}, {output,POLLIN,0}, {spec,POLLIN,0}};
    int rc = poll(fds, 3, timeout);
    if (rc < 0) return errno == EINTR ? 0 : -1;
    if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    if ((fds[1].revents | fds[2].revents) & (POLLERR | POLLNVAL)) return -1;
    return (fds[0].revents ? 1 : 0) | (fds[1].revents ? 2 : 0) |
           (fds[2].revents ? 4 : 0);
}
static int filen_reap(pid_t pid, int *status) {
    pid_t rc;
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        rc = waitpid(pid, status, WNOHANG);
        if (rc >= 0 || errno != EINTR) break;
    }
    return rc == pid ? 1 : rc == 0 ? 0 : -1;
}
static void filen_wait_exit(pid_t pid, int timeout_ms) {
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
static int filen_signalled(int status) { return WIFSIGNALED(status); }
""".}
proc identity(account: cstring): cint {.importc: "filen_identity", nodecl.}
proc adopt(output, spec: cint): cint {.importc: "filen_adopt", nodecl.}
proc blockSignals(): cint {.importc: "filen_block_signals", nodecl.}
proc nextSignal(fd: cint): cint {.importc: "filen_signal", nodecl.}
proc events(sigfd, output, spec, timeout: cint): cint {.importc: "filen_events", nodecl.}
proc reap(pid: Pid, status: ptr cint): cint {.importc: "filen_reap", nodecl.}
proc waitExitFallback(pid: Pid, timeout: cint) {.importc: "filen_wait_exit", nodecl.}
proc signalled(status: cint): cint {.importc: "filen_signalled", nodecl.}

const
  lineLimit = 8192
  bootstrapLimit = 64
  forever = high(int64)
type
  Messages = object
    initializing, remote, remoteColored: string
  Frame = object
    line: string
    discarding: bool

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000
proc waitMs(deadline: int64): cint =
  if deadline == forever: -1.cint
  else: cint(min(int64(high(cint)), max(0'i64, deadline - nowMs())))

proc event(account, outcome, cause: string) =
  # Only caller-validated account and fixed categories reach diagnostics.
  stderr.writeLine("filen_sync account=" & account & " outcome=" & outcome & " cause=" & cause)

proc drain(fd: cint, stopped: var bool): bool =
  var sigRem = 32
  while sigRem > 0:
    dec sigRem
    let signo = nextSignal(fd)
    if signo < 0: return false
    if signo == 0: return true
    if signo in [SIGTERM, SIGINT, SIGHUP]: stopped = true
  true

proc observe(pid: var Pid, status: var cint): cint =
  if pid <= 0: return 0
  result = reap(pid, addr status)
  if result != 0: pid = 0 # Never signal an identity after losing wait ownership.

proc stopChild(pid: var Pid, sigfd: cint): bool =
  var status: cint
  if observe(pid, status) < 0: return false
  if pid <= 0: return true
  var clean = true
  var stopped = false
  let started = nowMs()
  for phase in 0..1:
    # waitpid(WNOHANG) established that this is our direct, unreaped child.
    # Its PID cannot be reused until we reap it. PID 1 owns descendants.
    let number = if phase == 0: SIGTERM else: SIGKILL
    if kill(pid, number) != 0 and osLastError() != OSErrorCode(ESRCH):
      clean = false
    let deadline = started + (if phase == 0: 3000'i64 else: 5000'i64)
    while pid > 0:
      if observe(pid, status) < 0: return false
      if pid <= 0: return clean
      if nowMs() >= deadline: break
      if events(sigfd, -1, -1, waitMs(deadline)) < 0 or not drain(sigfd, stopped):
        clean = false
        waitExitFallback(pid, waitMs(deadline))
  return false

proc messagesFor(settings: FilenSettings): Messages =
  result.initializing = "Syncing " & settings.localPath & " to " &
    settings.remotePath & " (" & settings.mode & ")...\n"
  result.remote = "No such cloud file or directory: " & settings.remotePath & "\n"
  for line in [result.initializing, result.remote]:
    if line.len>lineLimit or '\0' in line or '\r' in line or line.find('\n')!=line.high:
      raise newException(ValueError,"invalid worker message")
  result.remoteColored = "\e[31m" & result.remote[0..^2] & "\e[0m\n"

proc consume(frame: var Frame, messages: Messages, chunk: openArray[char],
             account: string, ready: var bool): bool =
  for ch in chunk:
    if not frame.discarding:
      if frame.line.len >= lineLimit:
        frame.line.setLen(0)
        frame.discarding = true
      else:
        frame.line.add(ch)
    if ch != '\n': continue
    if not frame.discarding:
      let line = frame.line
      if not ready and line == messages.initializing:
        ready = true
        event(account, "running", "sync-initializing")
      elif line in ["Invalid credentials!\n", "\e[31mInvalid credentials!\e[0m\n",
                    "Invalid Two Factor Authentication code!\n",
                    "\e[31mInvalid Two Factor Authentication code!\e[0m\n"]:
        event(account, "failed", "authentication")
        return false
      elif line == messages.remote or line == messages.remoteColored:
        event(account, "unavailable", "remote-directory")
        return false
    frame.line.setLen(0)
    frame.discarding = false
  true

proc monitor(account: string, initialPid: Pid, output, spec: cint; messages: Messages): int =
  var pid = initialPid
  var status: cint
  # Prove direct-child identity before adopting descriptors or signalling.
  let initial = observe(pid, status)
  if initial < 0:
    event(account, "outcome-unknown", "worker-identity")
    return 79
  var workerExited=initial==1
  var exitDeadline=if workerExited:nowMs()+1000 else:forever
  let sigfd = adopt(output, spec)
  if sigfd < 0:
    # Service cgroup owns cleanup if the admission boundary failed.
    event(account, "failed", "handoff-descriptors")
    return 1
  defer: discard posix.close(sigfd)
  var outputFd = 3.cint
  var specFd = 4.cint
  var stopped = false
  var ready = false
  var data = newStringOfCap(bootstrapLimit)
  var frame = Frame(line: newStringOfCap(1024))
  let startupDeadline = nowMs() + 180000
  let handoffDeadline = nowMs() + 15000
  result = 1
  event(account, "started", "continuous-worker")
  try:
    while true:
      if not drain(sigfd, stopped):
        event(account, "failed", "signal-channel")
        return 1
      if stopped:
        event(account, "cancelled", "service-cgroup-cleanup")
        return 0
      let state = observe(pid, status)
      if state < 0:
        event(account, "outcome-unknown", "worker-identity")
        return 79
      if state == 1:
        workerExited=true
        exitDeadline=nowMs()+1000
      # Drain the bounded readiness and output channels even if a fast
      # failure has already exited. Do not lose authentication diagnostics
      # to SIGCHLD ordering, and do not wait indefinitely on descendants.
      if workerExited and ((specFd<0 and outputFd<0) or nowMs()>=exitDeadline):
        event(account, "failed", if signalled(status) != 0: "worker-signal" else: "worker-exit")
        return 1
      let phaseDeadline = if specFd >= 0: handoffDeadline
                          elif not ready: startupDeadline
                          else: forever
      let deadline=min(phaseDeadline,exitDeadline)
      if nowMs() >= deadline:
        event(account, "failed", if specFd >= 0: "handoff-deadline" else: "startup-deadline")
        return 1
      # Only a fixed bootstrap status crosses this pipe. The parent already
      # owns the validated message identities; no paths or secrets are sent.
      let observed = events(sigfd, (if specFd >= 0: -1.cint else: outputFd),
                            specFd, waitMs(deadline))
      if observed < 0:
        event(account, "failed", "event-channel")
        return 1
      if (observed and 4) != 0 and specFd >= 0:
        var buffer: array[4096, char]
        let n = posix.read(specFd, addr buffer[0], buffer.len)
        if n == 0:
          discard posix.close(specFd)
          specFd = -1
          case data
          of bootstrapCredentials:
            event(account,"invalid-configuration","credentials")
            return 78
          of bootstrapTotp:
            event(account,"failed","totp-generation")
            return 1
          of bootstrapCleanup:
            event(account,"outcome-unknown","totp-cleanup")
            return 79
          of bootstrapReady:discard
          else:
            event(account,"failed","bootstrap-protocol")
            return 1
          data.setLen(0)
        elif n > 0:
          if n > bootstrapLimit - data.len:
            event(account, "failed", "handoff-size")
            return 1
          let offset = data.len
          data.setLen(offset + n)
          copyMem(addr data[offset], addr buffer[0], n)
        elif osLastError() notin [OSErrorCode(EINTR), OSErrorCode(EAGAIN)]:
          event(account, "failed", "handoff-read")
          return 1
      if (observed and 2) != 0 and outputFd >= 0:
        var buffer: array[4096, char]
        let n = posix.read(outputFd, addr buffer[0], buffer.len)
        if n == 0:
          discard posix.close(outputFd)
          outputFd = -1
        elif n > 0:
          if not consume(frame, messages, buffer.toOpenArray(0, n-1), account, ready):
            return 1
        elif osLastError() notin [OSErrorCode(EINTR), OSErrorCode(EAGAIN)]:
          event(account, "failed", "worker-output")
          return 1
  except CatchableError:
    event(account, "failed", "runtime")
    result = 1
  finally:
    if specFd >= 0: discard posix.close(specFd)
    if outputFd >= 0: discard posix.close(outputFd)
    if not stopChild(pid, sigfd):
      event(account, "outcome-unknown", "worker-cleanup")
      result = 79

proc closeOwned(fd:var cint) =
  if fd>=0:
    discard posix.close(fd)
    fd= -1

proc startNative(account:string):int =
  var messages:Messages
  try:
    messages=messagesFor(readSettings(account))
  except CatchableError:
    event(account,"invalid-configuration","settings")
    return 78
  var sigfd=blockSignals()
  if sigfd<0:
    event(account,"failed","signal-channel")
    return 1
  var output=[-1.cint,-1.cint]
  var spec=[-1.cint,-1.cint]
  var pid=Pid(0)
  var stopped=false
  result=1
  try:
    let deadline=nowMs()+180000
    while not fileExists("__INSTALLER_PATH_DIR_RUN__/systemd/timesync/synchronized"):
      if not drain(sigfd,stopped):return 1
      if stopped:
        event(account,"cancelled","service-cgroup-cleanup")
        return 0
      if nowMs()>=deadline:
        event(account,"unavailable","clock-not-synchronized")
        return 1
      if events(sigfd,-1,-1,waitMs(min(deadline,nowMs()+5000)))<0:return 1
    if not drain(sigfd,stopped):return 1
    if stopped:
      event(account,"cancelled","service-cgroup-cleanup")
      return 0
    output=makePipe()
    spec=makePipe()
    let parent=getpid()
    pid=fork()
    if pid<0:
      event(account,"failed","worker-fork")
      return 1
    if pid==0:
      let writer=setupWorker(output[1],spec[1],parent)
      if writer<3:exitWorker(126)
      var status=1
      try:status=runBootstrap(account,writer)
      except CatchableError:discard
      exitWorker(cint(status))
    closeOwned(output[1])
    closeOwned(spec[1])
    let outputRead=output[0]
    let specRead=spec[0]
    let child=pid
    output[0]= -1
    spec[0]= -1
    pid=0
    # Signals remain blocked; the monitor adopts its own signalfd with no
    # gap in pending shutdown delivery.
    closeOwned(sigfd)
    return monitor(account,child,outputRead,specRead,messages)
  except CatchableError:
    event(account,"failed","bootstrap-runtime")
    result=1
  finally:
    for fd in output.mitems:closeOwned(fd)
    for fd in spec.mitems:closeOwned(fd)
    if pid>0 and not stopChild(pid,sigfd):
      event(account,"outcome-unknown","worker-cleanup")
      result=79
    closeOwned(sigfd)

proc main(): int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:
    return (if bootstrapSelfTest():0 else:1)
  if args.len!=2 or args[0]!="--run" or args[1] notin ["private","offsec"]:return 2
  let account=args[1]
  if identity(account.cstring) == 0:
    event(account,"invalid-configuration","service-identity")
    return 78
  startNative(account)

quit(main())
