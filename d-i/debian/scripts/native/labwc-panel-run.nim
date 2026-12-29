# Fixed dock supervision using Linux signal and pipe events. No shell, PID
# discovery, arbitrary production command, periodic child polling or log files.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native panel supervisor target".}
import std/[monotimes, os, posix]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
static sigset_t panel_previous_mask;
static sigset_t panel_signals;
static int panel_signal_fd(void) {
    const int signals[] = {SIGCHLD, SIGINT, SIGTERM, SIGHUP, SIGUSR1, SIGUSR2, SIGPIPE};
    /* No inherited application FD belongs to the supervisor. Reject missing
     * standard streams before allocating private descriptors. */
    if (close_range(3, ~0U, 0)) return -1;
    for (int i = 0; i < 3; ++i)
        if (fcntl(i, F_GETFD) < 0) return -1;
    sigemptyset(&panel_signals);
    for (size_t i = 0; i < sizeof(signals)/sizeof(signals[0]); ++i)
        sigaddset(&panel_signals, signals[i]);
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    if (sigprocmask(SIG_BLOCK, &panel_signals, &panel_previous_mask)) return -1;
    /* Ignored dispositions survive exec; reset after blocking each signal. */
    for (size_t i = 0; i < sizeof(signals)/sizeof(signals[0]); ++i)
        if (sigaction(signals[i], &action, NULL)) return -1;
    return signalfd(-1, &panel_signals, SFD_NONBLOCK | SFD_CLOEXEC);
}
static int panel_next_signal(int fd) {
    struct signalfd_siginfo info;
    ssize_t n = read(fd, &info, sizeof(info));
    if (n == sizeof(info)) return (int)info.ssi_signo;
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
    return -1;
}
static int panel_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK)) return -1;
    return flags;
}
static void panel_restore_flags(int fd, int flags) {
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags);
}
/* 0 success, otherwise a posix_spawn errno. The child gets only 0/1/2
 * and its own signal mask, with no inherited supervisor descriptors. */
static int panel_spawn(const char *command, char *const argv[], int *reader, pid_t *pid) {
    int pipes[2][2] = {{-1,-1},{-1,-1}};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int actions_ok = 0, attrs_ok = 0, rc = 0;
    for (int i = 0; i < 2; ++i) {
        if (pipe2(pipes[i], O_CLOEXEC) || panel_nonblock(pipes[i][0]) < 0) {
            rc = errno ? errno : EIO;
            goto cleanup;
        }
    }
    rc = posix_spawn_file_actions_init(&actions);
    if (rc) goto cleanup;
    actions_ok = 1;
    rc = posix_spawnattr_init(&attrs);
    if (rc) goto cleanup;
    attrs_ok = 1;
    sigset_t child_mask = panel_previous_mask;
    const int signals[] = {SIGCHLD, SIGINT, SIGTERM, SIGHUP, SIGUSR1, SIGUSR2, SIGPIPE};
    for (size_t i = 0; i < sizeof(signals)/sizeof(signals[0]); ++i)
        sigdelset(&child_mask, signals[i]);
    if ((rc = posix_spawnattr_setsigmask(&attrs, &child_mask)) ||
        (rc = posix_spawnattr_setsigdefault(&attrs, &panel_signals)) ||
        (rc = posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)) ||
        (rc = posix_spawn_file_actions_addopen(&actions, STDIN_FILENO, "/dev/null", O_RDONLY, 0)) ||
        (rc = posix_spawn_file_actions_adddup2(&actions, pipes[0][1], STDOUT_FILENO)) ||
        (rc = posix_spawn_file_actions_adddup2(&actions, pipes[1][1], STDERR_FILENO)) ||
        (rc = posix_spawn_file_actions_addclosefrom_np(&actions, 3))) goto cleanup;
    rc = posix_spawn(pid, command, &actions, &attrs, argv, environ);
    if (!rc) {
        reader[0] = pipes[0][0]; pipes[0][0] = -1;
        reader[1] = pipes[1][0]; pipes[1][0] = -1;
    }
cleanup:
    if (attrs_ok) posix_spawnattr_destroy(&attrs);
    if (actions_ok) posix_spawn_file_actions_destroy(&actions);
    for (int i = 0; i < 2; ++i)
        for (int j = 0; j < 2; ++j)
            if (pipes[i][j] >= 0) close(pipes[i][j]);
    return rc;
}
static int panel_wait(int sigfd, int r0, int r1, int w0, int w1, int timeout) {
    struct pollfd fds[5] = {{sigfd,POLLIN,0}, {r0,POLLIN,0}, {r1,POLLIN,0},
                            {w0,POLLOUT,0}, {w1,POLLOUT,0}};
    int rc = poll(fds, 5, timeout);
    if (rc < 0) return errno == EINTR ? 0 : -1;
    int mask = 0;
    for (int i = 0; i < 5; ++i) {
        if (fds[i].revents & POLLNVAL) return -1;
        if (fds[i].revents) mask |= 1 << i;
    }
    return mask;
}
static int panel_reap(pid_t pid, int *status) {
    pid_t rc;
    do { rc = waitpid(pid, status, WNOHANG); } while (rc < 0 && errno == EINTR);
    return rc == pid ? 1 : rc == 0 ? 0 : -1;
}
static void panel_wait_exit(pid_t pid, int timeout_ms) {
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
static int panel_status(int status) {
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) {
        int signo = WTERMSIG(status);
        struct sigaction action = {0};
        action.sa_handler = SIG_DFL;
        sigemptyset(&action.sa_mask);
        if (signo != SIGKILL) (void)sigaction(signo, &action, NULL);
        sigset_t unblocked;
        sigemptyset(&unblocked);
        sigaddset(&unblocked, signo);
        (void)sigprocmask(SIG_UNBLOCK, &unblocked, NULL);
        (void)kill(getpid(), signo);
        return 128 + signo;
    }
    return 1;
}
""".}
proc signalFd(): cint {.importc: "panel_signal_fd", nodecl.}
proc nextSignal(fd: cint): cint {.importc: "panel_next_signal", nodecl.}
proc nonblock(fd: cint): cint {.importc: "panel_nonblock", nodecl.}
proc restoreFlags(fd, flags: cint) {.importc: "panel_restore_flags", nodecl.}
proc spawn(command: cstring, argv: cstringArray, readers: ptr cint, pid: ptr Pid): cint
  {.importc: "panel_spawn", nodecl.}
proc waitEvents(sigfd, r0, r1, w0, w1, timeout: cint): cint {.importc: "panel_wait", nodecl.}
proc reap(pid: Pid, status: ptr cint): cint {.importc: "panel_reap", nodecl.}
proc waitExitFallback(pid: Pid, timeout: cint) {.importc: "panel_wait_exit", nodecl.}
proc exitStatus(status: cint): cint {.importc: "panel_status", nodecl.}

const
  outputLimit = 262144
  lineLimit = 8192
  repeatInterval = 60_000'i64
  knownMessage = "LayerShellQt.Window.screenConfiguration is deprecated use screen and wantsToBeOnActiveScreen instead"

type Stream = object
  fd, destination: cint
  pending, partial: string
  offset: int
  seen: bool
  repeats: uint64
  repeatAt: int64

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000

proc queued(stream: Stream): int = stream.pending.len - stream.offset

proc append(stream: var Stream, data: openArray[char]) =
  # Compact only after a substantial consumed prefix, avoiding repeated
  # memmoves on partial writes to journal sockets.
  if stream.offset == stream.pending.len:
    stream.pending.setLen(0)
    stream.offset = 0
  elif stream.offset >= 65536:
    let rem = stream.pending.len - stream.offset
    if rem > 0:
      moveMem(addr stream.pending[0], addr stream.pending[stream.offset], rem)
    stream.pending.setLen(rem)
    stream.offset = 0
  if data.len > 0:
    let prev = stream.pending.len
    stream.pending.setLen(prev + data.len)
    copyMem(addr stream.pending[prev], unsafeAddr data[0], data.len)

proc matchesKnownMessage(data: openArray[char]): bool {.inline.} =
  var hi = data.len
  while hi > 0 and data[hi - 1] in {'\r', '\n'}: dec hi
  if hi != knownMessage.len: return false
  for i in 0 ..< hi:
    if data[i] != knownMessage[i]: return false
  true

proc line(stream: var Stream, data: openArray[char], now: int64) =
  if matchesKnownMessage(data):
    if stream.seen:
      if stream.repeats == 0: stream.repeatAt = now + repeatInterval
      if stream.repeats < high(uint64): inc stream.repeats
      return
    stream.seen = true
  stream.append(data)

proc flushRepeats(stream: var Stream, now: int64, final = false) =
  if stream.repeats == 0 or (not final and now < stream.repeatAt): return
  let summary = "[labwc-panel-run] repeated " & $stream.repeats & " times: " & knownMessage & "\n"
  if stream.queued + stream.partial.len + summary.len > outputLimit and not final:
    # If stdout is backpressured, the next writable event will reconsider.
    # Do not keep a deadline in the past and spin while the journal is full.
    stream.repeatAt = now + 1000
    return
  stream.append(summary)
  stream.repeats = 0
  stream.repeatAt = 0

proc closeSource(stream: var Stream) =
  if stream.fd >= 0:
    discard posix.close(stream.fd)
    stream.fd = -1

proc readSource(stream: var Stream, now: int64): bool =
  let available = outputLimit - stream.queued - stream.partial.len
  if available <= 0: return true
  var buffer: array[65536, char]
  let count = posix.read(stream.fd, addr buffer[0], min(buffer.len, available))
  if count < 0:
    let error = osLastError()
    return error == OSErrorCode(EINTR) or error == OSErrorCode(EAGAIN)
  if count == 0:
    if stream.partial.len > 0:
      let partial = move(stream.partial)
      stream.partial = ""
      stream.line(partial, now)
    stream.closeSource()
    return true
  var start = 0
  while start < count:
    var finish = -1
    for i in start ..< count:
      if buffer[i] == '\n':
        finish = i
        break
    if finish < 0:
      let chunkLen = count - start
      let prev = stream.partial.len
      stream.partial.setLen(prev + chunkLen)
      copyMem(addr stream.partial[prev], addr buffer[start], chunkLen)
      break
    if stream.partial.len == 0:
      stream.line(buffer.toOpenArray(start, finish), now)
    else:
      let chunkLen = finish - start + 1
      let prev = stream.partial.len
      stream.partial.setLen(prev + chunkLen)
      copyMem(addr stream.partial[prev], addr buffer[start], chunkLen)
      stream.line(stream.partial, now)
      stream.partial.setLen(0)
    start = finish + 1
  if stream.partial.len > lineLimit:
    stream.line(stream.partial, now)
    stream.partial.setLen(0)
  return true

proc drain(stream: var Stream): bool =
  if stream.queued == 0: return true
  let count = posix.write(stream.destination, addr stream.pending[stream.offset], stream.queued)
  if count < 0:
    let error = osLastError()
    return error == OSErrorCode(EINTR) or error == OSErrorCode(EAGAIN)
  if count == 0: return false
  stream.offset += count
  if stream.offset == stream.pending.len:
    stream.pending.setLen(0)
    stream.offset = 0
  return true

proc teardown(pid: Pid, sigfd: cint, status: var cint,
              stopAt: int64, alreadyKilled: bool): bool =
  # Preserve the event loop's original deadline, including after KILL.
  let start = if stopAt == 0: nowMs() else: stopAt
  var killed = alreadyKilled
  var first = true
  while true:
    let state = reap(pid, addr status)
    if state != 0: return state == 1
    let now = nowMs()
    if now >= start + 6000: return false
    if not killed and now >= start + 5000:
      discard kill(pid, SIGKILL)
      killed = true
    elif first and stopAt == 0:
      discard kill(pid, SIGTERM)
    first = false
    let deadline = start + (if killed: 6000'i64 else: 5000'i64)
    let ready = waitEvents(sigfd, -1, -1, -1, -1,
                           cint(max(0'i64, deadline - nowMs())))
    if ready < 0:
      waitExitFallback(pid, cint(max(0'i64, deadline - nowMs())))
    else:
      var sigRem = 32
      while sigRem > 0:
        dec sigRem
        if nextSignal(sigfd) <= 0: break

proc supervise(command: seq[string]): tuple[ok: bool, status: cint] =
  let sigfd = signalFd()
  if sigfd < 0: return (false, 0.cint)
  defer: discard posix.close(sigfd)
  let stdoutFlags = nonblock(1)
  if stdoutFlags < 0: return (false, 0.cint)
  defer: restoreFlags(1, stdoutFlags)
  let stderrFlags = nonblock(2)
  if stderrFlags < 0: return (false, 0.cint)
  defer: restoreFlags(2, stderrFlags)
  var readers: array[2, cint] = [-1.cint, -1.cint]
  var pid: Pid
  let args = allocCStringArray(command)
  let spawned = block:
    defer: deallocCStringArray(args)
    spawn(args[0], args, addr readers[0], addr pid)
  if spawned != 0: return (false, 0.cint)
  var streams = [Stream(fd: readers[0], destination: 1), Stream(fd: readers[1], destination: 2)]
  var status: cint
  var exited = false
  var childOwned = true
  var exitedAt, stopAt: int64
  var killed = false
  defer:
    for stream in streams.mitems: stream.closeSource()
    if childOwned and not exited:
      if not teardown(pid, sigfd, status, stopAt, killed):
        let message = "labwc-panel-run: child cleanup incomplete\n"
        discard posix.write(2, message.cstring, message.len)
  while true:
    let now = nowMs()
    # Only the owned child may be reaped or signalled. No PID reuse race:
    # an unreaped child's identity remains reserved by the kernel.
    if not exited:
      let state = reap(pid, addr status)
      if state < 0:
        childOwned = false
        return (false, status)
      if state == 1:
        exited = true
        exitedAt = now
    if not exited and stopAt != 0 and not killed and now >= stopAt + 5000:
      discard kill(pid, SIGKILL)
      killed = true
    for stream in streams.mitems: stream.flushRepeats(now)
    if exited:
      if streams[0].fd < 0 and streams[1].fd < 0:
        for stream in streams.mitems: stream.flushRepeats(now, true)
        if streams[0].queued == 0 and streams[1].queued == 0: break
      if now >= exitedAt + 2000:
        # Inherited writers and a stalled journal share one finite drain
        # budget, never prolong the dead panel's service lifetime.
        for stream in streams.mitems:
          if stream.partial.len > 0:
            stream.line(stream.partial, now)
            stream.partial.setLen(0)
          stream.flushRepeats(now, true)
          discard stream.drain()
        break
    var deadline = high(int64)
    if not exited and stopAt != 0 and not killed: deadline = stopAt + 5000
    if not exited and killed: deadline = min(deadline, stopAt + 6000)
    if not exited and killed and now >= stopAt + 6000: return (false, status)
    if exited: deadline = min(deadline, exitedAt + 2000)
    for stream in streams:
      if stream.repeats != 0: deadline = min(deadline, stream.repeatAt)
    var timeout = -1.cint
    if deadline != high(int64):
      timeout = cint(min(int64(high(cint)), max(0'i64, deadline - nowMs())))
    let r0 = if streams[0].queued + streams[0].partial.len < outputLimit: streams[0].fd else: -1.cint
    let r1 = if streams[1].queued + streams[1].partial.len < outputLimit: streams[1].fd else: -1.cint
    let w0 = if streams[0].queued > 0: 1.cint else: -1.cint
    let w1 = if streams[1].queued > 0: 2.cint else: -1.cint
    let events = waitEvents(sigfd, r0, r1, w0, w1, timeout)
    if events < 0: return (false, status)
    if (events and 1) != 0:
      var sigRem = 32
      while sigRem > 0:
        dec sigRem
        let number = nextSignal(sigfd)
        if number < 0: return (false, status)
        if number == 0: break
        if number == SIGCHLD or number == SIGPIPE: continue
        if not exited and number in [SIGINT, SIGTERM, SIGHUP, SIGUSR1, SIGUSR2]:
          if stopAt == 0 and number in [SIGINT, SIGTERM]: stopAt = nowMs()
          discard kill(pid, number)
    for i in 0..1:
      if (events and (1 shl (i+3))) != 0 and not streams[i].drain():
        return (false, status)
      if (events and (1 shl (i+1))) != 0 and not streams[i].readSource(nowMs()):
        return (false, status)
  return (true, status)

proc main(): int =
  var command: seq[string]
  when defined(panelSupervisorContractTest):
    # The isolated test binary may execute a reviewed synthetic fixture.
    # Production binaries never contain this branch.
    if paramCount() != 1 or not paramStr(1).isAbsolute(): return 2
    command = @["/usr/bin/python3", "-I", "-B", paramStr(1)]
  else:
    if getuid() == 0 or geteuid() != getuid() or paramCount() != 1 or paramStr(1) != "crystal-dock": return 2
    command = @["__INSTALLER_PATH_DIR_USR__/bin/crystal-dock"]
  let supervised = supervise(command)
  if not supervised.ok: return 1
  return int(exitStatus(supervised.status))

when isMainModule:
  try:
    quit(main())
  except CatchableError:
    stderr.writeLine("labwc-panel-run: native supervision failed")
    quit(1)
