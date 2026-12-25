## Bounded owned-child transport. Only linked by native resource owners.
## No shell, PATH lookup, ambient environment or arbitrary descriptor passing.
import native_deadlines

type
  ChildKind* = enum childExited, childSpawnFailed, childTimedOut, childCancelled,
                    childWaitFailed, childCleanupUncertain
  ChildResult* = object
    kind*: ChildKind
    status*: int
    started*: bool

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* The fixed entrypoint owns cancellation for its remaining process lifetime.
   Every spawned child receives an empty mask and default dispositions. */
static int native_child_cancel_fd(void) {
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    /* Own waitpid exclusively, even if a caller inherited SIGCHLD ignore. */
    if (sigemptyset(&action.sa_mask) || sigaction(SIGCHLD,&action,NULL)) return -1;
    sigset_t mask;
    if (sigemptyset(&mask) || sigaddset(&mask,SIGHUP) ||
        sigaddset(&mask,SIGINT) || sigaddset(&mask,SIGTERM) ||
        sigprocmask(SIG_BLOCK,&mask,NULL)) return -1;
    return signalfd(-1,&mask,SFD_CLOEXEC|SFD_NONBLOCK);
}
static int native_child_spawn(const char *path, char *const *argv,
                              char *const *env, pid_t *pid) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int a=0,b=0,rc;
    if ((rc=posix_spawn_file_actions_init(&actions))) goto done;
    a=1;
    if ((rc=posix_spawnattr_init(&attrs))) goto done;
    b=1;
    sigset_t empty, defaults;
    if (sigemptyset(&empty) || sigemptyset(&defaults) ||
        sigaddset(&defaults,SIGHUP) || sigaddset(&defaults,SIGINT) ||
        sigaddset(&defaults,SIGTERM) || sigaddset(&defaults,SIGPIPE) ||
        sigaddset(&defaults,SIGCHLD)) { rc=EINVAL; goto done; }
    if ((rc=posix_spawnattr_setsigmask(&attrs,&empty)) ||
        (rc=posix_spawnattr_setsigdefault(&attrs,&defaults)) ||
        (rc=posix_spawnattr_setflags(&attrs,POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF)) ||
        (rc=posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0)) ||
        (rc=posix_spawn_file_actions_addopen(&actions,1,"/dev/null",O_WRONLY,0)) ||
        (rc=posix_spawn_file_actions_addopen(&actions,2,"/dev/null",O_WRONLY,0)) ||
        (rc=posix_spawn_file_actions_addchdir_np(&actions,"/")) ||
        (rc=posix_spawn_file_actions_addclosefrom_np(&actions,3))) goto done;
    rc=posix_spawn(pid,path,&actions,&attrs,argv,env);
done:
    if (b) posix_spawnattr_destroy(&attrs);
    if (a) posix_spawn_file_actions_destroy(&actions);
    return rc;
}
static int native_child_pin(pid_t pid) {
    return (int)syscall(SYS_pidfd_open,pid,0);
}
static int native_child_poll(int child, int cancel, int timeout) {
    struct pollfd fds[2]={{child,POLLIN,0},{cancel,POLLIN,0}};
    int rc=poll(fds,2,timeout);
    if (rc < 0) return errno==EINTR ? -2 : -1;
    if (!rc) return 0;
    /* Cancellation wins even if proof completion is also ready. */
    if (fds[1].revents & POLLIN) return 2;
    if ((fds[0].revents|fds[1].revents) & (POLLERR|POLLNVAL)) return -1;
    if (fds[0].revents & POLLIN) return 1;
    return -1;
}
static int native_child_reap(pid_t pid) {
    int status;
    pid_t rc;
    do { rc=waitpid(pid,&status,WNOHANG); } while (rc < 0 && errno==EINTR);
    if (!rc) return -1;
    if (rc != pid) return -2;
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128+WTERMSIG(status);
    return -2;
}
static int native_child_kill(int fd, pid_t pid) {
    /* Numeric fallback only for our own still-unreaped direct child when
       pidfd acquisition failed. Its PID cannot be recycled until we reap it. */
    int rc=fd>=0 ? (int)syscall(SYS_pidfd_send_signal,fd,SIGKILL,NULL,0) : kill(pid,SIGKILL);
    return !rc || errno==ESRCH ? 0 : -1;
}
static int native_child_wait_sigchld(pid_t pid, int timeout_ms) {
    sigset_t chld, oldmask;
    if (sigemptyset(&chld) || sigaddset(&chld, SIGCHLD) ||
        sigprocmask(SIG_BLOCK, &chld, &oldmask)) {
        int status;
        pid_t rc;
        do { rc = waitpid(pid, &status, 0); } while (rc < 0 && errno == EINTR);
        if (rc != pid) return -2;
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
        return -2;
    }
    int sfd = signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK);
    int res = native_child_reap(pid);
    if (res == -1) {
        if (sfd >= 0) {
            struct timespec ts;
            int64_t now = clock_gettime(CLOCK_MONOTONIC, &ts) == 0
                ? (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 : -1;
            int64_t deadline = (now >= 0 && timeout_ms > 0) ? now + (int64_t)timeout_ms : now;
            while (res == -1 && now >= 0) {
                int64_t left = deadline - now;
                if (left <= 0) break;
                int wait_ms = left > INT_MAX ? INT_MAX : (int)left;
                struct pollfd pfd = {sfd, POLLIN, 0};
                int prc = poll(&pfd, 1, wait_ms);
                if (prc < 0 && errno == EINTR) {
                    now = clock_gettime(CLOCK_MONOTONIC, &ts) == 0
                        ? (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 : -1;
                    continue;
                }
                if (prc <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) break;
                if (pfd.revents & POLLIN) {
                    struct signalfd_siginfo info;
                    for (;;) {
                        ssize_t n = read(sfd, &info, sizeof info);
                        if (n == (ssize_t)sizeof info) continue;
                        if (n < 0 && errno == EINTR) continue;
                        break;
                    }
                }
                res = native_child_reap(pid);
                if (res != -1) break;
                now = clock_gettime(CLOCK_MONOTONIC, &ts) == 0
                    ? (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 : -1;
            }
            if (res == -1) res = native_child_reap(pid);
        } else {
            int status;
            pid_t rc;
            do { rc = waitpid(pid, &status, 0); } while (rc < 0 && errno == EINTR);
            if (rc != pid) res = -2;
            else if (WIFEXITED(status)) res = WEXITSTATUS(status);
            else if (WIFSIGNALED(status)) res = 128 + WTERMSIG(status);
            else res = -2;
        }
    }
    if (sfd >= 0) close(sfd);
    (void)sigprocmask(SIG_SETMASK, &oldmask, NULL);
    return res;
}
static void native_child_close(int fd) { if (fd>=0) close(fd); }
""".}

proc cancelRaw(): cint {.importc: "native_child_cancel_fd", nodecl.}
proc closeRaw(fd: cint) {.importc: "native_child_close", nodecl.}
# The C functions are static in this module's translation unit. Export
# Nim wrappers, not the private C symbols, to independently linked callers.
proc cancellationFd*(): cint = cancelRaw()
proc closeChildFd*(fd: cint) = closeRaw(fd)
proc spawnRaw(path: cstring; argv, env: cstringArray; pid: ptr cint): cint
  {.importc: "native_child_spawn", nodecl.}
proc pinRaw(pid: cint): cint {.importc: "native_child_pin", nodecl.}
proc pollRaw(child, cancel, timeout: cint): cint {.importc: "native_child_poll", nodecl.}
proc reapRaw(pid: cint): cint {.importc: "native_child_reap", nodecl.}
proc killRaw(fd, pid: cint): cint {.importc: "native_child_kill", nodecl.}
proc waitSigchldRaw(pid, timeoutMs: cint): cint {.importc: "native_child_wait_sigchld", nodecl.}

proc runQuietBounded*(argv, environment: seq[string]; milliseconds: int;
                      cancelFd: cint): ChildResult =
  if argv.len == 0 or argv[0].len < 2 or argv[0][0] != '/':
    raise newException(ValueError, "absolute owned-child executable required")
  for argument in argv:
    if '\0' in argument: raise newException(ValueError, "invalid owned-child argument")
  for field in environment:
    if '\0' in field: raise newException(ValueError, "invalid owned-child environment")
  let deadline = deadlineAfter(milliseconds)
  if cancelFd >= 0 and pollRaw(-1, cancelFd, 0) != 0:
    return ChildResult(kind: childCancelled)
  let vector = allocCStringArray(argv)
  defer: deallocCStringArray(vector)
  let env = allocCStringArray(environment)
  defer: deallocCStringArray(env)
  var pid: cint
  if spawnRaw(argv[0].cstring, vector, env, addr pid) != 0:
    return ChildResult(kind: childSpawnFailed)
  result = ChildResult(kind: childWaitFailed, started: true)
  let pidfd = pinRaw(pid)
  defer: closeChildFd(pidfd)
  try:
    if pidfd >= 0:
      while true:
        let remaining = remainingMillis(deadline)
        if remaining == 0:
          result.kind = childTimedOut
          break
        case pollRaw(pidfd, cancelFd, cint(remaining))
        of -2: continue
        of 0:
          result.kind = childTimedOut
          break
        of 2:
          result.kind = childCancelled
          break
        of 1:
          let status = reapRaw(pid)
          if status >= 0:
            return ChildResult(kind: childExited, status: int(status), started: true)
          if status == -2:
            return ChildResult(kind: childCleanupUncertain, started: true)
          continue
        else: break

  except IOError:
    # A clock/readiness error after spawn is still an owned-child failure.
    result.kind = childWaitFailed

  # No competing reaper: prove retirement before returning. A failed
  # pin, cancellation or deadline does not permit an unbounded wait.
  let existing = reapRaw(pid)
  if existing >= 0: return
  if existing == -2 or killRaw(pidfd, pid) != 0:
    result.kind = childCleanupUncertain
    return
  try:
    let cleanupDeadline = deadlineAfter(3000)
    while true:
      let status = reapRaw(pid)
      if status >= 0: return
      let remaining = remainingMillis(cleanupDeadline)
      if status == -2 or remaining == 0:
        result.kind = childCleanupUncertain
        return
      if pidfd >= 0:
        let ready = pollRaw(pidfd, -1, cint(remaining))
        if ready < 0 and ready != -2:
          result.kind = childCleanupUncertain
          return
      else:
        # Exceptional failed-pidfd cleanup: bounded signalfd(SIGCHLD) wait, zero sleep().
        let waited = waitSigchldRaw(pid, cint(remaining))
        if waited >= 0: return
        if waited == -2:
          result.kind = childCleanupUncertain
          return
  except IOError:
    result.kind = childCleanupUncertain
