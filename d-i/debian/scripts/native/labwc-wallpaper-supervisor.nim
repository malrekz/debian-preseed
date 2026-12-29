# Resident wallpaper lifecycle owner. Selection and durable state writes
# remain in labwc-wallpaper-control; this executable never mutates appearance
# configuration. The short liveness probe is not a Wayland frame acknowledgement.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native wallpaper supervisor target".}
import std/[monotimes, os, posix, strutils, unicode]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#ifndef O_PATH
#define O_PATH 010000000
#endif
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
static sigset_t wall_previous, wall_signals;

static int wall_signal_fd(void) {
    if (close_range(3, ~0U, 0)) return -1;
    for (int i = 0; i < 3; ++i)
        if (fcntl(i, F_GETFD) < 0) return -1;
    const int signals[] = {SIGCHLD, SIGHUP, SIGINT, SIGTERM};
    sigemptyset(&wall_signals);
    for (unsigned i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        sigaddset(&wall_signals, signals[i]);
    if (sigprocmask(SIG_BLOCK, &wall_signals, &wall_previous)) return -1;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    for (unsigned i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        if (sigaction(signals[i], &action, NULL)) return -1;
    return signalfd(-1, &wall_signals, SFD_CLOEXEC | SFD_NONBLOCK);
}
static int wall_next_signal(int fd) {
    struct signalfd_siginfo info;
    ssize_t n = read(fd, &info, sizeof info);
    if (n == sizeof info) return (int)info.ssi_signo;
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
    return -1;
}
static int wall_private_dir(int fd, uid_t uid, int allow_root) {
    struct stat s;
    return !fstat(fd, &s) && S_ISDIR(s.st_mode) &&
           (s.st_uid == uid || (allow_root && s.st_uid == 0)) &&
           !(s.st_mode & 0022);
}
static int wall_state_dir(const char *home) {
    char path[PATH_MAX];
    int n = snprintf(path, sizeof path, "%s/.local/state/labwc", home);
    if (n < 0 || (size_t)n >= sizeof path || home[0] != '/' || !home[1])
        return -1;
    int fd = open("/", O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    uid_t uid = getuid();
    const char *p = path + 1;
    while (*p) {
        while (*p == '/') ++p;
        if (!*p) break;
        const char *slash = strchr(p, '/');
        size_t len = slash ? (size_t)(slash - p) : strlen(p);
        if (!len || len > NAME_MAX) goto fail;
        char part[NAME_MAX + 1];
        memcpy(part, p, len);
        part[len] = '\0';
        if (!strcmp(part, ".") || !strcmp(part, "..")) goto fail;
        const char *rest = slash ? slash + 1 : "";
        while (*rest == '/') ++rest;
        int flags = (*rest ? O_PATH : O_RDONLY) | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC;
        int next = openat(fd, part, flags);
        if (next < 0 && errno == ENOENT) {
            if (mkdirat(fd, part, 0700) && errno != EEXIST) goto fail;
            next = openat(fd, part, flags);
        }
        if (next < 0) goto fail;
        close(fd);
        fd = next;
        if (!wall_private_dir(fd, uid, 1)) goto fail;
        p = rest;
    }
    if (!wall_private_dir(fd, uid, 0) || fchmod(fd, 0700)) goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}
static int wall_lock(int dir) {
    int fd = openat(dir, ".swaybg.lock",
                    O_RDWR | O_CREAT | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK, 0600);
    if (fd < 0) return -1;
    struct stat s;
    if (fstat(fd, &s) || !S_ISREG(s.st_mode) || s.st_uid != getuid() ||
        s.st_nlink != 1 || (s.st_mode & 07777) != 0600 ||
        flock(fd, LOCK_EX | LOCK_NB)) {
        close(fd);
        return -1;
    }
    return fd;
}
/* Returns 1 only for a missing request; invalid or unstable input is -1.
 * Keep all state reads relative to the same pinned directory as the watch. */
static int wall_current(int dir, char *out, size_t capacity) {
    if (capacity < 4097) return -1;
    int fd = openat(dir, "wallpaper", O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? 1 : -1;
    struct stat a, b;
    int rc = -1;
    if (fstat(fd, &a) || !S_ISREG(a.st_mode) || a.st_uid != getuid() ||
        a.st_nlink != 1 || (a.st_mode & 0077) || a.st_size <= 0 || a.st_size > 4096)
        goto done;
    size_t used = 0;
    for (unsigned tries = 0; tries < 64 && used < (size_t)a.st_size; ++tries) {
        ssize_t n = read(fd, out + used, (size_t)a.st_size - used);
        if (n < 0 && errno == EINTR) continue;
        if (n <= 0) goto done;
        used += (size_t)n;
    }
    if (used != (size_t)a.st_size || fstat(fd, &b) ||
        a.st_dev != b.st_dev || a.st_ino != b.st_ino || a.st_size != b.st_size ||
        a.st_mtim.tv_sec != b.st_mtim.tv_sec || a.st_mtim.tv_nsec != b.st_mtim.tv_nsec ||
        a.st_ctim.tv_sec != b.st_ctim.tv_sec || a.st_ctim.tv_nsec != b.st_ctim.tv_nsec ||
        memchr(out, 0, used)) goto done;
    if (out[used-1] == '\n') --used;
    if (!used || memchr(out, '\n', used) || memchr(out, '\r', used)) goto done;
    out[used] = 0;
    rc = 0;
done:
    close(fd);
    return rc;
}
static int wall_below(const char *path, const char *root) {
    size_t n = strlen(root);
    return !strncmp(path, root, n) && path[n] == '/' && path[n+1];
}
/* Resolve only the requested image, then check its exact owner and signature.
 * Personal gallery components are opened without following directory links. */
static int wall_image(const char *value, const char *home, const char *gallery,
                      char *out, size_t capacity) {
    if (value[0] != '/' || strlen(value) >= 4096 ||
        strchr(value, '\r') || strchr(value, '\n')) return -1;
    char canonical[PATH_MAX];
    if (!realpath(value, canonical) || strlen(canonical) >= capacity) return -1;
    int fd = -1;
    uid_t owner = 0;
    if (wall_below(canonical, gallery)) {
        fd = open(canonical, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
    } else {
        char pictures[PATH_MAX], parts[PATH_MAX];
        int n = snprintf(pictures, sizeof pictures, "%s/Pictures", home);
        if (n < 0 || (size_t)n >= sizeof pictures || !wall_below(canonical, pictures))
            return -1;
        owner = getuid();
        int dir = open(pictures, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
        if (dir < 0) return -1;
        memcpy(parts, canonical + strlen(pictures) + 1,
               strlen(canonical + strlen(pictures) + 1) + 1);
        char *save = NULL;
        for (char *part = strtok_r(parts, "/", &save); part;) {
            if (!wall_private_dir(dir, owner, 0)) break;
            char *next = strtok_r(NULL, "/", &save);
            if (!next) {
                fd = openat(dir, part, O_RDONLY | O_NOFOLLOW | O_CLOEXEC | O_NONBLOCK);
                break;
            }
            int child = openat(dir, part, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (child < 0) break;
            close(dir);
            dir = child;
            part = next;
        }
        close(dir);
    }
    if (fd < 0) return -1;
    struct stat s;
    unsigned char sig[8];
    static const unsigned char png[8] = {137,80,78,71,13,10,26,10};
    int rc = -1;
    if (!fstat(fd, &s) && S_ISREG(s.st_mode) && s.st_uid == owner &&
        s.st_nlink == 1 && !(s.st_mode & 0133)) {
        ssize_t n = read(fd, sig, sizeof sig);
        if ((n == 8 && !memcmp(sig, png, 8)) ||
            (n >= 3 && sig[0] == 255 && sig[1] == 216 && sig[2] == 255)) {
            memcpy(out, canonical, strlen(canonical) + 1);
            rc = 0;
        }
    }
    close(fd);
    return rc;
}
static int wall_watch(int dir) {
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) return -1;
    char path[128];
    int n = snprintf(path, sizeof path, "__INSTALLER_PATH_DIR_PROC__/self/fd/%d", dir);
    if (n < 0 || (size_t)n >= sizeof path ||
        inotify_add_watch(fd, path, IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM |
            IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF | IN_ONLYDIR) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}
static int wall_changed(int fd) {
    union { struct inotify_event align; char data[65536]; } buffer;
    ssize_t n = read(fd, buffer.data, sizeof buffer.data);
    if (n < 0) return errno == EAGAIN || errno == EINTR ? 0 : -1;
    if (!n) return -1;
    int changed = 0;
    size_t offset = 0;
    while (offset < (size_t)n) {
        if ((size_t)n - offset < sizeof(struct inotify_event)) return -1;
        const struct inotify_event *e = (const void *)(buffer.data + offset);
        if (e->len > (size_t)n - offset - sizeof *e) return -1;
        if (e->mask & (IN_DELETE_SELF | IN_MOVE_SELF | IN_IGNORED)) return -1;
        if (e->mask & IN_Q_OVERFLOW) changed = 1;
        if (e->len) {
            if (!memchr(e->name, 0, e->len)) return -1;
            if (!strcmp(e->name, "wallpaper")) changed = 1;
        }
        offset += sizeof *e + e->len;
    }
    return changed;
}
static int wall_events(int sigfd, int watch, int timeout) {
    struct pollfd fds[2] = {{sigfd,POLLIN,0}, {watch,POLLIN,0}};
    int rc = poll(fds, 2, timeout);
    if (rc < 0) return errno == EINTR ? 0 : -1;
    if ((fds[0].revents | fds[1].revents) & (POLLERR | POLLHUP | POLLNVAL))
        return -1;
    return (fds[0].revents ? 1 : 0) | (fds[1].revents ? 2 : 0);
}
static int wall_spawn(const char *command, char *const argv[], pid_t *pid, int *pidfd) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int rc = posix_spawn_file_actions_init(&actions);
    if (rc) return rc;
    rc = posix_spawnattr_init(&attrs);
    if (rc) { posix_spawn_file_actions_destroy(&actions); return rc; }
    sigset_t mask = wall_previous;
    sigdelset(&mask, SIGCHLD); sigdelset(&mask, SIGHUP);
    sigdelset(&mask, SIGINT); sigdelset(&mask, SIGTERM);
    if (!(rc = posix_spawnattr_setsigmask(&attrs, &mask)) &&
        !(rc = posix_spawnattr_setsigdefault(&attrs, &wall_signals)) &&
        !(rc = posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)) &&
        !(rc = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)) &&
        !(rc = posix_spawn_file_actions_addclosefrom_np(&actions, 3))) {
        rc = posix_spawn(pid, command, &actions, &attrs, argv, environ);
        if (!rc) *pidfd = (int)syscall(SYS_pidfd_open, *pid, 0);
    }
    posix_spawnattr_destroy(&attrs);
    posix_spawn_file_actions_destroy(&actions);
    return rc;
}
static int wall_reap(pid_t pid, int *status) {
    pid_t rc;
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        rc = waitpid(pid, status, WNOHANG);
        if (rc >= 0 || errno != EINTR) break;
    }
    return rc == pid ? 1 : rc == 0 ? 0 : -1;
}
static void wall_wait_exit(pid_t pid, int pidfd, int timeout_ms) {
    if (timeout_ms <= 0) return;
    if (pidfd >= 0) {
        struct pollfd pf = {pidfd, POLLIN, 0};
        int prc = poll(&pf, 1, timeout_ms);
        if ((prc >= 0 && !(pf.revents & (POLLERR | POLLNVAL))) || errno == EINTR) return;
    }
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
static int wall_send(pid_t pid, int pidfd, int signo) {
    /* Called only after waitpid(WNOHANG) proves direct-child ownership;
     * a live or unreaped direct child pins the numeric identity. */
    int rc = pidfd >= 0 ? (int)syscall(SYS_pidfd_send_signal, pidfd, signo, NULL, 0)
                       : kill(pid, signo);
    return rc == 0 || errno == ESRCH ? 0 : -1;
}
static int wall_status(int status) {
    return WIFEXITED(status) ? WEXITSTATUS(status) :
           WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
}
""".}
proc signalFd(): cint {.importc: "wall_signal_fd", nodecl.}
proc nextSignal(fd: cint): cint {.importc: "wall_next_signal", nodecl.}
proc stateDir(home: cstring): cint {.importc: "wall_state_dir", nodecl.}
proc lockState(dir: cint): cint {.importc: "wall_lock", nodecl.}
proc current(dir: cint, output: cstring, capacity: csize_t): cint {.importc: "wall_current", nodecl.}
proc image(value, home, gallery, output: cstring, capacity: csize_t): cint
  {.importc: "wall_image", nodecl.}
proc watchState(dir: cint): cint {.importc: "wall_watch", nodecl.}
proc changed(fd: cint): cint {.importc: "wall_changed", nodecl.}
proc events(sigfd, watch, timeout: cint): cint {.importc: "wall_events", nodecl.}
proc spawn(command: cstring, argv: cstringArray, pid: ptr Pid, pidfd: ptr cint): cint
  {.importc: "wall_spawn", nodecl.}
proc reap(pid: Pid, status: ptr cint): cint {.importc: "wall_reap", nodecl.}
proc waitExitFallback(pid: Pid, pidfd, timeout: cint) {.importc: "wall_wait_exit", nodecl.}
proc send(pid: Pid, pidfd, signo: cint): cint {.importc: "wall_send", nodecl.}
proc exitStatus(status: cint): cint {.importc: "wall_status", nodecl.}

const
  gallery = "__INSTALLER_PATH_DIR_USR_SHARE_BACKGROUNDS__/desktop"
  backend = "__INSTALLER_PATH_DIR_USR__/bin/swaybg"
  never = high(int64)
type Child = object
  pid: Pid
  pidfd: cint
  path: string
  cleanupAttempted: bool

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000
proc waitMs(deadline: int64): cint =
  if deadline == never: return -1
  cint(min(int64(high(cint)), max(0'i64, deadline - nowMs())))

proc drain(fd: cint, stopping: var bool): bool =
  var sigRem = 32
  while sigRem > 0:
    dec sigRem
    let number = nextSignal(fd)
    if number < 0: return false
    if number == 0: break
    if number in [SIGHUP, SIGINT, SIGTERM]: stopping = true
  true

proc observe(child: var Child, status: var cint): cint =
  if child.pid <= 0: return 0
  result = reap(child.pid, addr status)
  if result != 0:
    if child.pidfd >= 0: discard posix.close(child.pidfd)
    child = Child(pidfd: -1)

proc stopChild(child: var Child, fd: cint, stopping: var bool): bool =
  var status: cint
  let observed = observe(child, status)
  if observed < 0: return false
  if child.pid <= 0: return true
  # Failure paths enter the outer finally block as well. Never start a
  # second TERM/KILL budget against the same unreaped child.
  if child.cleanupAttempted: return false
  child.cleanupAttempted = true
  result = true
  let started = nowMs()
  for phase in 0..1:
    let signo = if phase == 0: SIGTERM else: SIGKILL
    if send(child.pid, child.pidfd, signo) != 0: result = false
    let deadline = started + (if phase == 0: 1500'i64 else: 2000'i64)
    while child.pid > 0:
      let state = observe(child, status)
      if state < 0: return false
      if child.pid <= 0: return result
      if nowMs() >= deadline: break
      if events(fd, -1, waitMs(deadline)) < 0 or not drain(fd, stopping):
        result = false
        waitExitFallback(child.pid, child.pidfd, waitMs(deadline))
  if child.pidfd >= 0:
    discard posix.close(child.pidfd)
    child.pidfd = -1
  return false

proc verified(value, home: string): string =
  var output: array[4097, char]
  if image(value.cstring, home.cstring, gallery.cstring,
           cast[cstring](addr output[0]), csize_t(output.len)) != 0:
    raise newException(ValueError, "wallpaper is not a validated PNG or JPEG")
  result = $cast[cstring](addr output[0])

proc desired(dir: cint, home, defaultImage: string): string =
  var output: array[4097, char]
  let rc = current(dir, cast[cstring](addr output[0]), csize_t(output.len))
  if rc == 1: return defaultImage
  if rc != 0: raise newException(ValueError, "unsafe wallpaper request")
  let value = $cast[cstring](addr output[0])
  if validateUtf8(value) != -1: raise newException(ValueError, "invalid wallpaper request encoding")
  verified(value, home)

proc start(path: string): Child =
  let argv = allocCStringArray(@[backend, "-m", "fill", "-i", path])
  defer: deallocCStringArray(argv)
  result = Child(pidfd: -1, path: path)
  if spawn(argv[0], argv, addr result.pid, addr result.pidfd) != 0:
    raise newException(IOError, "wallpaper backend could not start")

proc supervise(home, defaultImage: string): int =
  let sigfd = signalFd()
  if sigfd < 0: raise newException(IOError, "wallpaper signal channel unavailable")
  defer: discard posix.close(sigfd)
  let dir = stateDir(home.cstring)
  if dir < 0: raise newException(IOError, "unsafe wallpaper state directory")
  defer: discard posix.close(dir)
  let lock = lockState(dir)
  if lock < 0: raise newException(IOError, "wallpaper supervisor lock unavailable")
  defer: discard posix.close(lock)
  let watch = watchState(dir)
  if watch < 0: raise newException(IOError, "wallpaper state watch unavailable")
  defer: discard posix.close(watch)
  let fallback = verified(defaultImage, home)
  var active = Child(pidfd: -1)
  var candidate = Child(pidfd: -1)
  var stopping = false
  var due = nowMs()
  var probeUntil = never
  var retry = 2000'i64
  result = 1
  try:
    while not stopping:
      if not drain(sigfd, stopping): raise newException(IOError, "wallpaper signal channel failed")
      if stopping: break
      let now = nowMs()
      var status: cint
      let activeState = observe(active, status)
      if activeState < 0: raise newException(IOError, "wallpaper child ownership lost")
      if activeState == 1:
        stderr.writeLine("wallpaper: backend exited with status " & $exitStatus(status))
        due = min(due, now + retry)
        retry = min(retry * 2, 30000'i64)
      let candidateState = observe(candidate, status)
      if candidateState < 0: raise newException(IOError, "wallpaper replacement ownership lost")
      if candidateState == 1:
        stderr.writeLine("wallpaper: replacement failed (" & $exitStatus(status) & "); retaining previous background")
        probeUntil = never
        due = min(due, now + retry)
        retry = min(retry * 2, 30000'i64)
      if candidate.pid > 0 and now >= probeUntil:
        if due != never and active.pid > 0:
          # A new request arrived during the probe; do not promote stale state.
          if not stopChild(candidate, sigfd, stopping):
            raise newException(IOError, "wallpaper replacement cleanup outcome unknown")
        else:
          if not stopChild(active, sigfd, stopping):
            raise newException(IOError, "wallpaper backend cleanup outcome unknown")
          active = candidate
          candidate = Child(pidfd: -1)
          retry = 2000
        probeUntil = never
      if stopping: break
      if candidate.pid <= 0 and nowMs() >= due:
        due = never
        try:
          var path: string
          try: path = desired(dir, home, fallback)
          except CatchableError:
            if active.pid > 0: raise
            stderr.writeLine("wallpaper: invalid saved request; using system default")
            path = fallback
          if path != active.path:
            candidate = start(path)
            probeUntil = nowMs() + 500
        except CatchableError:
          stderr.writeLine("wallpaper: request rejected; keeping previous background")
          due = nowMs() + retry
          retry = min(retry * 2, 30000'i64)
      # No healthy-path heartbeat. A direct-child SIGCHLD or an inotify event
      # wakes the owner; only actual retry/debounce/probe deadlines arm a timer.
      let deadline = if candidate.pid > 0: probeUntil else: due
      let ready = events(sigfd, watch, waitMs(deadline))
      if ready < 0: raise newException(IOError, "wallpaper event channel failed")
      if (ready and 2) != 0:
        let state = changed(watch)
        if state < 0: raise newException(IOError, "wallpaper state directory was replaced")
        if state == 1: due = nowMs() + 250
    result = 0
  finally:
    let candidateClean = stopChild(candidate, sigfd, stopping)
    let activeClean = stopChild(active, sigfd, stopping)
    if not candidateClean or not activeClean:
      stderr.writeLine("wallpaper: cleanup outcome unknown; service cgroup owns remaining children")
      result = 1

when isMainModule:
  let args = commandLineParams()
  if args.len != 1 or not args[0].startsWith("/"):
    quit(2)
  let home = strutils.strip(getEnv("HOME"), leading = false, chars = {'/'})
  if not home.startsWith("/") or home.len < 2 or '\r' in home or '\n' in home:
    quit(1)
  try:
    quit(supervise(home, args[0]))
  except CatchableError as exc:
    stderr.writeLine("wallpaper: " & exc.msg)
    quit(1)
