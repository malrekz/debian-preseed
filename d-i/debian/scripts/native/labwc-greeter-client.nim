# Fixed greeter child owner. The existing session and GTK clients retain
# authentication, Wayland configuration and power authorization.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native greeter supervisor target".}
import std/[monotimes, os, posix]
when defined(greeterSession):
  import std/strutils

{.emit: """
#include <errno.h>
#include <dirent.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <sys/signalfd.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
static sigset_t greeter_previous_mask, greeter_signals;

static int greeter_signal_fd(void) {
    const int signals[] = {SIGCHLD, SIGHUP, SIGINT, SIGTERM};
    /* Keep only standard streams; a private readiness pipe must never
     * replace a missing standard descriptor. */
    if (close_range(3, ~0U, 0)) return -1;
    for (int i = 0; i < 3; ++i) {
        if (fcntl(i, F_GETFD) < 0) {
            if (errno != EBADF) return -1;
            int fd = open("/dev/null", i == 0 ? O_RDONLY : O_WRONLY);
            if (fd < 0) return -1;
            if (fd != i) { close(fd); return -1; }
        }
    }
    sigemptyset(&greeter_signals);
    for (unsigned i = 0; i < sizeof(signals)/sizeof(signals[0]); ++i)
        sigaddset(&greeter_signals, signals[i]);
    if (sigprocmask(SIG_BLOCK, &greeter_signals, &greeter_previous_mask)) return -1;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    for (unsigned i = 0; i < sizeof(signals)/sizeof(signals[0]); ++i)
        if (sigaction(signals[i], &action, NULL)) return -1;
    return signalfd(-1, &greeter_signals, SFD_CLOEXEC | SFD_NONBLOCK);
}
static int greeter_next_signal(int fd) {
    struct signalfd_siginfo info;
    ssize_t n = read(fd, &info, sizeof(info));
    if (n == sizeof(info)) return (int)info.ssi_signo;
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
    return -1;
}
/* stdout mode: 0 inherit, 1 readiness pipe, 2 discard, 3 inherit all.
 * The compositor uses mode 3 to preserve the existing greetd streams. Child stdout
 * remains blocking; only the supervisor's readiness reader is nonblocking. */
static int greeter_spawn(const char *command, char *const argv[], int mode,
                         int *reader, pid_t *pid) {
    int pipefd[2] = {-1,-1};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int actions_ok = 0, attrs_ok = 0, rc = 0;
    if (mode == 1) {
        if (pipe2(pipefd, O_CLOEXEC)) return errno;
        if (fcntl(pipefd[0], F_SETFL, O_NONBLOCK)) { rc = errno; goto cleanup; }
    }
    if ((rc = posix_spawn_file_actions_init(&actions))) goto cleanup;
    actions_ok = 1;
    if ((rc = posix_spawnattr_init(&attrs))) goto cleanup;
    attrs_ok = 1;
    sigset_t child_mask = greeter_previous_mask, child_default = greeter_signals;
    sigdelset(&child_mask, SIGCHLD);
    sigdelset(&child_mask, SIGHUP);
    sigdelset(&child_mask, SIGINT);
    sigdelset(&child_mask, SIGTERM);
    sigdelset(&child_mask, SIGPIPE);
    sigaddset(&child_default, SIGPIPE);
    if ((rc = posix_spawnattr_setsigmask(&attrs, &child_mask)) ||
        (rc = posix_spawnattr_setsigdefault(&attrs, &child_default)) ||
        (rc = posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)) ||
        (mode != 3 && (rc = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)))) goto cleanup;
    if (mode == 1 && (rc = posix_spawn_file_actions_adddup2(&actions, pipefd[1], 1))) goto cleanup;
    if (mode == 2 && (rc = posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0))) goto cleanup;
    if ((rc = posix_spawn_file_actions_addclosefrom_np(&actions, 3))) goto cleanup;
    rc = posix_spawn(pid, command, &actions, &attrs, argv, environ);
    if (!rc && mode == 1) { *reader = pipefd[0]; pipefd[0] = -1; }
cleanup:
    if (attrs_ok) posix_spawnattr_destroy(&attrs);
    if (actions_ok) posix_spawn_file_actions_destroy(&actions);
    for (int i = 0; i < 2; ++i) if (pipefd[i] >= 0) close(pipefd[i]);
    return rc;
}
static int greeter_events(int sigfd, int reader, int timeout) {
    struct pollfd fds[2] = {{sigfd,POLLIN,0}, {reader,POLLIN,0}};
    int rc = poll(fds, 2, timeout);
    if (rc < 0) return errno == EINTR ? 0 : -1;
    if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) return -1;
    return (fds[0].revents ? 1 : 0) | (fds[1].revents ? 2 : 0);
}
static int greeter_reap(pid_t pid, int *status) {
    pid_t rc;
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        rc = waitpid(pid, status, WNOHANG);
        if (rc < 0 && errno == EINTR) continue;
        return rc == pid ? 1 : rc == 0 ? 0 : -1;
    }
    return -1;
}
static void greeter_wait_exit(pid_t p0, pid_t p1, pid_t p2, int timeout_ms) {
    if (timeout_ms <= 0) return;
    pid_t pids[3] = {p0, p1, p2};
    struct pollfd pf[3];
    nfds_t n = 0;
    for (int i = 0; i < 3; ++i) {
        if (pids[i] > 0) {
            int pfd = (int)syscall(SYS_pidfd_open, pids[i], 0);
            if (pfd >= 0) {
                pf[n].fd = pfd;
                pf[n].events = POLLIN;
                pf[n].revents = 0;
                ++n;
            } else if (errno == ESRCH) {
                for (nfds_t j = 0; j < n; ++j) close(pf[j].fd);
                return;
            }
        }
    }
    if (n > 0) {
        int prc = poll(pf, n, timeout_ms);
        for (nfds_t i = 0; i < n; ++i) close(pf[i].fd);
        if (prc >= 0 || errno == EINTR) return;
    }
    sigset_t chld;
    sigemptyset(&chld);
    sigaddset(&chld, SIGCHLD);
    int sfd = signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK);
    if (sfd >= 0) {
        struct pollfd spf = {sfd, POLLIN, 0};
        int prc = poll(&spf, 1, timeout_ms);
        if (prc > 0 && (spf.revents & POLLIN)) {
            struct signalfd_siginfo info;
            while (read(sfd, &info, sizeof info) == (ssize_t)sizeof info) {}
        }
        close(sfd);
        if (prc >= 0 || errno == EINTR) return;
    }
    struct timespec ts = {timeout_ms / 1000, (long)(timeout_ms % 1000) * 1000000L};
    (void)sigtimedwait(&chld, NULL, &ts);
}
static int greeter_status(int status) {
    return WIFEXITED(status) ? WEXITSTATUS(status) :
           WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
}
/* The setup wrapper creates the private tree. Verify the same inode and
 * retain directory descriptors across the compositor lifetime. No symlink
 * or mount traversal is allowed during admission or recursive cleanup. */
static int greeter_open_child_dir(int parent, const char *name) {
    struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_XDEV
    };
    return (int)syscall(SYS_openat2, parent, name, &how, sizeof how);
}
static int greeter_same_directory(int parent, const char *name, int child,
                                  struct stat *identity) {
    struct stat named;
    return fstat(child, identity) == 0 &&
           fstatat(parent, name, &named, AT_SYMLINK_NOFOLLOW) == 0 &&
           S_ISDIR(identity->st_mode) && S_ISDIR(named.st_mode) &&
           identity->st_uid == getuid() && named.st_uid == getuid() &&
           identity->st_dev == named.st_dev && identity->st_ino == named.st_ino;
}
static int greeter_open_root(const char *runtime, const char *name,
                             uint64_t dev, uint64_t ino, int *parent, int *root) {
    struct stat st, identity;
    *parent = open(runtime, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (*parent < 0) return -1;
    if (fstat(*parent, &st) || st.st_uid != getuid() || (st.st_mode & 07777) != 0700)
        goto fail;
    *root = greeter_open_child_dir(*parent, name);
    if (*root < 0) goto fail;
    if (!greeter_same_directory(*parent, name, *root, &identity) ||
        (identity.st_mode & 07777) != 0700 ||
        (uint64_t)identity.st_dev != dev || (uint64_t)identity.st_ino != ino) {
        close(*root); *root = -1; goto fail;
    }
    return 0;
fail:
    close(*parent); *parent = -1;
    return -1;
}
static int greeter_purge(int fd, unsigned depth, unsigned *budget) {
    if (depth > 32) return -1;
    int copy = fcntl(fd, F_DUPFD_CLOEXEC, 3);
    if (copy < 0) return -1;
    DIR *dir = fdopendir(copy);
    if (!dir) { close(copy); return -1; }
    int result = 0;
    for (;;) {
        errno = 0;
        struct dirent *entry = readdir(dir);
        if (!entry) { if (errno) result = -1; break; }
        const char *name = entry->d_name;
        if (!strcmp(name, ".") || !strcmp(name, "..")) continue;
        if (!*budget) { result = -1; break; }
        --*budget;
        struct stat st;
        if (fstatat(fd, name, &st, AT_SYMLINK_NOFOLLOW)) {
            if (errno == ENOENT) continue;
            result = -1; break;
        }
        if (S_ISDIR(st.st_mode)) {
            int child = greeter_open_child_dir(fd, name);
            struct stat identity;
            if (child < 0) { result = -1; break; }
            if (!greeter_same_directory(fd, name, child, &identity) ||
                st.st_dev != identity.st_dev || st.st_ino != identity.st_ino ||
                greeter_purge(child, depth + 1, budget) ||
                !greeter_same_directory(fd, name, child, &identity) ||
                unlinkat(fd, name, AT_REMOVEDIR)) result = -1;
            close(child);
        } else if (unlinkat(fd, name, 0) && errno != ENOENT) result = -1;
        if (result) break;
    }
    if (closedir(dir)) result = -1;
    return result;
}
static int greeter_cleanup_root(int parent, const char *name, int root) {
    struct stat identity;
    unsigned budget = 8192;
    if (!greeter_same_directory(parent, name, root, &identity) ||
        greeter_purge(root, 0, &budget) ||
        !greeter_same_directory(parent, name, root, &identity)) return -1;
    return unlinkat(parent, name, AT_REMOVEDIR);
}
""".}
proc signalFd(): cint {.importc: "greeter_signal_fd", nodecl.}
proc nextSignal(fd: cint): cint {.importc: "greeter_next_signal", nodecl.}
proc spawn(command: cstring, argv: cstringArray, mode: cint, reader: ptr cint,
           pid: ptr Pid): cint {.importc: "greeter_spawn", nodecl.}
proc events(sigfd, reader, timeout: cint): cint {.importc: "greeter_events", nodecl.}
proc reap(pid: Pid, status: ptr cint): cint {.importc: "greeter_reap", nodecl.}
proc waitExitFallback(p0, p1, p2: Pid, timeout: cint) {.importc: "greeter_wait_exit", nodecl.}
proc exitStatus(status: cint): cint {.importc: "greeter_status", nodecl.}

when not defined(greeterSession):
  const
    outputWatcher = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-greeter-output"
    powerHelper = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-greeter-power"
    gtkGreeter = "__INSTALLER_PATH_DIR_USR__/bin/gtkgreet"
    cssPath = "__INSTALLER_PATH_DIR_ETC__/greetd/gtkgreet.css"
    x11Names = ["DISPLAY", "XAUTHORITY", "WLR_XWAYLAND", "XWAYLAND", "XWAYLAND_PATH",
      "XWAYLAND_NO_GLAMOR", "XWAYLAND_FORCE_SCALE", "XWAYLAND_RESTART_DELAY",
      "_XWAYLAND_GLOBAL_OUTPUT_SCALE", "WINDOWID", "SESSION_MANAGER", "DESKTOP_STARTUP_ID"]

type Child = object
  pid: Pid
  status: cint

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000

proc reapChildren(children: var array[3, Child]): bool =
  result = true
  for child in children.mitems:
    if child.pid <= 0: continue
    let state = reap(child.pid, addr child.status)
    if state != 0:
      # An unknown identity must never be signalled later. Retain the
      # failure outcome, but continue to reap all other owned children.
      child.pid = 0
      if state < 0: result = false

proc live(children: array[3, Child]): bool =
  for child in children:
    if child.pid > 0: return true

proc drainSignals(fd: cint, stopping: var cint): bool =
  var sigRem = 32
  while sigRem > 0:
    dec sigRem
    let number = nextSignal(fd)
    if number < 0: return false
    if number == 0: return true
    if number in [SIGHUP, SIGINT, SIGTERM] and stopping == 0:
      stopping = number
  return true

proc start(child: var Child, command: seq[string], mode: cint, reader: var cint): cint =
  let args = allocCStringArray(command)
  defer: deallocCStringArray(args)
  var pid: Pid
  result = spawn(args[0], args, mode, addr reader, addr pid)
  if result == 0: child.pid = pid

proc stopAll(children: var array[3, Child], fd: cint): bool =
  result = reapChildren(children)
  for phase in 0..1:
    let number = if phase == 0: SIGTERM else: SIGKILL
    for child in children:
      if child.pid > 0 and kill(child.pid, number) != 0 and osLastError() != OSErrorCode(ESRCH):
        result = false
    let deadline = nowMs() + (if phase == 0: 5000'i64 else: 2000'i64)
    while live(children) and nowMs() < deadline:
      let remaining = cint(max(0'i64, deadline - nowMs()))
      let ready = events(fd, -1, remaining)
      var ignored = 0.cint
      if ready < 0 or not drainSignals(fd, ignored):
        result = false
        waitExitFallback(children[0].pid, children[1].pid, children[2].pid,
                         cint(max(0'i64, deadline - nowMs())))
      if not reapChildren(children): result = false
    if not live(children): return
  result = false

when not defined(greeterSession):
  proc supervise(command: string): int =
    for name in x11Names: delEnv(name)
    delEnv("LABWC_GREETER_OWNER_PID")
    let fd = signalFd()
    if fd < 0: return 1
    defer: discard posix.close(fd)
    var children: array[3, Child]
    var reader = -1.cint
    var stopping = 0.cint
    result = 1
    try:
      # Preserve the fixed parent identity consumed by the output watcher.
      # No shell expansion; gtkgreet receives the session command unchanged.
      if not drainSignals(fd, stopping): return 1
      if stopping != 0: return int(128 + stopping)
      putEnv("LABWC_GREETER_OWNER_PID", $getpid())
      let outputStatus = start(children[0], @[outputWatcher, "--watch"], 1, reader)
      delEnv("LABWC_GREETER_OWNER_PID")
      if outputStatus == 0:
        let deadline = nowMs() + 3000
        var line = ""
        while stopping == 0 and nowMs() < deadline and line.len < 64:
          let ready = events(fd, reader, cint(max(0'i64, deadline - nowMs())))
          if ready < 0 or not drainSignals(fd, stopping): return 1
          if not reapChildren(children): return 1
          if stopping != 0: break
          if (ready and 2) != 0:
            var buffer: array[64, char]
            let n = posix.read(reader, addr buffer[0], min(buffer.len, 64 - line.len))
            if n < 0:
              if osLastError() in [OSErrorCode(EINTR), OSErrorCode(EAGAIN)]: continue
              break
            if n == 0: break
            let offset = line.len
            line.setLen(offset + n)
            copyMem(addr line[offset], addr buffer[0], n)
            if '\n' in line: break
        # Keep the read end alive after the one readiness frame. Its closure
        # wakes the greeter watcher on supervisor exit, without parent polling.
        if line != "ready\n" and stopping == 0:
          stderr.writeLine("labwc-greeter-client: output selection deferred; retaining compositor outputs")
      else:
        stderr.writeLine("labwc-greeter-client: optional output helper failed errno=", outputStatus)
      if not drainSignals(fd, stopping): return 1
      if stopping != 0: return int(128 + stopping)
      let powerStatus = start(children[1], @[powerHelper], 2, reader)
      if powerStatus != 0:
        stderr.writeLine("labwc-greeter-client: optional power helper failed errno=", powerStatus)
      if not drainSignals(fd, stopping): return 1
      if stopping != 0: return int(128 + stopping)
      let gtkStatus = start(children[2], @[gtkGreeter, "-s", cssPath, "-c", command], 0, reader)
      if gtkStatus != 0:
        stderr.writeLine("labwc-greeter-client: authentication client failed errno=", gtkStatus)
        return 1
      while true:
        if not drainSignals(fd, stopping): return 1
        if stopping != 0: return int(128 + stopping)
        if not reapChildren(children): return 1
        if children[2].pid == 0: return int(exitStatus(children[2].status))
        if events(fd, -1, -1) < 0: return 1
    finally:
      if reader >= 0: discard posix.close(reader)
      if not stopAll(children, fd):
        stderr.writeLine("labwc-greeter-client: child cleanup incomplete")
        result = 1

  proc main(): int =
    let command = getEnv("LABWC_GREETER_SESSION_COMMAND")
    if paramCount() != 0 or command.len == 0:
      stderr.writeLine("labwc-greeter-client: missing session command or unsupported arguments")
      return 1
    try:
      return supervise(command)
    except CatchableError:
      stderr.writeLine("labwc-greeter-client: native supervisor failure")
      return 1

when defined(greeterSession):
  proc openRoot(runtime, name: cstring, dev, ino: uint64, parent, root: ptr cint): cint
    {.importc: "greeter_open_root", nodecl.}
  proc cleanupRoot(parent: cint, name: cstring, root: cint): cint
    {.importc: "greeter_cleanup_root", nodecl.}
  const
    runtimeBase = "__INSTALLER_PATH_DIR_RUN_USER__"
    compositor = "__INSTALLER_PATH_DIR_USR__/bin/labwc"
    client = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-greeter-client"

  proc sessionMain(): int =
    if paramCount() != 3 or getuid() == 0 or getuid() != geteuid(): return 1
    let name = paramStr(1)
    let prefix = "labwc-greeter." & $getuid() & "."
    if not name.startsWith(prefix) or name.len != prefix.len + 8: return 1
    for ch in name[prefix.len..^1]:
      if ch notin {'a'..'z','0'..'9','_'}: return 1
    for arg in [paramStr(2), paramStr(3)]:
      if arg.len notin 1..20: return 1
      for ch in arg:
        if ch notin {'0'..'9'}: return 1
    let runtime = runtimeBase / $getuid()
    let root = runtime / name
    # The setup owner supplies these fixed values; never accept an arbitrary
    # configuration root, command, runtime bus or desktop activation target.
    if getEnv("XDG_RUNTIME_DIR") != runtime or
       getEnv("XDG_CONFIG_HOME") != root / "config" or
       getEnv("HOME") != root & "__INSTALLER_PATH_DIR_HOME__" or
       getEnv("DBUS_SESSION_BUS_ADDRESS") != "unix:path=" & root / "no-session-bus" or
       getEnv("LABWC_SESSION_OWNER") != "greeter" or
       getEnv("LABWC_UPDATE_ACTIVATION_ENV") != "0" or
       getEnv("GTK_USE_PORTAL") != "0" or getEnv("GIO_USE_PORTALS") != "0": return 1
    let fd = signalFd()
    if fd < 0: return 1
    defer: discard posix.close(fd)
    var parent = -1.cint
    var directory = -1.cint
    if openRoot(runtime.cstring, name.cstring, uint64(parseBiggestUInt(paramStr(2))),
                uint64(parseBiggestUInt(paramStr(3))), addr parent, addr directory) != 0:
      return 1
    defer:
      discard posix.close(directory)
      discard posix.close(parent)
    var children: array[3, Child]
    var reader = -1.cint
    var stopping = 0.cint
    var known = true
    result = 1
    try:
      if not drainSignals(fd, stopping): return 1
      if stopping != 0: return int(128 + stopping)
      let status = start(children[0], @[compositor, "-C", root / "config/labwc",
                                       "-S", client], 3, reader)
      if status != 0:
        stderr.writeLine("labwc-greeter-supervisor: compositor spawn failed errno=", status)
        return 1
      while true:
        if not drainSignals(fd, stopping): return 1
        if not reapChildren(children):
          known = false
          return 1
        if stopping != 0: return int(128 + stopping)
        if children[0].pid == 0: return int(exitStatus(children[0].status))
        if events(fd, -1, -1) < 0: return 1
    finally:
      # No directory teardown while the compositor outcome is uncertain.
      # Use the same five-second TERM / two-second KILL reap as the client.
      if not stopAll(children, fd) or not known:
        stderr.writeLine("labwc-greeter-supervisor: child cleanup incomplete; private tree retained")
        result = 1
      elif cleanupRoot(parent, name.cstring, directory) != 0:
        stderr.writeLine("labwc-greeter-supervisor: private tree cleanup incomplete")
        result = 1

  try:
    quit(sessionMain())
  except CatchableError:
    stderr.writeLine("labwc-greeter-supervisor: invalid handoff or native failure")
    quit(1)
else:
  quit(main())
