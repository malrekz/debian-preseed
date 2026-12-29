# Same-PID handoff from the existing Fuzzel policy frontend. Own the native
# child, private input, lock, PID marker, diagnostics and selection lifecycle.
# No shell, arbitrary production executable, or runtime compilation.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native Fuzzel supervisor target".}
import std/[json, monotimes, os, posix, strutils, unicode]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
static int rootfd = -1, workfd = -1;
static struct stat work_identity, marker_identity;
static int marker_valid = 0;
static sigset_t previous_mask, managed_signals;
static int same_inode(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino;
}
static int private_dir(const struct stat *s) {
    return S_ISDIR(s->st_mode) && s->st_uid == getuid() && (s->st_mode & 07777) == 0700;
}
static int private_file(const struct stat *s) {
    return S_ISREG(s->st_mode) && s->st_uid == getuid() && s->st_nlink == 1 &&
           (s->st_mode & 07777) == 0600;
}
static int handoff_admit(const char *root, const char *leaf, int lockfd) {
    struct stat s, named;
    if (lockfd < 3 || !root || !leaf) return -1;
    rootfd = open(root, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (rootfd < 0 || fstat(rootfd, &s) || !private_dir(&s)) return -1;
    if (fstat(lockfd, &s) || !private_file(&s) ||
        fstatat(rootfd, "labwc-fuzzel.lock", &named, AT_SYMLINK_NOFOLLOW) ||
        !same_inode(&s, &named) || flock(lockfd, LOCK_EX | LOCK_NB) ||
        fcntl(lockfd, F_SETFD, FD_CLOEXEC)) return -1;
    workfd = openat(rootfd, leaf, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (workfd < 0 || fstat(workfd, &work_identity) || !private_dir(&work_identity)) return -1;
    for (int i = 0; i < 3; ++i) if (fcntl(i, F_GETFD) < 0) return -1;
    return 0;
}
static int handoff_open(const char *leaf, size_t limit) {
    struct stat s;
    int fd = openat(workfd, leaf, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    if (fstat(fd, &s) || !private_file(&s) || s.st_size < 0 || (size_t)s.st_size > limit) {
        close(fd); return -1;
    }
    return fd;
}
static void handoff_cleanup(const char *leaf) {
    struct stat named;
    if (workfd < 0 || fstatat(rootfd, leaf, &named, AT_SYMLINK_NOFOLLOW) ||
        !same_inode(&work_identity, &named)) return;
    (void)unlinkat(workfd, "state.json", 0);
    (void)unlinkat(workfd, "input", 0);
    (void)unlinkat(rootfd, leaf, AT_REMOVEDIR);
}
static int publish_marker(pid_t pid) {
    int fd = openat(rootfd, "labwc-fuzzel.pid",
                    O_WRONLY | O_CREAT | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC, 0600);
    if (fd < 0) return -1;
    if (fstat(fd, &marker_identity) || !private_file(&marker_identity)) {
        close(fd); return -1;
    }
    marker_valid = 1;
    char data[32];
    int n = snprintf(data, sizeof data, "%ld\n", (long)pid);
    int ok = n > 0 && n < (int)sizeof data && !ftruncate(fd, 0) &&
             write(fd, data, (size_t)n) == n;
    if (close(fd)) ok = 0;
    return ok ? 0 : -1;
}
static void remove_marker(void) {
    struct stat named;
    if (marker_valid && !fstatat(rootfd, "labwc-fuzzel.pid", &named, AT_SYMLINK_NOFOLLOW) &&
        same_inode(&marker_identity, &named))
        (void)unlinkat(rootfd, "labwc-fuzzel.pid", 0);
}
static int signal_fd(void) {
    const int signals[] = {SIGCHLD, SIGHUP, SIGINT, SIGTERM, SIGPIPE};
    sigemptyset(&managed_signals);
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        sigaddset(&managed_signals, signals[i]);
    if (sigprocmask(SIG_BLOCK, &managed_signals, &previous_mask)) return -1;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        if (sigaction(signals[i], &action, NULL)) return -1;
    return signalfd(-1, &managed_signals, SFD_NONBLOCK | SFD_CLOEXEC);
}
static int next_signal(int fd) {
    struct signalfd_siginfo info;
    ssize_t n = read(fd, &info, sizeof info);
    if (n == sizeof info) return (int)info.ssi_signo;
    return n < 0 && (errno == EAGAIN || errno == EINTR) ? 0 : -1;
}
static int nonblock(int fd) {
    int old = fcntl(fd, F_GETFL);
    return old < 0 || fcntl(fd, F_SETFL, old | O_NONBLOCK) ? -1 : old;
}
static void restore_flags(int fd, int flags) {
    if (flags >= 0) (void)fcntl(fd, F_SETFL, flags);
}
static int spawn_picker(const char *command, char *const argv[], int input,
                        int picker, int *readers, pid_t *pid) {
    int pipes[2][2] = {{-1,-1},{-1,-1}};
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int a = 0, b = 0, rc = 0;
    if (picker) for (int i = 0; i < 2; ++i)
        if (pipe2(pipes[i], O_CLOEXEC) || nonblock(pipes[i][0]) < 0) {
            rc = errno ? errno : EIO; goto done;
        }
    if ((rc = posix_spawn_file_actions_init(&actions))) goto done;
    a = 1;
    if ((rc = posix_spawnattr_init(&attrs))) goto done;
    b = 1;
    sigset_t child = previous_mask;
    const int signals[] = {SIGCHLD, SIGHUP, SIGINT, SIGTERM, SIGPIPE};
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        sigdelset(&child, signals[i]);
    if ((rc = posix_spawnattr_setsigmask(&attrs, &child)) ||
        (rc = posix_spawnattr_setsigdefault(&attrs, &managed_signals)) ||
        (rc = posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF))) goto done;
    if (picker &&
        ((rc = posix_spawn_file_actions_adddup2(&actions, input, 0)) ||
         (rc = posix_spawn_file_actions_adddup2(&actions, pipes[0][1], 1)) ||
         (rc = posix_spawn_file_actions_adddup2(&actions, pipes[1][1], 2)))) goto done;
    if ((rc = posix_spawn_file_actions_addclosefrom_np(&actions, 3))) goto done;
    rc = posix_spawn(pid, command, &actions, &attrs, argv, environ);
    if (!rc && picker) for (int i = 0; i < 2; ++i) {
        readers[i] = pipes[i][0]; pipes[i][0] = -1;
    }
done:
    if (b) posix_spawnattr_destroy(&attrs);
    if (a) posix_spawn_file_actions_destroy(&actions);
    for (int i = 0; i < 2; ++i) for (int j = 0; j < 2; ++j)
        if (pipes[i][j] >= 0) close(pipes[i][j]);
    return rc;
}
static int wait_events(int sigfd, int r0, int r1, int timeout) {
    struct pollfd fds[3] = {{sigfd,POLLIN,0},{r0,POLLIN,0},{r1,POLLIN,0}};
    int rc = poll(fds, 3, timeout);
    if (rc < 0) return errno == EINTR ? 0 : -1;
    int mask = 0;
    for (int i = 0; i < 3; ++i) {
        if (fds[i].revents & POLLNVAL) return -1;
        if (fds[i].revents) mask |= 1 << i;
    }
    return mask;
}
static int reap_picker(pid_t pid, int *status) {
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        pid_t rc = waitpid(pid, status, WNOHANG);
        if (rc < 0 && errno == EINTR) continue;
        return rc == pid ? 1 : rc == 0 ? 0 : -1;
    }
    return -1;
}
static void picker_wait_exit(pid_t pid, int timeout_ms) {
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
static int shell_status(int status) {
    return WIFEXITED(status) ? WEXITSTATUS(status) :
           WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 2;
}
static int wait_output(int fd, int timeout) {
    struct pollfd p = {fd, POLLOUT, 0};
    int rc = poll(&p, 1, timeout);
    return rc < 0 && errno == EINTR ? 0 : rc;
}
static void log_packet(const char *kind, const char *event, const char *fields) {
    const char *path = "__INSTALLER_LOG_APPS_SOCKET__";
    struct sockaddr_un addr = {.sun_family = AF_UNIX};
    if (strlen(path) >= sizeof addr.sun_path) return;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    time_t now = time(NULL);
    struct tm tm;
    if (!localtime_r(&now, &tm) || tm.tm_mon < 0 || tm.tm_mon > 11) return;
    static const char *months[] = {"Jan","Feb","Mar","Apr","May","Jun","Jul","Aug","Sep","Oct","Nov","Dec"};
    char packet[1800];
    int n = snprintf(packet, sizeof packet, "<%d>%s %2d %02d:%02d:%02d labwc-fuzzel-%s[%ld]: event=%s %s",
                     strstr(event, "failed") ? 11 : 14, months[tm.tm_mon], tm.tm_mday, tm.tm_hour,
                     tm.tm_min, tm.tm_sec, kind, (long)getpid(), event, fields);
    if (n <= 0 || n >= (int)sizeof packet) return;
    int fd = socket(AF_UNIX, SOCK_DGRAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return;
    (void)sendto(fd, packet, (size_t)n, MSG_DONTWAIT | MSG_NOSIGNAL,
                 (struct sockaddr *)&addr, sizeof addr);
    close(fd);
}
""".}
when not defined(fuzzelFrontend):
  proc admit(root, leaf: cstring, lockfd: cint): cint {.importc: "handoff_admit", nodecl.}
  proc openLeaf(leaf: cstring, limit: csize_t): cint {.importc: "handoff_open", nodecl.}

proc cleanup(leaf: cstring) {.importc: "handoff_cleanup", nodecl.}
proc publishMarker(pid: Pid): cint {.importc: "publish_marker", nodecl.}
proc removeMarker() {.importc: "remove_marker", nodecl.}
proc signalFd(): cint {.importc: "signal_fd", nodecl.}
proc nextSignal(fd: cint): cint {.importc: "next_signal", nodecl.}
proc nonblock(fd: cint): cint {.importc, nodecl.}
proc restoreFlags(fd, flags: cint) {.importc: "restore_flags", nodecl.}
proc spawnPicker(command: cstring, argv: cstringArray, input, picker: cint,
                 readers: ptr cint, pid: ptr Pid): cint {.importc: "spawn_picker", nodecl.}
proc waitEvents(sigfd, r0, r1, timeout: cint): cint {.importc: "wait_events", nodecl.}
proc reapPicker(pid: Pid, status: ptr cint): cint {.importc: "reap_picker", nodecl.}
proc waitExitFallback(pid: Pid, timeout: cint) {.importc: "picker_wait_exit", nodecl.}
proc shellStatus(status: cint): cint {.importc: "shell_status", nodecl.}
proc waitOutput(fd, timeout: cint): cint {.importc: "wait_output", nodecl.}
when not defined(fuzzelSupervisorContractTest) and not defined(fuzzelFrontendContractTest):
  proc logPacket(kind, event, fields: cstring) {.importc: "log_packet", nodecl.}

const maxInput = 2 * 1024 * 1024
when not defined(fuzzelFrontend):
  const maxState = 8 * 1024 * 1024
const maxSelection = 4160
const maxDiagnostics = 65536
type Prepared = object
  argv: seq[string]
  mode, scope: string
  managed, nul, picker: bool
  mapping: JsonNode

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000

when not defined(fuzzelFrontend):
  proc readAllBounded(fd: cint, limit: int): string =
    var buffer: array[16384, char]
    while result.len <= limit:
      let n = posix.read(fd, addr buffer[0], min(buffer.len, limit + 1 - result.len))
      if n < 0:
        if osLastError() == OSErrorCode(EINTR): continue
        raise newException(IOError, "prepared state read")
      if n == 0: break
      let at = result.len
      result.setLen(at + n)
      copyMem(addr result[at], addr buffer[0], n)
    if result.len > limit: raise newException(ValueError, "prepared state bound")

  proc parsePrepared(data: string): Prepared =
    let value = parseJson(data)
    if value.kind != JObject or value.len != 7: raise newException(ValueError, "prepared state shape")
    for key in ["argv", "mode", "scope", "managed", "nul", "picker", "mapping"]:
      if not value.hasKey(key): raise newException(ValueError, "prepared state field")
    for key in ["managed", "nul", "picker"]:
      if value[key].kind != JBool: raise newException(ValueError, "prepared boolean")
    if value["mode"].kind != JString or value["scope"].kind != JString:
      raise newException(ValueError, "prepared context")
    result.mode = value["mode"].getStr()
    result.scope = value["scope"].getStr()
    result.managed = value["managed"].getBool()
    result.nul = value["nul"].getBool()
    result.picker = value["picker"].getBool()
    if result.mode notin ["launcher", "action", "menu"] or
        result.scope notin ["desktop", "computer-management", "android-debug-bridge"] or
        result.picker != (result.mode != "launcher") or
        (result.managed and (not result.picker or result.nul)):
      raise newException(ValueError, "prepared context")
    let args = value["argv"]
    if args.kind != JArray or args.len > 280: raise newException(ValueError, "prepared argv bound")
    var bytes = 0
    for arg in args:
      if arg.kind != JString: raise newException(ValueError, "prepared argument")
      let word = arg.getStr()
      bytes += word.len + 1
      if bytes > 131072 or '\0' in word: raise newException(ValueError, "prepared argv bound")
      # Prepared state is a user-owned file, not proof of frontend admission.
      # Never dispatch the development-only configuration check, including
      # a possible getopt_long abbreviation. Attached literal data (for
      # example --prompt=...) is not interpreted as another option.
      let equal = word.find('=')
      let option = if equal < 0: word else: word[0..<equal]
      if option.startsWith("--") and option.len > 2 and "--check-config".startsWith(option):
        raise newException(ValueError, "development-only Fuzzel option")
      result.argv.add(word)
    result.mapping = value["mapping"]
    if result.mapping.kind != JObject or result.mapping.len > 1025 or
        (not result.managed and result.mapping.len != 0):
      raise newException(ValueError, "prepared mapping")
    for key, raw in result.mapping:
      if raw.kind != JString or key.len > maxSelection or raw.getStr().len > 4096 or
          '\0' in key or '\n' in key or '\r' in key or '\0' in raw.getStr() or
          '\n' in raw.getStr() or '\r' in raw.getStr():
        raise newException(ValueError, "prepared mapping row")

proc sanitize(value: string): string =
  var space = false
  for ch in value.runes:
    let code = int(ch)
    if code in [9, 10, 11, 12, 13, 32, 133, 160, 5760, 8232, 8233, 8239, 8287, 12288] or
        code in 8192..8202:
      if not space: result.add('_')
      space = true
    else:
      space = false
      if code < 128 and char(code) in {'A'..'Z','a'..'z','0'..'9','.','_',':','+','@','/','&','(',')','=','-'}:
        result.add(char(code))
      else: result.add('?')
    if result.len >= 160: break

proc logEvent(p: Prepared, event, fields: string) =
  when not defined(fuzzelSupervisorContractTest) and not defined(fuzzelFrontendContractTest):
    let kind = if p.mode == "menu" or event == "selected": "menu" else: "action"
    let message = "source=" & p.scope & " " & fields
    logPacket(kind.cstring, event.cstring, message.cstring)

proc benignPickerDiagnostic(value: string): bool =
  if value.len == 0 or value.startsWith("warn:") or
      value.startsWith("info:") or value.startsWith("dbg:"):
    return true
  # Fuzzel can emit this unprefixed renderer warning even when the child
  # selected a valid row or was normally dismissed. Do not treat arbitrary
  # render diagnostics as benign: only this exact successful-downscale form.
  if not value.startsWith("render: ") or
      not value.endsWith("); downscaling using a less precise filter (fast)"):
    return false
  let marker = ": PNG is too large ("
  let at = value.rfind(marker)
  if at <= "render: ".len: return false
  let start = at + marker.len
  let stop = value.len - "); downscaling using a less precise filter (fast)".len
  if start >= stop or stop - start > 21: return false
  let dimensions = value[start..<stop].split('x')
  if dimensions.len != 2: return false
  for dimension in dimensions:
    if dimension.len == 0 or dimension.len > 10: return false
    for ch in dimension:
      if ch notin {'0'..'9'}: return false
  true

proc pickerStatus(status: int, diagnostics: string): int =
  for line in diagnostics.splitLines():
    if not benignPickerDiagnostic(strutils.strip(line)):
      return 2
  if status in [1, 2, 130]: return 3
  if status == 10: return 1
  status

proc pickerFailureReason(diagnostics: string): string =
  # Never copy child-controlled diagnostics (which may contain private
  # paths or typed text) into persistent application logs.
  for line in diagnostics.splitLines():
    let value = strutils.strip(line)
    if benignPickerDiagnostic(value): continue
    let folded = value.toLowerAscii()
    if "invalid configuration" in folded or "configuration failed" in folded:
      return "invalid configuration"
  "child diagnostic"

proc selection(data: string, p: Prepared): string =
  result = data
  let separator = if p.nul: '\0' else: '\n'
  if result.len > 0 and result[^1] == separator: result.setLen(result.len - 1)
  if p.managed and not p.nul:
    let marker = result.find('\0')
    if marker >= 0:
      let metadata = result[marker+1..^1]
      if '\x1f' notin metadata or '\0' in metadata:
        raise newException(ValueError, "selection metadata")
      result.setLen(marker)
  if separator in result or '\r' in result or (not p.nul and '\0' in result):
    raise newException(ValueError, "selection record")

proc writeSelection(data: string): bool =
  let flags = nonblock(1)
  if flags < 0: return false
  defer: restoreFlags(1, flags)
  let deadline = nowMs() + 2000
  var at = 0
  while at < data.len:
    let left = deadline - nowMs()
    if left <= 0: return false
    let n = posix.write(1, unsafeAddr data[at], data.len - at)
    if n > 0: at += n
    elif n == 0: return false
    else:
      let err = osLastError()
      if err == OSErrorCode(EINTR): continue
      if err != OSErrorCode(EAGAIN) or waitOutput(1, cint(left)) < 0: return false
  true

proc supervise(p: Prepared, input: cint, known: var bool): int =
  let sigfd = signalFd()
  if sigfd < 0: return 2
  defer: discard posix.close(sigfd)
  # A signal pending before handoff must not launch a new picker.
  var preSigRem = 32
  while preSigRem > 0:
    dec preSigRem
    let number = nextSignal(sigfd)
    if number < 0: return 2
    if number == 0: break
    if number in [SIGHUP, SIGINT, SIGTERM]:
      return (if p.picker and number == SIGINT: 3 else: 128 + int(number))
  var command: seq[string]
  when defined(fuzzelSupervisorContractTest):
    if p.argv.len == 0 or not p.argv[0].isAbsolute(): return 2
    command = @["/usr/bin/python3", "-I", "-B"] & p.argv
  elif defined(fuzzelFrontendContractTest):
    let fixture = getEnv("FUZZEL_FIXTURE_PICKER")
    if not fixture.isAbsolute(): return 2
    command = @["/usr/bin/python3", "-I", "-B", fixture] & p.argv
    if p.picker: command.add(["--log-level=warning", "--log-colorize=never"])
  else:
    command = @["__INSTALLER_PATH_DIR_USR__/bin/fuzzel"] & p.argv
    if p.picker: command.add(["--log-level=warning", "--log-colorize=never"])
  let args = allocCStringArray(command)
  var readers: array[2, cint] = [-1.cint, -1.cint]
  var pid: Pid
  let rc = block:
    defer: deallocCStringArray(args)
    spawnPicker(args[0], args, input, (if p.picker: 1.cint else: 0.cint), addr readers[0], addr pid)
  if rc != 0: return 2
  known = false
  var status: cint
  var owned = true
  var exited = false
  var exitedAt, stopAt: int64
  var killed = false
  var overrideStatus = -1
  var values: array[2, string]
  proc requestStop(code: int) =
    if overrideStatus < 0: overrideStatus = code
    if not exited and stopAt == 0:
      stopAt = nowMs()
      discard kill(pid, SIGTERM)
  if publishMarker(pid) != 0: requestStop(2)
  defer:
    for fd in readers:
      if fd >= 0: discard posix.close(fd)
    if owned and not exited:
      if stopAt == 0:
        stopAt = nowMs()
        discard kill(pid, SIGTERM)
      while nowMs() < stopAt + 4000:
        let state = reapPicker(pid, addr status)
        if state != 0:
          exited = state == 1
          break
        if not killed and nowMs() >= stopAt + 2000:
          discard kill(pid, SIGKILL)
          killed = true
        let phaseDeadline = stopAt + (if killed: 4000'i64 else: 2000'i64)
        waitExitFallback(pid, cint(max(0'i64, phaseDeadline - nowMs())))
    known = exited
    if known: removeMarker()
  while true:
    let now = nowMs()
    if not exited:
      let state = reapPicker(pid, addr status)
      if state < 0:
        owned = false
        return 2
      if state == 1:
        exited = true
        exitedAt = now
    if exited and readers[0] < 0 and readers[1] < 0: break
    if exited and now >= exitedAt + 2000: return 2
    if not exited and stopAt != 0:
      if now >= stopAt + 4000: return 2
      if not killed and now >= stopAt + 2000:
        discard kill(pid, SIGKILL)
        killed = true
    var deadline = high(int64)
    if exited: deadline = exitedAt + 2000
    elif stopAt != 0: deadline = stopAt + (if killed: 4000 else: 2000)
    let timeout = if deadline == high(int64): -1.cint else: cint(max(0'i64, deadline - nowMs()))
    let events = waitEvents(sigfd, readers[0], readers[1], timeout)
    if events < 0: return 2
    if (events and 1) != 0:
      var sigRem = 32
      while sigRem > 0:
        dec sigRem
        let number = nextSignal(sigfd)
        if number < 0: return 2
        if number == 0: break
        if number in [SIGHUP, SIGINT, SIGTERM]:
          requestStop(if p.picker and number == SIGINT: 3 else: 128 + int(number))
    for i in 0..1:
      if readers[i] < 0 or (events and (1 shl (i+1))) == 0: continue
      var buffer: array[16384, char]
      let n = posix.read(readers[i], addr buffer[0], buffer.len)
      if n < 0:
        let err = osLastError()
        if err == OSErrorCode(EAGAIN) or err == OSErrorCode(EINTR): continue
        return 2
      if n == 0:
        discard posix.close(readers[i])
        readers[i] = -1
        continue
      let limit = if i == 0: maxSelection else: maxDiagnostics
      if values[i].len + n > limit:
        requestStop(2)
        discard posix.close(readers[i])
        readers[i] = -1
      else:
        let at = values[i].len
        values[i].setLen(at+n)
        copyMem(addr values[i][at], addr buffer[0], n)
  if overrideStatus >= 0: return overrideStatus
  let rawStatus = int(shellStatus(status))
  if not p.picker: return rawStatus
  result = pickerStatus(rawStatus, values[1])
  if result == 2:
    let reason = pickerFailureReason(values[1])
    stderr.writeLine("Fuzzel picker failed: " & reason & "; native status=" & $rawStatus)
    p.logEvent("picker-failed", "native_status=" & $rawStatus &
               " reason=" & (if reason == "invalid configuration": "configuration" else: "child-diagnostic"))
  if result != 0: return
  var chosen = selection(values[0], p)
  if not p.managed:
    if not writeSelection(values[0]): return 2
  elif p.mapping.hasKey(chosen):
    chosen = p.mapping[chosen].getStr()
    if chosen.len == 0: return 1
    var logged = chosen
    for prefix in ["⮞ ", " "]:
      if logged.startsWith(prefix): logged = logged[prefix.len..^1]
    p.logEvent("selected", "kind=listed selection=" & sanitize(logged))
    if not writeSelection(chosen & "\n"): return 2
  elif chosen.len != 0:
    p.logEvent("selected", "kind=custom-input selection=redacted")
    if not writeSelection(chosen & "\n"): return 2

when not defined(fuzzelFrontend):
  proc preparedMain(): int =
    if getuid() == 0 or getuid() != geteuid() or paramCount() != 4 or paramStr(1) != "--prepared":
      return 2
    let root = paramStr(2)
    let leaf = paramStr(3)
    const prefix = "labwc-fuzzel-menu."
    if not root.isAbsolute() or not leaf.startsWith(prefix) or leaf.len != prefix.len + 8: return 2
    for ch in leaf[prefix.len..^1]:
      if ch notin {'a'..'z','0'..'9','_'}: return 2
    when not defined(fuzzelSupervisorContractTest):
      if root != "__INSTALLER_PATH_DIR_RUN_USER__/" & $getuid(): return 2
    let lock = parseInt(paramStr(4))
    if lock < 3 or lock > int(high(cint)): return 2
    if admit(root.cstring, leaf.cstring, cint(lock)) != 0: return 2
    var known = true
    defer:
      if known: cleanup(leaf.cstring)
      else: stderr.writeLine("fatal: Fuzzel outcome-unknown; retained runtime evidence")
    let stateFd = openLeaf("state.json", maxState.csize_t)
    if stateFd < 0: return 2
    var data: string
    try: data = readAllBounded(stateFd, maxState)
    finally: discard posix.close(stateFd)
    let prepared = parsePrepared(data)
    var input = -1.cint
    if prepared.picker:
      input = openLeaf("input", maxInput.csize_t)
      if input < 0: return 2
    defer:
      if input >= 0: discard posix.close(input)
    prepared.logEvent("opened", "mode=" & prepared.mode & " status=0")
    try:
      result = supervise(prepared, input, known)
      prepared.logEvent("completed", "mode=" & prepared.mode & " status=" & $result)
    except CatchableError:
      prepared.logEvent("launcher-failed", "detail=native_supervision_failed status=2")
      raise

when defined(fuzzelFrontend):
  include fuzzel_frontend

try:
  when defined(fuzzelFrontend):
    quit(frontendMain())
  else:
    quit(preparedMain())
except CatchableError:
  when defined(fuzzelFrontend) and not defined(fuzzelFrontendContractTest):
    var scope = getEnv("LABWC_FUZZEL_LOG_SCOPE", "desktop")
    if scope notin ["desktop", "computer-management", "android-debug-bridge"]:
      scope = "desktop"
    let fields = "source=" & scope & " detail=native-frontend-failure status=2"
    logPacket("action", "launcher-failed", fields.cstring)
  stderr.writeLine("fatal: native Fuzzel supervisor failed")
  quit(2)
