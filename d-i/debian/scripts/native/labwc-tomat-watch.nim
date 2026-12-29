# Native read-only Tomat status stream. The Python controller remains the
# sole daemon/configuration policy owner. No service or state mutation here.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native tomat_watch supervisor target".}
import std/[json, math, monotimes, os, posix, strutils, unicode]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <pwd.h>
#include <sys/stat.h>
#include <string.h>
#include <signal.h>
#include <spawn.h>
#include <sys/signalfd.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
static sigset_t tomat_watch_previous_mask, tomat_watch_signals;

static int tomat_watch_signal_fd(void) {
    const int signals[] = {SIGCHLD, SIGHUP, SIGINT, SIGTERM, SIGPIPE};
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
    sigemptyset(&tomat_watch_signals);
    for (unsigned i = 0; i < sizeof(signals)/sizeof(signals[0]); ++i)
        sigaddset(&tomat_watch_signals, signals[i]);
    if (sigprocmask(SIG_BLOCK, &tomat_watch_signals, &tomat_watch_previous_mask)) return -1;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    for (unsigned i = 0; i < sizeof(signals)/sizeof(signals[0]); ++i)
        if (sigaction(signals[i], &action, NULL)) return -1;
    return signalfd(-1, &tomat_watch_signals, SFD_CLOEXEC | SFD_NONBLOCK);
}
static int tomat_watch_next_signal(int fd) {
    struct signalfd_siginfo info;
    ssize_t n = read(fd, &info, sizeof(info));
    if (n == sizeof(info)) return (int)info.ssi_signo;
    if (n < 0 && (errno == EAGAIN || errno == EINTR)) return 0;
    return -1;
}
/* stdout mode: 0 inherit, 1 readiness pipe, 2 discard. Child stdout
 * remains blocking; only the supervisor's readiness reader is nonblocking. */
static int tomat_watch_spawn(const char *command, char *const argv[], int mode,
                         int *reader, pid_t *pid, char *const envp[]) {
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
    sigset_t child_mask = tomat_watch_previous_mask, child_default = tomat_watch_signals;
    sigdelset(&child_mask, SIGCHLD);
    sigdelset(&child_mask, SIGHUP);
    sigdelset(&child_mask, SIGINT);
    sigdelset(&child_mask, SIGTERM);
    sigdelset(&child_mask, SIGPIPE);
    sigaddset(&child_default, SIGPIPE);
    if ((rc = posix_spawnattr_setsigmask(&attrs, &child_mask)) ||
        (rc = posix_spawnattr_setsigdefault(&attrs, &child_default)) ||
        (rc = posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)) ||
        (rc = posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0))) goto cleanup;
    if (mode == 1 && (rc = posix_spawn_file_actions_adddup2(&actions, pipefd[1], 1))) goto cleanup;
    if (mode == 2 && (rc = posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0))) goto cleanup;
    if ((rc = posix_spawn_file_actions_addclosefrom_np(&actions, 3))) goto cleanup;
    rc = posix_spawn(pid, command, &actions, &attrs, argv, envp);
    if (!rc && mode == 1) { *reader = pipefd[0]; pipefd[0] = -1; }
cleanup:
    if (attrs_ok) posix_spawnattr_destroy(&attrs);
    if (actions_ok) posix_spawn_file_actions_destroy(&actions);
    for (int i = 0; i < 2; ++i) if (pipefd[i] >= 0) close(pipefd[i]);
    return rc;
}
/* Even when there is no queued output, poll detects a closed consumer. */
static int tomat_watch_events(int sigfd, int reader, int writing, int timeout) {
    struct pollfd fds[3] = {{sigfd,POLLIN,0}, {reader,POLLIN,0},
                            {STDOUT_FILENO,writing ? POLLOUT : 0,0}};
    int rc = poll(fds, 3, timeout);
    if (rc < 0) return errno == EINTR ? 0 : -1;
    if ((fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) ||
        (fds[1].revents & (POLLERR | POLLNVAL))) return -1;
    if (fds[2].revents & (POLLERR | POLLHUP | POLLNVAL)) return 8;
    return (fds[0].revents ? 1 : 0) | (fds[1].revents ? 2 : 0) |
           ((fds[2].revents & POLLOUT) ? 4 : 0);
}
static int tomat_watch_stdout(int flags) {
    if (flags >= 0) return fcntl(STDOUT_FILENO, F_SETFL, flags);
    int previous = fcntl(STDOUT_FILENO, F_GETFL);
    if (previous < 0 || fcntl(STDOUT_FILENO, F_SETFL, previous | O_NONBLOCK)) return -1;
    return previous;
}
static int tomat_watch_directory(const char *path, int private_dir) {
    struct stat s;
    return !lstat(path, &s) && S_ISDIR(s.st_mode) && s.st_uid == getuid() &&
           !(s.st_mode & (private_dir ? 0077 : 0022));
}
static int tomat_watch_identity(const char *home, const char *user) {
    struct passwd *p = getpwuid(getuid());
    return getuid() != 0 && getuid() == geteuid() && p &&
           home[0] == '/' && !strcmp(home, p->pw_dir) && !strcmp(user, p->pw_name);
}
static int tomat_watch_child_signal(int fd, int timeout) {
    struct pollfd p = {fd, POLLIN, 0};
    int rc = poll(&p, 1, timeout);
    if (rc < 0) return errno == EINTR ? 0 : -1;
    return (p.revents & (POLLERR | POLLHUP | POLLNVAL)) ? -1 : rc;
}
static int tomat_watch_reap(pid_t pid, int *status) {
    pid_t rc;
    for (unsigned attempt = 0; attempt < 64; ++attempt) {
        rc = waitpid(pid, status, WNOHANG);
        if (rc >= 0 || errno != EINTR) break;
    }
    return rc == pid ? 1 : rc == 0 ? 0 : -1;
}
static void tomat_watch_wait_exit(pid_t pid, int timeout_ms) {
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
static int tomat_watch_status(int status) {
    return WIFEXITED(status) ? WEXITSTATUS(status) :
           WIFSIGNALED(status) ? 128 + WTERMSIG(status) : 1;
}
""".}
proc signalFd(): cint {.importc: "tomat_watch_signal_fd", nodecl.}
proc nextSignal(fd: cint): cint {.importc: "tomat_watch_next_signal", nodecl.}
proc spawn(command: cstring, argv: cstringArray, mode: cint, reader: ptr cint,
           pid: ptr Pid, envp: cstringArray): cint {.importc: "tomat_watch_spawn", nodecl.}
proc events(sigfd, reader, writing, timeout: cint): cint {.importc: "tomat_watch_events", nodecl.}
proc reap(pid: Pid, status: ptr cint): cint {.importc: "tomat_watch_reap", nodecl.}
proc waitExitFallback(pid: Pid, timeout: cint) {.importc: "tomat_watch_wait_exit", nodecl.}
proc waitChildSignal(fd, timeout: cint): cint {.importc: "tomat_watch_child_signal", nodecl.}
proc exitStatus(status: cint): cint {.importc: "tomat_watch_status", nodecl.}

proc stdoutFlags(flags: cint): cint {.importc: "tomat_watch_stdout", nodecl.}
proc directory(path: cstring, privateDir: cint): cint {.importc: "tomat_watch_directory", nodecl.}
proc identity(home, user: cstring): cint {.importc: "tomat_watch_identity", nodecl.}

const
  backend = "__INSTALLER_PATH_DIR_USR__/bin/tomat"
  maxRecord = 65536
  phases = ["idle", "work", "work-paused", "break", "break-paused",
            "long-break", "long-break-paused"]
  indicators = ["play", "pause", "stop"]

type Icon = tuple[glyph, color, rendered: string]
type Palette = object
  phase: array[7, Icon]
  state: array[3, Icon]
  error: Icon

proc invalid(message: string) {.noreturn.} =
  raise newException(ValueError, message)

proc boundedJson(text: string): JsonNode =
  if text.len notin 1..maxRecord or '\0' in text or validateUtf8(text) != -1: invalid("invalid Tomat JSON encoding or size")
  # Reject deeply nested malformed input before the recursive JSON parser.
  var depth = 0
  var quoted = false
  var escaped = false
  for ch in text:
    if quoted:
      if escaped: escaped = false
      elif ch == '\\': escaped = true
      elif ch == '"': quoted = false
    elif ch == '"': quoted = true
    elif ch in {'{', '['}:
      inc depth
      if depth > 32: invalid("Tomat JSON nesting exceeds bound")
    elif ch in {'}', ']'}:
      dec depth
      if depth < 0: invalid("invalid Tomat JSON structure")
  if quoted or depth != 0: invalid("invalid Tomat JSON structure")
  parseJson(text)

proc appendSafe(output: var string; text: string; first, past: int) =
  # The caller validated UTF-8. Copy unchanged byte spans rather than
  # allocating a string for every Unicode scalar on every status update.
  var pos = first
  var start = first
  while pos < past:
    let r = runeAt(text, pos)
    let n = int(r)
    let replacement = case n
      of 38: "&amp;"
      of 60: "&lt;"
      of 62: "&gt;"
      of 34: "&quot;"
      of 39: "&#x27;"
      else:
        if n in [9, 10, 13] or (n >= 32 and n <= 0xd7ff) or
            (n >= 0xe000 and n <= 0xfffd) or (n >= 0x10000 and n <= 0x10ffff):
          ""
        else: "\xef\xbf\xbd"
    if replacement.len != 0:
      if start < pos: output.add(text[start..<pos])
      output.add(replacement)
      start = pos + runeLenAt(text, pos)
    pos += runeLenAt(text, pos)
  if start < past: output.add(text[start..<past])

proc requireText(text: string) =
  if text.len > maxRecord or validateUtf8(text) != -1: invalid("invalid Tomat status text")

proc safeText(text: string): string =
  requireText(text)
  result = newStringOfCap(text.len)
  appendSafe(result, text, 0, text.len)

proc icon(node: JsonNode): Icon =
  if node.kind != JArray or node.len != 2 or node[0].kind != JString or node[1].kind != JString:
    invalid("invalid managed Tomat icon")
  let glyph = node[0].getStr()
  let color = node[1].getStr()
  if glyph.len == 0 or glyph.len > 128 or color.len != 7 or color[0] != '#':
    invalid("invalid managed Tomat icon")
  for ch in color[1..^1]:
    if ch notin {'0'..'9', 'a'..'f', 'A'..'F'}: invalid("invalid managed Tomat icon color")
  (glyph, color, "<span foreground='" & color & "'>" & safeText(glyph) & "</span>")

proc palette(text: string): Palette =
  if text.len > 8192: invalid("invalid managed Tomat palette size")
  let data = boundedJson(text)
  if data.kind != JObject or data.len != 3 or not data.hasKey("phase") or
      not data.hasKey("state") or not data.hasKey("error"):
    invalid("invalid managed Tomat palette")
  if data["phase"].kind != JObject or data["phase"].len != phases.len or
      data["state"].kind != JObject or data["state"].len != indicators.len:
    invalid("invalid managed Tomat palette")
  for i, key in phases:
    if not data["phase"].hasKey(key): invalid("missing Tomat phase icon")
    result.phase[i] = icon(data["phase"][key])
  for i, key in indicators:
    if not data["state"].hasKey(key): invalid("missing Tomat state icon")
    result.state[i] = icon(data["state"][key])
  result.error = icon(data["error"])

proc markup(value: Icon): string =
  value.rendered

proc formatStatus(line: string, colors: Palette): string =
  let data = boundedJson(line)
  if data.kind != JObject or not data.hasKey("class") or data["class"].kind != JString or
      not data.hasKey("text") or data["text"].kind != JString:
    invalid("invalid Tomat status")
  let state = data["class"].getStr()
  let index = phases.find(state)
  if index < 0: invalid("unsupported Tomat status class")
  let text = data["text"].getStr()
  requireText(text)
  let phase = colors.phase[index]
  let indicator = colors.state[if state == "idle": 2 elif state.endsWith("-paused"): 1 else: 0]
  var first = phase
  var second = indicator
  if second.glyph.len > first.glyph.len: swap(first, second)
  # Match raw glyphs at scalar boundaries, not inside escaped XML entities.
  # Longest first, phase wins ties. Palette markup is prepared only once.
  var formatted = newStringOfCap(text.len)
  var pos = 0
  var start = 0
  while pos < text.len:
    let matched = if text.continuesWith(first.glyph, pos): first
                  elif text.continuesWith(second.glyph, pos): second
                  else: default(Icon)
    if matched.glyph.len != 0:
      appendSafe(formatted, text, start, pos)
      formatted.add(markup(matched))
      pos += matched.glyph.len
      start = pos
      if formatted.len > 4 * maxRecord: invalid("Tomat markup exceeds bound")
    else:
      pos += runeLenAt(text, pos)
  appendSafe(formatted, text, start, text.len)
  if formatted.len > 4 * maxRecord: invalid("Tomat markup exceeds bound")
  var tooltip = ""
  if data.hasKey("tooltip"):
    if data["tooltip"].kind != JString: invalid("invalid Tomat tooltip")
    tooltip = safeText(data["tooltip"].getStr())
  var output = %* {"text": formatted, "class": state, "tooltip": tooltip}
  if data.hasKey("percentage"):
    let value = data["percentage"]
    if value.kind notin {JInt, JFloat}: invalid("invalid Tomat percentage")
    let percent = value.getFloat()
    if classify(percent) in {fcNan, fcInf, fcNegInf} or percent < 0 or percent > 100:
      invalid("invalid Tomat percentage")
    output["percentage"] = value
  result = $output & "\n"
  if result.len > 8 * maxRecord: invalid("Tomat output exceeds bound")

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000

proc stopSignal(fd: cint): cint =
  var sigRem = 32
  while sigRem > 0:
    dec sigRem
    let number = nextSignal(fd)
    if number < 0: return -1
    if number == 0: break
    if number in [SIGHUP, SIGINT, SIGTERM]: return number
  0

proc observe(pid: var Pid, status: var cint): bool =
  if pid <= 0: return true
  let rc = reap(pid, addr status)
  if rc != 0: pid = 0
  rc >= 0

proc cleanup(pid: var Pid, fd: cint): bool =
  var status: cint
  if not observe(pid, status): return false
  for number in [SIGTERM, SIGKILL]:
    if pid <= 0: return true
    if kill(pid, number) != 0 and osLastError() != OSErrorCode(ESRCH): return false
    let deadline = nowMs() + 2000
    while pid > 0 and nowMs() < deadline:
      # No consumer check while reaping the owned child; closed stdout
      # would otherwise continuously wake poll.
      if not observe(pid, status): return false
      if pid <= 0: return true
      # Consume only child/control signals during cleanup. Never poll a
      # consumer pipe which has already closed. A broken event channel
      # falls back to bounded short waits until the same deadline.
      let remaining = cint(max(0'i64, deadline - nowMs()))
      if waitChildSignal(fd, remaining) < 0 or stopSignal(fd) < 0:
        waitExitFallback(pid, cint(max(0'i64, deadline - nowMs())))
  observe(pid, status) and pid <= 0

proc emitFrame(fd: cint, frame: string): int =
  # A stalled reader cannot retain a watcher indefinitely. The write FD is
  # nonblocking; poll also observes termination and the consumer's closure.
  let deadline = nowMs() + 5000
  var offset = 0
  while offset < frame.len:
    let signal = stopSignal(fd)
    if signal < 0: return 1
    if signal > 0: return int(128 + signal)
    if nowMs() >= deadline: return 1
    let ready = events(fd, -1, 1, cint(max(0'i64, deadline - nowMs())))
    if ready < 0: return 1
    if (ready and 8) != 0: return -1
    if (ready and 4) == 0: continue
    let n = posix.write(1, unsafeAddr frame[offset], min(4096, frame.len - offset))
    if n > 0: offset += n
    elif n < 0 and osLastError() == OSErrorCode(EPIPE): return -1
    elif n < 0 and osLastError() in [OSErrorCode(EAGAIN), OSErrorCode(EINTR)]: continue
    else: return 1
  0

proc childEnvironment(): seq[string] =
  let home = getEnv("HOME")
  let user = getEnv("USER")
  let runtime = "__INSTALLER_PATH_DIR_RUN_USER__/" & $getuid()
  if identity(home.cstring, user.cstring) == 0 or getEnv("XDG_RUNTIME_DIR") != runtime or
      directory(runtime.cstring, 1) == 0:
    invalid("invalid Tomat session identity")
  for path in [home, home / ".config", home / ".config/tomat"]:
    if directory(path.cstring, 0) == 0: invalid("unsafe Tomat configuration directory")
  @["HOME=" & home, "USER=" & user, "LOGNAME=" & user,
    "PATH=__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin",
    "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "XDG_RUNTIME_DIR=" & runtime,
    "XDG_CONFIG_HOME=" & (home / ".config"), "XDG_CACHE_HOME=" & (home / ".cache"),
    "DBUS_SESSION_BUS_ADDRESS=unix:path=" & runtime & "/bus",
    "TOMAT_RUNTIME_DIR=" & runtime & "/labwc-tomat",
    "TOMAT_CONFIG=" & (home / ".config/tomat/config.toml"), "TOKIO_WORKER_THREADS=2"]

proc watch(colors: Palette, environment: seq[string]): int =
  let fd = signalFd()
  if fd < 0: return 1
  defer: discard posix.close(fd)
  let flags = stdoutFlags(-1)
  if flags < 0: return 1
  defer: discard stdoutFlags(flags)
  var reader = -1.cint
  var pid: Pid
  var status: cint
  result = 1
  try:
    let argv = allocCStringArray(@[backend, "watch", "--interval", "1", "--output", "waybar"])
    defer: deallocCStringArray(argv)
    let envp = allocCStringArray(environment)
    defer: deallocCStringArray(envp)
    let pendingSignal = stopSignal(fd)
    if pendingSignal < 0: return 1
    if pendingSignal > 0: return int(128 + pendingSignal)
    if spawn(argv[0], argv, 1, addr reader, addr pid, envp) != 0:
      invalid("Tomat status child could not start")
    var input = newStringOfCap(8192)
    var inputPos = 0
    var eof = false
    var exitDeadline = high(int64)
    while true:
      let signal = stopSignal(fd)
      if signal < 0: return 1
      if signal > 0: return int(128 + signal)
      if not observe(pid, status): return 1
      if (pid <= 0 or eof) and exitDeadline == high(int64): exitDeadline = nowMs() + 2000
      let newline = input.find('\n', inputPos)
      if newline >= 0:
        if newline - inputPos >= maxRecord: invalid("Tomat status exceeds record bound")
        let rc = emitFrame(fd, formatStatus(input[inputPos..<newline], colors))
        if rc != 0: return (if rc == -1: 0 else: rc)
        inputPos = newline + 1
        if inputPos == input.len:
          input.setLen(0)
          inputPos = 0
        elif inputPos >= 4096:
          let tailLen = input.len - inputPos
          moveMem(addr input[0], addr input[inputPos], tailLen)
          input.setLen(tailLen)
          inputPos = 0
        continue
      let buffered = input.len - inputPos
      if buffered >= maxRecord: invalid("Tomat status exceeds record bound")
      if eof:
        if buffered != 0: invalid("incomplete Tomat status record")
        if pid <= 0: return int(exitStatus(status))
      if nowMs() >= exitDeadline: invalid("Tomat status child did not close or exit")
      let timeout = if exitDeadline == high(int64): -1.cint else: cint(max(0'i64, exitDeadline - nowMs()))
      let ready = events(fd, reader, 0, timeout)
      if ready < 0: return 1
      if (ready and 8) != 0: return 0
      if (ready and 2) != 0 and reader >= 0:
        if inputPos > 0 and input.len >= maxRecord:
          let tailLen = input.len - inputPos
          moveMem(addr input[0], addr input[inputPos], tailLen)
          input.setLen(tailLen)
          inputPos = 0
        var buffer: array[8192, char]
        let n = posix.read(reader, addr buffer[0], min(buffer.len, maxRecord - (input.len - inputPos)))
        if n == 0:
          eof = true
          discard posix.close(reader)
          reader = -1
        elif n > 0:
          let offset = input.len
          input.setLen(offset + n)
          copyMem(addr input[offset], addr buffer[0], n)
        elif osLastError() notin [OSErrorCode(EAGAIN), OSErrorCode(EINTR)]:
          invalid("Tomat status stream read failed")
  except CatchableError:
    stderr.writeLine("labwc-tomat-watch: status stream failed")
    let failure = %* {"text": markup(colors.error) & " !", "class": "error",
                      "tooltip": "Tomat status stream failed"}
    let rc = emitFrame(fd, $failure & "\n")
    result = if rc == -1: 0 else: 1
  finally:
    if reader >= 0: discard posix.close(reader)
    if not cleanup(pid, fd):
      stderr.writeLine("labwc-tomat-watch: child cleanup incomplete")
      result = 1

proc selfTest(): int =
  var colors: Palette
  for i in 0..<colors.phase.len:
    colors.phase[i] = icon(%*["amp", "#112233"])
  for i in 0..<colors.state.len:
    colors.state[i] = icon(%*["<x>", "#445566"])
  let output = boundedJson(formatStatus(
    """{"class":"work","text":"& amp <x>","tooltip":"<b>","percentage":12.5}""", colors))
  if output["text"].getStr() != "&amp; <span foreground='#112233'>amp</span> <span foreground='#445566'>&lt;x&gt;</span>" or
      output["tooltip"].getStr() != "&lt;b&gt;" or output["percentage"].getFloat() != 12.5:
    return 1
  if safeText("x\0<&\x01") != "x\xef\xbf\xbd&lt;&amp;\xef\xbf\xbd": return 1
  for bad in ["", "{}\0", """{"class":"work","text":"x","percentage":101}"""]:
    var rejected = false
    try: discard formatStatus(bad, colors)
    except CatchableError: rejected = true
    if not rejected: return 1
  0

proc main(): int =
  if paramCount() == 1 and paramStr(1) == "--installer-self-test": return selfTest()
  if paramCount() != 2 or paramStr(1) != "--palette": return 2
  try:
    let colors = palette(paramStr(2))
    return watch(colors, childEnvironment())
  except CatchableError:
    stderr.writeLine("labwc-tomat-watch: invalid session or palette")
    return 1

quit(main())
