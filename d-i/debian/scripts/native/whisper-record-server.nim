## Fixed native owner of the optional persistent Whisper service.
## The user manager owns restarts, lifetime and the runtime marker directory.
import std/[cpuinfo,os,posix,tables]
import ai_runtime_config,native_trusted_paths,native_process

# Resolve the Linux flag from libc, not a hard-coded ABI value.
var linuxOpenNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

{.emit: """
#include <arpa/inet.h>
#include <errno.h>
#include <limits.h>
#include <netinet/in.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int64_t wrs_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}

static int wrs_signal_pending(int sfd) {
    if (sfd < 0) return 0;
    struct signalfd_siginfo info;
    for (;;) {
        ssize_t n = read(sfd, &info, sizeof info);
        if (n == (ssize_t)sizeof info) return 1;
        if (n < 0 && errno == EINTR) continue;
        return 0;
    }
}

static int wrs_probe_http_ok(const char *buf, size_t len) {
    if (!buf || len < 12) return 0;
    if (memcmp(buf, "HTTP/1.", 7) != 0) return 0;
    if (buf[7] != '0' && buf[7] != '1') return 0;
    if (buf[8] != ' ' || buf[9] != '2' || buf[10] != '0' || buf[11] != '0') return 0;
    if (len == 12) return 1;
    return buf[12] == ' ' || buf[12] == '\r' || buf[12] == '\n';
}

static int wrs_poll_fd(int fd, short events, int sfd, int64_t deadline, short *revents_out) {
    for (;;) {
        int64_t now = wrs_now_ms();
        if (now < 0 || now >= deadline) return 0;
        int64_t rem = deadline - now;
        int wait_ms = rem > INT_MAX ? INT_MAX : (int)rem;
        struct pollfd fds[2];
        nfds_t nfds = 1;
        fds[0].fd = fd;
        fds[0].events = events;
        fds[0].revents = 0;
        if (sfd >= 0) {
            fds[1].fd = sfd;
            fds[1].events = POLLIN;
            fds[1].revents = 0;
            nfds = 2;
        }
        int rc = poll(fds, nfds, wait_ms);
        if (rc < 0) {
            if (errno == EINTR) continue;
            return 0;
        }
        if (rc == 0) return 0;
        if (sfd >= 0 && (fds[1].revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) {
            (void)wrs_signal_pending(sfd);
            return -1;
        }
        if (fds[0].revents) {
            if (revents_out) *revents_out = fds[0].revents;
            return 1;
        }
    }
}

static int wrs_wait_backoff(int sfd, int64_t delay_ms) {
    int64_t start = wrs_now_ms();
    if (start < 0 || delay_ms <= 0) return 0;
    int64_t deadline = start + delay_ms;
    for (;;) {
        int64_t now = wrs_now_ms();
        if (now < 0 || now >= deadline) return 0;
        int64_t rem = deadline - now;
        int wait_ms = rem > INT_MAX ? INT_MAX : (int)rem;
        if (sfd >= 0) {
            struct pollfd pfd = {sfd, POLLIN, 0};
            int rc = poll(&pfd, 1, wait_ms);
            if (rc < 0 && errno == EINTR) continue;
            if (rc > 0 && (pfd.revents & (POLLIN | POLLERR | POLLHUP | POLLNVAL))) {
                (void)wrs_signal_pending(sfd);
                return -1;
            }
            if (rc <= 0) return 0;
        } else {
            int rc = poll(NULL, 0, wait_ms);
            if (rc < 0 && errno == EINTR) continue;
            return 0;
        }
    }
}

static int wrs_probe_health(int port, int sfd, int64_t timeout_ms) {
    if (port < 1024 || port > 65535 || timeout_ms <= 0) return 0;
    int64_t now = wrs_now_ms();
    if (now < 0) return 0;
    int64_t deadline = now + timeout_ms;
    int fd = socket(AF_INET, SOCK_STREAM | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 0) return 0;
    struct sockaddr_in addr;
    memset(&addr, 0, sizeof addr);
    addr.sin_family = AF_INET;
    addr.sin_port = htons((uint16_t)port);
    addr.sin_addr.s_addr = htonl(INADDR_LOOPBACK);
    int rc = connect(fd, (const struct sockaddr *)&addr, sizeof addr);
    if (rc < 0) {
        if (errno != EINPROGRESS) {
            close(fd);
            return 0;
        }
        short revents = 0;
        int prc = wrs_poll_fd(fd, POLLOUT, sfd, deadline, &revents);
        if (prc <= 0 || (revents & POLLNVAL)) {
            close(fd);
            return prc < 0 ? -1 : 0;
        }
        int so_err = 0;
        socklen_t so_len = sizeof so_err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &so_err, &so_len) != 0 || so_err != 0) {
            close(fd);
            return 0;
        }
    }
    static const char req[] =
        "GET /health HTTP/1.1\r\nHost: 127.0.0.1\r\nConnection: close\r\n\r\n";
    size_t req_len = sizeof(req) - 1;
    size_t sent = 0;
    while (sent < req_len) {
        ssize_t n = send(fd, req + sent, req_len - sent, MSG_NOSIGNAL);
        if (n < 0) {
            if (errno == EINTR) continue;
            if (errno == EAGAIN || errno == EWOULDBLOCK) {
                short revents = 0;
                int prc = wrs_poll_fd(fd, POLLOUT, sfd, deadline, &revents);
                if (prc <= 0 || (revents & (POLLERR | POLLHUP | POLLNVAL))) {
                    close(fd);
                    return prc < 0 ? -1 : 0;
                }
                continue;
            }
            close(fd);
            return 0;
        }
        if (n == 0) {
            close(fd);
            return 0;
        }
        sent += (size_t)n;
    }
    char reply[256];
    size_t used = 0;
    while (used < sizeof reply) {
        short revents = 0;
        int prc = wrs_poll_fd(fd, POLLIN, sfd, deadline, &revents);
        if (prc < 0) {
            close(fd);
            return -1;
        }
        if (prc == 0 || (revents & POLLNVAL)) break;
        ssize_t n = recv(fd, reply + used, sizeof reply - used, 0);
        if (n < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            break;
        }
        if (n == 0) break;
        used += (size_t)n;
        if (memchr(reply, '\n', used) != NULL || used >= 16) break;
    }
    close(fd);
    return wrs_probe_http_ok(reply, used);
}

static int wrs_wait_ready(int port, int64_t budget_ms) {
    sigset_t mask, oldmask;
    int sfd = -1;
    int masked = 0;
    if (sigemptyset(&mask) == 0 && sigaddset(&mask, SIGTERM) == 0 &&
        sigaddset(&mask, SIGINT) == 0 && sigprocmask(SIG_BLOCK, &mask, &oldmask) == 0) {
        masked = 1;
        sfd = signalfd(-1, &mask, SFD_CLOEXEC | SFD_NONBLOCK);
    }
    int res = 0;
    int64_t start = wrs_now_ms();
    if (start >= 0 && budget_ms > 0) {
        int64_t deadline = start + budget_ms;
        int64_t backoff = 25;
        for (;;) {
            if (sfd >= 0 && wrs_signal_pending(sfd)) {
                res = -1;
                break;
            }
            int64_t now = wrs_now_ms();
            if (now < 0 || now >= deadline) break;
            int64_t rem = deadline - now;
            int64_t probe_budget = rem < 2000 ? rem : 2000;
            int probe = wrs_probe_health(port, sfd, probe_budget);
            if (probe == 1) {
                res = 1;
                break;
            }
            if (probe < 0) {
                res = -1;
                break;
            }
            now = wrs_now_ms();
            if (now < 0 || now >= deadline) break;
            int64_t delay = deadline - now;
            if (delay > backoff) delay = backoff;
            if (delay > 0 && wrs_wait_backoff(sfd, delay) < 0) {
                res = -1;
                break;
            }
            backoff = backoff < 50 ? 50 : (backoff < 100 ? 100 : 250);
        }
    }
    if (sfd >= 0) close(sfd);
    if (masked) (void)sigprocmask(SIG_SETMASK, &oldmask, NULL);
    return res;
}
""".}

proc waitReadyRaw(port: cint; budgetMs: int64): cint {.importc: "wrs_wait_ready", nodecl.}
proc statusOkRaw(data: cstring; length: csize_t): cint {.importc: "wrs_probe_http_ok", nodecl.}

const
  RuntimeRoot="__INSTALLER_PATH_DIR_RUN_USER__"
  ServerHost="127.0.0.1"
  Actions=["server-enabled","server-ready","server-stopped","server"]

proc runtime():string =
  if getuid()==Uid(0) or getuid()!=geteuid():reject("invalid Whisper user")
  result=RuntimeRoot & "/" & $getuid()
  var st:Stat
  if getEnv("XDG_RUNTIME_DIR")!=result or lstat(result.cstring,st)!=0 or
      not S_ISDIR(st.st_mode) or st.st_uid!=getuid() or
      (st.st_mode and Mode(0o7777))!=Mode(0o700):
    reject("invalid Whisper runtime directory")

proc backendPath(userRuntime:string):string =
  let directory=userRuntime & "/whisper-server"
  var st:Stat
  if getEnv("RUNTIME_DIRECTORY")!=directory or lstat(directory.cstring,st)!=0 or
      not S_ISDIR(st.st_mode) or st.st_uid!=getuid() or
      (st.st_mode and Mode(0o7777))!=Mode(0o700):
    reject("invalid Whisper service directory")
  directory & "/backend"

proc cpuBackend(path:string):bool =
  var st:Stat
  if lstat(path.cstring,st)!=0:
    if errno==ENOENT:return false
    raiseOSError(osLastError())
  if readPrivateFile(path,4)!="cpu\n":reject("invalid Whisper recovery marker")
  true

proc recoveryRequired(resultName:string):bool =
  resultName in ["exit-code","signal","core-dump","oom-kill","timeout"]

proc serverStopped(userRuntime:string; resultName:string) =
  if not recoveryRequired(resultName):return
  let marker=backendPath(userRuntime)
  if cpuBackend(marker):return
  let fd=posix.open(marker.cstring,O_WRONLY or O_CREAT or O_EXCL or linuxOpenNoFollow or O_NONBLOCK or O_CLOEXEC,Mode(0o600))
  if fd<0:raiseOSError(osLastError())
  var ok=false
  try:
    let content="cpu\n"
    var offset=0
    while offset<content.len:
      let n=posix.write(fd,unsafeAddr content[offset],content.len-offset)
      if n<0 and errno==EINTR:continue
      if n<=0:raiseOSError(osLastError())
      offset+=n
    while fsync(fd)!=0:
      if errno!=EINTR:raiseOSError(osLastError())
    ok=true
  finally:
    discard posix.close(fd)
    if not ok:discard posix.unlink(marker.cstring)
  stderr.writeLine("Whisper server failed; systemd restart will try CPU for this lifecycle")

proc enabled(config:Table[string,string]):bool=config["WHISPER_PERSISTENT_MEM"]=="1"

proc command(config:Table[string,string]; processors:int; cpu:bool):seq[string] =
  if not enabled(config):reject("persistent Whisper memory disabled")
  let threads=if config["WHISPER_RUNTIME_THREADS"]=="auto":max(1,min(processors,256))
    else:decimal(config["WHISPER_RUNTIME_THREADS"],1,256)
  let port=decimal(config["WHISPER_SERVER_PORT"],1024,65535)
  result= @[config["WHISPER_SERVER"],"--host",ServerHost,"--port",$port,
    "--model",config["WHISPER_MODEL"],"--threads",$threads,"--no-timestamps"]
  if cpu:result.add("--no-gpu")

proc waitReady(config:Table[string,string]) =
  if not enabled(config):reject("persistent Whisper memory disabled")
  let port=decimal(config["WHISPER_SERVER_PORT"],1024,65535)
  let status=waitReadyRaw(cint(port),105000'i64)
  if status==1:
    stderr.writeLine("persistent local Whisper server is ready")
    return
  if status<0:reject("Whisper readiness wait interrupted")
  reject("Whisper server did not become ready before startup deadline")

proc selfTest():bool =
  if not configSelfTest():return false
  let config={"WHISPER_SERVER":"/vendor/whisper-server","WHISPER_MODEL":"/model.bin",
    "WHISPER_SERVER_PORT":"8080","WHISPER_RUNTIME_THREADS":"auto","WHISPER_PERSISTENT_MEM":"1"}.toTable
  if command(config,8,false) != @["/vendor/whisper-server","--host","127.0.0.1","--port","8080",
      "--model","/model.bin","--threads","8","--no-timestamps"]:return false
  if command(config,0,true)[^3..^1] != @["1","--no-timestamps","--no-gpu"]:return false
  for value in ["HTTP/1.1 200 OK\r\n","HTTP/1.0 200\r\n","HTTP/1.1 200"]:
    if statusOkRaw(value.cstring,csize_t(value.len))!=1:return false
  for value in ["","HTTP/1.1 503 Unavailable\r\n","HTTP/1.1 2000 OK\r\n","HTTP/2.0 200 OK\r\n"]:
    if statusOkRaw(value.cstring,csize_t(value.len))!=0:return false
  for value in ["exit-code","signal","core-dump","oom-kill","timeout"]:
    if not recoveryRequired(value):return false
  for value in ["success","start-limit-hit","exec-condition",""]:
    if recoveryRequired(value):return false
  true

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return (if selfTest():0 else:1)
  if args.len!=1 or args[0] notin Actions:return 64
  discard umask(Mode(0o077))
  let userRuntime=runtime()
  if args[0]=="server-stopped":
    serverStopped(userRuntime,getEnv("SERVICE_RESULT"))
    return 0
  let config=whisperConfig()
  case args[0]
  of "server-enabled":return (if enabled(config):0 else:1)
  of "server-ready":waitReady(config)
  of "server":execInherited(command(config,countProcessors(),cpuBackend(backendPath(userRuntime))))
  else:return 64
  0

try:quit(main())
except CatchableError as error:
  stderr.writeLine("whisper-record-server: " & error.msg)
  quit(1)
