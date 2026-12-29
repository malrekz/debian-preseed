# Shared bounded Linux desktop process and data primitives. This module has
# no executable/path selection policy; only fixed owning callers may dispatch.
# Native fixture programs supply inert commands inside the isolated guest.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native desktop target".}
import std/[os, posix, unicode]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <glib.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/file.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
extern char **environ;
static int dp_sigfd = -1;
static int dp_cancelled = 0;
static int dp_cleanup_mode = 0;
static int dp_uncertain = 0;
static int dp_unknown(void) { return dp_uncertain; }
static int dp_signal_descriptor(void) { return dp_sigfd; }
static sigset_t dp_signals, dp_previous;
static int64_t dp_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts)) return 0;
    return (int64_t)ts.tv_sec * 1000000000 + ts.tv_nsec;
}
static int dp_init(void) {
    if (dp_sigfd >= 0) return 0;
    for (int i = 0; i < 3; ++i) if (fcntl(i, F_GETFD) < 0) return -1;
    const int signals[] = {SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGPIPE};
    sigemptyset(&dp_signals);
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        sigaddset(&dp_signals, signals[i]);
    if (sigprocmask(SIG_BLOCK, &dp_signals, &dp_previous)) return -1;
    struct sigaction action = {0};
    action.sa_handler = SIG_DFL;
    sigemptyset(&action.sa_mask);
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        if (sigaction(signals[i], &action, NULL)) return -1;
    dp_sigfd = signalfd(-1, &dp_signals, SFD_NONBLOCK | SFD_CLOEXEC);
    return dp_sigfd < 0 ? -1 : 0;
}
static int dp_drain_signals(void) {
    for (int i = 0; i < 64; ++i) {
        struct signalfd_siginfo info;
        ssize_t n = read(dp_sigfd, &info, sizeof info);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && errno == EAGAIN) return dp_cancelled;
        if (n != sizeof info) return -1;
        if (!dp_cleanup_mode && !dp_cancelled && (info.ssi_signo == SIGTERM ||
            info.ssi_signo == SIGINT || info.ssi_signo == SIGHUP))
            dp_cancelled = (int)info.ssi_signo;
    }
    return dp_cancelled;
}
static int dp_release(void) {
    /* No owned child remains after a successful dp_run. Return signal
     * ownership to GLib before any GTK initialization. */
    if(dp_sigfd<0||dp_uncertain||dp_drain_signals()!=0)return -1;
    int fd=dp_sigfd;
    dp_sigfd=-1;
    if(close(fd))return -1;
    return sigprocmask(SIG_SETMASK,&dp_previous,NULL);
}
static int dp_nonblock(int fd) {
    int flags = fcntl(fd, F_GETFL);
    return flags < 0 || fcntl(fd, F_SETFL, flags | O_NONBLOCK) ? -1 : flags;
}
static int dp_wait_ms(int64_t deadline) {
    if (!deadline) return -1;
    int64_t delta = deadline - dp_now();
    if (delta <= 0) return 0;
    delta = (delta + 999999) / 1000000;
    return delta > INT_MAX ? INT_MAX : (int)delta;
}
static int dp_reap(pid_t pid, int *status) {
    for (int i = 0; i < 64; ++i) {
        pid_t rc = waitpid(pid, status, WNOHANG);
        if (rc < 0 && errno == EINTR) continue;
        return rc == pid ? 1 : rc == 0 ? 0 : -1;
    }
    return -1;
}
static int dp_status(int status) {
    if (WIFEXITED(status)) return WEXITSTATUS(status);
    if (WIFSIGNALED(status)) return 128 + WTERMSIG(status);
    return 125;
}
static void dp_close(int *fd) {
    if (*fd >= 0) { close(*fd); *fd = -1; }
}
/* One direct child, no shell, no PID lookup, no periodic healthy-path poll.
 * Modes: input 0 inherited, 1 exact pipe, 2 /dev/null; output 0 inherited,
 * 1 bounded capture, 2 /dev/null. A deadline of zero is interactive.
 * A transport error never implies that the requested operation was not
 * dispatched; callers may retry read-only discovery only. */
static int dp_run(char *const argv[], const char *input, size_t input_len,
                  int input_mode, char *output, size_t output_limit, size_t *used,
                  int output_mode, int quiet, int timeout_ms, char *const env[],
                  size_t delay_at, int delay_ms) {
    *used = 0;
    if (dp_uncertain || dp_init() || !argv[0] || argv[0][0] != '/') return 125;
    int cancel = dp_drain_signals();
    if (cancel) return cancel < 0 ? 125 : 128 + cancel;
    int in[2] = {-1,-1}, out[2] = {-1,-1};
    int a = 0, b = 0, rc = 125, status = 0;
    pid_t pid = -1;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    if (input_mode == 1 && (pipe2(in, O_CLOEXEC) || dp_nonblock(in[1]) < 0)) goto done;
    if (output_mode == 1 && (pipe2(out, O_CLOEXEC) || dp_nonblock(out[0]) < 0)) goto done;
    if (posix_spawn_file_actions_init(&actions)) goto done;
    a = 1;
    if (posix_spawnattr_init(&attrs)) goto done;
    b = 1;
    sigset_t mask = dp_previous;
    const int signals[] = {SIGCHLD, SIGTERM, SIGINT, SIGHUP, SIGPIPE};
    for (size_t i = 0; i < sizeof signals / sizeof signals[0]; ++i)
        sigdelset(&mask, signals[i]);
    if (posix_spawnattr_setsigmask(&attrs, &mask) ||
        posix_spawnattr_setsigdefault(&attrs, &dp_signals) ||
        posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF)) goto done;
    if ((input_mode == 1 && posix_spawn_file_actions_adddup2(&actions, in[0], 0)) ||
        (input_mode == 2 && posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0)) ||
        (output_mode == 1 && posix_spawn_file_actions_adddup2(&actions, out[1], 1)) ||
        (output_mode == 2 && posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0)) ||
        (quiet && posix_spawn_file_actions_addopen(&actions, 2, "/dev/null", O_WRONLY, 0)) ||
        posix_spawn_file_actions_addclosefrom_np(&actions, 3)) goto done;
    if (posix_spawn(&pid, argv[0], &actions, &attrs, argv, env ? env : environ)) goto done;
    dp_close(&in[0]); dp_close(&out[1]);
    size_t sent = 0;
    int exited = 0, stopped = 0, killed = 0, override = -1;
    int64_t deadline = timeout_ms > 0 ? dp_now() + (int64_t)timeout_ms * 1000000 : 0;
    int64_t stop_at = 0, drain_until = 0, resume_at = 0;
    for (;;) {
        int64_t now = dp_now();
        /* Drain before waitpid: a SIGCHLD arriving after waitpid must
         * remain pending for poll, otherwise a quiet child can be lost. */
        cancel = dp_drain_signals();
        if (cancel && override < 0) override = cancel < 0 ? 125 : 128 + cancel;
        if (!exited) {
            int state = dp_reap(pid, &status);
            if (state < 0) { dp_uncertain = 1; pid = -1; goto done; }
            if (state == 1) {
                exited = 1; pid = -1;
                dp_close(&in[1]);
                drain_until = now + 2000000000LL;
            }
        }
        if (in[1] >= 0 && sent == input_len) dp_close(&in[1]);
        if (exited && out[0] < 0) {
            rc = override >= 0 ? override : dp_status(status);
            /* A successful selection is authoritative only after the
             * complete input was delivered. Cancellation and child errors
             * retain their original status, even on early input closure. */
            if (rc == 0 && input_mode == 1 && sent != input_len) rc = 125;
            break;
        }
        if (deadline && now >= deadline && override < 0) override = 125;
        if (exited && (now >= drain_until || override >= 0)) {
            rc = override >= 0 ? override : 125; break;
        }
        if (override >= 0 && !exited && !stopped) {
            stopped = 1; stop_at = now;
            (void)kill(pid, SIGTERM);
            dp_close(&in[1]); dp_close(&out[0]);
        }
        if (stopped && !exited) {
            if (now >= stop_at + 4000000000LL) {
                /* The direct child's final outcome is unknown. */
                dp_uncertain = 1; rc = 125; pid = -1; break;
            }
            if (!killed && now >= stop_at + 2000000000LL) {
                (void)kill(pid, SIGKILL); killed = 1;
            }
        }
        int64_t wake = exited ? drain_until :
            stopped ? stop_at + (killed ? 4000000000LL : 2000000000LL) : deadline;
        int waiting_input = in[1] >= 0 && resume_at > now;
        if (waiting_input && (!wake || resume_at < wake)) wake = resume_at;
        struct pollfd fds[3] = {{dp_sigfd,POLLIN,0},{out[0],POLLIN,0},{waiting_input ? -1 : in[1],POLLOUT,0}};
        int n = poll(fds, 3, dp_wait_ms(wake));
        if (n < 0) {
            if (errno == EINTR) continue;
            if (override < 0) override = 125;
            /* A poll failure must still retain a separate bounded reap. */
            struct timespec short_wait = {0, 20000000};
            nanosleep(&short_wait, NULL);
            continue;
        }
        if (fds[0].revents & (POLLERR | POLLHUP | POLLNVAL)) {
            if (override < 0) override = 125;
            /* A damaged signal channel is not a healthy event source. Do
             * not spin through the bounded cleanup deadline. */
            struct timespec short_wait = {0, 20000000};
            nanosleep(&short_wait, NULL);
        }
        if (fds[1].revents && out[0] >= 0) {
            char buffer[16384];
            ssize_t nread = read(out[0], buffer, sizeof buffer);
            if (nread > 0) {
                if ((size_t)nread > output_limit - *used) {
                    if (override < 0) override = 125;
                    dp_close(&out[0]);
                } else {
                    memcpy(output + *used, buffer, (size_t)nread);
                    *used += (size_t)nread;
                }
            } else if (!nread) dp_close(&out[0]);
            else if (errno != EAGAIN && errno != EINTR) {
                if (override < 0) override = 125;
                dp_close(&out[0]);
            }
        }
        if (fds[2].revents && in[1] >= 0) {
            size_t remaining = input_len - sent;
            if (delay_ms && sent < delay_at && remaining > delay_at - sent)
                remaining = delay_at - sent;
            ssize_t nwritten = write(in[1], input + sent, remaining > 16384 ? 16384 : remaining);
            if (nwritten > 0) {
                sent += (size_t)nwritten;
                if (delay_ms && sent == delay_at)
                    resume_at = dp_now() + (int64_t)delay_ms * 1000000;
            }
            else if (nwritten < 0 && errno == EPIPE) dp_close(&in[1]);
            else if (nwritten <= 0 && errno != EINTR && errno != EAGAIN) {
                if (override < 0) override = 125;
                dp_close(&in[1]);
            }
        }
    }
done:
    if (a) posix_spawn_file_actions_destroy(&actions);
    if (b) posix_spawnattr_destroy(&attrs);
    dp_close(&in[0]); dp_close(&in[1]); dp_close(&out[0]); dp_close(&out[1]);
    if (rc != 0) *used = 0;
    return rc;
}
/* The desktop login is the only caller that keeps a direct waiter alive
 * across bounded read-only manager queries. Its transaction cleanup must
 * complete even after the login received a stop request. These functions
 * are exposed only to the independently compiled session supervisor. */
static int dp_session_admit(const char *runtime, const char *path, int fd) {
    struct stat rt, named, held;
    if (fd < 3 || getuid() == 0 || getuid() != geteuid() ||
        lstat(runtime, &rt) || !S_ISDIR(rt.st_mode) ||
        rt.st_uid != getuid() || (rt.st_mode & 07777) != 0700 ||
        lstat(path, &named) || fstat(fd, &held) ||
        !S_ISREG(held.st_mode) || !S_ISREG(named.st_mode) ||
        held.st_dev != named.st_dev || held.st_ino != named.st_ino ||
        held.st_uid != getuid() || named.st_uid != getuid() ||
        held.st_nlink != 1 || named.st_nlink != 1 ||
        (held.st_mode & 07777) != 0600 || (named.st_mode & 07777) != 0600 ||
        flock(fd, LOCK_EX | LOCK_NB) || fcntl(fd, F_SETFD, FD_CLOEXEC)) return -1;
    if (fd > 3 && close_range(3, (unsigned)fd - 1, 0)) return -1;
    if (close_range((unsigned)fd + 1, ~0U, 0)) return -1;
    return dp_init();
}
static int dp_session_start(char *const argv[], pid_t *pid) {
    if (dp_uncertain || dp_drain_signals() || !argv[0] || argv[0][0] != '/') return -1;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int a=0,b=0,rc;
    if ((rc=posix_spawn_file_actions_init(&actions))) goto done;
    a=1;
    if ((rc=posix_spawnattr_init(&attrs))) goto done;
    b=1;
    sigset_t mask=dp_previous;
    const int signals[]={SIGCHLD,SIGTERM,SIGINT,SIGHUP,SIGPIPE};
    for (unsigned i=0;i<sizeof signals/sizeof signals[0];++i)
        sigdelset(&mask, signals[i]);
    if ((rc=posix_spawnattr_setsigmask(&attrs,&mask)) ||
        (rc=posix_spawnattr_setsigdefault(&attrs,&dp_signals)) ||
        (rc=posix_spawnattr_setflags(&attrs,POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF)) ||
        (rc=posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0)) ||
        (rc=posix_spawn_file_actions_addclosefrom_np(&actions,3))) goto done;
    rc=posix_spawn(pid,argv[0],&actions,&attrs,argv,environ);
done:
    if (b) posix_spawnattr_destroy(&attrs);
    if (a) posix_spawn_file_actions_destroy(&actions);
    return rc;
}
static int dp_session_event(int timeout) {
    struct pollfd fd={dp_sigfd,POLLIN,0};
    int rc=poll(&fd,1,timeout);
    if (rc<0) return errno==EINTR?0:-1;
    return fd.revents&(POLLERR|POLLNVAL|POLLHUP)?-1:0;
}
static void dp_session_cleanup_mode(void) {
    dp_cleanup_mode=1;
    dp_cancelled=0;
}
static int dp_input(char *output, size_t limit, size_t *used, int timeout_ms) {
    *used = 0;
    if (dp_init()) return 125;
    int flags = dp_nonblock(0);
    if (flags < 0) return 125;
    int rc = 125;
    int64_t deadline = dp_now() + (int64_t)timeout_ms * 1000000;
    for (;;) {
        int cancel = dp_drain_signals();
        if (cancel) { rc = cancel < 0 ? 125 : 128 + cancel; break; }
        if (dp_now() >= deadline) break;
        struct pollfd fds[2] = {{dp_sigfd,POLLIN,0},{0,POLLIN,0}};
        int events = poll(fds, 2, dp_wait_ms(deadline));
        if (events < 0 && errno == EINTR) continue;
        if (events <= 0) break;
        if (fds[1].revents & (POLLERR | POLLNVAL)) break;
        if (fds[1].revents & (POLLIN | POLLHUP)) {
            ssize_t n = read(0, output + *used, limit + 1 - *used);
            if (n < 0 && (errno == EAGAIN || errno == EINTR)) continue;
            if (n < 0) break;
            if (!n) { rc = 0; break; }
            *used += (size_t)n;
            if (*used > limit) break;
        }
    }
    if (fcntl(0, F_SETFL, flags)) rc = 125;
    if (rc) *used = 0;
    return rc;
}
static int dp_tty_line(const char *path,const char *prompt,size_t plen,
                       char *output,size_t limit,size_t *used) {
    *used=0;
    if(dp_init())return 125;
    int fd=open(path,O_RDWR|O_CLOEXEC|O_NOCTTY|O_NONBLOCK);
    if(fd<0)return 125;
    int rc=125,over=0;
    size_t sent=0;
    for(;;) {
        int cancel=dp_drain_signals();
        if(cancel){rc=cancel<0?125:128+cancel;break;}
        struct pollfd f[2]={{dp_sigfd,POLLIN,0},{fd,sent<plen?POLLOUT:POLLIN,0}};
        int n=poll(f,2,-1);
        if(n<0&&errno==EINTR)continue;
        if(n<0)break;
        if(f[0].revents)continue;
        if(f[1].revents&(POLLERR|POLLNVAL))break;
        if(sent<plen){
            if(!(f[1].revents&POLLOUT))break;
            ssize_t w=write(fd,prompt+sent,plen-sent);
            if(w<0&&(errno==EAGAIN||errno==EINTR))continue;
            if(w<=0)break;
            sent+=(size_t)w;continue;
        }
        if(!(f[1].revents&(POLLIN|POLLHUP)))continue;
        char ch;
        ssize_t got=read(fd,&ch,1);
        if(got<0&&(errno==EAGAIN||errno==EINTR))continue;
        if(got<0)break;
        if(got==0){rc=1;break;}
        if(ch=='\n'){rc=over?1:0;break;}
        if(*used==limit)over=1;
        else output[(*used)++]=ch;
    }
    close(fd);if(rc)*used=0;return rc;
}
static int dp_meta(const char *path, int follow, uint64_t *values) {
    struct stat s;
    if ((follow ? stat(path, &s) : lstat(path, &s))) return -1;
    values[0] = s.st_dev; values[1] = s.st_ino; values[2] = s.st_mode;
    values[3] = s.st_uid; values[4] = s.st_gid; values[5] = s.st_nlink;
    values[6] = s.st_size; values[7] = (uint64_t)s.st_mtim.tv_sec * 1000000000 + s.st_mtim.tv_nsec;
    values[8] = (uint64_t)s.st_ctim.tv_sec * 1000000000 + s.st_ctim.tv_nsec;
    return 0;
}
static int dp_read(const char *path, uid_t uid, int gid, unsigned exact,
                   unsigned forbidden, char *data, size_t maximum, size_t *used) {
    *used = 0;
    int fd = open(path, O_RDONLY | O_NONBLOCK | O_NOFOLLOW | O_CLOEXEC);
    if (fd < 0) return -1;
    struct stat before, after, named;
    int rc = -1;
    if (fstat(fd, &before) || !S_ISREG(before.st_mode) || before.st_uid != uid ||
        (gid >= 0 && before.st_gid != (gid_t)gid) || before.st_nlink != 1 ||
        (exact && (before.st_mode & 07777) != exact) || (before.st_mode & forbidden) ||
        before.st_size < 0 || (uint64_t)before.st_size > maximum) goto done;
    for (unsigned interruptions = 0;;) {
        ssize_t n = read(fd, data + *used, maximum + 1 - *used);
        if (n < 0 && errno == EINTR && ++interruptions <= 64) continue;
        if (n < 0) goto done;
        interruptions = 0;
        if (!n) break;
        *used += (size_t)n;
        if (*used > maximum) goto done;
    }
    if (*used != (size_t)before.st_size || fstat(fd, &after) || after.st_dev != before.st_dev || after.st_ino != before.st_ino ||
        after.st_mode != before.st_mode || after.st_size != before.st_size ||
        after.st_uid != before.st_uid || after.st_gid != before.st_gid || after.st_nlink != 1 ||
        after.st_ctim.tv_sec != before.st_ctim.tv_sec || after.st_ctim.tv_nsec != before.st_ctim.tv_nsec ||
        after.st_mtim.tv_sec != before.st_mtim.tv_sec || after.st_mtim.tv_nsec != before.st_mtim.tv_nsec ||
        lstat(path, &named) || named.st_dev != after.st_dev || named.st_ino != after.st_ino ||
        named.st_mode != after.st_mode || named.st_uid != after.st_uid || named.st_gid != after.st_gid ||
        named.st_nlink != after.st_nlink || named.st_size != after.st_size ||
        named.st_ctim.tv_sec != after.st_ctim.tv_sec || named.st_ctim.tv_nsec != after.st_ctim.tv_nsec ||
        named.st_mtim.tv_sec != after.st_mtim.tv_sec || named.st_mtim.tv_nsec != after.st_mtim.tv_nsec)
        goto done;
    rc = 0;
done:
    if (close(fd)) rc = -1;
    if (rc) *used = 0;
    return rc;
}
static int dp_atomic(const char *path, const char *prefix, const char *data, size_t length) {
    char tmp[PATH_MAX];
    size_t base = strlen(prefix);
    if (!base || base + 9 > sizeof tmp) return -1;
    memcpy(tmp, prefix, base);
    for (unsigned tries = 0; tries < 16; ++tries) {
        unsigned char random[8];
        if (getrandom(random, sizeof random, GRND_NONBLOCK) != sizeof random) return -1;
        for (size_t i = 0; i < sizeof random; ++i)
            tmp[base+i] = "abcdefghijklmnopqrstuvwxyz0123456789"[random[i] % 36];
        tmp[base+8] = 0;
        int fd = open(tmp, O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC | O_NOFOLLOW, 0600);
        if (fd < 0 && errno == EEXIST) continue;
        if (fd < 0) return -1;
        size_t used = 0;
        unsigned interruptions = 0;
        while (used < length) {
            ssize_t n = write(fd, data + used, length - used);
            if (n < 0 && errno == EINTR && ++interruptions <= 64) continue;
            if (n <= 0) break;
            interruptions = 0; used += (size_t)n;
        }
        int closed = close(fd);
        if (used == length && !closed && !rename(tmp, path)) return 0;
        (void)unlink(tmp);
        return -1;
    }
    return -1;
}
static char *dp_real(const char *path) { return realpath(path, NULL); }
static const char *dp_home(void) {
    struct passwd *p = getpwuid(getuid());
    return p ? p->pw_dir : NULL;
}
static char *dp_fold(const char *value) { return g_utf8_casefold(value, -1); }
static int dp_control(unsigned value) {
    GUnicodeType kind = g_unichar_type(value);
    return kind == G_UNICODE_CONTROL || kind == G_UNICODE_SURROGATE;
}
static int dp_regex(const char *pattern, const char *value) {
    return g_regex_match_simple(pattern, value, G_REGEX_RAW, 0);
}
""".}
proc dpNowRaw(): int64 {.importc: "dp_now", nodecl.}
proc dpInitRaw(): cint {.importc: "dp_init", nodecl.}
proc dpCancelRaw(): cint {.importc: "dp_drain_signals", nodecl.}
proc dpUnknownRaw(): cint {.importc: "dp_unknown", nodecl.}
proc dpNow*(): int64 = dpNowRaw()
proc dpReleaseRaw(): cint {.importc:"dp_release",nodecl.}
proc dpRelease*(): bool = dpReleaseRaw() == 0
proc dpInit*(): cint = dpInitRaw()
proc dpCancel*(): cint = dpCancelRaw()
proc dpOutcomeUnknown*(): bool = dpUnknownRaw() != 0
proc dpSignalFdRaw(): cint {.importc: "dp_signal_descriptor", nodecl.}
proc dpSignalFd*(): cint = dpSignalFdRaw()

when defined(desktopSessionSupervisor):
  {.emit: """
static void dp_session_wait_exit(pid_t pid, int timeout_ms) {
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
""".}
  proc dpSessionAdmitRaw(runtime, path: cstring; fd: cint): cint
    {.importc: "dp_session_admit", nodecl.}
  proc dpSessionStartRaw(argv: cstringArray; pid: ptr Pid): cint
    {.importc: "dp_session_start", nodecl.}
  proc dpSessionEventRaw(timeout: cint): cint
    {.importc: "dp_session_event", nodecl.}
  proc dpSessionWaitExitRaw(pid: Pid; timeout: cint)
    {.importc: "dp_session_wait_exit", nodecl.}
  proc dpSessionReapRaw(pid: Pid; status: ptr cint): cint
    {.importc: "dp_reap", nodecl.}
  proc dpSessionStatusRaw(status: cint): cint
    {.importc: "dp_status", nodecl.}
  proc dpSessionCleanupModeRaw()
    {.importc: "dp_session_cleanup_mode", nodecl.}
  # Export Nim wrappers, not the C functions which are static in this module.
  proc dpSessionAdmit*(runtime, path: cstring; fd: cint): cint =
    dpSessionAdmitRaw(runtime, path, fd)
  proc dpSessionStart*(argv: cstringArray; pid: ptr Pid): cint =
    dpSessionStartRaw(argv, pid)
  proc dpSessionEvent*(timeout: cint): cint = dpSessionEventRaw(timeout)
  proc dpSessionWaitExit*(pid: Pid; timeout: cint) = dpSessionWaitExitRaw(pid, timeout)
  proc dpSessionReap*(pid: Pid; status: ptr cint): cint =
    dpSessionReapRaw(pid, status)
  proc dpSessionStatus*(status: cint): cint = dpSessionStatusRaw(status)
  proc dpSessionCleanupMode*() = dpSessionCleanupModeRaw()
proc dpRunRaw(argv: cstringArray, input: cstring, inputLen: csize_t, inputMode: cint,
              output: pointer, limit: csize_t, used: ptr csize_t,
              outputMode, quiet, timeout: cint; environment: cstringArray;
              delayAt: csize_t; delayMs: cint): cint {.importc: "dp_run", nodecl.}
proc dpTtyRaw(path,prompt:cstring; promptLen:csize_t; output:pointer; limit:csize_t; used:ptr csize_t):cint {.importc:"dp_tty_line",nodecl.}
proc dpInputRaw(output: pointer, limit: csize_t, used: ptr csize_t,
                timeout: cint): cint {.importc: "dp_input", nodecl.}
proc dpMetaRaw(path: cstring, follow: cint, values: ptr uint64): cint {.importc: "dp_meta", nodecl.}
proc dpReadRaw(path: cstring, uid: Uid, gid: cint, exact, forbidden: cuint,
               output: pointer, maximum: csize_t, used: ptr csize_t): cint {.importc: "dp_read", nodecl.}
proc dpAtomicRaw(path, prefix: cstring, data: cstring, length: csize_t): cint {.importc: "dp_atomic", nodecl.}
proc dpRealRaw(path: cstring): cstring {.importc: "dp_real", nodecl.}
proc dpHomeRaw(): cstring {.importc: "dp_home", nodecl.}
proc dpFoldRaw(value: cstring): cstring {.importc: "dp_fold", nodecl.}
proc dpControlRaw(value: cuint): cint {.importc: "dp_control", nodecl.}
proc dpRegexRaw(pattern, value: cstring): cint {.importc: "dp_regex", nodecl.}
proc dpFree(value: pointer) {.importc: "free", header: "<stdlib.h>".}
proc dpGFree(value: pointer) {.importc: "g_free", header: "<glib.h>".}

type
  DesktopMeta* = array[9, uint64]
  DesktopResult* = tuple[status: int, output: string]

proc dpMeta*(path: string, value: var DesktopMeta, follow = false): bool =
  dpMetaRaw(path.cstring, (if follow: 1.cint else: 0.cint), addr value[0]) == 0

proc dpLiteralWord*(raw: string, comments = true): string =
  # Match the reference shlex POSIX single-token grammar. No shell is ever
  # started, and quoting/backslashes never introduce executable syntax.
  var state = '\0'
  var started = false
  var finished = false
  var i = 0
  while i < raw.len:
    let ch = raw[i]
    inc i
    if state == '\'':
      if ch == '\'': state = '\0'
      else: result.add(ch)
    elif state == '"':
      if ch == '"': state = '\0'
      elif ch == '\\':
        if i >= raw.len: raise newException(ValueError, "unterminated quoted setting")
        if raw[i] notin {'\\', '"'}: result.add('\\')
        result.add(raw[i]); inc i
      else: result.add(ch)
    elif comments and ch == '#': break
    elif ch in {' ', '\t', '\r', '\n'}:
      if started: finished = true
    else:
      if finished: raise newException(ValueError, "multiple setting values")
      started = true
      case ch
      of '\'', '"': state = ch
      of '\\':
        if i >= raw.len: raise newException(ValueError, "unterminated setting escape")
        result.add(raw[i]); inc i
      else: result.add(ch)
  if state != '\0' or not started or '\0' in result or '\r' in result or '\n' in result:
    raise newException(ValueError, "invalid literal setting")

proc dpSettingsLines*(data: string): seq[string] =
  if validateUtf8(data) != -1: raise newException(ValueError, "desktop setting encoding")
  var line: string
  var previousCr = false
  for ch in data.runes:
    let value = int(ch)
    if value == 10 and previousCr:
      previousCr = false
      continue
    previousCr = value == 13
    case value
    of 10, 11, 12, 13, 28, 29, 30, 133, 0x2028, 0x2029:
      result.add(line); line.setLen(0)
    else:
      line.add(ch.toUTF8())
  if line.len > 0: result.add(line)

proc dpPrivateDir*(path: string): bool =
  var m: DesktopMeta
  path.isAbsolute() and dpMeta(path, m) and
    (m[2] and 0o177777'u64) == 0o40700'u64 and m[3] == uint64(getuid())

proc dpExecutable*(path: string): bool =
  var m: DesktopMeta
  dpMeta(path, m) and (m[2] and 0o177777'u64) == 0o100755'u64 and
    m[3] == 0 and m[4] == 0 and m[5] == 1

proc dpRead*(path: string, owner: Uid, maximum: int, data: var string,
             exact = 0o600, forbidden = 0, group = -1): bool =
  if maximum < 0 or maximum == high(int):
    data = ""
    return false
  data = newString(maximum + 1)
  var used: csize_t
  result = dpReadRaw(path.cstring, owner, cint(group), cuint(exact), cuint(forbidden),
                     addr data[0], csize_t(maximum), addr used) == 0
  result = result and used <= csize_t(maximum)
  data.setLen(if result: int(used) else: 0)

proc dpAtomic*(path, prefix, data: string): bool =
  dpAtomicRaw(path.cstring, prefix.cstring, data.cstring, csize_t(data.len)) == 0

proc dpReal*(path: string): string =
  let value = dpRealRaw(path.cstring)
  if value == nil: return ""
  defer: dpFree(cast[pointer](value))
  $value

proc dpHome*(): string =
  let value = dpHomeRaw()
  if value != nil: result = $value

proc dpFold*(value: string): string =
  let folded = dpFoldRaw(value.cstring)
  if folded == nil: raise newException(ValueError, "case folding failed")
  defer: dpGFree(cast[pointer](folded))
  $folded

proc dpControl*(value: Rune): bool = dpControlRaw(cuint(int(value))) != 0
proc dpRegex*(pattern, value: string): bool = dpRegexRaw(pattern.cstring, value.cstring) != 0

proc dpRun*(argv: seq[string], input = "", inputMode = 2,
            outputMode = 1, limit = 4096, quiet = false, timeout = 0,
            environment:seq[string] = @[], delayAt=0, delayMs=0, maxInput=2*1024*1024): DesktopResult =
  if argv.len == 0 or limit < 0 or limit > 8 * 1024 * 1024 or
      maxInput notin 0..16*1024*1024 or input.len > maxInput or inputMode notin 0..2 or
      outputMode notin 0..2 or timeout < 0 or timeout > int(high(cint)) or
      delayMs < 0 or delayMs > 60000 or delayAt < 0 or
      (delayMs > 0 and (inputMode != 1 or delayAt == 0 or delayAt >= input.len or timeout <= delayMs)):
    return (125, "")
  for arg in argv:
    if '\0' in arg: return (125, "")
  for entry in environment:
    if '\0' in entry or '=' notin entry:return (125,"")
  let env = if environment.len>0:allocCStringArray(environment) else:nil
  defer:
    if env!=nil:deallocCStringArray(env)
  let args = allocCStringArray(argv)
  defer: deallocCStringArray(args)
  var output = newString(max(1, limit))
  var used: csize_t
  let code = dpRunRaw(args, input.cstring, csize_t(input.len), cint(inputMode),
                      addr output[0], csize_t(limit), addr used, cint(outputMode),
                      (if quiet: 1.cint else: 0.cint), cint(timeout), env, csize_t(delayAt), cint(delayMs))
  if used > csize_t(limit): return (125, "")
  output.setLen(int(used))
  (int(code), output)

proc dpInput*(limit, timeout: int): DesktopResult =
  if limit < 0 or limit > 8 * 1024 * 1024 or timeout <= 0 or timeout > int(high(cint)):
    return (125, "")
  var output = newString(limit + 1)
  var used: csize_t
  let code = dpInputRaw(addr output[0], csize_t(limit), addr used, cint(timeout))
  if used > csize_t(limit): return (125, "")
  output.setLen(int(used))
  (int(code), output)

proc dpOverlay*(runtime: string): bool =
  if not dpPrivateDir(runtime) or not dpPrivateDir(runtime / "labwc-tomat"): return false
  var marker: string
  if not dpRead(runtime / "labwc-tomat/break-overlay.active", getuid(), 64, marker): return false
  if marker.len != 33 or marker[^1] != '\n': return false
  for ch in marker[0..<32]:
    if ch notin {'0'..'9','a'..'f'}: return false
  true


proc dpTtyLine*(path,prompt:string;limit:int):DesktopResult =
  if limit<1 or limit>65536 or prompt.len>8192 or '\0' in prompt:return (125,"")
  var output=newString(limit)
  var used:csize_t
  let status=dpTtyRaw(path.cstring,prompt.cstring,csize_t(prompt.len),addr output[0],csize_t(limit),addr used)
  if used > csize_t(limit): return (125, "")
  output.setLen(int(used))
  (int(status),output)
