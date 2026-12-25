/* Fixed, bounded popup lifecycle transport.  The controller never invokes a
 * shell and never accepts a user-selected unit or executable. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "popup_control.h"
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int text_ok(const char *value, size_t max, int allow_dash) {
    if (!value) return 0;
    size_t length = strnlen(value, max + 1);
    if (!length || length > max) return 0;
    for (size_t i = 0; i < length; ++i) {
        unsigned char ch = (unsigned char)value[i];
        if ((ch >= 'A' && ch <= 'Z') || (ch >= 'a' && ch <= 'z') ||
            (ch >= '0' && ch <= '9') || ch == '_' || ch == '.' ||
            (allow_dash && ch == '-')) continue;
        return 0;
    }
    return 1;
}

int lc_popup_write_handoff(const char *path, const char *output, const char *top_margin) {
    if (!path || !output || !top_margin || !text_ok(output, 128, 1) ||
        !text_ok(top_margin, 3, 0)) return EINVAL;
    size_t path_len = strnlen(path, 256);
    if (path_len < 14 || path_len >= 240 || strncmp(path, "/run/user/", 10)) return EINVAL;
    char temporary[280];
    int fd = -1;
    for (int attempt = 0; attempt < 8; ++attempt) {
        uint64_t token = 0;
        size_t got = 0;
        while (got < sizeof token) {
            ssize_t r = getrandom(((unsigned char *)&token) + got, sizeof token - got, 0);
            if (r < 0 && errno == EINTR) continue;
            if (r <= 0) return errno ? errno : EIO;
            got += (size_t)r;
        }
        int written = snprintf(temporary, sizeof temporary, "%s.%016llx.new",
                               path, (unsigned long long)token);
        if (written <= 0 || (size_t)written >= sizeof temporary) return EINVAL;
        fd = open(temporary, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0600);
        if (fd >= 0 || errno != EEXIST) break;
    }
    if (fd < 0) return errno ? errno : EIO;
    char content[512];
    int written = snprintf(content, sizeof content,
                           "LABWC_CALENDAR_POPUP_OUTPUT=%s\n"
                           "LABWC_CALENDAR_POPUP_TOP_MARGIN=%s\n", output, top_margin);
    int result = 0;
    if (written <= 0 || (size_t)written >= sizeof content) {
        result = EINVAL;
    } else {
        size_t off = 0, total = (size_t)written;
        while (off < total) {
            ssize_t n = write(fd, content + off, total - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) { result = (n < 0 && errno) ? errno : EIO; break; }
            off += (size_t)n;
        }
        if (result == 0) {
            while (fsync(fd) != 0) {
                if (errno == EINTR) continue;
                result = errno ? errno : EIO;
                break;
            }
        }
        if (result == 0 && fchmod(fd, 0600) != 0) result = errno ? errno : EIO;
    }
    if (close(fd) != 0 && result == 0) result = errno ? errno : EIO;
    int renamed = 0;
    if (result == 0) {
        if (rename(temporary, path) != 0) result = errno ? errno : EIO;
        else renamed = 1;
    }
    if (result == 0) {
        char parent[256];
        memcpy(parent, path, path_len + 1);
        char *slash = strrchr(parent, '/');
        if (!slash) result = EINVAL;
        else {
            *slash = 0;
            int directory = open(parent, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
            if (directory < 0) result = errno ? errno : EIO;
            else {
                while (fsync(directory) != 0) {
                    if (errno == EINTR) continue;
                    result = errno ? errno : EIO;
                    break;
                }
                close(directory);
            }
        }
    }
    if (result != 0 && !renamed) (void)unlink(temporary);
    return result;
}

/* One direct child, one reaper and an absolute monotonic deadline. Normal
 * operation waits for readiness, not a periodic waitpid/nanosleep loop. */
static long long monotonic_ms(void) {
    struct timespec now;
    if (clock_gettime(CLOCK_MONOTONIC, &now) != 0) return -1;
    return (long long)now.tv_sec * 1000 + now.tv_nsec / 1000000;
}

/* Return 1 when reaped, 0 while running, -1 if ownership is uncertain. */
static int reap_child(pid_t child, int *status) {
    int raw;
    pid_t waited;
    do { waited = waitpid(child, &raw, WNOHANG); } while (waited < 0 && errno == EINTR);
    if (!waited) return 0;
    if (waited != child) return -1;
    if (WIFEXITED(raw)) *status = WEXITSTATUS(raw);
    else if (WIFSIGNALED(raw)) *status = 128 + WTERMSIG(raw);
    else return -1;
    return 1;
}

/* 1 = reaped; 0 = deadline; -1 = error; -2 = cancellation. */
static int await_child(pid_t child, int pidfd, int cancel, int millis, int *status) {
    long long now = monotonic_ms();
    if (now < 0) return -1;
    const long long deadline = now + millis;
    for (;;) {
        int result = reap_child(child, status);
        if (result != 0) return result;
        now = monotonic_ms();
        if (now < 0) return -1;
        if (now >= deadline) return 0;
        int left = (int)(deadline - now);
        if (pidfd < 0) {
            /* Only used after pidfd_open fails, to retire our unreaped child.
             * Never continue a healthy launch without a kernel identity. */
            struct timespec delay = {0, (left < 10 ? left : 10) * 1000000L};
            nanosleep(&delay, NULL);
            continue;
        }
        struct pollfd fds[] = {{pidfd, POLLIN, 0}, {cancel, POLLIN, 0}};
        int rc = poll(fds, 2, left);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0 || fds[0].revents & (POLLERR | POLLNVAL)) return -1;
        if (fds[1].revents) return -2;
        if (!rc) return 0;
    }
}

static int signal_child(pid_t child, int pidfd, int signo) {
    int rc = pidfd >= 0 ? (int)syscall(SYS_pidfd_send_signal, pidfd, signo, NULL, 0)
                        : kill(child, signo);
    return !rc || errno == ESRCH ? 0 : -1;
}

/* No unbounded wait after escalation, and no retry of a manager request.
 * Killing the client does not imply the manager cancelled an accepted job. */
static int retire_child(pid_t child, int pidfd) {
    int status;
    int state = reap_child(child, &status);
    if (state != 0) return state == 1 ? 0 : -1;
    if (!signal_child(child, pidfd, SIGTERM)) {
        state = await_child(child, pidfd, -1, 200, &status);
        if (state == 1) return 0;
        if (state < 0 && pidfd < 0) return -1;
    }
    if (signal_child(child, pidfd, SIGKILL)) return -1;
    return await_child(child, pidfd, -1, 3000, &status) == 1 ? 0 : -1;
}

int lc_popup_user_manager(const char *action, int timeout_ms) {
    if (!action || (strcmp(action, "start") && strcmp(action, "stop")) ||
        timeout_ms < 100 || timeout_ms > 60000 ||
        getuid() == 0 || getuid() != geteuid() || getgid() != getegid()) return EINVAL;

    /* Only the canonical per-user manager, no inherited loader variables,
     * bus override, arbitrary command, shell or extra descriptor authority. */
    char runtime[80], bus[112];
    int n = snprintf(runtime, sizeof runtime, "XDG_RUNTIME_DIR=/run/user/%lu",
                     (unsigned long)getuid());
    if (n < 0 || (size_t)n >= sizeof runtime) return EINVAL;
    n = snprintf(bus, sizeof bus, "DBUS_SESSION_BUS_ADDRESS=unix:path=/run/user/%lu/bus",
                 (unsigned long)getuid());
    if (n < 0 || (size_t)n >= sizeof bus) return EINVAL;
    char *env[] = {"PATH=/usr/bin:/bin", "LC_ALL=C", "SYSTEMD_PAGER=cat",
                   "SYSTEMD_COLORS=0", runtime, bus, NULL};
    char *argv[] = {"/usr/bin/systemctl", "--user", "--no-pager",
                    (char *)action, "labwc-calendar-popup.service", NULL};

    struct sigaction current;
    if (sigaction(SIGCHLD, NULL, &current) || current.sa_handler != SIG_DFL ||
        current.sa_flags & SA_NOCLDWAIT) return EINVAL;
    sigset_t cancel_signals, previous, empty, defaults;
    if (sigemptyset(&cancel_signals) || sigaddset(&cancel_signals, SIGTERM) ||
        sigaddset(&cancel_signals, SIGINT) || sigaddset(&cancel_signals, SIGHUP) ||
        sigemptyset(&empty)) return EIO;
    defaults = cancel_signals;
    if (sigaddset(&defaults, SIGCHLD) || sigaddset(&defaults, SIGPIPE) ||
        sigprocmask(SIG_BLOCK, &cancel_signals, &previous)) return EIO;

    int result = EIO, cancel = -1, pidfd = -1;
    int have_actions = 0, have_attrs = 0;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    pid_t child;
    cancel = signalfd(-1, &cancel_signals, SFD_NONBLOCK | SFD_CLOEXEC);
    if (cancel < 0) goto done;
    if (posix_spawn_file_actions_init(&actions)) goto done;
    have_actions = 1;
    if (posix_spawnattr_init(&attrs)) goto done;
    have_attrs = 1;
    if (posix_spawnattr_setsigmask(&attrs, &empty) ||
        posix_spawnattr_setsigdefault(&attrs, &defaults) ||
        posix_spawnattr_setflags(&attrs, POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF) ||
        posix_spawn_file_actions_addopen(&actions, 0, "/dev/null", O_RDONLY, 0) ||
        posix_spawn_file_actions_addclosefrom_np(&actions, 3)) goto done;
    result = posix_spawn(&child, argv[0], &actions, &attrs, argv, env);
    if (result != 0) goto done;
    pidfd = (int)syscall(SYS_pidfd_open, child, 0);
    if (pidfd < 0) {
        result = retire_child(child, -1) == 0 ? ENOSYS : EIO;
        goto done;
    }
    int status = EIO;
    int state = await_child(child, pidfd, cancel, timeout_ms, &status);
    if (state == 1) result = status;
    else {
        result = state == 0 ? ETIMEDOUT : state == -2 ? ECANCELED : EIO;
        if (retire_child(child, pidfd)) result = EIO;
    }
done:
    if (have_attrs) posix_spawnattr_destroy(&attrs);
    if (have_actions) posix_spawn_file_actions_destroy(&actions);
    if (pidfd >= 0) close(pidfd);
    if (cancel >= 0) close(cancel);
    if (sigprocmask(SIG_SETMASK, &previous, NULL)) result = EIO;
    return result;
}
