/* Linux worker transport. No GTK, interpreter, shell or session policy.
 * A dedicated, single child owner is required: no SIGCHLD auto-reaping or
 * competing waitpid handler. A failed transport is not proof of no effects. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "bounded_transport.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define AP_MAX_INPUT (32U * 1024U * 1024U)
#define AP_MAX_OUTPUT (8U * 1024U * 1024U + 1U)
#define AP_MAX_TIMEOUT 900000
/* The headless Nim API retains its smaller command-specific limits. */

static int64_t monotonic_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) < 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000;
}
static int remaining(int64_t deadline) {
    int64_t now = monotonic_ms();
    if (now < 0) return -EIO;
    if (now >= deadline) return 0;
    int64_t left = deadline - now;
    return left > INT_MAX ? INT_MAX : (int)left;
}
static void close_fd(int *fd) {
    if (*fd >= 0) close(*fd);
    *fd = -1;
}
static int nonblocking(int fd) {
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -errno;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -errno;
    return 0;
}
int ap_read_request(int fd, char *bytes, size_t limit, size_t *length, int timeout_ms) {
    if (!bytes || !length || !limit || limit > AP_MAX_INPUT ||
        timeout_ms <= 0 || timeout_ms > AP_MAX_TIMEOUT) return -EINVAL;
    *length = 0;
    int64_t start = monotonic_ms();
    if (start < 0) return -EIO;
    int64_t deadline = start + timeout_ms;
    int flags = fcntl(fd, F_GETFL);
    if (flags < 0) return -errno;
    if (fcntl(fd, F_SETFL, flags | O_NONBLOCK) < 0) return -errno;
    int rc = 0;
    for (;;) {
        int left = remaining(deadline);
        if (left <= 0) { rc = left < 0 ? left : -ETIMEDOUT; break; }
        struct pollfd p = {fd, POLLIN, 0};
        int ready = poll(&p, 1, left);
        if (ready < 0) {
            if (errno == EINTR) continue;
            rc = -errno; break;
        }
        if (!ready) { rc = -ETIMEDOUT; break; }
        if (p.revents & POLLNVAL) { rc = -EBADF; break; }
        char extra;
        size_t count = limit - *length;
        ssize_t got = read(fd, count ? bytes + *length : &extra,
                           count ? (count < 65536 ? count : 65536) : 1);
        if (got < 0) {
            if (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK) continue;
            rc = -errno; break;
        }
        if (!got) break;
        if (!count) { rc = -EFBIG; break; }
        *length += (size_t)got;
    }
    if (fcntl(fd, F_SETFL, flags) < 0 && !rc) rc = -errno;
    return rc;
}

/* Prevent descriptor aliasing if a launcher closed one of 0, 1, or 2. */
static int elevate_fd(int *fd) {
    if (*fd >= 3) return 0;
    int next = fcntl(*fd, F_DUPFD_CLOEXEC, 3);
    if (next < 0) return -errno;
    close(*fd);
    *fd = next;
    return 0;
}
static int make_pair(int pair[2], int socket_input) {
    if (socket_input) {
        if (socketpair(AF_UNIX, SOCK_STREAM | SOCK_CLOEXEC, 0, pair) < 0) return -errno;
    } else if (pipe2(pair, O_CLOEXEC) < 0) return -errno;
    int rc = elevate_fd(&pair[0]);
    if (!rc) rc = elevate_fd(&pair[1]);
    return rc;
}

/* Poll until the direct child has exited, without reaping it: the group
 * identity is pinned by that child until the final wait. If a separate
 * reaper violated the contract, never signal a potentially reused PID. */
static int exited(pid_t pid, int *done) {
    siginfo_t info;
    memset(&info, 0, sizeof(info));
    if (waitid(P_PID, (id_t)pid, &info, WEXITED | WNOHANG | WNOWAIT) < 0) {
        if (errno == EINTR) { *done = 0; return 0; }
        return -errno;
    }
    *done = info.si_pid == pid;
    return 0;
}
static int reap(pid_t pid, int *status) {
    pid_t got;
    do { got = waitpid(pid, status, WNOHANG); } while (got < 0 && errno == EINTR);
    if (got == pid) return 1;
    if (!got) return 0;
    return -errno;
}
static int terminate_and_reap(pid_t pid, int *pidfd) {
    int done, status;
    int rc = exited(pid, &done);
    if (rc) return AP_TRANSPORT_UNKNOWN;
    int signal_failed = kill(-pid, SIGKILL) < 0 && errno != ESRCH;
    int64_t start = monotonic_ms();
    if (start < 0) return AP_TRANSPORT_UNKNOWN;
    int64_t deadline = start + 5000;
    for (;;) {
        rc = reap(pid, &status);
        if (rc > 0) return signal_failed ? AP_TRANSPORT_UNKNOWN : 0;
        if (rc < 0) return AP_TRANSPORT_UNKNOWN;
        int left = remaining(deadline);
        if (left <= 0) return AP_TRANSPORT_UNKNOWN;
        if (pidfd && *pidfd >= 0) {
            struct pollfd pf = {*pidfd, POLLIN, 0};
            int prc = poll(&pf, 1, left);
            if ((prc < 0 && errno != EINTR) ||
                (prc > 0 && (pf.revents & (POLLERR | POLLNVAL)))) {
                close_fd(pidfd);
            }
        } else {
            (void)poll(NULL, 0, left < 20 ? left : 20);
        }
    }
}

int ap_capture_command(char *const argv[], char *const envp[],
    const char *input, size_t input_len, char *out, size_t *out_len,
    char *err, size_t *err_len, size_t output_limit, int timeout_ms,
    int *exit_status) {
    if (!argv || !argv[0] || argv[0][0] != '/' || !envp ||
        (!input && input_len) || input_len > AP_MAX_INPUT ||
        !out || !err || !out_len || !err_len || !exit_status ||
        !output_limit || output_limit > AP_MAX_OUTPUT ||
        timeout_ms <= 0 || timeout_ms > AP_MAX_TIMEOUT) return -EINVAL;
    *out_len = *err_len = 0;
    *exit_status = -1;
    /* An auto-reaping parent cannot pin the child PID until cleanup.
     * Refuse before spawning any command rather than lose its result or
     * risk signaling a reused process-group identity. Do not change the
     * application's signal disposition, including in a GLib task thread. */
    struct sigaction child_action;
    if (sigaction(SIGCHLD, NULL, &child_action) != 0) return -errno;
    if (child_action.sa_handler == SIG_IGN ||
        (child_action.sa_flags & SA_NOCLDWAIT)) return -ECHILD;
    int64_t start = monotonic_ms();
    if (start < 0) return -EIO;
    int64_t deadline = start + timeout_ms;
    int in[2] = {-1,-1}, stdout_pair[2] = {-1,-1}, stderr_pair[2] = {-1,-1}, pidfd = -1;
    int rc = make_pair(in, 1);
    if (!rc) rc = make_pair(stdout_pair, 0);
    if (!rc) rc = make_pair(stderr_pair, 0);
    if (!rc) rc = nonblocking(in[0]);
    if (!rc) rc = nonblocking(stdout_pair[0]);
    if (!rc) rc = nonblocking(stderr_pair[0]);
    if (rc) goto cleanup;

    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int error = posix_spawn_file_actions_init(&actions);
    if (error) { rc = -error; goto cleanup; }
    error = posix_spawnattr_init(&attrs);
    if (error) {
        posix_spawn_file_actions_destroy(&actions);
        rc = -error; goto cleanup;
    }
    error = posix_spawn_file_actions_adddup2(&actions, in[1], STDIN_FILENO);
    if (!error) error = posix_spawn_file_actions_adddup2(&actions, stdout_pair[1], STDOUT_FILENO);
    if (!error) error = posix_spawn_file_actions_adddup2(&actions, stderr_pair[1], STDERR_FILENO);
    if (!error) error = posix_spawn_file_actions_addclosefrom_np(&actions, 3);
    sigset_t empty, defaults;
    sigemptyset(&empty);
    sigemptyset(&defaults);
    sigaddset(&defaults, SIGCHLD);
    sigaddset(&defaults, SIGPIPE);
    sigaddset(&defaults, SIGINT);
    sigaddset(&defaults, SIGTERM);
    sigaddset(&defaults, SIGQUIT);
    sigaddset(&defaults, SIGHUP);
    if (!error) error = posix_spawnattr_setsigmask(&attrs, &empty);
    if (!error) error = posix_spawnattr_setsigdefault(&attrs, &defaults);
    if (!error) error = posix_spawnattr_setpgroup(&attrs, 0);
    if (!error) error = posix_spawnattr_setflags(&attrs,
        POSIX_SPAWN_SETPGROUP | POSIX_SPAWN_SETSIGMASK | POSIX_SPAWN_SETSIGDEF);
    pid_t pid;
    if (!error) error = posix_spawn(&pid, argv[0], &actions, &attrs, argv, envp);
    posix_spawnattr_destroy(&attrs);
    posix_spawn_file_actions_destroy(&actions);
    if (error) { rc = -error; goto cleanup; }
    pidfd = (int)syscall(SYS_pidfd_open, pid, 0U);
    close_fd(&in[1]);
    close_fd(&stdout_pair[1]);
    close_fd(&stderr_pair[1]);
    size_t sent = 0;
    if (!input_len) close_fd(&in[0]);
    for (;;) {
        int left = remaining(deadline);
        if (left <= 0) { rc = left < 0 ? left : -ETIMEDOUT; break; }
        /* EOF on both streams can precede exit. Do not reap the leader
         * while a descendant might still hold either output descriptor. */
        if (stdout_pair[0] < 0 && stderr_pair[0] < 0 && in[0] < 0) {
            int done = 0;
            rc = exited(pid, &done);
            if (rc) { rc = AP_TRANSPORT_UNKNOWN; goto cleanup; }
            if (done) {
                int status;
                if (reap(pid, &status) != 1) { rc = AP_TRANSPORT_UNKNOWN; goto cleanup; }
                *exit_status = WIFEXITED(status) ? WEXITSTATUS(status) :
                    WIFSIGNALED(status) ? 128 + WTERMSIG(status) : -1;
                /* Preserve explicit refusal/cancellation even when the child
                 * declined to consume input. A successful response requires
                 * delivery of every byte. Nonzero status is not a commit. */
                rc = (*exit_status != 0 || sent == input_len) ? 0 : -EPIPE;
                goto cleanup;
            }
            if (pidfd >= 0) {
                struct pollfd pf = {pidfd, POLLIN, 0};
                int prc = poll(&pf, 1, left);
                if ((prc < 0 && errno != EINTR) ||
                    (prc > 0 && (pf.revents & (POLLERR | POLLNVAL)))) {
                    close_fd(&pidfd);
                }
            } else {
                (void)poll(NULL, 0, left < 20 ? left : 20);
            }
            continue;
        }
        struct pollfd fds[3] = {
            {in[0], POLLOUT, 0},
            {stdout_pair[0], POLLIN, 0},
            {stderr_pair[0], POLLIN, 0}
        };
        int ready = poll(fds, 3, left);
        if (ready < 0) {
            if (errno == EINTR) continue;
            rc = -errno; break;
        }
        if (!ready) { rc = -ETIMEDOUT; break; }
        if (fds[0].revents) {
            size_t count = input_len - sent;
            ssize_t n = send(in[0], input + sent, count < 65536 ? count : 65536, MSG_NOSIGNAL);
            if (n > 0) {
                sent += (size_t)n;
                if (sent == input_len) close_fd(&in[0]);
            } else if (!n || (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR)) {
                if (n < 0 && errno != EPIPE && errno != ECONNRESET) { rc = -errno; break; }
                close_fd(&in[0]);
            }
        }
        for (int i = 1; i <= 2; ++i) {
            if (!fds[i].revents) continue;
            int *fd = i == 1 ? &stdout_pair[0] : &stderr_pair[0];
            char *buffer = i == 1 ? out : err;
            size_t *length = i == 1 ? out_len : err_len;
            size_t room = output_limit - *out_len - *err_len;
            char extra;
            ssize_t n = read(*fd, room ? buffer + *length : &extra,
                             room ? (room < 65536 ? room : 65536) : 1);
            if (n > 0) {
                if (!room) { rc = -EFBIG; break; }
                *length += (size_t)n;
            } else if (!n) close_fd(fd);
            else if (errno != EAGAIN && errno != EWOULDBLOCK && errno != EINTR) {
                rc = -errno; break;
            }
        }
        if (rc) break;
    }
    /* Stop only this owned process group; never signal a service by name.
     * A privileged descendant may outlive an ordinary account's cancellation.
     * An unconfirmed cleanup is an explicit unknown outcome. */
    close_fd(&in[0]);
    close_fd(&stdout_pair[0]);
    close_fd(&stderr_pair[0]);
    if (terminate_and_reap(pid, &pidfd)) rc = AP_TRANSPORT_UNKNOWN;
cleanup:
    close_fd(&pidfd);
    close_fd(&in[0]); close_fd(&in[1]);
    close_fd(&stdout_pair[0]); close_fd(&stdout_pair[1]);
    close_fd(&stderr_pair[0]); close_fd(&stderr_pair[1]);
    return rc;
}

int ap_account_home(uint32_t uid, char *home, size_t capacity) {
    if (!home || !capacity || uid == 0 || uid == UINT32_MAX) return -EINVAL;
    struct passwd entry, *found = NULL;
    char sbuf[16384];
    char *heap = NULL;
    char *scratch = sbuf;
    size_t cap = sizeof sbuf;
    int rc = getpwuid_r((uid_t)uid, &entry, scratch, cap, &found);
    if (rc == ERANGE) {
        cap = 65536;
        heap = malloc(cap);
        if (!heap) return -ENOMEM;
        scratch = heap;
        rc = getpwuid_r((uid_t)uid, &entry, scratch, cap, &found);
    }
    int result = -EINVAL;
    if (rc) { result = -rc; goto done; }
    if (!found || entry.pw_uid != (uid_t)uid || !entry.pw_dir || entry.pw_dir[0] != '/')
        goto done;
    size_t length = strlen(entry.pw_dir);
    if (length >= capacity) { result = -ENAMETOOLONG; goto done; }
    memcpy(home, entry.pw_dir, length + 1);
    result = 0;
done:
    free(heap);
    return result;
}
