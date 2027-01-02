/* A private single-owner worker channel. No public socket, shell, PATH
 * lookup, process-name search, or inherited descriptor authority. Installed
 * callers must choose an exact trusted executable and systemd cgroup. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include "private_worker.h"
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/socket.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

#define MAX_FRAME (4u * 1024u * 1024u)
#define CHILD_FD 3
#define GRACE_MS 200
#define KILL_MS 3000

struct worker {
    pid_t pid;
    int pidfd, fd;
    unsigned char frame_header[4];
    size_t header_used, body_used, body_size, read_limit;
    char *frame_body;
};

static int64_t now_ms(void) {
    struct timespec time;
    if (clock_gettime(CLOCK_MONOTONIC, &time)) return -1;
    return (int64_t)time.tv_sec * 1000 + time.tv_nsec / 1000000;
}
static int remaining(int64_t deadline) {
    int64_t now = now_ms();
    if (now < 0) return -1;
    if (deadline <= now) return 0;
    int64_t left = deadline - now;
    return left > INT_MAX ? INT_MAX : (int)left;
}

void lc_worker_close_fd(int fd) { if (fd >= 0) close(fd); }

static int reap(pid_t pid, int *status) {
    int raw;
    pid_t got;
    do { got = waitpid(pid, &raw, WNOHANG); } while (got < 0 && errno == EINTR);
    if (!got) return 0;
    if (got != pid) return -1;
    if (WIFEXITED(raw)) *status = WEXITSTATUS(raw);
    else if (WIFSIGNALED(raw)) *status = 128 + WTERMSIG(raw);
    else return -1;
    return 1;
}

static int await_exit(pid_t pid, int pidfd, int millis, int *status) {
    int64_t start = now_ms();
    if (start < 0) return -1;
    int64_t deadline = start + millis;
    for (;;) {
        int result = reap(pid, status);
        if (result != 0) return result;
        int left = remaining(deadline);
        if (left <= 0) return left;
        if (pidfd >= 0) {
            struct pollfd f = {pidfd,POLLIN,0};
            int rc = poll(&f,1,left);
            if (rc < 0 && errno == EINTR) continue;
            if (rc < 0 || f.revents & (POLLERR|POLLNVAL)) return -1;
            if (!rc) return 0;
        } else {
            /* Exceptional failed-pidfd cleanup only. PID is still ours,
             * unreaped, and cannot be reused by an unrelated process. */
            struct timespec t = {0, (left < 10 ? left : 10) * 1000000L};
            nanosleep(&t,NULL);
        }
    }
}

static int kill_owned(pid_t pid, int pidfd) {
    int rc = pidfd >= 0 ? (int)syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,NULL,0)
                        : kill(pid,SIGKILL);
    return !rc || errno == ESRCH ? 0 : -1;
}

int lc_worker_spawn(const char *path, char *const *argv, char *const *env, void **out) {
    if (!out) return -1;
    *out = NULL;
    if (!path || path[0] != '/' || !argv || !argv[0] || strcmp(path,argv[0]) ||
        !env || getuid() == 0 || geteuid() != getuid()) return -1;
    /* A sole reaper is a required process contract; no silently changing
     * unrelated signal dispositions from a library. */
    struct sigaction current;
    if (sigaction(SIGCHLD,NULL,&current) || current.sa_handler != SIG_DFL ||
        current.sa_flags & SA_NOCLDWAIT) return -1;
    struct worker *w = calloc(1,sizeof *w);
    if (!w) return -1;
    w->fd = w->pidfd = -1;
    int pair[2] = {-1,-1}, child = -1;
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int have_actions = 0, have_attrs = 0, result = -1;
    if (socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair)) goto done;
    /* FD 3 and standard streams may be closed in the caller. Always use
     * an independent high-numbered source for the child's dup2. */
    child = fcntl(pair[1],F_DUPFD_CLOEXEC,4);
    if (child < 0) goto done;
    close(pair[1]); pair[1] = -1;
    if (posix_spawn_file_actions_init(&actions)) goto done;
    have_actions = 1;
    if (posix_spawnattr_init(&attrs)) goto done;
    have_attrs = 1;
    sigset_t empty, defaults;
    if (sigemptyset(&empty) || sigemptyset(&defaults) ||
        sigaddset(&defaults,SIGHUP) || sigaddset(&defaults,SIGINT) ||
        sigaddset(&defaults,SIGTERM) || sigaddset(&defaults,SIGPIPE) ||
        sigaddset(&defaults,SIGCHLD)) goto done;
    if (posix_spawnattr_setsigmask(&attrs,&empty) ||
        posix_spawnattr_setsigdefault(&attrs,&defaults) ||
        posix_spawnattr_setflags(&attrs,POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF) ||
        posix_spawn_file_actions_addopen(&actions,0,"/dev/null",O_RDONLY,0) ||
        posix_spawn_file_actions_addopen(&actions,1,"/dev/null",O_WRONLY,0) ||
        posix_spawn_file_actions_addopen(&actions,2,"/dev/null",O_WRONLY,0) ||
        posix_spawn_file_actions_adddup2(&actions,child,CHILD_FD) ||
        posix_spawn_file_actions_addchdir_np(&actions,"/") ||
        posix_spawn_file_actions_addclosefrom_np(&actions,CHILD_FD+1)) goto done;
    if (posix_spawn(&w->pid,path,&actions,&attrs,argv,env)) goto done;
    w->pidfd = (int)syscall(SYS_pidfd_open,w->pid,0);
    if (w->pidfd < 0) {
        /* No healthy numeric-PID fallback. Retire only the exact unreaped
         * child before returning failure. A failed cleanup is explicit. */
        int status = -1;
        int observed = reap(w->pid,&status);
        if (observed < 0 || (observed == 0 &&
            (kill_owned(w->pid,-1) || await_exit(w->pid,-1,KILL_MS,&status) != 1)))
            result = -2;
        goto done;
    }
    w->fd = pair[0]; pair[0] = -1;
    *out = w;
    result = 0;
done:
    if (have_attrs) posix_spawnattr_destroy(&attrs);
    if (have_actions) posix_spawn_file_actions_destroy(&actions);
    lc_worker_close_fd(child);
    lc_worker_close_fd(pair[0]);
    lc_worker_close_fd(pair[1]);
    if (result != 0) {
        lc_worker_close_fd(w->pidfd);
        free(w);
    }
    return result;
}

int lc_worker_socket(void *handle) {
    struct worker *w = handle;
    return w ? w->fd : -1;
}
int lc_worker_pidfd(void *handle) {
    struct worker *w = handle;
    return w ? w->pidfd : -1;
}
int lc_worker_stop(void *handle, int *exit_status) {
    struct worker *w = handle;
    if (!w || !exit_status) return -1;
    *exit_status = -1;
    lc_worker_close_fd(w->fd);
    w->fd = -1;
    int result = await_exit(w->pid,w->pidfd,GRACE_MS,exit_status);
    int outcome = -1;
    if (result == 1) outcome = 0;
    else if (result == 0 && !kill_owned(w->pid,w->pidfd) &&
             await_exit(w->pid,w->pidfd,KILL_MS,exit_status) == 1)
        outcome = 1;
    /* Even an unavailable clock/poll must not leave a known live child
     * running by choice. Signal the exact pinned identity, report uncertainty. */
    else if (result < 0) (void)kill_owned(w->pid,w->pidfd);
    lc_worker_close_fd(w->pidfd);
    free(w->frame_body);
    free(w);
    return outcome;
}

int lc_worker_adopt(void) {
    if (getuid() == 0 || geteuid() != getuid()) return -1;
    int type = 0; socklen_t len = sizeof type;
    if (getsockopt(CHILD_FD,SOL_SOCKET,SO_TYPE,&type,&len) ||
        len != sizeof type || type != SOCK_STREAM) return -1;
    struct sockaddr_storage address;
    len = sizeof address;
    if (getsockname(CHILD_FD,(struct sockaddr *)&address,&len) ||
        address.ss_family != AF_UNIX) return -1;
    struct ucred peer;
    len = sizeof peer;
    if (getsockopt(CHILD_FD,SOL_SOCKET,SO_PEERCRED,&peer,&len) ||
        len != sizeof peer || peer.uid != getuid() || peer.pid <= 1 ||
        peer.pid != getppid()) return -1;
    /* The peer is the socketpair creator, not an externally supplied PID.
     * Parent-death kill is an additional lifecycle barrier, not proof that
     * a remote effect did not happen. The manager owns the service cgroup. */
    /* Only after exec has selected the separate worker domain, forbid all
     * further exec privilege gains. In particular paplay inherits the sound
     * domain (ix), rather than making another authority-changing transition. */
    if (prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid() != peer.pid ||
        prctl(PR_SET_NO_NEW_PRIVS,1UL,0UL,0UL,0UL) ||
        prctl(PR_SET_DUMPABLE,0) || fcntl(CHILD_FD,F_SETFD,FD_CLOEXEC)) return -1;
    int flags = fcntl(CHILD_FD,F_GETFL);
    if (flags < 0 || fcntl(CHILD_FD,F_SETFL,flags|O_NONBLOCK)) return -1;
    return CHILD_FD;
}

/* Cancel wins over both data and child exit. A reader may still drain
 * complete buffered response bytes after exit; never mistake HUP for a
 * successful frame or retry a partial write on a new channel. */
static int ready(int fd, int pidfd, int cancel, short wanted, int64_t deadline) {
    if (fd < 0) return -1;
    for (;;) {
        int left = remaining(deadline);
        if (left < 0) return -1;
        if (!left) return -2;
        struct pollfd fds[3] = {{fd,wanted,0},{pidfd,POLLIN,0},{cancel,POLLIN,0}};
        int rc = poll(fds,3,left);
        if (rc < 0 && errno == EINTR) continue;
        if (rc < 0) return -1;
        if (!rc) return -2;
        if (fds[2].revents) return -3;
        if (fds[0].revents & (POLLERR|POLLNVAL)) return -1;
        if (wanted == POLLOUT && (fds[1].revents || fds[0].revents & POLLHUP)) return -4;
        if (fds[0].revents & wanted) return 0;
        if (fds[0].revents & POLLHUP || fds[1].revents) return -4;
        return -1;
    }
}

static int transfer(int fd, int pidfd, int cancel, char *data, size_t length,
                    int sending, int64_t deadline) {
    size_t off = 0;
    while (off < length) {
        int rc = ready(fd,pidfd,cancel,sending ? POLLOUT : POLLIN,deadline);
        if (rc) return rc;
        ssize_t n = sending ? send(fd,data+off,length-off,MSG_DONTWAIT|MSG_NOSIGNAL)
                            : recv(fd,data+off,length-off,MSG_DONTWAIT);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n < 0) return -1;
        if (!n) return -4;
        off += (size_t)n;
    }
    return 0;
}
int lc_frame_send(int fd, int pidfd, int cancel, const char *data, size_t length,
                  int64_t deadline) {
    if (!data || !length || length > MAX_FRAME) return -1;
    char header[4] = {(char)(length >> 24),(char)(length >> 16),(char)(length >> 8),(char)length};
    int rc = transfer(fd,pidfd,cancel,header,sizeof header,1,deadline);
    if (rc) return rc;
    return transfer(fd,pidfd,cancel,(char *)data,length,1,deadline);
}
int lc_frame_receive(int fd, int pidfd, int cancel, size_t limit,
                     int64_t deadline, char **data, size_t *length) {
    if (!data || !length || !limit || limit > MAX_FRAME) return -1;
    *data = NULL; *length = 0;
    unsigned char header[4];
    int rc = transfer(fd,pidfd,cancel,(char *)header,sizeof header,0,deadline);
    if (rc) return rc;
    size_t n = ((size_t)header[0] << 24) | ((size_t)header[1] << 16) |
               ((size_t)header[2] << 8) | header[3];
    if (!n || n > limit) return -1;
    char *bytes = malloc(n);
    if (!bytes) return -1;
    rc = transfer(fd,pidfd,cancel,bytes,n,0,deadline);
    if (rc) { free(bytes); return rc; }
    *data = bytes; *length = n;
    return 0;
}
/* Incremental response reader for a coordinator poll turn. Never waits for
 * more data and never consumes more than one 64 KiB slice per invocation.
 * A partial frame belongs to this exact child until completion or stop. */
int lc_worker_read_step(void *handle, size_t limit, int64_t deadline,
                        char **data, size_t *length) {
    struct worker *w = handle;
    if (!data || !length) return -1;
    *data = NULL;
    *length = 0;
    if (!w || w->fd < 0 || !limit || limit > MAX_FRAME) return -1;
    int left = remaining(deadline);
    if (left <= 0) return left == 0 ? -2 : -1;
    if (w->read_limit && w->read_limit != limit) return -1;
    w->read_limit = limit;
    size_t budget = 64u * 1024u;
    while (budget) {
        char *target;
        size_t count;
        int header = w->header_used < sizeof w->frame_header;
        if (header) {
            target = (char *)w->frame_header + w->header_used;
            count = sizeof w->frame_header - w->header_used;
        } else {
            target = w->frame_body + w->body_used;
            count = w->body_size - w->body_used;
        }
        if (count > budget) count = budget;
        ssize_t n = recv(w->fd,target,count,MSG_DONTWAIT);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK))
            return 1;
        if (n < 0) return -1;
        if (!n) return -4;
        budget -= (size_t)n;
        if (header) {
            w->header_used += (size_t)n;
            if (w->header_used == sizeof w->frame_header) {
                const unsigned char *h = w->frame_header;
                w->body_size = ((size_t)h[0] << 24) | ((size_t)h[1] << 16) |
                               ((size_t)h[2] << 8) | h[3];
                if (!w->body_size || w->body_size > limit || w->body_size > MAX_FRAME) return -1;
                if (w->frame_body) { free(w->frame_body); w->frame_body = NULL; }
                w->frame_body = malloc(w->body_size);
                if (!w->frame_body) return -1;
            }
        } else {
            w->body_used += (size_t)n;
            if (w->body_used == w->body_size) {
                *data = w->frame_body;
                *length = w->body_size;
                w->frame_body = NULL;
                w->header_used = w->body_used = w->body_size = w->read_limit = 0;
                return 0;
            }
        }
    }
    return 1;
}
void lc_frame_free(char *data) { free(data); }
