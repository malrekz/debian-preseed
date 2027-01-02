## Shared authenticated SOCK_SEQPACKET IPC and read-only root network capability
## projection for Web Apps Manager components (supervisor, CLI, GTK4 overlay, runtime).
## Signal-driven / bounded-deadline I/O only: zero polling, zero PID guessing.
import std/[algorithm, json, os, posix, strutils, tables]
when defined(webappFlatBuild):
  import native_session_account, native_webapp_identity, native_webapp_literal
else:
  import ../session/account
  import identity, literal

const
  maxControlFrame* = 16 * 1024
  maxInstanceSockets* = 256
  maxNetworkProjectionBytes* = 64 * 1024
  rootNetworkProjectionPath* = "__INSTALLER_PATH_DIR_RUN__/labwc/managed-network/webapp-profiles.json"
  rootManagedWebAppOverlayPath* = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps/applications.d/webapp.lua"

type
  ControlReply* = object
    ok*: bool
    error*: string
    payload*: JsonNode

  LiveInstanceInfo* = object
    id*, instance*, state*, profileMode*, networkProfile*, gpuMode*: string
    socketPath*: string
    online*: bool
    pid*: uint32
    startedAt*: int64

  WebAppNetworkProfileCap* = object
    name*: string
    enabled*, tcp*, udp*, dns*, proxied*, lanAccess*: bool
    ipv4*, ipv6*, firewall*, namespace*, topology*, limits*: string

  WebAppNetworkProjection* = object
    available*: bool
    fromBroker*: bool
    generation*, policyRevision*, defaultProfile*: string
    enabled*: bool
    allowedProfiles*: seq[string]
    profiles*: Table[string, WebAppNetworkProfileCap]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/openat2.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int64_t wc_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static int wc_remaining_ms(int64_t deadline) {
    int64_t now = wc_now_ms();
    if (now < 0 || now >= deadline) return 0;
    int64_t left = deadline - now;
    return left > INT_MAX ? INT_MAX : (int)left;
}

static int wc_ensure_dir(const char *parent, const char *name, uint32_t uid) {
    struct open_how phow = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                             .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
    int pfd = (int)syscall(SYS_openat2, AT_FDCWD, parent, &phow, sizeof phow);
    if (pfd < 0) return -1;
    struct stat pst;
    if (fstat(pfd, &pst) != 0 || !S_ISDIR(pst.st_mode) || pst.st_uid != uid || (pst.st_mode & 0077) != 0) {
        close(pfd);
        return -1;
    }
    if (mkdirat(pfd, name, 0700) != 0 && errno != EEXIST) {
        close(pfd);
        return -1;
    }
    struct open_how chow = { .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC,
                             .resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV };
    int cfd = (int)syscall(SYS_openat2, pfd, name, &chow, sizeof chow);
    close(pfd);
    if (cfd < 0) return -1;
    struct stat cst;
    int ok = (fstat(cfd, &cst) == 0 && S_ISDIR(cst.st_mode) && cst.st_uid == uid && (cst.st_mode & 07777) == 0700);
    close(cfd);
    return ok ? 0 : -1;
}

static int wc_bind_seqpacket(const char *path, uint32_t uid, uint64_t *dev, uint64_t *ino) {
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (!path || strlen(path) >= sizeof addr.sun_path || !dev || !ino) return -1;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 3) { if (fd >= 0) close(fd); return -1; }
    int one = 1;
    if (setsockopt(fd, SOL_SOCKET, SO_PASSCRED, &one, sizeof one) != 0) {
        close(fd); return -1;
    }
    mode_t old = umask(0177);
    int rc = bind(fd, (struct sockaddr *)&addr, sizeof addr);
    umask(old);
    if (rc != 0) { close(fd); return -1; }
    struct stat st;
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode) || st.st_uid != uid ||
        st.st_nlink != 1 || (st.st_mode & 07777) != 0600 || listen(fd, 16) != 0) {
        if (lstat(path, &st) == 0 && S_ISSOCK(st.st_mode) && st.st_uid == uid)
            (void)unlink(path);
        close(fd);
        return -1;
    }
    *dev = (uint64_t)st.st_dev;
    *ino = (uint64_t)st.st_ino;
    return fd;
}

static int wc_unlink_exact(const char *path, uint32_t uid, uint64_t dev, uint64_t ino) {
    struct stat st;
    if (!path || !ino || lstat(path, &st) != 0) return -1;
    if (!S_ISSOCK(st.st_mode) || st.st_uid != uid || st.st_nlink != 1 ||
        (uint64_t)st.st_dev != dev || (uint64_t)st.st_ino != ino) return -1;
    return unlink(path);
}

static int wc_peer_label_allowed(int fd, const char *allowed_labels) {
    if (!allowed_labels || !*allowed_labels) return 1;
    char label[256];
    socklen_t llen = sizeof label;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERSEC, label, &llen) != 0) return 0;
    if (llen > 0 && label[llen - 1] == '\0') --llen;
    const char *p = allowed_labels;
    while (*p) {
        const char *sep = strchr(p, '|');
        size_t n = sep ? (size_t)(sep - p) : strlen(p);
        if (n == (size_t)llen && memcmp(label, p, n) == 0) return 1;
        if (!sep) break;
        p = sep + 1;
    }
    return 0;
}

static int wc_accept_uid(int listener, uint32_t expected_uid, const char *allowed_labels, uint32_t *peer_pid) {
    int fd = accept4(listener, NULL, NULL, SOCK_NONBLOCK | SOCK_CLOEXEC);
    if (fd < 3) { if (fd >= 0) close(fd); return -1; }
    int stype = 0;
    socklen_t slen = sizeof stype;
    if (getsockopt(fd, SOL_SOCKET, SO_TYPE, &stype, &slen) != 0 || stype != SOCK_SEQPACKET) {
        close(fd);
        return -1;
    }
    struct ucred cred;
    socklen_t len = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &len) != 0 ||
        len != sizeof cred || cred.uid != expected_uid || cred.pid <= 1) {
        close(fd);
        return -1;
    }
    if (!wc_peer_label_allowed(fd, allowed_labels)) {
        close(fd);
        return -1;
    }
    if (peer_pid) *peer_pid = (uint32_t)cred.pid;
    return fd;
}

static int wc_exchange(const char *path, uint32_t expected_uid, const char *required_label,
                       const char *req, size_t req_len, char *resp, size_t resp_cap,
                       int timeout_ms, uint32_t *peer_pid) {
    struct stat st;
    if (!path || !req || req_len == 0 || req_len > 16384 || !resp || resp_cap < 2) return -1;
    if (lstat(path, &st) != 0 || !S_ISSOCK(st.st_mode) || st.st_uid != expected_uid ||
        (st.st_mode & 0077) != 0) return -1;
    struct sockaddr_un addr;
    memset(&addr, 0, sizeof addr);
    addr.sun_family = AF_UNIX;
    if (strlen(path) >= sizeof addr.sun_path) return -1;
    memcpy(addr.sun_path, path, strlen(path) + 1);
    int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
    if (fd < 3) { if (fd >= 0) close(fd); return -1; }
    int rc = -1;
    int64_t deadline = wc_now_ms();
    if (deadline < 0) goto out;
    deadline += (timeout_ms > 0 ? timeout_ms : 500);
    if (connect(fd, (struct sockaddr *)&addr, sizeof addr) != 0) {
        if (errno != EINPROGRESS && errno != EAGAIN) goto out;
        for (;;) {
            int left = wc_remaining_ms(deadline);
            if (left <= 0) goto out;
            struct pollfd p = { fd, POLLOUT, 0 };
            int pr = poll(&p, 1, left);
            if (pr < 0 && errno == EINTR) continue;
            if (pr <= 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL))) goto out;
            break;
        }
        int err = 0;
        socklen_t elen = sizeof err;
        if (getsockopt(fd, SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) goto out;
    }
    struct ucred cred;
    socklen_t clen = sizeof cred;
    if (getsockopt(fd, SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
        clen != sizeof cred || cred.uid != expected_uid || cred.pid <= 1) goto out;
    if (required_label && *required_label) {
        char label[256];
        socklen_t llen = sizeof label;
        if (getsockopt(fd, SOL_SOCKET, SO_PEERSEC, label, &llen) != 0) goto out;
        if (llen > 0 && label[llen - 1] == '\0') --llen;
        size_t need = strlen(required_label);
        if (llen != need || memcmp(label, required_label, need) != 0) goto out;
    }
    if (peer_pid) *peer_pid = (uint32_t)cred.pid;
    for (;;) {
        ssize_t n = send(fd, req, req_len, MSG_DONTWAIT | MSG_NOSIGNAL);
        if (n == (ssize_t)req_len) break;
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) {
            for (;;) {
                int left = wc_remaining_ms(deadline);
                if (left <= 0) goto out;
                struct pollfd p = { fd, POLLOUT, 0 };
                int pr = poll(&p, 1, left);
                if (pr < 0 && errno == EINTR) continue;
                if (pr <= 0 || (p.revents & (POLLERR | POLLHUP | POLLNVAL))) goto out;
                break;
            }
            continue;
        }
        goto out;
    }
    for (;;) {
        int left = wc_remaining_ms(deadline);
        if (left <= 0) goto out;
        struct pollfd p = { fd, POLLIN, 0 };
        int pr = poll(&p, 1, left);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0 || (p.revents & POLLNVAL)) goto out;
        struct iovec iov = { resp, resp_cap - 1 };
        struct msghdr msg;
        memset(&msg, 0, sizeof msg);
        msg.msg_iov = &iov;
        msg.msg_iovlen = 1;
        ssize_t n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0 || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) goto out;
        resp[n] = '\0';
        rc = (int)n;
        break;
    }
out:
    close(fd);
    return rc;
}

static int wc_send_frame(int fd, const char *buf, size_t len) {
    if (fd < 3 || !buf || len == 0 || len > 16384) return -1;
    ssize_t n;
    do { n = send(fd, buf, len, MSG_DONTWAIT | MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
    return n == (ssize_t)len ? 0 : -1;
}

static int wc_recv_frame(int fd, char *buf, size_t cap) {
    if (fd < 3 || !buf || cap < 2) return -1;
    struct iovec iov = { buf, cap - 1 };
    struct msghdr msg;
    memset(&msg, 0, sizeof msg);
    msg.msg_iov = &iov;
    msg.msg_iovlen = 1;
    ssize_t n;
    do { n = recvmsg(fd, &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
    if (n < 0) return (errno == EAGAIN || errno == EWOULDBLOCK) ? -2 : -1;
    if (n == 0 || (msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) return -1;
    buf[n] = '\0';
    return (int)n;
}

static int wc_recv_frame_wait(int fd, char *buf, size_t cap, int timeout_ms) {
    if (fd < 3 || !buf || cap < 2) return -1;
    int64_t deadline = wc_now_ms();
    if (deadline < 0) return -1;
    deadline += (timeout_ms > 0 ? timeout_ms : 200);
    for (;;) {
        int n = wc_recv_frame(fd, buf, cap);
        if (n != -2) return n;
        int left = wc_remaining_ms(deadline);
        if (left <= 0) return -1;
        struct pollfd p = { fd, POLLIN, 0 };
        int pr = poll(&p, 1, left);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0 || (p.revents & POLLNVAL)) return -1;
    }
}

static int wc_read_root_file(const char *path, char *out, size_t cap) {
    if (!path || !out || cap < 2) return -1;
    struct open_how how = { .flags = O_RDONLY | O_CLOEXEC,
                            .resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS };
    int fd = (int)syscall(SYS_openat2, AT_FDCWD, path, &how, sizeof how);
    if (fd < 0) return -1;
    struct stat st;
    int rc = -1;
    if (fstat(fd, &st) == 0 && S_ISREG(st.st_mode) && st.st_uid == 0 && st.st_gid == 0 &&
        (st.st_mode & 0022) == 0 && st.st_size > 0 && (size_t)st.st_size < cap) {
        size_t off = 0;
        while (off < (size_t)st.st_size) {
            ssize_t n = read(fd, out + off, (size_t)st.st_size - off);
            if (n < 0 && errno == EINTR) continue;
            if (n <= 0) goto done;
            off += (size_t)n;
        }
        out[off] = '\0';
        rc = (int)off;
    }
done:
    close(fd);
    return rc;
}

/* Concurrent bounded poll() probing of up to 32 instance sockets under ONE shared monotonic deadline.
 * Confirmed-dead ECONNREFUSED sockets matching exact owned lstat (dev, ino) are safely reaped. */
#define WC_PROBE_BATCH_MAX 32
static int wc_probe_batch(char *const *paths, int count, uint32_t expected_uid,
                          const char *required_label, const char *req, size_t req_len,
                          char *resp_buf, size_t stride, int *resp_lens, int timeout_ms,
                          int reap_dead) {
    if (!paths || count <= 0 || count > WC_PROBE_BATCH_MAX || !req || req_len == 0 ||
        req_len > 16384 || !resp_buf || stride < 2 || !resp_lens) return -1;
    int fds[WC_PROBE_BATCH_MAX];
    int state[WC_PROBE_BATCH_MAX]; /* 0=done/dead, 1=connecting, 2=sending, 3=recving */
    uint64_t sdevs[WC_PROBE_BATCH_MAX];
    uint64_t sinos[WC_PROBE_BATCH_MAX];
    for (int i = 0; i < count; ++i) {
        fds[i] = -1;
        state[i] = 0;
        sdevs[i] = 0;
        sinos[i] = 0;
        resp_lens[i] = -1;
        struct stat st;
        if (!paths[i] || strlen(paths[i]) >= sizeof(((struct sockaddr_un *)0)->sun_path)) continue;
        if (lstat(paths[i], &st) != 0 || !S_ISSOCK(st.st_mode) || st.st_uid != expected_uid ||
            st.st_nlink != 1 || (st.st_mode & 0077) != 0) continue;
        uint64_t sdev = (uint64_t)st.st_dev, sino = (uint64_t)st.st_ino;
        sdevs[i] = sdev;
        sinos[i] = sino;
        int fd = socket(AF_UNIX, SOCK_SEQPACKET | SOCK_NONBLOCK | SOCK_CLOEXEC, 0);
        if (fd < 3) { if (fd >= 0) close(fd); continue; }
        struct sockaddr_un addr;
        memset(&addr, 0, sizeof addr);
        addr.sun_family = AF_UNIX;
        memcpy(addr.sun_path, paths[i], strlen(paths[i]) + 1);
        if (connect(fd, (struct sockaddr *)&addr, sizeof addr) == 0) {
            fds[i] = fd;
            state[i] = 2;
        } else if (errno == EINPROGRESS || errno == EAGAIN) {
            fds[i] = fd;
            state[i] = 1;
        } else {
            int saved = errno;
            close(fd);
            if (reap_dead && saved == ECONNREFUSED)
                (void)wc_unlink_exact(paths[i], expected_uid, sdev, sino);
        }
    }
    int64_t deadline = wc_now_ms();
    if (deadline >= 0) deadline += (timeout_ms > 0 ? timeout_ms : 400);
    for (int i = 0; i < count; ++i) {
        if (state[i] != 2) continue;
        struct ucred cred;
        socklen_t clen = sizeof cred;
        if (getsockopt(fds[i], SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
            clen != sizeof cred || cred.uid != expected_uid || cred.pid <= 1 ||
            !wc_peer_label_allowed(fds[i], required_label)) {
            close(fds[i]); fds[i] = -1; state[i] = 0; continue;
        }
        ssize_t n;
        do { n = send(fds[i], req, req_len, MSG_DONTWAIT | MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
        if (n == (ssize_t)req_len) state[i] = 3;
        else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) state[i] = 2;
        else { close(fds[i]); fds[i] = -1; state[i] = 0; }
    }
    while (deadline >= 0) {
        struct pollfd pfds[WC_PROBE_BATCH_MAX];
        int map[WC_PROBE_BATCH_MAX];
        nfds_t nfds = 0;
        for (int i = 0; i < count; ++i) {
            if (state[i] == 0 || fds[i] < 0) continue;
            map[nfds] = i;
            pfds[nfds].fd = fds[i];
            pfds[nfds].events = (state[i] == 3) ? POLLIN : POLLOUT;
            pfds[nfds].revents = 0;
            nfds++;
        }
        if (nfds == 0) break;
        int left = wc_remaining_ms(deadline);
        if (left <= 0) break;
        int pr = poll(pfds, nfds, left);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        for (nfds_t k = 0; k < nfds; ++k) {
            if (pfds[k].revents == 0) continue;
            int i = map[k];
            if (pfds[k].revents & (POLLERR | POLLHUP | POLLNVAL)) {
                if (state[i] == 1 && reap_dead && sinos[i] != 0) {
                    int err = 0; socklen_t elen = sizeof err;
                    if (getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &err, &elen) == 0 &&
                        err == ECONNREFUSED)
                        (void)wc_unlink_exact(paths[i], expected_uid, sdevs[i], sinos[i]);
                }
                close(fds[i]); fds[i] = -1; state[i] = 0;
                continue;
            }
            if (state[i] == 1) {
                int err = 0; socklen_t elen = sizeof err;
                if (getsockopt(fds[i], SOL_SOCKET, SO_ERROR, &err, &elen) != 0 || err != 0) {
                    close(fds[i]); fds[i] = -1; state[i] = 0; continue;
                }
                struct ucred cred; socklen_t clen = sizeof cred;
                if (getsockopt(fds[i], SOL_SOCKET, SO_PEERCRED, &cred, &clen) != 0 ||
                    clen != sizeof cred || cred.uid != expected_uid || cred.pid <= 1 ||
                    !wc_peer_label_allowed(fds[i], required_label)) {
                    close(fds[i]); fds[i] = -1; state[i] = 0; continue;
                }
                state[i] = 2;
            }
            if (state[i] == 2) {
                ssize_t n;
                do { n = send(fds[i], req, req_len, MSG_DONTWAIT | MSG_NOSIGNAL); } while (n < 0 && errno == EINTR);
                if (n == (ssize_t)req_len) state[i] = 3;
                else if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                else { close(fds[i]); fds[i] = -1; state[i] = 0; }
                continue;
            }
            if (state[i] == 3) {
                char *slot = resp_buf + (size_t)i * stride;
                struct iovec iov = { slot, stride - 1 };
                struct msghdr msg;
                memset(&msg, 0, sizeof msg);
                msg.msg_iov = &iov;
                msg.msg_iovlen = 1;
                ssize_t n;
                do { n = recvmsg(fds[i], &msg, MSG_DONTWAIT | MSG_CMSG_CLOEXEC); } while (n < 0 && errno == EINTR);
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) continue;
                if (n > 0 && !(msg.msg_flags & (MSG_TRUNC | MSG_CTRUNC))) {
                    slot[n] = '\0';
                    resp_lens[i] = (int)n;
                }
                close(fds[i]); fds[i] = -1; state[i] = 0;
            }
        }
    }
    for (int i = 0; i < count; ++i)
        if (fds[i] >= 0) close(fds[i]);
    return 0;
}

/* Shared bounded child runner using pidfd + pidfd_send_signal (zero PID-reuse risk, zero polling). */
static int wc_run_bounded(char *const *argv, char *out, size_t cap,
                          size_t *out_len, int timeout_ms, int *exit_code) {
    if (!argv || !argv[0] || !exit_code) return -1;
    *exit_code = -1;
    if (out_len) *out_len = 0;
    int pfd[2] = { -1, -1 };
    if (out && cap > 0) {
        if (pipe2(pfd, O_CLOEXEC | O_NONBLOCK) != 0) return -1;
    }
    pid_t pid = fork();
    if (pid < 0) {
        if (pfd[0] >= 0) close(pfd[0]);
        if (pfd[1] >= 0) close(pfd[1]);
        return -1;
    }
    if (pid == 0) {
        int devnull = open("/dev/null", O_RDWR | O_CLOEXEC);
        if (devnull >= 0) {
            dup2(devnull, STDIN_FILENO);
            if (!out) dup2(devnull, STDOUT_FILENO);
            dup2(devnull, STDERR_FILENO);
            if (devnull > 2) close(devnull);
        }
        if (pfd[1] >= 0) {
            int flags = fcntl(pfd[1], F_GETFL);
            if (flags >= 0) fcntl(pfd[1], F_SETFL, flags & ~O_NONBLOCK);
            dup2(pfd[1], STDOUT_FILENO);
            close(pfd[0]);
            close(pfd[1]);
        }
        execv(argv[0], (char *const *)argv);
        _exit(127);
    }
    if (pfd[1] >= 0) close(pfd[1]);
    int pidfd = (int)syscall(SYS_pidfd_open, pid, 0U);
    if (pidfd < 0) {
        if (pfd[0] >= 0) close(pfd[0]);
        (void)kill(pid, SIGKILL);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return -1;
    }
    int64_t start_ms = wc_now_ms();
    if (start_ms < 0) {
        if (pfd[0] >= 0) close(pfd[0]);
        (void)syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0U);
        close(pidfd);
        int st = 0;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        return -1;
    }
    int64_t deadline = start_ms + (timeout_ms > 0 ? timeout_ms : 15000);

    size_t used = 0;
    int pipe_open = (pfd[0] >= 0);
    int child_done = 0;
    int timed_out = 0;
    while (!child_done || pipe_open) {
        int left = wc_remaining_ms(deadline);
        if (left <= 0) {
            timed_out = 1;
            (void)syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0U);
            break;
        }
        struct pollfd fds[2];
        nfds_t nfds = 0;
        int pipe_idx = -1, pid_idx = -1;
        if (pipe_open) {
            pipe_idx = (int)nfds;
            fds[nfds].fd = pfd[0]; fds[nfds].events = POLLIN; fds[nfds].revents = 0;
            nfds++;
        }
        if (!child_done) {
            pid_idx = (int)nfds;
            fds[nfds].fd = pidfd; fds[nfds].events = POLLIN; fds[nfds].revents = 0;
            nfds++;
        }
        if (nfds == 0) break;
        int pr = poll(fds, nfds, left);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) {
            timed_out = 1;
            (void)syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0U);
            break;
        }
        if (pipe_idx >= 0 && (fds[pipe_idx].revents & (POLLIN | POLLHUP | POLLERR))) {
            for (;;) {
                char discard[1024];
                ssize_t n = (used < cap) ? read(pfd[0], out + used, cap - used)
                                         : read(pfd[0], discard, sizeof discard);
                if (n < 0 && errno == EINTR) continue;
                if (n < 0 && (errno == EAGAIN || errno == EWOULDBLOCK)) break;
                if (n <= 0) { close(pfd[0]); pfd[0] = -1; pipe_open = 0; break; }
                if (used < cap) used += (size_t)n;
            }
        }
        if (pid_idx >= 0 && (fds[pid_idx].revents & (POLLIN | POLLHUP | POLLERR))) child_done = 1;
    }
    if (pfd[0] >= 0) close(pfd[0]);
    close(pidfd);
    int status = 0;
    while (waitpid(pid, &status, 0) < 0 && errno == EINTR) {}
    if (out_len) *out_len = used;
    if (!timed_out && WIFEXITED(status)) { *exit_code = WEXITSTATUS(status); return 0; }
    return -1;
}

/* Shared inotify-driven wait until every named socket disappears from dir. Zero polling. */
static int wc_wait_sockets_retired(const char *dir, char *const *paths,
                                   int count, int timeout_ms) {
    if (!dir || !paths || count <= 0) return 0;
    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) return -1;
    int wd = inotify_add_watch(ifd, dir, IN_DELETE | IN_MOVED_FROM | IN_DELETE_SELF);
    if (wd < 0) {
        close(ifd);
        struct stat st;
        for (int i = 0; i < count; ++i)
            if (lstat(paths[i], &st) == 0) return -1;
        return 0;
    }
    int64_t deadline = wc_now_ms();
    if (deadline < 0) { close(ifd); return -1; }
    deadline += (timeout_ms > 0 ? timeout_ms : 10000);
    int rc = -1;
    for (;;) {
        int remaining = 0;
        struct stat st;
        for (int i = 0; i < count; ++i)
            if (lstat(paths[i], &st) == 0) remaining++;
        if (remaining == 0) { rc = 0; break; }
        int left = wc_remaining_ms(deadline);
        if (left <= 0) break;
        struct pollfd p = { ifd, POLLIN, 0 };
        int pr = poll(&p, 1, left);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            int rem_now = 0;
            for (int i = 0; i < count; ++i)
                if (lstat(paths[i], &st) == 0) rem_now++;
            if (rem_now == 0) rc = 0;
            break;
        }
        char evbuf[4096];
        for (;;) {
            ssize_t n = read(ifd, evbuf, sizeof evbuf);
            if (n > 0) continue;
            if (n < 0 && errno == EINTR) continue;
            break;
        }
    }
    close(ifd);
    return rc;
}
""".}

proc ensureDirRaw(parent, name: cstring; uid: uint32): cint {.importc: "wc_ensure_dir", nodecl.}
proc bindSeqpacketRaw(path: cstring; uid: uint32; dev, ino: ptr uint64): cint {.importc: "wc_bind_seqpacket", nodecl.}
proc unlinkExactRaw(path: cstring; uid: uint32; dev, ino: uint64): cint {.importc: "wc_unlink_exact", nodecl.}
proc acceptUidRaw(listener: cint; uid: uint32; allowedLabels: cstring; peerPid: ptr uint32): cint
  {.importc: "wc_accept_uid", nodecl.}
proc exchangeRaw(path: cstring; uid: uint32; label, req: cstring; reqLen: csize_t;
                 resp: pointer; respCap: csize_t; timeoutMs: cint; peerPid: ptr uint32): cint
  {.importc: "wc_exchange", nodecl.}
proc sendFrameRaw(fd: cint; buf: cstring; len: csize_t): cint {.importc: "wc_send_frame", nodecl.}
proc recvFrameRaw(fd: cint; buf: pointer; cap: csize_t): cint {.importc: "wc_recv_frame", nodecl.}
proc recvFrameWaitRaw(fd: cint; buf: pointer; cap: csize_t; timeoutMs: cint): cint
  {.importc: "wc_recv_frame_wait", nodecl.}
proc readRootFileRaw(path: cstring; buf: pointer; cap: csize_t): cint {.importc: "wc_read_root_file", nodecl.}
proc probeBatchRaw(paths: cstringArray; count: cint; uid: uint32; label, req: cstring;
                   reqLen: csize_t; respBuf: pointer; stride: csize_t; respLens: ptr cint;
                   timeoutMs, reapDead: cint): cint {.importc: "wc_probe_batch", nodecl.}
proc runBoundedRaw(argv: cstringArray; output: pointer; cap: csize_t; outLen: ptr csize_t;
                   timeoutMs: cint; exitCode: ptr cint): cint {.importc: "wc_run_bounded", nodecl.}
proc waitSocketsRetiredRaw(dir: cstring; paths: cstringArray; count, timeoutMs: cint): cint
  {.importc: "wc_wait_sockets_retired", nodecl.}

proc runBoundedProcess*(argv: seq[string]; maxOutput = 0;
                        timeoutMs = 15_000): tuple[ok: bool, exitCode: int, output: string] =
  if argv.len == 0: return
  let cargv = allocCStringArray(argv)
  defer: deallocCStringArray(cargv)
  var code: cint = -1
  var got: csize_t = 0
  if maxOutput > 0:
    result.output = newString(maxOutput)
    let rc = runBoundedRaw(cargv, addr result.output[0], csize_t(maxOutput), addr got,
      cint(timeoutMs), addr code)
    result.output.setLen(int(got))
    result.ok = rc == 0
  else:
    let rc = runBoundedRaw(cargv, nil, 0, nil, cint(timeoutMs), addr code)
    result.ok = rc == 0
  result.exitCode = int(code)

proc waitSocketsRetired*(dir: string; paths: seq[string]; timeoutMs = 10_000): bool =
  result = false
  if paths.len == 0: return true
  let cpaths = allocCStringArray(paths)
  defer: deallocCStringArray(cpaths)
  result = waitSocketsRetiredRaw(dir.cstring, cpaths, cint(paths.len), cint(timeoutMs)) == 0

proc matchesPrefixCI(s: string; pos: int; prefix: string): bool {.inline.} =
  if pos + prefix.len > s.len: return false
  for k in 0..<prefix.len:
    var ch = s[pos + k]
    if ch in {'A'..'Z'}: ch = chr(ord(ch) + 32)
    if ch != prefix[k]: return false
  true

proc addSlice(dst: var string; src: string; first, lastExcl: int) {.inline.} =
  let count = lastExcl - first
  if count <= 0: return
  let prev = dst.len
  dst.setLen(prev + count)
  copyMem(addr dst[prev], unsafeAddr src[first], count)

proc redactLogLine*(line: string): string =
  ## Shared log redactor: strips URL query strings, fragments, auth headers, cookies, and tokens.
  result = newStringOfCap(line.len)
  var i = 0
  let n = line.len
  while i < n:
    var headerHit = false
    for hdr in ["authorization:", "cookie:", "set-cookie:"]:
      if matchesPrefixCI(line, i, hdr):
        result.addSlice(line, i, i + hdr.len)
        result.add(" [REDACTED]")
        headerHit = true
        break
    if headerHit: break
    let isHttps = matchesPrefixCI(line, i, "https://")
    if isHttps or matchesPrefixCI(line, i, "http://"):
      var j = i + (if isHttps: 8 else: 7)
      while j < n and line[j] notin {' ', '\t', '"', '\'', ')', ']', '>', '?', '#'}:
        inc j
      result.addSlice(line, i, j)
      if j < n and line[j] in {'?', '#'}:
        result.add("[REDACTED]")
        while j < n and line[j] notin {' ', '\t', '"', '\'', ')', ']', '>'}:
          inc j
      i = j
      continue
    var matched = false
    for prefix in ["token=", "access_token=", "refresh_token=", "password=", "secret=", "bearer "]:
      if matchesPrefixCI(line, i, prefix):
        result.addSlice(line, i, i + prefix.len)
        result.add("[REDACTED]")
        var j = i + prefix.len
        while j < n and line[j] notin {' ', '\t', '&', ';', '"', '\'', ',', '}', ']'}:
          inc j
        i = j
        matched = true
        break
    if matched: continue
    result.add(line[i])
    inc i

proc instancesDir*(runtimeDir: string): string =
  runtimeDir & "/labwc/web-apps/instances"

proc ensureWebAppRuntimeDirs*(runtimeDir: string; uid: uint32): bool =
  if ensureDirRaw(runtimeDir.cstring, "labwc", uid) != 0: return false
  if ensureDirRaw((runtimeDir & "/labwc").cstring, "web-apps", uid) != 0: return false
  ensureDirRaw((runtimeDir & "/labwc/web-apps").cstring, "instances", uid) == 0

proc instanceSocketPath*(runtimeDir, id, instance: string): string =
  if not validId(id) or not validWebAppInstance(instance):
    raise newException(ValueError, "invalid web app instance socket identity")
  result = instancesDir(runtimeDir) & "/" & id & "-" & instance & ".sock"
  if result.len >= 107:
    raise newException(ValueError, "web app instance socket path exceeds sun_path limit")

proc bindSeqpacketSocket*(path: string; uid: uint32; dev, ino: var uint64): cint =
  if path.len == 0 or path.len >= 107:
    return -1
  bindSeqpacketRaw(path.cstring, uid, addr dev, addr ino)

proc bindInstanceSocket*(runtimeDir, id, instance: string; uid: uint32;
                         dev, ino: var uint64): cint =
  if not ensureWebAppRuntimeDirs(runtimeDir, uid):
    raise newException(IOError, "cannot prepare web app runtime directories")
  let path = instanceSocketPath(runtimeDir, id, instance)
  result = bindSeqpacketRaw(path.cstring, uid, addr dev, addr ino)
  if result < 3:
    raise newException(IOError, "cannot bind web app instance control socket")

proc unlinkInstanceSocket*(path: string; uid: uint32; dev, ino: uint64): bool =
  unlinkExactRaw(path.cstring, uid, dev, ino) == 0

proc acceptControlPeer*(listener: cint; uid: uint32; peerPid: var uint32;
                        allowedLabels = "labwc-webapp (enforce)|labwc-webapp-manager (enforce)|labwc-app (enforce)"): cint =
  acceptUidRaw(listener, uid, allowedLabels.cstring, addr peerPid)

proc explicitBzero*(p: pointer; n: csize_t) {.importc: "explicit_bzero", header: "<string.h>".}

proc wipeBytes*(buf: var seq[byte]) =
  if buf.len > 0:
    explicitBzero(addr buf[0], csize_t(buf.len))
    buf.setLen(0)

proc wipeString*(s: var string) =
  if s.len > 0:
    explicitBzero(addr s[0], csize_t(s.len))
    s.setLen(0)

proc wipeJsonField*(node: JsonNode; key: string) =
  if node != nil and node.kind == JObject and node.hasKey(key) and node[key].kind == JString:
    wipeString(node[key].str)

proc sendControlFrame*(fd: cint; node: JsonNode): bool =
  var text = $node
  defer: wipeString(text)
  if text.len == 0 or text.len > maxControlFrame: return false
  sendFrameRaw(fd, text.cstring, csize_t(text.len)) == 0

proc recvControlFrame*(fd: cint; node: var JsonNode): int =
  ## Returns 1 on valid JSON frame, 0 on EAGAIN, -1 on EOF/error.
  result = -1
  var raw = newSeq[byte](maxControlFrame + 1)
  defer: wipeBytes(raw)
  let n = recvFrameRaw(fd, addr raw[0], csize_t(raw.len))
  if n == -2: return 0
  if n <= 0: return -1
  var buf = newString(int(n))
  defer: wipeString(buf)
  for i in 0..<int(n): buf[i] = char(raw[i])
  try:
    node = parseJson(buf)
    if node.kind != JObject: return -1
    result = 1
  except CatchableError:
    result = -1

proc recvControlFrameWait*(fd: cint; node: var JsonNode; timeoutMs = 200): int =
  ## Bounded wait for one SOCK_SEQPACKET frame from a freshly accepted peer socket.
  ## Prevents connect-before-send EAGAIN races; returns 1 on valid JSON, -1 on timeout/error.
  result = -1
  var raw = newSeq[byte](maxControlFrame + 1)
  defer: wipeBytes(raw)
  let n = recvFrameWaitRaw(fd, addr raw[0], csize_t(raw.len), cint(timeoutMs))
  if n <= 0: return -1
  var buf = newString(int(n))
  defer: wipeString(buf)
  for i in 0..<int(n): buf[i] = char(raw[i])
  try:
    node = parseJson(buf)
    if node.kind != JObject: return -1
    result = 1
  except CatchableError:
    result = -1

proc sendInstanceCommand*(sockPath: string; uid: uint32; verb: string;
                          extra: JsonNode = nil; timeoutMs = 2000;
                          requireSupervisorLabel = true;
                          requiredLabel = ""): ControlReply =
  var req = %*{"v": 1, "op": verb}
  if extra != nil and extra.kind == JObject:
    for k, v in extra.pairs:
      if k notin ["v", "op"]: req[k] = v
  let text = $req
  var buf = newString(maxControlFrame + 1)
  var pid = 0'u32
  let required =
    if requiredLabel.len > 0: requiredLabel
    elif requireSupervisorLabel: "labwc-webapp-supervisor (enforce)"
    else: ""
  let n = exchangeRaw(sockPath.cstring, uid, required.cstring, text.cstring,
    csize_t(text.len), addr buf[0], csize_t(buf.len), cint(timeoutMs), addr pid)
  if n <= 0:
    return ControlReply(ok: false, error: "instance unavailable")
  buf.setLen(int(n))
  try:
    let parsed = parseJson(buf)
    if parsed.kind != JObject:
      return ControlReply(ok: false, error: "invalid response")
    result.ok = parsed.getOrDefault("ok").getBool(false)
    result.error = parsed.getOrDefault("error").getStr("")
    result.payload = parsed
  except CatchableError:
    result = ControlReply(ok: false, error: "malformed response")

proc parseInstanceSocketName*(leaf: string; id, instance: var string): bool =
  if not leaf.endsWith(".sock"): return false
  let stem = leaf[0..^6]
  if stem.len < 34 or stem[stem.len - 33] != '-': return false
  let candidateId = stem[0 ..< stem.len - 33]
  let candidateInst = stem[stem.len - 32 .. ^1]
  if not validId(candidateId) or not validWebAppInstance(candidateInst): return false
  id = candidateId
  instance = candidateInst
  true

proc queryLiveInstances*(runtimeDir: string; uid: uint32; idFilter = "";
                         requireSupervisorLabel = true;
                         reapDeadSockets = true): seq[LiveInstanceInfo] =
  ## Inspect verified live supervisor sockets under $XDG_RUNTIME_DIR/labwc/web-apps/instances.
  ## Multiplexes up to 32 candidate sockets concurrently in ONE poll() loop under a shared
  ## 400 ms monotonic deadline and safely reaps confirmed ECONNREFUSED dead sockets.
  let dir = instancesDir(runtimeDir)
  if not dirExists(dir): return
  var leaves: seq[string]
  try:
    for kind, path in walkDir(dir, relative = true):
      if leaves.len >= maxInstanceSockets: break
      if kind in {pcDir, pcLinkToDir}: continue
      leaves.add(path)
  except OSError:
    return
  leaves.sort()
  var candidates: seq[tuple[appId, inst, sock: string]]
  for leaf in leaves:
    var appId, inst: string
    if not parseInstanceSocketName(leaf, appId, inst): continue
    if idFilter.len > 0 and appId != idFilter: continue
    candidates.add((appId, inst, dir & "/" & leaf))
  if candidates.len == 0: return

  let req = $(%*{"v": 1, "op": "status"})
  let label = if requireSupervisorLabel: "labwc-webapp-supervisor (enforce)" else: ""
  const batchMax = 32
  const stride = maxControlFrame + 1
  let allocLen = min(batchMax, candidates.len)
  var paths = newSeqOfCap[string](allocLen)
  var respBuf = newString(allocLen * stride)
  var respLens = newSeq[cint](allocLen)
  var offset = 0
  while offset < candidates.len:
    let batchLen = min(batchMax, candidates.len - offset)
    paths.setLen(batchLen)
    for i in 0..<batchLen:
      paths[i] = candidates[offset + i].sock
      respLens[i] = 0
    var rc: cint = -1
    block:
      let cpaths = allocCStringArray(paths)
      defer: deallocCStringArray(cpaths)
      rc = probeBatchRaw(cpaths, cint(batchLen), uid, label.cstring, req.cstring,
        csize_t(req.len), addr respBuf[0], csize_t(stride), addr respLens[0], 400,
        (if reapDeadSockets: 1.cint else: 0.cint))
    if rc == 0:
      for i in 0..<batchLen:
        let n = int(respLens[i])
        if n <= 0 or n >= stride: continue
        let cand = candidates[offset + i]
        let raw = respBuf[i * stride ..< i * stride + n]
        try:
          let payload = parseJson(raw)
          if payload.kind != JObject or not payload.getOrDefault("ok").getBool(false): continue
          if payload.getOrDefault("id").getStr("") != cand.appId or
              payload.getOrDefault("instance").getStr("") != cand.inst:
            continue
          result.add(LiveInstanceInfo(
            id: cand.appId,
            instance: cand.inst,
            state: payload.getOrDefault("state").getStr("running"),
            profileMode: payload.getOrDefault("profile_mode").getStr("persistent"),
            networkProfile: payload.getOrDefault("network_profile").getStr(""),
            gpuMode: payload.getOrDefault("gpu_mode").getStr("opengl"),
            socketPath: cand.sock,
            online: payload.getOrDefault("online").getBool(true),
            pid: uint32(payload.getOrDefault("pid").getInt(0)),
            startedAt: payload.getOrDefault("started_at").getBiggestInt(0),
          ))
        except CatchableError:
          continue
    offset += batchLen

proc loadWebAppNetworkCapabilities*(): WebAppNetworkProjection =
  ## Offline read-only network capabilities loader for unprivileged CLI & GTK4 overlay.
  ## Primary: root-owned /run/labwc/managed-network/webapp-profiles.json from active broker.
  ## Fallback (pre-activation / offline): root-owned /etc/labwc/managed-apps/applications.d/webapp.lua.
  result.profiles = initTable[string, WebAppNetworkProfileCap]()
  var buf = newString(maxNetworkProjectionBytes + 1)
  let n = readRootFileRaw(rootNetworkProjectionPath.cstring, addr buf[0], csize_t(buf.len))
  if n > 0:
    buf.setLen(int(n))
    try:
      let node = parseJson(buf)
      if node.kind == JObject and node.getOrDefault("schema").getInt(0) == 1:
        result.available = true
        result.fromBroker = true
        result.generation = node.getOrDefault("generation").getStr("")
        result.policyRevision = node.getOrDefault("policy_revision").getStr("")
        result.enabled = node.getOrDefault("enabled").getBool(false)
        result.defaultProfile = node.getOrDefault("default_profile").getStr("")
        let allowed = node.getOrDefault("allowed_profiles")
        if allowed != nil and allowed.kind == JArray:
          for item in allowed.items:
            if item.kind == JString and item.getStr().len in 1..64:
              result.allowedProfiles.add(item.getStr())
        let profs = node.getOrDefault("profiles")
        if profs != nil and profs.kind == JObject:
          for k, v in profs.pairs:
            if v.kind != JObject: continue
            result.profiles[k] = WebAppNetworkProfileCap(
              name: k,
              enabled: v.getOrDefault("enabled").getBool(false),
              tcp: v.getOrDefault("tcp").getBool(false),
              udp: v.getOrDefault("udp").getBool(false),
              dns: v.getOrDefault("dns").getBool(false),
              proxied: v.getOrDefault("proxied").getBool(false),
              lanAccess: v.getOrDefault("lan_access").getBool(false),
              ipv4: v.getOrDefault("ipv4").getStr(""),
              ipv6: v.getOrDefault("ipv6").getStr(""),
              firewall: v.getOrDefault("firewall").getStr(""),
              namespace: v.getOrDefault("namespace").getStr(""),
              topology: v.getOrDefault("topology").getStr(""),
              limits: v.getOrDefault("limits").getStr(""),
            )
        return
    except CatchableError:
      result = WebAppNetworkProjection(profiles: initTable[string, WebAppNetworkProfileCap]())
  # Fallback: read root-owned /etc/labwc/managed-apps/applications.d/webapp.lua offline
  buf = newString(maxNetworkProjectionBytes + 1)
  let m = readRootFileRaw(rootManagedWebAppOverlayPath.cstring, addr buf[0], csize_t(buf.len))
  if m > 0:
    buf.setLen(int(m))
    try:
      let node = decodeLiteral(buf)
      if node.kind == JObject and node.getOrDefault("schema").getInt(0) == 2 and
          node.hasKey("network") and node["network"].kind == JObject:
        let net = node["network"]
        result.available = true
        result.fromBroker = false
        result.enabled = net.getOrDefault("enabled").getBool(true)
        result.defaultProfile = net.getOrDefault("profile").getStr("browser")
        if net.hasKey("allowed_profiles") and net["allowed_profiles"].kind == JArray:
          for item in net["allowed_profiles"].items:
            if item.kind == JString and item.getStr().len in 1..64:
              result.allowedProfiles.add(item.getStr())
        elif result.defaultProfile.len > 0:
          result.allowedProfiles.add(result.defaultProfile)
        for name in result.allowedProfiles:
          result.profiles[name] = WebAppNetworkProfileCap(name: name, enabled: true)
    except CatchableError:
      discard
