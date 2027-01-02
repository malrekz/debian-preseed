/* Fast non-GTK session toggle controller & atomic handoff for labwc-webapp-manager.
 * Uses direct org.freedesktop.systemd1 session D-Bus StartUnit + JobRemoved signal
 * (zero systemctl fork/exec, zero polling) and per-session SOCK_SEQPACKET IPC. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <gio/gio.h>
#include <glib.h>
#include <limits.h>
#include <linux/openat2.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

static int64_t mc_now_ms(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC, &ts) != 0) return -1;
    return (int64_t)ts.tv_sec * 1000 + (int64_t)(ts.tv_nsec / 1000000);
}

static int mc_connector_ok(const char *s) {
    if (!s) return 0;
    size_t n = strnlen(s, 129);
    if (n == 0 || n > 128) return 0;
    for (size_t i = 0; i < n; ++i) {
        unsigned char c = (unsigned char)s[i];
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
            (c >= '0' && c <= '9') || c == '-' || c == '_' || c == '.') continue;
        return 0;
    }
    return 1;
}

static volatile sig_atomic_t mc_alarm_fired = 0;
static void mc_alarm_handler(int sig) { (void)sig; mc_alarm_fired = 1; }

/* Acquire exclusive cooperating lock under $XDG_RUNTIME_DIR/labwc/web-apps/<leaf>.
 * Event/timer-bounded blocking flock on contention: zero sleep-polling.
 * Toggle control holds manager-toggle.lock across StartUnit -> READY=1, while
 * the service binds its control socket under a distinct manager-bind.lock so
 * startup never deadlocks against its own caller. */
static int webapp_mgr_named_lock(const char *dir, const char *leaf, uint32_t uid, int timeout_ms) {
    if (!dir || !leaf ||
        (strcmp(leaf, "manager-toggle.lock") != 0 && strcmp(leaf, "manager-bind.lock") != 0) ||
        uid == 0 || uid != getuid() || uid != geteuid()) return -1;
    struct open_how dhow;
    memset(&dhow, 0, sizeof dhow);
    dhow.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    dhow.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    int dfd = (int)syscall(SYS_openat2, AT_FDCWD, dir, &dhow, sizeof dhow);
    if (dfd < 0) return -1;
    struct stat dst;
    if (fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != uid || (dst.st_mode & 0077) != 0) {
        close(dfd);
        return -1;
    }
    struct open_how fhow;
    memset(&fhow, 0, sizeof fhow);
    fhow.flags = O_RDWR | O_CREAT | O_CLOEXEC;
    fhow.mode = 0600;
    fhow.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    int fd = (int)syscall(SYS_openat2, dfd, leaf, &fhow, sizeof fhow);
    close(dfd);
    if (fd < 0) return -1;
    struct stat fst;
    if (fstat(fd, &fst) != 0 || !S_ISREG(fst.st_mode) || fst.st_uid != uid || (fst.st_mode & 0077) != 0) {
        close(fd);
        return -1;
    }
    if (flock(fd, LOCK_EX | LOCK_NB) == 0) return fd;
    if (errno != EWOULDBLOCK && errno != EAGAIN) { close(fd); return -1; }

    int budget_ms = (timeout_ms > 0 ? timeout_ms : 3000);
    sigset_t alrm_set, old_mask;
    sigemptyset(&alrm_set);
    sigaddset(&alrm_set, SIGALRM);
    if (pthread_sigmask(SIG_BLOCK, &alrm_set, &old_mask) != 0) { close(fd); return -1; }

    struct sigaction sa, old_sa;
    memset(&sa, 0, sizeof sa);
    sa.sa_handler = mc_alarm_handler;
    sigemptyset(&sa.sa_mask);
    sa.sa_flags = 0; /* Clear SA_RESTART so flock() returns EINTR at exact monotonic deadline */
    mc_alarm_fired = 0;
    if (sigaction(SIGALRM, &sa, &old_sa) != 0) {
        (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
        close(fd);
        return -1;
    }

    struct sigevent sev;
    memset(&sev, 0, sizeof sev);
    sev.sigev_notify = SIGEV_THREAD_ID;
    sev.sigev_signo = SIGALRM;
    sev._sigev_un._tid = (pid_t)syscall(SYS_gettid);
    timer_t tid;
    if (timer_create(CLOCK_MONOTONIC, &sev, &tid) != 0) {
        (void)sigaction(SIGALRM, &old_sa, NULL);
        (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
        close(fd);
        return -1;
    }
    struct itimerspec its;
    memset(&its, 0, sizeof its);
    its.it_value.tv_sec = budget_ms / 1000;
    its.it_value.tv_nsec = (long)(budget_ms % 1000) * 1000000L;
    /* Short repeat interval closes any preemption race between timer_settime() and flock(). */
    its.it_interval.tv_nsec = 25000000L;
    int locked = 0;
    if (timer_settime(tid, 0, &its, NULL) == 0 &&
        pthread_sigmask(SIG_UNBLOCK, &alrm_set, NULL) == 0) {
        for (;;) {
            if (mc_alarm_fired) break;
            if (flock(fd, LOCK_EX) == 0) { locked = 1; break; }
            if (errno != EINTR || mc_alarm_fired) break;
        }
    }
    (void)timer_delete(tid);
    (void)pthread_sigmask(SIG_BLOCK, &alrm_set, NULL);
    struct timespec zero = {0, 0};
    for (;;) {
        int r = sigtimedwait(&alrm_set, NULL, &zero);
        if (r > 0) continue;
        if (r < 0 && errno == EINTR) continue;
        break;
    }
    (void)sigaction(SIGALRM, &old_sa, NULL);
    (void)pthread_sigmask(SIG_SETMASK, &old_mask, NULL);
    if (!locked) { close(fd); return -1; }
    return fd;
}

int webapp_mgr_toggle_lock(const char *dir, uint32_t uid, int timeout_ms) {
    return webapp_mgr_named_lock(dir, "manager-toggle.lock", uid, timeout_ms);
}

int webapp_mgr_bind_lock(const char *dir, uint32_t uid, int timeout_ms) {
    return webapp_mgr_named_lock(dir, "manager-bind.lock", uid, timeout_ms);
}

/* Atomically write 0600 manager.env handoff file under verified $XDG_RUNTIME_DIR/labwc/web-apps. */
int webapp_mgr_write_handoff(const char *dir, const char *connector, const char *session_key, uint32_t uid) {
    if (!dir || !session_key || !mc_connector_ok(session_key) ||
        (connector && *connector && !mc_connector_ok(connector)) ||
        uid == 0 || uid != getuid() || uid != geteuid()) return -1;

    struct open_how dhow;
    memset(&dhow, 0, sizeof dhow);
    dhow.flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC;
    dhow.resolve = RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS;
    int dfd = (int)syscall(SYS_openat2, AT_FDCWD, dir, &dhow, sizeof dhow);
    if (dfd < 0) return -1;
    struct stat dst;
    if (fstat(dfd, &dst) != 0 || !S_ISDIR(dst.st_mode) || dst.st_uid != uid || (dst.st_mode & 0077) != 0) {
        close(dfd);
        return -1;
    }

    char tmp[64];
    snprintf(tmp, sizeof tmp, ".manager.env.%lu", (unsigned long)getpid());
    (void)unlinkat(dfd, tmp, 0);

    struct open_how fhow;
    memset(&fhow, 0, sizeof fhow);
    fhow.flags = O_WRONLY | O_CREAT | O_EXCL | O_CLOEXEC;
    fhow.mode = 0600;
    fhow.resolve = RESOLVE_BENEATH | RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_XDEV;
    int fd = (int)syscall(SYS_openat2, dfd, tmp, &fhow, sizeof fhow);
    if (fd < 0) { close(dfd); return -1; }

    char body[512];
    int n = snprintf(body, sizeof body,
                     "LABWC_WEBAPP_MANAGER_OUTPUT=%s\n"
                     "LABWC_WEBAPP_MANAGER_SESSION=%s\n"
                     "LABWC_WEBAPP_MANAGER_TOP_MARGIN=8\n",
                     connector ? connector : "", session_key);
    int rc = -1;
    if (n > 0 && (size_t)n < sizeof body) {
        size_t off = 0;
        while (off < (size_t)n) {
            ssize_t w = write(fd, body + off, (size_t)n - off);
            if (w < 0 && errno == EINTR) continue;
            if (w <= 0) break;
            off += (size_t)w;
        }
        if (off == (size_t)n && fsync(fd) == 0 && fchmod(fd, 0600) == 0) rc = 0;
    }
    if (close(fd) != 0) rc = -1;
    if (rc == 0 && renameat(dfd, tmp, dfd, "manager.env") == 0) {
        (void)fsync(dfd);
    } else {
        (void)unlinkat(dfd, tmp, 0);
        rc = -1;
    }
    close(dfd);
    return rc;
}

/* Reactive inotify wait for a manager socket to disappear on close/relocate. Zero polling. */
int webapp_mgr_wait_gone(const char *dir, const char *sock_path, int timeout_ms) {
    if (!dir || !sock_path) return -1;
    struct stat st;
    if (lstat(sock_path, &st) != 0 && errno == ENOENT) return 0;
    int ifd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (ifd < 0) return -1;
    int wd = inotify_add_watch(ifd, dir, IN_DELETE | IN_MOVED_FROM | IN_DELETE_SELF);
    if (wd < 0) {
        close(ifd);
        return (lstat(sock_path, &st) != 0 && errno == ENOENT) ? 0 : -1;
    }
    int64_t now = mc_now_ms();
    if (now < 0) { close(ifd); return -1; }
    int64_t deadline = now + (timeout_ms > 0 ? timeout_ms : 5000);
    int rc = -1;
    for (;;) {
        if (lstat(sock_path, &st) != 0 && errno == ENOENT) { rc = 0; break; }
        now = mc_now_ms();
        if (now < 0 || now >= deadline) break;
        int64_t left = deadline - now;
        int wait_ms = left > INT_MAX ? INT_MAX : (int)left;
        struct pollfd p = { ifd, POLLIN, 0 };
        int pr = poll(&p, 1, wait_ms);
        if (pr < 0 && errno == EINTR) continue;
        if (pr <= 0) break;
        if (p.revents & (POLLERR | POLLHUP | POLLNVAL)) {
            if (lstat(sock_path, &st) != 0 && errno == ENOENT) rc = 0;
            break;
        }
        char buf[2048];
        for (;;) {
            ssize_t n = read(ifd, buf, sizeof buf);
            if (n > 0) continue;
            if (n < 0 && errno == EINTR) continue;
            break;
        }
    }
    close(ifd);
    return rc;
}

/* Direct session D-Bus StartUnit("labwc-webapp-manager.service", "replace") waiting
 * reactively on JobRemoved signal with a bounded monotonic timeout. Zero polling. */
typedef struct {
    GMainLoop *loop;
    char *job_path;
    int done;
    int ok;
} StartUnitWait;

static void on_job_removed(GDBusConnection *conn, const gchar *sender,
                           const gchar *obj_path, const gchar *iface,
                           const gchar *sig_name, GVariant *params, gpointer ud) {
    (void)conn; (void)sender; (void)obj_path; (void)iface; (void)sig_name;
    StartUnitWait *w = (StartUnitWait *)ud;
    guint32 id = 0;
    const gchar *job = NULL;
    const gchar *unit = NULL;
    const gchar *result = NULL;
    g_variant_get(params, "(u&o&s&s)", &id, &job, &unit, &result);
    if (w->job_path && job && strcmp(w->job_path, job) == 0) {
        w->done = 1;
        w->ok = (result && strcmp(result, "done") == 0) ? 1 : 0;
        g_main_loop_quit(w->loop);
    }
}

static gboolean on_start_timeout(gpointer ud) {
    StartUnitWait *w = (StartUnitWait *)ud;
    w->done = 1;
    w->ok = 0;
    g_main_loop_quit(w->loop);
    return G_SOURCE_REMOVE;
}

int webapp_mgr_start_unit(int timeout_ms) {
    if (getuid() == 0 || getuid() != geteuid()) return -1;
    GError *err = NULL;
    GDBusConnection *bus = g_bus_get_sync(G_BUS_TYPE_SESSION, NULL, &err);
    if (!bus) {
        g_clear_error(&err);
        return -1;
    }
    GMainContext *ctx = g_main_context_new();
    g_main_context_push_thread_default(ctx);
    StartUnitWait wait;
    memset(&wait, 0, sizeof wait);
    wait.loop = g_main_loop_new(ctx, FALSE);

    guint sub = g_dbus_connection_signal_subscribe(
        bus,
        "org.freedesktop.systemd1",
        "org.freedesktop.systemd1.Manager",
        "JobRemoved",
        "/org/freedesktop/systemd1",
        NULL,
        G_DBUS_SIGNAL_FLAGS_NONE,
        on_job_removed, &wait, NULL);

    int budget_ms = timeout_ms > 0 ? timeout_ms : 8000;
    int64_t start_ms = mc_now_ms();
    GVariant *sub_reply = g_dbus_connection_call_sync(
        bus,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "Subscribe",
        NULL,
        NULL,
        G_DBUS_CALL_FLAGS_NONE,
        budget_ms,
        NULL, &err);
    if (sub_reply) {
        g_variant_unref(sub_reply);
    } else {
        g_clear_error(&err);
    }
    int call_budget_ms = budget_ms;
    if (start_ms >= 0) {
        int64_t after_sub_ms = mc_now_ms();
        int64_t rem = (after_sub_ms >= 0 && after_sub_ms >= start_ms) ? ((int64_t)budget_ms - (after_sub_ms - start_ms)) : 0;
        call_budget_ms = rem > 1 ? (int)rem : 1;
    }
    GVariant *reply = g_dbus_connection_call_sync(
        bus,
        "org.freedesktop.systemd1",
        "/org/freedesktop/systemd1",
        "org.freedesktop.systemd1.Manager",
        "StartUnit",
        g_variant_new("(ss)", "labwc-webapp-manager.service", "replace"),
        G_VARIANT_TYPE("(o)"),
        G_DBUS_CALL_FLAGS_NONE,
        call_budget_ms,
        NULL, &err);

    int rc = -1;
    if (reply) {
        const gchar *job = NULL;
        g_variant_get(reply, "(&o)", &job);
        if (job && *job) {
            wait.job_path = g_strdup(job);
            int64_t rem_ms = budget_ms;
            if (start_ms >= 0) {
                int64_t now_ms = mc_now_ms();
                rem_ms = (now_ms >= 0 && now_ms >= start_ms) ? ((int64_t)budget_ms - (now_ms - start_ms)) : 0;
            }
            guint wait_ms = rem_ms > 0 ? (guint)rem_ms : 0U;
            GSource *timer = g_timeout_source_new(wait_ms);
            g_source_set_callback(timer, on_start_timeout, &wait, NULL);
            g_source_attach(timer, ctx);
            if (!wait.done) g_main_loop_run(wait.loop);
            g_source_destroy(timer);
            g_source_unref(timer);
            rc = wait.ok ? 0 : -1;
        }
        g_variant_unref(reply);
    } else {
        g_clear_error(&err);
    }

    g_dbus_connection_signal_unsubscribe(bus, sub);
    g_free(wait.job_path);
    g_main_loop_unref(wait.loop);
    g_main_context_pop_thread_default(ctx);
    g_main_context_unref(ctx);
    g_object_unref(bus);
    return rc;
}
