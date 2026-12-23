# Fixed backend readiness probe, shared by desktop and server Codex units.
# A directory event is only a wakeup, never readiness evidence. Preserve the
# exact per-UID SHA-256 rendezvous alias and validate the connected peer.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native Codex readiness target".}
import std/[monotimes, os, posix]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/inotify.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <unistd.h>
/* libssl3t64 is already pinned to the target suite in pkgsel. Link its
 * versioned libcrypto soname; this stable public ABI needs no dev package. */
extern unsigned char *SHA256(const unsigned char *, size_t, unsigned char *);

struct ready_snapshot {
    struct stat parent, entry, socket, protected_dir;
    int alias;
    char target[PATH_MAX];
};
static const char ready_leaf[] = "app-server-backend.sock";
static int ready_private(const struct stat *s, uid_t uid, int exact) {
    return S_ISDIR(s->st_mode) && s->st_uid == uid &&
           (exact ? (s->st_mode & 07777) == 0700 : !(s->st_mode & 0077));
}
static int ready_same_inode(const struct stat *a, const struct stat *b) {
    return a->st_dev == b->st_dev && a->st_ino == b->st_ino &&
           a->st_uid == b->st_uid && a->st_mode == b->st_mode;
}
static int ready_same_entry(const struct stat *a, const struct stat *b) {
    return ready_same_inode(a, b) && a->st_ctim.tv_sec == b->st_ctim.tv_sec &&
           a->st_ctim.tv_nsec == b->st_ctim.tv_nsec;
}
static int ready_path(char *out, size_t size, const char *parent, const char *leaf) {
    int n = snprintf(out, size, "%s/%s", parent, leaf);
    return n >= 0 && (size_t)n < size;
}
static int ready_protected(const char *tmp, uid_t uid, char *out, size_t size) {
    char canonical[PATH_MAX], leaf[64];
    if (!realpath(tmp, canonical)) return -1;
    int n = snprintf(leaf, sizeof leaf, "codex-daemon-%lu", (unsigned long)uid);
    if (n < 0 || (size_t)n >= sizeof leaf || !ready_path(out,size,canonical,leaf))
        return -1;
    return 0;
}
/* 0 valid, 1 missing (retry), -1 unsafe or uninspectable.
 * Directory-relative lstat/readlink prevents an intermediate substitution
 * from selecting a different entry during a snapshot. Connect is checked
 * again against the two pinned identity snapshots and SO_PEERCRED. */
static int ready_snapshot(const char *parent, const char *tmp, uid_t uid,
                          struct ready_snapshot *s) {
    int dir = open(parent, O_PATH | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dir < 0) return errno == ENOENT ? 1 : -1;
    int private_fd = -1, rc = -1;
    memset(s, 0, sizeof *s);
    if (fstat(dir, &s->parent) || !ready_private(&s->parent,uid,0)) goto done;
    if (fstatat(dir,ready_leaf,&s->entry,AT_SYMLINK_NOFOLLOW)) {
        rc = errno == ENOENT ? 1 : -1;
        goto done;
    }
    if (!ready_path(s->target,sizeof s->target,parent,ready_leaf)) goto done;
    if (S_ISLNK(s->entry.st_mode)) {
        if (s->entry.st_uid != uid) goto done;
        s->alias = 1;
        char protected[PATH_MAX], canonical[PATH_MAX], advertised[PATH_MAX];
        char actual[PATH_MAX], hex[65];
        unsigned char digest[32];
        struct stat canonical_stat;
        if (ready_protected(tmp,uid,protected,sizeof protected) ||
            !realpath(parent,canonical) || stat(canonical,&canonical_stat) ||
            !ready_same_inode(&canonical_stat,&s->parent) ||
            !ready_path(advertised,sizeof advertised,canonical,ready_leaf) ||
            !SHA256((const unsigned char *)advertised,strlen(advertised),digest)) goto done;
        static const char digits[] = "0123456789abcdef";
        for (size_t i = 0; i < sizeof digest; ++i) {
            hex[2*i] = digits[digest[i] >> 4];
            hex[2*i+1] = digits[digest[i] & 15];
        }
        hex[64] = 0;
        if (!ready_path(s->target,sizeof s->target,protected,hex)) goto done;
        ssize_t length = readlinkat(dir,ready_leaf,actual,sizeof actual);
        if (length < 0) { rc = errno == ENOENT ? 1 : -1; goto done; }
        if ((size_t)length != strlen(s->target) ||
            memcmp(actual,s->target,(size_t)length)) goto done;
        private_fd = open(protected,O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if (private_fd < 0) { rc = errno == ENOENT ? 1 : -1; goto done; }
        if (fstat(private_fd,&s->protected_dir) ||
            !ready_private(&s->protected_dir,uid,1)) goto done;
        if (fstatat(private_fd,hex,&s->socket,AT_SYMLINK_NOFOLLOW)) {
            rc = errno == ENOENT ? 1 : -1;
            goto done;
        }
    } else {
        s->socket = s->entry;
    }
    if (!S_ISSOCK(s->socket.st_mode) || s->socket.st_uid != uid ||
        (s->socket.st_mode & 0077)) goto done;
    rc = 0;
done:
    if (private_fd >= 0) close(private_fd);
    close(dir);
    return rc;
}
static int ready_retry_error(int error) {
    return error == ENOENT || error == ECONNREFUSED || error == EAGAIN ||
           error == EINTR || error == ETIMEDOUT;
}
/* 0 ready, 1 missing, 2 not yet listening, negative definitive failure. */
static int ready_probe(const char *parent, const char *tmp, int timeout) {
    uid_t uid = getuid();
    struct ready_snapshot before, after;
    int state = ready_snapshot(parent,tmp,uid,&before);
    if (state) return state;
    struct sockaddr_un address = {0};
    address.sun_family = AF_UNIX;
    size_t length = strlen(before.target);
    if (!length || length >= sizeof address.sun_path) return -1;
    memcpy(address.sun_path,before.target,length+1);
    int fd = socket(AF_UNIX,SOCK_STREAM|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if (fd < 0) return -4;
    int rc = -4;
    if (connect(fd,(struct sockaddr *)&address,
                (socklen_t)(offsetof(struct sockaddr_un,sun_path)+length+1))) {
        int error = errno;
        if (error == EINPROGRESS || error == EALREADY) {
            struct pollfd p = {fd,POLLOUT,0};
            int n = poll(&p,1,timeout);
            if (!n || (n < 0 && errno == EINTR)) { rc = 2; goto done; }
            if (n < 0 || (p.revents & POLLNVAL)) goto done;
            socklen_t size = sizeof error;
            if (getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&size) ||
                size != sizeof error) goto done;
            if (error) { rc = ready_retry_error(error) ? 2 : -4; goto done; }
        } else {
            rc = ready_retry_error(error) ? 2 : -4;
            goto done;
        }
    }
    struct sockaddr_un peer;
    socklen_t peer_size = sizeof peer;
    if (getpeername(fd,(struct sockaddr *)&peer,&peer_size)) goto done;
    struct ucred credentials;
    socklen_t credentials_size = sizeof credentials;
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&credentials,&credentials_size) ||
        credentials_size != sizeof credentials || credentials.pid <= 0 ||
        credentials.uid != uid) { rc = -2; goto done; }
    rc = ready_snapshot(parent,tmp,uid,&after);
    if (rc) goto done;
    if (before.alias != after.alias || strcmp(before.target,after.target) ||
        !ready_same_inode(&before.parent,&after.parent) ||
        !ready_same_entry(&before.entry,&after.entry) ||
        !ready_same_entry(&before.socket,&after.socket) ||
        (before.alias && !ready_same_inode(&before.protected_dir,&after.protected_dir)))
        rc = -3;
done:
    close(fd);
    return rc;
}
static int ready_initialize(void) {
    if (getuid() != geteuid()) return -1;
    return close_range(3,~0U,0);
}
static int ready_watch(void) { return inotify_init1(IN_CLOEXEC|IN_NONBLOCK); }
static int ready_arm(int fd, const char *parent, const char *tmp) {
    if (fd < 0) return 0;
    const uint32_t mask = IN_CREATE|IN_MOVED_TO|IN_ATTRIB|IN_DELETE_SELF|
        IN_MOVE_SELF|IN_ONLYDIR|IN_DONT_FOLLOW;
    int watched = inotify_add_watch(fd,parent,mask) >= 0;
    char protected[PATH_MAX];
    if (!ready_protected(tmp,getuid(),protected,sizeof protected))
        watched |= inotify_add_watch(fd,protected,mask) >= 0;
    return watched;
}
static int ready_wait(int fd, int timeout) {
    struct pollfd p = {fd,POLLIN,0};
    int n = poll(&p,1,timeout);
    if (n < 0) return errno == EINTR ? 0 : -1;
    if (!n || fd < 0) return 0;
    if (p.revents & (POLLERR|POLLHUP|POLLNVAL)) return -1;
    char buffer[16384];
    ssize_t count = read(fd,buffer,sizeof buffer);
    return count > 0 || (count < 0 && (errno == EAGAIN || errno == EINTR)) ? 0 : -1;
}
""".}
proc initialize(): cint {.importc: "ready_initialize", nodecl.}
proc probe(parent, temporary: cstring, timeout: cint): cint {.importc: "ready_probe", nodecl.}
proc openWatch(): cint {.importc: "ready_watch", nodecl.}
proc arm(fd: cint, parent, temporary: cstring): cint {.importc: "ready_arm", nodecl.}
proc waitEvents(fd, timeout: cint): cint {.importc: "ready_wait", nodecl.}

const
  backendParent = "__INSTALLER_PATH_DIR_DATA__/codex/sockets"
  temporaryRoot = "__INSTALLER_PATH_DIR_TMP__"
  readyTimeout = 60_000'i64

proc nowMs(): int64 = getMonoTime().ticks div 1_000_000

proc remainingPoll(deadline, ceiling: int64): cint =
  let remaining = deadline - nowMs()
  if remaining <= 0: return 0.cint
  return cint(min(ceiling, remaining))

proc fail(message: string) =
  stderr.writeLine("codex-app-server-wait-ready: " & message)

proc main(): int =
  result = 1
  if paramCount() != 0:
    fail("this managed helper accepts no arguments")
    return
  if initialize() != 0:
    fail("cannot establish private readiness context")
    return
  let deadline = nowMs() + readyTimeout
  var watch = -1.cint
  var attemptedWatch = false
  defer:
    if watch >= 0: discard posix.close(watch)
  while nowMs() < deadline:
    let state = probe(backendParent.cstring, temporaryRoot.cstring,
                      remainingPoll(deadline,1000))
    case state
    of 0:
      if nowMs() <= deadline: return 0
      break
    of 1:
      if not attemptedWatch:
        attemptedWatch = true
        watch = openWatch()
        discard arm(watch,backendParent.cstring,temporaryRoot.cstring)
        # Recheck after subscription to close the publication race.
        continue
      let watched = arm(watch,backendParent.cstring,temporaryRoot.cstring) != 0
      var fd = -1.cint
      var ceiling = 50'i64
      if watched:
        fd = watch
        ceiling = 250
      if waitEvents(fd,remainingPoll(deadline,ceiling)) < 0:
        if watch >= 0: discard posix.close(watch)
        watch = -1
    of 2:
      # bind() can precede listen() with no directory notification.
      discard waitEvents(-1,remainingPoll(deadline,50))
    of -2:
      fail("the listening peer is not the service account")
      return
    of -3:
      fail("the backend endpoint changed during readiness probing")
      return
    of -4:
      fail("cannot connect to the backend socket")
      return
    else:
      fail("the backend socket or protected alias is unsafe")
      return
  fail("the backend socket did not become ready within the deadline")

quit(main())
