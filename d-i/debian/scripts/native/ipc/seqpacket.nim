## Fixed Linux Unix seqpacket transport. No namespace or firewall authority.
## The caller owns descriptors and selects its trusted endpoint and deadline.
import native_trusted_paths, native_deadlines
{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

int installer_native_wait_fd_cancel(int, short, int64_t, const int *, size_t);
static int mv_endpoint(const char *path, uid_t uid, gid_t gid, int socket, int exact) {
    struct stat s;
    if (lstat(path, &s) || s.st_uid != uid || s.st_gid != gid ||
        (socket ? !S_ISSOCK(s.st_mode) : !S_ISDIR(s.st_mode))) return -1;
    if (exact) return (s.st_mode & 07777) == (mode_t)(socket ? 0666 : 0755) ? 0 : -1;
    return (s.st_mode & 022) ? -1 : 0;
}
static int mv_connect(uint32_t owner_uid, uint32_t owner_gid, const char *run, const char *parent,
                      const char *path, int64_t deadline, const int *cancel, size_t count) {
    uid_t uid = (uid_t)owner_uid; gid_t gid = (gid_t)owner_gid;
    if (mv_endpoint(run,uid,gid,0,0) ||
        mv_endpoint(parent,uid,gid,0,1) || mv_endpoint(path,uid,gid,1,1))
        return -1;
    int fd = socket(AF_UNIX, SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK, 0);
    if (fd < 0) return -1;
    struct sockaddr_un endpoint = {0};
    endpoint.sun_family = AF_UNIX;
    size_t path_len = strlen(path);
    if (path_len >= sizeof endpoint.sun_path) goto fail;
    memcpy(endpoint.sun_path, path, path_len + 1);
    int rc;
    do {
        rc = connect(fd, (struct sockaddr*)&endpoint, sizeof endpoint);
    } while (rc && errno == EINTR);
    if (rc) {
        if (errno != EINPROGRESS || installer_native_wait_fd_cancel(fd,POLLOUT,deadline,cancel,count)) goto fail;
        int error = 0; socklen_t len = sizeof error;
        if (getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len) || error) goto fail;
    }
    /* Even an immediately successful connect must observe cancellation. */
    if(installer_native_wait_fd_cancel(fd,POLLOUT,deadline,cancel,count))goto fail;
    struct ucred peer; socklen_t len = sizeof peer;
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) ||
        len != sizeof peer || peer.uid != uid) goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}
static int mv_send(int fd, int right, const char *data, size_t size, int64_t deadline,
                   const int *cancel, size_t count) {
    if(fd<3||right<3||right==fd||!data||!size)return -1;
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int))]; } control = {0};
    struct iovec iov = {(void*)data, size};
    struct msghdr m = {0};
    m.msg_iov = &iov; m.msg_iovlen = 1;
    m.msg_control = control.bytes; m.msg_controllen = sizeof control.bytes;
    struct cmsghdr *c = CMSG_FIRSTHDR(&m);
    c->cmsg_level = SOL_SOCKET; c->cmsg_type = SCM_RIGHTS;
    c->cmsg_len = CMSG_LEN(sizeof right);
    memcpy(CMSG_DATA(c), &right, sizeof right);
    for (;;) {
        if (installer_native_wait_fd_cancel(fd,POLLOUT,deadline,cancel,count)) return -1;
        ssize_t n = sendmsg(fd,&m,MSG_DONTWAIT|MSG_NOSIGNAL);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        return n == (ssize_t)size ? 0 : -1;
    }
}
static int mv_receive(int fd, char *out, size_t cap, int64_t deadline,
                      const int *cancel, size_t count) {
    struct iovec iov = {out,cap};
    struct msghdr m = {0};
    m.msg_iov = &iov; m.msg_iovlen = 1;
    /* No ancillary descriptors are valid in a broker reply. Linux closes
       undisclosed rights and sets MSG_CTRUNC when no control buffer exists. */
    for (;;) {
        if (installer_native_wait_fd_cancel(fd,POLLIN,deadline,cancel,count)) return -1;
        ssize_t n = recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
        if (n < 0 && (errno == EINTR || errno == EAGAIN || errno == EWOULDBLOCK)) continue;
        if (n <= 0 || m.msg_flags & (MSG_TRUNC|MSG_CTRUNC)) return -1;
        return (int)n;
    }
}
static int mv_live(int fd) {
    char byte;
    ssize_t n;
    do { n=recv(fd,&byte,1,MSG_DONTWAIT|MSG_PEEK); } while(n<0 && errno==EINTR);
    return n<0 && (errno==EAGAIN || errno==EWOULDBLOCK);
}

""".}
proc connectRaw(ownerUid, ownerGid: uint32; run, parent, endpoint: cstring; deadline: int64;
                cancel: pointer; count: csize_t): cint
  {.importc: "mv_connect", nodecl.}
proc sendRaw(fd, right: cint; data: cstring; size: csize_t; deadline: int64;
             cancel: pointer; count: csize_t): cint
  {.importc: "mv_send", nodecl.}
proc receiveRaw(fd: cint; output: pointer; cap: csize_t; deadline: int64;
                cancel: pointer; count: csize_t): cint
  {.importc: "mv_receive", nodecl.}
proc liveRaw(fd: cint): cint {.importc: "mv_live", nodecl.}

# Keep static C entrypoints private to this translation unit. Other Nim
# modules link the typed Nim functions, not undeclared C static symbols.
proc cancellationAddress(cancel: openArray[cint]): pointer =
  result = nil
  if cancel.len > 0:
    result = cast[pointer](unsafeAddr cancel[0])

proc connectBroker*(anchor, run, parent, endpoint: cstring; deadline: int64;
                    cancel: openArray[cint] = []): cint =
  if remainingMillis(deadline) <= 0: return -1
  var uid, gid: uint32
  if not systemOwnerIds(anchor, uid, gid): return -1
  connectRaw(uid, gid, run, parent, endpoint, deadline,
             cancellationAddress(cancel), csize_t(cancel.len))

proc sendRight*(fd, right: cint; data: cstring; size: csize_t; deadline: int64;
                cancel: openArray[cint] = []): cint =
  if remainingMillis(deadline) <= 0: return -1
  sendRaw(fd, right, data, size, deadline,
          cancellationAddress(cancel), csize_t(cancel.len))

proc receivePacket*(fd: cint; output: pointer; cap: csize_t; deadline: int64;
                    cancel: openArray[cint] = []): cint =
  if remainingMillis(deadline) <= 0: return -1
  receiveRaw(fd, output, cap, deadline,
             cancellationAddress(cancel), csize_t(cancel.len))

proc receivePacket*(fd: cint; output: var openArray[byte]; deadline: int64;
                    cancel: openArray[cint] = []): cint =
  if output.len == 0: return -1
  receivePacket(fd, addr output[0], csize_t(output.len), deadline, cancel)

proc leaseLive*(fd: cint): cint =
  liveRaw(fd)
