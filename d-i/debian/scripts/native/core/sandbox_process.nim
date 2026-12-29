## Linux child/namespace primitives for a single-threaded sandbox owner.
## No numeric PID signalling except for our still-unreaped direct child.
import std/posix
import native_deadlines

type
  OwnedChild* = object
    pid*, monitor*: cint
    isolatedSession: bool
    reapUncertain: bool # sticky: a lost wait status never proves retirement
  CleanupError* = object of CatchableError
  SocketIdentity* = object
    device*, inode*: uint64
    known*: bool

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/close_range.h>
#include <poll.h>
#include <signal.h>
#include <spawn.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

static int ns_spawn(const char *path, char *const *argv, char *const *env,
                    const int *pass, size_t count, int graceful, int session,
                    int inherit_directory, const int *stdio, pid_t *pid) {
    posix_spawn_file_actions_t actions;
    posix_spawnattr_t attrs;
    int a=0,b=0,rc;
    /* Single-threaded owner: make every descriptor close-on-exec before
       admitting the exact child-specific set. No dense FD assumption. */
    if (syscall(SYS_close_range,3,~0U,CLOSE_RANGE_CLOEXEC)) return errno;
    if ((rc=posix_spawn_file_actions_init(&actions))) goto done;
    a=1;
    if ((rc=posix_spawnattr_init(&attrs))) goto done;
    b=1;
    sigset_t mask, defaults;
    if (sigemptyset(&mask) || sigemptyset(&defaults) ||
        sigaddset(&defaults,SIGPIPE) || sigaddset(&defaults,SIGCHLD)) {
        rc=EINVAL; goto done;
    }
    const int shutdown[]={SIGHUP,SIGINT,SIGTERM};
    for(size_t i=0;i<sizeof shutdown/sizeof shutdown[0];i++) {
        if (sigaddset(&defaults,shutdown[i]) ||
            (graceful && sigaddset(&mask,shutdown[i]))) {rc=EINVAL;goto done;}
    }
    if ((rc=posix_spawnattr_setsigmask(&attrs,&mask)) ||
        (rc=posix_spawnattr_setsigdefault(&attrs,&defaults)) ||
        (rc=posix_spawnattr_setflags(&attrs,POSIX_SPAWN_SETSIGMASK|POSIX_SPAWN_SETSIGDEF|
                                     (session ? POSIX_SPAWN_SETSID : 0))) ||
        (!inherit_directory && (rc=posix_spawn_file_actions_addchdir_np(&actions,"/")))) goto done;
    for(size_t i=0;i<count;i++) {
        if(pass[i]<3) {rc=EINVAL;goto done;}
        /* dup2(fd,fd) explicitly clears close-on-exec in the spawn child. */
        if((rc=posix_spawn_file_actions_adddup2(&actions,pass[i],pass[i]))) goto done;
    }
    /* Optional exact standard-stream mapping. Other owner callers retain
       their existing inherited descriptors. All source FDs remain CLOEXEC. */
    for(int i=0;stdio && i<3;i++) {
        if(stdio[i]==-1)continue;
        if(stdio[i]<3) {rc=EINVAL;goto done;}
        if((rc=posix_spawn_file_actions_adddup2(&actions,stdio[i],i)))goto done;
    }
    rc=posix_spawn(pid,path,&actions,&attrs,argv,env);
done:
    if(b) posix_spawnattr_destroy(&attrs);
    if(a) posix_spawn_file_actions_destroy(&actions);
    return rc;
}
static int ns_pidfd(pid_t pid) { return (int)syscall(SYS_pidfd_open,pid,0); }
static int ns_signal(int fd,pid_t owned,int sig) {
    if(fd<0 && owned<=1) return -1;
    int rc=fd>=0 ? (int)syscall(SYS_pidfd_send_signal,fd,sig,NULL,0) : kill(owned,sig);
    return !rc || (rc<0 && errno==ESRCH) ? 0 : -1;
}
static int ns_group_signal(pid_t pid, int sig) {
    if(pid<=1) return -1;
    pid_t group=getpgid(pid);
    if(group<0 && errno==ESRCH) return 0;
    if(group!=pid) return -1;
    return !kill(-pid,sig) || errno==ESRCH ? 0 : -1;
}
static int ns_reap(pid_t pid, int *signum) {
    int status;
    *signum=0;
    pid_t rc;
    do {rc=waitpid(pid,&status,WNOHANG);} while(rc<0&&errno==EINTR);
    if(!rc) return -1;
    if(rc!=pid) return -2;
    if(WIFEXITED(status)) return WEXITSTATUS(status);
    if(WIFSIGNALED(status)) {*signum=WTERMSIG(status);return 128+*signum;}
    /* A traced stop is not a terminal wait status. The PID remains owned. */
    return -1;
}
static int ns_wait_sigchld(pid_t pid, int timeout_ms, int *signum) {
    *signum = 0;
    sigset_t chld, oldmask;
    if (sigemptyset(&chld) || sigaddset(&chld, SIGCHLD) ||
        sigprocmask(SIG_BLOCK, &chld, &oldmask)) {
        int status;
        pid_t rc;
        do { rc = waitpid(pid, &status, 0); } while (rc < 0 && errno == EINTR);
        if (rc != pid) return -2;
        if (WIFEXITED(status)) return WEXITSTATUS(status);
        if (WIFSIGNALED(status)) { *signum = WTERMSIG(status); return 128 + *signum; }
        return -1;
    }
    int sfd = signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK);
    int res = ns_reap(pid, signum);
    if (res == -1) {
        if (sfd >= 0) {
            struct timespec ts;
            int64_t now = clock_gettime(CLOCK_MONOTONIC, &ts) == 0
                ? (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 : -1;
            int64_t deadline = (now >= 0 && timeout_ms > 0) ? now + (int64_t)timeout_ms : now;
            while (res == -1 && now >= 0) {
                int64_t left = deadline - now;
                if (left <= 0) break;
                int wait_ms = left > INT_MAX ? INT_MAX : (int)left;
                struct pollfd pfd = {sfd, POLLIN, 0};
                int prc = poll(&pfd, 1, wait_ms);
                if (prc < 0 && errno == EINTR) {
                    now = clock_gettime(CLOCK_MONOTONIC, &ts) == 0
                        ? (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 : -1;
                    continue;
                }
                if (prc <= 0 || (pfd.revents & (POLLERR | POLLHUP | POLLNVAL))) break;
                if (pfd.revents & POLLIN) {
                    struct signalfd_siginfo info;
                    for (;;) {
                        ssize_t n = read(sfd, &info, sizeof info);
                        if (n == (ssize_t)sizeof info) continue;
                        if (n < 0 && errno == EINTR) continue;
                        break;
                    }
                }
                res = ns_reap(pid, signum);
                if (res != -1) break;
                now = clock_gettime(CLOCK_MONOTONIC, &ts) == 0
                    ? (int64_t)ts.tv_sec * 1000 + ts.tv_nsec / 1000000 : -1;
            }
            if (res == -1) res = ns_reap(pid, signum);
        } else {
            int status;
            pid_t rc;
            do { rc = waitpid(pid, &status, 0); } while (rc < 0 && errno == EINTR);
            if (rc != pid) res = -2;
            else if (WIFEXITED(status)) res = WEXITSTATUS(status);
            else if (WIFSIGNALED(status)) { *signum = WTERMSIG(status); res = 128 + *signum; }
            else res = -1;
        }
    }
    if (sfd >= 0) close(sfd);
    (void)sigprocmask(SIG_SETMASK, &oldmask, NULL);
    return res;
}
static int64_t ns_poll(const int *fds,size_t count,int timeout) {
    struct pollfd p[32];
    if(count==0||count>32) return -1;
    for(size_t i=0;i<count;i++) p[i]=(struct pollfd){fds[i],POLLIN,0};
    int rc=poll(p,count,timeout);
    if(rc<0) return errno==EINTR?-2:-1;
    uint64_t ready=0;
    for(size_t i=0;i<count;i++) {
        if(p[i].revents&POLLNVAL) return -1;
        if(p[i].revents) ready|=UINT64_C(1)<<i;
    }
    return (int64_t)ready;
}
static int ns_stop_signal(int fd) {
    struct signalfd_siginfo info;
    ssize_t n;
    do { n = read(fd, &info, sizeof info); } while (n < 0 && errno == EINTR);
    return n==sizeof info ? (int)info.ssi_signo : -1;
}
static int ns_pipe(int *pair) {return pipe2(pair,O_CLOEXEC);}
static int ns_pair(int *pair) {
    return socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair);
}
static int ns_stream(int *pair) {
    return socketpair(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC,0,pair);
}
static int ns_parent_pipe(int fd) {
    struct stat s;
    int flags=fcntl(fd,F_GETFL);
    return fd>=3 && flags>=0 && (flags&O_ACCMODE)==O_RDONLY &&
           !fstat(fd,&s) && S_ISFIFO(s.st_mode);
}
static int ns_present(int fd) {return fd>=3 && fcntl(fd,F_GETFD)>=0;}
static int ns_proxy_socket(const char *path,uid_t uid) {
    struct stat s;
    return !lstat(path,&s) && S_ISSOCK(s.st_mode) && s.st_uid==uid &&
           s.st_nlink==1 && !(s.st_mode&07077);
}
static int ns_proxy_identity(const char *path,uid_t uid,uint64_t *dev,uint64_t *ino) {
    struct stat s;
    if(lstat(path,&s)||!S_ISSOCK(s.st_mode)||s.st_uid!=uid||s.st_nlink!=1||
       (s.st_mode&07077)) return -1;
    *dev=(uint64_t)s.st_dev;*ino=(uint64_t)s.st_ino;
    return 0;
}
static int ns_proxy_remove(const char *path,uid_t uid,uint64_t dev,uint64_t ino,int known) {
    struct stat s;
    if(lstat(path,&s)) return errno==ENOENT?0:-1;
    if(!known||!S_ISSOCK(s.st_mode)||s.st_uid!=uid||s.st_nlink!=1||
       (uint64_t)s.st_dev!=dev||(uint64_t)s.st_ino!=ino) return -1;
    return unlink(path);
}
static int ns_executable(const char *path,uid_t uid) {
    struct stat s;
    return !lstat(path,&s)&&S_ISREG(s.st_mode)&&s.st_uid==uid&&
           !(s.st_mode&0022)&&!access(path,X_OK);
}
static int ns_read(int fd,void *out,size_t cap) {
    ssize_t n;
    do {n=read(fd,out,cap);} while(n<0&&errno==EINTR);
    return n<0?-1:(int)n;
}
static int ns_authorize(int fd) {
    struct sigaction action={0},old={0};
    action.sa_handler=SIG_IGN;
    if(sigemptyset(&action.sa_mask)||sigaction(SIGPIPE,&action,&old)) return -1;
    ssize_t n;
    do {n=write(fd,"1",1);} while(n<0&&errno==EINTR);
    sigaction(SIGPIPE,&old,NULL);
    return n==1?0:-1;
}
/* Return a pinned namespace only when its identity matches the requested
   relationship to the owner. Names are fixed internal literals. The blocked
   sandbox cannot execute application code during these admission checks. */
static int ns_open_namespace(const char *root,pid_t pid,const char *name,int shared) {
    struct stat childns,selfns;
    char path[PATH_MAX];
    int n=snprintf(path,sizeof path,"%s/%ld/ns/%s",root,(long)pid,name);
    if(n<0||(size_t)n>=sizeof path)return -1;
    int fd=open(path,O_RDONLY|O_CLOEXEC);
    if(fd<0)return -1;
    n=snprintf(path,sizeof path,"%s/self/ns/%s",root,name);
    if(n<0||(size_t)n>=sizeof path||stat(path,&selfns)||fstat(fd,&childns)||
       (childns.st_dev==selfns.st_dev&&childns.st_ino==selfns.st_ino)!=shared) {
        close(fd);
        return -1;
    }
    return fd;
}
static int ns_pid_init(const char *root,pid_t pid,int network,int *init,int *net) {
    int pin=-1,pidns=-1,status=-1,netfd=-1,ok=0;
    char path[PATH_MAX],data[65538];
    size_t used=0;
    if(pid<=1||network<0||network>3||(pin=ns_pidfd(pid))<0)goto done;
    if((pidns=ns_open_namespace(root,pid,"pid",0))<0)goto done;
    /* A private PID and network namespace alone do not prove isolation.
       Refuse a missing or shared mount, user, IPC or UTS namespace before
       acquiring a lease or releasing either of the startup gates. */
    const char *private_names[]={"mnt","user","ipc","uts"};
    for(size_t i=0;i<sizeof private_names/sizeof private_names[0];i++) {
        int fd=ns_open_namespace(root,pid,private_names[i],0);
        if(fd<0)goto done;
        close(fd);
    }
    int n=snprintf(path,sizeof path,"%s/%ld/status",root,(long)pid);
    if(n<0||(size_t)n>=sizeof path||(status=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW))<0) goto done;
    while(used<sizeof data-1) {
        ssize_t got=read(status,data+used,sizeof data-1-used);
        if(got<0&&errno==EINTR) continue;
        if(got<0) goto done;
        if(!got) break;
        used+=(size_t)got;
    }
    if(used>65536) goto done;
    data[used]=0;
    int found=0;
    char *save=NULL;
    for(char *line=strtok_r(data,"\n",&save);line;line=strtok_r(NULL,"\n",&save)) {
        if(strncmp(line,"NSpid:",6)) continue;
        if(found++) goto done;
        int count=0;long last=0;
        char *fields=NULL;
        for(char *word=strtok_r(line+6," \t",&fields);word;word=strtok_r(NULL," \t",&fields)) {
            char *end=NULL;
            errno=0;last=strtol(word,&end,10);
            if(errno||!end||*end||last<1||last>INT_MAX) goto done;
            count++;
        }
        if(count<2||last!=1) goto done;
    }
    if(found!=1) goto done;
    /* Mode 0 is private/offline, 1 private/retained, 2 explicitly shared,
       and 3 shared/retained for an authenticated broker attachment.
       Shared-network owners must prove equality, never skip identity
       validation. A retained descriptor never itself grants networking. */
    if((netfd=ns_open_namespace(root,pid,"net",network>=2))<0)goto done;
    /* If the numeric PID was recycled during the procfs reads, the first
       pidfd is now readable. Never authorize or signal the replacement. */
    if(ns_poll(&pin,1,0)!=0) goto done;
    *init=pin;pin=-1;
    *net=(network==1||network==3)?netfd:-1;
    if(network==1||network==3)netfd=-1;
    ok=1;
done:
    if(pin>=0)close(pin);
    if(pidns>=0)close(pidns);
    if(status>=0)close(status);
    if(netfd>=0)close(netfd);
    return ok?0:-1;
}
static int ns_handoff(int fd,void *out,size_t cap,int *right,uint32_t owner) {
    union {struct cmsghdr align;char bytes[CMSG_SPACE(sizeof(int)*4)];} control={0};
    struct iovec iov={out,cap};
    struct msghdr m={0};
    m.msg_iov=&iov;m.msg_iovlen=1;
    m.msg_control=control.bytes;m.msg_controllen=sizeof control.bytes;
    ssize_t n;
    do {n=recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);} while(n<0&&errno==EINTR);
    if(n<0) return -1;
    int count=0,got=-1,invalid=0;
    for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)) {
        if(c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS||c->cmsg_len<CMSG_LEN(0)) {
            invalid=1;continue;
        }
        size_t bytes=c->cmsg_len-CMSG_LEN(0);
        if(bytes%sizeof(int)) invalid=1;
        int *fds=(int*)CMSG_DATA(c);
        for(size_t k=0;k<bytes/sizeof(int);k++) {
            if(count++==0)got=fds[k];else close(fds[k]);
        }
    }
    int type=0,domain=0,flags=-1;
    socklen_t tlen=sizeof type,dlen=sizeof domain,plen;
    struct ucred peer;
    plen=sizeof peer;
    if(invalid||count!=1||n<1||(size_t)n>cap||
       (m.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||
       getsockopt(got,SOL_SOCKET,SO_TYPE,&type,&tlen)||type!=SOCK_SEQPACKET||
       getsockopt(got,SOL_SOCKET,SO_DOMAIN,&domain,&dlen)||domain!=AF_UNIX||
       getsockopt(got,SOL_SOCKET,SO_PEERCRED,&peer,&plen)||plen!=sizeof peer||peer.uid!=owner||
       (flags=fcntl(got,F_GETFL))<0||fcntl(got,F_SETFL,flags|O_NONBLOCK)) {
        if(got>=0)close(got);
        return -1;
    }
    *right=got;
    return (int)n;
}
static int ns_update(int fd,void *out,size_t cap) {
    struct iovec iov={out,cap};
    struct msghdr m={0};m.msg_iov=&iov;m.msg_iovlen=1;
    ssize_t n;
    do {n=recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);} while(n<0&&errno==EINTR);
    if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK))return -2;
    if(n<0||m.msg_flags&(MSG_TRUNC|MSG_CTRUNC))return -1;
    return (int)n;
}
""".}
proc spawnRaw(path: cstring; argv, env: cstringArray; passed: pointer; count: csize_t;
              graceful, session, inheritDirectory: cint; stdio: pointer; pid: ptr cint): cint {.importc: "ns_spawn", nodecl.}
proc pinRaw(pid: cint): cint {.importc: "ns_pidfd", nodecl.}
proc signalRaw(fd, owned, sig: cint): cint {.importc: "ns_signal", nodecl.}
proc reapRaw(pid: cint; signum: ptr cint): cint {.importc: "ns_reap", nodecl.}
proc waitSigchldRaw(pid, timeoutMs: cint; signum: ptr cint): cint {.importc: "ns_wait_sigchld", nodecl.}
proc groupSignalRaw(pid, signum: cint): cint {.importc: "ns_group_signal", nodecl.}
proc pollRaw(fds: pointer; count: csize_t; timeout: cint): int64 {.importc: "ns_poll", nodecl.}
proc stopSignalRaw(fd: cint): cint {.importc: "ns_stop_signal", nodecl.}
proc pipeRaw(pair: pointer): cint {.importc: "ns_pipe", nodecl.}
proc pairRaw(pair: pointer): cint {.importc: "ns_pair", nodecl.}
proc streamRaw(pair: pointer): cint {.importc: "ns_stream", nodecl.}
proc identityRaw(path: cstring; uid: uint32; dev, ino: ptr uint64): cint {.importc: "ns_proxy_identity", nodecl.}
proc removeRaw(path: cstring; uid: uint32; dev, ino: uint64; known: cint): cint {.importc: "ns_proxy_remove", nodecl.}
proc executableRaw(path: cstring; uid: uint32): cint {.importc: "ns_executable", nodecl.}
proc parentPipeRaw(fd: cint): cint {.importc: "ns_parent_pipe", nodecl.}
proc presentRaw(fd: cint): cint {.importc: "ns_present", nodecl.}
proc proxyRaw(path: cstring; uid: uint32): cint {.importc: "ns_proxy_socket", nodecl.}
proc readRaw(fd: cint; outbuf: pointer; cap: csize_t): cint {.importc: "ns_read", nodecl.}
proc authorizeRaw(fd: cint): cint {.importc: "ns_authorize", nodecl.}
proc pinInitRaw(root: cstring; pid, network: cint; init, net: ptr cint): cint {.importc: "ns_pid_init", nodecl.}
proc handoffRaw(fd: cint; output: pointer; cap: csize_t; right: ptr cint; owner: uint32): cint {.importc: "ns_handoff", nodecl.}
proc updateRaw(fd: cint; output: pointer; cap: csize_t): cint {.importc: "ns_update", nodecl.}

proc closeOwned*(fd: var cint) =
  if fd >= 0:
    discard posix.close(fd)
    fd = -1

proc emptyChild*(): OwnedChild = OwnedChild(pid: -1, monitor: -1)

proc pollUntil*(fds: openArray[cint]; deadline: int64): uint64 =
  ## deadline -1 = indefinite, zero = immediate, positive = absolute monotonic.
  if fds.len == 0 or fds.len > 32: raise newException(ValueError, "invalid supervisor descriptor set")
  while true:
    let timeout = if deadline < 0: -1.cint
                  elif deadline == 0: 0.cint
                  else: cint(min(remainingMillis(deadline), int64(high(cint))))
    let ready = pollRaw(unsafeAddr fds[0], csize_t(fds.len), timeout)
    if ready >= 0: return uint64(ready)
    if ready != -2: raise newException(IOError, "supervisor poll failed")
    if deadline == 0 or (deadline > 0 and remainingMillis(deadline) == 0): return 0

proc marked*(bits: uint64; index: int): bool = (bits and (1'u64 shl index)) != 0

proc reapObservedChild*(child: var OwnedChild; signum: var cint): int =
  signum = 0
  if child.pid <= 1: return -2
  result = int(reapRaw(child.pid, addr signum))
  if result != -1:
    if result == -2: child.reapUncertain = true
    # Never signal a numeric PID after waitpid has lost ownership.
    child.pid = -1
    closeOwned(child.monitor)

proc reapChild*(child: var OwnedChild): int =
  var signum: cint
  reapObservedChild(child, signum)

proc signalOwnedGroup*(child: OwnedChild; signum: cint): bool =
  ## Only a still-unreaped direct child created in its own session.
  not child.reapUncertain and
    (child.pid <= 1 or (child.isolatedSession and groupSignalRaw(child.pid, signum) == 0))

proc waitChild*(child: var OwnedChild; deadline: int64): int =
  if child.pid <= 1: return -2
  while true:
    let status = reapChild(child)
    if status != -1: return status
    let remaining = remainingMillis(deadline)
    if remaining == 0: return -1
    if child.monitor >= 0:
      if pollUntil([child.monitor], deadline) == 0: return -1
    else:
      # Exceptional failed-pidfd fallback: bounded signalfd(SIGCHLD) wait, zero sleep().
      var signum: cint
      let waited = int(waitSigchldRaw(child.pid, cint(min(remaining, int64(high(cint)))), addr signum))
      if waited != -1:
        if waited == -2: child.reapUncertain = true
        child.pid = -1
        closeOwned(child.monitor)
        return waited

proc killPinned*(fd: cint): bool =
  fd < 0 or signalRaw(fd, -1, SIGKILL) == 0

proc retireChildUntil*(child: var OwnedChild; deadline: int64; graceMs=0): bool =
  ## One caller-owned absolute deadline covers graceful wait and escalation.
  if child.pid <= 1:
    closeOwned(child.monitor)
    return not child.reapUncertain
  try:
    let status = if graceMs > 0: waitChild(child, min(deadline, deadlineAfter(graceMs)))
                 else: reapChild(child)
    if status >= 0: return true
    if status == -2 or signalRaw(child.monitor, child.pid, SIGKILL) != 0: return false
    waitChild(child, deadline) >= 0
  except CatchableError:
    if child.pid > 1: discard signalRaw(child.monitor, child.pid, SIGKILL)
    false
  finally:
    closeOwned(child.monitor)

proc retireChild*(child: var OwnedChild; graceMs=0): bool =
  if child.pid <= 1:
    closeOwned(child.monitor)
    return not child.reapUncertain
  try:
    if graceMs > 0:
      let status = waitChild(child, deadlineAfter(graceMs))
      if status >= 0: return true
      if status == -2: return false
    else:
      let status = reapChild(child)
      if status >= 0: return true
      if status == -2: return false
    if signalRaw(child.monitor, child.pid, SIGKILL) != 0: return false
    waitChild(child, deadlineAfter(2000)) >= 0
  except CatchableError:
    if child.pid > 1: discard signalRaw(child.monitor, child.pid, SIGKILL)
    false
  finally:
    closeOwned(child.monitor)

proc spawnOwned*(argv, environment: seq[string]; passed: openArray[cint];
                 graceful: bool; isolatedSession = false; inheritDirectory = false;
                 stdio: ptr array[3,cint] = nil): OwnedChild =
  if argv.len == 0 or argv[0].len < 2 or argv[0][0] != '/':
    raise newException(ValueError, "invalid supervised child")
  for item in argv:
    if '\0' in item: raise newException(ValueError, "invalid supervised argument")
  for item in environment:
    if '\0' in item: raise newException(ValueError, "invalid supervised environment")
  let vector = allocCStringArray(argv)
  defer: deallocCStringArray(vector)
  let env = allocCStringArray(environment)
  defer: deallocCStringArray(env)
  result = emptyChild()
  let pass = if passed.len == 0: nil else: cast[pointer](unsafeAddr passed[0])
  result.isolatedSession = isolatedSession
  if spawnRaw(argv[0].cstring, vector, env, pass, csize_t(passed.len), (if graceful: 1.cint else: 0.cint),
              (if isolatedSession: 1.cint else: 0.cint), (if inheritDirectory: 1.cint else: 0.cint),
              cast[pointer](stdio), addr result.pid) != 0:
    raise newException(IOError, "cannot start supervised child")
  result.monitor = pinRaw(result.pid)
  if result.monitor < 0:
    if isolatedSession: discard signalOwnedGroup(result, SIGKILL)
    if not retireChild(result): raise newException(CleanupError, "unreaped supervised child")
    raise newException(IOError, "cannot pin supervised child")

proc signalOwned*(child: OwnedChild; signum: cint): bool =
  not child.reapUncertain and
    (child.pid <= 1 or signalRaw(child.monitor, child.pid, signum) == 0)

proc streamPair*(): array[2,cint] =
  if streamRaw(addr result[0]) != 0: raise newException(IOError, "cannot allocate proxy lifecycle")

proc socketIdentity*(path: string; uid: uint32): SocketIdentity =
  result.known = identityRaw(path.cstring, uid, addr result.device, addr result.inode) == 0
  if not result.known: raise newException(ValueError, "unsafe filtered proxy socket")

proc removeProxySocket*(path: string; uid: uint32; identity: SocketIdentity): bool =
  removeRaw(path.cstring, uid, identity.device, identity.inode, (if identity.known: 1.cint else: 0.cint)) == 0

proc trustedExecutable*(path: string; uid: uint32): bool =
  executableRaw(path.cstring, uid) != 0

proc stopSignal*(fd: cint): int = int(stopSignalRaw(fd))
proc pipePair*(): array[2,cint] =
  if pipeRaw(addr result[0]) != 0: raise newException(IOError, "cannot allocate sandbox pipe")
proc socketPair*(): array[2,cint] =
  if pairRaw(addr result[0]) != 0: raise newException(IOError, "cannot allocate lease handoff")
proc isParentPipe*(fd: cint): bool = parentPipeRaw(fd) != 0
proc descriptorPresent*(fd: cint): bool = presentRaw(fd) != 0
proc safeProxySocket*(path: string; uid: uint32): bool =
  proxyRaw(path.cstring, uid) != 0
proc readInto*(fd: cint; buffer: var openArray[char]): int =
  ## Caller-owned scratch; no allocation or copy for readiness-only reads.
  if buffer.len notin 1..65536:
    raise newException(ValueError, "invalid read capacity")
  let count = int(readRaw(fd, addr buffer[0], csize_t(buffer.len)))
  if count < 0 or count > buffer.len:
    raise newException(IOError, "sandbox readiness read failed")
  return count

proc appendChunk*(fd: cint; data: var string; maximum: int): int =
  ## Read directly into the admitted destination, retaining the already
  ## received prefix even if this read fails. The caller owns total limits.
  if maximum notin 1..65536 or data.len > high(int) - maximum:
    raise newException(ValueError, "invalid read capacity")
  let start = data.len
  data.setLen(start + maximum)
  let count = int(readRaw(fd, addr data[start], csize_t(maximum)))
  if count < 0 or count > maximum:
    data.setLen(start)
    raise newException(IOError, "sandbox readiness read failed")
  data.setLen(start + count)
  return count

proc readChunk*(fd: cint; maximum: int): string =
  discard appendChunk(fd, result, maximum)
proc authorize*(fd: cint) =
  if authorizeRaw(fd) != 0: raise newException(IOError, "sandbox authorization failed")
proc pinInit*(root: string; pid: cint; network: bool; init, net: var cint;
              hostNetwork = false; retainNetwork=false) =
  if network and hostNetwork:
    raise newException(ValueError, "conflicting sandbox network modes")
  let mode = if hostNetwork: (if retainNetwork:3.cint else:2.cint)
             else: (if network or retainNetwork:1.cint else:0.cint)
  if pinInitRaw(root.cstring, pid, mode, addr init, addr net) != 0:
    raise newException(ValueError, "sandbox did not report a live private namespace init")
proc receiveHandoff*(fd: cint; right: var cint; owner: uint32): string =
  result = newString(4096)
  let length = handoffRaw(fd, addr result[0], csize_t(result.len), addr right, owner)
  if length <= 0: raise newException(IOError, "invalid network lease descriptor handoff")
  result.setLen(int(length))
proc receiveUpdate*(fd: cint; packet: var string): int =
  packet.setLen(4096)
  let count = int(updateRaw(fd, addr packet[0], csize_t(packet.len)))
  if count < 0:
    packet.setLen(0)
    return count
  if count > packet.len:
    packet.setLen(0)
    return -1
  packet.setLen(count)
  return count

# A dedicated adapter cannot leave its native child owner running after
# an uncatchable parent exit. Arm while stop signals are blocked, then
# recheck the original parent to close the prctl race.
{.emit: """
#include <sys/prctl.h>
#include <unistd.h>
#include <signal.h>
static int ns_arm_owner_death(pid_t parent) {
    return parent>1 && getppid()==parent && !prctl(PR_SET_PDEATHSIG,SIGTERM,0,0,0) && getppid()==parent;
}
""".}
proc armOwnerDeathRaw(parent: Pid): cint {.importc: "ns_arm_owner_death", nodecl.}
proc armOwnerDeath*(parent: Pid): bool = armOwnerDeathRaw(parent)!=0
