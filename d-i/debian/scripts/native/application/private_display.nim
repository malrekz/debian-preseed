## Internal private display lifecycle. This is deliberately not a public
## application launcher. The outer native owner must admit the application,
## network/PID namespace, mounts and exact AppArmor child domain first.
## The named supervisor constructs the only admitted private payload packet.
import std/[os, posix, sets, strutils]
import native_sandbox_process, native_child_process, native_deadlines

const
  privateRuntime* = "__INSTALLER_PATH_DIR_TMP__/labwc-private-display"
  privateX11 = "__INSTALLER_PATH_DIR_TMP__/.X11-unix"
  privateConfig = "__INSTALLER_PATH_DIR_ETC__/labwc/private-display"
  compositor = "__INSTALLER_PATH_DIR_USR_BIN__/labwc"
  serverShim = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-private-xwayland"
  readyEndpoint = privateRuntime & "/ready.sock"
  basePath = "__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_BIN__"

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <linux/close_range.h>
#include <linux/magic.h>
#include <stddef.h>
#include <stdint.h>
#include <poll.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/resource.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/statfs.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>

#define PD_ROOT "__INSTALLER_PATH_DIR_TMP__/labwc-private-display"
#define PD_READY PD_ROOT "/ready.sock"
#define PD_X11 "__INSTALLER_PATH_DIR_TMP__/.X11-unix"
#define PD_TMP "__INSTALLER_PATH_DIR_TMP__"

static int pd_domain(int owner,int route) {
    const char ordinary[]="labwc-app//private-display-bwrap (enforce)\n";
    const char code[]="labwc-app//private-display-code-bwrap (enforce)\n";
    char label[sizeof code+1];
    if (!getuid() || getuid()!=geteuid() ||
        prctl(PR_GET_NO_NEW_PRIVS,0,0,0,0)!=1 ||
        (owner && getpid()!=2)) return 0;
    int fd=open("__INSTALLER_PATH_DIR_PROC__/self/attr/apparmor/current",O_RDONLY|O_CLOEXEC);
    if(fd<0) return 0;
    ssize_t n=read(fd,label,sizeof label);
    close(fd);
    int actual=0;
    if(n==(ssize_t)(sizeof ordinary-1) && !memcmp(label,ordinary,sizeof ordinary-1)) actual=1;
    else if(n==(ssize_t)(sizeof code-1) && !memcmp(label,code,sizeof code-1)) actual=2;
    if(!actual || (route && actual!=route)) return 0;
    struct statfs fs;
    if(statfs(PD_TMP,&fs) || fs.f_type!=TMPFS_MAGIC) return 0;
    struct stat st;
    if(owner) {
        if(lstat(PD_X11,&st)==0 || errno!=ENOENT) return 0;
        if(lstat(PD_ROOT,&st)==0 || errno!=ENOENT) return 0;
    } else {
        if(lstat(PD_ROOT,&st) || !S_ISDIR(st.st_mode) ||
           st.st_uid!=getuid() || (st.st_mode&07777)!=0700) return 0;
    }
    const struct rlimit zero={0,0};
    return !setrlimit(RLIMIT_CORE,&zero) && !prctl(PR_SET_DUMPABLE,0,0,0,0);
}

static int pd_owned_socket(const char *path) {
    struct stat st;
    return !lstat(path,&st) && S_ISSOCK(st.st_mode) && st.st_uid==getuid() &&
           st.st_nlink==1;
}

static int pd_address(struct sockaddr_un *a,const char *path) {
    size_t n=strlen(path);
    if(n>=sizeof a->sun_path) return -1;
    memset(a,0,sizeof *a);
    a->sun_family=AF_UNIX;
    memcpy(a->sun_path,path,n+1);
    return 0;
}

/* The host owner connects before entering a private namespace. The nested
 * compositor receives this connected stream, never the outer socket mount.
 * Validate the named socket and connected peer, then return a CLOEXEC fd.
 * A saturated/nonblocking connect fails rather than delaying launch. */
static int pd_outer_fd(int fd, const char *path, uid_t uid, int host) {
    if(fd<3 || !uid || !path) return 0;
    int domain=0,type=0,listener=0;
    socklen_t len=sizeof(int);
    if(getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&domain,&len) || domain!=AF_UNIX)
        return 0;
    len=sizeof(int);
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len) || type!=SOCK_STREAM)
        return 0;
    len=sizeof(int);
    if(getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&listener,&len) || listener)
        return 0;
    struct sockaddr_un peer;
    memset(&peer,0,sizeof peer);
    len=sizeof peer;
    size_t n=strlen(path);
    if(n>=sizeof peer.sun_path ||
       getpeername(fd,(struct sockaddr*)&peer,&len) || peer.sun_family!=AF_UNIX ||
       len!=offsetof(struct sockaddr_un,sun_path)+n+1 ||
       memcmp(peer.sun_path,path,n+1)) return 0;
    struct ucred credentials;
    len=sizeof credentials;
    return !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&credentials,&len) &&
           len==sizeof credentials && credentials.uid==uid &&
           (host ? credentials.pid>0 : credentials.pid==0);
}

static int pd_connect_outer(const char *path, uid_t uid) {
    struct sockaddr_un a;
    struct stat before,after;
    if(!uid || uid!=getuid() || pd_address(&a,path) ||
       lstat(path,&before) || !S_ISSOCK(before.st_mode) ||
       before.st_uid!=uid) return -1;
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<3) {if(fd>=0)close(fd);return -1;}
    int flags=fcntl(fd,F_GETFL);
    if(flags<0 || connect(fd,(struct sockaddr*)&a,sizeof a) ||
       !pd_outer_fd(fd,path,uid,1) || lstat(path,&after) ||
       !S_ISSOCK(after.st_mode) || after.st_uid!=uid ||
       before.st_dev!=after.st_dev || before.st_ino!=after.st_ino ||
       fcntl(fd,F_SETFL,flags&~O_NONBLOCK)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int pd_listen(void) {
    if(mkdir(PD_ROOT,0700)) return -1;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0) return -1;
    struct sockaddr_un a;
    if(pd_address(&a,PD_READY) || bind(fd,(struct sockaddr*)&a,sizeof a) ||
       chmod(PD_READY,0600) || listen(fd,1)) {
        close(fd);
        return -1;
    }
    return fd;
}

static int pd_peer(int fd,pid_t compositor_session,int reporter) {
    struct ucred peer;
    socklen_t len=sizeof peer;
    if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) ||
       len!=sizeof peer || peer.uid!=getuid()) return 0;
    if(reporter)return peer.pid==2;
    /* Readiness is a startup protocol of the owned nested compositor,
     * not a message from an arbitrary same-uid namespace process.
     * The reporter stays alive until it receives our acknowledgement. */
    return compositor_session>2 && peer.pid>2 && peer.pid!=compositor_session &&
           getsid(peer.pid)==compositor_session;
}

static int pd_accept(int listener,pid_t compositor_session) {
    int fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    if(fd<0) return -1;
    if(!pd_peer(fd,compositor_session,0)) {close(fd);return -1;}
    return fd;
}

static int64_t pd_now_ms(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts)) return -1;
    return (int64_t)ts.tv_sec*1000+(int64_t)(ts.tv_nsec/1000000);
}

static int pd_receive(int fd,char *out,size_t cap) {
    struct iovec iov={out,cap};
    struct msghdr msg={0};
    msg.msg_iov=&iov;
    msg.msg_iovlen=1;
    ssize_t n;
    do { n=recvmsg(fd,&msg,MSG_DONTWAIT|MSG_CMSG_CLOEXEC); } while(n<0 && errno==EINTR);
    if(n<=0 || (msg.msg_flags&(MSG_TRUNC|MSG_CTRUNC))) return -1;
    return (int)n;
}

static int pd_wait_ack(int fd,int timeout) {
    char ack[1];
    if(timeout<=0) {
        struct pollfd poller={.fd=fd,.events=POLLIN};
        int rc;
        do { rc=poll(&poller,1,0); } while(rc<0 && errno==EINTR);
        if(rc!=1 || !(poller.revents&POLLIN)) return -1;
        return pd_receive(fd,ack,sizeof ack)==1 && ack[0]=='1'?0:-1;
    }
    int64_t start=pd_now_ms();
    if(start<0) return -1;
    int64_t deadline=start+(int64_t)timeout;
    for(;;) {
        int64_t now=pd_now_ms();
        if(now<0 || now>=deadline) return -1;
        int64_t left=deadline-now;
        int wait_ms=left>INT_MAX?INT_MAX:(int)left;
        struct pollfd poller={.fd=fd,.events=POLLIN};
        int rc=poll(&poller,1,wait_ms);
        if(rc<0 && errno==EINTR) continue;
        if(rc!=1 || !(poller.revents&POLLIN)) return -1;
        return pd_receive(fd,ack,sizeof ack)==1 && ack[0]=='1'?0:-1;
    }
}

static int pd_send_exact(int fd,const char *data,size_t len) {
    ssize_t n;
    do { n=send(fd,data,len,MSG_NOSIGNAL); } while(n<0 && errno==EINTR);
    return n==(ssize_t)len?0:-1;
}

static int pd_ack(int fd,pid_t compositor_session) {
    return pd_peer(fd,compositor_session,0) &&
           pd_send_exact(fd,"1",1)==0?0:-1;
}

static int pd_report(const char *packet,size_t len) {
    struct sockaddr_un a;
    if(!pd_owned_socket(PD_READY) || pd_address(&a,PD_READY)) return -1;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0) return -1;
    int ok=!connect(fd,(struct sockaddr*)&a,sizeof a) && pd_peer(fd,0,1) &&
           pd_send_exact(fd,packet,len)==0 &&
           !pd_wait_ack(fd,10000);
    close(fd);
    return ok?0:-1;
}

/* Process-local socketpairs only: no display, filesystem or service access.
 * The installer self-test checks framing and finite EOF/timeout handling. */
static int pd_ack_self_test(void) {
    const char *packets[]={"1","0","11"};
    const size_t lengths[]={1,1,2};
    for(size_t i=0;i<sizeof lengths/sizeof lengths[0];i++){
        int pair[2];
        if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair))return 0;
        int sent=send(pair[0],packets[i],lengths[i],MSG_NOSIGNAL)==(ssize_t)lengths[i];
        int accepted=pd_wait_ack(pair[1],0)==0;
        close(pair[0]);close(pair[1]);
        if(!sent||accepted!=(i==0))return 0;
    }
    int pair[2];
    if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0,pair))return 0;
    int timed_out=pd_wait_ack(pair[1],0)<0;
    close(pair[0]);
    int eof=pd_wait_ack(pair[1],0)<0;
    close(pair[1]);
    return timed_out&&eof;
}

static int pd_server_fd(int fd,int kind,const char *path) {
    int flags=fcntl(fd,F_GETFD);
    if(fd<3 || flags<0 || (flags&FD_CLOEXEC)) return 0;
    if(kind==2) {
        struct stat st;
        int access=fcntl(fd,F_GETFL);
        return access>=0 && (access&O_ACCMODE)!=O_RDONLY &&
               !fstat(fd,&st) && S_ISFIFO(st.st_mode);
    }
    int domain=0,type=0,listenfd=0;
    socklen_t len=sizeof(int);
    if(getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&domain,&len) || domain!=AF_UNIX)
        return 0;
    len=sizeof(int);
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len) || type!=SOCK_STREAM)
        return 0;
    len=sizeof(int);
    if(getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&listenfd,&len) ||
       !!listenfd!=(kind==1)) return 0;
    struct sockaddr_un addr;
    memset(&addr,0,sizeof addr);
    len=sizeof addr;
    if(kind==0) {
        /* WM and server Wayland endpoints must originate inside this PID
         * namespace. A connected host display/bus fd has a peer PID of zero
         * here; do not admit it just because it is an AF_UNIX stream. */
        if(getpeername(fd,(struct sockaddr*)&addr,&len) ||
           addr.sun_family!=AF_UNIX) return 0;
        struct ucred peer;
        len=sizeof peer;
        return !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) &&
               len==sizeof peer && peer.uid==getuid() && peer.pid>2;
    }
    if(getsockname(fd,(struct sockaddr*)&addr,&len) || addr.sun_family!=AF_UNIX ||
       len<=offsetof(struct sockaddr_un,sun_path) || len>sizeof addr) return 0;
    size_t used=len - offsetof(struct sockaddr_un,sun_path), n=strlen(path);
    if(addr.sun_path[0]=='\0')
        return used==n+1 && !memcmp(addr.sun_path+1,path,n);
    return used==n+1 && !memcmp(addr.sun_path,path,n+1);
}
/* This single-threaded shim must not leak any ambient inherited descriptor
 * into Xwayland. Mark the entire non-stdio range close-on-exec atomically,
 * then restore only the live, independently admitted protocol endpoints. */
static int pd_prepare_server_fds(const int *fds, size_t count) {
    if (!fds || count<3 || count>5) return -1;
    for (size_t i=0;i<count;i++) {
        if (fds[i]<3 || fcntl(fds[i],F_GETFD)<0) return -1;
        for (size_t j=0;j<i;j++) if (fds[j]==fds[i]) return -1;
    }
    if (syscall(SYS_close_range,3U,~0U,CLOSE_RANGE_CLOEXEC)) return -1;
    for (size_t i=0;i<count;i++) {
        int flags=fcntl(fds[i],F_GETFD);
        if (flags<0 || fcntl(fds[i],F_SETFD,flags & ~FD_CLOEXEC)) return -1;
    }
    return 0;
}
""".}
proc domainRaw(owner,route:cint):cint {.importc:"pd_domain",nodecl.}
proc connectOuterRaw(path:cstring; uid:uint32):cint {.importc:"pd_connect_outer",nodecl.}
proc outerFdRaw(fd:cint; path:cstring; uid:uint32; host:cint):cint {.importc:"pd_outer_fd",nodecl.}
proc ownedSocketRaw(path:cstring):cint {.importc:"pd_owned_socket",nodecl.}
proc listenRaw():cint {.importc:"pd_listen",nodecl.}
proc acceptRaw(fd,compositorSession:cint):cint {.importc:"pd_accept",nodecl.}
proc ackRaw(fd,compositorSession:cint):cint {.importc:"pd_ack",nodecl.}
proc ackSelfTestRaw():cint {.importc:"pd_ack_self_test",nodecl.}
proc receiveRaw(fd:cint; output:pointer; cap:csize_t):cint {.importc:"pd_receive",nodecl.}
proc reportRaw(packet:cstring; size:csize_t):cint {.importc:"pd_report",nodecl.}
proc serverFdRaw(fd,kind:cint; path:cstring):cint {.importc:"pd_server_fd",nodecl.}
proc prepareServerFdsRaw(fds:ptr cint; count:csize_t):cint {.importc:"pd_prepare_server_fds",nodecl.}

proc reject() {.noreturn.} =
  raise newException(ValueError,"private display admission rejected")

proc decimalSpan(value:string; first,last,maximum:int):int =
  # Half-open, checked byte offsets; no temporary numeric string.
  if first<0 or last>value.len or first>=last or last-first>7 or
      (last-first>1 and value[first]=='0'):reject()
  for i in first..<last:
    let ch=value[i]
    if ch notin {'0'..'9'}:reject()
    result=result*10+ord(ch)-ord('0')
    if result>maximum:reject()

proc decimal(value:string; maximum:int):int =
  return decimalSpan(value,0,value.len,maximum)

proc displaySpan(value:string; first,last:int):int =
  if first<0 or last>value.len or last-first<2 or value[first]!=':':reject()
  return decimalSpan(value,first+1,last,65535)

proc displayNumber*(value:string):int =
  return displaySpan(value,0,value.len)

proc validateWaylandName(value:string; first,last:int) =
  const prefix="wayland-"
  if first<0 or last>value.len or last-first<=prefix.len:reject()
  for i in 0..<prefix.len:
    if value[first+i]!=prefix[i]:reject()
  discard decimalSpan(value,first+prefix.len,last,65535)

proc requirePrivateDisplayDomain*(owner=false; route=0.cint) =
  if route notin 0.cint..2.cint or domainRaw((if owner: 1.cint else: 0.cint),route)==0:reject()

proc checkServerDescriptor*(value:string; kind:int; path=""):int =
  result=decimal(value,1048575)
  if result<3 or kind notin 0..2 or
      serverFdRaw(cint(result),cint(kind),path.cstring)==0:reject()

proc prepareServerDescriptors*(descriptors:seq[int]) =
  if descriptors.len notin 3..5:reject()
  var fds:array[5,cint]
  for i,fd in descriptors:
    if fd notin 3..1048575:reject()
    fds[i]=cint(fd)
  if prepareServerFdsRaw(addr fds[0],csize_t(descriptors.len))!=0:reject()

proc privateXSocket*(display:string):string =
  privateX11 & "/X" & $displayNumber(display)

proc readyPacket*(wayland,display:string):string =
  validateWaylandName(wayland,0,wayland.len)
  discard displayNumber(display)
  # Decimal admission enforces the canonical representation, so there is no
  # need to format a second number or reconstruct an intermediate packet.
  return wayland & "\n" & display

proc parseReadyPacket*(packet:string):tuple[wayland,display:string] =
  if packet.len notin 12..64:reject()
  let separator=packet.find('\n')
  if separator<0:reject()
  validateWaylandName(packet,0,separator)
  discard displaySpan(packet,separator+1,packet.len)
  return (packet[0..<separator],packet[separator+1..^1])

proc reportPrivateDisplayReady*() =
  requirePrivateDisplayDomain()
  if getEnv("XDG_RUNTIME_DIR")!=privateRuntime:reject()
  let packet=readyPacket(getEnv("WAYLAND_DISPLAY"),getEnv("DISPLAY"))
  if reportRaw(packet.cstring,csize_t(packet.len))!=0:reject()

proc compositorArguments*():seq[string] =
  @[compositor,"--config-dir",privateConfig,"--title","Private application display",
    "--startup",serverShim & " --report-ready"]

proc validateOuterSocket(outerSocket:string; uid:uint32) =
  let prefix="__INSTALLER_PATH_DIR_RUN_USER__/" & $uid & "/"
  if uid==0 or not outerSocket.startsWith(prefix):reject()
  validateWaylandName(outerSocket,prefix.len,outerSocket.len)

proc mountPath(path:string):bool =
  if path.len<1 or path.len>4096 or path[0]!='/':return false
  if path=="/":return true
  var first=1
  for i in 1..path.len:
    if i==path.len or path[i]=='/':
      let count=i-first
      if count==0 or (path[first]=='.' and
          (count==1 or (count==2 and path[first+1]=='.'))):return false
      first=i+1
    elif ord(path[i])<32 or ord(path[i])==127:return false
  return true

proc covers(path,endpoint:string):bool =
  # Component-boundary comparison without allocating path & "/" each time.
  return path=="/" or path==endpoint or
    (endpoint.len>path.len and endpoint[path.len]=='/' and endpoint.startsWith(path))

proc overlaps(path,endpoint:string):bool =
  covers(path,endpoint) or covers(endpoint,path)

proc privateMountProjection*(mounts:openArray[string]; outerSocket:string;
                             uid:uint32):seq[string] =
  ## Pure projection of the already-admitted named resource mount list, not
  ## authorization of new paths. Exactly one host Wayland bind is consumed.
  ## The separate display owner, not application-supplied mount data, must
  ## publish its private runtime and X11 socket after independent admission.
  validateOuterSocket(outerSocket,uid)
  if mounts.len>8192:reject()
  const runtimeRoot="__INSTALLER_PATH_DIR_RUN_USER__"
  const xwaylandRoot="__INSTALLER_PATH_DIR_OPT__/xwayland"
  const procRoot="__INSTALLER_PATH_DIR_PROC__"
  let accountRuntime=runtimeRoot & "/" & $uid
  let foreignWaylandPrefix=accountRuntime & "/wayland-"
  result=newSeqOfCap[string](mounts.len)
  var removed=false
  var i=0
  while i<mounts.len:
    let option=mounts[i]
    let width=case option
      of "--dir","--tmpfs":2
      of "--chmod","--bind","--bind-try","--ro-bind","--ro-bind-try",
         "--dev-bind","--dev-bind-try":3
      else:reject()
    if i+width>mounts.len:reject()
    let destination=mounts[i+width-1]
    if not mountPath(destination):reject()
    if option in ["--bind","--bind-try","--ro-bind","--ro-bind-try",
                  "--dev-bind","--dev-bind-try"]:
      let source=mounts[i+1]
      if not mountPath(source):reject()
      if source==outerSocket and destination==outerSocket and option=="--bind":
        if removed:reject()
        removed=true
        inc i,width
        continue
      for path in [source,destination]:
        # Other accounts' runtime sockets and host procfs descriptor aliases
        # are not part of the private display resource projection.
        if covers(path,accountRuntime) or
            (covers(runtimeRoot,path) and not covers(accountRuntime,path)) or
            overlaps(path,procRoot) or overlaps(path,outerSocket) or
            overlaps(path,privateRuntime) or overlaps(path,privateX11) or
            overlaps(path,privateConfig) or overlaps(path,xwaylandRoot) or
            path.startsWith(foreignWaylandPrefix):reject()
    else:
      # Empty private runtime ancestors are permitted; mounting or changing
      # the private endpoints themselves is reserved to the display owner.
      for root in [outerSocket,privateRuntime,privateX11,privateConfig,xwaylandRoot]:
        if covers(root,destination):reject()
        # A caller may create empty ancestors but cannot replace or chmod
        # the trusted configuration or private display's backing trees.
        if option=="--tmpfs" and covers(destination,root):reject()
        if option=="--chmod" and root in [privateConfig,xwaylandRoot] and
            covers(destination,root):reject()
    for offset in 0..<width:result.add(mounts[i+offset])
    inc i,width
  if not removed:reject()

proc privateDisplayMounts*():seq[string] =
  ## Fixed root-owned assets only; no environment/argv path selection.
  const runtime = "__INSTALLER_PATH_DIR_OPT__/xwayland"
  const binDir = "__INSTALLER_PATH_DIR_USR_BIN__"
  @["--ro-bind",privateConfig,privateConfig,
    "--ro-bind",runtime,runtime,
    "--overlay-src",binDir,
    "--overlay-src",runtime & "/usr/lib/xkbcomp-overlay",
    "--ro-overlay",binDir]

proc connectOuterWayland*(outerSocket:string; uid:uint32):cint =
  ## The session owner separately admits the account and actual desktop.
  validateOuterSocket(outerSocket,uid)
  result=connectOuterRaw(outerSocket.cstring,uid)
  if result<3:reject()

proc compositorEnvironment*(outerFd:cint):seq[string] =
  if outerFd notin 3.cint..1048575.cint:reject()
  @["PATH=" & basePath,"LANG=C.UTF-8","LC_ALL=C.UTF-8","TZ=UTC",
    "HOME=" & privateRuntime,"XDG_RUNTIME_DIR=" & privateRuntime,
    "XDG_CONFIG_HOME=" & privateRuntime,"XDG_CONFIG_DIRS=" & privateRuntime,
    "XDG_DATA_HOME=" & privateRuntime,"XDG_CACHE_HOME=" & privateRuntime,
    "XDG_STATE_HOME=" & privateRuntime,"XDG_DATA_DIRS=__INSTALLER_PATH_DIR_USR_SHARE__",
    "WAYLAND_SOCKET=" & $outerFd,"XDG_SESSION_TYPE=wayland",
    "LABWC_UPDATE_ACTIVATION_ENV=0","WLR_BACKENDS=wayland","WLR_WL_OUTPUTS=1",
    "WLR_XWAYLAND=" & serverShim]

proc payloadDisplayEnvironment*(source:seq[string]; wayland,display:string):seq[string] =
  validateWaylandName(wayland,0,wayland.len)
  discard displayNumber(display)
  if source.len>1024:reject()
  result=newSeqOfCap[string](source.len+2)
  var seen=initHashSet[string](max(1,source.len))
  var total=0
  for field in source:
    let eq=field.find('=')
    if eq<=0 or eq>1024 or '\0' in field or field.len>131071:reject()
    let name=field[0..<eq]
    if name in seen or name[0] notin {'a'..'z','A'..'Z','_'}:reject()
    for ch in name:
      if ch notin {'a'..'z','A'..'Z','0'..'9','_'}:reject()
    seen.incl(name)
    total+=field.len+1
    if total>512*1024:reject()
    if name in ["DISPLAY","WAYLAND_DISPLAY","WAYLAND_SOCKET","XAUTHORITY","LABWC_PID",
      "LABWC_UPDATE_ACTIVATION_ENV","XDG_ACTIVATION_TOKEN","DESKTOP_STARTUP_ID",
      "SESSION_MANAGER","WINDOWID","XWAYLAND"] or name.startsWith("WLR_") or
      name.startsWith("XWAYLAND_") or name.startsWith("_XWAYLAND_") or
      name.startsWith("LABWC_PRIVATE_DISPLAY_"):continue
    result.add(field)
  # Preserve the admitted audio/bus runtime location and toolkit policy. An
  # absolute Wayland socket points only to the per-application compositor.
  result.add(["WAYLAND_DISPLAY=" & privateRuntime & "/" & wayland,"DISPLAY=" & display])

proc retireDisplayChild(child:var OwnedChild; deadline:int64; grace=1000):bool =
  if child.pid<=1:return retireChildUntil(child,deadline)
  let signalled=signalOwnedGroup(child,SIGTERM)
  try:
    let outcome=waitChild(child,min(deadline,deadlineAfter(grace)))
    if outcome>=0:return true
    if outcome == -2:return false
  except CatchableError:discard
  if child.pid>1:discard signalOwnedGroup(child,SIGKILL)
  retireChildUntil(child,deadline) and signalled

proc supervisePrivateDisplay*(payload,environment:seq[string]; outerSocket:string;
                              outerFd:var cint; uid,systemUid:uint32; proxyPayload=false):int =
  ## The caller is the already-authorized payload gate inside Bubblewrap.
  ## The exact namespace and profile remain an independent outer-owner
  ## obligation; this module never creates or broadens an application grant.
  var cancel,listener,connection = -1.cint
  var nested=emptyChild()
  var app=emptyChild()
  result=1
  try:
    requirePrivateDisplayDomain(true)
    if uid!=uint32(getuid()) or systemUid==uid or
        not trustedExecutable(compositor,systemUid) or
        not trustedExecutable(serverShim,systemUid):reject()
    validateOuterSocket(outerSocket,uid)
    # SO_PEERCRED translates an ancestor PID outside our namespace to zero.
    # Require that invisibility here, not a local process impersonating the
    # already authenticated host endpoint.
    if outerFd<3 or outerFdRaw(outerFd,outerSocket.cstring,uid,0)==0:reject()
    # The outer compositor path must not exist inside this namespace.
    # The outer supervisor has already removed the only admitted host bind.
    var socketInfo: Stat
    if lstat(outerSocket.cstring,socketInfo)==0 or errno!=ENOENT:reject()
    # Inspect the actual read-only mounted runtime, not a caller path.
    if not trustedExecutable("__INSTALLER_PATH_DIR_OPT__/xwayland/usr/bin/Xwayland",systemUid) or
        not trustedExecutable("__INSTALLER_PATH_DIR_USR_BIN__/xkbcomp",systemUid):reject()
    var configStat: Stat
    if lstat(privateConfig.cstring,configStat)!=0 or not S_ISDIR(configStat.st_mode) or
        uint32(configStat.st_uid)!=systemUid or (configStat.st_mode and Mode(0o022))!=0:reject()
    for member in ["rc.xml","menu.xml","autostart","environment"]:
      var st: Stat
      if lstat((privateConfig & "/" & member).cstring,st)!=0 or not S_ISREG(st.st_mode) or
          uint32(st.st_uid)!=systemUid or st.st_nlink!=1 or
          (st.st_mode and Mode(0o7777))!=Mode(0o644):reject()
    let nestedEnv=compositorEnvironment(outerFd)
    cancel=cancellationFd()
    if cancel<0:reject()
    listener=listenRaw()
    if listener<0:reject()
    nested=spawnOwned(compositorArguments(),nestedEnv,[outerFd],false,isolatedSession=true)
    closeOwned(outerFd)
    let deadline=deadlineAfter(10000)
    let arrived=pollUntil([cancel,nested.monitor,listener],deadline)
    if marked(arrived,0):return 128+max(1,stopSignal(cancel))
    if marked(arrived,1) or not marked(arrived,2):reject()
    connection=acceptRaw(listener,nested.pid)
    if connection<0:reject()
    let received=pollUntil([cancel,nested.monitor,connection],deadline)
    if marked(received,0):return 128+max(1,stopSignal(cancel))
    if marked(received,1) or not marked(received,2):reject()
    var packet=newString(64)
    let n=receiveRaw(connection,addr packet[0],csize_t(packet.len))
    if n<=0 or int(n)>packet.len:reject()
    packet.setLen(int(n))
    let ready=parseReadyPacket(packet)
    if ownedSocketRaw((privateRuntime & "/" & ready.wayland).cstring)==0 or
        ownedSocketRaw(privateXSocket(ready.display).cstring)==0:reject()
    # Acknowledge only after socket validation and retirement of the
    # pathname, while the reporter's authenticated session still exists.
    if remainingMillis(deadline)==0 or pollUntil([cancel,nested.monitor],0)!=0:reject()
    if posix.unlink(readyEndpoint.cstring)!=0:reject()
    if ackRaw(connection,nested.pid)!=0:reject()
    closeOwned(connection)
    closeOwned(listener)
    # No ready endpoint or inherited compositor FD is available to the app.
    if remainingMillis(deadline)==0 or pollUntil([cancel,nested.monitor],0)!=0:reject()
    app=spawnOwned(payload,payloadDisplayEnvironment(environment,ready.wayland,ready.display),
      [],proxyPayload,isolatedSession=true,inheritDirectory=true)
    let finished=pollUntil([cancel,nested.monitor,app.monitor],-1)
    if marked(finished,0):result=128+max(1,stopSignal(cancel))
    elif marked(finished,1):result=1
    elif marked(finished,2):
      result=reapChild(app)
      if result<0:result=1
  except CatchableError:
    stderr.writeLine("private application display failed")
    result=1
  finally:
    closeOwned(outerFd)
    closeOwned(connection)
    closeOwned(listener)
    var cleaned=true
    try:
      # The CONNECT owner retains its existing bounded seven-second cleanup
      # contract. Reserve compositor retirement within the outer eight seconds.
      let deadline=deadlineAfter(if proxyPayload:7800 else:5000)
      let appDeadline=if proxyPayload:deadline-750 else:deadline
      if not retireDisplayChild(app,appDeadline,if proxyPayload:7000 else:1000):cleaned=false
      if not retireDisplayChild(nested,deadline):cleaned=false
    except CatchableError:
      cleaned=false
      discard signalOwnedGroup(app,SIGKILL)
      discard signalOwnedGroup(nested,SIGKILL)
    closeOwned(cancel)
    # The outer pinned PID namespace and private tmpfs retire all surviving
    # descendants and paths even after a crash. Never remove a host path.
    if not cleaned and result==0:result=1

proc privateDisplaySelfTest*():bool =
  if ackSelfTestRaw()==0:return false
  let ready=parseReadyPacket("wayland-7\n:13")
  if ready.wayland!="wayland-7" or ready.display!=":13":return false
  if readyPacket("wayland-65535",":65535")!="wayland-65535\n:65535":return false
  let highest=parseReadyPacket("wayland-65535\n:65535")
  if highest.wayland!="wayland-65535" or highest.display!=":65535":return false
  if not mountPath("/") or not mountPath("/.hidden/..suffix") or
      not covers("/run/user/1000","/run/user/1000/bus") or
      covers("/run/user/1000","/run/user/10001/bus"):return false
  for invalid in ["","relative","//","/tmp/","/tmp//a","/tmp/.","/tmp/..","/tmp/\0","/tmp/\x7f"]:
    if mountPath(invalid):return false
  for bad in ["wayland-0\n:00","../wayland-0\n:0","wayland-0\n:0.1",
      "wayland-0\n:0\nextra","wayland-\n:0","wayland-1\n:999999",
      "wayland-01\n:0","wayland-65536\n:0","wayland-0\n:65536",
      "wayland-0\n:\0","wayland-0\n:","wayland-0:1"]:
    var refused=false
    try:discard parseReadyPacket(bad)
    except ValueError:refused=true
    if not refused:return false
  let source = @["PATH=/usr/bin","XDG_RUNTIME_DIR=/run/user/1000",
    "DISPLAY=:999","WAYLAND_DISPLAY=wayland-0","XAUTHORITY=/foreign",
    "WAYLAND_SOCKET=3","WLR_XWAYLAND=/foreign","XWAYLAND=foreign",
    "_XWAYLAND_GLOBAL_OUTPUT_SCALE=9","GDK_BACKEND=wayland"]
  if payloadDisplayEnvironment(source,"wayland-7",":13") !=
      @["PATH=/usr/bin","XDG_RUNTIME_DIR=/run/user/1000","GDK_BACKEND=wayland",
        "WAYLAND_DISPLAY=" & privateRuntime & "/wayland-7","DISPLAY=:13"]:return false
  let runtime="__INSTALLER_PATH_DIR_RUN_USER__/1000"
  let outer=runtime & "/wayland-1"
  let commonMounts = @["--dir",runtime,"--bind",runtime & "/bus",runtime & "/bus"]
  let normalMounts=commonMounts & @["--bind",outer,outer]
  if privateMountProjection(normalMounts,outer,1000'u32)!=commonMounts:return false
  for bad in [commonMounts,
      normalMounts & @["--bind",outer,outer],
      normalMounts & @["--ro-bind",runtime,runtime],
      normalMounts & @["--bind",runtime & "/wayland-2","/alias"],
      normalMounts & @["--bind","__INSTALLER_PATH_DIR_RUN_USER__/1001/wayland-1","/alias"],
      normalMounts & @["--ro-bind","__INSTALLER_PATH_DIR_PROC__/1/fd","/alias"],
      normalMounts & @["--ro-bind","/foreign",privateConfig],
      normalMounts & @["--ro-bind","/foreign","__INSTALLER_PATH_DIR_ETC__"],
      normalMounts & @["--chmod","0777",privateConfig],
      normalMounts & @["--bind","/alias",privateX11],
      normalMounts & @["--bind",privateRuntime,"/alias"],
      normalMounts & @["--dir",privateRuntime],
      normalMounts & @["--tmpfs","__INSTALLER_PATH_DIR_ETC__"],
      normalMounts & @["--tmpfs","__INSTALLER_PATH_DIR_OPT__"],
      normalMounts & @["--chmod","0700","__INSTALLER_PATH_DIR_OPT__"],
      normalMounts & @["--bind","/tmp/../tmp","/alias"],
      normalMounts & @["--ro-bind","/etc"]]:
    var refused=false
    try:discard privateMountProjection(bad,outer,1000'u32)
    except ValueError:refused=true
    if not refused:return false
  let env=compositorEnvironment(5.cint)
  if "LABWC_UPDATE_ACTIVATION_ENV=0" notin env or "WLR_BACKENDS=wayland" notin env or
      "WAYLAND_SOCKET=5" notin env:return false
  for field in env:
    if field.startsWith("DBUS_") or field.startsWith("LD_") or
        field.startsWith("WAYLAND_DISPLAY="):return false
  if compositorArguments()[^1]!=serverShim & " --report-ready":return false
  true
