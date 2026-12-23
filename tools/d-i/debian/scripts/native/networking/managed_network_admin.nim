## Root-only native broker administrative IPC. No workload descriptors,
## caller-supplied paths, arbitrary policy, commands or credentials.
## An operation completes only on an explicit response from the broker.
import std/[json,posix,strutils]
import managed_network_catalog, managed_network_transport, native_deadlines, native_serialization

const
  adminSocket* = runtimeRoot & "/admin.sock"
  maxAdminRequest* = 256
  maxAdminReply* = 65536
  # Each configured lifecycle phase is bounded at 300000 ms. A root
  # reload can verify, retire, prepare and commit before replying.
  maxAdminReloadMs* = 5 * 300000 + 10000

type
  AdminOperation* = enum aoStatus,aoReload,aoRecover,aoEffective,aoDnsStatus
  AdminRequest* = object
    operation*:AdminOperation
    identity*:string
  AdminListener* = object
    fd*:cint
    device*,inode*:uint64

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stddef.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
int installer_native_wait_fd_cancel(int,short,int64_t,const int *,size_t);
static int ma_root(const struct stat *s) {
    return s->st_uid==0&&s->st_gid==0&&!(s->st_mode&0022);
}
static int ma_admin_peer(int fd) {
    struct ucred p={0};socklen_t n=sizeof p;
    return !getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&p,&n)&&n==sizeof p&&
           p.pid>0&&p.uid==0&&p.gid==0;
}
/* The client must authenticate the broker's enforced domain, not merely
 * a process with UID 0. Root administrators may use any client domain. */
static int ma_admin_broker(int fd) {
    char label[256];socklen_t n=sizeof label;
    static const char want[]="app-veth-native (enforce)";
    if(!ma_admin_peer(fd)||getsockopt(fd,SOL_SOCKET,SO_PEERSEC,label,&n))return 0;
    if(n==sizeof want&&label[n-1]==0)--n;
    return n==sizeof want-1&&!memcmp(label,want,n);
}
static int ma_admin_address(const char *parent,const char *path,struct sockaddr_un *a) {
    struct stat s;
    if(!parent||!path||!a||lstat(parent,&s)||!S_ISDIR(s.st_mode)||!ma_root(&s)||
       strlen(path)>=sizeof a->sun_path)return -1;
    memset(a,0,sizeof *a);a->sun_family=AF_UNIX;
    memcpy(a->sun_path,path,strlen(path)+1);
    return 0;
}
static int ma_admin_same(const char *path,uint64_t dev,uint64_t ino) {
    struct stat s;
    return !lstat(path,&s)&&S_ISSOCK(s.st_mode)&&ma_root(&s)&&
      (s.st_mode&07777)==0600&&(uint64_t)s.st_dev==dev&&(uint64_t)s.st_ino==ino;
}
/* Called exclusively under both the fixed broker owner lock and the
 * activation-store lock. Never overwrite an unknown file or a live socket.
 * A disconnected previous listener is not a surviving kernel lease. */
static int ma_admin_clear_dead(const char *parent,const char *path) {
    struct sockaddr_un a;struct stat before;
    if(getuid()||geteuid()||ma_admin_address(parent,path,&a))return -1;
    if(lstat(path,&before))return errno==ENOENT?0:-1;
    if(!ma_admin_same(path,(uint64_t)before.st_dev,(uint64_t)before.st_ino))return -1;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<3){if(fd>=0)close(fd);return -1;}
    int rc=connect(fd,(struct sockaddr *)&a,sizeof a),err=errno;
    close(fd);
    if(rc==0||err!=ECONNREFUSED||
       !ma_admin_same(path,(uint64_t)before.st_dev,(uint64_t)before.st_ino))return -1;
    if(unlink(path))return -1;
    return lstat(path,&before)<0&&errno==ENOENT?0:-1;
}
static int ma_admin_listen(const char *parent,const char *path,uint64_t *dev,uint64_t *ino) {
    if(getuid()||geteuid()||!dev||!ino||*dev||*ino)return -1;
    struct sockaddr_un a;struct stat s;
    if(ma_admin_address(parent,path,&a)||!lstat(path,&s)||errno!=ENOENT)return -1;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<3){if(fd>=0)close(fd);return -1;}
    /* Broker is single threaded. A restrictive umask makes the name
       private from the instant of bind, before chmod/readback/listen. */
    mode_t previous=umask(0177);
    int rc=bind(fd,(struct sockaddr *)&a,sizeof a);
    umask(previous);
    if(rc){close(fd);return -1;}
    if(lstat(path,&s)||!S_ISSOCK(s.st_mode)||!ma_root(&s)||
       (s.st_mode&07777)!=0600){close(fd);return -1;}
    *dev=(uint64_t)s.st_dev;*ino=(uint64_t)s.st_ino;
    if(listen(fd,8)||!ma_admin_same(path,*dev,*ino)){
        if(ma_admin_same(path,*dev,*ino))unlink(path);
        close(fd);return -1;
    }
    return fd;
}
/* The listener FD is pinned by the owner; its published path must still
 * identify the exact socket created under the exclusive owner locks. */
static int ma_admin_listener_current(int fd,const char *path,uint64_t dev,uint64_t ino) {
    struct sockaddr_un a={0};
    socklen_t len=sizeof a,n=sizeof(int);
    int accepting=0,type=0;
    size_t size=strlen(path)+1;
    if(fd<3||!dev||!ino||size>sizeof a.sun_path||
       !ma_admin_same(path,dev,ino)||
       getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&accepting,&n)||
       n!=sizeof accepting||accepting!=1)return 0;
    n=sizeof type;
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n)||n!=sizeof type||
       type!=SOCK_SEQPACKET||getsockname(fd,(struct sockaddr *)&a,&len)||
       len>sizeof a||len<offsetof(struct sockaddr_un,sun_path)+size||
       a.sun_family!=AF_UNIX||memcmp(a.sun_path,path,size))return 0;
    return ma_admin_same(path,dev,ino);
}
static int ma_admin_unlink(const char *path,uint64_t dev,uint64_t ino) {
    if(!dev||!ino||!ma_admin_same(path,dev,ino))return -1;
    return unlink(path);
}
static int ma_admin_accept(int listener) {
    int fd=accept4(listener,NULL,NULL,SOCK_CLOEXEC|SOCK_NONBLOCK);
    if(fd<0)return -1;
    if(fd<3||!ma_admin_peer(fd)){close(fd);return -1;}
    return fd;
}
static int ma_admin_connect(const char *parent,const char *path,int64_t deadline) {
    struct sockaddr_un a;struct stat before;
    if(getuid()||geteuid()||ma_admin_address(parent,path,&a)||lstat(path,&before)||
       !ma_admin_same(path,(uint64_t)before.st_dev,(uint64_t)before.st_ino))return -1;
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<3){if(fd>=0)close(fd);return -1;}
    int rc=connect(fd,(struct sockaddr *)&a,sizeof a);
    if(rc&&errno!=EINPROGRESS)goto fail;
    if(installer_native_wait_fd_cancel(fd,POLLOUT,deadline,NULL,0))goto fail;
    int error=0;socklen_t n=sizeof error;
    if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&n)||n!=sizeof error||error||
       !ma_admin_broker(fd)||!ma_admin_same(path,(uint64_t)before.st_dev,(uint64_t)before.st_ino))goto fail;
    return fd;
fail:close(fd);return -1;
}
/* A peer may send its final SEQPACKET and close immediately. POLLIN
   with POLLHUP is still readable; do not discard that acknowledgement. */
static int ma_admin_read_ready(int fd,int64_t deadline) {
    for(;;){
        struct timespec now;
        if(clock_gettime(CLOCK_MONOTONIC,&now))return -1;
        int64_t remaining=deadline-((int64_t)now.tv_sec*1000+now.tv_nsec/1000000);
        if(remaining<=0)return -1;
        struct pollfd p={.fd=fd,.events=POLLIN};
        int rc=poll(&p,1,remaining>2147483647?2147483647:(int)remaining);
        if(rc<0&&errno==EINTR)continue;
        if(rc<=0||p.revents&(POLLERR|POLLNVAL))return -1;
        return p.revents&POLLIN?0:-1;
    }
}
static int ma_admin_read(int fd,void *buf,size_t cap,int64_t deadline) {
    if(!ma_admin_peer(fd)||!buf||!cap)return -1;
    struct iovec v={buf,cap};struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
    for(;;){
        if(ma_admin_read_ready(fd,deadline))return -1;
        ssize_t n=recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);
        if(n<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK))continue;
        /* No ancillary data accepted, including descriptors. */
        return n>0&&!(m.msg_flags&(MSG_TRUNC|MSG_CTRUNC))?(int)n:-1;
    }
}
static int ma_admin_write(int fd,const void *buf,size_t size,int64_t deadline) {
    if(!ma_admin_peer(fd)||!buf||!size)return -1;
    for(;;){
        if(installer_native_wait_fd_cancel(fd,POLLOUT,deadline,NULL,0))return -1;
        ssize_t n=send(fd,buf,size,MSG_DONTWAIT|MSG_NOSIGNAL);
        if(n<0&&(errno==EINTR||errno==EAGAIN||errno==EWOULDBLOCK))continue;
        return n==(ssize_t)size?0:-1;
    }
}
""".}
proc clearDeadRaw(parent,path:cstring):cint {.importc:"ma_admin_clear_dead",nodecl.}
proc listenRaw(parent,path:cstring; device,inode:ptr uint64):cint {.importc:"ma_admin_listen",nodecl.}
proc listenerCurrentRaw(fd:cint; path:cstring; device,inode:uint64):cint
  {.importc:"ma_admin_listener_current",nodecl.}
proc unlinkRaw(path:cstring; device,inode:uint64):cint {.importc:"ma_admin_unlink",nodecl.}
proc acceptRaw(fd:cint):cint {.importc:"ma_admin_accept",nodecl.}
proc connectRaw(parent,path:cstring; deadline:int64):cint {.importc:"ma_admin_connect",nodecl.}
proc readRaw(fd:cint; data:pointer; cap:csize_t; deadline:int64):cint {.importc:"ma_admin_read",nodecl.}
proc writeRaw(fd:cint; data:pointer; size:csize_t; deadline:int64):cint {.importc:"ma_admin_write",nodecl.}

proc operationName*(operation:AdminOperation):string =
  case operation
  of aoStatus:"status"
  of aoReload:"reload"
  of aoRecover:"recover"
  of aoEffective:"effective"
  of aoDnsStatus:"dns-status"

proc encodeRequest*(request:AdminRequest):string =
  check((if request.operation==aoEffective:validName(request.identity) else:request.identity.len==0),
    "admin","invalid request identity")
  "MN2 " & operationName(request.operation) &
    (if request.operation==aoEffective:" " & request.identity else:"") & "\n"

proc decodeRequest*(raw:string):AdminRequest =
  check(raw.len in 1..maxAdminRequest and raw[^1]=='\n' and '\0' notin raw,
    "admin","invalid request frame")
  let fields=raw[0..^2].split(' ')
  check(fields.len in 2..3 and fields[0]=="MN2","admin","unsupported protocol")
  var found=false
  for operation in AdminOperation:
    if fields[1]==operationName(operation):
      result.operation=operation
      found=true
      break
  check(found,"admin","unknown operation")
  if fields.len==3:result.identity=fields[2]
  check(encodeRequest(result)==raw,"admin","noncanonical request")

proc openAdminListener*():AdminListener =
  ## Only the broker holding its exclusive runtime owner lock calls this.
  ## A stale administrative listener can be removed only under both
  ## exclusive owner locks, after root/mode/inode and disconnected checks.
  ## This never clears workload sockets or activation records.
  check(clearDeadRaw(runtimeRoot.cstring,adminSocket.cstring)==0,
    "admin","live or unqualified previous admin socket")
  result.fd=listenRaw(runtimeRoot.cstring,adminSocket.cstring,addr result.device,addr result.inode)
  check(result.fd>=3,"admin","cannot create exclusive admin socket")

proc verifyAdminListener*(listener:AdminListener):bool =
  listenerCurrentRaw(listener.fd,adminSocket.cstring,listener.device,listener.inode)==1

proc closeAdminListener*(listener:var AdminListener):bool =
  if listener.fd<3:return false
  let fd=listener.fd
  listener.fd= -1
  let removed=unlinkRaw(adminSocket.cstring,listener.device,listener.inode)==0
  let closed=posix.close(fd)==0
  removed and closed

proc acceptAdmin*(listener:AdminListener):cint =
  acceptRaw(listener.fd)

proc readAdminRequest*(fd:cint; deadline:int64):AdminRequest =
  check(remainingMillis(deadline)>0,"admin","request unavailable")
  var raw=newString(maxAdminRequest)
  let count=readRaw(fd,addr raw[0],csize_t(raw.len),deadline)
  check(count>0 and int(count)<=raw.len,"admin","request unavailable")
  raw.setLen(int(count))
  decodeRequest(raw)

proc writeAdminReply*(fd:cint; request:AdminRequest; ok:bool; payload:JsonNode;
                     deadline:int64):bool =
  check(payload!=nil and payload.kind==JObject,"admin","invalid reply payload")
  let raw= $(%*{"schema":2,"operation":operationName(request.operation),"ok":ok,"result":payload})
  check(raw.len in 1..maxAdminReply,"admin","reply exceeds bound")
  if remainingMillis(deadline)<=0:return false
  writeRaw(fd,unsafeAddr raw[0],csize_t(raw.len),deadline)==0

proc requestAdmin*(request:AdminRequest; deadline:int64):JsonNode =
  let raw=encodeRequest(request)
  check(remainingMillis(deadline)>0,"admin","native broker is unavailable")
  let fd=connectRaw(runtimeRoot.cstring,adminSocket.cstring,deadline)
  check(fd>=3,"admin","native broker is unavailable")
  defer:discard posix.close(fd)
  check(writeRaw(fd,unsafeAddr raw[0],csize_t(raw.len),deadline)==0,
    "admin","request delivery uncertain; inspect status before retry")
  var response=newString(maxAdminReply)
  let count=readRaw(fd,addr response[0],csize_t(response.len),deadline)
  check(count>0 and int(count)<=response.len,"admin","outcome unknown; inspect status before retry")
  response.setLen(int(count))
  result=parseManagedJson(response,maxAdminReply)
  shape(result,"admin.reply",["schema","operation","ok","result"])
  check(result["schema"] == %2 and result["operation"] == %operationName(request.operation) and
    result["ok"].kind==JBool and result["result"].kind==JObject,
    "admin","invalid broker acknowledgement")

proc adminProtocolSelfTest*():bool =
  for operation in AdminOperation:
    let request=AdminRequest(operation:operation,identity:(if operation==aoEffective:"canonical-app" else:""))
    if decodeRequest(encodeRequest(request))!=request:return false
  for raw in ["MN1 reload\n","MN2 reload extra\n","MN2 effective ../x\n",
              "MN2 effective\n","MN2 status\nMN2 reload\n","MN2  status\n"]:
    var rejected=false
    try:discard decodeRequest(raw)
    except ValueError:rejected=true
    if not rejected:return false
  true
