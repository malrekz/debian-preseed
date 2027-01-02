## Linux local stream transport. The systemd activation descriptor and peer
## credentials are kernel-derived. No socket path or UID comes from a request.
import std/[monotimes,posix]
import transaction

type
  PollRow* {.bycopy.} = object
    fd*:cint
    events*,revents*:cshort

const
  readable* = 1.cshort
  writable* = 4.cshort
  errorEvents* = 56.cshort

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stddef.h>
#include <stdint.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <unistd.h>

static int ht_socket_admit(int fd,const char *path) {
    int value=0;
    socklen_t len=sizeof value;
    struct sockaddr_un address={0};
    socklen_t size=sizeof address;
    size_t n=strlen(path);
    if (!n || n>=sizeof address.sun_path ||
        getsockopt(fd,SOL_SOCKET,SO_DOMAIN,&value,&len) || value!=AF_UNIX ||
        getsockopt(fd,SOL_SOCKET,SO_TYPE,&value,&len) || value!=SOCK_STREAM ||
        getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&value,&len) || value!=1 ||
        getsockname(fd,(struct sockaddr *)&address,&size) ||
        address.sun_family!=AF_UNIX || size!=offsetof(struct sockaddr_un,sun_path)+n+1 ||
        memcmp(address.sun_path,path,n+1)) return -1;
    int flags=fcntl(fd,F_GETFL);
    return flags<0 || fcntl(fd,F_SETFL,flags|O_NONBLOCK) ||
           fcntl(fd,F_SETFD,FD_CLOEXEC) ? -1:0;
}
static int ht_socket_accept(int listener,uint32_t *uid) {
    int fd=accept4(listener,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
    if (fd<0) return errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR ? -2:-1;
    struct ucred peer={0};
    socklen_t len=sizeof peer;
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) || len!=sizeof peer) {
        close(fd);return -3;
    }
    *uid=peer.uid;
    return fd;
}
static int ht_socket_connect(const char *path) {
    struct sockaddr_un address={0};
    address.sun_family=AF_UNIX;
    size_t n=strlen(path);
    if (!n || n>=sizeof address.sun_path) return -1;
    memcpy(address.sun_path,path,n+1);
    int fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if (fd<0) return -1;
    if (connect(fd,(struct sockaddr *)&address,offsetof(struct sockaddr_un,sun_path)+n+1)) {
        close(fd);return -1; /* No retry of a possibly dispatched request. */
    }
    struct ucred peer={0};
    socklen_t len=sizeof peer;
    if (getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&len) || len!=sizeof peer || peer.uid!=0) {
        close(fd);return -1;
    }
    return fd;
}
static int ht_socket_poll(void *rows,size_t count,int timeout) {
    int rc=poll((struct pollfd *)rows,(nfds_t)count,timeout);
    return rc<0 && errno==EINTR?0:rc;
}
static int ht_socket_recv(int fd,void *buffer,size_t size) {
    ssize_t n=recv(fd,buffer,size,MSG_DONTWAIT);
    if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return -2;
    return (int)n;
}
static int ht_socket_send(int fd,const void *buffer,size_t size) {
    ssize_t n=send(fd,buffer,size,MSG_NOSIGNAL|MSG_DONTWAIT);
    if(n<0 && (errno==EAGAIN || errno==EWOULDBLOCK || errno==EINTR)) return -2;
    return (int)n;
}
static int ht_socket_notify(const char *path,const char *message,size_t n) {
    struct sockaddr_un address={0};
    address.sun_family=AF_UNIX;
    size_t length=strlen(path);
    if (!length || length>=sizeof address.sun_path || (path[0]!='/' && path[0]!='@')) return -1;
    memcpy(address.sun_path,path,length+1);
    socklen_t size=offsetof(struct sockaddr_un,sun_path)+length+1;
    if (path[0]=='@') {address.sun_path[0]=0;size--;}
    int fd=socket(AF_UNIX,SOCK_DGRAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0) return -1;
    ssize_t written=sendto(fd,message,n,MSG_NOSIGNAL,(struct sockaddr *)&address,size);
    close(fd);
    return written==(ssize_t)n?0:-1;
}
""".}
proc socketAdmit(fd:cint; path:cstring):cint {.importc:"ht_socket_admit",nodecl.}
proc acceptRaw(fd:cint; uid:ptr uint32):cint {.importc:"ht_socket_accept",nodecl.}
proc socketConnect(path:cstring):cint {.importc:"ht_socket_connect",nodecl.}
proc pollRaw(rows:pointer; count:csize_t; timeout:cint):cint {.importc:"ht_socket_poll",nodecl.}
proc receiveRaw(fd:cint; data:pointer; size:csize_t):cint {.importc:"ht_socket_recv",nodecl.}
proc transmitRaw(fd:cint; data:pointer; size:csize_t):cint {.importc:"ht_socket_send",nodecl.}
proc notifyRaw(path,message:cstring; size:csize_t):cint {.importc:"ht_socket_notify",nodecl.}

# Keep emitted static C functions private to this translation unit.
# The broker reactor links against ordinary Nim procedures.
proc acceptPeer*(fd:cint; uid:ptr uint32):cint = acceptRaw(fd,uid)
proc receive*(fd:cint; data:pointer; size:csize_t):cint = receiveRaw(fd,data,size)
proc transmit*(fd:cint; data:pointer; size:csize_t):cint = transmitRaw(fd,data,size)

proc nowMillis*():int64 = getMonoTime().ticks div 1_000_000

proc adoptListener*(fd:cint; path:string) =
  if fd<3 or path.len notin 1..107 or '\0' in path or socketAdmit(fd,path.cstring)!=0:
    raise newException(TuningError,"invalid hardware activation socket")

proc connectRoot*(path:string):cint =
  if path.len notin 1..107 or '\0' in path: raise newException(TuningError,"invalid broker path")
  result=socketConnect(path.cstring)
  if result<0: raise newException(TuningError,"broker connection unavailable or not root-owned")

proc pollSockets*(rows:var openArray[PollRow]; timeout:int):int =
  if rows.len==0 or rows.len>128 or timeout notin -1..60000:
    raise newException(TuningError,"invalid socket poll")
  let n=pollRaw(addr rows[0],csize_t(rows.len),cint(timeout))
  if n<0: raise newException(IOError,"local socket poll failed")
  int(n)

proc waitSocket*(fd:cint; events:cshort; expires:int64; cancelFd:cint= -1) =
  while true:
    let left=expires-nowMillis()
    if left<=0: raise newException(IOError,"hardware socket deadline expired")
    var rows=[PollRow(fd:fd,events:events),PollRow(fd:cancelFd,events:readable)]
    discard pollSockets(rows,int(min(left,60000'i64)))
    if rows[1].revents!=0: raise newException(IOError,"hardware socket wait cancelled")
    if (rows[0].revents and (events or errorEvents))!=0: return

proc sendFrame*(fd:cint; data:openArray[byte]; expires:int64; cancelFd:cint= -1) =
  var offset=0
  while offset<data.len:
    waitSocket(fd,writable,expires,cancelFd)
    let n=transmit(fd,unsafeAddr data[offset],csize_t(data.len-offset))
    if n == -2: continue
    if n<=0: raise newException(IOError,"hardware request send failed")
    offset+=int(n)

proc sendFrame*(fd:cint; data:string; expires:int64; cancelFd:cint= -1) =
  if data.len==0: return
  var bytes=newSeq[byte](data.len)
  for i in 0..<data.len: bytes[i]=byte(data[i])
  sendFrame(fd,bytes,expires,cancelFd)

proc readFrame*(fd:cint; maximum:int; expires:int64; cancelFd:cint= -1):string =
  if maximum notin 2..4*1024*1024: raise newException(TuningError,"invalid frame limit")
  var buffer: array[16384, byte]
  var raw=newSeqOfCap[byte](min(maximum,4096))
  while true:
    waitSocket(fd,readable,expires,cancelFd)
    let n=receive(fd,addr buffer[0],csize_t(min(buffer.len,maximum+1-raw.len)))
    if n == -2: continue
    if n<=0: raise newException(IOError,"broker disconnected without complete response")
    let previous=raw.len
    raw.setLen(previous+int(n))
    copyMem(addr raw[previous],addr buffer[0],int(n))
    if raw.len>maximum: raise newException(TuningError,"hardware response exceeds limit")
    var newline= -1
    for i in previous..<raw.len:
      if raw[i]==byte('\n'):
        newline=i
        break
    if newline>=0:
      if newline!=raw.len-1: raise newException(TuningError,"trailing hardware response data")
      result=newString(raw.len)
      for i in 0..<raw.len: result[i]=char(raw[i])
      return

proc notifyService*(path,message:string) =
  if path.len notin 1..107 or '\0' in path or message.len notin 1..1024 or
      '\0' in message or notifyRaw(path.cstring,message.cstring,csize_t(message.len))!=0:
    raise newException(TuningError,"systemd notification failed")
