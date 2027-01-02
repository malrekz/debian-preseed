# Native Podman lifecycle owner. The shared policy implementation is invoked
# only for bounded lease acquisition; it hands over the authenticated socket.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native Podman lifecycle target".}
import std/[os,posix,strutils,json]
{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/signalfd.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>
static int pv_signal = -1;
static int pv_now_timeout(int64_t deadline) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return 0;
    int64_t left=deadline-(int64_t)t.tv_sec*1000-t.tv_nsec/1000000;
    return left<=0?0:left>17000?17000:(int)left;
}
static int64_t pv_now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int pv_init(void) {
    /* Explicit wait ownership even if the invoking engine ignored CHLD. */
    struct sigaction action={0};
    action.sa_handler=SIG_DFL;
    sigemptyset(&action.sa_mask);
    if(sigaction(SIGCHLD,&action,NULL)) return -1;
    action.sa_handler=SIG_IGN;
    if(sigaction(SIGPIPE,&action,NULL)) return -1;
    sigset_t mask;
    sigemptyset(&mask);
    sigaddset(&mask,SIGTERM);sigaddset(&mask,SIGINT);sigaddset(&mask,SIGHUP);
    if(sigprocmask(SIG_BLOCK,&mask,NULL)) return -1;
    pv_signal=signalfd(-1,&mask,SFD_CLOEXEC|SFD_NONBLOCK);
    return pv_signal;
}
static int pv_validate(int fd,int writing) {
    struct stat s;
    int flags=fcntl(fd,F_GETFL);
    if(fd<3 || flags<0 || fstat(fd,&s) ||
       (!S_ISFIFO(s.st_mode)&&!S_ISSOCK(s.st_mode))) return 0;
    int mode=flags&O_ACCMODE;
    if(mode!=O_RDWR && mode!=(writing?O_WRONLY:O_RDONLY)) return 0;
    return fcntl(fd,F_SETFD,FD_CLOEXEC)==0;
}
static int pv_close_unrelated(int ready,int exiting) {
    unsigned first=(unsigned)ready;
    unsigned second=exiting>=3?(unsigned)exiting:0;
    if(second && second<first) {
        unsigned swap=first;first=second;second=swap;
    }
    if(first>3 && syscall(SYS_close_range,3,first-1,0)) return -1;
    if(second) {
        if(second>first+1 && syscall(SYS_close_range,first+1,second-1,0)) return -1;
        return (int)syscall(SYS_close_range,second+1,~0U,0);
    }
    return (int)syscall(SYS_close_range,first+1,~0U,0);
}
static int pv_namespace(const char *path) {
    return open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
}
/* 0: timeout, 1: watched descriptor, 2: engine exit, 128+n: signal.
 * Shutdown is prioritized over lease readiness on every poll batch. */
static int pv_wait(int exitfd,int watched,int timeout) {
    struct pollfd f[3]={{pv_signal,POLLIN,0},{exitfd,POLLIN,0},{watched,POLLIN,0}};
    int rc;
    int64_t deadline=-1;
    if(timeout>=0) {
        int64_t start=pv_now();
        if(start<0) return -1;
        deadline=start+timeout;
    }
    do {
        rc=poll(f,3,deadline<0?-1:pv_now_timeout(deadline));
        if(rc<0 && errno==EINTR && deadline>=0 && pv_now_timeout(deadline)==0)
            return 0;
    } while(rc<0&&errno==EINTR);
    if(rc<0) return -1;
    if(f[0].revents) {
        struct signalfd_siginfo info;
        ssize_t got;
        do { got=read(pv_signal,&info,sizeof info); } while(got<0 && errno==EINTR);
        if(got!=sizeof info) return -1;
        return 128+(int)info.ssi_signo;
    }
    if(f[1].revents&POLLNVAL || f[2].revents&POLLNVAL) return -1;
    if(f[1].revents) return 2;
    return f[2].revents?1:0;
}
static int pv_ready(int fd) {
    /* SIGPIPE is ignored once during pv_init(). */
    int flags=fcntl(fd,F_GETFL);
    ssize_t n=-1;
    if(flags>=0 && !fcntl(fd,F_SETFL,flags|O_NONBLOCK)) {
        do { n=write(fd,"1",1); } while(n<0 && errno==EINTR);
        if(fcntl(fd,F_SETFL,flags)) n=-1;
    }
    return n==1;
}
static int pv_eof(int fd) {
    char b;
    ssize_t n=recv(fd,&b,1,MSG_DONTWAIT);
    if(n==0) return 1;
    if(n<0&&(errno==EAGAIN||errno==EWOULDBLOCK||errno==EINTR)) return 0;
    return -1; /* Podman has no peer-port update stream. */
}
static int pv_receive(int fd,char *out,size_t cap,int *lease) {
    union { struct cmsghdr align; char bytes[CMSG_SPACE(sizeof(int)*4)]; } control={0};
    struct iovec iov={out,cap};
    struct msghdr m={0};
    m.msg_iov=&iov;m.msg_iovlen=1;
    m.msg_control=control.bytes;m.msg_controllen=sizeof control.bytes;
    ssize_t n;
    do { n=recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC); } while(n<0 && errno==EINTR);
    int got=-1,count=0,invalid=0;
    if(n<0) return -1;
    for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)) {
        if(c->cmsg_level!=SOL_SOCKET||c->cmsg_type!=SCM_RIGHTS||
           c->cmsg_len<CMSG_LEN(0)) { invalid=1;continue; }
        size_t bytes=c->cmsg_len-CMSG_LEN(0);
        if(bytes%sizeof(int)) invalid=1;
        int *fds=(int*)CMSG_DATA(c);
        for(size_t k=0;k<bytes/sizeof(int);k++) {
            if(count++==0) got=fds[k]; else close(fds[k]);
        }
    }
    int type=0,domain=0;socklen_t len=sizeof type,domainlen=sizeof domain;
    if(invalid||count!=1||n<1||(size_t)n>=cap||
       (m.msg_flags&(MSG_TRUNC|MSG_CTRUNC))||
       getsockopt(got,SOL_SOCKET,SO_TYPE,&type,&len)||type!=SOCK_SEQPACKET||
       getsockopt(got,SOL_SOCKET,SO_DOMAIN,&domain,&domainlen)||domain!=AF_UNIX||
       fcntl(got,F_GETFL)<0||pv_eof(got)!=0) {
        if(got>=0)close(got);
        return -1;
    }
    *lease=got;return (int)n;
}
/* The worker is our direct child and remains unreaped until escalation.
 * Use pidfd_send_signal + poll on pidfd when available; never nanosleep. */
static pid_t pv_waitpid_nohang(pid_t pid,int *status) {
    pid_t r;
    do { r=waitpid(pid,status,WNOHANG); } while(r<0 && errno==EINTR);
    return r;
}
static int pv_cleanup_child(pid_t pid,int pidfd) {
    int status;
    pid_t owned=pv_waitpid_nohang(pid,&status);
    if(owned==pid) return 0;
    if(owned!=0) return -1;
    if(pidfd>=0) {
        if(syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,NULL,0U) && errno!=ESRCH) return -1;
        int64_t start=pv_now();
        if(start<0) return pv_waitpid_nohang(pid,&status)==pid?0:-1;
        int64_t deadline=start+2000;
        while(pv_now_timeout(deadline)>0) {
            owned=pv_waitpid_nohang(pid,&status);
            if(owned==pid) return 0;
            if(owned<0) return -1;
            int left=pv_now_timeout(deadline);
            struct pollfd f={pidfd,POLLIN,0};
            int prc=poll(&f,1,left);
            if((prc<0 && errno!=EINTR) || (prc>0 && (f.revents&(POLLERR|POLLNVAL)))) return -1;
        }
        return pv_waitpid_nohang(pid,&status)==pid?0:-1;
    }
    if(kill(pid,SIGKILL) && errno!=ESRCH) return -1;
    do {
        owned=waitpid(pid,&status,0);
    } while(owned<0 && errno==EINTR);
    return owned==pid?0:-1;
}
static int pv_acquire(const char *worker,int ns,int exitfd,
                      char *out,size_t cap,int *lease,int *out_len) {
    int pair[2],status=0,result=-1,got=-1,bytes=-1;
    *out_len=0;
    if(socketpair(AF_UNIX,SOCK_SEQPACKET|SOCK_CLOEXEC,0,pair)) return -1;
    pid_t pid=fork();
    if(pid==0) {
        int n=fcntl(ns,F_DUPFD_CLOEXEC,5),c=fcntl(pair[1],F_DUPFD_CLOEXEC,5);
        if(n<0||c<0||dup2(n,3)<0||dup2(c,4)<0||
           syscall(SYS_close_range,5,~0U,0)) _exit(126);
        struct sigaction dfl={0};
        dfl.sa_handler=SIG_DFL;
        sigemptyset(&dfl.sa_mask);
        if(sigaction(SIGPIPE,&dfl,NULL)) _exit(126);
        sigset_t mask;sigemptyset(&mask);
        if(sigprocmask(SIG_SETMASK,&mask,NULL)) _exit(126);
        execl(worker,worker,(char*)NULL);
        _exit(126);
    }
    close(pair[1]);
    if(pid<0){close(pair[0]);return -1;}
    int pidfd=syscall(SYS_pidfd_open,pid,0);
    int64_t start=pv_now();
    if(pidfd<0 || start<0) goto cleanup;
    int64_t deadline=start+17000;
    result=pv_wait(exitfd,pair[0],pv_now_timeout(deadline));
    if(result!=1) { if(result==0)result=-1;goto cleanup; }
    bytes=pv_receive(pair[0],out,cap,&got);
    if(bytes<0){result=-1;goto cleanup;}
    result=pv_wait(exitfd,pidfd,pv_now_timeout(deadline));
    if(result!=1) { if(result==0)result=-1;goto cleanup; }
    if(pv_waitpid_nohang(pid,&status)!=pid){result=-1;goto cleanup;}
    pid=-1;
    if(!WIFEXITED(status)||WEXITSTATUS(status)!=0){result=-1;goto cleanup;}
    result=pv_wait(exitfd,-1,0);
    if(result!=0)goto cleanup;
    *lease=got;got=-1;
    *out_len=bytes;
    result=0;
cleanup:
    if(pid>=0 && pv_cleanup_child(pid,pidfd)) result=-2;
    if(got>=0)close(got);
    if(pidfd>=0)close(pidfd);
    close(pair[0]);
    return result;
}
""".}
proc initialize():cint {.importc:"pv_init",nodecl.}
proc validFd(fd,writing:cint):cint {.importc:"pv_validate",nodecl.}
proc closeUnrelated(ready,exitfd:cint):cint {.importc:"pv_close_unrelated",nodecl.}
proc openNamespace(path:cstring):cint {.importc:"pv_namespace",nodecl.}
proc waitEvent(exitfd,watched,timeout:cint):cint {.importc:"pv_wait",nodecl.}
proc readyByte(fd:cint):cint {.importc:"pv_ready",nodecl.}
proc eofLease(fd:cint):cint {.importc:"pv_eof",nodecl.}
proc acquire(worker:cstring; ns,exitfd:cint; output:pointer;
             capacity:csize_t; lease,outLen:ptr cint):cint {.importc:"pv_acquire",nodecl.}

const worker="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/app-veth-podman-acquire"
type Options=object
  ready,exitfd:cint
  namespacePath:string

proc invalid() {.noreturn.}=raise newException(ValueError,"invalid Podman network lifecycle arguments")
proc descriptor(value:string):cint =
  if value.len==0 or value.len>10: invalid()
  for c in value:
    if c notin {'0'..'9'}: invalid()
  let number=parseBiggestInt(value)
  if number<3 or number>2147483647: invalid()
  cint(number)

proc parse(args:seq[string]):Options =
  result.ready = -1
  result.exitfd = -1
  var configured,netns,mtuSeen,optionsEnded:bool
  var positional:seq[string]
  var i=0
  while i<args.len:
    let arg=args[i]
    inc i
    if optionsEnded: positional.add(arg);continue
    if arg=="--":optionsEnded=true;continue
    if arg in ["-c","--configure"]:configured=true;continue
    if arg in ["--disable-host-loopback","--enable-sandbox","--enable-seccomp"]:continue
    if not arg.startsWith("-"): positional.add(arg);continue
    let parts=arg.split('=',1)
    var key=parts[0]
    var value=""
    if parts.len==2: value=parts[1]
    elif key.startsWith("-r") and key.len>2 and not key.startsWith("--"):
      value=key[2..^1];key="-r"
    elif key.startsWith("-e") and key.len>2 and not key.startsWith("--"):
      value=key[2..^1];key="-e"
    elif key in ["-r","--ready-fd","-e","--exit-fd","--netns-type","--mtu"] and i<args.len:
      value=args[i];inc i
    else: invalid()
    case key
    of "-r","--ready-fd":
      if result.ready>=0: invalid()
      result.ready=descriptor(value)
    of "-e","--exit-fd":
      if result.exitfd>=0: invalid()
      result.exitfd=descriptor(value)
    of "--netns-type":
      if netns or value!="path": invalid()
      netns=true
    of "--mtu":
      if mtuSeen or value.len notin 1..5: invalid()
      for c in value:
        if c notin {'0'..'9'}: invalid()
      if parseInt(value) notin 576..65535: invalid()
      mtuSeen=true
    else: invalid()
  if not configured or not netns or result.ready<3 or result.ready==result.exitfd or
     positional.len!=2 or positional[1]!="tap0" or
     not positional[0].startsWith("/") or ".." in positional[0].split('/'): invalid()
  result.namespacePath=positional[0]

proc shutdown(event:cint):int =
  if event==2: return 0
  if event>=128: return int(event)
  1

proc validHex64(s:string):bool =
  if s.len!=64: return false
  for c in s:
    if c notin {'0'..'9','a'..'f'}: return false
  true

proc validServiceReceipt(raw:string):bool =
  if raw.len==0 or raw.len>=512: return false
  try:
    let node=parseJson(raw)
    if node.kind!=JObject or node.len!=8: return false
    for key in ["version","generation","policyRevision","topology","dns","dnsPort","dnsMode","interface"]:
      if not node.hasKey(key): return false
    if node["version"].kind!=JString or node["version"].getStr()!="mn2-service-v2": return false
    if node["generation"].kind!=JString or not validHex64(node["generation"].getStr()): return false
    if node["policyRevision"].kind!=JString or not validHex64(node["policyRevision"].getStr()): return false
    if node["topology"].kind!=JString or node["topology"].getStr() notin ["host","direct","private","isolated"]: return false
    if node["dns"].kind!=JString or node["dns"].getStr().len==0: return false
    if node["dnsPort"].kind!=JInt or node["dnsPort"].getInt() notin 0..65535: return false
    if node["dnsMode"].kind!=JString or node["dnsMode"].getStr() notin ["local","private","none"]: return false
    if node["interface"].kind!=JString or node["interface"].getStr()!="tap0": return false
    true
  except CatchableError:
    false

proc lifecycle(options:Options):int =
  var r=options.ready
  let e=options.exitfd
  var n = -1.cint
  var lease = -1.cint
  defer:
    for fd in [lease,n,r,e]:
      if fd>=0: discard posix.close(fd)
  if validFd(r,1)==0 or (e>=0 and validFd(e,0)==0): invalid()
  if closeUnrelated(r,e)!=0: invalid()
  let signals=initialize()
  if signals<0: invalid()
  defer: discard posix.close(signals)
  n=openNamespace(options.namespacePath.cstring)
  if n<0: invalid()
  let event=waitEvent(e,-1,0)
  if event!=0: return shutdown(event)
  var reply:array[512,char]
  var length:cint = 0
  let rc=acquire(worker.cstring,n,e,addr reply[0],512,addr lease,addr length)
  if rc==2 or rc>=128: return shutdown(rc)
  if rc == -2:
    stderr.writeLine("app-veth-podman: acquisition child cleanup uncertain")
    return 1
  if rc!=0 or length<=0 or length>=512: return 1
  var value=newString(int(length))
  copyMem(addr value[0],addr reply[0],int(length))
  if not validServiceReceipt(value):
    discard posix.close(lease);lease = -1
    return 1
  let pending=waitEvent(e,-1,0)
  if pending!=0: return shutdown(pending)
  if eofLease(lease)!=0 or readyByte(r)==0: return 1
  discard posix.close(r);r = -1
  # Broker EOF is terminal: fence and terminate owner without a retry loop.
  while true:
    let wake=waitEvent(e,lease,-1)
    if wake!=1: return shutdown(wake)
    let state=eofLease(lease)
    if state<0: return 1
    if state==1:
      stderr.writeLine("app-veth-podman: broker lease ended")
      return 1

proc selfTest():int =
  let opts=parse(@["-c","-r","3","-e=4096","--netns-type=path","--mtu","1500","/fixture/netns","tap0"])
  if opts.ready!=3 or opts.exitfd!=4096 or opts.namespacePath!="/fixture/netns":return 1
  for bad in [@["-c","-r","2","--netns-type=path","/x","tap0"],
              @["-c","-r","3","-e","3","--netns-type=path","/x","tap0"],
              @["-c","-r","3","--enable-ipv6","--netns-type=path","/x","tap0"],
              @["-c","-r","3","--netns-type=path","/x/../y","tap0"]]:
    var rejected=false
    try:discard parse(bad)
    except ValueError:rejected=true
    if not rejected:return 1
  0

try:
  let args=commandLineParams()
  if args == @["--help"]:
    echo "managed kernel network: -c -r FD [-e FD] --netns-type=path --disable-host-loopback --mtu --enable-sandbox --enable-seccomp PATH tap0"
    quit(0)
  if args == @["--version"]:
    echo "app-veth-podman version 1.0.0"
    quit(0)
  if args == @["--installer-self-test"]:quit(selfTest())
  quit(lifecycle(parse(args)))
except CatchableError:
  stderr.writeLine("app-veth-podman: invalid arguments or lifecycle failure")
  quit(1)
