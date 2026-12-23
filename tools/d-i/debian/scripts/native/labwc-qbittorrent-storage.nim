## Dedicated torrent storage and single-instance admission. No mount or
## network-lease authority. The outer lifecycle owner receives an admitted
## lock descriptor and keeps it until the sandbox has been retired.
import std/[os, strutils]
from std/unicode import validateUtf8
import native_session_account, native_trusted_paths

const
  runRoot = "__INSTALLER_PATH_DIR_RUN__"
  defaultsPath = "__INSTALLER_PATH_DIR_ETC__/labwc/desktop.conf"
  policyPath = "__INSTALLER_PATH_DIR_ETC__/qbittorrent/qBittorrent.conf.d/10-security.conf"
  systemAnchor = "__INSTALLER_PATH_DIR_USR__"
  maxConfig = 1024 * 1024

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <glib.h>
#include <linux/openat2.h>
#include <linux/fs.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/random.h>
#include <poll.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int qb_open(int dir,const char *path,int flags,uint64_t resolve) {
    struct open_how how={.flags=(uint64_t)(flags|O_CLOEXEC),
                         .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|resolve};
    return (int)syscall(SYS_openat2,dir,path,&how,sizeof how);
}
static int qb_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino;
}
static int qb_unchanged(const struct stat *a,const struct stat *b) {
    return qb_same(a,b) && a->st_size==b->st_size &&
           a->st_ctim.tv_sec==b->st_ctim.tv_sec && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec &&
           a->st_mtim.tv_sec==b->st_mtim.tv_sec && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec;
}
static int qb_storage(const char *root,const char *runtime) {
    int fd=qb_open(AT_FDCWD,root,O_RDONLY|O_DIRECTORY,0);
    int base=qb_open(AT_FDCWD,runtime,O_RDONLY|O_DIRECTORY,0);
    struct stat a,b;
    int ok=fd>=0 && base>=0 && !fstat(fd,&a) && !fstat(base,&b) &&
           a.st_dev!=b.st_dev && !faccessat(fd,".",R_OK|W_OK|X_OK,AT_EACCESS);
    if(base>=0)close(base);
    if(!ok){if(fd>=0)close(fd);return -1;}
    return fd;
}
static int qb_dir(int parent,const char *name,mode_t mode) {
    if(mkdirat(parent,name,mode) && errno!=EEXIST)return -1;
    int fd=qb_open(parent,name,O_RDONLY|O_DIRECTORY,RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    struct stat st,entry;
    if(fd<0)return -1;
    if(fstat(fd,&st) || st.st_uid!=getuid() ||
       fstatat(parent,name,&entry,AT_SYMLINK_NOFOLLOW) || !qb_same(&st,&entry) ||
       fchmod(fd,mode)) {close(fd);return -1;}
    return fd;
}
static int qb_prepare(int root) {
    const char *names[]={"active","completed","torrents-active","torrents-completed"};
    for(size_t i=0;i<sizeof names/sizeof names[0];i++){
        int fd=qb_dir(root,names[i],0750);
        if(fd<0)return -1;
        close(fd);
    }
    int profile=qb_dir(root,".qbittorrent-profile",0700);
    if(profile<0)return -1;
    int imports=qb_dir(profile,"imports",0700);
    close(profile);
    if(imports<0)return -1;
    close(imports);
    return 0;
}
static int qb_write(int fd,const void *data,size_t size) {
    const unsigned char *p=data;
    while(size){
        ssize_t n=write(fd,p,size);
        if(n<0 && errno==EINTR)continue;
        if(n<=0)return -1;
        p+=n;size-=(size_t)n;
    }
    return 0;
}
static int qb_temp(int dir,char *name,size_t cap) {
    uint64_t random;
    ssize_t n;
    do{n=getrandom(&random,sizeof random,0);}while(n<0&&errno==EINTR);
    if(n!=(ssize_t)sizeof random)return -1;
    int len=snprintf(name,cap,".labwc-torrent-%016llx.tmp",(unsigned long long)random);
    if(len<0||(size_t)len>=cap)return -1;
    return openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
}
static int qb_destination(int dir,const char *name,struct stat *st) {
    if(fstatat(dir,name,st,AT_SYMLINK_NOFOLLOW))return errno==ENOENT?0:-1;
    return S_ISREG(st->st_mode)&&st->st_uid==getuid()&&st->st_nlink==1?1:-1;
}
static int qb_publish(int dir,int fd,const char *tmp,const char *name) {
    struct stat st,entry,old,current;
    if(fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||st.st_nlink!=1||
       fchmod(fd,0600)||fsync(fd)||
       fstatat(dir,tmp,&entry,AT_SYMLINK_NOFOLLOW)||!qb_same(&st,&entry))return -1;
    int present=qb_destination(dir,name,&old);
    if(present<0)return -1;
    if(!present){
        if(syscall(SYS_renameat2,dir,tmp,dir,name,RENAME_NOREPLACE))return -1;
    }else{
        if(qb_destination(dir,name,&current)!=1||!qb_unchanged(&old,&current)||
           renameat(dir,tmp,dir,name))return -1;
    }
    return fsync(dir);
}
static void qb_discard(int dir,int fd,const char *tmp) {
    struct stat st,entry;
    if(fd>=0){
        if(!fstat(fd,&st)&&!fstatat(dir,tmp,&entry,AT_SYMLINK_NOFOLLOW)&&
           qb_same(&st,&entry))unlinkat(dir,tmp,0);
        close(fd);
    }
}
static int qb_config(int root,const char *data,size_t size) {
    int profile=qb_dir(root,".qbittorrent-profile",0700);
    if(profile<0)return -1;
    int config=qb_dir(profile,".config",0700);
    close(profile);
    if(config<0)return -1;
    int dest=qb_dir(config,"qBittorrent",0700);
    close(config);
    if(dest<0)return -1;
    char tmp[64];
    int fd=qb_temp(dest,tmp,sizeof tmp),rc=-1;
    if(fd>=0&&!qb_write(fd,data,size))rc=qb_publish(dest,fd,tmp,"qBittorrent.conf");
    qb_discard(dest,fd,tmp);
    close(dest);
    return rc;
}
static int qb_cancelled(int fd) {
    if(fd<0)return 0;
    struct pollfd p={.fd=fd,.events=POLLIN};
    int n;
    do{n=poll(&p,1,0);}while(n<0&&errno==EINTR);
    return n!=0;
}
static int qb_import(int root,const char *source,char *out,int cancel) {
    const size_t limit=16U*1024U*1024U;
    int src=-1,again=-1,profile=-1,dir=-1,fd=-1,rc=-1;
    struct stat before,after,entry;
    GChecksum *sum=NULL;
    char tmp[64],name[73],buf[65536];
    size_t used=0;
    if(qb_cancelled(cancel))goto done;
    src=qb_open(AT_FDCWD,source,O_RDONLY|O_NONBLOCK,0);
    if(src<0||fstat(src,&before)||!S_ISREG(before.st_mode)||before.st_size<=0||
       (uint64_t)before.st_size>limit)goto done;
    profile=qb_dir(root,".qbittorrent-profile",0700);
    if(profile<0)goto done;
    dir=qb_dir(profile,"imports",0700);
    if(dir<0)goto done;
    fd=qb_temp(dir,tmp,sizeof tmp);
    if(fd<0)goto done;
    sum=g_checksum_new(G_CHECKSUM_SHA256);
    if(!sum)goto done;
    for(;;){
        if(qb_cancelled(cancel))goto done;
        ssize_t n=read(src,buf,sizeof buf);
        if(n<0&&errno==EINTR)continue;
        if(n<0)goto done;
        if(!n)break;
        if((size_t)n>limit-used||qb_write(fd,buf,(size_t)n))goto done;
        used+=(size_t)n;
        g_checksum_update(sum,(const guchar*)buf,n);
    }
    again=qb_open(AT_FDCWD,source,O_PATH,0);
    if(used!=(size_t)before.st_size||fstat(src,&after)||again<0||
       fstat(again,&entry)||!qb_unchanged(&before,&after)||!qb_unchanged(&after,&entry))goto done;
    const char *hex=g_checksum_get_string(sum);
    if(!hex||strlen(hex)!=64)goto done;
    memcpy(name,hex,64);
    memcpy(name+64,".torrent",9);
    if(qb_cancelled(cancel)||qb_publish(dir,fd,tmp,name))goto done;
    memcpy(out,name,73);
    rc=0;
done:
    if(sum)g_checksum_free(sum);
    if(fd>=0)qb_discard(dir,fd,tmp);
    if(dir>=0)close(dir);
    if(profile>=0)close(profile);
    if(again>=0)close(again);
    if(src>=0)close(src);
    return rc;
}
/* Startup transaction on the pinned storage root. Only the lifecycle
 * owner receives the lock; Bubblewrap never inherits it. */
#include <arpa/inet.h>
#include <sys/file.h>
#include <sys/socket.h>
#include <sys/un.h>
#include <time.h>
#include <limits.h>

static int64_t qb_now(void) {
    struct timespec ts;
    if(clock_gettime(CLOCK_MONOTONIC,&ts))return -1;
    return (int64_t)ts.tv_sec*1000+ts.tv_nsec/1000000;
}
static int qb_wait(int fd,short events,int cancel,int64_t deadline) {
    for(;;){
        int64_t now=qb_now();
        if(now<0||now>=deadline)return 0;
        int64_t remaining=deadline-now;
        struct pollfd p[2]={{.fd=fd,.events=events},{.fd=cancel,.events=POLLIN}};
        int n=poll(p,2,remaining>INT_MAX?INT_MAX:(int)remaining);
        if(n<0&&errno==EINTR)continue;
        if(n<0||p[1].revents)return -1;
        if(!n)return 0;
        if(p[0].revents&(events|POLLERR|POLLHUP))return 1;
        return -1;
    }
}
/* Return 0 for an absent/refused endpoint, 1 for an acknowledged request,
 * and -1 for ambiguous or unsafe state. Never retry a partially sent IPC. */
static int qb_forward(int profile,const char *path,const char *message,size_t size,
                      int probe,int cancel,int64_t deadline) {
    struct stat before,after,config_st;
    int config=qb_open(profile,".config/qBittorrent",O_RDONLY|O_DIRECTORY,
                       RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    if(config<0)return errno==ENOENT?0:-1;
    int fd=-1,rc=-1;
    if(fstat(config,&config_st)||config_st.st_uid!=getuid()||
       (config_st.st_mode&0022))goto out;
    if(fstatat(config,"ipc-socket",&before,AT_SYMLINK_NOFOLLOW)){
        if(errno==ENOENT)rc=0;
        goto out;
    }
    if(!S_ISSOCK(before.st_mode)||before.st_uid!=getuid()||before.st_nlink!=1)goto out;
    struct sockaddr_un addr={.sun_family=AF_UNIX};
    if(strlen(path)>=sizeof addr.sun_path)goto out;
    memcpy(addr.sun_path,path,strlen(path)+1);
    fd=socket(AF_UNIX,SOCK_STREAM|SOCK_CLOEXEC|SOCK_NONBLOCK,0);
    if(fd<0)goto out;
    if(connect(fd,(struct sockaddr*)&addr,sizeof addr)){
        if(errno==ENOENT||errno==ECONNREFUSED){rc=0;goto out;}
        if(errno!=EINPROGRESS&&errno!=EAGAIN)goto out;
        if(qb_wait(fd,POLLOUT,cancel,deadline)!=1)goto out;
        int error=0;socklen_t len=sizeof error;
        if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&len))goto out;
        if(error==ENOENT||error==ECONNREFUSED){rc=0;goto out;}
        if(error)goto out;
    }
    struct ucred peer;socklen_t plen=sizeof peer;
    if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&plen)||peer.uid!=getuid()||peer.pid<=1||
       fstatat(config,"ipc-socket",&after,AT_SYMLINK_NOFOLLOW)||!qb_same(&before,&after)||
       lstat(path,&after)||!qb_same(&before,&after))goto out;
    if(probe){rc=1;goto out;}
    uint32_t length=htonl((uint32_t)size);
    const char *parts[]={(const char*)&length,message};
    size_t sizes[]={sizeof length,size};
    for(unsigned i=0;i<2;i++){
        size_t used=0;
        while(used<sizes[i]){
            if(qb_wait(fd,POLLOUT,cancel,deadline)!=1)goto out;
            ssize_t n=send(fd,parts[i]+used,sizes[i]-used,MSG_NOSIGNAL);
            if(n<0&&(errno==EINTR||errno==EAGAIN))continue;
            if(n<=0)goto out;
            used+=(size_t)n;
        }
    }
    char ack[3];size_t used=0;
    while(used<sizeof ack){
        if(qb_wait(fd,POLLIN,cancel,deadline)!=1)goto out;
        ssize_t n=recv(fd,ack+used,sizeof ack-used,0);
        if(n<0&&(errno==EINTR||errno==EAGAIN))continue;
        if(n<=0)goto out;
        used+=(size_t)n;
    }
    if(!memcmp(ack,"ack",3))rc=1;
out:
    if(fd>=0)close(fd);
    close(config);
    return rc;
}
/* fd >= 3: new owner; -2: existing instance acknowledged; -1: refuse.
 * The common supervisor retains the fd, never transfers it to Bubblewrap. */
static int qb_lock(int base,const char *ipc,const char *message,
                   size_t size,int online,int cancel) {
    if(base<3||size>65535||cancel<3)return -1;
    int profile=-1,fd=-1,result=-1;
    struct stat st,entry;
    profile=qb_open(base,".qbittorrent-profile",O_RDONLY|O_DIRECTORY,
                    RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    if(profile<0||fstat(profile,&st)||st.st_uid!=getuid()||(st.st_mode&07777)!=0700)goto done;
    fd=openat(profile,".launcher.lock",O_RDWR|O_CREAT|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<3||fstat(fd,&st)||!S_ISREG(st.st_mode)||st.st_uid!=getuid()||
       st.st_nlink!=1||(st.st_mode&07777)!=0600)goto done;
    int64_t now=qb_now();if(now<0)goto done;
    int64_t deadline=now+30000;
    for(;;){
        struct pollfd stop={.fd=cancel,.events=POLLIN};
        if(poll(&stop,1,0)!=0)goto done;
        if(fstatat(profile,".launcher.lock",&entry,AT_SYMLINK_NOFOLLOW)||!qb_same(&st,&entry))goto done;
        if(!flock(fd,LOCK_EX|LOCK_NB)){
            now=qb_now();if(now<0||now>=deadline)goto done;
            /* An active IPC server without its owning lock is ambiguous. */
            if(qb_forward(profile,ipc,"",0,1,cancel,now+5000<deadline?now+5000:deadline)!=0)goto done;
            result=fd;fd=-1;goto done;
        }
        if(errno!=EWOULDBLOCK&&errno!=EAGAIN)goto done;
        if(!online)goto done;
        now=qb_now();if(now<0||now>=deadline)goto done;
        int forwarded=qb_forward(profile,ipc,message,size,0,cancel,now+5000<deadline?now+5000:deadline);
        if(forwarded<0)goto done;
        if(forwarded){result=-2;goto done;}
        now=qb_now();if(now<0||now>=deadline)goto done;
        if(qb_wait(-1,0,cancel,now+100<deadline?now+100:deadline)!=0)goto done;
    }
done:
    if(fd>=0)close(fd);
    if(profile>=0)close(profile);
    return result;
}
/* The channel is an inherited, connected private seqpacket endpoint created
 * by the parent. SO_PEERCRED authenticates its creator, not an argv PID. */
static int qb_channel(int fd) {
    int type=0;socklen_t len=sizeof type;
    struct ucred peer;socklen_t plen=sizeof peer;
    struct sockaddr_un local,remote;
    socklen_t llen=sizeof local,rlen=sizeof remote;
    if(fd<3||getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&len)||type!=SOCK_SEQPACKET||
       getsockname(fd,(struct sockaddr*)&local,&llen)||local.sun_family!=AF_UNIX||
       getpeername(fd,(struct sockaddr*)&remote,&rlen)||remote.sun_family!=AF_UNIX||
       getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&plen)||peer.uid!=getuid()||
       peer.pid!=getppid()||peer.pid<=1)return -1;
    int flags=fcntl(fd,F_GETFD);
    if(flags<0||fcntl(fd,F_SETFD,flags|FD_CLOEXEC))return -1;
    return 0;
}
static int qb_still_current(int base,const char *root,const char *runtime,int lock) {
    int current=qb_storage(root,runtime),profile=-1,rc=-1;
    struct stat a,b;
    if(current<0||fstat(base,&a)||fstat(current,&b)||!qb_same(&a,&b))goto out;
    if(lock>=3){
        profile=qb_open(current,".qbittorrent-profile",O_RDONLY|O_DIRECTORY,
                        RESOLVE_BENEATH|RESOLVE_NO_XDEV);
        if(profile<0||fstat(lock,&a)||fstatat(profile,".launcher.lock",&b,AT_SYMLINK_NOFOLLOW)||
           !qb_same(&a,&b)||!S_ISREG(b.st_mode)||b.st_uid!=getuid()||b.st_nlink!=1||
           (b.st_mode&07777)!=0600)goto out;
    }
    rc=0;
out:
    if(profile>=0)close(profile);
    if(current>=0)close(current);
    return rc;
}
/* Prove the transferred descriptor owns the exclusive flock, rather
 * than accepting an inode match to a file another instance locked. */
static int qb_exclusive_current(int base,int lock) {
    int profile=-1,independent=-1,rc=-1;
    struct stat a,b;
    if(base<3||lock<3||fstat(lock,&a)||!S_ISREG(a.st_mode)||a.st_uid!=getuid()||
       a.st_nlink!=1||(a.st_mode&07777)!=0600)goto done;
    profile=qb_open(base,".qbittorrent-profile",O_RDONLY|O_DIRECTORY,
                    RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    if(profile<0)goto done;
    independent=qb_open(profile,".launcher.lock",O_RDWR|O_NONBLOCK,
                         RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    if(independent<3||fstat(independent,&b)||!qb_same(&a,&b))goto done;
    /* An independent OFD must be excluded. Acquiring it would prove
     * that no exclusive lock was retained by the actual owner. */
    if(!flock(independent,LOCK_EX|LOCK_NB))goto done;
    if(errno!=EWOULDBLOCK&&errno!=EAGAIN)goto done;
    if(flock(lock,LOCK_EX|LOCK_NB))goto done;
    if(fstatat(profile,".launcher.lock",&b,AT_SYMLINK_NOFOLLOW)||!qb_same(&a,&b))goto done;
    rc=0;
done:
    if(independent>=0)close(independent);
    if(profile>=0)close(profile);
    return rc;
}
/* Exactly one message. SCM_RIGHTS transfers the locked open file
 * description; the parent's receipt preserves flock across this exit. */
static int qb_handoff(int fd,int lock,const char *data,size_t size) {
    if(size==0||size>65568||qb_channel(fd))return -1;
    struct iovec iov={.iov_base=(void*)data,.iov_len=size};
    union { struct cmsghdr align; unsigned char data[CMSG_SPACE(sizeof(int))]; } control;
    struct msghdr msg={.msg_iov=&iov,.msg_iovlen=1};
    if(lock>=3){
        memset(&control,0,sizeof control);
        msg.msg_control=control.data;msg.msg_controllen=sizeof control.data;
        struct cmsghdr *cmsg=CMSG_FIRSTHDR(&msg);
        cmsg->cmsg_level=SOL_SOCKET;cmsg->cmsg_type=SCM_RIGHTS;
        cmsg->cmsg_len=CMSG_LEN(sizeof(int));
        memcpy(CMSG_DATA(cmsg),&lock,sizeof lock);
    }
    ssize_t n;
    do{n=sendmsg(fd,&msg,MSG_NOSIGNAL|MSG_DONTWAIT);}while(n<0&&errno==EINTR);
    return n==(ssize_t)size?0:-1;
}
static int qb_http_uri(const char *data) {
    GError *error=NULL;
    GUri *uri=g_uri_parse(data,G_URI_FLAGS_NONE,&error);
    if(!uri){if(error)g_error_free(error);return 0;}
    const char *scheme=g_uri_get_scheme(uri),*host=g_uri_get_host(uri);
    int ok=scheme&&host&&*host&&(!g_ascii_strcasecmp(scheme,"http")||
                              !g_ascii_strcasecmp(scheme,"https"));
    g_uri_unref(uri);
    if(error)g_error_free(error);
    return ok;
}
""".}
proc storageRaw(root, runtime: cstring): cint {.importc: "qb_storage", nodecl.}
proc prepareRaw(root: cint): cint {.importc: "qb_prepare", nodecl.}
proc configRaw(root: cint; data: pointer; size: csize_t): cint {.importc: "qb_config", nodecl.}
proc importRaw(root: cint; path, output: cstring; cancel:cint): cint {.importc: "qb_import", nodecl.}
proc lockRaw(base:cint; ipc,message:cstring; size:csize_t; online,cancel:cint):cint
  {.importc:"qb_lock",nodecl.}
proc channelRaw(fd:cint):cint {.importc:"qb_channel",nodecl.}
proc currentRaw(base:cint; root,runtime:cstring; lock:cint):cint {.importc:"qb_still_current",nodecl.}
proc exclusiveRaw(base,lock:cint):cint {.importc:"qb_exclusive_current",nodecl.}
proc handoffRaw(fd,lock:cint; data:cstring; size:csize_t):cint {.importc:"qb_handoff",nodecl.}
proc httpUriRaw(data:cstring):cint {.importc:"qb_http_uri",nodecl.}
proc closeRaw(fd: cint): cint {.importc: "close", header: "<unistd.h>".}

proc reject() {.noreturn.} =
  raise newException(ValueError,"torrent storage admission failed")

const
  maxLaunchArguments = 64
  maxLaunchArgument = 8192
  maxLaunchBytes = 65535
  launchProtocol = "torrent-launch-v1"
  sandboxImports = "__INSTALLER_PATH_DIR_HOME__/user/imports/"

proc acquireTorrentLock(base:cint; root:string; arguments:seq[string]; online:bool; cancel:cint):cint =
  for argument in arguments:
    if '|' in argument or '\0' in argument:reject()
  let message=arguments.join("|")
  if message.len>maxLaunchBytes:reject()
  let ipc=root & "/.qbittorrent-profile/.config/qBittorrent/ipc-socket"
  result=lockRaw(base,ipc.cstring,message.cstring,csize_t(message.len),
    (if online:1.cint else:0.cint),cancel)
  if result != -2 and result<3:reject()

proc admitRoot*(data, user, root, runtime: string) =
  if user.len notin 1..128 or user[0] notin {'a'..'z','_'}: reject()
  for ch in user:
    if ch notin {'a'..'z','0'..'9','_','-'}: reject()
  if root != runtime & "/media/" & user & "/bittorrent": reject()
  var seenUser,seenRoot=false
  for line in data.splitLines():
    let value=line.strip()
    let equal=value.find('=')
    if equal<=0:continue
    let key=value[0..<equal].strip()
    if key notin ["LABWC_QBITTORRENT_USER","LABWC_QBITTORRENT_ROOT"]:continue
    let expected=if key=="LABWC_QBITTORRENT_USER":user else:root
    let field=value[equal+1..^1].strip()
    if field notin [expected,"'" & expected & "'","\"" & expected & "\""]:reject()
    if key=="LABWC_QBITTORRENT_USER":
      if seenUser:reject()
      seenUser=true
    else:
      if seenRoot:reject()
      seenRoot=true
  if not seenUser or not seenRoot:reject()

proc validImport(path: string): bool =
  if path.len notin 1..8192 or path[0]!='/' or not path.toLowerAscii().endsWith(".torrent"):return false
  for ch in path:
    if ch in {'\0','\n','\r'}:return false
  for part in path.split('/'):
    if part=="..":return false
  true

proc hexDigit(ch:char):int =
  case ch
  of '0'..'9':ord(ch)-ord('0')
  of 'a'..'f':ord(ch)-ord('a')+10
  of 'A'..'F':ord(ch)-ord('A')+10
  else: -1

proc localTorrentPath(argument:string):string =
  if argument.startsWith("/"):
    result=argument
  elif argument.startsWith("file:"):
    var path=argument[5..^1]
    if path.startsWith("//localhost/"):path=path[11..^1]
    elif path.startsWith("///"):path=path[2..^1]
    elif path.startsWith("//"):reject()
    if '?' in path or '#' in path:reject()
    var i=0
    while i<path.len:
      if path[i]=='%':
        if i+2>=path.len:reject()
        let hi=hexDigit(path[i+1])
        let lo=hexDigit(path[i+2])
        if hi<0 or lo<0:reject()
        result.add(char(hi*16+lo))
        inc i,3
      else:
        result.add(path[i])
        inc i
    if result.len==0:reject()
  else:return ""
  if not validImport(result) or validateUtf8(result) != -1:reject()
  for ch in result:
    if ord(ch)<32 or ord(ch)==127:reject()

proc validateLaunchArguments(arguments:openArray[string]):seq[string] =
  if arguments.len>maxLaunchArguments:reject()
  var total=0
  for value in arguments:
    if value.len notin 1..maxLaunchArgument or validateUtf8(value) != -1:reject()
    for ch in value:
      if ord(ch)<32 or ord(ch)==127 or ch=='|':reject()
    total+=value.len+1
    if total>maxLaunchBytes:reject()
    let path=localTorrentPath(value)
    if path.len>0:result.add(path)
    elif value.startsWith("magnet:?") or httpUriRaw(value.cstring)==1:result.add("")
    else:reject()

proc nativeTorrentProfile*(raw:string):string =
  ## The native broker owns transport and address selection. This projection
  ## preserves the trusted application settings while eliminating explicit
  ## HTTP/SOCKS endpoints and the obsolete install-time IPv4/interface pin.
  if raw.len notin 1..maxConfig or raw.strip().len==0 or validateUtf8(raw) != -1 or
      '\0' in raw or ("\x5f\x5f" & "INSTALLER_") in raw:reject()
  const rewrites = [
    ("[BitTorrent]","Session\\Interface",""),
    ("[BitTorrent]","Session\\InterfaceName",""),
    ("[BitTorrent]","Session\\InterfaceAddress",""),
    ("[BitTorrent]","Session\\ProxyPeerConnections","false"),
    ("[Network]","PortForwardingEnabled","false"),
    ("[Network]","Proxy\\Type","0"),
    ("[Network]","Proxy\\IP",""),
    ("[Network]","Proxy\\Port","0"),
    ("[Network]","Proxy\\AuthEnabled","false"),
    ("[Network]","Proxy\\HostnameLookupEnabled","false"),
    ("[Network]","Proxy\\Profiles\\BitTorrent","false"),
    ("[Network]","Proxy\\Profiles\\RSS","false"),
    ("[Network]","Proxy\\Profiles\\Misc","false")]
  var seen:set[0..12]
  var section:string
  var first=0
  while first<raw.len:
    let newline=raw.find('\n',first)
    let ending=if newline<0:raw.len else:newline+1
    let line=raw[first..<ending]
    let clean=line.strip()
    if clean.startsWith("[") and clean.endsWith("]"):section=clean
    let equal=line.find('=')
    var rewritten=false
    if equal>=0 and not clean.startsWith("#") and not clean.startsWith(";"):
      let key=line[0..<equal].strip()
      for i,row in rewrites:
        if section==row[0] and key==row[1]:
          if i in seen:reject()
          seen.incl(i)
          result.add(key & "=" & row[2] & "\n")
          rewritten=true
          break
      if section=="[Network]" and key.startsWith("Proxy\\") and not rewritten:reject()
    if not rewritten:result.add(line)
    first=ending
  if seen.card!=rewrites.len:reject()

proc prepareLaunch*(root:string; raw:seq[string]; online:bool; channel:cint;
                    runtime=runRoot; nativePolicy="") =
  if nativePolicy.len>0 and online:reject()
  if channelRaw(channel)!=0:reject()
  let sources=validateLaunchArguments(raw)
  let base=storageRaw(root.cstring,runtime.cstring)
  if base<3:reject()
  defer:discard closeRaw(base)
  if prepareRaw(base)!=0:reject()
  var prepared=raw
  for i,path in sources:
    if path.len==0:continue
    var output=newString(73)
    if importRaw(base,path.cstring,output.cstring,channel)!=0:reject()
    output.setLen(72)
    prepared[i]=sandboxImports & output
  var responseSize=0
  for value in prepared:responseSize+=value.len+1
  if responseSize>maxLaunchBytes:reject()
  let lock=acquireTorrentLock(base,root,prepared,online,channel)
  defer:
    if lock>=3:discard closeRaw(lock)
  if currentRaw(base,root.cstring,runtime.cstring,lock)!=0:reject()
  if nativePolicy.len>0:
    # A native launch may not forward to an unauthenticated old instance.
    # Publish only under the exact locked OFD that will be transferred.
    if lock<3 or exclusiveRaw(base,lock)!=0:reject()
    let projected=nativeTorrentProfile(nativePolicy)
    if configRaw(base,unsafeAddr projected[0],csize_t(projected.len))!=0 or
        currentRaw(base,root.cstring,runtime.cstring,lock)!=0 or exclusiveRaw(base,lock)!=0:reject()
  var response=launchProtocol & "\0"
  if lock == -2:
    response.add("F\0")
  else:
    response.add("L\0")
    for value in prepared:
      response.add(value)
      response.add('\0')
  if handoffRaw(channel,lock,response.cstring,csize_t(response.len))!=0:reject()

proc launchDescriptor(value:string):cint =
  if value.len notin 1..10 or value[0]=='0':reject()
  var number=0'i64
  for ch in value:
    if ch notin {'0'..'9'}:reject()
    number=number*10+int64(ord(ch)-ord('0'))
    if number>int64(high(cint)):reject()
  if number<3:reject()
  cint(number)

proc storageOperation*(operation, root, runtime, policy: string; paths: openArray[string]): seq[string] =
  if operation notin ["check","prepare","stage","publish"]:reject()
  if operation=="stage":
    if paths.len notin 1..64:reject()
    for path in paths:
      if not validImport(path):reject()
  elif paths.len!=0:reject()
  if operation=="publish":
    if policy.len notin 1..maxConfig or policy.strip().len==0 or
       '\0' in policy or ("__" & "INSTALLER_") in policy or validateUtf8(policy) != -1:reject()
  let fd=storageRaw(root.cstring,runtime.cstring)
  if fd<0:reject()
  defer: discard closeRaw(fd)
  case operation
  of "check": discard
  of "prepare":
    if prepareRaw(fd)!=0:reject()
  of "publish":
    if configRaw(fd,unsafeAddr policy[0],csize_t(policy.len))!=0:reject()
  of "stage":
    for path in paths:
      var output=newString(73)
      if importRaw(fd,path.cstring,output.cstring,-1)!=0:reject()
      output.setLen(72)
      result.add(output)
  else:reject()

proc selfTest(): bool =
  let root="/run/media/example/bittorrent"
  let defaults="LABWC_QBITTORRENT_USER=example\nLABWC_QBITTORRENT_ROOT='" & root & "'\n"
  admitRoot(defaults,"example",root,"/run")
  for data in ["",defaults & "LABWC_QBITTORRENT_USER=example\n",defaults.replace("example","other")]:
    var rejected=false
    try: admitRoot(data,"example",root,"/run")
    except ValueError: rejected=true
    if not rejected:return false
  if validateLaunchArguments(@["file://localhost/home/example/a%20b.torrent",
      "file:///home/example/a.torrent","magnet:?xt=fixture","https://example.test/a"])!=
      @["/home/example/a b.torrent","/home/example/a.torrent","",""]:return false
  for value in ["file://remote/a.torrent","file:///a%00.torrent","file:///a%2f../b.torrent",
      "file:///a%GG.torrent","file:///a.torrent?query","--help","magnet:?a|b","https://"]:
    var rejected=false
    try:discard validateLaunchArguments(@[value])
    except ValueError:rejected=true
    if not rejected:return false
  # The native storage transaction clears only the obsolete application
  # proxy and address settings, without changing ordinary torrent policy.
  let nativeFixture = "[BitTorrent]\nSession\\Interface=eth0\nSession\\InterfaceName=eth0\n" &
    "Session\\InterfaceAddress=10.10.0.2\nSession\\ProxyPeerConnections=true\nSession\\DHTEnabled=false\n" &
    "[Network]\nPortForwardingEnabled=true\nProxy\\Type=1\nProxy\\IP=127.0.0.1\nProxy\\Port=1080\n" &
    "Proxy\\AuthEnabled=true\nProxy\\HostnameLookupEnabled=true\nProxy\\Profiles\\BitTorrent=true\n" &
    "Proxy\\Profiles\\RSS=true\nProxy\\Profiles\\Misc=true\n[Preferences]\nWebUI\\Enabled=false\n"
  let projected=nativeTorrentProfile(nativeFixture)
  if "Session\\InterfaceAddress=\n" notin projected or "Session\\DHTEnabled=false\n" notin projected or
      "Proxy\\Type=0\n" notin projected or "Proxy\\IP=\n" notin projected or
      "WebUI\\Enabled=false\n" notin projected or "127.0.0.1" in projected:return false
  for invalid in [nativeFixture.replace("Proxy\\Type=1\n",""),
      nativeFixture.replace("Proxy\\Type=1\n","Proxy\\Type=1\nProxy\\Type=1\n"),
      nativeFixture.replace("Proxy\\Type=1\n","Proxy\\Type=1\nProxy\\Password=stale\n")]:
    var rejected=false
    try:discard nativeTorrentProfile(invalid)
    except ValueError:rejected=true
    if not rejected:return false
  validImport("/home/example/a.TORRENT") and not validImport("/a/../b.torrent") and
    not validImport("relative.torrent") and not validImport("/a.torrent\n")

proc main(): int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:return (if selfTest():0 else:1)
  if args.len<2 or args.len>69:return 1
  let account=discoverDesktopAccount()
  requireTorrentConfinement()
  requireManagedSession("qbittorrent")
  assertSessionOpen(account)
  let root=args[1]
  admitRoot(readTrustedFile(systemAnchor,defaultsPath,65536),account.name,root,runRoot)
  if args[0]=="prepare-native":
    if args.len<4 or args[3]!="--":reject()
    let channel=launchDescriptor(args[2])
    let policy=readTrustedFile(systemAnchor,policyPath,maxConfig)
    if policy.len==0:reject()
    prepareLaunch(root,args[4..^1],false,channel,nativePolicy=policy)
    return 0
  # Legacy import/forward fixtures retain their pure module API; the
  # installed owner may only publish native settings under the locked OFD.
  reject()

when isMainModule:
  try:quit(main())
  except CatchableError:
    stderr.writeLine("qBittorrent: storage operation refused")
    quit(1)
