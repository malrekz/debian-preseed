## Schema-2 workload launch and blocked sandbox attach IPC.
## No PID migration, caller paths, selected profile, UID or cgroup authority.
import std/[net,posix,strutils]
import managed_network_transport, managed_network_catalog, native_deadlines
import native_session_account, native_seqpacket

const
  workloadDirectory* = "__INSTALLER_PATH_DIR_RUN__/app-veth"
  # Protocol MN2 has its own fixed endpoint. A surviving MN1 endpoint
  # must never be treated as an abandoned native socket during recovery.
  workloadSocket* = workloadDirectory & "/workload.sock"
  legacyWorkloadSocket* = workloadDirectory & "/control.sock"
  maxWorkloadFrame = 448
  # Bounded initial client handoff includes queue time ahead of accept.
  # The broker's independent short request timers still begin at acceptance.
  workloadClientHandoffTimeoutMs* = 15000
type
  BrokerUnavailableError* = object of ValueError
  WorkloadOperation* = enum woQuery,woGeneration,woLaunch,woTorrentLaunch,woPrepare,woAttach,woReady,woExit,woDenied,woServiceQuery,woServiceEnroll,woConfiguredQuery,woConfiguredEnroll,woWebAppQuery,woWebAppLaunch
  WorkloadFrame* = object
    operation*:WorkloadOperation
    identity*,generation*,policyRevision*:string
    topology*,dns*,dnsMode*:string
    dnsPort*,status*:int
    webappId*,webappInstance*,webappProfile*:string
    webappOnline*:bool
  WorkloadListener* = object
    fd*:cint
    device*,inode*:uint64
  WorkloadPeer* = object
    fd*,pidfd*:cint
    pid*,uid*,gid*:uint32
    identity*,label*,membership*,sessionPath*:string
    groups*:seq[uint32]
    isWebApp*:bool
    webappId*,webappInstance*,webappProfile*:string
    webappOnline*:bool
  WorkloadRights* = object
    count*:int
    fds*:array[5,cint]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <linux/magic.h>
#include <linux/nsfs.h>
#include <sched.h>
#include <sys/ioctl.h>
#include <sys/vfs.h>
#include <poll.h>
#include <stdint.h>
#include <stddef.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/socket.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/un.h>
#include <time.h>
#include <unistd.h>
static int mw_alive(int fd) {
    struct pollfd p={fd,POLLIN,0};
    return fd>=3&&poll(&p,1,0)==0&&syscall(SYS_pidfd_send_signal,fd,0,NULL,0)==0;
}
static int mw_read(int dir,const char *name,char *out,size_t cap) {
    int fd=openat(dir,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return -1;
    size_t off=0;int rc=-1;
    while(off<cap-1) {
        ssize_t n=read(fd,out+off,cap-1-off);
        if(n<0&&errno==EINTR)continue;
        if(n<0)break;
        if(!n){out[off]=0;rc=(int)off;break;}
        off+=(size_t)n;
    }
    close(fd);return rc;
}
static int mw_pid(int fd,uint32_t *pid) {
    if(!mw_alive(fd)||!pid)return 0;
    char path[64],text[4096];
    int n=snprintf(path,sizeof path,"/proc/self/fdinfo/%d",fd);
    if(n<=0||(size_t)n>=sizeof path||mw_read(AT_FDCWD,path,text,sizeof text)<=0)return 0;
    char *line=strstr(text,"\nPid:\t"),*end=NULL;
    if(!line)return 0;
    errno=0;unsigned long value=strtoul(line+6,&end,10);
    if(errno||!end||*end!='\n'||value<=1||value>INT32_MAX||!mw_alive(fd))return 0;
    *pid=(uint32_t)value;return 1;
}
static int mw_identity(const char *path,uint64_t dev,uint64_t ino) {
    struct stat s;
    return !lstat(path,&s)&&S_ISSOCK(s.st_mode)&&!s.st_uid&&!s.st_gid&&s.st_nlink==1&&
           (s.st_mode&07777)==0666&&(uint64_t)s.st_dev==dev&&(uint64_t)s.st_ino==ino;
}
/* Called only under the fixed native/legacy owner lock and the activation
 * store lock, after attempting independent surviving-owner fences.  This
 * endpoint is reserved to the native protocol; never remove control.sock.
 * A crash between bind and chmod can leave an exact 0600 socket. */
static int mw_socket_entry(const struct stat *s) {
    return S_ISSOCK(s->st_mode)&&!s->st_uid&&!s->st_gid&&s->st_nlink==1&&
      ((s->st_mode&07777)==0600||(s->st_mode&07777)==0666);
}
static int mw_same_entry(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&
      a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink;
}
static int mw_trusted_parent(const struct stat *s) {
    return S_ISDIR(s->st_mode)&&!s->st_uid&&!s->st_gid&&(s->st_mode&07777)==0755;
}
static int mw_clear_dead(const char *parent,const char *path) {
    struct stat root,before,after,now;
    struct sockaddr_un a={.sun_family=AF_UNIX};
    if(getuid()||geteuid()||!parent||!path||strlen(path)>=sizeof a.sun_path||
       lstat(parent,&root)||!mw_trusted_parent(&root))return -1;
    if(lstat(path,&before))return errno==ENOENT?0:-1;
    if(!mw_socket_entry(&before))return -1;
    memcpy(a.sun_path,path,strlen(path)+1);
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0);
    if(fd<3){if(fd>=0)close(fd);return -1;}
    int rc=connect(fd,(struct sockaddr *)&a,sizeof a),error=errno;
    close(fd);
    if(!rc||error!=ECONNREFUSED||lstat(parent,&now)||!mw_same_entry(&root,&now)||
       lstat(path,&after)||!mw_socket_entry(&after)||!mw_same_entry(&before,&after))return -1;
    if(unlink(path))return -1;
    return lstat(path,&after)<0&&errno==ENOENT?0:-1;
}
static int mw_dead_entry_selftest(void) {
    struct stat a={.st_mode=S_IFSOCK|0600,.st_nlink=1,.st_ino=5,.st_dev=2},b=a;
    if(!mw_socket_entry(&a)||!mw_same_entry(&a,&b))return 0;
    b.st_mode=S_IFSOCK|0666;
    if(!mw_socket_entry(&b)||mw_same_entry(&a,&b))return 0;
    b=a;b.st_ino++;
    if(mw_same_entry(&a,&b))return 0;
    b=a;b.st_uid=1000;
    if(mw_socket_entry(&b))return 0;
    b=a;b.st_mode=S_IFLNK|0777;
    if(mw_socket_entry(&b))return 0;
    b=a;b.st_nlink=2;
    if(mw_socket_entry(&b))return 0;
    b=a;b.st_mode=S_IFSOCK|0777;
    return !mw_socket_entry(&b);
}
static int mw_listen(const char *parent,const char *path,uint64_t *dev,uint64_t *ino) {
    struct stat s;
    if(getuid()||geteuid()||!dev||!ino||*dev||*ino||
       lstat(parent,&s)||!S_ISDIR(s.st_mode)||s.st_uid||s.st_gid||
       (s.st_mode&07777)!=0755||!lstat(path,&s)||errno!=ENOENT)return -1;
    struct sockaddr_un a={.sun_family=AF_UNIX};
    size_t len=strnlen(path,sizeof a.sun_path);
    if(!len||len>=sizeof a.sun_path)return -1;
    memcpy(a.sun_path,path,len+1);
    int fd=socket(AF_UNIX,SOCK_SEQPACKET|SOCK_NONBLOCK|SOCK_CLOEXEC,0),one=1;
    if(fd<3){if(fd>=0)close(fd);return -1;}
    if(setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&one,sizeof one)){close(fd);return -1;}
    mode_t old=umask(0177);
    int rc=bind(fd,(struct sockaddr*)&a,sizeof a);
    umask(old);
    if(rc){close(fd);return -1;}
    if(lstat(path,&s)||!S_ISSOCK(s.st_mode)||s.st_uid||s.st_gid||
       (s.st_mode&07777)!=0600){close(fd);return -1;}
    *dev=(uint64_t)s.st_dev;*ino=(uint64_t)s.st_ino;
    if(chmod(path,0666)||!mw_identity(path,*dev,*ino)||listen(fd,32)) {
        struct stat cur;
        if(!lstat(path,&cur)&&cur.st_dev==s.st_dev&&cur.st_ino==s.st_ino&&S_ISSOCK(cur.st_mode))
            unlink(path);
        close(fd);return -1;
    }
    return fd;
}
/* The listener FD is pinned by the owner; its published path must still
 * identify the exact socket created under the exclusive owner locks. */
static int mw_listener_current(int fd,const char *path,uint64_t dev,uint64_t ino) {
    struct sockaddr_un a={0};
    socklen_t len=sizeof a,n=sizeof(int);
    int accepting=0,type=0;
    size_t size=strlen(path)+1;
    if(fd<3||!dev||!ino||size>sizeof a.sun_path||
       !mw_identity(path,dev,ino)||
       getsockopt(fd,SOL_SOCKET,SO_ACCEPTCONN,&accepting,&n)||
       n!=sizeof accepting||accepting!=1)return 0;
    n=sizeof type;
    if(getsockopt(fd,SOL_SOCKET,SO_TYPE,&type,&n)||n!=sizeof type||
       type!=SOCK_SEQPACKET||getsockname(fd,(struct sockaddr *)&a,&len)||
       len>sizeof a||len<offsetof(struct sockaddr_un,sun_path)+size||
       a.sun_family!=AF_UNIX||memcmp(a.sun_path,path,size))return 0;
    return mw_identity(path,dev,ino);
}
static int mw_unlink(const char *path,uint64_t dev,uint64_t ino) {
    return mw_identity(path,dev,ino)?unlink(path):-1;
}
static int mw_accept(int listener,int *pidfd,uint32_t *pid,uint32_t *uid,uint32_t *gid) {
    if(!pidfd||*pidfd!=-1||!pid||!uid||!gid)return -1;
    int fd=accept4(listener,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC);
    if(fd<3){if(fd>=0)close(fd);return -1;}
    int one=1;
    struct ucred peer={0};socklen_t n=sizeof peer;
    if(setsockopt(fd,SOL_SOCKET,SO_PASSCRED,&one,sizeof one)||
       getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&n)||n!=sizeof peer||
       !peer.uid||!peer.gid||peer.pid<=1)goto fail;
#ifdef SO_PEERPIDFD
    n=sizeof *pidfd;
    if(getsockopt(fd,SOL_SOCKET,SO_PEERPIDFD,pidfd,&n)||n!=sizeof *pidfd||
       *pidfd<3||fcntl(*pidfd,F_SETFD,FD_CLOEXEC)||!mw_pid(*pidfd,pid)||
       *pid!=(uint32_t)peer.pid)goto fail;
#else
    goto fail;
#endif
    *uid=peer.uid;*gid=peer.gid;
    return fd;
fail:
    if(*pidfd>=0)close(*pidfd);
    *pidfd=-1;close(fd);return -1;
}
static int mw_root_executable(const char *path,struct stat *s) {
    struct open_how how={.flags=O_RDONLY|O_CLOEXEC,
      .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    int fd=(int)syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(fd<3){if(fd>=0)close(fd);return -1;}
    int rc=fstat(fd,s)||!S_ISREG(s->st_mode)||s->st_uid||s->st_gid||
      (s->st_mode&07022)||!(s->st_mode&0111)?-1:0;
    close(fd);return rc;
}
static int mw_parse_u32(const char **cursor,uint32_t *out) {
    const char *p=*cursor;
    if(*p<'0'||*p>'9')return 0;
    uint64_t v=0;
    while(*p>='0'&&*p<='9') {
        v=v*10U+(uint64_t)(*p-'0');
        if(v>UINT32_MAX)return 0;
        ++p;
    }
    *out=(uint32_t)v;
    *cursor=p;
    return 1;
}
static int mw_creds_line(const char *status,const char *key,uint32_t expected) {
    const char *line=strstr(status,key);
    if(!line)return 0;
    const char *p=line+strlen(key);
    uint32_t vals[4];
    for(int i=0;i<4;++i) {
        if(i>0) {
            if(*p!='\t'&&*p!=' ')return 0;
            while(*p=='\t'||*p==' ')++p;
        }
        if(!mw_parse_u32(&p,&vals[i]))return 0;
    }
    if(*p!='\n')return 0;
    return vals[0]==expected&&vals[1]==expected&&vals[2]==expected&&vals[3]==expected;
}
static int mw_peer_facts(int pidfd,uint32_t pid,uint32_t uid,uint32_t gid,
                       const char *executable,char *label,size_t lcap,
                       char *membership,size_t mcap,uint32_t *groups,size_t gcap) {
    uint32_t actual=0;
    struct stat expected,exe;
    if(!mw_pid(pidfd,&actual)||pid!=actual||mw_root_executable(executable,&expected)||
       !label||!membership||!groups||gcap>256)return -1;
    char path[64],status[65536];
    int n=snprintf(path,sizeof path,"/proc/%u",pid);
    if(n<=0||(size_t)n>=sizeof path)return -1;
    int proc=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),rc=-1;
    if(proc<3)goto done;
    if(fstatat(proc,"exe",&exe,0)||exe.st_dev!=expected.st_dev||exe.st_ino!=expected.st_ino||
       mw_read(proc,"attr/apparmor/current",label,lcap)<=0||
       mw_read(proc,"cgroup",membership,mcap)<=0||
       mw_read(proc,"status",status,sizeof status)<=0||
       !mw_creds_line(status,"\nUid:\t",uid)||!mw_creds_line(status,"\nGid:\t",gid))goto done;
    const char *line=strstr(status,"\nGroups:");
    if(!line)goto done;
    line+=8;size_t count=0;
    while(*line!='\n') {
        while(*line==' '||*line=='\t')++line;
        if(*line=='\n')break;
        if(*line<'0'||*line>'9'||count>=gcap)goto done;
        char *end=NULL;errno=0;
        unsigned long value=strtoul(line,&end,10);
        if(errno||!end||end==line||!value||value>UINT32_MAX||
           (*end!=' '&&*end!='\t'&&*end!='\n'))goto done;
        for(size_t i=0;i<count;++i)if(groups[i]==value)goto done;
        groups[count++]=(uint32_t)value;line=end;
    }
    if(!mw_pid(pidfd,&actual)||actual!=pid||
       fstatat(proc,"exe",&exe,0)||exe.st_dev!=expected.st_dev||exe.st_ino!=expected.st_ino)goto done;
    rc=(int)count;
done:
    if(proc>=0)close(proc);
    return rc;
}
static int mw_receive(int fd,void *buf,size_t cap,int rights[5],int *count,
                      uint32_t pid,uint32_t uid,uint32_t gid,int credential) {
    union {struct cmsghdr align;unsigned char bytes[
      CMSG_SPACE(sizeof(int)*16)+CMSG_SPACE(sizeof(struct ucred))];} ancillary={0};
    struct iovec v={buf,cap};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1,.msg_control=ancillary.bytes,
      .msg_controllen=sizeof ancillary.bytes};
    if(!buf||!cap||!rights||!count||fd<3)return -1;
    for(int i=0;i<5;++i)rights[i]=-1;
    *count=0;
    ssize_t n;
    do{n=recvmsg(fd,&m,MSG_DONTWAIT|MSG_CMSG_CLOEXEC);}while(n<0&&errno==EINTR);
    if(n<0)return errno==EAGAIN||errno==EWOULDBLOCK?-2:-1;
    int received=0,records=0,creds=0,bad=0;
    for(struct cmsghdr *c=CMSG_FIRSTHDR(&m);c;c=CMSG_NXTHDR(&m,c)) {
        if(c->cmsg_level!=SOL_SOCKET||c->cmsg_len<CMSG_LEN(0)){bad=1;continue;}
        if(c->cmsg_type==SCM_RIGHTS) {
            ++records;
            size_t bytes=c->cmsg_len-CMSG_LEN(0);
            if(bytes%sizeof(int))bad=1;
            for(size_t i=0;i<bytes/sizeof(int);++i) {
                int got;memcpy(&got,CMSG_DATA(c)+i*sizeof(int),sizeof got);
                if(got<3){if(got>=0)close(got);bad=1;}
                else if(received<5)rights[received]=got;else close(got);
                ++received;
            }
        } else if(c->cmsg_type==SCM_CREDENTIALS&&c->cmsg_len==CMSG_LEN(sizeof(struct ucred))) {
            struct ucred sender;memcpy(&sender,CMSG_DATA(c),sizeof sender);
            if(++creds!=1||!credential||sender.pid!=(pid_t)pid||sender.uid!=uid||sender.gid!=gid)bad=1;
        } else bad=1;
    }
    if(n==0||bad||records>1||received>5||(credential&&creds!=1)||
       (m.msg_flags&(MSG_TRUNC|MSG_CTRUNC))) {
        for(int i=0;i<5;++i)if(rights[i]>=0){close(rights[i]);rights[i]=-1;}
        return n==0?0:-1;
    }
    *count=received;
    return (int)n;
}
static int mw_send(int fd,const void *buf,size_t size,const int *fds,size_t count) {
    if(fd<3||!buf||!size||count>5||(count&&!fds))return -1;
    struct iovec v={(void*)buf,size};
    struct msghdr m={.msg_iov=&v,.msg_iovlen=1};
    union {struct cmsghdr align;unsigned char bytes[CMSG_SPACE(sizeof(int)*5)];} ancillary={0};
    if(count) {
        for(size_t i=0;i<count;++i)if(fds[i]<0||fds[i]==fd)return -1;
        m.msg_control=ancillary.bytes;m.msg_controllen=CMSG_SPACE(count*sizeof(int));
        struct cmsghdr *c=CMSG_FIRSTHDR(&m);
        c->cmsg_level=SOL_SOCKET;c->cmsg_type=SCM_RIGHTS;
        c->cmsg_len=CMSG_LEN(count*sizeof(int));
        memcpy(CMSG_DATA(c),fds,count*sizeof(int));
    }
    ssize_t n;
    do{n=sendmsg(fd,&m,MSG_DONTWAIT|MSG_NOSIGNAL);}while(n<0&&errno==EINTR);
    if(n<0)return errno==EAGAIN||errno==EWOULDBLOCK?-2:-1;
    return n==(ssize_t)size?0:-1;
}
static int mw_wait_read(int fd,int64_t deadline,const int *cancel,size_t count) {
    if(fd<3||count>31||(count&&!cancel))return -1;
    struct pollfd fds[32]={{fd,POLLIN,0}};
    for(size_t i=0;i<count;++i) {
        if(cancel[i]<3||cancel[i]==fd)return -1;
        fds[i+1]=(struct pollfd){cancel[i],POLLIN,0};
    }
    for(;;) {
        struct timespec now;
        if(clock_gettime(CLOCK_MONOTONIC,&now))return -1;
        int64_t left=deadline-((int64_t)now.tv_sec*1000+now.tv_nsec/1000000);
        if(left<=0)return -1;
        int rc=poll(fds,count+1,left>INT32_MAX?INT32_MAX:(int)left);
        if(rc<0&&errno==EINTR)continue;
        if(rc<=0)return -1;
        for(size_t i=1;i<=count;++i)if(fds[i].revents)return -1;
        return fds[0].revents&POLLIN?0:-1;
    }
}
/* Resolve the exact already-pinned process, not a PID supplied by a
 * client. The private control channel's per-packet sender is separately
 * verified against the broker-created supervisor. Both processes must
 * still be in the exact broker-owned nondelegated cgroup. */
static int mw_process_group(int pidfd,const char *group,uint32_t uid,
                            int netfd,int init,uint32_t *observed) {
    uint32_t pid=0,again=0;
    if(!group||group[0]!='/'||strlen(group)>4090||!mw_pid(pidfd,&pid))return 0;
    char path[64],membership[4096],expected[4096],status[65536];
    int n=snprintf(path,sizeof path,"/proc/%u",pid);
    if(n<=0||(size_t)n>=sizeof path)return 0;
    int proc=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC),ok=0;
    if(proc<3)goto done;
    n=snprintf(expected,sizeof expected,"0::%s\n",group);
    if(n<=0||(size_t)n>=sizeof expected||
       mw_read(proc,"cgroup",membership,sizeof membership)!=n||
       memcmp(membership,expected,(size_t)n)||
       mw_read(proc,"status",status,sizeof status)<=0||
       !mw_creds_line(status,"\nUid:\t",uid))goto done;
    if(init) {
        /* Bubblewrap's blocked namespace init is PID 1 in its private
         * PID namespace. A caller's arbitrary thread/process is not it. */
        const char *line=strstr(status,"\nNSpid:\t");
        if(!line)goto done;
        line+=8;unsigned long last=0;unsigned count=0;
        while(*line!='\n') {
            while(*line==' '||*line=='\t')++line;
            if(*line=='\n')break;
            if(*line<'0'||*line>'9'||++count>32)goto done;
            char *end=NULL;errno=0;
            last=strtoul(line,&end,10);
            if(errno||!end||!last||last>INT32_MAX||
               (*end!='\t'&&*end!=' '&&*end!='\n'))goto done;
            line=end;
        }
        if(count<2||last!=1)goto done;
        struct stat have,want;struct statfs fs;
        if(netfd<3||fstat(netfd,&have)||fstatfs(netfd,&fs)||
           fs.f_type!=NSFS_MAGIC||ioctl(netfd,NS_GET_NSTYPE)!=CLONE_NEWNET||
           fstatat(proc,"ns/net",&want,0)||have.st_dev!=want.st_dev||
           have.st_ino!=want.st_ino)goto done;
    }
    if(!mw_pid(pidfd,&again)||again!=pid||
       mw_read(proc,"cgroup",membership,sizeof membership)!=n||
       memcmp(membership,expected,(size_t)n))goto done;
    if(observed)*observed=pid;
    ok=1;
done:
    if(proc>=0)close(proc);
    return ok;
}
static int mw_attach_identity(int supervisor,int init,int netfd,int hostfd,
                              uint64_t hostdev,uint64_t hostino,const char *group,
                              uint32_t uid,int host,uint64_t *device,uint64_t *inode) {
    struct stat actual,reference;struct statfs fs;
    uint32_t owner=0,child=0;int user=-1,ok=0;
    if(!device||!inode||!uid||supervisor==init||netfd<3||hostfd<3||
       fstat(netfd,&actual)||fstat(hostfd,&reference)||fstatfs(hostfd,&fs)||
       fs.f_type!=NSFS_MAGIC||ioctl(hostfd,NS_GET_NSTYPE)!=CLONE_NEWNET||
       (uint64_t)reference.st_dev!=hostdev||(uint64_t)reference.st_ino!=hostino||
       !mw_process_group(supervisor,group,uid,-1,0,&owner)||
       !mw_process_group(init,group,uid,netfd,1,&child)||owner==child)return 0;
    int same=actual.st_dev==reference.st_dev&&actual.st_ino==reference.st_ino;
    if(same!=!!host)goto done;
    if(!host) {
        uid_t creator=0;
        user=ioctl(netfd,NS_GET_USERNS);
        if(user<0||ioctl(user,NS_GET_OWNER_UID,&creator)||creator!=uid)goto done;
    }
    if(!mw_process_group(supervisor,group,uid,-1,0,NULL)||
       !mw_process_group(init,group,uid,netfd,1,NULL))goto done;
    *device=(uint64_t)actual.st_dev;*inode=(uint64_t)actual.st_ino;ok=1;
done:
    if(user>=0)close(user);
    return ok;
}
static int mw_init_identity(int init,int netfd,int hostfd,
                            uint64_t hostdev,uint64_t hostino,const char *group,
                            uint32_t uid,int host,uint64_t *device,uint64_t *inode) {
    struct stat actual,reference;struct statfs fs;
    uint32_t child=0;int user=-1,ok=0;
    if(!device||!inode||!uid||init<3||netfd<3||hostfd<3||
       fstat(netfd,&actual)||fstat(hostfd,&reference)||fstatfs(hostfd,&fs)||
       fs.f_type!=NSFS_MAGIC||ioctl(hostfd,NS_GET_NSTYPE)!=CLONE_NEWNET||
       (uint64_t)reference.st_dev!=hostdev||(uint64_t)reference.st_ino!=hostino||
       !mw_process_group(init,group,uid,netfd,1,&child))return 0;
    int same=actual.st_dev==reference.st_dev&&actual.st_ino==reference.st_ino;
    if(same!=!!host)goto done;
    if(!host) {
        uid_t creator=0;
        user=ioctl(netfd,NS_GET_USERNS);
        if(user<0||ioctl(user,NS_GET_OWNER_UID,&creator)||creator!=uid)goto done;
    }
    if(!mw_process_group(init,group,uid,netfd,1,NULL))goto done;
    *device=(uint64_t)actual.st_dev;*inode=(uint64_t)actual.st_ino;ok=1;
done:
    if(user>=0)close(user);
    return ok;
}
static int mw_channel_live(int fd) {
    if(fd<3)return 0;
    struct pollfd p={.fd=fd,.events=POLLIN,.revents=0};
    int rc;
    do{rc=poll(&p,1,0);}while(rc<0&&errno==EINTR);
    if(rc<0)return 0;
    if(p.revents&(POLLERR|POLLHUP|POLLNVAL))return 0;
    if(p.revents&POLLIN) {
        char b;
        ssize_t n=recv(fd,&b,1,MSG_PEEK|MSG_DONTWAIT);
        if(n==0||(n<0&&errno!=EAGAIN&&errno!=EWOULDBLOCK&&errno!=EINTR))return 0;
    }
    return 1;
}
static int mw_root_peer(int fd) {
    struct ucred peer={0};socklen_t n=sizeof peer;
    if(getsockopt(fd,SOL_SOCKET,SO_PEERCRED,&peer,&n)||n!=sizeof peer||
       peer.uid||peer.gid||peer.pid<=1)return 0;
    char label[256];n=sizeof label;
    static const char want[]="app-veth-native (enforce)";
    if(getsockopt(fd,SOL_SOCKET,SO_PEERSEC,label,&n))return 0;
    if(n==sizeof want&&label[n-1]==0)--n;
    return n==sizeof want-1&&!memcmp(label,want,n);
}
""".}
proc clearDeadRaw(parent,path:cstring):cint {.importc:"mw_clear_dead",nodecl.}
proc deadEntrySelfTestRaw():cint {.importc:"mw_dead_entry_selftest",nodecl.}
proc listenRaw(parent,path:cstring; device,inode:ptr uint64):cint {.importc:"mw_listen",nodecl.}
proc listenerCurrentRaw(fd:cint; path:cstring; device,inode:uint64):cint
  {.importc:"mw_listener_current",nodecl.}
proc unlinkRaw(path:cstring; device,inode:uint64):cint {.importc:"mw_unlink",nodecl.}
proc acceptRaw(fd:cint; pidfd:ptr cint; pid,uid,gid:ptr uint32):cint {.importc:"mw_accept",nodecl.}
proc factsRaw(pidfd:cint; pid,uid,gid:uint32; executable:cstring; label:pointer; labelCap:csize_t;
              membership:pointer; membershipCap:csize_t; groups:ptr uint32; groupCap:csize_t):cint
  {.importc:"mw_peer_facts",nodecl.}
proc recvRaw(fd:cint; buf:pointer; cap:csize_t; rights:ptr cint; count:ptr cint;
             pid,uid,gid:uint32; credential:cint):cint {.importc:"mw_receive",nodecl.}
proc sendRaw(fd:cint; buf:pointer; size:csize_t; fds:ptr cint; count:csize_t):cint {.importc:"mw_send",nodecl.}
proc waitReadRaw(fd:cint; deadline:int64; cancel:ptr cint; count:csize_t):cint
  {.importc:"mw_wait_read",nodecl.}
proc attachIdentityRaw(supervisor,init,netfd,hostfd:cint; hostdev,hostino:uint64;
                       group:cstring; uid:uint32; host:cint; device,inode:ptr uint64):cint
  {.importc:"mw_attach_identity",nodecl.}
proc initIdentityRaw(init,netfd,hostfd:cint; hostdev,hostino:uint64;
                     group:cstring; uid:uint32; host:cint; device,inode:ptr uint64):cint
  {.importc:"mw_init_identity",nodecl.}
proc channelLiveRaw(fd:cint):cint {.importc:"mw_channel_live",nodecl.}
proc rootPeerRaw(fd:cint):cint {.importc:"mw_root_peer",nodecl.}
proc aliveRaw(fd:cint):cint {.importc:"mw_alive",nodecl.}
proc waitRaw(fd:cint; events:cshort; deadline:int64; cancel:ptr cint; count:csize_t):cint
  {.importc:"installer_native_wait_fd_cancel".}

proc validDigest(value:string):bool =
  value.len==64 and value.allCharsInSet({'a'..'f','0'..'9'})

proc validConfiguredDesktopId(id:string):bool =
  # Reserved dynamic web applications require their own supervised
  # instance admission; this configured-account authenticator is not it.
  if id.toLowerAscii().startsWith("local.webapp."):return false
  if id.len notin 9..128 or not id.endsWith(".desktop"):return false
  for ch in id:
    if ch notin {'a'..'z','A'..'Z','0'..'9','.','_','-'}:return false
  id[0] in {'a'..'z','A'..'Z','0'..'9','_'}

proc validWorkloadIdentity(identity:string):bool =
  canonicalDesktopOverlay(identity).len>0 or registeredServiceLease(identity) or
    validConfiguredDesktopId(identity) or identity == "webapp"

proc validWebAppProfileField(profile: string): bool =
  if profile.len == 0: return true
  if profile.len > 64 or profile[0] notin {'a'..'z', 'A'..'Z', '0'..'9'}: return false
  for ch in profile:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '-'}: return false
  true

func isWorkloadTopology(value: string; allowEmpty = false): bool =
  case value
  of "host", "private", "isolated": true
  of "": allowEmpty
  else: false

func isWorkloadDnsMode(value: string; allowEmpty = false): bool =
  case value
  of "local", "private", "none": true
  of "": allowEmpty
  else: false

proc admittedResolverAddresses*(value,topology:string; dnsMode = ""):seq[string] =
  if value=="-":
    check(dnsMode.len == 0 or dnsMode == "none","workload.ipc","explicit no-DNS mode required for empty resolver")
    return
  check(value.len in 2..91 and '%' notin value and (topology == "host" or topology == "private") and
    (dnsMode.len == 0 or dnsMode == "local" or dnsMode == "private"),
    "workload.ipc","invalid admitted resolver address")
  result=value.split(',',maxsplit=2)
  check(result.len<=2,"workload.ipc","too many admitted resolver addresses")
  var families:set[IpAddressFamily]
  for address in result:
    let ip=parseIpAddress(address)
    check($ip==address and ip.family notin families and
      (families=={} or ip.family==IpAddressFamily.IPv6),
      "workload.ipc","noncanonical admitted resolver address")
    families.incl(ip.family)
    if ip.family==IpAddressFamily.IPv4:
      let a=ip.address_v4
      let privateAddress=a[0]==10 or (a[0]==172 and a[1] in 16'u8..31'u8) or
        (a[0]==192 and a[1]==168)
      if topology=="host":
        let allowedHost =
          if dnsMode=="private": address=="127.0.0.54"
          elif dnsMode=="local": address=="127.0.0.53"
          else: address == "127.0.0.53" or address == "127.0.0.54"
        check(allowedHost,"workload.ipc","invalid IPv4 host resolver scope")
      else:
        check(privateAddress,"workload.ipc","invalid IPv4 private resolver scope")
    else:
      if topology=="host":
        let allowedHost6 =
          if dnsMode=="private": ip.address_v6[0]==0xfd'u8
          elif dnsMode=="local": ip==parseIpAddress("::1")
          else: ip==parseIpAddress("::1") or ip.address_v6[0]==0xfd'u8
        check(allowedHost6,"workload.ipc","invalid IPv6 host resolver scope")
      else:
        check(ip.address_v6[0]==0xfd'u8,"workload.ipc","invalid IPv6 private resolver scope")

proc workloadResolverContents*(value,topology:string; dnsMode = ""):string =
  for address in admittedResolverAddresses(value,topology,dnsMode):
    result.add("nameserver " & address & "\n")
  if result.len==0:return "# No admitted managed DNS endpoint.\n"
  result.add("options timeout:2 attempts:3\n")

proc validReceiptFields(frame:WorkloadFrame):bool =
  if not isWorkloadTopology(frame.topology):return false
  if not isWorkloadDnsMode(frame.dnsMode):return false
  if frame.topology=="isolated" and (frame.dns!="-" or frame.dnsMode!="none" or frame.dnsPort!=0):
    return false
  if frame.dns=="-":
    return frame.dnsMode=="none" and frame.dnsPort==0
  if frame.dnsMode=="none" or frame.dnsPort notin 1..65535:return false
  try:
    discard admittedResolverAddresses(frame.dns,frame.topology,frame.dnsMode)
    true
  except CatchableError:
    false

proc encodeWorkload*(frame:WorkloadFrame):string =
  if frame.operation notin {woPrepare, woReady, woGeneration}:
    check(frame.topology.len==0 and frame.dns.len==0 and frame.dnsMode.len==0 and frame.dnsPort==0,
      "workload.ipc","unexpected preparation fields")
  elif frame.operation==woGeneration:
    check(frame.dns.len==0 and frame.dnsMode.len==0 and frame.dnsPort==0 and
      isWorkloadTopology(frame.topology, allowEmpty = true),
      "workload.ipc","unexpected generation fields")
  if frame.operation notin {woWebAppQuery, woWebAppLaunch}:
    check(frame.webappId.len == 0 and frame.webappInstance.len == 0 and
      frame.webappProfile.len == 0 and not frame.webappOnline,
      "workload.ipc", "unexpected webapp fields")
  case frame.operation
  of woQuery:
    check(canonicalDesktopOverlay(frame.identity).len>0 and frame.generation.len==0 and
      frame.policyRevision.len==0 and frame.status==0,"workload.ipc","invalid generation query")
    "MN2 query " & frame.identity & "\n"
  of woServiceQuery:
    check(registeredServiceLease(frame.identity) and frame.generation.len==0 and
      frame.policyRevision.len==0 and frame.status==0,"workload.ipc","invalid service query")
    "MN2 service-query " & frame.identity & "\n"
  of woConfiguredQuery:
    check(validConfiguredDesktopId(frame.identity) and frame.generation.len==0 and
      frame.policyRevision.len==0 and frame.status==0,"workload.ipc","invalid configured query")
    "MN2 configured-query " & frame.identity & "\n"
  of woServiceEnroll:
    check(registeredServiceLease(frame.identity) and validDigest(frame.generation) and
      validDigest(frame.policyRevision) and frame.status==0,"workload.ipc","invalid service enrollment")
    "MN2 service-enroll " & frame.identity & " " & frame.generation & " " & frame.policyRevision & "\n"
  of woConfiguredEnroll:
    check(validConfiguredDesktopId(frame.identity) and validDigest(frame.generation) and
      validDigest(frame.policyRevision) and frame.status==0,"workload.ipc","invalid configured enrollment")
    "MN2 configured-enroll " & frame.identity & " " & frame.generation & " " & frame.policyRevision & "\n"
  of woWebAppQuery:
    check(frame.identity.len == 0 and validWebAppId(frame.webappId) and
      validWebAppInstance(frame.webappInstance) and validWebAppProfileField(frame.webappProfile) and
      frame.generation.len == 0 and frame.policyRevision.len == 0 and frame.status == 0,
      "workload.ipc", "invalid webapp query")
    let prof = if frame.webappProfile.len == 0: "-" else: frame.webappProfile
    let mode = if frame.webappOnline: "online" else: "offline"
    "MN2 webapp-query " & frame.webappId & " " & frame.webappInstance & " " & prof & " " & mode & "\n"
  of woWebAppLaunch:
    check(frame.identity.len == 0 and validWebAppId(frame.webappId) and
      validWebAppInstance(frame.webappInstance) and validWebAppProfileField(frame.webappProfile) and
      validDigest(frame.generation) and validDigest(frame.policyRevision) and frame.status == 0,
      "workload.ipc", "invalid webapp launch")
    let prof = if frame.webappProfile.len == 0: "-" else: frame.webappProfile
    let mode = if frame.webappOnline: "online" else: "offline"
    "MN2 webapp-launch " & frame.webappId & " " & frame.webappInstance & " " & prof & " " & mode &
      " " & frame.generation & " " & frame.policyRevision & "\n"
  of woGeneration:
    check(validWorkloadIdentity(frame.identity) and validDigest(frame.generation) and
      validDigest(frame.policyRevision) and frame.status==0 and
      isWorkloadTopology(frame.topology, allowEmpty = true),"workload.ipc","invalid generation receipt")
    if frame.topology.len>0:
      "MN2 generation " & frame.identity & " " & frame.generation & " " &
        frame.policyRevision & " " & frame.topology & "\n"
    else:
      "MN2 generation " & frame.identity & " " & frame.generation & " " & frame.policyRevision & "\n"
  of woLaunch,woTorrentLaunch:
    check(canonicalDesktopOverlay(frame.identity).len>0 and validDigest(frame.generation) and
      validDigest(frame.policyRevision) and frame.status==0 and
      (frame.identity=="qbittorrent")==(frame.operation==woTorrentLaunch),
      "workload.ipc","invalid launch owner selection")
    (if frame.operation==woTorrentLaunch:"MN2 torrent-launch " else:"MN2 launch ") &
      frame.identity & " " & frame.generation & " " & frame.policyRevision & "\n"
  of woPrepare:
    # Produced only by the authenticated broker on its private channel.
    # No caller supplies a transport override or resolver address.
    check(validWorkloadIdentity(frame.identity) and validDigest(frame.generation) and
      validDigest(frame.policyRevision) and frame.status==0 and validReceiptFields(frame),
      "workload.ipc","invalid preparation frame")
    "MN2 prepare " & frame.identity & " " & frame.generation & " " & frame.policyRevision & " " &
      frame.topology & " " & frame.dns & " " & $frame.dnsPort & " " & frame.dnsMode & "\n"
  of woAttach:
    check(frame.identity.len==0 and validDigest(frame.generation) and
      validDigest(frame.policyRevision) and frame.status==0,"workload.ipc","invalid attach frame")
    "MN2 attach " & frame.generation & " " & frame.policyRevision & "\n"
  of woReady:
    check(frame.identity.len==0 and validDigest(frame.generation) and
      validDigest(frame.policyRevision) and frame.status==0 and validReceiptFields(frame),
      "workload.ipc","invalid ready receipt frame")
    "MN2 ready " & frame.generation & " " & frame.policyRevision & " " &
      frame.topology & " " & frame.dns & " " & $frame.dnsPort & " " & frame.dnsMode & "\n"
  of woExit:
    check(frame.identity.len==0 and frame.generation.len==0 and frame.policyRevision.len==0 and
      frame.status in 0..255,"workload.ipc","invalid exit status")
    "MN2 exit " & $frame.status & "\n"
  of woDenied:
    check(frame.identity.len==0 and frame.generation.len==0 and frame.policyRevision.len==0 and
      frame.status==0,"workload.ipc","invalid denial")
    "MN2 denied\n"

proc parsePortField(raw:string):int =
  check(raw.len in 1..5 and raw.allCharsInSet({'0'..'9'}) and (raw.len==1 or raw[0]!='0'),
    "workload.ipc","invalid port field")
  result=parseInt(raw)
  check(result in 0..65535,"workload.ipc","port out of range")

proc decodeWorkload*(raw:string):WorkloadFrame =
  check(raw.len in 1..maxWorkloadFrame and raw[^1]=='\n' and '\0' notin raw,
    "workload.ipc","invalid frame")
  let fields=raw[0..^2].split(' ')
  check(fields.len in 2..9 and fields[0]=="MN2","workload.ipc","unsupported frame")
  case fields[1]
  of "query":
    check(fields.len==3,"workload.ipc","invalid query frame")
    result=WorkloadFrame(operation:woQuery,identity:fields[2])
  of "service-query":
    check(fields.len==3,"workload.ipc","invalid service query frame")
    result=WorkloadFrame(operation:woServiceQuery,identity:fields[2])
  of "configured-query":
    check(fields.len==3,"workload.ipc","invalid configured query frame")
    result=WorkloadFrame(operation:woConfiguredQuery,identity:fields[2])
  of "service-enroll":
    check(fields.len==5,"workload.ipc","invalid service enroll frame")
    result=WorkloadFrame(operation:woServiceEnroll,identity:fields[2],generation:fields[3],policyRevision:fields[4])
  of "configured-enroll":
    check(fields.len==5,"workload.ipc","invalid configured enroll frame")
    result=WorkloadFrame(operation:woConfiguredEnroll,identity:fields[2],generation:fields[3],policyRevision:fields[4])
  of "webapp-query":
    check(fields.len == 6 and (fields[5] == "online" or fields[5] == "offline"), "workload.ipc", "invalid webapp query frame")
    result = WorkloadFrame(operation: woWebAppQuery, webappId: fields[2], webappInstance: fields[3],
      webappProfile: (if fields[4] == "-": "" else: fields[4]), webappOnline: fields[5] == "online")
  of "webapp-launch":
    check(fields.len == 8 and (fields[5] == "online" or fields[5] == "offline"), "workload.ipc", "invalid webapp launch frame")
    result = WorkloadFrame(operation: woWebAppLaunch, webappId: fields[2], webappInstance: fields[3],
      webappProfile: (if fields[4] == "-": "" else: fields[4]), webappOnline: fields[5] == "online",
      generation: fields[6], policyRevision: fields[7])
  of "generation":
    check(fields.len in 5..6,"workload.ipc","invalid generation receipt")
    let topo = if fields.len==6: fields[5] else: ""
    check(isWorkloadTopology(topo, allowEmpty = true),"workload.ipc","invalid generation topology")
    result=WorkloadFrame(operation:woGeneration,identity:fields[2],generation:fields[3],
      policyRevision:fields[4],topology:topo)
  of "launch","torrent-launch":
    check(fields.len==5,"workload.ipc","invalid launch frame")
    result=WorkloadFrame(operation:(if fields[1]=="launch":woLaunch else:woTorrentLaunch),
      identity:fields[2],generation:fields[3],policyRevision:fields[4])
  of "prepare":
    check(fields.len==9,"workload.ipc","invalid preparation frame")
    result=WorkloadFrame(operation:woPrepare,identity:fields[2],generation:fields[3],
      policyRevision:fields[4],topology:fields[5],dns:fields[6],
      dnsPort:parsePortField(fields[7]),dnsMode:fields[8])
  of "attach":
    check(fields.len==4,"workload.ipc","invalid attach frame")
    result=WorkloadFrame(operation:woAttach,generation:fields[2],policyRevision:fields[3])
  of "ready":
    check(fields.len==8,"workload.ipc","invalid ready frame")
    result=WorkloadFrame(operation:woReady,generation:fields[2],policyRevision:fields[3],
      topology:fields[4],dns:fields[5],dnsPort:parsePortField(fields[6]),dnsMode:fields[7])
  of "exit":
    check(fields.len==3 and fields[2].len in 1..3 and fields[2].allCharsInSet({'0'..'9'}),
      "workload.ipc","invalid exit frame")
    result=WorkloadFrame(operation:woExit,status:parseInt(fields[2]))
  of "denied":
    check(fields.len==2,"workload.ipc","invalid denied frame")
    result=WorkloadFrame(operation:woDenied)
  else:reject("workload.ipc","invalid operation")
  check(encodeWorkload(result)==raw,"workload.ipc","noncanonical frame")

proc closeWorkloadRights*(rights:var WorkloadRights) =
  for fd in rights.fds.mitems:
    if fd>=3:discard posix.close(fd)
    fd= -1
  rights.count=0

proc closeWorkloadPeer*(peer:var WorkloadPeer) =
  for fd in [peer.fd,peer.pidfd]:
    if fd>=3:discard posix.close(fd)
  peer.fd= -1
  peer.pidfd= -1

proc clearDeadNativeWorkloadListener*():bool =
  ## The broker calls this only under both owner locks after its separate
  ## resource fence attempt. No generic caller-supplied path or fallback.
  clearDeadRaw(workloadDirectory.cstring,workloadSocket.cstring)==0

proc openWorkloadListener*():WorkloadListener =
  result.fd=listenRaw(workloadDirectory.cstring,workloadSocket.cstring,
    addr result.device,addr result.inode)
  check(result.fd>=3,"workload.ipc","cannot create exclusive listener")

proc verifyWorkloadListener*(listener:WorkloadListener):bool =
  listenerCurrentRaw(listener.fd,workloadSocket.cstring,listener.device,listener.inode)==1

proc closeWorkloadListener*(listener:var WorkloadListener):bool =
  if listener.fd<3:return true
  let fd=listener.fd
  listener.fd= -1
  let removed=unlinkRaw(workloadSocket.cstring,listener.device,listener.inode)==0
  let closed=posix.close(fd)==0
  removed and closed

proc acceptWorkload*(listener:WorkloadListener):WorkloadPeer =
  result.pidfd= -1
  result.fd=acceptRaw(listener.fd,addr result.pidfd,addr result.pid,addr result.uid,addr result.gid)

proc workloadPeerLive*(peer:WorkloadPeer):bool =
  peer.fd>=3 and aliveRaw(peer.pidfd)==1

proc workloadChannelLive*(peer:WorkloadPeer):bool =
  peer.fd>=3 and channelLiveRaw(peer.fd)==1

proc authenticateWorkload*(peer:var WorkloadPeer; identity:string) =
  check(workloadPeerLive(peer) and canonicalDesktopOverlay(identity).len>0,
    "workload.ipc","unregistered peer")
  let executable=if identity=="qbittorrent":"__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-qbittorrent"
    else:"__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-sandbox-supervisor"
  var label=newString(256)
  var membership=newString(65536)
  var groups:array[256,uint32]
  let n=factsRaw(peer.pidfd,peer.pid,peer.uid,peer.gid,executable.cstring,
    addr label[0],csize_t(label.len),addr membership[0],
    csize_t(membership.len),addr groups[0],csize_t(groups.len))
  check(n>=0 and int(n)<=groups.len,"workload.ipc","pinned executable or credentials changed")
  let labelEnd=label.find('\0')
  let membershipEnd=membership.find('\0')
  check(labelEnd>0 and membershipEnd>0,"workload.ipc","invalid peer facts")
  label.setLen(labelEnd)
  membership.setLen(membershipEnd)
  let admittedLabel=if identity=="qbittorrent":validTorrentConfinementLabel(label)
    else:validNamedDispatchLabel(label,identity) and
      (identity!="chatgpt" or label=="labwc-chatgpt (enforce)\n")
  check(admittedLabel,"workload.ipc","enforced workload launch domain required")
  let sessionPath=admittedUserSessionCgroup(membership,identity,peer.uid)
  var admittedGroups:seq[uint32]
  for i in 0..<n:admittedGroups.add(groups[i])
  # Reauthentication must preserve the initial query's exact identity.
  # Never replace the previously authenticated credentials with new facts.
  if peer.identity.len!=0:
    check(peer.identity==identity and peer.label==label and
      peer.membership==membership and peer.sessionPath==sessionPath and
      peer.groups==admittedGroups,"workload.ipc","authenticated session changed")
  else:
    peer.identity=identity
    peer.label=label
    peer.membership=membership
    peer.sessionPath=sessionPath
    peer.groups=admittedGroups
  check(workloadPeerLive(peer),"workload.ipc","peer retired")

proc authenticateServiceWorkload*(peer:var WorkloadPeer; identity:string) =
  ## Distinct service authenticator for Codex and Podman lease helpers.
  ## Never reuses the desktop sandbox-supervisor executable or label test.
  check(workloadPeerLive(peer) and registeredServiceLease(identity),
    "workload.ipc","unregistered service peer")
  let executable = case identity
    of "codex": "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-veth-acquire"
    of "podman": "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/app-veth-podman-acquire"
    else: ""
  check(executable.len>0,"workload.ipc","unsupported service executable")
  var label=newString(256)
  var membership=newString(65536)
  var groups:array[256,uint32]
  let n=factsRaw(peer.pidfd,peer.pid,peer.uid,peer.gid,executable.cstring,
    addr label[0],csize_t(label.len),addr membership[0],
    csize_t(membership.len),addr groups[0],csize_t(groups.len))
  check(n>=0 and int(n)<=groups.len,"workload.ipc","pinned service executable or credentials changed")
  let labelEnd=label.find('\0')
  let membershipEnd=membership.find('\0')
  check(labelEnd>0 and membershipEnd>0,"workload.ipc","invalid service peer facts")
  label.setLen(labelEnd)
  membership.setLen(membershipEnd)
  let admittedLabel = case identity
    of "codex": label == "codex-wrapper (enforce)\n"
    of "podman": label == "app-veth-podman (enforce)\n"
    else: false
  check(admittedLabel,"workload.ipc","enforced service domain required")
  check(membership.startsWith("0::/"),"workload.ipc","invalid service cgroup membership")
  var admittedGroups:seq[uint32]
  for i in 0..<n:admittedGroups.add(groups[i])
  if peer.identity.len!=0:
    check(peer.identity==identity and peer.label==label and
      peer.membership==membership and peer.groups==admittedGroups,
      "workload.ipc","authenticated service session changed")
  else:
    peer.identity=identity
    peer.label=label
    peer.membership=membership
    peer.sessionPath=membership[3..^1].strip()
    peer.groups=admittedGroups
  check(workloadPeerLive(peer),"workload.ipc","service peer retired")

proc authenticateConfiguredWorkload*(peer:var WorkloadPeer; desktopId:string) =
  ## Distinct authenticator for explicitly enrolled configured desktop clients.
  check(workloadPeerLive(peer) and validConfiguredDesktopId(desktopId),
    "workload.ipc","unregistered configured peer")
  const executable = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-configured-supervisor"
  var label=newString(256)
  var membership=newString(65536)
  var groups:array[256,uint32]
  let n=factsRaw(peer.pidfd,peer.pid,peer.uid,peer.gid,executable.cstring,
    addr label[0],csize_t(label.len),addr membership[0],
    csize_t(membership.len),addr groups[0],csize_t(groups.len))
  check(n>=0 and int(n)<=groups.len,"workload.ipc","pinned configured executable or credentials changed")
  let labelEnd=label.find('\0')
  let membershipEnd=membership.find('\0')
  check(labelEnd>0 and membershipEnd>0,"workload.ipc","invalid configured peer facts")
  label.setLen(labelEnd)
  membership.setLen(membershipEnd)
  check(label in ["labwc-configured-supervisor (enforce)\n", "labwc-app (enforce)\n"],
    "workload.ipc","enforced configured domain required")
  check(membership.startsWith("0::/user.slice/user-" & $peer.uid & ".slice/"),
    "workload.ipc","invalid configured user session cgroup")
  var admittedGroups:seq[uint32]
  for i in 0..<n:admittedGroups.add(groups[i])
  if peer.identity.len!=0:
    check(peer.identity==desktopId and peer.label==label and
      peer.membership==membership and peer.groups==admittedGroups,
      "workload.ipc","authenticated configured session changed")
  else:
    peer.identity=desktopId
    peer.label=label
    peer.membership=membership
    peer.sessionPath=membership[3..^1].strip()
    peer.groups=admittedGroups
  check(workloadPeerLive(peer),"workload.ipc","configured peer retired")

proc authenticateWebAppWorkload*(peer: var WorkloadPeer; appId, instance: string) =
  ## Distinct authenticator for Forky WPE Web Apps supervisor handoffs.
  ## Requires exact labwc-sandbox-supervisor executable, enforcing
  ## labwc-webapp-supervisor domain, and XDG app user session cgroup.
  check(workloadPeerLive(peer) and validWebAppId(appId) and validWebAppInstance(instance),
    "workload.ipc", "unregistered webapp peer")
  const executable = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-sandbox-supervisor"
  var label = newString(256)
  var membership = newString(65536)
  var groups: array[256, uint32]
  let n = factsRaw(peer.pidfd, peer.pid, peer.uid, peer.gid, executable.cstring,
    addr label[0], csize_t(label.len), addr membership[0],
    csize_t(membership.len), addr groups[0], csize_t(groups.len))
  check(n >= 0 and int(n) <= groups.len, "workload.ipc", "pinned webapp executable or credentials changed")
  let labelEnd = label.find('\0')
  let membershipEnd = membership.find('\0')
  check(labelEnd > 0 and membershipEnd > 0, "workload.ipc", "invalid webapp peer facts")
  label.setLen(labelEnd)
  membership.setLen(membershipEnd)
  check(validWebAppSupervisorLabel(label), "workload.ipc", "enforced webapp supervisor domain required")
  let sessionPath = admittedWebAppSessionCgroup(membership, appId, instance, peer.uid)
  var admittedGroups: seq[uint32]
  for i in 0..<n: admittedGroups.add(groups[i])
  if peer.isWebApp:
    check(peer.identity == "webapp" and peer.webappId == appId and
      peer.webappInstance == instance and peer.label == label and
      peer.membership == membership and peer.sessionPath == sessionPath and
      peer.groups == admittedGroups, "workload.ipc", "authenticated webapp session changed")
  else:
    check(peer.identity.len == 0, "workload.ipc", "reused peer identity for webapp")
    peer.isWebApp = true
    peer.identity = "webapp"
    peer.webappId = appId
    peer.webappInstance = instance
    peer.label = label
    peer.membership = membership
    peer.sessionPath = sessionPath
    peer.groups = admittedGroups
  check(workloadPeerLive(peer), "workload.ipc", "webapp peer retired")

proc verifyAuthenticatedWorkload*(peer:WorkloadPeer; identity:string):bool =
  ## A live pidfd and open channel alone do not prove that the original
  ## executable, credentials, enforcing domain and manager leaf survived.
  ## Never enroll an unbound peer through an inventory/release check.
  if identity.len==0:return false
  if peer.isWebApp:
    if peer.identity != "webapp" or not identity.startsWith("webapp-"): return false
    var observed = peer
    try:
      authenticateWebAppWorkload(observed, peer.webappId, peer.webappInstance)
      return true
    except CatchableError:
      return false
  if peer.identity!=identity:return false
  var observed=peer
  try:
    if registeredServiceLease(identity):
      authenticateServiceWorkload(observed,identity)
    elif identity.endsWith(".desktop"):
      authenticateConfiguredWorkload(observed,identity)
    else:
      authenticateWorkload(observed,identity)
    true
  except CatchableError:false

proc workloadRightCount(frame:WorkloadFrame):int =
  case frame.operation
  of woLaunch, woWebAppLaunch:4
  of woTorrentLaunch:5
  of woAttach:2
  of woServiceEnroll:
    if frame.identity=="codex": 2 else: 1
  of woConfiguredEnroll:2
  else:0

proc readWorkload*(fd:cint; frame:var WorkloadFrame; rights:var WorkloadRights;
                   pid=0'u32; uid=0'u32; gid=0'u32):int =
  closeWorkloadRights(rights)
  var raw=newString(maxWorkloadFrame)
  var nRights:cint
  let n=recvRaw(fd,addr raw[0],csize_t(raw.len),addr rights.fds[0],addr nRights,
    pid,uid,gid,(if pid!=0: 1.cint else: 0.cint))
  if n<=0:return int(n)
  rights.count=int(nRights)
  try:
    raw.setLen(int(n))
    frame=decodeWorkload(raw)
    check(rights.count==workloadRightCount(frame),"workload.ipc","wrong number of descriptors")
    return 1
  except CatchableError:
    closeWorkloadRights(rights)
    return -1

proc sendWorkload*(fd:cint; frame:WorkloadFrame; rights:openArray[cint]=[]):int =
  let raw=encodeWorkload(frame)
  check(rights.len==workloadRightCount(frame),"workload.ipc","wrong number of descriptors")
  let data=if rights.len==0:nil else:unsafeAddr rights[0]
  int(sendRaw(fd,unsafeAddr raw[0],csize_t(raw.len),data,csize_t(rights.len)))

proc awaitWorkload*(fd:cint; deadline:int64; cancel:openArray[cint]):WorkloadFrame =
  let ptrCancel=if cancel.len==0:nil else:unsafeAddr cancel[0]
  var rights:WorkloadRights
  defer:closeWorkloadRights(rights)
  while remainingMillis(deadline)>0:
    check(waitReadRaw(fd,deadline,ptrCancel,csize_t(cancel.len))==0,
      "workload.ipc","reply unavailable")
    let state=readWorkload(fd,result,rights)
    if state == -2:continue
    check(state==1 and rights.count==0,"workload.ipc","invalid reply")
    return
  reject("workload.ipc","reply deadline")

proc sendWorkloadUntil*(fd:cint; frame:WorkloadFrame; rights:openArray[cint];
                        deadline:int64; cancel:openArray[cint]) =
  let ptrCancel=if cancel.len==0:nil else:unsafeAddr cancel[0]
  while remainingMillis(deadline)>0:
    check(waitRaw(fd,cshort(POLLOUT),deadline,ptrCancel,csize_t(cancel.len))==0,
      "workload.ipc","request unavailable")
    let state=sendWorkload(fd,frame,rights)
    if state == -2:continue
    check(state==0,"workload.ipc","request outcome uncertain")
    return
  reject("workload.ipc","request deadline")

proc connectWorkload*(deadline:int64; cancel:openArray[cint] = []):cint =
  result=connectBroker(policyAnchor.cstring,"__INSTALLER_PATH_DIR_RUN__",workloadDirectory.cstring,
    workloadSocket.cstring,deadline,cancel)
  if result<3 or rootPeerRaw(result)!=1:
    if result>=3:discard posix.close(result)
    raise newException(BrokerUnavailableError,
      "managed-network schema 2: workload.ipc: native enforced broker unavailable")

proc verifyWorkloadAttachment*(supervisor,init,netfd,hostfd:cint;
                               hostdev,hostino:uint64; group:string; uid:uint32;
                               host:bool):tuple[device,inode:uint64] =
  ## The cgroup path is derived by the broker from its pinned leaf.
  ## Neither an authenticated launcher nor the namespace FD grants a
  ## host-network exemption. Topology is the pinned generation selection.
  check(group.len in 2..4090 and group[0]=='/' and '\0' notin group and '\n' notin group and
    attachIdentityRaw(supervisor,init,netfd,hostfd,hostdev,hostino,group.cstring,
      uid,(if host: 1.cint else: 0.cint),addr result.device,addr result.inode)==1,
    "workload.ipc","blocked sandbox namespace/cgroup identity changed")

proc verifyBlockedInitAttachment*(init,netfd,hostfd:cint;
                                  hostdev,hostino:uint64; group:string; uid:uint32;
                                  host:bool):tuple[device,inode:uint64] =
  ## Independently re-verify an authenticated blocked init task after atomic
  ## migration into a broker-owned leaf cgroup.
  check(group.len in 2..4090 and group[0]=='/' and '\0' notin group and '\n' notin group and
    initIdentityRaw(init,netfd,hostfd,hostdev,hostino,group.cstring,
      uid,(if host: 1.cint else: 0.cint),addr result.device,addr result.inode)==1,
    "workload.ipc","migrated sandbox init namespace/cgroup identity changed")

proc verifiedWorkloadChannel*(fd:cint):bool =
  fd>=3 and rootPeerRaw(fd)==1

proc workloadIpcSelfTest*():bool =
  if deadEntrySelfTestRaw()!=1 or workloadSocket==legacyWorkloadSocket:return false
  let generation=repeat('a',64)
  let revision=repeat('b',64)
  for frame in [WorkloadFrame(operation:woQuery,identity:"chromium"),
      WorkloadFrame(operation:woServiceQuery,identity:"codex"),
      WorkloadFrame(operation:woConfiguredQuery,identity:"example.desktop"),
      WorkloadFrame(operation:woGeneration,identity:"chromium",generation:generation,policyRevision:revision),
      WorkloadFrame(operation:woGeneration,identity:"codex",generation:generation,policyRevision:revision,topology:"private"),
      WorkloadFrame(operation:woLaunch,identity:"chromium",generation:generation,policyRevision:revision),
      WorkloadFrame(operation:woTorrentLaunch,identity:"qbittorrent",generation:generation,policyRevision:revision),
      WorkloadFrame(operation:woServiceEnroll,identity:"codex",generation:generation,policyRevision:revision),
      WorkloadFrame(operation:woConfiguredEnroll,identity:"example.desktop",generation:generation,policyRevision:revision),
      WorkloadFrame(operation:woWebAppQuery,webappId:"mail-1",webappInstance:repeat('c',32),webappProfile:"browser",webappOnline:true),
      WorkloadFrame(operation:woWebAppQuery,webappId:"mail-1",webappInstance:repeat('c',32),webappProfile:"",webappOnline:false),
      WorkloadFrame(operation:woWebAppLaunch,webappId:"mail-1",webappInstance:repeat('c',32),webappProfile:"browser_tun",webappOnline:true,generation:generation,policyRevision:revision),
      WorkloadFrame(operation:woGeneration,identity:"webapp",generation:generation,policyRevision:revision,topology:"private"),
      WorkloadFrame(operation:woPrepare,identity:"webapp",generation:generation,policyRevision:revision,
        topology:"isolated",dns:"-",dnsPort:0,dnsMode:"none"),
      WorkloadFrame(operation:woPrepare,identity:"chromium",generation:generation,policyRevision:revision,
        topology:"host",dns:"127.0.0.53",dnsPort:53,dnsMode:"local"),
      WorkloadFrame(operation:woPrepare,identity:"chromium",generation:generation,policyRevision:revision,
        topology:"host",dns:"127.0.0.54",dnsPort:5354,dnsMode:"private"),
      WorkloadFrame(operation:woPrepare,identity:"chromium",generation:generation,policyRevision:revision,
        topology:"host",dns:"::1",dnsPort:53,dnsMode:"local"),
      WorkloadFrame(operation:woPrepare,identity:"chromium",generation:generation,policyRevision:revision,
        topology:"private",dns:"10.0.2.3",dnsPort:5354,dnsMode:"private"),
      WorkloadFrame(operation:woPrepare,identity:"chromium",generation:generation,policyRevision:revision,
        topology:"private",dns:"fd12:3456:789a::53",dnsPort:5354,dnsMode:"private"),
      WorkloadFrame(operation:woPrepare,identity:"chromium",generation:generation,policyRevision:revision,
        topology:"private",dns:"10.0.2.3,fd12:3456:789a::53",dnsPort:5354,dnsMode:"private"),
      WorkloadFrame(operation:woPrepare,identity:"chromium",generation:generation,policyRevision:revision,
        topology:"isolated",dns:"-",dnsPort:0,dnsMode:"none"),
      WorkloadFrame(operation:woAttach,generation:generation,policyRevision:revision),
      WorkloadFrame(operation:woReady,generation:generation,policyRevision:revision,
        topology:"private",dns:"10.0.2.3",dnsPort:5354,dnsMode:"private"),
      WorkloadFrame(operation:woReady,generation:generation,policyRevision:revision,
        topology:"isolated",dns:"-",dnsPort:0,dnsMode:"none"),
      WorkloadFrame(operation:woExit,status:125),WorkloadFrame(operation:woDenied)]:
    if decodeWorkload(encodeWorkload(frame))!=frame:return false
  for raw in ["MN2 configured-query local.webapp.mail.desktop\n",
      "MN2 configured-query LOCAL.WEBAPP.mail.desktop\n",
      "MN2 configured-enroll local.webapp.mail.desktop " & generation & " " & revision & "\n",
      "MN2 generation local.webapp.mail.desktop " & generation & " " & revision & "\n",
      "MN2 webapp-query BadId " & repeat('c',32) & " browser online\n",
      "MN2 webapp-query mail short browser online\n",
      "MN2 webapp-query mail " & repeat('c',32) & " browser invalid\n",
      "MN2 webapp-launch mail " & repeat('c',32) & " ../bad online " & generation & " " & revision & "\n",
      "MN1 denied\n","MN2 query ../x\n","MN2 query chromium " & generation & "\n",
      "MN2 generation chromium\n","MN2 generation chromium " & generation & "\n",
      "MN2 launch ../x " & generation & " " & revision & "\n",
      "MN2 launch qbittorrent " & generation & " " & revision & "\n",
      "MN2 torrent-launch chromium " & generation & " " & revision & "\n",
      "MN2 launch chromium " & generation & " host\n","MN2 attach " & generation & " 1000\n",
      "MN2 prepare chromium " & generation & " " & revision & " isolated 127.0.0.53 53 local\n",
      "MN2 prepare chromium " & generation & " " & revision & " isolated ::1 53 local\n",
      "MN2 prepare chromium " & generation & " " & revision & " private ::1 53 local\n",
      "MN2 prepare chromium " & generation & " " & revision & " host fd12:3456:789a::53 53 local\n",
      "MN2 prepare chromium " & generation & " " & revision & " private ::ffff:10.0.2.3 53 private\n",
      "MN2 prepare chromium " & generation & " " & revision & " private fe80::1%eth0 53 private\n",
      "MN2 prepare chromium " & generation & " " & revision & " private 2001:db8::53 53 private\n",
      "MN2 prepare chromium " & generation & " " & revision & " host 127.0.0.54 53 local\n",
      "MN2 prepare chromium " & generation & " " & revision & " private 8.8.8.8 53 private\n",
      "MN2 prepare chromium " & generation & " " & revision & " private fd12:3456:789a::53,10.0.2.3 53 private\n",
      "MN2 prepare chromium " & generation & " " & revision & " private 10.0.2.3,10.0.2.4 53 private\n",
      "MN2 prepare chromium " & generation & " " & revision & " private 10.0.2.3, 53 private\n",
      "MN2 prepare " & generation & " host 127.0.0.53\n",
      "MN2 exit 999\n","MN2 exit 01\n","MN2 denied x\n"]:
    var refused=false
    try:discard decodeWorkload(raw)
    except ValueError:refused=true
    if not refused:return false
  workloadResolverContents("10.0.2.3,fd12:3456:789a::53","private","private")==
    "nameserver 10.0.2.3\nnameserver fd12:3456:789a::53\noptions timeout:2 attempts:3\n"
