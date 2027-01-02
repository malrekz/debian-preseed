/* Linux filesystem boundary for terminal transfer owners. No mount namespace,
 * no root privileges, no fallback when the kernel cannot enforce Landlock. */
#ifndef _GNU_SOURCE
#define _GNU_SOURCE
#endif
#include <errno.h>
#include <fcntl.h>
#include <linux/landlock.h>
#include <linux/openat2.h>
#include <linux/filter.h>
#include <linux/seccomp.h>
#include <linux/audit.h>
#include <stddef.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/random.h>
#include <sys/resource.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/types.h>
#include <sys/xattr.h>
#include <time.h>
#include <termios.h>
#include <sys/wait.h>
#include <sys/signalfd.h>
#include <poll.h>
#include <pwd.h>
#include <signal.h>
#include <unistd.h>
#include <dirent.h>
#include <limits.h>

#ifndef LANDLOCK_ACCESS_FS_TRUNCATE
#define LANDLOCK_ACCESS_FS_TRUNCATE (1ULL << 14)
#endif
#ifndef LANDLOCK_ACCESS_FS_REFER
#define LANDLOCK_ACCESS_FS_REFER (1ULL << 13)
#endif
#ifndef LANDLOCK_ACCESS_FS_IOCTL_DEV
#define LANDLOCK_ACCESS_FS_IOCTL_DEV (1ULL << 15)
#endif
#ifndef STATX_MNT_ID
#define STATX_MNT_ID 0x1000U
#endif
#define READ_FS (LANDLOCK_ACCESS_FS_READ_FILE | LANDLOCK_ACCESS_FS_READ_DIR)
#define WRITE_FS (LANDLOCK_ACCESS_FS_WRITE_FILE | LANDLOCK_ACCESS_FS_TRUNCATE | LANDLOCK_ACCESS_FS_REMOVE_DIR | LANDLOCK_ACCESS_FS_REMOVE_FILE | LANDLOCK_ACCESS_FS_MAKE_DIR | LANDLOCK_ACCESS_FS_MAKE_REG | LANDLOCK_ACCESS_FS_REFER)
#define ALL_FS (READ_FS | WRITE_FS | LANDLOCK_ACCESS_FS_EXECUTE | LANDLOCK_ACCESS_FS_MAKE_CHAR | LANDLOCK_ACCESS_FS_MAKE_SOCK | LANDLOCK_ACCESS_FS_MAKE_FIFO | LANDLOCK_ACCESS_FS_MAKE_BLOCK | LANDLOCK_ACCESS_FS_MAKE_SYM)
static int deny(void) { errno = EPERM; return -1; }
static int clean_path(const char *p) {
    if (!p || *p != '/' || strlen(p) >= PATH_MAX) return 0;
    if (!p[1] || p[strlen(p)-1] == '/') return 0;
    for (const char *q = p+1; *q;) {
        const char *end = strchr(q, '/');
        size_t n = end ? (size_t)(end-q) : strlen(q);
        if (!n || (n==1 && q[0]=='.') || (n==2 && q[0]=='.' && q[1]=='.')) return 0;
        for (size_t i=0; i<n; ++i) if ((unsigned char)q[i]<32 || q[i]==127) return 0;
        if (!end) break;
        q = end+1;
    }
    return 1;
}
static int component(const char *p) {
    if (!p || !*p || strlen(p)>200 || !strcmp(p,".") || !strcmp(p,"..")) return 0;
    for (;*p;++p) if (*p=='/' || *p=='\\' || (unsigned char)*p<32 || *p==127) return 0;
    return 1;
}
static int beneath(const char *path,const char *root) {
    size_t n=strlen(root); return !strncmp(path,root,n) && (!path[n] || path[n]=='/');
}
static int open_checked(int parent,const char *path,int flags,uint64_t extra) {
    struct open_how how={.flags=(uint64_t)(unsigned int)(flags|O_CLOEXEC),.resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS|extra};
    return (int)syscall(SYS_openat2,parent,path,&how,sizeof how);
}
static int dir_at(int parent,const char *p,uint64_t extra) {
    return open_checked(parent,p,O_RDONLY|O_DIRECTORY,extra);
}
static int mount_id(int fd,uint64_t *id) {
    struct statx st={0};
    if (statx(fd,"",AT_EMPTY_PATH,STATX_MNT_ID,&st) || !(st.stx_mask&STATX_MNT_ID)) return -1;
    *id=st.stx_mnt_id; return 0;
}
static int account(struct passwd **pw) {
    if (!getuid() || getuid()!=geteuid()) return deny();
    *pw=getpwuid(getuid());
    if (!*pw || !clean_path((*pw)->pw_dir) || !component((*pw)->pw_name)) return deny();
    if (beneath((*pw)->pw_dir,"/usr") || beneath((*pw)->pw_dir,"/etc") || beneath((*pw)->pw_dir,"/run") || beneath((*pw)->pw_dir,"/tmp") || beneath((*pw)->pw_dir,"/var") || beneath((*pw)->pw_dir,"/root")) return deny();
    return 0;
}
int transfer_home(char *out,size_t cap) {
    struct passwd *pw;
    if (account(&pw) || strlen(pw->pw_dir)>=cap) return -1;
    memcpy(out,pw->pw_dir,strlen(pw->pw_dir)+1); return 0;
}
int transfer_destination(const char *path) {
    struct passwd *pw; struct stat st; int base=-1, volume=-1, fd=-1;
    if (account(&pw) || !clean_path(path)) return deny();
    if (beneath(path,pw->pw_dir)) {
        base=dir_at(AT_FDCWD,pw->pw_dir,0);
        if (base<0 || fstat(base,&st) || st.st_uid!=getuid()) goto done;
        const char *rel=path+strlen(pw->pw_dir);
        fd=dir_at(base,*rel?rel+1:".",RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    } else {
        char root[PATH_MAX];
        int n=snprintf(root,sizeof root,"/run/media/%s",pw->pw_name);
        if (n<0 || (size_t)n>=sizeof root || !beneath(path,root) || path[n]!='/') return deny();
        const char *rel=path+n+1,*slash=strchr(rel,'/');
        size_t len=slash?(size_t)(slash-rel):strlen(rel);
        char name[NAME_MAX+1]; uint64_t parent_id,volume_id;
        if (!len || len>NAME_MAX) return deny();
        memcpy(name,rel,len); name[len]=0;
        base=dir_at(AT_FDCWD,root,0);
        if (base<0) goto done;
        volume=dir_at(base,name,RESOLVE_BENEATH);
        if (volume<0 || mount_id(base,&parent_id) || mount_id(volume,&volume_id) || parent_id==volume_id) { errno=EPERM; goto done; }
        fd=dir_at(volume,slash?slash+1:".",RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    }
    if (fd>=0 && (fstat(fd,&st)||st.st_uid!=getuid()||(st.st_mode&0022)||faccessat(fd,".",W_OK|X_OK,AT_EACCESS))) {
        close(fd); fd=-1; errno=EPERM;
    }
done:
    if (volume>=0) close(volume);
    if (base>=0) close(base);
    return fd;
}
/* For archive creation, do not archive special files, symlinks, or mounted
 * subtrees. Open each directory beneath its already admitted parent. */
static int source_tree(int fd,unsigned depth,uint64_t *count) {
    if (depth>128) return deny();
    int scan=dir_at(fd,".",RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    if (scan<0) return -1;
    DIR *d=fdopendir(scan); if (!d) { close(scan); return -1; }
    struct dirent *e; int rc=0;
    for (;;) {
        errno=0; e=readdir(d); if (!e) { if (errno) rc=-1; break; }
        if (!strcmp(e->d_name,".")||!strcmp(e->d_name,"..")) continue;
        struct stat st;
        if (++*count>1000000||fstatat(fd,e->d_name,&st,AT_SYMLINK_NOFOLLOW)) { rc=deny(); break; }
        if (S_ISDIR(st.st_mode)) {
            int sub=dir_at(fd,e->d_name,RESOLVE_BENEATH|RESOLVE_NO_XDEV);
            if (sub<0) { rc=-1; break; }
            rc=source_tree(sub,depth+1,count); close(sub); if (rc) break;
        } else if (!S_ISREG(st.st_mode)||st.st_nlink!=1) { rc=deny(); break; }
    }
    closedir(d); return rc;
}
int transfer_input(const char *path,int directory_ok,int torrent) {
    struct stat st;
    if (!clean_path(path)) return deny();
    int fd=open_checked(AT_FDCWD,path,O_PATH,0);
    if (fd<0) return -1;
    if (fstat(fd,&st) || !(S_ISREG(st.st_mode)||(directory_ok&&S_ISDIR(st.st_mode))) ||
        (torrent && (!S_ISREG(st.st_mode)||st.st_size<=0||st.st_size>16*1024*1024||(st.st_mode&0022)))) {
        close(fd); return deny();
    }
    if (directory_ok) {
        uint64_t count=0;
        if ((S_ISDIR(st.st_mode)&&source_tree(fd,0,&count)) || (S_ISREG(st.st_mode)&&st.st_nlink!=1)) { close(fd); return deny(); }
    }
    return fd;
}
int transfer_stage(int dest,char *out,size_t cap) {
    if (cap<35) return deny();
    unsigned char r[12];
    for (int tries=0;tries<8;++tries) {
        if (getrandom(r,sizeof r,0)!=(ssize_t)sizeof r) return -1;
        memcpy(out,".transfer-",10);
        for (size_t i=0;i<sizeof r;++i) snprintf(out+10+2*i,3,"%02x",r[i]);
        if (!mkdirat(dest,out,0700)) {
            int fd=dir_at(dest,out,RESOLVE_BENEATH|RESOLVE_NO_XDEV);
            struct stat st;
            if (fd>=0 && (fstat(fd,&st)||st.st_uid!=getuid()||(st.st_mode&0077))) {
                close(fd); fd=-1; errno=EPERM;
            }
            if (fd<0) { int err=errno; unlinkat(dest,out,AT_REMOVEDIR); errno=err; }
            return fd;
        }
        if (errno!=EEXIST) return -1;
    }
    return -1;
}
static int land_rule(int rs,int fd,uint64_t access) {
    struct stat st;
    if (fstat(fd,&st)) return -1;
    if (!S_ISDIR(st.st_mode)) access &= LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_WRITE_FILE|LANDLOCK_ACCESS_FS_EXECUTE|LANDLOCK_ACCESS_FS_TRUNCATE;
    if (!access) return 0;
    struct landlock_path_beneath_attr a={.allowed_access=access,.parent_fd=fd};
    return (int)syscall(SYS_landlock_add_rule,rs,LANDLOCK_RULE_PATH_BENEATH,&a,0);
}
static int path_rule(int rs,const char *path,uint64_t access,int optional) {
    int fd=open(path,O_PATH|O_CLOEXEC);
    if (fd<0) return optional&&errno==ENOENT?0:-1;
    int rc=land_rule(rs,fd,access); close(fd); return rc;
}
static int sandbox(int stage,int input,int network) {
    int abi=(int)syscall(SYS_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION);
    if (abi<3) return deny();
    struct landlock_ruleset_attr a={.handled_access_fs=ALL_FS};
    int rs=(int)syscall(SYS_landlock_create_ruleset,&a,sizeof a,0);
    if (rs<0) return -1;
    int rc=-1;
    if (land_rule(rs,stage,READ_FS|WRITE_FS) || (input>=0&&land_rule(rs,input,READ_FS))) goto done;
    if (input>=0) {
        /* Codecs may enumerate the selected file's parent to locate it.
         * Directory enumeration is allowed, but other file contents are not. */
        char descriptor[64],path[PATH_MAX];
        int n=snprintf(descriptor,sizeof descriptor,"/proc/self/fd/%d",input);
        if (n<=0||(size_t)n>=sizeof descriptor) goto done;
        ssize_t size=readlink(descriptor,path,sizeof path-1);
        if (size<=0||(size_t)size>=sizeof path-1) goto done;
        path[size]=0; char *slash=strrchr(path,'/');
        if (!slash) goto done;
        if (slash==path) slash[1]=0; else *slash=0;
        if (path_rule(rs,path,LANDLOCK_ACCESS_FS_READ_DIR,0)) goto done;
    }
    const char *system[]={"/usr","/lib","/lib64","/bin","/sbin"};
    for (size_t i=0;i<sizeof system/sizeof *system;++i) if (path_rule(rs,system[i],READ_FS|LANDLOCK_ACCESS_FS_EXECUTE,1)) goto done;
    const char *common[]={"/etc/ld.so.cache","/etc/localtime","/etc/nsswitch.conf","/etc/passwd","/etc/group"};
    for (size_t i=0;i<sizeof common/sizeof *common;++i) if (path_rule(rs,common[i],READ_FS,1)) goto done;
    const char *devices[]={"/dev/null","/dev/zero","/dev/urandom","/dev/random","/dev/tty"};
    for (size_t i=0;i<sizeof devices/sizeof *devices;++i) if (path_rule(rs,devices[i],LANDLOCK_ACCESS_FS_READ_FILE|LANDLOCK_ACCESS_FS_WRITE_FILE,1)) goto done;
    if (network) {
        const char *net[]={"/etc/resolv.conf","/etc/hosts","/etc/gai.conf","/etc/ssl/certs","/etc/host.conf","/etc/services","/etc/protocols","/proc/net"};
        for (size_t i=0;i<sizeof net/sizeof *net;++i) if (path_rule(rs,net[i],READ_FS,1)) goto done;
    }
    if (prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0) || syscall(SYS_landlock_restrict_self,rs,0)) goto done;
    rc=0;
done:
    close(rs); return rc;
}
static int write_all(int fd,const void *buf,size_t len) {
    const unsigned char *p=(const unsigned char *)buf;
    while (len) {
        ssize_t n=write(fd,p,len);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        p+=(size_t)n;
        len-=(size_t)n;
    }
    return 0;
}
static int read_passphrase(const char *prompt,char *out,size_t cap) {
    if (!out || cap<2) return -1;
    out[0]=0;
    int tty=open("/dev/tty",O_RDWR|O_NOCTTY|O_CLOEXEC);
    int fd=tty>=0?tty:STDIN_FILENO;
    struct termios saved,noecho;
    int has_tty=(tcgetattr(fd,&saved)==0);
    if (has_tty) {
        noecho=saved;
        noecho.c_lflag&=~(tcflag_t)ECHO;
        if (tcsetattr(fd,TCSAFLUSH,&noecho)) {
            if (tty>=0) close(tty);
            return -1;
        }
        if (prompt && *prompt) (void)write_all(fd,prompt,strlen(prompt));
    }
    size_t used=0;
    int rc=-1;
    for (;;) {
        char ch=0;
        ssize_t n=read(fd,&ch,1);
        if (n<0 && errno==EINTR) continue;
        if (n<0) goto done;
        if (n==0 || ch=='\n' || ch=='\r') { rc=0; break; }
        if (used+1>=cap) { rc=-2; break; }
        out[used++]=ch;
    }
    out[used]=0;
done:
    if (has_tty) {
        (void)tcsetattr(fd,TCSAFLUSH,&saved);
        (void)write_all(fd,"\n",1);
    }
    if (tty>=0) close(tty);
    if (rc!=0) explicit_bzero(out,cap);
    return rc;
}
/* No archive codec may open network sockets (including a host agent). */
static int no_network(void) {
    struct sock_filter f[]={
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,arch)),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,AUDIT_ARCH_X86_64,1,0),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_STMT(BPF_LD|BPF_W|BPF_ABS,offsetof(struct seccomp_data,nr)),
        BPF_JUMP(BPF_JMP|BPF_JGE|BPF_K,0x40000000U,0,1), BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_KILL_PROCESS),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_socket,0,1), BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_JUMP(BPF_JMP|BPF_JEQ|BPF_K,SYS_socketpair,0,1), BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ERRNO|EPERM),
        BPF_STMT(BPF_RET|BPF_K,SECCOMP_RET_ALLOW)};
    struct sock_fprog p={.len=(unsigned short)(sizeof f/sizeof *f),.filter=f};
    return (int)syscall(SYS_seccomp,SECCOMP_SET_MODE_FILTER,0,&p);
}
static int limit(int resource,rlim_t maximum) {
    struct rlimit r;
    if (getrlimit(resource,&r)) return -1;
    if (r.rlim_max>maximum) r.rlim_max=maximum;
    if (r.rlim_cur>r.rlim_max) r.rlim_cur=r.rlim_max;
    return setrlimit(resource,&r);
}
/* The single-threaded terminal owner is the only waiter for this direct
 * child. Keep the existing foreground process group for interactive engines;
 * cancellation must never signal a recycled PID or the terminal owner itself. */
#define TRANSFER_CANCEL_GRACE_MS 3000
#define TRANSFER_REAP_GRACE_MS 3000
static int64_t transfer_now_ms(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int transfer_reap(pid_t pid,int *status) {
    pid_t rc;
    do { rc=waitpid(pid,status,WNOHANG); } while (rc<0 && errno==EINTR);
    if (rc==pid) return 1;
    return rc==0?0:-1;
}
static int transfer_signal_child(int pin,pid_t pid,int sig) {
    /* The numeric fallback is exclusively for our own still-unreaped child
     * when pidfd acquisition failed. No asynchronous signal handler reaps. */
    int rc;
    do { rc=pin>=0?(int)syscall(SYS_pidfd_send_signal,pin,sig,NULL,0):kill(pid,sig); }
    while (rc<0 && errno==EINTR);
    return !rc||errno==ESRCH?0:-1;
}
static int transfer_status(int status) {
    return WIFEXITED(status)?WEXITSTATUS(status):WIFSIGNALED(status)?128+WTERMSIG(status):125;
}
/* Return -1 after a supervision failure with proven retirement, -2 if
 * retirement cannot be proved. The latter requires the owner to exit without
 * publishing or touching the private stage, invoking the child's PDEATHSIG. */
static int transfer_wait_child(pid_t pid,int cancel_fd) {
    int pin=(int)syscall(SYS_pidfd_open,pid,0);
    int failure=pin<0?errno:0, status, cancelled=0, result=-2;
    int64_t deadline=0;
    if (pin>=0) {
        for (;;) {
            int timeout=-1;
            if (cancelled) {
                int64_t now=transfer_now_ms();
                if (now<0 || now>=deadline) break;
                timeout=(int)(deadline-now);
            }
            struct pollfd fds[2]={{pin,POLLIN,0},{cancel_fd,POLLIN,0}};
            int rc=poll(fds,2,timeout);
            if (rc<0 && errno==EINTR) continue;
            if (rc<0) { failure=errno; break; }
            if (!rc) break;
            if ((fds[0].revents|fds[1].revents)&(POLLERR|POLLNVAL) ||
                fds[1].revents&POLLHUP) { failure=EIO; break; }
            /* Cancellation wins over simultaneous completion. The engine may
             * catch the signal and exit zero; never publish that operation. */
            if (fds[1].revents&POLLIN) {
                struct signalfd_siginfo event;
                ssize_t n=read(cancel_fd,&event,sizeof event);
                if (n<0 && (errno==EINTR||errno==EAGAIN)) continue;
                if (n!=(ssize_t)sizeof event ||
                    (event.ssi_signo!=SIGINT && event.ssi_signo!=SIGTERM && event.ssi_signo!=SIGHUP)) {
                    failure=EIO; break;
                }
                if (cancelled) break; /* a second request escalates immediately */
                cancelled=(int)event.ssi_signo;
                if (transfer_signal_child(pin,pid,cancelled)) { failure=errno; break; }
                int64_t now=transfer_now_ms();
                if (now<0) { failure=errno; break; }
                deadline=now+TRANSFER_CANCEL_GRACE_MS;
            }
            if (fds[0].revents&(POLLIN|POLLHUP)) {
                int reaped=transfer_reap(pid,&status);
                if (reaped==1) { result=cancelled?128+cancelled:transfer_status(status); goto done; }
                if (reaped<0) goto done;
            }
        }
    }
    /* A failed pin, wait, or expired cancellation grace never authorizes
     * publication. Establish ownership before the exceptional numeric kill. */
    int reaped=transfer_reap(pid,&status);
    if (reaped==1) { result=cancelled?128+cancelled:-1; goto done; }
    if (reaped<0 || transfer_signal_child(pin,pid,SIGKILL)) goto done;
    int64_t now=transfer_now_ms();
    if (now<0) goto done;
    deadline=now+TRANSFER_REAP_GRACE_MS;
    for (;;) {
        reaped=transfer_reap(pid,&status);
        if (reaped==1) { result=cancelled?128+cancelled:-1; break; }
        if (reaped<0 || (now=transfer_now_ms())<0 || now>=deadline) break;
        int remaining=(int)(deadline-now);
        struct pollfd fd={pin,POLLIN,0};
        /* Only the exceptional failed-pidfd path uses a bounded sleep. */
        int rc=poll(&fd,1,pin>=0?remaining:(remaining<10?remaining:10));
        if (rc<0 && errno!=EINTR) break;
        if (rc>0 && fd.revents&(POLLERR|POLLNVAL)) break;
    }
done:
    if (pin>=0) close(pin);
    if (result<0) errno=result==-2?EIO:(failure?failure:EIO);
    return result;
}
int transfer_run(int stage,int input,int network,int password,char *const argv[],const char *output,int cwd_input) {
    /* close_range starts at 3. An accidentally closed standard descriptor
     * must never turn a stage, source or secret pipe into an inherited stdio FD. */
    if (!argv || !argv[0] || argv[0][0]!='/' || stage<3 || (input!=-1 && input<3) || !output ||
        fcntl(STDIN_FILENO,F_GETFD)<0 || fcntl(STDOUT_FILENO,F_GETFD)<0 ||
        fcntl(STDERR_FILENO,F_GETFD)<0 ||
        (*output && strcmp(output,"/dev/null") && !component(output))) return deny();
    if (cwd_input) {
        struct stat source;
        if (input<0 || fstat(input,&source) || !S_ISDIR(source.st_mode)) return deny();
    }
    struct stat st;
    if (stat(argv[0],&st) || !S_ISREG(st.st_mode)||st.st_uid!=0||(st.st_mode&0022)||!(st.st_mode&0111)) return deny();
    int secret_pipe[2]={-1,-1};
    if (password) {
        char secret[1025];
        int prc=read_passphrase("OpenPGP passphrase: ",secret,sizeof secret);
        if (prc==-2) return deny();
        if (prc!=0) return -1;
        size_t length=strlen(secret);
        if (!length||length>1024) { explicit_bzero(secret,sizeof secret); return deny(); }
        if (password==2) {
            char repeat[1025];
            prc=read_passphrase("Repeat passphrase: ",repeat,sizeof repeat);
            int match=prc==0&&strlen(repeat)==length&&!memcmp(secret,repeat,length);
            explicit_bzero(repeat,sizeof repeat);
            if (!match) { explicit_bzero(secret,sizeof secret); return deny(); }
        }
        if (pipe2(secret_pipe,O_CLOEXEC)) { explicit_bzero(secret,sizeof secret); return -1; }
        int wrc=write_all(secret_pipe[1],secret,length) || write_all(secret_pipe[1],"\n",1);
        explicit_bzero(secret,sizeof secret);
        if (wrc) {
            close(secret_pipe[0]); close(secret_pipe[1]); return -1;
        }
        close(secret_pipe[1]); secret_pipe[1]=-1;
    }
    /* Block before fork: no lost cancellation in the interval before the
     * child PID is known and no handler can race waitpid. SIGCHLD must not
     * inherit SIG_IGN/SA_NOCLDWAIT, which would break direct-child ownership. */
    sigset_t mask,oldmask,childmask;
    struct sigaction action={0},oldchld,oldint,oldterm,oldhup;
    action.sa_handler=SIG_DFL;
    int cancel_fd=-1,mask_set=0,chld_set=0,int_set=0,term_set=0,hup_set=0,result=-1;
    if (sigemptyset(&mask)||sigaddset(&mask,SIGINT)||sigaddset(&mask,SIGTERM)||
        sigaddset(&mask,SIGHUP)||sigemptyset(&action.sa_mask)||
        sigprocmask(SIG_BLOCK,&mask,&oldmask)) goto cleanup;
    mask_set=1;
    if (sigaction(SIGCHLD,&action,&oldchld)) goto cleanup;
    chld_set=1;
    /* Preserve the previous forwarding contract even for inherited SIG_IGN.
     * Signals remain blocked while their dispositions are changed. */
    if (sigaction(SIGINT,&action,&oldint)) goto cleanup;
    int_set=1;
    if (sigaction(SIGTERM,&action,&oldterm)) goto cleanup;
    term_set=1;
    if (sigaction(SIGHUP,&action,&oldhup)) goto cleanup;
    hup_set=1;
    cancel_fd=signalfd(-1,&mask,SFD_CLOEXEC|SFD_NONBLOCK);
    if (cancel_fd<0) goto cleanup;
    childmask=oldmask;
    if (sigdelset(&childmask,SIGINT)||sigdelset(&childmask,SIGTERM)||
        sigdelset(&childmask,SIGHUP)) goto cleanup;
    pid_t parent=getpid(),pid=fork();
    if (pid==0) {
        if (sigprocmask(SIG_SETMASK,&childmask,NULL)) _exit(125);
        umask(077);
        if (secret_pipe[0]>=0 && dup2(secret_pipe[0],STDIN_FILENO)<0) _exit(125);
        if ((password && prctl(PR_SET_DUMPABLE,0,0,0,0)) ||
            prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||fchdir(stage)||
            limit(RLIMIT_CORE,0)||limit(RLIMIT_NOFILE,4096)||limit(RLIMIT_FSIZE,512ULL*1024*1024*1024)||
            (!network&&limit(RLIMIT_AS,8ULL*1024*1024*1024))||sandbox(stage,input,network)||(!network&&no_network())) {
            perror("transfer: mandatory sandbox admission"); _exit(125);
        }
        /* Only the supervisor selects the output leaf. No shell, no user-controlled
         * redirection and no truncation of an existing stage file. */
        if (*output) {
            int out=!strcmp(output,"/dev/null")?open("/dev/null",O_WRONLY|O_CLOEXEC):
                openat(stage,output,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
            if (out<0 || dup2(out,STDOUT_FILENO)<0) { perror("transfer: output"); _exit(125); }
            if (out!=STDOUT_FILENO) close(out);
        }
        if (cwd_input && fchdir(input)) { perror("transfer: source directory"); _exit(125); }
        if (close_range(3,~0U,0)) { perror("transfer: close descriptors"); _exit(125); }
        char *const env[]={"PATH=/usr/bin:/bin","HOME=/nonexistent","LANG=C.UTF-8","LC_ALL=C.UTF-8","TMPDIR=.","TERM=xterm-256color",NULL};
        execve(argv[0],argv,env); perror("transfer: exec"); _exit(126);
    }
    if (pid<0) goto cleanup;
    if (secret_pipe[0]>=0) { close(secret_pipe[0]); secret_pipe[0]=-1; }
    result=transfer_wait_child(pid,cancel_fd);
cleanup:;
    int error=errno;
    if (secret_pipe[0]>=0) close(secret_pipe[0]);
    if (cancel_fd>=0) close(cancel_fd);
    if (hup_set) sigaction(SIGHUP,&oldhup,NULL);
    if (term_set) sigaction(SIGTERM,&oldterm,NULL);
    if (int_set) sigaction(SIGINT,&oldint,NULL);
    if (chld_set) sigaction(SIGCHLD,&oldchld,NULL);
    if (mask_set) sigprocmask(SIG_SETMASK,&oldmask,NULL);
    errno=error;
    return result;
}
/* Reject links, specials, unexpected ownership, excessive count/depth and
 * logical expansion before making the result visible under its final name. */
static int audit(int fd,unsigned depth,uint64_t *count,uint64_t *bytes) {
    if (depth>128) return deny();
    int dupfd=dir_at(fd,".",RESOLVE_BENEATH|RESOLVE_NO_XDEV); if (dupfd<0) return -1;
    DIR *d=fdopendir(dupfd); if (!d) { close(dupfd); return -1; }
    int rc=0; struct dirent *e;
    for (;;) {
        errno=0; e=readdir(d); if (!e) { if (errno) rc=-1; break; }
        if (!strcmp(e->d_name,".")||!strcmp(e->d_name,"..")) continue;
        struct stat st;
        if (++*count>1000000||fstatat(fd,e->d_name,&st,AT_SYMLINK_NOFOLLOW)||st.st_uid!=getuid()||st.st_mode&07000) { rc=deny(); break; }
        if (S_ISDIR(st.st_mode)) {
            int child=dir_at(fd,e->d_name,RESOLVE_BENEATH|RESOLVE_NO_XDEV);
            if (child<0) { rc=-1; break; }
            rc=audit(child,depth+1,count,bytes); close(child); if (rc) break;
        } else if (S_ISREG(st.st_mode)&&st.st_nlink==1&&st.st_size>=0) {
            if ((uint64_t)st.st_size>512ULL*1024*1024*1024-*bytes) { rc=deny(); break; }
            *bytes+=(uint64_t)st.st_size;
        } else { rc=deny(); break; }
    }
    closedir(d); return rc;
}
int transfer_publish(int dest,int stage,const char *stage_name,const char *name,int file_only) {
    struct stat st,actual; uint64_t count=0,bytes=0;
    if (!component(name)||!component(stage_name)||fstat(stage,&actual)||fstatat(dest,stage_name,&st,AT_SYMLINK_NOFOLLOW)||st.st_ino!=actual.st_ino||st.st_dev!=actual.st_dev||audit(stage,0,&count,&bytes)) return deny();
    if (file_only) {
        if (fstatat(stage,name,&st,AT_SYMLINK_NOFOLLOW)||!S_ISREG(st.st_mode)||count!=1) return deny();
        if (syscall(SYS_renameat2,stage,name,dest,name,RENAME_NOREPLACE)) return -1;
        /* Publication already committed. A failed empty-directory cleanup
         * must not report that the final file was never published. */
        (void)unlinkat(dest,stage_name,AT_REMOVEDIR);
    } else if (syscall(SYS_renameat2,dest,stage_name,dest,name,RENAME_NOREPLACE)) return -1;
    return 0;
}
int transfer_audit_directory(int stage,const char *child) {
    if (!component(child)) return deny();
    int fd=dir_at(stage,child,RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    if (fd<0) return -1;
    struct stat st; uint64_t count=0,bytes=0;
    int rc=fstat(fd,&st)||st.st_uid!=getuid()||(st.st_mode&07000)?deny():audit(fd,0,&count,&bytes);
    close(fd); return rc;
}
static int only_child(int stage,const char *child) {
    int fd=dir_at(stage,".",RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    if (fd<0) return -1;
    DIR *d=fdopendir(fd); if (!d) { close(fd); return -1; }
    int found=0,rc=0; struct dirent *e;
    for (;;) {
        errno=0; e=readdir(d); if (!e) { if (errno) rc=-1; break; }
        if (!strcmp(e->d_name,".")||!strcmp(e->d_name,"..")) continue;
        if (strcmp(e->d_name,child)||found) { rc=deny(); break; }
        found=1;
    }
    closedir(d); return rc||!found?deny():0;
}
int transfer_publish_directory(int dest,int stage,const char *stage_name,const char *child,const char *name) {
    struct stat st,actual;
    if (!component(name)||!component(stage_name)||!component(child)||fstat(stage,&actual)||
        fstatat(dest,stage_name,&st,AT_SYMLINK_NOFOLLOW)||st.st_ino!=actual.st_ino||st.st_dev!=actual.st_dev||
        only_child(stage,child)||transfer_audit_directory(stage,child)) return deny();
    if (syscall(SYS_renameat2,stage,child,dest,name,RENAME_NOREPLACE)) return -1;
    (void)unlinkat(dest,stage_name,AT_REMOVEDIR);
    return 0;
}
int transfer_empty_stage(int dest,const char *stage_name) { return unlinkat(dest,stage_name,AT_REMOVEDIR); }
int transfer_mkdir(int stage,const char *name) { if (!component(name)) return deny(); return mkdirat(stage,name,0700); }
static int remove_tree(int fd,unsigned depth) {
    if (depth>128) return deny();
    int copy=dir_at(fd,".",RESOLVE_BENEATH|RESOLVE_NO_XDEV); if (copy<0) return -1;
    DIR *d=fdopendir(copy); if (!d) { close(copy); return -1; }
    struct dirent *e; int rc=0;
    for (;;) {
        errno=0; e=readdir(d); if (!e) { if (errno) rc=-1; break; }
        if (!strcmp(e->d_name,".")||!strcmp(e->d_name,"..")) continue;
        struct stat st;
        if (fstatat(fd,e->d_name,&st,AT_SYMLINK_NOFOLLOW)) { rc=-1; break; }
        if (S_ISDIR(st.st_mode)) {
            int sub=dir_at(fd,e->d_name,RESOLVE_BENEATH|RESOLVE_NO_XDEV);
            if (sub<0) { rc=-1; break; }
            rc=remove_tree(sub,depth+1); close(sub);
            if (rc||unlinkat(fd,e->d_name,AT_REMOVEDIR)) { rc=-1; break; }
        } else if (unlinkat(fd,e->d_name,0)) { rc=-1; break; }
    }
    closedir(d); return rc;
}
int transfer_remove(int stage,const char *name) {
    if (!component(name)) return deny();
    struct stat st;
    if (fstatat(stage,name,&st,AT_SYMLINK_NOFOLLOW)) return errno==ENOENT?0:-1;
    if (!S_ISDIR(st.st_mode)) return unlinkat(stage,name,0);
    int sub=dir_at(stage,name,RESOLVE_BENEATH|RESOLVE_NO_XDEV);
    if (sub<0) return -1;
    int rc=remove_tree(sub,0); close(sub);
    return rc?rc:unlinkat(stage,name,AT_REMOVEDIR);
}
/* aria2's DHT v3 cache has a 56-byte header. Keep it per-job, not in
 * ambient user configuration, and remove it before final publication. */
int transfer_dht(int stage) {
    unsigned char header[56]={0xa1,0xa2,0x02,0,0,0,0,3};
    uint64_t now=(uint64_t)time(NULL);
    for (unsigned i=0;i<8;i++) header[15-i]=(unsigned char)(now>>(8*i));
    if (getrandom(header+24,20,0)!=20) return -1;
    int fd=openat(stage,".aria2-dht",O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -1;
    int wrc=write_all(fd,header,sizeof header); int rc=close(fd);
    return !wrc?rc:-1;
}
int transfer_kernel(void) { return (int)syscall(SYS_landlock_create_ruleset,NULL,0,LANDLOCK_CREATE_RULESET_VERSION); }
