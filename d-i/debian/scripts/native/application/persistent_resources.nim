## Ordinary persistent application state. All directory names originate from
## the compiled profile; layout and expansion are owned by this module.
## Validate and expand the immutable mount plan before creating any state.
import std/[strutils, tables, json, times, os, algorithm, posix]
import native_app_capabilities, native_app_preferences, native_session_account
import bounded_json, sha256_identity, native_trusted_paths

const stateMarker* = "--managed-persistent-state"
const sharedMarker* = "--managed-shared-runtime"
const runtimeMarker* = "--managed-runtime-resources"
const optionalSystemMarker* = "--managed-optional-system-resources"
const requiredSystemMarker* = "--managed-required-system-resources"

type FreeRdpShare* = object
  descriptor*: cint
  source*: string
  payload*: seq[string]

type PersistentResources* = object
  mounts*: seq[string]
  paths, privatePaths, integrationPaths, stateDirectories, createdHomeMounts: seq[string]
  stateFiles: seq[RuntimeStateFile]
  stateSystemUid: uint32
  strictIntegration: bool
  shared, databaseDirectory: string
  databaseSystemUid: uint32
  preserve: bool

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <limits.h>
#include <signal.h>
#include <linux/openat2.h>
#include <sys/inotify.h>
#include <linux/fs.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/file.h>
#include <sys/random.h>
#include <stdint.h>
#include <sys/syscall.h>
#include <time.h>
#include <unistd.h>

static int native_resource_open(int root, const char *path, int leaf) {
    struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | (leaf ? O_NOFOLLOW : 0),
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS
    };
    return syscall(SYS_openat2, root, path, &how, sizeof(how));
}

/* Preserve existing symlinks within HOME, including absolute symlinks.
   Canonical fallback is opened beneath the same pinned root, with symlinks
   disabled and with identity checked against the original spelling. */
static int native_resource_resolve(int root, const char *base, const char *path, int leaf) {
    int fd = native_resource_open(root, path, leaf);
    if (fd >= 0 || errno != EXDEV) return fd;
    char full[PATH_MAX], canonical[PATH_MAX];
    size_t base_len = strlen(base);
    int size = snprintf(full, sizeof(full), "%s/%s", base, path);
    if (size < 0 || (size_t)size >= sizeof(full)) { errno = ENAMETOOLONG; return -1; }
    struct stat expected, actual;
    if (fstatat(root, path, &expected, leaf ? AT_SYMLINK_NOFOLLOW : 0)) return -1;
    if (!S_ISDIR(expected.st_mode)) { errno = ENOTDIR; return -1; }
    if (!realpath(full, canonical)) return -1;
    const char *relative;
    if (!strcmp(base, canonical)) relative = ".";
    else if (!strncmp(base, canonical, base_len) && canonical[base_len] == '/')
        relative = canonical + base_len + 1;
    else { errno = EXDEV; return -1; }
    struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS
    };
    fd = syscall(SYS_openat2, root, relative, &how, sizeof(how));
    if (fd < 0) return -1;
    if (fstat(fd, &actual) || expected.st_dev != actual.st_dev ||
        expected.st_ino != actual.st_ino) {
        close(fd); errno = ESTALE; return -1;
    }
    return fd;
}

static int native_resource_root(const char *base, unsigned int uid) {
    struct stat st;
    char canonical[PATH_MAX];
    if (!realpath(base, canonical) || strcmp(base, canonical)) return -1;
    int fd = open(base, O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW);
    if (fd < 0) return -1;
    if (fstat(fd, &st) || st.st_uid != uid) { close(fd); return -1; }
    return fd;
}

/* Admit only a canonical readable directory beneath the already selected
   account root. Keep an O_PATH identity for the final pre-spawn recheck.
   No descriptor is transferred to the application or network worker. */
static int native_freerdp_source(const char *base,const char *path,
                                unsigned int uid,unsigned int system_uid,
                                int media,char *out,size_t cap) {
    struct open_how root_how={
        .flags=O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW,
        .resolve=RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS
    };
    int root=syscall(SYS_openat2,AT_FDCWD,base,&root_how,sizeof root_how);
    if(root<0)return -1;
    int requested=-1,canonical_fd=-1,result=-1;
    struct stat root_st,expected,actual;
    char canonical[PATH_MAX];
    size_t base_len=strlen(base);
    if(fstat(root,&root_st)||
       (root_st.st_uid!=uid&&(!media||root_st.st_uid!=system_uid))||
       (media&&(root_st.st_mode&0022)))goto done;
    if(strcmp(base,path)&&(strncmp(base,path,base_len)||path[base_len]!='/'))goto done;
    /* Absolute symlinks inside the admitted root are supported, but magic
       links and any canonical escape are rejected before publishing mounts. */
    struct open_how how={
        .flags=O_PATH|O_DIRECTORY|O_CLOEXEC,
        .resolve=RESOLVE_NO_MAGICLINKS
    };
    requested=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(requested<0||fstat(requested,&expected)||!realpath(path,canonical))goto done;
    const char *relative;
    if(!strcmp(base,canonical))relative=".";
    else if(!strncmp(base,canonical,base_len)&&canonical[base_len]=='/'&&canonical[base_len+1])
        relative=canonical+base_len+1;
    else goto done;
    how.flags|=O_NOFOLLOW;
    how.resolve|=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS;
    canonical_fd=syscall(SYS_openat2,root,relative,&how,sizeof how);
    if(canonical_fd<0||fstat(canonical_fd,&actual)||!S_ISDIR(actual.st_mode)||
       actual.st_dev!=expected.st_dev||actual.st_ino!=expected.st_ino||
       syscall(SYS_faccessat2,canonical_fd,"",R_OK|X_OK,AT_EMPTY_PATH))goto done;
    size_t n=strlen(canonical);
    if(n>=cap)goto done;
    memcpy(out,canonical,n+1);
    result=canonical_fd;
    canonical_fd=-1;
done:
    if(canonical_fd>=0)close(canonical_fd);
    if(requested>=0)close(requested);
    close(root);
    return result;
}

static int native_freerdp_verify(int pinned,const char *path) {
    struct open_how how={
        .flags=O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW,
        .resolve=RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS
    };
    int fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(fd<0)return -1;
    struct stat expected,actual;
    int ok=!fstat(pinned,&expected)&&!fstat(fd,&actual)&&
        expected.st_dev==actual.st_dev&&expected.st_ino==actual.st_ino&&
        !syscall(SYS_faccessat2,fd,"",R_OK|X_OK,AT_EMPTY_PATH);
    close(fd);
    return ok?0:-1;
}

static int native_resource_exists(int root, const char *path) {
    struct stat st;
    if (!fstatat(root, path, &st, AT_SYMLINK_NOFOLLOW)) return 1;
    return errno == ENOENT ? 0 : -1;
}

static int native_resource_resolve_policy(int root, const char *base,
                                          const char *path, int leaf, int strict) {
    if (!strict) return native_resource_resolve(root, base, path, leaf);
    struct open_how how = {
        .flags = O_RDONLY | O_DIRECTORY | O_CLOEXEC | O_NOFOLLOW,
        .resolve = RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS | RESOLVE_NO_SYMLINKS
    };
    return syscall(SYS_openat2, root, path, &how, sizeof(how));
}

static int native_resource_ensure(int root, const char *base, const char *path,
                                  unsigned int uid, int preserve, int strict) {
    struct stat st, observed;
    int created = 0;
    int fd = native_resource_resolve_policy(root, base, path, 1, strict);
    /* Healthy repeated launches need just one relative directory open and
       metadata check. Only missing paths enter the component creation walk. */
    if (fd < 0 && (errno == ENOENT || errno == EXDEV)) {
        char prefix[PATH_MAX], component[PATH_MAX];
        size_t used = 0;
        int parent = fcntl(root, F_DUPFD_CLOEXEC, 3);
        if (parent < 0) return -1;
        const char *start = path;
        for (;;) {
            const char *end = strchr(start, '/');
            size_t len = end ? (size_t)(end-start) : strlen(start);
            if (!len || used + len + 2 > sizeof(prefix)) { close(parent); return -1; }
            memcpy(component, start, len); component[len] = '\0';
            if (used) prefix[used++] = '/';
            memcpy(prefix+used, start, len); used += len; prefix[used] = '\0';
            int leaf = end == NULL;
            int next = native_resource_resolve_policy(root, base, prefix, leaf, strict);
            if (next < 0 && errno == ENOENT) {
                /* Concurrent first launches may create the same component
                   between the failed open and mkdirat. mkdirat never follows
                   a dangling symlink. Open the winner directly beneath the
                   pinned parent, rejecting symlinks and other object types. */
                int made = mkdirat(parent, component, 0700);
                if (made && errno != EEXIST) { close(parent); return -1; }
                next = openat(parent, component,
                              O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
                if (next >= 0 &&
                    (fstat(next, &st) || st.st_uid != uid ||
                     fstatat(parent, component, &observed, AT_SYMLINK_NOFOLLOW) ||
                     !S_ISDIR(observed.st_mode) || st.st_dev != observed.st_dev ||
                     st.st_ino != observed.st_ino)) {
                    close(next); next = -1;
                }
                if (leaf && !made) created = 1;
            }
            close(parent);
            if (next < 0) return -1;
            if (leaf) { fd = next; break; }
            parent = next;
            start = end+1;
        }
    }
    if (fd < 0) return -1;
    int ok = !fstat(fd, &st) && S_ISDIR(st.st_mode) && st.st_uid == uid &&
             !fstatat(root, path, &observed, AT_SYMLINK_NOFOLLOW) &&
             S_ISDIR(observed.st_mode) && st.st_dev == observed.st_dev &&
             st.st_ino == observed.st_ino;
    if (ok && (created || !preserve) && (st.st_mode & 0002))
        ok = !fchmod(fd, 0700);
    close(fd);
    return ok ? 0 : -1;
}

/* The launch lock is a stable account-owned inode, never a payload FD.
   Keep the same installed pathname used by earlier managed launchers. */
static const char chat_lock_name[] = "labwc-chatgpt-launch.lock";
static int chat_lock_identity(int root,int fd,unsigned int uid) {
    struct stat s, named;
    return !fstat(fd,&s) && S_ISREG(s.st_mode) && s.st_uid==uid &&
        s.st_nlink==1 && !fstatat(root,chat_lock_name,&named,AT_SYMLINK_NOFOLLOW) &&
        S_ISREG(named.st_mode) && s.st_dev==named.st_dev && s.st_ino==named.st_ino;
}
static int native_chat_lock_open(const char *runtime,unsigned int uid) {
    int root=native_resource_root(runtime,uid);
    if(root<0)return -1;
    int fd=openat(root,chat_lock_name,O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK,0600);
    if(fd>=0) {
        struct stat st;
        if(!chat_lock_identity(root,fd,uid)||fstat(fd,&st)||
           ((st.st_mode&07777)!=0600 && fchmod(fd,0600))) {
            close(fd);fd=-1;
        }
    }
    close(root);
    return fd;
}
static int native_chat_lock_try(int fd,int exclusive) {
    int rc;
    do { rc=flock(fd,(exclusive?LOCK_EX:LOCK_SH)|LOCK_NB); } while(rc<0&&errno==EINTR);
    return !rc?1:(errno==EWOULDBLOCK||errno==EAGAIN)?0:-1;
}
static void native_chat_lock_notify(int fd) {
    if(fd>=0) (void)futimens(fd,NULL);
}
static int native_chat_lock_watch_open(const char *runtime,unsigned int uid) {
    int root=native_resource_root(runtime,uid);
    if(root<0)return -1;
    char path[4096];
    int n=snprintf(path,sizeof path,"%s/chatgpt-desktop.lock",runtime);
    close(root);
    if(n<=0||(size_t)n>=sizeof path)return -1;
    int ifd=inotify_init1(IN_NONBLOCK|IN_CLOEXEC);
    if(ifd<0)return -1;
    if(inotify_add_watch(ifd,path,IN_ATTRIB|IN_CLOSE_WRITE|IN_CLOSE_NOWRITE|IN_DELETE_SELF)<0) {
        close(ifd);
        return -1;
    }
    return ifd;
}
static void native_chat_lock_watch_drain(int ifd) {
    char buf[512];
    while(ifd>=0 && read(ifd,buf,sizeof buf)>0) {}
}
static int native_chat_lock_verify(const char *runtime,int fd,unsigned int uid) {
    int root=native_resource_root(runtime,uid);
    if(root<0)return 0;
    struct stat st;
    int ok=chat_lock_identity(root,fd,uid)&&!fstat(fd,&st)&&
        (st.st_mode&07777)==0600;
    close(root);
    return ok;
}
static int native_chat_clean_singletons(const char *home,unsigned int uid) {
    int root=native_resource_root(home,uid);
    if(root<0)return -1;
    int dir=native_resource_resolve(root,home,".config/Codex",1);
    if(dir<0){close(root);return -1;}
    int result=-1;
    struct stat before[3], current, profile;
    const char *names[]={"SingletonSocket","SingletonCookie","SingletonLock"};
    unsigned present=0;
    if(fstat(dir,&profile)||profile.st_uid!=uid||!S_ISDIR(profile.st_mode))goto done;
    /* Validate the complete fixed set before deleting anything. Never
       follow or remove the link target. Recheck each inode before unlink. */
    for(unsigned i=0;i<3;i++) {
        if(fstatat(dir,names[i],&before[i],AT_SYMLINK_NOFOLLOW)) {
            if(errno==ENOENT)continue;
            goto done;
        }
        if(!S_ISLNK(before[i].st_mode)||before[i].st_uid!=uid)goto done;
        char target[4097];
        ssize_t size=readlinkat(dir,names[i],target,sizeof target);
        if(size<=0||size>4096||memchr(target,'\n',size)||memchr(target,'\r',size)||
           memchr(target,'\0',size))goto done;
        present|=1u<<i;
    }
    for(unsigned i=0;i<3;i++) {
        if(!(present&(1u<<i)))continue;
        if(fstatat(dir,names[i],&current,AT_SYMLINK_NOFOLLOW)||
           !S_ISLNK(current.st_mode)||current.st_uid!=uid||
           current.st_dev!=before[i].st_dev||current.st_ino!=before[i].st_ino||
           current.st_ctim.tv_sec!=before[i].st_ctim.tv_sec||
           current.st_ctim.tv_nsec!=before[i].st_ctim.tv_nsec)goto done;
    }
    if(fstatat(root,".config/Codex",&current,AT_SYMLINK_NOFOLLOW)||
       current.st_dev!=profile.st_dev||current.st_ino!=profile.st_ino||
       !S_ISDIR(current.st_mode))goto done;
    for(unsigned i=0;i<3;i++) {
        if(!(present&(1u<<i)))continue;
        if(fstatat(dir,names[i],&current,AT_SYMLINK_NOFOLLOW)||
           !S_ISLNK(current.st_mode)||current.st_uid!=uid||
           current.st_dev!=before[i].st_dev||current.st_ino!=before[i].st_ino||
           current.st_ctim.tv_sec!=before[i].st_ctim.tv_sec||
           current.st_ctim.tv_nsec!=before[i].st_ctim.tv_nsec||
           unlinkat(dir,names[i],0))goto done;
    }
    result=0;
done:
    close(root);
    close(dir);
    return result;
}

/* Read the vendor only if at least one approved destination is missing.
   All copies use one complete, bounded snapshot, never a live source stream. */
static int native_seed_snapshot(const char *path,unsigned int uid,int executable,
                                unsigned char **out,size_t *length) {
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return -1;
    struct stat before,after,named;
    int result=-1;
    unsigned char *data=NULL;
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=uid||
       (before.st_mode&0022)||before.st_size<0||
       (executable&&(!(before.st_mode&S_IXUSR)||!before.st_size))||
       (!executable&&before.st_nlink!=1)||
       before.st_size>(executable?32*1024*1024:1024*1024))goto done;
    size_t size=(size_t)before.st_size, used=0;
    data=malloc(size?size:1);
    if(!data)goto done;
    while(used<size) {
        ssize_t got=read(fd,data+used,size-used);
        if(got<0&&errno==EINTR)continue;
        if(got<=0)goto done;
        used+=(size_t)got;
    }
    unsigned char extra;
    ssize_t tail;
    do {tail=read(fd,&extra,1);} while(tail<0&&errno==EINTR);
    if(tail!=0||fstat(fd,&after)||lstat(path,&named)||
       before.st_dev!=after.st_dev||before.st_ino!=after.st_ino||
       before.st_size!=after.st_size||before.st_uid!=after.st_uid||
       before.st_mode!=after.st_mode||
       before.st_mtim.tv_sec!=after.st_mtim.tv_sec||
       before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec||
       before.st_ctim.tv_sec!=after.st_ctim.tv_sec||
       before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec||
       named.st_dev!=after.st_dev||named.st_ino!=after.st_ino||
       named.st_ctim.tv_sec!=after.st_ctim.tv_sec||
       named.st_ctim.tv_nsec!=after.st_ctim.tv_nsec)goto done;
    *out=data;*length=size;data=NULL;result=0;
done:
    free(data);
    close(fd);
    return result;
}

static const char bitwarden_proxy_name[]=".bitwarden_desktop_proxy";
static int native_seed_status(int dir,const char *destination,
                              unsigned int uid,unsigned int system_uid,int executable) {
    struct stat st;
    if(!executable) {
        /* Tuta's existing state may be a hard link. Read admission must
           never chmod or rewrite that inode; preserve its original bytes. */
        int fd=openat(dir,destination,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
        if(fd<0)return errno==ENOENT?0:-1;
        int valid=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==uid;
        close(fd);
        return valid?1:-1;
    }
    if(fstatat(dir,destination,&st,AT_SYMLINK_NOFOLLOW))
        return errno==ENOENT?0:-1;
    return S_ISREG(st.st_mode)&&(st.st_uid==uid||st.st_uid==system_uid)&&
        !(st.st_mode&0022)&&(st.st_mode&S_IXUSR)?1:-1;
}
/* Never chmod a linked or substituted user file. Healthy repeat launches
   only admit the existing inode, without reading the default or syncing. */
static int native_private_state_status(int dir,const char *name,unsigned int uid) {
    int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return errno==ENOENT?0:-1;
    struct stat st,named;
    int ok=!fstat(fd,&st)&&S_ISREG(st.st_mode)&&st.st_uid==uid&&st.st_nlink==1&&
        !fstatat(dir,name,&named,AT_SYMLINK_NOFOLLOW)&&
        named.st_dev==st.st_dev&&named.st_ino==st.st_ino&&named.st_nlink==1;
    if(ok&&(st.st_mode&07777)!=0600)ok=!fchmod(fd,0600);
    if(ok)ok=!fstat(fd,&st)&&st.st_nlink==1&&(st.st_mode&07777)==0600&&
        !fstatat(dir,name,&named,AT_SYMLINK_NOFOLLOW)&&
        named.st_dev==st.st_dev&&named.st_ino==st.st_ino&&named.st_nlink==1;
    close(fd);
    return ok?1:-1;
}

static int native_seed_publish(int dir,const char *destination,const char *temporary_prefix,
                               const unsigned char *data,size_t size,mode_t mode,
                               unsigned int uid,unsigned int system_uid,int private_state) {
    static const char digits[]="0123456789abcdef";
    char name[NAME_MAX+1];
    size_t prefix=strlen(temporary_prefix);
    if(!prefix||prefix+32>NAME_MAX)return -1;
    memcpy(name,temporary_prefix,prefix);
    int fd=-1;
    for(unsigned attempt=0;attempt<8;attempt++) {
        unsigned char random[16];
        ssize_t got;
        do {got=getrandom(random,sizeof random,GRND_NONBLOCK);} while(got<0&&errno==EINTR);
        if(got!=(ssize_t)sizeof random)return -1;
        for(unsigned i=0;i<sizeof random;i++) {
            name[prefix+2*i]=digits[random[i]>>4];
            name[prefix+2*i+1]=digits[random[i]&15];
        }
        name[prefix+32]='\0';
        fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if(fd>=0)break;
        if(errno!=EEXIST)return -1;
    }
    if(fd<0)return -1;
    int result=-1,temporary=1;
    struct stat created,named;
    size_t used=0;
    while(used<size) {
        ssize_t count=write(fd,data+used,size-used);
        if(count<0&&errno==EINTR)continue;
        if(count<=0)goto done;
        used+=(size_t)count;
    }
    if(fchmod(fd,mode)||fsync(fd)||fstat(fd,&created)||
       !S_ISREG(created.st_mode)||created.st_uid!=uid||
       created.st_nlink!=1||(size_t)created.st_size!=size||
       fstatat(dir,name,&named,AT_SYMLINK_NOFOLLOW)||
       created.st_dev!=named.st_dev||created.st_ino!=named.st_ino)goto done;
    /* Private state uses atomic no-replace rename so the admitted inode
       is never transiently multiply linked. Existing vendor/portal seeds
       retain their original publication and ownership contract. */
    if(private_state){
        if(syscall(SYS_renameat2,dir,name,dir,destination,RENAME_NOREPLACE)){
            if(errno!=EEXIST)goto done;
        }else{
            temporary=0;
            if(fstatat(dir,destination,&named,AT_SYMLINK_NOFOLLOW)||
               named.st_dev!=created.st_dev||named.st_ino!=created.st_ino)goto done;
        }
        if(native_private_state_status(dir,destination,uid)==1)result=0;
        goto done;
    }
    /* Another launch may win; do not overwrite its complete file. */
    if(linkat(dir,name,dir,destination,0)) {
        if(errno!=EEXIST)goto done;
    } else {
        /* A successful publication must refer to the complete file we
           prepared, not a concurrently substituted temporary pathname. */
        if(fstatat(dir,destination,&named,AT_SYMLINK_NOFOLLOW)||
           created.st_dev!=named.st_dev||created.st_ino!=named.st_ino)goto done;
    }
    if(native_seed_status(dir,destination,uid,system_uid,mode==0700)==1)result=0;
done:
    /* Only remove the temporary inode this process created. */
    if(temporary&&(fstat(fd,&created)||fstatat(dir,name,&named,AT_SYMLINK_NOFOLLOW)||
       created.st_dev!=named.st_dev||created.st_ino!=named.st_ino||
       unlinkat(dir,name,0)))result=-1;
    if(close(fd))result=-1;
    if(fsync(dir))result=-1;
    return result;
}

/* Resolve the exact private parent under the already pinned account HOME.
   Only the compiled seed is consulted, and only for a missing destination. */
static int native_private_state(int root,const char *home,const char *relative,
                                const char *seed,unsigned int uid,unsigned int system_uid) {
    char parent[PATH_MAX];
    const char *leaf=strrchr(relative,'/');
    if(!leaf||leaf==relative||!leaf[1]||(size_t)(leaf-relative)>=sizeof parent)return -1;
    memcpy(parent,relative,(size_t)(leaf-relative));parent[leaf-relative]=0;leaf++;
    int dir=native_resource_resolve_policy(root,home,parent,1,1);
    if(dir<0)return -1;
    struct stat p,named;
    int result=-1;
    unsigned char *data=NULL;
    size_t length=0;
    if(fstat(dir,&p)||!S_ISDIR(p.st_mode)||p.st_uid!=uid||(p.st_mode&07777)!=0700||
       fstatat(root,parent,&named,AT_SYMLINK_NOFOLLOW)||
       named.st_dev!=p.st_dev||named.st_ino!=p.st_ino)goto done;
    int status=native_private_state_status(dir,leaf,uid);
    if(status!=0){result=status==1?0:-1;goto done;}
    if(*seed&&native_seed_snapshot(seed,system_uid,0,&data,&length))goto done;
    if(fstatat(root,parent,&named,AT_SYMLINK_NOFOLLOW)||
       named.st_dev!=p.st_dev||named.st_ino!=p.st_ino)goto done;
    result=native_seed_publish(dir,leaf,".labwc-state-",data,length,0600,uid,system_uid,1);
done:
    if(result==0&&(fstatat(root,parent,&named,AT_SYMLINK_NOFOLLOW)||
       named.st_dev!=p.st_dev||named.st_ino!=p.st_ino))result=-1;
    free(data);
    close(dir);
    return result;
}

/* Obsidian's registry is an existing installed account resource, never a
   generic JSON write capability. Lock the exact directory without a new
   persistent lock file. No vendor data is read outside the pinned HOME. */
static const char obsidian_dir[]=".config/obsidian";
static const char obsidian_vault[]="Syncthing/obsidian-md";
static const char obsidian_file[]="obsidian.json";
enum { OBSIDIAN_LIMIT=1024*1024 };

static int native_obsidian_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_uid==b->st_uid&&
        a->st_nlink==b->st_nlink&&a->st_mode==b->st_mode&&a->st_size==b->st_size&&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static int native_obsidian_dir_valid(int root,const char *home,int dir,unsigned int uid) {
    int named=native_resource_resolve_policy(root,home,obsidian_dir,1,1);
    if(named<0)return 0;
    struct stat a,b;
    int ok=!fstat(dir,&a)&&!fstat(named,&b)&&S_ISDIR(a.st_mode)&&
        a.st_uid==uid&&!(a.st_mode&0002)&&
        a.st_dev==b.st_dev&&a.st_ino==b.st_ino;
    close(named);
    return ok;
}
static volatile sig_atomic_t native_obsidian_alarm_fired = 0;
static void native_obsidian_alarm_handler(int sig) { (void)sig; native_obsidian_alarm_fired = 1; }

static int native_obsidian_open(int root,const char *home,unsigned int uid) {
    int dir=native_resource_resolve_policy(root,home,obsidian_dir,1,1);
    if(dir<0)return -1;
    int vault=-1,locked=0,result=-1;
    struct stat st,observed;
    if(fstat(dir,&st)||st.st_uid!=uid||!S_ISDIR(st.st_mode))goto done;
    /* Bounded contention via monotonic timer-interrupted flock (zero sleep-polling). */
    if(!flock(dir,LOCK_EX|LOCK_NB)) {
        locked=1;
    } else if(errno==EAGAIN||errno==EWOULDBLOCK) {
        sigset_t alrm_set,old_mask;
        sigemptyset(&alrm_set);
        sigaddset(&alrm_set,SIGALRM);
        if(pthread_sigmask(SIG_BLOCK,&alrm_set,&old_mask)==0) {
            struct sigaction sa,old_sa;
            memset(&sa,0,sizeof sa);
            sa.sa_handler=native_obsidian_alarm_handler;
            sigemptyset(&sa.sa_mask);
            sa.sa_flags=0;
            native_obsidian_alarm_fired=0;
            if(sigaction(SIGALRM,&sa,&old_sa)==0) {
                struct sigevent sev;
                memset(&sev,0,sizeof sev);
                sev.sigev_notify=SIGEV_THREAD_ID;
                sev.sigev_signo=SIGALRM;
                sev._sigev_un._tid=(pid_t)syscall(SYS_gettid);
                timer_t tid;
                if(timer_create(CLOCK_MONOTONIC,&sev,&tid)==0) {
                    struct itimerspec its;
                    memset(&its,0,sizeof its);
                    its.it_value.tv_nsec=500000000L;
                    its.it_interval.tv_nsec=25000000L;
                    if(timer_settime(tid,0,&its,NULL)==0 &&
                       pthread_sigmask(SIG_UNBLOCK,&alrm_set,NULL)==0) {
                        for(;;) {
                            if(native_obsidian_alarm_fired)break;
                            if(!flock(dir,LOCK_EX)){locked=1;break;}
                            if(errno!=EINTR||native_obsidian_alarm_fired)break;
                        }
                    }
                    (void)timer_delete(tid);
                    (void)pthread_sigmask(SIG_BLOCK,&alrm_set,NULL);
                    struct timespec zero={0,0};
                    for(;;) {
                        int r=sigtimedwait(&alrm_set,NULL,&zero);
                        if(r>0)continue;
                        if(r<0&&errno==EINTR)continue;
                        break;
                    }
                }
                (void)sigaction(SIGALRM,&old_sa,NULL);
            }
            (void)pthread_sigmask(SIG_SETMASK,&old_mask,NULL);
        }
    }
    if(!locked)goto done;
    if((st.st_mode&0002)&&fchmod(dir,0700))goto done;
    if(!native_obsidian_dir_valid(root,home,dir,uid))goto done;
    vault=native_resource_resolve_policy(root,home,obsidian_vault,1,1);
    if(vault<0||fstat(vault,&st)||st.st_uid!=uid||!S_ISDIR(st.st_mode)||
       fstatat(root,obsidian_vault,&observed,AT_SYMLINK_NOFOLLOW)||
       st.st_dev!=observed.st_dev||st.st_ino!=observed.st_ino)goto done;
    if((st.st_mode&0002)&&fchmod(vault,0700))goto done;
    result=dir;
done:
    if(vault>=0)close(vault);
    if(result<0)close(dir);
    return result;
}
static int native_obsidian_snapshot(int dir,unsigned int uid,char *data,size_t cap,size_t *length) {
    if(cap!=OBSIDIAN_LIMIT)return -1;
    int fd=openat(dir,obsidian_file,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return -1;
    struct stat before,after,named;
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=uid||
       before.st_nlink<1||before.st_size<=0||before.st_size>(off_t)cap)goto fail;
    size_t size=(size_t)before.st_size,used=0;
    while(used<size) {
        ssize_t got=pread(fd,data+used,size-used,(off_t)used);
        if(got<0&&errno==EINTR)continue;
        if(got<=0)goto fail;
        used+=(size_t)got;
    }
    if(fstat(fd,&after)||fstatat(dir,obsidian_file,&named,AT_SYMLINK_NOFOLLOW)||
       !native_obsidian_same(&before,&after)||!native_obsidian_same(&after,&named))goto fail;
    *length=size;
    return fd;
fail:
    close(fd);
    return -1;
}
static int native_obsidian_unchanged(int dir,int fd,unsigned int uid,const char *data,size_t size) {
    struct stat before,after,named;
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=uid||
       before.st_nlink<1||before.st_size!=(off_t)size) return 0;
    char block[8192];
    size_t used=0;
    while(used<size) {
        size_t count=size-used<sizeof block?size-used:sizeof block;
        ssize_t got=pread(fd,block,count,(off_t)used);
        if(got<0&&errno==EINTR)continue;
        if(got<=0||memcmp(block,data+used,(size_t)got))return 0;
        used+=(size_t)got;
    }
    return !fstat(fd,&after)&&!fstatat(dir,obsidian_file,&named,AT_SYMLINK_NOFOLLOW)&&
        native_obsidian_same(&before,&after)&&native_obsidian_same(&after,&named);
}
/* Publish one complete private file only while the admitted source still
   matches its original bytes. Other native launches share the directory
   lock; vendor writers need not honor it, so recheck immediately before
   rename. Never remove an unrelated temporary inode. */
static int native_obsidian_replace(int root,const char *home,int dir,int old,unsigned int uid,
                                   const char *before,size_t old_size,const char *data,size_t size) {
    if(!size||size>OBSIDIAN_LIMIT||!old_size||old_size>OBSIDIAN_LIMIT)return -1;
    static const char digits[]="0123456789abcdef";
    char name[sizeof ".labwc-obsidian-"+32];
    const size_t prefix=sizeof ".labwc-obsidian-"-1;
    memcpy(name,".labwc-obsidian-",prefix);
    int fd=-1;
    for(unsigned attempt=0;attempt<8;attempt++) {
        unsigned char random[16];
        ssize_t got;
        do {got=getrandom(random,sizeof random,GRND_NONBLOCK);} while(got<0&&errno==EINTR);
        if(got!=(ssize_t)sizeof random)return -1;
        for(unsigned i=0;i<sizeof random;i++){
            name[prefix+2*i]=digits[random[i]>>4];name[prefix+2*i+1]=digits[random[i]&15];
        }
        name[prefix+32]=0;
        fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if(fd>=0)break;
        if(errno!=EEXIST)return -1;
    }
    if(fd<0)return -1;
    int result=-1,published=0;
    struct stat created,named;
    size_t used=0;
    while(used<size) {
        ssize_t got=write(fd,data+used,size-used);
        if(got<0&&errno==EINTR)continue;
        if(got<=0)goto done;
        used+=(size_t)got;
    }
    if(fchmod(fd,0600)||fsync(fd)||fstat(fd,&created)||!S_ISREG(created.st_mode)||
       created.st_uid!=uid||created.st_nlink!=1||created.st_size!=(off_t)size||
       fstatat(dir,name,&named,AT_SYMLINK_NOFOLLOW)||!native_obsidian_same(&created,&named)||
       !native_obsidian_dir_valid(root,home,dir,uid)||
       !native_obsidian_unchanged(dir,old,uid,before,old_size))goto done;
    if(renameat(dir,name,dir,obsidian_file))goto done;
    published=1;
    if(fstatat(dir,obsidian_file,&named,AT_SYMLINK_NOFOLLOW)||
       named.st_dev!=created.st_dev||named.st_ino!=created.st_ino||
       named.st_uid!=uid||named.st_nlink!=1||(named.st_mode&07777)!=0600||
       fsync(dir)||!native_obsidian_dir_valid(root,home,dir,uid))goto done;
    result=0;
done:
    if(!published&&!fstat(fd,&created)&&!fstatat(dir,name,&named,AT_SYMLINK_NOFOLLOW)&&
       created.st_dev==named.st_dev&&created.st_ino==named.st_ino)
        if(unlinkat(dir,name,0))result=-1;
    if(close(fd))result=-1;
    return result;
}

static int native_bitwarden_integration(const char *home,char **paths,size_t count,
                                        const char *source,unsigned int uid,
                                        unsigned int system_uid) {
    if(!count||count>128)return -1;
    int root=native_resource_root(home,uid);
    if(root<0)return -1;
    int dirs[128], result=-1;
    unsigned char missing[128]={0}, *data=NULL;
    size_t length=0;
    int need_seed=0;
    for(size_t i=0;i<count;i++)dirs[i]=-1;
    /* Pre-admit every directory and existing destination before publishing.
       Native-messaging integration permits no symlink in the directory chain. */
    for(size_t i=0;i<count;i++) {
        struct open_how how={
            .flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW,
            .resolve=RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS
        };
        dirs[i]=syscall(SYS_openat2,root,paths[i],&how,sizeof how);
        struct stat st;
        if(dirs[i]<0||fstat(dirs[i],&st)||!S_ISDIR(st.st_mode)||
           st.st_uid!=uid||(st.st_mode&0002))goto done;
        int status=native_seed_status(dirs[i],bitwarden_proxy_name,uid,system_uid,1);
        if(status<0)goto done;
        missing[i]=status==0;
        need_seed|=missing[i];
    }
    if(need_seed&&native_seed_snapshot(source,system_uid,1,&data,&length))goto done;
    for(size_t i=0;i<count;i++)
        if(missing[i]&&native_seed_publish(dirs[i],bitwarden_proxy_name,".bitwarden-proxy-",
                                           data,length,0700,uid,system_uid,0))goto done;
    result=0;
done:
    free(data);
    for(size_t i=0;i<count;i++)if(dirs[i]>=0)close(dirs[i]);
    close(root);
    return result;
}

/* Read only the optional, exact account-owned integration seeds. No host
   launcher or MIME file is mounted writable. An absent source is not an
   error and never results in a fabricated empty desktop entry. */
static int native_tuta_snapshot(int root,const char *path,unsigned int uid,
                                unsigned char **out,size_t *length) {
    struct open_how how={
        .flags=O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,
        .resolve=RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS
    };
    int fd=syscall(SYS_openat2,root,path,&how,sizeof how);
    if(fd<0)return errno==ENOENT?0:-1;
    struct stat before,after,named;
    int result=-1;
    unsigned char *data=NULL;
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=uid||
       before.st_nlink<1||(before.st_mode&(uid==0?0022:0002))||
       before.st_size<0||before.st_size>65536)goto done;
    size_t size=(size_t)before.st_size,used=0;
    data=malloc(size+1);
    if(!data)goto done;
    while(used<size) {
        ssize_t got=read(fd,data+used,size-used);
        if(got<0&&errno==EINTR)continue;
        if(got<=0)goto done;
        used+=(size_t)got;
    }
    unsigned char extra;
    ssize_t tail;
    do {tail=read(fd,&extra,1);} while(tail<0&&errno==EINTR);
    if(tail!=0||fstat(fd,&after)||fstatat(root,path,&named,AT_SYMLINK_NOFOLLOW)||
       before.st_dev!=after.st_dev||before.st_ino!=after.st_ino||
       before.st_size!=after.st_size||before.st_uid!=after.st_uid||
       before.st_mode!=after.st_mode||before.st_nlink!=after.st_nlink||
       before.st_mtim.tv_sec!=after.st_mtim.tv_sec||
       before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec||
       before.st_ctim.tv_sec!=after.st_ctim.tv_sec||
       before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec||
       named.st_dev!=after.st_dev||named.st_ino!=after.st_ino||
       named.st_ctim.tv_sec!=after.st_ctim.tv_sec||
       named.st_ctim.tv_nsec!=after.st_ctim.tv_nsec)goto done;
    *out=data;*length=size;data=NULL;result=1;
done:
    free(data);
    close(fd);
    return result;
}

static int native_tuta_integration(const char *home,const char *config_dir,
                                   const char *apps_dir,unsigned int uid) {
    int root=native_resource_root(home,uid);
    if(root<0)return -1;
    const char *directories[]={config_dir,apps_dir};
    const char *sources[]={".config/mimeapps.list", "tutanota-desktop.desktop"};
    int system_apps=open("__INSTALLER_PATH_DIR_USR_LOCAL_SHARE_APPLICATIONS__",
                         O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(system_apps<0&&errno!=ENOENT){close(root);return -1;}
    if(system_apps>=0){
        struct stat st;
        if(fstat(system_apps,&st)||st.st_uid!=0||(st.st_mode&0022)){
            close(system_apps);close(root);return -1;
        }
    }
    const char *destinations[]={"mimeapps.list","tutanota-desktop.desktop"};
    int dirs[]={-1,-1},result=-1;
    unsigned char *data[]={NULL,NULL};
    size_t lengths[]={0,0};
    for(unsigned i=0;i<2;i++) {
        dirs[i]=native_resource_resolve_policy(root,home,directories[i],1,1);
        struct stat st;
        if(dirs[i]<0||fstat(dirs[i],&st)||!S_ISDIR(st.st_mode)||
           st.st_uid!=uid||(st.st_mode&0002))goto done;
        int status=native_seed_status(dirs[i],destinations[i],uid,uid,0);
        if(status<0)goto done;
        int source_root=i==0?root:system_apps;
        if(status==0&&source_root>=0&&
           native_tuta_snapshot(source_root,sources[i],i==0?uid:0,&data[i],&lengths[i])<0)
            goto done;
    }
    for(unsigned i=0;i<2;i++) {
        if(data[i]&&native_seed_publish(dirs[i],destinations[i],".tuta-seed-",
                                       data[i],lengths[i],0600,uid,uid,0))goto done;
    }
    result=0;
done:
    for(unsigned i=0;i<2;i++) {
        free(data[i]);
        if(dirs[i]>=0)close(dirs[i]);
    }
    if(system_apps>=0)close(system_apps);
    close(root);
    return result;
}

/* Inspect only an explicitly compiled HOME-relative resource. O_PATH avoids
   opening special files; symlinks staying within HOME are allowed via
   RESOLVE_BENEATH while magic links and escaping symlinks remain blocked. */
static int native_home_mount(int root,const char *path,unsigned int uid,
                             int directory,int writable,int private_mode) {
    struct open_how how={
        .flags=O_PATH|O_CLOEXEC,
        .resolve=RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS
    };
    int fd=syscall(SYS_openat2,root,path,&how,sizeof how);
    if(fd<0)return errno==ENOENT?0:-1;
    struct stat st;
    int mask=R_OK|(directory?X_OK:0)|(writable?W_OK:0);
    int ok=!fstat(fd,&st)&&st.st_uid==uid&&
        (directory?S_ISDIR(st.st_mode):S_ISREG(st.st_mode))&&
        (!private_mode||!(st.st_mode&0002))&&
        !syscall(SYS_faccessat2,fd,"",mask,AT_EMPTY_PATH);
    close(fd);
    return ok?1:-1;
}

/* Runtime IPC admits only the compiled, account-owned directories/sockets.
   Preserve contained parent symlinks, including absolute spellings, without
   accepting a symlink leaf or an escaping/magic-link ancestor. */
static int native_runtime_mount(int root,const char *base,const char *path,
                                unsigned int uid,int directory) {
    struct open_how how={
        .flags=O_PATH|O_NOFOLLOW|O_CLOEXEC,
        .resolve=RESOLVE_BENEATH|RESOLVE_NO_MAGICLINKS
    };
    int fd=syscall(SYS_openat2,root,path,&how,sizeof how);
    struct stat expected,actual;
    if(fd<0&&errno==EXDEV) {
        char full[PATH_MAX],canonical[PATH_MAX];
        size_t length=strlen(base);
        int size=snprintf(full,sizeof full,"%s/%s",base,path);
        if(size<0||(size_t)size>=sizeof full||
           fstatat(root,path,&expected,AT_SYMLINK_NOFOLLOW)||
           !(directory?S_ISDIR(expected.st_mode):S_ISSOCK(expected.st_mode))||
           !realpath(full,canonical)||strncmp(base,canonical,length)||
           canonical[length]!='/'||!canonical[length+1])return -1;
        how.resolve|=RESOLVE_NO_SYMLINKS;
        fd=syscall(SYS_openat2,root,canonical+length+1,&how,sizeof how);
        if(fd<0)return -1;
        if(fstat(fd,&actual)||actual.st_dev!=expected.st_dev||
           actual.st_ino!=expected.st_ino){close(fd);return -1;}
    }
    if(fd<0)return errno==ENOENT?0:-1;
    int ok=!fstat(fd,&actual)&&actual.st_uid==uid&&
        (directory?S_ISDIR(actual.st_mode):S_ISSOCK(actual.st_mode));
    close(fd);
    return ok?1:-1;
}

/* UDisks or tmpfiles may own the parent. The user's ACL need only permit
   read/search access; writes to mounted volumes retain their normal DAC. */
static int native_media_mount(const char *path,unsigned int uid,unsigned int system_uid) {
    struct open_how how={
        .flags=O_PATH|O_NOFOLLOW|O_CLOEXEC,
        .resolve=RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS
    };
    int fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(fd<0)return errno==ENOENT?0:-1;
    struct stat st;
    int ok=!fstat(fd,&st)&&S_ISDIR(st.st_mode)&&
        (st.st_uid==uid||st.st_uid==system_uid)&&!(st.st_mode&0002)&&
        !syscall(SYS_faccessat2,fd,"",R_OK|X_OK,AT_EMPTY_PATH);
    close(fd);
    return ok?1:-1;
}

/* Exact compiled paths, not caller-selected mount operands. Optional vendor
   paths retain normal packaged symlink aliases. Required directories refuse
   symlink leaves, and paired directories require entirely direct ancestry. */
static int native_absolute_mount(const char *path,unsigned int uid,
                                unsigned int system_uid,int optional,
                                int writable,int direct) {
    struct open_how how={
        .flags=O_PATH|O_CLOEXEC|(optional?0:O_NOFOLLOW),
        .resolve=RESOLVE_NO_MAGICLINKS|(direct?RESOLVE_NO_SYMLINKS:0)
    };
    int fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(fd<0) {
        if(optional&&(errno==ENOENT||errno==ENOTDIR||errno==EACCES||errno==EPERM))return 0;
        return -1;
    }
    struct stat st;
    int ok=!fstat(fd,&st);
    if(optional) {
        ok=ok&&(S_ISDIR(st.st_mode)||S_ISREG(st.st_mode));
    } else {
        int mask=R_OK|X_OK|(writable?W_OK:0);
        ok=ok&&S_ISDIR(st.st_mode)&&(st.st_uid==uid||st.st_uid==system_uid)&&
            !(st.st_mode&S_IWOTH)&&!syscall(SYS_faccessat2,fd,"",mask,AT_EMPTY_PATH);
    }
    close(fd);
    return ok?1:-1;
}

/* Database account storage is provisioned by tmpfiles/DevOps. Only the
   application-owned leaf and four XDG directories may be created here. */
static int native_database_group(gid_t *out) {
    char sbuf[16384];
    struct group entry,*found=NULL;
    char *heap=NULL; char *buffer=sbuf; size_t cap=sizeof sbuf;
    int rc=getgrnam_r("devops",&entry,buffer,cap,&found);
    if(rc==ERANGE) {
        cap=65536; heap=malloc(cap);
        if(!heap)return -1;
        buffer=heap;
        rc=getgrnam_r("devops",&entry,buffer,cap,&found);
    }
    if(rc||!found){free(heap);return -1;}
    gid_t gid=found->gr_gid;
    free(heap);
    if(getgid()==gid){*out=gid;return 0;}
    int count=getgroups(0,NULL);
    if(count<=0||count>65536)return -1;
    gid_t *groups=malloc((size_t)count*sizeof *groups);
    if(!groups)return -1;
    int actual=getgroups(count,groups),ok=0;
    for(int i=0;i<actual;i++)if(groups[i]==gid){ok=1;break;}
    free(groups);
    if(!ok)return -1;
    *out=gid;
    return 0;
}
static int native_database_open(int parent,const char *name,int absolute) {
    struct open_how how={
        .flags=O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC,
        .resolve=RESOLVE_NO_MAGICLINKS|RESOLVE_NO_SYMLINKS|(absolute?0:RESOLVE_BENEATH)
    };
    return syscall(SYS_openat2,parent,name,&how,sizeof how);
}
static int native_database_mode(int fd,uid_t uid,gid_t gid,mode_t mode) {
    struct stat st;
    return !fstat(fd,&st)&&S_ISDIR(st.st_mode)&&st.st_uid==uid&&
        st.st_gid==gid&&(st.st_mode&07777)==mode&&
        !syscall(SYS_faccessat2,fd,"",R_OK|W_OK|X_OK,AT_EMPTY_PATH);
}
/* Optional ChatGPT work areas retain the original exact ownership/mode
 * contract. Failure denies the individual mount, not desktop activation. */
static int native_chat_work_area(const char *path,const char *name,
                                 uid_t uid,gid_t account_gid,uid_t system_uid,int kind) {
    gid_t gid=account_gid;
    if(kind!=2&&native_database_group(&gid))return 0;
    int root=native_database_open(AT_FDCWD,path,1);
    if(root<0)return 0;
    int ok=0;
    if(kind==0) {
        const char *parts[]={"build","cache","db"};
        if(!native_database_mode(root,system_uid,gid,03775))goto done;
        for(unsigned i=0;i<3;i++) {
            int parent=native_database_open(root,parts[i],0),child=-1;
            if(parent>=0&&native_database_mode(parent,system_uid,gid,02770))
                child=native_database_open(parent,name,0);
            int good=child>=0&&native_database_mode(child,uid,gid,02770);
            if(child>=0)close(child);
            if(parent>=0)close(parent);
            if(!good)goto done;
        }
        ok=1;
    } else if(kind==1)ok=native_database_mode(root,system_uid,gid,03770);
    else if(kind==2)ok=native_database_mode(root,uid,gid,02750);
done: close(root);return ok;
}
static int native_database_identity(int parent,const char *name,int fd) {
    struct stat opened,named;
    return !fstat(fd,&opened)&&!fstatat(parent,name,&named,AT_SYMLINK_NOFOLLOW)&&
        S_ISDIR(named.st_mode)&&opened.st_dev==named.st_dev&&opened.st_ino==named.st_ino;
}
static int native_database_child(int parent,const char *name,uid_t uid,gid_t gid) {
    int fd=native_database_open(parent,name,0);
    if(fd<0&&errno==ENOENT) {
        if(mkdirat(parent,name,0700)&&errno!=EEXIST)return -1;
        fd=native_database_open(parent,name,0);
    }
    if(fd<0)return -1;
    struct stat st;
    if(fstat(fd,&st)||!S_ISDIR(st.st_mode)||st.st_uid!=uid||
       !native_database_identity(parent,name,fd))goto fail;
    /* Healthy repeated launches perform metadata checks only. chown may
       clear setgid, so observe mode again before repairing the leaf. */
    if(st.st_gid!=gid) {
        if(fchown(fd,(uid_t)-1,gid)||fstat(fd,&st))goto fail;
    }
    if((st.st_mode&07777)!=0700&&fchmod(fd,0700))goto fail;
    if(!native_database_mode(fd,uid,gid,0700)||
       !native_database_identity(parent,name,fd))goto fail;
    return fd;
fail:
    close(fd);
    return -1;
}
static int native_database_prepare(const char *pool,const char *name,const char *application,
                                   uid_t uid,uid_t system_uid,gid_t gid) {
    int root=-1,db=-1,account=-1,state=-1,result=-1;
    root=native_database_open(AT_FDCWD,pool,1);
    if(root<0||!native_database_mode(root,system_uid,gid,03775))goto done;
    db=native_database_open(root,"db",0);
    if(db<0||!native_database_mode(db,system_uid,gid,02770))goto done;
    account=native_database_open(db,name,0);
    if(account<0||!native_database_mode(account,uid,gid,02770))goto done;
    if(!native_database_identity(AT_FDCWD,pool,root)||
       !native_database_identity(root,"db",db)||!native_database_identity(db,name,account))goto done;
    state=native_database_child(account,application,uid,gid);
    if(state<0)goto done;
    const char *children[]={"cache","config","data","state"};
    for(unsigned i=0;i<4;i++) {
        int fd=native_database_child(state,children[i],uid,gid);
        if(fd<0)goto done;
        close(fd);
    }
    if(!native_database_identity(AT_FDCWD,pool,root)||
       !native_database_identity(root,"db",db)||!native_database_identity(db,name,account)||
       !native_database_identity(account,application,state)||
       !native_database_mode(root,system_uid,gid,03775)||
       !native_database_mode(db,system_uid,gid,02770)||
       !native_database_mode(account,uid,gid,02770)||
       !native_database_mode(state,uid,gid,0700))goto done;
    result=0;
done:
    if(state>=0)close(state);
    if(account>=0)close(account);
    if(db>=0)close(db);
    if(root>=0)close(root);
    return result;
}

/* The project override is account data, not a launch authority. Read the
 * exact hash-keyed record below a pinned, private state directory. */
static int native_project_directory(const char *path,unsigned uid) {
    struct open_how how={.flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW,
        .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    int fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(fd<0)return errno==ENOENT?-2:-1;
    struct stat s;
    if(fstat(fd,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=uid||
       ((s.st_mode&07777)!=0700&&(s.st_mode&07777)!=02700)) {
        close(fd);return -1;
    }
    return fd;
}
static int native_project_physical(const char *path,char *output,size_t cap) {
    struct open_how how={.flags=O_PATH|O_DIRECTORY|O_CLOEXEC,
        .resolve=RESOLVE_NO_MAGICLINKS};
    int fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(fd<0)return -1;
    int rc=-1,canonical_fd=-1;
    struct stat a,b; char canonical[PATH_MAX];
    if(!realpath(path,canonical)||fstat(fd,&a))goto done;
    how.resolve|=RESOLVE_NO_SYMLINKS;
    canonical_fd=syscall(SYS_openat2,AT_FDCWD,canonical,&how,sizeof how);
    if(canonical_fd<0||fstat(canonical_fd,&b)||a.st_dev!=b.st_dev||a.st_ino!=b.st_ino)goto done;
    size_t n=strlen(canonical);
    if(n==0||n>=cap)goto done;
    memcpy(output,canonical,n+1);rc=0;
done:
    if(canonical_fd>=0)close(canonical_fd);
    close(fd);return rc;
}
static int native_project_read(const char *directory,const char *name,unsigned uid,
                               char *output,size_t cap) {
    int root=native_project_directory(directory,uid);
    if(root==-2)return 0;
    if(root<0)return -1;
    int fd=openat(root,name,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    int rc=-1;
    if(fd<0){rc=errno==ENOENT?0:-1;goto done;}
    struct stat s;
    if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=uid||s.st_nlink>1||
       (s.st_mode&07777)!=0600||s.st_size<=0||(uint64_t)s.st_size>=cap)goto done;
    size_t used=0;
    while(used<cap){
        ssize_t got=read(fd,output+used,cap-used);
        if(got<0&&errno==EINTR)continue;
        if(got<0)goto done;
        if(!got){if(used>0)rc=(int)used;break;}
        used+=(size_t)got;
    }
done:
    if(fd>=0)close(fd);
    close(root);return rc;
}
static int native_project_random(unsigned char *bytes,size_t size) {
    size_t offset=0;
    while(offset<size){
        ssize_t n=getrandom(bytes+offset,size-offset,0);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return -1;
        offset+=(size_t)n;
    }
    return 0;
}
static int native_project_write(int fd,const char *bytes,size_t size) {
    size_t offset=0;
    while(offset<size){
        ssize_t n=write(fd,bytes+offset,size-offset);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return -1;
        offset+=(size_t)n;
    }
    return 0;
}
/* Create the normal native ID only if a project override is to be mounted
 * and the target is missing. Publish a fully written file, without replacing
 * a concurrent initializer or modifying any existing installation ID. */
static int native_project_target(const char *directory,unsigned uid) {
    struct open_how how={.flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW,
        .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    int root=syscall(SYS_openat2,AT_FDCWD,directory,&how,sizeof how);
    if(root<0)return -1;
    struct stat s;int rc=-1,fd=-1;
    char leaf[80]={0};
    if(fstat(root,&s)||s.st_uid!=uid)goto done;
    if(fstatat(root,"installation_id",&s,AT_SYMLINK_NOFOLLOW)){
        if(errno!=ENOENT)goto done;
        unsigned char r[32]; char uuid[38];
        if(native_project_random(r,sizeof r))goto done;
        r[6]=(r[6]&15)|64;r[8]=(r[8]&63)|128;
        int n=snprintf(uuid,sizeof uuid,
            "%02x%02x%02x%02x-%02x%02x-%02x%02x-%02x%02x-%02x%02x%02x%02x%02x%02x\n",
            r[0],r[1],r[2],r[3],r[4],r[5],r[6],r[7],r[8],r[9],r[10],r[11],r[12],r[13],r[14],r[15]);
        if(n!=37)goto done;
        const char digits[]="0123456789abcdef";
        memcpy(leaf,".installation_id.",17);
        for(size_t i=16;i<32;i++){
            leaf[17+2*(i-16)]=digits[r[i]>>4];leaf[18+2*(i-16)]=digits[r[i]&15];
        }
        fd=openat(root,leaf,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if(fd<0){leaf[0]=0;goto done;}
        if(fchmod(fd,0600)||native_project_write(fd,uuid,37)||fsync(fd))goto done;
        if(syscall(SYS_renameat2,root,leaf,root,"installation_id",RENAME_NOREPLACE)){
            if(errno!=EEXIST)goto done;
        }else{
            leaf[0]=0;
            if(fsync(root))goto done;
        }
        if(fstatat(root,"installation_id",&s,AT_SYMLINK_NOFOLLOW))goto done;
    }
    if(!S_ISREG(s.st_mode)||s.st_uid!=uid||s.st_nlink!=1||
       ((s.st_mode&07777)!=0600&&(s.st_mode&07777)!=0644))goto done;
    rc=0;
done:
    if(fd>=0)close(fd);
    if(leaf[0]&&unlinkat(root,leaf,0))rc=-1;
    close(root);return rc;
}

/* Optional managed IPC endpoints. A missing endpoint is not a failure; an
 * existing endpoint with unexpected ownership/type is always rejected. */
static int native_ipc_directory(const char *path,unsigned uid,unsigned mode) {
    struct open_how how={.flags=O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW,
        .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    int fd=syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if(fd<0)return errno==ENOENT?-2:-1;
    struct stat s;
    if(fstat(fd,&s)||s.st_uid!=uid||(s.st_mode&07777)!=mode){close(fd);return -1;}
    return fd;
}
static int native_ipc_socket_metadata(const struct stat *s,unsigned uid,
                                      unsigned gid,int private_socket) {
    return S_ISSOCK(s->st_mode)&&s->st_uid==uid&&s->st_nlink==1&&
        (private_socket?!(s->st_mode&0077):(s->st_gid==gid&&(s->st_mode&07777)==0660));
}
static int native_podman_endpoint(const char *config,const char *directory) {
    struct stat s;
    if(stat(config,&s))return errno==ENOENT?0:-1;
    struct passwd entry,*account=NULL;char sbuf[16384];
    char *heap=NULL; char *buffer=sbuf; size_t cap=sizeof sbuf;
    int rc=getpwnam_r("devops",&entry,buffer,cap,&account);
    if(rc==ERANGE) {
        cap=65536; heap=malloc(cap);
        if(!heap)return -1;
        buffer=heap;
        rc=getpwnam_r("devops",&entry,buffer,cap,&account);
    }
    if(rc){free(heap);return -1;}
    if(!account){free(heap);return 0;}
    uid_t puid=entry.pw_uid; gid_t pgid=entry.pw_gid;
    free(heap);
    int fd=native_ipc_directory(directory,puid,0710);
    if(fd==-2)return 0;
    if(fd<0)return -1;
    if(fstatat(fd,"podman.sock",&s,AT_SYMLINK_NOFOLLOW))rc=errno==ENOENT?0:-1;
    else rc=native_ipc_socket_metadata(&s,puid,pgid,0)?1:-1;
    close(fd);return rc;
}
/* The backend symlink may refer to a socket inside one private daemon
 * directory. All other Codex endpoints must be direct Unix sockets. */
static int native_codex_endpoint(int root,const char *directory,const char *name,
                                 const char *temporary,unsigned uid,char *output,size_t cap) {
    struct stat s;
    if(fstatat(root,name,&s,AT_SYMLINK_NOFOLLOW))return errno==ENOENT?0:-1;
    if(!S_ISLNK(s.st_mode))return native_ipc_socket_metadata(&s,uid,0,1)?1:-1;
    if(strcmp(name,"app-server-backend.sock"))return -1;
    char path[PATH_MAX],resolved[PATH_MAX];
    int n=snprintf(path,sizeof path,"%s/%s",directory,name);
    if(n<0||(size_t)n>=sizeof path)return -1;
    if(!realpath(path,resolved))return errno==ENOENT?0:-1;
    char *slash=strrchr(resolved,'/');
    if(!slash||slash==resolved||!slash[1])return -1;
    *slash=0;
    size_t base=strlen(temporary);
    if(strncmp(resolved,temporary,base)||resolved[base]!='/'||
       strncmp(resolved+base+1,"codex-daemon-",13))return -1;
    const char *digits=resolved+base+14;
    if(!*digits)return -1;
    for(;*digits;digits++)if(*digits<'0'||*digits>'9')return -1;
    int daemon=native_ipc_directory(resolved,uid,0700);
    if(daemon==-2)return 0;
    if(daemon<0)return -1;
    int rc=-1;
    if(fstatat(daemon,slash+1,&s,AT_SYMLINK_NOFOLLOW))rc=errno==ENOENT?0:-1;
    else {
        size_t rlen=strnlen(resolved,cap);
        if(native_ipc_socket_metadata(&s,uid,0,1)&&rlen<cap){
            memcpy(output,resolved,rlen+1);rc=2;
        }
    }
    close(daemon);return rc;
}
""".}
## These C helpers borrow read-only NUL-terminated paths for the duration of
## the synchronous call only. The caller retains the validated Nim strings.
proc rootRaw(path:cstring; uid:uint32):cint {.importc:"native_resource_root",nodecl.}
proc existsRaw(root:cint; path:cstring):cint {.importc:"native_resource_exists",nodecl.}
proc ensureRaw(root:cint; base,path:cstring; uid:uint32; preserve,strict:cint):cint
  {.importc:"native_resource_ensure",nodecl.}
proc stateFileRaw(root:cint; home,path,seed:cstring; uid,systemUid:uint32):cint
  {.importc:"native_private_state",nodecl.}
proc closeRaw(fd:cint):cint {.importc:"close",header:"<unistd.h>".}
proc homeMountRaw(root:cint; path:cstring; uid:uint32; directory,writable,privateMode:cint):cint
  {.importc:"native_home_mount",nodecl.}
proc runtimeMountRaw(root:cint; base,path:cstring; uid:uint32; directory:cint):cint
  {.importc:"native_runtime_mount",nodecl.}
proc freerdpSourceRaw(base,path:cstring; uid,systemUid:uint32; media:cint;
                      output:cstring; capacity:csize_t):cint
  {.importc:"native_freerdp_source",nodecl.}
proc freerdpVerifyRaw(fd:cint; path:cstring):cint {.importc:"native_freerdp_verify",nodecl.}
proc mediaMountRaw(path:cstring; uid,systemUid:uint32):cint
  {.importc:"native_media_mount",nodecl.}
proc absoluteMountRaw(path:cstring; uid,systemUid:uint32; optional,writable,direct:cint):cint
  {.importc:"native_absolute_mount",nodecl.}
proc chatWorkAreaRaw(path,name:cstring; uid,gid,systemUid:uint32; kind:cint):cint
  {.importc:"native_chat_work_area",nodecl.}
proc databaseGroupRaw(gid:ptr uint32):cint {.importc:"native_database_group",nodecl.}
proc databasePrepareRaw(pool,name,application:cstring; uid,systemUid,gid:uint32):cint
  {.importc:"native_database_prepare",nodecl.}

proc chatLockOpenRaw(runtime:cstring; uid:uint32):cint {.importc:"native_chat_lock_open",nodecl.}
proc chatLockTryRaw(fd,exclusive:cint):cint {.importc:"native_chat_lock_try",nodecl.}
proc chatLockNotifyRaw(fd:cint) {.importc:"native_chat_lock_notify",nodecl.}
proc chatLockWatchOpenRaw(runtime:cstring; uid:uint32):cint {.importc:"native_chat_lock_watch_open",nodecl.}
proc chatLockWatchDrainRaw(fd:cint) {.importc:"native_chat_lock_watch_drain",nodecl.}
proc chatLockVerifyRaw(runtime:cstring; fd:cint; uid:uint32):cint {.importc:"native_chat_lock_verify",nodecl.}
proc chatCleanRaw(home:cstring; uid:uint32):cint {.importc:"native_chat_clean_singletons",nodecl.}
proc obsidianOpenRaw(root:cint; home:cstring; uid:uint32):cint
  {.importc:"native_obsidian_open",nodecl.}
proc obsidianSnapshotRaw(dir:cint; uid:uint32; output:pointer; cap:csize_t; length:ptr csize_t):cint
  {.importc:"native_obsidian_snapshot",nodecl.}
proc obsidianReplaceRaw(root:cint; home:cstring; dir,old:cint; uid:uint32;
                        before:pointer; oldSize:csize_t; data:pointer; size:csize_t):cint
  {.importc:"native_obsidian_replace",nodecl.}
proc bitwardenIntegrationRaw(home:cstring; paths:cstringArray; count:csize_t; source:cstring;
                             uid,systemUid:uint32):cint {.importc:"native_bitwarden_integration",nodecl.}
proc tutaIntegrationRaw(home,configDir,appsDir:cstring; uid:uint32):cint
  {.importc:"native_tuta_integration",nodecl.}

proc projectPhysicalRaw(path:cstring; output:pointer; cap:csize_t):cint
  {.importc:"native_project_physical",nodecl.}
proc projectReadRaw(directory,name:cstring; uid:uint32; output:pointer; cap:csize_t):cint
  {.importc:"native_project_read",nodecl.}
proc projectTargetRaw(directory:cstring; uid:uint32):cint
  {.importc:"native_project_target",nodecl.}

proc ipcDirectoryRaw(path:cstring; uid,mode:uint32):cint
  {.importc:"native_ipc_directory",nodecl.}
proc podmanEndpointRaw(config,directory:cstring):cint
  {.importc:"native_podman_endpoint",nodecl.}
proc codexEndpointRaw(root:cint; directory,name,temporary:cstring; uid:uint32;
                      output:pointer; cap:csize_t):cint
  {.importc:"native_codex_endpoint",nodecl.}

proc reject(reason = "persistent application resource rejected") {.noreturn.} =
  raise newException(ValueError, reason)

proc openChatgptLock*(account:DesktopAccount):cint =
  result=chatLockOpenRaw(account.runtime.cstring,account.uid)
  if result<0:reject()

proc tryChatgptLock*(fd:cint; exclusive:bool):bool =
  let status=chatLockTryRaw(fd,(if exclusive: 1.cint else: 0.cint))
  if status<0:reject()
  status==1

proc notifyChatgptLockReady*(fd:cint) =
  chatLockNotifyRaw(fd)

proc openChatgptLockWatch*(account:DesktopAccount):cint =
  chatLockWatchOpenRaw(account.runtime.cstring,account.uid)

proc drainChatgptLockWatch*(fd:cint) =
  chatLockWatchDrainRaw(fd)

proc verifyChatgptLock*(account:DesktopAccount; fd:cint) =
  if chatLockVerifyRaw(account.runtime.cstring,fd,account.uid)==0:reject()

proc cleanChatgptSingletons*(account:DesktopAccount; fd:cint) =
  # A separate shared owner may not clean the singleton files. Confirm the
  # exclusive lock on the stable inode before and after touching its state.
  verifyChatgptLock(account,fd)
  if not tryChatgptLock(fd,true):reject()
  verifyChatgptLock(account,fd)
  if chatCleanRaw(account.home.cstring,account.uid)!=0:reject()
  verifyChatgptLock(account,fd)

proc validRelative(path:string):bool =
  if path.len notin 1..4095:return false
  for component in path.split('/'):
    if component in ["",".",".."]:return false
    for ch in component:
      if ord(ch)<32 or ord(ch)==127:return false
  true

const
  projectRecordLimit=32768
  projectIdentityDirectory="__INSTALLER_PATH_DIR_DATA__/codex/runtime/project-identities"
  codexIdentityHome="__INSTALLER_PATH_DIR_DATA__/codex/usr/home"
  codexInstallationId* = codexIdentityHome & "/installation_id"

proc projectInstallationUuid*(data,physical:string):string =
  ## Exact existing on-disk project-identity schema. Duplicate fields,
  ## malformed UTF-8/JSON and noncanonical UUIDs are rejected, never rotated.
  let record=strictJson(data,JsonLimits(bytes:projectRecordLimit,depth:4,
    nodes:16,members:4,stringBytes:projectRecordLimit))
  if record.kind!=JObject or record.len!=3 or not record.hasKey("version") or
      not record.hasKey("directory") or not record.hasKey("installation_id") or
      record["version"].kind!=JInt or record["version"].getInt()!=1 or
      record["directory"].kind!=JString or record["directory"].getStr()!=physical or
      record["installation_id"].kind!=JString:reject()
  result=record["installation_id"].getStr()
  if result.len!=36 or result[14]!='4' or result[19] notin {'8','9','a','b'}:reject()
  for i,ch in result:
    if i in [8,13,18,23]:
      if ch!='-':reject()
    elif ch notin {'0'..'9','a'..'f'}:reject()

proc projectWorkingDirectory(profile:AppProfile; account:DesktopAccount; path:string):bool =
  if path.len<2 or path[0]!='/' or not validRelative(path[1..^1]):return false
  for mount in profile.homeMounts:
    if mount.kind==homeOptionalRwDirectory:
      let root=account.home & "/" & mount.path
      if path==root or path.startsWith(root & "/"):return true
  for mount in profile.absoluteMounts:
    if mount.kind==absoluteRwDirectory:
      if path==mount.destination or path.startsWith(mount.destination & "/"):return true
  false

proc admitPersistentWorkingDirectory*(profile:AppProfile; account:DesktopAccount; requested:string):string =
  ## The resource owner, not the caller, decides which cwd is visible in
  ## the sandbox. Fall back cleanly to account.home if the caller cwd is
  ## unavailable, non-canonical, or outside admitted sandbox mounts.
  let fallback=account.home
  if not dirExists(fallback) or expandFilename(fallback)!=fallback:
    reject("invalid account home directory")
  if profile.id!="code":return fallback
  if requested in [fallback,"/"]:return fallback
  if requested.len notin 2..4096 or requested[0]!='/' or not validRelative(requested[1..^1]):
    return fallback
  try:
    if not dirExists(requested) or expandFilename(requested)!=requested:
      return fallback
  except OSError:
    return fallback
  if projectWorkingDirectory(profile,account,requested):requested else:fallback

proc prepareProjectInstallationId*(profile:AppProfile; account:DesktopAccount; chdir:string):string =
  ## Only the admitted persistent ChatGPT owner may select a project record.
  ## An absent record leaves the actual native installation ID untouched.
  if profile.id!="chatgpt" or not profile.syntheticIdentity or not projectWorkingDirectory(profile,account,chdir):reject()
  var physical=newString(4096)
  if projectPhysicalRaw(chdir.cstring,addr physical[0],csize_t(physical.len))!=0:reject()
  physical = $cast[cstring](addr physical[0])
  if not projectWorkingDirectory(profile,account,physical):reject()
  let name=sha256Hex(physical) & ".json"
  var raw=newString(projectRecordLimit+1)
  let size=projectReadRaw(projectIdentityDirectory.cstring,name.cstring,account.uid,
    addr raw[0],csize_t(raw.len))
  if size<0 or int(size)>projectRecordLimit:reject()
  if size==0:return ""
  raw.setLen(int(size))
  result=projectInstallationUuid(raw,physical) & "\n"
  if projectTargetRaw(codexIdentityHome.cstring,account.uid)!=0:reject()

const obsidianRegistryLimit = 1024*1024
const obsidianVaultRelative = "Syncthing/obsidian-md"

proc obsidianRegistryUpdate*(data,vaultPath:string; timestamp:int64):string =
  ## Pure bounded update. A healthy registry is not rewritten or synced.
  let registry=strictJson(data,JsonLimits(bytes:obsidianRegistryLimit,depth:16,
    nodes:32768,members:8192,stringBytes:32768))
  if registry.kind!=JObject:reject()
  let vaults=if registry.hasKey("vaults"):registry["vaults"] else:newJObject()
  if vaults.kind!=JObject:reject()
  var found,alreadyOpen:bool
  for entry in vaults.fields.values:
    if entry.kind!=JObject:reject()
    if entry.hasKey("path") and entry["path"].kind==JString and
        entry["path"].getStr()==vaultPath:found=true
    if entry.hasKey("open") and entry["open"].kind==JBool and
        entry["open"].getBool():alreadyOpen=true
  if found:return ""
  let identity=sha256Hex(vaultPath)[0..<16]
  if vaults.hasKey(identity):reject()
  var entry=newJObject()
  entry["path"]=newJString(vaultPath)
  entry["ts"]=newJInt(BiggestInt(timestamp))
  if not alreadyOpen:entry["open"]=newJBool(true)
  vaults[identity]=entry
  registry["vaults"]=vaults
  result=pretty(registry,2) & "\n"
  if result.len>obsidianRegistryLimit:reject()

proc prepareObsidianRegistry*(profile:AppProfile; account:DesktopAccount) =
  if profile.id!="obsidian" or not profile.nativePersistentState or
      ".config/obsidian" notin profile.persistentPaths:reject()
  var admitted=false
  for mount in profile.homeMounts:
    if mount.path==obsidianVaultRelative and mount.kind==homeOptionalRwDirectory:admitted=true
  if not admitted:reject()
  let root=rootRaw(account.home.cstring,account.uid)
  if root<0:reject()
  defer:discard closeRaw(root)
  let dir=obsidianOpenRaw(root,account.home.cstring,account.uid)
  if dir<0:reject()
  defer:discard closeRaw(dir)
  var before=newString(obsidianRegistryLimit)
  var size:csize_t
  let old=obsidianSnapshotRaw(dir,account.uid,addr before[0],csize_t(before.len),addr size)
  if old<0:reject()
  defer:discard closeRaw(old)
  if size==0 or size>csize_t(before.len):reject()
  before.setLen(int(size))
  let vaultPath=account.home & "/" & obsidianVaultRelative
  var replacement:string
  try:replacement=obsidianRegistryUpdate(before,vaultPath,int64(epochTime()*1000))
  except DataError:reject()
  if replacement.len>0 and obsidianReplaceRaw(root,account.home.cstring,dir,old,account.uid,
      unsafeAddr before[0],csize_t(before.len),unsafeAddr replacement[0],csize_t(replacement.len))!=0:
    reject()

proc prepareBitwardenIntegration*(profile:AppProfile; account:DesktopAccount; systemUid:uint32;
    source="__INSTALLER_PATH_DIR_OPT__/Bitwarden/desktop_proxy") =
  ## The installed caller supplies only the compiled profile and fixed vendor
  ## path. A separate inert fixture may supply its own source, never a payload.
  if profile.id!="bitwarden" or not profile.nativePersistentState or
      profile.messagingPaths.len notin 1..128:reject()
  var seen:seq[string]
  for path in profile.messagingPaths:
    if not validRelative(path) or path notin profile.persistentPaths or path in seen:reject()
    seen.add(path)
  if source.len notin 1..4096 or source[0]!='/' or '\0' in source:reject()
  let paths=allocCStringArray(profile.messagingPaths)
  defer:deallocCStringArray(paths)
  if bitwardenIntegrationRaw(account.home.cstring,paths,csize_t(profile.messagingPaths.len),
                             source.cstring,account.uid,systemUid)!=0:reject()

proc prepareTutaIntegration*(profile:AppProfile; account:DesktopAccount) =
  if profile.id!="tutanota" or not profile.nativePersistentState:reject()
  var configDir,appsDir:string
  # The existing compiled bind policy determines private destination roots.
  # Only the two supported vendor integration files are ever seeded.
  for pair in profile.integrationBinds:
    if not validRelative(pair.source) or not validRelative(pair.destination):reject()
    case pair.destination
    of ".config":
      if configDir.len>0:reject()
      configDir=pair.source
    of ".local/share/applications":
      if appsDir.len>0:reject()
      appsDir=pair.source
    else:discard
  if configDir.len==0 or appsDir.len==0 or configDir==appsDir:reject()
  if tutaIntegrationRaw(account.home.cstring,configDir.cstring,appsDir.cstring,account.uid)!=0:reject()

proc addDirectoryChain(mounts:var seq[string]; destination:string) =
  var prefix=""
  for component in destination[1..^1].split('/'):
    prefix.add("/" & component)
    mounts.add(["--dir",prefix])

proc bindDirectory(mounts:var seq[string]; source,destination:string) =
  addDirectoryChain(mounts,destination)
  mounts.add(["--bind",source,destination])

proc bindDirectory(mounts:var seq[string]; path:string) =
  bindDirectory(mounts,path,path)

proc isDirectory(mount:HomeMount):bool =
  mount.kind in {homeOptionalRoDirectory,homeOptionalRwDirectory}

proc mediaDirectory(account:DesktopAccount; systemUid:uint32; root:string):string =
  if account.name.len notin 1..64 or
      account.name[0] notin {'a'..'z','A'..'Z','0'..'9','_'}:reject()
  for ch in account.name:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','.','@'}:reject()
  if root.len notin 2..4096 or root[0]!='/' or not validRelative(root[1..^1]):reject()
  let path=root & "/" & account.name
  let status=mediaMountRaw(path.cstring,account.uid,systemUid)
  if status<0:reject()
  if status==1:result=path

const rdpDestination = "/rdp-shared"
const rdpArgument = "/drive:Shared,"

proc closeFreeRdpShare*(share:var FreeRdpShare) =
  if share.descriptor>=0:discard closeRaw(share.descriptor)
  share.descriptor= -1

proc verifyFreeRdpShare*(share:FreeRdpShare) =
  if share.descriptor<0:
    if share.source.len>0:reject()
  elif share.source.len==0 or freerdpVerifyRaw(share.descriptor,share.source.cstring)!=0:
    reject()

proc integrationMemberEnabled*(preferences: ApplicationPreferences; id: string): bool =
  if id in preferences.storage.integrationMembers:
    return preferences.storage.integrationMembers[id]
  if preferences.storage.integrationMembersExplicit:
    return false
  true

proc persistentPathEnabled(preferences: ApplicationPreferences; path: string): bool =
  case classifyPersistentPath(path)
  of ppathConfig:
    if preferences.storage.persistConfig == gateFalse: return false
  of ppathData:
    if preferences.storage.persistData == gateFalse: return false
  of ppathCache:
    if preferences.storage.persistCache == gateFalse: return false
  of ppathState:
    if preferences.storage.persistState == gateFalse: return false
  if path in preferences.storage.persistentPaths:
    return preferences.storage.persistentPaths[path]
  if preferences.storage.persistentPathsExplicit:
    return false
  true

proc homeMountAccess(preferences: ApplicationPreferences; mount: HomeMount): MountAccess =
  let ceiling = if mount.kind in {homeRequiredRwFile, homeOptionalRwDirectory}: mountRw else: mountRo
  result = ceiling
  if mount.path in preferences.storage.homeMounts:
    result = preferences.storage.homeMounts[mount.path]
  elif preferences.storage.homeMountsExplicit and
      mount.kind notin {homeRequiredRoFile, homeRequiredRwFile}:
    return mountDeny
  if result == mountDeny:
    return mountDeny
  case classifyHomeMount(mount.path)
  of homeCatTheme:
    if preferences.storage.integration.theme == gateFalse: return mountDeny
  of homeCatWorkspace:
    if preferences.storage.integration.workspace == mountDeny: return mountDeny
    if preferences.storage.integration.workspace == mountRo and result == mountRw:
      result = mountRo
  of homeCatDevops:
    if preferences.resources[resDevops] == gateFalse: return mountDeny
  of homeCatUserDir:
    if mount.path in [".ssh/config", ".ssh/known_hosts"] and
        preferences.resources[resSshAgent] == gateFalse:
      return mountDeny
  if result == mountRw and ceiling == mountRo:
    result = mountRo

proc runtimeMountEnabled(preferences: ApplicationPreferences; mount: RuntimeMount;
                         documentPortal: bool): bool =
  if not documentPortal and mount.path.split('/')[0] == "doc": return false
  # Fixed PipeWire/Pulse sockets are backend-owned, outside runtime_members switches.
  if mount.path in ["pipewire-0", "pulse/native"]:
    return true
  if mount.path.startsWith("ssh") and preferences.resources[resSshAgent] == gateFalse:
    return false
  if mount.path.startsWith("gnupg") and preferences.resources[resGpgAgent] == gateFalse:
    return false
  if mount.path in preferences.storage.runtimeMembers:
    return preferences.storage.runtimeMembers[mount.path]
  if preferences.storage.runtimeMembersExplicit and not mount.required:
    return false
  true

proc absoluteMemberEnabled(preferences: ApplicationPreferences; profile: AppProfile;
                           idx: int): bool =
  if idx >= profile.absoluteMemberIds.len: return true
  let id = profile.absoluteMemberIds[idx]
  if id in preferences.storage.absoluteMembers:
    if not preferences.storage.absoluteMembers[id]: return false
  elif preferences.storage.absoluteMembersExplicit:
    let required = idx < profile.absoluteMemberRequired.len and profile.absoluteMemberRequired[idx]
    if not required: return false
  if preferences.resources[resDevops] == gateFalse and
      (id.startsWith("devops_") or id in ["pool", "data_codex", "data_downloads"]):
    return false
  true

proc stateDirMemberId(path: string): string =
  case path
  of ".config/autostart": "state_autostart_dir"
  of ".config/keepassxc": "state_keepassxc_ini"
  of ".local/share/keepassxc/backups": "state_keepassxc_backups"
  of ".local/share/TelegramDesktop": "state_telegram_log"
  else: ""

proc stateFileMemberId(path: string): string =
  case path
  of ".config/keepassxc/keepassxc.ini": "state_keepassxc_ini"
  of ".local/share/TelegramDesktop/log.txt": "state_telegram_log"
  else: ""

proc resolveFreeRdpShare*(profile:AppProfile; account:DesktopAccount; backend:string;
                          payload:openArray[string]; systemUid:uint32;
                          mediaRoot="__INSTALLER_PATH_DIR_RUN__/media";
                          preferences = ApplicationPreferences()):FreeRdpShare =
  result.descriptor= -1
  if profile.id!="freerdp":
    return
  if backend!="persistent" or not profile.nativePersistentState or payload.len<2 or
      (payload[0]!=profile.executable and payload[0] notin profile.candidates) or payload[1]!="--":
    reject()
  result.payload = @payload
  var selected = -1
  var source:string
  for i in 2..<payload.len:
    if not payload[i].startsWith("/drive:"):continue
    if selected>=0 or not payload[i].startsWith(rdpArgument):reject()
    source=payload[i][rdpArgument.len..^1]
    if source.len notin 2..1024 or source[0]!='/' or ',' in source or
        not validRelative(source[1..^1]):reject()
    selected=i
  if selected<0:return
  if preferences.storage.integration.externalShares == gateFalse: reject()
  var base=account.home
  var media=false
  if source!=base and not source.startsWith(base & "/"):
    base=mediaDirectory(account,systemUid,mediaRoot)
    if base.len==0 or (source!=base and not source.startsWith(base & "/")):reject()
    media=true
  var output=newString(4096)
  result.descriptor=freerdpSourceRaw(base.cstring,source.cstring,account.uid,systemUid,
    (if media: 1.cint else: 0.cint),cast[cstring](addr output[0]),csize_t(output.len))
  if result.descriptor<0:reject()
  try:
    result.source = $cast[cstring](addr output[0])
    if result.source.len<2 or not validRelative(result.source[1..^1]):reject()
    result.payload[selected]=rdpArgument & rdpDestination
  except CatchableError:
    closeFreeRdpShare(result)
    raise

proc validAbsoluteMount(path:string):bool =
  if path.len notin 2..4096 or path[0]!='/' or not validRelative(path[1..^1]):return false
  path[1..^1].split('/')[0] notin ["proc","dev","run","tmp"]

proc databasePath(directory:string; account:DesktopAccount; pool:string):string =
  if not validAbsoluteMount(pool):reject()
  result=managedDatabasePath(account,directory,pool)
  if not validAbsoluteMount(result):reject()

proc ensureDatabaseState*(directory:string; account:DesktopAccount; systemUid,gid:uint32;
                          pool="__INSTALLER_PATH_DIR_POOL__") =
  discard databasePath(directory,account,pool)
  if databasePrepareRaw(pool.cstring,account.name.cstring,directory.cstring,
                        account.uid,systemUid,gid)!=0:reject()

proc prepareAbsoluteResources*(profile:AppProfile; account:DesktopAccount; systemUid:uint32;
    databasePool="__INSTALLER_PATH_DIR_POOL__";
    preferences = ApplicationPreferences()):tuple[optional,required:seq[string]] =
  if profile.absoluteMounts.len>384:reject()
  var seen:seq[string]
  # Retain exact authored ordering, including a read-only parent followed
  # by writable children and the final two private log directory aliases.
  for idx, mount in profile.absoluteMounts:
    if not validAbsoluteMount(mount.source) or not validAbsoluteMount(mount.destination) or
        mount.destination in seen:reject()
    if mount.kind==absoluteRwPair:
      if mount.source==mount.destination:reject()
    elif mount.source!=mount.destination:reject()
    seen.add(mount.destination)
    if mount.kind!=absoluteOptionalRo:continue
    if not absoluteMemberEnabled(preferences,profile,idx):continue
    let status=absoluteMountRaw(mount.source.cstring,account.uid,systemUid,1,0,0)
    if status<0 and profile.id!="chatgpt":reject()
    if status==1:
      let split=mount.destination.rfind('/')
      if split>0:addDirectoryChain(result.optional,mount.destination[0..<split])
      result.optional.add(["--ro-bind",mount.source,mount.destination])
  for idx, mount in profile.absoluteMounts:
    if mount.kind notin {absoluteRoDirectory,absoluteRwDirectory}:continue
    if not absoluteMemberEnabled(preferences,profile,idx):continue
    let writable=mount.kind==absoluteRwDirectory
    if profile.id=="chatgpt" and writable:
      let kind=case mount.source
        of "__INSTALLER_PATH_DIR_POOL__":0.cint
        of "__INSTALLER_PATH_DIR_DATA__/codex":1.cint
        of "__INSTALLER_PATH_DIR_DATA__/downloads":2.cint
        else: -1.cint
      if kind<0:reject()
      if chatWorkAreaRaw(mount.source.cstring,account.name.cstring,account.uid,account.gid,systemUid,kind)!=1:continue
    if absoluteMountRaw(mount.source.cstring,account.uid,systemUid,0,(if writable: 1.cint else: 0.cint),(if profile.id=="chatgpt":1.cint else:0.cint))!=1:
      if profile.id=="chatgpt":continue
      reject()
    addDirectoryChain(result.required,mount.destination)
    result.required.add([(if writable:"--bind" else:"--ro-bind"),mount.source,mount.destination])
  if profile.databaseDirectory.len>0 and
      preferences.storage.integration.database != gateFalse and
      preferences.storage.mode != storagePrefPrivateTmpfs:
    # Plan the exact bind without creating or changing any directory. The
    # native resource transaction admits its provisioned parent and creates
    # the application-owned leaf only after complete command validation.
    let path=databasePath(profile.databaseDirectory,account,databasePool)
    if path in seen:reject()
    bindDirectory(result.required,path)
  for idx, mount in profile.absoluteMounts:
    if mount.kind!=absoluteRwPair:continue
    if not absoluteMemberEnabled(preferences,profile,idx):continue
    if profile.id=="chatgpt" and not hasWritableBind(result.required,"__INSTALLER_PATH_DIR_DATA__/codex"):continue
    var available=true
    for path in [mount.source,mount.destination]:
      if absoluteMountRaw(path.cstring,account.uid,systemUid,0,1,1)!=1:available=false
    if not available:
      if profile.id=="chatgpt":continue
      reject()
    # Existing direct destination directories are already visible through
    # their parent mounts. Do not synthesize or chmod those host resources.
    result.required.add(["--bind",mount.source,mount.destination])


proc chatgptWorkingDirectory*(account:DesktopAccount; requested:string; mounts:openArray[string]):string =
  result=account.home
  for root in [account.home & "/Workspace","__INSTALLER_PATH_DIR_POOL__","__INSTALLER_PATH_DIR_DATA__/codex","__INSTALLER_PATH_DIR_DATA__/downloads"]:
    if not hasWritableBind(mounts,root):continue
    if root==account.home & "/Workspace":result=root
    if requested==root or requested.startsWith(root & "/"):
      try:
        if dirExists(requested) and expandFilename(requested)==requested and posix.access(requested.cstring,R_OK or X_OK)==0:
          return requested
      except OSError:discard

proc setOptionalField(fields:var seq[string]; name,value:string) =
  for i in countup(0,fields.len-2,2):
    if fields[i]==name:
      fields[i+1]=value
      return
  fields.add([name,value])

proc projectChatgptTools*(account:DesktopAccount; mounts:openArray[string]; fields:var seq[string]) =
  ## Optional fixed tool paths only. Never run a shell profile or inherit
  ## custom exports. Nothing here is an application startup prerequisite.
  var paths=applicationPath.split(':')
  for suffix in ["ansible/bin","deno/bin","yt-dlp/bin","hashicorp/terraform/bin",
      "hashicorp/packer/bin","wrangler/node_modules/.bin","aptly/bin","osc/bin",
      "obs-build/bin","rustup/bin","opentufo/bin"]:
    let path="__INSTALLER_PATH_DIR_USR_LOCAL_LIB__/" & suffix
    if dirExists(path) and path notin paths:paths.add(path)
  # Keep the fixed vendor and publication helpers ahead of base tools.
  for path in ["__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/obs-publishing-bin",
      "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/aptly-publishing-bin",
      "__INSTALLER_PATH_DIR_USR_LOCAL_LIB__/node-26/bin",
      "__INSTALLER_PATH_DIR_USR__/lib/llvm-21/bin","__INSTALLER_PATH_DIR_USR__/lib/llvm-22/bin",
      "__INSTALLER_PATH_DIR_USR__/lib/llvm-24/bin","__INSTALLER_PATH_DIR_USR_LOCAL__/cuda-12.8/bin",
      "__INSTALLER_PATH_DIR_USR_LOCAL__/cuda-12.9/bin","__INSTALLER_PATH_DIR_USR_LOCAL__/cuda-13.1/bin"]:
    if dirExists(path) and path notin paths:paths.insert(path,0)
  if hasWritableBind(mounts,"__INSTALLER_PATH_DIR_DATA__/codex"):
    const root="__INSTALLER_PATH_DIR_DATA__/codex"
    for (name,leaf) in [("CODEX_HOME","usr/home"),("CODEX_AGENTS","usr/agents"),("CODEX_SKILLS","usr/skills"),
        ("CODEX_LOG_DIR","log"),("CODEX_SQLITE_HOME","sqlite")]:
      let path=root & "/" & leaf
      if dirExists(path):setOptionalField(fields,name,path)
    if dirExists(root & "/lib"):paths.add(root & "/lib")
  if hasWritableBind(mounts,"__INSTALLER_PATH_DIR_POOL__"):
    let cache="__INSTALLER_PATH_DIR_POOL__/cache/" & account.name
    let build="__INSTALLER_PATH_DIR_POOL__/build/" & account.name
    let db="__INSTALLER_PATH_DIR_POOL__/db/" & account.name
    for (name,path) in [("DEVOPS_DATABASE_HOME",db),("GOPATH",build & "/go"),("GOCACHE",cache & "/go-build"),
        ("GOMODCACHE",cache & "/go-mod"),("PIP_CACHE_DIR",cache & "/pip"),("UV_CACHE_DIR",cache & "/uv"),
        ("CARGO_HOME",cache & "/cargo"),("CARGO_TARGET_DIR",build & "/cargo/target"),
        ("RUSTUP_HOME",db & "/rustup"),("NPM_CONFIG_CACHE",cache & "/npm"),("DENO_DIR",cache & "/deno"),
        ("GOBIN",build & "/go/bin"),("SCCACHE_DIR",cache & "/sccache"),("GITBUILD_CACHE_HOME",cache & "/gitbuild"),
        ("BAZELISK_HOME",db & "/bazelisk"),("ANSIBLE_GALAXY_CACHE_DIR",cache & "/ansible/galaxy"),
        ("TF_PLUGIN_CACHE_DIR",cache & "/hashicorp/terraform/plugin-cache"),("PACKER_CACHE_DIR",cache & "/hashicorp/packer/cache"),
        ("PNPM_CONFIG_CACHE_DIR",cache & "/pnpm/cache"),("YARN_CACHE_FOLDER",cache & "/yarn"),("MISE_CACHE_DIR",cache & "/mise")]:
      setOptionalField(fields,name,path)
  setOptionalField(fields,"PATH",paths.join(":"))

proc appendOptionalSystemBind(mounts:var seq[string]; path:string) =
  # The old adapter omitted absent optional files. Keep this behavior and
  # the original order; these paths are fixed system resources, not argv.
  if fileExists(path) or dirExists(path):
    let parent=path.parentDir
    if parent!="/":addDirectoryChain(mounts,parent)
    mounts.add(["--ro-bind",path,path])

proc appendChatgptIpc(mounts:var seq[string]; account:DesktopAccount;
                      preferences = ApplicationPreferences()) =
  ## These operator API grants belong to the compiled ChatGPT profile alone.
  const podmanDirectory="__INSTALLER_PATH_DIR_RUN__/podman-devops"
  const codexDirectory="__INSTALLER_PATH_DIR_DATA__/codex/sockets"
  if preferences.resources[resContainerApi] != gateFalse and
      integrationMemberEnabled(preferences, "chatgpt_podman_ipc"):
    let podman=podmanEndpointRaw("__INSTALLER_PATH_DIR_ETC__/podman-devops/client.conf",podmanDirectory)
    if podman==1:
      let socket=podmanDirectory & "/podman.sock"
      mounts.add(["--dir",podmanDirectory,"--bind",socket,socket])
  if preferences.resources[resDevops] == gateFalse or
      not integrationMemberEnabled(preferences, "chatgpt_codex_ipc"):
    return
  let root=ipcDirectoryRaw(codexDirectory,account.uid,0o700'u32)
  if root<0:return
  defer:discard closeRaw(root)
  for name in ["app-server-backend.sock","app-server-control.sock","codex-mcp.sock"]:
    var output=newString(4096)
    let status=codexEndpointRaw(root,codexDirectory,name.cstring,"__INSTALLER_PATH_DIR_TMP__",
      account.uid,addr output[0],csize_t(output.len))
    case status
    of 0:discard
    of 1:
      let socket=codexDirectory & "/" & name
      mounts.add(["--bind",socket,socket])
    of 2:
      let daemon = $cast[cstring](addr output[0])
      mounts.add(["--bind",daemon,daemon])
    else:discard # Invalid optional endpoint: do not expose it.

proc persistentMountLayout*(profile:AppProfile; account:DesktopAccount;
                            preferences = ApplicationPreferences()):seq[string] =
  ## Build the complete base layout from admitted account/profile data.
  ## No caller-selected persistent resource placement or namespace flags.
  if profile.normalBackend!=backendPersistent or not profile.nativePersistentState or
      not validAbsoluteMount(account.home) or account.runtime.len<2 or account.runtime[0]!='/' or
      not validRelative(account.runtime[1..^1]):reject()
  for path in ["__INSTALLER_PATH_DIR_ETC__","__INSTALLER_PATH_DIR_OPT__",account.home.parentDir]:
    if path!="/":addDirectoryChain(result,path)
  for path in ["__INSTALLER_PATH_DIR_USR__","/bin","/lib","__INSTALLER_PATH_DIR_SYS__"]:
    result.add(["--ro-bind",path,path])
  result.add(optionalSystemMarker)
  for path in ["/sbin","/lib64","/lib32"]:
    appendOptionalSystemBind(result,path)
  const syntheticPaths = ["__INSTALLER_PATH_DIR_ETC__/group","__INSTALLER_PATH_DIR_ETC__/hostname",
    "__INSTALLER_PATH_DIR_ETC__/hosts","__INSTALLER_PATH_DIR_ETC__/machine-id",
    "__INSTALLER_PATH_DIR_ETC__/nsswitch.conf","__INSTALLER_PATH_DIR_ETC__/passwd"]
  for path in ["__INSTALLER_PATH_DIR_ETC__/alternatives",
      "__INSTALLER_PATH_DIR_ETC__/ca-certificates","__INSTALLER_PATH_DIR_ETC__/chromium",
      "__INSTALLER_PATH_DIR_ETC__/chromium.d","__INSTALLER_PATH_DIR_ETC__/fonts",
      "__INSTALLER_PATH_DIR_ETC__/group","__INSTALLER_PATH_DIR_ETC__/hosts",
      "__INSTALLER_PATH_DIR_ETC__/ld.so.cache","__INSTALLER_PATH_DIR_ETC__/ld.so.conf",
      "__INSTALLER_PATH_DIR_ETC__/ld.so.conf.d","__INSTALLER_PATH_DIR_ETC__/localtime",
      "__INSTALLER_PATH_DIR_ETC__/machine-id","__INSTALLER_PATH_DIR_ETC__/mime.types",
      "__INSTALLER_PATH_DIR_ETC__/nsswitch.conf","__INSTALLER_PATH_DIR_ETC__/passwd",
      "__INSTALLER_PATH_DIR_ETC__/pki","__INSTALLER_PATH_DIR_ETC__/ssl","__INSTALLER_PATH_DIR_ETC__/xdg"]:
    if not profile.syntheticIdentity or path notin syntheticPaths:
      appendOptionalSystemBind(result,path)
  if profile.syntheticIdentity:
    if profile.id!="chatgpt":reject()
    addDirectoryChain(result,"__INSTALLER_PATH_DIR_VAR_LIB__/dbus")
    for path in ["__INSTALLER_PATH_DIR_SYS__/block","__INSTALLER_PATH_DIR_SYS__/bus/scsi/devices",
        "__INSTALLER_PATH_DIR_SYS__/class/block","__INSTALLER_PATH_DIR_SYS__/class/dmi/id",
        "__INSTALLER_PATH_DIR_SYS__/class/net","__INSTALLER_PATH_DIR_SYS__/class/nvme",
        "__INSTALLER_PATH_DIR_SYS__/devices/virtual/block","__INSTALLER_PATH_DIR_SYS__/devices/virtual/dmi/id",
        "__INSTALLER_PATH_DIR_SYS__/devices/virtual/net","__INSTALLER_PATH_DIR_SYS__/firmware"]:
      if dirExists(path) and not symlinkExists(path):result.add(["--tmpfs",path])
  result.add(["--tmpfs",account.home,"--chmod","0700",account.home,stateMarker,requiredSystemMarker])
  addDirectoryChain(result,account.runtime.parentDir)
  result.add(["--dir",account.runtime,"--chmod","0700",account.runtime])
  let shareTempActive = profile.sharedTemp.len > 0 and
    preferences.storage.shareTemp != gateFalse and
    preferences.storage.mode != storagePrefPrivateTmpfs
  if shareTempActive: result.add(sharedMarker)
  result.add(runtimeMarker)
  if profile.id=="chatgpt":appendChatgptIpc(result,account,preferences)


proc appendPrivacyHomeMount(mounts:var seq[string]; root:cint; account:DesktopAccount;
                            path:string; directory,writable,required:bool) =
  # The source comes from the fixed privacy profile, never a request path.
  let status=homeMountRaw(root,path.cstring,account.uid,
    (if directory:1.cint else:0.cint),(if writable:1.cint else:0.cint),
    (if writable:0.cint else:1.cint))
  if status<0 or (required and status!=1):reject()
  if status==1:
    let destination=privateHome & "/" & path
    let parent=destination.parentDir
    if parent!="/":addDirectoryChain(mounts,parent)
    mounts.add([(if writable:"--bind" else:"--ro-bind"),account.home & "/" & path,destination])

proc privacyMountLayout*(profile:AppProfile; account:DesktopAccount; backend,mode:string;
                         environment:openArray[string]; waylandSocket:string;
                         preferences = ApplicationPreferences()):seq[string] =
  ## All disposable base filesystem/runtime resources are derived here.
  ## A RAM launch may expose the admitted renderer and audio; PurePrivacy
  ## retains the isolated CPU-only policy and never gets those devices.
  if backend notin ["privacy","ram"] or not profile.purePrivacy:reject()
  if (backend=="ram")!=(profile.normalBackend==backendRam):reject()
  if backend=="privacy" and mode!="pure-privacy":reject()
  if backend=="ram" and mode notin ["launch","intel","nvidia","pure-privacy"]:reject()
  let fields=environmentFields(environment)
  for (key,value) in [("HOME",privateHome),("XDG_RUNTIME_DIR",account.runtime),
      ("XDG_CONFIG_HOME",privateHome & "/.config"),("XDG_CACHE_HOME",privateHome & "/.cache"),
      ("XDG_DATA_HOME",privateHome & "/.local/share"),("XDG_STATE_HOME",privateHome & "/.local/state"),
      ("TMPDIR",privateHome & "/.tmp")]:
    if fields.getOrDefault(key)!=value:reject()
  let display=fields.getOrDefault("WAYLAND_DISPLAY")
  if not validRuntimeName(display) or display=="bus" or waylandSocket!=account.runtime & "/" & display:reject()
  addDirectoryChain(result,privateHome.parentDir)
  result.add(["--tmpfs",privateHome,"--chmod","0700",privateHome])
  addDirectoryChain(result,account.runtime.parentDir)
  result.add(["--dir",account.runtime])
  addDirectoryChain(result,"__INSTALLER_PATH_DIR_VAR_LIB__/dbus")
  result.add(["--dir","__INSTALLER_PATH_DIR_ETC__"])
  for path in ["__INSTALLER_PATH_DIR_USR__","/bin","/lib"]:
    result.add(["--ro-bind",path,path])
  for path in ["/sbin","/lib64","/lib32","__INSTALLER_PATH_DIR_OPT__",
      "__INSTALLER_PATH_DIR_ETC__/ssl","__INSTALLER_PATH_DIR_ETC__/ca-certificates",
      "__INSTALLER_PATH_DIR_ETC__/chromium","__INSTALLER_PATH_DIR_ETC__/chromium.d",
      "__INSTALLER_PATH_DIR_ETC_OPT__/edge","__INSTALLER_PATH_DIR_ETC__/vivaldi",
      "__INSTALLER_PATH_DIR_ETC__/pki",
      "__INSTALLER_PATH_DIR_ETC__/fonts","__INSTALLER_PATH_DIR_ETC__/alternatives",
      "__INSTALLER_PATH_DIR_ETC__/ld.so.cache","__INSTALLER_PATH_DIR_ETC__/ld.so.conf",
      "__INSTALLER_PATH_DIR_ETC__/ld.so.conf.d","__INSTALLER_PATH_DIR_ETC__/mime.types",
      "__INSTALLER_PATH_DIR_ETC__/xdg"]:
    appendOptionalSystemBind(result,path)
  result.add(["--bind",waylandSocket,waylandSocket])
  if profile.id=="retroarch" or (profile.id=="code" and needWorkspace in profile.needs):
    let root=rootRaw(account.home.cstring,account.uid)
    if root<0:reject()
    defer:discard closeRaw(root)
    if profile.id=="retroarch":
      appendPrivacyHomeMount(result,root,account,".config/retroarch/retroarch.cfg",false,false,true)
    else:
      let wsAccess = preferences.storage.integration.workspace
      if wsAccess != mountDeny:
        appendPrivacyHomeMount(result,root,account,"Workspace",true,wsAccess != mountRo,false)
      appendPrivacyHomeMount(result,root,account,".gitconfig",false,false,false)
  for directory in [".config",".cache",".local/share",".local/state",".tmp"]:
    addDirectoryChain(result,privateHome & "/" & directory)
  if backend=="ram" and mode!="pure-privacy":
    appendOptionalSystemBind(result,"__INSTALLER_PATH_DIR_SYS__")
    for path in ["__INSTALLER_PATH_DIR_SYS__/block","__INSTALLER_PATH_DIR_SYS__/bus/scsi/devices",
        "__INSTALLER_PATH_DIR_SYS__/class/block","__INSTALLER_PATH_DIR_SYS__/class/dmi/id",
        "__INSTALLER_PATH_DIR_SYS__/class/net","__INSTALLER_PATH_DIR_SYS__/class/nvme",
        "__INSTALLER_PATH_DIR_SYS__/devices/virtual/block","__INSTALLER_PATH_DIR_SYS__/devices/virtual/dmi/id",
        "__INSTALLER_PATH_DIR_SYS__/devices/virtual/net","__INSTALLER_PATH_DIR_SYS__/firmware"]:
      if dirExists(path) and not symlinkExists(path):result.add(["--tmpfs",path])
    # Fixed PipeWire/Pulse sockets are backend-owned outside Schema 2
    # runtime_members (audio_playback/microphone keys are rejected by policy).
    # PurePrivacy (backend=="privacy" or mode=="pure-privacy") never reaches this block.
    let root=rootRaw(account.runtime.cstring,account.uid)
    if root<0:reject()
    defer:discard closeRaw(root)
    for path in ["pipewire-0","pulse/native"]:
      let status=runtimeMountRaw(root,account.runtime.cstring,path.cstring,account.uid,0)
      if status<0:reject()
      if status==1:
        let source=account.runtime & "/" & path
        addDirectoryChain(result,source.parentDir)
        result.add(["--bind",source,source])

## Native-owned launch-local browser policy snapshots. Every created object
## is recorded and retired by inode, in reverse order, without recursive
## deletion. No caller path or mount option is accepted.
type
  BrowserEntry = object
    parent: cint
    name: string
    directory: bool
    device, inode: uint64
  BrowserResources* = object
    rootFd*, overlayFd*, runtimeFd*: cint
    path, runtime, leaf: string
    entries: seq[BrowserEntry]
    uncertain: bool

{.emit: """
static int native_browser_stat(const char *path, unsigned uid, int type,
                               long long minimum, long long maximum) {
    struct stat s;
    if(lstat(path,&s))return errno==ENOENT?0:-1;
    if(s.st_uid!=uid || (s.st_mode&022))return -1;
    if(type==1)return S_ISDIR(s.st_mode)?1:-1;
    if(type==0 || S_ISREG(s.st_mode))
        return S_ISREG(s.st_mode)&&s.st_nlink==1&&s.st_size>=minimum&&s.st_size<=maximum?1:-1;
    return S_ISDIR(s.st_mode)?2:-1;
}
static int native_browser_entry(int parent,const char *name,int directory,
                                unsigned uid,uint64_t *dev,uint64_t *ino,
                                const char *data,size_t length) {
    int fd;
    if(directory) {
        if(mkdirat(parent,name,0700))return -1;
        fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    } else {
        fd=openat(parent,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    }
    if(fd<0)return -1;
    struct stat s;
    if(fstat(fd,&s)||s.st_uid!=uid||
       (directory?(!S_ISDIR(s.st_mode)||(s.st_mode&07777)!=0700):
        (!S_ISREG(s.st_mode)||s.st_nlink!=1||(s.st_mode&07777)!=0600))) {
        close(fd);return -1;
    }
    *dev=s.st_dev;*ino=s.st_ino;
    if(directory)return fd;
    while(length) {
        ssize_t n=write(fd,data,length);
        if(n<0&&errno==EINTR)continue;
        if(n<=0){close(fd);return -1;}
        data+=n;length-=(size_t)n;
    }
    return close(fd)?-1:0;
}
static int native_browser_matches(int parent,const char *name,int directory,
                                  unsigned uid,uint64_t dev,uint64_t ino) {
    struct stat s;
    if(fstatat(parent,name,&s,AT_SYMLINK_NOFOLLOW))return -1;
    return s.st_uid==uid&&s.st_dev==dev&&s.st_ino==ino&&
        (directory?(S_ISDIR(s.st_mode)&&(s.st_mode&07777)==0700):
        (S_ISREG(s.st_mode)&&s.st_nlink==1&&(s.st_mode&07777)==0600))?0:-1;
}
static int native_browser_remove(int parent,const char *name,int directory,
                                 unsigned uid,uint64_t dev,uint64_t ino) {
    if(native_browser_matches(parent,name,directory,uid,dev,ino))return -1;
    return unlinkat(parent,name,directory?AT_REMOVEDIR:0);
}
static int native_browser_random(char *out) {
    unsigned char data[12];size_t used=0;
    while(used<sizeof data) {
        ssize_t n=getrandom(data+used,sizeof data-used,0);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return -1;
        used+=(size_t)n;
    }
    const char hex[]="0123456789abcdef";
    for(size_t i=0;i<sizeof data;i++){out[i*2]=hex[data[i]>>4];out[i*2+1]=hex[data[i]&15];}
    return 0;
}
""".}
proc browserStat(path:cstring; uid:uint32; kind:cint; minimum,maximum:int64):cint
  {.importc:"native_browser_stat",nodecl.}
proc browserEntry(parent:cint; name:cstring; directory:cint; uid:uint32;
                  device,inode:ptr uint64; data:cstring; length:csize_t):cint
  {.importc:"native_browser_entry",nodecl.}
proc browserMatches(parent:cint; name:cstring; directory:cint; uid:uint32;
                    device,inode:uint64):cint {.importc:"native_browser_matches",nodecl.}
proc browserRemove(parent:cint; name:cstring; directory:cint; uid:uint32;
                   device,inode:uint64):cint {.importc:"native_browser_remove",nodecl.}
proc browserRandom(output:pointer):cint {.importc:"native_browser_random",nodecl.}

const
  browserPolicyLimit = 65536
  browserJsonLimits = JsonLimits(bytes: browserPolicyLimit, depth: 24,
    nodes: 16384, members: 4096, stringBytes: browserPolicyLimit)
  proxyRoot = "__INSTALLER_PATH_DIR_ETC__/labwc/3proxy"
  mullvadDistribution = "__INSTALLER_PATH_DIR_USR__/lib/mullvad-browser/distribution"
  vivaldiMedia = "__INSTALLER_PATH_DIR_VAR__/opt/vivaldi"

proc browserPolicyDirectory(app:string):string =
  case app
  of "chromium":"__INSTALLER_PATH_DIR_ETC__/chromium/policies/managed"
  of "microsoft-edge":"__INSTALLER_PATH_DIR_ETC_OPT__/edge/policies/managed"
  of "vivaldi":"__INSTALLER_PATH_DIR_ETC__/vivaldi/policies/managed"
  of "mullvad-browser":mullvadDistribution
  else:reject()

proc enforceMullvadResolverPolicy(policies:JsonNode) =
  # DNSOverHTTPS is the single browser resolver policy. Do not retain a
  # competing vendor/managed preference for network.trr.mode.
  policies["DNSOverHTTPS"] = %*{"Enabled":false,"Locked":true}
  if policies.hasKey("Preferences"):
    let preferences=policies["Preferences"]
    if preferences.kind!=JObject:reject()
    if preferences.hasKey("network.trr.mode"):preferences.delete("network.trr.mode")

const chromiumResolverPolicies = ["DnsOverHttpsMode","DnsOverHttpsTemplates"]

proc requireChromiumSupplementalPolicy*(raw:string) =
  ## Policy files in the same mandatory directory have no independently
  ## owned resolver authority. Reject a conflicting declaration instead
  ## of relying on the browser's file ordering.
  let policy=strictJson(raw,browserJsonLimits)
  if policy.kind!=JObject:reject()
  for name in chromiumResolverPolicies:
    if policy.hasKey(name):reject()

proc projectBrowserPolicy*(app,raw:string):JsonNode =
  ## The authenticated broker owns transport and resolver selection; the
  ## browser cannot retain an independent proxy or built-in DoH target.
  ## This is managed browser policy, not inspection of arbitrary HTTPS.
  result=strictJson(raw,browserJsonLimits)
  if result.kind!=JObject:reject()
  if app=="mullvad-browser":
    if not result.hasKey("policies") or result["policies"].kind!=JObject:reject()
    result["policies"]["Proxy"] = %*{"Mode":"none","Locked":true}
    enforceMullvadResolverPolicy(result["policies"])
  elif app in ["chromium","microsoft-edge","vivaldi"]:
    result["ProxySettings"] = %*{"ProxyMode":"direct"}
    result["DnsOverHttpsMode"] = %"off"
    if result.hasKey("DnsOverHttpsTemplates"):result.delete("DnsOverHttpsTemplates")
  else:reject()

proc mergeMullvadPolicy*(vendor,managed:JsonNode):JsonNode =
  if vendor.kind!=JObject or managed.kind!=JObject or
      not vendor.hasKey("policies") or vendor["policies"].kind!=JObject or
      not managed.hasKey("policies") or managed["policies"].kind!=JObject:reject()
  # Managed keys override vendor keys, but Preferences is merged by name.
  result=vendor.copy()
  let combined=result["policies"]
  for key,value in managed["policies"].pairs:
    if key=="Preferences":
      if value.kind!=JObject:reject()
      let previous=if combined.hasKey(key):combined[key] else:newJObject()
      if previous.kind!=JObject:reject()
      for name,preference in value.pairs:previous[name]=preference
      combined[key]=previous
    else:combined[key]=value
  for key,value in managed.pairs:
    if key!="policies":result[key]=value
  # A vendor Preferences entry survives the merge unless explicitly
  # retired. Re-establish the resolver policy on the complete overlay.
  enforceMullvadResolverPolicy(combined)

proc stageBrowserEntry(stage:var BrowserResources; parent:cint; name,data:string;
                       directory:bool; uid:uint32):cint =
  if not validRelative(name) or '/' in name or stage.entries.len>=140:reject()
  var entry=BrowserEntry(parent:parent,name:name,directory:directory)
  result=browserEntry(parent,name.cstring,(if directory: 1.cint else: 0.cint),uid,addr entry.device,
    addr entry.inode,data.cstring,csize_t(data.len))
  # An identity is recorded even if a partial write failed, so cleanup can
  # safely retire the exact file; creation with unknown identity is retained.
  if entry.inode!=0:stage.entries.add(entry)
  if result<0:
    if entry.inode==0:stage.uncertain=true
    reject()

proc verifyBrowserResources*(stage:BrowserResources; uid:uint32) =
  if stage.path.len==0:return
  let current=rootRaw(stage.runtime.cstring,uid)
  if current<0:reject()
  defer:discard closeRaw(current)
  if stage.entries.len==0 or browserMatches(current,stage.leaf.cstring,1,uid,
      stage.entries[0].device,stage.entries[0].inode)!=0:reject()
  for entry in stage.entries:
    if browserMatches(entry.parent,entry.name.cstring,(if entry.directory: 1.cint else: 0.cint),uid,
        entry.device,entry.inode)!=0:reject()

proc closeBrowserResources*(stage:var BrowserResources; uid:uint32; confirmed:bool):bool =
  result=confirmed and not stage.uncertain
  if result and stage.entries.len>0:
    try:verifyBrowserResources(stage,uid)
    except CatchableError:result=false
  if result and stage.entries.len>0:
    for i in countdown(stage.entries.high,0):
      let entry=stage.entries[i]
      if browserRemove(entry.parent,entry.name.cstring,(if entry.directory: 1.cint else: 0.cint),uid,
          entry.device,entry.inode)!=0:
        result=false
        break
  for fd in [stage.overlayFd,stage.rootFd,stage.runtimeFd]:
    if fd>=0 and closeRaw(fd)!=0:result=false
  stage.overlayFd = -1; stage.rootFd = -1; stage.runtimeFd = -1
  stage.entries.setLen(0)

proc vivaldiVersions*(raw:string):seq[string] =
  if raw.len>131072:return @[]
  var versions:seq[string]
  var inventories=0
  for line in raw.splitLines:
    const prefix="FFMPEG_VERSIONS=\""
    if line.startsWith(prefix):
      let endQuote=line.find('"',prefix.len)
      if endQuote<0 or line[endQuote+1..^1].strip(chars={' ','\t'}).len!=0:return @[]
      inc inventories
      versions=line[prefix.len..<endQuote].splitWhitespace()
  if inventories!=1 or versions.len notin 1..16:return @[]
  for version in versions:
    if version.len notin 1..96 or version[0] notin {'a'..'z','A'..'Z','0'..'9'}:return @[]
    for c in version:
      if c notin {'a'..'z','A'..'Z','0'..'9','.','_','-'}:return @[]
  result=versions

proc compatibleVivaldiMedia*(anchor:string; uid:uint32):bool =
  for directory in ["__INSTALLER_PATH_DIR_OPT__","__INSTALLER_PATH_DIR_OPT__/vivaldi",
      "__INSTALLER_PATH_DIR_VAR__","__INSTALLER_PATH_DIR_VAR__/opt",vivaldiMedia]:
    if browserStat(directory.cstring,uid,1,0,0)!=1:reject()
  let raw=readTrustedFile(anchor,"__INSTALLER_PATH_DIR_OPT__/vivaldi/vivaldi",131072)
  let versions=vivaldiVersions(raw)
  for version in versions:
    let directory=vivaldiMedia & "/media-codecs-" & version
    let status=browserStat(directory.cstring,uid,1,0,0)
    if status<0:reject()
    if status==0:continue
    let library=browserStat((directory & "/libffmpeg.so").cstring,uid,0,65536,33554432)
    if library<0:reject()
    if library==1:return true

proc prepareBrowserResources*(stage:var BrowserResources; profile:AppProfile;
                              account:DesktopAccount; backend,anchor:string;
                              systemUid:uint32):seq[string] =
  if not profile.browserProxy:return
  let target=browserPolicyDirectory(profile.id)
  if browserStat(target.cstring,systemUid,1,0,0)!=1 or
      browserStat(proxyRoot.cstring,systemUid,1,0,0)!=1:reject()
  stage.runtime=account.runtime
  stage.runtimeFd=rootRaw(account.runtime.cstring,account.uid)
  if stage.runtimeFd<0:reject()
  var random=newString(24)
  if browserRandom(addr random[0])!=0:reject()
  stage.leaf="labwc-" & profile.id & (if backend=="persistent":"-sandbox-" else:"-privacy-") & random
  stage.path=account.runtime & "/" & stage.leaf
  stage.rootFd=stageBrowserEntry(stage,stage.runtimeFd,stage.leaf,"",true,account.uid)
  let overlay=profile.id & "-policy"
  stage.overlayFd=stageBrowserEntry(stage,stage.rootFd,overlay,"",true,account.uid)
  # The root-owned browser JSON is an input to the policy overlay only.
  # No managed-network Lua, ACL, proxy-selection receipt or session settings
  # enter the named payload filesystem.
  let name=if profile.id=="microsoft-edge":"edge" else:profile.id
  var policy=projectBrowserPolicy(profile.id,readTrustedFile(anchor,proxyRoot & "/" & name & ".json",browserPolicyLimit))
  var vendorMounts:seq[string]
  if profile.id=="mullvad-browser":
    var members:seq[string]
    for entry in walkDir(target,relative=true,checkDir=true):
      let leaf = entry.path
      if members.len>=128 or not validRelative(leaf) or '/' in leaf:reject()
      members.add(leaf)
    members.sort()
    for leaf in members:
      let source=target & "/" & leaf
      let kind=browserStat(source.cstring,systemUid,2,0,high(int64))
      if kind notin [1.cint,2.cint]:reject()
      if leaf=="policies.json":
        if kind!=1:reject()
        policy=mergeMullvadPolicy(strictJson(readTrustedFile(anchor,source,browserPolicyLimit),browserJsonLimits),policy)
      else:
        let fd=stageBrowserEntry(stage,stage.overlayFd,leaf,"",kind==2,account.uid)
        if kind==2 and closeRaw(fd)!=0:reject()
        vendorMounts.add(["--ro-bind",source,source])
  else:
    for leaf in ["telemetry.json","security.json","extensions.json","performance.json"]:
      let raw=readTrustedFile(anchor,target & "/" & leaf,browserPolicyLimit)
      requireChromiumSupplementalPolicy(raw)
      discard stageBrowserEntry(stage,stage.overlayFd,leaf,raw,false,account.uid)
  let generated = $policy & "\n"
  if generated.len>browserPolicyLimit:reject()
  let policyLeaf=if profile.id=="mullvad-browser":"policies.json" else:"3proxy.json"
  discard stageBrowserEntry(stage,stage.overlayFd,policyLeaf,generated,false,account.uid)
  addDirectoryChain(result,target)
  result.add(["--ro-bind",stage.path & "/" & overlay,target])
  result.add(vendorMounts)
  if profile.id=="vivaldi":
    if compatibleVivaldiMedia(anchor,systemUid):
      addDirectoryChain(result,vivaldiMedia.parentDir)
      result.add(["--ro-bind",vivaldiMedia,vivaldiMedia])
    for leaf in ["search_engines.json","search_engines_prompt.json"]:
      if browserStat(("__INSTALLER_PATH_DIR_ETC__/vivaldi/search-engines/" & leaf & ".signed").cstring,
          systemUid,0,0,high(int64))!=1:reject()
  verifyBrowserResources(stage,account.uid)

proc expandNamedLayout*(profile:AppProfile; account:DesktopAccount;
                        backend,mode:string; environment:openArray[string];
                        waylandSocket:string;
                        preferences = ApplicationPreferences()):seq[string] =
  if backend=="persistent" and profile.nativePersistentState:
    result=persistentMountLayout(profile,account,preferences)
  elif backend in ["privacy","ram"]:
    result=privacyMountLayout(profile,account,backend,mode,environment,waylandSocket,preferences)
  else:reject()

proc preparePersistentResources*(profile:AppProfile; account:DesktopAccount;
                                 backend:string; mounts,environment:openArray[string];
                                 waylandSocket:string; systemUid:uint32;
                                 mediaRoot="__INSTALLER_PATH_DIR_RUN__/media";
                                 rdpShare=""; documentPortal=true;
                                 preferences = ApplicationPreferences()):PersistentResources =
  let enabled = backend=="persistent" and profile.nativePersistentState
  let privateTmpfs = enabled and preferences.storage.mode == storagePrefPrivateTmpfs
  if rdpShare.len>0 and (not enabled or profile.id!="freerdp" or rdpShare[0]!='/' or
      not validRelative(rdpShare[1..^1])):reject()
  var admittedHome:seq[tuple[mount:HomeMount, writable:bool]]
  var admittedRuntime:seq[RuntimeMount]
  var admittedIntegrationBinds:seq[DirectoryBind]
  var admittedPersistentBinds:seq[DirectoryBind]
  var admittedMedia:string
  var systemResources:tuple[optional,required:seq[string]]
  var discoveryFd,runtimeFd = -1.cint
  defer:
    if discoveryFd>=0:discard closeRaw(discoveryFd)
    if runtimeFd>=0:discard closeRaw(runtimeFd)
  if enabled:
    # The native supervisor has already admitted the exact display socket.
    # Do not repeat that lookup in the transitional Python preparer.
    let fields=environmentFields(environment)
    let display=fields.getOrDefault("WAYLAND_DISPLAY")
    if not validRuntimeName(display) or display=="bus" or
        waylandSocket!=account.runtime & "/" & display:reject()
    runtimeFd=rootRaw(account.runtime.cstring,account.uid)
    if runtimeFd<0:reject()
    var runtimeSeenPaths:seq[string]
    if profile.runtimeMounts.len>256:reject()
    for mount in profile.runtimeMounts:
      if not runtimeMountEnabled(preferences, mount, documentPortal): continue
      if not validRelative(mount.path) or mount.path in runtimeSeenPaths or
          mount.path.split('/')[0] in ["bus","labwc-session-closing",display,profile.sharedTemp]:reject()
      runtimeSeenPaths.add(mount.path)
      let status=runtimeMountRaw(runtimeFd,account.runtime.cstring,mount.path.cstring,
        account.uid,(if mount.directory: 1.cint else: 0.cint))
      if status<0 or (status==0 and mount.required):reject()
      if status==1:admittedRuntime.add(mount)
    if profile.homeMounts.len>0 or profile.id in ["chromium","vivaldi"]:
      discoveryFd=rootRaw(account.home.cstring,account.uid)
      if discoveryFd<0:reject()
    if profile.runtimeStateDirectories.len>128 or profile.runtimeStateFiles.len>128:reject()
    let vendorStateAllowed = not privateTmpfs and preferences.storage.integration.vendorState != gateFalse
    if vendorStateAllowed:
      for path in profile.runtimeStateDirectories:
        if not validRelative(path) or path in result.stateDirectories:reject()
        let memberId = stateDirMemberId(path)
        if memberId.len > 0 and not integrationMemberEnabled(preferences, memberId): continue
        result.stateDirectories.add(path)
      var stateFilePaths:seq[string]
      for entry in profile.runtimeStateFiles:
        if not validRelative(entry.path) or '/' notin entry.path or
            entry.path in stateFilePaths or entry.path in result.stateDirectories or
            (entry.seed.len>0 and (entry.seed[0]!='/' or not validRelative(entry.seed[1..^1]))):reject()
        let memberId = stateFileMemberId(entry.path)
        if memberId.len > 0 and not integrationMemberEnabled(preferences, memberId): continue
        if entry.path[0..<entry.path.rfind('/')] notin result.stateDirectories: continue
        stateFilePaths.add(entry.path)
        result.stateFiles.add(entry)
    result.stateSystemUid=systemUid
    var homeSeen:seq[string]
    if profile.homeMounts.len>640:reject()
    for mount in profile.homeMounts:
      if not validRelative(mount.path) or mount.path in homeSeen:reject()
      homeSeen.add(mount.path)
      let access = homeMountAccess(preferences, mount)
      if access == mountDeny: continue
      let writable = access == mountRw
      # ChatGPT retains its existing read-only work-area mode exception.
      let privateMode=not writable and profile.id!="chatgpt"
      # The compiled owner creates this approved directory after admitting
      # the full mount plan, including on a fresh account.
      if not privateTmpfs and mount.kind==homeOptionalRwDirectory and mount.path in result.stateDirectories:
        result.createdHomeMounts.add(mount.path)
        admittedHome.add((mount, writable))
        continue
      let status=homeMountRaw(discoveryFd,mount.path.cstring,account.uid,
        (if isDirectory(mount): 1.cint else: 0.cint),(if writable: 1.cint else: 0.cint),(if privateMode: 1.cint else: 0.cint))
      if mount.kind in {homeRequiredRoFile,homeRequiredRwFile}:
        if status!=1:reject()
      elif status<0 and profile.id!="chatgpt":reject()
      if status==1:admittedHome.add((mount, writable))
    if profile.userMediaDirectory and
        preferences.storage.integration.media != gateFalse and
        preferences.resources[resRemovableMedia] != gateFalse:
      admittedMedia=mediaDirectory(account,systemUid,mediaRoot)
    systemResources=prepareAbsoluteResources(profile,account,systemUid,preferences = preferences)
    result.databaseDirectory=if not privateTmpfs and preferences.storage.integration.database != gateFalse:
      profile.databaseDirectory else: ""
    result.databaseSystemUid=systemUid
    result.preserve=profile.preservePersistentModes
    result.shared=if not privateTmpfs and preferences.storage.shareTemp != gateFalse:
      profile.sharedTemp else: ""
    result.strictIntegration=profile.id=="tutanota"
    if not privateTmpfs:
      for path in profile.persistentPaths:
        if not validRelative(path):reject()
        if profile.id == "bitwarden" and path in profile.messagingPaths:
          if preferences.storage.integration.nativeMessaging == gateFalse or
              not integrationMemberEnabled(preferences, "bitwarden_native_messaging"):
            continue
        if persistentPathEnabled(preferences, path):
          result.paths.add(path)
      var destinations:seq[string]
      for pair in profile.integrationBinds:
        if not validRelative(pair.source) or not validRelative(pair.destination) or
            pair.destination in destinations:reject()
        destinations.add(pair.destination)
        if preferences.storage.integration.vendorState == gateFalse: continue
        if profile.id == "tutanota":
          if pair.destination == ".config" and
              not integrationMemberEnabled(preferences, "tuta_integration_config"): continue
          if pair.destination == ".local/share/applications" and
              not integrationMemberEnabled(preferences, "tuta_integration_apps"): continue
        admittedIntegrationBinds.add(pair)
        if pair.source notin result.integrationPaths:result.integrationPaths.add(pair.source)
      for pair in profile.persistentBinds:
        if not validRelative(pair.source) or not validRelative(pair.destination) or
            pair.destination in destinations:reject()
        destinations.add(pair.destination)
        if not persistentPathEnabled(preferences, pair.destination): continue
        admittedPersistentBinds.add(pair)
        if pair.source notin result.integrationPaths:result.integrationPaths.add(pair.source)
      if profile.id=="bitwarden" and
          preferences.storage.integration.nativeMessaging != gateFalse and
          integrationMemberEnabled(preferences, "bitwarden_native_messaging"):
        # Preserve the former runtime-state requirement: messaging directories
        # must be private even when ordinary browser profile modes are retained.
        for path in profile.messagingPaths:
          if path in result.paths and path notin result.privatePaths:
            result.privatePaths.add(path)
      if profile.id in ["chromium","vivaldi"]:
        const legacy=".pki/nssdb"
        const modern=".local/share/pki/nssdb"
        var stores:seq[string]
        for path in [legacy,modern]:
          if not persistentPathEnabled(preferences, path): continue
          let status=existsRaw(discoveryFd,path.cstring)
          if status<0:reject()
          if status==1:stores.add(path)
        var filtered:seq[string]
        for path in result.paths:
          if path notin [legacy,modern]:filtered.add(path)
        if stores.len==0 and persistentPathEnabled(preferences, legacy):stores.add(legacy)
        filtered.add(stores)
        result.paths = filtered
    if result.shared.len>0:
      if not validRuntimeName(result.shared) or
          fields.getOrDefault("TMPDIR")!=account.runtime & "/" & result.shared:reject()
  var stateSeen,sharedSeen,runtimeSeen,homePrivate,runtimeDirectory,runtimePrivate:bool
  var optionalSystemSeen,requiredSystemSeen:bool
  var i=0
  while i<mounts.len:
    case mounts[i]
    of optionalSystemMarker:
      if not enabled or optionalSystemSeen or homePrivate:reject()
      optionalSystemSeen=true
      result.mounts.add(systemResources.optional)
      inc i
    of stateMarker:
      if not enabled or not optionalSystemSeen or stateSeen or not homePrivate:reject()
      stateSeen=true
      # Parent integration mounts precede the real account state. The later
      # compatibility-style pairs follow it; neither comes from caller argv.
      for pair in admittedIntegrationBinds:
        bindDirectory(result.mounts,account.home & "/" & pair.source,account.home & "/" & pair.destination)
      for path in result.paths:bindDirectory(result.mounts,account.home & "/" & path)
      for pair in admittedPersistentBinds:
        bindDirectory(result.mounts,account.home & "/" & pair.source,account.home & "/" & pair.destination)
      for entry in admittedHome:
        let path=account.home & "/" & entry.mount.path
        let parent=if isDirectory(entry.mount):path else:path[0..<path.rfind('/')]
        addDirectoryChain(result.mounts,parent)
        result.mounts.add([(if entry.writable:"--bind" else:"--ro-bind"),path,path])
      if admittedMedia.len>0:bindDirectory(result.mounts,admittedMedia)
      inc i
    of requiredSystemMarker:
      if not enabled or not stateSeen or requiredSystemSeen or runtimeDirectory:reject()
      requiredSystemSeen=true
      if rdpShare.len>0:bindDirectory(result.mounts,rdpShare,rdpDestination)
      result.mounts.add(systemResources.required)
      inc i
    of sharedMarker:
      if not enabled or not stateSeen or not requiredSystemSeen or not runtimePrivate or sharedSeen or runtimeSeen or
          result.shared.len==0:reject()
      sharedSeen=true
      bindDirectory(result.mounts,account.runtime & "/" & result.shared)
      inc i
    of runtimeMarker:
      if not enabled or not stateSeen or not requiredSystemSeen or not runtimePrivate or runtimeSeen or
          sharedSeen!=(result.shared.len>0):reject()
      runtimeSeen=true
      result.mounts.add(["--bind",waylandSocket,waylandSocket])
      for mount in admittedRuntime:
        let path=account.runtime & "/" & mount.path
        addDirectoryChain(result.mounts,path[0..<path.rfind('/')])
        result.mounts.add(["--bind",path,path])
      inc i
    else:
      let width=case mounts[i]
        of "--dir","--tmpfs":2
        of "--chmod","--bind","--bind-try","--ro-bind","--ro-bind-try",
           "--dev-bind","--dev-bind-try":3
        else:reject()
      if i+width>mounts.len:reject()
      # The selected share is exclusively synthesized by this native owner.
      let destination=mounts[i+width-1]
      if destination==rdpDestination or destination.startsWith(rdpDestination & "/"):reject()
      if mounts[i]=="--tmpfs" and mounts[i+1]==account.home:homePrivate=true
      if mounts[i]=="--dir" and mounts[i+1]==account.runtime:runtimeDirectory=true
      if mounts[i]=="--chmod" and mounts[i+1]=="0700" and mounts[i+2]==account.runtime:
        runtimePrivate=runtimeDirectory
      result.mounts.add(mounts[i..<i+width])
      inc i,width
  if stateSeen!=enabled or runtimeSeen!=enabled or optionalSystemSeen!=enabled or
      requiredSystemSeen!=enabled or sharedSeen!=(enabled and result.shared.len>0):reject()

proc ensurePersistentResources*(resources:PersistentResources; account:DesktopAccount) =
  if resources.databaseDirectory.len>0:
    var gid:uint32
    if databaseGroupRaw(addr gid)!=0:reject()
    ensureDatabaseState(resources.databaseDirectory,account,resources.databaseSystemUid,gid)
  if resources.paths.len>0 or resources.integrationPaths.len>0 or resources.stateDirectories.len>0:
    let fd=rootRaw(account.home.cstring,account.uid)
    if fd<0:reject()
    try:
      for path in resources.integrationPaths:
        if ensureRaw(fd,account.home.cstring,path.cstring,account.uid,0,(if resources.strictIntegration: 1.cint else: 0.cint))!=0:reject()
      for path in resources.stateDirectories:
        if ensureRaw(fd,account.home.cstring,path.cstring,account.uid,0,1)!=0:reject()
      for path in resources.paths:
        if path in resources.integrationPaths or path in resources.stateDirectories:continue
        let preserve=resources.preserve and path notin resources.privatePaths
        if ensureRaw(fd,account.home.cstring,path.cstring,account.uid,(if preserve: 1.cint else: 0.cint),0)!=0:reject()
      for path in resources.createdHomeMounts:
        if homeMountRaw(fd,path.cstring,account.uid,1,1,0)!=1:reject()
      for entry in resources.stateFiles:
        if stateFileRaw(fd,account.home.cstring,entry.path.cstring,entry.seed.cstring,
            account.uid,resources.stateSystemUid)!=0:reject()
    finally:
      discard closeRaw(fd)
  if resources.shared.len>0:
    let fd=rootRaw(account.runtime.cstring,account.uid)
    if fd<0:reject()
    try:
      if ensureRaw(fd,account.runtime.cstring,resources.shared.cstring,account.uid,0,0)!=0:reject()
    finally:
      discard closeRaw(fd)
