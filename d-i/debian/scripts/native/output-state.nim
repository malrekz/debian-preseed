# Descriptor-anchored output state and the shared output/gamma lock.
# No fallback directory, shell, interpreter or unbounded wait.
when not defined(linux):
  {.error: "Linux output state backend required".}
import std/[options,os,posix]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <time.h>
#include <unistd.h>

static int64_t os_now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC,&t)) return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
static int os_private_dir(int fd) {
    struct stat s;
    return !fstat(fd,&s) && S_ISDIR(s.st_mode) && s.st_uid==getuid() &&
        (s.st_mode&07777)==0700;
}
static int os_private_file(const struct stat *s) {
    return S_ISREG(s->st_mode) && s->st_uid==getuid() && s->st_nlink==1 &&
        (s->st_mode&07777)==0600;
}
static int os_identity(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino;
}
static int os_unchanged(const struct stat *a,const struct stat *b) {
    return os_identity(a,b) && a->st_size==b->st_size &&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec &&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec;
}
static int os_named(int dir,const char *name,int fd) {
    struct stat a,b;
    return !fstat(fd,&a) && !fstatat(dir,name,&b,AT_SYMLINK_NOFOLLOW) &&
        os_identity(&a,&b);
}
static int os_open(const char *path,int *runtime,int *state) {
    *runtime=*state=-1;
    if (getuid()!=geteuid()) { errno=EPERM;return -1; }
    int r=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (r<0) return -1;
    if (!os_private_dir(r)) { close(r);errno=EPERM;return -1; }
    if (mkdirat(r,"labwc",0700) && errno!=EEXIST) { close(r);return -1; }
    int s=openat(r,"labwc",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (s<0) { close(r);return -1; }
    if (!os_private_dir(s) || !os_named(r,"labwc",s)) {
        close(s);close(r);errno=EPERM;return -1;
    }
    *runtime=r;*state=s;return 0;
}
static int os_closing(int runtime) {
    struct stat st;
    if (!fstatat(runtime,"labwc-session-closing",&st,AT_SYMLINK_NOFOLLOW)) return 1;
    return errno==ENOENT?0:-1;
}
static int os_safe_store(int runtime,int state,int lock) {
    struct stat st;
    return os_private_dir(runtime) && os_private_dir(state) &&
        os_named(runtime,"labwc",state) && lock>=0 &&
        !fstat(lock,&st) && os_private_file(&st) &&
        os_named(state,"output-refresh.lock",lock);
}
static int os_lock(int runtime,int state,int signal_fd,int timeout) {
    if (timeout<0 || timeout>15000 || !os_named(runtime,"labwc",state)) {
        errno=EINVAL;return -1;
    }
    int fd=openat(state,"output-refresh.lock",
        O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    if (fd<0) return -1;
    if (!os_safe_store(runtime,state,fd)) { close(fd);errno=EPERM;return -1; }
    int64_t start=os_now();
    if (start<0) { close(fd);return -1; }
    int64_t deadline=start+timeout;
    for (;;) {
        if (os_closing(runtime)!=0) { errno=ECANCELED;break; }
        if (!flock(fd,LOCK_EX|LOCK_NB)) {
            if (os_safe_store(runtime,state,fd) && os_closing(runtime)==0) return fd;
            errno=EPERM;break;
        }
        if (errno!=EWOULDBLOCK && errno!=EAGAIN && errno!=EINTR) break;
        int64_t now=os_now();
        if (now<0 || now>=deadline) { errno=ETIMEDOUT;break; }
        int delay=(int)(deadline-now);
        if (delay>100) delay=100;
        struct pollfd p={signal_fd,POLLIN,0};
        int rc=poll(&p,1,delay);
        if (rc>0) { errno=ECANCELED;break; }
        if (rc<0 && errno!=EINTR) break;
    }
    int saved=errno;close(fd);errno=saved;return -1;
}
static int os_allowed(const char *name) {
    return !strcmp(name,"output-topology.state") ||
        !strcmp(name,"output-idle-topology.state") ||
        !strcmp(name,"output-idle-topology.restore");
}
/* Return 1 for a file, 0 for actual absence, -1 for ambiguous/unsafe state.
 * Readers must not collapse errors into absence and resume modesetting. */
static int os_read(int runtime,int state,int lock,const char *name,char *out,
                   size_t cap,size_t *len) {
    if (!os_allowed(name) || !os_safe_store(runtime,state,lock)) {
        errno=EPERM;return -1;
    }
    int fd=openat(state,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) return errno==ENOENT?0:-1;
    struct stat before,after,named;
    int rc=-1;
    if (fstat(fd,&before) || !os_private_file(&before) ||
        before.st_size<0 || (uint64_t)before.st_size>cap) { errno=EPERM;goto done; }
    size_t off=0;
    unsigned interrupted=0;
    while (off<(size_t)before.st_size) {
        ssize_t n=read(fd,out+off,(size_t)before.st_size-off);
        if (n<0 && errno==EINTR && ++interrupted<=64) continue;
        if (n<=0) { errno=EIO;goto done; }
        interrupted=0;off+=(size_t)n;
    }
    if (fstat(fd,&after) || !os_private_file(&after) ||
        fstatat(state,name,&named,AT_SYMLINK_NOFOLLOW) ||
        !os_private_file(&named) || !os_unchanged(&before,&after) ||
        !os_unchanged(&after,&named) || !os_safe_store(runtime,state,lock)) {
        errno=ESTALE;goto done;
    }
    *len=off;rc=1;
done:
    { int saved=errno;close(fd);errno=saved; }
    return rc;
}
static int os_destination(int state,const char *name) {
    struct stat st;
    if (fstatat(state,name,&st,AT_SYMLINK_NOFOLLOW)) return errno==ENOENT?0:-1;
    if (!os_private_file(&st)) { errno=EPERM;return -1; }
    return 1;
}
/* Publish from an exclusive temporary inode on the same filesystem.
 * fsync before rename, then fsync the containing directory. */
static int os_write(int runtime,int state,int lock,const char *name,
                    const char *content,size_t len) {
    if (!os_allowed(name) || !len || len>1048576 ||
        !os_safe_store(runtime,state,lock) || os_destination(state,name)<0 ||
        os_closing(runtime)!=0) { errno=EPERM;return -1; }
    char tmp[64];
    unsigned char random[16];
    if (getrandom(random,sizeof random,GRND_NONBLOCK)!=(ssize_t)sizeof random) return -1;
    memcpy(tmp,".output.",9);
    for (size_t i=0;i<sizeof random;i++)
        snprintf(tmp+8+2*i,3,"%02x",(unsigned)random[i]);
    int fd=openat(state,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -1;
    int rc=-1,renamed=0;
    size_t off=0;
    unsigned interrupted=0;
    while (off<len) {
        ssize_t n=write(fd,content+off,len-off);
        if (n<0 && errno==EINTR && ++interrupted<=64) continue;
        if (n<=0) { errno=EIO;goto done; }
        interrupted=0;off+=(size_t)n;
    }
    if (fsync(fd) || !os_named(state,tmp,fd) ||
        !os_safe_store(runtime,state,lock) || os_destination(state,name)<0 ||
        os_closing(runtime)!=0) goto done;
    if (renameat(state,tmp,state,name)) goto done;
    renamed=1;
    if (fsync(state)) goto done;
    rc=0;
done:
    { int saved=errno;
      if (!renamed && os_named(state,tmp,fd)) unlinkat(state,tmp,0);
      close(fd);errno=saved; }
    return rc;
}
static int os_remove(int runtime,int state,int lock,const char *name) {
    if (!os_allowed(name) || !os_safe_store(runtime,state,lock) ||
        os_closing(runtime)!=0) { errno=EPERM;return -1; }
    int present=os_destination(state,name);
    if (present<=0) return present;
    if (unlinkat(state,name,0)) return -1;
    return fsync(state);
}
""".}

type
  StateFile* = enum topology, idle, restoreRequest
  StateStore* = object
    runtime, directory, lock: cint

const names = ["output-topology.state","output-idle-topology.state","output-idle-topology.restore"]
const capacities = [1048576,65536,64]

proc openRaw(path:cstring;runtime,state:ptr cint):cint {.importc:"os_open",nodecl.}
proc lockRaw(runtime,state,signalFd,timeout:cint):cint {.importc:"os_lock",nodecl.}
proc readRaw(runtime,state,lock:cint;name:cstring;outp:pointer;cap:csize_t;len:ptr csize_t):cint {.importc:"os_read",nodecl.}
proc writeRaw(runtime,state,lock:cint;name:cstring;data:pointer;len:csize_t):cint {.importc:"os_write",nodecl.}
proc removeRaw(runtime,state,lock:cint;name:cstring):cint {.importc:"os_remove",nodecl.}
proc closingRaw(runtime:cint):cint {.importc:"os_closing",nodecl.}

proc release*(store:var StateStore) =
  if store.lock>=0:
    discard posix.close(store.lock)
    store.lock = -1

proc close*(store:var StateStore) =
  store.release()
  if store.directory>=0: discard posix.close(store.directory)
  if store.runtime>=0: discard posix.close(store.runtime)
  store.directory = -1
  store.runtime = -1

proc openAt(path:string):StateStore =
  result=StateStore(runtime: -1,directory: -1,lock: -1)
  if openRaw(path.cstring,addr result.runtime,addr result.directory)!=0:
    raiseOSError(osLastError(),"open output runtime state")

proc openStore*():StateStore =
  let path="__INSTALLER_PATH_DIR_RUN_USER__/" & $getuid()
  if getuid()==0 or getEnv("XDG_RUNTIME_DIR")!=path:
    raise newException(ValueError,"invalid desktop runtime identity")
  openAt(path)

proc acquire*(store:var StateStore;signalFd:cint = -1;timeout=15000) =
  if store.lock>=0: raise newException(ValueError,"output lock already held")
  if timeout notin 0..15000: raise newException(ValueError,"invalid output lock deadline")
  store.lock=lockRaw(store.runtime,store.directory,signalFd,cint(timeout))
  if store.lock<0: raiseOSError(osLastError(),"acquire output refresh lock")

proc sessionClosing*(store:StateStore):bool =
  closingRaw(store.runtime)!=0

proc read*(store:StateStore;key:StateFile):Option[string] =
  var data=newString(capacities[ord(key)])
  var length:csize_t
  let rc=readRaw(store.runtime,store.directory,store.lock,names[ord(key)].cstring,
    addr data[0],csize_t(data.len),addr length)
  if rc<0: raiseOSError(osLastError(),"read output " & $key)
  if rc==0: return none(string)
  data.setLen(int(length))
  some(data)

proc write*(store:StateStore;key:StateFile;data:string) =
  if data.len notin 1..capacities[ord(key)]:
    raise newException(ValueError,"invalid output state length")
  if writeRaw(store.runtime,store.directory,store.lock,names[ord(key)].cstring,
      cast[pointer](unsafeAddr data[0]),csize_t(data.len))!=0:
    raiseOSError(osLastError(),"publish output " & $key)

proc remove*(store:StateStore;key:StateFile) =
  if removeRaw(store.runtime,store.directory,store.lock,names[ord(key)].cstring)!=0:
    raiseOSError(osLastError(),"remove output " & $key)

when isMainModule:
  # Source-stage fixture executable only. This entry point is not installed.
  # The isolated fixture supplies its own private test runtime directory.
  if paramCount()!=2 or paramStr(1)!="--fixture-state": quit(64)
  var store=openAt(paramStr(2))
  try:
    store.acquire(timeout=0)
    if store.read(idle).isSome: quit(1)
    store.write(idle,"v1\nfixture\n")
    store.write(restoreRequest,"restore\n")
    if store.read(idle).get()!="v1\nfixture\n": quit(1)
    store.remove(restoreRequest)
    store.remove(idle)
    if store.read(idle).isSome: quit(1)
  finally:
    store.close()
