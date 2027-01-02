## Per-user kernel leases and crash-persistent recovery intent.
## State exists only while recovery is outstanding. Mutators hold
## admission.lock; the guard never waits for a workload under it.
import std/[json,os,sets,monotimes]
import posix
import bounded_json

const StateLimit=256*1024
const RuntimeRoot="__INSTALLER_PATH_DIR_RUN_USER__"
const ProcRoot="__INSTALLER_PATH_DIR_PROC__"

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int ai_safe_dir(const char *path) {
    /* Walk absolute components from / with O_NOFOLLOW rather than openat2:
       llama-whisper-guard.service and llama-server.service set
       RestrictSUIDSGID=yes, under which systemd rejects openat2(2) with ENOSYS. */
    char copy[4096];
    size_t size=path ? strlen(path) : 0;
    if(!path || path[0]!='/' || size<2 || size>=sizeof copy) return -1;
    memcpy(copy,path,size+1);
    int dir=open("/",O_PATH|O_DIRECTORY|O_CLOEXEC);
    if(dir<0) return -1;
    struct stat s;
    if(fstat(dir,&s) || !S_ISDIR(s.st_mode) || s.st_uid!=0 || (s.st_mode&022)) {
        close(dir); return -1;
    }
    char *save=NULL;
    char *part=strtok_r(copy,"/",&save);
    if(!part || !strcmp(part,"proc")) { close(dir); return -1; }
    while(part) {
        if(!strcmp(part,".") || !strcmp(part,"..")) { close(dir); return -1; }
        char *next_part=strtok_r(NULL,"/",&save);
        int flags=(next_part ? O_PATH : O_RDONLY)|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
        int next=openat(dir,part,flags);
        close(dir); dir=next;
        if(dir<0) return -1;
        part=next_part;
    }
    if(fstat(dir,&s) || !S_ISDIR(s.st_mode) || s.st_uid!=getuid() || (s.st_mode&07777)!=0700) {
        close(dir); return -1;
    }
    return dir;
}
static int ai_state_dir(const char *runtime) {
    int root=ai_safe_dir(runtime),fd=-1;
    struct stat s;
    if(root<0)return -1;
    if(mkdirat(root,"llama-whisper",0700)&&errno!=EEXIST)goto done;
    fd=openat(root,"llama-whisper",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(fd>=0 && (fstat(fd,&s)||s.st_uid!=getuid()||(s.st_mode&07777)!=0700)) {
        close(fd);fd=-1;
    }
done:
    close(root);return fd;
}
static int ai_verify_dir(int fd,const char *path) {
    int current=ai_safe_dir(path);
    struct stat a,b;
    if(current<0)return -1;
    int bad=fstat(fd,&a)||fstat(current,&b)||a.st_dev!=b.st_dev||a.st_ino!=b.st_ino;
    close(current);return bad?-1:0;
}
static int ai_regular(int fd) {
    struct stat s;
    return !fstat(fd,&s)&&S_ISREG(s.st_mode)&&s.st_uid==getuid()&&
           s.st_nlink==1&&(s.st_mode&07777)==0600;
}
static int ai_lock_fd(int dir,const char *name) {
    int fd=openat(dir,name,O_CREAT|O_RDWR|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd>=0&&!ai_regular(fd)){close(fd);return -1;}
    return fd;
}
static int ai_flock(int fd,int exclusive,int nonblocking) {
    int op=(exclusive?LOCK_EX:LOCK_SH)|(nonblocking?LOCK_NB:0),rc;
    do{rc=flock(fd,op);}while(rc<0&&errno==EINTR);
    if(!rc)return 1;
    if(errno==EWOULDBLOCK)return 0;
    return -1;
}
static int ai_unlock(int fd){return flock(fd,LOCK_UN);}
static int ai_inherit(int fd) {
    int flags=fcntl(fd,F_GETFD);
    return flags<0?-1:fcntl(fd,F_SETFD,flags&~FD_CLOEXEC);
}
static int ai_state_read(int dir,char *data,size_t cap) {
    int fd=openat(dir,"state.json",O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return errno==ENOENT?0:-1;
    struct stat s;
    if(!ai_regular(fd)||fstat(fd,&s)||s.st_size<=0||(uint64_t)s.st_size>cap){close(fd);return -1;}
    size_t used=0;
    while(used<(size_t)s.st_size) {
        ssize_t n=read(fd,data+used,(size_t)s.st_size-used);
        if(n<0&&errno==EINTR)continue;
        if(n<=0){close(fd);return -1;}
        used+=(size_t)n;
    }
    char extra;
    ssize_t tail;
    do{tail=read(fd,&extra,1);}while(tail<0&&errno==EINTR);
    close(fd);
    return tail==0?(int)used:-1;
}
static int ai_state_publish(int dir,const char *data,size_t length) {
    uint64_t random;
    if(getrandom(&random,sizeof random,0)!=(ssize_t)sizeof random)return -1;
    char name[64];
    if(snprintf(name,sizeof name,"pending.%ld.%016llx",(long)getpid(),
                (unsigned long long)random)<0)return -1;
    int fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return -1;
    size_t used=0;
    int ok=0;
    if(!ai_regular(fd))goto done;
    while(used<length) {
        ssize_t n=write(fd,data+used,length-used);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)goto done;
        used+=(size_t)n;
    }
    if(fsync(fd)||renameat(dir,name,dir,"state.json")||fsync(dir))goto done;
    ok=1;
done:
    close(fd);
    if(!ok)unlinkat(dir,name,0);
    return ok?0:-1;
}
static int ai_state_clear(int dir) {
    if(unlinkat(dir,"state.json",0)&&errno!=ENOENT)return -1;
    return fsync(dir);
}
/* /proc starttime is a PID-reuse fence, not authority to signal a task.
   A vanished process is different from denied or malformed telemetry. */
static int ai_start_ticks(const char *root,int pid,uint64_t *ticks) {
    char path[4096],buf[4096];
    int n=snprintf(path,sizeof path,"%s/%d/stat",root,pid);
    if(n<=0||n>=(int)sizeof path)return -1;
    int fd=open(path,O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if(fd<0)return errno==ENOENT||errno==ESRCH?1:-1;
    struct stat s;
    if(fstat(fd,&s)||s.st_uid!=getuid()){close(fd);return -1;}
    ssize_t got;
    do{got=read(fd,buf,sizeof buf-1);}while(got<0&&errno==EINTR);
    int saved=errno;
    close(fd);
    if(got<0)return saved==ESRCH||saved==ENOENT?1:-1;
    if(got==0)return 1;
    if(got>=(ssize_t)sizeof buf-1)return -1;
    buf[got]=0;
    char *end=strrchr(buf,')');
    if(!end||end[1]!=' ')return -1;
    char *p=end+2;
    for(int field=3;field<22;++field) {
        p=strchr(p,' ');
        if(!p)return -1;
        while(*p==' ')++p;
    }
    if(*p<'0'||*p>'9')return -1;
    errno=0;
    unsigned long long value=strtoull(p,&end,10);
    if(errno||!value||(*end!=' '&&*end!='\n'&&*end))return -1;
    *ticks=(uint64_t)value;
    return 0;
}
static int ai_pin(const char *root,int pid,uint64_t expected) {
    if(!expected)return -2;
    int fd=(int)syscall(SYS_pidfd_open,pid,0);
    if(fd<0)return errno==ESRCH?-2:-1;
    uint64_t actual;
    int rc=ai_start_ticks(root,pid,&actual);
    if(rc||actual!=expected){close(fd);return rc<0?-1:-2;}
    return fd;
}
static int ai_wait_pin(int fd,int timeout) {
    struct pollfd p={fd,POLLIN,0};
    int rc;
    do{rc=poll(&p,1,timeout);}while(rc<0&&errno==EINTR);
    if(rc==0)return 0;
    if(rc==1&&(p.revents&(POLLIN|POLLHUP))&&!(p.revents&(POLLERR|POLLNVAL)))return 1;
    return -1;
}
static int ai_trusted_binary(const char *path) {
    struct stat s;
    return !lstat(path,&s)&&S_ISREG(s.st_mode)&&s.st_uid==0&&s.st_gid==0&&
           (s.st_mode&07777)==0755;
}
""".}
proc stateDir(runtime:cstring):cint {.importc:"ai_state_dir",nodecl.}
proc verifyDir(fd:cint; path:cstring):cint {.importc:"ai_verify_dir",nodecl.}
proc lockFd(dir:cint; name:cstring):cint {.importc:"ai_lock_fd",nodecl.}
proc lockRaw(fd,exclusive,nonblocking:cint):cint {.importc:"ai_flock",nodecl.}
proc unlockRaw(fd:cint):cint {.importc:"ai_unlock",nodecl.}
proc inheritRaw(fd:cint):cint {.importc:"ai_inherit",nodecl.}
proc readRaw(dir:cint; data:pointer; cap:csize_t):cint {.importc:"ai_state_read",nodecl.}
proc publishRaw(dir:cint; data:cstring; length:csize_t):cint {.importc:"ai_state_publish",nodecl.}
proc clearRaw(dir:cint):cint {.importc:"ai_state_clear",nodecl.}
proc startRaw(root:cstring; pid:cint; ticks:ptr uint64):cint {.importc:"ai_start_ticks",nodecl.}
proc pinRaw(root:cstring; pid:cint; ticks:uint64):cint {.importc:"ai_pin",nodecl.}
proc waitRaw(fd,timeout:cint):cint {.importc:"ai_wait_pin",nodecl.}
proc trustedRaw(path:cstring):cint {.importc:"ai_trusted_binary",nodecl.}

type
  CoordinationRoot* = object
    fd:cint
    path*:string
  ProcessIdentity* = object
    pid*:int
    startTicks*:uint64
  RecoveryState* = object
    processes*:seq[ProcessIdentity]
    cuda*,restore*:bool

proc fail*(message:string) {.noreturn.}=raise newException(ValueError,message)
proc clockMs*():int64=getMonoTime().ticks div 1000000
proc closeFd*(fd:cint) =
  if fd>=0:discard posix.close(fd)
proc openCoordination*():CoordinationRoot =
  let uid=getuid()
  let runtime=RuntimeRoot & "/" & $uid
  if uid==0 or uid!=geteuid() or getgid()!=getegid() or getEnv("XDG_RUNTIME_DIR")!=runtime:
    fail("invalid coordination identity")
  result.fd=stateDir(runtime.cstring)
  if result.fd<0:fail("unsafe coordination directory")
  result.path=runtime & "/llama-whisper"
proc close*(root:CoordinationRoot)=closeFd(root.fd)
proc verify(root:CoordinationRoot) =
  if verifyDir(root.fd,root.path.cstring)!=0:fail("coordination directory changed")
proc openLock*(root:CoordinationRoot; name:string):cint =
  if name notin ["admission.lock","leases.lock"]:fail("invalid coordination lock")
  root.verify()
  result=lockFd(root.fd,name.cstring)
  if result<0:fail("unsafe coordination lock")
proc tryLock*(fd:cint; exclusive:bool):bool =
  let status=lockRaw(fd,cint(exclusive),1)
  if status<0:fail("coordination lock failed")
  status==1
proc boundedLock*(fd:cint; exclusive:bool; timeout:int) =
  let deadline=clockMs()+int64(timeout)
  var backoff=5'i64
  while not tryLock(fd,exclusive):
    let remaining=deadline-clockMs()
    if remaining<=0:fail("coordination admission deadline")
    sleep(int(min(backoff,remaining)))
    backoff=if backoff<10:10'i64 elif backoff<25:25'i64 else:50'i64
proc waitExclusive*(fd:cint) =
  if lockRaw(fd,1,0)!=1:fail("lease wait failed")
proc unlock*(fd:cint) =
  if unlockRaw(fd)!=0:fail("lease release failed")
proc inheritLease*(fd:cint) =
  if inheritRaw(fd)!=0:fail("cannot transfer kernel lease")
proc trustedBinary*(path:string):bool=trustedRaw(path.cstring)!=0

proc decodeState*(raw:string):RecoveryState =
  if raw.len==0:return
  let value=strictJson(raw,JsonLimits(bytes:StateLimit,depth:5,nodes:13000,members:4096,stringBytes:32))
  exactKeys(value,["version","processes","cuda","restore"])
  discard requireInt(value["version"],1,1)
  result.cuda=requireBool(value["cuda"])
  result.restore=requireBool(value["restore"])
  requireArray(value["processes"],1,4096)
  var seen=initHashSet[int]()
  for item in value["processes"]:
    exactKeys(item,["pid","start_ticks"])
    let pid=requireInt(item["pid"],2,4194304)
    if pid in seen:fail("duplicate recorded process")
    seen.incl(pid)
    result.processes.add(ProcessIdentity(pid:pid,startTicks:uint64(requireInt(item["start_ticks"],0,high(int)))))
proc encodeState*(state:RecoveryState):string =
  var processes=newJArray()
  for item in state.processes:
    if item.startTicks>uint64(high(int64)):fail("process identity bound")
    processes.add(%*{"pid":item.pid,"start_ticks":int64(item.startTicks)})
  result = $(%*{"version":1,"processes":processes,"cuda":state.cuda,"restore":state.restore})
  discard decodeState(result)
proc readState*(root:CoordinationRoot):RecoveryState =
  root.verify()
  var raw=newString(StateLimit)
  let length=readRaw(root.fd,addr raw[0],csize_t(raw.len))
  if length<0:fail("unsafe recovery state")
  raw.setLen(int(length))
  decodeState(raw)
proc writeState*(root:CoordinationRoot; state:RecoveryState) =
  root.verify()
  let raw=encodeState(state)
  if publishRaw(root.fd,raw.cstring,csize_t(raw.len))!=0:fail("recovery publication uncertain")
proc clearState*(root:CoordinationRoot) =
  root.verify()
  if clearRaw(root.fd)!=0:fail("recovery retirement uncertain")

proc recordProcess*(state:var RecoveryState; pid:int; required:bool) =
  if pid<2 or pid>4194304:fail("invalid process identifier")
  var ticks:uint64
  let rc=startRaw(ProcRoot.cstring,cint(pid),addr ticks)
  if rc<0 or (required and rc!=0):fail("process identity unavailable")
  if rc!=0:ticks=0
  for item in state.processes.mitems:
    if item.pid==pid:
      item.startTicks=ticks
      return
  if state.processes.len>=4096:fail("too many recovery processes")
  state.processes.add(ProcessIdentity(pid:pid,startTicks:ticks))

proc firstLive*(state:RecoveryState; ignorePid=0):cint =
  for item in state.processes:
    if item.pid==ignorePid:continue
    let fd=pinRaw(ProcRoot.cstring,cint(item.pid),item.startTicks)
    if fd == -2:continue
    if fd<0:fail("cannot pin recovery process")
    let ready=waitRaw(fd,0)
    if ready==0:return fd
    closeFd(fd)
    if ready<0:fail("process retirement uncertain")
  -1

proc waitExit*(fd:cint) =
  if waitRaw(fd,-1)!=1:fail("process exit wait failed")

proc stateSelfTest*():bool =
  let state=RecoveryState(processes: @[ProcessIdentity(pid:42,startTicks:123456)],cuda:true,restore:true)
  if decodeState(encodeState(state))!=state:return false
  for raw in ["{}", "{\"version\":1,\"version\":1}", "{\"version\":1,\"processes\":[],\"cuda\":false,\"restore\":true}"]:
    var rejected=false
    try:discard decodeState(raw)
    except CatchableError:rejected=true
    if not rejected:return false
  decodeState("").processes.len==0
