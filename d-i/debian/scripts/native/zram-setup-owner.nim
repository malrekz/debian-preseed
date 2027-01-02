# Privileged setup transaction; included only in the setup executable.
# The separate native storage worker performs swap and mapper mutations.
# No shell, scripting runtime, or device-specific secret is passed on argv.
import std/monotimes

{.emit: """
#include <sys/wait.h>
#include <sys/file.h>
#include <sys/inotify.h>
#include <sys/poll.h>
#include <sys/signalfd.h>
#include <sys/types.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/prctl.h>
#include <fcntl.h>
#include <limits.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <string.h>
#include <stdint.h>
#include <stdlib.h>

static volatile sig_atomic_t zs_interrupted;
static void zs_interrupt(int sig) { (void)sig; zs_interrupted=1; }
static int zs_install_signals(void) {
    struct sigaction action;
    memset(&action,0,sizeof(action)); action.sa_handler=zs_interrupt;
    if (sigemptyset(&action.sa_mask) || sigaction(SIGTERM,&action,NULL) ||
        sigaction(SIGINT,&action,NULL) || sigaction(SIGHUP,&action,NULL)) return -1;
    return 0;
}
static int zs_stopping(void) { return zs_interrupted != 0; }
static int64_t zs_now(void) {
    struct timespec ts;
    if (clock_gettime(CLOCK_MONOTONIC,&ts)) return -1;
    return (int64_t)ts.tv_sec*1000 + ts.tv_nsec/1000000;
}
static void zs_kill(pid_t pid, int sig) {
    /* The child becomes a group leader before exec. The direct PID remains
       reserved until reaped; never target another process group by guessing. */
    if (getpgid(pid)==pid) (void)kill(-pid,sig);
    (void)kill(pid,sig);
}
static void zs_wait_exit(int pidfd, pid_t pid, int64_t end) {
    int64_t now = zs_now();
    if (now < 0 || now >= end) return;
    int rem = (end - now) > 10000 ? 10000 : (int)(end - now);
    if (pidfd >= 0) {
        struct pollfd pfd = {pidfd, POLLIN, 0};
        int prc = poll(&pfd, 1, rem);
        if ((prc >= 0 && !(pfd.revents & (POLLERR | POLLNVAL))) || errno == EINTR) return;
    }
    /* Bounded signalfd(SIGCHLD) fallback when pidfd_open or poll fails (EMFILE/ENOSYS). */
    sigset_t chld, oldmask;
    if (sigemptyset(&chld) == 0 && sigaddset(&chld, SIGCHLD) == 0 &&
        sigprocmask(SIG_BLOCK, &chld, &oldmask) == 0) {
        int sfd = signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK);
        siginfo_t info;
        memset(&info, 0, sizeof info);
        int already = (waitid(P_PID, pid, &info, WEXITED | WNOHANG | WNOWAIT) == 0 && info.si_pid == pid);
        if (!already && sfd >= 0) {
            now = zs_now();
            if (now >= 0 && now < end) {
                int srem = (end - now) > 10000 ? 10000 : (int)(end - now);
                struct pollfd spfd = {sfd, POLLIN, 0};
                int prc = poll(&spfd, 1, srem);
                if (prc > 0 && (spfd.revents & POLLIN)) {
                    struct signalfd_siginfo sinfo;
                    for (;;) {
                        ssize_t n = read(sfd, &sinfo, sizeof sinfo);
                        if (n == (ssize_t)sizeof sinfo) continue;
                        if (n < 0 && errno == EINTR) continue;
                        break;
                    }
                }
            }
        }
        if (sfd >= 0) close(sfd);
        (void)sigprocmask(SIG_SETMASK, &oldmask, NULL);
        if (already || sfd >= 0) return;
    }
    int fallback = rem > 10 ? 10 : rem;
    (void)poll(NULL, 0, fallback);
}
static int zs_wait_dev(const char *path, int64_t budget_ms) {
    struct stat st;
    if (stat(path, &st) == 0 && S_ISBLK(st.st_mode)) return 1;
    int64_t start = zs_now();
    if (start < 0 || budget_ms <= 0) return 0;
    int64_t end = start + budget_ms;
    char parent[4096];
    int watch_parent = 0;
    const char *slash = strrchr(path, '/');
    if (slash && slash > path) {
        size_t plen = (size_t)(slash - path);
        if (plen < sizeof parent) {
            memcpy(parent, path, plen);
            parent[plen] = 0;
            if (strcmp(parent, "/dev") != 0) watch_parent = 1;
        }
    }
    int ifd = inotify_init1(IN_CLOEXEC | IN_NONBLOCK);
    int dev_wd = -1;
    int parent_wd = -1;
    if (ifd >= 0) {
        dev_wd = inotify_add_watch(ifd, "/dev", IN_CREATE | IN_MOVED_TO);
        if (watch_parent) parent_wd = inotify_add_watch(ifd, parent, IN_CREATE | IN_MOVED_TO);
    }
    if (stat(path, &st) == 0 && S_ISBLK(st.st_mode)) {
        if (ifd >= 0) close(ifd);
        return 1;
    }
    while (!zs_interrupted) {
        int64_t now = zs_now();
        if (now < 0 || now >= end) break;
        int64_t rem = end - now;
        if (ifd >= 0 && (dev_wd >= 0 || parent_wd >= 0)) {
            int wait_ms = rem > 500 ? 500 : (int)rem;
            struct pollfd pfd = {ifd, POLLIN, 0};
            int rc = poll(&pfd, 1, wait_ms);
            if (rc > 0) {
                if (pfd.revents & (POLLERR | POLLHUP | POLLNVAL)) {
                    close(ifd);
                    ifd = -1;
                } else if (pfd.revents & POLLIN) {
                    union { struct inotify_event align; char bytes[4096]; } evbuf;
                    for (;;) {
                        ssize_t n = read(ifd, evbuf.bytes, sizeof evbuf.bytes);
                        if (n > 0) continue;
                        if (n < 0 && errno == EINTR) continue;
                        break;
                    }
                }
            } else if (rc < 0 && errno != EINTR) {
                close(ifd);
                ifd = -1;
            }
            if (ifd >= 0 && watch_parent && parent_wd < 0) {
                parent_wd = inotify_add_watch(ifd, parent, IN_CREATE | IN_MOVED_TO);
            }
        } else {
            int wait_ms = rem > 50 ? 50 : (int)rem;
            (void)poll(NULL, 0, wait_ms);
        }
        if (stat(path, &st) == 0 && S_ISBLK(st.st_mode)) {
            if (ifd >= 0) close(ifd);
            return 1;
        }
    }
    if (ifd >= 0) close(ifd);
    return stat(path, &st) == 0 && S_ISBLK(st.st_mode);
}
static void zs_wait_interruptible(int64_t ms) {
    int64_t start = zs_now();
    if (start < 0 || ms <= 0) return;
    int64_t end = start + ms;
    while (!zs_interrupted) {
        int64_t now = zs_now();
        if (now < 0 || now >= end) break;
        int64_t rem = end - now;
        int wait_ms = rem > INT_MAX ? INT_MAX : (int)rem;
        int rc = poll(NULL, 0, wait_ms);
        if (rc == 0) break;
        if (rc < 0 && errno != EINTR) break;
    }
}
static int zs_child(char *const argv[], int lockfd, int timeout, char *out,
    int outcap, char *err, int errcap) {
    int a[2],b[2],status=0,done=0,unknown=0,owned=1,used[2]={0,0};
    int64_t deadline=zs_now();
    if (deadline<0 || timeout<=0 || timeout>120000 || outcap<2 || errcap<2 ||
        pipe2(a,O_CLOEXEC|O_NONBLOCK)) return 125;
    if (pipe2(b,O_CLOEXEC|O_NONBLOCK)) { close(a[0]); close(a[1]); return 125; }
    deadline+=timeout;
    pid_t parent=getpid();
    pid_t pid=fork();
    if (pid<0) { close(a[0]);close(a[1]);close(b[0]);close(b[1]);return 125; }
    if (pid==0) {
        /* Retain systemd's cgroup cleanup and also cover an abrupt parent
           death during a directly invoked setup transaction. */
        if (prctl(PR_SET_PDEATHSIG,SIGKILL) || getppid()!=parent) _exit(125);
        struct sigaction sa;
        memset(&sa,0,sizeof(sa));sa.sa_handler=SIG_DFL;
        sigemptyset(&sa.sa_mask);
        sigaction(SIGTERM,&sa,NULL);sigaction(SIGINT,&sa,NULL);sigaction(SIGHUP,&sa,NULL);
        close(a[0]);close(b[0]);
        if (setpgid(0,0) || fcntl(a[1],F_SETFL,0) || fcntl(b[1],F_SETFL,0) ||
            dup2(a[1],STDOUT_FILENO)<0 || dup2(b[1],STDERR_FILENO)<0) _exit(125);
        close(a[1]);close(b[1]);
        int nullfd=open("/dev/null",O_RDONLY|O_CLOEXEC);
        if (nullfd<0 || dup2(nullfd,STDIN_FILENO)<0) _exit(125);
        if (nullfd>2) close(nullfd);
        if (lockfd>=0 && fcntl(lockfd,F_SETFD,0)) _exit(125);
        execv(argv[0],argv);
        _exit(127);
    }
    close(a[1]);close(b[1]);
    (void)setpgid(pid,pid);
    struct pollfd f[2]={{a[0],POLLIN,0},{b[0],POLLIN,0}};
    char *buffers[2]={out,err};
    int caps[2]={outcap,errcap};
    out[0]=err[0]=0;
    while (!done || f[0].fd>=0 || f[1].fd>=0) {
        int64_t now=zs_now();
        if (zs_interrupted || now<0 || now>=deadline) { unknown=1; break; }
        if (!done) {
            /* Observe without reaping: an inherited pipe may remain open
               after the direct child exits. Keep the PID reserved until the
               whole transaction is complete or the owned group is stopped. */
            siginfo_t info;
            memset(&info,0,sizeof(info));
            if (waitid(P_PID,pid,&info,WEXITED|WNOHANG|WNOWAIT)<0) {
                if(errno!=EINTR){owned=0;unknown=1;break;}
            } else if(info.si_pid==pid) done=1;
        }
        int delay=(int)(deadline-now);
        if (delay>50) delay=50;
        int rc=poll(f,2,delay);
        if (rc<0 && errno!=EINTR) { unknown=1;break; }
        if (rc<=0) continue;
        for(int i=0;i<2;i++) {
            if (f[i].fd<0 || !f[i].revents) continue;
            if (f[i].revents & (POLLERR|POLLNVAL)) { unknown=1;break; }
            char chunk[4096];
            ssize_t n=read(f[i].fd,chunk,sizeof(chunk));
            if(n<0 && (errno==EAGAIN || errno==EINTR)) continue;
            if(n<0 || n>=caps[i]-used[i] || (n>0 && memchr(chunk,0,(size_t)n))) {
                unknown=1;break;
            }
            if(n==0){close(f[i].fd);f[i].fd=-1;continue;}
            memcpy(buffers[i]+used[i],chunk,(size_t)n);used[i]+=(int)n;buffers[i][used[i]]=0;
        }
        if(unknown)break;
    }
    for(int i=0;i<2;i++)if(f[i].fd>=0)close(f[i].fd);
    if(unknown){
        if(!owned)return 125;
        /* The child has not been reaped. Its process group cannot be reused.
           Stop it even if the leader exited while another writer held a pipe. */
        int pidfd=(int)syscall(SYS_pidfd_open,pid,0);
        zs_kill(pid,SIGTERM);
        int64_t now=zs_now();
        if(!done && now>=0){
            int64_t end=now+500;
            while((now=zs_now())>=0 && now<end){
                siginfo_t info;
                memset(&info,0,sizeof(info));
                if(waitid(P_PID,pid,&info,WEXITED|WNOHANG|WNOWAIT)<0){
                    if(errno!=EINTR)break;
                } else if(info.si_pid==pid){
                    done=1;
                    break;
                }
                zs_wait_exit(pidfd,pid,end);
            }
        }
        zs_kill(pid,SIGKILL);
        now=zs_now();
        int64_t end=now>=0 ? now+1000 : 0;
        for(;;){
            pid_t r=waitpid(pid,&status,WNOHANG);
            if(r==pid){ if(pidfd>=0)close(pidfd); return 124; }
            if(r<0 && errno!=EINTR)break;
            if(now<0 || (now=zs_now())<0 || now>=end)break;
            zs_wait_exit(pidfd,pid,end);
        }
        if(pidfd>=0)close(pidfd);
        return 125;
    }
    pid_t reaped;
    do {reaped=waitpid(pid,&status,0);} while(reaped<0 && errno==EINTR);
    if(reaped!=pid)return 125;
    return WIFEXITED(status)?WEXITSTATUS(status):125;
}
static int zs_lock(const char *path) {
    struct stat a,b;
    int fd=open(path,O_WRONLY|O_APPEND|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    if(fd<0)return -1;
    if(fstat(fd,&a)||!S_ISREG(a.st_mode)||a.st_uid||a.st_gid||a.st_nlink!=1||
       (a.st_mode&07777)!=0600||flock(fd,LOCK_EX|LOCK_NB)||lstat(path,&b)||
       a.st_dev!=b.st_dev||a.st_ino!=b.st_ino||!S_ISREG(b.st_mode)||b.st_uid||b.st_gid||
       b.st_nlink!=1||(b.st_mode&07777)!=0600){close(fd);return -1;}
    return fd;
}
static int zs_publish(const char *path,const char *data,size_t length) {
    /* No overwrite: a preexisting ownership record is never replaced. */
    char tmp[4096];
    size_t n=strlen(path);
    if(n+12>=sizeof(tmp)||!length||length>16384)return -1;
    memcpy(tmp,path,n);memcpy(tmp+n,".tmp.XXXXXX",12);
    int fd=mkstemp(tmp);
    if(fd<0)return -1;
    int rc=-1;
    if(fchmod(fd,0600)||fcntl(fd,F_SETFD,FD_CLOEXEC))goto finish;
    size_t offset=0;
    while(offset<length){
        ssize_t written=write(fd,data+offset,length-offset);
        if(written<0&&errno==EINTR)continue;
        if(written<=0)goto finish;
        offset+=(size_t)written;
    }
    if(fsync(fd)||link(tmp,path))goto finish;
    rc=0;
finish:
    close(fd);unlink(tmp);
    if(rc==0){
        char *slash=strrchr(tmp,'/');
        if(!slash)return -1;
        *slash=0;
        int dir=open(tmp,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        if(dir<0)return -1;
        rc=fsync(dir);close(dir);
    }
    return rc;
}
""".}
proc setupSignals(): cint {.importc:"zs_install_signals",nodecl.}
proc setupStopping(): cint {.importc:"zs_stopping",nodecl.}
proc setupChild(argv:cstringArray,lockfd,timeout:cint,output:cstring,outcap:cint,
    errors:cstring,errcap:cint): cint {.importc:"zs_child",nodecl.}
proc setupLock(path:cstring):cint {.importc:"zs_lock",nodecl.}
proc setupPublish(path,data:cstring,length:csize_t):cint {.importc:"zs_publish",nodecl.}
proc setupWaitDev(path:cstring,budgetMs:int64):cint {.importc:"zs_wait_dev",nodecl.}
proc setupPause(ms:int64) {.importc:"zs_wait_interruptible",nodecl.}

type SetupUncertain = object of CatchableError
type SetupContext = object
  cfg: ZramConfig
  lock: cint
  policyPath, hash: string
  reserveMib: uint64
  deadline: int64

proc setupNow():int64 = getMonoTime().ticks div 1000000
proc safeParent(path:string):bool =
  var info:Stat
  safePath(path) and lstat(path.parentDir.cstring,info)==0 and S_ISDIR(info.st_mode) and
    info.st_uid==Uid(0) and info.st_gid==Gid(0) and (info.st_mode and Mode(0o022))==Mode(0)

proc setupPresent(path:string):bool =
  var info:Stat
  if lstat(path.cstring,info)==0: return true
  require(osLastError()==OSErrorCode(ENOENT),"cannot inspect " & path)

proc setupOptional(path:string):string =
  if not setupPresent(path): return ""
  attr(path)

proc setupBlock(path:string):bool =
  var info:Stat
  stat(path.cstring,info)==0 and S_ISBLK(info.st_mode)

proc setupRun(ctx:SetupContext, argv:seq[string], seconds=30, inherit=false):
    tuple[status:cint,output,errors:string] =
  if setupStopping()!=0: raise newException(SetupUncertain,"setup interrupted")
  let left=min(int64(seconds)*1000,ctx.deadline-setupNow()-2000)
  if left<=0: raise newException(SetupUncertain,"setup transaction deadline")
  require(argv.len>0 and argv[0].startsWith("/usr/"),"invalid child executable")
  var output=newString(65536)
  var errors=newString(65536)
  let args=allocCStringArray(argv)
  defer: deallocCStringArray(args)
  let status=setupChild(args,if inherit:ctx.lock else: -1.cint,cint(left),
    cast[cstring](addr output[0]),cint(output.len),cast[cstring](addr errors[0]),cint(errors.len))
  if status>=124: raise newException(SetupUncertain,"uncertain storage child result " & $status & ": " & argv[0])
  result=(status,$cast[cstring](addr output[0]),$cast[cstring](addr errors[0]))

proc setupRequired(ctx:SetupContext, argv:seq[string],seconds=30,inherit=false) =
  let result=setupRun(ctx,argv,seconds,inherit)
  require(result.status==0,"child failed: " & argv[0] & " " & result.errors[0..<min(512,result.errors.len)])

proc setupWorker(ctx:SetupContext,action:string,seconds=30) =
  setupRequired(ctx,@["__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/zram-storage",action,ctx.policyPath,$ctx.lock,ctx.hash],seconds,true)

proc setupWait(ctx:SetupContext,path:string,seconds=10) =
  if setupBlock(path):return
  let endAt=min(ctx.deadline-2000,setupNow()+int64(seconds)*1000)
  let budget=endAt-setupNow()
  if budget>0 and setupStopping()==0:
    discard setupWaitDev(path.cstring,budget)
  require(setupBlock(path),"block device did not appear: " & path)

proc setupWrite(ctx:SetupContext,leaf,value:string):bool =
  require(leaf in ["comp_algorithm","recomp_algorithm","algorithm_params","max_comp_streams",
    "backing_dev","compressed_writeback","writeback_batch_size","writeback_limit",
    "writeback_limit_enable","mem_limit","disksize"],"unsupported setup attribute")
  require(value.len in 1..4096 and '\n' notin value and '\r' notin value and '\0' notin value,
    "invalid setup value")
  if setupStopping()!=0 or setupNow()>=ctx.deadline-2000:
    raise newException(SetupUncertain,"setup interrupted or expired")
  let path=ctx.cfg["ZRAM_SYSFS"] / leaf
  let fd=posix.open(path.cstring,O_WRONLY or O_CLOEXEC or O_NONBLOCK or noFollow)
  if fd<0:return false
  var info:Stat
  if fstat(fd,info)!=0 or not S_ISREG(info.st_mode):
    discard posix.close(fd)
    return false
  let data=value & "\n"
  var offset=0
  var ok=true
  while offset<data.len:
    let n=posix.write(fd,unsafeAddr data[offset],data.len-offset)
    if n<0:
      if osLastError()==OSErrorCode(EINTR):continue
      ok=false
      break
    if n==0:
      ok=false
      break
    offset+=n
  let closed=posix.close(fd)
  ok and offset==data.len and closed==0

proc setupMustWrite(ctx:SetupContext,leaf,value:string) =
  require(setupWrite(ctx,leaf,value),"cannot configure " & leaf)

proc setupPrimary(cfg:ZramConfig):string =
  let row=attr(cfg["ZRAM_SYSFS"] / "comp_algorithm").splitWhitespace()
  if row.len==1 and not row[0].startsWith("["):return row[0]
  for word in row:
    if word.len>2 and word.startsWith("[") and word.endsWith("]"):
      require(result.len==0,"ambiguous primary compressor")
      result=word[1..^2]

proc setupAlgorithms(ctx:SetupContext) =
  let cfg=ctx.cfg
  let primary=cfg["ZRAM_COMPRESSION_ALGORITHM"]
  setupMustWrite(ctx,"comp_algorithm",primary)
  require(setupPrimary(cfg)==primary,"primary compressor readback differs")
  if cfg.u("ZRAM_MAX_COMP_STREAMS")>0:
    discard setupWrite(ctx,"max_comp_streams",cfg["ZRAM_MAX_COMP_STREAMS"])
  for tier in 1..3:
    let prefix="ZRAM_TIER" & $tier
    if not cfg.enabled(prefix & "_ENABLE"):continue
    let algo=cfg[prefix & "_ALGORITHM"]
    let prio=cfg[prefix & "_PRIORITY"]
    if not setupWrite(ctx,"recomp_algorithm","algo=" & algo & " priority=" & prio):
      stderr.writeLine("secondary compressor not available, priority=" & prio)
      continue
    # Secondary recompression is optional. Do not lose the primary swap
    # device when a kernel exposes malformed or unavailable tier telemetry.
    # Never configure level parameters without a verified selected tier.
    var selected: array[3,string]
    try:
      selected = secondaryAlgorithms(readBounded(cfg["ZRAM_SYSFS"]/"recomp_algorithm",4096,secondaryReadback=true))
    except CatchableError as err:
      stderr.writeLine("secondary compressor readback unavailable, priority=" & prio & ": " & safeLogMessage(err.msg))
      break
    let slot = int(unsigned(prio))-1
    if slot notin 0..2 or selected[slot]!=algo:
      stderr.writeLine("secondary compressor readback differs, priority=" & prio)
      continue
    if cfg.u(prefix & "_LEVEL")>0:
      discard setupWrite(ctx,"algorithm_params","algo=" & algo & " priority=" & prio & " level=" & cfg[prefix & "_LEVEL"])
  if cfg["ZRAM_ALGORITHM_PARAMS"].len>0:
    discard setupWrite(ctx,"algorithm_params",cfg["ZRAM_ALGORITHM_PARAMS"])

proc setupRaw(ctx:SetupContext):BlockDevice =
  let cfg=ctx.cfg
  let path=cfg["ZRAM_BACKING_RAW_DEVICE"]
  result=blockDevice(cfg,path)
  require(path.parentDir=="/dev/disk/by-partuuid" and unsigned(attr(result.sysPath/"partition"))>0,
    "backing is not a dedicated PARTUUID partition")
  requireUnused(cfg,result)
  if setupPresent(cfg["ZRAM_BACKING_DEVICE"]):
    discard proveMapper(cfg,result)
  else:
    require(links(result.sysPath/"holders").len==0,"foreign backing holder")

proc setupIdentity(ctx:SetupContext,raw:BlockDevice):string =
  let cfg=ctx.cfg
  let uuid=cfg["ZRAM_BACKING_RAW_DEVICE"].extractFilename.toLowerAscii()
  require(uuid.len in 8..64,"invalid backing PARTUUID")
  for ch in uuid:
    require(ch in {'a'..'f','0'..'9','-'},"invalid backing PARTUUID")
  let sectors=unsigned(attr(raw.sysPath/"size"))
  require(sectors>0 and sectors<=high(uint64) div 512'u64,"invalid backing capacity")
  let number=raw.devNumber.split(':')
  var values = {
    "identity_schema_version":"1","dedicated_evidence":"installer-partman-dedicated","ownership_generation":"1",
    "raw_partuuid":uuid,"raw_path":cfg["ZRAM_BACKING_RAW_DEVICE"],"raw_canonical":raw.path,
    "raw_major":number[0],"raw_minor":number[1],"mapper_name":cfg["ZRAM_BACKING_MAPPER_NAME"],
    "mapper_path":cfg["ZRAM_BACKING_DEVICE"],"mapper_canonical":"","mapper_major":"","mapper_minor":"",
    "mapper_source":cfg["ZRAM_BACKING_RAW_DEVICE"],"policy_hash":ctx.hash,"device_size_bytes": $(sectors * 512'u64),
    "logical_block_size":setupOptional(raw.sysPath/"queue/logical_block_size"),
    "rotational":setupOptional(raw.sysPath/"queue/rotational"),"removable":setupOptional(raw.sysPath/"removable"),
    "media_class":cfg["ZRAM_MEDIA_CLASS"],"integrity_state":cfg["ZRAM_INTEGRITY_STATE"]}.toTable()
  var keys:seq[string]
  for key in values.keys:keys.add(key)
  keys.sort()
  for key in keys:result.add(key & "=" & values[key] & "\n")

proc setupProbeBlank(status:cint,output,errors:string):bool =
  status==0 and output.strip().len==0 and errors.strip().len==0

proc setupProvision(ctx:SetupContext) =
  let cfg=ctx.cfg
  require(getEnv("ZRAM_INSTALL_PROVISIONING")=="1" and
    getEnv("ZRAM_DEDICATED_EVIDENCE")=="installer-partman-dedicated" and
    getEnv("ZRAM_OWNERSHIP_GENERATION")=="1","installer provisioning evidence required")
  let raw=setupRaw(ctx)
  let marker=cfg["ZRAM_IDENTITY_FILE"]
  if setupPresent(marker):
    proveOwner(cfg,raw,ctx.hash)
    return
  require(not setupPresent(cfg["ZRAM_BACKING_DEVICE"]),"unowned mapper already exists")
  let before=setupIdentity(ctx,raw)
  let probe=setupRun(ctx,@["__INSTALLER_PATH_DIR_USR__/sbin/wipefs","--no-act","--noheadings","--output","TYPE","--",raw.path])
  require(setupProbeBlank(probe.status,probe.output,probe.errors),
    "backing signature probe failed or partition is not blank")
  let after=setupRaw(ctx)
  require(not setupPresent(cfg["ZRAM_BACKING_DEVICE"]) and setupIdentity(ctx,after)==before,
    "backing identity changed during provisioning")
  require(safeParent(marker) and setupPublish(marker.cstring,before.cstring,csize_t(before.len))==0,
    "cannot publish new backing identity")

proc setupMemoryMib(cfg:ZramConfig):uint64 =
  let source=readBounded(cfg["ZRAM_PROCFS_ROOT"]/"meminfo",65536)
  var seen=false
  for line in source.splitLines():
    let row=line.splitWhitespace()
    if row.len==0 or row[0]!="MemTotal:":continue
    require(not seen and row.len==3 and row[2]=="kB","invalid MemTotal")
    seen=true
    let kib=unsigned(row[1])
    require(kib>0,"invalid memory size")
    result=kib div 1024 + uint64(kib mod 1024 != 0)
  require(seen,"missing MemTotal")

proc setupCeilPercent(value,percent:uint64):uint64 =
  require(percent>0 and value div 100 <= high(uint64) div percent and
    (value mod 100) <= (high(uint64) - 99) div percent,"sizing overflow")
  let highPart=(value div 100)*percent
  let tail=((value mod 100)*percent+99) div 100
  require(highPart<=high(uint64)-tail,"sizing overflow")
  highPart+tail

proc setupNvmeDisk(raw:BlockDevice):string =
  var disk=expandFilename(raw.sysPath)
  if setupPresent(raw.sysPath/"partition"):disk=disk.parentDir
  if disk.startsWith("/sys/devices/") and safePath(disk) and
      nvmeNamespaceName(disk.extractFilename) and dirExists(disk/"device"):
    return disk

proc setupNvme(raw:BlockDevice):bool = setupNvmeDisk(raw).len>0

proc setupBackingCeiling(size,mib,reserve,percent:uint64,nvme:bool):uint64 =
  require(mib>reserve,"backing smaller than reserved capacity")
  let usable=mib-reserve
  let ceiling=if nvme: min(size,usable)
              else:
                let cap=if usable div 2<1024:usable else:usable div 2
                min(cap,setupCeilPercent(size,percent))
  require(ceiling>0 and ceiling<=high(uint64) div 256,"invalid writeback ceiling")
  ceiling*256

proc setupLogicalSizes(cfg:ZramConfig,ram:uint64):tuple[disk,memory:uint64] =
  require(ram>0,"invalid memory size")
  let size=max(cfg.u("ZRAM_SIZE_MIN_MIB"),min(cfg.u("ZRAM_SIZE_MAX_MIB"),
    setupCeilPercent(ram,cfg.u("ZRAM_SIZE_PERCENT"))))
  let memory=min(size,setupCeilPercent(min(ram,size),cfg.u("ZRAM_MEM_LIMIT_PERCENT")))
  require(size<=high(uint64) shr 20 and memory>0,"invalid logical sizing")
  result.disk=size shl 20
  result.memory=memory shl 20

proc setupSizes(ctx:SetupContext,withBacking:bool):
    tuple[disk,memory,limit:uint64] =
  let cfg=ctx.cfg
  let logical=setupLogicalSizes(cfg,setupMemoryMib(cfg))
  result.disk=logical.disk
  result.memory=logical.memory
  if withBacking and cfg.enabled("ZRAM_WRITEBACK_LIMIT_ENABLE"):
    let raw=setupRaw(ctx)
    proveOwner(cfg,raw,ctx.hash)
    let mapper=proveMapper(cfg,raw)
    let sectors=unsigned(attr(mapper.sysPath/"size"))
    let mib=sectors div 2048
    result.limit=setupBackingCeiling(result.disk shr 20,mib,ctx.reserveMib,
      cfg.u("ZRAM_WRITEBACK_LIMIT_PCT"),setupNvme(raw))

proc setupBatch(ctx:SetupContext):uint64 =
  let cfg=ctx.cfg
  result=cfg.u("ZRAM_WRITEBACK_BATCH_SIZE")
  if cfg.enabled("ZRAM_WRITEBACK_BATCH_SIZE_ADAPTIVE"):
    result=min(result,cfg.u("ZRAM_WRITEBACK_BATCH_SIZE_NORMAL"))
  for key in ["ZRAM_BACKING_RAW_DEVICE","ZRAM_BACKING_DEVICE"]:
    if not setupBlock(cfg[key]):continue
    let dev=blockDevice(cfg,cfg[key])
    let path=if setupPresent(dev.sysPath/"partition"):expandFilename(dev.sysPath).parentDir else:dev.sysPath
    let depth=setupOptional(path/"queue/nr_requests")
    if depth.len>0:
      let n=unsigned(depth)
      if n>0:result=min(result,n)
    if setupOptional(path/"queue/rotational")=="1":
      result=min(result,cfg.u("ZRAM_WRITEBACK_BATCH_SIZE_ROTATIONAL_MAX"))

proc setupReadback(ctx:SetupContext,disk,memory:uint64) =
  let root=ctx.cfg["ZRAM_SYSFS"]
  let stats=attr(root/"mm_stat").splitWhitespace()
  require(stats.len>=4 and unsigned(stats[3])==memory and unsigned(attr(root/"disksize"))==disk,
    "logical disk or memory readback differs")

proc setupVerifyAttached(ctx:SetupContext) =
  let cfg=ctx.cfg
  let raw=setupRaw(ctx)
  proveOwner(cfg,raw,ctx.hash)
  let mapper=proveMapper(cfg,raw)
  require(not detached(cfg) and blockDevice(cfg,attr(cfg["ZRAM_SYSFS"]/"backing_dev")).number==mapper.number,
    "backing attachment differs")

proc setupSampleNvme(ctx:SetupContext) =
  # Optional, read-only SMART collection happens in the existing privileged
  # setup domain, not the capability-free maintenance controller. Never
  # turn an otherwise successful swap setup into a failure for this probe.
  let cfg=ctx.cfg
  let path=cfg["ZRAM_RUNTIME_DIR"] / "nvme-health.state"
  try:
    require(safeParent(path),"unsafe health evidence parent")
    if setupPresent(path):
      var info:Stat
      require(lstat(path.cstring,info)==0 and S_ISREG(info.st_mode) and
        info.st_uid==Uid(0) and info.st_gid==Gid(0) and info.st_nlink==1 and
        (info.st_mode and Mode(0o7777))==Mode(0o600),"unsafe health evidence")
      require(posix.unlink(path.cstring)==0,"cannot retire previous health evidence")
    if not cfg.enabled("ZRAM_WRITEBACK_ENABLED") or detached(cfg): return
    setupVerifyAttached(ctx)
    let raw=setupRaw(ctx)
    let disk=setupNvmeDisk(raw)
    if disk.len==0: return
    const nvmeTool="__INSTALLER_PATH_DIR_USR__/sbin/nvme"
    if not fileExists(nvmeTool): return
    let namespace=blockDevice(cfg,"/dev/" & disk.extractFilename)
    require(expandFilename(namespace.sysPath)==disk,"namespace identity differs")
    let boot=attr(cfg["ZRAM_PROCFS_ROOT"]/"sys/kernel/random/boot_id")
    require(boot.len==36,"boot identity unavailable")
    let sample=setupRun(ctx,@[nvmeTool,"smart-log",namespace.path,"--output-format=json"],3)
    if sample.status!=0: return
    let health=parseNvmeHealth(sample.output)
    if not nvmeHealthKnown(health): return
    # Bind the sample to the exact backing topology after the probe too.
    setupVerifyAttached(ctx)
    let after=setupRaw(ctx)
    let afterDisk=setupNvmeDisk(after)
    require(after.number==raw.number and afterDisk==disk and
      blockDevice(cfg,namespace.path).number==namespace.number and
      attr(cfg["ZRAM_PROCFS_ROOT"]/"sys/kernel/random/boot_id")==boot,
      "namespace changed during health collection")
    let data="schema_version=1\nboot_id=" & boot & "\nraw_path=" & cfg["ZRAM_BACKING_RAW_DEVICE"] &
      "\nraw_dev=" & raw.devNumber & "\nnamespace=" & disk & "\ncritical_warning=" & $health.warning &
      "\npercent_used=" & $health.used & "\navail_spare=" & $health.spare &
      "\nspare_thresh=" & $health.threshold & "\n"
    require(setupPublish(path.cstring,data.cstring,csize_t(data.len))==0,"cannot publish NVMe health evidence")
    stderr.writeLine("event=nvme-health-sampled wear_factor_percent=" & $nvmeWearFactor(health))
  except CatchableError as err:
    stderr.writeLine("event=nvme-health-unavailable; no health derating without valid evidence: " & safeLogMessage(err.msg))

proc setupReset(ctx:SetupContext,zram:BlockDevice) =
  let cfg=ctx.cfg
  # Prove any attachment before the first storage mutation, including
  # swapoff. The worker independently repeats the proof at its boundary.
  if not detached(cfg):setupVerifyAttached(ctx)
  if activeSwap(cfg,zram):
    require(setupPrimary(cfg)==cfg["ZRAM_COMPRESSION_ALGORITHM"],
      "active compressor differs; refusing teardown of unrecognized swap")
    proveSwapAttachment(cfg,ctx.hash)
    setupWorker(ctx,"--swap-off")
  require(not activeSwap(cfg,zram),"swap still active")
  if attr(cfg["ZRAM_SYSFS"]/"initstate")!="0" or attr(cfg["ZRAM_SYSFS"]/"disksize")!="0" or not detached(cfg):
    for attempt in 1..8:
      let r=setupRun(ctx,@["__INSTALLER_PATH_DIR_USR__/sbin/zramctl","--reset",zram.path],5)
      if attr(cfg["ZRAM_SYSFS"]/"initstate")=="0" and attr(cfg["ZRAM_SYSFS"]/"disksize")=="0" and detached(cfg):break
      if r.status==0:raise newException(SetupUncertain,"reset outcome unconfirmed")
      if attempt<8:
        if setupStopping()!=0: raise newException(SetupUncertain,"setup interrupted")
        let delay=min(200'i64,ctx.deadline-setupNow()-2000)
        if delay>0:setupPause(delay)
  requireReset(cfg,zram)
  # A verified reset ends the device generation, not the boot. Retire
  # transient observations only after detachment, under the lifecycle lock.
  # The lock inode and durable ownership/wear records must survive.
  let runtime=cfg["ZRAM_RUNTIME_DIR"]
  let metrics=if cfg["ZRAM_METRICS_FILE"].len==0: runtime / (cfg["ZRAM_SWAP_DEVICE_NAME"] & ".metrics")
              else: cfg["ZRAM_METRICS_FILE"]
  for path in [metrics,runtime/"controller.state",runtime/"native-compaction.state",
      runtime/"compact.state",runtime/"nvme-health.state"]:
    if not setupPresent(path):continue
    var info:Stat
    require(safeParent(path) and lstat(path.cstring,info)==0 and S_ISREG(info.st_mode) and
      info.st_uid==Uid(0) and info.st_gid==Gid(0) and info.st_nlink==1 and
      (info.st_mode and Mode(0o7777))==Mode(0o600),"unsafe transient ZRAM state")
    require(posix.unlink(path.cstring)==0,"cannot clear transient ZRAM state")

proc setupClose(ctx:SetupContext,zram:BlockDevice) =
  let cfg=ctx.cfg
  requireReset(cfg,zram)
  if not setupPresent(cfg["ZRAM_BACKING_DEVICE"]):return
  let raw=setupRaw(ctx)
  proveOwner(cfg,raw,ctx.hash)
  discard proveMapper(cfg,raw)
  setupWorker(ctx,"--mapper-close",15)
  require(not setupPresent(cfg["ZRAM_BACKING_DEVICE"]),"mapper close readback unconfirmed")

proc setupStart(ctx:SetupContext) =
  let cfg=ctx.cfg
  if not setupBlock(cfg["ZRAM_SWAP_DEVICE"]):
    setupRequired(ctx,@["__INSTALLER_PATH_DIR_USR__/sbin/modprobe","zram","num_devices=1"])
  setupWait(ctx,cfg["ZRAM_SWAP_DEVICE"])
  let zram=proveZram(cfg)
  let root=cfg["ZRAM_SYSFS"]
  let withBacking=cfg.enabled("ZRAM_WRITEBACK_ENABLED") and backingState(cfg)!=backingUnavailable
  if attr(root/"initstate")!="0" or attr(root/"disksize")!="0":
    require(setupPrimary(cfg)==cfg["ZRAM_COMPRESSION_ALGORITHM"],"active compressor differs; explicit reset required")
    if withBacking:setupVerifyAttached(ctx)
    else:require(detached(cfg),"unexpected existing attachment")
    let sizes=setupSizes(ctx,withBacking)
    setupReadback(ctx,sizes.disk,sizes.memory)
    let swap=swapObservation(cfg,zram)
    if swap.active:
      require(swapPriorityMatches(parseInt(cfg["ZRAM_SWAP_PRIORITY"]),swap.priority),
        "active swap priority differs; explicit reconfiguration required")
    if withBacking:discard setupWrite(ctx,"writeback_batch_size",$setupBatch(ctx))
    if not swap.active:setupWorker(ctx,"--swap-on")
    return
  requireReset(cfg,zram)
  var opened=false
  try:
    setupAlgorithms(ctx)
    if withBacking:
      let raw=setupRaw(ctx)
      proveOwner(cfg,raw,ctx.hash)
      if not setupPresent(cfg["ZRAM_BACKING_DEVICE"]):
        for module in ["dm_mod","dm_crypt"]:
          discard setupRun(ctx,@["__INSTALLER_PATH_DIR_USR__/sbin/modprobe",module],10)
        opened=true
        setupWorker(ctx,"--mapper-open")
        setupWait(ctx,cfg["ZRAM_BACKING_DEVICE"])
      discard proveMapper(cfg,raw)
    let sizes=setupSizes(ctx,withBacking)
    if withBacking:
      setupMustWrite(ctx,"backing_dev",cfg["ZRAM_BACKING_DEVICE"])
      setupVerifyAttached(ctx)
      if cfg.enabled("ZRAM_COMPRESSED_WRITEBACK"):
        discard setupWrite(ctx,"compressed_writeback","yes")
      discard setupWrite(ctx,"writeback_batch_size",$setupBatch(ctx))
      if cfg.enabled("ZRAM_WRITEBACK_LIMIT_ENABLE"):
        setupMustWrite(ctx,"writeback_limit",$sizes.limit)
        setupMustWrite(ctx,"writeback_limit_enable","1")
        require(unsigned(attr(root/"writeback_limit"))<=sizes.limit and attr(root/"writeback_limit_enable")=="1",
          "writeback ceiling readback differs")
      elif setupPresent(root/"writeback_limit_enable"):
        setupMustWrite(ctx,"writeback_limit_enable","0")
    setupMustWrite(ctx,"mem_limit",$sizes.memory)
    setupMustWrite(ctx,"disksize",$sizes.disk)
    setupReadback(ctx,sizes.disk,sizes.memory)
    setupRequired(ctx,@["__INSTALLER_PATH_DIR_USR__/sbin/mkswap","-L","zram0",zram.path])
    setupWorker(ctx,"--swap-on")
    let activated=swapObservation(cfg,zram)
    require(activated.active and swapPriorityMatches(parseInt(cfg["ZRAM_SWAP_PRIORITY"]),activated.priority),
      "swap activation priority readback failed")
    stderr.writeLine("event=setup-active device=" & zram.path & " logical_bytes=" & $sizes.disk &
      " mem_limit_bytes=" & $sizes.memory & " writeback_limit_4k=" & $sizes.limit)
  except SetupUncertain:
    # Never attempt rollback after an unconfirmed child or shutdown event.
    raise
  except CatchableError as err:
    require(not activeSwap(cfg,zram),"setup failed with active swap; preserving backing")
    setupReset(ctx,zram)
    if opened:
      require(setupPresent(cfg["ZRAM_BACKING_DEVICE"]),"mapper open outcome unconfirmed")
      setupClose(ctx,zram)
    raise newException(ValueError,"setup failed: " & err.msg)

proc setupStatus(cfg:ZramConfig) =
  let root=cfg["ZRAM_SYSFS"]
  let device=cfg["ZRAM_SWAP_DEVICE"]
  let mapper=cfg["ZRAM_BACKING_DEVICE"]
  var active=false
  var writable=false
  if setupBlock(device):active=activeSwap(cfg,proveZram(cfg))
  if setupBlock(mapper):writable=attr(blockDevice(cfg,mapper).sysPath/"ro")=="0"
  stdout.writeLine("enabled=1\nzram_device=" & device & "\nzram_device_present=" & $int(setupBlock(device)) &
    "\nzram_sysfs=" & root & "\nzram_sysfs_exists=" & $int(dirExists(root)) &
    "\nzram_initialized=" & $int(setupOptional(root/"initstate")=="1") &
    "\nzram_swap_active=" & $int(active) & "\nbacking_mapper=" & cfg["ZRAM_BACKING_MAPPER_NAME"] &
    "\nbacking_device=" & mapper & "\nbacking_mapper_exists=" & $int(setupBlock(mapper)) &
    "\nbacking_mapper_writable=" & $int(writable) & "\ncontroller_socket=" & cfg["ZRAM_CONTROL_SOCKET"] &
    "\ninitstate=" & setupOptional(root/"initstate"))

proc setupMain():int =
  if paramCount()==1 and paramStr(1)=="--installer-self-test":
    require(setupCeilPercent(101,65)==66 and setupCeilPercent(100,300)==300,"sizing self-test")
    nvmeHealthSelfTest()
    require(swapPriorityMatches(300,300) and not swapPriorityMatches(300,50) and
      swapPriorityMatches(-1,-2) and not swapPriorityMatches(-1,0) and
      not swapPriorityMatches(-2,-2),"swap priority self-test")
    require(setupBackingCeiling(8192,9000,512,50,true)==8192'u64*256 and
      setupBackingCeiling(8192,4096,512,50,true)==3584'u64*256 and
      setupBackingCeiling(8192,4096,512,50,false)==1792'u64*256,
      "backing reserve self-test")
    return 0
  if paramCount()<1 or paramStr(1) notin ["start","stop","reset","wait-backing","status","provision"]:return 64
  let action=paramStr(1)
  if action=="provision":
    if paramCount()!=2 or paramStr(2)!="--confirm=I_UNDERSTAND_ZRAM_DESTRUCTIVE_INIT":return 64
  elif paramCount()!=1:return 64
  try:
    require(geteuid()==Uid(0),"setup requires root")
    let defaults=loadSetupDefaults(getEnv("ZRAM_DEFAULT_PATH","__INSTALLER_PATH_DIR_ETC__/zram-writeback/setup.conf"))
    let path=getEnv("ZRAM_POLICY_CONFIG","__INSTALLER_PATH_DIR_ETC__/zram-writeback/policy.conf")
    let cfg=loadPolicy(path)
    require(cfg["ZRAM_SYSFS_ROOT"]=="/sys" and cfg["ZRAM_PROCFS_ROOT"]=="/proc" and
      cfg["ZRAM_RUNTIME_DIR"]=="/run/zram","nonproduction roots")
    if not defaults.enabled:
      if action=="status":stdout.writeLine("enabled=0")
      # Disabling the next activation must not suppress teardown of swap
      # already activated earlier in this boot.
      if action!="stop" or not setupPresent(cfg["ZRAM_SWAP_DEVICE"]):return 0
      require(setupBlock(cfg["ZRAM_SWAP_DEVICE"]),"configured swap path is not a block device")
    if action=="status":
      setupStatus(cfg)
      return 0
    require(not cfg.enabled("ZRAM_DRY_RUN"),"dry-run setup cannot mutate storage")
    require(safeParent(cfg["ZRAM_LOCK_FILE"]) and setupSignals()==0,"unsafe setup lock or signal registration")
    let lock=setupLock(cfg["ZRAM_LOCK_FILE"].cstring)
    if lock<0:return 75
    defer:discard posix.close(lock)
    let ctx=SetupContext(cfg:cfg,lock:lock,policyPath:path,hash:policyHash(cfg),
      reserveMib:defaults.reserveMib,deadline:setupNow()+(if action=="stop":50000 else:110000))
    case action
    of "provision":setupProvision(ctx)
    of "start":
      setupStart(ctx)
      setupSampleNvme(ctx)
    of "stop","reset":
      let zram=proveZram(cfg)
      setupReset(ctx,zram)
      if action=="stop" and cfg.enabled("ZRAM_WRITEBACK_ENABLED"):setupClose(ctx,zram)
    of "wait-backing":
      if cfg.enabled("ZRAM_WRITEBACK_ENABLED") and setupPresent(cfg["ZRAM_SYSFS"]/"backing_dev"):
        let raw=setupRaw(ctx)
        proveOwner(cfg,raw,ctx.hash)
        discard proveMapper(cfg,raw)
    else:return 64
    return 0
  except SetupUncertain as err:
    stderr.writeLine(safeLogMessage(err.msg))
    return 125
  except CatchableError as err:
    stderr.writeLine(safeLogMessage(err.msg))
    return 65
