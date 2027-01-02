## Filen service bootstrap: trusted static configuration, fixed credential
## view and one short-lived authentication child. No credentials are loaded
## by the resident supervisor. The upstream CLI is the only sync worker.
import std/[json, os, posix, strutils, times]
from std/unicode import runeLen
import native_serialization

const
  configRoot = "__INSTALLER_PATH_DIR_ETC__/filen"
  credentialRoot = "__INSTALLER_PATH_DIR_RUN__/credentials/filen-sync@"
  stateRoot = "__INSTALLER_PATH_DIR_VAR_LIB__/filen-"
  safePath = "__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin"
  maxInput = 8192
  bootstrapReady* = "bootstrap-ready"
  bootstrapCredentials* = "bootstrap-credentials"
  bootstrapTotp* = "bootstrap-totp"
  bootstrapCleanup* = "bootstrap-cleanup"

type
  FilenSettings* = object
    localPath*, remotePath*, mode*:string
  Credentials = object
    email,password,seed:string

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/prctl.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <sys/wait.h>
#include <time.h>
#include <unistd.h>

/* The 0440 exception is reserved for the fixed systemd credential leaves.
 * No group-writable or executable credential is admitted. */
static int filen_secret_mode(uid_t uid,gid_t gid,mode_t mode,uid_t account) {
    if(uid!=0&&uid!=account)return 0;
    mode &= 07777;
    return mode==0400||mode==0600||(uid==0&&gid==0&&mode==0440);
}
static int filen_input(const char *path,int secret,char *out,size_t cap) {
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return -1;
    struct stat s,after;
    int result=-1;
    size_t used=0;
    if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_nlink!=1||
       s.st_size<=0||(uint64_t)s.st_size>=cap)goto done;
    if(secret) {
        /* Only the three fixed credential leaves call this branch. */
        if(!filen_secret_mode(s.st_uid,s.st_gid,s.st_mode,getuid()))goto done;
    } else if(s.st_uid!=0||(s.st_mode&0022))goto done;
    while(used<cap) {
        ssize_t n=read(fd,out+used,cap-used);
        if(n<0&&errno==EINTR)continue;
        if(n<0)goto done;
        if(!n)break;
        used+=(size_t)n;
    }
    if(used!=(size_t)s.st_size||fstat(fd,&after)||
       after.st_dev!=s.st_dev||after.st_ino!=s.st_ino||
       after.st_size!=s.st_size||after.st_mode!=s.st_mode||
       after.st_uid!=s.st_uid||after.st_gid!=s.st_gid||
       after.st_nlink!=1||
       after.st_mtim.tv_sec!=s.st_mtim.tv_sec||after.st_mtim.tv_nsec!=s.st_mtim.tv_nsec||
       after.st_ctim.tv_sec!=s.st_ctim.tv_sec||after.st_ctim.tv_nsec!=s.st_ctim.tv_nsec)goto done;
    result=(int)used;
done:
    close(fd);
    return result;
}
static int filen_directory(const char *path,int kind) {
    struct stat s;
    if(lstat(path,&s)||!S_ISDIR(s.st_mode))return 0;
    if(kind==0)return s.st_uid==0&&!(s.st_mode&0022);
    if(kind==1)return (s.st_uid==0||s.st_uid==getuid())&&!(s.st_mode&0027);
    return kind==2&&s.st_uid==getuid()&&s.st_gid==getgid()&&!(s.st_mode&0007);
}
static int filen_new_pipe(int pair[2]) {
    if(pipe2(pair,O_CLOEXEC))return -1;
    if(pair[0]<3||pair[1]<3) {
        close(pair[0]);close(pair[1]);pair[0]=pair[1]=-1;
        return -1;
    }
    return 0;
}
static int filen_write_all(int fd,const char *data,size_t size) {
    while(size) {
        ssize_t n=write(fd,data,size);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return -1;
        data+=n;size-=(size_t)n;
    }
    return 0;
}
/* The main service has exactly one thread. The forked bootstrap owns all
 * subsequent credential reads. Normalize its one private control pipe and
 * close every other inherited descriptor before reading any secret. */
static int filen_worker_setup(int output,int spec,pid_t parent) {
    if(output<3||spec<3||output==spec||parent<=1)return -1;
    if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent||
       prctl(PR_SET_DUMPABLE,0,0,0,0))return -1;
    int nullfd=open("__INSTALLER_PATH_DIR_DEV__/null",O_RDONLY|O_CLOEXEC);
    if(nullfd<3||dup2(nullfd,0)<0||dup2(output,1)<0||dup2(output,2)<0)return -1;
    if(spec==3) {
        if(fcntl(3,F_SETFD,FD_CLOEXEC))return -1;
    } else if(dup3(spec,3,O_CLOEXEC)<0)return -1;
    if(close_range(4,~0U,0))return -1;
    struct sigaction action={0};
    action.sa_handler=SIG_DFL;
    sigemptyset(&action.sa_mask);
    const int signals[]={SIGCHLD,SIGHUP,SIGINT,SIGTERM,SIGPIPE};
    for(size_t i=0;i<sizeof signals/sizeof signals[0];i++)
        if(sigaction(signals[i],&action,NULL))return -1;
    sigset_t empty;
    sigemptyset(&empty);
    if(sigprocmask(SIG_SETMASK,&empty,NULL))return -1;
    return 3;
}
static int64_t filen_bootstrap_now(void) {
    struct timespec t;
    if(clock_gettime(CLOCK_MONOTONIC,&t))return -1;
    return (int64_t)t.tv_sec*1000+t.tv_nsec/1000000;
}
/* The fixed oathtool process receives the seed only on stdin. The code
 * is exactly six decimal bytes plus newline, with a five-second deadline.
 * A pidfd and unreaped direct-child ownership prevent PID reuse races. */
static int filen_bootstrap_totp(const char *seed,size_t size,char *code) {
    int input[2]={-1,-1},output[2]={-1,-1};
    int pidfd=-1,status=0,reaped=0,result=-1,eof=0,ownership_lost=0;
    pid_t pid=-1,parent=getpid();
    size_t used=0;
    char data[8]={0};
    if(size<16||size>1030||filen_new_pipe(input)||filen_new_pipe(output))goto done;
    /* At most 1031 bytes, below Linux PIPE_BUF. The read end is still owned. */
    if(filen_write_all(input[1],seed,size)||filen_write_all(input[1],"\n",1))goto done;
    close(input[1]);input[1]=-1;
    pid=fork();
    if(pid<0)goto done;
    if(!pid) {
        if(prctl(PR_SET_PDEATHSIG,SIGKILL)||getppid()!=parent)_exit(126);
        int nullfd=open("__INSTALLER_PATH_DIR_DEV__/null",O_WRONLY|O_CLOEXEC);
        if(nullfd<3||dup2(input[0],0)<0||dup2(output[1],1)<0||dup2(nullfd,2)<0||
           close_range(3,~0U,0))_exit(126);
        char *argv[]={"__INSTALLER_PATH_DIR_USR__/bin/oathtool","--totp=SHA1","--base32","-",NULL};
        char *env[]={"PATH=__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin",
                     "LC_ALL=C.UTF-8",NULL};
        execve(argv[0],argv,env);
        _exit(127);
    }
    close(input[0]);input[0]=-1;
    close(output[1]);output[1]=-1;
    int flags=fcntl(output[0],F_GETFL);
    if(flags<0||fcntl(output[0],F_SETFL,flags|O_NONBLOCK))goto done;
    pidfd=(int)syscall(SYS_pidfd_open,pid,0);
    if(pidfd<0)goto done;
    int64_t now=filen_bootstrap_now();
    if(now<0)goto done;
    const int64_t deadline=now+5000;
    while(!eof||!reaped) {
        now=filen_bootstrap_now();
        if(now<0||now>=deadline)goto done;
        struct pollfd fds[2]={{eof?-1:output[0],POLLIN,0},{reaped?-1:pidfd,POLLIN,0}};
        int rc=poll(fds,2,(int)(deadline-now));
        if(rc<0&&errno==EINTR)continue;
        if(rc<=0||(fds[0].revents&(POLLERR|POLLNVAL))||
           (fds[1].revents&(POLLERR|POLLNVAL)))goto done;
        if(fds[0].revents&(POLLIN|POLLHUP)) {
            while(used<sizeof data) {
                ssize_t n=read(output[0],data+used,sizeof data-used);
                if(n<0&&errno==EINTR)continue;
                if(n<0&&errno==EAGAIN)break;
                if(n<0)goto done;
                if(!n){eof=1;break;}
                used+=(size_t)n;
            }
            if(used==sizeof data)goto done;
        }
        if(fds[1].revents&(POLLIN|POLLHUP)) {
            pid_t got=waitpid(pid,&status,WNOHANG);
            if(got==pid)reaped=1;
            else if(got<0&&errno!=EINTR){ownership_lost=1;goto done;}
        }
    }
    if(!WIFEXITED(status)||WEXITSTATUS(status)||used!=7||data[6]!='\n')goto done;
    for(size_t i=0;i<6;i++)if(data[i]<'0'||data[i]>'9')goto done;
    memcpy(code,data,6);
    result=0;
done:
    if(pid>0&&!reaped&&!ownership_lost) {
        /* Establish direct-child ownership again before signalling. Do
         * not use a numeric PID once wait ownership has become uncertain. */
        pid_t got=-1;
        for(unsigned attempt=0;attempt<64;attempt++) {
            got=waitpid(pid,&status,WNOHANG);
            if(got>=0||errno!=EINTR)break;
        }
        if(got==pid)reaped=1;
        else if(got==0) {
            if(pidfd>=0)syscall(SYS_pidfd_send_signal,pidfd,SIGKILL,NULL,0);
            else kill(pid,SIGKILL);
            int64_t end=filen_bootstrap_now();
            if(end>=0)end+=1000;
            for(;;) {
                got=waitpid(pid,&status,WNOHANG);
                if(got==pid){reaped=1;break;}
                if(got<0&&errno!=EINTR)break;
                int64_t current=filen_bootstrap_now();
                if(end<0||current<0||current>=end)break;
                int64_t remaining=end-current;
                int delay=remaining>1000 ? 1000 : (int)remaining;
                if(pidfd>=0) {
                    struct pollfd p={pidfd,POLLIN,0};
                    int prc=poll(&p,1,delay);
                    if((prc<0&&errno!=EINTR)||(prc>0&&(p.revents&(POLLERR|POLLNVAL)))) {
                        close(pidfd);
                        pidfd=-1;
                    }
                } else {
                    if(delay>20)delay=20;
                    (void)poll(NULL,0,delay);
                }
            }
        }
    }
    if(pid>0&&!reaped)result=-2;
    if(pidfd>=0)close(pidfd);
    for(int i=0;i<2;i++) {
        if(input[i]>=0)close(input[i]);
        if(output[i]>=0)close(output[i]);
    }
    explicit_bzero(data,sizeof data);
    return result;
}
static int filen_exec_sync(const char *registry,char *const env[]) {
    char *argv[]={"__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/filen","--skip-update","sync",
                 (char *)registry,"--continuous",NULL};
    return execve(argv[0],argv,env);
}
""".}
proc secretMode(uid,gid,mode,account:cuint):cint
  {.importc:"filen_secret_mode",nodecl.}
proc readRaw(path:cstring; secret:cint; data:pointer; capacity:csize_t):cint
  {.importc:"filen_input",nodecl.}
proc directoryRaw(path:cstring; kind:cint):cint {.importc:"filen_directory",nodecl.}
proc pipeRaw(pair:ptr cint):cint {.importc:"filen_new_pipe",nodecl.}
proc writeRaw(fd:cint; data:cstring; size:csize_t):cint {.importc:"filen_write_all",nodecl.}
proc setupWorkerRaw(output,spec:cint; parent:Pid):cint {.importc:"filen_worker_setup",nodecl.}

# The static C implementation belongs to this translation unit. Export a
# Nim wrapper, not the nodecl import, to callers in other modules.
proc setupWorker*(output,spec:cint; parent:Pid):cint =
  setupWorkerRaw(output,spec,parent)
proc totpRaw(seed:cstring; size:csize_t; code:pointer):cint {.importc:"filen_bootstrap_totp",nodecl.}
proc execSyncRaw(registry:cstring; environment:cstringArray):cint {.importc:"filen_exec_sync",nodecl.}
proc exitWorker*(status:cint) {.importc:"_exit",header:"<unistd.h>",noreturn.}

proc reject() {.noreturn.} =
  raise newException(ValueError,"invalid Filen service input")

proc checkAccount(account:string) =
  if account notin ["private","offsec"]:reject()

proc readBounded(path:string; secret=false):string =
  result=newString(maxInput+1)
  let size=readRaw(path.cstring,(if secret: 1.cint else: 0.cint),addr result[0],csize_t(result.len))
  if size<=0:reject()
  result.setLen(int(size))

proc fields(node:JsonNode; names:openArray[string]):bool =
  if node.kind!=JObject or node.len!=names.len:return false
  for name in names:
    if not node.hasKey(name):return false
  true

proc textField(node:JsonNode; name:string):string =
  if not node.hasKey(name) or node[name].kind!=JString:reject()
  node[name].getStr()

proc validLocal(value,account:string):bool =
  if value.len<2 or value[0]!='/' or not value.endsWith("/filen-" & account):return false
  let parts=value[1..^1].split('/')
  if parts.len<2:return false
  for part in parts:
    if part in ["",".",".."]:return false
    for ch in part:
      if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','.'}:return false
  true

proc validRemote(value:string):bool =
  if value.len==0 or value[0]!='/' or runeLen(value)>2048:return false
  for ch in value:
    if ord(ch)<32 or ord(ch)==127:return false
  if value=="/":return true
  for part in value[1..^1].split('/'):
    if part in ["",".",".."]:return false
  true

proc parseSettings*(account,configuration,registry:string):FilenSettings =
  checkAccount(account)
  let config=parseManagedJson(configuration,maxInput)
  if not fields(config,["version","account","local","remote","sync_mode"]) or
      config["version"].kind!=JInt or config["version"].getInt()!=1 or
      textField(config,"account")!=account:reject()
  result=FilenSettings(localPath:textField(config,"local"),remotePath:textField(config,"remote"),
    mode:textField(config,"sync_mode"))
  if not validLocal(result.localPath,account) or not validRemote(result.remotePath) or
      result.mode notin ["twoWay","localToCloud","cloudToLocal","localBackup","cloudBackup"]:reject()
  let rows=parseManagedJson(registry,maxInput)
  if rows.kind!=JArray or rows.len!=1:reject()
  let row=rows[0]
  if not fields(row,["local","remote","syncMode","disableLocalTrash","excludeDotFiles"]) or
      textField(row,"local")!=result.localPath or textField(row,"remote")!=result.remotePath or
      textField(row,"syncMode")!=result.mode:reject()
  for name in ["disableLocalTrash","excludeDotFiles"]:
    if row[name].kind!=JBool or row[name].getBool():reject()

proc readSettings*(account:string):FilenSettings =
  checkAccount(account)
  if directoryRaw("__INSTALLER_PATH_DIR_ETC__".cstring,0)==0 or
      directoryRaw(configRoot.cstring,0)==0:reject()
  result=parseSettings(account,readBounded(configRoot & "/" & account & ".json"),
    readBounded(configRoot & "/" & account & ".sync.json"))
  if directoryRaw(result.localPath.cstring,2)==0:reject()

proc validSeed(value:string):bool =
  var letters=0
  var padding=0
  for ch in value:
    if ch=='=':inc padding
    elif padding==0 and ch in {'A'..'Z','2'..'7'}:inc letters
    else:return false
  letters in 16..1024 and padding<=6

proc readCredentials(account:string):Credentials =
  checkAccount(account)
  let root=credentialRoot & account & ".service"
  if getEnv("CREDENTIALS_DIRECTORY")!=root or directoryRaw(root.cstring,1)==0:reject()
  result=Credentials(email:readBounded(root & "/email",true),
    password:readBounded(root & "/password",true),seed:readBounded(root & "/seed",true))
  for value in [result.email,result.password,result.seed]:
    if value.len==0 or '\0' in value or '\r' in value or '\n' in value:reject()
  if not validSeed(result.seed):reject()

proc makePipe*():array[2,cint] =
  result=[-1.cint,-1.cint]
  if pipeRaw(addr result[0])!=0:reject()

proc publish(fd:cint; value:string):bool =
  writeRaw(fd,value.cstring,csize_t(value.len))==0

proc runBootstrap*(account:string; specFd:cint):int =
  ## Called only in the forked worker after descriptor and signal reset.
  ## No secrets cross the private readiness pipe or enter supervisor memory.
  var credentials:Credentials
  try:credentials=readCredentials(account)
  except CatchableError:
    discard publish(specFd,bootstrapCredentials)
    return 78
  let remaining=max(1,min(30,30-int(getTime().toUnix() mod 30)))
  if remaining<5:sleep(min(30,remaining+1)*1000)
  var code=newString(6)
  let outcome=totpRaw(credentials.seed.cstring,csize_t(credentials.seed.len),addr code[0])
  if outcome!=0:
    discard publish(specFd,if outcome == -2:bootstrapCleanup else:bootstrapTotp)
    return (if outcome == -2:79 else:1)
  if not publish(specFd,bootstrapReady):return 1
  if posix.close(specFd)!=0:return 1
  let home=stateRoot & account
  let environment= @["PATH=" & safePath,"LC_ALL=C.UTF-8","HOME=" & home,
    "TMPDIR=__INSTALLER_PATH_DIR_TMP__","FILEN_EMAIL=" & credentials.email,
    "FILEN_PASSWORD=" & credentials.password,"FILEN_2FA_CODE=" & code,
    "FILEN_CLI_DATA_DIR=" & home]
  let values=allocCStringArray(environment)
  defer:deallocCStringArray(values)
  discard execSyncRaw((configRoot & "/" & account & ".sync.json").cstring,values)
  1

proc bootstrapSelfTest*():bool =
  for (uid,gid,mode,expected) in [
      (0.cuint,0.cuint,0o400.cuint,true),
      (0.cuint,0.cuint,0o440.cuint,true),
      (1000.cuint,1000.cuint,0o600.cuint,true),
      (1000.cuint,1000.cuint,0o400.cuint,true),
      (1000.cuint,1000.cuint,0o440.cuint,false),
      (0.cuint,1000.cuint,0o440.cuint,false),
      (0.cuint,0.cuint,0o640.cuint,false),
      (0.cuint,0.cuint,0o700.cuint,false),
      (0.cuint,0.cuint,0o4600.cuint,false),
      (1001.cuint,1000.cuint,0o600.cuint,false)]:
    if (secretMode(uid,gid,mode,1000.cuint)!=0)!=expected:return false
  let config="""{"version":1,"account":"private","local":"/fixture/filen-private","remote":"/remote","sync_mode":"twoWay"}"""
  let registry="""[{"local":"/fixture/filen-private","remote":"/remote","syncMode":"twoWay","disableLocalTrash":false,"excludeDotFiles":false}]"""
  let value=parseSettings("private",config,registry)
  if value.localPath!="/fixture/filen-private" or value.remotePath!="/remote" or
      value.mode!="twoWay":return false
  for (badConfig,badRegistry) in [(config.replace("\"version\":1","\"version\":1,\"version\":1"),registry),
      (config.replace("/fixture/","/fixture/../"),registry),
      (config.replace("/remote","/../remote"),registry),
      (config.replace("twoWay","unknown"),registry),
      (config,registry.replace("false","true")),
      (config,registry.replace("false","0")),
      (config,registry.replace("/remote","/foreign"))]:
    var refused=false
    try:discard parseSettings("private",badConfig,badRegistry)
    except ValueError:refused=true
    if not refused:return false
  if not validSeed("JBSWY3DPEHPK3PXP") or validSeed("short") or validSeed("JBSWY3DPEHPK3PX="):
    return false
  true
