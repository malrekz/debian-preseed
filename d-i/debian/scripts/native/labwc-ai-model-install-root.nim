## Privileged, one-shot model publication. Only fixed catalog/model roots,
## HTTPS transport and the existing pkexec interface are admitted.
import std/[monotimes,os,posix,strutils,times]
import ai_model_catalog,child_runner

# Use libc's architecture-specific open flags; Nim's POSIX bindings
# do not expose every Linux flag on all supported compiler versions.
var linuxOpenNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint
var linuxOpenDirectory {.importc: "O_DIRECTORY", header: "<fcntl.h>".}: cint

const
  Admission="__INSTALLER_PATH_DIR_VAR_LIB__/ai-model-download"
  Curl="__INSTALLER_PATH_DIR_USR__/bin/curl"
  Headroom=1073741824'u64

let Environment = @["PATH=__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin","LC_ALL=C.UTF-8","LANG=C.UTF-8","HOME=/"]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <pwd.h>
#include <signal.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/statvfs.h>
#include <sys/syscall.h>
#include <unistd.h>
/* Stable public libcrypto ABI, linked against the already pinned soname. */
typedef struct evp_md_ctx_st EVP_MD_CTX;
typedef struct evp_md_st EVP_MD;
extern EVP_MD_CTX *EVP_MD_CTX_new(void);
extern void EVP_MD_CTX_free(EVP_MD_CTX *);
extern const EVP_MD *EVP_sha256(void);
extern int EVP_DigestInit_ex(EVP_MD_CTX *, const EVP_MD *, void *);
extern int EVP_DigestUpdate(EVP_MD_CTX *, const void *, size_t);
extern int EVP_DigestFinal_ex(EVP_MD_CTX *, unsigned char *, unsigned int *);
static volatile sig_atomic_t ai_cancelled=0;
static void ai_stop(int sig){(void)sig;ai_cancelled=1;}
static int ai_signals(void) {
    struct sigaction action={0};
    action.sa_handler=ai_stop;
    sigemptyset(&action.sa_mask);
    if(sigaction(SIGTERM,&action,NULL)||sigaction(SIGINT,&action,NULL)||sigaction(SIGHUP,&action,NULL))return -1;
    return 0;
}
static int ai_stopping(void){return ai_cancelled!=0;}
static int ai_group(uint32_t *gid) {
    struct group *entry=getgrnam("devops");
    if(!entry)return -1;
    *gid=(uint32_t)entry->gr_gid;return 0;
}
static int ai_invoker(uint32_t uid){return uid>0&&getpwuid((uid_t)uid)!=NULL;}
static int ai_flock(int fd){return flock(fd,LOCK_EX|LOCK_NB);}
static int ai_stage(char *path){return mkostemp(path,O_CLOEXEC);}
static int ai_publish(const char *from,const char *to){
    return (int)syscall(SYS_renameat2,AT_FDCWD,from,AT_FDCWD,to,1U /* RENAME_NOREPLACE */);
}
static int ai_has_space(int fd,uint64_t needed) {
    struct statvfs v;
    if(fstatvfs(fd,&v)||!v.f_frsize)return -1;
    return (uint64_t)v.f_bavail >= needed/(uint64_t)v.f_frsize+
        (needed%(uint64_t)v.f_frsize!=0);
}
static int ai_stale(int fd,int64_t now) {
    struct stat s;
    return !fstat(fd,&s)&&now>=86400&&s.st_mtim.tv_sec<=now-86400;
}
static int ai_verify(int fd,uint64_t size,const char *magic,const char *expected) {
    struct stat before,after;
    unsigned char digest[32],*buffer=NULL;
    unsigned int length=0;
    EVP_MD_CTX *ctx=NULL;
    int rc=-1;
    uint64_t offset=0;
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_size<4||
        (uint64_t)before.st_size!=size)goto done;
    ctx=EVP_MD_CTX_new();buffer=malloc(128*1024);
    if(!ctx||!buffer||!EVP_DigestInit_ex(ctx,EVP_sha256(),NULL))goto done;
    while(offset<size) {
        if(ai_cancelled)goto done;
        size_t requested=size-offset>128*1024?128*1024:(size_t)(size-offset);
        ssize_t got=pread(fd,buffer,requested,(off_t)offset);
        if(got<0&&errno==EINTR)continue;
        if(got<=0||(!offset&&(got<4||memcmp(buffer,magic,4)))||
           !EVP_DigestUpdate(ctx,buffer,(size_t)got))goto done;
        offset+=(uint64_t)got;
    }
    if(!EVP_DigestFinal_ex(ctx,digest,&length)||length!=32||fstat(fd,&after)||
       before.st_dev!=after.st_dev||before.st_ino!=after.st_ino||before.st_size!=after.st_size||
       before.st_mtim.tv_sec!=after.st_mtim.tv_sec||before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec||
       before.st_ctim.tv_sec!=after.st_ctim.tv_sec||before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec)goto done;
    static const char hex[]="0123456789abcdef";
    for(unsigned int i=0;i<32;i++)
        if(expected[2*i]!=hex[digest[i]>>4]||expected[2*i+1]!=hex[digest[i]&15])goto done;
    rc=0;
done:
    free(buffer);if(ctx)EVP_MD_CTX_free(ctx);return rc;
}
""".}
proc installSignals():cint {.importc:"ai_signals",nodecl.}
proc stoppingRaw():cint {.importc:"ai_stopping",nodecl.}
proc groupRaw(gid:ptr uint32):cint {.importc:"ai_group",nodecl.}
proc invokerRaw(uid:uint32):cint {.importc:"ai_invoker",nodecl.}
proc flockRaw(fd:cint):cint {.importc:"ai_flock",nodecl.}
proc stageRaw(path:cstring):cint {.importc:"ai_stage",nodecl.}
proc publishRaw(source,target:cstring):cint {.importc:"ai_publish",nodecl.}
proc spaceRaw(fd:cint; needed:uint64):cint {.importc:"ai_has_space",nodecl.}
proc staleRaw(fd:cint; now:int64):cint {.importc:"ai_stale",nodecl.}
proc verifyRaw(fd:cint; size:uint64; magic,digest:cstring):cint {.importc:"ai_verify",nodecl.}

proc cancelled():bool=stoppingRaw()!=0
proc clockMs():int64=getMonoTime().ticks div 1000000
proc closeFd(fd:var cint) =
  if fd>=0:
    discard posix.close(fd)
    fd= -1

proc devopsGroup():Gid =
  var gid:uint32
  if groupRaw(addr gid)!=0:reject("managed devops group unavailable")
  Gid(gid)

proc fdInfo(fd:cint):Stat =
  if fstat(fd,result)!=0:raiseOSError(osLastError())

proc exists(path:string):bool =
  var st:Stat
  if lstat(path.cstring,st)==0:return true
  if errno!=ENOENT:raiseOSError(osLastError())

proc current(fd:cint; path:string):bool =
  let opened=fdInfo(fd)
  var named:Stat
  lstat(path.cstring,named)==0 and named.st_dev==opened.st_dev and named.st_ino==opened.st_ino

proc fileContract(fd:cint; path:string; gid:Gid; mode:Mode; size:int64= -1) =
  let st=fdInfo(fd)
  if not S_ISREG(st.st_mode) or st.st_uid!=Uid(0) or st.st_gid!=gid or st.st_nlink!=1 or
      (st.st_mode and Mode(0o7777))!=mode or (size>=0 and int64(st.st_size)!=size) or not current(fd,path):
    reject("unsafe managed model file: " & path.extractFilename())

proc openDirectory(path:string; gid:Gid; mode:Mode):cint =
  if not canonical(path):reject("managed directory is not canonical")
  result=posix.open(path.cstring,O_RDONLY or linuxOpenDirectory or linuxOpenNoFollow or O_CLOEXEC)
  if result<0:raiseOSError(osLastError())
  try:
    let st=fdInfo(result)
    if not S_ISDIR(st.st_mode) or st.st_uid!=Uid(0) or st.st_gid!=gid or
        (st.st_mode and Mode(0o7777))!=mode or not current(result,path):
      reject("unsafe managed model directory")
  except CatchableError:
    closeFd(result)
    raise

proc readSmall(fd:cint; maximum:int):string =
  let st=fdInfo(fd)
  if st.st_size<1 or st.st_size>maximum:reject("invalid model marker size")
  result=newString(int(st.st_size))
  var offset=0
  while offset<result.len:
    let got=posix.read(fd,addr result[offset],result.len-offset)
    if got<0 and errno==EINTR:continue
    if got<=0:reject("cannot read complete model marker")
    offset+=got

proc modelRoot(kind:Family; gid:Gid):cint =
  let directory=modelDirectory(kind)
  result=openDirectory(directory,gid,Mode(0o2750))
  try:
    let marker=directory & "/.installer-" & familyName(kind) & "-managed"
    var fd=posix.open(marker.cstring,O_RDONLY or linuxOpenNoFollow or O_NONBLOCK or O_CLOEXEC)
    if fd<0:raiseOSError(osLastError())
    defer:closeFd(fd)
    fileContract(fd,marker,gid,Mode(0o600))
    if readSmall(fd,128)!="managed=" & familyName(kind) & "-models\n":reject("invalid managed model marker")
  except CatchableError:
    closeFd(result)
    raise

proc lock(path:string; gid:Gid; nonblocking=false):cint =
  result=posix.open(path.cstring,O_RDWR or O_CREAT or linuxOpenNoFollow or O_NONBLOCK or O_CLOEXEC,Mode(0o600))
  if result<0:raiseOSError(osLastError())
  try:
    let st=fdInfo(result)
    if not S_ISREG(st.st_mode) or st.st_uid!=Uid(0) or st.st_nlink!=1 or not current(result,path):
      reject("unsafe model lock identity")
    if st.st_gid!=gid and fchown(result,Uid(0),gid)!=0:raiseOSError(osLastError())
    if (st.st_mode and Mode(0o7777))!=Mode(0o600) and fchmod(result,Mode(0o600))!=0:
      raiseOSError(osLastError())
    fileContract(result,path,gid,Mode(0o600))
    let deadline=clockMs()+5000
    var step=5'i64
    while flockRaw(result)!=0:
      if errno notin [EAGAIN,EWOULDBLOCK]:raiseOSError(osLastError())
      if nonblocking:
        closeFd(result)
        return
      let left=deadline-clockMs()
      if cancelled() or left<=0:reject("model download busy")
      sleep(int(min(step,left)))
      step=if step<10: 10'i64 elif step<25: 25'i64 else: 50'i64
  except CatchableError:
    closeFd(result)
    raise

proc sync(fd:cint) =
  if fsync(fd)!=0:raiseOSError(osLastError())
proc unlinkCurrent(fd:cint; path:string) =
  if not current(fd,path):reject("managed file identity changed")
  if posix.unlink(path.cstring)!=0:raiseOSError(osLastError())

proc admission(gid:Gid):tuple[directory,guard:cint] =
  result.directory= -1
  result.guard= -1
  var parent:Stat
  let path=Admission.parentDir()
  if not canonical(path) or lstat(path.cstring,parent)!=0 or not S_ISDIR(parent.st_mode) or
      parent.st_uid!=Uid(0) or (parent.st_mode and Mode(0o022))!=0:
    reject("unsafe model admission ancestry")
  if not exists(Admission) and posix.mkdir(Admission.cstring,Mode(0o700))!=0 and errno!=EEXIST:
    raiseOSError(osLastError())
  result.directory=openDirectory(Admission,Gid(0),Mode(0o700))
  try:
    result.guard=lock(Admission & "/download.lock",gid)
    if exists(Admission & "/pending"):reject("model writer outcome unknown; reconcile retained pending receipt before retry")
  except CatchableError:
    closeFd(result.guard);closeFd(result.directory)
    raise

proc receipt(directory:cint; partial:string):cint =
  result=posix.open((Admission & "/pending").cstring,O_WRONLY or O_CREAT or O_EXCL or linuxOpenNoFollow or O_CLOEXEC,Mode(0o600))
  if result<0:raiseOSError(osLastError())
  try:
    let record=partial & "\n"
    var offset=0
    while offset<record.len:
      let count=posix.write(result,unsafeAddr record[offset],record.len-offset)
      if count<0 and errno==EINTR:continue
      if count<=0:reject("cannot persist model writer receipt")
      offset+=count
    sync(result);sync(directory)
  except CatchableError:
    closeFd(result)
    raise

proc validateModel(fd:cint; path:string; kind:Family; gid:Gid; request:InstallRequest; mode:Mode) =
  fileContract(fd,path,gid,mode,request.size)
  if verifyRaw(fd,uint64(request.size),magic(kind).cstring,request.digest.cstring)!=0:
    reject("model magic, size, SHA-256 or identity mismatch")
  fileContract(fd,path,gid,mode,request.size)

proc curlReady() =
  var st:Stat
  if lstat(Curl.cstring,st)!=0 or not S_ISREG(st.st_mode) or st.st_uid!=Uid(0) or
      (st.st_mode and Mode(0o022))!=0 or posix.access(Curl.cstring,X_OK)!=0:
    reject("unsafe managed curl executable")

proc metadata(entry:CatalogEntry; policy:Endpoints):string =
  curlReady()
  let response=runChild(@[Curl,"--disable","--fail","--silent","--show-error","--noproxy","*",
    "--max-redirs","0","--proto","=https","--proto-redir","=https","--tlsv1.2",
    "--retry","2","--retry-all-errors","--retry-delay","1","--retry-connrefused","--retry-max-time","30",
    "--connect-timeout","10","--max-time","60","--header","Accept: application/json",
    "--user-agent","labwc-ai-copilots/1",metadataUrl(entry,policy)],Environment,95000,
    maximum=4194304,cancelled=cancelled,longRunning=true)
  if response.outcome!=childExited or response.status!=0:reject("model metadata request failed")
  response.output

proc download(kind:Family; request:InstallRequest; policy:Endpoints; gid:Gid):int =
  validateRequest(kind,request,policy)
  curlReady()
  let directory=modelDirectory(kind)
  var root=modelRoot(kind,gid)
  defer:closeFd(root)
  let target=directory & "/" & request.filename
  var guard=lock(directory & "/." & request.filename & ".lock",gid)
  defer:closeFd(guard)
  if exists(target):
    var existing=posix.open(target.cstring,O_RDONLY or linuxOpenNoFollow or O_NONBLOCK or O_CLOEXEC)
    if existing<0:raiseOSError(osLastError())
    defer:closeFd(existing)
    validateModel(existing,target,kind,gid,request,Mode(0o640))
    stdout.writeLine(target)
    return 0
  var admit=admission(gid)
  defer:closeFd(admit.guard);closeFd(admit.directory)
  if spaceRaw(root,uint64(request.size)+Headroom)!=1:
    reject("model requires its full byte count plus 1 GiB of free space")
  var partial=directory & "/." & request.filename & ".partial.XXXXXX"
  var fd=stageRaw(partial.cstring)
  if fd<0:raiseOSError(osLastError())
  defer:closeFd(fd)
  var pending=false
  var published=false
  var receiptFd:cint= -1
  defer:closeFd(receiptFd)
  try:
    if fchown(fd,Uid(0),gid)!=0 or fchmod(fd,Mode(0o600))!=0:raiseOSError(osLastError())
    fileContract(fd,partial,gid,Mode(0o600),0)
    # Once the receipt is created, preserve it until the writer has a proven
    # outcome. A crash or uncertain child exit must never enable a new writer.
    pending=true
    receiptFd=receipt(admit.directory,partial)
    let response=runChild(@[Curl,"--disable","--fail","--silent","--show-error","--noproxy","*",
      "--location","--max-redirs","5","--proto","=https","--proto-redir","=https","--tlsv1.2",
      "--retry","3","--retry-all-errors","--retry-delay","2","--retry-connrefused","--retry-max-time","600",
      "--connect-timeout","20","--max-time","14400","--max-filesize",$request.size,
      "--output",partial,request.url],Environment,14400000,maximum=1048576,
      cancelled=cancelled,modelDownload=true)
    if response.outcome==childUnknown:
      reject("model writer outcome unknown")
    fileContract(fd,partial,gid,Mode(0o600))
    unlinkCurrent(receiptFd,Admission & "/pending")
    sync(admit.directory)
    pending=false
    if response.outcome!=childExited or response.status!=0:reject("model download failed")
    validateModel(fd,partial,kind,gid,request,Mode(0o600))
    if cancelled():reject("model download cancelled")
    if not current(root,directory):reject("model directory changed")
    if fchmod(fd,Mode(0o640))!=0:raiseOSError(osLastError())
    sync(fd)
    fileContract(fd,partial,gid,Mode(0o640),request.size)
    if publishRaw(partial.cstring,target.cstring)!=0:raiseOSError(osLastError())
    published=true
    sync(root)
    fileContract(fd,target,gid,Mode(0o640),request.size)
    stdout.writeLine(target)
    return 0
  except CatchableError as error:
    if pending:
      stderr.writeLine("model writer outcome unknown; retain partial and pending receipt: " & error.msg)
      return 3
    if published:
      stderr.writeLine("model publication outcome unknown; verify final file before retry: " & error.msg)
      return 3
    if current(fd,partial):
      unlinkCurrent(fd,partial)
      sync(root)
    raise

proc partialName(kind:Family; leaf:string):string =
  if not leaf.startsWith("."):return ""
  let marker=leaf.rfind(".partial.")
  if marker<=1 or leaf.len!=marker+9+6:return ""
  let suffix=leaf[marker+9..^1]
  for ch in suffix:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_'}:return ""
  let name=leaf[1..<marker]
  if validFilename(kind,name):result=name

proc prune(kind:Family; gid:Gid):int =
  var admit=admission(gid)
  defer:closeFd(admit.guard);closeFd(admit.directory)
  let directory=modelDirectory(kind)
  var root=modelRoot(kind,gid)
  defer:closeFd(root)
  let now=getTime().toUnix()
  var scanned,removed:int
  for entry in walkDir(directory,relative=true):
    if cancelled():reject("model pruning cancelled")
    inc scanned
    if scanned>100000 or removed>=100:break
    let name=partialName(kind,entry.path)
    if name.len==0:continue
    var guard=lock(directory & "/." & name & ".lock",gid,nonblocking=true)
    if guard<0:continue
    defer:closeFd(guard)
    let path=directory & "/" & entry.path
    var fd=posix.open(path.cstring,O_RDONLY or linuxOpenNoFollow or O_NONBLOCK or O_CLOEXEC)
    if fd<0:continue
    defer:closeFd(fd)
    let st=fdInfo(fd)
    if not S_ISREG(st.st_mode) or st.st_uid!=Uid(0) or st.st_gid!=gid or st.st_nlink!=1 or
        (st.st_mode and Mode(0o7777))!=Mode(0o600) or staleRaw(fd,now)!=1 or not current(fd,path):continue
    if not current(root,directory):reject("model directory changed")
    unlinkCurrent(fd,path)
    inc removed
  if removed>0:sync(root)
  stdout.writeLine(removed)
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:
    return (if catalogSelfTest() and partialName(llamaFamily,".model.gguf.partial.A1b2c3")=="model.gguf" and
      partialName(llamaFamily,".bad..gguf.partial.A1b2c3")=="" and
      partialName(whisperFamily,".ggml-base.bin.partial.123456")=="ggml-base.bin":0 else:1)
  if args.len<2 or args[0] notin ["install","install-catalog","prune"]:return 64
  if (args[0]=="install" and args.len!=6) or (args[0]=="install-catalog" and args.len!=3) or
      (args[0]=="prune" and args.len!=2):return 64
  if getuid()!=Uid(0) or geteuid()!=Uid(0):reject("model installer requires pkexec root identity")
  let uid=positive(getEnv("PKEXEC_UID"),int64(high(uint32))-1)
  if invokerRaw(uint32(uid))==0:reject("invalid pkexec invoking account")
  discard umask(Mode(0o077))
  if installSignals()!=0:raiseOSError(osLastError())
  let kind=family(args[1])
  let gid=devopsGroup()
  if args[0]=="prune":return prune(kind,gid)
  let policy=endpoints()
  if args[0]=="install":
    return download(kind,InstallRequest(url:args[2],filename:args[3],digest:args[4],
      size:positive(args[5],MaxModelBytes)),policy,gid)
  let entry=catalogEntry(kind,args[2])
  var root=modelRoot(kind,gid)
  closeFd(root)
  download(kind,resolveMetadata(kind,entry,policy,metadata(entry,policy)),policy,gid)

try:quit(main())
except CatchableError as error:
  stderr.writeLine("labwc-ai-model-install-root: " & error.msg)
  quit(1)
