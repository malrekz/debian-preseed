## Recording state shared with the existing controller during native cutover.
## The two locks have distinct ownership. Never hold the control lock for
## capture/inference, and never unlink lock files to recover a busy owner.
import std/[json,monotimes,os,posix,strutils,times]
import bounded_json,native_session_account,native_trusted_paths

# Resolve the Linux flag from libc, not a hard-coded ABI value.
var linuxOpenNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

const
  StateLeaf="whisper-record-toggle.state"
  Limits=JsonLimits(bytes:32768,depth:3,nodes:16,members:8,stringBytes:4096)

type
  Recording* = object
    stem*,wav*,sourceId*,sourceName*:string

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
static int ws_root(const char *path) {
    struct stat s;
    int fd=open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return -1;
    if(fstat(fd,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=getuid()||
       (s.st_mode&07777)!=0700){close(fd);return -1;}
    return fd;
}
static int ws_lock(const char *directory,const char *leaf) {
    struct stat s;
    int dir=ws_root(directory);
    if(dir<0)return -1;
    int fd=openat(dir,leaf,O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    close(dir);
    if(fd<0)return -1;
    if(fstat(fd,&s)||!S_ISREG(s.st_mode)||s.st_uid!=getuid()||
       s.st_nlink!=1||(s.st_mode&07777)!=0600){close(fd);return -1;}
    if(flock(fd,LOCK_EX|LOCK_NB)){
        int busy=errno==EAGAIN||errno==EWOULDBLOCK;
        close(fd);return busy?-2:-1;
    }
    return fd;
}
static int ws_publish(const char *directory,const char *data,size_t length) {
    int dir=ws_root(directory),fd=-1,result=-1,created=0;
    char name[64];
    if(dir<0)return -1;
    for(int attempt=0;attempt<8;attempt++){
        uint64_t random;
        if(getrandom(&random,sizeof random,0)!=sizeof random)goto done;
        snprintf(name,sizeof name,".whisper-state.%016llx",(unsigned long long)random);
        fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
        if(fd>=0){created=1;break;}
        if(errno!=EEXIST)goto done;
    }
    if(fd<0)goto done;
    size_t used=0;
    while(used<length){
        ssize_t n=write(fd,data+used,length-used);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)goto done;
        used+=(size_t)n;
    }
    if(fsync(fd))goto done;
    if(close(fd)){fd=-1;goto done;}
    fd=-1;
    if(renameat(dir,name,dir,"whisper-record-toggle.state"))goto done;
    created=0;
    if(fsync(dir))goto done;
    result=0;
done:
    if(fd>=0)close(fd);
    if(created)unlinkat(dir,name,0);
    close(dir);
    return result;
}
""".}
proc lockRaw(directory,leaf:cstring):cint {.importc:"ws_lock",nodecl.}
proc publishRaw(directory,data:cstring; length:csize_t):cint {.importc:"ws_publish",nodecl.}

proc fail*(message:string) {.noreturn.}=raise newException(ValueError,message)
proc clockMs*():int64=getMonoTime().ticks div 1000000
proc closeFd*(fd:var cint) =
  if fd>=0:
    discard posix.close(fd)
    fd= -1

proc acquire*(account:DesktopAccount; recording:bool; timeout=0):cint =
  let leaf=if recording:"whisper-record-toggle.recording" else:"whisper-record-toggle.lock"
  let deadline=clockMs()+int64(timeout)
  var backoff=5'i64
  while true:
    result=lockRaw(account.runtime.cstring,leaf.cstring)
    if result>=0:return
    if result != -2:fail("unsafe recording lock")
    let remaining=deadline-clockMs()
    if remaining<=0:return -1
    sleep(int(min(remaining,backoff)))
    backoff=if backoff<10:10'i64 elif backoff<25:25'i64 else:50'i64

proc validStem*(stem:string):bool =
  if stem.len!=19:return false
  for i,ch in stem:
    if i in [4,7,10,13,16]:
      if ch!='-':return false
    elif ch notin {'0'..'9'}:return false
  true

proc validSourceName*(name:string):bool =
  if name.len notin 1..1024:return false
  for ch in name:
    if ord(ch)<=32 or ord(ch)==127:return false
  true

proc validSourceId*(id:string):bool =
  if id.len notin 1..10 or id[0]=='0':return false
  for ch in id:
    if ch notin {'0'..'9'}:return false
  true

proc decodeRecording*(raw,home:string):Recording =
  let node=strictJson(raw,Limits)
  if node.kind!=JObject:fail("invalid recording state")
  if node.hasKey("source_id") or node.hasKey("source_name"):
    exactKeys(node,["stem","wav","source_id","source_name"])
    let id=node["source_id"]
    case id.kind
    of JString:result.sourceId=requireText(id,1,10)
    of JInt:result.sourceId= $id.getBiggestInt()
    else:fail("invalid capture source id")
    result.sourceName=requireText(node["source_name"],1,1024)
    if not validSourceName(result.sourceName) or not validSourceId(result.sourceId):
      fail("invalid capture source")
  else:exactKeys(node,["stem","wav"])
  result.stem=requireText(node["stem"],19,19)
  result.wav=requireText(node["wav"],1,4096)
  if not validStem(result.stem) or result.wav!=home & "/Music/Whisper/audio/" & result.stem & ".wav":
    fail("recording escaped managed audio directory")

proc readRecording*(account:DesktopAccount):Recording =
  let path=account.runtime & "/" & StateLeaf
  var st:Stat
  if lstat(path.cstring,st)!=0:
    if errno==ENOENT:return
    raiseOSError(osLastError())
  decodeRecording(readPrivateFile(path,32768),account.home)

proc writeRecording*(account:DesktopAccount; recording:Recording) =
  var node= %*{"stem":recording.stem,"wav":recording.wav}
  if recording.sourceId.len>0 or recording.sourceName.len>0:
    node["source_id"]= %recording.sourceId
    node["source_name"]= %recording.sourceName
  let raw= $node & "\n"
  discard decodeRecording(raw,account.home)
  if publishRaw(account.runtime.cstring,raw.cstring,csize_t(raw.len))!=0:
    fail("cannot atomically publish recording state")

proc requireReservation*(account:DesktopAccount; recording:Recording) =
  if not validStem(recording.stem) or recording.wav!=account.home & "/Music/Whisper/audio/" & recording.stem & ".wav":
    fail("invalid recording reservation")
  var st:Stat
  for path in [account.home & "/Music",account.home & "/Music/Whisper",account.home & "/Music/Whisper/audio"]:
    if lstat(path.cstring,st)!=0 or not S_ISDIR(st.st_mode) or st.st_uid!=getuid() or
        (st.st_mode and Mode(0o022))!=0:fail("unsafe recording directory")
  if lstat(recording.wav.cstring,st)!=0 or not S_ISREG(st.st_mode) or st.st_uid!=getuid() or
      st.st_nlink!=1 or (st.st_mode and Mode(0o7777))!=Mode(0o600) or st.st_size!=0:
    fail("unsafe or nonempty recording reservation")

proc ensureDirectory*(account:DesktopAccount; relative:string):string =
  result=account.home
  for component in relative.split('/'):
    if component.len==0 or component in [".",".."] or '\0' in component:
      fail("unsafe managed directory")
    result.add("/" & component)
    var st:Stat
    if lstat(result.cstring,st)!=0:
      if errno!=ENOENT:raiseOSError(osLastError())
      if posix.mkdir(result.cstring,Mode(0o700))!=0 and errno!=EEXIST:raiseOSError(osLastError())
      if lstat(result.cstring,st)!=0:raiseOSError(osLastError())
    if not S_ISDIR(st.st_mode) or st.st_uid!=getuid() or (st.st_mode and Mode(0o022))!=0:
      fail("unsafe managed directory")
  if posix.chmod(result.cstring,Mode(0o700))!=0:raiseOSError(osLastError())

proc recordingSize*(account:DesktopAccount; recording:Recording):int64 =
  if not validStem(recording.stem) or recording.wav!=account.home & "/Music/Whisper/audio/" & recording.stem & ".wav":
    fail("invalid recording path")
  discard ensureDirectory(account,"Music/Whisper/audio")
  var st:Stat
  if lstat(recording.wav.cstring,st)!=0:
    if errno==ENOENT:return -1
    raiseOSError(osLastError())
  if not S_ISREG(st.st_mode) or st.st_uid!=getuid() or st.st_nlink!=1 or
      (st.st_mode and Mode(0o7777))!=Mode(0o600):fail("unsafe recording file")
  int64(st.st_size)

proc clearRecording*(account:DesktopAccount) =
  let path=account.runtime & "/" & StateLeaf
  var st:Stat
  if lstat(path.cstring,st)!=0:
    if errno==ENOENT:return
    raiseOSError(osLastError())
  if not S_ISREG(st.st_mode) or st.st_uid!=getuid() or st.st_nlink!=1 or
      (st.st_mode and Mode(0o7777))!=Mode(0o600):fail("unsafe recording state")
  if posix.unlink(path.cstring)!=0:raiseOSError(osLastError())

proc reserveRecording*(account:DesktopAccount):Recording =
  let directory=ensureDirectory(account,"Music/Whisper/audio")
  let retryDeadline=clockMs()+2000
  for attempt in 0..<3:
    result.stem=now().format("yyyy-MM-dd-HH-mm-ss")
    result.wav=directory & "/" & result.stem & ".wav"
    let fd=posix.open(result.wav.cstring,O_WRONLY or O_CREAT or O_EXCL or linuxOpenNoFollow or O_CLOEXEC,Mode(0o600))
    if fd>=0:
      if posix.close(fd)!=0:raiseOSError(osLastError())
      return
    if errno!=EEXIST:raiseOSError(osLastError())
    if attempt<2:
      let delay=min(1000'i64,retryDeadline-clockMs())
      if delay>0:sleep(int(delay))
  fail("recording name collision")

proc stateSelfTest*():bool =
  let stem="2026-12-09-11-12-13"
  let path="/home/test/Music/Whisper/audio/" & stem & ".wav"
  let raw= $(%*{"stem":stem,"wav":path,"source_id":"42","source_name":"alsa_input.pci-test"})
  let state=decodeRecording(raw,"/home/test")
  if state.wav!=path or state.sourceId!="42" or state.sourceName!="alsa_input.pci-test":return false
  for invalid in [raw.replace("/home/test","/home/other"),raw.replace("alsa_input.pci-test","bad name"),
      raw.replace("\"42\"","\"0\""),raw.replace(stem,"../../etc/passwd")]:
    var rejected=false
    try:discard decodeRecording(invalid,"/home/test")
    except CatchableError:rejected=true
    if not rejected:return false
  true
