## Opt-in desktop diagnostics. Host-side observer, never an application payload
## or a policy writer. All child arguments, paths and storage bounds are fixed.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported diagnostic target".}
import std/[algorithm,json,os,posix,sequtils,sets,strutils,tables,times]
from std/unicode import validateUtf8
import native_session_account, native_sandbox_process, native_child_process
import native_deadlines, sha256_identity, bounded_json

const
  selfPath = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-debug-session"
  profiles = ["gtk","qt","electron","full","wayland-graphics","xwayland"]
  maxFile = 1024*1024
  maxBundle = 4*1024*1024
  procRoot = "__INSTALLER_PATH_DIR_PROC__"
  cgroupRoot = "__INSTALLER_PATH_DIR_SYS__/fs/cgroup"
  usrBin = "__INSTALLER_PATH_DIR_USR__/bin/"
  dataLimits = JsonLimits(bytes:maxFile,depth:16,nodes:32768,members:4096,stringBytes:256*1024)

{.passL: "-l:libz.so.1".}
{.emit: """
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
/* Stable zlib ABI; no additional SDK headers are needed by the minimal role. */
typedef struct gzFile_s *gzFile;
extern gzFile gzdopen(int,const char *);
extern int gzwrite(gzFile,const void *,unsigned);
extern int gzclose(gzFile);
static int ds_regular(int fd) {
    struct stat s;
    return fd>=0&&!fstat(fd,&s)&&S_ISREG(s.st_mode)&&s.st_uid==getuid()&&
        s.st_nlink==1&&(s.st_mode&07777)==0600;
}
static int ds_dir(int parent,const char *name,int create) {
    if(create&&mkdirat(parent,name,0700)&&errno!=EEXIST)return -1;
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    struct stat s;
    if(fd<0)return -1;
    if(fstat(fd,&s)||s.st_uid!=getuid()||(s.st_mode&07777)!=0700){close(fd);return -1;}
    return fd;
}
static int ds_read(int dir,const char *name,char *data,size_t cap,int private) {
    int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return errno==ENOENT?-2:-1;
    struct stat s;
    if(fstat(fd,&s)||!S_ISREG(s.st_mode)||(private&&!ds_regular(fd))){close(fd);return -1;}
    size_t used=0;
    while(used<cap) {
        ssize_t n=read(fd,data+used,cap-used);
        if(n<0&&errno==EINTR)continue;
        if(n<0){close(fd);return -1;}
        if(!n)break;
        used+=(size_t)n;
    }
    close(fd);return used<cap?(int)used:-1;
}
static int ds_lock(int dir,const char *name,int create) {
    int fd=openat(dir,name,O_RDWR|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC|(create?O_CREAT:0),0600);
    if(!ds_regular(fd)||flock(fd,LOCK_EX|LOCK_NB)){if(fd>=0)close(fd);return -1;}
    return fd;
}
static int ds_names(int dir,char *out,size_t cap) {
    int copy=openat(dir,".",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(copy<0)return -1;
    DIR *d=fdopendir(copy);if(!d){close(copy);return -1;}
    unsigned count=0;size_t used=0;struct dirent *e;int rc=-1;
    for(;;) {
        errno=0;e=readdir(d);
        if(!e){if(!errno)rc=(int)used;break;}
        if(!strcmp(e->d_name,".")||!strcmp(e->d_name,".."))continue;
        size_t n=strlen(e->d_name)+1;
        if(++count>64||n>cap-used)break;
        memcpy(out+used,e->d_name,n);used+=n;
    }
    closedir(d);return rc;
}
static int ds_publish(int dir,const char *name,const char *data,size_t size,int compressed) {
    char tmp[256];int n=snprintf(tmp,sizeof tmp,".write-%ld-%s",(long)getpid(),name);
    if(n<=0||n>=(int)sizeof tmp)return -1;
    int fd=openat(dir,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return -1;
    struct stat identity,current;
    if(fstat(fd,&identity)||!ds_regular(fd)){close(fd);return -1;}
    int rc=-1;
    if(compressed) {
        gzFile g=gzdopen(fd,"wb");
        if(!g)close(fd);
        else {int wrote=gzwrite(g,data,(unsigned)size);int closed=gzclose(g);
              if(wrote==(int)size&&closed==0)rc=0;}
        struct stat st;
        if(fstatat(dir,tmp,&st,AT_SYMLINK_NOFOLLOW)||st.st_size>4*1024*1024)rc=-1;
    } else {
        size_t used=0;
        while(used<size){ssize_t w=write(fd,data+used,size-used);
            if(w<0&&errno==EINTR)continue;
            if(w<=0)break;
            used+=(size_t)w;
        }
        rc=(used==size)?0:-1;if(close(fd))rc=-1;
    }
    int same=!fstatat(dir,tmp,&current,AT_SYMLINK_NOFOLLOW)&&S_ISREG(current.st_mode)&&
        current.st_dev==identity.st_dev&&current.st_ino==identity.st_ino&&current.st_uid==getuid()&&
        current.st_nlink==1&&(current.st_mode&07777)==0600;
    if(!same)rc=-1;
    if(!rc&&renameat(dir,tmp,dir,name))rc=-1;
    if(rc&&same)unlinkat(dir,tmp,0);
    return rc;
}
static int ds_proc(const char *root,const char *pid) {
    int base=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(base<0)return -1;
    int fd=openat(base,pid,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);close(base);
    struct stat s;if(fd<0)return -1;
    if(fstat(fd,&s)||s.st_uid!=getuid()){close(fd);return -1;}return fd;
}
static int ds_exe(int dir,char *out,size_t cap) {
    ssize_t n=readlinkat(dir,"exe",out,cap);
    return n>0&&(size_t)n<cap?(int)n:-1;
}
static int ds_cgroup(const char *root,const char *path) {
    int base=open(root,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);if(base<0)return -1;
    struct open_how h={.flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC,.resolve=RESOLVE_BENEATH|RESOLVE_NO_SYMLINKS};
    int fd=(int)syscall(SYS_openat2,base,path,&h,sizeof h);close(base);return fd;
}
static int ds_asar(const char *path) {
    struct stat s;return !lstat(path,&s)&&S_ISREG(s.st_mode)&&!(s.st_mode&0022);
}
""".}
{.emit: """
static int ds_root(const char *path){return ds_dir(AT_FDCWD,path,0);}
static int ds_mkdir(int dir,const char *name){return mkdirat(dir,name,0700);}
""".}
proc dsRoot(path:cstring):cint {.importc:"ds_root",nodecl.}
proc dsMkdir(dir:cint; name:cstring):cint {.importc:"ds_mkdir",nodecl.}
proc dsDir(parent:cint; name:cstring; create:cint):cint {.importc:"ds_dir",nodecl.}
proc dsRead(dir:cint; name:cstring; data:pointer; cap:csize_t; privateFile:cint):cint {.importc:"ds_read",nodecl.}
proc dsLock(dir:cint; name:cstring; create:cint):cint {.importc:"ds_lock",nodecl.}
proc dsNames(dir:cint; data:pointer; cap:csize_t):cint {.importc:"ds_names",nodecl.}
proc dsPublish(dir:cint; name,data:cstring; size:csize_t; compressed:cint):cint {.importc:"ds_publish",nodecl.}
proc dsProc(root,pid:cstring):cint {.importc:"ds_proc",nodecl.}
proc dsExe(dir:cint; data:pointer; cap:csize_t):cint {.importc:"ds_exe",nodecl.}
proc dsCgroup(root,path:cstring):cint {.importc:"ds_cgroup",nodecl.}
proc dsAsar(path:cstring):cint {.importc:"ds_asar",nodecl.}

proc reject(message="diagnostic boundary rejected") {.noreturn.} =
  raise newException(ValueError,message)
proc validSession(value:string):bool =
  if value.len!=24:return false
  for ch in value:
    if ch notin {'0'..'9','a'..'f'}:return false
  true
proc validLeaf(value:string):bool =
  if value.len notin 1..220 or value in [".",".."]:return false
  for ch in value:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','.'}:return false
  true
proc validLabel(value:string):bool =
  if value.len notin 1..1024 or validateUtf8(value) != -1:return false
  for ch in value:
    if ord(ch)<32 or ord(ch)==127:return false
  true
proc validUnit(value:string):bool =
  validLeaf(value) and value.len in 15..194 and value.startsWith("labwc-") and value.endsWith(".service") and value[6..^9].len>0
proc openRoot(account:DesktopAccount):cint =
  if getEnv("XDG_RUNTIME_DIR")!=account.runtime:reject()
  var root=dsRoot(account.runtime.cstring)
  if root<0:reject()
  defer:closeOwned(root)
  result=dsDir(root,"labwc-debug",1)
  if result<0:reject()
proc openSession(account:DesktopAccount; session:string):cint =
  if not validSession(session):reject()
  var root=openRoot(account)
  defer:closeOwned(root)
  result=dsDir(root,session.cstring,0)
  if result<0:reject()
proc names(dir:cint):seq[string] =
  var raw=newString(64*256)
  let n=dsNames(dir,addr raw[0],csize_t(raw.len))
  if n<0:reject("diagnostic directory exceeds bound")
  raw.setLen(int(n))
  if raw.len>0:result=raw[0..^2].split('\0')
  result.sort()
proc readFileBounded(dir:cint; name:string; limit=maxFile; privateFile=true; optional=false):string =
  if not validLeaf(name) or limit notin 1..maxFile:reject()
  result=newString(limit+1)
  let n=dsRead(dir,name.cstring,addr result[0],csize_t(result.len),cint(privateFile))
  if n == -2 and optional:return ""
  if n<0:reject("diagnostic input unavailable or unsafe")
  result.setLen(int(n))
proc publish(dir:cint; name,raw:string; compressed=false) =
  if not validLeaf(name) or raw.len>(if compressed:maxBundle else:maxFile):reject("diagnostic output exceeds bound")
  if dsPublish(dir,name.cstring,raw.cstring,csize_t(raw.len),(if compressed: 1.cint else: 0.cint))!=0:reject("diagnostic publication failed")
proc writeJson(dir:cint; name:string; data:JsonNode) = publish(dir,name,$data & "\n")
proc readJson(dir:cint; name:string; limit=maxFile):JsonNode =
  strictJson(readFileBounded(dir,name,limit),dataLimits)
proc safeText(raw:string; limit:int):string =
  # Preserve valid UTF-8 and replace malformed bytes without accepting an
  # invalid JSON string. Never print these bytes directly to a terminal.
  result=raw[0..<min(raw.len,limit)]
  if validateUtf8(result) != -1:
    for ch in result.mitems:
      if ord(ch)>=128:ch='?'
proc cleanEnv(account:DesktopAccount):seq[string] =
  let bus=runtimeSocket(account,"bus")
  let address=getEnv("DBUS_SESSION_BUS_ADDRESS")
  validateBusAddress(address,bus)
  let display=getEnv("WAYLAND_DISPLAY","wayland-0")
  discard runtimeSocket(account,display)
  result = @["HOME=" & account.home,"USER=" & account.name,"LOGNAME=" & account.name,
    "XDG_RUNTIME_DIR=" & account.runtime,"WAYLAND_DISPLAY=" & display,"DBUS_SESSION_BUS_ADDRESS=" & address,
    "PATH=" & applicationPath,"LANG=C.UTF-8","XDG_SESSION_TYPE=wayland","XDG_CURRENT_DESKTOP=labwc:wlroots"]
  let term=getEnv("TERM","xterm-256color")
  if validRuntimeName(term):result.add("TERM=" & term)

proc command(argv,env:seq[string]; cancel:cint; milliseconds=2000; limit=32768):JsonNode =
  var child=emptyChild();var pipe=[-1.cint,-1.cint];var nullFd = -1.cint
  var raw="";var status = -1;var truncated=false;var timedOut=false;var unavailable=false
  try:
    pipe=pipePair()
    nullFd=posix.open("/dev/null",O_RDWR or O_CLOEXEC)
    if nullFd<3:reject()
    var streams=[nullFd,pipe[1],pipe[1]]
    child=spawnOwned(argv,env,[],false,isolatedSession=true,stdio=addr streams)
    closeOwned(pipe[1])
    let deadline=deadlineAfter(milliseconds)
    while true:
      let bits=pollUntil([cancel,pipe[0]],deadline)
      if marked(bits,0):reject("diagnostic observer cancelled")
      if bits==0:timedOut=true;break
      if appendChunk(pipe[0],raw,min(8192,limit+1-raw.len))==0:break
      if raw.len>limit:truncated=true;break
    if not timedOut and not truncated:
      let bits=pollUntil([cancel,child.monitor],deadline)
      if marked(bits,0):reject("diagnostic observer cancelled")
      if bits==0:timedOut=true
      else:
        # The group may contain descendants; retire it before losing the
        # unreaped leader's identity. The fixed tools have no background work.
        if not signalOwnedGroup(child,SIGKILL):raise newException(CleanupError,"diagnostic group cleanup uncertain")
        status=reapChild(child)
  except CleanupError:raise
  except CatchableError:
    if cancel>=0 and pollUntil([cancel],0)!=0:raise
    unavailable=true
  finally:
    closeOwned(pipe[0]);closeOwned(pipe[1]);closeOwned(nullFd)
    if child.pid>1:
      if not signalOwnedGroup(child,SIGKILL):raise newException(CleanupError,"diagnostic group cleanup uncertain")
      if not retireChild(child):raise newException(CleanupError,"diagnostic child cleanup uncertain")
  result= %*{"argv":argv,"status":status,"truncated":truncated,"timed_out":timedOut,"output":safeText(raw,limit)}
  if unavailable:result["unavailable"]= %"child unavailable"
proc toplevelRecords(raw:string):JsonNode =
  result=newJArray()
  for line in raw.splitLines():
    let sep=line.find(": ")
    if sep>=0:result.add(%*{"app_id":safeText(line[0..<sep],256),"title":safeText(line[sep+2..^1],512)})
    if result.len>=128:break
proc toplevels(env:seq[string]; cancel:cint):JsonNode =
  result=command(@[usrBin & "wlrctl","toplevel","list"],env,cancel,limit=8192)
  result["records"]=if result["status"].getInt()==0:toplevelRecords(result["output"].getStr()) else:newJArray()
  result["time"]= %epochTime()
proc startTicks(raw:string):string =
  let p=raw.rfind(')')
  if p<0:reject()
  let fields=raw[p+1..^1].splitWhitespace()
  if fields.len<20:reject()
  result=fields[19]
  if result.len notin 1..20 or result.anyIt(it notin {'0'..'9'}):reject()
proc executable(dir:cint):string =
  result=newString(4096)
  let n=dsExe(dir,addr result[0],csize_t(result.len))
  if n<0:reject()
  result.setLen(int(n))
proc processEvidence(pid:int; cgroup:string):JsonNode =
  result= %*{"pid":pid,"unavailable":"identity unavailable"}
  if pid<=1:return
  var dir=dsProc(procRoot.cstring,($pid).cstring)
  if dir<0:return
  defer:closeOwned(dir)
  try:
    let before=startTicks(readFileBounded(dir,"stat",4096,false))
    let membership="0::" & cgroup
    if membership notin readFileBounded(dir,"cgroup",4096,false).splitLines():return
    let exe=executable(dir)
    var libs=initHashSet[string]()
    for line in readFileBounded(dir,"maps",262144,false).splitLines():
      let i=line.find('/')
      if i>=0 and ".so" in line[i..^1] and libs.len<128:libs.incl(safeText(extractFilename(line[i..^1]),256))
    if startTicks(readFileBounded(dir,"stat",4096,false))!=before or executable(dir)!=exe or
        membership notin readFileBounded(dir,"cgroup",4096,false).splitLines():return
    var current=dsProc(procRoot.cstring,($pid).cstring)
    if current<0:return
    defer:closeOwned(current)
    if startTicks(readFileBounded(current,"stat",4096,false))!=before:return
    var libraries:seq[string]
    for lib in libs:libraries.add(lib)
    libraries.sort()
    var toolkits,engines:seq[string]
    for (label,pattern) in [("GTK 3","libgtk-3"),("GTK 4","libgtk-4"),("Qt 5","libQt5"),("Qt 6","libQt6"),
      ("QtQuick","Quick"),("SDL","libSDL"),("OpenGL/EGL","libEGL"),("OpenGL","libGL"),("Vulkan loader","libvulkan"),("Mesa","libgallium")]:
      for lib in libraries:
        if pattern in lib:toolkits.add(label);break
    if dsAsar((parentDir(exe) & "/resources/app.asar").cstring)!=0:
      engines.add("Electron resources/app.asar beside runtime executable")
    result= %*{"pid":pid,"start_ticks":before,"executable":safeText(exe,4096),"mapped_libraries":libraries,
      "detected_toolkits":toolkits,"engine_evidence":engines}
  except CatchableError:discard
proc services(dir:cint; account:DesktopAccount; env:seq[string]; cancel:cint):seq[JsonNode] =
  for name in names(dir):
    if not name.startsWith("unit-") or not name.endsWith(".json"):continue
    if name.len<20:continue
    let unit=name[5..^6]
    if not validUnit(unit):continue
    let properties=command(@[usrBin & "systemctl","--user","--no-pager","show",unit,
      "--property=Id,MainPID,ControlGroup,ActiveState,SubState,Result,ExecMainCode,ExecMainStatus"],env,cancel,1000,8192)
    var processes=newJArray()
    for line in properties["output"].getStr().splitLines():
      if not line.startsWith("ControlGroup="):continue
      let cg=line[13..^1]
      if not cg.startsWith("/user.slice/user-" & $account.uid & ".slice/") or '\0' in cg or ".." in cg.split('/') or
        extractFilename(cg)!=unit:break
      var cfd=dsCgroup(cgroupRoot.cstring,cg[1..^1].cstring)
      if cfd<0:break
      try:
        for field in readFileBounded(cfd,"cgroup.procs",8192,false).splitWhitespace():
          if processes.len>=32:break
          try:
            let pid=parseInt(field)
            if $pid==field:processes.add(processEvidence(pid,cg))
          except ValueError:discard
      except CatchableError:discard
      finally:closeOwned(cfd)
      break
    result.add(%*{"unit":unit,"properties":properties,"processes":processes})
    if result.len>=8:break
proc captureRecords(dir:cint; name:string):seq[JsonNode] =
  let raw=readFileBounded(dir,name,256*1024)
  let endLine=raw.rfind('\n')
  if endLine<0:return
  for line in raw[0..<endLine].splitLines():
    if line.len>0:result.add(strictJson(line,dataLimits))
proc capturedOutput(dir:cint):tuple[events:JsonNode,text:string,captures:seq[(string,string)]] =
  result.events=newJArray()
  for name in names(dir):
    if not name.startsWith("capture-") or not name.endsWith(".jsonl"):continue
    if result.captures.len>=4:break
    var text=""
    try:
      for record in captureRecords(dir,name):
        if record.kind!=JObject:reject()
        if record{"event"}.getStr()=="output":
          let message=record{"message"}.getStr()
          text.add(message);text.add('\n')
        elif result.events.len<32:result.events.add(record)
      result.captures.add((name,text))
      if result.text.len<maxFile:result.text.add(text[0..<min(text.len,maxFile-result.text.len)])
    except CatchableError:
      if result.events.len<32:result.events.add(%*{"file":name,"unavailable":"capture-unreadable"})
proc protocolIds(text:string):seq[string] =
  var seen=initHashSet[string]()
  for line in text.splitLines():
    let start=line.find(".set_app_id(\"")
    if start<0:continue
    let first=start+13;let last=line.find("\")",first)
    if last>first and last-first<=256:seen.incl(line[first..<last])
    if seen.len>=64:break
  for item in seen:result.add(item)
  result.sort()
proc protocolNumber(raw:string):uint64 =
  let text=raw.strip()
  let hex=text.startsWith("0x")
  let body=if hex:text[2..^1] else:text
  if body.len notin 1..(if hex:8 else:10):reject()
  for c in body:
    let digit=case c
      of '0'..'9':ord(c)-ord('0')
      of 'a'..'f':ord(c)-ord('a')+10
      of 'A'..'F':ord(c)-ord('A')+10
      else: -1
    let base=if hex:16 else:10
    if digit<0 or digit>=base:reject()
    result=result*uint64(base)+uint64(digit)
    if result>0xffffffff'u64:reject()
proc objectId(raw,prefix:string):tuple[id:string,stop:int] =
  let at=raw.find(prefix)
  if at<0:return
  let first=at+prefix.len
  if first>=raw.len or raw[first] notin {'@','#'}:return
  var last=first+1
  while last<raw.len and raw[last] in {'0'..'9'}:inc last
  if last-first notin 2..11:return
  result=(raw[first+1..<last],last)
proc dmabufLayouts(text:string):JsonNode =
  var parameters=initTable[string,JsonNode]()
  var layouts=newJArray();var malformed=0;var ambiguous=0;var limited=text.len>maxFile
  for line in text[0..<min(text.len,maxFile)].splitLines():
    let created=objectId(line,".create_params(new id zwp_linux_buffer_params_v1")
    if created.id.len>0:
      if parameters.hasKey(created.id):parameters[created.id]=newJNull();inc ambiguous
      elif parameters.len<128:parameters[created.id]=newJArray()
      else:limited=true
      continue
    let obj=objectId(line,"zwp_linux_buffer_params_v1")
    if obj.id.len==0 or obj.stop>=line.len or line[obj.stop]!='.':continue
    let first=line.find('(',obj.stop);let last=line.find(')',first+1)
    if first<0 or last<=first or last-first>769:continue
    let op=line[obj.stop+1..<first]
    if op=="destroy":parameters.del(obj.id);continue
    if op notin ["add","create","create_immed"]:continue
    if not parameters.hasKey(obj.id):
      if parameters.len>=128:limited=true;continue
      parameters[obj.id]=newJArray()
    let planes=parameters[obj.id]
    if planes.kind==JNull:continue
    try:
      var fields=line[first+1..<last].split(',')
      if op=="add":
        if fields.len!=6 or planes.len>=4 or not fields[0].strip().startsWith("fd "):reject()
        let fd=protocolNumber(fields[0].strip()[3..^1]);let index=protocolNumber(fields[1])
        let offset=protocolNumber(fields[2]);let stride=protocolNumber(fields[3])
        let modifier=(protocolNumber(fields[4]) shl 32) or protocolNumber(fields[5])
        planes.add(%*{"index":index,"fd_number":fd,"offset":offset,"stride":stride,"modifier":"0x" & modifier.toHex(16).toLowerAscii()})
        continue
      var buffer=newJNull()
      if op=="create_immed":
        if fields.len!=5:reject()
        let id=objectId(fields[0].strip(),"new id wl_buffer")
        if id.id.len==0 or id.stop!=fields[0].strip().len:reject()
        buffer= %protocolNumber(id.id);fields.delete(0)
      if fields.len!=4:reject()
      let width=protocolNumber(fields[0]);let height=protocolNumber(fields[1]);let fourcc=protocolNumber(fields[2]);let flags=protocolNumber(fields[3])
      var code="";var ascii=true
      for i in 0..3:
        let c=int((fourcc shr (8*i)) and 255)
        if c notin 32..126:ascii=false
        else:code.add(chr(c))
      var indices:seq[int]
      for plane in planes:indices.add(plane["index"].getInt())
      indices.sort();var contiguous=true
      for i,value in indices:
        if value!=i:contiguous=false
      layouts.add(%*{"params_id":protocolNumber(obj.id),"buffer_id":buffer,"width":width,"height":height,
        "fourcc":"0x" & fourcc.toHex(8).toLowerAscii(),"fourcc_ascii":(if ascii: %code else:newJNull()),
        "flags":flags,"plane_count":planes.len,"planes":planes,"plane_indices_contiguous":contiguous})
      parameters.del(obj.id)
      if layouts.len>=64:limited=true;break
    except CatchableError:
      inc malformed;parameters[obj.id]=newJNull()
  %*{"schema":1,"layouts":layouts,"malformed_requests":malformed,"ambiguous_parameter_ids":ambiguous,"limited":limited,
    "evidence":"observed client protocol submissions; import success and failing-buffer attribution unverified",
    "fd_identity":"process-local numbers only; exporter/device identity is not inferred"}
proc octal(value,width:int):string =
  result=newString(width);result[^1]='\0';var n=value
  for i in countdown(width-2,0):result[i]=chr(ord('0')+(n and 7));n=n shr 3
  if n!=0:reject()
proc tarEntry(archive:var string; name,raw:string; kind:char) =
  if not validLeaf(name) or name.len>100:reject()
  var header=newString(512)
  template put(offset:int; value:string) =
    for i,c in value:header[offset+i]=c
  put(0,name);put(100,octal(0o600,8));put(108,octal(0,8));put(116,octal(0,8));put(124,octal(raw.len,12));put(136,octal(0,12))
  put(148,"        ");header[156]=kind;put(257,"ustar\0");put(263,"00")
  var checksum=0
  for c in header:checksum+=ord(c)
  put(148,octal(checksum,7) & " ")
  let padding=(512-raw.len mod 512) mod 512
  if archive.len+512+raw.len+padding+1024>maxBundle:reject("diagnostic archive exceeds bound")
  archive.add(header);archive.add(raw);archive.add(newString(padding))
proc tarMember(archive:var string; name,raw:string) =
  if not validLeaf(name):reject()
  if name.len<=100:
    tarEntry(archive,name,raw,'0')
  else:
    # POSIX pax path record for valid long systemd unit names.
    let body=" path=" & name & "\n"
    var size=body.len+1
    while size!=body.len+($size).len:size=body.len+($size).len
    tarEntry(archive,"PaxHeader",$size & body,'x')
    tarEntry(archive,"long-member",raw,'0')
proc buildBundle(dir:cint) =
  var archive="";var manifest=newJObject()
  for name in names(dir):
    if name.startsWith(".") or name=="bundle-manifest.json" or not (name.endsWith(".json") or name.endsWith(".jsonl") or name.endsWith(".txt")):continue
    let raw=readFileBounded(dir,name)
    tarMember(archive,name,raw)
    manifest[name]= %*{"bytes":raw.len,"sha256":sha256Hex(raw)}
  tarMember(archive,"bundle-manifest.json",$( %*{"schema":1,"maximum_uncompressed_bytes":maxBundle,"members":manifest}))
  archive.add(newString(1024));publish(dir,"diagnostic-bundle.tar.gz",archive,true)
proc launchUnit(session,kind:string; env:seq[string]; cancel:cint) =
  var argv = @[usrBin & "systemd-run","--user","--quiet","--collect","--no-block","--service-type=exec",
    "--expand-environment=no","--slice=app.slice","--unit=labwc-debug-" & kind & "-" & session,
    "--property=Requisite=labwc-session.target","--property=After=labwc-session.target","--property=PartOf=labwc-session.target",
    "--property=KillMode=control-group","--property=TimeoutStartSec=10s","--property=TimeoutStopSec=3s",
    "--property=RuntimeMaxSec=" & (if kind=="collector":"150s" else:"600s"),"--property=UMask=0077",
    "--property=StandardOutput=null","--property=StandardError=null"]
  for entry in env:argv.add("--setenv=" & entry)
  argv.add("--")
  if kind=="collector":argv.add([selfPath,"collect",session])
  else:argv.add(["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal","-e",selfPath,"view",session])
  let report=command(argv,env,cancel,5000)
  if report["status"].getInt()!=0:reject("diagnostic user unit not admitted")
proc start(account:DesktopAccount; session,profile,desktop,label:string; env:seq[string]; cancel:cint) =
  var root=openRoot(account)
  defer:closeOwned(root)
  var lock=dsLock(root,"admission.lock",1)
  if lock<0:reject()
  var dir = -1.cint
  try:
    var count=0
    for name in names(root):
      if validSession(name):inc count
    if count>=8:reject("eight diagnostic bundles retained")
    if dsMkdir(root,session.cstring)!=0:reject()
    dir=dsDir(root,session.cstring,0)
    if dir<0:reject()
  finally:closeOwned(lock)
  defer:closeOwned(dir)
  try:
    let request= %*{"schema":1,"session":session,"profile":profile,"desktop_id":desktop,"exec_label":label,
      "created_at":epochTime(),"expires_at":epochTime()+150.0,"collection_seconds":120,"platform":"Labwc/Wayland",
      "vulkan_policy":"managed OpenGL policy preserved; loader diagnostics do not enable Vulkan"}
    writeJson(dir,"request.json",request);writeJson(dir,"baseline.json",toplevels(env,cancel))
    publish(dir,"capture.lock","");publish(dir,"collector.lock","")
    writeJson(dir,"status.json",%*{"state":"starting","session":session})
    launchUnit(session,"collector",env,cancel)
  except CatchableError:
    writeJson(dir,"status.json",%*{"state":"failed","cause":"collector admission failed"});raise
  # The collector remains manager-owned and time-bounded if the viewer fails.
  launchUnit(session,"viewer",env,cancel)
proc collect(account:DesktopAccount; session:string; env:seq[string]; cancel:cint) =
  var dir=openSession(account,session)
  defer:closeOwned(dir)
  var lock=dsLock(dir,"collector.lock",0)
  if lock<0:reject()
  defer:closeOwned(lock)
  try:
    let request=readJson(dir,"request.json",4096);let baseline=readJson(dir,"baseline.json",32768)
    let now=epochTime()
    let expiresAt=request{"expires_at"}.getFloat()
    if request{"schema"}.getInt()!=1 or request{"session"}.getStr()!=session or request{"profile"}.getStr() notin profiles or
        expiresAt != expiresAt or expiresAt < now or expiresAt > now+300.0:reject()
    var snapshots=newJArray();var evidence=initOrderedTable[string,JsonNode]()
    var ids:seq[string];var status= %*{"state":"collecting","session":session}
    let deadline=deadlineAfter(120000)
    while remainingMillis(deadline)>0:
      if pollUntil([cancel],0)!=0:reject("diagnostic cancelled")
      let snapshot=toplevels(env,cancel)
      if snapshots.len<32:snapshots.add(snapshot)
      for service in services(dir,account,env,cancel):
        let unit=service["unit"].getStr()
        if not evidence.hasKey(unit) and evidence.len>=8:continue
        var known=initOrderedTable[string,JsonNode]()
        if evidence.hasKey(unit):
          for p in evidence[unit]["processes"]:known[$p{"pid"} & ":" & p{"start_ticks"}.getStr()]=p
        for p in service["processes"]:
          let key = $p{"pid"} & ":" & p{"start_ticks"}.getStr()
          if known.hasKey(key) or known.len<64:known[key]=p
        var merged=newJArray()
        for p in known.values:merged.add(p)
        service["processes"]=merged;evidence[unit]=service
      let captured=capturedOutput(dir);ids=protocolIds(captured.text)
      var newRecords=newJArray();var units:seq[string]
      for row in snapshot["records"]:
        var present=false
        for old in baseline["records"]:
          if old==row:present=true;break
        if not present:newRecords.add(row)
      for unit in evidence.keys:units.add(unit)
      status= %*{"state":"collecting","session":session,"seconds_remaining":remainingMillis(deadline) div 1000,
        "observed_app_ids":ids,"new_toplevels":newRecords,"services":units,"capture_events":captured.events,
        "output_tail":safeText(captured.text[max(0,captured.text.len-8192)..^1],8192)}
      writeJson(dir,"status.json",status)
      if readFileBounded(dir,"finish",32,optional=true)=="finish\n":break
      if pollUntil([cancel],min(deadline,deadlineAfter(4000)))!=0:reject("diagnostic cancelled")
    let captured=capturedOutput(dir)
    var layouts=newJArray();var processRows=newJArray();var toolkitRows=newJArray();var journals=newJArray()
    for (name,text) in captured.captures:
      let layout=dmabufLayouts(text);layout["capture"]= %name;layouts.add(layout)
    writeJson(dir,"dmabuf-layouts.json",%*{"captures":layouts,"scope":"opt-in selected application; captures are never merged across supervisors"})
    writeJson(dir,"identity.json",%*{"baseline":baseline,"snapshots":snapshots,"app_ids_from_selected_client_protocol_trace":ids,
      "correlation":"protocol set_app_id is direct client evidence; new toplevels are temporal candidates",
      "private_xwayland":"outer Cage identity only; private WM_CLASS is not exposed by the Wayland foreign-toplevel protocol"})
    for unit,service in evidence:
      processRows.add(service)
      for p in service["processes"]:toolkitRows.add(p)
      journals.add(command(@[usrBin & "journalctl","--user","--boot","--no-pager","--output=short-precise","--lines=100","--unit=" & unit],env,cancel,1000))
    writeJson(dir,"processes.json",processRows)
    writeJson(dir,"toolkits.json",%*{"basis":"same-UID processes in the recorded app service cgroup; loaded library names",
      "processes":toolkitRows,"requested_profile":request["profile"],"capture_events":captured.events})
    writeJson(dir,"service-journal.json",journals)
    writeJson(dir,"compositor-journal.json",command(@[usrBin & "journalctl","--user","--boot","--no-pager","--output=short-precise",
      "--lines=4000","--unit=labwc-compositor.service"],env,cancel,3000,256*1024))
    publish(dir,"README.txt","Labwc application diagnostic bundle\nCapture files contain bounded stdout/stderr from existing private output supervisors.\nNo full environments or argument lists are collected.\nMapped toolkit libraries are runtime evidence, not inferred identity.\nAn existing single-instance app may not adopt new debug variables.\nVulkan remains subject to managed OpenGL policy.\nPrivate Xwayland retains the admitted private-display boundary.\n")
    status["state"]= %"finalizing";status["archive"]= %(account.runtime & "/labwc-debug/" & session & "/diagnostic-bundle.tar.gz")
    status["output_capture"]= %(if captured.text.len>0:"available" else:"no output captured; app may be silent or activated an existing instance")
    writeJson(dir,"status.json",status);buildBundle(dir);status["state"]= %"complete";writeJson(dir,"status.json",status)
  except CatchableError:
    writeJson(dir,"status.json",%*{"state":"failed","cause":"bounded diagnostic collection failed"});raise
proc terminalSafe(raw:string):string =
  # Escape all non-ASCII bytes too, preventing C1 terminal controls and
  # bidi control sequences from application-controlled output.
  for c in raw:
    if ord(c)<32 or ord(c)>126:result.add("\\x" & ord(c).toHex(2))
    else:result.add(c)
proc view(account:DesktopAccount; session:string; cancel:cint) =
  var dir=openSession(account,session)
  defer:closeOwned(dir)
  stdout.writeLine("Labwc diagnostics: " & session & "\nCollecting for up to 120 seconds. Press Enter to finish the bundle.")
  var last="";var input=0.cint
  let deadline=deadlineAfter(180000)
  while remainingMillis(deadline)>0:
    let raw=readFileBounded(dir,"status.json")
    let status=strictJson(raw,dataLimits)
    if raw!=last:stdout.writeLine(terminalSafe(raw));stdout.flushFile();last=raw
    if status{"state"}.getStr() in ["complete","failed"]:break
    let bits=pollUntil([cancel,input],min(deadline,deadlineAfter(1000)))
    if marked(bits,0):return
    if marked(bits,1):
      var buffer:array[256,char]
      let n=readInto(input,buffer)
      if n==0:input= -1
      else:
        publish(dir,"finish","finish\n");input= -1
  if isatty(0)!=0:
    stdout.writeLine("Press Enter to close diagnostics.");stdout.flushFile()
    discard pollUntil([cancel,0.cint],deadlineAfter(180000))
proc selfTest():bool =
  if not validSession("0123456789abcdef01234567") or validSession("../other") or validLeaf("../request.json"):return false
  if toplevelRecords("org.example.Editor: Title: More")[0]["title"].getStr()!="Title: More":return false
  if protocolIds("xdg_toplevel@3.set_app_id(\"org.example.Editor\")") != @["org.example.Editor"]:return false
  let layout=dmabufLayouts("zwp_linux_buffer_params_v1@12.add(fd 5, 0, 0, 7680, 0, 0)\nzwp_linux_buffer_params_v1@12.create_immed(new id wl_buffer@13, 1920, 1080, 0x34325258, 0)")
  if layout["layouts"].len!=1 or layout["layouts"][0]["fourcc_ascii"].getStr()!="XR24":return false
  var archive="";tarMember(archive,"fixture.json","{}")
  archive.len==1024 and archive[156]=='0' and sha256Hex("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
try:
  let args=commandLineParams()
  if args == @["--installer-self-test"]:quit(if selfTest():0 else:1)
  if args.len<2 or not validSession(args[1]):reject()
  let account=discoverDesktopAccount();assertSessionOpen(account)
  var cancel=cancellationFd()
  if cancel<3:reject()
  try:
    let env=cleanEnv(account)
    if args[0]=="start" and args.len==5 and args[2] in profiles and validLabel(args[3]) and validLabel(args[4]):
      start(account,args[1],args[2],args[3],args[4],env,cancel)
    elif args == @["collect",args[1]]:collect(account,args[1],env,cancel)
    elif args == @["view",args[1]]:view(account,args[1],cancel)
    else:reject()
  finally:closeOwned(cancel)
except CatchableError:
  stderr.writeLine("labwc diagnostics: admission or collection failed")
  quit(1)
