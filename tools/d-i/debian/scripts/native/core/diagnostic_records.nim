## Advisory, opt-in launch diagnostics. No process, manager, application
## selection or resource authority. The ordinary launch path does not open
## anything when the diagnostic context is absent.
import std/[json, os, posix, strutils, tables, times]
from std/unicode import validateUtf8
import native_gpu_selection

const
  profileNames = ["gtk","qt","electron","wayland-graphics","full","xwayland"]
  contextNames = ["LABWC_DEBUG_PROFILE","LABWC_DEBUG_SESSION","LABWC_DEBUG_DESKTOP_ID",
                  "LABWC_DEBUG_EXECUTABLE"]
  recordedNames = ["LABWC_DEBUG_PROFILE","LABWC_DEBUG_SESSION","LABWC_DEBUG_DESKTOP_ID",
    "LABWC_DEBUG_EXECUTABLE","GTK_DEBUG","G_MESSAGES_DEBUG","GDK_DEBUG","GSK_DEBUG",
    "QT_DEBUG_PLUGINS","QT_LOGGING_RULES","QML_IMPORT_TRACE","QSG_INFO",
    "ELECTRON_ENABLE_LOGGING","ELECTRON_ENABLE_STACK_DUMPING","WAYLAND_DEBUG",
    "LIBGL_DEBUG","MESA_DEBUG","EGL_LOG_LEVEL","__NV_GBM_TRACE_ENABLED","VK_LOADER_DEBUG",
    "GDK_BACKEND","QT_QPA_PLATFORM","GSK_RENDERER","GDK_DISABLE","ANGLE_DEFAULT_PLATFORM",
    "QSG_RHI_BACKEND","QT_OPENGL","SDL_VIDEODRIVER","SDL_VIDEO_DRIVER","WGPU_BACKEND",
    "DRI_PRIME","GBM_BACKEND","LIBVA_DRIVER_NAME","NVD_BACKEND","NVD_DRM_DEVICE",
    "MOZ_DRM_DEVICE","__NV_PRIME_RENDER_OFFLOAD","__GLX_VENDOR_LIBRARY_NAME",
    "__EGL_VENDOR_LIBRARY_FILENAMES","__EGL_VENDOR_LIBRARY_DIRS","LIBGL_ALWAYS_SOFTWARE"]
  requestLimit=4096
  recordLimit=65536
  minPolicyBytes=65536'u32
  maxPolicyBytes=8388608'u32

type DiagnosticPolicy* = object
  enabled*: bool
  recordEnvironment*, recordGpu*, recordLifecycle*: bool
  maxBytes*: uint32
  retentionCount*: int
  label*: string

{.emit: """
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <string.h>
#include <sys/file.h>
#include <sys/stat.h>
#include <unistd.h>

static int diagnostic_directory(int parent,const char *name) {
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return -1;
    struct stat s;
    if(fstat(fd,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=getuid()||(s.st_mode&07777)!=0700) {
        close(fd);return -1;
    }
    return fd;
}
static int diagnostic_regular(int fd) {
    struct stat s;
    return fd>=0&&!fstat(fd,&s)&&S_ISREG(s.st_mode)&&s.st_uid==getuid()&&
           s.st_nlink==1&&(s.st_mode&07777)==0600;
}
static int diagnostic_open(const char *runtime,const char *session,int pair[2],
                           char *buffer,size_t cap) {
    int root=-1,debug=-1,dir=-1,lock=-1,request=-1,result=-1;
    if(strlen(session)!=24||strspn(session,"0123456789abcdef")!=24)return -1;
    root=diagnostic_directory(AT_FDCWD,runtime);
    if(root<0)goto done;
    debug=diagnostic_directory(root,"labwc-debug");
    if(debug<0)goto done;
    dir=diagnostic_directory(debug,session);
    if(dir<0)goto done;
    lock=openat(dir,"capture.lock",O_RDWR|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if(!diagnostic_regular(lock)||flock(lock,LOCK_EX|LOCK_NB))goto done;
    request=openat(dir,"request.json",O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if(!diagnostic_regular(request))goto done;
    size_t used=0;
    while(used<cap) {
        ssize_t got=read(request,buffer+used,cap-used);
        if(got<0&&errno==EINTR)continue;
        if(got<0)goto done;
        if(!got)break;
        used+=(size_t)got;
    }
    if(!used||used>=cap)goto done;
    pair[0]=dir;pair[1]=lock;dir=lock=-1;
    result=(int)used;
done:
    if(request>=0)close(request);
    if(lock>=0)close(lock);
    if(dir>=0)close(dir);
    if(debug>=0)close(debug);
    if(root>=0)close(root);
    return result;
}
static int diagnostic_write(int dir,const char *name,const char *data,size_t size) {
    if(strlen(name)>220||strspn(name,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")!=strlen(name)||
       !size||size>65536)return -1;
    int copy=fcntl(dir,F_DUPFD_CLOEXEC,3);
    if(copy<0)return -1;
    DIR *entries=fdopendir(copy);
    if(!entries){close(copy);return -1;}
    /* Reset the shared directory offset before each bounded scan. */
    rewinddir(entries);
    unsigned count=0;
    errno=0;
    while(count<40) {
        struct dirent *entry=readdir(entries);
        if(!entry)break;
        if(strcmp(entry->d_name,".")&&strcmp(entry->d_name,".."))++count;
    }
    int error=errno;
    closedir(entries);
    if(error||count>=40)return -1;
    int fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return -1;
    int result=0;
    size_t used=0;
    while(used<size) {
        ssize_t got=write(fd,data+used,size-used);
        if(got<0&&errno==EINTR)continue;
        if(got<=0){result=-1;break;}
        used+=(size_t)got;
    }
    if(close(fd))result=-1;
    /* Never overwrite an existing diagnostic file. A partial write is
       advisory; the collector already tolerates missing/invalid records. */
    return result;
}
static int diagnostic_ensure_dir(int parent,const char *name) {
    int fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0&&errno==ENOENT) {
        if(mkdirat(parent,name,0700)&&errno!=EEXIST)return -1;
        fd=openat(parent,name,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    }
    if(fd<0)return -1;
    struct stat s;
    if(fstat(fd,&s)||!S_ISDIR(s.st_mode)||s.st_uid!=getuid()||(s.st_mode&07777)!=0700) {
        close(fd);return -1;
    }
    return fd;
}
static int diagnostic_policy_write(const char *runtime,const char *label,
                                   const char *name,const char *data,size_t size,
                                   unsigned retention,size_t max_bytes) {
    if(!label||!label[0]||strlen(label)>128||
       strspn(label,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")!=strlen(label)||
       !name||!name[0]||strlen(name)>220||
       strspn(name,"abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ0123456789._-")!=strlen(name)||
       !size||size>max_bytes||max_bytes>8388608U||retention==0||retention>10)return -1;
    int root=-1,debug=-1,policy=-1,dir=-1,fd=-1,result=-1;
    root=diagnostic_directory(AT_FDCWD,runtime);
    if(root<0)goto done;
    debug=diagnostic_ensure_dir(root,"labwc-debug");
    if(debug<0)goto done;
    policy=diagnostic_ensure_dir(debug,"policy");
    if(policy<0)goto done;
    dir=diagnostic_ensure_dir(policy,label);
    if(dir<0)goto done;
    /* Bounded retention pruning: keep at most retention-1 newest regular files. */
    typedef struct { char name[224]; time_t mtime; off_t size; } DiagEntry;
    DiagEntry items[64];
    unsigned count=0;
    int copy=fcntl(dir,F_DUPFD_CLOEXEC,3);
    if(copy<0)goto done;
    DIR *entries=fdopendir(copy);
    if(!entries){close(copy);goto done;}
    rewinddir(entries);
    while(count<64) {
        struct dirent *entry=readdir(entries);
        if(!entry)break;
        if(!strcmp(entry->d_name,".")||!strcmp(entry->d_name,".."))continue;
        size_t nlen=strlen(entry->d_name);
        if(!nlen||nlen>=sizeof(items[0].name))continue;
        struct stat st;
        if(fstatat(dir,entry->d_name,&st,AT_SYMLINK_NOFOLLOW)||!S_ISREG(st.st_mode)||
           st.st_uid!=getuid())continue;
        memcpy(items[count].name,entry->d_name,nlen+1);
        items[count].mtime=st.st_mtime;
        items[count].size=st.st_size;
        ++count;
    }
    closedir(entries);
    /* Insertion sort oldest first by mtime, tie-breaking lexicographically. */
    for(unsigned i=1;i<count;++i) {
        DiagEntry cur=items[i];
        unsigned j=i;
        while(j>0&&(items[j-1].mtime>cur.mtime||
              (items[j-1].mtime==cur.mtime&&strcmp(items[j-1].name,cur.name)>0))) {
            items[j]=items[j-1];--j;
        }
        items[j]=cur;
    }
    size_t total=size;
    for(unsigned i=0;i<count;++i)total+=(size_t)items[i].size;
    unsigned keep_slots=retention>0?retention-1:0;
    unsigned removed=0;
    while(removed<count&&((count-removed)>keep_slots||total>max_bytes)) {
        unlinkat(dir,items[removed].name,0);
        if(total>=(size_t)items[removed].size)total-=(size_t)items[removed].size;
        ++removed;
    }
    fd=openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)goto done;
    size_t used=0;
    result=0;
    while(used<size) {
        ssize_t got=write(fd,data+used,size-used);
        if(got<0&&errno==EINTR)continue;
        if(got<=0){result=-1;break;}
        used+=(size_t)got;
    }
    if(close(fd))result=-1;
    fd=-1;
done:
    if(fd>=0)close(fd);
    if(dir>=0)close(dir);
    if(policy>=0)close(policy);
    if(debug>=0)close(debug);
    if(root>=0)close(root);
    return result;
}
""".}
proc openRaw(runtime,session:cstring; pair:ptr cint; output:pointer; cap:csize_t):cint
  {.importc:"diagnostic_open",nodecl.}
proc writeRaw(directory:cint; name,data:cstring; size:csize_t):cint
  {.importc:"diagnostic_write",nodecl.}
proc policyWriteRaw(runtime,label,name,data:cstring; size:csize_t;
                    retention:cuint; maxBytes:csize_t):cint
  {.importc:"diagnostic_policy_write",nodecl.}

proc validText(value:string; maximum:int):bool =
  if value.len notin 1..maximum or validateUtf8(value) != -1:return false
  for ch in value:
    if ord(ch)<32 or ord(ch)==127:return false
  true

proc diagnosticSession*(fields:Table[string,string]):string =
  if fields.getOrDefault(contextNames[0]) notin profileNames:return ""
  result=fields.getOrDefault(contextNames[1])
  if result.len!=24:return ""
  for ch in result:
    if ch notin {'0'..'9','a'..'f'}:return ""
  for name in contextNames[2..3]:
    if not validText(fields.getOrDefault(name),1024):return ""

proc validRequest(raw,session:string; now:float):bool =
  result = false
  try:
    if raw.len notin 1..requestLimit or validateUtf8(raw) != -1:return false
    let node=parseJson(raw)
    if node.kind!=JObject or not node.hasKey("session") or not node.hasKey("expires_at") or
        node["session"].kind!=JString or node["session"].getStr()!=session:return false
    let expiry=node["expires_at"]
    var endTime = 0.0
    case expiry.kind
    of JInt: endTime = float(expiry.getBiggestInt())
    of JFloat: endTime = expiry.getFloat()
    else: return false
    result = endTime>now and endTime<=now+180.0
  except CatchableError:
    return false

proc publishDiagnostic*(runtime:string; fields:Table[string,string]; name:string; record:JsonNode) =
  ## Caller chooses only a fixed record kind. Failure never changes whether
  ## the application launches. No arbitrary environment snapshot is written.
  let session=diagnosticSession(fields)
  if session.len==0:return
  var pair=[-1.cint,-1.cint]
  try:
    var raw=newString(requestLimit+1)
    let size=openRaw(runtime.cstring,session.cstring,addr pair[0],addr raw[0],csize_t(raw.len))
    if size<=0 or size>cint(requestLimit):return
    raw.setLen(int(size))
    let now=getTime().toUnixFloat()
    if not validRequest(raw,session,now):return
    record["created_at"] = %now
    let data = $record
    if data.len<=recordLimit:
      discard writeRaw(pair[0],name.cstring,data.cstring,csize_t(data.len))
  except CatchableError:discard
  finally:
    for fd in pair:
      if fd>=0:discard posix.close(fd)

proc validLabel(value:string):bool =
  if value.len notin 1..128:return false
  for ch in value:
    if ch notin {'a'..'z','A'..'Z','0'..'9','.','_','-'}:return false
  true

proc publishPolicyRecord(runtime, name: string; record: JsonNode; policy: DiagnosticPolicy) =
  if not policy.enabled or not validLabel(policy.label): return
  let retention = if policy.retentionCount in 1..10: policy.retentionCount else: 3
  let maxBytes = if policy.maxBytes in minPolicyBytes..maxPolicyBytes: policy.maxBytes else: 1048576'u32
  try:
    record["created_at"] = %getTime().toUnixFloat()
    let data = $record
    if data.len > 0 and uint32(data.len) <= maxBytes:
      discard policyWriteRaw(runtime.cstring, policy.label.cstring, name.cstring,
        data.cstring, csize_t(data.len), cuint(retention), csize_t(maxBytes))
  except CatchableError: discard

proc recordServiceUnit*(runtime,unit,application:string; fields:Table[string,string];
                        policy = DiagnosticPolicy()) =
  if not validText(application,4096):return
  let record = %*{"unit":unit,"executable":application}
  if diagnosticSession(fields).len>0:
    publishDiagnostic(runtime,fields,"unit-" & unit & ".json",record)
  if policy.enabled and policy.recordLifecycle:
    publishPolicyRecord(runtime,"unit-" & unit & ".json",record,policy)

proc diagnosticGpuNodes(inventory:seq[GpuNode]; devRoot:string):JsonNode =
  result=newJArray()
  for node in inventory:
    let numbers=gpuDeviceNumbers(node.name)
    result.add(%*{"path":devRoot / node.name,"major":numbers.major,"minor":numbers.minor})

proc recordGpuSelection*(runtime:string; fields:Table[string,string]; selection:GpuSelection;
                         devRoot:string; policy = DiagnosticPolicy()) =
  if not selection.available:return
  let record = %*{"vendor":selection.vendor,"pci":selection.pci,"render_node":devRoot / selection.node,
      "render_access":diagnosticGpuNodes(selection.bindings,devRoot),
      "metadata_only":diagnosticGpuNodes(selection.discovery,devRoot)}
  if diagnosticSession(fields).len>0:
    publishDiagnostic(runtime,fields,"gpu-" & $getCurrentProcessId() & ".json",record)
  if policy.enabled and policy.recordGpu:
    publishPolicyRecord(runtime,"gpu-" & $getCurrentProcessId() & ".json",record,policy)

proc recordFinalEnvironment*(runtime:string; fields:Table[string,string];
                             policy = DiagnosticPolicy()) =
  let hasSession = diagnosticSession(fields).len>0
  let hasPolicy = policy.enabled and policy.recordEnvironment
  if not hasSession and not hasPolicy:return
  var values=newJObject()
  for fixedIndex in 0..<recordedNames.len:
    let name = recordedNames[fixedIndex]
    if fields.hasKey(name) and validText(fields[name],4096):
      values[name] = %fields[name]
  let record = %*{"pid":getCurrentProcessId(),"phase":"final",
      "evidence":"launch environment, not initialized GL identity","values":values}
  if hasSession:
    publishDiagnostic(runtime,fields,"environment-final-" & $getCurrentProcessId() & ".json",record)
  if hasPolicy:
    publishPolicyRecord(runtime,"environment-final-" & $getCurrentProcessId() & ".json",record,policy)

proc diagnosticsSelfTest*():bool =
  var fields={"LABWC_DEBUG_PROFILE":"full","LABWC_DEBUG_SESSION":repeat('a',24),
    "LABWC_DEBUG_DESKTOP_ID":"fixture.desktop","LABWC_DEBUG_EXECUTABLE":"fixture"}.toTable
  if diagnosticSession(fields)!=repeat('a',24):return false
  let session=diagnosticSession(fields)
  if not validRequest("{\"session\":\"" & session & "\",\"expires_at\":1050.5}",session,1000):return false
  for raw in ["{}","{\"session\":\"foreign\",\"expires_at\":1050}",
      "{\"session\":\"" & session & "\",\"expires_at\":1181}",
      "{\"session\":\"" & session & "\",\"expires_at\":1000}",
      "{\"session\":\"" & session & "\",\"expires_at\":\"1050\"}"]:
    if validRequest(raw,session,1000):return false
  fields["LABWC_DEBUG_SESSION"]="../" & repeat('a',21)
  diagnosticSession(fields).len==0
