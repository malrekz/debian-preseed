## Native lifecycle owner for the fixed Tomat break service.
## The separate GTK4 renderer has no layout, media or application authority.
## All durable mutations are journaled before dispatch; ExecStopPost recovers
## the exact recorded generation after the renderer and owner have exited.
import std/[os, posix, strutils, json, monotimes]
from std/unicode import validateUtf8, runes
import child_runner, native_serialization

const
  unit = "labwc-tomat-break-overlay.service"
  compositorUnit = "labwc-compositor.service"
  systemctl = "__INSTALLER_PATH_DIR_USR__/bin/systemctl"
  dispatch = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-dispatch"
  hook = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-hook"
  surface = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-surface"
  appsLeaf = "break-apps.json"
  markerLeaf = "break-overlay.active"
  mediaLeaf = "break-media.json"
  layoutBegin = "<!-- LABWC_TOMAT_LAYOUT_BEGIN -->"
  layoutEnd = "<!-- LABWC_TOMAT_LAYOUT_END -->"
  maxState = 16384
  maxConfig = 65536

# Filesystem metadata and atomic publication use a narrow, fixed ABI. State
# directories remain pinned across reads, mutation and recovery.
{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <linux/openat2.h>
#include <poll.h>
#include <signal.h>
#include <stdint.h>
#include <string.h>
#include <sys/random.h>
#include <sys/signalfd.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int to_directory(int fd,int private_dir) {
    struct stat s;
    return fd>=0 && !fstat(fd,&s) && S_ISDIR(s.st_mode) &&
           s.st_uid==getuid() && !(s.st_mode&022) &&
           (!private_dir || (s.st_mode&07777)==0700);
}
static int to_open(const char *path) {
    struct open_how how={.flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC,
                         .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    int fd=(int)syscall(SYS_openat2,AT_FDCWD,path,&how,sizeof how);
    if (!to_directory(fd,0)) { if(fd>=0) close(fd); return -1; }
    return fd;
}
static int to_at(int dir,const char *leaf,int private_dir) {
    int fd=openat(dir,leaf,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (!to_directory(fd,private_dir)) { if(fd>=0) close(fd); return -1; }
    return fd;
}
static int to_socket(int dir,const char *leaf) {
    struct stat s;
    return !fstatat(dir,leaf,&s,AT_SYMLINK_NOFOLLOW) && S_ISSOCK(s.st_mode) &&
           s.st_uid==getuid() && s.st_nlink==1;
}
static int to_exists(int dir,const char *leaf) {
    struct stat s;
    if (!fstatat(dir,leaf,&s,AT_SYMLINK_NOFOLLOW)) return 1;
    return errno==ENOENT ? 0 : -1;
}
static void to_identity(const struct stat *s,uint64_t id[10]) {
    id[0]=s->st_dev; id[1]=s->st_ino; id[2]=s->st_size;
    id[3]=s->st_mode; id[4]=s->st_uid; id[5]=s->st_nlink;
    id[6]=s->st_mtim.tv_sec; id[7]=s->st_mtim.tv_nsec;
    id[8]=s->st_ctim.tv_sec; id[9]=s->st_ctim.tv_nsec;
}
static int to_same(const struct stat *s,const uint64_t id[10]) {
    uint64_t current[10];
    to_identity(s,current);
    return !memcmp(current,id,sizeof current);
}
static int to_read(int dir,const char *leaf,char *buf,size_t cap,
                   int private_file,void *snapshot) {
    uint64_t id[10];
    int fd=openat(dir,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0) return errno==ENOENT ? -2 : -1;
    struct stat s;
    int result=-1;
    size_t off=0;
    if(fstat(fd,&s) || !S_ISREG(s.st_mode) || s.st_uid!=getuid() ||
       s.st_nlink!=1 || (s.st_mode&07022) ||
       (private_file && (s.st_mode&07777)!=0600) ||
       s.st_size<=0 || (uint64_t)s.st_size>cap) goto done;
    to_identity(&s,id);
    while(off<(size_t)s.st_size) {
        size_t remaining=(size_t)id[2]-off;
        ssize_t n=read(fd,buf+off,remaining);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) goto done;
        off+=(size_t)n;
    }
    if(fstat(fd,&s) || !to_same(&s,id) ||
       fstatat(dir,leaf,&s,AT_SYMLINK_NOFOLLOW) || !to_same(&s,id)) goto done;
    memcpy(snapshot,id,sizeof id);
    result=(int)off;
done:
    close(fd);
    return result;
}
static int to_temporary(char name[96],const char *prefix) {
    size_t len=strlen(prefix),off=0;
    unsigned char raw[16];
    static const char digits[]="0123456789abcdef";
    if(len>63 || strchr(prefix,'/')) return -1;
    while(off<sizeof raw) {
        ssize_t n=getrandom(raw+off,sizeof raw-off,0);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) return -1;
        off+=(size_t)n;
    }
    memcpy(name,prefix,len);
    for(size_t i=0;i<sizeof raw;i++) {
        name[len+i*2]=digits[raw[i]>>4];
        name[len+i*2+1]=digits[raw[i]&15];
    }
    name[len+sizeof raw*2]=0;
    return 0;
}
static int to_publish(int dir,const char *leaf,const char *prefix,
                      const char *data,size_t size,const void *snapshot) {
    uint64_t id[10];
    const uint64_t *original=NULL;
    if(snapshot) { memcpy(id,snapshot,sizeof id); original=id; }
    char temp[96];
    if(!size || !to_directory(dir,0) || to_temporary(temp,prefix)) return -1;
    int fd=openat(dir,temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0) return -1;
    int result=-1;
    size_t off=0;
    if(original && fchmod(fd,(mode_t)(original[3]&0777))) goto done;
    while(off<size) {
        ssize_t n=write(fd,data+off,size-off);
        if(n<0 && errno==EINTR) continue;
        if(n<=0) goto done;
        off+=(size_t)n;
    }
    if(fsync(fd)) goto done;
    if(original) {
        struct stat s;
        if(fstatat(dir,leaf,&s,AT_SYMLINK_NOFOLLOW) || !to_same(&s,original) ||
           syscall(SYS_renameat2,dir,temp,dir,leaf,0)) goto done;
    } else if(syscall(SYS_renameat2,dir,temp,dir,leaf,RENAME_NOREPLACE)) goto done;
    if(!fsync(dir)) result=0;
done:
    close(fd);
    unlinkat(dir,temp,0);
    return result;
}
static int to_remove(int dir,const char *leaf,const void *snapshot) {
    uint64_t id[10];
    memcpy(id,snapshot,sizeof id);
    struct stat s;
    if(fstatat(dir,leaf,&s,AT_SYMLINK_NOFOLLOW) || !to_same(&s,id)) return -1;
    return unlinkat(dir,leaf,0) || fsync(dir) ? -1 : 0;
}
static int to_cgroup(const char *path,const char *expected) {
    char buf[512];
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0) return 0;
    size_t off=0;
    while(off<sizeof buf) {
        ssize_t n=read(fd,buf+off,sizeof buf-off);
        if(n<0 && errno==EINTR) continue;
        if(n<0) { close(fd); return 0; }
        if(!n) break;
        off+=(size_t)n;
    }
    close(fd);
    return off==strlen(expected) && !memcmp(buf,expected,off);
}
static int to_cancel_fd(void) {
    struct sigaction action={.sa_handler=SIG_DFL};
    sigset_t mask;
    if(sigemptyset(&action.sa_mask) || sigaction(SIGCHLD,&action,NULL) ||
       sigemptyset(&mask) || sigaddset(&mask,SIGHUP) ||
       sigaddset(&mask,SIGINT) || sigaddset(&mask,SIGTERM) ||
       sigprocmask(SIG_BLOCK,&mask,NULL)) return -1;
    /* Inherited ignored control signals must not defeat cancellation. */
    if(sigaction(SIGHUP,&action,NULL) || sigaction(SIGINT,&action,NULL) ||
       sigaction(SIGTERM,&action,NULL)) return -1;
    return signalfd(-1,&mask,SFD_CLOEXEC|SFD_NONBLOCK);
}
static int to_cancelled(int fd) {
    if(fd<0) return 0;
    struct pollfd p={fd,POLLIN,0};
    int rc;
    do { rc=poll(&p,1,0); } while(rc<0 && errno==EINTR);
    return rc!=0;
}
""".}

type
  Identity = array[10,uint64]
  Snapshot = object
    data:string
    id:Identity
    present:bool
  AppEntry = object
    id,unitName,window:string
  Journal = object
    nonce,invocation:string
    apps:seq[AppEntry]
    hasLayout:bool
    before,after:string
  Context = object
    runtime,state,cancelFd:cint
    home,display,invocation:string
    environment,dispatchEnvironment:seq[string]
  BreakPlan = object
    kind,nonce,title:string
    seconds,flags:int
    deadline:int64
    apps:seq[string]

proc openHome(path:cstring):cint {.importc:"to_open",nodecl.}
proc directoryAt(dir:cint; leaf:cstring; privateDir:cint):cint {.importc:"to_at",nodecl.}
proc isSocket(dir:cint; leaf:cstring):cint {.importc:"to_socket",nodecl.}
proc existsAt(dir:cint; leaf:cstring):cint {.importc:"to_exists",nodecl.}
proc readRaw(dir:cint; leaf:cstring; buf:pointer; cap:csize_t; privateFile:cint;
             id:pointer):cint {.importc:"to_read",nodecl.}
proc publishRaw(dir:cint; leaf,prefix:cstring; data:pointer; size:csize_t;
                original:pointer):cint {.importc:"to_publish",nodecl.}
proc removeRaw(dir:cint; leaf:cstring; id:pointer):cint {.importc:"to_remove",nodecl.}
proc cgroupRaw(path,expected:cstring):cint {.importc:"to_cgroup",nodecl.}
proc cancellationFd():cint {.importc:"to_cancel_fd",nodecl.}
proc cancelledRaw(fd:cint):cint {.importc:"to_cancelled",nodecl.}

proc invalid(message:string) {.noreturn.} = raise newException(ValueError,message)
proc require(ok:bool; message:string) =
  if not ok: invalid(message)
proc closeFd(fd:var cint) =
  if fd>=0:
    discard posix.close(fd)
    fd= -1
proc nowUs():int64 = getMonoTime().ticks div 1000
proc nowMs():int64 = nowUs() div 1000
proc validNonce(value:string):bool =
  value.len==32 and value.allCharsInSet({'0'..'9','a'..'f'})
proc appId(value:string):bool =
  value.len in 1..64 and value[0] in {'a'..'z'} and value.allCharsInSet({'a'..'z','0'..'9','-'})
proc windowId(value:string):bool =
  value.len in 1..128 and value.allCharsInSet({'a'..'z','A'..'Z','0'..'9','.','_','-'})
proc validDisplay(value:string):bool =
  value.len in 9..64 and value.startsWith("wayland-") and value[8..^1].allCharsInSet({'0'..'9'})
proc decimal(value:string; maximum:int):bool =
  value.len in 1..maximum and value.allCharsInSet({'0'..'9'})
proc validText(value:string; maximum:int):bool =
  if value.len notin 1..maximum or validateUtf8(value) != -1: return false
  for r in value.runes:
    if int(r)<32 or int(r) in 127..159: return false
  true
proc cancelled(ctx:Context):bool = cancelledRaw(ctx.cancelFd)!=0
proc active(ctx:Context; plan:BreakPlan):bool = not ctx.cancelled() and nowUs()<plan.deadline

proc closeContext(ctx:var Context) =
  ctx.state.closeFd()
  ctx.runtime.closeFd()
  ctx.cancelFd.closeFd()

proc context(recovery:bool):Context =
  result=Context(runtime: -1,state: -1,cancelFd: -1)
  let uid=getuid()
  let invocation=getEnv("INVOCATION_ID")
  let expected="0::/user.slice/user-" & $uid & ".slice/user@" & $uid & ".service/app.slice/" & unit & "\n"
  require(uid!=0 and geteuid()==uid and validNonce(invocation) and
    cgroupRaw("__INSTALLER_PATH_DIR_PROC__/self/cgroup",expected.cstring)==1,
    "overlay service context is unavailable")
  let account=getpwuid(uid)
  require(account!=nil and account.pw_name!=nil and account.pw_dir!=nil,"invalid desktop account")
  let home= $account.pw_dir
  let user= $account.pw_name
  let runtime="__INSTALLER_PATH_DIR_RUN_USER__/" & $uid
  require(home.len>0 and home[0]=='/' and user.len>0 and getEnv("HOME")==home and
    getEnv("XDG_RUNTIME_DIR")==runtime,"invalid overlay account environment")
  let display=getEnv("WAYLAND_DISPLAY")
  require(recovery or (validDisplay(display) and getEnv("GDK_BACKEND")=="wayland" and
    getEnv("XDG_SESSION_TYPE")=="wayland"),"invalid overlay display environment")
  try:
    result.runtime=openHome(runtime.cstring)
    require(result.runtime>=0,"invalid runtime directory")
    var privateRuntime=directoryAt(result.runtime,".",1)
    require(privateRuntime>=0,"runtime directory must be private")
    privateRuntime.closeFd()
    require(isSocket(result.runtime,"bus")==1,"invalid desktop bus")
    result.state=directoryAt(result.runtime,"labwc-tomat",1)
    require(result.state>=0,"invalid Tomat state directory")
    if not recovery:
      require(isSocket(result.runtime,display.cstring)==1,"invalid Wayland socket")
    result.cancelFd=cancellationFd()
    require(result.cancelFd>=0,"cannot own cancellation events")
    result.home=home
    result.display=if validDisplay(display):display else:""
    result.invocation=invocation
    result.environment = @[
      "HOME=" & home,"USER=" & user,"LOGNAME=" & user,
      "PATH=__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin",
      "LANG=C.UTF-8","LC_ALL=C.UTF-8","XDG_RUNTIME_DIR=" & runtime,
      "DBUS_SESSION_BUS_ADDRESS=unix:path=" & runtime & "/bus",
      "XDG_CONFIG_HOME=" & home & "/.config","XDG_CACHE_HOME=" & home & "/.cache",
      "XDG_DATA_HOME=" & home & "/.local/share","XDG_STATE_HOME=" & home & "/.local/state",
      "GDK_BACKEND=wayland","XDG_SESSION_TYPE=wayland","XDG_CURRENT_DESKTOP=labwc:wlroots",
      "XDG_SESSION_DESKTOP=labwc","WAYLAND_DISPLAY=" & result.display,
      "INVOCATION_ID=" & invocation,"LABWC_SESSION_OWNER=desktop","LABWC_SESSION_APP=1"]
    result.dispatchEnvironment = @[
      "HOME=" & home,"USER=" & user,"LOGNAME=" & user,
      "PATH=__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin",
      "LANG=C.UTF-8","LC_ALL=C.UTF-8","TZ=UTC","XDG_RUNTIME_DIR=" & runtime,
      "DBUS_SESSION_BUS_ADDRESS=unix:path=" & runtime & "/bus",
      "WAYLAND_DISPLAY=" & result.display,
      "LABWC_SESSION_OWNER=desktop","LABWC_SESSION_APP=1"]
  except CatchableError:
    result.closeContext()
    raise

proc configDir(ctx:Context; leaf:string):cint =
  var home=openHome(ctx.home.cstring)
  defer: home.closeFd()
  require(home>=0,"invalid configuration home")
  var cfg=directoryAt(home,".config",0)
  defer: cfg.closeFd()
  require(cfg>=0,"invalid configuration directory")
  result=directoryAt(cfg,leaf.cstring,0)
  require(result>=0,"invalid managed configuration directory")

proc readOwned(dir:cint; leaf:string; maximum:int; privateFile=false; optional=false):Snapshot =
  result.data=newString(maximum)
  let n=readRaw(dir,leaf.cstring,addr result.data[0],csize_t(maximum),cint(privateFile),addr result.id)
  if n == -2 and optional:
    result.data.setLen(0)
    return
  require(n>0,"unsafe or unavailable managed file: " & leaf)
  result.data.setLen(int(n))
  result.present=true

proc publish(dir:cint; leaf,prefix,data:string; original:ptr Identity=nil) =
  require(data.len>0 and publishRaw(dir,leaf.cstring,prefix.cstring,unsafeAddr data[0],
    csize_t(data.len),original)==0,"cannot publish managed file: " & leaf)
proc remove(dir:cint; leaf:string; saved:var Snapshot) =
  if saved.present:
    require(removeRaw(dir,leaf.cstring,addr saved.id)==0,"cannot retire managed file: " & leaf)
proc present(dir:cint; leaf:string):bool =
  let rc=existsAt(dir,leaf.cstring)
  require(rc>=0,"cannot inspect managed state: " & leaf)
  rc==1

proc invoke(ctx:Context; argv:seq[string]; milliseconds,maximum:int; deadline:int64;
            cancel:Cancelled=nil; env:seq[string] = @[]):ChildResult =
  let remaining=deadline-nowMs()-400
  require(remaining>0,"overlay command deadline expired")
  let childEnv = if env.len>0: env else: ctx.environment
  result=runChild(argv,childEnv,int(min(int64(milliseconds),remaining)),
                  maximum=maximum,cancelled=cancel,cleanupMs=400)
  require(result.outcome==childExited,"overlay command outcome is unknown")

proc checked(ctx:Context; argv:seq[string]; milliseconds:int; deadline:int64;
             allowed:openArray[int]; cancel:Cancelled=nil; env:seq[string] = @[]) =
  let res=ctx.invoke(argv,milliseconds,4096,deadline,cancel,env)
  if res.status notin allowed:
    let detail=res.errors.strip()
    invalid(if detail.len>0: "managed overlay command failed: " & detail[0..<min(detail.len,256)]
            else: "managed overlay command failed")

proc unitName(app,nonce:string):string =
  require(appId(app) and validNonce(nonce),"invalid break app identity")
  (if app=="bitwarden":"labwc-bitwarden-" else:"labwc-native-" & app & "-") & nonce & ".service"

proc layoutBlock(source:string):string =
  require('\0' notin source and validateUtf8(source) == -1 and
    source.count(layoutBegin)==1 and source.count(layoutEnd)==1,"invalid managed layout markers")
  let first=source.find(layoutBegin)
  let last=source.find(layoutEnd)+layoutEnd.len
  require(last>first and last-first<=4096,"invalid managed layout range")
  source[first..<last]

proc renderLayout(entries:openArray[AppEntry]; nonce:string):string =
  require(entries.len in 1..2 and validNonce(nonce),"invalid managed break layout")
  result=layoutBegin & "\n    <!-- Tomat break " & nonce & " -->\n"
  for i,entry in entries:
    require(windowId(entry.window),"invalid managed window identity")
    let region=if entries.len==1:"tomat-single" elif i==0:"tomat-calendar" else:"tomat-agenda"
    result.add("    <windowRule identifier=\"" & entry.window & "\">\n" &
      "      <action name=\"SnapToRegion\" region=\"" & region & "\" />\n    </windowRule>\n")
  result.add("    " & layoutEnd)

proc stringField(node:JsonNode; key:string):string =
  require(node.kind==JObject and node.hasKey(key) and node[key].kind==JString,"invalid journal field")
  node[key].getStr()

proc decodeJournal(raw:string):Journal =
  let node=parseManagedJson(raw,maxState)
  require(node.kind==JObject and node.hasKey("version") and node["version"].kind==JInt,
    "invalid Tomat journal")
  require(node["version"].getBiggestInt()==2,"unsupported Tomat journal version")
  require(node.len==5 and node.hasKey("apps") and node["apps"].kind==JArray and
    node["apps"].len<=2 and node.hasKey("layout"),"invalid journal schema")
  result.nonce=stringField(node,"nonce")
  result.invocation=stringField(node,"invocation")
  require(validNonce(result.nonce) and validNonce(result.invocation),"invalid journal generation")
  for item in node["apps"]:
    require(item.kind==JObject and item.len==3,"invalid journal application")
    let entry=AppEntry(id:stringField(item,"id"),unitName:stringField(item,"unit"),
                       window:stringField(item,"window"))
    require(entry.unitName==unitName(entry.id,result.nonce) and windowId(entry.window),
      "invalid journal application identity")
    for old in result.apps:
      require(entry.id!=old.id and entry.window!=old.window,"duplicate journal application")
    result.apps.add(entry)
  let layout=node["layout"]
  if result.apps.len==0:
    require(layout.kind==JNull,"zero-app break cannot own a layout")
  else:
    require(layout.kind==JObject and layout.len==2,"invalid journal layout")
    result.hasLayout=true
    result.before=stringField(layout,"before")
    result.after=stringField(layout,"after")
    require(layoutBlock(result.before)==result.before and
      result.after==renderLayout(result.apps,result.nonce),"invalid journal layout identity")

proc encodeJournal(journal:Journal):string =
  var apps=newJArray()
  for entry in journal.apps:
    apps.add(%*{"id":entry.id,"unit":entry.unitName,"window":entry.window})
  let layout=if journal.hasLayout: %*{"before":journal.before,"after":journal.after}
             else: newJNull()
  result= $(%*{"version":2,"nonce":journal.nonce,"invocation":journal.invocation,
               "apps":apps,"layout":layout}) & "\n"
  require(result.len<=maxState,"journal exceeds bound")
  discard decodeJournal(result)

proc reloadLayout(ctx:Context; deadline:int64; cancel:Cancelled=nil) =
  if present(ctx.runtime,"labwc-session-closing") or ctx.display.len==0: return
  if not present(ctx.runtime,ctx.display): return
  require(isSocket(ctx.runtime,ctx.display.cstring)==1,"invalid Wayland reload socket")
  # Reload the compositor through its systemd user unit rather than `labwc --reconfigure`,
  # because LABWC_PID is intentionally absent from managed transient services.
  ctx.checked(@[systemctl,"--user","--quiet","kill","--kill-whom=main","--signal=SIGHUP",
    compositorUnit],3000,deadline,[0],cancel)

proc replaceLayout(ctx:Context; before,after:string; deadline:int64; cancel:Cancelled=nil) =
  var dir=configDir(ctx,"labwc")
  defer: dir.closeFd()
  var original=readOwned(dir,"rc.xml",maxConfig)
  let current=layoutBlock(original.data)
  if current!=after:
    require(current==before,"managed layout changed; preserving the concurrent edit")
    let rendered=original.data.replace(before,after)
    require(rendered.len<=maxConfig,"managed layout exceeds configuration bound")
    require(cancel==nil or not cancel(),"layout mutation cancelled")
    publish(dir,"rc.xml",".rc.xml.tomat-",rendered,addr original.id)
  ctx.reloadLayout(deadline,cancel)

proc appPlan(ctx:Context; plan:BreakPlan; cancel:Cancelled):seq[AppEntry] =
  for app in plan.apps:
    let response=ctx.invoke(@[dispatch,"--tomat-plan",app],6000,129,plan.deadline div 1000,
      cancel,ctx.dispatchEnvironment)
    require(response.status==0 and response.output.endsWith("\n"),"break app admission failed: " & app)
    let window=response.output[0..<response.output.len-1]
    require(windowId(window),"invalid managed break window identity")
    for old in result:
      require(old.window!=window,"duplicate managed break window identity")
    result.add(AppEntry(id:app,unitName:unitName(app,plan.nonce),window:window))

proc unitStatus(ctx:Context; name,description:string; deadline:int64):bool =
  let response=ctx.invoke(@[systemctl,"--user","show","--all",
    "--property=Id,Description,LoadState,ActiveState,ControlGroup",name],2000,4096,deadline)
  const keys=["Id","Description","LoadState","ActiveState","ControlGroup"]
  var fields:array[5,string]
  var seen:array[5,bool]
  for line in response.output.splitLines():
    if line.len==0: continue
    let sep=line.find('=')
    require(sep>0,"invalid manager property")
    let index=keys.find(line[0..<sep])
    require(index>=0 and not seen[index],"unexpected or duplicate manager property")
    seen[index]=true
    fields[index]=line[sep+1..^1]
  for item in seen: require(item,"missing manager property")
  require(fields[0]==name,"break app service identity mismatch")
  if fields[2]=="not-found" and fields[3]=="inactive" and fields[4].len==0:
    require(response.status in [0,1,4,5],"cannot verify absent break app")
    return false
  require(response.status==0 and fields[1]==description and fields[2]=="loaded",
    "cannot verify exact break app service identity")
  let expected="/user.slice/user-" & $getuid() & ".slice/user@" & $getuid() & ".service/app.slice/" & name
  require(fields[4] in ["",expected] and
    fields[3] in ["active","activating","deactivating","reloading","inactive","failed"],
    "invalid break app manager state")
  fields[3] notin ["inactive","failed"] or fields[4].len!=0

proc stopOwnedApps(ctx:Context; journal:Journal; deadline:int64) =
  var entries:seq[tuple[name,description:string]]
  for entry in journal.apps:
    entries.add((entry.unitName,"Tomat break application " & journal.nonce & " " & entry.id))
  var command = @[systemctl,"--user","--quiet","stop"]
  for entry in entries:
    if ctx.unitStatus(entry.name,entry.description,deadline): command.add(entry.name)
  if command.len>4: ctx.checked(command,24000,deadline,[0,5])
  for entry in entries:
    require(not ctx.unitStatus(entry.name,entry.description,deadline),"break app cleanup is incomplete")

proc recover(ctx:Context) =
  # Reserve a single bounded recovery budget below the service stop deadline.
  let deadline=nowMs()+42000
  var saved=readOwned(ctx.state,appsLeaf,maxState,true,true)
  if not saved.present:
    # A fresh transaction publishes the application journal before media or
    # marker effects. Without it there is no authority to recover a generation.
    require(not present(ctx.state,markerLeaf) and not present(ctx.state,mediaLeaf),
      "orphaned Tomat recovery evidence; preserve for reconciliation")
    return
  let journal=decodeJournal(saved.data)
  var failures:seq[string]
  var marker=readOwned(ctx.state,markerLeaf,64,true,true)
  if marker.present:
    require(marker.data==journal.nonce & "\n","active marker generation mismatch")
  try: ctx.stopOwnedApps(journal,deadline)
  except CatchableError as e: failures.add(e.msg)
  try:
    if journal.hasLayout: ctx.replaceLayout(journal.after,journal.before,deadline)
  except CatchableError as e: failures.add(e.msg)
  try:
    ctx.checked(@[hook,"media-end",journal.nonce],5000,deadline,[0])
  except CatchableError as e: failures.add(e.msg)
  require(failures.len==0,"Tomat recovery incomplete: " & failures.join("; "))
  remove(ctx.state,markerLeaf,marker)
  remove(ctx.state,appsLeaf,saved)

proc decodePlan(args:seq[string]):BreakPlan =
  require(args.len in 6..8 and args[0] in ["break","long-break"] and
    decimal(args[1],5) and args[1][0]!='0' and decimal(args[2],18) and
    validNonce(args[3]) and args[4].len==1 and args[4][0] in {'0'..'7'} and
    args[5].len in 2..256 and args[5].len mod 2==0 and
    args[5].allCharsInSet({'0'..'9','a'..'f'}),"invalid break policy handoff")
  result=BreakPlan(kind:args[0],seconds:parseInt(args[1]),deadline:parseBiggestInt(args[2]),
    nonce:args[3],flags:parseInt(args[4]))
  require(result.seconds in 1..36000 and result.deadline>0,"invalid break duration")
  result.title=newString(args[5].len div 2)
  for i in 0..<result.title.len:
    result.title[i]=char(parseHexInt(args[5][i*2..<i*2+2]))
  require(validText(result.title,128),"invalid break title")
  for i in 6..<args.len:
    require(appId(args[i]) and args[i] notin result.apps,"invalid break app selection")
    result.apps.add(args[i])

proc loadConfig(ctx: Context; directory, leaf: string): string =
  # Keep descriptor cleanup in a leaf routine: no conditional defer in
  # the overlay's ARC closure/early-return control flow.
  var fd = -1.cint
  try:
    fd = configDir(ctx, directory)
    result = readOwned(fd, leaf, maxConfig).data
  finally:
    fd.closeFd()

proc runOverlay(ctx:Context; plan:BreakPlan):int =
  result = 0
  ctx.recover()
  if not ctx.active(plan): return 0
  let interrupted:Cancelled = proc():bool = not ctx.active(plan)
  let entries=ctx.appPlan(plan,interrupted)
  var journal=Journal(nonce:plan.nonce,invocation:ctx.invocation,apps:entries)
  if entries.len!=0:
    journal.before=layoutBlock(loadConfig(ctx,"labwc","rc.xml"))
    journal.after=renderLayout(entries,plan.nonce)
    journal.hasLayout=true
  let css=loadConfig(ctx,"tomat","overlay.css")
  require('\0' notin css and validateUtf8(css) == -1,"invalid overlay stylesheet")
  if not ctx.active(plan): return 0
  publish(ctx.state,appsLeaf,".break-apps.",encodeJournal(journal))
  if (plan.flags and 4)!=0:
    ctx.checked(@[hook,"media-start",plan.nonce],5000,plan.deadline div 1000,[0],interrupted)
  if not ctx.active(plan): return 0
  let title=if (plan.flags and 1)!=0:plan.title else:""
  let help=if (plan.flags and 2)==0:""
           elif plan.apps.len==0:"Take a break."
           else:"Managed break applications: " & plan.apps.join(", ")
  let deadline=plan.deadline div 1000
  let onReady:ReadyCallback = proc(alive:Cancelled) =
    if not alive(): return
    let stopped:Cancelled = proc():bool = not alive()
    if journal.hasLayout: ctx.replaceLayout(journal.before,journal.after,deadline,stopped)
    if not alive(): return
    publish(ctx.state,markerLeaf,".break-overlay.",plan.nonce & "\n")
    for entry in entries:
      if not alive(): return
      ctx.checked(@[dispatch,"--tomat-dispatch",entry.id,"auto",entry.unitName,
        "--detach","--",entry.window],7000,deadline,[0],stopped,ctx.dispatchEnvironment)
  let outcome=runReadyChild(@[surface,plan.kind,$plan.seconds,$plan.deadline,title,help],
    ctx.environment,css,deadline,ctx.cancelFd,onReady)
  require(outcome.cleanupProven,"renderer cleanup is uncertain")
  require(outcome.failure.len==0,"renderer lifecycle callback: " & outcome.failure)
  result = outcome.status

proc selfTest() =
  let nonce=repeat('a',32)
  let plan=decodePlan(@["break","60","60000000",nonce,"7","427265616b","calix","agenda"])
  require(plan.title=="Break" and plan.apps == @["calix","agenda"],"break handoff")
  let entries = @[AppEntry(id:"calix",unitName:unitName("calix",nonce),window:"org.fixture.Calix"),
    AppEntry(id:"agenda",unitName:unitName("agenda",nonce),window:"org.fixture.Agenda")]
  let before=layoutBegin & "\n    " & layoutEnd
  for selected in [newSeq[AppEntry](),entries[0..0],entries]:
    var journal=Journal(nonce:nonce,invocation:repeat('b',32),apps:selected)
    if selected.len!=0:
      journal.hasLayout=true
      journal.before=before
      journal.after=renderLayout(selected,nonce)
    let saved=decodeJournal(encodeJournal(journal))
    require(saved==journal,"journal round trip")
    if selected.len==1: require("tomat-single" in saved.after,"single layout")
    if selected.len==2: require("tomat-calendar" in saved.after and "tomat-agenda" in saved.after,"split layout")
  require(unitName("bitwarden",nonce)=="labwc-bitwarden-" & nonce & ".service","Bitwarden identity")
  for bad in ["{}", "{\"version\":true,\"units\":[]}", "{\"version\":1,\"units\":[\"foreign.service\"]}",
      "{\"version\":1,\"units\":[]}",
      $(%*{"version":1,"units":[unitName("calix",nonce)]}),
      "{\"version\":1,\"version\":1,\"units\":[]}", "{\"version\":2,\"apps\":[]}"]:
    var rejected=false
    try: discard decodeJournal(bad)
    except ValueError: rejected=true
    require(rejected,"invalid recovery journal accepted")
  var rejected=false
  try: discard decodePlan(@["break","60","60000000",nonce,"7","427265616b","calix","calix"])
  except ValueError: rejected=true
  require(rejected,"duplicate break application accepted")

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]:
    selfTest()
    return 0
  let recovery=args == @["--recover"]
  var plan:BreakPlan
  if not recovery:
    try: plan=decodePlan(args)
    except ValueError: return 2
    if plan.deadline>nowUs()+int64(plan.seconds)*1000000: return 2
  var ctx=context(recovery)
  defer: ctx.closeContext()
  if recovery:
    ctx.recover()
    return 0
  # Cancellation after a mutation is not proof of rollback. Propagate
  # unknown command/recovery outcomes; ExecStopPost owns reconciliation.
  return ctx.runOverlay(plan)

when isMainModule:
  try: quit(main())
  except CatchableError as e:
    stderr.writeLine("labwc-tomat-overlay: " & e.msg)
    quit(1)
