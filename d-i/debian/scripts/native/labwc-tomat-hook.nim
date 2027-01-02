## Fixed desktop break controller. No interpreter, shell, persistent helper,
## process discovery, or arbitrary unit/command authority.
import std/[os, posix, strutils, json, monotimes]
from std/unicode import validateUtf8, runes
import child_runner, native_serialization

{.compile: "tomat_hook_toml.cpp".}
{.passL: "-lstdc++".}

const
  playerctl = "__INSTALLER_PATH_DIR_USR__/bin/playerctl"
  systemctl = "__INSTALLER_PATH_DIR_USR__/bin/systemctl"
  systemdRun = "__INSTALLER_PATH_DIR_USR__/bin/systemd-run"
  wlrctl = "__INSTALLER_PATH_DIR_USR__/bin/wlrctl"
  overlay = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-overlay"
  evaluator = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-config"
  policyDir = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-tomat"
  unit = "labwc-tomat-break-overlay.service"
  mediaLeaf = "break-media.json"
  maxConfig = 65536
  maxOutput = 16384
  maxPlayers = 64

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <linux/fs.h>
#include <stdint.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int th_owned_dir(int fd,uid_t uid,int private_dir) {
    struct stat s;
    return fd>=0 && !fstat(fd,&s) && S_ISDIR(s.st_mode) && s.st_uid==uid &&
           !(s.st_mode&022) && (!private_dir || (s.st_mode&07777)==0700);
}
static int th_open_dir(const char *path,uid_t uid,int private_dir) {
    /* Walk absolute components from / with O_NOFOLLOW rather than openat2:
       labwc-tomat.service sets RestrictSUIDSGID=yes, under which systemd's
       seccomp filter rejects openat2(2) with ENOSYS. */
    char copy[4096];
    size_t size=path ? strlen(path) : 0;
    if (!path || path[0]!='/' || size<2 || size>=sizeof copy) return -1;
    memcpy(copy,path,size+1);
    int dir=open("/",O_PATH|O_DIRECTORY|O_CLOEXEC);
    if (!th_owned_dir(dir,0,0)) { if(dir>=0) close(dir); return -1; }
    char *save=NULL;
    char *part=strtok_r(copy,"/",&save);
    if (!part || !strcmp(part,"proc")) { close(dir); return -1; }
    while (part) {
        if (!strcmp(part,".") || !strcmp(part,"..")) { close(dir); return -1; }
        char *next_part=strtok_r(NULL,"/",&save);
        int flags=(next_part ? O_PATH : O_RDONLY)|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC;
        int next=openat(dir,part,flags);
        close(dir); dir=next;
        if (dir<0) return -1;
        part=next_part;
    }
    if (!th_owned_dir(dir,uid,private_dir)) {
        close(dir);
        return -1;
    }
    return dir;
}
static int th_dir_at_flags(int parent,const char *leaf,uid_t uid,int private_dir,int flags) {
    int fd=openat(parent,leaf,flags|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (!th_owned_dir(fd,uid,private_dir)) {
        if (fd>=0) close(fd);
        return -1;
    }
    return fd;
}
static int th_dir_at(int parent,const char *leaf,uid_t uid,int private_dir) {
    return th_dir_at_flags(parent,leaf,uid,private_dir,O_RDONLY);
}
static int th_bus(int fd) {
    struct stat s;
    return !fstatat(fd,"bus",&s,AT_SYMLINK_NOFOLLOW) &&
           S_ISSOCK(s.st_mode) && s.st_uid==getuid() && s.st_nlink==1;
}
static int th_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_size==b->st_size &&
           a->st_mode==b->st_mode && a->st_uid==b->st_uid && a->st_nlink==b->st_nlink &&
           a->st_mtim.tv_sec==b->st_mtim.tv_sec && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec &&
           a->st_ctim.tv_sec==b->st_ctim.tv_sec && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static int th_meta(const struct stat *s,uid_t uid,int mode,size_t cap) {
    return S_ISREG(s->st_mode) && s->st_uid==uid && s->st_nlink==1 &&
           !(s->st_mode&07022) && (mode<0 || (s->st_mode&07777)==(mode_t)mode) &&
           s->st_size>0 && (uint64_t)s->st_size<=cap;
}
static int th_read_at(int parent,const char *leaf,uid_t uid,int mode,char *buf,size_t cap,
                      struct stat *snapshot) {
    int fd=openat(parent,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) return errno==ENOENT ? -2 : -1;
    struct stat a,b,c;
    int result=-1;
    size_t off=0;
    if (fstat(fd,&a) || !th_meta(&a,uid,mode,cap)) goto done;
    while (off<(size_t)a.st_size) {
        ssize_t n=read(fd,buf+off,(size_t)a.st_size-off);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) goto done;
        off+=(size_t)n;
    }
    if (fstat(fd,&b) || fstatat(parent,leaf,&c,AT_SYMLINK_NOFOLLOW) ||
        !th_same(&a,&b) || !th_same(&a,&c)) goto done;
    if (snapshot) *snapshot=a;
    result=(int)off;
done:
    close(fd);
    return result;
}
static int th_read(int parent,const char *leaf,int private_file,char *buf,size_t cap) {
    return th_read_at(parent,leaf,getuid(),private_file ? 0600 : -1,buf,cap,NULL);
}
static int th_policy(const char *path,char *frame,size_t cap) {
    char copy[4096];
    size_t size=strlen(path);
    if (cap!=65544 || path[0]!='/' || size>=sizeof copy) return -1;
    memcpy(copy,path,size+1);
    int dir=open("/",O_PATH|O_DIRECTORY|O_CLOEXEC);
    if (!th_owned_dir(dir,0,0)) { if(dir>=0) close(dir); return -1; }
    char *save=NULL;
    char *part=strtok_r(copy,"/",&save);
    while (part) {
        if (!strcmp(part,".") || !strcmp(part,"..")) { close(dir); return -1; }
        char *next_part=strtok_r(NULL,"/",&save);
        int next=th_dir_at_flags(dir,part,0,0,next_part ? O_PATH : O_RDONLY);
        close(dir); dir=next;
        if (dir<0) return -1;
        part=next_part;
    }
    struct stat a,b,current;
    int first=th_read_at(dir,"tomat.lua",0,-1,frame+8,32768,&a);
    int second=first>0 ? th_read_at(dir,"overlay.lua",0,-1,frame+8+first,32768,&b) : -1;
    int result=-1;
    if (first>0 && second>0 &&
        !fstatat(dir,"tomat.lua",&current,AT_SYMLINK_NOFOLLOW) && th_same(&a,&current) &&
        !fstatat(dir,"overlay.lua",&current,AT_SYMLINK_NOFOLLOW) && th_same(&b,&current)) {
        for (unsigned i=0;i<4;i++) {
            frame[i]=(char)((uint32_t)first>>(8*i));
            frame[i+4]=(char)((uint32_t)second>>(8*i));
        }
        result=8+first+second;
    }
    close(dir);
    return result;
}
static int th_lock(int dir) {
    int fd=openat(dir,"labwc-tomat-control.lock",
                  O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    struct stat s;
    if (fd<0) return -1;
    if (fstat(fd,&s) || !S_ISREG(s.st_mode) || s.st_uid!=getuid() ||
        s.st_nlink!=1 || (s.st_mode&07777)!=0600) { close(fd); return -1; }
    return fd;
}
static int th_try_lock(int fd) {
    if (!flock(fd,LOCK_EX|LOCK_NB)) return 1;
    return errno==EWOULDBLOCK || errno==EINTR ? 0 : -1;
}
static int th_exists(int dir,const char *leaf) {
    struct stat s;
    if (fstatat(dir,leaf,&s,AT_SYMLINK_NOFOLLOW)) return errno==ENOENT ? 0 : -1;
    return S_ISREG(s.st_mode) && s.st_uid==getuid() && s.st_nlink==1 &&
           (s.st_mode&07777)==0600 ? 1 : -1;
}
static int th_random(char *buf,size_t size) {
    size_t off=0;
    while (off<size) {
        ssize_t n=getrandom(buf+off,size-off,0);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) return -1;
        off+=(size_t)n;
    }
    return 0;
}
static int th_publish(int dir,const char *temp,const char *buf,size_t size) {
    int fd=openat(dir,temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -1;
    int result=-1;
    size_t off=0;
    while (off<size) {
        ssize_t n=write(fd,buf+off,size-off);
        if (n<0 && errno==EINTR) continue;
        if (n<=0) goto done;
        off+=(size_t)n;
    }
    if (fsync(fd) || syscall(SYS_renameat2,dir,temp,dir,"break-media.json",RENAME_NOREPLACE))
        goto done;
    if (!fsync(dir)) result=0;
done:
    close(fd);
    unlinkat(dir,temp,0);
    return result;
}
static int th_remove(int dir,const char *leaf,const char *expected,size_t size) {
    char buf[16384];
    struct stat snapshot,current;
    int n=th_read_at(dir,leaf,getuid(),0600,buf,sizeof buf,&snapshot);
    if (n<0 || (size_t)n!=size || memcmp(buf,expected,size) ||
        fstatat(dir,leaf,&current,AT_SYMLINK_NOFOLLOW) || !th_same(&snapshot,&current))
        return -1;
    return unlinkat(dir,leaf,0) || fsync(dir) ? -1 : 0;
}
static int th_cgroup(const char *path,const char *expected) {
    char buf[512];
    int fd=open(path,O_RDONLY|O_NOFOLLOW|O_CLOEXEC);
    if (fd<0) return 0;
    size_t off=0;
    while (off<sizeof buf) {
        ssize_t n=read(fd,buf+off,sizeof buf-off);
        if (n<0 && errno==EINTR) continue;
        if (n<0) { close(fd); return 0; }
        if (!n) break;
        off+=(size_t)n;
    }
    close(fd);
    return off==strlen(expected) && !memcmp(buf,expected,off);
}
""".}
proc openDir(path:cstring; uid:Uid; privateDir:cint):cint {.importc:"th_open_dir",nodecl.}
proc dirAt(parent:cint; leaf:cstring; uid:Uid; privateDir:cint):cint {.importc:"th_dir_at",nodecl.}
proc validBus(fd:cint):cint {.importc:"th_bus",nodecl.}
proc readAt(parent:cint; leaf:cstring; privateFile:cint; buf:pointer; cap:csize_t):cint {.importc:"th_read",nodecl.}
proc readPolicy(path:cstring; buf:pointer; cap:csize_t):cint {.importc:"th_policy",nodecl.}
proc openLock(dir:cint):cint {.importc:"th_lock",nodecl.}
proc tryLock(fd:cint):cint {.importc:"th_try_lock",nodecl.}
proc existsAt(dir:cint; leaf:cstring):cint {.importc:"th_exists",nodecl.}
proc randomBytes(buf:pointer; size:csize_t):cint {.importc:"th_random",nodecl.}
proc publish(dir:cint; temp:cstring; buf:pointer; size:csize_t):cint {.importc:"th_publish",nodecl.}
proc removeState(dir:cint; leaf:cstring; buf:pointer; size:csize_t):cint {.importc:"th_remove",nodecl.}
proc inCgroup(path,expected:cstring):cint {.importc:"th_cgroup",nodecl.}
proc parseToml(data:pointer; size:csize_t; longBreak:cint; seconds,enabled:ptr cint):cint
  {.importc:"tomat_hook_parse",cdecl.}

type
  Context = object
    runtime, state, config:cint
    deadline:int64
    environment, playerctlEnvironment:seq[string]
  Policy = object
    enabled,pause,showTitle,showHelp:bool
    title:string
    apps:seq[string]

proc invalid(message:string) {.noreturn.} =
  raise newException(ValueError,message)
proc require(ok:bool; message:string) =
  if not ok: invalid(message)
proc closeFd(fd:var cint) =
  if fd>=0:
    discard posix.close(fd)
    fd= -1
proc closeContext(ctx:var Context) =
  ctx.config.closeFd();ctx.state.closeFd();ctx.runtime.closeFd()
proc monoUs():int64 = getMonoTime().ticks div 1000
proc hexBytes(s:string):string =
  const digits="0123456789abcdef"
  result=newStringOfCap(s.len*2)
  for ch in s:
    result.add(digits[ord(ch) shr 4])
    result.add(digits[ord(ch) and 15])
proc nonce():string =
  var raw=newString(16)
  require(randomBytes(addr raw[0],16)==0,"random generation failed")
  hexBytes(raw)
proc validNonce(s:string):bool =
  s.len==32 and s.allCharsInSet({'0'..'9','a'..'f'})
proc appId(s:string):bool =
  s.len in 1..64 and s[0] in {'a'..'z'} and s.allCharsInSet({'a'..'z','0'..'9','-'})
proc playerName(s:string):bool =
  s.len in 1..128 and s.allCharsInSet({'a'..'z','A'..'Z','0'..'9','.','_','-'})
proc validDisplay(s:string):bool =
  s.len in 9..64 and s.startsWith("wayland-") and s[8..^1].allCharsInSet({'0'..'9'})
proc validEvent(kind,event:string):bool =
  case kind
  of "break": event=="break_start"
  of "long-break": event=="long_break_start"
  of "end": event in ["break_end","long_break_end","stop","skip"]
  else: false

proc context(requireConfig:bool; started:int64):Context =
  # The upstream hook and overlay recovery callers both impose five seconds.
  result=Context(runtime: -1,state: -1,config: -1,deadline:started+4650000)
  let uid=getuid()
  require(uid!=0 and geteuid()==uid,"hook requires the unprivileged desktop user")
  let runtime="__INSTALLER_PATH_DIR_RUN_USER__/" & $uid
  require(getEnv("XDG_RUNTIME_DIR")==runtime,"invalid runtime directory")
  let account=getpwuid(uid)
  require(account!=nil and account.pw_dir!=nil and account.pw_name!=nil,"invalid desktop account")
  let home= $account.pw_dir
  let user= $account.pw_name
  require(home.len>0 and home[0]=='/' and user.len>0,"invalid desktop account")
  let display=getEnv("WAYLAND_DISPLAY")
  require(not requireConfig or validDisplay(display),"no managed Wayland display")
  try:
    result.runtime=openDir(runtime.cstring,uid,1)
    require(result.runtime>=0 and validBus(result.runtime)==1,"invalid desktop runtime or bus")
    result.state=dirAt(result.runtime,"labwc-tomat",uid,1)
    require(result.state>=0,"invalid Tomat state directory")
    if requireConfig:
      var homeFd=openDir(home.cstring,uid,0)
      defer: homeFd.closeFd()
      require(homeFd>=0,"invalid account home")
      var configFd=dirAt(homeFd,".config",uid,0)
      defer: configFd.closeFd()
      require(configFd>=0,"invalid account configuration directory")
      result.config=dirAt(configFd,"tomat",uid,0)
      require(result.config>=0,"invalid Tomat configuration directory")
    result.environment = @[
      "HOME=" & home,"USER=" & user,"LOGNAME=" & user,
      "PATH=__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin",
      "LANG=C.UTF-8","LC_ALL=C.UTF-8","XDG_RUNTIME_DIR=" & runtime,
      "DBUS_SESSION_BUS_ADDRESS=unix:path=" & runtime & "/bus",
      "XDG_CONFIG_HOME=" & home & "/.config","XDG_CACHE_HOME=" & home & "/.cache",
      "XDG_DATA_HOME=" & home & "/.local/share","XDG_STATE_HOME=" & home & "/.local/state",
      "XDG_SESSION_TYPE=wayland","GDK_BACKEND=wayland","XDG_CURRENT_DESKTOP=labwc:wlroots",
      "XDG_SESSION_DESKTOP=labwc","SDL_VIDEODRIVER=wayland","SDL_VIDEO_DRIVER=wayland",
      "CLUTTER_BACKEND=wayland","ELECTRON_OZONE_PLATFORM_HINT=wayland",
      "WAYLAND_DISPLAY=" & (if validDisplay(display):display else:""),
      "LABWC_SESSION_OWNER=desktop","LABWC_SESSION_APP=1"]
    # Desktop MPRIS players live on the user session bus. Keep playerctl off
    # the system D-Bus broker by pointing it at an absent private runtime path
    # permitted by the tomat profile so GLib fails fast with ENOENT.
    result.playerctlEnvironment = result.environment & @[
      "DBUS_SYSTEM_BUS_ADDRESS=unix:path=" & runtime & "/labwc-tomat/no-system-bus"]
  except CatchableError:
    result.closeContext()
    raise

proc readOwned(dir:cint; leaf:string; maximum:int; privateFile=true; optional=false):string =
  result=newString(maximum)
  let n=readAt(dir,leaf.cstring,cint(privateFile),addr result[0],csize_t(maximum))
  if n == -2 and optional: return ""
  require(n>0,"unsafe or unavailable Tomat file: " & leaf)
  result.setLen(int(n))

proc child(ctx:Context; argv:seq[string]; ms:int; maximum=maxOutput; input="";
           env:seq[string] = @[]):ChildResult =
  let remaining=(ctx.deadline-monoUs()) div 1000
  require(remaining>400,"Tomat hook deadline expired")
  let childEnv = if env.len>0: env else: ctx.environment
  result=runChild(argv,childEnv,int(min(int64(ms),remaining-400)),
                  maximum=maximum,input=input,cleanupMs=400)
  require(result.outcome==childExited,"managed Tomat command did not complete")
proc checked(ctx:Context; argv:seq[string]; ms:int; allowed:openArray[int];
             env:seq[string] = @[]) =
  let res=ctx.child(argv,ms,env=env)
  if res.status notin allowed:
    let detail=res.errors.strip()
    invalid(if detail.len>0: "managed Tomat command failed: " & detail[0..<min(detail.len,256)]
            else: "managed Tomat command failed")

proc unpackSlot(frame:string; first,size:int):string =
  let slot=frame[first..<first+size]
  let stop=slot.find('\0')
  require(stop>=0,"unterminated policy field")
  for i in stop..<slot.len: require(slot[i]=='\0',"invalid policy padding")
  result=slot[0..<stop]
  require(validateUtf8(result) == -1,"invalid policy UTF-8")
proc decodePolicy(frame:string):Policy =
  require(frame.len==265 and frame[0]=='\1',"invalid policy frame")
  for i in 1..4: require(ord(frame[i])<=1,"invalid policy flag")
  let count=ord(frame[5])
  require(count<=2,"invalid policy application count")
  result=Policy(enabled:frame[1]=='\1',pause:frame[2]=='\1',
                showTitle:frame[3]=='\1',showHelp:frame[4]=='\1')
  for i in 0..1:
    let app=unpackSlot(frame,6+i*65,65)
    if i<count:
      require(appId(app) and app notin result.apps,"invalid policy application")
      result.apps.add(app)
    else: require(app.len==0,"unexpected policy application")
  result.title=unpackSlot(frame,136,129)
  require(result.title.len>0,"empty policy title")
  for r in result.title.runes:
    require(int(r)>=32 and int(r) notin 127..159,"invalid policy title")

proc evaluate(ctx:Context; kind:string):Policy =
  var frame=newString(65544)
  let n=readPolicy(policyDir,addr frame[0],csize_t(frame.len))
  require(n>8,"unsafe managed Tomat policy")
  frame.setLen(int(n))
  # The restricted evaluator validates each length-delimited UTF-8 document
  # independently before Lua compilation. No concatenated-source copy.
  let response=ctx.child(@[evaluator,kind],3200,265,frame)
  require(response.status==0,"restricted Tomat policy evaluation failed")
  decodePolicy(response.output)

proc configValues(data:string; kind:string):tuple[seconds:int,enabled:bool] =
  require(data.len in 1..maxConfig and '\0' notin data and validateUtf8(data) == -1,
          "invalid Tomat configuration bytes")
  var seconds,enabled:cint
  require(parseToml(unsafeAddr data[0],csize_t(data.len),(if kind=="long-break": 1.cint else: 0.cint),
                    addr seconds,addr enabled)==0,"invalid Tomat TOML configuration")
  require((enabled==0 and seconds==0) or (enabled==1 and seconds in 1..36000),
          "invalid Tomat configuration values")
  (int(seconds),enabled==1)

proc playingPlayers(data:string):seq[string] =
  require(validateUtf8(data) == -1,"invalid player status UTF-8")
  for line in data.splitLines():
    require(line.len<=256,"oversized player status")
    let sep=line.find('\t')
    if sep>0 and line[sep+1..^1]=="Playing":
      let name=line[0..<sep]
      if playerName(name) and name notin result:
        require(result.len<maxPlayers,"too many MPRIS players")
        result.add(name)
proc decodeSnapshot(data,generation:string):seq[string] =
  let doc=parseManagedJson(data,maxOutput)
  require(doc.kind==JObject and doc.hasKey("version") and doc["version"].kind==JInt and
          doc.hasKey("players") and doc["players"].kind==JArray,"invalid media snapshot")
  require(doc["version"].getInt()==2,"unsupported media state version")
  require(doc.len==3 and doc.hasKey("nonce") and doc["nonce"].kind==JString,
          "invalid media identity")
  let saved=doc["nonce"].getStr()
  require(validNonce(saved) and saved==generation,"media generation mismatch")
  require(doc["players"].len<=maxPlayers,"too many recorded players")
  for entry in doc["players"]:
    require(entry.kind==JString and playerName(entry.getStr()) and entry.getStr() notin result,
            "invalid recorded player")
    result.add(entry.getStr())

proc pauseMedia(ctx:Context; generation:string) =
  require(existsAt(ctx.state,mediaLeaf)==0,"unrecovered media snapshot")
  let status=ctx.child(@[playerctl,"--all-players","--format","{{playerInstance}}\t{{status}}","status"],
    2500,env=ctx.playerctlEnvironment)
  require(status.status in [0,1],"cannot query players")
  let players=playingPlayers(status.output)
  let data= $(%*{"version":2,"nonce":generation,"players":players}) & "\n"
  let temp=".break-media." & nonce()
  require(publish(ctx.state,temp.cstring,unsafeAddr data[0],csize_t(data.len))==0,"cannot journal media")
  if players.len>0:
    ctx.checked(@[playerctl,"--player",players.join(","),"pause"],1500,[0],ctx.playerctlEnvironment)

proc resumeMedia(ctx:Context; generation:string) =
  let data=readOwned(ctx.state,mediaLeaf,maxOutput,privateFile=true,optional=true)
  if data.len==0: return
  let players=decodeSnapshot(data,generation)
  if players.len>0:
    let listed=ctx.child(@[playerctl,"--list-all"],1500,env=ctx.playerctlEnvironment)
    require(listed.status in [0,1] and validateUtf8(listed.output) == -1,"cannot verify surviving players")
    let available=listed.output.splitLines()
    var surviving:seq[string]
    for player in players:
      if player in available: surviving.add(player)
    if surviving.len>0:
      ctx.checked(@[playerctl,"--player",surviving.join(","),"play"],1500,[0],ctx.playerctlEnvironment)
  require(removeState(ctx.state,mediaLeaf,unsafeAddr data[0],csize_t(data.len))==0,"cannot retire media state")

proc decodeOverlayState(output:string; status:int; uid:Uid):string =
  const keys=["Id","Description","LoadState","ActiveState","ControlGroup"]
  var fields:array[5,string]
  var seen:array[5,bool]
  for line in output.splitLines():
    if line.len==0: continue
    let sep=line.find('=')
    require(sep>0,"invalid overlay manager property")
    let index=keys.find(line[0..<sep])
    require(index>=0 and not seen[index],"unexpected or duplicate overlay manager property")
    seen[index]=true
    fields[index]=line[sep+1..^1]
  for item in seen: require(item,"missing overlay manager property")
  require(fields[0]==unit,"overlay unit identity mismatch")
  if fields[2]=="not-found" and fields[3]=="inactive" and fields[4].len==0:
    require(status in [0,1,4,5],"cannot verify absent overlay")
    return "absent"
  let expected="/user.slice/user-" & $uid & ".slice/user@" & $uid & ".service/app.slice/" & unit
  require(status==0 and fields[1]=="Labwc-tomat-break-overlay" and fields[2]=="loaded" and
    fields[4] in ["",expected] and
    fields[3] in ["active","activating","deactivating","reloading","inactive","failed"],
    "cannot verify exact overlay manager state")
  fields[3]

proc overlayState(ctx:Context):string =
  let response=ctx.child(@[systemctl,"--user","show","--all",
    "--property=Id,Description,LoadState,ActiveState,ControlGroup",unit],1000)
  decodeOverlayState(response.output,response.status,getuid())

proc startOverlay(ctx:Context; args:seq[string]) =
  var command = @[systemdRun,"--user","--quiet","--collect","--no-block","--service-type=exec",
    "--expand-environment=no","--slice=app.slice","--unit=" & unit,
    "--description=Labwc-tomat-break-overlay","--property=Requisite=labwc-session.target",
    "--property=After=labwc-session.target labwc-tomat.service","--property=PartOf=labwc-session.target",
    "--property=ExitType=cgroup","--property=KillMode=control-group","--property=TimeoutStartSec=10s",
    "--property=TimeoutStopSec=45s","--property=TasksMax=64","--property=MemoryMax=256M",
    "--property=UMask=0077","--property=LimitCORE=0",
    "--property=UnsetEnvironment=DISPLAY XAUTHORITY LD_PRELOAD LD_LIBRARY_PATH PYTHONPATH PYTHONHOME",
    "--property=ExecStopPost=" & overlay & " --recover"]
  for entry in ctx.environment: command.add("--setenv=" & entry)
  command.add(@["--",overlay])
  command.add(args)
  ctx.checked(command,1500,[0])

proc serviceContext():bool =
  let uid=getuid()
  let expected="0::/user.slice/user-" & $uid & ".slice/user@" & $uid & ".service/app.slice/" & unit & "\n"
  uid!=0 and geteuid()==uid and validNonce(getEnv("INVOCATION_ID")) and
    inCgroup("__INSTALLER_PATH_DIR_PROC__/self/cgroup",expected.cstring)==1

proc acquireLock(dir:cint):cint =
  result=openLock(dir)
  require(result>=0,"unsafe controller lock")
  let deadline=monoUs()+300000
  var backoff=5'i64
  while true:
    let status=tryLock(result)
    if status==1: return
    if status<0 or monoUs()>=deadline:
      result.closeFd()
      invalid("another Tomat break operation is still in progress")
    let delay=min(backoff,(deadline-monoUs()) div 1000)
    if delay>0:sleep(int(delay))
    backoff=if backoff<10:10'i64 else:25'i64

proc run(args:seq[string]):int =
  if args.len==2 and args[0] in ["media-start","media-end"]:
    require(serviceContext() and validNonce(args[1]),
            "invalid Tomat media recovery context")
    var ctx=context(false,monoUs())
    defer: ctx.closeContext()
    if args[0]=="media-start": ctx.pauseMedia(args[1])
    else:
      ctx.resumeMedia(args[1])
      try: discard ctx.child(@[wlrctl,"toplevel","focus","state:active"],1000)
      except CatchableError: discard
    return 0
  if args.len!=1 or args[0] notin ["break","long-break","end"]: return 2
  let kind=args[0]
  let event=getEnv("TOMAT_EVENT")
  require(validEvent(kind,event),"hook event does not match fixed action")
  let started=monoUs()
  if kind=="end" and event=="skip" and getEnv("TOMAT_PHASE") notin ["break","long_break"]: return 0
  var ctx=context(kind!="end",started)
  defer: ctx.closeContext()
  var lock=acquireLock(ctx.runtime)
  defer: lock.closeFd()
  if kind=="end":
    if ctx.overlayState() notin ["absent","inactive","failed"]:
      ctx.checked(@[systemctl,"--user","--quiet","--no-block","stop",unit],1500,[0,5])
    else:
      var pending=false
      for leaf in [mediaLeaf,"break-apps.json","break-overlay.active"]:
        let present=existsAt(ctx.state,leaf.cstring)
        require(present>=0,"unsafe overlay recovery state")
        pending=pending or present==1
      if pending: ctx.startOverlay(@["--recover"])
    return 0
  let configuration=configValues(readOwned(ctx.config,"config.toml",maxConfig,privateFile=false),kind)
  if not configuration.enabled: return 0
  let policy=ctx.evaluate(kind)
  if not policy.enabled: return 0
  let deadline=started+int64(configuration.seconds)*1000000
  if monoUs()>=deadline: return 0
  require(ctx.overlayState() in ["absent","inactive","failed"],"previous break is still being recovered")
  let flags=ord(policy.showTitle) or (ord(policy.showHelp) shl 1) or (ord(policy.pause) shl 2)
  ctx.startOverlay(@[kind,$configuration.seconds,$deadline,nonce(),$flags,hexBytes(policy.title)] & policy.apps)
  0

proc selfTest() =
  require(configValues("[timer]\nbreak=0.25\nlong_break=20\n","break") == (15,true),"TOML fractional duration")
  require(configValues("[display]\noverlays=false\n[timer]\nbreak=false\n","break") == (0,false),"disabled overlay")
  require(configValues("[timer]\nlong_break=20\n","long-break") == (1200,true),"TOML long break")
  var rejected=false
  try: discard configValues("[timer]\nbreak=true\n","break")
  except ValueError: rejected=true
  require(rejected,"TOML accepted boolean duration")
  var frame=newString(265)
  frame[0]='\1';frame[1]='\1';frame[5]='\1'
  for i,ch in "agenda": frame[6+i]=ch
  for i,ch in "Break": frame[136+i]=ch
  let policy=decodePolicy(frame)
  require(policy.enabled and policy.apps == @["agenda"] and policy.title=="Break","policy decoding")
  frame[20]='a'
  rejected=false
  try: discard decodePolicy(frame)
  except ValueError: rejected=true
  require(rejected,"nonzero policy padding")
  require(playingPlayers("good\tPlaying\nbad name\tPlaying\ngood\tPlaying\nother\tPaused\n") == @["good"],
          "player snapshot selection")
  let generation="0123456789abcdef0123456789abcdef"
  let journal= $(%*{"version":2,"nonce":generation,"players":["good"]})
  require(decodeSnapshot(journal,generation) == @["good"],"generation snapshot")
  for malformed in ["[]", "{}", "{\"version\":1,\"players\":[\"good\"]}",
      "{\"version\":2}", "{\"version\":2,\"players\":false}",
      "{\"version\":\"2\",\"players\":[]}"]:
    rejected=false
    try: discard decodeSnapshot(malformed,generation)
    except ValueError: rejected=true
    require(rejected,"malformed media snapshot accepted")
  rejected=false
  try: discard decodeSnapshot(journal,"1123456789abcdef0123456789abcdef")
  except ValueError: rejected=true
  require(rejected,"generation mismatch accepted")
  rejected=false
  try: discard decodeSnapshot(journal,"stale")
  except ValueError: rejected=true
  require(rejected,"unbound media recovery accepted")
  require(validEvent("break","break_start") and not validEvent("break","stop"),"event admission")
  let absent="Id=" & unit & "\nDescription=\nLoadState=not-found\nActiveState=inactive\nControlGroup=\n"
  require(decodeOverlayState(absent,1,Uid(1000))=="absent","absent overlay state")
  let loaded="Id=" & unit & "\nDescription=Labwc-tomat-break-overlay\nLoadState=loaded\nActiveState=active\n" &
    "ControlGroup=/user.slice/user-1000.slice/user@1000.service/app.slice/" & unit & "\n"
  require(decodeOverlayState(loaded,0,Uid(1000))=="active","owned overlay state")
  for bad in [loaded & "Id=" & unit & "\n",loaded.replace("Labwc-tomat-break-overlay","foreign"),
      loaded.replace("user@1000.service","user@1001.service"),loaded.replace("LoadState=loaded\n","")]:
    rejected=false
    try: discard decodeOverlayState(bad,0,Uid(1000))
    except ValueError: rejected=true
    require(rejected,"foreign or incomplete manager state accepted")

when isMainModule:
  try:
    let args=commandLineParams()
    if args == @["--installer-self-test"]:
      selfTest()
      quit(0)
    quit(run(args))
  except CatchableError as e:
    stderr.writeLine("labwc-tomat-hook: " & e.msg)
    quit(1)
