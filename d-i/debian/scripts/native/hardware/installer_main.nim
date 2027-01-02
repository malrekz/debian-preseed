## Offline installer configuration producer. No hardware, service, D-Bus or
## installed file mutation. The existing authenticated asset publisher owns
## publication and the ownership inventory; this program only produces
## private, fully validated candidate bytes and a bounded manifest.
import std/[os,posix,strutils]
import selection, transaction, installer_policy, installer_plan

const
  temporary="__INSTALLER_PATH_DIR_TMP__"
  defaults="__INSTALLER_PATH_DIR_VAR_LIB_INSTALLER_STATE__/primary-defaults/desktop"
  skel="__INSTALLER_PATH_DIR_ETC_SKEL_DESKTOP__"
  batteryLeaf="/.config/waybar/modules/battery"

{.emit: """
#include <errno.h>
#include <fcntl.h>
#ifndef O_PATH
#define O_PATH 010000000
#endif
#include <limits.h>
#include <pwd.h>
#include <stdint.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

static int ht_plan_component(const char *name) {
    if (!*name || !strcmp(name,".") || !strcmp(name,"..")) return 0;
    for (const char *p=name;*p;p++) {
        unsigned char c=(unsigned char)*p;
        if (c<33 || c>126 || c=='/' || c=='|') return 0;
    }
    return 1;
}
static int ht_plan_dir(const char *path,const char *temporary) {
    if (path[0]!='/' || strlen(path)>=PATH_MAX) return -1;
    int fd=open("/",(path[1]?O_PATH:O_RDONLY)|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0) return -1;
    struct stat st;
    if(fstat(fd,&st) || st.st_uid || st.st_gid || st.st_mode&0022) {close(fd);return -1;}
    char prefix[PATH_MAX]="/";
    size_t used=1;
    const char *part=path+1;
    while (*part) {
        const char *end=strchr(part,'/');
        size_t n=end?(size_t)(end-part):strlen(part);
        if (!n || n>NAME_MAX || used+n+2>sizeof prefix) {close(fd);return -1;}
        char leaf[NAME_MAX+1];
        memcpy(leaf,part,n);leaf[n]=0;
        if(!ht_plan_component(leaf)){close(fd);return -1;}
        if(used>1)prefix[used++]='/';
        memcpy(prefix+used,leaf,n+1);used+=n;
        int next=openat(fd,leaf,((end&&end[1])?O_PATH:O_RDONLY)|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        close(fd);
        if(next<0)return -1;
        fd=next;
        if(fstat(fd,&st) || !S_ISDIR(st.st_mode) || st.st_uid || st.st_gid ||
           ((st.st_mode&0022) && (strcmp(prefix,temporary) || !(st.st_mode&S_ISVTX)))) {
            close(fd);return -1;
        }
        part=end?end+1:part+n;
    }
    return fd;
}
static int ht_plan_stage(const char *path,const char *temporary) {
    int fd=ht_plan_dir(path,temporary);
    if(fd<0)return -1;
    struct stat st;
    if(fstat(fd,&st) || (st.st_mode&07777)!=0700) {close(fd);return -1;}
    return fd;
}
static int ht_plan_read(const char *path,const char *temporary,void *buffer,size_t size) {
    size_t path_len=strnlen(path,PATH_MAX);
    if(path[0]!='/' || path_len>=PATH_MAX) return -1;
    char parent[PATH_MAX];
    memcpy(parent,path,path_len+1);
    char *leaf=strrchr(parent,'/');
    if(!leaf || !ht_plan_component(leaf+1) || leaf==parent) return -1;
    *leaf++=0;
    int dir=ht_plan_dir(parent,temporary);
    if(dir<0)return -1;
    int fd=openat(dir,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    int saved=errno;
    close(dir);
    if(fd<0)return saved==ENOENT?-2:-1;
    struct stat before,after;
    if(fstat(fd,&before) || !S_ISREG(before.st_mode) || before.st_uid ||
       before.st_gid || before.st_nlink!=1 || before.st_mode&0022 ||
       before.st_size<0 || (uintmax_t)before.st_size>=size) {close(fd);return -1;}
    size_t used=0;
    while(used<size) {
        ssize_t n=read(fd,(char *)buffer+used,size-used);
        if(n<0 && errno==EINTR)continue;
        if(n<0){close(fd);return -1;}
        if(!n)break;
        used+=(size_t)n;
    }
    if(fstat(fd,&after) || after.st_dev!=before.st_dev || after.st_ino!=before.st_ino ||
       after.st_size!=before.st_size || (uintmax_t)after.st_size!=used ||
       before.st_mtim.tv_sec!=after.st_mtim.tv_sec || before.st_mtim.tv_nsec!=after.st_mtim.tv_nsec ||
       before.st_ctim.tv_sec!=after.st_ctim.tv_sec || before.st_ctim.tv_nsec!=after.st_ctim.tv_nsec) {
        close(fd);return -1;
    }
    close(fd);return (int)used;
}
static int ht_plan_account(const char *name,uint32_t *uid,uint32_t *gid) {
    struct passwd pw,*found=NULL;char buffer[16384];
    if(getpwnam_r(name,&pw,buffer,sizeof buffer,&found) || !found ||
       pw.pw_uid<1000 || pw.pw_uid>=2147483648u || pw.pw_gid>=2147483648u)return -1;
    *uid=pw.pw_uid;*gid=pw.pw_gid;return 0;
}
static int ht_plan_write(int dir,const char *leaf,const void *data,size_t size) {
    if(!ht_plan_component(leaf) || size>2097152)return -1;
    int fd=openat(dir,leaf,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return -1;
    size_t offset=0;
    while(offset<size) {
        ssize_t n=write(fd,(const char *)data+offset,size-offset);
        if(n<0 && errno==EINTR)continue;
        if(n<=0){close(fd);unlinkat(dir,leaf,0);return -1;}
        offset+=(size_t)n;
    }
    if(close(fd)){unlinkat(dir,leaf,0);return -1;}
    return 0;
}
""".}
proc openStage(path,temporary:cstring):cint {.importc:"ht_plan_stage",nodecl.}
proc readTrusted(path,temporary:cstring; buffer:pointer; size:csize_t):cint {.importc:"ht_plan_read",nodecl.}
proc lookupAccount(name:cstring; uid,gid:ptr uint32):cint {.importc:"ht_plan_account",nodecl.}
proc writeStage(dir:cint; leaf:cstring; data:pointer; size:csize_t):cint {.importc:"ht_plan_write",nodecl.}

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc readInput(path:string; maximum:int; optional=false):tuple[present:bool,content:string] =
  if maximum notin 1..2*1024*1024: fail("invalid installer input budget")
  var buffer=newString(maximum+1)
  let n=readTrusted(path.cstring,temporary.cstring,addr buffer[0],csize_t(buffer.len))
  if n == -2 and optional: return (false,"")
  if n<0 or int(n)>maximum: fail("unsafe or unavailable installer input: " & path)
  buffer.setLen(int(n))
  (true,buffer)

proc stageName(path:string):bool =
  let prefix=temporary & "/installer-hardware-tuning."
  if not path.startsWith(prefix) or path.len!=prefix.len+6: return false
  for ch in path[prefix.len..^1]:
    if ch notin {'A'..'Z','a'..'z','0'..'9'}: return false
  true

proc main():int =
  let args=commandLineParams()
  if args.len notin 5..6 or args[0]!="--plan" or args[3] notin ["desktop","server"]: return 2
  if getuid()!=0 or geteuid()!=0 or getgid()!=0 or getegid()!=0: return 2
  if not stageName(args[1]) or args[2].len notin 1..64: return 2
  for ch in args[2]:
    if ch notin {'a'..'z','A'..'Z','0'..'9','-','_','.','$'}: return 2
  var vendors:set[Vendor]
  for i in 4..<args.len:
    let vendor=parseVendor(args[i])
    if vendor in vendors: return 2
    vendors.incl(vendor)
  let stage=args[1]
  let fd=openStage(stage.cstring,temporary.cstring)
  if fd<0: fail("installer configuration requires a private target stage")
  defer: discard posix.close(fd)
  var uid,gid:uint32
  if lookupAccount(args[2].cstring,addr uid,addr gid)!=0: fail("configured operator not found")
  let policy=compileInstallPolicy(parseEnvironment(readInput(stage/"policy.env",256*1024).content),
    uid,args[3],vendors)
  let reader:TemplateReader=proc(relative:string):string =
    let path=stage/"templates"/relative
    let tmpl=readInput(path & ".tmpl",256*1024,optional=true)
    if tmpl.present: return tmpl.content
    readInput(path,256*1024).content
  var skelRaw,accountRaw:string
  if args[3]=="desktop":
    skelRaw=readInput(skel & batteryLeaf,2*1024*1024).content
    accountRaw=readInput(defaults & batteryLeaf,2*1024*1024).content
  let plan=makeInstallPlan(policy,uid,gid,reader,defaults,skelRaw,accountRaw)
  if plan.assets.len notin 1..128 or plan.links.len notin 2..3: fail("invalid publication plan size")
  var total=0
  var manifest:string
  for i,asset in plan.assets:
    total+=asset.content.len
    if asset.content.len>2*1024*1024 or total>8*1024*1024 or
        asset.mode notin [0o600,0o644]: fail("invalid publication image")
    for ch in asset.destination:
      if ch notin {'A'..'Z','a'..'z','0'..'9','/','_','-','.','@','+'}: fail("invalid publication path")
    let leaf="asset-" & $i
    let payload=if asset.content.len>0: cast[pointer](unsafeAddr asset.content[0]) else: nil
    if writeStage(fd,leaf.cstring,payload,csize_t(asset.content.len))!=0:
      fail("private configuration candidate creation failed")
    manifest.add("asset|" & (if asset.mode==0o600: "0600" else: "0644") &
      "|" & asset.destination & "|" & leaf & "\n")
  for link in plan.links:
    manifest.add("enable|" & link.unit & "||\n")
  stdout.write(manifest)
  stdout.flushFile()
  0

when isMainModule:
  try: quit(main())
  except CatchableError as exc:
    stderr.writeLine("native hardware installer: " & exc.msg[0..<min(exc.msg.len,8192)])
    quit(1)
