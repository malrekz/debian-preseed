## Read-only startup prerequisite for the managed NFS identity namespace.
## No mount, identity mutation, keyring write, module load or share traversal.
import std/[json, os, posix, strutils, tables]
from std/unicode import validateUtf8
import native_serialization, child_runner

const
  etcRoot = "__INSTALLER_PATH_DIR_ETC__"
  procRoot = "__INSTALLER_PATH_DIR_PROC__"
  sysRoot = "__INSTALLER_PATH_DIR_SYS__"
  nfsidmap = "__INSTALLER_PATH_DIR_USR__/sbin/nfsidmap"
  nfsconf = "__INSTALLER_PATH_DIR_USR__/sbin/nfsconf"
  fileLimit = 65536

let childEnvironment = @["PATH=__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin","LANG=C","LC_ALL=C"]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#ifndef O_PATH
#define O_PATH 010000000
#endif
#include <grp.h>
#include <pwd.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>

/* Open every component of a trusted local configuration path. Empty files
 * are meaningful for drop-in admission; only ENOENT on the final leaf
 * returns the optional-file sentinel. */
static int ni_read(const char *path, char *out, size_t cap) {
    size_t plen = path ? strnlen(path, 4096) : 4096;
    if (!path || path[0]!='/' || plen>=4096) return -1;
    char copy[4096];
    memcpy(copy,path+1,plen);
    int dir=open("/",O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if(dir<0)return -1;
    int fd=-1, result=-1;
    struct stat s, before, after;
    if(fstat(dir,&s)||s.st_uid!=0||(s.st_mode&022))goto done;
    char *part=copy;
    for(;;) {
        char *slash=strchr(part,'/');
        if(slash)*slash=0;
        if(!*part||!strcmp(part,".")||!strcmp(part,".."))goto done;
        if(!slash)break;
        int next=openat(dir,part,O_PATH|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if(next<0)goto done;
        close(dir);dir=next;
        if(fstat(dir,&s)||s.st_uid!=0||(s.st_mode&022))goto done;
        part=slash+1;
    }
    fd=openat(dir,part,O_RDONLY|O_CLOEXEC|O_NONBLOCK|O_NOFOLLOW);
    if(fd<0) { if(errno==ENOENT)result=-2; goto done; }
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_uid!=0||
       before.st_nlink!=1||(before.st_mode&022)||before.st_size<0||
       (uint64_t)before.st_size>=cap)goto done;
    size_t used=0;
    while(used<cap) {
        ssize_t got=read(fd,out+used,cap-used);
        if(got<0&&errno==EINTR)continue;
        if(got<0)goto done;
        if(!got)break;
        used+=(size_t)got;
    }
    if(used!=(size_t)before.st_size||fstat(fd,&after)||
       after.st_dev!=before.st_dev||after.st_ino!=before.st_ino||
       after.st_size!=before.st_size||
       after.st_mtim.tv_sec!=before.st_mtim.tv_sec||
       after.st_mtim.tv_nsec!=before.st_mtim.tv_nsec||
       after.st_ctim.tv_sec!=before.st_ctim.tv_sec||
       after.st_ctim.tv_nsec!=before.st_ctim.tv_nsec)goto done;
    result=(int)used;
done:
    if(fd>=0)close(fd);
    close(dir);
    return result;
}

/* Kernel attribute files do not report ordinary file sizes. The only callers
 * name the two fixed module parameters and two fixed AppArmor attributes. */
static int ni_attribute(const char *path, char *out, size_t cap) {
    int fd=open(path,O_RDONLY|O_NONBLOCK|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0)return errno==ENOENT?-2:-1;
    struct stat st;
    ssize_t n=-1;
    if(!fstat(fd,&st)&&S_ISREG(st.st_mode)) {
        do n=read(fd,out,cap);while(n<0&&errno==EINTR);
    }
    close(fd);
    return (int)n;
}
static int ni_directory(const char *path) {
    struct stat s;
    if(lstat(path,&s))return errno==ENOENT?0:-1;
    return S_ISDIR(s.st_mode)&&s.st_uid==0&&!(s.st_mode&022)?1:-1;
}

/* Reentrant, bounded NSS records; never enumerate all group providers.
 * The service has a hard start deadline even when a local NSS provider
 * fails to answer. */
static int ni_grow_buf(char **buf, char **heap, size_t *cap) {
    if (*cap >= 65536) return 0;
    char *next = malloc(65536);
    if (!next) return 0;
    free(*heap);
    *heap = next;
    *buf = next;
    *cap = 65536;
    return 1;
}
static int ni_account(const char *name,const char *home,uint32_t uid,
                      uint32_t gid,const char *group,uint32_t shared) {
    struct passwd account, reverse, anon, *pw=NULL;
    struct group managed, canonical, nobody, *gr=NULL;
    char sbuf[16384];
    char *heap=NULL; char *buf=sbuf; size_t cap=sizeof sbuf;
    int ok=0, rc=0;
    if(!uid||!gid||!shared||uid==65534||shared==65534)return 0;
    while((rc=getpwnam_r(name,&account,buf,cap,&pw))==ERANGE) {
        if(!ni_grow_buf(&buf,&heap,&cap))goto done;
    }
    if(rc||!pw||account.pw_uid!=uid||account.pw_gid!=gid||
       strcmp(account.pw_name,name)||strcmp(account.pw_dir,home))goto done;
    while((rc=getpwuid_r(uid,&reverse,buf,cap,&pw))==ERANGE) {
        if(!ni_grow_buf(&buf,&heap,&cap))goto done;
    }
    if(rc||!pw||strcmp(reverse.pw_name,name))goto done;
    while((rc=getgrnam_r(group,&managed,buf,cap,&gr))==ERANGE) {
        if(!ni_grow_buf(&buf,&heap,&cap))goto done;
    }
    if(rc||!gr||managed.gr_gid!=shared||strcmp(managed.gr_name,group))goto done;
    int member=gid==shared;
    size_t count=0;
    if(!managed.gr_mem)goto done;
    for(char **m=managed.gr_mem;*m;m++) {
        if(++count>4096||!strcmp(*m,"nobody"))goto done;
        if(!strcmp(*m,name))member=1;
    }
    if(!member)goto done;
    while((rc=getgrgid_r(shared,&canonical,buf,cap,&gr))==ERANGE) {
        if(!ni_grow_buf(&buf,&heap,&cap))goto done;
    }
    if(rc||!gr||canonical.gr_gid!=shared||strcmp(canonical.gr_name,group))goto done;
    while((rc=getpwnam_r("nobody",&anon,buf,cap,&pw))==ERANGE) {
        if(!ni_grow_buf(&buf,&heap,&cap))goto done;
    }
    if(rc||!pw||anon.pw_uid!=65534||anon.pw_gid!=65534||
       strcmp(anon.pw_name,"nobody"))goto done;
    while((rc=getgrnam_r("nogroup",&nobody,buf,cap,&gr))==ERANGE) {
        if(!ni_grow_buf(&buf,&heap,&cap))goto done;
    }
    if(rc||!gr||nobody.gr_gid!=65534)goto done;
    ok=1;
done:
    free(heap);
    return ok;
}
""".}
proc readRaw(path:cstring; output:pointer; cap:csize_t):cint {.importc:"ni_read",nodecl.}
proc attrRaw(path:cstring; output:pointer; cap:csize_t):cint {.importc:"ni_attribute",nodecl.}
proc directoryRaw(path:cstring):cint {.importc:"ni_directory",nodecl.}
proc accountRaw(name,home:cstring; uid,gid:uint32; group:cstring; shared:uint32):cint {.importc:"ni_account",nodecl.}

proc reject(reason:string) {.noreturn.} =
  raise newException(ValueError,reason)

proc readLocal(path:string; optional=false):string =
  result=newString(fileLimit+1)
  let n=readRaw(path.cstring,addr result[0],csize_t(result.len))
  if n == -2 and optional:return ""
  if n<0 or n>fileLimit:reject("untrusted or unavailable NFS configuration")
  result.setLen(int(n))
  if '\0' in result or validateUtf8(result) != -1:reject("invalid NFS configuration data")

proc attribute(path:string; limit:int; optional=false):string =
  result=newString(limit+1)
  let n=attrRaw(path.cstring,addr result[0],csize_t(result.len))
  if n == -2 and optional:return ""
  if n<=0 or n>limit:reject("unavailable NFS kernel attribute")
  result.setLen(int(n))
  if '\0' in result:reject("invalid NFS kernel attribute")

proc modeMatches(label,policy:string):bool =
  var selected=""
  for line in policy.splitLines():
    let row=line.splitWhitespace()
    if row.len==0 or row[0].startsWith("#"):continue
    if row.len!=4:return false
    if row[2]=="network-sharing":
      if selected.len!=0 or row[0] notin ["enforce","complain"] or
          row[1]!="required" or row[3]!="-":return false
      selected=row[0]
  selected.len>0 and label.strip()=="network-sharing-identity (" & selected & ")"

proc requireConfinement() =
  var label=attribute(procRoot & "/self/attr/apparmor/current",256,true)
  if label.len==0:label=attribute(procRoot & "/self/attr/current",256)
  if not modeMatches(label,readLocal(etcRoot & "/apparmor/modes.conf")):
    reject("managed NFS identity confinement required")

proc query(argv:seq[string]):string =
  let child=runChild(argv,childEnvironment,10000,maximum=fileLimit)
  if child.outcome!=childExited or child.status!=0:
    reject("NFS effective configuration query failed")
  child.output

proc textField(profile:JsonNode; key:string):string =
  if not profile.hasKey(key) or profile[key].kind!=JString:reject("invalid NFS profile field")
  result=profile[key].getStr()
  if result.len==0 or result.len>4096 or '\0' in result or '\n' in result or '\r' in result:
    reject("invalid NFS profile value")

proc numeric(value:string):uint32 =
  if value.len==0 or value.len>10:reject("invalid NFS numeric identity")
  var n=0'u64
  for ch in value:
    if ch notin {'0'..'9'}:reject("invalid NFS numeric identity")
    n=n*10+uint64(ord(ch)-ord('0'))
  if n==0 or n>=uint64(high(uint32)):reject("invalid NFS numeric identity")
  uint32(n)

proc activeLines(raw:string; semicolon=false):seq[string] =
  for line in raw.splitLines():
    let clean=line.strip()
    if clean.len==0 or clean.startsWith("#") or (semicolon and clean.startsWith(";")):continue
    result.add(clean)

type Ini = Table[string,Table[string,string]]

proc parseIni(raw:string):Ini =
  result=initTable[string,Table[string,string]]()
  var section=""
  for line in activeLines(raw,true):
    if line.startsWith("["):
      if line.len<3 or not line.endsWith("]"):reject("invalid NFS configuration section")
      section=line[1..^2]
      if section.len==0 or section=="DEFAULT" or result.hasKey(section):
        reject("duplicate or default NFS configuration section")
      result[section]=initTable[string,string]()
    else:
      var index=line.find('=')
      let colon=line.find(':')
      if index<0 or (colon>=0 and colon<index):index=colon
      if section.len==0 or index<=0:reject("invalid NFS configuration assignment")
      let key=line[0..<index].strip().toLowerAscii()
      if key.len==0 or result[section].hasKey(key):reject("duplicate NFS configuration key")
      result[section][key]=line[index+1..^1].strip()

proc singleValue(raw:string):string =
  # nfsconf may quote values in its effective configuration dump. Admit
  # only one literal value, not shell syntax or concatenated shell words.
  result=raw.strip()
  if result.len>=2 and result[0] in {'\'','"'} and result[^1]==result[0]:
    result=result[1..^2]
  for c in result:
    if c in {' ','\t','\n','\r','\'','"','\\','\0'}:reject("invalid effective NFS value")

proc exactMapping(raw,domain:string):bool =
  let ini=parseIni(raw)
  if ini.len!=3:return false
  let expected = [
    ("General", {"verbosity":"0","domain":domain,"no-strip":"none"}.toTable),
    ("Mapping", {"nobody-user":"nobody","nobody-group":"nogroup"}.toTable),
    ("Translation", {"method":"nsswitch"}.toTable)]
  for (section,fields) in expected:
    if not ini.hasKey(section) or ini[section]!=fields:return false
  true

proc daemonMatches(raw,threads,port:string):bool =
  let ini=parseIni(raw)
  for section,fields in ini:
    if section.toLowerAscii()=="exports" and fields.hasKey("rootdir") and
        singleValue(fields["rootdir"]) notin ["","/"]:return false
  let expected = [
    ("nfsd", {"threads":threads,"port":port,"tcp":"y","udp":"n","vers2":"n",
      "vers3":"n","vers4":"y","vers4.0":"n","vers4.1":"y","vers4.2":"y"}.toTable),
    ("mountd", {"manage-gids":"y","reverse-lookup":"n"}.toTable)]
  for (section,fields) in expected:
    if not ini.hasKey(section):return false
    for key,value in fields:
      if not ini[section].hasKey(key) or singleValue(ini[section][key])!=value:return false
  not ini["nfsd"].hasKey("rdma") and not ini["nfsd"].hasKey("rdma-port")

proc overrideFiles(directory,suffix:string):seq[string] =
  let exists=directoryRaw(directory.cstring)
  if exists<0:reject("unsafe NFS override directory")
  if exists==0:return
  var entries=0
  for kind,path in walkDir(directory,checkDir=true):
    inc entries
    if entries>4096:reject("oversized NFS override directory")
    if path.endsWith(suffix):
      if kind!=pcFile:reject("unsafe NFS override file")
      result.add(path)

proc check(config:JsonNode) =
  if config.kind!=JObject or not config.hasKey("version") or config["version"].kind!=JInt or
      config["version"].getInt()!=3 or not config.hasKey("profile") or
      config["profile"].kind!=JObject:reject("invalid NFS identity configuration")
  for key in ["server_enabled","client_enabled"]:
    if not config.hasKey(key) or config[key].kind!=JBool:reject("invalid NFS role")
  let server=config["server_enabled"].getBool()
  let client=config["client_enabled"].getBool()
  if not server and not client:reject("no enabled NFS role")
  let profile=config["profile"]
  let name=textField(profile,"ACCOUNT_USERNAME")
  let home=textField(profile,"ACCOUNT_HOME")
  let group=textField(profile,"NFS_SHARED_GROUP")
  if accountRaw(name.cstring,home.cstring,numeric(textField(profile,"NFS_ACCOUNT_UID")),
      numeric(textField(profile,"NFS_ACCOUNT_GID")),group.cstring,
      numeric(textField(profile,"NFS_SHARED_GID")))==0:
    reject("NFS account, group or anonymous identity changed")
  for path in overrideFiles(etcRoot & "/idmapd.conf.d",".conf"):
    if activeLines(readLocal(path),true).len!=0:reject("unmanaged idmapd override")
  let domain="sharing." & textField(profile,"SYSTEM_DOMAIN")
  if not exactMapping(readLocal(etcRoot & "/idmapd.conf"),domain) or
      query(@[nfsidmap,"-d"]).strip()!=domain:reject("NFS name-mapping policy changed")
  if client:
    const resolver = "create id_resolver * * " & nfsidmap & " -t 600 %k %d"
    if activeLines(readLocal(etcRoot & "/request-key.d/id_resolver.conf")) != @[resolver]:
      reject("NFS client identity upcall policy changed")
    for path in @[etcRoot & "/request-key.conf"] & overrideFiles(etcRoot & "/request-key.d",".conf"):
      if path==etcRoot & "/request-key.d/id_resolver.conf":continue
      for line in activeLines(readLocal(path,path==etcRoot & "/request-key.conf")):
        let words=line.splitWhitespace()
        if words.len>=2 and words[0..1] == @["create","id_resolver"]:
          reject("conflicting NFS identity handler")
  if server:
    if activeLines(readLocal(etcRoot & "/exports")) != @[textField(profile,"NFS_SERVER_EXPORTS")]:
      reject("managed NFS export policy changed")
    for path in overrideFiles(etcRoot & "/exports.d",".exports"):
      if activeLines(readLocal(path)).len!=0:reject("unmanaged NFS export override")
    if not daemonMatches(query(@[nfsconf,"--dump"]),textField(profile,"NFS_SERVER_THREADS"),
        textField(profile,"NFS_SERVER_PORT")):reject("effective NFS daemon policy changed")
  for (enabled,name) in [(client,"nfs"),(server,"nfsd")]:
    if enabled and attribute(sysRoot & "/module/" & name & "/parameters/nfs4_disable_idmapping",32).strip() notin ["N","0"]:
      reject("NFSv4 name mapping is disabled")

proc selfTest():int =
  if not modeMatches("network-sharing-identity (enforce)\n","enforce required network-sharing -\n"):return 1
  if modeMatches("network-sharing-identity (complain)","enforce required network-sharing -"):return 1
  if modeMatches("network-sharing-identity (enforce)","enforce required network-sharing -\nenforce required network-sharing -"):return 1
  let mapping="[General]\nVerbosity = 0\nDomain = sharing.example.org\nNo-Strip = none\n[Mapping]\nNobody-User=nobody\nNobody-Group=nogroup\n[Translation]\nMethod=nsswitch\n"
  if not exactMapping(mapping,"sharing.example.org") or exactMapping(mapping,"foreign.org"):return 1
  let daemon="[nfsd]\nthreads = '8'\nport = 2049\ntcp=y\nudp=n\nvers2=n\nvers3=n\nvers4=y\nvers4.0=n\nvers4.1=y\nvers4.2=y\n[mountd]\nmanage-gids=y\nreverse-lookup=n\n"
  if not daemonMatches(daemon,"8","2049") or daemonMatches(daemon.replace("vers3=n","vers3=y"),"8","2049"):return 1
  if daemonMatches(daemon & "[exports]\nrootdir=/other\n","8","2049"):return 1
  if daemonMatches(daemon.replace("vers3=n","vers3=n\nrdma=n"),"8","2049"):return 1
  for malformed in [mapping & "Method=static\n","[DEFAULT]\nkey=value","key=value"]:
    var rejected=false
    try:discard parseIni(malformed)
    except ValueError:rejected=true
    if not rejected:return 1
  0

proc main():int =
  if commandLineParams() == @["--installer-self-test"]:return selfTest()
  if paramCount()!=0 or getuid()!=0 or geteuid()!=0:return 1
  requireConfinement()
  stderr.writeLine("event=network_sharing_identity status=checking")
  check(parseManagedJson(readLocal(etcRoot & "/network-sharing/config.json"),fileLimit))
  stderr.writeLine("event=network_sharing_identity status=verified")
  0

when isMainModule:
  try:quit(main())
  except CatchableError as err:
    stderr.writeLine("network-sharing-identity: " & err.msg)
    quit(1)
