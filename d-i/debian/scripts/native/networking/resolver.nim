## Bounded resolver projection and sealed per-launch identity data.
## Only the trusted broker policy supplies the nameserver; host resolver
## snapshots contribute search suffixes, never nameservers or options.
import std/[posix,strutils]
import native_descriptors

const
  resolverDirectory* = "__INSTALLER_PATH_DIR_RUN__/systemd/resolve"
  maxResolverBytes* = 65536
  resolverDestination* = "__INSTALLER_PATH_DIR_ETC__/resolv.conf"
  resolverStubTarget* = resolverDirectory & "/stub-resolv.conf"
  resolverDirectTarget* = resolverDirectory & "/resolv.conf"
  torNoDns* = "# Tor Browser transport uses relay IPs; host DNS is disabled.\n"

type
  DataMount = object
    destination: string
    descriptor: cint
  IdentityKind = enum
    resolverOnly, disposableIdentity, chatgptIdentity
  NamedResolver* = object
    kind: IdentityKind
    files: seq[DataMount]

proc reject() {.noreturn.} =
  raise newException(ValueError,"native sandbox resolver rejected")

proc validDomain(domain: string): bool =
  if domain == ".": return true
  if domain.len notin 1..254: return false
  let value = if domain.endsWith("."): domain[0..^2] else: domain
  for label in value.split('.'):
    if label.len notin 1..63 or label[0]=='-' or label[^1]=='-': return false
    for ch in label:
      if ch notin {'a'..'z','A'..'Z','0'..'9','_','-'}: return false
  true

proc validateResolver*(raw: string; online: bool; dns: string) =
  if not online:
    if raw != "# Networking is disabled.\n": reject()
    return
  let base = "nameserver " & dns & "\noptions timeout:2 attempts:3\n"
  if raw == base: return
  if not raw.startsWith(base & "search ") or not raw.endsWith("\n"): reject()
  let suffix = raw[base.len+7..^2]
  let domains = suffix.split(' ')
  if domains.len notin 1..32: reject()
  for domain in domains:
    if not validDomain(domain): reject()

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/random.h>
#include <unistd.h>
#include <glib.h>

static int resolver_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino&&a->st_mode==b->st_mode&&
           a->st_uid==b->st_uid&&a->st_gid==b->st_gid&&a->st_nlink==b->st_nlink&&
           a->st_size==b->st_size&&a->st_mtim.tv_sec==b->st_mtim.tv_sec&&
           a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&a->st_ctim.tv_sec==b->st_ctim.tv_sec&&
           a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
/* Read one snapshot of resolved's generated stub, never /etc/resolv.conf
 * or a caller-selected resolver file. Missing snapshots are legitimate;
 * malformed ownership, mutation during read and unsafe objects are not. */
static int configured_read_resolver(const char *directory,char *out,size_t cap) {
    const char *leaf="stub-resolv.conf";
    int dir=open(directory,O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(dir<0)return errno==ENOENT?0:-1;
    struct stat parent,before,after,named;
    int fd=-1,result=-1;
    if(fstat(dir,&parent)||!S_ISDIR(parent.st_mode)||(parent.st_mode&0022))goto done;
    fd=openat(dir,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0) { if(errno==ENOENT)result=0; goto done; }
    if(fstat(fd,&before)||!S_ISREG(before.st_mode)||before.st_nlink!=1||
       before.st_uid!=parent.st_uid||before.st_gid!=parent.st_gid||
       (before.st_mode&0022)||before.st_size<0||(uintmax_t)before.st_size>=cap)goto done;
    size_t used=0;
    while(used<cap) {
        ssize_t n=read(fd,out+used,cap-used);
        if(n<0&&errno==EINTR)continue;
        if(n<0)goto done;
        if(!n)break;
        used+=(size_t)n;
    }
    if(used>=cap||used!=(size_t)before.st_size||fstat(fd,&after)||
       fstatat(dir,leaf,&named,AT_SYMLINK_NOFOLLOW)||
       !resolver_same(&before,&after)||!resolver_same(&after,&named)||
       lstat(directory,&named)||named.st_dev!=parent.st_dev||named.st_ino!=parent.st_ino||
       named.st_mode!=parent.st_mode||named.st_uid!=parent.st_uid||named.st_gid!=parent.st_gid||
       memchr(out,0,used)||!g_utf8_validate(out,used,NULL))goto done;
    result=(int)used;
done:
    if(fd>=0)close(fd);
    close(dir);
    return result;
}
static int configured_idna(const char *name,char *out,size_t cap) {
    gchar *ascii=g_hostname_to_ascii(name);
    if(!ascii)return -1;
    size_t n=strlen(ascii);
    int valid=n>0&&n<cap;
    if(valid)memcpy(out,ascii,n+1);
    g_free(ascii);
    return valid?(int)n:-1;
}

static int named_sha256(const unsigned char *data,size_t size,char *out) {
    gchar *hex=g_compute_checksum_for_data(G_CHECKSUM_SHA256,data,size);
    if(!hex)return 0;
    int ok=strlen(hex)==64;
    if(ok)memcpy(out,hex,64);
    g_free(hex);
    return ok;
}
static int resolver_readlink_target(const char *path,char *out,size_t cap) {
    struct stat st;
    if(lstat(path,&st)!=0)return errno==ENOENT?0:-1;
    if(S_ISREG(st.st_mode))return 0;
    if(!S_ISLNK(st.st_mode)||cap<2)return -1;
    ssize_t n=readlink(path,out,cap-1);
    if(n<=0||(size_t)n>=cap-1)return -1;
    out[n]='\0';
    return (int)n;
}
static int named_random_identity(unsigned char *out,size_t cap) {
    if(cap!=32)return -1;
    size_t used=0;
    while(used<cap) {
        ssize_t n=getrandom(out+used,cap-used,GRND_NONBLOCK);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return -1;
        used+=(size_t)n;
    }
    /* Preserve the previous UUIDv4 machine-id shape. */
    out[6]=(out[6]&15)|64;
    out[8]=(out[8]&63)|128;
    return 0;
}
""".}
proc resolverRaw(directory:cstring; output:pointer; cap:csize_t):cint
  {.importc:"configured_read_resolver",nodecl.}
proc idnaRaw(name:cstring; output:pointer; cap:csize_t):cint
  {.importc:"configured_idna",nodecl.}
proc resolverReadlinkRaw(path:cstring; output:pointer; cap:csize_t):cint
  {.importc:"resolver_readlink_target",nodecl.}

proc validResolverMountTarget*(target:string):bool =
  target in [resolverDestination,resolverStubTarget,resolverDirectTarget]

proc classifyResolverLinkTarget*(linkTarget:string):string =
  case linkTarget
  of "../run/systemd/resolve/stub-resolv.conf",resolverStubTarget:
    resolverStubTarget
  of "../run/systemd/resolve/resolv.conf",resolverDirectTarget:
    resolverDirectTarget
  else:
    reject()

proc resolveHostResolverMountTarget*(path=resolverDestination):string =
  ## Return the concrete non-symlink mount destination for Bubblewrap on a
  ## host-root bind (--bind / / or --dev-bind / /). Regular /etc/resolv.conf
  ## mounts in place; systemd-resolved symlinks mount onto their fixed target
  ## under /run/systemd/resolve/. Arbitrary symlink targets fail closed.
  var buf:array[512,char]
  let n=resolverReadlinkRaw(path.cstring,addr buf[0],csize_t(buf.len))
  if n<0:reject()
  if n==0:return resolverDestination
  var linkTarget=newString(int(n))
  copyMem(addr linkTarget[0],addr buf[0],int(n))
  classifyResolverLinkTarget(linkTarget)

proc resolverFromSnapshot*(raw,dns:string):string =
  if raw.len>maxResolverBytes or '\0' in raw:reject()
  result="nameserver " & dns & "\noptions timeout:2 attempts:3\n"
  var domains:seq[string]
  for line in raw.splitLines():
    let comment=line.find('#')
    let words=(if comment<0:line else:line[0..<comment]).splitWhitespace()
    if words.len==0 or words[0]!="search":continue
    if words.len>33:reject()
    domains.setLen(0)
    for index in 1..<words.len:
      var domain=words[index]
      # systemd-resolved usually emits ASCII A-labels. Retain the previous
      # adapter's international domain support, using the existing GLib ABI.
      var nonAscii=false
      for ch in domain:
        if ord(ch)>127:nonAscii=true
      if nonAscii:
        var ascii=newString(255)
        let count=idnaRaw(domain.cstring,addr ascii[0],csize_t(ascii.len))
        if count<=0:reject()
        ascii.setLen(int(count))
        domain=ascii
      if not validDomain(domain):reject()
      domains.add(domain)
  if domains.len>0:result.add("search " & domains.join(" ") & "\n")
  validateResolver(result,true,dns)

proc readConfiguredResolver*(online:bool; dns:string; directory=resolverDirectory):string =
  if not online:return "# Networking is disabled.\n"
  var raw=newString(maxResolverBytes+1)
  let count=resolverRaw(directory.cstring,addr raw[0],csize_t(raw.len))
  if count<0 or count>maxResolverBytes:reject()
  raw.setLen(int(count))
  resolverFromSnapshot(raw,dns)

proc readHostResolver*(directory=resolverDirectory):string =
  # The installer configures systemd-resolved's loopback stub as the host
  # resolver. Reuse its securely read snapshot inside shared networking,
  # without copying broker DNS settings or dereferencing arbitrary paths.
  var raw=newString(maxResolverBytes+1)
  let count=resolverRaw(directory.cstring,addr raw[0],csize_t(raw.len))
  if count<0 or count>maxResolverBytes:reject()
  if count==0:return "nameserver 127.0.0.53\n"
  raw.setLen(int(count))
  raw

proc randomIdentityRaw(output:pointer; cap:csize_t):cint
  {.importc:"named_random_identity",nodecl.}

proc namedResolverContents*(app:string; online:bool; dns:string; directory=resolverDirectory):string =
  if app=="tor-browser":return torNoDns
  readConfiguredResolver(online,dns,directory)

proc addDataMount(resource:var NamedResolver; destination,content:string; maximum:int;
                  allowEmpty = false) =
  if '\0' in content:reject()
  resource.files.add(DataMount(destination:destination,
    descriptor:createSealedData(content,maximum,allowEmpty)))

proc createNamedResolver*(content:string):NamedResolver =
  ## The resolver has no host pathname. The native sandbox supplies the
  ## immutable data through its exact Bubblewrap child descriptor set.
  addDataMount(result,resolverDestination,content,maxResolverBytes)

proc closeNamedResolver*(resource:var NamedResolver):bool =
  result=true
  for file in resource.files.mitems:
    if file.descriptor>=3:
      if posix.close(file.descriptor)!=0:result=false
      file.descriptor = -1
  resource.files.setLen(0)
  resource.kind=resolverOnly

const privacyIdentityMounts = [
  "__INSTALLER_PATH_DIR_ETC__/machine-id",
  "__INSTALLER_PATH_DIR_VAR_LIB__/dbus/machine-id",
  "__INSTALLER_PATH_DIR_ETC__/hostname",
  "__INSTALLER_PATH_DIR_ETC__/passwd",
  "__INSTALLER_PATH_DIR_ETC__/group",
  "__INSTALLER_PATH_DIR_ETC__/hosts",
  "__INSTALLER_PATH_DIR_ETC__/nsswitch.conf"]

proc randomHex(data:openArray[byte]):string =
  const digits="0123456789abcdef"
  result=newString(data.len*2)
  for i,b in data:
    result[2*i]=digits[int(b shr 4)]
    result[2*i+1]=digits[int(b and 15)]

proc preparePrivacyIdentity*(resource:var NamedResolver; uid,gid:uint32; home:string):string =
  ## The disposable identity comes from the kernel RNG, not ambient host data.
  if resource.kind!=resolverOnly or resource.files.len!=1 or uid==0 or
      home.len notin 2..4096 or home[0]!='/' or '\0' in home or
      ':' in home or '\n' in home or '\r' in home:reject()
  var entropy:array[32,byte]
  if randomIdentityRaw(addr entropy[0],csize_t(entropy.len))!=0:
    raise newException(IOError,"cannot obtain disposable sandbox identity")
  let machine=randomHex(entropy.toOpenArray(0,15))
  result="pure-" & randomHex(entropy.toOpenArray(16,21))
  let contents = [
    machine & "\n",
    machine & "\n",
    result & "\n",
    "user:x:" & $uid & ":" & $gid & ":Sandbox User:" & home & ":/bin/sh\n",
    "user:x:" & $gid & ":\n",
    "127.0.0.1 localhost\n::1 localhost\n127.0.1.1 " & result & "\n",
    "passwd: files\ngroup: files\nshadow: files\ngshadow: files\n" &
      "hosts: files dns\nnetworks: files dns\nprotocols: files\nservices: files\n" &
      "ethers: files\nrpc: files\nnetgroup: files\n"]
  # The two machine-id destinations have identical bytes but distinct
  # open file descriptions: Bubblewrap consumes each descriptor once.
  for i,target in privacyIdentityMounts:
    addDataMount(resource,target,contents[i],4096)
  resource.kind=disposableIdentity

const
  chatgptExtraMounts = [
    "__INSTALLER_PATH_DIR_PROC__/sys/kernel/random/boot_id",
    "__INSTALLER_PATH_DIR_PROC__/sys/kernel/hostname",
    "__INSTALLER_PATH_DIR_PROC__/cmdline"]
  chatgptProcMasks* = [
    "__INSTALLER_PATH_DIR_PROC__/diskstats",
    "__INSTALLER_PATH_DIR_PROC__/interrupts",
    "__INSTALLER_PATH_DIR_PROC__/iomem",
    "__INSTALLER_PATH_DIR_PROC__/ioports",
    "__INSTALLER_PATH_DIR_PROC__/kallsyms",
    "__INSTALLER_PATH_DIR_PROC__/modules",
    "__INSTALLER_PATH_DIR_PROC__/partitions"]

proc sha256Raw(data:pointer; size:csize_t; output:pointer):cint
  {.importc:"named_sha256",nodecl.}

proc sha256(data:string):string =
  if data.len==0:reject()
  result=newString(64)
  if sha256Raw(unsafeAddr data[0],csize_t(data.len),addr result[0])==0:reject()

proc decodeHex(raw:string):string =
  if raw.len mod 2!=0:reject()
  result=newString(raw.len div 2)
  for ch in raw:
    if ch notin {'0'..'9','a'..'f'}:reject()
  for i in 0..<result.len:
    result[i]=char(parseHexInt(raw[2*i..2*i+1]))

proc stableChatgptIdentity*(raw:string; uid:uint32):tuple[machine,boot,hostname:string] =
  ## Preserve the exact v1 identity derivation; changing the encoding or
  ## domain would invalidate the vendor's existing persistent identity.
  if raw.len notin 1..64 or uid==0:reject()
  let machine=raw.strip()
  if machine.len!=32:reject()
  var seed="labwc-app/chatgpt-identity/v1\0" & decodeHex(machine) & "\0"
  for i in countdown(7,0):
    seed.add(char((uint64(uid) shr (i*8)) and 255'u64))
  seed=decodeHex(sha256(seed))
  result.machine=sha256(seed & "\0machine-id")[0..31]
  var boot=sha256(seed & "\0boot-id")[0..31]
  boot[12]='5'
  boot[16]="89ab"[parseHexInt($boot[16]) and 3]
  result.boot=boot[0..7] & "-" & boot[8..11] & "-" & boot[12..15] & "-" &
    boot[16..19] & "-" & boot[20..31]
  result.hostname="chatgpt-" & result.machine[0..11]

proc prepareChatgptIdentity*(resource:var NamedResolver; raw:string; uid,gid:uint32;
                            home,shell:string; masks:openArray[string]):string =
  if resource.kind!=resolverOnly or resource.files.len!=1 or
      home.len notin 2..4096 or home[0]!='/' or '\0' in home or
      ':' in home or '\n' in home or '\r' in home or
      shell notin ["/bin/sh","/bin/zsh"]:reject()
  let identity=stableChatgptIdentity(raw,uid)
  # Admit a sorted subset of the fixed optional kernel-file masks before
  # creating anything. Their absence is a kernel capability difference.
  var previous = -1
  for path in masks:
    let index=chatgptProcMasks.find(path)
    if index<0 or index<=previous:reject()
    previous=index
  result=identity.hostname
  let contents = [
    identity.machine & "\n",
    identity.machine & "\n",
    result & "\n",
    "root:x:0:0:root:__INSTALLER_PATH_DIR_ROOT_HOME__:__INSTALLER_PATH_DIR_USR__/sbin/nologin\n" &
      "developer:x:" & $uid & ":" & $gid & ":Managed Developer:" & home & ":" & shell & "\n",
    "root:x:0:\ndeveloper:x:" & $gid & ":developer\n",
    "127.0.0.1 localhost\n127.0.1.1 " & result & "\n::1 localhost ip6-localhost ip6-loopback\n",
    "passwd: files\ngroup: files\nshadow: files\ngshadow: files\n" &
      "hosts: files dns\nnetworks: files dns\nprotocols: files\nservices: files\n" &
      "ethers: files\nrpc: files\nnetgroup: files\n"]
  for i,target in privacyIdentityMounts:
    addDataMount(resource,target,contents[i],8192)
  let extra = [identity.boot & "\n",result & "\n","root=__INSTALLER_PATH_DIR_DEV__/mapper/root ro quiet\n"]
  for i,target in chatgptExtraMounts:
    addDataMount(resource,target,extra[i],4096)
  for target in masks:
    addDataMount(resource,target,"",1,true)
  resource.kind=chatgptIdentity

proc namedResourceDescriptors*(resource:NamedResolver):seq[cint] =
  let fixed=1+privacyIdentityMounts.len+chatgptExtraMounts.len
  case resource.kind
  of resolverOnly:
    if resource.files.len!=1:reject()
  of disposableIdentity:
    if resource.files.len!=1+privacyIdentityMounts.len:reject()
  of chatgptIdentity:
    if resource.files.len notin fixed..fixed+chatgptProcMasks.len:reject()
  for file in resource.files:
    if file.descriptor<3 or file.descriptor in result:reject()
    result.add(file.descriptor)

proc namedResourceArguments*(resource:NamedResolver; mounts:openArray[string]):seq[string] =
  ## Called only after ordinary caller mount grammar admission. A closed
  ## list of native-owned destinations is not an external fd-mount option.
  discard namedResourceDescriptors(resource)
  if resource.files[0].destination!=resolverDestination:reject()
  if resource.kind!=resolverOnly:
    for i,target in privacyIdentityMounts:
      if resource.files[i+1].destination!=target:reject()
  if resource.kind==chatgptIdentity:
    let start=1+privacyIdentityMounts.len
    for i,target in chatgptExtraMounts:
      if resource.files[start+i].destination!=target:reject()
    var previous = -1
    for index in start+chatgptExtraMounts.len..<resource.files.len:
      let current=chatgptProcMasks.find(resource.files[index].destination)
      if current<0 or current<=previous:reject()
      previous=current
  var i=0
  while i<mounts.len:
    let option=mounts[i]
    let width=case option
      of "--dir","--tmpfs":2
      of "--chmod","--bind","--bind-try","--ro-bind","--ro-bind-try",
         "--dev-bind","--dev-bind-try":3
      else:reject()
    if i+width>mounts.len:reject()
    let destination=mounts[i+width-1]
    for file in resource.files:
      let target=file.destination
      if destination==target or destination.startsWith(target & "/"):reject()
      if option.endsWith("bind") or option.endsWith("bind-try"):
        if destination=="/" or target.startsWith(destination & "/"):reject()
    inc i,width
  for file in resource.files:
    result.add(["--ro-bind-data",$file.descriptor,file.destination])
