# Rootless OCI adapter: normalize only an omitted/empty cgroupsPath.
# Keep the original JSON bytes, inherited descriptors and runtime argv.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native OCI adapter target".}
import std/[os, posix, sets, strutils]
from std/unicode import Rune, toUTF8, validateUtf8

const
  crun = "__INSTALLER_PATH_DIR_USR__/bin/crun"
  parent = "/system.slice/podman-devops.service"
  cgroupRoot = "__INSTALLER_PATH_DIR_SYS__/fs/cgroup"
  membership = "__INSTALLER_PATH_DIR_PROC__/self/cgroup"
  roots = ["__INSTALLER_PATH_DIR_POOL__/podman/storage",
           "__INSTALLER_PATH_DIR_POOL__/podman/tmp",
           "__INSTALLER_PATH_DIR_RUN__/podman-devops/containers",
           "__INSTALLER_PATH_DIR_RUN__/podman-devops/libpod/tmp"]
  maxBytes = 16*1024*1024
  globalValues = ["--root","--log","--log-format","--log-level","--cgroup-manager"]
  globalFlags = ["--debug","--systemd-cgroup","--no-pivot"]
  queries = ["--help","--usage","--version","-?","-h","-V"]
  createValues = ["--bundle","-b","--config","--console-socket","--pid-file","--preserve-fds","--pidfd-socket"]
  createFlags = ["--no-new-keyring","--no-pivot","--detach","--no-subreaper"]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#ifndef O_PATH
#define O_PATH 010000000
#endif
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
static struct stat oci_original;

static int oci_directory(const char *path,int private) {
    if (path[0]!='/') return -1;
    const char *p=path+1;
    while (*p=='/') ++p;
    int fd=open("/",(*p?O_PATH:O_RDONLY)|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    while (fd>=0 && *p) {
        while (*p=='/') ++p;
        if (!*p) break;
        const char *slash=strchr(p,'/');
        size_t n=slash?(size_t)(slash-p):strlen(p);
        char part[256];
        if (!n || n>=sizeof part || (n==1 && p[0]=='.') ||
            (n==2 && p[0]=='.' && p[1]=='.')) { close(fd);fd=-1;break; }
        memcpy(part,p,n);part[n]=0;
        const char *rest=slash?slash+1:"";
        while (*rest=='/') ++rest;
        int next=openat(fd,part,(*rest?O_PATH:O_RDONLY)|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
        close(fd);fd=next;
        p=rest;
    }
    if (fd>=0) {
        struct stat st;
        if (fstat(fd,&st) || st.st_uid!=geteuid() || (private && (st.st_mode&0022))) {
            close(fd);fd=-1;
        }
    }
    return fd;
}
static int oci_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino &&
        a->st_mode==b->st_mode && a->st_uid==b->st_uid && a->st_gid==b->st_gid &&
        a->st_nlink==b->st_nlink && a->st_size==b->st_size &&
        a->st_mtim.tv_sec==b->st_mtim.tv_sec && a->st_mtim.tv_nsec==b->st_mtim.tv_nsec &&
        a->st_ctim.tv_sec==b->st_ctim.tv_sec && a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
/* Read at most cap bytes plus the caller's single overflow byte. */
static ssize_t oci_read(int fd,char *out,size_t cap) {
    size_t used=0;unsigned interrupted=0;
    while (used<cap) {
        ssize_t n=read(fd,out+used,cap-used);
        if (n<0 && errno==EINTR && ++interrupted<64) continue;
        if (n<0) return -1;
        if (!n) return (ssize_t)used;
        used+=(size_t)n;
    }
    return (ssize_t)used;
}
static int oci_unchanged(int directory,const char *name,int fd) {
    struct stat held,named;
    return fstat(fd,&held)==0 && fstatat(directory,name,&named,AT_SYMLINK_NOFOLLOW)==0 &&
           oci_same(&held,&oci_original) && oci_same(&named,&oci_original);
}
static int oci_config(int directory,const char *name,char *out,size_t cap,size_t *used) {
    int fd=openat(directory,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) return -1;
    if (fstat(fd,&oci_original) || !S_ISREG(oci_original.st_mode) ||
        oci_original.st_uid!=geteuid() || oci_original.st_nlink!=1 ||
        (oci_original.st_mode&0022) || oci_original.st_size<0 ||
        (uint64_t)oci_original.st_size>=cap) goto fail;
    ssize_t n=oci_read(fd,out,cap);
    if (n<0 || (size_t)n>=cap || n!=oci_original.st_size ||
        !oci_unchanged(directory,name,fd)) goto fail;
    *used=(size_t)n;return fd;
fail:
    close(fd);return -1;
}
static ssize_t oci_small(int directory,const char *name,char *out,size_t cap) {
    int fd=openat(directory,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) return -1;
    struct stat st;
    ssize_t n=fstat(fd,&st)||!S_ISREG(st.st_mode)?-1:oci_read(fd,out,cap);
    close(fd);
    return n;
}
static int oci_publish(int directory,const char *name,int original,const char *data,size_t len) {
    unsigned char random[16];
    if (getrandom(random,sizeof random,0)!=sizeof random) return -1;
    char temporary[64]=".managed-cgroup-";
    const char *hex="0123456789abcdef";
    size_t prefix=strlen(temporary);
    for (size_t i=0;i<sizeof random;++i) {
        temporary[prefix+2*i]=hex[random[i]>>4];
        temporary[prefix+2*i+1]=hex[random[i]&15];
    }
    temporary[prefix+2*sizeof random]=0;
    int fd=openat(directory,temporary,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -1;
    int rc=-1;
    size_t used=0;unsigned interrupted=0;
    while (used<len) {
        ssize_t n=write(fd,data+used,len-used);
        if (n<0 && errno==EINTR && ++interrupted<64) continue;
        if (n<=0) goto done;
        used+=(size_t)n;
    }
    struct stat st;
    if (fstat(fd,&st) ||
        (st.st_gid!=oci_original.st_gid && fchown(fd,(uid_t)-1,oci_original.st_gid)) ||
        fchmod(fd,oci_original.st_mode&07777)) goto done;
    if (close(fd)) { fd=-1;goto done; }
    fd=-1;
    if (!oci_unchanged(directory,name,original)) goto done;
    if (renameat(directory,temporary,directory,name)) goto done;
    rc=0;
done:
    if (fd>=0) close(fd);
    if (rc) unlinkat(directory,temporary,0);
    return rc;
}
""".}
proc openDirectory(path: cstring; privateFlag: cint): cint {.importc: "oci_directory", nodecl.}
proc readConfig(directory: cint; name: cstring; data: pointer; cap: csize_t;
                used: ptr csize_t): cint {.importc: "oci_config", nodecl.}
proc readSmall(directory: cint; name: cstring; data: pointer; cap: csize_t): int {.importc: "oci_small", nodecl.}
proc publish(directory: cint; name: cstring; original: cint; data: cstring; length: csize_t): cint {.importc: "oci_publish", nodecl.}

type
  Request = object
    needed: bool
    bundle, config, id: string
  Scope = enum ordinary, rootObject, linuxObject
  Parser = object
    data: string
    at, nodes: int
    linuxSeen, cgroupSeen, explicit, linuxFields: bool
    insertion, valueStart, valueEnd: int

proc fail(message: string) {.noreturn.} =
  raise newException(ValueError,message)

proc validId(s: string): bool =
  const alnum = {'a'..'z','A'..'Z','0'..'9'}
  if s.len notin 1..128 or s[0] notin alnum: return false
  for ch in s:
    if ch notin alnum + {'_','.','-'}: return false
  true

proc option(arg: string): tuple[key,value: string, equal: bool] =
  let at = arg.find('=')
  if at < 0: (arg,"",false)
  else: (arg[0..<at],arg[at+1..^1],true)

proc optionValue(args: seq[string]; i: var int; parsed: tuple[key,value: string,equal: bool]): string =
  if parsed.equal:
    result = parsed.value
    inc i
  else:
    inc i
    if i >= args.len: fail("missing runtime option value")
    result = args[i]
    inc i
  if result.len == 0: fail("empty runtime option value")

proc request(args: seq[string]): Request =
  var i = 0
  var manager = "cgroupfs"
  var systemd = false
  while i < args.len:
    let arg = args[i]
    if arg == "--":
      inc i
      break
    if not arg.startsWith("-"): break
    if arg in queries: return
    let field = option(arg)
    if field.key in globalValues:
      let value = optionValue(args,i,field)
      if field.key == "--cgroup-manager":
        if value notin ["cgroupfs","systemd","disabled"]: fail("unknown native cgroup manager")
        manager = value
    elif arg in globalFlags:
      if arg == "--systemd-cgroup": systemd = true
      inc i
    else: fail("unsupported global crun option")
  if i >= args.len or args[i] notin ["create","run"] or manager != "cgroupfs" or systemd: return
  inc i
  var seenBundle,seenConfig,ended: bool
  result.config = "config.json"
  while i < args.len:
    let arg = args[i]
    if not ended and arg == "--":
      ended = true
      inc i
    elif not ended and arg in queries: return Request()
    elif not ended and arg.startsWith("-"):
      let field = option(arg)
      if field.key in createValues:
        let value = optionValue(args,i,field)
        if field.key in ["--bundle","-b"]:
          if seenBundle: fail("duplicate OCI bundle option")
          seenBundle = true
          result.bundle = value
        elif field.key == "--config":
          if seenConfig: fail("duplicate OCI config option")
          seenConfig = true
          result.config = value
      elif arg in createFlags: inc i
      else: fail("unsupported crun creation option")
    else:
      if result.id.len != 0 or not validId(arg): fail("invalid or ambiguous OCI container identity")
      result.id = arg
      inc i
  if result.id.len == 0: fail("missing OCI container identity")
  result.needed = true

proc white(p: var Parser) =
  while p.at < p.data.len and p.data[p.at] in {' ','\t','\r','\n'}: inc p.at
proc peek(p: Parser): char {.inline.} =
  result = '\0'
  if p.at >= 0 and p.at < p.data.len:
    result = p.data[p.at]
proc expect(p: var Parser; ch: char) =
  if p.at >= p.data.len or p.data[p.at] != ch: fail("invalid OCI JSON syntax")
  inc p.at
proc hex(p: var Parser): int =
  if p.at < 0 or p.at > p.data.len or p.data.len - p.at < 4:
    fail("invalid OCI JSON Unicode escape")
  let endPos = p.at + 4
  result = 0
  while p.at < endPos:
    let ch = p.data[p.at]
    case ch
    of '0'..'9': result=result*16+ord(ch)-ord('0')
    of 'a'..'f': result=result*16+ord(ch)-ord('a')+10
    of 'A'..'F': result=result*16+ord(ch)-ord('A')+10
    else: fail("invalid OCI JSON Unicode escape")
    inc p.at

proc stringValue(p: var Parser; collect: bool): string =
  p.expect('"')
  while p.at < p.data.len:
    let ch = p.data[p.at]
    inc p.at
    if ch == '"': return
    if ord(ch)<32: fail("invalid OCI JSON string")
    if ch != '\\':
      if collect: result.add(ch)
      continue
    let escaped = p.peek()
    if p.at >= p.data.len: fail("invalid OCI JSON escape")
    inc p.at
    var value: char
    case escaped
    of '"','\\','/': value=escaped
    of 'b': value='\b'
    of 'f': value='\f'
    of 'n': value='\n'
    of 'r': value='\r'
    of 't': value='\t'
    of 'u':
      var code=p.hex()
      if code in 0xD800..0xDBFF:
        p.expect('\\');p.expect('u')
        let low=p.hex()
        if low notin 0xDC00..0xDFFF: fail("invalid OCI JSON surrogate")
        code=0x10000+(code-0xD800)*1024+low-0xDC00
      elif code in 0xDC00..0xDFFF: fail("invalid OCI JSON surrogate")
      if collect: result.add(Rune(code).toUTF8())
      continue
    else: fail("invalid OCI JSON escape")
    if collect: result.add(value)
  fail("unterminated OCI JSON string")

proc number(p: var Parser) =
  if p.peek() == '-': inc p.at
  if p.peek() == '0': inc p.at
  else:
    if p.peek() notin {'1'..'9'}: fail("invalid OCI JSON number")
    while p.peek() in {'0'..'9'}: inc p.at
  if p.peek() == '.':
    inc p.at
    if p.peek() notin {'0'..'9'}: fail("invalid OCI JSON fraction")
    while p.peek() in {'0'..'9'}: inc p.at
  if p.peek() in {'e','E'}:
    inc p.at
    if p.peek() in {'+','-'}: inc p.at
    if p.peek() notin {'0'..'9'}: fail("invalid OCI JSON exponent")
    while p.peek() in {'0'..'9'}: inc p.at

proc value(p: var Parser; depth: int; scope: Scope = ordinary)
proc objectValue(p: var Parser; depth: int; scope: Scope) =
  p.expect('{')
  p.white()
  var keys = initHashSet[string]()
  if p.peek() != '}':
    while true:
      p.white()
      let key = p.stringValue(true)
      if key in keys: fail("duplicate JSON key in OCI configuration")
      keys.incl(key)
      p.white();p.expect(':');p.white()
      if scope == rootObject and key == "linux":
        if p.peek() != '{': fail("invalid Linux OCI configuration")
        p.linuxSeen = true
        p.value(depth+1,linuxObject)
      elif scope == linuxObject and key == "cgroupsPath":
        p.cgroupSeen = true
        p.valueStart = p.at
        let current = p.stringValue(true)
        p.valueEnd = p.at
        p.explicit = current.len != 0
      else: p.value(depth+1)
      p.white()
      if p.peek() == '}': break
      p.expect(',')
  if scope == linuxObject:
    p.insertion = p.at
    p.linuxFields = keys.len != 0
  p.expect('}')

proc value(p: var Parser; depth: int; scope: Scope) =
  if depth > 128 or p.nodes >= 1_000_000: fail("OCI JSON complexity exceeds bound")
  inc p.nodes
  p.white()
  case p.peek()
  of '{': p.objectValue(depth,scope)
  of '[':
    p.expect('[');p.white()
    if p.peek() != ']':
      while true:
        p.value(depth+1)
        p.white()
        if p.peek() == ']': break
        p.expect(',')
    p.expect(']')
  of '"': discard p.stringValue(false)
  of 't':
    for ch in "true": p.expect(ch)
  of 'f':
    for ch in "false": p.expect(ch)
  of 'n':
    for ch in "null": p.expect(ch)
  of '-','0'..'9': p.number()
  else: fail("invalid OCI JSON value")

proc normalizeJson(data,id: string): string =
  if data.len > maxBytes or validateUtf8(data) != -1 or not validId(id):
    fail("invalid OCI configuration bytes or identity")
  var p = Parser(data:data)
  p.white()
  if p.peek() != '{': fail("invalid Linux OCI configuration")
  p.value(0,rootObject)
  p.white()
  if p.at != data.len or not p.linuxSeen: fail("invalid Linux OCI configuration")
  if p.explicit: return "" # No write, no controller query, byte-identical.
  let quoted = "\"" & parent & "/libpod-" & id & "\""
  if p.cgroupSeen:
    result = data[0..<p.valueStart] & quoted & data[p.valueEnd..^1]
  else:
    let separator = if p.linuxFields: "," else: ""
    result = data[0..<p.insertion] & separator & "\"cgroupsPath\":" & quoted & data[p.insertion..^1]
  if result.len > maxBytes: fail("normalized OCI configuration exceeds size limit")

proc absolute(path: string): string =
  if not path.startsWith("/") or path.startsWith("//") or path.len > 4096:
    fail("OCI bundle must be an absolute managed path")
  for part in path.split('/'):
    if part == "..": fail("unsafe OCI path")
    if part.len != 0 and part != ".": result.add("/" & part)
  if result.len == 0: result="/"

proc bundleConfig(r: Request): tuple[directory,name:string] =
  let directory = absolute(if r.bundle.len == 0: getCurrentDir() else: r.bundle)
  var allowed=false
  for root in roots:
    if directory.startsWith(root & "/"): allowed=true
  if not allowed: fail("OCI bundle is outside managed engine state")
  var name=r.config
  if name.startsWith("/"):
    let path=absolute(name)
    let at=path.rfind('/')
    if at<0 or path[0..<at]!=directory: fail("OCI config override is outside the bundle")
    name=path[at+1..^1]
  else:
    # Pathlib collapses benign './' components in the reference.
    var parts: seq[string]
    for part in name.split('/'):
      if part.len!=0 and part!=".": parts.add(part)
    if parts.len!=1: fail("OCI configuration must be a direct bundle member")
    name=parts[0]
  if name.len notin 1..255 or name in [".",".."] or '/' in name:
    fail("OCI configuration must be a direct bundle member")
  (directory,name)

proc small(directory:cint; name:string; limit=65536):string =
  result=newString(limit+1)
  let n=readSmall(directory,name.cstring,addr result[0],csize_t(result.len))
  if n<0 or n>limit: fail("cannot inspect delegated cgroup")
  result.setLen(n)

proc validateDelegation() =
  const atFdcwd = -100.cint # Linux AT_FDCWD; membership is an absolute proc path.
  var paths: seq[string]
  for line in small(atFdcwd,membership).splitLines():
    if line.startsWith("0::"): paths.add(line[3..^1])
  if paths.len!=1 or not paths[0].startsWith(parent & "/") or
      ".." in paths[0].split('/') or "." in paths[0].split('/'):
    fail("runtime is outside the managed Podman service cgroup")
  let fd=openDirectory((cgroupRoot & parent).cstring,0)
  if fd<0: fail("managed cgroup is not owned by the runtime identity")
  defer: discard posix.close(fd)
  if small(fd,"cgroup.type").strip()!="domain" or small(fd,"cgroup.procs").strip().len!=0:
    fail("managed cgroup is not an empty domain")
  let controllers=small(fd,"cgroup.subtree_control").splitWhitespace()
  for name in ["cpu","memory","pids"]:
    if name notin controllers: fail("required cgroup controller is not delegated")

proc normalize(r: Request) =
  let config=bundleConfig(r)
  let directory=openDirectory(config.directory.cstring,1)
  if directory<0: fail("unsafe OCI bundle directory")
  defer: discard posix.close(directory)
  var data=newString(maxBytes+1)
  var used:csize_t
  let fd=readConfig(directory,config.name.cstring,addr data[0],csize_t(data.len),addr used)
  if fd<0: fail("invalid or changed OCI configuration")
  defer: discard posix.close(fd)
  data.setLen(int(used))
  let updated=normalizeJson(data,r.id)
  if updated.len==0: return
  validateDelegation()
  if publish(directory,config.name.cstring,fd,updated.cstring,csize_t(updated.len))!=0:
    fail("OCI configuration changed or publication failed")

proc selfTest(): int =
  let r=request(@["--root","create","create","--bundle","/fixture","container"])
  if not r.needed or r.id!="container" or r.bundle!="/fixture": return 1
  if request(@["--cgroup-manager=disabled","create","container"]).needed: return 1
  if request(@["exec","container","run"]).needed: return 1
  let original="{\"linux\":{},\"preserve\":123456789012345678901234567890}"
  if normalizeJson(original,"x")!="{\"linux\":{\"cgroupsPath\":\"" & parent & "/libpod-x\"},\"preserve\":123456789012345678901234567890}": return 1
  if normalizeJson("{\"linux\":{\"cgroupsPath\":\"/existing\"}}","x")!="": return 1
  for invalid in ["{\"linux\":{},\"\\u006cinux\":{}}","{\"linux\":{\"cgroupsPath\":null}}",
                  "{\"linux\":{},\"x\":NaN}","{\"linux\":{},\"x\":1,}","{\"linux\":[]}"]:
    var rejected=false
    try: discard normalizeJson(invalid,"x")
    except ValueError: rejected=true
    if not rejected: return 1
  0

proc main():int =
  let args=commandLineParams()
  if args == @["--installer-self-test"]: return selfTest()
  let r=request(args)
  if r.needed: normalize(r)
  let argv=allocCStringArray(@[crun] & args)
  defer: deallocCStringArray(argv)
  # Never close or mark caller descriptors: crun --preserve-fds is an ABI.
  discard posix.execv(crun.cstring,argv)
  1

try:
  quit(main())
except CatchableError:
  # No argv, environment, paths or OCI data in diagnostics.
  stderr.writeLine("podman-devops-crun: invalid runtime request or OCI normalization failed")
  quit(1)
