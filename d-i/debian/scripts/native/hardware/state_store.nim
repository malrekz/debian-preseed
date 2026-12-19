## Root-controlled durable state and configuration. No target paths are
## accepted from the socket protocol; the caller supplies its rendered fixed
## directory. The kernel ABI helpers enforce ownership and no-symlink traversal.
import std/[json, options, posix, sets, strutils]
from std/unicode import validateUtf8

const maxBytes* = 4*1024*1024
type
  Parser = object
    data:string
    at,nodes:int
  StateDir* = distinct cint

proc invalid() {.noreturn.} = raise newException(ValueError,"invalid hardware state JSON")
proc peek(p:Parser):char {.inline.} =
  result = '\0'
  if p.at >= 0 and p.at < p.data.len:
    result = p.data[p.at]
proc ws(p:var Parser) =
  while p.at<p.data.len and p.data[p.at] in {' ','\t','\r','\n'}: inc p.at
proc expect(p:var Parser; ch:char) =
  if p.at>=p.data.len or p.data[p.at]!=ch: invalid()
  inc p.at
proc quoted(p:var Parser; decode:bool):string =
  let start=p.at
  p.expect('"')
  while p.at<p.data.len:
    let ch=p.data[p.at]
    inc p.at
    if ch=='"':
      if decode: return parseJson(p.data[start..<p.at]).getStr()
      return ""
    if ord(ch)<32: invalid()
    if ch=='\\':
      if p.at >= p.data.len: invalid()
      let escaped=p.data[p.at]
      inc p.at
      if escaped=='u':
        if p.data.len - p.at < 4: invalid()
        let endPos = p.at + 4
        while p.at < endPos:
          if p.data[p.at] notin {'0'..'9','a'..'f','A'..'F'}: invalid()
          inc p.at
      elif escaped notin {'"','\\','/','b','f','n','r','t'}: invalid()
  invalid()
proc number(p:var Parser) =
  if p.peek()=='-': inc p.at
  if p.peek()=='0': inc p.at
  else:
    if p.peek() notin {'1'..'9'}: invalid()
    while p.peek() in {'0'..'9'}: inc p.at
  if p.peek()=='.':
    inc p.at
    if p.peek() notin {'0'..'9'}: invalid()
    while p.peek() in {'0'..'9'}: inc p.at
  if p.peek() in {'e','E'}:
    inc p.at
    if p.peek() in {'+','-'}: inc p.at
    if p.peek() notin {'0'..'9'}: invalid()
    while p.peek() in {'0'..'9'}: inc p.at
proc scan(p:var Parser; depth:int) =
  if depth>64 or p.nodes>=250000: invalid()
  inc p.nodes
  p.ws()
  case p.peek()
  of '{':
    inc p.at
    p.ws()
    var keys=initHashSet[string]()
    if p.peek()!='}':
      while true:
        p.ws()
        let key=p.quoted(true)
        if key in keys: invalid()
        keys.incl(key)
        p.ws();p.expect(':')
        p.scan(depth+1)
        p.ws()
        if p.peek()=='}': break
        p.expect(',')
    p.expect('}')
  of '[':
    inc p.at
    p.ws()
    if p.peek()!=']':
      while true:
        p.scan(depth+1)
        p.ws()
        if p.peek()==']': break
        p.expect(',')
    p.expect(']')
  of '"': discard p.quoted(false)
  of 't':
    for ch in "true": p.expect(ch)
  of 'f':
    for ch in "false": p.expect(ch)
  of 'n':
    for ch in "null": p.expect(ch)
  of '-', '0'..'9': p.number()
  else: invalid()
proc strictJson*(data:string):JsonNode =
  if data.len==0 or data.len>maxBytes or validateUtf8(data) != -1: invalid()
  var parser=Parser(data:data)
  parser.scan(0)
  parser.ws()
  if parser.at!=data.len: invalid()
  parseJson(data)


{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
#include <stdio.h>
#include <string.h>

/* Narrow Linux syscall bridge. Descriptor ownership and all JSON/state
 * decisions are in the Nim caller; there is no subprocess or shell. */
static int ht_directory(int parent, const char *leaf) {
    int fd = openat(parent, leaf, O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISDIR(st.st_mode) || st.st_uid != 0 ||
        (st.st_mode & 0022)) {
        close(fd); errno = EPERM; return -1;
    }
    return fd;
}
static int ht_read_file(int dir, const char *leaf, size_t max, int private) {
    int fd = openat(dir, leaf, O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK);
    if (fd < 0) return errno == ENOENT ? -2 : -1;
    struct stat st;
    if (fstat(fd, &st) || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
        st.st_nlink != 1 || (st.st_mode & 0022) ||
        (private == 1 && (st.st_gid != 0 || (st.st_mode & 0777) != 0600)) ||
        (private == 2 && (st.st_gid != 0 || (st.st_mode & 0777) != 0644)) ||
        st.st_size < 0 || (unsigned long long)st.st_size > max) {
        close(fd); errno = EPERM; return -1;
    }
    return fd;
}
static int ht_lock(int dir, const char *leaf) {
    int fd = openat(dir, leaf, O_RDWR|O_CREAT|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK, 0600);
    if (fd < 0) return -1;
    struct stat st;
    if (fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_uid != 0 ||
        st.st_gid != 0 || st.st_nlink != 1 || (st.st_mode & 0777) != 0600) {
        close(fd); return -1;
    }
    if (flock(fd,LOCK_EX|LOCK_NB)) {
        int busy=errno==EWOULDBLOCK || errno==EAGAIN;
        close(fd); return busy ? -2 : -1;
    }
    return fd;
}
static int ht_temporary(int dir, const char *leaf, char *name, size_t size) {
    unsigned char bytes[16];
    if (getrandom(bytes,sizeof(bytes),GRND_NONBLOCK) != sizeof(bytes)) return -1;
    char suffix[33];
    for (size_t i=0;i<sizeof(bytes);++i) snprintf(suffix+2*i,3,"%02x",bytes[i]);
    int n = snprintf(name,size,".%s.tuning-%s",leaf,suffix);
    if (n <= 0 || (size_t)n >= size) return -1;
    return openat(dir,name,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
}
static int ht_publish(int dir, const char *temporary, const char *leaf) {
    return renameat(dir,temporary,dir,leaf);
}
static int ht_remove(int dir,const char *leaf) { return unlinkat(dir,leaf,0); }
static int ht_root(void) { return ht_directory(AT_FDCWD,"/"); }
""".}

proc openRoot():cint {.importc:"ht_root",nodecl.}
proc openChild(parent:cint; leaf:cstring):cint {.importc:"ht_directory",nodecl.}
proc openFile(dir:cint; leaf:cstring; limit:csize_t; private:cint):cint {.importc:"ht_read_file",nodecl.}
proc openLock(dir:cint; leaf:cstring):cint {.importc:"ht_lock",nodecl.}
proc openTemporary(dir:cint; leaf,name:cstring; size:csize_t):cint {.importc:"ht_temporary",nodecl.}
proc publish(dir:cint; temporary,leaf:cstring):cint {.importc:"ht_publish",nodecl.}
proc removeFile(dir:cint; leaf:cstring):cint {.importc:"ht_remove",nodecl.}

proc failed(message:string) {.noreturn.} = raise newException(IOError,message)

proc openStateDir*(path:string):StateDir =
  if path.len notin 2..4096 or path[0]!='/' or '\0' in path:
    failed("invalid state directory")
  var fd = openRoot()
  if fd < 0: failed("untrusted state root")
  try:
    for component in path[1..^1].split('/'):
      if component in ["",".",".."]: failed("invalid state directory component")
      let child = openChild(fd,component.cstring)
      if child < 0: failed("untrusted or missing state directory component")
      discard posix.close(fd)
      fd = child
    result = StateDir(fd)
    fd = -1
  finally:
    if fd>=0: discard posix.close(fd)

proc close*(dir:var StateDir) =
  if cint(dir)>=0:
    discard posix.close(cint(dir))
    dir = StateDir(-1)

proc admitted(leaf:string; configuration:bool):bool =
  if configuration: leaf in ["broker.json","intel.json","nvidia.json"]
  else: leaf in ["controls.json","policy-owner.json","intel.json","nvidia.json"]

proc readState*(dir:StateDir; leaf:string; configuration=false; missing=false):JsonNode =
  if cint(dir)<0 or not admitted(leaf,configuration): failed("unapproved state leaf")
  let fd = openFile(cint(dir),leaf.cstring,csize_t(maxBytes),(if not configuration: 1.cint else: 0.cint))
  if fd == -2 and missing: return nil
  if fd<0: failed("missing or untrusted state file: " & leaf)
  defer: discard posix.close(fd)
  var data = newStringOfCap(4096)
  var buffer:array[8192,char]
  while true:
    let n = posix.read(fd,addr buffer[0],min(buffer.len,maxBytes+1-data.len))
    if n<0:
      if errno==EINTR: continue
      failed("state read failed: " & leaf)
    if n==0: break
    let previous = data.len
    data.setLen(previous+n)
    copyMem(addr data[previous],addr buffer[0],n)
    if data.len>maxBytes: failed("state size limit exceeded")
  strictJson(data)

type StateBusy* = object of IOError

proc lockState*(dir:StateDir; leaf:string):cint =
  if cint(dir)<0 or leaf notin ["intel.lock","nvidia.lock","policy-owner.lock"]:
    failed("unapproved transaction lock")
  result = openLock(cint(dir),leaf.cstring)
  if result == -2: raise newException(StateBusy,"transaction lock busy: " & leaf)
  if result<0: failed("untrusted transaction lock: " & leaf)

proc sync(fd:cint) =
  while fsync(fd)!=0:
    if errno!=EINTR: failed("state fsync failed")

proc writeState*(dir:StateDir; leaf:string; value:JsonNode) =
  if cint(dir)<0 or not admitted(leaf,false) or value==nil: failed("unapproved state publication")
  let data = $value & "\n"
  discard strictJson(data)
  var name:array[128,char]
  let fd = openTemporary(cint(dir),leaf.cstring,cast[cstring](addr name[0]),csize_t(name.len))
  if fd<0: failed("could not create private state candidate")
  let temporary = $cast[cstring](addr name[0])
  var installed = false
  defer:
    discard posix.close(fd)
    if not installed: discard removeFile(cint(dir),temporary.cstring)
  var offset=0
  while offset<data.len:
    let n = posix.write(fd,unsafeAddr data[offset],data.len-offset)
    if n<0 and errno==EINTR: continue
    if n<=0: failed("state write failed")
    offset+=n
  sync(fd)
  if publish(cint(dir),temporary.cstring,leaf.cstring)!=0: failed("state rename failed")
  installed=true
  # The journal may be visible even when directory fsync fails. Propagate
  # failure; callers must retain ownership and refuse further hardware writes.
  sync(cint(dir))

type PolicyFile* = enum rulesFile, receiptFile, recoveryBundle

proc policyLeaf(file:PolicyFile):string =
  case file
  of rulesFile: "nvidia-char"
  of receiptFile: "nvidia.json"
  of recoveryBundle: "nvidia-recovery.json"

proc readPolicy*(dir:StateDir; file:PolicyFile):Option[string] =
  if cint(dir)<0: failed("untrusted NVIDIA policy directory")
  let fd=openFile(cint(dir),policyLeaf(file).cstring,65536,2)
  if fd == -2: return none(string)
  if fd<0: failed("untrusted NVIDIA policy file")
  defer: discard posix.close(fd)
  var data=newStringOfCap(4096)
  var buffer:array[4096,char]
  while true:
    let n=posix.read(fd,addr buffer[0],min(buffer.len,65537-data.len))
    if n<0 and errno==EINTR: continue
    if n<0: failed("NVIDIA policy read failed")
    if n==0: break
    let previous=data.len
    data.setLen(previous+n)
    copyMem(addr data[previous],addr buffer[0],n)
    if data.len>65536: failed("NVIDIA policy size limit exceeded")
  some(data)

proc writePolicy*(dir:StateDir; file:PolicyFile; data:string) =
  if cint(dir)<0 or data.len>65536: failed("unapproved NVIDIA policy publication")
  let leaf=policyLeaf(file)
  var name:array[128,char]
  let fd=openTemporary(cint(dir),leaf.cstring,cast[cstring](addr name[0]),csize_t(name.len))
  let temporary = $cast[cstring](addr name[0])
  if fd<0: failed("could not create NVIDIA policy candidate")
  var installed=false
  defer:
    discard posix.close(fd)
    if not installed: discard removeFile(cint(dir),temporary.cstring)
  var offset=0
  while offset<data.len:
    let n=posix.write(fd,unsafeAddr data[offset],data.len-offset)
    if n<0 and errno==EINTR: continue
    if n<=0: failed("NVIDIA policy write failed")
    offset+=n
  if fchmod(fd,Mode(0o644))!=0: failed("NVIDIA policy chmod failed")
  sync(fd)
  if publish(cint(dir),temporary.cstring,leaf.cstring)!=0: failed("NVIDIA policy rename failed")
  installed=true
  sync(cint(dir))

proc deletePolicy*(dir:StateDir; file:PolicyFile) =
  if cint(dir)<0: failed("untrusted NVIDIA policy directory")
  if removeFile(cint(dir),policyLeaf(file).cstring)!=0 and errno!=ENOENT:
    failed("NVIDIA policy cleanup failed")
  sync(cint(dir))
