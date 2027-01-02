# Native workspace policy: edit only the managed numeric workspace elements.
# Keep the rest of the user's XML byte-for-byte, and retain a durable previous
# generation until labwc acknowledges reconfiguration.
import std/[os,posix,parsexml,streams,strutils,xmlparser,xmltree]
from std/unicode import validateUtf8

const maxConfig=1048576

proc invalid(message:string) {.noreturn.} = raise newException(ValueError,message)

proc validateDocument(source:string):XmlNode =
  if source.len notin 1..maxConfig or '\0' in source or validateUtf8(source) != -1:
    invalid("invalid workspace XML encoding or size")
  # Bounded streaming preflight before constructing a recursive XML tree.
  # No external DTD, entity definitions, network or filesystem resolution.
  var parser:XmlParser
  parser.open(newStringStream(source),"workspace-policy",{reportComments,reportWhitespace})
  var depth=0
  var roots=0
  var events=0
  try:
    while true:
      parser.next()
      inc events
      if events>100000: invalid("workspace XML event bound exceeded")
      case parser.kind
      of xmlElementStart,xmlElementOpen:
        if depth==0: inc roots
        inc depth
        if depth>64 or roots>1: invalid("workspace XML nesting bound exceeded")
      of xmlElementEnd:
        dec depth
        if depth<0: invalid("invalid workspace XML nesting")
      of xmlError,xmlSpecial,xmlEntity:
        invalid("invalid or unsupported workspace XML event")
      of xmlPI:
        if depth!=0 or roots!=0 or parser.piName!="xml":
          invalid("unsupported workspace XML processing instruction")
      of xmlEof: break
      else: discard
  finally: parser.close()
  if depth!=0 or roots!=1: invalid("invalid workspace XML document")
  result=parseXml(source)
  if result.kind!=xnElement or result.tag!="labwc_config":
    invalid("unexpected workspace XML root")

proc uniqueChild(root:XmlNode;tag:string):XmlNode =
  if root.kind!=xnElement: invalid("invalid workspace XML parent")
  for child in root:
    if child.kind==xnElement and child.tag==tag:
      if result!=nil: invalid("ambiguous workspace XML element")
      result=child
  if result==nil: invalid("missing workspace XML element")

proc numberText(node:XmlNode):int =
  let value=node.innerText()
  if value notin ["1","2","3","4","5","6","7","8","9","10","11","12"]:
    invalid("invalid native workspace count")
  parseInt(value)

proc numericNames(names:XmlNode;count:int):bool =
  var index=0
  for child in names:
    if child.kind==xnElement:
      inc index
      if child.tag!="name" or child.innerText() != $index: return false
      for item in child:
        if item.kind!=xnText: return false
    elif child.kind!=xnText or child.text.strip().len!=0:
      return false
  index==count

proc onlySpan(source,openTag,closeTag:string):tuple[first,last:int] =
  let first=source.find(openTag)
  let last=source.find(closeTag)
  if first<0 or last<first+openTag.len or source.find(openTag,first+1)>=0 or
      source.find(closeTag,last+1)>=0:
    invalid("noncanonical or ambiguous managed workspace XML")
  (first+openTag.len,last)

proc replaceSpan(source:string;span:tuple[first,last:int];value:string):string =
  source[0..<span.first] & value & source[span.last..^1]

proc workspaceRewrite*(source:string;count:int):string =
  if count notin 1..12: invalid("workspace policy count outside range")
  let document=validateDocument(source)
  let desktops=uniqueChild(document,"desktops")
  let number=uniqueChild(desktops,"number")
  let names=uniqueChild(desktops,"names")
  let old=numberText(number)
  if old==count: return source
  if not numericNames(names,old):
    invalid("custom workspace names require explicit operator policy")
  # Require the managed elements to have their canonical literal tags.
  # Unrelated XML (including comments, attributes and appearance) is not
  # reserialized. A customization outside this narrow edit is refused.
  let desktopSpan=onlySpan(source,"<desktops>","</desktops>")
  var blockText=source[desktopSpan.first..<desktopSpan.last]
  let numberSpan=onlySpan(blockText,"<number>","</number>")
  let namesSpan=onlySpan(blockText,"<names>","</names>")
  if blockText[numberSpan.first..<numberSpan.last] != $old:
    invalid("noncanonical managed workspace count")
  let oldNames=blockText[namesSpan.first..<namesSpan.last]
  # Check the literal names region independently, so a comment containing a
  # lookalike tag cannot redirect the edit away from the real XML elements.
  let namesDocument=parseXml("<names>" & oldNames & "</names>")
  if not numericNames(namesDocument,old):
    invalid("noncanonical managed workspace names")
  var newNames="\n"
  for i in 1..count: newNames.add("      <name>" & $i & "</name>\n")
  newNames.add("    ")
  if numberSpan.first<namesSpan.first:
    blockText=replaceSpan(blockText,namesSpan,newNames)
    blockText=replaceSpan(blockText,numberSpan,$count)
  else:
    blockText=replaceSpan(blockText,numberSpan,$count)
    blockText=replaceSpan(blockText,namesSpan,newNames)
  result=replaceSpan(source,desktopSpan,blockText)
  let verified=uniqueChild(validateDocument(result),"desktops")
  if numberText(uniqueChild(verified,"number"))!=count or
      not numericNames(uniqueChild(verified,"names"),count):
    invalid("workspace XML edit did not match policy")

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>

#define WS_LIMIT 1048576
#define WS_CURRENT "rc.xml"
#define WS_BACKUP ".workspace-policy.previous.xml"
static int ws_dir_ok(int fd) {
    struct stat s;
    return !fstat(fd,&s) && S_ISDIR(s.st_mode) && s.st_uid==getuid() && !(s.st_mode&0022);
}
static int ws_file_ok(const struct stat *s) {
    return S_ISREG(s->st_mode) && s->st_uid==getuid() && s->st_nlink==1 &&
        !(s->st_mode&07022) && s->st_size>0 && s->st_size<=WS_LIMIT;
}
static int ws_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev && a->st_ino==b->st_ino && a->st_mode==b->st_mode &&
        a->st_uid==b->st_uid && a->st_gid==b->st_gid && a->st_nlink==b->st_nlink &&
        a->st_size==b->st_size && a->st_ctim.tv_sec==b->st_ctim.tv_sec &&
        a->st_ctim.tv_nsec==b->st_ctim.tv_nsec && a->st_mtim.tv_sec==b->st_mtim.tv_sec &&
        a->st_mtim.tv_nsec==b->st_mtim.tv_nsec;
}
static int ws_open(const char *home) {
    if (getuid()!=geteuid() || !home || *home!='/') { errno=EPERM;return -1; }
    int h=open(home,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (h<0) return -1;
    int config=-1,dir=-1;
    if (!ws_dir_ok(h)) goto fail;
    config=openat(h,".config",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (config<0 || !ws_dir_ok(config)) goto fail;
    dir=openat(config,"labwc",O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (dir<0 || !ws_dir_ok(dir)) goto fail;
    close(config);close(h);return dir;
fail:
    if (dir>=0) close(dir);
    if (config>=0) close(config);
    close(h);errno=EPERM;return -1;
}
static int ws_absent(int dir,const char *name) {
    struct stat st;
    return fstatat(dir,name,&st,AT_SYMLINK_NOFOLLOW)<0 && errno==ENOENT;
}
static int ws_read(int dir,const char *name,char *out,size_t cap,size_t *len,struct stat *identity) {
    int fd=openat(dir,name,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) return -1;
    struct stat before,after,named;
    int rc=-1;
    if (fstat(fd,&before) || !ws_file_ok(&before) || (uint64_t)before.st_size>cap) goto done;
    size_t off=0;
    unsigned interrupts=0;
    while (off<(size_t)before.st_size) {
        ssize_t n=read(fd,out+off,(size_t)before.st_size-off);
        if (n<0 && errno==EINTR && ++interrupts<=64) continue;
        if (n<=0) goto done;
        interrupts=0;off+=(size_t)n;
    }
    if (fstat(fd,&after) || fstatat(dir,name,&named,AT_SYMLINK_NOFOLLOW) ||
        !ws_same(&before,&after) || !ws_same(&after,&named)) goto done;
    *len=off;*identity=before;rc=0;
done:
    close(fd);return rc;
}
static int ws_load(int dir,char *out,size_t cap,size_t *len) {
    struct stat ignored;
    if (!ws_dir_ok(dir) || !ws_absent(dir,WS_BACKUP)) { errno=EPERM;return -1; }
    return ws_read(dir,WS_CURRENT,out,cap,len,&ignored);
}
static int ws_write_fd(int fd,const char *data,size_t len) {
    size_t off=0;unsigned interrupts=0;
    while (off<len) {
        ssize_t n=write(fd,data+off,len-off);
        if (n<0 && errno==EINTR && ++interrupts<=64) continue;
        if (n<=0) return -1;
        interrupts=0;off+=(size_t)n;
    }
    return fsync(fd);
}
static int ws_equal(int dir,const char *name,const char *data,size_t len,struct stat *identity) {
    if (!len || len>WS_LIMIT) return -1;
    char *buf=malloc(len);
    if (!buf) return -1;
    size_t n=0;
    int rc=ws_read(dir,name,buf,len,&n,identity);
    if (!rc && (n!=len || memcmp(buf,data,len))) rc=-1;
    free(buf);return rc;
}
static int ws_publish(int dir,const char *old,size_t old_len,const char *next,size_t next_len) {
    if (!ws_dir_ok(dir) || !next_len || next_len>WS_LIMIT || !ws_absent(dir,WS_BACKUP))
        return -1;
    struct stat before,named;
    if (ws_equal(dir,WS_CURRENT,old,old_len,&before)) return -1;
    int backup=openat(dir,WS_BACKUP,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (backup<0) return -1;
    int saved=ws_write_fd(backup,old,old_len);
    if (close(backup) || saved || fsync(dir)) return -1;
    /* After retaining the old generation, never silently delete it on
     * failure. The operator can inspect or recover an uncertain reload. */
    unsigned char bytes[16];char temp[64];
    if (getrandom(bytes,sizeof bytes,GRND_NONBLOCK)!=(ssize_t)sizeof bytes) return -1;
    memcpy(temp,".output.",9);
    for (size_t i=0;i<sizeof bytes;i++) snprintf(temp+8+2*i,3,"%02x",(unsigned)bytes[i]);
    int fd=openat(dir,temp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if (fd<0) return -1;
    int rc=-1,renamed=0;
    struct stat held,entry;
    if (ws_write_fd(fd,next,next_len) || fstat(fd,&held) ||
        fstatat(dir,temp,&entry,AT_SYMLINK_NOFOLLOW) || !ws_same(&held,&entry) ||
        fstatat(dir,WS_CURRENT,&named,AT_SYMLINK_NOFOLLOW) || !ws_same(&before,&named))
        goto done;
    if (renameat(dir,temp,dir,WS_CURRENT)) goto done;
    renamed=1;
    if (!fsync(dir)) rc=0;
done:
    if (!renamed && !fstat(fd,&held) && !fstatat(dir,temp,&entry,AT_SYMLINK_NOFOLLOW)
        && held.st_dev==entry.st_dev && held.st_ino==entry.st_ino) unlinkat(dir,temp,0);
    close(fd);return rc;
}
static int ws_ack(int dir,const char *old,size_t old_len,const char *next,size_t next_len) {
    struct stat current,backup,named;
    if (!ws_dir_ok(dir) || ws_equal(dir,WS_CURRENT,next,next_len,&current) ||
        ws_equal(dir,WS_BACKUP,old,old_len,&backup) ||
        fstatat(dir,WS_BACKUP,&named,AT_SYMLINK_NOFOLLOW) || !ws_same(&backup,&named))
        return -1;
    if (unlinkat(dir,WS_BACKUP,0)) return -1;
    return fsync(dir);
}
""".}
proc openRaw(home:cstring):cint {.importc:"ws_open",nodecl.}
proc loadRaw(dir:cint;outp:pointer;cap:csize_t;len:ptr csize_t):cint {.importc:"ws_load",nodecl.}
proc publishRaw(dir:cint;old:pointer;oldLen:csize_t;next:pointer;nextLen:csize_t):cint {.importc:"ws_publish",nodecl.}
proc ackRaw(dir:cint;old:pointer;oldLen:csize_t;next:pointer;nextLen:csize_t):cint {.importc:"ws_ack",nodecl.}

proc openWorkspace*(home:string):cint =
  if home.len<2 or not home.isAbsolute() or '\0' in home or '\n' in home or '\r' in home:
    invalid("invalid workspace home")
  for component in home.split('/'):
    if component in [".",".."]: invalid("invalid workspace home ancestry")
  result=openRaw(home.cstring)
  if result<0: raiseOSError(osLastError(),"open workspace configuration")

proc loadWorkspace*(dir:cint):string =
  result=newString(maxConfig)
  var len:csize_t
  if loadRaw(dir,addr result[0],csize_t(maxConfig),addr len)!=0:
    invalid("unsafe workspace configuration or retained recovery")
  result.setLen(int(len))

proc publishWorkspace*(dir:cint;old,next:string) =
  if old.len notin 1..maxConfig or next.len notin 1..maxConfig:
    invalid("invalid workspace generation length")
  if publishRaw(dir,cast[pointer](unsafeAddr old[0]),csize_t(old.len),
      cast[pointer](unsafeAddr next[0]),csize_t(next.len))!=0:
    invalid("workspace publication failed; retain previous generation")

proc acknowledgeWorkspace*(dir:cint;old,next:string) =
  if old.len notin 1..maxConfig or next.len notin 1..maxConfig:
    invalid("invalid workspace acknowledgement length")
  if ackRaw(dir,cast[pointer](unsafeAddr old[0]),csize_t(old.len),
      cast[pointer](unsafeAddr next[0]),csize_t(next.len))!=0:
    invalid("workspace reload uncertain; retain previous generation")

proc workspaceSelfTest*():int =
  let before="<labwc_config><desktops><number>2</number><names><name>1</name><name>2</name></names></desktops><theme><name>fixture</name></theme></labwc_config>"
  let changed=workspaceRewrite(before,4)
  if "<number>4</number>" notin changed or "<name>4</name>" notin changed or
      "<theme><name>fixture</name></theme>" notin changed or
      workspaceRewrite(changed,4)!=changed: return 1
  0

when isMainModule:
  if paramCount()!=2 or paramStr(1)!="--fixture-workspace": quit(64)
  let fd=openWorkspace(paramStr(2))
  try:
    let original=loadWorkspace(fd)
    let next=workspaceRewrite(original,4)
    if next==original: quit(1)
    publishWorkspace(fd,original,next)
    acknowledgeWorkspace(fd,original,next)
  finally: discard posix.close(fd)
