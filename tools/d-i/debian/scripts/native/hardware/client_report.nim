## Private account-owned report publication. Both output files are exclusive
## creations below descriptor-checked account directories. The account home
## comes from the fixed passwd identity, not XDG or caller-supplied paths.
import std/[json,os,posix,strutils,times]
import transaction

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <unistd.h>
static int ht_account_directory(int parent,const char *leaf,int create,int private) {
    if (create && mkdirat(parent,leaf,0700) && errno!=EEXIST) return -1;
    int fd=openat(parent,leaf,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if(fd<0) return -1;
    struct stat st;
    if(fstat(fd,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=getuid() ||
       (st.st_mode&0022) || (private && (st.st_mode&0077))) {
        close(fd);return -1;
    }
    return fd;
}
static int ht_report_directory(const char *home) {
    int fd=ht_account_directory(AT_FDCWD,home,0,0);
    if(fd<0)return -1;
    const char *names[]={".local","state","hardware-tuning"};
    for(int i=0;i<3;i++) {
        int child=ht_account_directory(fd,names[i],1,i==2);
        close(fd);
        if(child<0)return -1;
        fd=child;
    }
    return fd;
}
static int ht_report_create(int fd,const char *leaf) {
    return openat(fd,leaf,O_WRONLY|O_CREAT|O_EXCL|O_CLOEXEC|O_NOFOLLOW,0600);
}
static int ht_report_remove(int fd,const char *leaf) {return unlinkat(fd,leaf,0);}
static int ht_random(char *out,size_t size) {
    unsigned char bytes[16];
    if(size<33 || getrandom(bytes,sizeof bytes,GRND_NONBLOCK)!=sizeof bytes)return -1;
    for(size_t i=0;i<sizeof bytes;i++)snprintf(out+i*2,3,"%02x",bytes[i]);
    return 0;
}
""".}
proc reportDirectory(home:cstring):cint {.importc:"ht_report_directory",nodecl.}
proc createFile(fd:cint; leaf:cstring):cint {.importc:"ht_report_create",nodecl.}
proc removeFile(fd:cint; leaf:cstring):cint {.importc:"ht_report_remove",nodecl.}
proc randomRaw(outbuf:cstring; size:csize_t):cint {.importc:"ht_random",nodecl.}

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc randomId*():string =
  var data:array[33,char]
  if randomRaw(cast[cstring](addr data[0]),csize_t(data.len))!=0: fail("random identity unavailable")
  $cast[cstring](addr data[0])

proc renderReport*(data:JsonNode):string =
  if data==nil or data.kind!=JObject or not data.hasKey("status") or
      not data.hasKey("hardware") or data["hardware"].kind!=JObject:
    fail("invalid hardware report")
  result="HARDWARE TUNING REPORT\n\nRead-only inventory; resolved requests are not proven stable overclocks.\n"
  result.add("keep = no change; unknown = not exposed by this driver.\n\nCONTROL STATUS\n")
  result.add(data["status"].pretty(2) & "\n")
  for vendor,entry in data["hardware"].pairs:
    if vendor notin ["intel","nvidia"] or entry.kind!=JObject: fail("invalid vendor report")
    result.add("\n" & vendor.toUpperAscii() & "\n" & repeat('=',vendor.len) & "\n")
    if entry.hasKey("error"):
      result.add("Inventory failed: " & entry["error"].getStr() & "\n")
      continue
    for field in ["generated_utc","temperature_c","telemetry","platform","profile_preflight"]:
      if entry.hasKey(field): result.add(field & ": " & entry[field].pretty(2) & "\n")
    if not entry.hasKey("controls") or entry["controls"].kind!=JArray:
      fail("invalid hardware report controls")
    for knob in entry["controls"].items:
      if knob.kind!=JObject or not knob.hasKey("id") or not knob.hasKey("setting"):
        fail("invalid report control")
      result.add("\n" & knob["id"].getStr() & "\n")
      for field in ["setting","unit","current","minimum","maximum","effective_minimum",
                    "effective_maximum","bounds_source","read_error","note","choices","symbols","profiles"]:
        if knob.hasKey(field): result.add("  " & field & ": " & knob[field].pretty(2) & "\n")
    for field in ["unavailable_settings","limitations","guidance"]:
      if entry.hasKey(field): result.add("\n" & field & ": " & entry[field].pretty(2) & "\n")
    if result.len>16*1024*1024: fail("rendered report exceeds limit")

proc sync(fd:cint) =
  while fsync(fd)!=0:
    if errno!=EINTR: fail("report fsync failed")

proc writeOne(dir:cint; leaf,data:string) =
  let fd=createFile(dir,leaf.cstring)
  if fd<0: fail("private report creation failed")
  var complete=false
  defer:
    discard posix.close(fd)
    if not complete: discard removeFile(dir,leaf.cstring)
  var offset=0
  while offset<data.len:
    let n=posix.write(fd,unsafeAddr data[offset],data.len-offset)
    if n<0 and errno==EINTR: continue
    if n<=0: fail("report write failed")
    offset+=n
  sync(fd)
  complete=true

proc saveReport*(home:string; data:JsonNode):tuple[jsonPath,textPath:string] =
  if getuid()==0 or getuid()!=geteuid() or not home.isAbsolute() or '\0' in home:
    fail("report requires the owning desktop account")
  let jsonData=data.pretty(2) & "\n"
  let textData=renderReport(data)
  if jsonData.len>16*1024*1024 or textData.len>16*1024*1024: fail("report exceeds limit")
  let dir=reportDirectory(home.cstring)
  if dir<0: fail("untrusted hardware report directory")
  defer: discard posix.close(dir)
  let prefix=getTime().utc.format("yyyyMMdd'T'HHmmss'Z-'") & randomId()[0..11]
  let jsonLeaf=prefix & ".json"
  let textLeaf=prefix & ".txt"
  var jsonMade,textMade:bool
  try:
    writeOne(dir,jsonLeaf,jsonData)
    jsonMade=true
    writeOne(dir,textLeaf,textData)
    textMade=true
    sync(dir)
  except CatchableError:
    if jsonMade: discard removeFile(dir,jsonLeaf.cstring)
    if textMade: discard removeFile(dir,textLeaf.cstring)
    raise
  let path=home/".local/state/hardware-tuning"
  (path/jsonLeaf,path/textLeaf)
