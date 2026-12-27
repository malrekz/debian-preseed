## Read GGUF header/metadata/tensor descriptors without loading tensor data.
## Fixed-size pread cache, explicit little-endian decoder, no vendor bindings.
import std/[json,math,strutils,tables,unicode]
import posix

const ModelRoot* = "__INSTALLER_PATH_DIR_POOL__/cache/llama/models"
const MaxMetadata = 536870912'u64
const CacheBytes = 65536
const TensorNames = ["F32","F16","Q4_0","Q4_1","","","Q5_0","Q5_1","Q8_0","Q8_1",
  "Q2_K","Q3_K","Q4_K","Q5_K","Q6_K","Q8_K","IQ2_XXS","IQ2_XS","IQ3_XXS",
  "IQ1_S","IQ4_NL","IQ3_S","IQ2_S","IQ4_XS","I8","I16","I32","I64","F64",
  "IQ1_M","BF16","Q4_0_4_4","Q4_0_4_8","Q4_0_8_8","TQ1_0","TQ2_0","IQ4_NL_4_4",
  "IQ4_NL_4_8","IQ4_NL_8_8"]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <grp.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>
static int ai_ascii_alnum(unsigned char c) {
    return (c>='a'&&c<='z')||(c>='A'&&c<='Z')||(c>='0'&&c<='9');
}
static int ai_walk_open(const char *path,int leaf_flags) {
    /* Walk absolute components from / with O_NOFOLLOW rather than openat2:
       llama-server.service and llama-whisper-guard.service set
       RestrictSUIDSGID=yes, under which systemd rejects openat2(2) with ENOSYS. */
    char copy[4096];
    size_t len=path ? strlen(path) : 0;
    if (!path || path[0]!='/' || len<2 || len>=sizeof copy) return -1;
    memcpy(copy,path,len+1);
    int dir=open("/",O_PATH|O_DIRECTORY|O_CLOEXEC);
    if (dir<0) return -1;
    struct stat rs;
    if (fstat(dir,&rs) || !S_ISDIR(rs.st_mode) || rs.st_uid!=0 || (rs.st_mode&022)) {
        close(dir); return -1;
    }
    char *save=NULL;
    char *part=strtok_r(copy,"/",&save);
    if (!part || !strcmp(part,"proc")) { close(dir); return -1; }
    while (part) {
        if (!strcmp(part,".") || !strcmp(part,"..")) { close(dir); return -1; }
        char *next_part=strtok_r(NULL,"/",&save);
        int flags=next_part ? (O_PATH|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC) : leaf_flags;
        int next=openat(dir,part,flags);
        close(dir); dir=next;
        if (dir<0) return -1;
        part=next_part;
    }
    return dir;
}
static int ai_model_open(const char *path,const char *root,int managed,uint64_t *size) {
    char *canonical=realpath(path,NULL);
    if (!canonical) return -1;
    int fd=-1,dir=-1;
    size_t n=strlen(root);
    struct stat s;
    const int file_flags=O_RDONLY|O_CLOEXEC|O_NOFOLLOW|O_NONBLOCK;
    gid_t gid=0;
    if (managed) {
        struct group *g=getgrnam("devops");
        if (!g || strcmp(path,canonical) || strncmp(canonical,root,n) ||
            canonical[n]!='/' || strchr(canonical+n+1,'/')) goto done;
        gid=g->gr_gid;
        const char *leaf=canonical+n+1;
        size_t len=strlen(leaf);
        if (len<6 || len>133 || strcmp(leaf+len-5,".gguf") ||
            !ai_ascii_alnum((unsigned char)leaf[0])) goto done;
        for (size_t i=0;i<len-5;i++)
            if (!ai_ascii_alnum((unsigned char)leaf[i]) &&
                leaf[i]!='.' && leaf[i]!='_' && leaf[i]!='-') goto done;
        dir=ai_walk_open(root,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
        if (dir<0 || fstat(dir,&s) || !S_ISDIR(s.st_mode) ||
            s.st_uid!=0 || s.st_gid!=gid || (s.st_mode&07777)!=02750) goto done;
        fd=openat(dir,leaf,file_flags);
    } else {
        fd=ai_walk_open(canonical,file_flags);
    }
    if (fd<0) goto done;
    if (fstat(fd,&s) || !S_ISREG(s.st_mode) || s.st_size<24 ||
        (uint64_t)s.st_size>107374182400ULL) goto fail;
    if (managed && (s.st_uid!=0 || s.st_gid!=gid ||
                    (s.st_mode&07777)!=0640)) goto fail;
    *size=(uint64_t)s.st_size;
    goto done;
fail:
    close(fd);fd=-1;
done:
    if (dir>=0) close(dir);
    free(canonical);return fd;
}
static int ai_model_read(int fd,void *buffer,size_t length,uint64_t offset) {
    size_t used=0;
    while (used<length) {
        ssize_t got=pread(fd,(char *)buffer+used,length-used,(off_t)(offset+used));
        if (got<0 && errno==EINTR) continue;
        if (got<=0) return -1;
        used+=(size_t)got;
    }
    return 0;
}
""".}
proc modelOpen(path,root:cstring; managed:cint; size:ptr uint64):cint {.importc:"ai_model_open",nodecl.}
proc modelRead(fd:cint; data:pointer; length:csize_t; offset:uint64):cint {.importc:"ai_model_read",nodecl.}

type
  GgufInfo* = object
    path*:string
    sizeBytes*,tensorCount*,metadataCount*,parameterCount*:uint64
    version*:int
    metadata*:JsonNode
    tensorTypes*:Table[string,int]
  Reader = object
    fd:cint
    size,position,cacheAt:uint64
    cached:int
    cache:array[CacheBytes,char]
    fixture:string

proc refuse(message:string) {.noreturn.}=raise newException(ValueError,message)
proc check(r:var Reader; length:uint64) =
  if r.position>r.size or length>r.size-r.position or
      r.position>MaxMetadata+24 or length>MaxMetadata+24-r.position:
    refuse("GGUF descriptor exceeds file or metadata bound")
proc skip(r:var Reader; length:uint64) =
  r.check(length)
  r.position+=length
proc refill(r:var Reader) =
  r.cacheAt=r.position
  r.cached=int(min(uint64(CacheBytes),r.size-r.position))
  if r.cached<=0:refuse("truncated GGUF")
  if r.fd<0:copyMem(addr r.cache[0],unsafeAddr r.fixture[int(r.position)],r.cached)
  elif modelRead(r.fd,addr r.cache[0],csize_t(r.cached),r.position)!=0:refuse("GGUF read failed")
proc byteAt(r:var Reader):uint64 =
  r.check(1)
  if r.position<r.cacheAt or r.position-r.cacheAt>=uint64(r.cached):r.refill()
  result=uint64(ord(r.cache[int(r.position-r.cacheAt)]))
  inc r.position
proc number(r:var Reader; width:int):uint64 =
  # Validate the entire little-endian scalar once. A scalar may cross the
  # pread cache boundary; consume only bytes in the current valid window.
  if width notin 1..8:refuse("invalid GGUF scalar width")
  r.check(uint64(width))
  var used=0
  result=0
  while used<width:
    if r.position<r.cacheAt or r.position-r.cacheAt>=uint64(r.cached):r.refill()
    let offset=int(r.position-r.cacheAt)
    let count=min(width-used,r.cached-offset)
    for i in 0..<count:
      result=result or (uint64(ord(r.cache[offset+i])) shl (8*(used+i)))
    used+=count
    r.position+=uint64(count)
proc readText(r:var Reader; retain:bool; maximum=1048576):string =
  let length=r.number(8)
  if length>268435456'u64:refuse("GGUF string bound")
  if not retain:
    r.skip(length)
    return ""
  if length>uint64(maximum):refuse("GGUF text decode bound")
  r.check(length)
  result=newString(int(length))
  var used=0
  while used<result.len:
    if r.position<r.cacheAt or r.position-r.cacheAt>=uint64(r.cached):r.refill()
    let offset=int(r.position-r.cacheAt)
    let count=min(result.len-used,r.cached-offset)
    copyMem(addr result[used],addr r.cache[offset],count)
    used+=count
    r.position+=uint64(count)
  if validateUtf8(result) != -1 or '\0' in result:refuse("invalid GGUF UTF-8")
proc width(kind:uint64):int =
  case kind
  of 0,1,7:1
  of 2,3:2
  of 4,5,6:4
  of 10,11,12:8
  else:0
proc interested(key:string):bool =
  if key in ["general.architecture","general.name","general.author","general.description",
             "general.license","general.license.name","general.license.link","general.file_type"]:return true
  for suffix in [".context_length",".block_count",".embedding_length",".attention.head_count",
                 ".attention.head_count_kv",".attention.key_length",".attention.value_length"]:
    if key.endsWith(suffix):return true

proc value(r:var Reader; kind:uint64; retain:bool):JsonNode =
  let bytes=width(kind)
  if bytes>0:
    if not retain:r.skip(uint64(bytes));return nil
    let raw=r.number(bytes)
    case kind
    of 1:return newJInt(int64(cast[int8](uint8(raw))))
    of 3:return newJInt(int64(cast[int16](uint16(raw))))
    of 5:return newJInt(int64(cast[int32](uint32(raw))))
    of 11:return newJInt(cast[int64](raw))
    of 6,12:
      let f=if kind==6:float64(cast[float32](uint32(raw))) else:cast[float64](raw)
      if classify(f) in {fcNan,fcInf,fcNegInf}:refuse("nonfinite GGUF metadata")
      return newJFloat(f)
    else:
      if raw>uint64(high(int64)):refuse("GGUF metadata integer bound")
      return newJInt(int64(raw))
  if kind==8:
    let raw=r.readText(retain)
    if retain:return newJString(raw)
    return nil
  if kind!=9:refuse("unsupported GGUF value type")
  let element=r.number(4)
  let count=r.number(8)
  if retain or count>10000000'u64:refuse("GGUF array bound")
  let elementBytes=width(element)
  if elementBytes>0:r.skip(count*uint64(elementBytes))
  elif element==8 and count<=2000000'u64:
    var arrRem = int(count)
    while arrRem > 0:
      dec arrRem
      discard r.readText(false)
  else:refuse("unsupported GGUF array")
  nil

proc parse(r:var Reader):GgufInfo =
  for ch in "GGUF":
    if r.byteAt()!=uint64(ord(ch)):refuse("invalid GGUF magic")
  let version=r.number(4)
  if version notin [2'u64,3'u64]:refuse("unsupported GGUF version")
  result.version=int(version)
  result.sizeBytes=r.size
  result.tensorCount=r.number(8)
  result.metadataCount=r.number(8)
  if result.tensorCount>1000000 or result.metadataCount>100000:refuse("GGUF count bound")
  result.metadata=newJObject()
  var retained=0
  var metaRem = int(result.metadataCount)
  while metaRem > 0:
    dec metaRem
    let key=r.readText(true,4096)
    if key.len==0:refuse("empty GGUF metadata key")
    let kind=r.number(4)
    let retain=interested(key) and (kind!=9 or key.startsWith("general."))
    let item=r.value(kind,retain)
    if item!=nil:
      if result.metadata.hasKey(key):refuse("duplicate GGUF metadata")
      retained+=key.len+64
      if item.kind==JString:retained+=item.getStr().len
      if retained>8*1024*1024:refuse("retained GGUF metadata bound")
      result.metadata[key]=item
  var tensorRem = int(result.tensorCount)
  while tensorRem > 0:
    dec tensorRem
    discard r.readText(false)
    let dims=r.number(4)
    if dims<1 or dims>8:refuse("invalid GGUF dimensions")
    var parameters=1'u64
    var dimRem = int(dims)
    while dimRem > 0:
      dec dimRem
      let dimension=r.number(8)
      if dimension==0 or dimension>10000000000'u64 or parameters>10000000000000'u64 div dimension:
        refuse("GGUF tensor parameter bound")
      parameters*=dimension
    if parameters>100000000000000'u64-result.parameterCount:refuse("GGUF model parameter bound")
    result.parameterCount+=parameters
    let kind=r.number(4)
    discard r.number(8)
    let label=if kind<uint64(TensorNames.len) and TensorNames[int(kind)].len>0:TensorNames[int(kind)] else:"TYPE_" & $kind
    if not result.tensorTypes.hasKey(label) and result.tensorTypes.len>=256:refuse("GGUF tensor type bound")
    result.tensorTypes.mgetOrPut(label,0)+=1

proc validateManagedGguf*(path:string) =
  if path.len notin 1..4096 or '\0' in path or '\n' in path or '\r' in path:
    refuse("invalid model path")
  var size:uint64
  let fd=modelOpen(path.cstring,ModelRoot.cstring,1,addr size)
  if fd<0:refuse("model file admission failed")
  defer:discard posix.close(fd)
  var header:array[4,char]
  if modelRead(fd,addr header[0],4,0)!=0 or header!=['G','G','U','F']:
    refuse("invalid GGUF magic")

proc inspectGguf*(path:string; managed:bool):GgufInfo =
  if path.len==0 or path.len>4096 or '\0' in path or '\n' in path or '\r' in path:
    refuse("invalid model path")
  var size:uint64
  let fd=modelOpen(path.cstring,ModelRoot.cstring,cint(managed),addr size)
  if fd<0:refuse("model file admission failed")
  defer:discard posix.close(fd)
  var reader=Reader(fd:fd,size:size)
  result=parse(reader)
  result.path=path

proc textValue*(info:GgufInfo; key:string):string =
  if info.metadata.hasKey(key) and info.metadata[key].kind==JString:info.metadata[key].getStr()
  else:""
proc architecture*(info:GgufInfo):string = info.textValue("general.architecture")
proc contextLength*(info:GgufInfo):int64 =
  let key=info.architecture & ".context_length"
  if info.metadata.hasKey(key) and info.metadata[key].kind==JInt and info.metadata[key].getBiggestInt()>0:
    return int64(info.metadata[key].getBiggestInt())
  for name,item in info.metadata:
    if name.endsWith(".context_length") and item.kind==JInt and item.getBiggestInt()>0:
      return int64(item.getBiggestInt())
proc licenseText*(info:GgufInfo):string =
  var values:seq[string]
  for key in ["general.license","general.license.name","general.license.link"]:
    let text=info.textValue(key)
    if text.len>0 and text notin values:values.add(text)
  values.join(" | ")

proc fixtureNumber(raw:var string; value:uint64; n:int) =
  for i in 0..<n:raw.add(char((value shr (8*i)) and 255))

proc fixtureText(raw:var string; value:string) =
  raw.fixtureNumber(uint64(value.len),8)
  raw.add(value)

proc ggufSelfTest*():bool =
  var raw="GGUF"
  raw.fixtureNumber(3,4);raw.fixtureNumber(1,8);raw.fixtureNumber(2,8)
  raw.fixtureText("general.architecture");raw.fixtureNumber(8,4);raw.fixtureText("fixture")
  raw.fixtureText("fixture.context_length");raw.fixtureNumber(4,4);raw.fixtureNumber(4096,4)
  raw.fixtureText("tensor");raw.fixtureNumber(2,4);raw.fixtureNumber(8,8);raw.fixtureNumber(16,8)
  raw.fixtureNumber(1,4);raw.fixtureNumber(0,8)
  var reader=Reader(fd: -1,size:uint64(raw.len),fixture:raw)
  let info=parse(reader)
  if info.architecture!="fixture" or info.contextLength!=4096 or info.parameterCount!=128 or info.tensorTypes.getOrDefault("F16")!=1:return false
  for length in 0..<raw.len:
    var truncated=Reader(fd: -1,size:uint64(length),fixture:raw)
    try:discard parse(truncated);return false
    except ValueError:discard
  # Exercise a scalar spanning two windows, including exact EOF and
  # rejection of a subsequent read past EOF.
  var boundary=newString(CacheBytes-3)
  boundary.fixtureNumber(0xFEDCBA9876543210'u64,8)
  var split=Reader(fd: -1,size:uint64(boundary.len),fixture:boundary)
  discard split.byteAt()
  split.skip(uint64(CacheBytes-4))
  if split.number(8)!=0xFEDCBA9876543210'u64 or split.position!=split.size:return false
  try:
    discard split.number(1)
    return false
  except ValueError:discard
  return true
