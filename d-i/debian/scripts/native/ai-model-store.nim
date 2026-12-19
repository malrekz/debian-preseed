## Bounded, descriptor-validated managed model inventory and exact catalog rows.
import std/[algorithm,json,os,posix,sets,strutils,tables]
import ai_model_catalog,ai_runtime_config

# Use libc's architecture-specific open flags; Nim's POSIX bindings
# do not expose every Linux flag on all supported compiler versions.
var linuxOpenNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

{.emit: """
#include <grp.h>
#include <stdint.h>
static int ai_store_group(uint32_t *value) {
    struct group *g=getgrnam("devops");
    if(!g)return -1;
    *value=(uint32_t)g->gr_gid;
    return 0;
}
""".}
proc groupRaw(value:ptr uint32):cint {.importc:"ai_store_group",nodecl.}
proc invalid(message:string) {.noreturn.}=raise newException(ValueError,message)
proc modelGroup():Gid =
  var value:uint32
  if groupRaw(addr value)!=0:invalid("managed devops group unavailable")
  Gid(value)

proc admittedDirectory(kind:Family; gid:Gid):string =
  result=modelDirectory(kind)
  var st:Stat
  if not canonical(result) or lstat(result.cstring,st)!=0 or not S_ISDIR(st.st_mode) or
      st.st_uid!=Uid(0) or st.st_gid!=gid or (st.st_mode and Mode(0o7777))!=Mode(0o2750):
    invalid("unsafe managed model directory")

proc inspectModel(kind:Family; path,directory:string; gid:Gid):bool =
  if not admittedAbsolutePath(path) or path!=directory & "/" & extractFilename(path) or
      not validFilename(kind,extractFilename(path)) or not canonical(path):return false
  let fd=posix.open(path.cstring,O_RDONLY or linuxOpenNoFollow or O_NONBLOCK or O_CLOEXEC)
  if fd<0:return false
  defer:discard posix.close(fd)
  var st,named:Stat
  if fstat(fd,st)!=0 or not S_ISREG(st.st_mode) or st.st_uid!=Uid(0) or st.st_gid!=gid or
      (st.st_mode and Mode(0o7777))!=Mode(0o640) or st.st_size<4 or st.st_nlink!=1:return false
  var header=newString(4)
  var used=0
  while used<4:
    let n=posix.read(fd,addr header[used],4-used)
    if n<0 and errno==EINTR:continue
    if n<=0:return false
    used+=int(n)
  header==magic(kind) and lstat(path.cstring,named)==0 and named.st_dev==st.st_dev and
    named.st_ino==st.st_ino and named.st_uid==st.st_uid and named.st_gid==st.st_gid and
    named.st_mode==st.st_mode and named.st_size==st.st_size

proc validateModel*(kind:Family; path:string):string =
  let gid=modelGroup()
  let directory=admittedDirectory(kind,gid)
  if not inspectModel(kind,path,directory,gid):invalid("model admission rejected")
  path

proc installedModels*(kind:Family):seq[string] =
  let gid=modelGroup()
  let directory=admittedDirectory(kind,gid)
  var scanned=0
  for entry in walkDir(directory):
    inc scanned
    if scanned>100000:invalid("model inventory exceeds scan bound")
    if entry.kind==pcFile and inspectModel(kind,entry.path,directory,gid):
      result.add(entry.path)
      if result.len>200:invalid("too many installed models")
  result.sort()

proc favoriteModels*(doc:JsonNode):seq[string] =
  var seen=initHashSet[string]()
  for item in doc["llama"]["favorite_models"]:
    try:
      let path=validateModel(llamaFamily,item.getStr())
      if path notin seen:
        seen.incl(path)
        result.add(path)
    except CatchableError:discard

proc activeModel*(kind:Family; doc:JsonNode):string =
  let section=doc[familyName(kind)]
  let active=section["active_model"].getStr()
  if active.len>0:return validateModel(kind,active)
  if kind==llamaFamily:
    let model=section["default_model"].getStr()
    if model.len>0:return validateModel(kind,model)
    return validateModel(kind,loadConfig(LlamaConfig,LlamaKeys)["LLAMA_MODEL"])
  validateModel(kind,loadConfig(WhisperConfig,WhisperKeys)["WHISPER_MODEL"])

proc resolveName*(kind:Family; name:string; doc:JsonNode; favorite=false):string =
  if not validFilename(kind,name):invalid("invalid model filename")
  result=validateModel(kind,modelDirectory(kind) & "/" & name)
  if favorite and (kind!=llamaFamily or result notin favoriteModels(doc)):invalid("not a favorite model")

proc field(value:string; width:int; right=false):string =
  let clipped=value[0..<min(width,value.len)]
  let padding=repeat(' ',width-clipped.len)
  if right:padding & clipped else:clipped & padding

proc tableRow(values:array[9,string]):string =
  field(values[0],32) & "  " & field(values[1],12) & "  " & field(values[2],7) &
    "  " & field(values[3],9,true) & "  " & field(values[4],7,true) &
    "  " & field(values[5],7,true) & "  " & field(values[6],7,true) &
    "  " & field(values[7],10) & "  " & values[8][0..<min(36,values[8].len)]

proc displayRow*(entry:CatalogEntry):string =
  tableRow([entry.displayName,entry.language,entry.parameters,$entry.fileMib & " MiB",
    $entry.minRamGib & " GiB",$entry.recommendedRamGib & " GiB",entry.cpuCores,entry.weights,entry.notes])

proc catalogRows*(kind:Family):seq[string] =
  result= @[tableRow(["MODEL","LANGUAGE","PARAMS","SIZE","RAM MIN","RAM REC","CPU","WEIGHTS","NOTES"]),
    tableRow([repeat('-',32),repeat('-',12),repeat('-',7),repeat('-',9),repeat('-',7),repeat('-',7),
      repeat('-',7),repeat('-',10),repeat('-',36)])]
  for entry in catalogEntries(kind):result.add(displayRow(entry))

proc resolveDisplay*(kind:Family; row:string):string =
  if row.len notin 1..200:invalid("invalid catalog selection")
  for ch in row:
    if ch notin {' '..'~'}:invalid("invalid catalog selection")
  for entry in catalogEntries(kind):
    if displayRow(entry)==row:
      if result.len>0:invalid("ambiguous catalog selection")
      result=entry.id
  if result.len==0:invalid("unknown catalog selection")

proc storeSelfTest*():bool =
  let row=displayRow(CatalogEntry(displayName:"Example",language:"en",parameters:"1B",
    fileMib:123,minRamGib:2,recommendedRamGib:4,cpuCores:"4",weights:"Q4",notes:"sample"))
  row.len==113 and row.startsWith("Example") and row.endsWith("sample") and "123 MiB" in row
