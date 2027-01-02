## Fixed NVIDIA application-clock compatibility transport. Only the exact
## package executable, a physical GPU UUID and closed operations are allowed.
## Driver errors never authorize a fallback after an uncertain mutation.
import std/[algorithm,json,sets,strutils]
import transaction, child_runner

const
  smiPath="__INSTALLER_PATH_DIR_USR__/bin/nvidia-smi"
  packagePath="__INSTALLER_PATH_DIR_USR_LIB__/nvidia/current/nvidia-smi"
  formatArg="--format=csv,noheader,nounits"

let environment= @["PATH=__INSTALLER_PATH_DIR_USR_BIN__:/bin","LANG=C","LC_ALL=C","HOME=/"]

{.emit: """
#include <limits.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static int ht_smi_trusted(const char *path, int directory) {
    struct stat st;
    if (lstat(path,&st) || st.st_uid || st.st_gid || (st.st_mode&0022)) return 0;
    return directory ? S_ISDIR(st.st_mode) :
        S_ISREG(st.st_mode) && !(st.st_mode&06000) && (st.st_mode&0111);
}
static int ht_smi_path(const char *primary,const char *package,char *out) {
    char resolved[PATH_MAX],parent[PATH_MAX];
    if (!realpath(primary,resolved)) return 0;
    if (strcmp(resolved,primary) && strcmp(resolved,package)) return -1;
    if (!ht_smi_trusted(resolved,0)) return -1;
    size_t len=strnlen(resolved,sizeof parent);
    if (len>=sizeof parent) return -1;
    memcpy(parent,resolved,len+1);
    char *slash;
    while ((slash=strrchr(parent,'/')) && slash!=parent) {
        *slash=0;
        if (!ht_smi_trusted(parent,1)) return -1;
    }
    if (!ht_smi_trusted("/",1)) return -1;
    memcpy(out,resolved,len+1);
    return 1;
}
""".}
proc commandPath(primary,package,output:cstring):cint {.importc:"ht_smi_path",nodecl.}

type SmiOperation = enum supportedTable,currentPair,defaultPair,applyPair,resetPair,
                         lockGpu,unlockGpu,lockMemory,unlockMemory

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)
proc unavailable(message:string) {.noreturn.}=raise newException(UnsupportedControl,message)

proc validPhysicalUuid*(uuid:string):bool =
  if not uuid.startsWith("GPU-") or uuid.len notin 12..104: return false
  for i in 4..<uuid.len:
    if uuid[i] notin {'A'..'Z','a'..'z','0'..'9','-'}: return false
  true

proc clockNumber(value:string):int =
  if value.len notin 1..6: fail("invalid NVIDIA clock number")
  for ch in value:
    if ch notin {'0'..'9'}: fail("invalid NVIDIA clock number")
  result=parseInt(value)
  if result<=0: fail("nonpositive NVIDIA clock number")

proc parsePair*(row:string):tuple[memory,graphics:int] =
  let fields=row.split(',')
  if fields.len!=2: fail("invalid NVIDIA clock pair")
  (clockNumber(fields[0].strip()),clockNumber(fields[1].strip()))

proc pairText(pair:tuple[memory,graphics:int]):string =
  $pair.memory & "," & $pair.graphics

proc parseClockTable*(raw:string):seq[JsonNode] =
  if raw.len>65536: fail("NVIDIA supported clock output exceeds limit")
  var pairs:seq[tuple[memory,graphics:int]]
  var seen=initHashSet[string]()
  var count=0
  for row in raw.splitLines():
    if row.strip().len==0: continue
    inc count
    if count>maxAlternatives: fail("NVIDIA supported clock table exceeds limit")
    let pair=parsePair(row)
    if pair.pairText() notin seen:
      seen.incl(pair.pairText())
      pairs.add(pair)
  if pairs.len==0: fail("empty NVIDIA supported clock table")
  pairs.sort(proc(a,b:tuple[memory,graphics:int]):int =
    result=cmp(b.memory,a.memory)
    if result==0: result=cmp(b.graphics,a.graphics))
  for pair in pairs: result.add(%pair.pairText())

proc parseSinglePair*(raw:string):JsonNode =
  if raw.len>65536: fail("NVIDIA application clock output exceeds limit")
  var count=0
  for row in raw.splitLines():
    if row.strip().len==0: continue
    inc count
    if count!=1: fail("unexpected NVIDIA application clock row count")
    result= %parsePair(row).pairText()
  if count!=1: fail("missing NVIDIA application clock pair")

proc resolveSmiPath*(primary,package:string):string =
  ## Metadata-only admission; production callers provide fixed package paths.
  if primary.len==0 or package.len==0 or '\0' in primary or '\0' in package:
    fail("invalid NVIDIA executable path")
  var output:array[4096,char]
  let admission=commandPath(primary.cstring,package.cstring,cast[cstring](addr output[0]))
  if admission==0: unavailable("NVIDIA compatibility executable unavailable")
  if admission!=1: fail("untrusted NVIDIA compatibility executable")
  $cast[cstring](addr output[0])

proc execute(uuid:string; operation:SmiOperation; verify:OwnershipCheck; value=""):string =
  if not validPhysicalUuid(uuid) or verify==nil: fail("invalid NVIDIA compatibility authority")
  var args= @[resolveSmiPath(smiPath,packagePath),"--id=" & uuid]
  case operation
  of supportedTable: args.add(@["--query-supported-clocks=memory,graphics",formatArg])
  of currentPair: args.add(@["--query-gpu=clocks.applications.memory,clocks.applications.graphics",formatArg])
  of defaultPair: args.add(@["--query-gpu=clocks.default_applications.memory,clocks.default_applications.graphics",formatArg])
  of applyPair: args.add("--applications-clocks=" & parsePair(value).pairText())
  of resetPair: args.add("--reset-applications-clocks")
  of lockGpu,lockMemory:
    let pair=parsePair(value)
    if pair.memory>pair.graphics: fail("inverted NVIDIA lock range")
    args.add((if operation==lockGpu: "--lock-gpu-clocks=" else: "--lock-memory-clocks=") & pair.pairText())
  of unlockGpu: args.add("--reset-gpu-clocks")
  of unlockMemory: args.add("--reset-memory-clocks")
  verify() # Receipt and current physical identity checked before every operation.
  let response=runChild(args,environment,5000,maximum=65536)
  if response.outcome==childUnknown:
    raise newException(UnknownMutation,"NVIDIA compatibility helper outcome unknown; retain journal")
  if response.outcome!=childExited: fail("NVIDIA compatibility helper did not start")
  if response.status==3: unavailable("NVIDIA compatibility operation unsupported by device")
  if response.status!=0:
    fail("NVIDIA compatibility operation failed (exit " & $response.status & ")")
  response.output

proc smiSupported*(uuid:string; verify:OwnershipCheck):seq[JsonNode] =
  parseClockTable(execute(uuid,supportedTable,verify))
proc smiApplication*(uuid:string; verify:OwnershipCheck; factory=false):JsonNode =
  parseSinglePair(execute(uuid,(if factory: defaultPair else: currentPair),verify))
proc smiSetApplication*(uuid:string; verify:OwnershipCheck; value:string) =
  discard execute(uuid,applyPair,verify,value)
proc smiResetApplication*(uuid:string; verify:OwnershipCheck) =
  discard execute(uuid,resetPair,verify)
proc smiSetLock*(uuid:string; verify:OwnershipCheck; memory:bool; value:string) =
  discard execute(uuid,(if memory: lockMemory else: lockGpu),verify,value)
proc smiResetLock*(uuid:string; verify:OwnershipCheck; memory:bool) =
  discard execute(uuid,(if memory: unlockMemory else: unlockGpu),verify)
