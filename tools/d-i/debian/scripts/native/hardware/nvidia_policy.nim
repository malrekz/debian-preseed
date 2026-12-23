## NVIDIA policy identity and crash-safe publication. The worker only verifies
## the prepared receipt; the separately confined bootstrap supplies the fixed
## capability preparation and AppArmor reload callbacks. Both share nvidia.lock.
import std/[algorithm,json,options,posix,strutils,tables]
import state_store, transaction, sha256_identity

type
  NodeRecord {.bycopy.} = object
    leaf:array[128,char]
    device,inode,rdev:uint64

{.emit: """
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>
struct ht_node { char leaf[128]; uint64_t device,inode,rdev; };
static int ht_digits(const char *s) {
    if (!*s) return 0;
    for (;*s;s++) if (*s<'0' || *s>'9') return 0;
    return 1;
}
static int ht_node_name(const char *s,int caps) {
    if (caps) return !strncmp(s,"nvidia-cap",10) && ht_digits(s+10);
    if (strncmp(s,"nvidia",6)) return 0;
    s+=6;
    return ht_digits(s) || !strcmp(s,"ctl") || !strcmp(s,"-modeset") ||
           !strcmp(s,"-uvm") || !strcmp(s,"-uvm-tools");
}
static int ht_nodes_dir(int fd,int caps,struct ht_node *rows,int *used,int limit) {
    struct stat st;
    if (fstat(fd,&st) || !S_ISDIR(st.st_mode) || st.st_uid!=0 || (st.st_mode&0022)) {
        close(fd); return -1;
    }
    DIR *dir=fdopendir(fd);
    if (!dir) { close(fd); return -1; }
    int result=0, scanned=0;
    for (;;) {
        errno=0;
        struct dirent *entry=readdir(dir);
        if (!entry) { if (errno) result=-1; break; }
        if (++scanned>limit) { result=-1; break; }
        if (!ht_node_name(entry->d_name,caps)) continue;
        if (*used>=256 || fstatat(dirfd(dir),entry->d_name,&st,AT_SYMLINK_NOFOLLOW) ||
            !S_ISCHR(st.st_mode) || st.st_uid!=0) { result=-1; break; }
        struct ht_node *row=&rows[(*used)++];
        int n=snprintf(row->leaf,sizeof row->leaf,"%s%s",caps?"nvidia-caps/":"",entry->d_name);
        if (n<0 || (size_t)n>=sizeof row->leaf) { result=-1; break; }
        row->device=st.st_dev; row->inode=st.st_ino; row->rdev=st.st_rdev;
    }
    closedir(dir);
    return result;
}
static int ht_nodes(const char *path,void *output) {
    struct ht_node *rows=output;
    int fd=open(path,O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (fd<0) return -1;
    int caps=openat(fd,"nvidia-caps",O_RDONLY|O_DIRECTORY|O_CLOEXEC|O_NOFOLLOW);
    if (caps<0 && errno!=ENOENT) { close(fd); return -1; }
    int count=0;
    if (ht_nodes_dir(fd,0,rows,&count,4096)) {
        if (caps>=0) close(caps);
        return -1;
    }
    if (caps>=0 && ht_nodes_dir(caps,1,rows,&count,256)) return -1;
    return count;
}
static unsigned int ht_major(uint64_t device) { return major((dev_t)device); }
static unsigned int ht_minor(uint64_t device) { return minor((dev_t)device); }
""".}
proc scanNodes(path:cstring; rows:pointer):cint {.importc:"ht_nodes",nodecl.}
proc majorNumber(value:uint64):cuint {.importc:"ht_major",nodecl.}
proc minorNumber(value:uint64):cuint {.importc:"ht_minor",nodecl.}

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc validRoot(path:string):bool =
  if path.len notin 2..512 or path[0]!='/' or path.endsWith("/") or ".." in path: return false
  for ch in path:
    if ch notin {'A'..'Z','a'..'z','0'..'9','/','_','-','.'}: return false
  "//" notin path

proc snapshotNodes*(devRoot:string):JsonNode =
  if not validRoot(devRoot): fail("invalid NVIDIA device root")
  var rows:array[256,NodeRecord]
  let count=scanNodes(devRoot.cstring,addr rows[0])
  if count<0: fail("untrusted NVIDIA node inventory")
  var nodes:seq[JsonNode]
  for i in 0..<int(count):
    let row=rows[i]
    if row.device>uint64(high(int64)) or row.inode>uint64(high(int64)) or row.rdev>uint64(high(int64)):
      fail("NVIDIA node identity exceeds representable range")
    let leaf = $cast[cstring](unsafeAddr row.leaf[0])
    nodes.add(%*[devRoot & "/" & leaf,int64(row.device),int64(row.inode),int64(row.rdev)])
  nodes.sort(proc(a,b:JsonNode):int=cmp(a[0].getStr(),b[0].getStr()))
  result=newJArray()
  for row in nodes: result.add(row)

proc identities(nodes:JsonNode):Table[string,int64] =
  if nodes==nil or nodes.kind!=JArray or nodes.len notin 1..256:
    fail("invalid NVIDIA node record")
  for row in nodes.items:
    if row.kind!=JArray or row.len!=4 or row[0].kind!=JString or row[0].getStr().len notin 1..1024:
      fail("invalid NVIDIA node record")
    for i in 1..3:
      if row[i].kind!=JInt or row[i].getBiggestInt()<0: fail("invalid NVIDIA node identity")
    let name=row[0].getStr()
    if result.hasKey(name): fail("duplicate NVIDIA node identity")
    result[name]=row[3].getBiggestInt()

proc sameNodes*(expected,actual:JsonNode):bool =
  try:
    discard identities(expected)
    discard identities(actual)
    expected==actual
  except TuningError: false

proc renderRules*(devRoot:string; nodes:JsonNode):string =
  if not validRoot(devRoot): fail("invalid NVIDIA device root")
  let values=identities(nodes)
  var names:seq[string]
  for path in values.keys:
    if not path.startsWith(devRoot & "/"): fail("NVIDIA device escaped root")
    names.add(path)
  names.sort()
  for path in names:
    let value=uint64(values[path])
    result.add(devRoot & "/char/" & $majorNumber(value) & ":" & $minorNumber(value) & " w,\n")

proc verifyPrepared*(policy:StateDir; devRoot:string) =
  if policy.readPolicy(recoveryBundle).isSome:
    fail("NVIDIA policy restoration unproven; retained recovery requires refresh")
  let rules=policy.readPolicy(rulesFile)
  let receipt=policy.readPolicy(receiptFile)
  if rules.isNone or receipt.isNone: fail("NVIDIA policy unavailable or stale")
  let nodes=snapshotNodes(devRoot)
  let record=strictJson(receipt.get())
  if record.kind!=JObject or record.len!=3 or not record.hasKey("schema") or
      record["schema"].kind!=JString or record["schema"].getStr()!="native-nvidia-receipt/1" or
      not record.hasKey("nodes") or not record.hasKey("rules_sha256") or
      record["rules_sha256"].kind!=JString or not sameNodes(record["nodes"],nodes):
    fail("NVIDIA policy unavailable or stale")
  let expected=renderRules(devRoot,nodes)
  if rules.get()!=expected or record["rules_sha256"].getStr()!=sha256Hex(expected):
    fail("NVIDIA policy unavailable or stale")

const missingRules="# previous include absent\n"
const missingReceipt="# previous record absent\n"

proc restore(policy:StateDir; oldRules,oldReceipt:string; reload:OwnershipCheck) =
  if oldRules==missingRules: policy.deletePolicy(rulesFile)
  else: policy.writePolicy(rulesFile,oldRules)
  if oldReceipt==missingReceipt: policy.deletePolicy(receiptFile)
  else: policy.writePolicy(receiptFile,oldReceipt)
  reload() # must verify enforced worker profile before markers are cleared
  policy.deletePolicy(recoveryBundle)

proc preparePolicy*(state,policy:StateDir; devRoot:string; prepareCapabilities,reload:OwnershipCheck) =
  if prepareCapabilities==nil or reload==nil: fail("missing confined NVIDIA bootstrap authority")
  let lock=state.lockState("nvidia.lock")
  defer: discard posix.close(lock)
  let bundle=policy.readPolicy(recoveryBundle)
  if bundle.isSome:
    let data=strictJson(bundle.get())
    if data.kind!=JObject or data.len!=3 or not data.hasKey("schema") or
        data["schema"].kind!=JString or data["schema"].getStr()!="native-nvidia-recovery/1" or
        not data.hasKey("rules") or data["rules"].kind!=JString or
        not data.hasKey("receipt") or data["receipt"].kind!=JString:
      fail("invalid retained NVIDIA recovery bundle")
    policy.restore(data["rules"].getStr(),data["receipt"].getStr(),reload)
  prepareCapabilities()
  let nodes=snapshotNodes(devRoot)
  let rules=renderRules(devRoot,nodes)
  let oldRules=policy.readPolicy(rulesFile).get(missingRules)
  let oldReceipt=policy.readPolicy(receiptFile).get(missingReceipt)
  # One atomic recovery record, not two separately deleted markers. Every
  # interruption leaves either a complete previous snapshot or no mutation.
  let previous= $(%*{"schema":"native-nvidia-recovery/1","rules":oldRules,"receipt":oldReceipt}) & "\n"
  policy.writePolicy(recoveryBundle,previous)
  try:
    policy.writePolicy(rulesFile,rules)
    reload()
    if not sameNodes(nodes,snapshotNodes(devRoot)): fail("NVIDIA nodes changed during policy preparation")
    policy.writePolicy(receiptFile,$(%*{"schema":"native-nvidia-receipt/1","nodes":nodes,"rules_sha256":sha256Hex(rules)}) & "\n")
  except UnknownMutation:
    # The parser or device-preparation child may still be active. Retain the
    # single durable recovery bundle; no concurrent rollback/reload.
    raise
  except CatchableError as original:
    let message=original.msg
    try: policy.restore(oldRules,oldReceipt,reload)
    except UnknownMutation: raise
    except CatchableError as recovery:
      fail("NVIDIA policy restoration unproven: " & message & "; " & recovery.msg)
    fail(message)
  policy.deletePolicy(recoveryBundle)
