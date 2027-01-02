## Durable, single-writer schema-2 owner transaction state. The broker owns
## the existing activation.lock and transaction.json, not a second authority.
## Receipts contain only kernel resource identities, never configurations or
## credentials. A journal phase is not kernel proof: the actual adapters
## must perform the readback before acknowledging each transition.
import std/[algorithm,json,net,posix,sets,strutils,tables]
import managed_network_catalog, managed_network_veth_tuning
import managed_network_transport, managed_network_generation, managed_network_proxy, native_serialization

const journalMaximum=2*1024*1024
type
  ActivationPhase* = enum apPrepared,apApplying,apCommitIntent,apCommittedClosed,
    apComplete,apRecovery,apBootstrapPlanned,apRecoveryDrained
  ActivationRowPhase* = enum arPending,arRetained,arClosed,arOldRetired,
    arNewStaging,arNewPrepared,arNewReleasing,arReleased,arNewRetiring,
    arRecoveryRetiring,arRecoveryRetired
  ClaimKind* = enum ckCgroup,ckNamespace,ckVeth,ckNftTable,ckBpfMap,ckBpfLink,
    ckSocket,ckRoute,ckTun,ckService,ckConfig,ckNftChain,ckNftRule,ckBpfProgram,ckNftFlowtable,ckAddress
  ResourceClaim* = object
    kind*:ClaimKind
    role*,tag*:string
    scope*,device*,objectId*:uint64
  StartupQualificationTarget* = tuple[address:string,protocol:uint8,port:uint16]
  StartupQualificationControl* = object
    clientCookie*,acceptedCookie*,listenerCookie*:uint64
    clientPort*,servicePort*:uint16
  StartupQualificationRelay* = object
    clientCookie*,relayCookie*:uint64
    clientPort*,relayPort*:uint16
    control*:StartupQualificationControl
  StartupQualificationEvidence* = object
    egressInode*,egressDevice*,tableHandle*:uint64
    router4*,router6*,nat4*,nat6*:string
    controlPort*:uint16
    hostRetirementAttempted*,egressRetirementAttempted*:bool
    targets*:seq[StartupQualificationTarget]
    relays*:seq[StartupQualificationRelay]
  PrivateTrafficAttempt* = enum
    ptaNone,ptaService,ptaPayload
  PrivateFlowBoundary* = enum
    pfbHost,pfbEgress,pfbApplication
  PrivateTrafficEvidence* = object
    applicationInode*,applicationDevice*,applicationTable*:uint64
    egressInode*,egressDevice*,egressTable*:uint64
    app4*,app6*,router4*,router6*,nat4*,nat6*:string
    controlPort*:uint16
  ActivationRow* = object
    reservation*,replacement*:ReservationId
    owner*:ResourceOwner
    infrastructure*:bool
    infrastructureKind*:InfrastructureKind
    previous*:string
    decision*:ReloadDisposition
    phase*:ActivationRowPhase
    oldClaims*,intents*,newClaims*:seq[ResourceClaim]
    startup*:StartupQualificationEvidence
    privateTrafficAttempt*:PrivateTrafficAttempt
    privateFlow*:PrivateTrafficEvidence
    privateFlowRetirement*:set[PrivateFlowBoundary]
    hostZoneTrafficAttempted*,hostZoneRetirementAttempted*:bool
    sharedInstance*:ReservationId
    instanceKey*:string
    isPrivateInstance*:bool
  ActivationJournal* = object
    transaction*,boot*,previous*,target*:string
    phase*:ActivationPhase
    rows*:seq[ActivationRow]
  BootstrapOwner* = object
    reservation*:ReservationId
    kind*:InfrastructureKind
    intents*:seq[ResourceClaim]
  ActivationStoreObj* = object
    directory,lock:cint
    root:string
  ActivationStore* = ref ActivationStoreObj

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <linux/openat2.h>
#include <stdint.h>
#include <stdio.h>
#include <string.h>
#include <sys/file.h>
#include <sys/random.h>
#include <sys/stat.h>
#include <sys/syscall.h>
#include <unistd.h>

static int ma_dir(const char *root) {
    struct open_how how={.flags=O_RDONLY|O_DIRECTORY|O_CLOEXEC,
      .resolve=RESOLVE_NO_SYMLINKS|RESOLVE_NO_MAGICLINKS};
    int fd=(int)syscall(SYS_openat2,AT_FDCWD,root,&how,sizeof how);
    struct stat s;
    if(fd<3||fstat(fd,&s)||!S_ISDIR(s.st_mode)||s.st_uid||s.st_gid||(s.st_mode&0022)){
        if(fd>=0)close(fd);return -1;
    }
    return fd;
}
static int ma_file(const struct stat *s) {
    return S_ISREG(s->st_mode)&&!s->st_uid&&!s->st_gid&&s->st_nlink==1&&
      (s->st_mode&07777)==0600;
}
static int ma_same(const struct stat *a,const struct stat *b) {
    return a->st_dev==b->st_dev&&a->st_ino==b->st_ino;
}
static int ma_state_same(const struct stat *a,const struct stat *b) {
    return ma_same(a,b)&&a->st_size==b->st_size&&
      a->st_mtim.tv_sec==b->st_mtim.tv_sec&&a->st_mtim.tv_nsec==b->st_mtim.tv_nsec&&
      a->st_ctim.tv_sec==b->st_ctim.tv_sec&&a->st_ctim.tv_nsec==b->st_ctim.tv_nsec;
}
static int ma_valid(int dir,int lock,const char *root) {
    struct stat a,b,c,d;
    int fresh=ma_dir(root);
    if(fresh<3)return 0;
    int ok=!fstat(dir,&a)&&!fstat(fresh,&b)&&ma_same(&a,&b)&&
      !fstat(lock,&c)&&ma_file(&c)&&
      !fstatat(dir,"activation.lock",&d,AT_SYMLINK_NOFOLLOW)&&ma_same(&c,&d);
    close(fresh);return ok;
}
static int ma_open(const char *root,int *dir,int *lock) {
    if(!root||!dir||!lock||*dir!=-1||*lock!=-1||geteuid()!=0)return -1;
    int d=ma_dir(root),l=-1;
    if(d<3)return -1;
    l=openat(d,"activation.lock",O_RDWR|O_CREAT|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC,0600);
    if(l<3||flock(l,LOCK_EX|LOCK_NB)||!ma_valid(d,l,root)) {
        if(l>=0)close(l);close(d);return -1;
    }
    *dir=d;*lock=l;return 0;
}
static int ma_leaf(const char *leaf) {
    return leaf&&(!strcmp(leaf,"transaction.json")||!strcmp(leaf,"active"));
}
/* The runtime activation lock remains the sole transaction owner.
 * The persistent directory is a separate pinned storage location,
 * not another policy or lock authority. */
static int ma_storage_valid(int dir,int lock,const char *root,int storage,const char *path) {
    if(!ma_valid(dir,lock,root))return 0;
    if(storage==dir)return !strcmp(root,path);
    struct stat pinned,actual;
    int fresh=ma_dir(path);
    if(fresh<3)return 0;
    int ok=!fstat(storage,&pinned)&&!fstat(fresh,&actual)&&ma_same(&pinned,&actual)&&
        !pinned.st_uid&&!pinned.st_gid&&(pinned.st_mode&07777)==0700;
    close(fresh);return ok;
}
static int ma_storage_leaf(int dir,int storage,const char *leaf) {
    return storage==dir?ma_leaf(leaf):(leaf&&!strcmp(leaf,"ula-prefix"));
}
static int ma_read_at(int dir,int lock,const char *root,int storage,const char *path,
                      const char *leaf,char *buf,size_t cap) {
    if(!ma_storage_leaf(dir,storage,leaf)||!buf||!cap||
       !ma_storage_valid(dir,lock,root,storage,path))return -1;
    int fd=openat(storage,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return errno==ENOENT?0:-1;
    struct stat before,after,entry;
    int result=-1;
    if(fstat(fd,&before)||!ma_file(&before)||before.st_size<=0||
       (uint64_t)before.st_size>cap)goto out;
    size_t off=0,size=(size_t)before.st_size;
    while(off<size){
        ssize_t n=read(fd,buf+off,size-off);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)goto out;
        off+=(size_t)n;
    }
    char extra;
    if(read(fd,&extra,1)!=0||fstat(fd,&after)||!ma_file(&after)||
       !ma_state_same(&before,&after)||fstatat(storage,leaf,&entry,AT_SYMLINK_NOFOLLOW)||
       !ma_state_same(&after,&entry)||!ma_storage_valid(dir,lock,root,storage,path))goto out;
    result=(int)size;
out:close(fd);return result;
}
static int ma_read(int dir,int lock,const char *root,const char *leaf,char *buf,size_t cap) {
    return ma_read_at(dir,lock,root,dir,root,leaf,buf,cap);
}
static int ma_random(char *out) {
    static const char hex[]="0123456789abcdef";
    unsigned char bytes[16];size_t off=0;
    while(off<sizeof bytes){
        ssize_t n=getrandom(bytes+off,sizeof bytes-off,GRND_NONBLOCK);
        if(n<0&&errno==EINTR)continue;
        if(n<=0)return -1;
        off+=(size_t)n;
    }
    for(size_t i=0;i<sizeof bytes;++i){out[2*i]=hex[bytes[i]>>4];out[2*i+1]=hex[bytes[i]&15];}
    return 0;
}
static int ma_write_at(int dir,int lock,const char *root,int storage,const char *path,
                       const char *leaf,const char *data,size_t size) {
    if(!ma_storage_leaf(dir,storage,leaf)||!data||!size||size>2*1024*1024||
       !ma_storage_valid(dir,lock,root,storage,path))return -1;
    struct stat before,entry;
    int exists=fstatat(storage,leaf,&before,AT_SYMLINK_NOFOLLOW)==0;
    if(exists?(storage!=dir||!ma_file(&before)):errno!=ENOENT)return -1;
    char nonce[33]={0},tmp[96];
    if(ma_random(nonce))return -1;
    int n=snprintf(tmp,sizeof tmp,".%s.tmp-%s",leaf,nonce);
    if(n<=0||(size_t)n>=sizeof tmp)return -1;
    int fd=openat(storage,tmp,O_WRONLY|O_CREAT|O_EXCL|O_NOFOLLOW|O_CLOEXEC,0600);
    if(fd<0)return -1;
    size_t off=0;int renamed=0,rc=-1;
    while(off<size){
        ssize_t w=write(fd,data+off,size-off);
        if(w<0&&errno==EINTR)continue;
        if(w<=0)goto out;
        off+=(size_t)w;
    }
    if(fchmod(fd,0600)||fsync(fd)||!ma_storage_valid(dir,lock,root,storage,path))goto out;
    if(exists) {
        if(fstatat(storage,leaf,&entry,AT_SYMLINK_NOFOLLOW)||
           !ma_file(&entry)||!ma_state_same(&before,&entry))goto out;
        if(renameat(storage,tmp,storage,leaf))goto out;
    } else {
        /* Do not replace an unexpected object even after a successful
         * absence observation. */
        if(syscall(SYS_renameat2,storage,tmp,storage,leaf,1U))goto out; /* RENAME_NOREPLACE */
    }
    renamed=1;
    if(fsync(storage)||!ma_storage_valid(dir,lock,root,storage,path))goto out;
    rc=0;
out:
    if(close(fd))rc=-1;
    if(!renamed)unlinkat(storage,tmp,0);
    return rc;
}
static int ma_write(int dir,int lock,const char *root,const char *leaf,const char *data,size_t size) {
    return ma_write_at(dir,lock,root,dir,root,leaf,data,size);
}
/* Create only from a fresh owner, once per host. A malformed record or
 * an uncertain atomic publication is not permission to choose a new
 * prefix. Existing bytes are returned to the typed decoder unchanged. */
static int ma_persistent_ula(int dir,int lock,const char *root,const char *path,char *out) {
    if(!out||!ma_valid(dir,lock,root))return -1;
    int storage=ma_dir(path);
    if(storage<3)return -1;
    int result=-1;
    char record[13],actual[13];
    int n=ma_read_at(dir,lock,root,storage,path,"ula-prefix",record,sizeof record);
    if(n==0){
        char entropy[32];
        if(ma_random(entropy))goto done;
        memcpy(record,"fd",2);
        memcpy(record+2,entropy,10);
        record[12]='\n';
        if(ma_write_at(dir,lock,root,storage,path,"ula-prefix",record,sizeof record))goto done;
        n=ma_read_at(dir,lock,root,storage,path,"ula-prefix",actual,sizeof actual);
        if(n!=(int)sizeof record||memcmp(actual,record,sizeof record))goto done;
    } else if(n!=(int)sizeof record)goto done;
    if(!ma_storage_valid(dir,lock,root,storage,path))goto done;
    memcpy(out,record,sizeof record);result=0;
done:close(storage);return result;
}
/* Compare the complete expected bytes through the retained descriptor
 * before unlinking, including inode identity and parent/lock identity.
 * Used only after the coordinator has retired every owned resource.
 * Do not turn an unknown or substituted journal into an empty store. */
static int ma_remove(int dir,int lock,const char *root,const char *leaf,
                     const char *expected,size_t size) {
    if(!ma_leaf(leaf)||!expected||!size||size>2*1024*1024||
       !ma_valid(dir,lock,root))return -1;
    int fd=openat(dir,leaf,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if(fd<0)return -1;
    struct stat before,after,entry;
    int rc=-1;
    if(fstat(fd,&before)||!ma_file(&before)||
       before.st_size!=(off_t)size)goto out;
    char buf[4096];size_t off=0;
    while(off<size){
        size_t want=size-off<sizeof buf?size-off:sizeof buf;
        ssize_t n=read(fd,buf,want);
        if(n<0&&errno==EINTR)continue;
        if(n<=0||memcmp(buf,expected+off,(size_t)n))goto out;
        off+=(size_t)n;
    }
    char extra;
    if(read(fd,&extra,1)!=0||fstat(fd,&after)||!ma_file(&after)||
       !ma_state_same(&before,&after)||
       fstatat(dir,leaf,&entry,AT_SYMLINK_NOFOLLOW)||
       !ma_file(&entry)||!ma_state_same(&after,&entry)||
       !ma_valid(dir,lock,root)||unlinkat(dir,leaf,0)||
       fsync(dir)||!ma_valid(dir,lock,root))goto out;
    if(fstatat(dir,leaf,&entry,AT_SYMLINK_NOFOLLOW)<0&&errno==ENOENT)rc=0;
out:close(fd);return rc;
}
static int ma_boot(char *out) {
    int fd=open("/proc/sys/kernel/random/boot_id",O_RDONLY|O_CLOEXEC|O_NOFOLLOW);
    if(fd<0)return -1;
    char data[38];ssize_t n=read(fd,data,sizeof data);close(fd);
    if(n!=37||data[36]!='\n')return -1;
    memcpy(out,data,36);return 0;
}
""".}
proc storeOpenRaw(root:cstring; directory,lock:ptr cint):cint {.importc:"ma_open",nodecl.}
proc storeReadRaw(directory,lock:cint; root,leaf:cstring; data:pointer; cap:csize_t):cint
  {.importc:"ma_read",nodecl.}
proc storeWriteRaw(directory,lock:cint; root,leaf,data:cstring; size:csize_t):cint
  {.importc:"ma_write",nodecl.}
proc storeRemoveRaw(directory,lock:cint; root,leaf,data:cstring; size:csize_t):cint
  {.importc:"ma_remove",nodecl.}
proc persistentUlaRaw(directory,lock:cint; root,path:cstring; data:pointer):cint
  {.importc:"ma_persistent_ula",nodecl.}
proc randomRaw(data:pointer):cint {.importc:"ma_random",nodecl.}
proc bootRaw(data:pointer):cint {.importc:"ma_boot",nodecl.}

proc digest(value:string; optional=false):bool =
  (optional and value.len==0) or (value.len==64 and value.allCharsInSet({'0'..'9','a'..'f'}))

proc bootIdentity():string =
  result=newString(36)
  check(bootRaw(addr result[0])==0,"activation","boot identity unavailable")
  for i,c in result:
    check((if i == 8 or i == 13 or i == 18 or i == 23:c=='-' else:c in {'0'..'9','a'..'f'}),
      "activation","invalid boot identity")

proc `=copy`*(dest: var ActivationStoreObj; src: ActivationStoreObj)
  {.error: "activation stores are non-copyable".}
proc `=destroy`*(s: ActivationStoreObj) {.raises: [].} =
  if s.lock >= 3:
    discard posix.close(s.lock)
  if s.directory >= 3:
    discard posix.close(s.directory)
  `=destroy`(s.root)

proc openActivationStore*():ActivationStore =
  ## The existing root-owned runtime directory must have been provisioned
  ## by the installer/owner. No alternate path or lock name is accepted.
  result=ActivationStore(directory: -1,lock: -1,root:runtimeRoot)
  check(storeOpenRaw(result.root.cstring,addr result.directory,addr result.lock)==0,
    "activation","runtime directory or activation lock unavailable")

proc closeActivationStore*(store:ActivationStore) =
  if store==nil:return
  if store.lock>=3:discard posix.close(store.lock)
  if store.directory>=3:discard posix.close(store.directory)
  store.lock= -1
  store.directory= -1

proc readState(store:ActivationStore; leaf:string):string =
  check(store!=nil and store.directory>=3 and store.lock>=3,
    "activation","activation store closed")
  result=newString(if leaf=="active":128 else:journalMaximum)
  let n=storeReadRaw(store.directory,store.lock,store.root.cstring,leaf.cstring,
    addr result[0],csize_t(result.len))
  check(n>=0 and int(n)<=result.len,"activation","unsafe or changed activation state")
  result.setLen(int(n))

proc writeState(store:ActivationStore; leaf,before,after:string) =
  check(after.len in 1..journalMaximum and readState(store,leaf)==before,
    "activation","activation state changed before publication")
  check(storeWriteRaw(store.directory,store.lock,store.root.cstring,leaf.cstring,
    after.cstring,csize_t(after.len))==0,"activation","durable publication uncertain; recover first")

proc persistentUlaPrefix*(store:ActivationStore):UlaPrefix =
  check(store!=nil and store.directory>=3 and store.lock>=3,
    "activation","ULA allocation requires the activation lock")
  var record=newString(13)
  check(persistentUlaRaw(store.directory,store.lock,store.root.cstring,
    "__INSTALLER_PATH_DIR_VAR_LIB__/app-veth",addr record[0])==0,
    "activation","persistent ULA state unavailable")
  parseUlaPrefix(record)

proc activeGeneration*(store:ActivationStore):string =
  let raw=readState(store,"active")
  if raw.len==0:return ""
  result=raw.strip()
  check(digest(result) and raw==result & "\n","activation","invalid active marker")

proc uintField(value:string):uint64 =
  check(value.len in 1..20 and value.allCharsInSet({'0'..'9'}),"activation","invalid resource number")
  try:result=parseBiggestUInt(value).uint64
  except ValueError:reject("activation","resource number overflow")
  check($result==value,"activation","noncanonical resource number")

proc claimText(claim:ResourceClaim; intent=false):string =
  check(validName(claim.role) and claim.tag.len in 1..128 and
    claim.tag.allCharsInSet({'a'..'z','A'..'Z','0'..'9','-','_',':','.'}) and
    (intent or claim.objectId!=0),"activation","invalid resource identity")
  $claim.kind & "|" & claim.role & "|" & claim.tag & "|" & $claim.scope &
    "|" & $claim.device & "|" & $claim.objectId

proc claimKey(c:ResourceClaim):string = $c.kind & "|" & c.role & "|" & c.tag

proc claimInventory(claims:openArray[ResourceClaim]; intent=false):seq[string] =
  check(claims.len in 1..4096,"activation","missing or excessive resource inventory")
  var keys=initHashSet[string]()
  for c in claims:
    let key=claimKey(c)
    check(key notin keys,"activation","duplicate resource identity")
    keys.incl(key)
    result.add(claimText(c,intent))
  result.sort()

proc parseClaims(node:JsonNode; intent=false):seq[ResourceClaim] =
  check(node.kind==JArray and node.len<=4096,"activation","invalid claim inventory")
  for item in node:
    check(item.kind==JString,"activation","invalid claim")
    let fields=item.getStr().split('|')
    check(fields.len==6,"activation","invalid claim fields")
    let c=ResourceClaim(kind:parseEnum[ClaimKind](fields[0]),role:fields[1],tag:fields[2],
      scope:uintField(fields[3]),device:uintField(fields[4]),objectId:uintField(fields[5]))
    check(claimText(c,intent)==item.getStr(),"activation","noncanonical claim")
    result.add(c)
  if result.len>0:discard claimInventory(result,intent)

proc encodedClaims(claims:seq[ResourceClaim]; intent=false):JsonNode =
  if claims.len==0:newJArray() else: %claimInventory(claims,intent)

proc startupAddressMatches(value:string; family:IpAddressFamily; optional=false):bool =
  if value.len==0:return optional
  if value.len>45:return false
  try:
    let address=parseIpAddress(value)
    address.family==family and $address==value and value notin ["0.0.0.0","::"]
  except ValueError:false

proc validStartupControl(c:StartupQualificationControl; servicePort:uint16):bool =
  c.clientCookie!=0 and c.acceptedCookie!=0 and c.listenerCookie!=0 and
    c.clientCookie!=c.acceptedCookie and c.clientCookie!=c.listenerCookie and
    c.acceptedCookie!=c.listenerCookie and c.clientPort!=0 and servicePort!=0 and
    c.servicePort==servicePort and c.clientPort!=servicePort

proc startupEvidenceMatches(row:ActivationRow):bool =
  result = false
  let evidence=row.startup
  if evidence.controlPort==0:return evidence==default(StartupQualificationEvidence)
  if row.infrastructure or row.decision!=rdCreate or row.replacement!=0 or
      row.phase notin {arNewStaging,arNewRetiring,arRecoveryRetiring} or
      evidence.egressInode==0 or evidence.egressDevice==0 or evidence.tableHandle==0 or
      evidence.targets.len notin 1..4 or evidence.relays.len>2 or
      (evidence.router4.len==0 and evidence.router6.len==0) or
      not startupAddressMatches(evidence.router4,IpAddressFamily.IPv4,true) or
      not startupAddressMatches(evidence.router6,IpAddressFamily.IPv6,true) or
      not startupAddressMatches(evidence.nat4,IpAddressFamily.IPv4,true) or
      not startupAddressMatches(evidence.nat6,IpAddressFamily.IPv6,true) or
      (evidence.router4.len==0)!=(evidence.nat4.len==0) or
      (evidence.router6.len==0 and evidence.nat6.len!=0):return false
  var tableCount,namespaceCount,hostLinkCount,peerLinkCount:int
  for claim in row.newClaims:
    if claim.kind==ckNftTable and claim.role=="workload-egress":
      if claim.tag!="mn_e_" & $row.reservation or claim.scope!=evidence.egressInode or
          claim.device!=evidence.egressDevice or claim.objectId!=evidence.tableHandle:return false
      inc tableCount
    elif claim.kind==ckNamespace and claim.role=="workload-egress":
      if claim.tag!="egress" or claim.device!=evidence.egressDevice or
          claim.objectId!=evidence.egressInode or claim.scope==0:return false
      inc namespaceCount
    elif claim.kind==ckVeth and claim.role=="workload-host-link":
      if claim.scope==0 or claim.device==0 or claim.objectId<2:return false
      inc hostLinkCount
    elif claim.kind==ckVeth and claim.role=="workload-egress-uplink":
      if claim.scope!=evidence.egressInode or claim.device!=evidence.egressDevice or
          claim.objectId<2:return false
      inc peerLinkCount
  if tableCount!=1 or namespaceCount!=1 or hostLinkCount!=1 or peerLinkCount!=1:return false
  var lanes:array[2,array[IpAddressFamily,bool]]
  var udp=0
  for target in evidence.targets:
    if target.port==0 or (target.protocol != 6'u8 and target.protocol != 17'u8):return false
    var family:IpAddressFamily
    if startupAddressMatches(target.address,IpAddressFamily.IPv4) and evidence.router4.len>0:
      family=IpAddressFamily.IPv4
    elif startupAddressMatches(target.address,IpAddressFamily.IPv6) and evidence.router6.len>0:
      family=IpAddressFamily.IPv6
    else:return false
    let lane=ord(target.protocol==17)
    if lanes[lane][family]:return false
    lanes[lane][family]=true
    if lane==1:inc udp
  if evidence.relays.len>udp:return false
  var cookies=initHashSet[uint64]()
  var clients=initHashSet[uint16]()
  var controlPorts=initHashSet[uint16]()
  var pairs=initHashSet[tuple[client,relay:uint16]]()
  var listener:uint64
  var legacyCount=0
  for relay in evidence.relays:
    let pair=(client:relay.clientPort,relay:relay.relayPort)
    let reverse=(client:relay.relayPort,relay:relay.clientPort)
    # Match the probe and native conntrack validation. A reversed pair
    # is the same bidirectional flow, not a second qualification lane.
    if relay.clientCookie==0 or relay.relayCookie==0 or relay.clientCookie==relay.relayCookie or
        relay.clientPort==0 or relay.relayPort==0 or relay.clientPort==relay.relayPort or
        relay.clientCookie in cookies or relay.relayCookie in cookies or
        relay.clientPort in clients or pair in pairs or reverse in pairs:return false
    cookies.incl(relay.clientCookie)
    cookies.incl(relay.relayCookie)
    clients.incl(relay.clientPort)
    pairs.incl(pair)
    # Legacy journal entries remain readable for exact tuple retirement.
    # A new grant must carry the independently verified TCP control pair.
    let c=relay.control
    if c==default(StartupQualificationControl):
      inc legacyCount
    else:
      if not validStartupControl(c,evidence.controlPort) or
          c.clientCookie in cookies or c.acceptedCookie in cookies or
          c.clientPort in controlPorts or
          (listener!=0 and listener!=c.listenerCookie):return false
      listener=c.listenerCookie
      cookies.incl(c.clientCookie)
      cookies.incl(c.acceptedCookie)
      controlPorts.incl(c.clientPort)
  result = (legacyCount==0 or legacyCount==evidence.relays.len) and
    (listener==0 or listener notin cookies)

proc startupNumber(node:JsonNode; maximum:uint64):uint64 =
  check(node.kind==JString,"activation","invalid startup number")
  result=uintField(node.getStr())
  check(result in 1'u64..maximum,"activation","startup number outside bounds")

proc encodedStartup(evidence:StartupQualificationEvidence):JsonNode =
  var targets=newJArray()
  var relays=newJArray()
  for target in evidence.targets:
    targets.add(%*{"address":target.address,"protocol": $target.protocol,"port": $target.port})
  for relay in evidence.relays:
    var item= %*{"client_cookie": $relay.clientCookie,"relay_cookie": $relay.relayCookie,
      "client_port": $relay.clientPort,"relay_port": $relay.relayPort}
    if relay.control!=default(StartupQualificationControl):
      let c=relay.control
      item["control"]= %*{"client_cookie": $c.clientCookie,"accepted_cookie": $c.acceptedCookie,
        "listener_cookie": $c.listenerCookie,"client_port": $c.clientPort,
        "service_port": $c.servicePort}
    relays.add(item)
  result= %*{"egress_inode": $evidence.egressInode,"egress_device": $evidence.egressDevice,
    "table_handle": $evidence.tableHandle,"router4":evidence.router4,"router6":evidence.router6,
    "nat4":evidence.nat4,"nat6":evidence.nat6,"control_port": $evidence.controlPort,
    "targets":targets,"relays":relays}
  if evidence.hostRetirementAttempted or evidence.egressRetirementAttempted:
    result["retirement"]= %*[evidence.hostRetirementAttempted,evidence.egressRetirementAttempted]

proc decodedStartup(node:JsonNode):StartupQualificationEvidence =
  if node.hasKey("retirement"):
    shape(node,"activation.startup",["egress_inode","egress_device","table_handle","router4","router6",
      "nat4","nat6","control_port","targets","relays","retirement"])
    let attempts=node["retirement"]
    check(attempts.kind==JArray and attempts.len==2 and attempts[0].kind==JBool and
      attempts[1].kind==JBool,"activation","invalid startup retirement attempts")
    result.hostRetirementAttempted=attempts[0].getBool()
    result.egressRetirementAttempted=attempts[1].getBool()
    check(result.hostRetirementAttempted or result.egressRetirementAttempted,
      "activation","noncanonical startup retirement attempts")
  else:
    shape(node,"activation.startup",["egress_inode","egress_device","table_handle","router4","router6",
      "nat4","nat6","control_port","targets","relays"])
  result.egressInode=startupNumber(node["egress_inode"],high(uint64))
  result.egressDevice=startupNumber(node["egress_device"],high(uint64))
  result.tableHandle=startupNumber(node["table_handle"],high(uint64))
  result.controlPort=uint16(startupNumber(node["control_port"],65535))
  for key in ["router4","router6","nat4","nat6"]:
    check(node[key].kind==JString,"activation","invalid startup address")
  result.router4=node["router4"].getStr()
  result.router6=node["router6"].getStr()
  result.nat4=node["nat4"].getStr()
  result.nat6=node["nat6"].getStr()
  check(node["targets"].kind==JArray and node["targets"].len in 1..4 and
    node["relays"].kind==JArray and node["relays"].len<=2,"activation","invalid startup receipt bounds")
  for target in node["targets"]:
    shape(target,"activation.startup.target",["address","protocol","port"])
    check(target["address"].kind==JString,"activation","invalid startup target")
    result.targets.add((address:target["address"].getStr(),
      protocol:uint8(startupNumber(target["protocol"],17)),
      port:uint16(startupNumber(target["port"],65535))))
  for relay in node["relays"]:
    if relay.hasKey("control"):
      shape(relay,"activation.startup.relay",["client_cookie","relay_cookie","client_port","relay_port","control"])
    else:
      shape(relay,"activation.startup.relay",["client_cookie","relay_cookie","client_port","relay_port"])
    var receipt=StartupQualificationRelay(clientCookie:startupNumber(relay["client_cookie"],high(uint64)),
      relayCookie:startupNumber(relay["relay_cookie"],high(uint64)),
      clientPort:uint16(startupNumber(relay["client_port"],65535)),
      relayPort:uint16(startupNumber(relay["relay_port"],65535)))
    if relay.hasKey("control"):
      let c=relay["control"]
      shape(c,"activation.startup.relay.control",["client_cookie","accepted_cookie","listener_cookie",
        "client_port","service_port"])
      receipt.control=StartupQualificationControl(clientCookie:startupNumber(c["client_cookie"],high(uint64)),
        acceptedCookie:startupNumber(c["accepted_cookie"],high(uint64)),
        listenerCookie:startupNumber(c["listener_cookie"],high(uint64)),
        clientPort:uint16(startupNumber(c["client_port"],65535)),
        servicePort:uint16(startupNumber(c["service_port"],65535)))
    result.relays.add(receipt)

proc hostZoneClaims(row:ActivationRow; table,writer:var ResourceClaim):bool =
  ## Resolve the exact original physical lease, not a zone discovered
  ## by a later conntrack dump or a replacement reservation.
  if row.infrastructure or row.startup.controlPort!=0 or
      row.privateTrafficAttempt!=ptaNone:return false
  let fresh=row.decision==rdCreate or row.replacement!=0
  let physical=if row.replacement!=0:row.replacement else:row.reservation
  if fresh and row.newClaims.len!=row.intents.len:return false
  let claims=if fresh:row.newClaims else:row.oldClaims
  var tables,writers:int
  for c in claims:
    if c.role!="workload-host":continue
    if c.kind==ckNftTable:
      inc tables
      table=c
    elif c.kind==ckNftRule and c.tag.startsWith("ct-zone-"):
      inc writers
      writer=c
  if physical==0 or tables!=1 or writers!=1 or table.objectId==0 or
      writer.objectId==0 or table.scope==0 or table.device==0 or
      writer.scope!=table.scope or writer.device!=table.device or
      table.tag.len<42 or not table.tag.startsWith("mn_host_") or
      not table.tag[8..39].allCharsInSet({'0'..'9','a'..'f'}) or
      table.tag[40..^1]!="_" & $physical:return false
  try:return uintField(writer.tag[8..^1]) in 1'u64..65535'u64
  except CatchableError:return false

proc hostZoneRetirementClaims(row:ActivationRow; table,writer:var ResourceClaim):bool =
  row.phase in {arClosed,arNewRetiring,arRecoveryRetiring} and hostZoneClaims(row,table,writer)

proc hostZoneTrafficValid(row:ActivationRow):bool =
  if not row.hostZoneTrafficAttempted:return true
  if row.replacement!=0 or row.phase notin {arReleased,arPending,arRetained,arClosed,
      arNewRetiring,arRecoveryRetiring}:return false
  if row.decision==rdCreate and row.phase in {arPending,arRetained,arClosed}:return false
  if row.decision!=rdCreate and row.phase in {arReleased,arNewRetiring}:return false
  var table,writer:ResourceClaim
  if not hostZoneClaims(row,table,writer):return false
  # A release marker needs a complete actual workload inventory,
  # including the original cgroup and application namespace receipt.
  let claims=if row.decision==rdCreate:row.newClaims else:row.oldClaims
  var leaves,namespaces:int
  var leaf,ns:ResourceClaim
  for c in claims:
    if c.kind==ckCgroup and c.role=="workload":leaf=c;inc leaves
    elif c.kind==ckNamespace and c.role=="workload" and c.tag=="application":ns=c;inc namespaces
  leaves==1 and namespaces==1 and leaf.objectId!=0 and ns.scope==leaf.objectId and
    ns.objectId==table.scope and ns.device==table.device

proc hostZoneRetirementValid(row:ActivationRow):bool =
  if not hostZoneTrafficValid(row):return false
  if not row.hostZoneRetirementAttempted:return true
  var table,writer:ResourceClaim
  hostZoneRetirementClaims(row,table,writer)

proc allocatedPrivateEndpoint(value:string; family:IpAddressFamily):bool =
  if not startupAddressMatches(value,family):return false
  let address=parseIpAddress(value)
  if family==IpAddressFamily.IPv4:
    let ip=address.address_v4
    return (ip[0]==10 or (ip[0]==172 and ip[1] in 16'u8..31'u8) or
      (ip[0]==192 and ip[1]==168)) and (ip[3] and 3'u8)==2
  let ip=address.address_v6
  ip[0]==0xfd and (ip[6] and 0xc0'u8)!=0xc0'u8 and
    ip[8..14]==default(array[7,uint8]) and ip[15]==2

proc privateFlowEvidenceMatches(row:ActivationRow):bool =
  result = false
  let e=row.privateFlow
  # Read legacy attempt-only rows so emergency fencing remains possible.
  # They cannot authorize live flow retirement or prove recovery absence.
  if e.controlPort==0:return e==default(PrivateTrafficEvidence)
  if row.privateTrafficAttempt==ptaNone or e.applicationInode==0 or e.applicationDevice==0 or
      e.applicationTable==0 or e.egressInode==0 or e.egressDevice==0 or e.egressTable==0 or
      (e.applicationInode==e.egressInode and e.applicationDevice==e.egressDevice) or
      (e.app4.len==0 and e.app6.len==0) or
      (e.app4.len==0)!=(e.router4.len==0) or (e.app6.len==0)!=(e.router6.len==0) or
      (e.app4.len==0)!=(e.nat4.len==0) or (e.app6.len==0 and e.nat6.len!=0) or
      not startupAddressMatches(e.nat4,IpAddressFamily.IPv4,true) or
      not startupAddressMatches(e.nat6,IpAddressFamily.IPv6,true):return false
  if e.app4.len>0 and (e.app4==e.router4 or not allocatedPrivateEndpoint(e.app4,IpAddressFamily.IPv4) or
      not allocatedPrivateEndpoint(e.router4,IpAddressFamily.IPv4)):return false
  if e.app6.len>0 and (e.app6==e.router6 or not allocatedPrivateEndpoint(e.app6,IpAddressFamily.IPv6) or
      not allocatedPrivateEndpoint(e.router6,IpAddressFamily.IPv6)):return false
  let claims=if row.decision==rdCreate:row.newClaims else:row.oldClaims
  var aNs,aTable,eNs,eTable,aLink,eLink,leaf:ResourceClaim
  var counts:array[7,int]
  for claim in claims:
    if claim.kind==ckNamespace and claim.role=="workload" and claim.tag=="application":
      aNs=claim;inc counts[0]
    elif claim.kind==ckNftTable and claim.role=="workload-application":
      aTable=claim;inc counts[1]
    elif claim.kind==ckNamespace and claim.role=="workload-egress":
      eNs=claim;inc counts[2]
    elif claim.kind==ckNftTable and claim.role=="workload-egress":
      eTable=claim;inc counts[3]
    elif claim.kind==ckVeth and claim.role=="workload-application-link":
      aLink=claim;inc counts[4]
    elif claim.kind==ckVeth and claim.role=="workload-egress-app":
      eLink=claim;inc counts[5]
    elif claim.kind==ckCgroup and claim.role=="workload":
      leaf=claim;inc counts[6]
  if counts!=[1,1,1,1,1,1,1]:return false
  let aSplit=aLink.tag.find(':')
  let eSplit=eLink.tag.find(':')
  result = aNs.objectId==e.applicationInode and aNs.device==e.applicationDevice and
    aNs.scope==leaf.objectId and leaf.objectId!=0 and
    aTable.scope==e.applicationInode and aTable.device==e.applicationDevice and
    aTable.objectId==e.applicationTable and
    eNs.objectId==e.egressInode and eNs.device==e.egressDevice and
    eTable.scope==e.egressInode and eTable.device==e.egressDevice and
    eTable.objectId==e.egressTable and
    aLink.scope==e.applicationInode and aLink.device==e.applicationDevice and aLink.objectId>=2 and
    eLink.scope==e.egressInode and eLink.device==e.egressDevice and eLink.objectId>=2 and
    aSplit>0 and eSplit>0 and aSplit<aLink.tag.high and eSplit<eLink.tag.high and
    aLink.tag[aSplit+1..^1]==eLink.tag[eSplit+1..^1]

proc encodedPrivateFlow(e:PrivateTrafficEvidence):JsonNode =
  %*{"application_inode": $e.applicationInode,"application_device": $e.applicationDevice,
    "application_table": $e.applicationTable,"egress_inode": $e.egressInode,
    "egress_device": $e.egressDevice,"egress_table": $e.egressTable,
    "app4":e.app4,"app6":e.app6,"router4":e.router4,"router6":e.router6,
    "nat4":e.nat4,"nat6":e.nat6,"control_port": $e.controlPort}

proc decodedPrivateFlow(node:JsonNode):PrivateTrafficEvidence =
  shape(node,"activation.private_flow",["application_inode","application_device","application_table",
    "egress_inode","egress_device","egress_table","app4","app6","router4","router6","nat4","nat6","control_port"])
  result.applicationInode=startupNumber(node["application_inode"],high(uint64))
  result.applicationDevice=startupNumber(node["application_device"],high(uint64))
  result.applicationTable=startupNumber(node["application_table"],high(uint64))
  result.egressInode=startupNumber(node["egress_inode"],high(uint64))
  result.egressDevice=startupNumber(node["egress_device"],high(uint64))
  result.egressTable=startupNumber(node["egress_table"],high(uint64))
  result.controlPort=uint16(startupNumber(node["control_port"],65535))
  for key in ["app4","app6","router4","router6","nat4","nat6"]:
    check(node[key].kind==JString,"activation","invalid private flow address")
  result.app4=node["app4"].getStr()
  result.app6=node["app6"].getStr()
  result.router4=node["router4"].getStr()
  result.router6=node["router6"].getStr()
  result.nat4=node["nat4"].getStr()
  result.nat6=node["nat6"].getStr()

proc privateTrafficAttemptValid(row:ActivationRow):bool =
  if not privateFlowEvidenceMatches(row):return false
  if row.privateTrafficAttempt==ptaNone:return row.privateFlowRetirement=={}
  if row.privateFlowRetirement!={} and
      (row.privateFlow.controlPort==0 or row.phase notin {arClosed,arNewRetiring,arRecoveryRetiring} or
       (pfbApplication in row.privateFlowRetirement and row.privateTrafficAttempt!=ptaPayload)):return false
  if row.infrastructure or row.startup.controlPort!=0 or row.replacement!=0 or
      row.phase notin {arNewReleasing,arReleased,arNewRetiring,arPending,arRetained,arClosed,arRecoveryRetiring}:
    return false
  let fresh=row.decision==rdCreate
  if not fresh and (row.privateTrafficAttempt!=ptaPayload or row.phase notin
      {arPending,arRetained,arClosed,arRecoveryRetiring}):return false
  if fresh and row.phase notin {arNewReleasing,arReleased,arNewRetiring,arRecoveryRetiring}:return false
  if row.privateTrafficAttempt==ptaPayload and row.phase==arNewReleasing:return false
  let claims=if fresh:row.newClaims else:row.oldClaims
  if claims.len==0 or (fresh and claims.len!=row.intents.len):return false
  var table,ns,hostLink,peerLink:ResourceClaim
  var tables,namespaces,hostLinks,peerLinks:int
  for claim in claims:
    if claim.kind==ckNftTable and claim.role=="workload-egress":
      table=claim;inc tables
    elif claim.kind==ckNamespace and claim.role=="workload-egress":
      ns=claim;inc namespaces
    elif claim.kind==ckVeth and claim.role=="workload-host-link":
      hostLink=claim;inc hostLinks
    elif claim.kind==ckVeth and claim.role=="workload-egress-uplink":
      peerLink=claim;inc peerLinks
  tables==1 and namespaces==1 and hostLinks==1 and peerLinks==1 and
    table.tag=="mn_e_" & $row.reservation and table.objectId!=0 and
    ns.tag=="egress" and ns.objectId!=0 and ns.device!=0 and ns.scope!=0 and
    table.scope==ns.objectId and table.device==ns.device and
    hostLink.scope==ns.scope and hostLink.device!=0 and hostLink.objectId>=2 and
    peerLink.scope==ns.objectId and peerLink.device==ns.device and peerLink.objectId>=2

proc encode(j:ActivationJournal):string =
  var rows=newJArray()
  for row in j.rows:
    check(startupEvidenceMatches(row) and hostZoneRetirementValid(row) and privateTrafficAttemptValid(row),
      "activation","invalid retirement evidence ownership")
    var entry= %*{"reservation": $row.reservation,"replacement": $row.replacement,
      "uid": $row.owner.uid,"identity":row.owner.identity,"infrastructure":row.infrastructure,
      "kind": $row.infrastructureKind,"previous":row.previous,"decision": $row.decision,
      "phase": $row.phase,"old":encodedClaims(row.oldClaims),
      "intent":encodedClaims(row.intents,true),"new":encodedClaims(row.newClaims)}
    if row.startup.controlPort!=0:entry["startup"]=encodedStartup(row.startup)
    if row.privateTrafficAttempt!=ptaNone:entry["private_traffic_attempt"]= %($row.privateTrafficAttempt)
    if row.privateFlow.controlPort!=0:entry["private_flow"]=encodedPrivateFlow(row.privateFlow)
    if row.privateFlowRetirement!={}:
      var attempts=newJArray()
      for boundary in row.privateFlowRetirement:attempts.add(%($boundary))
      entry["private_flow_retirement"]=attempts
    if row.hostZoneTrafficAttempted:entry["host_zone_traffic"]= %true
    if row.hostZoneRetirementAttempted:entry["host_zone_retirement"]= %true
    if row.sharedInstance!=0:entry["shared_instance"]= %($row.sharedInstance)
    if row.instanceKey.len>0:entry["instance_key"]= %row.instanceKey
    if row.isPrivateInstance:entry["is_private_instance"]= %true
    rows.add(entry)
  let root = %*{"schema":5,"transaction":j.transaction,"boot":j.boot,
    "previous":j.previous,"target":j.target,"phase": $j.phase,"rows":rows}
  result = $root & "\n"
  check(result.len<=journalMaximum,"activation","journal size exceeded")
  # Also enforce the common bounded parser's node/depth contract before
  # committing a file that a later recovery could not read.
  discard parseManagedJson(result,journalMaximum)

proc matchIntent(intended,actual:ResourceClaim):bool =
  claimKey(intended)==claimKey(actual) and actual.objectId!=0 and
    (intended.scope==0 or intended.scope==actual.scope) and
    (intended.device==0 or intended.device==actual.device) and
    (intended.objectId==0 or intended.objectId==actual.objectId)

proc matchesIntents(intents,claims:openArray[ResourceClaim]):bool =
  var expected=initTable[string,ResourceClaim]()
  for c in intents:expected[claimKey(c)]=c
  var seen=initHashSet[string]()
  for c in claims:
    let key=claimKey(c)
    if key in seen or not expected.hasKey(key) or not matchIntent(expected[key],c):return false
    seen.incl(key)
  true

proc decode(raw:string):ActivationJournal =
  let root=parseManagedJson(raw,journalMaximum)
  shape(root,"activation",["schema","transaction","boot","previous","target","phase","rows"])
  check(root["schema"] == %5,"activation","unsupported activation journal")
  result.transaction=root["transaction"].getStr()
  result.boot=root["boot"].getStr()
  result.previous=root["previous"].getStr()
  result.target=root["target"].getStr()
  result.phase=parseEnum[ActivationPhase](root["phase"].getStr())
  check(result.transaction.len==32 and result.transaction.allCharsInSet({'0'..'9','a'..'f'}) and
    result.boot.len==36 and digest(result.previous,true) and digest(result.target) and
    root["rows"].kind==JArray and root["rows"].len<=1024,"activation","invalid journal identity")
  var ids=initHashSet[ReservationId]()
  var releasing=0
  for node in root["rows"]:
    var fields= @["reservation","replacement","uid","identity","infrastructure",
      "kind","previous","decision","phase","old","intent","new"]
    if node.hasKey("startup"):fields.add("startup")
    if node.hasKey("private_traffic_attempt"):fields.add("private_traffic_attempt")
    if node.hasKey("private_flow"):fields.add("private_flow")
    if node.hasKey("private_flow_retirement"):fields.add("private_flow_retirement")
    if node.hasKey("host_zone_traffic"):fields.add("host_zone_traffic")
    if node.hasKey("host_zone_retirement"):fields.add("host_zone_retirement")
    if node.hasKey("shared_instance"):fields.add("shared_instance")
    if node.hasKey("instance_key"):fields.add("instance_key")
    if node.hasKey("is_private_instance"):fields.add("is_private_instance")
    shape(node,"activation.row",fields)
    let uid=uintField(node["uid"].getStr())
    check(uid<=uint64(high(uint32)) and node["infrastructure"].kind==JBool,
      "activation","invalid journal owner")
    var row=ActivationRow(reservation:uintField(node["reservation"].getStr()),
      replacement:uintField(node["replacement"].getStr()),
      owner:(uid:uint32(uid),identity:node["identity"].getStr()),
      infrastructure:node["infrastructure"].getBool(),
      infrastructureKind:parseEnum[InfrastructureKind](node["kind"].getStr()),
      previous:node["previous"].getStr(),decision:parseEnum[ReloadDisposition](node["decision"].getStr()),
      phase:parseEnum[ActivationRowPhase](node["phase"].getStr()),
      oldClaims:parseClaims(node["old"]),intents:parseClaims(node["intent"],true),
      newClaims:parseClaims(node["new"]))
    if node.hasKey("startup"):row.startup=decodedStartup(node["startup"])
    if node.hasKey("private_traffic_attempt"):
      check(node["private_traffic_attempt"].kind==JString,"activation","invalid private traffic attempt")
      row.privateTrafficAttempt=parseEnum[PrivateTrafficAttempt](node["private_traffic_attempt"].getStr())
      check(row.privateTrafficAttempt!=ptaNone,"activation","noncanonical private traffic attempt")
    if node.hasKey("private_flow"):row.privateFlow=decodedPrivateFlow(node["private_flow"])
    if node.hasKey("private_flow_retirement"):
      let attempts=node["private_flow_retirement"]
      check(attempts.kind==JArray and attempts.len in 1..3,"activation","invalid private retirement set")
      var previous= -1
      for attempt in attempts:
        check(attempt.kind==JString,"activation","invalid private retirement boundary")
        let boundary=parseEnum[PrivateFlowBoundary](attempt.getStr())
        check(ord(boundary)>previous,"activation","noncanonical private retirement set")
        previous=ord(boundary)
        row.privateFlowRetirement.incl(boundary)
    if node.hasKey("host_zone_traffic"):
      check(node["host_zone_traffic"].kind==JBool and node["host_zone_traffic"].getBool(),
        "activation","invalid host zone traffic attempt")
      row.hostZoneTrafficAttempted=true
    if node.hasKey("host_zone_retirement"):
      check(node["host_zone_retirement"].kind==JBool and node["host_zone_retirement"].getBool(),
        "activation","invalid host zone retirement attempt")
      row.hostZoneRetirementAttempted=true
    if node.hasKey("shared_instance"):
      row.sharedInstance=uintField(node["shared_instance"].getStr())
      check(row.sharedInstance!=0 and not row.infrastructure,"activation","invalid shared instance reference")
    if node.hasKey("instance_key"):
      check(node["instance_key"].kind==JString and digest(node["instance_key"].getStr()),
        "activation","invalid private instance key")
      row.instanceKey=node["instance_key"].getStr()
    if node.hasKey("is_private_instance"):
      check(node["is_private_instance"].kind==JBool and node["is_private_instance"].getBool() and
        not row.infrastructure and row.sharedInstance==0 and row.instanceKey.len==64,
        "activation","invalid private instance marker")
      row.isPrivateInstance=true
    check(startupEvidenceMatches(row) and hostZoneRetirementValid(row) and privateTrafficAttemptValid(row),
      "activation","retirement evidence owner mismatch")
    check(row.reservation!=0 and row.reservation notin ids and
      (if row.decision==rdCreate:
        row.oldClaims.len==0 and row.replacement==0 and
          (if result.phase in {apComplete,apRecovery,apRecoveryDrained}:
            digest(row.previous,true)
           else:
            result.previous.len==0 and row.previous.len==0 and row.infrastructure)
       else:
        result.previous.len!=0 and digest(row.previous) and row.oldClaims.len>0) and
      (if row.infrastructure:row.owner.uid==0 and row.owner.identity==""
       else:row.owner.uid!=0 and validName(row.owner.identity)),
      "activation","invalid or duplicate journal owner")
    ids.incl(row.reservation)
    if row.replacement!=0:
      check(row.replacement>row.reservation and row.replacement notin ids,
        "activation","duplicate replacement reservation")
      ids.incl(row.replacement)
    case row.phase
    of arPending,arRetained,arClosed,arOldRetired:
      check(row.replacement==0 and row.intents.len==0 and row.newClaims.len==0,
        "activation","unexpected replacement receipt")
      check(row.decision!=rdCreate,"activation","initial owner requires durable creation intent")
      if row.phase==arRetained:check(row.decision==rdRetain,"activation","invalid retained receipt")
      if row.phase in {arClosed,arOldRetired}:check(row.decision!=rdRetain,"activation","invalid retirement receipt")
    of arNewStaging,arNewPrepared,arNewReleasing,arReleased,arNewRetiring:
      check((row.decision==rdCreate or (row.decision==rdReplace and row.replacement!=0)) and row.intents.len>0 and
        (if row.phase in {arNewStaging,arNewRetiring}:row.newClaims.len<=row.intents.len
         else:row.newClaims.len==row.intents.len) and
        matchesIntents(row.intents,row.newClaims),
        "activation","invalid replacement receipt")
    of arRecoveryRetiring,arRecoveryRetired:
      # Preserve the exact old OR newly allocated physical receipt
      # through a recovery retirement ACK. No incomplete creation
      # inventory can be promoted to a complete retirement by this path.
      check(result.phase in {apRecovery,apRecoveryDrained} and
        (if row.decision==rdCreate or row.replacement!=0:
          row.decision in {rdCreate,rdReplace} and row.intents.len>0 and
          row.newClaims.len==row.intents.len and matchesIntents(row.intents,row.newClaims)
         else:
          row.oldClaims.len>0 and row.intents.len==0 and row.newClaims.len==0),
        "activation","invalid recovery retirement receipt")
    case result.phase
    of apBootstrapPlanned:
      check(result.previous.len==0 and row.infrastructure and row.decision==rdCreate and
        row.phase==arNewStaging and row.newClaims.len==0,
        "activation","invalid unstarted bootstrap intent")
    of apPrepared:
      check(row.phase==arPending,"activation","premature owner transition")
    of apApplying:
      check(row.phase notin {arNewReleasing,arReleased,arNewRetiring,arRecoveryRetiring,arRecoveryRetired},"activation","premature release")
    of apCommitIntent:
      check(row.phase in {arRetained,arOldRetired,arNewPrepared} and
        (row.phase!=arOldRetired or row.decision==rdRevoke),"activation","incomplete commit intent")
    of apCommittedClosed:
      check(row.phase in {arRetained,arOldRetired,arNewPrepared,arNewReleasing,arReleased} and
        (row.phase!=arOldRetired or row.decision==rdRevoke),"activation","invalid committed owner phase")
    of apComplete:
      # After commit the journal is the *current* owner inventory, not
      # historical replacement rows. Independent lease transactions may
      # append durable creation/release/retirement intents in this phase.
      check(row.decision==rdCreate and
        (if row.infrastructure:row.phase==arReleased
         else:row.phase in {arNewStaging,arNewPrepared,arNewReleasing,arReleased,arNewRetiring}) and
        (row.previous.len==0 or row.phase in {arReleased,arNewRetiring}),
        "activation","invalid live owner phase")
    of apRecovery:
      # An interrupted activation may have authorized an infrastructure
      # or replacement gate, not just an independently admitted workload.
      if row.phase==arNewRetiring:
        check(not row.infrastructure and row.decision==rdCreate,"activation","invalid live lease recovery")
    of apRecoveryDrained:
      check(row.phase in {arOldRetired,arRecoveryRetired},
        "activation","undrained owner in final recovery receipt")
    if row.phase==arNewReleasing:
      inc releasing
      check(releasing==1,"activation","concurrent release intents")
    result.rows.add(row)
  if result.phase==apRecoveryDrained:
    check(result.rows.len>0,"activation","empty drained recovery receipt")
  if result.previous.len==0 or result.phase==apComplete:
    check(result.rows.len>0,"activation","empty owner inventory")
    var kinds:set[InfrastructureKind]
    for row in result.rows:
      if row.infrastructure:
        check(row.decision==rdCreate and row.infrastructureKind notin kinds,
          "activation","duplicate or invalid shared owner")
        kinds.incl(row.infrastructureKind)
      else:
        check(result.phase in {apComplete,apRecovery,apRecoveryDrained} and row.decision==rdCreate,
          "activation","workload owner before initial commit")
    check(ikDnsGraph in kinds,"activation","resolver owner missing")
  # Deterministic field and claim ordering rejects unknown and coerced
  # values; the shared parser already rejects duplicate JSON keys.
  check(encode(result)==raw,"activation","noncanonical journal")

proc readActivationJournal*(store:ActivationStore):ActivationJournal =
  let raw=readState(store,"transaction.json")
  if raw.len>0:result=decode(raw)

proc writeJournal(store:ActivationStore; before:string; journal:ActivationJournal) =
  let raw=encode(journal)
  discard decode(raw)
  writeState(store,"transaction.json",before,raw)

proc liveGeneration(j:ActivationJournal; row:ActivationRow):string =
  if row.previous.len==0:j.target else:row.previous

proc committedInventory(j:ActivationJournal; ledger:ResourceLedger; exceptId:ReservationId=0):bool =
  if j.phase!=apComplete:return false
  var expected:seq[ReservationId]
  var exceptional=exceptId==0
  for row in j.rows:
    expected.add(row.reservation)
    if row.reservation==exceptId:
      if row.infrastructure:return false
      exceptional=true
      continue
    if row.phase!=arReleased:return false
    let generation=liveGeneration(j,row)
    if row.infrastructure:
      if not infrastructurePresent(ledger,row.reservation,row.infrastructureKind,generation,rpActive):return false
    elif not replacementPresent(ledger,row.reservation,row.owner,generation,rpActive):return false
  exceptional and ledgerInventoryMatches(ledger,expected)

proc releasedClaimsMatch(row:ActivationRow; claims:openArray[ResourceClaim]):bool =
  ## Released rows have been normalized to exact receipts. A retained
  ## owner keeps its original generation in previous; committedInventory
  ## independently checks that generation against the active ledger.
  result = false
  if row.phase!=arReleased or row.decision!=rdCreate or row.replacement!=0 or
      row.oldClaims.len!=0 or not digest(row.previous,true):return false
  try:
    let expected=claimInventory(claims)
    result = expected==claimInventory(row.newClaims) and expected==claimInventory(row.intents)
  except CatchableError:result = false

proc verifyReleasedInfrastructure*(store:ActivationStore; transaction,generation:string;
                                  ledger:ResourceLedger;
                                  claims:Table[ReservationId,seq[ResourceClaim]]):bool =
  ## The resource adapters must have independently verified the exact
  ## kernel objects before passing their receipts. A current journal
  ## alone cannot qualify an owner. Check the complete live ledger and
  ## every infrastructure row, while allowing active workload rows.
  result = false
  try:
    let j=readActivationJournal(store)
    if claims.len==0 or j.transaction!=transaction or j.target!=generation or
        j.boot!=bootIdentity() or activeGeneration(store)!=generation or
        not committedInventory(j,ledger):return false
    var seen=initHashSet[ReservationId]()
    for row in j.rows:
      if not row.infrastructure:continue
      if row.reservation in seen or not claims.hasKey(row.reservation) or
          not releasedClaimsMatch(row,claims[row.reservation]):return false
      seen.incl(row.reservation)
    result = seen.len==claims.len
  except CatchableError:result = false

proc releasedWorkloadClaimsMatch(row:ActivationRow; actual:openArray[ResourceClaim]):bool =
  result = false
  if row.infrastructure or row.phase!=arReleased or row.decision!=rdCreate or
      row.replacement!=0 or not digest(row.previous,true) or row.oldClaims.len!=0:return false
  try:
    result = actual.len==row.intents.len and matchesIntents(row.intents,actual) and
      claimInventory(actual)==claimInventory(row.newClaims)
  except CatchableError:result = false

proc verifyReleasedWorkloads*(store:ActivationStore; transaction,generation:string;
                              ledger:ResourceLedger;
                              claims:Table[ReservationId,seq[ResourceClaim]]):bool =
  ## Workload creation intents can contain zero object IDs until the
  ## kernel returns its receipts. Compare the complete actual inventory
  ## against the durable final claims and their original intents.
  result = false
  try:
    let j=readActivationJournal(store)
    if j.transaction!=transaction or j.target!=generation or
        j.boot!=bootIdentity() or activeGeneration(store)!=generation or
        not committedInventory(j,ledger):return false
    var seen=initHashSet[ReservationId]()
    for row in j.rows:
      if row.infrastructure:continue
      if row.reservation in seen or not claims.hasKey(row.reservation) or
          not releasedWorkloadClaimsMatch(row,claims[row.reservation]):return false
      seen.incl(row.reservation)
    result = seen.len==claims.len
  except CatchableError:result = false

proc beginActivation*(store:ActivationStore; ledger:ResourceLedger; plan:ReloadPlan;
                      revision:CandidateRevision;
                      claims:Table[ReservationId,seq[ResourceClaim]]):ActivationJournal =
  check(verifyReloadInventory(ledger,plan) and candidateCurrent(revision,plan.generation) and
    claims.len==plan.rows.len+plan.infrastructure.len,
    "activation","source or exact live inventory changed")
  let previousRaw=readState(store,"transaction.json")
  let active=activeGeneration(store)
  # This is the live reload path, not first boot. An empty inventory is
  # not evidence that shared resolver/firewall owners have been staged.
  check(active.len!=0 and claims.len>0,"activation","initial owner bootstrap required")
  check(previousRaw.len>0,"activation","missing durable live owner inventory")
  let old=decode(previousRaw)
  check(old.phase==apComplete and old.target==active and old.boot==bootIdentity() and
    committedInventory(old,ledger) and old.rows.len==claims.len,
    "activation","previous transaction or admission requires recovery")
  var privateAttempts=initTable[ReservationId,PrivateTrafficAttempt]()
  var privateEvidence=initTable[ReservationId,PrivateTrafficEvidence]()
  var hostTraffic=initHashSet[ReservationId]()
  for row in old.rows:
    check(claims.hasKey(row.reservation) and
      claimInventory(claims[row.reservation])==claimInventory(row.newClaims),
      "activation","live receipt differs from durable owner inventory")
    # An admission whose service phase was recorded but whose payload
    # handoff was never authorized cannot be retained by reload.
    check(row.privateTrafficAttempt!=ptaService,"activation","incomplete private admission requires retirement")
    if row.hostZoneTrafficAttempted:hostTraffic.incl(row.reservation)
    if row.privateTrafficAttempt!=ptaNone:
      check(row.privateFlow.controlPort!=0,"activation","legacy private traffic attempt requires retirement")
      privateAttempts[row.reservation]=row.privateTrafficAttempt
      privateEvidence[row.reservation]=row.privateFlow
  result=ActivationJournal(transaction:newString(32),boot:bootIdentity(),
    previous:active,target:plan.generation,phase:apPrepared)
  check(randomRaw(addr result.transaction[0])==0,"activation","transaction identity unavailable")
  for row in plan.rows:
    check(claims.hasKey(row.reservation),"activation","missing live lease resources")
    discard claimInventory(claims[row.reservation])
    result.rows.add(ActivationRow(reservation:row.reservation,owner:row.owner,
      previous:row.previousGeneration,decision:row.decision,oldClaims:claims[row.reservation],
      privateTrafficAttempt:privateAttempts.getOrDefault(row.reservation),
      privateFlow:privateEvidence.getOrDefault(row.reservation),
      hostZoneTrafficAttempted:row.reservation in hostTraffic))
  for row in plan.infrastructure:
    check(claims.hasKey(row.reservation),"activation","missing shared owner resources")
    discard claimInventory(claims[row.reservation])
    result.rows.add(ActivationRow(reservation:row.reservation,infrastructure:true,
      infrastructureKind:row.kind,previous:row.previousGeneration,decision:row.decision,
      oldClaims:claims[row.reservation]))
  result.rows.sort(proc(a,b:ActivationRow):int=cmp(a.reservation,b.reservation))
  writeJournal(store,previousRaw,result)

proc newActivationTransaction*():string =
  ## Allocate the transaction identity BEFORE forming any owned resource
  ## names (cgroups, namespaces, tables). No mutation is authorized by it.
  result=newString(32)
  check(randomRaw(addr result[0])==0,"activation","transaction identity unavailable")

proc requiredInfrastructureKinds*(candidate:CandidateGeneration):set[InfrastructureKind] =
  result={ikDnsGraph}
  if candidate.firewall.bpf.enabled:result.incl(ikBpfPool)
  for service in candidate.proxy.services.values:
    if service.enabled and service.protocol==ppHttp:result.incl(ikAdminProxy)

proc beginBootstrap*(store:ActivationStore; ledger:ResourceLedger;
                     candidate:CandidateGeneration; revision:CandidateRevision;
                     transaction:string; owners:openArray[BootstrapOwner]):ActivationJournal =
  ## First boot/cold start only: caller has verified the host's deny boundary
  ## and absence of previously owned resources. Reserve all mandatory
  ## infrastructure before recording creation intents. No workload is allowed
  ## to acquire a reservation or execute until this transaction is complete.
  let previousRaw=readState(store,"transaction.json")
  check(previousRaw.len==0 and activeGeneration(store).len==0 and
    candidateCurrent(revision,candidate.digest),
    "activation","existing generation or journal requires reconciliation")
  let expected=requiredInfrastructureKinds(candidate)
  var seen:set[InfrastructureKind]
  var ids:seq[ReservationId]
  check(transaction.len==32 and transaction.allCharsInSet({'0'..'9','a'..'f'}),
    "activation","invalid initial transaction identity")
  result=ActivationJournal(transaction:transaction,boot:bootIdentity(),
    target:candidate.digest,phase:apBootstrapPlanned)
  for owner in owners:
    check(owner.kind in expected and owner.kind notin seen and
      infrastructurePresent(ledger,owner.reservation,owner.kind,candidate.digest,rpPreparing),
      "activation","initial owner reservation mismatch")
    discard claimInventory(owner.intents,true)
    ids.add(owner.reservation)
    seen.incl(owner.kind)
    result.rows.add(ActivationRow(reservation:owner.reservation,infrastructure:true,
      infrastructureKind:owner.kind,decision:rdCreate,phase:arNewStaging,intents:owner.intents))
  check(seen==expected and ledgerInventoryMatches(ledger,ids) and
    candidateCurrent(revision,candidate.digest),"activation","incomplete initial owner inventory")
  result.rows.sort(proc(a,b:ActivationRow):int=cmp(a.reservation,b.reservation))
  writeJournal(store,previousRaw,result)

proc current(store:ActivationStore; transaction:string):tuple[raw:string,journal:ActivationJournal] =
  result.raw=readState(store,"transaction.json")
  check(result.raw.len>0,"activation","transaction not found")
  result.journal=decode(result.raw)
  check(result.journal.transaction==transaction and result.journal.boot==bootIdentity(),
    "activation","transaction or boot identity changed")

proc recoveryJournalCurrent*(store:ActivationStore; journal:ActivationJournal):bool =
  ## No kernel ID may be interpreted across boots. Recheck the exact
  ## canonical snapshot under the single-writer activation-store lock.
  journal.transaction.len!=0 and journal.boot==bootIdentity() and
    activeGeneration(store).len==0 and
    readState(store,"transaction.json")==encode(journal)

proc startBootstrapMutation*(store:ActivationStore; transaction:string;
                             revision:CandidateRevision) =
  ## The transition must be durably acknowledged before the first
  ## resource-creating syscall. No empty-receipt heuristic is safe after it.
  var state=current(store,transaction)
  check(state.journal.phase==apBootstrapPlanned and activeGeneration(store).len==0 and
    candidateCurrent(revision,state.journal.target),
    "activation","initial mutation authorization changed")
  state.journal.phase=apApplying
  writeJournal(store,state.raw,state.journal)

proc discardUnstartedBootstrap*(store:ActivationStore; transaction:string) =
  ## An explicitly unstarted phase is proof that no resource-creating
  ## operation was authorized. An applying/recovery journal, even with no
  ## receipts, is not that proof. Caller holds both exclusive owner locks.
  let state=current(store,transaction)
  check(state.journal.phase==apBootstrapPlanned and activeGeneration(store).len==0,
    "activation","bootstrap mutation may already have occurred")
  check(storeRemoveRaw(store.directory,store.lock,store.root.cstring,
    "transaction.json",state.raw.cstring,csize_t(state.raw.len))==0,
    "activation","unstarted journal removal uncertain")
  check(readState(store,"transaction.json").len==0,"activation","journal still present")

proc rowIndex(j:ActivationJournal; id:ReservationId):int =
  for i,row in j.rows:
    if row.reservation==id:return i
  reject("activation","unknown transaction owner")

proc acknowledgeOld*(store:ActivationStore; transaction:string; id:ReservationId;
                     claims:openArray[ResourceClaim]; retained:bool) =
  ## Actual adapter readback: retained owners require full live identity
  ## and readiness; changed owners require every applicable deny gate
  ## closed. The journal cannot substitute for either kernel observation.
  var state=current(store,transaction)
  check(state.journal.phase in {apPrepared,apApplying} and
    activeGeneration(store)==state.journal.previous,"activation","invalid old owner phase")
  let i=rowIndex(state.journal,id)
  let row=state.journal.rows[i]
  check(row.phase==arPending and retained==(row.decision==rdRetain) and
    claimInventory(claims)==claimInventory(row.oldClaims),
    "activation","old resource identity mismatch")
  state.journal.rows[i].phase=if retained:arRetained else:arClosed
  state.journal.phase=apApplying
  writeJournal(store,state.raw,state.journal)

proc acknowledgeOldRetired*(store:ActivationStore; transaction:string; id:ReservationId;
                            ledger:ResourceLedger) =
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  check(state.journal.phase==apApplying and state.journal.rows[i].phase in {arClosed,arOldRetired} and
    reservationAbsent(ledger,id),"activation","old owner not fully retired")
  # Lost durable ACK: the same original row is already retired.
  if state.journal.rows[i].phase==arOldRetired:return
  state.journal.rows[i].hostZoneTrafficAttempted=false
  state.journal.rows[i].hostZoneRetirementAttempted=false
  state.journal.rows[i].privateTrafficAttempt=ptaNone
  state.journal.rows[i].privateFlow=default(PrivateTrafficEvidence)
  state.journal.rows[i].privateFlowRetirement={}
  state.journal.rows[i].phase=arOldRetired
  writeJournal(store,state.raw,state.journal)

proc nextReservation(row:ActivationRow):ReservationId =
  if row.decision==rdCreate:row.reservation else:row.replacement

proc replacementRowIndex(j:ActivationJournal; id:ReservationId):int =
  ## Resource adapters identify the physical owner they are staging or
  ## releasing. The original reservation is only a retirement authority.
  check(id!=0,"activation","missing replacement reservation")
  for i,row in j.rows:
    if row.decision in {rdCreate,rdReplace} and nextReservation(row)==id:return i
  reject("activation","replacement reservation not found")

proc replacementMatches(ledger:ResourceLedger; row:ActivationRow;
                        generation:string; phase:ReservationPhase):bool =
  let id=nextReservation(row)
  if row.infrastructure:
    infrastructurePresent(ledger,id,row.infrastructureKind,generation,phase)
  else:replacementPresent(ledger,id,row.owner,generation,phase)

proc recordReplacementIntent*(store:ActivationStore; transaction:string; id,replacement:ReservationId;
                              ledger:ResourceLedger; intents:openArray[ResourceClaim]) =
  ## Persist before creation of any replacement kernel/service resource.
  ## Unresolved intents survive a failed syscall or uncertain readback.
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  var row=state.journal.rows[i]
  check(state.journal.phase==apApplying and row.phase==arOldRetired and
    row.decision==rdReplace and replacement>id and reservationAbsent(ledger,id),
    "activation","replacement would overlap a retiring grant")
  for old in state.journal.rows:
    check(old.reservation!=replacement and old.replacement!=replacement,
      "activation","replacement reservation reused")
  row.replacement=replacement
  check(replacementMatches(ledger,row,state.journal.target,rpPreparing),
    "activation","replacement resource reservation missing")
  discard claimInventory(intents,true)
  row.intents= @intents
  row.phase=arNewStaging
  state.journal.rows[i]=row
  writeJournal(store,state.raw,state.journal)

proc mergeResourceReceipts(row:var ActivationRow; claims:openArray[ResourceClaim]):bool =
  ## One ACKed kernel transaction can return several identities. Validate
  ## the whole group before one durable journal write. In particular a
  ## partial BPF staging failure cannot erase an earlier receipt.
  discard claimInventory(claims)
  check(matchesIntents(row.intents,claims),"activation","resource receipt without matching intent")
  var known=initTable[string,ResourceClaim]()
  for existing in row.newClaims:known[claimKey(existing)]=existing
  var pending:seq[ResourceClaim]
  for claim in claims:
    let key=claimKey(claim)
    if known.hasKey(key):
      check(claimText(known[key])==claimText(claim),"activation","resource receipt changed identity")
    else:
      known[key]=claim
      pending.add(claim)
  # A conflicting receipt must never leave half of its batch in memory.
  if pending.len>0:
    row.newClaims.add(pending)
    result=true

proc recordResourceReceipts*(store:ActivationStore; transaction:string; id:ReservationId;
                             ledger:ResourceLedger; claims:openArray[ResourceClaim]) =
  ## Record each verified atomic operation immediately after its readback,
  ## not just at the end of staging. A batch never includes resources
  ## from independent later operations or unverified intents.
  var state=current(store,transaction)
  let i=replacementRowIndex(state.journal,id)
  var row=state.journal.rows[i]
  check(state.journal.phase==apApplying and row.phase==arNewStaging and
    replacementMatches(ledger,row,state.journal.target,rpPreparing),
    "activation","resource receipt outside staging")
  if mergeResourceReceipts(row,claims):
    state.journal.rows[i]=row
    writeJournal(store,state.raw,state.journal)

proc recordResourceReceipt*(store:ActivationStore; transaction:string; id:ReservationId;
                            ledger:ResourceLedger; claim:ResourceClaim) =
  recordResourceReceipts(store,transaction,id,ledger,[claim])

proc acknowledgeReplacement*(store:ActivationStore; transaction:string; id:ReservationId;
                             ledger:ResourceLedger; claims:openArray[ResourceClaim]) =
  var state=current(store,transaction)
  let i=replacementRowIndex(state.journal,id)
  let row=state.journal.rows[i]
  check(state.journal.phase==apApplying and row.phase==arNewStaging and
    replacementMatches(ledger,row,state.journal.target,rpPreparing) and
    claims.len==row.intents.len,"activation","replacement not prepared")
  discard claimInventory(claims)
  var actual=initTable[string,ResourceClaim]()
  for c in claims:actual[claimKey(c)]=c
  for c in row.intents:
    check(actual.hasKey(claimKey(c)) and matchIntent(c,actual[claimKey(c)]),
      "activation","replacement identity differs from durable intent")
  for recorded in row.newClaims:
    check(actual.hasKey(claimKey(recorded)) and
      claimText(actual[claimKey(recorded)])==claimText(recorded),
      "activation","previously recorded resource changed identity")
  state.journal.rows[i].newClaims= @claims
  state.journal.rows[i].phase=arNewPrepared
  writeJournal(store,state.raw,state.journal)

proc canCommit(j:ActivationJournal; ledger:ResourceLedger; releasing=false;
               opening:ReservationId=0):bool =
  if j.rows.len==0 or (opening!=0 and not releasing):return false
  var expected:seq[ReservationId]
  var openingFound=opening==0
  for row in j.rows:
    case row.decision
    of rdRetain:
      if row.phase!=arRetained:return false
      expected.add(row.reservation)
      if row.infrastructure:
        if not infrastructurePresent(ledger,row.reservation,row.infrastructureKind,row.previous,rpActive):return false
      elif not replacementPresent(ledger,row.reservation,row.owner,row.previous,rpActive):return false
    of rdRevoke:
      if row.phase!=arOldRetired or not reservationAbsent(ledger,row.reservation):return false
    of rdReplace,rdCreate:
      if row.decision==rdReplace and not reservationAbsent(ledger,row.reservation):return false
      expected.add(nextReservation(row))
      if releasing and nextReservation(row)==opening:
        if row.phase!=arNewReleasing or
          not replacementMatches(ledger,row,j.target,rpActive):return false
        openingFound=true
      elif releasing and row.phase==arReleased:
        if not replacementMatches(ledger,row,j.target,rpActive):return false
      elif row.phase!=arNewPrepared or not replacementMatches(ledger,row,j.target,rpPreparing):
        return false
  openingFound and ledgerInventoryMatches(ledger,expected)

proc normalizePreparedAbort(j:ActivationJournal; ledger:ResourceLedger;
                            claims:Table[ReservationId,seq[ResourceClaim]]):ActivationJournal =
  ## Abort only an untouched transaction. Keep exact physical generations,
  ## reservations and identities, not the rejected desired configuration.
  check(j.phase==apPrepared and j.previous.len==64 and j.previous!=j.target and
    j.rows.len==claims.len and claims.len>0,"activation","abort requires untouched owner inventory")
  result=ActivationJournal(transaction:j.transaction,boot:j.boot,target:j.previous,phase:apComplete)
  for row in j.rows:
    check(row.phase==arPending and row.decision!=rdCreate and row.replacement==0 and
      claims.hasKey(row.reservation) and
      claimInventory(claims[row.reservation])==claimInventory(row.oldClaims),
      "activation","abort owner receipts differ")
    let actual=claims[row.reservation]
    result.rows.add(ActivationRow(reservation:row.reservation,owner:row.owner,
      infrastructure:row.infrastructure,infrastructureKind:row.infrastructureKind,
      previous:(if row.previous==j.previous:"" else:row.previous),
      decision:rdCreate,phase:arReleased,intents:actual,newClaims:actual,
      privateTrafficAttempt:row.privateTrafficAttempt,privateFlow:row.privateFlow,
      hostZoneTrafficAttempted:row.hostZoneTrafficAttempted))
  check(committedInventory(result,ledger),"activation","abort ledger inventory changed")

proc abortPreparedActivation*(store:ActivationStore; transaction:string; revision:CandidateRevision;
                              ledger:ResourceLedger;
                              claims:Table[ReservationId,seq[ResourceClaim]]):ActivationJournal =
  ## The coordinator has independently reverified live objects and the
  ## prior administrator-owned source. Never undo a destructive change,
  ## overwrite a source file, or reauthorize an unverified old grant.
  let state=current(store,transaction)
  check(activeGeneration(store)==state.journal.previous and
    candidateCurrent(revision,state.journal.previous),"activation","abort source or marker changed")
  result=normalizePreparedAbort(state.journal,ledger,claims)
  check(candidateCurrent(revision,result.target),"activation","abort source changed before publication")
  writeJournal(store,state.raw,result)

proc commitActivation*(store:ActivationStore; transaction:string; revision:CandidateRevision;
                       ledger:ResourceLedger) =
  ## Called by the coordinator only after independent host/early ingress,
  ## BPF, service, DNS, route, quota and data-plane readiness checks.
  ## No gates open in this function. Crash after marker publication is
  ## recoverable from the prior durable commit-intent record.
  var state=current(store,transaction)
  check(state.journal.phase in {apPrepared,apApplying} and
    activeGeneration(store)==state.journal.previous and
    candidateCurrent(revision,state.journal.target) and canCommit(state.journal,ledger),
    "activation","owner receipts or source changed before commit")
  state.journal.phase=apCommitIntent
  writeJournal(store,state.raw,state.journal)
  state.raw=encode(state.journal)
  check(candidateCurrent(revision,state.journal.target) and canCommit(state.journal,ledger),
    "activation","commit intent no longer current")
  let previous=if state.journal.previous.len==0:"" else:state.journal.previous & "\n"
  writeState(store,"active",previous,state.journal.target & "\n")
  state.journal.phase=apCommittedClosed
  writeJournal(store,state.raw,state.journal)

proc authorizeRelease*(store:ActivationStore; transaction:string; id:ReservationId;
                       revision:CandidateRevision; ledger:ResourceLedger;
                       claims:openArray[ResourceClaim]) =
  ## Persist authorization before opening the verified owner's gate.
  ## A crash after this write leaves a possibly open owner, never a
  ## misleading prepared/closed receipt. No new admission may interleave.
  var state=current(store,transaction)
  let i=replacementRowIndex(state.journal,id)
  let row=state.journal.rows[i]
  check(state.journal.phase==apCommittedClosed and activeGeneration(store)==state.journal.target and
    candidateCurrent(revision,state.journal.target) and canCommit(state.journal,ledger,true) and
    row.phase==arNewPrepared and claimInventory(claims)==claimInventory(row.newClaims),
    "activation","release authorization changed; keep gate closed")
  state.journal.rows[i].phase=arNewReleasing
  writeJournal(store,state.raw,state.journal)

proc acknowledgeReleased*(store:ActivationStore; transaction:string; id:ReservationId;
                         revision:CandidateRevision; ledger:ResourceLedger;
                         claims:openArray[ResourceClaim]) =
  ## On any failure here the coordinator must close the affected gate
  ## and enter recovery, even when the kernel open operation succeeded.
  var state=current(store,transaction)
  let i=replacementRowIndex(state.journal,id)
  let row=state.journal.rows[i]
  check(state.journal.phase==apCommittedClosed and activeGeneration(store)==state.journal.target and
    candidateCurrent(revision,state.journal.target) and canCommit(state.journal,ledger,true,id) and
    row.phase==arNewReleasing and replacementMatches(ledger,row,state.journal.target,rpActive) and
    claimInventory(claims)==claimInventory(row.newClaims),
    "activation","release does not match committed owner")
  state.journal.rows[i].phase=arReleased
  writeJournal(store,state.raw,state.journal)

proc finishActivation*(store:ActivationStore; transaction:string; revision:CandidateRevision;
                       ledger:ResourceLedger) =
  var state=current(store,transaction)
  check(state.journal.phase==apCommittedClosed and activeGeneration(store)==state.journal.target and
    candidateCurrent(revision,state.journal.target) and canCommit(state.journal,ledger,true),
    "activation","activation not committed or inventory changed")
  for row in state.journal.rows:
    check((case row.decision
      of rdRetain:row.phase==arRetained
      of rdRevoke:row.phase==arOldRetired
      of rdReplace,rdCreate:row.phase==arReleased),"activation","owner release incomplete")
  # Canonicalize to the exact live owners. Retained owners keep their
  # actual generation; retired IDs and replaced resource claims cannot
  # become accidental authorities for future per-lease retirement.
  var live:seq[ActivationRow]
  for row in state.journal.rows:
    if row.decision==rdRevoke:continue
    let retained=row.decision==rdRetain
    let id=if retained:row.reservation else:nextReservation(row)
    let receipts=if retained:row.oldClaims else:row.newClaims
    live.add(ActivationRow(reservation:id,owner:row.owner,
      infrastructure:row.infrastructure,infrastructureKind:row.infrastructureKind,
      previous:(if retained and row.previous!=state.journal.target:row.previous else:""),
      decision:rdCreate,phase:arReleased,intents:receipts,newClaims:receipts,
      privateTrafficAttempt:(if retained:row.privateTrafficAttempt else:ptaNone),
      privateFlow:(if retained:row.privateFlow else:default(PrivateTrafficEvidence)),
      hostZoneTrafficAttempted:retained and row.hostZoneTrafficAttempted))
  live.sort(proc(a,b:ActivationRow):int=cmp(a.reservation,b.reservation))
  state.journal.rows=live
  # The prior marker is no longer an alternative authority after a
  # successful commit. Each retained row carries its own actual digest.
  state.journal.previous=""
  state.journal.phase=apComplete
  check(committedInventory(state.journal,ledger),"activation","live owner normalization mismatch")
  writeJournal(store,state.raw,state.journal)

proc liveAdmissionIntent*(store:ActivationStore; transaction:string; id:ReservationId;
                          revision:CandidateRevision; ledger:ResourceLedger; owner:ResourceOwner;
                          intents:openArray[ResourceClaim]; sharedInstance:ReservationId=0;
                          instanceKey=""; isPrivateInstance=false) =
  ## Reserve in the in-memory ledger before calling, but create no
  ## kernel object until the exact durable intent has been published.
  var state=current(store,transaction)
  check(state.journal.phase==apComplete and activeGeneration(store)==state.journal.target and
    candidateCurrent(revision,state.journal.target) and
    replacementPresent(ledger,id,owner,state.journal.target,rpPreparing),
    "activation","new workload not reserved for current generation")
  discard claimInventory(intents,true)
  for row in state.journal.rows:
    check(row.reservation!=id,"activation","workload reservation reused")
  state.journal.rows.add(ActivationRow(reservation:id,owner:owner,decision:rdCreate,
    phase:arNewStaging,intents: @intents,sharedInstance:sharedInstance,
    instanceKey:instanceKey,isPrivateInstance:isPrivateInstance))
  state.journal.rows.sort(proc(a,b:ActivationRow):int=cmp(a.reservation,b.reservation))
  check(committedInventory(state.journal,ledger,id),"activation","concurrent or missing owner")
  writeJournal(store,state.raw,state.journal)

proc liveAdmissionReceipts*(store:ActivationStore; transaction:string; id:ReservationId;
                            ledger:ResourceLedger; claims:openArray[ResourceClaim]) =
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  var row=state.journal.rows[i]
  check(state.journal.phase==apComplete and not row.infrastructure and row.phase==arNewStaging and
    replacementPresent(ledger,id,row.owner,state.journal.target,rpPreparing) and
    committedInventory(state.journal,ledger,id),"activation","workload receipt outside staging")
  if mergeResourceReceipts(row,claims):
    state.journal.rows[i]=row
    writeJournal(store,state.raw,state.journal)

proc liveStartupQualificationIntent*(store:ActivationStore; transaction:string; id:ReservationId;
    ledger:ResourceLedger; evidence:StartupQualificationEvidence) =
  ## Durable intent BEFORE opening either startup gate. A crash or
  ## uncertain ACK must not permit traffic without the original policy.
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  var row=state.journal.rows[i]
  check(state.journal.phase==apComplete and not row.infrastructure and row.phase==arNewStaging and
    replacementPresent(ledger,id,row.owner,state.journal.target,rpPreparing) and
    committedInventory(state.journal,ledger,id) and row.startup.controlPort==0 and
    evidence.controlPort!=0 and evidence.relays.len==0 and
    not evidence.hostRetirementAttempted and not evidence.egressRetirementAttempted,
    "activation","startup intent outside staging")
  row.startup=evidence
  check(startupEvidenceMatches(row),"activation","startup intent lacks exact resource receipts")
  state.journal.rows[i]=row
  writeJournal(store,state.raw,state.journal)

proc liveStartupRelayReceipt*(store:ActivationStore; transaction:string; id:ReservationId;
    ledger:ResourceLedger; expected:StartupQualificationEvidence; relay:StartupQualificationRelay) =
  ## Append-only receipt BEFORE either kernel relay grant or worker ACK.
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  var row=state.journal.rows[i]
  check(state.journal.phase==apComplete and not row.infrastructure and row.phase==arNewStaging and
    replacementPresent(ledger,id,row.owner,state.journal.target,rpPreparing) and
    committedInventory(state.journal,ledger,id) and expected.controlPort!=0 and row.startup==expected and
    not expected.hostRetirementAttempted and not expected.egressRetirementAttempted,
    "activation","startup relay owner changed")
  check(validStartupControl(relay.control,expected.controlPort),
    "activation","startup relay control pair unverified")
  row.startup.relays.add(relay)
  check(startupEvidenceMatches(row),"activation","invalid or duplicate startup relay receipt")
  state.journal.rows[i]=row
  writeJournal(store,state.raw,state.journal)

proc startupRelayPublicationMatches(proposed,observed:StartupQualificationEvidence):bool =
  ## A lost append acknowledgement may expose exactly the proposed
  ## snapshot or its immediate predecessor, never a new selector.
  if proposed.controlPort==0 or proposed.relays.len notin 1..2 or
      proposed.hostRetirementAttempted or proposed.egressRetirementAttempted:return false
  if observed==proposed:return true
  var previous=proposed
  previous.relays.setLen(previous.relays.len-1)
  observed==previous

proc reconcileRetiringStartupRelay*(store:ActivationStore; transaction:string; id:ReservationId;
    owner:ResourceOwner; generation:string; proposed:var StartupQualificationEvidence) =
  ## This readback is retirement-only. It cannot authorize the probe,
  ## publish another grant or advance an admission phase. The caller
  ## retains the exact proposed append and has stopped all writers.
  let state=current(store,transaction)
  let row=state.journal.rows[rowIndex(state.journal,id)]
  let active=activeGeneration(store)
  check((state.journal.phase==apComplete and row.phase==arNewRetiring and
         active==state.journal.target or
        state.journal.phase==apRecovery and row.phase==arRecoveryRetiring and
         active in [state.journal.previous,state.journal.target]) and
    not row.infrastructure and row.owner==owner and liveGeneration(state.journal,row)==generation and
    startupEvidenceMatches(row) and startupRelayPublicationMatches(proposed,row.startup),
    "activation","unacknowledged startup relay retirement identity changed")
  proposed=row.startup

proc claimStartupFlowRetirement*(store:ActivationStore; transaction:string; id:ReservationId;
    expected:var StartupQualificationEvidence; privateE:bool):bool =
  ## One durable destructive attempt per independent H/E inventory.
  ## On restart or lost ACK only absence readback may follow an attempt.
  ## The enclosing owner proves the respective closed gates before this
  ## call and binds the subsequent netlink operation to the exact pins.
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  var row=state.journal.rows[i]
  check(state.journal.phase in {apComplete,apRecovery} and not row.infrastructure and
    row.phase in {arNewStaging,arNewRetiring,arRecoveryRetiring} and expected.controlPort!=0 and
    startupEvidenceMatches(row) and row.startup.controlPort!=0,
    "activation","startup retirement authority unavailable")
  if state.journal.phase==apComplete:
    check(activeGeneration(store)==state.journal.target,"activation","startup generation changed")
  # Accept monotonic flags published before an uncertain acknowledgement,
  # but never changes to an address, socket, table or qualification target.
  var identity=row.startup
  identity.hostRetirementAttempted=expected.hostRetirementAttempted
  identity.egressRetirementAttempted=expected.egressRetirementAttempted
  check(identity==expected and
    (not expected.hostRetirementAttempted or row.startup.hostRetirementAttempted) and
    (not expected.egressRetirementAttempted or row.startup.egressRetirementAttempted),
    "activation","startup retirement identity changed")
  expected=row.startup
  if (if privateE:expected.egressRetirementAttempted else:expected.hostRetirementAttempted):return false
  if privateE:row.startup.egressRetirementAttempted=true
  else:row.startup.hostRetirementAttempted=true
  state.journal.rows[i]=row
  writeJournal(store,state.raw,state.journal)
  expected=row.startup
  true

proc liveStartupQualificationRetired*(store:ActivationStore; transaction:string; id:ReservationId;
    ledger:ResourceLedger; expected:StartupQualificationEvidence) =
  ## Called after both fences close and H/E flow retirement plus absence
  ## readback succeed. Never erase the evidence merely on probe exit.
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  let row=state.journal.rows[i]
  check(state.journal.phase==apComplete and not row.infrastructure and row.phase==arNewStaging and
    replacementPresent(ledger,id,row.owner,state.journal.target,rpPreparing) and
    committedInventory(state.journal,ledger,id) and expected.controlPort!=0 and
    expected.hostRetirementAttempted and expected.egressRetirementAttempted,
    "activation","startup retirement outside staging")
  if row.startup.controlPort==0:return # lost durable ACK, exact staging owner
  check(row.startup==expected,"activation","startup retirement evidence changed")
  state.journal.rows[i].startup=default(StartupQualificationEvidence)
  writeJournal(store,state.raw,state.journal)

proc liveAdmissionPrepared*(store:ActivationStore; transaction:string; id:ReservationId;
                            revision:CandidateRevision; ledger:ResourceLedger;
                            claims:openArray[ResourceClaim]) =
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  let row=state.journal.rows[i]
  check(state.journal.phase==apComplete and not row.infrastructure and row.phase==arNewStaging and
    candidateCurrent(revision,state.journal.target) and
    replacementPresent(ledger,id,row.owner,state.journal.target,rpPreparing) and
    committedInventory(state.journal,ledger,id) and row.newClaims.len==row.intents.len and
    row.startup.controlPort==0 and claimInventory(claims)==claimInventory(row.newClaims),
    "activation","workload preparation incomplete")
  state.journal.rows[i].phase=arNewPrepared
  writeJournal(store,state.raw,state.journal)

proc liveAdmissionAuthorize*(store:ActivationStore; transaction:string; id:ReservationId;
                             revision:CandidateRevision; ledger:ResourceLedger;
                             claims:openArray[ResourceClaim]) =
  ## This is a durable release intent, not permission by itself.
  ## The enclosing owner must verify independent closed gates before
  ## invoking, then recheck the pinned source before actual release.
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  let row=state.journal.rows[i]
  check(state.journal.phase==apComplete and not row.infrastructure and row.phase==arNewPrepared and
    activeGeneration(store)==state.journal.target and candidateCurrent(revision,state.journal.target) and
    replacementPresent(ledger,id,row.owner,state.journal.target,rpPreparing) and
    committedInventory(state.journal,ledger,id) and claimInventory(claims)==claimInventory(row.newClaims),
    "activation","workload release authorization changed")
  state.journal.rows[i].phase=arNewReleasing
  writeJournal(store,state.raw,state.journal)

proc liveAdmissionReleased*(store:ActivationStore; transaction:string; id:ReservationId;
                            revision:CandidateRevision; ledger:ResourceLedger;
                            claims:openArray[ResourceClaim]) =
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  let row=state.journal.rows[i]
  check(state.journal.phase==apComplete and not row.infrastructure and row.phase==arNewReleasing and
    activeGeneration(store)==state.journal.target and candidateCurrent(revision,state.journal.target) and
    replacementPresent(ledger,id,row.owner,state.journal.target,rpActive) and
    committedInventory(state.journal,ledger,id) and claimInventory(claims)==claimInventory(row.newClaims),
    "activation","workload release receipt changed")
  state.journal.rows[i].phase=arReleased
  check(committedInventory(state.journal,ledger),"activation","workload inventory changed")
  writeJournal(store,state.raw,state.journal)

proc liveHostZoneTrafficIntent*(store:ActivationStore; transaction:string; id:ReservationId;
    revision:CandidateRevision; ledger:ResourceLedger; claims:openArray[ResourceClaim]) =
  ## The broker has independently proved the exact writer and empty
  ## original zone with the supervisor still blocked. Persist the
  ## potential payload handoff BEFORE sending woReady.
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  var row=state.journal.rows[i]
  check(state.journal.phase==apComplete and row.phase==arReleased and row.decision==rdCreate and
    not row.hostZoneRetirementAttempted and activeGeneration(store)==state.journal.target and
    candidateCurrent(revision,state.journal.target) and
    replacementPresent(ledger,id,row.owner,state.journal.target,rpActive) and
    committedInventory(state.journal,ledger) and claimInventory(claims)==claimInventory(row.newClaims),
    "activation","host zone traffic owner changed")
  row.hostZoneTrafficAttempted=true
  check(hostZoneTrafficValid(row),"activation","host zone traffic receipt invalid")
  state.journal.rows[i]=row
  writeJournal(store,state.raw,state.journal)

proc livePrivateTrafficIntent*(store:ActivationStore; transaction:string; id:ReservationId;
                               revision:CandidateRevision; ledger:ResourceLedger;
                               claims:openArray[ResourceClaim]; attempt:PrivateTrafficAttempt;
                               evidence:PrivateTrafficEvidence) =
  ## The gate coordinator has independently verified the correct
  ## boundaries. Persist service intent before any live E/H gate
  ## and payload intent before the authenticated woReady frame.
  ## Neither intent alone grants kernel deletion authority.
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  var row=state.journal.rows[i]
  check(state.journal.phase==apComplete and not row.infrastructure and row.startup.controlPort==0 and
    activeGeneration(store)==state.journal.target and candidateCurrent(revision,state.journal.target) and
    committedInventory(state.journal,ledger,id) and claimInventory(claims)==claimInventory(row.newClaims) and
    evidence.controlPort!=0,
    "activation","private traffic intent owner changed")
  case attempt
  of ptaService:
    check(row.phase==arNewReleasing and row.privateTrafficAttempt==ptaNone and
      row.privateFlow==default(PrivateTrafficEvidence) and replacementPresent(ledger,id,row.owner,state.journal.target,rpPreparing),
      "activation","private service attempt outside release")
  of ptaPayload:
    check(row.phase==arReleased and row.privateTrafficAttempt==ptaService and
      row.privateFlow==evidence and replacementPresent(ledger,id,row.owner,state.journal.target,rpActive),
      "activation","private payload attempt outside service ownership")
  of ptaNone:check(false,"activation","private traffic attempt cannot be cleared")
  row.privateTrafficAttempt=attempt
  row.privateFlow=evidence
  check(privateTrafficAttemptValid(row),"activation","private traffic receipt lacks exact physical owner")
  state.journal.rows[i]=row
  writeJournal(store,state.raw,state.journal)

proc liveRetirementIntent*(store:ActivationStore; transaction:string; id:ReservationId;
                           ledger:ResourceLedger) =
  ## Caller first closes all applicable gates, or quarantines uncertainty.
  ## Keep every partial creation receipt until exact teardown is proven.
  var state=current(store,transaction)
  let i=rowIndex(state.journal,id)
  let row=state.journal.rows[i]
  let generation=liveGeneration(state.journal,row)
  check(state.journal.phase==apComplete and not row.infrastructure and
    (replacementPresent(ledger,id,row.owner,generation,rpRetiring) or
     replacementPresent(ledger,id,row.owner,generation,rpQuarantined)) and
    committedInventory(state.journal,ledger,id),"activation","workload retirement identity mismatch")
  if row.phase!=arNewRetiring:
    state.journal.rows[i].phase=arNewRetiring
    writeJournal(store,state.raw,state.journal)

proc liveRetirementComplete*(store:ActivationStore; transaction:string; id:ReservationId;
                             ledger:ResourceLedger) =
  ## Requires the enclosing coordinator's independent absence readback
  ## and completed ledger retirement; an unresolved intent is not absence.
  var state=current(store,transaction)
  check(id!=0 and state.journal.phase==apComplete and reservationAbsent(ledger,id),
    "activation","workload teardown not proven")
  var found= -1
  for i,row in state.journal.rows:
    if row.reservation==id:
      check(found == -1 and not row.infrastructure and row.phase==arNewRetiring,
        "activation","workload retirement identity changed")
      found=i
  # An ACK lost after the durable write is not a second owner. Accept
  # only absence from the exact complete inventory, never unknown state.
  if found<0:
    check(committedInventory(state.journal,ledger),"activation","retirement inventory changed")
    return
  state.journal.rows.delete(found)
  check(committedInventory(state.journal,ledger),"activation","retirement inventory changed")
  writeJournal(store,state.raw,state.journal)

proc recoveryMarkerMatches(j:ActivationJournal; active:string):bool =
  ## The marker can be on either side only during the durable commit
  ## intent or a recovery already in progress. Never interpret a lost or
  ## foreign marker as an authorized prior/target generation.
  case j.phase
  of apBootstrapPlanned,apPrepared,apApplying:active==j.previous
  of apCommitIntent,apRecovery:active in [j.previous,j.target]
  of apCommittedClosed,apComplete:active==j.target
  of apRecoveryDrained:active in [j.previous,j.target,""]

proc recoveryOwnerJournalCurrent*(store:ActivationStore; journal:ActivationJournal):bool =
  ## Exact same-boot snapshot for revocation, including interrupted commits.
  ## This is not the absence proof required to retire the bootstrap journal.
  journal.transaction.len!=0 and journal.boot==bootIdentity() and
    recoveryMarkerMatches(journal,activeGeneration(store)) and
    readState(store,"transaction.json")==encode(journal)

type
  RecoveryResource* = tuple[reservation:ReservationId,generation:string,claim:ResourceClaim]
  RecoveryOwnerIdentity* = tuple[id:ReservationId,generation:string]

proc recoveryPhysicalOwner*(journal:ActivationJournal; row:ActivationRow):RecoveryOwnerIdentity =
  # A replacement's reservation and target generation differ from the
  # prior resource identity. The old row is never retargeted to it.
  if row.decision==rdCreate:return (row.reservation,liveGeneration(journal,row))
  if row.replacement!=0:return (row.replacement,journal.target)
  (row.reservation,row.previous)

proc verifyPrivateTrafficRetirement*(store:ActivationStore; transaction:string; id:ReservationId;
                                     generation:string; owner:ResourceOwner;
                                     claims:openArray[ResourceClaim]; attempted:PrivateTrafficAttempt;
                                     evidence:PrivateTrafficEvidence):bool =
  ## Reconcile an uncertain journal ACK without manufacturing traffic
  ## ownership: a durable attempt may be ahead of the actual local
  ## flag, never behind it. The caller retains the actual flag and
  ## only that flag can select destructive in-process retirement.
  try:
    let state=current(store,transaction)
    if state.journal.phase notin {apComplete,apApplying,apRecovery} or
        not recoveryMarkerMatches(state.journal,activeGeneration(store)):return false
    var found=false
    for row in state.journal.rows:
      let physical=recoveryPhysicalOwner(state.journal,row)
      if physical.id!=id:continue
      if found or physical.generation!=generation or row.infrastructure or row.owner!=owner or
          row.phase notin {arNewRetiring,arClosed,arRecoveryRetiring} or
          not privateTrafficAttemptValid(row) or row.privateTrafficAttempt<attempted or
          evidence.controlPort==0 or row.privateFlow!=evidence:return false
      let expected=if row.decision==rdCreate or row.replacement!=0:row.newClaims else:row.oldClaims
      if claimInventory(expected)!=claimInventory(claims):return false
      found=true
    found
  except CatchableError:false

proc claimPrivateFlowRetirement*(store:ActivationStore; transaction:string; id:ReservationId;
    generation:string; owner:ResourceOwner; claims:openArray[ResourceClaim];
    attempted:PrivateTrafficAttempt; evidence:PrivateTrafficEvidence;
    boundary:PrivateFlowBoundary):bool =
  ## The live coordinator has stopped the original cgroups and closed
  ## their independent gates. A consumed attempt stays consumed across
  ## a failed native worker, a lost journal ACK, or a broker restart.
  result = false
  check(attempted!=ptaNone and (boundary!=pfbApplication or attempted==ptaPayload) and
    verifyPrivateTrafficRetirement(store,transaction,id,generation,owner,claims,attempted,evidence),
    "activation","private flow retirement owner changed")
  var state=current(store,transaction)
  for i,row in state.journal.rows:
    let physical=recoveryPhysicalOwner(state.journal,row)
    if physical.id!=id:continue
    check(physical.generation==generation and row.owner==owner and
      row.privateFlow==evidence and row.privateTrafficAttempt>=attempted and
      privateTrafficAttemptValid(row) and row.phase in {arClosed,arNewRetiring,arRecoveryRetiring},
      "activation","private flow retirement receipt changed")
    if boundary in row.privateFlowRetirement:return false
    state.journal.rows[i].privateFlowRetirement.incl(boundary)
    check(privateTrafficAttemptValid(state.journal.rows[i]),"activation","invalid private flow retirement claim")
    writeJournal(store,state.raw,state.journal)
    return true
  reject("activation","private flow retirement owner missing")

proc claimRecoveredPrivateFlowRetirement*(store:ActivationStore; journal:var ActivationJournal;
    id:ReservationId; generation:string; evidence:PrivateTrafficEvidence;
    boundary:PrivateFlowBoundary):bool =
  ## Cold broker recovery uses only a durable traffic attempt and the
  ## independently authenticated physical namespace/table receipts.
  ## The caller must fence and drain every writer before invoking this.
  result = false
  check(journal.phase==apRecovery and recoveryOwnerJournalCurrent(store,journal),
    "activation","private flow recovery journal changed")
  var state=current(store,journal.transaction)
  check(state.journal==journal,"activation","private flow recovery snapshot changed")
  var found= -1
  for i,row in state.journal.rows:
    let physical=recoveryPhysicalOwner(state.journal,row)
    if physical.id!=id:continue
    check(found<0 and physical.generation==generation,"activation","private flow recovery owner changed")
    found=i
  check(found>=0,"activation","private flow recovery owner missing")
  var row=state.journal.rows[found]
  check(row.privateTrafficAttempt!=ptaNone and evidence.controlPort!=0 and
    row.privateFlow==evidence and privateTrafficAttemptValid(row) and
    (boundary!=pfbApplication or row.privateTrafficAttempt==ptaPayload),
    "activation","private flow recovery authority unavailable")
  if boundary in row.privateFlowRetirement:return false
  row.phase=arRecoveryRetiring
  row.privateFlowRetirement.incl(boundary)
  check(privateTrafficAttemptValid(row),"activation","invalid recovered private flow retirement claim")
  state.journal.rows[found]=row
  writeJournal(store,state.raw,state.journal)
  journal=state.journal
  result = true

proc claimHostZoneRetirement*(store:ActivationStore; transaction:string; ledger:ResourceLedger;
    id:ReservationId; generation:string; owner:ResourceOwner; table,writer:ResourceClaim):bool =
  ## Caller still owns the live descriptors and has independently
  ## closed all gates and drained the cgroup. Persist the one-shot
  ## destructive scan claim BEFORE entering the kernel. A durable ACK
  ## lost to an exception is a consumed attempt, not a second authority.
  var state=current(store,transaction)
  check(id!=0 and digest(generation) and
    state.journal.phase in {apComplete,apApplying,apRecovery} and
    recoveryMarkerMatches(state.journal,activeGeneration(store)) and
    (replacementPresent(ledger,id,owner,generation,rpRetiring) or
     replacementPresent(ledger,id,owner,generation,rpQuarantined)),
    "activation","host zone retirement authority changed")
  var found= -1
  for i,row in state.journal.rows:
    let physical=recoveryPhysicalOwner(state.journal,row)
    if physical.id!=id:continue
    check(found == -1 and physical.generation==generation and row.owner==owner and
      (case state.journal.phase
       of apComplete:row.phase==arNewRetiring
       of apApplying:row.phase==arClosed
       of apRecovery:row.phase==arRecoveryRetiring
       else:false),"activation","host zone retirement owner changed")
    var expectedTable,expectedWriter:ResourceClaim
    check(row.hostZoneTrafficAttempted and hostZoneRetirementClaims(row,expectedTable,expectedWriter) and
      expectedTable==table and expectedWriter==writer,
      "activation","host zone retirement receipt changed")
    found=i
  check(found>=0,"activation","host zone retirement owner missing")
  if state.journal.rows[found].hostZoneRetirementAttempted:return false
  state.journal.rows[found].hostZoneRetirementAttempted=true
  writeJournal(store,state.raw,state.journal)
  true

proc claimRecoveredHostZoneRetirement*(store:ActivationStore; journal:var ActivationJournal;
    id:ReservationId; generation:string; table,writer:ResourceClaim):bool =
  ## Same-boot crash recovery has no live ledger. The caller must
  ## independently fence H, drain the exact cgroups, detach the recorded
  ## BPF links and prove the unique original-zone writer still exists.
  ## Only a previously journalled payload handoff can select deletion.
  ## A durable consumed attempt can never authorize a second capture.
  check(journal.phase==apRecovery and recoveryOwnerJournalCurrent(store,journal),
    "activation","host zone recovery journal changed")
  var state=current(store,journal.transaction)
  check(state.journal==journal,"activation","host zone recovery snapshot changed")
  var found= -1
  for i,row in state.journal.rows:
    let physical=recoveryPhysicalOwner(state.journal,row)
    if physical.id!=id:continue
    check(found<0 and physical.generation==generation,"activation","host zone recovery owner changed")
    found=i
  check(found>=0,"activation","host zone recovery owner missing")
  var row=state.journal.rows[found]
  if not row.hostZoneTrafficAttempted or row.hostZoneRetirementAttempted:return false
  var expectedTable,expectedWriter:ResourceClaim
  check(hostZoneTrafficValid(row) and hostZoneClaims(row,expectedTable,expectedWriter) and
    expectedTable==table and expectedWriter==writer,
    "activation","host zone recovery writer receipt changed")
  row.phase=arRecoveryRetiring
  row.hostZoneRetirementAttempted=true
  check(hostZoneRetirementValid(row),"activation","host zone recovery retirement invalid")
  state.journal.rows[found]=row
  writeJournal(store,state.raw,state.journal)
  journal=state.journal
  true

proc recoveryOwnerIndex(journal:ActivationJournal; id:ReservationId; generation:string;
                        infrastructure:bool; kind:InfrastructureKind; owner:ResourceOwner;
                        claims:openArray[ResourceClaim]):int =
  ## Complete receipts only. Unknown/partially acknowledged creation
  ## intents remain recoverable obligations, never deletion authority.
  result= -1
  if journal.phase!=apRecovery or id==0 or not digest(generation):return
  for i,row in journal.rows:
    let physical=recoveryPhysicalOwner(journal,row)
    if physical.id!=id:continue
    if result>=0 or physical.generation!=generation or row.infrastructure!=infrastructure or
        (if infrastructure:row.infrastructureKind!=kind else:row.owner!=owner):return -1
    let fresh=row.decision==rdCreate or row.replacement!=0
    if fresh:
      if row.newClaims.len==0 or row.newClaims.len!=row.intents.len or
          claimInventory(row.newClaims)!=claimInventory(claims):return -1
    else:
      if row.oldClaims.len==0 or claimInventory(row.oldClaims)!=claimInventory(claims):return -1
    result=i

proc recoveryOwnerReceiptMatches*(journal:ActivationJournal; id:ReservationId; generation:string;
    infrastructure:bool; kind:InfrastructureKind; owner:ResourceOwner;
    claims:openArray[ResourceClaim]):bool =
  recoveryOwnerIndex(journal,id,generation,infrastructure,kind,owner,claims)>=0

proc authorizeRecoveryOwnerRetirement*(store:ActivationStore; transaction:string;
    ledger:ResourceLedger; id:ReservationId; generation:string; infrastructure:bool;
    kind:InfrastructureKind; owner:ResourceOwner; claims:openArray[ResourceClaim]) =
  ## In-process recovery only: the coordinator still owns the original
  ## descriptors and has independently closed the gates. Persist the
  ## exact retirement intent before destructive resource cleanup.
  var state=current(store,transaction)
  let i=recoveryOwnerIndex(state.journal,id,generation,infrastructure,kind,owner,claims)
  check(i>=0 and recoveryMarkerMatches(state.journal,activeGeneration(store)) and
    state.journal.rows[i].phase notin {arOldRetired,arRecoveryRetired} and
    (if infrastructure:
      infrastructurePresent(ledger,id,kind,generation,rpRetiring) or
      infrastructurePresent(ledger,id,kind,generation,rpQuarantined)
     else:
      replacementPresent(ledger,id,owner,generation,rpRetiring) or
      replacementPresent(ledger,id,owner,generation,rpQuarantined)),
    "activation","recovery retirement owner identity changed")
  if state.journal.rows[i].phase!=arRecoveryRetiring:
    state.journal.rows[i].phase=arRecoveryRetiring
    writeJournal(store,state.raw,state.journal)

proc acknowledgeRecoveryOwnerRetired*(store:ActivationStore; transaction:string;
    ledger:ResourceLedger; id:ReservationId; generation:string; infrastructure:bool;
    kind:InfrastructureKind; owner:ResourceOwner; claims:openArray[ResourceClaim]) =
  ## A live adapter must have completed exact physical teardown. A
  ## ledger that happens to be empty after restart is not this evidence.
  var state=current(store,transaction)
  let i=recoveryOwnerIndex(state.journal,id,generation,infrastructure,kind,owner,claims)
  check(i>=0 and recoveryMarkerMatches(state.journal,activeGeneration(store)) and
    reservationAbsent(ledger,id) and state.journal.rows[i].phase in
      {arClosed,arNewRetiring,arRecoveryRetiring,arOldRetired,arRecoveryRetired},
    "activation","recovery owner retirement not acknowledged")
  if state.journal.rows[i].phase in {arOldRetired,arRecoveryRetired}:return
  state.journal.rows[i].startup=default(StartupQualificationEvidence)
  state.journal.rows[i].hostZoneTrafficAttempted=false
  state.journal.rows[i].hostZoneRetirementAttempted=false
  state.journal.rows[i].privateTrafficAttempt=ptaNone
  state.journal.rows[i].privateFlow=default(PrivateTrafficEvidence)
  state.journal.rows[i].privateFlowRetirement={}
  state.journal.rows[i].phase=arRecoveryRetired
  writeJournal(store,state.raw,state.journal)

proc recoveryResourceClaims*(journal:ActivationJournal):seq[RecoveryResource] =
  ## The physical receipt belongs to its original reservation, not the
  ## newest transaction. A durably retired old owner is never targeted.
  ## Intents lacking receipts only permit an independent absence check.
  for row in journal.rows:
    if row.phase in {arPending,arRetained,arClosed} or
        (row.phase==arRecoveryRetiring and row.decision!=rdCreate and row.replacement==0):
      for claim in row.oldClaims:result.add((row.reservation,row.previous,claim))
    elif row.phase in {arNewStaging,arNewPrepared,arNewReleasing,arReleased,arNewRetiring,arRecoveryRetiring}:
      let id=nextReservation(row)
      var receipts=initTable[string,ResourceClaim]()
      for claim in row.newClaims:receipts[claimKey(claim)]=claim
      for intent in row.intents:
        let actual=receipts.getOrDefault(claimKey(intent),intent)
        let generation=if row.decision==rdCreate:liveGeneration(journal,row) else:journal.target
        result.add((id,generation,actual))

proc recoveryFenceClaims*(journal:ActivationJournal):seq[RecoveryResource] =
  for target in recoveryResourceClaims(journal):
    if target.claim.kind in {ckCgroup,ckNftTable}:result.add(target)

proc beginActivationRecovery*(store:ActivationStore; transaction:string):ActivationJournal =
  ## No permission restoration. Reconcile all exact affected old/new
  ## identities and unresolved intents under closed gates. A crash
  ## between marker and final journal publication is not a successful
  ## activation; retained owners need independent current verification.
  var state=current(store,transaction)
  let active=activeGeneration(store)
  check(recoveryMarkerMatches(state.journal,active),
    "activation","committed marker does not match recovery transaction")
  if state.journal.phase==apRecoveryDrained:return state.journal
  state.journal.phase=apRecovery
  writeJournal(store,state.raw,state.journal)
  state.journal

proc recoveryRowsRetired*(journal:ActivationJournal):bool =
  if journal.rows.len==0:return false
  for row in journal.rows:
    if row.phase notin {arOldRetired,arRecoveryRetired}:return false
  true

proc finishDrainedRecovery*(store:ActivationStore; transaction:string) =
  ## Restart may finish this exact durable receipt, but must never
  ## infer completed teardown from an empty newly initialized ledger.
  let state=current(store,transaction)
  check(state.journal.phase==apRecoveryDrained and recoveryRowsRetired(state.journal),
    "activation","recovery drain not durably acknowledged")
  let active=readState(store,"active")
  check(active.len==0 or active==state.journal.previous & "\n" or
    active==state.journal.target & "\n","activation","foreign recovery marker")
  if active.len>0:
    check(storeRemoveRaw(store.directory,store.lock,store.root.cstring,
      "active",active.cstring,csize_t(active.len))==0,
      "activation","recovery active marker retirement uncertain")
  check(readState(store,"active").len==0 and
    storeRemoveRaw(store.directory,store.lock,store.root.cstring,
      "transaction.json",state.raw.cstring,csize_t(state.raw.len))==0,
    "activation","recovery journal retirement uncertain")

proc finishRecoveryRetirement*(store:ActivationStore; transaction:string; ledger:ResourceLedger) =
  var state=current(store,transaction)
  check(state.journal.phase in {apRecovery,apRecoveryDrained} and
    recoveryMarkerMatches(state.journal,activeGeneration(store)) and
    recoveryRowsRetired(state.journal) and ledgerInventoryMatches(ledger,[]),
    "activation","incomplete recovery owner retirement")
  if state.journal.phase==apRecovery:
    state.journal.phase=apRecoveryDrained
    writeJournal(store,state.raw,state.journal)
  finishDrainedRecovery(store,transaction)

proc finishBootstrapRetirement*(store:ActivationStore; transaction:string;
                                ledger:ResourceLedger) =
  ## Only the live bootstrap coordinator may call this after retiring
  ## every tracked resource (including partial creation receipts).
  ## A crash-recovery caller must independently prove all identities and
  ## absence before clearing any journal. No generic reset operation.
  let state=current(store,transaction)
  check(state.journal.phase==apRecovery and state.journal.previous.len==0 and
    ledgerInventoryMatches(ledger,[]),"activation","bootstrap retirement not proven")
  for row in state.journal.rows:
    check(row.infrastructure and row.decision==rdCreate,
      "activation","not an initial infrastructure transaction")
  let active=readState(store,"active")
  check(active.len==0 or active==state.journal.target & "\n",
    "activation","unexpected active marker during retirement")
  # Clear the active marker first. A crash here retains apRecovery and
  # all recorded intents; it cannot silently admit a fresh generation.
  if active.len>0:
    check(storeRemoveRaw(store.directory,store.lock,store.root.cstring,
      "active",active.cstring,csize_t(active.len))==0,
      "activation","active marker retirement uncertain")
  check(readState(store,"active").len==0 and
    storeRemoveRaw(store.directory,store.lock,store.root.cstring,
      "transaction.json",state.raw.cstring,csize_t(state.raw.len))==0,
    "activation","retirement journal removal uncertain")

proc activationJournalSelfTest*():bool =
  let claim=ResourceClaim(kind:ckCgroup,role:"application",tag:"mn-owner",scope:1,device:2,objectId:3)
  var journal=ActivationJournal(transaction:repeat('a',32),boot:"00000000-0000-0000-0000-000000000000",
    previous:repeat('b',64),target:repeat('c',64),phase:apPrepared,
    rows: @[ActivationRow(reservation:1,owner:(uid:1000'u32,identity:"canonical-app"),
      previous:repeat('b',64),decision:rdReplace,oldClaims: @[claim])])
  journal.rows[0].oldClaims.add(ResourceClaim(kind:ckNftChain,role:"host-forward",tag:"fw_1",scope:9,device:2,objectId:21))
  journal.rows[0].oldClaims.add(ResourceClaim(kind:ckNftRule,role:"host-forward",tag:"mn-forward-1-in",scope:9,device:2,objectId:22))
  let flow=ResourceClaim(kind:ckNftFlowtable,role:"workload-egress",
    tag:"mn_r_1:forward_cache",scope:12,device:2,objectId:31)
  journal.rows[0].oldClaims.add(flow)
  # The journal retains the attempt only while the exact physical
  # workload is retiring. Legacy rows remain canonical without it.
  var hostJournal=journal
  hostJournal.phase=apApplying
  hostJournal.rows[0].phase=arClosed
  hostJournal.rows[0].oldClaims= @[
    ResourceClaim(kind:ckNftTable,role:"workload-host",tag:"mn_host_" & repeat('a',32) & "_1",
      scope:1,device:2,objectId:10),
    ResourceClaim(kind:ckNftRule,role:"workload-host",tag:"ct-zone-9",scope:1,device:2,objectId:11)]
  # Old attempt-only journals remain readable, but new cold retirement
  # needs the original host namespace and exact workload leaf receipt.
  hostJournal.rows[0].oldClaims.add([
    ResourceClaim(kind:ckCgroup,role:"workload",tag:"leaf",scope:99,device:2,objectId:20),
    ResourceClaim(kind:ckNamespace,role:"workload",tag:"application",scope:20,device:2,objectId:1)])
  hostJournal.rows[0].hostZoneTrafficAttempted=true
  hostJournal.rows[0].hostZoneRetirementAttempted=true
  var hostTable,hostWriter:ResourceClaim
  if not hostZoneRetirementClaims(hostJournal.rows[0],hostTable,hostWriter) or
      hostTable.objectId!=10 or hostWriter.objectId!=11:return false
  let hostEncoded=encode(hostJournal)
  if encode(decode(hostEncoded))!=hostEncoded or
      not decode(hostEncoded).rows[0].hostZoneRetirementAttempted or
      not decode(hostEncoded).rows[0].hostZoneTrafficAttempted:return false
  var invalidHost=hostJournal.rows[0]
  invalidHost.phase=arRetained
  if hostZoneRetirementValid(invalidHost):return false
  invalidHost=hostJournal.rows[0]
  invalidHost.oldClaims[1].tag="ct-zone-0"
  if hostZoneRetirementValid(invalidHost):return false
  invalidHost=hostJournal.rows[0]
  invalidHost.oldClaims[0].tag="mn_host_" & repeat('a',32) & "_2"
  if hostZoneRetirementValid(invalidHost):return false
  invalidHost=hostJournal.rows[0]
  invalidHost.oldClaims[3].objectId=99
  if hostZoneTrafficValid(invalidHost):return false
  invalidHost=hostJournal.rows[0]
  invalidHost.hostZoneTrafficAttempted=false
  if not hostZoneRetirementValid(invalidHost):return false
  # Recovery selects the original physical reservation only until its
  # retirement is durable. A replacement has its own identity and an
  # unreceipted intent is not authority to terminate a matching name.
  var fenceJournal:ActivationJournal
  var pending=claim
  pending.tag="mn-unreceipted"
  pending.objectId=0
  var actual=claim
  actual.objectId=12
  fenceJournal.target=repeat('c',64)
  fenceJournal.rows= @[
    ActivationRow(reservation:1,previous:repeat('b',64),decision:rdRetain,phase:arRetained,oldClaims: @[claim]),
    ActivationRow(reservation:2,decision:rdRevoke,phase:arOldRetired,oldClaims: @[claim]),
    ActivationRow(reservation:3,replacement:4,decision:rdReplace,phase:arNewStaging,
      oldClaims: @[claim],intents: @[claim,pending],newClaims: @[actual])]
  let bpfReceipt=ResourceClaim(kind:ckBpfProgram,role:"shared-bpf",tag:"program-0",objectId:7)
  fenceJournal.rows[0].oldClaims.add(bpfReceipt)
  var retiringJournal=fenceJournal
  retiringJournal.phase=apRecovery
  retiringJournal.rows[0].phase=arRecoveryRetiring
  let retiringTargets=recoveryResourceClaims(retiringJournal)
  if retiringTargets.len!=4 or retiringTargets[0].generation!=repeat('b',64):return false
  retiringJournal.rows[0].phase=arRecoveryRetired
  if recoveryResourceClaims(retiringJournal).len!=2:return false
  let allTargets=recoveryResourceClaims(fenceJournal)
  if allTargets.len!=4 or allTargets[1].reservation!=1 or
      allTargets[1].claim!=bpfReceipt:return false
  let targets=recoveryFenceClaims(fenceJournal)
  if targets.len!=3 or targets[0].reservation!=1 or targets[0].claim!=claim or
      targets[1].reservation!=4 or targets[1].claim!=actual or
      targets[2].reservation!=4 or targets[2].claim!=pending or
      targets[0].generation!=repeat('b',64) or targets[1].generation!=fenceJournal.target:return false
  # Startup evidence is supplementary to the physical resource receipts.
  # Old schema-5 rows without it remain byte-for-byte canonical.
  var pendingStartup=ActivationRow(reservation:9,owner:(uid:1000'u32,identity:"canonical-app"),
    decision:rdCreate,phase:arNewStaging,newClaims: @[
      ResourceClaim(kind:ckNamespace,role:"workload-egress",tag:"egress",scope:1,device:2,objectId:8),
      ResourceClaim(kind:ckNftTable,role:"workload-egress",tag:"mn_e_9",scope:8,device:2,objectId:7),
      ResourceClaim(kind:ckVeth,role:"workload-host-link",tag:"vh:owner",scope:1,device:2,objectId:10),
      ResourceClaim(kind:ckVeth,role:"workload-egress-uplink",tag:"ve:owner",scope:8,device:2,objectId:11)],
    startup:StartupQualificationEvidence(egressInode:8,egressDevice:2,tableHandle:7,
      router4:"10.2.0.2",nat4:"192.0.2.10",controlPort:3129,
      targets: @[(address:"192.0.2.5",protocol:17'u8,port:4444'u16)],
      relays: @[StartupQualificationRelay(clientCookie:12'u64,relayCookie:13'u64,
        clientPort:40000'u16,relayPort:40001'u16,
        control:StartupQualificationControl(clientCookie:21,acceptedCookie:22,listenerCookie:23,
          clientPort:41000,servicePort:3129))]))
  if not startupEvidenceMatches(pendingStartup) or
      decodedStartup(encodedStartup(pendingStartup.startup))!=pendingStartup.startup:return false
  var wrongStartup=pendingStartup
  wrongStartup.startup.tableHandle=8
  if startupEvidenceMatches(wrongStartup):return false
  wrongStartup=pendingStartup
  wrongStartup.phase=arNewPrepared
  if startupEvidenceMatches(wrongStartup):return false
  wrongStartup=pendingStartup
  wrongStartup.startup.relays.add(wrongStartup.startup.relays[0])
  if startupEvidenceMatches(wrongStartup):return false
  # Two distinct UDP family lanes may have separate retained receipts.
  # Reject identity/tuple aliasing even with both lanes configured.
  var dualStartup=pendingStartup
  dualStartup.startup.router6="fd12:3456:789a::2"
  dualStartup.startup.targets.add((address:"2001:db8::5",protocol:17'u8,port:4444'u16))
  dualStartup.startup.relays.add(StartupQualificationRelay(clientCookie:14'u64,relayCookie:15'u64,
    clientPort:40002'u16,relayPort:40003'u16,
    control:StartupQualificationControl(clientCookie:24,acceptedCookie:25,listenerCookie:23,
      clientPort:41001,servicePort:3129)))
  if not startupEvidenceMatches(dualStartup) or
      decodedStartup(encodedStartup(dualStartup.startup))!=dualStartup.startup:return false
  wrongStartup=dualStartup
  wrongStartup.startup.relays[1].control.acceptedCookie=21
  if startupEvidenceMatches(wrongStartup):return false
  wrongStartup=dualStartup
  wrongStartup.startup.relays[1].control.listenerCookie=26
  if startupEvidenceMatches(wrongStartup):return false
  wrongStartup=dualStartup
  wrongStartup.startup.relays[1].control.servicePort=3130
  if startupEvidenceMatches(wrongStartup):return false
  wrongStartup=dualStartup
  wrongStartup.startup.relays[1].clientCookie=23
  if startupEvidenceMatches(wrongStartup):return false
  wrongStartup=dualStartup
  wrongStartup.startup.relays[1].control=default(StartupQualificationControl)
  if startupEvidenceMatches(wrongStartup):return false
  var legacyStartup=pendingStartup
  legacyStartup.startup.relays[0].control=default(StartupQualificationControl)
  if not startupEvidenceMatches(legacyStartup) or
      decodedStartup(encodedStartup(legacyStartup.startup))!=legacyStartup.startup or
      validStartupControl(legacyStartup.startup.relays[0].control,legacyStartup.startup.controlPort):return false
  wrongStartup=dualStartup
  wrongStartup.startup.relays[1].clientCookie=13
  if startupEvidenceMatches(wrongStartup):return false
  wrongStartup=dualStartup
  wrongStartup.startup.relays[1].clientPort=40000
  if startupEvidenceMatches(wrongStartup):return false
  wrongStartup=dualStartup
  wrongStartup.startup.relays[1].clientPort=40001
  wrongStartup.startup.relays[1].relayPort=40000
  if startupEvidenceMatches(wrongStartup):return false
  wrongStartup=dualStartup
  wrongStartup.startup.targets.setLen(1)
  if startupEvidenceMatches(wrongStartup):return false
  var beforeRelay=pendingStartup.startup
  beforeRelay.relays.setLen(0)
  if not startupRelayPublicationMatches(pendingStartup.startup,beforeRelay) or
      not startupRelayPublicationMatches(pendingStartup.startup,pendingStartup.startup) or
      startupRelayPublicationMatches(beforeRelay,pendingStartup.startup):return false
  var changedRelay=pendingStartup.startup
  changedRelay.relays[0].clientCookie=99
  if startupRelayPublicationMatches(pendingStartup.startup,changedRelay):return false
  changedRelay=beforeRelay
  changedRelay.tableHandle=99
  if startupRelayPublicationMatches(pendingStartup.startup,changedRelay):return false
  changedRelay=pendingStartup.startup
  changedRelay.hostRetirementAttempted=true
  if startupRelayPublicationMatches(pendingStartup.startup,changedRelay) or
      startupRelayPublicationMatches(changedRelay,pendingStartup.startup):return false
  var attempted=pendingStartup.startup
  attempted.hostRetirementAttempted=true
  if decodedStartup(encodedStartup(attempted))!=attempted:return false
  attempted.egressRetirementAttempted=true
  if decodedStartup(encodedStartup(attempted))!=attempted:return false
  var privateRow=pendingStartup
  privateRow.startup=default(StartupQualificationEvidence)
  privateRow.intents=privateRow.newClaims
  privateRow.phase=arNewReleasing
  privateRow.privateTrafficAttempt=ptaService
  # Legacy rows can be fenced, but have no exact live flow evidence.
  if not privateTrafficAttemptValid(privateRow):return false
  privateRow.newClaims.add([
    ResourceClaim(kind:ckCgroup,role:"workload",tag:"leaf",scope:99,device:2,objectId:21),
    ResourceClaim(kind:ckNamespace,role:"workload",tag:"application",scope:21,device:2,objectId:9),
    ResourceClaim(kind:ckNftTable,role:"workload-application",tag:"a-table",scope:9,device:2,objectId:8),
    ResourceClaim(kind:ckVeth,role:"workload-application-link",tag:"va:transit",scope:9,device:2,objectId:12),
    ResourceClaim(kind:ckVeth,role:"workload-egress-app",tag:"vea:transit",scope:8,device:2,objectId:13)])
  privateRow.intents=privateRow.newClaims
  privateRow.privateFlow=PrivateTrafficEvidence(applicationInode:9,applicationDevice:2,applicationTable:8,
    egressInode:8,egressDevice:2,egressTable:7,app4:"10.3.0.2",router4:"10.2.0.2",
    nat4:"192.0.2.10",controlPort:3129)
  if not privateTrafficAttemptValid(privateRow) or
      decodedPrivateFlow(encodedPrivateFlow(privateRow.privateFlow))!=privateRow.privateFlow:return false
  var retiringPrivate=privateRow
  retiringPrivate.privateFlowRetirement={pfbEgress}
  if privateTrafficAttemptValid(retiringPrivate):return false
  retiringPrivate.phase=arNewRetiring
  if not privateTrafficAttemptValid(retiringPrivate):return false
  retiringPrivate.privateFlowRetirement.incl(pfbApplication)
  if privateTrafficAttemptValid(retiringPrivate):return false
  retiringPrivate.privateTrafficAttempt=ptaPayload
  if not privateTrafficAttemptValid(retiringPrivate):return false
  var wrongPrivate=privateRow
  wrongPrivate.privateFlow.app4=wrongPrivate.privateFlow.router4
  if privateTrafficAttemptValid(wrongPrivate):return false
  wrongPrivate=privateRow
  wrongPrivate.privateFlow.egressTable=99
  if privateTrafficAttemptValid(wrongPrivate):return false
  privateRow.privateTrafficAttempt=ptaPayload
  if privateTrafficAttemptValid(privateRow):return false
  privateRow.phase=arReleased
  if not privateTrafficAttemptValid(privateRow):return false
  var privateReload=privateRow
  privateReload.decision=rdRetain
  privateReload.phase=arRetained
  privateReload.oldClaims=privateReload.newClaims
  privateReload.newClaims.setLen(0)
  privateReload.intents.setLen(0)
  if not privateTrafficAttemptValid(privateReload):return false
  privateReload.privateTrafficAttempt=ptaService
  if privateTrafficAttemptValid(privateReload):return false
  privateRow.newClaims[1].objectId=0
  if privateTrafficAttemptValid(privateRow):return false
  let raw=encode(journal)
  if encode(decode(raw))!=raw:return false
  var recovering=journal
  recovering.phase=apRecovery
  recovering.rows[0].phase=arRecoveryRetiring
  let physical=recoveryPhysicalOwner(recovering,recovering.rows[0])
  if physical.id!=1 or physical.generation!=journal.previous or
      recoveryOwnerIndex(recovering,1,journal.previous,false,ikDnsGraph,
        journal.rows[0].owner,journal.rows[0].oldClaims)!=0 or
      recoveryOwnerIndex(recovering,1,journal.target,false,ikDnsGraph,
        journal.rows[0].owner,journal.rows[0].oldClaims) != -1 or
      encode(decode(encode(recovering)))!=encode(recovering):return false
  recovering.rows[0].phase=arRecoveryRetired
  if recoveryResourceClaims(recovering).len!=0 or
      encode(decode(encode(recovering)))!=encode(recovering):return false
  recovering.phase=apRecoveryDrained
  if not recoveryRowsRetired(recovering) or not recoveryMarkerMatches(recovering,"") or
      recoveryMarkerMatches(recovering,repeat('d',64)) or
      encode(decode(encode(recovering)))!=encode(recovering):return false
  var undrained=recovering
  undrained.rows[0].phase=arRecoveryRetiring
  if recoveryRowsRetired(undrained):return false
  var invalidDrain=false
  try:discard decode(encode(undrained))
  except ValueError:invalidDrain=true
  if not invalidDrain:return false
  recovering.phase=apApplying
  var invalidRecovery=false
  try:discard decode(encode(recovering))
  except ValueError:invalidRecovery=true
  if not invalidRecovery:return false
  var changed=flow
  changed.objectId=32
  if matchesIntents([flow],[changed]) or not matchesIntents([flow],[flow]):return false
  let receipt=ResourceClaim(kind:ckBpfMap,role:"shared-bpf",tag:"owners",objectId:11)
  var released=ActivationRow(reservation:7,infrastructure:true,infrastructureKind:ikBpfPool,
    decision:rdCreate,phase:arReleased,intents: @[receipt],newClaims: @[receipt])
  if not releasedClaimsMatch(released,[receipt]):return false
  released.newClaims[0].objectId=12
  if releasedClaimsMatch(released,[receipt]):return false
  released.newClaims= @[receipt]
  released.intents[0].objectId=0
  if releasedClaimsMatch(released,[receipt]):return false
  released.intents= @[receipt]
  if releasedClaimsMatch(released,[receipt,receipt]):return false
  released.previous=repeat('b',64)
  if not releasedClaimsMatch(released,[receipt]):return false
  released.previous="invalid"
  if releasedClaimsMatch(released,[receipt]):return false
  var ledger:ResourceLedger
  if canCommit(journal,ledger):return false
  var intended=claim
  intended.objectId=0
  if not matchIntent(intended,claim):return false
  var releasedWorkload=ActivationRow(reservation:2,owner:(uid:1000'u32,identity:"canonical-app"),
    decision:rdCreate,phase:arReleased,intents: @[intended],newClaims: @[claim])
  if not releasedWorkloadClaimsMatch(releasedWorkload,[claim]):return false
  if releasedWorkloadClaimsMatch(releasedWorkload,[]) or
      releasedWorkloadClaimsMatch(releasedWorkload,[claim,claim]):return false
  var foreign=claim
  foreign.objectId=claim.objectId+1
  if releasedWorkloadClaimsMatch(releasedWorkload,[foreign]):return false
  releasedWorkload.previous=repeat('b',64)
  if not releasedWorkloadClaimsMatch(releasedWorkload,[claim]) or
      releasedWorkloadClaimsMatch(releasedWorkload,[foreign]):return false
  releasedWorkload.previous="invalid"
  if releasedWorkloadClaimsMatch(releasedWorkload,[claim]):return false
  releasedWorkload.previous=repeat('b',64)
  releasedWorkload.phase=arNewRetiring
  if releasedWorkloadClaimsMatch(releasedWorkload,[claim]):return false
  intended.scope=4
  if matchIntent(intended,claim):return false
  intended.scope=claim.scope
  journal.phase=apApplying
  journal.rows[0].phase=arNewStaging
  journal.rows[0].replacement=2
  journal.rows[0].intents= @[intended,ResourceClaim(kind:ckNamespace,role:"application",tag:"ns")]
  journal.rows[0].newClaims= @[claim]
  let partial=encode(journal)
  if encode(decode(partial))!=partial:return false
  var merged=journal.rows[0]
  let ns=ResourceClaim(kind:ckNamespace,role:"application",tag:"ns",objectId:8)
  if not mergeResourceReceipts(merged,[claim,ns]) or merged.newClaims.len!=2:return false
  if mergeResourceReceipts(merged,[ns,claim]):return false
  var conflicting=claim
  conflicting.objectId=9
  var badBatch=false
  try:discard mergeResourceReceipts(merged,[ns,conflicting])
  except ValueError:badBatch=true
  if not badBatch:return false
  journal.rows[0].phase=arNewPrepared
  var refused=false
  try:discard decode(encode(journal))
  except ValueError:refused=true
  if not refused:return false
  # The initial journal has no prior generation or invented old identity.
  let initial=ActivationJournal(transaction:repeat('a',32),boot:journal.boot,
    target:journal.target,phase:apApplying,
    rows: @[ActivationRow(reservation:1,infrastructure:true,infrastructureKind:ikDnsGraph,
      decision:rdCreate,phase:arNewStaging,intents: @[intended])])
  if encode(decode(encode(initial)))!=encode(initial) or canCommit(initial,ledger):return false
  # The actual infrastructure release path uses a durable intermediate
  # phase. Another release or commit cannot pass while it is outstanding.
  var candidate:CandidateGeneration
  candidate.digest=initial.target
  candidate.transport.lifecycle.retainedGenerations=2
  for kind in ResourceKind:candidate.transport.globalLimits[kind]=1000
  var releaseLedger:ResourceLedger
  var budget:ResourceBudget
  budget[capMemory]=1
  budget[capProcesses]=1
  budget[capReservedFds]=1
  budget[capInstances]=1
  let releaseId=reserveInfrastructure(releaseLedger,candidate,ikDnsGraph,budget)
  var releasing=initial
  releasing.phase=apCommittedClosed
  releasing.rows[0].reservation=releaseId
  releasing.rows[0].phase=arNewPrepared
  releasing.rows[0].newClaims= @[claim]
  if not canCommit(releasing,releaseLedger,true) or
      not recoveryMarkerMatches(releasing,releasing.target) or
      recoveryMarkerMatches(releasing,releasing.previous):return false
  releasing.rows[0].phase=arNewReleasing
  if encode(decode(encode(releasing)))!=encode(releasing) or
      canCommit(releasing,releaseLedger,true) or
      canCommit(releasing,releaseLedger,true,releaseId):return false
  var interrupted=releasing
  interrupted.phase=apRecovery
  if encode(decode(encode(interrupted)))!=encode(interrupted):return false
  confirmInfrastructureReady(releaseLedger,releaseId,candidate.digest)
  if not canCommit(releasing,releaseLedger,true,releaseId) or
      canCommit(releasing,releaseLedger,true):return false
  releasing.rows[0].phase=arReleased
  if not canCommit(releasing,releaseLedger,true) or
      canCommit(releasing,releaseLedger,true,releaseId):return false
  # A replacement adapter must use its new physical reservation for
  # release; a retired predecessor or unrelated ID cannot acknowledge.
  beginInfrastructureRetirement(releaseLedger,releaseId)
  confirmInfrastructureRetired(releaseLedger,releaseId)
  let newId=reserveInfrastructure(releaseLedger,candidate,ikDnsGraph,budget)
  var replacement=releasing
  replacement.previous=repeat('d',64)
  replacement.rows[0].previous=replacement.previous
  replacement.rows[0].decision=rdReplace
  replacement.rows[0].replacement=newId
  replacement.rows[0].oldClaims= @[foreign]
  replacement.rows[0].phase=arNewReleasing
  confirmInfrastructureReady(releaseLedger,newId,candidate.digest)
  if replacementRowIndex(replacement,newId)!=0 or
      not canCommit(replacement,releaseLedger,true,newId) or
      canCommit(replacement,releaseLedger,true,releaseId) or
      canCommit(replacement,releaseLedger,true,newId+1) or
      canCommit(replacement,releaseLedger,true):return false
  refused=false
  try:discard replacementRowIndex(replacement,releaseId)
  except ValueError:refused=true
  if not refused:return false
  replacement.rows[0].phase=arReleased
  if not canCommit(replacement,releaseLedger,true) or
      canCommit(replacement,releaseLedger,true,newId):return false
  # A pre-mutation abort restores exact original ownership and keeps
  # retained physical generations distinct from the committed digest.
  let previousDigest=repeat('e',64)
  var aborting=ActivationJournal(transaction:journal.transaction,boot:journal.boot,
    previous:previousDigest,target:repeat('f',64),phase:apPrepared,
    rows: @[ActivationRow(reservation:newId,infrastructure:true,infrastructureKind:ikDnsGraph,
      previous:candidate.digest,decision:rdReplace,phase:arPending,oldClaims: @[claim])])
  var abortClaims=initTable[ReservationId,seq[ResourceClaim]]()
  abortClaims[newId]= @[claim]
  let aborted=normalizePreparedAbort(aborting,releaseLedger,abortClaims)
  if aborted.target!=previousDigest or aborted.previous!="" or aborted.phase!=apComplete or
      aborted.rows[0].previous!=candidate.digest or
      not committedInventory(aborted,releaseLedger) or
      encode(decode(encode(aborted)))!=encode(aborted):return false
  abortClaims[newId]= @[foreign]
  refused=false
  try:discard normalizePreparedAbort(aborting,releaseLedger,abortClaims)
  except ValueError:refused=true
  if not refused:return false
  abortClaims[newId]= @[claim]
  aborting.phase=apApplying
  aborting.rows[0].phase=arClosed
  refused=false
  try:discard normalizePreparedAbort(aborting,releaseLedger,abortClaims)
  except ValueError:refused=true
  if not refused:return false
  var unstarted=initial
  unstarted.phase=apBootstrapPlanned
  if encode(decode(encode(unstarted)))!=encode(unstarted):return false
  unstarted.rows[0].newClaims= @[claim]
  refused=false
  try:discard decode(encode(unstarted))
  except ValueError:refused=true
  if not refused:return false
  # A committed graph can journal independent workload preparation,
  # release intent and partial retirement without changing its generation.
  var live=initial
  live.phase=apComplete
  live.rows[0].phase=arReleased
  live.rows[0].newClaims= @[claim]
  live.rows.add(ActivationRow(reservation:2,owner:(uid:1000'u32,identity:"canonical-app"),
    decision:rdCreate,phase:arNewStaging,intents: @[intended]))
  if encode(decode(encode(live)))!=encode(live) or committedInventory(live,ledger):return false
  live.rows[1].newClaims= @[claim]
  for phase in [arNewPrepared,arNewReleasing,arReleased,arNewRetiring]:
    live.rows[1].phase=phase
    if encode(decode(encode(live)))!=encode(live):return false
  live.previous=repeat('b',64)
  live.rows[0].previous=live.previous
  live.rows[1].previous=repeat('d',64)
  live.rows[1].phase=arReleased
  if encode(decode(encode(live)))!=encode(live) or
      liveGeneration(live,live.rows[0])!=live.previous or
      liveGeneration(live,live.rows[1])!=repeat('d',64):return false
  live.rows[1].previous=""
  live.rows[1].phase=arNewReleasing
  live.rows[1].newClaims= @[]
  refused=false
  try:discard decode(encode(live))
  except ValueError:refused=true
  if not refused:return false
  var invalid=initial
  invalid.rows= @[ActivationRow(reservation:1,infrastructure:true,infrastructureKind:ikDnsGraph,
    decision:rdCreate,phase:arNewStaging,intents: @[intended],oldClaims: @[claim])]
  refused=false
  try:discard decode(encode(invalid))
  except ValueError:refused=true
  if not refused:return false
  refused=false
  try:discard claimInventory([claim,claim])
  except ValueError:refused=true
  refused
