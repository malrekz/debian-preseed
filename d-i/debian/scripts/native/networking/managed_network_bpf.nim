## Shared kernel-object and per-owner closed admission lifecycle.
## The broker alone supplies authenticated nondelegated cgroup pins,
## proven independent nftables coverage, and ledger reservations.
## Ordinary outbound clients, exact DNS listeners and distinct private
## proxy/probe/HEV service roles. E/H independent enforcement is mandatory.
import std/[net, posix, sets, strutils, tables]
import managed_network_firewall, managed_network_transport, managed_network_dns
import managed_network_generation
import native_deadlines

{.compile:"managed_network_bpf_loader.c".}
const bpfElf=staticRead("managed_network_cgroup.bpf.o")
const bpfElfLen=bpfElf.len
static:
  doAssert bpfElfLen>=64 and bpfElf[0..6]=="\x7fELF\x02\x01\x01" and
    ord(bpfElf[16])==1 and ord(bpfElf[17])==0 and
    ord(bpfElf[18])==247 and ord(bpfElf[19])==0
const maxKernelHooks* = 16
const descriptorHook = 9
const allKernelHooksMask = 0x3ff'u32
const maxBpfMaps* = 5
const maxSocketRows = 1048576
# Discriminated listener_channels values; keep the kernel owner ABI size.
const
  explicitServiceReplies = 2'u32
  privateProxyRole = 0x10'u8
  privateProbeRole = 0x20'u8
  privateTproxyRole = 0x30'u8
  privateTunnelRole = 0x40'u8
type
  BpfOwnerValue {.bycopy.} = object
    scope:array[8,uint8]
    gate,families,channels,tuneTcp,nodelay,notsentLowat:uint32
    congestion:array[16,char]
    listenerAddress:array[16,uint8]
    listenerPort:array[2,uint8]
    listenerChannels,hostLocal:uint8
    listenerFamily:uint32
    socketLimit,tcpLimit,udpLimit:uint32
    rxBytes,txBytes,rxPackets,txPackets,connectRate:uint32
    relatedErrors:uint32
    listenerAddress6:array[16,uint8]
    listenerExtra6:uint32
  PrivateServiceBpfSpec* = object
    value:BpfOwnerValue
    projection:OutboundProjection
  BpfSocketCap {.bycopy.} = object
    scope:array[8,uint8]
    live:uint64
    limit,tcpLimit,udpLimit,fault:uint32
    rxBytesAt,txBytesAt,rxPacketsAt,txPacketsAt,connectAt:uint64
  BpfOwnerPin* = object
    fd*:cint
    device*,id*:uint64
  BpfOwnerReceiptObj* = object
    pin:BpfOwnerPin
    policy:BpfOwnerValue
    index:BpfTupleIndex
    links:array[maxKernelHooks,cint]
    retiringLinks:array[maxKernelHooks,uint32]
    requested:array[maxKernelHooks,bool]
    insertedAddresses,insertedPorts:int
    ownerInserted,quotaAttempted,quotaPublished,quotaDeleteAttempted,prepared,quarantined:bool
    dnsListener,dnsProbe:bool
    dnsRole:DnsOwnerRole
    dnsProjection:string
    generation:string
    reservationId:uint64
    charge:ResourceBudget
  BpfOwnerReceipt* = ref BpfOwnerReceiptObj
  BpfPoolObj* = object
    handle:pointer
    reservationId:ReservationId
    config:uint32
    capacities:array[maxBpfMaps,int]
    used:array[maxBpfMaps,int]
    nextScope:uint64
    retiringMaps:array[maxBpfMaps,uint32]
    retiringPrograms:array[maxKernelHooks,uint32]
    owners:Table[uint64,BpfOwnerReceipt]
  BpfPool* = ref BpfPoolObj
  BpfObjectKind* = enum boMap,boLink,boProgram
  BpfPoolInventory* = object
    reservation*:ReservationId
    maps*:array[maxBpfMaps,uint32]
    programs*:array[maxKernelHooks,uint32]
  BpfOwnerInventory* = object
    cgroupDevice*,cgroupId*,reservation*:uint64
    generation*:string
    links*:array[maxKernelHooks,uint32]
    gateOpen*:bool
    socketLimit*,tcpSocketLimit*,udpSocketLimit*:uint32
    socketsObserved*,tcpSocketsObserved*,udpSocketsObserved*:uint64
    rxBytesPerSecond*,txBytesPerSecond*,rxPacketsPerSecond*,txPacketsPerSecond*,connectAttemptsPerSecond*:uint32
  HostSocketReceipt* {.importc:"struct mn_host_socket_receipt", header:"\"managed_network_bpf_abi.h\"", bycopy, completeStruct.} = object
    cookie*:uint64
    family*,protocol*,state*,ifindex*:uint32
    localPort* {.importc:"local_port".}:uint16
    remotePort* {.importc:"remote_port".}:uint16
    localAddress* {.importc:"local_address".}:array[16,uint8]
    remoteAddress* {.importc:"remote_address".}:array[16,uint8]
    reserved:uint32
  WorkloadSocketCeilings* = object
    total*,tcp*,udp*:uint32

static:
  doAssert sizeof(BpfOwnerValue)==128
  doAssert sizeof(BpfSocketCap)==72
  doAssert sizeof(HostSocketReceipt)==64
{.push cdecl.}
proc rateSelfTestRaw():cint {.importc:"mn_bpf_rate_selftest".}
proc objectSelfTestRaw(data:pointer; size:csize_t):cint {.importc:"mn_bpf_object_selftest".}
proc loadRaw(data:pointer; size:csize_t; owners,addresses,ports,socketCaps,socketIds,config:uint32):pointer {.importc:"mn_bpf_load".}
proc closeRaw(pool:pointer) {.importc:"mn_bpf_close".}
proc cgroupRaw(fd:cint; device,id:uint64; empty:cint):cint {.importc:"mn_bpf_cgroup".}
proc putRaw(pool:pointer; map:cuint; key,value:pointer; replace:cint):cint {.importc:"mn_bpf_put".}
proc getOwnerRaw(pool:pointer; id:uint64; value:ptr BpfOwnerValue):cint {.importc:"mn_bpf_get_owner".}
proc getQuotaRaw(pool:pointer; id:uint64; value:ptr BpfSocketCap):cint {.importc:"mn_bpf_get_quota".}
proc quotaAbsentRaw(pool:pointer; id:uint64):cint {.importc:"mn_bpf_quota_absent".}
proc socketScopeStateRaw(pool:pointer; id:uint64; scope:ptr uint8; deadline:int64):cint {.importc:"mn_bpf_socket_scope_state".}
proc socketScopeSelfTestRaw():cint {.importc:"mn_bpf_socket_scope_selftest".}
proc privateUdpCookieRaw(pool:pointer; id:uint64; scope:ptr uint8; cookie:uint64; family:uint32):cint
  {.importc:"mn_bpf_private_udp_cookie".}
proc privateTcpCookieRaw(pool:pointer; id:uint64; scope:ptr uint8; cookie:uint64; family:uint32):cint
  {.importc:"mn_bpf_private_tcp_cookie".}
proc setLiveRelayRaw(pool:pointer; id:uint64; scope:ptr uint8; cookie:uint64;
                     localPort,remotePort:uint16; token:uint32; enable:cint):cint
  {.importc:"mn_bpf_set_live_relay".}
proc hostSampleSelfTestRaw():cint {.importc:"mn_bpf_host_sample_selftest".}
proc hostSocketSampleRaw(pool:pointer; id:uint64; scope:ptr uint8; uid:uint32;
                         rows:ptr HostSocketReceipt; capacity:uint32; deadline:int64):cint
  {.importc:"mn_bpf_host_socket_sample".}
proc verifyScopeRaw(pool:pointer; scope:ptr uint8; addresses:pointer; nAddresses:csize_t;
                    ports:pointer; nPorts:csize_t):cint {.importc:"mn_bpf_verify_scope".}
proc deleteRaw(pool:pointer; map:cuint; key:pointer):cint {.importc:"mn_bpf_delete".}
proc ownerAbsentRaw(pool:pointer; id:uint64):cint {.importc:"mn_bpf_owner_absent".}
proc dupPinRaw(fd:cint):cint {.importc:"mn_bpf_dup_pin".}
proc hookCountRaw():cint {.importc:"mn_bpf_hook_count".}
proc hookConfigRaw(hook:cuint):cint {.importc:"mn_bpf_hook_config".}
proc attachRaw(pool:pointer; hook:cuint; fd:cint; device,id:uint64):cint {.importc:"mn_bpf_attach".}
proc verifyRaw(pool:pointer; hook:cuint; link,fd:cint; device,id:uint64):cint {.importc:"mn_bpf_verify_link".}
proc absentRaw(pool:pointer; hook:cuint; fd:cint; device,id:uint64):cint {.importc:"mn_bpf_link_absent".}
proc mapIdsRaw(pool:pointer; ids:ptr uint32):cint {.importc:"mn_bpf_map_ids".}
proc programIdsRaw(pool:pointer; ids:ptr uint32):cint {.importc:"mn_bpf_program_ids".}
proc poolCandidatesAbsentRaw(deadline:int64):cint {.importc:"mn_bpf_pool_candidates_absent".}
proc poolNameSelfTestRaw():cint {.importc:"mn_bpf_pool_name_selftest".}
proc linkIdRaw(pool:pointer; hook:cuint; link,fd:cint; device,id:uint64; output:ptr uint32):cint
  {.importc:"mn_bpf_link_id".}

proc retireLinkRaw(pool:pointer; hook:cuint; link,fd:cint; device,id:uint64;
                   recorded:ptr uint32):cint {.importc:"mn_bpf_retire_link".}
proc recoveryAbsentRaw(kind:cuint; id:uint32):cint {.importc:"mn_bpf_recovery_absent".}
proc objectPresenceRaw(kind:cuint; id:uint32):cint {.importc:"mn_bpf_object_presence".}
proc recoveryGateRaw(cg:cint; device,id:uint64; hook,linkId,programId:cuint;
                     maps:ptr uint32; retire:cint; deadline:int64):cint {.importc:"mn_bpf_recovery_gate".}
{.pop.}

proc `=copy`*(dest: var BpfOwnerReceiptObj; src: BpfOwnerReceiptObj)
  {.error: "BPF owner receipts are non-copyable".}
proc `=destroy`*(o: BpfOwnerReceiptObj) {.raises: [].} =
  # Close local FDs ONLY for aborted half-constructed receipts; NEVER detach live or quarantined kernel BPF links!
  if not o.prepared and not o.quarantined and not o.ownerInserted:
    for fd in o.links:
      if fd >= 3:
        discard posix.close(fd)
    if o.pin.fd >= 3:
      discard posix.close(o.pin.fd)
  `=destroy`((unsafeAddr o.index)[])
  `=destroy`(o.dnsProjection)
  `=destroy`(o.generation)

proc `=copy`*(dest: var BpfPoolObj; src: BpfPoolObj)
  {.error: "BPF pools are non-copyable".}
proc `=destroy`*(p: BpfPoolObj) {.raises: [].} =
  # NEVER close a BPF pool behind active kernel owners.
  if p.handle != nil and p.owners.len == 0:
    closeRaw(p.handle)
  `=destroy`((unsafeAddr p.owners)[])

proc revokeRecoveredBpfGate*(pin:BpfOwnerPin; hook:int; linkId,programId:uint64;
                             maps:array[maxBpfMaps,uint32]; deadline:int64):cint =
  ## A missing or unresolved receipt is never an ID lookup authority.
  if hook notin 0..<maxKernelHooks or linkId notin 1'u64..uint64(high(uint32)) or
      programId notin 1'u64..uint64(high(uint32)) or remainingMillis(deadline)<=0:return -1
  recoveryGateRaw(pin.fd,pin.device,pin.id,cuint(hook),cuint(linkId),cuint(programId),
    unsafeAddr maps[0],0.cint,deadline)

proc retireRecoveredBpfLink*(pin:BpfOwnerPin; hook:int; linkId,programId:uint64;
                             maps:array[maxBpfMaps,uint32]; deadline:int64):bool =
  ## Only the recovery coordinator may authorize this after independent
  ## fences, empty leaves and current durable recovery phase. The native
  ## adapter repeats socket accounting and exact attached-link checks.
  if hook notin 0..<maxKernelHooks or linkId notin 1'u64..uint64(high(uint32)) or
      programId notin 1'u64..uint64(high(uint32)) or remainingMillis(deadline)<=0:return false
  recoveryGateRaw(pin.fd,pin.device,pin.id,cuint(hook),cuint(linkId),cuint(programId),
    unsafeAddr maps[0],1.cint,deadline) in 1.cint..2.cint

proc recoveryBpfObjectAbsent*(kind:BpfObjectKind; id:uint64):bool =
  ## Exact typed ID readback; the caller must separately authenticate boot,
  ## generation, cgroups and the complete host firewall inventory.
  id in 1'u64..uint64(high(uint32)) and
    recoveryAbsentRaw(cuint(ord(kind)),uint32(id))==0

proc poolCandidatesAbsent*(deadline:int64):bool =
  ## Read-only collision inventory for the load/receipt crash window.
  ## Object names can block a new pool but never authorize mutation.
  poolCandidatesAbsentRaw(deadline)==0

proc awaitRetiredBpfObject(kind:BpfObjectKind; id:uint32; deadline:int64):bool =
  ## The final kernel program/map references may be dropped after an
  ## RCU grace period. A positive exact-ID readback is not absence.
  ## Retry only in a bounded teardown transaction, not in the live
  ## packet path or a background monitor. Never retry a permission or
  ## query error, and never detach or mutate a discovered object.
  if id==0:return false
  var delay=1'i64
  while remainingMillis(deadline)>0:
    case objectPresenceRaw(cuint(ord(kind)),id)
    of 0:return true
    of 1:
      let left=remainingMillis(deadline)
      if left<=0:return false
      let rc=posix.poll(nil,Tnfds(0),cint(min(delay,left)))
      if rc<0 and errno!=EINTR:return false
      delay=min(delay*2,50'i64)
    else:return false
  false

proc bpfMask(config:CgroupBpf):uint32 =
  for hook in BpfHook:
    if requested(config,hook):result=result or (1'u32 shl ord(hook))
  # Structural FD admission is mandatory whenever the shared owner is enabled.
  # It is deliberately not another administrator-configurable policy hook.
  if config.enabled:result=result or (1'u32 shl descriptorHook)

proc configuredBpfHooks*(config:CgroupBpf):array[maxKernelHooks,bool] =
  let mask=bpfMask(config)
  check(hookCountRaw()==maxKernelHooks,"firewall.bpf","native hook ABI changed")
  for i in 0..<maxKernelHooks:
    let bit=hookConfigRaw(cuint(i))
    check(bit in 0..descriptorHook,"firewall.bpf","unknown kernel hook")
    result[i]=(mask and (1'u32 shl bit))!=0

proc bpfElfBytes():cstring {.noinline.} =
  ## Keep a single runtime reference so the embedded BPF object is emitted once in .rodata.
  bpfElf.cstring

proc embeddedBpfSelfTest*():bool =
  ## No kernel mutation. Check the build artifact ABI and native hook map.
  let elf=bpfElfBytes()
  if bpfElfLen<64 or elf==nil or
      ord(elf[0])!=0x7f or ord(elf[1])!=0x45 or ord(elf[2])!=0x4c or ord(elf[3])!=0x46 or
      ord(elf[4])!=2 or ord(elf[5])!=1 or ord(elf[6])!=1 or
      ord(elf[16])!=1 or ord(elf[17])!=0 or
      ord(elf[18])!=247 or ord(elf[19])!=0 or
      objectSelfTestRaw(cast[pointer](elf),csize_t(bpfElfLen))!=1 or
      hookCountRaw()!=maxKernelHooks or rateSelfTestRaw()!=1 or socketScopeSelfTestRaw()!=1 or hostSampleSelfTestRaw()!=1 or poolNameSelfTestRaw()!=1:return false
  var counts:array[BpfHook,int]
  var descriptorCount=0
  for i in 0..<maxKernelHooks:
    let n=hookConfigRaw(cuint(i))
    if n==descriptorHook:
      inc descriptorCount
      continue
    if n notin cint(ord(low(BpfHook)))..cint(ord(high(BpfHook))):return false
    inc counts[BpfHook(n)]
  descriptorCount==1 and counts[bhBind]==4 and counts[bhConnect]==2 and
    counts[bhSendmsg]==2 and counts[bhRecvmsg]==2 and
    counts[bhCreate]==1 and counts[bhRelease]==1 and
    counts[bhSetsockopt]==1 and counts[bhIngress]==1 and counts[bhEgress]==1

proc sharedBpfCapacities*(limit:ResourceBudget; minimum:array[3,int];
                          hooks:int):array[maxBpfMaps,int] =
  ## The two LPM indexes, owner table, quota rows and socket identities
  ## share one physically reserved pool. Each metered lease reserves its
  ## entire cookie ceiling before admission, not merely current occupancy.
  check(hooks in 1..maxKernelHooks and minimum[0] in 1..65536 and
    minimum[1] in 0..1048576 and minimum[2] in 0..1048576,
    "firewall.bpf","invalid bootstrap map dimensions")
  let entries=min(limit[capBpfMapEntries],3276800'i64)
  let floorAddresses=int64(max(1,minimum[1]))
  let floorPorts=int64(max(1,minimum[2]))
  let ownerLimit=min(65536'i64,min(limit[capBpfLinks] div int64(hooks),
    min(65536'i64,limit[capLeases])+min(65536'i64,limit[capProcesses])))
  check(limit[capLeases]>0 and ownerLimit>int64(minimum[0]) and
    entries>2*int64(minimum[0])+floorAddresses+floorPorts+1,
    "firewall.bpf","no shared workload map/link capacity")
  let owners=min(ownerLimit,(entries-floorAddresses-floorPorts-1) div 2)
  let spare=entries-2*owners-floorAddresses-floorPorts
  # A proxy association owns multiple physical service sockets. The
  # shared cookie pool is bounded by the physical descriptor and map
  # budgets, not by the smaller logical session/conntrack counters.
  let socketIds=min(int64(maxSocketRows),min(max(1'i64,limit[capReservedFds]),
    max(1'i64,spare div 3)))
  let tupleSpare=spare-socketIds
  let addressSpare=min(1048576'i64-floorAddresses,(tupleSpare+1) div 2)
  let portSpare=min(1048576'i64-floorPorts,tupleSpare-addressSpare)
  let remaining=tupleSpare-addressSpare-portSpare
  result=[int(owners),
    int(floorAddresses+addressSpare+min(remaining,1048576'i64-floorAddresses-addressSpare)),
    int(floorPorts+portSpare),int(owners),int(socketIds)]
  check(result[0]>minimum[0] and result[1]>=minimum[1] and result[2]>=minimum[2] and
    result[3]==result[0] and result[4]>0,
    "firewall.bpf","invalid derived shared capacity")
  var total=0'i64
  for amount in result:total+=int64(amount)
  check(total<=entries,"firewall.bpf","shared capacity exceeds reservation")

proc sharedBpfCapacitySelfTest*():bool =
  var limits:ResourceBudget
  limits[capLeases]=128
  limits[capProcesses]=96
  limits[capBpfLinks]=8192
  limits[capBpfMapEntries]=524288
  limits[capFlows]=65536
  limits[capSessions]=65536
  limits[capReservedFds]=65536
  let dimensions=sharedBpfCapacities(limits,[6,100,200],maxKernelHooks)
  var total=0
  for n in dimensions:total+=n
  if dimensions[0]!=224 or dimensions[1]<100 or dimensions[2]<200 or
      dimensions[3]!=224 or dimensions[4]!=65536 or total!=524288:return false
  limits[capSessions]=64
  limits[capFlows]=128
  if sharedBpfCapacities(limits,[6,100,200],maxKernelHooks)[4]!=65536:return false
  limits[capBpfMapEntries]=306
  var refused=false
  try:discard sharedBpfCapacities(limits,[6,100,200],maxKernelHooks)
  except ValueError:refused=true
  if not refused:return false
  limits[capBpfMapEntries]=10000000
  let bounded=sharedBpfCapacities(limits,[6,0,0],maxKernelHooks)
  bounded==[224,1048576,1048576,224,65536]

proc createBpfPool*(ledger:var ResourceLedger; candidate:CandidateGeneration;
                    reservationId:ReservationId; capacities:array[maxBpfMaps,int]):BpfPool =
  let reservation=infrastructureBudget(ledger,reservationId,ikBpfPool,candidate.digest)
  let mask=bpfMask(candidate.firewall.bpf)
  check(mask!=0 and capacities[0] in 1..65536 and capacities[1] in 1..1048576 and
    capacities[2] in 1..1048576 and capacities[3] in 1..capacities[0] and
    capacities[4] in 1..maxSocketRows,"firewall.bpf","invalid shared object capacities")
  var total=0'i64
  for n in capacities:total+=int64(n)
  # A raw key/value lower bound, not a measured kernel allocation.
  # The broker's independently enforced memory.max also bounds actual
  # charged kernel memory including allocator overhead.
  let rawMapBytes=int64(capacities[0])*int64(8+sizeof(BpfOwnerValue))+
    int64(capacities[1])*(32+4)+int64(capacities[2])*(20+1)+
    int64(capacities[3])*int64(8+sizeof(BpfSocketCap))+int64(capacities[4])*(8+32)
  check(total==reservation[capBpfMapEntries] and
    reservation[capBpfMemory]>=rawMapBytes and reservation[capBpfMemory]<=reservation[capMemory],
    "firewall.bpf","shared map capacity not reserved")
  check(embeddedBpfSelfTest(),"firewall.bpf","embedded object ABI")
  claimBpfPoolPreparation(ledger,reservationId,candidate.digest)
  let handle=loadRaw(cast[pointer](bpfElfBytes()),csize_t(bpfElfLen),
    uint32(capacities[0]),uint32(capacities[1]),uint32(capacities[2]),
    uint32(capacities[3]),uint32(capacities[4]),mask)
  check(handle!=nil,"firewall.bpf","kernel program/map load rejected")
  BpfPool(handle:handle,reservationId:reservationId,config:mask,capacities:capacities)

proc bpfPoolReservation*(pool:BpfPool):ReservationId =
  check(pool!=nil and pool.handle!=nil and pool.reservationId!=0,
    "firewall.bpf","unavailable native pool")
  pool.reservationId

proc verifyIndex(pool:BpfPool; index:BpfTupleIndex):bool =
  result = false
  let addresses=if index.addresses.len==0:nil else:cast[pointer](unsafeAddr index.addresses[0])
  let ports=if index.ports.len==0:nil else:cast[pointer](unsafeAddr index.ports[0])
  result = verifyScopeRaw(pool.handle,unsafeAddr index.scope[0],addresses,csize_t(index.addresses.len),
    ports,csize_t(index.ports.len))==0

proc tcpCount(q:BpfSocketCap):uint64 = q.live and 0xffffffff'u64
proc udpCount(q:BpfSocketCap):uint64 = q.live shr 32
const hostUdpListeners=4'u32
const hostTcpListeners=8'u32
const routedListeners=16'u32
const generalIcmpFlag=32'u32
const privateMappedV4Loopback=64'u32
const maxLiveRelayToken* = 0x3fffffff'u32
const anyListenerFlags=hostUdpListeners or hostTcpListeners or routedListeners
const listenerBindReceipts=6'u32
const tcpListenerBindReceipts=24'u32

proc validQuota(policy:BpfOwnerValue; actual:BpfSocketCap):bool =
  var allowedFlags=0'u32
  if policy.hostLocal==1 or (policy.relatedErrors and routedListeners)!=0:
    if (policy.relatedErrors and hostUdpListeners)!=0:
      allowedFlags = allowedFlags or listenerBindReceipts
    if (policy.relatedErrors and hostTcpListeners)!=0:
      allowedFlags = allowedFlags or tcpListenerBindReceipts
  actual.scope==policy.scope and actual.limit==policy.socketLimit and
    actual.tcpLimit==policy.tcpLimit and actual.udpLimit==policy.udpLimit and
    actual.tcpCount<=uint64(actual.tcpLimit) and actual.udpCount<=uint64(actual.udpLimit) and
    actual.tcpCount+actual.udpCount<=uint64(actual.limit) and
    (actual.fault and not allowedFlags)==0

proc meteredQuota(value:BpfOwnerValue):bool =
  value.socketLimit>0 or value.connectRate>0

proc quotaReadback(pool:BpfPool; owner:BpfOwnerReceipt; actual:var BpfSocketCap):bool =
  if not meteredQuota(owner.policy):
    return quotaAbsentRaw(pool.handle,owner.pin.id)==0
  owner.quotaAttempted and getQuotaRaw(pool.handle,owner.pin.id,addr actual)==0 and
    validQuota(owner.policy,actual)

proc verifyOwner(pool:BpfPool; owner:BpfOwnerReceipt; gate:uint32):bool =
  result = false
  if pool==nil or owner==nil or pool.handle==nil or not owner.ownerInserted or
      not pool.owners.hasKey(owner.pin.id) or pool.owners[owner.pin.id]!=owner or
      cgroupRaw(owner.pin.fd,owner.pin.device,owner.pin.id,0)!=0:return false
  var actual:BpfOwnerValue
  if getOwnerRaw(pool.handle,owner.pin.id,addr actual)!=0 or
      actual!=owner.policy or actual.gate!=gate:return false
  var quota:BpfSocketCap
  if not quotaReadback(pool,owner,quota):return false
  for i in 0..<maxKernelHooks:
    if owner.requested[i] and verifyRaw(pool.handle,cuint(i),owner.links[i],
        owner.pin.fd,owner.pin.device,owner.pin.id)!=0:return false
  result = true

proc verifyClosedOwner*(pool:BpfPool; owner:BpfOwnerReceipt):bool =
  result = false
  result = verifyOwner(pool,owner,0) and verifyIndex(pool,owner.index)

proc verifyOpenOwner*(pool:BpfPool; owner:BpfOwnerReceipt):bool =
  result = false
  result = owner!=nil and owner.prepared and not owner.quarantined and
    verifyOwner(pool,owner,1) and verifyIndex(pool,owner.index)

proc poolInventory*(pool:BpfPool):BpfPoolInventory =
  check(pool!=nil and pool.handle!=nil and mapIdsRaw(pool.handle,addr result.maps[0])==0 and
    programIdsRaw(pool.handle,addr result.programs[0])==0,
    "firewall.bpf","shared map/program identity readback failed")
  for i,id in result.programs:
    let bit=hookConfigRaw(cuint(i))
    check(bit in 0..descriptorHook and
      (((pool.config and (1'u32 shl bit))!=0)==(id!=0)),
      "firewall.bpf","incomplete loaded program identity")
  result.reservation=bpfPoolReservation(pool)

proc ownerInventory*(pool:BpfPool; owner:BpfOwnerReceipt):BpfOwnerInventory =
  result = default(BpfOwnerInventory)
  check(owner!=nil and owner.prepared and not owner.quarantined and
    owner.policy.gate in 0'u32..1'u32 and verifyOwner(pool,owner,owner.policy.gate) and
    verifyIndex(pool,owner.index),
    "firewall.bpf","owner identity readback failed")
  result.cgroupDevice=owner.pin.device
  result.cgroupId=owner.pin.id
  result.generation=owner.generation
  result.reservation=owner.reservationId
  result.gateOpen=owner.policy.gate==1
  var quota:BpfSocketCap
  check(quotaReadback(pool,owner,quota),"firewall.bpf","socket quota identity changed")
  result.socketLimit=owner.policy.socketLimit
  result.tcpSocketLimit=owner.policy.tcpLimit
  result.udpSocketLimit=owner.policy.udpLimit
  result.tcpSocketsObserved=quota.tcpCount
  result.udpSocketsObserved=quota.udpCount
  result.socketsObserved=result.tcpSocketsObserved+result.udpSocketsObserved
  result.rxBytesPerSecond=owner.policy.rxBytes
  result.txBytesPerSecond=owner.policy.txBytes
  result.rxPacketsPerSecond=owner.policy.rxPackets
  result.txPacketsPerSecond=owner.policy.txPackets
  result.connectAttemptsPerSecond=owner.policy.connectRate
  for i in 0..<maxKernelHooks:
    if owner.requested[i]:
      check(linkIdRaw(pool.handle,cuint(i),owner.links[i],owner.pin.fd,
        owner.pin.device,owner.pin.id,addr result.links[i])==0,
        "firewall.bpf","owned kernel link identity unavailable")
  check(verifyOwner(pool,owner,owner.policy.gate),"firewall.bpf","owner changed during readback")

proc workloadResourcesMatch*(actual:BpfOwnerInventory; charge:ResourceBudget):bool =
  ## Compare verified kernel receipts with the exact ledger role, not
  ## with the class ceiling or another backend's share of the lease.
  result = false
  var links:int64
  for link in actual.links:
    if link!=0:inc links
  result = int64(actual.socketLimit)==charge[capSessions] and
    int64(actual.tcpSocketLimit)==charge[capTcpSessions] and
    int64(actual.udpSocketLimit)==charge[capUdpAssociations] and
    actual.tcpSocketsObserved<=uint64(actual.tcpSocketLimit) and
    actual.udpSocketsObserved<=uint64(actual.udpSocketLimit) and
    actual.socketsObserved==actual.tcpSocketsObserved+actual.udpSocketsObserved and
    actual.socketsObserved<=uint64(actual.socketLimit) and
    int64(actual.rxBytesPerSecond)==charge[capRxBytes] and
    int64(actual.txBytesPerSecond)==charge[capTxBytes] and
    int64(actual.rxPacketsPerSecond)==charge[capRxPackets] and
    int64(actual.txPacketsPerSecond)==charge[capTxPackets] and
    int64(actual.connectAttemptsPerSecond)==charge[capNewSessions] and
    links==charge[capBpfLinks]

proc sampleHostSockets*(pool:BpfPool; owner:BpfOwnerReceipt; uid:uint32;
                         deadline:int64):seq[HostSocketReceipt] =
  ## Diagnostic snapshot only. Unbound and already released sockets may
  ## be absent from INET_DIAG. A partial/uncertain scan throws; never
  ## authorize conntrack deletion or release a reservation from it.
  check(owner!=nil and owner.policy.hostLocal==1 and owner.policy.socketLimit>0 and
    owner.prepared and not owner.quarantined and uid!=0 and
    verifyOwner(pool,owner,owner.policy.gate),
    "firewall.bpf","host socket sample owner unavailable")
  let capacity=min(owner.policy.socketLimit,65536'u32)
  result=newSeq[HostSocketReceipt](int(capacity))
  let observed=hostSocketSampleRaw(pool.handle,owner.pin.id,unsafeAddr owner.policy.scope[0],
    uid,addr result[0],capacity,deadline)
  check(observed>=0 and uint32(observed)<=capacity and
    verifyOwner(pool,owner,owner.policy.gate),"firewall.bpf","host socket sample changed")
  result.setLen(int(observed))

proc outboundValue(projection:OutboundProjection; ipv4,ipv6:bool):BpfOwnerValue =
  check(projection.isCompiled and (ipv4 or ipv6),"firewall.bpf","uncompiled or unavailable address family")
  if ipv4:result.families=result.families or 1
  if ipv6:result.families=result.families or 2
  for cell in projection.cells:
    if cell.protocol==fpTcp:result.channels=result.channels or 1
    elif cell.protocol==fpUdp:result.channels=result.channels or 2

proc dnsListenerValue(dns:DnsCatalog; role:DnsOwnerRole;
                      projection:OutboundProjection; ipv4,ipv6:bool):BpfOwnerValue =
  check(role!=dorHost,"firewall.bpf","DNS listener requires dedicated service owner")
  result=outboundValue(projection,ipv4,ipv6)
  let endpoint=dnsListenerEndpoint(dns,role)
  let ip=parseIpAddress(endpoint.address)
  let v4=ip.family==IpAddressFamily.IPv4
  check(dnsPrivateLoopback(ip) and (if v4:ipv4 else:ipv6) and
    endpoint.port in 1024..65535,"firewall.bpf","invalid or unavailable infrastructure listener")
  if v4:
    result.listenerFamily=2
    for i in 0..<4:result.listenerAddress[i]=ip.address_v4[i]
  else:
    result.listenerFamily=10
    result.listenerAddress=ip.address_v6
  result.listenerPort=[uint8(endpoint.port shr 8),uint8(endpoint.port and 255)]
  result.listenerChannels=3
  result.channels=result.channels or 3
  let listeners=dnsListenerEndpoints(dns,role)
  if listeners.len==2:
    check(ipv6,"firewall.bpf","native IPv6 frontend family unavailable")
    result.listenerExtra6=1
    result.listenerAddress6=parseIpAddress(listeners[1].address).address_v6

proc privateServiceChannelBits(channels:set[ChannelKind]):uint8 =
  check(channels!={} and channels<={channelTcp,channelUdp},
    "firewall.bpf","invalid private service channels")
  if channelTcp in channels:result=result or 1
  if channelUdp in channels:result=result or 2

proc privateControlProjection(firewall:FirewallCatalog; port:int;
                              channels:set[ChannelKind]):OutboundProjection =
  check(port in 1..65535 and proxyClientEndpointAllowed(firewall,epSocks5Control,port,true),
    "firewall.bpf","private SOCKS control policy denied")
  result.compiled=true
  let loopback=Cidr(address:parseIpAddress("127.0.0.1"),bits:32)
  result.cells.add(TupleCell(remote:loopback,protocol:fpTcp,endpoint:epSocks5Control,
    ports: @[PortInterval(first:port,last:port)]))
  if channelUdp in channels:
    check(proxyClientEndpointAllowed(firewall,epAssociatedRelay,1,true),
      "firewall.bpf","private associated relay policy denied")
    # The endpoint class is permission to acquire an authenticated
    # association, never a static port range. Startup probes use their
    # exact cookie/tuple owner grant; live HEV engines pair 1-to-1 by
    # atomic CAS against the broker-pinned proxy owner's pending relay.

proc privateTcpClientRole(role:uint8):bool =
  role in [privateProbeRole,privateTunnelRole]

proc privateSocketLimits(role,lanes:uint8; nofile:uint32):tuple[total,tcp,udp:uint32] =
  result.tcp=if privateTcpClientRole(role):nofile else:0'u32
  result.udp=if (lanes and 2'u8)!=0:nofile else:0'u32
  result.total=max(result.tcp,result.udp)

proc validPrivateServiceValue(value:BpfOwnerValue):bool =
  let role=value.listenerChannels and 0xf0'u8
  let lanes=value.listenerChannels and 3'u8
  let limits=privateSocketLimits(role,lanes,value.socketLimit)
  let allowedRelated=if role in [privateProxyRole,privateTproxyRole,privateTunnelRole]:
      privateMappedV4Loopback else: 0'u32
  if role notin [privateProxyRole,privateProbeRole,privateTproxyRole,privateTunnelRole] or
      lanes==0 or (value.listenerChannels and 0x0c'u8)!=0 or
      (value.families != 1'u32 and value.families != 3'u32) or value.channels!=(1'u32 or uint32(lanes and 2'u8)) or
      value.listenerPort==default(array[2,uint8]) or value.tuneTcp!=0 or
      value.congestion!=default(array[16,char]) or value.hostLocal!=0 or
      (value.relatedErrors and not allowedRelated)!=0 or
      value.socketLimit>65536 or value.socketLimit!=limits.total or
      value.tcpLimit!=limits.tcp or value.udpLimit!=limits.udp or
      (privateTcpClientRole(role) or (lanes and 2'u8)!=0)!=(value.socketLimit>0) or
      value.listenerExtra6>1 or value.rxBytes==0 or
      value.txBytes==0 or value.rxPackets==0 or value.txPackets==0 or value.connectRate==0:return false
  if role==privateTproxyRole:
    return value.nodelay!=0 and value.notsentLowat in 1'u32..65535'u32 and
      (value.listenerFamily == 0'u32 or value.listenerFamily == 2'u32) and
      (value.listenerFamily!=0 or value.listenerExtra6==1) and
      (value.listenerFamily==0)==(value.listenerAddress==default(array[16,uint8])) and
      value.listenerAddress[4..15]==default(array[12,uint8]) and
      (value.listenerExtra6==0)==(value.listenerAddress6==default(array[16,uint8])) and
      (value.listenerExtra6==0 or value.families==3)
  let first=uint16(value.nodelay and 0xffff'u32)
  let second=uint16(value.nodelay shr 16)
  let plannedProbePorts=if (lanes and 2'u8)!=0:
      first>=1024'u16 and (second==0 or (second>=1024'u16 and second!=first))
    else:value.nodelay==0
  value.listenerFamily==0 and value.listenerExtra6==0 and
    value.listenerAddress==default(array[16,uint8]) and
    value.listenerAddress6==default(array[16,uint8]) and value.notsentLowat==0 and
    (case role
     of privateTunnelRole:value.nodelay!=0
     of privateProbeRole:value.families==1 and plannedProbePorts
     else:value.nodelay==0)

proc privateServiceBpfSpec(role:uint8; channels:set[ChannelKind]; projection:OutboundProjection;
                           ingress:DispatchIngress; controlPort,listenerPort:int;
                           egressMark:uint32; rates:ResourceBudget; nofile:int;
                           startupPorts=default(array[2,uint16]);
                           mappedV4Loopback=false):PrivateServiceBpfSpec =
  let lanes=privateServiceChannelBits(channels)
  let port=if role==privateTproxyRole:listenerPort else:controlPort
  check(projection.isCompiled and port in 1..65535 and controlPort in 1..65535 and
    nofile in 8..65536 and (ingress.ipv4Ready or ingress.ipv6Ready),
    "firewall.bpf","private service scope unavailable")
  result.projection=cloneOutboundProjection(projection)
  # The local SOCKS plane remains IPv4 loopback even for IPv6-only egress.
  result.value=outboundValue(projection,true,role!=privateProbeRole and ingress.ipv6Ready)
  let allowMappedRole=role in [privateProxyRole,privateTproxyRole,privateTunnelRole]
  if allowMappedRole and mappedV4Loopback:
    result.value.relatedErrors=privateMappedV4Loopback
  else:
    check(not mappedV4Loopback,"firewall.bpf","mapped v4 loopback restricted to private proxy and HEV engine roles")
  for kind in workloadRateCaps:
    check(rates[kind] in 1'i64..int64(high(uint32)),"firewall.bpf","invalid private role rate")
  result.value.rxBytes=uint32(rates[capRxBytes])
  result.value.txBytes=uint32(rates[capTxBytes])
  result.value.rxPackets=uint32(rates[capRxPackets])
  result.value.txPackets=uint32(rates[capTxPackets])
  result.value.connectRate=uint32(rates[capNewSessions])
  result.value.channels=1'u32 or uint32(lanes and 2'u8)
  result.value.listenerChannels=role or lanes
  # Client-only TCP roles share the same physical capacity as UDP.
  # Each cookie consumes one reserved map row, never another FD/session.
  let limits=privateSocketLimits(role,lanes,uint32(nofile))
  result.value.socketLimit=limits.total
  result.value.tcpLimit=limits.tcp
  result.value.udpLimit=limits.udp
  result.value.listenerPort=[uint8(port shr 8),uint8(port and 255)]
  if role in [privateTproxyRole,privateTunnelRole]:result.value.nodelay=egressMark
  if role==privateProbeRole:
    result.value.nodelay=uint32(startupPorts[0]) or (uint32(startupPorts[1]) shl 16)
  else:check(startupPorts==default(array[2,uint16]),"firewall.bpf","foreign probe port plan")
  if role==privateTproxyRole:
    check(listenerPort in 1024..65535 and listenerPort!=controlPort,
      "firewall.bpf","unqualified transparent listener port")
    result.value.notsentLowat=uint32(controlPort)
    if ingress.ipv4Ready:
      check(ingress.ipv4.family==IpAddressFamily.IPv4 and
        ingress.ipv4.address_v4!=default(array[4,uint8]),"firewall.bpf","invalid A IPv4 source")
      result.value.listenerFamily=2
      for i,x in ingress.ipv4.address_v4:result.value.listenerAddress[i]=x
    if ingress.ipv6Ready:
      check(ingress.ipv6.family==IpAddressFamily.IPv6 and
        ingress.ipv6.address_v6!=default(array[16,uint8]),"firewall.bpf","invalid A IPv6 source")
      result.value.listenerExtra6=1
      result.value.listenerAddress6=ingress.ipv6.address_v6
  check(validPrivateServiceValue(result.value),"firewall.bpf","invalid private service value")

proc privateServiceBpfSpecs*(firewall:FirewallCatalog; acl:ProxyAcl; plane:DataPlanePlan;
                             ingress:DispatchIngress; controlPort:int;
                             egressMark:uint32; budget:ResourceBudget;
                             nofiles:openArray[int];
                             mappedV4Loopback=false):seq[PrivateServiceBpfSpec] =
  ## One spec per journaled service leaf, in the same proxy/probe/engine
  ## order. The server alone can use the canonical external destination
  ## ACL. A TPROXY engine additionally needs that channel's original
  ## destination tuples for its transparent return path, not connect.
  check(plane.privateProxy and plane.processes.len in 1..2046 and egressMark!=0 and
    nofiles.len==plane.processes.len+2,"firewall.bpf","invalid private service graph")
  var channels:set[ChannelKind]
  for child in plane.processes:
    discard privateServiceChannelBits(child.channels)
    channels=channels+child.channels
  # One conservative additive partition across every retained role,
  # including the readiness probe. Unused remainder is not a grant.
  var rates:ResourceBudget
  for kind in workloadRateCaps:
    rates[kind]=budget[kind] div int64(plane.processes.len+2)
    check(rates[kind] in 1'i64..int64(high(uint32)),"firewall.bpf","insufficient private role rates")
  let egress=proxyEgressProjection(acl)
  let control=privateControlProjection(firewall,controlPort,channels)
  result.add(privateServiceBpfSpec(privateProxyRole,channels,egress,ingress,controlPort,0,0,rates,nofiles[0],
    mappedV4Loopback=mappedV4Loopback))
  result.add(privateServiceBpfSpec(privateProbeRole,channels,control,ingress,controlPort,0,0,rates,nofiles[1],
    startupAssociationPorts(acl)))
  for i,child in plane.processes:
    var projection=privateControlProjection(firewall,controlPort,child.channels)
    case child.backend.driver
    of dkTproxy:
      for cell in egress.cells:
        if (cell.protocol==fpTcp and channelTcp in child.channels) or
            (cell.protocol==fpUdp and channelUdp in child.channels):
          projection.cells.add(cell)
      result.add(privateServiceBpfSpec(privateTproxyRole,child.channels,projection,
        ingress,controlPort,child.listenerPort,egressMark,rates,nofiles[i+2],
        mappedV4Loopback=(not ingress.ipv6Ready)))
    of dkTunnel:
      check(child.listenerPort==0,"firewall.bpf","packet engine cannot own a transparent listener")
      result.add(privateServiceBpfSpec(privateTunnelRole,child.channels,projection,
        ingress,controlPort,0,egressMark,rates,nofiles[i+2],
        mappedV4Loopback=(not ingress.ipv6Ready)))
    else:reject("firewall.bpf","foreign private engine role")

proc ownerSocketMapRows(value:BpfOwnerValue):int {.inline.} =
  ## Private UDP proxy relays insert a secondary mn_relay_port_key entry per
  ## bound UDP socket in mn_post4/mn_post6 alongside the primary cookie row.
  result=int(value.socketLimit)
  if (value.listenerChannels and 0xf0'u8)==privateProxyRole:
    result+=int(value.udpLimit)

proc privateServiceBpfRequirement*(firewall:FirewallCatalog;
                                   specs:openArray[PrivateServiceBpfSpec]):ResourceBudget =
  result=privateServiceBpfFloor(firewall,int64(specs.len))
  check(result[capBpfLinks]==int64(specs.len*maxKernelHooks),
    "firewall.bpf","incomplete private service hook set")
  for spec in specs:
    check(validPrivateServiceValue(spec.value),"firewall.bpf","invalid private service role")
    let index=compileBpfTupleIndex(spec.projection,1'u64,1048576)
    result[capBpfMapEntries]+=int64(index.addresses.len+index.ports.len)+int64(ownerSocketMapRows(spec.value))
    result[capRxBytes]+=int64(spec.value.rxBytes)
    result[capTxBytes]+=int64(spec.value.txBytes)
    result[capRxPackets]+=int64(spec.value.rxPackets)
    result[capTxPackets]+=int64(spec.value.txPackets)
    result[capNewSessions]+=int64(spec.value.connectRate)

proc bpfReservationCharge*(pool:BpfPool; generation:string;
                             reservationId:uint64):ResourceBudget =
  ## Every retained receipt, including a partially created quarantined
  ## one, holds its full charge until exact removal. No per-child reuse
  ## of an infrastructure reservation's BPF or descriptor ceiling.
  check(pool!=nil and pool.handle!=nil and reservationId!=0,
    "firewall.bpf","invalid reservation inventory")
  for owner in pool.owners.values:
    if owner.reservationId!=reservationId:continue
    check(owner.generation==generation,"firewall.bpf","reservation generation mismatch")
    for kind in ResourceKind:
      check(owner.charge[kind]>=0 and result[kind]<=high(int64)-owner.charge[kind],
        "firewall.bpf","reservation charge overflow")
      result[kind]+=owner.charge[kind]

proc retainedOwnerMapUse(owner:BpfOwnerReceipt):array[maxBpfMaps,int] =
  [1,owner.index.addresses.len,owner.index.ports.len,
    ord(meteredQuota(owner.policy)),ownerSocketMapRows(owner.policy)]

proc retainedPoolAccountingMatches(pool:BpfPool):bool =
  ## Partial attempts retain their full reservation until exact retirement.
  ## Validate the physical map charge against the authoritative receipts,
  ## only at ownership transitions, not in the packet path.
  if pool==nil:return false
  var total:array[maxBpfMaps,int]
  for capacity in pool.capacities:
    if capacity<0:return false
  for id,owner in pool.owners:
    if owner==nil or id==0 or owner.pin.id!=id or owner.policy.scope!=owner.index.scope or
        owner.policy.scope==default(array[8,uint8]) or
        ownerSocketMapRows(owner.policy)>maxSocketRows:return false
    let needs=retainedOwnerMapUse(owner)
    var entries=0'i64
    for i in 0..<maxBpfMaps:
      if total[i]>pool.capacities[i] or needs[i]>pool.capacities[i]-total[i]:return false
      total[i]+=needs[i]
      entries+=int64(needs[i])
    if owner.charge[capBpfMapEntries]!=entries:return false
  total==pool.used

proc retainedPoolAccountingSelfTest():bool =
  let pool=BpfPool(capacities:[2,4,4,1,8],owners:initTable[uint64,BpfOwnerReceipt]())
  if not retainedPoolAccountingMatches(pool):return false
  var scope:array[8,uint8]
  scope[7]=1
  let owner=BpfOwnerReceipt(pin:BpfOwnerPin(id:7),policy:BpfOwnerValue(scope:scope,socketLimit:4),
    index:BpfTupleIndex(scope:scope),quarantined:true)
  owner.charge[capBpfMapEntries]=6
  pool.owners[7]=owner
  pool.used=[1,0,0,1,4]
  if not retainedPoolAccountingMatches(pool):return false
  dec pool.used[4]
  if retainedPoolAccountingMatches(pool):return false
  inc pool.used[4]
  inc owner.charge[capBpfMapEntries]
  if retainedPoolAccountingMatches(pool):return false
  dec owner.charge[capBpfMapEntries]
  pool.capacities[4]=3
  if retainedPoolAccountingMatches(pool):return false
  pool.capacities[4]=8
  owner.policy.scope[7]=2
  if retainedPoolAccountingMatches(pool):return false
  owner.policy.scope[7]=1
  if not retainedPoolAccountingMatches(pool):return false
  pool.owners.del(7)
  if retainedPoolAccountingMatches(pool):return false
  pool.used=default(array[maxBpfMaps,int])
  retainedPoolAccountingMatches(pool)

proc stageOwnerBpf(ledger:ResourceLedger; pool:BpfPool; pin:BpfOwnerPin; projection:OutboundProjection;
                   value:BpfOwnerValue; generation:string; reservationId:uint64;
                   reservation:ResourceBudget; inbound=default(InboundProjection);
                   icmp=default(IcmpProjection)):BpfOwnerReceipt =
  ## Reserve and retain every attempted key/link, including on an
  ## uncertain readback. The receipt is inserted before the first write.
  check(generation.len==64 and generation.allCharsInSet({'0'..'9','a'..'f'}) and
    reservationId!=0,"firewall.bpf","owner generation or reservation missing")
  let ceiling=bpfPreparationBudget(ledger,reservationId,bpfPoolReservation(pool),generation)
  checkReservation(default(ResourceBudget),reservation,ceiling,"firewall.bpf")
  check(pool!=nil and pool.handle!=nil and pin.id!=0 and
    not pool.owners.hasKey(pin.id) and cgroupRaw(pin.fd,pin.device,pin.id,1)==0 and
    ownerAbsentRaw(pool.handle,pin.id)==0 and quotaAbsentRaw(pool.handle,pin.id)==0,
    "firewall.bpf","fresh owner unavailable")
  check(retainedPoolAccountingMatches(pool),"firewall.bpf","shared capacity receipt changed")
  check(pool.nextScope<high(uint64),"firewall.bpf","scope exhausted")
  inc pool.nextScope
  let available=(pool.capacities[1]-pool.used[1])+(pool.capacities[2]-pool.used[2])
  let binds=effectiveListenerBindings(inbound)
  check((binds.len>0)==((value.relatedErrors and anyListenerFlags)!=0) and
    (binds.len==0 or (value.socketLimit>0 and value.listenerChannels==0)),
    "firewall.bpf","listener binding lane requires a metered owner")
  let index=compileBpfTupleIndex(projection,pool.nextScope,min(1048576,max(1,available)),inbound,
    (value.relatedErrors and explicitServiceReplies)!=0,icmp)
  check(verifyScopeRaw(pool.handle,unsafeAddr index.scope[0],nil,0,nil,0)==0,
    "firewall.bpf","fresh immutable scope already occupied")
  let privateService=(value.listenerChannels and 0xf0'u8)!=0
  let listenerValid=if privateService:
      validPrivateServiceValue(value)
    else:
      (if value.listenerChannels==0:value.listenerFamily==0
       else:value.listenerChannels==3 and (value.listenerFamily == 2'u32 or value.listenerFamily == 10'u32) and
         value.socketLimit==0) and value.listenerExtra6<=1 and
      (if value.listenerExtra6==0:value.listenerAddress6==default(array[16,uint8])
       else:value.listenerChannels==3 and (value.families and 2)!=0 and
         dnsServiceLane6(IpAddress(family:IpAddressFamily.IPv6,address_v6:value.listenerAddress6)))
  let relatedValid=if privateService:
      let role=value.listenerChannels and 0xf0'u8
      let allowMapped=role in [privateProxyRole,privateTproxyRole,privateTunnelRole]
      (value.relatedErrors and not (if allowMapped:privateMappedV4Loopback else:0'u32))==0
    else:
      value.relatedErrors<=63 and
        ((value.relatedErrors and hostUdpListeners)==0 or value.udpLimit>0) and
        ((value.relatedErrors and hostTcpListeners)==0 or value.tcpLimit>0) and
        (value.relatedErrors==0 or
          (value.socketLimit>0 and value.listenerChannels==0))
  check(listenerValid and relatedValid and
    value.hostLocal<=1 and (value.hostLocal==0 or value.socketLimit>0) and
    ownerSocketMapRows(value)<=maxSocketRows and
    value.tcpLimit<=value.socketLimit and value.udpLimit<=value.socketLimit and
    uint64(value.tcpLimit)+uint64(value.udpLimit)>=uint64(value.socketLimit),
    "firewall.bpf","invalid socket quota capacity")
  # Even an unmetered service role cannot adopt a stale socket-cookie
  # row from a previous owner of the same cgroup identity.
  check(socketScopeStateRaw(pool.handle,pin.id,unsafeAddr index.scope[0],0)==0,
    "firewall.bpf","fresh socket ownership not established")
  let needs=[1,index.addresses.len,index.ports.len,ord(meteredQuota(value)),ownerSocketMapRows(value)]
  var charge:ResourceBudget
  for i in 0..<maxBpfMaps:
    check(needs[i]<=pool.capacities[i]-pool.used[i],"firewall.bpf","shared capacity exhausted")
    charge[capBpfMapEntries]+=int64(needs[i])
  var policy=value
  policy.scope=index.scope
  var requestedHooks:array[maxKernelHooks,bool]
  var links=0
  for i in 0..<maxKernelHooks:
    let bit=hookConfigRaw(cuint(i))
    check(bit in 0..descriptorHook,"firewall.bpf","unknown kernel hook")
    requestedHooks[i]=(pool.config and (1'u32 shl bit))!=0
    if requestedHooks[i]:inc links
  charge[capBpfLinks]=int64(links)
  charge[capReservedFds]=int64(links+1)
  # The private graph already owns its descriptor allowance and
  # logical sessions. Charge its physical cookie rows above, but do
  # not count those same FDs or logical sessions again. Ordinary
  # workload sockets retain their independent additive charges.
  if not privateService:
    charge[capReservedFds]+=int64(value.socketLimit)
    charge[capSessions]=int64(value.socketLimit)
    charge[capTcpSessions]=int64(value.tcpLimit)
    charge[capUdpAssociations]=int64(value.udpLimit)
  charge[capRxBytes]=int64(value.rxBytes)
  charge[capTxBytes]=int64(value.txBytes)
  charge[capRxPackets]=int64(value.rxPackets)
  charge[capTxPackets]=int64(value.txPackets)
  charge[capNewSessions]=int64(value.connectRate)
  for kind in workloadRateCaps:
    check((charge[kind]>0)==meteredQuota(value),"firewall.bpf","incomplete rate quota policy")
  check(not meteredQuota(value) or value.socketLimit>0 or (value.listenerChannels and 0xf0'u8)!=0,
    "firewall.bpf","rate-only quota outside a private service role")
  checkReservation(bpfReservationCharge(pool,generation,reservationId),charge,reservation,
    "firewall.bpf")
  # Take ownership of the supplied descriptor via duplication.
  let fd=dupPinRaw(pin.fd)
  check(fd>=3,"firewall.bpf","owner pin duplication failed")
  result=BpfOwnerReceipt(pin:BpfOwnerPin(fd:fd,device:pin.device,id:pin.id),
    policy:policy,index:index,requested:requestedHooks,quarantined:true,
    generation:generation,reservationId:reservationId,charge:charge)
  for i in 0..<maxKernelHooks:result.links[i]= -1
  pool.owners[pin.id]=result
  for i in 0..<maxBpfMaps:pool.used[i]+=needs[i]
  # Retain this receipt in the pool if any operation raises. No silent
  # release of reservation and no possible open gate on partial staging.
  var id=pin.id
  if meteredQuota(policy):
    var quota=BpfSocketCap(scope:policy.scope,limit:policy.socketLimit,
      tcpLimit:policy.tcpLimit,udpLimit:policy.udpLimit)
    result.quotaAttempted=true
    check(putRaw(pool.handle,3,addr id,addr quota,0)==0,
      "firewall.bpf","closed socket quota publication failed")
    result.quotaPublished=true
  result.ownerInserted=true
  check(putRaw(pool.handle,0,addr id,addr result.policy,0)==0,
    "firewall.bpf","closed owner publication failed")
  for row in result.index.addresses.mitems:
    inc result.insertedAddresses
    check(putRaw(pool.handle,1,addr row.key,addr row.policyId,0)==0,
      "firewall.bpf","address index publication failed")
  var allow=1'u8
  for row in result.index.ports.mitems:
    inc result.insertedPorts
    check(putRaw(pool.handle,2,addr row.key,addr allow,0)==0,
      "firewall.bpf","port index publication failed")
  for i in 0..<maxKernelHooks:
    if not result.requested[i]:continue
    result.links[i]=attachRaw(pool.handle,cuint(i),fd,pin.device,pin.id)
    check(result.links[i]>=3,"firewall.bpf","required cgroup link failed")
  check(verifyClosedOwner(pool,result),
    "firewall.bpf","closed owner/tuple index readback failed")
  result.quarantined=false
  result.prepared=true

proc stagePrivateServiceBpf*(ledger:ResourceLedger; pool:BpfPool; pin:BpfOwnerPin;
                             firewall:FirewallCatalog; spec:PrivateServiceBpfSpec;
                             generation:string; reservationId:ReservationId):BpfOwnerReceipt =
  ## A service role is not a second workload rate/session budget. Its
  ## logical sessions, tasks and descriptors belong to the private
  ## graph allocation; E/H aggregate enforcement is a separate gate.
  check(pool!=nil and pool.handle!=nil and firewall.establishedReplies and
    pool.config==bpfMask(firewall.bpf) and pool.config==allKernelHooksMask and
    validPrivateServiceValue(spec.value),"firewall.bpf","private service owner unavailable")
  let ceiling=bpfPreparationBudget(ledger,reservationId,bpfPoolReservation(pool),generation)
  stageOwnerBpf(ledger,pool,pin,spec.projection,spec.value,generation,reservationId,ceiling)

proc workloadSocketCeilings*(budget:ResourceBudget; projection:OutboundProjection;
                         controlFds:int64; inbound=default(InboundProjection)):WorkloadSocketCeilings =
  ## The session ceilings conservatively bound created Internet sockets
  ## even before connect/association. A UDP socket may own multiple
  ## remote tuples, so the independent nft flow and new-packet ceilings
  ## remain mandatory. Never multiply a budget by family or process.
  check(projection.isCompiled and controlFds>=int64(maxKernelHooks+1) and
    budget[capReservedFds]>=controlFds,"firewall.bpf","incomplete workload descriptor budget")
  var tcp,udp:bool
  for cell in projection.cells:
    if cell.protocol==fpTcp:tcp=true
    elif cell.protocol==fpUdp:udp=true
    else:reject("firewall.bpf","unsupported metered workload protocol")
  for binding in effectiveListenerBindings(inbound):
    if binding.protocol==fpTcp:tcp=true
    elif binding.protocol==fpUdp:udp=true
    else:reject("firewall.bpf","unsupported metered listener protocol")
  if not tcp and not udp:return
  let total=min(int64(maxSocketRows),min(budget[capSessions],
    min(budget[capFlows],budget[capReservedFds]-controlFds)))
  let t=if tcp:min(total,budget[capTcpSessions]) else:0'i64
  let u=if udp:min(total,budget[capUdpAssociations]) else:0'i64
  check(total>0 and (not tcp or t>0) and (not udp or u>0),
    "firewall.bpf","missing protocol or aggregate socket reservation")
  WorkloadSocketCeilings(total:uint32(min(total,t+u)),tcp:uint32(t),udp:uint32(u))

proc workloadSocketCeilingsSelfTest*():bool =
  if not retainedPoolAccountingSelfTest():return false
  let tcp=TupleCell(protocol:fpTcp)
  let udp=TupleCell(protocol:fpUdp)
  var budget:ResourceBudget
  budget[capSessions]=12
  budget[capTcpSessions]=8
  budget[capUdpAssociations]=9
  budget[capFlows]=100
  budget[capReservedFds]=64
  let mixed=OutboundProjection(compiled:true,cells: @[tcp,udp])
  let onlyTcp=OutboundProjection(compiled:true,cells: @[tcp])
  let ceiling=workloadSocketCeilings(budget,mixed,32)
  if ceiling!=WorkloadSocketCeilings(total:12,tcp:8,udp:9) or
      workloadSocketCeilings(budget,onlyTcp,32)!=WorkloadSocketCeilings(total:8,tcp:8):return false
  let policy=BpfOwnerValue(socketLimit:12,tcpLimit:8,udpLimit:9)
  var q=BpfSocketCap(limit:12,tcpLimit:8,udpLimit:9,live:(4'u64 shl 32) or 8'u64)
  if not validQuota(policy,q):return false
  q.live=(5'u64 shl 32) or 8'u64
  if validQuota(policy,q):return false
  q.live=9
  if validQuota(policy,q):return false
  q.live=0
  q.fault=1
  if validQuota(policy,q):return false
  q.fault=listenerBindReceipts
  if validQuota(policy,q):return false
  var listenerPolicy=policy
  listenerPolicy.hostLocal=1
  listenerPolicy.relatedErrors=hostUdpListeners
  if not validQuota(listenerPolicy,q):return false
  q.fault=listenerBindReceipts or 1
  if validQuota(listenerPolicy,q):return false
  var charge:ResourceBudget
  charge[capSessions]=12
  charge[capTcpSessions]=8
  charge[capUdpAssociations]=9
  charge[capRxBytes]=1000
  charge[capTxBytes]=2000
  charge[capRxPackets]=30
  charge[capTxPackets]=40
  charge[capNewSessions]=5
  charge[capBpfLinks]=1
  var observed=BpfOwnerInventory(socketLimit:12,tcpSocketLimit:8,udpSocketLimit:9,
    socketsObserved:12,tcpSocketsObserved:8,udpSocketsObserved:4,
    rxBytesPerSecond:1000,txBytesPerSecond:2000,rxPacketsPerSecond:30,txPacketsPerSecond:40,
    connectAttemptsPerSecond:5)
  observed.links[0]=42
  if not workloadResourcesMatch(observed,charge):return false
  inc observed.connectAttemptsPerSecond
  if workloadResourcesMatch(observed,charge):return false
  dec observed.connectAttemptsPerSecond
  inc observed.socketsObserved
  if workloadResourcesMatch(observed,charge):return false
  dec observed.socketsObserved
  observed.links[0]=0
  if workloadResourcesMatch(observed,charge):return false
  budget[capUdpAssociations]=0
  try:discard workloadSocketCeilings(budget,mixed,32)
  except ValueError:return true
  false

proc workloadBpfRequirement*(candidate:CandidateGeneration; projection:OutboundProjection;
                             budget:ResourceBudget; controlFds:int64;
                             inbound=default(InboundProjection);
                             icmp=default(IcmpProjection)):ResourceBudget =
  ## Compute the exact immutable index occupancy and maximum socket
  ## cookie rows before reservation. Scope IDs do not change row counts.
  let index=compileBpfTupleIndex(projection,1'u64,1048576,inbound,not candidate.firewall.establishedReplies,icmp)
  let sockets=workloadSocketCeilings(budget,projection,controlFds,inbound)
  for enabled in configuredBpfHooks(candidate.firewall.bpf):
    if enabled:inc result[capBpfLinks]
  check(sockets.total==0 or result[capBpfLinks]==maxKernelHooks,
    "firewall.bpf","all workload socket accounting hooks required")
  result[capBpfMapEntries]=1'i64+int64(index.addresses.len)+int64(index.ports.len)+
    int64(ord(sockets.total>0))+int64(sockets.total)
  result[capReservedFds]=controlFds+int64(sockets.total)
  result[capSessions]=int64(sockets.total)
  result[capTcpSessions]=int64(sockets.tcp)
  result[capUdpAssociations]=int64(sockets.udp)
  for kind in workloadRateCaps:
    if sockets.total>0:
      check(budget[kind] in 1'i64..int64(high(uint32)),"firewall.bpf","missing or unrepresentable workload rate")
      result[kind]=budget[kind]
    else:
      check(budget[kind]==0,"firewall.bpf","unmetered workload has rate reservation")

proc stageClientBpf*(ledger:ResourceLedger; pool:BpfPool; pin:BpfOwnerPin;
                     candidate:CandidateGeneration; projection:OutboundProjection;
                     selected:TransportSelection; ipv4,ipv6:bool;
                     generation:string; reservationId:uint64;
                     reservation:ResourceBudget; controlFds=0'i64;
                     inbound=default(InboundProjection);
                     icmp=default(IcmpProjection)):BpfOwnerReceipt =
  check(pool!=nil and pool.handle!=nil and candidate.digest==generation and
    pool.config==bpfMask(candidate.firewall.bpf),"firewall.bpf","shared pool or generation incompatible")
  let shared=bpfPoolReservation(pool)
  check(reservation==bpfPreparationBudget(ledger,reservationId,shared,generation),
    "firewall.bpf","workload reservation differs from ledger")
  let claimed=workloadPreparationCharge(ledger,reservationId,shared,generation)
  # A workload must not derive its socket budget from the private proxy's
  # allocation. The retained per-role claim is immutable during staging.
  var workload=reservation
  for kind in {capReservedFds, capSessions, capTcpSessions, capUdpAssociations, capBpfLinks, capBpfMapEntries}:
    workload[kind]=claimed[kind]
  for kind in workloadRateCaps:workload[kind]=claimed[kind]
  check(workloadBpfRequirement(candidate,projection,workload,controlFds,inbound,icmp)==claimed,
    "firewall.bpf","workload BPF resources differ from preparation claim")
  check(bpfReservationCharge(pool,generation,reservationId)[capBpfMapEntries]==0,
    "firewall.bpf","workload BPF owner already staged")
  var value=outboundValue(projection,ipv4,ipv6)
  let binds=effectiveListenerBindings(inbound)
  var seenBindings=initHashSet[tuple[proto:WireProtocol,family:IpAddressFamily,port:int]]()
  var hasUdpListener,hasTcpListener:bool
  for binding in binds:
    check((if binding.uplink.address.family==IpAddressFamily.IPv4:ipv4 else:ipv6),
      "firewall.bpf","listener family not selected")
    let key=(binding.protocol,binding.uplink.address.family,binding.port)
    check(binding.protocol in {fpTcp,fpUdp} and key notin seenBindings,
      "firewall.bpf","duplicate or unsupported listener binding")
    seenBindings.incl(key)
    if binding.protocol==fpTcp:
      hasTcpListener=true
      value.channels=value.channels or 1
    else:
      hasUdpListener=true
      value.channels=value.channels or 2
  if selected.profile.channels[channelIcmp].enabled:
    value.channels=value.channels or 4
  if value.channels!=0:
    # Private veth and proxy clients create real workload sockets as
    # well. Never leave them unmetered because their transport is not H.
    check(selected.topology.kind!=tkIsolated and pool.config==allKernelHooksMask,
      "firewall.bpf","all workload socket accounting hooks required")
    let sockets=workloadSocketCeilings(workload,projection,controlFds,inbound)
    check(sockets.total>0,"firewall.bpf","missing bounded workload socket reservation")
    value.hostLocal=uint8(ord(selected.topology.kind==tkHost))
    # H and E install confirmed-parent nft rules; A supplies the exact
    # peer fence. Host-local clients use their exclusive original-zone
    # receipt and exact socket cgroup. Isolated, infrastructure and
    # not-yet-qualified proxy owners cannot inherit this grant.
    value.relatedErrors=uint32(ord(candidate.firewall.relatedErrors and
      selected.topology.kind in {tkHost,tkApplicationHost,tkApplicationEgressHost} and
      not selected.needsPrivateProxy))
    if not candidate.firewall.establishedReplies:
      value.relatedErrors=value.relatedErrors or explicitServiceReplies
    if hasUdpListener:
      value.relatedErrors=value.relatedErrors or hostUdpListeners
    if hasTcpListener:
      value.relatedErrors=value.relatedErrors or hostTcpListeners
    if binds.len>0 and selected.topology.kind!=tkHost:
      value.relatedErrors=value.relatedErrors or routedListeners
    if selected.profile.channels[channelIcmp].enabled:
      value.relatedErrors=value.relatedErrors or generalIcmpFlag
    value.socketLimit=sockets.total
    value.tcpLimit=sockets.tcp
    value.udpLimit=sockets.udp
    value.rxBytes=uint32(claimed[capRxBytes])
    value.txBytes=uint32(claimed[capTxBytes])
    value.rxPackets=uint32(claimed[capRxPackets])
    value.txPackets=uint32(claimed[capTxPackets])
    value.connectRate=uint32(claimed[capNewSessions])
  if selected.profile.channels[channelTcp].enabled and selected.selectedBackends[channelTcp].driver==dkFast:
    check((pool.config and (1'u32 shl ord(bhConnect)))!=0,
      "firewall.bpf","explicit socket tuning requires connect hooks")
    let tuning=selected.selectedBackends[channelTcp].socketTuning
    check(tuning.congestionControl.len in 1..15 and tuning.notsentLowatBytes in 1..2147483647,
      "firewall.bpf","invalid initial socket tuning")
    value.tuneTcp=1
    value.nodelay=uint32(ord(tuning.nodelay))
    value.notsentLowat=uint32(tuning.notsentLowatBytes)
    for i,c in tuning.congestionControl:value.congestion[i]=c
  stageOwnerBpf(ledger,pool,pin,projection,value,generation,reservationId,reservation,inbound,icmp)

proc stageDnsBpf*(ledger:ResourceLedger; pool:BpfPool; pin:BpfOwnerPin; dns:DnsCatalog; firewall:FirewallCatalog;
                  role:DnsOwnerRole; inventory:TupleInventory; maximum:int;
                  generation:string; reservationId:uint64;
                  reservation:ResourceBudget):BpfOwnerReceipt =
  ## Actual infrastructure listener roles, not an ordinary outbound-client
  ## grant. Caller must have staged independent nftables owner/lease gates
  ## and must verify exact listener/process/namespace readiness before use.
  check(pool!=nil and pool.handle!=nil and inventory.hostLocal and
    (inventory.ipv4Ready or inventory.ipv6Ready) and firewall.bpf.enabled and
    pool.config==bpfMask(firewall.bpf) and pool.config==allKernelHooksMask,
    "firewall.bpf","complete DNS owner hook and independent reply contract required")
  let projection=compileDnsOwnerOutbound(dns,firewall,role,inventory,maximum)
  let value=dnsListenerValue(dns,role,projection,inventory.ipv4Ready,inventory.ipv6Ready)
  result=stageOwnerBpf(ledger,pool,pin,projection,value,generation,reservationId,reservation)
  result.dnsListener=true
  result.dnsRole=role
  result.dnsProjection=dnsProjectionFingerprint(projection)

proc stageDnsProbeBpf*(ledger:ResourceLedger; pool:BpfPool; pin:BpfOwnerPin; dns:DnsCatalog;
                        firewall:FirewallCatalog; role:DnsOwnerRole;
                        inventory:TupleInventory; maximum:int; generation:string;
                        reservationId:uint64; reservation:ResourceBudget):BpfOwnerReceipt =
  check(pool!=nil and pool.handle!=nil and inventory.hostLocal and
    (inventory.ipv4Ready or inventory.ipv6Ready) and firewall.bpf.enabled and
    pool.config==bpfMask(firewall.bpf) and pool.config==allKernelHooksMask,
    "firewall.bpf","complete DNS probe hook and independent reply contract required")
  let projection=compileDnsProbeOutbound(dns,firewall,role,inventory,maximum)
  var v4,v6:bool
  for endpoint in dnsListenerEndpoints(dns,role):
    if parseIpAddress(endpoint.address).family==IpAddressFamily.IPv4:v4=true
    else:v6=true
  check((not v4 or inventory.ipv4Ready) and (not v6 or inventory.ipv6Ready),
    "firewall.bpf","DNS probe listener family unavailable")
  let value=outboundValue(projection,v4,v6)
  result=stageOwnerBpf(ledger,pool,pin,projection,value,generation,reservationId,reservation)
  result.dnsProbe=true
  result.dnsRole=role
  result.dnsProjection=dnsProjectionFingerprint(projection)

proc verifyDnsBpf*(pool:BpfPool; receipt:BpfOwnerReceipt; pin:BpfOwnerPin;
                   role:DnsOwnerRole; probe:bool; generation,projection:string;
                   reservationId:uint64; opened:bool):bool =
  if receipt==nil or projection.len!=64 or receipt.dnsProjection!=projection or
      receipt.dnsRole!=role or receipt.dnsProbe!=probe or
      receipt.dnsListener==probe or receipt.generation!=generation or
      receipt.reservationId!=reservationId or receipt.pin.device!=pin.device or
      receipt.pin.id!=pin.id:return false
  if opened:verifyOpenOwner(pool,receipt)
  else:verifyClosedOwner(pool,receipt)

proc dnsBpfRoleSelfTest*():bool =
  let dns=DnsCatalog(upstream:DnsEndpoint(address:"127.0.0.1",port:53054),
    cache:DnsEndpoint(address:"127.0.0.2",port:53053),privacyPort:1054)
  let projection=OutboundProjection(compiled:true)
  let upstream=dnsListenerValue(dns,dorUpstream,projection,true,false)
  let local=dnsListenerValue(dns,dorFrontendLocal,projection,true,false)
  let privacy=dnsListenerValue(dns,dorFrontendPrivacy,projection,true,false)
  let client=outboundValue(projection,true,false)
  if upstream.listenerAddress[0..3]!=[127'u8,0,0,1] or upstream.listenerPort!=[207'u8,62] or
      local.listenerAddress[0..3]!=[127'u8,0,0,2] or local.listenerPort!=[207'u8,61] or
      upstream.listenerFamily!=2 or local.listenerFamily!=2 or
      privacy.listenerPort!=[4'u8,30] or privacy.listenerChannels!=3 or
      client.listenerChannels!=0 or client.listenerFamily!=0 or client.channels!=0:return false
  var dns6=dns
  dns6.upstream.address="::1"
  let native6=dnsListenerValue(dns6,dorUpstream,projection,false,true)
  if native6.listenerFamily!=10 or native6.families!=2 or
      native6.listenerAddress!=parseIpAddress("::1").address_v6 or
      native6.listenerPort!=upstream.listenerPort:return false
  try:
    discard dnsListenerValue(dns6,dorUpstream,projection,true,false)
    return false
  except ValueError:discard
  dns6.applicationIpv6=true
  dns6.serviceAddress6="fd12:3456:789a:c000::53"
  let dual=dnsListenerValue(dns6,dorFrontendLocal,projection,true,true)
  let upstreamOnly=dnsListenerValue(dns6,dorUpstream,projection,true,true)
  if dual.listenerExtra6!=1 or dual.listenerAddress6!=parseIpAddress(dns6.serviceAddress6).address_v6 or
      upstreamOnly.listenerExtra6!=0 or client.listenerExtra6!=0:return false
  var first,second,ceiling:ResourceBudget
  first[capBpfLinks]=maxKernelHooks
  second[capBpfLinks]=maxKernelHooks
  ceiling[capBpfLinks]=2*maxKernelHooks-1
  var overbooked=false
  try:checkReservation(first,second,ceiling,"firewall.bpf")
  except ValueError:overbooked=true
  if not overbooked:return false
  var refused=false
  try:discard dnsListenerValue(dns,dorHost,projection,true,false)
  except ValueError:refused=true
  refused

proc privateServiceBpfSelfTest*():bool =
  var firewall:FirewallCatalog
  firewall.zones= @[Zone(kind:zmOwnedEndpoint),Zone(kind:zmRemaining)]
  firewall.bpf=CgroupBpf(enabled:true,hooks:{low(BpfHook)..high(BpfHook)})
  firewall.ownerPolicies=initTable[string,CompiledFirewall]()
  let control=FirewallRule(action:faAllow,direction:fdOutbound,zone:0,
    protocol:fpTcp,anyAddress:true,kind:fmEndpoint,endpoint:epSocks5Control)
  let relay=FirewallRule(action:faAllow,direction:fdOutbound,zone:0,
    protocol:fpUdp,anyAddress:true,kind:fmEndpoint,endpoint:epAssociatedRelay)
  firewall.ownerPolicies["proxy_client"]=CompiledFirewall(allows: @[control,relay])
  let ip=parseIpAddress("2001:db8::1")
  let projected=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:ip,bits:128),protocol:fpTcp,zone:1,
      ports: @[PortInterval(first:443,last:443)]),
    TupleCell(remote:Cidr(address:ip,bits:128),protocol:fpUdp,zone:1,
      ports: @[PortInterval(first:443,last:443)])])
  let acl=withStartupAssociationPorts(
    compileProxyAcl(firewall,projected,{channelTcp,channelUdp},false,true,64),[65535'u16,0'u16],64)
  var tproxy,tunnel:EngineProcess
  tproxy.backend.driver=dkTproxy;tproxy.channels={channelTcp};tproxy.listenerPort=12000
  tunnel.backend.driver=dkTunnel;tunnel.channels={channelUdp}
  let plane=DataPlanePlan(privateProxy:true,processes: @[tproxy,tunnel])
  let ingress=DispatchIngress(ipv6Ready:true,ipv6:parseIpAddress("fd12:3456:789a::2"))
  var rateBudget:ResourceBudget
  for kind in workloadRateCaps:rateBudget[kind]=400
  let nofiles=[128,16,64,96]
  let specs=privateServiceBpfSpecs(firewall,acl,plane,ingress,3129,131072,rateBudget,nofiles)
  if specs.len!=4 or specs[0].value.listenerChannels!=(privateProxyRole or 3'u8) or
      specs[0].value.relatedErrors!=0 or
      specs[1].value.families!=1 or specs[1].value.nodelay!=65535'u32 or specs[2].value.listenerExtra6!=1 or
      specs[2].value.listenerFamily!=0 or specs[3].value.channels!=3 or
      specs[0].value.socketLimit!=128 or specs[1].value.socketLimit!=16 or
      specs[2].value.socketLimit!=0 or specs[3].value.socketLimit!=96:return false
  let hevSpecs=privateServiceBpfSpecs(firewall,acl,plane,ingress,3129,131072,rateBudget,nofiles,
    mappedV4Loopback=true)
  if hevSpecs.len!=4 or hevSpecs[0].value.relatedErrors!=privateMappedV4Loopback or
      hevSpecs[1].value.relatedErrors!=0 or hevSpecs[2].value.relatedErrors!=0 or
      hevSpecs[3].value.relatedErrors!=0:return false
  let ip4=parseIpAddress("198.51.100.7")
  let projected4=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:ip4,bits:32),protocol:fpTcp,zone:1,
      ports: @[PortInterval(first:443,last:443)]),
    TupleCell(remote:Cidr(address:ip4,bits:32),protocol:fpUdp,zone:1,
      ports: @[PortInterval(first:443,last:443)])])
  let acl4=withStartupAssociationPorts(
    compileProxyAcl(firewall,projected4,{channelTcp,channelUdp},true,false,64),[65535'u16,0'u16],64)
  let ingress4=DispatchIngress(ipv4Ready:true,ipv6Ready:false,ipv4:parseIpAddress("10.203.0.2"))
  let hev4Specs=privateServiceBpfSpecs(firewall,acl4,plane,ingress4,3129,131072,rateBudget,nofiles,
    mappedV4Loopback=true)
  if hev4Specs.len!=4 or hev4Specs[0].value.families!=1 or
      hev4Specs[0].value.relatedErrors!=privateMappedV4Loopback or
      hev4Specs[1].value.relatedErrors!=0 or
      hev4Specs[2].value.families!=1 or
      hev4Specs[2].value.relatedErrors!=privateMappedV4Loopback or
      hev4Specs[3].value.families!=1 or
      hev4Specs[3].value.relatedErrors!=privateMappedV4Loopback:return false
  let p3v4Specs=privateServiceBpfSpecs(firewall,acl4,plane,ingress4,3129,131072,rateBudget,nofiles,
    mappedV4Loopback=false)
  if p3v4Specs.len!=4 or p3v4Specs[0].value.relatedErrors!=0 or
      p3v4Specs[1].value.relatedErrors!=0 or
      p3v4Specs[2].value.relatedErrors!=privateMappedV4Loopback or
      p3v4Specs[3].value.relatedErrors!=privateMappedV4Loopback:return false
  let tcpOnlyAcl=compileProxyAcl(firewall,projected4,{channelTcp},true,false,64)
  let tcpOnlyPlan=DataPlanePlan(privateProxy:true,processes: @[tproxy])
  let tcpOnlySpecs=privateServiceBpfSpecs(firewall,tcpOnlyAcl,tcpOnlyPlan,ingress4,3129,131072,
    rateBudget,[128,16,64],mappedV4Loopback=true)
  if tcpOnlySpecs.len!=3 or tcpOnlySpecs[0].value.socketLimit!=0 or
      tcpOnlySpecs[0].value.relatedErrors!=privateMappedV4Loopback or
      tcpOnlySpecs[2].value.relatedErrors!=privateMappedV4Loopback:return false
  let loopback=parseIpAddress("127.0.0.1")
  let server=compileBpfTupleIndex(specs[0].projection,1,128)
  let probe=compileBpfTupleIndex(specs[1].projection,2,128)
  let transparent=compileBpfTupleIndex(specs[2].projection,3,128)
  let packet=compileBpfTupleIndex(specs[3].projection,4,128)
  if bpfIndexAllows(server,loopback,fpTcp,3129) or not bpfIndexAllows(server,ip,fpUdp,443) or
      not bpfIndexAllows(probe,loopback,fpTcp,3129) or
      bpfIndexAllows(probe,loopback,fpTcp,3130) or bpfIndexAllows(probe,loopback,fpUdp,53000) or
      bpfIndexAllows(probe,ip,fpUdp,443) or not bpfIndexAllows(transparent,ip,fpTcp,443) or
      bpfIndexAllows(transparent,ip,fpUdp,443) or bpfIndexAllows(packet,ip,fpUdp,443) or
      not bpfIndexAllows(packet,loopback,fpTcp,3129) or
      bpfIndexAllows(packet,loopback,fpUdp,53000) or
      bpfIndexAllows(packet,loopback,fpUdp,1) or
      bpfIndexAllows(packet,loopback,fpUdp,65535):return false
  # The UDP-enabled TPROXY role retains its external transparent
  # tuple projection but cannot use an arbitrary local relay.
  tproxy.channels={channelUdp}
  let udpPlan=DataPlanePlan(privateProxy:true,processes: @[tproxy])
  let udpSpecs=privateServiceBpfSpecs(firewall,acl,udpPlan,ingress,3129,131072,rateBudget,[128,16,64])
  let udpTransparent=compileBpfTupleIndex(udpSpecs[2].projection,5,128)
  if not bpfIndexAllows(udpTransparent,ip,fpUdp,443) or
      not bpfIndexAllows(udpTransparent,loopback,fpTcp,3129) or
      bpfIndexAllows(udpTransparent,loopback,fpUdp,53000):return false
  let charge=privateServiceBpfRequirement(firewall,specs)
  var mapRows=8'i64+128+128+16+96
  for i,spec in specs:
    let index=compileBpfTupleIndex(spec.projection,uint64(i+1),128)
    mapRows+=int64(index.addresses.len+index.ports.len)
  if charge[capBpfLinks]!=4*maxKernelHooks or charge[capBpfMapEntries]!=mapRows or
      charge[capSessions]!=0 or charge[capUdpAssociations]!=0 or
      charge[capReservedFds]!=4*(maxKernelHooks+1):return false
  for i,spec in specs:
    let role=spec.value.listenerChannels and 0xf0'u8
    let lanes=spec.value.listenerChannels and 3'u8
    let expected=privateSocketLimits(role,lanes,uint32(nofiles[i]))
    if spec.value.tcpLimit!=expected.tcp or spec.value.udpLimit!=expected.udp or
        spec.value.socketLimit!=expected.total:return false
  let tcpProbe=privateSocketLimits(privateProbeRole,1,16)
  let tcpTunnel=privateSocketLimits(privateTunnelRole,1,64)
  if tcpProbe!=(16'u32,16'u32,0'u32) or tcpTunnel!=(64'u32,64'u32,0'u32) or
      specs[1].value.tcpLimit!=16 or specs[3].value.tcpLimit!=96:return false
  for kind in workloadRateCaps:
    if charge[kind]!=rateBudget[kind]:return false
  for spec in specs:
    if not meteredQuota(spec.value) or spec.value.rxBytes!=100 or spec.value.connectRate!=100:return false
  var insufficient=rateBudget
  insufficient[capNewSessions]=3
  try:
    discard privateServiceBpfSpecs(firewall,acl,plane,ingress,3129,131072,insufficient,nofiles)
    return false
  except ValueError:discard
  var denied=relay
  denied.action=faDeny
  firewall.ownerPolicies["proxy_client"].denies= @[denied]
  try:discard privateServiceBpfSpecs(firewall,acl,plane,ingress,3129,131072,rateBudget,nofiles)
  except ValueError:return true
  false

proc closeClientBpfGate*(pool:BpfPool; id:uint64):bool =
  ## Gate-first revocation is valid while the workload is still populated.
  ## The caller must simultaneously close independent nftables gates;
  ## disabled or nonapplicable socket hooks cannot replace them.
  if pool==nil or pool.handle==nil or not pool.owners.hasKey(id):return false
  let owner=pool.owners[id]
  let wasQuarantined=owner.quarantined
  owner.quarantined=true
  if cgroupRaw(owner.pin.fd,owner.pin.device,id,0)!=0:return false
  if not owner.ownerInserted:return true
  var actual:BpfOwnerValue
  if getOwnerRaw(pool.handle,id,addr actual)!=0:
    return ownerAbsentRaw(pool.handle,id)==0
  if actual.scope!=owner.policy.scope:return false
  var key=id
  # Revoke the observed exact scope even if another field has drifted. Do
  # not silently repair a changed policy or acknowledge a successful owner
  # transition solely because the map write completed.
  actual.gate=0
  owner.policy.gate=0
  let matches=actual==owner.policy
  let closed=putRaw(pool.handle,0,addr key,addr actual,1)==0
  result=closed and matches and (not owner.prepared or verifyClosedOwner(pool,owner))
  if result and owner.prepared and not wasQuarantined:
    owner.quarantined=false

proc openClientBpfGate*(pool:BpfPool; owner:BpfOwnerReceipt;
                        generation:string; reservationId:uint64):bool =
  ## The enclosing transaction must first authorize this exact owner and
  ## verify its independent nftables boundary. This operation publishes
  ## only the already staged immutable tuple index; it cannot change grants.
  ## On any uncertain write/readback, revoke the BPF gate and quarantine
  ## the owner. The coordinator must keep/reclose its independent gates.
  if owner==nil or not owner.prepared or owner.quarantined or
      generation!=owner.generation or reservationId!=owner.reservationId or
      not verifyClosedOwner(pool,owner):return false
  var key=owner.pin.id
  owner.policy.gate=1
  if putRaw(pool.handle,0,addr key,addr owner.policy,1)==0 and verifyOpenOwner(pool,owner):
    return true
  discard closeClientBpfGate(pool,key)
  owner.quarantined=true
  false

proc hasBpfOwner*(pool:BpfPool; id:uint64):bool =
  pool!=nil and pool.handle!=nil and pool.owners.hasKey(id)

proc exactBpfOwner*(pool:BpfPool; pin:BpfOwnerPin; generation:string;
                    reservation:ReservationId):BpfOwnerReceipt =
  ## A numerical cgroup ID alone is not permission to inspect, revoke
  ## or retire a different lease's retained owner.
  check(hasBpfOwner(pool,pin.id) and cgroupRaw(pin.fd,pin.device,pin.id,0)==0,
    "firewall.bpf","exact owner pin unavailable")
  result=pool.owners[pin.id]
  check(result.pin.device==pin.device and result.pin.id==pin.id and
    result.generation==generation and result.reservationId==reservation and
    cgroupRaw(result.pin.fd,result.pin.device,result.pin.id,0)==0,
    "firewall.bpf","retained owner identity mismatch")

proc startupPeerReference(peer:BpfOwnerReceipt):array[16,uint8] =
  var id=peer.pin.id
  copyMem(addr result[0],addr id,sizeof(id))
  copyMem(addr result[8],unsafeAddr peer.policy.scope[0],8)

proc startupProbePair(proxy,probe:BpfOwnerReceipt):bool =
  proxy!=nil and probe!=nil and proxy.pin.id!=probe.pin.id and
    proxy.pin.device==probe.pin.device and proxy.generation==probe.generation and
    proxy.reservationId==probe.reservationId and
    (proxy.policy.listenerChannels and 0xf0'u8)==privateProxyRole and
    (probe.policy.listenerChannels and 0xf0'u8)==privateProbeRole and
    proxy.policy.listenerPort==probe.policy.listenerPort and
    proxy.policy.listenerPort!=default(array[2,uint8])

proc boundStartupProbePair(proxy,probe:BpfOwnerReceipt):bool =
  startupProbePair(proxy,probe) and
    proxy.policy.listenerAddress==startupPeerReference(probe) and
    probe.policy.listenerAddress6==startupPeerReference(proxy)

proc replaceStartupOwner(pool:BpfPool; owner:BpfOwnerReceipt; value:BpfOwnerValue):bool =
  # Full hash-value replacement; no mutable partial or packet-side writes.
  result = false
  if not verifyOwner(pool,owner,owner.policy.gate) or not verifyIndex(pool,owner.index):return false
  var key=owner.pin.id
  owner.policy=value
  if putRaw(pool.handle,0,addr key,addr owner.policy,1)==0 and
      verifyOwner(pool,owner,value.gate) and verifyIndex(pool,owner.index):return true
  discard closeClientBpfGate(pool,key)
  owner.quarantined=true
  result = false

proc bindStartupProbeBpf*(pool:BpfPool; proxy,probe:BpfOwnerReceipt):bool =
  if not startupProbePair(proxy,probe) or not verifyClosedOwner(pool,proxy) or
      not verifyClosedOwner(pool,probe) or
      proxy.policy.listenerAddress!=default(array[16,uint8]) or
      probe.policy.listenerAddress6!=default(array[16,uint8]):return false
  # Both rows are closed during pairing. A partial write cannot release
  # either role and remains owned by the ordinary staging rollback.
  var proxyValue=proxy.policy
  var probeValue=probe.policy
  proxyValue.listenerAddress=startupPeerReference(probe)
  probeValue.listenerAddress6=startupPeerReference(proxy)
  replaceStartupOwner(pool,proxy,proxyValue) and
    replaceStartupOwner(pool,probe,probeValue) and
    boundStartupProbePair(proxy,probe) and
    verifyClosedOwner(pool,proxy) and verifyClosedOwner(pool,probe)

proc startupRelayValue(policy:BpfOwnerValue; clientCookie,relayCookie,controlCookie:uint64;
                       clientPort,relayPort:uint16; deadline:int64):BpfOwnerValue =
  result=policy
  result.listenerAddress=default(array[16,uint8])
  result.congestion=default(array[16,char])
  # Probe role only: these two fields are otherwise zero; both halves
  # are atomically replaced with the relay tuple in the existing row.
  result.listenerFamily=uint32(controlCookie and 0xffffffff'u64)
  result.listenerExtra6=uint32(controlCookie shr 32)
  var expiry=uint64(deadline)*1000000'u64
  var client=clientCookie
  var relay=relayCookie
  var cp=clientPort
  var rp=relayPort
  copyMem(addr result.listenerAddress[0],addr expiry,8)
  copyMem(addr result.listenerAddress[8],addr cp,2)
  copyMem(addr result.listenerAddress[10],addr rp,2)
  copyMem(addr result.congestion[0],addr client,8)
  copyMem(addr result.congestion[8],addr relay,8)

proc publishStartupProbeRelay*(pool:BpfPool; proxy,probe:BpfOwnerReceipt;
                               clientCookie,relayCookie,controlCookie:uint64; clientPort,relayPort:uint16;
                               deadline:int64):bool =
  if not boundStartupProbePair(proxy,probe) or not verifyOpenOwner(pool,proxy) or
      not verifyOpenOwner(pool,probe) or
      (probe.policy.listenerChannels and 2'u8)==0 or
      (proxy.policy.listenerChannels and 2'u8)==0 or
      probe.policy.listenerAddress!=default(array[16,uint8]) or
      probe.policy.congestion!=default(array[16,char]) or
      probe.policy.listenerFamily!=0 or probe.policy.listenerExtra6!=0 or
      clientCookie==0 or relayCookie==0 or clientCookie==relayCookie or
      controlCookie==0 or controlCookie in [clientCookie,relayCookie] or
      clientPort==0 or relayPort==0 or clientPort==relayPort or
      (clientPort!=uint16(probe.policy.nodelay and 0xffff'u32) and
       clientPort!=uint16(probe.policy.nodelay shr 16)) or
      deadline<=0 or uint64(deadline)>high(uint64) div 1000000'u64 or remainingMillis(deadline)<=0:return false
  # These cookies must be positively present in the two separately
  # metered creation scopes, in addition to the service owner's native
  # socket-diag verification of the actual loopback endpoints.
  let allowMappedProxy = (proxy.policy.relatedErrors and privateMappedV4Loopback)!=0
  if privateTcpCookieRaw(pool.handle,probe.pin.id,unsafeAddr probe.policy.scope[0],controlCookie,2)==0 and
      privateUdpCookieRaw(pool.handle,probe.pin.id,unsafeAddr probe.policy.scope[0],clientCookie,2)==0 and
      (privateUdpCookieRaw(pool.handle,proxy.pin.id,unsafeAddr proxy.policy.scope[0],relayCookie,2)==0 or
       (allowMappedProxy and
        privateUdpCookieRaw(pool.handle,proxy.pin.id,unsafeAddr proxy.policy.scope[0],relayCookie,10)==0)):
    return replaceStartupOwner(pool,probe,startupRelayValue(probe.policy,clientCookie,relayCookie,controlCookie,
      clientPort,relayPort,deadline))
  false

proc revokeStartupProbeRelay*(pool:BpfPool; proxy,probe:BpfOwnerReceipt;
                              clientCookie,relayCookie,controlCookie:uint64; clientPort,relayPort:uint16;
                              deadline:int64):bool =
  # Exact previously published value, not a new selector after a failure.
  if not boundStartupProbePair(proxy,probe) or not verifyOpenOwner(pool,probe) or
      deadline<=0 or uint64(deadline)>high(uint64) div 1000000'u64 or
      probe.policy!=startupRelayValue(probe.policy,clientCookie,relayCookie,controlCookie,clientPort,relayPort,deadline):return false
  var value=probe.policy
  value.listenerAddress=default(array[16,uint8])
  value.congestion=default(array[16,char])
  value.listenerFamily=0
  value.listenerExtra6=0
  replaceStartupOwner(pool,probe,value)

proc bindPrivateEngineProxy*(pool:BpfPool; proxy,engine:BpfOwnerReceipt):bool =
  ## Pin the owning instance's private proxy cgroup ID + scope into an unmodified
  ## HEV engine's closed BPF owner row so in-kernel 1-to-1 UDP relay pairing
  ## can only bind to this exact instance's private proxy sockets.
  if pool==nil or pool.handle==nil or proxy==nil or engine==nil or
      proxy==engine or proxy.pin.id==engine.pin.id or
      (proxy.policy.listenerChannels and 0xf0'u8)!=0x10'u8 or
      ((engine.policy.listenerChannels and 0xf0'u8) != 0x30'u8 and (engine.policy.listenerChannels and 0xf0'u8) != 0x40'u8) or
      not verifyClosedOwner(pool,engine):return false
  let peer=startupPeerReference(proxy)
  var value=engine.policy
  copyMem(addr value.congestion[0],unsafeAddr peer[0],16)
  var key=engine.pin.id
  if putRaw(pool.handle,0,addr key,addr value,1)!=0:return false
  engine.policy=value
  verifyClosedOwner(pool,engine)

proc publishLiveRelay*(pool:BpfPool; proxy,engine:BpfOwnerReceipt;
                       clientCookie,relayCookie,controlCookie:uint64;
                       clientPort,relayPort:uint16; token:uint32):bool =
  ## Publish one live runtime SOCKS5 UDP association on exact authenticated
  ## engine and 3proxy socket cookies. Strictly disjoint from startup probe.
  if pool==nil or pool.handle==nil or proxy==nil or engine==nil or
      proxy==engine or proxy.pin.id==engine.pin.id or
      not verifyOpenOwner(pool,proxy) or not verifyOpenOwner(pool,engine) or
      (proxy.policy.listenerChannels and 0xf0'u8)!=0x10'u8 or
      ((engine.policy.listenerChannels and 0xf0'u8) != 0x30'u8 and (engine.policy.listenerChannels and 0xf0'u8) != 0x40'u8) or
      (proxy.policy.listenerChannels and 2'u8)==0 or
      (engine.policy.listenerChannels and 2'u8)==0 or
      clientCookie==0 or relayCookie==0 or controlCookie==0 or
      clientCookie==relayCookie or controlCookie in [clientCookie,relayCookie] or
      clientPort==0 or relayPort==0 or clientPort==relayPort or
      token==0 or token>maxLiveRelayToken:return false
  let allowMappedEngine = (engine.policy.relatedErrors and privateMappedV4Loopback)!=0
  let allowMappedProxy = (proxy.policy.relatedErrors and privateMappedV4Loopback)!=0
  if (privateUdpCookieRaw(pool.handle,engine.pin.id,unsafeAddr engine.policy.scope[0],clientCookie,2)!=0 and
       (not allowMappedEngine or
        privateUdpCookieRaw(pool.handle,engine.pin.id,unsafeAddr engine.policy.scope[0],clientCookie,10)!=0)) or
      (privateUdpCookieRaw(pool.handle,proxy.pin.id,unsafeAddr proxy.policy.scope[0],relayCookie,2)!=0 and
       (not allowMappedProxy or
        privateUdpCookieRaw(pool.handle,proxy.pin.id,unsafeAddr proxy.policy.scope[0],relayCookie,10)!=0)):
    return false
  if setLiveRelayRaw(pool.handle,engine.pin.id,unsafeAddr engine.policy.scope[0],
      clientCookie,clientPort,relayPort,token,1)!=0:
    return false
  if setLiveRelayRaw(pool.handle,proxy.pin.id,unsafeAddr proxy.policy.scope[0],
      relayCookie,relayPort,clientPort,token,1)!=0:
    discard setLiveRelayRaw(pool.handle,engine.pin.id,unsafeAddr engine.policy.scope[0],
      clientCookie,clientPort,relayPort,token,0)
    return false
  true

proc revokeLiveRelay*(pool:BpfPool; proxy,engine:BpfOwnerReceipt;
                      clientCookie,relayCookie:uint64;
                      clientPort,relayPort:uint16; token:uint32):bool =
  if pool==nil or pool.handle==nil or proxy==nil or engine==nil or token==0 or token>maxLiveRelayToken:
    return false
  let a=setLiveRelayRaw(pool.handle,engine.pin.id,unsafeAddr engine.policy.scope[0],
    clientCookie,clientPort,relayPort,token,0)==0
  let b=setLiveRelayRaw(pool.handle,proxy.pin.id,unsafeAddr proxy.policy.scope[0],
    relayCookie,relayPort,clientPort,token,0)==0
  a or b

proc privateServiceBpfOverhead*(pool:BpfPool; pin:BpfOwnerPin; generation:string;
                               reservation:ReservationId; nofile:int):ResourceBudget =
  ## Owner readback proves actual links, map rows and the exact quota.
  ## The service's nofile allocation already covers its socket FDs;
  ## charge the broker's links and retained pin once, not those FDs again.
  ## This is physical accounting only, not service policy qualification.
  let owner=exactBpfOwner(pool,pin,generation,reservation)
  let actual=ownerInventory(pool,owner)
  check(nofile in 8..65536,"firewall.bpf","invalid private service descriptor allowance")
  let role=owner.policy.listenerChannels and 0xf0'u8
  let expected=privateSocketLimits(role,owner.policy.listenerChannels and 3'u8,uint32(nofile))
  check(role in [privateProxyRole,privateProbeRole,privateTproxyRole,privateTunnelRole] and
    actual.socketLimit==expected.total and actual.tcpSocketLimit==expected.tcp and
    actual.udpSocketLimit==expected.udp and owner.charge[capSessions]==0 and
    owner.charge[capTcpSessions]==0 and owner.charge[capUdpAssociations]==0,
    "firewall.bpf","private service socket allocation changed")
  # Compare physical limits/counters without adding them to the
  # already charged logical graph sessions.
  var verified=owner.charge
  verified[capSessions]=int64(expected.total)
  verified[capTcpSessions]=int64(expected.tcp)
  verified[capUdpAssociations]=int64(expected.udp)
  check(workloadResourcesMatch(actual,verified),"firewall.bpf","private service link or rate allocation changed")
  result[capBpfMapEntries]=owner.charge[capBpfMapEntries]
  result[capBpfLinks]=owner.charge[capBpfLinks]
  check(result[capBpfMapEntries]>0 and result[capBpfLinks]>0 and
    owner.charge[capReservedFds]==result[capBpfLinks]+1,
    "firewall.bpf","invalid private BPF descriptor allocation")
  result[capReservedFds]=result[capBpfLinks]+1
  for kind in workloadRateCaps:result[kind]=owner.charge[kind]

proc retainedBpfLinkIds*(pool:BpfPool; pin:BpfOwnerPin; generation:string;
                         reservation:ReservationId):array[maxKernelHooks,uint32] =
  ## A failing stage may already have attached some links. Record only
  ## kernel-verified identities from the retained receipt. Zero remains
  ## an unresolved durable intent, never a successful absence observation.
  if not hasBpfOwner(pool,pin.id):return
  let owner=exactBpfOwner(pool,pin,generation,reservation)
  for i in 0..<maxKernelHooks:
    if owner.links[i]>=3:
      var identity:uint32
      if linkIdRaw(pool.handle,cuint(i),owner.links[i],owner.pin.fd,
        owner.pin.device,owner.pin.id,addr identity)==0:
        result[i]=identity

proc socketDrainQuotaState(pool:BpfPool; owner:BpfOwnerReceipt):cint =
  result = -1
  var quota:BpfSocketCap
  case getQuotaRaw(pool.handle,owner.pin.id,addr quota)
  of 0:
    if not meteredQuota(owner.policy) or not validQuota(owner.policy,quota):return -1
    result = (if quota.live==0: 0.cint else: 1.cint)
  of 1:
    if not meteredQuota(owner.policy):
      # Absence of a quota is necessary for an unmetered role; its
      # cookie scope must still be empty. This is not a service-socket
      # drain proof: the independent service retirement is required.
      result = (if not owner.quotaAttempted and not owner.quotaPublished and not owner.quotaDeleteAttempted: 0.cint else: -1.cint)
    # Absence is expected only before an unsuccessful initial quota
    # publication (no socket owner could have opened) or after our own
    # recorded deletion attempt. A missing published quota is drift.
    result = (if owner.quotaDeleteAttempted or (not owner.quotaPublished and not owner.ownerInserted): 0.cint else: -1.cint)
  else:
    result = -1

proc awaitSocketDrain(pool:BpfPool; owner:BpfOwnerReceipt; deadline:int64):bool =
  # The cgroup is closed and empty but the final kernel socket release
  # callback can be asynchronous. Wait only within the enclosing
  # retirement transaction, never in the hot path or an idle monitor.
  var delay=1'i64
  while remainingMillis(deadline)>0:
    let quota=socketDrainQuotaState(pool,owner)
    if quota<0:return false
    if quota==0:
      let scope=socketScopeStateRaw(pool.handle,owner.pin.id,unsafeAddr owner.policy.scope[0],deadline)
      case scope
      of 0:
        let again=socketDrainQuotaState(pool,owner)
        if again<0:return false
        if again==0:
          return remainingMillis(deadline)>0 and
            cgroupRaw(owner.pin.fd,owner.pin.device,owner.pin.id,1)==0
      of 1,2:discard # live cookie or concurrent unrelated map mutation
      else:return false
    let left=remainingMillis(deadline)
    if left<=0:return false
    let rc=posix.poll(nil,Tnfds(0),cint(min(delay,left)))
    if rc<0 and errno!=EINTR:return false
    delay=min(delay*2,50'i64)
  false

proc retireClientBpf*(pool:BpfPool; id:uint64; deadline:int64):bool =
  ## Caller first closes independent H/E gates, stops the workload and
  ## revokes its sockets. A cgroup.events empty receipt is required
  ## before detachment. Never detach to recover an active workload.
  if pool==nil or pool.handle==nil or not pool.owners.hasKey(id):return false
  let owner=pool.owners[id]
  if not closeClientBpfGate(pool,id):return false
  if cgroupRaw(owner.pin.fd,owner.pin.device,id,1)!=0:return false
  # A release notification alone never frees the charge. The zero
  # counter AND the independent bounded cookie inventory must agree
  # before detaching the release hook or deleting the quota row.
  if not awaitSocketDrain(pool,owner,deadline):return false
  if not retainedPoolAccountingMatches(pool):return false
  # The fully verified closed state is now irrevocably retiring. A
  # subsequent retry may have fewer links than the prepared receipt.
  owner.prepared=false
  owner.quarantined=true
  var key=id
  for i in 0..<maxKernelHooks:
    if owner.links[i]>=3:
      if retireLinkRaw(pool.handle,cuint(i),owner.links[i],owner.pin.fd,
          owner.pin.device,id,addr owner.retiringLinks[i])!=0:return false
      let fd=owner.links[i]
      owner.links[i]= -1
      if posix.close(fd)!=0:return false
    if owner.requested[i] and absentRaw(pool.handle,cuint(i),owner.pin.fd,owner.pin.device,id)!=0:
      return false
    # Keep the link reservation until the exact object disappears. A
    # detached link with an unexpected surviving reference is not free.
    if owner.retiringLinks[i]!=0:
      if not awaitRetiredBpfObject(boLink,owner.retiringLinks[i],deadline):return false
      owner.retiringLinks[i]=0
  while owner.insertedPorts>0:
    if deleteRaw(pool.handle,2,addr owner.index.ports[owner.insertedPorts-1].key)!=0:return false
    dec owner.insertedPorts
  while owner.insertedAddresses>0:
    if deleteRaw(pool.handle,1,addr owner.index.addresses[owner.insertedAddresses-1].key)!=0:return false
    dec owner.insertedAddresses
  if owner.ownerInserted:
    if deleteRaw(pool.handle,0,addr key)!=0 or ownerAbsentRaw(pool.handle,id)!=0:return false
    owner.ownerInserted=false
  if verifyScopeRaw(pool.handle,unsafeAddr owner.index.scope[0],nil,0,nil,0)!=0:return false
  if owner.quotaAttempted:
    if not awaitSocketDrain(pool,owner,deadline):return false
    owner.quotaDeleteAttempted=true
    if deleteRaw(pool.handle,3,addr key)!=0 or quotaAbsentRaw(pool.handle,id)!=0:return false
    owner.quotaAttempted=false
  # Reconfirm absence before releasing the full retained charge, also
  # on a retry after the quota deletion has already succeeded.
  if not awaitSocketDrain(pool,owner,deadline) or not retainedPoolAccountingMatches(pool):return false
  let needs=retainedOwnerMapUse(owner)
  if posix.close(owner.pin.fd)!=0:return false
  owner.pin.fd= -1
  for i in 0..<maxBpfMaps:pool.used[i]-=needs[i]
  pool.owners.del(id)
  true

proc closeBpfPool*(pool:BpfPool; deadline:int64):bool =
  if pool==nil:return true
  if pool.owners.len!=0:return false
  for used in pool.used:
    if used!=0:return false
  if pool.handle!=nil:
    var inventory:BpfPoolInventory
    try:inventory=poolInventory(pool)
    except CatchableError:return false
    for id in inventory.maps:
      if id==0:return false
    pool.retiringMaps=inventory.maps
    pool.retiringPrograms=inventory.programs
    closeRaw(pool.handle)
    pool.handle=nil
  # A surviving mapless program is as significant as a surviving map.
  # Preserve the physical reservation until every recorded program and
  # map ID disappears, even when a foreign FD keeps it alive.
  for i in 0..<maxKernelHooks:
    if pool.retiringPrograms[i]!=0:
      if not awaitRetiredBpfObject(boProgram,pool.retiringPrograms[i],deadline):return false
      pool.retiringPrograms[i]=0
  for i in 0..<maxBpfMaps:
    if pool.retiringMaps[i]!=0:
      if not awaitRetiredBpfObject(boMap,pool.retiringMaps[i],deadline):return false
      pool.retiringMaps[i]=0
  true
