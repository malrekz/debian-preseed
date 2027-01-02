## First-generation native infrastructure transaction.
## The broker supplies an authenticated, exclusively owned parent cgroup,
## H namespace, service identities, exact trusted executables/LSM context,
## qualified task/resource models, and endpoint inventory. No client IPC
## can supply these inputs. The installed service must not be switched
## until the broker's input construction and workload admission are ready.
import std/[json,posix,sets,tables,strutils,net]
import native_deadlines
import managed_network_generation, managed_network_transport, managed_network_firewall
import managed_network_dns, managed_network_dns_owner, managed_network_dns_nft
import managed_network_bpf, managed_network_service_owner, managed_network_resolved
import managed_network_activation, managed_network_veth_tuning, managed_network_proxy, managed_network_proxy_owner

const dnsPrivateOwners=6
type
  BootstrapAccount* = object
    uid*,gid*:uint32
  BootstrapInputs* = object
    host*,parent*:ServicePin
    accounts*:array[dnsPrivateOwners,BootstrapAccount]
    privateAccounts*:PrivateServiceAccounts
    stubby*,dnsmasq*,sink*:cint
    appDataDir*,trustAnchor*:string
    allocations*,probes*:array[3,ServiceAllocation]
    poolCapacities*:array[maxBpfMaps,int]
    poolBudget*:ResourceBudget
    inventory*:TupleInventory
    hostStub*:string
    hostDualStack*:bool
    ipv4LoopbackReady*,ipv6LoopbackReady*:bool
    ulaPrefix*:UlaPrefix
    ulaState*:UlaPoolState
    dns6Address*:string
    dns6Ports*:array[2,int]
    resolved*:ResolvedOwner
  # Wait for an owned process event or the supplied absolute monotonic
  # deadline; true also permits the caller to re-observe on timer expiry.
  # False means cancellation or a failed event boundary.
  BootstrapWait* = proc(children:openArray[ServiceProcess]; deadline:int64):bool {.closure.}
  NativeBootstrap* {.acyclic.} = ref object
    store:ActivationStore
    # The current journal/desired policy and the originally allocated
    # infrastructure identities have distinct lifetimes.
    transaction*:string
    generation*:string
    recoveryDeadline*:int64
    infrastructureEpoch*,infrastructureGeneration*,poolGeneration*:string
    retainedCandidates*:Table[string,CandidateGeneration]
    ledger*:ResourceLedger
    poolId*,dnsId*,adminProxyId*:ReservationId
    pool*:BpfPool
    graph*:DnsGraphOwner
    nft:DnsNftOwner
    resolved:ResolvedOwner
    adminProxy:ServiceProcess
    adminProxyLeaf:ServiceCgroup
    adminProxyCreds:CredentialPair
    adminProxyClaims:seq[ResourceClaim]
    adminProxyReady*:bool
    host,parent:ServicePin
    dns6Address:string
    dns6Ports:array[2,int]
    dns6Receipt:uint64
    dns6Watch:cint
    dns6Attempted:bool
    leaves:array[dnsPrivateOwners,ServiceCgroup]
    identities:array[dnsPrivateOwners,DnsServiceIdentity]
    poolClaims,dnsClaims:seq[ResourceClaim]
    journalAttempted,resourcesRetired:bool
    dnsResourcesRetired,poolResourcesRetired:bool
    journaled*,prepared*,released*,quarantined*,retired*:bool
    failure*:string

proc ownerName(index:int):string =
  check(index in 0..<dnsPrivateOwners,"activation.bootstrap","invalid DNS owner")
  "dns-" & ["upstream","local","privacy"][index div 2] &
    (if index mod 2==0:"-service" else:"-probe")

proc leafRole(index:int):ServiceRole =
  if index div 2==0:srResolver else:srCache

proc dnsTag(transaction:string; reservation:ReservationId; index:int):string =
  serviceCgroupTag(transaction,reservation,leafRole(index),index)

proc poolIntents():seq[ResourceClaim] =
  for tag in ["owners","addresses","ports","socket-caps","socket-ids"]:
    result.add(ResourceClaim(kind:ckBpfMap,role:"shared-bpf",tag:tag))
  # Bootstrap requires every configured kernel hook. Each loaded program
  # has its own durable object ID, distinct from attached link IDs.
  for i in 0..<maxKernelHooks:
    result.add(ResourceClaim(kind:ckBpfProgram,role:"shared-bpf",tag:"program-" & $i))

proc dns6Prefix(address:string):UlaPrefix =
  let ip=parseIpAddress(address)
  check(ip.family==IpAddressFamily.IPv6 and $ip==address and ip.address_v6[0]==0xfd'u8,
    "dns.address6","invalid native service address")
  for i in 0..<result.len:result[i]=ip.address_v6[i]
  check(ulaDnsAddress(result)==ip,"dns.address6","foreign service lane")

proc dns6Intents(host:ServicePin; address:string):seq[ResourceClaim] =
  if address.len==0:return
  discard dns6Prefix(address)
  result.add(ResourceClaim(kind:ckAddress,role:"dns-service6",tag:address,
    scope:host.inode,device:host.device))
  result.add(ResourceClaim(kind:ckRoute,role:"dns-service6",tag:address,
    scope:host.inode,device:host.device))

proc dns6Claims(host:ServicePin; address:string; receipt:uint64):seq[ResourceClaim] =
  check((receipt shr 32) in 1'u64..uint64(high(int32)),"dns.address6","invalid loopback receipt")
  result=dns6Intents(host,address)
  check(result.len==2,"dns.address6","missing address/route intent")
  result[0].objectId=receipt
  result[1].objectId=receipt shr 32

proc dns6OwnershipRaw(ns:cint; device,inode:uint64; ula:ptr uint8; receipt:ptr uint64;
                      watch,mode:cint; deadline:int64):cint {.importc:"mn_dns_service6_ownership", cdecl.}

proc dns6Ownership(host:ServicePin; address:string; receipt:var uint64;
                   watch,mode:cint; deadline:int64):bool =
  var prefix=dns6Prefix(address)
  host.fd>=3 and host.inode!=0 and
    dns6OwnershipRaw(host.fd,host.device,host.inode,addr prefix[0],addr receipt,
      watch,mode,deadline)==0

proc dns6ProbeRetireRaw(ns:cint; device,inode:uint64; ula:ptr uint8; receipt:uint64;
                        localPort,privacyPort:cuint; deadline:int64):cint
  {.importc:"mn_dns_service6_retire_probes", cdecl.}

proc retireDns6ProbeFlows(host:ServicePin; address:string; receipt:uint64;
                          ports:array[2,int]; deadline:int64):bool =
  var prefix=dns6Prefix(address)
  host.fd>=3 and receipt!=0 and ports[0] in 1024..65535 and ports[1] in 1024..65535 and
    ports[0]!=ports[1] and dns6ProbeRetireRaw(host.fd,host.device,host.inode,addr prefix[0],receipt,
      cuint(ports[0]),cuint(ports[1]),deadline)==0

proc dns6SocketClaims(host:ServicePin; role:DnsOwnerRole; port:int;
                      cookies:tuple[tcp,udp:uint64]):seq[ResourceClaim] =
  check(role in {dorFrontendLocal,dorFrontendPrivacy} and port in 1024..65535,
    "dns.address6","invalid frontend socket identity")
  for (proto,cookie) in [("tcp6",cookies.tcp),("udp6",cookies.udp)]:
    result.add(ResourceClaim(kind:ckSocket,role:ownerName(2*ord(role)),tag:proto & "-" & $port,
      scope:host.inode,device:host.device,objectId:cookie))

proc recordedDns6Ports(intents:openArray[ResourceClaim]):array[2,int] =
  for intent in intents:
    if intent.kind!=ckSocket or not intent.tag.startsWith("tcp6-") or
        (intent.role=="host-resolved" and intent.tag=="tcp6-53"):continue
    let i=if intent.role==ownerName(2*ord(dorFrontendLocal)):0
      elif intent.role==ownerName(2*ord(dorFrontendPrivacy)):1 else: -1
    check(i>=0 and result[i]==0,"dns.address6","duplicate or foreign frontend port intent")
    let port=parseInt(intent.tag[5..^1])
    check(port in 1024..65535,"dns.address6","invalid frontend port intent")
    result[i]=port
  check(result==default(array[2,int]) or
    (result[0]!=0 and result[1]!=0 and result[0]!=result[1]),"dns.address6","incomplete frontend port intents")

proc qualifiedDns6Receipt*(state:NativeBootstrap):uint64 =
  check(state!=nil,"dns.address6","missing infrastructure owner")
  if state.dns6Address.len>0:
    check(state.dns6Attempted and state.dns6Receipt!=0,
      "dns.address6","unqualified native service address")
  state.dns6Receipt

proc hostExtraStubClaims(host:ServicePin; cookies:tuple[tcp,udp:uint64]):array[2,ResourceClaim] =
  [ResourceClaim(kind:ckSocket,role:"host-resolved",tag:"tcp6-53",
    scope:host.inode,device:host.device,objectId:cookies.tcp),
   ResourceClaim(kind:ckSocket,role:"host-resolved",tag:"udp6-53",
    scope:host.inode,device:host.device,objectId:cookies.udp)]

proc dnsIntents(transaction:string; reservation:ReservationId; inputs:BootstrapInputs;
                hooks:array[maxKernelHooks,bool]):seq[ResourceClaim] =
  for i in 0..<dnsPrivateOwners:
    let role=ownerName(i)
    let tag=dnsTag(transaction,reservation,i)
    result.add(ResourceClaim(kind:ckCgroup,role:role,tag:tag,
      scope:inputs.parent.inode,device:inputs.parent.device))
    for j in 0..<maxKernelHooks:
      if hooks[j]:
        result.add(ResourceClaim(kind:ckBpfLink,role:role,tag:"hook-" & $j,
          device:inputs.parent.device))
    if i mod 2==0:
      result.add(ResourceClaim(kind:ckService,role:role,tag:"leader"))
      for proto in ["tcp","udp"]:
        result.add(ResourceClaim(kind:ckSocket,role:role,tag:proto,
          scope:inputs.host.inode,device:inputs.host.device))
      if i>=2 and inputs.dns6Address.len>0 and inputs.dns6Ports[0]!=0:
        result.add(dns6SocketClaims(inputs.host,DnsOwnerRole(i div 2),inputs.dns6Ports[i div 2-1],
          (0'u64,0'u64)))
  result.add(ResourceClaim(kind:ckNftTable,role:"dns-host-gate",
    tag:dnsNftTableName(transaction),scope:inputs.host.inode,device:inputs.host.device))
  result.add(dns6Intents(inputs.host,inputs.dns6Address))
  result.add(ResourceClaim(kind:ckConfig,role:"host-resolved",tag:runtimeLeaf))
  result.add(ResourceClaim(kind:ckService,role:"host-resolved",tag:"leader"))
  for proto in ["tcp","udp"]:
    result.add(ResourceClaim(kind:ckSocket,role:"host-resolved",tag:proto,
      scope:inputs.host.inode,device:inputs.host.device))
  if inputs.hostDualStack:
    result.add(hostExtraStubClaims(inputs.host,(0'u64,0'u64)))

proc sameIntentSet(actual,expected:openArray[ResourceClaim]):bool =
  if actual.len!=expected.len:return false
  for claim in expected:
    if claim notin actual:return false
  true

proc preProjectionRecoveryEligible*(journal:ActivationJournal; host,parent:ServicePin):bool =
  ## The only supported post-mutation cold recovery is a first bootstrap
  ## that demonstrably never reached host resolver publication. The
  ## staging code writes both socket receipts for each of the three
  ## private services before attempting that publication.
  ## Empty receipts alone do not prove absence; the caller must also
  ## independently verify every kernel boundary and recorded object ID.
  if journal.phase notin {apApplying,apRecovery} or journal.previous.len!=0 or
      journal.rows.len!=2 or host.fd<3 or parent.fd<3:return false
  var inputs=BootstrapInputs(host:host,parent:parent)
  var hooks:array[maxKernelHooks,bool]
  for i in 0..<hooks.len:hooks[i]=true
  var poolSeen,dnsSeen=false
  for row in journal.rows:
    if not row.infrastructure or row.decision!=rdCreate or row.previous.len!=0 or
        row.oldClaims.len!=0 or row.replacement!=0:return false
    case row.infrastructureKind
    of ikBpfPool:
      if poolSeen or row.phase notin {arNewStaging,arNewPrepared} or
          not sameIntentSet(row.intents,poolIntents()):return false
      poolSeen=true
      for claim in row.newClaims:
        if claim.kind notin {ckBpfMap,ckBpfProgram} or claim.objectId==0:return false
    of ikDnsGraph:
      # Reconstruct the exact optional address intent, not the current
      # editable config or an inferred surviving prefix.
      for intent in row.intents:
        if intent.kind==ckAddress and intent.role=="dns-service6":
          if inputs.dns6Address.len!=0:return false
          try:discard dns6Prefix(intent.tag)
          except ValueError:return false
          inputs.dns6Address=intent.tag
        elif intent.kind==ckSocket and intent.role=="host-resolved" and
            intent.tag in ["tcp6-53","udp6-53"]:
          inputs.hostDualStack=true
      try:inputs.dns6Ports=recordedDns6Ports(row.intents)
      except ValueError:return false
      if dnsSeen or row.phase!=arNewStaging or
          not sameIntentSet(row.intents,dnsIntents(journal.transaction,row.reservation,inputs,hooks)):
        return false
      dnsSeen=true
      var privateSockets=0
      for claim in row.newClaims:
        if claim.kind==ckConfig or claim.role=="host-resolved":return false
        if claim.kind==ckSocket:inc privateSockets
      # Six verified private socket receipts are the last prerequisite
      # before resolver mutation. At that boundary the outcome is unknown.
      if privateSockets>=(if inputs.dns6Ports[0]!=0:10 else:6):return false
    else:return false
  poolSeen and dnsSeen

proc preProjectionRecoveryCgroups*(journal:ActivationJournal;
                                  host,parent:ServicePin):seq[ResourceClaim] =
  ## Reconstruct exactly the six intended DNS leaves. A missing receipt
  ## authorizes only an absence check; never infer identity from its name.
  check(preProjectionRecoveryEligible(journal,host,parent),
    "activation.recover","bootstrap not eligible for pre-projection recovery")
  for row in journal.rows:
    if row.infrastructureKind!=ikDnsGraph:continue
    for intent in row.intents:
      if intent.kind!=ckCgroup:continue
      var expected=intent
      for claim in row.newClaims:
        if claim.kind!=ckCgroup or claim.role!=intent.role or claim.tag!=intent.tag:continue
        check(expected.objectId==0 and claim.objectId!=0 and
          claim.scope==parent.inode and claim.device==parent.device,
          "activation.recover","invalid recorded cgroup identity")
        expected=claim
      result.add(expected)
    for claim in row.newClaims:
      if claim.kind==ckCgroup:
        check(claim in result,"activation.recover","foreign cgroup receipt")
      elif claim.kind==ckService:
        # A pidfd inode is not reopenable ownership after a broker crash.
        # Cold pre-projection cleanup can only terminate the exact pinned
        # recorded cgroup; a leader receipt must belong to that cgroup.
        var matched=false
        for leaf in result:
          if leaf.role==claim.role and leaf.objectId!=0 and leaf.objectId==claim.scope:
            matched=true
        check(matched and claim.tag=="leader" and claim.objectId!=0,
          "activation.recover","foreign DNS leader receipt")
  check(result.len==dnsPrivateOwners,"activation.recover","incomplete cgroup inventory")

proc preProjectionRecoveryTable*(journal:ActivationJournal;
                                host,parent:ServicePin):tuple[reservation:ReservationId,claim:ResourceClaim] =
  ## A matching table name is not ownership. Only the exact recorded
  ## handle under the pinned H namespace may authorize cold retirement.
  check(preProjectionRecoveryEligible(journal,host,parent),
    "activation.recover","bootstrap not eligible for pre-projection recovery")
  for row in journal.rows:
    if row.infrastructureKind!=ikDnsGraph:continue
    for intent in row.intents:
      if intent.kind!=ckNftTable:continue
      check(result.reservation==0,"activation.recover","duplicate DNS table intent")
      result=(reservation:row.reservation,claim:intent)
    for claim in row.newClaims:
      if claim.kind!=ckNftTable:continue
      check(result.reservation==row.reservation and result.claim.objectId==0 and
        claim.objectId!=0 and claim.role==result.claim.role and
        claim.tag==result.claim.tag and claim.scope==host.inode and claim.device==host.device,
        "activation.recover","foreign DNS table receipt")
      result.claim=claim
  check(result.reservation!=0 and result.claim.tag==dnsNftTableName(journal.transaction),
    "activation.recover","missing DNS table intent")

proc retirePreProjectionDns6*(journal:ActivationJournal; host,parent:ServicePin; deadline:int64):bool =
  ## Pre-projection recovery already closed H and stopped all recorded
  ## service leaves. A missing creation receipt can only prove absence.
  if not preProjectionRecoveryEligible(journal,host,parent):return false
  var address=""
  var receipt,route:uint64
  var ports:array[2,int]
  for row in journal.rows:
    if row.infrastructureKind!=ikDnsGraph:continue
    ports=recordedDns6Ports(row.intents)
    for intent in row.intents:
      if intent.kind==ckAddress and intent.role=="dns-service6":address=intent.tag
    for claim in row.newClaims:
      if claim.role!="dns-service6":continue
      if address.len==0 or claim.tag!=address or claim.scope!=host.inode or
          claim.device!=host.device or claim.objectId==0:return false
      case claim.kind
      of ckAddress:
        if receipt!=0:return false
        receipt=claim.objectId
      of ckRoute:
        if route!=0:return false
        route=claim.objectId
      else:return false
  if address.len==0:return receipt==0 and route==0
  if (receipt==0)!=(route==0) or (receipt!=0 and (receipt shr 32)!=route):return false
  if receipt!=0 and ports[0]!=0 and dns6Ownership(host,address,receipt,-1,1,deadline):
    if not retireDns6ProbeFlows(host,address,receipt,ports,deadline):return false
  dns6Ownership(host,address,receipt,-1,2,deadline)

proc poolReceipts(pool:BpfPool):seq[ResourceClaim] =
  let inventory=poolInventory(pool)
  let intents=poolIntents()
  for i,objectId in inventory.maps:
    check(objectId!=0,"activation.bootstrap","missing shared map identity")
    var claim=intents[i]
    claim.objectId=uint64(objectId)
    result.add(claim)
  for i,objectId in inventory.programs:
    check(objectId!=0,"activation.bootstrap","missing shared program identity")
    var claim=intents[maxBpfMaps+i]
    claim.objectId=uint64(objectId)
    result.add(claim)

proc linkReceipts(pool:BpfPool; receipt:BpfOwnerReceipt; index:int;
                  hooks:array[maxKernelHooks,bool]; opened=false):seq[ResourceClaim] =
  let inventory=ownerInventory(pool,receipt)
  check(inventory.gateOpen==opened,"activation.bootstrap","BPF owner gate differs from expected phase")
  for i,objectId in inventory.links:
    check(hooks[i]==(objectId!=0),"activation.bootstrap","incomplete BPF link receipt")
    if objectId!=0:
      result.add(ResourceClaim(kind:ckBpfLink,role:ownerName(index),tag:"hook-" & $i,
        scope:inventory.cgroupId,device:inventory.cgroupDevice,objectId:uint64(objectId)))

proc dnsLeaderReceipt(graph:DnsGraphOwner; role:DnsOwnerRole; deadline:int64):ResourceClaim =
  let identity=dnsRoleProcessIdentity(graph,role,deadline)
  ResourceClaim(kind:ckService,role:(if role==dorHost:"host-resolved" else:ownerName(2*ord(role))),
    tag:"leader",scope:identity.scope,device:identity.device,objectId:identity.inode)

proc remember(state:NativeBootstrap; id:ReservationId; claims:openArray[ResourceClaim]) =
  recordResourceReceipts(state.store,state.transaction,id,state.ledger,claims)
  if id==state.poolId:state.poolClaims.add(claims)
  else:state.dnsClaims.add(claims)

proc dnsBudget(candidate:CandidateGeneration; inputs:BootstrapInputs;
               hooks:array[maxKernelHooks,bool]):ResourceBudget =
  ## Charge the exact compiled tuple-index occupancy, not each map's
  ## full physical capacity again. All private role and probe task
  ## allocations are independently limited by the service owner.
  let dns=withDns6Address(candidate.dns,inputs.dns6Address)
  var enabled=0
  for hook in hooks:
    if hook:inc enabled
  check(enabled==maxKernelHooks,"activation.bootstrap","all DNS owner hooks required")
  result[capInstances]=1
  for i in 0..<dnsPrivateOwners:
    let role=DnsOwnerRole(i div 2)
    let probe=i mod 2!=0
    let allocation=if probe:inputs.probes[i div 2] else:inputs.allocations[i div 2]
    let charge=serviceCharge(allocation)
    checkReservation(result,charge,candidate.transport.globalLimits,"activation.bootstrap")
    for kind in ResourceKind:result[kind]+=charge[kind]
    let projection=if probe:
      compileDnsProbeOutbound(dns,candidate.firewall,role,inputs.inventory,
        candidate.transport.bounds.maxRules)
    else:
      compileDnsOwnerOutbound(dns,candidate.firewall,role,inputs.inventory,
        candidate.transport.bounds.maxRules)
    let tuples=compileBpfTupleIndex(projection,uint64(i+1),1048576)
    result[capBpfMapEntries]+=int64(1+tuples.addresses.len+tuples.ports.len)
    result[capBpfLinks]+=int64(enabled)
    result[capReservedFds]+=int64(enabled+1)
    # Leaf ownership holds its own duplicated parent, leaf, and event
    # descriptors; these do not belong to the child or the BPF link.
    result[capReservedFds]+=3
  checkReservation(default(ResourceBudget),result,candidate.transport.globalLimits,
    "activation.bootstrap")

proc checkInputs(candidate:CandidateGeneration; inputs:BootstrapInputs; deadline:int64) =
  check(candidate.transport.enabled and
    requiredInfrastructureKinds(candidate)=={ikDnsGraph,ikBpfPool} and
    inputs.host.fd>=3 and inputs.host.inode!=0 and inputs.parent.fd>=3 and
    inputs.parent.inode!=0 and inputs.stubby>=3 and
    inputs.dnsmasq>=3 and inputs.sink>=3 and
    inputs.inventory.complete and inputs.inventory.hostLocal and
    ((inputs.hostStub==hostStubAddress and inputs.ipv4LoopbackReady and inputs.inventory.ipv4Ready) or
     (inputs.hostStub==hostStubAddress6 and inputs.ipv6LoopbackReady and inputs.inventory.ipv6Ready and
      verifyResolvedStub6Vacant(inputs.resolved,deadline))) and
    (not inputs.hostDualStack or (inputs.hostStub==hostStubAddress and inputs.ipv6LoopbackReady and
      inputs.inventory.ipv6Ready and verifyResolvedStub6Vacant(inputs.resolved,deadline))) and
    verifyResolvedOwner(inputs.resolved,deadline),
    "activation.bootstrap","authenticated infrastructure inputs unavailable")
  discard pinnedCgroupPath(inputs.parent)
  var uids=initHashSet[uint32]()
  uids.incl(inputs.resolved.uid)
  for account in inputs.accounts:
    check(account.uid!=0 and account.gid!=0 and account.uid notin uids,
      "activation.bootstrap","invalid or reused service identity")
    uids.incl(account.uid)
  check(inputs.dns6Address.len==0 or (candidate.dns.applicationIpv6 and
    inputs.ulaState==upsClear and inputs.ipv6LoopbackReady and
    inputs.dns6Address == $ulaDnsAddress(inputs.ulaPrefix) and
    inputs.dns6Ports==[candidate.dns.cache.port,candidate.dns.privacyPort]),
    "activation.bootstrap","foreign IPv6 DNS address intent")
  check(inputs.appDataDir.len>0 and inputs.trustAnchor.len>0 and
    inputs.poolCapacities[0]>=dnsPrivateOwners,
    "activation.bootstrap","incomplete service or map allocation")
  # An enabled administrative proxy needs its independent owner row.
  # beginBootstrap also enforces this, before any kernel mutation.

proc waitRole(state:NativeBootstrap; role:DnsOwnerRole; wait:BootstrapWait; deadline:int64) =
  while remainingMillis(deadline)>0:
    case observeDnsRole(state.graph,role)
    of seExecuted:return
    of seFailed:reject("activation.bootstrap","DNS service startup failed")
    of sePending:
      # execStatus EOF proves exec, not bind/listen. INET_DIAG has no
      # readiness notification for a newly bound socket. Use a short
      # bounded startup-only resample, never an idle-daemon polling loop.
      check(wait(dnsGraphProcesses(state.graph),min(deadline,deadlineAfter(50))),
        "activation.bootstrap","DNS startup cancelled")
  reject("activation.bootstrap","DNS startup deadline expired")

proc waitProbe(state:NativeBootstrap; role:DnsOwnerRole; wait:BootstrapWait; deadline:int64) =
  while remainingMillis(deadline)>0:
    case observeDnsQualification(state.graph,role)
    of pwPassed:return
    of pwFailed,pwUncertain:reject("activation.bootstrap","DNS readiness failed")
    of pwPending:
      check(wait(dnsGraphProcesses(state.graph),deadline),"activation.bootstrap","DNS probe cancelled")
  reject("activation.bootstrap","DNS probe deadline expired")

proc closeBootstrapGates*(state:NativeBootstrap; deadline:int64):bool =
  ## Close all staged independent boundaries, even when a role has not
  ## yet been attached to the graph state machine. An uncertain stage
  ## retains its durable intent and exact available handles.
  if state==nil:return true
  # Revocation is irreversible for this generation. No caller may
  # continue admitting leases after any attempt to close its owners.
  state.released=false
  if state.dnsResourcesRetired:return true
  result=true
  # Include leaves created before a service/graph ACK. Revoke their
  # exact socket owners before any bounded nftables readback.
  for leaf in state.leaves:
    if leaf!=nil and leaf.pin.inode!=0 and hasBpfOwner(state.pool,leaf.pin.inode):
      try:
        if not closeClientBpfGate(state.pool,leaf.pin.inode):result=false
      except CatchableError:result=false
  try:
    if state.graph!=nil:
      if not closeDnsGraphGates(state.graph,deadline):result=false
    elif not closeDnsNft(state.nft,deadline):result=false
  except CatchableError:result=false
  if not result:state.quarantined=true

proc stopUncertainBootstrapChildren*(state:NativeBootstrap) =
  ## Revocation has already been attempted. Stop every known private
  ## service/probe leaf even if an earlier gate or journal operation
  ## failed. Do not remove any policy, cgroup, journal or ledger entry.
  stopUncertainDnsChildren(state.graph)
  for leaf in state.leaves:
    if leaf==nil or leaf.state!=scgPinned:continue
    try:discard terminateServiceCgroup(leaf)
    except CatchableError:discard

proc markRecovery(state:NativeBootstrap; deadline:int64) =
  state.quarantined=true
  discard closeBootstrapGates(state,deadline)
  # Ordinary failure records recovery before stopping owners. Storage
  # failure must not suppress independent emergency termination.
  if state.journaled:
    try:discard beginActivationRecovery(state.store,state.transaction)
    except CatchableError:discard
  stopUncertainBootstrapChildren(state)

proc stageNativePool(state:NativeBootstrap; candidate:CandidateGeneration; inputs:BootstrapInputs;
                     deadline:int64; stage:var string) =
  stage="pool-precheck"
  check(state.pool==nil and state.poolClaims.len==0 and
    remainingMillis(deadline)>0 and poolCandidatesAbsent(deadline),
    "activation.bootstrap","surviving shared BPF candidate")
  # All actual kernel mutations follow durable mutation authorization.
  stage="pool-create"
  state.pool=createBpfPool(state.ledger,candidate,state.poolId,
    inputs.poolCapacities)
  stage="pool-ack"
  remember(state,state.poolId,poolReceipts(state.pool))
  acknowledgeReplacement(state.store,state.transaction,state.poolId,state.ledger,state.poolClaims)

proc stageNativeDns(state:NativeBootstrap; candidate:CandidateGeneration; revision:CandidateRevision;
                    inputs:BootstrapInputs; wait:BootstrapWait; deadline:int64;
                    hooks:array[maxKernelHooks,bool]; budget:ResourceBudget; cancel:cint;
                    stage:var string) =
  stage="dns-precheck"
  check(state.graph==nil and state.nft==nil and state.dnsClaims.len==0 and
    remainingMillis(deadline)>0 and candidateCurrent(revision,candidate.digest),
    "activation.bootstrap","DNS staging owner or source changed")
  let dns=withDns6Address(candidate.dns,inputs.dns6Address)
  var nftIdentities:array[dnsOwners,DnsNftIdentity]
  stage="dns-cgroups"
  for i in 0..<dnsPrivateOwners:
    let tag=dnsTag(state.infrastructureEpoch,state.dnsId,i)
    state.leaves[i]=createServiceCgroup(inputs.parent,tag)
    let leaf=state.leaves[i]
    # Capture a pin only if the kernel returned the exact child under
    # our retained parent; a name alone never establishes ownership.
    if leaf.pin.fd>=3 and leaf.pin.inode!=0:
      let parentPath=pinnedCgroupPath(inputs.parent)
      let childPath=pinnedCgroupPath(leaf.pin)
      check(childPath.path==parentPath.path & "/" & tag and
        childPath.level==parentPath.level+1,"activation.bootstrap","service leaf identity changed")
      remember(state,state.dnsId,[ResourceClaim(kind:ckCgroup,role:ownerName(i),tag:tag,
        scope:inputs.parent.inode,device:leaf.pin.device,objectId:leaf.pin.inode)])
    check(leaf.state==scgPinned,"activation.bootstrap","service cgroup creation uncertain")
    state.identities[i]=DnsServiceIdentity(pin:leaf.pin,uid:inputs.accounts[i].uid,
      gid:inputs.accounts[i].gid)
    nftIdentities[i]=DnsNftIdentity(pin:leaf.pin,uid:inputs.accounts[i].uid)
  nftIdentities[dnsPrivateOwners]=DnsNftIdentity(pin:inputs.resolved.pin,uid:inputs.resolved.uid)
  stage="dns-nft"
  state.nft=prepareDnsNft(candidate,state.infrastructureEpoch,state.dnsId,inputs.host,nftIdentities,
    inputs.inventory,(if inputs.ulaState==upsClear:inputs.ulaPrefix else:default(UlaPrefix)),
    inputs.hostStub==hostStubAddress6 or inputs.hostDualStack,inputs.dns6Address)
  check((inputs.hostStub!=hostStubAddress6 and not inputs.hostDualStack) or
    verifyResolvedStub6Vacant(inputs.resolved,deadline),
    "activation.bootstrap","IPv6 stub ownership changed before firewall staging")
  let nftPrepared=stageDnsNft(state.nft,deadline)
  # Even an ACK/readback failure can leave an exact table handle. Its
  # marker and identity must survive the subsequent recovery transition.
  let table=dnsNftIntent(state.nft)
  let handle=dnsNftHandle(state.nft)
  if handle!=0:
    remember(state,state.dnsId,[ResourceClaim(kind:ckNftTable,role:"dns-host-gate",
      tag:table.table,scope:table.scope,device:table.device,objectId:handle)])
  check(nftPrepared and handle!=0,"activation.bootstrap","closed host DNS table unavailable")
  if inputs.dns6Address.len>0:
    stage="dns-address6"
    # The exact address and local route intent is durable and H's
    # reserved-pool deny is installed before the first address mutation.
    state.dns6Address=inputs.dns6Address
    state.dns6Ports=inputs.dns6Ports
    state.dns6Watch=cancel
    state.dns6Attempted=true
    let staged=dns6Ownership(inputs.host,state.dns6Address,state.dns6Receipt,cancel,0,deadline)
    if state.dns6Receipt!=0:
      remember(state,state.dnsId,dns6Claims(inputs.host,state.dns6Address,state.dns6Receipt))
    check(staged and state.dns6Receipt!=0,"dns.address6","native service address/route preparation uncertain")
  stage="dns-bpf"
  for i in 0..<dnsPrivateOwners:
    let pin=state.identities[i].pin
    let role=DnsOwnerRole(i div 2)
    let owner=BpfOwnerPin(fd:pin.fd,device:pin.device,id:pin.inode)
    try:
      state.identities[i].bpf=if i mod 2==0:
        stageDnsBpf(state.ledger,state.pool,owner,dns,candidate.firewall,role,
          inputs.inventory,candidate.transport.bounds.maxRules,candidate.digest,state.dnsId,budget)
      else:
        stageDnsProbeBpf(state.ledger,state.pool,owner,dns,candidate.firewall,role,
          inputs.inventory,candidate.transport.bounds.maxRules,candidate.digest,state.dnsId,budget)
    except CatchableError:
      let partial=retainedBpfLinkIds(state.pool,owner,candidate.digest,state.dnsId)
      var claims:seq[ResourceClaim]
      for j,identity in partial:
        if identity!=0:
          claims.add(ResourceClaim(kind:ckBpfLink,role:ownerName(i),tag:"hook-" & $j,
            scope:pin.inode,device:pin.device,objectId:uint64(identity)))
      if claims.len>0:remember(state,state.dnsId,claims)
      raise
    remember(state,state.dnsId,linkReceipts(state.pool,state.identities[i].bpf,i,hooks))
  stage="dns-graph"
  state.graph=prepareDnsGraph(state.ledger,state.dnsId,candidate,inputs.host,
    state.pool,state.nft,inputs.resolved,inputs.allocations,inputs.probes,inputs.inventory,
    inputs.hostStub,inputs.ipv4LoopbackReady,deadline,inputs.dns6Address,inputs.hostDualStack)
  stage="dns-roles"
  for role in {dorUpstream, dorFrontendLocal, dorFrontendPrivacy}:
    let i=2*ord(role)
    check(candidateCurrent(revision,candidate.digest),"activation.bootstrap","source changed during startup")
    startDnsRole(state.graph,role,state.identities[i],
      (if role==dorUpstream:inputs.stubby else:inputs.dnsmasq),inputs.sink,
      inputs.appDataDir,inputs.trustAnchor)
    waitRole(state,role,wait,deadline)
    remember(state,state.dnsId,[dnsLeaderReceipt(state.graph,role,deadline)])
    startDnsQualification(state.graph,role,state.identities[i+1],inputs.sink)
    waitProbe(state,role,wait,deadline)
    let sockets=dnsRoleListenerIdentity(state.graph,role,deadline)
    remember(state,state.dnsId,[
      ResourceClaim(kind:ckSocket,role:ownerName(i),tag:"tcp",scope:inputs.host.inode,
        device:inputs.host.device,objectId:sockets.tcp),
      ResourceClaim(kind:ckSocket,role:ownerName(i),tag:"udp",scope:inputs.host.inode,
        device:inputs.host.device,objectId:sockets.udp)])
    if role!=dorUpstream and inputs.dns6Address.len>0:
      remember(state,state.dnsId,dns6SocketClaims(inputs.host,role,
        state.dns6Ports[ord(role)-1],dnsRoleListener6Identity(state.graph,role,deadline)))
  if state.dns6Address.len>0:
    check(verifyDnsGraphListeners(state.graph,deadline) and verifyDnsNft(state.nft,deadline) and
      retireDns6ProbeFlows(state.host,state.dns6Address,state.dns6Receipt,state.dns6Ports,deadline),
      "dns.address6","startup probe flow retirement uncertain")
  # Publication is separated from activation so even a failed reload
  # cannot lose the generated runtime file's ownership identity.
  stage="dns-projection"
  try:stageDnsHostProjection(state.graph,candidate)
  finally:
    let file=dnsHostProjectionIdentity(state.graph)
    if file.inode!=0:
      remember(state,state.dnsId,[ResourceClaim(kind:ckConfig,role:"host-resolved",tag:runtimeLeaf,
        device:file.device,objectId:file.inode)])
  stage="dns-activate"
  check(activateDnsHostProjection(state.graph,candidate,cancel),
    "activation.bootstrap","host resolver projection not qualified")
  let hostSockets=dnsHostStubIdentity(state.graph,deadline)
  remember(state,state.dnsId,[
    dnsLeaderReceipt(state.graph,dorHost,deadline),
    ResourceClaim(kind:ckSocket,role:"host-resolved",tag:"tcp",scope:inputs.host.inode,
      device:inputs.host.device,objectId:hostSockets.tcp),
    ResourceClaim(kind:ckSocket,role:"host-resolved",tag:"udp",scope:inputs.host.inode,
      device:inputs.host.device,objectId:hostSockets.udp)])
  if inputs.hostDualStack:
    remember(state,state.dnsId,hostExtraStubClaims(inputs.host,dnsHostStubExtraIdentity(state.graph,deadline)))
  stage="dns-verify"
  check(setDnsHostReleaseGate(state.graph,candidate,deadline,false) and
    verifyDnsGraph(state.graph,candidate,deadline,false) and
    candidateCurrent(revision,candidate.digest),"activation.bootstrap","host graph not prepared")
  stage="dns-ack"
  acknowledgeReplacement(state.store,state.transaction,state.dnsId,state.ledger,state.dnsClaims)

  state.prepared=true

proc stageAdminHttpProxy*(state:NativeBootstrap; candidate:CandidateGeneration;
                          inputs:BootstrapInputs; wait:BootstrapWait; deadline:int64)

proc prepareNativeBootstrap*(state:var NativeBootstrap; store:ActivationStore;
                             candidate:CandidateGeneration; revision:CandidateRevision;
                             inputs:BootstrapInputs; wait:BootstrapWait; deadline:int64;
                             cancel:cint= -1):bool =
  ## The native broker must prove fresh H admission closure and absence
  ## of old owned resources BEFORE invoking this function. Do not use
  ## this first-generation path as an in-place migration or reload.
  check(state==nil and wait!=nil,"activation.bootstrap","bootstrap already owned")
  state=NativeBootstrap(store:store,generation:candidate.digest,resolved:inputs.resolved,
    infrastructureGeneration:candidate.digest,poolGeneration:candidate.digest,
    host:inputs.host,parent:inputs.parent)
  state.retainedCandidates[candidate.digest]=cloneCandidateGeneration(candidate)
  var stage="candidate-current"
  try:
    check(candidateCurrent(revision,candidate.digest),"activation.bootstrap","source changed")
    stage="check-inputs"
    checkInputs(candidate,inputs,deadline)
    stage="reserve-budget"
    let hooks=configuredBpfHooks(candidate.firewall.bpf)
    let budget=dnsBudget(candidate,inputs,hooks)
    state.poolId=reserveInfrastructure(state.ledger,candidate,ikBpfPool,inputs.poolBudget)
    state.dnsId=reserveInfrastructure(state.ledger,candidate,ikDnsGraph,budget,state.poolId)
    state.transaction=newActivationTransaction()
    state.infrastructureEpoch=state.transaction
    let owners=[
      BootstrapOwner(reservation:state.poolId,kind:ikBpfPool,intents:poolIntents()),
      BootstrapOwner(reservation:state.dnsId,kind:ikDnsGraph,
        intents:dnsIntents(state.infrastructureEpoch,state.dnsId,inputs,hooks))]
    stage="begin-bootstrap"
    state.journalAttempted=true
    discard beginBootstrap(store,state.ledger,candidate,revision,state.transaction,owners)
    state.journaled=true
    # Prove absence before authorizing first mutation. The actual
    # pool owner rechecks this before loading its kernel objects.
    stage="pool-candidates-absent"
    check(poolCandidatesAbsent(deadline),"activation.bootstrap","surviving shared BPF candidate")
    stage="start-mutation"
    startBootstrapMutation(store,state.transaction,revision)
    stageNativePool(state,candidate,inputs,deadline,stage)
    stageNativeDns(state,candidate,revision,inputs,wait,deadline,hooks,budget,cancel,stage)
    stage="admin-proxy"
    stageAdminHttpProxy(state,candidate,inputs,wait,deadline)
    true
  except CatchableError:
    # Log only a static stage label; never expose vendor/configuration strings.
    stderr.writeLine("managed-veth-broker: native infrastructure preparation failed stage=" & stage)
    state.failure="native infrastructure preparation failed"
    markRecovery(state,deadlineAfter(candidate.transport.lifecycle.rollbackMs))
    false

proc prepareNativeReplacement*(state:NativeBootstrap; candidate:CandidateGeneration;
                               revision:CandidateRevision; inputs:BootstrapInputs;
                               wait:BootstrapWait; deadline:int64; replacePool:bool;
                               cancel:cint= -1):bool =
  ## The old DNS reservation (and pool, if affected) has been retired
  ## inside this same journal. New kernel mutations use fresh physical
  ## reservation IDs; no fresh-bootstrap marker or second owner.
  if state==nil or state.released or state.prepared or state.quarantined or wait==nil:return false
  var stage="replace-journal"
  try:
    let journal=readActivationJournal(state.store)
    check(journal.transaction==state.transaction and journal.previous==state.generation and
      journal.target==candidate.digest and journal.phase==apApplying and
      candidateCurrent(revision,candidate.digest),"activation.replace","replacement transaction changed")
    stage="replace-check-inputs"
    checkInputs(candidate,inputs,deadline)
    let oldDns=state.dnsId
    let oldPool=state.poolId
    check(state.graph==nil and state.nft==nil and reservationAbsent(state.ledger,oldDns),
      "activation.replace","previous DNS owner still present")
    stage="replace-reserve"
    let hooks=configuredBpfHooks(candidate.firewall.bpf)
    let budget=dnsBudget(candidate,inputs,hooks)
    if replacePool:
      check(state.pool==nil and reservationAbsent(state.ledger,oldPool),
        "activation.replace","previous shared pool still present")
      state.poolId=reserveInfrastructure(state.ledger,candidate,ikBpfPool,inputs.poolBudget)
      state.poolGeneration=candidate.digest
      state.poolResourcesRetired=false
      recordReplacementIntent(state.store,state.transaction,oldPool,state.poolId,state.ledger,poolIntents())
    else:
      check(infrastructurePresent(state.ledger,oldPool,ikBpfPool,state.poolGeneration,rpActive) and
        poolReceipts(state.pool)==state.poolClaims and poolInventory(state.pool).reservation==oldPool and
        state.retainedCandidates.hasKey(state.poolGeneration) and
        equivalentInfrastructure(state.retainedCandidates[state.poolGeneration],candidate,ikBpfPool),
        "activation.replace","retained shared pool identity or policy changed")
    state.dnsId=reserveInfrastructure(state.ledger,candidate,ikDnsGraph,budget,state.poolId)
    state.dnsResourcesRetired=false
    state.infrastructureEpoch=state.transaction
    state.infrastructureGeneration=candidate.digest
    state.retainedCandidates[candidate.digest]=cloneCandidateGeneration(candidate)
    state.resolved=inputs.resolved
    state.host=inputs.host
    state.parent=inputs.parent
    recordReplacementIntent(state.store,state.transaction,oldDns,state.dnsId,state.ledger,
      dnsIntents(state.infrastructureEpoch,state.dnsId,inputs,hooks))
    check(candidateCurrent(revision,candidate.digest) and remainingMillis(deadline)>0,
      "activation.replace","replacement source or deadline changed")
    if replacePool:stageNativePool(state,candidate,inputs,deadline,stage)
    stageNativeDns(state,candidate,revision,inputs,wait,deadline,hooks,budget,cancel,stage)
    stage="admin-proxy"
    stageAdminHttpProxy(state,candidate,inputs,wait,deadline)
    true
  except CatchableError:
    stderr.writeLine("managed-veth-broker: native replacement preparation failed stage=" & stage)
    state.failure="native replacement preparation failed"
    markRecovery(state,deadline)
    false

proc sampleBootstrapResources*(state:NativeBootstrap; inputs:BootstrapInputs;
                               deadline:int64):JsonNode =
  ## Called after the administrative owner has verified the whole graph.
  ## Report exactly the existing cgroup leaves, not global process scans.
  if state==nil or not state.released or state.quarantined or state.retired:return newJNull()
  result= %*{"generation":state.generation,"broker":sampleBrokerResources(state.parent,deadline)}
  var owners=newJObject()
  for i,leaf in state.leaves:
    if leaf==nil or leaf.state!=scgPinned:
      owners[ownerName(i)]=newJNull()
      continue
    let probe=i mod 2!=0
    let allocation=if probe:inputs.probes[i div 2] else:inputs.allocations[i div 2]
    var row=sampleOwnedResources(leaf.pin,deadline)
    row["nofile_limit"]= %allocation.nofile
    row["nofile_evidence"]= %(if probe:"verified_at_probe_execution" else:"verified_service_limit")
    owners[ownerName(i)]=row
  result["dns_owners"]=owners

proc nativeDnsHostTableReceipt*(state:NativeBootstrap):ResourceClaim =
  check(state!=nil and state.nft!=nil,"activation.bootstrap","missing DNS table owner")
  let table=dnsNftIntent(state.nft)
  check(table.scope==state.host.inode and table.device==state.host.device and
    table.table==dnsNftTableName(state.infrastructureEpoch) and
    table.marker==dnsNftMarker(state.infrastructureEpoch,state.dnsId) and
    dnsNftHandle(state.nft)!=0,"activation.bootstrap","DNS table identity changed")
  ResourceClaim(kind:ckNftTable,role:"dns-host-gate",tag:table.table,
    scope:table.scope,device:table.device,objectId:dnsNftHandle(state.nft))

proc nativeInfrastructureClaims*(state:NativeBootstrap; candidate:CandidateGeneration;
                                 deadline:int64; hostOpened:bool):Table[ReservationId,seq[ResourceClaim]] =
  ## Reconstruct all durable identities independently of the current
  ## journal phase. Retained infrastructure is read back under its
  ## original immutable generation, not relabelled to the desired one.
  check(state!=nil and state.prepared and not state.retired and not state.quarantined and
    state.retainedCandidates.hasKey(state.infrastructureGeneration) and
    state.retainedCandidates.hasKey(state.poolGeneration),
    "activation.bootstrap","missing original infrastructure generation")
  check(state.retainedCandidates[state.infrastructureGeneration].digest==state.infrastructureGeneration and
    state.retainedCandidates[state.poolGeneration].digest==state.poolGeneration and
    (state.retainedCandidates[state.infrastructureGeneration].digest==candidate.digest or
      equivalentInfrastructure(state.retainedCandidates[state.infrastructureGeneration],candidate,ikDnsGraph)) and
    (state.retainedCandidates[state.poolGeneration].digest==candidate.digest or
      equivalentInfrastructure(state.retainedCandidates[state.poolGeneration],candidate,ikBpfPool)),
    "activation.bootstrap","incompatible retained infrastructure")
  check(verifyBrokerResources(state.parent,candidate.transport.globalLimits[capBpfMemory],
    candidate.transport.cpu[cpuBroker],candidate.transport.memoryHigh[cpuBroker]) and
    verifyDnsGraph(state.graph,state.retainedCandidates[state.infrastructureGeneration],deadline,hostOpened) and
    verifyDnsNft(state.nft,deadline) and poolReceipts(state.pool)==state.poolClaims and
    poolInventory(state.pool).reservation==state.poolId,
    "activation.bootstrap","shared owner identity changed")
  let parentPath=pinnedCgroupPath(state.parent)
  var claims:seq[ResourceClaim]
  for i,leaf in state.leaves:
    check(leaf!=nil and leaf.state==scgPinned and
      leaf.tag==dnsTag(state.infrastructureEpoch,state.dnsId,i),
      "activation.bootstrap","service cgroup identity changed")
    let path=pinnedCgroupPath(leaf.pin)
    check(path.path==parentPath.path & "/" & leaf.tag and path.level==parentPath.level+1,
      "activation.bootstrap","service cgroup moved")
    claims.add(ResourceClaim(kind:ckCgroup,role:ownerName(i),tag:leaf.tag,
      scope:state.parent.inode,device:leaf.pin.device,objectId:leaf.pin.inode))
  claims.add(nativeDnsHostTableReceipt(state))
  if state.dns6Address.len>0:
    # Read the actual address and local route even with live leases in
    # other lanes. The broker separately checks the complete pool.
    check(state.dns6Attempted and state.dns6Receipt!=0 and
      state.dns6Address == $ulaDnsAddress(reservedUlaPrefix(state.nft)) and
      dns6Ownership(state.host,state.dns6Address,state.dns6Receipt,-1,1,deadline),
      "dns.address6","native service address receipt changed")
    claims.add(dns6Claims(state.host,state.dns6Address,state.dns6Receipt))
  let hooks=configuredBpfHooks(state.retainedCandidates[state.infrastructureGeneration].firewall.bpf)
  for i,identity in state.identities:
    let inventory=ownerInventory(state.pool,identity.bpf)
    check(inventory.cgroupId==state.leaves[i].pin.inode and
      inventory.cgroupDevice==state.leaves[i].pin.device and
      inventory.generation==state.infrastructureGeneration and inventory.reservation==state.dnsId,
      "activation.bootstrap","BPF owner no longer belongs to generation")
    claims.add(linkReceipts(state.pool,identity.bpf,i,hooks,i mod 2==0))
  for role in {dorUpstream, dorFrontendLocal, dorFrontendPrivacy}:
    claims.add(dnsLeaderReceipt(state.graph,role,deadline))
    let sockets=dnsRoleListenerIdentity(state.graph,role,deadline)
    claims.add(ResourceClaim(kind:ckSocket,role:ownerName(2*ord(role)),tag:"tcp",
      scope:state.host.inode,device:state.host.device,objectId:sockets.tcp))
    claims.add(ResourceClaim(kind:ckSocket,role:ownerName(2*ord(role)),tag:"udp",
      scope:state.host.inode,device:state.host.device,objectId:sockets.udp))
    if role!=dorUpstream and state.dns6Address.len>0:
      claims.add(dns6SocketClaims(state.host,role,state.dns6Ports[ord(role)-1],
        dnsRoleListener6Identity(state.graph,role,deadline)))
  let file=dnsHostProjectionIdentity(state.graph)
  claims.add(ResourceClaim(kind:ckConfig,role:"host-resolved",tag:runtimeLeaf,
    device:file.device,objectId:file.inode))
  let hostSockets=dnsHostStubIdentity(state.graph,deadline)
  claims.add(dnsLeaderReceipt(state.graph,dorHost,deadline))
  claims.add(ResourceClaim(kind:ckSocket,role:"host-resolved",tag:"tcp",scope:state.host.inode,
    device:state.host.device,objectId:hostSockets.tcp))
  claims.add(ResourceClaim(kind:ckSocket,role:"host-resolved",tag:"udp",scope:state.host.inode,
    device:state.host.device,objectId:hostSockets.udp))
  if dnsGraphHostDualStack(state.graph):
    claims.add(hostExtraStubClaims(state.host,dnsHostStubExtraIdentity(state.graph,deadline)))
  check(claims==state.dnsClaims and remainingMillis(deadline)>0,
    "activation.bootstrap","infrastructure receipt or deadline changed")
  result[state.poolId]=state.poolClaims
  result[state.dnsId]=claims

proc verifyNativeBootstrap*(state:NativeBootstrap; candidate:CandidateGeneration;
                            deadline:int64; hostOpened:bool):bool =
  result = false
  if state==nil or state.generation!=candidate.digest:return false
  try:
    let actual=nativeInfrastructureClaims(state,candidate,deadline,hostOpened)
    if state.released and not verifyReleasedInfrastructure(state.store,state.transaction,
        state.generation,state.ledger,actual):return false
    result = remainingMillis(deadline)>0
  except CatchableError:result = false

proc commitNativeActivation*(state:NativeBootstrap; candidate:CandidateGeneration;
                             revision:CandidateRevision; deadline:int64;
                             newPool,newDns:bool):bool =
  ## The enclosing coordinator has quiesced admission, verified retained
  ## workloads and acknowledged every old-owner transition. Release
  ## only freshly prepared owners; retained physical grants stay intact.
  result = false
  if state==nil or not state.prepared or state.released or state.quarantined:return false
  try:
    let actual=nativeInfrastructureClaims(state,candidate,deadline,not newDns)
    check(candidateCurrent(revision,candidate.digest) and remainingMillis(deadline)>0,
      "activation.bootstrap","infrastructure drift before commit")
    commitActivation(state.store,state.transaction,revision,state.ledger)
    if newPool:
      authorizeRelease(state.store,state.transaction,state.poolId,revision,state.ledger,actual[state.poolId])
      confirmInfrastructureReady(state.ledger,state.poolId,state.poolGeneration)
      acknowledgeReleased(state.store,state.transaction,state.poolId,revision,state.ledger,actual[state.poolId])
    if newDns:
      authorizeRelease(state.store,state.transaction,state.dnsId,revision,state.ledger,actual[state.dnsId])
      check(candidateCurrent(revision,candidate.digest) and remainingMillis(deadline)>0 and
        setDnsHostReleaseGate(state.graph,candidate,deadline,true),
        "activation.bootstrap","host resolver release failed")
      let opened=nativeInfrastructureClaims(state,candidate,deadline,true)
      check(opened==actual and candidateCurrent(revision,candidate.digest),
        "activation.bootstrap","released owner inventory changed")
      confirmInfrastructureReady(state.ledger,state.dnsId,state.infrastructureGeneration)
      acknowledgeReleased(state.store,state.transaction,state.dnsId,revision,state.ledger,opened[state.dnsId])
    check(remainingMillis(deadline)>0 and candidateCurrent(revision,candidate.digest),
      "activation.bootstrap","commit deadline or source changed")
    finishActivation(state.store,state.transaction,revision,state.ledger)
    state.generation=candidate.digest
    state.released=true
    result = true
  except CatchableError:
    state.failure="native infrastructure commit failed"
    markRecovery(state,deadline)
    result = false

proc commitNativeBootstrap*(state:NativeBootstrap; candidate:CandidateGeneration;
                            revision:CandidateRevision; deadline:int64):bool =
  commitNativeActivation(state,candidate,revision,deadline,true,true)

proc retirementLedgerMatches(state:NativeBootstrap):bool =
  # A bootstrap must never retire infrastructure still referenced by a
  # live, preparing, retiring or quarantined workload reservation.
  result = false
  var expected:seq[ReservationId]
  for pair in [(state.poolId,ikBpfPool),(state.dnsId,ikDnsGraph)]:
    let (id,kind)=pair
    if id==0 or reservationAbsent(state.ledger,id):continue
    var matched=false
    let generation=if kind==ikBpfPool:state.poolGeneration else:state.infrastructureGeneration
    for phase in ReservationPhase:
      if infrastructurePresent(state.ledger,id,kind,generation,phase):
        matched=true
    if not matched:return false
    expected.add(id)
  result = ledgerInventoryMatches(state.ledger,expected)

proc retirementJournalMatches(state:NativeBootstrap; journal:ActivationJournal):bool =
  # The journal can retain a workload even after its in-memory charge
  # was released, e.g. a failed liveRetirementComplete publication.
  # Preserve those rows and their parent owners for exact recovery.
  if journal.transaction!=state.transaction or journal.target!=state.generation or
      journal.previous.len!=0 or journal.rows.len!=2 or
      state.poolId==0 or state.dnsId==0 or state.poolId==state.dnsId:return false
  var seen:set[InfrastructureKind]
  for row in journal.rows:
    let generation=if row.infrastructureKind==ikBpfPool:state.poolGeneration else:state.infrastructureGeneration
    if not row.infrastructure or row.decision!=rdCreate or
        row.oldClaims.len!=0 or row.replacement!=0 or row.infrastructureKind in seen or
        (if row.previous.len==0:journal.target else:row.previous)!=generation or
        (row.previous.len!=0 and row.phase!=arReleased):return false
    case row.infrastructureKind
    of ikBpfPool:
      if row.reservation!=state.poolId:return false
    of ikDnsGraph:
      if row.reservation!=state.dnsId:return false
    else:return false
    seen.incl(row.infrastructureKind)
  seen=={ikBpfPool,ikDnsGraph}

proc retireNativeDnsResources(state:NativeBootstrap; wait:BootstrapWait; deadline:int64) =
  ## Shared physical teardown, used only after the encompassing
  ## coordinator has authorized old-owner retirement.
  if state.dnsResourcesRetired:return
  # The closed, journalled graph can include leaves whose launch ACK
  # never arrived. Request every leaf's termination before any resolver
  # reload or population wait, including leaves not in graph.roles.
  var requested=true
  for leaf in state.leaves:
    try:
      if not terminateServiceCgroup(leaf):requested=false
    except CatchableError:requested=false
  if state.graph!=nil:
    while true:
      case retireDnsGraph(state.graph,deadline)
      of stRetired:break
      of stUncertain:reject("activation.bootstrap","DNS process retirement uncertain")
      of stPending:
        check(remainingMillis(deadline)>0 and wait(dnsGraphProcesses(state.graph),deadline),
          "activation.bootstrap","DNS retirement expired")
  # A missing process receipt is not evidence that a cgroup is
  # empty. Do not remove the independent host fence until every
  # created leaf has a verified empty/absent population.
  var empty=requested
  var pending=state.leaves.len
  for leaf in state.leaves:
    let left=remainingMillis(deadline) div int64(max(1,pending))
    let limit=if left<=0:min(deadline,monotonicMillis())
              else:min(deadline,deadlineAfter(int(min(left,300000'i64))))
    dec pending
    try:
      if not awaitServiceCgroupEmpty(leaf,limit):empty=false
    except CatchableError:empty=false
  check(empty,"activation.bootstrap","DNS service population retirement uncertain")
  # Preserve the closed H gate and the exact cgroup paths until every
  # BPF owner has independently retired its sockets and links.
  for leaf in state.leaves:
    if leaf==nil:continue
    if leaf.pin.inode!=0 and hasBpfOwner(state.pool,leaf.pin.inode):
      check(retireClientBpf(state.pool,leaf.pin.inode,deadline),"activation.bootstrap","BPF owner retirement uncertain")
  if state.dns6Attempted:
    if state.dns6Receipt!=0 and state.dns6Ports[0]!=0 and
        dns6Ownership(state.host,state.dns6Address,state.dns6Receipt,-1,1,deadline):
      check(retireDns6ProbeFlows(state.host,state.dns6Address,state.dns6Receipt,
        state.dns6Ports,deadline),"dns.address6","native probe flow retirement uncertain")
    check(dns6Ownership(state.host,state.dns6Address,state.dns6Receipt,
      state.dns6Watch,2,deadline),"dns.address6","native service address retirement uncertain")
    state.dns6Attempted=false
    state.dns6Address=""
    state.dns6Ports=default(array[2,int])
    state.dns6Receipt=0
  check(retireDnsNft(state.nft,deadline),"activation.bootstrap","host table retirement uncertain")
  for leaf in state.leaves:
    if leaf==nil:continue
    check(retireServiceCgroup(leaf)==stRetired,"activation.bootstrap","service leaf retirement uncertain")
  if state.dnsId!=0 and not reservationAbsent(state.ledger,state.dnsId):
    beginInfrastructureRetirement(state.ledger,state.dnsId)
    confirmInfrastructureRetired(state.ledger,state.dnsId)
  state.dnsResourcesRetired=true

proc retireNativePoolResources(state:NativeBootstrap; deadline:int64) =
  if state.poolResourcesRetired:return
  check(closeBpfPool(state.pool,deadline),"activation.bootstrap","shared BPF pool still owned")
  if state.poolId!=0 and not reservationAbsent(state.ledger,state.poolId):
    beginInfrastructureRetirement(state.ledger,state.poolId)
    confirmInfrastructureRetired(state.ledger,state.poolId)
  state.poolResourcesRetired=true

proc retireAdminHttpProxy*(state:NativeBootstrap; wait:BootstrapWait; deadline:int64):bool

proc retireNativeReplacement*(state:NativeBootstrap; active:CandidateGeneration;
                              wait:BootstrapWait; deadline:int64; replacePool:bool):bool =
  ## No affected workload may retain the old H/DNS boundary. A pool
  ## replacement requires retirement of every attached owner first.
  result = false
  if state==nil or not state.prepared or state.quarantined or wait==nil:return false
  try:
    check(retireAdminHttpProxy(state,wait,deadline),"activation.replace","admin HTTP proxy retirement uncertain")
    let journal=readActivationJournal(state.store)
    check(journal.transaction==state.transaction and journal.previous==state.generation and
      journal.phase in {apPrepared,apApplying},
      "activation.replace","old retirement transaction unavailable")
    let receipts=nativeInfrastructureClaims(state,active,deadline,true)
    var dnsFound,poolFound:bool
    for row in journal.rows:
      if row.infrastructure:
        case row.infrastructureKind
        of ikDnsGraph:
          check(not dnsFound and row.reservation==state.dnsId and row.phase==arPending and
            row.decision==rdReplace,"activation.replace","DNS retirement intent changed")
          dnsFound=true
        of ikBpfPool:
          check(not poolFound and row.reservation==state.poolId and row.phase==arPending and
            row.decision==(if replacePool:rdReplace else:rdRetain),
            "activation.replace","pool retirement intent changed")
          poolFound=true
        else:reject("activation.replace","unexpected shared owner")
      elif row.decision==rdRetain:
        check(not replacePool,"activation.replace","retained workload still owns pool")
      else:
        check(row.phase==arOldRetired and reservationAbsent(state.ledger,row.reservation),
          "activation.replace","affected workload still owns infrastructure")
    check(dnsFound and poolFound,"activation.replace","missing infrastructure retirement rows")
    check(closeBootstrapGates(state,deadline),"activation.replace","old DNS gates not closed")
    acknowledgeOld(state.store,state.transaction,state.dnsId,receipts[state.dnsId],false)
    retireNativeDnsResources(state,wait,deadline)
    acknowledgeOldRetired(state.store,state.transaction,state.dnsId,state.ledger)
    closeResolvedOwner(state.resolved)
    state.resolved=nil
    state.graph=nil
    state.nft=nil
    state.leaves=default(array[dnsPrivateOwners,ServiceCgroup])
    state.identities=default(array[dnsPrivateOwners,DnsServiceIdentity])
    state.dnsClaims.setLen(0)
    if replacePool:
      check(poolReceipts(state.pool)==receipts[state.poolId],
        "activation.replace","old pool identities changed")
      acknowledgeOld(state.store,state.transaction,state.poolId,receipts[state.poolId],false)
      retireNativePoolResources(state,deadline)
      acknowledgeOldRetired(state.store,state.transaction,state.poolId,state.ledger)
      state.pool=nil
      state.poolClaims.setLen(0)
    state.prepared=false
    result = remainingMillis(deadline)>0
  except CatchableError:
    state.failure="native replacement retirement uncertain"
    markRecovery(state,deadline)
    result = false

proc retireInterruptedNativeActivation(state:NativeBootstrap; journal:ActivationJournal;
                                       wait:BootstrapWait; deadline:int64) =
  ## This is in-process reconciliation, not restart adoption. Preflight
  ## the entire mixed-generation inventory before retiring any shared
  ## owner; an unresolved workload or creation intent retains the graph.
  check(journal.phase==apRecovery and journal.transaction==state.transaction and
    recoveryOwnerJournalCurrent(state.store,journal) and retirementLedgerMatches(state),
    "activation.recover","interrupted infrastructure inventory changed")
  var kinds:set[InfrastructureKind]
  var pending:set[InfrastructureKind]
  var expected:seq[ReservationId]
  for row in journal.rows:
    let physical=recoveryPhysicalOwner(journal,row)
    if row.replacement!=0:
      check(reservationAbsent(state.ledger,row.reservation),
        "activation.recover","previous replacement reservation still present")
    let retired=row.phase in {arOldRetired,arRecoveryRetired}
    if not row.infrastructure:
      check(retired and reservationAbsent(state.ledger,physical.id),
        "activation.recover","unresolved workload retirement")
      continue
    let kind=row.infrastructureKind
    check(kind in {ikDnsGraph,ikBpfPool} and kind notin kinds,
      "activation.recover","unexpected shared owner")
    kinds.incl(kind)
    let id=if kind==ikDnsGraph:state.dnsId else:state.poolId
    let generation=if kind==ikDnsGraph:state.infrastructureGeneration else:state.poolGeneration
    let claims=if kind==ikDnsGraph:state.dnsClaims else:state.poolClaims
    let completed=if kind==ikDnsGraph:state.dnsResourcesRetired else:state.poolResourcesRetired
    check(physical.id==id and physical.generation==generation,
      "activation.recover","shared physical owner identity changed")
    if retired:
      check(completed and reservationAbsent(state.ledger,id),
        "activation.recover","retired shared owner still present")
      continue
    check(recoveryOwnerReceiptMatches(journal,id,generation,true,kind,default(ResourceOwner),claims),
      "activation.recover","incomplete shared owner receipts")
    if reservationAbsent(state.ledger,id):
      check(completed and row.phase in {arClosed,arRecoveryRetiring},
        "activation.recover","missing shared retirement completion receipt")
    else:
      check(not completed,"activation.recover","inconsistent shared retirement receipt")
      expected.add(id)
    pending.incl(kind)
  check(kinds=={ikDnsGraph,ikBpfPool} and ledgerInventoryMatches(state.ledger,expected),
    "activation.recover","unresolved shared reservations")
  # DNS depends on the BPF pool. Preserve its parent until every exact
  # service, socket, resolver projection and DNS boundary has retired.
  for kind in [ikDnsGraph,ikBpfPool]:
    if kind notin pending:continue
    check(remainingMillis(deadline)>0,"activation.recover","shared retirement expired")
    let id=if kind==ikDnsGraph:state.dnsId else:state.poolId
    let generation=if kind==ikDnsGraph:state.infrastructureGeneration else:state.poolGeneration
    let claims=if kind==ikDnsGraph:state.dnsClaims else:state.poolClaims
    if not reservationAbsent(state.ledger,id):
      beginInfrastructureRetirement(state.ledger,id)
      authorizeRecoveryOwnerRetirement(state.store,state.transaction,state.ledger,id,
        generation,true,kind,default(ResourceOwner),claims)
      if kind==ikDnsGraph:retireNativeDnsResources(state,wait,deadline)
      else:retireNativePoolResources(state,deadline)
    acknowledgeRecoveryOwnerRetired(state.store,state.transaction,state.ledger,id,
      generation,true,kind,default(ResourceOwner),claims)
  check(ledgerInventoryMatches(state.ledger,[]) and poolCandidatesAbsent(deadline),
    "activation.recover","shared BPF retirement uncertain")
  closeResolvedOwner(state.resolved)
  state.resolved=nil
  state.resourcesRetired=true
  finishRecoveryRetirement(state.store,state.transaction,state.ledger)

proc stageAdminHttpProxy*(state:NativeBootstrap; candidate:CandidateGeneration;
                          inputs:BootstrapInputs; wait:BootstrapWait; deadline:int64) =
  ## Optionally reserve, seal, launch and verify the independently scoped
  ## local_http 3proxy admin CONNECT service (ikAdminProxy) when enabled.
  ## Never started automatically because an application uses a proxy profile.
  let admin = selectedAdminHttp(candidate.proxy)
  if not admin.present: return
  check(candidate.proxy.driver == pd3proxy,
    "activation.admin_proxy","admin HTTP proxy requires 3proxy driver")
  check(state!=nil and state.adminProxyId==0 and wait!=nil and remainingMillis(deadline)>0,
    "activation.admin_proxy","admin HTTP proxy already staged or expired")
  let account=inputs.privateAccounts[parProxy]
  check(account.uid!=0 and account.gid!=0,"activation.admin_proxy","admin HTTP service account missing")
  let memBytes = 32'i64*1024'i64*1024'i64
  let allocation=ServiceAllocation(
    nofile:64,ownerFds:8,workers:0,sessions:32,
    memoryBytes:memBytes,memoryHighBytes:(memBytes*3) div 4,
    cpu:CpuPolicy(weight:100,periodUs:100000),
    hardTasks:40)
  var budget=serviceCharge(allocation)
  budget[capInstances]=1
  state.adminProxyId=reserveInfrastructure(state.ledger,candidate,ikAdminProxy,budget,state.poolId)
  let tag=serviceCgroupTag(state.transaction,state.adminProxyId,srProxy,0)
  state.adminProxyLeaf=createServiceCgroup(inputs.parent,tag)
  check(state.adminProxyLeaf.state==scgPinned,"activation.admin_proxy","admin HTTP cgroup unavailable")
  state.adminProxyClaims.add(ResourceClaim(kind:ckCgroup,role:"admin-proxy",tag:tag,
    scope:inputs.parent.inode,device:state.adminProxyLeaf.pin.device,
    objectId:state.adminProxyLeaf.pin.inode))
  let credResult=generateCredentials(state.adminProxyCreds,candidate.digest,
    state.transaction,state.adminProxyId,deadline)
  check(credResult==crReady and state.adminProxyCreds!=nil,
    "activation.admin_proxy","admin HTTP credentials unavailable")
  var configFd = -1.cint
  try:
    configFd=stageAdminHttpConfig(state.adminProxyCreds,candidate.proxy,admin.service,
      candidate.transport.bounds.maxFileBytes)
    state.adminProxy=startHostAdminProxy(state.adminProxyLeaf.pin,inputs.host,configFd,inputs.sink,
      account.uid,account.gid,allocation,budget)
  finally:
    closePrivateConfig(configFd)
  while true:
    let execState=observeExec(state.adminProxy)
    if execState==seExecuted: break
    check(execState==sePending and remainingMillis(deadline)>0 and wait([state.adminProxy],deadline),
      "activation.admin_proxy","admin HTTP proxy failed to execute")
  var listenerCookie=0'u64
  var delayMs=10'i64
  while true:
    let rc=inspectServiceListener(state.adminProxy,"127.0.0.1",cuint(posix.IPPROTO_TCP),
      cuint(admin.service.port),account.uid,deadline,listenerCookie)
    if rc==0 and listenerCookie!=0: break
    check(rc==1 and remainingMillis(deadline)>0 and
      wait([state.adminProxy],min(deadline,deadlineAfter(delayMs))),
      "activation.admin_proxy","admin HTTP proxy listener not ready")
    delayMs=min(100'i64,delayMs*2)
  state.adminProxyClaims.add(ResourceClaim(kind:ckService,role:"admin-proxy",tag:"leader",
    scope:state.adminProxyLeaf.pin.inode,device:state.adminProxyLeaf.pin.device,
    objectId:uint64(state.adminProxy.pid)))
  state.adminProxyClaims.add(ResourceClaim(kind:ckSocket,role:"admin-proxy",tag:"http-listener",
    scope:inputs.host.inode,device:inputs.host.device,objectId:listenerCookie))
  state.adminProxyReady=true

proc retireAdminHttpProxy*(state:NativeBootstrap; wait:BootstrapWait; deadline:int64):bool =
  if state==nil or state.adminProxyId==0: return true
  state.adminProxyReady=false
  var retired=true
  if state.adminProxy!=nil:
    if not beginServiceRetirement(state.adminProxy):
      retired=false
    else:
      while true:
        let st=observeServiceRetirement(state.adminProxy)
        if st==stRetired:
          state.adminProxy=nil
          break
        if st!=stPending or remainingMillis(deadline)<=0:
          retired=false
          break
        if wait==nil or not wait([state.adminProxy],deadline):
          retired=false
          break
  if state.adminProxyCreds!=nil:
    retire(state.adminProxyCreds)
    state.adminProxyCreds=nil
  if retired and state.adminProxyLeaf!=nil:
    if retireServiceCgroup(state.adminProxyLeaf)!=stRetired:
      retired=false
    else:
      state.adminProxyLeaf=nil
  if not retired:
    # Retain uncertain claims and quarantine infrastructure charge until reconciliation.
    if not reservationAbsent(state.ledger,state.adminProxyId):
      quarantineInfrastructure(state.ledger,state.adminProxyId)
    return false
  if not reservationAbsent(state.ledger,state.adminProxyId):
    beginInfrastructureRetirement(state.ledger,state.adminProxyId)
    confirmInfrastructureRetired(state.ledger,state.adminProxyId)
  state.adminProxyId=0
  state.adminProxyClaims= @[]
  true

proc retireNativeBootstrap*(state:NativeBootstrap; wait:BootstrapWait; deadline:int64):bool =
  ## No workload may remain when this bootstrap-only retirement runs.
  ## H and BPF gates close before process/leaf retirement. Never remove
  ## a foreign or unknown resource. Clear the durable live journal
  ## only after independently verified retirement and an empty ledger.
  if state==nil or state.retired:return true
  state.released=false
  try:
    check(retireAdminHttpProxy(state,wait,deadline),"activation.bootstrap","admin HTTP proxy retirement uncertain")
    # Handle a lost acknowledgement of final removal only when the exact
    # in-memory resource retirement has already completed and both durable
    # markers are absent. An empty fresh ledger alone is never this proof.
    if state.resourcesRetired:
      check(ledgerInventoryMatches(state.ledger,[]),"activation.bootstrap","retired inventory changed")
      if state.journalAttempted:
        let recorded=readActivationJournal(state.store)
        if recorded.transaction.len==0:
          check(activeGeneration(state.store).len==0,
            "activation.bootstrap","retired transaction marker remains")
        elif recorded.phase in {apRecovery,apRecoveryDrained} and recoveryRowsRetired(recorded):
          finishRecoveryRetirement(state.store,state.transaction,state.ledger)
        else:
          check(retirementJournalMatches(state,recorded),
            "activation.bootstrap","retired transaction inventory changed")
          state.journaled=true
          discard beginActivationRecovery(state.store,state.transaction)
          finishBootstrapRetirement(state.store,state.transaction,state.ledger)
      state.journaled=false
      state.retired=true
      return true
    # A storage fault must never prevent revocation of the live gates.
    check(closeBootstrapGates(state,deadline),"activation.bootstrap","cannot close owner gates")
    check(retirementLedgerMatches(state),"activation.bootstrap","workload reservations still owned")
    if state.journalAttempted:
      let recorded=readActivationJournal(state.store)
      if recorded.transaction.len==0:
        # beginBootstrap may have failed before publication. No kernel
        # mutation is allowed before its acknowledged journal write.
        check(not state.journaled and activeGeneration(state.store).len==0,
          "activation.bootstrap","retirement journal unavailable")
      else:
        # Do not transition the journal or remove shared infrastructure
        # while any workload intent/receipt survives. A storage failure
        # leaves all revocation attempts in effect but forbids teardown.
        if recorded.phase==apRecovery and not retirementJournalMatches(state,recorded):
          retireInterruptedNativeActivation(state,recorded,wait,deadline)
          state.journaled=false
          state.retired=true
          return true
        check(retirementJournalMatches(state,recorded),
          "activation.bootstrap","workload or foreign retirement journal retained")
        state.journaled=true
        discard beginActivationRecovery(state.store,state.transaction)
    retireNativeDnsResources(state,wait,deadline)
    retireNativePoolResources(state,deadline)
    check(ledgerInventoryMatches(state.ledger,[]),"activation.bootstrap","retained reservations")
    closeResolvedOwner(state.resolved)
    state.resourcesRetired=true
    if state.journaled:
      finishBootstrapRetirement(state.store,state.transaction,state.ledger)
      state.journaled=false
    state.retired=true
    true
  except CatchableError:
    state.quarantined=true
    state.failure="native infrastructure retirement uncertain"
    stopUncertainBootstrapChildren(state)
    false

proc verifiedDnsCookies(state:NativeBootstrap; role:string;
                        cookies:tuple[tcp,udp:uint64]; extra:tuple[tcp,udp:uint64]=(0'u64,0'u64);
                        port=0):bool =
  if cookies.tcp==0 or cookies.udp==0:return false
  var tcp,udp,tcp6,udp6=false
  for claim in state.dnsClaims:
    if claim.kind!=ckSocket or claim.role!=role:continue
    if claim.device!=state.host.device or claim.scope!=state.host.inode:return false
    case claim.tag
    of "tcp":
      if tcp or claim.objectId!=cookies.tcp:return false
      tcp=true
    of "udp":
      if udp or claim.objectId!=cookies.udp:return false
      udp=true
    else:
      if port==0:return false
      if claim.tag=="tcp6-" & $port:
        if tcp6 or extra.tcp==0 or claim.objectId!=extra.tcp:return false
        tcp6=true
      elif claim.tag=="udp6-" & $port:
        if udp6 or extra.udp==0 or claim.objectId!=extra.udp:return false
        udp6=true
      else:return false
  tcp and udp and (if port==0:not tcp6 and not udp6 else:tcp6 and udp6)

proc qualifiedUlaPrefix*(state:NativeBootstrap):UlaPrefix =
  check(state!=nil and state.nft!=nil,"activation.workload","missing host boundary")
  reservedUlaPrefix(state.nft)

proc qualifiedDns6Address*(state:NativeBootstrap; deadline:int64):string =
  if state==nil or state.dns6Address.len==0:return ""
  check(state.released and not state.quarantined and not state.retired and
    state.dns6Address == $ulaDnsAddress(qualifiedUlaPrefix(state)) and
    state.dns6Receipt!=0 and dns6Ownership(state.host,state.dns6Address,state.dns6Receipt,-1,1,deadline),
    "dns.address6","native service address or local route ownership changed")
  check(verifyDnsGraph(state.graph,state.retainedCandidates[state.infrastructureGeneration],deadline,true) and verifyDnsNft(state.nft,deadline),
    "dns.address6","native frontend graph unavailable")
  for role in {dorFrontendLocal, dorFrontendPrivacy}:
    check(verifiedDnsCookies(state,ownerName(2*ord(role)),dnsRoleListenerIdentity(state.graph,role,deadline),
      dnsRoleListener6Identity(state.graph,role,deadline),state.dns6Ports[ord(role)-1]),
      "dns.address6","native frontend socket identity changed")
  state.dns6Address

proc compileNativeWorkloadOutbound*(state:NativeBootstrap; candidate:CandidateGeneration;
                                    selected:EffectiveCandidate; inventory:TupleInventory;
                                    deadline:int64):OutboundProjection =
  ## The caller supplies qualified topology facts, not authorization of
  ## the application resolver. Reconstruct that grant exclusively from
  ## the current DNS graph and its durable socket identities. An absent
  ## or incompatible owner must never turn DNS into ordinary traffic.
  check(state!=nil and state.released and not state.quarantined and not state.retired and
    state.generation==candidate.digest and selected.generation==candidate.digest and
    inventory.complete and inventory.hostLocal==(selected.transport.topology.kind==tkHost),
    "activation.workload","inactive or mismatched workload inventory")
  var scoped=inventory
  let ula=qualifiedUlaPrefix(state)
  if ula[0]==0xfd'u8:
    # Applies to both host-local and private workloads. No rule is
    # installed against unrelated host sockets; this is the same
    # authoritative projection used by the workload BPF and nft owners.
    scoped.reservedOrdinary.add(Cidr(address:ulaPoolAddress(ula),bits:48))
  scoped.endpoints = @[]
  for endpoint in inventory.endpoints:
    check(endpoint.kind!=epManagedDns,"activation.workload","caller-supplied resolver authorization")
    scoped.endpoints.add(endpoint)
  if selected.dnsProtocols!={}:
    check(equivalentInfrastructure(state.retainedCandidates[state.infrastructureGeneration],candidate,ikDnsGraph) and
      verifyDnsGraph(state.graph,state.retainedCandidates[state.infrastructureGeneration],deadline,true) and
      verifyDnsNft(state.nft,deadline),"activation.workload","managed DNS graph unavailable")
    if inventory.hostLocal:
      if selected.firewall.localDns==ldAllow:
        let primary=dnsGraphHostStubAddress(state.graph)
        let dual=dnsGraphHostDualStack(state.graph)
        let extra=if dual:dnsHostStubExtraIdentity(state.graph,deadline) else:(0'u64,0'u64)
        check(verifiedDnsCookies(state,"host-resolved",
          dnsHostStubIdentity(state.graph,deadline),extra,(if dual:hostStubPort else:0)),
          "activation.workload","incompatible or changed host resolver")
        for grant in workloadDnsGrants(selected):
          check(grant.address==primary or (dual and grant.address==hostStubAddress6),
            "activation.workload","unowned host resolver address")
        for raw in hostStubEndpoints(state.graph,state.retainedCandidates[state.infrastructureGeneration],deadline):
          var endpoint=raw
          if $endpoint.address!=selected.dnsAddress and $endpoint.address!=selected.secondaryDns.address:
            endpoint.kind=epResolverListener
            endpoint.ownerAuthorized=false
          scoped.endpoints.add(endpoint)
      else:
        let role=dorFrontendPrivacy
        let extra=if state.dns6Address.len>0:dnsRoleListener6Identity(state.graph,role,deadline)
          else:(0'u64,0'u64)
        check(verifiedDnsCookies(state,ownerName(2*ord(role)),
          dnsRoleListenerIdentity(state.graph,role,deadline),extra,
          (if state.dns6Address.len>0:state.dns6Ports[ord(role)-1] else:0)),
          "activation.workload","host privacy DNS frontend identity changed")
        for grant in workloadDnsGrants(selected):
          let address=parseIpAddress(grant.address)
          if address.family==IpAddressFamily.IPv4:
            check(inventory.ipv4Ready and grant.address==hostPrivacyAddress,
              "activation.workload","native IPv4 host privacy endpoint unavailable")
          else:
            check(inventory.ipv6Ready and candidate.dns.applicationIpv6 and
              grant.address==qualifiedDns6Address(state,deadline),
              "activation.workload","native IPv6 host privacy endpoint unavailable")
          for protocol in {fpTcp, fpUdp}:
            scoped.endpoints.add(VerifiedEndpoint(address:address,
              protocol:protocol,port:hostStubPort,kind:epManagedDns,
              ownerAuthorized:protocol in grant.protocols))
    else:
      let role=if selected.firewall.localDns==ldAllow:dorFrontendLocal else:dorFrontendPrivacy
      let extra=if state.dns6Address.len>0:dnsRoleListener6Identity(state.graph,role,deadline)
        else:(0'u64,0'u64)
      check(verifiedDnsCookies(state,ownerName(2*ord(role)),
        dnsRoleListenerIdentity(state.graph,role,deadline),extra,
        (if state.dns6Address.len>0:state.dns6Ports[ord(role)-1] else:0)),
        "activation.workload","selected DNS frontend identity changed")
      for grant in workloadDnsGrants(selected):
        let address=parseIpAddress(grant.address)
        if address.family==IpAddressFamily.IPv4:
          check(inventory.ipv4Ready and grant.address==candidate.dns.applicationAddress and
            parseIpAddress(dnsListenerEndpoint(candidate.dns,role).address).family==IpAddressFamily.IPv4,
            "activation.workload","native IPv4 frontend unavailable")
        else:
          check(inventory.ipv6Ready and candidate.dns.applicationIpv6 and
            grant.address==qualifiedDns6Address(state,deadline),
            "activation.workload","native IPv6 frontend unavailable")
        for protocol in {fpTcp, fpUdp}:
          scoped.endpoints.add(VerifiedEndpoint(address:address,
            protocol:protocol,port:hostStubPort,kind:epManagedDns,
            ownerAuthorized:protocol in grant.protocols))
  compileCandidateOutbound(candidate,selected,scoped,ula)

proc nativeHostForwardObjects(state:NativeBootstrap; reservation:ReservationId;
                              dns,startupOnly,secondaryDns:bool):seq[ResourceClaim] =
  ## Scope is the exact independently journalled H infrastructure
  ## table. This helper only constructs receipt keys; no mutation.
  check(state!=nil and state.prepared and not state.retired and not state.quarantined and
    state.nft!=nil and reservation!=0,"activation.forward","inactive forwarding infrastructure")
  let table=dnsNftIntent(state.nft)
  let handle=dnsNftHandle(state.nft)
  check(handle!=0 and table.scope==state.host.inode and table.device==state.host.device and
    table.table==dnsNftTableName(state.infrastructureEpoch) and
    table.marker==dnsNftMarker(state.infrastructureEpoch,state.dnsId),
    "activation.forward","foreign infrastructure table")
  for i,name in hostForwardObjectNames(reservation,dns,startupOnly,secondaryDns):
    result.add(ResourceClaim(kind:(if i<hostForwardChains(startupOnly):ckNftChain else:ckNftRule),
      role:"host-forward",tag:name,scope:handle,device:table.device))

proc nativeHostForwardIntents*(state:NativeBootstrap; reservation:ReservationId;
                               dns=false; startupOnly=false; secondaryDns=false):seq[ResourceClaim] =
  ## New admissions must never prepare while a replacement is quiesced.
  check(state!=nil and state.released,"activation.forward","admission is quiesced")
  nativeHostForwardObjects(state,reservation,dns,startupOnly,secondaryDns)

proc retainedNativeHostForwardIntents*(state:NativeBootstrap; reservation:ReservationId;
                                       owner:ResourceOwner; generation:string;
                                       dns=false; startupOnly=false; secondaryDns=false):seq[ResourceClaim] =
  ## Read-only identity reconstruction for a still-active physical
  ## workload during transaction prepare/commit/untouched abort. Keep
  ## the old workload generation and H ownership epoch; do not require
  ## that the admission listener be open. The caller separately verifies
  ## the gate, actual handles and durable old-owner receipts.
  check(state!=nil and state.retainedCandidates.hasKey(generation) and
    replacementPresent(state.ledger,reservation,owner,generation,rpActive) and
    infrastructurePresent(state.ledger,state.dnsId,ikDnsGraph,state.infrastructureGeneration,rpActive),
    "activation.forward","retained forwarding owner changed")
  nativeHostForwardObjects(state,reservation,dns,startupOnly,secondaryDns)

proc nativeSharedBoundaryUncertain*(state:NativeBootstrap):bool =
  state==nil or dnsNftBoundaryUncertain(state.nft)

proc stageNativeHostForward*(state:NativeBootstrap; candidate:CandidateGeneration;
                            revision:CandidateRevision; selected:EffectiveCandidate;
                            owner:ResourceOwner; reservation:ReservationId;
                            link:HostForwardLink; inventory:TupleInventory;
                            projection:OutboundProjection; routed:RoutedFirewallBatch; gate:var HostForwardNft;
                            deadline:int64; privateDispatch=default(DispatchIngress);
                            icmpProjection=default(IcmpProjection);
                            inbound=default(InboundProjection)):seq[ResourceClaim] =
  ## No kernel mutation before the existing workload transaction has
  ## reserved the capacity and durably recorded each exact intent.
  let intents=nativeHostForwardIntents(state,reservation,selected.dnsProtocols!={},
    secondaryDns=selected.secondaryDns.protocols!={})
  check(gate==nil and state.generation==candidate.digest and
    activeGeneration(state.store)==candidate.digest and candidateCurrent(revision,candidate.digest) and
    replacementPresent(state.ledger,reservation,owner,candidate.digest,rpPreparing),
    "activation.forward","invalid forwarding reservation")
  let journal=readActivationJournal(state.store)
  check(journal.phase==apComplete and journal.transaction==state.transaction and
    journal.target==candidate.digest,"activation.forward","stale forwarding journal")
  var found=false
  for row in journal.rows:
    if row.reservation!=reservation:continue
    check(not found and not row.infrastructure and row.owner==owner and row.phase==arNewStaging,
      "activation.forward","invalid forwarding transaction row")
    for intent in intents:
      check(intent in row.intents,"activation.forward","missing durable forwarding intent")
    for receipt in row.newClaims:
      check(receipt.role!="host-forward","activation.forward","forwarding receipts already present")
    found=true
  check(found,"activation.forward","missing forwarding transaction row")
  check(not inventory.hostLocal and inventory.ipv4Ready==link.ipv4Ready and
    inventory.ipv6Ready==link.ipv6Ready and
    compileNativeWorkloadOutbound(state,candidate,selected,inventory,deadline)==projection,
    "activation.forward","forwarding projection changed before staging")
  gate=prepareHostForwardNft(state.nft,state.retainedCandidates[state.infrastructureGeneration],
    candidate,selected,state.ledger,owner,reservation,
    link,projection,routed,deadline,privateDispatch,icmpProjection,inbound)
  try:
    check(stageHostForwardNft(gate,deadline) and
      verifyHostForwardNft(gate,candidate.digest,reservation,false,deadline) and
      candidateCurrent(revision,candidate.digest),"activation.forward","closed forwarding stage failed")
    let handles=hostForwardHandles(gate)
    check(handles.len==intents.len,"activation.forward","incomplete forwarding handles")
    for i,intent in intents:
      check(handles[i].name==intent.tag and handles[i].handle!=0,
        "activation.forward","foreign forwarding handle")
      var observed=intent
      observed.objectId=handles[i].handle
      result.add(observed)
    liveAdmissionReceipts(state.store,state.transaction,reservation,state.ledger,result)
  except CatchableError:
    # Preserve exact staging/unknown-outcome receipts. The admission
    # coordinator sees this shared-owner quarantine and revokes ALL
    # dependent workload socket gates and termination owners before
    # waiting for reconciliation of the failed shared nft mutation.
    state.quarantined=true
    raise

proc nativeBootstrapSelfTest*():bool =
  let transaction=repeat('a',32)
  var inputs:BootstrapInputs
  inputs.host=ServicePin(fd:3,device:2,inode:3)
  inputs.parent=ServicePin(fd:4,device:5,inode:6)
  var hooks:array[maxKernelHooks,bool]
  for i in 0..<hooks.len:hooks[i]=true
  let intents=dnsIntents(transaction,7,inputs,hooks)
  if poolIntents().len!=maxBpfMaps+maxKernelHooks or intents.len!=6+6*maxKernelHooks+6+4+4:return false
  var dualInputs=inputs
  dualInputs.hostDualStack=true
  let dualIntents=dnsIntents(transaction,7,dualInputs,hooks)
  let extra=hostExtraStubClaims(inputs.host,(0'u64,0'u64))
  if dualIntents.len!=intents.len+2 or
      extra[0] notin dualIntents or extra[1] notin dualIntents:return false
  let address= $ulaDnsAddress(parseUlaPrefix("fd123456789a\n"))
  let dns6=dns6Intents(inputs.host,address)
  let observed6=dns6Claims(inputs.host,address,(42'u64 shl 32) or 123'u64)
  if dns6.len!=2 or observed6[0].objectId!=((42'u64 shl 32) or 123'u64) or
      observed6[1].objectId!=42 or dns6[0].kind!=ckAddress or dns6[1].kind!=ckRoute:return false
  let sharedIntents=poolIntents()
  for i,claim in sharedIntents:
    if claim.role!="shared-bpf" or claim.objectId!=0 or
        claim.kind!=(if i<maxBpfMaps:ckBpfMap else:ckBpfProgram):return false
  var leaders=0
  for claim in intents:
    if claim.kind==ckService:
      if claim.tag!="leader":return false
      inc leaders
  if leaders!=4:return false
  var seen=initHashSet[string]()
  for claim in intents:
    let key = $claim.kind & ":" & claim.role & ":" & claim.tag
    if key in seen or claim.objectId!=0:return false
    seen.incl(key)
  var incomplete=ActivationJournal(transaction:transaction,phase:apApplying,
    rows: @[ActivationRow(reservation:6,infrastructure:true,infrastructureKind:ikBpfPool,
      decision:rdCreate,phase:arNewStaging,intents:poolIntents()),
      ActivationRow(reservation:7,infrastructure:true,infrastructureKind:ikDnsGraph,
      decision:rdCreate,phase:arNewStaging,intents:intents)])
  if not preProjectionRecoveryEligible(incomplete,inputs.host,inputs.parent):return false
  var dualIncomplete=incomplete
  dualIncomplete.rows[1].intents=dualIntents
  if not preProjectionRecoveryEligible(dualIncomplete,inputs.host,inputs.parent):return false
  discard dualIncomplete.rows[1].intents.pop()
  if preProjectionRecoveryEligible(dualIncomplete,inputs.host,inputs.parent):return false
  var dualDns6Inputs=dualInputs
  dualDns6Inputs.dns6Address=address
  dualDns6Inputs.dns6Ports=[1053,1054]
  let dualDns6Intents=dnsIntents(transaction,7,dualDns6Inputs,hooks)
  if recordedDns6Ports(dualDns6Intents)!=[1053,1054]:return false
  var dualDns6Incomplete=incomplete
  dualDns6Incomplete.rows[1].intents=dualDns6Intents
  if not preProjectionRecoveryEligible(dualDns6Incomplete,inputs.host,inputs.parent):return false
  var forgedTcp6=dualIntents
  forgedTcp6.add(ResourceClaim(kind:ckSocket,role:"host-resolved",tag:"tcp6-1053",
    scope:inputs.host.inode,device:inputs.host.device))
  var forgedRejected=false
  try:discard recordedDns6Ports(forgedTcp6)
  except ValueError:forgedRejected=true
  if not forgedRejected:return false
  dualIncomplete.rows[1].intents=forgedTcp6
  if preProjectionRecoveryEligible(dualIncomplete,inputs.host,inputs.parent):return false
  let absent=preProjectionRecoveryCgroups(incomplete,inputs.host,inputs.parent)
  if absent.len!=dnsPrivateOwners:return false
  for claim in absent:
    if claim.kind!=ckCgroup or claim.objectId!=0:return false
  var observed=absent[0]
  observed.objectId=42
  incomplete.rows[1].newClaims= @[observed]
  let recovered=preProjectionRecoveryCgroups(incomplete,inputs.host,inputs.parent)
  if recovered[0]!=observed or recovered[1].objectId!=0:return false
  incomplete.rows[1].newClaims[0].scope=9
  var rejected=false
  try:discard preProjectionRecoveryCgroups(incomplete,inputs.host,inputs.parent)
  except ValueError:rejected=true
  if not rejected:return false
  incomplete.rows[1].newClaims= @[]
  let table=preProjectionRecoveryTable(incomplete,inputs.host,inputs.parent)
  if table.reservation!=7 or table.claim.objectId!=0 or
      table.claim.tag!=dnsNftTableName(transaction):return false
  var tableReceipt=table.claim
  tableReceipt.objectId=23
  incomplete.rows[1].newClaims= @[tableReceipt]
  if preProjectionRecoveryTable(incomplete,inputs.host,inputs.parent).claim!=tableReceipt:return false
  incomplete.rows[1].newClaims[0].device=9
  rejected=false
  try:discard preProjectionRecoveryTable(incomplete,inputs.host,inputs.parent)
  except ValueError:rejected=true
  if not rejected:return false
  incomplete.rows[1].newClaims= @[tableReceipt,tableReceipt]
  rejected=false
  try:discard preProjectionRecoveryTable(incomplete,inputs.host,inputs.parent)
  except ValueError:rejected=true
  if not rejected:return false
  incomplete.rows[1].newClaims= @[]
  let retirement=NativeBootstrap(transaction:transaction,generation:repeat('b',64),
    infrastructureGeneration:repeat('b',64),poolGeneration:repeat('b',64),poolId:6,dnsId:7)
  incomplete.target=retirement.generation
  if not retirementJournalMatches(retirement,incomplete) or
      not retirementLedgerMatches(retirement):return false
  # An unresolved workload blocks destruction even if its ledger
  # reservation has already been released.
  # DNS and BPF are independently retained physical generations.
  retirement.poolGeneration=repeat('c',64)
  incomplete.rows[0].previous=retirement.poolGeneration
  incomplete.rows[0].phase=arReleased
  if not retirementJournalMatches(retirement,incomplete):return false
  incomplete.rows[0].previous=repeat('d',64)
  if retirementJournalMatches(retirement,incomplete):return false
  retirement.poolGeneration=retirement.generation
  incomplete.rows[0].previous=""
  incomplete.rows[0].phase=arNewStaging
  incomplete.rows.add(ActivationRow(reservation:8,decision:rdCreate,phase:arNewRetiring))
  if retirementJournalMatches(retirement,incomplete):return false
  discard incomplete.rows.pop()
  incomplete.rows[1].reservation=6
  if retirementJournalMatches(retirement,incomplete):return false
  incomplete.rows[1].reservation=7
  incomplete.rows[1].infrastructureKind=ikAdminProxy
  if retirementJournalMatches(retirement,incomplete):return false
  incomplete.rows[1].infrastructureKind=ikDnsGraph
  for claim in intents:
    if claim.kind==ckSocket and claim.role!="host-resolved":
      var observed=claim
      observed.objectId=1
      incomplete.rows[1].newClaims.add(observed)
  if preProjectionRecoveryEligible(incomplete,inputs.host,inputs.parent):return false
  incomplete.rows[1].newClaims= @[]
  incomplete.rows[1].intents[0].scope=9
  if preProjectionRecoveryEligible(incomplete,inputs.host,inputs.parent):return false
  not commitNativeBootstrap(nil,default(CandidateGeneration),default(CandidateRevision),0) and
    retireNativeBootstrap(nil,nil,0)
