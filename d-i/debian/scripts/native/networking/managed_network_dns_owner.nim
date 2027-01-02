## Generation-bound Stubby and two-view dnsmasq process ownership.
## The enclosing activation transaction owns independent H nftables gates,
## cgroup creation/recovery, BPF staging, trust-path verification, and
## systemd-resolved. No workload gate or active generation is published here.
import std/[json,net,posix,sets]
import managed_network_dns, managed_network_transport, managed_network_firewall
import managed_network_generation, managed_network_proxy, managed_network_bpf
import managed_network_service_owner, managed_network_dns_nft, managed_network_resolved, native_deadlines

type
  DnsRolePhase* = enum drReserved,drStarting,drListeners,drProbing,drVerified,drFailed
  DnsServiceIdentity* = object
    pin*:ServicePin
    uid*,gid*:uint32
    bpf*:BpfOwnerReceipt
  DnsRoleState = object
    phase:DnsRolePhase
    identity,probeIdentity:DnsServiceIdentity
    service,probe:ServiceProcess
    tcpCookie,udpCookie,tcp6Cookie,udp6Cookie:uint64
  DnsProbeContext = object
    dns:DnsCatalog
    role:DnsOwnerRole
    deadline:int64
  DnsGraphOwner* {.acyclic.} = ref object
    reservation*:ReservationId
    generation*:string
    dns:DnsCatalog
    network:ServicePin
    pool:BpfPool
    nft:DnsNftOwner
    resolved:ResolvedOwner
    hostStub:string
    hostDualStack:bool
    primaryIpv4:bool
    deadline:int64
    maxConfig:int
    bpfBudget:ResourceBudget
    allocations,probeAllocations:array[3,ServiceAllocation]
    roles:array[3,DnsRoleState]
    cgroups:HashSet[uint64]
    uids:HashSet[uint32]
    retiring,retired,quarantined:bool

proc roleIndex(role:DnsOwnerRole):int =
  check(role!=dorHost,"dns.owner","systemd-resolved has independent service ownership")
  ord(role)

proc dnsServiceArguments*(role:DnsOwnerRole):seq[string] =
  case role
  of dorUpstream: @["stubby","-C","/proc/self/fd/3"]
  of dorFrontendLocal,dorFrontendPrivacy:
    @["dnsmasq","--keep-in-foreground","-C","/proc/self/fd/3","--pid-file"]
  of dorHost:reject("dns.owner","systemd-resolved has independent service ownership")

proc prepareDnsGraph*(ledger:var ResourceLedger; reservation:ReservationId;
                       candidate:CandidateGeneration; network:ServicePin;
                       pool:BpfPool; nft:DnsNftOwner; resolved:ResolvedOwner;
                       allocations,probeAllocations:array[3,ServiceAllocation];
                       inventory:TupleInventory; hostStub:string; primaryIpv4:bool;
                       deadline:int64; service6=""; hostDualStack=false):DnsGraphOwner =
  let budget=infrastructureBudget(ledger,reservation,ikDnsGraph,candidate.digest)
  discard bpfPreparationBudget(ledger,reservation,bpfPoolReservation(pool),candidate.digest)
  check(pool!=nil and network.fd>=3 and network.inode!=0 and
    hostStub in [hostStubAddress,hostStubAddress6] and
    (not hostDualStack or (hostStub==hostStubAddress and inventory.ipv6Ready)) and
    (if hostStub==hostStubAddress:inventory.ipv4Ready and primaryIpv4 else:inventory.ipv6Ready) and
    remainingMillis(deadline)>0 and verifyDnsNftClosed(nft,candidate.digest,reservation,network,deadline) and
    verifyResolvedOwner(resolved,deadline) and
    verifyDnsNftOwner(nft,resolved.pin,resolved.uid,dorHost,false,candidate.digest,reservation,false,deadline),
    "dns.owner","incomplete DNS graph reservation or closed host owner receipt")
  var children:seq[ServiceAllocation]
  for i in 0..<3:
    let probe=probeAllocations[i]
    check(taskLimit(probe)==1 and probe.workers==0 and probe.sessions==0 and
      probe.cpu==candidate.transport.cpu[cpuProbe] and allocations[i].cpu==candidate.transport.cpu[cpuDns] and
      probe.memoryHighBytes==candidate.transport.memoryHigh[cpuProbe] and
      allocations[i].memoryHighBytes==candidate.transport.memoryHigh[cpuDns],
      "dns.owner","probe isolation or infrastructure resource policy mismatch")
    children.add(allocations[i])
    children.add(probe)
  # Service and BPF descriptor costs are separate. Process allocations
  # must not consume the descriptors reserved for BPF links and pins.
  let childCharge=partitionServiceResources(children,budget)
  var bpfBudget=budget
  for kind in ResourceKind:bpfBudget[kind]-=childCharge[kind]
  checkReservation(default(ResourceBudget),
    bpfReservationCharge(pool,candidate.digest,reservation),bpfBudget,"dns.owner")
  let dns=withDns6Address(candidate.dns,service6)
  let upstreamProjection=compileDnsOwnerOutbound(dns,candidate.firewall,
    dorUpstream,inventory,candidate.transport.bounds.maxRules)
  check(dnsProjectionFingerprint(upstreamProjection)==dnsNftProjection(nft,dorUpstream,false),
    "dns.owner","upstream configuration and H packet grant differ")
  let effectiveDns=qualifiedDnsCatalog(dns,upstreamProjection)
  claimDnsGraphPreparation(ledger,reservation,candidate.digest)
  DnsGraphOwner(reservation:reservation,generation:candidate.digest,dns:effectiveDns,
    network:network,pool:pool,nft:nft,resolved:resolved,hostStub:hostStub,primaryIpv4:primaryIpv4,
    hostDualStack:hostDualStack,deadline:deadline,
    maxConfig:candidate.transport.bounds.maxFileBytes,
    bpfBudget:bpfBudget,
    allocations:allocations,probeAllocations:probeAllocations,
    cgroups:initHashSet[uint64](),uids:initHashSet[uint32]())

proc activePreparation(graph:DnsGraphOwner):bool =
  graph!=nil and not graph.retiring and not graph.retired and not graph.quarantined and
    remainingMillis(graph.deadline)>0

proc verifiedBpf(graph:DnsGraphOwner; identity:DnsServiceIdentity;
                 role:DnsOwnerRole; probe,opened:bool):bool =
  verifyDnsBpf(graph.pool,identity.bpf,
    BpfOwnerPin(fd:identity.pin.fd,device:identity.pin.device,id:identity.pin.inode),
    role,probe,graph.generation,dnsNftProjection(graph.nft,role,probe),graph.reservation,opened)

proc verifiedGate(graph:DnsGraphOwner; identity:DnsServiceIdentity;
                  role:DnsOwnerRole; probe,opened:bool; deadline:int64):bool =
  verifiedBpf(graph,identity,role,probe,opened) and
    verifyDnsNftOwner(graph.nft,identity.pin,identity.uid,role,probe,
      graph.generation,graph.reservation,opened,deadline)

proc closeDnsGraphGates*(graph:DnsGraphOwner; deadline:int64):bool =
  ## A failed H operation must not leave the independent BPF gates open.
  ## Retain every receipt; never remove a still-authorized kernel owner.
  if graph==nil:return true
  result=true
  # Close every attached socket owner before the potentially blocking
  # host table readback. A failed gate does not suppress other gates.
  if not graph.retired:
    for role in {dorUpstream, dorFrontendLocal, dorFrontendPrivacy}:
      let state=graph.roles[roleIndex(role)]
      for probe in false..true:
        let identity=if probe:state.probeIdentity else:state.identity
        if identity.bpf!=nil:
          try:
            if not closeClientBpfGate(graph.pool,identity.pin.inode) or
                not verifiedBpf(graph,identity,role,probe,false):result=false
          except CatchableError:result=false
  try:
    if not closeDnsNft(graph.nft,deadline):result=false
  except CatchableError:result=false
  if not result:graph.quarantined=true

proc failGraph(graph:DnsGraphOwner; deadline:int64) =
  graph.quarantined=true
  # This is the caller's current absolute phase deadline, not a new
  # rollback window derived from the graph's original configuration.
  discard closeDnsGraphGates(graph,deadline)

proc openIdentity(graph:DnsGraphOwner; identity:DnsServiceIdentity;
                  role:DnsOwnerRole; probe:bool) =
  ## All owners start closed. Service preparation opens only the private
  ## service relationship, never application or resolved admission.
  check(verifiedGate(graph,identity,role,probe,false,graph.deadline) and
    setDnsNftGate(graph.nft,role,probe,true,graph.deadline) and
    openClientBpfGate(graph.pool,identity.bpf,graph.generation,graph.reservation) and
    verifiedGate(graph,identity,role,probe,true,graph.deadline),
    "dns.owner","independent preparation gates unavailable")

proc claimIdentity(graph:DnsGraphOwner; identity:DnsServiceIdentity;
                   role:DnsOwnerRole; probe:bool) =
  check(activePreparation(graph) and identity.uid!=0 and identity.gid!=0 and
    identity.uid!=graph.resolved.uid and
    identity.pin.fd>=3 and identity.pin.inode!=0 and identity.pin.inode!=graph.resolved.pin.inode and
    identity.pin.inode notin graph.cgroups and identity.uid notin graph.uids and
    verifiedGate(graph,identity,role,probe,false,graph.deadline),
    "dns.owner","invalid, reused, or unverified closed DNS owner")
  checkReservation(default(ResourceBudget),
    bpfReservationCharge(graph.pool,graph.generation,graph.reservation),
    graph.bpfBudget,"dns.owner")
  graph.cgroups.incl(identity.pin.inode)
  graph.uids.incl(identity.uid)

proc inspectListeners(graph:DnsGraphOwner; role:DnsOwnerRole; deadline:int64):ServiceExecState =
  let i=roleIndex(role)
  if not live(graph.roles[i].service) or
      not verifiedGate(graph,graph.roles[i].identity,role,false,true,deadline):return seFailed
  let endpoint=dnsListenerEndpoint(graph.dns,role)
  let tcp=inspectServiceListener(graph.roles[i].service,endpoint.address,6,
    cuint(endpoint.port),graph.roles[i].identity.uid,deadline,graph.roles[i].tcpCookie)
  let udp=inspectServiceListener(graph.roles[i].service,endpoint.address,17,
    cuint(endpoint.port),graph.roles[i].identity.uid,deadline,graph.roles[i].udpCookie)
  if tcp<0 or udp<0:return seFailed
  if tcp==1 or udp==1:return sePending
  let listeners=dnsListenerEndpoints(graph.dns,role)
  if listeners.len==2:
    let extra=listeners[1]
    let tcp6=inspectServiceNativeListener(graph.roles[i].service,graph.network,extra.address,6,
      cuint(extra.port),graph.roles[i].identity.uid,deadline,graph.roles[i].tcp6Cookie)
    let udp6=inspectServiceNativeListener(graph.roles[i].service,graph.network,extra.address,17,
      cuint(extra.port),graph.roles[i].identity.uid,deadline,graph.roles[i].udp6Cookie)
    if tcp6<0 or udp6<0:return seFailed
    if tcp6==1 or udp6==1:return sePending
    if graph.roles[i].tcp6Cookie==0 or graph.roles[i].udp6Cookie==0:return seFailed
  if live(graph.roles[i].service) and graph.roles[i].tcpCookie!=0 and
      graph.roles[i].udpCookie!=0 and
      verifiedGate(graph,graph.roles[i].identity,role,false,true,deadline):seExecuted
  else:seFailed

proc startDnsRole*(graph:DnsGraphOwner; role:DnsOwnerRole;
                    identity:DnsServiceIdentity; executable,sink:cint;
                    appDataDir,trustAnchor:string) =
  ## This owner verifies and opens both independent preparation gates.
  ## The coordinator must supply the dedicated account and executable/LSM identity.
  let i=roleIndex(role)
  check(graph!=nil,"dns.owner","missing graph")
  var config= -1.cint
  try:
    check(activePreparation(graph) and graph.roles[i].phase==drReserved and
      (role==dorUpstream or graph.roles[0].phase==drVerified),
      "dns.owner","upstream must be verified before cache startup")
    claimIdentity(graph,identity,role,false)
    graph.roles[i].identity=identity
    graph.roles[i].phase=drStarting
    openIdentity(graph,identity,role,false)
    let rendered=case role
      of dorUpstream:renderStubby(graph.dns,appDataDir,trustAnchor)
      of dorFrontendLocal:renderDnsmasq(graph.dns,ldAllow)
      of dorFrontendPrivacy:renderDnsmasq(graph.dns,ldDeny)
      of dorHost:reject("dns.owner","independent host resolver")
    config=stageServiceConfig(rendered,graph.maxConfig)
    let serviceRole=if role==dorUpstream:srResolver else:srCache
    graph.roles[i].service=startHostDnsService(serviceRole,identity.pin,graph.network,
      executable,config,sink,identity.uid,identity.gid,
      graph.allocations[i],dnsServiceArguments(role),serviceCharge(graph.allocations[i]))
  except CatchableError:
    graph.roles[i].phase=drFailed
    failGraph(graph,graph.deadline)
    raise
  finally:closePrivateConfig(config)

proc observeDnsRole*(graph:DnsGraphOwner; role:DnsOwnerRole):ServiceExecState =
  let i=roleIndex(role)
  if graph==nil:return seFailed
  try:
    if not activePreparation(graph) or graph.roles[i].phase notin {drStarting,drListeners}:
      result=seFailed
    else:
      result=observeExec(graph.roles[i].service)
      if result==seExecuted:result=inspectListeners(graph,role,graph.deadline)
  except CatchableError:result=seFailed
  case result
  of seExecuted:graph.roles[i].phase=drListeners
  of seFailed:
    graph.roles[i].phase=drFailed
    failGraph(graph,graph.deadline)
  of sePending:discard

proc dnsProbeOperation(raw:pointer):cint {.cdecl, raises: [].} =
  result = -1
  if raw==nil:return -1
  let context=cast[ptr DnsProbeContext](raw)
  try:
    if remainingMillis(context.deadline)<=0 or qualifyDescriptorReceipt()!=0:return -1
    result = (if probeDnsService(context.dns,context.role,-1.cint,context.deadline): 0.cint else: -1.cint)
  except CatchableError:
    result = -1

proc startDnsQualification*(graph:DnsGraphOwner; role:DnsOwnerRole;
                             identity:DnsServiceIdentity; sink:cint) =
  let i=roleIndex(role)
  check(graph!=nil,"dns.owner","missing graph")
  try:
    check(activePreparation(graph) and graph.roles[i].phase==drListeners and
      inspectListeners(graph,role,graph.deadline)==seExecuted,
      "dns.owner","exact DNS listeners unavailable")
    claimIdentity(graph,identity,role,true)
    graph.roles[i].probeIdentity=identity
    graph.roles[i].phase=drProbing
    var context=DnsProbeContext(dns:graph.dns,role:role,deadline:graph.deadline)
    openIdentity(graph,identity,role,true)
    graph.roles[i].probe=startHostDnsProbeWorker(identity.pin,graph.network,sink,
      identity.uid,identity.gid,graph.probeAllocations[i],
      serviceCharge(graph.probeAllocations[i]),dnsProbeOperation,addr context)
  except CatchableError:
    graph.roles[i].phase=drFailed
    failGraph(graph,graph.deadline)
    raise

proc observeDnsQualification*(graph:DnsGraphOwner; role:DnsOwnerRole):ProbeWorkerResult =
  let i=roleIndex(role)
  if graph==nil:return pwUncertain
  try:
    if not activePreparation(graph) or graph.roles[i].phase!=drProbing:
      result=pwUncertain
    else:
      result=observeProbeWorker(graph.roles[i].probe)
      if not live(graph.roles[i].service) or
          not verifiedGate(graph,graph.roles[i].identity,role,false,true,graph.deadline) or
          not verifiedGate(graph,graph.roles[i].probeIdentity,role,true,true,graph.deadline):result=pwFailed
      if result==pwPassed:
        let identity=graph.roles[i].probeIdentity
        if not setDnsNftGate(graph.nft,role,true,false,graph.deadline) or
            not closeClientBpfGate(graph.pool,identity.pin.inode) or
            not verifiedGate(graph,identity,role,true,false,graph.deadline) or
            inspectListeners(graph,role,graph.deadline)!=seExecuted:result=pwFailed
  except CatchableError:result=pwUncertain
  case result
  of pwPassed:graph.roles[i].phase=drVerified
  of pwFailed,pwUncertain:
    graph.roles[i].phase=drFailed
    failGraph(graph,graph.deadline)
  of pwPending:discard

proc verifyDnsGraphListeners*(graph:DnsGraphOwner; deadline:int64):bool =
  ## Three service owners only. This is intentionally not an active
  ## graph receipt: systemd-resolved and H/lease gates must also qualify.
  if graph==nil or graph.retiring or graph.retired or graph.quarantined or
      remainingMillis(deadline)<=0:return false
  try:
    checkReservation(default(ResourceBudget),
      bpfReservationCharge(graph.pool,graph.generation,graph.reservation),
      graph.bpfBudget,"dns.owner")
  except ValueError:return false
  for role in {dorUpstream, dorFrontendLocal, dorFrontendPrivacy}:
    let state=graph.roles[roleIndex(role)]
    if state.phase!=drVerified or not verifyServiceResources(state.service) or
        not verifyServiceAllocation(state.probeIdentity.pin,graph.probeAllocations[roleIndex(role)]) or
        not verifiedGate(graph,state.probeIdentity,role,true,false,deadline) or
        inspectListeners(graph,role,deadline)!=seExecuted:return false
  true

proc stageDnsHostProjection*(graph:DnsGraphOwner; candidate:CandidateGeneration) =
  ## The enclosing transaction records the runtime file intent first.
  ## Split publication from activation so its exact inode can be
  ## journaled before signalling the independent systemd owner.
  check(graph!=nil,"dns.owner","missing DNS graph")
  try:
    check(activePreparation(graph) and candidate.digest==graph.generation and
      verifyDnsGraphListeners(graph,graph.deadline),"dns.owner","DNS graph not qualified")
    stageResolvedProjection(graph.resolved,candidate,graph.reservation,graph.nft,
      graph.hostStub,graph.primaryIpv4,graph.deadline,graph.hostDualStack)
  except CatchableError:
    failGraph(graph,graph.deadline)
    raise

proc dnsHostProjectionIdentity*(graph:DnsGraphOwner):tuple[device,inode:uint64] =
  if graph!=nil and graph.resolved!=nil:
    result=(graph.resolved.configDevice,graph.resolved.configInode)

proc activateDnsHostProjection*(graph:DnsGraphOwner; candidate:CandidateGeneration;
                                 cancel:cint):bool =
  if graph==nil:return false
  try:
    check(activePreparation(graph) and candidate.digest==graph.generation and
      verifyDnsGraphListeners(graph,graph.deadline) and
      activateResolvedProjection(graph.resolved,candidate,graph.nft,cancel,graph.deadline) and
      verifyDnsGraphListeners(graph,graph.deadline),"dns.owner","host resolver qualification failed")
    true
  except CatchableError:
    failGraph(graph,graph.deadline)
    false

proc verifyDnsGraph*(graph:DnsGraphOwner; candidate:CandidateGeneration; deadline:int64;
                     hostOpened=true):bool =
  graph!=nil and candidate.digest==graph.generation and
    verifyDnsGraphListeners(graph,deadline) and
    verifyResolvedProjection(graph.resolved,candidate,graph.nft,deadline,hostOpened)

proc setDnsHostReleaseGate*(graph:DnsGraphOwner; candidate:CandidateGeneration;
                            deadline:int64; opened:bool):bool =
  if graph==nil:return false
  try:
    check(verifyDnsGraph(graph,candidate,deadline,not opened) and
      setResolvedReleaseGate(graph.resolved,candidate,graph.nft,deadline,opened) and
      verifyDnsGraph(graph,candidate,deadline,opened),
      "dns.owner","host release gate transition failed")
    true
  except CatchableError:
    failGraph(graph,deadline)
    false

proc dnsRoleNftIdentity*(graph:DnsGraphOwner; role:DnsOwnerRole):DnsNftIdentity =
  check(graph!=nil and not graph.quarantined and not graph.retiring and
    not graph.retired and role!=dorHost,"dns.owner","DNS role NFT identity unavailable")
  let row=graph.roles[roleIndex(role)]
  check(row.phase in {drListeners,drProbing,drVerified} and row.identity.pin.fd>=3 and
    row.identity.pin.inode!=0 and row.identity.uid!=0,"dns.owner","DNS role cgroup identity unavailable")
  DnsNftIdentity(pin:row.identity.pin,uid:row.identity.uid)

proc dnsRoleProcessIdentity*(graph:DnsGraphOwner; role:DnsOwnerRole;
                              deadline:int64):tuple[scope,device,inode:uint64] =
  ## The retained pidfd identifies the leader, not a reused numeric PID.
  ## This is an ownership receipt, not permission to signal a shared owner.
  check(graph!=nil and not graph.quarantined and not graph.retiring and
    not graph.retired and remainingMillis(deadline)>0,
    "dns.owner","process owner unavailable")
  var identity:Stat
  if role==dorHost:
    let owner=graph.resolved
    check(verifyResolvedOwner(owner,deadline),"dns.owner","resolved owner changed")
    let fd=resolvedOwnerPidfd(owner)
    check(fd>=3 and fstat(fd,identity)==0 and identity.st_ino!=0 and
      owner.pin.inode!=0 and verifyResolvedOwner(owner,deadline),
      "dns.owner","resolved leader identity unavailable")
    return (owner.pin.inode,uint64(identity.st_dev),uint64(identity.st_ino))
  let row=graph.roles[roleIndex(role)]
  check(row.phase in {drListeners,drProbing,drVerified} and live(row.service) and
    verifyServiceResources(row.service) and row.identity.pin.inode!=0 and
    fstat(row.service.pidfd,identity)==0 and identity.st_ino!=0 and
    live(row.service) and remainingMillis(deadline)>0,
    "dns.owner","DNS service leader identity unavailable")
  (row.identity.pin.inode,uint64(identity.st_dev),uint64(identity.st_ino))

proc dnsRoleListenerIdentity*(graph:DnsGraphOwner; role:DnsOwnerRole;
                              deadline:int64):tuple[tcp,udp:uint64] =
  ## Only a verified daemon's current socket cookies are durable identity
  ## evidence. Probe sockets are ephemeral, never reported as live owners.
  check(graph!=nil and not graph.quarantined and not graph.retiring and
    not graph.retired and role!=dorHost,"dns.owner","listener owner unavailable")
  let i=roleIndex(role)
  check(graph.roles[i].phase==drVerified and inspectListeners(graph,role,deadline)==seExecuted,
    "dns.owner","listener identity changed")
  (graph.roles[i].tcpCookie,graph.roles[i].udpCookie)

proc dnsRoleListener6Identity*(graph:DnsGraphOwner; role:DnsOwnerRole;
                               deadline:int64):tuple[tcp,udp:uint64] =
  discard dnsRoleListenerIdentity(graph,role,deadline)
  let i=roleIndex(role)
  check(dnsListenerEndpoints(graph.dns,role).len==2 and
    graph.roles[i].tcp6Cookie!=0 and graph.roles[i].udp6Cookie!=0,
    "dns.owner","native IPv6 frontend listener unavailable")
  (graph.roles[i].tcp6Cookie,graph.roles[i].udp6Cookie)

proc dnsHostStubIdentity*(graph:DnsGraphOwner; deadline:int64):tuple[tcp,udp:uint64] =
  check(graph!=nil and not graph.quarantined and not graph.retiring and not graph.retired,
    "dns.owner","host resolver unavailable")
  hostStubIdentity(graph.resolved,deadline)

proc dnsGraphHostStubAddress*(graph:DnsGraphOwner):string =
  check(graph!=nil and not graph.quarantined and not graph.retiring and
    not graph.retired and graph.hostStub in [hostStubAddress,hostStubAddress6],
    "dns.owner","host stub endpoint unavailable")
  graph.hostStub

proc dnsGraphHostDualStack*(graph:DnsGraphOwner):bool =
  discard dnsGraphHostStubAddress(graph)
  graph.hostDualStack

proc dnsHostStubExtraIdentity*(graph:DnsGraphOwner; deadline:int64):tuple[tcp,udp:uint64] =
  check(dnsGraphHostDualStack(graph),"dns.owner","additional resolver stub unavailable")
  hostStubExtraIdentity(graph.resolved,deadline)

proc dnsGraphUpstreamSelection*(graph:DnsGraphOwner; generation:string):JsonNode =
  ## Called only after the broker's current infrastructure readback.
  ## Expose the exact effective catalog actually handed to Stubby,
  ## not the desired catalog or a claim that every route is healthy.
  check(graph!=nil and graph.generation==generation and not graph.quarantined and
    not graph.retiring and not graph.retired and graph.roles[0].phase==drVerified,
    "dns.owner","qualified upstream catalog unavailable")
  dnsUpstreamSelection(graph.dns)

proc hostStubEndpoints*(graph:DnsGraphOwner; candidate:CandidateGeneration;
                        deadline:int64):seq[VerifiedEndpoint] =
  ## Reserve both native addresses and the proxy-only .54. Only the
  ## selected stubs can pass the independent resolver-owner gate.
  let selected=dnsGraphHostStubAddress(graph)
  let verified=exclusiveHostStub(graph.resolved,candidate,graph.nft,deadline)
  for address in [hostStubAddress,hostStubAddress6,"127.0.0.54"]:
    let owned=address==selected or (graph.hostDualStack and address==hostStubAddress6)
    for protocol in {fpTcp, fpUdp}:
      result.add(VerifiedEndpoint(address:parseIpAddress(address),port:hostStubPort,
        protocol:protocol,kind:(if owned:epManagedDns else:epResolverListener),
        ownerAuthorized:verified and owned))

iterator dnsGraphProcessItems*(graph:DnsGraphOwner):ServiceProcess =
  if graph!=nil:
    for state in graph.roles:
      if state.service!=nil:yield state.service
      if state.probe!=nil:yield state.probe

proc dnsGraphProcesses*(graph:DnsGraphOwner):seq[ServiceProcess] =
  for child in dnsGraphProcessItems(graph):
    result.add(child)

proc stopUncertainDnsChildren*(graph:DnsGraphOwner) =
  ## Emergency stop of exact owned processes only. This never removes
  ## network policy, retires a reservation or changes resolved's state.
  ## Attempt every child even if a different receipt is uncertain.
  if graph==nil or graph.retired:return
  graph.retiring=true
  graph.quarantined=true
  let children=dnsGraphProcesses(graph)
  for child in children:
    try:discard beginServiceRetirement(child)
    except CatchableError:discard
  for child in children:
    try:discard observeServiceRetirement(child)
    except CatchableError:discard

proc retireDnsGraph*(graph:DnsGraphOwner; deadline:int64):ServiceRetireState =
  ## The caller closes workload ingress first. This owner attempts its
  ## independent H/BPF closure before terminating dependent processes.
  ## Failed readback still permits exact emergency process termination,
  ## but never removal of kernel boundaries or release of resources.
  if graph==nil or graph.retired:return stRetired
  graph.retiring=true
  if not closeDnsGraphGates(graph,deadline):
    stopUncertainDnsChildren(graph)
    return stUncertain
  # Independent termination requests are issued to ALL authenticated
  # private owners before the resolver's potentially blocking reload or
  # any reap. All H/BPF gates are closed, so no dependency needs a live
  # upstream for an orderly traffic drain. Retain uncertain receipts.
  let children=[graph.roles[0].probe,graph.roles[1].probe,graph.roles[2].probe,
    graph.roles[1].service,graph.roles[2].service,graph.roles[0].service]
  var pending,uncertain:bool
  for child in children:
    try:
      if not beginServiceRetirement(child):uncertain=true
    except CatchableError:uncertain=true
  let hostRetired=try:retireResolvedProjection(graph.resolved,graph.nft,deadline)
                  except CatchableError:false
  for child in children:
    try:
      case observeServiceRetirement(child)
      of stPending:pending=true
      of stUncertain:uncertain=true
      of stRetired:discard
    except CatchableError:uncertain=true
  if uncertain or not hostRetired:
    stopUncertainDnsChildren(graph)
    return stUncertain
  if pending:return stPending
  graph.retired=true
  stRetired

proc dnsGraphOwnerSelfTest*():bool =
  if dnsServiceArguments(dorUpstream) != @["stubby","-C","/proc/self/fd/3"]:return false
  if dnsServiceArguments(dorFrontendLocal)!=dnsServiceArguments(dorFrontendPrivacy):return false
  if "--pid-file" notin dnsServiceArguments(dorFrontendPrivacy):return false
  var rejected=false
  try:discard dnsServiceArguments(dorHost)
  except ValueError:rejected=true
  stopUncertainDnsChildren(nil)
  var graph=DnsGraphOwner()
  stopUncertainDnsChildren(graph)
  rejected and graph.retiring and graph.quarantined and not graph.retired and
    not verifyDnsGraphListeners(nil,0) and retireDnsGraph(nil,0)==stRetired
