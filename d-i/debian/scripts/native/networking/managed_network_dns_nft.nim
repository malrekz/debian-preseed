## Independent host nftables boundaries for infrastructure and workload cgroups.
## All grants use the same normalized endpoint-only projection as BPF.
## A service/probe gate is scoped to an exact pinned cgroup and dedicated UID.
## Workload DNAT is NOT authorized here: loopback-only service relationships
## are sufficient for qualification; actual lease ingress requires H admission.
import std/[json,net,sets,strutils,tables,posix]
import native_deadlines
import managed_network_transport, managed_network_firewall, managed_network_dns
import managed_network_generation, managed_network_service_owner, managed_network_veth_tuning

func cbool(v: bool): cint {.inline.} =
  if v: 1.cint else: 0.cint

const
  dnsOwners* = 7
  hostForwardChainCount* = 4
  dnsPriority = -90 # after conntrack/DNAT, before ordinary filter chains
  # The desktop base table clears this bit before this hook, and consumes it
  # on the matching reserved interfaces or exact host UDP listener after
  # the hook. It is never a route mark.
  hostAcceptMark = 0x40000000
  hostAcceptStatement = "meta mark set meta mark | 0x40000000 "
  hostHandoffChains = ["mn_forward_dispatch","mn_local_in","mn_local_out","mn_dns_in","mn_dns_out","listener_in"]
  # Tailscale's exact netkit link can request only the local DNS frontend.
  # Clear supplied marks before its -91 handoff, including on other devices.
  netkitDnsMark = "0x20000000"
  netkitDnsClear = 0xDFFFFFFF'u32
  netkitDnsResetPriority = -92
  netkitDnsNames = ["netkit_dns_input", "netkit_dns_output"]
  hostZonePriority = -300 # before the conntrack lookup
  hostZoneHooks = ["host_zone_out_hook","host_zone_in_hook"]
  sourceNatPriority = 100 # standard netfilter srcnat priority
  destinationNatPriority = -100 # standard netfilter dstnat priority

type
  DnsGateIndex = range[0..dnsOwners-1]
  DnsGateSet = set[DnsGateIndex]
  DnsNftIdentity* = object
    pin*:ServicePin
    uid*:uint32
  NftQuotaKind = enum nqNone,nqFlowCount,nqNewPacketRate,nqTcpFlowCount,nqUdpFlowCount
  DnsNftRule = object
    tag,verdict,target:string
    predicate,hostHandoff,netkitMarkReset:bool
    quota:NftQuotaKind
    ceiling:int64
    zoneSet:uint16
    dnatEndpoint:DnsEndpoint
  HostFlowQuota = object
    flows,newPacketsPerSecond:int64
    tcpFlows,udpFlows:int64
  HostForwardLink* = object
    ## Populated only from broker-owned link/address/route receipts.
    slot*,hostIndex*,peerIndex*,uplinkIndex*,uplinkIndex6*,leaseMtu*:int
    hostTag*,uplinkName*,uplinkSource*,uplinkGateway*,uplinkName6*,uplinkSource6*,uplinkGateway6*:string
    ipv4Ready*,ipv6Ready*,delegatedIpv6*:bool
    sourceIpv4*,sourceIpv6*:IpAddress
    routerIpv4*,routerIpv6*:IpAddress # E-side H-facing addresses; unused on A-H
  DnsNftBatch = object
    table,marker,stage:string
    chains:Table[string,seq[DnsNftRule]]
    hostSlots:seq[string]
    hostZone:uint16
    gateCount:int
  HostResolverFence = object
    path:tuple[path:string,level:int]
    uid:uint32
    cache:DnsEndpoint
    primary:string
    dual,privacy:bool
    privacyPort:int
    privacyDns6:string
  DnsNftOwner* {.acyclic.} = ref object
    host:ServicePin
    resolverFencePin:ServicePin # borrowed from the retained DNS graph
    resolverFencePath:tuple[path:string,level:int]
    isolatedHost:ServicePin # authenticated H pin for private A operations
    directPeer,directTag:string
    directIndex,directHostIndex:cint
    generation:string
    reservation:ReservationId
    identities:array[dnsOwners,DnsNftIdentity]
    paths:array[dnsOwners,tuple[path:string,level:int]]
    projections:array[dnsOwners,string]
    ulaPrefix:UlaPrefix # qualified at infrastructure bootstrap, not client input
    serviceAddress6:string # exact address used for this generation's frontend rules
    batch:DnsNftBatch
    handle:uint64
    snapshot:JsonNode
    opened:DnsGateSet
    forwardOpened,forwardStartupOpened,forwardServiceOpened:HashSet[int]
    forwardLinks:Table[ReservationId,HostForwardLink]
    quarantined,retired,creationAttempted:bool
  HostForwardNft* {.acyclic.} = ref object
    boundary:DnsNftOwner
    generation,boundaryGeneration:string
    boundaryReservation:ReservationId
    reservation:ReservationId
    link:HostForwardLink
    forwardingGateways4:array[2,array[46,char]]
    forwardingGateways6:array[2,array[16,uint8]]
    hostName:string
    projection,localProjection:OutboundProjection
    proxyProjection,proxyLocalProjection:OutboundProjection
    startupProxyProjection,startupProxyLocalProjection:OutboundProjection
    reservedPrefixes:seq[string]
    routed:RoutedFirewallBatch
    dnsProtocols:set[WireProtocol]
    dnsAddress:string
    dnsEndpoint:DnsEndpoint
    secondaryDns:WorkloadDnsGrant
    dnsIndex:int
    dnsSocketScope:string
    dnsUid:uint32
    quota:HostFlowQuota
    relatedErrors,neighborDiscovery,ipv6Nat,delegatedIpv6,ordinaryRepliesDisabled:bool
    delegatedPrefix:string
    icmpProjection:IcmpProjection
    inbound:InboundProjection
    attempted,staged,retired,flowRetirementAttempted:bool
    startupAttempted,startupSealed:bool
  HostWorkloadNft* {.acyclic.} = ref object
    boundary:DnsNftOwner
    hostLocal,applicationLocal,privateProxy:bool

proc hostNftRaw(ns:cint; device,inode:uint64; operation,cleanup:cint;
                command,table,marker:cstring; output:cstring; capacity:csize_t; handle:ptr uint64;
                deadline:int64):cint {.importc:"mn_host_nft".}
proc isolatedNftRaw(host,ns:cint; device,inode:uint64; operation,cleanup:cint;
                command,table,marker:cstring; output:cstring; capacity:csize_t; handle:ptr uint64;
                deadline:int64):cint {.importc:"mn_isolated_nft".}
proc directApplicationNftRaw(host,ns:cint; device,inode:uint64;
                peer,tag:cstring; peerIndex,hostIndex:cint; operation,cleanup:cint;
                command,table,marker:cstring; output:cstring; capacity:csize_t; handle:ptr uint64;
                deadline:int64):cint {.importc:"mn_direct_application_nft".}

proc dnsNftTableName*(transaction:string):string =
  check(transaction.len==32 and transaction.allCharsInSet({'0'..'9','a'..'f'}),
    "dns.nft","invalid durable table transaction")
  "mn_dns_" & transaction

proc dnsNftMarker*(transaction:string; reservation:ReservationId):string =
  discard dnsNftTableName(transaction)
  check(reservation!=0,"dns.nft","invalid durable table reservation")
  "labwc-dns-" & transaction & "-" & $reservation

proc reconcilePreProjectionDnsTable*(host:ServicePin; transaction:string;
                                     reservation:ReservationId; recorded:uint64;
                                     remove:bool; deadline:int64):bool =
  ## Restricted to the cold bootstrap recovery coordinator. It must
  ## prove all service leaves empty, no surviving BPF objects, no
  ## workload or resolver publication, and no other managed H tables
  ## BEFORE calling with remove=true. No table is adopted or reopened.
  let table=dnsNftTableName(transaction)
  let marker=dnsNftMarker(transaction,reservation)
  if host.fd<3 or host.inode==0:return false
  var unused:array[1,char]
  var observed:uint64
  let status=hostNftRaw(host.fd,host.device,host.inode,0,1,nil,
    table.cstring,marker.cstring,cast[cstring](addr unused[0]),1,addr observed,deadline)
  if status==0:return observed==0
  if status!=1 or recorded==0 or observed!=recorded:return false
  if not remove:return true
  let command="delete table inet " & table & "\n"
  var output:array[256,char]
  var expected=recorded
  if hostNftRaw(host.fd,host.device,host.inode,1,1,command.cstring,
      table.cstring,marker.cstring,cast[cstring](addr output[0]),csize_t(output.len),
      addr expected,deadline)<0:return false
  observed=0
  hostNftRaw(host.fd,host.device,host.inode,0,1,nil,
    table.cstring,marker.cstring,cast[cstring](addr unused[0]),1,addr observed,deadline)==0 and observed==0

proc dnsNftIndex*(role:DnsOwnerRole; probe:bool):int =
  check(not (role==dorHost and probe),"dns.nft","host resolver probe is separately owned")
  2*ord(role)+ord(probe)

proc gateName(i:int; inbound:bool):string = (if inbound:"ig" else:"og") & $i
proc allowName(i:int; inbound:bool):string = (if inbound:"ia" else:"oa") & $i

proc validPath(path:string; level:int):bool =
  if path.len notin 1..4095 or level notin 1..255:return false
  let parts=path.split('/')
  if parts.len!=level:return false
  for part in parts:
    if part.len notin 1..255 or part in [".",".."] or
      not part.allCharsInSet({'a'..'z','A'..'Z','0'..'9','.','_','-','@'}):return false
  true

proc socketScope(path:string; level:int):string =
  check(validPath(path,level),"dns.nft","invalid pinned cgroup path")
  "socket cgroupv2 level " & $level & " \"" & path & "\" "

proc endpointMatch(endpoint:DnsEndpoint; protocol:WireProtocol; source:bool):string =
  let ip=parseIpAddress(endpoint.address)
  check((dnsPrivateLoopback(ip) or dnsServiceLane6(ip)) and endpoint.port in 1024..65535 and protocol in {fpTcp,fpUdp},
    "dns.nft","invalid private listener")
  let proto=if protocol==fpTcp:"tcp" else:"udp"
  let v4=ip.family==IpAddressFamily.IPv4
  "meta nfproto " & (if v4:"ipv4" else:"ipv6") & " meta l4proto " & proto &
    (if v4:" ip " else:" ip6 ") &
    (if source:"saddr " else:"daddr ") & $ip & " " & proto &
    (if source:" sport " else:" dport ") & $endpoint.port & " "

proc listenerOriginal(endpoint:DnsEndpoint):string =
  let ip=parseIpAddress(endpoint.address)
  check(dnsPrivateLoopback(ip) or dnsServiceLane6(ip),"dns.nft","invalid original listener")
  "ct original " & (if ip.family==IpAddressFamily.IPv4:"ip" else:"ip6") &
    " daddr " & $ip & " ct original proto-dst " & $endpoint.port & " "

proc replyMatch(cell:TupleCell):string =
  let ip=if cell.remote.address.family==IpAddressFamily.IPv4:"ip" else:"ip6"
  let proto=if cell.protocol==fpTcp:"tcp" else:"udp"
  nftOutboundMatch(cell,true) & " " & ip & " saddr " &
    $cell.remote.address & "/" & $cell.remote.bits & " " & proto &
    " sport " & nftPortIntervals(cell.ports)

proc addChain(batch:var DnsNftBatch; name:string; hook="") =
  check(not batch.chains.hasKey(name),"dns.nft","duplicate chain")
  batch.chains[name]= @[]
  batch.stage.add("create chain inet " & batch.table & " " & name)
  if name in hostZoneHooks or (name=="host_zone_output" and hook.len>0):
    check(batch.hostZone!=0 and hook==(if name=="host_zone_in_hook":"prerouting" else:"output"),
      "network.host","invalid zone assignment hook")
    batch.stage.add(" { type filter hook " & hook & " priority " &
      $hostZonePriority & "; policy accept; }")
  elif name in netkitDnsNames:
    check(hook in ["input","output"] and name=="netkit_dns_" & hook,
      "dns.nft","invalid netkit DNS reset hook")
    batch.stage.add(" { type filter hook " & hook & " priority " & $netkitDnsResetPriority & "; policy accept; }")
  elif hook=="prerouting":
    check(name=="mn_dns_nat","network.forward","unexpected destination NAT chain")
    batch.stage.add(" { type nat hook prerouting priority " &
      $destinationNatPriority & "; policy accept; }")
  elif hook=="output_nat":
    check(name=="privacy_dns_nat","network.host","unexpected host privacy DNS NAT chain")
    batch.stage.add(" { type nat hook output priority " &
      $destinationNatPriority & "; policy accept; }")
  elif hook=="postrouting":
    check(name=="mn_forward_nat","network.forward","unexpected NAT chain")
    batch.stage.add(" { type nat hook postrouting priority " &
      $sourceNatPriority & "; policy accept; }")
  elif hook.len>0:
    batch.stage.add(" { type filter hook " & hook & " priority " &
      $dnsPriority & "; policy accept; }")
  batch.stage.add("\n")

proc addRule(batch:var DnsNftBatch; chain,predicate,verdict:string; target=""; tagOverride="";
             hostHandoff=false) =
  check(batch.chains.hasKey(chain) and verdict in ["accept","drop","jump","masquerade"] and
    (verdict!="masquerade" or chain.startsWith("fn_")) and
    (not hostHandoff or (chain in hostHandoffChains and verdict=="jump" and predicate.len>0)) and
    ((verdict=="jump" and batch.chains.hasKey(target)) or
     (verdict!="jump" and target.len==0)),"dns.nft","invalid rule verdict")
  let tag=if tagOverride.len>0:tagOverride else:"mn-" & chain & "-" & $batch.chains[chain].len
  check(tag.len in 1..96 and tag.allCharsInSet({'a'..'z','0'..'9','-','_'}),
    "dns.nft","invalid rule identity")
  batch.chains[chain].add(DnsNftRule(tag:tag,verdict:verdict,target:target,predicate:predicate.len>0,
    hostHandoff:hostHandoff))
  batch.stage.add("add rule inet " & batch.table & " " & chain & " " &
    predicate & (if hostHandoff:hostAcceptStatement else:"") & verdict &
    (if target.len>0:" " & target else:"") &
    " comment \"" & tag & "\"\n")
  check(batch.stage.len<=65536,"dns.nft","host batch exceeds native transaction bound")

proc addHostZoneAssignment(batch:var DnsNftBatch; predicate:string) =
  check(batch.hostZone!=0 and predicate.len>0 and batch.chains.hasKey("host_zone_output") and
    batch.chains["host_zone_output"].len==0,"network.host","invalid zone assignment")
  let tag="ct-zone-" & $batch.hostZone
  batch.chains["host_zone_output"].add(DnsNftRule(tag:tag,verdict:"accept",predicate:true,
    zoneSet:batch.hostZone))
  batch.stage.add("add rule inet " & batch.table & " host_zone_output " & predicate &
    "ct original zone set " &
    $batch.hostZone & " accept comment \"" & tag & "\"\n")
  check(batch.stage.len<=65536,"network.host","zone assignment exceeds native transaction bound")

proc addDnsDnat(batch:var DnsNftBatch; predicate,tag:string; endpoint:DnsEndpoint;
                ula:UlaPrefix=default(UlaPrefix); chain="mn_dns_nat") =
  let address=parseIpAddress(endpoint.address)
  let v4=address.family==IpAddressFamily.IPv4
  # IPv6 service delivery changes only the port of the reserved native
  # service address. Do not DNAT IPv6 from a veth into ::1 or another
  # interface, and never conflate local delivery with uplink NAT66.
  check((if v4:dnsPrivateLoopback(address)
    else:(ula[0]==0xfd'u8 and address==ulaDnsAddress(ula)) or dnsServiceLane6(address)) and
    endpoint.port in 1024..65535 and endpoint.address == $address and
    chain in ["mn_dns_nat","privacy_dns_nat"] and batch.chains.hasKey(chain) and predicate.len>0 and
    tag.len in 1..96 and tag.allCharsInSet({'a'..'z','0'..'9','-','_'}),
    "network.forward","invalid destination NAT intent")
  batch.chains[chain].add(DnsNftRule(tag:tag,verdict:"dnat",
    predicate:true,dnatEndpoint:endpoint))
  let target=if v4:"ip to " & endpoint.address else:"ip6 to [" & endpoint.address & "]"
  batch.stage.add("add rule inet " & batch.table & " " & chain & " " & predicate &
    "dnat " & target & ":" & $endpoint.port & " comment \"" & tag & "\"\n")
  check(batch.stage.len<=65536,"network.forward","DNS NAT batch exceeds native transaction bound")

proc addQuotaRule(batch:var DnsNftBatch; chain:string; kind:NftQuotaKind; ceiling:int64; target="") =
  # Anonymous stateful expressions are owned by this ONE lease chain.
  # Their state is not duplicated for each allowed tuple, protocol or IP
  # family. Never use a dynamic set whose insertion failure could bypass
  # the quota; the final deny remains in place on an unmatched count.
  check(batch.chains.hasKey(chain) and kind!=nqNone and
    ceiling in 1'i64..int64(high(uint32)),"network.host","invalid lease flow quota")
  let tag="mn-" & chain & "-" & $batch.chains[chain].len
  let protocol=kind in {nqTcpFlowCount,nqUdpFlowCount}
  check((if protocol:target!=chain and batch.chains.hasKey(target) else:target.len==0),
    "network.host","invalid quota jump target")
  let verdict=if protocol:"jump" elif kind==nqFlowCount:"accept" else:"drop"
  let expression=case kind
    of nqTcpFlowCount:"ct original protocol tcp ct count " & $ceiling
    of nqUdpFlowCount:"ct original protocol udp ct count " & $ceiling
    of nqFlowCount:"ct count " & $ceiling
    of nqNewPacketRate:"ct state new limit rate over " & $ceiling & "/second burst 1 packets"
    of nqNone:"" # rejected by the quota-kind guard above
  batch.chains[chain].add(DnsNftRule(tag:tag,verdict:verdict,target:target,predicate:true,
    quota:kind,ceiling:ceiling))
  batch.stage.add("add rule inet " & batch.table & " " & chain & " " &
    expression & " " & verdict & (if protocol:" " & target else:"") & " comment \"" & tag & "\"\n")
  check(batch.stage.len<=65536,"network.host","quota batch exceeds native transaction bound")

proc workloadHostQuota(budget:ResourceBudget; stateObjects:int):HostFlowQuota =
  let limits=workloadFlowCeilings(budget,stateObjects)
  HostFlowQuota(flows:limits.total,tcpFlows:limits.tcp,udpFlows:limits.udp,
    newPacketsPerSecond:budget[capNewSessions])

proc validTransportQuota(quota:HostFlowQuota):bool =
  quota.flows in 1'i64..int64(high(uint32)) and
    quota.newPacketsPerSecond in 1'i64..int64(high(uint32)) and
    quota.tcpFlows in 0'i64..quota.flows and quota.udpFlows in 0'i64..quota.flows and
    quota.tcpFlows+quota.udpFlows>=quota.flows

proc addTransportQuota(batch:var DnsNftBatch; chain,aggregate:string; quota:HostFlowQuota) =
  ## All remote tuples and both directions enter the same protocol and
  ## aggregate gates. Independent H/E enforcement is not additive.
  check(validTransportQuota(quota),"network.host","invalid transport quota partition")
  batch.addQuotaRule(chain,nqNewPacketRate,quota.newPacketsPerSecond)
  if quota.tcpFlows>0:batch.addQuotaRule(chain,nqTcpFlowCount,quota.tcpFlows,aggregate)
  if quota.udpFlows>0:batch.addQuotaRule(chain,nqUdpFlowCount,quota.udpFlows,aggregate)
  batch.addRule(chain,"","drop")
  batch.addQuotaRule(aggregate,nqFlowCount,quota.flows)
  batch.addRule(aggregate,"","drop")

proc closedWorkloadBoundary(batch:var DnsNftBatch; veth:VethCatalog; ula:UlaPrefix) =
  ## No workload is admitted at first-generation infrastructure startup.
  ## Use exact reserved H interface names, not an unrestricted prefix
  ## wildcard. The caller first proves all names/pools free of foreign
  ## links/routes. This chain remains immutable until a real lease
  ## coordinator supplies independently verified narrow admission rules.
  check(veth.maxLeases in 1..16384,"network.host","invalid host slot capacity")
  var names:seq[string]
  for slot in 0..<veth.maxLeases:
    let name=hostLeaseInterface(veth,slot)
    batch.hostSlots.add(name)
    names.add("\"" & name & "\"")
  batch.stage.add("create set inet " & batch.table & " mn_host_slots { type ifname; flags constant; elements = { " &
    names.join(", ") & " }; }\n")
  # Keep the mutable forwarding gate and its exact per-lease policy
  # in this owner table. An accept in another base chain could not
  # override the reserved-pool deny.
  batch.stage.add("create set inet " & batch.table & " mn_forward_admit { type iface_index; }\n")
  # A startup qualification is never an ordinary workload admission.
  batch.stage.add("create set inet " & batch.table & " mn_forward_startup { type iface_index; }\n")
  batch.stage.add("create set inet " & batch.table & " mn_forward_service { type iface_index; }\n")
  batch.addChain("mn_forward_dispatch")
  batch.addChain("mn_forward_nat","postrouting")
  batch.addChain("mn_dns_nat","prerouting")
  batch.addChain("mn_dns_in")
  batch.addChain("mn_dns_out")
  batch.addChain("mn_local_in")
  batch.addChain("mn_local_out")
  batch.addRule("input","","jump","mn_dns_in")
  batch.addRule("output","","jump","mn_dns_out")
  batch.addRule("input","","jump","mn_local_in")
  batch.addRule("output","","jump","mn_local_out")
  batch.addRule("forward","","jump","mn_forward_dispatch")
  let members="@mn_host_slots "
  for chain in ["input","forward","output"]:
    if chain!="output":batch.addRule(chain,"iifname " & members,"drop")
    if chain!="input":batch.addRule(chain,"oifname " & members,"drop")
    for pool in [veth.hostPool,veth.transitPool]:
      let prefix=poolPrefix(pool)
      batch.addRule(chain,"ip saddr " & prefix & " ","drop")
      batch.addRule(chain,"ip daddr " & prefix & " ","drop")
    # Only the independently qualified persistent /48 is reserved.
    # Never install a general fc00::/7 deny against unrelated host LANs.
    if ula[0]==0xfd'u8:
      let prefix= $ulaPoolAddress(ula) & "/48 "
      batch.addRule(chain,"ip6 saddr " & prefix,"drop")
      batch.addRule(chain,"ip6 daddr " & prefix,"drop")

proc dnsLeaseChain(index:int; inbound:bool):string =
  check(index in [dnsNftIndex(dorFrontendLocal,false),dnsNftIndex(dorFrontendPrivacy,false)],
    "network.forward","not an application DNS frontend")
  (if inbound:"dli" else:"dlo") & $index

proc addNetkitDnsHandoff(batch:var DnsNftBatch; endpoint:DnsEndpoint; uid:uint32) =
  if parseIpAddress(endpoint.address).family!=IpAddressFamily.IPv4:return
  for hook in ["input","output"]:
    let chain="netkit_dns_" & hook
    let tag="mn-" & chain & "-reset"
    batch.addChain(chain,hook)
    batch.chains[chain].add(DnsNftRule(tag:tag,netkitMarkReset:true))
    batch.stage.add("add rule inet " & batch.table & " " & chain &
      " meta mark set meta mark & 0xDFFFFFFF comment \"" & tag & "\"\n")
  # The frontend's own socket/UID gate still applies. Both directions and
  # both protocols share one bounded bootstrap conntrack inventory.
  let quota="netkit_dns_quota"
  batch.addChain(quota)
  batch.addQuotaRule(quota,nqNewPacketRate,32)
  batch.addQuotaRule(quota,nqFlowCount,64)
  batch.addRule(quota,"","drop")
  let index=dnsNftIndex(dorFrontendLocal,false)
  let peer="10.255.253.2"
  let original="ct original ip saddr " & peer & " ct original ip daddr 10.255.253.1 " &
    "ct original proto-dst 53 meta mark & " & netkitDnsMark & " == " & netkitDnsMark & " "
  for protocol in {fpTcp, fpUdp}:
    batch.addRule(dnsLeaseChain(index,true),"meta iifkind \"netkit\" ip saddr " & peer & " " &
      endpointMatch(endpoint,protocol,false) & original &
      "ct direction original ct state { new, established } ","jump",quota)
    batch.addRule(dnsLeaseChain(index,false),"meta oifkind \"netkit\" ip daddr " & peer & " " &
      endpointMatch(endpoint,protocol,true) & original & "meta skuid " & $uid &
      " ct direction reply ct state established ct status confirmed ","jump",quota)

proc renderDnsNft(dns:DnsCatalog; veth:VethCatalog; generation,transaction:string; reservation:ReservationId;
                  uids:array[dnsOwners,uint32]; paths:array[dnsOwners,tuple[path:string,level:int]];
                  projections:array[dnsOwners,OutboundProjection];
                  ula:UlaPrefix=default(UlaPrefix); hostStub6=false):DnsNftBatch =
  check(generation.len==64 and generation.allCharsInSet({'0'..'9','a'..'f'}) and
    transaction.len==32 and transaction.allCharsInSet({'0'..'9','a'..'f'}) and reservation!=0,
    "dns.nft","invalid durable generation or reservation")
  result.gateCount=dnsOwners
  result.table=dnsNftTableName(transaction)
  result.marker=dnsNftMarker(transaction,reservation)
  result.stage="create table inet " & result.table & " { comment \"" & result.marker & "\"; }\n"
  result.chains=initTable[string,seq[DnsNftRule]]()
  result.addChain("output","output")
  result.addChain("input","input")
  result.addChain("forward","forward")
  result.closedWorkloadBoundary(veth,ula)
  for i in 0..<dnsOwners:
    for inbound in false..true:
      result.addChain(gateName(i,inbound))
      result.addChain(allowName(i,inbound))
    if i in [dnsNftIndex(dorFrontendLocal,false),dnsNftIndex(dorFrontendPrivacy,false)]:
      for inbound in false..true:result.addChain(dnsLeaseChain(i,inbound))
  result.addNetkitDnsHandoff(dns.cache,uids[dnsNftIndex(dorFrontendLocal,false)])
  if dns.serviceAddress6.len>0:
    check(ula[0]==0xfd'u8 and parseIpAddress(dns.serviceAddress6)==ulaDnsAddress(ula),
      "dns.nft","native IPv6 service address is not the reserved lane")
    let self="ip6 saddr " & dns.serviceAddress6 & " ip6 daddr " & dns.serviceAddress6 & " "
    for role in {dorFrontendLocal, dorFrontendPrivacy}:
      let endpoint=dnsListenerEndpoints(dns,role)[1]
      let owner=dnsNftIndex(role,false)
      let probe=dnsNftIndex(role,true)
      let ownerScope=socketScope(paths[owner].path,paths[owner].level)
      let probeScope=socketScope(paths[probe].path,paths[probe].level)
      let ownerUid="meta skuid " & $uids[owner] & " "
      let probeUid="meta skuid " & $uids[probe] & " "
      for proto in {fpTcp, fpUdp}:
        let request=self & endpointMatch(endpoint,proto,false) &
          "ct direction original ct state { new, established } "
        let reply=self & endpointMatch(endpoint,proto,true) &
          "ct direction reply ct state established ct status confirmed "
        result.addRule("mn_dns_out","oifname \"lo\" " & probeScope & probeUid & request,
          "jump",gateName(probe,false))
        result.addRule("mn_dns_in","iifname \"lo\" " & ownerScope & request,
          "jump",gateName(owner,true))
        result.addRule("mn_dns_out","oifname \"lo\" " & ownerScope & ownerUid & reply,
          "jump",gateName(owner,false))
        result.addRule("mn_dns_in","iifname \"lo\" " & probeScope & reply,
          "jump",gateName(probe,true))
  if hostStub6:
    # The extra resolved socket uses FREEBIND and is not SO_BINDTODEVICE
    # scoped like the primary IPv4 stub. Fence every request/reply at
    # the exact local endpoint before its independent resolved gate.
    # No externally received, translated or forwarded stub packet can
    # become a local managed DNS connection.
    let index=dnsNftIndex(dorHost,false)
    for proto in ["tcp","udp"]:
      let request="meta nfproto ipv6 meta l4proto " & proto & " ip6 daddr ::1 " & proto & " dport 53 "
      let reply="meta nfproto ipv6 meta l4proto " & proto & " ip6 saddr ::1 " & proto & " sport 53 "
      for status in ["snat","dnat","expected"]:
        result.addRule("input",request & "ct status " & status & " ","drop")
        result.addRule("output",reply & "ct status " & status & " ","drop")
      result.addRule("input",request,"jump",gateName(index,true))
      result.addRule("output",reply,"jump",gateName(index,false))
      result.addRule("output",request & "oifname != \"lo\" ","drop")
      result.addRule("output",request & "ip6 saddr != ::1 ","drop")
      result.addRule("input",reply & "iifname != \"lo\" ","drop")
      result.addRule("input",reply & "ip6 daddr != ::1 ","drop")
      result.addRule("forward",request,"drop")
      result.addRule("forward",reply,"drop")
  var seenUids=initHashSet[uint32]()
  var seenPaths=initHashSet[string]()
  for i in 0..<dnsOwners:
    check(uids[i]!=0 and uids[i] notin seenUids and paths[i].path notin seenPaths and
      projections[i].isCompiled and projections[i].cells.len>0,
      "dns.nft","missing or reused DNS owner identity/projection")
    seenUids.incl(uids[i]);seenPaths.incl(paths[i].path)
    let role=DnsOwnerRole(i div 2)
    let probe=i mod 2!=0
    let scope=socketScope(paths[i].path,paths[i].level)
    let uid="meta skuid " & $uids[i] & " "
    let outGate=gateName(i,false)
    let inGate=gateName(i,true)
    let outAllow=allowName(i,false)
    let inAllow=allowName(i,true)
    # Managed daemons and probe children get no ordinary host-network
    # access. PID 1's resolved unit keeps its unrelated per-link DNS:
    # this table scopes it only when addressing the private graph.
    if role!=dorHost:
      result.addRule("output",scope,"jump",outGate)
      result.addRule("output",uid,"drop")
      result.addRule("input",scope,"jump",inGate)
    else:
      for listener in {dorUpstream, dorFrontendLocal, dorFrontendPrivacy}:
        let endpoint=dnsListenerEndpoint(dns,listener)
        for proto in {fpTcp, fpUdp}:
          result.addRule("output",scope & endpointMatch(endpoint,proto,false),"jump",outGate)
          result.addRule("output",uid & endpointMatch(endpoint,proto,false),"drop")
          result.addRule("input",scope & endpointMatch(endpoint,proto,true),"jump",inGate)
    # A helper-created expectation or unexpected source translation
    # cannot inherit an independently authorized DNS listener.
    # DNAT is accepted only through the exact routed-lease dispatch,
    # never by falling through to an ordinary loopback owner rule.
    for inbound in false..true:
      let chain=allowName(i,inbound)
      result.addRule(chain,"ct status expected ","drop")
      # Source NAT of an independently authorized outbound upstream
      # connection may be a property of the host's route (e.g. VPN).
      # Reject combined translation on listener/DNAT dispatch, not
      # unrelated upstream replies.
      result.addRule(chain,"ct status dnat ct status snat ","drop")
      if i in [dnsNftIndex(dorFrontendLocal,false),dnsNftIndex(dorFrontendPrivacy,false)]:
        result.addRule(chain,"ct status dnat ","jump",dnsLeaseChain(i,inbound))
      result.addRule(chain,"ct status dnat ","drop")
    for cell in projections[i].cells:
      check(cell.protocol in {fpTcp,fpUdp} and cell.endpoint!=epNone,
        "dns.nft","ordinary traffic cannot enter DNS owner boundary")
      result.addRule(outAllow,uid & "ct direction original ct state { new, established } " &
        nftOutboundMatch(cell,false) & " " & nftOutboundMatch(cell,true) & " ","accept")
      result.addRule(inAllow,"ct direction reply ct state established ct status confirmed " & replyMatch(cell) & " ","accept")
    if role==dorHost and hostStub6:
      for proto in ["tcp","udp"]:
        let original="ct original ip6 saddr ::1 ct original ip6 daddr ::1 ct original proto-dst 53 "
        let tupleScope="meta nfproto ipv6 meta l4proto " & proto & " ip6 saddr ::1 ip6 daddr ::1 "
        result.addRule(inAllow,scope & "iifname \"lo\" " & tupleScope & proto & " dport 53 " &
          "ct direction original ct state { new, established } " & original,"accept")
        result.addRule(outAllow,scope & uid & "oifname \"lo\" " & tupleScope & proto & " sport 53 " &
          "ct direction reply ct state established ct status confirmed " & original,"accept")
    if not probe and role!=dorHost:
      for endpoint in dnsListenerEndpoints(dns,role):
        for proto in {fpTcp, fpUdp}:
          # Only locally authorized clients can enter these listeners at
          # qualification. A routed or DNAT workload is never implied.
          # The local listener itself cannot inherit source-translated
          # requests or replies from another networking owner.
          result.addRule(inAllow,"ct direction original ct status snat " &
            endpointMatch(endpoint,proto,false),"drop")
          result.addRule(outAllow,"ct direction reply ct status snat " &
            endpointMatch(endpoint,proto,true),"drop")
          result.addRule(inAllow,"iifname \"lo\" ct direction original ct state { new, established } " &
            endpointMatch(endpoint,proto,false) & listenerOriginal(endpoint),"accept")
          result.addRule(outAllow,uid & "oifname \"lo\" ct direction reply ct state established ct status confirmed " &
            endpointMatch(endpoint,proto,true) & listenerOriginal(endpoint),"accept")
    for chain in [outAllow,inAllow,outGate,inGate]:
      result.addRule(chain,"","drop")
  # Reject every unmatched local or forwarded attempt at the reserved
  # service tuples. Existing unrelated host traffic is not a managed grant.
  for role in {dorUpstream, dorFrontendLocal, dorFrontendPrivacy}:
    for endpoint in dnsListenerEndpoints(dns,role):
      for proto in {fpTcp, fpUdp}:
        for chain in ["input","output","forward"]:
          for source in false..true:
            result.addRule(chain,endpointMatch(endpoint,proto,source),"drop")

proc ownedNft(owner:DnsNftOwner; operation,cleanup:cint; command,output:cstring;
              capacity:csize_t; handle:ptr uint64; deadline:int64):cint =
  if owner.directIndex>0:
    directApplicationNftRaw(owner.isolatedHost.fd,owner.host.fd,owner.host.device,owner.host.inode,
      owner.directPeer.cstring,owner.directTag.cstring,owner.directIndex,owner.directHostIndex,
      operation,cleanup,command,owner.batch.table.cstring,owner.batch.marker.cstring,
      output,capacity,handle,deadline)
  elif owner.isolatedHost.fd>=3:
    isolatedNftRaw(owner.isolatedHost.fd,owner.host.fd,owner.host.device,owner.host.inode,
      operation,cleanup,command,owner.batch.table.cstring,owner.batch.marker.cstring,
      output,capacity,handle,deadline)
  else:
    hostNftRaw(owner.host.fd,owner.host.device,owner.host.inode,operation,cleanup,command,
      owner.batch.table.cstring,owner.batch.marker.cstring,output,capacity,handle,deadline)

proc readNft(owner:DnsNftOwner; command:string; json:bool; deadline:int64;
             cleanup=false):string =
  check(owner!=nil and owner.host.fd>=3 and command.len in 1..65536 and
    '\0' notin command,"dns.nft","invalid native command")
  result=newString(if json:1048576 else:16384)
  var expected=owner.handle
  let n=ownedNft(owner,(if json:2.cint else:1.cint),cbool(cleanup),command.cstring,
    cast[cstring](addr result[0]),csize_t(result.len),addr expected,deadline)
  check(n>=0 and int(n)<=result.len,"dns.nft","native host transaction rejected")
  result.setLen(int(n))

proc identity(owner:DnsNftOwner; handle:var uint64; deadline:int64; cleanup=false):cint =
  var unused:array[1,char]
  ownedNft(owner,0,cbool(cleanup),nil,
    cast[cstring](addr unused[0]),1,addr handle,deadline)

proc currentPaths(owner:DnsNftOwner; retiringResolver=false):bool =
  for i in 0..<owner.batch.gateCount:
    if pinnedCgroupPath(owner.identities[i].pin)!=owner.paths[i]:return false
  # The exact immutable table readback remains mandatory for cleanup.
  # A departed external resolver cannot authorize a new gate, but need
  # not prevent retiring an independently closed workload zone.
  if not retiringResolver and owner.resolverFencePin.inode!=0 and
      pinnedCgroupPath(owner.resolverFencePin)!=owner.resolverFencePath:return false
  true

proc exactTable(owner:DnsNftOwner; deadline:int64; cleanup=false):bool =
  var handle:uint64
  owner.handle!=0 and identity(owner,handle,deadline,cleanup)==1 and handle==owner.handle

proc quotaMatches(expr:JsonNode; rule:DnsNftRule; matchCount:int):bool =
  if rule.quota in {nqFlowCount,nqTcpFlowCount,nqUdpFlowCount}:
    let protocol=rule.quota!=nqFlowCount
    let index=ord(protocol)
    if matchCount!=1+index or expr[index].kind!=JObject or expr[index].len!=1 or
        not expr[index].hasKey("ct count"):return false
    if protocol:
      if expr[0].kind!=JObject or expr[0].len!=1 or not expr[0].hasKey("match"):return false
      let match=expr[0]["match"]
      if match.kind!=JObject or match.len!=3 or match{"op"}.getStr!="==" or
          match{"left"} != %*{"ct":{"key":"protocol","dir":"original"}}:return false
      let expected=if rule.quota==nqTcpFlowCount:"tcp" else:"udp"
      let number=if rule.quota==nqTcpFlowCount:6 else:17
      if match{"right"} != %expected and match{"right"} != %number:return false
    let count=expr[index]["ct count"]
    if count.kind!=JObject or not count.hasKey("val") or count["val"].kind!=JInt or
        count["val"].getBiggestInt!=rule.ceiling:return false
    for key in count.keys:
      if key notin ["val","inv"]:return false
    return not count.hasKey("inv") or count["inv"] == %false
  if rule.quota==nqNewPacketRate:
    if matchCount!=2 or expr[0].kind!=JObject or expr[0].len!=1 or
        not expr[0].hasKey("match") or expr[1].kind!=JObject or expr[1].len!=1 or
        not expr[1].hasKey("limit"):return false
    let predicate=expr[0]["match"]
    if predicate != %*{"op":"==","left":{"ct":{"key":"state"}},"right":"new"}:return false
    let limit=expr[1]["limit"]
    if limit.kind!=JObject or not limit.hasKey("rate") or limit["rate"].kind!=JInt or
        limit["rate"].getBiggestInt!=rule.ceiling or limit{"per"}.getStr!="second" or
        limit{"burst"}.getBiggestInt!=1 or limit{"inv"} != %true:return false
    for key in limit.keys:
      if key notin ["rate","rate_unit","per","burst","burst_unit","inv"]:return false
    # libnftables omits packet units in the normal JSON representation.
    # A byte-oriented limit must never satisfy this packet-rate contract.
    return (not limit.hasKey("rate_unit") or limit["rate_unit"] == %"packets") and
      (not limit.hasKey("burst_unit") or limit["burst_unit"] == %"packets")
  false

proc verdictMatches(expr:JsonNode; rule:DnsNftRule):bool =
  if expr.kind!=JArray or expr.len<1:return false
  if rule.netkitMarkReset:
    return expr.len==1 and expr[0] == %*{"mangle":{"key":{"meta":{"key":"mark"}},
      "value":{"&":[{"meta":{"key":"mark"}},int64(netkitDnsClear)]}}}
  let matchCount=expr.len-1-ord(rule.hostHandoff)
  if (not rule.predicate and matchCount!=0) or (rule.predicate and matchCount<1):return false
  if rule.hostHandoff:
    if rule.verdict!="jump" or rule.quota!=nqNone or rule.zoneSet!=0 or matchCount<1 or
        expr[matchCount] != %*{"mangle":{"key":{"meta":{"key":"mark"}},
          "value":{"|":[{"meta":{"key":"mark"}},hostAcceptMark]}}}:return false
  if rule.quota!=nqNone:
    if not quotaMatches(expr,rule,matchCount):return false
  elif rule.zoneSet!=0:
    if expr.len<3 or expr[expr.len-2] != %*{"mangle":{"key":{"ct":{"key":"zone","dir":"original"}},
        "value":int(rule.zoneSet)}}:return false
    for i in 0..<expr.len-2:
      if expr[i].kind!=JObject or expr[i].len!=1 or not expr[i].hasKey("match"):return false
  else:
    for i in 0..<matchCount:
      if expr[i].kind!=JObject or expr[i].len!=1 or not expr[i].hasKey("match"):return false
  let last=expr[expr.len-1]
  if last.kind!=JObject or last.len!=1 or not last.hasKey(rule.verdict):return false
  if rule.verdict=="jump":
    last["jump"].kind==JObject and last["jump"].len==1 and
      last["jump"]{"target"}.getStr==rule.target
  elif rule.verdict=="dnat":
    let nat=last["dnat"]
    let family=if parseIpAddress(rule.dnatEndpoint.address).family==IpAddressFamily.IPv4:"ip" else:"ip6"
    nat.kind==JObject and nat.len==3 and nat{"family"} == %family and
      nat{"addr"} == %rule.dnatEndpoint.address and nat{"port"} == %rule.dnatEndpoint.port
  elif rule.verdict=="masquerade":
    # No ports, randomization, family override or other NAT flags.
    last["masquerade"].kind==JNull or
      (last["masquerade"].kind==JObject and last["masquerade"].len==0)
  else:last[rule.verdict].kind==JNull

proc gateIndex(batch:DnsNftBatch; chain:string):int =
  result = -1
  for i in 0..<batch.gateCount:
    if chain in [gateName(i,false),gateName(i,true)]:return i
  result = -1

proc snapshot(batch:DnsNftBatch; raw:string; handle:uint64; opened:DnsGateSet;
              forwardOpened,forwardStartupOpened,forwardServiceOpened:HashSet[int]):JsonNode =
  ## The atomic batch ACK establishes the compiled rule contents. Verify
  ## every chain and ordered rule in the kernel dump, then retain the
  ## complete immutable expression/handle inventory for drift detection.
  ## Mutable gate chains accept exactly one known jump before their drop.
  let root=parseJson(raw)
  check(root.kind==JObject and root.hasKey("nftables") and root["nftables"].kind==JArray and
    root["nftables"].len<=16384,"dns.nft","invalid kernel table inventory")
  var chains=initHashSet[string]()
  var counts=initTable[string,int]()
  var seenTable=false
  var seenHostSlots,seenForwardAdmit,seenForwardStartup,seenForwardService=false
  for index in forwardStartupOpened:
    check(index notin forwardOpened and index notin forwardServiceOpened,"network.forward","startup/live admission overlap")
  result=newJObject()
  for entry in root["nftables"]:
    check(entry.kind==JObject and entry.len==1,"dns.nft","unexpected kernel object")
    if entry.hasKey("metainfo"):continue
    for kind,body in entry:
      check(body.kind==JObject and body{"family"}.getStr=="inet","dns.nft","wrong family")
      if kind=="table":
        check(not seenTable and body{"name"}.getStr==batch.table and
          uint64(body{"handle"}.getBiggestInt)==handle,"dns.nft","wrong table")
        seenTable=true
        result["table"]=body
      elif kind=="set":
        let name=body{"name"}.getStr
        if name in ["mn_forward_admit","mn_forward_startup","mn_forward_service"]:
          let startup=name=="mn_forward_startup"
          let service=name=="mn_forward_service"
          check(batch.hostSlots.len>0 and
            (if startup:not seenForwardStartup elif service:not seenForwardService else:not seenForwardAdmit) and
            body{"table"}.getStr==batch.table and body{"type"}.getStr=="iface_index" and
            body{"handle"}.getBiggestInt>0,"network.forward","wrong admission set")
          # No timeout, dynamic insertion, interval or other implicit
          # behavior. Only the broker changes this exact membership.
          for field in body.keys:
            check(field in ["family","table","name","handle","type","elem","flags"],
              "network.forward","unexpected admission set property")
          if body.hasKey("flags"):
            check(body["flags"].kind==JArray and body["flags"].len==0,
              "network.forward","unexpected admission set flags")
          var admitted=initHashSet[int]()
          if body.hasKey("elem"):
            check(body["elem"].kind==JArray,"network.forward","invalid admission membership")
            for item in body["elem"]:
              check(item.kind==JInt and item.getBiggestInt in 1..int64(high(int32)) and
                int(item.getBiggestInt) notin admitted,"network.forward","invalid admission index")
              admitted.incl(int(item.getBiggestInt))
          check(admitted==(if startup:forwardStartupOpened elif service:forwardServiceOpened else:forwardOpened),
            "network.forward","admission membership changed")
          if body.hasKey("elem"):body.delete("elem")
          if startup:seenForwardStartup=true elif service:seenForwardService=true else:seenForwardAdmit=true
          result["set:" & name]=body
          continue
        # The exact slot set is a durable immutable part of the fence.
        # Do not accept an unrelated set or silently ignore its elements.
        check(batch.hostSlots.len>0 and not seenHostSlots and body{"table"}.getStr==batch.table and
          body{"name"}.getStr=="mn_host_slots" and body{"type"}.getStr=="ifname" and
          body{"handle"}.getBiggestInt>0 and body.hasKey("flags") and body["flags"].kind==JArray and
          body["flags"].len==1 and body["flags"][0].getStr=="constant" and
          body.hasKey("elem") and body["elem"].kind==JArray and body["elem"].len==batch.hostSlots.len,
          "dns.nft","host slot set contract changed")
        var names=initHashSet[string]()
        for item in body["elem"]:
          check(item.kind==JString and item.getStr notin names,
            "dns.nft","invalid host slot element")
          names.incl(item.getStr)
        for name in batch.hostSlots:
          check(name in names,"dns.nft","host slot set member missing")
        seenHostSlots=true
        result["set:mn_host_slots"]=body
      elif kind=="chain":
        let name=body{"name"}.getStr
        check(body{"table"}.getStr==batch.table and batch.chains.hasKey(name) and
          name notin chains and body{"handle"}.getBiggestInt>0,"dns.nft","foreign chain")
        chains.incl(name)
        if name in ["input","output","forward"]:
          check(body{"hook"}.getStr==name and body{"type"}.getStr=="filter" and
            body{"policy"}.getStr=="accept" and body{"prio"}.getInt==dnsPriority,
            "dns.nft","unexpected hook contract")
        elif name in hostZoneHooks or (name=="host_zone_output" and
            not batch.chains.hasKey(hostZoneHooks[0])):
          check(batch.hostZone!=0 and
            body{"hook"}.getStr==(if name==hostZoneHooks[1]:"prerouting" else:"output") and
            body{"type"}.getStr=="filter" and body{"policy"}.getStr=="accept" and
            body{"prio"}.kind==JInt and body{"prio"}.getInt==hostZonePriority,
            "network.host","unexpected original-zone assignment hook")
        elif name in netkitDnsNames:
          check(body{"hook"}.getStr==name["netkit_dns_".len..^1] and body{"type"}.getStr=="filter" and
            body{"policy"}.getStr=="accept" and body{"prio"}.kind==JInt and
            body{"prio"}.getInt==netkitDnsResetPriority,"dns.nft","unexpected netkit DNS reset hook")
        elif name=="mn_dns_nat":
          check(batch.hostSlots.len>0 and body{"hook"}.getStr=="prerouting" and
            body{"type"}.getStr=="nat" and body{"policy"}.getStr=="accept" and
            body{"prio"}.kind==JInt and body{"prio"}.getInt==destinationNatPriority,
            "network.forward","unexpected destination NAT hook contract")
        elif name=="mn_forward_nat":
          check(batch.hostSlots.len>0 and body{"hook"}.getStr=="postrouting" and
            body{"type"}.getStr=="nat" and body{"policy"}.getStr=="accept" and
            body{"prio"}.kind==JInt and body{"prio"}.getInt==sourceNatPriority,
            "network.forward","unexpected source NAT hook contract")
        else:check(not body.hasKey("hook"),"dns.nft","unexpected base chain")
        result["chain:" & name]=body
      elif kind=="rule":
        let name=body{"chain"}.getStr
        check(body{"table"}.getStr==batch.table and name in chains and
          body{"handle"}.getBiggestInt>0,"dns.nft","unknown rule chain")
        let i=counts.getOrDefault(name)
        let gate=gateIndex(batch,name)
        if gate>=0:
          let enabled=DnsGateIndex(gate) in opened
          let expected=if enabled and i==0:
            DnsNftRule(tag:"mn-open-" & name,verdict:"jump",
              target:allowName(gate,name.startsWith("ig")))
          else:
            check(i==(if enabled:1 else:0),"dns.nft","excess gate rules")
            batch.chains[name][0]
          check(body{"comment"}.getStr==expected.tag and
            verdictMatches(body["expr"],expected),"dns.nft","gate readback changed")
        else:
          check(i<batch.chains[name].len,"dns.nft","excess rules")
          let expected=batch.chains[name][i]
          check(body{"comment"}.getStr==expected.tag and
            verdictMatches(body["expr"],expected),"dns.nft","rule readback changed")
          let key="rule:" & expected.tag
          check(not result.hasKey(key),"dns.nft","duplicate rule identity")
          result[key]=body
        counts[name]=i+1
      else:reject("dns.nft","unexpected object in owned table")
  check(seenTable and seenHostSlots==(batch.hostSlots.len>0) and
    seenForwardAdmit==(batch.hostSlots.len>0) and seenForwardStartup==(batch.hostSlots.len>0) and
    seenForwardService==(batch.hostSlots.len>0) and chains.len==batch.chains.len,
    "network.nft","incomplete table")
  for name,rules in batch.chains:
    let gate=gateIndex(batch,name)
    let expected=rules.len+(if gate>=0 and DnsGateIndex(gate) in opened:1 else:0)
    check(counts.getOrDefault(name)==expected,"dns.nft","missing ordered rules")

proc readSnapshotFor(owner:DnsNftOwner; batch:DnsNftBatch; opened:DnsGateSet;
                     forwardOpened,forwardStartupOpened,forwardServiceOpened:HashSet[int];
                     deadline:int64; cleanup=false):JsonNode =
  check(owner.handle!=0 and owner.batch.table==batch.table,"dns.nft","missing table handle")
  snapshot(batch,readNft(owner,"list table inet " & batch.table & "\n",true,deadline,cleanup),
    owner.handle,opened,forwardOpened,forwardStartupOpened,forwardServiceOpened)

proc readSnapshot(owner:DnsNftOwner; opened:DnsGateSet; deadline:int64;
                  cleanup=false):JsonNode =
  readSnapshotFor(owner,owner.batch,opened,owner.forwardOpened,owner.forwardStartupOpened,owner.forwardServiceOpened,deadline,cleanup)

proc prepareDnsNft*(candidate:CandidateGeneration; transaction:string; reservation:ReservationId;
                    host:ServicePin; identities:array[dnsOwners,DnsNftIdentity];
                    inventory:TupleInventory; ula:UlaPrefix=default(UlaPrefix);
                    hostStub6=false; service6=""):DnsNftOwner =
  ## No kernel writes here. Persist table intent (name, marker, H pin)
  ## before staging, together with the cgroup and BPF owner intents.
  check(host.fd>=3 and host.inode!=0 and inventory.complete and inventory.hostLocal and
    (if hostStub6:inventory.ipv6Ready else:inventory.ipv4Ready),
    "dns.nft","unqualified host boundary")
  check(ula==default(UlaPrefix) or ula[0]==0xfd'u8,"dns.nft","invalid qualified ULA prefix")
  let dns=withDns6Address(candidate.dns,service6)
  var paths:array[dnsOwners,tuple[path:string,level:int]]
  var uids:array[dnsOwners,uint32]
  var projections:array[dnsOwners,OutboundProjection]
  var ids=initHashSet[uint64]()
  for i in 0..<dnsOwners:
    let row=identities[i]
    check(row.pin.inode notin ids,"dns.nft","reused cgroup")
    ids.incl(row.pin.inode)
    paths[i]=pinnedCgroupPath(row.pin)
    uids[i]=row.uid
    let role=DnsOwnerRole(i div 2)
    projections[i]=if i mod 2!=0:
      compileDnsProbeOutbound(dns,candidate.firewall,role,inventory,candidate.transport.bounds.maxRules)
    else:
      compileDnsOwnerOutbound(dns,candidate.firewall,role,inventory,candidate.transport.bounds.maxRules)
  let batch=renderDnsNft(dns,candidate.veth,candidate.digest,transaction,reservation,
    uids,paths,projections,ula,hostStub6)
  result=DnsNftOwner(host:host,generation:candidate.digest,reservation:reservation,
    identities:identities,paths:paths,batch:batch,quarantined:true,ulaPrefix:ula,serviceAddress6:service6,
    forwardOpened:initHashSet[int](),forwardStartupOpened:initHashSet[int](),
    forwardServiceOpened:initHashSet[int](),
    forwardLinks:initTable[ReservationId,HostForwardLink]())
  for i in 0..<dnsOwners:result.projections[i]=dnsProjectionFingerprint(projections[i])

proc reservedUlaPrefix*(owner:DnsNftOwner):UlaPrefix =
  check(owner!=nil,"network.forward","missing infrastructure owner")
  owner.ulaPrefix

proc dnsNftProjection*(owner:DnsNftOwner; role:DnsOwnerRole; probe:bool):string =
  check(owner!=nil,"dns.nft","missing DNS projection")
  owner.projections[dnsNftIndex(role,probe)]

proc dnsNftIntent*(owner:DnsNftOwner):tuple[table,marker:string; scope,device:uint64] =
  check(owner!=nil,"dns.nft","missing owner intent")
  (owner.batch.table,owner.batch.marker,owner.host.inode,owner.host.device)

proc dnsNftHandle*(owner:DnsNftOwner):uint64 =
  if owner==nil:0'u64 else:owner.handle

proc stageDnsNft*(owner:DnsNftOwner; deadline:int64; deferReceipt=false):bool =
  if owner==nil or owner.retired or owner.handle!=0:return false
  owner.quarantined=true
  var attempted=false
  try:
    var handle:uint64
    check(currentPaths(owner) and identity(owner,handle,deadline)==0,
      "dns.nft","table name unavailable")
    attempted=true
    owner.creationAttempted=true
    discard readNft(owner,owner.batch.stage,false,deadline)
    check(identity(owner,handle,deadline)==1 and handle!=0,"dns.nft","table creation unverified")
    owner.handle=handle
    owner.snapshot=readSnapshot(owner,{},deadline)
    check(currentPaths(owner),"dns.nft","cgroup identity changed")
    owner.quarantined=false
    true
  except CatchableError:
    # A workload admission must not enter a cleanup-mode worker wait
    # while another owner's lifetime may already have expired. Keep the
    # prospective claim and let centralized revocation reconcile it after
    # the affected BPF gates and exact termination requests.
    # Bootstrap (without a workload admission scope) still collects the
    # available exact marker receipt for its own retirement coordinator.
    if attempted and not deferReceipt and owner.handle==0:
      var handle:uint64
      if identity(owner,handle,deadline,true)==1:owner.handle=handle
    false

proc dnsNftBoundaryUncertain*(owner:DnsNftOwner):bool =
  ## A shared boundary cannot authorize any dependent lease after an
  ## uncertain stage or gate mutation. This is an in-memory revocation
  ## trigger, not proof of kernel closure or ownership.
  owner==nil or owner.quarantined or owner.retired or owner.handle==0 or owner.snapshot==nil

proc verifyDnsNft*(owner:DnsNftOwner; deadline:int64; cleanup=false):bool =
  if owner==nil or owner.retired or owner.quarantined or owner.snapshot==nil:return false
  try:currentPaths(owner,cleanup) and readSnapshot(owner,owner.opened,deadline,cleanup)==owner.snapshot
  except CatchableError:false

proc gateProgram(owner:DnsNftOwner; opened,changed:DnsGateSet):string =
  for i in 0..<owner.batch.gateCount:
    if DnsGateIndex(i) notin changed:continue
    for inbound in false..true:
      let chain=gateName(i,inbound)
      result.add("flush chain inet " & owner.batch.table & " " & chain & "\n")
      if DnsGateIndex(i) in opened:
        result.add("add rule inet " & owner.batch.table & " " & chain & " jump " &
          allowName(i,inbound) & " comment \"mn-open-" & chain & "\"\n")
      result.add("add rule inet " & owner.batch.table & " " & chain & " drop comment \"mn-" & chain & "-0\"\n")

proc recoveryGateReadback(table,raw:string; handle:uint64; gateCount=dnsOwners; forward=true):bool =
  ## The immutable generation is not necessarily still on disk after a
  ## crash. Check the exact closed mutable boundary, not a reconstruction
  ## of old policy from today's candidate. This is a revocation receipt,
  ## never an admission or adoption receipt.
  let root=parseJson(raw)
  if root.kind!=JObject or not root.hasKey("nftables") or
      root["nftables"].kind!=JArray or root["nftables"].len>16384:return false
  var wanted=initHashSet[string]()
  for i in 0..<gateCount:
    for inbound in false..true:wanted.incl(gateName(i,inbound))
  var chains,rules:HashSet[string]
  chains=initHashSet[string]()
  rules=initHashSet[string]()
  var seenTable,seenSet,seenStartup,seenService=false
  for entry in root["nftables"]:
    if entry.kind!=JObject or entry.len!=1:return false
    if entry.hasKey("metainfo"):continue
    for kind,body in entry:
      if body.kind!=JObject or body{"family"}.getStr!="inet":return false
      if kind=="table":
        if seenTable or body{"name"}.getStr!=table or
            body{"handle"}.getBiggestInt<=0 or
            uint64(body["handle"].getBiggestInt)!=handle:return false
        seenTable=true
        continue
      if body{"table"}.getStr!=table:return false
      if kind=="chain" and body{"name"}.getStr in wanted:
        let name=body["name"].getStr
        if name in chains or body.hasKey("hook") or
            body{"handle"}.getBiggestInt<=0:return false
        chains.incl(name)
      elif kind=="rule" and body{"chain"}.getStr in wanted:
        let name=body["chain"].getStr
        if name in rules or body{"handle"}.getBiggestInt<=0 or
            body{"comment"}.getStr!="mn-" & name & "-0" or
            not body.hasKey("expr") or
            not verdictMatches(body["expr"],DnsNftRule(verdict:"drop")):return false
        rules.incl(name)
      elif kind=="set" and body{"name"}.getStr in ["mn_forward_admit","mn_forward_startup","mn_forward_service"]:
        let startup=body["name"].getStr=="mn_forward_startup"
        let service=body["name"].getStr=="mn_forward_service"
        if not forward or (if startup:seenStartup elif service:seenService else:seenSet) or
            body{"type"}.getStr!="iface_index" or body{"handle"}.getBiggestInt<=0:return false
        for field in body.keys:
          if field notin ["family","table","name","handle","type","elem","flags"]:return false
        for field in ["elem","flags"]:
          if body.hasKey(field) and (body[field].kind!=JArray or body[field].len!=0):return false
        if startup:seenStartup=true elif service:seenService=true else:seenSet=true
  # Historical tables may lack the newer sets. Any startup or service
  # set present must independently prove empty; this is revocation only.
  seenTable and seenSet==forward and chains==wanted and rules==wanted

proc recoveryNftDeadline(deadline:int64; remaining:int):int64 =
  let left=remainingMillis(deadline) div int64(max(1,remaining))
  if left<=0:return monotonicMillis()
  min(deadline,deadlineAfter(int(min(left,300000'i64))))

proc revokeRecoveredTable(owner:DnsNftOwner; forward:bool; deadline:int64):bool =
  ## Revocation only. Preserve the table, conntrack writers, accounting
  ## objects and all policy chains until independently proven retirement.
  let recorded=owner.handle
  try:
    # Already absent is a successful revocation receipt, not permission
    # to adopt a table that exists without its exact durable handle.
    var observed:uint64
    let present=identity(owner,observed,deadline,true)
    if present==0:return observed==0
    if present!=1 or recorded==0 or observed!=recorded or
        not exactTable(owner,deadline,true):return false
    # Do not let a missing forwarding set or one damaged gate block
    # every other denial. Use bounded independent directional commands.
    var remaining=2*owner.batch.gateCount+3*ord(forward)+1
    if forward:
      for name in ["mn_forward_admit","mn_forward_startup","mn_forward_service"]:
        try:discard readNft(owner,"flush set inet " & owner.batch.table & " " & name & "\n",
                            false,recoveryNftDeadline(deadline,remaining),true)
        except CatchableError:discard
        dec remaining
    for i in 0..<owner.batch.gateCount:
      for inbound in false..true:
        let chain=gateName(i,inbound)
        let command="flush chain inet " & owner.batch.table & " " & chain & "\n" &
          "add rule inet " & owner.batch.table & " " & chain & " drop comment \"mn-" & chain & "-0\"\n"
        try:discard readNft(owner,command,false,recoveryNftDeadline(deadline,remaining),true)
        except CatchableError:discard
        dec remaining
    recoveryGateReadback(owner.batch.table,
      readNft(owner,"list table inet " & owner.batch.table & "\n",true,deadline,true),
      recorded,owner.batch.gateCount,forward)
  except CatchableError:false

proc revokePreProjectionDnsTable*(host:ServicePin; transaction:string;
                                  reservation:ReservationId; recorded:uint64;
                                  deadline:int64):bool =
  let owner=DnsNftOwner(host:host,reservation:reservation,handle:recorded,
    batch:DnsNftBatch(table:dnsNftTableName(transaction),
      marker:dnsNftMarker(transaction,reservation),gateCount:dnsOwners))
  revokeRecoveredTable(owner,true,deadline)

proc startupRelaySetShape*(body:JsonNode):bool =
  ## Exact immutable set schema; membership is verified separately.
  result = false
  if body.kind!=JObject or body{"name"}.getStr!="startup_relay" or
      body{"handle"}.getBiggestInt<=0 or body{"size"}.getBiggestInt!=1:return false
  let types=body{"type"}
  let flags=body{"flags"}
  if types==nil or types.kind!=JArray or types.len!=2 or
      types[0].getStr!="inet_service" or types[1].getStr!="inet_service" or
      flags==nil or flags.kind!=JArray or flags.len!=1 or flags[0].getStr!="timeout":return false
  for key in body.keys:
    if key notin ["family","table","name","handle","type","flags","size","elem"]:return false
  result = not body.hasKey("elem") or (body["elem"].kind==JArray and body["elem"].len<=1)

proc startupRelaySetEmpty*(body:JsonNode):bool =
  startupRelaySetShape(body) and (not body.hasKey("elem") or body["elem"].len==0)

type RecoveredPrivateNft = object
  chains:Table[string,uint64]
  drops:HashSet[string]
  admissionSeen,admissionEmpty,cacheChain,cacheUncertain,admissionUncertain:bool
  startupRelaySeen,startupRelayEmpty,startupRelayUncertain:bool
  startupAdmissionSeen,startupAdmissionEmpty,startupAdmissionUncertain:bool
  serviceAdmissionSeen,serviceAdmissionEmpty,serviceAdmissionUncertain:bool
  startupRelayHandle,startupAdmissionHandle,serviceAdmissionHandle:uint64
  flowtables:Table[string,uint64]
  tablePresent:bool

proc recoveredPrivateSnapshot(raw,table:string; handle:uint64; names:openArray[string];
                              routed,egress:bool):RecoveredPrivateNft =
  ## This is a deny-only readback. The old policy is deliberately not
  ## reconstructed from the administrator's possibly edited Lua files.
  let root=parseJson(raw)
  check(root.kind==JObject and root.hasKey("nftables") and
    root["nftables"].kind==JArray and root["nftables"].len<=16384,
    "activation.recover","invalid private table inventory")
  var rules=initCountTable[string]()
  for entry in root["nftables"]:
    check(entry.kind==JObject and entry.len==1,"activation.recover","invalid private table entry")
    if entry.hasKey("metainfo"):continue
    for kind,body in entry:
      check(body.kind==JObject and body{"family"}.getStr=="inet",
        "activation.recover","foreign private table family")
      if kind=="table":
        check(not result.tablePresent and body{"name"}.getStr==table and
          body{"handle"}.getBiggestInt>0 and uint64(body["handle"].getBiggestInt)==handle,
          "activation.recover","private table handle changed")
        result.tablePresent=true
        continue
      check(body{"table"}.getStr==table,"activation.recover","foreign private table entry")
      if kind=="chain":
        let name=body{"name"}.getStr
        if name in names:
          let early=name in ["early_app","early_uplink"]
          let hook=if early:"ingress" elif egress:name[6..^1] else:name
          if name notin result.chains and body{"type"}.getStr=="filter" and
              body{"hook"}.getStr==hook and body{"handle"}.getBiggestInt>0 and
              (if egress:body{"policy"}.getStr=="drop" and
                (early or body{"prio"}.getInt==0)
               else:body{"policy"}.getStr=="accept" and body{"prio"}.getInt==dnsPriority):
            result.chains[name]=uint64(body["handle"].getBiggestInt)
        elif routed and name=="cache_candidates":
          if result.cacheChain or body.hasKey("hook") or body{"handle"}.getBiggestInt<=0:
            result.cacheUncertain=true
          else:result.cacheChain=true
      elif kind=="rule" and body{"chain"}.getStr in names:
        let name=body["chain"].getStr
        rules.inc(name)
        if body{"handle"}.getBiggestInt>0 and body{"comment"}.getStr=="mn-recovery-drop" and
            body.hasKey("expr") and verdictMatches(body["expr"],DnsNftRule(verdict:"drop")):
          result.drops.incl(name)
      elif kind=="set" and body{"name"}.getStr=="admission":
        if result.admissionSeen or body{"type"}.getStr!="iface_index" or
            body{"handle"}.getBiggestInt<=0:
          result.admissionUncertain=true
        else:
          result.admissionSeen=true
          result.admissionEmpty=not body.hasKey("elem") or
            (body["elem"].kind==JArray and body["elem"].len==0)
      elif kind=="set" and body{"name"}.getStr=="startup_admission":
        if result.startupAdmissionSeen or not egress or routed or body{"type"}.getStr!="iface_index" or
            body{"handle"}.getBiggestInt<=0:
          result.startupAdmissionUncertain=true
        else:
          for key in body.keys:
            if key notin ["family","table","name","handle","type","elem","flags"]:
              result.startupAdmissionUncertain=true
          if body.hasKey("flags") and (body["flags"].kind!=JArray or body["flags"].len!=0):
            result.startupAdmissionUncertain=true
          result.startupAdmissionHandle=uint64(body["handle"].getBiggestInt)
          result.startupAdmissionEmpty=not body.hasKey("elem") or
            (body["elem"].kind==JArray and body["elem"].len==0)
        result.startupAdmissionSeen=true
      elif kind=="set" and body{"name"}.getStr=="service_admission":
        if result.serviceAdmissionSeen or not egress or routed or body{"type"}.getStr!="iface_index" or
            body{"handle"}.getBiggestInt<=0:
          result.serviceAdmissionUncertain=true
        else:
          for key in body.keys:
            if key notin ["family","table","name","handle","type","elem","flags"]:
              result.serviceAdmissionUncertain=true
          if body.hasKey("flags") and (body["flags"].kind!=JArray or body["flags"].len!=0):
            result.serviceAdmissionUncertain=true
          result.serviceAdmissionHandle=uint64(body["handle"].getBiggestInt)
          result.serviceAdmissionEmpty=not body.hasKey("elem") or
            (body["elem"].kind==JArray and body["elem"].len==0)
        result.serviceAdmissionSeen=true
      elif kind=="set" and body{"name"}.getStr=="startup_relay":
        if result.startupRelaySeen or not egress or routed or not startupRelaySetShape(body):
          result.startupRelayUncertain=true
        else:
          result.startupRelayHandle=uint64(body["handle"].getBiggestInt)
          result.startupRelayEmpty=startupRelaySetEmpty(body)
        result.startupRelaySeen=true
      elif kind=="flowtable":
        let name=body{"name"}.getStr
        if name.len==0 or result.flowtables.hasKey(name) or body{"handle"}.getBiggestInt<=0:
          result.cacheUncertain=true
        else:result.flowtables[name]=uint64(body["handle"].getBiggestInt)
  check(result.tablePresent,"activation.recover","private table missing")
  for name in names:
    if rules.getOrDefault(name)!=1:result.drops.excl(name)

proc recoveredCacheRetirable(observed:RecoveredPrivateNft; routed:bool; cache:uint64):bool =
  # Independent deny-only invalidation: gate uncertainty does not grant
  # authority to an unrecorded cache, nor does it suppress removal of
  # a separately authenticated forwarding bypass.
  observed.tablePresent and routed and cache!=0 and observed.cacheChain and
    not observed.cacheUncertain and observed.flowtables.len==1 and
    observed.flowtables.getOrDefault("forward_cache")==cache

proc revokeRecoveredPrivateTable*(host,network:ServicePin; table,generation:string;
                                  reservation:ReservationId; recorded,cache:uint64;
                                  deadline:int64):tuple[gates,cacheAbsent:bool] =
  ## The namespace pin is obtained from an authenticated surviving leaf.
  ## Keep the exact table and all non-gate retirement obligations. A
  ## recovered filter is never opened, and an unknown cache is not deleted.
  try:
    if host.fd<3 or network.fd<3 or network.inode==0 or network.device==0 or
        (host.inode==network.inode and host.device==network.device) or
        reservation==0 or recorded==0:return
    var names= @["input","output","forward"]
    var marker:string
    let routed=table=="mn_r_" & $reservation
    let egress=routed or table=="mn_e_" & $reservation
    if egress:
      if generation.len!=64 or not generation.allCharsInSet({'0'..'9','a'..'f'}):return
      marker=(if routed:"labwc-managed-route-v2:" else:"labwc-managed-intercept-v2:") &
        generation & ":" & $reservation
      names= @["route_input","route_output","route_forward"]
      if routed:names.add(["early_app","early_uplink"])
    else:
      if table.len<40 or not (table.startsWith("mn_app_") or table.startsWith("mn_iso_")):return
      let epoch=table[7..38]
      if not epoch.allCharsInSet({'0'..'9','a'..'f'}):return
      if table=="mn_app_" & epoch & "_" & $reservation:
        marker="labwc-application-" & epoch & "-" & $reservation
      elif table=="mn_iso_" & epoch & "_" & $reservation:
        marker="labwc-isolated-" & epoch & "-" & $reservation
      else:return
    let owner=DnsNftOwner(host:network,isolatedHost:host,reservation:reservation,handle:recorded,
      batch:DnsNftBatch(table:table,marker:marker))
    if not exactTable(owner,deadline,true):return
    let query="list table inet " & table & "\n"
    let before=recoveredPrivateSnapshot(readNft(owner,query,true,deadline,true),table,recorded,names,routed,egress)
    # Revoke all known base hooks in this exact owned table. This also
    # fences drifted jumps; do not touch any foreign table or chain.
    var remaining=names.len+ord(egress)+ord(before.startupRelaySeen)+ord(before.startupAdmissionSeen)+ord(before.serviceAdmissionSeen)+5
    if egress:
      if before.admissionSeen and not before.admissionUncertain:
        try:discard readNft(owner,"flush set inet " & table & " admission\n",
                            false,recoveryNftDeadline(deadline,remaining),true)
        except CatchableError:discard
      dec remaining
    if before.startupAdmissionSeen:
      if not before.startupAdmissionUncertain and before.startupAdmissionHandle!=0:
        try:discard readNft(owner,"flush set inet " & table & " startup_admission\n",
                            false,recoveryNftDeadline(deadline,remaining),true)
        except CatchableError:discard
      dec remaining
    if before.serviceAdmissionSeen:
      if not before.serviceAdmissionUncertain and before.serviceAdmissionHandle!=0:
        try:discard readNft(owner,"flush set inet " & table & " service_admission\n",
                            false,recoveryNftDeadline(deadline,remaining),true)
        except CatchableError:discard
      dec remaining
    if before.startupRelaySeen:
      if not before.startupRelayUncertain and before.startupRelayHandle!=0:
        try:discard readNft(owner,"flush set inet " & table & " startup_relay\n",
                            false,recoveryNftDeadline(deadline,remaining),true)
        except CatchableError:discard
      dec remaining
    for name in names:
      if before.chains.hasKey(name):
        let command="flush chain inet " & table & " " & name & "\n" &
          "add rule inet " & table & " " & name & " drop comment \"mn-recovery-drop\"\n"
        try:discard readNft(owner,command,false,recoveryNftDeadline(deadline,remaining),true)
        except CatchableError:discard
      dec remaining
    var closed:RecoveredPrivateNft
    var cacheObserved=false
    try:
      closed=recoveredPrivateSnapshot(readNft(owner,query,true,
        recoveryNftDeadline(deadline,5),true),table,recorded,names,routed,egress)
      cacheObserved=true
      result.gates=before.chains.len==names.len and closed.chains==before.chains and
        closed.drops.len==names.len and (not egress or
          (closed.admissionSeen and closed.admissionEmpty and not closed.admissionUncertain)) and
        not before.startupAdmissionUncertain and not closed.startupAdmissionUncertain and
        before.startupAdmissionSeen==closed.startupAdmissionSeen and
        (not closed.startupAdmissionSeen or (closed.startupAdmissionEmpty and
          closed.startupAdmissionHandle==before.startupAdmissionHandle)) and
        not before.serviceAdmissionUncertain and not closed.serviceAdmissionUncertain and
        before.serviceAdmissionSeen==closed.serviceAdmissionSeen and
        (not closed.serviceAdmissionSeen or (closed.serviceAdmissionEmpty and
          closed.serviceAdmissionHandle==before.serviceAdmissionHandle)) and
        not before.startupRelayUncertain and not closed.startupRelayUncertain and
        before.startupRelaySeen==closed.startupRelaySeen and
        (not closed.startupRelaySeen or (closed.startupRelayEmpty and
          closed.startupRelayHandle==before.startupRelayHandle))
    except CatchableError:discard
    # Gate closure and cache retirement are independent obligations.
    # An interrupted gate readback must not exhaust the cache budget.
    # Reacquire only read-only cache evidence, never new delete authority.
    if not cacheObserved and routed and cache!=0:
      try:
        closed=recoveredPrivateSnapshot(readNft(owner,query,true,
          recoveryNftDeadline(deadline,4),true),table,recorded,names,routed,egress)
        cacheObserved=true
      except CatchableError:discard
    if cacheObserved:
      if closed.flowtables.len==0 and not closed.cacheUncertain:
        result.cacheAbsent=true
      elif recoveredCacheRetirable(closed,routed,cache):
        # No name-only retirement. The exact table marker and handle
        # are rechecked by the native namespace worker before mutation.
        # Removing the cache cannot open a gate; any failed gate
        # qualification remains failed in the returned receipt.
        let retire="flush chain inet " & table & " cache_candidates\n" &
          "delete flowtable inet " & table & " handle " & $cache & "\n"
        try:discard readNft(owner,retire,false,recoveryNftDeadline(deadline,3),true)
        except CatchableError:discard
        try:
          let after=recoveredPrivateSnapshot(readNft(owner,query,true,
            recoveryNftDeadline(deadline,2),true),table,recorded,names,routed,egress)
          result.cacheAbsent=after.flowtables.len==0 and not after.cacheUncertain
          result.gates=result.gates and after.chains==closed.chains and after.drops==closed.drops and
            after.admissionSeen and after.admissionEmpty and not after.admissionUncertain
        except CatchableError:result=(false,false)
    if not exactTable(owner,deadline,true):result=(false,false)
  except CatchableError:result=(false,false)

proc closeDnsNft*(owner:DnsNftOwner; deadline:int64):bool =
  if owner==nil or owner.retired or not owner.creationAttempted:return true
  let wasQuarantined=owner.quarantined
  owner.quarantined=true
  try:
    if owner.handle==0:
      # No published handle: only a complete absence readback qualifies.
      # Never close or remove a table merely because its name matches.
      var observed:uint64
      check(identity(owner,observed,deadline,true)==0,
        "dns.nft","table creation outcome unresolved")
      owner.retired=true
      owner.opened={}
      return true
    check(exactTable(owner,deadline,true),"dns.nft","cannot close unowned table")
    # The in-memory gate bitmap cannot prove closure after an uncertain
    # ACK or external mutation. Validate the entire recorded state before
    # trusting it; otherwise close every known gate, even when the bitmap
    # claims that all of them were already closed.
    var changed:DnsGateSet
    for i in 0..<owner.batch.gateCount:changed.incl(DnsGateIndex(i))
    if not wasQuarantined and owner.snapshot!=nil:
      try:
        if readSnapshot(owner,owner.opened,deadline,true)==owner.snapshot:
          changed=owner.opened
      except CatchableError:discard
    # Each independent boundary must receive a revocation attempt even
    # if another command is rejected or has an uncertain acknowledgement.
    # A final exact readback, not a successful command alone, proves closure.
    let none=initHashSet[int]()
    if owner.batch.hostSlots.len>0:
      for name in ["mn_forward_admit","mn_forward_startup","mn_forward_service"]:
        try:
          discard readNft(owner,"flush set inet " & owner.batch.table & " " & name & "\n",
            false,recoveryNftDeadline(deadline,4),true)
        except CatchableError:discard
    if changed!={}:
      try:
        discard readNft(owner,gateProgram(owner,{},changed),false,deadline,true)
      except CatchableError:discard
    let observed=readSnapshotFor(owner,owner.batch,{},none,none,none,deadline,true)
    check(owner.snapshot!=nil and observed==owner.snapshot,"dns.nft","immutable rule drift")
    owner.opened={}
    owner.forwardOpened=none
    owner.forwardStartupOpened=none
    owner.forwardServiceOpened=none
    owner.quarantined=false
    true
  except CatchableError:false

proc setDnsNftGate*(owner:DnsNftOwner; role:DnsOwnerRole; probe,opened:bool; deadline:int64):bool =
  if not verifyDnsNft(owner,deadline):return false
  let index=DnsGateIndex(dnsNftIndex(role,probe))
  var desired=owner.opened
  if opened:desired.incl(index) else:desired.excl(index)
  if desired==owner.opened:return true
  owner.quarantined=true
  try:
    discard readNft(owner,gateProgram(owner,desired,{index}),false,deadline)
    check(readSnapshot(owner,desired,deadline)==owner.snapshot and currentPaths(owner),
      "dns.nft","gate publication or immutable rule readback changed")
    owner.opened=desired
    owner.quarantined=false
    true
  except CatchableError:
    discard closeDnsNft(owner,deadline)
    owner.quarantined=true
    false

proc verifyDnsNftOwner*(owner:DnsNftOwner; pin:ServicePin; uid:uint32;
                        role:DnsOwnerRole; probe:bool; generation:string;
                        reservation:ReservationId; opened:bool; deadline:int64):bool =
  if owner==nil or owner.generation!=generation or owner.reservation!=reservation:return false
  let i=dnsNftIndex(role,probe)
  let bound=owner.identities[i]
  bound.uid==uid and bound.pin.device==pin.device and bound.pin.inode==pin.inode and
    (DnsGateIndex(i) in owner.opened)==opened and verifyDnsNft(owner,deadline)

proc verifyDnsNftClosed*(owner:DnsNftOwner; generation:string; reservation:ReservationId;
                         host:ServicePin; deadline:int64):bool =
  owner!=nil and owner.generation==generation and owner.reservation==reservation and
    owner.host.device==host.device and owner.host.inode==host.inode and owner.opened=={} and
    owner.forwardOpened.len==0 and owner.forwardStartupOpened.len==0 and
    owner.forwardServiceOpened.len==0 and verifyDnsNft(owner,deadline)

proc retireDnsNft*(owner:DnsNftOwner; deadline:int64):bool =
  ## Caller first proves every managed service/socket and workload lease
  ## retired. Keep cgroup pins until the table has been removed; otherwise
  ## nft's cgroup path readback can change. Never delete an unknown table.
  if owner==nil or owner.retired or not owner.creationAttempted:return true
  if owner.handle==0:
    # Failed or interrupted creation with no receipt: prove absence,
    # never adopt a table from a matching name alone.
    var observed:uint64
    if identity(owner,observed,deadline,true)!=0:return false
    owner.retired=true
    return true
  if not closeDnsNft(owner,deadline):return false
  # The infrastructure fence must survive until lease policies retire.
  if owner.forwardLinks.len!=0:return false
  owner.quarantined=true
  try:
    check(exactTable(owner,deadline,true),"dns.nft","table identity changed")
    discard readNft(owner,"delete table inet " & owner.batch.table & "\n",false,deadline,true)
    var handle:uint64
    check(identity(owner,handle,deadline,true)==0,"dns.nft","table retirement uncertain")
    owner.retired=true
    owner.handle=0
    true
  except CatchableError:false


# The host forwarding owner is part of the infrastructure nft transaction.
# A live lease must journal the policy/quota chains and dispatch rules before
# staging. A coordinator without the other required receipts must not open it.
proc forwardPolicyName(reservation:ReservationId):string = "fw_" & $reservation
proc forwardQuotaName(reservation:ReservationId):string = "fq_" & $reservation
proc forwardAggregateName(reservation:ReservationId):string = "fa_" & $reservation
proc hostForwardChains*(startupOnly:bool):int =
  hostForwardChainCount+ord(not startupOnly)
proc forwardNatName(reservation:ReservationId):string = "fn_" & $reservation
proc forwardLocalName(reservation:ReservationId):string = "fl_" & $reservation
proc forwardLocalTag(reservation:ReservationId; inbound:bool):string =
  "mn-forward-" & $reservation & (if inbound:"-local-in" else:"-local-out")
proc forwardNatTag(reservation:ReservationId):string = "mn-forward-" & $reservation & "-nat"
proc forwardTag(reservation:ReservationId; inbound:bool):string =
  "mn-forward-" & $reservation & (if inbound:"-in" else:"-out")

proc forwardLinkRaw(host:cint; name,tag:cstring; index,peer:cint;
                    uplink,source,uplinkGateway,leaseSource,returnVia:cstring;
                    forwardedGateway:ptr char; uplinkIndex,leaseMtu:cint; deadline:int64):cint
  {.importc:"mn_verify_forward_link".}

proc forwardNoIpv4Raw(host:cint; name,tag:cstring; index,peer:cint; deadline:int64):cint
  {.importc:"mn_verify_forward_no_ipv4".}
proc forwardDnsLinkRaw(host:cint; name,tag:cstring; index:cint; deadline:int64):cint
  {.importc:"mn_verify_forward_dns_link".}

proc forwardIpv4Raw(host:cint; name,tag:cstring; index,peer:cint;
                      source:cstring; dns,dual:cint; deadline:int64):cint
  {.importc:"mn_verify_forward_ipv4".}

proc forwardTransitRaw(host:cint; name,tag:cstring; index,peer:cint;
                       router,source:cstring; dns,dual:cint; deadline:int64):cint
  {.importc:"mn_verify_forward_transit".}
proc forwardIpv6Raw(host:cint; name,tag:cstring; index,peer:cint;
                    gateway,linkSource,transit:cstring; uplink:cint; uplinkName,uplinkSource,uplinkGateway:cstring;
                    forwardedGateway:ptr uint8; leaseMtu:cint; deadline:int64):cint
  {.importc:"mn_verify_forward_ipv6".}

proc hostFlowtableBoundaryRaw(host:cint; deadline:int64):cint
  {.importc:"mn_verify_host_flowtable_boundary".}

proc hostFlowtableBoundaryState*(host:ServicePin; deadline:int64):cint =
  ## 1 = complete empty H flowtable inventory, 0 = foreign/unqualified
  ## flowtable exists, -1 = unknown or expired. No mutation.
  if host.fd<3:return -1
  hostFlowtableBoundaryRaw(host.fd,deadline)

proc currentForwardLink(o:HostForwardNft; deadline:int64; captureRoutes=false):bool =
  if o==nil or not (o.link.ipv4Ready or o.link.ipv6Ready):return false
  let dns4=o.dnsProtocols!={} and parseIpAddress(o.dnsAddress).family==IpAddressFamily.IPv4
  if o.dnsProtocols!={} and not dns4 and
      (not o.link.ipv6Ready or o.dnsAddress!=o.boundary.serviceAddress6 or
       o.dnsEndpoint.address!=o.dnsAddress):return false
  if o.secondaryDns.protocols!={} and
      (not dns4 or not o.link.ipv6Ready or o.secondaryDns.address!=o.boundary.serviceAddress6):
    return false
  var gateways4:array[2,array[46,char]]
  if o.link.ipv4Ready:
    let source4 = $o.link.sourceIpv4
    let router4 = if o.routed.stage.len!=0: $o.link.routerIpv4 else: ""
    let addressed=if o.routed.stage.len!=0:
      forwardTransitRaw(o.boundary.host.fd,o.hostName.cstring,o.link.hostTag.cstring,
        cint(o.link.hostIndex),cint(o.link.peerIndex),router4.cstring,
        source4.cstring,cbool(dns4),cbool(o.link.ipv6Ready),deadline)==1
    else:
      forwardIpv4Raw(o.boundary.host.fd,o.hostName.cstring,o.link.hostTag.cstring,
        cint(o.link.hostIndex),cint(o.link.peerIndex),source4.cstring,
        cbool(dns4),cbool(o.link.ipv6Ready),deadline)==1
    if not addressed or forwardLinkRaw(o.boundary.host.fd,o.hostName.cstring,o.link.hostTag.cstring,
      cint(o.link.hostIndex),cint(o.link.peerIndex),o.link.uplinkName.cstring,
      o.link.uplinkSource.cstring,o.link.uplinkGateway.cstring,source4.cstring,
      router4.cstring,
      addr gateways4[0][0],cint(o.link.uplinkIndex),cint(o.link.leaseMtu),deadline)!=1:return false
    # E-originated SOCKS egress is not A transit. Source-based FIB
    # policy may differ even though both sources share the owned pair.
    if o.routed.interceptOnly and forwardLinkRaw(o.boundary.host.fd,
        o.hostName.cstring,o.link.hostTag.cstring,cint(o.link.hostIndex),cint(o.link.peerIndex),
        o.link.uplinkName.cstring,o.link.uplinkSource.cstring,o.link.uplinkGateway.cstring,
        router4.cstring,"".cstring,addr gateways4[1][0],
        cint(o.link.uplinkIndex),cint(o.link.leaseMtu),deadline)!=1:return false
  elif forwardNoIpv4Raw(o.boundary.host.fd,o.hostName.cstring,o.link.hostTag.cstring,
      cint(o.link.hostIndex),cint(o.link.peerIndex),deadline)!=1:return false
  var gateways:array[2,array[16,uint8]]
  if o.link.ipv6Ready:
     let primary6 = $(if o.routed.stage.len!=0:o.link.routerIpv6 else:o.link.sourceIpv6)
     let ulaPeer = $ownedUlaPeer(if o.routed.stage.len!=0:o.link.routerIpv6 else:o.link.sourceIpv6)
     let secondary6 = if o.routed.stage.len!=0: $o.link.sourceIpv6 else: ""
     if forwardIpv6Raw(o.boundary.host.fd,
      o.hostName.cstring,o.link.hostTag.cstring,cint(o.link.hostIndex),cint(o.link.peerIndex),
      ulaPeer.cstring,
      primary6.cstring,
      secondary6.cstring,cint(o.link.uplinkIndex6),
      o.link.uplinkName6.cstring,o.link.uplinkSource6.cstring,o.link.uplinkGateway6.cstring,
      addr gateways[0][0],cint(o.link.leaseMtu),deadline)!=1:return false
  if o.link.ipv6Ready and o.routed.interceptOnly:
     let routerUlaPeer = $ownedUlaPeer(o.link.routerIpv6)
     let router6Str = $o.link.routerIpv6
     if forwardIpv6Raw(o.boundary.host.fd,
      o.hostName.cstring,o.link.hostTag.cstring,cint(o.link.hostIndex),cint(o.link.peerIndex),
      routerUlaPeer.cstring,router6Str.cstring,"".cstring,
      cint(o.link.uplinkIndex6),o.link.uplinkName6.cstring,o.link.uplinkSource6.cstring,o.link.uplinkGateway6.cstring,
      addr gateways[1][0],cint(o.link.leaseMtu),deadline)!=1:return false
  if dns4 and (not o.link.ipv4Ready or forwardDnsLinkRaw(o.boundary.host.fd,o.hostName.cstring,
      o.link.hostTag.cstring,cint(o.link.hostIndex),deadline)!=1):return false
  if hostFlowtableBoundaryState(o.boundary.host,deadline)!=1:return false
  # Capture the source-specific route after the owned pair exists.
  # A and a local E service can select different gateways on the same
  # device, so each observed gateway keeps its own slot in each family.
  if captureRoutes:
    check(not o.attempted,"network.forward","cannot rebind an existing FIB receipt")
    o.forwardingGateways4=gateways4
    o.forwardingGateways6=gateways
  gateways4==o.forwardingGateways4 and gateways==o.forwardingGateways6

proc forwardDnsTag(reservation:ReservationId; part:string):string =
  "mn-forward-" & $reservation & "-dns-" & part

proc addForwardDns(batch:var DnsNftBatch; o:HostForwardNft; quota,hostScope,hostReply:string;
                   secondary=false) =
  let allowed=if secondary:o.secondaryDns.protocols else:o.dnsProtocols
  if allowed=={}:return
  let appAddress=if secondary:o.secondaryDns.address else:o.dnsAddress
  let service=if secondary:DnsEndpoint(address:appAddress,port:o.secondaryDns.port) else:o.dnsEndpoint
  let address=parseIpAddress(appAddress)
  let endpoint=parseIpAddress(service.address)
  let v4=address.family==IpAddressFamily.IPv4
  let ula=if o.boundary==nil:default(UlaPrefix) else:o.boundary.ulaPrefix
  check(address.family==endpoint.family and
    (if v4:o.link.ipv4Ready and dnsPrivateLoopback(endpoint)
     else:o.link.ipv6Ready and ula[0]==0xfd'u8 and
       address==ulaDnsAddress(ula) and endpoint==address and
       ulaDnsMatches(o.link.sourceIpv6,address)) and
    allowed<={fpTcp,fpUdp} and
    o.dnsSocketScope.len>0 and o.dnsUid!=0,
    "network.forward","incomplete managed DNS lease")
  let protocols=if allowed=={fpTcp,fpUdp}:"{ tcp, udp }"
    elif fpTcp in allowed:"tcp" else:"udp"
  let ip=if v4:"ip" else:"ip6"
  let nf=if v4:"ipv4" else:"ipv6"
  let source= $(if v4:o.link.sourceIpv4 else:o.link.sourceIpv6)
  let proto="meta nfproto " & nf & " meta l4proto " & protocols & " "
  let original=proto & "ct original " & ip & " saddr " & source &
    " ct original " & ip & " daddr " & appAddress & " ct original proto-dst " & $hostStubPort & " "
  proc tag(part:string):string =
    forwardDnsTag(o.reservation,(if secondary:part & "-v6" else:part))
  let fromApp=hostScope & "meta iif @mn_forward_admit "
  let toApp=hostReply & "meta oif @mn_forward_admit "
  batch.addDnsDnat(fromApp & original & ip & " saddr " & source &
    " " & ip & " daddr " & appAddress & " th dport " & $hostStubPort &
    " ct direction original ct state new ",tag("nat"),service,ula)
  let request=fromApp & original & "ct status dnat ct direction original ct state { new, established } " &
    ip & " saddr " & source & " " & ip & " daddr " & service.address &
    " th dport " & $service.port & " " & o.dnsSocketScope
  let reply=toApp & original & "ct status dnat ct direction reply ct state established ct status confirmed " &
    ip & " saddr " & service.address & " " & ip & " daddr " & source &
    " th sport " & $service.port & " " & o.dnsSocketScope & "meta skuid " & $o.dnsUid & " "
  # The host-policy bit reaches the base table only if the service gate
  # and the common lease quota both accept the packet.
  batch.addRule("mn_dns_in",request,"jump",gateName(o.dnsIndex,true),
    tag("in"),hostHandoff=true)
  batch.addRule("mn_dns_out",reply,"jump",gateName(o.dnsIndex,false),
    tag("out"),hostHandoff=true)
  batch.addRule(dnsLeaseChain(o.dnsIndex,true),request,"jump",quota,tag("allow-in"))
  batch.addRule(dnsLeaseChain(o.dnsIndex,false),reply,"jump",quota,tag("allow-out"))

proc copyForwardBatch(batch:DnsNftBatch):DnsNftBatch =
  result=batch
  result.stage=""
  result.chains=initTable[string,seq[DnsNftRule]]()
  for name,rules in batch.chains:
    result.chains[name]= @[]
    for rule in rules:result.chains[name].add(rule)

proc forwardUplinkScope(link:HostForwardLink; v4,inbound:bool):string =
  let index=if v4:link.uplinkIndex else:link.uplinkIndex6
  let name=if v4:link.uplinkName else:link.uplinkName6
  check(index>0 and name.len>0 and (if v4:link.ipv4Ready else:link.ipv6Ready),
    "network.forward","missing family-specific uplink")
  let direction=if inbound:"iif" else:"oif"
  "meta " & direction & " " & $index & " " & direction & "name \"" & name & "\" "

proc addForwardPolicy(batch:var DnsNftBatch; o:HostForwardNft) =
  let policy=forwardPolicyName(o.reservation)
  let quota=forwardQuotaName(o.reservation)
  let nat=forwardNatName(o.reservation)
  let local=forwardLocalName(o.reservation)
  # Startup and production are mutually exclusive memberships. Both
  # use the same physical H flow/rate inventory, not additive quotas.
  batch.addChain(policy)
  batch.addChain(quota)
  batch.addChain(nat)
  batch.addChain(local)
  let aggregate=forwardAggregateName(o.reservation)
  batch.addChain(aggregate)
  batch.addTransportQuota(quota,aggregate,o.quota)
  let hostScope="meta iif " & $o.link.hostIndex & " iifname \"" & o.hostName & "\" "
  let hostReply="meta oif " & $o.link.hostIndex & " oifname \"" & o.hostName & "\" "
  # Exact managed interface dispatch precedes the reserved-pool denial.
  # An unmatched or closed lease ends in drop, not return to host rules.
  batch.addRule("mn_forward_dispatch",hostScope,"jump",policy,
    forwardTag(o.reservation,false),hostHandoff=true)
  batch.addRule("mn_forward_dispatch",hostReply,"jump",policy,
    forwardTag(o.reservation,true),hostHandoff=true)
  batch.addRule("mn_local_in",hostScope,"jump",local,
    forwardLocalTag(o.reservation,true),hostHandoff=true)
  batch.addRule("mn_local_out",hostReply,"jump",local,
    forwardLocalTag(o.reservation,false),hostHandoff=true)
  # One journaled dispatch per lease; the child NAT rules bind each
  # family to its own exact egress index/name and original source.
  # The independent forward policy must already have allowed the flow.
  let natAdmission=if o.routed.startupOnly:"" else:"meta iif @mn_forward_admit "
  batch.addRule("mn_forward_nat",hostScope & natAdmission & "ct direction original ct state new ",
    "jump",nat,forwardNatTag(o.reservation))
  for startup in false..true:
    if startup and not o.routed.startupOnly:continue
    let defaultAdmission=if startup:"mn_forward_startup" else:"mn_forward_admit"
    # Both phases share the dispatch, but each child NAT rule
    # requires its own admission membership.
    for proxy in false..true:
      if (proxy and not o.routed.interceptOnly) or (startup and not proxy):continue
      let admission=if proxy and not startup and o.routed.startupOnly:"mn_forward_service" else:defaultAdmission
      let natScope=if o.routed.startupOnly:"meta iif @" & admission & " " else:""
      # NAT does not authorize either role: the shared filter/quota
      # below must accept its actual and original source first.
      if o.link.ipv4Ready:
        let source= $(if proxy:o.link.routerIpv4 else:o.link.sourceIpv4)
        batch.addRule(nat,natScope & "meta nfproto ipv4 " & forwardUplinkScope(o.link,true,false) & "ip saddr " & source &
          " ct original ip saddr " & source & " ","masquerade")
      if o.link.ipv6Ready and o.ipv6Nat and not o.delegatedIpv6:
        let source= $(if proxy:o.link.routerIpv6 else:o.link.sourceIpv6)
        batch.addRule(nat,natScope & "meta nfproto ipv6 " & forwardUplinkScope(o.link,false,false) & "ip6 saddr " & source &
          " ct original ip6 saddr " & source & " ","masquerade")
    if o.link.ipv6Ready and o.neighborDiscovery:
      let admission=if not startup and o.routed.startupOnly:"mn_forward_service" else:defaultAdmission
      # On A-E-H H exchanges NDP with E, not with the transit A address.
      let peer=if o.routed.stage.len!=0:o.link.routerIpv6 else:o.link.sourceIpv6
      let localAddress=ownedUlaPeer(peer)
      for predicate in nftNeighborPeer(peer,localAddress):
        batch.addRule(local,hostScope & "meta iif @" & admission & " " & predicate & " ","accept")
      for predicate in nftNeighborPeer(localAddress,peer):
        batch.addRule(local,hostReply & "meta oif @" & admission & " " & predicate & " ","accept")
  # Do not authorize DNAT, helper-created expected connections or an
  # unverified proxy/DNS/host endpoint through this ordinary routed path.
  # RELATED error grants below match only a confirmed permitted parent.
  batch.addRule(policy,"ct status dnat ","drop")
  batch.addRule(policy,"ct status expected ","drop")
  batch.addRule(local,"ct status dnat ","drop")
  batch.addRule(local,"ct status expected ","drop")
  # Ordinary remote traffic may never reach another reserved lease.
  # DNS uses its independently scoped translation and quota.
  for prefix in o.reservedPrefixes:
    for chain in [policy,local]:
      batch.addRule(chain,"meta nfproto ipv4 ct original ip daddr " & prefix & " ","drop")
  if o.link.ipv6Ready:
    check(o.boundary!=nil and o.boundary.ulaPrefix[0]==0xfd'u8,
      "network.forward","missing reserved IPv6 pool")
    let prefix= $ulaPoolAddress(o.boundary.ulaPrefix) & "/48 "
    for chain in [policy,local]:
      batch.addRule(chain,"meta nfproto ipv6 ct original ip6 daddr " & prefix,"drop")
    if o.delegatedIpv6 and o.delegatedPrefix.len>0:
      for chain in [policy,local]:
        batch.addRule(chain,"meta nfproto ipv6 ct original ip6 daddr " & o.delegatedPrefix & " ","drop")
  for startup in false..true:
    if startup and not o.routed.startupOnly:continue
    let defaultAdmission=if startup:"mn_forward_startup" else:"mn_forward_admit"
    for proxy in false..true:
      if (proxy and not o.routed.interceptOnly) or (startup and not proxy):continue
      let admission=if proxy and not startup and o.routed.startupOnly:"mn_forward_service" else:defaultAdmission
      let scoped=if startup:o.startupProxyProjection elif proxy:o.proxyProjection else:o.projection
      for cell in scoped.cells:
        let v4=cell.remote.address.family==IpAddressFamily.IPv4
        check(v4 or o.ipv6Nat or o.delegatedIpv6 or nativeUlaDestination(cell.remote),"network.forward",
          "untranslated ULA cannot authorize public IPv6 forwarding")
        let outbound=hostScope & "meta iif @" & admission & " " & forwardUplinkScope(o.link,v4,false)
        let inbound=hostReply & "meta oif @" & admission & " " & forwardUplinkScope(o.link,v4,true)
        let ip=if v4:"ip" else:"ip6"
        let source=if v4:(if proxy:o.link.routerIpv4 else:o.link.sourceIpv4)
          else:(if proxy:o.link.routerIpv6 else:o.link.sourceIpv6)
        let bound="ct original " & ip & " saddr " & $source & " "
        batch.addRule(policy,outbound & ip & " saddr " & $source &
          " ct direction original ct state { new, established } " & bound &
          nftOutboundMatch(cell,false) & " " & nftOutboundMatch(cell,true) & " ","jump",quota)
        if not o.ordinaryRepliesDisabled:
          batch.addRule(policy,inbound & ip & " daddr " & $source &
            " ct direction reply ct state established " & bound & replyMatch(cell) & " ","jump",quota)
        if o.relatedErrors:
          let error=nftRelatedReply(source,cell) & " "
          batch.addRule(policy,inbound & error,"jump",quota)
          # H can itself generate a forwarding/MTU error. Its local output
          # must still identify the permitted original flow and exact lease.
          batch.addRule(local,hostReply & "meta oif @" & admission & " " & error,"jump",quota)
  if o.icmpProjection.compiled and o.icmpProjection.cells.len>0:
    let defaultAdmission="mn_forward_admit"
    for cell in o.icmpProjection.cells:
      let v4=cell.protocol==fpIcmp
      if (v4 and not o.link.ipv4Ready) or (not v4 and not o.link.ipv6Ready):continue
      let ip=if v4:"ip" else:"ip6"
      let l4=if v4:"icmp" else:"icmpv6"
      let source=if v4:o.link.sourceIpv4 else:o.link.sourceIpv6
      let peer= $cell.remote.address & "/" & $cell.remote.bits
      var codes:seq[string]
      for c in cell.codes:codes.add($c)
      let codeMatch=if codes.len==1:codes[0] else:"{ " & codes.join(", ") & " }"
      let outbound=hostScope & "meta iif @" & defaultAdmission & " " & forwardUplinkScope(o.link,v4,false)
      let inbound=hostReply & "meta oif @" & defaultAdmission & " " & forwardUplinkScope(o.link,v4,true)
      if cell.direction==fdOutbound:
        batch.addRule(policy,outbound & ip & " saddr " & $source & " " & ip & " daddr " & peer &
          " " & l4 & " type " & $cell.kind & " " & l4 & " code " & codeMatch &
          " ct direction original ct state { new, established } ","jump",quota)
        if not o.ordinaryRepliesDisabled:
          batch.addRule(policy,inbound & ip & " saddr " & peer & " " & ip & " daddr " & $source &
            " ct direction reply ct state established ","jump",quota)
      else:
        batch.addRule(policy,inbound & ip & " saddr " & peer & " " & ip & " daddr " & $source &
          " " & l4 & " type " & $cell.kind & " " & l4 & " code " & codeMatch &
          " ct direction original ct state { new, established } ","jump",quota)
  if o.inbound.compiled and o.inbound.cells.len>0:
    let defaultAdmission="mn_forward_admit"
    for cell in o.inbound.cells:
      let binding=o.inbound.bindings[cell.binding]
      let uplink=binding.uplink
      let v4=uplink.address.family==IpAddressFamily.IPv4
      if (v4 and not o.link.ipv4Ready) or (not v4 and not o.link.ipv6Ready):continue
      let ip=if v4:"ip" else:"ip6"
      let proto=if binding.protocol==fpTcp:"tcp" else:"udp"
      let peer= $cell.remote.address & "/" & $cell.remote.bits
      let ports=nftPortIntervals(cell.remotePorts)
      let dest=if v4:o.link.sourceIpv4 else:o.link.sourceIpv6
      let toApp=hostReply & "meta oif @" & defaultAdmission & " " & forwardUplinkScope(o.link,v4,true)
      let fromApp=hostScope & "meta iif @" & defaultAdmission & " " & forwardUplinkScope(o.link,v4,false)
      batch.addRule(policy,toApp & ip & " saddr " & peer & " " & ip & " daddr " & $dest &
        " " & proto & " sport " & ports & " " & proto & " dport " & $binding.port &
        " ct direction original ct state { new, established } ","jump",quota)
      batch.addRule(policy,fromApp & ip & " saddr " & $dest & " " & ip & " daddr " & peer &
        " " & proto & " sport " & $binding.port & " " & proto & " dport " & ports &
        " ct direction reply ct state established ct status confirmed ","jump",quota)
  batch.addRule(policy,"","drop")
  # H-local requests/replies never enter FORWARD or the NAT chain.
  # Exact lease interface, address, original tuple, direction and
  # shared quota are required; do not infer a listener from a LAN grant.
  for startup in false..true:
    if startup and not o.routed.startupOnly:continue
    let defaultAdmission=if startup:"mn_forward_startup" else:"mn_forward_admit"
    for proxy in false..true:
      if (proxy and not o.routed.interceptOnly) or (startup and not proxy):continue
      let admission=if proxy and not startup and o.routed.startupOnly:"mn_forward_service" else:defaultAdmission
      let scoped=if startup:o.startupProxyLocalProjection elif proxy:o.proxyLocalProjection else:o.localProjection
      for cell in scoped.cells:
        let v4=cell.remote.address.family==IpAddressFamily.IPv4
        check((if v4:o.link.ipv4Ready else:o.link.ipv6Ready) and
          cell.remote.bits==(if v4:32 else:128) and cell.protocol in {fpTcp,fpUdp} and cell.endpoint==epNone,
          "network.forward","invalid host-local projection")
        let address=if v4:(if proxy:o.link.routerIpv4 else:o.link.sourceIpv4)
          else:(if proxy:o.link.routerIpv6 else:o.link.sourceIpv6)
        let source= $address
        let ip=if v4:"ip" else:"ip6"
        let bound="ct original " & ip & " saddr " & source & " "
        batch.addRule(local,hostScope & "meta iif @" & admission & " " & ip & " saddr " & source &
          " ct direction original ct state { new, established } " & bound &
          nftOutboundMatch(cell,false) & " " & nftOutboundMatch(cell,true) & " ","jump",quota)
        if not o.ordinaryRepliesDisabled:
          batch.addRule(local,hostReply & "meta oif @" & admission & " " & ip & " daddr " & source &
            " ct direction reply ct state established " & bound & replyMatch(cell) & " ","jump",quota)
        if o.relatedErrors:
          batch.addRule(local,hostReply & "meta oif @" & admission & " " &
            nftRelatedReply(address,cell) & " ","jump",quota)
  batch.addRule(local,"","drop")
  addForwardDns(batch,o,quota,hostScope,hostReply)
  addForwardDns(batch,o,quota,hostScope,hostReply,secondary=true)


proc privateServiceProjectionMatches(expected,forwarded,local:OutboundProjection):bool =
  ## The independently compiled H lanes retain their source order. Merge
  ## them against the canonical E service tuples without allocating a copy,
  ## admitting a duplicate cross-lane grant or losing a remote tuple.
  if not expected.isCompiled or not forwarded.isCompiled or not local.isCompiled or
      expected.cells.len!=forwarded.cells.len+local.cells.len:return false
  var f,l=0
  for cell in expected.cells:
    let inForward=f<forwarded.cells.len and forwarded.cells[f]==cell
    let inLocal=l<local.cells.len and local.cells[l]==cell
    if inForward==inLocal:return false
    if inForward:inc f
    else:inc l
  f==forwarded.cells.len and l==local.cells.len

proc prepareHostForwardNft*(boundary:DnsNftOwner; original,candidate:CandidateGeneration;
                            selected:EffectiveCandidate; ledger:ResourceLedger;
                            owner:ResourceOwner; reservation:ReservationId;
                            link:HostForwardLink; projection:OutboundProjection;
                            routed:RoutedFirewallBatch; deadline:int64;
                            privateDispatch=default(DispatchIngress);
                            icmpProjection=default(IcmpProjection);
                            inbound=default(InboundProjection)):HostForwardNft =
  ## Ordinary TCP/UDP forwarding with scoped IPv4 source NAT and
  ## native IPv6 routing or explicitly configured IPv6 masquerading.
  ## The H route receipt is mandatory in both modes. Managed DNS
  ## is a separate exact translation and service-gate relationship,
  ## sharing the same lease flow/rate quota as H-local client grants.
  ## Neighbor discovery and related errors are scoped control grants.
  ## Other service endpoints, inbound publication and general ICMP
  ## require their separately qualified owners.
  check(boundary!=nil and boundary.batch.hostSlots.len>0 and
    boundary.generation==original.digest and selected.generation==candidate.digest and
    infrastructurePresent(ledger,boundary.reservation,ikDnsGraph,original.digest,rpActive) and
    equivalentInfrastructure(original,candidate,ikDnsGraph) and
    selected.transport.topology.owner==okBroker and
    (selected.transport.topology.sharing==skLease or
      (selected.transport.needsPrivateProxy and selected.transport.topology.sharing==skIdentityGeneration)) and
    selected.transport.topology.kind in {tkApplicationHost,tkApplicationEgressHost} and
    (not selected.transport.needsPrivateProxy or
      selected.transport.topology.kind==tkApplicationEgressHost) and
    (not selected.transport.needsPrivateProxy or candidate.firewall.establishedReplies) and
    (not selected.transport.needsPrivateProxy or not selected.transport.profile.channels[channelIcmp].enabled) and
    projection.isCompiled,
    "network.forward","unqualified ordinary forwarding owner")
  for rule in selected.firewall.allows:
    check(rule.direction!=fdInbound or (inbound.compiled and inbound.bindings.len>0 and
      rule.protocol in {fpTcp,fpUdp} and rule.kind in {fmPorts,fmListener}),
      "network.forward","explicit inbound grant needs its own owner")
  check(link.slot==reservedHostSlot(ledger,reservation,owner,candidate.digest) and
    link.slot in 0..<candidate.veth.maxLeases and
    link.hostIndex in 1..int(high(int32)) and link.peerIndex in 1..int(high(int32)) and
    link.leaseMtu in 576..9000 and
    (if link.ipv4Ready:
      link.uplinkIndex in 1..int(high(int32)) and link.hostIndex!=link.uplinkIndex and
      link.uplinkName.len in 1..15 and link.uplinkName notin ["lo",".",".."] and
      link.uplinkName.allCharsInSet({'a'..'z','A'..'Z','0'..'9','-','_','.'}) and
      link.uplinkName notin boundary.batch.hostSlots and link.uplinkSource.len>0
    else:link.uplinkIndex==0 and link.uplinkName.len==0 and link.uplinkSource.len==0 and
      link.uplinkGateway.len==0) and
    (if link.ipv6Ready:
      link.leaseMtu>=1280 and link.uplinkIndex6 in 1..int(high(int32)) and link.hostIndex!=link.uplinkIndex6 and
      link.uplinkName6.len in 1..15 and link.uplinkName6 notin ["lo",".",".."] and
      link.uplinkName6.allCharsInSet({'a'..'z','A'..'Z','0'..'9','-','_','.'}) and
      link.uplinkName6 notin boundary.batch.hostSlots and link.uplinkSource6.len>0 and
      (not link.ipv4Ready or ((link.uplinkIndex==link.uplinkIndex6)==(link.uplinkName==link.uplinkName6)))
    else:link.uplinkIndex6==0 and link.uplinkName6.len==0 and link.uplinkSource6.len==0 and
      link.uplinkGateway6.len==0) and
    link.hostTag.len==41 and link.hostTag.startsWith("app-veth:") and
    link.hostTag[9..^1].allCharsInSet({'0'..'9','a'..'f'}) and
    (link.ipv4Ready or link.ipv6Ready),"network.forward","invalid owned link receipt")
  check((selected.transport.profile.ipv4!=frRequired or link.ipv4Ready) and
    (selected.transport.profile.ipv6!=frRequired or link.ipv6Ready) and
    (selected.transport.profile.ipv4!=frDisabled or not link.ipv4Ready) and
    (selected.transport.profile.ipv6!=frDisabled or not link.ipv6Ready),
    "network.forward","family readiness mismatch")
  let budget=preparationBudget(ledger,reservation,owner,candidate.digest)
  var flows=budget[capFlows]
  var quota:HostFlowQuota
  let privateProxy=selected.transport.needsPrivateProxy
  if selected.transport.topology.kind==tkApplicationEgressHost:
    let expected=if privateProxy:
      var base=privateIngressReceiptBatch(compilePrivateIngressBatch(candidate,selected,
        planCandidateDataPlane(candidate,selected,[]),reservation,privateDispatch,projection),
        cloneRoutedIngress(routed.ingress),candidate.digest)
      privateStartupBatch(candidate,selected,projection,move(base),budget,
        routed.startupProxyUid,routed.startupProbeUid,routed.liveTproxyUid,routed.liveTunnelUid,
        routed.privateScopes,link.slot)
    else:compileRoutedFirewall(candidate,selected,projection,routed.ingress,budget)
    check(expected==routed,"network.forward","private router policy differs from authoritative projection")
    check(routed.ingress.lease==reservation and routed.stage.len>0 and
      routed.interceptOnly==privateProxy and
      routed.ingress.ipv4Ready==link.ipv4Ready and routed.ingress.ipv6Ready==link.ipv6Ready and
      (not link.ipv4Ready or (routed.ingress.applicationIpv4==link.sourceIpv4 and
        routed.ingress.routerIpv4==link.routerIpv4)) and
      (not link.ipv6Ready or (routed.ingress.applicationIpv6==link.sourceIpv6 and
        routed.ingress.routerIpv6==link.routerIpv6)),
      "network.forward","H and E reservations or source ownership differ")
    if privateProxy:
      # H owns one physical transport quota for both mutually
      # exclusive modes. Its ceilings cannot exceed the lease's
      # logical limits or the E startup conntrack partition. Live E
      # enforcement is still independently required before release.
      quota=workloadHostQuota(budget,2)
      check(not routed.cachePresent and routed.startupOnly and routed.marker=="labwc-managed-intercept-v2:" &
        candidate.digest & ":" & $reservation and routed.flowCeiling==quota.flows and
        routed.tcpFlowCeiling==quota.tcpFlows and routed.udpFlowCeiling==quota.udpFlows and
        routed.stateObjectsPerFlow==2 and routed.newPacketRate==budget[capNewSessions] and
        routed.dnsProtocols==selected.dnsProtocols and routed.secondaryDns==selected.secondaryDns and
        (routed.dnsProtocols=={} or routed.dnsAddress==selected.dnsAddress),
        "network.forward","private E and H transport quota or DNS receipt differs")
      flows=quota.flows
    else:
      quota=workloadHostQuota(budget,if routed.cachePresent:3 else:2)
      check(routed.marker=="labwc-managed-route-v2:" & candidate.digest & ":" & $reservation and
        routed.stateObjectsPerFlow==(if routed.cachePresent:3 else:2) and
        routed.flowCeiling==quota.flows and routed.tcpFlowCeiling==quota.tcpFlows and
        routed.udpFlowCeiling==quota.udpFlows and
        routed.newPacketRate==budget[capNewSessions] and routed.dnsProtocols==selected.dnsProtocols and
        routed.secondaryDns==selected.secondaryDns and
        (routed.dnsProtocols=={} or routed.dnsAddress==selected.dnsAddress),
        "network.forward","H and E flow reservation differs")
      flows=routed.flowCeiling
  else:
    check(not privateProxy and routed.stage.len==0,"network.forward","unexpected private router on A-H path")
    quota=workloadHostQuota(budget,1)
    flows=quota.flows
  if link.ipv4Ready:
    check(link.sourceIpv4.family==IpAddressFamily.IPv4,"network.forward","invalid IPv4 source")
    var address=0'u64
    for octet in link.sourceIpv4.address_v4:address=(address shl 8) or uint64(octet)
    if selected.transport.topology.kind==tkApplicationHost:
      check(containsIpv4(candidate.veth.hostPool,$link.sourceIpv4) and
        uint64(candidate.veth.hostPool.base)+uint64(link.slot)*4+2==address,
        "network.forward","unowned IPv4 slot source")
    else:
      check(containsIpv4(candidate.veth.transitPool,$link.sourceIpv4) and
        uint64(candidate.veth.transitPool.base)+uint64(link.slot)*4+2==address and
        link.routerIpv4.family==IpAddressFamily.IPv4 and
        $link.routerIpv4==directIpv4Slot(candidate.veth,link.slot).application,
        "network.forward","unowned IPv4 transit or H-facing router slot source")
  if link.ipv6Ready:
    # An arbitrary ULA is not a lease allocation. Authenticate the
    # exact slot and the H-facing router address against the retained
    # infrastructure prefix. Actual H route/peer proof is still required.
    let ula=boundary.ulaPrefix
    let segment=if selected.transport.topology.kind==tkApplicationHost:usHost else:usTransit
    let delegated=delegatedPrefixActive(candidate.veth.routing.delegatedIpv6)
    let expectedApp6=if delegated:delegatedSlot(candidate.veth.routing.delegatedIpv6,segment,link.slot).application
      else:ulaSlot(candidate.veth,ula,segment,link.slot).application
    let expectedRouter6=if delegated:delegatedSlot(candidate.veth.routing.delegatedIpv6,usHost,link.slot).application
      else:ulaSlot(candidate.veth,ula,usHost,link.slot).application
    check(ula[0]==0xfd'u8 and link.sourceIpv6==expectedApp6 and
      (segment==usHost or link.routerIpv6==expectedRouter6) and
      link.uplinkSource6.len>0 and candidate.firewall.neighborDiscovery,
      "network.forward","unowned IPv6 source or unqualified configured egress")
    if candidate.veth.routing.ipv6Nat:
      let translatedSource=parseIpAddress(link.uplinkSource6)
      check(translatedSource.family==IpAddressFamily.IPv6 and
        (translatedSource.address_v6[0] and 0xe0'u8)==0x20'u8,
        "network.forward","configured IPv6 masquerade requires a qualified global-scope uplink source")
  check(flows in 1'i64..int64(high(uint32)) and
    budget[capNewSessions] in 1'i64..int64(high(uint32)),
    "network.forward","invalid shared logical flow quota")
  let delegatedActive=delegatedPrefixActive(candidate.veth.routing.delegatedIpv6)
  result=HostForwardNft(boundary:boundary,generation:candidate.digest,reservation:reservation,
    boundaryGeneration:original.digest,boundaryReservation:boundary.reservation,
    link:link,hostName:hostLeaseInterface(candidate.veth,link.slot),
    projection:OutboundProjection(compiled:true),localProjection:OutboundProjection(compiled:true),
    proxyProjection:OutboundProjection(compiled:true),proxyLocalProjection:OutboundProjection(compiled:true),
    startupProxyProjection:OutboundProjection(compiled:true),startupProxyLocalProjection:OutboundProjection(compiled:true),
    reservedPrefixes: @[poolPrefix(candidate.veth.hostPool),poolPrefix(candidate.veth.transitPool)],routed:routed,
    quota:quota,
    relatedErrors:candidate.firewall.relatedErrors,neighborDiscovery:candidate.firewall.neighborDiscovery,
    ipv6Nat:candidate.veth.routing.ipv6Nat,delegatedIpv6:delegatedActive,
    delegatedPrefix:(if delegatedActive:delegatedPrefixCidr(candidate.veth.routing.delegatedIpv6) else:""),
    icmpProjection:icmpProjection,
    inbound:inbound,
    ordinaryRepliesDisabled:not candidate.firewall.establishedReplies)
  var dnsProtocols,secondaryProtocols:set[WireProtocol]
  let serviceProjection=if privateProxy:
    proxyEgressProjection(compileCandidateProxyAcl(candidate,selected,projection,link.ipv4Ready,link.ipv6Ready))
  else:OutboundProjection(compiled:true)
  let startupProjection=if privateProxy:
    privateStartupProjection(candidate,selected,projection,link.ipv4Ready,link.ipv6Ready)
  else:OutboundProjection(compiled:true)
  check(not privateProxy or (startupProjection==routed.startupProjection and
    serviceProjection==routed.liveProxyProjection),
    "network.forward","H startup or live proxy projection differs from E")
  for startup in false..true:
    if startup and not privateProxy:continue
    for proxy in false..true:
      if (proxy and not privateProxy) or (startup and not proxy):continue
      let scoped=if startup:startupProjection elif proxy:serviceProjection else:projection
      for cell in scoped.cells:
        check(cell.zone in 0..<candidate.firewall.zones.len,"network.forward","invalid policy zone")
        if cell.endpoint==epManagedDns:
          let v4=cell.remote.address.family==IpAddressFamily.IPv4
          let secondary=selected.secondaryDns.protocols!={} and
            $cell.remote.address==selected.secondaryDns.address
          let address=if secondary:selected.secondaryDns.address else:selected.dnsAddress
          check(not proxy and cell.protocol in {fpTcp,fpUdp} and
            $cell.remote.address==address and
            (not secondary or (not v4 and selectedIpv4Dns(selected))) and
            (if v4:link.ipv4Ready and address==candidate.dns.applicationAddress
             else:link.ipv6Ready and candidate.dns.applicationIpv6 and
               boundary.serviceAddress6==address and boundary.ulaPrefix[0]==0xfd'u8 and
               cell.remote.address==ulaDnsAddress(boundary.ulaPrefix) and
               ulaDnsMatches(link.sourceIpv6,cell.remote.address)) and
            cell.remote.bits==(if v4:32 else:128) and
            cell.ports == @[PortInterval(first:hostStubPort,last:hostStubPort)],
            "network.forward","invalid DNS lease projection")
          if secondary:secondaryProtocols.incl(cell.protocol)
          else:dnsProtocols.incl(cell.protocol)
          continue
        check(cell.endpoint==epNone,"network.forward","unsupported service endpoint on H path")
        if candidate.firewall.zones[cell.zone].kind==zmNamespaceLoopback:continue
        # Only explicitly direct channels may originate at A in the
        # live mode. Transparent channels originate from E's proxy.
        if privateProxy and not proxy:
          check(cell.protocol in {fpTcp,fpUdp},"network.forward","unsupported direct protocol")
          let channel=if cell.protocol==fpTcp:channelTcp else:channelUdp
          if not selected.transport.profile.channels[channel].enabled or
              selected.transport.selectedBackends[channel].driver!=dkDirect:continue
        if candidate.firewall.zones[cell.zone].kind==zmHostAddresses:
          check((if cell.remote.address.family==IpAddressFamily.IPv4:link.ipv4Ready else:link.ipv6Ready) and
            hostLocalCellAllowed(candidate,cell) and not containsUla(boundary.ulaPrefix,cell.remote.address),
            "network.forward","unsupported host-local grant")
          if startup:result.startupProxyLocalProjection.cells.add(cell)
          elif proxy:result.proxyLocalProjection.cells.add(cell)
          else:result.localProjection.cells.add(cell)
          continue
        check(candidate.firewall.zones[cell.zone].kind!=zmOwnedEndpoint,
          "network.forward","unqualified service endpoint")
        check(cell.protocol in {fpTcp,fpUdp},"network.forward","unsupported forwarded protocol")
        if (cell.remote.address.family==IpAddressFamily.IPv4 and not link.ipv4Ready) or
            (cell.remote.address.family==IpAddressFamily.IPv6 and not link.ipv6Ready):continue
        if startup:result.startupProxyProjection.cells.add(cell)
        elif proxy:result.proxyProjection.cells.add(cell)
        else:result.projection.cells.add(cell)
  check(not privateProxy or privateServiceProjectionMatches(routed.liveProxyProjection,
    result.proxyProjection,result.proxyLocalProjection),
    "network.forward","H live service lanes do not partition E proxy projection")
  check(dnsProtocols==selected.dnsProtocols and secondaryProtocols==selected.secondaryDns.protocols,
    "network.forward","DNS protocols not represented exactly")
  if dnsProtocols!={}:
    let role=if selected.firewall.localDns==ldAllow:dorFrontendLocal else:dorFrontendPrivacy
    let index=dnsNftIndex(role,false)
    check(DnsGateIndex(index) in boundary.opened and
      verifyDnsNftOwner(boundary,boundary.identities[index].pin,boundary.identities[index].uid,
        role,false,boundary.generation,boundary.reservation,true,deadline),
      "network.forward","selected DNS frontend gate unavailable")
    result.dnsProtocols=dnsProtocols
    result.dnsAddress=selected.dnsAddress
    let listener=dnsListenerEndpoint(candidate.dns,role)
    check(listener.port==selected.dnsPort,"network.forward","frontend port differs from selected DNS view")
    if secondaryProtocols!={}:
      check(selectedIpv4Dns(selected) and selected.secondaryDns.port==listener.port,
        "network.forward","secondary frontend differs from selected DNS view")
      result.secondaryDns=selected.secondaryDns
    if selectedIpv4Dns(selected):
      result.dnsEndpoint=listener
    else:
      result.dnsEndpoint=DnsEndpoint(address:boundary.serviceAddress6,port:listener.port)
    result.dnsIndex=index
    result.dnsSocketScope=socketScope(boundary.paths[index].path,boundary.paths[index].level)
    result.dnsUid=boundary.identities[index].uid
  check(currentForwardLink(result,deadline,captureRoutes=true),
    "network.forward","link, DNS routing control or route identity changed")

proc forwardSnapshotPreserved(before,after:JsonNode):bool =
  for key,value in before:
    if not after.hasKey(key) or after[key]!=value:return false
  true

proc stageHostForwardNft*(o:HostForwardNft; deadline:int64):bool =
  if o==nil or o.attempted or o.retired or o.staged:return false
  let b=o.boundary
  if not verifyDnsNft(b,deadline) or not currentForwardLink(o,deadline) or
      b.forwardLinks.hasKey(o.reservation):return false
  for link in b.forwardLinks.values:
    if link.slot==o.link.slot or link.hostIndex==o.link.hostIndex or
        (link.ipv4Ready and o.link.ipv4Ready and link.sourceIpv4==o.link.sourceIpv4) or
        (link.ipv6Ready and o.link.ipv6Ready and link.sourceIpv6==o.link.sourceIpv6):return false
  var proposed=copyForwardBatch(b.batch)
  addForwardPolicy(proposed,o)
  o.attempted=true
  b.quarantined=true
  try:
    discard readNft(b,proposed.stage,false,deadline)
    let observed=readSnapshotFor(b,proposed,b.opened,b.forwardOpened,b.forwardStartupOpened,b.forwardServiceOpened,deadline)
    check(forwardSnapshotPreserved(b.snapshot,observed) and currentPaths(b) and
      currentForwardLink(o,deadline),"network.forward","forward staging readback changed")
    b.batch=proposed
    b.snapshot=observed
    b.forwardLinks[o.reservation]=o.link
    o.staged=true
    b.quarantined=false
    true
  except CatchableError:
    # Stage never adds admission membership. Preserve the uncertain
    # shared table for the serial broker, which first revokes every
    # dependent socket owner before worker reconciliation and nft close.
    b.quarantined=true
    false

proc forwardGateMembershipMatches(live,probe,service:bool; opened,startup:bool;
                                  serviceOnly=false; privateGraph=false):bool =
  # Qualification, live services and payload admission have independent
  # membership. Private payload admission requires its service lane.
  if not opened:return not live and not probe and not service
  if startup:return probe and not live and not service
  if serviceOnly:return privateGraph and service and not live and not probe
  live and not probe and service==privateGraph

proc verifyHostForwardPhase(o:HostForwardNft; generation:string;
                            reservation:ReservationId; opened,startup:bool; deadline:int64; serviceOnly=false):bool =
  if o==nil or not o.staged or o.retired or o.generation!=generation or
      o.reservation!=reservation:return false
  let b=o.boundary
  b!=nil and b.generation==o.boundaryGeneration and b.reservation==o.boundaryReservation and
    b.forwardLinks.hasKey(reservation) and
    b.forwardLinks[reservation]==o.link and
    (not startup or (o.routed.startupOnly and
      (not opened or (o.startupAttempted and not o.startupSealed)))) and
    (not serviceOnly or (o.routed.interceptOnly and o.routed.startupOnly and
      o.startupAttempted and o.startupSealed)) and
    (not (opened and o.routed.startupOnly and not startup) or
      (o.startupAttempted and o.startupSealed)) and
    forwardGateMembershipMatches(o.link.hostIndex in b.forwardOpened,
      o.link.hostIndex in b.forwardStartupOpened,o.link.hostIndex in b.forwardServiceOpened,
      opened,startup,serviceOnly,o.routed.startupOnly) and
    (o.dnsProtocols=={} or DnsGateIndex(o.dnsIndex) in b.opened) and
    currentForwardLink(o,deadline) and verifyDnsNft(b,deadline)

proc verifyHostForwardNft*(o:HostForwardNft; generation:string;
                           reservation:ReservationId; opened:bool; deadline:int64):bool =
  verifyHostForwardPhase(o,generation,reservation,opened,false,deadline)

proc verifyHostForwardForRouter*(o:HostForwardNft; batch:RoutedFirewallBatch;
                                 opened:bool; deadline:int64):bool =
  # Bind the H receipt to the exact E compiler output, not merely a
  # generation string, boolean readiness assertion or interface name.
  o!=nil and batch.stage.len>0 and o.routed==batch and
    (not batch.interceptOnly or privateServiceProjectionMatches(
      batch.liveProxyProjection,o.proxyProjection,o.proxyLocalProjection)) and
    verifyHostForwardNft(o,o.generation,batch.ingress.lease,opened,deadline)

proc hostForwardObjectNames*(reservation:ReservationId; dns=false; startupOnly=false;
                             secondaryDns=false):seq[string] =
  check(reservation!=0 and (not secondaryDns or (dns and not startupOnly)),
    "network.forward","invalid forwarding ownership inventory")
  result= @[forwardPolicyName(reservation),forwardQuotaName(reservation),forwardNatName(reservation),
    forwardLocalName(reservation)]
  if not startupOnly:result.add(forwardAggregateName(reservation))
  result.add([forwardTag(reservation,false),forwardTag(reservation,true),
    forwardNatTag(reservation),forwardLocalTag(reservation,true),forwardLocalTag(reservation,false)])
  if dns:
    for part in ["nat","in","out","allow-in","allow-out"]:
      result.add(forwardDnsTag(reservation,part))
  if secondaryDns:
    for part in ["nat-v6","in-v6","out-v6","allow-in-v6","allow-out-v6"]:
      result.add(forwardDnsTag(reservation,part))

proc recoveredHostForwardObjectNames*(lease:ReservationId; count:int):seq[string] =
  ## Recovery accepts only a complete current H object inventory. It
  ## must recognize both independently owned DNS family shapes.
  for views in 0..2:
    let names=hostForwardObjectNames(lease,views>0,secondaryDns=views==2)
    if count==names.len:return names

proc verifyRecoveredHostForward*(host:ServicePin; transaction:string; infrastructure,lease:ReservationId;
    recorded:uint64; handles:openArray[tuple[name:string,handle:uint64,chain:bool]]; deadline:int64):bool =
  ## Only a previously fenced shared H table and the original complete
  ## per-lease object handles may authorize a live endpoint capture.
  try:
    if host.fd<3 or recorded==0 or lease==0:return false
    let names=recoveredHostForwardObjectNames(lease,handles.len)
    if names.len==0:return false
    var expected=initTable[string,uint64]()
    for row in handles:
      let slot=names.find(row.name)
      let key=(if row.chain:"chain:" else:"rule:") & row.name
      if slot<0 or row.chain!=(slot<hostForwardChains(false)) or row.handle==0 or expected.hasKey(key):return false
      expected[key]=row.handle
    let table=dnsNftTableName(transaction)
    let owner=DnsNftOwner(host:host,reservation:infrastructure,handle:recorded,
      batch:DnsNftBatch(table:table,marker:dnsNftMarker(transaction,infrastructure),gateCount:dnsOwners))
    if not exactTable(owner,deadline,true):return false
    let raw=readNft(owner,"list table inet " & table & "\n",true,deadline,true)
    if not recoveryGateReadback(table,raw,recorded,dnsOwners,true):return false
    var seen=initHashSet[string]()
    var startup,service=false
    for entry in parseJson(raw)["nftables"]:
      if entry.hasKey("set"):
        let name=entry["set"]{"name"}.getStr
        if name=="mn_forward_startup":startup=true
        elif name=="mn_forward_service":service=true
      for kind,body in entry:
        if kind notin ["chain","rule"]:continue
        let key=kind & ":" & (if kind=="chain":body{"name"}.getStr else:body{"comment"}.getStr)
        if not expected.hasKey(key):continue
        if key in seen or body{"handle"}.getBiggestInt<=0 or
            uint64(body["handle"].getBiggestInt)!=expected[key]:return false
        seen.incl(key)
    startup and service and seen.len==expected.len and exactTable(owner,deadline,true)
  except CatchableError:false

proc hostForwardHandles*(o:HostForwardNft):seq[tuple[name:string,handle:uint64]] =
  check(o!=nil and o.staged and not o.retired and not o.boundary.quarantined,
    "network.forward","unverified forwarding owner")
  for i,name in hostForwardObjectNames(o.reservation,o.dnsProtocols!={},
      secondaryDns=o.secondaryDns.protocols!={}):
    let key=(if i<hostForwardChains(false):"chain:" else:"rule:") & name
    result.add((name,uint64(o.boundary.snapshot[key]["handle"].getBiggestInt)))
  for row in result:check(row.handle!=0,"network.forward","missing owned handle")

proc changeHostForwardGate(o:HostForwardNft; opened:bool; deadline:int64; startup=false; serviceOnly=false):bool =
  result = false
  if startup and serviceOnly:return false
  if o==nil or o.retired:return not opened
  let b=o.boundary
  if b==nil or b.generation!=o.boundaryGeneration or b.reservation!=o.boundaryReservation:return false
  if not o.staged:return not opened and not o.attempted
  if not verifyDnsNft(b,deadline,cleanup=not opened) or (opened and not currentForwardLink(o,deadline)):
    if not opened:discard closeDnsNft(b,deadline)
    return false
  if opened and startup and
      (not o.routed.startupOnly or o.startupAttempted or o.startupSealed):return false
  let live=o.link.hostIndex in b.forwardOpened
  let probe=o.link.hostIndex in b.forwardStartupOpened
  let service=o.link.hostIndex in b.forwardServiceOpened
  let current=if startup:b.forwardStartupOpened elif serviceOnly:b.forwardServiceOpened else:b.forwardOpened
  if opened and ((startup and (live or service)) or
      (serviceOnly and (not o.routed.interceptOnly or not o.routed.startupOnly or
        not o.startupAttempted or not o.startupSealed or live or probe)) or
      (not startup and not serviceOnly and (probe or service!=o.routed.startupOnly))):
    b.quarantined=true
    return false
  if (o.link.hostIndex in current)==opened:return true
  # A lost startup-open ACK may have admitted traffic. Never obtain a
  # fresh attempt from readback or reopen this one-shot qualification.
  if opened and startup:o.startupAttempted=true
  var desired=initHashSet[int]()
  for index in current:desired.incl(index)
  if opened:desired.incl(o.link.hostIndex) else:desired.excl(o.link.hostIndex)
  let liveDesired=if startup or serviceOnly:b.forwardOpened else:desired
  let startupDesired=if startup:desired else:b.forwardStartupOpened
  let serviceDesired=if serviceOnly:desired else:b.forwardServiceOpened
  b.quarantined=true
  try:
    let name=if startup:"mn_forward_startup" elif serviceOnly:"mn_forward_service" else:"mn_forward_admit"
    let command=(if opened:"add" else:"delete") & " element inet " & b.batch.table &
      " " & name & " { " & $o.link.hostIndex & " }\n"
    discard readNft(b,command,false,deadline,cleanup=not opened)
    check(readSnapshotFor(b,b.batch,b.opened,liveDesired,startupDesired,serviceDesired,deadline,cleanup=not opened)==b.snapshot and
      (not opened or currentForwardLink(o,deadline)),"network.forward","gate readback changed")
    b.forwardOpened=liveDesired
    b.forwardStartupOpened=startupDesired
    b.forwardServiceOpened=serviceDesired
    b.quarantined=false
    result = true
  except CatchableError:
    # During release the broker still retains every affected workload
    # and the shared owner. Do not start a nested cleanup-mode nft wait
    # before its independent BPF/termination revocation. Retirement
    # calls keep the existing immediate fail-closed gate fallback.
    if not opened:discard closeDnsNft(b,deadline)
    b.quarantined=true
    result = false

proc openHostForwardNft*(o:HostForwardNft; generation:string;
                         reservation:ReservationId; deadline:int64):bool =
  # The private H receipt is staged closed. It cannot inherit the
  # ordinary forwarding release until the private service/E owner
  # contracts and aggregate quota have their own qualification.
  o!=nil and not o.routed.interceptOnly and
    verifyHostForwardNft(o,generation,reservation,false,deadline) and
    changeHostForwardGate(o,true,deadline)

proc verifyPrivateStartupHostForward*(o:HostForwardNft; batch:RoutedFirewallBatch;
                                      opened:bool; deadline:int64):bool =
  ## Startup membership never means payload admission. Only a table
  ## independently compiled from the exact selected probe tuples may
  ## use this transition. Live A, proxy and DNS grants are staged
  ## behind a different, verified-closed admission set.
  if o==nil or not batch.startupOnly or not batch.interceptOnly or
      not o.startupProxyProjection.isCompiled or not o.startupProxyLocalProjection.isCompiled or
      o.startupProxyProjection.cells.len+o.startupProxyLocalProjection.cells.len!=batch.startupProjection.cells.len:return false
  let scoped=o.startupProxyProjection.cells & o.startupProxyLocalProjection.cells
  for cell in batch.startupProjection.cells:
    var count=0
    for observed in scoped:
      if observed==cell:inc count
    if count!=1:return false
  o.routed==batch and verifyHostForwardPhase(o,o.generation,batch.ingress.lease,opened,true,deadline)

proc openPrivateStartupHostForward*(o:HostForwardNft; batch:RoutedFirewallBatch; deadline:int64):bool =
  verifyPrivateStartupHostForward(o,batch,false,deadline) and
    changeHostForwardGate(o,true,deadline,startup=true) and
    verifyPrivateStartupHostForward(o,batch,true,deadline)

proc sealPrivateStartupHostForward*(o:HostForwardNft; batch:RoutedFirewallBatch; deadline:int64):bool =
  result = false
  ## The broker calls this only after exact H/E conntrack retirement and
  ## durable journal completion. Seal the one-shot H transition; this
  ## operation cannot authorize ordinary forwarding or payload release.
  if o==nil or not o.startupAttempted or
      not verifyPrivateStartupHostForward(o,batch,false,deadline):return false
  o.startupSealed=true
  result = true

proc verifyPrivateServiceHostForward*(o:HostForwardNft; batch:RoutedFirewallBatch;
                                      opened:bool; deadline:int64):bool =
  o!=nil and batch.interceptOnly and batch.startupOnly and o.routed==batch and
    privateServiceProjectionMatches(batch.liveProxyProjection,o.proxyProjection,o.proxyLocalProjection) and
    verifyHostForwardPhase(o,o.generation,batch.ingress.lease,opened,false,deadline,serviceOnly=true)

proc openPrivateServiceHostForward*(o:HostForwardNft; batch:RoutedFirewallBatch; deadline:int64):bool =
  # The broker must establish durable live service traffic ownership and
  # independently close A/E payload admission before this transition.
  verifyPrivateServiceHostForward(o,batch,false,deadline) and
    changeHostForwardGate(o,true,deadline,serviceOnly=true) and
    verifyPrivateServiceHostForward(o,batch,true,deadline)

proc openPrivatePayloadHostForward*(o:HostForwardNft; batch:RoutedFirewallBatch;
                                    generation:string; reservation:ReservationId; deadline:int64):bool =
  ## The broker owns the encompassing release. Extend the independently
  ## verified live service fence by exactly the A forwarding membership;
  ## never reopen startup or replace the service owner's authorization.
  o!=nil and generation==o.generation and reservation==o.reservation and
    reservation==batch.ingress.lease and
    verifyPrivateServiceHostForward(o,batch,true,deadline) and
    changeHostForwardGate(o,true,deadline) and
    verifyHostForwardForRouter(o,batch,true,deadline)

proc closeHostForwardNft*(o:HostForwardNft; deadline:int64):bool =
  if o==nil or o.retired:return true
  if not o.staged:return not o.attempted
  # Always close all lanes independently. If any readback is uncertain,
  # changeHostForwardGate closes the retained shared table's admissions.
  var liveClosed,probeClosed,serviceClosed:bool
  try:liveClosed=changeHostForwardGate(o,false,recoveryNftDeadline(deadline,3))
  except CatchableError:discard
  try:serviceClosed=changeHostForwardGate(o,false,recoveryNftDeadline(deadline,2),serviceOnly=true)
  except CatchableError:discard
  try:probeClosed=changeHostForwardGate(o,false,deadline,startup=true)
  except CatchableError:discard
  # A revoked owner remains verifiable after its link has disappeared.
  # Admission readiness (including the current DNS gate) is not a
  # prerequisite of retiring its exact conntrack and nftables state.
  let b=o.boundary
  liveClosed and probeClosed and serviceClosed and b!=nil and
    b.generation==o.boundaryGeneration and b.reservation==o.boundaryReservation and
    not (o.link.hostIndex in b.forwardOpened) and
    not (o.link.hostIndex in b.forwardStartupOpened) and
    not (o.link.hostIndex in b.forwardServiceOpened) and
    verifyDnsNft(b,deadline,cleanup=true)

proc retireForwardFlowsRaw(host:cint; name,tag,ipv4,ipv6,router4,router6:cstring; retire:cint; deadline:int64):cint
  {.importc:"mn_retire_forward_flows", header:"\"managed_network_kernel_abi.h\"".}

proc retirePrivateHostFlowsRaw*(ns:cint; device,inode:uint64; table,marker:cstring; tableHandle:uint64;
    name,tag:cstring; index,peer:cint; app4,app6,router4,router6,nat4,nat6:cstring;
    serviceOnly,retire:cint; deadline:int64):cint
  {.importc:"mn_retire_private_host_flows", header:"\"managed_network_kernel_abi.h\"".}

proc claimFlowRetirementAttempt*(trafficAttempted:bool; retirementAttempted:var bool):bool =
  ## Claim one destructive inventory only after authenticated release.
  ## Set this before entering a native worker: a missing ACK or worker
  ## death never permits acquiring a new destructive inventory.
  if not trafficAttempted or retirementAttempted:return false
  retirementAttempted=true
  true

proc retireHostForwardNft*(o:HostForwardNft; trafficAttempted:bool; deadline:int64;
                           serviceTrafficAttempted=false; privateRetirementAuthorized=false;
                           privateNat4="",privateNat6=""):bool =
  ## Caller must first retire the payload, private-router cache and
  ## links. H conntrack retirement and policy removal are ordered here.
  ## A failed stage or unexpected table change is quarantined.
  if o==nil or o.retired or not o.attempted:return true
  if not o.staged or not closeHostForwardNft(o,deadline):return false
  let b=o.boundary
  if not verifyDnsNft(b,deadline,true):return false
  # The exact H lease address is retained in the authenticated receipt.
  # Native retirement verifies link absence, deletes only individual
  # original tuples with their kernel IDs, and proves no matching state
  # remains before removing the independent H policy.
  let ipv4 = if o.link.ipv4Ready: $o.link.sourceIpv4 else: ""
  let ipv6 = if o.link.ipv6Ready: $o.link.sourceIpv6 else: ""
  let routed=o.routed.stage.len!=0
  let router4=if routed and o.link.ipv4Ready: $o.link.routerIpv4 else: ""
  let router6=if routed and o.link.ipv6Ready: $o.link.routerIpv6 else: ""
  if serviceTrafficAttempted and (not o.routed.startupOnly or not o.routed.interceptOnly or not o.startupSealed):
    return false
  let trafficOwned=(trafficAttempted or serviceTrafficAttempted) and
    (not o.routed.startupOnly or privateRetirementAuthorized)
  let retire=claimFlowRetirementAttempt(trafficOwned,o.flowRetirementAttempted)
  if serviceTrafficAttempted:
    # A single restricted native inventory verifies the original lease
    # and reply/NAT tuple. Service-only captures cannot touch A.
    if retirePrivateHostFlowsRaw(b.host.fd,b.host.device,b.host.inode,b.batch.table.cstring,
        b.batch.marker.cstring,b.handle,o.hostName.cstring,o.link.hostTag.cstring,0,0,
        ipv4.cstring,ipv6.cstring,router4.cstring,router6.cstring,privateNat4.cstring,privateNat6.cstring,
        cbool(not trafficAttempted),cbool(retire),deadline)!=0:return false
  elif retireForwardFlowsRaw(b.host.fd,o.hostName.cstring,o.link.hostTag.cstring,
      ipv4.cstring,ipv6.cstring,router4.cstring,router6.cstring,cbool(retire),deadline)!=0:return false
  var proposed=copyForwardBatch(b.batch)
  var expected=newJObject()
  let objects=hostForwardObjectNames(o.reservation,o.dnsProtocols!={},
    secondaryDns=o.secondaryDns.protocols!={})
  let count=hostForwardChains(false)
  let names=objects[0..<count]
  let tags=objects[count..^1]
  var dispatchChains= @["mn_forward_dispatch","mn_forward_nat","mn_dns_nat",
    "mn_dns_in","mn_dns_out","mn_local_in","mn_local_out"]
  if o.dnsProtocols!={}:
    dispatchChains.add(dnsLeaseChain(o.dnsIndex,true))
    dispatchChains.add(dnsLeaseChain(o.dnsIndex,false))
  for key,value in b.snapshot:
    if key.startsWith("chain:") and key[6..^1] in names:continue
    if key.startsWith("rule:") and
        (key[5..^1] in tags or value{"chain"}.getStr in names):continue
    expected[key]=value
  for tag in tags:
    let rule=b.snapshot["rule:" & tag]
    let chain=rule{"chain"}.getStr
    let handle=rule["handle"].getBiggestInt
    check(handle>0 and chain in dispatchChains,"network.forward","missing dispatch or NAT handle")
    proposed.stage.add("delete rule inet " & b.batch.table &
      " " & chain & " handle " & $handle & "\n")
  for chain in dispatchChains:
    var kept:seq[DnsNftRule]
    for rule in proposed.chains[chain]:
      if rule.tag notin tags:kept.add(rule)
    proposed.chains[chain]=kept
  for name in names:
    proposed.stage.add("flush chain inet " & b.batch.table & " " & name & "\n")
  # Remove every jump before deleting any shared quota chain.
  for name in names:
    proposed.stage.add("delete chain inet " & b.batch.table & " " & name & "\n")
    proposed.chains.del(name)
  b.quarantined=true
  try:
    discard readNft(b,proposed.stage,false,deadline,true)
    let observed=readSnapshotFor(b,proposed,b.opened,b.forwardOpened,b.forwardStartupOpened,b.forwardServiceOpened,deadline,true)
    check(observed==expected,"network.forward","forward retirement inventory changed")
    b.batch=proposed
    b.snapshot=observed
    b.forwardLinks.del(o.reservation)
    o.retired=true
    b.quarantined=false
    true
  except CatchableError:
    discard closeDnsNft(b,deadline)
    b.quarantined=true
    false

proc hostForwardNftSelfTest*():bool =
  let sharedBoundary=DnsNftOwner(handle:1,snapshot:newJObject())
  if dnsNftBoundaryUncertain(sharedBoundary) or not dnsNftBoundaryUncertain(nil) or
      not dnsNftBoundaryUncertain(DnsNftOwner()):return false
  sharedBoundary.quarantined=true
  if not dnsNftBoundaryUncertain(sharedBoundary):return false
  sharedBoundary.quarantined=false
  sharedBoundary.retired=true
  if not dnsNftBoundaryUncertain(sharedBoundary):return false
  for live in false..true:
    for probe in false..true:
      for service in [false,true]:
        if forwardGateMembershipMatches(live,probe,service,false,false)!=(not live and not probe and not service) or
            forwardGateMembershipMatches(live,probe,service,true,true)!=(probe and not live and not service) or
            forwardGateMembershipMatches(live,probe,service,true,false)!=(live and not probe and not service) or
            forwardGateMembershipMatches(live,probe,service,true,false,serviceOnly=true,privateGraph=true)!=
              (service and not probe and not live) or
            forwardGateMembershipMatches(live,probe,service,true,false,privateGraph=true)!=
              (live and service and not probe):return false
  var attempted=false
  if claimFlowRetirementAttempt(false,attempted) or attempted:return false
  if not claimFlowRetirementAttempt(true,attempted) or not attempted:return false
  if claimFlowRetirementAttempt(true,attempted) or not attempted:return false
  var batch=DnsNftBatch(table:"mn_fixture",chains:initTable[string,seq[DnsNftRule]]())
  batch.addChain("mn_forward_dispatch")
  batch.addChain("mn_forward_nat","postrouting")
  batch.addChain("mn_dns_nat","prerouting")
  batch.addChain("mn_dns_in")
  batch.addChain("mn_dns_out")
  batch.addChain("mn_local_in")
  batch.addChain("mn_local_out")
  let index=dnsNftIndex(dorFrontendPrivacy,false)
  for inbound in false..true:
    batch.addChain(gateName(index,inbound))
    batch.addChain(dnsLeaseChain(index,inbound))
  let link=HostForwardLink(hostIndex:12,uplinkIndex:7,uplinkName:"eth0",ipv4Ready:true,
    sourceIpv4:parseIpAddress("10.203.0.2"))
  let projection=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:parseIpAddress("192.0.2.1"),bits:32),
      protocol:fpTcp,ports: @[PortInterval(first:443,last:443)])])
  let lease=HostForwardNft(reservation:5,hostName:"veth0-app",link:link,
    projection:cloneOutboundProjection(projection),localProjection:OutboundProjection(compiled:true,cells: @[
      TupleCell(remote:Cidr(address:parseIpAddress("192.0.2.2"),bits:32),protocol:fpTcp,
        ports: @[PortInterval(first:8443,last:8443)])]),
    reservedPrefixes: @["10.203.0.0/29","10.204.0.0/29"],
    quota:HostFlowQuota(flows:21,tcpFlows:12,udpFlows:9,newPacketsPerSecond:16),
    dnsProtocols:{fpTcp,fpUdp},dnsAddress:"10.0.2.3",
    dnsEndpoint:DnsEndpoint(address:"127.0.0.1",port:1054),dnsIndex:index,
    dnsSocketScope:socketScope("system.slice/fixture",2),dnsUid:1001)
  let a=cloneTupleCell(projection.cells[0])
  let b=cloneTupleCell(lease.localProjection.cells[0])
  let c=TupleCell(remote:Cidr(address:parseIpAddress("2001:db8::1"),bits:128),
    protocol:fpUdp,ports: @[PortInterval(first:8443,last:8443)])
  let service=OutboundProjection(compiled:true,cells: @[cloneTupleCell(a),cloneTupleCell(b),cloneTupleCell(c)])
  let forwarded=OutboundProjection(compiled:true,cells: @[cloneTupleCell(a),cloneTupleCell(c)])
  let local=OutboundProjection(compiled:true,cells: @[cloneTupleCell(b)])
  if not privateServiceProjectionMatches(service,forwarded,local) or
      privateServiceProjectionMatches(service,forwarded,OutboundProjection(compiled:true)) or
      privateServiceProjectionMatches(service,forwarded,OutboundProjection(compiled:true,cells: @[cloneTupleCell(a)])) or
      privateServiceProjectionMatches(service,OutboundProjection(compiled:true,cells: @[cloneTupleCell(c),cloneTupleCell(a)]),local) or
      privateServiceProjectionMatches(service,forwarded,OutboundProjection(cells: @[cloneTupleCell(b)])):return false
  let base=copyForwardBatch(batch)
  var privateBatch=copyForwardBatch(base)
  let privateLease=HostForwardNft(reservation:5,hostName:lease.hostName,link:lease.link,
    projection:cloneOutboundProjection(lease.projection),localProjection:OutboundProjection(compiled:true),
    proxyProjection:OutboundProjection(compiled:true,cells: @[
      TupleCell(remote:Cidr(address:parseIpAddress("198.51.100.1"),bits:32),
        protocol:fpUdp,ports: @[PortInterval(first:8443,last:8443)])]),
    proxyLocalProjection:OutboundProjection(compiled:true),quota:lease.quota,
    reservedPrefixes:lease.reservedPrefixes)
  privateLease.routed.interceptOnly=true
  privateLease.link.routerIpv4=parseIpAddress("10.205.0.2")
  addForwardPolicy(privateBatch,privateLease)
  if privateBatch.stage.count("ct count ")!=3 or
      privateBatch.chains["fn_5"].len!=2 or
      "ct original ip saddr 10.205.0.2 meta nfproto ipv4 meta l4proto udp ip daddr 198.51.100.1/32" notin privateBatch.stage or
      "ct original ip saddr 10.203.0.2 meta nfproto ipv4 meta l4proto tcp ip daddr 192.0.2.1/32" notin privateBatch.stage or
      "ct original ip saddr 10.203.0.2 meta nfproto ipv4 meta l4proto udp ip daddr 198.51.100.1/32" in privateBatch.stage or
      "ct original ip saddr 10.205.0.2 meta nfproto ipv4 meta l4proto tcp ip daddr 192.0.2.1/32" in privateBatch.stage or
      "add element" in privateBatch.stage:return false
  var startupBatch=copyForwardBatch(base)
  privateLease.routed.startupOnly=true
  privateLease.proxyProjection.cells[0].remote=Cidr(address:parseIpAddress("198.51.100.0"),bits:24)
  privateLease.startupProxyProjection=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:parseIpAddress("198.51.100.2"),bits:32),
      protocol:fpUdp,ports: @[PortInterval(first:8443,last:8443)])])
  privateLease.startupProxyLocalProjection=OutboundProjection(compiled:true)
  privateLease.dnsProtocols=lease.dnsProtocols
  privateLease.dnsAddress=lease.dnsAddress
  privateLease.dnsEndpoint=lease.dnsEndpoint
  privateLease.dnsIndex=lease.dnsIndex
  privateLease.dnsSocketScope=lease.dnsSocketScope
  privateLease.dnsUid=lease.dnsUid
  addForwardPolicy(startupBatch,privateLease)
  if startupBatch.stage.count("ct count ")!=3 or startupBatch.chains["fn_5"].len!=3 or
      "fn_5 meta iif @mn_forward_startup meta nfproto ipv4 meta oif 7 oifname \"eth0\" ip saddr 10.205.0.2" notin startupBatch.stage or
      "fn_5 meta iif @mn_forward_startup meta nfproto ipv4 meta oif 7 oifname \"eth0\" ip saddr 10.203.0.2" in startupBatch.stage or
      startupBatch.chains["mn_dns_nat"].len!=1 or
      "add element" in startupBatch.stage:return false
  for line in startupBatch.stage.splitLines:
    if "@mn_forward_startup" in line and
        ("10.203.0.2" in line or "198.51.100.0/24" in line or "10.0.2.3" in line):return false
    if "@mn_forward_admit" in line and ("198.51.100." in line or "10.205.0.2" in line):return false
    if "@mn_forward_service" in line and
        ("10.203.0.2" in line or "198.51.100.2/32" in line or "10.0.2.3" in line):return false
  if "fn_5 meta iif @mn_forward_service meta nfproto ipv4" notin startupBatch.stage:return false
  if "ct original ip daddr 198.51.100.2/32" notin startupBatch.stage or
      "ct original ip daddr 198.51.100.0/24" notin startupBatch.stage or
      "ct original ip daddr 192.0.2.1/32" notin startupBatch.stage:return false
  addForwardPolicy(batch,lease)
  if "ct state related" in batch.stage:return false
  var errorBatch=copyForwardBatch(base)
  lease.relatedErrors=true
  addForwardPolicy(errorBatch,lease)
  if "ip protocol 1 @th,0,16 { 768-783, 2816-2817, 3072-3074 } ip daddr 10.203.0.2 ct state related ct direction reply ct status confirmed" notin errorBatch.stage or
      "ct original protocol tcp ct original ip saddr 10.203.0.2 ct original ip daddr 192.0.2.1/32 ct original proto-dst 443 jump fq_5" notin errorBatch.stage or
      "fl_5 meta oif 12 oifname \"veth0-app\" meta oif @mn_forward_admit" notin errorBatch.stage or
      errorBatch.stage.count("ct count ")!=3 or
      "ct state related accept" in errorBatch.stage:return false
  lease.ordinaryRepliesDisabled=true
  var noOrdinaryReplies=copyForwardBatch(base)
  addForwardPolicy(noOrdinaryReplies,lease)
  if "ct direction reply ct state established ct original ip saddr 10.203.0.2" in noOrdinaryReplies.stage or
      "ct state related" notin noOrdinaryReplies.stage or
      "ct status dnat ct direction reply ct state established ct status confirmed" notin noOrdinaryReplies.stage:return false
  lease.ordinaryRepliesDisabled=false
  lease.relatedErrors=false
  var dualBatch=copyForwardBatch(base)
  let dual=HostForwardNft(boundary:DnsNftOwner(ulaPrefix:parseUlaPrefix("fd123456789a\n")),
    reservation:lease.reservation,hostName:lease.hostName,link:lease.link,
    projection:cloneOutboundProjection(projection),
    localProjection:OutboundProjection(compiled:true),reservedPrefixes:lease.reservedPrefixes,
    quota:lease.quota,relatedErrors:true)
  dual.link.ipv6Ready=true
  dual.link.uplinkIndex6=9
  dual.link.uplinkName6="wlan0"
  dual.neighborDiscovery=true
  dual.link.sourceIpv6=parseIpAddress("fd12:3456:789a::2")
  dual.projection.cells.add(TupleCell(remote:Cidr(address:parseIpAddress("fd98:7654::1"),bits:128),
    protocol:fpUdp,ports: @[PortInterval(first:53,last:53)]))
  addForwardPolicy(dualBatch,dual)
  if "ct original ip6 daddr fd12:3456:789a::/48 drop" notin dualBatch.stage or
      "ct original ip6 saddr fd12:3456:789a::2" notin dualBatch.stage or
      "ip6 nexthdr 58 @th,0,16 { 256-263, 512, 768-769, 1024-1034 } ip6 daddr fd12:3456:789a::2 ct state related" notin dualBatch.stage or
      "fl_5 meta iif 12 iifname \"veth0-app\" meta iif @mn_forward_admit meta nfproto ipv6 ip6 nexthdr 58" notin dualBatch.stage or
      "fl_5 meta oif 12 oifname \"veth0-app\" meta oif @mn_forward_admit meta nfproto ipv6 ip6 nexthdr 58" notin dualBatch.stage or
      "icmpv6 type 135" notin dualBatch.stage or "icmpv6 type 136" notin dualBatch.stage or
      "meta iif @mn_forward_admit meta oif 9 oifname \"wlan0\" ip6 saddr fd12:3456:789a::2" notin dualBatch.stage or
      "meta oif @mn_forward_admit meta iif 9 iifname \"wlan0\" ip6 daddr fd12:3456:789a::2" notin dualBatch.stage or
      "meta iif @mn_forward_admit meta oif 7 oifname \"eth0\" ip6 saddr" in dualBatch.stage or
      "meta iif @mn_forward_admit meta oif 9 oifname \"wlan0\" ip saddr" in dualBatch.stage or
      dualBatch.stage.count("ct count ")!=3 or
      "fn_5 meta nfproto ipv6 " in dualBatch.stage:return false
  dual.projection.cells[^1].remote.address=parseIpAddress("2001:db8::1")
  var rejectedPublic=copyForwardBatch(base)
  try:
    addForwardPolicy(rejectedPublic,dual)
    return false
  except ValueError:discard
  var dualNatBatch=copyForwardBatch(base)
  dual.ipv6Nat=true
  addForwardPolicy(dualNatBatch,dual)
  if "fn_5 meta nfproto ipv6 meta oif 9 oifname \"wlan0\" ip6 saddr fd12:3456:789a::2 ct original ip6 saddr fd12:3456:789a::2 masquerade" notin dualNatBatch.stage or
      "fn_5 meta nfproto ipv4 meta oif 7 oifname \"eth0\" ip saddr 10.203.0.2" notin dualNatBatch.stage or
      "fn_5 meta nfproto ipv6 meta oif 7 " in dualNatBatch.stage or
      "fn_5 meta nfproto ipv4 meta oif 9 " in dualNatBatch.stage or
      dualNatBatch.chains["fn_5"].len!=2 or
      dualNatBatch.stage.count("ct count ")!=3:return false
  var only6Batch=copyForwardBatch(base)
  dual.ipv6Nat=false
  dual.projection.cells[^1].remote.address=parseIpAddress("fd98:7654::1")
  dual.link.ipv4Ready=false;dual.link.uplinkIndex=0;dual.link.uplinkName=""
  dual.projection.cells = @[dual.projection.cells[^1]]
  addForwardPolicy(only6Batch,dual)
  if only6Batch.chains["fn_5"].len!=0 or "meta oif 7 oifname" in only6Batch.stage or
      "meta iif 7 iifname" in only6Batch.stage or "ip saddr 10.203.0.2" in only6Batch.stage or
      "meta oif 9 oifname \"wlan0\" ip6 saddr fd12:3456:789a::2" notin only6Batch.stage or
      only6Batch.stage.count("ct count ")!=3:return false
  # Verify the exact IPv6 service-port translation and quota compiler
  # without claiming that the runtime ULA listener already exists.
  dual.dnsProtocols={fpTcp,fpUdp}
  dual.dnsAddress= $ulaDnsAddress(dual.boundary.ulaPrefix)
  dual.dnsEndpoint=DnsEndpoint(address:dual.dnsAddress,port:1054)
  dual.dnsIndex=index
  dual.dnsSocketScope=lease.dnsSocketScope
  dual.dnsUid=lease.dnsUid
  var dns6Batch=copyForwardBatch(base)
  addForwardPolicy(dns6Batch,dual)
  let nat6=dns6Batch.chains["mn_dns_nat"][0]
  if dns6Batch.chains["mn_dns_nat"].len!=1 or
      "dnat ip6 to [fd12:3456:789a:c000::53]:1054" notin dns6Batch.stage or
      "ct original ip6 saddr fd12:3456:789a::2 ct original ip6 daddr fd12:3456:789a:c000::53" notin dns6Batch.stage or
      dns6Batch.chains["mn_dns_in"][0].target!=gateName(index,true) or
      dns6Batch.chains[dnsLeaseChain(index,false)][0].target!="fq_5" or
      "masquerade" in dns6Batch.stage or
      not verdictMatches(parseJson("""[{"match":{}},{"dnat":{"family":"ip6","addr":"fd12:3456:789a:c000::53","port":1054}}]"""),nat6) or
      verdictMatches(parseJson("""[{"match":{}},{"dnat":{"family":"ip6","addr":"::1","port":1054}}]"""),nat6):return false
  dual.secondaryDns=WorkloadDnsGrant(address:dual.dnsAddress,port:1054,protocols:{fpUdp})
  dual.dnsAddress=lease.dnsAddress
  dual.dnsEndpoint=lease.dnsEndpoint
  dual.link.ipv4Ready=true
  dual.link.uplinkIndex=lease.link.uplinkIndex
  dual.link.uplinkName=lease.link.uplinkName
  var dualDnsBatch=copyForwardBatch(base)
  addForwardPolicy(dualDnsBatch,dual)
  let natRules=dualDnsBatch.chains["mn_dns_nat"]
  if natRules.len!=2 or natRules[0].tag!=forwardDnsTag(5,"nat") or
      natRules[1].tag!=forwardDnsTag(5,"nat-v6") or natRules[1].dnatEndpoint.address!=dual.secondaryDns.address or
      "meta nfproto ipv6 meta l4proto udp ct original ip6 saddr" notin dualDnsBatch.stage or
      dualDnsBatch.chains[dnsLeaseChain(index,false)][1].target!="fq_5" or
      dualDnsBatch.stage.count("ct count ")!=3 or
      hostForwardObjectNames(5,true,secondaryDns=true).len!=20 or
      recoveredHostForwardObjectNames(5,20)!=hostForwardObjectNames(5,true,secondaryDns=true) or
      recoveredHostForwardObjectNames(5,19).len!=0 or
      recoveredHostForwardObjectNames(5,21).len!=0 or
      forwardDnsTag(5,"allow-out-v6") notin recoveredHostForwardObjectNames(5,20):return false
  dual.secondaryDns=default(WorkloadDnsGrant)
  dual.dnsAddress=nat6.dnatEndpoint.address
  dual.dnsEndpoint=nat6.dnatEndpoint
  dual.dnsEndpoint.address="::1"
  var wrongDns6=copyForwardBatch(base)
  try:
    addForwardPolicy(wrongDns6,dual)
    return false
  except ValueError:discard
  if batch.chains["mn_dns_nat"].len!=1 or
      batch.chains["mn_dns_in"][0].target!=gateName(index,true) or
      batch.chains["mn_dns_out"][0].target!=gateName(index,false) or
      batch.chains[dnsLeaseChain(index,true)][0].target!="fq_5" or
      batch.chains[dnsLeaseChain(index,false)][0].target!="fq_5" or
      hostForwardObjectNames(5,true).len!=15 or hostForwardObjectNames(5,false).len!=10 or
      hostForwardObjectNames(5,false,true).len!=9 or
      batch.chains["mn_local_in"][0].target!="fl_5" or
      batch.chains["mn_local_out"][0].target!="fl_5" or
      "ct original ip daddr 10.204.0.0/29 drop" notin batch.stage or
      "ct original ip daddr 192.0.2.2/32" notin batch.stage or
      batch.chains["fl_5"][^1].verdict!="drop" or
      "ct original ip daddr 10.0.2.3 ct original proto-dst 53" notin batch.stage or
      "dnat ip to 127.0.0.1:1054" notin batch.stage or
      not verdictMatches(parseJson("""[{"match":{}},{"dnat":{"family":"ip","addr":"127.0.0.1","port":1054}}]"""),
        batch.chains["mn_dns_nat"][0]) or
      verdictMatches(parseJson("""[{"match":{}},{"dnat":{"family":"ip","addr":"127.0.0.1","port":53053}}]"""),
        batch.chains["mn_dns_nat"][0]):return false
  batch.chains["mn_forward_dispatch"].len==2 and batch.chains["fq_5"].len==4 and
    batch.chains["fa_5"].len==2 and
    "fq_5 ct original protocol tcp ct count 12 jump fa_5" in batch.stage and
    "fq_5 ct original protocol udp ct count 9 jump fa_5" in batch.stage and
    batch.chains["mn_forward_nat"].len==1 and batch.chains["mn_forward_nat"][0].target=="fn_5" and
    batch.chains["fn_5"].len==1 and batch.chains["fn_5"][0].verdict=="masquerade" and
    "type nat hook postrouting priority 100; policy accept;" in batch.stage and
    "fn_5 meta nfproto ipv4 meta oif 7 oifname \"eth0\" ip saddr 10.203.0.2 ct original ip saddr 10.203.0.2 masquerade" in batch.stage and
    "mn_forward_nat meta iif 12 iifname \"veth0-app\" meta iif @mn_forward_admit ct direction original ct state new" in batch.stage and
    verdictMatches(parseJson("""[{"match":{}},{"masquerade":null}]"""),batch.chains["fn_5"][0]) and
    not verdictMatches(parseJson("""[{"match":{}},{"masquerade":{"flags":["random"]}}]"""),batch.chains["fn_5"][0]) and
    batch.chains["fw_5"][^1].verdict=="drop" and
    "meta iif 12 iifname \"veth0-app\" meta iif @mn_forward_admit meta oif 7" in batch.stage and
    "meta oif 12 oifname \"veth0-app\" meta oif @mn_forward_admit meta iif 7" in batch.stage and
    "ct original ip saddr 10.203.0.2" in batch.stage and
    "ct original ip daddr 192.0.2.1/32" in batch.stage and
    "fa_5 ct count 21 accept" in batch.stage and
    "fq_5 ct state new limit rate over 16/second burst 1 packets drop" in batch.stage and
    "add element" notin batch.stage

proc hostWorkloadTable*(transaction:string; reservation:ReservationId):string =
  check(transaction.len==32 and transaction.allCharsInSet({'0'..'9','a'..'f'}) and
    reservation!=0,"network.host","invalid lease identity")
  "mn_host_" & transaction & "_" & $reservation

proc recoveredHostTableState*(host:ServicePin; table:string; reservation:ReservationId;
                              recorded:uint64; deadline:int64):cint =
  ## Exact marker and kernel ID, or positive table absence. A same-name
  ## table of uncertain identity cannot authorize conntrack inspection.
  try:
    if table.len<41 or not table.startsWith("mn_host_"):return -1
    let epoch=table[8..39]
    if table!=hostWorkloadTable(epoch,reservation):return -1
    let owner=DnsNftOwner(host:host,reservation:reservation,handle:recorded,
      batch:DnsNftBatch(table:table,marker:"labwc-host-" & epoch & "-" & $reservation,gateCount:1))
    var observed:uint64
    let present=identity(owner,observed,deadline,true)
    if present==0 and observed==0:return 0
    if present==1 and recorded!=0 and observed==recorded:return 1
    -1
  except CatchableError: -1

proc revokeRecoveredHostTable*(host:ServicePin; table:string; reservation:ReservationId;
                               recorded:uint64; deadline:int64):bool =
  ## The complete physical naming epoch remains in the exact journalled
  ## table name, even after an unrelated generation has been committed.
  try:
    if table.len<41 or not table.startsWith("mn_host_"):return false
    let epoch=table[8..39]
    if table!=hostWorkloadTable(epoch,reservation):return false
    let owner=DnsNftOwner(host:host,reservation:reservation,handle:recorded,
      batch:DnsNftBatch(table:table,marker:"labwc-host-" & epoch & "-" & $reservation,gateCount:1))
    revokeRecoveredTable(owner,false,deadline)
  except CatchableError:false

proc hostUdpListenerRules(batch:var DnsNftBatch; inbound:InboundProjection;
                          bindings:openArray[InboundListenerBinding]; scope,owner,zoneMatch:string) =
  # The raw hooks share one zone assignment receipt. Prerouting may
  # only assign it when the kernel finds a non-wildcard socket in the
  # pinned cgroup. The socket BPF policy independently verifies the
  # post-bind cookie, exact endpoint, peer and ingress device.
  batch.addChain(hostZoneHooks[0],"output")
  batch.addChain(hostZoneHooks[1],"prerouting")
  batch.addChain("host_zone_output")
  batch.addRule(hostZoneHooks[0],owner & "meta l4proto { tcp, udp } ","jump","host_zone_output")
  batch.addHostZoneAssignment("meta l4proto { tcp, udp } ")
  batch.addChain("listener_in")
  batch.addChain("listener_out")
  batch.addRule("ia0",zoneMatch & "ct direction original ","jump","listener_in")
  batch.addRule("oa0",owner & zoneMatch & "ct direction reply ","jump","listener_out")
  for chain in ["listener_in","listener_out"]:
    for translation in ["dnat","snat"]:
      batch.addRule(chain,"ct status " & translation & " ","drop")
  for binding in bindings:
    let ip=if binding.uplink.address.family==IpAddressFamily.IPv4:"ip" else:"ip6"
    let proto=if binding.protocol==fpTcp:"tcp" else:"udp"
    # An inbound listener may reply to admitted peers, but cannot
    # originate an outbound association from its listener port.
    batch.addRule("oa0","ct direction original " & ip & " saddr " &
      $binding.uplink.address & " " & proto & " sport " & $binding.port & " ","drop")
  for ci in 0 ..< inbound.cells.len:
    let bi=inbound.cells[ci].binding
    check(inbound.bindings[bi].protocol in {fpTcp,fpUdp} and inbound.bindings[bi].port in 1..65535 and
      inbound.bindings[bi].uplink.ifindex in 1..int(high(int32)) and inbound.bindings[bi].uplink.ifname.len in 1..15 and
      inbound.bindings[bi].uplink.ifname.allCharsInSet({'a'..'z','A'..'Z','0'..'9','_','-','.',':','@'}),
      "network.host","unqualified listener binding")
    let ip=if inbound.bindings[bi].uplink.address.family==IpAddressFamily.IPv4:"ip" else:"ip6"
    let proto=if inbound.bindings[bi].protocol==fpTcp:"tcp" else:"udp"
    let peer= $inbound.cells[ci].remote.address & "/" & $inbound.cells[ci].remote.bits
    let ports=nftPortIntervals(inbound.cells[ci].remotePorts)
    let device= $inbound.bindings[bi].uplink.ifindex & " "
    let name=" \"" & inbound.bindings[bi].uplink.ifname & "\" "
    let addrStr= $inbound.bindings[bi].uplink.address
    let portStr= $inbound.bindings[bi].port
    let toListener=ip & " saddr " & peer & " " & ip & " daddr " & addrStr &
      " " & proto & " sport " & ports & " " & proto & " dport " & portStr & " "
    let original="ct original protocol " & proto & " ct original " & ip & " saddr " & peer &
      " ct original " & ip & " daddr " & addrStr & " ct original proto-src " &
      ports & " ct original proto-dst " & portStr & " "
    let ingress="meta iif " & device & "iifname" & name & toListener & "socket wildcard 0 "
    batch.addRule(hostZoneHooks[1],ingress & scope,"jump","host_zone_output")
    # The outer input jump already pins the receiving cgroup and original
    # zone. Mint the physical-input handoff only on the exact listener
    # tuple, and only a successful shared quota verdict can leave this hook.
    batch.addRule("listener_in",ingress & original & "ct state { new, established } ",
      "jump","quota0",hostHandoff=true)
    let reply=ip & " saddr " & addrStr & " " & ip & " daddr " & peer &
      " " & proto & " sport " & portStr & " " & proto & " dport " & ports & " "
    batch.addRule("listener_out","meta oif " & device & "oifname" & name & reply & original &
      "ct state established ct status confirmed ","accept")
  for chain in ["listener_in","listener_out"]:batch.addRule(chain,"","drop")

proc addHostResolverFence(batch:var DnsNftBatch; resolver:HostResolverFence;
                          projection:OutboundProjection; zone:uint16) =
  ## A shared resolved stub cannot distinguish a managed DNS query from
  ## an unrelated host query when choosing its upstream. While an
  ## authorized H lease exists, keep its actual resolver confined to the
  ## pinned local cache even if a link acquires DNS before notification
  ## processing. The fence is immutable in this lease's journalled table
  ## and survives gate closure until exact owner/flow retirement.
  if resolver.privacy:
    # H-local privacy view: dispatch standard port 53 requests on
    # hostPrivacyAddress (127.0.0.55) / privacyDns6 to the broker-owned
    # privacy dnsmasq listener (cache.address:privacyPort / [privacyDns6]:privacyPort)
    # without exposing systemd-resolved or home.arpa.
    check(resolver.uid!=0 and resolver.privacyPort in 1..65535 and zone!=0,
      "network.host","unqualified host privacy resolver fence")
    batch.addChain("privacy_dns_nat","output_nat")
    let scope=socketScope(resolver.path.path,resolver.path.level)
    let uid="meta skuid " & $resolver.uid & " "
    batch.addChain("resolver_out")
    batch.addChain("resolver_in")
    batch.addRule("output",scope,"jump","resolver_out")
    batch.addRule("input",scope,"jump","resolver_in")
    for cell in projection.cells:
      if cell.endpoint!=epManagedDns:continue
      let address= $cell.remote.address
      let v4=cell.remote.address.family==IpAddressFamily.IPv4
      check((v4 and address==hostPrivacyAddress) or (not v4 and resolver.privacyDns6.len>0 and address==resolver.privacyDns6),
        "network.host","foreign host privacy resolver grant")
      check(cell.remote.bits==(if v4:32 else:128) and cell.ports == @[PortInterval(first:hostStubPort,last:hostStubPort)],
        "network.host","invalid host privacy resolver port")
      let ip=if v4:"ip" else:"ip6"
      let proto=if cell.protocol==fpTcp:"tcp" else:"udp"
      let targetEndpoint=DnsEndpoint(
        address:(if v4:resolver.cache.address else:resolver.privacyDns6),
        port:resolver.privacyPort)
      batch.addDnsDnat("ct original zone " & $zone & " ct reply zone 0 " &
        ip & " daddr " & address & " " & proto & " dport 53 ",
        "mn-priv-dns-" & (if v4:"4-" else:"6-") & proto,targetEndpoint,chain="privacy_dns_nat")
      let local=if v4:"127.0.0.0/8" else:resolver.privacyDns6
      batch.addRule("resolver_in","iifname \"lo\" " & ip & " saddr " & local & " " &
        proto & " dport " & $resolver.privacyPort & " ct original zone " & $zone &
        " ct direction original ct state { new, established } ","accept")
      batch.addRule("resolver_out",uid & "oifname \"lo\" " & ip & " daddr " & local & " " &
        proto & " sport " & $resolver.privacyPort & " ct original zone " & $zone &
        " ct direction reply ct state established ct status confirmed ","accept")
    for chain in ["resolver_out","resolver_in"]:batch.addRule(chain,"","drop")
    return
  check(resolver.uid!=0 and resolver.primary in [hostStubAddress,hostStubAddress6] and
    (not resolver.dual or resolver.primary==hostStubAddress) and zone!=0,
    "network.host","unqualified exclusive resolver fence")
  let scope=socketScope(resolver.path.path,resolver.path.level)
  let uid="meta skuid " & $resolver.uid & " "
  let cacheIp=parseIpAddress(resolver.cache.address)
  let cacheLocal=if cacheIp.family==IpAddressFamily.IPv4:"ip" else:"ip6"
  let cachePrefix=if cacheIp.family==IpAddressFamily.IPv4:"127.0.0.0/8" else:"::1"
  var stubs= @[resolver.primary]
  if resolver.primary==hostStubAddress:stubs.add("127.0.0.54")
  if resolver.dual:stubs.add(hostStubAddress6)
  batch.addChain("resolver_out")
  batch.addChain("resolver_in")
  batch.addRule("output",scope,"jump","resolver_out")
  # The resolved account is a dedicated authenticated system identity.
  # A restarted instance with the old UID but a replacement cgroup
  # must not escape the fence before the broker sees the owner exit.
  batch.addRule("output",uid,"drop")
  batch.addRule("input",scope,"jump","resolver_in")
  for chain in ["resolver_out","resolver_in"]:
    for status in ["snat","dnat","expected"]:
      batch.addRule(chain,"ct status " & status & " ","drop")
  let cacheZone="ct original zone 0 ct reply zone 0 "
  for protocol in {fpTcp, fpUdp}:
    batch.addRule("resolver_out",uid & "oifname \"lo\" " & cacheLocal & " saddr " &
      cachePrefix & " " & cacheZone &
      "ct direction original ct state { new, established } " &
      endpointMatch(resolver.cache,protocol,false) & listenerOriginal(resolver.cache),"accept")
    batch.addRule("resolver_in","iifname \"lo\" " & cacheLocal & " daddr " &
      cachePrefix & " " & cacheZone &
      "ct direction reply ct state established ct status confirmed " &
      endpointMatch(resolver.cache,protocol,true) & listenerOriginal(resolver.cache),"accept")
    let proto=if protocol==fpTcp:"tcp" else:"udp"
    for stub in stubs:
      let ipv4=parseIpAddress(stub).family==IpAddressFamily.IPv4
      let ip=if ipv4:"ip" else:"ip6"
      let local=if ipv4:"127.0.0.0/8" else:"::1"
      let original="ct original " & ip & " daddr " & stub & " ct original proto-dst 53 "
      let layer="meta nfproto " & (if ipv4:"ipv4" else:"ipv6") & " meta l4proto " & proto & " "
      batch.addRule("resolver_in","iifname \"lo\" " & layer & ip & " saddr " & local &
        " " & ip & " daddr " & stub & " " & proto & " dport 53 socket wildcard 0 " &
        "ct direction original ct state { new, established } " & original,"accept")
      batch.addRule("resolver_out",uid & "oifname \"lo\" " & layer &
        ip & " saddr " & stub & " " & ip & " daddr " & local & " " & proto & " sport 53 " &
        "ct direction reply ct state established ct status confirmed " & original,"accept")
  for chain in ["resolver_out","resolver_in"]:batch.addRule(chain,"","drop")
  # A zone-qualified DNS request must reach the actual resolved socket
  # group. The positive scope dispatch above rejects every foreign
  # resolver path; do not let an absent/replaced socket fall through.
  for cell in projection.cells:
    if cell.endpoint!=epManagedDns:continue
    let address= $cell.remote.address
    check((address==resolver.primary or (resolver.dual and address==hostStubAddress6)) and
      cell.remote.bits==(if cell.remote.address.family==IpAddressFamily.IPv4:32 else:128) and
      cell.ports == @[PortInterval(first:hostStubPort,last:hostStubPort)],
      "network.host","foreign host resolver grant")
    batch.addRule("input","ct original zone " & $zone & " ct reply zone 0 ct direction original " &
      nftOutboundMatch(cell,true) & " ","drop")

proc renderHostWorkload(transaction:string; reservation:ReservationId; uid:uint32;
                        path:tuple[path:string,level:int]; projection:OutboundProjection;
                        quota:HostFlowQuota; zone:uint16; relatedErrors:bool;
                        establishedReplies=true; inbound=default(InboundProjection);
                        resolver=default(HostResolverFence)):DnsNftBatch =
  # Independent H gate for one exact nondelegated workload cgroup.
  # Never install a workload-UID-wide drop; only the separately
  # authenticated dedicated resolver account can have a lease fence.
  # Every allowed workload tuple matches BOTH actual and
  # conntrack-original values. Inbound grants are not inferred from them.
  check(uid!=0 and projection.isCompiled,"network.host","uncompiled owner policy")
  let bindings=effectiveListenerBindings(inbound)
  let listens=bindings.len>0
  let hasTraffic=projection.cells.len>0 or listens
  check((hasTraffic and zone!=0 and validTransportQuota(quota)) or
    (not hasTraffic and zone==0 and quota==default(HostFlowQuota)),
    "network.host","traffic requires a reserved original zone and positive flow/rate ceilings")
  result.hostZone=zone
  result.gateCount=1
  result.table=hostWorkloadTable(transaction,reservation)
  result.marker="labwc-host-" & transaction & "-" & $reservation
  result.stage="create table inet " & result.table & " { comment \"" & result.marker & "\"; }\n"
  result.chains=initTable[string,seq[DnsNftRule]]()
  result.addChain("output","output")
  result.addChain("input","input")
  for inbound in false..true:
    result.addChain(gateName(0,inbound))
    result.addChain(allowName(0,inbound))
  if hasTraffic:
    # An expected/helper-created connection is not an independently
    # authorized workload flow, even after it becomes established.
    # Do not let a matching TCP/UDP tuple adopt that connection.
    for inbound in false..true:
      result.addRule(allowName(0,inbound),"ct status expected ","drop")
    result.addChain("quota0")
    result.addChain("quota_total0")
    # Count protocol-specific associations before the single aggregate
    # admission. Reply traffic is independently matched to its original
    # authorized connection and cannot create an additional flow.
    result.addTransportQuota("quota0","quota_total0",quota)
  let scope=socketScope(path.path,path.level)
  let owner=scope & "meta skuid " & $uid & " "
  var hostDns=false
  for cell in projection.cells:
    if cell.endpoint==epManagedDns:hostDns=true
  check(hostDns==(resolver.uid!=0) and (not hostDns or
    (resolver.uid!=uid and resolver.path!=path)),"network.host","missing or reused resolver fence identity")
  if hostDns:result.addHostResolverFence(resolver,projection,zone)
  result.addRule("output",scope,"jump","og0")
  result.addRule("input",scope,"jump","ig0")
  let zoneMatch="ct original zone " & $zone & " ct reply zone 0 "
  if hasTraffic:
    # Only the actual owned output socket may create an original tuple.
    # Replies from independently authorized local services remain possible.
    # Never scope a global drop to a UID or a remote destination.
    if listens:
      result.hostUdpListenerRules(inbound,bindings,scope,owner,zoneMatch)
      result.addRule("output",zoneMatch,"drop")
      result.addRule("input",zoneMatch,"drop")
    else:
      result.addChain("host_zone_output","output")
      result.addHostZoneAssignment(owner & "meta l4proto { tcp, udp } ")
      result.addRule("output",zoneMatch & "ct direction original ","drop")
      result.addRule("input",zoneMatch & "ct direction reply ","drop")
    result.addChain("forward","forward")
    result.addRule("forward","ct original zone " & $zone & " ","drop")
  for cell in projection.cells:
    check(cell.protocol in {fpTcp,fpUdp},"network.host","unrepresentable socket policy")
    result.addRule("oa0","meta skuid " & $uid & " ct direction original ct state { new, established } " &
      zoneMatch & nftOutboundMatch(cell,false) & " " & nftOutboundMatch(cell,true) & " ","jump","quota0")
    if establishedReplies or cell.endpoint==epManagedDns:
      result.addRule("ia0","ct direction reply ct state established ct status confirmed " &
        zoneMatch & replyMatch(cell) & " ","accept")
    if relatedErrors and cell.endpoint==epNone:
      # An intermediate router need not be the authorized destination.
      # Require the exact confirmed parent, its original-direction zone,
      # and the owned socket cgroup (the enclosing input jump). The BPF
      # adapter independently authenticates the quoted socket and tuple.
      # Never use an outer ICMP source as an outbound allow or authorize
      # an independent echo, redirect, discovery or helper-created flow.
      let family=cell.remote.address.family
      let ip=if family==IpAddressFamily.IPv4:"ip" else:"ip6"
      let proto=if cell.protocol==fpTcp:"tcp" else:"udp"
      result.addRule("ia0",nftRelatedErrorType(family) &
        " ct state related ct direction reply ct status confirmed " & zoneMatch &
        "ct original protocol " & proto & " ct original " & ip & " daddr " &
        $cell.remote.address & "/" & $cell.remote.bits & " ct original proto-dst " &
        nftPortIntervals(cell.ports) & " ","accept")
  for chain in ["og0","ig0","oa0","ia0"]:result.addRule(chain,"","drop")

proc prepareHostWorkloadNft*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                             transaction:string; reservation:ReservationId;
                             host,pin:ServicePin; ledger:ResourceLedger; owner:ResourceOwner;
                             projection:OutboundProjection;
                             inbound=default(InboundProjection);
                             resolved=default(DnsNftIdentity); resolverPrimary="";
                             resolverDual=false):HostWorkloadNft =
  let isolated=selected.transport.topology.kind==tkIsolated
  let direct=selected.transport.topology.kind in {tkApplicationHost,tkApplicationEgressHost}
  if direct:
    check(projection.isCompiled and projection.cells.len==0 and
      (selected.transport.topology.sharing==skLease or
        (selected.transport.needsPrivateProxy and selected.transport.topology.sharing==skIdentityGeneration)) and
      selected.linkEndpoints==(if selected.transport.topology.kind==tkApplicationHost:2 else:4),
      "network.forward","private direct client must have a deny-only H socket fence")
  if isolated:
    check(projection.isCompiled and projection.cells.len==0 and selected.dnsProtocols=={},
      "network.isolated","isolated H fence cannot authorize network tuples")
    for channel in ChannelKind:
      check(not selected.transport.profile.channels[channel].enabled,
        "network.isolated","isolated profile enables a network channel")
  check(selected.generation==candidate.digest and selected.transport.topology.kind in {tkHost,tkIsolated,tkApplicationHost,tkApplicationEgressHost} and
    selected.transport.topology.owner==okBroker and
    (not selected.transport.needsPrivateProxy or selected.transport.topology.kind==tkApplicationEgressHost) and
    (direct or selected.linkEndpoints==0) and host.fd>=3 and host.inode!=0 and pin.fd>=3 and
    pin.inode!=0 and
    (not selected.transport.needsPrivateProxy or not selected.transport.profile.channels[channelIcmp].enabled),
    "network.host","unqualified host socket topology")
  let bindings=effectiveListenerBindings(inbound)
  check((not isolated and not direct) or bindings.len==0,
    "network.host","unexpected inbound policy for deny-only H fence")
  for rule in selected.firewall.allows:
    check(isolated or rule.direction!=fdInbound or
      (rule.protocol in {fpTcp,fpUdp} and rule.kind in {fmPorts,fmListener} and
        (not direct or inbound.compiled)),
      "network.host","explicit inbound grant requires a qualified listener adapter")
  # The limit values come from the exact aggregate ledger reservation,
  # never directly from the class ceiling or from untrusted launch IPC.
  let budget=preparationBudget(ledger,reservation,owner,candidate.digest)
  var quota:HostFlowQuota
  if not isolated and not direct and (projection.cells.len>0 or bindings.len>0):
    quota=workloadHostQuota(budget,1)
  elif isolated:
    check(budget[capFlows]==0 and budget[capNewSessions]==0,
      "network.isolated","offline owner has external flow or rate reservation")
  let path=pinnedCgroupPath(pin)
  let zone=reservedHostConntrackZone(ledger,reservation,owner,candidate.digest)
  var resolver:HostResolverFence
  let hostDns=not isolated and not direct and selected.dnsProtocols!={}
  if hostDns:
    check(resolved.pin.fd>=3 and
      resolved.pin.inode!=0 and resolved.pin.inode!=pin.inode and resolved.uid!=0 and
      resolved.uid!=owner.uid,"network.host","missing authenticated exclusive resolver identity")
    let isPrivacy=selected.firewall.localDns==ldDeny
    let privDns6=if isPrivacy and selected.secondaryDns.protocols!={}:selected.secondaryDns.address
      elif isPrivacy and selected.dnsAddress!=hostPrivacyAddress:selected.dnsAddress
      else:""
    resolver=HostResolverFence(path:pinnedCgroupPath(resolved.pin),uid:resolved.uid,
      cache:candidate.dns.cache,primary:resolverPrimary,dual:resolverDual,
      privacy:isPrivacy,privacyPort:candidate.dns.privacyPort,privacyDns6:privDns6)
  let batch=renderHostWorkload(transaction,reservation,owner.uid,path,projection,quota,zone,
    not isolated and not direct and candidate.firewall.relatedErrors,
    candidate.firewall.establishedReplies,inbound,resolver)
  let boundary=DnsNftOwner(host:host,generation:candidate.digest,reservation:reservation,
    batch:batch,quarantined:true)
  boundary.identities[0]=DnsNftIdentity(pin:pin,uid:owner.uid)
  boundary.paths[0]=path
  if hostDns:
    boundary.resolverFencePin=resolved.pin
    boundary.resolverFencePath=resolver.path
  HostWorkloadNft(boundary:boundary,hostLocal:not isolated and not direct)

proc isolatedWorkloadTable*(transaction:string; reservation:ReservationId):string =
  discard hostWorkloadTable(transaction,reservation)
  "mn_iso_" & transaction & "_" & $reservation

proc renderIsolatedWorkload(transaction:string; reservation:ReservationId):DnsNftBatch =
  result.table=isolatedWorkloadTable(transaction,reservation)
  result.marker="labwc-isolated-" & transaction & "-" & $reservation
  result.stage="create table inet " & result.table & " { comment \"" & result.marker & "\"; }\n"
  result.chains=initTable[string,seq[DnsNftRule]]()
  # No mutable gate exists: this namespace never forwards or opens an
  # Internet channel. Its immutable deny rules persist throughout its life.
  for chain in ["input","output","forward"]:
    result.addChain(chain,chain)
    result.addRule(chain,"","drop")

proc prepareIsolatedWorkloadNft*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                                 transaction:string; reservation:ReservationId;
                                 host,application:ServicePin):HostWorkloadNft =
  check(selected.generation==candidate.digest and selected.transport.topology.kind==tkIsolated and
    selected.transport.topology.owner==okBroker and not selected.transport.needsPrivateProxy and
    selected.linkEndpoints==0 and selected.dnsProtocols=={} and host.fd>=3 and
    application.fd>=3 and application.inode!=0 and
    (host.device!=application.device or host.inode!=application.inode),
    "network.isolated","unqualified isolated namespace")
  for channel in ChannelKind:
    check(not selected.transport.profile.channels[channel].enabled,
      "network.isolated","isolated profile enables a network channel")
  let boundary=DnsNftOwner(host:application,isolatedHost:host,generation:candidate.digest,
    reservation:reservation,batch:renderIsolatedWorkload(transaction,reservation),quarantined:true)
  HostWorkloadNft(boundary:boundary)

proc directApplicationTable*(transaction:string; reservation:ReservationId):string =
  discard hostWorkloadTable(transaction,reservation)
  "mn_app_" & transaction & "_" & $reservation

proc renderDirectApplication(candidate:CandidateGeneration; transaction:string;
                              reservation:ReservationId; peer:string; peerIndex:int;
                              link:HostForwardLink; projection:OutboundProjection):DnsNftBatch =
  # A is an exclusive application namespace, not a forwarding router.
  # Its independent gate is stateless: H owns conntrack, NAT and the
  # shared lease quota. The BPF owner independently checks socket cookies,
  # allowed tuples and FD transfer. Do not duplicate conntrack in A.
  check(peer==candidate.veth.applicationInterface and peer.len in 1..15 and
    peer.allCharsInSet({'a'..'z','0'..'9'}) and peerIndex in 1..int(high(int32)) and
    (link.ipv4Ready or link.ipv6Ready) and
    (not link.ipv4Ready or link.sourceIpv4.family==IpAddressFamily.IPv4) and
    (not link.ipv6Ready or link.sourceIpv6.family==IpAddressFamily.IPv6) and projection.isCompiled,
    "network.forward","invalid application fence facts")
  result.table=directApplicationTable(transaction,reservation)
  result.marker="labwc-application-" & transaction & "-" & $reservation
  result.gateCount=1
  result.stage="create table inet " & result.table & " { comment \"" & result.marker & "\"; }\n"
  result.chains=initTable[string,seq[DnsNftRule]]()
  for chain in ["input","output","forward"]:result.addChain(chain,chain)
  for inbound in false..true:
    result.addChain(gateName(0,inbound))
    result.addChain(allowName(0,inbound))
  result.addRule("input","","jump","ig0")
  result.addRule("output","","jump","og0")
  result.addRule("forward","","drop")
  for cell in projection.cells:
    let v4=cell.remote.address.family==IpAddressFamily.IPv4
    check(cell.zone in 0..<candidate.firewall.zones.len and
      (if v4:link.ipv4Ready else:link.ipv6Ready) and cell.protocol in {fpTcp,fpUdp} and
      (cell.endpoint!=epManagedDns or
       (cell.remote.bits==(if v4:32 else:128) and
        cell.ports == @[PortInterval(first:hostStubPort,last:hostStubPort)] and
        (if v4: $cell.remote.address==candidate.dns.applicationAddress
         else:ulaDnsMatches(link.sourceIpv6,cell.remote.address)))),
      "network.forward","unqualified application tuple")
    let ip=if v4:"ip" else:"ip6"
    let source=if v4:link.sourceIpv4 else:link.sourceIpv6
    let zone=candidate.firewall.zones[cell.zone].kind
    check(cell.endpoint in {epNone,epManagedDns} and
      (cell.endpoint==epManagedDns or zone!=zmOwnedEndpoint) and
      (zone!=zmHostAddresses or hostLocalCellAllowed(candidate,cell)),
      "network.forward","foreign service or host tuple in private client")
    let local=zone==zmNamespaceLoopback and cell.endpoint==epNone
    let outScope=if local:"oifname \"lo\" " else:
      "meta oif " & $peerIndex & " oifname \"" & peer & "\" " & ip & " saddr " & $source & " "
    let inScope=if local:"iifname \"lo\" " else:
      "meta iif " & $peerIndex & " iifname \"" & peer & "\" " & ip & " daddr " & $source & " "
    let proto=if cell.protocol==fpTcp:"tcp" else:"udp"
    let nf=if v4:"ipv4" else:"ipv6"
    result.addRule("oa0",outScope & nftOutboundMatch(cell,false) & " ","accept")
    if candidate.firewall.establishedReplies or cell.endpoint==epManagedDns:
      result.addRule("ia0",inScope & "meta nfproto " & nf & " meta l4proto " & proto &
        " " & ip & " saddr " & $cell.remote.address & "/" & $cell.remote.bits & " " &
        proto & " sport " & nftPortIntervals(cell.ports) & " ","accept")
  if link.ipv6Ready and candidate.firewall.neighborDiscovery:
    let gateway=ownedUlaPeer(link.sourceIpv6)
    for predicate in nftNeighborPeer(link.sourceIpv6,gateway):
      result.addRule("oa0","meta oif " & $peerIndex & " oifname \"" & peer & "\" " &
        predicate & " ","accept")
    for predicate in nftNeighborPeer(gateway,link.sourceIpv6):
      result.addRule("ia0","meta iif " & $peerIndex & " iifname \"" & peer & "\" " &
        predicate & " ","accept")
  # A has exactly one owned veth and no forwarding service. The H
  # gate (and E when present) has already checked the parent conntrack
  # tuple. A admits only those error types on this peer to its owned
  # address; it does not duplicate the H/E conntrack or open raw sockets.
  if candidate.firewall.relatedErrors:
    var families:set[IpAddressFamily]
    for cell in projection.cells:
      if cell.endpoint==epNone and candidate.firewall.zones[cell.zone].kind!=zmNamespaceLoopback:
        families.incl(cell.remote.address.family)
    for family in families:
      let v4=family==IpAddressFamily.IPv4
      let ip=if v4:"ip" else:"ip6"
      let source=if v4:link.sourceIpv4 else:link.sourceIpv6
      result.addRule("ia0","meta iif " & $peerIndex & " iifname \"" & peer &
        "\" " & ip & " daddr " & $source & " " & nftRelatedErrorType(family) & " ","accept")
  for chain in ["og0","ig0","oa0","ia0"]:result.addRule(chain,"","drop")

proc prepareDirectApplicationNft*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                                    transaction:string; reservation:ReservationId;
                                    host,application,pin:ServicePin; ledger:ResourceLedger;
                                    owner:ResourceOwner; link:HostForwardLink;
                                    projection:OutboundProjection; ula:UlaPrefix):HostWorkloadNft =
  let topology=selected.transport.topology
  let routed=topology.kind==tkApplicationEgressHost
  check(selected.generation==candidate.digest and
    topology.kind in {tkApplicationHost,tkApplicationEgressHost} and
    topology.owner==okBroker and
    (topology.sharing==skLease or (selected.transport.needsPrivateProxy and topology.sharing==skIdentityGeneration)) and
    (not selected.transport.needsPrivateProxy or routed) and
    selected.linkEndpoints==(if routed:4 else:2) and
    host.fd>=3 and application.fd>=3 and application.inode!=0 and pin.fd>=3 and
    (host.device!=application.device or host.inode!=application.inode) and
    (link.ipv4Ready or link.ipv6Ready) and
    (selected.transport.profile.ipv4!=frRequired or link.ipv4Ready) and
    (selected.transport.profile.ipv6!=frRequired or link.ipv6Ready) and
    (selected.transport.profile.ipv4!=frDisabled or not link.ipv4Ready) and
    (selected.transport.profile.ipv6!=frDisabled or not link.ipv6Ready) and
    link.slot==reservedHostSlot(ledger,reservation,owner,candidate.digest) and
    link.hostIndex in 1..int(high(int32)) and link.peerIndex in 1..int(high(int32)) and
    link.hostTag.len==41 and link.hostTag.startsWith("app-veth:") and
    link.hostTag[9..^1].allCharsInSet({'0'..'9','a'..'f'}),
    "network.forward","invalid direct application owner")
  if link.ipv4Ready:
    let address=if routed:transitIpv4Slot(candidate.veth,link.slot).application
                else:directIpv4Slot(candidate.veth,link.slot).application
    check(link.sourceIpv4.family==IpAddressFamily.IPv4 and $link.sourceIpv4==address,
      "network.forward","application IPv4 source differs from reserved slot")
  if link.ipv6Ready:
    let segment=if routed:usTransit else:usHost
    let expected6=if delegatedPrefixActive(candidate.veth.routing.delegatedIpv6):
      delegatedSlot(candidate.veth.routing.delegatedIpv6,segment,link.slot).application
    else:
      ulaSlot(candidate.veth,ula,segment,link.slot).application
    check(ula[0]==0xfd'u8 and link.sourceIpv6==expected6,
      "network.forward","application IPv6 source differs from reserved slot")
  let peer=candidate.veth.applicationInterface
  let batch=renderDirectApplication(candidate,transaction,reservation,peer,link.peerIndex,
    link,projection)
  let boundary=DnsNftOwner(host:application,isolatedHost:host,
    directPeer:peer,directTag:link.hostTag,directIndex:cint(link.peerIndex),
    directHostIndex:cint(link.hostIndex),generation:candidate.digest,reservation:reservation,
    batch:batch,quarantined:true)
  boundary.identities[0]=DnsNftIdentity(pin:pin,uid:owner.uid)
  boundary.paths[0]=pinnedCgroupPath(pin)
  HostWorkloadNft(boundary:boundary,applicationLocal:true,privateProxy:selected.transport.needsPrivateProxy)

proc stageHostWorkloadNft*(owner:HostWorkloadNft; deadline:int64):bool =
  owner!=nil and stageDnsNft(owner.boundary,deadline,deferReceipt=true)

proc transportQuotaMatches(batch:DnsNftBatch; chain,aggregate:string; quota:HostFlowQuota):bool =
  if not validTransportQuota(quota) or not batch.chains.hasKey(chain) or
      not batch.chains.hasKey(aggregate):return false
  let rules=batch.chains[chain]
  let total=batch.chains[aggregate]
  if rules.len!=2+ord(quota.tcpFlows>0)+ord(quota.udpFlows>0) or
      rules[0].quota!=nqNewPacketRate or rules[0].ceiling!=quota.newPacketsPerSecond or
      rules[0].verdict!="drop" or rules[^1].verdict!="drop" or total.len!=2 or
      total[0].quota!=nqFlowCount or total[0].ceiling!=quota.flows or
      total[0].verdict!="accept" or total[1].verdict!="drop":return false
  var index=1
  for row in [(nqTcpFlowCount,quota.tcpFlows),(nqUdpFlowCount,quota.udpFlows)]:
    if row[1]==0:continue
    let rule=rules[index]
    if rule.quota!=row[0] or rule.ceiling!=row[1] or rule.verdict!="jump" or
        rule.target!=aggregate:return false
    inc index
  true

proc verifiedPrivateFlowCeiling*(forward:HostForwardNft; batch:RoutedFirewallBatch;
                                  budget:ResourceBudget):int64 =
  ## Caller first verifies the independent kernel H and E snapshots.
  ## Both physical boundaries use ONE ledger partition in either phase.
  if forward==nil or forward.boundary==nil or forward.boundary.quarantined or
      not forward.staged or forward.retired or forward.routed!=batch or
      not privateRouterQuotaMatches(batch,budget):return -1
  let quota=workloadHostQuota(budget,2)
  if forward.quota!=quota or not transportQuotaMatches(forward.boundary.batch,
      forwardQuotaName(forward.reservation),forwardAggregateName(forward.reservation),quota):return -1
  quota.flows

proc verifiedWorkloadFlowCeiling*(host:HostWorkloadNft; forward:HostForwardNft;
                                  topology:TopologyKind; budget:ResourceBudget):int64 =
  ## The caller has just verified the immutable kernel nft receipts.
  ## Count each logical workload quota once: E and H independently
  ## enforce the same routed limit, not two additive traffic grants.
  if host==nil or host.boundary==nil or host.boundary.handle==0 or
      host.boundary.retired or host.boundary.quarantined:return -1
  let flows=budget[capFlows]
  let rate=budget[capNewSessions]
  if flows<0 or rate<0 or (flows==0)!=(rate==0):return -1
  let hasHostQuota=host.boundary.batch.chains.hasKey("quota0")
  case topology
  of tkHost:
    if forward!=nil or not host.hostLocal or hasHostQuota!=(flows>0):return -1
    if flows==0:return 0
    let quota=workloadHostQuota(budget,1)
    if not transportQuotaMatches(host.boundary.batch,"quota0","quota_total0",quota):return -1
    quota.flows
  of tkIsolated:
    if forward!=nil or host.hostLocal or hasHostQuota or flows!=0:return -1
    0
  of tkApplicationHost,tkApplicationEgressHost:
    if host.hostLocal or hasHostQuota or flows<=0 or forward==nil or
        forward.boundary==nil or forward.boundary.quarantined or
        not forward.staged or forward.retired or forward.quota.newPacketsPerSecond!=rate:return -1
    var objects=1
    if topology==tkApplicationEgressHost:
      let routed=forward.routed
      if routed.interceptOnly:
        # An active private lease cannot inherit a startup-only receipt.
        # This is quota readback, not authority to open any gate.
        if not forward.startupAttempted or not forward.startupSealed or
            forward.link.hostIndex notin forward.boundary.forwardOpened or
            forward.link.hostIndex notin forward.boundary.forwardServiceOpened or
            forward.link.hostIndex in forward.boundary.forwardStartupOpened:return -1
        return verifiedPrivateFlowCeiling(forward,routed,budget)
      objects=if routed.cachePresent:3 else:2
      if routed.stage.len==0 or routed.stateObjectsPerFlow!=objects or
          routed.newPacketRate!=rate:return -1
    elif forward.routed.stage.len!=0:return -1
    let quota=workloadHostQuota(budget,objects)
    if forward.quota!=quota or
        not transportQuotaMatches(forward.boundary.batch,forwardQuotaName(forward.reservation),
          forwardAggregateName(forward.reservation),quota):return -1
    if topology==tkApplicationEgressHost and
        (forward.routed.flowCeiling!=quota.flows or forward.routed.tcpFlowCeiling!=quota.tcpFlows or
         forward.routed.udpFlowCeiling!=quota.udpFlows):return -1
    quota.flows

proc verifiedForwardQuotaJson*(owner:HostForwardNft):JsonNode =
  ## Administrative caller has already checked the immutable nft receipt.
  ## A rule ceiling is not a measured conntrack or flowtable population.
  if owner==nil or not owner.staged or owner.retired or owner.boundary.quarantined:return newJNull()
  %*{"flow_ceiling":owner.quota.flows,"tcp_flow_ceiling":owner.quota.tcpFlows,
    "udp_association_ceiling":owner.quota.udpFlows,
    "new_state_packets_per_second":owner.quota.newPacketsPerSecond,"observed_flows":newJNull()}

proc verifiedHostQuotaJson*(owner:HostWorkloadNft):JsonNode =
  if owner==nil or not owner.hostLocal or owner.boundary.retired or owner.boundary.quarantined or
      not owner.boundary.batch.chains.hasKey("quota0"):return newJNull()
  if not owner.boundary.batch.chains.hasKey("quota_total0"):return newJNull()
  var quota:HostFlowQuota
  for chain in ["quota0","quota_total0"]:
    for rule in owner.boundary.batch.chains[chain]:
      case rule.quota
      of nqFlowCount:quota.flows=rule.ceiling
      of nqTcpFlowCount:quota.tcpFlows=rule.ceiling
      of nqUdpFlowCount:quota.udpFlows=rule.ceiling
      of nqNewPacketRate:quota.newPacketsPerSecond=rule.ceiling
      else:discard
  if not transportQuotaMatches(owner.boundary.batch,"quota0","quota_total0",quota):return newJNull()
  %*{"flow_ceiling":quota.flows,"tcp_flow_ceiling":quota.tcpFlows,
    "udp_association_ceiling":quota.udpFlows,"new_state_packets_per_second":quota.newPacketsPerSecond,
    "observed_flows":newJNull()}

proc hostWorkloadNftHandle*(owner:HostWorkloadNft):uint64 =
  if owner==nil:0'u64 else:dnsNftHandle(owner.boundary)

proc hostWorkloadZoneHandle*(owner:HostWorkloadNft; zone:uint16):uint64 =
  if owner==nil or not owner.hostLocal or zone==0 or owner.boundary.batch.hostZone!=zone or
      owner.boundary.snapshot==nil or owner.boundary.quarantined or owner.boundary.retired:return 0
  let key="rule:ct-zone-" & $zone
  if owner.boundary.snapshot.hasKey(key):
    let handle=owner.boundary.snapshot[key]{"handle"}.getBiggestInt
    if handle>0:return uint64(handle)
  0

proc verifyHostWorkloadNft*(owner:HostWorkloadNft; generation:string;
                            reservation:ReservationId; opened:bool; deadline:int64; cleanup=false):bool =
  owner!=nil and (not cleanup or not opened) and owner.boundary.generation==generation and
    owner.boundary.reservation==reservation and
    (DnsGateIndex(0) in owner.boundary.opened)==opened and verifyDnsNft(owner.boundary,deadline,cleanup)

proc openWorkloadNftGate(owner:HostWorkloadNft; generation:string;
                         reservation:ReservationId; deadline:int64):bool =
  if not verifyHostWorkloadNft(owner,generation,reservation,false,deadline):return false
  let boundary=owner.boundary
  let desired={DnsGateIndex(0)}
  boundary.quarantined=true
  try:
    discard readNft(boundary,gateProgram(boundary,desired,desired),false,deadline)
    check(readSnapshot(boundary,desired,deadline)==boundary.snapshot and currentPaths(boundary),
      "network.host","gate readback changed")
    boundary.opened=desired
    boundary.quarantined=false
    true
  except CatchableError:
    # The durable admission owns this table and keeps the failed owner
    # tracked. An uncertain ACK cannot authorize payload release.
    # Central revocation closes all affected socket gates and requests
    # exact termination before this workload's blocking nft cleanup.
    boundary.quarantined=true
    false

proc openHostWorkloadNft*(owner:HostWorkloadNft; generation:string;
                          reservation:ReservationId; deadline:int64):bool =
  owner!=nil and owner.hostLocal and owner.boundary.isolatedHost.fd<3 and
    openWorkloadNftGate(owner,generation,reservation,deadline)

proc openDirectApplicationNft*(owner:HostWorkloadNft; generation:string;
                                 reservation:ReservationId; deadline:int64):bool =
  owner!=nil and owner.applicationLocal and not owner.privateProxy and owner.boundary.isolatedHost.fd>=3 and
    owner.boundary.directIndex>0 and openWorkloadNftGate(owner,generation,reservation,deadline)

proc privateApplicationOwnerMatches(owner:HostWorkloadNft; forward:HostForwardNft;
                                    batch:RoutedFirewallBatch; generation:string;
                                    reservation:ReservationId):bool =
  # A private application fence is not interchangeable with direct A-H.
  # Bind its peer to the exact E ingress and the independent H owner.
  owner!=nil and owner.boundary!=nil and owner.applicationLocal and owner.privateProxy and
    forward!=nil and forward.boundary!=nil and batch.interceptOnly and batch.startupOnly and
    reservation!=0 and owner.boundary.generation==generation and owner.boundary.reservation==reservation and
    forward.generation==generation and forward.reservation==reservation and
    batch.ingress.lease==reservation and forward.routed==batch and
    owner.boundary.isolatedHost.fd>=3 and forward.boundary.host.fd>=3 and
    owner.boundary.isolatedHost.inode!=0 and
    owner.boundary.isolatedHost.inode==forward.boundary.host.inode and
    owner.boundary.isolatedHost.device==forward.boundary.host.device and
    owner.boundary.directIndex>0 and owner.boundary.directHostIndex>0 and
    int(owner.boundary.directHostIndex)==batch.ingress.appIndex

proc openPrivateApplicationNft*(owner:HostWorkloadNft; forward:HostForwardNft;
                                batch:RoutedFirewallBatch; generation:string;
                                reservation:ReservationId; deadline:int64):bool =
  # The broker has already opened and read back the exact E payload
  # receipt. Requalify the H payload membership and A's independent
  # closed table before promoting A; the BPF/payload handoff remains closed.
  privateApplicationOwnerMatches(owner,forward,batch,generation,reservation) and
    verifyHostForwardForRouter(forward,batch,true,deadline) and
    openWorkloadNftGate(owner,generation,reservation,deadline)

proc unsealedCreationIdentity(recorded,observed:uint64; status:cint):bool =
  ## The native identity reader has already checked the unique marker.
  ## Absence cannot supersede an exact existing handle; an observed
  ## handle must not overwrite a different previously pinned identity.
  (status==0 and recorded==0 and observed==0) or
    (status==1 and observed!=0 and (recorded==0 or observed==recorded))

proc reconcileUnsealedWorkloadNft(owner:DnsNftOwner; deadline:int64):bool =
  ## Only retirement may call this, after the affected socket gates have
  ## been revoked and the interrupted namespace worker reconciled.
  ## Creation is a single closed batch. Independently prove its complete
  ## expected shape, without mutating an unqualified table or reopening it.
  if owner==nil or owner.retired or not owner.creationAttempted:return true
  if owner.snapshot!=nil or owner.opened!={} or owner.forwardOpened.len!=0 or
      owner.forwardStartupOpened.len!=0 or owner.forwardServiceOpened.len!=0:return false
  owner.quarantined=true
  try:
    var observed:uint64
    let status=identity(owner,observed,deadline,true)
    if not unsealedCreationIdentity(owner.handle,observed,status):return false
    if status==0:
      owner.retired=true
      return true
    # Keep the exact marker/handle for publication even if the remaining
    # closed snapshot cannot qualify. The ledger must retain that owner.
    owner.handle=observed
    check(currentPaths(owner,true),"network.host","unsealed table cgroup identity changed")
    let closed=readSnapshot(owner,{},deadline,true)
    check(currentPaths(owner,true) and exactTable(owner,deadline,true),
      "network.host","unsealed table identity changed")
    owner.snapshot=closed
    # Keep the boundary quarantined: this is a retirement-only receipt,
    # never successful staging or authority to open the workload.
    true
  except CatchableError:false

proc hostWorkloadNftIntent*(owner:HostWorkloadNft):tuple[table,marker:string; scope,device:uint64] =
  check(owner!=nil,"network.host","missing workload table intent")
  dnsNftIntent(owner.boundary)

proc closeHostWorkloadNft*(owner:HostWorkloadNft; deadline:int64):bool =
  if owner==nil:return true
  if owner.boundary.creationAttempted and owner.boundary.snapshot==nil:
    return reconcileUnsealedWorkloadNft(owner.boundary,deadline)
  closeDnsNft(owner.boundary,deadline)

proc unsealedCreationSelfTest*():bool =
  unsealedCreationIdentity(0,0,0) and
    unsealedCreationIdentity(0,17,1) and unsealedCreationIdentity(17,17,1) and
    not unsealedCreationIdentity(0,17,0) and not unsealedCreationIdentity(17,0,0) and
    not unsealedCreationIdentity(17,18,1) and not unsealedCreationIdentity(0,0,1) and
    not unsealedCreationIdentity(0,17,-1)

proc retireHostWorkloadNft*(owner:HostWorkloadNft; deadline:int64):bool =
  owner==nil or retireDnsNft(owner.boundary,deadline)

proc directApplicationNftSelfTest*():bool =
  var candidate:CandidateGeneration
  candidate.veth.applicationInterface="eth0"
  candidate.firewall.establishedReplies=true
  candidate.dns.applicationAddress="10.0.2.3"
  candidate.firewall.zones= @[Zone(kind:zmRemaining),Zone(kind:zmNamespaceLoopback),
    Zone(kind:zmOwnedEndpoint),Zone(kind:zmHostAddresses)]
  var projection=OutboundProjection(compiled:true,cells: @[
    TupleCell(zone:0,remote:Cidr(address:parseIpAddress("192.0.2.1"),bits:32),
      protocol:fpTcp,ports: @[PortInterval(first:443,last:443)]),
    TupleCell(zone:1,remote:Cidr(address:parseIpAddress("127.0.0.0"),bits:8),
      protocol:fpUdp,ports: @[PortInterval(first:123,last:123)]),
    TupleCell(zone:2,endpoint:epManagedDns,remote:Cidr(address:parseIpAddress("10.0.2.3"),bits:32),
      protocol:fpUdp,ports: @[PortInterval(first:53,last:53)])])
  var link=HostForwardLink(ipv4Ready:true,sourceIpv4:parseIpAddress("10.203.0.2"))
  let batch=renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,link,projection)
  let generation=repeat('a',64)
  let hostPin=ServicePin(fd:3,device:1,inode:2)
  let routed=RoutedFirewallBatch(interceptOnly:true,startupOnly:true,
    ingress:RoutedIngress(lease:5,appIndex:8))
  let appOwner=HostWorkloadNft(applicationLocal:true,privateProxy:true,
    boundary:DnsNftOwner(isolatedHost:hostPin,directIndex:13,directHostIndex:8,
      generation:generation,reservation:5,batch:batch))
  let forward=HostForwardNft(generation:generation,reservation:5,routed:routed,
    boundary:DnsNftOwner(host:hostPin))
  if not privateApplicationOwnerMatches(appOwner,forward,routed,generation,5) or
      privateApplicationOwnerMatches(appOwner,forward,routed,generation,6) or
      privateApplicationOwnerMatches(appOwner,forward,routed,repeat('b',64),5) or
      openDirectApplicationNft(appOwner,generation,5,0):return false
  var wrongRoute=routed
  wrongRoute.ingress.appIndex=9
  if privateApplicationOwnerMatches(appOwner,forward,wrongRoute,generation,5):return false
  appOwner.privateProxy=false
  if privateApplicationOwnerMatches(appOwner,forward,routed,generation,5):return false
  appOwner.privateProxy=true
  if batch.gateCount!=1 or batch.chains["forward"][0].verdict!="drop" or
      batch.chains["og0"].len!=1 or batch.chains["ig0"].len!=1 or
      batch.chains["oa0"].len!=4 or batch.chains["ia0"].len!=4 or
      "meta oif 13 oifname \"eth0\" ip saddr 10.203.0.2" notin batch.stage or
      "meta iif 13 iifname \"eth0\" ip daddr 10.203.0.2" notin batch.stage or
      "oifname \"lo\"" notin batch.stage or "iifname \"lo\"" notin batch.stage or
      "ct original" in batch.stage or "ct count" in batch.stage or "mn-open-" in batch.stage:return false
  candidate.firewall.establishedReplies=false
  let explicitOnly=renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,link,projection)
  if explicitOnly.chains["ia0"].len!=2 or "tcp sport 443" in explicitOnly.stage or
      "udp sport 53" notin explicitOnly.stage:return false
  candidate.firewall.establishedReplies=true
  candidate.firewall.relatedErrors=true
  let errors=renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,link,projection)
  if "meta iif 13 iifname \"eth0\" ip daddr 10.203.0.2 meta nfproto ipv4 ip protocol 1 @th,0,16 { 768-783, 2816-2817, 3072-3074 } accept" notin errors.stage or
      errors.chains["ia0"].len!=5 or "ct original" in errors.stage:return false
  var dual=cloneOutboundProjection(projection)
  dual.cells.add(TupleCell(zone:0,remote:Cidr(address:parseIpAddress("2001:db8::1"),bits:128),
    protocol:fpTcp,ports: @[PortInterval(first:443,last:443)]))
  try:
    discard renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,link,dual)
    return false
  except ValueError:discard
  link.ipv6Ready=true
  link.sourceIpv6=parseIpAddress("fd12:3456:789a::2")
  candidate.firewall.neighborDiscovery=true
  let dualBatch=renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,link,dual)
  if "ip6 saddr fd12:3456:789a::2 meta nfproto ipv6 meta l4proto tcp ip6 daddr 2001:db8::1/128" notin dualBatch.stage or
      "ip6 daddr fd12:3456:789a::2 meta nfproto ipv6 ip6 nexthdr 58 @th,0,16 { 256-263, 512, 768-769, 1024-1034 } accept" notin dualBatch.stage or
      "ct original" in dualBatch.stage or
      "oa0 meta oif 13 oifname \"eth0\" meta nfproto ipv6 ip6 nexthdr 58" notin dualBatch.stage or
      "ia0 meta iif 13 iifname \"eth0\" meta nfproto ipv6 ip6 nexthdr 58" notin dualBatch.stage:return false
  candidate.firewall.neighborDiscovery=false
  let noNeighbor=renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,link,dual)
  if "icmpv6 type 135" in noNeighbor.stage or "icmpv6 type 136" in noNeighbor.stage:return false
  var nativeDns=OutboundProjection(compiled:true,cells: @[
    TupleCell(zone:2,endpoint:epManagedDns,remote:Cidr(address:parseIpAddress("fd12:3456:789a:c000::53"),bits:128),
      protocol:fpUdp,ports: @[PortInterval(first:53,last:53)])])
  var nativeLink=link
  nativeLink.ipv4Ready=false
  let nativeBatch=renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,nativeLink,nativeDns)
  if "ip6 saddr fd12:3456:789a::2" notin nativeBatch.stage or
      "ip6 daddr fd12:3456:789a:c000::53/128 udp dport 53" notin nativeBatch.stage or
      "ip6 saddr fd12:3456:789a:c000::53/128 udp sport 53" notin nativeBatch.stage:return false
  nativeDns.cells[0].remote.address=parseIpAddress("fd12:3456:789b:c000::53")
  try:
    discard renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,nativeLink,nativeDns)
    return false
  except ValueError:discard
  projection.cells[0].zone=3
  discard renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,link,projection)
  projection.cells[0].remote.bits=24
  try:discard renderDirectApplication(candidate,repeat('a',32),5,"eth0",13,link,projection)
  except ValueError:return true
  false

proc hostWorkloadNftSelfTest*():bool =
  let projection=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:parseIpAddress("192.0.2.1"),bits:32),
      protocol:fpTcp,ports: @[PortInterval(first:443,last:443)]),
    TupleCell(remote:Cidr(address:parseIpAddress("2001:db8::1"),bits:128),
      protocol:fpUdp,ports: @[PortInterval(first:3478,last:3479)])])
  let quota=HostFlowQuota(flows:64,tcpFlows:40,udpFlows:24,newPacketsPerSecond:16)
  let batch=renderHostWorkload(repeat('a',32),5,1000,("system.slice/fixture",2),projection,quota,60000'u16,false)
  let boundary=DnsNftOwner(batch:batch)
  let errors=renderHostWorkload(repeat('a',32),5,1000,("system.slice/fixture",2),projection,quota,60000'u16,true)
  if "ct state related" in batch.stage or
      "ia0 meta nfproto ipv4 ip protocol 1 @th,0,16 { 768-783, 2816-2817, 3072-3074 } ct state related ct direction reply ct status confirmed ct original zone 60000 ct reply zone 0 ct original protocol tcp ct original ip daddr 192.0.2.1/32 ct original proto-dst 443 accept" notin errors.stage or
      "ia0 meta nfproto ipv6 ip6 nexthdr 58 @th,0,16 { 256-263, 512, 768-769, 1024-1034 } ct state related ct direction reply ct status confirmed ct original zone 60000 ct reply zone 0 ct original protocol udp ct original ip6 daddr 2001:db8::1/128 ct original proto-dst 3478-3479 accept" notin errors.stage or
      "ct state related accept" in errors.stage or errors.stage.count("ct count ")!=3 or
      errors.chains["ia0"][0].verdict!="drop":return false
  let explicitOnly=renderHostWorkload(repeat('a',32),5,1000,("system.slice/fixture",2),projection,quota,60000'u16,true,false)
  if "ct direction reply ct state established ct status confirmed" in explicitOnly.stage or
      "ct state related" notin explicitOnly.stage:return false
  let noTraffic=renderHostWorkload(repeat('a',32),6,1000,("system.slice/fixture",2),
    OutboundProjection(compiled:true),default(HostFlowQuota),0'u16,true)
  if "ct state related" in noTraffic.stage:return false
  if noTraffic.chains.hasKey("quota0") or "ct count" in noTraffic.stage or
      noTraffic.chains.hasKey("host_zone_output"):return false
  let dnsProjection=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:parseIpAddress(hostStubAddress),bits:32),
      endpoint:epManagedDns,protocol:fpUdp,ports: @[PortInterval(first:53,last:53)]),
    TupleCell(remote:Cidr(address:parseIpAddress(hostStubAddress6),bits:128),
      endpoint:epManagedDns,protocol:fpTcp,ports: @[PortInterval(first:53,last:53)])])
  let resolver=HostResolverFence(path:("system.slice/systemd-resolved.service",2),
    uid:101,cache:DnsEndpoint(address:"127.0.0.2",port:1053),primary:hostStubAddress,dual:true)
  let dnsBatch=renderHostWorkload(repeat('a',32),9,1000,("system.slice/fixture",2),
    dnsProjection,quota,60000'u16,false,resolver=resolver)
  if dnsBatch.chains["output"][0].target!="resolver_out" or
      dnsBatch.chains["output"][1].verdict!="drop" or
      dnsBatch.chains["input"][0].target!="resolver_in" or
      dnsBatch.chains["input"][1].verdict!="drop" or dnsBatch.chains["input"][2].verdict!="drop" or
      dnsBatch.chains["resolver_out"][^1].verdict!="drop" or
      dnsBatch.chains["resolver_in"][^1].verdict!="drop" or
      "resolver_out meta skuid 101 oifname \"lo\" ip saddr 127.0.0.0/8 ct original zone 0 ct reply zone 0" notin dnsBatch.stage or
      "ip daddr 127.0.0.2 udp dport 1053 ct original ip daddr 127.0.0.2 ct original proto-dst 1053 accept" notin dnsBatch.stage or
      "ip6 saddr ::1 ip6 daddr ::1 tcp sport 53 ct direction reply" notin dnsBatch.stage or
      "ct original ip daddr 127.0.0.54 ct original proto-dst 53 accept" notin dnsBatch.stage or
      "resolver_out" in batch.stage:return false
  try:
    discard renderHostWorkload(repeat('a',32),9,1000,("system.slice/fixture",2),
      dnsProjection,quota,60000'u16,false)
    return false
  except ValueError:discard
  var wrong=resolver;wrong.dual=false
  try:
    discard renderHostWorkload(repeat('a',32),9,1000,("system.slice/fixture",2),
      dnsProjection,quota,60000'u16,false,resolver=wrong)
    return false
  except ValueError:discard
  let inbound=InboundProjection(compiled:true,bindings: @[
    InboundListenerBinding(listener:"peer",protocol:fpUdp,port:51413,
      uplink:ListenerUplink(address:parseIpAddress("192.0.2.2"),ifindex:7,ifname:"ethernet0")),
    InboundListenerBinding(listener:"peer",protocol:fpUdp,port:51413,
      uplink:ListenerUplink(address:parseIpAddress("2001:db8::2"),ifindex:8,ifname:"wifi0"))],
    cells: @[
      InboundPolicyCell(binding:0,remote:Cidr(address:parseIpAddress("198.51.100.0"),bits:24),
        remotePorts: @[PortInterval(first:3456,last:3459)]),
      InboundPolicyCell(binding:1,remote:Cidr(address:parseIpAddress("2001:db8:1::"),bits:64),
        remotePorts: @[PortInterval(first:5678,last:5678)])])
  let listenerOnly=renderHostWorkload(repeat('a',32),7,1000,("system.slice/fixture",2),
    OutboundProjection(compiled:true),quota,60000'u16,false,false,inbound)
  let raw=listenerOnly.chains["host_zone_in_hook"]
  let incoming=listenerOnly.chains["listener_in"]
  if raw.len!=2 or raw[0].target!="host_zone_output" or raw[1].target!="host_zone_output" or
      listenerOnly.stage.count("ct original zone set 60000")!=1 or
      "hook prerouting priority -300" notin listenerOnly.stage or
      "meta iif 7 iifname \"ethernet0\" ip saddr 198.51.100.0/24 ip daddr 192.0.2.2 udp sport 3456-3459 udp dport 51413 socket wildcard 0 socket cgroupv2" notin listenerOnly.stage or
      "meta iif 8 iifname \"wifi0\" ip6 saddr 2001:db8:1::/64 ip6 daddr 2001:db8::2 udp sport 5678 udp dport 51413 socket wildcard 0" notin listenerOnly.stage or
      "listener_out meta oif 8 oifname \"wifi0\" ip6 saddr 2001:db8::2 ip6 daddr 2001:db8:1::/64 udp sport 51413 udp dport 5678 ct original protocol udp" notin listenerOnly.stage or
      "oa0 ct direction original ip saddr 192.0.2.2 udp sport 51413 drop" notin listenerOnly.stage or
      incoming.len!=5 or incoming[0].verdict!="drop" or incoming[1].verdict!="drop" or
      incoming[2].target!="quota0" or incoming[3].target!="quota0" or
      not incoming[2].hostHandoff or not incoming[3].hostHandoff or
      incoming[0].hostHandoff or incoming[1].hostHandoff or incoming[4].hostHandoff or
      listenerOnly.stage.count(hostAcceptStatement)!=2 or
      hostAcceptStatement & "jump quota0" notin listenerOnly.stage or
      incoming[4].verdict!="drop" or listenerOnly.chains["quota0"].len!=4:return false
  var deniedInbound=cloneInboundProjection(inbound)
  deniedInbound.cells.setLen(0)
  let deniedListener=renderHostWorkload(repeat('a',32),7,1000,("system.slice/fixture",2),
    OutboundProjection(compiled:true),default(HostFlowQuota),0'u16,false,false,deniedInbound)
  if deniedListener.chains.hasKey("listener_in") or deniedListener.hostZone!=0 or
      hostAcceptStatement in deniedListener.stage:return false
  if batch.hostZone!=60000 or
      "ct original zone set 60000 accept" notin batch.stage or
      "ct original zone 60000 ct reply zone 0" notin batch.stage or
      "forward ct original zone 60000 drop" notin batch.stage:return false
  let zoneRule=batch.chains["host_zone_output"][0]
  let zoneJson=parseJson("""[{"match":{"op":"==","left":{"meta":{"key":"skuid"}},"right":1000}},
    {"mangle":{"key":{"ct":{"key":"zone","dir":"original"}},"value":60000}},{"accept":null}]""")
  if not verdictMatches(zoneJson,zoneRule):return false
  zoneJson[1]["mangle"]["key"]["ct"]["dir"]= %"reply"
  if verdictMatches(zoneJson,zoneRule):return false
  if batch.chains["quota0"].len!=4 or batch.chains["quota_total0"].len!=2 or batch.chains["oa0"].len!=4 or
      batch.chains["ia0"].len!=4 or
      batch.chains["oa0"][0].verdict!="drop" or batch.chains["ia0"][0].verdict!="drop" or
      batch.chains["oa0"][1].target!="quota0" or batch.chains["oa0"][2].target!="quota0":return false
  if "oa0 ct status expected drop" notin batch.stage or
      "ia0 ct status expected drop" notin batch.stage or
      "ct direction reply ct state established ct status confirmed" notin batch.stage:return false
  var budget:ResourceBudget
  budget[capFlows]=64
  budget[capSessions]=64
  budget[capTcpSessions]=40
  budget[capUdpAssociations]=24
  budget[capNewSessions]=16
  let active=HostWorkloadNft(boundary:DnsNftOwner(batch:batch,handle:1),hostLocal:true)
  let denied=HostWorkloadNft(boundary:DnsNftOwner(batch:noTraffic,handle:2))
  if verifiedWorkloadFlowCeiling(active,nil,tkHost,budget)!=64 or
      verifiedWorkloadFlowCeiling(denied,nil,tkIsolated,default(ResourceBudget))!=0 or
      verifiedWorkloadFlowCeiling(denied,nil,tkHost,budget) != -1:return false
  let direct=HostForwardNft(boundary:DnsNftOwner(),staged:true,reservation:6)
  proc fixtureQuota(objects:int) =
    direct.quota=workloadHostQuota(budget,objects)
    direct.boundary.batch=DnsNftBatch(table:"fixture",chains:initTable[string,seq[DnsNftRule]]())
    direct.boundary.batch.addChain("fq_6")
    direct.boundary.batch.addChain("fa_6")
    direct.boundary.batch.addTransportQuota("fq_6","fa_6",direct.quota)
  fixtureQuota(1)
  if verifiedWorkloadFlowCeiling(denied,direct,tkApplicationHost,budget)!=64:return false
  fixtureQuota(2)
  direct.routed=RoutedFirewallBatch(stage:"fixture",stateObjectsPerFlow:2,flowCeiling:32,
    tcpFlowCeiling:32,udpFlowCeiling:24,newPacketRate:16)
  if verifiedWorkloadFlowCeiling(denied,direct,tkApplicationEgressHost,budget)!=32:return false
  direct.quota.flows=64
  if verifiedWorkloadFlowCeiling(denied,direct,tkApplicationEgressHost,budget) != -1:return false
  fixtureQuota(3)
  direct.routed.cachePresent=true
  direct.routed.stateObjectsPerFlow=3
  direct.routed.flowCeiling=21
  direct.routed.tcpFlowCeiling=21
  direct.routed.udpFlowCeiling=21
  if verifiedWorkloadFlowCeiling(denied,direct,tkApplicationEgressHost,budget)!=21:return false
  # A sealed private graph still needs its live H membership and exact
  # two-boundary quota. Do not confuse startup membership with admission.
  fixtureQuota(2)
  direct.routed=RoutedFirewallBatch(table:"fixture",interceptOnly:true,startupOnly:true,
    stateObjectsPerFlow:2,flowCeiling:32,tcpFlowCeiling:32,udpFlowCeiling:24,newPacketRate:16,
    stage:"create chain inet fixture startup_quota\n" &
      "add rule inet fixture startup_quota ct state new limit rate over 16/second burst 1 packets drop\n" &
      "create chain inet fixture startup_aggregate\n" &
      "add rule inet fixture startup_quota ct original protocol tcp ct count 32 jump startup_aggregate\n" &
      "add rule inet fixture startup_quota ct original protocol udp ct count 24 jump startup_aggregate\n" &
      "add rule inet fixture startup_quota drop\n" &
      "add rule inet fixture startup_aggregate ct count 32 accept\n" &
      "add rule inet fixture startup_aggregate drop\n")
  direct.link.hostIndex=7
  direct.boundary.forwardOpened=initHashSet[int]()
  direct.boundary.forwardStartupOpened=initHashSet[int]()
  direct.boundary.forwardServiceOpened=initHashSet[int]()
  if verifiedPrivateFlowCeiling(direct,direct.routed,budget)!=32 or
      verifiedWorkloadFlowCeiling(denied,direct,tkApplicationEgressHost,budget) != -1:return false
  direct.startupAttempted=true
  direct.startupSealed=true
  direct.boundary.forwardOpened.incl(7)
  if verifiedWorkloadFlowCeiling(denied,direct,tkApplicationEgressHost,budget) != -1:return false
  direct.boundary.forwardServiceOpened.incl(7)
  if verifiedWorkloadFlowCeiling(denied,direct,tkApplicationEgressHost,budget)!=32:return false
  direct.boundary.forwardStartupOpened.incl(7)
  if verifiedWorkloadFlowCeiling(denied,direct,tkApplicationEgressHost,budget) != -1:return false
  direct.boundary.forwardStartupOpened.excl(7)
  direct.routed.stage.add("add rule inet fixture startup_quota accept\n")
  if verifiedPrivateFlowCeiling(direct,direct.routed,budget) != -1:return false
  let rateRule=batch.chains["quota0"][0]
  let countRule=batch.chains["quota_total0"][0]
  let tcpRule=batch.chains["quota0"][1]
  let tcpJson=parseJson("""[{"match":{"op":"==","left":{"ct":{"key":"protocol","dir":"original"}},"right":"tcp"}},
    {"ct count":{"val":40}},{"jump":{"target":"quota_total0"}}]""")
  if not verdictMatches(tcpJson,tcpRule):return false
  tcpJson[0]["match"]["right"]= %"udp"
  if verdictMatches(tcpJson,tcpRule):return false
  tcpJson[0]["match"]["right"]= %"tcp"
  tcpJson[1]["ct count"]["inv"]= %true
  if verdictMatches(tcpJson,tcpRule):return false
  let rateJson=parseJson("""[{"match":{"op":"==","left":{"ct":{"key":"state"}},"right":"new"}},
    {"limit":{"rate":16,"per":"second","burst":1,"inv":true}},{"drop":null}]""")
  let countJson=parseJson("""[{"ct count":{"val":64}},{"accept":null}]""")
  if not verdictMatches(rateJson,rateRule) or not verdictMatches(countJson,countRule):return false
  rateJson[1]["limit"]["rate"]= %17
  if verdictMatches(rateJson,rateRule):return false
  rateJson[1]["limit"]["rate"]= %16
  rateJson[1]["limit"]["inv"]= %false
  if verdictMatches(rateJson,rateRule):return false
  countJson[0]["ct count"]["inv"]= %true
  if verdictMatches(countJson,countRule):return false
  var rejected=false
  try:discard renderHostWorkload(repeat('a',32),7,1000,("system.slice/fixture",2),
    projection,default(HostFlowQuota),60000'u16,false)
  except ValueError:rejected=true
  if not rejected:return false
  rejected=false
  try:discard renderHostWorkload(repeat('a',32),8,1000,("system.slice/fixture",2),
    projection,quota,0'u16,false)
  except ValueError:rejected=true
  if not rejected:return false
  let gates=gateProgram(boundary,{DnsGateIndex(0)},{DnsGateIndex(0)})
  let isolated=renderIsolatedWorkload(repeat('a',32),5)
  isolated.gateCount==0 and isolated.chains.len==3 and
    isolated.chains["input"][0].verdict=="drop" and
    isolated.chains["output"][0].verdict=="drop" and
    isolated.chains["forward"][0].verdict=="drop" and
    batch.gateCount==1 and batch.hostSlots.len==0 and batch.chains.len==10 and
    "quota0 ct state new limit rate over 16/second burst 1 packets drop" in batch.stage and
    "quota_total0 ct count 64 accept" in batch.stage and
    "socket cgroupv2 level 2 \"system.slice/fixture\" jump og0" in batch.stage and
    "ct direction original" in batch.stage and "ct original ip daddr 192.0.2.1/32" in batch.stage and
    "ct direction reply ct state established" in batch.stage and "meta skuid 1000 drop" notin batch.stage and
    "mn-open-" notin batch.stage and "ig0 jump ia0" in gates and "og0 jump oa0" in gates and
    "ig1" notin gates and "og1" notin gates and gateIndex(batch,"ig1") == -1

proc recoveryPrivateNftSelfTest():bool =
  ## A bad cache or admission receipt does not suppress discovery of
  ## independently authenticated deny chains. It must block retirement.
  let names= @["route_input","route_output","route_forward","early_app","early_uplink"]
  let table="mn_r_7"
  var entries=newJArray()
  entries.add(%*{"table":{"family":"inet","name":table,"handle":11}})
  for i,name in names:
    let hook=if i>=3:"ingress" else:name[6..^1]
    entries.add(%*{"chain":{"family":"inet","table":table,"name":name,
      "type":"filter","hook":hook,"policy":"drop","prio":0,"handle":20+i}})
    entries.add(%*{"rule":{"family":"inet","table":table,"chain":name,
      "handle":30+i,"comment":"mn-recovery-drop","expr":[{"drop":newJNull()}]}})
  entries.add(%*{"set":{"family":"inet","table":table,"name":"admission",
    "type":"iface_index","handle":40,"elem":[]}})
  entries.add(%*{"flowtable":{"family":"inet","table":table,"name":"forward_cache","handle":0}})
  let observed=recoveredPrivateSnapshot($( %*{"nftables":entries}),table,11'u64,names,true,true)
  if observed.chains.len!=names.len or observed.drops.len!=names.len or
      not observed.admissionEmpty or not observed.cacheUncertain:return false
  entries[entries.len-1]["flowtable"]["handle"]= %41
  entries.add(%*{"set":{"family":"inet","table":table,"name":"admission",
    "type":"iface_index","handle":42}})
  entries.add(%*{"chain":{"family":"inet","table":table,"name":"cache_candidates","handle":43}})
  let ambiguous=recoveredPrivateSnapshot($( %*{"nftables":entries}),table,11'u64,names,true,true)
  if ambiguous.chains.len!=names.len or not ambiguous.admissionUncertain or
      ambiguous.cacheUncertain or not recoveredCacheRetirable(ambiguous,true,41'u64) or
      recoveredCacheRetirable(ambiguous,true,42'u64) or
      recoveredCacheRetirable(ambiguous,false,41'u64) or
      recoveredCacheRetirable(ambiguous,true,0'u64):return false
  # Duplicate or malformed candidate-chain evidence cannot authorize
  # any cache operation even though the recorded flowtable still exists.
  entries.add(%*{"chain":{"family":"inet","table":table,"name":"cache_candidates","handle":44}})
  let duplicate=recoveredPrivateSnapshot($( %*{"nftables":entries}),table,11'u64,names,true,true)
  duplicate.cacheUncertain and not recoveredCacheRetirable(duplicate,true,41'u64)

proc dnsNftSelfTest*():bool =
  if not recoveryPrivateNftSelfTest():return false
  let dns=DnsCatalog(upstream:DnsEndpoint(address:"127.0.0.1",port:53054),
    cache:DnsEndpoint(address:"127.0.0.2",port:53053),privacyPort:1054)
  var uids:array[dnsOwners,uint32]
  var paths:array[dnsOwners,tuple[path:string,level:int]]
  var projections:array[dnsOwners,OutboundProjection]
  for i in 0..<dnsOwners:
    uids[i]=uint32(1000+i)
    paths[i]=(path:"system.slice/fixture" & $i,level:2)
    let role=DnsOwnerRole(i div 2)
    let probe=i mod 2!=0
    let endpoint=if probe:dnsListenerEndpoint(dns,role)
      elif role==dorHost:dns.cache else:dns.upstream
    projections[i]=OutboundProjection(compiled:true,cells: @[
      TupleCell(remote:Cidr(address:parseIpAddress(endpoint.address),bits:32),
        protocol:fpTcp,endpoint:epResolverListener,ports: @[PortInterval(first:endpoint.port,last:endpoint.port)])])
  let veth=VethCatalog(hostPool:Ipv4Pool(base:0x0acb0000'u32,last:0x0acb0007'u32,prefix:29),
    transitPool:Ipv4Pool(base:0x0acc0000'u32,last:0x0acc0007'u32,prefix:29),
    maxLeases:2,hostPrefix:"veth",hostSuffix:"-app")
  let batch=renderDnsNft(dns,veth,repeat('a',64),repeat('b',32),1,uids,paths,projections)
  for i in 0..<dnsOwners:
    for inbound in false..true:
      let chain=allowName(i,inbound)
      let rules=batch.chains[chain]
      if rules.len<4 or rules[0].verdict!="drop" or rules[1].verdict!="drop":return false
      if " " & chain & " ct status expected drop" notin batch.stage or
          " " & chain & " ct status dnat ct status snat drop" notin batch.stage or
          " " & chain & " ct status snat drop" in batch.stage or
          " " & chain & " ct status dnat drop" notin batch.stage:return false
      let frontend=i in [dnsNftIndex(dorFrontendLocal,false),dnsNftIndex(dorFrontendPrivacy,false)]
      if frontend:
        if rules[2].verdict!="jump" or rules[2].target!=dnsLeaseChain(i,inbound) or
            rules[3].verdict!="drop":return false
        if " " & chain & " ct status dnat jump " & dnsLeaseChain(i,inbound) notin batch.stage:return false
      elif rules[2].verdict!="drop":return false
  if "ct direction reply ct state established ct status confirmed" notin batch.stage:return false
  var dns6=dns
  dns6.upstream.address="::1";dns6.cache.address="::1"
  var native6=projections
  for i in 0..<dnsOwners:
    native6[i].cells = @[]
    let role=DnsOwnerRole(i div 2)
    let target=if i mod 2!=0:dnsListenerEndpoint(dns6,role)
      elif role==dorHost:dns6.cache else:dns6.upstream
    native6[i].cells.add(TupleCell(remote:Cidr(address:parseIpAddress(target.address),bits:128),
      protocol:fpTcp,endpoint:epResolverListener,ports: @[PortInterval(first:target.port,last:target.port)]))
  let batch6=renderDnsNft(dns6,veth,repeat('a',64),repeat('b',32),1,uids,paths,native6)
  if "meta nfproto ipv6 meta l4proto tcp ip6 daddr ::1 tcp dport 53054" notin batch6.stage or
      "ct original ip6 daddr ::1 ct original proto-dst 53053" notin batch6.stage or
      "ip daddr 127.0.0.1 tcp dport 53054" in batch6.stage:return false
  let host6=renderDnsNft(dns6,veth,repeat('a',64),repeat('b',32),1,uids,paths,native6,
    default(UlaPrefix),true)
  for proto in ["tcp","udp"]:
    if "input meta nfproto ipv6 meta l4proto " & proto & " ip6 daddr ::1 " & proto &
        " dport 53 jump ig6" notin host6.stage or
        "output meta nfproto ipv6 meta l4proto " & proto & " ip6 saddr ::1 " & proto &
        " sport 53 jump og6" notin host6.stage or
        "iifname \"lo\" meta nfproto ipv6 meta l4proto " & proto &
        " ip6 saddr ::1 ip6 daddr ::1 " & proto & " dport 53" notin host6.stage or
        "forward meta nfproto ipv6 meta l4proto " & proto & " ip6 daddr ::1 " & proto &
        " dport 53 drop" notin host6.stage:return false
  if " dport 53 jump ig6" in batch.stage:return false
  let withUla=renderDnsNft(dns,veth,repeat('a',64),repeat('b',32),1,uids,paths,projections,
    parseUlaPrefix("fd123456789a\n"))
  for chain in ["input","output","forward"]:
    if chain & " ip6 saddr fd12:3456:789a::/48 drop" notin withUla.stage or
        chain & " ip6 daddr fd12:3456:789a::/48 drop" notin withUla.stage:return false
  if "ip6 saddr fd12:3456:789a::/48 drop" in batch.stage:return false
  if "socket cgroupv2 level 2 \"system.slice/fixture0\" jump og0" notin batch.stage or
      "meta skuid 1000 drop" notin batch.stage or "iifname \"lo\" ct direction original" notin batch.stage or
      "ct direction reply ct state established" notin batch.stage or
      "mn-open-" in batch.stage or "policy drop;" in batch.stage or
      "elements = { \"veth0-app\", \"veth1-app\" }" notin batch.stage or
      "iifname @mn_host_slots drop" notin batch.stage or
      "ip saddr 10.203.0.0/29 drop" notin batch.stage or
      "ip daddr 10.204.0.0/29 drop" notin batch.stage or
      not batch.chains.hasKey("forward") or batch.chains["forward"].len!=19 or
      batch.chains["forward"][0].target!="mn_forward_dispatch" or
      batch.chains["mn_forward_dispatch"].len!=0:return false
  for i in 1..<batch.chains["forward"].len:
    let rule=batch.chains["forward"][i]
    if rule.verdict!="drop" or not rule.predicate:return false
  let owner=DnsNftOwner(batch:batch)
  let opened=gateProgram(owner,{DnsGateIndex(1)},{DnsGateIndex(1)})
  if "ig1 jump ia1" notin opened or "og1 jump oa1" notin opened or
      "og0" in opened or "ig6" in opened:return false
  if not verdictMatches(parseJson("[{\"drop\":null}]"),DnsNftRule(verdict:"drop")) or
      verdictMatches(parseJson("[{\"accept\":null}]"),DnsNftRule(verdict:"drop")) or
      validPath("system.slice/../bad",3):return false
  var inventory = %*{"nftables":[{"table":{"family":"inet","name":batch.table,"handle":1}},
    {"set":{"family":"inet","table":batch.table,"name":"mn_forward_admit","handle":2,"type":"iface_index"}}]}
  for i in 0..<dnsOwners:
    for inbound in false..true:
      let name=gateName(i,inbound)
      inventory["nftables"].add(%*{"chain":{"family":"inet","table":batch.table,
        "name":name,"handle":3}})
      var rule = %*{"rule":{"family":"inet","table":batch.table,
        "chain":name,"handle":4,"comment":"mn-" & name & "-0"}}
      rule["rule"]["expr"]=parseJson("""[{"drop":null}]""")
      inventory["nftables"].add(rule)
  if not recoveryGateReadback(batch.table,$inventory,1):return false
  let startupSetIndex=inventory["nftables"].len
  inventory["nftables"].add(%*{"set":{"family":"inet","table":batch.table,
    "name":"mn_forward_startup","handle":5,"type":"iface_index"}})
  if not recoveryGateReadback(batch.table,$inventory,1):return false
  inventory["nftables"][startupSetIndex]["set"]["elem"]= %*[7]
  if recoveryGateReadback(batch.table,$inventory,1):return false
  inventory["nftables"][startupSetIndex]["set"].delete("elem")
  let serviceSetIndex=inventory["nftables"].len
  inventory["nftables"].add(%*{"set":{"family":"inet","table":batch.table,
    "name":"mn_forward_service","handle":6,"type":"iface_index"}})
  if not recoveryGateReadback(batch.table,$inventory,1):return false
  inventory["nftables"][serviceSetIndex]["set"]["elem"]= %*[7]
  if recoveryGateReadback(batch.table,$inventory,1):return false
  inventory["nftables"][serviceSetIndex]["set"].delete("elem")
  # Host-local workload gates have no shared forwarding membership set.
  # Their exact table handle and both directional terminal drops remain
  # mandatory; the DNS-table proof cannot substitute for this contract.
  var hostInventory = %*{"nftables":[{"table":{"family":"inet","name":batch.table,"handle":1}}]}
  for inbound in false..true:
    let name=gateName(0,inbound)
    hostInventory["nftables"].add(%*{"chain":{"family":"inet","table":batch.table,
      "name":name,"handle":3}})
    var rule = %*{"rule":{"family":"inet","table":batch.table,
      "chain":name,"handle":4,"comment":"mn-" & name & "-0"}}
    rule["rule"]["expr"]=parseJson("""[{"drop":null}]""")
    hostInventory["nftables"].add(rule)
  if not recoveryGateReadback(batch.table,$hostInventory,1,1,false) or
      recoveryGateReadback(batch.table,$hostInventory,2,1,false) or
      recoveryGateReadback(batch.table,$hostInventory,1):return false
  hostInventory["nftables"][2]["rule"]["expr"]=parseJson("""[{"accept":null}]""")
  if recoveryGateReadback(batch.table,$hostInventory,1,1,false):return false
  inventory["nftables"][1]["set"]["elem"]= %*[3]
  if recoveryGateReadback(batch.table,$inventory,1):return false
  inventory["nftables"][1]["set"].delete("elem")
  inventory["nftables"][3]["rule"]["expr"]=parseJson("""[{"accept":null}]""")
  if recoveryGateReadback(batch.table,$inventory,1):return false
  paths[1]=paths[0]
  var rejected=false
  try:discard renderDnsNft(dns,veth,repeat('a',64),repeat('b',32),1,uids,paths,projections)
  except ValueError:rejected=true
  rejected
