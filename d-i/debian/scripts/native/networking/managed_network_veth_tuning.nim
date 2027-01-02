## Typed veth link-performance requests and reconciliation against kernel facts.
## Apply only to the exact broker-owned endpoints while admission is closed.
## This module performs no netlink/sysfs writes. The native adapters must
## authenticate each endpoint, discover complete feature bitsets and queues,
## and read back both peers after all mutations.
when not defined(linux) or not defined(amd64):
  {.error: "managed-network veth tuning is amd64/Linux only".}
import std/[algorithm, json, net, sets, strutils, tables]
import managed_network_transport

type
  OffloadKind* = enum
    ofTso4, ofTso6, ofTsoEcn, ofTsoAccEcn, ofTsoMangleId, ofUso,
    ofGso, ofGsoPartial, ofGsoFraglist, ofGro, ofGroList, ofUdpGroForwarding,
    ofScatterGather, ofScatterGatherFraglist, ofTxChecksum, ofRxChecksum
  OffloadRequest* = enum orDisabled, orRequired, orPreferEnabled
  OffloadRequests* = array[OffloadKind, OffloadRequest]
  KernelFeature* = object
    name*: string
    index*: int
    available*, wanted*, active*, fixed*: bool
  FeatureInventory* = object
    complete*: bool
    bitCount*: int
    entries*: seq[KernelFeature]
  FeatureDisposition* = enum
    fdVerified, fdAbsentOff, fdDeferredFamily, fdNeedsChange,
    fdOptionalAbsent, fdOptionalUnavailable, fdOptionalInactive
  FeatureChange* = object
    index*: int
    enabled*: bool
  FeaturePlan* = object
    disposition*: array[OffloadKind, FeatureDisposition]
    changes*: seq[FeatureChange]
  SteeringKind* = enum skNone, skAuto, skShared, skPerQueue
  SteeringSelection* = object
    kind*: SteeringKind
    ids*: seq[int]
    perQueue*: seq[seq[int]]
  QueueRequests* = object
    rx*, tx*, txQueueLength*: int
    rps*, xpsCpu*, xpsRx*: SteeringSelection
    rfsEntries*: int
  AggregationRequests* = object
    gsoMaxSize*, gsoIpv4MaxSize*, gsoMaxSegments*, groMaxSize*, groIpv4MaxSize*: int
  NapiRequests* = object
    threaded*: bool
    groFlushNs*, deferHardIrqs*, irqSuspendNs*: int
  QdiscKind* = enum qdNoqueue, qdFq, qdFqCodel
  CeThreshold* = object
    enabled*: bool
    microseconds*: int
  FqRequests* = object
    limitPackets*, flowLimitPackets*, buckets*, quantumBytes*, initialQuantumBytes*: int
    maxRateBytesPerSecond*: uint32
    pacing*: bool
    ce*: CeThreshold
  FqCodelRequests* = object
    limitPackets*, flows*, targetUs*, intervalUs*, quantumBytes*, memoryLimitBytes*: int
    ecn*: bool
    ce*: CeThreshold
  LinkTuning* = object
    offload*: OffloadRequests
    queues*: QueueRequests
    aggregation*: AggregationRequests
    napi*: NapiRequests
    qdisc*: QdiscKind
    fq*: FqRequests
    fqCodel*: FqCodelRequests

const
  offloadFields*: array[OffloadKind, string] = [
    "tso_ipv4", "tso_ipv6", "tso_ecn", "tso_accecn", "tso_mangle_id", "uso",
    "gso", "gso_partial", "gso_fraglist", "gro", "gro_list", "udp_gro_forwarding",
    "scatter_gather", "scatter_gather_fraglist", "tx_checksum", "rx_checksum"]
  kernelFeatureNames*: array[OffloadKind, string] = [
    "tx-tcp-segmentation", "tx-tcp6-segmentation", "tx-tcp-ecn-segmentation",
    "tx-tcp-accecn-segmentation", "tx-tcp-mangleid-segmentation",
    "tx-udp-segmentation", "tx-generic-segmentation", "tx-gso-partial",
    "tx-gso-list", "rx-gro", "rx-gro-list", "rx-udp-gro-forwarding",
    "tx-scatter-gather", "tx-scatter-gather-fraglist", "tx-checksum-ip-generic",
    "rx-checksum"]
  # Source safety ceiling for variable-size native CPU masks; the actual
  # possible/online and effective owner cpusets are stricter runtime facts.
  maxSteeringId = 65535

proc parseOffload*(node: JsonNode): OffloadRequests =
  const path = "veth.offload"
  shape(node, path, offloadFields)
  for feature in OffloadKind:
    let value = node[offloadFields[feature]]
    let where = path & "." & offloadFields[feature]
    case value.kind
    of JBool:
      result[feature] = if value.getBool(): orRequired else: orDisabled
    of JString:
      check(value.getStr()=="prefer_enabled", where, "unsupported offload preference")
      result[feature] = orPreferEnabled
    else: reject(where, "expected strict boolean or prefer_enabled")

proc familyDeferred(feature: OffloadKind; ipv4Ready, ipv6Ready: bool): bool =
  (feature in {ofTso4, ofTsoMangleId} and not ipv4Ready) or
    (feature == ofTso6 and not ipv6Ready)

proc planFeatures*(request: OffloadRequests; inventory: FeatureInventory;
                   ipv4Ready, ipv6Ready: bool): FeaturePlan =
  ## Inventory comes from the full named ethtool feature bitsets
  ## (HW/WANTED/ACTIVE/NOCHANGE). Never infer absence from an incomplete
  ## or failed response. No static kernel bit numbers are assumed.
  check(inventory.complete and inventory.bitCount in 1..65536,
    "veth.offload", "incomplete kernel feature inventory")
  var byName = initTable[string, KernelFeature]()
  var seen = initHashSet[int]()
  for entry in inventory.entries:
    check(entry.index in 0..<inventory.bitCount and entry.index notin seen,
      "veth.offload", "ambiguous kernel feature index")
    seen.incl(entry.index)
    # A complete kernel stringset may contain unused, unnamed indices.
    # Admit those only when the corresponding masks prove inactivity.
    if entry.name.len == 0:
      check(not entry.available and not entry.wanted and not entry.active,
        "veth.offload", "unnamed active or available kernel feature")
      continue
    check(entry.name.len <= 128 and not byName.hasKey(entry.name),
      "veth.offload", "ambiguous kernel feature name")
    byName[entry.name] = entry
  # A complete inventory contains every index, including unrelated features
  # and verified unused slots; omitted mask data cannot masquerade as absence.
  check(seen.len == inventory.bitCount, "veth.offload", "missing kernel feature indices")
  for feature in OffloadKind:
    let name = kernelFeatureNames[feature]
    let path = "veth.offload." & offloadFields[feature]
    if familyDeferred(feature, ipv4Ready, ipv6Ready):
      result.disposition[feature] = fdDeferredFamily
      continue
    let optional = request[feature] == orPreferEnabled
    let desired = request[feature] != orDisabled
    if not byName.hasKey(name):
      check(optional or not desired, path, "requested feature absent")
      result.disposition[feature] = if optional: fdOptionalAbsent else: fdAbsentOff
      continue
    let current = byName[name]
    if current.fixed or not current.available:
      check(optional or current.active == desired, path,
        "fixed or unavailable feature conflicts with request")
      result.disposition[feature] = if optional and not current.active:
        fdOptionalUnavailable else: fdVerified
    elif current.active == desired and current.wanted == desired:
      result.disposition[feature] = fdVerified
    elif optional and current.wanted and not current.active:
      # Linux retained the enable request, but the active feature is
      # constrained by a kernel dependency (including peer capabilities).
      # No further write or retry can prove it effective. The final
      # readback reports the actual inactive disposition.
      result.disposition[feature] = fdOptionalInactive
    else:
      result.disposition[feature] = fdNeedsChange
      result.changes.add(FeatureChange(index: current.index, enabled: desired))

proc verifyFeatures*(request: OffloadRequests; inventory: FeatureInventory;
                     ipv4Ready, ipv6Ready: bool): FeaturePlan =
  ## Use only after every link/queue/MTU/feature mutation on both peers.
  ## Kernel dependencies can change a feature even after a successful ACK.
  result = planFeatures(request, inventory, ipv4Ready, ipv6Ready)
  check(result.changes.len == 0, "veth.offload", "final feature readback does not match request")

proc optionalFeatureReport*(request: OffloadRequests; verified: FeaturePlan): string =
  ## The final verified plan, not the desired configuration or mutation
  ## ACK, is the evidence for an optional capability. Report once during
  ## closed link preparation; retained readback need not log repeatedly.
  check(verified.changes.len==0, "veth.offload", "unverified report")
  for feature in OffloadKind:
    if request[feature]!=orPreferEnabled: continue
    if result.len>0: result.add(", ")
    result.add(offloadFields[feature] & "=prefer_enabled/")
    case verified.disposition[feature]
    of fdVerified: result.add("active")
    of fdOptionalAbsent: result.add("absent")
    of fdOptionalUnavailable: result.add("unavailable")
    of fdOptionalInactive: result.add("inactive")
    of fdDeferredFamily: result.add("family_deferred")
    else: reject("veth.offload", "invalid optional feature disposition")

proc powerOfTwo(n: int): bool = n > 0 and (n and (n - 1)) == 0

proc parseIds(node: JsonNode; where: string; upper: int): seq[int] =
  check(node != nil and node.kind == JArray and node.len > 0,
    where, "expected nonempty integer array")
  var seen = initHashSet[int]()
  for value in node:
    check(value.kind == JInt, where, "expected integer index")
    let id = value.getBiggestInt()
    check(id in 0..int64(upper), where, "index outside supported range")
    check(int(id) notin seen, where, "duplicate index")
    seen.incl(int(id))
    result.add(int(id))
  result.sort()

proc parseSteering(node: JsonNode; where, idsKey: string;
                   queues, upper: int): SteeringSelection =
  check(node != nil, where, "missing steering selector")
  if node.kind == JString:
    case node.getStr()
    of "none": result.kind = skNone
    of "auto": result.kind = skAuto
    else: reject(where, "unsupported steering selector")
    return
  check(node.kind == JArray and node.len > 0, where, "expected nonempty array")
  if node[0].kind == JInt:
    result.kind = skShared
    result.ids = parseIds(node, where, upper)
    return
  check(node.len == queues, where, "per-queue records must cover every active queue")
  result.kind = skPerQueue
  result.perQueue = newSeq[seq[int]](queues)
  var seen = initHashSet[int]()
  for row in node:
    shape(row, where, ["queue", idsKey])
    let index = integer(row, "queue", where, 0, queues - 1)
    check(index notin seen, where, "duplicate queue")
    seen.incl(index)
    result.perQueue[index] = parseIds(row[idsKey], where & "." & idsKey, upper)

proc resolveSteering*(selector: SteeringSelection; queues: int;
                      permitted: openArray[int];
                      autoAssignment: seq[seq[int]]): seq[seq[int]] =
  ## Auto is derived by the owner from actual online CPUs/cpuset/affinity
  ## and NUMA facts, or actual active RX queue indices. This validates
  ## that assignment rather than inventing CPU numbers or silently remapping.
  check(queues in 1..64, "veth.steering", "invalid active queue count")
  let allowed = toHashSet(permitted)
  result = newSeq[seq[int]](queues)
  case selector.kind
  of skNone: return
  of skShared:
    for q in 0..<queues: result[q] = selector.ids
  of skPerQueue:
    check(selector.perQueue.len == queues, "veth.steering", "queue inventory changed")
    result = selector.perQueue
  of skAuto:
    check(autoAssignment.len == queues, "veth.steering", "missing verified auto assignment")
    result = autoAssignment
  for ids in result:
    check(ids.len > 0, "veth.steering", "nonempty request has no applicable indices")
    var seen = initHashSet[int]()
    for id in ids:
      check(id in 0..maxSteeringId and id in allowed and id notin seen,
        "veth.steering", "index unavailable or duplicated")
      seen.incl(id)

proc bitmap*(ids: openArray[int]): string =
  ## Linux hexadecimal bitmap chunks, most significant 32-bit chunk first.
  ## No uint64 truncation or arbitrary administrator-supplied mask string.
  var highest = -1
  for id in ids:
    check(id in 0..maxSteeringId, "veth.steering", "invalid bitmap index")
    highest = max(highest, id)
  if highest < 0: return "0"
  var words = newSeq[uint32](highest div 32 + 1)
  for id in ids: words[id div 32] = words[id div 32] or (1'u32 shl (id mod 32))
  for i in countdown(words.high, 0):
    if i != words.high: result.add(",")
    result.add(toHex(words[i], 8).toLowerAscii())


type
  CpuLocality* = object
    id*, numaNode*: int
  SteeringFacts* = object
    complete*: bool
    online*: seq[int]
    effective*: seq[CpuLocality]
    rxNodes*, txNodes*: seq[int] # -1 = no measured queue locality
  SteeringPlan* = object
    rps*, xpsCpu*, xpsRx*: seq[string]
    rfsEntries*: int

proc balancedMasks(cpus: seq[CpuLocality]; nodes: seq[int]): seq[seq[int]] =
  check(cpus.len>0 and nodes.len in 1..64,"veth.steering","no applicable CPU/queue facts")
  result=newSeq[seq[int]](nodes.len)
  var loads=newSeq[int](cpus.len)
  proc local(cpu: CpuLocality; node: int): bool =
    node<0 or cpu.numaNode==node
  for q,node in nodes:
    var hasLocal=false
    for cpu in cpus:
      if local(cpu,node): hasLocal=true
    var best = -1
    for i,cpu in cpus:
      if hasLocal and not local(cpu,node): continue
      if best<0 or loads[i]<loads[best]: best=i
    check(best>=0,"veth.steering","no permitted CPU")
    result[q].add(cpus[best].id)
    inc loads[best]
  # Disjoint CPU groups whenever possible. Do not spread an unused CPU
  # into a remote group just to fill a mask; no fake NUMA assignment.
  for i,cpu in cpus:
    if loads[i]>0: continue
    var best = -1
    for q,node in nodes:
      if not local(cpu,node): continue
      if best<0 or result[q].len<result[best].len: best=q
    if best>=0: result[best].add(cpu.id)
  for ids in result.mitems: ids.sort()

proc steeringPlan*(request: QueueRequests; facts: SteeringFacts;
                   globalRfsCapacity, aggregateRfsReserved: int64): SteeringPlan =
  check(facts.complete and facts.online.len>0 and facts.effective.len>0 and
    facts.rxNodes.len==request.rx and facts.txNodes.len==request.tx,
    "veth.steering","missing complete owner CPU/queue facts")
  var online=initHashSet[int]()
  for id in facts.online:
    check(id in 0..maxSteeringId and id notin online,"veth.steering","invalid online CPU inventory")
    online.incl(id)
  var seen=initHashSet[int]()
  var cpus=facts.effective
  cpus.sort(proc(a,b: CpuLocality):int = cmp(a.id,b.id))
  var permitted:seq[int]
  for cpu in cpus:
    check(cpu.id in online and cpu.id notin seen and cpu.numaNode in -1..maxSteeringId,
      "veth.steering","owner CPU is offline, duplicate or has invalid locality")
    seen.incl(cpu.id)
    permitted.add(cpu.id)
  for node in facts.rxNodes & facts.txNodes:
    check(node in -1..maxSteeringId,"veth.steering","invalid queue locality")
  let rx=resolveSteering(request.rps,request.rx,permitted,balancedMasks(cpus,facts.rxNodes))
  let tx=resolveSteering(request.xpsCpu,request.tx,permitted,balancedMasks(cpus,facts.txNodes))
  var receiveIds:seq[int]
  var receiveAuto=newSeq[seq[int]](request.tx)
  for i in 0..<request.rx:
    receiveIds.add(i)
    receiveAuto[i mod request.tx].add(i)
  let txRx=resolveSteering(request.xpsRx,request.tx,receiveIds,receiveAuto)
  for ids in rx: result.rps.add(bitmap(ids))
  for ids in tx: result.xpsCpu.add(bitmap(ids))
  for ids in txRx: result.xpsRx.add(bitmap(ids))
  result.rfsEntries=request.rfsEntries
  if result.rfsEntries>0:
    check(globalRfsCapacity>0 and aggregateRfsReserved>=int64(request.rx)*int64(result.rfsEntries) and
      aggregateRfsReserved<=globalRfsCapacity,"veth.steering.rfs","global RFS prerequisite or aggregate reservation unavailable")
    for ids in rx:
      check(ids.len>0,"veth.steering.rfs","RFS requires effective RPS")
  # Both XPS maps are independent; Linux checks RX-queue association
  # before CPU selection when both are configured. Neither expands policy.

proc steeringSelfTest*():bool =
  var q=QueueRequests(rx:2,tx:2,rps:SteeringSelection(kind:skAuto),
    xpsCpu:SteeringSelection(kind:skAuto),xpsRx:SteeringSelection(kind:skNone))
  let facts=SteeringFacts(complete:true,online: @[0,1,65,66],
    effective: @[CpuLocality(id:0,numaNode:0),CpuLocality(id:65,numaNode:1),
      CpuLocality(id:66,numaNode:1)],rxNodes: @[0,1],txNodes: @[0,1])
  let plan=steeringPlan(q,facts,0,0)
  if plan.rps != @["00000001","00000006,00000000,00000000"] or
      plan.xpsCpu!=plan.rps or plan.xpsRx != @["0","0"]: return false
  q.rfsEntries=128
  var refused=false
  try:discard steeringPlan(q,facts,128,256)
  except ValueError:refused=true
  if not refused:return false
  if steeringPlan(q,facts,1024,256).rfsEntries!=128:return false
  q.rps=SteeringSelection(kind:skShared,ids: @[1])
  refused=false
  try:discard steeringPlan(q,facts,1024,256)
  except ValueError:refused=true
  refused

proc parseQueues(node, steering: JsonNode): QueueRequests =
  const path = "veth.queues"
  shape(node, path, ["rx", "tx", "tx_queue_length"])
  result.rx = integer(node, "rx", path, 1, 64)
  result.tx = integer(node, "tx", path, 1, 64)
  check(result.tx <= result.rx, path, "peer receive queues cannot cover transmit queues")
  result.txQueueLength = integer(node, "tx_queue_length", path, 0, 65536)
  const sp = "veth.steering"
  shape(steering, sp, ["rps", "rfs", "xps"])
  shape(steering["rps"], sp & ".rps", ["cpus"])
  shape(steering["rfs"], sp & ".rfs", ["entries_per_rx_queue"])
  shape(steering["xps"], sp & ".xps", ["cpus", "rx_queues"])
  result.rps = parseSteering(steering["rps"]["cpus"], sp & ".rps.cpus",
    "cpus", result.rx, maxSteeringId)
  result.xpsCpu = parseSteering(steering["xps"]["cpus"], sp & ".xps.cpus",
    "cpus", result.tx, maxSteeringId)
  result.xpsRx = parseSteering(steering["xps"]["rx_queues"], sp & ".xps.rx_queues",
    "rx_queues", result.tx, result.rx - 1)
  result.rfsEntries = integer(steering["rfs"], "entries_per_rx_queue", sp & ".rfs", 0, 65536)
  check(result.rfsEntries == 0 or (powerOfTwo(result.rfsEntries) and result.rps.kind != skNone),
    sp & ".rfs", "RFS requires a power-of-two count and enabled RPS")

proc parseAggregation(node: JsonNode): AggregationRequests =
  const path = "veth.aggregation"
  shape(node, path, ["gso_max_size_bytes", "gso_ipv4_max_size_bytes", "gso_max_segments",
    "gro_max_size_bytes", "gro_ipv4_max_size_bytes"])
  result.gsoMaxSize = integer(node, "gso_max_size_bytes", path, 4096, 1048576)
  result.gsoIpv4MaxSize = integer(node, "gso_ipv4_max_size_bytes", path, 4096, 1048576)
  result.gsoMaxSegments = integer(node, "gso_max_segments", path, 1, 65535)
  result.groMaxSize = integer(node, "gro_max_size_bytes", path, 4096, 1048576)
  result.groIpv4MaxSize = integer(node, "gro_ipv4_max_size_bytes", path, 4096, 1048576)

proc verifyAggregationMtu*(request: AggregationRequests; actualMtu: int) =
  check(actualMtu > 0 and min(min(request.gsoMaxSize, request.gsoIpv4MaxSize),
    min(request.groMaxSize, request.groIpv4MaxSize)) >= actualMtu,
    "veth.aggregation", "aggregation ceiling smaller than effective link MTU")

proc parseNapi(node: JsonNode): NapiRequests =
  const path = "veth.napi"
  shape(node, path, ["threaded", "gro_flush_timeout_ns", "defer_hard_irqs", "irq_suspend_timeout_ns"])
  result.threaded = enumField(node, "threaded", path, ["disabled", "enabled"]) == "enabled"
  result.groFlushNs = integer(node, "gro_flush_timeout_ns", path, 0, 10000000)
  result.deferHardIrqs = integer(node, "defer_hard_irqs", path, 0, 1024)
  result.irqSuspendNs = integer(node, "irq_suspend_timeout_ns", path, 0, 10000000)

proc parseCe(node: JsonNode; path: string): CeThreshold =
  let value = node["ce_threshold_us"]
  if value.kind == JBool:
    check(not value.getBool(), path & ".ce_threshold_us", "expected false or explicit integer")
  else:
    result.enabled = true
    result.microseconds = integer(node, "ce_threshold_us", path, 0, 10000000)

proc parseQdisc(node: JsonNode; result: var LinkTuning) =
  const path = "veth.qdisc"
  shape(node, path, ["driver", "fq", "fq_codel"])
  case enumField(node, "driver", path, ["noqueue", "fq", "fq_codel"])
  of "noqueue": result.qdisc = qdNoqueue
  of "fq": result.qdisc = qdFq
  else: result.qdisc = qdFqCodel
  check((result.qdisc == qdNoqueue and result.queues.txQueueLength == 0) or
    (result.qdisc != qdNoqueue and result.queues.txQueueLength > 0),
    path, "queue length incompatible with selected qdisc")
  let fq = node["fq"]
  const fp = "veth.qdisc.fq"
  shape(fq, fp, ["limit_packets", "flow_limit_packets", "buckets", "quantum_bytes",
    "initial_quantum_bytes", "max_rate_bytes_per_second", "pacing", "ce_threshold_us"])
  result.fq = FqRequests(
    limitPackets: integer(fq, "limit_packets", fp, 1, 65536),
    flowLimitPackets: integer(fq, "flow_limit_packets", fp, 1, 65536),
    buckets: integer(fq, "buckets", fp, 1, 65536),
    quantumBytes: integer(fq, "quantum_bytes", fp, 1, 1048576),
    initialQuantumBytes: integer(fq, "initial_quantum_bytes", fp, 1, 1048576),
    maxRateBytesPerSecond: uint32(integer(fq, "max_rate_bytes_per_second", fp, 1, int(high(uint32)))),
    pacing: boolean(fq, "pacing", fp), ce: parseCe(fq, fp))
  check(result.fq.flowLimitPackets <= result.fq.limitPackets and powerOfTwo(result.fq.buckets),
    fp, "invalid flow limit or bucket count")
  let codel = node["fq_codel"]
  const cp = "veth.qdisc.fq_codel"
  shape(codel, cp, ["limit_packets", "flows", "target_us", "interval_us", "quantum_bytes",
    "memory_limit_bytes", "ecn", "ce_threshold_us"])
  result.fqCodel = FqCodelRequests(
    limitPackets: integer(codel, "limit_packets", cp, 1, 65536),
    flows: integer(codel, "flows", cp, 1, 65536),
    targetUs: integer(codel, "target_us", cp, 1, 10000000),
    intervalUs: integer(codel, "interval_us", cp, 1, 10000000),
    quantumBytes: integer(codel, "quantum_bytes", cp, 1, 1048576),
    memoryLimitBytes: integer(codel, "memory_limit_bytes", cp, 1, 268435456),
    ecn: boolean(codel, "ecn", cp), ce: parseCe(codel, cp))
  check(result.fqCodel.targetUs < result.fqCodel.intervalUs, cp, "target must be smaller than interval")

proc qdiscValues*(tuning: LinkTuning): array[8,uint32] =
  ## Exact native option order. Inactive qdisc parameter blocks never
  ## participate in the installed graph; their shape is still validated.
  case tuning.qdisc
  of qdNoqueue: discard
  of qdFq:
    let f = tuning.fq
    check(powerOfTwo(f.buckets), "veth.qdisc.fq.buckets", "not a power of two")
    var bits = 0
    var count = f.buckets
    while count > 1:
      count = count shr 1
      inc bits
    result = [uint32(f.limitPackets),uint32(f.flowLimitPackets),uint32(bits),
      uint32(f.quantumBytes),uint32(f.initialQuantumBytes),f.maxRateBytesPerSecond,
      uint32(ord(f.pacing)),(if f.ce.enabled: uint32(f.ce.microseconds) else: high(uint32))]
  of qdFqCodel:
    let f = tuning.fqCodel
    result = [uint32(f.limitPackets),uint32(f.flows),uint32(f.targetUs),
      uint32(f.intervalUs),uint32(f.quantumBytes),uint32(f.memoryLimitBytes),
      uint32(ord(f.ecn)),(if f.ce.enabled: uint32(f.ce.microseconds) else: high(uint32))]

proc parseLinkTuning*(veth: JsonNode): LinkTuning =
  check(veth != nil and veth.kind == JObject, "veth", "expected object")
  for key in ["offload", "queues", "steering", "aggregation", "napi", "qdisc"]:
    check(veth.hasKey(key), "veth." & key, "missing field")
  result.offload = parseOffload(veth["offload"])
  result.queues = parseQueues(veth["queues"], veth["steering"])
  result.aggregation = parseAggregation(veth["aggregation"])
  result.napi = parseNapi(veth["napi"])
  parseQdisc(veth["qdisc"], result)

proc linkReservations*(tuning: LinkTuning; ownedEndpoints, verifiedNapiThreads: int): ResourceBudget =
  ## Counts only these actual owned endpoints. RFS and qdisc storage
  ## allowances are reservation floors, not measured kernel memory or
  ## a complete allocator/packet/kernel-memory budget.
  check(ownedEndpoints in 0..4, "veth", "invalid endpoint count")
  if ownedEndpoints==0:
    check(verifiedNapiThreads==0, "veth.napi", "threads without owned links")
    return
  check(tuning.queues.rx in 1..64 and tuning.queues.tx in 1..tuning.queues.rx and
    tuning.queues.rfsEntries in 0..65536, "veth", "invalid queue count")
  let expectedThreads=if tuning.napi.threaded:ownedEndpoints*tuning.queues.rx else:0
  check(verifiedNapiThreads==expectedThreads, "veth.napi",
    "thread allocation must match every owned receive queue")
  check(tuning.queues.rfsEntries==0 or powerOfTwo(tuning.queues.rfsEntries),
    "veth.steering.rfs","invalid per-queue table capacity")
  result[capVethQueues] = int64(ownedEndpoints) * int64(tuning.queues.rx + tuning.queues.tx)
  result[capRfsEntries] = int64(ownedEndpoints) * int64(tuning.queues.rx) * int64(tuning.queues.rfsEntries)
  result[capNapiThreads] = int64(verifiedNapiThreads)
  if tuning.queues.rfsEntries>0:
    # Linux RFS allocates a separate flow table for each configured RX
    # queue. Budget the amd64 12-byte entry including CONFIG_RFS_ACCEL,
    # conservative header allowance, and page-rounding. This is a
    # reserved storage allowance, not a claim about exact slab/vmalloc
    # overhead. The shared global socket-flow table is not our owner.
    # See include/net/rps.h (rps_dev_flow), net/core/net-sysfs.c.
    let bytes=32'i64+12'i64*int64(tuning.queues.rfsEntries)
    let perQueue=((bytes+4095'i64) div 4096'i64)*4096'i64
    result[capMemory]=int64(ownedEndpoints)*int64(tuning.queues.rx)*perQueue
  let leaves = int64(ownedEndpoints) * int64(tuning.queues.tx)
  # A non-noqueue root on a single TX queue has one leaf; an mq root
  # carries one configured leaf per active TX queue. Count each instance.
  case tuning.qdisc
  of qdNoqueue: discard
  of qdFq:
    # sch_fq allocates one rb_root (one pointer on amd64) per bucket.
    # This excludes flow nodes, skb truesize and allocator overhead.
    result[capMemory] += leaves * int64(tuning.fq.buckets) * int64(sizeof(pointer))
  of qdFqCodel:
    # Reserve the complete configured skb-memory limit per discipline,
    # even if empty at preparation. Flow arrays, transient enqueue and
    # allocator overhead need additional owner-side reservation.
    result[capMemory] += leaves * int64(tuning.fqCodel.memoryLimitBytes)

proc vethTuningSelfTest*(): bool =
  ## Pure regression tests; never query or modify the build host kernel.
  var cfg = parseJson("""{
    "queues":{"rx":2,"tx":2,"tx_queue_length":0},
    "steering":{"rps":{"cpus":[0,32,65]},"rfs":{"entries_per_rx_queue":0},
      "xps":{"cpus":[{"queue":0,"cpus":[0]},{"queue":1,"cpus":[65]}],"rx_queues":"none"}},
    "aggregation":{"gso_max_size_bytes":65536,"gso_ipv4_max_size_bytes":65536,
      "gso_max_segments":65535,"gro_max_size_bytes":65536,"gro_ipv4_max_size_bytes":65536},
    "napi":{"threaded":"disabled","gro_flush_timeout_ns":0,"defer_hard_irqs":0,"irq_suspend_timeout_ns":0},
    "qdisc":{"driver":"noqueue","fq":{"limit_packets":1024,"flow_limit_packets":64,
      "buckets":256,"quantum_bytes":3000,"initial_quantum_bytes":15000,
      "max_rate_bytes_per_second":4294967295,"pacing":true,"ce_threshold_us":false},
      "fq_codel":{"limit_packets":1024,"flows":256,"target_us":5000,"interval_us":100000,
        "quantum_bytes":1514,"memory_limit_bytes":4194304,"ecn":true,"ce_threshold_us":false}}}""")
  cfg["offload"] = newJObject()
  for feature in OffloadKind:
    cfg["offload"][offloadFields[feature]] = %(feature != ofGsoPartial)
  let t = parseLinkTuning(cfg)
  if t.queues.rx != 2 or t.queues.tx != 2 or t.fq.maxRateBytesPerSecond != high(uint32) or
      t.qdisc != qdNoqueue: return false
  var shaped = t
  shaped.qdisc = qdFq
  if qdiscValues(shaped) != [1024'u32,64,8,3000,15000,high(uint32),1,high(uint32)]: return false
  if linkReservations(shaped,4,0)[capMemory] != 16384: return false
  shaped.qdisc = qdFqCodel
  if qdiscValues(shaped) != [1024'u32,256,5000,100000,1514,4194304,1,high(uint32)]: return false
  if linkReservations(shaped,4,0)[capMemory] != 33554432: return false
  if linkReservations(t,4,0)[capMemory] != 0: return false
  var rfs=t
  rfs.queues.rfsEntries=128
  let rfsOnly=linkReservations(rfs,4,0)
  if rfsOnly[capRfsEntries]!=1024 or rfsOnly[capMemory]!=32768:return false
  rfs.qdisc=qdFqCodel
  if linkReservations(rfs,4,0)[capMemory]!=33554432+32768:return false
  rfs.napi.threaded=true
  if linkReservations(rfs,4,8)[capNapiThreads]!=8:return false
  if linkReservations(rfs,0,0)!=default(ResourceBudget):return false
  if linkReservations(default(LinkTuning),0,0)!=default(ResourceBudget):return false
  for count in [0,7,9]:
    try:
      discard linkReservations(rfs,4,count)
      return false
    except ValueError:discard
  try:
    discard linkReservations(rfs,0,1)
    return false
  except ValueError:discard
  try:
    discard linkReservations(t,4,1)
    return false
  except ValueError:discard
  let rps = resolveSteering(t.queues.rps, 2, [0,32,65], @[])
  if rps.len != 2 or bitmap(rps[0]) != "00000002,00000001,00000001": return false
  if resolveSteering(t.queues.xpsCpu, 2, [0,65], @[]) != @[@[0],@[65]]: return false
  if linkReservations(t, 4, 0)[capVethQueues] != 16: return false
  var discovery = FeatureInventory(complete:true, bitCount:17)
  for feature in OffloadKind:
    let active = feature != ofGsoPartial
    discovery.entries.add(KernelFeature(index:ord(feature), name:kernelFeatureNames[feature],
      available:true, active:active, wanted:active))
  discovery.entries.add(KernelFeature(index:16,name:"unrelated",active:true,wanted:true))
  if verifyFeatures(t.offload, discovery, true, true).changes.len != 0: return false
  discovery.entries[ord(ofGro)].active = false
  discovery.entries[ord(ofGro)].wanted = false
  let delta = planFeatures(t.offload, discovery, true, true)
  if delta.changes.len != 1 or delta.changes[0].index != ord(ofGro) or not delta.changes[0].enabled: return false
  discovery.entries[ord(ofGro)].fixed = true
  var rejected = false
  try: discard planFeatures(t.offload, discovery, true, true)
  except ValueError: rejected = true
  if not rejected: return false
  discovery.entries[ord(ofGro)].fixed = false
  discovery.entries[ord(ofGro)].active = true
  discovery.entries[ord(ofGro)].wanted = true
  # Complete registry with a different name proves partial-GSO is absent.
  discovery.entries[ord(ofGsoPartial)].name = "unrelated-two"
  if verifyFeatures(t.offload, discovery, true, true).disposition[ofGsoPartial] != fdAbsentOff: return false
  discovery.entries[ord(ofGsoPartial)].name = ""
  discovery.entries[ord(ofGsoPartial)].available = false
  if verifyFeatures(t.offload, discovery, true, true).disposition[ofGsoPartial] != fdAbsentOff: return false
  discovery.entries[ord(ofGsoPartial)].active = true
  rejected = false
  try: discard verifyFeatures(t.offload, discovery, true, true)
  except ValueError: rejected = true
  if not rejected: return false
  discovery.entries[ord(ofGsoPartial)].active = false
  discovery.complete = false
  rejected = false
  try: discard verifyFeatures(t.offload, discovery, true, true)
  except ValueError: rejected = true
  if not rejected: return false
  # An explicitly preferred feature is optional only when a complete
  # registry proves absence, unavailability or an inactive enable request.
  # Strict true/false requests remain unchanged, and a mutable preferred
  # feature still needs the kernel to accept its enable request.
  var optionalCfg=cfg.copy
  optionalCfg["offload"][offloadFields[ofGro]] = %"prefer_enabled"
  let preferred=parseLinkTuning(optionalCfg).offload
  discovery.complete=true
  discovery.entries[ord(ofGro)].name=""
  discovery.entries[ord(ofGro)].active=false
  discovery.entries[ord(ofGro)].wanted=false
  discovery.entries[ord(ofGro)].available=false
  let absent=verifyFeatures(preferred,discovery,true,true)
  if absent.disposition[ofGro]!=fdOptionalAbsent or
      optionalFeatureReport(preferred,absent)!="gro=prefer_enabled/absent":return false
  rejected=false
  try:discard verifyFeatures(t.offload,discovery,true,true)
  except ValueError:rejected=true
  if not rejected:return false
  discovery.entries[ord(ofGro)]=KernelFeature(index:ord(ofGro),
    name:kernelFeatureNames[ofGro],fixed:true)
  if verifyFeatures(preferred,discovery,true,true).disposition[ofGro]!=fdOptionalUnavailable:
    return false
  discovery.entries[ord(ofGro)].fixed=false
  discovery.entries[ord(ofGro)].available=true
  let change=planFeatures(preferred,discovery,true,true)
  if change.changes != @[FeatureChange(index:ord(ofGro),enabled:true)]:return false
  rejected=false
  try:discard verifyFeatures(preferred,discovery,true,true)
  except ValueError:rejected=true
  if not rejected:return false
  discovery.entries[ord(ofGro)].wanted=true
  if verifyFeatures(preferred,discovery,true,true).disposition[ofGro]!=fdOptionalInactive:
    return false
  discovery.entries[ord(ofGro)].active=true
  if verifyFeatures(preferred,discovery,true,true).disposition[ofGro]!=fdVerified:
    return false
  discovery.complete=false
  rejected=false
  try:discard verifyFeatures(preferred,discovery,true,true)
  except ValueError:rejected=true
  if not rejected:return false
  for key in offloadFields:
    var invalid = cfg.copy
    invalid["offload"][key] = %"default"
    rejected = false
    try: discard parseLinkTuning(invalid)
    except ValueError: rejected = true
    if not rejected: return false
  true

type
  Ipv4Pool* = object
    base*, last*: uint32
    prefix*: int
  RoutingRole* = enum rrIntercept, rrPacket, rrEgress, rrDirect
  DelegatedIpv6Prefix* = object
    enabled*: bool
    prefix*: IpAddress
    prefixLength*: int
    uplinkInterface*: string
    # Live return-route qualification is runtime broker evidence, never a Lua boolean.
  PrivateRouting* = object
    mask*: uint32
    marks*: array[RoutingRole, uint32]
    tables*, priorities*: array[RoutingRole, int]
    firstPort*, lastPort*: int
    ipv6Nat*: bool
    delegatedIpv6*: DelegatedIpv6Prefix
  TcpBuffer* = object
    minimum*, initial*, maximum*: int
  PrivateStack* = object
    ipDemux*, tcpDemux*, udpDemux*: bool
    congestionControl*: string
    ecn*, timestamps*, mtuProbing*, fastOpen*: int
    sack*, dsack*, windowScaling*, moderateReceiveBuffer*, autocorking*, slowStartAfterIdle*: bool
    notsentLowat*: uint32
    receiveBuffer*, sendBuffer*: TcpBuffer
    keepaliveTime*, keepaliveInterval*, keepaliveProbes*, udpReceiveMinimum*: int
  VethCatalog* = object
    hostPool*, transitPool*: Ipv4Pool
    maxLeases*, mtuMaximum*: int
    hostPrefix*, hostSuffix*, peerSuffix*, applicationInterface*, transitPrefix*, containerInterface*, tunnelPrefix*: string
    adaptMtu*: bool
    link*: LinkTuning
    stack*: PrivateStack
    routing*: PrivateRouting

proc cloneDelegatedIpv6Prefix*(src: DelegatedIpv6Prefix): DelegatedIpv6Prefix =
  DelegatedIpv6Prefix(
    enabled: src.enabled,
    prefix: src.prefix,
    prefixLength: src.prefixLength,
    uplinkInterface: src.uplinkInterface)

proc clonePrivateRouting*(src: PrivateRouting): PrivateRouting =
  PrivateRouting(
    mask: src.mask,
    marks: src.marks,
    tables: src.tables,
    priorities: src.priorities,
    firstPort: src.firstPort,
    lastPort: src.lastPort,
    ipv6Nat: src.ipv6Nat,
    delegatedIpv6: cloneDelegatedIpv6Prefix(src.delegatedIpv6))

proc cloneVethCatalog*(src: VethCatalog): VethCatalog =
  VethCatalog(
    hostPool: src.hostPool,
    transitPool: src.transitPool,
    maxLeases: src.maxLeases,
    mtuMaximum: src.mtuMaximum,
    hostPrefix: src.hostPrefix,
    hostSuffix: src.hostSuffix,
    peerSuffix: src.peerSuffix,
    applicationInterface: src.applicationInterface,
    transitPrefix: src.transitPrefix,
    containerInterface: src.containerInterface,
    tunnelPrefix: src.tunnelPrefix,
    adaptMtu: src.adaptMtu,
    link: src.link,
    stack: src.stack,
    routing: clonePrivateRouting(src.routing))

type
  TunnelAllocation* = object
    name*,ipv4*,ipv6*:string
    multiQueue*,tso*,uso*:bool
  UlaPrefix* = array[6,uint8]
  UlaSegment* = enum usHost,usTransit,usTunnel
  UlaPoolState* = enum
    upsUnavailable,upsDisabled,upsPending,upsRouteConflict,upsFlowUncertain,upsClear
  StackControl* = enum
    scIpDemux, scTcpDemux, scUdpDemux, scCongestionControl, scEcn,
    scSack, scDsack, scTimestamps, scWindowScaling, scMtuProbing,
    scFastOpen, scModerateReceiveBuffer, scAutocorking, scSlowStartAfterIdle,
    scNotsentLowat, scReceiveBuffer, scSendBuffer, scKeepaliveTime,
    scKeepaliveInterval, scKeepaliveProbes, scUdpReceiveMinimum

const stackControlNames*: array[StackControl,string] = [
  "ip_early_demux", "tcp_early_demux", "udp_early_demux",
  "tcp_congestion_control", "tcp_ecn", "tcp_sack", "tcp_dsack",
  "tcp_timestamps", "tcp_window_scaling", "tcp_mtu_probing", "tcp_fastopen",
  "tcp_moderate_rcvbuf", "tcp_autocorking", "tcp_slow_start_after_idle",
  "tcp_notsent_lowat", "tcp_rmem", "tcp_wmem", "tcp_keepalive_time",
  "tcp_keepalive_intvl", "tcp_keepalive_probes", "udp_rmem_min"]

proc ipv4Number(value, where: string): uint32 =
  let parts = value.split('.')
  check(parts.len == 4, where, "invalid IPv4 literal")
  for part in parts:
    check(part.len in 1..3 and part.allCharsInSet({'0'..'9'}) and
      (part.len == 1 or part[0] != '0'), where, "noncanonical IPv4 literal")
    let octet = parseInt(part)
    check(octet <= 255, where, "invalid IPv4 octet")
    result = (result shl 8) or uint32(octet)

proc privateAddress(value: uint32): bool =
  (value and 0xff000000'u32) == 0x0a000000'u32 or
  (value and 0xfff00000'u32) == 0xac100000'u32 or
  (value and 0xffff0000'u32) == 0xc0a80000'u32

proc parsePool(value, where: string): Ipv4Pool =
  let parts = value.split('/')
  check(parts.len == 2 and parts[1].len == 2 and parts[1].allCharsInSet({'0'..'9'}),
    where, "expected private canonical IPv4 CIDR")
  result.prefix = parseInt(parts[1])
  check(result.prefix in 16..30, where, "unsupported pool prefix")
  result.base = ipv4Number(parts[0], where)
  let hostMask = (1'u32 shl (32-result.prefix)) - 1
  check((result.base and hostMask) == 0, where, "CIDR contains host bits")
  result.last = result.base or hostMask
  check(privateAddress(result.base) and privateAddress(result.last), where, "pool is not private")

proc overlaps*(a,b: Ipv4Pool): bool =
  a.base <= b.last and b.base <= a.last

proc hostLeaseInterface*(catalog:VethCatalog; slot:int):string =
  check(slot>=0 and slot<catalog.maxLeases,"veth.host","invalid lease slot")
  result=catalog.hostPrefix & $slot & catalog.hostSuffix
  check(result.len in 1..15 and result.allCharsInSet({'a'..'z','0'..'9','-'}),
    "veth.host","invalid owned interface")

proc ipv4Slot(pool:Ipv4Pool; maxLeases,slot:int):tuple[gateway,application:string] =
  ## The one reserved lease slot determines both private pairs.
  check(slot in 0..<maxLeases,"veth.pool","invalid lease slot")
  let base=uint64(pool.base)+4'u64*uint64(slot)
  check(base mod 4==0 and base+3<=uint64(pool.last) and base+3<=uint64(high(uint32)),
    "veth.pool","lease slot outside configured pool")
  proc literal(n:uint64):string =
    $(n shr 24) & "." & $((n shr 16) and 255) & "." &
      $((n shr 8) and 255) & "." & $(n and 255)
  (literal(base+1),literal(base+2))

proc directIpv4Slot*(catalog:VethCatalog; slot:int):tuple[gateway,application:string] =
  ipv4Slot(catalog.hostPool,catalog.maxLeases,slot)

proc transitIpv4Slot*(catalog:VethCatalog; slot:int):tuple[gateway,application:string] =
  ipv4Slot(catalog.transitPool,catalog.maxLeases,slot)

proc parseUlaPrefix*(record:string):UlaPrefix =
  # The root-owned generated state has one canonical RFC 4193 /48
  # prefix. Invalid/missing existing state is never repaired by choosing
  # another prefix, which could orphan an older lease's addresses.
  check(record.len==13 and record.startsWith("fd") and record[^1]=='\n' and
    record[0..11].allCharsInSet({'0'..'9','a'..'f'}),
    "veth.ula","invalid persisted ULA prefix")
  for i in 0..<result.len:
    result[i]=uint8(parseHexInt(record[2*i..2*i+1]))

proc ulaPoolAddress*(prefix:UlaPrefix):IpAddress =
  check(prefix[0]==0xfd'u8,"veth.ula","no verified persistent prefix")
  var bytes:array[16,uint8]
  for i in 0..<prefix.len:bytes[i]=prefix[i]
  IpAddress(family:IpAddressFamily.IPv6,address_v6:bytes)

proc containsUla*(prefix:UlaPrefix; address:IpAddress):bool =
  if prefix[0]!=0xfd'u8 or address.family!=IpAddressFamily.IPv6:return false
  for i in 0..<prefix.len:
    if address.address_v6[i]!=prefix[i]:return false
  true

proc ulaDnsAddress*(prefix:UlaPrefix):IpAddress =
  ## One deterministic native service address in the fourth lane,
  ## outside every application, transit and tunnel /64. This is address
  ## derivation only: it is NOT evidence that H owns a live listener.
  result=ulaPoolAddress(prefix)
  result.address_v6[6]=0xc0'u8
  result.address_v6[15]=0x53'u8

proc ulaDnsMatches*(source,address:IpAddress):bool =
  if source.family!=IpAddressFamily.IPv6 or source.address_v6[0]!=0xfd'u8 or
      (source.address_v6[6] and 0xc0'u8)==0xc0'u8:return false
  var prefix:UlaPrefix
  for i in 0..<prefix.len:prefix[i]=source.address_v6[i]
  address==ulaDnsAddress(prefix)

proc ulaSlot*(catalog:VethCatalog; prefix:UlaPrefix; segment:UlaSegment;
              slot:int):tuple[gateway,application:IpAddress] =
  # Fixed disjoint 14-bit slot lanes in the persistent /48. The mapping
  # does not change if the administrator edits max_leases. The fourth
  # lane reserves the single DNS service address, never a lease slot.
  check(prefix[0]==0xfd'u8 and catalog.maxLeases in 1..16384 and
    slot in 0..<catalog.maxLeases,"veth.ula","invalid IPv6 lease slot")
  let subnet=ord(segment)*16384+slot
  var bytes:array[16,uint8]
  for i in 0..<prefix.len:bytes[i]=prefix[i]
  bytes[6]=uint8(subnet shr 8)
  bytes[7]=uint8(subnet and 255)
  bytes[15]=1
  result.gateway=IpAddress(family:IpAddressFamily.IPv6,address_v6:bytes)
  bytes[15]=2
  result.application=IpAddress(family:IpAddressFamily.IPv6,address_v6:bytes)

proc ulaSlotSelfTest*():bool =
  let prefix=parseUlaPrefix("fd123456789a\n")
  let c=VethCatalog(maxLeases:16384)
  let h=ulaSlot(c,prefix,usHost,0)
  let e=ulaSlot(c,prefix,usTransit,0)
  let t=ulaSlot(c,prefix,usTunnel,16383)
  if ulaPoolAddress(prefix)!=parseIpAddress("fd12:3456:789a::") or
      not containsUla(prefix,h.application) or not containsUla(prefix,t.application) or
      containsUla(prefix,parseIpAddress("fd12:3456:789b::2")) or
      containsUla(prefix,parseIpAddress("10.0.0.2")) or
      h.gateway!=parseIpAddress("fd12:3456:789a::1") or
      h.application!=parseIpAddress("fd12:3456:789a::2") or
      e.application!=parseIpAddress("fd12:3456:789a:4000::2") or
      t.application!=parseIpAddress("fd12:3456:789a:bfff::2") or
      ulaSlot(VethCatalog(maxLeases:1),prefix,usTransit,0)!=e or
      ulaDnsAddress(prefix)!=parseIpAddress("fd12:3456:789a:c000::53") or
      not ulaDnsMatches(h.application,ulaDnsAddress(prefix)) or
      not ulaDnsMatches(t.application,ulaDnsAddress(prefix)) or
      ulaDnsMatches(h.application,e.gateway) or
      ulaDnsMatches(h.application,parseIpAddress("fd12:3456:789b:c000::53")) or
      ulaDnsMatches(ulaDnsAddress(prefix),ulaDnsAddress(prefix)):return false
  try:discard parseUlaPrefix("fc123456789a\n")
  except ValueError:return true
  false

proc egressInterfaces*(catalog:VethCatalog; slot:int):tuple[app,uplink:string] =
  check(slot in 0..<catalog.maxLeases,"veth.transit","invalid lease slot")
  result=(catalog.transitPrefix & $slot,catalog.hostPrefix & $slot & catalog.peerSuffix)
  check(result.app.len in 1..15 and result.uplink.len in 1..15 and
    result.app!=result.uplink and result.app!="lo" and result.uplink!="lo" and
    result.app.allCharsInSet({'a'..'z','0'..'9','-'}) and
    result.uplink.allCharsInSet({'a'..'z','0'..'9','-'}),
    "veth.transit","private interface name collision")

proc tunnelSlot*(catalog:VethCatalog; slot:int; ipv4Ready,ipv6Ready:bool;
                 transit6:IpAddress):TunnelAllocation =
  ## One nonpersistent TUN belongs to this exact lease. IPv4 reserves
  ## the second disjoint /30; IPv6 uses the persistent usTunnel lane.
  ## HEV configures a host address (/32 or /128), not a new veth pair.
  check(slot in 0..<catalog.maxLeases and catalog.maxLeases<=16384 and
    (ipv4Ready or ipv6Ready),"veth.tunnel","invalid reserved lease slot or family")
  let links=egressInterfaces(catalog,slot)
  result.name=catalog.tunnelPrefix & $slot
  check(result.name.len in 1..15 and result.name!="lo" and
    result.name!=links.app and result.name!=links.uplink and
    result.name.allCharsInSet({'a'..'z','0'..'9','-'}),"veth.tunnel","private tunnel interface collision")
  if ipv4Ready:
    result.ipv4=ipv4Slot(catalog.transitPool,2*catalog.maxLeases,
      catalog.maxLeases+slot).application
  if ipv6Ready:
    check(transit6.family==IpAddressFamily.IPv6,"veth.tunnel","missing lease ULA identity")
    var prefix:UlaPrefix
    for i in 0..<prefix.len:prefix[i]=transit6.address_v6[i]
    let transitSlot = ulaSlot(catalog,prefix,usTransit,slot)
    check(transitSlot.application==transit6,
      "veth.tunnel","foreign IPv6 transit identity")
    let tunnelUla = ulaSlot(catalog,prefix,usTunnel,slot)
    result.ipv6= $tunnelUla.application

proc tunnelSlotSelfTest*():bool =
  result = false
  let catalog=VethCatalog(transitPool:parsePool("172.31.240.0/28","test"),maxLeases:2,
    transitPrefix:"mn",hostPrefix:"mv",peerSuffix:"e",tunnelPrefix:"mt")
  let prefix=parseUlaPrefix("fd123456789a\n")
  let a=ulaSlot(catalog,prefix,usTransit,0).application
  let b=ulaSlot(catalog,prefix,usTransit,1).application
  let first=tunnelSlot(catalog,0,true,false,default(IpAddress))
  let second=tunnelSlot(catalog,1,true,true,b)
  if first.name!="mt0" or second.name!="mt1" or first.ipv4!="172.31.240.10" or
      first.ipv6.len!=0 or second.ipv4!="172.31.240.14" or
      second.ipv6!="fd12:3456:789a:8001::2" or
      transitIpv4Slot(catalog,1).application!="172.31.240.6":return false
  let small = VethCatalog(transitPool: parsePool("172.31.240.0/29", "test"), maxLeases: 2,
    transitPrefix: "mn", hostPrefix: "mv", peerSuffix: "e", tunnelPrefix: "mt")
  let only6=tunnelSlot(small,0,false,true,a)
  if only6.ipv4.len!=0 or only6.ipv6!="fd12:3456:789a:8000::2":return false
  var rejected=false
  try:discard tunnelSlot(small,0,true,false,default(IpAddress))
  except ValueError:rejected=true
  if not rejected:return false
  rejected=false
  try:discard tunnelSlot(catalog,0,false,true,b)
  except ValueError:rejected=true
  if not rejected:return false
  rejected=false
  try:discard tunnelSlot(catalog,0,false,false,a)
  except ValueError:rejected=true
  result = rejected

proc poolPrefix*(pool:Ipv4Pool):string =
  check(pool.prefix in 1..32 and pool.base<=pool.last,"veth.pool","invalid pool")
  let width=32-pool.prefix
  let size=1'u64 shl width
  check(uint64(pool.base) mod size==0 and
    uint64(pool.base)+size-1==uint64(pool.last),"veth.pool","invalid pool boundaries")
  $(pool.base shr 24) & "." & $((pool.base shr 16) and 255) & "." &
    $((pool.base shr 8) and 255) & "." & $(pool.base and 255) & "/" & $pool.prefix

proc containsIpv4*(pool: Ipv4Pool; address: string): bool =
  let n = ipv4Number(address, "veth address")
  n >= pool.base and n <= pool.last

proc interfaceName(node: JsonNode; field, where: string; maximum = 15): string =
  result = fieldText(node, field, where, maximum)
  check(result[0] in {'a'..'z'} and result.allCharsInSet({'a'..'z','0'..'9'}) and
    result != "lo", where & "." & field, "invalid owned interface name")

proc suffixName(node: JsonNode; field, where: string): string =
  result = fieldText(node, field, where, 10)
  check(result.len >= 2 and result[0] == '-' and result[1] in {'a'..'z'} and
    result[1..^1].allCharsInSet({'a'..'z','0'..'9'}), where & "." & field, "invalid interface suffix")

proc parseRouting(node: JsonNode): PrivateRouting =
  const path = "veth.routing"
  shape(node, path, ["marks","tables","priorities","listeners","uplink"])
  const roles: array[RoutingRole,string] = ["intercept","packet","egress","direct"]
  shape(node["marks"], path & ".marks", ["mask","intercept","egress","packet","direct"])
  shape(node["tables"], path & ".tables", roles)
  shape(node["priorities"], path & ".priorities", roles)
  result.mask = uint32(integer(node["marks"], "mask", path & ".marks", 1, int(high(uint32))))
  var usedMarks = initHashSet[uint32]()
  var usedTables, usedPriorities: HashSet[int]
  usedTables = initHashSet[int]()
  usedPriorities = initHashSet[int]()
  for role in RoutingRole:
    let name = roles[role]
    let mark = uint32(integer(node["marks"],name,path & ".marks",1,int(high(uint32))))
    check((mark and not result.mask) == 0 and mark notin usedMarks, path & ".marks", "mark collision or outside mask")
    usedMarks.incl(mark)
    result.marks[role] = mark
    let table = integer(node["tables"],name,path & ".tables",1,int(high(uint32)))
    check(table notin 253..255 and table notin usedTables, path & ".tables", "reserved or duplicate table")
    usedTables.incl(table)
    result.tables[role] = table
    let priority = integer(node["priorities"],name,path & ".priorities",1,32765)
    check(priority notin usedPriorities, path & ".priorities", "duplicate priority")
    usedPriorities.incl(priority)
    result.priorities[role] = priority
  shape(node["listeners"],path & ".listeners",["first_port","last_port"])
  result.firstPort = integer(node["listeners"],"first_port",path & ".listeners",1024,65535)
  result.lastPort = integer(node["listeners"],"last_port",path & ".listeners",result.firstPort,65535)
  shape(node["uplink"],path & ".uplink",["selection","ipv4_nat","ipv6_nat"],["ipv6_delegation"])
  discard enumField(node["uplink"],"selection",path & ".uplink",["route"])
  discard enumField(node["uplink"],"ipv4_nat",path & ".uplink",["masquerade"])
  result.ipv6Nat = enumField(node["uplink"],"ipv6_nat",path & ".uplink",["disabled","masquerade"]) == "masquerade"
  if node["uplink"].hasKey("ipv6_delegation"):
    let d = node["uplink"]["ipv6_delegation"]
    let dp = path & ".uplink.ipv6_delegation"
    shape(d,dp,["enabled"],["prefix","prefix_length","uplink_interface"])
    result.delegatedIpv6.enabled = boolean(d,"enabled",dp)
    if result.delegatedIpv6.enabled:
      check(not result.ipv6Nat, dp, "cannot enable both NAT66 masquerade and delegated global IPv6")
      let rawPrefix = fieldText(d,"prefix",dp,64)
      let parsed = try: parseIpAddress(rawPrefix)
        except ValueError: reject(dp & ".prefix","invalid IPv6 prefix")
      check(parsed.family == IpAddressFamily.IPv6 and
        (parsed.address_v6[0] and 0xe0'u8) == 0x20'u8,
        dp & ".prefix","delegated prefix must be global unicast 2000::/3")
      let bits = integer(d,"prefix_length",dp,48,60)
      var masked = parsed.address_v6
      for i in 0..15:
        let bitStart = i * 8
        if bitStart >= bits:
          masked[i] = 0'u8
        elif bitStart + 8 > bits:
          let keep = bits - bitStart
          let m = uint8(0xff'u16 shl (8 - keep))
          masked[i] = masked[i] and m
      check(masked == parsed.address_v6, dp & ".prefix", "delegated prefix has non-zero host bits")
      result.delegatedIpv6.prefix = parsed
      result.delegatedIpv6.prefixLength = bits
      if d.hasKey("uplink_interface"):
        let iface = fieldText(d,"uplink_interface",dp,15)
        check(iface notin ["lo",".",".."] and iface.allCharsInSet({'a'..'z','A'..'Z','0'..'9','-','_','.'}),
          dp & ".uplink_interface","invalid uplink interface name")
        result.delegatedIpv6.uplinkInterface = iface

proc delegatedPrefixActive*(delegated: DelegatedIpv6Prefix): bool =
  delegated.enabled and
    delegated.prefix.family == IpAddressFamily.IPv6 and
    (delegated.prefix.address_v6[0] and 0xe0'u8) == 0x20'u8 and
    delegated.prefixLength in 48..60

proc delegatedPrefixCidr*(delegated: DelegatedIpv6Prefix): string =
  check(delegatedPrefixActive(delegated),"veth.routing.ipv6_delegation","inactive delegated prefix")
  $delegated.prefix & "/" & $delegated.prefixLength

proc containsDelegated*(delegated: DelegatedIpv6Prefix; ip: IpAddress): bool =
  if not delegatedPrefixActive(delegated) or ip.family != IpAddressFamily.IPv6: return false
  let fullBytes = delegated.prefixLength div 8
  for i in 0..<fullBytes:
    if ip.address_v6[i] != delegated.prefix.address_v6[i]: return false
  let rem = delegated.prefixLength mod 8
  if rem > 0:
    let m = uint8(0xff'u16 shl (8 - rem))
    if (ip.address_v6[fullBytes] and m) != (delegated.prefix.address_v6[fullBytes] and m):
      return false
  true

proc delegatedSlot*(delegated: DelegatedIpv6Prefix; segment: UlaSegment;
                    slot: int): tuple[gateway, application: IpAddress] =
  ## Allocate a non-overlapping /64 under an authenticated delegated global prefix.
  check(delegatedPrefixActive(delegated) and slot in 0..4095,
    "veth.routing.ipv6_delegation","invalid delegated prefix or slot")
  let capacity = 1 shl (64 - delegated.prefixLength)
  let laneStride = capacity div 3
  check(laneStride > 0 and slot < laneStride,
    "veth.routing.ipv6_delegation","delegated prefix capacity exhausted for slot")
  let subnet = uint32(ord(segment) * laneStride + slot)
  var bytes = delegated.prefix.address_v6
  let existing = (uint32(bytes[6]) shl 8) or uint32(bytes[7])
  let combined = existing or subnet
  bytes[6] = uint8((combined shr 8) and 0xff'u32)
  bytes[7] = uint8(combined and 0xff'u32)
  for i in 8..15: bytes[i] = 0'u8
  bytes[15] = 1'u8
  result.gateway = IpAddress(family: IpAddressFamily.IPv6, address_v6: bytes)
  bytes[15] = 2'u8
  result.application = IpAddress(family: IpAddressFamily.IPv6, address_v6: bytes)

proc marked*(routing: PrivateRouting; old: uint32; role: RoutingRole): uint32 =
  (old and not routing.mask) or routing.marks[role]

proc parseBuffer(node: JsonNode; where: string): TcpBuffer =
  shape(node, where, ["minimum_bytes","initial_bytes","maximum_bytes"])
  result.minimum = integer(node,"minimum_bytes",where,1,16777216)
  result.initial = integer(node,"initial_bytes",where,result.minimum,16777216)
  result.maximum = integer(node,"maximum_bytes",where,result.initial,16777216)

proc parseStack(node: JsonNode): PrivateStack =
  const path = "veth.namespace_tuning"
  shape(node,path,["demux","tcp","udp"])
  let d = node["demux"]
  shape(d,path & ".demux",["ip","tcp","udp"])
  result.ipDemux = boolean(d,"ip",path & ".demux")
  result.tcpDemux = boolean(d,"tcp",path & ".demux")
  result.udpDemux = boolean(d,"udp",path & ".demux")
  let t = node["tcp"]
  const tp = path & ".tcp"
  shape(t,tp,["congestion_control","ecn","sack","dsack","timestamps","window_scaling",
    "mtu_probing","fast_open","moderate_receive_buffer","autocorking","slow_start_after_idle",
    "notsent_lowat_bytes","receive_buffer","send_buffer","keepalive_time_seconds",
    "keepalive_interval_seconds","keepalive_probes"])
  result.congestionControl = fieldText(t,"congestion_control",tp,15)
  check(validName(result.congestionControl) and result.congestionControl notin ["default","inherit"],
    tp & ".congestion_control","explicit named algorithm required")
  result.ecn = integer(t,"ecn",tp,0,5)
  result.sack = boolean(t,"sack",tp)
  result.dsack = boolean(t,"dsack",tp)
  check(not result.dsack or result.sack,tp,"DSACK requires SACK")
  result.timestamps = integer(t,"timestamps",tp,0,2)
  result.windowScaling = boolean(t,"window_scaling",tp)
  result.mtuProbing = integer(t,"mtu_probing",tp,0,2)
  case enumField(t,"fast_open",tp,["disabled","client","server","both"])
  of "disabled": result.fastOpen = 0
  of "client": result.fastOpen = 1
  of "server": result.fastOpen = 2
  else: result.fastOpen = 3
  result.moderateReceiveBuffer = boolean(t,"moderate_receive_buffer",tp)
  result.autocorking = boolean(t,"autocorking",tp)
  result.slowStartAfterIdle = boolean(t,"slow_start_after_idle",tp)
  result.notsentLowat = uint32(integer(t,"notsent_lowat_bytes",tp,0,int(high(uint32))))
  result.receiveBuffer = parseBuffer(t["receive_buffer"],tp & ".receive_buffer")
  result.sendBuffer = parseBuffer(t["send_buffer"],tp & ".send_buffer")
  result.keepaliveTime = integer(t,"keepalive_time_seconds",tp,1,86400)
  result.keepaliveInterval = integer(t,"keepalive_interval_seconds",tp,1,86400)
  result.keepaliveProbes = integer(t,"keepalive_probes",tp,1,127)
  shape(node["udp"],path & ".udp",["receive_buffer_minimum_bytes"])
  result.udpReceiveMinimum = integer(node["udp"],"receive_buffer_minimum_bytes",path & ".udp",1,16777216)

proc stackValues*(s: PrivateStack): array[StackControl,string] =
  ## Exact fixed net.ipv4 controls; no arbitrary sysctl name or value.
  ## The namespace-bound adapter must prove each control's scope/ABI
  ## and read back all writes before releasing any traffic.
  proc bit(v: bool): string = (if v: "1" else: "0")
  proc triplet(v: TcpBuffer): string = $v.minimum & " " & $v.initial & " " & $v.maximum
  [bit(s.ipDemux),bit(s.tcpDemux),bit(s.udpDemux),s.congestionControl,$s.ecn,
   bit(s.sack),bit(s.dsack),$s.timestamps,bit(s.windowScaling),$s.mtuProbing,
   $s.fastOpen,bit(s.moderateReceiveBuffer),bit(s.autocorking),bit(s.slowStartAfterIdle),
   $s.notsentLowat,triplet(s.receiveBuffer),triplet(s.sendBuffer),$s.keepaliveTime,
   $s.keepaliveInterval,$s.keepaliveProbes,$s.udpReceiveMinimum]

proc parseVethCatalog*(node: JsonNode; bounds: ParserBounds): VethCatalog =
  const path = "veth"
  validateBounds(node,bounds,path)
  shape(node,path,["schema","host","application","transit","mtu","offload","queues",
    "steering","aggregation","napi","qdisc","namespace_tuning","container","namespaces","routing","tunnel"])
  schema(node,path)
  let host = node["host"]
  shape(host,path & ".host",["ipv4_cidr","max_leases","interface_prefix","interface_suffix","peer_suffix"])
  result.hostPool = parsePool(fieldText(host,"ipv4_cidr",path & ".host"),path & ".host.ipv4_cidr")
  result.maxLeases = integer(host,"max_leases",path & ".host",1,16384)
  check(uint64(result.maxLeases)*4 <= uint64(result.hostPool.last)-uint64(result.hostPool.base)+1,
    path & ".host","physical lease pool too small")
  result.hostPrefix = interfaceName(host,"interface_prefix",path & ".host")
  result.hostSuffix = suffixName(host,"interface_suffix",path & ".host")
  result.peerSuffix = suffixName(host,"peer_suffix",path & ".host")
  check(result.hostSuffix != result.peerSuffix,path & ".host","interface suffix collision")
  let slotWidth = ($(result.maxLeases-1)).len
  for suffix in [result.hostSuffix,result.peerSuffix]:
    check(result.hostPrefix.len+slotWidth+suffix.len <= 15,path & ".host","interface name exceeds IFNAMSIZ")
  shape(node["application"],path & ".application",["interface"])
  result.applicationInterface = interfaceName(node["application"],"interface",path & ".application")
  let transit = node["transit"]
  const tr = path & ".transit"
  shape(transit,tr,["ipv4_cidr","ipv4_prefix_length","ipv6_allocation","ipv6_prefix_length",
    "interface_prefix","ipv6_host_prefix_length"])
  result.transitPool = parsePool(fieldText(transit,"ipv4_cidr",tr),tr & ".ipv4_cidr")
  check(not overlaps(result.hostPool,result.transitPool),tr,"host and transit pools overlap")
  check(uint64(result.maxLeases)*4<=uint64(result.transitPool.last)-uint64(result.transitPool.base)+1,
    tr,"transit pool cannot address every reserved lease slot")
  discard integer(transit,"ipv4_prefix_length",tr,30,30)
  discard enumField(transit,"ipv6_allocation",tr,["persistent_ula"])
  discard integer(transit,"ipv6_prefix_length",tr,64,64)
  discard integer(transit,"ipv6_host_prefix_length",tr,48,48)
  result.transitPrefix = interfaceName(transit,"interface_prefix",tr,8)
  for slot in 0..<result.maxLeases:discard egressInterfaces(result,slot)
  shape(node["mtu"],path & ".mtu",["maximum","adapt_to_uplink"])
  result.mtuMaximum = integer(node["mtu"],"maximum",path & ".mtu",576,65535)
  result.adaptMtu = boolean(node["mtu"],"adapt_to_uplink",path & ".mtu")
  result.link = parseLinkTuning(node)
  verifyAggregationMtu(result.link.aggregation,result.mtuMaximum)
  result.stack = parseStack(node["namespace_tuning"])
  shape(node["container"],path & ".container",["interface"])
  result.containerInterface = interfaceName(node["container"],"interface",path & ".container")
  shape(node["tunnel"],path & ".tunnel",["interface_prefix"])
  result.tunnelPrefix = interfaceName(node["tunnel"],"interface_prefix",path & ".tunnel",8)
  check(result.transitPrefix != result.tunnelPrefix,path,"transit/tunnel prefix collision")
  result.routing = parseRouting(node["routing"])

proc stackSelfTest*(): bool =
  let s = parseStack(parseJson("""{"demux":{"ip":true,"tcp":true,"udp":false},
    "tcp":{"congestion_control":"bbr","ecn":3,"sack":true,"dsack":true,
    "timestamps":1,"window_scaling":true,"mtu_probing":1,"fast_open":"client",
    "moderate_receive_buffer":true,"autocorking":true,"slow_start_after_idle":true,
    "notsent_lowat_bytes":4294967295,"receive_buffer":{"minimum_bytes":4096,
    "initial_bytes":131072,"maximum_bytes":6291456},"send_buffer":{"minimum_bytes":4096,
    "initial_bytes":16384,"maximum_bytes":4194304},"keepalive_time_seconds":7200,
    "keepalive_interval_seconds":75,"keepalive_probes":9},"udp":{"receive_buffer_minimum_bytes":4096}}"""))
  let values = stackValues(s)
  if values[scEcn] != "3" or values[scFastOpen] != "1" or values[scUdpDemux] != "0" or
    values[scReceiveBuffer] != "4096 131072 6291456" or values[scNotsentLowat] != "4294967295": return false
  let host = parsePool("10.203.0.0/23","fixture")
  let transit = parsePool("172.31.240.0/20","fixture")
  if overlaps(host,transit) or not containsIpv4(host,"10.203.1.255"): return false
  let r = parseRouting(parseJson("""{"marks":{"mask":16711680,"intercept":65536,
    "egress":131072,"packet":196608,"direct":262144},"tables":{"intercept":17001,"packet":17002,
    "egress":17003,"direct":17004},"priorities":{"intercept":17001,"packet":17002,"egress":17003,
    "direct":17004},"listeners":{"first_port":20000,"last_port":24999},
    "uplink":{"selection":"route","ipv4_nat":"masquerade","ipv6_nat":"disabled"}}"""))
  if marked(r,0xabfe0123'u32,rrPacket) != 0xab030123'u32: return false
  var rejected = false
  try: discard parsePool("10.203.0.1/23","fixture")
  except ValueError: rejected = true
  if not rejected: return false
  rejected = false
  try: discard parseBuffer(parseJson("""{"minimum_bytes":4096,"initial_bytes":1,"maximum_bytes":4096}"""),"fixture")
  except ValueError: rejected = true
  rejected
