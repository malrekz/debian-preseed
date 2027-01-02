## Pure schema-2 transport resolution. No authority to launch or permit traffic.
## The broker must additionally authenticate the owner, compile the selected
## firewall policy and verify kernel/service capability under a closed gate.
## A strategy is data, a driver is a finite native implementation capability.
when not defined(linux) or not defined(amd64):
  {.error: "managed-network transport is amd64/Linux only".}

import std/[algorithm, json, sets, strutils, tables]

type
  DriverKind* = enum
    dkTproxy, dkTunnel, dkDirect, dkFast, dkTor
  TopologyKind* = enum
    tkIsolated, tkHost, tkApplicationHost, tkApplicationEgressHost
  OwnerKind* = enum
    okBroker, okContainer, okTor
  SharingKind* = enum
    skLease, skIdentityGeneration
  FamilyReadiness* = enum
    frRequired, frOptional, frDisabled
  ChannelKind* = enum
    channelTcp, channelUdp, channelIcmp
  ResourceKind* = enum
    capLeases, capInstances, capTcpSessions, capUdpAssociations, capSessions,
    capFlows, capReservedFds, capMemory, capWorkers, capProcesses, capNewSessions,
    capPending, capVethQueues, capNapiThreads, capRfsEntries, capBpfLinks,
    capBpfMapEntries, capBpfMemory, capRxBytes, capTxBytes, capRxPackets, capTxPackets
  ResourceBudget* = array[ResourceKind, int64]
  CpuPolicy* = object
    weight*,periodUs*:int
    quotaUs*:int64 # zero encodes the explicit kernel "max" token, never an omitted value
    burstUs*:int64 # zero disables burst credit; positive requires finite quota
  CpuInfrastructureRole* = enum
    cpuBroker,cpuDns,cpuProbe,cpuProxy,cpuEngine
  Topology* = object
    kind*: TopologyKind
    owner*: OwnerKind
    sharing*: SharingKind
  Channel* = object
    enabled*: bool
    strategy*: string
  FlowtableRequest* = object
    enabled*, tcp*, udp*: bool
  HevOptions* = object
    receiveBufferBytes*, copyBuffers*, connectMs*, tcpIdleMs*, udpIdleMs*: int
    logLevel*: string
    fastOpen*, multiQueue*, tso*, uso*: bool
    tcpBufferBytes*, newSessionTimeoutMs*: int
  TcpSocketTuning* = object
    congestionControl*: string
    nodelay*: bool
    notsentLowatBytes*: int
  BackendStrategy* = object
    driver*: DriverKind
    available*: bool
    processes*, workers*: int
    adaptiveWorkers*: bool
    cpuAffinity*: seq[int] # empty = explicitly selected auto pool; otherwise exact permitted CPU IDs
    hev*: HevOptions
    socketTuning*: TcpSocketTuning
  NetworkProfile* = object
    enabled*: bool
    namespace*, limitsClass*, firewall*: string
    ipv4*, ipv6*: FamilyReadiness
    channels*: array[ChannelKind, Channel]
    dns*: bool
    flowtable*: FlowtableRequest
  ParserBounds* = object
    maxFileBytes*, maxSnapshotBytes*, maxFiles*, maxIdentities*: int
    maxProfiles*, maxBackends*, maxRules*, maxDepth*, maxStringBytes*: int
  Lifecycle* = object
    prepareMs*, commitMs*, rollbackMs*, retainedGenerations*: int
    admissionMs*, drainMs*, stopMs*, startMs*, probeMs*: int
    maxAttempts*, initialDelayMs*, maximumDelayMs*, recoveryWindowMs*: int
    routeDebounceMs*, resumeMs*: int
  TransportCatalog* = object
    enabled*: bool
    bounds*: ParserBounds
    lifecycle*: Lifecycle
    ipv4*, ipv6*: FamilyReadiness
    topologies*: Table[string, Topology]
    strategies*: Table[string, BackendStrategy]
    profiles*: Table[string, NetworkProfile]
    firewallNames: Table[string, bool]
    classes*: Table[string, ResourceBudget]
    classCpu*: Table[string,CpuPolicy]
    cpu*:array[CpuInfrastructureRole,CpuPolicy]
    memoryHigh*:array[CpuInfrastructureRole,int64] # zero encodes max, not a byte ceiling
    defaultClass*: string
    globalLimits*, perUid*: ResourceBudget
  ProfileSelectors* = object
    network*: string
    disabled*, forbidProxy*: bool
  EngineGroup* = object
    strategy*: string
    channels*: set[ChannelKind]
    backend*: BackendStrategy
  TransportSelection* = object
    selectors*: ProfileSelectors
    profile*: NetworkProfile
    topology*: Topology
    groups*: seq[EngineGroup]
    selectedBackends*: array[ChannelKind, BackendStrategy]
    needsPrivateProxy*: bool
    minimumReservation*: ResourceBudget
    attachmentMinimumReservation*: ResourceBudget
    classLimits*: ResourceBudget
    workloadCpu*:CpuPolicy

const
  resourceFields: array[ResourceKind, string] = [
    "leases", "instances", "tcp_sessions", "udp_associations", "sessions",
    "flows", "reserved_fds", "memory_bytes", "workers", "processes",
    "new_sessions_per_second", "pending", "veth_queues", "napi_threads",
    "rfs_entries", "bpf_links", "bpf_map_entries", "bpf_memory_bytes",
    "rx_bytes_per_second", "tx_bytes_per_second", "rx_packets_per_second", "tx_packets_per_second"]
  trafficRateCaps* = {capRxBytes, capTxBytes, capRxPackets, capTxPackets}
  workloadRateCaps* = trafficRateCaps + {capNewSessions}
  maxExactInteger = 9007199254740991'i64
  # Linux CFS runtime ceiling (MAX_BW, BW_SHIFT=20), in microseconds.
  maxCpuQuotaUs* = 17592186044415'i64
  cpuRoleNames:array[CpuInfrastructureRole,string] = ["broker","dns","probe","proxy","engine"]

proc reject*(where, reason: string) {.noreturn.} =
  raise newException(ValueError, "managed-network schema 2: " & where & ": " & reason)

template check*(condition: bool; where, reason: string) =
  if not (condition): reject(where, reason)

proc shape*(node: JsonNode; where: string; required, optional: openArray[string]) =
  check(node != nil and node.kind == JObject, where, "expected object")
  check(node.len >= required.len and node.len <= required.len + optional.len, where, "invalid field count")
  for key in required:
    check(node.hasKey(key), where & "." & key, "missing field")
  if node.len > required.len:
    for key in node.keys:
      check(key in required or key in optional, where & "." & key, "unknown field")

proc shape*(node: JsonNode; where: string; required: openArray[string]) =
  check(node != nil and node.kind == JObject, where, "expected object")
  check(node.len == required.len, where, "invalid field count")
  for key in required:
    check(node.hasKey(key), where & "." & key, "missing field")

proc fieldInt(node: JsonNode; key, where: string; low, high: int64): int64 =
  check(node != nil and node.kind == JObject, where & "." & key, "expected integer")
  let item = node.getOrDefault(key)
  check(item != nil and item.kind == JInt, where & "." & key, "expected integer")
  result = int64(item.getBiggestInt())
  check(result >= low and result <= high, where & "." & key, "outside supported range")

proc integer*(node: JsonNode; key, where: string; low, high: int): int =
  int(fieldInt(node, key, where, int64(low), int64(high)))

proc boolean*(node: JsonNode; key, where: string): bool =
  check(node != nil and node.kind == JObject, where & "." & key, "expected boolean")
  let item = node.getOrDefault(key)
  check(item != nil and item.kind == JBool, where & "." & key, "expected boolean")
  item.getBool()

proc fieldText*(node: JsonNode; key, where: string; maximum = 4096): string =
  check(node != nil and node.kind == JObject, where & "." & key, "expected string")
  let item = node.getOrDefault(key)
  check(item != nil and item.kind == JString, where & "." & key, "expected string")
  result = item.getStr()
  check(result.len in 1..maximum, where & "." & key, "invalid string length")
  for ch in result:
    check(ord(ch) >= 32 and ord(ch) != 127, where & "." & key, "control character")

proc validName*(name: string): bool =
  const alphaNumeric = {'A'..'Z', 'a'..'z', '0'..'9'}
  name.len in 1..64 and name[0] in alphaNumeric and
    name.allCharsInSet(alphaNumeric + {'_', '-'})

proc nameField*(node: JsonNode; key, where: string): string =
  result = fieldText(node, key, where, 64)
  check(validName(result), where & "." & key, "invalid identifier")

proc enumField*(node: JsonNode; key, where: string; values: openArray[string]): string =
  result = fieldText(node, key, where, 64)
  check(result in values, where & "." & key, "unsupported value")

proc registry*(node: JsonNode; where: string; limit: int; allowEmpty = false) =
  check(node != nil and node.kind == JObject, where, "expected named registry")
  check(node.len <= limit and (allowEmpty or node.len > 0), where, "invalid registry size")
  for name, value in node:
    check(validName(name), where, "invalid registry identifier")
    check(value.kind == JObject, where & "." & name, "expected object")

proc schema*(node: JsonNode; where: string) =
  discard integer(node, "schema", where, 2, 2)

proc family(node: JsonNode; key: string; path="defaults.families"): FamilyReadiness =
  case enumField(node, key, path, ["required", "optional", "disabled"])
  of "required": frRequired
  of "optional": frOptional
  else: frDisabled

proc parseDefaults(node: JsonNode; catalog: var TransportCatalog) =
  const where = "defaults"
  shape(node, where, ["schema", "enabled", "configuration", "families", "lifecycle"])
  schema(node, where)
  catalog.enabled = boolean(node, "enabled", where)
  let c = node["configuration"]
  const cp = "defaults.configuration"
  shape(c, cp, ["max_file_bytes", "max_snapshot_bytes", "max_files", "max_identities",
    "max_profiles", "max_backends", "max_rules", "max_depth", "max_string_bytes"])
  catalog.bounds = ParserBounds(
    maxFileBytes: integer(c, "max_file_bytes", cp, 1, 65536),
    maxSnapshotBytes: integer(c, "max_snapshot_bytes", cp, 1, 4194304),
    maxFiles: integer(c, "max_files", cp, 8, 128),
    maxIdentities: integer(c, "max_identities", cp, 1, 96),
    maxProfiles: integer(c, "max_profiles", cp, 1, 64),
    maxBackends: integer(c, "max_backends", cp, 1, 32),
    maxRules: integer(c, "max_rules", cp, 1, 4096),
    maxDepth: integer(c, "max_depth", cp, 1, 20),
    maxStringBytes: integer(c, "max_string_bytes", cp, 1, 4096))
  let f = node["families"]
  shape(f, "defaults.families", ["ipv4", "ipv6"])
  catalog.ipv4 = family(f, "ipv4")
  catalog.ipv6 = family(f, "ipv6")
  let life = node["lifecycle"]
  shape(life, "defaults.lifecycle", ["transaction", "lease", "data_plane", "recovery", "events"])
  let tx = life["transaction"]
  let lease = life["lease"]
  let plane = life["data_plane"]
  let rec = life["recovery"]
  let events = life["events"]
  const tp = "defaults.lifecycle.transaction"
  const lp = "defaults.lifecycle.lease"
  const dp = "defaults.lifecycle.data_plane"
  const rp = "defaults.lifecycle.recovery"
  const ep = "defaults.lifecycle.events"
  shape(tx, tp, ["prepare_timeout_ms", "commit_timeout_ms",
    "rollback_timeout_ms", "retained_generations"])
  shape(lease, lp, ["admission_timeout_ms", "drain_timeout_ms", "stop_timeout_ms"])
  shape(plane, dp, ["start_timeout_ms", "probe_timeout_ms"])
  shape(rec, rp, ["max_attempts", "initial_delay_ms", "maximum_delay_ms", "window_ms"])
  shape(events, ep, ["route_debounce_ms", "resume_timeout_ms"])
  catalog.lifecycle = Lifecycle(
    prepareMs: integer(tx, "prepare_timeout_ms", tp, 1, 300000),
    commitMs: integer(tx, "commit_timeout_ms", tp, 1, 300000),
    rollbackMs: integer(tx, "rollback_timeout_ms", tp, 1, 300000),
    retainedGenerations: integer(tx, "retained_generations", tp, 1, 16),
    admissionMs: integer(lease, "admission_timeout_ms", lp, 1, 300000),
    drainMs: integer(lease, "drain_timeout_ms", lp, 1, 300000),
    stopMs: integer(lease, "stop_timeout_ms", lp, 1, 300000),
    startMs: integer(plane, "start_timeout_ms", dp, 1, 300000),
    probeMs: integer(plane, "probe_timeout_ms", dp, 1, 300000),
    maxAttempts: integer(rec, "max_attempts", rp, 1, 32),
    initialDelayMs: integer(rec, "initial_delay_ms", rp, 1, 300000),
    maximumDelayMs: integer(rec, "maximum_delay_ms", rp, 1, 300000),
    recoveryWindowMs: integer(rec, "window_ms", rp, 1, 300000),
    routeDebounceMs: integer(events, "route_debounce_ms", ep, 1, 300000),
    resumeMs: integer(events, "resume_timeout_ms", ep, 1, 300000))
  check(catalog.lifecycle.initialDelayMs <= catalog.lifecycle.maximumDelayMs and
    catalog.lifecycle.maximumDelayMs <= catalog.lifecycle.recoveryWindowMs, rp,
    "recovery delays are not ordered")

proc validateBounds*(node: JsonNode; bounds: ParserBounds; where: string;
                     depth = 0) =
  ## Immutable C bounds apply before evaluation; authored bounds can only
  ## further restrict the decoded literal tree. No per-flow parsing.
  check(node != nil and depth <= bounds.maxDepth, where, "literal depth exceeded")
  case node.kind
  of JObject:
    for key, value in node:
      check(key.len <= bounds.maxStringBytes, where, "key size exceeded")
      validateBounds(value, bounds, where, depth + 1)
  of JArray:
    for value in node:
      validateBounds(value, bounds, where, depth + 1)
  of JString:
    check(node.getStr().len <= bounds.maxStringBytes, where, "string size exceeded")
  of JInt, JBool: discard
  else: reject(where, "not a literal value")

proc parseTopology(node: JsonNode; where: string): Topology =
  shape(node, where, ["topology", "owner", "sharing"])
  case enumField(node, "topology", where, ["isolated", "host", "application-host", "application-egress-host"])
  of "isolated": result.kind = tkIsolated
  of "host": result.kind = tkHost
  of "application-host": result.kind = tkApplicationHost
  else: result.kind = tkApplicationEgressHost
  case enumField(node, "owner", where, ["broker", "container", "tor"])
  of "broker": result.owner = okBroker
  of "container": result.owner = okContainer
  else: result.owner = okTor
  result.sharing = if enumField(node, "sharing", where, ["lease", "identity_generation"]) == "lease":
    skLease else: skIdentityGeneration
  case result.kind
  of tkIsolated, tkHost:
    check(result.owner == okBroker and result.sharing == skLease, where, "invalid private/host ownership")
  of tkApplicationHost:
    check(result.owner in {okBroker, okContainer} and result.sharing == skLease, where, "invalid A-H ownership")
  of tkApplicationEgressHost:
    check(result.owner in {okBroker, okTor} and
      (result.owner != okTor or result.sharing == skIdentityGeneration), where, "invalid A-E-H ownership")

proc driverKind(name, where: string): DriverKind =
  case name
  of "hev-socks5-tproxy": dkTproxy
  of "hev-socks5-tunnel": dkTunnel
  of "kernel-direct": dkDirect
  of "kernel-fast": dkFast
  of "tor": dkTor
  else: reject(where, "unknown native driver")

proc applyCommon(node: JsonNode; where: string; options: var HevOptions;
                 complete = false; tunnel = false) =
  if complete or node.hasKey("udp"):
    let u = node["udp"]
    let path = where & ".udp"
    if complete:
      shape(u, path, ["receive_buffer_bytes", "copy_buffers"])
    elif tunnel:
      shape(u, path, [], ["receive_buffer_bytes", "copy_buffers", "new_session_timeout_ms"])
    else:
      shape(u, path, [], ["receive_buffer_bytes", "copy_buffers"])
    if u.hasKey("receive_buffer_bytes"):
      options.receiveBufferBytes = integer(u, "receive_buffer_bytes", path, 1, 16777216)
    if u.hasKey("copy_buffers"):
      options.copyBuffers = integer(u, "copy_buffers", path, 1, 1024)
    if u.hasKey("new_session_timeout_ms"):
      options.newSessionTimeoutMs = integer(u, "new_session_timeout_ms", path, 1, 86400000)
  if complete or node.hasKey("timeouts"):
    let t = node["timeouts"]
    let path = where & ".timeouts"
    const fields = ["connect_ms", "tcp_idle_ms", "udp_idle_ms"]
    if complete: shape(t, path, fields)
    else: shape(t, path, [], fields)
    if t.hasKey("connect_ms"): options.connectMs = integer(t, "connect_ms", path, 1, 86400000)
    if t.hasKey("tcp_idle_ms"): options.tcpIdleMs = integer(t, "tcp_idle_ms", path, 1, 86400000)
    if t.hasKey("udp_idle_ms"): options.udpIdleMs = integer(t, "udp_idle_ms", path, 1, 86400000)
  if complete or node.hasKey("logging"):
    shape(node["logging"], where & ".logging", ["level"])
    options.logLevel = enumField(node["logging"], "level", where & ".logging",
      ["debug", "info", "warn", "error"])

proc applyTproxy(node: JsonNode; where: string; options: var HevOptions; complete: bool) =
  applyCommon(node, where, options)
  if complete or node.hasKey("tcp"):
    shape(node["tcp"], where & ".tcp", ["fast_open"])
    options.fastOpen = boolean(node["tcp"], "fast_open", where & ".tcp")

proc applyTunnel(node: JsonNode; where: string; options: var HevOptions; complete: bool) =
  applyCommon(node, where, options, tunnel = true)
  if complete or node.hasKey("interface"):
    let iface = node["interface"]
    let path = where & ".interface"
    if complete: shape(iface, path, ["multi_queue", "offload"])
    else: shape(iface, path, [], ["multi_queue", "offload"])
    if iface.hasKey("multi_queue"):
      options.multiQueue = boolean(iface, "multi_queue", path)
    if iface.hasKey("offload"):
      let offload = iface["offload"]
      let op = path & ".offload"
      const fields = ["tso", "uso"]
      if complete: shape(offload, op, fields)
      else: shape(offload, op, [], fields)
      if offload.hasKey("tso"): options.tso = boolean(offload, "tso", op)
      if offload.hasKey("uso"): options.uso = boolean(offload, "uso", op)
  if complete or node.hasKey("tcp"):
    shape(node["tcp"], where & ".tcp", ["buffer_bytes"])
    options.tcpBufferBytes = integer(node["tcp"], "buffer_bytes", where & ".tcp", 1, 16777216)
  if complete:
    check(node["udp"].hasKey("new_session_timeout_ms"), where & ".udp", "missing new-session timeout")

proc parseSocketTuning(node: JsonNode; where: string): TcpSocketTuning =
  shape(node, where, ["tcp"])
  let tcp = node["tcp"]
  let path = where & ".tcp"
  shape(tcp, path, ["congestion_control", "nodelay", "notsent_lowat_bytes"])
  result.congestionControl = fieldText(tcp, "congestion_control", path, 15)
  check(validName(result.congestionControl) and result.congestionControl notin ["default", "inherit"],
    path & ".congestion_control", "explicit algorithm required")
  result.nodelay = boolean(tcp, "nodelay", path)
  result.notsentLowatBytes = integer(tcp, "notsent_lowat_bytes", path, 1, 2147483647)

proc parseEngineAffinity(node:JsonNode; where:string):seq[int] =
  if node.kind==JString:
    check(node.getStr=="auto",where,"expected auto or explicit CPU IDs")
    return
  check(node.kind==JArray and node.len in 1..65536,where,"expected nonempty CPU ID array")
  var seen=initHashSet[int]()
  for value in node:
    check(value.kind==JInt and value.getBiggestInt in 0..65535,where,"invalid CPU ID")
    let id=value.getInt
    check(id notin seen,where,"duplicate CPU ID")
    seen.incl(id)
    result.add(id)
  result.sort()

proc parseBackends(node: JsonNode; catalog: var TransportCatalog) =
  shape(node, "backends", ["schema", "defaults", "drivers", "tuning", "backends"])
  schema(node, "backends")
  shape(node["defaults"], "backends.defaults", ["udp", "timeouts", "logging"])
  var defaults: HevOptions
  applyCommon(node["defaults"], "backends.defaults", defaults, complete = true)
  let drivers = node["drivers"]
  let strategies = node["backends"]
  let tuning = node["tuning"]
  let limit = catalog.bounds.maxBackends
  registry(drivers, "backends.drivers", limit)
  registry(strategies, "backends.backends", limit)
  registry(tuning, "backends.tuning", limit, true)
  var concrete = initTable[string, BackendStrategy]()
  for name, row in drivers:
    let where = "backends.drivers." & name
    var value = BackendStrategy(driver: driverKind(name, where))
    case value.driver
    of dkTproxy:
      shape(row, where, ["enabled", "tcp"], ["udp", "timeouts", "logging"])
      value.hev = defaults
      applyTproxy(row, where, value.hev, true)
    of dkTunnel:
      shape(row, where, ["enabled", "interface", "tcp", "udp"], ["timeouts", "logging"])
      value.hev = defaults
      applyTunnel(row, where, value.hev, true)
    of dkFast:
      shape(row, where, ["enabled", "socket_tuning"])
      value.socketTuning = parseSocketTuning(row["socket_tuning"], where & ".socket_tuning")
    of dkDirect, dkTor:
      shape(row, where, ["enabled"])
    value.available = boolean(row, "enabled", where)
    concrete[name] = value
  # Validate even unused tuning definitions. Only typed HEV common fields
  # may be shared; parallelism belongs to each TPROXY strategy.
  for name, row in tuning:
    let where = "backends.tuning." & name
    shape(row, where, [], ["udp", "timeouts", "logging"])
    var candidate = defaults
    applyCommon(row, where, candidate)
  catalog.strategies = initTable[string, BackendStrategy]()
  for name, row in strategies:
    let where = "backends.backends." & name
    let driver = nameField(row, "driver", where)
    check(concrete.hasKey(driver), where & ".driver", "unregistered driver")
    var value = concrete[driver]
    case value.driver
    of dkTproxy:
      shape(row, where, ["driver", "parallelism", "cpu_affinity"], ["enabled", "tuning", "tcp", "udp", "timeouts", "logging"])
    of dkTunnel:
      shape(row, where, ["driver", "cpu_affinity"], ["enabled", "tuning", "interface", "tcp", "udp", "timeouts", "logging"])
    of dkDirect, dkFast, dkTor:
      shape(row, where, ["driver"], ["enabled"])
    if row.hasKey("enabled"):
      # Always evaluate and type-check the strategy flag, even when the
      # driver itself is disabled.
      let available = boolean(row, "enabled", where)
      value.available = value.available and available
    if row.hasKey("tuning"):
      let selected = nameField(row, "tuning", where)
      check(tuning.hasKey(selected), where & ".tuning", "unknown tuning")
      applyCommon(tuning[selected], "backends.tuning." & selected, value.hev)
    case value.driver
    of dkTproxy:
      applyTproxy(row, where, value.hev, false)
      let parallel = row["parallelism"]
      let path = where & ".parallelism"
      shape(parallel, path, ["processes", "workers"], ["adaptive_workers"])
      if parallel.hasKey("adaptive_workers"):
        value.adaptiveWorkers = boolean(parallel, "adaptive_workers", path)
      value.processes = integer(parallel, "processes", path, 1, 65535)
      value.workers = integer(parallel, "workers", path, 1, 65535)
    of dkTunnel:
      applyTunnel(row, where, value.hev, false)
      value.processes = 1
    of dkDirect, dkFast, dkTor: discard
    if value.driver in {dkTproxy,dkTunnel}:
      value.cpuAffinity=parseEngineAffinity(row["cpu_affinity"],where & ".cpu_affinity")
    check(not value.adaptiveWorkers or value.cpuAffinity.len==0, where,
      "adaptive worker counts require automatic CPU affinity")
    catalog.strategies[name] = value

proc validCpuIds*(ids:openArray[int]):bool =
  if ids.len==0 or ids.len>65536:return false
  var previous= -1
  for id in ids:
    if id<=previous or id>65535:return false
    previous=id
  true

proc cpuList*(ids:openArray[int]):string =
  check(validCpuIds(ids),"service.affinity","invalid canonical CPU set")
  var start=0
  while start<ids.len:
    var stop=start
    while stop+1<ids.len and ids[stop+1]==ids[stop]+1:inc stop
    if start>0:result.add(',')
    result.add($ids[start])
    if stop>start:result.add("-" & $ids[stop])
    start=stop+1
  check(result.len<=32766,"service.affinity","CPU list exceeds kernel adapter bound")

proc parseKernelCpuList*(value:string):seq[int] =
  check(value.len in 2..32767 and value[^1]=='\n',"service.affinity","invalid kernel CPU list")
  var last= -1
  for field in value[0..^2].split(','):
    let parts=field.split('-')
    check(parts.len in 1..2,"service.affinity","invalid CPU range")
    var nums:seq[int]
    for part in parts:
      check(part.len in 1..5 and part.allCharsInSet({'0'..'9'}) and
        (part.len==1 or part[0]!='0'),"service.affinity","invalid CPU ID")
      nums.add(parseInt(part))
    let low=nums[0]
    let high=nums[^1]
    check(low>last and high in low..65535 and (parts.len==1 or high>low),
      "service.affinity","overlapping or invalid CPU range")
    for cpu in low..high:result.add(cpu)
    last=high
  check(cpuList(result) & "\n"==value,"service.affinity","noncanonical kernel CPU list")

proc validCpuPolicy*(policy:CpuPolicy):bool =
  policy.weight in 1..10000 and policy.periodUs in 1000..1000000 and
    (policy.quotaUs==0 or policy.quotaUs in 1000'i64..maxCpuQuotaUs) and
    policy.burstUs>=0 and policy.burstUs<=policy.quotaUs

proc parseCpuPolicy*(node:JsonNode; where:string):CpuPolicy =
  shape(node,where,["weight","quota_us","period_us"],["burst_us"])
  result.weight=integer(node,"weight",where,1,10000)
  result.periodUs=integer(node,"period_us",where,1000,1000000)
  if node["quota_us"].kind==JString:
    check(node["quota_us"].getStr=="max",where & ".quota_us","expected explicit max or integer")
  else:
    result.quotaUs=fieldInt(node,"quota_us",where,1000,maxCpuQuotaUs)
  if node.hasKey("burst_us"):
    result.burstUs=fieldInt(node,"burst_us",where,0,maxCpuQuotaUs)
  check(validCpuPolicy(result),where,"invalid CPU controller policy or burst exceeds finite quota")

proc cpuPolicyJson*(policy:CpuPolicy):JsonNode =
  check(validCpuPolicy(policy),"limits.cpu","invalid CPU policy")
  result = %*{"weight":policy.weight,"period_us":policy.periodUs}
  result["quota_us"]= (if policy.quotaUs==0: %"max" else: %policy.quotaUs)
  result["burst_us"]= %policy.burstUs

proc cpuCatalogJson*(catalog:TransportCatalog):JsonNode =
  ## Expose compiled desired policies only. Kernel readback and readiness
  ## belong to the owning broker, not this source-level representation.
  var infrastructure=newJObject()
  for role in CpuInfrastructureRole:
    infrastructure[cpuRoleNames[role]]=cpuPolicyJson(catalog.cpu[role])
  var workloads=newJObject()
  for name,policy in catalog.classCpu:
    workloads[name]=cpuPolicyJson(policy)
  %*{"infrastructure":infrastructure,"workload_classes":workloads}

proc memoryHighCatalogJson*(catalog:TransportCatalog):JsonNode =
  ## These are desired infrastructure thresholds, not applied values.
  result=newJObject()
  for role in CpuInfrastructureRole:
    result[cpuRoleNames[role]]=(if catalog.memoryHigh[role]==0: %"max" else: %catalog.memoryHigh[role])

proc parseMemoryHigh(node:JsonNode; where:string):array[CpuInfrastructureRole,int64] =
  shape(node,where,[],cpuRoleNames)
  for role in CpuInfrastructureRole:
    let name=cpuRoleNames[role]
    if not node.hasKey(name):continue
    if node[name].kind==JString:
      check(node[name].getStr=="max",where & "." & name,"expected max or positive byte threshold")
    else:
      result[role]=fieldInt(node,name,where,1,maxExactInteger)

proc resourceBudgetJson*(budget:ResourceBudget):JsonNode =
  result=newJObject()
  for kind in ResourceKind:result[resourceFields[kind]]= %budget[kind]

proc trafficRateJson*(budget:ResourceBudget):JsonNode =
  result=newJObject()
  for kind in workloadRateCaps:
    result[resourceFields[kind]]= %budget[kind]

proc trafficCatalogJson*(catalog:TransportCatalog):JsonNode =
  var classes=newJObject()
  for name,budget in catalog.classes:classes[name]=trafficRateJson(budget)
  %*{"global":trafficRateJson(catalog.globalLimits),"per_uid":trafficRateJson(catalog.perUid),
    "classes":classes,"accounting":"cgroup_l3_bytes_and_logical_segments","burst_seconds":1}

proc parseBudget(node: JsonNode; where: string; classPolicy=false): ResourceBudget =
  if classPolicy:shape(node,where,resourceFields,["cpu"])
  else:shape(node, where, resourceFields)
  for kind in ResourceKind:
    result[kind] = fieldInt(node, resourceFields[kind], where, 0, maxExactInteger)
  check(result[capBpfMemory] <= result[capMemory], where & ".bpf_memory_bytes", "must be a memory subcap")

proc parseLimits(node: JsonNode; catalog: var TransportCatalog) =
  shape(node, "limits", ["schema", "default_class", "global_limits", "per_uid", "cpu", "classes"],["memory_high_bytes"])
  schema(node, "limits")
  catalog.defaultClass = nameField(node, "default_class", "limits")
  catalog.globalLimits = parseBudget(node["global_limits"], "limits.global_limits")
  catalog.perUid = parseBudget(node["per_uid"], "limits.per_uid")
  if node.hasKey("memory_high_bytes"):
    catalog.memoryHigh=parseMemoryHigh(node["memory_high_bytes"],"limits.memory_high_bytes")
  check(catalog.memoryHigh[cpuBroker]<=catalog.globalLimits[capBpfMemory],
    "limits.memory_high_bytes.broker","threshold exceeds broker memory safety ceiling")
  shape(node["cpu"],"limits.cpu",cpuRoleNames)
  for role in CpuInfrastructureRole:
    catalog.cpu[role]=parseCpuPolicy(node["cpu"][cpuRoleNames[role]],"limits.cpu." & cpuRoleNames[role])
  registry(node["classes"], "limits.classes", catalog.bounds.maxProfiles)
  catalog.classes = initTable[string, ResourceBudget]()
  catalog.classCpu = initTable[string,CpuPolicy]()
  for name, row in node["classes"]:
    let where="limits.classes." & name
    catalog.classes[name] = parseBudget(row, where,true)
    check(row.hasKey("cpu"),where & ".cpu","missing workload CPU policy")
    catalog.classCpu[name]=parseCpuPolicy(row["cpu"],where & ".cpu")
  check(catalog.classes.hasKey(catalog.defaultClass), "limits.default_class", "unregistered class")

proc parseChannel(node: JsonNode; where: string): Channel =
  shape(node, where, ["enabled"], ["backend"])
  result.enabled = boolean(node, "enabled", where)
  check(node.hasKey("backend") == result.enabled, where & ".backend",
    "enabled channel requires a backend; disabled channel forbids it")
  if result.enabled: result.strategy = nameField(node, "backend", where)

proc requested*(flow: FlowtableRequest; channel: ChannelKind): bool =
  flow.enabled and (case channel
    of channelTcp: flow.tcp
    of channelUdp: flow.udp
    of channelIcmp: false)

proc compatible(kind: DriverKind; topo: Topology; channel: ChannelKind): bool =
  if channel == channelIcmp and kind != dkDirect: return false
  case kind
  of dkFast: topo.kind == tkHost and topo.owner == okBroker
  of dkDirect:
    (topo.kind == tkApplicationHost and topo.owner in {okBroker, okContainer}) or
      (topo.kind == tkApplicationEgressHost and topo.owner == okBroker)
  of dkTproxy, dkTunnel:
    topo.kind == tkApplicationEgressHost and topo.owner == okBroker
  of dkTor:
    topo.kind == tkApplicationEgressHost and topo.owner == okTor and channel == channelTcp

proc parseProfiles(node: JsonNode; catalog: var TransportCatalog) =
  shape(node, "profiles", ["schema", "profiles"])
  schema(node, "profiles")
  registry(node["profiles"], "profiles.profiles", catalog.bounds.maxProfiles)
  catalog.profiles = initTable[string, NetworkProfile]()
  for name, row in node["profiles"]:
    let where = "profiles.profiles." & name
    shape(row, where, ["enabled", "namespace", "tcp", "udp", "icmp", "dns", "flowtable", "firewall"], ["limits", "families"])
    var profile = NetworkProfile(enabled: boolean(row, "enabled", where),
      firewall: nameField(row, "firewall", where), namespace: nameField(row, "namespace", where), limitsClass: catalog.defaultClass)
    profile.ipv4 = catalog.ipv4
    profile.ipv6 = catalog.ipv6
    if row.hasKey("families"):
      let f = row["families"]
      let path = where & ".families"
      shape(f, path, [], ["ipv4", "ipv6"])
      check(f.len > 0, path, "empty override")
      if f.hasKey("ipv4"): profile.ipv4 = family(f, "ipv4", path)
      if f.hasKey("ipv6"): profile.ipv6 = family(f, "ipv6", path)
    check(catalog.firewallNames.hasKey(profile.firewall), where & ".firewall", "unknown firewall policy")
    if row.hasKey("limits"): profile.limitsClass = nameField(row, "limits", where)
    check(catalog.classes.hasKey(profile.limitsClass), where & ".limits", "unregistered class")
    check(catalog.topologies.hasKey(profile.namespace), where & ".namespace", "unregistered topology")
    let topo = catalog.topologies[profile.namespace]
    profile.channels[channelTcp] = parseChannel(row["tcp"], where & ".tcp")
    profile.channels[channelUdp] = parseChannel(row["udp"], where & ".udp")
    profile.channels[channelIcmp] = parseChannel(row["icmp"], where & ".icmp")
    shape(row["dns"], where & ".dns", ["enabled"])
    profile.dns = boolean(row["dns"], "enabled", where & ".dns")
    let flow = row["flowtable"]
    shape(flow, where & ".flowtable", ["enabled", "tcp", "udp"])
    profile.flowtable = FlowtableRequest(enabled: boolean(flow, "enabled", where & ".flowtable"),
      tcp: boolean(flow, "tcp", where & ".flowtable"), udp: boolean(flow, "udp", where & ".flowtable"))
    check(topo.kind != tkHost or not profile.flowtable.enabled, where & ".flowtable",
      "host sockets cannot request forwarding acceleration")
    var directOnly = true
    var hasChannel = false
    for channel in ChannelKind:
      let selected = profile.channels[channel]
      check(not requested(profile.flowtable, channel) or selected.enabled, where & ".flowtable",
        "acceleration requested for a disabled transport channel")
      if not selected.enabled: continue
      hasChannel = true
      check(catalog.strategies.hasKey(selected.strategy), where, "unregistered backend " & selected.strategy)
      let backend = catalog.strategies[selected.strategy]
      check(compatible(backend.driver, topo, channel), where, "backend incompatible with topology/channel")
      if backend.driver != dkDirect: directOnly = false
    check(not (hasChannel or profile.dns) or profile.ipv4 != frDisabled or profile.ipv6 != frDisabled,
      where & ".families", "network channels require an enabled family")
    if hasChannel and directOnly and topo.kind == tkApplicationEgressHost:
      check(topo.sharing == skLease, where, "pure routed direct transport requires exclusive E")
    if topo.kind == tkIsolated or topo.owner == okTor:
      check(not profile.dns, where & ".dns", "topology has no managed resolver capability")
    if topo.owner == okTor:
      check(profile.channels[channelTcp].enabled and not profile.flowtable.enabled,
        where,"Tor topology requires its TCP owner and no forwarding acceleration")
    catalog.profiles[name] = profile

proc parseTransportCatalog*(defaults, profiles, backends, veth, limits, firewall: JsonNode): TransportCatalog =
  ## This is the transport portion of candidate admission, not a complete
  ## firewall or kernel-capability verdict. The firewall compiler owns rules.
  parseDefaults(defaults, result)
  for node in [defaults, profiles, backends, veth, limits, firewall]:
    validateBounds(node, result.bounds, "candidate")
  check(veth.kind == JObject and veth.hasKey("namespaces"), "veth.namespaces", "missing topology registry")
  schema(veth, "veth")
  registry(veth["namespaces"], "veth.namespaces", result.bounds.maxProfiles)
  result.topologies = initTable[string, Topology]()
  for name, row in veth["namespaces"]:
    result.topologies[name] = parseTopology(row, "veth.namespaces." & name)
  parseLimits(limits, result)
  parseBackends(backends, result)
  check(firewall.kind == JObject and firewall.hasKey("policies"), "firewall.policies", "missing firewall registry")
  schema(firewall, "firewall")
  registry(firewall["policies"], "firewall.policies", result.bounds.maxProfiles)
  result.firewallNames = initTable[string, bool]()
  for name in firewall["policies"].keys: result.firewallNames[name] = true
  parseProfiles(profiles, result)

proc needsPrivateIpv6*(catalog: TransportCatalog): bool =
  for profile in catalog.profiles.values:
    if profile.enabled and profile.ipv6 != frDisabled and
        catalog.topologies[profile.namespace].kind in {tkApplicationHost, tkApplicationEgressHost}:
      return true

proc familyLabel*(value: FamilyReadiness): string =
  case value
  of frRequired: "required"
  of frOptional: "optional"
  of frDisabled: "disabled"

proc parseSelectors*(overlay: JsonNode; where: string): ProfileSelectors =
  check(overlay != nil and overlay.kind == JObject and
    overlay.hasKey("schema") and overlay.hasKey("network") and not overlay.hasKey("firewall"),
    where, "Schema 2 application overlay requires schema and network selector without firewall")
  schema(overlay, where)
  let net = overlay["network"]
  shape(net, where & ".network", ["enabled", "profile", "proxy"])
  let enabled = boolean(net, "enabled", where & ".network")
  let proxyMode = enumField(net, "proxy", where & ".network", ["profile", "forbid", "not-applicable"])
  result.network = nameField(net, "profile", where & ".network")
  result.disabled = not enabled
  result.forbidProxy = proxyMode == "forbid"

proc checkReservation*(used, additional, limit: ResourceBudget; where: string) =
  ## Caller passes actual retained reservations, including any old generation.
  ## Checked subtraction avoids overflow, and unknown/negative usage is denied.
  for kind in ResourceKind:
    check(used[kind] >= 0 and additional[kind] >= 0 and limit[kind] >= 0 and
      used[kind] <= limit[kind] and additional[kind] <= limit[kind] - used[kind],
      where & "." & resourceFields[kind], "aggregate reservation exceeds ceiling")

proc checkSelectionFloor*(catalog:TransportCatalog; selected:TransportSelection;
                          resources:ResourceBudget) =
  # Adaptive widths are maxima. Only the mandatory first worker of
  # each adaptive process has to fit an empty ledger. Actual admission
  # fits and charges the full realized width before ownership changes.
  var floor=resources
  for group in selected.groups:
    let b=group.backend
    if b.adaptiveWorkers:
      floor[capWorkers]-=int64(b.processes)*int64(b.workers-1)
  let empty=default(ResourceBudget)
  checkReservation(empty,floor,catalog.globalLimits,"limits.global_limits")
  checkReservation(empty,floor,catalog.perUid,"limits.per_uid")
  checkReservation(empty,floor,selected.classLimits,"limits.classes." & selected.profile.limitsClass)

proc isSharedPrivate*(selected: TransportSelection): bool =
  selected.needsPrivateProxy and selected.topology.sharing == skIdentityGeneration

proc resolveTransport*(catalog: TransportCatalog; selectors: ProfileSelectors): TransportSelection =
  ## Do not use this as a firewall allow decision or as a readiness ACK.
  check(catalog.profiles.hasKey(selectors.network), "network.profile", "unregistered profile")
  let effectiveProfileName = if selectors.disabled: "isolated" else: selectors.network
  check(catalog.profiles.hasKey(effectiveProfileName), "network.profile", "unregistered effective profile")
  result.selectors = selectors
  result.profile = catalog.profiles[effectiveProfileName]
  let profile = result.profile
  result.topology = catalog.topologies[profile.namespace]
  check(not selectors.disabled or result.topology.kind == tkIsolated,
    "network.enabled", "disabled network must resolve to an isolated topology")
  check(profile.enabled, "network.profile", "profile disabled")
  check(catalog.enabled or result.topology.kind == tkIsolated, "defaults.enabled", "external admission disabled")
  result.classLimits = catalog.classes[profile.limitsClass]
  result.workloadCpu = catalog.classCpu[profile.limitsClass]
  result.minimumReservation[capLeases] = 1
  for channel in ChannelKind:
    let selected = profile.channels[channel]
    if not selected.enabled: continue
    let backend = catalog.strategies[selected.strategy]
    check(backend.available, "network.profile." & selected.strategy, "backend/driver disabled")
    result.selectedBackends[channel] = backend
    if backend.driver notin {dkTproxy, dkTunnel}: continue
    result.needsPrivateProxy = true
    var found = false
    for group in result.groups.mitems:
      if group.strategy == selected.strategy:
        group.channels.incl(channel)
        found = true
        break
    if found: continue
    result.groups.add(EngineGroup(strategy: selected.strategy, channels: {channel}, backend: backend))
    result.minimumReservation[capProcesses] += int64(backend.processes)
    if backend.driver == dkTproxy:
      result.minimumReservation[capWorkers] += int64(backend.processes) * int64(backend.workers)
  if selectors.forbidProxy:
    check(not result.needsPrivateProxy and result.topology.owner != okTor,
      "network.proxy", "proxy-backed transport forbidden by application overlay")
  if result.needsPrivateProxy:
    result.minimumReservation[capInstances] = 1
    result.minimumReservation[capProcesses] += 2 # one 3proxy and one qualification process
  result.attachmentMinimumReservation[capLeases] = 1
  # These are the exact group-count minima, not a claim that all kernel,
  # session, memory, FD or service reservations have already been computed.
  checkSelectionFloor(catalog,result,result.minimumReservation)


type
  EngineProcess* = object
    group*, ordinal*: int
    strategy*: string
    channels*: set[ChannelKind]
    backend*: BackendStrategy
    listenerPort*: int # TPROXY only; zero for Tunnel.
  DispatchGroup* = object
    group*: int
    channels*: set[ChannelKind]
    listeners*: seq[int] # Ordered, immutable for this generation.
  DataPlanePlan* = object
    processes*: seq[EngineProcess]
    dispatch*: seq[DispatchGroup]
    privateProxy*: bool
    workers*: int64
    directChannels*, hostChannels*, torChannels*: set[ChannelKind]

proc allocateDataPlane*(selected: TransportSelection; firstPort,lastPort,proxyPort: int;
                        occupied: openArray[int]): DataPlanePlan =
  ## The broker supplies a complete live listener inventory for this E
  ## and reserves every returned slot before launch. This pure planner
  ## does not bind sockets or imply that a numeric port is actually free.
  check(firstPort in 1024..65535 and lastPort in firstPort..65535,
    "veth.routing.listeners","invalid allocation interval")
  check((selected.needsPrivateProxy and proxyPort in 1..65535) or
    (not selected.needsPrivateProxy and proxyPort==0),
    "proxies.service","invalid private proxy selection")
  var used = initHashSet[int]()
  for port in occupied:
    check(port in 1..65535,"veth.routing.listeners","invalid occupied listener")
    used.incl(port)
  if selected.needsPrivateProxy:
    check(proxyPort notin used,"proxies.service","private proxy listener already occupied")
    used.incl(proxyPort)
  var next = firstPort
  result.privateProxy = selected.needsPrivateProxy
  for channel in ChannelKind:
    if not selected.profile.channels[channel].enabled: continue
    case selected.selectedBackends[channel].driver
    of dkDirect: result.directChannels.incl(channel)
    of dkFast: result.hostChannels.incl(channel)
    of dkTor: result.torChannels.incl(channel)
    of dkTproxy,dkTunnel: discard
  for i,group in selected.groups:
    let b=group.backend
    check(group.channels!={} and channelIcmp notin group.channels and b.available,
      "backends","invalid engine group")
    check(b.processes in 1..65535 and
      ((b.driver==dkTproxy and b.workers in 1..65535) or
       (b.driver==dkTunnel and b.processes==1 and b.workers==0)),
      "backends.parallelism","invalid driver-specific process or worker count")
    var dispatch=DispatchGroup(group:i,channels:group.channels)
    for ordinal in 0..<b.processes:
      var row=EngineProcess(group:i,ordinal:ordinal,strategy:group.strategy,
        channels:group.channels,backend:b)
      if b.driver==dkTproxy:
        while next<=lastPort and next in used: inc next
        check(next<=lastPort,"veth.routing.listeners","intercept slots exhausted")
        row.listenerPort=next
        used.incl(next)
        dispatch.listeners.add(next)
        inc next
      result.processes.add(row)
    if b.driver==dkTproxy:
      result.workers+=int64(b.processes)*int64(b.workers)
      result.dispatch.add(dispatch)
  check(result.workers==selected.minimumReservation[capWorkers] and
    int64(result.processes.len)+2*int64(ord(result.privateProxy))==
      selected.minimumReservation[capProcesses],
    "limits","process/worker plan differs from aggregate reservation")
  check(result.privateProxy==(result.processes.len>0),
    "proxies.service","proxy ownership differs from engine plan")

proc engineCpuPlan*(plane:DataPlanePlan; effective,occupied:openArray[int]):seq[seq[int]] =
  ## Exact, disjoint worker slots within this graph, not exclusive system
  ## CPU reservations. Other retained graphs keep their own independently
  ## charged worker/process quotas and pinned affinity; spread new workers
  ## onto less occupied applicable CPUs without denying ordinary leases
  ## solely because every online CPU already hosts another graph.
  ## A Tunnel owns one execution slot, not fabricated vendor workers.
  check(plane.privateProxy and plane.processes.len in 1..65536 and validCpuIds(effective),
    "backends.cpu_affinity","no qualified hardware capacity")
  let allowed=toHashSet(effective)
  var used=initHashSet[int]()
  var load=initTable[int,int]()
  for cpu in occupied:
    check(cpu in 0..65535,"backends.cpu_affinity","invalid retained CPU identity")
    # Retain offline CPU receipts in their original owner. They cannot
    # consume a usable slot or enter another graph's effective cpuset.
    if cpu in allowed:
      let count=load.getOrDefault(cpu)
      check(count<high(int),"backends.cpu_affinity","CPU occupancy overflow")
      load[cpu]=count+1
  type Group = object
    id:int
    indices,pool:seq[int]
    width:int
    explicit:bool
  var groups:seq[Group]
  var workerTotal=0'i64
  for i,engine in plane.processes:
    let width=if engine.backend.driver==dkTproxy:engine.backend.workers else:1
    check(engine.backend.driver in {dkTproxy,dkTunnel} and width in 1..65536 and
      (engine.backend.driver!=dkTunnel or engine.backend.workers==0),
      "backends.cpu_affinity","unsupported engine worker model")
    if engine.backend.driver==dkTproxy:workerTotal+=int64(width)
    var found= -1
    for q,group in groups:
      if group.id==engine.group:found=q
    if found<0:
      let explicit=engine.backend.cpuAffinity.len>0
      if explicit:
        check(validCpuIds(engine.backend.cpuAffinity),"backends.cpu_affinity","invalid explicit pool")
        for cpu in engine.backend.cpuAffinity:
          check(cpu in allowed,"backends.cpu_affinity","explicit CPU unavailable")
      let pool=if explicit:engine.backend.cpuAffinity else: @effective
      groups.add(Group(id:engine.group,indices: @[i],pool:pool,width:width,explicit:explicit))
    else:
      check(groups[found].width==width and
        groups[found].explicit==(engine.backend.cpuAffinity.len>0) and
        (not groups[found].explicit or groups[found].pool==engine.backend.cpuAffinity),
        "backends.cpu_affinity","inconsistent shared group")
      groups[found].indices.add(i)
  check(groups.len in 1..2 and workerTotal==plane.workers,"backends.cpu_affinity","invalid group inventory")
  # There are at most two TCP/UDP groups. Reserve explicitly constrained
  # pools first; within them prefer CPUs unavailable to the other group.
  # This avoids consuming scarce shared CPUs when a disjoint choice exists.
  groups.sort(proc(x,y:Group):int =
    if x.explicit!=y.explicit:cmp(y.explicit,x.explicit)
    elif x.pool.len!=y.pool.len:cmp(x.pool.len,y.pool.len)
    else:cmp(x.id,y.id))
  result=newSeq[seq[int]](plane.processes.len)
  for q,group in groups:
    let needed=int64(group.width)*int64(group.indices.len)
    var other=initHashSet[int]()
    for k in q+1..<groups.len:
      for cpu in groups[k].pool:other.incl(cpu)
    var first,shared:seq[int]
    for cpu in group.pool:
      if cpu in used:continue
      if cpu in other:shared.add(cpu)
      else:first.add(cpu)
    # Preserve disjoint-pool feasibility before load preference. Sorting
    # by retained count, then logical ID, is deterministic across owners.
    proc byLoad(x,y:int):int =
      result=cmp(load.getOrDefault(x),load.getOrDefault(y))
      if result==0: result=cmp(x,y)
    first.sort(byLoad)
    shared.sort(byLoad)
    first.add(shared)
    check(needed<=int64(first.len),"backends.cpu_affinity",
      "requested engine CPU slots " & $needed & " exceed available " & $first.len)
    var offset=0
    for i in group.indices:
      result[i]=first[offset..<offset+group.width]
      result[i].sort()
      for cpu in result[i]:used.incl(cpu)
      offset+=group.width

proc transportSelfTest*(): bool =
  ## Pure deterministic fixtures: no installed files or kernel operations.
  let defaults = parseJson("""{
    "schema":2,"enabled":true,
    "configuration":{"max_file_bytes":65536,"max_snapshot_bytes":4194304,"max_files":128,
      "max_identities":96,"max_profiles":64,"max_backends":32,"max_rules":4096,
      "max_depth":20,"max_string_bytes":4096},
    "families":{"ipv4":"required","ipv6":"optional"},
    "lifecycle":{"transaction":{"prepare_timeout_ms":30000,
      "commit_timeout_ms":30000,"rollback_timeout_ms":30000,"retained_generations":2},
      "lease":{"admission_timeout_ms":15000,"drain_timeout_ms":15000,"stop_timeout_ms":5000},
      "data_plane":{"start_timeout_ms":12000,"probe_timeout_ms":3000},
      "recovery":{"max_attempts":3,"initial_delay_ms":250,"maximum_delay_ms":4000,"window_ms":60000},
      "events":{"route_debounce_ms":100,"resume_timeout_ms":15000}}
  }""")
  let backends = parseJson("""{
    "schema":2,"defaults":{"udp":{"receive_buffer_bytes":1048576,"copy_buffers":10},
      "timeouts":{"connect_ms":10000,"tcp_idle_ms":300000,"udp_idle_ms":60000},"logging":{"level":"warn"}},
    "drivers":{"hev-socks5-tproxy":{"enabled":true,"tcp":{"fast_open":false}},
      "hev-socks5-tunnel":{"enabled":true,"interface":{"multi_queue":false,"offload":{"tso":false,"uso":false}},
        "tcp":{"buffer_bytes":65536},"udp":{"new_session_timeout_ms":10000}},
      "kernel-fast":{"enabled":true,"socket_tuning":{"tcp":{"congestion_control":"bbr","nodelay":true,"notsent_lowat_bytes":16384}}},
      "kernel-direct":{"enabled":true}},
    "tuning":{"large":{"udp":{"receive_buffer_bytes":4194304,"copy_buffers":32}}},
    "backends":{"group-two":{"driver":"hev-socks5-tproxy","cpu_affinity":"auto","parallelism":{"processes":2,"workers":4},"tuning":"large"},
      "packet":{"driver":"hev-socks5-tunnel","cpu_affinity":[65],"interface":{"multi_queue":true,"offload":{"tso":true}}},
      "host-native":{"driver":"kernel-fast"},"route":{"driver":"kernel-direct"},
      "disabled":{"enabled":false,"driver":"hev-socks5-tproxy","cpu_affinity":"auto","parallelism":{"processes":1,"workers":1}}}
  }""")
  let veth = parseJson("""{"schema":2,"namespaces":{
    "my-proxied":{"topology":"application-egress-host","sharing":"identity_generation","owner":"broker"},
    "my-routed":{"topology":"application-egress-host","sharing":"lease","owner":"broker"},
    "my-host":{"topology":"host","sharing":"lease","owner":"broker"}}}""")
  let profiles = parseJson("""{"schema":2,"profiles":{
    "custom-1":{"firewall":"my-firewall","enabled":true,"namespace":"my-proxied","tcp":{"enabled":true,"backend":"group-two"},
      "udp":{"enabled":true,"backend":"group-two"},"icmp":{"enabled":false},"dns":{"enabled":true},
      "flowtable":{"enabled":false,"tcp":true,"udp":true}},
    "custom-2":{"families":{"ipv4":"disabled"},"firewall":"another","enabled":true,"namespace":"my-proxied","tcp":{"enabled":true,"backend":"group-two"},
      "udp":{"enabled":true,"backend":"packet"},"icmp":{"enabled":false},"dns":{"enabled":true},
      "flowtable":{"enabled":false,"tcp":false,"udp":false}},
    "custom-3":{"firewall":"another","enabled":true,"namespace":"my-host","tcp":{"enabled":true,"backend":"host-native"},
      "udp":{"enabled":true,"backend":"host-native"},"icmp":{"enabled":false},"dns":{"enabled":true},
      "flowtable":{"enabled":false,"tcp":false,"udp":false}},
    "custom-4":{"firewall":"another","enabled":true,"namespace":"my-routed","tcp":{"enabled":true,"backend":"route"},
      "udp":{"enabled":false},"icmp":{"enabled":false},"dns":{"enabled":true},
      "flowtable":{"enabled":true,"tcp":true,"udp":false}},
    "custom-5":{"firewall":"another","enabled":true,"namespace":"my-proxied","tcp":{"enabled":true,"backend":"disabled"},
      "udp":{"enabled":false},"icmp":{"enabled":false},"dns":{"enabled":true},
      "flowtable":{"enabled":false,"tcp":false,"udp":true}}}}""")
  var budget = newJObject()
  for kind in ResourceKind: budget[resourceFields[kind]] = %100
  let limits = %*{"schema":2,"default_class":"mine","global_limits":budget.copy(),
    "per_uid":budget.copy(),"cpu":{},"classes":{"mine":budget.copy()}}
  for role in CpuInfrastructureRole:
    limits["cpu"][cpuRoleNames[role]]= %*{"weight":100,"quota_us":"max","period_us":100000}
  limits["classes"]["mine"]["cpu"]= %*{"weight":200,"quota_us":150000,"period_us":100000,"burst_us":20000}
  let parsedCpu=parseCpuPolicy(limits["classes"]["mine"]["cpu"],"fixture.cpu")
  if parsedCpu!=CpuPolicy(weight:200,quotaUs:150000,periodUs:100000,burstUs:20000) or
      cpuPolicyJson(parsedCpu)!=limits["classes"]["mine"]["cpu"]:return false
  for invalid in [
      """{"weight":0,"quota_us":"max","period_us":100000}""",
      """{"weight":10001,"quota_us":"max","period_us":100000}""",
      """{"weight":100,"quota_us":0,"period_us":100000}""",
      """{"weight":100,"quota_us":"default","period_us":100000}""",
      """{"weight":100,"quota_us":"max","period_us":999}""",
      """{"weight":100,"quota_us":"max","period_us":1000001}""",
      """{"weight":100,"quota_us":17592186044416,"period_us":100000}""",
      """{"weight":100,"quota_us":"max","period_us":100000,"burst_us":1}""",
      """{"weight":100,"quota_us":1000,"period_us":100000,"burst_us":1001}""",
      """{"weight":100,"quota_us":1000,"period_us":100000,"burst_us":-1}""",
      """{"weight":100,"quota_us":1000,"period_us":100000,"burst_us":"max"}""",
      """{"weight":100,"quota_us":"max"}"""]:
    var refused=false
    try:discard parseCpuPolicy(parseJson(invalid),"fixture.cpu")
    except ValueError:refused=true
    if not refused:return false
  let highMemory=parseMemoryHigh(parseJson("""{"broker":"max","engine":67108864}"""),"fixture.memory")
  if highMemory[cpuBroker]!=0 or highMemory[cpuEngine]!=67108864 or highMemory[cpuDns]!=0:return false
  for invalid in ["""{"broker":0}""","""{"probe":-1}""","""{"engine":"auto"}""",
                  """{"unknown":4096}""","""{"dns":1.5}"""]:
    var refused=false
    try:discard parseMemoryHigh(parseJson(invalid),"fixture.memory")
    except ValueError:refused=true
    if not refused:return false
  let firewall = parseJson("""{"schema":2,"policies":{"my-firewall":{},"another":{}}}""")
  let catalog = parseTransportCatalog(defaults, profiles, backends, veth, limits, firewall)
  let sel = parseSelectors(parseJson("""{"schema":2,"network":{"enabled":true,"profile":"custom-1","proxy":"profile"},
    "unrelated":true}"""), "fixture")
  let first = resolveTransport(catalog, sel)
  if first.profile.ipv4 != frRequired or first.profile.ipv6 != frOptional: return false
  if first.profile.firewall!="my-firewall" or first.workloadCpu!=parsedCpu or catalog.cpu[cpuBroker]!=CpuPolicy(weight:100,periodUs:100000) or
      first.groups.len != 1 or first.groups[0].channels != {channelTcp, channelUdp} or
      first.minimumReservation[capWorkers] != 8 or first.minimumReservation[capProcesses] != 4 or
      first.groups[0].backend.hev.copyBuffers != 32 or
      requested(first.profile.flowtable, channelTcp): return false
  let groupPlan=allocateDataPlane(first,20000,20005,3129,[20000,20002])
  if not groupPlan.privateProxy or groupPlan.workers!=8 or groupPlan.processes.len!=2 or
      groupPlan.dispatch.len!=1 or groupPlan.dispatch[0].listeners != @[20001,20003] or
      groupPlan.processes[1].backend.workers!=4: return false
  if engineCpuPlan(groupPlan,[0,1,2,3,4,5,6,7,65],[65]) != @[@[0,1,2,3],@[4,5,6,7]]:return false
  var constrained=catalog
  constrained.perUid[capWorkers]=2
  var floorRejected=false
  try:discard resolveTransport(constrained,sel)
  except ValueError:floorRejected=true
  if not floorRejected:return false
  constrained.strategies["group-two"].adaptiveWorkers=true
  let elastic=resolveTransport(constrained,sel)
  if elastic.minimumReservation[capWorkers]!=8:return false
  constrained.perUid[capWorkers]=1
  floorRejected=false
  try:discard resolveTransport(constrained,sel)
  except ValueError:floorRejected=true
  if not floorRejected:return false
  if parseKernelCpuList("0-3,65,65535\n") != @[0,1,2,3,65,65535]:return false
  # A second graph may share execution CPUs; its workers remain distinct
  # within that graph, even if the earlier graph occupied every CPU.
  if engineCpuPlan(groupPlan,[0,1,2,3,4,5,6,7],[7])!=
      @[@[0,1,2,3],@[4,5,6,7]]:return false
  let smallPlan=DataPlanePlan(privateProxy:true,workers:1,processes: @[
    EngineProcess(group:0,backend:BackendStrategy(driver:dkTproxy,workers:1))])
  if engineCpuPlan(smallPlan,[0,1,2,3],[0,0,1,2,3,65]) != @[@[1]]:return false
  if engineCpuPlan(smallPlan,[0],[0,0,0,0]) != @[@[0]]:return false
  var cpuRefused=false
  try:discard engineCpuPlan(groupPlan,[0,1,2,3,4,5,6],[])
  except ValueError:cpuRefused=true
  if not cpuRefused:return false
  var exhausted=false
  try: discard allocateDataPlane(first,20000,20001,3129,[20000])
  except ValueError: exhausted=true
  if not exhausted: return false
  let mixed = resolveTransport(catalog, ProfileSelectors(network:"custom-2"))
  if mixed.groups.len != 2 or mixed.minimumReservation[capProcesses] != 5 or
      mixed.minimumReservation[capWorkers] != 8 or not mixed.groups[1].backend.hev.tso or
      mixed.groups[1].backend.hev.uso: return false
  if mixed.profile.ipv4 != frDisabled or mixed.profile.ipv6 != frOptional: return false
  let mixedPlan=allocateDataPlane(mixed,20000,20005,3129,[])
  if mixedPlan.processes.len!=3 or mixedPlan.processes[2].listenerPort!=0 or
      mixedPlan.processes[2].channels!={channelUdp}: return false
  if engineCpuPlan(mixedPlan,[0,1,2,3,4,5,6,7,65],[]) != @[@[0,1,2,3],@[4,5,6,7],@[65]]:return false
  let host = resolveTransport(catalog, ProfileSelectors(network:"custom-3"))
  if host.topology.kind != tkHost or host.needsPrivateProxy or host.groups.len != 0 or
      requested(host.profile.flowtable, channelTcp): return false
  let hostPlan=allocateDataPlane(host,20000,20005,0,[])
  if hostPlan.privateProxy or hostPlan.processes.len!=0 or
      hostPlan.hostChannels!={channelTcp,channelUdp} or
      host.selectedBackends[channelTcp].socketTuning.congestionControl!="bbr": return false
  let routed = resolveTransport(catalog, ProfileSelectors(network:"custom-4"))
  if routed.topology.kind != tkApplicationEgressHost or routed.needsPrivateProxy or
      not requested(routed.profile.flowtable, channelTcp) or requested(routed.profile.flowtable, channelUdp):
    return false
  let routedPlan=allocateDataPlane(routed,20000,20005,0,[])
  if routedPlan.privateProxy or routedPlan.processes.len!=0 or
      routedPlan.directChannels!={channelTcp}: return false
  var rejected = false
  try: discard resolveTransport(catalog, ProfileSelectors(network:"custom-5"))
  except ValueError: rejected = true
  if not rejected: return false
  for invalid in [
      """{"network":{"enabled":true,"profile":"custom-1","proxy":"profile"}}""",
      """{"schema":1,"network":{"enabled":true,"profile":"custom-1","proxy":"profile"}}""",
      """{"schema":2,"network":{"profile":"custom-1"}}""",
      """{"schema":2,"network":{"enabled":true,"profile":"custom-1","proxy":"profile","backend":"route"},"firewall":{"profile":"another"}}""",
      """{"schema":2,"network":{"enabled":true,"profile":"custom-1","proxy":"profile"},"firewall":{"policy":"another"}}""",
      """{"schema":2,"network":{"enabled":true,"profile":"custom-1","proxy":"unknown"}}"""]:
    rejected = false
    try: discard parseSelectors(parseJson(invalid), "fixture")
    except ValueError: rejected = true
    if not rejected: return false
  rejected = false
  try: discard resolveTransport(catalog, ProfileSelectors(network:"custom-1", forbidProxy:true))
  except ValueError: rejected = true
  if not rejected: return false
  var bad = profiles.copy()
  bad["profiles"]["custom-2"]["families"]["ipv6"] = %"disabled"
  rejected = false
  try: discard parseTransportCatalog(defaults, bad, backends, veth, limits, firewall)
  except ValueError: rejected = true
  if not rejected: return false
  bad = profiles.copy()
  bad["profiles"]["custom-4"]["flowtable"]["udp"] = %true
  rejected = false
  try: discard parseTransportCatalog(defaults, bad, backends, veth, limits, firewall)
  except ValueError: rejected = true
  if not rejected: return false
  bad = backends.copy()
  bad["backends"]["group-two"]["parallelism"].delete("workers")
  rejected = false
  try: discard parseTransportCatalog(defaults, profiles, bad, veth, limits, firewall)
  except ValueError: rejected = true
  if not rejected: return false
  let torBackends=backends.copy()
  torBackends["drivers"]["tor"]= %*{"enabled":true}
  torBackends["backends"]["tor-route"]= %*{"driver":"tor"}
  let torVeth=veth.copy()
  torVeth["namespaces"]["tor-private"]= %*{"topology":"application-egress-host",
    "owner":"tor","sharing":"identity_generation"}
  let torProfiles=profiles.copy()
  torProfiles["profiles"]["tor-test"]= %*{"enabled":true,"namespace":"tor-private",
    "firewall":"another","tcp":{"enabled":true,"backend":"tor-route"},
    "udp":{"enabled":false},"icmp":{"enabled":false},"dns":{"enabled":false},
    "flowtable":{"enabled":false,"tcp":false,"udp":false}}
  let torCatalog=parseTransportCatalog(defaults,torProfiles,torBackends,torVeth,limits,firewall)
  let torSelection=resolveTransport(torCatalog,ProfileSelectors(network:"tor-test"))
  if torSelection.topology.owner!=okTor or torSelection.needsPrivateProxy or
      allocateDataPlane(torSelection,20000,20005,0,[]).torChannels!={channelTcp}:return false
  var torBad=torProfiles.copy()
  torBad["profiles"]["tor-test"]["flowtable"]["enabled"]= %true
  torBad["profiles"]["tor-test"]["flowtable"]["tcp"]= %true
  rejected=false
  try:discard parseTransportCatalog(defaults,torBad,torBackends,torVeth,limits,firewall)
  except ValueError:rejected=true
  if not rejected:return false
  torBad=torProfiles.copy()
  torBad["profiles"]["tor-test"]["tcp"]= %*{"enabled":false}
  rejected=false
  try:discard parseTransportCatalog(defaults,torBad,torBackends,torVeth,limits,firewall)
  except ValueError:rejected=true
  if not rejected:return false
  var used = default(ResourceBudget)
  used[capWorkers] = 93
  rejected = false
  try: checkReservation(used, first.minimumReservation, catalog.globalLimits, "overlap")
  except ValueError: rejected = true
  rejected
