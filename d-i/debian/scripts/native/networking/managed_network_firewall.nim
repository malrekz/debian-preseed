## Schema-2 normalized managed firewall. This module compiles configuration
## once per candidate generation. Its reference matcher is for tests and
## compiler equivalence, NOT a per-packet userspace firewall.
## All facts supplied to the matcher must come from authenticated kernel/owner
## state; no application may supply a zone, endpoint, listener or owner claim.
import std/[algorithm, json, net, sets, strutils, tables]
import managed_network_transport

type
  ZoneMatch* = enum
    zmOwnedEndpoint, zmNamespaceLoopback, zmHostAddresses, zmConnectedOrPrefix,
    zmPrefix, zmRemaining
  Direction* = enum fdOutbound, fdInbound
  WireProtocol* = enum fpTcp, fpUdp, fpIcmp, fpIcmpv6
  RuleAction* = enum faDeny, faAllow
  RuleMatch* = enum fmPorts, fmEndpoint, fmListener, fmIcmpTypes
  EndpointKind* = enum
    epNone, epManagedDns, epResolverListener, epConfiguredDnsUpstream,
    epSocks5Control, epAssociatedRelay, epTorListener, epAdminHttpListener
  ClientDns* = enum cdDisabled, cdUnchanged
  LocalDns* = enum ldAllow, ldDeny
  BpfHook* = enum
    bhCreate, bhRelease, bhConnect, bhBind, bhSendmsg, bhRecvmsg, bhSetsockopt,
    bhIngress, bhEgress
  IngressFilter* = enum ifNone, ifXdp, ifTcBpf
  Cidr* = object
    address*: IpAddress
    bits*: int
  Zone* = object
    name*: string
    kind*: ZoneMatch
    prefixes*: seq[Cidr]
  PeerListener* = object
    enabled*: bool
    ethernetPort*, wifiPort*: int
  FirewallRule* = object
    action*: RuleAction
    direction*: Direction
    zone*: int
    protocol*: WireProtocol
    anyAddress*: bool
    addresses*: seq[Cidr]
    kind*: RuleMatch
    anyPort*: bool
    ports*: seq[int]
    endpoint*: EndpointKind
    listener*: string
    icmpTypes*, icmpCodes*: seq[int]
    # Empty means no additional source-port restriction. An explicitly
    # empty list is invalid; the destination remains the selected bind.
    sourcePorts*: seq[int]
  CompiledFirewall* = object
    denies*, allows*: seq[FirewallRule]
    encryptedDns*: ClientDns
    localDns*: LocalDns
  CgroupBpf* = object
    enabled*: bool
    hooks*: set[BpfHook]
  ConntrackTuning* = object
    accounting*, timestamps*, checksum*: bool
    events*, maxRetransmissions*: int
    tcpLoose*, tcpBeLiberal*, tcpIgnoreInvalidRst*: bool
    tcpTimeouts*: array[10, int]
    udpTimeoutSeconds*, udpStreamTimeoutSeconds*: int
  FlowtablePolicy* = object
    enabled*, ipv4*, ipv6*, tcp*, udp*, counters*, requireAssured*: bool
    ingressPriority*, earlyGatePriority*, tcpTimeoutSeconds*, udpTimeoutSeconds*: int
    zones*: seq[int]
    directions*: set[Direction]
    ingressFilter*: IngressFilter
    conntrack*: ConntrackTuning
  FirewallCatalog* = object
    zones*: seq[Zone]
    listeners*: Table[string, PeerListener]
    policies*, ownerPolicies*: Table[string, CompiledFirewall]
    bpf*: CgroupBpf
    flowtable*: FlowtablePolicy
    hostZoneFirst*,hostZoneLast*:uint16 # exclusive administrator-reserved original-direction zones
    relatedErrors*, neighborDiscovery*, establishedReplies*, logDenied*: bool
    logRate*, logBurst*: int
  TupleFacts* = object
    remote*: IpAddress
    protocol*: WireProtocol
    direction*: Direction
    port*, sourcePort*, icmpType*, icmpCode*: int
    # Structural facts; exact trusted kernel and owner identity is mandatory.
    scopeVerified*, namespaceLoopback*, hostAddress*, connectedRoute*: bool
    endpoint*: EndpointKind
    endpointOwnerVerified*: bool
    listener*: string
    listenerOwnerVerified*, wifiUplink*: bool
  ForwardingFacts* = object
    hostLocal*, independentlyFenced*, authorized*, eligiblePacket*: bool
    replyConfirmed*, assured*, nativeCapabilityVerified*: bool
    zone*: int
    family*: IpAddressFamily
    direction*: Direction
  FlowtableDecision* = enum
    ftNotRequested, ftHostLocal, ftNoQualifiedSegment, ftGlobalDisabled,
    ftGlobalRestricted, ftDenied, ftClassicPacket, ftUnavailable, ftEligible

const
  tcpTimeoutFields* = ["syn_sent_seconds", "syn_recv_seconds", "established_seconds",
    "fin_wait_seconds", "close_wait_seconds", "last_ack_seconds", "time_wait_seconds",
    "close_seconds", "max_retrans_seconds", "unacknowledged_seconds"]
  ownerPolicyNames = ["resolver_frontend", "resolver_upstream", "host_resolver",
    "proxy_client", "tor_owner", "admin_http"]

proc arrayValues(node: JsonNode; where: string; maximum: int): seq[JsonNode] =
  # Empty Lua tables have one representation; only a typed array field
  # interprets {} as an empty list. It never means wildcard.
  check(node != nil, where, "missing array")
  if node.kind == JObject and node.len == 0: return
  check(node.kind == JArray and node.len <= maximum, where, "expected bounded array")
  for item in node: result.add(item)

proc stringArray(node: JsonNode; where: string; maximum: int): seq[string] =
  var seen = initHashSet[string]()
  for item in arrayValues(node, where, maximum):
    check(item.kind == JString and item.getStr().len in 1..4096, where, "invalid string entry")
    let value = item.getStr()
    check(value notin seen, where, "duplicate array entry")
    seen.incl(value)
    result.add(value)

proc namedMap(node: JsonNode; where: string; limit: int) =
  check(node != nil and node.kind == JObject and node.len <= limit, where, "expected bounded named map")
  for name in node.keys:
    check(validName(name), where, "invalid identifier")

proc directionOf(value, where: string): Direction =
  case value
  of "outbound": fdOutbound
  of "inbound": fdInbound
  else: reject(where, "unknown direction")

proc protocolOf(value, where: string): WireProtocol =
  case value
  of "tcp": fpTcp
  of "udp": fpUdp
  of "icmp": fpIcmp
  of "icmpv6": fpIcmpv6
  else: reject(where, "unknown protocol")

proc zoneKind(value, where: string): ZoneMatch =
  case value
  of "owned_endpoint": zmOwnedEndpoint
  of "namespace_loopback": zmNamespaceLoopback
  of "host_addresses": zmHostAddresses
  of "connected_or_prefix": zmConnectedOrPrefix
  of "prefix": zmPrefix
  of "remaining": zmRemaining
  else: reject(where, "unknown zone classifier")

proc normalizeAddress*(ip: IpAddress): IpAddress =
  if ip.family != IpAddressFamily.IPv6: return ip
  for i in 0..<10:
    if ip.address_v6[i] != 0: return ip
  if ip.address_v6[10] != 255 or ip.address_v6[11] != 255: return ip
  result = IpAddress(family: IpAddressFamily.IPv4)
  for i in 0..<4: result.address_v4[i] = ip.address_v6[12 + i]

proc addressBit(ip: IpAddress; bit: int): bool =
  let octet = if ip.family == IpAddressFamily.IPv4:
    ip.address_v4[bit div 8] else: ip.address_v6[bit div 8]
  (octet and (1'u8 shl (7 - bit mod 8))) != 0

proc parseCidr(value, where: string; family: IpAddressFamily): Cidr =
  let parts = value.split('/')
  check(parts.len == 2 and parts[1].len in 1..3 and
    parts[1].allCharsInSet({'0'..'9'}) and '%' notin parts[0], where, "expected CIDR")
  try: result.address = parseIpAddress(parts[0])
  except ValueError: reject(where, "invalid IP literal")
  check(result.address.family == family and normalizeAddress(result.address).family == family,
    where, "incorrect or mapped address family")
  result.bits = parseInt(parts[1])
  let width = if family == IpAddressFamily.IPv4: 32 else: 128
  check(result.bits in 0..width and $result.bits == parts[1], where, "invalid prefix length")
  for bit in result.bits..<width:
    check(not addressBit(result.address, bit), where, "CIDR has host bits")

proc contains*(prefix: Cidr; address: IpAddress): bool =
  let ip = normalizeAddress(address)
  if prefix.address.family != ip.family: return false
  let fullBytes = prefix.bits shr 3
  let remBits = prefix.bits and 7
  if ip.family == IpAddressFamily.IPv4:
    for i in 0 ..< fullBytes:
      if prefix.address.address_v4[i] != ip.address_v4[i]: return false
    if remBits != 0:
      let mask = uint8((0xff'u32 shl (8 - remBits)) and 0xff'u32)
      if (prefix.address.address_v4[fullBytes] and mask) != (ip.address_v4[fullBytes] and mask):
        return false
  else:
    for i in 0 ..< fullBytes:
      if prefix.address.address_v6[i] != ip.address_v6[i]: return false
    if remBits != 0:
      let mask = uint8((0xff'u32 shl (8 - remBits)) and 0xff'u32)
      if (prefix.address.address_v6[fullBytes] and mask) != (ip.address_v6[fullBytes] and mask):
        return false
  true

proc prefixSet(node: JsonNode; where: string): seq[Cidr] =
  var seen = initHashSet[string]()
  for family in IpAddressFamily:
    let key = if family == IpAddressFamily.IPv4: "ipv4" else: "ipv6"
    for value in stringArray(node[key], where & "." & key, 256):
      let prefix = parseCidr(value, where & "." & key, family)
      let identity = $prefix.address & "/" & $prefix.bits
      check(identity notin seen, where, "duplicate normalized prefix")
      seen.incl(identity)
      result.add(prefix)

proc portSet(node: JsonNode; where: string): seq[int] =
  var seen = initHashSet[int]()
  for item in arrayValues(node, where, 256):
    check(item.kind == JInt and item.getBiggestInt() in 1..65535, where, "invalid port")
    let port = item.getInt()
    check(port notin seen, where, "duplicate port")
    seen.incl(port)
    result.add(port)
  result.sort()

proc zoneIndex(zones: openArray[Zone]; name, where: string): int =
  for i, zone in zones:
    if zone.name == name: return i
  reject(where, "unknown zone")

proc parseZones(node: JsonNode): seq[Zone] =
  var seen = initHashSet[string]()
  var previous = -1
  for row in arrayValues(node, "firewall.zones", 256):
    let where = "firewall.zones"
    let name = nameField(row, "name", where)
    let kind = zoneKind(fieldText(row, "match", where), where)
    check(name notin seen, where, "duplicate zone")
    check(ord(kind) >= previous, where, "classifier precedence violation")
    if kind in {zmOwnedEndpoint, zmNamespaceLoopback, zmHostAddresses, zmRemaining}:
      check(ord(kind) > previous, where, "duplicate structural classifier")
      shape(row, where, ["name", "match"])
    else:
      shape(row, where, ["name", "match", "ipv4", "ipv6"])
    var zone = Zone(name: name, kind: kind)
    if kind in {zmConnectedOrPrefix, zmPrefix}: zone.prefixes = prefixSet(row, where & "." & name)
    seen.incl(name)
    previous = ord(kind)
    result.add(zone)
  check(result.len >= 4 and result[0].kind == zmOwnedEndpoint and
    result[1].kind == zmNamespaceLoopback and result[2].kind == zmHostAddresses and
    result[^1].kind == zmRemaining, "firewall.zones", "required structural classifier ordering")

proc classify*(zones: openArray[Zone]; facts: TupleFacts): int =
  if not facts.scopeVerified: return -1
  for i, zone in zones:
    case zone.kind
    of zmOwnedEndpoint:
      if facts.endpoint != epNone: return i
    of zmNamespaceLoopback:
      if facts.namespaceLoopback: return i
    of zmHostAddresses:
      if facts.hostAddress: return i
    of zmConnectedOrPrefix, zmPrefix:
      if zone.kind == zmConnectedOrPrefix and facts.connectedRoute: return i
      for prefix in zone.prefixes:
        if prefix.contains(facts.remote): return i
    of zmRemaining: return i
  -1

proc endpointOf(value, where: string): EndpointKind =
  case value
  of "managed_dns": epManagedDns
  of "resolver_listener": epResolverListener
  of "configured_dns_upstream": epConfiguredDnsUpstream
  of "socks5_control": epSocks5Control
  of "associated_relay": epAssociatedRelay
  of "tor_listener": epTorListener
  of "admin_http_listener": epAdminHttpListener
  else: reject(where, "unknown owner-bound endpoint")

proc endpointCompatible(endpoint: EndpointKind; direction: Direction; protocol: WireProtocol): bool =
  case endpoint
  of epManagedDns, epResolverListener:
    direction == fdOutbound and protocol in {fpTcp, fpUdp}
  of epConfiguredDnsUpstream, epSocks5Control, epTorListener:
    direction == fdOutbound and protocol == fpTcp
  of epAssociatedRelay: direction == fdOutbound and protocol == fpUdp
  of epAdminHttpListener: direction == fdInbound and protocol == fpTcp
  of epNone: false

proc icmpNumber(value: string; protocol: WireProtocol; where: string): int =
  case protocol
  of fpIcmp:
    case value
    of "echo-request": 8
    of "echo-reply": 0
    of "destination-unreachable": 3
    of "time-exceeded": 11
    of "parameter-problem": 12
    else: reject(where, "unsupported ICMPv4 type")
  of fpIcmpv6:
    case value
    of "echo-request": 128
    of "echo-reply": 129
    of "destination-unreachable": 1
    of "packet-too-big": 2
    of "time-exceeded": 3
    of "parameter-problem": 4
    else: reject(where, "unsupported ICMPv6 type")
  else: reject(where, "ICMP type on non-ICMP protocol")

const
  relatedCodes4 = [(kind:3,last:15),(kind:11,last:1),(kind:12,last:2)]
  relatedCodes6 = [(kind:1,last:7),(kind:2,last:0),(kind:3,last:1),(kind:4,last:10)]

proc relatedTransportErrorType*(family:IpAddressFamily; kind,code:int):bool =
  ## Error shape only. An independent confirmed parent is still required.
  if code notin 0..255:return false
  if family==IpAddressFamily.IPv4:
    for row in relatedCodes4:
      if kind==row.kind:return code<=row.last
  else:
    for row in relatedCodes6:
      if kind==row.kind:return code<=row.last
  false

proc generalIcmpLastCode(family:IpAddressFamily; kind:int):int =
  if family==IpAddressFamily.IPv4:
    if kind == 0 or kind == 8:return 0
    for row in relatedCodes4:
      if kind==row.kind:return row.last
  else:
    if kind == 128 or kind == 129:return 0
    for row in relatedCodes6:
      if kind==row.kind:return row.last
  -1

proc validGeneralIcmpCode*(family:IpAddressFamily; kind,code:int):bool =
  code>=0 and code<=generalIcmpLastCode(family,kind)

proc parseRule(node: JsonNode; where: string; zones: openArray[Zone];
               addresses: Table[string, seq[Cidr]]; ports: Table[string, seq[int]];
               listeners: Table[string, PeerListener]): FirewallRule =
  shape(node, where, ["action", "direction", "zone", "protocol", "addresses"],
    ["ports", "endpoint", "listener", "types", "source_ports", "codes"])
  result.action = if enumField(node, "action", where, ["allow", "deny"]) == "allow": faAllow else: faDeny
  result.direction = directionOf(fieldText(node, "direction", where), where)
  result.protocol = protocolOf(fieldText(node, "protocol", where), where)
  result.zone = zoneIndex(zones, nameField(node, "zone", where), where)
  let addrName = nameField(node, "addresses", where)
  result.anyAddress = addrName == "any"
  if not result.anyAddress:
    check(addresses.hasKey(addrName), where, "unknown address set")
    result.addresses = addresses[addrName]
  var matchCount = 0
  for key in ["ports", "endpoint", "listener", "types"]:
    if node.hasKey(key): inc matchCount
  check(matchCount == 1, where, "exactly one typed match required")
  let service = zones[result.zone].kind == zmOwnedEndpoint
  if node.hasKey("endpoint"):
    result.kind = fmEndpoint
    result.endpoint = endpointOf(fieldText(node, "endpoint", where), where)
    check(service and endpointCompatible(result.endpoint, result.direction, result.protocol),
      where, "invalid endpoint direction/protocol/zone")
  else:
    check(not service, where, "reserved service zone requires exact endpoint")
    if node.hasKey("listener"):
      result.kind = fmListener
      result.listener = nameField(node, "listener", where)
      check(listeners.hasKey(result.listener) and result.direction == fdInbound and
        result.protocol in {fpTcp, fpUdp}, where, "invalid inbound listener")
    elif node.hasKey("ports"):
      result.kind = fmPorts
      check(result.protocol in {fpTcp, fpUdp}, where, "ports require TCP/UDP")
      let value = node["ports"]
      if value.kind == JString:
        let name = value.getStr()
        result.anyPort = name == "any"
        if not result.anyPort:
          check(ports.hasKey(name), where, "unknown port set")
          result.ports = ports[name]
      else:
        result.ports = portSet(value, where & ".ports")
    else:
      result.kind = fmIcmpTypes
      check(result.protocol in {fpIcmp, fpIcmpv6}, where, "types require ICMP")
      for value in stringArray(node["types"], where & ".types", 256):
        result.icmpTypes.add(icmpNumber(value, result.protocol, where))
      check(result.icmpTypes.len > 0, where, "empty ICMP type set")
  if node.hasKey("source_ports"):
    check(result.direction==fdInbound and result.kind in {fmPorts,fmListener} and
      result.protocol in {fpTcp,fpUdp},where,"source_ports requires independent inbound transport")
    let value=node["source_ports"]
    if value.kind==JString:
      let name=value.getStr()
      if name!="any":
        check(ports.hasKey(name) and ports[name].len>0,where,"unknown or empty source port set")
        result.sourcePorts=ports[name]
    else:
      result.sourcePorts=portSet(value,where & ".source_ports")
      check(result.sourcePorts.len>0,where,"empty source port set")
  if node.hasKey("codes"):
    check(result.kind==fmIcmpTypes and result.icmpTypes.len==1,where,
      "codes requires exactly one ICMP type")
    let family=if result.protocol==fpIcmp:IpAddressFamily.IPv4 else:IpAddressFamily.IPv6
    var seen:set[uint8]
    for item in arrayValues(node["codes"],where & ".codes",256):
      check(item.kind==JInt and item.getBiggestInt() in 0..255,where,"invalid ICMP code")
      let code=item.getInt()
      check(validGeneralIcmpCode(family,result.icmpTypes[0],code) and
        uint8(code) notin seen,where,"unsupported or duplicate ICMP code")
      seen.incl(uint8(code))
      result.icmpCodes.add(code)
    check(result.icmpCodes.len>0,where,"empty ICMP code set")
    result.icmpCodes.sort()

proc parseClient(node: JsonNode; where: string): ClientDns =
  shape(node, where, ["encrypted_dns"])
  if enumField(node, "encrypted_dns", where, ["disabled", "unchanged"]) == "disabled":
    cdDisabled else: cdUnchanged

proc parseLocal(node: JsonNode; where: string): LocalDns =
  shape(node, where, ["local_domains"])
  if enumField(node, "local_domains", where, ["allow", "deny"]) == "allow": ldAllow else: ldDeny

proc compose(node: JsonNode; where: string; globals: openArray[string];
             ruleSets: Table[string, seq[FirewallRule]];
             defaultClient: ClientDns; defaultLocal: LocalDns; maximum: int): CompiledFirewall =
  shape(node, where, ["rule_sets"], ["client", "dns"])
  result.encryptedDns = defaultClient
  result.localDns = defaultLocal
  if node.hasKey("client"): result.encryptedDns = parseClient(node["client"], where & ".client")
  if node.hasKey("dns"): result.localDns = parseLocal(node["dns"], where & ".dns")
  var seen = initHashSet[string]()
  let extra = stringArray(node["rule_sets"], where & ".rule_sets", maximum)
  var selected = newSeqOfCap[string](globals.len + extra.len)
  selected.add(globals)
  selected.add(extra)
  for name in selected:
    check(name notin seen and ruleSets.hasKey(name), where, "duplicate or unknown rule set")
    seen.incl(name)
    for rule in ruleSets[name]:
      check(result.denies.len + result.allows.len < maximum, where, "compiled rule bound exceeded")
      if rule.action == faDeny: result.denies.add(rule)
      else: result.allows.add(rule)

proc parseBpf(node: JsonNode): CgroupBpf =
  const path = "firewall.cgroup_bpf"
  shape(node, path, ["enabled", "socket", "packet"])
  result.enabled = boolean(node, "enabled", path)
  const socketKeys = ["create", "release", "connect", "bind", "sendmsg", "recvmsg", "setsockopt"]
  shape(node["socket"], path & ".socket", socketKeys)
  for i, key in socketKeys:
    if boolean(node["socket"], key, path & ".socket"): result.hooks.incl(BpfHook(i))
  shape(node["packet"], path & ".packet", ["ingress", "egress"])
  if boolean(node["packet"], "ingress", path & ".packet"): result.hooks.incl(bhIngress)
  if boolean(node["packet"], "egress", path & ".packet"): result.hooks.incl(bhEgress)

proc requested*(bpf: CgroupBpf; hook: BpfHook): bool =
  bpf.enabled and hook in bpf.hooks

proc parseFlowtable(node: JsonNode; zones: openArray[Zone]): FlowtablePolicy =
  const path = "firewall.flowtable"
  shape(node, path, ["enabled", "families", "protocols", "zones", "directions",
    "driver", "ingress_priority", "counters", "tcp", "udp", "conntrack", "security"])
  result.enabled = boolean(node, "enabled", path)
  discard enumField(node, "driver", path, ["nftables"])
  result.ingressPriority = integer(node, "ingress_priority", path, -1000, 1000)
  result.earlyGatePriority = result.ingressPriority - 1
  result.counters = boolean(node, "counters", path)
  shape(node["families"], path & ".families", ["ipv4", "ipv6"])
  result.ipv4 = boolean(node["families"], "ipv4", path & ".families")
  result.ipv6 = boolean(node["families"], "ipv6", path & ".families")
  shape(node["protocols"], path & ".protocols", ["tcp", "udp"])
  result.tcp = boolean(node["protocols"], "tcp", path & ".protocols")
  result.udp = boolean(node["protocols"], "udp", path & ".protocols")
  for value in stringArray(node["zones"], path & ".zones", 256):
    result.zones.add(zoneIndex(zones, value, path & ".zones"))
  for value in stringArray(node["directions"], path & ".directions", 2):
    result.directions.incl(directionOf(value, path & ".directions"))
  for key in ["tcp", "udp"]:
    shape(node[key], path & "." & key, ["timeout_seconds"])
  result.tcpTimeoutSeconds = integer(node["tcp"], "timeout_seconds", path & ".tcp", 1, 3600)
  result.udpTimeoutSeconds = integer(node["udp"], "timeout_seconds", path & ".udp", 1, 3600)
  let ct = node["conntrack"]
  const cp = "firewall.flowtable.conntrack"
  shape(ct, cp, ["accounting", "events", "timestamps", "checksum", "tcp", "udp"])
  result.conntrack.accounting = boolean(ct, "accounting", cp)
  result.conntrack.events = integer(ct, "events", cp, 0, 2)
  result.conntrack.timestamps = boolean(ct, "timestamps", cp)
  result.conntrack.checksum = boolean(ct, "checksum", cp)
  let tcp = ct["tcp"]
  const tp = "firewall.flowtable.conntrack.tcp"
  shape(tcp, tp, ["loose", "be_liberal", "ignore_invalid_rst", "max_retransmissions", "timeouts"])
  result.conntrack.tcpLoose = boolean(tcp, "loose", tp)
  result.conntrack.tcpBeLiberal = boolean(tcp, "be_liberal", tp)
  result.conntrack.tcpIgnoreInvalidRst = boolean(tcp, "ignore_invalid_rst", tp)
  check(result.conntrack.checksum and not result.conntrack.tcpLoose and
    not result.conntrack.tcpBeLiberal and not result.conntrack.tcpIgnoreInvalidRst,
    cp, "strict private-router conntrack required")
  result.conntrack.maxRetransmissions = integer(tcp, "max_retransmissions", tp, 1, 255)
  shape(tcp["timeouts"], tp & ".timeouts", tcpTimeoutFields)
  for i, key in tcpTimeoutFields:
    result.conntrack.tcpTimeouts[i] = integer(tcp["timeouts"], key, tp & ".timeouts", 1, 604800)
  let udp = ct["udp"]
  const up = "firewall.flowtable.conntrack.udp"
  shape(udp, up, ["timeout_seconds", "stream_timeout_seconds"])
  result.conntrack.udpTimeoutSeconds = integer(udp, "timeout_seconds", up, 1, 604800)
  result.conntrack.udpStreamTimeoutSeconds = integer(udp, "stream_timeout_seconds", up, 1, 604800)
  let security = node["security"]
  const sp = "firewall.flowtable.security"
  shape(security, sp, ["require_assured", "enforcement", "revocation", "ingress_filter"])
  result.requireAssured = boolean(security, "require_assured", sp)
  discard enumField(security, "enforcement", sp, ["independent_host"])
  discard enumField(security, "revocation", sp, ["gate_first"])
  shape(security["ingress_filter"], sp & ".ingress_filter", ["driver"])
  case enumField(security["ingress_filter"], "driver", sp & ".ingress_filter", ["none", "xdp", "tc-bpf"])
  of "none": result.ingressFilter = ifNone
  of "xdp": result.ingressFilter = ifXdp
  else: result.ingressFilter = ifTcBpf

proc compileFirewall*(node: JsonNode; bounds: ParserBounds): FirewallCatalog =
  validateBounds(node, bounds, "firewall")
  shape(node, "firewall", ["schema", "defaults", "cgroup_bpf", "flowtable", "zones",
    "address_sets", "port_sets", "listeners", "global_rule_sets", "rule_sets",
    "policies", "owner_policies", "control", "logging"],["host_conntrack_zones"])
  schema(node, "firewall")
  # No implicit use of an arbitrary zone in an existing host ruleset.
  if node.hasKey("host_conntrack_zones"):
    let reserved=node["host_conntrack_zones"]
    const zp="firewall.host_conntrack_zones"
    shape(reserved,zp,["first","last"])
    result.hostZoneFirst=uint16(integer(reserved,"first",zp,1,65535))
    result.hostZoneLast=uint16(integer(reserved,"last",zp,1,65535))
    check(result.hostZoneFirst<=result.hostZoneLast,zp,"invalid exclusive host zone interval")
  result.zones = parseZones(node["zones"])
  result.bpf = parseBpf(node["cgroup_bpf"])
  result.flowtable = parseFlowtable(node["flowtable"], result.zones)
  shape(node["defaults"], "firewall.defaults", ["client", "dns"])
  let defaultClient = parseClient(node["defaults"]["client"], "firewall.defaults.client")
  let defaultLocal = parseLocal(node["defaults"]["dns"], "firewall.defaults.dns")
  var addresses = initTable[string, seq[Cidr]]()
  namedMap(node["address_sets"], "firewall.address_sets", bounds.maxRules)
  for name, row in node["address_sets"]:
    check(name != "any", "firewall.address_sets", "reserved wildcard name")
    shape(row, "firewall.address_sets." & name, ["ipv4", "ipv6"])
    addresses[name] = prefixSet(row, "firewall.address_sets." & name)
  var ports = initTable[string, seq[int]]()
  namedMap(node["port_sets"], "firewall.port_sets", bounds.maxRules)
  for name, row in node["port_sets"]:
    check(name != "any", "firewall.port_sets", "reserved wildcard name")
    ports[name] = portSet(row, "firewall.port_sets." & name)
  result.listeners = initTable[string, PeerListener]()
  namedMap(node["listeners"], "firewall.listeners", bounds.maxRules)
  for name, row in node["listeners"]:
    let path = "firewall.listeners." & name
    shape(row, path, ["enabled", "bind", "ports"])
    discard enumField(row, "bind", path, ["selected_uplink"])
    shape(row["ports"], path & ".ports", ["ethernet", "wifi"])
    result.listeners[name] = PeerListener(enabled: boolean(row, "enabled", path),
      ethernetPort: integer(row["ports"], "ethernet", path & ".ports", 1, 65535),
      wifiPort: integer(row["ports"], "wifi", path & ".ports", 1, 65535))
  var ruleSets = initTable[string, seq[FirewallRule]]()
  var count = 0
  namedMap(node["rule_sets"], "firewall.rule_sets", bounds.maxRules)
  for name, rows in node["rule_sets"]:
    var rules: seq[FirewallRule]
    for row in arrayValues(rows, "firewall.rule_sets." & name, bounds.maxRules):
      check(count < bounds.maxRules, "firewall.rule_sets", "aggregate rule bound exceeded")
      inc count
      rules.add(parseRule(row, "firewall.rule_sets." & name, result.zones, addresses, ports, result.listeners))
    ruleSets[name] = rules
  let globals = stringArray(node["global_rule_sets"], "firewall.global_rule_sets", bounds.maxRules)
  for name in globals:
    check(ruleSets.hasKey(name), "firewall.global_rule_sets", "unknown global rule set")
  registry(node["policies"], "firewall.policies", bounds.maxProfiles)
  result.policies = initTable[string, CompiledFirewall]()
  for name, row in node["policies"]:
    result.policies[name] = compose(row, "firewall.policies." & name, globals,
      ruleSets, defaultClient, defaultLocal, bounds.maxRules)
  shape(node["owner_policies"], "firewall.owner_policies", ownerPolicyNames)
  result.ownerPolicies = initTable[string, CompiledFirewall]()
  for name, row in node["owner_policies"]:
    result.ownerPolicies[name] = compose(row, "firewall.owner_policies." & name, @[],
      ruleSets, defaultClient, defaultLocal, bounds.maxRules)
  let control = node["control"]
  shape(control, "firewall.control", ["related_errors", "neighbor_discovery", "established_replies"])
  result.relatedErrors = boolean(control, "related_errors", "firewall.control")
  result.neighborDiscovery = boolean(control, "neighbor_discovery", "firewall.control")
  result.establishedReplies = boolean(control, "established_replies", "firewall.control")
  let log = node["logging"]
  shape(log, "firewall.logging", ["denied", "rate_per_second", "burst"])
  result.logDenied = boolean(log, "denied", "firewall.logging")
  result.logRate = integer(log, "rate_per_second", "firewall.logging", 1, 65535)
  result.logBurst = integer(log, "burst", "firewall.logging", 1, 65535)

proc ruleMatches(rule: FirewallRule; zone: int; facts: TupleFacts; catalog: FirewallCatalog): bool =
  if rule.zone != zone or rule.direction != facts.direction or rule.protocol != facts.protocol: return false
  if not rule.anyAddress:
    var matched = false
    for prefix in rule.addresses:
      if prefix.contains(facts.remote):
        matched = true
        break
    if not matched: return false
  if rule.sourcePorts.len>0 and facts.sourcePort notin rule.sourcePorts:return false
  case rule.kind
  of fmPorts:
    facts.port in 1..65535 and (rule.anyPort or facts.port in rule.ports)
  of fmEndpoint:
    facts.endpointOwnerVerified and facts.endpoint == rule.endpoint
  of fmListener:
    if not facts.listenerOwnerVerified or facts.listener != rule.listener: return false
    let listener = catalog.listeners[rule.listener]
    listener.enabled and facts.port == (if facts.wifiUplink: listener.wifiPort else: listener.ethernetPort)
  of fmIcmpTypes:
    facts.icmpType in rule.icmpTypes and
      (rule.icmpCodes.len==0 or facts.icmpCode in rule.icmpCodes)

proc referenceAllows*(catalog: FirewallCatalog; policy: CompiledFirewall; facts: TupleFacts): bool =
  ## Test/compile-time reference only. The caller must additionally enforce
  ## enabled transport, actual endpoints, original/translated tuples, reply
  ## state, resource limits and generation at all required kernel boundaries.
  let zone = classify(catalog.zones, facts)
  if zone < 0: return false
  if facts.endpoint != epNone and not facts.endpointOwnerVerified: return false
  # An inbound transport ACL is not a listener ownership receipt.
  # Generic port rules must not bypass the independent owner check.
  # Typed service endpoints retain their separate endpoint receipt.
  if facts.direction == fdInbound and facts.protocol in {fpTcp, fpUdp} and facts.endpoint == epNone:
    if not facts.listenerOwnerVerified or facts.port notin 1..65535 or
        facts.sourcePort notin 1..65535: return false
    if facts.listener.len > 0:
      if not catalog.listeners.hasKey(facts.listener): return false
      let listener = catalog.listeners[facts.listener]
      if not listener.enabled or facts.port != (if facts.wifiUplink: listener.wifiPort else: listener.ethernetPort):
        return false
  let family = normalizeAddress(facts.remote).family
  if (facts.protocol == fpIcmp and family != IpAddressFamily.IPv4) or
      (facts.protocol == fpIcmpv6 and family != IpAddressFamily.IPv6): return false
  if facts.protocol in {fpIcmp,fpIcmpv6} and
      not validGeneralIcmpCode(family,facts.icmpType,facts.icmpCode):return false
  for rule in policy.denies:
    if ruleMatches(rule, zone, facts, catalog): return false
  for rule in policy.allows:
    if ruleMatches(rule, zone, facts, catalog): return true
  false

proc proxyClientEndpointAllowed*(catalog:FirewallCatalog; endpoint:EndpointKind;
                                 port:int; ownerVerified:bool):bool =
  ## The private SOCKS control/association endpoints have separate
  ## authoritative owner policy. Neither a generic loopback allowance
  ## nor an application destination ACL can grant them. The real relay
  ## port is supplied only after the SOCKS reply and socket-owner proof.
  if endpoint notin {epSocks5Control,epAssociatedRelay} or
      port notin 1..65535 or not ownerVerified or
      not catalog.ownerPolicies.hasKey("proxy_client"):return false
  let facts=TupleFacts(remote:parseIpAddress("127.0.0.1"),
    protocol:(if endpoint==epSocks5Control:fpTcp else:fpUdp),
    direction:fdOutbound,port:port,scopeVerified:true,
    endpoint:endpoint,endpointOwnerVerified:ownerVerified)
  referenceAllows(catalog,catalog.ownerPolicies["proxy_client"],facts)

proc flowtableDecision*(policy: FlowtablePolicy; request: FlowtableRequest;
                        channel: ChannelKind; facts: ForwardingFacts): FlowtableDecision =
  ## This decision can authorize a *cache candidate*, never a new traffic
  ## grant. Actual attachment/flow admission and independent H enforcement
  ## still require owner ACKs and kernel evidence.
  if not requested(request, channel): return ftNotRequested
  if facts.hostLocal: return ftHostLocal
  if not facts.independentlyFenced: return ftNoQualifiedSegment
  if not facts.authorized: return ftDenied
  if not policy.enabled: return ftGlobalDisabled
  if (channel == channelTcp and not policy.tcp) or (channel == channelUdp and not policy.udp) or
      (facts.family == IpAddressFamily.IPv4 and not policy.ipv4) or
      (facts.family == IpAddressFamily.IPv6 and not policy.ipv6) or
      facts.zone notin policy.zones or facts.direction notin policy.directions:
    return ftGlobalRestricted
  if not facts.eligiblePacket or not facts.replyConfirmed or
      (policy.requireAssured and not facts.assured): return ftClassicPacket
  if not facts.nativeCapabilityVerified: return ftUnavailable
  ftEligible


proc addressWidth(ip:IpAddress):int =
  if ip.family==IpAddressFamily.IPv4: 32 else: 128

proc exactPrefix(ip:IpAddress):Cidr =
  let normalized=normalizeAddress(ip)
  Cidr(address:normalized,bits:addressWidth(normalized))

proc validPrefix(prefix:Cidr):bool =
  let width=addressWidth(prefix.address)
  if prefix.bits notin 0..width or normalizeAddress(prefix.address).family!=prefix.address.family:
    return false
  for bit in prefix.bits..<width:
    if addressBit(prefix.address,bit):return false
  true

type
  VerifiedEndpoint* = object
    address*: IpAddress
    protocol*: WireProtocol
    port*: int
    kind*: EndpointKind
    # A reserved tuple is classified as a service even before authorization.
    # Only the verified relationship between this owner and the endpoint
    # grants access; a reserved but unverified tuple is never ordinary WAN.
    ownerAuthorized*: bool
  TupleInventory* = object
    complete*, ipv4Ready*, ipv6Ready*, hostLocal*: bool
    # Generated ULA source has no authenticated globally routable prefix.
    # Only the trusted workload compiler sets this restriction.
    nativeUlaOnly*: bool
    hostAddresses*: seq[IpAddress]
    namespaceLocal*, connected*, reservedOrdinary*: seq[Cidr]
    endpoints*: seq[VerifiedEndpoint]
  PortInterval* = object
    first*, last*: int
  TupleCell* = object
    remote*: Cidr
    protocol*: WireProtocol
    zone*: int
    endpoint*: EndpointKind
    ports*: seq[PortInterval]
  OutboundProjection* = object
    cells*: seq[TupleCell]
    compiled*: bool
  ListenerUplink* = object
    address*: IpAddress
    ifindex*: int
    ifname*: string
    wifi*: bool
  InboundListenerBinding* = object
    listener*: string
    uplink*: ListenerUplink
    protocol*: WireProtocol
    port*: int
  InboundPolicyCell* = object
    binding*: int
    remote*: Cidr
    zone*: int
    remotePorts*: seq[PortInterval]
  InboundProjection* = object
    ## Conditional policy only. These rows are NOT socket, route,
    ## conntrack-zone or association ownership receipts.
    bindings*: seq[InboundListenerBinding]
    cells*: seq[InboundPolicyCell]
    compiled*: bool
  IcmpPolicyCell* = object
    remote*: Cidr
    protocol*: WireProtocol
    direction*: Direction
    zone*: int
    kind*: uint8
    codes*: set[uint8]
  IcmpProjection* = object
    # General control policy is independent of scoped related errors
    # and infrastructure neighbor discovery. It grants no raw socket.
    cells*: seq[IcmpPolicyCell]
    compiled*: bool
  ProxyAcl* = object
    # Positive ordinary destinations from the exact canonical projection.
    # Association commands are not ordinary egress grants. Exact startup
    # client ports belong only to the loopback command-plane ACL.
    egress: OutboundProjection
    associationFamilies: set[IpAddressFamily]
    startupPorts: array[2,uint16]

proc cloneListenerUplink*(src: ListenerUplink): ListenerUplink =
  ListenerUplink(address: src.address, ifindex: src.ifindex, ifname: src.ifname, wifi: src.wifi)

proc cloneInboundListenerBinding*(src: InboundListenerBinding): InboundListenerBinding =
  InboundListenerBinding(
    listener: src.listener,
    uplink: cloneListenerUplink(src.uplink),
    protocol: src.protocol,
    port: src.port)

proc cloneTupleCell*(src: TupleCell): TupleCell =
  TupleCell(
    remote: src.remote,
    protocol: src.protocol,
    zone: src.zone,
    endpoint: src.endpoint,
    ports: src.ports)

proc cloneOutboundProjection*(src: OutboundProjection): OutboundProjection =
  result.compiled = src.compiled
  if src.cells.len > 0:
    result.cells = newSeqOfCap[TupleCell](src.cells.len)
    for i in 0 ..< src.cells.len:
      result.cells.add(cloneTupleCell(src.cells[i]))

proc cloneInboundProjection*(src: InboundProjection): InboundProjection =
  result.compiled = src.compiled
  if src.bindings.len > 0:
    result.bindings = newSeqOfCap[InboundListenerBinding](src.bindings.len)
    for i in 0 ..< src.bindings.len:
      result.bindings.add(cloneInboundListenerBinding(src.bindings[i]))
  if src.cells.len > 0:
    result.cells = newSeqOfCap[InboundPolicyCell](src.cells.len)
    for i in 0 ..< src.cells.len:
      result.cells.add(InboundPolicyCell(
        binding: src.cells[i].binding,
        remote: src.cells[i].remote,
        zone: src.cells[i].zone,
        remotePorts: src.cells[i].remotePorts))

proc nativeUlaDestination*(prefix:Cidr):bool =
  # The entire destination cell must be within the private ULA scope.
  # A broader prefix whose first address is a ULA is not sufficient.
  prefix.address.family==IpAddressFamily.IPv6 and prefix.bits in 7..128 and
    (prefix.address.address_v6[0] and 0xfe'u8)==0xfc'u8 and validPrefix(prefix)

proc rawContains(prefix:Cidr; ip:IpAddress):bool =
  # Partition the actual bit space before applying IPv4-mapped normalization.
  if prefix.address.family!=ip.family:return false
  for bit in 0..<prefix.bits:
    if addressBit(prefix.address,bit)!=addressBit(ip,bit):return false
  true

proc childPrefix(parent:Cidr; upper:bool):Cidr =
  result=parent
  check(parent.bits<addressWidth(parent.address),"firewall.projection","leaf cannot split")
  if upper:
    let bit=1'u8 shl (7-parent.bits mod 8)
    if result.address.family==IpAddressFamily.IPv4:
      result.address.address_v4[parent.bits div 8] =
        result.address.address_v4[parent.bits div 8] or bit
    else:
      result.address.address_v6[parent.bits div 8] =
        result.address.address_v6[parent.bits div 8] or bit
  inc result.bits

proc classifyProjection(inventory:TupleInventory; remote:IpAddress;
                        protocol:WireProtocol; port:int):TupleFacts =
  result=TupleFacts(remote:remote,protocol:protocol,port:port,
    direction:fdOutbound,scopeVerified:true)
  for endpoint in inventory.endpoints:
    if normalizeAddress(endpoint.address)==remote and endpoint.protocol==protocol and endpoint.port==port:
      result.endpoint=endpoint.kind
      result.endpointOwnerVerified=endpoint.ownerAuthorized
      break
  let loopback = if remote.family==IpAddressFamily.IPv4:
    remote.address_v4[0]==127 else: remote==parseIpAddress("::1")
  result.namespaceLoopback=loopback and not inventory.hostLocal
  result.hostAddress=loopback and inventory.hostLocal
  if not inventory.hostLocal:
    for prefix in inventory.namespaceLocal:
      if prefix.contains(remote):result.namespaceLoopback=true
  for address in inventory.hostAddresses:
    if normalizeAddress(address)==remote:result.hostAddress=true
  for prefix in inventory.connected:
    if prefix.contains(remote):result.connectedRoute=true

proc compileOutboundProjection*(catalog:FirewallCatalog; policy:CompiledFirewall;
                                inventory:TupleInventory; channels:set[ChannelKind];
                                maximum:int;
                                dnsOnly:set[WireProtocol]={};
                                endpointOnly=false):OutboundProjection =
  ## Shared finite, disjoint address/port projection for outbound TCP/UDP.
  ## The inventory is supplied only by the authenticated owner. Endpoint
  ## rows are distinct from ordinary traffic, and never cache candidates.
  ## Inbound, related errors, ICMP and socket identity remain separate
  ## mandatory enforcement; this projection cannot qualify them.
  check(inventory.complete and (inventory.ipv4Ready or inventory.ipv6Ready) and
    maximum in 1..65536,"firewall.projection","incomplete inventory or capacity")
  check(inventory.hostAddresses.len<=maximum and inventory.namespaceLocal.len<=maximum and
    inventory.connected.len<=maximum and inventory.endpoints.len<=maximum and
    inventory.reservedOrdinary.len<=maximum,
    "firewall.projection","inventory exceeds capacity")
  check(not inventory.hostLocal or inventory.namespaceLocal.len==0,
    "firewall.projection","host sockets do not own a private namespace")
  var boundaries:seq[Cidr]
  var keys=initHashSet[string]()
  proc includePrefix(prefix:Cidr) =
    check(validPrefix(prefix),"firewall.projection","invalid prefix")
    let key = $prefix.address & "/" & $prefix.bits
    if key notin keys:
      check(boundaries.len<maximum,"firewall.projection","address boundary capacity exceeded")
      keys.incl(key)
      boundaries.add(prefix)
  includePrefix(Cidr(address:parseIpAddress("127.0.0.0"),bits:8))
  includePrefix(exactPrefix(parseIpAddress("::1")))
  if inventory.nativeUlaOnly:
    check(not inventory.hostLocal,"firewall.projection","ULA forwarding restriction is not a host socket policy")
    includePrefix(Cidr(address:parseIpAddress("fc00::"),bits:7))
  for address in inventory.hostAddresses:includePrefix(exactPrefix(address))
  for prefix in inventory.namespaceLocal:includePrefix(prefix)
  for prefix in inventory.connected:includePrefix(prefix)
  for prefix in inventory.reservedOrdinary:includePrefix(prefix)
  for zone in catalog.zones:
    for prefix in zone.prefixes:includePrefix(prefix)
  var endpointKeys=initHashSet[string]()
  for endpoint in inventory.endpoints:
    check(endpoint.port in 1..65535 and endpoint.kind!=epNone and
      endpointCompatible(endpoint.kind,fdOutbound,endpoint.protocol),
      "firewall.projection","invalid owned endpoint")
    let key = $normalizeAddress(endpoint.address) & "/" & $ord(endpoint.protocol) & "/" & $endpoint.port
    check(key notin endpointKeys,"firewall.projection","ambiguous owned endpoint")
    endpointKeys.incl(key)
    includePrefix(exactPrefix(endpoint.address))
  let rules=policy.denies & policy.allows
  for rule in rules:
    if rule.direction==fdOutbound and rule.protocol in {fpTcp,fpUdp}:
      for prefix in rule.addresses:includePrefix(prefix)
  # Exclude mapped IPv6 from the IPv6 index; its socket hook uses IPv4.
  let mapped=Cidr(address:parseIpAddress("::ffff:0.0.0.0"),bits:96)
  boundaries.add(mapped)
  var visits=0
  var operations=0'i64
  var rowCount=0
  var output:OutboundProjection
  proc charge(n:int) =
    operations+=int64(n)
    check(operations<=8_000_000,"firewall.projection","bounded compilation work exceeded")
  proc visit(prefix:Cidr) =
    inc visits
    check(visits<=maximum*4,"firewall.projection","partition capacity exceeded")
    if prefix.address.family==IpAddressFamily.IPv6 and
        prefix.bits>=mapped.bits and rawContains(mapped,prefix.address):return
    charge(boundaries.len)
    for boundary in boundaries:
      if boundary.bits>prefix.bits and rawContains(prefix,boundary.address):
        visit(childPrefix(prefix,false))
        visit(childPrefix(prefix,true))
        return
    var reserved=false
    charge(inventory.reservedOrdinary.len)
    for denied in inventory.reservedOrdinary:
      if rawContains(denied,prefix.address):reserved=true
    for protocol in {fpTcp, fpUdp}:
      let channel=if protocol==fpTcp:channelTcp else:channelUdp
      if channel notin channels and protocol notin dnsOnly:continue
      # Ports are constant between the cut points induced by actual rules
      # and exact service endpoints. No 65535-entry per-prefix expansion.
      var cuts= @[1,65536]
      charge(rules.len+inventory.endpoints.len)
      for rIdx in 0 ..< rules.len:
        if rules[rIdx].direction!=fdOutbound or rules[rIdx].protocol!=protocol or rules[rIdx].kind!=fmPorts or rules[rIdx].anyPort:continue
        for port in rules[rIdx].ports:
          cuts.add(port)
          cuts.add(port+1)
      for eIdx in 0 ..< inventory.endpoints.len:
        if inventory.endpoints[eIdx].protocol==protocol and normalizeAddress(inventory.endpoints[eIdx].address)==prefix.address:
          cuts.add(inventory.endpoints[eIdx].port)
          cuts.add(inventory.endpoints[eIdx].port+1)
      cuts.sort()
      var cells:seq[TupleCell]
      for i in 0..<cuts.len-1:
        if cuts[i]==cuts[i+1]:continue
        charge(rules.len+catalog.zones.len+inventory.endpoints.len+
          inventory.hostAddresses.len+inventory.namespaceLocal.len+inventory.connected.len+1)
        let facts=classifyProjection(inventory,prefix.address,protocol,cuts[i])
        if reserved and facts.endpoint!=epManagedDns:continue
        if channel notin channels and facts.endpoint!=epManagedDns:continue
        if endpointOnly and facts.endpoint==epNone:continue
        if not referenceAllows(catalog,policy,facts):continue
        let zone=classify(catalog.zones,facts)
        # A local H FIB lookup does not prove upstream public return
        # routing. Until delegated-prefix ownership is implemented, a
        # native untranslated ULA may reach only private ULA destinations
        # or independently verified local addresses. Service tuples keep
        # their separate exact ownership requirement.
        if inventory.nativeUlaOnly and prefix.address.family==IpAddressFamily.IPv6 and
            facts.endpoint==epNone and not nativeUlaDestination(prefix) and
            not (facts.hostAddress and catalog.zones[zone].kind==zmHostAddresses) and
            not (facts.namespaceLoopback and catalog.zones[zone].kind==zmNamespaceLoopback):
          continue
        var found=false
        for cell in cells.mitems:
          if cell.zone!=zone or cell.endpoint!=facts.endpoint:continue
          if cell.ports[^1].last+1==cuts[i]:
            cell.ports[^1].last=cuts[i+1]-1
          else:
            check(rowCount<maximum,"firewall.projection","port interval capacity exceeded")
            inc rowCount
            cell.ports.add(PortInterval(first:cuts[i],last:cuts[i+1]-1))
          found=true
          break
        if not found:
          check(rowCount<maximum,"firewall.projection","port interval capacity exceeded")
          inc rowCount
          cells.add(TupleCell(remote:prefix,protocol:protocol,zone:zone,endpoint:facts.endpoint,
            ports: @[PortInterval(first:cuts[i],last:cuts[i+1]-1)]))
      for idx in 0 ..< cells.len:
        output.cells.add(move(cells[idx]))
  if inventory.ipv4Ready:visit(Cidr(address:parseIpAddress("0.0.0.0"),bits:0))
  if inventory.ipv6Ready:visit(Cidr(address:parseIpAddress("::"),bits:0))
  output.compiled=true
  result=move(output)

proc ordinaryControlPartitions(catalog:FirewallCatalog; policy:CompiledFirewall;
    inventory:TupleInventory; protocols:set[WireProtocol]; directions:set[Direction];
    families:set[IpAddressFamily]; maximum:int):seq[Cidr] =
  ## Shared finite structural partition for independent inbound and
  ## explicit ICMP policy. Never inherits a service endpoint grant.
  check(inventory.complete and maximum in 1..65536 and
    inventory.hostAddresses.len<=maximum and inventory.namespaceLocal.len<=maximum and
    inventory.connected.len<=maximum and inventory.reservedOrdinary.len<=maximum,
    "firewall.control","incomplete inventory or capacity")
  var partitions:seq[Cidr]
  var boundaries:seq[Cidr]
  var prefixKeys=initHashSet[string]()
  proc includePrefix(prefix:Cidr) =
    check(validPrefix(prefix),"firewall.control","invalid address prefix")
    let key = $prefix.address & "/" & $prefix.bits
    if key notin prefixKeys:
      check(boundaries.len<maximum,"firewall.control","address boundary capacity exceeded")
      prefixKeys.incl(key)
      boundaries.add(prefix)
  let invalidSources = @[
    Cidr(address:parseIpAddress("0.0.0.0"),bits:8),
    Cidr(address:parseIpAddress("224.0.0.0"),bits:4),
    Cidr(address:parseIpAddress("240.0.0.0"),bits:4),
    Cidr(address:parseIpAddress("::"),bits:128),
    Cidr(address:parseIpAddress("ff00::"),bits:8)]
  for prefix in invalidSources:includePrefix(prefix)
  includePrefix(Cidr(address:parseIpAddress("127.0.0.0"),bits:8))
  includePrefix(exactPrefix(parseIpAddress("::1")))
  if inventory.nativeUlaOnly:includePrefix(Cidr(address:parseIpAddress("fc00::"),bits:7))
  for address in inventory.hostAddresses:includePrefix(exactPrefix(address))
  for prefix in inventory.namespaceLocal:includePrefix(prefix)
  for prefix in inventory.connected:includePrefix(prefix)
  for prefix in inventory.reservedOrdinary:includePrefix(prefix)
  for zone in catalog.zones:
    for prefix in zone.prefixes:includePrefix(prefix)
  let rules=policy.denies & policy.allows
  for rule in rules:
    if rule.direction in directions and rule.protocol in protocols:
      for prefix in rule.addresses:includePrefix(prefix)
  let mapped=Cidr(address:parseIpAddress("::ffff:0.0.0.0"),bits:96)
  boundaries.add(mapped)
  var visits=0
  var operations=0'i64
  proc charge(n:int) =
    operations+=int64(n)
    check(operations<=8_000_000,"firewall.control","bounded compilation work exceeded")
  proc visit(prefix:Cidr) =
    inc visits
    check(visits<=maximum*4,"firewall.control","partition capacity exceeded")
    if prefix.address.family==IpAddressFamily.IPv6 and
        prefix.bits>=mapped.bits and rawContains(mapped,prefix.address):return
    charge(boundaries.len)
    for boundary in boundaries:
      if boundary.bits>prefix.bits and rawContains(prefix,boundary.address):
        visit(childPrefix(prefix,false))
        visit(childPrefix(prefix,true))
        return
    charge(invalidSources.len+inventory.reservedOrdinary.len)
    for denied in invalidSources:
      if rawContains(denied,prefix.address):return
    for denied in inventory.reservedOrdinary:
      if rawContains(denied,prefix.address):return
    check(partitions.len<maximum,"firewall.control","partition capacity exceeded")
    partitions.add(prefix)
  if IpAddressFamily.IPv4 in families:visit(Cidr(address:parseIpAddress("0.0.0.0"),bits:0))
  if IpAddressFamily.IPv6 in families:visit(Cidr(address:parseIpAddress("::"),bits:0))
  result=partitions

proc ordinaryControlScope(catalog:FirewallCatalog; inventory:TupleInventory;
                          prefix:Cidr; facts:TupleFacts; zone:int):bool =
  not inventory.nativeUlaOnly or prefix.address.family!=IpAddressFamily.IPv6 or
    nativeUlaDestination(prefix) or
    (facts.hostAddress and catalog.zones[zone].kind==zmHostAddresses) or
    (facts.namespaceLoopback and catalog.zones[zone].kind==zmNamespaceLoopback)

proc compileInboundListenerProjection*(catalog:FirewallCatalog; policy:CompiledFirewall;
    inventory:TupleInventory; channels:set[ChannelKind]; uplinks:openArray[ListenerUplink];
    maximum:int):InboundProjection =
  ## Compile only explicit selected-uplink listener bindings. Generic
  ## inbound port rules may constrain or grant remote scopes for an
  ## independently selected named binding; they never create a binding.
  ## The conditional reference evaluation is not kernel authorization.
  check(inventory.complete and maximum in 1..65536 and
    (inventory.ipv4Ready or inventory.ipv6Ready) and uplinks.len<=2,
    "firewall.inbound","incomplete inventory or capacity")
  check(inventory.hostAddresses.len<=maximum and inventory.namespaceLocal.len<=maximum and
    inventory.connected.len<=maximum and inventory.reservedOrdinary.len<=maximum,
    "firewall.inbound","inventory exceeds capacity")
  var families:set[IpAddressFamily]
  var output:InboundProjection
  var requested,bound:set[WireProtocol]
  var keys=initHashSet[string]()
  for ui in 0 ..< uplinks.len:
    let family=uplinks[ui].address.family
    check(family notin families and normalizeAddress(uplinks[ui].address)==uplinks[ui].address and
      uplinks[ui].address in inventory.hostAddresses and uplinks[ui].ifindex>0 and
      uplinks[ui].ifname.len in 1..15 and
      (if family==IpAddressFamily.IPv4:inventory.ipv4Ready else:inventory.ipv6Ready),
      "firewall.inbound","invalid selected uplink receipt")
    families.incl(family)
  for ri in 0 ..< policy.allows.len:
    if policy.allows[ri].direction!=fdInbound or policy.allows[ri].protocol notin {fpTcp,fpUdp}:continue
    let ruleProtocol = policy.allows[ri].protocol
    requested.incl(ruleProtocol)
    if policy.allows[ri].kind!=fmListener:continue
    let ruleListener = policy.allows[ri].listener
    check(catalog.listeners.hasKey(ruleListener),"firewall.inbound","unknown listener")
    let listener=catalog.listeners[ruleListener]
    if not listener.enabled:continue
    let channel=if ruleProtocol==fpTcp:channelTcp else:channelUdp
    check(channel in channels,"firewall.inbound","listener channel disabled")
    for ui in 0 ..< uplinks.len:
      let port=if uplinks[ui].wifi:listener.wifiPort else:listener.ethernetPort
      check(port in 1..65535,"firewall.inbound","invalid selected listener port")
      var binding=InboundListenerBinding(listener:ruleListener,uplink:cloneListenerUplink(uplinks[ui]),
        protocol:ruleProtocol,port:port)
      let key = $uplinks[ui].address & "/" & $ord(ruleProtocol) & "/" & $port
      if key in keys:
        check(binding in output.bindings,"firewall.inbound","ambiguous listener port ownership")
      else:
        check(output.bindings.len<maximum,"firewall.inbound","binding capacity exceeded")
        keys.incl(key)
        output.bindings.add(move(binding))
        bound.incl(ruleProtocol)
  check(requested==bound,"firewall.inbound",
    "each requested inbound protocol requires an explicit qualified listener binding")
  if output.bindings.len==0:
    output.compiled=true
    return move(output)
  # Remote source classification is structural. Outbound service endpoint
  # grants (remote destination ports) must not leak into inbound policy.
  var scoped=inventory
  scoped.endpoints = @[]
  let rules=policy.denies & policy.allows
  var operations=0'i64
  proc charge(n:int) =
    operations+=int64(n)
    check(operations<=8_000_000,"firewall.inbound","bounded compilation work exceeded")
  # Source-port partitions are independent of the selected destination
  # port. Evaluate only cut points; bound both compilation work and
  # the total number of retained intervals across all address leaves.
  var cuts:array[WireProtocol,seq[int]]
  for protocol in {fpTcp, fpUdp}:
    var boundaries=initHashSet[int]()
    boundaries.incl(1)
    boundaries.incl(65536)
    for rule in rules:
      if rule.direction!=fdInbound or rule.protocol!=protocol:continue
      charge(rule.sourcePorts.len+1)
      for port in rule.sourcePorts:
        check(port in 1..65535,"firewall.inbound","invalid source port")
        boundaries.incl(port)
        boundaries.incl(port+1)
    for point in boundaries:cuts[protocol].add(point)
    cuts[protocol].sort()
  var rows=0
  for prefix in ordinaryControlPartitions(catalog,policy,inventory,{fpTcp,fpUdp},
      {fdInbound},families,maximum):
    charge(output.bindings.len)
    for i in 0 ..< output.bindings.len:
      if output.bindings[i].uplink.address.family!=prefix.address.family:continue
      var facts=classifyProjection(scoped,prefix.address,output.bindings[i].protocol,output.bindings[i].port)
      facts.direction=fdInbound
      facts.listener=output.bindings[i].listener
      facts.wifiUplink=output.bindings[i].uplink.wifi
      # Conditional on an independently verified socket receipt.
      facts.listenerOwnerVerified=true
      let zone=classify(catalog.zones,facts)
      if zone<0 or not ordinaryControlScope(catalog,inventory,prefix,facts,zone):continue
      var ranges:seq[PortInterval]
      let points=cuts[output.bindings[i].protocol]
      for j in 0..<points.len-1:
        charge(rules.len+catalog.zones.len+inventory.hostAddresses.len+
          inventory.namespaceLocal.len+inventory.connected.len+1)
        facts.sourcePort=points[j]
        if not referenceAllows(catalog,policy,facts):continue
        if ranges.len>0 and ranges[^1].last+1==points[j]:
          ranges[^1].last=points[j+1]-1
        else:
          check(rows<maximum,"firewall.inbound","source port interval capacity exceeded")
          inc rows
          ranges.add(PortInterval(first:points[j],last:points[j+1]-1))
      if ranges.len>0:output.cells.add(InboundPolicyCell(binding:i,remote:prefix,
        zone:zone,remotePorts:move(ranges)))
  output.compiled=true
  result=move(output)

proc plannedInboundCell*(projection:InboundProjection; local,remote:IpAddress;
    protocol:WireProtocol; port,ifindex,sourcePort:int):int =
  ## Pure plan equivalence helper; never an ingress authorization check.
  if not projection.compiled or local.family!=remote.family or
      sourcePort notin 1..65535 or normalizeAddress(local)!=local or
      normalizeAddress(remote)!=remote:return -1
  for i in 0 ..< projection.cells.len:
    let bi = projection.cells[i].binding
    if projection.bindings[bi].uplink.address==local and projection.bindings[bi].uplink.ifindex==ifindex and
        projection.bindings[bi].protocol==protocol and projection.bindings[bi].port==port and
        projection.cells[i].remote.contains(remote):
      for ports in projection.cells[i].remotePorts:
        if sourcePort in ports.first..ports.last:return i
  -1

proc isCompiled*(projection:OutboundProjection):bool =
  projection.compiled

proc outboundCell*(projection:OutboundProjection; address:IpAddress;
                   protocol:WireProtocol; port:int):int =
  if not projection.compiled or port notin 1..65535:return -1
  for i in 0 ..< projection.cells.len:
    if projection.cells[i].protocol==protocol and projection.cells[i].remote.contains(address):
      for ports in projection.cells[i].ports:
        if port in ports.first..ports.last:return i
  -1

type
  BpfAddressKey* {.bycopy.} = object
    prefixLength*: uint32
    scope*: array[8,uint8]  # nonreused immutable owner/generation token
    family*, protocol*: uint8
    reserved*: array[2,uint8]
    address*: array[16,uint8]
  BpfPortKey* {.bycopy.} = object
    prefixLength*: uint32
    scope*: array[8,uint8]
    policy*: array[4,uint8]
    port*: array[2,uint8]
    reserved*: array[2,uint8]
  BpfAddressRow* {.bycopy.} = object
    key*: BpfAddressKey
    policyId*: uint32
  BpfPortRow* {.bycopy.} = object
    key*: BpfPortKey
  BpfTupleIndex* = object
    scope*: array[8,uint8]
    addresses*: seq[BpfAddressRow]
    ports*: seq[BpfPortRow]

static:
  doAssert sizeof(BpfAddressKey)==32
  doAssert sizeof(BpfPortKey)==20
  doAssert sizeof(BpfAddressRow)==36
  doAssert sizeof(BpfPortRow)==20

proc u64Bytes(value:uint64):array[8,uint8] =
  for i in 0..<8:result[i]=uint8((value shr ((7-i)*8)) and 255)

proc u32Bytes(value:uint32):array[4,uint8] =
  for i in 0..<4:result[i]=uint8((value shr ((3-i)*8)) and 255)

proc effectiveListenerBindings*(projection:InboundProjection):seq[InboundListenerBinding] =
  ## A bind permission is not an ingress permission. Only a selected
  ## binding with a positive remote policy cell may reserve a bind lane.
  ## Fully denied bindings must not reserve an application endpoint.
  check(projection.compiled or (projection.bindings.len==0 and projection.cells.len==0),
    "firewall.inbound","uncompiled listener binding policy")
  var used=newSeq[bool](projection.bindings.len)
  for ci in 0 ..< projection.cells.len:
    let bi = projection.cells[ci].binding
    check(bi in 0..<projection.bindings.len and validPrefix(projection.cells[ci].remote) and
      projection.cells[ci].remote.address.family==projection.bindings[bi].uplink.address.family and
      projection.cells[ci].remotePorts.len>0,"firewall.inbound","invalid listener cell identity")
    var last=0
    for ports in projection.cells[ci].remotePorts:
      check(ports.first in last+1..65535 and ports.last in ports.first..65535,
        "firewall.inbound","invalid source port partition")
      last=ports.last
    used[bi]=true
  for i in 0 ..< projection.bindings.len:
    if used[i]:result.add(cloneInboundListenerBinding(projection.bindings[i]))

const
  bpfListenerBindLane=0x80'u8
  bpfServiceReplyLane=0x40'u8
  bpfInboundPeerLane=0x20'u8
  bpfListenerIfindexLane=0xa0'u8

proc udpListenerIfindexKey(scope:array[8,uint8]; address:IpAddress):BpfAddressKey =
  result.scope=scope
  result.protocol=17'u8 or bpfListenerIfindexLane
  result.prefixLength=uint32(96+addressWidth(address))
  if address.family==IpAddressFamily.IPv4:
    result.family=2
    for i,b in address.address_v4:result.address[i]=b
  else:
    result.family=10
    result.address=address.address_v6

proc compileBpfTupleIndex*(projection:OutboundProjection; scope:uint64;
                            maximum:int; inbound=default(InboundProjection);
                            serviceRepliesOnly=false;
                            icmp=default(IcmpProjection)):BpfTupleIndex =
  ## Two exact LPM lookups. First chooses a disjoint address leaf for
  ## the scope/protocol; second tests its disjoint allowed port blocks.
  ## Address leaves never overlap. Policy IDs are local to the immutable
  ## scope and are not reused until all associated maps/sockets retire.
  check(projection.compiled and scope!=0 and maximum in 1..1048576,
    "firewall.bpf","invalid index scope or capacity")
  result.scope=u64Bytes(scope)
  var grouped=initOrderedTable[string,seq[PortInterval]]()
  var prefixes=initTable[string,tuple[remote:Cidr,lane:uint8,localPort:uint16]]()
  proc addCell(remote:Cidr; protocol:WireProtocol; ports:openArray[PortInterval];
               discriminator:uint8; localPort=0'u16) =
    check(validPrefix(remote) and protocol in {fpTcp,fpUdp,fpIcmp,fpIcmpv6},
      "firewall.bpf","invalid compiled address leaf")
    let protoByte = case protocol
      of fpTcp: 6'u8
      of fpUdp: 17'u8
      of fpIcmp: 1'u8
      of fpIcmpv6: 58'u8
    let lane = protoByte or discriminator
    check((discriminator==bpfInboundPeerLane)==(localPort!=0),
      "firewall.bpf","invalid listener peer discriminator")
    let key = $lane & ":" & $localPort & ":" & $remote.address & "/" & $remote.bits
    grouped.mgetOrPut(key,@[]).add(ports)
    prefixes[key]=(remote,lane,localPort)
  for ci in 0 ..< projection.cells.len:
    addCell(projection.cells[ci].remote,projection.cells[ci].protocol,projection.cells[ci].ports,0'u8)
    if serviceRepliesOnly and projection.cells[ci].endpoint==epManagedDns:
      # An explicitly selected, owner-qualified resolver transaction is
      # independent of the ordinary established-reply permission.
      check(projection.cells[ci].remote.bits==addressWidth(projection.cells[ci].remote.address) and
        projection.cells[ci].ports.len==1 and
        projection.cells[ci].ports[0].first==53 and projection.cells[ci].ports[0].last==53,
        "firewall.bpf","non-exact managed DNS reply lane")
      addCell(projection.cells[ci].remote,projection.cells[ci].protocol,projection.cells[ci].ports,bpfServiceReplyLane)
  # One selected local uplink per native family. Its exact bind
  # lane authenticates the local address; the peer lane is then
  # distinguished by the local port, not merely the remote prefix.
  var uplinks:array[IpAddressFamily,ListenerUplink]
  var families,udpInterfaces:set[IpAddressFamily]
  let activeBindings = effectiveListenerBindings(inbound)
  for bi in 0 ..< activeBindings.len:
    let address=activeBindings[bi].uplink.address
    if address.family in families:
      check(uplinks[address.family]==activeBindings[bi].uplink,
        "firewall.bpf","ambiguous listener family uplink")
    else:
      families.incl(address.family)
      uplinks[address.family]=cloneListenerUplink(activeBindings[bi].uplink)
    check(activeBindings[bi].protocol in {fpTcp,fpUdp} and activeBindings[bi].port in 1..65535 and
      activeBindings[bi].uplink.ifindex in 1..int(high(int32)) and normalizeAddress(address)==address and
      address!=parseIpAddress("0.0.0.0") and address!=parseIpAddress("::"),
      "firewall.bpf","invalid exact listener binding")
    if activeBindings[bi].protocol==fpUdp and address.family notin udpInterfaces:
      check(result.addresses.len<maximum,"firewall.bpf","listener interface index capacity exhausted")
      result.addresses.add(BpfAddressRow(key:udpListenerIfindexKey(result.scope,address),
        policyId:uint32(activeBindings[bi].uplink.ifindex)))
      udpInterfaces.incl(address.family)
    addCell(Cidr(address:address,bits:addressWidth(address)),activeBindings[bi].protocol,
      [PortInterval(first:activeBindings[bi].port,last:activeBindings[bi].port)],bpfListenerBindLane)
  # Compile disjoint remote source-port cells from the very same
  # authoritative inbound projection. These never occupy an outbound
  # or resolver lane and cannot create an independent listener bind.
  for ci in 0 ..< inbound.cells.len:
    let bi=inbound.cells[ci].binding
    addCell(inbound.cells[ci].remote,inbound.bindings[bi].protocol,
      inbound.cells[ci].remotePorts,bpfInboundPeerLane,uint16(inbound.bindings[bi].port))
  # Compile exact general ICMP family/type/code/address/direction cells using
  # the non-zero injective port encoding ((type + 1) << 8) | code.
  if icmp.compiled:
    for ci in 0 ..< icmp.cells.len:
      check(icmp.cells[ci].protocol in {fpIcmp,fpIcmpv6} and icmp.cells[ci].kind<=254'u8,
        "firewall.bpf","invalid compiled general ICMP cell")
      var encoded:seq[PortInterval]
      for code in 0'u8..255'u8:
        if code in icmp.cells[ci].codes:
          let p=((int(icmp.cells[ci].kind)+1) shl 8) or int(code)
          if encoded.len>0 and p==encoded[^1].last+1:
            encoded[^1].last=p
          else:
            encoded.add(PortInterval(first:p,last:p))
      if encoded.len>0:
        let disc=if icmp.cells[ci].direction==fdInbound:bpfServiceReplyLane else:0'u8
        addCell(icmp.cells[ci].remote,icmp.cells[ci].protocol,encoded,disc)
  var id=0'u32
  for key, ranges in grouped.mpairs:
    inc id
    let remote=prefixes[key].remote
    var row=BpfAddressRow(policyId:id)
    row.key.scope=result.scope
    row.key.prefixLength=uint32(96+remote.bits)
    row.key.family=if remote.address.family==IpAddressFamily.IPv4:2'u8 else:10'u8
    row.key.protocol=prefixes[key].lane
    let localPort=prefixes[key].localPort
    row.key.reserved=[uint8(localPort shr 8),uint8(localPort and 255'u16)]
    if row.key.family==2:
      for i,b in remote.address.address_v4:row.key.address[i]=b
    else:
      row.key.address=remote.address.address_v6
    check(result.addresses.len+result.ports.len<maximum,
      "firewall.bpf","address index capacity exhausted")
    result.addresses.add(row)
    ranges.sort(proc(a,b:PortInterval):int=cmp(a.first,b.first))
    var merged:seq[PortInterval]
    for interval in ranges:
      check(interval.first in 1..65535 and interval.last in interval.first..65535,
        "firewall.bpf","invalid compiled port range")
      if merged.len>0 and interval.first<=merged[^1].last+1:
        check(interval.first>merged[^1].last,"firewall.bpf","overlapping compiled port grants")
        merged[^1].last=interval.last
      else:merged.add(interval)
    # A range becomes at most 30 aligned binary-prefix blocks, not one
    # hash entry per port. All keys include the exact scope and policy id.
    for interval in merged:
      # The only kernel lookup rejects port zero before consulting either map.
      # Including zero in a range starting at one allows larger aligned blocks.
      var first=if interval.first==1:0 else:interval.first
      while first<=interval.last:
        var size=1
        var bits=16
        while size<65536 and first mod (size*2)==0 and
            size*2<=interval.last-first+1:
          size*=2
          dec bits
        check(result.addresses.len+result.ports.len<maximum,
          "firewall.bpf","port index capacity exhausted")
        result.ports.add(BpfPortRow(key:BpfPortKey(prefixLength:uint32(96+bits),
          scope:result.scope,policy:u32Bytes(id),
          port:[uint8(first shr 8),uint8(first and 255)])))
        first+=size

proc bitPrefix(a,b:openArray[uint8]; bits:int):bool =
  if a.len!=b.len or bits notin 0..a.len*8:return false
  for i in 0..<bits:
    let mask=1'u8 shl (7-i mod 8)
    if (a[i div 8] and mask)!=(b[i div 8] and mask):return false
  true

proc bpfIndexAllows*(index:BpfTupleIndex; address:IpAddress; protocol:WireProtocol; port:int;
                     listenerBind=false; serviceReply=false; inboundLocalPort=0):bool =
  ## Pure ABI reference for equivalence fixtures. Kernel uses the LPM
  ## maps directly; no linear traversal in the packet/socket hot path.
  if protocol notin {fpTcp,fpUdp} or port notin 1..65535 or
      inboundLocalPort notin 0..65535:return false
  let ip=normalizeAddress(address)
  if listenerBind and (ip!=address or serviceReply or inboundLocalPort!=0):return false
  if inboundLocalPort!=0 and (ip!=address or serviceReply):return false
  let family=if ip.family==IpAddressFamily.IPv4:2'u8 else:10'u8
  var proto=if protocol==fpTcp:6'u8 else:17'u8
  if listenerBind:proto=proto or bpfListenerBindLane
  elif serviceReply:proto=proto or bpfServiceReplyLane
  elif inboundLocalPort!=0:proto=proto or bpfInboundPeerLane
  let localPort=[uint8(inboundLocalPort shr 8),uint8(inboundLocalPort and 255)]
  var bytes:array[16,uint8]
  if family==2:
    for i,b in ip.address_v4:bytes[i]=b
  else:bytes=ip.address_v6
  var selected=0'u32
  var longest=0'u32
  for row in index.addresses:
    if row.key.scope==index.scope and row.key.family==family and row.key.protocol==proto and
        row.key.reserved==localPort and row.key.prefixLength>=96 and row.key.prefixLength>longest and
        bitPrefix(row.key.address,bytes,int(row.key.prefixLength)-96):
      selected=row.policyId
      longest=row.key.prefixLength
  if selected==0:return false
  let portBytes=[uint8(port shr 8),uint8(port and 255)]
  let policy=u32Bytes(selected)
  for row in index.ports:
    if row.key.scope==index.scope and row.key.policy==policy and row.key.prefixLength>=96 and
        bitPrefix(row.key.port,portBytes,int(row.key.prefixLength)-96):return true
  false

proc bpfInboundIndexAllows*(index:BpfTupleIndex; local,remote:IpAddress;
                             protocol:WireProtocol; localPort,remotePort:int; ingressIfindex=0):bool =
  if ingressIfindex!=0:
    if protocol!=fpUdp or ingressIfindex notin 1..int(high(int32)):return false
    let key=udpListenerIfindexKey(index.scope,local)
    var matched=false
    for row in index.addresses:
      if row.key==key and row.policyId==uint32(ingressIfindex):matched=true
    if not matched:return false
  local.family==remote.family and
    bpfIndexAllows(index,local,protocol,localPort,listenerBind=true) and
    bpfIndexAllows(index,remote,protocol,remotePort,inboundLocalPort=localPort)

proc nftPortIntervals*(ports:openArray[PortInterval]):string =
  check(ports.len>0,"firewall.nft","empty interval list")
  var values:seq[string]
  var last=0
  for interval in ports:
    check(interval.first>last and interval.last in interval.first..65535,
      "firewall.nft","invalid interval")
    values.add(if interval.first==interval.last: $interval.first else: $interval.first & "-" & $interval.last)
    last=interval.last
  if values.len==1:values[0] else:"{ " & values.join(", ") & " }"

proc nftOutboundMatch*(cell:TupleCell; original:bool):string =
  check(validPrefix(cell.remote) and cell.protocol in {fpTcp,fpUdp},
    "firewall.nft","invalid compiled cell")
  let v4=cell.remote.address.family==IpAddressFamily.IPv4
  let ip=if v4:"ip" else:"ip6"
  let proto=if cell.protocol==fpTcp:"tcp" else:"udp"
  result="meta nfproto " & (if v4:"ipv4" else:"ipv6") & " meta l4proto " & proto & " "
  if original:
    result.add("ct original " & ip & " daddr " & $cell.remote.address & "/" & $cell.remote.bits &
      " ct original proto-dst " & nftPortIntervals(cell.ports))
  else:
    result.add(ip & " daddr " & $cell.remote.address & "/" & $cell.remote.bits &
      " " & proto & " dport " & nftPortIntervals(cell.ports))

proc ownedUlaPeer*(address:IpAddress):IpAddress =
  ## Only the deterministic /64 veth endpoint pair. No arbitrary ULA,
  ## multicast, link-local or third-party address is a control grant.
  check(address.family==IpAddressFamily.IPv6 and address.address_v6[0]==0xfd'u8 and
    (address.address_v6[6] and 0xc0'u8)!=0xc0'u8 and
    address.address_v6[15] in 1'u8..2'u8,"firewall.ndp","invalid owned ULA endpoint")
  for i in 8..14:
    check(address.address_v6[i]==0,"firewall.ndp","invalid owned ULA interface identifier")
  result=address
  result.address_v6[15]=3'u8-address.address_v6[15]

proc nftNeighborPeer*(source,destination:IpAddress):array[2,string] =
  ## Kernel-generated NS/NA between the two known endpoints only.
  ## The caller must additionally scope to its exact owned interface
  ## and the appropriate directional admission gate. Do not authorize
  ## DAD, router advertisements, redirects, arbitrary ICMP or forwarding.
  check(ownedUlaPeer(source)==destination,"firewall.ndp","unrelated neighbor endpoint")
  let common="meta nfproto ipv6 ip6 nexthdr 58 ip6 hoplimit 255 icmpv6 code 0 ip6 saddr " &
    $source & " "
  proc targetMatch(address:IpAddress):string =
    # NS/NA target begins eight bytes after the ICMPv6 header. Four
    # network-order 32-bit comparisons preserve the exact address and
    # fit the kernel/JSON integer representation, including high bits.
    for i in 0..3:
      var word=0'u32
      for j in 0..3:word=(word shl 8) or uint32(address.address_v6[i*4+j])
      result.add(" @th," & $(64+i*32) & ",32 " & $word)
  var solicited=parseIpAddress("ff02::1:ff00:0")
  for i in 13..15:solicited.address_v6[i]=destination.address_v6[i]
  result[0]=common & "ip6 daddr { " & $destination & ", " & $solicited &
    " } icmpv6 type 135" & targetMatch(destination)
  result[1]=common & "ip6 daddr " & $destination & " icmpv6 type 136" & targetMatch(source)

proc compileGeneralIcmpProjection*(catalog:FirewallCatalog; policy:CompiledFirewall;
    inventory:TupleInventory; enabled:bool; maximum:int):IcmpProjection =
  ## Explicit ICMP policy only. The runtime must independently prove
  ## ping socket ownership, echo association identity, direction, quota
  ## and any error's quoted parent before using a compiled row.
  check(inventory.complete and maximum in 1..65536,"firewall.icmp","incomplete inventory or capacity")
  if not enabled:
    result.compiled=true
    return
  var families:set[IpAddressFamily]
  if inventory.ipv4Ready:families.incl(IpAddressFamily.IPv4)
  if inventory.ipv6Ready:families.incl(IpAddressFamily.IPv6)
  check(families!={},"firewall.icmp","no qualified address family")
  var scoped=inventory
  scoped.endpoints = @[]
  let rules=policy.denies & policy.allows
  var operations=0'i64
  for prefix in ordinaryControlPartitions(catalog,policy,inventory,{fpIcmp,fpIcmpv6},
      {fdOutbound,fdInbound},families,maximum):
    let v4=prefix.address.family==IpAddressFamily.IPv4
    let protocol=if v4:fpIcmp else:fpIcmpv6
    let kinds=if v4: @[0,3,8,11,12] else: @[1,2,3,4,128,129]
    for direction in Direction:
      var facts=classifyProjection(scoped,prefix.address,protocol,0)
      facts.direction=direction
      let zone=classify(catalog.zones,facts)
      if zone<0 or not ordinaryControlScope(catalog,inventory,prefix,facts,zone):continue
      for kind in kinds:
        var codes:set[uint8]
        facts.icmpType=kind
        for code in 0..generalIcmpLastCode(prefix.address.family,kind):
          operations+=int64(rules.len+catalog.zones.len+inventory.hostAddresses.len+
            inventory.namespaceLocal.len+inventory.connected.len+1)
          check(operations<=8_000_000,"firewall.icmp","bounded compilation work exceeded")
          facts.icmpCode=code
          if referenceAllows(catalog,policy,facts):codes.incl(uint8(code))
        if codes!={}:
          check(result.cells.len<maximum,"firewall.icmp","policy cell capacity exceeded")
          result.cells.add(IcmpPolicyCell(remote:prefix,protocol:protocol,
            direction:direction,zone:zone,kind:uint8(kind),codes:codes))
  result.compiled=true

proc plannedIcmpCell*(projection:IcmpProjection; remote:IpAddress; protocol:WireProtocol;
                     direction:Direction; kind,code:int):int =
  ## Conditional policy equivalence, not proof of an owned association.
  if not projection.compiled or normalizeAddress(remote)!=remote or kind notin 0..255 or
      not validGeneralIcmpCode(remote.family,kind,code):return -1
  for i,cell in projection.cells:
    if cell.protocol==protocol and cell.direction==direction and cell.kind==uint8(kind) and
        uint8(code) in cell.codes and
        cell.remote.address.family==remote.family and cell.remote.contains(remote):return i
  -1

proc nftRelatedErrorType*(family:IpAddressFamily):string =
  ## The first two transport-header octets are type and code, in network
  ## order. A single interval predicate keeps rule cardinality bounded.
  ## Require the outer native-family protocol before raw payload access.
  ## No IPv6 extension/fragment chain, redirects, echo or discovery.
  var ranges:seq[string]
  template addRange(row:untyped) =
    let first=row.kind*256
    ranges.add(if row.last==0: $first else: $first & "-" & $(first+row.last))
  if family==IpAddressFamily.IPv4:
    for row in relatedCodes4:addRange(row)
    result="meta nfproto ipv4 ip protocol 1 "
  else:
    for row in relatedCodes6:addRange(row)
    result="meta nfproto ipv6 ip6 nexthdr 58 "
  result.add("@th,0,16 { " & ranges.join(", ") & " }")

proc nftRelatedReply*(source:IpAddress; cell:TupleCell):string =
  ## The parent must be an already confirmed connection in the original
  ## outbound direction. Its remote tuple, not the error sender, decides
  ## authorization: legitimate PMTU errors can originate at intermediate
  ## routers. Callers must precede the grant with expected/DNAT denies.
  check(source.family==cell.remote.address.family and validPrefix(cell.remote) and
    cell.endpoint==epNone and cell.protocol in {fpTcp,fpUdp},
    "firewall.nft","invalid related error parent")
  let ip=if source.family==IpAddressFamily.IPv4:"ip" else:"ip6"
  let proto=if cell.protocol==fpTcp:"tcp" else:"udp"
  nftRelatedErrorType(source.family) & " " & ip & " daddr " & $source &
    " ct state related ct direction reply ct status confirmed" &
    " ct original protocol " & proto &
    " ct original " & ip & " saddr " & $source &
    " ct original " & ip & " daddr " & $cell.remote.address & "/" & $cell.remote.bits &
    " ct original proto-dst " & nftPortIntervals(cell.ports)

proc compileProxyAcl*(catalog:FirewallCatalog; projection:OutboundProjection;
                      channels:set[ChannelKind]; ipv4,ipv6:bool;
                      maximum:int):ProxyAcl =
  ## Use the very same disjoint, owner-qualified tuples as the A fence.
  ## Do not reconstruct address zones or port denies in another compiler:
  ## the canonical projection already excludes reserved pools (including
  ## the persistent ULA), foreign service tuples and denied destinations.
  ## Only the selected HEV channels may reach 3proxy. DNS, namespace-
  ## local traffic and any explicitly selected direct path stay separate.
  check(projection.isCompiled and (ipv4 or ipv6) and
    channels!={} and channelIcmp notin channels and maximum in 1..65536,
    "firewall.proxy","incomplete canonical projection or transport scope")
  result.egress.compiled=true
  var rows=0
  if channelUdp in channels:
    # RFC 1928 zero-endpoint association is on the independent IPv4
    # loopback SOCKS control plane, even when external IPv4 is disabled.
    # This never inserts an IPv4 destination in the egress projection.
    result.associationFamilies.incl(IpAddressFamily.IPv4)
    if ipv6:result.associationFamilies.incl(IpAddressFamily.IPv6)
    rows=card(result.associationFamilies)
  for ci in 0 ..< projection.cells.len:
    check(projection.cells[ci].protocol in {fpTcp,fpUdp} and projection.cells[ci].zone in 0..<catalog.zones.len and
      validPrefix(projection.cells[ci].remote) and projection.cells[ci].ports.len>0,
      "firewall.proxy","invalid canonical tuple")
    let v4=projection.cells[ci].remote.address.family==IpAddressFamily.IPv4
    check((if v4:ipv4 else:ipv6),"firewall.proxy","unqualified tuple family")
    var last=0
    for interval in projection.cells[ci].ports:
      check(interval.first in 1..65535 and interval.last in interval.first..65535 and
        interval.first>last,"firewall.proxy","invalid canonical port interval")
      last=interval.last
    if projection.cells[ci].endpoint==epManagedDns:continue
    check(projection.cells[ci].endpoint==epNone and catalog.zones[projection.cells[ci].zone].kind!=zmOwnedEndpoint,
      "firewall.proxy","unqualified service endpoint")
    if catalog.zones[projection.cells[ci].zone].kind==zmNamespaceLoopback:continue
    # 3proxy's documented fakeresolve sentinel is always excluded
    # from real egress, including a misclassified or broad policy cell.
    check(not projection.cells[ci].remote.contains(parseIpAddress("127.0.0.2")),
      "firewall.proxy","numeric-only resolver sentinel overlaps egress")
    let channel=if projection.cells[ci].protocol==fpTcp:channelTcp else:channelUdp
    if channel notin channels:continue
    check(projection.cells[ci].ports.len<=maximum-rows,"firewall.proxy","ACL capacity exceeded")
    rows+=projection.cells[ci].ports.len
    result.egress.cells.add(cloneTupleCell(projection.cells[ci]))
  check(rows<=maximum,"firewall.proxy","ACL capacity exceeded")

proc startupAssociationPorts*(acl:ProxyAcl):array[2,uint16] =
  acl.startupPorts

proc withStartupAssociationPorts*(acl:ProxyAcl; ports:array[2,uint16];
                                  maximum:int):ProxyAcl =
  check(acl.egress.isCompiled and maximum in 1..65536 and
    acl.startupPorts==default(array[2,uint16]) and
    (ports[0]==0)==(IpAddressFamily.IPv4 notin acl.associationFamilies) and
    (ports[1]==0 or (ports[0]!=0 and ports[1]!=ports[0])),
    "firewall.proxy","invalid startup association port plan")
  var rows=card(acl.associationFamilies)
  for ci in 0 ..< acl.egress.cells.len:rows+=acl.egress.cells[ci].ports.len
  for port in ports:
    if port!=0:
      check(port>=1024'u16,"firewall.proxy","invalid startup client port")
      inc rows
  check(rows<=maximum,"firewall.proxy","startup ACL capacity exceeded")
  result=ProxyAcl(egress:cloneOutboundProjection(acl.egress),
    associationFamilies:acl.associationFamilies,startupPorts:ports)

proc proxyEgressProjection*(acl:ProxyAcl):OutboundProjection =
  ## Also consumed by the independent proxy service kernel owners.
  ## No association control request, DNS exception or HEV loopback
  ## channel is an ordinary remote socket grant.
  check(acl.egress.isCompiled,"firewall.proxy","uncompiled ACL")
  cloneOutboundProjection(acl.egress)

proc proxyAclAllows*(acl:ProxyAcl; address:IpAddress; protocol:WireProtocol; port:int):bool =
  if not acl.egress.isCompiled or port notin 0..65535:return false
  let ip=normalizeAddress(address)
  if port==0:
    return protocol==fpUdp and ip.family in acl.associationFamilies and
      ip==parseIpAddress(if ip.family==IpAddressFamily.IPv4:"0.0.0.0" else:"::")
  outboundCell(acl.egress,ip,protocol,port)>=0

proc portsText(ports:openArray[PortInterval]):string =
  check(ports.len>0,"firewall.proxy","empty ports must not become wildcard")
  for interval in ports:
    if result.len>0:result.add(",")
    result.add($interval.first)
    if interval.first!=interval.last:result.add("-" & $interval.last)

proc renderProxyAcl*(acl:ProxyAcl; summaries:bool; maximum:int):string =
  check(acl.egress.isCompiled and maximum in 1..1048576,"firewall.proxy","uncompiled ACL")
  template appendRule(rule:string) =
    result.add(rule & "\n")
    if not summaries:result.add("nolog\n")
    check(result.len<=maximum,"firewall.proxy","rendered ACL exceeds bound")
  # Domain-form SOCKS requests resolve only to the non-egress sentinel.
  # Deny it explicitly as defense in depth before any positive ACL.
  appendRule("deny * * 127.0.0.2/32")
  for family in IpAddressFamily:
    if family in acl.associationFamilies:
      let endpoint=if family==IpAddressFamily.IPv4:"0.0.0.0/32" else:"::/128"
      appendRule("allow * 127.0.0.1 " & endpoint & " 0 UDPASSOC")
  # These bounded command rows never enter the egress projection.
  # The independent kernel owners still deny all relay packets until
  # the broker publishes the negotiated cookie/port pair.
  for port in acl.startupPorts:
    if port!=0:appendRule("allow * 127.0.0.1 127.0.0.1/32 " & $port & " UDPASSOC")
  for ci in 0 ..< acl.egress.cells.len:
    let operation=if acl.egress.cells[ci].protocol==fpTcp:"CONNECT" else:"UDPASSOC"
    let suffix=" " & portsText(acl.egress.cells[ci].ports) & " " & operation
    # Preserve the existing numeric CIDR syntax, including the /1 split
    # for an entire family instead of relying on vendor /0 behavior.
    if acl.egress.cells[ci].remote.bits==0:
      for upper in false..true:
        let half=childPrefix(acl.egress.cells[ci].remote,upper)
        appendRule("allow * 127.0.0.1 " & $half.address & "/1" & suffix)
    else:
      appendRule("allow * 127.0.0.1 " & $acl.egress.cells[ci].remote.address & "/" & $acl.egress.cells[ci].remote.bits & suffix)
  appendRule("deny *")

proc firewallSelfTest*(): bool =
  # Verify the full type/code space, not just the two PMTU types.
  for family in IpAddressFamily:
    for kind in 0..255:
      for code in 0..255:
        let expected=if family==IpAddressFamily.IPv4:
          (kind==3 and code<=15) or (kind==11 and code<=1) or (kind==12 and code<=2)
        else:
          (kind==1 and code<=7) or (kind==2 and code==0) or
            (kind==3 and code<=1) or (kind==4 and code<=10)
        if relatedTransportErrorType(family,kind,code)!=expected:return false
  if nftRelatedErrorType(IpAddressFamily.IPv4)!="meta nfproto ipv4 ip protocol 1 @th,0,16 { 768-783, 2816-2817, 3072-3074 }" or
      nftRelatedErrorType(IpAddressFamily.IPv6)!="meta nfproto ipv6 ip6 nexthdr 58 @th,0,16 { 256-263, 512, 768-769, 1024-1034 }":return false
  let ndpSource=parseIpAddress("fd12:3456:789a:4000::2")
  let ndpPeer=ownedUlaPeer(ndpSource)
  if ndpPeer!=parseIpAddress("fd12:3456:789a:4000::1") or ownedUlaPeer(ndpPeer)!=ndpSource:return false
  let ndp=nftNeighborPeer(ndpSource,ndpPeer)
  if "ip6 hoplimit 255" notin ndp[0] or "ff02::1:ff00:1" notin ndp[0] or
      "icmpv6 type 135" notin ndp[0] or "@th,160,32 1" notin ndp[0] or
      "icmpv6 type 136" notin ndp[1] or "@th,160,32 2" notin ndp[1] or
      "@th,64,32 4245828694" notin ndp[0]:return false
  try:
    discard nftNeighborPeer(ndpSource,parseIpAddress("fd12:3456:789a:4001::1"))
    return false
  except ValueError:discard
  let root = parseJson("""{
    "schema":2,"defaults":{"client":{"encrypted_dns":"disabled"},"dns":{"local_domains":"allow"}},
    "cgroup_bpf":{"enabled":true,"socket":{"create":true,"release":true,"connect":true,"bind":true,
      "sendmsg":true,"recvmsg":true,"setsockopt":true},"packet":{"ingress":true,"egress":true}},
    "flowtable":{"enabled":true,"families":{"ipv4":true,"ipv6":true},
      "protocols":{"tcp":true,"udp":true},"zones":["outside","local"],"directions":["outbound"],
      "driver":"nftables","ingress_priority":0,"counters":true,"tcp":{"timeout_seconds":30},
      "udp":{"timeout_seconds":30},"conntrack":{"accounting":true,"events":2,"timestamps":false,
        "checksum":true,"tcp":{"loose":false,"be_liberal":false,"ignore_invalid_rst":false,
          "max_retransmissions":3,"timeouts":{"syn_sent_seconds":120,"syn_recv_seconds":60,
          "established_seconds":432000,"fin_wait_seconds":120,"close_wait_seconds":60,
          "last_ack_seconds":30,"time_wait_seconds":120,"close_seconds":10,
          "max_retrans_seconds":300,"unacknowledged_seconds":300}},
        "udp":{"timeout_seconds":30,"stream_timeout_seconds":120}},
      "security":{"require_assured":true,"enforcement":"independent_host","revocation":"gate_first",
        "ingress_filter":{"driver":"none"}}},
    "zones":[{"name":"endpoint","match":"owned_endpoint"},{"name":"own","match":"namespace_loopback"},
      {"name":"machine","match":"host_addresses"},
      {"name":"local","match":"connected_or_prefix","ipv4":["192.168.0.0/16"],"ipv6":["fc00::/7"]},
      {"name":"outside","match":"remaining"}],
    "address_sets":{"printer":{"ipv4":["192.168.10.25/32"],"ipv6":[]},"empty":{"ipv4":[],"ipv6":[]}},
    "port_sets":{"dns":[53,853],"https":[443]},
    "listeners":{"peer":{"enabled":true,"bind":"selected_uplink","ports":{"ethernet":40001,"wifi":40002}}},
    "global_rule_sets":["deny-dns"],
    "rule_sets":{
      "deny-dns":[{"action":"deny","direction":"outbound","zone":"outside","protocol":"tcp","addresses":"any","ports":"dns"}],
      "public":[{"action":"allow","direction":"outbound","zone":"outside","protocol":"tcp","addresses":"any","ports":"any"}],
      "printer":[{"action":"allow","direction":"outbound","zone":"local","protocol":"tcp","addresses":"printer","ports":"https"}],
      "empty":[{"action":"allow","direction":"outbound","zone":"local","protocol":"tcp","addresses":"empty","ports":"any"}],
      "resolve":[{"action":"allow","direction":"outbound","zone":"endpoint","protocol":"udp","addresses":"any","endpoint":"managed_dns"}],
      "peer":[{"action":"allow","direction":"inbound","zone":"outside","protocol":"tcp","addresses":"any","listener":"peer"}]},
    "policies":{"custom-A":{"rule_sets":["public","resolve","empty"]},
      "custom-B":{"rule_sets":["public","resolve","printer","peer"],"dns":{"local_domains":"deny"}}},
    "owner_policies":{"resolver_frontend":{"rule_sets":[]},"resolver_upstream":{"rule_sets":[]},
      "host_resolver":{"rule_sets":[]},"proxy_client":{"rule_sets":[]},"tor_owner":{"rule_sets":[]},"admin_http":{"rule_sets":[]}},
    "control":{"related_errors":true,"neighbor_discovery":true,"established_replies":true},
    "logging":{"denied":true,"rate_per_second":5,"burst":20}}""")
  let bounds = ParserBounds(maxProfiles:64,maxRules:4096,maxDepth:20,maxStringBytes:4096)
  let catalog = compileFirewall(root, bounds)
  let a = catalog.policies["custom-A"]
  let b = catalog.policies["custom-B"]
  # Exercise the actual parser, not only manually constructed rules.
  let addressSets=initTable[string,seq[Cidr]]()
  var portSets=initTable[string,seq[int]]()
  portSets["test"]= @[1234,4321]
  let listenerRule=parseJson("""{"action":"allow","direction":"inbound","zone":"outside","protocol":"udp","addresses":"any","listener":"peer","source_ports":"test"}""")
  if parseRule(listenerRule,"selftest",catalog.zones,addressSets,portSets,catalog.listeners).sourcePorts != @[1234,4321]:return false
  let codeRule=parseJson("""{"action":"allow","direction":"inbound","zone":"outside","protocol":"icmp","addresses":"any","types":["destination-unreachable"],"codes":[0,4]}""")
  if parseRule(codeRule,"selftest",catalog.zones,addressSets,portSets,catalog.listeners).icmpCodes != @[0,4]:return false
  for source in [
      """{"action":"allow","direction":"outbound","zone":"outside","protocol":"tcp","addresses":"any","ports":"any","source_ports":[443]}""",
      """{"action":"allow","direction":"inbound","zone":"outside","protocol":"udp","addresses":"any","listener":"peer","source_ports":[]}""",
      """{"action":"allow","direction":"inbound","zone":"outside","protocol":"tcp","addresses":"any","listener":"peer","source_ports":[0]}""",
      """{"action":"allow","direction":"inbound","zone":"outside","protocol":"icmp","addresses":"any","types":["echo-request"],"codes":[1]}""",
      """{"action":"allow","direction":"inbound","zone":"outside","protocol":"icmp","addresses":"any","types":["echo-request","echo-reply"],"codes":[0]}""",
      """{"action":"allow","direction":"inbound","zone":"outside","protocol":"icmp","addresses":"any","types":["destination-unreachable"],"codes":[4,4]}"""]:
    try:
      discard parseRule(parseJson(source),"selftest",catalog.zones,addressSets,portSets,catalog.listeners)
      return false
    except ValueError:discard
  # Endpoint policy is not implied by the application ACL or a valid
  # socket owner. Explicit owner denial overrides the relay allowance.
  var proxyPolicy=catalog
  if proxyClientEndpointAllowed(proxyPolicy,epAssociatedRelay,51201,true):return false
  var relay=FirewallRule(action:faAllow,direction:fdOutbound,zone:0,
    protocol:fpUdp,anyAddress:true,kind:fmEndpoint,endpoint:epAssociatedRelay)
  proxyPolicy.ownerPolicies["proxy_client"]=CompiledFirewall(allows: @[relay])
  if not proxyClientEndpointAllowed(proxyPolicy,epAssociatedRelay,51201,true) or
      proxyClientEndpointAllowed(proxyPolicy,epAssociatedRelay,51201,false) or
      proxyClientEndpointAllowed(proxyPolicy,epAssociatedRelay,0,true) or
      proxyClientEndpointAllowed(proxyPolicy,epSocks5Control,3129,true):return false
  relay.action=faDeny
  proxyPolicy.ownerPolicies["proxy_client"].denies= @[relay]
  if proxyClientEndpointAllowed(proxyPolicy,epAssociatedRelay,51201,true):return false
  let inv=TupleInventory(complete:true,ipv4Ready:true,ipv6Ready:true,
    hostAddresses: @[parseIpAddress("203.0.113.2")],
    connected: @[Cidr(address:parseIpAddress("198.51.100.0"),bits:24)],
    endpoints: @[VerifiedEndpoint(address:parseIpAddress("203.0.113.3"),
      protocol:fpUdp,port:53,kind:epManagedDns,ownerAuthorized:true),
      VerifiedEndpoint(address:parseIpAddress("203.0.113.3"),
      protocol:fpTcp,port:443,kind:epResolverListener)])
  var ingressInventory=inv
  let local4=parseIpAddress("203.0.113.2")
  let local6=parseIpAddress("2001:db8::2")
  ingressInventory.hostAddresses.add(local6)
  ingressInventory.reservedOrdinary.add(Cidr(address:parseIpAddress("10.203.0.0"),bits:16))
  let uplinks = @[ListenerUplink(address:local4,ifindex:7,ifname:"eth0"),
    ListenerUplink(address:local6,ifindex:9,ifname:"wlan0",wifi:true)]
  let inbound=compileInboundListenerProjection(catalog,b,ingressInventory,{channelTcp},uplinks,4096)
  if not inbound.compiled or inbound.bindings.len!=2 or inbound.cells.len==0:return false
  let remote4=parseIpAddress("203.0.113.1")
  let remote6=parseIpAddress("2001:db8::1")
  if plannedInboundCell(inbound,local4,remote4,fpTcp,40001,7,49152)<0 or
      plannedInboundCell(inbound,local6,remote6,fpTcp,40002,9,49152)<0 or
      plannedInboundCell(inbound,local6,remote6,fpTcp,40001,9,49152)>=0 or
      plannedInboundCell(inbound,local4,remote4,fpTcp,40001,9,49152)>=0 or
      plannedInboundCell(inbound,local4,remote4,fpUdp,40001,7,49152)>=0 or
      plannedInboundCell(inbound,local4,parseIpAddress("10.203.1.1"),fpTcp,40001,7,49152)>=0 or
      plannedInboundCell(inbound,local4,parseIpAddress("224.0.0.1"),fpTcp,40001,7,49152)>=0 or
      plannedInboundCell(inbound,local4,parseIpAddress("192.168.10.25"),fpTcp,40001,7,49152)>=0 or
      plannedInboundCell(inbound,local4,local4,fpTcp,40001,7,49152)>=0:return false
  # An exact listener allow can restrict source ports. A narrower deny
  # still takes precedence, including at the upper and lower boundaries.
  var restricted:CompiledFirewall
  for rule in b.allows:
    if rule.direction!=fdInbound:continue
    var allow=rule
    allow.sourcePorts= @[49151,49152,49153]
    restricted.allows.add(allow)
    var deny=allow
    deny.action=faDeny
    deny.sourcePorts= @[49152]
    restricted.denies.add(deny)
  let restrictedInbound=compileInboundListenerProjection(catalog,restricted,ingressInventory,{channelTcp},uplinks,4096)
  if plannedInboundCell(restrictedInbound,local4,remote4,fpTcp,40001,7,49151)<0 or
      plannedInboundCell(restrictedInbound,local4,remote4,fpTcp,40001,7,49152)>=0 or
      plannedInboundCell(restrictedInbound,local4,remote4,fpTcp,40001,7,49153)<0 or
      plannedInboundCell(restrictedInbound,local4,remote4,fpTcp,40001,7,49154)>=0 or
      plannedInboundCell(restrictedInbound,local6,remote6,fpTcp,40002,9,49151)<0:return false
  let noInbound=compileInboundListenerProjection(catalog,a,ingressInventory,{channelTcp},uplinks,4096)
  if noInbound.bindings.len!=0 or noInbound.cells.len!=0:return false
  var blocked=b
  for rule in b.allows:
    if rule.direction==fdInbound:
      var deny=rule
      deny.action=faDeny
      blocked.denies.add(deny)
  let denied=compileInboundListenerProjection(catalog,blocked,ingressInventory,{channelTcp},uplinks,4096)
  if denied.cells.len!=0 or effectiveListenerBindings(denied).len!=0:return false
  var udpPolicy=b
  for rule in b.allows:
    if rule.direction==fdInbound:
      var udp=rule
      udp.protocol=fpUdp
      udpPolicy.allows.add(udp)
  let both=compileInboundListenerProjection(catalog,udpPolicy,ingressInventory,{channelTcp,channelUdp},uplinks,4096)
  if both.bindings.len!=4 or plannedInboundCell(both,local6,remote6,fpUdp,40002,9,49152)<0:return false
  # Generic port rules cannot borrow the listener of another protocol.
  for missing in {fpTcp, fpUdp}:
    var mixed:CompiledFirewall
    for rule in udpPolicy.allows:
      var effective=rule
      if rule.direction==fdInbound and rule.protocol==missing:
        effective.kind=fmPorts
        effective.listener=""
        effective.anyPort=true
      mixed.allows.add(effective)
    try:
      discard compileInboundListenerProjection(catalog,mixed,ingressInventory,{channelTcp,channelUdp},uplinks,4096)
      return false
    except ValueError:discard
  let emptyOutbound=OutboundProjection(compiled:true)
  let allPorts=OutboundProjection(compiled:true,cells: @[TupleCell(remote:exactPrefix(remote4),
    protocol:fpTcp,ports: @[PortInterval(first:1,last:65535)])])
  let compact=compileBpfTupleIndex(allPorts,16,2)
  if compact.addresses.len!=1 or compact.ports.len!=1 or compact.ports[0].key.prefixLength!=96 or
      bpfIndexAllows(compact,remote4,fpTcp,0) or not bpfIndexAllows(compact,remote4,fpTcp,1) or
      not bpfIndexAllows(compact,remote4,fpTcp,65535):return false
  let bindIndex=compileBpfTupleIndex(emptyOutbound,17,4096,both)
  if not bpfInboundIndexAllows(bindIndex,local6,remote6,fpUdp,40002,49152,9) or
      bpfInboundIndexAllows(bindIndex,local6,remote6,fpUdp,40002,49152,7) or
      bpfInboundIndexAllows(bindIndex,local6,remote6,fpUdp,40002,49152,-1):return false
  for proto in {fpTcp, fpUdp}:
    if not bpfIndexAllows(bindIndex,local4,proto,40001,true) or
        not bpfIndexAllows(bindIndex,local6,proto,40002,true) or
        bpfIndexAllows(bindIndex,local4,proto,40001) or
        bpfIndexAllows(bindIndex,local6,proto,40002) or
        bpfIndexAllows(bindIndex,local4,proto,40002,true) or
        bpfIndexAllows(bindIndex,remote4,proto,40001,true):return false
  for proto in {fpTcp, fpUdp}:
    if not bpfInboundIndexAllows(bindIndex,local4,remote4,proto,40001,49152) or
        not bpfInboundIndexAllows(bindIndex,local6,remote6,proto,40002,49152) or
        bpfInboundIndexAllows(bindIndex,local4,remote4,proto,40002,49152) or
        bpfInboundIndexAllows(bindIndex,local4,remote6,proto,40001,49152) or
        bpfInboundIndexAllows(bindIndex,remote4,local4,proto,40001,49152) or
        bpfInboundIndexAllows(bindIndex,local4,parseIpAddress("10.203.1.1"),proto,40001,49152) or
        bpfIndexAllows(bindIndex,remote4,proto,49152):return false
  let restrictedIndex=compileBpfTupleIndex(emptyOutbound,19,4096,restrictedInbound)
  if not bpfInboundIndexAllows(restrictedIndex,local4,remote4,fpTcp,40001,49151) or
      bpfInboundIndexAllows(restrictedIndex,local4,remote4,fpTcp,40001,49152) or
      not bpfInboundIndexAllows(restrictedIndex,local6,remote6,fpTcp,40002,49153) or
      bpfInboundIndexAllows(restrictedIndex,local6,remote6,fpUdp,40002,49153):return false
  let deniedBindIndex=compileBpfTupleIndex(emptyOutbound,18,4096,denied)
  if deniedBindIndex.addresses.len!=0 or deniedBindIndex.ports.len!=0:return false
  var ulaIngress=ingressInventory
  ulaIngress.nativeUlaOnly=true
  let privateInbound=compileInboundListenerProjection(catalog,b,ulaIngress,{channelTcp},uplinks,4096)
  if plannedInboundCell(privateInbound,local6,remote6,fpTcp,40002,9,49152)>=0:return false
  var icmpPolicy:CompiledFirewall
  for proto in [fpIcmp,fpIcmpv6]:
    let kind=if proto==fpIcmp:8 else:128
    icmpPolicy.allows.add(FirewallRule(action:faAllow,direction:fdOutbound,zone:4,
      protocol:proto,anyAddress:true,kind:fmIcmpTypes,icmpTypes: @[kind]))
    icmpPolicy.allows.add(FirewallRule(action:faAllow,direction:fdInbound,zone:4,
      protocol:proto,anyAddress:true,kind:fmIcmpTypes,icmpTypes: @[if proto==fpIcmp:0 else:129]))
  let icmp=compileGeneralIcmpProjection(catalog,icmpPolicy,ingressInventory,true,4096)
  if not icmp.compiled or icmp.cells.len==0 or
      plannedIcmpCell(icmp,remote4,fpIcmp,fdOutbound,8,0)<0 or
      plannedIcmpCell(icmp,remote4,fpIcmp,fdInbound,0,0)<0 or
      plannedIcmpCell(icmp,remote6,fpIcmpv6,fdOutbound,128,0)<0 or
      plannedIcmpCell(icmp,remote6,fpIcmpv6,fdInbound,129,0)<0 or
      plannedIcmpCell(icmp,remote4,fpIcmp,fdOutbound,8,1)>=0 or
      plannedIcmpCell(icmp,remote4,fpIcmp,fdInbound,8,0)>=0 or
      plannedIcmpCell(icmp,remote6,fpIcmpv6,fdInbound,136,0)>=0 or
      plannedIcmpCell(icmp,remote6,fpIcmpv6,fdInbound,2,0)>=0 or
      plannedIcmpCell(icmp,parseIpAddress("10.203.1.1"),fpIcmp,fdOutbound,8,0)>=0:return false
  var errors:CompiledFirewall
  errors.allows.add(FirewallRule(action:faAllow,direction:fdInbound,zone:4,
    protocol:fpIcmp,anyAddress:true,kind:fmIcmpTypes,icmpTypes: @[3],icmpCodes: @[0,1,4]))
  var codeDeny=errors.allows[0]
  codeDeny.action=faDeny
  codeDeny.icmpCodes= @[1]
  errors.denies.add(codeDeny)
  let codePolicy=compileGeneralIcmpProjection(catalog,errors,ingressInventory,true,4096)
  if plannedIcmpCell(codePolicy,remote4,fpIcmp,fdInbound,3,0)<0 or
      plannedIcmpCell(codePolicy,remote4,fpIcmp,fdInbound,3,1)>=0 or
      plannedIcmpCell(codePolicy,remote4,fpIcmp,fdInbound,3,4)<0 or
      plannedIcmpCell(codePolicy,remote4,fpIcmp,fdInbound,3,5)>=0 or
      plannedIcmpCell(codePolicy,remote4,fpIcmp,fdInbound,3,16)>=0:return false
  let disabledIcmp=compileGeneralIcmpProjection(catalog,icmpPolicy,ingressInventory,false,4096)
  if not disabledIcmp.compiled or disabledIcmp.cells.len!=0:return false
  var icmpDeny=icmpPolicy.allows[0]
  icmpDeny.action=faDeny
  icmpPolicy.denies.add(icmpDeny)
  let deniedIcmp=compileGeneralIcmpProjection(catalog,icmpPolicy,ingressInventory,true,4096)
  if plannedIcmpCell(deniedIcmp,remote4,fpIcmp,fdOutbound,8,0)>=0 or
      plannedIcmpCell(deniedIcmp,remote4,fpIcmp,fdInbound,0,0)<0:return false
  let ulaIcmp=compileGeneralIcmpProjection(catalog,icmpPolicy,ulaIngress,true,4096)
  if plannedIcmpCell(ulaIcmp,remote6,fpIcmpv6,fdOutbound,128,0)>=0:return false
  let tuples=compileOutboundProjection(catalog,b,inv,{channelTcp,channelUdp},4096)
  for address in ["203.0.113.1","203.0.113.2","203.0.113.3","198.51.100.1",
                  "192.168.10.25","192.168.10.26","127.0.0.1","::1","2001:db8::1",
                  "::ffff:192.168.10.25"]:
    let ip=normalizeAddress(parseIpAddress(address))
    for proto in {fpTcp, fpUdp}:
      for port in [1,53,443,853,65535]:
        let expected=referenceAllows(catalog,b,classifyProjection(inv,ip,proto,port))
        if (outboundCell(tuples,ip,proto,port)>=0)!=expected:return false
  var nativeUla=inv
  nativeUla.nativeUlaOnly=true
  let nativeProjection=compileOutboundProjection(catalog,b,nativeUla,{channelTcp,channelUdp},4096)
  if not nativeUlaDestination(Cidr(address:parseIpAddress("fc00::"),bits:7)) or
      nativeUlaDestination(Cidr(address:parseIpAddress("fc00::"),bits:6)) or
      nativeUlaDestination(Cidr(address:parseIpAddress("2001:db8::1"),bits:128)):return false
  for proto in {fpTcp, fpUdp}:
    for port in [1,53,443,853,65535]:
      if outboundCell(nativeProjection,parseIpAddress("2001:db8::1"),proto,port)>=0:return false
      for address in ["fd98:7654::1","192.168.10.25","::1"]:
        let ip=parseIpAddress(address)
        if (outboundCell(nativeProjection,ip,proto,port)>=0)!=
            (outboundCell(tuples,ip,proto,port)>=0):return false
  let projection=compileProxyAcl(catalog,tuples,{channelTcp},true,true,4096)
  let proxyTuples=proxyEgressProjection(projection)
  if not proxyAclAllows(projection,parseIpAddress("203.0.113.1"),fpTcp,443) or
      proxyAclAllows(projection,parseIpAddress("203.0.113.1"),fpTcp,53) or
      proxyAclAllows(projection,parseIpAddress("203.0.113.2"),fpTcp,443) or
      proxyAclAllows(projection,parseIpAddress("203.0.113.3"),fpTcp,443) or
      proxyAclAllows(projection,parseIpAddress("198.51.100.1"),fpTcp,443) or
      not proxyAclAllows(projection,parseIpAddress("192.168.10.25"),fpTcp,443) or
      proxyAclAllows(projection,parseIpAddress("127.0.0.1"),fpTcp,443) or
      proxyAclAllows(projection,parseIpAddress("2001:db8::1"),fpUdp,443):return false
  for cell in proxyTuples.cells:
    if cell notin tuples.cells or cell.protocol!=fpTcp or cell.endpoint!=epNone or
        catalog.zones[cell.zone].kind==zmNamespaceLoopback:return false
  let index=compileBpfTupleIndex(tuples,0x123456789abcdef0'u64,65536)
  if index.addresses.len==0 or index.ports.len==0 or index.scope[0]!=0x12'u8:return false
  for address in ["203.0.113.1","203.0.113.2","203.0.113.3","198.51.100.1",
                  "192.168.10.25","192.168.10.26","127.0.0.1","::1","2001:db8::1",
                  "::ffff:192.168.10.25"]:
    let ip=parseIpAddress(address)
    for proto in {fpTcp, fpUdp}:
      for port in [1,52,53,54,442,443,444,852,853,854,65535]:
        if bpfIndexAllows(index,ip,proto,port)!=(outboundCell(tuples,ip,proto,port)>=0):return false
  var indexRejected=false
  try:discard compileBpfTupleIndex(tuples,1,1)
  except ValueError:indexRejected=true
  if not indexRejected:return false
  let serviceCell=outboundCell(tuples,parseIpAddress("203.0.113.3"),fpUdp,53)
  if serviceCell<0 or tuples.cells[serviceCell].endpoint!=epManagedDns:return false
  let replyIndex=compileBpfTupleIndex(tuples,0x123456789abcdef1'u64,65536,serviceRepliesOnly=true)
  if not bpfIndexAllows(replyIndex,parseIpAddress("203.0.113.3"),fpUdp,53,serviceReply=true) or
      not bpfIndexAllows(replyIndex,parseIpAddress("203.0.113.3"),fpUdp,53) or
      bpfIndexAllows(replyIndex,parseIpAddress("203.0.113.1"),fpTcp,443,serviceReply=true) or
      bpfIndexAllows(replyIndex,parseIpAddress("203.0.113.3"),fpUdp,54,serviceReply=true) or
      bpfIndexAllows(replyIndex,parseIpAddress("203.0.113.3"),fpUdp,53,listenerBind=true):return false
  let dnsOnly=compileOutboundProjection(catalog,b,inv,{channelTcp},4096,{fpUdp})
  if outboundCell(dnsOnly,parseIpAddress("203.0.113.3"),fpUdp,53)<0 or
      outboundCell(dnsOnly,parseIpAddress("203.0.113.1"),fpUdp,443)>=0:return false
  # Reserved pool prefixes must be denied by both the nftables
  # projection and the BPF index, without suppressing an exact authorized
  # managed-DNS tuple or changing an unrelated permitted destination.
  var poolScoped=inv
  poolScoped.reservedOrdinary = @[Cidr(address:parseIpAddress("203.0.113.0"),bits:29),
    Cidr(address:parseIpAddress("2001:db8:1234::"),bits:48)]
  let poolProjection=compileOutboundProjection(catalog,b,poolScoped,{channelTcp,channelUdp},4096)
  let poolIndex=compileBpfTupleIndex(poolProjection,0x123456789abcdef1'u64,65536)
  let blockedAddress=parseIpAddress("203.0.113.1")
  let dnsAddress=parseIpAddress("203.0.113.3")
  let printerAddress=parseIpAddress("192.168.10.25")
  if outboundCell(poolProjection,blockedAddress,fpTcp,443)>=0 or
      bpfIndexAllows(poolIndex,blockedAddress,fpTcp,443) or
      outboundCell(poolProjection,dnsAddress,fpUdp,53)<0 or
      not bpfIndexAllows(poolIndex,dnsAddress,fpUdp,53) or
      outboundCell(poolProjection,printerAddress,fpTcp,443)<0 or
      not bpfIndexAllows(poolIndex,printerAddress,fpTcp,443):return false
  let reservedProxy=compileProxyAcl(catalog,poolProjection,{channelTcp,channelUdp},true,true,4096)
  if proxyAclAllows(reservedProxy,blockedAddress,fpTcp,443) or
      proxyAclAllows(reservedProxy,dnsAddress,fpUdp,53) or
      proxyAclAllows(reservedProxy,parseIpAddress("2001:db8:1234::1"),fpTcp,443) or
      not proxyAclAllows(reservedProxy,parseIpAddress("2001:db8:1235::1"),fpTcp,443) or
      not proxyAclAllows(reservedProxy,printerAddress,fpTcp,443) or
      not proxyAclAllows(reservedProxy,parseIpAddress("0.0.0.0"),fpUdp,0) or
      not proxyAclAllows(reservedProxy,parseIpAddress("::"),fpUdp,0) or
      proxyAclAllows(reservedProxy,parseIpAddress("127.0.0.1"),fpUdp,0) or
      proxyAclAllows(reservedProxy,parseIpAddress("0.0.0.0"),fpTcp,0):return false
  for address in ["203.0.113.1","203.0.113.2","203.0.113.3","192.168.10.25",
                  "2001:db8:1234::1","2001:db8:1235::1","::ffff:192.168.10.25"]:
    let ip=normalizeAddress(parseIpAddress(address))
    for proto in {fpTcp, fpUdp}:
      for port in [1,52,53,54,442,443,444,852,853,854,65535]:
        let i=outboundCell(poolProjection,ip,proto,port)
        let expected=i>=0 and poolProjection.cells[i].endpoint==epNone and
          catalog.zones[poolProjection.cells[i].zone].kind!=zmNamespaceLoopback
        if proxyAclAllows(reservedProxy,ip,proto,port)!=expected:return false
  var rejectedProxy=false
  try:discard compileProxyAcl(catalog,poolProjection,{channelTcp},true,false,4096)
  except ValueError:rejectedProxy=true
  if not rejectedProxy:return false
  var reserved=inv
  reserved.endpoints = @[VerifiedEndpoint(address:parseIpAddress("203.0.113.1"),
    protocol:fpTcp,port:443,kind:epResolverListener,ownerAuthorized:false)]
  let closed=compileOutboundProjection(catalog,b,reserved,{channelTcp,channelUdp},4096)
  if outboundCell(closed,parseIpAddress("203.0.113.1"),fpTcp,443)>=0:return false
  let ordinary=outboundCell(tuples,parseIpAddress("203.0.113.1"),fpTcp,443)
  if ordinary<0 or "ct original proto-dst" notin nftOutboundMatch(tuples.cells[ordinary],true):return false
  let rendered=renderProxyAcl(projection,false,65536)
  if not rendered.endsWith("deny *\nnolog\n") or "allow * *" in rendered or
      "UDPASSOC" in rendered:return false
  let udp=compileProxyAcl(catalog,tuples,{channelUdp},true,true,4096)
  if not proxyAclAllows(udp,parseIpAddress("0.0.0.0"),fpUdp,0) or
      proxyAclAllows(udp,parseIpAddress("203.0.113.1"),fpUdp,53):return false
  var only6=OutboundProjection(compiled:true)
  for cell in tuples.cells:
    if cell.remote.address.family==IpAddressFamily.IPv6:only6.cells.add(cell)
  let udp6=compileProxyAcl(catalog,only6,{channelUdp},false,true,4096)
  if not proxyAclAllows(udp6,parseIpAddress("0.0.0.0"),fpUdp,0) or
      not proxyAclAllows(udp6,parseIpAddress("::"),fpUdp,0) or
      proxyAclAllows(udp6,parseIpAddress("203.0.113.1"),fpUdp,443) or
      proxyAclAllows(udp6,parseIpAddress("127.0.0.2"),fpUdp,443):return false
  let rendered6=renderProxyAcl(udp6,false,65536)
  if not rendered6.startsWith("deny * * 127.0.0.2/32\nnolog\n") or
      "allow * 127.0.0.1 0.0.0.0/32 0 UDPASSOC" notin rendered6:return false
  let startup=withStartupAssociationPorts(udp6,[65535'u16,0'u16],4096)
  let renderedStartup=renderProxyAcl(startup,false,65536)
  if startupAssociationPorts(startup)!=[65535'u16,0'u16] or
      "allow * 127.0.0.1 127.0.0.1/32 65535 UDPASSOC" notin renderedStartup or
      proxyEgressProjection(startup)!=proxyEgressProjection(udp6) or
      proxyAclAllows(startup,parseIpAddress("127.0.0.1"),fpUdp,65535):return false
  try:
    discard withStartupAssociationPorts(udp6,[65535'u16,65535'u16],4096)
    return false
  except ValueError:discard
  for cell in proxyEgressProjection(udp6).cells:
    if cell.remote.address.family!=IpAddressFamily.IPv6:return false
  var facts = TupleFacts(remote:parseIpAddress("203.0.113.1"),protocol:fpTcp,direction:fdOutbound,
    scopeVerified:true,port:443)
  if not referenceAllows(catalog,a,facts): return false
  facts.port = 53
  if referenceAllows(catalog,a,facts): return false
  facts.port = 443
  facts.remote = parseIpAddress("::ffff:192.168.10.25")
  if referenceAllows(catalog,a,facts) or not referenceAllows(catalog,b,facts): return false
  facts.hostAddress = true
  if referenceAllows(catalog,b,facts): return false
  facts.hostAddress = false
  facts.protocol = fpUdp
  facts.endpoint = epManagedDns
  facts.port = 53
  if referenceAllows(catalog,b,facts): return false
  facts.endpointOwnerVerified = true
  if not referenceAllows(catalog,b,facts): return false
  facts.endpoint = epNone
  facts.protocol = fpTcp
  facts.remote = parseIpAddress("203.0.113.1")
  facts.direction = fdInbound
  facts.port = 40002
  facts.sourcePort = 49152
  facts.listener = "peer"
  facts.wifiUplink = true
  if referenceAllows(catalog,b,facts): return false
  facts.listenerOwnerVerified = true
  if not referenceAllows(catalog,b,facts): return false
  # Broad inbound transport ACLs cannot grant listener authority.
  let inboundZone = classify(catalog.zones,facts)
  var inboundGeneric = CompiledFirewall(allows: @[FirewallRule(action:faAllow,
    direction:fdInbound,zone:inboundZone,protocol:fpTcp,anyAddress:true,
    kind:fmPorts,anyPort:true)])
  facts.listenerOwnerVerified = false
  if referenceAllows(catalog,inboundGeneric,facts): return false
  facts.listenerOwnerVerified = true
  if not referenceAllows(catalog,inboundGeneric,facts): return false
  facts.wifiUplink = false
  if referenceAllows(catalog,inboundGeneric,facts): return false
  facts.port = 40001
  if not referenceAllows(catalog,inboundGeneric,facts): return false
  facts.listener = "unknown"
  if referenceAllows(catalog,inboundGeneric,facts): return false
  facts.listener = ""
  if not referenceAllows(catalog,inboundGeneric,facts): return false
  var inboundDeny = inboundGeneric.allows[0]
  inboundDeny.action = faDeny
  inboundDeny.anyPort = false
  inboundDeny.ports = @[40001]
  inboundGeneric.denies = @[inboundDeny]
  if referenceAllows(catalog,inboundGeneric,facts): return false
  facts.remote = parseIpAddress("2001:db8::1")
  if referenceAllows(catalog,inboundGeneric,facts): return false
  facts.port = 40002
  if not referenceAllows(catalog,inboundGeneric,facts): return false
  facts.listenerOwnerVerified = false
  if referenceAllows(catalog,inboundGeneric,facts): return false
  inboundGeneric.allows[0].protocol = fpUdp
  facts.protocol = fpUdp
  if referenceAllows(catalog,inboundGeneric,facts): return false
  facts.listenerOwnerVerified = true
  if not referenceAllows(catalog,inboundGeneric,facts): return false
  if b.localDns != ldDeny or not requested(catalog.bpf,bhEgress): return false
  let request = FlowtableRequest(enabled:true,tcp:true,udp:true)
  var forward = ForwardingFacts(hostLocal:true,authorized:true,family:IpAddressFamily.IPv4,
    direction:fdOutbound,zone:4)
  if flowtableDecision(catalog.flowtable,request,channelTcp,forward) != ftHostLocal: return false
  forward.hostLocal = false
  forward.independentlyFenced = true
  forward.eligiblePacket = true
  forward.replyConfirmed = true
  if flowtableDecision(catalog.flowtable,request,channelTcp,forward) != ftClassicPacket: return false
  forward.assured = true
  if flowtableDecision(catalog.flowtable,request,channelTcp,forward) != ftUnavailable: return false
  forward.nativeCapabilityVerified = true
  if flowtableDecision(catalog.flowtable,request,channelTcp,forward) != ftEligible: return false
  forward.authorized = false
  if flowtableDecision(catalog.flowtable,request,channelTcp,forward) != ftDenied: return false
  var bad = root.copy()
  bad["flowtable"]["conntrack"]["tcp"]["loose"] = %true
  var rejected = false
  try: discard compileFirewall(bad,bounds)
  except ValueError: rejected = true
  if not rejected: return false
  bad = root.copy()
  bad["rule_sets"]["public"][0]["endpoint"] = %"socks5_control"
  rejected = false
  try: discard compileFirewall(bad,bounds)
  except ValueError: rejected = true
  rejected
