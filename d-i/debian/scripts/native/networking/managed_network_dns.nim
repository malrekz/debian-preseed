## Schema-2 DNS graph and deterministic native-service renderers.
## No resolver settings are inferred from environment or application names.
## Trust-file ownership/certificate validation, process ownership and
## cross-service activation are separate responsibilities of the transaction.
import std/[algorithm, json, net, sets, strutils, tables]
import managed_network_transport, managed_network_firewall, sha256_identity

type
  DnsEndpoint* = object
    address*: string
    port*: int
  TlsServer* = object
    endpoint*: DnsEndpoint
    authenticationName*: string
  LocalRecord* = object
    name*, address*: string
  LocalDomain* = object
    name*: string
    records*: seq[LocalRecord]
  DnsOwnerRole* = enum dorUpstream,dorFrontendLocal,dorFrontendPrivacy,dorHost
  DnsUpstreamFamily* = enum dufAuto,dufIpv4,dufIpv6
  DnsCatalog* = object
    applicationAddress*: string
    applicationIpv6*: bool
    serviceAddress6*: string # runtime-only, derived from the owned persistent ULA
    upstreamFamily*: DnsUpstreamFamily
    upstream*, cache*: DnsEndpoint
    privacyPort*, cacheEntries*, minimumTtl*, padding*, idleTimeout*: int
    caFile*, minimumTls*, maximumTls*: string
    dnssec*, roundRobin*: bool
    servers*: seq[TlsServer]
    localDomains*: seq[LocalDomain]

proc validDnsName*(name: string): bool =
  if name.len notin 1..253: return false
  for label in name.split('.'):
    if label.len notin 1..63 or label[0] == '-' or label[^1] == '-' or
        not label.allCharsInSet({'a'..'z','A'..'Z','0'..'9','-'}): return false
  true

proc numericAddress(value, where: string): IpAddress =
  check(value.len in 1..45 and '%' notin value, where, "expected numeric address")
  try: result = parseIpAddress(value)
  except ValueError: reject(where,"expected numeric address")
  check(result.family == normalizeAddress(result).family,where,"mapped address not accepted")
  if result.family == IpAddressFamily.IPv4:
    # Preserve the installer parser's canonical dotted-decimal rule.
    check($result == value,where,"noncanonical IPv4 address")

proc unicast(ip: IpAddress): bool =
  if ip.family == IpAddressFamily.IPv4:
    ip.address_v4[0] != 0 and ip.address_v4[0] < 224
  else:
    ip.address_v6[0] != 255 and $ip != "::"

proc dnsPrivateLoopback*(ip: IpAddress): bool =
  if ip.family == IpAddressFamily.IPv4:ip.address_v4[0] == 127
  else:ip == parseIpAddress("::1")

proc dnsServiceLane6*(ip:IpAddress):bool =
  if ip.family!=IpAddressFamily.IPv6 or ip.address_v6[0]!=0xfd'u8 or
      ip.address_v6[6]!=0xc0'u8 or ip.address_v6[15]!=0x53'u8:return false
  for i in 7..14:
    if ip.address_v6[i]!=0:return false
  true

proc withDns6Address*(dns:DnsCatalog; address:string):DnsCatalog =
  result=dns
  check(dns.serviceAddress6.len==0 or dns.serviceAddress6==address,
    "dns.owner","runtime service address changed")
  if address.len>0:
    check(dns.applicationIpv6 and dnsServiceLane6(parseIpAddress(address)) and
      $parseIpAddress(address)==address,"dns.owner","invalid persistent service address")
  result.serviceAddress6=address

proc privateV4(ip: IpAddress): bool =
  if ip.family != IpAddressFamily.IPv4: return false
  let octets = ip.address_v4
  octets[0] == 10 or (octets[0] == 172 and octets[1] in 16'u8..31'u8) or
    (octets[0] == 192 and octets[1] == 168)

proc parseListener(node: JsonNode; where: string): DnsEndpoint =
  shape(node,where,["address","port"])
  let address = numericAddress(fieldText(node,"address",where,45),where & ".address")
  check(dnsPrivateLoopback(address),where & ".address","exact native loopback listener required")
  result.address = $address
  result.port = integer(node,"port",where,1024,65535)

proc belowDomain(name, domain: string): bool =
  name == domain or name.endsWith("." & domain)

proc itemsOf(node: JsonNode; where: string; maximum: int): seq[JsonNode] =
  if node != nil and node.kind == JObject and node.len == 0: return
  check(node != nil and node.kind == JArray and node.len <= maximum,where,"expected bounded array")
  for item in node: result.add(item)

proc parseDnsCatalog*(node: JsonNode; bounds: ParserBounds;
                      approvedTrustPaths: openArray[string]): DnsCatalog =
  const path = "dns"
  validateBounds(node,bounds,path)
  shape(node,path,["schema","resolver","transport","application","upstream","cache","local_domains","host"])
  schema(node,path)
  discard enumField(node,"resolver",path,["stubby"])
  discard enumField(node,"transport",path,["dot"])
  shape(node["application"],path & ".application",["address"],["ipv6_address"])
  # The IPv6 service address is derived from the root-owned persistent
  # ULA prefix, never from an application or a freely chosen host IP.
  result.applicationIpv6=not node["application"].hasKey("ipv6_address") or
    enumField(node["application"],"ipv6_address",path & ".application",["persistent_ula","disabled"])=="persistent_ula"
  let app = numericAddress(fieldText(node["application"],"address",path & ".application",45),
    path & ".application.address")
  check(privateV4(app),path & ".application.address","private IPv4 endpoint required")
  result.applicationAddress = $app
  let u = node["upstream"]
  const up = path & ".upstream"
  shape(u,up,["listen","tls","dnssec","idle_timeout_ms","round_robin","servers"],["address_family"])
  # The host TLS owner has its own address-family policy, independent
  # of the family exposed to application namespaces.
  if u.hasKey("address_family"):
    result.upstreamFamily=case enumField(u,"address_family",up,["auto","ipv4","ipv6"])
      of "ipv4":dufIpv4
      of "ipv6":dufIpv6
      else:dufAuto
  result.upstream = parseListener(u["listen"],up & ".listen")
  let tls = u["tls"]
  const tp = up & ".tls"
  shape(tls,tp,["authentication","ca_file","minimum_version","maximum_version","padding_bytes"])
  discard enumField(tls,"authentication",tp,["required"])
  result.caFile = fieldText(tls,"ca_file",tp)
  check(result.caFile.startsWith("/") and result.caFile in approvedTrustPaths,tp & ".ca_file","unapproved trust path")
  result.minimumTls = enumField(tls,"minimum_version",tp,["1.2","1.3"])
  result.maximumTls = enumField(tls,"maximum_version",tp,["1.2","1.3"])
  check(result.minimumTls <= result.maximumTls,tp,"TLS version range is reversed")
  result.padding = integer(tls,"padding_bytes",tp,0,4096)
  result.dnssec = boolean(u,"dnssec",up)
  check(result.dnssec,up & ".dnssec","DNSSEC is required by managed resolver")
  result.idleTimeout = integer(u,"idle_timeout_ms",up,1,86400000)
  result.roundRobin = boolean(u,"round_robin",up)
  let servers = itemsOf(u["servers"],up & ".servers",16)
  check(servers.len > 0,up & ".servers","at least one authenticated upstream required")
  var addresses = initHashSet[string]()
  for server in servers:
    const sp = up & ".servers"
    shape(server,sp,["address","port","tls_auth_name"])
    let address = numericAddress(fieldText(server,"address",sp,45),sp & ".address")
    let linkLocal = if address.family == IpAddressFamily.IPv6:
      address.address_v6[0] == 0xfe and (address.address_v6[1] and 0xc0) == 0x80
    else: address.address_v4[0] == 169 and address.address_v4[1] == 254
    check(unicast(address) and not dnsPrivateLoopback(address) and not linkLocal,
      sp & ".address","non-loopback upstream with unambiguous routing scope required")
    check($address != result.applicationAddress and $address notin addresses,
      sp & ".address","duplicate or recursively routed upstream")
    addresses.incl($address)
    let name = fieldText(server,"tls_auth_name",sp,253).toLowerAscii()
    check(validDnsName(name) and '.' in name and not name.allCharsInSet({'0'..'9','.'}),
      sp & ".tls_auth_name","TLS DNS authentication name required")
    result.servers.add(TlsServer(endpoint:DnsEndpoint(address: $address,
      port:integer(server,"port",sp,1,65535)),authenticationName:name))
  let cache = node["cache"]
  const cp = path & ".cache"
  shape(cache,cp,["driver","listen","privacy_port","entries","minimum_ttl_seconds"])
  discard enumField(cache,"driver",cp,["dnsmasq"])
  result.cache = parseListener(cache["listen"],cp & ".listen")
  result.privacyPort = integer(cache,"privacy_port",cp,1024,65535)
  check(result.privacyPort != result.cache.port,cp,"cache views collide")
  check(result.cache.address != result.upstream.address or
    (result.upstream.port != result.cache.port and result.upstream.port != result.privacyPort),
    cp,"upstream/cache listeners collide")
  result.cacheEntries = integer(cache,"entries",cp,1,1000000)
  result.minimumTtl = integer(cache,"minimum_ttl_seconds",cp,0,3600)
  let local = node["local_domains"]
  check(local.kind == JObject and local.len <= 32,path & ".local_domains","expected bounded map")
  var domains = initHashSet[string]()
  var records = initHashSet[string]()
  var recordCount = 0
  for rawName, row in local:
    const lp = path & ".local_domains"
    let name = rawName.toLowerAscii()
    check(validDnsName(name) and name notin domains,lp,"invalid or duplicate local suffix")
    domains.incl(name)
    shape(row,lp,["action","records"])
    discard enumField(row,"action",lp,["local_only"])
    var domain = LocalDomain(name:name)
    for record in itemsOf(row["records"],lp & ".records",256):
      shape(record,lp & ".records",["name","address"])
      let fqdn = fieldText(record,"name",lp & ".records",253).toLowerAscii()
      check(validDnsName(fqdn) and belowDomain(fqdn,name),lp,"record outside declared local suffix")
      let ip = numericAddress(fieldText(record,"address",lp & ".records",45),lp & ".records.address")
      check(unicast(ip),lp,"invalid local record address")
      let key = fqdn & ":" & $ip
      check(key notin records and recordCount < 1024,lp,"duplicate or excessive local record")
      records.incl(key)
      inc recordCount
      domain.records.add(LocalRecord(name:fqdn,address: $ip))
    result.localDomains.add(domain)
  # Local visibility is determined exclusively by the selected firewall policy.
  result.localDomains.sort(proc(a,b: LocalDomain): int = cmp(a.name,b.name))
  shape(node["host"],path & ".host",["driver"])
  discard enumField(node["host"],"driver",path & ".host",["systemd-resolved"])

proc renderStubby*(dns: DnsCatalog; appDataDir, trustAnchor: string): string =
  ## Exact existing Stubby configuration grammar. Paths are supplied by
  ## the trusted installer-path owner, never an application or IPC field.
  result = "resolution_type: GETDNS_RESOLUTION_STUB\nlog_level: GETDNS_LOG_WARNING\n"
  result.add("dns_transport_list:\n  - GETDNS_TRANSPORT_TLS\ntls_authentication: GETDNS_AUTHENTICATION_REQUIRED\n")
  result.add("tls_ca_file: " & $(%dns.caFile) & "\n")
  result.add("tls_min_version: GETDNS_TLS" & dns.minimumTls.replace(".","_") & "\n")
  result.add("tls_max_version: GETDNS_TLS" & dns.maximumTls.replace(".","_") & "\n")
  result.add("tls_query_padding_blocksize: " & $dns.padding & "\nedns_client_subnet_private: 1\n")
  result.add("round_robin_upstreams: " & (if dns.roundRobin: "1" else: "0") & "\n")
  result.add("idle_timeout: " & $dns.idleTimeout & "\n")
  result.add("listen_addresses:\n  - " & dns.upstream.address & "@" & $dns.upstream.port & "\n")
  result.add("dnssec: GETDNS_EXTENSION_TRUE\n")
  result.add("appdata_dir: " & $(%appDataDir) & "\n")
  result.add("dnssec_trust_anchors: " & $(%trustAnchor) & "\n")
  result.add("upstream_recursive_servers:\n")
  for server in dns.servers:
    result.add("  - address_data: " & $(%server.endpoint.address) & "\n")
    result.add("    tls_port: " & $server.endpoint.port & "\n")
    result.add("    tls_auth_name: " & $(%server.authenticationName) & "\n")

proc reverseName(address: string): string =
  let ip = parseIpAddress(address)
  if ip.family == IpAddressFamily.IPv4:
    for i in countdown(3,0): result.add($ip.address_v4[i] & ".")
    result.add("in-addr.arpa")
  else:
    const digits = "0123456789abcdef"
    for i in countdown(15,0):
      let b = ip.address_v6[i]
      result.add(digits[int(b and 15)])
      result.add('.')
      result.add(digits[int(b shr 4)])
      result.add('.')
    result.add("ip6.arpa")

proc localDnsZones*(dns:DnsCatalog):seq[string] =
  ## Keep the RFC 6303 locally served reverse zones and home.arpa
  ## local even without authored records. Configured records contribute
  ## their own reverse names. This same set drives both cache rendering
  ## and the resolved routing-domain ownership check.
  var zones=initHashSet[string]()
  for name in ["home.arpa","10.in-addr.arpa","168.192.in-addr.arpa",
      "127.in-addr.arpa","254.169.in-addr.arpa","0.in-addr.arpa",
      "2.0.192.in-addr.arpa","100.51.198.in-addr.arpa","113.0.203.in-addr.arpa",
      "255.255.255.255.in-addr.arpa","8.b.d.0.1.0.0.2.ip6.arpa",
      "c.f.ip6.arpa","d.f.ip6.arpa","8.e.f.ip6.arpa","9.e.f.ip6.arpa",
      "a.e.f.ip6.arpa","b.e.f.ip6.arpa"]:
    zones.incl(name)
  zones.incl(reverseName("::"))
  zones.incl(reverseName("::1"))
  for octet in 16..31:zones.incl($octet & ".172.in-addr.arpa")
  for domain in dns.localDomains:
    zones.incl(domain.name)
    for record in domain.records:zones.incl(reverseName(record.address))
  for name in zones:result.add(name)
  result.sort()

proc renderDnsmasq*(dns: DnsCatalog; visibility: LocalDns): string =
  ## Two independently owned cache processes, each with a separate port,
  ## configuration and runtime/cache state. No host files or fallback DNS.
  result = "listen-address=" & dns.cache.address
  if dns.serviceAddress6.len>0:
    check(dns.applicationIpv6 and dnsServiceLane6(parseIpAddress(dns.serviceAddress6)),
      "dns.owner","invalid native service listener")
    result.add("," & dns.serviceAddress6)
  result.add("\nbind-interfaces\n")
  let port = if visibility == ldAllow: dns.cache.port else: dns.privacyPort
  result.add("port=" & $port & "\nno-resolv\nno-poll\nno-hosts\nbogus-priv\ndomain-needed\n")
  for domain in dns.localDomains:
    for record in domain.records:
      if visibility == ldAllow:
        result.add("host-record=" & record.name & "," & record.address & "\n")
  # Never send special-use names received directly by the caches to
  # Stubby. Do not claim .local as a unicast routing domain on the host.
  var zones=localDnsZones(dns)
  for suffix in ["localhost","local","onion","invalid","test","alt"]:
    if suffix notin zones:zones.add(suffix)
  # domain-needed covers only A/AAAA. Close the other query types for
  # single-label names too: dnsmasq's empty domain classifier matches
  # unqualified names (not the empty root name used by DNSKEY probes).
  # This is public-cache policy, not a blanket resolved routing domain:
  # private split DNS must retain its independently authorized owner.
  result.add("local=//\n")
  # RFC 6598 prohibits shared-address reverse queries reaching global
  # DNS. These cache owners forward ONLY to the public encrypted upstream,
  # so close all 64 /16 reverse zones here, for both views. Do NOT add
  # them to localDnsZones: resolved may have a specific authorized VPN
  # route for such a name and must not claim it for this public cache.
  for octet in 64..127:
    let suffix= $octet & ".100.in-addr.arpa"
    if suffix notin zones:zones.add(suffix)
  for name in zones:result.add("local=/" & name & "/\n")
  result.add("server=" & dns.upstream.address & "#" & $dns.upstream.port & "\n")
  result.add("cache-size=" & $dns.cacheEntries & "\nmin-cache-ttl=" & $dns.minimumTtl & "\n")
  result.add("cache-rr=ANY\nclear-on-reload\ndns-forward-max=150\nlog-facility=-\n")

const
  hostStubAddress* = "127.0.0.53"
  hostPrivacyAddress* = "127.0.0.55"
  hostStubAddress6* = "::1"
  hostStubPort* = 53

proc selectHostStubAddress*(ipv4,ipv6:FamilyReadiness; loopback4,loopback6:bool):string =
  ## One actual application-facing stub, selected by configured family
  ## readiness and independently observed loopback availability. The
  ## upstream TLS transport and frontend loopback family are independent.
  if ipv4!=frDisabled and loopback4:return hostStubAddress
  if ipv6!=frDisabled and loopback6:return hostStubAddress6
  reject("dns.resolved","no configured family has a qualified local stub")

proc renderResolved*(dns: DnsCatalog; primaryIpv4=true; extraIpv6=false): string =
  ## Host services share the local-visible frontend. Only that frontend
  ## can forward an unresolved public name to Stubby. Explicit route-only
  ## local suffixes avoid competing default routes; unrelated more-specific
  ## per-link routes remain intact. The owner rejects conflicting local
  ## routes during readback rather than rewriting the VPN/link settings.
  let address=if parseIpAddress(dns.cache.address).family==IpAddressFamily.IPv6:
    "[" & dns.cache.address & "]" else:dns.cache.address
  result="[Resolve]\nDNS=\nDNS=" & address & ":" & $dns.cache.port &
    "\nFallbackDNS=\nDNSOverTLS=no\nDNSSEC=no\nDNSStubListener=" &
    (if primaryIpv4:"yes" else:"no") & "\nCache=yes\nCacheFromLocalhost=yes\n"
  # Do not clear the administrator's unrelated extra listeners. The
  # transaction exclusively qualifies and later retires this exact one.
  if extraIpv6:result.add("DNSStubListenerExtra=" & hostStubAddress6 & "\n")
  # Replace the global routing-domain list, not unrelated per-link or
  # multicast settings. A host-local managed lease must separately prove
  # the shared stub cannot select an unrelated resolver.
  result.add("Domains=\nDomains=~.")
  for name in localDnsZones(dns):result.add(" ~" & name)
  result.add("\n")

proc dnsListenerEndpoint*(dns:DnsCatalog; role:DnsOwnerRole):DnsEndpoint =
  ## The systemd-resolved stub listener is independently owned. It is
  ## not a listener created or authorized by this DNS graph.
  case role
  of dorUpstream:dns.upstream
  of dorFrontendLocal:dns.cache
  of dorFrontendPrivacy:DnsEndpoint(address:dns.cache.address,port:dns.privacyPort)
  of dorHost:reject("dns.owner","host resolver has independent listener ownership")

proc dnsListenerEndpoints*(dns:DnsCatalog; role:DnsOwnerRole):seq[DnsEndpoint] =
  let primary=dnsListenerEndpoint(dns,role)
  result.add(primary)
  if dns.serviceAddress6.len>0 and role in {dorFrontendLocal,dorFrontendPrivacy}:
    check(dns.applicationIpv6 and dnsServiceLane6(parseIpAddress(dns.serviceAddress6)),
      "dns.owner","invalid native service listener")
    result.add(DnsEndpoint(address:dns.serviceAddress6,port:primary.port))

proc dnsOwnerPolicyName*(role:DnsOwnerRole):string =
  case role
  of dorUpstream:"resolver_upstream"
  of dorFrontendLocal,dorFrontendPrivacy:"resolver_frontend"
  of dorHost:"host_resolver"

proc dnsUpstreamFamilyAllowed*(dns:DnsCatalog; family:IpAddressFamily):bool =
  case dns.upstreamFamily
  of dufAuto:true
  of dufIpv4:family==IpAddressFamily.IPv4
  of dufIpv6:family==IpAddressFamily.IPv6

proc dnsUpstreamFamilyName*(dns:DnsCatalog):string =
  case dns.upstreamFamily
  of dufAuto:"auto"
  of dufIpv4:"ipv4"
  of dufIpv6:"ipv6"

proc dnsOwnerEndpoints*(dns:DnsCatalog; role:DnsOwnerRole):seq[VerifiedEndpoint] =
  ## These are configured destination tuples, not runtime proof. Only the
  ## broker may authorize the actual relationship after validating identity.
  if role==dorUpstream:
    for server in dns.servers:
      result.add(VerifiedEndpoint(address:parseIpAddress(server.endpoint.address),
        port:server.endpoint.port,protocol:fpTcp,kind:epConfiguredDnsUpstream))
  else:
    let endpoint=if role==dorHost:dns.cache else:dns.upstream
    for proto in {fpTcp, fpUdp}:
      result.add(VerifiedEndpoint(address:parseIpAddress(endpoint.address),
        port:endpoint.port,protocol:proto,kind:epResolverListener))

proc compileDnsOwnerOutbound*(dns:DnsCatalog; firewall:FirewallCatalog;
                              role:DnsOwnerRole; inventory:TupleInventory;
                              maximum:int):OutboundProjection =
  ## Narrow service policies are never a union of workload grants. Only
  ## configured destinations with a verified owner relationship participate.
  ## Retain other reserved endpoints as closed, and deny ordinary traffic.
  ## Inbound listener/established-reply enforcement is a separate boundary.
  let expected=dnsOwnerEndpoints(dns,role)
  var scoped=inventory
  scoped.endpoints = @[]
  for endpoint in inventory.endpoints:
    var row=endpoint
    row.ownerAuthorized=false
    for target in expected:
      if endpoint.address==target.address and endpoint.port==target.port and
          endpoint.protocol==target.protocol and endpoint.kind==target.kind:
        row.ownerAuthorized=endpoint.ownerAuthorized and
          (role!=dorUpstream or dnsUpstreamFamilyAllowed(dns,endpoint.address.family))
    scoped.endpoints.add(row)
  let name=dnsOwnerPolicyName(role)
  check(firewall.ownerPolicies.hasKey(name),"dns.owner","missing owner policy")
  compileOutboundProjection(firewall,firewall.ownerPolicies[name],scoped,
    {channelTcp,channelUdp},maximum,endpointOnly=true)

proc qualifiedDnsCatalog*(dns:DnsCatalog; projection:OutboundProjection):DnsCatalog =
  ## Render exactly the configured TLS endpoints granted by the same
  ## generation's owner projection. No plaintext fallback, alternative
  ## address or retry against a route/policy-denied address is added.
  check(projection.isCompiled,"dns.owner","uncompiled upstream projection")
  result=dns
  result.servers = @[]
  for server in dns.servers:
    let address=parseIpAddress(server.endpoint.address)
    let i=outboundCell(projection,address,fpTcp,server.endpoint.port)
    if i<0:continue
    check(dnsUpstreamFamilyAllowed(dns,address.family),"dns.owner","projection grants disabled upstream family")
    check(projection.cells[i].endpoint==epConfiguredDnsUpstream and projection.cells[i].remote.address==address and
      projection.cells[i].remote.bits==(if address.family==IpAddressFamily.IPv4:32 else:128) and
      projection.cells[i].ports == @[PortInterval(first:server.endpoint.port,last:server.endpoint.port)],
      "dns.owner","upstream grant is not the exact configured TLS tuple")
    result.servers.add(server)
  check(result.servers.len>0,"dns.owner","no policy-qualified TLS upstream")

proc dnsUpstreamSelection*(dns:DnsCatalog):JsonNode =
  ## The immutable endpoint list selected for a configuration, not
  ## per-server health. Graph probes establish configured resolver
  ## readiness but do not prove a separate successful TLS session
  ## against every endpoint in Stubby's selected set.
  var ipv4,ipv6=0
  var endpoints=newJArray()
  for server in dns.servers:
    let address=parseIpAddress(server.endpoint.address)
    let v4=address.family==IpAddressFamily.IPv4
    if v4:inc ipv4
    else:inc ipv6
    endpoints.add(%*{"address":server.endpoint.address,"port":server.endpoint.port,
      "family":(if v4:"ipv4" else:"ipv6"),"tls_auth_name":server.authenticationName})
  %*{"address_family":dnsUpstreamFamilyName(dns),"ipv4":ipv4,"ipv6":ipv6,
    "endpoints":endpoints,"per_server_tls_verified":false}

proc compileDnsProbeOutbound*(dns:DnsCatalog; firewall:FirewallCatalog;
                              role:DnsOwnerRole; inventory:TupleInventory;
                              maximum:int):OutboundProjection =
  ## The probe has precisely one verified listener as its destination.
  ## Use the existing host resolver owner policy, not a bypass policy.
  let listeners=dnsListenerEndpoints(dns,role)
  var scoped=inventory
  scoped.endpoints = @[]
  for row in inventory.endpoints:
    var closed=row
    closed.ownerAuthorized=false
    for endpoint in listeners:
      if row.address==parseIpAddress(endpoint.address) and row.port==endpoint.port and
          row.kind==epResolverListener and row.protocol in {fpTcp,fpUdp}:
        closed.ownerAuthorized=row.ownerAuthorized
    scoped.endpoints.add(closed)
  let name=dnsOwnerPolicyName(dorHost)
  check(firewall.ownerPolicies.hasKey(name),"dns.probe","missing probe policy")
  result=compileOutboundProjection(firewall,firewall.ownerPolicies[name],scoped,
    {channelTcp,channelUdp},maximum,endpointOnly=true)
  for endpoint in listeners:
    for protocol in {fpTcp, fpUdp}:
      check(outboundCell(result,parseIpAddress(endpoint.address),protocol,endpoint.port)>=0,
        "dns.probe","unverified or denied listener")

proc dnsProjectionFingerprint*(projection:OutboundProjection):string =
  ## Bind BPF and nft to one exact normalized projection. Not a credential
  ## or raw configuration hash. Compute only when staging the owner.
  check(projection.isCompiled,"dns.owner","uncompiled projection")
  var canonical=""
  for cell in projection.cells:
    canonical.add($ord(cell.endpoint) & ":" & $cell.zone & ":" &
      nftOutboundMatch(cell,false) & "\n")
  sha256Hex(canonical)

type
  DnsProbeKind* = enum dpAuthenticated, dpForwarded, dpLocalAnswer, dpPrivateNegative
  DnsProbe* = object
    kind*: DnsProbeKind
    name*: string
    queryType*: int
    # For A/AAAA local probes, the complete expected address set.
    # For PTR, the complete expected DNS name set. Never inferred from
    # the response itself.
    expected*: seq[string]

const dnsReplyMaximum = 16384

proc appendDns16(packet: var string; value: int) =
  packet.add(char((value shr 8) and 255))
  packet.add(char(value and 255))

proc dns16(packet: string; offset: int): int =
  (ord(packet[offset]) shl 8) or ord(packet[offset+1])

proc dnsQuery(probe: DnsProbe; identifier: int): string =
  check(identifier in 0..65535,"dns.probe","invalid query identifier")
  check(probe.name=="." or validDnsName(probe.name),"dns.probe","invalid name")
  case probe.kind
  of dpAuthenticated:
    check(probe.name=="." and probe.queryType==48 and probe.expected.len==0,
      "dns.probe","authenticated readiness queries the root DNSKEY")
  of dpForwarded:
    check(probe.name=="." and probe.queryType==48 and probe.expected.len==0,
      "dns.probe","forwarded readiness queries the root DNSKEY")
  of dpLocalAnswer:
    check(probe.name!="." and (probe.queryType == 1 or probe.queryType == 12 or probe.queryType == 28) and
      probe.expected.len in 1..256,"dns.probe","local answer expectation required")
  of dpPrivateNegative:
    check(probe.name!="." and
      (probe.queryType == 1 or probe.queryType == 12 or probe.queryType == 15 or
       probe.queryType == 16 or probe.queryType == 28) and
      probe.expected.len==0,"dns.probe","invalid negative query")
  result.appendDns16(identifier)
  # RD and AD requested; CD must remain clear. Advertise EDNS DO so
  # validation evidence is not inferred from mere resolver reachability.
  result.appendDns16(0x0120)
  result.appendDns16(1)
  result.appendDns16(0)
  result.appendDns16(0)
  result.appendDns16(1)
  if probe.name!=".":
    for label in probe.name.toLowerAscii().split('.'):
      result.add(char(label.len))
      result.add(label)
  result.add('\0')
  result.appendDns16(probe.queryType)
  result.appendDns16(1)
  result.add('\0')
  result.appendDns16(41)
  result.appendDns16(1232)
  result.add("\0\0\x80\0\0\0")

proc readDnsName(packet:string; position:var int; name:var string):bool =
  # Strictly bounded decompression. Forward pointers, pointer loops,
  # invalid labels and overlong expansion are never accepted.
  var cursor=position
  var resume= -1
  name=""
  var remaining = 128
  while remaining > 0:
    dec remaining
    if cursor<12 or cursor>=packet.len:return false
    let size=ord(packet[cursor])
    if size==0:
      position=if resume<0:cursor+1 else:resume
      if name.len==0:name="."
      return true
    if (size and 0xc0)==0xc0:
      if cursor+1>=packet.len:return false
      let target=((size and 63) shl 8) or ord(packet[cursor+1])
      if target<12 or target>=cursor:return false
      if resume<0:resume=cursor+2
      cursor=target
      continue
    if size>63 or cursor+1+size>packet.len:return false
    if name.len>0:name.add('.')
    if name.len+size>253:return false
    for i in cursor+1..cursor+size:
      let c=packet[i]
      if c notin {'a'..'z','A'..'Z','0'..'9','-','_'}:return false
      name.add(c.toLowerAscii())
    cursor+=size+1
  false

proc dnsAddressBytes(ip:IpAddress):string =
  if ip.family==IpAddressFamily.IPv4:
    for b in ip.address_v4:result.add(char(b))
  else:
    for b in ip.address_v6:result.add(char(b))

proc dnsExpected(probe:DnsProbe):HashSet[string] =
  result=initHashSet[string]()
  for value in probe.expected:
    if probe.queryType==12:
      check(validDnsName(value),"dns.probe","invalid expected PTR")
      result.incl(value.toLowerAscii())
    else:
      let ip=numericAddress(value,"dns.probe")
      check((probe.queryType==1 and ip.family==IpAddressFamily.IPv4) or
        (probe.queryType==28 and ip.family==IpAddressFamily.IPv6),
        "dns.probe","expected answer family mismatch")
      result.incl(dnsAddressBytes(ip))

proc verifyDnsReply*(probe:DnsProbe; query,reply:string):bool =
  ## Functional response evidence only; owner identity, DoT egress rules,
  ## actual trust configuration and independent privacy-leak tests remain
  ## separate mandatory activation checks.
  if query.len<12 or reply.len notin 12..dnsReplyMaximum:return false
  let flags=dns16(reply,2)
  if dns16(reply,0)!=dns16(query,0) or (flags and 0x8000)==0 or
      (flags and 0x7a00)!=0 or (flags and 0x0040)!=0 or
      (flags and 0x0010)!=0 or dns16(reply,4)!=1:return false
  let rcode=flags and 15
  let answerCount=dns16(reply,6)
  let authorityCount=dns16(reply,8)
  let additionalCount=dns16(reply,10)
  let total=answerCount+authorityCount+additionalCount
  if total>512:return false
  case probe.kind
  of dpAuthenticated:
    if rcode!=0 or (flags and 0x0020)==0 or answerCount==0:return false
  of dpForwarded:
    # dnsmasq is not the DNSSEC validator; its cached replies need not
    # preserve AD. Upstream authentication is independently mandatory.
    if rcode!=0 or answerCount==0:return false
  of dpLocalAnswer:
    if rcode!=0 or answerCount==0:return false
  of dpPrivateNegative:
    if (rcode != 0 and rcode != 3 and rcode != 5) or answerCount!=0:return false
  var position=12
  var name=""
  if not readDnsName(reply,position,name) or name!=probe.name.toLowerAscii() or
      position+4>reply.len or dns16(reply,position)!=probe.queryType or
      dns16(reply,position+2)!=1:return false
  position+=4
  let expected=dnsExpected(probe)
  var observed=initHashSet[string]()
  var dnskey=false
  var optSeen=false
  for i in 0..<total:
    if not readDnsName(reply,position,name) or position+10>reply.len:return false
    let rrType=dns16(reply,position)
    let rrClass=dns16(reply,position+2)
    let length=dns16(reply,position+8)
    if probe.kind==dpPrivateNegative and rrType!=41:
      # These locally synthesized negatives must not disclose records
      # through authority or additional sections either. EDNS is allowed;
      # no forwarded negative, referral, glue, or local SOA is evidence.
      return false
    if rrType==41:
      # Extended RCODE/version must not disguise a failed answer.
      if i<answerCount+authorityCount or optSeen or name!="." or
          reply[position+4]!='\0' or reply[position+5]!='\0':return false
      optSeen=true
    position+=10
    let limit=position+length
    if limit>reply.len:return false
    if i<answerCount:
      if rrClass!=1 or name!=probe.name.toLowerAscii():return false
      case probe.kind
      of dpAuthenticated,dpForwarded:
        if rrType==48:
          if length<5 or ord(reply[position+2])!=3 or reply[position+3]=='\0':
            return false
          dnskey=true
        elif rrType!=46:return false
      of dpLocalAnswer:
        if rrType!=probe.queryType:return false
        var value=""
        if rrType==12:
          var ptrEnd=position
          if not readDnsName(reply,ptrEnd,value) or ptrEnd!=limit:return false
        else:
          if length!=(if rrType==1:4 else:16):return false
          value=reply[position..<limit]
        if value notin expected:return false
        observed.incl(value)
      of dpPrivateNegative:return false
    position=limit
  if position!=reply.len:return false
  case probe.kind
  of dpAuthenticated,dpForwarded:dnskey
  of dpLocalAnswer:observed==expected
  of dpPrivateNegative:true

{.emit: """
#include <arpa/inet.h>
#include <errno.h>
#include <poll.h>
#include <stdint.h>
#include <string.h>
#include <sys/random.h>
#include <sys/socket.h>
#include <time.h>
#include <unistd.h>

static int64_t mn_dns_now(void) {
    struct timespec t;
    if (clock_gettime(CLOCK_MONOTONIC, &t)) return -1;
    return (int64_t)t.tv_sec*1000 + t.tv_nsec/1000000;
}
static int mn_dns_wait(int fd, short events, int cancel, int64_t deadline) {
    if(fd<0 || fd==cancel)return -1;
    struct pollfd f[2]={{fd,events,0},{cancel,POLLIN,0}};
    for (;;) {
        int64_t now=mn_dns_now();
        if (now<0 || now>=deadline) return -1;
        int64_t left=deadline-now;
        int n=poll(f,cancel>=0?2:1,left>2147483647?2147483647:(int)left);
        if(n<0 && errno==EINTR)continue;
        if(n<=0 || (cancel>=0 && f[1].revents) ||
           (f[0].revents&(POLLERR|POLLNVAL)))return -1;
        return (f[0].revents&events)?0:-1;
    }
}
static int mn_dns_stream(int fd, unsigned char *buf, size_t count,
                         int writing, int cancel, int64_t deadline) {
    size_t done=0;
    while(done<count) {
        if(mn_dns_wait(fd,writing?POLLOUT:POLLIN,cancel,deadline))return -1;
        ssize_t n=writing?send(fd,buf+done,count-done,MSG_NOSIGNAL):
                          recv(fd,buf+done,count-done,0);
        if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
        if(n<=0)return -1;
        done+=(size_t)n;
    }
    return 0;
}
union mn_dns_peer_addr {
    struct sockaddr_in v4;
    struct sockaddr_in6 v6;
    struct sockaddr_storage storage;
};
/* Accept only literal loopback endpoints; no mapped, scoped, wildcard,
 * private routed or public addresses can bypass the owner-local probe. */
static int mn_dns_peer(const char *address,unsigned port,
                       union mn_dns_peer_addr *peer,socklen_t *length) {
    if(!address||!peer||!length||!port||port>65535)return -1;
    struct sockaddr_in v4={.sin_family=AF_INET,.sin_port=htons(port)};
    if(inet_pton(AF_INET,address,&v4.sin_addr)==1) {
        if((ntohl(v4.sin_addr.s_addr)>>24)!=127)return -1;
        peer->v4=v4;*length=sizeof v4;return AF_INET;
    }
    struct sockaddr_in6 v6={.sin6_family=AF_INET6,.sin6_port=htons(port)};
    if(inet_pton(AF_INET6,address,&v6.sin6_addr)!=1||
       !IN6_IS_ADDR_LOOPBACK(&v6.sin6_addr))return -1;
    peer->v6=v6;*length=sizeof v6;return AF_INET6;
}
static int mn_dns_peer_test(void) {
    union mn_dns_peer_addr peer={0};
    socklen_t len=0;
    if(mn_dns_peer("127.0.0.53",53,&peer,&len)!=AF_INET||
       len!=sizeof peer.v4||ntohs(peer.v4.sin_port)!=53||
       mn_dns_peer("::1",53054,&peer,&len)!=AF_INET6||
       len!=sizeof peer.v6||ntohs(peer.v6.sin6_port)!=53054||
       !IN6_IS_ADDR_LOOPBACK(&peer.v6.sin6_addr)||peer.v6.sin6_scope_id||
       peer.v6.sin6_flowinfo)return 0;
    const char *rejected[]={"::","::ffff:127.0.0.1","fe80::1",
                            "fd00::1","0.0.0.0","10.0.0.1","localhost","::1%lo"};
    for(unsigned i=0;i<sizeof rejected/sizeof rejected[0];++i)
        if(mn_dns_peer(rejected[i],53,&peer,&len)!=-1)return 0;
    return mn_dns_peer("::1",0,&peer,&len)==-1&&
           mn_dns_peer("::1",65536,&peer,&len)==-1;
}
/* Numeric private listener only. This worker never consults libc DNS,
 * contacts a configured public upstream directly, retries via plaintext
 * fallback, or switches namespaces. The coordinator owns those boundaries. */
static int mn_dns_exchange(const char *address,const char *service6,unsigned port, int tcp,
                           unsigned char *query, size_t size,
                           unsigned char *reply, size_t capacity,
                           int cancel, int64_t deadline) {
    int64_t now=mn_dns_now();
    if(!address || !query || !reply || !port || port>65535 ||
       size<12 || size>1232 || capacity<12 || capacity>16384 ||
       now<0 || deadline<=now)return -1;
    union mn_dns_peer_addr peer={0};
    socklen_t peer_len=0;
    int family=mn_dns_peer(address,port,&peer,&peer_len);
    int native6=0;
    if(family<0&&service6&&*service6&&!strcmp(address,service6)) {
        struct sockaddr_in6 v6={.sin6_family=AF_INET6,.sin6_port=htons(port)};
        if(inet_pton(AF_INET6,address,&v6.sin6_addr)!=1||
           v6.sin6_addr.s6_addr[0]!=0xfd||v6.sin6_addr.s6_addr[6]!=0xc0||
           v6.sin6_addr.s6_addr[15]!=0x53)return -1;
        for(unsigned i=7;i<15;++i)if(v6.sin6_addr.s6_addr[i])return -1;
        peer.v6=v6;peer_len=sizeof v6;family=AF_INET6;native6=1;
    }
    if(family<0||(tcp!=0&&tcp!=1))return -1;
    if(getrandom(query,2,GRND_NONBLOCK)!=2)return -1;
    int fd=socket(family,(tcp?SOCK_STREAM:SOCK_DGRAM)|SOCK_CLOEXEC|SOCK_NONBLOCK,
                  tcp?IPPROTO_TCP:IPPROTO_UDP);
    if(fd<0)return -1;
    int result=-1;
    int rc;
    do {
        rc=connect(fd,(struct sockaddr *)&peer,peer_len);
    } while(rc && errno==EINTR);
    if(rc) {
        if(errno!=EINPROGRESS || mn_dns_wait(fd,POLLOUT,cancel,deadline))goto out;
    }
    int error=0;
    socklen_t error_len=sizeof error;
    if(getsockopt(fd,SOL_SOCKET,SO_ERROR,&error,&error_len) ||
       error_len!=sizeof error || error)goto out;
    if(native6) {
        struct sockaddr_in6 source={0};socklen_t source_len=sizeof source;
        if(getsockname(fd,(struct sockaddr *)&source,&source_len)||
           source_len!=sizeof source||source.sin6_family!=AF_INET6||
           memcmp(&source.sin6_addr,&peer.v6.sin6_addr,16)||!source.sin6_port)goto out;
    }
    if(tcp) {
        unsigned char wire[2 + 1232];
        wire[0]=(unsigned char)(size>>8);
        wire[1]=(unsigned char)size;
        memcpy(wire+2,query,size);
        unsigned char frame[2];
        if(mn_dns_stream(fd,wire,size+2,1,cancel,deadline) ||
           mn_dns_stream(fd,frame,2,0,cancel,deadline))goto out;
        size_t length=((size_t)frame[0]<<8)|frame[1];
        if(length<12 || length>capacity ||
           mn_dns_stream(fd,reply,length,0,cancel,deadline))goto out;
        result=(int)length;
    } else {
        for(;;) {
            if(mn_dns_wait(fd,POLLOUT,cancel,deadline))goto out;
            ssize_t n=send(fd,query,size,MSG_NOSIGNAL);
            if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
            if(n!=(ssize_t)size)goto out;
            break;
        }
        for(;;) {
            if(mn_dns_wait(fd,POLLIN,cancel,deadline))goto out;
            ssize_t n=recv(fd,reply,capacity,MSG_TRUNC);
            if(n<0 && (errno==EINTR || errno==EAGAIN || errno==EWOULDBLOCK))continue;
            if(n<12 || (size_t)n>capacity)goto out;
            result=(int)n;
            break;
        }
    }
out:close(fd);return result;
}
""".}
proc dnsPeerTestRaw():cint {.importc:"mn_dns_peer_test",nodecl.}
proc exchangeDnsRaw(address,service6:cstring; port:cuint; tcp:cint;
                    query:pointer; size:csize_t; reply:pointer; capacity:csize_t;
                    cancel:cint; deadline:int64):cint
  {.importc:"mn_dns_exchange",nodecl.}

proc probeDnsListener*(endpoint:DnsEndpoint; probe:DnsProbe; protocol:WireProtocol;
                       cancel:cint; deadline:int64; service6=""):bool =
  ## Caller executes in the verified owner namespace while workload
  ## admission remains closed. The cancellation handle and monotonic
  ## deadline are owned by the transaction, not by an application.
  check(protocol in {fpTcp,fpUdp},"dns.probe","unsupported transport")
  check(endpoint.port in 1..65535,"dns.probe","invalid port")
  var query=dnsQuery(probe,0)
  discard dnsExpected(probe)
  var response=newString(dnsReplyMaximum)
  let count=exchangeDnsRaw(endpoint.address.cstring,service6.cstring,cuint(endpoint.port),
    (if protocol == fpTcp: 1.cint else: 0.cint),addr query[0],csize_t(query.len),
    addr response[0],csize_t(response.len),cancel,deadline)
  if count<12 or count>cint(response.len):return false
  response.setLen(int(count))
  verifyDnsReply(probe,query,response)

proc dnsReadinessProbes*(dns:DnsCatalog; role:DnsOwnerRole):seq[DnsProbe] =
  ## Derive expected answers only from the pinned generation. A privacy
  ## cache must conceal every configured forward name and reverse name.
  ## Positive PTR aliases are vendor-dependent; privacy PTR suppression
  ## is mandatory regardless of that choice.
  check(role!=dorHost,"dns.probe","systemd-resolved requires its own readiness contract")
  result.add(DnsProbe(kind:(if role==dorUpstream:dpAuthenticated else:dpForwarded),
    name:".",queryType:48))
  if role==dorUpstream:return
  var addresses=initTable[string,seq[string]]()
  var names=initHashSet[string]()
  var reverses=initHashSet[string]()
  for domain in dns.localDomains:
    names.incl(domain.name)
    for record in domain.records:
      names.incl(record.name)
      let ip=parseIpAddress(record.address)
      let typ=if ip.family==IpAddressFamily.IPv4:1 else:28
      addresses.mgetOrPut(record.name & ":" & $typ,@[]).add(record.address)
      reverses.incl(reverseName(record.address))
  var ordered:seq[string]
  for name in names:ordered.add(name)
  ordered.sort()
  for name in ordered:
    for typ in [1,28]:
      let expected=addresses.getOrDefault(name & ":" & $typ)
      if role==dorFrontendLocal and expected.len>0:
        result.add(DnsProbe(kind:dpLocalAnswer,name:name,queryType:typ,expected:expected))
      else:
        result.add(DnsProbe(kind:dpPrivateNegative,name:name,queryType:typ))
  if role==dorFrontendPrivacy:
    # domain-needed alone suppresses only address queries. Qualify
    # non-address classes and representative closed reverse spaces
    # with fixed harmless names, not machine-specific addresses.
    var extra=initHashSet[tuple[name:string,typ:int]]()
    for domain in dns.localDomains:
      extra.incl((domain.name,16))
    for name in ["mn-privacy-check","mn-privacy-check.invalid","mn-privacy-check.local",
                 "mn-privacy-check.alt","mn-privacy-check.test"]:
      extra.incl((name,16))
    extra.incl(("mn-privacy-check.onion",15))
    for name in ["1.0.64.100.in-addr.arpa","1.0.127.100.in-addr.arpa",
                 reverseName("fd00::53"),reverseName("fe80::53")]:
      # Configured record PTRs are already included in the ordered
      # reverse set below; do not repeat those exact checks.
      if name notin reverses:extra.incl((name,12))
    var checks:seq[tuple[name:string,typ:int]]
    for item in extra:checks.add(item)
    checks.sort(proc(a,b:tuple[name:string,typ:int]):int =
      (if a.name==b.name:cmp(a.typ,b.typ) else:cmp(a.name,b.name)))
    for item in checks:
      result.add(DnsProbe(kind:dpPrivateNegative,name:item.name,queryType:item.typ))
    ordered.setLen(0)
    for name in reverses:ordered.add(name)
    ordered.sort()
    for name in ordered:
      result.add(DnsProbe(kind:dpPrivateNegative,name:name,queryType:12))

proc probeDnsService*(dns:DnsCatalog; role:DnsOwnerRole; cancel:cint; deadline:int64):bool =
  ## Call only after both listener identities and the independent packet
  ## gate are proven. One shared monotonic deadline bounds the entire set;
  ## no system resolver, plaintext upstream, or retry-by-fallback.
  let probes=dnsReadinessProbes(dns,role)
  for endpoint in dnsListenerEndpoints(dns,role):
    for probe in probes:
      for protocol in {fpTcp, fpUdp}:
        if not probeDnsListener(endpoint,probe,protocol,cancel,deadline,dns.serviceAddress6):return false
  true

proc dnsProbeSelfTest*():bool =
  # Pure packets and endpoint parsing: no network or host state needed.
  if dnsPeerTestRaw()!=1:return false
  let local=DnsProbe(kind:dpLocalAnswer,name:"printer.home.arpa",
    queryType:1,expected: @["192.168.10.25"])
  let q=dnsQuery(local,0x1234)
  var questionEnd=12
  var name=""
  if not readDnsName(q,questionEnd,name):return false
  questionEnd+=4
  let answer="\x12\x34\x81\x80\0\x01\0\x01\0\0\0\0" &
    q[12..<questionEnd] & "\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\xa8\x0a\x19"
  if not verifyDnsReply(local,q,answer):return false
  if verifyDnsReply(local,q,answer[0..^2]):return false
  if verifyDnsReply(local,q,"\x12\x35" & answer[2..^1]):return false
  if verifyDnsReply(local,q,answer[0..^2] & "\x1a"):return false
  let privacy=DnsProbe(kind:dpPrivateNegative,name:local.name,queryType:1)
  if verifyDnsReply(privacy,q,answer):return false
  let negative="\x12\x34\x81\x83\0\x01\0\0\0\0\0\0" & q[12..<questionEnd]
  if not verifyDnsReply(privacy,q,negative):return false
  let leaked=negative[0..<10] & "\0\x01" & negative[12..^1] &
    "\xc0\x0c\0\x01\0\x01\0\0\0\x3c\0\x04\xc0\xa8\x0a\x19"
  if verifyDnsReply(privacy,q,leaked):return false
  let txt=DnsProbe(kind:dpPrivateNegative,name:"mn-privacy-check",queryType:16)
  let tq=dnsQuery(txt,0x1234)
  var te=12
  if not readDnsName(tq,te,name):return false
  te+=4
  let tn="\x12\x34\x81\x83\0\x01\0\0\0\0\0\0" & tq[12..<te]
  if not verifyDnsReply(txt,tq,tn):return false
  let ta="\x12\x34\x81\x80\0\x01\0\x01\0\0\0\0" & tq[12..<te] &
    "\xc0\x0c\0\x10\0\x01\0\0\0\0\0\x02\x01x"
  if verifyDnsReply(txt,tq,ta):return false
  let loop="\x12\x34\x81\x83\0\x01\0\0\0\0\0\0\xc0\x0c\0\x01\0\x01"
  if verifyDnsReply(privacy,q,loop):return false
  let signed=DnsProbe(kind:dpAuthenticated,name:".",queryType:48)
  let sq=dnsQuery(signed,0x1234)
  let rootAnswer="\x12\x34\x81\xa0\0\x01\0\x01\0\0\0\0" &
    sq[12..<17] & "\0\0\x30\0\x01\0\0\0\x3c\0\x05\x01\x01\x03\x08\x01"
  if not verifyDnsReply(signed,sq,rootAnswer):return false
  let withoutAd=rootAnswer[0..2] & "\x80" & rootAnswer[4..^1]
  if verifyDnsReply(signed,sq,withoutAd):return false
  let forwarded=DnsProbe(kind:dpForwarded,name:".",queryType:48)
  if not verifyDnsReply(forwarded,dnsQuery(forwarded,0x1234),withoutAd):return false
  true

proc dnsCatalogSelfTest*(): bool =
  if selectHostStubAddress(frRequired,frDisabled,true,false)!=hostStubAddress or
      selectHostStubAddress(frDisabled,frRequired,true,true)!=hostStubAddress6 or
      selectHostStubAddress(frOptional,frRequired,false,true)!=hostStubAddress6 or
      selectHostStubAddress(frOptional,frOptional,true,true)!=hostStubAddress:return false
  var noStub=false
  try:discard selectHostStubAddress(frDisabled,frRequired,true,false)
  except ValueError:noStub=true
  if not noStub:return false
  if not dnsProbeSelfTest():return false
  let cfg = parseJson("""{"schema":2,"resolver":"stubby","transport":"dot",
    "application":{"address":"10.0.2.3"},"upstream":{"listen":{"address":"127.0.0.1","port":53054},
    "tls":{"authentication":"required","ca_file":"/fixture/ca.pem","minimum_version":"1.2",
      "maximum_version":"1.3","padding_bytes":128},"dnssec":true,"idle_timeout_ms":9000,
    "round_robin":false,"servers":[{"address":"192.0.2.1","port":853,"tls_auth_name":"dns.example"},
      {"address":"2001:db8::1","port":853,"tls_auth_name":"dns.example"}]},
    "cache":{"driver":"dnsmasq","listen":{"address":"127.0.0.1","port":53053},
    "privacy_port":1054,"entries":10000,"minimum_ttl_seconds":60},
    "local_domains":{"home.arpa":{"action":"local_only","records":[{"name":"printer.home.arpa",
    "address":"192.168.10.25"}]}},"host":{"driver":"systemd-resolved"}}""")
  let bounds = ParserBounds(maxDepth:20,maxStringBytes:4096)
  let d = parseDnsCatalog(cfg,bounds,["/fixture/ca.pem"])
  let native6=cfg.copy
  native6["upstream"]["listen"]["address"] = %"::1"
  native6["cache"]["listen"]["address"] = %"::1"
  let d6=parseDnsCatalog(native6,bounds,["/fixture/ca.pem"])
  if d6.upstream.address!="::1" or d6.cache.address!="::1" or
      "listen-address=::1\n" notin renderDnsmasq(d6,ldAllow) or
      "server=::1#53054\n" notin renderDnsmasq(d6,ldDeny) or
      "  - ::1@53054\n" notin renderStubby(d6,"/fixture/stubby","/fixture/root.key") or
      "DNS=[::1]:53053\n" notin renderResolved(d6):return false
  for address in ["::","::ffff:127.0.0.1","fe80::1","2001:db8::1"]:
    let bad=native6.copy
    bad["cache"]["listen"]["address"] = %address
    try:
      discard parseDnsCatalog(bad,bounds,["/fixture/ca.pem"])
      return false
    except ValueError:discard
  let upProbes=dnsReadinessProbes(d,dorUpstream)
  let localProbes=dnsReadinessProbes(d,dorFrontendLocal)
  let privacyProbes=dnsReadinessProbes(d,dorFrontendPrivacy)
  if upProbes.len!=1 or upProbes[0].kind!=dpAuthenticated or
      localProbes.len!=5 or privacyProbes.len!=17 or
      localProbes[0].kind!=dpForwarded or
      privacyProbes[^1].name!="25.10.168.192.in-addr.arpa" or
      privacyProbes[^1].queryType!=12:return false
  for item in [("home.arpa",16),("mn-privacy-check",16),("mn-privacy-check.invalid",16),
      ("mn-privacy-check.local",16),("mn-privacy-check.alt",16),("mn-privacy-check.test",16),
      ("mn-privacy-check.onion",15),("1.0.64.100.in-addr.arpa",12),
      ("1.0.127.100.in-addr.arpa",12),(reverseName("fd00::53"),12),
      (reverseName("fe80::53"),12)]:
    var seen=false
    for probe in privacyProbes:
      if probe.name==item[0] and probe.queryType==item[1]:
        if seen or probe.kind!=dpPrivateNegative:return false
        seen=true
    if not seen:return false
    for probe in localProbes:
      if probe.name==item[0] and probe.queryType==item[1]:return false
  if dnsListenerEndpoint(d,dorFrontendPrivacy).port!=1054:return false
  let targets=dnsOwnerEndpoints(d,dorUpstream)
  if targets.len!=2 or targets[0].protocol!=fpTcp or targets[0].ownerAuthorized:return false
  for role in {dorFrontendLocal, dorFrontendPrivacy, dorHost}:
    let listeners=dnsOwnerEndpoints(d,role)
    let target=if role==dorHost:d.cache else:d.upstream
    if listeners.len!=2 or listeners[0].port!=target.port or
        listeners[0].address!=parseIpAddress(target.address) or
        listeners[1].port!=target.port or listeners[1].protocol!=fpUdp or
        listeners[1].ownerAuthorized:return false
  let normal = renderDnsmasq(d,ldAllow)
  let privacy = renderDnsmasq(d,ldDeny)
  for suffix in ["localhost","local","onion","invalid","test","alt",reverseName("::1"),reverseName("::")]:
    let rule="local=/" & suffix & "/\n"
    if rule notin normal or rule notin privacy:return false
  if "local=//\n" notin normal or "local=//\n" notin privacy:return false
  let hostRoutes=renderResolved(d)
  # A locally served special-use cache zone must not unconditionally
  # steal an administrator's more specific local VPN routing domain.
  if " ~test" in hostRoutes or " ~alt" in hostRoutes:return false
  for suffix in ["2.0.192.in-addr.arpa","100.51.198.in-addr.arpa","113.0.203.in-addr.arpa",
      "255.255.255.255.in-addr.arpa","8.b.d.0.1.0.0.2.ip6.arpa"]:
    let rule="local=/" & suffix & "/\n"
    if rule notin normal or rule notin privacy or (" ~" & suffix) notin hostRoutes:return false
  # The public cache cannot leak the shared-address reverse space,
  # but does not publish a blanket host route that steals VPN split DNS.
  for octet in 64..127:
    let suffix= $octet & ".100.in-addr.arpa"
    if ("local=/" & suffix & "/\n") notin normal or
        ("local=/" & suffix & "/\n") notin privacy or (" ~" & suffix) in hostRoutes:return false
  for octet in [63,128]:
    let suffix= $octet & ".100.in-addr.arpa"
    if ("local=/" & suffix & "/\n") in normal or
        ("local=/" & suffix & "/\n") in privacy:return false
  # The resolver's ordinary public reverse path remains available.
  if "local=/8.8.8.in-addr.arpa/" in normal or "local=/8.8.8.in-addr.arpa/" in privacy or
      " ~8.8.8.in-addr.arpa" in hostRoutes:return false
  if "port=53053\n" notin normal or "port=1054\n" notin privacy or
      "host-record=printer.home.arpa,192.168.10.25\n" notin normal or
      "host-record=" in privacy or "local=/home.arpa/\n" notin privacy or
      "local=/25.10.168.192.in-addr.arpa/\n" notin privacy or
      "server=127.0.0.1#53054\n" notin privacy or
      "bogus-priv\n" notin normal or "domain-needed\n" notin privacy or
      "local=/10.in-addr.arpa/\n" notin privacy or
      "local=/31.172.in-addr.arpa/\n" notin normal:return false
  let stub = renderStubby(d,"/fixture/stubby","/fixture/root.key")
  var projection=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:targets[1].address,bits:128),protocol:fpTcp,
      endpoint:epConfiguredDnsUpstream,ports: @[PortInterval(first:853,last:853)])])
  let v6Only=qualifiedDnsCatalog(d,projection)
  let v6Selection=dnsUpstreamSelection(v6Only)
  if v6Selection["ipv4"].getInt!=0 or v6Selection["ipv6"].getInt!=1 or
      v6Selection["endpoints"].len!=1 or v6Selection["per_server_tls_verified"].getBool or
      v6Selection["endpoints"][0]["address"].getStr!="2001:db8::1":return false
  let v6Stub=renderStubby(v6Only,"/fixture/stubby","/fixture/root.key")
  if v6Only.servers != @[d.servers[1]] or "192.0.2.1" in v6Stub or
      "2001:db8::1" notin v6Stub or "tls_auth_name: \"dns.example\"" notin v6Stub:return false
  projection.cells.add(TupleCell(remote:Cidr(address:targets[0].address,bits:32),protocol:fpTcp,
    endpoint:epConfiguredDnsUpstream,ports: @[PortInterval(first:853,last:853)]))
  let mixed=qualifiedDnsCatalog(d,projection)
  if mixed.servers!=d.servers:return false
  let onlyNative6=cfg.copy
  onlyNative6["upstream"]["address_family"] = %"ipv6"
  let explicit6=parseDnsCatalog(onlyNative6,bounds,["/fixture/ca.pem"])
  if explicit6.upstreamFamily!=dufIpv6 or dnsUpstreamFamilyAllowed(explicit6,IpAddressFamily.IPv4) or
      not dnsUpstreamFamilyAllowed(explicit6,IpAddressFamily.IPv6) or
      dnsOwnerEndpoints(explicit6,dorUpstream).len!=2:return false
  try:
    discard qualifiedDnsCatalog(explicit6,projection)
    return false # a caller must not authorize the other configured family
  except ValueError:discard
  let nativeProjection=OutboundProjection(compiled:true,cells: @[projection.cells[0]])
  if qualifiedDnsCatalog(explicit6,nativeProjection).servers != @[d.servers[1]]:return false
  onlyNative6["upstream"]["address_family"] = %"ipv4"
  let explicit4=parseDnsCatalog(onlyNative6,bounds,["/fixture/ca.pem"])
  if explicit4.upstreamFamily!=dufIpv4 or not dnsUpstreamFamilyAllowed(explicit4,IpAddressFamily.IPv4) or
      dnsUpstreamFamilyAllowed(explicit4,IpAddressFamily.IPv6):return false
  onlyNative6["upstream"]["address_family"] = %"both"
  try:
    discard parseDnsCatalog(onlyNative6,bounds,["/fixture/ca.pem"])
    return false
  except ValueError:discard
  let mixedSelection=dnsUpstreamSelection(mixed)
  if mixedSelection["ipv4"].getInt!=1 or mixedSelection["ipv6"].getInt!=1 or
      mixedSelection["endpoints"].len!=2:return false
  projection.cells.delete(0)
  let v4Only=qualifiedDnsCatalog(d,projection)
  if v4Only.servers != @[d.servers[0]]:return false
  let v4Selection=dnsUpstreamSelection(v4Only)
  if v4Selection["ipv4"].getInt!=1 or v4Selection["ipv6"].getInt!=0 or
      v4Selection["endpoints"][0]["address"].getStr!="192.0.2.1":return false
  projection.cells[0].endpoint=epNone
  try:
    discard qualifiedDnsCatalog(d,projection)
    return false
  except ValueError:discard
  projection.cells.setLen(0)
  try:
    discard qualifiedDnsCatalog(d,projection)
    return false
  except ValueError:discard
  if "GETDNS_AUTHENTICATION_REQUIRED" notin stub or "GETDNS_EXTENSION_TRUE" notin stub or
      "GETDNS_TRANSPORT_UDP" in stub or "tls_auth_name: \"dns.example\"" notin stub or
      "FallbackDNS=\n" notin renderResolved(d) or
      "DNS=127.0.0.1:53053\n" notin renderResolved(d) or
      "DNS=127.0.0.1:53054\n" in renderResolved(d) or
      "~home.arpa" notin renderResolved(d): return false
  for field in ["resolver","transport","applications"]:
    let bad = cfg.copy
    bad[field] = %"legacy"
    var rejected = false
    try: discard parseDnsCatalog(bad,bounds,["/fixture/ca.pem"])
    except ValueError: rejected = true
    if not rejected: return false
  let collision = cfg.copy
  collision["cache"]["privacy_port"] = %53054
  var rejected = false
  try: discard parseDnsCatalog(collision,bounds,["/fixture/ca.pem"])
  except ValueError: rejected = true
  rejected
