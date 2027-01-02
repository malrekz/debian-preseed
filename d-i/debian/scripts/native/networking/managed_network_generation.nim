## Schema-2 candidate generation: eight authenticated sources, one semantic
## digest and one compilation of each typed category. No kernel changes.
## Owner admission and native enforcement must use the pinned revision,
## not a path or a generation string supplied by the workload.
import std/[algorithm, json, net, sets, tables, strutils]
import managed_network_catalog
import native_serialization, sha256_identity, native_app_preferences
import managed_network_transport, managed_network_firewall, managed_network_proxy
import managed_network_veth_tuning, managed_network_dns

{.emit: """
#include <errno.h>
#include <stdint.h>
#include <sys/inotify.h>
#include <unistd.h>
static int mn_config_watch_open(const char *path) {
    int fd = inotify_init1(IN_NONBLOCK | IN_CLOEXEC);
    if (fd < 0) return -1;
    uint32_t mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM |
                    IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF |
                    IN_ATTRIB | IN_Q_OVERFLOW;
    if (inotify_add_watch(fd, path, mask) < 0) {
        close(fd);
        return -1;
    }
    return fd;
}
static int mn_config_watch_add(int fd, const char *path) {
    if (fd < 0) return -1;
    uint32_t mask = IN_CLOSE_WRITE | IN_MOVED_TO | IN_MOVED_FROM |
                    IN_CREATE | IN_DELETE | IN_DELETE_SELF | IN_MOVE_SELF |
                    IN_ATTRIB | IN_Q_OVERFLOW;
    return inotify_add_watch(fd, path, mask) < 0 ? -1 : 0;
}
static int mn_config_watch_poll(int fd) {
    if (fd < 0) return -1;
    char buf[1024];
    int dirty = 0;
    for (;;) {
        ssize_t n = read(fd, buf, sizeof buf);
        if (n > 0) {
            dirty = 1;
            continue;
        }
        if (n == 0) return 1;
        if (errno == EAGAIN || errno == EWOULDBLOCK) return dirty;
        if (errno == EINTR) continue;
        return -1;
    }
}
static void mn_config_watch_close(int fd) {
    if (fd >= 0) close(fd);
}
""".}
proc configWatchOpenRaw(path: cstring): cint {.importc: "mn_config_watch_open", nodecl.}
proc configWatchAddRaw(fd: cint; path: cstring): cint {.importc: "mn_config_watch_add", nodecl.}
proc configWatchPollRaw(fd: cint): cint {.importc: "mn_config_watch_poll", nodecl.}
proc configWatchCloseRaw(fd: cint) {.importc: "mn_config_watch_close", nodecl.}

type
  ResourceOwner* = tuple[uid:uint32, identity:string]
  CandidateMember* = enum cmDefaults, cmProfiles, cmBackends, cmProxies,
    cmFirewall, cmDns, cmVeth, cmLimits
  CandidateSources* = array[CandidateMember,string]
  CandidateGeneration* = object
    digest*: string
    configurationDigest*: string
    configurationBytes*: int
    appDefaultsSource*: string
    desktopSelectors*: Table[string,ProfileSelectors]
    serviceSelectors*: Table[string,ProfileSelectors]
    desktopPolicyRevisions*: Table[string,string]
    servicePolicyRevisions*: Table[string,string]
    webappSelector*: ProfileSelectors
    webappPolicyRevision*: string
    webappAllowedProfiles*: seq[string]
    webappEnabled*: bool
    transport*: TransportCatalog
    firewall*: FirewallCatalog
    proxy*: ProxyCatalog
    dns*: DnsCatalog
    veth*: VethCatalog

proc cloneCandidateGeneration*(src: CandidateGeneration): CandidateGeneration =
  CandidateGeneration(
    digest: src.digest,
    configurationDigest: src.configurationDigest,
    configurationBytes: src.configurationBytes,
    appDefaultsSource: src.appDefaultsSource,
    desktopSelectors: src.desktopSelectors,
    serviceSelectors: src.serviceSelectors,
    desktopPolicyRevisions: src.desktopPolicyRevisions,
    servicePolicyRevisions: src.servicePolicyRevisions,
    webappSelector: src.webappSelector,
    webappPolicyRevision: src.webappPolicyRevision,
    webappAllowedProfiles: src.webappAllowedProfiles,
    webappEnabled: src.webappEnabled,
    transport: src.transport,
    firewall: src.firewall,
    proxy: cloneProxyCatalog(src.proxy),
    dns: src.dns,
    veth: cloneVethCatalog(src.veth))

type
  CandidateRevision* = object
    handle,overlayHandle,appRootHandle: pointer
    root,digest,overlayRoot,appRoot: string
    watchFd*: cint
  WorkloadDnsGrant* = object
    address*:string
    port*:int
    protocols*:set[WireProtocol]
  PrivateInstanceKey* = object
    uid*: uint32
    identity*, generation*, profile*, firewall*: string
    ipv4Ready*, ipv6Ready*: bool
    dnsAddress*: string
    dnsProtocols*: set[WireProtocol]
    secondaryDnsAddress*: string
    secondaryDnsProtocols*: set[WireProtocol]
    effectiveMtu*: int
    cpuWeight*, cpuPeriodUs*: int
    cpuQuotaUs*, cpuBurstUs*: int64
  EffectiveCandidate* = object
    generation*: string
    policyRevision*: string
    transport*: TransportSelection
    firewall*: CompiledFirewall
    dnsPort*: int
    dnsAddress*:string
    dnsProtocols*: set[WireProtocol]
    secondaryDns*:WorkloadDnsGrant
    proxyPort*: int
    linkEndpoints*: int
    attachmentLinkEndpoints*: int
    minimumResources*: ResourceBudget
    attachmentMinimumResources*: ResourceBudget

const candidateLeaves*: array[CandidateMember,string] = [
  "defaults.lua","profiles.lua","backends.lua","proxies.lua",
  "firewall.lua","dns.lua","veth.lua","limits.lua"]
const immutableFileBytes = 65536
const compilerIdentity = "managed-network/schema2/semantic-compiler/1"

proc evaluateV2Raw(source: cstring; size: csize_t; output: pointer;
                   capacity: csize_t): cint
  {.importc: "managed_network_evaluate_v2_json", cdecl.}
proc openV2Raw(path: cstring): pointer {.importc: "managed_network_snapshot_open_v2", cdecl.}
proc readV2Raw(snapshot: pointer; leaf: cstring; output: pointer; capacity: csize_t): cint
  {.importc: "managed_network_snapshot_read", cdecl.}
proc finishV2Raw(snapshot: pointer; path: cstring): cint
  {.importc: "managed_network_snapshot_finish_v2", cdecl.}
proc closeV2Raw(snapshot: pointer) {.importc: "managed_network_snapshot_close", cdecl.}
proc openOverlaysRaw(path:cstring):pointer {.importc:"managed_network_overlay_snapshot_open",cdecl.}
proc finishOverlaysRaw(snapshot:pointer; path:cstring):cint
  {.importc:"managed_network_overlay_snapshot_finish",cdecl.}

proc projectLiteral(source, where: string): string =
  check(source.len in 1..immutableFileBytes and '\0' notin source,
    where,"invalid literal size")
  result = newString(immutableFileBytes+1)
  let n = evaluateV2Raw(source.cstring,csize_t(source.len),addr result[0],csize_t(result.len))
  check(n in 1..immutableFileBytes,where,"literal evaluation rejected")
  result.setLen(int(n))

proc compileCandidate*(sources: CandidateSources; trustPaths: openArray[string]): CandidateGeneration =
  ## Pure entrypoint for authenticated snapshots and isolated source tests.
  ## The C bridge emits deterministic ordered objects; arrays preserve their
  ## authored ordering. Include compiler identity and length-delimited members.
  var nodes: array[CandidateMember,JsonNode]
  var canonical = compilerIdentity & "\n"
  var total = 0
  for member in CandidateMember:
    let leaf = candidateLeaves[member]
    let projection = projectLiteral(sources[member],leaf)
    total += sources[member].len
    canonical.add(leaf & ":" & $projection.len & "\n")
    canonical.add(projection)
    nodes[member] = parseManagedJson(projection,immutableFileBytes)
  result.transport = parseTransportCatalog(nodes[cmDefaults],nodes[cmProfiles],nodes[cmBackends],
    nodes[cmVeth],nodes[cmLimits],nodes[cmFirewall])
  let bounds = result.transport.bounds
  check(total <= bounds.maxSnapshotBytes,"defaults.configuration.max_snapshot_bytes","snapshot exceeds authored bound")
  for member in CandidateMember:
    check(sources[member].len <= bounds.maxFileBytes,candidateLeaves[member],"source exceeds authored bound")
  result.firewall = compileFirewall(nodes[cmFirewall],bounds)
  result.proxy = parseProxyCatalog(nodes[cmProxies],bounds)
  for policy in result.proxy.qualificationTargetsByPolicy.keys:
    check(result.firewall.policies.hasKey(policy),"proxies.qualification_targets_by_policy." & policy,
      "unknown firewall policy")
  result.dns = parseDnsCatalog(nodes[cmDns],bounds,trustPaths)
  result.veth = parseVethCatalog(nodes[cmVeth],bounds)
  check(not containsIpv4(result.veth.hostPool,result.dns.applicationAddress) and
    not containsIpv4(result.veth.transitPool,result.dns.applicationAddress),
    "dns.application.address","managed DNS endpoint overlaps lease/transit pool")
  for si in 0 ..< result.dns.servers.len:
    let ip = result.dns.servers[si].endpoint.address
    if ':' notin ip:
      check(not containsIpv4(result.veth.hostPool,ip) and not containsIpv4(result.veth.transitPool,ip),
        "dns.upstream.servers","upstream overlaps lease/transit pool")
  result.digest = sha256Hex(canonical)
  result.configurationDigest = result.digest
  result.configurationBytes = total
  check(result.digest.len == 64,"candidate","semantic digest unavailable")

proc closeCandidate*(revision: var CandidateRevision) =
  if revision.watchFd >= 3:
    configWatchCloseRaw(revision.watchFd)
    revision.watchFd = -1
  if revision.appRootHandle != nil:
    closeV2Raw(revision.appRootHandle)
    revision.appRootHandle = nil
  if revision.overlayHandle != nil:
    closeV2Raw(revision.overlayHandle)
    revision.overlayHandle = nil
  if revision.handle != nil:
    closeV2Raw(revision.handle)
    revision.handle = nil
  revision.root = ""
  revision.overlayRoot = ""
  revision.appRoot = ""
  revision.digest = ""

proc candidateWatchFd*(revision: CandidateRevision): cint =
  if revision.watchFd >= 3: revision.watchFd else: -1.cint

proc candidateCurrent*(revision: CandidateRevision; strict = false): bool =
  if revision.handle == nil: return false
  if not strict and revision.watchFd >= 3:
    if configWatchPollRaw(revision.watchFd) == 0:
      return true
  finishV2Raw(revision.handle,revision.root.cstring) == 0 and
    (revision.appRootHandle==nil or
      finishOverlaysRaw(revision.appRootHandle,revision.appRoot.cstring)==0) and
    (revision.overlayHandle==nil or
      finishOverlaysRaw(revision.overlayHandle,revision.overlayRoot.cstring)==0)

proc candidateCurrent*(revision:CandidateRevision; generation:string; strict = false):bool =
  generation==revision.digest and candidateCurrent(revision, strict)

proc loadPinnedCandidate*(revision: var CandidateRevision;
                          root = policyRoot): CandidateGeneration =
  ## Explicit schema-2 entrypoint: never retry with schema 1 after rejection.
  check(revision.handle == nil and revision.overlayHandle==nil and revision.appRootHandle==nil,
    "candidate","snapshot already owned")
  # Subscribe before taking the immutable snapshot so any concurrent edit
  # queues an inotify event before finishV2Raw completes.
  var watchFd = configWatchOpenRaw(root.cstring)
  defer:
    if watchFd >= 3: configWatchCloseRaw(watchFd)
  var handle = openV2Raw(root.cstring)
  check(handle != nil,"candidate","unsafe policy directory")
  defer:
    if handle != nil: closeV2Raw(handle)
  var sources: CandidateSources
  for member in CandidateMember:
    let leaf = candidateLeaves[member]
    var source = newString(immutableFileBytes+1)
    let n = readV2Raw(handle,leaf.cstring,addr source[0],csize_t(source.len))
    check(n in 1..immutableFileBytes,leaf,"unsafe or missing policy member")
    source.setLen(int(n))
    sources[member] = move(source)
  result = compileCandidate(sources,dnsTrustPaths)
  check(finishV2Raw(handle,root.cstring) == 0,"candidate",
    "policy changed or contains unexpected members")
  revision.handle = handle
  revision.root = root
  revision.digest = result.digest
  revision.watchFd = if watchFd >= 3: watchFd else: -1.cint
  watchFd = -1
  handle = nil

proc projectAppSelector(candidate: CandidateGeneration; defaultsSource, overlaySource,
                        identity: string; scope: PreferenceScope): tuple[selector: ProfileSelectors, revision: string, allowed: seq[string]] =
  let bounds = candidate.transport.bounds
  check(overlaySource.len in 1..bounds.maxFileBytes, identity, "overlay exceeds authored bound")
  let proj = try:
    projectNetworkSelectorFromSource(defaultsSource, overlaySource, identity, scope, true)
  except CatchableError as exc:
    raise newException(ValueError, identity & ": " & exc.msg, exc)
  result.selector = ProfileSelectors(
    network: proj.profile,
    disabled: proj.disabled,
    forbidProxy: proj.forbidProxy,
  )
  result.revision = proj.policyRevision
  result.allowed = proj.allowedProfiles

proc resolveSelection(candidate:CandidateGeneration; selected:ProfileSelectors):EffectiveCandidate

proc selectorCacheKey(selected: ProfileSelectors): string =
  selected.network & ":" & (if selected.disabled: "0" else: "1") & ":" &
    (if selected.forbidProxy: "forbid" else: "allow")

proc validatePinnedTopologyIdentity(candidate:CandidateGeneration; selected:ProfileSelectors;
                                    identity:string) =
  ## Ownership is bound to the authenticated canonical identity, not merely
  ## to a reusable profile name. Check this even on the deployment cache hit.
  check(candidate.transport.profiles.hasKey(selected.network),identity,"unregistered profile")
  if selected.disabled:
    check(identity != "chatgpt", identity, "ChatGPT requires an online transport profile")
    check(candidate.transport.profiles.hasKey("isolated"), identity, "missing isolated profile")
    let iso = candidate.transport.profiles["isolated"]
    check(candidate.transport.topologies.hasKey(iso.namespace) and
      candidate.transport.topologies[iso.namespace].kind == tkIsolated,
      identity, "isolated profile must use an isolated topology")
    return
  let profile=candidate.transport.profiles[selected.network]
  check(candidate.transport.topologies.hasKey(profile.namespace),identity,"unregistered topology")
  let topology=candidate.transport.topologies[profile.namespace]
  if topology.owner==okTor:
    check(identity=="tor-browser",identity,"Tor topology requires its dedicated owner")
  elif identity=="tor-browser":
    check(topology.kind==tkIsolated,identity,"Tor Browser cannot select a generic online topology")

proc validateDeploymentSelection(candidate:CandidateGeneration; selected:ProfileSelectors;
                                 identity:string; validated:var HashSet[string]) =
  validatePinnedTopologyIdentity(candidate,selected,identity)
  let cacheKey = selectorCacheKey(selected)
  if cacheKey in validated:return
  # Apply the same static cross-category checks as admission before the
  # broker or validator accepts this deployment. Enrollment and live
  # ownership are still checked separately for each workload.
  try:
    discard resolveSelection(candidate,selected)
  except ValueError as exc:
    raise newException(ValueError,identity & ": " & exc.msg,exc)
  validated.incl(cacheKey)

proc loadPinnedDeploymentCandidate*(revision:var CandidateRevision;
                                    root=policyRoot; overlayRoot=desktopOverlayRoot;
                                    appRoot=desktopPolicyRoot):CandidateGeneration =
  ## Bind canonical desktop and service selectors to the same immutable
  ## generation using the single native Schema 2 application preference
  ## evaluator. Central network generation depends on the eight network files
  ## and effective network-semantic selectors; full application revisions are
  ## tracked separately per identity.
  result=loadPinnedCandidate(revision,root)
  var complete=false
  defer:
    if not complete:closeCandidate(revision)
  if revision.watchFd >= 3:
    discard configWatchAddRaw(revision.watchFd, appRoot.cstring)
  let rootHandle=openOverlaysRaw(appRoot.cstring)
  check(rootHandle!=nil,"application","unsafe managed-apps root directory")
  revision.appRootHandle=rootHandle
  revision.appRoot=appRoot
  var defaultsSource=newString(immutableFileBytes+1)
  let dn=readV2Raw(rootHandle,"defaults.lua".cstring,addr defaultsSource[0],csize_t(defaultsSource.len))
  check(dn in 1..immutableFileBytes,"defaults.lua","missing or unsafe managed-apps defaults.lua")
  defaultsSource.setLen(int(dn))
  var appsMapSource=newString(immutableFileBytes+1)
  let an=readV2Raw(rootHandle,"applications.lua".cstring,addr appsMapSource[0],csize_t(appsMapSource.len))
  check(an in 1..immutableFileBytes,"applications.lua","missing or unsafe managed-apps applications.lua")
  appsMapSource.setLen(int(an))
  # Validate schema=2 mapping file through the single native evaluator.
  discard optionalApplicationFromDesktopSource(appsMapSource,"chromium.desktop")
  result.appDefaultsSource=defaultsSource

  if revision.watchFd >= 3:
    discard configWatchAddRaw(revision.watchFd, overlayRoot.cstring)
  let handle=openOverlaysRaw(overlayRoot.cstring)
  check(handle!=nil,"application","unsafe canonical overlay directory")
  revision.overlayHandle=handle
  revision.overlayRoot=overlayRoot
  var canonical="managed-network/schema2/workload-selectors/4\n" & result.configurationDigest & "\n"
  let bounds=result.transport.bounds
  var total=result.configurationBytes + defaultsSource.len + appsMapSource.len
  check(total<=bounds.maxSnapshotBytes,"application","combined source snapshot exceeds configured bound")
  var fileCount=candidateLeaves.len + 2
  var identityCount=0
  var validated=initHashSet[string]()
  for identity in @canonicalDesktopApplications & @canonicalServiceApplications:
    let service=registeredServiceLease(identity)
    let leaf=if service:canonicalServiceOverlay(identity) else:canonicalDesktopOverlay(identity)
    check(leaf.len>0,identity,"canonical overlay inventory invalid")
    check(fileCount<bounds.maxFiles and identityCount<bounds.maxIdentities,
      identity,"canonical overlay inventory exceeds configured bounds")
    inc fileCount
    inc identityCount
    var source=newString(immutableFileBytes+1)
    let n=readV2Raw(handle,leaf.cstring,addr source[0],csize_t(source.len))
    check(n in 1..immutableFileBytes,identity,"missing or unsafe canonical overlay")
    source.setLen(int(n))
    check(source.len<=bounds.maxSnapshotBytes-total,identity,"combined source snapshot exceeds configured bound")
    total+=source.len
    let scope = if service: prefScopeService else: prefScopeNamed
    let (selected, appRev, _) = projectAppSelector(result,defaultsSource,source,identity,scope)
    validateDeploymentSelection(result,selected,identity,validated)
    if service:
      result.serviceSelectors[identity]=selected
      result.servicePolicyRevisions[identity]=appRev
    else:
      result.desktopSelectors[identity]=selected
      result.desktopPolicyRevisions[identity]=appRev
    canonical.add((if service:"service:" else:"desktop:") & identity & ":" &
      selectorCacheKey(selected) & "\n")
  when defined(webappEnabled):
    block webappSelectorStage:
      let leaf = canonicalWebAppOverlay(webappNetworkFamily)
      check(leaf.len > 0, webappNetworkFamily, "webapp overlay inventory invalid")
      check(fileCount < bounds.maxFiles and identityCount < bounds.maxIdentities,
        webappNetworkFamily, "canonical overlay inventory exceeds configured bounds")
      inc fileCount
      inc identityCount
      var source = newString(immutableFileBytes + 1)
      let n = readV2Raw(handle, leaf.cstring, addr source[0], csize_t(source.len))
      check(n in 1..immutableFileBytes, webappNetworkFamily, "missing or unsafe webapp overlay")
      source.setLen(int(n))
      check(source.len <= bounds.maxSnapshotBytes - total, webappNetworkFamily,
        "combined source snapshot exceeds configured bound")
      total += source.len
      let (selected, appRev, allowedRaw) = projectAppSelector(result, defaultsSource, source,
        webappNetworkFamily, prefScopeNamed)
      validateDeploymentSelection(result, selected, webappNetworkFamily, validated)
      var allowed = allowedRaw
      if allowed.len == 0 and not selected.disabled:
        allowed = @[selected.network]
      if not selected.disabled:
        check(selected.network in allowed, webappNetworkFamily,
          "default webapp profile must be in allowed_profiles")
        for prof in allowed:
          let alt = ProfileSelectors(network: prof, disabled: false, forbidProxy: selected.forbidProxy)
          validateDeploymentSelection(result, alt, webappNetworkFamily, validated)
      result.webappSelector = selected
      result.webappPolicyRevision = appRev
      result.webappAllowedProfiles = allowed
      result.webappEnabled = true
      canonical.add("webapp:" & selectorCacheKey(selected) & ":" & allowed.join(",") & "\n")
  result.digest=sha256Hex(canonical)
  revision.digest=result.digest
  check(candidateCurrent(revision,result.digest),"candidate","configuration or selector changed during preflight")
  complete=true

proc privateDnsAddressAllowed(candidate:CandidateGeneration; profile:NetworkProfile; address:string; ula:UlaPrefix):bool =
  address==candidate.dns.applicationAddress or
    (candidate.dns.applicationIpv6 and profile.ipv6!=frDisabled and
     ula[0]==0xfd'u8 and address == $ulaDnsAddress(ula))

proc selectedIpv4Dns*(selected:EffectiveCandidate):bool =
  selected.dnsProtocols!={} and parseIpAddress(selected.dnsAddress).family==IpAddressFamily.IPv4

iterator workloadDnsGrants*(selected:EffectiveCandidate):WorkloadDnsGrant =
  if selected.dnsProtocols!={}:
    yield WorkloadDnsGrant(address:selected.dnsAddress,port:selected.dnsPort,protocols:selected.dnsProtocols)
  if selected.secondaryDns.protocols!={}:
    yield selected.secondaryDns

proc selectDnsEndpoint*(candidate:CandidateGeneration; selected:var EffectiveCandidate; address:string;
                        ula:UlaPrefix=default(UlaPrefix)) =
  ## Compile entitlement for ONE native address. Runtime rebinding to a
  ## qualified family repeats the exact policy check (including denies)
  ## and never imports authorization from the other family's tuple.
  check(selected.generation==candidate.digest,"dns.owner","selection generation mismatch")
  let host=selected.transport.topology.kind==tkHost
  let hostPrivacy=host and selected.firewall.localDns==ldDeny
  if host:
    if hostPrivacy:
      check((address==hostPrivacyAddress and selected.transport.profile.ipv4!=frDisabled) or
        (candidate.dns.applicationIpv6 and ula[0]==0xfd'u8 and address == $ulaDnsAddress(ula) and
          selected.transport.profile.ipv6!=frDisabled),
        "dns.owner","host privacy resolver family disabled or foreign")
    else:
      check((address==hostStubAddress and selected.transport.profile.ipv4!=frDisabled) or
        (address==hostStubAddress6 and selected.transport.profile.ipv6!=frDisabled),
        "dns.owner","host stub family disabled or foreign")
  else:
    check(privateDnsAddressAllowed(candidate,selected.transport.profile,address,ula),"dns.owner","foreign private resolver address")
  selected.dnsAddress=address
  selected.dnsPort=0
  selected.dnsProtocols={}
  if not selected.transport.profile.dns:return
  for protocol in {fpTcp, fpUdp}:
    let facts=TupleFacts(remote:parseIpAddress(address),protocol:protocol,
      direction:fdOutbound,port:hostStubPort,scopeVerified:true,
      endpoint:epManagedDns,endpointOwnerVerified:true)
    if referenceAllows(candidate.firewall,selected.firewall,facts):
      selected.dnsProtocols.incl(protocol)
  if selected.dnsProtocols!={}:
    if host:
      selected.dnsPort=if selected.firewall.localDns==ldAllow:hostStubPort
        else:candidate.dns.privacyPort
    else:
      selected.dnsPort=if selected.firewall.localDns==ldAllow:candidate.dns.cache.port
        else:candidate.dns.privacyPort

proc bindPrivateDnsSelection*(candidate:CandidateGeneration; selected:var EffectiveCandidate;
                             ipv4Ready,ipv6Ready:bool; qualifiedDns6:string; ula:UlaPrefix) =
  ## Admission and reload use the same endpoint decision. Recompile both
  ## family entitlements from the pinned policy, not from a previously
  ## rebound primary endpoint. A configured and authorized direct IPv6
  ## lane must have its own verified listener even if IPv4 is usable.
  selected.secondaryDns=default(WorkloadDnsGrant)
  selectDnsEndpoint(candidate,selected,candidate.dns.applicationAddress)
  let canUseV4=ipv4Ready and selected.transport.profile.ipv4!=frDisabled
  let canUseV6=ipv6Ready and selected.transport.profile.ipv6!=frDisabled and
    candidate.dns.applicationIpv6
  let useV4=canUseV4 and selectedIpv4Dns(selected)
  if not canUseV6:
    check(canUseV4 or selected.dnsProtocols=={},"dns.owner","managed resolver family unavailable")
    return
  check(ula[0]==0xfd'u8,"dns.owner","missing persistent IPv6 service lane")
  var v6=selected
  selectDnsEndpoint(candidate,v6,$ulaDnsAddress(ula),ula)
  check(v6.dnsProtocols=={} or v6.dnsAddress==qualifiedDns6,
    "dns.owner","native IPv6 managed DNS endpoint owner unavailable")
  if useV4:
    if v6.dnsProtocols!={}:
      selected.secondaryDns=WorkloadDnsGrant(address:v6.dnsAddress,port:v6.dnsPort,protocols:v6.dnsProtocols)
  else:selected=v6

proc hostResolverFamilies*(candidate:CandidateGeneration):tuple[ipv4,ipv6:FamilyReadiness] =
  ## The defaults remain the host service baseline, not a prohibition on
  ## explicit per-profile family overrides. The graph must also stage the
  ## stub families of enabled H DNS profiles before any such admission.
  result=(candidate.transport.ipv4,candidate.transport.ipv6)
  for profile in candidate.transport.profiles.values:
    if not profile.enabled or not profile.dns or
        candidate.transport.topologies[profile.namespace].kind!=tkHost:continue
    if profile.ipv4!=frDisabled and result.ipv4==frDisabled:result.ipv4=frOptional
    if profile.ipv6!=frDisabled and result.ipv6==frDisabled:result.ipv6=frOptional

proc bindHostDnsSelection*(candidate:CandidateGeneration; selected:var EffectiveCandidate;
                           primary:string; dualStack,ipv4Ready,ipv6Ready:bool;
                           privacyDns6=""; ula:UlaPrefix=default(UlaPrefix)) =
  ## Derive authorization from the observed family and selected policy,
  ## not from whichever listener happened to be staged. In particular a
  ## live IPv4 stub cannot conceal an authorized but missing IPv6 stub.
  ## For H-local privacy profiles (ldDeny), bind directly to the broker-owned
  ## privacy dnsmasq view (127.0.0.54 / ULA service lane), never resolved.
  let eligible4=ipv4Ready and selected.transport.profile.ipv4!=frDisabled
  let eligible6=ipv6Ready and selected.transport.profile.ipv6!=frDisabled
  selected.secondaryDns=default(WorkloadDnsGrant)
  selected.dnsProtocols={}
  selected.dnsPort=0
  var v4=selected
  var v6=selected
  if selected.firewall.localDns==ldDeny:
    let canPriv6=eligible6 and candidate.dns.applicationIpv6 and ula[0]==0xfd'u8
    if eligible4:
      selectDnsEndpoint(candidate,v4,hostPrivacyAddress,ula)
    if canPriv6:
      selectDnsEndpoint(candidate,v6,$ulaDnsAddress(ula),ula)
      check(v6.dnsProtocols=={} or v6.dnsAddress==privacyDns6,
        "dns.owner","native IPv6 host privacy resolver owner unavailable")
    if v4.dnsProtocols!={}:
      selected=v4
      if v6.dnsProtocols!={}:
        selected.secondaryDns=WorkloadDnsGrant(address:v6.dnsAddress,port:v6.dnsPort,protocols:v6.dnsProtocols)
    elif v6.dnsProtocols!={}:
      selected=v6
    elif eligible4:selected=v4
    elif canPriv6:selected=v6
    else:
      check(not selected.transport.profile.dns,"dns.owner","no compatible host privacy resolver family")
    return
  let owns4=primary==hostStubAddress
  let owns6=primary==hostStubAddress6 or dualStack
  if eligible4:
    selectDnsEndpoint(candidate,v4,hostStubAddress)
    check(v4.dnsProtocols=={} or owns4,"dns.owner","native IPv4 host resolver owner unavailable")
  if eligible6:
    selectDnsEndpoint(candidate,v6,hostStubAddress6)
    check(v6.dnsProtocols=={} or owns6,"dns.owner","native IPv6 host resolver owner unavailable")
  if v4.dnsProtocols!={}:
    selected=v4
    if v6.dnsProtocols!={}:
      selected.secondaryDns=WorkloadDnsGrant(address:v6.dnsAddress,port:v6.dnsPort,protocols:v6.dnsProtocols)
  elif v6.dnsProtocols!={}:
    selected=v6
  elif eligible4 and owns4:selected=v4
  elif eligible6 and owns6:selected=v6
  else:
    check(not selected.transport.profile.dns,"dns.owner","no compatible host resolver family")

proc bpfOwnerLinkFloor(firewall:FirewallCatalog):int64 =
  # Count actual configured hook attachments to one exact leaf, not
  # processes or threads. The descriptor-receipt LSM link is separate.
  for hook in BpfHook:
    if requested(firewall.bpf,hook):
      result+=(if hook==bhBind:4 elif hook in {bhConnect,bhSendmsg,bhRecvmsg}:2 else:1)
  if firewall.bpf.enabled:inc result

proc privateServiceBpfFloor*(firewall:FirewallCatalog; serviceLeaves:int64):ResourceBudget =
  ## One distinct cgroup owner per 3proxy, probe and HEV process. A
  ## worker thread shares its engine's leaf. These are structural minima;
  ## exact tuple-index/association capacity must additionally be charged.
  check(serviceLeaves in 3'i64..2048'i64,"limits.bpf","invalid private service graph size")
  let links=bpfOwnerLinkFloor(firewall)
  if links==0:return
  result[capBpfLinks]=serviceLeaves*links
  result[capBpfMapEntries]=2*serviceLeaves # owner plus retained rate quota
  result[capReservedFds]=serviceLeaves*(links+1) # retained link FDs and duplicated cgroup pin

proc resolveSelection(candidate:CandidateGeneration; selected:ProfileSelectors):EffectiveCandidate =
  result.generation = candidate.digest
  result.transport = resolveTransport(candidate.transport,selected)
  result.firewall = candidate.firewall.policies[result.transport.profile.firewall]
  if result.transport.profile.channels[channelTcp].enabled and
      result.transport.selectedBackends[channelTcp].driver==dkFast:
    check(requested(candidate.firewall.bpf,bhConnect),"backends.socket_tuning",
      "kernel-fast initial TCP tuning requires the cgroup connect hooks")
  let dnsAddress=if result.transport.topology.kind==tkHost:
    if result.firewall.localDns==ldDeny and result.transport.profile.ipv4!=frDisabled:hostPrivacyAddress
    else:selectHostStubAddress(result.transport.profile.ipv4,result.transport.profile.ipv6,true,true)
    else:candidate.dns.applicationAddress
  selectDnsEndpoint(candidate,result,dnsAddress)
  if result.transport.needsPrivateProxy:
    result.proxyPort = selectedSocks5(candidate.proxy).port
    # Listener slots are allocated by the broker; the static bound rejects
    # impossible groups before any reservation or process creation.
    var listeners = 0'i64
    for group in result.transport.groups:
      if group.backend.driver == dkTproxy: listeners += int64(group.backend.processes)
    check(listeners <= int64(candidate.veth.routing.lastPort-candidate.veth.routing.firstPort+1),
      "veth.routing.listeners","TPROXY group exceeds available listener slots")
    check(listeners==0 or result.proxyPort notin
      candidate.veth.routing.firstPort..candidate.veth.routing.lastPort,
      "veth.routing.listeners","private proxy and transparent listener interval collide")
  # Exclusive allocation is the baseline. A future verified shared E
  # receipt can account its existing endpoints/engines separately, never
  # infer free resources from matching profile names.
  result.linkEndpoints = case result.transport.topology.kind
    of tkHost,tkIsolated: 0
    of tkApplicationHost: 2
    of tkApplicationEgressHost: 4
  result.attachmentLinkEndpoints = if isSharedPrivate(result.transport): 2 else: result.linkEndpoints
  result.minimumResources = result.transport.minimumReservation
  result.attachmentMinimumResources = result.transport.attachmentMinimumReservation
  let tuning = candidate.veth.link
  let threads = if tuning.napi.threaded: result.linkEndpoints*tuning.queues.rx else: 0
  let links = linkReservations(tuning,result.linkEndpoints,threads)
  for kind in ResourceKind: result.minimumResources[kind] += links[kind]
  result.minimumResources[capPending] = 1
  if isSharedPrivate(result.transport):
    let attThreads = if tuning.napi.threaded: result.attachmentLinkEndpoints*tuning.queues.rx else: 0
    let attLinks = linkReservations(tuning,result.attachmentLinkEndpoints,attThreads)
    for kind in ResourceKind: result.attachmentMinimumResources[kind] += attLinks[kind]
    result.attachmentMinimumResources[capPending] = 1
    result.attachmentMinimumResources[capBpfLinks] += bpfOwnerLinkFloor(candidate.firewall)
    if bpfOwnerLinkFloor(candidate.firewall) > 0:
      inc result.attachmentMinimumResources[capBpfMapEntries]
  # The application has its own leaf. Every private service owner
  # needs independent hooks, including the transient qualification
  # worker whose leaf remains pinned until retirement. This floor must
  # fit the same aggregate lease/class reservation before admission.
  result.minimumResources[capBpfLinks]+=bpfOwnerLinkFloor(candidate.firewall)
  if result.transport.needsPrivateProxy:
    let serviceFloor=privateServiceBpfFloor(candidate.firewall,
      result.transport.minimumReservation[capProcesses])
    for kind in {capBpfLinks, capBpfMapEntries, capReservedFds}:
      result.minimumResources[kind]+=serviceFloor[kind]
    if serviceFloor[capBpfLinks]>0:
      inc result.minimumResources[capBpfMapEntries] # application owner
  checkSelectionFloor(candidate.transport,result.transport,result.minimumResources)

proc makePrivateInstanceKey*(owner: ResourceOwner; selected: EffectiveCandidate;
                             ipv4Ready, ipv6Ready: bool; effectiveMtu: int): PrivateInstanceKey =
  check(owner.uid != 0 and validName(owner.identity) and selected.generation.len == 64,
    "proxy.instance", "unauthenticated private instance key")
  result = PrivateInstanceKey(
    uid: owner.uid,
    identity: owner.identity,
    generation: selected.generation,
    profile: selected.transport.selectors.network,
    firewall: selected.transport.profile.firewall,
    ipv4Ready: ipv4Ready,
    ipv6Ready: ipv6Ready,
    dnsAddress: selected.dnsAddress,
    dnsProtocols: selected.dnsProtocols,
    secondaryDnsAddress: selected.secondaryDns.address,
    secondaryDnsProtocols: selected.secondaryDns.protocols,
    effectiveMtu: effectiveMtu,
    cpuWeight: selected.transport.workloadCpu.weight,
    cpuPeriodUs: selected.transport.workloadCpu.periodUs,
    cpuQuotaUs: selected.transport.workloadCpu.quotaUs,
    cpuBurstUs: selected.transport.workloadCpu.burstUs)

proc privateInstanceKeyDigest*(key: PrivateInstanceKey): string =
  var raw = "mn-inst-v2|" & $key.uid & "|" & key.identity & "|" & key.generation & "|" &
    key.profile & "|" & key.firewall & "|" & $ord(key.ipv4Ready) & "|" & $ord(key.ipv6Ready) & "|" &
    key.dnsAddress & "|" & $ord(fpTcp in key.dnsProtocols) & $ord(fpUdp in key.dnsProtocols) & "|" &
    key.secondaryDnsAddress & "|" & $ord(fpTcp in key.secondaryDnsProtocols) &
    $ord(fpUdp in key.secondaryDnsProtocols) & "|" & $key.effectiveMtu & "|" &
    $key.cpuWeight & "|" & $key.cpuPeriodUs & "|" & $key.cpuQuotaUs & "|" & $key.cpuBurstUs
  sha256Hex(raw)

proc resolveCandidate*(candidate: CandidateGeneration;
                       authenticatedOverlay: string;
                       defaultsSource = "return {schema=2}";
                       identity = "application";
                       scope = prefScopeNamed): EffectiveCandidate =
  ## Pure fixture/owner-selected source. Desktop callers use the pinned lookup.
  let (selected, _, _) = projectAppSelector(candidate, defaultsSource, authenticatedOverlay, identity, scope)
  resolveSelection(candidate, selected)

proc resolvePinnedDesktop*(candidate:CandidateGeneration; identity:string):EffectiveCandidate =
  check(registeredDesktopLease(identity) and candidate.desktopSelectors.hasKey(identity),
    "application","unregistered or unpinned desktop selection")
  validatePinnedTopologyIdentity(candidate,candidate.desktopSelectors[identity],identity)
  result = resolveSelection(candidate,candidate.desktopSelectors[identity])
  result.policyRevision = candidate.desktopPolicyRevisions.getOrDefault(identity)

proc resolvePinnedService*(candidate:CandidateGeneration; identity:string):EffectiveCandidate =
  ## Only a separately authenticated service owner may consume this
  ## selection. A lookup is not permission to create a workload.
  check(registeredServiceLease(identity) and candidate.serviceSelectors.hasKey(identity),
    "application","unregistered or unpinned service selection")
  validatePinnedTopologyIdentity(candidate,candidate.serviceSelectors[identity],identity)
  result = resolveSelection(candidate,candidate.serviceSelectors[identity])
  result.policyRevision = candidate.servicePolicyRevisions.getOrDefault(identity)

proc resolveConfiguredDesktop*(candidate:CandidateGeneration; desktopId:string;
                               overlayRoot=desktopOverlayRoot):EffectiveCandidate =
  ## Explicit administrator opt-in for a trusted installed desktop identity via
  ## applications.d/<full-desktop-id>.lua selecting a registered network profile.
  check(validDesktopId(desktopId) and candidate.appDefaultsSource.len > 0,
    "application","invalid configured desktop identity")
  let handle = openOverlaysRaw(overlayRoot.cstring)
  check(handle != nil, "application", "unsafe overlay directory")
  defer: closeV2Raw(handle)
  let leaf = desktopId & ".lua"
  var source = newString(immutableFileBytes + 1)
  let n = readV2Raw(handle, leaf.cstring, addr source[0], csize_t(source.len))
  check(n in 1..immutableFileBytes, desktopId, "missing or unsafe configured desktop overlay")
  source.setLen(int(n))
  let proj = projectNetworkSelectorFromSource(candidate.appDefaultsSource, source,
    desktopId, prefScopeGeneric, true)
  check(finishOverlaysRaw(handle, overlayRoot.cstring) == 0, desktopId,
    "configured overlay changed during admission")
  let selected = ProfileSelectors(network: proj.profile, disabled: proj.disabled,
    forbidProxy: proj.forbidProxy)
  validatePinnedTopologyIdentity(candidate, selected, desktopId)
  result = resolveSelection(candidate, selected)
  result.policyRevision = proj.policyRevision

proc resolvePinnedSandbox*(candidate:CandidateGeneration; identity:string):EffectiveCandidate =
  ## Canonical offline named sandboxes still require closed native
  ## enforcement. An online selector cannot enroll an arbitrary identity.
  ## Only the explicit native named-sandbox inventory may request an
  ## external network lease; executable/action admission remains separate.
  check(identity!="help" and canonicalDesktopOverlay(identity).len>0 and
    candidate.desktopSelectors.hasKey(identity),"application","unregistered named sandbox")
  validatePinnedTopologyIdentity(candidate,candidate.desktopSelectors[identity],identity)
  result=resolveSelection(candidate,candidate.desktopSelectors[identity])
  result.policyRevision=candidate.desktopPolicyRevisions.getOrDefault(identity)
  check(registeredSandboxOnlineLease(identity) or result.transport.topology.kind==tkIsolated,
    "application","unregistered external lease")

proc compileCandidateOutbound*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                               inventory:TupleInventory; ula:UlaPrefix=default(UlaPrefix)):OutboundProjection =
  ## Compile both ordinary channels and independently granted DNS. The
  ## application-visible tuple remains reserved even when DNS is denied or
  ## unavailable. A verified owner relationship must be supplied by the
  ## live broker; parsing configuration alone cannot grant it.
  check(selected.generation==candidate.digest,"candidate","outbound generation mismatch")
  var channels:set[ChannelKind]
  for channel in {channelTcp, channelUdp}:
    if selected.transport.profile.channels[channel].enabled:channels.incl(channel)
  check(inventory.hostLocal==(selected.transport.topology.kind==tkHost),
    "firewall.projection","workload topology and socket scope differ")
  check((if inventory.hostLocal:(selected.dnsAddress == hostStubAddress or selected.dnsAddress == hostStubAddress6)
    else:privateDnsAddressAllowed(candidate,selected.transport.profile,selected.dnsAddress,ula)),
    "dns.owner","foreign selected resolver address")
  var expected:array[IpAddressFamily,set[WireProtocol]]
  var addresses:array[IpAddressFamily,IpAddress]
  var dnsProtocols:set[WireProtocol]
  for grant in workloadDnsGrants(selected):
    let address=parseIpAddress(grant.address)
    let family=address.family
    let port=if inventory.hostLocal and selected.firewall.localDns==ldAllow:hostStubPort
      elif selected.firewall.localDns==ldAllow:candidate.dns.cache.port
      else:candidate.dns.privacyPort
    let hostAddrOk=if selected.firewall.localDns==ldAllow:
        grant.address == hostStubAddress or grant.address == hostStubAddress6
      else:
        grant.address==hostPrivacyAddress or
          (candidate.dns.applicationIpv6 and ula[0]==0xfd'u8 and grant.address == $ulaDnsAddress(ula))
    check(expected[family]=={} and grant.port==port and port in 1..65535 and
      (if family==IpAddressFamily.IPv4:inventory.ipv4Ready and
        selected.transport.profile.ipv4!=frDisabled
       else:inventory.ipv6Ready and selected.transport.profile.ipv6!=frDisabled) and
      (if inventory.hostLocal:hostAddrOk
       else:privateDnsAddressAllowed(candidate,selected.transport.profile,grant.address,ula)),
      "dns.owner","unqualified or duplicate application resolver family or view port")
    expected[family]=grant.protocols
    addresses[family]=address
    dnsProtocols=dnsProtocols+grant.protocols
  var scoped=inventory
  # The direct adapters currently allocate only persistent ULA slots.
  # Do not let an ordinary policy imply a globally routable lease source.
  scoped.nativeUlaOnly=selected.transport.topology.kind in {tkApplicationHost,tkApplicationEgressHost} and
    selected.transport.topology.owner==okBroker and not selected.transport.needsPrivateProxy and
    not candidate.veth.routing.ipv6Nat and not delegatedPrefixActive(candidate.veth.routing.delegatedIpv6)
  scoped.endpoints = @[]
  # Preserve inter-lease isolation in the authoritative projection, not
  # just in one packet adapter. Managed DNS remains an exact service tuple.
  for pool in [candidate.veth.hostPool,candidate.veth.transitPool]:
    let prefix=poolPrefix(pool).split('/')[0]
    scoped.reservedOrdinary.add(Cidr(address:parseIpAddress(prefix),bits:pool.prefix))
  var observed,authorized:array[IpAddressFamily,set[WireProtocol]]
  for endpoint in inventory.endpoints:
    var row=endpoint
    if row.kind==epManagedDns:
      check(row.protocol in {fpTcp,fpUdp},"dns.owner","invalid managed DNS protocol")
      let family=row.address.family
      check(expected[family]!={} and row.address==addresses[family] and row.port==hostStubPort,
        "dns.owner","managed DNS tuple is not the selected socket endpoint")
      check(row.protocol notin observed[family],"dns.owner","duplicate managed DNS endpoint")
      observed[family].incl(row.protocol)
      row.ownerAuthorized=row.ownerAuthorized and row.protocol in expected[family]
      if row.ownerAuthorized:authorized[family].incl(row.protocol)
    elif row.kind in {epResolverListener,epConfiguredDnsUpstream,epSocks5Control,epAssociatedRelay}:
      # Infrastructure authorization is not inherited by a workload,
      # even when an administrator's selected policy names the tuple.
      row.ownerAuthorized=false
    elif row.kind==epTorListener:
      row.ownerAuthorized=row.ownerAuthorized and selected.transport.topology.owner==okTor
    scoped.endpoints.add(row)
  # A desired DNS grant without a verified owner for every selected
  # protocol is an admission failure for both host and private paths.
  # Do not publish a lease whose application resolver was silently lost.
  for family in IpAddressFamily:
    check(expected[family]<=authorized[family],
      "dns.owner","selected DNS protocols lack verified endpoint ownership")
  if inventory.hostLocal:
    # The other native family, proxy-only secondary stub and host-local
    # privacy stub remain reserved and closed unless explicitly selected.
    for address in [hostStubAddress,hostStubAddress6,"127.0.0.54",hostPrivacyAddress]:
      if address==selected.dnsAddress or address==selected.secondaryDns.address:continue
      let secondary=parseIpAddress(address)
      for protocol in {fpTcp, fpUdp}:
        var found=false
        for endpoint in scoped.endpoints:
          if endpoint.address==secondary and endpoint.protocol==protocol and endpoint.port==hostStubPort:
            check(endpoint.kind==epResolverListener and not endpoint.ownerAuthorized,
              "dns.owner","invalid unselected host stub tuple")
            found=true
        if not found:scoped.endpoints.add(VerifiedEndpoint(address:secondary,protocol:protocol,
          port:hostStubPort,kind:epResolverListener))
  if not inventory.hostLocal:
    # Reserve both virtual application endpoints, even when only one
    # native family is selected. Neither may become ordinary traffic.
    var reserved= @[candidate.dns.applicationAddress]
    if ula[0]==0xfd'u8:reserved.add($ulaDnsAddress(ula))
    for address in reserved:
      if address==selected.dnsAddress or address==selected.secondaryDns.address:continue
      let secondary=parseIpAddress(address)
      for protocol in {fpTcp, fpUdp}:
        var found=false
        for endpoint in scoped.endpoints:
          if endpoint.address==secondary and endpoint.protocol==protocol and endpoint.port==hostStubPort:
            check(endpoint.kind==epResolverListener and not endpoint.ownerAuthorized,
              "dns.owner","invalid unselected private resolver tuple")
            found=true
        if not found:scoped.endpoints.add(VerifiedEndpoint(address:secondary,protocol:protocol,
          port:hostStubPort,kind:epResolverListener))
  for address in [selected.dnsAddress,selected.secondaryDns.address]:
    if address.len==0:continue
    let endpoint=parseIpAddress(address)
    for protocol in {fpTcp, fpUdp}:
      if protocol notin observed[endpoint.family]:
        scoped.endpoints.add(VerifiedEndpoint(address:endpoint,protocol:protocol,
          port:hostStubPort,kind:epManagedDns))
  result=compileOutboundProjection(candidate.firewall,selected.firewall,scoped,channels,
    candidate.transport.bounds.maxRules,dnsProtocols)
  var projected:array[IpAddressFamily,set[WireProtocol]]
  for cell in result.cells:
    if cell.endpoint==epManagedDns:
      let family=cell.remote.address.family
      check(expected[family]!={} and cell.remote.address==addresses[family] and
        cell.remote.bits==(if family==IpAddressFamily.IPv4:32 else:128) and
        cell.ports == @[PortInterval(first:hostStubPort,last:hostStubPort)],
        "dns.owner","non-exact managed DNS grant")
      projected[family].incl(cell.protocol)
  check(projected==expected,
    "dns.owner","compiled DNS grants differ from selected verified protocols")

proc hostDnsSelectionSelfTest*():bool =
  var candidate:CandidateGeneration
  candidate.digest=repeat('a',64)
  candidate.transport.ipv4=frDisabled
  candidate.transport.ipv6=frRequired
  candidate.transport.bounds.maxRules=4096
  candidate.veth.hostPool=Ipv4Pool(base:0x0acb0000'u32,last:0x0acb0003'u32,prefix:30)
  candidate.veth.transitPool=Ipv4Pool(base:0x0acc0000'u32,last:0x0acc0003'u32,prefix:30)
  candidate.firewall.zones= @[Zone(name:"services",kind:zmOwnedEndpoint),Zone(name:"remaining",kind:zmRemaining)]
  var selected=EffectiveCandidate(generation:candidate.digest)
  selected.transport.topology.kind=tkHost
  selected.transport.profile.ipv4=frDisabled
  selected.transport.profile.dns=true
  selected.firewall.localDns=ldAllow
  for protocol in {fpTcp, fpUdp}:
    selected.firewall.allows.add(FirewallRule(action:faAllow,direction:fdOutbound,zone:0,
      protocol:protocol,anyAddress:true,kind:fmEndpoint,endpoint:epManagedDns))
  selectDnsEndpoint(candidate,selected,hostStubAddress6)
  if selected.dnsAddress!=hostStubAddress6 or selected.dnsPort!=53 or
      selected.dnsProtocols!={fpTcp,fpUdp}:return false
  let loopback=parseIpAddress(hostStubAddress6)
  var inventory=TupleInventory(complete:true,ipv6Ready:true,hostLocal:true,hostAddresses: @[loopback])
  for protocol in {fpTcp, fpUdp}:
    inventory.endpoints.add(VerifiedEndpoint(address:loopback,protocol:protocol,
      port:53,kind:epManagedDns,ownerAuthorized:true))
  let projection=compileCandidateOutbound(candidate,selected,inventory)
  if projection.cells.len!=2:return false
  for cell in projection.cells:
    if cell.endpoint!=epManagedDns or cell.remote.address!=loopback or cell.remote.bits!=128 or
        cell.ports != @[PortInterval(first:53,last:53)]:return false
  inventory.endpoints[0].ownerAuthorized=false
  var refused=false
  try:discard compileCandidateOutbound(candidate,selected,inventory)
  except ValueError:refused=true
  if not refused:return false
  selected.firewall.denies.add(FirewallRule(action:faDeny,direction:fdOutbound,zone:0,
    protocol:fpUdp,anyAddress:false,addresses: @[Cidr(address:loopback,bits:128)],
    kind:fmEndpoint,endpoint:epManagedDns))
  selectDnsEndpoint(candidate,selected,hostStubAddress6)
  if selected.dnsProtocols!={fpTcp}:return false
  refused=false
  try:selectDnsEndpoint(candidate,selected,hostStubAddress)
  except ValueError:refused=true
  if not refused:return false
  var dualHost=selected
  dualHost.transport.profile.ipv4=frOptional
  bindHostDnsSelection(candidate,dualHost,hostStubAddress,true,true,true)
  if dualHost.dnsAddress!=hostStubAddress or dualHost.dnsProtocols!={fpTcp,fpUdp} or
      dualHost.secondaryDns.address!=hostStubAddress6 or dualHost.secondaryDns.protocols!={fpTcp}:return false
  var hostInventory=inventory
  hostInventory.ipv4Ready=true
  hostInventory.endpoints = @[]
  for grant in workloadDnsGrants(dualHost):
    for protocol in grant.protocols:
      hostInventory.endpoints.add(VerifiedEndpoint(address:parseIpAddress(grant.address),protocol:protocol,
        port:hostStubPort,kind:epManagedDns,ownerAuthorized:true))
  if compileCandidateOutbound(candidate,dualHost,hostInventory).cells.len!=3:return false
  var wrongHostPort=dualHost
  wrongHostPort.secondaryDns.port=hostStubPort+1
  refused=false
  try:discard compileCandidateOutbound(candidate,wrongHostPort,hostInventory)
  except ValueError:refused=true
  if not refused:return false
  bindHostDnsSelection(candidate,dualHost,hostStubAddress,true,false,true)
  if dualHost.dnsAddress!=hostStubAddress6 or dualHost.dnsProtocols!={fpTcp} or
      dualHost.secondaryDns.protocols!={}:return false
  # A ready independently authorized family requires its own owner,
  # including after a prior dual-stack binding. A denied family does not.
  for primary in [hostStubAddress,hostStubAddress6]:
    refused=false
    try:bindHostDnsSelection(candidate,dualHost,primary,false,true,true)
    except ValueError:refused=true
    if not refused:return false
  var denied6=dualHost
  denied6.firewall.denies.add(FirewallRule(action:faDeny,direction:fdOutbound,zone:0,
    protocol:fpTcp,addresses: @[Cidr(address:loopback,bits:128)],
    kind:fmEndpoint,endpoint:epManagedDns))
  bindHostDnsSelection(candidate,denied6,hostStubAddress,false,true,true)
  if denied6.dnsAddress!=hostStubAddress or denied6.dnsProtocols!={fpTcp,fpUdp} or
      denied6.secondaryDns.protocols!={}:return false
  var disabled6=dualHost
  disabled6.transport.profile.ipv6=frDisabled
  bindHostDnsSelection(candidate,disabled6,hostStubAddress,false,true,true)
  if disabled6.dnsAddress!=hostStubAddress or disabled6.secondaryDns.protocols!={}:return false
  candidate.transport.topologies["host"]=Topology(kind:tkHost)
  candidate.transport.topologies["private"]=Topology(kind:tkApplicationHost)
  candidate.transport.profiles["disabled"]=NetworkProfile(namespace:"host",enabled:false,
    dns:true,ipv4:frRequired,ipv6:frRequired)
  candidate.transport.profiles["private"]=NetworkProfile(namespace:"private",enabled:true,
    dns:true,ipv4:frRequired,ipv6:frRequired)
  if hostResolverFamilies(candidate)!=(frDisabled,frRequired):return false
  candidate.transport.profiles["host"]=NetworkProfile(namespace:"host",enabled:true,
    dns:true,ipv4:frRequired,ipv6:frDisabled)
  if hostResolverFamilies(candidate)!=(frOptional,frRequired):return false
  # The private resolver is tied to the persistent service lane,
  # never to a caller-supplied arbitrary ULA or a loopback address.
  let ula=parseUlaPrefix("fd123456789a\n")
  candidate.dns.applicationIpv6=true
  candidate.dns.applicationAddress="10.203.0.1"
  candidate.dns.cache.port=5300
  candidate.dns.privacyPort=5301
  selected.transport.topology.kind=tkApplicationHost
  selected.transport.topology.owner=okBroker
  selected.firewall.denies = @[]
  let service6= $ulaDnsAddress(ula)
  selectDnsEndpoint(candidate,selected,service6,ula)
  if selected.dnsProtocols!={fpTcp,fpUdp} or selected.dnsPort!=5300 or selectedIpv4Dns(selected):return false
  inventory.hostLocal=false
  inventory.endpoints = @[]
  inventory.reservedOrdinary = @[Cidr(address:ulaPoolAddress(ula),bits:48)]
  for protocol in {fpTcp, fpUdp}:
    inventory.endpoints.add(VerifiedEndpoint(address:ulaDnsAddress(ula),protocol:protocol,
      port:53,kind:epManagedDns,ownerAuthorized:true))
  let privateProjection=compileCandidateOutbound(candidate,selected,inventory,ula)
  if privateProjection.cells.len!=2:return false
  for cell in privateProjection.cells:
    if cell.endpoint!=epManagedDns or cell.remote.address!=ulaDnsAddress(ula) or
        cell.remote.bits!=128 or cell.ports != @[PortInterval(first:53,last:53)]:return false
  var dual=selected
  dual.transport.profile.ipv4=frOptional
  selectDnsEndpoint(candidate,dual,candidate.dns.applicationAddress)
  bindPrivateDnsSelection(candidate,dual,true,true,service6,ula)
  var dualInventory=inventory
  dualInventory.ipv4Ready=true
  for protocol in {fpTcp, fpUdp}:
    dualInventory.endpoints.add(VerifiedEndpoint(address:parseIpAddress(candidate.dns.applicationAddress),
      protocol:protocol,port:53,kind:epManagedDns,ownerAuthorized:true))
  if dual.secondaryDns.address!=service6 or
      compileCandidateOutbound(candidate,dual,dualInventory,ula).cells.len!=4:return false
  var proxyDual=dual
  proxyDual.transport.needsPrivateProxy=true
  bindPrivateDnsSelection(candidate,proxyDual,true,true,service6,ula)
  if proxyDual.secondaryDns!=dual.secondaryDns or
      compileCandidateOutbound(candidate,proxyDual,dualInventory,ula).cells.len!=4:return false
  try:
    bindPrivateDnsSelection(candidate,proxyDual,true,true,"",ula)
    return false
  except ValueError:discard
  var wrongPrivatePort=dual
  wrongPrivatePort.secondaryDns.port=candidate.dns.privacyPort
  refused=false
  try:discard compileCandidateOutbound(candidate,wrongPrivatePort,dualInventory,ula)
  except ValueError:refused=true
  if not refused:return false
  dualInventory.endpoints[0].ownerAuthorized=false
  refused=false
  try:discard compileCandidateOutbound(candidate,dual,dualInventory,ula)
  except ValueError:refused=true
  if not refused:return false
  inventory.endpoints[0].ownerAuthorized=false
  refused=false
  try:discard compileCandidateOutbound(candidate,selected,inventory,ula)
  except ValueError:refused=true
  if not refused:return false
  refused=false
  try:selectDnsEndpoint(candidate,selected,"fdff::53",ula)
  except ValueError:refused=true
  if not refused:return false
  candidate.dns.applicationIpv6=false
  refused=false
  try:selectDnsEndpoint(candidate,selected,service6,ula)
  except ValueError:refused=true
  refused

proc planCandidateDataPlane*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                             occupied:openArray[int]):DataPlanePlan =
  ## Only the owner calls this after its authenticated listener inventory.
  check(selected.generation==candidate.digest,"candidate","data-plane generation mismatch")
  allocateDataPlane(selected.transport,candidate.veth.routing.firstPort,
    candidate.veth.routing.lastPort,selected.proxyPort,occupied)


type
  DispatchIngress* = object
    ifindex*: int
    ipv4Ready*,ipv6Ready*: bool
    ipv4*,ipv6*: IpAddress
    seed*: uint32 # fixed for the lease lifetime; never changed with live flows
  DispatchEntry* = object
    channel*: ChannelKind
    family*: IpAddressFamily
    chain*: string
  TproxyBatch* = object
    table*, marker*, stage*, openGate*, closeGate*: string
    ingress*:DispatchIngress
    entries*: seq[DispatchEntry]

proc cloneTproxyBatch*(src: TproxyBatch): TproxyBatch =
  TproxyBatch(
    table: src.table,
    marker: src.marker,
    stage: src.stage,
    openGate: src.openGate,
    closeGate: src.closeGate,
    ingress: src.ingress,
    entries: src.entries)

proc validDispatchSource(ip:IpAddress; family:IpAddressFamily):bool =
  if ip.family!=family or normalizeAddress(ip).family!=family:return false
  if family==IpAddressFamily.IPv4:
    return ip.address_v4[0] != 0'u8 and ip.address_v4[0] != 127'u8 and ip.address_v4[0]<224
  if ip.address_v6[0]==255:return false
  ip!=parseIpAddress("::") and ip!=parseIpAddress("::1")

proc compileTproxyBatchNamed(candidate:CandidateGeneration; selected:EffectiveCandidate;
                             plane:DataPlanePlan; lease:uint64; ingress:DispatchIngress;
                             tableName, markerValue:sink string):TproxyBatch =
  ## Unhooked regular chains in a newly owned private E table. The owner
  ## attaches each entry ONLY from the original-tuple authorization rule
  ## while the independent A/E/H gates are closed. A staged chain is NOT
  ## evidence of an installed firewall, live listener or route. No base
  ## chain, OUTPUT interception, DNS bypass, direct fallback or host rule.
  check(candidate.digest==selected.generation and lease!=0 and
    selected.transport.topology.kind==tkApplicationEgressHost and
    ingress.ifindex in 1..int(high(int32)) and ingress.seed!=0 and
    (ingress.ipv4Ready or ingress.ipv6Ready),"tproxy","invalid private lease scope")
  if ingress.ipv4Ready:
    check(validDispatchSource(ingress.ipv4,IpAddressFamily.IPv4),
      "tproxy","invalid owned IPv4 source")
  if ingress.ipv6Ready:
    check(validDispatchSource(ingress.ipv6,IpAddressFamily.IPv6),
      "tproxy","invalid owned IPv6 source")
  let mark=candidate.veth.routing.marks[rrIntercept]
  check(mark!=0 and (mark and not candidate.veth.routing.mask)==0,"tproxy","invalid scoped intercept mark")
  check(plane.privateProxy and plane.processes.len>0,"tproxy","no selected private engine")
  result.ingress=ingress
  result.table=move(tableName)
  check(candidate.digest.len==64 and candidate.digest.allCharsInSet({'0'..'9','a'..'f'}),
    "tproxy","invalid generation identity")
  result.marker=move(markerValue)
  let prefix=" inet " & result.table & " "
  result.stage=newStringOfCap(4096)
  result.stage.add("create table inet " & result.table & " { comment \"" & result.marker & "\"; }\n")
  var ports=initHashSet[int]()
  var groups=initHashSet[int]()
  var channels:set[ChannelKind]
  for group in plane.dispatch:
    check(group.group in 0..<selected.transport.groups.len and group.group notin groups,
      "tproxy","duplicate or unknown process group")
    groups.incl(group.group)
    let selectedGroup=selected.transport.groups[group.group]
    check(selectedGroup.backend.driver==dkTproxy and group.channels==selectedGroup.channels and
      group.channels!={} and channelIcmp notin group.channels and
      (channels*group.channels)=={} and group.listeners.len==selectedGroup.backend.processes,
      "tproxy","dispatch group differs from selected transport")
    channels=channels+group.channels
    for ordinal,port in group.listeners:
      check(port in candidate.veth.routing.firstPort..candidate.veth.routing.lastPort and port!=selected.proxyPort and
        port notin ports,"tproxy","unreserved or duplicate intercept port")
      ports.incl(port)
      var count=0
      for process in plane.processes:
        if process.group==group.group and process.ordinal==ordinal and
            process.listenerPort==port and process.channels==group.channels and
            process.backend.driver==dkTproxy and
            process.backend.workers==selectedGroup.backend.workers:
          inc count
      check(count==1,"tproxy","listener does not identify an exact engine process")
    for channel in {channelTcp, channelUdp}:
      if channel notin group.channels:continue
      let proto=if channel==channelTcp:"tcp" else:"udp"
      for family in IpAddressFamily:
        if (family==IpAddressFamily.IPv4 and not ingress.ipv4Ready) or
            (family==IpAddressFamily.IPv6 and not ingress.ipv6Ready):continue
        let v4=family==IpAddressFamily.IPv4
        let ip=if v4:"ip" else:"ip6"
        let nf=if v4:"ipv4" else:"ipv6"
        let source=if v4:ingress.ipv4 else:ingress.ipv6
        let entry="tp_" & proto & "_" & (if v4:"4" else:"6")
        result.entries.add(DispatchEntry(channel:channel,family:family,chain:entry))
        result.stage.add("create chain" & prefix & entry & "\n")
        let scope="meta iif " & $ingress.ifindex & " meta nfproto " & nf &
          " " & ip & " saddr " & $source & " meta l4proto " & proto &
          " ct direction original " & proto & " dport 1-65535 "
        let intercept=" meta mark set meta mark & 0x" & toHex(not candidate.veth.routing.mask,8) &
          " | 0x" & toHex(mark,8) & " accept\n"
        if group.listeners.len==1:
          result.stage.add("add rule" & prefix & entry & " " & scope &
            "tproxy to :" & $group.listeners[0] & intercept)
        else:
          var members:seq[string]
          for ordinal,port in group.listeners:
            let member=entry & "_p" & $ordinal
            members.add($ordinal & " : jump " & member)
            result.stage.add("create chain" & prefix & member & "\n")
            result.stage.add("add rule" & prefix & member & " " & scope &
              "tproxy to :" & $port & intercept)
            # tproxy is nonterminal and a missing transparent socket
            # skips the rest of that rule. Never let it reach forwarding.
            result.stage.add("add rule" & prefix & member & " drop\n")
          result.stage.add("add rule" & prefix & entry & " " & scope &
            "jhash " & ip & " saddr . " & ip & " daddr . " & proto &
            " sport . " & proto & " dport mod " & $members.len & " seed " &
            $ingress.seed & " vmap { " & members.join(", ") & " }\n")
        result.stage.add("add rule" & prefix & entry & " drop\n")
        check(result.stage.len<=65536,"tproxy","dispatch transaction exceeds bounded nft batch")
  for i,group in selected.transport.groups:
    if group.backend.driver==dkTproxy:
      check(i in groups,"tproxy","missing selected TPROXY group")

proc compileTproxyBatch*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                         plane:DataPlanePlan; lease:uint64; ingress:DispatchIngress):TproxyBatch =
  compileTproxyBatchNamed(candidate, selected, plane, lease, ingress,
    "mn_e_" & $lease, "labwc-managed-intercept-v2:" & candidate.digest & ":" & $lease)

proc compilePrivateIngressBatch*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                                 plane:DataPlanePlan; lease:uint64; ingress:DispatchIngress;
                                 projection:OutboundProjection;
                                 sharedAttachment = false):TproxyBatch =
  ## The E ingress transaction is closed on creation. It authorizes
  ## both the original tuple and the actual packet before dispatch.
  ## Separate local-service, forward, H and cgroup fences must qualify
  ## before the coordinator opens this set. This is not a service receipt.
  ## When sharedAttachment is true, only this attachment's prerouting
  ## admission/dispatch table is compiled; the shared E instance owns
  ## route_input/route_output/route_forward independently.
  check(selected.transport.topology.owner==okBroker and
    selected.transport.topology.sharing in {skLease,skIdentityGeneration} and
    (not sharedAttachment or selected.transport.topology.sharing==skIdentityGeneration) and
    selected.transport.needsPrivateProxy and
    projection.isCompiled and not selected.transport.profile.channels[channelIcmp].enabled,
    "proxy.ingress","invalid selected ingress ownership")
  let targetTable = if sharedAttachment: "mn_a_" & $lease else: "mn_e_" & $lease
  let targetMarker =
    if sharedAttachment: "labwc-managed-attach-v2:" & candidate.digest & ":" & $lease
    else: "labwc-managed-intercept-v2:" & candidate.digest & ":" & $lease
  result=compileTproxyBatchNamed(candidate,selected,plane,lease,ingress,targetTable,targetMarker)
  for role in RoutingRole:
    check(candidate.veth.routing.mask!=0 and candidate.veth.routing.marks[role]!=0 and
      (candidate.veth.routing.marks[role] and not candidate.veth.routing.mask)==0,"proxy.ingress","invalid routing mark")
    for other in RoutingRole:
      check(role==other or candidate.veth.routing.marks[role]!=candidate.veth.routing.marks[other],
        "proxy.ingress","ambiguous routing mark")
  let table=" inet " & result.table & " "
  result.stage.add("create set" & table & "admission { type iface_index; }\n")
  result.openGate="add element" & table & "admission { " & $ingress.ifindex & " }\n"
  result.closeGate="flush set" & table & "admission\n"
  result.stage.add("create chain" & table & "ingress_policy\n")
  # After conntrack (-200), before the route lookup.
  # Non-A ingress belongs to the independent E service/forward fences.
  # Until the exact service, forward and probe grants are compiled,
  # no local process or ordinary forwarding path may use this staged E.
  # Include the deny hooks in the same immutable receipt; an empty
  # admission set on the prerouting hook alone is not a service fence.
  if not sharedAttachment:
    for hook in ["input","output","forward"]:
      result.stage.add("create chain" & table & "route_" & hook &
        " { type filter hook " & hook & " priority 0; policy drop; }\n")
  result.stage.add("create chain" & table &
    "intercept_prerouting { type filter hook prerouting priority -150; policy accept; }\n")
  result.stage.add("add rule" & table & "intercept_prerouting meta iif " &
    $ingress.ifindex & " jump ingress_policy\n")
  let rule="add rule" & table & "ingress_policy "
  # The A-facing prerouting hook sees NDP before the local INPUT
  # fence. An INPUT grant alone cannot reach that fence. Admit only
  # the exact pair's NS/NA on the ordinary gate; do not mark it as
  # intercepted or routed data and do not give startup access to A.
  if ingress.ipv6Ready and candidate.firewall.neighborDiscovery:
    for predicate in nftNeighborPeer(ingress.ipv6,ownedUlaPeer(ingress.ipv6)):
      result.stage.add(rule & "meta iif " & $ingress.ifindex &
        " meta iif @admission " & predicate & " accept\n")
  for status in ["snat","dnat","expected"]:
    result.stage.add(rule & "ct status " & status & " drop\n")
  var dns,secondaryDns:set[WireProtocol]
  for cell in projection.cells:
    check(cell.protocol in {fpTcp,fpUdp},"proxy.ingress","unsupported projected protocol")
    let v4=cell.remote.address.family==IpAddressFamily.IPv4
    if (v4 and not ingress.ipv4Ready) or (not v4 and not ingress.ipv6Ready):continue
    let ip=if v4:"ip" else:"ip6"
    let source=if v4:ingress.ipv4 else:ingress.ipv6
    let channel=if cell.protocol==fpTcp:channelTcp else:channelUdp
    let predicate="meta iif " & $ingress.ifindex & " meta iif @admission " &
      ip & " saddr " & $source & " ct original " & ip & " saddr " & $source &
      " ct direction original ct state { new, established } " &
      nftOutboundMatch(cell,true) & " " & nftOutboundMatch(cell,false) & " "
    var role:RoutingRole
    if cell.endpoint==epManagedDns:
      # A managed DNS tuple is independently authorized, never an
      # ordinary interception or proxy egress exception. The IPv6
      # endpoint must be the exact service lane of this lease's ULA.
      let secondary=selected.secondaryDns.protocols!={} and
        $cell.remote.address==selected.secondaryDns.address
      let address=if secondary:selected.secondaryDns.address else:selected.dnsAddress
      let allowed=if secondary:selected.secondaryDns.protocols else:selected.dnsProtocols
      let seen=if secondary:secondaryDns else:dns
      check((if v4: $cell.remote.address==candidate.dns.applicationAddress
        else:ulaDnsMatches(ingress.ipv6,cell.remote.address)) and
        $cell.remote.address==address and (not secondary or (not v4 and selectedIpv4Dns(selected))) and
        cell.remote.bits==(if v4:32 else:128) and
        cell.ports == @[PortInterval(first:hostStubPort,last:hostStubPort)] and
        cell.protocol in allowed and cell.protocol notin seen,
        "proxy.ingress","unqualified managed DNS endpoint")
      if secondary:secondaryDns.incl(cell.protocol)
      else:dns.incl(cell.protocol)
      role=rrDirect
    else:
      check(cell.endpoint==epNone and cell.zone in 0..<candidate.firewall.zones.len,
        "proxy.ingress","unqualified service endpoint or policy zone")
      let zone=candidate.firewall.zones[cell.zone].kind
      if zone==zmNamespaceLoopback:continue
      check(zone!=zmOwnedEndpoint and selected.transport.profile.channels[channel].enabled,
        "proxy.ingress","unselected ordinary channel")
      case selected.transport.selectedBackends[channel].driver
      of dkTproxy:
        var entry=""
        for row in result.entries:
          if row.channel==channel and row.family==cell.remote.address.family:
            check(entry.len==0,"proxy.ingress","ambiguous transparent dispatch")
            entry=row.chain
        check(entry.len>0,"proxy.ingress","missing transparent listener dispatch")
        result.stage.add(rule & predicate & "jump " & entry & "\n")
        # A failed transparent socket lookup must not reach forwarding.
        result.stage.add(rule & predicate & "drop\n")
        continue
      of dkTunnel:
        var count=0
        for process in plane.processes:
          if process.backend.driver==dkTunnel and channel in process.channels:inc count
        check(count==1,"proxy.ingress","missing or ambiguous packet engine")
        role=rrPacket
      of dkDirect:
        check(channel in plane.directChannels,"proxy.ingress","missing direct route selection")
        role=rrDirect
      else:reject("proxy.ingress","foreign transport cannot enter private E")
    result.stage.add(rule & predicate & "meta mark set meta mark & 0x" &
      toHex(not candidate.veth.routing.mask,8) & " | 0x" & toHex(candidate.veth.routing.marks[role],8) & " accept\n")
    check(result.stage.len<=65536,"proxy.ingress","bounded nft transaction exceeded")
  check(dns==selected.dnsProtocols and secondaryDns==selected.secondaryDns.protocols,
    "proxy.ingress","missing independently authorized DNS family or protocol")
  result.stage.add(rule & "counter drop\n")
  check(result.stage.len<=65536,"proxy.ingress","bounded nft transaction exceeded")

proc tproxyBatchSelfTest*():bool =
  if not tunnelSlotSelfTest():return false
  var candidate:CandidateGeneration
  candidate.digest=repeat('a',64)
  candidate.veth.routing.mask=0x00ff0000'u32
  candidate.veth.routing.marks[rrIntercept]=0x00010000'u32
  candidate.veth.routing.marks[rrPacket]=0x00020000'u32
  candidate.veth.routing.marks[rrEgress]=0x00030000'u32
  candidate.veth.routing.marks[rrDirect]=0x00040000'u32
  candidate.dns.applicationAddress="10.203.0.1"
  candidate.firewall.zones= @[Zone(name:"public",kind:zmRemaining)]
  candidate.veth.routing.firstPort=20000
  candidate.veth.routing.lastPort=20010
  let backend=BackendStrategy(available:true,driver:dkTproxy,processes:2,workers:4)
  var selected=EffectiveCandidate(generation:candidate.digest,proxyPort:3129,
    dnsAddress:candidate.dns.applicationAddress)
  selected.transport.topology=Topology(kind:tkApplicationEgressHost,owner:okBroker,sharing:skLease)
  selected.transport.needsPrivateProxy=true
  for channel in {channelTcp, channelUdp}:
    selected.transport.profile.channels[channel].enabled=true
    selected.transport.selectedBackends[channel]=backend
  selected.transport.groups= @[EngineGroup(strategy:"parallel",channels:{channelTcp,channelUdp},backend:backend)]
  var plane=DataPlanePlan(privateProxy:true)
  plane.dispatch= @[DispatchGroup(group:0,channels:{channelTcp,channelUdp},listeners: @[20000,20001])]
  for i in 0..1:
    plane.processes.add(EngineProcess(group:0,ordinal:i,listenerPort:20000+i,
      channels:{channelTcp,channelUdp},backend:backend))
  let ingress=DispatchIngress(ifindex:7,ipv4Ready:true,ipv6Ready:true,
    ipv4:parseIpAddress("10.2.0.2"),ipv6:parseIpAddress("fd00::2"),seed:123)
  let multi=compileTproxyBatch(candidate,selected,plane,42,ingress)
  if multi.entries.len!=4 or multi.table!="mn_e_42" or
      "jhash ip saddr . ip daddr . tcp sport . tcp dport mod 2 seed 123" notin multi.stage or
      "jhash ip6 saddr . ip6 daddr . udp sport . udp dport mod 2 seed 123" notin multi.stage or
      "tproxy to :20001 meta mark set meta mark & 0xFF00FFFF | 0x00010000 accept" notin multi.stage or
      "add rule inet mn_e_42 tp_udp_6_p1 drop" notin multi.stage or
      "hook " in multi.stage:return false
  let dns=TupleCell(remote:Cidr(address:parseIpAddress(candidate.dns.applicationAddress),bits:32),
    protocol:fpUdp,endpoint:epManagedDns,ports: @[PortInterval(first:53,last:53)])
  let ordinary=TupleCell(remote:Cidr(address:parseIpAddress("192.0.2.0"),bits:24),
    protocol:fpTcp,ports: @[PortInterval(first:443,last:443)])
  selected.dnsProtocols={fpUdp}
  let projection=OutboundProjection(compiled:true,cells: @[cloneTupleCell(ordinary),cloneTupleCell(dns)])
  let gated=compilePrivateIngressBatch(candidate,selected,plane,42,ingress,projection)
  if gated.openGate!="add element inet mn_e_42 admission { 7 }\n" or
      gated.closeGate!="flush set inet mn_e_42 admission\n" or
      "hook prerouting priority -150; policy accept" notin gated.stage or
      "route_input { type filter hook input priority 0; policy drop; }" notin gated.stage or
      "route_output { type filter hook output priority 0; policy drop; }" notin gated.stage or
      "route_forward { type filter hook forward priority 0; policy drop; }" notin gated.stage or
      "ct original ip daddr 192.0.2.0/24 ct original proto-dst 443" notin gated.stage or
      "ip daddr 192.0.2.0/24 tcp dport 443 jump tp_tcp_4" notin gated.stage or
      "ip daddr 10.203.0.1/32 udp dport 53 meta mark set meta mark & 0xFF00FFFF | 0x00040000 accept" notin gated.stage or
      "add rule inet mn_e_42 ingress_policy counter drop" notin gated.stage:return false
  var missingDns=false
  try:discard compilePrivateIngressBatch(candidate,selected,plane,42,ingress,
    OutboundProjection(compiled:true,cells: @[cloneTupleCell(ordinary)]))
  except ValueError:missingDns=true
  if not missingDns:return false
  let prefix=parseUlaPrefix("fd123456789a\n")
  var only6=ingress
  only6.ipv4Ready=false
  only6.ipv6=ulaSlot(VethCatalog(maxLeases:1),prefix,usTransit,0).application
  var selected6=selected
  selected6.dnsAddress= $ulaDnsAddress(prefix)
  var dns6=cloneTupleCell(dns)
  dns6.remote=Cidr(address:ulaDnsAddress(prefix),bits:128)
  let projection6=OutboundProjection(compiled:true,cells: @[cloneTupleCell(dns6)])
  let gated6=compilePrivateIngressBatch(candidate,selected6,plane,42,only6,projection6)
  var both=selected
  both.secondaryDns=WorkloadDnsGrant(address:selected6.dnsAddress,port:1054,protocols:{fpUdp})
  var dual=only6
  dual.ipv4Ready=true
  let bothProjection=OutboundProjection(compiled:true,cells: @[cloneTupleCell(dns),cloneTupleCell(dns6)])
  let bothGates=compilePrivateIngressBatch(candidate,both,plane,42,dual,bothProjection)
  if ("ip6 daddr " & selected6.dnsAddress & "/128 udp dport 53 meta mark set meta mark & 0xFF00FFFF | 0x00040000 accept") notin bothGates.stage or
      "ip daddr 10.203.0.1/32 udp dport 53 meta mark set meta mark & 0xFF00FFFF | 0x00040000 accept" notin bothGates.stage:
    return false
  try:
    discard compilePrivateIngressBatch(candidate,both,plane,42,dual,projection)
    return false
  except ValueError:discard
  if "icmpv6 type 135" in gated6.stage or "icmpv6 type 136" in gated6.stage:return false
  candidate.firewall.neighborDiscovery=true
  let ndp6=compilePrivateIngressBatch(candidate,selected6,plane,42,only6,projection6)
  let ndpPrefix="add rule inet mn_e_42 ingress_policy meta iif 7 meta iif @admission "
  for predicate in nftNeighborPeer(only6.ipv6,ownedUlaPeer(only6.ipv6)):
    if (ndpPrefix & predicate & " accept\n") notin ndp6.stage:return false
  candidate.firewall.neighborDiscovery=false
  if gated6.entries.len!=2 or
      ("ip6 daddr " & selected6.dnsAddress & "/128 udp dport 53 meta mark set meta mark & 0xFF00FFFF | 0x00040000 accept") notin gated6.stage or
      " jump tp_udp_6\n" in gated6.stage or "tp_udp_4" in gated6.stage:return false
  var wrong6=cloneTupleCell(dns6)
  wrong6.remote.address=parseIpAddress("fd12:3456:789b:c000::53")
  var wrongSelection=selected6
  wrongSelection.dnsAddress= $wrong6.remote.address
  var rejected6=false
  try:discard compilePrivateIngressBatch(candidate,wrongSelection,plane,42,only6,
    OutboundProjection(compiled:true,cells: @[move(wrong6)]))
  except ValueError:rejected6=true
  if not rejected6:return false
  rejected6=false
  try:discard compilePrivateIngressBatch(candidate,selected,plane,42,only6,projection6)
  except ValueError:rejected6=true
  if not rejected6:return false
  # The packet backend has a distinct routing mark and no transparent
  # listener. It must not be sent to a different engine or directly to H.
  let packet=BackendStrategy(available:true,driver:dkTunnel,processes:1)
  var mixed=DataPlanePlan(privateProxy:true)
  mixed.dispatch= @[DispatchGroup(group:0,channels:{channelTcp},listeners: @[20000,20001])]
  for i in 0..1:
    mixed.processes.add(EngineProcess(group:0,ordinal:i,listenerPort:20000+i,
      channels:{channelTcp},backend:backend))
  mixed.processes.add(EngineProcess(group:1,ordinal:0,backend:packet,channels:{channelUdp}))
  var mixedSelection=selected
  mixedSelection.transport.groups= @[EngineGroup(strategy:"parallel",channels:{channelTcp},backend:backend),
    EngineGroup(strategy:"packet",channels:{channelUdp},backend:packet)]
  mixedSelection.transport.selectedBackends[channelUdp]=packet
  let datagram=TupleCell(remote:Cidr(address:parseIpAddress("198.51.100.0"),bits:24),
    protocol:fpUdp,ports: @[PortInterval(first:443,last:443)])
  let mixedBatch=compilePrivateIngressBatch(candidate,mixedSelection,mixed,42,ingress,
    OutboundProjection(compiled:true,cells: @[cloneTupleCell(ordinary),cloneTupleCell(datagram),cloneTupleCell(dns)]))
  if "ip daddr 198.51.100.0/24 udp dport 443 meta mark set meta mark & 0xFF00FFFF | 0x00020000 accept" notin mixedBatch.stage or
      "tp_udp_4" in mixedBatch.stage:return false
  var single=plane
  single.dispatch[0].listeners.setLen(1)
  single.processes.setLen(1)
  selected.transport.groups[0].backend.processes=1
  let one=compileTproxyBatch(candidate,selected,single,42,ingress)
  if "jhash" in one.stage or "tproxy to :20000" notin one.stage:return false
  single.dispatch[0].listeners[0]=3129
  var rejected=false
  try:discard compileTproxyBatch(candidate,selected,single,42,ingress)
  except ValueError:rejected=true
  rejected

type
  ForwardCacheState* = enum
    fcNotRequested,fcHostLocal,fcNoPrivateRouter,fcGlobalDisabled,
    fcGlobalRestricted,fcNoAuthorizedTuple,fcStaged,fcSharedHostBoundary
  RoutedIngress* = object
    lease*: uint64
    appIndex*,uplinkIndex*: int
    appName*,uplinkName*: string
    ipv4Ready*,ipv6Ready*: bool
    applicationIpv4*,routerIpv4*,applicationIpv6*,routerIpv6*: IpAddress
  PrivateNftCgroupScope* = object
    path*:string
    id*:uint64
  PrivateNftScopes* = object
    proxy*,probe*:PrivateNftCgroupScope
    engines*:seq[PrivateNftCgroupScope] # same immutable order as DataPlanePlan.processes
  RoutedFirewallBatch* = object
    table*,marker*,stage*,policyChain*,openGate*,closeGate*,retireCache*: string
    requested*: set[ChannelKind]
    cache*: array[ChannelKind,ForwardCacheState]
    cacheFamilies*: array[ChannelKind,set[IpAddressFamily]]
    cachePresent*,interceptOnly*: bool
    # Startup and live services independently own lo and the H-facing
    # link, never A. The ordinary admission set owns the payload path.
    # A staged fence is not a qualified production forwarding owner.
    startupOnly*:bool
    startupProxyUid*,startupProbeUid*,liveTproxyUid*,liveTunnelUid*:uint32
    privateScopes*:PrivateNftScopes
    tunnelName*:string
    startupProjection*,liveProxyProjection*:OutboundProjection
    startupOpenGate*,startupCloseGate*,serviceOpenGate*,serviceCloseGate*:string
    dnsProtocols*:set[WireProtocol]
    dnsAddress*:string
    secondaryDns*:WorkloadDnsGrant
    ingress*: RoutedIngress
    earlyPriority*,cachePriority*: int
    flowCeiling*,newPacketRate*:int64
    tcpFlowCeiling*,udpFlowCeiling*:int64
    stateObjectsPerFlow*:int
    cacheCounters*: bool
    cacheTcpTimeoutSeconds*,cacheUdpTimeoutSeconds*:int

proc cloneRoutedIngress*(src: RoutedIngress): RoutedIngress =
  RoutedIngress(
    lease: src.lease,
    appIndex: src.appIndex,
    uplinkIndex: src.uplinkIndex,
    appName: src.appName,
    uplinkName: src.uplinkName,
    ipv4Ready: src.ipv4Ready,
    ipv6Ready: src.ipv6Ready,
    applicationIpv4: src.applicationIpv4,
    routerIpv4: src.routerIpv4,
    applicationIpv6: src.applicationIpv6,
    routerIpv6: src.routerIpv6)

proc cloneRoutedFirewallBatch*(src: RoutedFirewallBatch): RoutedFirewallBatch =
  RoutedFirewallBatch(
    table: src.table,
    marker: src.marker,
    stage: src.stage,
    policyChain: src.policyChain,
    openGate: src.openGate,
    closeGate: src.closeGate,
    retireCache: src.retireCache,
    requested: src.requested,
    cache: src.cache,
    cacheFamilies: src.cacheFamilies,
    cachePresent: src.cachePresent,
    interceptOnly: src.interceptOnly,
    startupOnly: src.startupOnly,
    startupProxyUid: src.startupProxyUid,
    startupProbeUid: src.startupProbeUid,
    liveTproxyUid: src.liveTproxyUid,
    liveTunnelUid: src.liveTunnelUid,
    privateScopes: src.privateScopes,
    tunnelName: src.tunnelName,
    startupProjection: cloneOutboundProjection(src.startupProjection),
    liveProxyProjection: cloneOutboundProjection(src.liveProxyProjection),
    startupOpenGate: src.startupOpenGate,
    startupCloseGate: src.startupCloseGate,
    serviceOpenGate: src.serviceOpenGate,
    serviceCloseGate: src.serviceCloseGate,
    dnsProtocols: src.dnsProtocols,
    dnsAddress: src.dnsAddress,
    secondaryDns: src.secondaryDns,
    ingress: cloneRoutedIngress(src.ingress),
    earlyPriority: src.earlyPriority,
    cachePriority: src.cachePriority,
    flowCeiling: src.flowCeiling,
    newPacketRate: src.newPacketRate,
    tcpFlowCeiling: src.tcpFlowCeiling,
    udpFlowCeiling: src.udpFlowCeiling,
    stateObjectsPerFlow: src.stateObjectsPerFlow,
    cacheCounters: src.cacheCounters,
    cacheTcpTimeoutSeconds: src.cacheTcpTimeoutSeconds,
    cacheUdpTimeoutSeconds: src.cacheUdpTimeoutSeconds)

proc safeLinkName(name:string):bool =
  name.len in 1..15 and name!="lo" and name.allCharsInSet({'a'..'z','0'..'9','-','_'})

proc privateIngressReceiptBatch*(batch:sink TproxyBatch; ingress:sink RoutedIngress;
                                 generation:string):RoutedFirewallBatch =
  ## Bind the interception-only compiler output to the same exact E
  ## interface/namespace inventory used by the native nft receipt owner.
  ## This object must never be treated as a full forwarding firewall.
  check(ingress.lease!=0 and generation.len==64 and
    generation.allCharsInSet({'0'..'9','a'..'f'}) and
    batch.table=="mn_e_" & $ingress.lease and
    batch.marker=="labwc-managed-intercept-v2:" & generation & ":" & $ingress.lease and
    ingress.appIndex in 1..int(high(int32)) and ingress.uplinkIndex in 1..int(high(int32)) and
    ingress.appIndex!=ingress.uplinkIndex and safeLinkName(ingress.appName) and
    safeLinkName(ingress.uplinkName) and ingress.appName!=ingress.uplinkName and
    batch.ingress.ifindex==ingress.appIndex and
    batch.ingress.ipv4Ready==ingress.ipv4Ready and batch.ingress.ipv6Ready==ingress.ipv6Ready and
    (ingress.ipv4Ready or ingress.ipv6Ready) and
    (not ingress.ipv4Ready or batch.ingress.ipv4==ingress.applicationIpv4) and
    (not ingress.ipv6Ready or batch.ingress.ipv6==ingress.applicationIpv6) and
    batch.stage.len in 1..65536 and
    batch.openGate=="add element inet " & batch.table & " admission { " & $ingress.appIndex & " }\n" and
    batch.closeGate=="flush set inet " & batch.table & " admission\n",
    "proxy.ingress","interception batch does not identify the reserved router")
  result=RoutedFirewallBatch(table:move(batch.table),marker:move(batch.marker),stage:move(batch.stage),
    policyChain:"ingress_policy",openGate:move(batch.openGate),closeGate:move(batch.closeGate),
    ingress:ensureMove(ingress),interceptOnly:true)

proc cacheRequested(selected:EffectiveCandidate; channel:ChannelKind):bool =
  requested(selected.transport.profile.flowtable,channel)

proc flowtableIntent*(candidate:CandidateGeneration; selected:EffectiveCandidate):RoutedFirewallBatch =
  ## Classify the request independently of transport admission. Only an
  ## exclusive pure-forwarding E can acquire a software cache. A source
  ## intent never certifies a tuple, kernel object or open traffic gate.
  let flow=candidate.firewall.flowtable
  for channel in {channelTcp, channelUdp}:
    if not cacheRequested(selected,channel):continue
    result.requested.incl(channel)
    check(selected.transport.profile.channels[channel].enabled,
      "firewall.flowtable","requested cache on disabled channel")
    if selected.transport.topology.kind==tkHost:
      result.cache[channel]=fcHostLocal
    elif selected.transport.topology.kind==tkApplicationHost:
      # H owns the authoritative forward/local/NAT hooks and quota.
      # A cache in that same namespace would skip the mandatory H
      # forward path. No second E is created to satisfy a preference.
      result.cache[channel]=fcSharedHostBoundary
    elif selected.transport.topology.kind!=tkApplicationEgressHost or
        selected.transport.topology.owner!=okBroker or
        selected.transport.topology.sharing!=skLease or
        selected.transport.needsPrivateProxy or
        selected.transport.selectedBackends[channel].driver!=dkDirect:
      result.cache[channel]=fcNoPrivateRouter
    elif not flow.enabled:
      result.cache[channel]=fcGlobalDisabled
    elif (channel==channelTcp and not flow.tcp) or
        (channel==channelUdp and not flow.udp) or
        fdOutbound notin flow.directions or not candidate.firewall.establishedReplies or
        (not flow.ipv4 and not flow.ipv6) or flow.zones.len==0:
      result.cache[channel]=fcGlobalRestricted
    else:
      result.cache[channel]=fcNoAuthorizedTuple

proc routedCacheCellEligible(candidate:CandidateGeneration; intent:RoutedFirewallBatch;
                             cell:TupleCell; ipv4,ipv6:bool):bool =
  # A single predicate drives pre-mutation journal intents and the
  # actual flow-add subset. Service, local and interception traffic
  # cannot acquire a cache object through a broad zone allowance.
  if cell.endpoint!=epNone or cell.protocol notin {fpTcp,fpUdp} or
      cell.ports.len==0 or cell.zone notin 0..<candidate.firewall.zones.len:return false
  let channel=if cell.protocol==fpTcp:channelTcp else:channelUdp
  let family=cell.remote.address.family
  let flow=candidate.firewall.flowtable
  intent.cache[channel] in {fcNoAuthorizedTuple,fcStaged} and
    candidate.firewall.zones[cell.zone].kind notin {zmOwnedEndpoint,zmNamespaceLoopback,zmHostAddresses} and
    cell.zone in flow.zones and candidate.firewall.establishedReplies and
    (if family==IpAddressFamily.IPv4:ipv4 and flow.ipv4 else:ipv6 and flow.ipv6)

proc routedCacheRequestedForProjection*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                                         projection:OutboundProjection; ipv4,ipv6:bool):bool =
  check(candidate.digest==selected.generation and projection.isCompiled,
    "firewall.flowtable","unqualified cache intent projection")
  let intent=flowtableIntent(candidate,selected)
  for cell in projection.cells:
    if routedCacheCellEligible(candidate,intent,cell,ipv4,ipv6):return true
  false

proc flowtablePolicyJson*(candidate:CandidateGeneration):JsonNode =
  let flow=candidate.firewall.flowtable
  var zones=newJArray()
  for zone in flow.zones:
    check(zone in 0..<candidate.firewall.zones.len,"firewall.flowtable","invalid cache zone")
    zones.add(%candidate.firewall.zones[zone].name)
  var directions=newJArray()
  for direction in flow.directions:
    directions.add(%(if direction==fdOutbound:"outbound" else:"inbound"))
  %*{"enabled":flow.enabled,"driver":"nftables","hardware_offload":false,
    "ipv4":flow.ipv4,"ipv6":flow.ipv6,"tcp":flow.tcp,"udp":flow.udp,
    "zones":zones,"directions":directions,"counters":flow.counters,
    "require_assured":flow.requireAssured,"ingress_priority":flow.ingressPriority,
    "early_gate_priority":flow.earlyGatePriority,"tcp_timeout_seconds":flow.tcpTimeoutSeconds,
    "udp_timeout_seconds":flow.udpTimeoutSeconds,"ingress_filter": $flow.ingressFilter}

proc forwardingCacheJson*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                          batch=default(RoutedFirewallBatch); qualified=false; opened=false;
                          cachePresent=false):JsonNode =
  ## The active caller supplies a receipt only after independently
  ## requalifying the H and E gates and exact kernel object inventory.
  ## Desired configuration and ineligible topologies cannot claim a cache.
  let intent=flowtableIntent(candidate,selected)
  let hasBatch=qualified and batch.stage.len>0 and not batch.interceptOnly
  if hasBatch:
    check(batch.requested==intent.requested and (not cachePresent or batch.cachePresent) and
      (not opened or cachePresent==batch.cachePresent),"firewall.flowtable","cache receipt changed")
  else:
    check(not cachePresent,"firewall.flowtable","cache without qualified private forwarding owner")
  let request=selected.transport.profile.flowtable
  var channels=newJObject()
  for channel in {channelTcp, channelUdp}:
    let state=if hasBatch:batch.cache[channel] else:intent.cache[channel]
    let reason=case state
      of fcNotRequested:"not_requested"
      of fcHostLocal:"host_local"
      of fcNoPrivateRouter:"no_qualified_private_router"
      of fcSharedHostBoundary:"shared_host_forward_enforcement_required"
      of fcGlobalDisabled:"global_disabled"
      of fcGlobalRestricted:"global_restricted"
      of fcNoAuthorizedTuple:
        if hasBatch:"no_authorized_tuple" else:"awaiting_tuple_qualification"
      of fcStaged:
        if not cachePresent:"retired_closed"
        elif opened:"active" else:"staged_closed"
    let families=if cachePresent:(if hasBatch:batch.cacheFamilies[channel] else:intent.cacheFamilies[channel]) else:{}
    channels[(if channel==channelTcp:"tcp" else:"udp")]= %*{
      "state":reason,"ipv4":IpAddressFamily.IPv4 in families,
      "ipv6":IpAddressFamily.IPv6 in families}
  %*{"requested":{"enabled":request.enabled,"tcp":request.tcp,"udp":request.udp},
    "runtime_qualified":qualified,"software_flowtable_present":hasBatch and cachePresent,
    "cache_admission_open":hasBatch and cachePresent and opened,"channels":channels,
    "verified_cache_contract":(if hasBatch and cachePresent: %*{
      "mechanism":"nftables_software","hardware_offload":false,"counters":batch.cacheCounters,
      "tcp_timeout_seconds":batch.cacheTcpTimeoutSeconds,"udp_timeout_seconds":batch.cacheUdpTimeoutSeconds,
      "ingress_priority":batch.cachePriority,"early_gate_priority":batch.earlyPriority,
      "interfaces":[batch.ingress.appName,batch.ingress.uplinkName],
      "state_objects_per_flow":batch.stateObjectsPerFlow,"logical_flow_ceiling":batch.flowCeiling,
      "tcp_flow_ceiling":batch.tcpFlowCeiling,"udp_association_ceiling":batch.udpFlowCeiling,
      "new_state_packet_rate_ceiling":batch.newPacketRate}
      else:newJNull()),"observed_cache_hits":newJNull()}

proc hostLocalCellAllowed*(candidate:CandidateGeneration; cell:TupleCell):bool =
  if cell.endpoint!=epNone or cell.protocol notin {fpTcp,fpUdp}:return false
  let ip=cell.remote.address
  if ip.family==IpAddressFamily.IPv4:
    if cell.remote.bits!=32:return false
    let address=ip.address_v4
    return address[0]!=0 and address[0]!=127 and address[0]<224 and
      not containsIpv4(candidate.veth.hostPool,$ip) and
      not containsIpv4(candidate.veth.transitPool,$ip)
  # Link-local destinations also require a scope/interface identity.
  # Neither an address-only host inventory nor an ordinary tuple can
  # authorize them. Mapped addresses use the IPv4 projection.
  cell.remote.bits==128 and validDispatchSource(ip,IpAddressFamily.IPv6) and
    not (ip.address_v6[0]==0xfe'u8 and (ip.address_v6[1] and 0xc0'u8)==0x80'u8)


proc workloadFlowCeilings*(budget:ResourceBudget; stateObjects:int):tuple[total,tcp,udp:int64] =
  ## One logical transport-flow partition of the exact lease budget.
  ## Sockets alone cannot bound the number of unconnected UDP peers.
  ## Conntrack and cache objects are charged separately from logical
  ## sessions. Never duplicate a cap for each address family or path.
  check(stateObjects in 1..3 and budget[capFlows] in 1'i64..int64(high(uint32)) and
    budget[capSessions] in 1'i64..int64(high(uint32)) and
    budget[capTcpSessions] in 0'i64..int64(high(uint32)) and
    budget[capUdpAssociations] in 0'i64..int64(high(uint32)),
    "firewall.quota","invalid transport-flow reservation")
  result.total=min(budget[capFlows] div int64(stateObjects),budget[capSessions])
  result.tcp=min(result.total,budget[capTcpSessions])
  result.udp=min(result.total,budget[capUdpAssociations])
  result.total=min(result.total,result.tcp+result.udp)
  check(result.total>0,"firewall.quota","no logical transport-flow capacity")

proc compileRoutedFirewall*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                             projection:OutboundProjection; ingress:RoutedIngress;
                             reservation:ResourceBudget):RoutedFirewallBatch =
  ## One software forwarding cache per exclusive, owned E router. No
  ## kernel object is created for H-local sockets, ordinary A-H, or a
  ## proxy path. The private forward hook defaults to deny. Its only
  ## ordinary data grants traverse the common lease quota, then the
  ## optional cache candidate chain. The independent H enforcement and
  ## service/control policy are still mandatory before opening either gate.
  check(candidate.digest==selected.generation and candidate.digest.len==64 and
    candidate.digest.allCharsInSet({'0'..'9','a'..'f'}),
    "firewall.flowtable","generation mismatch")
  result=flowtableIntent(candidate,selected)
  let flow=candidate.firewall.flowtable
  if selected.transport.topology.kind!=tkApplicationEgressHost or
      selected.transport.topology.owner!=okBroker or
      selected.transport.topology.sharing!=skLease or
      selected.transport.needsPrivateProxy:return
  var direct:set[ChannelKind]
  for channel in {channelTcp, channelUdp}:
    if selected.transport.profile.channels[channel].enabled and
        selected.transport.selectedBackends[channel].driver==dkDirect:
      direct.incl(channel)
  if direct=={}:return
  check(projection.isCompiled and ingress.lease!=0 and
    ingress.appIndex in 1..int(high(int32)) and ingress.uplinkIndex in 1..int(high(int32)) and
    ingress.appIndex!=ingress.uplinkIndex and safeLinkName(ingress.appName) and
    safeLinkName(ingress.uplinkName) and ingress.appName!=ingress.uplinkName and
    (ingress.ipv4Ready or ingress.ipv6Ready),"firewall.flowtable","incomplete router ownership")
  if ingress.ipv4Ready:
    check(validDispatchSource(ingress.applicationIpv4,IpAddressFamily.IPv4) and
      validDispatchSource(ingress.routerIpv4,IpAddressFamily.IPv4) and
      (ingress.applicationIpv4.address_v4[3] and 3'u8)==2'u8 and
      (ingress.routerIpv4.address_v4[3] and 3'u8)==2'u8 and
      ingress.applicationIpv4!=ingress.routerIpv4,
      "firewall.flowtable","missing or conflicting IPv4 router identities")
  if ingress.ipv6Ready:
    check(validDispatchSource(ingress.applicationIpv6,IpAddressFamily.IPv6) and
      validDispatchSource(ingress.routerIpv6,IpAddressFamily.IPv6),
      "firewall.flowtable","missing IPv6 link identities")
    discard ownedUlaPeer(ingress.applicationIpv6)
    discard ownedUlaPeer(ingress.routerIpv6)
    # Both segments belong to the same reserved slot in fixed ULA lanes.
    var expected=ingress.applicationIpv6
    check((expected.address_v6[6] and 0xc0'u8)==0x40'u8 and
      expected.address_v6[15]==2'u8,"firewall.flowtable","invalid A transit lane")
    expected.address_v6[6]=expected.address_v6[6] and 0x3f'u8
    check(expected==ingress.routerIpv6,"firewall.flowtable","unrelated E uplink address")
  check(flow.earlyGatePriority<flow.ingressPriority,
    "firewall.flowtable","early gate must precede forwarding cache")
  check(reservation[capFlows] in 1'i64..int64(high(uint32)) and
    reservation[capNewSessions] in 1'i64..int64(high(uint32)),
    "firewall.flowtable","missing or unrepresentable lease quota")
  result.newPacketRate=reservation[capNewSessions]
  result.ingress=cloneRoutedIngress(ingress)
  result.earlyPriority=flow.earlyGatePriority
  result.cachePriority=flow.ingressPriority
  result.cacheCounters=flow.counters
  result.table="mn_r_" & $ingress.lease
  result.marker="labwc-managed-route-v2:" & candidate.digest & ":" & $ingress.lease
  result.policyChain="route_policy"
  let table=" inet " & result.table & " "
  result.stage="create table inet " & result.table & " { comment \"" & result.marker & "\"; }\n"
  result.stage.add("create set" & table & "admission { type iface_index; }\n")
  result.openGate="add element" & table & "admission { " & $ingress.appIndex & ", " &
    $ingress.uplinkIndex & " }\n"
  result.closeGate="flush set" & table & "admission\n"
  for side in 0..1:
    let name=if side==0:ingress.appName else:ingress.uplinkName
    let index=if side==0:ingress.appIndex else:ingress.uplinkIndex
    let chain=if side==0:"early_app" else:"early_uplink"
    result.stage.add("create chain" & table & chain &
      " { type filter hook ingress device \"" & name & "\" priority " &
      $flow.earlyGatePriority & "; policy drop; }\n")
    # Open only the exact ingress interfaces. TCP/UDP cached paths are
    # source/destination fenced even when they skip E's forward hook.
    # Other protocols cannot hit this cache and proceed to the mandatory
    # independent classic control/ICMP/NDP policy (not compiled here).
    let scope="meta iif " & $index & " meta iif @admission "
    result.stage.add("add rule" & table & chain & " " & scope &
      "meta l4proto != { tcp, udp } accept\n")
    for family in IpAddressFamily:
      let v4=family==IpAddressFamily.IPv4
      if (v4 and not ingress.ipv4Ready) or (not v4 and not ingress.ipv6Ready):continue
      let ip=if v4:"ip" else:"ip6"
      let address=if v4:ingress.applicationIpv4 else:ingress.applicationIpv6
      result.stage.add("add rule" & table & chain & " " & scope & ip &
        (if side==0:" saddr " else:" daddr ") & $address & " accept\n")
  result.stage.add("create chain" & table & result.policyChain & "\n")
  result.stage.add("create chain" & table & "route_quota\n")
  result.stage.add("create chain" & table & "route_aggregate\n")
  result.stage.add("create chain" & table & "route_pass\n")
  result.stage.add("create chain" & table &
    "route_forward { type filter hook forward priority 0; policy drop; }\n")
  # A direct E owns no service listener or local socket traffic.
  # Do not let an ordinary forwarded grant authorize E-local packets.
  for hook in ["input","output"]:
    result.stage.add("create chain" & table & "route_" & hook &
      " { type filter hook " & hook & " priority 0; policy drop; }\n")
  if ingress.ipv6Ready and candidate.firewall.neighborDiscovery:
    # NDP is a local link-control exchange, not a forwarded flow.
    # It never traverses route_quota or cache_candidates.
    let appGateway=ownedUlaPeer(ingress.applicationIpv6)
    let hostGateway=ownedUlaPeer(ingress.routerIpv6)
    for row in [(index:ingress.appIndex,local:appGateway,remote:ingress.applicationIpv6),
                (index:ingress.uplinkIndex,local:ingress.routerIpv6,remote:hostGateway)]:
      for predicate in nftNeighborPeer(row.remote,row.local):
        result.stage.add("add rule" & table & "route_input meta iif " & $row.index &
          " meta iif @admission " & predicate & " accept\n")
      for predicate in nftNeighborPeer(row.local,row.remote):
        result.stage.add("add rule" & table & "route_output meta oif " & $row.index &
          " meta oif @admission " & predicate & " accept\n")
  result.stage.add("add rule" & table & "route_forward jump " & result.policyChain & "\n")
  let rule="add rule" & table & result.policyChain & " "
  result.stage.add(rule & "ct status snat drop\n" & rule & "ct status dnat drop\n" &
    rule & "ct status expected drop\n")
  # Compile each family/protocol into one immutable concatenated interval
  # set rather than a linear rule walk for every packet. A separate cache
  # subset contains only ordinary, globally eligible, policy-allowed
  # tuples; it can never extend the ordinary allow set.
  type SetRows=object
    allow,cache:seq[string]
    related:seq[TupleCell]
  var rows:array[ChannelKind,array[IpAddressFamily,SetRows]]
  var dnsProtocols:array[IpAddressFamily,set[WireProtocol]]
  for cell in projection.cells:
    if cell.endpoint==epManagedDns:
      # Preserve the original application-facing DNS tuple across E.
      # Only H's exact frontend owner translates it. DNS is never a
      # forwarding-cache candidate and consumes the same E/H quota.
      let family=cell.remote.address.family
      let v4=family==IpAddressFamily.IPv4
      let secondary=selected.secondaryDns.protocols!={} and $cell.remote.address==selected.secondaryDns.address
      let address=if secondary:selected.secondaryDns.address else:selected.dnsAddress
      let allowed=if secondary:selected.secondaryDns.protocols else:selected.dnsProtocols
      check((if v4:ingress.ipv4Ready and $cell.remote.address==candidate.dns.applicationAddress
        else:ingress.ipv6Ready and ulaDnsMatches(ingress.applicationIpv6,cell.remote.address)) and
        cell.protocol in {fpTcp,fpUdp} and cell.protocol notin dnsProtocols[family] and
        $cell.remote.address==address and
        cell.remote.bits==(if v4:32 else:128) and
        cell.ports == @[PortInterval(first:hostStubPort,last:hostStubPort)] and
        cell.protocol in allowed,
        "firewall.flowtable","invalid routed DNS endpoint")
      dnsProtocols[family].incl(cell.protocol)
      continue
    check(cell.endpoint==epNone,"firewall.flowtable","unsupported service endpoint on routed path")
    let channel=case cell.protocol
      of fpTcp:channelTcp
      of fpUdp:channelUdp
      else:continue
    if channel notin direct:continue
    let family=cell.remote.address.family
    if (family==IpAddressFamily.IPv4 and not ingress.ipv4Ready) or
        (family==IpAddressFamily.IPv6 and not ingress.ipv6Ready):continue
    check(cell.zone in 0..<candidate.firewall.zones.len,
      "firewall.flowtable","invalid compiled zone")
    # A-local sockets never traverse E. H-local destinations traverse E
    # but must use H's separately qualified local policy, never its cache.
    let zone=candidate.firewall.zones[cell.zone].kind
    if zone in {zmOwnedEndpoint,zmNamespaceLoopback}:continue
    if zone==zmHostAddresses:
      check(hostLocalCellAllowed(candidate,cell),"firewall.flowtable","unsupported H-local routed tuple")
    elif family==IpAddressFamily.IPv6 and not candidate.veth.routing.ipv6Nat and
        not delegatedPrefixActive(candidate.veth.routing.delegatedIpv6):
      check(nativeUlaDestination(cell.remote),"firewall.flowtable",
        "untranslated ULA cannot authorize public IPv6 forwarding")
    let cacheable=routedCacheCellEligible(candidate,result,cell,ingress.ipv4Ready,ingress.ipv6Ready)
    for interval in cell.ports:
      let item= $cell.remote.address & "/" & $cell.remote.bits & " . " &
        nftPortIntervals([interval])
      rows[channel][family].allow.add(item)
      if cacheable:rows[channel][family].cache.add(item)
    if candidate.firewall.relatedErrors:
      rows[channel][family].related.add(cell)
    if cacheable and cell.ports.len>0:
      result.cache[channel]=fcStaged
      result.cacheFamilies[channel].incl(family)
      result.cachePresent=true
  for grant in workloadDnsGrants(selected):
    let family=parseIpAddress(grant.address).family
    check(dnsProtocols[family]==grant.protocols,
      "firewall.flowtable","routed managed DNS protocols not represented")
  result.dnsProtocols=selected.dnsProtocols
  result.secondaryDns=selected.secondaryDns
  if selected.dnsProtocols!={}:
    result.dnsAddress=selected.dnsAddress
  check(result.cachePresent==routedCacheRequestedForProjection(candidate,selected,projection,
    ingress.ipv4Ready,ingress.ipv6Ready),"firewall.flowtable","cache intent and actual compiler diverged")
  # limits.flows counts state objects, not logical connections. Every
  # routed connection needs an E and H conntrack entry. If any ordinary
  # tuple is cache-eligible, reserve a third object for EVERY possible
  # connection, including mixed cached/classic traffic. A shared
  # connlimit expression cannot safely predict the eventual mix.
  # Both independent H and E admission must use this same logical ceiling;
  # the full original reservation remains charged until exact retirement.
  result.stateObjectsPerFlow=if result.cachePresent:3 else:2
  let limits=workloadFlowCeilings(reservation,result.stateObjectsPerFlow)
  result.flowCeiling=limits.total
  result.tcpFlowCeiling=limits.tcp
  result.udpFlowCeiling=limits.udp
  # Count all authorized ordinary TCP/UDP tuples across both directions
  # and families in one private conntrack expression. Cache-eligible
  # traffic can skip this E hook only after an admitted established flow;
  # H must independently enforce its full policy/quotas on every hit.
  # The rate expression is a conservative new-state packet limit.
  result.stage.add("add rule" & table & "route_quota ct state new limit rate over " &
    $result.newPacketRate & "/second burst 1 packets drop\n")
  # Positive gates only. A failed/missing per-protocol conncount match
  # falls through to drop rather than bypassing an inverted predicate.
  # Use original protocol for RELATED errors and both packet directions.
  for row in [("tcp",result.tcpFlowCeiling),("udp",result.udpFlowCeiling)]:
    if row[1]>0:
      result.stage.add("add rule" & table & "route_quota ct original protocol " &
        row[0] & " ct count " & $row[1] & " jump route_aggregate\n")
  result.stage.add("add rule" & table & "route_quota drop\n")
  result.stage.add("add rule" & table & "route_aggregate ct count " &
    $result.flowCeiling & " jump route_pass\n")
  result.stage.add("add rule" & table & "route_aggregate drop\n")
  if result.cachePresent:
    result.cacheTcpTimeoutSeconds=flow.tcpTimeoutSeconds
    result.cacheUdpTimeoutSeconds=flow.udpTimeoutSeconds
    check(result.cacheTcpTimeoutSeconds>0 and result.cacheUdpTimeoutSeconds>0,
      "firewall.flowtable","missing authoritative private cache timeouts")
    check(flow.ingressFilter==ifNone,
      "firewall.flowtable","selected optional early filter lacks qualified native adapter")
    result.stage.add("create flowtable" & table & "forward_cache { hook ingress priority " &
      $flow.ingressPriority & "; devices = { \"" & ingress.appName & "\", \"" &
      ingress.uplinkName & "\" }; " & (if flow.counters:"counter; " else:"") & "}\n")
    # Caller closes both H and E gates and proves zero cache before
    # releasing any retired reservation. Never flush a host flowtable.
    result.stage.add("create chain" & table & "cache_candidates\n")
    result.stage.add("add rule" & table & "route_pass jump cache_candidates\n")
    result.retireCache="flush chain" & table & "cache_candidates\n"
  # Router-generated errors are local OUTPUT packets, not forwarded data.
  # Preserve the same conntrack exclusions even on that separate hook.
  let outputRule="add rule" & table & "route_output "
  if candidate.firewall.relatedErrors:
    result.stage.add(outputRule & "ct status snat drop\n" &
      outputRule & "ct status dnat drop\n" & outputRule & "ct status expected drop\n")
  for channel in {channelTcp, channelUdp}:
    let proto=if channel==channelTcp:"tcp" else:"udp"
    for family in IpAddressFamily:
      let data=rows[channel][family]
      if data.allow.len==0:continue
      let v4=family==IpAddressFamily.IPv4
      let ip=if v4:"ip" else:"ip6"
      let nf=if v4:"ipv4" else:"ipv6"
      let address=if v4:ingress.applicationIpv4 else:ingress.applicationIpv6
      let label=(if v4:"v4_" else:"v6_") & proto
      let allowed="allow_" & label
      let cached="cache_" & label
      let setType=(if v4:"ipv4_addr" else:"ipv6_addr") & " . inet_service"
      result.stage.add("create set" & table & allowed & " { type " & setType &
        "; flags interval,constant; elements = { " & data.allow.join(", ") & " }; }\n")
      if data.cache.len>0:
        result.stage.add("create set" & table & cached & " { type " & setType &
          "; flags interval,constant; elements = { " & data.cache.join(", ") & " }; }\n")
      let original="meta nfproto " & nf & " meta l4proto " & proto &
        " ct original " & ip & " saddr " & $address &
        " ct original " & ip & " daddr . ct original proto-dst @"
      let outgoing="meta iif " & $ingress.appIndex & " meta oif " & $ingress.uplinkIndex &
        " meta iif @admission " & ip & " saddr " & $address & " ct direction original "
      let reply="meta iif " & $ingress.uplinkIndex & " meta oif " & $ingress.appIndex &
        " meta iif @admission " & ip & " daddr " & $address & " ct direction reply "
      let actualOut=" " & ip & " daddr . " & proto & " dport @"
      let actualReply=" " & ip & " saddr . " & proto & " sport @"
      let qualified=" ct state established ct status seen-reply" &
        (if flow.requireAssured:" ct status assured" else:"")
      if data.cache.len>0:
        # route_pass is reached only after original/actual tuple policy
        # and the common quota. Only established bidirectional flows
        # may populate the cache; a failed add
        # cannot change ordinary authorization. No hardware offload.
        let cacheRule="add rule" & table & "cache_candidates "
        result.stage.add(cacheRule & outgoing & original & cached & actualOut & cached &
          qualified & " flow add @forward_cache\n")
        result.stage.add(cacheRule & reply & original & cached & actualReply & cached &
          qualified & " flow add @forward_cache\n")
      result.stage.add(rule & outgoing & original & allowed & actualOut & allowed &
        " ct state { new, established } jump route_quota\n")
      if candidate.firewall.establishedReplies:
        result.stage.add(rule & reply & original & allowed & actualReply & allowed &
          " ct state established ct status seen-reply jump route_quota\n")
      # Only RELATED errors for an authorized original transport tuple.
      # Never install a general RELATED accept or put errors in flow cache.
      for cell in data.related:
        let match=nftRelatedReply(address,cell)
        result.stage.add(rule & "meta iif " & $ingress.uplinkIndex &
          " meta oif " & $ingress.appIndex & " meta iif @admission " &
          match & " jump route_quota\n")
        result.stage.add(outputRule & "meta oif " & $ingress.appIndex &
          " meta oif @admission " & match & " jump route_quota\n")
  for grant in workloadDnsGrants(selected):
    let v4=parseIpAddress(grant.address).family==IpAddressFamily.IPv4
    let ip=if v4:"ip" else:"ip6"
    let nf=if v4:"ipv4" else:"ipv6"
    let source= $(if v4:ingress.applicationIpv4 else:ingress.applicationIpv6)
    for protocol in grant.protocols:
      let proto=if protocol==fpTcp:"tcp" else:"udp"
      let original=" meta nfproto " & nf & " meta l4proto " & proto &
        " ct original " & ip & " saddr " & source & " ct original " & ip & " daddr " &
        grant.address & " ct original proto-dst " & $hostStubPort
      result.stage.add(rule & "meta iif " & $ingress.appIndex & " meta oif " &
        $ingress.uplinkIndex & " meta iif @admission " & ip & " saddr " & source &
        " " & ip & " daddr " & grant.address & " " & proto & " dport " & $hostStubPort &
        " ct direction original" & original & " ct state { new, established } jump route_quota\n")
      # Explicit DNS replies use the same parent and quota even when
      # ordinary established replies are disabled.
      result.stage.add(rule & "meta iif " & $ingress.uplinkIndex & " meta oif " &
        $ingress.appIndex & " meta iif @admission " & ip & " daddr " & source &
        " " & ip & " saddr " & grant.address & " " & proto & " sport " & $hostStubPort &
        " ct direction reply" & original & " ct state established ct status seen-reply jump route_quota\n")
  result.stage.add("add rule" & table & "route_pass counter accept\n")
  if candidate.firewall.logDenied:
    result.stage.add(rule & "limit rate " & $candidate.firewall.logRate & "/second burst " &
      $candidate.firewall.logBurst & " packets log prefix \"mn route deny \"\n")
  result.stage.add(rule & "counter drop\n")
  check(result.stage.len<=65536,"firewall.flowtable","bounded nft transaction exceeded")

proc routedCacheRetirementCommand*(batch:RoutedFirewallBatch; handle:uint64):string =
  ## The immutable compiler supplies the chain flush; the native owner
  ## supplies the independently verified live handle. Never delete a
  ## flowtable by its reusable name or outside the reserved E table.
  check(batch.cachePresent and not batch.interceptOnly and handle!=0 and
    batch.ingress.lease!=0 and batch.table=="mn_r_" & $batch.ingress.lease and
    batch.retireCache=="flush chain inet " & batch.table & " cache_candidates\n",
    "firewall.flowtable","invalid private cache retirement receipt")
  batch.retireCache & "delete flowtable inet " & batch.table & " handle " & $handle & "\n"

proc routedFirewallSelfTest*():bool =
  var c:CandidateGeneration
  c.digest=repeat('a',64)
  c.firewall.zones= @[Zone(name:"public",kind:zmRemaining)]
  c.firewall.establishedReplies=true
  c.firewall.flowtable=FlowtablePolicy(enabled:true,ipv4:true,ipv6:true,tcp:true,udp:true,
    counters:true,requireAssured:true,ingressPriority:0,earlyGatePriority: -1,
    tcpTimeoutSeconds:30,udpTimeoutSeconds:60,zones: @[0],directions:{fdOutbound})
  var selected=EffectiveCandidate(generation:c.digest)
  selected.transport.topology=Topology(kind:tkApplicationEgressHost,owner:okBroker,sharing:skLease)
  for channel in {channelTcp, channelUdp}:
    selected.transport.profile.channels[channel].enabled=true
    selected.transport.selectedBackends[channel]=BackendStrategy(driver:dkDirect,available:true)
  selected.transport.profile.flowtable=FlowtableRequest(enabled:true,tcp:true,udp:false)
  let projection=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:parseIpAddress("203.0.113.0"),bits:24),zone:0,
      protocol:fpTcp,ports: @[PortInterval(first:443,last:443)]),
    TupleCell(remote:Cidr(address:parseIpAddress("203.0.113.0"),bits:24),zone:0,
      protocol:fpUdp,ports: @[PortInterval(first:3478,last:3479)])])
  let ingress=RoutedIngress(lease:1,appIndex:5,uplinkIndex:7,appName:"ae1",uplinkName:"eh1",
    ipv4Ready:true,applicationIpv4:parseIpAddress("10.0.0.2"),
    routerIpv4:parseIpAddress("10.0.1.2"))
  var reservation:ResourceBudget
  reservation[capFlows]=64
  reservation[capSessions]=64
  reservation[capTcpSessions]=64
  reservation[capUdpAssociations]=64
  reservation[capNewSessions]=16
  let tcp=compileRoutedFirewall(c,selected,projection,ingress,reservation)
  if not routedCacheRequestedForProjection(c,selected,projection,true,false) or
      routedCacheRequestedForProjection(c,selected,projection,false,true):return false
  var servicesOnly=cloneOutboundProjection(projection)
  for i in 0..<servicesOnly.cells.len:servicesOnly.cells[i].endpoint=epManagedDns
  if routedCacheRequestedForProjection(c,selected,servicesOnly,true,false):return false
  if not tcp.cachePresent or tcp.cacheTcpTimeoutSeconds!=30 or tcp.cacheUdpTimeoutSeconds!=60 or
      tcp.flowCeiling!=21 or tcp.stateObjectsPerFlow!=3 or
      tcp.newPacketRate!=16 or tcp.cache[channelTcp]!=fcStaged or
      tcp.cache[channelUdp]!=fcNotRequested or "cache_v4_udp" in tcp.stage or
      "allow_v4_udp" notin tcp.stage or "ct status seen-reply ct status assured flow add" notin tcp.stage or
      "priority -1; policy drop" notin tcp.stage or "flags offload" in tcp.stage or
      "route_policy jump cache_candidates" in tcp.stage or
      "route_forward { type filter hook forward priority 0; policy drop; }" notin tcp.stage or
      "route_forward jump route_policy" notin tcp.stage or
      "route_quota ct state new limit rate over 16/second burst 1 packets drop" notin tcp.stage or
      "route_quota ct original protocol tcp ct count 21 jump route_aggregate" notin tcp.stage or
      "route_quota ct original protocol udp ct count 21 jump route_aggregate" notin tcp.stage or
      "route_aggregate ct count 21 jump route_pass" notin tcp.stage or
      "route_pass jump cache_candidates" notin tcp.stage or
      "route_pass counter accept" notin tcp.stage or
      tcp.stage.count("ct count ")!=3 or tcp.stage.count("limit rate over ")!=1 or
      routedCacheRetirementCommand(tcp,29)!="flush chain inet mn_r_1 cache_candidates\ndelete flowtable inet mn_r_1 handle 29\n":return false
  try:
    discard routedCacheRetirementCommand(tcp,0)
    return false
  except ValueError:discard
  if "ct state related" in tcp.stage:return false
  c.firewall.relatedErrors=true
  let errors=compileRoutedFirewall(c,selected,projection,ingress,reservation)
  if "ip protocol 1 @th,0,16 { 768-783, 2816-2817, 3072-3074 } ip daddr 10.0.0.2 ct state related ct direction reply ct status confirmed ct original protocol tcp" notin errors.stage or
      "ct original ip daddr 203.0.113.0/24 ct original proto-dst 443 jump route_quota" notin errors.stage or
      "route_output meta oif 5 meta oif @admission" notin errors.stage or
      "route_output ct status expected drop" notin errors.stage or
      errors.stage.count("ct count ")!=3:return false
  for line in errors.stage.splitLines:
    if "cache_candidates" in line and "ct state related" in line:return false
  c.firewall.relatedErrors=false
  var dual=cloneRoutedIngress(ingress)
  dual.ipv6Ready=true
  dual.applicationIpv6=parseIpAddress("fd12:3456:789a:4000::2")
  dual.routerIpv6=parseIpAddress("fd12:3456:789a::2")
  c.firewall.neighborDiscovery=true
  let control=compileRoutedFirewall(c,selected,projection,dual,reservation)
  if "route_input meta iif 5 meta iif @admission" notin control.stage or
      "route_output meta oif 7 meta oif @admission" notin control.stage or
      "icmpv6 type 135" notin control.stage or "icmpv6 type 136" notin control.stage or
      control.stage.count("ct count ")!=3:return false
  for line in control.stage.splitLines:
    if "icmpv6 type" in line and ("route_input " notin line and "route_output " notin line):return false
  var native6Projection=cloneOutboundProjection(projection)
  native6Projection.cells = @[TupleCell(remote:Cidr(address:parseIpAddress("fd98:7654::1"),bits:128),
    protocol:fpTcp,zone:0,ports: @[PortInterval(first:443,last:443)])]
  let native6=compileRoutedFirewall(c,selected,native6Projection,dual,reservation)
  if "allow_v6_tcp" notin native6.stage:return false
  native6Projection.cells[0].remote.address=parseIpAddress("2001:db8::1")
  try:
    discard compileRoutedFirewall(c,selected,native6Projection,dual,reservation)
    return false
  except ValueError:discard
  c.veth.routing.ipv6Nat=true
  let translated6=compileRoutedFirewall(c,selected,native6Projection,dual,reservation)
  if "allow_v6_tcp" notin translated6.stage:return false
  c.veth.routing.ipv6Nat=false
  c.firewall.neighborDiscovery=false
  let deniedControl=compileRoutedFirewall(c,selected,projection,dual,reservation)
  if "icmpv6 type 135" in deniedControl.stage or "icmpv6 type 136" in deniedControl.stage:return false
  dual.routerIpv6=parseIpAddress("fd12:3456:789a:1::2")
  try:
    discard compileRoutedFirewall(c,selected,projection,dual,reservation)
    return false
  except ValueError:discard
  selected.transport.profile.flowtable=FlowtableRequest(enabled:true,tcp:false,udp:true)
  let udp=compileRoutedFirewall(c,selected,projection,ingress,reservation)
  if not udp.cachePresent or udp.flowCeiling!=21 or udp.stateObjectsPerFlow!=3 or
      "cache_v4_tcp" in udp.stage or "allow_v4_tcp" notin udp.stage:return false
  var tooSmall=reservation
  tooSmall[capFlows]=2
  try:
    discard compileRoutedFirewall(c,selected,projection,ingress,tooSmall)
    return false
  except ValueError:discard
  c.firewall.flowtable.enabled=false
  let classic=compileRoutedFirewall(c,selected,projection,ingress,reservation)
  if classic.cachePresent or classic.flowCeiling!=32 or classic.stateObjectsPerFlow!=2 or
      "flow add" in classic.stage or "allow_v4_udp" notin classic.stage or
      classic.cache[channelUdp]!=fcGlobalDisabled or
      "route_aggregate ct count 32 jump route_pass" notin classic.stage:return false
  var asymmetric=reservation
  asymmetric[capSessions]=12
  asymmetric[capTcpSessions]=5
  asymmetric[capUdpAssociations]=7
  let constrained=compileRoutedFirewall(c,selected,projection,ingress,asymmetric)
  if constrained.flowCeiling!=12 or constrained.tcpFlowCeiling!=5 or constrained.udpFlowCeiling!=7 or
      "route_quota ct original protocol tcp ct count 5 jump route_aggregate" notin constrained.stage or
      "route_quota ct original protocol udp ct count 7 jump route_aggregate" notin constrained.stage or
      "route_aggregate ct count 12 jump route_pass" notin constrained.stage:return false
  let one=compileRoutedFirewall(c,selected,projection,ingress,tooSmall)
  if one.flowCeiling!=1 or one.stateObjectsPerFlow!=2:return false
  tooSmall[capFlows]=1
  try:
    discard compileRoutedFirewall(c,selected,projection,ingress,tooSmall)
    return false
  except ValueError:discard
  try:
    discard compileRoutedFirewall(c,selected,projection,ingress,default(ResourceBudget))
    return false
  except ValueError:discard
  c.dns.applicationAddress="10.0.2.3"
  c.firewall.flowtable.enabled=true
  selected.dnsAddress=c.dns.applicationAddress
  selected.dnsProtocols={fpTcp,fpUdp}
  var withDns=cloneOutboundProjection(projection)
  for protocol in selected.dnsProtocols:
    withDns.cells.add(TupleCell(remote:Cidr(address:parseIpAddress(c.dns.applicationAddress),bits:32),
      endpoint:epManagedDns,protocol:protocol,zone:0,
      ports: @[PortInterval(first:hostStubPort,last:hostStubPort)]))
  let dns=compileRoutedFirewall(c,selected,withDns,ingress,reservation)
  if dns.dnsProtocols!=selected.dnsProtocols or dns.dnsAddress!="10.0.2.3" or
      "ip daddr 10.0.2.3 tcp dport 53 ct direction original" notin dns.stage or
      "ip saddr 10.0.2.3 udp sport 53 ct direction reply" notin dns.stage:return false
  c.firewall.establishedReplies=false
  let explicitOnly=compileRoutedFirewall(c,selected,withDns,ingress,reservation)
  if explicitOnly.cachePresent or "ip saddr 10.0.2.3 udp sport 53 ct direction reply" notin explicitOnly.stage:return false
  for line in explicitOnly.stage.splitLines:
    if "ct direction reply" in line and "ct state established" in line and "10.0.2.3" notin line:return false
  c.firewall.establishedReplies=true
  for line in dns.stage.splitLines:
    if "cache_candidates" in line and "10.0.2.3" in line:return false
    if "create set" in line and "10.0.2.3" in line:return false
  try:
    discard compileRoutedFirewall(c,selected,projection,ingress,reservation)
    return false
  except ValueError:discard
  selected.dnsProtocols={}
  selected.transport.profile.flowtable=FlowtableRequest(enabled:true,tcp:true,udp:true)
  var only6=cloneRoutedIngress(ingress)
  only6.ipv4Ready=false
  only6.ipv6Ready=true
  only6.applicationIpv6=parseIpAddress("fd12:3456:789a:4000::2")
  only6.routerIpv6=parseIpAddress("fd12:3456:789a::2")
  let projection6=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:parseIpAddress("fd98:7654::1"),bits:128),zone:0,
      protocol:fpTcp,ports: @[PortInterval(first:443,last:443)]),
    TupleCell(remote:Cidr(address:parseIpAddress("fd98:7654::2"),bits:128),zone:0,
      protocol:fpUdp,ports: @[PortInterval(first:3478,last:3478)])])
  let accelerated6=compileRoutedFirewall(c,selected,projection6,only6,reservation)
  selected.dnsAddress= $ulaDnsAddress(parseUlaPrefix("fd123456789a\n"))
  selected.dnsProtocols={fpTcp,fpUdp}
  var withDns6=cloneOutboundProjection(projection6)
  for protocol in selected.dnsProtocols:
    withDns6.cells.add(TupleCell(remote:Cidr(address:parseIpAddress(selected.dnsAddress),bits:128),
      endpoint:epManagedDns,protocol:protocol,zone:0,
      ports: @[PortInterval(first:53,last:53)]))
  let dns6=compileRoutedFirewall(c,selected,withDns6,only6,reservation)
  if dns6.dnsAddress!=selected.dnsAddress or dns6.dnsProtocols!=selected.dnsProtocols or
      "ip6 daddr fd12:3456:789a:c000::53 tcp dport 53 ct direction original" notin dns6.stage or
      "ip6 saddr fd12:3456:789a:c000::53 udp sport 53 ct direction reply" notin dns6.stage or
      "ct original ip6 saddr fd12:3456:789a:4000::2" notin dns6.stage or
      dns6.flowCeiling!=accelerated6.flowCeiling:return false
  for line in dns6.stage.splitLines:
    if ("cache_candidates" in line or "create set" in line) and selected.dnsAddress in line:return false
  var dualStack=cloneRoutedIngress(only6)
  dualStack.ipv4Ready=true
  var both=selected
  both.secondaryDns=WorkloadDnsGrant(address:selected.dnsAddress,port:5300,protocols:{fpTcp,fpUdp})
  both.dnsAddress=c.dns.applicationAddress
  var dualProjection=cloneOutboundProjection(withDns6)
  for protocol in both.dnsProtocols:
    dualProjection.cells.add(TupleCell(remote:Cidr(address:parseIpAddress(both.dnsAddress),bits:32),
      endpoint:epManagedDns,protocol:protocol,zone:0,
      ports: @[PortInterval(first:53,last:53)]))
  let dualDns=compileRoutedFirewall(c,both,dualProjection,dualStack,reservation)
  if dualDns.secondaryDns!=both.secondaryDns or dualDns.flowCeiling!=dns6.flowCeiling or
      "ip daddr 10.0.2.3 tcp dport 53 ct direction original" notin dualDns.stage or
      "ip6 daddr fd12:3456:789a:c000::53 tcp dport 53 ct direction original" notin dualDns.stage:
    return false
  for line in dualDns.stage.splitLines:
    if ("cache_candidates" in line or "create set" in line) and
        (both.dnsAddress in line or both.secondaryDns.address in line):return false
  withDns6.cells[^1].remote.address=parseIpAddress("fd12:3456:789b:c000::53")
  try:
    discard compileRoutedFirewall(c,selected,withDns6,only6,reservation)
    return false
  except ValueError:discard
  selected.dnsAddress=c.dns.applicationAddress
  selected.dnsProtocols={}
  if not accelerated6.cachePresent or accelerated6.flowCeiling!=21 or
      accelerated6.cacheFamilies[channelTcp]!={IpAddressFamily.IPv6} or
      accelerated6.cacheFamilies[channelUdp]!={IpAddressFamily.IPv6} or
      "cache_v6_tcp" notin accelerated6.stage or "cache_v6_udp" notin accelerated6.stage or
      "cache_v4_" in accelerated6.stage or "allow_v4_" in accelerated6.stage or
      accelerated6.stage.count("create flowtable ")!=1:return false
  let sourceReport=forwardingCacheJson(c,selected)
  let activeReport=forwardingCacheJson(c,selected,accelerated6,true,true,true)
  let retiredReport=forwardingCacheJson(c,selected,accelerated6,true,false,false)
  if retiredReport["software_flowtable_present"].getBool or
      retiredReport["cache_admission_open"].getBool or
      retiredReport["verified_cache_contract"].kind!=JNull or
      retiredReport["channels"]["tcp"]["state"].getStr!="retired_closed" or
      retiredReport["channels"]["tcp"]["ipv6"].getBool:return false
  if sourceReport["software_flowtable_present"].getBool or
      sourceReport["channels"]["tcp"]["state"].getStr!="awaiting_tuple_qualification" or
      not activeReport["cache_admission_open"].getBool or
      activeReport["verified_cache_contract"]["tcp_timeout_seconds"].getInt!=30 or
      activeReport["verified_cache_contract"]["logical_flow_ceiling"].getInt!=21 or
      activeReport["observed_cache_hits"].kind!=JNull or
      not activeReport["channels"]["udp"]["ipv6"].getBool or
      activeReport["channels"]["udp"]["ipv4"].getBool:return false
  c.firewall.flowtable.ipv6=false
  let classic6=compileRoutedFirewall(c,selected,projection6,only6,reservation)
  if classic6.cachePresent or classic6.cacheTcpTimeoutSeconds!=0 or
      classic6.cacheUdpTimeoutSeconds!=0 or classic6.flowCeiling!=32 or
      "allow_v6_tcp" notin classic6.stage or "allow_v6_udp" notin classic6.stage:return false
  c.firewall.flowtable.ipv6=true
  selected.transport.topology.kind=tkApplicationHost
  let direct=compileRoutedFirewall(c,selected,projection,RoutedIngress(),default(ResourceBudget))
  if routedCacheRequestedForProjection(c,selected,projection,true,true):return false
  if direct.stage.len!=0 or direct.cachePresent or direct.cache[channelTcp]!=fcSharedHostBoundary or
      direct.cache[channelUdp]!=fcSharedHostBoundary:return false
  selected.transport.topology.kind=tkApplicationEgressHost
  selected.transport.needsPrivateProxy=true
  let intercepted=flowtableIntent(c,selected)
  if intercepted.cache[channelTcp]!=fcNoPrivateRouter or
      intercepted.cache[channelUdp]!=fcNoPrivateRouter:return false
  selected.transport.needsPrivateProxy=false
  selected.transport.topology.kind=tkHost
  let host=compileRoutedFirewall(c,selected,projection,RoutedIngress(),default(ResourceBudget))
  host.stage.len==0 and host.cache[channelTcp]==fcHostLocal and host.cache[channelUdp]==fcHostLocal

proc compileCandidateProxyAcl*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                              projection:OutboundProjection; ipv4,ipv6:bool):ProxyAcl =
  check(selected.generation==candidate.digest and selected.transport.needsPrivateProxy and
    projection.isCompiled,"candidate","private proxy not selected in this generation")
  var channels:set[ChannelKind]
  for group in selected.transport.groups:
    check(group.backend.driver in {dkTproxy,dkTunnel},"candidate","invalid private proxy group")
    channels=channels+group.channels
  check(proxyClientEndpointAllowed(candidate.firewall,epSocks5Control,selected.proxyPort,true),
    "firewall.owner_policies.proxy_client","SOCKS5 control endpoint is not authorized")
  if channelUdp in channels:
    # Typed owned-endpoint rules are address/endpoint-based, not port
    # sets. Check that the selected policy permits the relay class
    # before reserving workers. This does not authorize an arbitrary
    # UDP port: every actual relay needs its authenticated association.
    check(proxyClientEndpointAllowed(candidate.firewall,epAssociatedRelay,1,true),
      "firewall.owner_policies.proxy_client","SOCKS5 UDP association is not authorized")
  compileProxyAcl(candidate.firewall,projection,channels,ipv4,ipv6,
    candidate.transport.bounds.maxRules)

proc privateStartupProjection*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                               projection:OutboundProjection; ipv4,ipv6:bool;
                               gateway4="",gateway6=""):OutboundProjection =
  let acl=compileCandidateProxyAcl(candidate,selected,projection,ipv4,ipv6)
  let egress=proxyEgressProjection(acl)
  var channels:set[ChannelKind]
  for group in selected.transport.groups:channels=channels+group.channels
  result.compiled=true
  let explicit=hasExplicitQualificationTargets(candidate.proxy,selected.transport.profile.firewall)
  if explicit:
    for target in proxyTestTargetsFor(candidate.proxy,channels,ipv4,ipv6,selected.transport.profile.firewall):
      let proto=if target.channel==channelTcp:fpTcp else:fpUdp
      let i=outboundCell(egress,target.address,proto,target.port)
      check(i>=0,"proxy.startup","qualification target denied by canonical ACL")
      check(egress.cells[i].endpoint==epNone,"proxy.startup","qualification target is a service endpoint")
      result.cells.add(TupleCell(
        remote:Cidr(address:target.address,
          bits:(if target.address.family==IpAddressFamily.IPv4:32 else:128)),
        protocol:egress.cells[i].protocol,
        zone:egress.cells[i].zone,
        endpoint:epNone,
        ports: @[PortInterval(first:target.port,last:target.port)]))
  elif gateway4.len>0 or gateway6.len>0:
    for target in localControlledQualificationTargets(channels,ipv4 and gateway4.len>0,
        ipv6 and gateway6.len>0,gateway4,gateway6):
      let proto=if target.channel==channelTcp:fpTcp else:fpUdp
      result.cells.add(TupleCell(
        remote:Cidr(address:target.address,
          bits:(if target.address.family==IpAddressFamily.IPv4:32 else:128)),
        protocol:proto,
        ports: @[PortInterval(first:target.port,last:target.port)],
        endpoint:epNone,
        zone: -1))

proc privateRouterQuotaRules(batch:RoutedFirewallBatch):string =
  let table=" inet " & batch.table & " "
  result.add("create chain" & table & "startup_quota\n")
  result.add("add rule" & table & "startup_quota ct state new limit rate over " &
    $batch.newPacketRate & "/second burst 1 packets drop\n")
  result.add("create chain" & table & "startup_aggregate\n")
  for row in [("tcp",batch.tcpFlowCeiling),("udp",batch.udpFlowCeiling)]:
    if row[1]>0:
      result.add("add rule" & table & "startup_quota ct original protocol " &
        row[0] & " ct count " & $row[1] & " jump startup_aggregate\n")
  result.add("add rule" & table & "startup_quota drop\n")
  result.add("add rule" & table & "startup_aggregate ct count " &
    $batch.flowCeiling & " accept\n")
  result.add("add rule" & table & "startup_aggregate drop\n")

proc privateRouterQuotaMatches*(batch:RoutedFirewallBatch; budget:ResourceBudget):bool =
  ## The immutable E rules are independently read back by its owner.
  ## This additionally binds the common startup/live quota to the exact
  ## ledger partition, rather than trusting summary ceiling fields.
  if not batch.interceptOnly or not batch.startupOnly or batch.cachePresent or
      batch.stateObjectsPerFlow!=2 or batch.table.len==0 or
      batch.newPacketRate notin 1'i64..int64(high(uint32)) or
      batch.newPacketRate!=budget[capNewSessions]:return false
  let limits=workloadFlowCeilings(budget,2)
  if batch.flowCeiling!=limits.total or batch.tcpFlowCeiling!=limits.tcp or
      batch.udpFlowCeiling!=limits.udp:return false
  let expected=privateRouterQuotaRules(batch)
  if batch.stage.count(expected)!=1:return false
  # The quota chains must not have a second independent counter or
  # alternate verdict. Every rule in them must belong to this fragment.
  let prefix="add rule inet " & batch.table & " "
  var rules=0
  for line in batch.stage.splitLines:
    if line.startsWith(prefix & "startup_quota ") or line.startsWith(prefix & "startup_aggregate "):
      inc rules
  rules==4+ord(limits.tcp>0)+ord(limits.udp>0)

proc privateNftScope(scope:PrivateNftCgroupScope; lease:uint64; ordinal:int; role="srproxy"):string =
  const parent="system.slice/app-veth.service/mn-"
  check((role == "srproxy" or role == "srtproxy" or role == "srtunnel") and ordinal in 0..2045,
    "proxy.nft","invalid private service role")
  let suffix="-" & $lease & "-" & role & "-" & $ordinal
  check(scope.id!=0 and scope.path.startsWith(parent) and scope.path.endsWith(suffix) and
    scope.path.len==parent.len+32+suffix.len and
    scope.path[parent.len..<parent.len+32].allCharsInSet({'0'..'9','a'..'f'}),
    "proxy.nft","invalid exact service cgroup scope")
  "socket cgroupv2 level 3 \"" & scope.path & "\" "

proc privateStartupBatch*(candidate:CandidateGeneration; selected:EffectiveCandidate;
                          projection:OutboundProjection; base:sink RoutedFirewallBatch;
                          budget:ResourceBudget; proxyUid,probeUid,tproxyUid,tunnelUid:uint32;
                          scopes:PrivateNftScopes; slot = -1):RoutedFirewallBatch =
  ## Stage disjoint startup, live service and payload policy. The
  ## private role UIDs have independently authenticated BPF owners.
  ## Only the qualification membership may open here. Live service
  ## rules remain closed until the complete transparent path qualifies.
  check(base.interceptOnly and not base.startupOnly and not base.cachePresent and
    selected.transport.needsPrivateProxy and candidate.digest==selected.generation and
    base.marker=="labwc-managed-intercept-v2:" & candidate.digest & ":" & $base.ingress.lease and
    proxyUid!=0 and probeUid!=0 and tproxyUid!=0 and tunnelUid!=0 and
    proxyUid!=probeUid and proxyUid!=tproxyUid and proxyUid!=tunnelUid and
    probeUid!=tproxyUid and probeUid!=tunnelUid and tproxyUid!=tunnelUid and
    base.ingress.appIndex>1 and base.ingress.uplinkIndex>1 and
    budget[capFlows] in 2'i64..int64(high(uint32)) and
    budget[capNewSessions] in 1'i64..int64(high(uint32)),
    "proxy.startup","invalid startup-only ownership or quota")
  result=move(base)
  result.startupOnly=true
  let proxyScope=privateNftScope(scopes.proxy,result.ingress.lease,0)
  let probeScope=privateNftScope(scopes.probe,result.ingress.lease,1)
  check(scopes.proxy.id!=scopes.probe.id and
    scopes.proxy.path[0..^2]==scopes.probe.path[0..^2],
    "proxy.nft","private service cgroup transaction or identity differs")
  # Resolve the selected engine inventory in the same order used by
  # allocateDataPlane and privateServiceLayout. A UID is shared among
  # leases; only these exact pinned cgroup leaves may use this E.
  const pathPrefixLen="system.slice/app-veth.service/mn-".len+32
  let transactionPrefix=scopes.proxy.path[0..<pathPrefixLen]
  var scopeIds=initHashSet[uint64]()
  scopeIds.incl(scopes.proxy.id)
  scopeIds.incl(scopes.probe.id)
  var engineMatches:seq[tuple[predicate:string,driver:DriverKind,channels:set[ChannelKind]]]
  var ordinal=0
  for group in selected.transport.groups:
    check(group.backend.driver in {dkTproxy,dkTunnel} and
      group.backend.processes in 1..2046 and group.channels!={} and
      group.channels<={channelTcp,channelUdp},"proxy.nft","invalid engine scope plan")
    var remaining = group.backend.processes
    while remaining > 0:
      dec remaining
      check(ordinal<scopes.engines.len and ordinal<2046,"proxy.nft","missing engine scope")
      let scope=scopes.engines[ordinal]
      let role=if group.backend.driver==dkTproxy:"srtproxy" else:"srtunnel"
      let predicate=privateNftScope(scope,result.ingress.lease,ordinal,role)
      check(scope.id notin scopeIds and scope.path.startsWith(transactionPrefix & "-"),
        "proxy.nft","duplicate or foreign engine scope")
      scopeIds.incl(scope.id)
      engineMatches.add((predicate,group.backend.driver,group.channels))
      inc ordinal
  check(ordinal==scopes.engines.len and ordinal>0,"proxy.nft","unexpected engine scope")
  result.privateScopes=scopes
  result.startupProxyUid=proxyUid
  result.startupProbeUid=probeUid
  result.liveTproxyUid=tproxyUid
  result.liveTunnelUid=tunnelUid
  var packetChannels:set[ChannelKind]
  for group in selected.transport.groups:
    if group.backend.driver==dkTunnel:
      check(packetChannels=={} and group.channels!={} and group.channels<={channelTcp,channelUdp},
        "proxy.tunnel","ambiguous packet engine selection")
      packetChannels=group.channels
  if packetChannels!={}:
    result.tunnelName=tunnelSlot(candidate.veth,slot,result.ingress.ipv4Ready,
      result.ingress.ipv6Ready,result.ingress.applicationIpv6).name
    check(safeLinkName(result.tunnelName) and result.tunnelName!=result.ingress.appName and
      result.tunnelName!=result.ingress.uplinkName,"proxy.tunnel","invalid packet engine interface")
  result.startupProjection=privateStartupProjection(candidate,selected,projection,
    result.ingress.ipv4Ready,result.ingress.ipv6Ready)
  result.liveProxyProjection=proxyEgressProjection(compileCandidateProxyAcl(candidate,selected,projection,
    result.ingress.ipv4Ready,result.ingress.ipv6Ready))
  # The private E and H boundaries consume a single reservation.
  # Use the same typed transport ceilings at both boundaries. This
  # conservatively counts distinct E conntracks, including local SOCKS.
  result.stateObjectsPerFlow=2
  let limits=workloadFlowCeilings(budget,result.stateObjectsPerFlow)
  result.flowCeiling=limits.total
  result.tcpFlowCeiling=limits.tcp
  result.udpFlowCeiling=limits.udp
  result.newPacketRate=budget[capNewSessions]
  check(safeLinkName(result.ingress.appName) and safeLinkName(result.ingress.uplinkName) and
    result.ingress.appName!=result.ingress.uplinkName and result.ingress.appIndex!=result.ingress.uplinkIndex,
    "proxy.startup","invalid private interface identities")
  let table=" inet " & result.table & " "
  # The ordinary gate owns both E links and the local SOCKS lane.
  # Interception remains scoped to the A-facing ingress policy.
  # Startup membership never includes the application interface.
  result.openGate="add element" & table & "admission { 1, " & $result.ingress.appIndex &
    ", " & $result.ingress.uplinkIndex & " }\n"
  result.stage.add("create set" & table & "startup_admission { type iface_index; }\n")
  result.startupOpenGate="add element" & table & "startup_admission { 1, " & $result.ingress.uplinkIndex & " }\n"
  result.startupCloseGate="flush set" & table & "startup_admission\n"
  result.stage.add("create set" & table & "service_admission { type iface_index; }\n")
  result.serviceOpenGate="add element" & table & "service_admission { 1, " & $result.ingress.uplinkIndex & " }\n"
  result.serviceCloseGate="flush set" & table & "service_admission\n"
  # Both disjoint service modes consume one E conntrack/rate partition.
  result.stage.add(privateRouterQuotaRules(result))
  let output="add rule" & table & "route_output "
  let input="add rule" & table & "route_input "
  let loOut="meta oif 1 oifname \"lo\" meta oif @startup_admission "
  let loIn="meta iif 1 iifname \"lo\" meta iif @startup_admission "
  let liveUplinkOut="meta oif " & $result.ingress.uplinkIndex & " oifname \"" & result.ingress.uplinkName &
    "\" meta oif @service_admission "
  let liveUplinkIn="meta iif " & $result.ingress.uplinkIndex & " iifname \"" & result.ingress.uplinkName &
    "\" meta iif @service_admission "
  let uplinkOut=liveUplinkOut.replace("@service_admission","@startup_admission")
  let uplinkIn=liveUplinkIn.replace("@service_admission","@startup_admission")
  let payloadUplinkOut=liveUplinkOut.replace("@service_admission","@admission")
  let payloadUplinkIn=liveUplinkIn.replace("@service_admission","@admission")
  for status in ["snat","dnat","expected"]:
    result.stage.add(output & "ct status " & status & " drop\n")
    result.stage.add(input & "ct status " & status & " drop\n")
  # Local control always uses IPv4, including IPv6-only external paths.
  # Only the probe may originate requests; only the private server may
  # reply. UDP requires an exact timed port-pair grant, published only
  # after independent socket-cookie/cgroup verification by the broker.
  let local="ip saddr 127.0.0.1 ip daddr 127.0.0.1 ct original ip saddr 127.0.0.1 ct original ip daddr 127.0.0.1 "
  let control=selected.proxyPort
  check(control in 1..65535,"proxy.startup","invalid SOCKS control port")
  result.stage.add("create set" & table & "startup_relay { type inet_service . inet_service; flags timeout; size 1; }\n")
  let common=local & "meta l4proto tcp ct original proto-dst " & $control & " "
  let request=common & "tcp dport " & $control & " ct direction original ct state { new, established } "
  let reply=common & "tcp sport " & $control & " ct direction reply ct state established "
  result.stage.add(output & loOut & probeScope & "meta skuid " & $probeUid & " " & request & "jump startup_quota\n")
  result.stage.add(output & loOut & proxyScope & "meta skuid " & $proxyUid & " " & reply & "jump startup_quota\n")
  result.stage.add(input & loIn & proxyScope & request & "accept\n")
  result.stage.add(input & loIn & probeScope & reply & "accept\n")
  # Live TCP control is separate from the probe's permission.
  # Each selected engine role has a dedicated BPF owner; the nft UID
  # check is an independent fence, not a substitute for that owner.
  let liveLoOut=loOut.replace("@startup_admission","@service_admission")
  let liveLoIn=loIn.replace("@startup_admission","@service_admission")
  for engine in engineMatches:
    let uid=if engine.driver==dkTproxy:tproxyUid else:tunnelUid
    result.stage.add(output & liveLoOut & engine.predicate & "meta skuid " & $uid & " " &
      request & "jump startup_quota\n")
    result.stage.add(input & liveLoIn & engine.predicate & reply & "accept\n")
  result.stage.add(output & liveLoOut & proxyScope & "meta skuid " & $proxyUid & " " & reply & "jump startup_quota\n")
  result.stage.add(input & liveLoIn & proxyScope & request & "accept\n")
  # Live UDP loopback is admitted only between the selected proxy cgroup/UID
  # and each UDP-enabled HEV engine cgroup/UID, strictly directional via
  # conntrack state. Exact 1-to-1 socket-cookie pairing remains authoritative
  # in cgroup BPF, never granting an unverified relay port.
  var hasUdpEngine = false
  let liveUdpBase = local & "meta l4proto udp udp sport 1-65535 udp dport 1-65535 "
  let liveUdpRequest = liveUdpBase & "ct direction original ct state { new, established } "
  let liveUdpReply = liveUdpBase & "ct direction reply ct state established "
  for engine in engineMatches:
    if channelUdp notin engine.channels: continue
    hasUdpEngine = true
    let uid = if engine.driver == dkTproxy: tproxyUid else: tunnelUid
    result.stage.add(output & liveLoOut & engine.predicate & "meta skuid " & $uid & " " &
      liveUdpRequest & "jump startup_quota\n")
    result.stage.add(input & liveLoIn & engine.predicate & liveUdpReply & "accept\n")
  if hasUdpEngine:
    result.stage.add(output & liveLoOut & proxyScope & "meta skuid " & $proxyUid & " " &
      liveUdpReply & "jump startup_quota\n")
    result.stage.add(input & liveLoIn & proxyScope & liveUdpRequest & "accept\n")
  for cell in result.startupProjection.cells:
    if cell.protocol==fpUdp:
      let udp=local & "meta l4proto udp ct original proto-src . ct original proto-dst @startup_relay "
      let udpRequest=udp & "udp sport . udp dport @startup_relay ct direction original ct state { new, established } "
      let udpReply=udp & "udp dport . udp sport @startup_relay ct direction reply ct state established "
      result.stage.add(output & loOut & probeScope & "meta skuid " & $probeUid & " " & udpRequest & "jump startup_quota\n")
      result.stage.add(output & loOut & proxyScope & "meta skuid " & $proxyUid & " " & udpReply & "jump startup_quota\n")
      result.stage.add(input & loIn & proxyScope & udpRequest & "accept\n")
      result.stage.add(input & loIn & probeScope & udpReply & "accept\n")
      break
  proc appendProxyEgress(stage:var string; cells:openArray[TupleCell];
                         outputPrefix,inputPrefix,egressOut,egressIn,proxyScopePrefix:string;
                         routerIpv4,routerIpv6:IpAddress; proxyUidVal:uint32; relatedErrors:bool) =
    for ci in 0 ..< cells.len:
      let v4=cells[ci].remote.address.family==IpAddressFamily.IPv4
      let source=if v4:routerIpv4 else:routerIpv6
      let ip=if v4:"ip" else:"ip6"
      let proto=if cells[ci].protocol==fpTcp:"tcp" else:"udp"
      check(validDispatchSource(source,cells[ci].remote.address.family) and cells[ci].endpoint==epNone,"proxy.startup","unqualified service tuple or router source")
      let original="ct original " & ip & " saddr " & $source & " " & nftOutboundMatch(cells[ci],true) & " "
      stage.add(outputPrefix & egressOut & proxyScopePrefix & "meta skuid " & $proxyUidVal & " " &
        ip & " saddr " & $source & " ct direction original ct state { new, established } " &
        original & nftOutboundMatch(cells[ci],false) & " jump startup_quota\n")
      stage.add(inputPrefix & egressIn & proxyScopePrefix & ip & " daddr " & $source & " " & ip & " saddr " &
        $cells[ci].remote.address & "/" & $cells[ci].remote.bits & " " & proto & " sport " & nftPortIntervals(cells[ci].ports) &
        " ct direction reply ct state established " & original & "jump startup_quota\n")
      if relatedErrors:
        stage.add(inputPrefix & egressIn & nftRelatedReply(source,cells[ci]) & " jump startup_quota\n")
  for startup in [true,false]:
    let egressOut=if startup:uplinkOut else:liveUplinkOut
    let egressIn=if startup:uplinkIn else:liveUplinkIn
    if startup:
      appendProxyEgress(result.stage,result.startupProjection.cells,output,input,egressOut,egressIn,
        proxyScope,result.ingress.routerIpv4,result.ingress.routerIpv6,proxyUid,candidate.firewall.relatedErrors)
    else:
      appendProxyEgress(result.stage,result.liveProxyProjection.cells,output,input,egressOut,egressIn,
        proxyScope,result.ingress.routerIpv4,result.ingress.routerIpv6,proxyUid,candidate.firewall.relatedErrors)
    if result.ingress.ipv6Ready:
      check(candidate.firewall.neighborDiscovery,"proxy.startup","IPv6 neighbor policy unavailable")
      let peer=ownedUlaPeer(result.ingress.routerIpv6)
      for predicate in nftNeighborPeer(peer,result.ingress.routerIpv6):
        result.stage.add(input & egressIn & predicate & " accept\n")
      for predicate in nftNeighborPeer(result.ingress.routerIpv6,peer):
        result.stage.add(output & egressOut & predicate & " accept\n")
  # Explicit direct channels and the managed DNS endpoint remain
  # separate from proxy egress. They traverse E unchanged; H alone
  # performs its authorized DNS translation and source NAT. No TPROXY
  # or TUN-selected cell can become an ordinary forwarding exception.
  let forward="add rule" & table & "route_forward "
  let liveAppIn="meta iif " & $result.ingress.appIndex & " iifname \"" & result.ingress.appName &
    "\" meta iif @admission "
  let liveAppOut="meta oif " & $result.ingress.appIndex & " oifname \"" & result.ingress.appName &
    "\" meta oif @admission "
  for status in ["snat","dnat","expected"]:
    result.stage.add(forward & "ct status " & status & " drop\n")
  var secondaryProtocols:set[WireProtocol]
  for ci in 0 ..< projection.cells.len:
    check(projection.cells[ci].protocol in {fpTcp,fpUdp},"proxy.forward","unsupported projected protocol")
    let v4=projection.cells[ci].remote.address.family==IpAddressFamily.IPv4
    if (v4 and not result.ingress.ipv4Ready) or (not v4 and not result.ingress.ipv6Ready):continue
    let ip=if v4:"ip" else:"ip6"
    let proto=if projection.cells[ci].protocol==fpTcp:"tcp" else:"udp"
    let channel=if projection.cells[ci].protocol==fpTcp:channelTcp else:channelUdp
    let source=if v4:result.ingress.applicationIpv4 else:result.ingress.applicationIpv6
    let dns=projection.cells[ci].endpoint==epManagedDns
    var transparent,packet=false
    if dns:
      let secondary=selected.secondaryDns.protocols!={} and
        $projection.cells[ci].remote.address==selected.secondaryDns.address
      let address=if secondary:selected.secondaryDns.address else:selected.dnsAddress
      let allowed=if secondary:selected.secondaryDns.protocols else:selected.dnsProtocols
      let seen=if secondary:secondaryProtocols else:result.dnsProtocols
      check((if v4: $projection.cells[ci].remote.address==candidate.dns.applicationAddress
        else:ulaDnsMatches(source,projection.cells[ci].remote.address)) and
        $projection.cells[ci].remote.address==address and (not secondary or (not v4 and selectedIpv4Dns(selected))) and
        projection.cells[ci].remote.bits==(if v4:32 else:128) and
        projection.cells[ci].ports == @[PortInterval(first:hostStubPort,last:hostStubPort)] and
        projection.cells[ci].protocol in allowed and projection.cells[ci].protocol notin seen,
        "proxy.forward","invalid managed DNS forwarding tuple")
      if secondary:secondaryProtocols.incl(projection.cells[ci].protocol)
      else:result.dnsProtocols.incl(projection.cells[ci].protocol)
    else:
      check(projection.cells[ci].endpoint==epNone and projection.cells[ci].zone in 0..<candidate.firewall.zones.len,
        "proxy.forward","unqualified projected endpoint or zone")
      if candidate.firewall.zones[projection.cells[ci].zone].kind==zmNamespaceLoopback:continue
      check(candidate.firewall.zones[projection.cells[ci].zone].kind!=zmOwnedEndpoint,
        "proxy.forward","unqualified owned endpoint")
      if not selected.transport.profile.channels[channel].enabled:continue
      case selected.transport.selectedBackends[channel].driver
      of dkTproxy:transparent=true
      of dkDirect:discard
      of dkTunnel:
        check(channel in packetChannels and result.tunnelName.len>0,
          "proxy.forward","unqualified packet engine")
        packet=true
      else:reject("proxy.forward","unselected private engine")
    check(validDispatchSource(source,projection.cells[ci].remote.address.family),
      "proxy.forward","unqualified application source")
    let original="ct original " & ip & " saddr " & $source & " " &
      nftOutboundMatch(projection.cells[ci],true) & " "
    let mask=candidate.veth.routing.mask
    if transparent:
      # Require the preceding successful transparent lookup and mark.
      # Never grant a transparent flow FORWARD.
      let mark=candidate.veth.routing.marks[rrIntercept]
      check(mark!=0 and (mark and not mask)==0,"proxy.forward","invalid intercept mark")
      for engine in engineMatches:
        if engine.driver!=dkTproxy or channel notin engine.channels:continue
        result.stage.add(input & liveAppIn & ip & " saddr " & $source &
          " ct direction original ct state { new, established } meta mark & 0x" &
          toHex(mask,8) & " == 0x" & toHex(mark,8) & " socket transparent 1 " &
          engine.predicate & original & nftOutboundMatch(projection.cells[ci],false) & " jump startup_quota\n")
        if candidate.firewall.establishedReplies:
          result.stage.add(output & liveAppOut & engine.predicate & "meta skuid " & $tproxyUid & " " &
            ip & " daddr " & $source & " ct direction reply ct state established ct status seen-reply " &
            original & ip & " saddr " & $projection.cells[ci].remote.address & "/" & $projection.cells[ci].remote.bits & " " &
            proto & " sport " & nftPortIntervals(projection.cells[ci].ports) & " jump startup_quota\n")
      continue
    if packet:
      # The ordinary gate will contain the exact independently claimed
      # TUN ifindex, not a guessed index or an interface name alone.
      # Never use the H-facing link as a packet-engine fallback.
      let tunOut="oifname \"" & result.tunnelName & "\" meta oif @admission "
      let tunIn="iifname \"" & result.tunnelName & "\" meta iif @admission "
      let mark=candidate.veth.routing.marks[rrPacket]
      check(mark!=0 and (mark and not mask)==0,"proxy.forward","invalid packet routing mark")
      result.stage.add(forward & liveAppIn & tunOut & ip & " saddr " & $source &
        " ct direction original ct state { new, established } meta mark & 0x" &
        toHex(mask,8) & " == 0x" & toHex(mark,8) & " " & original &
        nftOutboundMatch(projection.cells[ci],false) & " jump startup_quota\n")
      if candidate.firewall.establishedReplies:
        result.stage.add(forward & tunIn & liveAppOut & ip & " daddr " & $source &
          " ct direction reply ct state established ct status seen-reply " & original &
          ip & " saddr " & $projection.cells[ci].remote.address & "/" & $projection.cells[ci].remote.bits & " " &
          proto & " sport " & nftPortIntervals(projection.cells[ci].ports) & " jump startup_quota\n")
      continue
    let mark=candidate.veth.routing.marks[rrDirect]
    check(mark!=0 and (mark and not mask)==0,"proxy.forward","invalid direct routing mark")
    result.stage.add(forward & liveAppIn & payloadUplinkOut & ip & " saddr " & $source &
      " ct direction original ct state { new, established } meta mark & 0x" &
      toHex(mask,8) & " == 0x" & toHex(mark,8) & " " & original &
      nftOutboundMatch(projection.cells[ci],false) & " jump startup_quota\n")
    if dns or candidate.firewall.establishedReplies:
      result.stage.add(forward & payloadUplinkIn & liveAppOut & ip & " daddr " & $source &
        " ct direction reply ct state established ct status seen-reply " & original &
        ip & " saddr " & $projection.cells[ci].remote.address & "/" & $projection.cells[ci].remote.bits & " " &
        proto & " sport " & nftPortIntervals(projection.cells[ci].ports) & " jump startup_quota\n")
    if not dns and candidate.firewall.relatedErrors:
      let related=nftRelatedReply(source,projection.cells[ci])
      result.stage.add(forward & payloadUplinkIn & liveAppOut & related & " jump startup_quota\n")
      result.stage.add(output & liveAppOut & related & " jump startup_quota\n")
  check(result.dnsProtocols==selected.dnsProtocols and secondaryProtocols==selected.secondaryDns.protocols,
    "proxy.forward","missing managed DNS forwarding family or protocol")
  if result.dnsProtocols!={}:result.dnsAddress=selected.dnsAddress
  result.secondaryDns=selected.secondaryDns
  if result.ingress.ipv6Ready:
    let peer=ownedUlaPeer(result.ingress.applicationIpv6)
    for predicate in nftNeighborPeer(result.ingress.applicationIpv6,peer):
      result.stage.add(input & liveAppIn & predicate & " accept\n")
    for predicate in nftNeighborPeer(peer,result.ingress.applicationIpv6):
      result.stage.add(output & liveAppOut & predicate & " accept\n")
  result.stage.add(forward & "counter drop\n")
  check(result.stage.len<=65536,"proxy.startup","startup and live policy exceeds bounded nft batch")

proc privateStartupPolicySelfTest*():bool =
  var candidate:CandidateGeneration
  candidate.digest=repeat('a',64)
  candidate.transport.bounds.maxRules=64
  candidate.firewall.zones= @[Zone(kind:zmOwnedEndpoint),Zone(kind:zmRemaining)]
  candidate.firewall.ownerPolicies=initTable[string,CompiledFirewall]()
  candidate.firewall.ownerPolicies["proxy_client"]=CompiledFirewall(allows: @[
    FirewallRule(action:faAllow,direction:fdOutbound,zone:0,protocol:fpTcp,
      anyAddress:true,kind:fmEndpoint,endpoint:epSocks5Control),
    FirewallRule(action:faAllow,direction:fdOutbound,zone:0,protocol:fpUdp,
      anyAddress:true,kind:fmEndpoint,endpoint:epAssociatedRelay)])
  candidate.firewall.neighborDiscovery=true
  let ip4=parseIpAddress("192.0.2.7")
  let ip6=parseIpAddress("2001:db8::7")
  candidate.proxy.qualificationTargets= @[
    ProxyTestTarget(address:ip4,channel:channelTcp,port:443),
    ProxyTestTarget(address:ip6,channel:channelUdp,port:4444)]
  var selected=EffectiveCandidate(generation:candidate.digest,proxyPort:3129)
  selected.transport.needsPrivateProxy=true
  selected.transport.groups= @[EngineGroup(channels:{channelTcp},
    backend:BackendStrategy(driver:dkTproxy,processes:1))]
  selected.transport.profile.channels[channelTcp].enabled=true
  selected.transport.selectedBackends[channelTcp].driver=dkTproxy
  candidate.firewall.establishedReplies=true
  let broad=TupleCell(remote:Cidr(address:parseIpAddress("192.0.2.0"),bits:24),
    protocol:fpTcp,zone:1,ports: @[PortInterval(first:1,last:65535)])
  var budget:ResourceBudget
  budget[capFlows]=64
  budget[capSessions]=24
  budget[capTcpSessions]=16
  budget[capUdpAssociations]=12
  budget[capNewSessions]=20
  candidate.veth.routing.mask=0x00ff0000'u32
  candidate.veth.routing.marks[rrDirect]=0x00040000'u32
  candidate.dns.applicationAddress="10.203.0.1"
  candidate.veth.routing.marks[rrIntercept]=0x00010000'u32
  let base=RoutedFirewallBatch(table:"mn_e_42",
    marker:"labwc-managed-intercept-v2:" & candidate.digest & ":42",
    interceptOnly:true,openGate:"application-gate",closeGate:"closed-gate",
    ingress:RoutedIngress(lease:42,appIndex:12,uplinkIndex:7,appName:"ae1",uplinkName:"eh1",
      ipv4Ready:true,applicationIpv4:parseIpAddress("10.4.0.2"),routerIpv4:parseIpAddress("10.2.0.2")))
  let projection=OutboundProjection(compiled:true,cells: @[cloneTupleCell(broad)])
  # Scoped lookup must feed the exact production startup ACL. Selecting
  # a different policy may not borrow a valid target from another row.
  block:
    var savedTargets = move(candidate.proxy.qualificationTargets)
    var savedByPolicy = move(candidate.proxy.qualificationTargetsByPolicy)
    defer:
      candidate.proxy.qualificationTargets = move(savedTargets)
      candidate.proxy.qualificationTargetsByPolicy = move(savedByPolicy)
    candidate.proxy.qualificationTargets= @[]
    candidate.proxy.qualificationTargetsByPolicy=initTable[string,seq[ProxyTestTarget]]()
    candidate.proxy.qualificationTargetsByPolicy["browser"]= @[ProxyTestTarget(address:ip4,channel:channelTcp,port:443)]
    candidate.proxy.qualificationTargetsByPolicy["remote_access"]= @[ProxyTestTarget(address:ip4,channel:channelTcp,port:3389)]
    var scopedSelection=selected
    scopedSelection.transport.profile.firewall="remote_access"
    let startup=privateStartupProjection(candidate,scopedSelection,projection,true,false)
    if startup.cells.len!=1 or startup.cells[0].ports != @[PortInterval(first:3389,last:3389)]:return false
    scopedSelection.transport.profile.firewall="unknown"
    try:
      discard privateStartupProjection(candidate,scopedSelection,projection,true,false)
      return false
    except ValueError:discard
  let prefixPath="system.slice/app-veth.service/mn-" & repeat('b',32) & "-42-srproxy-"
  let enginePath="system.slice/app-veth.service/mn-" & repeat('b',32) & "-42-srtproxy-0"
  let scopes=PrivateNftScopes(proxy:PrivateNftCgroupScope(path:prefixPath & "0",id:201),
    probe:PrivateNftCgroupScope(path:prefixPath & "1",id:202),
    engines: @[PrivateNftCgroupScope(path:enginePath,id:203)])
  let engineMatch=privateNftScope(scopes.engines[0],42,0,"srtproxy")
  let staged=privateStartupBatch(candidate,selected,projection,cloneRoutedFirewallBatch(base),budget,101,102,103,104,scopes)
  if not staged.startupOnly or
      staged.openGate!="add element inet mn_e_42 admission { 1, 12, 7 }\n" or
      staged.closeGate!=base.closeGate or
      staged.startupOpenGate!="add element inet mn_e_42 startup_admission { 1, 7 }\n" or
      staged.startupCloseGate!="flush set inet mn_e_42 startup_admission\n" or
      staged.serviceOpenGate!="add element inet mn_e_42 service_admission { 1, 7 }\n" or
      staged.serviceCloseGate!="flush set inet mn_e_42 service_admission\n" or
      staged.flowCeiling!=24 or staged.tcpFlowCeiling!=16 or staged.udpFlowCeiling!=12 or
      "startup_quota ct original protocol tcp ct count 16 jump startup_aggregate" notin staged.stage or
      "startup_quota ct original protocol udp ct count 12 jump startup_aggregate" notin staged.stage or
      "startup_aggregate ct count 24 accept" notin staged.stage or staged.startupProjection.cells.len!=1 or
      staged.startupProjection.cells[0].remote!=Cidr(address:ip4,bits:32) or
      staged.startupProjection.cells[0].ports != @[PortInterval(first:443,last:443)] or
      "route_forward meta iif " in staged.stage or "meta skuid 101 ip saddr 10.2.0.2" notin staged.stage or
      "meta skuid 102 ip saddr 127.0.0.1" notin staged.stage or
      staged.liveProxyProjection.cells != @[broad] or
      staged.liveTproxyUid!=103 or staged.liveTunnelUid!=104 or
      ("meta oif @service_admission " & engineMatch & "meta skuid 103 ip saddr 127.0.0.1") notin staged.stage or
      "meta skuid 104 " in staged.stage or
      "meta oif @service_admission meta skuid 102" in staged.stage or
      "meta mark & 0x00FF0000 == 0x00010000 socket transparent 1" notin staged.stage or
      ("meta oif @admission " & engineMatch & "meta skuid 103 ip daddr 10.4.0.2 ct direction reply") notin staged.stage or
      "192.0.2.0/24" notin staged.stage or "udp dport" in staged.stage:return false
  for line in staged.stage.splitLines:
    if "@startup_admission" in line and "192.0.2.0/24" in line:return false
    if ("@admission" in line or "@service_admission" in line) and "192.0.2.7/32" in line:return false
  let proxyMatch=privateNftScope(scopes.proxy,42,0)
  let probeMatch=privateNftScope(scopes.probe,42,1)
  if staged.privateScopes!=scopes or
      ("meta oif @service_admission " & proxyMatch & "meta skuid 101 ip saddr 10.2.0.2") notin staged.stage or
      ("meta oif @startup_admission " & proxyMatch & "meta skuid 101 ip saddr 10.2.0.2") notin staged.stage:return false
  for line in staged.stage.splitLines:
    if "meta skuid 101 " in line and (proxyMatch notin line or "@admission" in line):return false
    if "@service_admission" in line and ("route_forward" in line or "10.4.0.2" in line or probeMatch in line):return false
    if "meta skuid 102 " in line and probeMatch notin line:return false
    if ("meta skuid 103 " in line or "socket transparent 1" in line) and engineMatch notin line:return false
    if "route_input meta iif 1" in line and "@startup_admission" in line and
        " accept" in line and proxyMatch notin line and probeMatch notin line:return false
  var invalidScopes=scopes
  invalidScopes.probe.id=scopes.proxy.id
  try:
    discard privateStartupBatch(candidate,selected,projection,cloneRoutedFirewallBatch(base),budget,101,102,103,104,invalidScopes)
    return false
  except ValueError:discard
  invalidScopes=scopes
  invalidScopes.engines= @[PrivateNftCgroupScope(path:enginePath,id:201)]
  try:
    discard privateStartupBatch(candidate,selected,projection,cloneRoutedFirewallBatch(base),budget,101,102,103,104,invalidScopes)
    return false
  except ValueError:discard
  var parallel=selected
  parallel.transport.groups= @[selected.transport.groups[0]]
  parallel.transport.groups[0].backend.processes=2
  var parallelScopes=scopes
  parallelScopes.engines= scopes.engines & @[PrivateNftCgroupScope(
    path:enginePath[0..^2] & "1",id:204)]
  let parallelBatch=privateStartupBatch(candidate,parallel,projection,cloneRoutedFirewallBatch(base),budget,101,102,103,104,parallelScopes)
  let secondMatch=privateNftScope(parallelScopes.engines[1],42,1,"srtproxy")
  if parallelBatch.stage.count("socket transparent 1 ")!=2 or
      ("socket transparent 1 " & secondMatch) notin parallelBatch.stage:return false
  # The canonical projection contains the transparent TCP target,
  # an explicitly direct UDP target, and an independent managed DNS
  # endpoint. Only direct/DNS may enter E FORWARD in live mode.
  var mixed=selected
  mixed.transport.profile.channels[channelUdp].enabled=true
  mixed.transport.selectedBackends[channelUdp].driver=dkDirect
  mixed.dnsAddress=candidate.dns.applicationAddress
  mixed.dnsProtocols={fpTcp}
  candidate.firewall.establishedReplies=true
  let direct=TupleCell(remote:Cidr(address:parseIpAddress("198.51.100.0"),bits:24),
    protocol:fpUdp,zone:1,ports: @[PortInterval(first:443,last:443)])
  let dns4=TupleCell(remote:Cidr(address:parseIpAddress(mixed.dnsAddress),bits:32),
    protocol:fpTcp,zone:0,endpoint:epManagedDns,ports: @[PortInterval(first:53,last:53)])
  let mixedBatch=privateStartupBatch(candidate,mixed,OutboundProjection(compiled:true,
    cells: @[cloneTupleCell(broad),cloneTupleCell(direct),cloneTupleCell(dns4)]),cloneRoutedFirewallBatch(base),budget,101,102,103,104,scopes)
  if mixedBatch.dnsProtocols!={fpTcp} or mixedBatch.dnsAddress!=mixed.dnsAddress:return false
  var forwards=0
  for line in mixedBatch.stage.splitLines:
    if "route_forward meta iif " notin line:continue
    inc forwards
    if "@startup_admission" in line or "@service_admission" in line or "192.0.2.0/24" in line or
        "meta iif @admission" notin line or "meta oif @admission" notin line:return false
  if forwards!=4 or "meta mark & 0x00FF0000 == 0x00040000" notin mixedBatch.stage or
      "ip saddr 198.51.100.0/24 udp sport 443 jump startup_quota" notin mixedBatch.stage or
      "ip saddr 10.203.0.1/32 tcp sport 53 jump startup_quota" notin mixedBatch.stage:return false
  selected.transport.groups[0].channels={channelUdp}
  selected.transport.profile.channels[channelTcp].enabled=false
  selected.transport.profile.channels[channelUdp].enabled=true
  selected.transport.selectedBackends[channelUdp].driver=dkTproxy
  var only6=cloneRoutedFirewallBatch(base)
  only6.ingress.ipv4Ready=false
  only6.ingress.ipv6Ready=true
  only6.ingress.routerIpv6=parseIpAddress("fd12:3456:789a::2")
  only6.ingress.applicationIpv6=parseIpAddress("fd12:3456:789a:4000::2")
  let v6=OutboundProjection(compiled:true,cells: @[
    TupleCell(remote:Cidr(address:ip6,bits:128),protocol:fpUdp,zone:1,
      ports: @[PortInterval(first:4444,last:4444)])])
  let staged6=privateStartupBatch(candidate,selected,v6,cloneRoutedFirewallBatch(only6),budget,101,102,103,104,scopes)
  if "ip6 saddr fd12:3456:789a::2" notin staged6.stage or
      "tcp dport 3129" notin staged6.stage or
      "udp sport 1-65535 udp dport 1-65535 ct direction original ct state { new, established } jump startup_quota" notin staged6.stage or
      "udp sport 1-65535 udp dport 1-65535 ct direction original ct state { new, established } accept" notin staged6.stage or
      "udp sport 1-65535 udp dport 1-65535 ct direction reply ct state established jump startup_quota" notin staged6.stage or
      "udp sport 1-65535 udp dport 1-65535 ct direction reply ct state established accept" notin staged6.stage or
      ("meta oif @admission " & engineMatch & "meta skuid 103 ip6 daddr fd12:3456:789a:4000::2 ct direction reply") notin staged6.stage or
      "startup_relay { type inet_service . inet_service; flags timeout; size 1; }" notin staged6.stage or
      "ct original proto-src . ct original proto-dst @startup_relay" notin staged6.stage or
      "udp sport . udp dport @startup_relay" notin staged6.stage or
      "udp dport . udp sport @startup_relay" notin staged6.stage:return false
  # Packet selection uses the same canonical tuple, but a different
  # marked route and a TUN interface derived from the exact lease slot.
  var packet=selected
  packet.transport.groups[0].backend.driver=dkTunnel
  packet.transport.selectedBackends[channelUdp].driver=dkTunnel
  candidate.veth.maxLeases=1
  candidate.veth.transitPrefix="mn"
  candidate.veth.hostPrefix="mv"
  candidate.veth.peerSuffix="e"
  candidate.veth.tunnelPrefix="mt"
  candidate.veth.routing.marks[rrPacket]=0x00020000'u32
  let prefix=parseUlaPrefix("fd123456789a\n")
  var packetBase=cloneRoutedFirewallBatch(only6)
  packetBase.ingress.applicationIpv6=ulaSlot(candidate.veth,prefix,usTransit,0).application
  # The same two independently owned resolver families must remain on
  # E's marked direct forwarding path, even when UDP is intercepted.
  var dualBase=cloneRoutedFirewallBatch(packetBase)
  dualBase.ingress.ipv4Ready=true
  dualBase.ingress.applicationIpv4=base.ingress.applicationIpv4
  dualBase.ingress.routerIpv4=base.ingress.routerIpv4
  dualBase.ingress.routerIpv6=ulaSlot(candidate.veth,prefix,usHost,0).application
  var dualSelected=selected
  dualSelected.dnsAddress=candidate.dns.applicationAddress
  dualSelected.dnsProtocols={fpTcp}
  dualSelected.dnsPort=1054
  dualSelected.secondaryDns=WorkloadDnsGrant(address: $ulaDnsAddress(prefix),port:1054,protocols:{fpTcp})
  var dns6=cloneTupleCell(dns4)
  dns6.remote=Cidr(address:ulaDnsAddress(prefix),bits:128)
  let udp4=TupleCell(remote:Cidr(address:ip4,bits:32),protocol:fpUdp,zone:1,
    ports: @[PortInterval(first:4444,last:4444)])
  let bothProjection=OutboundProjection(compiled:true,cells: @[cloneTupleCell(udp4),cloneTupleCell(v6.cells[0]),cloneTupleCell(dns4),cloneTupleCell(dns6)])
  candidate.proxy.qualificationTargets.add(ProxyTestTarget(address:ip4,channel:channelUdp,port:4444))
  let bothBatch=privateStartupBatch(candidate,dualSelected,bothProjection,cloneRoutedFirewallBatch(dualBase),budget,101,102,103,104,scopes)
  if bothBatch.dnsProtocols!=dualSelected.dnsProtocols or bothBatch.secondaryDns!=dualSelected.secondaryDns or
      ("ip6 saddr " & dualSelected.secondaryDns.address & "/128 tcp sport 53 jump startup_quota") notin bothBatch.stage or
      "ip saddr 10.203.0.1/32 tcp sport 53 jump startup_quota" notin bothBatch.stage:return false
  try:
    discard privateStartupBatch(candidate,dualSelected,OutboundProjection(compiled:true,
      cells: @[cloneTupleCell(udp4),cloneTupleCell(v6.cells[0]),cloneTupleCell(dns4)]),move(dualBase),budget,101,102,103,104,scopes)
    return false
  except ValueError:discard
  candidate.proxy.qualificationTargets.setLen(candidate.proxy.qualificationTargets.len-1)
  var packetScopes=scopes
  packetScopes.engines= @[PrivateNftCgroupScope(path:enginePath.replace("-srtproxy-","-srtunnel-"),id:205)]
  let tunnelMatch=privateNftScope(packetScopes.engines[0],42,0,"srtunnel")
  let packetBatch=privateStartupBatch(candidate,packet,v6,move(packetBase),budget,101,102,103,104,packetScopes,0)
  if packetBatch.tunnelName!="mt0" or
      "oifname \"mt0\" meta oif @admission" notin packetBatch.stage or
      "iifname \"mt0\" meta iif @admission" notin packetBatch.stage or
      "meta mark & 0x00FF0000 == 0x00020000" notin packetBatch.stage or
      "socket transparent 1" in packetBatch.stage or
      ("meta oif @service_admission " & tunnelMatch & "meta skuid 104 ip saddr 127.0.0.1") notin packetBatch.stage:return false
  for line in packetBatch.stage.splitLines:
    if "route_forward meta iif " in line and "oifname \"eh1\"" in line:return false
  try:
    discard privateStartupBatch(candidate,packet,v6,packetBase,budget,101,102,103,104,packetScopes)
    return false
  except ValueError:discard
  try:
    discard privateStartupBatch(candidate,selected,v6,only6,budget,101,101,103,104,scopes)
    return false
  except ValueError:discard
  candidate.proxy.qualificationTargets[1].port=4445
  try:discard privateStartupBatch(candidate,selected,v6,only6,budget,101,102,103,104,scopes)
  except ValueError:return true
  false

type
  ReloadDisposition* = enum rdRetain,rdReplace,rdRevoke,rdCreate
  ReloadSelection* = object
    disposition*:ReloadDisposition
    next*:EffectiveCandidate

proc samePrefix(a,b:Cidr):bool =
  a.bits==b.bits and a.address==b.address

proc samePrefixes(a,b:seq[Cidr]):bool =
  if a.len!=b.len:return false
  for i in 0..<a.len:
    if not samePrefix(a[i],b[i]):return false
  true

proc sameRules(a,b:seq[FirewallRule]):bool =
  if a.len!=b.len:return false
  for i in 0..<a.len:
    let x=a[i]
    let y=b[i]
    if x.action!=y.action or x.direction!=y.direction or x.zone!=y.zone or
       x.protocol!=y.protocol or x.anyAddress!=y.anyAddress or
       not samePrefixes(x.addresses,y.addresses) or x.kind!=y.kind or
       x.anyPort!=y.anyPort or x.ports!=y.ports or x.endpoint!=y.endpoint or
       x.listener!=y.listener or x.sourcePorts!=y.sourcePorts or
       x.icmpTypes!=y.icmpTypes or x.icmpCodes!=y.icmpCodes:return false
  true

proc samePolicy(a,b:CompiledFirewall):bool =
  a.encryptedDns==b.encryptedDns and a.localDns==b.localDns and
    sameRules(a.denies,b.denies) and sameRules(a.allows,b.allows)

proc sameListeners(a,b:FirewallCatalog; policy:CompiledFirewall):bool =
  for rule in policy.denies & policy.allows:
    if rule.kind!=fmListener:continue
    if not a.listeners.hasKey(rule.listener) or not b.listeners.hasKey(rule.listener) or
        a.listeners[rule.listener]!=b.listeners[rule.listener]:return false
  true

proc sameZones(a,b:FirewallCatalog):bool =
  if a.zones.len!=b.zones.len:return false
  for i in 0..<a.zones.len:
    if a.zones[i].name!=b.zones[i].name or a.zones[i].kind!=b.zones[i].kind or
        not samePrefixes(a.zones[i].prefixes,b.zones[i].prefixes):return false
  true

proc sameOwnerPolicy(a,b:FirewallCatalog; name:string):bool =
  a.ownerPolicies.hasKey(name) and b.ownerPolicies.hasKey(name) and
    samePolicy(a.ownerPolicies[name],b.ownerPolicies[name]) and
    sameListeners(a,b,a.ownerPolicies[name])

proc ownsPrivateRouterControls(selected:EffectiveCandidate):bool =
  let t=selected.transport
  t.topology.kind==tkApplicationEgressHost and t.topology.owner==okBroker and
    t.topology.sharing in {skLease,skIdentityGeneration}

proc equivalentForwardingPolicy(previous,current:CandidateGeneration;
                                 before,after:EffectiveCandidate):bool =
  # Both ordinary and intercepted E install the private conntrack
  # contract. Interception never installs a forwarding cache, but a
  # changed conntrack policy cannot retain its old service graph.
  let a=ownsPrivateRouterControls(before)
  let b=ownsPrivateRouterControls(after)
  if a!=b:return false
  if not a:return true
  let f=previous.firewall.flowtable
  let n=current.firewall.flowtable
  if f.conntrack!=n.conntrack:return false
  if before.transport.needsPrivateProxy!=after.transport.needsPrivateProxy:return false
  if before.transport.needsPrivateProxy:return true
  # A classic private E still uses its early ingress gate. No H or
  # A-H path consumes private router cache settings.
  if f.earlyGatePriority!=n.earlyGatePriority:return false
  var requested=false
  for channel in {channelTcp, channelUdp}:
    let oldRequest=cacheRequested(before,channel)
    if oldRequest!=cacheRequested(after,channel):return false
    requested=requested or oldRequest
  not requested or f==n

proc setGroupWidth(selected:var EffectiveCandidate; index,width:int) =
  # Keep selectedBackends as the immutable request. The group is the
  # executable plan shared by rendering, affinity and listener checks.
  let backend=selected.transport.groups[index].backend
  check(backend.adaptiveWorkers and backend.driver==dkTproxy and width in 1..backend.workers,
    "backends.parallelism","invalid effective worker count")
  let reduction=int64(backend.workers-width)*int64(backend.processes)
  selected.transport.groups[index].backend.workers=width
  selected.transport.minimumReservation[capWorkers]-=reduction
  selected.minimumResources[capWorkers]-=reduction

proc retainWorkerWidths(before:EffectiveCandidate; after:var EffectiveCandidate) =
  if before.transport.selectedBackends!=after.transport.selectedBackends or
      before.transport.groups.len!=after.transport.groups.len:return
  for i,group in before.transport.groups:
    let next=after.transport.groups[i]
    if group.strategy==next.strategy and next.backend.adaptiveWorkers and
        group.backend.workers in 1..next.backend.workers:
      setGroupWidth(after,i,group.backend.workers)

proc equivalentEffective*(previous,current:CandidateGeneration;
                          before,after:EffectiveCandidate):bool =
  ## Compare compiled dependencies, not the complete source digest, and
  ## never use this as a readiness receipt. Actual route, endpoint, CPU,
  ## credential, process and kernel identity verification remains required
  ## before retaining an otherwise compatible instance.
  if before.generation!=previous.digest or after.generation!=current.digest:return false
  let a=before.transport
  let b=after.transport
  var profileA=a.profile
  var profileB=b.profile
  profileA.flowtable=default(FlowtableRequest)
  profileB.flowtable=default(FlowtableRequest)
  if a.selectors.network!=b.selectors.network or profileA!=profileB or a.topology!=b.topology or
      not equivalentForwardingPolicy(previous,current,before,after) or
      a.groups!=b.groups or a.selectedBackends!=b.selectedBackends or
      a.needsPrivateProxy!=b.needsPrivateProxy or a.classLimits!=b.classLimits or
      a.workloadCpu!=b.workloadCpu or
      before.minimumResources!=after.minimumResources or before.linkEndpoints!=after.linkEndpoints or
      before.attachmentMinimumResources!=after.attachmentMinimumResources or
      before.attachmentLinkEndpoints!=after.attachmentLinkEndpoints or
      before.dnsProtocols!=after.dnsProtocols or before.dnsPort!=after.dnsPort or
      before.dnsAddress!=after.dnsAddress or
      before.secondaryDns!=after.secondaryDns or
      before.proxyPort!=after.proxyPort:return false
  if previous.transport.globalLimits!=current.transport.globalLimits or
      previous.transport.perUid!=current.transport.perUid:return false
  let f=previous.firewall
  let n=current.firewall
  if f.bpf!=n.bpf or not sameZones(f,n) or not samePolicy(before.firewall,after.firewall) or
      not sameListeners(f,n,before.firewall) or
      f.relatedErrors!=n.relatedErrors or f.neighborDiscovery!=n.neighborDiscovery or
      f.establishedReplies!=n.establishedReplies or f.logDenied!=n.logDenied or
      f.logRate!=n.logRate or f.logBurst!=n.logBurst:return false
  if a.topology.kind==tkHost and
      (f.hostZoneFirst!=n.hostZoneFirst or f.hostZoneLast!=n.hostZoneLast):return false
  if before.linkEndpoints>0 and previous.veth!=current.veth:return false
  # Even host-local sockets with no resolver grant reserve managed
  # network pools and DNS service tuples from ordinary authorization.
  # A changed reservation cannot leave an older broad socket index live.
  if a.topology.kind==tkHost:
    if previous.veth.hostPool!=current.veth.hostPool or
        previous.veth.transitPool!=current.veth.transitPool or
        current.transport.bounds.maxRules<previous.transport.bounds.maxRules:return false
    for role in {dorUpstream, dorFrontendLocal, dorFrontendPrivacy}:
      if dnsListenerEndpoint(previous.dns,role)!=dnsListenerEndpoint(current.dns,role):return false
    if dnsOwnerEndpoints(previous.dns,dorUpstream)!=dnsOwnerEndpoints(current.dns,dorUpstream):return false
  if a.needsPrivateProxy:
    for role in {cpuProxy, cpuEngine, cpuProbe}:
      if previous.transport.cpu[role]!=current.transport.cpu[role] or
          previous.transport.memoryHigh[role]!=current.transport.memoryHigh[role]:return false
    if previous.proxy.driver!=current.proxy.driver or
        previous.proxy.hevServer!=current.proxy.hevServer or
        selectedSocks5(previous.proxy)!=selectedSocks5(current.proxy) or
        previous.proxy.timeouts!=current.proxy.timeouts or
        previous.proxy.connectionSummaries!=current.proxy.connectionSummaries or
        qualificationTargetsForPolicy(previous.proxy,a.profile.firewall)!=
          qualificationTargetsForPolicy(current.proxy,b.profile.firewall) or
        not sameOwnerPolicy(f,n,"proxy_client"):return false
  if before.dnsProtocols!={}:
    if previous.dns!=current.dns:return false
    for name in ["resolver_frontend","resolver_upstream","host_resolver"]:
      if not sameOwnerPolicy(f,n,name):return false
  for channel in ChannelKind:
    if a.profile.channels[channel].enabled and a.selectedBackends[channel].driver==dkTor:
      if not sameOwnerPolicy(f,n,"tor_owner"):return false
  true

proc flowtableReloadSelfTest*():bool =
  var previous,current:CandidateGeneration
  previous.digest=repeat('a',64)
  current.digest=repeat('b',64)
  previous.firewall.flowtable=FlowtablePolicy(enabled:true,ipv4:true,ipv6:true,tcp:true,udp:true,
    counters:true,requireAssured:true,ingressPriority:0,earlyGatePriority: -1,
    tcpTimeoutSeconds:30,udpTimeoutSeconds:60)
  current.firewall.flowtable=previous.firewall.flowtable
  current.firewall.flowtable.tcpTimeoutSeconds=45
  var before=EffectiveCandidate(generation:previous.digest,linkEndpoints:2)
  before.transport.topology=Topology(kind:tkApplicationHost,owner:okBroker,sharing:skLease)
  before.transport.profile.flowtable=FlowtableRequest(enabled:true,tcp:true,udp:true)
  var after=before
  after.generation=current.digest
  after.transport.profile.flowtable.enabled=false
  if not equivalentEffective(previous,current,before,after):return false
  after.transport.selectors.network="replacement"
  if equivalentEffective(previous,current,before,after):return false
  before.linkEndpoints=4
  before.transport.topology.kind=tkApplicationEgressHost
  after=before
  after.generation=current.digest
  if equivalentEffective(previous,current,before,after):return false
  before.transport.profile.flowtable.enabled=false
  after.transport.profile.flowtable=FlowtableRequest(enabled:false,tcp:false,udp:false)
  if not equivalentEffective(previous,current,before,after):return false
  current.firewall.flowtable.conntrack.events=2
  if equivalentEffective(previous,current,before,after):return false
  current.firewall.flowtable.conntrack=previous.firewall.flowtable.conntrack
  current.firewall.flowtable.earlyGatePriority= -2
  if equivalentEffective(previous,current,before,after):return false
  # An intercepted E consumes the same private conntrack settings, but
  # its mandatory interception is independent of the cache preference.
  before.transport.needsPrivateProxy=true
  after=before
  after.generation=current.digest
  if not equivalentForwardingPolicy(previous,current,before,after):return false
  current.firewall.flowtable.conntrack.events=2
  if equivalentForwardingPolicy(previous,current,before,after):return false
  current.firewall.flowtable.conntrack=previous.firewall.flowtable.conntrack
  before.transport.topology.kind=tkApplicationHost
  after.transport.topology.kind=tkApplicationHost
  current.firewall.flowtable.conntrack.events=2
  equivalentForwardingPolicy(previous,current,before,after)

proc classifyReload*(previous,current:CandidateGeneration; before:EffectiveCandidate;
                     authenticatedOverlay:string):ReloadSelection =
  ## A missing/disabled/now-incompatible selector means revoke, never
  ## retain the old authorization or select an alternative transport.
  result.disposition=rdRevoke
  try:
    result.next=resolveCandidate(current,authenticatedOverlay)
    retainWorkerWidths(before,result.next)
    result.disposition=rdReplace
    if equivalentEffective(previous,current,before,result.next):
      result.disposition=rdRetain
  except ValueError:
    result=ReloadSelection(disposition:rdRevoke)

proc candidateSummary*(candidate: CandidateGeneration): JsonNode =
  ## Never serialize raw configuration, credential objects, owner claims,
  ## or pretend source validation is kernel readiness.
  var profiles=newJObject()
  for name,profile in candidate.transport.profiles:
    profiles[name]= %*{"enabled":profile.enabled,"firewall":profile.firewall,
      "namespace":profile.namespace,"limits":profile.limitsClass,"dns":profile.dns,
      "ipv4":familyLabel(profile.ipv4),"ipv6":familyLabel(profile.ipv6)}
  var selections=newJObject()
  for identity,selected in candidate.desktopSelectors:
    selections[identity]= %*{"network":selected.network,"firewall":candidate.transport.profiles[selected.network].firewall,
      "registered_lease":registeredDesktopLease(identity),
      "registered_sandbox_online_lease":registeredSandboxOnlineLease(identity)}
  var services=newJObject()
  for identity,selected in candidate.serviceSelectors:
    services[identity]= %*{"network":selected.network,"firewall":candidate.transport.profiles[selected.network].firewall,
      "registered_lease":registeredServiceLease(identity),"enrollment_qualified":false}
  var summary = %*{"schema":2,"generation":candidate.digest,"configuration_digest":candidate.configurationDigest,
     "desktop_selectors":selections,"service_selectors":services,"files":candidateLeaves,
     "network_profiles":candidate.transport.profiles.len,"profiles":profiles,
     "firewall_profiles":candidate.firewall.policies.len,
     "backend_strategies":candidate.transport.strategies.len,
     "desired_cpu":cpuCatalogJson(candidate.transport),
     "desired_memory_high_bytes":memoryHighCatalogJson(candidate.transport),
     "desired_traffic_rates":trafficCatalogJson(candidate.transport),
     "desired_flowtable_policy":flowtablePolicyJson(candidate),
     "validated_configuration":true,"runtime_qualified":false}
  if candidate.webappEnabled:
    summary["webapp_selector"] = %*{
      "network": candidate.webappSelector.network,
      "disabled": candidate.webappSelector.disabled,
      "forbid_proxy": candidate.webappSelector.forbidProxy,
      "policy_revision": candidate.webappPolicyRevision,
      "allowed_profiles": candidate.webappAllowedProfiles,
    }
  summary

proc resolvePinnedWebApp*(candidate: CandidateGeneration; requestedProfile: string;
                          online: bool): EffectiveCandidate =
  ## Independent WPE family selector: admits only administrator-allowed profiles
  ## or isolated offline loopback netns. Never falls back to host/direct.
  check(candidate.webappEnabled and candidate.webappPolicyRevision.len == 64,
    "webapp", "webapp network policy is not active")
  if not online or candidate.webappSelector.disabled:
    let iso = ProfileSelectors(network: "isolated", disabled: true, forbidProxy: true)
    result = resolveSelection(candidate, iso)
  else:
    let chosen = if requestedProfile.len == 0: candidate.webappSelector.network else: requestedProfile
    check(chosen in candidate.webappAllowedProfiles, "webapp", "requested profile not in administrator allowlist")
    let sel = ProfileSelectors(network: chosen, disabled: false,
      forbidProxy: candidate.webappSelector.forbidProxy)
    result = resolveSelection(candidate, sel)
  result.generation = candidate.digest
  result.policyRevision = candidate.webappPolicyRevision

proc firewallAllowsLan*(catalog: FirewallCatalog; fw: CompiledFirewall): bool =
  ## Derive LAN access strictly from compiled Schema 2 firewall outbound allow
  ## rules targeting a LAN zone (`zmConnectedOrPrefix` or zone named "lan"),
  ## never from a hardcoded policy name.
  for rule in fw.allows:
    if rule.action == faAllow and rule.direction == fdOutbound and
        rule.zone >= 0 and rule.zone < catalog.zones.len:
      let z = catalog.zones[rule.zone]
      if z.kind == zmConnectedOrPrefix or z.name == "lan":
        return true
  false

proc webappNetworkProjectionJson*(candidate: CandidateGeneration): JsonNode =
  ## Read-only root-owned network capability projection consumed offline by
  ## unprivileged CLI and GTK4 overlay. Never exposes credentials or secrets.
  var profilesObj = newJObject()
  for name in candidate.webappAllowedProfiles:
    if not candidate.transport.profiles.hasKey(name): continue
    let p = candidate.transport.profiles[name]
    let topo = candidate.transport.topologies[p.namespace]
    let fw = candidate.firewall.policies[p.firewall]
    let proxied = p.channels[channelTcp].enabled and
      candidate.transport.strategies.hasKey(p.channels[channelTcp].strategy) and
      candidate.transport.strategies[p.channels[channelTcp].strategy].driver in {dkTproxy, dkTunnel}
    profilesObj[name] = %*{
      "enabled": p.enabled,
      "tcp": p.channels[channelTcp].enabled,
      "udp": p.channels[channelUdp].enabled,
      "dns": p.dns,
      "ipv4": familyLabel(p.ipv4),
      "ipv6": familyLabel(p.ipv6),
      "proxied": proxied,
      "lan_access": firewallAllowsLan(candidate.firewall, fw),
      "firewall": p.firewall,
      "namespace": p.namespace,
      "topology": $topo.kind,
      "limits": p.limitsClass,
    }
  %*{
    "schema": 1,
    "generation": candidate.digest,
    "policy_revision": candidate.webappPolicyRevision,
    "enabled": candidate.webappEnabled and not candidate.webappSelector.disabled,
    "default_profile": (if candidate.webappSelector.disabled: "" else: candidate.webappSelector.network),
    "allowed_profiles": candidate.webappAllowedProfiles,
    "profiles": profilesObj,
  }

{.emit: """
#include <fcntl.h>
#include <stdio.h>
#include <string.h>
#include <sys/stat.h>
#include <unistd.h>
static int mn_write_webapp_projection(const char *dir, const char *leaf,
                                      const char *data, size_t len) {
    if (!dir || !leaf || !data || len == 0 || len > 65536 || getuid() != 0 || geteuid() != 0)
        return -1;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return -1;
    struct stat st;
    int rc = -1;
    if (fstat(dfd, &st) != 0 || !S_ISDIR(st.st_mode) || st.st_uid != 0 || st.st_gid != 0 ||
        (st.st_mode & 0022) != 0) {
        close(dfd);
        return -1;
    }
    char tmp[128];
    int n = snprintf(tmp, sizeof tmp, ".%s.tmp.%ld", leaf, (long)getpid());
    if (n <= 0 || (size_t)n >= sizeof tmp) { close(dfd); return -1; }
    (void)unlinkat(dfd, tmp, 0);
    int fd = openat(dfd, tmp, O_WRONLY | O_CREAT | O_EXCL | O_NOFOLLOW | O_CLOEXEC, 0644);
    if (fd < 0) { close(dfd); return -1; }
    size_t written = 0;
    while (written < len) {
        ssize_t w = write(fd, data + written, len - written);
        if (w < 0 && errno == EINTR) continue;
        if (w <= 0) goto out;
        written += (size_t)w;
    }
    if (fchmod(fd, 0644) != 0 || fsync(fd) != 0) goto out;
    if (close(fd) != 0) { fd = -1; goto out; }
    fd = -1;
    if (renameat(dfd, tmp, dfd, leaf) != 0) goto out;
    (void)fsync(dfd);
    rc = 0;
out:
    if (fd >= 0) close(fd);
    if (rc != 0) (void)unlinkat(dfd, tmp, 0);
    close(dfd);
    return rc;
}
static int mn_remove_webapp_projection(const char *dir, const char *leaf) {
    if (!dir || !leaf || getuid() != 0 || geteuid() != 0) return -1;
    int dfd = open(dir, O_RDONLY | O_DIRECTORY | O_NOFOLLOW | O_CLOEXEC);
    if (dfd < 0) return errno == ENOENT ? 0 : -1;
    struct stat st, fst;
    int rc = -1;
    if (fstat(dfd, &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == 0 && st.st_gid == 0) {
        if (fstatat(dfd, leaf, &fst, AT_SYMLINK_NOFOLLOW) != 0) {
            rc = (errno == ENOENT) ? 0 : -1;
        } else if (S_ISREG(fst.st_mode) && fst.st_uid == 0 && fst.st_gid == 0 && fst.st_nlink == 1) {
            rc = unlinkat(dfd, leaf, 0) == 0 ? 0 : -1;
        }
    }
    close(dfd);
    return rc;
}
""".}
proc writeWebAppProjectionRaw(dir, leaf, data: cstring; len: csize_t): cint
  {.importc: "mn_write_webapp_projection", nodecl.}
proc removeWebAppProjectionRaw(dir, leaf: cstring): cint
  {.importc: "mn_remove_webapp_projection", nodecl.}

proc writeWebAppNetworkProjection*(candidate: CandidateGeneration;
                                   dir = runtimeRoot; leaf = "webapp-profiles.json"): bool =
  if not candidate.webappEnabled: return true
  let text = $webappNetworkProjectionJson(candidate) & "\n"
  writeWebAppProjectionRaw(dir.cstring, leaf.cstring, text.cstring, csize_t(text.len)) == 0

proc removeWebAppNetworkProjection*(dir = runtimeRoot; leaf = "webapp-profiles.json"): bool =
  removeWebAppProjectionRaw(dir.cstring, leaf.cstring) == 0

proc candidateLiteralSelfTest*(): bool =
  # Verify the canonical bridge and selection rejection without filesystem,
  # network, installed configuration or service access.
  var leaves=initHashSet[string]()
  for identity in canonicalDesktopApplications:
    let leaf=canonicalDesktopOverlay(identity)
    if leaf.len==0 or leaf in leaves:return false
    leaves.incl(leaf)
  if leaves.len!=26 or canonicalDesktopOverlay("tutanota")!="tuta.lua" or
      canonicalDesktopOverlay("tuta").len!=0:return false
  for identity in ["agenda","calix","help","keepassxc","mpv","retroarch","sleek",
      "codex","podman","generic","../chromium"]:
    if registeredDesktopLease(identity):return false
  for identity in sandboxOnlyOnlineApplications:
    if not registeredSandboxOnlineLease(identity) or canonicalDesktopOverlay(identity).len==0:return false
  for identity in ["help","keepassxc","retroarch","sleek","codex","podman","generic","../chromium"]:
    if registeredSandboxOnlineLease(identity):return false
  for identity in canonicalServiceApplications:
    let leaf=canonicalServiceOverlay(identity)
    if leaf.len==0 or leaf in leaves or not registeredServiceLease(identity) or
        canonicalDesktopOverlay(identity).len!=0:return false
    leaves.incl(leaf)
  if leaves.len!=28 or canonicalServiceOverlay("chromium").len!=0 or
      canonicalServiceOverlay("../podman").len!=0:return false
  for identity in registeredApplications:
    if registeredServiceLease(identity)==registeredDesktopLease(identity):return false
  let one = projectLiteral("return {schema=2,b=true,a=1}","fixture")
  let two = projectLiteral("return { a=1, schema=2, b=true }","fixture")
  if one != two: return false
  if projectLiteral("return {schema=2, nested={b={{ok=true}}, a={1,2}}}","fixture") !=
      """{"nested":{"a":[1,2],"b":[{"ok":true}]},"schema":2}""": return false
  let node = parseManagedJson(projectLiteral(
    "return {schema=2,display={backend='wayland'},network={enabled=true,profile='custom',proxy='profile'}}","fixture"),immutableFileBytes)
  let selectors = parseSelectors(node,"fixture")
  if selectors.network != "custom" or selectors.disabled or selectors.forbidProxy: return false
  var rejected = false
  try: discard projectLiteral("return {schema=1}","fixture")
  except ValueError: rejected = true
  if not rejected: return false
  rejected = false
  try: discard parseSelectors(parseManagedJson(projectLiteral(
    "return {schema=2,network={enabled=true,profile='custom',proxy='profile',backend='host'}}","fixture"),
    immutableFileBytes),"fixture")
  except ValueError: rejected = true
  if not rejected:return false
  var candidate:CandidateGeneration
  candidate.transport.profiles["custom"]=NetworkProfile(enabled:true,namespace:"closed",
    firewall:"closed",limitsClass:"offline")
  candidate.transport.topologies["closed"]=Topology(kind:tkIsolated)
  candidate.transport.classCpu["offline"]=default(CpuPolicy)
  candidate.firewall.policies["closed"]=default(CompiledFirewall)
  candidate.dns.applicationAddress="10.203.0.1"
  candidate.transport.globalLimits[capLeases]=1
  candidate.transport.perUid[capLeases]=1
  candidate.transport.classes["offline"]=candidate.transport.perUid
  # Transport-only checks pass, but the full projection must reserve a
  # pending admission slot before this deployment can be accepted.
  discard resolveTransport(candidate.transport,selectors)
  var validated=initHashSet[string]()
  try:
    validateDeploymentSelection(candidate,selectors,"fixture",validated)
    return false
  except ValueError:discard
  if validated.len!=0:return false
  candidate.transport.globalLimits[capPending]=1
  candidate.transport.perUid[capPending]=1
  candidate.transport.classes["offline"][capPending]=1
  validateDeploymentSelection(candidate,selectors,"fixture",validated)
  if selectorCacheKey(selectors) notin validated:return false
  candidate.transport.topologies["tor-private"]=Topology(kind:tkApplicationEgressHost,
    owner:okTor,sharing:skIdentityGeneration)
  candidate.transport.profiles["tor-fixture"]=NetworkProfile(namespace:"tor-private")
  let tor=ProfileSelectors(network:"tor-fixture")
  validated.incl(selectorCacheKey(tor)) # exercise identity validation even on cache hits
  validateDeploymentSelection(candidate,tor,"tor-browser",validated)
  # Schema 2 LAN access must derive from compiled firewall zone grants, never policy names.
  block:
    var lanCand: CandidateGeneration
    lanCand.webappEnabled = true
    lanCand.webappAllowedProfiles = @["corp_lan", "wan_only"]
    lanCand.firewall.zones = @[
      Zone(name: "lan", kind: zmConnectedOrPrefix),
      Zone(name: "wan", kind: zmRemaining),
    ]
    lanCand.firewall.policies["custom_intranet"] = CompiledFirewall(
      allows: @[FirewallRule(action: faAllow, direction: fdOutbound, zone: 0)])
    lanCand.firewall.policies["browser"] = CompiledFirewall(
      allows: @[FirewallRule(action: faAllow, direction: fdOutbound, zone: 1)])
    lanCand.transport.topologies["shared"] = Topology(kind: tkIsolated)
    lanCand.transport.profiles["corp_lan"] = NetworkProfile(
      enabled: true, namespace: "shared", firewall: "custom_intranet", limitsClass: "offline")
    lanCand.transport.profiles["wan_only"] = NetworkProfile(
      enabled: true, namespace: "shared", firewall: "browser", limitsClass: "offline")
    let proj = webappNetworkProjectionJson(lanCand)
    if not proj["profiles"]["corp_lan"]["lan_access"].getBool() or
        proj["profiles"]["wan_only"]["lan_access"].getBool():
      return false
  for identity in ["chromium","codex","podman"]:
    try:
      validateDeploymentSelection(candidate,tor,identity,validated)
      return false
    except ValueError:discard
  candidate.transport.topologies["ordinary"]=Topology(kind:tkApplicationHost,
    owner:okBroker,sharing:skLease)
  candidate.transport.profiles["ordinary-fixture"]=NetworkProfile(namespace:"ordinary")
  let ordinary=ProfileSelectors(network:"ordinary-fixture")
  validated.incl(selectorCacheKey(ordinary))
  try:
    validateDeploymentSelection(candidate,ordinary,"tor-browser",validated)
    return false
  except ValueError:discard
  validateDeploymentSelection(candidate,selectors,"tor-browser",validated)
  true

type
  ReservationId* = uint64
  ReservationPhase* = enum rpPreparing,rpActive,rpRetiring,rpQuarantined
  LeasePreparationRole* = enum lpWorkload,lpPrivateProxy
  HostConntrackZoneInventory* = array[8192,uint8]
  Reservation = object
    owner: ResourceOwner
    generation, limitClass: string
    phase: ReservationPhase
    budget, admittedCeiling: ResourceBudget
    hostSlots: int
    hostSlot: int # -1 for a path without a private H-facing link
    transitSlot: int # -1 unless this reservation owns a distinct A-E transit slot
    hostZone:uint16 # retained until exact shared-host retirement
    hostZoneRequired,hostZoneRetired:bool
    pool:ReservationId
    proxyRequired:bool
    isSharedInstance:bool
    sharedInstance:ReservationId
    instanceKey:string
    attachedLeases:HashSet[ReservationId]
    baseMemory:int64
    preparationRoles:set[LeasePreparationRole]
    preparationUsage:ResourceBudget
    workloadPreparation,privatePreparation:ResourceBudget
    engineCpuSets:seq[seq[int]] # retained through exact reservation retirement
    engineWorkerCount:int64
  InfrastructureKind* = enum ikBpfPool,ikDnsGraph,ikAdminProxy
  InfrastructureReservation = object
    kind:InfrastructureKind
    generation:string
    budget:ResourceBudget
    phase:ReservationPhase
    pool:ReservationId
    servicePreparationClaimed:bool
  ResourceLedger* = object
    next: ReservationId
    records: Table[ReservationId,Reservation]
    infrastructure:Table[ReservationId,InfrastructureReservation]
    poolEntries:Table[ReservationId,int64]
    poolMemory:Table[ReservationId,int64]
    total: ResourceBudget
    uidUsage: Table[uint32,ResourceBudget]
    ownerUsage: Table[ResourceOwner,ResourceBudget]
    generationRefs: Table[string,int]
    hostSlots: int

proc usage*(ledger: ResourceLedger): ResourceBudget = ledger.total
proc usage*(ledger: ResourceLedger; owner: ResourceOwner): ResourceBudget =
  ledger.ownerUsage.getOrDefault(owner)

proc preparationBudget*(ledger:ResourceLedger; id:ReservationId;
                        owner:ResourceOwner; generation:string):ResourceBudget =
  check(ledger.records.hasKey(id),"limits","unknown preparation reservation")
  let record=ledger.records[id]
  check(record.phase==rpPreparing and record.owner==owner and record.generation==generation,
    "limits","preparation reservation owner or generation mismatch")
  record.budget

proc preparationRemaining(record:Reservation):ResourceBudget =
  ## The namespace/link floor and shared BPF memory are not available
  ## for additive service allocations. Deduct every existing preparation
  ## charge, including the workload's socket/session and FD reservation.
  result=record.budget
  check(result[capBpfMemory]>=0 and result[capMemory]>=result[capBpfMemory] and
    record.baseMemory>=0 and record.baseMemory<=result[capMemory]-result[capBpfMemory],
    "limits","invalid reserved namespace memory floor")
  result[capMemory]-=record.baseMemory+result[capBpfMemory]
  result[capBpfMemory]=0
  checkReservation(record.preparationUsage,default(ResourceBudget),result,"limits.lease_preparation")
  for kind in ResourceKind:result[kind]-=record.preparationUsage[kind]

proc privatePreparationBudget*(ledger:ResourceLedger; id:ReservationId;
                                owner:ResourceOwner; generation:string):ResourceBudget =
  ## Only a verified pending workload reservation can prepare its private
  ## graph. This is the remaining additive budget, not a second lease.
  discard preparationBudget(ledger,id,owner,generation)
  let record=ledger.records[id]
  check(record.proxyRequired and
    (record.isSharedInstance or lpWorkload in record.preparationRoles) and
    lpPrivateProxy notin record.preparationRoles and record.engineCpuSets.len==0,
    "limits","private graph preparation unavailable or already claimed")
  preparationRemaining(record)

proc claimedEngineCpus(ledger:ResourceLedger):seq[int] =
  # The multiset counts retained execution slots, not exclusive hardware.
  # Each graph must retain disjoint process sets for its own worker and
  # queue receipts. Independent leases may deliberately share logical
  # CPUs; the existing worker/process ceilings remain globally additive.
  for record in ledger.records.values:
    var seen=initHashSet[int]()
    for cpus in record.engineCpuSets:
      check(validCpuIds(cpus),"limits.affinity","invalid retained engine CPU set")
      for cpu in cpus:
        check(cpu notin seen,"limits.affinity","duplicate CPU within retained private graph")
        seen.incl(cpu)
        result.add(cpu)
  result.sort()

proc ledgerResourceSummary*(ledger:ResourceLedger):JsonNode =
  ## Physical reservations (shared BPF allocation only once), not
  ## measured RSS, live socket/flow counts or current traffic rates.
  var phases:array[ReservationPhase,int]
  var infrastructure:array[ReservationPhase,int]
  for record in ledger.records.values:inc phases[record.phase]
  for record in ledger.infrastructure.values:inc infrastructure[record.phase]
  result= %*{"reserved":resourceBudgetJson(ledger.total),"retained_host_slots":ledger.hostSlots,
    "workload_reservations":ledger.records.len,"infrastructure_reservations":ledger.infrastructure.len}
  result["workload_phases"]=newJObject()
  result["infrastructure_phases"]=newJObject()
  for phase in ReservationPhase:
    result["workload_phases"][$phase]= %phases[phase]
    result["infrastructure_phases"][$phase]= %infrastructure[phase]
  result["retained_engine_cpu_slots"]= %claimedEngineCpus(ledger).len

proc privateEngineCpuPlan(ledger:ResourceLedger; plane:DataPlanePlan;
                          effective:openArray[int]):seq[seq[int]] =
  engineCpuPlan(plane,effective,claimedEngineCpus(ledger))

proc fitPrivateWorkers*(ledger:ResourceLedger; candidate:CandidateGeneration;
                        selected:var EffectiveCandidate; effective:openArray[int];
                        owner=default(ResourceOwner)) =
  check(selected.generation==candidate.digest and validCpuIds(effective),
    "limits.affinity","invalid generation or delegated CPU inventory")
  let retained=claimedEngineCpus(ledger)
  let occupied=toHashSet(retained)
  var unused=0'i64
  for cpu in effective:
    if cpu notin occupied: inc unused
  var workers=candidate.transport.globalLimits[capWorkers]-ledger.total[capWorkers]
  workers=min(workers,min(candidate.transport.perUid[capWorkers],selected.transport.classLimits[capWorkers]))
  if owner.identity.len>0:
    let used=ledger.ownerUsage.getOrDefault(owner)[capWorkers]
    workers=min(workers,candidate.transport.perUid[capWorkers]-ledger.uidUsage.getOrDefault(owner.uid)[capWorkers])
    workers=min(workers,selected.transport.classLimits[capWorkers]-used)
    for record in ledger.records.values:
      if record.owner==owner and record.generation!=candidate.digest:
        workers=min(workers,record.admittedCeiling[capWorkers]-used)
  # Reserve fixed groups and one slot per adaptive process first.
  # Tunnel processes consume a CPU slot but no TPROXY worker quota.
  # Competing leases reduce optional parallelism, not mandatory
  # admission capacity. The exact CPU assignment is checked below
  # against the delegated effective set and all explicit affinity pools.
  var adaptive,fixed=0'i64
  for group in selected.transport.groups:
    let b=group.backend
    let count=int64(b.processes)
    if b.driver==dkTunnel:fixed+=count
    elif b.adaptiveWorkers:adaptive+=count
    else:
      fixed+=count*int64(b.workers)
      workers-=count*int64(b.workers)
  check(fixed+adaptive<=int64(effective.len),"limits.affinity",
    "mandatory worker slots exceed delegated CPU capacity")
  let available=max(unused,fixed+adaptive)-fixed
  var capacity=min(available,workers)
  check(capacity>=adaptive,"limits.affinity","mandatory process or worker capacity unavailable")
  for i in 0..<selected.transport.groups.len:
    let b=selected.transport.groups[i].backend
    if not b.adaptiveWorkers:continue
    let width=min(b.workers,int(capacity div adaptive))
    setGroupWidth(selected,i,width)
    capacity-=int64(width)*int64(b.processes)
    adaptive-=int64(b.processes)
  # Validate actual CPU IDs and explicit fixed pools before reservation.
  discard engineCpuPlan(planCandidateDataPlane(candidate,selected,[]),effective,retained)

proc previewPrivateEngineCpus*(ledger:ResourceLedger; candidate:CandidateGeneration;
                               selected:EffectiveCandidate; effective:openArray[int]):JsonNode =
  ## Hypothetical new private instance only. Empty listener occupancy
  ## means theoretical port capacity, NOT authenticated free listeners.
  ## No reservation, kernel mutation or admission. UID usage is unknown here.
  let plane=planCandidateDataPlane(candidate,selected,[])
  check(plane.privateProxy,"limits.affinity","not a private engine selection")
  let processes=int64(plane.processes.len)+2 # HEV + 3proxy + readiness probe
  let retained=claimedEngineCpus(ledger)
  var slots=0'i64
  for engine in plane.processes:
    slots+=int64(if engine.backend.driver==dkTproxy:engine.backend.workers else:1)
  var fit=true
  for kind in {capProcesses, capWorkers}:
    let amount=if kind==capProcesses:processes else:plane.workers
    let ceiling=candidate.transport.globalLimits[kind]
    if amount>ceiling or ledger.total[kind]>ceiling-amount or
        amount>selected.transport.classLimits[kind] or amount>candidate.transport.perUid[kind]:
      fit=false
  result= %*{"hypothetical":true,"engine_processes":plane.processes.len,
    "service_processes_including_probe":processes,"tproxy_workers":plane.workers,
    "requested_cpu_slots":slots,"effective_cpu_slots":effective.len,
    "retained_cpu_slots":retained.len,"process_worker_budget_fit":fit,
    "cpu_fit":false,"admission_verified":false}
  try:
    var fitted=selected
    fitPrivateWorkers(ledger,candidate,fitted,effective)
    let proposed=planCandidateDataPlane(candidate,fitted,[])
    result["effective_workers"]= %proposed.workers
    let sets=privateEngineCpuPlan(ledger,proposed,effective)
    result["cpu_fit"]= %true
    var rows=newJArray()
    for i,cpus in sets:
      if i>=16:break
      let text=cpuList(cpus)
      rows.add(%*{"process":i,"cpu_count":cpus.len,
        "cpu_set":(if text.len<=512: %text else:newJNull())})
    result["proposed_cpu_sets"]=rows
    result["omitted_processes"]= %(sets.len-rows.len)
  except ValueError as exc:
    result["cpu_fit_reason"]= %exc.msg

proc planPrivateEngineCpus*(ledger:ResourceLedger; id:ReservationId;
                            owner:ResourceOwner; generation:string;
                            plane:DataPlanePlan; effective:openArray[int]):seq[seq[int]] =
  let budget=privatePreparationBudget(ledger,id,owner,generation)
  check(plane.privateProxy and plane.workers<=budget[capWorkers] and
    int64(plane.processes.len)+2<=budget[capProcesses],
    "limits.affinity","unreserved private CPU plan")
  privateEngineCpuPlan(ledger,plane,effective)

proc applyLeasePreparation(record:var Reservation; role:LeasePreparationRole;
                            charge:ResourceBudget) =
  ## Update a local record only; publish after every check succeeds.
  check(role notin record.preparationRoles and
    (role!=lpPrivateProxy or record.proxyRequired),
    "limits","duplicate or unselected preparation owner")
  check(charge[capReservedFds]>0 and
    charge[capLeases]==0 and charge[capPending]==0 and
    charge[capBpfMemory]==0 and charge[capInstances]==0 and
    charge[capVethQueues]==0 and charge[capNapiThreads]==0 and charge[capRfsEntries]==0 and
    charge[capFlows]==0,
    "limits","invalid additive preparation charge")
  if role==lpWorkload:
    check(charge[capProcesses]==0 and charge[capWorkers]==0,
      "limits","workload claim includes private service tasks")
  else:
    check(record.engineCpuSets.len>0 and charge[capProcesses]==int64(record.engineCpuSets.len)+2 and
      charge[capWorkers]==record.engineWorkerCount and charge[capMemory]>0,
      "limits","private service CPU or process charge is incomplete")
    for kind in workloadRateCaps:
      check(charge[kind]==0,"limits","private service may not duplicate the workload rate reservation")
  let remaining=preparationRemaining(record)
  checkReservation(default(ResourceBudget),charge,remaining,"limits.lease_preparation")
  for kind in ResourceKind:record.preparationUsage[kind]+=charge[kind]
  record.preparationRoles.incl(role)
  if role==lpWorkload:record.workloadPreparation=charge
  else:record.privatePreparation=charge

proc claimLeasePreparation*(ledger:var ResourceLedger; id:ReservationId;
                            owner:ResourceOwner; generation:string;
                            role:LeasePreparationRole; charge:ResourceBudget) =
  discard preparationBudget(ledger,id,owner,generation)
  check(role==lpWorkload,"limits","private graph requires atomic preparation")
  var record=ledger.records[id]
  applyLeasePreparation(record,role,charge)
  ledger.records[id]=record

proc claimPrivateProxyPreparation*(ledger:var ResourceLedger; id:ReservationId;
                                  owner:ResourceOwner; generation:string;
                                  plane:DataPlanePlan; effective:openArray[int];
                                  expected:seq[seq[int]]; charge:ResourceBudget) =
  ## Revalidate the pure CPU plan against retained ownership. Neither CPU
  ## slots nor service resources become owned if any charge is rejected.
  let cpuSets=planPrivateEngineCpus(ledger,id,owner,generation,plane,effective)
  check(cpuSets==expected,"limits.affinity","private CPU plan changed")
  var record=ledger.records[id]
  record.engineCpuSets=cpuSets
  record.engineWorkerCount=plane.workers
  applyLeasePreparation(record,lpPrivateProxy,charge)
  ledger.records[id]=record

proc verifyPrivateGraphPreparation*(ledger:ResourceLedger; id:ReservationId;
                                    owner:ResourceOwner; generation:string;
                                    charge:ResourceBudget; cpus:seq[seq[int]];
                                    workers:int64):bool =
  ## The physical service allocation and CPU sets belong to the same
  ## retained lease in both its staging and active phases.
  if not ledger.records.hasKey(id):return false
  let record=ledger.records[id]
  if record.phase notin {rpPreparing,rpActive} or record.owner!=owner or
      record.generation!=generation or not record.proxyRequired or
      record.preparationRoles!=(if record.isSharedInstance:{lpPrivateProxy} else:{lpWorkload,lpPrivateProxy}) or
      record.privatePreparation!=charge or record.engineCpuSets!=cpus or
      record.engineWorkerCount!=workers:return false
  for kind in ResourceKind:
    if record.workloadPreparation[kind]<0 or charge[kind]<0 or
        record.preparationUsage[kind]<charge[kind] or
        record.preparationUsage[kind]-charge[kind]!=record.workloadPreparation[kind]:
      return false
  try:
    discard preparationRemaining(record)
    discard claimedEngineCpus(ledger)
    true
  except ValueError:false

proc privateGraphBpfCapacity*(ledger:ResourceLedger; id,pool:ReservationId;
                             owner:ResourceOwner; generation:string):ResourceBudget =
  ## Only capacity remaining after the workload and private service
  ## claims may pay the additional private kernel-owner overhead.
  check(ledger.records.hasKey(id) and ledger.infrastructure.hasKey(pool),
    "limits.bpf","unknown private graph or shared pool")
  let record=ledger.records[id]
  let shared=ledger.infrastructure[pool]
  check(record.pool==pool and shared.kind==ikBpfPool and
    shared.phase in {rpPreparing,rpActive} and shared.servicePreparationClaimed and
    record.phase in {rpPreparing,rpActive} and record.owner==owner and
    record.generation==generation and record.proxyRequired and
    record.preparationRoles==(if record.isSharedInstance:{lpPrivateProxy} else:{lpWorkload,lpPrivateProxy}),
    "limits.bpf","private graph capacity scope changed")
  preparationRemaining(record)

proc workloadPreparationCharge*(ledger:ResourceLedger; id,pool:ReservationId;
                                generation:string):ResourceBudget =
  check(ledger.records.hasKey(id),"limits.bpf","unknown workload reservation")
  let record=ledger.records[id]
  check(record.pool==pool and record.phase==rpPreparing and record.generation==generation and
    lpWorkload in record.preparationRoles,"limits.bpf","workload preparation claim unavailable")
  record.workloadPreparation

proc verifyLeasePreparation*(ledger:ResourceLedger; id:ReservationId;
                             owner:ResourceOwner; generation:string):bool =
  discard preparationBudget(ledger,id,owner,generation)
  let record=ledger.records[id]
  if record.isSharedInstance:
    record.preparationRoles=={lpPrivateProxy}
  elif record.sharedInstance!=0:
    record.preparationRoles=={lpWorkload}
  else:
    record.preparationRoles==(if record.proxyRequired:{lpWorkload,lpPrivateProxy} else:{lpWorkload})

proc addBudget(a: var ResourceBudget; b: ResourceBudget) =
  for kind in ResourceKind:
    check(b[kind]>=0 and a[kind]>=0 and b[kind]<=high(int64)-a[kind],
      "limits","resource ledger overflow")
    a[kind] += b[kind]

proc subtractBudget(a: var ResourceBudget; b: ResourceBudget) =
  for kind in ResourceKind:
    check(b[kind]>=0 and a[kind]>=b[kind],"limits","resource ledger underflow")
    a[kind] -= b[kind]

proc emptyBudget(a: ResourceBudget): bool =
  for n in a:
    if n!=0: return false
  true

proc physicalBudget(resources:ResourceBudget; pool:ReservationId):ResourceBudget =
  ## The physical shared kernel allocation is reserved once, including
  ## its memory ceiling. Per-owner occupied entries and BPF byte budgets
  ## are logical subreservations of that exact pool. All non-BPF memory,
  ## link counts and descriptors remain additive. A subreservation is
  ## not a measured per-object kernel allocation.
  result=resources
  if pool!=0:
    check(resources[capBpfMemory]>=0 and resources[capBpfMemory]<=resources[capMemory],
      "limits.bpf","invalid shared BPF memory subreservation")
    result[capBpfMapEntries]=0
    result[capMemory]-=resources[capBpfMemory]
    result[capBpfMemory]=0

proc checkPoolEntries(ledger:ResourceLedger; pool:ReservationId; resources:ResourceBudget) =
  let entries=resources[capBpfMapEntries]
  let bytes=resources[capBpfMemory]
  if entries==0:
    check(pool==0 and bytes==0,"limits.bpf","empty map occupancy cannot name a pool")
    return
  check(entries>0 and bytes>=0 and pool!=0 and ledger.infrastructure.hasKey(pool),
    "limits.bpf","map occupancy requires a reserved shared pool")
  let record=ledger.infrastructure[pool]
  let used=ledger.poolEntries.getOrDefault(pool)
  let memory=ledger.poolMemory.getOrDefault(pool)
  check(record.kind==ikBpfPool and record.phase in {rpPreparing,rpActive} and
    used>=0 and used<=record.budget[capBpfMapEntries] and
    entries<=record.budget[capBpfMapEntries]-used and
    memory>=0 and memory<=record.budget[capBpfMemory] and
    bytes<=record.budget[capBpfMemory]-memory,
    "limits.bpf","shared map or BPF memory capacity exhausted or unavailable")

proc addPoolEntries(ledger:var ResourceLedger; pool:ReservationId; amount:ResourceBudget) =
  if pool==0:return
  let used=ledger.poolEntries.getOrDefault(pool)
  let count=amount[capBpfMapEntries]
  let memory=ledger.poolMemory.getOrDefault(pool)
  let bytes=amount[capBpfMemory]
  check(used>=0 and count>=0 and count<=high(int64)-used and
    memory>=0 and bytes>=0 and bytes<=high(int64)-memory,
    "limits.bpf","pool occupancy overflow")
  if count>0:ledger.poolEntries[pool]=used+count
  if bytes>0:ledger.poolMemory[pool]=memory+bytes

proc subtractPoolEntries(ledger:var ResourceLedger; pool:ReservationId; amount:ResourceBudget) =
  if pool==0:return
  let count=amount[capBpfMapEntries]
  let used=ledger.poolEntries.getOrDefault(pool)
  let bytes=amount[capBpfMemory]
  let memory=ledger.poolMemory.getOrDefault(pool)
  check(count>=0 and used>=count and bytes>=0 and memory>=bytes,
    "limits.bpf","pool occupancy underflow")
  if count==used:ledger.poolEntries.del(pool)
  else:ledger.poolEntries[pool]=used-count
  if bytes==memory:ledger.poolMemory.del(pool)
  else:ledger.poolMemory[pool]=memory-bytes

proc verifyPoolOccupancy(ledger:ResourceLedger) =
  var expected=initTable[ReservationId,int64]()
  var expectedMemory=initTable[ReservationId,int64]()
  proc includeOwner(pool:ReservationId; budget:ResourceBudget) =
    if pool==0:
      check(budget[capBpfMapEntries]==0 and budget[capBpfMemory]==0,
        "limits.bpf","owner without reserved pool")
      return
    let amount=budget[capBpfMapEntries]
    let used=expected.getOrDefault(pool)
    let bytes=budget[capBpfMemory]
    let memory=expectedMemory.getOrDefault(pool)
    check(amount>0 and used<=high(int64)-amount and bytes>=0 and
      memory<=high(int64)-bytes,"limits.bpf","invalid map or memory occupancy")
    expected[pool]=used+amount
    if bytes>0:expectedMemory[pool]=memory+bytes
  for record in ledger.records.values:includeOwner(record.pool,record.budget)
  for record in ledger.infrastructure.values:
    if record.kind==ikBpfPool:
      check(record.pool==0,"limits.bpf","nested map pool")
    else:includeOwner(record.pool,record.budget)
  check(expected==ledger.poolEntries and expectedMemory==ledger.poolMemory,
    "limits.bpf","retained map or memory occupancy differs")
  for pool,used in expected:
    check(ledger.infrastructure.hasKey(pool),"limits.bpf","missing retained map pool")
    let record=ledger.infrastructure[pool]
    check(record.kind==ikBpfPool and used<=record.budget[capBpfMapEntries] and
      expectedMemory.getOrDefault(pool)<=record.budget[capBpfMemory],
      "limits.bpf","retained pool capacity exceeded")

proc reserveInfrastructure*(ledger:var ResourceLedger; candidate:CandidateGeneration;
                            kind:InfrastructureKind; resources:ResourceBudget;
                            pool:ReservationId=0):ReservationId =
  ## Shared service and BPF pool costs are charged exactly once to the
  ## global budget, not silently multiplied by the number of users or
  ## assigned a fabricated application UID. A replacement must retire
  ## the previous shared owner first; a new digest is not a second owner.
  check(candidate.digest.len==64 and resources[capLeases]==0 and resources[capPending]==0 and
    resources[capReservedFds]>0 and resources[capMemory]>0 and
    resources[capBpfMemory]<=resources[capMemory],
    "limits.infrastructure","invalid infrastructure reservation")
  if kind==ikBpfPool:
    check(pool==0 and resources[capBpfMapEntries]>0 and resources[capBpfMemory]>0 and
      resources[capProcesses]==0 and resources[capInstances]==0,
      "limits.infrastructure","invalid shared BPF pool charge")
  else:
    check(resources[capInstances]==1 and resources[capProcesses]>0,
      "limits.infrastructure","shared service instance and processes must be charged")
    checkPoolEntries(ledger,pool,resources)
  for record in ledger.infrastructure.values:
    check(record.kind!=kind,
      "limits.infrastructure","duplicate shared owner across generations")
  check(ledger.generationRefs.hasKey(candidate.digest) or
    ledger.generationRefs.len<candidate.transport.lifecycle.retainedGenerations,
    "limits.infrastructure","generation capacity exhausted")
  let physical=physicalBudget(resources,pool)
  checkReservation(ledger.total,physical,candidate.transport.globalLimits,"limits.global_limits")
  check(ledger.next<high(ReservationId),"limits","reservation identifier exhausted")
  inc ledger.next
  result=ledger.next
  ledger.infrastructure[result]=InfrastructureReservation(kind:kind,
    generation:candidate.digest,budget:resources,phase:rpPreparing,pool:pool)
  addBudget(ledger.total,physical)
  addPoolEntries(ledger,pool,resources)
  ledger.generationRefs[candidate.digest]=ledger.generationRefs.getOrDefault(candidate.digest)+1

proc infrastructureBudget*(ledger:ResourceLedger; id:ReservationId; kind:InfrastructureKind;
                           generation:string):ResourceBudget =
  check(ledger.infrastructure.hasKey(id),"limits.infrastructure","unknown shared owner")
  let record=ledger.infrastructure[id]
  check(record.kind==kind and record.generation==generation and record.phase==rpPreparing,
    "limits.infrastructure","shared owner preparation mismatch")
  record.budget

proc claimBpfPoolPreparation*(ledger:var ResourceLedger; id:ReservationId;
                              generation:string) =
  discard infrastructureBudget(ledger,id,ikBpfPool,generation)
  check(not ledger.infrastructure[id].servicePreparationClaimed,
    "limits.bpf","native pool already claimed this reservation")
  ledger.infrastructure[id].servicePreparationClaimed=true

proc bpfPreparationBudget*(ledger:ResourceLedger; id,pool:ReservationId;
                           generation:string):ResourceBudget =
  check(pool!=0 and ledger.infrastructure.hasKey(pool),
    "limits.bpf","unknown native pool reservation")
  let shared=ledger.infrastructure[pool]
  check(shared.kind==ikBpfPool and shared.phase in {rpPreparing,rpActive} and
    shared.servicePreparationClaimed,"limits.bpf","native pool unavailable")
  if ledger.records.hasKey(id):
    let record=ledger.records[id]
    check(record.pool==pool and record.phase==rpPreparing and record.generation==generation,
      "limits.bpf","lease reservation belongs to another pool or generation")
    result=record.budget
  else:
    check(ledger.infrastructure.hasKey(id),"limits.bpf","unknown owner reservation")
    let record=ledger.infrastructure[id]
    check(record.kind!=ikBpfPool and record.pool==pool and
      record.phase==rpPreparing and record.generation==generation,
      "limits.bpf","infrastructure reservation belongs to another pool or generation")
    result=record.budget
  check(result[capBpfMapEntries]>0,"limits.bpf","owner has no reserved occupancy")

proc claimDnsGraphPreparation*(ledger:var ResourceLedger; id:ReservationId; generation:string) =
  discard infrastructureBudget(ledger,id,ikDnsGraph,generation)
  check(not ledger.infrastructure[id].servicePreparationClaimed,
    "limits.infrastructure","DNS graph preparation already claimed")
  ledger.infrastructure[id].servicePreparationClaimed=true

proc confirmInfrastructureReady*(ledger:var ResourceLedger; id:ReservationId; generation:string) =
  check(ledger.infrastructure.hasKey(id),"limits.infrastructure","unknown shared owner")
  check(ledger.infrastructure[id].phase==rpPreparing and ledger.infrastructure[id].generation==generation,
    "limits.infrastructure","shared owner not prepared")
  ledger.infrastructure[id].phase=rpActive

proc beginInfrastructureRetirement*(ledger:var ResourceLedger; id:ReservationId) =
  check(ledger.infrastructure.hasKey(id),"limits.infrastructure","unknown shared owner")
  if ledger.infrastructure[id].phase!=rpQuarantined:
    ledger.infrastructure[id].phase=rpRetiring

proc quarantineInfrastructure*(ledger:var ResourceLedger; id:ReservationId) =
  check(ledger.infrastructure.hasKey(id),"limits.infrastructure","unknown shared owner")
  ledger.infrastructure[id].phase=rpQuarantined

proc confirmInfrastructureRetired*(ledger:var ResourceLedger; id:ReservationId) =
  check(ledger.infrastructure.hasKey(id),"limits.infrastructure","unknown shared owner")
  let record=ledger.infrastructure[id]
  check(record.phase in {rpRetiring,rpQuarantined},
    "limits.infrastructure","shared owner not retired")
  if record.kind==ikBpfPool:
    check(ledger.poolEntries.getOrDefault(id)==0 and ledger.poolMemory.getOrDefault(id)==0,
      "limits.bpf","pool still has live owners")
  subtractPoolEntries(ledger,record.pool,record.budget)
  subtractBudget(ledger.total,physicalBudget(record.budget,record.pool))
  let refs=ledger.generationRefs.getOrDefault(record.generation)
  check(refs>0,"limits.infrastructure","generation ledger underflow")
  if refs==1:ledger.generationRefs.del(record.generation)
  else:ledger.generationRefs[record.generation]=refs-1
  ledger.infrastructure.del(id)

proc verifyHostSlotInventory(ledger:ResourceLedger; maximum:int):HashSet[int] =
  check(maximum>=0,"veth.host.max_leases","invalid physical slot capacity")
  result=initHashSet[int]()
  for record in ledger.records.values:
    check(record.hostSlots in 0..1,"veth.host","invalid lease slot charge")
    if record.hostSlots==0:
      check(record.hostSlot == -1,"veth.host","non-veth lease owns a slot")
    else:
      check(record.hostSlot in 0..<maximum and record.hostSlot notin result,
        "veth.host","duplicate or out-of-range retained slot")
      result.incl(record.hostSlot)
  check(result.len==ledger.hostSlots,"veth.host","slot count and owner inventory disagree")

proc reservedHostSlot*(ledger:ResourceLedger; id:ReservationId; owner:ResourceOwner;
                       generation:string):int =
  ## Exact reservation identity, not a second allocator at each adapter.
  discard preparationBudget(ledger,id,owner,generation)
  let record=ledger.records[id]
  check(record.hostSlots==1 and record.hostSlot>=0,"veth.host","lease has no host slot")
  record.hostSlot

proc hostZoneOccupied*(occupied:HostConntrackZoneInventory; zone:uint16):bool =
  zone==0 or (occupied[int(zone) shr 3] and uint8(1 shl (int(zone) and 7)))!=0

proc reserveHostConntrackZone*(ledger:var ResourceLedger; id:ReservationId;
                               owner:ResourceOwner; candidate:CandidateGeneration;
                               occupied:HostConntrackZoneInventory):uint16 =
  discard preparationBudget(ledger,id,owner,candidate.digest)
  var record=ledger.records[id]
  check(record.hostZoneRequired and record.hostSlots==0 and record.hostZone==0 and
    candidate.firewall.hostZoneFirst!=0 and candidate.firewall.hostZoneFirst<=candidate.firewall.hostZoneLast,
    "network.host","exclusive conntrack-zone reservation required")
  var used=occupied
  for other in ledger.records.values:
    if other.hostZone!=0:
      used[int(other.hostZone) shr 3]=used[int(other.hostZone) shr 3] or
        uint8(1 shl (int(other.hostZone) and 7))
  for zone in int(candidate.firewall.hostZoneFirst)..int(candidate.firewall.hostZoneLast):
    if not hostZoneOccupied(used,uint16(zone)):
      result=uint16(zone)
      record.hostZone=result
      ledger.records[id]=record
      return
  reject("network.host","no empty exclusively reserved conntrack zone")

proc reservedHostConntrackZone*(ledger:ResourceLedger; id:ReservationId;
                                owner:ResourceOwner; generation:string):uint16 =
  check(ledger.records.hasKey(id),"network.host","missing host zone reservation")
  let record=ledger.records[id]
  check(record.owner==owner and record.generation==generation,"network.host","host zone owner changed")
  record.hostZone

proc confirmHostConntrackZoneRetired*(ledger:var ResourceLedger; id:ReservationId;
                                       owner:ResourceOwner; generation:string; zone:uint16) =
  ## Called only after final absence readback with the assignment fence removed.
  ## Keep the numeric zone reserved until the entire lease is retired.
  check(ledger.records.hasKey(id),"network.host","missing host zone retirement owner")
  var record=ledger.records[id]
  check(zone!=0 and record.hostZoneRequired and record.hostZone==zone and
    record.owner==owner and record.generation==generation and
    record.phase in {rpRetiring,rpQuarantined},
    "network.host","host zone retirement identity changed")
  record.hostZoneRetired=true
  ledger.records[id]=record

proc hostZoneLedgerSelfTest*():bool =
  var candidate:CandidateGeneration
  candidate.digest=repeat('a',64)
  candidate.firewall.hostZoneFirst=60000
  candidate.firewall.hostZoneLast=60002
  let owner:ResourceOwner=(uid:1000'u32,identity:"test")
  var ledger:ResourceLedger
  for id in 1'u64..3'u64:
    ledger.records[id]=Reservation(owner:owner,generation:candidate.digest,
      phase:rpPreparing,hostZoneRequired:true)
  var occupied:HostConntrackZoneInventory
  occupied[7500]=1 # 60000 is already occupied
  if reserveHostConntrackZone(ledger,1,owner,candidate,occupied)!=60001:return false
  if reserveHostConntrackZone(ledger,2,owner,candidate,occupied)!=60002:return false
  try:
    confirmHostConntrackZoneRetired(ledger,1,owner,candidate.digest,60001)
    return false
  except ValueError:discard
  ledger.records[1].phase=rpQuarantined
  try:
    confirmHostConntrackZoneRetired(ledger,1,owner,candidate.digest,60002)
    return false
  except ValueError:discard
  confirmHostConntrackZoneRetired(ledger,1,owner,candidate.digest,60001)
  if not ledger.records[1].hostZoneRetired:return false
  try:
    discard reserveHostConntrackZone(ledger,3,owner,candidate,occupied)
    return false
  except ValueError:discard
  reservedHostConntrackZone(ledger,1,owner,candidate.digest)==60001 and
    reservedHostConntrackZone(ledger,3,owner,candidate.digest)==0

proc verifyLedgerLimits*(ledger: ResourceLedger; candidate: CandidateGeneration;
                         selectedClasses: Table[ResourceOwner,string]) =
  ## The activation owner resolves current authenticated selectors for
  ## every retained canonical identity. A class name in a retired receipt
  ## must never become the policy authority for a new generation.
  let zero: ResourceBudget = default(ResourceBudget)
  verifyPoolOccupancy(ledger)
  discard claimedEngineCpus(ledger)
  checkReservation(zero,ledger.total,candidate.transport.globalLimits,"limits.global_limits")
  discard verifyHostSlotInventory(ledger,candidate.veth.maxLeases)
  var zones=initHashSet[uint16]()
  for record in ledger.records.values:
    if record.hostZone!=0:
      check(record.hostZoneRequired and record.hostZone notin zones and
        record.hostZone in candidate.firewall.hostZoneFirst..candidate.firewall.hostZoneLast,
        "network.host","retained zone conflicts with candidate reservation")
      zones.incl(record.hostZone)
    elif record.phase==rpActive:
      check(not record.hostZoneRequired,"network.host","active host lease lacks its zone")
  check(ledger.ownerUsage.len<=candidate.transport.bounds.maxIdentities,
    "defaults.configuration.max_identities","retained identities exceed candidate")
  check(ledger.generationRefs.len<=candidate.transport.lifecycle.retainedGenerations,
    "defaults.lifecycle.transaction.retained_generations","retained generations exceed candidate")
  for used in ledger.uidUsage.values:
    checkReservation(zero,used,candidate.transport.perUid,"limits.per_uid")
  for owner, used in ledger.ownerUsage:
    check(selectedClasses.hasKey(owner),"limits.classes","retained owner missing current class")
    let name = selectedClasses[owner]
    check(candidate.transport.classes.hasKey(name),"limits.classes","retained class missing")
    checkReservation(zero,used,candidate.transport.classes[name],"limits.classes." & name)

proc reserveCandidate*(ledger: var ResourceLedger; candidate: CandidateGeneration;
                       selected: EffectiveCandidate; owner: ResourceOwner;
                       resources: ResourceBudget; pool:ReservationId=0): ReservationId =
  ## Internal single-owner API, never a workload IPC operation. Caller
  ## inventories resources for the actual path and reserves every dimension
  ## before the first kernel, file, process or BPF mutation. Reservations
  ## are not a substitute for active session/flow/rate enforcement.
  check(owner.uid!=0 and validName(owner.identity),"limits","unauthenticated canonical resource owner")
  check(selected.generation==candidate.digest and candidate.digest.len==64,
    "limits","resource selection generation mismatch")
  let className = selected.transport.profile.limitsClass
  check(candidate.transport.classes.hasKey(className),"limits.classes","selected class unavailable")
  let ceiling = candidate.transport.classes[className]
  check(resources[capLeases]==1 and resources[capPending]==1 and
    resources[capReservedFds]>0 and resources[capMemory]>0 and
    resources[capBpfMemory]>=0 and resources[capBpfMemory]<=resources[capMemory],
    "limits","incomplete lease, pending, descriptor or memory reservation")
  # Queue/qdisc and BPF memory are distinct allocations. A BPF subcap
  # cannot also satisfy the known non-BPF memory floor.
  check(resources[capMemory]-resources[capBpfMemory]>=selected.minimumResources[capMemory],
    "limits.memory_bytes","non-BPF queue-memory reservation overlaps BPF subcap")
  if selected.minimumResources[capBpfLinks]>0:
    check(resources[capBpfMapEntries]>0 and resources[capBpfMemory]>0,
      "limits","BPF maps and memory must be accounted")
  for kind in ResourceKind:
    check(resources[kind]>=selected.minimumResources[kind],"limits","reservation below selected path minimum")
  let slots = if selected.linkEndpoints>0: 1 else: 0
  let occupied=verifyHostSlotInventory(ledger,candidate.veth.maxLeases)
  check(ledger.hostSlots<=candidate.veth.maxLeases-slots,"veth.host.max_leases","physical slot capacity exhausted")
  var slot= -1
  if slots==1:
    for index in 0..<candidate.veth.maxLeases:
      if index notin occupied:
        slot=index
        break
    check(slot>=0,"veth.host.max_leases","no unowned physical slot")
  check(ledger.ownerUsage.hasKey(owner) or ledger.ownerUsage.len<candidate.transport.bounds.maxIdentities,
    "defaults.configuration.max_identities","identity capacity exhausted")
  check(ledger.generationRefs.hasKey(candidate.digest) or
    ledger.generationRefs.len<candidate.transport.lifecycle.retainedGenerations,
    "defaults.lifecycle.transaction.retained_generations","generation capacity exhausted")
  let uidUsed = ledger.uidUsage.getOrDefault(owner.uid)
  let ownerUsed = ledger.ownerUsage.getOrDefault(owner)
  checkPoolEntries(ledger,pool,resources)
  let physical=physicalBudget(resources,pool)
  checkReservation(ledger.total,physical,candidate.transport.globalLimits,"limits.global_limits")
  checkReservation(uidUsed,resources,candidate.transport.perUid,"limits.per_uid")
  checkReservation(ownerUsed,resources,ceiling,"limits.classes." & className)
  # While an old generation is still alive its admitted ceiling also
  # constrains overlapping preparation; it is not a new policy selection.
  # No multiplication by generation, lease, worker or profile is permitted.
  for record in ledger.records.values:
    if record.owner==owner and record.generation!=candidate.digest:
      checkReservation(ownerUsed,resources,record.admittedCeiling,"limits.retained_generation")
  check(ledger.next<high(ReservationId),"limits","reservation identifier exhausted")
  inc ledger.next
  result = ledger.next
  ledger.records[result] = Reservation(owner:owner,generation:candidate.digest,limitClass:className,
    phase:rpPreparing,budget:resources,admittedCeiling:ceiling,hostSlots:slots,hostSlot:slot,
    transitSlot:(if selected.transport.topology.kind==tkApplicationEgressHost: slot else: -1),
    pool:pool,proxyRequired:selected.transport.needsPrivateProxy,
    baseMemory:selected.minimumResources[capMemory],
    hostZoneRequired:selected.transport.topology.kind==tkHost and resources[capFlows]>0)
  addBudget(ledger.total,physical)
  addPoolEntries(ledger,pool,resources)
  var u = uidUsed
  addBudget(u,resources)
  ledger.uidUsage[owner.uid]=u
  var o = ownerUsed
  addBudget(o,resources)
  ledger.ownerUsage[owner]=o
  ledger.generationRefs[candidate.digest]=ledger.generationRefs.getOrDefault(candidate.digest)+1
  ledger.hostSlots+=slots

proc reservedTransitSlot*(ledger:ResourceLedger; id:ReservationId; owner:ResourceOwner;
                          generation:string):int =
  check(ledger.records.hasKey(id),"limits","unknown transit slot reservation")
  let record=ledger.records[id]
  check(record.owner==owner and record.generation==generation and record.transitSlot>=0,
    "limits","transit slot owner or generation mismatch")
  record.transitSlot

proc sharedInstanceAttachments*(ledger:ResourceLedger; id:ReservationId):int =
  if not ledger.records.hasKey(id):return 0
  ledger.records[id].attachedLeases.len

proc verifyTransitSlotInventory(ledger:ResourceLedger; maxLeases:int):HashSet[int] =
  for record in ledger.records.values:
    if record.transitSlot>=0:
      check(record.transitSlot in 0..<maxLeases and record.transitSlot notin result,
        "veth.transit","duplicate or out-of-range transit slot")
      result.incl(record.transitSlot)

proc reserveSharedInstance*(ledger: var ResourceLedger; candidate: CandidateGeneration;
                            selected: EffectiveCandidate; owner: ResourceOwner;
                            instanceKey: string; resources: ResourceBudget;
                            pool: ReservationId = 0): ReservationId =
  ## Reserve a reusable shared E/3proxy/engine bundle for identity_generation.
  ## Charges capInstances=1, capProcesses, capWorkers, E-H link endpoints and
  ## private service BPF once; does not charge a workload capLeases slot.
  check(owner.uid!=0 and validName(owner.identity) and instanceKey.len==64,
    "limits","unauthenticated shared instance owner")
  check(selected.generation==candidate.digest and candidate.digest.len==64 and
    isSharedPrivate(selected.transport),"limits","selection does not use shared private E")
  let className = selected.transport.profile.limitsClass
  check(candidate.transport.classes.hasKey(className),"limits.classes","selected class unavailable")
  let ceiling = candidate.transport.classes[className]
  check(resources[capLeases]==0 and resources[capInstances]==1 and resources[capPending]==1 and
    resources[capReservedFds]>0 and resources[capMemory]>0 and
    resources[capBpfMemory]>=0 and resources[capBpfMemory]<=resources[capMemory],
    "limits","incomplete shared instance reservation")
  let occupied = verifyHostSlotInventory(ledger,candidate.veth.maxLeases)
  check(ledger.hostSlots<=candidate.veth.maxLeases-1,"veth.host.max_leases","physical slot capacity exhausted")
  var slot = -1
  for index in 0..<candidate.veth.maxLeases:
    if index notin occupied:
      slot = index
      break
  check(slot>=0,"veth.host.max_leases","no unowned physical slot")
  check(ledger.ownerUsage.hasKey(owner) or ledger.ownerUsage.len<candidate.transport.bounds.maxIdentities,
    "defaults.configuration.max_identities","identity capacity exhausted")
  check(ledger.generationRefs.hasKey(candidate.digest) or
    ledger.generationRefs.len<candidate.transport.lifecycle.retainedGenerations,
    "defaults.lifecycle.transaction.retained_generations","generation capacity exhausted")
  let uidUsed = ledger.uidUsage.getOrDefault(owner.uid)
  let ownerUsed = ledger.ownerUsage.getOrDefault(owner)
  checkPoolEntries(ledger,pool,resources)
  let physical = physicalBudget(resources,pool)
  checkReservation(ledger.total,physical,candidate.transport.globalLimits,"limits.global_limits")
  checkReservation(uidUsed,resources,candidate.transport.perUid,"limits.per_uid")
  checkReservation(ownerUsed,resources,ceiling,"limits.classes." & className)
  for record in ledger.records.values:
    if record.owner==owner and record.generation!=candidate.digest:
      checkReservation(ownerUsed,resources,record.admittedCeiling,"limits.retained_generation")
  check(ledger.next<high(ReservationId),"limits","reservation identifier exhausted")
  inc ledger.next
  result = ledger.next
  let tuning = candidate.veth.link
  let threads = if tuning.napi.threaded: 2*tuning.queues.rx else: 0
  let baseMem = linkReservations(tuning,2,threads)[capMemory]
  check(resources[capMemory]-resources[capBpfMemory]>=baseMem,
    "limits.memory_bytes","shared instance non-BPF memory overlaps BPF subcap")
  ledger.records[result] = Reservation(owner:owner,generation:candidate.digest,limitClass:className,
    phase:rpPreparing,budget:resources,admittedCeiling:ceiling,hostSlots:1,hostSlot:slot,
    transitSlot: -1,pool:pool,proxyRequired:true,isSharedInstance:true,instanceKey:instanceKey,
    attachedLeases:initHashSet[ReservationId](),baseMemory:baseMem)
  addBudget(ledger.total,physical)
  addPoolEntries(ledger,pool,resources)
  var u = uidUsed
  addBudget(u,resources)
  ledger.uidUsage[owner.uid]=u
  var o = ownerUsed
  addBudget(o,resources)
  ledger.ownerUsage[owner]=o
  ledger.generationRefs[candidate.digest]=ledger.generationRefs.getOrDefault(candidate.digest)+1
  ledger.hostSlots+=1

proc promoteSharedInstance*(ledger: var ResourceLedger; id: ReservationId; instanceKey: string) =
  ## Mark the creating workload's reservation as the shared E owner so
  ## subsequent compatible attachments can reserve against it without
  ## duplicating E capacity, hostSlot or worker charges.
  check(ledger.records.hasKey(id) and instanceKey.len==64,"limits","unknown reservation for shared promotion")
  ledger.records[id].isSharedInstance = true
  ledger.records[id].instanceKey = instanceKey

proc reserveSharedAttachment*(ledger: var ResourceLedger; candidate: CandidateGeneration;
                              selected: EffectiveCandidate; owner: ResourceOwner;
                              instanceId: ReservationId; instanceKey: string;
                              resources: ResourceBudget; pool: ReservationId = 0): ReservationId =
  ## Reserve a distinct A workload attachment against an existing shared E instance.
  ## Charges capLeases=1, A-E transit slot and workload quota without duplicating
  ## E capInstances, capProcesses, capWorkers or E-H hostSlot.
  check(owner.uid!=0 and validName(owner.identity) and instanceKey.len==64,
    "limits","unauthenticated shared attachment owner")
  check(selected.generation==candidate.digest and candidate.digest.len==64 and
    isSharedPrivate(selected.transport),"limits","selection does not use shared private E")
  check(ledger.records.hasKey(instanceId),"limits","unknown shared private instance")
  let inst = ledger.records[instanceId]
  check(inst.isSharedInstance and inst.phase in {rpPreparing,rpActive} and
    inst.owner==owner and inst.generation==candidate.digest and inst.instanceKey==instanceKey,
    "limits","shared private instance incompatible or retiring")
  let className = selected.transport.profile.limitsClass
  check(candidate.transport.classes.hasKey(className),"limits.classes","selected class unavailable")
  let ceiling = candidate.transport.classes[className]
  check(resources[capLeases]==1 and resources[capInstances]==0 and resources[capPending]==1 and
    resources[capProcesses]==0 and resources[capWorkers]==0 and
    resources[capReservedFds]>0 and resources[capMemory]>0 and
    resources[capBpfMemory]>=0 and resources[capBpfMemory]<=resources[capMemory],
    "limits","incomplete shared attachment reservation")
  check(resources[capMemory]-resources[capBpfMemory]>=selected.attachmentMinimumResources[capMemory],
    "limits.memory_bytes","shared attachment non-BPF memory overlaps BPF subcap")
  for kind in ResourceKind:
    check(resources[kind]>=selected.attachmentMinimumResources[kind],
      "limits","attachment reservation below selected minimum")
  let occupiedTransit = verifyTransitSlotInventory(ledger,candidate.veth.maxLeases)
  var tslot = -1
  for index in 0..<candidate.veth.maxLeases:
    if index notin occupiedTransit:
      tslot = index
      break
  check(tslot>=0,"veth.transit","no unowned transit slot")
  let uidUsed = ledger.uidUsage.getOrDefault(owner.uid)
  let ownerUsed = ledger.ownerUsage.getOrDefault(owner)
  checkPoolEntries(ledger,pool,resources)
  let physical = physicalBudget(resources,pool)
  checkReservation(ledger.total,physical,candidate.transport.globalLimits,"limits.global_limits")
  checkReservation(uidUsed,resources,candidate.transport.perUid,"limits.per_uid")
  checkReservation(ownerUsed,resources,ceiling,"limits.classes." & className)
  for record in ledger.records.values:
    if record.owner==owner and record.generation!=candidate.digest:
      checkReservation(ownerUsed,resources,record.admittedCeiling,"limits.retained_generation")
  check(ledger.next<high(ReservationId),"limits","reservation identifier exhausted")
  inc ledger.next
  result = ledger.next
  ledger.records[result] = Reservation(owner:owner,generation:candidate.digest,limitClass:className,
    phase:rpPreparing,budget:resources,admittedCeiling:ceiling,hostSlots:0,hostSlot: -1,
    transitSlot:tslot,pool:pool,proxyRequired:false,isSharedInstance:false,
    sharedInstance:instanceId,instanceKey:instanceKey,
    baseMemory:selected.attachmentMinimumResources[capMemory])
  ledger.records[instanceId].attachedLeases.incl(result)
  addBudget(ledger.total,physical)
  addPoolEntries(ledger,pool,resources)
  var u = uidUsed
  addBudget(u,resources)
  ledger.uidUsage[owner.uid]=u
  var o = ownerUsed
  addBudget(o,resources)
  ledger.ownerUsage[owner]=o
  ledger.generationRefs[candidate.digest]=ledger.generationRefs.getOrDefault(candidate.digest)+1

proc subtractUsage(ledger: var ResourceLedger; record: Reservation; amount: ResourceBudget) =
  subtractPoolEntries(ledger,record.pool,amount)
  subtractBudget(ledger.total,physicalBudget(amount,record.pool))
  var u = ledger.uidUsage[record.owner.uid]
  subtractBudget(u,amount)
  if emptyBudget(u): ledger.uidUsage.del(record.owner.uid)
  else: ledger.uidUsage[record.owner.uid]=u
  var o = ledger.ownerUsage[record.owner]
  subtractBudget(o,amount)
  if emptyBudget(o): ledger.ownerUsage.del(record.owner)
  else: ledger.ownerUsage[record.owner]=o

proc confirmReservationReady*(ledger: var ResourceLedger; id: ReservationId; generation: string) =
  ## Only the broker calls after its complete generation-bound readiness
  ## receipt and before releasing the workload. Pending is not counted
  ## for an active lease, all physical/runtime resources remain charged.
  check(ledger.records.hasKey(id),"limits","unknown reservation")
  var record = ledger.records[id]
  check(record.phase==rpPreparing and record.generation==generation and
    (not record.hostZoneRequired or record.hostZone!=0) and
    verifyLeasePreparation(ledger,id,record.owner,generation),
    "limits","reservation has incomplete preparation owners")
  var pending: ResourceBudget
  pending[capPending]=1
  subtractUsage(ledger,record,pending)
  record.budget[capPending]=0
  record.phase=rpActive
  ledger.records[id]=record

proc activeWorkloadResources*(ledger:ResourceLedger; id:ReservationId;
                              owner:ResourceOwner; generation:string):
                              tuple[budget,workload:ResourceBudget] =
  ## Only the retained active reservation can qualify live resource
  ## readback. The workload role is distinct from any proxy engine
  ## preparation charge; neither may claim the other's session capacity.
  check(ledger.records.hasKey(id),"limits","unknown active reservation")
  let record=ledger.records[id]
  check(record.phase==rpActive and record.owner==owner and record.generation==generation and
    record.budget[capPending]==0 and
    record.preparationRoles==(if record.isSharedInstance:{lpPrivateProxy}
      elif record.sharedInstance!=0:{lpWorkload}
      elif record.proxyRequired:{lpWorkload,lpPrivateProxy}
      else:{lpWorkload}),
    "limits","active reservation identity or preparation changed")
  checkReservation(record.workloadPreparation,default(ResourceBudget),record.budget,
    "limits.active_workload")
  (budget:record.budget,workload:record.workloadPreparation)

proc beginReservationRetirement*(ledger: var ResourceLedger; id: ReservationId) =
  check(ledger.records.hasKey(id),"limits","unknown reservation")
  if ledger.records[id].phase!=rpQuarantined: ledger.records[id].phase=rpRetiring

proc quarantineReservation*(ledger: var ResourceLedger; id: ReservationId) =
  check(ledger.records.hasKey(id),"limits","unknown reservation")
  ledger.records[id].phase=rpQuarantined

proc confirmReservationRetired*(ledger: var ResourceLedger; id: ReservationId) =
  ## Only after exact resource teardown/readback proves absence. A failed
  ## ACK, timeout or lost pidfd must quarantine, not call this method.
  check(ledger.records.hasKey(id),"limits","unknown reservation")
  let record = ledger.records[id]
  check(record.phase in {rpRetiring,rpQuarantined},"limits","reservation not retired")
  check(record.hostZone==0 or record.hostZoneRetired,"limits","host conntrack zone retirement not proven")
  check(not record.isSharedInstance or record.attachedLeases.len==0,
    "limits","shared private instance still has attached workloads")
  if record.sharedInstance!=0 and ledger.records.hasKey(record.sharedInstance):
    ledger.records[record.sharedInstance].attachedLeases.excl(id)
  subtractUsage(ledger,record,record.budget)
  check(ledger.hostSlots>=record.hostSlots,"limits","slot ledger underflow")
  ledger.hostSlots-=record.hostSlots
  let refs = ledger.generationRefs[record.generation]
  check(refs>0,"limits","generation ledger underflow")
  if refs==1: ledger.generationRefs.del(record.generation)
  else: ledger.generationRefs[record.generation]=refs-1
  ledger.records.del(id)

type
  ReloadLeaseInput* = object
    reservation*:ReservationId
    before*:EffectiveCandidate
    # Current authenticated selector overlay, not the previous launcher's
    # cached value. An absent overlay deliberately resolves to revocation.
    overlay*:string
    # The broker obtains the identity from its authenticated reservation.
    # An explicitly pinned selector never falls back to an overlay.
    pinnedIdentity*:bool
    isWebApp*,webappOnline*:bool
    webappProfile*:string
    hostStub*:string
    hostDualStack*,hostIpv4Ready*,hostIpv6Ready*:bool
    # Authenticated live forwarding family, not a desired profile
    # preference. The persistent service lane is verified by the broker.
    privateIpv4Ready*,privateIpv6Ready*:bool
    privateDns6*:string
    ula*:UlaPrefix
  ReloadLeaseDecision* = object
    reservation*:ReservationId
    owner*:ResourceOwner
    previousGeneration*,previousClass*:string
    hostSlot*:int
    budget*:ResourceBudget
    pool*:ReservationId
    decision*:ReloadDisposition
    next*:EffectiveCandidate
  ReloadInfrastructureDecision* = object
    reservation*:ReservationId
    kind*:InfrastructureKind
    previousGeneration*:string
    budget*:ResourceBudget
    pool*:ReservationId
    decision*:ReloadDisposition
  ReloadPlan* = object
    generation*:string
    rows*:seq[ReloadLeaseDecision]
    infrastructure*:seq[ReloadInfrastructureDecision]

proc equivalentInfrastructure*(previous,current:CandidateGeneration; kind:InfrastructureKind):bool =
  case kind
  of ikBpfPool:
    # Capacity, map ABI and hook selection belong to the shared object.
    # A retained pool is still subject to the live global quota.
    if previous.firewall.bpf!=current.firewall.bpf or
        previous.transport.cpu[cpuBroker]!=current.transport.cpu[cpuBroker] or
        previous.transport.memoryHigh[cpuBroker]!=current.transport.memoryHigh[cpuBroker]:return false
    for cap in {capBpfMapEntries, capBpfMemory, capBpfLinks, capLeases, capProcesses,
                capFlows, capSessions, capReservedFds}:
      if previous.transport.globalLimits[cap]!=current.transport.globalLimits[cap]:return false
    true
  of ikDnsGraph:
    # The DNS owner also owns the shared H firewall and forwarding
    # boundary. Its topology and address-family dependencies are not
    # limited to workloads entitled to the resolver.
    let f=previous.firewall
    let n=current.firewall
    if previous.dns!=current.dns or previous.veth!=current.veth or
      needsPrivateIpv6(previous.transport)!=needsPrivateIpv6(current.transport) or
      hostResolverFamilies(previous)!=hostResolverFamilies(current) or
      previous.transport.ipv4!=current.transport.ipv4 or
      previous.transport.ipv6!=current.transport.ipv6 or
      previous.transport.bounds.maxRules!=current.transport.bounds.maxRules or
      f.bpf!=n.bpf or f.establishedReplies!=n.establishedReplies or
      f.relatedErrors!=n.relatedErrors or f.neighborDiscovery!=n.neighborDiscovery or
      f.logDenied!=n.logDenied or f.logRate!=n.logRate or f.logBurst!=n.logBurst or
      previous.transport.cpu[cpuDns]!=current.transport.cpu[cpuDns] or
      previous.transport.cpu[cpuProbe]!=current.transport.cpu[cpuProbe] or
      previous.transport.memoryHigh[cpuDns]!=current.transport.memoryHigh[cpuDns] or
      previous.transport.memoryHigh[cpuProbe]!=current.transport.memoryHigh[cpuProbe] or
      not sameZones(previous.firewall,current.firewall):return false
    for name in ["resolver_upstream","resolver_frontend","host_resolver"]:
      if not sameOwnerPolicy(previous.firewall,current.firewall,name):return false
    true
  of ikAdminProxy:
    # Admin HTTP is independently scoped. Retain only when its service
    # endpoint, timeouts and owner policy are unchanged.
    previous.proxy.driver==current.proxy.driver and
      previous.proxy.hevServer==current.proxy.hevServer and
      selectedAdminHttp(previous.proxy)==selectedAdminHttp(current.proxy) and
      previous.proxy.timeouts==current.proxy.timeouts and
      previous.proxy.connectionSummaries==current.proxy.connectionSummaries and
      previous.transport.cpu[cpuProxy]==current.transport.cpu[cpuProxy] and
      previous.transport.memoryHigh[cpuProxy]==current.transport.memoryHigh[cpuProxy]

proc bindReloadDnsSelection(candidate:CandidateGeneration; selected:var EffectiveCandidate;
                            input:ReloadLeaseInput) =
  ## Mirror admission's native endpoint choice for an existing verified
  ## topology. Recompile candidate entitlement; never copy old DNS grants.
  if selected.transport.topology.kind==tkHost:
    bindHostDnsSelection(candidate,selected,input.hostStub,input.hostDualStack,
      input.hostIpv4Ready,input.hostIpv6Ready,input.privateDns6,input.ula)
  elif selected.transport.topology.kind in {tkApplicationHost,tkApplicationEgressHost}:
    bindPrivateDnsSelection(candidate,selected,input.privateIpv4Ready,input.privateIpv6Ready,
      input.privateDns6,input.ula)

proc reloadDnsSelectionSelfTest*():bool =
  var candidate:CandidateGeneration
  candidate.digest=repeat('a',64)
  candidate.transport.ipv4=frDisabled
  candidate.transport.ipv6=frRequired
  candidate.dns.applicationIpv6=true
  candidate.dns.applicationAddress="10.203.0.1"
  candidate.dns.cache.port=5300
  candidate.firewall.zones= @[Zone(name:"services",kind:zmOwnedEndpoint),Zone(name:"remaining",kind:zmRemaining)]
  let ula=parseUlaPrefix("fd123456789a\n")
  let endpoint= $ulaDnsAddress(ula)
  let input=ReloadLeaseInput(pinnedIdentity:true,privateIpv6Ready:true,privateDns6:endpoint,ula:ula)
  for topology in {tkApplicationHost, tkApplicationEgressHost}:
    var selected=EffectiveCandidate(generation:candidate.digest)
    selected.transport.topology.kind=topology
    selected.transport.profile.dns=true
    selected.firewall.localDns=ldAllow
    for protocol in {fpTcp, fpUdp}:
      selected.firewall.allows.add(FirewallRule(action:faAllow,direction:fdOutbound,zone:0,
        protocol:protocol,anyAddress:true,kind:fmEndpoint,endpoint:epManagedDns))
    selectDnsEndpoint(candidate,selected,candidate.dns.applicationAddress)
    bindReloadDnsSelection(candidate,selected,input)
    if selected.dnsAddress!=endpoint or selected.dnsProtocols!={fpTcp,fpUdp} or
        selected.dnsPort!=5300:return false
    var missing=input
    missing.privateDns6=""
    try:
      bindReloadDnsSelection(candidate,selected,missing)
      return false
    except ValueError:discard
    selected.firewall.denies.add(FirewallRule(action:faDeny,direction:fdOutbound,zone:0,
      protocol:fpUdp,anyAddress:true,kind:fmEndpoint,endpoint:epManagedDns))
    bindReloadDnsSelection(candidate,selected,input)
    if selected.dnsProtocols!={fpTcp}:return false
    var dual=input
    dual.privateIpv4Ready=true
    selectDnsEndpoint(candidate,selected,candidate.dns.applicationAddress)
    bindReloadDnsSelection(candidate,selected,dual)
    if selected.dnsAddress!=candidate.dns.applicationAddress or selected.dnsProtocols!={fpTcp}:return false
    if selected.secondaryDns.address!=endpoint or selected.secondaryDns.protocols!={fpTcp}:return false
    var missingSecondary=dual
    missingSecondary.privateDns6=""
    # A usable IPv4 frontend cannot conceal loss of an authorized IPv6
    # owner. If IPv6 is denied by policy the IPv4-only grant is legitimate.
    try:
      bindReloadDnsSelection(candidate,selected,missingSecondary)
      return false
    except ValueError:discard
    var denied6=selected
    denied6.firewall.denies.add(FirewallRule(action:faDeny,direction:fdOutbound,zone:0,
      protocol:fpTcp,addresses: @[Cidr(address:parseIpAddress(endpoint),bits:128)],
      kind:fmEndpoint,endpoint:epManagedDns))
    bindReloadDnsSelection(candidate,denied6,missingSecondary)
    if denied6.dnsAddress!=candidate.dns.applicationAddress or denied6.dnsProtocols!={fpTcp} or
        denied6.secondaryDns.protocols!={}:return false
    # A prior IPv6 primary is not an entitlement for the next binding.
    bindReloadDnsSelection(candidate,selected,input)
    if selected.dnsAddress!=endpoint:return false
    var ipv4Only=dual
    ipv4Only.privateIpv6Ready=false
    bindReloadDnsSelection(candidate,selected,ipv4Only)
    if selected.dnsAddress!=candidate.dns.applicationAddress or selected.dnsProtocols!={fpTcp} or
        selected.secondaryDns.protocols!={}:return false
    selected.firewall.denies.add(FirewallRule(action:faDeny,direction:fdOutbound,zone:0,
      protocol:fpTcp,addresses: @[Cidr(address:parseIpAddress(candidate.dns.applicationAddress),bits:32)],
      kind:fmEndpoint,endpoint:epManagedDns))
    selectDnsEndpoint(candidate,selected,candidate.dns.applicationAddress)
    if selected.dnsProtocols!={}:return false
    bindReloadDnsSelection(candidate,selected,dual)
    if selected.dnsAddress!=endpoint or selected.dnsProtocols!={fpTcp} or selected.secondaryDns.protocols!={}:return false
  # The graph itself must be replaced on effective H stub family demand,
  # even if defaults are unchanged and there is no currently live lease
  # requesting the newly enabled family.
  var hostBefore:CandidateGeneration
  hostBefore.transport.ipv4=frRequired
  hostBefore.transport.ipv6=frDisabled
  hostBefore.transport.topologies["host"]=Topology(kind:tkHost)
  hostBefore.transport.profiles["host"]=NetworkProfile(enabled:true,namespace:"host",
    dns:true,ipv4:frRequired,ipv6:frDisabled)
  for role in ["resolver_upstream","resolver_frontend","host_resolver"]:
    hostBefore.firewall.ownerPolicies[role]=default(CompiledFirewall)
  if not equivalentInfrastructure(hostBefore,hostBefore,ikDnsGraph):return false
  var hostAfter=hostBefore
  hostAfter.transport.profiles["host"].ipv6=frOptional
  if equivalentInfrastructure(hostBefore,hostAfter,ikDnsGraph) or
      equivalentInfrastructure(hostAfter,hostBefore,ikDnsGraph):return false
  if not equivalentInfrastructure(hostBefore,hostAfter,ikBpfPool):return false
  hostAfter.transport.profiles["host"].dns=false
  if not equivalentInfrastructure(hostBefore,hostAfter,ikDnsGraph):return false
  true

proc planReload*(ledger:ResourceLedger; retained:Table[string,CandidateGeneration];
                 candidate:CandidateGeneration; inputs:openArray[ReloadLeaseInput]):ReloadPlan =
  ## A reload is a transaction over the entire live ledger, not just
  ## whichever callers have responded. The admission owner must stop
  ## accepting new reservations while this snapshot is being committed.
  check(candidate.digest.len==64 and inputs.len==ledger.records.len,
    "reload","incomplete live reservation inventory")
  result.generation=candidate.digest
  var seen=initHashSet[ReservationId]()
  var remain:ResourceLedger
  var classes=initTable[ResourceOwner,string]()
  for input in inputs:
    let id=input.reservation
    check(id notin seen and ledger.records.hasKey(id),
      "reload","duplicate or unknown reservation")
    seen.incl(id)
    let record=ledger.records[id]
    check(record.phase==rpActive and record.budget[capPending]==0 and
      record.generation==input.before.generation and
      record.limitClass==input.before.transport.profile.limitsClass and
      retained.hasKey(record.generation) and
      retained[record.generation].digest==record.generation,
      "reload","live generation or phase is uncertain; recover first")
    var selection:ReloadSelection
    if input.isWebApp:
      check(input.overlay.len==0,"reload","mixed webapp selector authorities")
      selection.disposition=rdRevoke
      try:
        selection.next=resolvePinnedWebApp(candidate,input.webappProfile,input.webappOnline)
        bindReloadDnsSelection(candidate,selection.next,input)
        retainWorkerWidths(input.before,selection.next)
        selection.disposition=rdReplace
        if equivalentEffective(retained[record.generation],candidate,input.before,selection.next):
          selection.disposition=rdRetain
      except ValueError:
        selection=ReloadSelection(disposition:rdRevoke)
    elif input.pinnedIdentity:
      check(input.overlay.len==0,"reload","mixed selector authorities")
      selection.disposition=rdRevoke
      try:
        selection.next=resolvePinnedSandbox(candidate,record.owner.identity)
        bindReloadDnsSelection(candidate,selection.next,input)
        retainWorkerWidths(input.before,selection.next)
        selection.disposition=rdReplace
        if equivalentEffective(retained[record.generation],candidate,input.before,selection.next):
          selection.disposition=rdRetain
      except ValueError:
        selection=ReloadSelection(disposition:rdRevoke)
    else:
      selection=classifyReload(retained[record.generation],candidate,input.before,input.overlay)
    result.rows.add(ReloadLeaseDecision(reservation:id,owner:record.owner,
      previousGeneration:record.generation,previousClass:record.limitClass,hostSlot:record.hostSlot,
      budget:record.budget,pool:record.pool,decision:selection.disposition,next:selection.next))
    if selection.disposition!=rdRetain:continue
    # Do not silently relabel unchanged owners or transfer old kernel
    # objects to a new digest. Keep original generation references.
    remain.records[id]=record
    addBudget(remain.total,physicalBudget(record.budget,record.pool))
    addPoolEntries(remain,record.pool,record.budget)
    var uid=remain.uidUsage.getOrDefault(record.owner.uid)
    addBudget(uid,record.budget)
    remain.uidUsage[record.owner.uid]=uid
    var used=remain.ownerUsage.getOrDefault(record.owner)
    addBudget(used,record.budget)
    remain.ownerUsage[record.owner]=used
    remain.hostSlots+=record.hostSlots
    remain.generationRefs[record.generation]=remain.generationRefs.getOrDefault(record.generation)+1
    let className=selection.next.transport.profile.limitsClass
    check(not classes.hasKey(record.owner) or classes[record.owner]==className,
      "reload","conflicting current classes for canonical owner")
    classes[record.owner]=className
  for id,record in ledger.infrastructure:
    check(record.phase==rpActive and retained.hasKey(record.generation) and
      retained[record.generation].digest==record.generation,
      "reload","shared infrastructure generation or phase is uncertain")
    let previous=retained[record.generation]
    let decision=if equivalentInfrastructure(previous,candidate,record.kind):rdRetain else:rdReplace
    result.infrastructure.add(ReloadInfrastructureDecision(reservation:id,kind:record.kind,
      previousGeneration:record.generation,budget:record.budget,pool:record.pool,decision:decision))
    if decision==rdRetain:
      remain.infrastructure[id]=record
      addBudget(remain.total,physicalBudget(record.budget,record.pool))
      addPoolEntries(remain,record.pool,record.budget)
      remain.generationRefs[record.generation]=remain.generationRefs.getOrDefault(record.generation)+1
  # A changed shared service invalidates all live dependents. BPF pool
  # replacement affects every attached owner; a changed DNS graph affects
  # authorized DNS consumers, Tor/bootstrap owners and every H-forwarded
  # owner, even one that does not use DNS. The coordinator
  # still verifies actual references, not a profile name heuristic.
  var replaceBpf,replaceDns:bool
  var replacingPools=initHashSet[ReservationId]()
  for row in result.infrastructure:
    if row.kind==ikBpfPool and row.decision==rdReplace:
      replacingPools.incl(row.reservation)
      replaceBpf=true
  # The graph and any other supporting owner are consumers of an
  # actual pool reservation. They cannot be retained when it is replaced,
  # even if their own configuration is unchanged.
  for row in result.infrastructure.mitems:
    if row.decision==rdRetain and row.pool in replacingPools:
      row.decision=rdReplace
      let record=remain.infrastructure[row.reservation]
      subtractPoolEntries(remain,record.pool,record.budget)
      subtractBudget(remain.total,physicalBudget(record.budget,record.pool))
      let refs=remain.generationRefs[record.generation]
      if refs==1:remain.generationRefs.del(record.generation)
      else:remain.generationRefs[record.generation]=refs-1
      remain.infrastructure.del(row.reservation)
    if row.kind==ikDnsGraph and row.decision==rdReplace:replaceDns=true
  if replaceBpf or replaceDns:
    for row in result.rows.mitems:
      if row.decision!=rdRetain:continue
      let dependsDns=row.next.dnsProtocols!={} or row.next.transport.topology.owner==okTor or
        row.next.transport.topology.kind in {tkApplicationHost,tkApplicationEgressHost}
      if not replaceBpf and not (replaceDns and dependsDns):continue
      row.decision=rdReplace
      let record=remain.records[row.reservation]
      subtractPoolEntries(remain,record.pool,record.budget)
      subtractBudget(remain.total,physicalBudget(record.budget,record.pool))
      var uid=remain.uidUsage[record.owner.uid]
      subtractBudget(uid,record.budget)
      if emptyBudget(uid):remain.uidUsage.del(record.owner.uid)
      else:remain.uidUsage[record.owner.uid]=uid
      var used=remain.ownerUsage[record.owner]
      subtractBudget(used,record.budget)
      if emptyBudget(used):remain.ownerUsage.del(record.owner)
      else:remain.ownerUsage[record.owner]=used
      remain.hostSlots-=record.hostSlots
      let refs=remain.generationRefs[record.generation]
      if refs==1:remain.generationRefs.del(record.generation)
      else:remain.generationRefs[record.generation]=refs-1
      remain.records.del(row.reservation)
  # Include the desired generation in the physical retention bound
  # before validating remaining resources. If only idle infrastructure
  # occupies the slots, replace it in this same transaction. Otherwise
  # refuse the change without revoking an otherwise compatible workload.
  let desiredSlot=ord(not remain.generationRefs.hasKey(candidate.digest))
  if remain.generationRefs.len+desiredSlot>candidate.transport.lifecycle.retainedGenerations:
    check(remain.records.len==0,"reload","retained workloads leave no generation slot")
    for row in result.infrastructure.mitems:row.decision=rdReplace
    remain=default(ResourceLedger)
  verifyLedgerLimits(remain,candidate,classes)
  result.infrastructure.sort(proc(a,b:ReloadInfrastructureDecision):int = cmp(a.reservation,b.reservation))
  result.rows.sort(proc(a,b:ReloadLeaseDecision):int = cmp(a.reservation,b.reservation))

proc verifyReloadInventory*(ledger:ResourceLedger; plan:ReloadPlan):bool =
  if plan.rows.len!=ledger.records.len or plan.infrastructure.len!=ledger.infrastructure.len:return false
  var previous:ReservationId
  for row in plan.infrastructure:
    if row.reservation<=previous or not ledger.infrastructure.hasKey(row.reservation):return false
    previous=row.reservation
    let record=ledger.infrastructure[row.reservation]
    if record.phase!=rpActive or record.kind!=row.kind or
      record.generation!=row.previousGeneration or record.budget!=row.budget or
      record.pool!=row.pool:return false
  previous=0
  for row in plan.rows:
    if row.reservation<=previous or not ledger.records.hasKey(row.reservation):return false
    previous=row.reservation
    let record=ledger.records[row.reservation]
    if record.phase!=rpActive or record.owner!=row.owner or
      record.generation!=row.previousGeneration or record.limitClass!=row.previousClass or
      record.hostSlot!=row.hostSlot or record.budget!=row.budget or record.pool!=row.pool:return false
  true

proc verifyReplacementReservation*(ledger:ResourceLedger; row:ReloadLeaseDecision;
                                   generation:string; replacement:ReservationId):bool =
  ## Restrictive or incompatible changes cannot prepare against an old
  ## live reservation. The coordinator must prove old teardown first.
  if row.decision!=rdReplace or row.next.generation!=generation or
    replacement<=row.reservation or ledger.records.hasKey(row.reservation) or
    not ledger.records.hasKey(replacement):return false
  let record=ledger.records[replacement]
  record.phase==rpPreparing and record.generation==generation and record.owner==row.owner and
    record.limitClass==row.next.transport.profile.limitsClass

proc replacementPresent*(ledger:ResourceLedger; id:ReservationId; owner:ResourceOwner;
                         generation:string; phase:ReservationPhase):bool =
  if not ledger.records.hasKey(id):return false
  let record=ledger.records[id]
  record.owner==owner and record.generation==generation and record.phase==phase

proc infrastructurePresent*(ledger:ResourceLedger; id:ReservationId; kind:InfrastructureKind;
                            generation:string; phase:ReservationPhase):bool =
  if not ledger.infrastructure.hasKey(id):return false
  let record=ledger.infrastructure[id]
  record.kind==kind and record.generation==generation and record.phase==phase

proc ledgerInventoryMatches*(ledger:ResourceLedger; expected:openArray[ReservationId]):bool =
  if expected.len!=ledger.records.len+ledger.infrastructure.len:return false
  var seen=initHashSet[ReservationId]()
  for id in expected:
    if id==0 or id in seen or
      (not ledger.records.hasKey(id) and not ledger.infrastructure.hasKey(id)):return false
    seen.incl(id)
  true

proc reservationAbsent*(ledger:ResourceLedger; id:ReservationId):bool =
  not ledger.records.hasKey(id) and not ledger.infrastructure.hasKey(id)

proc resourceLedgerSelfTest*(): bool =
  var c: CandidateGeneration
  c.digest=repeat('a',64)
  c.transport.bounds.maxIdentities=2
  c.transport.lifecycle.retainedGenerations=2
  c.veth.maxLeases=2
  var cap: ResourceBudget
  for kind in ResourceKind: cap[kind]=10
  cap[capMemory]=1000
  cap[capBpfMemory]=100
  cap[capLeases]=2
  cap[capPending]=1
  c.transport.globalLimits=cap
  c.transport.perUid=cap
  c.transport.classes=initTable[string,ResourceBudget]()
  c.transport.classes["local"]=cap
  var selected=EffectiveCandidate(generation:c.digest,linkEndpoints:2)
  selected.transport.profile.limitsClass="local"
  selected.minimumResources[capLeases]=1
  selected.minimumResources[capPending]=1
  selected.minimumResources[capVethQueues]=4
  selected.minimumResources[capMemory]=32
  var amount=selected.minimumResources
  amount[capReservedFds]=2
  amount[capMemory]=32
  let owner: ResourceOwner=(uid:1000'u32,identity:"canonical-app")
  var ledger: ResourceLedger
  var overlapping=amount
  overlapping[capBpfMemory]=1
  var refused=false
  try: discard reserveCandidate(ledger,c,selected,owner,overlapping)
  except ValueError: refused=true
  if not refused or ledger.usage[capMemory]!=0: return false
  var shared:ResourceBudget
  shared[capBpfMapEntries]=2
  shared[capBpfMemory]=8
  shared[capMemory]=8
  shared[capReservedFds]=1
  let infra=reserveInfrastructure(ledger,c,ikBpfPool,shared)
  if ledger.usage[capMemory]!=8 or ledger.usage(owner)[capMemory]!=0:return false
  claimBpfPoolPreparation(ledger,infra,c.digest)
  refused=false
  try:claimBpfPoolPreparation(ledger,infra,c.digest)
  except ValueError:refused=true
  if not refused:return false
  confirmInfrastructureReady(ledger,infra,c.digest)
  refused=false
  try:discard reserveInfrastructure(ledger,c,ikBpfPool,shared)
  except ValueError:refused=true
  if not refused:return false
  var otherGeneration=c
  otherGeneration.digest=repeat('f',64)
  refused=false
  try:discard reserveInfrastructure(ledger,otherGeneration,ikBpfPool,shared)
  except ValueError:refused=true
  if not refused:return false
  # A pool's full physical capacity and its occupied entries are
  # different dimensions of the same kernel objects.
  var withMap=amount
  withMap[capBpfMapEntries]=2
  withMap[capBpfMemory]=8
  withMap[capMemory]+=8
  refused=false
  try:discard reserveCandidate(ledger,c,selected,owner,withMap)
  except ValueError:refused=true
  if not refused:return false
  # Isolate the byte ceiling test while the pool has free map entries,
  # no occupied lease slot and no pending admission.
  var memoryOverflow=amount
  memoryOverflow[capBpfMapEntries]=1
  memoryOverflow[capBpfMemory]=9
  memoryOverflow[capMemory]+=9
  refused=false
  try:discard reserveCandidate(ledger,c,selected,owner,memoryOverflow,infra)
  except ValueError:refused=true
  if not refused:return false
  if ledger.poolEntries.len!=0 or ledger.poolMemory.len!=0 or
      ledger.usage[capLeases]!=0:return false
  let mapped=reserveCandidate(ledger,c,selected,owner,withMap,infra)
  if bpfPreparationBudget(ledger,mapped,infra,c.digest)!=withMap or
      reservedHostSlot(ledger,mapped,owner,c.digest)!=0:return false
  refused=false
  try:discard bpfPreparationBudget(ledger,mapped,infra,repeat('b',64))
  except ValueError:refused=true
  if not refused:return false
  if ledger.usage[capBpfMapEntries]!=2 or ledger.usage(owner)[capBpfMapEntries]!=2 or
      ledger.poolEntries.getOrDefault(infra)!=2 or ledger.poolMemory.getOrDefault(infra)!=8 or
      ledger.usage[capMemory]!=40 or ledger.usage[capBpfMemory]!=8 or
      ledger.usage(owner)[capBpfMemory]!=8:return false
  var extra:ResourceBudget
  extra[capInstances]=1
  extra[capProcesses]=1
  extra[capReservedFds]=1
  extra[capMemory]=1
  extra[capBpfMapEntries]=1
  refused=false
  try:discard reserveInfrastructure(ledger,c,ikDnsGraph,extra,infra)
  except ValueError:refused=true
  if not refused:return false
  beginInfrastructureRetirement(ledger,infra)
  refused=false
  try:confirmInfrastructureRetired(ledger,infra)
  except ValueError:refused=true
  if not refused:return false
  beginReservationRetirement(ledger,mapped)
  confirmReservationRetired(ledger,mapped)
  if ledger.poolEntries.len!=0 or ledger.poolMemory.len!=0 or
      ledger.usage[capBpfMapEntries]!=2 or ledger.usage[capBpfMemory]!=8 or
      ledger.usage[capMemory]!=8:return false
  confirmInfrastructureRetired(ledger,infra)
  let infra2=reserveInfrastructure(ledger,c,ikBpfPool,shared)
  confirmInfrastructureReady(ledger,infra2,c.digest)
  let one=reserveCandidate(ledger,c,selected,owner,amount)
  if reservedHostSlot(ledger,one,owner,c.digest)!=0:return false
  if not ledgerInventoryMatches(ledger,[infra2,one]) or ledgerInventoryMatches(ledger,[one,one]):return false
  refused=false
  try: discard reserveCandidate(ledger,c,selected,owner,amount)
  except ValueError: refused=true
  if not refused or ledger.usage[capLeases]!=1 or ledger.usage[capPending]!=1: return false
  var workloadCharge:ResourceBudget
  workloadCharge[capReservedFds]=2
  refused=false
  try:confirmReservationReady(ledger,one,c.digest)
  except ValueError:refused=true
  if not refused:return false
  claimLeasePreparation(ledger,one,owner,c.digest,lpWorkload,workloadCharge)
  refused=false
  try:claimLeasePreparation(ledger,one,owner,c.digest,lpWorkload,workloadCharge)
  except ValueError:refused=true
  if not refused or not verifyLeasePreparation(ledger,one,owner,c.digest):return false
  confirmReservationReady(ledger,one,c.digest)
  if ledger.usage[capPending]!=0 or ledger.usage(owner)[capVethQueues]!=4: return false
  let active=activeWorkloadResources(ledger,one,owner,c.digest)
  var expectedActive=amount
  expectedActive[capPending]=0
  if active.budget!=expectedActive or active.workload!=workloadCharge:return false
  refused=false
  try:discard activeWorkloadResources(ledger,one,(uid:1001'u32,identity:owner.identity),c.digest)
  except ValueError:refused=true
  if not refused:return false
  var saved=initTable[string,CandidateGeneration]()
  saved[c.digest]=c
  # The missing overlay is revoked, never silently retained. Exact
  # inventory coverage is required even if every lease is being revoked.
  let inventory= @[ReloadLeaseInput(reservation:one,before:selected,overlay:"")]
  let plan=planReload(ledger,saved,c,inventory)
  if plan.rows.len!=1 or plan.rows[0].decision!=rdRevoke or plan.infrastructure.len!=1 or
      plan.infrastructure[0].decision!=rdRetain or not verifyReloadInventory(ledger,plan):return false
  refused=false
  try:discard planReload(ledger,saved,c,[])
  except ValueError:refused=true
  if not refused:return false
  var next=c
  next.digest=repeat('b',64)
  var single=next
  single.transport.lifecycle.retainedGenerations=1
  let compact=planReload(ledger,saved,single,inventory)
  if compact.rows[0].decision!=rdRevoke or compact.infrastructure[0].decision!=rdReplace or
      not verifyReloadInventory(ledger,compact):return false
  let expanded=planReload(ledger,saved,next,inventory)
  if expanded.infrastructure[0].decision!=rdRetain:return false
  selected.generation=next.digest
  let two=reserveCandidate(ledger,next,selected,owner,amount)
  if reservedHostSlot(ledger,two,owner,next.digest)!=1:return false
  if verifyReloadInventory(ledger,plan):return false
  if ledger.usage[capLeases]!=2 or ledger.usage[capVethQueues]!=8: return false
  quarantineReservation(ledger,one)
  refused=false
  try: discard reserveCandidate(ledger,next,selected,owner,amount)
  except ValueError: refused=true
  if not refused or ledger.usage[capLeases]!=2: return false
  var classes=initTable[ResourceOwner,string]()
  classes[owner]="local"
  verifyLedgerLimits(ledger,next,classes)
  confirmReservationRetired(ledger,one)
  if ledger.usage[capLeases]!=1 or ledger.usage[capPending]!=1: return false
  var smaller=next
  smaller.veth.maxLeases=1
  refused=false
  try:verifyLedgerLimits(ledger,smaller,classes)
  except ValueError:refused=true
  if not refused:return false
  claimLeasePreparation(ledger,two,owner,next.digest,lpWorkload,workloadCharge)
  confirmReservationReady(ledger,two,next.digest)
  let three=reserveCandidate(ledger,next,selected,owner,amount)
  if reservedHostSlot(ledger,three,owner,next.digest)!=0:return false
  beginReservationRetirement(ledger,three)
  confirmReservationRetired(ledger,three)
  beginReservationRetirement(ledger,two)
  confirmReservationRetired(ledger,two)
  beginInfrastructureRetirement(ledger,infra2)
  confirmInfrastructureRetired(ledger,infra2)
  # A proxy lease needs both distinct preparation claims. A rejected
  # overlapping charge must not consume the role or mutate its budget.
  selected.transport.needsPrivateProxy=true
  let infra3=reserveInfrastructure(ledger,next,ikBpfPool,shared)
  claimBpfPoolPreparation(ledger,infra3,next.digest)
  confirmInfrastructureReady(ledger,infra3,next.digest)
  var combined=amount
  combined[capReservedFds]=9
  combined[capProcesses]=3
  combined[capMemory]+=16+8+2 # services + BPF subcap + workload preparation
  combined[capBpfMemory]=8
  combined[capBpfMapEntries]=2
  combined[capSessions]=5
  combined[capTcpSessions]=3
  combined[capUdpAssociations]=3
  let proxied=reserveCandidate(ledger,next,selected,owner,combined,infra3)
  refused=false
  try:discard workloadPreparationCharge(ledger,proxied,infra3,next.digest)
  except ValueError:refused=true
  if not refused:return false
  refused=false
  try:discard privatePreparationBudget(ledger,proxied,owner,next.digest)
  except ValueError:refused=true
  if not refused:return false
  var proxyWorkloadCharge=workloadCharge
  proxyWorkloadCharge[capMemory]=2
  proxyWorkloadCharge[capBpfMapEntries]=1
  proxyWorkloadCharge[capSessions]=2
  proxyWorkloadCharge[capTcpSessions]=1
  proxyWorkloadCharge[capUdpAssociations]=1
  claimLeasePreparation(ledger,proxied,owner,next.digest,lpWorkload,proxyWorkloadCharge)
  if workloadPreparationCharge(ledger,proxied,infra3,next.digest)!=proxyWorkloadCharge:return false
  if verifyLeasePreparation(ledger,proxied,owner,next.digest):return false
  let remaining=privatePreparationBudget(ledger,proxied,owner,next.digest)
  if remaining[capMemory]!=16 or remaining[capBpfMemory]!=0 or
      remaining[capBpfMapEntries]!=1 or remaining[capReservedFds]!=7 or
      remaining[capSessions]!=3 or remaining[capTcpSessions]!=2 or
      remaining[capUdpAssociations]!=2:return false
  let cpuPlane=DataPlanePlan(privateProxy:true,processes: @[EngineProcess(group:0,
    backend:BackendStrategy(driver:dkTunnel,processes:1))])
  let cpuSets=planPrivateEngineCpus(ledger,proxied,owner,next.digest,cpuPlane,[65])
  if cpuSets != @[@[65]] or claimedEngineCpus(ledger).len!=0:return false
  var support:ResourceBudget
  support[capProcesses]=3
  support[capReservedFds]=7
  support[capMemory]=16
  support[capSessions]=3
  support[capTcpSessions]=2
  support[capUdpAssociations]=2
  for kind in {capReservedFds, capMemory, capSessions, capTcpSessions, capUdpAssociations, capWorkers}:
    var excess=support
    inc excess[kind] # Tunnel owns one CPU slot, not a TPROXY worker.
    refused=false
    try:claimPrivateProxyPreparation(ledger,proxied,owner,next.digest,cpuPlane,[65],cpuSets,excess)
    except ValueError:refused=true
    if not refused or claimedEngineCpus(ledger).len!=0 or
        privatePreparationBudget(ledger,proxied,owner,next.digest)!=remaining:return false
  refused=false
  try:claimPrivateProxyPreparation(ledger,proxied,owner,next.digest,cpuPlane,[65],@[@[66]],support)
  except ValueError:refused=true
  if not refused or claimedEngineCpus(ledger).len!=0:return false
  refused=false
  try:claimLeasePreparation(ledger,proxied,owner,next.digest,lpPrivateProxy,support)
  except ValueError:refused=true
  if not refused or claimedEngineCpus(ledger).len!=0:return false
  claimPrivateProxyPreparation(ledger,proxied,owner,next.digest,cpuPlane,[65],cpuSets,support)
  if claimedEngineCpus(ledger) != @[65] or
      workloadPreparationCharge(ledger,proxied,infra3,next.digest)!=proxyWorkloadCharge:return false
  refused=false
  try:discard privatePreparationBudget(ledger,proxied,owner,next.digest)
  except ValueError:refused=true
  if not refused or not verifyLeasePreparation(ledger,proxied,owner,next.digest):return false
  if not verifyPrivateGraphPreparation(ledger,proxied,owner,next.digest,support,cpuSets,0):
    return false
  var incorrect=support
  dec incorrect[capReservedFds]
  if verifyPrivateGraphPreparation(ledger,proxied,owner,next.digest,incorrect,cpuSets,0) or
      verifyPrivateGraphPreparation(ledger,proxied,owner,next.digest,support,@[@[66]],0) or
      verifyPrivateGraphPreparation(ledger,proxied,owner,c.digest,support,cpuSets,0):
    return false
  confirmReservationReady(ledger,proxied,next.digest)
  if not verifyPrivateGraphPreparation(ledger,proxied,owner,next.digest,support,cpuSets,0):
    return false
  beginReservationRetirement(ledger,proxied)
  if verifyPrivateGraphPreparation(ledger,proxied,owner,next.digest,support,cpuSets,0):
    return false
  confirmReservationRetired(ledger,proxied)
  if claimedEngineCpus(ledger).len!=0:return false
  beginInfrastructureRetirement(ledger,infra3)
  confirmInfrastructureRetired(ledger,infra3)
  # Cross-lease CPU sharing must still consume two independent
  # physical worker/FD/memory/map reservations. The worker ceiling
  # rejects a third lease before any preparation despite one shared CPU.
  var roomy=next
  var roomyCap:ResourceBudget
  for kind in ResourceKind:roomyCap[kind]=1000
  roomyCap[capWorkers]=2
  roomy.transport.globalLimits=roomyCap
  roomy.transport.perUid=roomyCap
  roomy.transport.classes["local"]=roomyCap
  roomy.veth.maxLeases=3
  var roomyPool=shared
  roomyPool[capBpfMapEntries]=6
  roomyPool[capBpfMemory]=24
  roomyPool[capMemory]=24
  let sharedCpuPool=reserveInfrastructure(ledger,roomy,ikBpfPool,roomyPool)
  claimBpfPoolPreparation(ledger,sharedCpuPool,roomy.digest)
  confirmInfrastructureReady(ledger,sharedCpuPool,roomy.digest)
  var workerAmount=combined
  workerAmount[capWorkers]=1
  var workerCharge=support
  workerCharge[capWorkers]=1
  let workerPlane=DataPlanePlan(privateProxy:true,workers:1,processes: @[
    EngineProcess(group:0,backend:BackendStrategy(driver:dkTproxy,processes:1,workers:1))])
  var leases:seq[ReservationId]
  var leaseRounds = 2
  while leaseRounds > 0:
    dec leaseRounds
    let id=reserveCandidate(ledger,roomy,selected,owner,workerAmount,sharedCpuPool)
    claimLeasePreparation(ledger,id,owner,roomy.digest,lpWorkload,proxyWorkloadCharge)
    let sets=planPrivateEngineCpus(ledger,id,owner,roomy.digest,workerPlane,[65])
    if sets != @[@[65]]:return false
    claimPrivateProxyPreparation(ledger,id,owner,roomy.digest,workerPlane,[65],sets,workerCharge)
    if not verifyPrivateGraphPreparation(ledger,id,owner,roomy.digest,workerCharge,sets,1):return false
    confirmReservationReady(ledger,id,roomy.digest)
    leases.add(id)
  if claimedEngineCpus(ledger) != @[65,65] or ledger.usage[capWorkers]!=2:return false
  refused=false
  try:discard reserveCandidate(ledger,roomy,selected,owner,workerAmount,sharedCpuPool)
  except ValueError:refused=true
  if not refused:return false
  beginReservationRetirement(ledger,leases[0])
  if claimedEngineCpus(ledger) != @[65,65] or ledger.usage[capWorkers]!=2:return false
  confirmReservationRetired(ledger,leases[0])
  if claimedEngineCpus(ledger) != @[65] or ledger.usage[capWorkers]!=1:return false
  if not verifyPrivateGraphPreparation(ledger,leases[1],owner,roomy.digest,workerCharge,@[@[65]],1):
    return false
  beginReservationRetirement(ledger,leases[1])
  confirmReservationRetired(ledger,leases[1])
  beginInfrastructureRetirement(ledger,sharedCpuPool)
  confirmInfrastructureRetired(ledger,sharedCpuPool)
  emptyBudget(ledger.usage) and ledger.records.len==0 and
    ledger.ownerUsage.len==0 and ledger.uidUsage.len==0 and ledger.generationRefs.len==0 and
    ledger.poolEntries.len==0 and ledger.poolMemory.len==0
