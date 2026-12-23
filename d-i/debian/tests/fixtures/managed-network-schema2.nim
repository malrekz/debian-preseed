## Full schema-2 configuration integration fixture. It reads only the
## isolated, non-production fixture passed by the test owner; no network or
## service operations are performed.
import std/[json, os, strutils, tables]
import managed_network_generation, managed_network_transport, managed_network_firewall
import managed_network_dns, managed_network_veth_tuning, managed_network_proxy

if paramCount() != 1: quit(2)
let fixture = parseJson(readFile(paramStr(1)))
doAssert fixture.kind == JObject and fixture.len == 8
var sources: CandidateSources
for member in CandidateMember:
  sources[member] = fixture[candidateLeaves[member]].getStr()
let trust = ["/fixture/ca.pem"]
let g = compileCandidate(sources,trust)
doAssert g.digest.len == 64
doAssert g.proxy.driver == pdHevServer
doAssert g.proxy.hevServer.workers == 1 and g.proxy.hevServer.taskStackSizeBytes == 38192 and g.proxy.hevServer.udpMode == pumUdp
doAssert g.transport.profiles.len == 19
doAssert g.firewall.policies.len == 14
doAssert g.veth.maxLeases == 128
doAssert g.dns.servers.len == 2
for role in CpuInfrastructureRole:
  doAssert validCpuPolicy(g.transport.cpu[role])
  doAssert g.transport.cpu[role].quotaUs == 0
doAssert g.transport.cpu[cpuProxy].weight == 50
doAssert g.transport.cpu[cpuEngine].weight == 50
doAssert g.transport.classCpu["interactive"] == CpuPolicy(weight:200,periodUs:100000)
for role in CpuInfrastructureRole:
  doAssert g.transport.memoryHigh[role]==0
doAssert candidateSummary(g)["desired_memory_high_bytes"]["broker"].getStr()=="max"
let cpuSummary=candidateSummary(g)["desired_cpu"]
doAssert cpuSummary["infrastructure"]["broker"]["quota_us"].getStr()=="max"
doAssert cpuSummary["infrastructure"]["engine"]["weight"].getInt()==50
doAssert cpuSummary["workload_classes"]["interactive"]["weight"].getInt()==200
doAssert not candidateSummary(g)["runtime_qualified"].getBool()
doAssert not candidateSummary(g).hasKey("desired_io")
doAssert g.transport.globalLimits[capRxBytes]==20000000000'i64
doAssert g.transport.perUid[capTxBytes]==10000000000'i64
doAssert candidateSummary(g)["desired_traffic_rates"]["classes"]["standard"]["rx_bytes_per_second"].getBiggestInt()==500000000
for kind in workloadRateCaps:doAssert g.transport.classes["offline"][kind]==0

proc select(g: CandidateGeneration; network: string): EffectiveCandidate =
  resolveCandidate(g,"return { schema=2, network={profile='" & network & "'} }")

let browser = select(g,"browser")
let lan = select(g,"browser_lan")
doAssert browser.transport.workloadCpu == g.transport.classCpu["interactive"]
doAssert browser.transport.groups.len == 1
doAssert browser.transport.minimumReservation[capWorkers] == 1
doAssert browser.transport.minimumReservation[capProcesses] == 3
doAssert browser.transport.profile.channels == lan.transport.profile.channels
doAssert lan.transport.profile.firewall == "browser_lan"
doAssert select(g,"direct_tcp").transport.profile.firewall == "https_only"
doAssert select(g,"remote_access").transport.profile.firewall == "remote_access"
doAssert browser.firewall.allows.len < lan.firewall.allows.len
doAssert browser.proxyPort == 3129 and browser.dnsPort == 53053
doAssert browser.dnsProtocols == {fpTcp, fpUdp}
doAssert browser.linkEndpoints == 4 and browser.minimumResources[capVethQueues] == 16
# Nine authored hooks expand to fifteen kernel links. The mandatory
# descriptor-receipt LSM gate is a distinct sixteenth reservation per
# exact leaf. Browser owns the application, 3proxy, probe and one HEV.
doAssert browser.minimumResources[capBpfLinks] == 64
doAssert browser.minimumResources[capBpfMapEntries] == 4
let privateFloor=privateServiceBpfFloor(g.firewall,3)
doAssert privateFloor[capBpfLinks]==48 and privateFloor[capBpfMapEntries]==3
doAssert privateFloor[capReservedFds]==51
doAssert browser.minimumResources[capReservedFds]>=privateFloor[capReservedFds]
let high = select(g,"high_concurrency")
doAssert high.transport.groups.len == 1
doAssert high.transport.minimumReservation[capWorkers] == 8
doAssert high.transport.minimumReservation[capProcesses] == 4
# Two HEV processes, eight worker slots, one proxy and one probe.
# BPF ownership expands by process leaf, not by configured worker.
doAssert high.minimumResources[capBpfLinks] == 80
doAssert high.minimumResources[capBpfMapEntries] == 5
let groupPlan=planCandidateDataPlane(g,high,[20000])
doAssert groupPlan.privateProxy and groupPlan.workers==8 and groupPlan.processes.len==2
doAssert groupPlan.dispatch[0].listeners == @[20001,20002]
doAssert engineCpuPlan(groupPlan,[0,1,2,3,4,5,6,7],[]) == @[@[0,1,2,3],@[4,5,6,7]]
let direct = select(g,"direct_routed")
doAssert direct.transport.groups.len == 0 and direct.proxyPort == 0
doAssert direct.minimumResources[capBpfLinks] == 16
doAssert requested(direct.transport.profile.flowtable,channelTcp)
let fast = select(g,"direct_fast")
doAssert fast.transport.topology.kind == tkHost and fast.proxyPort == 0
doAssert not requested(fast.transport.profile.flowtable,channelTcp)
let privateDns = select(g,"tcp_interactive")
doAssert privateDns.dnsPort == 1054
let offline = select(g,"isolated")
doAssert offline.proxyPort == 0 and offline.dnsPort == 0
doAssert offline.linkEndpoints == 0 and offline.minimumResources[capVethQueues] == 0
doAssert fast.linkEndpoints == 0 and fast.minimumResources[capBpfLinks] > 0
doAssert fast.transport.workloadCpu == g.transport.classCpu["high_concurrency"]

template reject(expression: untyped) =
  block:
    var refused = false
    try: discard expression
    except ValueError: refused = true
    doAssert refused

block:
  let emptyLedger=default(ResourceLedger)
  var fitted=high
  fitPrivateWorkers(emptyLedger,g,fitted,[1,3,5,7])
  let four=planCandidateDataPlane(g,fitted,[])
  doAssert four.workers==4 and four.processes.len==2
  doAssert fitted.minimumResources[capWorkers]==4 and high.minimumResources[capWorkers]==8
  doAssert engineCpuPlan(four,[1,3,5,7],[]) == @[@[1,3],@[5,7]]
  doAssert classifyReload(g,g,fitted,"return {schema=2, network={profile='high_concurrency'}}").disposition==rdRetain
  var insufficient=high
  reject(fitPrivateWorkers(emptyLedger,g,insufficient,[1]))
  var fixed=high
  fixed.transport.groups[0].backend.adaptiveWorkers=false
  reject(fitPrivateWorkers(emptyLedger,g,fixed,[1,3,5,7]))
reject(engineCpuPlan(groupPlan,[0,1,2,3,4,5,6],[]))
reject(engineCpuPlan(groupPlan,[0,1,2,3,4,5,6,7],[0]))
reject(select(g,"high_concurrency_tun"))
reject(select(g,"missing"))
reject(resolveCandidate(g,"return {network={profile='browser'}}"))
reject(resolveCandidate(g,"return {schema=2, network={profile='browser', proxy=false}}"))
doAssert resolveCandidate(g,"return {schema=2, network={enabled=false, profile='browser'}}").transport.profile.name == "isolated"
reject(resolveCandidate(g,"return {schema=2, network={profile='browser'},firewall={profile='general'}}"))
reject(resolveCandidate(g,"return {schema=2, network={profile='browser',backend='kernel-fast'}}"))

var changed = sources
changed[cmLimits] = changed[cmLimits].replace("    schema = 2,","    schema = 2,\n    io = {weight=100},")
reject(compileCandidate(changed,trust))
changed = sources
changed[cmProfiles] = changed[cmProfiles].replace("browser = {","custom-network = {")
# A hyphenated key needs literal bracket syntax, not Lua arithmetic.
changed[cmProfiles] = changed[cmProfiles].replace("custom-network = {","['custom-network'] = {")
changed[cmFirewall] = changed[cmFirewall].replace("        browser = {","        ['custom-firewall'] = {")
reject(compileCandidate(changed,trust))
changed[cmProfiles] = changed[cmProfiles].replace("firewall = \"browser\"", "firewall = \"custom-firewall\"")
let modified = compileCandidate(changed,trust)
doAssert modified.digest != g.digest
let custom = select(modified,"custom-network")
doAssert custom.transport.profile.firewall == "custom-firewall"
doAssert custom.proxyPort == browser.proxyPort
reject(select(modified,"browser"))
changed = sources
changed[cmDefaults].add("\n-- formatting-only change\n")
doAssert compileCandidate(changed,trust).digest == g.digest
changed = sources
changed[cmDefaults] = changed[cmDefaults].replace("max_file_bytes = 65536","max_file_bytes = 256")
reject(compileCandidate(changed,trust))
changed = sources
changed[cmDns] = changed[cmDns].replace("10.0.2.3","10.203.0.2")
reject(compileCandidate(changed,trust))
changed = sources
changed[cmVeth] = changed[cmVeth].replace("172.31.240.0/20","10.203.0.0/23")
reject(compileCandidate(changed,trust))
changed = sources
changed[cmFirewall] = changed[cmFirewall].replace("schema = 2","schema = 1")
reject(compileCandidate(changed,trust))
changed = sources
changed[cmLimits] = changed[cmLimits].replace("weight = 200","weight = 0")
reject(compileCandidate(changed,trust))
changed = sources
changed[cmLimits] = changed[cmLimits].replace("quota_us = \"max\"","quota_us = 0")
reject(compileCandidate(changed,trust))
changed = sources
changed[cmLimits] = changed[cmLimits].replace("weight = 200","weight = 300")
let changedInteractiveCpu=compileCandidate(changed,trust)
doAssert changedInteractiveCpu.digest!=g.digest
doAssert select(changedInteractiveCpu,"browser").transport.workloadCpu.weight==300
changed=sources
changed[cmLimits]=changed[cmLimits].replace("quota_us = \"max\"","quota_us = 150000")
let finiteCpu=compileCandidate(changed,trust)
doAssert select(finiteCpu,"browser").transport.workloadCpu==
  CpuPolicy(weight:200,periodUs:100000,quotaUs:150000)
doAssert candidateSummary(finiteCpu)["desired_cpu"]["infrastructure"]["engine"]["quota_us"].getBiggestInt()==150000
changed[cmLimits]=changed[cmLimits].replace("burst_us = 0","burst_us = 20000")
let burstingCpu=compileCandidate(changed,trust)
doAssert select(burstingCpu,"browser").transport.workloadCpu.burstUs==20000
doAssert candidateSummary(burstingCpu)["desired_cpu"]["infrastructure"]["engine"]["burst_us"].getBiggestInt()==20000
changed[cmLimits]=changed[cmLimits].replace("burst_us = 20000","burst_us = 150001")
reject(compileCandidate(changed,trust))
changed=sources
changed[cmLimits]=changed[cmLimits].replace("burst_us = 0","burst_us = 1")
reject(compileCandidate(changed,trust))
changed=sources
changed[cmLimits]=changed[cmLimits].replace("period_us = 100000","period_us = 999")
reject(compileCandidate(changed,trust))


# Reload comparison is per compiled dependency, not a registry-wide
# restart or a semantic digest used as a readiness receipt.
let browserOverlay="return {schema=2, network={profile='browser'}}"
let fastOverlay="return {schema=2, network={profile='direct_fast'}}"
changed = sources
changed[cmProfiles] = changed[cmProfiles].replace("        browser = {", "        browser = { families = { ipv6 = 'required' },")
let dual = compileCandidate(changed,trust)
let dualProfile = select(dual,"browser").transport.profile
doAssert dualProfile.ipv4 == frRequired and dualProfile.ipv6 == frRequired
doAssert dual.digest != g.digest
doAssert classifyReload(g,dual,browser,browserOverlay).disposition==rdReplace
doAssert classifyReload(g,dual,fast,fastOverlay).disposition==rdRetain
doAssert classifyReload(g,g,browser,browserOverlay).disposition==rdRetain
doAssert classifyReload(g,changedInteractiveCpu,browser,browserOverlay).disposition==rdReplace
doAssert classifyReload(g,changedInteractiveCpu,fast,fastOverlay).disposition==rdRetain
var changedEngineCpu=g
changedEngineCpu.digest=repeat('f',64)
changedEngineCpu.transport.cpu[cpuEngine].weight=75
doAssert classifyReload(g,changedEngineCpu,browser,browserOverlay).disposition==rdReplace
doAssert classifyReload(g,changedEngineCpu,fast,fastOverlay).disposition==rdRetain
doAssert classifyReload(g,modified,browser,browserOverlay).disposition==rdRevoke
var changedProxy=g
changedProxy.digest=repeat('c',64)
changedProxy.proxy.timeouts[ptConnect]+=1
doAssert classifyReload(g,changedProxy,browser,browserOverlay).disposition==rdReplace
doAssert classifyReload(g,changedProxy,fast,fastOverlay).disposition==rdRetain
var changedDriver=g
changedDriver.digest=repeat('b',64)
changedDriver.proxy.driver=pd3proxy
doAssert classifyReload(g,changedDriver,browser,browserOverlay).disposition==rdReplace
doAssert classifyReload(g,changedDriver,fast,fastOverlay).disposition==rdRetain
var changedHevOpt=g
changedHevOpt.digest=repeat('a',64)
changedHevOpt.proxy.hevServer.tcpIdleMs+=1000
doAssert classifyReload(g,changedHevOpt,browser,browserOverlay).disposition==rdReplace
doAssert classifyReload(g,changedHevOpt,fast,fastOverlay).disposition==rdRetain
changed = sources
changed[cmProxies] = changed[cmProxies].replace("driver = \"hev-socks5-server\"", "driver = \"3proxy\"")
doAssert compileCandidate(changed, trust).proxy.driver == pd3proxy
changed = sources
changed[cmProxies] = changed[cmProxies].replace("local_http = {\n            enabled = false,", "local_http = {\n            enabled = true,")
reject(compileCandidate(changed, trust))
changed = sources
changed[cmProxies] = changed[cmProxies].replace("udp_mode = \"udp\",", "udp_mode = \"tcp\",")
reject(compileCandidate(changed, trust))
changed = sources
changed[cmProxies] = changed[cmProxies].replace("task_stack_size_bytes = 38192,", "task_stack_size_bytes = 8192,")
reject(compileCandidate(changed, trust))
var changedCache=g
changedCache.digest=repeat('d',64)
changedCache.firewall.flowtable.enabled=false
doAssert classifyReload(g,changedCache,direct,
  "return {schema=2, network={profile='direct_routed'}}").disposition==rdReplace
doAssert classifyReload(g,changedCache,fast,fastOverlay).disposition==rdRetain
var changedBpf=g
changedBpf.digest=repeat('e',64)
changedBpf.firewall.bpf.hooks.excl(bhConnect)
doAssert classifyReload(g,changedBpf,fast,fastOverlay).disposition==rdRevoke
