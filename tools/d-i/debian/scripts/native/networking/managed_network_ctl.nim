## Native managed-network administration. The schema-2 broker is the sole
## writer of activation state; this client never performs service mutations,
## publishes per-app ACLs, captures an old installation or restores it.
import std/[json,os,posix,strutils]
import managed_network_generation, managed_network_admin, native_deadlines

proc affirmed(node:JsonNode; key:string):bool =
  node!=nil and node.kind==JObject and node.hasKey(key) and node[key] == %true

proc stringField(node:JsonNode; key:string):string =
  if node!=nil and node.kind==JObject and node.hasKey(key) and node[key].kind==JString:
    node[key].getStr()
  else:""

proc generationDigest(value:string):bool =
  if value.len!=64:return false
  for c in value:
    if c notin {'0'..'9','a'..'f'}:return false
  true

proc nativeDnsReady(response:JsonNode):bool =
  ## An accepted diagnostic request alone does not establish readiness.
  ## Require the broker's live owner receipts and current deployment.
  ## The DNS infrastructure generation may legitimately be retained
  ## across a workload-only reload; do not require its digest to change.
  if not affirmed(response,"ok") or not response.hasKey("result"):return false
  let payload=response["result"]
  for key in ["workload_listener_qualified","infrastructure_qualified",
              "workload_inventory_qualified","active_revision_current",
              "isolated_admission_open","service_readiness_checked"]:
    if not affirmed(payload,key):return false
  let desired=stringField(payload,"desired_generation")
  if not generationDigest(desired) or desired!=stringField(payload,"recorded_active_generation") or
      not generationDigest(stringField(payload,"active_dns_generation")):return false
  if not payload.hasKey("active_upstream_selection") or
      payload["active_upstream_selection"].kind!=JObject or not payload.hasKey("host_stub"):return false
  let stub=payload["host_stub"]
  stringField(stub,"address").len>0 and affirmed(stub,"tcp_authorized") and affirmed(stub,"udp_authorized")

proc nativeDnsReadinessSelfTest():bool =
  let desired=repeat('a',64)
  let retained=repeat('b',64)
  let receipt= %*{"schema":2,"operation":"dns-status","ok":true,"result":{
    "workload_listener_qualified":true,"infrastructure_qualified":true,
    "workload_inventory_qualified":true,"active_revision_current":true,
    "isolated_admission_open":true,"service_readiness_checked":true,
    "desired_generation":desired,"recorded_active_generation":desired,
    "active_dns_generation":retained,"active_upstream_selection":{"address_family":"ipv4"},
    "host_stub":{"address":"127.0.0.53","tcp_authorized":true,"udp_authorized":true}}}
  if not nativeDnsReady(receipt):return false
  for key in ["workload_listener_qualified","infrastructure_qualified",
              "workload_inventory_qualified","active_revision_current",
              "isolated_admission_open","service_readiness_checked"]:
    receipt["result"][key]= %false
    if nativeDnsReady(receipt):return false
    receipt["result"][key]= %true
  receipt["result"]["recorded_active_generation"]= %retained
  if nativeDnsReady(receipt):return false
  receipt["result"]["recorded_active_generation"]= %desired
  receipt["result"]["host_stub"]["udp_authorized"]= %false
  if nativeDnsReady(receipt):return false
  receipt["result"]["host_stub"]["udp_authorized"]= %true
  receipt["result"]["active_dns_generation"]= %""
  if nativeDnsReady(receipt):return false
  receipt["result"]["active_dns_generation"]= %retained
  receipt["ok"]= %false
  not nativeDnsReady(receipt)

proc verifyNativeDnsCommand():int =
  let response=requestAdmin(AdminRequest(operation:aoDnsStatus),deadlineAfter(300000))
  echo $response
  if nativeDnsReady(response):0 else:1

proc verifyCandidate():int =
  var revision:CandidateRevision
  defer:closeCandidate(revision)
  let generation=loadPinnedDeploymentCandidate(revision)
  if not candidateCurrent(revision):raise newException(ValueError,"schema-2 candidate changed")
  echo $candidateSummary(generation)
  0

proc adminCommand(operation:AdminOperation; identity=""):int =
  # A reload may consume several individually bounded lifecycle phases.
  # deadlineAfter accepts only one phase (at most 300000 ms).
  let deadline=if operation==aoReload:monotonicMillis()+int64(maxAdminReloadMs)
    else:deadlineAfter(300000)
  let response=requestAdmin(AdminRequest(operation:operation,identity:identity),deadline)
  echo $response
  if response["ok"].getBool():0 else:1

try:
  let args=commandLineParams()
  if args == @["--installer-self-test"]:
    quit(if candidateLiteralSelfTest() and adminProtocolSelfTest() and nativeDnsReadinessSelfTest():0 else:1)
  if getuid()!=0 or geteuid()!=0:quit(1)
  if args == @["verify"] or args == @["--check"] or args == @["plan"]:quit(verifyCandidate())
  if args == @["verify-native-dns"]:quit(verifyNativeDnsCommand())
  if args == @["status"]:quit(adminCommand(aoStatus))
  if args == @["reload"]:quit(adminCommand(aoReload))
  if args == @["recover"]:quit(adminCommand(aoRecover))
  if args == @["dns-status"]:quit(adminCommand(aoDnsStatus))
  if args.len==2 and args[0]=="effective":quit(adminCommand(aoEffective,args[1]))
  quit(2)
except CatchableError as exc:
  stderr.writeLine("managed-networkctl: " & exc.msg)
  quit(1)
