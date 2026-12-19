## Native control protocol and persisted broker intent. These pure functions
## are used before any privileged dispatch; request data cannot become a
## command, path, arbitrary property or unbounded worker argument.
import std/[json,sets]
import selection, state_store, transaction

type
  Action* = enum status,report,autoStart,autoStop,manual,profilesReset,reset,
    bootEnable,bootDisable,pause,resume,lease,powerProfile,powerHold
  ControlRequest* = object
    action*:Action
    vendor*:Vendor
    profile*:Profile
    confirmed*:bool
  Runtime* = object
    selection*:Selection
    applied*:array[Vendor,Profile]
    owns*:array[Vendor,bool]
    recovery*:set[Vendor]
    details*:array[Vendor,JsonNode]
    policyState*:JsonNode
    policyRelease*,policyError*:string
    ready*,stopping*,unknownChild*:bool
  RateLimit* = object
    tokensMs:int64
    lastMs,reportAfter:int64
    initialized:bool

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

const actionNames:array[Action,string]=["status","report","auto-start","auto-stop","manual",
  "profiles-reset","reset","boot-enable","boot-disable","pause","resume","lease","power-profile","power-hold"]

proc actionName*(action:Action):string = actionNames[action]

proc parseRequest*(frame:string; installed:set[Vendor]):ControlRequest =
  if frame.len notin 2..4096 or frame[^1]!='\n': fail("one bounded JSON request required")
  let node=strictJson(frame)
  if node.kind!=JObject or not node.hasKey("action") or node["action"].kind!=JString:
    fail("invalid tuning request")
  var found=false
  for action in Action:
    if node["action"].getStr()==actionNames[action]:
      result.action=action
      found=true
      break
  if not found: fail("unsupported tuning action")
  var required=initHashSet[string]()
  required.incl("action")
  if result.action in {manual,lease}:
    required.incl("vendor")
    required.incl("profile")
  elif result.action in {powerProfile,powerHold}: required.incl("profile")
  for key in required:
    if not node.hasKey(key) or node[key].kind!=JString: fail("missing or invalid request field")
  for key in node.keys:
    if key notin required and not (key=="confirm_policy_owner" and result.action in {autoStart,bootEnable,manual}):
      fail("unexpected tuning request field")
  if node.hasKey("confirm_policy_owner"):
    if node["confirm_policy_owner"].kind!=JBool: fail("invalid policy confirmation")
    result.confirmed=node["confirm_policy_owner"].getBool()
  if "vendor" in required:
    result.vendor=parseVendor(node["vendor"].getStr())
    if result.vendor notin installed: fail("vendor not installed")
  if "profile" in required:
    result.profile=parseProfile(node["profile"].getStr())
  if result.action==powerProfile and result.profile notin {silent,balanced,performance}:
    fail("unsupported public power profile")
  if result.action==powerHold and result.profile notin {silent,performance}:
    fail("unsupported public power hold")

proc authorize*(request:ControlRequest; uid,operator:uint32; installed:set[Vendor];
    active,customApi,claimed:bool) =
  if uid!=0 and uid!=operator: fail("unauthorized peer UID")
  if request.action in {pause,resume} and uid!=0: fail("sleep coordination is root-only")
  if request.action==lease and uid!=operator: fail("leases belong to configured operator")
  if request.action==powerHold and (uid!=operator or not active): fail("power hold requires active operator")
  if request.action in {powerHold,powerProfile} and not customApi: fail("custom Power Profiles API is not installed")
  if uid!=0 and not active and request.action notin {lease,status,reset,autoStop,profilesReset,bootDisable}:
    fail("desktop control requires active local seat0")
  let ownerRequired=intel in installed and (request.action in {autoStart,bootEnable} or
    (request.action==manual and request.vendor==intel))
  if ownerRequired and uid!=0 and not request.confirmed and (request.action==bootEnable or not claimed):
    fail("explicit policy-owner confirmation required")

proc charge*(rate:var RateLimit; nowMs:int64; uid:uint32; action:Action) =
  if uid==0: return
  if nowMs<0: fail("invalid monotonic rate clock")
  if not rate.initialized:
    rate.initialized=true
    rate.tokensMs=32_000
    rate.lastMs=nowMs
  if nowMs<rate.lastMs: fail("monotonic rate clock reversed")
  rate.tokensMs=min(32_000'i64,rate.tokensMs+min(nowMs-rate.lastMs,32_000'i64))
  rate.lastMs=nowMs
  if rate.tokensMs<2000: fail("control rate limit; retry later")
  rate.tokensMs-=2000
  if action==report:
    if nowMs<rate.reportAfter: fail("reports limited to one per 30 seconds")
    rate.reportAfter=nowMs+30_000

proc profileJson(value:Profile):JsonNode =
  if value==noProfile: newJNull() else: %profileName(value)

proc savedState*(runtime:Runtime):JsonNode =
  var manualValues=newJObject()
  var faults=newJObject()
  for vendor in runtime.selection.installed:
    manualValues[$vendor]=profileJson(runtime.selection.manual[vendor])
    if runtime.selection.faults[vendor].len>0: faults[$vendor]= %runtime.selection.faults[vendor]
  %*{"schema":"native-hardware-broker/1","automatic":runtime.selection.automatic,"manual":manualValues,
    "paused":runtime.selection.paused,"faults":faults,
    "policy_release":(if runtime.policyRelease.len==0: newJNull() else: %runtime.policyRelease),
    "policy_error":runtime.policyError}

proc loadRuntime*(runtime:var Runtime; node:JsonNode; active:bool) =
  if node==nil or node.kind!=JObject or node.len!=7: fail("invalid broker recovery state")
  for key in ["schema","automatic","manual","paused","faults","policy_release","policy_error"]:
    if not node.hasKey(key): fail("incomplete broker recovery state")
  if node["schema"].kind!=JString or node["schema"].getStr()!="native-hardware-broker/1" or
      node["automatic"].kind!=JBool or node["paused"].kind!=JBool or
      node["manual"].kind!=JObject or node["faults"].kind!=JObject or
      node["policy_error"].kind!=JString or node["policy_error"].getStr().len>8192:
    fail("invalid broker recovery state")
  var restored=initSelection(runtime.selection.installed)
  restored.automatic=node["automatic"].getBool()
  restored.paused=node["paused"].getBool()
  var seen:set[Vendor]
  for name,value in node["manual"].pairs:
    let vendor=parseVendor(name)
    if vendor notin restored.installed: fail("manual vendor not installed")
    seen.incl(vendor)
    if value.kind!=JNull:
      if value.kind!=JString: fail("invalid manual profile")
      let profile=parseProfile(value.getStr())
      if active: restored.manual[vendor]=profile
  if seen!=restored.installed: fail("incomplete manual recovery state")
  for name,value in node["faults"].pairs:
    let vendor=parseVendor(name)
    if vendor notin restored.installed or value.kind!=JString or value.getStr().len notin 1..8192:
      fail("invalid vendor fault")
    restored.faults[vendor]=value.getStr()
  let release=node["policy_release"]
  if release.kind!=JNull and (release.kind!=JString or release.getStr() notin ["stop","disable"]):
    fail("invalid pending policy handback")
  runtime.selection=restored
  runtime.policyRelease=if release.kind==JNull: "" else: release.getStr()
  runtime.policyError=node["policy_error"].getStr()
