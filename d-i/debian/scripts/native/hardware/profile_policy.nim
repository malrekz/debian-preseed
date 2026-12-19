## Strict native vendor policy and four profile names. Adaptive capability
## selection is restricted to portable defaults and explicitly conditional
## requests; there is no previous implementation configuration reader.
import std/[algorithm,json,sets,strutils,tables]
import selection, capability, transaction

type
  DefaultProfiles = array[4,string] # performance, high, balanced, silent
  VendorPolicy* = object
    limits*:Limits
    knobs*:array[Profile,Table[string,string]]
    overrides*:array[Profile,Table[string,string]]
  PlannedProfile* = object
    plan*:Plan
    skipped*:seq[string]

const
  profileOrder = [performance,Profile.high,balanced,silent]
  keep = ["keep","keep","keep","keep"]
  intelDefaults = [
    ("PLATFORM_PROFILE",keep),("CPU_GOVERNOR",["adaptive","adaptive","adaptive","adaptive"]),
    ("CPU_EPP",["performance","balance_performance","balanced","power"]),
    ("CPU_EPB",["0","4","6","15"]),("CPU_MIN_PERF_PCT",keep),
    ("CPU_MAX_PERF_PCT",["100","100","100","55"]),("CPU_NO_TURBO",["0","0","0","1"]),
    ("CPU_HWP_DYNAMIC_BOOST",["1","1","1","0"]),("CPU_MIN_FREQ_KHZ",keep),
    ("CPU_MAX_FREQ_KHZ",keep),("UNCORE_MIN_FREQ_KHZ",keep),("UNCORE_MAX_FREQ_KHZ",keep),
    ("GPU_MIN_FREQ_MHZ",keep),("GPU_MAX_FREQ_MHZ",["max","max","keep","efficient"]),
    ("GPU_BOOST_FREQ_MHZ",["max","max","keep","efficient"]),
    ("GPU_RPS_UP_THRESHOLD_PCT",keep),("GPU_RPS_DOWN_THRESHOLD_PCT",keep),
    ("RAPL_PL1_POWER_UW",keep),("RAPL_PL1_WINDOW_US",keep),
    ("RAPL_PL2_POWER_UW",keep),("RAPL_PL2_WINDOW_US",keep),
    ("RAPL_PL4_POWER_UW",keep),("RAPL_PL4_WINDOW_US",keep)]
  nvidiaDefaults = [
    ("POWER_LIMIT_MW",["default","default","keep","min"]),
    ("GPU_OFFSET_MHZ",keep),("MEMORY_OFFSET_MHZ",keep),("GPU_LOCK_MHZ",keep),
    ("MEMORY_LOCK_MHZ",keep),("APPLICATION_CLOCKS_MHZ",keep),
    ("PERSISTENCE_MODE",keep),("AUTO_BOOST",keep),("TARGET_TEMPERATURE_C",keep)]

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc defaults(vendor:Vendor):Table[string,DefaultProfiles] =
  if vendor==intel:
    for (name,values) in intelDefaults: result[name]=values
  else:
    for (name,values) in nvidiaDefaults: result[name]=values

proc settingNames*(vendor:Vendor):seq[string] =
  for key in defaults(vendor).keys: result.add(key)
  result.sort()

proc defaultValue(values: Table[string,DefaultProfiles]; setting:string; profile:Profile):string =
  if not values.hasKey(setting): return "keep"
  for i,p in profileOrder:
    if p==profile: return values[setting][i]
  fail("invalid profile")

proc fields(node:JsonNode; required,optional:openArray[string]) =
  if node==nil or node.kind!=JObject: fail("invalid hardware policy object")
  for key in required:
    if not node.hasKey(key): fail("missing policy field: " & key)
  for key in node.keys:
    if key notin required and key notin optional: fail("unknown policy field: " & key)

proc boolean(node:JsonNode; key:string; fallback=false):bool =
  if not node.hasKey(key): return fallback
  if node[key].kind!=JBool: fail("invalid policy permission: " & key)
  node[key].getBool()

proc scalar(node:JsonNode):string =
  if node==nil or node.kind!=JString: fail("non-string tuning value")
  result=node.getStr()
  if result.len notin 1..100: fail("invalid tuning scalar size")
  for ch in result:
    if ch notin {'A'..'Z','a'..'z','0'..'9','_',',','.','-'}: fail("invalid tuning scalar")

proc policyFrom*(vendor:Vendor; node:JsonNode):VendorPolicy =
  let common=["schema","allow_overclock","allow_power_increase","exclusive_clock_control","profiles"]
  if vendor==intel: fields(node, @common & @["allow_verified_bounds","verified_bounds"],[])
  else: fields(node,common,[])
  if node["schema"].kind!=JString or node["schema"].getStr()!="native-hardware-vendor/1":
    fail("invalid native vendor policy schema")
  result.limits=Limits(allowOverclock:boolean(node,"allow_overclock"),
    allowPowerIncrease:boolean(node,"allow_power_increase"),
    exclusiveClockControl:boolean(node,"exclusive_clock_control"),
    allowVerifiedBounds:boolean(node,"allow_verified_bounds"))
  let settings=defaults(vendor)
  if node.hasKey("verified_bounds"):
    let verified=node["verified_bounds"]
    if verified.kind!=JObject: fail("invalid verified bounds")
    if verified.len>0 and not result.limits.allowVerifiedBounds: fail("verified bounds not authorized")
    for setting,bounds in verified.pairs:
      if vendor!=intel or not settings.hasKey(setting) or not setting.startsWith("RAPL_"):
        fail("verified bounds are restricted to named package RAPL controls")
      fields(bounds,["minimum","maximum"],[])
      if bounds["minimum"].kind!=JInt or bounds["maximum"].kind!=JInt:
        fail("verified bounds must be integers")
      let lo=bounds["minimum"].getBiggestInt()
      let hi=bounds["maximum"].getBiggestInt()
      if lo<=0 or lo>hi: fail("inverted verified bounds")
      result.limits.verified[setting]=(lo,hi)
  let profiles=node["profiles"]
  fields(profiles,["performance","high","balanced","silent"],[])
  for profile in profileOrder:
    let data=profiles[$profile]
    fields(data,["knobs","overrides"],[])
    let knobs=data["knobs"]
    if knobs.kind!=JObject or knobs.len!=settings.len: fail("missing or extra tuning setting")
    for setting,value in knobs.pairs:
      if not settings.hasKey(setting): fail("unknown tuning setting: " & setting)
      let configured=scalar(value)
      if setting=="CPU_EPP":
        if configured notin ["keep","default","performance","balance_performance",
            "balance_power","power","balanced"] or (configured=="balanced" and profile!=balanced):
          fail("invalid Intel EPP request")
      result.knobs[profile][setting]=configured
    let overrides=data["overrides"]
    if overrides.kind!=JObject or overrides.len>4096: fail("invalid control overrides")
    for id,value in overrides.pairs:
      if id.len notin 1..512 or ".." in id: fail("invalid override identity")
      for ch in id:
        if ord(ch)<33 or ord(ch)>126: fail("invalid override identity")
      result.overrides[profile][id]=scalar(value)

proc eppCandidates(profile:Profile):seq[string] =
  case profile
  of performance: @["performance","balance_performance","balance_power","power"]
  of Profile.high: @["balance_performance","balance_power","power"]
  of balanced: @["balance_power","balance_performance","power"]
  of silent: @["power","balance_power"]
  else: @[]

proc constrainActiveEpp*(planned:var PlannedProfile; eppId,governorId:string;
    currentGovernor:JsonNode) =
  ## The active intel_pstate performance algorithm fixes EPP to performance.
  ## Generic/passive drivers must not inherit that restriction. The caller
  ## invokes this only for an EPP endpoint bound to the active driver.
  if not planned.plan.hasKey(eppId): return
  let choices=if planned.plan.hasKey(governorId): planned.plan[governorId].candidates
              else: @[currentGovernor]
  if choices.len==0: fail("active Intel governor has no candidates")
  for choice in choices:
    if choice==nil or choice.kind!=JString or choice.getStr() notin ["performance","powersave"]:
      fail("invalid active Intel governor observation or request: " & governorId)
  if %"performance" notin choices: return
  var request=planned.plan[eppId]
  if request.optional:
    # Filter portable choices instead of rejecting an otherwise valid profile
    # because an unused fallback is incompatible. Never invent a preference.
    if %"performance" in request.candidates:
      request.candidates= @[%"performance"]
      planned.plan[eppId]=request
    else:
      planned.plan.del(eppId)
      planned.skipped.add(eppId & ": active performance governor locks EPP; portable request skipped")
  else:
    for preference in request.candidates:
      if preference != %"performance":
        fail("performance governor conflicts with explicit non-performance EPP: " & eppId)

proc buildPlan*(vendor:Vendor; policy:VendorPolicy; profile:Profile;
    capabilities:Table[string,Capability]; governors:Table[string,seq[string]]):PlannedProfile =
  if profile==noProfile: fail("invalid tuning profile")
  let factoryDefaults = defaults(vendor)
  var supported=initHashSet[string]()
  for id,cap in capabilities.pairs: supported.incl(cap.setting)
  for setting,value in policy.knobs[profile].pairs:
    if value=="keep" or setting in supported: continue
    if value==defaultValue(factoryDefaults,setting,profile) or value in ["supported-min","supported-max","supported-1"]:
      result.skipped.add(setting & ": unavailable; portable/conditional request skipped")
    else: fail("explicit request for unavailable control: " & setting)
  for id in policy.overrides[profile].keys:
    if not capabilities.hasKey(id): fail("unknown/unavailable device override: " & id)
  for id,cap in capabilities.pairs:
    let explicit=policy.overrides[profile].hasKey(id)
    let configured=policy.overrides[profile].getOrDefault(id,
      policy.knobs[profile].getOrDefault(cap.setting,"keep"))
    if configured=="keep": continue
    let portable=not explicit and configured==defaultValue(factoryDefaults,cap.setting,profile)
    var request:Request
    if portable and cap.setting=="CPU_GOVERNOR" and configured=="adaptive":
      let choices=governors.getOrDefault(id)
      if choices.len==0:
        result.skipped.add(id & ": no supported adaptive governor; unchanged")
        continue
      request=cap.resolve(policy.limits,configured,choices)
      request.optional=true
    elif portable and cap.setting=="CPU_EPP":
      for choice in eppCandidates(profile):
        if choice in cap.choices:
          let value= %choice
          cap.check(policy.limits,value)
          request.candidates.add(value)
      if request.candidates.len==0:
        result.skipped.add(id & ": no compatible advertised EPP; unchanged")
        continue
      request.adaptive=true
      request.optional=true
    else:
      try:
        request=cap.resolve(policy.limits,configured,governors.getOrDefault(id))
      except UnsupportedControl as exc:
        if explicit or (not portable and configured notin ["supported-min","supported-max","supported-1"]): raise
        result.skipped.add(id & ": " & exc.msg & "; unchanged")
        continue
    if request.candidates.len>0: result.plan[id]=request
  # Application clock and offset/lock families must never compete on one GPU.
  var families=initTable[string,HashSet[string]]()
  if vendor==nvidia:
    for id in result.plan.keys:
      let device=id.split('/')[0]
      families.mgetOrPut(device,initHashSet[string]()).incl(capabilities[id].setting)
    for device,settings in families.pairs:
      if "APPLICATION_CLOCKS_MHZ" in settings:
        for conflict in ["GPU_OFFSET_MHZ","MEMORY_OFFSET_MHZ","GPU_LOCK_MHZ","MEMORY_LOCK_MHZ"]:
          if conflict in settings: fail("conflicting NVIDIA clock families: " & device)
