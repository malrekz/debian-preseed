## Typed capability resolution. Missing bounds are never synthesized. The
## caller supplies driver-advertised choices and alternatives; no overclock or
## increased power is inferred from a failed setter.
import std/[json,options,strutils,tables]
import transaction

type
  Capability* = object
    setting*:string
    low*, upper*:Option[int64]
    choices*:seq[string]
    symbols*:Table[string,JsonNode]
    overclock*, verifiedBoundsAllowed*, exclusive*:bool
    powerDefault*:Option[int64]
    clockPairs*:seq[JsonNode] # driver-advertised, independently validated
    lockFrequencies*:seq[int64] # explicit exclusive lock endpoints
  Limits* = object
    allowOverclock*,allowPowerIncrease*,allowVerifiedBounds*,exclusiveClockControl*:bool
    verified*:Table[string,tuple[low,upper:int64]]

proc reject(message:string) {.noreturn.} = raise newException(TuningError,message)
proc unavailable(message:string) {.noreturn.} = raise newException(UnsupportedControl,message)

proc boundPair*(cap:Capability; limits:Limits):tuple[low,upper:Option[int64]] =
  result=(cap.low,cap.upper)
  if limits.verified.hasKey(cap.setting):
    if not cap.verifiedBoundsAllowed or not limits.allowVerifiedBounds:
      reject("verified bounds not authorized: " & cap.setting)
    let given=limits.verified[cap.setting]
    if given.low<=0 or given.low>given.upper: reject("invalid verified bounds")
    result.low=some(if cap.low.isSome: max(cap.low.get(),given.low) else: given.low)
    result.upper=some(if cap.upper.isSome: min(cap.upper.get(),given.upper) else: given.upper)
  if result.low.isSome and result.upper.isSome and result.low.get()>result.upper.get():
    reject("driver and operator bounds do not intersect")

proc number(value:string):int64 =
  if value.len notin 1..17: reject("invalid numeric tuning value")
  let start=if value[0]=='-': 1 else: 0
  if start==value.len or (value.len-start>1 and value[start]=='0'):
    reject("invalid numeric tuning value")
  for i in start..<value.len:
    if value[i] notin {'0'..'9'}: reject("invalid numeric tuning value")
  try: result=parseBiggestInt(value)
  except ValueError: reject("invalid numeric tuning value")

proc check*(cap:Capability; limits:Limits; value:JsonNode) =
  if value==nil: reject("missing tuning value")
  if cap.exclusive and not limits.exclusiveClockControl:
    reject("exclusive clock control is not authorized")
  if cap.exclusive:
    if value.kind!=JArray or value.len!=2 or value[0].kind!=JInt or value[1].kind!=JInt:
      reject("exclusive clock lock requires an explicit pair")
    let lo=value[0].getBiggestInt()
    let hi=value[1].getBiggestInt()
    if lo>hi or lo notin cap.lockFrequencies or hi notin cap.lockFrequencies:
      reject("exclusive lock endpoints must be advertised and ordered")
    return
  if cap.clockPairs.len>0:
    if value notin cap.clockPairs: reject("unadvertised driver clock pair")
    return
  if cap.choices.len>0:
    if value.kind!=JString or value.getStr() notin cap.choices:
      reject("unadvertised driver choice: " & cap.setting)
    if cap.setting=="PLATFORM_PROFILE" and value.getStr()=="performance" and not limits.allowPowerIncrease:
      reject("firmware performance requires explicit power permission")
    return
  let bounds=cap.boundPair(limits)
  if bounds.low.isNone or bounds.upper.isNone: unavailable("unknown hardware bounds: " & cap.setting)
  proc scalar(n:int64) =
    if n<bounds.low.get() or n>bounds.upper.get(): reject("outside hardware bounds: " & cap.setting)
    if cap.overclock and n>0 and not limits.allowOverclock: reject("positive offset is not authorized")
    if cap.powerDefault.isSome and n>cap.powerDefault.get() and not limits.allowPowerIncrease:
      reject("power increase is not authorized")
  if value.kind==JInt:
    scalar(value.getBiggestInt())
  elif value.kind==JArray and value.len==2 and value[0].kind==JInt and value[1].kind==JInt:
    scalar(value[0].getBiggestInt())
    scalar(value[1].getBiggestInt())
    # Clock pair validation is capability-specific: when an actual driver
    # table is available, both values must match one advertised pair exactly.
    if cap.clockPairs.len>0:
      if value notin cap.clockPairs: reject("unadvertised clock pair")
    elif value[0].getBiggestInt()>value[1].getBiggestInt():
      reject("inverted clock lock range")
  else: reject("invalid tuning value type")

proc resolve*(cap:Capability; limits:Limits; configured:string;
              adaptiveChoices:seq[string]= @[]):Request =
  if configured=="keep": return
  if configured.len notin 1..100: reject("invalid configured tuning value")
  for ch in configured:
    if ch notin {'A'..'Z','a'..'z','0'..'9','_',',','.','-'}: reject("invalid configured tuning value")
  if cap.exclusive and ',' notin configured: reject("exclusive lock requires explicit min,max")
  let conditional=configured in ["supported-min","supported-max","supported-1"]
  let value=if conditional: configured[10..^1] else: configured
  result.adaptive=conditional
  result.optional=conditional
  if value=="max" and cap.clockPairs.len>0:
    # Ordering is owned by discovery: e.g. memory clock then graphics clock,
    # descending according to the particular API. Never fabricate a pair.
    if cap.clockPairs.len>maxAlternatives: reject("advertised clock candidate limit")
    result.adaptive=true
    for pair in cap.clockPairs:
      cap.check(limits,pair)
      if pair notin result.candidates: result.candidates.add(pair)
    return
  if value=="adaptive" and adaptiveChoices.len>0:
    if adaptiveChoices.len>maxAlternatives: reject("governor candidate limit")
    for choice in adaptiveChoices:
      if choice in cap.choices:
        let node= %choice
        cap.check(limits,node)
        if node notin result.candidates: result.candidates.add(node)
    if result.candidates.len==0: reject("no advertised adaptive governor")
    result.adaptive=true
    return
  var node:JsonNode
  if cap.symbols.hasKey(value):
    node=cap.symbols[value]
  elif value in ["min","max"]:
    let bounds=cap.boundPair(limits)
    let selected=if value=="min": bounds.low else: bounds.upper
    if selected.isNone: unavailable("unknown requested bound")
    node= %selected.get()
  elif value in ["efficient","default"] and not cap.symbols.hasKey(value):
    unavailable("unavailable advertised symbol: " & value)
  elif cap.choices.len>0:
    node= %value
  elif ',' in value and cap.clockPairs.len>0:
    node= %value
  elif ',' in value:
    let parts=value.split(',')
    if parts.len!=2: reject("invalid clock pair")
    node= %*[number(parts[0]),number(parts[1])]
  else:
    node= %number(value)
  cap.check(limits,node)
  result.candidates= @[node]

proc governorCandidates*(driver:string; advertised:seq[string]):seq[string] =
  let preferences=case driver
    of "intel_pstate": @["powersave"]
    of "intel_cpufreq","acpi-cpufreq": @["schedutil","ondemand"]
    else: @[]
  for choice in preferences:
    if choice in advertised: result.add(choice)
