## Pure installer configuration compiler. No device discovery, service calls,
## shell evaluation, or filesystem writes. The installer remains responsible
## for selecting vendor gates and publishing the resulting validated plan.
import std/[json,sets,strutils,tables]
import selection, profile_policy, transaction

type
  Environment* = Table[string,string]
  InstallPolicy* = object
    broker*: JsonNode
    vendors*: array[Vendor,JsonNode]
    autostart*: bool

const common = "HARDWARE_TUNING_"
const prefixes: array[Vendor,string] = ["HARDWARE_INTEL_CPU_TUNING_", "HARDWARE_NVIDIA_GPU_TUNING_"]
const profiles = [performance,Profile.high,balanced,silent]

proc invalid(message:string) {.noreturn.} =
  raise newException(TuningError,message)

proc parseEnvironment*(raw:string):Environment =
  if raw.len>256*1024: invalid("hardware configuration exceeds limit")
  for line in raw.splitLines():
    let clean=line.strip()
    if clean.len==0 or clean.startsWith("#"): continue
    let eq=line.find('=')
    if eq<1 or eq+3>=line.len: invalid("invalid hardware literal assignment")
    let key=line[0..<eq]
    var prefix=""
    for candidate in [common,prefixes[intel],prefixes[nvidia]]:
      if key.startsWith(candidate): prefix=candidate
    if prefix.len==0 or key.len<=prefix.len or key.len>256 or result.hasKey(key):
      invalid("invalid or duplicate hardware policy key")
    for ch in key[prefix.len..^1]:
      if ch notin {'A'..'Z','0'..'9','_'}: invalid("invalid hardware policy key")
    let quote=line[eq+1]
    if quote notin {'"', '\''} or line[^1]!=quote: invalid("literal quoting required")
    let value=line[eq+2..^2]
    if value.len notin 1..100: invalid("invalid hardware policy value length")
    for ch in value:
      if ch notin {'A'..'Z','a'..'z','0'..'9','_',',','.','-'}:
        invalid("invalid hardware policy literal")
    result[key]=value

proc take(env:Environment; key:string; used:var HashSet[string]):string =
  if not env.hasKey(key): invalid("missing hardware policy field: " & key)
  used.incl(key)
  env[key]

proc flag(value:string):bool =
  if value=="true": return true
  if value=="false": return false
  invalid("expected literal true or false")

proc positive(value:string):BiggestInt =
  if value.len notin 1..19: invalid("invalid positive integer")
  for ch in value:
    if ch notin {'0'..'9'}: invalid("invalid positive integer")
  try: result=parseBiggestInt(value)
  except ValueError: invalid("integer outside supported range")
  if result<=0: invalid("expected positive integer")

proc compileInstallPolicy*(env:Environment; uid:uint32; family:string;
    selected:set[Vendor]):InstallPolicy =
  if selected=={}: invalid("no installer-selected vendor")
  var used=initHashSet[string]()
  template field(prefix,key: string):string = take(env,prefix & key,used)
  let seconds=positive(field(common,"POLL_SECONDS"))
  let idleAc=field(common,"IDLE_AC")
  let idleBattery=field(common,"IDLE_BATTERY")
  result.autostart=flag(field(common,"AUTOSTART_ENABLE"))
  var vendorNames=newJArray()
  for vendor in Vendor:
    if vendor notin selected: continue
    let prefix=prefixes[vendor]
    if not flag(field(prefix,"ENABLE")): invalid("selected vendor is disabled")
    vendorNames.add(%($vendor))
    var policy = %*{"schema":"native-hardware-vendor/1","allow_overclock":flag(field(prefix,"ALLOW_OVERCLOCK")),
      "allow_power_increase":flag(field(prefix,"ALLOW_POWER_INCREASE")),
      "exclusive_clock_control":flag(field(prefix,"EXCLUSIVE_CLOCK_CONTROL")),
      "profiles":{}}
    let names=settingNames(vendor)
    if vendor==intel:
      policy["allow_verified_bounds"] = %flag(field(prefix,"ALLOW_VERIFIED_BOUNDS"))
      var bounds=newJObject()
      for setting in names:
        if not setting.startsWith("RAPL_"): continue
        let lo=field(prefix,setting & "_VERIFIED_MIN")
        let hi=field(prefix,setting & "_VERIFIED_MAX")
        if lo=="keep" and hi=="keep": continue
        if lo=="keep" or hi=="keep": invalid("verified bounds must be paired")
        bounds[setting] = %*{"minimum":positive(lo),"maximum":positive(hi)}
      policy["verified_bounds"]=bounds
    for profile in profiles:
      var knobs=newJObject()
      for setting in names:
        knobs[setting] = %field(prefix,($profile).toUpperAscii() & "_" & setting)
      policy["profiles"][$profile] = %*{"knobs":knobs,"overrides":{}}
    discard policyFrom(vendor,policy)
    result.vendors[vendor]=policy
  result.broker = %*{"schema":"native-hardware-config/1","uid":int64(uid),"vendors":vendorNames,
    "poll_seconds":seconds,"idle_ac":idleAc,"idle_battery":idleBattery,
    "role_family":family,"power_profiles_api":intel in selected}
  discard brokerConfig(result.broker)
  for key in env.keys:
    var relevant=key.startsWith(common)
    for vendor in selected:
      if key.startsWith(prefixes[vendor]): relevant=true
    if relevant and key notin used: invalid("unknown hardware policy field: " & key)

proc templateValues*(policy:InstallPolicy; uid,gid:uint32):JsonNode =
  ## Fixed template substitutions only; vendor/profile JSON is prevalidated.
  if policy.broker==nil or policy.broker["uid"].getBiggestInt()!=int64(uid):
    invalid("inconsistent installer account identity")
  let installed=brokerConfig(policy.broker).selection.installed
  let nv=nvidia in installed
  result = %*{"HARDWARE_UID": $uid,"HARDWARE_GID": $gid,
    "HARDWARE_CAPABILITIES":(if nv: "CAP_SYS_ADMIN" else: ""),
    "HARDWARE_PRIVATE_DEVICES":(if nv: "no" else: "yes"),
    "HARDWARE_DEVICE_POLICY":(if nv: "closed" else: "auto"),
    "HARDWARE_DEVICE_ALLOW":(if nv: "char-nvidia* rw" else: "")}
