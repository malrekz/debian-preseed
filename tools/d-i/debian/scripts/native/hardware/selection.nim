## Pure broker arbitration. A socket owner, never a PID or executable name,
## supplies and releases a lease. No hardware, filesystem or D-Bus operations.
import std/json

type
  Vendor* = enum intel, nvidia
  Profile* = enum noProfile, silent, balanced, high, performance
  Selection* = object
    installed*: set[Vendor]
    automatic*, paused*: bool
    manual*: array[Vendor, Profile]
    leases: array[Vendor, array[Profile, int]]
    holds: array[Profile, int]
    faults*: array[Vendor, string]
    generation*: uint64

type BrokerConfig* = tuple[selection: Selection, uid: uint32,
    pollSeconds: int, idleAc, idleBattery: Profile, desktop, powerProfilesApi: bool]

const maxLeases* = 68

proc profileName*(profile: Profile): string =
  if profile == noProfile: "none" else: $profile

proc parseProfile*(value: string; allowNone = false): Profile =
  for p in Profile:
    if value == profileName(p) and (p != noProfile or allowNone): return p
  raise newException(ValueError, "invalid tuning profile")

proc parseVendor*(value: string): Vendor =
  for v in Vendor:
    if value == $v: return v
  raise newException(ValueError, "invalid tuning vendor")

proc initSelection*(vendors: set[Vendor]): Selection =
  if vendors == {}: raise newException(ValueError, "no installed vendors")
  result.installed = vendors

proc desired*(state: Selection; vendor: Vendor; active: bool; idle: Profile): Profile =
  if vendor notin state.installed or not active or state.paused or
      state.faults[vendor].len != 0: return noProfile
  for p in [silent, performance]:
    if state.holds[p] > 0: return p
  if state.manual[vendor] != noProfile: return state.manual[vendor]
  if not state.automatic: return noProfile
  if idle == performance: return performance
  for p in [performance, high, balanced, silent]:
    if state.leases[vendor][p] > 0: return p
  idle

proc changeLease*(state: var Selection; vendor: Vendor; profile: Profile; delta: int) =
  if vendor notin state.installed or profile == noProfile or delta notin [-1,1]:
    raise newException(ValueError, "invalid application lease")
  let count = state.leases[vendor][profile] + delta
  if count notin 0..maxLeases:
    raise newException(ValueError, "unbalanced application lease lifecycle")
  state.leases[vendor][profile] = count

proc changeHold*(state: var Selection; profile: Profile; delta: int; generation: uint64) =
  if profile notin {silent, performance} or delta notin [-1,1]:
    raise newException(ValueError, "invalid public power profile hold")
  # A socket from an earlier ownership epoch must not decrement a new hold.
  if generation != state.generation:
    if delta == -1: return
    raise newException(ValueError, "stale hold generation")
  let count = state.holds[profile] + delta
  if count notin 0..maxLeases:
    raise newException(ValueError, "unbalanced power hold lifecycle")
  state.holds[profile] = count

proc clearHolds*(state: var Selection) =
  if state.generation == system.high(uint64):
    raise newException(ValueError, "power hold generation exhausted")
  inc state.generation
  state.holds = default(array[Profile, int])

proc brokerConfig*(data: JsonNode): BrokerConfig =
  if data == nil or data.kind != JObject: raise newException(ValueError, "invalid broker configuration")
  const required = ["schema","uid","vendors","poll_seconds","idle_ac","idle_battery","role_family","power_profiles_api"]
  for key in required:
    if not data.hasKey(key): raise newException(ValueError, "missing broker configuration: " & key)
  for key in data.keys:
    if key notin required:
      raise newException(ValueError, "unknown broker configuration: " & key)
  if data["schema"].kind != JString or data["schema"].getStr()!="native-hardware-config/1" or
      data["uid"].kind != JInt or data["uid"].getBiggestInt() notin 1000'i64..2147483647'i64 or
      data["poll_seconds"].kind != JInt or data["poll_seconds"].getBiggestInt() notin 5..60 or
      data["vendors"].kind != JArray:
    raise newException(ValueError, "invalid broker version, identity or poll interval")
  var installed: set[Vendor]
  for node in data["vendors"].items:
    if node.kind != JString: raise newException(ValueError, "invalid vendor")
    let vendor = parseVendor(node.getStr())
    if vendor in installed: raise newException(ValueError, "duplicate vendor")
    installed.incl(vendor)
  result.selection = initSelection(installed)
  result.uid = uint32(data["uid"].getBiggestInt())
  result.pollSeconds = data["poll_seconds"].getInt()
  for key in ["idle_ac","idle_battery","role_family"]:
    if data[key].kind != JString: raise newException(ValueError, "invalid broker field: " & key)
  result.idleAc = parseProfile(data["idle_ac"].getStr(),true)
  result.idleBattery = parseProfile(data["idle_battery"].getStr(),true)
  let family = data["role_family"].getStr()
  if family notin ["desktop","server"]: raise newException(ValueError, "invalid role family")
  result.desktop = family == "desktop"
  if data["power_profiles_api"].kind != JBool:
    raise newException(ValueError, "invalid Power Profiles API flag")
  result.powerProfilesApi = data["power_profiles_api"].getBool()
  if result.powerProfilesApi!=(intel in installed):
    raise newException(ValueError, "Power Profiles API must match the installed Intel gate")

proc leaseCount*(state:Selection; vendor:Vendor; profile:Profile):int =
  state.leases[vendor][profile]

proc hasHolds*(state:Selection):bool =
  state.holds[silent]>0 or state.holds[performance]>0

proc hasManual*(state:Selection):bool =
  for vendor in state.installed:
    if state.manual[vendor]!=noProfile: return true
