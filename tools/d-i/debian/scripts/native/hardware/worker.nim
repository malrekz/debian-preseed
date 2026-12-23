## Native worker dispatch. The entrypoint supplies only rendered fixed roots
## and a cancellation observation. All discovery and writes remain inside the
## worker domain, with one lock per vendor and no caller-provided paths.
import std/[algorithm,json,options,posix,sets,strutils,tables,times]
import selection, transaction, capability, profile_policy, state_store,
       intel_backend, nvidia_backend, nvidia_policy, system_state

type
  WorkerAction* = enum applyProfile, resetProfile, reportHardware, checkHealth
  WorkerRoots* = object
    sys*,procfs*,dev*,policy*:string
  WorkerInventory = object
    controls:Inventory
    caps:Table[string,Capability]
    governors:Table[string,seq[string]]
    activeEppGovernors:Table[string,EppGovernor]
    telemetry,temperature:JsonNode
    limitations:seq[string]
    nvml:Nvml

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)

proc workerAction*(name:string):WorkerAction =
  case name
  of "apply": applyProfile
  of "reset": resetProfile
  of "report": reportHardware
  of "health": checkHealth
  else: fail("unsupported worker operation")

proc cpuOwned(control:Control):bool =
  control.setting=="PLATFORM_PROFILE" or control.setting.startsWith("CPU_") or
    control.setting.startsWith("RAPL_") or control.setting.startsWith("DOMAIN_") or
    control.setting.startsWith("UNCORE_")

proc checkOwners(custom:bool):Table[string,string] =
  let manager=openManager(5000)
  defer: manager.close()
  result=manager.observeOwners()
  if result.len!=powerManagers.len: fail("incomplete CPU owner inventory")
  var conflicts:seq[string]
  for unit in powerManagers:
    if not result.hasKey(unit): fail("missing CPU policy owner state")
    if result[unit] notin inactive and not (custom and unit==unitName(ppd)):
      conflicts.add(unit)
  if conflicts.len>0: fail("competing CPU policy owner: " & conflicts.join(", "))

proc openInventory(vendor:Vendor; roots:WorkerRoots; limits:Limits;
                   wanted:HashSet[string]; report:bool):WorkerInventory =
  case vendor
  of intel:
    let data=discoverIntel(roots.sys,roots.procfs,limits,report)
    result.controls=data.controls
    result.caps=data.capabilities
    result.governors=data.governors
    result.activeEppGovernors=data.activeEppGovernors
    result.telemetry=data.telemetry
    result.limitations=data.limitations
    try: result.temperature=cpuTemperature(roots.sys,data.packageCount)
    except CatchableError: result.temperature=newJNull()
  of nvidia:
    # Each NVML write revalidates the receipt under the same nvidia.lock.
    # Open a fresh protected directory to avoid a stale inode after replacement.
    let verify:OwnershipCheck=proc() =
      var policy=openStateDir(roots.policy)
      defer: policy.close()
      policy.verifyPrepared(roots.dev)
    let data=discoverNvidia(verify,limits,wanted,report)
    result.controls=data.controls
    result.caps=data.capabilities
    result.telemetry=data.telemetry
    result.temperature=data.temperature
    result.limitations=data.limitations
    result.nvml=data.api

proc close(inv:var WorkerInventory) =
  # Drop closures before shutting down the driver library.
  inv.controls.clear()
  if inv.nvml!=nil:
    inv.nvml.close()
    inv.nvml=nil

proc journalIds(journal:Journal):HashSet[string] =
  for entry in journal.entries: result.incl(entry.id)

proc isCpuPlan(controls:Inventory; ids:HashSet[string]):bool =
  for id in ids:
    if controls.hasKey(id) and controls[id].cpuOwned: return true
  false

proc planIds(plan:Plan):HashSet[string] =
  for id in plan.keys: result.incl(id)

proc jsonOption(value:Option[int64]):JsonNode =
  if value.isSome: %value.get() else: newJNull()

proc constrainIntelPlan(inv:WorkerInventory; planned:var PlannedProfile) =
  # Bind by actual canonical sysfs identities and driver, not a string guess
  # or the generic performance governor name. Read an unplanned governor
  # exactly once from its identity-checked attribute, including read-only.
  for id,binding in inv.activeEppGovernors.pairs:
    if not planned.plan.hasKey(id): continue
    let current=if planned.plan.hasKey(binding.id): nil else: binding.read()
    planned.constrainActiveEpp(id,binding.id,current)

proc report(inv:WorkerInventory; vendor:Vendor; policy:VendorPolicy;
            raw:JsonNode; journal:Journal; custom:bool):JsonNode =
  var preflight=newJObject()
  var rows=newJArray()
  var observations=initTable[string,JsonNode]()
  var errors=initTable[string,string]()
  var prepared:array[Profile,PlannedProfile]
  var ids:seq[string]
  for id in inv.controls.keys: ids.add(id)
  ids.sort()
  var owners=newJNull()
  var ownerError=""
  if vendor==intel:
    try:
      let states=checkOwners(custom)
      owners= %states
    except CatchableError as exc: ownerError=exc.msg
  for id in ids:
    if inv.controls[id].releaseOnly:
      observations[id]=newJNull()
      continue
    try: observations[id]=inv.controls[id].read()
    except CatchableError as exc: errors[id]=exc.msg
  for profile in [performance,Profile.high,balanced,silent]:
    try:
      var planned=buildPlan(vendor,policy,profile,inv.caps,inv.governors)
      if vendor==intel:
        inv.constrainIntelPlan(planned)
        if ownerError.len>0 and inv.controls.isCpuPlan(planIds(planned.plan)): fail(ownerError)
      prepared[profile]=planned
      var changes=0
      for id,request in planned.plan.pairs:
        if errors.hasKey(id): fail(errors[id])
        if inv.controls[id].releaseOnly or observations[id]!=request.candidates[0]: inc changes
      preflight[$profile]= %*{"valid":true,"planned_changes":changes,"skipped":planned.skipped}
    except CatchableError as exc:
      preflight[$profile]= %*{"valid":false,"error":exc.msg}
  for id in ids:
    let cap=inv.caps[id]
    var proposed=newJObject()
    for profile in [performance,Profile.high,balanced,silent]:
      let configured=policy.overrides[profile].getOrDefault(id,
        policy.knobs[profile].getOrDefault(cap.setting,"keep"))
      if not preflight[$profile]["valid"].getBool():
        proposed[$profile]= %*{"configured":configured,"error":preflight[$profile]["error"]}
      else:
        let request=prepared[profile].plan.getOrDefault(id)
        proposed[$profile]= %*{"configured":configured,
          "resolved":(if request.candidates.len==0: newJNull() else: request.candidates[0]),
          "candidates":request.candidates.len}
    var row= %*{"id":id,"setting":cap.setting,"current":observations.getOrDefault(id,newJNull()),
      "read_error":(if errors.hasKey(id): %errors[id] else: newJNull()),
      "minimum":jsonOption(cap.low),"maximum":jsonOption(cap.upper),
      "choices":cap.choices,"symbols":cap.symbols,"profiles":proposed,
      "restores_previous_value":not inv.controls[id].releaseOnly,
      "hardware_readback":not inv.controls[id].releaseOnly,
      "note":(if inv.controls[id].releaseOnly: "Exclusive release only; current lock range is not queryable" else: ""),
      "lock_frequencies_mhz":cap.lockFrequencies}
    try:
      let limits=cap.boundPair(policy.limits)
      row["effective_minimum"]=jsonOption(limits.low)
      row["effective_maximum"]=jsonOption(limits.upper)
    except CatchableError as exc: row["bounds_error"]= %exc.msg
    rows.add(row)
  var available=initHashSet[string]()
  for cap in inv.caps.values: available.incl(cap.setting)
  var missing:seq[string]
  for setting in policy.knobs[balanced].keys:
    if setting notin available: missing.add(setting)
  missing.sort()
  %*{"generated_utc":getTime().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'"),"read_only":true,
    "profile":journalJson(journal)["profile"],"profile_preflight":preflight,
    "policy":raw,"telemetry":inv.telemetry,"temperature_c":inv.temperature,"controls":rows,
    "platform":{"competing_policy_services":owners,"policy_owner_query_error":ownerError},
    "unavailable_settings":missing,"limitations":inv.limitations,
    "recovery_entries":journalJson(journal)["entries"],
    "guidance":"Requests are bounded by advertised capabilities; firmware thermal protection remains authoritative."}

proc runWorker*(config,state:StateDir; roots:WorkerRoots; vendor:Vendor;
    action:WorkerAction; profile=noProfile; cancel:OwnershipCheck=nil):JsonNode =
  if (action==applyProfile)!=(profile!=noProfile): fail("only apply accepts a profile")
  let leaf = $vendor & ".json"
  let lock=state.lockState($vendor & ".lock")
  defer: discard posix.close(lock)
  let stored=state.readState(leaf,missing=true)
  var journal=if stored==nil: Journal(profile:newJNull()) else: loadJournal(stored)
  # No driver initialization, policy verification or sysfs scan for an
  # empty recovery/health transaction.
  if journal.entries.len==0:
    if action==resetProfile: return %*{"restored":0,"external_values_preserved":[]}
    if action==checkHealth: return %*{"conflicts":[],"temperature_c":newJNull(),"temperature_available":false}
  var custom=false
  var policy:VendorPolicy
  var raw:JsonNode
  if action!=resetProfile:
    let installed=brokerConfig(config.readState("broker.json",configuration=true))
    if vendor notin installed.selection.installed: fail("vendor not installed")
    custom=installed.powerProfilesApi
    raw=config.readState(leaf,configuration=true)
    policy=policyFrom(vendor,raw)
  let persist:JournalSink=proc(value:JsonNode) = state.writeState(leaf,value)
  # Restore an existing transaction before discovering the next power
  # baseline, otherwise RAPL's default could ratchet from an applied cap.
  if journal.entries.len>0 and action in {applyProfile,resetProfile,checkHealth}:
    var old=openInventory(vendor,roots,policy.limits,journalIds(journal),false)
    try:
      var engine=initEngine(old.controls,journal,persist,proc()=discard)
      var conflicts=engine.health()
      if action!=resetProfile and vendor==intel and old.controls.isCpuPlan(journalIds(journal)):
        try: discard checkOwners(custom)
        except CatchableError as exc: conflicts.add(exc.msg)
      if action==checkHealth:
        return %*{"conflicts":conflicts,"temperature_c":old.temperature,
          "temperature_available":old.temperature.kind!=JNull}
      let restored=engine.restore()
      if action==resetProfile:
        return %*{"restored":restored.restored,"external_values_preserved":restored.yielded}
      if conflicts.len>0: fail("previous ownership conflict: " & conflicts.join("; "))
      journal=engine.journal
    finally: old.close()
  if cancel!=nil: cancel()
  var inv=openInventory(vendor,roots,policy.limits,initHashSet[string](),action==reportHardware)
  defer: inv.close()
  if action==reportHardware: return inv.report(vendor,policy,raw,journal,custom)
  var planned=buildPlan(vendor,policy,profile,inv.caps,inv.governors)
  if vendor==intel: inv.constrainIntelPlan(planned)
  let needsCpu=vendor==intel and inv.controls.isCpuPlan(planIds(planned.plan))
  let owner:OwnershipCheck=proc() =
    if cancel!=nil: cancel()
    if needsCpu: discard checkOwners(custom)
  var engine=initEngine(inv.controls,journal,persist,owner)
  let applied=engine.apply(profileName(profile),planned.plan,cancel)
  var actual=newJObject()
  for entry in engine.journal.entries:
    let exclusive=inv.controls[entry.id].releaseOnly
    actual[entry.id]= %*{"requested":entry.requested,
      "readback":(if exclusive: newJNull() else: entry.last),"hardware_readback":not exclusive,
      "command_accepted":exclusive,"restores_previous_value":not exclusive}
  %*{"profile":profileName(profile),"changed":applied.written,"controls":actual,
    "skipped":planned.skipped & applied.skipped,"limitations":inv.limitations,
    "selections":applied.selected,"temperature_c":inv.temperature}
