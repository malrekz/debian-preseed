## Native PPD/autostart ownership transaction. The caller must execute this
## module only in the dedicated root policy domain; no hardware callbacks or
## user-selected systemd units are admitted. Only the native ownership journal is accepted.
import std/[json,posix,tables,strutils]
import selection, transaction, state_store, system_state

type
  PolicyOwner* = object
    manager:Manager
    dir:StateDir
    vendors:set[Vendor]
    claimed:bool

proc fail(message:string) {.noreturn.} = raise newException(TuningError,message)

proc stateJson(value:UnitState):JsonNode =
  %*{"load":value.load,"active":value.active,"file":value.file}

proc initOwner*(manager:Manager; dir:StateDir; vendors:set[Vendor]; customApi:bool):PolicyOwner =
  if manager==nil or vendors=={} or customApi!=(intel in vendors): fail("invalid policy owner")
  result=PolicyOwner(manager:manager,dir:dir,vendors:vendors)
  let saved=readState(dir,"policy-owner.json",missing=true)
  if saved!=nil:
    if saved.kind!=JObject or saved.len!=2 or not saved.hasKey("schema") or
        saved["schema"].kind!=JString or saved["schema"].getStr()!="native-hardware-owner/1" or
        not saved.hasKey("claimed") or saved["claimed"].kind!=JBool:
      fail("invalid ownership journal")
    result.claimed=saved["claimed"].getBool()

proc claim(owner:var PolicyOwner; value:bool) =
  owner.dir.writeState("policy-owner.json",%*{"schema":"native-hardware-owner/1","claimed":value})
  owner.claimed=value

proc unlockAll(locks:seq[cint]) =
  for fd in locks: discard posix.close(fd)

proc hardwareIdle(owner:PolicyOwner):seq[cint] =
  # Hold every worker lock until ownership handback has finished. An unknown
  # or nonempty journal is not proof of hardware restoration.
  try:
    for vendor in Vendor:
      if vendor notin owner.vendors: continue
      result.add(owner.dir.lockState($vendor & ".lock"))
      let value=owner.dir.readState($vendor & ".json",missing=true)
      if value!=nil and loadJournal(value).entries.len!=0:
        fail("hardware recovery must complete before policy handover: " & $vendor)
  except CatchableError:
    unlockAll(result)
    raise

proc status*(owner:PolicyOwner):JsonNode =
  # Intel selects the native provider at installation. The tuning policy
  # owner never masks, stops, starts or otherwise controls that provider.
  result = %*{"ppd":{"load":"not-managed","active":"not-managed","file":"not-managed"},
    "autostart_unit":stateJson(owner.manager.state(autostart)),
    "claimed":owner.claimed}
  if intel in owner.vendors: result["provider"]= %"hardware-tuning"

proc checkOtherOwners(owner:PolicyOwner) =
  if intel notin owner.vendors: return
  let states=owner.manager.observeOwners()
  if states.len!=powerManagers.len: fail("incomplete CPU owner inventory")
  var conflicts:seq[string]
  for unit in powerManagers:
    if not states.hasKey(unit): fail("incomplete CPU owner inventory")
    if unit!=unitName(ppd) and states[unit] notin inactive: conflicts.add(unit)
  if conflicts.len!=0: fail("competing CPU policy owners: " & conflicts.join(", "))

proc prepare(owner:var PolicyOwner; boot:bool):JsonNode =
  owner.checkOtherOwners()
  let locks=owner.hardwareIdle()
  defer: unlockAll(locks)
  let autoState=owner.manager.state(autostart)
  if autoState.load!="loaded" or autoState.file notin ["enabled","disabled"]:
    fail("autostart unit unavailable or not installable")
  owner.claim(true)
  if boot and autoState.file!="enabled":
    owner.manager.files(enableUnit,autostart)
    if owner.manager.state(autostart).file!="enabled":
      fail("native boot preference not confirmed")
  owner.status()

proc activate(owner:PolicyOwner):JsonNode =
  let autoState=owner.manager.state(autostart)
  if autoState.file=="enabled" and autoState.active!="active": owner.manager.job(startUnit,autostart)
  owner.status()

proc release(owner:var PolicyOwner; disable,recovery:bool):JsonNode =
  if recovery and (not owner.claimed or owner.manager.stopping()): return owner.status()
  let locks=owner.hardwareIdle()
  defer: unlockAll(locks)
  let autoState=owner.manager.state(autostart)
  if disable and autoState.file=="enabled":
    owner.manager.files(disableUnit,autostart)
    if owner.manager.state(autostart).file!="disabled":
      fail("native boot preference removal not confirmed")
  if autoState.active notin inactive: owner.manager.job(stopUnit,autostart)
  owner.claim(false)
  owner.status()

proc execute*(owner:var PolicyOwner; action:string):JsonNode =
  case action
  of "status": owner.status()
  of "prepare-runtime": owner.prepare(false)
  of "prepare-boot": owner.prepare(true)
  of "activate": owner.activate()
  of "stop": owner.release(false,false)
  of "disable": owner.release(true,false)
  of "recover": owner.release(false,true)
  else: fail("invalid policy handover action")
