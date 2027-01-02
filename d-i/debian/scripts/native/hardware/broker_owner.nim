## Single-writer broker lifecycle. Effects are supplied by the socket owner
## through fixed typed worker and policy calls. This module never links a
## hardware backend, opens a device, executes a shell or manipulates PID 1.
import std/[json,strutils]
import selection, transaction, broker_protocol

type
  WorkerOp* = enum workerApply,workerReset,workerHealth,workerReport
  PolicyOp* = enum policyStatus,policyPrepareRuntime,policyPrepareBoot,
    policyActivate,policyStop,policyDisable
  OutcomeUnknown* = object of TuningError
  WorkerEffect* = proc(vendor:Vendor; op:WorkerOp; profile:Profile):JsonNode {.closure.}
  PolicyEffect* = proc(op:PolicyOp):JsonNode {.closure.}
  StateEffect* = proc(data:JsonNode) {.closure.}
  BoolEffect* = proc():bool {.closure.}
  Effects* = object
    worker*:WorkerEffect
    policy*:PolicyEffect
    save*:StateEffect
    localSeat*,onAc*:BoolEffect
  LeaseKind* = enum noLease,appLease,publicHold
  LeaseToken* = object
    kind*:LeaseKind
    vendor*:Vendor
    profile*:Profile
    generation*:uint64
  Broker* {.acyclic.} = ref object
    config*:BrokerConfig
    runtime*:Runtime
    effects:Effects
    wasActive,activateAfterReady:bool

proc fail(message:string) {.noreturn.}=raise newException(TuningError,message)
proc bounded(message:string):string=message[0..<min(message.len,8192)]

proc workerName*(op:WorkerOp):string =
  case op
  of workerApply: "apply"
  of workerReset: "reset"
  of workerHealth: "health"
  of workerReport: "report"

proc policyName*(op:PolicyOp):string =
  case op
  of policyStatus: "status"
  of policyPrepareRuntime: "prepare-runtime"
  of policyPrepareBoot: "prepare-boot"
  of policyActivate: "activate"
  of policyStop: "stop"
  of policyDisable: "disable"

proc active*(broker:Broker):bool =
  not broker.config.desktop or broker.effects.localSeat()

proc initBroker*(config:BrokerConfig; effects:Effects):Broker =
  if effects.worker==nil or effects.policy==nil or effects.save==nil or
      effects.localSeat==nil or effects.onAc==nil: fail("incomplete broker authority")
  result=Broker(config:config,runtime:Runtime(selection:config.selection,
    policyState:newJObject()),effects:effects)
  result.wasActive=result.active()

proc save(broker:Broker) =
  # A state publication failure prevents any new effect. Shutdown recovery
  # remains the independently confined worker/ExecStopPost responsibility.
  try: broker.effects.save(broker.runtime.savedState())
  except CatchableError:
    broker.runtime.stopping=true
    raise

proc claimed(broker:Broker):bool =
  let node=broker.runtime.policyState
  node!=nil and node.kind==JObject and node.hasKey("claimed") and
    node["claimed"].kind==JBool and node["claimed"].getBool()

proc autostartEnabled(broker:Broker):bool =
  let node=broker.runtime.policyState
  node!=nil and node.kind==JObject and node.hasKey("autostart_unit") and
    node["autostart_unit"].kind==JObject and node["autostart_unit"].hasKey("file") and
    node["autostart_unit"]["file"].getStr()=="enabled"

proc safeEffect(broker:Broker) =
  if broker.runtime.unknownChild: fail("helper outcome unknown; reconcile owning service before further operations")

proc worker(broker:Broker; vendor:Vendor; op:WorkerOp; profile=noProfile):JsonNode =
  broker.safeEffect()
  if vendor notin broker.runtime.selection.installed or (op==workerApply)!=(profile!=noProfile):
    fail("invalid internal worker operation")
  try:
    result=broker.effects.worker(vendor,op,profile)
    if result==nil or result.kind!=JObject: raise newException(OutcomeUnknown,"invalid worker result")
  except OutcomeUnknown:
    broker.runtime.unknownChild=true
    raise

proc policy(broker:Broker; op:PolicyOp) =
  broker.safeEffect()
  try:
    let state=broker.effects.policy(op)
    if state==nil or state.kind!=JObject or not state.hasKey("claimed") or
        state["claimed"].kind!=JBool or not state.hasKey("ppd") or state["ppd"].kind!=JObject or
        not state.hasKey("autostart_unit") or state["autostart_unit"].kind!=JObject or
        not state["autostart_unit"].hasKey("file") or state["autostart_unit"]["file"].kind!=JString:
      raise newException(OutcomeUnknown,"invalid policy-owner response")
    broker.runtime.policyState=state
  except OutcomeUnknown:
    broker.runtime.unknownChild=true
    raise

proc profileJson(value:Profile):JsonNode =
  if value==noProfile: newJNull() else: %profileName(value)

proc status*(broker:Broker):JsonNode =
  let runtime=broker.runtime
  let selection=runtime.selection
  var vendors=newJArray()
  var manualValues=newJObject()
  var applied=newJObject()
  var owned=newJObject()
  var leases=newJObject()
  var faults=newJObject()
  var pending=newJArray()
  var details=newJObject()
  for vendor in Vendor:
    if vendor notin selection.installed: continue
    let name = $vendor
    vendors.add(%name)
    manualValues[name]=profileJson(selection.manual[vendor])
    applied[name]=profileJson(runtime.applied[vendor])
    owned[name]= %runtime.owns[vendor]
    if selection.faults[vendor].len>0: faults[name]= %selection.faults[vendor]
    if vendor in runtime.recovery: pending.add(%name)
    if runtime.details[vendor]!=nil: details[name]=runtime.details[vendor]
    for profile in [performance,Profile.high,balanced,silent]:
      let count=selection.leaseCount(vendor,profile)
      if count>0: leases[name & "/" & $profile]= %count
  if runtime.policyError.len>0: faults["policy-owner"]= %runtime.policyError
  if runtime.unknownChild and not faults.hasKey("policy-owner"):
    faults["policy-owner"]= %"helper outcome unknown; service reconciliation required"
  %*{"vendors":vendors,"automatic":selection.automatic,"manual":manualValues,
    "applied":applied,"owns_controls":owned,"paused":selection.paused,
    "active_local_seat":broker.effects.localSeat(),"role_family":(if broker.config.desktop: "desktop" else: "server"),
    "autostart":broker.autostartEnabled(),"policy_owner":runtime.policyState,
    "power_profiles_api":broker.config.powerProfilesApi,"power_generation":selection.generation,
    "policy_release_pending":(if runtime.policyRelease.len==0: newJNull() else: %runtime.policyRelease),
    "leases":leases,"faults":faults,"recovery_pending":pending,"last_result":details}

proc restore(broker:Broker; vendor:Vendor) =
  let result=broker.worker(vendor,workerReset)
  if not result.hasKey("restored") or result["restored"].kind!=JInt or result["restored"].getInt()<0:
    broker.runtime.unknownChild=true
    raise newException(OutcomeUnknown,"invalid worker recovery result")
  broker.runtime.details[vendor]=result
  broker.runtime.applied[vendor]=noProfile
  broker.runtime.owns[vendor]=false
  broker.runtime.recovery.excl(vendor)

proc fault(broker:Broker; vendor:Vendor; message:string) =
  var error=message
  if broker.runtime.unknownChild or
      (vendor==nvidia and ("policy restoration unproven" in error or "retained NVIDIA" in error)):
    broker.runtime.recovery.incl(vendor)
  else:
    try: broker.restore(vendor)
    except CatchableError as exc:
      broker.runtime.recovery.incl(vendor)
      error.add("; recovery still pending: " & exc.msg)
  broker.runtime.selection.faults[vendor]=bounded(error)
  broker.save()

proc stopTuning(broker:Broker; disable=false; clearFaults=true) =
  broker.runtime.selection.automatic=false
  broker.runtime.selection.clearHolds()
  broker.runtime.selection.manual=default(array[Vendor,Profile])
  broker.runtime.policyRelease=if disable: "disable" else: "stop"
  broker.runtime.policyError=""
  if clearFaults: broker.runtime.selection.faults=default(array[Vendor,string])
  broker.save()
  for vendor in broker.runtime.selection.installed:
    try: broker.restore(vendor)
    except CatchableError as exc: broker.fault(vendor,exc.msg)
  if broker.runtime.recovery=={} and not broker.runtime.owns[intel] and not broker.runtime.owns[nvidia]:
    try:
      broker.policy(if disable: policyDisable else: policyStop)
      broker.runtime.policyRelease=""
    except CatchableError as exc: broker.runtime.policyError=bounded(exc.msg)
  broker.save()

proc reconcile*(broker:Broker; health=false) =
  if broker.runtime.stopping: return
  let active=broker.active()
  if broker.wasActive and not active:
    broker.runtime.selection.manual=default(array[Vendor,Profile])
    broker.save()
  broker.wasActive=active
  var idle=noProfile
  if active and broker.runtime.selection.automatic and not broker.runtime.selection.paused and
      broker.runtime.policyRelease.len==0:
    idle=broker.config.idleAc
    if idle!=broker.config.idleBattery and not broker.effects.onAc(): idle=broker.config.idleBattery
  for vendor in broker.runtime.selection.installed:
    if broker.runtime.selection.faults[vendor].len>0: continue
    let desired=if broker.runtime.policyRelease.len>0: noProfile
                else: broker.runtime.selection.desired(vendor,active,idle)
    try:
      if broker.runtime.owns[vendor] and (health or (desired!=noProfile and desired!=broker.runtime.applied[vendor])):
        let report=broker.worker(vendor,workerHealth)
        if not report.hasKey("conflicts") or report["conflicts"].kind!=JArray:
          raise newException(OutcomeUnknown,"invalid worker health result")
        var conflicts:seq[string]
        for item in report["conflicts"].items:
          if item.kind!=JString: raise newException(OutcomeUnknown,"invalid worker conflict")
          conflicts.add(item.getStr())
        if conflicts.len>0: fail(conflicts.join("; "))
      if desired!=broker.runtime.applied[vendor]:
        if broker.runtime.applied[vendor]!=noProfile or broker.runtime.owns[vendor]:
          broker.restore(vendor)
        if desired!=noProfile:
          let response=broker.worker(vendor,workerApply,desired)
          if not response.hasKey("controls") or response["controls"].kind!=JObject or
              not response.hasKey("profile") or response["profile"].getStr()!=profileName(desired):
            raise newException(OutcomeUnknown,"invalid worker apply result")
          broker.runtime.details[vendor]=response
          broker.runtime.applied[vendor]=desired
          broker.runtime.owns[vendor]=response["controls"].len>0
    except CatchableError as exc:
      if exc of OutcomeUnknown: broker.runtime.unknownChild=true
      broker.fault(vendor,exc.msg)
  if intel in broker.runtime.selection.installed and broker.runtime.selection.faults[intel].len>0 and broker.claimed() and
      (broker.runtime.selection.automatic or broker.runtime.selection.hasManual() or broker.runtime.selection.hasHolds()):
    broker.stopTuning(clearFaults=false)
  elif not broker.runtime.selection.automatic and not broker.runtime.selection.hasManual() and
      not broker.runtime.selection.hasHolds() and broker.claimed() and broker.runtime.policyRelease.len==0 and
      broker.runtime.recovery=={} and not broker.runtime.owns[intel] and not broker.runtime.owns[nvidia]:
    try: broker.policy(policyStop)
    except CatchableError as exc:
      broker.runtime.policyRelease="stop"
      broker.runtime.policyError=bounded(exc.msg)
      broker.save()

proc activate(broker:Broker) =
  if broker.runtime.ready: broker.policy(policyActivate)
  else: broker.activateAfterReady=true

proc startTuning(broker:Broker; boot:bool) =
  if broker.runtime.selection.paused: fail("tuning paused for sleep")
  let oldBoot=broker.autostartEnabled()
  if boot and oldBoot and broker.runtime.selection.automatic and broker.claimed() and
      broker.status()["faults"].len==0 and broker.runtime.recovery=={}:
    broker.activate()
    return
  broker.runtime.selection.automatic=false
  broker.runtime.selection.clearHolds()
  broker.runtime.selection.faults=default(array[Vendor,string])
  broker.runtime.policyError=""
  broker.runtime.policyRelease="stop"
  broker.save()
  for vendor in broker.runtime.selection.installed:
    try: broker.restore(vendor)
    except CatchableError as exc: broker.fault(vendor,exc.msg)
  if broker.runtime.recovery!={}: return
  try:
    broker.policy(if boot or oldBoot: policyPrepareBoot else: policyPrepareRuntime)
    broker.runtime.selection.automatic=true
    broker.runtime.policyRelease=""
    broker.save()
    broker.reconcile()
    if broker.runtime.selection.automatic: broker.activate()
  except CatchableError as exc:
    let message=exc.msg
    broker.stopTuning(disable=boot and not oldBoot,clearFaults=false)
    broker.runtime.policyError=bounded(message & "; recovery: " & broker.runtime.policyError)
    broker.save()

proc initialize*(broker:Broker; persisted:JsonNode) =
  let recovered=persisted!=nil
  if recovered: broker.runtime.loadRuntime(persisted,broker.active())
  broker.policy(policyStatus)
  if not recovered: broker.runtime.selection.automatic=broker.autostartEnabled()
  for vendor in broker.runtime.selection.installed:
    try: broker.restore(vendor)
    except CatchableError as exc: broker.fault(vendor,exc.msg)
  if broker.runtime.policyRelease.len>0:
    broker.stopTuning(disable=broker.runtime.policyRelease=="disable",clearFaults=false)
  elif broker.runtime.recovery=={}:
    if broker.runtime.selection.automatic:
      try:
        broker.policy(if broker.autostartEnabled(): policyPrepareBoot else: policyPrepareRuntime)
        broker.reconcile()
        if broker.runtime.selection.automatic: broker.activate()
      except CatchableError as exc:
        let message=exc.msg
        broker.stopTuning(clearFaults=false)
        broker.runtime.policyError=bounded(message & "; recovery: " & broker.runtime.policyError)
    elif broker.runtime.selection.hasManual():
      if broker.runtime.selection.manual[intel]!=noProfile: broker.policy(policyPrepareRuntime)
      broker.reconcile()
    elif broker.claimed(): broker.stopTuning(clearFaults=false)
  broker.save()

proc ready*(broker:Broker) =
  broker.runtime.ready=true
  if broker.activateAfterReady:
    broker.activateAfterReady=false
    try: broker.policy(policyActivate)
    except CatchableError as exc:
      let message=exc.msg
      broker.stopTuning(clearFaults=false)
      broker.runtime.policyError=bounded(message)
      broker.save()

proc preparePublic(broker:Broker) =
  if not broker.config.powerProfilesApi or broker.runtime.selection.paused or
      broker.runtime.recovery!={} or broker.runtime.policyRelease.len>0 or broker.runtime.unknownChild:
    fail("custom provider unavailable or hardware recovery pending")
  broker.policy(policyStatus)
  if not broker.claimed():
    broker.runtime.policyRelease="stop"
    broker.save()
    try:
      for vendor in broker.runtime.selection.installed: broker.restore(vendor)
      broker.policy(policyPrepareRuntime)
      broker.runtime.policyRelease=""
      broker.runtime.policyError=""
      broker.save()
    except CatchableError as exc:
      let message=exc.msg
      broker.stopTuning(clearFaults=false)
      broker.runtime.policyError=bounded(message & "; recovery: " & broker.runtime.policyError)
      broker.save()
      fail("custom policy acquisition failed")

proc process*(broker:Broker; request:ControlRequest; uid:uint32; token:var LeaseToken):JsonNode =
  if broker.runtime.stopping or not broker.runtime.ready: fail("controller is not ready")
  request.authorize(uid,broker.config.uid,broker.runtime.selection.installed,broker.active(),
    broker.config.powerProfilesApi,broker.claimed())
  if request.action in {Action.status,report,autoStart,bootEnable,manual}:
    try: broker.policy(policyStatus)
    except CatchableError as exc:
      if request.action notin {Action.status,report}: raise
      broker.runtime.policyError=bounded(exc.msg)
    request.authorize(uid,broker.config.uid,broker.runtime.selection.installed,broker.active(),
      broker.config.powerProfilesApi,broker.claimed())
  case request.action
  of Action.status: return broker.status()
  of report:
    var hardware=newJObject()
    for vendor in broker.runtime.selection.installed:
      try: hardware[$vendor]=broker.worker(vendor,workerReport)
      except CatchableError as exc: hardware[$vendor]= %*{"error":bounded(exc.msg)}
    return %*{"status":broker.status(),"hardware":hardware}
  of lease:
    if token.kind!=noLease: fail("duplicate socket lease")
    broker.runtime.selection.changeLease(request.vendor,request.profile,1)
    token=LeaseToken(kind:appLease,vendor:request.vendor,profile:request.profile)
  of powerHold:
    if token.kind!=noLease: fail("duplicate socket lease")
    broker.preparePublic()
    let generation=broker.runtime.selection.generation
    broker.runtime.selection.changeHold(request.profile,1,generation)
    token=LeaseToken(kind:publicHold,profile:request.profile,generation:generation)
  of powerProfile:
    broker.preparePublic()
    broker.runtime.selection.clearHolds()
    for vendor in broker.runtime.selection.installed:
      broker.runtime.selection.manual[vendor]=request.profile
    broker.runtime.selection.faults=default(array[Vendor,string])
  of autoStart,bootEnable:
    broker.startTuning(request.action==bootEnable)
    return broker.status()
  of autoStop,bootDisable,reset:
    broker.stopTuning(request.action in {bootDisable,reset})
    return broker.status()
  of manual:
    broker.runtime.selection.clearHolds()
    if broker.runtime.policyRelease.len>0: fail("pending policy handback; complete Stop or Reset")
    if request.vendor==intel and not broker.claimed():
      broker.runtime.policyRelease="stop"
      broker.save()
      try:
        for vendor in broker.runtime.selection.installed: broker.restore(vendor)
        broker.policy(policyPrepareRuntime)
        broker.runtime.policyRelease=""
        broker.runtime.policyError=""
      except CatchableError as exc:
        let message=exc.msg
        broker.stopTuning(clearFaults=false)
        broker.runtime.policyError=bounded(message & "; recovery: " & broker.runtime.policyError)
        broker.save()
        return broker.status()
    broker.runtime.selection.manual[request.vendor]=request.profile
    broker.runtime.selection.faults[request.vendor]=""
    try: broker.restore(request.vendor)
    except CatchableError as exc: broker.fault(request.vendor,exc.msg)
  of profilesReset:
    broker.runtime.selection.clearHolds()
    broker.runtime.selection.manual=default(array[Vendor,Profile])
  of pause,resume:
    broker.runtime.selection.paused=request.action==pause
    if request.action==pause:
      let pending=broker.runtime.recovery
      for vendor in pending:
        try: broker.restore(vendor)
        except CatchableError as exc: broker.fault(vendor,exc.msg)
  if request.action notin {lease,powerHold}: broker.save()
  broker.reconcile()
  result=broker.status()
  if request.action in {powerProfile,powerHold} and (result["faults"].len>0 or
      broker.runtime.recovery!={}):
    fail("public profile could not be reconciled")
  if request.action==powerProfile:
    for vendor in broker.runtime.selection.installed:
      if broker.runtime.applied[vendor]!=request.profile: fail("public profile not applied")

proc release*(broker:Broker; token:var LeaseToken; reconcileNow=true) =
  let old=token
  token=LeaseToken()
  case old.kind
  of noLease: return
  of appLease: broker.runtime.selection.changeLease(old.vendor,old.profile,-1)
  of publicHold: broker.runtime.selection.changeHold(old.profile,-1,old.generation)
  if reconcileNow and not broker.runtime.stopping: broker.reconcile()

proc shutdown*(broker:Broker) =
  broker.runtime.stopping=true
  # Do not retry unknown child outcomes before the service cgroup is
  # reconciled. ExecStopPost remains the independent recovery authority.
  if broker.runtime.unknownChild: return
  for vendor in broker.runtime.selection.installed:
    try: broker.restore(vendor)
    except CatchableError as exc:
      broker.runtime.recovery.incl(vendor)
      broker.runtime.selection.faults[vendor]=bounded(exc.msg)
  broker.save()
