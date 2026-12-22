## Pure deterministic fixture; no files, services, hardware or host paths.
import std/[json,options,strutils,tables]
import selection, transaction, capability, state_store, intel_backend, nvidia_backend, nvidia_smi, system_state, policy_owner, nvidia_policy, profile_policy, broker_protocol, worker, child_runner, root_guard, sha256_identity, broker_owner, local_socket, broker_loop, client_report, client_menu, installer_policy, installer_plan

proc arbitration() =
  var state = initSelection({intel,nvidia})
  state.automatic = true
  state.changeLease(intel,Profile.high,1)
  doAssert state.desired(intel,true,balanced) == Profile.high
  doAssert state.desired(nvidia,true,silent) == silent
  doAssert state.desired(intel,true,performance) == performance
  state.manual[intel] = balanced
  doAssert state.desired(intel,true,performance) == balanced
  state.changeHold(performance,1,state.generation)
  state.changeHold(silent,1,state.generation)
  doAssert state.desired(intel,true,performance) == silent
  state.clearHolds()
  state.changeHold(silent,-1,0)
  doAssert state.desired(intel,true,performance) == balanced
  state.faults[intel] = "fault"
  doAssert state.desired(intel,true,performance) == noProfile
  state.paused = true
  doAssert state.desired(nvidia,true,performance) == noProfile
  let config = brokerConfig(parseJson("""{"schema":"native-hardware-config/1","uid":1000,"vendors":["intel"],"poll_seconds":5,"idle_ac":"high","idle_battery":"silent","role_family":"desktop","power_profiles_api":true}"""))
  doAssert config.selection.installed == {intel} and config.powerProfilesApi

proc transactions() =
  var hardware = {"a": %10, "b": %20}.toTable()
  var durable = newJNull()
  var writes = 0
  var reject = false
  var failWrite = false
  var failRestore = false
  var controls = initTable[string,Control]()
  proc makeControl(id:string):Control =
    Control(id:id,identity:"fixture-" & id,setting:id,domains: @["coupled"],
      read:proc():JsonNode = hardware[id],
      validate:proc(value:JsonNode) =
        if value.kind != JInt or value.getInt() notin 0..40:
          raise newException(TuningError,"invalid bound"),
      write:proc(value:JsonNode) =
        doAssert durable.kind == JObject and durable["entries"].len == 2
        for e in durable["entries"].items: doAssert e["pending"].getBool()
        if id == "a" and reject and value == %30:
          raise newException(UnsupportedControl,"unsupported")
        if id == "b" and failWrite and value == %25:
          raise newException(TuningError,"write failed")
        if id == "a" and failRestore and value == %10:
          raise newException(TuningError,"restore failed")
        hardware[id] = value
        inc writes)
  controls["a"] = makeControl("a")
  controls["b"] = makeControl("b")
  var engine = initEngine(controls,Journal(profile: newJNull()),
    proc(journal:JsonNode) = durable = journal,
    proc() = discard)
  var plan = initTable[string,Request]()
  plan["a"] = Request(candidates: @[%30,%28],adaptive:true)
  plan["b"] = Request(candidates: @[%25])
  reject = true
  let applied = engine.apply("high",plan)
  doAssert applied.selected["a"] == %28 and hardware["b"] == %25
  doAssert engine.health().len == 0
  doAssert loadJournal(durable).entries.len == 2 and durable["schema"].getStr()=="native-hardware-transaction/1"
  var changedControls=controls
  changedControls["a"].identity="replacement"
  var wrong=initEngine(changedControls,loadJournal(durable),
    proc(journal:JsonNode) = durable = journal,proc() = discard)
  var refused=false
  try: discard wrong.restore()
  except TuningError: refused=true
  doAssert refused and hardware["a"] == %28 and durable["entries"].len == 2
  discard engine.restore()
  doAssert hardware["a"] == %10 and hardware["b"] == %20 and durable["entries"].len == 0
  failWrite = true
  failRestore = true
  var failed = false
  try: discard engine.apply("high",plan)
  except TuningError: failed = true
  doAssert failed and durable["entries"].len == 2
  doAssert hardware["a"] == %28
  failRestore = false
  failWrite = false
  engine = initEngine(controls,loadJournal(durable),
    proc(journal:JsonNode) = durable = journal,proc() = discard)
  discard engine.restore()
  doAssert hardware["a"] == %10 and hardware["b"] == %20
  discard engine.apply("high",plan)
  hardware["b"] = %21
  let yielded = engine.restore()
  doAssert yielded.yielded.len == 2 and hardware["a"] == %28 and hardware["b"] == %21

proc exclusiveTransactions() =
  var value = %10
  var durable:JsonNode
  var locks,releases=0
  var failScalar=true
  var uncertain=false
  var controls=initTable[string,Control]()
  let scalarReader:Reader=proc():JsonNode = value
  let scalarWriter:Writer=proc(node:JsonNode) =
    if failScalar and node == %20: raise newException(TuningError,"scalar rejected")
    value=node
  let scalarValidator:Validator=proc(node:JsonNode) = discard
  let lockWriter:Writer=proc(node:JsonNode) =
    inc locks
    var armed=false
    for entry in durable["entries"].items:
      if entry["id"] == %"lock":
        armed=entry["requested"]==node and entry["pending"].getBool()
    doAssert armed
    if uncertain: raise newException(UnknownMutation,"child still running")
  let releaseWriter:Writer=proc(node:JsonNode) =
    doAssert node == %exclusiveBaseline
    inc releases
  let lockCap=Capability(setting:"GPU_LOCK_MHZ",exclusive:true,lockFrequencies: @[100'i64,200'i64])
  let permission=Limits(exclusiveClockControl:true)
  let lockValidator:Validator=proc(node:JsonNode) = lockCap.check(permission,node)
  controls["scalar"]=Control(id:"scalar",identity:"fixture-scalar",setting:"scalar",
    read:scalarReader,write:scalarWriter,validate:scalarValidator)
  controls["lock"]=Control(id:"lock",identity:"fixture-lock",setting:"GPU_LOCK_MHZ",
    releaseOnly:true,write:lockWriter,restoreValue:releaseWriter,validate:lockValidator)
  let sink:JournalSink=proc(node:JsonNode) = durable=node
  var engine=initEngine(controls,Journal(profile:newJNull()),sink,proc()=discard)
  var plan=initTable[string,Request]()
  plan["scalar"]=Request(candidates: @[%20])
  plan["lock"]=lockCap.resolve(permission,"100,200")
  var failed=false
  try: discard engine.apply("high",plan)
  except TuningError: failed=true
  doAssert failed and locks==0 and releases==0 and durable["entries"].len==0
  failScalar=false
  uncertain=true
  failed=false
  try: discard engine.apply("high",plan)
  except UnknownMutation: failed=true
  doAssert failed and locks==1 and releases==0 and durable["schema"].getStr()=="native-hardware-transaction/1"
  doAssert loadJournal(durable).entries.len==2
  uncertain=false
  engine=initEngine(controls,loadJournal(durable),sink,proc()=discard)
  discard engine.restore()
  doAssert releases==1 and value == %10 and durable["entries"].len==0
  discard engine.apply("high",plan)
  doAssert engine.health().len==0 and locks==2
  for entry in engine.journal.entries:
    if entry.id=="lock": doAssert entry.last == %unverifiedReceipt
  discard engine.restore()
  doAssert releases==2
  var denied=false
  try: discard lockCap.resolve(Limits(),"100,200")
  except TuningError: denied=true
  doAssert denied
  denied=false
  try: discard lockCap.resolve(permission,"100,150")
  except TuningError: denied=true
  doAssert denied

proc capabilities() =
  let cap=Capability(setting:"POWER_LIMIT_MW",low:some(10'i64),upper:some(40'i64),
    powerDefault:some(30'i64))
  let limits=Limits()
  doAssert cap.resolve(limits,"min").candidates == @[%10]
  var blocked=false
  try: discard cap.resolve(limits,"max")
  except TuningError: blocked=true
  doAssert blocked
  let allowed=Limits(allowPowerIncrease:true)
  doAssert cap.resolve(allowed,"supported-max").optional
  let conditionalMin=cap.resolve(limits,"supported-min")
  doAssert conditionalMin.optional and conditionalMin.adaptive
  doAssert conditionalMin.candidates == @[%10]
  # Authored optional uncore endpoints must not reject an entire profile
  # on hosts where the driver exposes no uncore controls. A mandatory
  # request must still fail closed.
  var policy:VendorPolicy
  policy.knobs[performance]["UNCORE_MIN_FREQ_KHZ"]="supported-min"
  policy.knobs[performance]["UNCORE_MAX_FREQ_KHZ"]="supported-max"
  let absent=initTable[string,Capability]()
  let governors=initTable[string,seq[string]]()
  let planned=buildPlan(intel,policy,performance,absent,governors)
  doAssert planned.plan.len==0 and planned.skipped.len==2
  var present=initTable[string,Capability]()
  present["uncore/min"]=Capability(setting:"UNCORE_MIN_FREQ_KHZ",low:some(10'i64),upper:some(40'i64))
  present["uncore/max"]=Capability(setting:"UNCORE_MAX_FREQ_KHZ",low:some(10'i64),upper:some(40'i64))
  let available=buildPlan(intel,policy,performance,present,governors)
  doAssert available.plan["uncore/min"].candidates == @[%10]
  doAssert available.plan["uncore/max"].candidates == @[%40]
  policy.knobs[performance]["UNCORE_MIN_FREQ_KHZ"]="min"
  var rejected=false
  try: discard buildPlan(intel,policy,performance,absent,governors)
  except TuningError: rejected=true
  doAssert rejected
  doAssert cap.resolve(allowed,"max").candidates == @[%40]
  var noBounds=false
  try: discard Capability(setting:"GPU_MAX_FREQ_MHZ").resolve(limits,"max")
  except UnsupportedControl: noBounds=true
  doAssert noBounds
  doAssert governorCandidates("intel_pstate",@["performance","powersave"]) == @["powersave"]
  doAssert governorCandidates("acpi-cpufreq",@["powersave","ondemand"]) == @["ondemand"]
  doAssert governorCandidates("acpi-cpufreq",@["powersave"]).len == 0
  # Explicit performance + portable EPP alternatives was rejected even when
  # the first advertised preference was exactly performance.
  var eppPlan:PlannedProfile
  eppPlan.plan["governor"]=Request(candidates: @[%"performance"])
  eppPlan.plan["epp"]=Request(candidates: @[%"performance",%"balance_power"],
    adaptive:true,optional:true)
  eppPlan.constrainActiveEpp("epp","governor",nil)
  doAssert eppPlan.plan["epp"].candidates == @[%"performance"]
  # The same restriction applies to an observed, unplanned performance
  # governor. Portable balanced preferences are explicitly skipped.
  eppPlan.plan.del("governor")
  eppPlan.plan["epp"]=Request(candidates: @[%"balance_power"],adaptive:true,optional:true)
  eppPlan.constrainActiveEpp("epp","governor",%"performance")
  doAssert not eppPlan.plan.hasKey("epp") and eppPlan.skipped.len==1
  eppPlan.plan["epp"]=Request(candidates: @[%"balance_power"])
  var conflict=false
  try: eppPlan.constrainActiveEpp("epp","governor",%"performance")
  except TuningError: conflict=true
  doAssert conflict
  # An explicit or adaptive change away from performance permits the EPP
  # change; the transaction still owns actual writes and rollback.
  eppPlan.plan["governor"]=Request(candidates: @[%"powersave"],adaptive:true,optional:true)
  eppPlan.constrainActiveEpp("epp","governor",%"performance")
  doAssert eppPlan.plan["epp"].candidates == @[%"balance_power"]
  # Governor-only requests do not validate the pre-change EPP as a target.
  eppPlan.plan.del("epp")
  eppPlan.plan["governor"]=Request(candidates: @[%"performance"])
  eppPlan.constrainActiveEpp("epp","governor",nil)
  doAssert eppPlan.plan.len==1
  var malformed=false
  try: discard strictJson("""{"version":1,"version":2}""")
  except ValueError: malformed=true
  doAssert malformed

proc brokerLifecycle() =
  var claimed=false
  var enabled=false
  var local=true
  var hardware=noProfile
  var saved:JsonNode
  let config=brokerConfig(parseJson("""{"schema":"native-hardware-config/1","uid":1000,"vendors":["intel"],"poll_seconds":5,"idle_ac":"balanced","idle_battery":"silent","role_family":"desktop","power_profiles_api":true}"""))
  let effects=Effects(
    worker:proc(vendor:Vendor; op:WorkerOp; profile:Profile):JsonNode =
      case op
      of workerReset:
        hardware=noProfile
        return %*{"restored":1}
      of workerApply:
        doAssert claimed and saved!=nil
        hardware=profile
        return %*{"profile":profileName(profile),"controls":{"fixture":1}}
      of workerHealth: return %*{"conflicts":[]}
      of workerReport: return newJObject(),
    policy:proc(op:PolicyOp):JsonNode =
      case op
      of policyPrepareRuntime: claimed=true
      of policyPrepareBoot: claimed=true;enabled=true
      of policyStop,policyDisable:
        doAssert hardware==noProfile
        claimed=false
        if op==policyDisable: enabled=false
      else: discard
      %*{"claimed":claimed,"ppd":{},"autostart_unit":{"file":(if enabled: "enabled" else: "disabled")}},
    save:proc(value:JsonNode)=saved=value,
    localSeat:proc():bool=local,
    onAc:proc():bool=true)
  let broker=initBroker(config,effects)
  broker.initialize(nil)
  broker.ready()
  var token:LeaseToken
  discard broker.process(ControlRequest(action:autoStart,confirmed:true),1000,token)
  doAssert hardware==balanced
  var leaseToken:LeaseToken
  discard broker.process(ControlRequest(action:lease,vendor:intel,profile:performance),1000,leaseToken)
  doAssert hardware==performance
  broker.release(leaseToken)
  doAssert hardware==balanced
  local=false
  broker.reconcile()
  doAssert hardware==noProfile
  discard broker.process(ControlRequest(action:autoStop),1000,token)
  doAssert not claimed and hardware==noProfile


proc installerPolicyFixture() =
  var raw="HARDWARE_TUNING_POLL_SECONDS='5'\nHARDWARE_TUNING_IDLE_AC='balanced'\nHARDWARE_TUNING_IDLE_BATTERY='silent'\nHARDWARE_TUNING_AUTOSTART_ENABLE='true'\n"
  let prefix="HARDWARE_NVIDIA_GPU_TUNING_"
  for key in ["ENABLE","ALLOW_OVERCLOCK","ALLOW_POWER_INCREASE","EXCLUSIVE_CLOCK_CONTROL"]:
    raw.add(prefix & key & "='" & (if key=="ENABLE": "true" else: "false") & "'\n")
  for profile in [performance,Profile.high,balanced,silent]:
    for setting in settingNames(nvidia):
      raw.add(prefix & ($profile).toUpperAscii() & "_" & setting & "='keep'\n")
  let env=parseEnvironment(raw)
  let policy=compileInstallPolicy(env,1000,"server",{nvidia})
  doAssert policy.autostart and policy.vendors[intel]==nil
  doAssert not brokerConfig(policy.broker).powerProfilesApi
  doAssert templateValues(policy,1000,1000)["HARDWARE_CAPABILITIES"].getStr()=="CAP_SYS_ADMIN"
  for invalid in [raw & "HARDWARE_TUNING_POLL_SECONDS='7'\n",
      raw & "HARDWARE_TUNING_UNKNOWN='true'\n",raw & "HARDWARE_TUNING_X='$(id)'\n"]:
    var rejected=false
    try: discard compileInstallPolicy(parseEnvironment(invalid),1000,"server",{nvidia})
    except TuningError: rejected=true
    doAssert rejected


proc publicationFixture() =
  let raw="{\n  \"custom/battery\": {\n    \"tooltip\": true\n  }\n}\n"
  let changed=patchBattery(raw)
  doAssert changed.startsWith("{\n  \"custom/battery\": {\n    \"tooltip\": true,")
  doAssert patchBattery(changed)==changed
  let old=changed.replace("on-click-right-release","on-click-right")
  var rejected=false
  try: discard patchBattery(old)
  except TuningError: rejected=true
  doAssert rejected
  rejected=false
  try: discard patchBattery(raw.replace("\"tooltip\": true","\"on-click-right\": \"foreign\""))
  except TuningError: rejected=true
  doAssert rejected
  rejected=false
  try: discard patchBattery("{\"custom/battery\":{\"x\":1,\"x\":2}}")
  except ValueError: rejected=true
  doAssert rejected
  let key="__INSTALLER" & "_HARDWARE_GID__"
  doAssert render("Group=" & key & "\n",%*{"HARDWARE_GID":"1000"})=="Group=1000\n"

proc nativeSchemaFixture() =
  let clean=journalJson(Journal(profile:newJNull()))
  doAssert clean["schema"].getStr()=="native-hardware-transaction/1"
  doAssert loadJournal(clean).entries.len==0
  for version in [1,2,3]:
    var rejected=false
    try: discard loadJournal(%*{"version":version,"entries":[],"profile": newJNull()})
    except TuningError: rejected=true
    doAssert rejected
  var runtime=Runtime(selection:initSelection({intel}))
  let current=runtime.savedState()
  runtime.loadRuntime(current,true)
  var previous=copy(current)
  previous.delete("schema")
  previous["version"] = %2
  var rejected=false
  try: runtime.loadRuntime(previous,true)
  except TuningError: rejected=true
  doAssert rejected
  let nodes = %*[["/dev/nvidia0",1,2,3]]
  doAssert sameNodes(nodes,nodes)
  doAssert not sameNodes(nodes,%*[["/dev/nvidia0",1,4,3]])

proc menuFixture() =
  type Call = tuple[action:Action,vendor:Vendor,profile:Profile,confirmed:bool]
  var calls:seq[Call]
  var steps:seq[tuple[status:int,value:string]]
  var saved,notified:int
  var vendors = @[%"intel",%"nvidia"]
  let effects=MenuEffects(
    choose:proc(entries:seq[string]; prompt:string):tuple[status:int,value:string] =
      doAssert steps.len>0
      let step=steps[0]
      steps.delete(0)
      if step.status==0 and step.value!="": doAssert step.value in entries
      step,
    request:proc(action:Action; vendor:Vendor; profile:Profile; confirmed:bool):JsonNode =
      calls.add((action,vendor,profile,confirmed))
      if action==Action.status:
        return %*{"vendors":vendors,"power_profiles_api":true,"policy_owner":{"claimed":false}}
      if action==Action.report: return %*{"status":{},"hardware":{}}
      %*{"faults":{},"applied":{},"automatic":false,"autostart":false},
    save:proc(value:JsonNode):tuple[jsonPath,textPath:string] =
      inc saved
      ("/fixture/report.json","/fixture/report.txt"),
    notify:proc(message:string; error:bool) = inc notified)
  proc run(values:seq[tuple[status:int,value:string]]; expected:int) =
    steps=values
    calls.setLen(0)
    saved=0
    notified=0
    doAssert runMenu(effects)==expected
    doAssert steps.len==0
    doAssert calls[0].action==Action.status
  let confirm="Confirm: start custom tuning"
  for vendor in Vendor:
    for profile in [performance,Profile.high,balanced,silent]:
      let label="Set " & profileName(profile).capitalizeAscii() & " Profile [" & ($vendor).capitalizeAscii() & "]"
      var values = @[(0,top[0]),(0,label)]
      if vendor==intel: values.add((0,confirm))
      run(values,0)
      doAssert calls.len==2 and calls[^1]==(Action.manual,vendor,profile,vendor==intel)
  for (label,action) in [(top[2],Action.autoStart),(top[3],Action.autoStop),(top[4],Action.bootEnable),
                         (top[5],Action.bootDisable),(top[6],Action.reset)]:
    var values = @[(0,label)]
    if action==Action.autoStart: values.add((0,confirm))
    if action==Action.bootEnable: values.add((0,"Confirm: enable custom tuning at boot"))
    run(values,0)
    doAssert calls.len==2 and calls[^1].action==action
    doAssert calls[^1].confirmed==(action in {Action.autoStart,Action.bootEnable})
  run(@[(0,top[2]),(0,"Cancel - leave power policy unchanged"),(0,"Back")],0)
  for call in calls: doAssert call.action==Action.status
  run(@[(0,top[0]),(3,"")],3)
  doAssert calls.len==1
  run(@[(0,top[0]),(0,"Reset Profiles [All]")],0)
  doAssert calls[^1].action==Action.profilesReset and not calls[^1].confirmed
  run(@[(0,top[1])],0)
  doAssert calls.len==2 and calls[^1].action==Action.report and saved==1
  run(@[(0,top[7])],0)
  doAssert calls.len==1 and notified==1
  run(@[(0,"Back")],0)
  doAssert calls.len==1
  vendors = @[%"nvidia"]
  run(@[(0,top[2])],0)
  doAssert calls.len==2 and not calls[^1].confirmed
  for status in [1,2,3,125,143]:
    doAssert pickerReply(@["Allowed"],status,"Allowed\n") == (if status==1: (0,"") else: (status,""))
  doAssert pickerReply(@["Allowed"],0,"Allowed\n") == (0,"Allowed")
  doAssert pickerReply(@["Allowed"],0,"Allowed; id\n") == (2,"")
  doAssert pickerReply(@["Allowed"],0,"Allowed\nAllowed\n") == (2,"")

when isMainModule:
  menuFixture()
  nativeSchemaFixture()
  publicationFixture()
  installerPolicyFixture()
  brokerLifecycle()
  doAssert nowMillis()>=0
  doAssert renderReport(parseJson("""{"status":{},"hardware":{"intel":{"error":"unavailable"}}}""")).contains("Inventory failed: unavailable")
  capabilities()
  doAssert sha256Hex("abc")=="ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  doAssert runChild(@["relative"],@["LANG=C"],10).outcome==childNotStarted
  doAssert workerAction("health")==checkHealth
  var badAction=false
  try: discard workerAction("exec")
  except TuningError: badAction=true
  doAssert badAction
  let leaseRequest=parseRequest("{\"action\":\"lease\",\"vendor\":\"intel\",\"profile\":\"high\"}\n",{intel})
  doAssert leaseRequest.action==lease and leaseRequest.vendor==intel
  leaseRequest.authorize(1000,1000,{intel},false,false,false)
  var denied=false
  try: leaseRequest.authorize(0,1000,{intel},true,false,false)
  except TuningError: denied=true
  doAssert denied
  var runtime=Runtime(selection:initSelection({intel,nvidia}))
  runtime.selection.manual[intel]=Profile.high
  runtime.selection.automatic=true
  let stored=runtime.savedState()
  runtime.loadRuntime(stored,false)
  doAssert runtime.selection.manual[intel]==noProfile and runtime.selection.automatic
  let nodeA=parseJson("""[["/dev/nvidia0",1,2,195]]""")
  let nodeB=parseJson("""[["/dev/nvidia0",2,3,195]]""")
  doAssert not sameNodes(nodeA,nodeB)
  doAssert not sameNodes(nodeA,parseJson("""[["/dev/nvidia0",2,3,196]]"""))
  doAssert not sameNodes(nodeA,parseJson("""[["/dev/nvidia0",1,2,195],["/dev/nvidia0",1,2,195]]"""))
  doAssert unitPath(unitName(ppd)) == "/org/freedesktop/systemd1/unit/power_2dprofiles_2ddaemon_2eservice"
  doAssert unitPath(unitName(autostart)).endsWith("hardware_2dtuning_2dautostart_2eservice")
  var invalidUnit=false
  try: discard unitPath("untrusted.service")
  except TuningError: invalidUnit=true
  doAssert invalidUnit
  doAssert parseClockTable("100, 400\n200,300\n200,300\n200,500\n") == @[%"200,500",%"200,300",%"100,400"]
  doAssert parseSinglePair(" 200, 300\n") == %"200,300"
  var invalidClock=false
  try: discard parseSinglePair("100,200\n100,300\n")
  except TuningError: invalidClock=true
  doAssert invalidClock
  doAssert validUuid("GPU-12345678-abcd")
  doAssert not validUuid("MIG-12345678-abcd")
  doAssert not validUuid("GPU-../../bad")
  doAssert numbered("policy12","policy")
  doAssert not numbered("policy12-connector","policy")
  doAssert not numbered("policy","policy")
  arbitration()
  transactions()
  exclusiveTransactions()
