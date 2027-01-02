## Native dynamically bound NVML backend. The caller must own the NVIDIA
## transaction lock and supply a policy-receipt/device verification callback.
## No arbitrary library path, X11, Coolbits, raw registers or shell commands.
import std/[algorithm,dynlib,json,options,sets,strutils,tables]
import capability, transaction, nvidia_smi

type
  NvmlUnavailable = object of UnsupportedControl
  Handle = pointer
  NvmlObj* = object
    library:LibHandle
    ready:bool
    verifyPolicy:OwnershipCheck
  Nvml* = ref NvmlObj
  NvidiaInventory* = object
    api*:Nvml
    controls*:Inventory
    capabilities*:Table[string,Capability]
    limitations*:seq[string]
    telemetry*:JsonNode
    temperature*:JsonNode
  Device = object
    handle:Handle
    uuid:string
  InitFn = proc():cint {.cdecl, raises: [].}
  CountFn = proc(value:ptr cuint):cint {.cdecl.}
  HandleFn = proc(index:cuint; value:ptr Handle):cint {.cdecl.}
  TextFn = proc(handle:Handle; value:cstring; size:cuint):cint {.cdecl.}
  ScalarFn = proc(handle:Handle; value:ptr cuint):cint {.cdecl.}
  SignedFn = proc(handle:Handle; value:ptr cint):cint {.cdecl.}
  DomainFn = proc(handle:Handle; domain:cuint; value:ptr cuint):cint {.cdecl.}
  BoundsFn = proc(handle:Handle; low,upper:ptr cuint):cint {.cdecl.}
  SignedBoundsFn = proc(handle:Handle; low,upper:ptr cint):cint {.cdecl.}
  SetFn = proc(handle:Handle; value:cuint):cint {.cdecl.}
  SetSignedFn = proc(handle:Handle; value:cint):cint {.cdecl.}
  SetPairFn = proc(handle:Handle; a,b:cuint):cint {.cdecl.}
  ResetFn = proc(handle:Handle):cint {.cdecl.}
  ClockListFn = proc(handle:Handle; count:ptr cuint; values:ptr cuint):cint {.cdecl.}
  GraphicsListFn = proc(handle:Handle; memory:cuint; count:ptr cuint; values:ptr cuint):cint {.cdecl.}
  ThresholdFn = proc(handle:Handle; threshold:cuint; value:ptr cint):cint {.cdecl.}
  Offset = object
    version,kind,pstate:cuint
    current,minimum,maximum:cint
  OffsetFn = proc(handle:Handle; value:ptr Offset):cint {.cdecl.}

proc fail(message:string) {.noreturn.} = raise newException(TuningError,message)
proc unsupported(message:string) {.noreturn.} = raise newException(UnsupportedControl,message)

proc checked(status:cint; name:string; rejectedPair=false) =
  if status==0: return
  if status==3:
    raise newException(NvmlUnavailable,name & ": NVML operation unsupported")
  if status==2 and rejectedPair:
    unsupported(name & ": NVML rejected advertised capability")
  fail(name & ": NVML failure " & $status)

proc `=copy`*(dest: var NvmlObj; src: NvmlObj)
  {.error: "NVML sessions are non-copyable".}
proc `=destroy`*(api: NvmlObj) {.raises: [].} =
  if api.library != nil:
    if api.ready:
      let fn = symAddr(api.library, "nvmlShutdown")
      if fn != nil:
        discard cast[InitFn](fn)()
    unloadLib(api.library)
  `=destroy`((unsafeAddr api.verifyPolicy)[])

proc has(api:Nvml; name:string):bool =
  api.library!=nil and symAddr(api.library,name.cstring)!=nil

proc symbol[T](api:Nvml; name:string):T =
  if api.library==nil: fail("NVML session is closed")
  let address=symAddr(api.library,name.cstring)
  if address==nil: raise newException(NvmlUnavailable,"NVML symbol unavailable: " & name)
  cast[T](address)

proc close*(api:Nvml) =
  if api==nil or api.library==nil: return
  defer:
    unloadLib(api.library)
    api.library=nil
  if api.ready:
    api.ready=false
    checked(symbol[InitFn](api,"nvmlShutdown")(),"nvmlShutdown")

proc openNvml(verify:OwnershipCheck):Nvml =
  if verify==nil: fail("missing NVIDIA device-policy verification")
  verify() # Before dlopen and nvmlInit: NVML can touch dynamic device aliases.
  result=Nvml(verifyPolicy:verify,library:loadLib("libnvidia-ml.so.1"))
  if result.library==nil: fail("NVML shared library unavailable")
  try:
    # Resolve shutdown before accepting any initialized session.
    discard symbol[InitFn](result,"nvmlShutdown")
    checked(symbol[InitFn](result,"nvmlInit_v2")(),"nvmlInit_v2")
    result.ready=true
  except CatchableError:
    result.close()
    raise

proc validUuid*(uuid:string):bool = validPhysicalUuid(uuid)

proc text(api:Nvml; handle:Handle; name:string):string =
  var value:array[256,char]
  checked(symbol[TextFn](api,name)(handle,cast[cstring](addr value[0]),cuint(value.len)),name)
  var count=0
  while count<value.len and value[count]!='\0':
    inc count
  if count==value.len: fail("unterminated NVML text")
  result=newString(count)
  if count>0: copyMem(addr result[0],addr value[0],count)

proc verifyDevice(api:Nvml; device:Device; writing=false) =
  if not api.ready: fail("NVML session is not ready")
  if writing: api.verifyPolicy()
  if api.text(device.handle,"nvmlDeviceGetUUID")!=device.uuid:
    fail("NVIDIA device identity changed")

proc scalar(api:Nvml; device:Device; name:string):int64 =
  api.verifyDevice(device)
  var value:cuint
  checked(symbol[ScalarFn](api,name)(device.handle,addr value),name)
  int64(value)

proc domainValue(api:Nvml; device:Device; name:string; domain:cuint):int64 =
  api.verifyDevice(device)
  var value:cuint
  checked(symbol[DomainFn](api,name)(device.handle,domain,addr value),name)
  int64(value)

proc bounds(api:Nvml; device:Device; name:string):tuple[low,upper:int64] =
  api.verifyDevice(device)
  var a,b:cuint
  checked(symbol[BoundsFn](api,name)(device.handle,addr a,addr b),name)
  (int64(a),int64(b))

proc unsignedValue(value:JsonNode):cuint =
  if value==nil or value.kind!=JInt or value.getBiggestInt() notin 0'i64..int64(high(cuint)):
    fail("invalid NVML unsigned scalar")
  cuint(value.getBiggestInt())

proc signedValue(value:JsonNode):cint =
  if value==nil or value.kind!=JInt or value.getBiggestInt() notin int64(low(cint))..int64(high(cint)):
    fail("invalid NVML signed scalar")
  cint(value.getBiggestInt())

proc controlDomain(setting:string):string =
  case setting
  of "POWER_LIMIT_MW": "power"
  of "TARGET_TEMPERATURE_C": "acoustic"
  of "GPU_LOCK_MHZ","MEMORY_LOCK_MHZ": setting
  else: "clocks" # persistence, Auto Boost, offsets, application clocks

proc add(inv:var NvidiaInventory; device:Device; cap:Capability; limits:Limits;
         reader:Reader; writer:Writer; suffix=""; priority=3; restorer:Writer=nil) =
  let id=device.uuid & "/" & cap.setting & suffix
  if inv.controls.hasKey(id): fail("duplicate NVIDIA control")
  discard reader() # never advertise a non-queryable baseline
  let validate:Validator = proc(value:JsonNode) = cap.check(limits,value)
  inv.controls[id]=Control(id:id,identity:device.uuid,setting:cap.setting,priority:priority,
    domains: @[device.uuid & "/" & controlDomain(cap.setting)],read:reader,write:writer,restoreValue:restorer,validate:validate)
  inv.capabilities[id]=cap

proc addScalar(inv:var NvidiaInventory; device:Device; cap:Capability; limits:Limits;
               getter,setter:string; priority=3) =
  let api=inv.api
  discard symbol[SetFn](api,setter)
  let reader:Reader=proc():JsonNode = %api.scalar(device,getter)
  let writer:Writer=proc(value:JsonNode) =
    api.verifyDevice(device,true)
    checked(symbol[SetFn](api,setter)(device.handle,unsignedValue(value)),setter)
  inv.add(device,cap,limits,reader,writer,priority=priority)

proc power(inv:var NvidiaInventory; device:Device; limits:Limits) =
  let bounds=inv.api.bounds(device,"nvmlDeviceGetPowerManagementLimitConstraints")
  let baseline=inv.api.scalar(device,"nvmlDeviceGetPowerManagementDefaultLimit")
  if bounds.low<=0 or bounds.low>bounds.upper or baseline notin bounds.low..bounds.upper:
    fail("invalid NVIDIA power limit metadata")
  var symbols=initTable[string,JsonNode]()
  symbols["default"]= %baseline
  inv.addScalar(device,Capability(setting:"POWER_LIMIT_MW",low:some(bounds.low),
    upper:some(bounds.upper),powerDefault:some(baseline),symbols:symbols),limits,
    "nvmlDeviceGetPowerManagementLimit","nvmlDeviceSetPowerManagementLimit")

proc offsetInfo(api:Nvml; device:Device; domain,pstate:cuint):Offset =
  api.verifyDevice(device)
  result=Offset(version:cuint(sizeof(Offset)) or (1.cuint shl 24),kind:domain,pstate:pstate)
  checked(symbol[OffsetFn](api,"nvmlDeviceGetClockOffsets")(device.handle,addr result),
    "nvmlDeviceGetClockOffsets")
  if result.minimum>result.maximum or result.current notin result.minimum..result.maximum:
    fail("invalid NVIDIA offset bounds")

proc modernOffset(inv:var NvidiaInventory; device:Device; limits:Limits;
                  domain,pstate:cuint; setting:string) =
  let api=inv.api
  let info=api.offsetInfo(device,domain,pstate)
  let reader:Reader=proc():JsonNode = %api.offsetInfo(device,domain,pstate).current
  let writer:Writer=proc(value:JsonNode) =
    api.verifyDevice(device,true)
    var request=Offset(version:cuint(sizeof(Offset)) or (1.cuint shl 24),
      kind:domain,pstate:pstate,current:signedValue(value))
    checked(symbol[OffsetFn](api,"nvmlDeviceSetClockOffsets")(device.handle,addr request),
      "nvmlDeviceSetClockOffsets")
  inv.add(device,Capability(setting:setting,low:some(int64(info.minimum)),
    upper:some(int64(info.maximum)),overclock:true),limits,reader,writer,"/P" & $pstate)

proc legacyOffset(inv:var NvidiaInventory; device:Device; limits:Limits; prefix,setting:string) =
  let api=inv.api
  let getter="nvmlDeviceGet" & prefix & "ClkVfOffset"
  let setter="nvmlDeviceSet" & prefix & "ClkVfOffset"
  let rangeFn="nvmlDeviceGet" & prefix & "ClkMinMaxVfOffset"
  discard symbol[SetSignedFn](api,setter)
  api.verifyDevice(device)
  var a,b:cint
  checked(symbol[SignedBoundsFn](api,rangeFn)(device.handle,addr a,addr b),rangeFn)
  if a>b: fail("inverted legacy NVIDIA offset bounds")
  let reader:Reader=proc():JsonNode =
    api.verifyDevice(device)
    var value:cint
    checked(symbol[SignedFn](api,getter)(device.handle,addr value),getter)
    %value
  let writer:Writer=proc(value:JsonNode) =
    api.verifyDevice(device,true)
    checked(symbol[SetSignedFn](api,setter)(device.handle,signedValue(value)),setter)
  inv.add(device,Capability(setting:setting,low:some(int64(a)),upper:some(int64(b)),
    overclock:true),limits,reader,writer,"/global")

proc clocks(api:Nvml; device:Device; memory=0'u32; graphics=false):seq[cuint] =
  api.verifyDevice(device)
  var values:array[4096,cuint]
  var count=cuint(values.len)
  if graphics:
    let name="nvmlDeviceGetSupportedGraphicsClocks"
    checked(symbol[GraphicsListFn](api,name)(device.handle,memory,addr count,addr values[0]),name)
  else:
    let name="nvmlDeviceGetSupportedMemoryClocks"
    checked(symbol[ClockListFn](api,name)(device.handle,addr count,addr values[0]),name)
  if count==0 or count>cuint(values.len): fail("invalid NVML clock table")
  var seen=initHashSet[cuint]()
  for i in 0..<int(count):
    if values[i]==0: fail("invalid advertised clock")
    if values[i] notin seen:
      seen.incl(values[i])
      result.add(values[i])
  result.sort(SortOrder.Descending)

proc nvmlClockPairs(api:Nvml; device:Device):seq[JsonNode] =
  let memories=api.clocks(device)
  if memories.len>256: fail("NVML memory-clock table exceeds limit")
  for memory in memories:
    try:
      for graphics in api.clocks(device,memory,true):
        result.add(%($memory & "," & $graphics))
        if result.len>maxAlternatives: fail("NVML application-clock table exceeds limit")
    except NvmlUnavailable: discard
  if result.len==0: unsupported("no advertised NVIDIA application clocks")

proc applicationClocks(inv:var NvidiaInventory; device:Device; limits:Limits) =
  let api=inv.api
  let getter="nvmlDeviceGetApplicationsClock"
  let defaultGetter="nvmlDeviceGetDefaultApplicationsClock"
  let setter="nvmlDeviceSetApplicationsClocks"
  let resetter="nvmlDeviceResetApplicationsClocks"
  let verify:OwnershipCheck=proc() = api.verifyDevice(device,true)
  proc getPair(name:string):JsonNode =
    %($api.domainValue(device,name,2) & "," & $api.domainValue(device,name,0))
  var useSmi=false
  var pairs:seq[JsonNode]
  var baseline,current:JsonNode
  try:
    discard symbol[SetPairFn](api,setter)
    discard symbol[ResetFn](api,resetter)
    pairs=api.nvmlClockPairs(device)
    baseline=getPair(defaultGetter)
    current=getPair(getter)
  except UnsupportedControl:
    useSmi=true
    pairs=smiSupported(device.uuid,verify)
    baseline=smiApplication(device.uuid,verify,true)
    current=smiApplication(device.uuid,verify)
  if baseline notin pairs or current notin pairs:
    fail("NVIDIA application-clock baseline not in advertised table")
  let reader:Reader=proc():JsonNode =
    if useSmi: smiApplication(device.uuid,verify)
    else: getPair(getter)
  proc switchToSmi(expected,value:JsonNode) =
    # Only explicit NVML unavailability allows switching transports. Verify
    # the rejected operation did not change observable state, and require
    # both implementations to agree before a compatibility mutation.
    if getPair(getter)!=expected: fail("NVML rejection changed clock state")
    let table=smiSupported(device.uuid,verify)
    if expected notin table or baseline notin table or value notin table or
        smiApplication(device.uuid,verify)!=expected or
        smiApplication(device.uuid,verify,true)!=baseline:
      fail("NVIDIA compatibility clock metadata disagrees")
    useSmi=true
  let writer:Writer=proc(value:JsonNode) =
    if value.kind!=JString or value notin pairs: fail("unadvertised NVIDIA clock pair")
    let before=reader()
    if not useSmi:
      let parts=parsePair(value.getStr())
      verify()
      try:
        checked(symbol[SetPairFn](api,setter)(device.handle,cuint(parts.memory),
          cuint(parts.graphics)),setter,true)
        return
      except NvmlUnavailable:
        switchToSmi(before,value)
    smiSetApplication(device.uuid,verify,value.getStr())
  let restorer:Writer=proc(value:JsonNode) =
    if value!=baseline:
      writer(value)
      return
    let before=reader()
    if not useSmi:
      verify()
      try:
        checked(symbol[ResetFn](api,resetter)(device.handle),resetter)
        return
      except NvmlUnavailable:
        switchToSmi(before,value)
    smiResetApplication(device.uuid,verify)
  var symbols=initTable[string,JsonNode]()
  symbols["default"]=baseline
  inv.add(device,Capability(setting:"APPLICATION_CLOCKS_MHZ",clockPairs:pairs,symbols:symbols),
    limits,reader,writer,restorer=restorer)
  if useSmi: inv.limitations.add(device.uuid & ": application clocks use fixed nvidia-smi compatibility")

proc clockLock(inv:var NvidiaInventory; device:Device; limits:Limits; memory,recovery:bool;
               pairs:seq[JsonNode]) =
  let api=inv.api
  let prefix=if memory: "Memory" else: "Gpu"
  let setting=if memory: "MEMORY_LOCK_MHZ" else: "GPU_LOCK_MHZ"
  let setter="nvmlDeviceSet" & prefix & "LockedClocks"
  let resetter="nvmlDeviceReset" & prefix & "LockedClocks"
  let verify:OwnershipCheck=proc() = api.verifyDevice(device,true)
  let native=api.has(setter) and api.has(resetter)
  var frequencies=initHashSet[int64]()
  if not recovery:
    for row in pairs:
      let pair=parsePair(row.getStr())
      frequencies.incl(int64(if memory: pair.memory else: pair.graphics))
    if frequencies.len==0: unsupported("no advertised exclusive lock endpoints")
  var ordered:seq[int64]
  for value in frequencies: ordered.add(value)
  ordered.sort()
  var cap=Capability(setting:setting,exclusive:true,lockFrequencies:ordered)
  if ordered.len>0:
    cap.low=some(ordered[0])
    cap.upper=some(ordered[^1])
  let id=device.uuid & "/" & setting
  let validator:Validator=proc(value:JsonNode) =
    if recovery: fail("recovery-only clock lock cannot be applied")
    cap.check(limits,value)
  let writer:Writer=proc(value:JsonNode) =
    validator(value)
    verify()
    if native:
      # No portable getter: never retry a dispatched setter through another
      # backend, even if the driver returned NOT_SUPPORTED.
      checked(symbol[SetPairFn](api,setter)(device.handle,
        unsignedValue(value[0]),unsignedValue(value[1])),setter)
    else:
      smiSetLock(device.uuid,verify,memory,$value[0].getBiggestInt() & "," & $value[1].getBiggestInt())
  let release:Writer=proc(value:JsonNode) =
    if value != %exclusiveBaseline: fail("invalid exclusive release intent")
    verify()
    if api.has(resetter):
      try:
        checked(symbol[ResetFn](api,resetter)(device.handle),resetter)
        return
      except NvmlUnavailable: discard # repeatable release, not a new lock
    smiResetLock(device.uuid,verify,memory)
  if inv.controls.hasKey(id): fail("duplicate exclusive lock")
  inv.controls[id]=Control(id:id,identity:device.uuid,setting:setting,
    domains: @[device.uuid & "/" & setting],releaseOnly:true,
    write:writer,restoreValue:release,validate:validator)
  inv.capabilities[id]=cap

proc autoBoost(inv:var NvidiaInventory; device:Device; limits:Limits) =
  let api=inv.api
  let getter="nvmlDeviceGetAutoBoostedClocksEnabled"
  let setter="nvmlDeviceSetAutoBoostedClocksEnabled"
  discard symbol[SetFn](api,setter)
  let values=api.bounds(device,getter)
  if values.low notin 0..1 or values.upper notin 0..1: fail("invalid Auto Boost state")
  var symbols=initTable[string,JsonNode]()
  symbols["default"]= %values.upper
  let reader:Reader=proc():JsonNode = %api.bounds(device,getter).low
  let writer:Writer=proc(value:JsonNode) =
    api.verifyDevice(device,true)
    checked(symbol[SetFn](api,setter)(device.handle,unsignedValue(value)),setter)
  inv.add(device,Capability(setting:"AUTO_BOOST",low:some(0'i64),upper:some(1'i64),
    symbols:symbols),limits,reader,writer,priority=7)

proc targetTemperature(inv:var NvidiaInventory; device:Device; limits:Limits) =
  let api=inv.api
  let getter="nvmlDeviceGetTemperatureThreshold"
  let setter="nvmlDeviceSetTemperatureThreshold"
  discard symbol[ThresholdFn](api,setter)
  let a=api.domainValue(device,getter,4)
  let b=api.domainValue(device,getter,6)
  if a<=0 or a>b or b>=150: fail("invalid NVIDIA acoustic temperature bounds")
  let reader:Reader=proc():JsonNode = %api.domainValue(device,getter,5)
  let writer:Writer=proc(value:JsonNode) =
    api.verifyDevice(device,true)
    var temp=signedValue(value)
    checked(symbol[ThresholdFn](api,setter)(device.handle,5,addr temp),setter)
  inv.add(device,Capability(setting:"TARGET_TEMPERATURE_C",low:some(a),upper:some(b)),
    limits,reader,writer)

proc discoverNvidia*(verifyPolicy:OwnershipCheck; limits:Limits; wanted:HashSet[string]=initHashSet[string](); report=false):NvidiaInventory =
  result.telemetry=newJObject()
  result.temperature=newJNull()
  var temperatures=0
  var hottest=0'i64
  var domains=initHashSet[string]()
  for id in wanted:
    let parts=id.split('/')
    if parts.len<2 or not validUuid(parts[0]): fail("invalid NVIDIA recovery identifier")
    domains.incl(parts[0] & "/" & controlDomain(parts[1]))
  result.api=openNvml(verifyPolicy)
  let api=result.api
  try:
    var count:cuint
    checked(symbol[CountFn](api,"nvmlDeviceGetCount_v2")(addr count),"nvmlDeviceGetCount_v2")
    if count notin 1'u32..64'u32: fail("invalid NVIDIA physical device count")
    var devices=initHashSet[string]()
    for index in 0'u32..<count:
      var handle:Handle
      checked(symbol[HandleFn](api,"nvmlDeviceGetHandleByIndex_v2")(index,addr handle),
        "nvmlDeviceGetHandleByIndex_v2")
      if handle==nil: fail("invalid NVIDIA handle")
      let uuid=api.text(handle,"nvmlDeviceGetUUID")
      if not validUuid(uuid) or uuid in devices: fail("invalid NVIDIA UUID")
      devices.incl(uuid)
      let device=Device(handle:handle,uuid:uuid)
      template probe(label:string; body:untyped) =
        try: body
        except UnsupportedControl as exc:
          result.limitations.add(uuid & "/" & label & ": " & exc.msg)
      proc selected(setting:string):bool =
        wanted.len==0 or uuid & "/" & controlDomain(setting) in domains
      try:
        let t=api.domainValue(device,"nvmlDeviceGetTemperature",0)
        if t in 1'i64..149'i64:
          inc temperatures
          hottest=max(hottest,t)
      except TuningError: discard # telemetry is not a second thermal authority
      if report:
        var info=newJObject()
        try: info["name"]= %api.text(handle,"nvmlDeviceGetName")
        except TuningError: discard
        for (key,fn,domain) in [("graphics_clock_mhz","nvmlDeviceGetClockInfo",0'u32),
            ("memory_clock_mhz","nvmlDeviceGetClockInfo",2'u32),
            ("temperature_c","nvmlDeviceGetTemperature",0'u32)]:
          try: info[key]= %api.domainValue(device,fn,domain)
          except TuningError: info[key]=newJNull()
        for (key,fn) in [("power_usage_mw","nvmlDeviceGetPowerUsage"),
            ("performance_state","nvmlDeviceGetPerformanceState"),
            ("fan_percent","nvmlDeviceGetFanSpeed"),
            ("pcie_generation_current","nvmlDeviceGetCurrPcieLinkGeneration"),
            ("pcie_width_current","nvmlDeviceGetCurrPcieLinkWidth"),
            ("pcie_generation_max","nvmlDeviceGetMaxPcieLinkGeneration"),
            ("pcie_width_max","nvmlDeviceGetMaxPcieLinkWidth")]:
          try: info[key]= %api.scalar(device,fn)
          except TuningError: info[key]=newJNull()
        result.telemetry[uuid]=info
      if selected("POWER_LIMIT_MW"):
        probe("power"): result.power(device,limits)
      if selected("PERSISTENCE_MODE"):
        probe("persistence"):
          result.addScalar(device,Capability(setting:"PERSISTENCE_MODE",low:some(0'i64),upper:some(1'i64)),
            limits,"nvmlDeviceGetPersistenceMode","nvmlDeviceSetPersistenceMode",priority= -1)
        probe("auto-boost"): result.autoBoost(device,limits)
        for (domain,prefix,setting) in [(0'u32,"Gpc","GPU_OFFSET_MHZ"),(2'u32,"Mem","MEMORY_OFFSET_MHZ")]:
          var found=false
          if api.has("nvmlDeviceGetClockOffsets") and api.has("nvmlDeviceSetClockOffsets"):
            for pstate in 0'u32..15'u32:
              try:
                result.modernOffset(device,limits,domain,pstate,setting)
                found=true
              except UnsupportedControl: discard
          if not found:
            probe(setting): result.legacyOffset(device,limits,prefix,setting)
        probe("application-clocks"): result.applicationClocks(device,limits)
      let recoveryGpu=uuid & "/GPU_LOCK_MHZ" in wanted
      let recoveryMemory=uuid & "/MEMORY_LOCK_MHZ" in wanted
      if recoveryGpu: result.clockLock(device,limits,false,true,@[])
      if recoveryMemory: result.clockLock(device,limits,true,true,@[])
      if wanted.len==0 and (limits.exclusiveClockControl or report):
        probe("exclusive clock endpoints"):
          let verify:OwnershipCheck=proc() = api.verifyDevice(device,true)
          var pairs:seq[JsonNode]
          try: pairs=api.nvmlClockPairs(device)
          except UnsupportedControl: pairs=smiSupported(uuid,verify)
          result.clockLock(device,limits,false,false,pairs)
          result.clockLock(device,limits,true,false,pairs)
      if wanted.len==0:
        result.limitations.add(uuid & ": exclusive clock ranges are not queryable; successful lock commands are unverified receipts, reset releases manager-owned locks")
      if selected("TARGET_TEMPERATURE_C"):
        probe("target-temperature"): result.targetTemperature(device,limits)
    if temperatures==int(count): result.temperature= %hottest
  except CatchableError:
    try: api.close()
    except CatchableError: discard
    raise
