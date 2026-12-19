## Intel CPU/GPU capability inventory. Paths originate solely from bounded
## kernel enumeration. Each callback reopens the canonical attribute and
## verifies its original device/inode identity before reading or writing.
## Policy ownership is supplied independently by the transaction owner.
import std/[algorithm,json,options,os,posix,sets,strutils,tables]
import capability, transaction

type
  AttributeNoData = object of TuningError
  Identity = object
    device,inode:uint64
  Attribute = object
    path,id:string
    identity:Identity
    writable:bool
  EppGovernor* = object
    id*:string
    read*:Reader
  IntelInventory* = object
    controls*:Inventory
    capabilities*:Table[string,Capability]
    governors*:Table[string,seq[string]]
    activeEppGovernors*:Table[string,EppGovernor]
    telemetry*:JsonNode
    packageCount*:int
    limitations*:seq[string]

{.emit: """
#include <errno.h>
#include <fcntl.h>
#include <stdint.h>
#include <sys/stat.h>
#include <unistd.h>
static int intel_attribute_identity(const char *path,uint64_t *dev,uint64_t *ino) {
    struct stat st;
    if (lstat(path,&st)) return errno==ENOENT || errno==ENOTDIR ? -2 : -1;
    if (!S_ISREG(st.st_mode) || st.st_uid!=0) return -1;
    *dev=st.st_dev; *ino=st.st_ino;
    return (st.st_mode&S_IWUSR)!=0;
}
static int intel_attribute_open(const char *path,uint64_t dev,uint64_t ino,int writing) {
    int fd=open(path,(writing?O_WRONLY:O_RDONLY)|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd<0) return -1;
    struct stat st;
    if (fstat(fd,&st) || !S_ISREG(st.st_mode) || st.st_uid!=0 ||
        (uint64_t)st.st_dev!=dev || (uint64_t)st.st_ino!=ino ||
        (writing && !(st.st_mode&S_IWUSR))) {
        close(fd); errno=EPERM; return -1;
    }
    return fd;
}
""".}
proc identity(path:cstring; device,inode:ptr uint64):cint {.importc:"intel_attribute_identity",nodecl.}
proc openAttribute(path:cstring; device,inode:uint64; writing:cint):cint {.importc:"intel_attribute_open",nodecl.}

const maxEntries = 8192
proc fail(message:string) {.noreturn.} = raise newException(TuningError,message)

proc numbered*(name,prefix:string):bool =
  if not name.startsWith(prefix) or name.len<=prefix.len or name.len-prefix.len>8: return false
  for i in prefix.len..<name.len:
    if name[i] notin {'0'..'9'}: return false
  true

proc children(directory,prefix:string):seq[string] =
  if not dirExists(directory): return
  var count=0
  for kind,path in walkDir(directory):
    inc count
    if count>maxEntries: fail("kernel inventory directory exceeds limit")
    if kind in {pcDir,pcLinkToDir} and numbered(extractFilename(path),prefix):
      result.add(path)
  result.sort()

proc attribute(root,path:string):Option[Attribute] =
  if not fileExists(path) and not symlinkExists(path): return none(Attribute)
  let canonical=expandFilename(path)
  if not canonical.startsWith(root & "/"):
    fail("kernel attribute escaped the trusted tree")
  var value=Attribute(path:canonical,id:"sys/" & relativePath(canonical,root))
  let status=identity(canonical.cstring,addr value.identity.device,addr value.identity.inode)
  if status == -2: return none(Attribute)
  if status<0: fail("untrusted kernel attribute: " & value.id)
  value.writable=status==1
  some(value)

proc optionalReadUnavailable*(code:cint):bool =
  # These are explicit driver capability responses, not permission,
  # malformed data, device replacement or generic I/O failures.
  code in [ENODATA,EOPNOTSUPP,ENOSYS]

proc read(attr:Attribute; maximum=16384):string =
  let fd=openAttribute(attr.path.cstring,attr.identity.device,attr.identity.inode,0)
  if fd<0: fail("kernel attribute unavailable or replaced: " & attr.id)
  defer: discard posix.close(fd)
  var buffer:array[4096,char]
  while true:
    let n=posix.read(fd,addr buffer[0],min(buffer.len,maximum+1-result.len))
    if n<0:
      let error=errno
      if error==EINTR: continue
      # Optional discovery may recognize explicit unsupported-operation
      # responses. Required reads and transaction readback still fail closed.
      if result.len==0 and optionalReadUnavailable(error):
        raise newException(AttributeNoData,"kernel attribute unavailable: " & attr.id & " (errno " & $error & ")")
      fail("kernel attribute read failed: " & attr.id)
    if n==0: break
    let previous=result.len
    result.setLen(previous+n)
    copyMem(addr result[previous],addr buffer[0],n)
    if result.len>maximum: fail("kernel attribute size limit")
  for ch in result:
    if ord(ch)>127 or ch=='\0': fail("non-ASCII kernel attribute")
  result=result.strip()

proc stringReader(attr:Attribute):Reader =
  # Capture the verified inode even when the governor is read-only.
  result=proc():JsonNode = %attr.read()

proc required(root,path:string):string =
  let a=attribute(root,path)
  if a.isNone: fail("missing kernel attribute: " & path)
  a.get().read()

proc optionalNumber(root,path:string; allowNoData=false):Option[int64] =
  let a=attribute(root,path)
  if a.isNone: return none(int64)
  try:
    let number=parseBiggestInt(a.get().read())
    return some(number)
  except AttributeNoData:
    if allowNoData: return none(int64)
    raise
  except ValueError: fail("invalid numeric kernel attribute: " & path)

proc positive(value:Option[int64]):Option[int64] =
  if value.isSome and value.get()>0: value else: none(int64)

proc write(attr:Attribute; value:JsonNode) =
  if not attr.writable or value==nil: fail("unwritable kernel attribute")
  var data:string
  case value.kind
  of JInt: data = $value.getBiggestInt()
  of JString: data=value.getStr()
  else: fail("invalid kernel attribute type")
  if data.len notin 1..100: fail("invalid kernel attribute length")
  for ch in data:
    if ch notin {'A'..'Z','a'..'z','0'..'9','_','-','.'}: fail("invalid kernel attribute value")
  data.add('\n')
  let fd=openAttribute(attr.path.cstring,attr.identity.device,attr.identity.inode,1)
  if fd<0: fail("kernel control unavailable or replaced: " & attr.id)
  defer: discard posix.close(fd)
  while true:
    let n=posix.write(fd,unsafeAddr data[0],data.len)
    if n<0 and errno==EINTR: continue
    if n<0 and errno in [EOPNOTSUPP,ENOSYS]:
      raise newException(UnsupportedControl,"kernel control explicitly unsupported: " & attr.id)
    if n!=data.len: fail("kernel control write failed: " & attr.id)
    break

proc add(inventory:var IntelInventory; attr:Attribute; cap:Capability; limits:Limits;
         domains:seq[string]; priority=3; pair=""; side=independent; strictPair=false;
         effects:seq[string]= @[]) =
  if not attr.writable:
    inventory.limitations.add(attr.id & ": read-only")
    return
  if inventory.controls.hasKey(attr.id): return
  if inventory.controls.len>=maxEntries: fail("Intel control inventory limit")
  let reader:Reader = proc():JsonNode =
    let value=attr.read()
    if cap.choices.len>0: return %value
    try: return %parseBiggestInt(value)
    except ValueError: fail("invalid integer readback: " & attr.id)
  let writer:Writer = proc(value:JsonNode) = attr.write(value)
  let validator:Validator = proc(value:JsonNode) = cap.check(limits,value)
  let control=Control(id:attr.id,identity: $attr.identity.device & ":" & $attr.identity.inode,setting:cap.setting,pair:pair,side:side,
    priority:priority,strictPair:strictPair,domains:domains,effects:effects,
    read:reader,write:writer,validate:validator)
  discard control.read() # require a queryable baseline, never a write probe
  inventory.controls[attr.id]=control
  inventory.capabilities[attr.id]=cap

proc single(inventory:var IntelInventory; root,path:string; cap:Capability; limits:Limits;
            domains:seq[string]; priority=3) =
  let a=attribute(root,path)
  if a.isSome: inventory.add(a.get(),cap,limits,domains,priority)

proc pair(inventory:var IntelInventory; root,directory,lowLeaf,highLeaf,lowSetting,highSetting:string;
          low,upper:Option[int64]; limits:Limits; domains:seq[string];
          symbols:Table[string,JsonNode]=initTable[string,JsonNode](); priority=3; strictPair=false) =
  let a=attribute(root,directory/lowLeaf)
  let b=attribute(root,directory/highLeaf)
  if a.isNone or b.isNone: return
  if not a.get().writable or not b.get().writable:
    inventory.limitations.add(directory & ": incomplete writable limit pair")
    return
  let lo=a.get()
  let hi=b.get()
  if lo.id==hi.id: fail("aliased lower and upper controls")
  let existingLo=inventory.controls.hasKey(lo.id)
  let existingHi=inventory.controls.hasKey(hi.id)
  if existingLo and existingHi: return # per-GT and card compatibility aliases
  if existingLo or existingHi: fail("partially aliased control pair")
  let pairId=lo.id & "|" & hi.id
  inventory.add(lo,Capability(setting:lowSetting,low:low,upper:upper,symbols:symbols),
    limits,domains,priority,pairId,transaction.lower,strictPair)
  inventory.add(hi,Capability(setting:highSetting,low:low,upper:upper,symbols:symbols),
    limits,domains,priority,pairId,transaction.upper,strictPair)

proc bounded(setting:string; lo,hi:int64):Capability =
  Capability(setting:setting,low:some(lo),upper:some(hi))

proc cpuVendor(procRoot:string):tuple[packages:int,model:string] =
  # cpuinfo is a kernel-owned bounded read, not a sysfs tuning attribute.
  let a=attribute(procRoot,procRoot/"cpuinfo")
  if a.isNone: fail("CPU inventory unavailable")
  var seen=false
  var packages=initHashSet[string]()
  for line in a.get().read(4*1024*1024).splitLines():
    let colon=line.find(':')
    if colon<0: continue
    let field=line[0..<colon].strip()
    let value=line[colon+1..^1].strip()
    case field
    of "vendor_id":
      if value!="GenuineIntel": fail("non-Intel CPU detected")
      seen=true
    of "physical id":
      if value.len in 1..8 and numbered("p" & value,"p"): packages.incl(value)
    of "model name":
      if result.model.len==0 and value.len<=256: result.model=value
    else: discard
  if not seen: fail("Intel CPU not detected")
  result.packages=max(1,packages.len)

proc i915(inventory:var IntelInventory; root,directory,prefix:string; limits:Limits) =
  let low=positive(optionalNumber(root,directory/(prefix & "RPn_freq_mhz")))
  let upper=positive(optionalNumber(root,directory/(prefix & "RP0_freq_mhz")))
  let efficient=positive(optionalNumber(root,directory/(prefix & "RP1_freq_mhz")))
  var symbols=initTable[string,JsonNode]()
  if efficient.isSome: symbols["efficient"]= %efficient.get()
  let domain= @["intel-gt:" & expandFilename(directory)]
  inventory.pair(root,directory,prefix & "min_freq_mhz",prefix & "max_freq_mhz",
    "GPU_MIN_FREQ_MHZ","GPU_MAX_FREQ_MHZ",low,upper,limits,domain,symbols)
  inventory.single(root,directory/(prefix & "boost_freq_mhz"),
    Capability(setting:"GPU_BOOST_FREQ_MHZ",low:low,upper:upper,symbols:symbols),limits,domain)
  if prefix=="rps_":
    inventory.pair(root,directory,"rps_down_threshold_pct","rps_up_threshold_pct",
      "GPU_RPS_DOWN_THRESHOLD_PCT","GPU_RPS_UP_THRESHOLD_PCT",some(1'i64),some(99'i64),
      limits,domain,strictPair=true)

proc raplName(name:string):bool =
  let parts=name.split(':')
  if parts.len notin 2..4 or parts[0] notin ["intel-rapl","intel-rapl-mmio"]: return false
  for i in 1..<parts.len:
    if not numbered("p" & parts[i],"p"): return false
  true

proc raplDirectories(root:string):seq[string] =
  let base=root/"class/powercap"
  if not dirExists(base): return
  var pending:seq[tuple[path:string,depth:int]]= @[(base,0)]
  var seen=initHashSet[string]()
  var visited=0
  while pending.len>0:
    let item=pending.pop()
    for kind,path in walkDir(item.path):
      inc visited
      if visited>8192: fail("RAPL directory inventory limit")
      if kind notin {pcDir,pcLinkToDir}: continue
      let name=extractFilename(path)
      if not raplName(name) and name notin ["intel-rapl","intel-rapl-mmio"]: continue
      let canonical=expandFilename(path)
      if not canonical.startsWith(root & "/devices/"):
        fail("RAPL device escaped kernel tree")
      if canonical in seen: continue
      seen.incl(canonical)
      if raplName(name): result.add(canonical)
      if item.depth<2: pending.add((canonical,item.depth+1))
  result.sort()

proc rapl(inventory:var IntelInventory; root:string; limits:Limits; report:bool) =
  for directory in raplDirectories(root):
    let zone=required(root,directory/"name")
    if zone.len notin 1..128: fail("invalid RAPL domain name")
    for ch in zone:
      if ch notin {'A'..'Z','a'..'z','0'..'9','-','_'}:
        fail("invalid RAPL domain name")
    var enabled:Option[int64]
    try:enabled=optionalNumber(root,directory/"enabled")
    except AttributeNoData:
      inventory.limitations.add(directory & ": RAPL enable state unavailable; unchanged")
      continue
    if enabled.isSome and enabled.get() notin [0'i64,1'i64]:fail("invalid RAPL enable state")
    if report:
      var info= %*{"name":zone,"enabled":newJNull(),"energy_uj":newJNull(),"max_energy_range_uj":newJNull()}
      if enabled.isSome: info["enabled"]= %enabled.get()
      for leaf in ["energy_uj","max_energy_range_uj"]:
        let current=optionalNumber(root,directory/leaf,allowNoData=true)
        if current.isSome: info[leaf]= %current.get()
      inventory.telemetry["sys/" & relativePath(directory,root)]=info
    if enabled.isSome and enabled.get()==0:
      inventory.limitations.add(directory & ": RAPL disabled; unchanged")
      continue
    var count=0
    var constraints:seq[string]
    for kind,path in walkDir(directory):
      inc count
      if count>8192: fail("RAPL constraint inventory limit")
      let name=extractFilename(path)
      if kind notin {pcFile,pcLinkToFile} or not name.endsWith("_name"): continue
      let prefix=name[0..<name.len-5]
      if numbered(prefix,"constraint_"): constraints.add(prefix)
    constraints.sort()
    for prefix in constraints:
      let label=required(root,directory/(prefix & "_name"))
      let short=case label
        of "long_term": "PL1"
        of "short_term": "PL2"
        of "peak_power": "PL4"
        else: ""
      if short.len==0: continue
      let package=zone.startsWith("package-")
      let settingPrefix=if package: "RAPL_" else: "DOMAIN_" & zone & "_"
      for (leaf,bounds,suffix) in [("power_limit_uw","power_uw","POWER_UW"),
                                    ("time_window_us","time_window_us","WINDOW_US")]:
        let path=directory/(prefix & "_" & leaf)
        # Some Intel peak-power constraints expose the time-window sysfs
        # files but return ENODATA because no time window is implemented.
        # Do not let that optional feature suppress all valid RAPL controls.
        let current=optionalNumber(root,path,allowNoData=true)
        if current.isNone:
          inventory.limitations.add(path & ": RAPL control not supported or absent; unchanged")
          continue
        # A driver may expose a bounds attribute without implementing its
        # read operation. ENODATA is an unknown bound, not a discovery failure.
        # Capability validation still rejects writes without verified bounds.
        let lo=positive(optionalNumber(root,directory/(prefix & "_min_" & bounds),allowNoData=true))
        let hi=positive(optionalNumber(root,directory/(prefix & "_max_" & bounds),allowNoData=true))
        if lo.isNone or hi.isNone:
          inventory.limitations.add(path & ": incomplete driver bounds; verified bounds required for writes")
        try:
          inventory.single(root,path,Capability(setting:settingPrefix & short & "_" & suffix,
            low:lo,upper:hi,powerDefault:current,verifiedBoundsAllowed:package),
            limits,@["rapl:" & directory])
        except AttributeNoData:
          # Driver support can disappear between capability and baseline
          # reads. The control was not admitted; never invent a baseline.
          inventory.limitations.add(path & ": RAPL readback unavailable; unchanged")

proc firmware(inventory:var IntelInventory; root:string; limits:Limits; report:bool) =
  let handlers=children(root/"class/platform-profile","platform-profile-")
  if handlers.len==0: return
  if handlers.len!=1:
    inventory.limitations.add("Multiple firmware handlers; aggregate profile is not safely restorable")
    return
  let directory=expandFilename(handlers[0])
  if not directory.startsWith(root & "/devices/"): fail("firmware handler escaped kernel tree")
  let attr=attribute(root,directory/"profile")
  if attr.isNone: return
  let choices=required(root,directory/"choices").splitWhitespace()
  let current=attr.get().read()
  let driver=required(root,directory/"name")
  const known=["low-power","cool","quiet","balanced","balanced-performance","performance"]
  var seen=initHashSet[string]()
  for choice in choices:
    if choice notin known or choice in seen:
      inventory.limitations.add("Unrecognized/duplicate firmware profile choices; unchanged")
      return
    seen.incl(choice)
  if current notin choices or not attr.get().writable or driver.len notin 1..128:
    inventory.limitations.add("Firmware profile baseline unavailable or unrestorable")
    return
  var domains=initHashSet[string]()
  for id,control in inventory.controls.pairs:
    # Firmware can rewrite CPU, GT and uncore limits; RAPL is autonomous
    # unless explicitly selected and must not be captured implicitly.
    if control.setting.startsWith("CPU_") or control.setting.startsWith("GPU_") or
        control.setting.startsWith("UNCORE_"):
      for domain in control.domains: domains.incl(domain)
  var affected:seq[string]
  for domain in domains: affected.add(domain)
  affected.sort()
  let a=attr.get()
  inventory.add(a,Capability(setting:"PLATFORM_PROFILE",choices:choices),limits,
    @["platform:" & directory],priority= -2,effects=affected)
  if report: inventory.telemetry["platform_profile"]= %*{"current":current,"choices":choices,"driver":driver}

proc cpuTemperature*(root:string; packages:int):JsonNode =
  var count=0
  var maximum=0'i64
  for directory in children(root/"class/hwmon","hwmon"):
    let name=attribute(root,directory/"name")
    if name.isNone or name.get().read()!="coretemp": continue
    inc count
    var sensors=0
    var scanned=0
    for kind,path in walkDir(directory):
      inc scanned
      if scanned>8192: fail("temperature inventory limit")
      let leaf=extractFilename(path)
      if kind notin {pcFile,pcLinkToFile} or not leaf.endsWith("_input"): continue
      if not numbered(leaf[0..<leaf.len-6],"temp"): continue
      inc sensors
      let value=optionalNumber(root,path)
      if value.isNone or value.get() notin 1'i64..149999'i64: return newJNull()
      maximum=max(maximum,value.get())
    if sensors==0: return newJNull()
  if count<packages or maximum==0: return newJNull()
  %(float(maximum)/1000.0)

proc discoverIntel*(sysRoot,procRoot:string; limits:Limits; report=false):IntelInventory =
  let root=expandFilename(sysRoot)
  let cpuInfo=cpuVendor(expandFilename(procRoot))
  result.packageCount=cpuInfo.packages
  result.telemetry=newJObject()
  if report: result.telemetry["cpu_model"]= %cpuInfo.model
  let cpu=root/"devices/system/cpu"
  let domain= @["intel-cpu"]
  for directory in children(cpu/"cpufreq","policy"):
    let driver=required(root,directory/"scaling_driver")
    if driver notin ["intel_pstate","intel_cpufreq","acpi-cpufreq"]:
      result.limitations.add(directory & ": unsupported CPUFreq driver")
      continue
    let governors=required(root,directory/"scaling_available_governors").splitWhitespace()
    if governors.len==0: fail("CPUFreq governor inventory unavailable")
    let available=governorCandidates(driver,governors)
    let governor=attribute(root,directory/"scaling_governor")
    if governor.isSome:
      result.add(governor.get(),Capability(setting:"CPU_GOVERNOR",choices:governors),
        limits,domain,0)
      if result.controls.hasKey(governor.get().id): result.governors[governor.get().id]=available
    let preferences=attribute(root,directory/"energy_performance_available_preferences")
    if preferences.isSome:
      let choices=preferences.get().read().splitWhitespace()
      if choices.len>0:
        var symbols=initTable[string,JsonNode]()
        for candidate in ["balance_power","balance_performance"]:
          if candidate in choices:
            symbols["balanced"]= %candidate
            break
        let epp=attribute(root,directory/"energy_performance_preference")
        if epp.isSome:
          result.add(epp.get(),Capability(setting:"CPU_EPP",choices:choices,symbols:symbols),
            limits,domain,5)
          if driver=="intel_pstate" and result.controls.hasKey(epp.get().id):
            if governor.isNone: fail("active Intel EPP governor identity unavailable")
            result.activeEppGovernors[epp.get().id]=EppGovernor(id:governor.get().id,
              read:stringReader(governor.get()))
    result.pair(root,directory,"scaling_min_freq","scaling_max_freq",
      "CPU_MIN_FREQ_KHZ","CPU_MAX_FREQ_KHZ",
      positive(optionalNumber(root,directory/"cpuinfo_min_freq")),
      positive(optionalNumber(root,directory/"cpuinfo_max_freq")),limits,domain)
  let pstate=cpu/"intel_pstate"
  result.pair(root,pstate,"min_perf_pct","max_perf_pct","CPU_MIN_PERF_PCT","CPU_MAX_PERF_PCT",
    some(0'i64),some(100'i64),limits,domain,priority=2)
  result.single(root,pstate/"no_turbo",bounded("CPU_NO_TURBO",0,1),limits,domain,1)
  result.single(root,pstate/"hwp_dynamic_boost",bounded("CPU_HWP_DYNAMIC_BOOST",0,1),limits,domain)
  for directory in children(cpu,"cpu"):
    result.single(root,directory/"power/energy_perf_bias",bounded("CPU_EPB",0,15),limits,domain,6)
  let uncore=cpu/"intel_uncore_frequency"
  var units=children(uncore,"uncore")
  # TPMI clusters supersede aggregate package controls. Do not select both.
  if units.len==0 and dirExists(uncore):
    var count=0
    for kind,path in walkDir(uncore):
      inc count
      if count>maxEntries: fail("uncore inventory limit")
      if kind notin {pcDir,pcLinkToDir}: continue
      let parts=extractFilename(path).split('_')
      if parts.len==2 and numbered(parts[0],"package") and numbered(parts[1],"die"):
        units.add(path)
    units.sort()
  for directory in units:
    result.pair(root,directory,"min_freq_khz","max_freq_khz","UNCORE_MIN_FREQ_KHZ","UNCORE_MAX_FREQ_KHZ",
      positive(optionalNumber(root,directory/"initial_min_freq_khz")),
      positive(optionalNumber(root,directory/"initial_max_freq_khz")),limits,@["uncore:" & directory])
  for card in children(root/"class/drm","card"):
    let vendor=attribute(root,card/"device/vendor")
    if vendor.isNone or vendor.get().read()!="0x8086": continue
    let gts=children(card/"gt","gt")
    if gts.len>0:
      for gt in gts: result.i915(root,gt,"rps_",limits)
    else:
      result.i915(root,card,"gt_",limits)
    for tile in children(card/"device","tile"):
      for gt in children(tile,"gt"):
        let frequency=gt/"freq0"
        let low=positive(optionalNumber(root,frequency/"rpn_freq"))
        let upper=positive(optionalNumber(root,frequency/"rp0_freq"))
        let efficient=positive(optionalNumber(root,frequency/"rpe_freq"))
        var symbols=initTable[string,JsonNode]()
        if efficient.isSome: symbols["efficient"]= %efficient.get()
        result.pair(root,frequency,"min_freq","max_freq","GPU_MIN_FREQ_MHZ","GPU_MAX_FREQ_MHZ",
          low,upper,limits,@["intel-xe:" & frequency],symbols)
  result.rapl(root,limits,report)
  result.firmware(root,limits,report)
  result.limitations.add("No MSR, voltage, raw PCI or firmware writes")
