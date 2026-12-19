# Included by the directly linked controller. This module owns only runtime
# policy operations, never storage setup, reset, dm-crypt or swap activation.
# The caller must own the controller lock. No interpreter or dynamic ABI load.
import std/times as wallclock

proc runtimePageSize(): cint {.importc: "getpagesize", header: "<unistd.h>".}

type
  RuntimeIo = object
    throttled: bool
    batch, pass: uint64
  RuntimePass = object
    state: cint
    recompressed, written: uint64
    compacted: bool
    reason: string
    scanSampled: bool
    scanAvailable, scanTruncated, scanned: int64
    scanStats: array[PageMetric, int64]
    targeted, emitted: array[3, int64]
    chunks: array[3, int]
    specTruncated, specCapped: bool

const runtimeStates = ["NORMAL", "PRESSURE", "EMERGENCY"]
proc rnum(cfg: policy.ZramConfig, key: string): uint64 = policy.u(cfg, key)
proc renabled(cfg: policy.ZramConfig, key: string): bool = policy.enabled(cfg, key)
proc runtimeNow(): float64 = float64(monoMs()) / 1000.0
proc runtimeDate(): string = wallclock.format(wallclock.utc(wallclock.getTime()), "yyyy-MM-dd")

proc readScalar(path: string): uint64 =
  let v = readBounded(path, 128, false)
  if v.reason != "ok" or not unsigned64(v.text.strip(), result): return 0

type FillObservation = object
  valid: bool
  disk, original: uint64

proc runtimeFill(root: string): FillObservation =
  result.disk = readScalar(root / "disksize")
  if result.disk == 0: return
  let sample = readBounded(root / "mm_stat", maxAttr, false)
  if sample.reason != "ok" or not asciiAttribute(sample.text): return
  let fields = firstLine(sample.text).splitWhitespace()
  if fields.len == 0 or not unsigned64(fields[0], result.original): return
  result.valid = true

proc fillPercent(fill: FillObservation): int =
  if not fill.valid or fill.disk == 0: return -1
  let original = min(fill.disk,fill.original)
  var lo = 0
  var hi = 100
  while lo < hi:
    let mid = (lo + hi + 1) div 2
    let floor = fractionFloor(fill.disk,cint(mid))
    let needed = floor + uint64(((fill.disk mod 100) * uint64(mid)) mod 100 != 0)
    if original >= needed: lo = mid
    else: hi = mid - 1
  lo

proc nodeCount(node: JsonNode, key: string): uint64 =
  if node == nil or node.kind != JObject or not node.hasKey(key): return 0
  let v = node[key]
  if v.kind == JInt and v.getBiggestInt() >= 0: return uint64(v.getBiggestInt())
  if v.kind == JString and unsigned64(v.getStr(), result): return
  result = 0

# Only the controller owns the mutation pass and its cancellation state.
# The client retains inventory, budgeting and pure protocol self-tests.
when not defined(zramClient):
  proc runtimeGuard(cfg: policy.ZramConfig): bool =
    zram_native_working_set((cfg["ZRAM_PROCFS_ROOT"] / "vmstat").cstring, runtimeNow(),
        cint(rnum(cfg, "ZRAM_WORKING_SET_REFAULT_SUPPRESS_PERCENT")),
        cint(rnum(cfg, "ZRAM_WORKING_SET_ACTIVATE_SUPPRESS_PERCENT")),
        cint(rnum(cfg, "ZRAM_DAEMON_MIN_DWELL_SEC"))) == 0

  proc runtimeCpuAllowed(cfg: policy.ZramConfig): bool =
    if not renabled(cfg, "ZRAM_CPU_PSI_ENABLE"): return true
    let v = readBasic("pressure", cfg["ZRAM_PROCFS_ROOT"] / "pressure" / "cpu")
    v.reason.len == 0 and validPsi(v.first, v.second) and
      uint64(v.first) < rnum(cfg, "ZRAM_CPU_PSI_SOME_AVG10_THRESHOLD_UNITS") and
      uint64(v.second) < rnum(cfg, "ZRAM_CPU_PSI_FULL_AVG10_THRESHOLD_UNITS")

  var runtimeStopRequested: proc(): bool {.nimcall.}

  proc auditCounter(sample:JsonNode,key:string,value:var uint64):bool =
    sample.kind==JObject and sample.hasKey(key) and sample[key].kind==JString and
      unsigned64(sample[key].getStr(),value)

  proc runtimeTriggerAudit(before,after:JsonNode):string =
    var oldValue,newValue,delta:uint64
    var writes="unknown"
    var bytes="unknown"
    var memory="unknown"
    var remaining="unknown"
    if auditCounter(before,"bd_writes",oldValue) and auditCounter(after,"bd_writes",newValue) and newValue>=oldValue:
      delta=newValue-oldValue
      writes = $delta
      if delta<=high(uint64) div 4096: bytes = $(delta*4096)
    if auditCounter(before,"mem_used",oldValue) and auditCounter(after,"mem_used",newValue):
      memory=if newValue>=oldValue: $(newValue-oldValue) else: "-" & $(oldValue-newValue)
    if auditCounter(after,"remaining",newValue): remaining = $newValue
    "bd_writes_delta_4k=" & writes & " backing_written_bytes=" & bytes &
      " mem_used_delta_bytes=" & memory & " writeback_limit_remaining_4k=" & remaining

  var runtimeTriggerSequence:uint64

  proc runtimeLog(message:string) =
    # systemd already routes stderr to the journal. Never duplicate via syslog
    # or make log delivery part of kernel-operation acceptance.
    try: stderr.writeLine(policy.safeLogMessage(message))
    except CatchableError: discard

  proc runtimeAttribute(cfg: policy.ZramConfig, leaf, value: string): cint =
    if renabled(cfg, "ZRAM_DRY_RUN") or (runtimeStopRequested != nil and runtimeStopRequested()): return EPERM
    let root=cfg["ZRAM_SYSFS"]
    let audit=leaf in ["writeback","recompress","compact"] and cfg["ZRAM_LOG_LEVEL"] in ["info","debug"]
    # The production caller separately proves the configured device and holds
    # the singleton across the entire pass. Observe each trigger exactly once.
    if not audit: return zram_native_write(root.cstring,leaf.cstring,value.cstring)
    runtimeTriggerSequence=if runtimeTriggerSequence==high(uint64): 1'u64 else: runtimeTriggerSequence+1
    let id = $getpid() & "-" & $runtimeTriggerSequence
    let started=monoMs()
    var before=newJNull()
    try: before=triggerCounters(root)
    except CatchableError: discard
    runtimeLog("event=trigger-start id=" & id & " action=" & leaf & " request=" & value)
    result=if runtimeStopRequested != nil and runtimeStopRequested(): EPERM
           else: zram_native_write(root.cstring,leaf.cstring,value.cstring)
    var after=newJNull()
    try: after=triggerCounters(root)
    except CatchableError: discard
    runtimeLog("event=trigger-end id=" & id & " action=" & leaf &
      " result=" & (if result==0:"accepted" else:"failed") & " errno=" & $result &
      " elapsed_ms=" & $max(0'i64,monoMs()-started) & " " & runtimeTriggerAudit(before,after))


proc runtimeBackingAttached(cfg: policy.ZramConfig): bool =
  renabled(cfg, "ZRAM_WRITEBACK_ENABLED") and
    zram_native_verify_attachment(cfg["ZRAM_IDENTITY_FILE"].cstring,
      cfg["ZRAM_BACKING_RAW_DEVICE"].cstring, cfg["ZRAM_BACKING_DEVICE"].cstring,
      cfg["ZRAM_BACKING_MAPPER_NAME"].cstring, cfg["ZRAM_SYSFS_ROOT"].cstring,
      cfg["ZRAM_SYSFS"].cstring) == 1

proc runtimeNvmeFactor(cfg: policy.ZramConfig, disk, leaf: string, health: cint): cint =
  # Known current failure must not be hidden by an absent SMART record.
  if health == 0: return 0
  result = 100
  let path = cfg["ZRAM_RUNTIME_DIR"] / "nvme-health.state"
  let sample = privateStateRead(path, 4096)
  if sample.reason != "ok": return
  var fields = initTable[string,string]()
  if not statePairs(sample.text,fields) or fields.len != 9: return
  let boot = readBootIdentity(cfg["ZRAM_PROCFS_ROOT"] / "sys/kernel/random/boot_id")
  let dev = readBounded(leaf / "dev",128)
  if boot.len == 0 or dev.reason != "ok" or fields.getOrDefault("schema_version") != "1" or
      fields.getOrDefault("boot_id") != boot or fields.getOrDefault("raw_path") != cfg["ZRAM_BACKING_RAW_DEVICE"] or
      fields.getOrDefault("raw_dev") != dev.text.strip() or fields.getOrDefault("namespace") != disk:
    return
  try:
    var h = policy.unknownNvmeHealth()
    h.warning = parseInt(fields["critical_warning"])
    h.used = parseInt(fields["percent_used"])
    h.spare = parseInt(fields["avail_spare"])
    h.threshold = parseInt(fields["spare_thresh"])
    result = policy.nvmeWearFactor(h)
  except CatchableError:
    result = 100

proc runtimeMedia(cfg: policy.ZramConfig): tuple[medium, factor: cint] =
  # Never take an NVMe exemption from configured media labels alone.
  try:
    let sys = cfg["ZRAM_SYSFS_ROOT"]
    let raw = expandFilename(cfg["ZRAM_BACKING_RAW_DEVICE"]).extractFilename
    let leaf = sys / "class" / "block" / raw
    var disk = expandFilename(leaf)
    if fileExists(leaf / "partition"): disk = disk.parentDir
    let name = disk.extractFilename
    let transport = readBounded(disk / "device" / "state", 128, false)
    if transport.reason == "ok" and transport.text.strip().toLowerAscii() in
      ["offline", "dead", "blocked", "quiesce", "suspended", "deleted", "deleting"]: return
    let nvme = disk.startsWith(sys & "/devices/") and
      policy.nvmeNamespaceName(name) and dirExists(disk / "device")
    let devtype = readBounded(disk / "device" / "type", 128, false)
    let rot = readBounded(disk / "queue" / "rotational", 128, false)
    let medium = if nvme: 3.cint
                 elif devtype.reason == "ok" and devtype.text.strip() == "MMC": 1.cint
                 elif rot.reason == "ok" and rot.text.strip() == "1": 4.cint
                 elif rot.reason == "ok" and rot.text.strip() == "0": 2.cint
                 else: 0.cint
    let gate = case cfg["ZRAM_HEALTH_GATE"]
      of "none": 2.cint
      of "advisory": 1.cint
      else: 0.cint
    let health = readBounded(disk / "device" / "health", 128, false)
    var healthy = -1.cint
    if health.reason == "ok":
      case health.text.strip().toLowerAscii()
      of "good", "healthy", "ok", "passed", "pass": healthy = 1
      of "failed", "bad", "critical", "unhealthy", "fail": healthy = 0
      else: discard
    if nvme:
      return (3.cint, runtimeNvmeFactor(cfg,disk,leaf,healthy))
    proc hexField(s: string): cint =
      if s.len != 4 or not s.startsWith("0x"): return -1
      for c in s[2..^1]:
        if c notin {'0'..'9','a'..'f','A'..'F'}: return -1
      cint(parseHexInt(s[2..^1]))
    var eol, a, b = -1.cint
    if medium == 1:
      let e = readBounded(disk / "device" / "pre_eol_info", 128, false)
      let l = readBounded(disk / "device" / "life_time", 128, false)
      if e.reason == "ok": eol = hexField(e.text.strip())
      if l.reason == "ok":
        let f = l.text.splitWhitespace()
        if f.len == 2: (a,b) = (hexField(f[0]),hexField(f[1]))
    result = (medium, zram_native_media_factor(medium, gate, healthy, eol, a, b))
  except CatchableError:
    result = (0.cint, 0.cint)

when not defined(zramClient):
  proc runtimeRefresh(cfg: policy.ZramConfig): bool =
    if renabled(cfg, "ZRAM_DRY_RUN") or not runtimeBackingAttached(cfg): return false
    let date = runtimeDate()
    zram_native_refresh_ledger(cfg["ZRAM_LEDGER_FILE"].cstring, cfg["ZRAM_IDENTITY_FILE"].cstring,
      cfg["ZRAM_BACKING_RAW_DEVICE"].cstring, (cfg["ZRAM_PROCFS_ROOT"] / "sys/kernel/random/boot_id").cstring,
      cfg["ZRAM_SYSFS"].cstring, date.cstring) == 1


proc runtimeBudget(cfg: policy.ZramConfig): uint64 =
  if not runtimeBackingAttached(cfg): return 0
  let media = runtimeMedia(cfg)
  if media.factor <= 0: return 0
  var daily = rnum(cfg, "ZRAM_DAILY_WRITEBACK_LIMIT_BYTES") div 4096
  if daily == 0:
    daily = case media.medium
      of 1: 32768'u64
      of 2,3: 262144'u64
      else: 65536'u64
  var rolling = rnum(cfg, "ZRAM_ROLLING_WRITEBACK_LIMIT_BYTES") div 4096
  if rolling == 0: rolling = daily * 7
  let date = runtimeDate()
  let page = runtimePageSize()
  if page notin [4096.cint,8192.cint,16384.cint,32768.cint,65536.cint]: return 0
  zram_native_ledger_allowance(cfg["ZRAM_LEDGER_FILE"].cstring, cfg["ZRAM_IDENTITY_FILE"].cstring,
    cfg["ZRAM_BACKING_RAW_DEVICE"].cstring, (cfg["ZRAM_PROCFS_ROOT"] / "sys/kernel/random/boot_id").cstring,
    cfg["ZRAM_SYSFS"].cstring, date.cstring, rnum(cfg, "ZRAM_WRITEBACK_MIN_REMAINING_PAGES"),
    daily, rolling, rnum(cfg, "ZRAM_LIFETIME_WRITEBACK_LIMIT_BYTES") div 4096,
    cint(renabled(cfg, "ZRAM_WRITEBACK_LIMIT_ENABLE")), media.factor, page div 4096)

type RuntimeIoPressure = object
  state, reason: string
  some, full: int64
  throttled: bool

proc runtimeIoPressure(cfg: policy.ZramConfig): RuntimeIoPressure =
  result = RuntimeIoPressure(state:"disabled",reason:"policy-disabled",some: -1,full: -1)
  if not renabled(cfg,"ZRAM_IO_PSI_ENABLE"): return
  let psi = readIo(cfg["ZRAM_PROCFS_ROOT"] / "pressure" / "io")
  result.reason = psi.reason
  result.some = psi.first
  result.full = psi.second
  result.throttled = psi.reason != "sampled" or
    uint64(max(0'i64,psi.first)) >= rnum(cfg,"ZRAM_IO_PSI_SOME_AVG10_THRESHOLD_UNITS") or
    uint64(max(0'i64,psi.second)) >= rnum(cfg,"ZRAM_IO_PSI_FULL_AVG10_THRESHOLD_UNITS")
  result.state = if psi.reason != "sampled": "unknown"
                 elif result.throttled: "high" else: "low"

proc runtimeQueuePaths(cfg: policy.ZramConfig): seq[string] =
  for key in ["ZRAM_BACKING_RAW_DEVICE","ZRAM_BACKING_DEVICE"]:
    try:
      if cfg[key].len == 0: continue
      let node = expandFilename(cfg[key]).extractFilename
      var path = cfg["ZRAM_SYSFS_ROOT"] / "class" / "block" / node
      path = expandFilename(path)
      if not path.startsWith(cfg["ZRAM_SYSFS_ROOT"] & "/"): continue
      if fileExists(path / "partition"): path = path.parentDir
      if path notin result: result.add(path)
    except CatchableError: discard

proc runtimeIo(cfg: policy.ZramConfig, state: cint, budget: uint64,
    pressure: RuntimeIoPressure): RuntimeIo =
  if state notin 0.cint..2.cint: return
  let suffix = runtimeStates[state]
  result.throttled = pressure.throttled
  var queue, rotational: uint64
  for path in runtimeQueuePaths(cfg):
    let nr = readScalar(path / "queue" / "nr_requests")
    if nr > 0: queue = if queue == 0: nr else: min(queue, nr)
    if readScalar(path / "queue" / "rotational") == 1:
      rotational = rnum(cfg, "ZRAM_WRITEBACK_BATCH_SIZE_ROTATIONAL_MAX")
  let primary = rnum(cfg, "ZRAM_WRITEBACK_BATCH_SIZE")
  let target = if renabled(cfg, "ZRAM_WRITEBACK_BATCH_SIZE_ADAPTIVE"):
                 rnum(cfg, "ZRAM_WRITEBACK_BATCH_SIZE_" & suffix)
               else: primary
  let ioCap = if result.throttled and state != 0:
                rnum(cfg, "ZRAM_IO_PSI_BATCH_SIZE_" & suffix) else: 0'u64
  result.batch = zram_native_limit(primary, target, queue, rotational, ioCap)
  if state != 0:
    result.pass = min(budget, min(rnum(cfg, "ZRAM_WRITEBACK_PASS_PAGES_MAX"),
      rnum(cfg, "ZRAM_WRITEBACK_MAX_PAGES_" & suffix)))
    if result.throttled:
      result.pass = min(result.pass, rnum(cfg, "ZRAM_IO_PSI_MAX_PAGES_" & suffix))

proc runtimeIo(cfg: policy.ZramConfig,state: cint,budget: uint64): RuntimeIo =
  runtimeIo(cfg,state,budget,runtimeIoPressure(cfg))

when not defined(zramClient):
  proc runtimeRemaining(initial, fresh, work: uint64): uint64 =
    min(initial,min(fresh,work))

  proc runtimeBatchAccepted(actual,target:uint64): bool =
    actual > 0 and actual <= target


proc runtimeCapacity(cfg: policy.ZramConfig): uint64 =
  let page = runtimePageSize()
  if page <= 0: return 0
  readScalar(cfg["ZRAM_SYSFS"] / "disksize") div uint64(page)

proc boundedPageSpec(spec: string, capacity, allowance: uint64, maximum: int):
    tuple[spec: string, pages: uint64] =
  # Validate the ENTIRE input, including a suffix outside the allowed
  # budget, before selecting any prefix. Require sorted, disjoint ranges.
  let words = spec.splitWhitespace()
  let normalized = words.join(" ")
  if normalized.len > maximum or not nativePageSpec(normalized): return
  var last: uint64
  var seen = false
  var outWords: seq[string]
  for word in words:
    var low, upper: uint64
    if word.startsWith("page_index="):
      if not unsigned64(word[11..^1], low): return ("",0'u64)
      upper = low
    else:
      let values = word[13..^1].split('-')
      if values.len != 2 or not unsigned64(values[0], low) or not unsigned64(values[1], upper):
        return ("",0'u64)
    if upper < low or upper >= capacity or (seen and low <= last): return ("",0'u64)
    seen = true
    last = upper
    if result.pages < allowance:
      let take = min(upper - low + 1, allowance - result.pages)
      let finish = low + take - 1
      outWords.add(if take == 1: "page_index=" & $low
                   else: "page_indexes=" & $low & "-" & $finish)
      result.pages += take
  result.spec = outWords.join(" ")
  if result.spec.len > maximum: return ("",0'u64)

proc runtimeActiveTiers(cfg: policy.ZramConfig): array[3,string] =
  let v = readBounded(cfg["ZRAM_SYSFS"] / "recomp_algorithm", 4096, false, secondaryReadback=true)
  if v.reason == "ok": result = policy.secondaryAlgorithms(v.text)

when not defined(zramClient):
  proc runtimeScanLimit(disk, logical, maximum, fallback: uint64): uint64 =
    if logical == 0 or maximum == 0 or fallback == 0 or fallback > maximum: return 0
    let limit = min(uint64(blockScanLimit), maximum)
    if disk == 0: return min(limit, fallback)
    if disk div logical >= limit: return limit
    min(limit, disk div logical + 1 + uint64(disk mod logical != 0))

  proc runtimeScan(cfg: policy.ZramConfig, state: cint, idle, pass: uint64): BlockScan =
    let up = readBounded(cfg["ZRAM_PROCFS_ROOT"] / "uptime", 128)
    if up.reason != "ok": return BlockScan(error: "invalid-scan-input")
    let words = up.text.splitWhitespace()
    var uptime: uint64
    if words.len == 0 or not unsigned64(words[0].split('.')[0], uptime) or uptime > uint64(high(int64)): return BlockScan(error: "invalid-scan-input")
    let root = cfg["ZRAM_SYSFS"]
    let disk = readScalar(root / "disksize")
    var logical = readScalar(root / "queue/logical_block_size")
    if logical == 0: logical = rnum(cfg, "ZRAM_LOGICAL_BLOCK_SIZE_FALLBACK")
    if logical == 0: return BlockScan(error: "invalid-scan-input")
    let lines = runtimeScanLimit(disk,logical,rnum(cfg,"ZRAM_BLOCK_STATE_MAX_LINES"),
      rnum(cfg,"ZRAM_BLOCK_STATE_FALLBACK_LINES"))
    if lines == 0: return BlockScan(error: "invalid-scan-limit")
    var plans: array[3, RangePlan]
    if state != 0 and pass > 0:
      for i, name in blockClasses:
        if name == "idle" or (name == "huge_idle" and state != 2): continue
        let cap = if name == "incompressible":
                    min(pass,rnum(cfg,"ZRAM_COLD_TIER_WRITEBACK_INCOMPRESSIBLE_MAX_PAGES"))
                  else: pass
        if cap == 0: continue
        plans[i] = RangePlan(enabled: true, maxPages: int64(min(cap,uint64(high(int64)))),
          pageLimit: int64(min(rnum(cfg,"ZRAM_COLD_TIER_WRITEBACK_SPEC_CHUNK_PAGE_LIMIT"),uint64(high(int64)))),
          maxBytes: int(rnum(cfg,"ZRAM_WRITEBACK_SPEC_MAX_BYTES")),
          maxChunks: int(min(1024'u64,rnum(cfg,"ZRAM_WRITEBACK_CHUNKS_PER_CLASS_MAX"))))
    if idle > uint64(high(int64)) or rnum(cfg,"ZRAM_HOT_AGE_SEC") > uint64(high(int64)):
      return BlockScan(error: "invalid-age")
    scanBlock(cfg["ZRAM_BLOCK_STATE"],int64(lines),int64(uptime),
      int64(rnum(cfg,"ZRAM_HOT_AGE_SEC")),int64(idle),plans,runtimeStopRequested)

  proc runtimeCount(scan: BlockScan, key: PageMetric): uint64 =
    uint64(max(0'i64,scan.stats[key]))

  proc runtimeCold(scan: BlockScan): uint64 =
    for key in [cold_pages,idle_cold_pages,huge_idle_cold_pages,incompressible_cold_pages]:
      result = max(result,runtimeCount(scan,key))

  proc runtimeCompact(cfg: policy.ZramConfig): bool =
    if not renabled(cfg,"ZRAM_COLD_TIER_COMPACT_ENABLE") or not runtimeCpuAllowed(cfg) or not runtimeGuard(cfg): return false
    let path = cfg["ZRAM_RUNTIME_DIR"] / "native-compaction.state"
    let boot = readBootIdentity(cfg["ZRAM_PROCFS_ROOT"] / "sys/kernel/random/boot_id")
    if boot.len == 0: return false
    let saved = privateStateRead(path,256)
    let now = runtimeNow()
    if saved.reason == "ok":
      var fields = initTable[string,string]()
      if not statePairs(saved.text,fields): return false
      if fields.getOrDefault("boot_id") == boot:
        var previous: uint64
        if not unsigned64(fields.getOrDefault("monotonic_sec"),previous) or previous > uint64(now): return false
        if uint64(now) - previous < rnum(cfg,"ZRAM_COMPACT_COOLDOWN_SECONDS"): return false
    elif saved.reason != "missing": return false
    let allocator = readAllocator(cfg["ZRAM_DEBUGFS_ROOT"] / "zsmalloc" / cfg["ZRAM_SWAP_DEVICE_NAME"] / "classes")
    if not allocator.valid or uint64(allocator.ratio) <
        rnum(cfg,"ZRAM_COMPACT_FREEABLE_RATIO_PERCENT"): return false
    # Record the attempt first, including ambiguous kernel failures. This
    # avoids replaying an unbounded compaction after a crash or failed close.
    if not atomicPrivateState(path,"boot_id=" & boot & "\nmonotonic_sec=" & $uint64(now) & "\n"): return false
    runtimeAttribute(cfg,"compact","1") == 0

  proc runtimeMaintenance(cfg: policy.ZramConfig, state: cint, explicitSpec = ""): RuntimePass =
    result.state = state
    result.reason = "deferred"
    if state notin 0.cint..2.cint or renabled(cfg,"ZRAM_DRY_RUN") or
        not renabled(cfg,"ZRAM_COLD_TIER_ENABLE") or not runtimeGuard(cfg): return
    let capacity = runtimeCapacity(cfg)
    if capacity == 0: return
    let root = cfg["ZRAM_SYSFS"]
    if state == 0:
      if explicitSpec.len > 0 or not renabled(cfg,"ZRAM_IDLE_WRITEBACK_ENABLE"): return
      let fill = runtimeFill(root)
      if not fill.valid or fillPercent(fill) < int(rnum(cfg,"ZRAM_COLD_TIER_MIN_ZRAM_FILL_PCT")): return
    let ledger = state != 0 and renabled(cfg,"ZRAM_COLD_TIER_WRITEBACK_ENABLE") and
      fileExists(root/"writeback") and runtimeRefresh(cfg)
    let budget = if ledger: runtimeBudget(cfg) else: 0'u64
    var io = runtimeIo(cfg,state,budget)
    var work = if state == 0: capacity else: min(capacity,rnum(cfg,"ZRAM_" & runtimeStates[state] & "_WORK_MAX_PAGES"))
    io.pass = min(io.pass,work)
    let ageKey = if state == 0: "ZRAM_IDLE_AGE_SEC" else: "ZRAM_" & runtimeStates[state] & "_IDLE_AGE_SEC"
    let idle = max(rnum(cfg,ageKey), rnum(cfg,"ZRAM_WORKING_SET_MINIMUM_AGE_SEC"))
    if explicitSpec.len == 0 and runtimeAttribute(cfg,"idle",if idle == 0: "all" else: $idle) != 0: return
    let scan = if explicitSpec.len == 0: runtimeScan(cfg,state,idle,io.pass) else: BlockScan()
    if scan.error.len > 0 or scan.unsupported:
      result.reason = if scan.unsupported: "scan-policy-rejected" else: scan.error
      return
    result.scanSampled = explicitSpec.len == 0
    result.scanAvailable = scan.available
    result.scanTruncated = scan.truncated
    result.scanned = scan.scanned
    result.scanStats = scan.stats
    for i, plan in scan.plans:
      result.targeted[i] = plan.selected
      result.emitted[i] = plan.emitted
      result.chunks[i] = plan.chunks.len
      result.specTruncated = result.specTruncated or plan.truncated
      result.specCapped = result.specCapped or plan.capped
    let available = scan.available == 1
    let complete = available and scan.truncated == 0
    let cold = runtimeCold(scan)
    let coldMin = rnum(cfg,"ZRAM_COLD_TIER_MIN_COLD_PAGES")
    if explicitSpec.len == 0 and renabled(cfg,"ZRAM_COLD_TIER_RECOMPRESS_ENABLE"):
      let active = runtimeActiveTiers(cfg)
      var recompressWork = if io.pass > 0: work div 2 else: work
      for tier in 1..3:
        if recompressWork == 0 or not runtimeGuard(cfg) or not runtimeCpuAllowed(cfg): break
        let prefix = "ZRAM_TIER" & $tier
        let priority = rnum(cfg,prefix & "_PRIORITY")
        if not renabled(cfg,prefix & "_ENABLE") or priority notin 1'u64..3'u64 or
            active[int(priority)-1] != cfg[prefix & "_ALGORITHM"]: continue
        let kind = cfg[prefix & "_TYPE"]
        let idx = if kind == "idle": 0 elif kind == "huge_idle": 1 else: 2
        let candidates = if idx == 0: max(runtimeCount(scan,idle_pages),cold)
                         elif idx == 1: runtimeCount(scan,huge_idle_pages) else: runtimeCount(scan,huge_pages)
        let flags = 3 + (if available: 4 else: 0) + (if complete: 8 else: 0)
        let pages = recompressPages(int(state),idx,flags,cold,coldMin,candidates,
          runtimeCount(scan,huge_idle_pages),rnum(cfg,"ZRAM_COLD_TIER_MIN_" & kind.toUpperAscii() & "_PAGES"),
          rnum(cfg,prefix & "_MAX_PAGES_" & runtimeStates[state]),
          rnum(cfg,"ZRAM_COLD_TIER_RECOMPRESS_" & kind.toUpperAscii() & "_MAX_PAGES"),recompressWork)
        if pages == 0: continue
        let spec = "type=" & kind & " priority=" & $priority & " threshold=" & cfg[prefix & "_THRESHOLD_BYTES"] & " max_pages=" & $pages
        if zram_native_recompress_backoff(spec.cstring,runtimeNow(),0) != 0: continue
        let err = runtimeAttribute(cfg,"recompress",spec)
        # Charge attempted pages, not only successful operations.
        recompressWork -= pages
        work -= pages
        if err == 0: result.recompressed += pages
        elif err == EINVAL: discard zram_native_recompress_backoff(spec.cstring,runtimeNow(),1)
        elif err != EAGAIN: break
    if ledger and io.pass > 0 and work > 0:
      let initialPass = io.pass
      io = runtimeIo(cfg,state,runtimeBudget(cfg))
      var remaining = runtimeRemaining(initialPass,io.pass,work)
      if io.batch == 0: remaining = 0
      # Changing the requested page volume cannot constrain the kernel's
      # existing in-flight queue depth. Prove the actual accepted batch limit.
      var appliedBatch = 0'u64
      var requests: seq[string]
      let manual = if explicitSpec.len > 0: explicitSpec else: cfg["ZRAM_MAINTENANCE_PAGE_INDEXES"]
      if manual.len > 0: requests.add(manual)
      if explicitSpec.len == 0 and complete and cold >= coldMin:
        # Preserve incompressible-first order; never use an ambiguous plan.
        for i in [2,1]:
          let name = blockClasses[i]
          let plan = scan.plans[i]
          if not plan.enabled or plan.truncated: continue
          let count = if i == 2: runtimeCount(scan,incompressible_pages) else: runtimeCount(scan,huge_idle_pages)
          if count < rnum(cfg,"ZRAM_COLD_TIER_MIN_" & name.toUpperAscii() & "_PAGES"): continue
          for chunk in plan.chunks: requests.add(chunk)
      let maximum = int(rnum(cfg,"ZRAM_WRITEBACK_SPEC_MAX_BYTES"))
      for request in requests:
        if remaining == 0 or not runtimeGuard(cfg): break
        let fresh = runtimeIo(cfg,state,runtimeBudget(cfg))
        if fresh.pass == 0 or fresh.batch == 0 or (fresh.throttled and not io.throttled): break
        if appliedBatch == 0 or appliedBatch > fresh.batch:
          # A failed write is not evidence that the kernel applied the cap.
          # An independently read positive, already-smaller limit is safe.
          if runtimeAttribute(cfg,"writeback_batch_size",$fresh.batch) != 0:
            let actual = readScalar(root / "writeback_batch_size")
            if not runtimeBatchAccepted(actual,fresh.batch): break
            appliedBatch = actual
          else:
            appliedBatch = readScalar(root / "writeback_batch_size")
            if not runtimeBatchAccepted(appliedBatch,fresh.batch): break
        let bounded = boundedPageSpec(request,capacity,min(remaining,min(fresh.pass,
          rnum(cfg,"ZRAM_COLD_TIER_WRITEBACK_SPEC_CHUNK_PAGE_LIMIT"))),maximum)
        if bounded.pages == 0: continue
        let err = runtimeAttribute(cfg,"writeback",bounded.spec)
        remaining -= bounded.pages
        let accounted = runtimeRefresh(cfg)
        if err == 0: result.written += bounded.pages
        # Never retry an uncertain or partly completed writeback.
        if err != 0 or not accounted: break
    if state == 0 and result.recompressed > 0: result.compacted = runtimeCompact(cfg)
    result.reason = "evaluated"


proc runtimeMaintenanceSelfTest() =
  policy.nvmeHealthSelfTest()
  if fillPercent(FillObservation(valid:true,disk:101,original:50)) != 49 or
      fillPercent(FillObservation(valid:true,disk:101,original:101)) != 100 or
      fillPercent(FillObservation()) != -1:
    raise newException(ValueError,"typed fill observation")
  let a = boundedPageSpec("page_indexes=0-9 page_index=20",32,4,4096)
  if a != ("page_indexes=0-3",4'u64): raise newException(ValueError,"page budget")
  for spec in ["page_indexes=0-9 page_index=8","page_index=32","page_index=1 bad=2",
      "page_indexes=18446744073709551614-18446744073709551615"]:
    if boundedPageSpec(spec,32,1,4096).pages != 0: raise newException(ValueError,"page admission")
  if boundedPageSpec("page_index=1 page_index=2",32,0,4096).pages != 0:
    raise newException(ValueError,"zero page budget")
