# AOT telemetry and typed admission policy for the standalone ZRAM owner.
# The core is directly included in the native controller and diagnostic client.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported zram native target".}

import std/[json, monotimes, os, posix, strutils, tables]

# O_NOFOLLOW is not exported by every Nim POSIX binding. Use the actual
# Linux libc header, never a hard-coded architecture-specific flag value.
var linuxNoFollow {.importc: "O_NOFOLLOW", header: "<fcntl.h>".}: cint

const
  maxAttr = 65536
  maxVmstat = 131072
  maxPsi = 4096

when not defined(zramClient):
  const maxResponse = 16 * 1024 * 1024

type ReadResult = tuple[reason, text: string]

proc readBounded(path: string, limit: int, noFollow = true, privateState = false,
                 secondaryReadback = false): ReadResult =
  let flags = O_RDONLY or O_CLOEXEC or O_NONBLOCK or
              (if noFollow: linuxNoFollow else: 0.cint)
  let fd = posix.open(path.cstring, flags)
  if fd < 0:
    if privateState and osLastError() == OSErrorCode(ENOENT): return ("missing", "")
    return ("unreadable", "")
  var info: Stat
  if fstat(fd, info) != 0 or not S_ISREG(info.st_mode):
    discard posix.close(fd)
    return ("not-regular", "")
  if privateState and (info.st_uid != Uid(0) or info.st_gid != Gid(0) or
      info.st_nlink != 1 or (info.st_mode and Mode(0o7777)) != Mode(0o600) or
      info.st_size <= 0 or info.st_size > limit):
    discard posix.close(fd)
    return ("unsafe-private-state", "")
  var buffer: array[16384, char]
  var text = newStringOfCap(min(limit, 4096))
  var interruptions = 0
  var reason = "ok"
  while text.len <= limit:
    let amount = min(buffer.len, limit + 1 - text.len)
    let count = posix.read(fd, addr buffer[0], amount)
    if count < 0:
      if osLastError() == OSErrorCode(EINTR) and interruptions < 64:
        inc interruptions
        continue
      reason = "read-failed"
      break
    interruptions = 0
    if count == 0: break
    let previous = text.len
    text.setLen(previous + count)
    copyMem(addr text[previous], addr buffer[0], count)
  if privateState and reason == "ok":
    var after: Stat
    if fstat(fd, after) != 0 or after.st_dev != info.st_dev or after.st_ino != info.st_ino or
        after.st_size != info.st_size or after.st_size != text.len or
        after.st_uid != info.st_uid or after.st_gid != info.st_gid or
        after.st_mode != info.st_mode or after.st_nlink != 1 or
        after.st_mtim.tv_sec != info.st_mtim.tv_sec or after.st_mtim.tv_nsec != info.st_mtim.tv_nsec or
        after.st_ctim.tv_sec != info.st_ctim.tv_sec or after.st_ctim.tv_nsec != info.st_ctim.tv_nsec:
      reason = "changed-private-state"
  if posix.close(fd) != 0 and reason == "ok": reason = "close-failed"
  if reason != "ok": return (reason, "")
  if text.len > limit: return ("oversized", "")
  if '\0' in text:
    if privateState or not secondaryReadback or path.extractFilename != "recomp_algorithm":
      return ("malformed", "")
    try: text = policy.normalizeSecondaryReadback(text)
    except ValueError: return ("malformed", "")
  ("ok", text)

# Token ranges are half-open offsets into a bounded input buffer. Avoid
# allocating substrings or token arrays for every procfs line/PSI field.
type TokenSpan = tuple[first, last: int]

proc nextField(text: string, cursor: var int, limit: int): TokenSpan =
  while cursor < limit and text[cursor] in Whitespace: inc cursor
  result.first = cursor
  while cursor < limit and text[cursor] notin Whitespace: inc cursor
  result.last = cursor

proc spanEquals(text: string, span: TokenSpan, value: string): bool =
  if span.last - span.first != value.len: return false
  for i in 0..<value.len:
    if text[span.first + i] != value[i]: return false
  true

proc spanStarts(text: string, span: TokenSpan, value: string): bool =
  if span.last - span.first < value.len: return false
  spanEquals(text, (span.first, span.first + value.len), value)

proc uintSpan(text: string, span: TokenSpan, output: var int64): bool =
  if span.last - span.first notin 1..20: return false
  output = 0
  for i in span.first..<span.last:
    let ch = text[i]
    if ch notin {'0'..'9'}: return false
    let digit = int64(ord(ch) - ord('0'))
    if output > (high(int64) - digit) div 10: return false
    output = output * 10 + digit
  true

proc decimalUInt(value: string, output: var int64): bool =
  uintSpan(value, (0, value.len), output)

proc decimalSpan(text: string, span: TokenSpan, output: var int64, strict = false): bool =
  var dot = span.first
  while dot < span.last and text[dot] != '.': inc dot
  if strict and dot - span.first > 3: return false
  var whole: int64
  if not uintSpan(text, (span.first, dot), whole): return false
  if whole > (high(int64) - 999999) div 1000000: return false
  var fraction: int64 = 0
  if dot < span.last:
    let digits = span.last - dot - 1
    if digits == 0 or (strict and digits > 6): return false
    for i in 0..<digits:
      let ch = text[dot + 1 + i]
      if ch notin {'0'..'9'}: return false
      if i < 6: fraction = fraction * 10 + int64(ord(ch) - ord('0'))
    var padding = min(6, digits)
    while padding < 6:
      fraction *= 10
      inc padding
  output = whole * 1000000 + fraction
  true

proc decimalUnits(value: string, output: var int64, strict = false): bool =
  decimalSpan(value, (0, value.len), output, strict)

proc boundedLines(text: string, limit: int): bool =
  var count = 0
  for ch in text:
    inc count
    if count > limit: return false
    if ch == '\n': count = 0
  true

# Fixed-size internal sample. Missing/ambiguous evidence is -1; no
# JSON objects or serialization are needed for the live controller.
type
  BasicPair = object
    first, second: int64
    reason: string

proc readBasic(kind, path: string): BasicPair =
  result = BasicPair(first: -1, second: -1)
  let sample = readBounded(path, maxAttr)
  if sample.reason == "unreadable": return
  if sample.reason != "ok":
    result.reason = sample.reason
    return
  if not boundedLines(sample.text, 4096):
    result.reason = "line-too-long"
    return
  var seen: array[2, bool]
  var values = [-1'i64, -1'i64]
  var ambiguous = false
  var lineStart = 0
  while lineStart < sample.text.len:
    let newline = sample.text.find('\n', lineStart)
    let lineEnd = if newline < 0: sample.text.len else: newline
    var cursor = lineStart
    lineStart = lineEnd + 1
    if cursor == lineEnd or sample.text[cursor] in Whitespace: continue
    let name = nextField(sample.text, cursor, lineEnd)
    let slot = if kind == "pressure":
                 (if spanEquals(sample.text, name, "some"): 0
                  elif spanEquals(sample.text, name, "full"): 1 else: -1)
               else:
                 (if spanEquals(sample.text, name, "MemAvailable:"): 0
                  elif spanEquals(sample.text, name, "MemTotal:"): 1 else: -1)
    if slot < 0: continue
    if seen[slot]:
      ambiguous = true
      break
    seen[slot] = true
    if kind == "pressure":
      var found = false
      while cursor < lineEnd:
        let field = nextField(sample.text, cursor, lineEnd)
        if not spanStarts(sample.text, field, "avg10="): continue
        var units: int64
        if found or not decimalSpan(sample.text, (field.first + 6, field.last), units) or units > 100000000:
          ambiguous = true
          break
        values[slot] = units
        found = true
      if ambiguous: break
    else:
      let field = nextField(sample.text, cursor, lineEnd)
      let unit = nextField(sample.text, cursor, lineEnd)
      let extra = nextField(sample.text, cursor, lineEnd)
      var kib: int64
      if extra.first == extra.last and spanEquals(sample.text, unit, "kB") and
          uintSpan(sample.text, field, kib) and kib <= high(int64) div 1024:
        values[slot] = kib * 1024
  if values[0] >= 0 and values[1] >= 0:
    if (kind == "pressure" and values[1] > values[0]) or
        (kind == "meminfo" and (values[1] <= 0 or values[0] > values[1])):
      ambiguous = true
  if not ambiguous:
    result.first = values[0]
    result.second = values[1]

# The read-only client shares parsers, metrics and pure self-tests, not the
# daemon's pressure admission, reactor, checkpoint or sysfs mutation code.
when not defined(zramClient):
  proc zram_native_pressure_set(root: cstring, cpu, io: cint,
      available, total, memorySome, memoryFull, cpuSome, cpuFull, ioSome, ioFull: ptr int64): cint =
    let outputs = [available, total, memorySome, memoryFull, cpuSome, cpuFull, ioSome, ioFull]
    for output in outputs:
      if output == nil: return 2
      output[] = -1
    if root == nil or cpu notin [0.cint, 1.cint] or io notin [0.cint, 1.cint]: return 2
    try:
      let prefix = ($root).strip(leading = false, chars = {'/'})
      var values: array[8, int64]
      for i in 0..<4:
        let enabled = i < 2 or (i == 2 and cpu == 1) or (i == 3 and io == 1)
        if not enabled:
          values[i * 2] = -1
          values[i * 2 + 1] = -1
          continue
        let sample = case i
          of 0: readBasic("meminfo", prefix & "/meminfo")
          of 1: readBasic("pressure", prefix & "/pressure/memory")
          of 2: readBasic("pressure", prefix & "/pressure/cpu")
          else: readBasic("pressure", prefix & "/pressure/io")
        if sample.reason.len != 0: return 1
        values[i * 2] = sample.first
        values[i * 2 + 1] = sample.second
      for i in 0..<8: outputs[i][] = values[i]
      return 0
    except CatchableError:
      return 2


  # Production scheduling policy. State numbers: normal, elevated, critical,
  # recovery, degraded. The existing lock and device writer remain the caller;
  # there is no second process or mutable global scheduler state.
  # Result bits: run=1, recovered=2, degraded=4, tune=8.
  # A negative time is absent. A negative delay means no special deadline.

proc zram_native_observe(observed, tuning: cint, now, lastPass, emergencyLast: cdouble,
    pressureCooldown, emergencyCooldown, hysteresis, entryDwell, minimumDwell, jitter: cint,
    lastState: ptr cint, normalSince, candidateSince, delay: ptr cdouble): cint =
  if lastState == nil or normalSince == nil or candidateSince == nil or delay == nil: return -1
  delay[] = -1
  if observed < 0 or observed > 4 or tuning < 0 or tuning > 4 or lastState[] < 0 or lastState[] > 4:
    return -1
  if not (now >= 0 and now <= 1.0e12): return -1
  for value in [lastPass, emergencyLast, normalSince[], candidateSince[]]:
    if not (value >= -1 and value <= now): return -1
  for value in [pressureCooldown, emergencyCooldown, hysteresis, entryDwell, minimumDwell]:
    if value < 0 or value > 86400: return -1
  if jitter < 0 or jitter > 100: return -1
  let state = observed
  if state == 4:
    lastState[] = 4
    normalSince[] = -1
    candidateSince[] = -1
    return (if tuning == 0: 4.cint else: 12.cint)
  if state == 0 or state == 3:
    candidateSince[] = -1
    if normalSince[] < 0: normalSince[] = now
    let age = now - normalSince[]
    result = if tuning == 0: 0.cint else: 8.cint
    if lastState[] != 0 and lastState[] != 3:
      if age >= cdouble(hysteresis):
        lastState[] = 3
        result = result or 2
      else:
        delay[] = cdouble(hysteresis) - age
    if lastState[] == 3:
      if age >= cdouble(minimumDwell):
        lastState[] = 0
      else:
        delay[] = cdouble(minimumDwell) - age
    return
  normalSince[] = -1
  if candidateSince[] < 0: candidateSince[] = now
  result = if tuning == state: 0.cint else: 8.cint
  let age = now - candidateSince[]
  if age < cdouble(entryDwell):
    delay[] = cdouble(entryDwell) - age
    return
  let base = if state == 2: emergencyCooldown else: pressureCooldown
  # Preserve bounded phase jitter, with a monotonic deadline for the next
  # sample. No RNG state, allocations, or sleeps on the policy hot path.
  let phase = int64(now * 1000) mod 2001
  let offset = cdouble(phase - 1000) * cdouble(jitter) / 1000.0
  let cooldown = if base == 0 or jitter == 0: cdouble(base)
                 else: cdouble(max(1, int(cdouble(base) * (1.0 + offset / 100.0))))
  let rank = if lastState[] in [1.cint, 2.cint]: lastState[] else: 0.cint
  var waitFor = if lastPass < 0 or state > rank: 0.0 else: max(0.0, cooldown - (now - lastPass))
  if state == 2 and emergencyLast >= 0:
    waitFor = max(waitFor, cdouble(emergencyCooldown) - (now - emergencyLast))
  if waitFor <= 0:
    result = result or 1
    # The caller records completion after the synchronous operation; never
    # spin while a control request or actual work owns this event.
    delay[] = max(1.0, cdouble(base))
  else:
    delay[] = waitFor

type AllocatorObservation = object
  valid: bool
  reason: string
  total, freeable, ratio: int64

proc readAllocator(path: string): AllocatorObservation =
  let sample = readBounded(path, maxAttr)
  if sample.reason != "ok": return AllocatorObservation(reason: sample.reason)
  let invalid = AllocatorObservation(reason: "malformed")
  if not boundedLines(sample.text, 4096): return invalid
  var header: seq[string]
  var sums: seq[int64]
  var lastClass = -1'i64
  var totalSeen = false
  var pages, freeable: int64
  for line in sample.text.splitLines():
    let row = line.splitWhitespace()
    if row.len == 0: continue
    if totalSeen: return invalid
    if header.len == 0:
      if row.len < 8 or row.len > 32 or row[0] != "class" or row[1] != "size":
        return invalid
      if row[row.len-5..^1] != @["obj_allocated", "obj_used", "pages_used", "pages_per_zspage", "freeable"]:
        return invalid
      header = row
      sums = newSeq[int64](header.len - 2)
      continue
    let isTotal = row[0] == "Total"
    if isTotal:
      if row.len != header.len - 2 or lastClass < 0: return invalid
    elif row.len != header.len:
      return invalid
    for i in (if isTotal: 1 else: 0)..<row.len:
      var n: int64
      if not decimalUInt(row[i], n): return invalid
      if not isTotal and i == 0:
        if n <= lastClass or n > 65535: return invalid
        lastClass = n
      elif isTotal:
        if n != sums[i]: return invalid
      elif i >= 2 and i != row.len - 2:
        # The kernel's Total row omits class size and pages_per_zspage.
        # All remaining columns are sums of the emitted class snapshots.
        let column = if i == row.len - 1: i - 2 else: i - 1
        if n > high(int64) - sums[column]: return invalid
        sums[column] += n
    if isTotal:
      pages = sums[^2]
      freeable = sums[^1]
      totalSeen = true
  if not totalSeen or pages <= 0 or pages > high(int64) div 100 or freeable > pages:
    return invalid
  AllocatorObservation(valid: true, reason: "ok", total: pages,
    freeable: freeable, ratio: (freeable * 100) div pages)

proc validName(text: string; span: TokenSpan): bool =
  if span.first == span.last: return false
  for i in span.first..<span.last:
    if text[i] notin {'a'..'z', '0'..'9', '_'}: return false
  return true

const vmRequired = ["workingset_refault_anon", "workingset_refault_file",
                    "workingset_activate_anon", "workingset_activate_file",
                    "allocstall", "compaction_stall"]
type VmSample = tuple[reason: string, counters: Table[string, int64]]

proc readVmstat(path: string): VmSample =
  let sample = readBounded(path, maxVmstat)
  if sample.reason != "ok":
    return (sample.reason, initTable[string, int64]())
  const extra = ["pswpin", "pswpout", "compact_stall"]
  var counters = initTable[string, int64](16)
  # vmstat contains many unrelated counters. Scan the bounded buffer once;
  # allocate names only for admitted counters, never a line or token array.
  var lineStart=0
  while lineStart<sample.text.len:
    let newline=sample.text.find('\n',lineStart)
    let lineEnd=if newline<0:sample.text.len else:newline
    var cursor=lineStart
    lineStart=if newline<0:sample.text.len else:newline+1
    if lineEnd-cursor notin 1..512 or sample.text[cursor] in Whitespace:continue
    let nameSpan=nextField(sample.text,cursor,lineEnd)
    if not validName(sample.text,nameSpan):continue
    var name=""
    for key in vmRequired:
      if spanEquals(sample.text,nameSpan,key):
        name=key
        break
    if name.len==0:
      for key in extra:
        if spanEquals(sample.text,nameSpan,key):
          name=key
          break
    if name.len==0:
      if nameSpan.last-nameSpan.first<=11 or not spanStarts(sample.text,nameSpan,"allocstall_"):
        continue
      name=sample.text[nameSpan.first..<nameSpan.last]
    if counters.hasKey(name): return ("duplicate", initTable[string, int64]())
    let valueSpan=nextField(sample.text,cursor,lineEnd)
    var value:int64
    if not uintSpan(sample.text,valueSpan,value) or
        nextField(sample.text,cursor,lineEnd).first!=lineEnd:
      return ("malformed", initTable[string, int64]())
    counters[name]=value
  if not counters.hasKey("allocstall"):
    var total: int64 = 0
    var found = false
    for name, value in counters.pairs:
      if name.startsWith("allocstall_"):
        if value > high(int64) - total:
          return ("counter-overflow", initTable[string, int64]())
        total += value
        found = true
    if found: counters["allocstall"] = total
  if not counters.hasKey("compaction_stall") and counters.hasKey("compact_stall"):
    counters["compaction_stall"] = counters["compact_stall"]
  ("ok", counters)

when not defined(zramClient):
  # Keep the admission baseline independent of diagnostic/status snapshots.
  # Counter reset, missing data or the first observation require a new baseline.
  # All swap counters are kernel pages; only the ratio is used here.
  var
    guardPath: string
    guardBaseline: array[8, int64]
    guardTime = -1.0
    guardHoldUntil = -1.0
    guardMask: cint = 1


proc fractionFloor(value: uint64, percent: cint): uint64 =
  (value div 100) * uint64(percent) + ((value mod 100) * uint64(percent)) div 100

# Exact ceil(100*available/total), without multiplying a memory byte
# counter by 100. At most seven bounded comparisons.
proc availablePercent(available, total: int64): cint =
  if available < 0 or total <= 0 or available > total: return -1
  var lo = 0.cint
  var hi = 100.cint
  while lo < hi:
    let mid = (lo + hi) div 2
    if uint64(available) <= fractionFloor(uint64(total), mid): hi = mid
    else: lo = mid + 1
  lo

proc validPsi(some, full: int64): bool =
  some >= 0 and some <= 100000000 and full >= 0 and full <= some

# State codes match the typed controller contract. CPU and I/O PSI are
# constraints on relief work; they do not prove memory pressure by themselves.
# The reason mask is stable, allowing diagnostics without JSON or callbacks.
proc zram_native_classify_pressure(available, total, some, full, cpuSome, cpuFull,
    ioSome, ioFull: int64, pressurePct, emergencyPct: cint,
    pressureSome, pressureFull, emergencySome, emergencyFull, minimumFree,
    cpuThreshold, cpuFullThreshold, ioThreshold, ioFullThreshold: uint64,
    requireCpu, requireIo: cint, percent, reasons: ptr cint): cint =
  if percent == nil or reasons == nil: return -1
  percent[] = -1
  reasons[] = 0
  if pressurePct < 0 or pressurePct > 100 or emergencyPct < 0 or emergencyPct > pressurePct or
      requireCpu notin [0.cint, 1.cint] or requireIo notin [0.cint, 1.cint]: return -1
  for threshold in [pressureSome, pressureFull, emergencySome, emergencyFull,
                    cpuThreshold, cpuFullThreshold, ioThreshold, ioFullThreshold]:
    if threshold > 100000000'u64: return -1
  let pct = availablePercent(available, total)
  percent[] = pct
  if pct < 0 or not validPsi(some, full) or
      (requireCpu == 1 and not validPsi(cpuSome, cpuFull)) or
      (requireIo == 1 and not validPsi(ioSome, ioFull)): return 4
  var mask = 0.cint
  if pct <= emergencyPct: mask = mask or 1
  if uint64(some) >= emergencySome: mask = mask or 2
  if uint64(full) >= emergencyFull: mask = mask or 4
  if mask != 0:
    reasons[] = mask
    return 2
  if pct <= pressurePct: mask = mask or 1
  if uint64(some) >= pressureSome: mask = mask or 2
  if uint64(full) >= pressureFull: mask = mask or 4
  if minimumFree > 0 and uint64(available) <= minimumFree: mask = mask or 8
  if mask == 0: return 0
  if requireCpu == 1:
    if uint64(cpuSome) >= cpuThreshold: mask = mask or 16
    if uint64(cpuFull) >= cpuFullThreshold: mask = mask or 32
  if requireIo == 1:
    if uint64(ioSome) >= ioThreshold: mask = mask or 64
    if uint64(ioFull) >= ioFullThreshold: mask = mask or 128
  reasons[] = mask
  1

# Budget counters are 4 KiB backing-write units, not kernel page indexes.
# Never add an untrusted counter to a limit: subtraction is saturating.
proc remainingWear(limit, used, pending: uint64): uint64 =
  if used >= limit or pending >= limit - used: return 0
  limit - used - pending

proc zram_native_wear_allowance(kernel, reserve, dailyLimit, dailyUsed,
    rollingLimit, rollingUsed, lifetimeLimit, lifetimeUsed, pending: uint64,
    kernelEnabled, healthPercent, unitsPerPage: cint): uint64 =
  if kernelEnabled notin [0.cint, 1.cint] or healthPercent < 1 or healthPercent > 100 or
      unitsPerPage notin [1.cint, 2.cint, 4.cint, 8.cint, 16.cint]: return 0
  var allowed = min(remainingWear(fractionFloor(dailyLimit, healthPercent), dailyUsed, pending),
                    remainingWear(fractionFloor(rollingLimit, healthPercent), rollingUsed, pending))
  if lifetimeLimit != 0:
    allowed = min(allowed, remainingWear(lifetimeLimit, lifetimeUsed, pending))
  if kernelEnabled == 1: allowed = min(allowed, remainingWear(kernel, reserve, 0))
  allowed div uint64(unitsPerPage)

# Media: unknown=0, eMMC=1, SSD=2, NVMe=3, rotational=4.
# Gate: required=0, advisory=1, none=2. Health: missing=-1, failed=0, good=1.
# eMMC EXT_CSD pre-EOL and lifetime estimates are optional, not NAND counters.
proc zram_native_media_factor(media, gate, health, eol, lifeA, lifeB: cint): cint =
  if media < 0 or media > 4 or gate < 0 or gate > 2 or health < -1 or health > 1 or
      eol < -1 or eol > 3 or lifeA < -1 or lifeA > 11 or lifeB < -1 or lifeB > 11: return 0
  # Missing NVMe health is explicitly allowed at full configured budget;
  # verified failure is still evidence. Optional SMART endurance tiers are
  # applied by the standalone controller to the boot-bound health sample.
  if media == 3: return (if health == 0: 0.cint else: 100.cint)
  if health == 0: return 0
  if media == 1:
    let life = max(lifeA, lifeB)
    if eol == 3 or life == 11: return 0
    if eol == 2 or life == 10: return 25
    if eol != 1 or life <= 0:
      return (if gate == 0: 0.cint else: 25.cint)
    if life >= 8: return 50
    return 100
  if health == 1 or media == 4 or gate == 2: return 100
  if gate == 0: return 0
  return 50

# Durable wear accounting. The native writer and diagnostic client share
# one root-owned, boot-bound ledger format.
# The native single writer must hold the existing lifecycle lock.
type
  WearDay = object
    date: string
    ordinal: int
    pages: uint64
  WearLedger = object
    identity, boot, date: string
    daily, rolling, lifetime, last, generation: uint64
    count: int
    history: array[7, WearDay]

var linuxDirectory {.importc: "O_DIRECTORY", header: "<fcntl.h>".}: cint
proc cMkstemp(path: cstring): cint {.importc: "mkstemp", header: "<stdlib.h>".}
proc cRename(source, destination: cstring): cint {.importc: "rename", header: "<stdio.h>".}

proc safeStatePath(path: string): bool =
  if path.len < 2 or path.len > 4096 or path[0] != '/': return false
  for ch in path:
    if ch notin {'a'..'z','A'..'Z','0'..'9','/','_','.',':','+','-'}: return false
  for part in path.split('/')[1..^1]:
    if part.len == 0 or part in [".", ".."]: return false
  true

proc safeStateParent(path: string): bool =
  if not safeStatePath(path): return false
  var info: Stat
  lstat(path.parentDir.cstring, info) == 0 and S_ISDIR(info.st_mode) and
    info.st_uid == Uid(0) and info.st_gid == Gid(0) and
    (info.st_mode and Mode(0o022)) == Mode(0)

proc privateStateRead(path: string, maximum: int): ReadResult =
  if not safeStateParent(path): return ("unsafe-parent", "")
  readBounded(path, maximum, true, true)

proc atomicPrivateState(path, text: string): bool =
  if not safeStateParent(path) or text.len == 0 or text.len > 16384: return false
  var existing: Stat
  if lstat(path.cstring, existing) == 0:
    if not S_ISREG(existing.st_mode) or existing.st_uid != Uid(0) or
        existing.st_gid != Gid(0) or existing.st_nlink != 1 or
        (existing.st_mode and Mode(0o7777)) != Mode(0o600): return false
  elif osLastError() != OSErrorCode(ENOENT): return false
  let dirfd = posix.open(path.parentDir.cstring, O_RDONLY or O_CLOEXEC or linuxDirectory or linuxNoFollow)
  if dirfd < 0: return false
  defer: discard posix.close(dirfd)
  var parent: Stat
  if fstat(dirfd, parent) != 0 or not S_ISDIR(parent.st_mode) or
      parent.st_uid != Uid(0) or parent.st_gid != Gid(0) or
      (parent.st_mode and Mode(0o022)) != Mode(0): return false
  var temporary = path.parentDir / ("." & path.extractFilename & ".XXXXXX")
  var fd = cMkstemp(cast[cstring](addr temporary[0]))
  if fd < 0: return false
  var installed = false
  defer:
    if fd >= 0: discard posix.close(fd)
    if not installed: discard posix.unlink(temporary.cstring)
  if fcntl(fd, F_SETFD, FD_CLOEXEC) < 0 or fchmod(fd, Mode(0o600)) != 0: return false
  var offset = 0
  var interruptions = 0
  while offset < text.len:
    let amount = posix.write(fd, unsafeAddr text[offset], text.len - offset)
    if amount < 0 and osLastError() == OSErrorCode(EINTR) and interruptions < 64:
      inc interruptions
      continue
    if amount <= 0: return false
    interruptions = 0
    offset += amount
  if fsync(fd) != 0: return false
  let closed = posix.close(fd)
  fd = -1
  if closed != 0 or cRename(temporary.cstring, path.cstring) != 0: return false
  installed = true
  fsync(dirfd) == 0

proc unsigned64(value: string, output: var uint64): bool =
  if value.len notin 1..20: return false
  output = 0
  for ch in value:
    if ch notin {'0'..'9'}: return false
    let digit = uint64(ord(ch) - ord('0'))
    if output > (high(uint64) - digit) div 10: return false
    output = output * 10 + digit
  true

# Positive optional caps are absent when zero. A zero primary ceiling
# never becomes permission to perform work.
proc zram_native_limit(primary, target, queue, rotational, io: uint64): uint64 =
  result = primary
  for cap in [target, queue, rotational, io]:
    if cap > 0: result = min(result, cap)

# Runtime-only mutation. Setup/reset/backing-device attachment remain outside
# this boundary. Do not create/truncate files or follow a replaced attribute.
# A short write or failed close is uncertain and must not be replayed.
proc recompressPages(state, kind, flags: int, cold, coldMin, candidates, hugeIdle,
    minimum, tierLimit, classLimit, remaining: uint64): uint64 =
  # Flags: tier enabled=1, active kernel slot=2, block stream available=4,
  # complete authoritative scan=8. Missing debugfs permits bounded relief,
  # never ordinary idle work. A truncated scan is not negative evidence.
  if state notin 0..2 or kind notin 0..2 or flags notin 0..15 or
      (flags and 3) != 3 or tierLimit == 0 or classLimit == 0: return 0
  let available = (flags and 4) != 0
  let authoritative = (flags and 8) != 0
  if authoritative and not available: return 0
  if not available and state == 0: return 0
  if authoritative:
    if cold < coldMin: return 0
    let eligible = if kind == 2:
        (if candidates >= hugeIdle: candidates - hugeIdle else: 0'u64)
      else: candidates
    if eligible < minimum: return 0
  min(min(tierLimit, classLimit), remaining)

# A rejected selector is keyed by the actual registered priority and selector
# grammar rather than by a changing page count. At most three active slots.
when not defined(zramClient):
  type RecompressBackoff = object
    selector: string
    untilMs: int64
  var recompressBackoff: array[3, RecompressBackoff]

  proc parseRecompressSpec(spec: string, priority: var int, selector: var string): bool =
    let words = spec.splitWhitespace()
    if words.len != 4 or spec != words.join(" "): return false
    if words[0] notin ["type=idle", "type=huge_idle", "type=huge"]: return false
    if not words[1].startsWith("priority=") or not words[2].startsWith("threshold=") or
        not words[3].startsWith("max_pages="): return false
    var p, threshold, pages: uint64
    if not unsigned64(words[1][9..^1], p) or p notin 1'u64..3'u64 or
        not unsigned64(words[2][10..^1], threshold) or threshold == 0 or
        not unsigned64(words[3][10..^1], pages) or pages == 0: return false
    priority = int(p) - 1
    selector = words[0] & " " & words[1] & " " & words[2]
    true


proc nativePageSpec(data: string): bool =
  let words = data.splitWhitespace()
  if words.len == 0 or data != words.join(" "): return false
  var total: uint64
  for word in words:
    var low, upper: uint64
    if word.startsWith("page_index="):
      if not unsigned64(word[11..^1], low) or total == high(uint64): return false
      inc total
    elif word.startsWith("page_indexes="):
      let pieces = word[13..^1].split('-')
      if pieces.len != 2 or not unsigned64(pieces[0], low) or
          not unsigned64(pieces[1], upper) or low > upper: return false
      let span = upper - low
      if span >= high(uint64) - total: return false
      total += span + 1
    else: return false
  total > 0

when not defined(zramClient):
  proc zram_native_recompress_backoff(value: cstring, now: cdouble, reject: cint): cint =
    if value == nil or not (now >= 0 and now <= 1.0e12) or reject notin [0.cint, 1.cint]:
      return -1
    try:
      var index: int
      var selector: string
      if not parseRecompressSpec($value, index, selector): return -1
      let stamp = int64(now * 1000)
      if reject == 1:
        recompressBackoff[index] = RecompressBackoff(selector: selector, untilMs: stamp + 600000)
        return 1
      let previous = recompressBackoff[index]
      if previous.selector == selector and stamp < previous.untilMs: return 1
      if stamp >= previous.untilMs:
        recompressBackoff[index] = RecompressBackoff()
      return 0
    except CatchableError:
      return -1

  proc zram_native_write(root, leaf, value: cstring): cint =
    if root == nil or leaf == nil or value == nil: return EINVAL
    try:
      let base = $root
      let name = $leaf
      let data = $value
      if not safeStatePath(base) or base.parentDir.extractFilename != "block": return EINVAL
      let device = base.extractFilename
      if not device.startsWith("zram") or device.len < 5: return EINVAL
      for ch in device[4..^1]:
        if ch notin {'0'..'9'}: return EINVAL
      if name notin ["idle", "recompress", "writeback", "compact", "writeback_batch_size"]:
        return EINVAL
      if data.len == 0 or data.len > maxAttr: return EINVAL
      for ch in data:
        if ch notin {'a'..'z','A'..'Z','0'..'9','_','=', '-', ' '}: return EINVAL
      var number: uint64
      case name
      of "idle":
        if data != "all" and not unsigned64(data, number): return EINVAL
      of "compact":
        if data != "1": return EINVAL
      of "writeback_batch_size":
        if not unsigned64(data, number) or number == 0: return EINVAL
      of "recompress":
        var priority: int
        var selector: string
        if not parseRecompressSpec(data, priority, selector): return EINVAL
      of "writeback":
        if not nativePageSpec(data): return EINVAL
      else: return EINVAL
      let path = base / name
      let fd = posix.open(path.cstring, O_WRONLY or O_CLOEXEC or O_NONBLOCK or linuxNoFollow)
      if fd < 0: return cint(osLastError())
      var info: Stat
      if fstat(fd, info) != 0 or not S_ISREG(info.st_mode):
        discard posix.close(fd)
        return EINVAL
      let payload = data & "\n"
      let count = posix.write(fd, unsafeAddr payload[0], payload.len)
      let err = if count < 0: cint(osLastError()) elif count != payload.len: EIO else: 0.cint
      let closed = posix.close(fd)
      if closed != 0: return EIO
      return err
    except CatchableError:
      return EIO


proc addWear(value: var uint64, delta: uint64): bool =
  if delta > high(uint64) - value: return false
  value += delta
  true

proc dateOrdinal(date: string): int =
  # Validate actual Gregorian dates, rather than only the string shape.
  if date.len != 10 or date[4] != '-' or date[7] != '-': return -1
  var year, month, day: int64
  if not uintSpan(date, (0, 4), year) or not uintSpan(date, (5, 7), month) or
      not uintSpan(date, (8, 10), day): return -1
  if year notin 2000'i64..2099'i64 or month notin 1'i64..12'i64 or day < 1: return -1
  let leap = year mod 4 == 0
  var months = [31, 28, 31, 30, 31, 30, 31, 31, 30, 31, 30, 31]
  if leap: months[1] = 29
  if day > int64(months[int(month)-1]): return -1
  result = int((year - 2000) * 365 + (year - 2000 + 3) div 4 + day - 1)
  for i in 0..<int(month)-1: result += months[i]

proc uuidToken(value: string, boot = false): bool =
  if boot:
    if value.len != 36: return false
    for i, ch in value:
      if i in [8, 13, 18, 23]:
        if ch != '-': return false
      elif ch notin {'0'..'9','a'..'f','A'..'F'}: return false
    return true
  if value.len notin 8..64: return false
  var hex = false
  for ch in value:
    if ch notin {'0'..'9','a'..'f','A'..'F','-'}: return false
    if ch != '-': hex = true
  hex

proc stableWearIdentity(value: string): string =
  if value.startsWith("partuuid-v2:"):
    let uuid = value[12..^1]
    if uuidToken(uuid): return "partuuid-v2:" & uuid.toLowerAscii()
    return ""
  return ""

proc statePairs(text: string, values: var Table[string, string]): bool =
  if text.len == 0 or text[^1] != '\n': return false
  for line in text.splitLines():
    if line.len == 0: continue
    if line.len > 1024 or values.len >= 64: return false
    let splitAt = line.find('=')
    if splitAt <= 0: return false
    let key = line[0..<splitAt]
    for ch in key:
      if ch notin {'a'..'z','A'..'Z','0'..'9','_'}: return false
    if values.hasKey(key): return false
    let value = line[splitAt+1..^1]
    for ch in value:
      if ch < ' ' or ch == '\x7f': return false
    values[key] = value
  true

proc readWearIdentity(path, rawPath: string): string =
  if not safeStatePath(rawPath) or not rawPath.parentDir.endsWith("/disk/by-partuuid"): return ""
  let uuid = rawPath.extractFilename.toLowerAscii()
  if not uuidToken(uuid): return ""
  let sample = privateStateRead(path, 4096)
  if sample.reason != "ok": return ""
  var fields = initTable[string, string]()
  if not statePairs(sample.text, fields): return ""
  if fields.getOrDefault("identity_schema_version") != "1" or
      fields.getOrDefault("dedicated_evidence") != "installer-partman-dedicated" or
      fields.getOrDefault("ownership_generation") != "1" or
      fields.getOrDefault("raw_path") != rawPath or
      fields.getOrDefault("raw_partuuid").toLowerAscii() != uuid: return ""
  "partuuid-v2:" & uuid

# Revalidate the live device-mapper topology before admitting backing I/O.
# This is intentionally metadata-only: no block-device opens, ioctls, key
# material, external processes or mapper creation in the controller.
proc singleLink(directory, expected: string): bool =
  if not dirExists(directory): return false
  var seen = false
  for kind, path in walkDir(directory, relative = true):
    if seen or kind notin {pcLinkToDir, pcLinkToFile} or path != expected: return false
    seen = true
  seen

proc attrEquals(path, expected: string): bool =
  let sample = readBounded(path, 4096)
  sample.reason == "ok" and sample.text.strip() == expected

proc zram_native_verify_attachment(marker, raw, mapper, mapperName, sysRoot,
    zramRoot: cstring): cint =
  if marker == nil or raw == nil or mapper == nil or mapperName == nil or
      sysRoot == nil or zramRoot == nil: return 0
  try:
    let rawPath = $raw
    let mapperPath = $mapper
    let name = $mapperName
    let root = $sysRoot
    let zroot = $zramRoot
    if not safeStatePath(rawPath) or not safeStatePath(mapperPath) or
        not safeStatePath(root) or not safeStatePath(zroot) or
        zroot.parentDir != root / "block" or
        mapperPath.extractFilename != name or mapperPath.parentDir.extractFilename != "mapper":
      return 0
    if name.len notin 1..127: return 0
    for ch in name:
      if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','.','+'}: return 0
    # One bounded ownership snapshot is sufficient. Do not reread the
    # marker between identity and mapper validation.
    if not rawPath.parentDir.endsWith("/disk/by-partuuid") or
        not uuidToken(rawPath.extractFilename.toLowerAscii()): return 0
    let saved = privateStateRead($marker, 4096)
    if saved.reason != "ok": return 0
    var fields = initTable[string, string]()
    if not statePairs(saved.text, fields) or
        fields.getOrDefault("raw_path") != rawPath or
        fields.getOrDefault("raw_partuuid").toLowerAscii() != rawPath.extractFilename.toLowerAscii() or
        fields.getOrDefault("mapper_name") != name or
        fields.getOrDefault("mapper_path") != mapperPath or
        fields.getOrDefault("dedicated_evidence") != "installer-partman-dedicated" or
        fields.getOrDefault("identity_schema_version") != "1" or
        fields.getOrDefault("ownership_generation") != "1": return 0
    var rawInfo, mapperInfo, attachedInfo: Stat
    if stat(rawPath.cstring, rawInfo) != 0 or not S_ISBLK(rawInfo.st_mode) or
        stat(mapperPath.cstring, mapperInfo) != 0 or not S_ISBLK(mapperInfo.st_mode) or
        rawInfo.st_rdev == mapperInfo.st_rdev: return 0
    let rawNode = expandFilename(rawPath).extractFilename
    let dmNode = expandFilename(mapperPath).extractFilename
    if rawNode.len == 0 or not dmNode.startsWith("dm-") or dmNode.len <= 3: return 0
    for ch in dmNode[3..^1]:
      if ch notin {'0'..'9'}: return 0
    let rawSys = root / "class" / "block" / rawNode
    let dmSys = root / "class" / "block" / dmNode
    # Bind the resolved sysfs nodes to the very device numbers inspected
    # above; names alone cannot prove identity after device renumbering.
    proc deviceNumber(info: Stat): string =
      let value = uint64(info.st_rdev)
      let major = ((value shr 8) and 0xfff'u64) or
                  ((value shr 32) and 0xfffff000'u64)
      let minor = (value and 0xff'u64) or ((value shr 12) and 0xffffff00'u64)
      $major & ":" & $minor
    var partition: uint64
    let part = readBounded(rawSys / "partition", 128)
    if part.reason != "ok" or not unsigned64(part.text.strip(), partition) or partition == 0 or
        not attrEquals(rawSys / "dev", deviceNumber(rawInfo)) or
        not attrEquals(dmSys / "dev", deviceNumber(mapperInfo)): return 0
    if not attrEquals(dmSys / "dm" / "name", name) or
        not attrEquals(dmSys / "dm" / "uuid", "CRYPT-PLAIN-" & name) or
        not singleLink(dmSys / "slaves", rawNode) or
        not singleLink(rawSys / "holders", dmNode) or
        not attrEquals(rawSys / "ro", "0") or not attrEquals(dmSys / "ro", "0"): return 0
    var sectors, bytes: uint64
    let size = readBounded(rawSys / "size", 128)
    if size.reason != "ok" or not unsigned64(size.text.strip(), sectors) or sectors == 0 or
        sectors > high(uint64) div 512'u64 or
        not unsigned64(fields.getOrDefault("device_size_bytes"), bytes) or
        sectors * 512'u64 != bytes: return 0
    let attached = readBounded(zroot / "backing_dev", 4096)
    if attached.reason != "ok": return 0
    let bound = attached.text.strip()
    if not safeStatePath(bound) or stat(bound.cstring, attachedInfo) != 0 or
        not S_ISBLK(attachedInfo.st_mode) or attachedInfo.st_rdev != mapperInfo.st_rdev: return 0
    return 1
  except CatchableError:
    return 0

proc readBootIdentity(path: string): string =
  if not safeStatePath(path): return ""
  let sample = readBounded(path, 128)
  if sample.reason != "ok": return ""
  let value = sample.text.strip()
  if uuidToken(value, true): return value.toLowerAscii()

# Keep the established on-disk schema but validate the complete record.
# Partial, duplicate, foreign-boot and future timestamp records are not
# restored into the scheduler.
when not defined(zramClient):
  proc validControllerState(data, bootId: string, now: float): bool =
    if bootId.len == 0 or not (now >= 0 and now <= 1.0e12): return false
    var fields = initTable[string, string]()
    if not statePairs(data, fields) or fields.len != 13: return false
    if fields.getOrDefault("schema_version") != "1" or
        fields.getOrDefault("boot_id") != bootId: return false
    for key in ["state", "tuning_state"]:
      if fields.getOrDefault(key) notin ["normal", "pressure", "emergency",
          "elevated", "critical", "recovery", "degraded"]: return false
    for key in ["last_pass_at", "last_emergency_pass_at", "normal_since", "candidate_since"]:
      if not fields.hasKey(key): return false
      let value = fields[key]
      if value.len == 0: continue
      if value.len > 32: return false
      var dots = 0
      var digits = 0
      for ch in value:
        if ch == '.': inc dots
        elif ch in {'0'..'9'}: inc digits
        else: return false
      if dots > 1 or digits == 0: return false
      let parsed = parseFloat(value)
      if not (parsed >= 0 and parsed <= now): return false
    for key in ["last_idle_mark_generation", "capability_generation", "recovery_backoff_seconds"]:
      var value: uint64
      if not unsigned64(fields.getOrDefault(key), value): return false
      if value > 1_000_000_000'u64: return false
    if not fields.hasKey("last_operation") or not fields.hasKey("last_fault"): return false
    fields["last_operation"].len <= 128 and fields["last_fault"].len <= 512

  var checkpointResponse: string

  proc zram_native_checkpoint_read(path, boot: cstring, now: cdouble, status: ptr cint): cstring =
    if status == nil: return nil
    status[] = 2
    try:
      if path == nil or boot == nil or ($path).extractFilename != "controller.state": return nil
      let sample = privateStateRead($path, 16384)
      if sample.reason == "missing":
        status[] = 1
        return nil
      if sample.reason != "ok" or not validControllerState(sample.text, readBootIdentity($boot), now):
        return nil
      checkpointResponse = sample.text
      status[] = 0
      return checkpointResponse.cstring
    except CatchableError:
      return nil

  proc zram_native_checkpoint_save(path, boot, data: cstring, now: cdouble): cint =
    try:
      if path == nil or boot == nil or data == nil or ($path).extractFilename != "controller.state":
        return 0
      let value = $data
      if value.len > 16384 or not validControllerState(value, readBootIdentity($boot), now): return 0
      let previous = privateStateRead($path, 16384)
      if previous.reason == "ok" and previous.text == value: return 1
      return cint(atomicPrivateState($path, value))
    except CatchableError:
      return 0


proc parseWearLedger(text: string, ledger: var WearLedger): bool =
  var fields = initTable[string, string]()
  if not statePairs(text, fields) or fields.len != 9: return false
  for key in fields.keys:
    if key notin ["identity_key", "boot_id", "daily_date", "daily_pages", "rolling_pages",
                  "lifetime_pages", "last_bd_writes", "reset_generation", "daily_history"]: return false
  ledger.identity = stableWearIdentity(fields.getOrDefault("identity_key"))
  ledger.date = fields.getOrDefault("daily_date")
  ledger.boot = fields.getOrDefault("boot_id")
  let today = dateOrdinal(ledger.date)
  if ledger.identity.len == 0 or today < 0 or
      not uuidToken(ledger.boot, true): return false
  if not unsigned64(fields.getOrDefault("daily_pages"), ledger.daily) or
      not unsigned64(fields.getOrDefault("rolling_pages"), ledger.rolling) or
      not unsigned64(fields.getOrDefault("lifetime_pages"), ledger.lifetime) or
      not unsigned64(fields.getOrDefault("last_bd_writes"), ledger.last) or
      not unsigned64(fields.getOrDefault("reset_generation"), ledger.generation): return false
  if not fields.hasKey("daily_history"): return false
  let history = fields["daily_history"]
  var total, current: uint64
  var previous = -1
  if history.len > 0:
    for entry in history.split(','):
      if ledger.count >= 7: return false
      let parts = entry.split(':')
      if parts.len != 2: return false
      let ordinal = dateOrdinal(parts[0])
      var pages: uint64
      if ordinal <= previous or ordinal > today or not unsigned64(parts[1], pages) or
          not addWear(total, pages): return false
      ledger.history[ledger.count] = WearDay(date: parts[0], ordinal: ordinal, pages: pages)
      inc ledger.count
      previous = ordinal
      if ordinal == today: current = pages
  total == ledger.rolling and current == ledger.daily and ledger.lifetime >= total

proc readBackingWrites(sysfs: string, count: var uint64): bool =
  if not safeStatePath(sysfs): return false
  let sample = readBounded(sysfs / "bd_stat", 4096, false)
  if sample.reason != "ok": return false
  let fields = sample.text.splitWhitespace()
  var unused: uint64
  fields.len == 3 and unsigned64(fields[0], unused) and unsigned64(fields[1], unused) and
    unsigned64(fields[2], count)

when not defined(zramClient):
  proc wearText(ledger: WearLedger): string =
    var history = ""
    for i in 0..<ledger.count:
      if i > 0: history.add(',')
      history.add(ledger.history[i].date & ":" & $ledger.history[i].pages)
    "boot_id=" & ledger.boot & "\ndaily_date=" & ledger.date & "\ndaily_history=" & history &
      "\ndaily_pages=" & $ledger.daily & "\nidentity_key=" & ledger.identity &
      "\nlast_bd_writes=" & $ledger.last & "\nlifetime_pages=" & $ledger.lifetime &
      "\nreset_generation=" & $ledger.generation & "\nrolling_pages=" & $ledger.rolling & "\n"

  proc refreshWearLedger(ledgerPath, identityPath, rawPath, bootPath, sysfs, date: string): bool =
    let today = dateOrdinal(date)
    if today < 0 or ledgerPath == identityPath: return false
    let identity = readWearIdentity(identityPath, rawPath)
    let boot = readBootIdentity(bootPath)
    if identity.len == 0 or boot.len == 0: return false
    var current: uint64
    if not readBackingWrites(sysfs, current): return false
    let saved = privateStateRead(ledgerPath, 16384)
    var ledger: WearLedger
    var delta = current
    if saved.reason == "ok":
      if not parseWearLedger(saved.text, ledger) or ledger.identity != identity or
          dateOrdinal(ledger.date) > today: return false
      # A new boot resets bd_stat even when the new counter is greater than
      # the previous boot's final counter. The ledger must identify its boot.
      if ledger.boot == boot and current >= ledger.last:
        delta = current - ledger.last
      elif not addWear(ledger.generation, 1): return false
    elif saved.reason != "missing": return false
    ledger.identity = identity
    ledger.boot = boot
    ledger.date = date
    ledger.last = current
    if not addWear(ledger.lifetime, delta): return false
    var keep = 0
    for i in 0..<ledger.count:
      if ledger.history[i].ordinal >= today - 6:
        ledger.history[keep] = ledger.history[i]
        inc keep
    ledger.count = keep
    if keep == 0 or ledger.history[keep-1].ordinal != today:
      if keep >= 7: return false
      ledger.history[keep] = WearDay(date: date, ordinal: today)
      inc ledger.count
    if not addWear(ledger.history[ledger.count-1].pages, delta): return false
    ledger.daily = ledger.history[ledger.count-1].pages
    ledger.rolling = 0
    for i in 0..<ledger.count:
      if not addWear(ledger.rolling, ledger.history[i].pages): return false
    let updated = wearText(ledger)
    if saved.reason == "ok" and saved.text == updated: return true
    atomicPrivateState(ledgerPath, updated)

  proc zram_native_refresh_ledger(ledger, identity, raw, boot, sysfs, date: cstring): cint =
    for value in [ledger, identity, raw, boot, sysfs, date]:
      if value == nil: return 0
    try:
      return cint(refreshWearLedger($ledger, $identity, $raw, $boot, $sysfs, $date))
    except CatchableError:
      return 0


proc zram_native_ledger_allowance(ledger, identity, raw, boot, sysfs, date: cstring,
    reserve, dailyLimit, rollingLimit, lifetimeLimit: uint64,
    kernelEnabled, factor, units: cint): uint64 =
  for value in [ledger, identity, raw, boot, sysfs, date]:
    if value == nil: return 0
  try:
    if dateOrdinal($date) < 0 or not safeStatePath($sysfs): return 0
    let owner = readWearIdentity($identity, $raw)
    let bootId = readBootIdentity($boot)
    if owner.len == 0 or bootId.len == 0: return 0
    let sample = privateStateRead($ledger, 16384)
    var state: WearLedger
    if sample.reason != "ok" or not parseWearLedger(sample.text, state) or
        state.identity != owner or state.boot != bootId or state.date != $date: return 0
    var current, kernel: uint64
    if not readBackingWrites($sysfs, current) or current < state.last: return 0
    if kernelEnabled == 1:
      let active = readBounded($sysfs / "writeback_limit_enable", 128, false)
      let limit = readBounded($sysfs / "writeback_limit", 128, false)
      if active.reason != "ok" or active.text.strip() != "1" or
          limit.reason != "ok" or not unsigned64(limit.text.strip(), kernel): return 0
    return zram_native_wear_allowance(kernel, reserve, dailyLimit, state.daily,
        rollingLimit, state.rolling, lifetimeLimit, state.lifetime, current - state.last,
        kernelEnabled, factor, units)
  except CatchableError:
    return 0

proc monoMs(): int64 = getMonoTime().ticks div 1000000

when not defined(zramClient):
  # Fixed-size PSI reactor used by the standalone controller. It borrows the
  # existing socket and signal descriptors without taking ownership of them.
  type
    ZramPollFd {.importc: "struct pollfd", header: "<poll.h>", bycopy.} = object
      fd: cint
      events, revents: cshort
    PsiTrigger = object
      fd: cint
      path, command: string
      retryAt: int64
    PsiReactor = object
      initialized: bool
      triggers: array[6, PsiTrigger]
      count: int
      minimum, maximum, ceiling, fallback, sampleAt, policyAt: int64

  proc cPoll(fds: ptr ZramPollFd, count: culong, timeout: cint): cint
      {.importc: "poll", header: "<poll.h>".}
  var
    pollIn {.importc: "POLLIN", header: "<poll.h>".}: cshort
    pollPri {.importc: "POLLPRI", header: "<poll.h>".}: cshort
    pollErr {.importc: "POLLERR", header: "<poll.h>".}: cshort
    pollHup {.importc: "POLLHUP", header: "<poll.h>".}: cshort
    pollNval {.importc: "POLLNVAL", header: "<poll.h>".}: cshort
    reactor: PsiReactor


  proc closeReactor(owner: var PsiReactor) =
    if owner.initialized:
      for i in 0..<owner.count:
        if owner.triggers[i].fd >= 0:
          discard posix.close(owner.triggers[i].fd)
          owner.triggers[i].fd = -1
    owner.initialized = false
    owner.count = 0

  proc activeTriggers(owner: PsiReactor): int =
    for i in 0..<owner.count:
      if owner.triggers[i].fd >= 0: inc result

  proc registerTrigger(trigger: var PsiTrigger, now, retry: int64) =
    trigger.retryAt = now + retry
    let fd = posix.open(trigger.path.cstring,
        O_RDWR or O_CLOEXEC or O_NONBLOCK or linuxNoFollow)
    if fd < 0: return
    let length = trigger.command.len
    # The PSI ABI is one write per trigger descriptor. Do not retry a
    # potentially partial command, or register two triggers on one fd.
    let written = posix.write(fd, unsafeAddr trigger.command[0], length)
    if written != length:
      discard posix.close(fd)
      return
    trigger.fd = fd

  proc updateFallback(owner: var PsiReactor, now: int64, initial = false) =
    let old = owner.ceiling
    let healthy = owner.count > 0 and activeTriggers(owner) == owner.count
    owner.ceiling = if healthy: owner.maximum else: min(owner.maximum, owner.minimum * 2)
    if initial:
      owner.fallback = if healthy: owner.maximum else: owner.minimum
      owner.sampleAt = now
    elif owner.ceiling < old:
      owner.fallback = owner.minimum
      owner.sampleAt = min(owner.sampleAt, now + owner.minimum)
    elif owner.ceiling > old:
      owner.fallback = owner.maximum

  proc openReactor(owner: var PsiReactor, root: string, cpu, io: bool,
                   some, full, window, minimum, maximum: int): int =
    if not safeStatePath(root) or window <= 0 or window > 10000000 or
        some < 0 or full < 0 or some > window or full > window or
        minimum < 1 or maximum < minimum or maximum > 86400: return -1
    closeReactor(owner)
    owner = PsiReactor(initialized: true, minimum: int64(minimum) * 1000,
        maximum: int64(maximum) * 1000, policyAt: high(int64))
    let now = monoMs()
    let retry = max(10000'i64, owner.maximum)
    for resource in ["memory", "cpu", "io"]:
      if (resource == "cpu" and not cpu) or (resource == "io" and not io): continue
      for item in [("some", some), ("full", full)]:
        # System-wide CPU full has no meaningful stall event. CPU some is
        # sufficient for admission, while sampled CPU full stays diagnostic.
        if item[1] == 0 or (resource == "cpu" and item[0] == "full"): continue
        let i = owner.count
        inc owner.count
        owner.triggers[i] = PsiTrigger(fd: -1, path: root / "pressure" / resource,
            command: item[0] & " " & $item[1] & " " & $window & "\n")
        registerTrigger(owner.triggers[i], now, retry)
    updateFallback(owner, now, true)
    activeTriggers(owner)

  # Event bits: sample=1, control=2, signal=4, PSI degradation/recovery=8.
  # A caller may arm an earlier policy deadline without changing the periodic
  # fallback interval. Every wait is monotonic and bounded; no busy spin.
  proc waitReactor(owner: var PsiReactor, control, signals: cint): cint =
    if not owner.initialized or control < 0 or signals < 0 or control == signals: return -1
    var now = monoMs()
    let oldCount = activeTriggers(owner)
    let retry = max(10000'i64, owner.maximum)
    for i in 0..<owner.count:
      if owner.triggers[i].fd < 0 and now >= owner.triggers[i].retryAt:
        registerTrigger(owner.triggers[i], now, retry)
    if activeTriggers(owner) != oldCount: result = result or 8
    updateFallback(owner, now)
    var fds: array[8, ZramPollFd]
    fds[0] = ZramPollFd(fd: control, events: pollIn)
    fds[1] = ZramPollFd(fd: signals, events: pollIn)
    var deadline = min(owner.sampleAt, owner.policyAt)
    for i in 0..<owner.count:
      let trigger = owner.triggers[i]
      fds[i+2] = ZramPollFd(fd: trigger.fd, events: pollPri)
      if trigger.fd < 0: deadline = min(deadline, trigger.retryAt)
    let timeout = cint(min(86400000'i64, max(0'i64, deadline - now)))
    let ready = cPoll(addr fds[0], culong(owner.count + 2), timeout)
    if ready < 0:
      if osLastError() == OSErrorCode(EINTR): return result
      return -1
    let broken = pollErr or pollHup or pollNval
    if (fds[0].revents and broken) != 0 or (fds[1].revents and broken) != 0: return -1
    if (fds[0].revents and pollIn) != 0: result = result or 2
    if (fds[1].revents and pollIn) != 0: result = result or 4
    now = monoMs()
    for i in 0..<owner.count:
      if owner.triggers[i].fd < 0: continue
      let events = fds[i+2].revents
      if (events and broken) != 0:
        discard posix.close(owner.triggers[i].fd)
        owner.triggers[i].fd = -1
        owner.triggers[i].retryAt = now + retry
        result = result or 8 or 1
      elif (events and pollPri) != 0:
        result = result or 1
    updateFallback(owner, now)
    if now >= owner.sampleAt:
      result = result or 1
      owner.sampleAt = now + owner.fallback
      owner.fallback = min(owner.ceiling, owner.fallback * 2)
    if now >= owner.policyAt:
      result = result or 1
      owner.policyAt = high(int64)

  proc armReactor(owner: var PsiReactor, seconds: float64): bool =
    if not owner.initialized or not (seconds >= 0 and seconds <= 86400): return false
    let delay = max(50'i64, int64(seconds * 1000.0 + 0.999))
    owner.policyAt = min(owner.policyAt, monoMs() + delay)
    true

  proc zram_native_reactor_open(root: cstring, cpu, io, some, full, window,
      minimum, maximum: cint): cint =
    if root == nil or cpu notin [0.cint, 1.cint] or io notin [0.cint, 1.cint]: return -1
    try:
      return cint(openReactor(reactor, $root, cpu == 1, io == 1, int(some), int(full),
                              int(window), int(minimum), int(maximum)))
    except CatchableError:
      closeReactor(reactor)
      return -1

  proc zram_native_reactor_wait(control, signals: cint): cint =
    try: return waitReactor(reactor, control, signals)
    except CatchableError: return -1

  proc zram_native_reactor_arm(seconds: cdouble): cint =
    cint(armReactor(reactor, seconds))

  proc zram_native_reactor_close() =
    closeReactor(reactor)


when not defined(zramClient):
  proc zram_native_working_set(path: cstring, now: cdouble,
      refaultPercent, activatePercent, holdSeconds: cint): cint =
    if path == nil or not (now >= 0 and now <= 1.0e12) or
        refaultPercent < 0 or refaultPercent > 100 or activatePercent < 0 or activatePercent > 100 or
        holdSeconds < 0 or holdSeconds > 86400: return -1
    try:
      let name = $path
      if name != guardPath or now < guardTime:
        guardPath = name
        guardTime = -1
        guardHoldUntil = -1
        guardMask = 1
      # Bursts of PSI/control events do not continually erase the interval.
      if guardTime >= 0 and now - guardTime < 1.0: return guardMask
      let sample = readVmstat(name)
      if sample.reason != "ok":
        guardTime = -1
        guardMask = 1
        return guardMask
      const names = [vmRequired[0], vmRequired[1], vmRequired[2], vmRequired[3],
                     vmRequired[4], vmRequired[5], "pswpin", "pswpout"]
      var current: array[8, int64]
      var reset = guardTime < 0
      for i, key in names:
        if not sample.counters.hasKey(key):
          guardTime = -1
          guardMask = 1
          return guardMask
        current[i] = sample.counters[key]
        if current[i] < guardBaseline[i]: reset = true
      if reset:
        guardBaseline = current
        guardTime = now
        guardMask = 1
        return guardMask
      var delta: array[8, uint64]
      for i in 0..<8: delta[i] = uint64(current[i] - guardBaseline[i])
      guardBaseline = current
      guardTime = now
      let refaults = delta[0] + delta[1]
      let activations = delta[2] + delta[3]
      var mask: cint = 0
      if refaults > 0 and refaults >= max(1'u64, fractionFloor(activations, refaultPercent)):
        mask = mask or 2
      if delta[4] > 0 or delta[5] > 0: mask = mask or 4
      if delta[6] > 0 and delta[7] > 0 and
          delta[6] >= max(1'u64, fractionFloor(delta[7], activatePercent)):
        mask = mask or 8
      if mask != 0:
        guardHoldUntil = now + cdouble(holdSeconds)
        guardMask = mask
      elif now >= guardHoldUntil:
        guardMask = 0
      return guardMask
    except CatchableError:
      guardTime = -1
      guardMask = 1
      return 1


proc readIo(path: string): BasicPair =
  let sample = readBounded(path, maxPsi)
  if sample.reason != "ok":
    return BasicPair(first: -1, second: -1, reason: (if sample.reason == "unreadable": "open-failed" else: sample.reason))
  var values = [-1'i64, -1'i64]
  var lines = sample.text.split('\n')
  while lines.len > 0 and lines[^1] == "": lines.setLen(lines.len - 1)
  for line in lines:
    let fields = line.split(' ')
    if fields.len != 5 or fields[0] notin ["some", "full"]:
      return BasicPair(first: -1, second: -1, reason: "malformed")
    var units: array[3, int64]
    for i, prefix in ["avg10=", "avg60=", "avg300="]:
      if fields[i+1].len <= prefix.len or not fields[i+1].startsWith(prefix) or
          not decimalUnits(fields[i+1][prefix.len..^1], units[i], true):
        return BasicPair(first: -1, second: -1, reason: "malformed")
      if units[i] > 100000000: return BasicPair(first: -1, second: -1, reason: "out-of-range")
    if fields[4].len <= 6 or not fields[4].startsWith("total="): return BasicPair(first: -1, second: -1, reason: "malformed")
    let total = fields[4][6..^1]
    if total.len notin 1..20: return BasicPair(first: -1, second: -1, reason: "malformed")
    var first = 0
    for ch in total:
      if ch notin {'0'..'9'}: return BasicPair(first: -1, second: -1, reason: "malformed")
    while first < total.len - 1 and total[first] == '0': inc first
    # PSI total is a kernel u64 microsecond counter, not a signed value.
    if total.len - first == 20 and total[first..^1] > "18446744073709551615":
      return BasicPair(first: -1, second: -1, reason: "malformed")
    let slot = if fields[0] == "some": 0 else: 1
    if values[slot] >= 0: return BasicPair(first: -1, second: -1, reason: "duplicate")
    values[slot] = units[0]
  if values[0] < 0 or values[1] < 0:
    return BasicPair(first: -1, second: -1, reason: "incomplete")
  if values[1] > values[0]:
    return BasicPair(first: -1, second: -1, reason: "inconsistent")
  BasicPair(first: values[0], second: values[1], reason: "sampled")

# Scan and coalesce pages in one native pass, without allocating an object
# per page. These are candidate plans only; the native controller retains
# admission, wear reservation and sysfs writes.
const blockClasses = ["idle", "huge_idle", "incompressible"]

type
  PageMetric = enum
    tracked_pages, hot_pages, warm_pages, cold_pages, same_pages,
    written_back_pages, skipped_same_or_written_pages, huge_pages,
    huge_hot_pages, huge_cold_pages, huge_idle_pages, huge_idle_hot_pages,
    huge_idle_cold_pages, idle_pages, idle_hot_pages, idle_cold_pages,
    recompressed_pages, incompressible_pages, incompressible_hot_pages,
    incompressible_cold_pages, max_page_age_sec

when not defined(zramClient):
  const
    blockLineLimit = 4096
    blockScanLimit = 262144
  type
    RangePlan = object
      enabled, active, capped, truncated: bool
      first, last, pages, selected, emitted, maxPages, pageLimit, currentPages: int64
      maxBytes, maxChunks: int
      current: string
      chunks: seq[string]

  proc finishChunk(plan: var RangePlan) =
    if plan.current.len == 0: return
    if plan.chunks.len >= plan.maxChunks:
      plan.truncated = true
    else:
      plan.chunks.add(plan.current)
    plan.current = ""
    plan.currentPages = 0

  proc appendRange(plan: var RangePlan, first, last: int64) =
    if plan.truncated: return
    if plan.current.len == 0 and plan.chunks.len >= plan.maxChunks:
      plan.truncated = true
      return
    let pages = last - first + 1
    let token = if first == last: "page_index=" & $first
                else: "page_indexes=" & $first & "-" & $last
    if token.len > plan.maxBytes:
      raise newException(ValueError, "page-index token exceeds configured byte limit")
    let separator = if plan.current.len > 0: 1 else: 0
    if plan.current.len > 0 and
        ((plan.pageLimit > 0 and plan.currentPages + pages > plan.pageLimit) or
         plan.current.len + separator + token.len > plan.maxBytes):
      finishChunk(plan)
      if plan.truncated or plan.chunks.len >= plan.maxChunks:
        plan.truncated = true
        return
    if plan.current.len > 0: plan.current.add(' ')
    plan.current.add(token)
    plan.currentPages += pages
    plan.emitted += pages

  proc flushRange(plan: var RangePlan) =
    if not plan.active: return
    var first = plan.first
    while not plan.truncated:
      let distance = plan.last - first
      let last = if plan.pageLimit > 0 and distance >= plan.pageLimit:
                   first + plan.pageLimit - 1
                 else: plan.last
      appendRange(plan, first, last)
      if last == plan.last: break
      first = last + 1
    plan.active = false

  proc addPage(plan: var RangePlan, index: int64) =
    if not plan.enabled or plan.truncated: return
    inc plan.pages
    if plan.maxPages > 0 and plan.selected >= plan.maxPages:
      plan.capped = true
      return
    inc plan.selected
    if plan.active:
      if plan.last < high(int64) and index == plan.last + 1:
        plan.last = index
        return
      flushRange(plan)
    if not plan.truncated:
      plan.first = index
      plan.last = index
      plan.active = true

  proc takeNumber(line: string, offset: var int, value: var int64): bool =
    value = 0
    if offset < 0 or offset >= line.len or line[offset] notin {'0'..'9'}: return false
    while offset < line.len and line[offset] in {'0'..'9'}:
      let digit = int64(ord(line[offset]) - ord('0'))
      if value > (high(int64) - digit) div 10: return false
      value = value * 10 + digit
      inc offset
    return true

  proc spaces(line: string, offset: var int): bool =
    if offset < 0 or offset >= line.len or line[offset] notin Whitespace: return false
    inc offset
    while offset < line.len and line[offset] in Whitespace: inc offset
    return true

  proc scanPage(line: string, uptime, hotAge, idleAge: int64,
                lastIndex: var int64, stats: var array[PageMetric, int64],
                plans: var array[3, RangePlan]): bool =
    var offset = 0
    var index = 0'i64
    var atime = 0'i64
    discard spaces(line, offset)
    if not takeNumber(line, offset, index) or not spaces(line, offset): return false
    if not takeNumber(line, offset, atime): return false
    if offset < line.len and line[offset] == '.':
      inc offset
      let start = offset
      while offset < line.len and line[offset] in {'0'..'9'}: inc offset
      if offset == start: return false
    if not spaces(line, offset) or offset == line.len: return false
    var idle, huge, incompressible, same, written, recompressed: bool
    while offset < line.len and line[offset] notin Whitespace:
      case line[offset]
      of 'i': idle = true
      of 'h': huge = true
      of 'n': incompressible = true
      of 's': same = true
      of 'w': written = true
      of 'r': recompressed = true
      of '.': discard
      else: return false
      inc offset
    discard spaces(line, offset)
    if offset != line.len or index <= lastIndex: return false
    lastIndex = index
    let age = if uptime > atime: uptime - atime else: 0'i64
    let hot = age <= hotAge
    let cold = idleAge > 0 and age >= idleAge
    inc stats[tracked_pages]
    if hot: inc stats[hot_pages]
    elif cold: inc stats[cold_pages]
    else: inc stats[warm_pages]
    if same: inc stats[same_pages]
    if written: inc stats[written_back_pages]
    if same or written: inc stats[skipped_same_or_written_pages]
    if huge:
      inc stats[huge_pages]
      if hot: inc stats[huge_hot_pages]
      if cold: inc stats[huge_cold_pages]
    if idle:
      inc stats[idle_pages]
      if hot: inc stats[idle_hot_pages]
      if cold: inc stats[idle_cold_pages]
    if huge and idle:
      inc stats[huge_idle_pages]
      if hot: inc stats[huge_idle_hot_pages]
      if cold: inc stats[huge_idle_cold_pages]
    if recompressed: inc stats[recompressed_pages]
    if incompressible:
      inc stats[incompressible_pages]
      if hot: inc stats[incompressible_hot_pages]
      if cold: inc stats[incompressible_cold_pages]
    stats[max_page_age_sec] = max(stats[max_page_age_sec], age)
    if same or written or (hot and idleAge != 0): return true
    let ageSafe = idleAge == 0 or cold
    if idle and ageSafe: addPage(plans[0], index)
    if huge and idle and not incompressible and ageSafe: addPage(plans[1], index)
    if incompressible and ageSafe and (cold or idle): addPage(plans[2], index)
    true

  type
    BlockScan = object
      error: string
      unsupported: bool
      available, scanned, truncated: int64
      stats: array[PageMetric, int64]
      plans: array[3, RangePlan]
    ScanCancellation = proc(): bool {.nimcall.}

  proc scanBlock(path: string, lineLimit, uptime, hotAge, idleAge: int64,
      requested: array[3,RangePlan], cancelled: ScanCancellation = nil): BlockScan =
    if lineLimit <= 0 or lineLimit > blockScanLimit or uptime < 0 or hotAge < 0 or idleAge < 0:
      return BlockScan(unsupported: true)
    var outputBudget = 0'i64
    for plan in requested:
      if not plan.enabled: continue
      if plan.maxPages < 0 or plan.pageLimit < 0 or plan.maxBytes notin 1..65536 or
          plan.maxChunks notin 1..1024: return BlockScan(unsupported: true)
      outputBudget += int64(plan.maxBytes + 4) * int64(plan.maxChunks)
      if outputBudget > maxResponse - 65536: return BlockScan(unsupported: true)
    if cancelled != nil and cancelled(): return BlockScan(error: "cancelled")
    var plans = requested
    var stats: array[PageMetric, int64]
    var available, scanned, truncated: int64
    var lastIndex = -1'i64
    let fd = posix.open(path.cstring, O_RDONLY or O_CLOEXEC or O_NONBLOCK or linuxNoFollow)
    if fd >= 0:
      var reason = ""
      var info: Stat
      var buffer: array[16384, char]
      var line = newStringOfCap(blockLineLimit)
      var interruptions = 0
      var stopped = false
      # Expanded at the two synchronous consumption sites: no captured
      # heap environment or indirect call for each kernel page record.
      template consume() =
        inc scanned
        if scanned > lineLimit:
          truncated = 1
          stopped = true
        else:
          # A partial or contradictory snapshot may still provide diagnostics,
          # but must never authorize targeted writeback. Continue the bounded
          # scan so valid records and line-limit evidence remain observable.
          if not scanPage(line, uptime, hotAge, idleAge, lastIndex, stats, plans):
            truncated = 1
        line.setLen(0)
      try:
        if fstat(fd, info) != 0 or not S_ISREG(info.st_mode):
          reason = "not-regular"
        else:
          available = 1
          while not stopped:
            if cancelled != nil and cancelled():
              reason = "cancelled"
              break
            let count = posix.read(fd, addr buffer[0], buffer.len)
            if count < 0:
              if osLastError() == OSErrorCode(EINTR) and interruptions < 64:
                inc interruptions
                continue
              reason = "read-failed"
              break
            interruptions = 0
            if count == 0: break
            if count > buffer.len:
              reason = "invalid-read-length"
              break
            var start = 0
            while start < count and not stopped:
              var finish = start
              while finish < count and buffer[finish] != '\n': inc finish
              let complete = finish < count
              let segment = finish - start + (if complete: 1 else: 0)
              if segment > blockLineLimit - line.len:
                reason = "line-too-long"
                stopped = true
                break
              let previous = line.len
              line.setLen(previous + segment)
              copyMem(addr line[previous], addr buffer[start], segment)
              if complete: consume()
              start += segment
          if not stopped and reason == "" and line.len > 0: consume()
      finally:
        if posix.close(fd) != 0 and reason == "": reason = "close-failed"
      if reason != "": return BlockScan(error: reason)

    for i in 0..<plans.len:
      if plans[i].enabled:
        flushRange(plans[i])
        finishChunk(plans[i])
    result = BlockScan(available: available, scanned: scanned, truncated: truncated,
        stats: stats, plans: move(plans))

  # JSON conversion is confined to isolated regression queries; production
  # maintenance consumes BlockScan directly with ARC-owned range buffers.
  # Kernel counter fields are unsigned decimal text. Keep them as strings
  # over JSON so a counter above INT64_MAX never becomes a float or negative
  # value. Native policy operates on the corresponding uint64.

proc counterText(value: string): JsonNode =
  if value.len == 0 or value.len > 20: return newJNull()
  for ch in value:
    if ch notin {'0'..'9'}: return newJNull()
  if value.len == 20 and value > "18446744073709551615": return newJNull()
  return %value

proc asciiAttribute(value: string): bool =
  for ch in value:
    if ord(ch) > 127: return false
  true

proc statAttributes(root: string): JsonNode =
  var raw = newJObject()
  var fields = newJObject()
  for name in ["mm_stat", "io_stat", "bd_stat", "debug_stat"]:
    let sample = readBounded(root / name, maxAttr, false)
    if sample.reason == "oversized": return %*{"error": "attribute-too-large", "attribute": name}
    raw[name] = newJNull()
    fields[name] = newJArray()
    if sample.reason != "ok": continue
    # Non-ASCII fixture or unexpected future kernel grammar: leave the
    # established scalar reference parser in charge rather than inventing
    # a different byte-to-JSON decoding policy.
    if not asciiAttribute(sample.text): return %*{"fallback": 1}
    let tokens = sample.text.splitWhitespace()
    if tokens.len == 0: continue
    raw[name] = %(tokens.join(" "))
    let width = case name
      of "mm_stat": 9
      of "io_stat": 4
      of "bd_stat": 3
      else: 1
    for i in 0..<min(tokens.len, width):
      fields[name].add(counterText(tokens[i]))
  %*{"raw": raw, "fields": fields}

proc firstLine(text: string): string =
  let newline = text.find('\n')
  if newline < 0: text else: text[0..<newline]

when not defined(zramClient):
  proc triggerCounters(root: string): JsonNode =
    result = newJObject()
    for (name, leaf) in [("mem_used", "mm_stat"), ("bd_writes", "bd_stat"),
                         ("remaining", "writeback_limit")]:
      let sample = readBounded(root / leaf, maxAttr, false)
      if sample.reason == "oversized": return %*{"error": "attribute-too-large", "attribute": leaf}
      result[name] = newJNull()
      if sample.reason != "ok": continue
      if not asciiAttribute(sample.text): return %*{"fallback": 1}
      let line = firstLine(sample.text)
      if name == "remaining":
        let value = line.strip(leading = false)
        if value.len <= 20: result[name] = counterText(value)
      else:
        let tokens = line.splitWhitespace()
        if tokens.len >= 3 and tokens[2].len <= 20:
          result[name] = counterText(tokens[2])


# Fixed leaf batches keep the caller's authority and unsigned decimal
# semantics. Never accept a caller-provided list of arbitrary attributes.
