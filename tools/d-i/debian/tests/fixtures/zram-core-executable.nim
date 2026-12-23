# Isolated test executable only. Never staged or installed by the installer.
# Included by a private copy of the actual controller source in its build tree.
import std/[strutils, tables, json]

# JSON projections belong only to the fixture; production uses typed telemetry.
proc number(value: int64): JsonNode = newJInt(BiggestInt(value))

proc basicSample(kind, path: string): JsonNode =
  let sample = readBasic(kind, path)
  if sample.reason.len != 0: return %*{"error": sample.reason}
  let keys = if kind == "pressure": ["some", "full"] else: ["available", "total"]
  result = newJObject()
  result[keys[0]] = if sample.first >= 0: number(sample.first) else: newJNull()
  result[keys[1]] = if sample.second >= 0: number(sample.second) else: newJNull()
  result["valid"] = %int(sample.first >= 0 and sample.second >= 0)

proc zsmallocSample(path: string): JsonNode =
  # Fixture projection of the native numeric observation.
  let sample = readAllocator(path)
  if not sample.valid: return %*{"valid": 0, "reason": sample.reason}
  %*{"valid": 1, "reason": "ok", "total_pages": sample.total,
     "freeable_pages": sample.freeable, "freeable_ratio_percent": sample.ratio}

proc vmstatSample(path: string): JsonNode =
  let sample = readVmstat(path)
  if sample.reason != "ok": return %*{"valid": 0, "reason": sample.reason}
  let values = newJObject()
  for name, value in sample.counters.pairs: values[name] = number(value)
  var missing = newJArray()
  for key in vmRequired:
    if not sample.counters.hasKey(key): missing.add(%key)
  if missing.len > 0:
    return %*{"valid": 0, "reason": "incomplete", "counters": values, "missing": missing}
  %*{"valid": 1, "reason": "ok", "counters": values}

proc ioSample(path: string): JsonNode =
  let sample = readIo(path)
  if sample.reason != "sampled":
    return %*{"sample": nil, "reason": sample.reason}
  %*{"sample": {"some": sample.first, "full": sample.second}, "reason": "sampled"}

proc nonnegative(node: JsonNode, key: string): int64 =
  if node.kind != JObject or not node.hasKey(key) or node[key].kind != JInt:
    return -1
  int64(node[key].getBiggestInt())

proc pressureSet(root, options: string): JsonNode =
  let config = parseJson(options)
  let cpu = nonnegative(config, "cpu")
  let io = nonnegative(config, "io")
  if cpu notin [0'i64, 1'i64] or io notin [0'i64, 1'i64]:
    return %*{"internal_error": "invalid-pressure-options"}
  let prefix = root.strip(leading = false, chars = {'/'})
  let memory = basicSample("meminfo", prefix & "/meminfo")
  if memory.hasKey("error"): return memory
  let psi = basicSample("pressure", prefix & "/pressure/memory")
  if psi.hasKey("error"): return psi
  let state = if memory["valid"].getInt() == 1 and psi["valid"].getInt() == 1: "ok" else: "degraded"
  result = %*{"mem_available_bytes": memory["available"],
              "mem_total_bytes": memory["total"],
              "psi_some_avg10_millionths": psi["some"],
              "psi_full_avg10_millionths": psi["full"],
              "meminfo_valid": memory["valid"], "psi_valid": psi["valid"],
              "telemetry_state": state}
  for entry in [("cpu", cpu), ("io", io)]:
    let (resource, enabled) = entry
    var some, full: JsonNode
    if enabled == 1:
      let sample = basicSample("pressure", prefix & "/pressure/" & resource)
      if sample.hasKey("error"): return sample
      some = sample["some"]
      full = sample["full"]
    else:
      some = newJNull()
      full = newJNull()
    result[resource & "_some_avg10_millionths"] = some
    result[resource & "_full_avg10_millionths"] = full

proc blockSample(path, options: string): JsonNode =
  let config = parseJson(options)
  let lineLimit = nonnegative(config, "line_limit")
  let uptime = nonnegative(config, "uptime")
  let hotAge = nonnegative(config, "hot_age")
  let idleAge = nonnegative(config, "idle_age")
  if lineLimit <= 0 or lineLimit > blockScanLimit or uptime < 0 or hotAge < 0 or idleAge < 0:
    return %*{"unsupported": 1}
  if not config.hasKey("builders") or config["builders"].kind != JObject:
    return %*{"unsupported": 1}
  var plans: array[3, RangePlan]
  var outputBudget: int64 = 0
  for i, name in blockClasses:
    if not config["builders"].hasKey(name): continue
    let node = config["builders"][name]
    let maxPages = nonnegative(node, "max_pages")
    let pageLimit = nonnegative(node, "chunk_page_limit")
    let maxBytes = nonnegative(node, "max_spec_bytes")
    let maxChunks = nonnegative(node, "max_chunks")
    if maxPages < 0 or pageLimit < 0 or maxBytes <= 0 or maxBytes > 65536 or
        maxChunks <= 0 or maxChunks > 1024:
      return %*{"unsupported": 1}
    outputBudget += (maxBytes + 4) * maxChunks
    if outputBudget > maxResponse - 65536: return %*{"unsupported": 1}
    plans[i] = RangePlan(enabled: true, maxPages: maxPages, pageLimit: pageLimit,
                        maxBytes: int(maxBytes), maxChunks: int(maxChunks))

  let sample = scanBlock(path, lineLimit, uptime, hotAge, idleAge, plans)
  if sample.unsupported: return %*{"unsupported": 1}
  if sample.error.len > 0: return %*{"error": sample.error}
  let metrics = newJObject()
  for key in PageMetric: metrics[$key] = number(sample.stats[key])
  let builders = newJObject()
  for i, name in blockClasses:
    let plan = sample.plans[i]
    if not plan.enabled: continue
    builders[name] = %*{"chunks": plan.chunks, "pages": plan.pages,
      "emitted_pages": plan.emitted, "capped": int(plan.capped),
      "truncated": int(plan.truncated)}
  %*{"available": sample.available, "scanned_lines": sample.scanned, "truncated": sample.truncated,
     "stats": metrics, "builders": builders}

proc unsignedLine(text: string): JsonNode =
  let value = firstLine(text).strip(leading = false)
  if value.len > 20: return newJNull()
  counterText(value)

proc scalarBatch(root: string, kind: string): JsonNode =
  let leaves = case kind
    of "metric-scalars": @["disksize", "queue/logical_block_size", "writeback_batch_size",
                           "writeback_limit_enable", "writeback_limit"]
    of "queue-scalars": @["nr_requests", "rotational"]
    else: @["disksize", "mm_stat"]
  result = newJObject()
  for leaf in leaves:
    result[leaf] = newJNull()
    # The reference fill gate never reads mm_stat without a usable disk size.
    if kind == "fill-sample" and leaf == "mm_stat":
      let disk = result["disksize"]
      if disk.kind == JNull or disk.getStr().strip(chars = {'0'}).len == 0: continue
    let sample = readBounded(root / leaf, maxAttr, false)
    if sample.reason == "oversized": return %*{"error": "attribute-too-large", "attribute": leaf}
    if sample.reason != "ok": continue
    if not asciiAttribute(sample.text): return %*{"fallback": 1}
    if leaf == "mm_stat":
      let tokens = firstLine(sample.text).splitWhitespace()
      if tokens.len > 0 and tokens[0].len <= 20: result[leaf] = counterText(tokens[0])
    else:
      result[leaf] = unsignedLine(sample.text)

proc zram_native_recompress_pages(state, kind, flags: cint,
    cold, coldMin, candidates, hugeIdle, minimum, tierLimit, classLimit,
    remaining: uint64): uint64 =
  recompressPages(int(state), int(kind), int(flags), cold, coldMin, candidates,
                  hugeIdle, minimum, tierLimit, classLimit, remaining)

const ioReasons = ["sampled", "open-failed", "not-regular", "read-failed",
                   "close-failed", "oversized", "malformed", "out-of-range",
                   "duplicate", "incomplete", "inconsistent"]

proc zram_native_io_pair(path: cstring, some, full: ptr int64): cint =
  if some == nil or full == nil: return -1
  some[] = -1
  full[] = -1
  if path == nil: return -1
  try:
    let sample = readIo($path)
    let code = ioReasons.find(sample.reason)
    if code < 0: return -1
    if code == 0:
      some[] = sample.first
      full[] = sample.second
    return cint(code)
  except CatchableError:
    return -1

# Fixture-owned bounded response storage; no runtime owner exposes this ABI.
var fixtureResponse: string

proc zram_native_attr(path: cstring, status: ptr cint): cstring =
  if status.isNil: return nil
  status[] = 3
  try:
    if path.isNil: return nil
    let filename = $path
    if filename.len == 0 or filename.len > 4096 or filename[0] != '/': return nil
    let sample = readBounded(filename, maxAttr, false)
    case sample.reason
    of "ok":
      fixtureResponse = sample.text
      status[] = 0
      if fixtureResponse.len == 0: return "".cstring
      return fixtureResponse.cstring
    of "oversized": status[] = 2
    else: status[] = 1
  except CatchableError:
    status[] = 3
  return nil

proc zram_native_query(kind, path, options: cstring): cstring =
  try:
    if kind.isNil or path.isNil or options.isNil:
      return nil
    let name = $kind
    let filename = $path
    if filename.len == 0 or filename.len > 4096 or filename[0] != '/' or
        ($options).len > 4096:
      fixtureResponse = "{\"internal_error\":\"invalid-argument\"}"
      return fixtureResponse.cstring
    var data: JsonNode
    case name
    of "pressure", "meminfo": data = basicSample(name, filename)
    of "pressure-set": data = pressureSet(filename, $options)
    of "vmstat": data = vmstatSample(filename)
    of "zsmalloc": data = zsmallocSample(filename)
    of "io": data = ioSample(filename)
    of "block": data = blockSample(filename, $options)
    of "stat-attrs": data = statAttributes(filename)
    of "trigger-counters": data = triggerCounters(filename)
    of "metric-scalars", "queue-scalars", "fill-sample": data = scalarBatch(filename, name)
    else: data = %*{"internal_error": "unknown-query"}
    fixtureResponse = $data
    if fixtureResponse.len > maxResponse: fixtureResponse = "{\"internal_error\":\"oversized-response\"}"
  except CatchableError:
    fixtureResponse = "{\"internal_error\":\"native-query-failed\"}"
  fixtureResponse.cstring

proc fixtureText(value: JsonNode): string =
  if value.kind == JNull: return ""
  if value.kind != JString: raise newException(ValueError, "fixture string expected")
  value.getStr()

proc fixturePath(value: JsonNode, root: string): string =
  result = fixtureText(value)
  if value.kind == JNull: return
  if not result.startsWith(root & "/") or result.split('/').contains("..") or
      result.split('/').contains("."):
    raise newException(ValueError, "fixture path outside owned directory")

proc fixtureCString(value: cstring): JsonNode =
  if value.isNil: newJNull() else: newJString($value)

proc fixtureConfig(value: JsonNode,root:string): policy.ZramConfig =
  let obj = parseJson(fixtureText(value))
  if obj.kind != JObject: raise newException(ValueError,"fixture configuration")
  result = initTable[string,string]()
  for key,node in obj.pairs: result[key] = fixtureText(node)
  for key in ["ZRAM_PROCFS_ROOT","ZRAM_SYSFS_ROOT","ZRAM_SYSFS","ZRAM_DEBUGFS_ROOT",
      "ZRAM_BLOCK_STATE","ZRAM_RUNTIME_DIR","ZRAM_LOCK_FILE","ZRAM_CONTROL_SOCKET",
      "ZRAM_LEDGER_FILE","ZRAM_IDENTITY_FILE","ZRAM_METRICS_FILE","ZRAM_SWAP_DEVICE",
      "ZRAM_BACKING_RAW_DEVICE","ZRAM_BACKING_DEVICE"]:
    if result.hasKey(key) and result[key].len>0:
      discard fixturePath(newJString(result[key]),root)

proc fixtureCall(request: JsonNode, root: string): JsonNode =
  let args = request["args"]
  if args.kind != JArray: raise newException(ValueError, "fixture args")
  var output = newJArray()
  var answer = newJNull()
  case request["operation"].getStr()
  of "query":
    if args.len != 3: raise newException(ValueError, "fixture arity")
    let text0 = fixtureText(args[0])
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let text1 = fixturePath(args[1], root)
    let a1 = if args[1].kind == JNull: nil else: text1.cstring
    let text2 = fixtureText(args[2])
    let a2 = if args[2].kind == JNull: nil else: text2.cstring
    answer = fixtureCString(zram_native_query(a0, a1, a2))
  of "attr":
    if args.len != 2: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    var a1 = cint(parseBiggestInt(fixtureText(args[1])))
    answer = fixtureCString(zram_native_attr(a0, addr a1))
    output.add(newJString($a1))
  of "verify_attachment":
    if args.len != 6: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let text1 = fixturePath(args[1], root)
    let a1 = if args[1].kind == JNull: nil else: text1.cstring
    let text2 = fixturePath(args[2], root)
    let a2 = if args[2].kind == JNull: nil else: text2.cstring
    let text3 = fixtureText(args[3])
    let a3 = if args[3].kind == JNull: nil else: text3.cstring
    let text4 = fixturePath(args[4], root)
    let a4 = if args[4].kind == JNull: nil else: text4.cstring
    let text5 = fixturePath(args[5], root)
    let a5 = if args[5].kind == JNull: nil else: text5.cstring
    answer = newJString($zram_native_verify_attachment(a0, a1, a2, a3, a4, a5))
  of "recompress_pages":
    if args.len != 11: raise newException(ValueError, "fixture arity")
    let a0 = cint(parseBiggestInt(fixtureText(args[0])))
    let a1 = cint(parseBiggestInt(fixtureText(args[1])))
    let a2 = cint(parseBiggestInt(fixtureText(args[2])))
    let a3 = uint64(parseBiggestUInt(fixtureText(args[3])))
    let a4 = uint64(parseBiggestUInt(fixtureText(args[4])))
    let a5 = uint64(parseBiggestUInt(fixtureText(args[5])))
    let a6 = uint64(parseBiggestUInt(fixtureText(args[6])))
    let a7 = uint64(parseBiggestUInt(fixtureText(args[7])))
    let a8 = uint64(parseBiggestUInt(fixtureText(args[8])))
    let a9 = uint64(parseBiggestUInt(fixtureText(args[9])))
    let a10 = uint64(parseBiggestUInt(fixtureText(args[10])))
    answer = newJString($zram_native_recompress_pages(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10))
  of "recompress_backoff":
    if args.len != 3: raise newException(ValueError, "fixture arity")
    let text0 = fixtureText(args[0])
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let a1 = cdouble(parseFloat(fixtureText(args[1])))
    let a2 = cint(parseBiggestInt(fixtureText(args[2])))
    answer = newJString($zram_native_recompress_backoff(a0, a1, a2))
  of "limit":
    if args.len != 5: raise newException(ValueError, "fixture arity")
    let a0 = uint64(parseBiggestUInt(fixtureText(args[0])))
    let a1 = uint64(parseBiggestUInt(fixtureText(args[1])))
    let a2 = uint64(parseBiggestUInt(fixtureText(args[2])))
    let a3 = uint64(parseBiggestUInt(fixtureText(args[3])))
    let a4 = uint64(parseBiggestUInt(fixtureText(args[4])))
    answer = newJString($zram_native_limit(a0, a1, a2, a3, a4))
  of "write":
    if args.len != 3: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let text1 = fixtureText(args[1])
    let a1 = if args[1].kind == JNull: nil else: text1.cstring
    let text2 = fixtureText(args[2])
    let a2 = if args[2].kind == JNull: nil else: text2.cstring
    answer = newJString($zram_native_write(a0, a1, a2))
  of "checkpoint_save":
    if args.len != 4: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let text1 = fixturePath(args[1], root)
    let a1 = if args[1].kind == JNull: nil else: text1.cstring
    let text2 = fixtureText(args[2])
    let a2 = if args[2].kind == JNull: nil else: text2.cstring
    let a3 = cdouble(parseFloat(fixtureText(args[3])))
    answer = newJString($zram_native_checkpoint_save(a0, a1, a2, a3))
  of "checkpoint_read":
    if args.len != 4: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let text1 = fixturePath(args[1], root)
    let a1 = if args[1].kind == JNull: nil else: text1.cstring
    let a2 = cdouble(parseFloat(fixtureText(args[2])))
    var a3 = cint(parseBiggestInt(fixtureText(args[3])))
    answer = fixtureCString(zram_native_checkpoint_read(a0, a1, a2, addr a3))
    output.add(newJString($a3))
  of "reactor_open":
    if args.len != 8: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let a1 = cint(parseBiggestInt(fixtureText(args[1])))
    let a2 = cint(parseBiggestInt(fixtureText(args[2])))
    let a3 = cint(parseBiggestInt(fixtureText(args[3])))
    let a4 = cint(parseBiggestInt(fixtureText(args[4])))
    let a5 = cint(parseBiggestInt(fixtureText(args[5])))
    let a6 = cint(parseBiggestInt(fixtureText(args[6])))
    let a7 = cint(parseBiggestInt(fixtureText(args[7])))
    answer = newJString($zram_native_reactor_open(a0, a1, a2, a3, a4, a5, a6, a7))
  of "reactor_wait":
    if args.len != 2: raise newException(ValueError, "fixture arity")
    let a0 = cint(parseBiggestInt(fixtureText(args[0])))
    let a1 = cint(parseBiggestInt(fixtureText(args[1])))
    answer = newJString($zram_native_reactor_wait(a0, a1))
  of "reactor_arm":
    if args.len != 1: raise newException(ValueError, "fixture arity")
    let a0 = cdouble(parseFloat(fixtureText(args[0])))
    answer = newJString($zram_native_reactor_arm(a0))
  of "reactor_close":
    if args.len != 0: raise newException(ValueError, "fixture arity")
    zram_native_reactor_close()
  of "refresh_ledger":
    if args.len != 6: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let text1 = fixturePath(args[1], root)
    let a1 = if args[1].kind == JNull: nil else: text1.cstring
    let text2 = fixturePath(args[2], root)
    let a2 = if args[2].kind == JNull: nil else: text2.cstring
    let text3 = fixturePath(args[3], root)
    let a3 = if args[3].kind == JNull: nil else: text3.cstring
    let text4 = fixturePath(args[4], root)
    let a4 = if args[4].kind == JNull: nil else: text4.cstring
    let text5 = fixtureText(args[5])
    let a5 = if args[5].kind == JNull: nil else: text5.cstring
    answer = newJString($zram_native_refresh_ledger(a0, a1, a2, a3, a4, a5))
  of "ledger_allowance":
    if args.len != 13: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let text1 = fixturePath(args[1], root)
    let a1 = if args[1].kind == JNull: nil else: text1.cstring
    let text2 = fixturePath(args[2], root)
    let a2 = if args[2].kind == JNull: nil else: text2.cstring
    let text3 = fixturePath(args[3], root)
    let a3 = if args[3].kind == JNull: nil else: text3.cstring
    let text4 = fixturePath(args[4], root)
    let a4 = if args[4].kind == JNull: nil else: text4.cstring
    let text5 = fixtureText(args[5])
    let a5 = if args[5].kind == JNull: nil else: text5.cstring
    let a6 = uint64(parseBiggestUInt(fixtureText(args[6])))
    let a7 = uint64(parseBiggestUInt(fixtureText(args[7])))
    let a8 = uint64(parseBiggestUInt(fixtureText(args[8])))
    let a9 = uint64(parseBiggestUInt(fixtureText(args[9])))
    let a10 = cint(parseBiggestInt(fixtureText(args[10])))
    let a11 = cint(parseBiggestInt(fixtureText(args[11])))
    let a12 = cint(parseBiggestInt(fixtureText(args[12])))
    answer = newJString($zram_native_ledger_allowance(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12))
  of "classify_pressure":
    if args.len != 23: raise newException(ValueError, "fixture arity")
    let a0 = int64(parseBiggestInt(fixtureText(args[0])))
    let a1 = int64(parseBiggestInt(fixtureText(args[1])))
    let a2 = int64(parseBiggestInt(fixtureText(args[2])))
    let a3 = int64(parseBiggestInt(fixtureText(args[3])))
    let a4 = int64(parseBiggestInt(fixtureText(args[4])))
    let a5 = int64(parseBiggestInt(fixtureText(args[5])))
    let a6 = int64(parseBiggestInt(fixtureText(args[6])))
    let a7 = int64(parseBiggestInt(fixtureText(args[7])))
    let a8 = cint(parseBiggestInt(fixtureText(args[8])))
    let a9 = cint(parseBiggestInt(fixtureText(args[9])))
    let a10 = uint64(parseBiggestUInt(fixtureText(args[10])))
    let a11 = uint64(parseBiggestUInt(fixtureText(args[11])))
    let a12 = uint64(parseBiggestUInt(fixtureText(args[12])))
    let a13 = uint64(parseBiggestUInt(fixtureText(args[13])))
    let a14 = uint64(parseBiggestUInt(fixtureText(args[14])))
    let a15 = uint64(parseBiggestUInt(fixtureText(args[15])))
    let a16 = uint64(parseBiggestUInt(fixtureText(args[16])))
    let a17 = uint64(parseBiggestUInt(fixtureText(args[17])))
    let a18 = uint64(parseBiggestUInt(fixtureText(args[18])))
    let a19 = cint(parseBiggestInt(fixtureText(args[19])))
    let a20 = cint(parseBiggestInt(fixtureText(args[20])))
    var a21 = cint(parseBiggestInt(fixtureText(args[21])))
    var a22 = cint(parseBiggestInt(fixtureText(args[22])))
    answer = newJString($zram_native_classify_pressure(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11, a12, a13, a14, a15, a16, a17, a18, a19, a20, addr a21, addr a22))
    output.add(newJString($a21))
    output.add(newJString($a22))
  of "io_pair":
    if args.len != 3: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    var a1 = int64(parseBiggestInt(fixtureText(args[1])))
    var a2 = int64(parseBiggestInt(fixtureText(args[2])))
    answer = newJString($zram_native_io_pair(a0, addr a1, addr a2))
    output.add(newJString($a1))
    output.add(newJString($a2))
  of "wear_allowance":
    if args.len != 12: raise newException(ValueError, "fixture arity")
    let a0 = uint64(parseBiggestUInt(fixtureText(args[0])))
    let a1 = uint64(parseBiggestUInt(fixtureText(args[1])))
    let a2 = uint64(parseBiggestUInt(fixtureText(args[2])))
    let a3 = uint64(parseBiggestUInt(fixtureText(args[3])))
    let a4 = uint64(parseBiggestUInt(fixtureText(args[4])))
    let a5 = uint64(parseBiggestUInt(fixtureText(args[5])))
    let a6 = uint64(parseBiggestUInt(fixtureText(args[6])))
    let a7 = uint64(parseBiggestUInt(fixtureText(args[7])))
    let a8 = uint64(parseBiggestUInt(fixtureText(args[8])))
    let a9 = cint(parseBiggestInt(fixtureText(args[9])))
    let a10 = cint(parseBiggestInt(fixtureText(args[10])))
    let a11 = cint(parseBiggestInt(fixtureText(args[11])))
    answer = newJString($zram_native_wear_allowance(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, a11))
  of "media_factor":
    if args.len != 6: raise newException(ValueError, "fixture arity")
    let a0 = cint(parseBiggestInt(fixtureText(args[0])))
    let a1 = cint(parseBiggestInt(fixtureText(args[1])))
    let a2 = cint(parseBiggestInt(fixtureText(args[2])))
    let a3 = cint(parseBiggestInt(fixtureText(args[3])))
    let a4 = cint(parseBiggestInt(fixtureText(args[4])))
    let a5 = cint(parseBiggestInt(fixtureText(args[5])))
    answer = newJString($zram_native_media_factor(a0, a1, a2, a3, a4, a5))
  of "working_set":
    if args.len != 5: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let a1 = cdouble(parseFloat(fixtureText(args[1])))
    let a2 = cint(parseBiggestInt(fixtureText(args[2])))
    let a3 = cint(parseBiggestInt(fixtureText(args[3])))
    let a4 = cint(parseBiggestInt(fixtureText(args[4])))
    answer = newJString($zram_native_working_set(a0, a1, a2, a3, a4))
  of "observe":
    if args.len != 15: raise newException(ValueError, "fixture arity")
    let a0 = cint(parseBiggestInt(fixtureText(args[0])))
    let a1 = cint(parseBiggestInt(fixtureText(args[1])))
    let a2 = cdouble(parseFloat(fixtureText(args[2])))
    let a3 = cdouble(parseFloat(fixtureText(args[3])))
    let a4 = cdouble(parseFloat(fixtureText(args[4])))
    let a5 = cint(parseBiggestInt(fixtureText(args[5])))
    let a6 = cint(parseBiggestInt(fixtureText(args[6])))
    let a7 = cint(parseBiggestInt(fixtureText(args[7])))
    let a8 = cint(parseBiggestInt(fixtureText(args[8])))
    let a9 = cint(parseBiggestInt(fixtureText(args[9])))
    let a10 = cint(parseBiggestInt(fixtureText(args[10])))
    var a11 = cint(parseBiggestInt(fixtureText(args[11])))
    var a12 = cdouble(parseFloat(fixtureText(args[12])))
    var a13 = cdouble(parseFloat(fixtureText(args[13])))
    var a14 = cdouble(parseFloat(fixtureText(args[14])))
    answer = newJString($zram_native_observe(a0, a1, a2, a3, a4, a5, a6, a7, a8, a9, a10, addr a11, addr a12, addr a13, addr a14))
    output.add(newJString($a11))
    output.add(newJString($a12))
    output.add(newJString($a13))
    output.add(newJString($a14))
  of "pressure_set":
    if args.len != 11: raise newException(ValueError, "fixture arity")
    let text0 = fixturePath(args[0], root)
    let a0 = if args[0].kind == JNull: nil else: text0.cstring
    let a1 = cint(parseBiggestInt(fixtureText(args[1])))
    let a2 = cint(parseBiggestInt(fixtureText(args[2])))
    var a3 = int64(parseBiggestInt(fixtureText(args[3])))
    var a4 = int64(parseBiggestInt(fixtureText(args[4])))
    var a5 = int64(parseBiggestInt(fixtureText(args[5])))
    var a6 = int64(parseBiggestInt(fixtureText(args[6])))
    var a7 = int64(parseBiggestInt(fixtureText(args[7])))
    var a8 = int64(parseBiggestInt(fixtureText(args[8])))
    var a9 = int64(parseBiggestInt(fixtureText(args[9])))
    var a10 = int64(parseBiggestInt(fixtureText(args[10])))
    answer = newJString($zram_native_pressure_set(a0, a1, a2, addr a3, addr a4, addr a5, addr a6, addr a7, addr a8, addr a9, addr a10))
    output.add(newJString($a3))
    output.add(newJString($a4))
    output.add(newJString($a5))
    output.add(newJString($a6))
    output.add(newJString($a7))
    output.add(newJString($a8))
    output.add(newJString($a9))
    output.add(newJString($a10))
  of "io_pressure":
    if args.len != 1: raise newException(ValueError,"fixture arity")
    let v = runtimeIoPressure(fixtureConfig(args[0],root))
    answer = newJString($( %*{"state":v.state,"reason":v.reason,"throttled":v.throttled,
      "some":v.some,"full":v.full}))
  of "io_tune":
    if args.len != 3: raise newException(ValueError,"fixture arity")
    let cfg = fixtureConfig(args[0],root)
    let v = runtimeIo(cfg,cint(parseInt(fixtureText(args[1]))),parseBiggestUInt(fixtureText(args[2])))
    answer = newJString($( %*{"throttled":v.throttled,"batch": $v.batch,"pass": $v.pass}))
  of "queue_paths":
    if args.len != 1: raise newException(ValueError,"fixture arity")
    answer = newJString($( %runtimeQueuePaths(fixtureConfig(args[0],root))))
  of "scan_limit":
    if args.len != 4: raise newException(ValueError,"fixture arity")
    answer = newJString($runtimeScanLimit(parseBiggestUInt(fixtureText(args[0])),
      parseBiggestUInt(fixtureText(args[1])),parseBiggestUInt(fixtureText(args[2])),
      parseBiggestUInt(fixtureText(args[3]))))
  of "active_tiers":
    if args.len != 1: raise newException(ValueError,"fixture arity")
    answer = newJString($( %runtimeActiveTiers(fixtureConfig(args[0],root))))
  of "secondary_algorithms":
    if args.len != 1: raise newException(ValueError,"fixture arity")
    answer = newJString($( %policy.secondaryAlgorithms(fixtureText(args[0]))))
  of "page_spec":
    if args.len != 4: raise newException(ValueError,"fixture arity")
    let v = boundedPageSpec(fixtureText(args[0]),parseBiggestUInt(fixtureText(args[1])),
      parseBiggestUInt(fixtureText(args[2])),parseInt(fixtureText(args[3])))
    answer = newJString($( %*{"spec":v.spec,"pages": $v.pages}))
  of "remaining":
    if args.len != 3: raise newException(ValueError,"fixture arity")
    answer = newJString($runtimeRemaining(parseBiggestUInt(fixtureText(args[0])),
      parseBiggestUInt(fixtureText(args[1])),parseBiggestUInt(fixtureText(args[2]))))
  of "batch_accepted":
    if args.len != 2: raise newException(ValueError,"fixture arity")
    answer = newJString($int(runtimeBatchAccepted(parseBiggestUInt(fixtureText(args[0])),
      parseBiggestUInt(fixtureText(args[1])))))
  of "runtime_attribute":
    if args.len != 3: raise newException(ValueError,"fixture arity")
    answer = newJString($runtimeAttribute(fixtureConfig(args[0],root),fixtureText(args[1]),fixtureText(args[2])))
  of "runtime_maintenance":
    if args.len != 3: raise newException(ValueError,"fixture arity")
    let cfg = fixtureConfig(args[0],root)
    if renabled(cfg,"ZRAM_WRITEBACK_ENABLED"): raise newException(ValueError,"fixture backing disabled")
    let v = runtimeMaintenance(cfg,cint(parseInt(fixtureText(args[1]))),fixtureText(args[2]))
    answer = newJString($( %*{"reason":v.reason,"recompressed": $v.recompressed,
      "written": $v.written,"scan_sampled":v.scanSampled,"scan_available":v.scanAvailable,
      "scan_truncated":v.scanTruncated,"scanned":v.scanned,"compacted":v.compacted}))
  of "metrics":
    if args.len != 2: raise newException(ValueError,"fixture arity")
    let cfg = fixtureConfig(args[0],root)
    if renabled(cfg,"ZRAM_WRITEBACK_ENABLED"): raise newException(ValueError,"fixture backing disabled")
    answer = newJString($int(ownerMetrics(cfg,"fixture",RuntimePass(state:cint(parseInt(fixtureText(args[1]))),reason:"fixture"))))
  of "control_request":
    if args.len != 2: raise newException(ValueError,"fixture arity")
    let v = ownerRequest(fixtureText(args[0]),parseInt(fixtureText(args[1])))
    answer = newJString($( %*{"kind":v.kind,"state":v.state,"spec":v.spec}))
  of "control_frame":
    if args.len != 1: raise newException(ValueError,"fixture arity")
    let fd = cint(parseInt(fixtureText(args[0])))
    if fd < 3: raise newException(ValueError,"fixture descriptor")
    answer = newJString(readControl(fd))
  of "owner_lock":
    if args.len != 1: raise newException(ValueError,"fixture arity")
    let path = fixturePath(args[0],root)
    let fd = ownerLock(path.cstring)
    answer = newJString($int(fd >= 0))
    if fd >= 0: discard posix.close(fd)
  of "trigger_audit":
    if args.len != 2: raise newException(ValueError,"fixture arity")
    answer = newJString(runtimeTriggerAudit(parseJson(fixtureText(args[0])),parseJson(fixtureText(args[1]))))
  of "safe_log":
    if args.len != 1: raise newException(ValueError,"fixture arity")
    answer = newJString(policy.safeLogMessage(fixtureText(args[0])))
  else: raise newException(ValueError, "unknown fixture operation")
  result = %*{"value": answer, "outputs": output}

proc fixtureMain(): int =
  if paramCount() != 1 or paramStr(1) != getCurrentDir(): return 64
  let root = paramStr(1)
  var line: string
  while stdin.readLine(line):
    if line.len > 65536: return 65
    try:
      stdout.writeLine($fixtureCall(parseJson(line), root))
      stdout.flushFile()
    except CatchableError as err:
      stdout.writeLine($( %*{"error": err.msg}))
      stdout.flushFile()
  return 0

quit(fixtureMain())
