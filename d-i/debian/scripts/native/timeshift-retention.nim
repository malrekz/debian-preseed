# Bounded, read-only retention planning for an already validated, newest-first
# Timeshift listing. No filesystem, process, configuration or mutation access.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported Timeshift native target".}

import std/[algorithm, json, sets, strutils]

proc TimeshiftNativeNimMain() {.cdecl, importc.}

proc timeshift_native_init() {.exportc, dynlib, cdecl.} =
  TimeshiftNativeNimMain()

proc timeshift_native_abi(): cint {.exportc, dynlib, cdecl.} = 2

const maxRecords = 32768
# The owner is a synchronous, single-threaded Perl retention transaction.
# The result is borrowed until the next call and copied by the FFI binding.
var decision: array[maxRecords + 1, char]

proc timeshift_native_plan(masks: cstring, daily, weekly, monthly,
                           manual: cuint): cstring {.exportc, dynlib, cdecl.} =
  if masks == nil: return nil
  var remaining = [daily, weekly, monthly, manual]
  for limit in remaining:
    if limit > 100: return nil
  for index in 0..maxRecords:
    let item = masks[index]
    if item == '\0':
      decision[index] = '\0'
      return cast[cstring](addr decision[0])
    if index == maxRecords: return nil
    # ASCII A + five-bit mask: daily, weekly, monthly, on-demand, protected.
    let mask = ord(item) - ord('A')
    if mask <= 0 or mask > 31: return nil
    var keep = (mask and 16) != 0
    if not keep:
      for tag in 0..<4:
        if (mask and (1 shl tag)) != 0 and remaining[tag] > 0:
          dec remaining[tag]
          keep = true
    decision[index] = (if keep: '0' else: '1')
  return nil

# Parse the captured listing only; no command or filesystem authority.
# Unsupported input returns nil; the owner defers deletion without fallback.
const maxListing = 1048576
const maxResponse = 8 * 1024 * 1024
var listingResponse: string

proc columns(line: string): seq[string] =
  var start = 0
  var i = 0
  while i < line.len:
    if line[i] != ' ':
      inc i
      continue
    let gap = i
    while i < line.len and line[i] == ' ': inc i
    if i - gap >= 2:
      if gap > start: result.add(line[start..<gap])
      start = i
  if start < line.len: result.add(line[start..^1])

proc decimal(value: string): bool =
  if value.len == 0: return false
  for ch in value:
    if ch notin {'0'..'9'}: return false
  true

proc snapshotName(value: string): bool =
  if value.len != 19: return false
  for i, ch in value:
    case i
    of 4, 7, 13, 16:
      if ch != '-': return false
    of 10:
      if ch != '_': return false
    else:
      if ch notin {'0'..'9'}: return false
  true

proc timeshift_native_listing(data: cstring, length: csize_t): cstring {.exportc, dynlib, cdecl.} =
  if data == nil or length > maxListing.csize_t: return nil
  try:
    # ASCII listing grammar is intentionally narrower than Perl's Unicode
    # grammar. Reject unusual bytes rather than returning a partial native result.
    var input = newString(int(length))
    for i in 0..<int(length):
      let ch = data[i]
      if ch == '\0' or ord(ch) > 127: return nil
      input[i] = ch
    var names = initHashSet[string]()
    var rows: seq[JsonNode]
    for raw in input.split('\n'):
      var line = raw
      if line.endsWith("\r"): line.setLen(line.len - 1)
      let fields = columns(line)
      if fields.len < 4 or not decimal(fields[0]) or fields[1] != ">" or
          not snapshotName(fields[2]): continue
      var valid = true
      var tags: seq[string]
      var seen: set[char]
      var protected = fields.len > 4
      for ch in fields[3]:
        let tag = case ch
          of 'B': "boot"
          of 'D': "daily"
          of 'H': "hourly"
          of 'M': "monthly"
          of 'O': "ondemand"
          of 'W': "weekly"
          of ' ', ',': ""
          else: "invalid"
        if tag == "invalid":
          valid = false
          break
        if tag.len == 0 or ch in seen: continue
        seen.incl(ch)
        tags.add(tag)
        if ch in {'B', 'H'}: protected = true
      if not valid or tags.len == 0: continue
      if fields[2] in names or rows.len >= maxRecords: return nil
      names.incl(fields[2])
      rows.add(%*{"name": fields[2], "tags": tags, "protected": ord(protected)})
    rows.sort(proc(a, b: JsonNode): int = cmp(b["name"].getStr(), a["name"].getStr()))
    listingResponse = $(%rows)
    if listingResponse.len > maxResponse: return nil
    return listingResponse.cstring
  except CatchableError:
    return nil
