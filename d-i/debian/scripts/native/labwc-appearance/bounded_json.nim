## Strict, bounded JSON data admission shared by native application owners.
## No filesystem, GTK, interpreter, process or privileged operations.
import std/[json, math, strutils, unicode, sets]

type
  DataError* = object of CatchableError
  JsonLimits* = object
    bytes*, depth*, nodes*, members*, stringBytes*: int
  Parser = object
    data: ptr string
    pos, nodes: int
    limits: JsonLimits

const
  RegistryJsonLimits* = JsonLimits(bytes: 8 * 1024 * 1024, depth: 16,
    nodes: 100_000, members: 8192, stringBytes: 32 * 1024)
  CatalogJsonLimits* = JsonLimits(bytes: 256 * 1024, depth: 12,
    nodes: 16384, members: 1024, stringBytes: 2048)

proc invalid*(message: string) {.noreturn.} =
  raise newException(DataError, message)

proc whitespace(p: var Parser) =
  while p.pos < p.data[].len and p.data[][p.pos] in {' ', '\t', '\r', '\n'}:
    inc p.pos

proc consume(p: var Parser; ch: char): bool =
  result = false
  if p.pos < p.data[].len and p.data[][p.pos] == ch:
    inc p.pos
    return true

proc expect(p: var Parser; ch: char) =
  if not p.consume(ch):
    invalid("invalid JSON delimiter")

proc appendSegment(p: Parser; value: var string; first, last: int) =
  if first < 0 or last < first or last > p.data[].len:
    invalid("invalid JSON string span")
  let count = last - first
  if count > p.limits.stringBytes - value.len:
    invalid("JSON string exceeds limit")
  if count != 0:
    # The parser input and its decoded output have separate ownership.
    # Copy the validated span directly, without allocating a substring.
    let previous = value.len
    value.setLen(previous + count)
    copyMem(addr value[previous], unsafeAddr p.data[][first], count)

proc hexDigit(ch: char): int =
  case ch
  of '0'..'9': return ord(ch) - ord('0')
  of 'a'..'f': return ord(ch) - ord('a') + 10
  of 'A'..'F': return ord(ch) - ord('A') + 10
  else: invalid("invalid JSON unicode escape")

proc hexQuad(p: var Parser; limit: int): int =
  if limit > p.data[].len or p.pos < 0 or p.pos > limit or limit - p.pos < 4:
    invalid("truncated JSON unicode escape")
  let finish = p.pos + 4
  result = 0
  while p.pos < finish:
    result = result * 16 + hexDigit(p.data[][p.pos])
    inc p.pos

proc appendEscape(p: var Parser; value: var string; limit: int) =
  # The backslash has already been consumed. The caller owns the span.
  if p.pos >= limit:
    invalid("truncated JSON escape")
  let esc = p.data[][p.pos]
  inc p.pos
  case esc
  of '"', '\\', '/': value.add(esc)
  of 'b': value.add('\b')
  of 'f': value.add('\f')
  of 'n': value.add('\n')
  of 'r': value.add('\r')
  of 't': value.add('\t')
  of 'u':
    var code = p.hexQuad(limit)
    if code in 0xD800 .. 0xDBFF:
      if limit - p.pos < 2:
        invalid("truncated JSON surrogate pair")
      p.expect('\\')
      p.expect('u')
      let low = p.hexQuad(limit)
      if low notin 0xDC00 .. 0xDFFF:
        invalid("unpaired JSON unicode surrogate")
      code = 0x10000 + (code - 0xD800) * 1024 + low - 0xDC00
    elif code in 0xDC00 .. 0xDFFF:
      invalid("unpaired JSON unicode surrogate")
    value.add(toUTF8(Rune(code)))
  else: invalid("invalid JSON escape")

proc readString(p: var Parser): string =
  p.expect('"')
  var first = p.pos
  while p.pos < p.data[].len:
    if p.pos - first > p.limits.stringBytes - result.len:
      invalid("JSON string exceeds limit")
    let ch = p.data[][p.pos]
    if ch == '"':
      p.appendSegment(result, first, p.pos)
      inc p.pos
      return
    if ord(ch) < 32:
      invalid("unescaped JSON control character")
    if ch != '\\':
      inc p.pos
      continue
    p.appendSegment(result, first, p.pos)
    inc p.pos
    p.appendEscape(result, p.data[].len)
    if result.len > p.limits.stringBytes:
      invalid("JSON string exceeds limit")
    first = p.pos
  invalid("unterminated JSON string")

proc readNumber(p: var Parser): JsonNode =
  let first = p.pos
  let negative = p.consume('-')
  var integral: BiggestInt = 0
  var overflow = false
  var limit = -high(BiggestInt)
  if negative: limit = low(BiggestInt)
  let cutoff = limit div 10
  if p.consume('0'):
    if p.pos < p.data[].len and p.data[][p.pos] in {'0'..'9'}:
      invalid("invalid JSON number")
  else:
    if p.pos >= p.data[].len or p.data[][p.pos] notin {'1'..'9'}:
      invalid("invalid JSON number")
    while p.pos < p.data[].len and p.data[][p.pos] in {'0'..'9'}:
      if p.pos - first >= 128: invalid("JSON number exceeds limit")
      if not overflow:
        let digit = BiggestInt(ord(p.data[][p.pos]) - ord('0'))
        if integral < cutoff:
          overflow = true
        else:
          integral *= 10
          if integral < limit + digit:
            overflow = true
          else:
            integral -= digit
      inc p.pos
  var floating = false
  if p.consume('.'):
    floating = true
    let start = p.pos
    while p.pos < p.data[].len and p.data[][p.pos] in {'0'..'9'}:
      if p.pos - first >= 128: invalid("JSON number exceeds limit")
      inc p.pos
    if p.pos == start:
      invalid("invalid JSON fraction")
  if p.consume('e') or p.consume('E'):
    floating = true
    if not p.consume('+'):
      discard p.consume('-')
    let start = p.pos
    while p.pos < p.data[].len and p.data[][p.pos] in {'0'..'9'}:
      if p.pos - first >= 128: invalid("JSON number exceeds limit")
      inc p.pos
    if p.pos == start:
      invalid("invalid JSON exponent")
  if p.pos - first > 128:
    invalid("JSON number exceeds limit")
  if not floating:
    if overflow: invalid("JSON number is outside supported range")
    if negative: return newJInt(integral)
    return newJInt(-integral)
  # Large integer parts can be valid in a floating-point token. Only that
  # grammar needs the existing floating parser and a temporary substring.
  try:
    let value = parseFloat(p.data[][first ..< p.pos])
    if classify(value) in {fcNan, fcInf, fcNegInf}:
      invalid("nonfinite JSON number")
    return newJFloat(value)
  except ValueError:
    invalid("JSON number is outside supported range")

proc keyword(p: var Parser; word: string) =
  if p.pos < 0 or p.pos > p.data[].len or word.len > p.data[].len - p.pos:
    invalid("invalid JSON literal")
  for i in 0..<word.len:
    if p.data[][p.pos + i] != word[i]: invalid("invalid JSON literal")
  p.pos += word.len

proc readValue(p: var Parser; depth: int): JsonNode =
  if depth > p.limits.depth or p.nodes >= p.limits.nodes:
    invalid("JSON structure exceeds limit")
  inc p.nodes
  p.whitespace()
  if p.pos >= p.data[].len:
    invalid("truncated JSON value")
  case p.data[][p.pos]
  of '{':
    inc p.pos
    result = newJObject()
    p.whitespace()
    if p.consume('}'):
      return
    while true:
      if result.len >= p.limits.members:
        invalid("JSON object exceeds member limit")
      p.whitespace()
      let key = p.readString()
      if result.hasKey(key):
        invalid("duplicate JSON object key")
      p.whitespace()
      p.expect(':')
      result[key] = p.readValue(depth + 1)
      p.whitespace()
      if p.consume('}'):
        return
      p.expect(',')
  of '[':
    inc p.pos
    result = newJArray()
    p.whitespace()
    if p.consume(']'):
      return
    while true:
      if result.len >= p.limits.members:
        invalid("JSON array exceeds member limit")
      result.add(p.readValue(depth + 1))
      p.whitespace()
      if p.consume(']'):
        return
      p.expect(',')
  of '"': result = newJString(p.readString())
  of 't':
    p.keyword("true")
    result = newJBool(true)
  of 'f':
    p.keyword("false")
    result = newJBool(false)
  of 'n':
    p.keyword("null")
    result = newJNull()
  of '-', '0'..'9':
    result = p.readNumber()
  else:
    invalid("invalid JSON value")

proc strictJson*(data: string; limits: JsonLimits): JsonNode =
  if limits.bytes <= 0 or limits.depth <= 0 or limits.depth > 32 or
      limits.nodes <= 0 or limits.members <= 0 or limits.stringBytes <= 0:
    invalid("invalid JSON budget")
  if data.len == 0 or data.len > limits.bytes or validateUtf8(data) != -1:
    invalid("JSON input exceeds limit or is not UTF-8")
  var parser = Parser(data: unsafeAddr data, limits: limits)
  result = parser.readValue(0)
  parser.whitespace()
  if parser.pos != data.len:
    invalid("trailing JSON data")

proc requireObject*(node: JsonNode) =
  if node == nil or node.kind != JObject:
    invalid("invalid data object schema")

proc requireObjectKey*(node: JsonNode; name: string) =
  if not node.hasKey(name):
    invalid("missing data object member")

proc requireObjectCount*(node: JsonNode; expected: int) =
  if node.len != expected:
    invalid("invalid data object schema")

template exactKeys*(node: JsonNode; names: openArray[string]) =
  block:
    let bjNode = node
    requireObject(bjNode)
    var bjCount = 0
    for bjName in names:
      inc bjCount
      requireObjectKey(bjNode, bjName)
    requireObjectCount(bjNode, bjCount)

proc requireArray*(node: JsonNode; minimum, maximum: int) =
  if node == nil or node.kind != JArray or node.len < minimum or node.len > maximum:
    invalid("invalid data array size")

proc requireText*(node: JsonNode; minimum, maximum: int): string =
  if node == nil or node.kind != JString:
    invalid("expected data string")
  result = node.getStr()
  if result.len < minimum or result.len > maximum:
    invalid("invalid data string size")
  for ch in result:
    if ord(ch) < 32 or ord(ch) == 127:
      invalid("control character in data string")

proc requireInt*(node: JsonNode; minimum, maximum: int): int =
  if node == nil or node.kind != JInt:
    invalid("expected data integer")
  let value = node.getBiggestInt()
  if value < BiggestInt(minimum) or value > BiggestInt(maximum):
    invalid("data integer outside supported range")
  return int(value)

proc requireBool*(node: JsonNode): bool =
  if node == nil or node.kind != JBool:
    invalid("expected data boolean")
  return node.getBool()

type
  JsonStringEntry* = object
    identity*, value*, member*: string
    first*, last*: int # Quoted token's half-open source range.
  IndexedParser = object
    parser: Parser
    jsonc: bool
    entries: seq[JsonStringEntry]

proc indexedTrivia(p: var IndexedParser) =
  let data = p.parser.data
  while true:
    p.parser.whitespace()
    let pos = p.parser.pos
    if not p.jsonc or data[].len - pos < 2 or data[][pos] != '/': return
    case data[][pos + 1]
    of '/':
      p.parser.pos += 2
      while p.parser.pos < data[].len and data[][p.parser.pos] notin {'\r', '\n'}:
        inc p.parser.pos
    of '*':
      let finish = data[].find("*/", pos + 2)
      if finish < 0: invalid("unterminated JSONC comment")
      p.parser.pos = finish + 2
    else: return

proc indexValue(p: var IndexedParser; identity: string; depth: int; member = "") =
  if depth > p.parser.limits.depth or p.parser.nodes >= p.parser.limits.nodes or
      identity.len > 8192:
    invalid("indexed JSON structure exceeds limit")
  inc p.parser.nodes
  p.indexedTrivia()
  if p.parser.pos >= p.parser.data[].len: invalid("truncated indexed JSON value")
  case p.parser.data[][p.parser.pos]
  of '{':
    inc p.parser.pos
    p.indexedTrivia()
    if p.parser.consume('}'): return
    var names = initHashSet[string]()
    while true:
      if names.len >= p.parser.limits.members: invalid("indexed JSON object exceeds limit")
      p.indexedTrivia()
      let key = p.parser.readString()
      if names.containsOrIncl(key): invalid("duplicate decoded JSON object key")
      p.indexedTrivia()
      p.parser.expect(':')
      p.indexValue(identity & "k" & $key.len & ":" & key, depth + 1, key)
      p.indexedTrivia()
      if p.parser.consume('}'): return
      p.parser.expect(',')
      p.indexedTrivia()
      if p.jsonc and p.parser.consume('}'): return
  of '[':
    inc p.parser.pos
    p.indexedTrivia()
    if p.parser.consume(']'): return
    var index = 0
    while true:
      if index >= p.parser.limits.members: invalid("indexed JSON array exceeds limit")
      p.indexValue(identity & "i" & $index & ":", depth + 1)
      inc index
      p.indexedTrivia()
      if p.parser.consume(']'): return
      p.parser.expect(',')
      p.indexedTrivia()
      if p.jsonc and p.parser.consume(']'): return
  of '"':
    let first = p.parser.pos
    let value = p.parser.readString()
    p.entries.add(JsonStringEntry(identity: identity, value: value, member: member,
      first: first, last: p.parser.pos))
  of 't': p.parser.keyword("true")
  of 'f': p.parser.keyword("false")
  of 'n': p.parser.keyword("null")
  of '-', '0'..'9': discard p.parser.readNumber()
  else: invalid("invalid indexed JSON value")

proc indexedJsonStrings*(data: string; jsonc = false): seq[JsonStringEntry] =
  ## Same lexical admission as strictJson. Comments and trailing commas are
  ## permitted only by the explicit JSONC policy. Never use JSONC for IPC,
  ## journals, catalog or registry documents.
  let limits = JsonLimits(bytes: 2 * 1024 * 1024, depth: 16, nodes: 32768,
    members: 4096, stringBytes: 32768)
  if data.len == 0 or data.len > limits.bytes or validateUtf8(data) != -1:
    invalid("indexed JSON input exceeds bounds or is not UTF-8")
  var p = IndexedParser(parser: Parser(data: unsafeAddr data, limits: limits), jsonc: jsonc)
  p.indexedTrivia()
  if p.parser.pos >= data.len or data[p.parser.pos] != '{':
    invalid("native JSON root must be an object")
  p.indexValue("", 0)
  p.indexedTrivia()
  if p.parser.pos != data.len: invalid("trailing indexed JSON data")
  return p.entries

proc decodedJsonString*(raw: string; entry: JsonStringEntry):
    tuple[value: string, boundaries: seq[int]] =
  ## Decode indexed strings using the same escape grammar as strictJson,
  ## without constructing a new JSON document for every escape or allocating
  ## a temporary one-byte string for every ordinary byte.
  if raw.len > 2 * 1024 * 1024 or entry.first < 0 or
      entry.last <= entry.first or entry.last > raw.len or
      entry.last - entry.first < 2 or entry.value.len > 32768 or
      entry.value.len > entry.last - entry.first - 2 or
      raw[entry.first] != '"' or raw[entry.last - 1] != '"':
    invalid("invalid JSON string source range")
  result.value = newStringOfCap(entry.value.len)
  result.boundaries = newSeqOfCap[int](entry.value.len + 1)
  let finish = entry.last - 1
  var reader = Parser(data: unsafeAddr raw, pos: entry.first + 1,
    limits: JsonLimits(stringBytes: entry.value.len))
  while reader.pos < finish:
    let start = reader.pos
    if raw[reader.pos] == '\\':
      inc reader.pos
      let previous = result.value.len
      reader.appendEscape(result.value, finish)
      if result.value.len > entry.value.len:
        invalid("JSON string decode/span mismatch")
      result.boundaries.add(start)
      # A multi-byte escaped scalar cannot be edited from its interior.
      var padRem = result.value.len - previous - 1
      while padRem > 0:
        dec padRem
        result.boundaries.add(-1)
    else:
      while reader.pos < finish and raw[reader.pos] != '\\':
        if raw[reader.pos] == '"' or ord(raw[reader.pos]) < 32:
          invalid("invalid unescaped JSON string byte")
        inc reader.pos
      reader.appendSegment(result.value, start, reader.pos)
      for offset in start ..< reader.pos:
        result.boundaries.add(offset)
  result.boundaries.add(finish)
  if result.value != entry.value or validateUtf8(result.value) != -1 or
      result.boundaries.len != result.value.len + 1:
    invalid("JSON string decode/span mismatch")
