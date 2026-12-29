## Bounded integral JSON for managed security protocols.
## No interpreter, permissive duplicate handling or floating-point coercion.
import std/[json, unicode]

type Cursor = object
  text: ptr string
  pos: int
  nodes: int

proc invalid() {.noreturn.} =
  raise newException(ValueError, "invalid managed JSON")

proc peek(c: Cursor): char {.inline.} =
  # Always initialize the scalar before the checked string access. EOF is
  # distinct from every JSON token; raw NUL is rejected by the parser.
  result = '\0'
  if c.pos >= 0 and c.pos < c.text[].len:
    result = c.text[][c.pos]

proc whitespace(c: var Cursor) =
  while c.pos < c.text[].len and c.text[][c.pos] in {' ', '\t', '\r', '\n'}:
    inc c.pos

proc require(c: var Cursor; ch: char) =
  if c.pos < 0 or c.pos >= c.text[].len or c.text[][c.pos] != ch: invalid()
  inc c.pos

proc hex4(c: var Cursor): int =
  if c.pos < 0 or c.pos > c.text[].len or c.text[].len - c.pos < 4: invalid()
  let endPos = c.pos + 4
  result = 0
  while c.pos < endPos:
    let ch = c.text[][c.pos]
    inc c.pos
    let digit = case ch
      of '0'..'9': ord(ch) - ord('0')
      of 'a'..'f': ord(ch) - ord('a') + 10
      of 'A'..'F': ord(ch) - ord('A') + 10
      else: -1
    if digit < 0: invalid()
    result = result * 16 + digit

proc appendSpan(c: Cursor; value: var string; first: int) =
  # A decoded segment is never longer than its original input. The cursor
  # has already admitted every byte in this contiguous range.
  let count = c.pos - first
  if count == 0: return
  let previous = value.len
  value.setLen(previous + count)
  copyMem(addr value[previous], unsafeAddr c.text[][first], count)

proc stringValue(c: var Cursor): string =
  c.require('"')
  var first = c.pos
  while c.pos < c.text[].len:
    let ch = c.text[][c.pos]
    if ch == '"':
      c.appendSpan(result, first)
      inc c.pos
      return
    if ord(ch) < 32: invalid()
    if ch != '\\':
      inc c.pos
      continue
    c.appendSpan(result, first)
    inc c.pos
    if c.pos >= c.text[].len: invalid()
    let escape = c.text[][c.pos]
    inc c.pos
    case escape
    of '"', '\\', '/': result.add(escape)
    of 'b': result.add(char(8))
    of 'f': result.add(char(12))
    of 'n': result.add('\n')
    of 'r': result.add('\r')
    of 't': result.add('\t')
    of 'u':
      var scalar = c.hex4()
      if scalar in 0xD800..0xDBFF:
        c.require('\\')
        c.require('u')
        let low = c.hex4()
        if low notin 0xDC00..0xDFFF: invalid()
        scalar = 0x10000 + (scalar - 0xD800) * 1024 + low - 0xDC00
      elif scalar in 0xDC00..0xDFFF:
        invalid()
      result.add(toUTF8(Rune(scalar)))
    else: invalid()
    first = c.pos
  invalid()

proc literal(c: var Cursor; value: string) =
  for ch in value: c.require(ch)

proc integral(c: var Cursor): BiggestInt =
  ## Scan once without a temporary substring or a second numeric parser.
  ## Accumulate negatively so low(BiggestInt) remains representable.
  let negative = c.peek == '-'
  if negative: inc c.pos
  if c.pos >= c.text[].len: invalid()
  if c.text[][c.pos] == '0':
    inc c.pos
    if c.peek in {'0'..'9', '.', 'e', 'E'}: invalid()
    return 0
  if c.text[][c.pos] notin {'1'..'9'}: invalid()
  var limit = -high(BiggestInt)
  if negative: limit = low(BiggestInt)
  let cutoff = limit div 10
  var accumulator: BiggestInt = 0
  while c.pos < c.text[].len and c.text[][c.pos] in {'0'..'9'}:
    let digit = BiggestInt(ord(c.text[][c.pos]) - ord('0'))
    # Both guards precede the arithmetic, including the minimum signed value.
    if accumulator < cutoff: invalid()
    accumulator *= 10
    if accumulator < limit + digit: invalid()
    accumulator -= digit
    inc c.pos
  # The managed protocol rejects fractional/exponent forms, even if integral.
  if c.peek in {'.', 'e', 'E'}: invalid()
  if negative: return accumulator
  return -accumulator

proc parseValue(c: var Cursor; depth: int): JsonNode =
  if depth > 32 or c.nodes >= 16384: invalid()
  inc c.nodes
  c.whitespace()
  case c.peek
  of '{':
    inc c.pos
    result = newJObject()
    c.whitespace()
    if c.peek == '}':
      inc c.pos
      return
    while true:
      c.whitespace()
      let key = c.stringValue()
      if result.hasKey(key): invalid()
      c.whitespace()
      c.require(':')
      result[key] = c.parseValue(depth + 1)
      c.whitespace()
      if c.peek == '}':
        inc c.pos
        break
      c.require(',')
  of '[':
    inc c.pos
    result = newJArray()
    c.whitespace()
    if c.peek == ']':
      inc c.pos
      return
    while true:
      result.add(c.parseValue(depth + 1))
      c.whitespace()
      if c.peek == ']':
        inc c.pos
        break
      c.require(',')
  of '"': result = newJString(c.stringValue())
  of 't':
    c.literal("true")
    result = newJBool(true)
  of 'f':
    c.literal("false")
    result = newJBool(false)
  of 'n':
    c.literal("null")
    result = newJNull()
  of '-', '0'..'9':
    result = newJInt(c.integral())
  else: invalid()

proc parseManagedJson*(text: string; maximum: int): JsonNode =
  if text.len == 0 or text.len > maximum or validateUtf8(text) != -1:
    invalid()
  var c = Cursor(text: unsafeAddr text)
  result = c.parseValue(0)
  c.whitespace()
  if c.pos != text.len: invalid()
