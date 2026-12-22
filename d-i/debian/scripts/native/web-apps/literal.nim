## Bounded inert LuaJIT literal transport. This module is never imported by
## the isolated WPE payload. Authority-specific consumers validate each field.
import std/[json, unicode]
when not defined(webappFlatBuild):
  {.compile: "../application/preferences_eval.c".}

const maxLiteralBytes* = 64 * 1024
proc literalRaw(source: pointer; size: csize_t; output: pointer;
                capacity: csize_t; used: ptr csize_t): cint
  {.importc: "managed_webapp_literal", cdecl.}

type Decoder = object
  data: string
  cursor, nodes: int

proc invalid() {.noreturn.} =
  raise newException(ValueError, "invalid declarative web application configuration")

proc take(d: var Decoder): uint8 =
  if d.cursor >= d.data.len: invalid()
  result = uint8(d.data[d.cursor])
  inc d.cursor

proc u32(d: var Decoder): int =
  var value: uint32
  var remaining = 4
  while remaining > 0:
    dec remaining
    value = (value shl 8) or uint32(d.take())
  if value > uint32(maxLiteralBytes): invalid()
  int(value)

proc text(d: var Decoder; limit: int): string =
  let n = d.u32()
  if n > limit or n > d.data.len - d.cursor: invalid()
  result = d.data[d.cursor ..< d.cursor + n]
  inc d.cursor, n
  if validateUtf8(result) != -1 or '\0' in result: invalid()

proc node(d: var Decoder; depth: int): JsonNode =
  inc d.nodes
  if depth > 8 or d.nodes > 1026: invalid()
  case d.take()
  of 1: result = newJString(d.text(4096))
  of 2:
    let b = d.take()
    if b > 1: invalid()
    result = newJBool(b == 1)
  of 3:
    var n: uint64
    var remaining = 8
    while remaining > 0:
      dec remaining
      n = (n shl 8) or uint64(d.take())
    if n > 9007199254740991'u64: invalid()
    result = newJInt(BiggestInt(n))
  of 4:
    let count = d.u32()
    if count > 1025: invalid()
    result = newJObject()
    var remaining = count
    while remaining > 0:
      dec remaining
      let key = d.text(255)
      if key.len == 0 or result.hasKey(key): invalid()
      result[key] = d.node(depth + 1)
  of 5:
    let count = d.u32()
    if count > 1025: invalid()
    result = newJArray()
    var remaining = count
    while remaining > 0:
      dec remaining
      result.add(d.node(depth + 1))
  else: invalid()

proc decodeLiteral*(source: string): JsonNode =
  if source.len notin 1..maxLiteralBytes: invalid()
  var d = Decoder(data: newString(maxLiteralBytes))
  var used: csize_t
  if literalRaw(unsafeAddr source[0], csize_t(source.len), addr d.data[0],
                csize_t(d.data.len), addr used) != 0 or
      used == 0 or used > csize_t(d.data.len): invalid()
  d.data.setLen(int(used))
  result = d.node(0)
  if d.cursor != d.data.len or result.kind != JObject: invalid()
