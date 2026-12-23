## Read-only, non-owning C strings at the calendar ABI. No implicit
## conversion back to mutable cstring, no indexing or ownership transfer.
## The native provider must remain alive until the synchronous copy ends.
type
  ConstCString {.importc: "const char*".} = cstring
  BorrowedText* = distinct ConstCString

proc borrowText*(value: cstring): BorrowedText {.inline.} =
  BorrowedText(value)

proc absent*(value: BorrowedText): bool {.inline.} =
  cast[pointer](value) == nil

proc boundedLengthRaw(value: BorrowedText; capacity: csize_t): csize_t
  {.importc: "strnlen", cdecl, header: "<string.h>".}
proc copyRaw(destination: pointer; value: BorrowedText; length: csize_t): pointer
  {.importc: "memcpy", cdecl, header: "<string.h>".}

proc compareRaw(left,right: BorrowedText; length: csize_t): cint
  {.importc: "memcmp", cdecl, header: "<string.h>".}

proc boundedLength*(value: BorrowedText; maximum: int): int =
  ## A missing or unterminated value is not a valid bounded string.
  if value.absent or maximum < 0 or maximum == high(int): return -1
  let length = boundedLengthRaw(value, csize_t(maximum) + 1)
  if length > csize_t(maximum): return -1
  int(length)

proc copyBytes*(value: BorrowedText; length: int): string =
  ## For a byte count independently validated by the owning C adapter.
  if length < 0 or (length > 0 and value.absent):
    raise newException(ValueError, "invalid borrowed calendar text")
  result = newString(length)
  if length > 0:
    discard copyRaw(addr result[0], value, csize_t(length))

proc copyText*(value: BorrowedText; maximum: int): string =
  ## Preserve empty optional fields while bounding the scan and allocation.
  if value.absent: return ""
  let length = value.boundedLength(maximum)
  if length < 0:
    raise newException(ValueError, "borrowed calendar text exceeds limit")
  value.copyBytes(length)

proc sameText*(value: BorrowedText; expected: string; maximum: int): bool =
  ## Compare an already validated provider string without allocating another
  ## Nim string. Never read more bytes than the verified matching length.
  if expected.len > maximum: return false
  let length = value.boundedLength(maximum)
  if length != expected.len: return false
  if length == 0: return true
  return compareRaw(value, borrowText(expected.cstring), csize_t(length)) == 0

static:
  doAssert not compiles(block:
    var value: BorrowedText
    value[0] = 'x')
