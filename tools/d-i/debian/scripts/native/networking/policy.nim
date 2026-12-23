## Pure canonical IPv4 address helpers used by native Schema 2 networking owners.
## The legacy JSON network policy schema and lease identity parser are retired.

proc invalid() {.noreturn.} =
  raise newException(ValueError, "invalid IPv4 address")

proc demand(condition: bool) =
  if not condition: invalid()

proc ipv4*(s: string): uint64 =
  # Canonical dotted decimal, bounded before scanning, without substrings.
  demand(s.len in 7..15)
  var octets, digits, value: int
  for ch in s:
    if ch == '.':
      demand(digits > 0 and octets < 3)
      result = (result shl 8) or uint64(value)
      inc octets
      digits = 0
      value = 0
    else:
      demand(ch in {'0'..'9'} and digits < 3 and (digits == 0 or value != 0))
      value = value * 10 + ord(ch) - ord('0')
      demand(value <= 255)
      inc digits
  demand(octets == 3 and digits > 0)
  result = (result shl 8) or uint64(value)

proc ipv4Text*(n: uint64): string =
  demand(n <= 0xffffffff'u64)
  $(n shr 24) & "." & $((n shr 16) and 255) & "." &
    $((n shr 8) and 255) & "." & $(n and 255)
