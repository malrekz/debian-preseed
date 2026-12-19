## Fixed SHA-256 for content-addressed wallpaper assets. Unsigned 32-bit
## addition is modulo 2^32. No external process, crypto provider or full
## input copy is required. This is a byte-identity digest, not a signature.
const K: array[64, uint32] = [
  0x428a2f98'u32, 0x71374491'u32, 0xb5c0fbcf'u32, 0xe9b5dba5'u32,
  0x3956c25b'u32, 0x59f111f1'u32, 0x923f82a4'u32, 0xab1c5ed5'u32,
  0xd807aa98'u32, 0x12835b01'u32, 0x243185be'u32, 0x550c7dc3'u32,
  0x72be5d74'u32, 0x80deb1fe'u32, 0x9bdc06a7'u32, 0xc19bf174'u32,
  0xe49b69c1'u32, 0xefbe4786'u32, 0x0fc19dc6'u32, 0x240ca1cc'u32,
  0x2de92c6f'u32, 0x4a7484aa'u32, 0x5cb0a9dc'u32, 0x76f988da'u32,
  0x983e5152'u32, 0xa831c66d'u32, 0xb00327c8'u32, 0xbf597fc7'u32,
  0xc6e00bf3'u32, 0xd5a79147'u32, 0x06ca6351'u32, 0x14292967'u32,
  0x27b70a85'u32, 0x2e1b2138'u32, 0x4d2c6dfc'u32, 0x53380d13'u32,
  0x650a7354'u32, 0x766a0abb'u32, 0x81c2c92e'u32, 0x92722c85'u32,
  0xa2bfe8a1'u32, 0xa81a664b'u32, 0xc24b8b70'u32, 0xc76c51a3'u32,
  0xd192e819'u32, 0xd6990624'u32, 0xf40e3585'u32, 0x106aa070'u32,
  0x19a4c116'u32, 0x1e376c08'u32, 0x2748774c'u32, 0x34b0bcb5'u32,
  0x391c0cb3'u32, 0x4ed8aa4a'u32, 0x5b9cca4f'u32, 0x682e6ff3'u32,
  0x748f82ee'u32, 0x78a5636f'u32, 0x84c87814'u32, 0x8cc70208'u32,
  0x90befffa'u32, 0xa4506ceb'u32, 0xbef9a3f7'u32, 0xc67178f2'u32]

proc rotate(value: uint32; bits: int): uint32 {.inline.} =
  (value shr bits) or (value shl (32 - bits))

proc compress(state: var array[8, uint32]; data: openArray[char]; offset: int) =
  var words: array[64, uint32]
  for i in 0 ..< 16:
    let j = offset + 4*i
    words[i] = (uint32(ord(data[j])) shl 24) or (uint32(ord(data[j+1])) shl 16) or
      (uint32(ord(data[j+2])) shl 8) or uint32(ord(data[j+3]))
  for i in 16 ..< 64:
    let a = words[i - 15]
    let b = words[i - 2]
    let s0 = rotate(a, 7) xor rotate(a, 18) xor (a shr 3)
    let s1 = rotate(b, 17) xor rotate(b, 19) xor (b shr 10)
    words[i] = words[i - 16] + s0 + words[i - 7] + s1
  var a = state[0]
  var b = state[1]
  var c = state[2]
  var d = state[3]
  var e = state[4]
  var f = state[5]
  var g = state[6]
  var h = state[7]
  for i in 0 ..< 64:
    let s1 = rotate(e, 6) xor rotate(e, 11) xor rotate(e, 25)
    let choose = (e and f) xor ((not e) and g)
    let t1 = h + s1 + choose + K[i] + words[i]
    let s0 = rotate(a, 2) xor rotate(a, 13) xor rotate(a, 22)
    let majority = (a and b) xor (a and c) xor (b and c)
    let t2 = s0 + majority
    h = g; g = f; f = e; e = d + t1
    d = c; c = b; b = a; a = t1 + t2
  state[0] += a; state[1] += b; state[2] += c; state[3] += d
  state[4] += e; state[5] += f; state[6] += g; state[7] += h

proc sha256Hex*(data: string): string =
  var state = [0x6a09e667'u32, 0xbb67ae85'u32, 0x3c6ef372'u32, 0xa54ff53a'u32,
    0x510e527f'u32, 0x9b05688c'u32, 0x1f83d9ab'u32, 0x5be0cd19'u32]
  var offset = 0
  while data.len - offset >= 64:
    compress(state, data, offset)
    offset += 64
  var tail: array[128, char]
  let rest = data.len - offset
  for i in 0 ..< rest: tail[i] = data[offset + i]
  tail[rest] = char(0x80)
  let endOffset = if rest < 56: 64 else: 128
  let bits = uint64(data.len) * 8'u64
  for i in 0 ..< 8:
    tail[endOffset - 1 - i] = char((bits shr (8*i)) and 0xff'u64)
  compress(state, tail, 0)
  if endOffset == 128: compress(state, tail, 64)
  const hex = "0123456789abcdef"
  result = newString(64)
  for i, word in state:
    for j in 0 ..< 8:
      result[8*i+j] = hex[int((word shr (28-4*j)) and 0xf'u32)]
