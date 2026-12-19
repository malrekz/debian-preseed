## Whole-string NFKC + casefold, shared by search and find.
## Byte spans are verified against the whole transformed string; never
## display a guessed highlight when compatibility normalization joins clusters.
import std/[unicode, strutils]
import bounded_json
import contract

{.compile: "unicode_bridge.c".}
{.push importc, cdecl, header: "\"unicode_bridge.h\"".}
proc help_normalize(text: cstring; length: csize_t): cstring
proc help_text_free(text: pointer)
proc help_word(code: uint32): cint
proc help_graphemes(text: cstring; length: csize_t; boundaries: ptr csize_t; capacity: csize_t): cint
{.pop.}

const
  MaxTextBytes* = 512 * 1024
  MaxNormalizedBytes* = 8 * 1024 * 1024

type
  TextRange* = object
    first*, last*: int # half-open UTF-8 byte range
  Span = object
    normalized, original: TextRange
  MappedText* = object
    normalized*: string
    exact*, ascii*: bool
    spans: seq[Span]

proc normalize*(source: string): string =
  if source.len > MaxTextBytes or '\0' in source: invalid("invalid normalization input")
  let text = help_normalize(source.cstring, csize_t(source.len))
  if text == nil: invalid("invalid UTF-8 normalization input")
  defer: help_text_free(cast[pointer](text))
  if text.len > MaxNormalizedBytes: invalid("normalized text exceeds budget")
  result = $text

proc checkTextCancellation(cancelled: CancelProbe) =
  if cancelled != nil and cancelled(): invalid("text processing superseded")

iterator wordSpans*(normalized: string; cancelled: CancelProbe = nil): TextRange =
  ## Byte ranges in one already normalized UTF-8 string. Check even when
  ## a long token or separator run has not produced a single yielded word.
  var i = 0
  var first = -1
  var scanned = 0
  while i < normalized.len:
    if (scanned and 1023) == 0: checkTextCancellation(cancelled)
    inc scanned
    let r = runeAt(normalized, i)
    if help_word(uint32(r)) != 0:
      if first < 0: first = i
    elif first >= 0:
      yield TextRange(first: first, last: i)
      first = -1
    i += runeLenAt(normalized, i)
  if first >= 0: yield TextRange(first: first, last: normalized.len)

iterator words*(normalized: string; cancelled: CancelProbe = nil): string =
  for span in wordSpans(normalized, cancelled):
    yield normalized[span.first..<span.last]

proc queryText*(source: string): string =
  if source.len > 4096 or validateUtf8(source) != -1 or '\0' in source:
    invalid("invalid search input")
  var stop = 0
  var count = 0
  while stop < source.len and count < 200:
    stop += runeLenAt(source, stop)
    inc count
  if stop==source.len:return normalize(source)
  return normalize(source[0..<stop])

proc mapText*(source: string; cancelled: CancelProbe = nil): MappedText =
  checkTextCancellation(cancelled)
  result.normalized = normalize(source)
  checkTextCancellation(cancelled)
  var ascii = true
  for ch in source:
    if ord(ch) >= 128: ascii = false; break
  if ascii:
    result.ascii = true
    result.exact = true
    return
  var boundaries = newSeq[csize_t](runeLen(source) + 1)
  let count = help_graphemes(source.cstring, csize_t(source.len), addr boundaries[0],
    csize_t(boundaries.len))
  checkTextCancellation(cancelled)
  if count < 2 or int(count) > boundaries.len: return
  # If compatibility composition crosses a cursor boundary, ranking still
  # uses exact whole normalization; never return corrupt source offsets.
  var pos = 0
  for i in 0..<int(count)-1:
    if (i and 255) == 0: checkTextCancellation(cancelled)
    let first = int(boundaries[i])
    let last = int(boundaries[i+1])
    if first < 0 or last <= first or last > source.len: break
    var partLen: int
    if last-first == 1 and ord(source[first]) < 128:
      # Mixed-language articles commonly contain long ASCII sections.
      # Do not allocate two temporary strings for every ASCII grapheme.
      if pos >= result.normalized.len or
          result.normalized[pos] != toLowerAscii(source[first]): break
      partLen = 1
    else:
      let part = normalize(source[first..<last])
      partLen = part.len
      if partLen > result.normalized.len - pos: break
      var same = true
      for j in 0..<partLen:
        if result.normalized[pos+j] != part[j]:
          same = false
          break
      if not same: break
    if partLen != 0:
      result.spans.add(Span(normalized: TextRange(first: pos, last: pos+partLen),
        original: TextRange(first: first, last: last)))
    pos += partLen
    if i == int(count)-2 and last == source.len and pos == result.normalized.len:
      result.exact = true
  if not result.exact: result.spans.setLen(0)

proc sourceRange*(mapped: MappedText; first, last: int; span: var TextRange): bool =
  if not mapped.exact or first < 0 or first >= last or last > mapped.normalized.len: return false
  if mapped.ascii:
    span = TextRange(first: first, last: last)
    return true
  var lo = 0
  var hi = mapped.spans.len
  while lo < hi:
    let mid = lo + (hi-lo) div 2
    if mapped.spans[mid].normalized.last <= first: lo = mid + 1
    else: hi = mid
  if lo >= mapped.spans.len: return false
  span.first = mapped.spans[lo].original.first
  hi = mapped.spans.len
  while lo < hi:
    let mid = lo + (hi-lo) div 2
    if mapped.spans[mid].normalized.last < last: lo = mid + 1
    else: hi = mid
  if lo >= mapped.spans.len: return false
  span.last = mapped.spans[lo].original.last
  true

proc findMappedRanges*(mapped: MappedText; needle: string; cap = 4096;
    cancelled: CancelProbe = nil): tuple[ranges: seq[TextRange], truncated, exact: bool] =
  ## The query owner normalizes the needle once. A zero remaining capacity
  ## asks whether another distinct source range actually exists.
  checkTextCancellation(cancelled)
  if cap < 0 or cap > 4096: invalid("invalid find limit")
  if needle.len == 0: return (ranges: @[], truncated: false, exact: true)
  result.exact = mapped.exact
  if not result.exact:
    # No source span is required for a provably absent match.
    result.exact = mapped.normalized.find(needle) < 0
    return
  var pos = 0
  var attempts = 0
  while pos <= mapped.normalized.len - needle.len:
    if (attempts and 255) == 0: checkTextCancellation(cancelled)
    inc attempts
    let first = mapped.normalized.find(needle, pos)
    if first < 0: break
    pos = first + needle.len
    var span: TextRange
    if mapped.sourceRange(first, pos, span):
      if result.ranges.len > 0 and result.ranges[^1] == span: continue
      if result.ranges.len == cap:
        result.truncated = true
        break
      result.ranges.add(span)

proc findRanges*(source, query: string; cap = 4096): tuple[ranges: seq[TextRange], truncated, exact: bool] =
  let needle = queryText(query)
  if needle.len == 0: return (ranges: @[], truncated: false, exact: true)
  findMappedRanges(mapText(source), needle, cap)
