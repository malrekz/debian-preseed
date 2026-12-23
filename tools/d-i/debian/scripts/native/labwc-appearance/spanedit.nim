## Shared byte-span editing for pure document adapters.
import std/[algorithm, strutils, unicode]
import bounded_json

type
  ByteSpan* = tuple[first, last: int]
  ByteEdit* = object
    span*: ByteSpan
    value*: string
  CanonicalText* = object
    value*: string
    # boundaries[i] is the original byte offset of canonical byte i.
    # The final entry is the exclusive end of the last canonical byte.
    boundaries*: seq[int]
  DocumentPlan* = object
    before*, after*: string
    changed*: bool

const
  MaxDocumentBytes* = 2 * 1024 * 1024
  MaxDocumentLines* = 100000
  MaxDocumentEntries* = 32768
  SpaceChars* = {' ', '\t', '\r', '\n', '\f'}

proc documentInput*(raw: string) =
  if raw.len > MaxDocumentBytes or validateUtf8(raw) != -1 or raw.find('\0') >= 0:
    invalid("document exceeds bounds or is not valid UTF-8")

proc validSpan*(raw: string; span: ByteSpan): bool =
  span.first >= 0 and span.first <= span.last and span.last <= raw.len

proc slice*(raw: string; span: ByteSpan): string =
  if not validSpan(raw, span):
    invalid("invalid document byte span")
  return raw[span.first ..< span.last]

proc trimmed*(raw: string; span: ByteSpan): ByteSpan =
  if not validSpan(raw, span):
    invalid("invalid document byte span")
  result = span
  while result.first < result.last and raw[result.first] in SpaceChars:
    inc result.first
  while result.first < result.last and raw[result.last - 1] in SpaceChars:
    dec result.last

proc lines*(raw: string): seq[ByteSpan] =
  var start = 0
  for i, ch in raw:
    if ch == '\n':
      if result.len >= MaxDocumentLines: invalid("document line limit")
      let finish = if i > start and raw[i - 1] == '\r': i - 1 else: i
      result.add((start, finish))
      start = i + 1
  if start < raw.len:
    if result.len >= MaxDocumentLines: invalid("document line limit")
    result.add((start, raw.len))

proc collapseSpace*(raw: string; span: ByteSpan): CanonicalText =
  ## Used only for restricted CSS expressions and selector identities.
  ## Quote/escape contents are left intact; raw byte offsets are retained.
  let bounds = trimmed(raw, span)
  var cursor = bounds.first
  var quote = '\0'
  while cursor < bounds.last:
    let ch = raw[cursor]
    result.boundaries.add(cursor)
    if quote == '\0' and ch in SpaceChars:
      result.value.add(' ')
      inc cursor
      while cursor < bounds.last and raw[cursor] in SpaceChars:
        inc cursor
      continue
    result.value.add(ch)
    inc cursor
    if ch == '\\':
      if cursor == bounds.last: invalid("truncated CSS escape")
      result.boundaries.add(cursor)
      result.value.add(raw[cursor])
      inc cursor
    elif quote != '\0':
      if ch == quote: quote = '\0'
    elif ch in {'"', '\''}:
      quote = ch
  if quote != '\0': invalid("unterminated CSS string")
  result.boundaries.add(bounds.last)

proc originalSpan*(text: CanonicalText; first, last: int): ByteSpan =
  if first < 0 or first > last or last >= text.boundaries.len:
    invalid("invalid canonical byte span")
  return (text.boundaries[first], text.boundaries[last])

proc applyEdits*(raw: string; edits: sink seq[ByteEdit]): DocumentPlan =
  ## Sort once, reject all overlaps before allocating a candidate, and copy
  ## unchanged bytes exactly. The transaction layer still checks whole-file
  ## expected bytes before any effects.
  documentInput(raw)
  if edits.len > MaxDocumentEntries:
    invalid("document edit count exceeds limit")
  result.before = raw
  if edits.len == 0:
    result.after = raw
    return
  edits.sort(proc(a, b: ByteEdit): int = cmp(a.span.first, b.span.first))
  var cursor = 0
  var length = raw.len
  for edit in edits:
    if not validSpan(raw, edit.span) or edit.span.first < cursor or
        edit.span.first == edit.span.last:
      invalid("overlapping or invalid document edit")
    length += edit.value.len - (edit.span.last - edit.span.first)
    if length > MaxDocumentBytes or length < 0:
      invalid("candidate document exceeds limit")
    cursor = edit.span.last
  result.after = newStringOfCap(length)
  cursor = 0
  for edit in edits:
    result.after.add(raw[cursor ..< edit.span.first])
    result.after.add(edit.value)
    cursor = edit.span.last
  result.after.add(raw[cursor ..< raw.len])
  documentInput(result.after)
  result.changed = result.after != raw
