## Restricted, non-executable inline grammar. Only the typed renderer may
## turn these tokens into visual spans. Metadata and snippets stay literal.
import std/[strutils, sets, unicode]
import bounded_json
import contract, content

# Bound the aggregate typed projection before building the search index or
# passing an article to the GTK main context. A valid raw JSON byte budget
# alone does not bound the cost of thousands of tiny markup spans.
const MaxReaderRuns* = 8192

type
  InlineKind* = enum inlinePlain, inlineStrong, inlineEmphasis, inlineCode, inlineTopic, inlineAddress
  InlineRun* = object
    kind*: InlineKind
    text*, target*: string
  ReaderBlock* = object
    kind*: BlockKind
    level*: int
    lines*: seq[seq[InlineRun]]
  Document* = object
    blocks*: seq[ReaderBlock]
    visible*: string

func hexValue(ch: char): int =
  case ch
  of '0'..'9': ord(ch) - ord('0')
  of 'a'..'f': ord(ch) - ord('a') + 10
  of 'A'..'F': ord(ch) - ord('A') + 10
  else: -1

func validAddress*(value: string): bool =
  ## Copy-only HTTPS, deliberately conservative ASCII DNS authority. No
  ## credentials, IP-literal syntax, fragments, ambiguous port or escaping
  ## in the authority. Never call an external URI handler.
  if value.len > 2048 or not value.startsWith("https://"): return false
  var i = 8
  while i < value.len and value[i] notin {'/', '?'}: inc i
  var host = value[8..<i]
  if host.endsWith(":443"): host.setLen(host.len - 4)
  if host.len == 0 or host.len > 253: return false
  for label in host.split('.'):
    if label.len == 0 or label.len > 63 or label[0] == '-' or label[^1] == '-':
      return false
    for ch in label:
      if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '-'}: return false
  while i < value.len:
    let ch = value[i]
    if ord(ch) < 33 or ord(ch) > 126 or ch in {'#', '\\', '"', '<', '>', '\x60'}:
      return false
    if ch == '%':
      if value.len - i < 3: return false
      let a = hexValue(value[i+1])
      let b = hexValue(value[i+2])
      if a < 0 or b < 0: return false
      let decoded = a * 16 + b
      if decoded < 32 or decoded == 127: return false
      i += 3
    else: inc i
  true

proc linkRun(label, target: string; topics: HashSet[string]): InlineRun =
  if target.startsWith("help:"):
    let id = target[5..^1]
    if not validTopic(id) or id notin topics: invalid("unresolved documentation link")
    return InlineRun(kind: inlineTopic, text: label, target: id)
  if not validAddress(target): invalid("unsupported documentation address")
  InlineRun(kind: inlineAddress, text: label, target: target)

proc parseInline*(source: string; topics: HashSet[string]): seq[InlineRun] =
  if source.len > 64000 or validateUtf8(source) != -1: invalid("invalid inline source")
  var i = 0
  var plain = 0
  while i < source.len:
    var stop = i
    var run: InlineRun
    case source[i]
    of '[':
      var close = i + 1
      while close < source.len and close - i <= 800 and source[close] notin {']', '\n'}:
        inc close
      if close > i+1 and close+1 < source.len and source[close] == ']' and source[close+1] == '(' and
          runeLen(source[i+1..<close]) <= 200:
        var finish = close + 2
        while finish < source.len and finish - close <= 2049 and
            source[finish] notin {')', ' ', '\t', '\n', '\r'}:
          inc finish
        if finish > close+2 and finish < source.len and source[finish] == ')' and finish - close - 2 <= 2048:
          run = linkRun(source[i+1..<close], source[close+2..<finish], topics)
          stop = finish + 1
    of '*', '\x60':
      let mark = source[i]
      let width = if mark == '*' and i+1 < source.len and source[i+1] == '*': 2 else: 1
      let first = i + width
      var close = first
      while close < source.len and source[close] != mark and source[close] != '\n': inc close
      if close > first and close < source.len and source[close] == mark and
          (width == 1 or (close+1 < source.len and source[close+1] == '*')):
        run = InlineRun(kind: (if mark == '\x60': inlineCode elif width == 2: inlineStrong else: inlineEmphasis),
          text: source[first..<close])
        stop = close + width
    else: discard
    if stop > i:
      if plain < i: result.add(InlineRun(kind: inlinePlain, text: source[plain..<i]))
      result.add(move(run))
      i = stop
      plain = i
    else: inc i
  if plain < source.len: result.add(InlineRun(kind: inlinePlain, text: source[plain..^1]))

proc literalLine(text: string): seq[InlineRun] =
  @[InlineRun(kind: inlinePlain, text: text)]

proc prepareDocument*(guide: Guide; topics: HashSet[string]): Document =
  if guide.status != guideReady: invalid("guide not ready")
  var runCount, textBytes: int
  for part in guide.blocks:
    var rendered = ReaderBlock(kind: part.kind)
    case part.kind
    of heading:
      rendered.level = part.level
      rendered.lines.add(parseInline(part.headingText, topics))
    of bulletList:
      for item in part.items: rendered.lines.add(parseInline(item, topics))
    of code:
      rendered.lines.add(literalLine(part.text))
    else:
      rendered.lines.add(parseInline(part.text, topics))
    for line in rendered.lines:
      if result.visible.len != 0: result.visible.add('\n')
      for run in line:
        inc runCount
        if runCount > MaxReaderRuns or run.text.len + run.target.len > MaxArticleBytes - textBytes:
          invalid("reader projection exceeds budget")
        textBytes += run.text.len + run.target.len
        result.visible.add(run.text)
    result.blocks.add(move(rendered))
