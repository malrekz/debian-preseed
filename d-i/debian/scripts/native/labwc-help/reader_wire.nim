## Pure, bounded reader/worker serialization, shared by installer and GTK.
## No GLib, Pango, filesystem or interpreter dependency.
import std/[json, sets, unicode]
import bounded_json
import content, markup

const
  WireLimit* = 2 * 1024 * 1024
  WireLimits = JsonLimits(bytes: WireLimit, depth: 12, nodes: 220_000,
    members: 65536, stringBytes: 512 * 1024)

proc encodeWire*(value: JsonNode): string =
  result = $value
  if result.len > WireLimit: invalid("worker message exceeds bound")

proc decodeWire*(value: string): JsonNode = strictJson(value, WireLimits)

proc packDocument*(doc: Document): string =
  ## Positional records are a private, same-ELF protocol, not a disk/API
  ## schema. Avoid repeating three object keys for each small inline run.
  var blocks = newJArray()
  for part in doc.blocks:
    var lines = newJArray()
    for line in part.lines:
      var runs = newJArray()
      for run in line:
        runs.add(%*[ord(run.kind), run.text, run.target])
      lines.add(runs)
    blocks.add(%*[ord(part.kind), part.level, lines])
  encodeWire(blocks)

proc unpackDocument*(raw: string; topics: HashSet[string]): Document =
  let data = decodeWire(raw)
  requireArray(data, 1, 128)
  var runCount, textBytes: int
  for part in data:
    requireArray(part, 3, 3)
    var reader = ReaderBlock(kind: BlockKind(requireInt(part[0], 0, ord(high(BlockKind)))),
      level: requireInt(part[1], 0, 3))
    if (reader.kind == heading and reader.level notin 2..3) or
        (reader.kind != heading and reader.level != 0):
      invalid("invalid reader heading level")
    requireArray(part[2], 1, if reader.kind == bulletList: 64 else: 1)
    for line in part[2]:
      requireArray(line, 1, if reader.kind == code: 1 else: MaxReaderRuns)
      var runs: seq[InlineRun]
      for item in line:
        requireArray(item, 3, 3)
        let kind = InlineKind(requireInt(item[0], 0, ord(high(InlineKind))))
        if item[1].kind != JString or item[2].kind != JString:
          invalid("invalid reader projection")
        let text = item[1].getStr()
        let target = item[2].getStr()
        if text.len == 0 or text.len > 64000 or '\0' in text or validateUtf8(text) != -1:
          invalid("invalid reader text")
        if reader.kind == code and kind != inlinePlain:
          invalid("nonliteral reader code")
        case kind
        of inlineTopic:
          if target notin topics: invalid("invalid reader topic")
        of inlineAddress:
          if not validAddress(target): invalid("invalid reader address")
        else:
          if target.len != 0: invalid("unexpected reader target")
        inc runCount
        if runCount > MaxReaderRuns or text.len + target.len > MaxArticleBytes - textBytes:
          invalid("reader projection exceeds budget")
        textBytes += text.len + target.len
        runs.add(InlineRun(kind: kind, text: text, target: target))
      reader.lines.add(move(runs))
    result.blocks.add(move(reader))
