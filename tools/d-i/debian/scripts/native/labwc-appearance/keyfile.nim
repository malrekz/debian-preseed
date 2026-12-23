## Lossless section/key adapters for the eight registered key-file targets.
## Authored source bytes establish structural identities at staging time.
## Runtime coordinates never select a declaration; a verified anchor set
## identifies the same section/key after inserted, moved or deleted lines.
import std/[algorithm, strutils, tables, unicode]
import bounded_json, colors, registry, model

type
  KeyFileKind = enum kfIni, kfQt, kfMako, kfColon, kfSpace, kfEqualsFlags
  KeyIdentity = tuple[section, key: string]
  Span = tuple[first, last: int] # Half-open byte range.
  KeyEntry = object
    identity: KeyIdentity
    line: int
    value: Span
    hasValue: bool
  KeyDocument* = object
    target: TargetId
    raw: string
    lines: seq[Span]
    entries: seq[KeyEntry]
    byLine: Table[int, int]
    byKey: Table[KeyIdentity, seq[int]]
    sections: Table[string, int]
  KeyAnchor = object
    reference: MappingRef
    identity: KeyIdentity
  KeyAnchors* = object
    target: TargetId
    entries: seq[KeyAnchor]
  FieldReading* = tuple[fieldIndex: int, observation: TargetObservation]
  KeyFilePlan* = object
    changed*: bool
    before*, after*: string
  Replacement = object
    span: Span
    value: string

const
  MaxImageBytes* = 2 * 1024 * 1024
  MaxDocumentLines = 100000
  MaxSectionBytes = 2048
  MaxKeyBytes = 128

proc keyKind(target: TargetId): KeyFileKind =
  case Targets[target].path
  of "fuzzel/base.ini", "fuzzel/computer-management.ini", "foot/foot.ini": kfIni
  of "crystal-dock/labwc/appearance.conf": kfQt
  of "mako/config": kfMako
  of "labwc/themerc-override": kfColon
  of "kitty/kitty.conf": kfSpace
  of "swaylock/config": kfEqualsFlags
  else: invalid("target does not use a key-file adapter")

proc supportsKeyFile*(target: TargetId): bool =
  Targets[target].path in ["fuzzel/base.ini", "fuzzel/computer-management.ini",
    "foot/foot.ini", "crystal-dock/labwc/appearance.conf", "mako/config",
    "labwc/themerc-override", "kitty/kitty.conf", "swaylock/config"]

proc trim(raw: string; first, last: int): Span =
  result = (first, last)
  while result.first < result.last and raw[result.first] in {' ', '\t'}:
    inc result.first
  while result.last > result.first and raw[result.last - 1] in {' ', '\t'}:
    dec result.last

proc text(raw: string; span: Span): string =
  raw[span.first ..< span.last]

proc safeKey(value: string): bool =
  if value.len < 1 or value.len > MaxKeyBytes: return false
  for ch in value:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '-', '.'}: return false
  return true

proc sectionName(raw: string; bounds: Span; kind: KeyFileKind): string =
  # Mako criteria may contain escaped quotes or a closing bracket inside a
  # quoted value. Never cut the section name at the first literal bracket.
  var quoted, escaped = false
  var close = -1
  for i in bounds.first + 1 ..< bounds.last:
    let ch = raw[i]
    if quoted:
      if escaped: escaped = false
      elif ch == '\\': escaped = true
      elif ch == '"': quoted = false
    elif kind == kfMako and ch == '"':
      quoted = true
    elif ch == ']':
      close = i
      break
  if quoted or close < 0:
    invalid("unterminated native key-file section")
  let suffix = trim(raw, close + 1, bounds.last)
  if suffix.first != suffix.last and raw[suffix.first] notin {'#', ';'}:
    invalid("unexpected text after native key-file section")
  let name = trim(raw, bounds.first + 1, close)
  if name.last - name.first < 1 or name.last - name.first > MaxSectionBytes:
    invalid("invalid native key-file section size")
  result = text(raw, name)
  # QSettings represents top-level keys in General when reserializing.
  # The explicitly escaped %General group remains a distinct group.
  if kind == kfQt and result == "General":
    result = ""

proc parseKeyDocument*(target: TargetId; raw: string): KeyDocument =
  let kind = keyKind(target)
  if raw.len > MaxImageBytes or validateUtf8(raw) != -1 or raw.find('\0') >= 0:
    invalid("native key file exceeds bounds or is not valid UTF-8")
  result.target = target
  result.raw = raw
  result.byLine = initTable[int, int]()
  result.byKey = initTable[KeyIdentity, seq[int]]()
  result.sections = initTable[string, int]()
  var cursor = 0
  var section = ""
  while cursor < raw.len:
    if result.lines.len >= MaxDocumentLines:
      invalid("native key file exceeds line limit")
    let newline = raw.find('\n', cursor)
    let stop = if newline < 0: raw.len else: newline
    let bodyEnd = if stop > cursor and newline >= 0 and raw[stop - 1] == '\r':
                    stop - 1
                  else: stop
    # Scan only this physical line, not the whole remaining document for
    # every LF-only line (which would make a large file quadratic).
    for i in cursor ..< bodyEnd:
      if raw[i] == '\r':
        invalid("unexpected carriage return in native key file")
    let body: Span = (cursor, bodyEnd)
    result.lines.add(body)
    let line = result.lines.len
    cursor = if newline < 0: raw.len else: newline + 1
    let bounds = trim(raw, body.first, body.last)
    if bounds.first == bounds.last: continue
    let first = raw[bounds.first]
    if first in {'#', ';'}: continue
    if kind in {kfIni, kfQt, kfMako} and first == '[':
      section = sectionName(raw, bounds, kind)
      result.sections[section] = result.sections.getOrDefault(section) + 1
      continue

    var delimiter = -1
    for i in bounds.first ..< bounds.last:
      let ch = raw[i]
      if (kind == kfColon and ch == ':') or
          (kind == kfSpace and ch in {' ', '\t'}) or
          (kind notin {kfColon, kfSpace} and ch == '='):
        delimiter = i
        break
    let keyEnd = if delimiter < 0: bounds.last else: delimiter
    let keySpan = trim(raw, bounds.first, keyEnd)
    let key = text(raw, keySpan)
    # Unknown directives are never rewritten. A known bare key is indexed
    # with hasValue=false so it cannot hide a missing/duplicate color.
    if not safeKey(key): continue
    let identity: KeyIdentity = (section, key)
    let value = if delimiter < 0: (first: bounds.last, last: bounds.last)
                else: trim(raw, delimiter + 1, bounds.last)
    let entry = KeyEntry(identity: identity, line: line, value: value,
      hasValue: delimiter >= 0)
    result.byLine[line] = result.entries.len
    result.byKey.mgetOrPut(identity, @[]).add(result.entries.len)
    result.entries.add(entry)

proc uniqueEntry(doc: KeyDocument; identity: KeyIdentity): int =
  # Distinguish absent keys from ambiguous declarations. Duplicate explicit
  # sections are ambiguous even when only one contains the selected key.
  if doc.sections.getOrDefault(identity.section) > 1:
    return -2
  if not doc.byKey.hasKey(identity):
    return -1
  let entries = doc.byKey[identity]
  if entries.len != 1:
    return -2
  return entries[0]

proc compileKeyAnchors*(reg: Registry; target: TargetId; authored: string): KeyAnchors =
  ## The immutable source template, not the current user's bytes, determines
  ## the anchor. All eight current formats have a single field token as the
  ## entire authored value. Anything broader requires another adapter.
  let doc = parseKeyDocument(target, authored)
  result.target = target
  for reference in reg.byTarget[target]:
    let field = reg.fields[reference.fieldIndex]
    let m = field.mappings[reference.mappingIndex]
    if m.tokens.len != 1 or m.tokenIndex != 0 or m.line > doc.lines.len or
        text(doc.raw, doc.lines[m.line - 1]) != m.authoredLine or
        not doc.byLine.hasKey(m.line):
      invalid("authored key-file mapping does not match exact source declaration")
    let index = doc.byLine[m.line]
    let entry = doc.entries[index]
    if not entry.hasValue or text(doc.raw, entry.value) != m.tokens[0] or
        uniqueEntry(doc, entry.identity) != index:
      invalid("authored key-file anchor is ambiguous or incomplete")
    result.entries.add(KeyAnchor(reference: reference, identity: entry.identity))
  if result.entries.len == 0:
    invalid("key-file target has no registered mappings")

proc validateAnchors(reg: Registry; doc: KeyDocument; anchors: KeyAnchors) =
  if anchors.target != doc.target or
      anchors.entries.len != reg.byTarget[doc.target].len:
    invalid("key-file anchors differ from target registry")
  for i in 0 ..< anchors.entries.len:
    if anchors.entries[i].reference != reg.byTarget[doc.target][i]:
      invalid("key-file anchor owner differs from registry")

proc observeKeyFile*(reg: Registry; doc: KeyDocument; anchors: KeyAnchors;
                     variant: TargetVariant): seq[FieldReading] =
  validateAnchors(reg, doc, anchors)
  for anchor in anchors.entries:
    let reference = anchor.reference
    let field = reg.fields[reference.fieldIndex]
    let m = field.mappings[reference.mappingIndex]
    var observation = TargetObservation(target: doc.target, variant: variant,
      sourceLineHint: m.line, tokenIndex: m.tokenIndex, kind: missingRequired)
    let index = uniqueEntry(doc, anchor.identity)
    if index == -2:
      observation.kind = invalidValue
    elif index >= 0:
      let entry = doc.entries[index]
      if entry.hasValue:
        observation.value = text(doc.raw, entry.value)
        observation.kind = if lexicallyValid(m.grammar, observation.value):
                             observedValue
                           else: invalidValue
      else:
        observation.kind = invalidValue
    result.add((reference.fieldIndex, observation))

proc renderKeyFile*(reg: Registry; doc: KeyDocument; anchors: KeyAnchors;
                    updates: Table[string, string]): KeyFilePlan =
  ## Plan only. Publication must verify the whole expected file under the
  ## transaction lock and re-read Crystal-Dock after QSettings shutdown.
  validateAnchors(reg, doc, anchors)
  for key, value in updates.pairs:
    if not reg.fieldIndex.hasKey(key) or not validValue(reg.fields[reg.fieldIndex[key]], value):
      invalid("unknown field or invalid requested appearance value")
  result.before = doc.raw
  var changes: seq[Replacement]
  for anchor in anchors.entries:
    let reference = anchor.reference
    let field = reg.fields[reference.fieldIndex]
    if not updates.hasKey(field.key): continue
    let m = field.mappings[reference.mappingIndex]
    let index = uniqueEntry(doc, anchor.identity)
    if index < 0:
      invalid("required native key is unavailable or ambiguous")
    let entry = doc.entries[index]
    if not entry.hasValue:
      invalid("required native key has no value")
    let oldValue = text(doc.raw, entry.value)
    # Refuse unknown syntax (including unsupported inline comments) rather
    # than erasing it while pretending to change only a color. A future
    # explicitly scoped repair adapter may admit other old-value forms.
    if not lexicallyValid(m.grammar, oldValue):
      invalid("existing native key value is not a supported scalar")
    let value = updates[field.key]
    if not lexicallyValid(m.grammar, value):
      invalid("requested value violates key-file grammar")
    if oldValue == value: continue
    changes.add(Replacement(span: entry.value, value: value))
  if changes.len == 0:
    result.after = doc.raw
    return

  changes.sort(proc(a, b: Replacement): int = cmp(a.span.first, b.span.first))
  var cursor = 0
  var outputLength = doc.raw.len
  for change in changes:
    if change.span.first < cursor or change.span.last < change.span.first or
        change.span.last > doc.raw.len:
      invalid("overlapping or invalid native key-file edit")
    outputLength += change.value.len - (change.span.last - change.span.first)
    if outputLength > MaxImageBytes:
      invalid("native key-file candidate exceeds size limit")
    cursor = change.span.last
  result.after = newStringOfCap(outputLength)
  cursor = 0
  for change in changes:
    result.after.add(doc.raw[cursor ..< change.span.first])
    result.after.add(change.value)
    cursor = change.span.last
  result.after.add(doc.raw[cursor ..< doc.raw.len])
  result.changed = result.after != result.before

  # Reindex the candidate, proving the same anchors still select the new
  # values. Native consumer semantic checks remain independent acceptance.
  let candidate = parseKeyDocument(doc.target, result.after)
  for reading in observeKeyFile(reg, candidate, anchors, baseVariant):
    let key = reg.fields[reading.fieldIndex].key
    if updates.hasKey(key) and (reading.observation.kind != observedValue or
        reading.observation.value != updates[key]):
      invalid("native key-file candidate failed structural readback")
