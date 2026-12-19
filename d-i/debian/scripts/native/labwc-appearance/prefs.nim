## Bounded section/flat preference editing for the broader preset contract.
## Unlike per-field anchors, this owner may explicitly add or remove a
## managed preference (e.g. Foot's generated light section). Unknown lines
## are not normalized, reserialized or interpreted as executable content.
import std/[options, strutils, tables]
import bounded_json, spanedit

type
  PrefKind* = enum prefIni, prefQt, prefMako, prefColon, prefSpace, prefEquals
  PrefKey* = tuple[section, key: string]
  PrefUpdates* = OrderedTable[PrefKey, Option[string]]
  PrefLine = object
    span: ByteSpan
    section: string
    header, entry: bool
    key: PrefKey
    value: ByteSpan
    delimiter: bool
  PrefDocument* = object
    raw: string
    kind: PrefKind
    newline: string
    rows: seq[PrefLine]
    entries: OrderedTable[PrefKey, int]
    headers: Table[string, int]
  PrefValues* = OrderedTable[PrefKey, string]

const HSpace = {' ', '\t'}

proc trimH(raw: string; bounds: ByteSpan): ByteSpan =
  result = bounds
  while result.first < result.last and raw[result.first] in HSpace: inc result.first
  while result.last > result.first and raw[result.last - 1] in HSpace: dec result.last

proc nameOk(key: string): bool =
  if key.len == 0 or key.len > 128: return false
  for ch in key:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '-', '.', '%', '\\'}:
      return false
  true

proc sectioned(kind: PrefKind): bool = kind in {prefIni, prefQt, prefMako}

proc repeatableDirective(kind: PrefKind; key: string): bool =
  ## Kitty list directives are not scalar preferences. Preserve each line
  ## verbatim and never let a palette edit claim their ownership.
  kind == prefSpace and key in ["map", "mouse_map", "symbol_map",
    "include", "globinclude", "envinclude", "geninclude", "action_alias",
    "kitten_alias", "font_features", "env"]

proc readSection(raw: string; span: ByteSpan; kind: PrefKind): string =
  var cursor = span.first + 1
  var quote, escaped = false
  while cursor < span.last:
    let ch = raw[cursor]
    if quote:
      if escaped: escaped = false
      elif ch == '\\': escaped = true
      elif ch == '"': quote = false
    elif kind == prefMako and ch == '"': quote = true
    elif ch == ']': break
    inc cursor
  if cursor == span.last or quote: invalid("unterminated preference section")
  let suffix = trimH(raw, (cursor + 1, span.last))
  if suffix.first < suffix.last and raw[suffix.first] notin {'#', ';'}:
    invalid("unexpected preference section suffix")
  result = slice(raw, trimH(raw, (span.first + 1, cursor)))
  if result.len == 0 or result.len > 2048: invalid("invalid preference section")
  if kind == prefQt and result == "General": result = ""

proc parsePrefs*(raw: string; kind: PrefKind): PrefDocument =
  documentInput(raw)
  result.raw = raw
  result.kind = kind
  result.entries = initOrderedTable[PrefKey, int]()
  result.headers = initTable[string, int]()
  let firstNewline = raw.find('\n')
  result.newline = if firstNewline > 0 and raw[firstNewline - 1] == '\r': "\r\n" else: "\n"
  var section = ""
  for line in spanedit.lines(raw):
    let bounds = trimH(raw, line)
    for i in line.first ..< line.last:
      if raw[i] == '\r': invalid("embedded carriage return in preference")
    var row = PrefLine(span: line, section: section)
    if bounds.first < bounds.last and raw[bounds.first] notin {'#', ';'}:
      if sectioned(kind) and raw[bounds.first] == '[':
        section = readSection(raw, bounds, kind)
        row.section = section
        row.header = true
        result.headers[section] = result.headers.getOrDefault(section) + 1
      else:
        var delimiter = -1
        for i in bounds.first ..< bounds.last:
          let ch = raw[i]
          if (kind == prefColon and ch == ':') or
              (kind == prefSpace and ch in HSpace) or
              (kind notin {prefColon, prefSpace} and ch == '='):
            delimiter = i
            break
        let keyEnd = if delimiter < 0: bounds.last else: delimiter
        let key = slice(raw, trimH(raw, (bounds.first, keyEnd)))
        if nameOk(key) and not repeatableDirective(kind, key):
          row.key = (section, key)
          row.entry = true
          row.delimiter = delimiter >= 0
          row.value = if delimiter < 0: (bounds.last, bounds.last)
                      else: trimH(raw, (delimiter + 1, bounds.last))
          if result.entries.hasKey(row.key):
            invalid("duplicate native preference")
          if result.entries.len >= MaxDocumentEntries: invalid("preference count limit")
          result.entries[row.key] = result.rows.len
    result.rows.add(row)

proc values*(doc: PrefDocument): PrefValues =
  result = initOrderedTable[PrefKey, string]()
  for key, index in doc.entries.pairs:
    let row = doc.rows[index]
    if row.delimiter: result[key] = slice(doc.raw, row.value)

proc initPrefs*(): PrefUpdates = initOrderedTable[PrefKey, Option[string]]()

proc put*(updates: var PrefUpdates; section, key, value: string) =
  updates[(section, key)] = some(value)

proc resetFrom*(updates: var PrefUpdates; baseline: PrefDocument) =
  let old = values(baseline)
  for key, value in updates.mpairs:
    value = if old.hasKey(key): some(old[key]) else: none(string)

proc ending(doc: PrefDocument; index: int): int =
  if index + 1 < doc.rows.len: doc.rows[index + 1].span.first else: doc.raw.len

proc appendLine(outText: var string; value, newline: string) =
  if outText.len > 0 and outText[^1] != '\n': outText.add(newline)
  outText.add(value)
  outText.add(newline)
  if outText.len > MaxDocumentBytes: invalid("preference candidate exceeds limit")

proc separator(kind: PrefKind): string =
  case kind
  of prefColon: ": "
  of prefSpace: " "
  else: "="

proc editPrefs*(doc: PrefDocument; updates: PrefUpdates; requireExisting = false;
                removeGeneratedSections = false;
                baseline = PrefDocument()): string =
  ## A missing or bare setting is not silently selected by a text search.
  ## Existing key/value bytes, comments and line endings are preserved.
  if updates.len > 2048: invalid("too many preference edits")
  var pending = initOrderedTable[string, seq[PrefKey]]()
  var pruned = initTable[string, bool]()
  for key, value in updates.pairs:
    if not nameOk(key.key) or (not sectioned(doc.kind) and key.section != "") or
        key.section.len > 2048 or key.section.find('\n') >= 0 or key.section.find('\r') >= 0:
      invalid("invalid managed preference identity")
    if repeatableDirective(doc.kind, key.key):
      invalid("repeatable directive is not a managed scalar preference")
    if doc.headers.getOrDefault(key.section) > 1:
      invalid("ambiguous managed preference section")
    if value.isSome:
      for ch in value.get():
        if ord(ch) < 32 or ord(ch) == 127: invalid("control in preference value")
      if not doc.entries.hasKey(key):
        if requireExisting: invalid("required native preference is missing")
        pending.mgetOrPut(key.section, @[]).add(key)
    elif requireExisting and not doc.entries.hasKey(key):
      invalid("required native preference is missing")
    if doc.entries.hasKey(key) and not doc.rows[doc.entries[key]].delimiter:
      invalid("managed preference is a bare directive")
    if removeGeneratedSections and key.section != "" and
        not baseline.headers.hasKey(key.section) and doc.headers.getOrDefault(key.section) == 1:
      pruned[key.section] = true
  if removeGeneratedSections:
    for row in doc.rows:
      if not pruned.getOrDefault(row.section) or row.header: continue
      if row.entry and updates.hasKey(row.key) and updates[row.key].isNone: continue
      if slice(doc.raw, row.span).strip().len > 0:
        pruned[row.section] = false # preserve unrelated lines/comments
    for section, keys in pending.pairs:
      if keys.len > 0: pruned[section] = false

  proc appendPending(outText: var string; section: string) =
    if pending.hasKey(section):
      for key in pending[section]:
        appendLine(outText, key.key & separator(doc.kind) & updates[key].get(), doc.newline)
      pending.del(section)

  result = newStringOfCap(min(MaxDocumentBytes, doc.raw.len + 4096))
  var section = ""
  # QSettings maps General to the top-level namespace; new ungrouped keys
  # must go inside an existing [General], not before that header.
  let generalHeader = doc.kind == prefQt and doc.headers.hasKey("")
  var enteredGeneral = false
  for index, row in doc.rows:
    if row.header:
      if section != "" or not generalHeader or enteredGeneral:
        appendPending(result, section)
      section = row.section
      if generalHeader and section == "": enteredGeneral = true
    if pruned.getOrDefault(row.section): continue
    let finish = ending(doc, index)
    if not row.entry or not updates.hasKey(row.key):
      result.add(doc.raw[row.span.first ..< finish])
    elif updates[row.key].isSome:
      result.add(doc.raw[row.span.first ..< row.value.first])
      result.add(updates[row.key].get())
      result.add(doc.raw[row.value.last ..< finish])
    if result.len > MaxDocumentBytes: invalid("preference candidate exceeds limit")
  appendPending(result, section)
  for name, keys in pending.pairs:
    if name != "":
      appendLine(result, "", doc.newline)
      appendLine(result, "[" & name & "]", doc.newline)
    for key in keys:
      appendLine(result, key.key & separator(doc.kind) & updates[key].get(), doc.newline)
  documentInput(result)
  let observed = values(parsePrefs(result, doc.kind))
  for key, value in updates.pairs:
    if value.isSome:
      if not observed.hasKey(key) or observed[key] != value.get():
        invalid("managed preference failed readback")
    elif observed.hasKey(key):
      invalid("removed preference remains present")
