## Restricted lossless CSS declaration adapter for the installed field map.
## Supports qualified rules and nested keyframes. Unknown syntax is not
## interpreted as a declaration or allowed to acquire write authority.
import std/[strutils, tables]
import bounded_json, registry, mapping, model, keyfile, spanedit

type
  Declaration* = object
    identity*, selector*, property*: string
    value*, span*: ByteSpan
    hasComment*, keyframe*, semicolon*: bool
    ruleIndex*: int
  CssRule* = object
    selector*: string
    ruleIndex*, closing*: int
    keyframe*: bool
  CssDocument* = object
    target: TargetId
    raw: string
    declarations: seq[Declaration]
    rules: seq[CssRule]
    index: Table[string, seq[int]]
  CssAnchor = object
    identity: string
    ordinal, count: int
    pattern: LinePattern
    references: seq[MappingRef]
  CssAnchors* = object
    target: TargetId
    entries: seq[CssAnchor]
  Frame = object
    identity, selector: string
    container, keyframe: bool
    ruleIndex: int
  Parser = object
    raw: ptr string
    pos: int
    stack: seq[Frame]

const
  MaxCssDepth = 8
  MaxIdentityBytes = 8192
  MaxValueSpan = 32768
  ThemePrefix = "__" & "THEME_"
  InstallerPrefix = "__" & "INSTALLER_"

proc supportsCss*(target: TargetId): bool =
  Targets[target].path.endsWith(".css")

proc at(p: Parser; token: string): bool {.inline.} =
  result = false
  if p.pos < 0 or p.pos > p.raw[].len or token.len > p.raw[].len - p.pos:
    return
  for i in 0 ..< token.len:
    if p.raw[][p.pos + i] != token[i]: return
  result = true

proc skipComment(p: var Parser) =
  let finish = p.raw[].find("*/", p.pos + 2)
  if finish < 0: invalid("unterminated CSS comment")
  p.pos = finish + 2

proc trivia(p: var Parser) =
  while p.pos < p.raw[].len:
    if p.raw[][p.pos] in SpaceChars:
      inc p.pos
    elif p.at("/*"):
      p.skipComment()
    else: break

proc segment(p: var Parser; terminators: set[char]; comment: var bool): ByteSpan =
  ## Recognize delimiters only outside balanced functions/attribute selectors
  ## and quoted/escaped text. Comments in owned values are refused below.
  let start = p.pos
  var quote = '\0'
  var stack: array[32, char]
  var depth = 0
  while p.pos < p.raw[].len:
    let ch = p.raw[][p.pos]
    if ch == '\\':
      p.pos += 2
      if p.pos > p.raw[].len: invalid("truncated CSS escape")
      continue
    if quote != '\0':
      if ch == quote: quote = '\0'
      elif ch in {'\r', '\n'}: invalid("newline in CSS string")
      inc p.pos
      continue
    if ch == '/' and p.pos + 1 < p.raw[].len and p.raw[][p.pos + 1] == '*':
      comment = true
      p.skipComment()
      continue
    if ch in {'"', '\''}:
      quote = ch
    elif ch in {'(', '['}:
      if depth >= stack.len: invalid("CSS expression nesting limit")
      stack[depth] = if ch == '(': ')' else: ']'
      inc depth
    elif ch in {')', ']'}:
      if depth == 0 or stack[depth - 1] != ch:
        invalid("unbalanced CSS expression")
      dec depth
    elif depth == 0 and ch in terminators:
      return (start, p.pos)
    elif ch in {'{', '}'}:
      invalid("unexpected CSS block inside expression")
    inc p.pos
  if quote != '\0' or depth != 0:
    invalid("unterminated CSS expression")
  return (start, p.pos)

proc propertyName(value: string): string =
  if value.len == 0 or value.len > 128:
    invalid("invalid CSS property name")
  for ch in value:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '-', '_'}:
      invalid("unsupported CSS property name")
  return if value.startsWith("--"): value else: value.toLowerAscii()

proc parseCss*(target: TargetId; raw: string): CssDocument =
  if not supportsCss(target): invalid("target does not use a CSS adapter")
  documentInput(raw)
  result.target = target
  result.raw = raw
  result.index = initTable[string, seq[int]]()
  var p = Parser(raw: unsafeAddr raw)
  var ruleIndex = 0
  while true:
    p.trivia()
    if p.pos == raw.len: break
    if raw[p.pos] == '}':
      if p.stack.len == 0: invalid("unmatched CSS closing block")
      let frame = p.stack.pop()
      if not frame.container:
        result.rules.add(CssRule(selector: frame.selector, ruleIndex: frame.ruleIndex,
          closing: p.pos, keyframe: frame.keyframe))
      inc p.pos
      continue
    let container = p.stack.len == 0 or p.stack[^1].container
    var comment = false
    if container:
      let bounds = p.segment({'{', '}', ';'}, comment)
      if p.pos == raw.len or raw[p.pos] != '{' or comment:
        invalid("unsupported CSS rule prelude")
      let prelude = collapseSpace(raw, bounds).value
      if prelude.len == 0 or prelude.len > MaxIdentityBytes:
        invalid("invalid CSS selector size")
      let nested = prelude.startsWith("@keyframes ") or
                   prelude.startsWith("@-gtk-keyframes ")
      if prelude[0] == '@' and not nested:
        invalid("unsupported CSS at-rule")
      if p.stack.len >= MaxCssDepth or (nested and p.stack.len != 0):
        invalid("unsupported CSS rule nesting")
      let parent = if p.stack.len == 0: "" else: p.stack[^1].identity
      let identity = parent & $prelude.len & ":" & prelude
      if identity.len > MaxIdentityBytes:
        invalid("CSS rule identity exceeds limit")
      inc ruleIndex
      if ruleIndex > MaxDocumentEntries: invalid("CSS rule count exceeds limit")
      p.stack.add(Frame(identity: identity, selector: prelude, container: nested,
        keyframe: p.stack.len > 0, ruleIndex: ruleIndex))
      inc p.pos
    else:
      let key = p.segment({':', ';', '}', '{'}, comment)
      if p.pos == raw.len or raw[p.pos] != ':' or comment:
        invalid("unsupported CSS declaration")
      let property = propertyName(slice(raw, trimmed(raw, key)))
      inc p.pos
      comment = false
      let value = trimmed(raw, p.segment({';', '}', '{'}, comment))
      if p.pos == raw.len or raw[p.pos] == '{' or value.first == value.last:
        invalid("incomplete CSS declaration")
      if result.declarations.len >= MaxDocumentEntries:
        invalid("CSS declaration count exceeds limit")
      let identity = p.stack[^1].identity & "/" & property
      result.index.mgetOrPut(identity, @[]).add(result.declarations.len)
      let frame = p.stack[^1]
      result.declarations.add(Declaration(identity: identity, selector: frame.selector,
        property: property, value: value, hasComment: comment,
        span: (key.first, p.pos + (if raw[p.pos] == ';': 1 else: 0)),
        semicolon: raw[p.pos] == ';', keyframe: frame.keyframe, ruleIndex: frame.ruleIndex))
      if raw[p.pos] == ';': inc p.pos
  if p.stack.len != 0:
    invalid("unterminated CSS block")

proc containing(doc: CssDocument; position: int): int =
  # Declarations are in ascending physical-byte order.
  var low = 0
  var high = doc.declarations.len
  while low < high:
    let middle = low + (high - low) div 2
    if doc.declarations[middle].value.last <= position:
      low = middle + 1
    else: high = middle
  if low < doc.declarations.len and doc.declarations[low].value.first <= position:
    return low
  return -1

proc nextMarker(raw: string; start: int): int =
  let a = raw.find(ThemePrefix, start)
  let b = raw.find(InstallerPrefix, start)
  if a < 0: return b
  if b < 0: return a
  return min(a, b)

proc compileCssAnchors*(reg: Registry; target: TargetId; authored: string): CssAnchors =
  let doc = parseCss(target, authored)
  let lineSpans = lines(authored)
  result.target = target
  # Each authored marker position has at most one mapped owner. All other
  # markers, including installer shadow geometry, are read-only neighbors.
  var grouped = initTable[int, seq[MappingRef]]()
  var positions = initTable[int, MappingRef]()
  for reference in reg.byTarget[target]:
    let m = reg.fields[reference.fieldIndex].mappings[reference.mappingIndex]
    if m.line < 1 or m.line > lineSpans.len or
        slice(authored, lineSpans[m.line - 1]) != m.authoredLine:
      invalid("authored CSS mapping differs from source: " & Targets[target].path &
        ":" & $m.line & " (" & reg.fields[reference.fieldIndex].key & ")")
    var relative = 0
    for i in 0 .. m.tokenIndex:
      relative += m.literals[i].len
      if i < m.tokenIndex: relative += m.tokens[i].len
    let position = lineSpans[m.line - 1].first + relative
    let index = containing(doc, position)
    if index < 0 or positions.hasKey(position) or
        position + m.tokens[m.tokenIndex].len > doc.declarations[index].value.last:
      invalid("CSS field marker is not a unique declaration value")
    positions[position] = reference
    grouped.mgetOrPut(index, @[]).add(reference)

  for index, decl in doc.declarations:
    if not grouped.hasKey(index): continue
    if decl.hasComment or decl.value.last - decl.value.first > MaxValueSpan:
      invalid("unsupported authored CSS value structure")
    let siblings = doc.index[decl.identity]
    var ordinal = -1
    for i, candidate in siblings:
      if candidate == index: ordinal = i
    if ordinal < 0: invalid("CSS anchor index mismatch")
    let canonical = collapseSpace(authored, decl.value)
    var pattern = LinePattern(target: target)
    var cursor = 0
    var owned = 0
    var orderedRefs: seq[MappingRef]
    while true:
      let start = nextMarker(canonical.value, cursor)
      if start < 0: break
      let prefixLength = if canonical.value.continuesWith(ThemePrefix, start):
                           ThemePrefix.len else: InstallerPrefix.len
      let finish = canonical.value.find("__", start + prefixLength)
      if finish < 0 or finish == start + prefixLength or pattern.tokens.len >= 32:
        invalid("invalid authored CSS marker")
      let stop = finish + 2
      let token = canonical.value[start ..< stop]
      pattern.literals.add(canonical.value[cursor ..< start])
      pattern.tokens.add(token)
      let sourcePosition = canonical.boundaries[start]
      var rule = TokenRule(kind: opaqueToken, fieldIndex: -1)
      if positions.hasKey(sourcePosition):
        let reference = positions[sourcePosition]
        let m = reg.fields[reference.fieldIndex].mappings[reference.mappingIndex]
        if token != m.tokens[m.tokenIndex]:
          invalid("CSS marker identity mismatch")
        rule = TokenRule(kind: mappedToken, fieldIndex: reference.fieldIndex,
          grammars: {m.grammar})
        inc owned
        orderedRefs.add(reference)
      elif token.startsWith(ThemePrefix):
        let key = token[ThemePrefix.len ..< token.len - 2]
        if reg.fieldIndex.hasKey(key):
          rule = TokenRule(kind: knownToken, fieldIndex: reg.fieldIndex[key],
            grammars: reg.fields[reg.fieldIndex[key]].grammars)
      pattern.rules.add(rule)
      cursor = stop
    pattern.literals.add(canonical.value[cursor ..< canonical.value.len])
    if owned != grouped[index].len:
      invalid("CSS declaration did not account for every mapped position")
    # Keep explicit declaration order for authored repeated properties.
    # Insertion or deletion of another same-identity declaration is a conflict.
    result.entries.add(CssAnchor(identity: decl.identity, ordinal: ordinal,
      count: siblings.len, pattern: pattern, references: orderedRefs))
  if result.entries.len == 0: invalid("CSS target has no registered anchors")

proc matchAnchor(doc: CssDocument; anchor: CssAnchor; budget: var MatchBudget):
    tuple[kind: ObservedKind, canonical: CanonicalText, matched: LineMatch] =
  if not doc.index.hasKey(anchor.identity):
    result.kind = missingRequired
    return
  let siblings = doc.index[anchor.identity]
  if siblings.len != anchor.count:
    result.kind = invalidValue
    return
  let decl = doc.declarations[siblings[anchor.ordinal]]
  if decl.hasComment or decl.value.last - decl.value.first > MaxValueSpan:
    result.kind = invalidValue
    return
  result.canonical = collapseSpace(doc.raw, decl.value)
  result.matched = matchLine(anchor.pattern, result.canonical.value, budget)
  result.kind = if result.matched.kind == uniqueMatch: observedValue else: invalidValue

proc observeCss*(reg: Registry; doc: CssDocument; anchors: CssAnchors;
                 variant: TargetVariant): seq[FieldReading] =
  if doc.target != anchors.target: invalid("CSS anchor target mismatch")
  var budget = newMatchBudget()
  for anchor in anchors.entries:
    let matched = matchAnchor(doc, anchor, budget)
    var position = 0
    for i, rule in anchor.pattern.rules:
      if rule.kind != mappedToken: continue
      if position >= anchor.references.len or
          anchor.references[position].fieldIndex != rule.fieldIndex:
        invalid("CSS anchor owner mismatch")
      let m = reg.fields[rule.fieldIndex].mappings[anchor.references[position].mappingIndex]
      inc position
      var reading = TargetObservation(target: doc.target, variant: variant,
        sourceLineHint: m.line, tokenIndex: m.tokenIndex, kind: matched.kind)
      if matched.kind == observedValue:
        reading.value = matched.matched.values[i]
      result.add((rule.fieldIndex, reading))

proc renderCss*(reg: Registry; doc: CssDocument; anchors: CssAnchors;
                updates: Table[string, string]): DocumentPlan =
  if doc.target != anchors.target: invalid("CSS anchor target mismatch")
  for key, value in updates.pairs:
    if not reg.fieldIndex.hasKey(key) or not validValue(reg.fields[reg.fieldIndex[key]], value):
      invalid("unknown field or invalid requested CSS value")
  var edits: seq[ByteEdit]
  var budget = newMatchBudget()
  for anchor in anchors.entries:
    var selected = false
    for rule in anchor.pattern.rules:
      if rule.kind == mappedToken and updates.hasKey(reg.fields[rule.fieldIndex].key):
        selected = true
        break
    if not selected: continue
    let current = matchAnchor(doc, anchor, budget)
    if current.kind != observedValue:
      invalid("required CSS declaration missing, ambiguous or changed")
    var cursor = 0
    for i, rule in anchor.pattern.rules:
      cursor += current.matched.literals[i].len
      let oldValue = current.matched.values[i]
      if rule.kind == mappedToken:
        let key = reg.fields[rule.fieldIndex].key
        if updates.hasKey(key):
          let value = updates[key]
          if value != oldValue:
            let span = originalSpan(current.canonical, cursor, cursor + oldValue.len)
            edits.add(ByteEdit(span: span, value: value))
      cursor += oldValue.len
  result = applyEdits(doc.raw, edits)
  if result.changed:
    let candidate = parseCss(doc.target, result.after)
    for reading in observeCss(reg, candidate, anchors, baseVariant):
      let key = reg.fields[reading.fieldIndex].key
      if updates.hasKey(key) and (reading.observation.kind != observedValue or
          reading.observation.value != collapseSpace(updates[key], (0, updates[key].len)).value):
        invalid("CSS candidate failed structural readback")

proc replaceCssIconTheme*(raw, name: string): string =
  ## Only the existing Waybar apps stylesheet asset property is owned.
  var target: TargetId
  for id in low(TargetId) .. high(TargetId):
    if Targets[id].path == "waybar/style/apps.css": target = id
  for ch in name:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '.', '+', '-'}:
      invalid("invalid CSS icon theme name")
  if name.len == 0 or name.len > 128: invalid("invalid CSS icon theme name")
  let doc = parseCss(target, raw)
  var edits: seq[ByteEdit]
  for declaration in doc.declarations:
    if not declaration.identity.endsWith("/-gtk-icon-theme"): continue
    let value = slice(raw, declaration.value)
    if declaration.hasComment or value.len < 2 or value[0] notin {'"', '\''} or
        value[^1] != value[0]:
      invalid("unsupported CSS icon theme value")
    if value[1 ..< value.len - 1].find(value[0]) >= 0:
      invalid("ambiguous CSS icon theme value")
    edits.add(ByteEdit(span: declaration.value,
      value: $value[0] & name & $value[0]))
  if edits.len == 0: invalid("missing CSS icon theme property")
  result = applyEdits(raw, edits).after
  discard parseCss(target, result)

iterator cssDeclarations*(doc: CssDocument): Declaration =
  for declaration in doc.declarations: yield declaration

iterator cssRules*(doc: CssDocument): CssRule =
  for rule in doc.rules: yield rule
