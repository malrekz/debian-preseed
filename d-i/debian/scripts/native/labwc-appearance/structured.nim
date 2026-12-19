## Exact JSON member + Pango attribute and SVG element + fill adapters.
## The editable data is a scalar color; all adjacent markup, commands,
## escapes, icon glyphs and geometry are preserved by byte-range edits.
import std/[strutils, tables]
import bounded_json, colors, registry, model, keyfile, spanedit, markup

type
  StructuredKind = enum jsonMarkup, svgFill
  Scalar = object
    identity: string
    value: string
    span: ByteSpan
  StructuredDocument* = object
    target: TargetId
    raw: string
    scalars: seq[Scalar]
    index: Table[string, int]
  StructuredAnchor = object
    reference: MappingRef
    identity: string
  StructuredAnchors* = object
    target: TargetId
    entries: seq[StructuredAnchor]

proc structuredKind(target: TargetId): StructuredKind =
  if Targets[target].path.endsWith(".svg"): return svgFill
  if Targets[target].path.startsWith("waybar/modules/") or
      Targets[target].path == "waybar/brightness-status.json": return jsonMarkup
  invalid("target does not use a structured scalar adapter")

proc supportsStructured*(target: TargetId): bool =
  Targets[target].path.endsWith(".svg") or
    Targets[target].path.startsWith("waybar/modules/") or
    Targets[target].path == "waybar/brightness-status.json"

proc addScalar(doc: var StructuredDocument; scalar: Scalar) =
  if doc.scalars.len >= MaxDocumentEntries or doc.index.hasKey(scalar.identity):
    invalid("duplicate or excessive structural scalar identity")
  if not validSpan(doc.raw, scalar.span):
    invalid("invalid structural scalar source span")
  doc.index[scalar.identity] = doc.scalars.len
  doc.scalars.add(scalar)

proc parseStructured*(target: TargetId; raw: string): StructuredDocument =
  documentInput(raw)
  result.target = target
  result.raw = raw
  result.index = initTable[string, int]()
  case structuredKind(target)
  of svgFill:
    let elementName = if Targets[target].path.endsWith("/apps-symbolic.svg"): "g" else: "path"
    var candidateCount = 0
    for element in parseElements(raw, svgDocument):
      if element.name != elementName: continue
      inc candidateCount
      for attr in element.attributes:
        if attr.name == "fill":
          # Both authored icons have exactly one top-level fill-bearing
          # target element. Reject newly ambiguous candidates.
          if element.identity != "/svg:0/" & elementName & ":0":
            invalid("unexpected SVG fill target")
          result.addScalar(Scalar(identity: element.identity & "/@fill",
            value: attr.value, span: attr.span))
    if candidateCount != 1 or result.scalars.len != 1:
      invalid("SVG target element is unavailable or ambiguous")
  of jsonMarkup:
    # The standalone brightness-status data is strict JSON; Waybar module
    # configuration may contain JSONC comments/trailing commas.
    let jsonc = Targets[target].path.startsWith("waybar/modules/")
    for entry in indexedJsonStrings(raw, jsonc):
      if not entry.value.contains("<span"): continue
      # Only appearance-owned format members contain markup in the authored
      # targets. Ignore command/tooltip strings, even if they contain tags.
      let moduleFormat = entry.member == "format" or entry.member.startsWith("format-")
      let batteryIcon = Targets[target].path.endsWith("/battery") and
        entry.identity.startsWith("k14:custom/batteryk12:format-icons")
      let brightness = not jsonc and entry.member in ["available", "unavailable"]
      if not (moduleFormat or batteryIcon or brightness): continue
      let decoded = decodedJsonString(raw, entry)
      var count = 0
      var scalar: Scalar
      for element in parseElements(decoded.value, pangoFragment):
        if element.name != "span": continue
        for attr in element.attributes:
          if attr.name notin ["foreground", "color"]: continue
          inc count
          let first = decoded.boundaries[attr.span.first]
          let last = decoded.boundaries[attr.span.last]
          if first < 0 or last < first:
            invalid("Pango color crosses a JSON escape boundary")
          scalar = Scalar(identity: $entry.identity.len & ":" & entry.identity &
            element.identity & "/@foreground", value: attr.value, span: (first, last))
      # One explicitly identified color attribute per authored format string.
      # Extra spans or aliases are not silently selected by ordinal.
      if count == 1: result.addScalar(scalar)
      elif count > 1: invalid("ambiguous Pango foreground attributes")

proc compileStructuredAnchors*(reg: Registry; target: TargetId; authored: string):
    StructuredAnchors =
  let doc = parseStructured(target, authored)
  let lineSpans = lines(authored)
  result.target = target
  var owners = initTable[string, MappingRef]()
  for reference in reg.byTarget[target]:
    let m = reg.fields[reference.fieldIndex].mappings[reference.mappingIndex]
    if m.line < 1 or m.line > lineSpans.len or
        slice(authored, lineSpans[m.line - 1]) != m.authoredLine:
      invalid("authored structured mapping differs from source")
    var offset = 0
    for i in 0 .. m.tokenIndex:
      offset += m.literals[i].len
      if i < m.tokenIndex: offset += m.tokens[i].len
    let first = lineSpans[m.line - 1].first + offset
    let stop = first + m.tokens[m.tokenIndex].len
    var found = -1
    for i, scalar in doc.scalars:
      if scalar.span == (first, stop) and scalar.value == m.tokens[m.tokenIndex]:
        if found >= 0: invalid("ambiguous authored structured scalar")
        found = i
    if found < 0: invalid("authored field does not identify a color attribute")
    let identity = doc.scalars[found].identity
    if owners.hasKey(identity): invalid("duplicate structured field owner")
    owners[identity] = reference
    result.entries.add(StructuredAnchor(reference: reference, identity: identity))
  if result.entries.len == 0: invalid("structured target has no registered anchors")

proc validateAnchors(reg: Registry; doc: StructuredDocument; anchors: StructuredAnchors) =
  if anchors.target != doc.target or anchors.entries.len != reg.byTarget[doc.target].len:
    invalid("structured target/anchor mismatch")
  for i, anchor in anchors.entries:
    if anchor.reference != reg.byTarget[doc.target][i]:
      invalid("structured field owner mismatch")

proc observeStructured*(reg: Registry; doc: StructuredDocument; anchors: StructuredAnchors;
                        variant: TargetVariant): seq[FieldReading] =
  validateAnchors(reg, doc, anchors)
  for anchor in anchors.entries:
    let reference = anchor.reference
    let field = reg.fields[reference.fieldIndex]
    let m = field.mappings[reference.mappingIndex]
    var observation = TargetObservation(target: doc.target, variant: variant,
      sourceLineHint: m.line, tokenIndex: m.tokenIndex, kind: missingRequired)
    if doc.index.hasKey(anchor.identity):
      observation.value = doc.scalars[doc.index[anchor.identity]].value
      observation.kind = if lexicallyValid(m.grammar, observation.value):
                           observedValue else: invalidValue
    result.add((reference.fieldIndex, observation))

proc renderStructured*(reg: Registry; doc: StructuredDocument; anchors: StructuredAnchors;
                       updates: Table[string, string]): DocumentPlan =
  validateAnchors(reg, doc, anchors)
  for key, value in updates.pairs:
    if not reg.fieldIndex.hasKey(key) or not validValue(reg.fields[reg.fieldIndex[key]], value):
      invalid("unknown field or invalid structured appearance value")
  var edits: seq[ByteEdit]
  for anchor in anchors.entries:
    let reference = anchor.reference
    let field = reg.fields[reference.fieldIndex]
    if not updates.hasKey(field.key): continue
    let m = field.mappings[reference.mappingIndex]
    if not doc.index.hasKey(anchor.identity):
      invalid("required structured appearance scalar is missing")
    let scalar = doc.scalars[doc.index[anchor.identity]]
    let value = updates[field.key]
    if not lexicallyValid(m.grammar, scalar.value) or not lexicallyValid(m.grammar, value):
      invalid("unsupported old or new structured color syntax")
    # XML attribute and JSON string replacement is safe only for a simple
    # literal color (the actual SVG and Pango registry contract).
    for ch in value:
      if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '#', '-', '_'}:
        invalid("structured color requires escaping or unsupported syntax")
    if scalar.value != value: edits.add(ByteEdit(span: scalar.span, value: value))
  result = applyEdits(doc.raw, edits)
  if result.changed:
    let candidate = parseStructured(doc.target, result.after)
    for reading in observeStructured(reg, candidate, anchors, baseVariant):
      let key = reg.fields[reading.fieldIndex].key
      if updates.hasKey(key) and (reading.observation.kind != observedValue or
          reading.observation.value != updates[key]):
        invalid("structured candidate failed readback")
