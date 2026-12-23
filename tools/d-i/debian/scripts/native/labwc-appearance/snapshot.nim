## Operation-local field snapshots and deterministic plans.
## Inputs originate from trusted, descriptor-relative reads. This module
## neither opens paths nor authenticates nor publishes any candidate.
import std/[tables, options]
import bounded_json, registry, model, keyfile, cssfile, structured, spanedit

type
  AdapterKind = enum keyAdapter, cssAdapter, structuredAdapter
  TargetAnchors = object
    case kind: AdapterKind
    of keyAdapter: key: KeyAnchors
    of cssAdapter: css: CssAnchors
    of structuredAdapter: structured: StructuredAnchors
  AnchorBundle* = object
    targets: array[TargetId, TargetAnchors]
  InputStatus* = enum inputPresent, inputAbsent, inputUnreadable
  TargetInput* = object
    target*: TargetId
    variant*: TargetVariant
    # Captured variants remain required; other absent suffixes are optional.
    # The base and privileged targets are always required independently.
    capturedVariant*: bool
    status*: InputStatus
    bytes*: string
  SnapshotDocument = object
    case kind: AdapterKind
    of keyAdapter: key: KeyDocument
    of cssAdapter: css: CssDocument
    of structuredAdapter: structured: StructuredDocument
  SnapshotSlot = object
    supplied, required, readable: bool
    input: TargetInput
    document: SnapshotDocument
  Snapshot* = object
    slots: array[TargetId, array[TargetVariant, SnapshotSlot]]
    observations: seq[FieldObservation]
  UserImageChange* = object
    target*: TargetId
    variant*: TargetVariant
    before*, after*: string
  UserImageExpectation* = object
    target*: TargetId
    variant*: TargetVariant
    before*: Option[string]
  FieldPlan* = object
    userExpected*: seq[UserImageExpectation]
    userChanges*: seq[UserImageChange]
    greeterUpdates*: Table[string, string]
    affected*: set[ComponentId]
    dockQuiescence*: bool
    totalImageBytes*: int

const
  MaxSnapshotBytes* = 16 * 1024 * 1024
  MaxJournalImages* = 4 * 1024 * 1024

proc relativeUserPath*(target: TargetId; variant: TargetVariant): string =
  if Targets[target].privileged:
    invalid("privileged target cannot be resolved as a user path")
  let suffix = case variant
    of baseVariant: ""
    of internalVariant: ".internal"
    of externalVariant: ".external"
  return ".config/" & Targets[target].path & suffix

proc allowedSlot(target: TargetId; variant: TargetVariant): bool =
  not Targets[target].privileged or variant == baseVariant

proc compileAnchors*(reg: Registry; sources: array[TargetId, string]): AnchorBundle =
  var size = 0
  for id in low(TargetId) .. high(TargetId):
    size += sources[id].len
    if size > MaxSnapshotBytes: invalid("authored anchor inventory exceeds budget")
    if supportsKeyFile(id):
      result.targets[id] = TargetAnchors(kind: keyAdapter,
        key: compileKeyAnchors(reg, id, sources[id]))
    elif supportsCss(id):
      result.targets[id] = TargetAnchors(kind: cssAdapter,
        css: compileCssAnchors(reg, id, sources[id]))
    elif supportsStructured(id):
      result.targets[id] = TargetAnchors(kind: structuredAdapter,
        structured: compileStructuredAnchors(reg, id, sources[id]))
    else: invalid("field target has no native adapter")

proc parseDocument(input: TargetInput; anchors: TargetAnchors): SnapshotDocument =
  case anchors.kind
  of keyAdapter:
    return SnapshotDocument(kind: keyAdapter, key: parseKeyDocument(input.target, input.bytes))
  of cssAdapter:
    return SnapshotDocument(kind: cssAdapter, css: parseCss(input.target, input.bytes))
  of structuredAdapter:
    return SnapshotDocument(kind: structuredAdapter,
      structured: parseStructured(input.target, input.bytes))

proc readDocument(reg: Registry; doc: SnapshotDocument; anchors: TargetAnchors;
                  variant: TargetVariant): seq[FieldReading] =
  if doc.kind != anchors.kind: invalid("snapshot adapter mismatch")
  case doc.kind
  of keyAdapter: observeKeyFile(reg, doc.key, anchors.key, variant)
  of cssAdapter: observeCss(reg, doc.css, anchors.css, variant)
  of structuredAdapter: observeStructured(reg, doc.structured, anchors.structured, variant)

proc candidate(reg: Registry; doc: SnapshotDocument; anchors: TargetAnchors;
               updates: Table[string, string]): DocumentPlan =
  if doc.kind != anchors.kind: invalid("snapshot adapter mismatch")
  case doc.kind
  of keyAdapter:
    let plan = renderKeyFile(reg, doc.key, anchors.key, updates)
    return DocumentPlan(before: plan.before, after: plan.after, changed: plan.changed)
  of cssAdapter: return renderCss(reg, doc.css, anchors.css, updates)
  of structuredAdapter: return renderStructured(reg, doc.structured, anchors.structured, updates)

proc buildSnapshot*(reg: Registry; anchors: AnchorBundle;
                    inputs: openArray[TargetInput]): Snapshot =
  ## Every physical slot must be accounted for explicitly. One operation's
  ## snapshot is never reused as fresh authority for a later transaction.
  if not reg.captured: invalid("snapshot requires captured field registry")
  var size = 0
  for input in inputs:
    if not allowedSlot(input.target, input.variant):
      invalid("privileged appearance variant is not permitted")
    if result.slots[input.target][input.variant].supplied:
      invalid("duplicate physical snapshot target")
    if input.bytes.len > MaxDocumentBytes or
        (input.status != inputPresent and input.bytes.len != 0):
      invalid("invalid physical snapshot image")
    size += input.bytes.len
    if size > MaxSnapshotBytes: invalid("aggregate appearance snapshot exceeds budget")
    result.slots[input.target][input.variant] = SnapshotSlot(supplied: true,
      required: input.variant == baseVariant or input.capturedVariant,
      input: input)
  var perField = newSeq[seq[TargetObservation]](reg.fields.len)
  for id in low(TargetId) .. high(TargetId):
    for variant in TargetVariant:
      if not allowedSlot(id, variant): continue
      template slot: untyped = result.slots[id][variant]
      if not slot.supplied: invalid("incomplete physical snapshot inventory")
      var status: ObservedKind
      case slot.input.status
      of inputAbsent:
        status = if slot.required: missingRequired else: absentOptional
      of inputUnreadable: status = unreadable
      of inputPresent:
        try:
          slot.document = parseDocument(slot.input, anchors.targets[id])
          let readings = readDocument(reg, slot.document, anchors.targets[id], variant)
          if readings.len != reg.byTarget[id].len:
            invalid("native adapter did not observe every mapping")
          for reading in readings:
            if reading.fieldIndex < 0 or reading.fieldIndex >= perField.len:
              invalid("invalid observation owner")
          for reading in readings:
            perField[reading.fieldIndex].add(reading.observation)
          slot.readable = true
          continue
        except DataError:
          status = invalidValue
      for reference in reg.byTarget[id]:
        let m = reg.fields[reference.fieldIndex].mappings[reference.mappingIndex]
        perField[reference.fieldIndex].add(TargetObservation(target: id, variant: variant,
          sourceLineHint: m.line, tokenIndex: m.tokenIndex, kind: status))
  result.observations = newSeq[FieldObservation](reg.fields.len)
  for index, observations in perField:
    result.observations[index] = summarize(observations)

proc observation*(reg: Registry; snapshot: Snapshot; key: string): FieldObservation =
  if not reg.fieldIndex.hasKey(key) or snapshot.observations.len != reg.fields.len:
    invalid("unknown snapshot field")
  return snapshot.observations[reg.fieldIndex[key]]

proc planFields*(reg: Registry; anchors: AnchorBundle; snapshot: Snapshot;
                 updates: Table[string, string];
                 expected: Table[string, FieldObservation]): FieldPlan =
  ## Expected observations originate from the UI's previous snapshot. All
  ## selected fields must have matching fresh evidence, including hidden
  ## variants. The transaction layer additionally binds complete file bytes.
  result.greeterUpdates = initTable[string, string]()
  if expected.len != updates.len or snapshot.observations.len != reg.fields.len:
    invalid("appearance field request lacks complete expected evidence")
  var selected: array[TargetId, Table[string, string]]
  for id in low(TargetId) .. high(TargetId):
    selected[id] = initTable[string, string]()
  for key, value in updates.pairs:
    if not reg.fieldIndex.hasKey(key) or not expected.hasKey(key):
      invalid("unknown appearance field request")
    let index = reg.fieldIndex[key]
    let field = reg.fields[index]
    if not validValue(field, value):
      invalid("appearance request violates field grammar")
    let current = snapshot.observations[index]
    if current != expected[key]:
      invalid("appearance field changed since observation")
    if current.kind notin {observedValue, mixedValues}:
      invalid("appearance field has incomplete or invalid target evidence")
    for m in field.mappings:
      selected[m.target][key] = value

  # Iterate registry order, not caller table iteration order. A candidate
  # file is parsed and rendered once for all selected fields in that file.
  for id in low(TargetId) .. high(TargetId):
    if selected[id].len == 0: continue
    for variant in TargetVariant:
      if not allowedSlot(id, variant): continue
      let slot = snapshot.slots[id][variant]
      if not slot.supplied: invalid("missing snapshot slot")
      if slot.input.status == inputAbsent and not slot.required:
        if not Targets[id].privileged:
          result.userExpected.add(UserImageExpectation(target: id, variant: variant,
            before: none(string)))
        continue
      if not slot.readable: invalid("selected target cannot be rendered")
      if not Targets[id].privileged:
        result.userExpected.add(UserImageExpectation(target: id, variant: variant,
          before: some(slot.input.bytes)))
      let plan = candidate(reg, slot.document, anchors.targets[id], selected[id])
      if plan.before != slot.input.bytes:
        invalid("candidate expected image differs from snapshot")
      if not plan.changed: continue
      result.affected.incl(Targets[id].owner)
      result.totalImageBytes += plan.before.len + plan.after.len
      if result.totalImageBytes > MaxJournalImages:
        invalid("appearance recovery images exceed aggregate budget")
      if Targets[id].privileged:
        # Never pass rendered CSS, file names or byte images to Polkit.
        # The root helper independently reloads trusted data and renders
        # only admitted greeter field identities.
        for key, value in selected[id].pairs:
          result.greeterUpdates[key] = value
      else:
        result.userChanges.add(UserImageChange(target: id, variant: variant,
          before: plan.before, after: plan.after))
        if Targets[id].owner == cDock: result.dockQuiescence = true

proc noChanges*(plan: FieldPlan): bool =
  plan.userChanges.len == 0 and plan.greeterUpdates.len == 0

proc observeBase*(reg: Registry; anchors: AnchorBundle; id: TargetId;
                  raw: string): seq[FieldReading] =
  ## A trusted in-memory candidate (preset preview) has no live write
  ## authority. Use the same structural adapters as actual field reads.
  let input = TargetInput(target: id, variant: baseVariant, status: inputPresent, bytes: raw)
  let document = parseDocument(input, anchors.targets[id])
  result = readDocument(reg, document, anchors.targets[id], baseVariant)
  if result.len != reg.byTarget[id].len: invalid("incomplete preset field observations")
