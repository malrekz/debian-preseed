## Pure editor presentation state. All fields are stored once; the GTK view
## selects visible rows without creating or discarding hidden drafts.
import std/[json, tables, strutils]
import bounded_json, editor_protocol, model, registry, colors

type
  Choice* = object
    id*, label*: string
  EditorField* = object
    key*, component*, label*, category*, defaultValue*: string
    kind*: FieldKind
    grammars*: set[Grammar]
    baseline*, proof*, draft*: string
    searchIndex*: string
    status*: ObservedKind
    dirty*, conflict*: bool
  EditorState* = object
    fields*: OrderedTable[string, EditorField]
    components*, profiles*: seq[Choice]
    desktopChoices*: Table[string, seq[Choice]]
    desktopCurrent*: Table[string, string]
    recovery*, selectionProof*: string

proc identityIndex*(ids: openArray[string]; identity: string; fallback = -1): int =
  ## Resolve an existing choice by identity rather than its old row offset.
  for i, id in ids:
    if id == identity: return i
  if fallback >= 0 and fallback < ids.len: fallback else: -1

proc recoveryReady*(state: EditorState; busy, mustRefresh: bool): bool =
  state.fields.len > 0 and not busy and not mustRefresh and
    state.recovery in ["fields", "theme"]

proc choices(node: JsonNode; minimum, maximum: int): seq[Choice] =
  requireArray(node, minimum, maximum)
  var seen = initTable[string, bool]()
  for item in node.items:
    exactKeys(item, ["id", "label"])
    let id = requireText(item["id"], 1, 128)
    if seen.hasKey(id): invalid("duplicate editor choice")
    seen[id] = true
    result.add(Choice(id: id, label: requireText(item["label"], 1, 512)))

proc proofText(node: JsonNode): string =
  result = requireText(node, 64, 64)
  for ch in result:
    if ch notin {'0'..'9', 'a'..'f'}: invalid("invalid editor proof")

proc checkEnvelope*(node: JsonNode; generation: int; action: string) =
  if node.kind != JObject or not node.hasKey("schema") or
      not node.hasKey("generation") or not node.hasKey("action"):
    invalid("invalid editor response")
  discard requireInt(node["schema"], EditorSchema, EditorSchema)
  discard requireInt(node["generation"], generation, generation)
  if requireText(node["action"], 1, 16) != action: invalid("unexpected editor response")

proc validDraft*(field: EditorField; value: string): bool =
  result = false
  if field.grammars == {}: return false
  for grammar in field.grammars:
    if not lexicallyValid(grammar, value): return false
  result = true

proc available*(field: EditorField): bool =
  field.status in {observedValue, mixedValues}

proc loadRow(node: JsonNode): EditorField =
  exactKeys(node, ["key", "component", "label", "category", "default",
    "kind", "grammars", "status", "value", "counts", "proof"])
  result.key = requireText(node["key"], 3, 128)
  result.component = requireText(node["component"], 1, 32)
  if result.component notin ComponentNames: invalid("unknown editor field component")
  result.label = requireText(node["label"], 1, 512)
  result.category = requireText(node["category"], 1, 512)
  let name = requireText(node["kind"], 1, 32)
  var found = false
  for kind in FieldKind:
    if name == FieldKindNames[kind]:
      result.kind = kind
      found = true
  if not found: invalid("unknown editor field kind")
  requireArray(node["grammars"], 1, ord(high(Grammar)) + 1)
  for item in node["grammars"].items:
    let name = requireText(item, 1, 32)
    found = false
    for grammar in Grammar:
      if name == GrammarNames[grammar] and grammar notin result.grammars and
          allows(result.kind, grammar):
        result.grammars.incl(grammar)
        found = true
    if not found: invalid("unknown or duplicate editor field grammar")
  result.defaultValue = requireText(node["default"], 1, MaxValueBytes)
  if not validDraft(result, result.defaultValue): invalid("invalid default field value")
  result.status = ObservedKind(requireInt(node["status"], 0, ord(high(ObservedKind))))
  result.baseline = requireText(node["value"], 0, MaxValueBytes)
  if result.status == observedValue:
    if not validDraft(result, result.baseline): invalid("invalid observed field value")
  elif result.baseline != "": invalid("ambiguous field has an ordinary value")
  requireArray(node["counts"], ord(high(ObservedKind))+1, ord(high(ObservedKind))+1)
  var count = 0
  for item in node["counts"].items: count += requireInt(item, 0, MaxMappings * 3)
  if count < 1 or count > MaxMappings * 3: invalid("invalid editor observation count")
  result.proof = proofText(node["proof"])
  result.draft = result.baseline
  result.searchIndex = (result.label & " " & result.category & " " & result.key).toLowerAscii()

proc loadSnapshot*(state: var EditorState; node: JsonNode; generation: int) =
  checkEnvelope(node, generation, "snapshot")
  exactKeys(node, ["schema", "generation", "action", "fields", "components",
    "profiles", "recovery", "selectionProof", "desktopChoices", "desktopCurrent"])
  var next: EditorState
  next.components = choices(node["components"], ComponentNames.len, ComponentNames.len)
  var componentSeen = initTable[string, bool]()
  for component in next.components:
    if component.id notin ComponentNames: invalid("unknown editor component")
    componentSeen[component.id] = true
  next.profiles = choices(node["profiles"], 1, 256)
  next.recovery = requireText(node["recovery"], 1, 16)
  if next.recovery notin ["none", "fields", "theme"]: invalid("unknown editor recovery scope")
  next.selectionProof = proofText(node["selectionProof"])
  exactKeys(node["desktopChoices"], ["theme", "icon", "pointer"])
  exactKeys(node["desktopCurrent"], ["theme", "icon", "pointer"])
  for target in ["theme", "icon", "pointer"]:
    next.desktopChoices[target] = choices(node["desktopChoices"][target], 0, 256)
    next.desktopCurrent[target] = requireText(node["desktopCurrent"][target], 0, 128)
  requireArray(node["fields"], 1, MaxFields)
  for item in node["fields"].items:
    var field = loadRow(item)
    if next.fields.hasKey(field.key) or not componentSeen.hasKey(field.component):
      invalid("duplicate or unowned editor field")
    if state.fields.hasKey(field.key):
      let previous = state.fields[field.key]
      if previous.dirty:
        if field.component != previous.component or field.kind != previous.kind or
            field.grammars != previous.grammars:
          invalid("field contract changed; retain unsaved draft")
        if field.status == observedValue and field.baseline == previous.draft:
          discard # The user's intended value is now observed.
        else:
          field.draft = previous.draft
          field.dirty = true
          field.conflict = previous.conflict or field.proof != previous.proof
    next.fields[field.key] = field
  for key, previous in state.fields.pairs:
    if previous.dirty and not next.fields.hasKey(key):
      invalid("a drafted field no longer exists; retain unsaved draft")
  state = move(next)

proc editField*(state: var EditorState; key, value: string) =
  if not state.fields.hasKey(key): invalid("unknown editor field")
  if value.len > MaxValueBytes: invalid("editor value exceeds byte budget")
  var field = addr state.fields[key]
  field[].draft = value
  field[].dirty = field[].conflict or field[].status != observedValue or value != field[].baseline

proc resolveField*(state: var EditorState; key: string; keep: bool) =
  if not state.fields.hasKey(key): invalid("unknown editor field")
  var field = addr state.fields[key]
  if not keep:
    field[].draft = field[].baseline
    field[].dirty = false
  else:
    if not available(field[]): invalid("field target is unavailable")
    field[].dirty = field[].status != observedValue or field[].draft != field[].baseline
  field[].conflict = false

proc categories*(state: EditorState; component: string): seq[string] =
  ## Preserve registry order and identity. The empty selection is reserved
  ## for all categories; it is never an authored category identity.
  for field in state.fields.values:
    if field.component == component and field.category notin result:
      result.add(field.category)

proc visibleFields*(state: EditorState; component, query: string;
                    category = ""): seq[string] =
  let needle = query.strip().toLowerAscii()
  for key, field in state.fields.pairs:
    if field.component == component and (category.len == 0 or field.category == category):
      if needle.len == 0:
        result.add(key)
      elif field.searchIndex.len > 0:
        if needle in field.searchIndex: result.add(key)
      elif needle in (field.label & " " & field.category & " " & key).toLowerAscii():
        result.add(key)

proc fieldDisplayLabel*(field: EditorField; category: string): string =
  ## Avoid duplicating the category prefix when showing all categories.
  if category.len > 0: return field.label
  let prefix = field.category & " "
  if field.label.startsWith(prefix) and field.label.len > prefix.len:
    return field.category & " - " & field.label[prefix.len .. ^1]
  field.category & " - " & field.label

proc draftCounts*(state: EditorState): tuple[dirty, blocked: int] =
  for field in state.fields.values:
    if field.dirty:
      inc result.dirty
      if field.conflict or not available(field) or not validDraft(field, field.draft):
        inc result.blocked

proc applyRequest*(state: EditorState; generation: int): JsonNode =
  if state.recovery != "none": invalid("reconcile appearance recovery first")
  let counts = draftCounts(state)
  if counts.dirty == 0 or counts.blocked != 0: invalid("no complete conflict-free draft")
  result = reply(generation, "apply")
  let updates = newJObject()
  for key, field in state.fields.pairs:
    if field.dirty:
      updates[key] = %* {"value": field.draft, "proof": field.proof}
  result["updates"] = updates

proc applyPreview*(state: var EditorState; node: JsonNode; generation: int; component: string): int =
  checkEnvelope(node, generation, "preview")
  exactKeys(node, ["schema", "generation", "action", "fields"])
  requireArray(node["fields"], 1, MaxFields)
  var proposed = initOrderedTable[string, string]()
  var seen = initTable[string, bool]()
  for row in node["fields"].items:
    exactKeys(row, ["key", "status", "value", "counts"])
    let key = requireText(row["key"], 3, 128)
    if not state.fields.hasKey(key) or state.fields[key].component != component or seen.hasKey(key):
      invalid("preview crosses editor component")
    seen[key] = true
    let field = state.fields[key]
    let status = ObservedKind(requireInt(row["status"], 0, ord(high(ObservedKind))))
    let value = requireText(row["value"], 0, MaxValueBytes)
    if status == observedValue and available(field) and not field.conflict and validDraft(field, value):
      proposed[key] = value
    else:
      inc result
  for key, field in state.fields.pairs:
    if field.component == component and not seen.hasKey(key): invalid("incomplete component preview")
  # Validate the whole response before modifying even one draft.
  for key, value in proposed.pairs: editField(state, key, value)

proc stageExtension*(state: var EditorState; node: JsonNode; generation: int): int =
  checkEnvelope(node, generation, "extension")
  exactKeys(node, ["schema", "generation", "action", "updates"])
  let updates = node["updates"]
  if state.recovery != "none" or updates.kind != JObject or updates.len notin 1 .. MaxFields:
    invalid("invalid extension draft response")
  var proposed = initOrderedTable[string, string]()
  for key, entry in updates.pairs:
    if not state.fields.hasKey(key): invalid("unknown extension field")
    let field = state.fields[key]
    let value = requireText(entry, 1, MaxValueBytes)
    if not available(field) or field.conflict or not validDraft(field, value):
      invalid("extension field is unavailable, conflicting or invalid")
    if field.dirty and field.draft != value:
      invalid("extension would replace a manually edited draft")
    proposed[key] = value
  # The entire extension is admitted before changing any draft. Apply is
  # still a separate user action with fresh observation-proof validation.
  for key, value in proposed.pairs: editField(state, key, value)
  proposed.len
