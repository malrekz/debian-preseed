## Versioned editor IPC: typed field identities and bounded observation
## proofs, never paths, rendered files, shell commands or serialized plans.
import std/[json, options, tables]
import bounded_json, registry, colors, model, sha256_identity, snapshot

const
  EditorSchema* = 1
  EditorRequestBytes* = 4 * 1024 * 1024
  EditorReplyBytes* = 8 * 1024 * 1024
  EditorLimits* = JsonLimits(bytes: EditorReplyBytes, depth: 12, nodes: 100_000,
    members: MaxFields + 16, stringBytes: 32 * 1024)

type
  EditorAction* = enum readSnapshot, previewPreset, applyDraft, recoverDraft, applyDesktop, recoverDesktop, previewExtension
  EditorRequest* = object
    generation*: int
    action*: EditorAction
    component*: ComponentId
    profile*: Option[string]
    updates*, proofs*: Table[string, string]
    desktopTarget*, selectionProof*: string

proc hexProof(value: string): bool =
  if value.len != 64: return false
  for ch in value:
    if ch notin {'0'..'9', 'a'..'f'}: return false
  true

proc observationProof*(key: string; observed: FieldObservation): string =
  ## Hash a versioned, unambiguous representation of all observations.
  ## The proof is optimistic-concurrency evidence, not authentication.
  ## Every expected image is revalidated by the transaction coordinator.
  let targets = newJArray()
  for target in observed.targets:
    targets.add(%*[int(target.target), ord(target.variant), target.sourceLineHint,
      target.tokenIndex, ord(target.kind), target.value])
  sha256Hex($(%*[EditorSchema, key, ord(observed.kind), observed.value, targets]))

proc decodeEditorRequest*(raw: string; reg: Registry): EditorRequest =
  if raw.len > EditorRequestBytes: invalid("editor request exceeds input budget")
  let node = strictJson(raw, EditorLimits)
  if node.kind != JObject or not node.hasKey("schema") or
      not node.hasKey("generation") or not node.hasKey("action"):
    invalid("invalid editor envelope")
  discard requireInt(node["schema"], EditorSchema, EditorSchema)
  result.generation = requireInt(node["generation"], 1, high(int32))
  case requireText(node["action"], 1, 16)
  of "snapshot":
    exactKeys(node, ["schema", "generation", "action"])
    result.action = readSnapshot
  of "extension":
    exactKeys(node, ["schema", "generation", "action"])
    result.action = previewExtension
  of "preview":
    exactKeys(node, ["schema", "generation", "action", "component", "profile"])
    result.action = previewPreset
    let name = requireText(node["component"], 1, 32)
    var known = false
    for component in ComponentId:
      if name == ComponentNames[component]:
        result.component = component
        known = true
    if not known: invalid("unknown editor preview component")
    if node["profile"].kind != JNull:
      result.profile = some(requireText(node["profile"], 1, 80))
  of "apply":
    exactKeys(node, ["schema", "generation", "action", "updates"])
    result.action = applyDraft
    let updates = node["updates"]
    if updates.kind != JObject or updates.len < 1 or updates.len > MaxFields:
      invalid("invalid editor update inventory")
    for key, entry in updates.pairs:
      if not reg.fieldIndex.hasKey(key): invalid("unknown editor field")
      exactKeys(entry, ["value", "proof"])
      let value = requireText(entry["value"], 1, MaxValueBytes)
      let proof = requireText(entry["proof"], 64, 64)
      if not hexProof(proof) or not validValue(reg.fields[reg.fieldIndex[key]], value):
        invalid("invalid editor update")
      result.updates[key] = value
      result.proofs[key] = proof
  of "recover", "recover-desktop":
    exactKeys(node, ["schema", "generation", "action"])
    result.action = if node["action"].getStr() == "recover": recoverDraft else: recoverDesktop
  of "desktop":
    exactKeys(node, ["schema", "generation", "action", "target", "identity", "proof"])
    result.action = applyDesktop
    result.desktopTarget = requireText(node["target"], 1, 16)
    if result.desktopTarget notin ["theme", "icon", "pointer", "desktop"]:
      invalid("unsupported desktop selection")
    if node["identity"].kind != JNull:
      if result.desktopTarget == "desktop": invalid("desktop reset does not accept an identity")
      result.profile = some(requireText(node["identity"], 1, 128))
    result.selectionProof = requireText(node["proof"], 64, 64)
    if not hexProof(result.selectionProof): invalid("invalid desktop observation proof")
  else: invalid("unsupported editor operation")

proc verifiedExpected*(reg: Registry; snap: Snapshot;
                       proofs: Table[string, string]): Table[string, FieldObservation] =
  if proofs.len < 1 or proofs.len > MaxFields: invalid("invalid editor observation inventory")
  for key, proof in proofs.pairs:
    let value = observation(reg, snap, key)
    if value.kind notin {observedValue, mixedValues} or observationProof(key, value) != proof:
      invalid("appearance field changed since observation; refresh the editor")
    result[key] = value

proc reply*(generation: int; action: string): JsonNode =
  if generation < 1 or generation > high(int32): invalid("invalid editor generation")
  %* {"schema": EditorSchema, "generation": generation, "action": action}

proc observedRow*(key: string; observed: FieldObservation; proof: bool): JsonNode =
  let counts = newJArray()
  var byKind: array[ObservedKind, int]
  for target in observed.targets: inc byKind[target.kind]
  for kind in ObservedKind: counts.add(%byKind[kind])
  result = %* {"key": key, "status": ord(observed.kind), "value": observed.value,
    "counts": counts}
  if proof: result["proof"] = %observationProof(key, observed)

proc encodeEditorReply*(node: JsonNode): string =
  result = $node
  if result.len > EditorReplyBytes: invalid("editor response exceeds output budget")
