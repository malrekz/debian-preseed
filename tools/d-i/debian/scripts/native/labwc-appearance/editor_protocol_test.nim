## Pure editor protocol fixtures, independent of GTK and installed files.
import std/[tables, json]
import bounded_json, editor_protocol, registry, model, colors

template rejects(body: untyped) =
  block:
    var rejected = false
    try: body
    except DataError: rejected = true
    doAssert rejected

var reg: Registry
reg.fields.add(Field(key: "COLOR_TEST", kind: fkHex6, grammars: {gFoot}))
reg.fieldIndex["COLOR_TEST"] = 0
let observed = summarize(@[TargetObservation(target: 3, variant: baseVariant,
  sourceLineHint: 2, kind: observedValue, value: "112233")])
let proof = observationProof("COLOR_TEST", observed)
doAssert proof.len == 64
doAssert proof != observationProof("OTHER", observed)
var changed = observed
changed.targets[0].variant = externalVariant
doAssert proof != observationProof("COLOR_TEST", changed)
let request = %* {"schema": 1, "generation": 12, "action": "apply",
  "updates": {"COLOR_TEST": {"value": "aabbcc", "proof": proof}}}
let decoded = decodeEditorRequest($request, reg)
doAssert decoded.action == applyDraft and decoded.generation == 12
doAssert decoded.updates["COLOR_TEST"] == "aabbcc" and decoded.proofs["COLOR_TEST"] == proof
let snapshot = decodeEditorRequest("""{"schema":1,"generation":1,"action":"snapshot"}""", reg)
doAssert snapshot.action == readSnapshot
rejects:
  discard decodeEditorRequest("""{"schema":1,"generation":1,"action":"snapshot","path":"/tmp"}""", reg)
rejects:
  discard decodeEditorRequest("""{"schema":1,"generation":1,"generation":2,"action":"snapshot"}""", reg)
rejects:
  discard decodeEditorRequest("""{"schema":1,"generation":0,"action":"snapshot"}""", reg)
request["updates"]["COLOR_TEST"]["value"] = %"exec()"
rejects:
  discard decodeEditorRequest($request, reg)
