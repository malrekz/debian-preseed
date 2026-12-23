## Pure protocol fixture; no interpreter, filesystem or service execution.
import std/tables
import extension_protocol, bounded_json, registry, colors

template rejects(body: untyped) =
  block:
    var rejected = false
    try: body
    except DataError: rejected = true
    doAssert rejected

var reg: Registry
reg.fields = @[
  Field(key: "COLOR_ONE", kind: fkHex6, grammars: {gFoot},
        mappings: @[Mapping(target: TargetId(3))]),
  Field(key: "COLOR_TWO", kind: fkHash6, grammars: {gLabwcMenu},
        mappings: @[Mapping(target: TargetId(0))]),
  Field(key: "COLOR_ROOT", kind: fkHash6, grammars: {gGtk3},
        mappings: @[Mapping(target: TargetId(6))])]
for i, field in reg.fields: reg.fieldIndex[field.key] = i
let data = extensionValues(reg, ExtensionHeader & "COLOR_TWO\t#abcdef\nCOLOR_ONE\t112233\n")
doAssert data.len == 2
var keys: seq[string]
for key in data.keys: keys.add(key)
doAssert keys == @["COLOR_ONE", "COLOR_TWO"]
for row in ["COLOR_ONE\t112233\nCOLOR_ONE\taabbcc\n", "COLOR_ROOT\t#112233\n",
            "UNKNOWN\t123456\n", "COLOR_ONE\texec()\n", "COLOR_ONE\t112233",
            "COLOR_ONE\t112233\tbad\n", ""]:
  rejects:
    discard extensionValues(reg, ExtensionHeader & row)
