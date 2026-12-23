## Admit the optional LuaJIT process's inert output independently of Lua.
## A returned table is a draft proposal only; never grant paths or effects.
import std/[tables, strutils]
import bounded_json, registry, colors

const
  ExtensionSourceBytes* = 64 * 1024
  ExtensionOutputBytes* = 256 * 1024
  ExtensionHeader* = "appearance-extension-v1\n"
  ExtensionPath* = ".config/labwc-appearance/extension.lua"

proc extensionValues*(reg: Registry; raw: string): OrderedTable[string, string] =
  if raw.len > ExtensionOutputBytes or not raw.startsWith(ExtensionHeader) or
      not raw.endsWith("\n"):
    invalid("invalid appearance extension response")
  var byKey = initTable[string, string]()
  var pos = ExtensionHeader.len
  while pos < raw.len:
    let finish = raw.find('\n', pos)
    let tab = raw.find('\t', pos)
    if finish < 0 or tab <= pos or tab >= finish - 1 or tab - pos > 128 or
        finish - tab - 1 > MaxValueBytes or byKey.len >= MaxFields:
      invalid("invalid appearance extension row")
    let key = raw[pos ..< tab]
    let value = raw[tab + 1 ..< finish]
    if not reg.fieldIndex.hasKey(key) or byKey.hasKey(key):
      invalid("unknown or repeated extension field")
    let index = reg.fieldIndex[key]
    if index < 0 or index >= reg.fields.len: invalid("invalid extension field index")
    let field = reg.fields[index]
    for ch in value:
      if ord(ch) < 32 or ord(ch) > 126: invalid("nontext extension value")
    if not validValue(field, value): invalid("extension violates native field grammar")
    # Optional extension drafts are account-only. Greeter changes remain
    # available through explicit manual/preset editing and authentication.
    for mapping in field.mappings:
      if Targets[mapping.target].privileged: invalid("extension cannot propose greeter fields")
    byKey[key] = value
    pos = finish + 1
  if byKey.len == 0: invalid("empty appearance extension")
  result = initOrderedTable[string, string]()
  for field in reg.fields:
    if byKey.hasKey(field.key): result[field.key] = byKey[field.key]
  if result.len != byKey.len: invalid("inconsistent extension field inventory")
