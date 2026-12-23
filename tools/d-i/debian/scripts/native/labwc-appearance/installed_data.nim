## Verified installed data loader. The exact authored inputs are packed by
## the installer before marker substitution. The pack contains inert hex,
## never an executable template or a pathname supplied by the UI.
import std/[options, strutils, tables]
import bounded_json, catalog_data, registry, selection, snapshot, safe_fs, journal, spanedit, model

const
  AnchorHeader* = "appearance-anchors-v1\n"
  MaxAnchorPack* = 16 * 1024 * 1024

proc required(tree: var Tree; path: string; limit: int): string =
  let raw = tree.read(path, limit, exactMode = 0o644)
  if raw.isNone: invalid("required installed appearance data is missing")
  raw.get()

proc installedCatalog*(tree: var Tree): Catalog =
  loadCatalog(required(tree, "catalog.json", CatalogJsonLimits.bytes))

proc installedRegistry*(tree: var Tree): Registry =
  loadRegistry(required(tree, "fields.json", RegistryJsonLimits.bytes))

proc installedDefaults*(tree: var Tree; catalog: Catalog): InstalledDefaults =
  loadDefaults(catalog, required(tree, "defaults.json", 8 * 1024 * 1024))

proc anchorName*(id: TargetId): string =
  let path = Targets[id].path
  if path.startsWith("/"): path[1 .. ^1] else: path

proc digit(ch: char): int =
  case ch
  of '0'..'9': ord(ch) - ord('0')
  of 'a'..'f': ord(ch) - ord('a') + 10
  else: invalid("noncanonical appearance anchor encoding")

proc parseAnchorPack*(raw: string; greeterOnly = false): array[TargetId, string] =
  if raw.len > MaxAnchorPack or not raw.startsWith(AnchorHeader):
    invalid("invalid installed appearance anchor pack")
  var names = initTable[string, TargetId]()
  for id in low(TargetId) .. high(TargetId):
    names[anchorName(id)] = id
  var seen: array[TargetId, bool]
  var pos = AnchorHeader.len
  var total = 0
  while pos < raw.len:
    let finish = raw.find('\n', pos)
    let tab = raw.find('\t', pos)
    if finish < 0 or tab < pos + 1 or tab >= finish or tab - pos > 256:
      invalid("invalid appearance anchor row")
    let name = raw[pos ..< tab]
    if not names.hasKey(name): invalid("unknown appearance anchor identity")
    let id = names[name]
    if seen[id]: invalid("duplicate appearance anchor identity")
    seen[id] = true
    let size = finish - tab - 1
    if size < 2 or size mod 2 != 0 or size div 2 > MaxImageBytes:
      invalid("invalid appearance anchor image size")
    total += size div 2
    if total > MaxSnapshotBytes: invalid("appearance anchor inventory exceeds budget")
    let wanted = not greeterOnly or Targets[id].privileged
    if wanted: result[id] = newString(size div 2)
    for i in 0 ..< size div 2:
      let value = digit(raw[tab + 1 + 2*i]) * 16 + digit(raw[tab + 2 + 2*i])
      if value == 0: invalid("binary appearance anchor image")
      if wanted: result[id][i] = char(value)
    if wanted: documentInput(result[id])
    pos = finish + 1
  for id in low(TargetId) .. high(TargetId):
    if not seen[id]: invalid("incomplete appearance anchor inventory")

proc installedSources*(tree: var Tree; greeterOnly = false): array[TargetId, string] =
  parseAnchorPack(required(tree, "anchors.tsv", MaxAnchorPack), greeterOnly)


proc verifyCapturedData*(reg: Registry; anchors: AnchorBundle;
                         defaults: InstalledDefaults) =
  ## Installation-only admission of the reference capture through the native
  ## structural readers. No live account file, D-Bus or service is consulted.
  ## Every captured base mapping must agree with the captured field default.
  ## Present output variants may legitimately differ in their selected color,
  ## but must still satisfy their respective structural grammar.
  var inputs: seq[TargetInput]
  for id in low(TargetId) .. high(TargetId):
    if Targets[id].privileged:
      let index = if Targets[id].path.endsWith("/gtkgreet.css"): 0 else: 1
      inputs.add(TargetInput(target: id, variant: baseVariant, status: inputPresent,
                             bytes: defaults.greeter[index]))
    else:
      for variant in TargetVariant:
        let path = relativeUserPath(id, variant)
        let raw = defaults.files.getOrDefault(path, none(string))
        if raw.isSome:
          inputs.add(TargetInput(target: id, variant: variant, status: inputPresent,
                                 capturedVariant: true, bytes: raw.get()))
        else:
          inputs.add(TargetInput(target: id, variant: variant, status: inputAbsent))
  let captured = buildSnapshot(reg, anchors, inputs)
  for field in reg.fields:
    let observed = observation(reg, captured, field.key)
    if observed.kind notin {observedValue, mixedValues}:
      invalid("native captured field is incomplete: " & field.key)
    for target in observed.targets:
      if target.variant == baseVariant:
        if target.kind != observedValue or target.value != field.defaultValue:
          invalid("native captured base field differs: " & field.key)
      elif target.kind notin {observedValue, absentOptional}:
        invalid("native captured output variant is invalid: " & field.key)
