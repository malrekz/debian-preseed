## Run only in the approved disposable target fixture with staged data.
## No host service, user configuration, package or privileged interaction.
import std/[json, os, strutils, tables, options]
import bounded_json, catalog_data, colors, registry, mapping, model, keyfile
import spanedit, cssfile, structured, snapshot
import capture_data, selection, journal

template rejects(body: untyped) =
  block:
    var rejected = false
    try:
      body
    except DataError:
      rejected = true
    doAssert rejected

proc jsonFixtures() =
  let node = strictJson("""{"text":"\uD83D\uDE00","number":-1.25e2,"array":[true,null]}""",
    RegistryJsonLimits)
  doAssert node["text"].getStr().len == 4
  doAssert node["number"].getFloat() == -125.0
  doAssert node["array"].len == 2
  doAssert strictJson("-9223372036854775808", RegistryJsonLimits).getBiggestInt() == low(BiggestInt)
  doAssert strictJson("9223372036854775807", RegistryJsonLimits).getBiggestInt() == high(BiggestInt)
  doAssert strictJson("-0", RegistryJsonLimits).getBiggestInt() == 0
  doAssert strictJson("9223372036854775808.0", RegistryJsonLimits).kind == JFloat
  doAssert abs(strictJson("1000000000000000000000000e-24", RegistryJsonLimits).getFloat() - 1.0) < 1e-12
  doAssert strictJson("\"abc\\u0000def\"", RegistryJsonLimits).getStr() == "abc\0def"
  for bad in ["9223372036854775808", "-9223372036854775809", "-", "-01", "0e",
      repeat("9", 129), "1." & repeat("0", 128), "1e" & repeat("0", 128),
      """{"x":1,"x":2}""",
      """{"x":1,"\u0078":2}""",
      """{"x":"\uD800"}""",
      """{"x":"\uDC00"}""",
      """{"x":"\uD800\u0041"}""",
      """{"x":01}""",
      """{"x":1.}""",
      """{"x":1e}""",
      """{"x":1e999}""",
      """{"x":NaN}""",
      """{"x":true,}""",
      """[1,]""",
      """{}{}""",
      """/* comment */{}""",
      "{\"\xff\":1}"]:
    rejects:
      discard strictJson(bad, RegistryJsonLimits)
  let escaped = """{"x":"A\uD83D\uDE00B\n\u0023"}"""
  let indexed = indexedJsonStrings(escaped)
  doAssert indexed.len == 1
  let decoded = decodedJsonString(escaped, indexed[0])
  doAssert decoded.value == strictJson(escaped, RegistryJsonLimits)["x"].getStr()
  doAssert decoded.boundaries == @[6, 7, -1, -1, -1, 19, 20, 22, 28]
  var forged = indexed[0]
  forged.value = "A"
  rejects:
    discard decodedJsonString(escaped, forged)
  let empty = """{"x":""}"""
  let emptyDecoded = decodedJsonString(empty, indexedJsonStrings(empty)[0])
  doAssert emptyDecoded.value.len == 0 and emptyDecoded.boundaries == @[6]
  var limits = RegistryJsonLimits
  limits.depth = 2
  rejects:
    discard strictJson("[[[[0]]]]", limits)
  limits = RegistryJsonLimits
  limits.nodes = 2
  rejects:
    discard strictJson("[1,2]", limits)
  limits = RegistryJsonLimits
  limits.members = 1
  rejects:
    discard strictJson("""{"x":1,"y":2}""", limits)
  limits = RegistryJsonLimits
  limits.stringBytes = 3
  rejects:
    discard strictJson("\"\\uD83D\\uDE00\"", limits)

proc grammarFixtures() =
  let positive: array[Grammar, string] = [
    "rgba(1, 2, 3, 0.5)", "#11223344", "#123456", "#80112233",
    "#11223344", "over #11223344", "11223344", "112233", "#112233@0.5",
    "112233", "11223344", "0.5", "1", "#112233",
    "waybar-status-outline-cycle", "waybar-button-outline-cycle",
    "waybar-clock-outline-cycle", "waybar-active-outline-cycle"]
  for grammar in Grammar:
    doAssert lexicallyValid(grammar, positive[grammar]), GrammarNames[grammar]
    doAssert not lexicallyValid(grammar, positive[grammar] & "; bad")
    doAssert not lexicallyValid(grammar, positive[grammar] & "\n")
    doAssert not lexicallyValid(grammar, "")
  doAssert lexicallyValid(gGtk3StatusAnim, "none")
  doAssert lexicallyValid(gGtk3ButtonAnim, "none")
  doAssert lexicallyValid(gGtk3ClockAnim, "none")
  doAssert lexicallyValid(gGtk3ActiveAnim, "none")
  doAssert lexicallyValid(gGtk3ActiveAnim, "waybar-button-outline-cycle")
  doAssert not lexicallyValid(gGtk3StatusAnim, "waybar-button-outline-cycle")
  doAssert not lexicallyValid(gGtk3ButtonAnim, "waybar-clock-outline-cycle")
  doAssert not lexicallyValid(gGtk3ClockAnim, "waybar-status-outline-cycle")
  doAssert not lexicallyValid(gGtk3ActiveAnim, "waybar-status-outline-cycle")
  doAssert animationEnabledValue({gGtk3StatusAnim}) == "waybar-status-outline-cycle"
  doAssert animationEnabledValue({gGtk3ButtonAnim}) == "waybar-button-outline-cycle"
  doAssert animationEnabledValue({gGtk3ClockAnim}) == "waybar-clock-outline-cycle"
  doAssert animationEnabledValue({gGtk3ActiveAnim}) == "waybar-button-outline-cycle"
  doAssert animationCustomValue({gGtk3ActiveAnim}) == "waybar-active-outline-cycle"
  doAssert animationHasCustomMode({gGtk3ActiveAnim})
  doAssert not animationHasCustomMode({gGtk3ButtonAnim})
  doAssert not animationHasCustomMode({gGtk3StatusAnim})
  doAssert lexicallyValid(gGtk3, "mix(@selected, #112233, 0.5)")
  doAssert not lexicallyValid(gGtk3, "mix(@selected, #112233, 0.5))")
  doAssert not lexicallyValid(gGtk3, "#11223344")
  doAssert not lexicallyValid(gPango, "transparent")
  doAssert not lexicallyValid(gPango, "currentColor")
  doAssert not lexicallyValid(gQt, "currentColor")
  doAssert not lexicallyValid(gFuzzel, "#11223344")
  doAssert not lexicallyValid(gKitty, "rgb:1/2/3/4")
  doAssert not lexicallyValid(gKitty, "#112233@1.2")
  doAssert not lexicallyValid(gDecimal, "1.1")
  doAssert not lexicallyValid(gAlpha, "NaN")

proc captureFixture(raw: string): string =
  # Synthetic installed defaults exercise the native schema and every grammar
  # without claiming that the repository's actual rendered files were read.
  let node = strictJson(raw, RegistryJsonLimits)
  node["captured"] = newJBool(true)
  let marker = "__" & "INSTALLER_PATH_DIR_ETC__"
  for field in node["fields"].items:
    let kind = field["type"].getStr()
    let value = case kind
      of "hash6", "text-color": "#112233"
      of "hash8": "#11223344"
      of "hex6", "swaylock-rgb": "112233"
      of "hex8", "swaylock-rgba": "11223344"
      of "rgba": "rgba(1, 2, 3, 0.5)"
      of "alpha", "decimal": "0.5"
      of "mako-progress": "over #11223344"
      of "animation-toggle": "none"
      else: raise newException(DataError, "unknown fixture field kind")
    field["default"] = newJString(value)
    for m in field["mappings"].items:
      m["path"] = newJString(m["path"].getStr().replace(marker, "/etc"))
  return $node

proc mappingFixtures(reg: Registry) =
  let key = "FUZZEL_MENU_BACKGROUND_COLOR"
  let field = reg.fields[reg.fieldIndex[key]]
  doAssert field.mappings.len == 1
  let m = field.mappings[0]
  var selected: LinePattern
  var found = false
  for pattern in linePatterns(reg, m.target):
    if pattern.sourceLineHint == m.line:
      selected = pattern
      found = true
  doAssert found
  var budget = newMatchBudget()
  let raw = "background=11223344\r\n"
  let located = resolveUnique(selected, [LineCandidate(index: 26, raw: raw)], budget)
  doAssert located.matched.values == @["11223344"]
  var edits = initTable[string, string]()
  doAssert renderLine(reg, selected, located, raw, edits) == raw
  edits[key] = "aabbccdd"
  doAssert renderLine(reg, selected, located, raw, edits) == "background=aabbccdd\r\n"
  rejects:
    discard renderLine(reg, selected, located, "background=55667788\r\n", edits)
  edits[key] = "#aabbccdd"
  rejects:
    discard renderLine(reg, selected, located, raw, edits)
  budget = newMatchBudget()
  rejects:
    discard resolveUnique(selected, [
      LineCandidate(index: 26, raw: raw),
      LineCandidate(index: 27, raw: "background=55667788\n")], budget)
  budget.scanCost = 8
  rejects:
    discard matchLine(selected, raw, budget)

  # Two opaque neighboring values with the same delimiter are ambiguous.
  let opaque = TokenRule(kind: opaqueToken, fieldIndex: -1)
  let ambiguous = LinePattern(target: m.target, sourceLineHint: 1,
    tokens: @["a", "b"], literals: @["prefix=", "x", ";"],
    rules: @[opaque, opaque])
  budget = newMatchBudget()
  doAssert matchLine(ambiguous, "prefix=axbxc;", budget).kind == ambiguousMatch

proc observationFixtures(reg: Registry) =
  let target = reg.fields[reg.fieldIndex["FUZZEL_MENU_BACKGROUND_COLOR"]].mappings[0].target
  let primary = TargetObservation(target: target, variant: baseVariant,
    sourceLineHint: 27, tokenIndex: 0, kind: observedValue, value: "11223344")
  var optional = primary
  optional.variant = externalVariant
  optional.kind = absentOptional
  optional.value = ""
  let baseline = summarize(@[primary, optional])
  doAssert baseline.kind == observedValue
  var changed = primary
  changed.value = "aabbccdd"
  let next = summarize(@[changed, optional])
  var other = primary
  other.variant = internalVariant
  other.value = "55667788"
  doAssert summarize(@[primary, other]).kind == mixedValues
  other.kind = missingRequired
  doAssert summarize(@[primary, other]).kind == missingRequired

  var draft = clean(baseline)
  draft.edit("aabbccdd")
  draft.rebase(baseline)
  doAssert draft.kind == dirtyDraft
  draft.rebase(next)
  doAssert draft.kind == cleanDraft
  draft.edit("00112233")
  draft.rebase(baseline)
  doAssert draft.kind == conflictingDraft
  doAssert draft.value == "00112233"
  draft.resolve(true)
  doAssert draft.kind == dirtyDraft
  draft.rebase(next)
  doAssert draft.kind == conflictingDraft
  draft.resolve(false)
  doAssert draft.kind == cleanDraft and draft.value == next.value

proc keyFileFixtures(reg: Registry) =
  var count = 0
  for id in low(TargetId) .. high(TargetId):
    if not supportsKeyFile(id): continue
    let authored = readFile("fixture_sources" / Targets[id].path)
    let anchors = compileKeyAnchors(reg, id, authored)
    var current = authored
    var expected = authored
    var edits = initTable[string, string]()
    for reference in reg.byTarget[id]:
      let field = reg.fields[reference.fieldIndex]
      let m = field.mappings[reference.mappingIndex]
      current = current.replace(m.tokens[0], field.defaultValue)
      let value = case field.kind
        of fkHash6, fkTextColor: "#aabbcc"
        of fkHash8: "#aabbccdd"
        of fkHex6, fkSwaylockRgb: "aabbcc"
        of fkHex8, fkSwaylockRgba: "aabbccdd"
        of fkAlpha, fkDecimal: "0.75"
        of fkMakoProgress: "over #aabbccdd"
        of fkRgba: "rgba(10, 20, 30, 0.75)"
        of fkAnimation:
    if animationHasCustomMode(field.grammars): animationCustomValue(field.grammars)
    else: animationEnabledValue(field.grammars)
      expected = expected.replace(m.tokens[0], value)
      edits[field.key] = value
      inc count
    let doc = parseKeyDocument(id, current)
    for reading in observeKeyFile(reg, doc, anchors, baseVariant):
      doAssert reading.observation.kind == observedValue
      doAssert reading.observation.value == reg.fields[reading.fieldIndex].defaultValue
    let noChange = renderKeyFile(reg, doc, anchors, initTable[string, string]())
    doAssert not noChange.changed and noChange.after == current
    let plan = renderKeyFile(reg, doc, anchors, edits)
    doAssert plan.changed and plan.before == current and plan.after == expected

    # Insert unrelated comments and preserve CRLF; section/key identities
    # remain unchanged even though every line coordinate has moved.
    let shifted = "# unrelated comment\r\n" & current.replace("\n", "\r\n")
    let shiftedExpected = "# unrelated comment\r\n" & expected.replace("\n", "\r\n")
    doAssert renderKeyFile(reg, parseKeyDocument(id, shifted), anchors, edits).after ==
      shiftedExpected
    if Targets[id].path == "fuzzel/base.ini":
      let duplicate = current & "\n[colors]\nbackground=11223344\n"
      rejects:
        discard renderKeyFile(reg, parseKeyDocument(id, duplicate), anchors, edits)
      let missing = current.replace("background=11223344\n", "")
      rejects:
        discard renderKeyFile(reg, parseKeyDocument(id, missing), anchors, edits)
      let unsupported = current.replace("background=11223344\n",
        "background=11223344 # preserve unknown inline syntax\n")
      rejects:
        discard renderKeyFile(reg, parseKeyDocument(id, unsupported), anchors, edits)
      # A duplicate in the same section must not be resolved by distance.
      let sameSection = current.replace("background=11223344\n",
        "background=11223344\nbackground=55667788\n")
      rejects:
        discard renderKeyFile(reg, parseKeyDocument(id, sameSection), anchors, edits)
  doAssert count == 163

proc fixtureValue(field: Field): string =
  case field.kind
  of fkHash6, fkTextColor: "#aabbcc"
  of fkHash8: "#aabbccdd"
  of fkHex6, fkSwaylockRgb: "aabbcc"
  of fkHex8, fkSwaylockRgba: "aabbccdd"
  of fkAlpha, fkDecimal: "0.75"
  of fkMakoProgress: "over #aabbccdd"
  of fkRgba: "rgba(10, 20, 30, 0.75)"
  of fkAnimation:
    if animationHasCustomMode(field.grammars): animationCustomValue(field.grammars)
    else: animationEnabledValue(field.grammars)

proc sourceFile(id: TargetId): string =
  let path = Targets[id].path
  return "fixture_sources" / (if Targets[id].privileged: path[1 .. ^1] else: path)

proc syntheticImages(reg: Registry; id: TargetId; authored: string):
    tuple[before, after: string] =
  ## Independent expected-byte oracle: use the exact authored mapping
  ## coordinates only to produce fixture inputs and expected output, never
  ## to locate a live edit. Replace non-owned placeholders identically in
  ## both images, including known field tokens outside their mapped positions.
  let lineSpans = spanedit.lines(authored)
  var owned = initTable[int, MappingRef]()
  for reference in reg.byTarget[id]:
    let m = reg.fields[reference.fieldIndex].mappings[reference.mappingIndex]
    let line = lineSpans[m.line - 1]
    doAssert slice(authored, line) == m.authoredLine
    var offset = line.first
    for i in 0 .. m.tokenIndex:
      offset += m.literals[i].len
      if i < m.tokenIndex: offset += m.tokens[i].len
    doAssert not owned.hasKey(offset)
    owned[offset] = reference
  let theme = "__" & "THEME_"
  let installer = "__" & "INSTALLER_"
  var beforeEdits, afterEdits: seq[ByteEdit]
  var cursor, seen = 0
  while cursor < authored.len:
    let a = authored.find(theme, cursor)
    let b = authored.find(installer, cursor)
    let start = if a < 0: b elif b < 0: a else: min(a, b)
    if start < 0: break
    let prefix = if start == a: theme else: installer
    let finish = authored.find("__", start + prefix.len)
    doAssert finish > start + prefix.len
    let stop = finish + 2
    let name = authored[start + prefix.len ..< finish]
    var before = "1"
    if prefix == theme and reg.fieldIndex.hasKey(name):
      before = reg.fields[reg.fieldIndex[name]].defaultValue
    elif name.endsWith("_SHADOW"):
      before = "0 0 2px 1px"
    elif name.endsWith("_GLYPH"):
      before = "G"
    var after = before
    if owned.hasKey(start):
      let reference = owned[start]
      let field = reg.fields[reference.fieldIndex]
      let m = field.mappings[reference.mappingIndex]
      doAssert authored[start ..< stop] == m.tokens[m.tokenIndex]
      before = field.defaultValue
      after = fixtureValue(field)
      inc seen
    beforeEdits.add(ByteEdit(span: (start, stop), value: before))
    afterEdits.add(ByteEdit(span: (start, stop), value: after))
    cursor = stop
  doAssert seen == reg.byTarget[id].len
  result.before = applyEdits(authored, beforeEdits).after
  result.after = applyEdits(authored, afterEdits).after

proc fullAdapterFixtures(reg: Registry) =
  var sources: array[TargetId, string]
  var images: array[TargetId, tuple[before, after: string]]
  var inputs: seq[TargetInput]
  var updates, defaults = initTable[string, string]()
  var counts: array[4, int]
  var fuzzel, greeter, waybarJson, svg, cssTarget: TargetId
  for field in reg.fields:
    updates[field.key] = fixtureValue(field)
    defaults[field.key] = field.defaultValue
  for id in low(TargetId) .. high(TargetId):
    sources[id] = readFile(sourceFile(id))
    images[id] = syntheticImages(reg, id, sources[id])
    if supportsKeyFile(id): counts[0] += reg.byTarget[id].len
    elif supportsCss(id): counts[1] += reg.byTarget[id].len
    elif Targets[id].path.endsWith(".svg"): counts[3] += reg.byTarget[id].len
    else: counts[2] += reg.byTarget[id].len
    case Targets[id].path
    of "fuzzel/base.ini": fuzzel = id
    of "/etc/greetd/gtkgreet.css": greeter = id
    of "waybar/modules/battery": waybarJson = id
    of "waybar/icons/apps-symbolic.svg": svg = id
    of "labwc-calendar-popup/style.css": cssTarget = id
    else: discard
    inputs.add(TargetInput(target: id, variant: baseVariant, status: inputPresent,
      bytes: images[id].before))
    if not Targets[id].privileged:
      for variant in [internalVariant, externalVariant]:
        inputs.add(TargetInput(target: id, variant: variant, status: inputAbsent))
  doAssert counts == [163, 572, 31, 2]
  doAssert inputs.len == 122
  let anchors = compileAnchors(reg, sources)
  let initial = buildSnapshot(reg, anchors, inputs)
  var expected = initTable[string, FieldObservation]()
  for field in reg.fields:
    let observed = observation(reg, initial, field.key)
    doAssert observed.kind == observedValue, field.key
    doAssert observed.value == field.defaultValue, field.key
    expected[field.key] = observed
  let noOp = planFields(reg, anchors, initial, defaults, expected)
  doAssert noOp.noChanges and noOp.affected == {} and not noOp.dockQuiescence
  let plan = planFields(reg, anchors, initial, updates, expected)
  doAssert plan.userChanges.len == 40 and plan.greeterUpdates.len == 99
  doAssert plan.dockQuiescence and plan.affected == {low(ComponentId) .. high(ComponentId)}
  for change in plan.userChanges:
    doAssert change.variant == baseVariant and not Targets[change.target].privileged
    doAssert change.before == images[change.target].before
    doAssert change.after == images[change.target].after, Targets[change.target].path
  for key, value in plan.greeterUpdates.pairs:
    doAssert reg.fields[reg.fieldIndex[key]].component == cGreeter
    doAssert value == updates[key]

  # The root-side renderer independently proves the candidate, rather than
  # consuming user-supplied rendered CSS or privileged paths.
  let rootAnchors = compileCssAnchors(reg, greeter, sources[greeter])
  doAssert renderCss(reg, parseCss(greeter, images[greeter].before), rootAnchors,
    plan.greeterUpdates).after == images[greeter].after

  # Keyframes and multiline declarations survive CRLF and inserted comments.
  for id in low(TargetId) .. high(TargetId):
    if not supportsCss(id): continue
    let cssAnchors = compileCssAnchors(reg, id, sources[id])
    let prefix = "/* unrelated comment */\r\n"
    let before = prefix & images[id].before.replace("\n", "\r\n")
    let after = prefix & images[id].after.replace("\n", "\r\n")
    doAssert renderCss(reg, parseCss(id, before), cssAnchors, updates).after == after,
      Targets[id].path

  let cssAnchors = compileCssAnchors(reg, cssTarget, sources[cssTarget])
  let ambiguousCss = images[cssTarget].before &
    "\n.calendar-popup .calendar-header { color: #112233; }\n"
  rejects:
    discard renderCss(reg, parseCss(cssTarget, ambiguousCss), cssAnchors, updates)
  rejects:
    discard parseCss(cssTarget, "@import url(\"external.css\");")

  # JSONC comments, escaped glyph text and unrelated command values must not
  # be rewritten. Duplicate decoded member names are always invalid.
  let jsonAnchors = compileStructuredAnchors(reg, waybarJson, sources[waybarJson])
  let commented = images[waybarJson].before.replace("\"tooltip\": true", "\"tooltip\": true, // keep")
  let commentedExpected = images[waybarJson].after.replace("\"tooltip\": true", "\"tooltip\": true, // keep")
  doAssert renderStructured(reg, parseStructured(waybarJson, commented),
    jsonAnchors, updates).after == commentedExpected
  let escapedColor = images[waybarJson].before.replace("#112233", "\\u0023112233")
  doAssert renderStructured(reg, parseStructured(waybarJson, escapedColor),
    jsonAnchors, updates).after == images[waybarJson].after
  rejects:
    discard parseStructured(waybarJson, "{\"x\":1,\"\\u0078\":2}")
  rejects:
    discard parseStructured(svg, "<!DOCTYPE svg [<!ENTITY x SYSTEM 'file:///etc/passwd'>]>" &
      images[svg].before)
  rejects:
    discard parseStructured(svg, images[svg].before.replace("<g fill=", "<g fill='#ffffff' fill="))

  let key = "FUZZEL_MENU_BACKGROUND_COLOR"
  var one = initTable[string, string]()
  one[key] = updates[key]
  var old = initTable[string, FieldObservation]()
  old[key] = expected[key]
  var variantIndex, baseIndex = -1
  for i, input in inputs:
    if input.target == fuzzel and input.variant == internalVariant: variantIndex = i
    if input.target == fuzzel and input.variant == baseVariant: baseIndex = i
  doAssert variantIndex >= 0 and baseIndex >= 0
  inputs[variantIndex].status = inputPresent
  inputs[variantIndex].bytes = images[fuzzel].before.replace("background=11223344",
    "background=55667788")
  let mixed = buildSnapshot(reg, anchors, inputs)
  doAssert observation(reg, mixed, key).kind == mixedValues
  rejects:
    discard planFields(reg, anchors, mixed, one, old)
  old[key] = observation(reg, mixed, key)
  let explicitMixed = planFields(reg, anchors, mixed, one, old)
  doAssert explicitMixed.userChanges.len == 2

  inputs[variantIndex].status = inputAbsent
  inputs[variantIndex].bytes = ""
  inputs[variantIndex].capturedVariant = true
  let missing = buildSnapshot(reg, anchors, inputs)
  doAssert observation(reg, missing, key).kind == missingRequired
  old[key] = observation(reg, missing, key)
  rejects:
    discard planFields(reg, anchors, missing, one, old)
  inputs[variantIndex].capturedVariant = false
  inputs[baseIndex].status = inputUnreadable
  inputs[baseIndex].bytes = ""
  let unread = buildSnapshot(reg, anchors, inputs)
  doAssert observation(reg, unread, key).kind == unreadable
  rejects:
    discard buildSnapshot(reg, anchors, inputs[0 ..< inputs.high])
  inputs.add(inputs[baseIndex])
  rejects:
    discard buildSnapshot(reg, anchors, inputs)

proc nativeCaptureFixtures(catalog: Catalog; reg: Registry; renderedRegistry: string) =
  # Independent before-image oracle for all physical targets. Populate the
  # broader schema-3 reset inventory without consulting any installed file.
  var sources: array[TargetId, string]
  var greeter: array[2, string]
  var files = initOrderedTable[string, Option[string]]()
  for base in LegacyNativeFiles:
    let path = ".config/" & base
    files[path] = if optionalBase(path): none(string) else: some("")
  for id in low(TargetId) .. high(TargetId):
    sources[id] = readFile(sourceFile(id))
    let image = syntheticImages(reg, id, sources[id]).before
    if Targets[id].privileged:
      greeter[if Targets[id].path.endsWith("/gtkgreet.css"): 0 else: 1] = image
    else:
      files[relativeUserPath(id, baseVariant)] = some(image)
  files[".config/gtk-3.0/settings.ini"] = some("[Settings]\n" &
    "gtk-application-prefer-dark-theme=1\n" &
    "gtk-icon-theme-name=" & catalog.icons[0].variants[0] & "\n" &
    "gtk-cursor-theme-name=" & catalog.pointers[0].variants[0] & "\n")
  let settings = Settings(colorScheme: "'prefer-dark'", gtkTheme: "'Adwaita-dark'")
  let prepared = strictJson(renderedRegistry, RegistryJsonLimits)
  prepared["captured"] = %false
  let first = captureData(catalog, $prepared, sources, files, greeter, settings)
  let installed = loadRegistry(first.registryBytes)
  doAssert installed.captured and installed.fields.len == reg.fields.len
  for i, field in reg.fields:
    doAssert installed.fields[i].key == field.key
    doAssert installed.fields[i].defaultValue == field.defaultValue, field.key
  let defaults = loadDefaults(catalog, first.defaultsBytes)
  doAssert defaults.files == files and defaults.greeter == greeter
  doAssert defaults.settings == settings
  let repeated = captureData(catalog, first.registryBytes, sources, files, greeter, settings)
  doAssert repeated.registryBytes == first.registryBytes
  doAssert repeated.defaultsBytes == first.defaultsBytes
  # An existing captured field may not silently acquire a new reset value.
  let inconsistent = strictJson(first.registryBytes, RegistryJsonLimits)
  let index = reg.fieldIndex["FUZZEL_MENU_BACKGROUND_COLOR"]
  inconsistent["fields"][index]["default"] = %"55667788"
  rejects:
    discard captureData(catalog, $inconsistent, sources, files, greeter, settings)
  var missing = files
  missing.del(".config/fuzzel/base.ini")
  rejects:
    discard captureData(catalog, $prepared, sources, missing, greeter, settings)
  var malformed = files
  malformed[".config/fuzzel/base.ini.internal"] = some("not a rendered configuration")
  rejects:
    discard captureData(catalog, $prepared, sources, malformed, greeter, settings)
  rejects:
    discard captureData(catalog, "{}", sources, files, greeter, settings)

proc main() =
  if paramCount() != 0:
    quit(64)
  jsonFixtures()
  grammarFixtures()
  # Fixed names in the private guest fixture, never installed target paths.
  let catalogRaw = readFile("catalog.json")
  let authoredRaw = readFile("fields.json.tmpl")
  let catalog = loadCatalog(catalogRaw)
  doAssert catalog.profiles.len == 42
  doAssert catalog.profiles[0].identity.id == "midnight-slate"
  doAssert string(catalog.profiles[0].background) == "#111827"
  doAssert catalog.families.len == 20 and catalog.variantIndex.len == 50
  doAssert catalog.icons.len == 20 and catalog.pointers.len == 20
  let authored = loadRegistry(authoredRaw, authoredRegistryFixture)
  doAssert not authored.captured
  doAssert authored.fields.len == 632 and authored.components.len == 10
  doAssert authored.authoredMappings == 801 and authored.duplicateMappings == 33
  doAssert authored.byComponent[cGreeter].len == 99
  var lines, mappings = 0
  for id in low(TargetId) .. high(TargetId):
    lines += linePatterns(authored, id).len
    mappings += authored.byTarget[id].len
    if Targets[id].path == "waybar/style/taskview.css":
      doAssert Targets[id].owner == cTaskview
    for reference in authored.byTarget[id]:
      doAssert authored.fields[reference.fieldIndex].component == Targets[id].owner
  doAssert lines == 761 and mappings == 768
  rejects:
    discard loadRegistry(authoredRaw)
  let captured = loadRegistry(captureFixture(authoredRaw))
  doAssert captured.captured
  mappingFixtures(captured)
  observationFixtures(captured)
  keyFileFixtures(captured)
  fullAdapterFixtures(captured)
  nativeCaptureFixtures(catalog, captured, captureFixture(authoredRaw))

when isMainModule:
  main()
