## In-memory preset preview for the future native field editor. No live
## files, settings backend, service refresh or privileged helper is involved.
import std/[options, tables]
import bounded_json, catalog_data, palette_math, registry, selection, snapshot,
  model, preset_render, palette_css, theme_plan

proc previewFields*(catalog: Catalog; reg: Registry; anchors: AnchorBundle;
                    defaults: InstalledDefaults; component: ComponentId;
                    selected: Option[string]; accountHome, usrShare: string):
                    OrderedTable[string, FieldObservation] =
  if not reg.captured or reg.byComponent[component].len == 0:
    invalid("unknown or uncaptured preview component")
  result = initOrderedTable[string, FieldObservation]()
  if selected.isNone:
    for index in reg.byComponent[component]:
      let field = reg.fields[index]
      result[field.key] = FieldObservation(kind: observedValue, value: field.defaultValue)
    return
  let colors = profile(catalog, selected.get())
  var observations = newSeq[seq[TargetObservation]](reg.fields.len)
  var bytes = 0
  for id in low(TargetId) .. high(TargetId):
    if Targets[id].owner != component: continue
    let target = Targets[id]
    var candidate: Option[string]
    if target.privileged:
      let index = if target.path == "/etc/greetd/" & GreeterNames[0]: 0 else: 1
      let baseline = defaults.greeter[index]
      candidate = some(renderPaletteCss(id, baseline, baseline, some(colors), glow = true))
    else:
      let path = relativeUserPath(id, baseVariant)
      if not defaults.files.hasKey(path): invalid("preview lacks captured target")
      let baseline = defaults.files[path]
      if baseline.isSome:
        candidate = if component == cLabwcMenu:
                      some(renderLabwcMenu(baseline.get(), colors))
                    else:
                      renderNative(identifyNative(path), baseline.get(), baseline,
                        colors, none(ThemeVariant), defaults.mode, false, accountHome, usrShare)
    if candidate.isNone:
      for mapping in reg.byTarget[id]:
        let source = reg.fields[mapping.fieldIndex].mappings[mapping.mappingIndex]
        observations[mapping.fieldIndex].add(TargetObservation(target: id,
          variant: baseVariant, sourceLineHint: source.line, tokenIndex: source.tokenIndex,
          kind: missingRequired))
      continue
    bytes += candidate.get().len
    if bytes > MaxSnapshotBytes: invalid("preset preview exceeds byte budget")
    for reading in observeBase(reg, anchors, id, candidate.get()):
      if reading.fieldIndex < 0 or reading.fieldIndex >= reg.fields.len or
          reg.fields[reading.fieldIndex].component != component:
        invalid("preset preview field ownership differs")
      observations[reading.fieldIndex].add(reading.observation)
  # Do not silently select the first mapped value when a generated palette
  # has distinct values for one shared field. Preserve diagnostics for UI.
  for index in reg.byComponent[component]:
    result[reg.fields[index].key] = summarize(move(observations[index]))
