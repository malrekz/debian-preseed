## Pure installer capture: no process, filesystem, account or write authority.
import std/[json, options, tables, strutils]
import bounded_json, catalog_data, registry, selection, snapshot, keyfile,
  model, prefs, journal, installed_data

type CaptureResult* = object
  registryBytes*, defaultsBytes*: string

proc captureData*(catalog: Catalog; registryBytes: string;
                  sources: array[TargetId, string];
                  files: OrderedTable[string, Option[string]];
                  greeter: array[2, string]; settings: Settings): CaptureResult =
  let node = strictJson(registryBytes, RegistryJsonLimits)
  exactKeys(node, ["schema", "captured", "description", "components", "fields"])
  let wasCaptured = requireBool(node["captured"])
  let reg = loadRegistry(registryBytes,
    if wasCaptured: RegistryMode.installedRegistry else: RegistryMode.preparedRegistry)
  let anchors = compileAnchors(reg, sources)
  var captured = newSeq[Option[string]](reg.fields.len)
  var size = 0
  for id in low(TargetId) .. high(TargetId):
    let input = if Targets[id].privileged:
                  some(greeter[if Targets[id].path.endsWith("/gtkgreet.css"): 0 else: 1])
                else:
                  files.getOrDefault(relativeUserPath(id, baseVariant), none(string))
    if input.isNone: invalid("missing required staged appearance mapping")
    let raw = input.get()
    size += raw.len
    if size > MaxSnapshotBytes: invalid("capture exceeds snapshot budget")
    for reading in observeBase(reg, anchors, id, raw):
      let index = reading.fieldIndex
      let value = reading.observation
      if value.kind != observedValue:
        invalid("staged appearance mapping is unavailable: " & reg.fields[index].key)
      if captured[index].isSome and captured[index].get() != value.value:
        invalid("staged appearance mappings disagree: " & reg.fields[index].key)
      captured[index] = some(value.value)
  for i, field in reg.fields:
    if captured[i].isNone or not validValue(field, captured[i].get()):
      invalid("incomplete staged appearance capture: " & field.key)
    if wasCaptured and field.defaultValue != captured[i].get():
      invalid("existing captured registry differs from immutable inputs: " & field.key)
    node["fields"][i]["default"] = %captured[i].get()
  node["captured"] = %true
  result.registryBytes = if wasCaptured: registryBytes else: pretty(node, 2) & "\n"

  let gtkInput = files.getOrDefault(".config/gtk-3.0/settings.ini", none(string))
  if gtkInput.isNone: invalid("missing staged GTK settings")
  let gtk = parsePrefs(gtkInput.get(), prefIni).values()
  let mode = if gtk.getOrDefault(("Settings", "gtk-application-prefer-dark-theme")) in ["1", "true"]:
               "dark" else: "light"
  var document = %*{"schema": 3, "mode": mode,
    "icon_theme": gtk.getOrDefault(("Settings", "gtk-icon-theme-name")),
    "pointer_theme": gtk.getOrDefault(("Settings", "gtk-cursor-theme-name")),
    "settings": {"color-scheme": settings.colorScheme, "gtk-theme": settings.gtkTheme}}
  document["files"] = newJObject()
  document["greeter"] = newJObject()
  for path, value in files.pairs:
    document["files"][path] = if value.isSome: %value.get() else: newJNull()
  for i, name in GreeterNames: document["greeter"][name] = %greeter[i]
  result.defaultsBytes = pretty(document, 2) & "\n"
  let defaults = loadDefaults(catalog, result.defaultsBytes)
  let verified = loadRegistry(result.registryBytes)
  verifyCapturedData(verified, anchors, defaults)
