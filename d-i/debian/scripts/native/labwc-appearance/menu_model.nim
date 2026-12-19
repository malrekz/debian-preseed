## Pure public catalog and menu navigation. The driver owns the existing
## picker transport; this module has no subprocess, filesystem or session API.
import std/[json, options, tables, strutils, unicode]
import bounded_json, catalog_data

type
  MenuIcons* = Table[string, string]
  MenuCancelled* = object of CatchableError
  MenuOps* = object
    choose*: proc(labels: seq[string]; prompt: string): Option[string] {.closure.}
    apply*: proc(args: seq[string]): seq[string] {.closure.}
    help*: proc() {.closure.}
    available*: proc(name: string; pointer: bool): bool {.closure.}
    report*: proc(message: string; error: bool) {.closure.}

const
  MenuIconKeys = ["Desktop Appearance", "Desktop Themes", "Fuzzel Themes",
    "Waybar Themes", "Taskview Themes", "Calendar Popup Themes", "Crystal-Dock Themes",
    "GtkGreet Themes", "Terminal Themes", "Swaylock Themes", "Mako Themes",
    "Icon Themes", "Pointer Themes", "Reset Icon Theme", "Reset Mouse Theme",
    "Reset Appearance (All)", "Reset Appearance", "Reset Theme", "Help",
    "Back", "Cancel", "Apply", "default"]
  IconLimits = JsonLimits(bytes: 16384, depth: 2, nodes: 64,
    members: 32, stringBytes: 256)
  MaxMenuBytes* = 128 * 1024

proc publicCatalog*(catalog: Catalog): JsonNode =
  let themes = newJObject()
  for family in catalog.families:
    let variants = newJObject()
    for theme in family.variants:
      variants[theme.identity.id] = newJString(theme.identity.label)
    themes[family.identity.id] = %* {"label": family.identity.label, "variants": variants}
  let assets = newJObject()
  for pointer in [false, true]:
    let families = newJObject()
    for collection in (if pointer: catalog.pointers else: catalog.icons):
      let variants = newJObject()
      for name in collection.variants: variants[name] = newJString(name)
      families[collection.identity.id] = %* {"label": collection.identity.label, "variants": variants}
    assets[if pointer: "pointers" else: "icons"] = families
  let profiles = newJObject()
  let labels = newJObject()
  for profile in catalog.profiles:
    labels[profile.identity.id] = newJString(profile.identity.label)
  let reset = newJArray()
  for component in catalog.components:
    profiles[component.id] = labels
    reset.add(newJString(component.id))
  for identity in ["theme", "icon", "pointer", "desktop", "all"]:
    reset.add(newJString(identity))
  %* {"themes": themes, "assets": assets, "profiles": profiles, "reset": reset}

proc validIcon(name: string): bool =
  if name.len == 0 or name.len > 128 or name[0] notin {'a'..'z', 'A'..'Z', '0'..'9'}:
    return false
  for ch in name:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '.', '_', '+', '-'}: return false
  true

proc parseMenuIcons*(raw: string): MenuIcons =
  result = initTable[string, string]()
  let node = strictJson(raw, IconLimits)
  exactKeys(node, ["version", "icons"])
  discard requireInt(node["version"], 1, 1)
  if node["icons"].kind != JObject: invalid("invalid installed menu icon map")
  for key, entry in node["icons"].pairs:
    if key notin MenuIconKeys: continue
    if entry.kind == JString and validIcon(entry.getStr()):
      result[key] = entry.getStr()

proc menuLabel(value: string) =
  if value.len == 0 or value.len > 256 or validateUtf8(value) != -1:
    invalid("invalid appearance menu label")
  for ch in value:
    if ord(ch) < 32 or ord(ch) == 127: invalid("invalid appearance menu label")

proc menuRows*(labels: openArray[string]; icons: MenuIcons): string =
  if labels.len < 1 or labels.len > 256: invalid("invalid appearance menu size")
  var seen = initTable[string, bool]()
  for label in labels:
    menuLabel(label)
    if seen.hasKey(label): invalid("ambiguous appearance menu label")
    seen[label] = true
    let icon = icons.getOrDefault(label, icons.getOrDefault("default"))
    result.add(label)
    if validIcon(icon): result.add("\0icon\x1f" & icon)
    result.add('\n')
    if result.len > MaxMenuBytes: invalid("appearance menu exceeds byte limit")

proc selectedLabel*(labels: openArray[string]; raw: string; status: int): Option[string] =
  case status
  of 1: return none(string)
  of 3, 130: raise newException(MenuCancelled, "appearance menu cancelled")
  of 0:
    # The wrapper uses newline-delimited records with NUL/US metadata,
    # never --dmenu0. Accept the exact returned label only.
    let chosen = raw.strip(chars = {'\0', '\n'}, leading = false)
    if chosen notin labels: invalid("appearance picker returned an unknown action")
    return some(chosen)
  else: invalid("appearance menu picker failed")

proc pick(ops: MenuOps; labels: seq[string]; prompt: string): Option[string] =
  discard menuRows(labels, initTable[string, string]())
  result = ops.choose(labels, prompt)
  if result.isSome and result.get() notin labels: invalid("unknown menu selection")

proc printable(message: string; limit: int): string =
  if validateUtf8(message) != -1: return "Invalid appearance diagnostic."
  for ch in message.runes:
    let v = int(ch)
    let piece = if v < 32 or v == 127: "?" else: ch.toUTF8()
    if piece.len > limit - result.len: break
    result.add(piece)

proc perform(ops: MenuOps; args: seq[string]) =
  let admin = args[1] in ["greeter", "all", "icon"]
  let prompt = if admin: "Apply appearance (greeter changes require administrator authentication)"
               else: "Apply native appearance"
  if pick(ops, @["Cancel", "Apply"], prompt) != some("Apply"): return
  var notes: seq[string]
  try:
    notes = ops.apply(args)
  except MenuCancelled: raise
  except CatchableError as error:
    let message = printable(error.msg, 160)
    ops.report("Desktop Appearance: " & message, true)
    discard pick(ops, @["Back"], "Not completed: " & message)
    return
  ops.report("Appearance applied." & (if notes.len > 0: "\n" & notes.join("\n") else: ""), false)
  if notes.len > 0:
    discard pick(ops, @["Back"], "Applied; " &
      (if admin: "greeter changes appear at next login" else: "existing apps may need reopening"))

proc labelsOf(entries: OrderedTable[string, string]; tail: openArray[string]): seq[string] =
  for label, _ in entries.pairs: result.add(label)
  for label in tail: result.add(label)

proc addEntry(entries: var OrderedTable[string, string]; label, id: string) =
  if entries.hasKey(label): invalid("ambiguous catalog menu label")
  entries[label] = id

proc desktopThemes(catalog: Catalog; ops: MenuOps) =
  var families = initOrderedTable[string, string]()
  var byId = initTable[string, int]()
  for i, family in catalog.families:
    addEntry(families, family.identity.label, family.identity.id)
    byId[family.identity.id] = i
  while true:
    let choice = pick(ops, labelsOf(families, ["Reset Theme", "Back"]), "Desktop Themes")
    if choice.isNone or choice.get() == "Back": return
    if choice.get() == "Reset Theme":
      perform(ops, @["theme", "reset"])
      continue
    let family = catalog.families[byId[families[choice.get()]]]
    var variants = initOrderedTable[string, string]()
    for variant in family.variants: addEntry(variants, variant.identity.label, variant.identity.id)
    while true:
      let item = pick(ops, labelsOf(variants, ["Back"]), family.identity.label)
      if item.isNone or item.get() == "Back": break
      perform(ops, @["theme", variants[item.get()]])

proc assetThemes(catalog: Catalog; ops: MenuOps; pointer: bool) =
  let component = if pointer: "pointer" else: "icon"
  let title = if pointer: "Pointer Themes" else: "Icon Themes"
  let resetLabel = if pointer: "Reset Mouse Theme" else: "Reset Icon Theme"
  # Snapshot installed availability once on entering this submenu. Apply
  # independently revalidates the chosen provider under the transaction lock.
  var families = initOrderedTable[string, string]()
  var variants = initTable[string, seq[string]]()
  for collection in (if pointer: catalog.pointers else: catalog.icons):
    var names: seq[string]
    for name in collection.variants:
      if ops.available(name, pointer): names.add(name)
    if names.len > 0:
      addEntry(families, collection.identity.label, collection.identity.id)
      variants[collection.identity.id] = names
  while true:
    let choice = pick(ops, labelsOf(families, [resetLabel, "Back"]), title)
    if choice.isNone or choice.get() == "Back": return
    if choice.get() == resetLabel:
      perform(ops, @["reset", component])
      continue
    let names = variants[families[choice.get()]]
    while true:
      let item = pick(ops, names & @["Back"], choice.get())
      if item.isNone or item.get() == "Back": break
      perform(ops, @["apply", component, item.get()])

proc runMenu*(catalog: Catalog; ops: MenuOps) =
  if ops.choose == nil or ops.apply == nil or ops.help == nil or ops.available == nil or ops.report == nil:
    invalid("incomplete appearance menu adapter")
  var groups = initOrderedTable[string, string]()
  for pair in [("Desktop Themes", "theme"), ("Icon Themes", "icon"), ("Pointer Themes", "pointer")]:
    addEntry(groups, pair[0], pair[1])
  for component in catalog.components: addEntry(groups, component.label, component.id)
  var profiles = initOrderedTable[string, string]()
  for profile in catalog.profiles: addEntry(profiles, profile.identity.label, profile.identity.id)
  while true:
    let choice = pick(ops, labelsOf(groups, ["Reset Appearance (All)", "Help", "Back"]), "Desktop Appearance")
    if choice.isNone or choice.get() == "Back": return
    if choice.get() == "Help":
      ops.help()
      continue
    if choice.get() == "Reset Appearance (All)":
      perform(ops, @["reset", "all"])
      continue
    let component = groups[choice.get()]
    case component
    of "theme": desktopThemes(catalog, ops)
    of "icon", "pointer": assetThemes(catalog, ops, component == "pointer")
    else:
      while true:
        let item = pick(ops, labelsOf(profiles, ["Reset Appearance", "Back"]), choice.get())
        if item.isNone or item.get() == "Back": break
        if item.get() == "Reset Appearance":
          perform(ops, @["reset", component])
        else:
          perform(ops, @["apply", component, profiles[item.get()]])
