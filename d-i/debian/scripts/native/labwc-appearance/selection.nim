## Pure current schema-3 installed defaults, saved selection and CLI semantics.
## Paths are checked against the existing journal/native inventory. Nothing
## here opens files, discovers providers or runs system commands.
import std/[json, options, tables, strutils]
import bounded_json, catalog_data, palette_math, journal

type
  ProfileComponent* = enum pfFuzzel, pfWaybar, pfTaskview, pfCalendarPopup, pfDock,
    pfGreeter, pfTerminal, pfSwaylock, pfMako, pfTomat
  SelectionScope* = enum scopeFuzzel, scopeWaybar, scopeTaskview, scopeCalendarPopup,
    scopeDock, scopeGreeter, scopeTerminal, scopeSwaylock, scopeMako, scopeTomat,
    scopeTheme, scopeIcon, scopePointer
  InstalledDefaults* = object
    files*: OrderedTable[string, Option[string]]
    greeter*: array[2, string]
    mode*: ColorMode
    iconTheme*, pointerTheme*: string
    settings*: Settings
  Selection* = object
    mode*: ColorMode
    theme*: Option[string]
    profiles*: array[ProfileComponent, Option[string]]
    iconTheme*, pointerTheme*: string
  SelectionChange* = object
    state*: Selection
    affected*: set[SelectionScope]
    greeter*: bool
    # Preserve the specific reset-pointer/all absent environment behavior.
    skipAbsentPointerEnvironment*: bool

const
  ProfileNames*: array[ProfileComponent, string] = ["fuzzel", "waybar",
    "taskview", "calendar-popup", "dock", "greeter", "terminal", "swaylock", "mako", "tomat"]
  GreeterNames* = ["gtkgreet.css", "gtkgreet-power.css"]
  DefaultLimits = JsonLimits(bytes: 8 * 1024 * 1024, depth: 5, nodes: 4096,
    members: 256, stringBytes: 2 * 1024 * 1024)
  SelectionLimits = JsonLimits(bytes: 64 * 1024, depth: 5, nodes: 256,
    members: 32, stringBytes: 256)

proc knownAsset*(catalog: Catalog; name: string; pointer: bool): bool =
  let groups = if pointer: catalog.pointers else: catalog.icons
  for group in groups:
    if name in group.variants: return true

proc optionalBase*(path: string): bool =
  path in [".config/qt6ct/colors/labwc-appearance.conf",
    ".config/qt5ct/colors/labwc-appearance.conf", ".config/gtk-4.0/gtk.css",
    ".config/Kvantum/kvantum.kvconfig", ".config/qt5ct/qt5ct.conf",
    ".config/labwc/environment"]

proc checkedImage(node: JsonNode; optional: bool): Option[string] =
  if node.kind == JNull and optional: return none(string)
  if node.kind != JString: invalid("invalid captured appearance image")
  let text = node.getStr()
  if text.len > MaxImageBytes or text.find('\0') >= 0:
    invalid("invalid captured appearance image bytes")
  # Reject unresolved installer/theme markers, not arbitrary double
  # underscores in legitimate native configuration text.
  var pos = 0
  while pos < text.len:
    let first = text.find("__", pos)
    if first < 0: break
    var finish = first + 2
    while finish < text.len and text[finish] in {'A'..'Z', '0'..'9', '_'}:
      if finish > first + 2 and text[finish] == '_' and
          finish + 1 < text.len and text[finish + 1] == '_':
        invalid("unrendered captured appearance marker")
      inc finish
    pos = first + 2
  some(text)

proc loadDefaults*(catalog: Catalog; raw: string): InstalledDefaults =
  let node = strictJson(raw, DefaultLimits)
  exactKeys(node, ["schema", "files", "greeter", "mode", "icon_theme", "pointer_theme", "settings"])
  discard requireInt(node["schema"], 3, 3)
  result.mode = modeFromName(requireText(node["mode"], 4, 5))
  result.iconTheme = requireText(node["icon_theme"], 1, 128)
  result.pointerTheme = requireText(node["pointer_theme"], 1, 128)
  if not knownAsset(catalog, result.iconTheme, false) or
      not knownAsset(catalog, result.pointerTheme, true):
    invalid("unknown captured icon or pointer default")
  let settings = node["settings"]
  exactKeys(settings, ["color-scheme", "gtk-theme"])
  result.settings = Settings(colorScheme: requireText(settings["color-scheme"], 3, 102),
    gtkTheme: requireText(settings["gtk-theme"], 3, 102))
  if not validSettings(result.settings): invalid("invalid captured settings")
  let files = node["files"]
  if files.kind != JObject: invalid("invalid captured native file map")
  result.files = initOrderedTable[string, Option[string]]()
  for path, entry in files.pairs:
    if not allowedImage(accountFields, path): invalid("unexpected captured file")
    result.files[path] = checkedImage(entry, optionalBase(path))
  for base in LegacyNativeFiles:
    if not result.files.hasKey(".config/" & base):
      invalid("required captured native file is absent")
  let root = node["greeter"]
  exactKeys(root, GreeterNames)
  for i, path in GreeterNames:
    result.greeter[i] = checkedImage(root[path], false).get()

proc initialSelection*(defaults: InstalledDefaults): Selection =
  Selection(mode: defaults.mode, iconTheme: defaults.iconTheme,
    pointerTheme: defaults.pointerTheme)

proc parseProfile(catalog: Catalog; node: JsonNode): Option[string] =
  if node.kind == JNull: return none(string)
  let name = requireText(node, 1, 80)
  if not catalog.profileIndex.hasKey(name): invalid("unknown saved component profile")
  some(name)

proc validateSelection*(catalog: Catalog; value: Selection) =
  if not knownAsset(catalog, value.iconTheme, false) or
      not knownAsset(catalog, value.pointerTheme, true):
    invalid("unknown saved icon or pointer theme")
  if value.theme.isSome:
    let theme = desktopVariant(catalog, value.theme.get())
    if theme.dark != (value.mode == darkMode): invalid("saved desktop mode differs from theme")
  for profile in value.profiles:
    if profile.isSome and not catalog.profileIndex.hasKey(profile.get()):
      invalid("unknown saved component profile")

proc parseSelection*(catalog: Catalog; raw: string): Selection =
  let node = strictJson(raw, SelectionLimits)
  exactKeys(node, ["schema", "mode", "theme", "profiles", "icon_theme", "pointer_theme"])
  discard requireInt(node["schema"], 3, 3)
  result.mode = modeFromName(requireText(node["mode"], 4, 5))
  result.iconTheme = requireText(node["icon_theme"], 1, 128)
  result.pointerTheme = requireText(node["pointer_theme"], 1, 128)
  if node["theme"].kind != JNull:
    result.theme = some(requireText(node["theme"], 1, 80))
  let profiles = node["profiles"]
  exactKeys(profiles, ProfileNames)
  for component in ProfileComponent:
    result.profiles[component] = parseProfile(catalog, profiles[ProfileNames[component]])
  validateSelection(catalog, result)

proc optionalNode(value: Option[string]): JsonNode =
  if value.isSome: newJString(value.get()) else: newJNull()

proc encodeSelection*(catalog: Catalog; value: Selection): string =
  validateSelection(catalog, value)
  # Match the existing sorted schema-3 shape; preserve old raw bytes at the
  # coordinator's no-op boundary, regardless of whitespace representation.
  let node = newJObject()
  node["icon_theme"] = newJString(value.iconTheme)
  node["mode"] = newJString(ModeNames[value.mode])
  node["pointer_theme"] = newJString(value.pointerTheme)
  let profiles = newJObject()
  for component in [pfDock, pfFuzzel, pfGreeter, pfMako, pfSwaylock,
      pfTaskview, pfTerminal, pfTomat, pfWaybar, pfCalendarPopup]:
    profiles[ProfileNames[component]] = optionalNode(value.profiles[component])
  node["profiles"] = profiles
  node["schema"] = newJInt(3)
  node["theme"] = optionalNode(value.theme)
  pretty(node, 2) & "\n"

proc scope(component: ProfileComponent): SelectionScope =
  SelectionScope(ord(component))

proc componentNamed(name: string): ProfileComponent =
  for component in ProfileComponent:
    if ProfileNames[component] == name: return component
  invalid("unknown appearance profile component")

proc selectAppearance*(catalog: Catalog; defaults: InstalledDefaults;
                       previous: Selection; args: openArray[string]): SelectionChange =
  validateSelection(catalog, previous)
  result.state = previous
  if args.len == 2 and args[0] == "theme":
    if args[1] == "reset":
      result.state.theme = none(string)
      result.state.mode = defaults.mode
    else:
      let theme = desktopVariant(catalog, args[1])
      result.state.theme = some(args[1])
      result.state.mode = if theme.dark: darkMode else: lightMode
    result.affected = {scopeTheme}
  elif args.len == 3 and args[0] == "apply":
    case args[1]
    of "icon":
      if not knownAsset(catalog, args[2], false): invalid("unknown icon theme")
      result.state.iconTheme = args[2]
      result.affected = {scopeIcon}
    of "pointer":
      if not knownAsset(catalog, args[2], true): invalid("unknown pointer theme")
      result.state.pointerTheme = args[2]
      result.affected = {scopePointer}
    else:
      let component = componentNamed(args[1])
      if not catalog.profileIndex.hasKey(args[2]): invalid("unknown component palette")
      result.state.profiles[component] = some(args[2])
      if component == pfGreeter: result.greeter = true
      else: result.affected = {scope(component)}
  elif args.len == 2 and args[0] == "reset":
    case args[1]
    of "theme": return selectAppearance(catalog, defaults, previous, ["theme", "reset"])
    of "desktop":
      result.state.theme = none(string)
      result.state.mode = defaults.mode
      result.state.iconTheme = defaults.iconTheme
      result.state.pointerTheme = defaults.pointerTheme
      result.affected = {scopeTheme, scopeIcon, scopePointer}
    of "all":
      result.state = initialSelection(defaults)
      result.affected = {low(SelectionScope) .. high(SelectionScope)} - {scopeGreeter}
      result.greeter = true
      result.skipAbsentPointerEnvironment = true
    of "icon":
      result.state.iconTheme = defaults.iconTheme
      result.affected = {scopeIcon}
    of "pointer":
      result.state.pointerTheme = defaults.pointerTheme
      result.affected = {scopePointer}
      result.skipAbsentPointerEnvironment = true
    else:
      let component = componentNamed(args[1])
      result.state.profiles[component] = none(string)
      if component == pfGreeter: result.greeter = true
      else: result.affected = {scope(component)}
  else: invalid("invalid appearance selection operation")
  validateSelection(catalog, result.state)

proc selectedSettings*(catalog: Catalog; defaults: InstalledDefaults;
                       value: Selection): Settings =
  if value.theme.isNone: return defaults.settings
  let theme = desktopVariant(catalog, value.theme.get())
  Settings(colorScheme: "'prefer-" & ModeNames[value.mode] & "'",
    gtkTheme: "'" & theme.gtk & "'")
