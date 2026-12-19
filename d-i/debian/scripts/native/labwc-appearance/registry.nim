## Captured schema-3 field registry and explicit target ownership.
## Read-only, headless data. The caller must independently obtain verified
## root-owned bytes; parsing a descriptor never grants filesystem authority.
import std/[json, strutils, tables]
import bounded_json, colors

type
  ComponentId* = enum
    cLabwcMenu, cFuzzel, cWaybar, cTaskview, cCalendarPopup, cDock,
    cGreeter, cTerminal, cSwaylock, cMako
  RegistryMode* = enum installedRegistry, authoredRegistryFixture, preparedRegistry
  TargetId* = range[0 .. 41]
  TargetDescriptor* = tuple[path: string, owner: ComponentId, privileged: bool]
  Component* = object
    id*: ComponentId
    label*: string
    fieldCount*: int
  Mapping* = object
    target*: TargetId
    source*, authoredLine*: string
    line*, tokenIndex*: int
    grammar*: Grammar
    tokens*, literals*: seq[string]
  Field* = object
    key*, label*, category*, defaultValue*: string
    component*: ComponentId
    kind*: FieldKind
    mappings*: seq[Mapping]
    grammars*: set[Grammar]
  MappingRef* = tuple[fieldIndex, mappingIndex: int]
  Registry* = object
    captured*: bool
    components*: seq[Component]
    fields*: seq[Field]
    fieldIndex*: Table[string, int]
    byComponent*: array[ComponentId, seq[int]]
    byTarget*: array[TargetId, seq[MappingRef]]
    authoredMappings*, duplicateMappings*: int

const
  MaxFields* = 1024
  MaxMappings* = 8192
  ComponentNames*: array[ComponentId, string] = [
    "LABWC_MENU", "FUZZEL", "WAYBAR", "TASKVIEW", "CALENDAR_POPUP",
    "DOCK", "GTKGREET", "TERMINAL", "SWAYLOCK", "MAKO"]
  ThemePrefix = "__" & "THEME_"
  InstallerPrefix = "__" & "INSTALLER_"
  AuthoredEtc = InstallerPrefix & "PATH_DIR_ETC__"
  # These are the field-mapped destinations, not an unrestricted config-file
  # list. A future adapter may additionally own explicitly scoped managed
  # blocks, but must never override these field owners by first path match.
  Targets*: array[TargetId, TargetDescriptor] = [
    (path: "labwc/themerc-override", owner: cLabwcMenu, privileged: false),
    (path: "tomat/overlay.css", owner: cCalendarPopup, privileged: false),
    (path: "crystal-dock/labwc/appearance.conf", owner: cDock, privileged: false),
    (path: "foot/foot.ini", owner: cTerminal, privileged: false),
    (path: "fuzzel/computer-management.ini", owner: cFuzzel, privileged: false),
    (path: "fuzzel/base.ini", owner: cFuzzel, privileged: false),
    (path: "/etc/greetd/gtkgreet.css", owner: cGreeter, privileged: true),
    (path: "/etc/greetd/gtkgreet-power.css", owner: cGreeter, privileged: true),
    (path: "kitty/kitty.conf", owner: cTerminal, privileged: false),
    (path: "mako/config", owner: cMako, privileged: false),
    (path: "waybar/style/apps.css", owner: cWaybar, privileged: false),
    (path: "waybar/icons/apps-symbolic.svg", owner: cWaybar, privileged: false),
    (path: "waybar/style/tomat.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/audio.css", owner: cWaybar, privileged: false),
    (path: "waybar/modules/pulseaudio", owner: cWaybar, privileged: false),
    (path: "waybar/modules/backlight", owner: cWaybar, privileged: false),
    (path: "waybar/brightness-status.json", owner: cWaybar, privileged: false),
    (path: "waybar/style/brightness.css", owner: cWaybar, privileged: false),
    (path: "waybar/modules/battery", owner: cWaybar, privileged: false),
    (path: "waybar/style/battery.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/system.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/clock.css", owner: cWaybar, privileged: false),
    (path: "waybar/modules/cpu", owner: cWaybar, privileged: false),
    (path: "waybar/style/cpu.css", owner: cWaybar, privileged: false),
    (path: "waybar/modules/disk", owner: cWaybar, privileged: false),
    (path: "waybar/style/storage.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/lock.css", owner: cWaybar, privileged: false),
    (path: "waybar/modules/memory", owner: cWaybar, privileged: false),
    (path: "waybar/style/memory.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/menu.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/notifications.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/power.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/taskview.css", owner: cTaskview, privileged: false),
    (path: "waybar/style/tray.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/wayscriber.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/workspaces.css", owner: cWaybar, privileged: false),
    (path: "waybar/style/gtk.css", owner: cWaybar, privileged: false),
    (path: "waybar/style-common.css", owner: cWaybar, privileged: false),
    (path: "waybar/icons/wayscriber-symbolic.svg", owner: cWaybar, privileged: false),
    (path: "labwc-calendar-popup/style.css", owner: cCalendarPopup, privileged: false),
    (path: "labwc-webapp-manager/style.css", owner: cCalendarPopup, privileged: false),
    (path: "swaylock/config", owner: cSwaylock, privileged: false)]
  ShadowSuffixes = [
    "LABWC_WAYBAR_INTERNAL_ACTIVE_SHADOW__", "LABWC_WAYBAR_EXTERNAL_ACTIVE_SHADOW__",
    "LABWC_WAYBAR_SHARED_MENU_HOVER_SHADOW__", "LABWC_WAYBAR_SHARED_MENU_SHADOW__",
    "LABWC_WAYBAR_INTERNAL_PANEL_SHADOW__", "LABWC_WAYBAR_EXTERNAL_PANEL_SHADOW__"]

proc componentId(value: string): ComponentId =
  for id in ComponentId:
    if value == ComponentNames[id]: return id
  invalid("unknown appearance component")

proc fieldKind(value: string): FieldKind =
  for kind in FieldKind:
    if value == FieldKindNames[kind]: return kind
  invalid("unknown appearance field type")

proc grammarId(value: string): Grammar =
  for grammar in Grammar:
    if value == GrammarNames[grammar]: return grammar
  invalid("unknown appearance native grammar")

proc fieldKey(value: string): bool =
  if value.len < 3 or value.len > 128 or value[0] notin {'A'..'Z'}:
    return false
  for ch in value:
    if ch notin {'A'..'Z', '0'..'9', '_'}: return false
  return true

proc targetId(value: string; mode: RegistryMode): TargetId =
  for id in low(TargetId) .. high(TargetId):
    let target = Targets[id]
    let path = if mode == authoredRegistryFixture and target.privileged:
                 AuthoredEtc & target.path[4 .. ^1]
               else: target.path
    if value == path: return id
  invalid("unregistered appearance target")

proc sourceName(target: TargetDescriptor): string =
  let root = "d-i/debian/hooks/target/etc/"
  if target.privileged:
    return root & target.path[5 .. ^1] & ".tmpl"
  return root & "skel-desktop/.config/" & target.path & ".tmpl"

proc knownToken(value: string): bool =
  if value.startsWith(ThemePrefix) and value.endsWith("__") and
      value.len > ThemePrefix.len + 2:
    return fieldKey(value[ThemePrefix.len ..< value.len - 2])
  if value.startsWith(InstallerPrefix):
    return value[InstallerPrefix.len .. ^1] in ShadowSuffixes
  return false

proc nextMarker(text: string; start: int): int =
  let theme = text.find(ThemePrefix, start)
  let installer = text.find(InstallerPrefix, start)
  if theme < 0: return installer
  if installer < 0: return theme
  return min(theme, installer)

proc compileLiterals(text: string; tokens: seq[string]): seq[string] =
  var cursor = 0
  for token in tokens:
    let start = nextMarker(text, cursor)
    if start < cursor or start + token.len > text.len or
        text[start ..< start + token.len] != token:
      invalid("appearance mapping tokens do not match template")
    result.add(text[cursor ..< start])
    cursor = start + token.len
  if nextMarker(text, cursor) >= 0:
    invalid("unaccounted appearance mapping token")
  result.add(text[cursor ..< text.len])

proc mapping(node: JsonNode; field: Field; mode: RegistryMode): Mapping =
  exactKeys(node, ["source", "path", "line", "template", "tokens", "target_index", "grammar"])
  result.target = targetId(requireText(node["path"], 1, 256), mode)
  let descriptor = Targets[result.target]
  if descriptor.owner != field.component:
    invalid("appearance target has a different logical field owner")
  result.source = requireText(node["source"], 1, 256)
  if result.source != sourceName(descriptor):
    invalid("appearance mapping source identity differs from target")
  result.line = requireInt(node["line"], 1, 100000)
  result.grammar = grammarId(requireText(node["grammar"], 1, 32))
  if not allows(field.kind, result.grammar):
    invalid("appearance field type and native grammar differ")
  result.authoredLine = requireText(node["template"], 1, 32768)
  requireArray(node["tokens"], 1, 32)
  for token in node["tokens"].items:
    let value = requireText(token, 1, 160)
    if not knownToken(value):
      invalid("unknown appearance template token")
    result.tokens.add(value)
  result.tokenIndex = requireInt(node["target_index"], 0, result.tokens.len - 1)
  if result.tokens[result.tokenIndex] != ThemePrefix & field.key & "__":
    invalid("appearance mapping token does not identify field")
  result.literals = compileLiterals(result.authoredLine, result.tokens)

proc validValue*(field: Field; value: string): bool =
  if field.grammars == {}: return false
  for grammar in Grammar:
    if grammar in field.grammars and not lexicallyValid(grammar, value):
      return false
  return true

proc loadRegistry*(data: string; mode = installedRegistry): Registry =
  let node = strictJson(data, RegistryJsonLimits)
  exactKeys(node, ["schema", "captured", "description", "components", "fields"])
  discard requireInt(node["schema"], 3, 3)
  discard requireText(node["description"], 1, 2048)
  result.captured = requireBool(node["captured"])
  if result.captured != (mode == installedRegistry):
    invalid("appearance registry capture state differs from requested mode")
  requireArray(node["components"], ComponentNames.len, ComponentNames.len)
  result.components = newSeqOfCap[Component](ComponentNames.len)
  var seen: set[ComponentId]
  var labels: array[ComponentId, string]
  var expectedCounts: array[ComponentId, int]
  for item in node["components"].items:
    exactKeys(item, ["id", "label", "field_count"])
    let id = componentId(requireText(item["id"], 1, 32))
    if id in seen: invalid("duplicate appearance component")
    seen.incl(id)
    labels[id] = requireText(item["label"], 1, 256)
    expectedCounts[id] = requireInt(item["field_count"], 1, MaxFields)
    result.components.add(Component(id: id, label: labels[id], fieldCount: expectedCounts[id]))

  requireArray(node["fields"], 1, MaxFields)
  let fieldCount = node["fields"].len
  result.fields = newSeqOfCap[Field](fieldCount)
  result.fieldIndex = initTable[string, int](fieldCount)
  # A coordinate owns an exact token, not just a path or a declaration.
  # The separate line contract also rejects conflicting templates for
  # different tokens on the same physical line.
  var coordinates = initTable[tuple[target: TargetId, line, token: int], MappingRef]()
  var lineTemplates = initTable[tuple[target: TargetId, line: int], string]()
  for item in node["fields"].items:
    exactKeys(item, ["key", "component", "component_label", "category", "label",
      "type", "default", "mappings"])
    var field: Field
    field.key = requireText(item["key"], 3, 128)
    if not fieldKey(field.key) or result.fieldIndex.hasKey(field.key):
      invalid("invalid or duplicate appearance field identity")
    field.component = componentId(requireText(item["component"], 1, 32))
    if field.component notin seen or requireText(item["component_label"], 1, 256) != labels[field.component]:
      invalid("appearance field component label differs from registry")
    field.label = requireText(item["label"], 1, 256)
    field.category = requireText(item["category"], 1, 256)
    field.kind = fieldKind(requireText(item["type"], 1, 32))
    field.defaultValue = requireText(item["default"], 1, MaxValueBytes)
    requireArray(item["mappings"], 1, 32)
    field.mappings = newSeqOfCap[Mapping](item["mappings"].len)
    let fieldIndex = result.fields.len
    for entry in item["mappings"].items:
      if result.authoredMappings >= MaxMappings:
        invalid("appearance mapping count exceeds limit")
      inc result.authoredMappings
      let value = mapping(entry, field, mode)
      field.grammars.incl(value.grammar)
      let coordinate = (value.target, value.line, value.tokenIndex)
      let line = (value.target, value.line)
      if lineTemplates.hasKey(line) and lineTemplates[line] != value.authoredLine:
        invalid("conflicting appearance line templates")
      lineTemplates[line] = value.authoredLine
      if coordinates.hasKey(coordinate):
        let previous = coordinates[coordinate]
        # An exact authored duplicate is recorded but not rendered twice.
        # Distinct repeated declarations and positions remain independent.
        if previous.fieldIndex != fieldIndex or field.mappings[previous.mappingIndex] != value:
          invalid("conflicting appearance mapping coordinate")
        inc result.duplicateMappings
        continue
      let reference = (fieldIndex: fieldIndex, mappingIndex: field.mappings.len)
      coordinates[coordinate] = reference
      result.byTarget[value.target].add(reference)
      field.mappings.add(value)
    if mode != authoredRegistryFixture:
      if not validValue(field, field.defaultValue):
        invalid("captured appearance default violates native grammar")
    elif field.defaultValue != ThemePrefix & field.key & "__":
      invalid("authored appearance fixture default has unexpected marker")
    result.fieldIndex[field.key] = fieldIndex
    result.byComponent[field.component].add(fieldIndex)
    result.fields.add(field)

  for id in ComponentId:
    if result.byComponent[id].len != expectedCounts[id]:
      invalid("appearance component field count differs from registry")
  for id in low(TargetId) .. high(TargetId):
    if result.byTarget[id].len == 0:
      invalid("appearance registry omits a required field target")
