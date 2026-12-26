## Typed, data-only catalog. No installed-provider probes or writes.
import std/[json, options, strutils, tables, sets]
import bounded_json

type
  Rgb* = distinct string
  PaletteRole* = enum
    prSurface, prSurfaceAlt, prHover, prPressed, prMuted, prDisabled,
    prSelectionText, prAccentHover, prAccentPressed, prBorder, prGlow,
    prShadow, prSuccess, prWarning, prError
  WaybarHoverAnimation* = enum whaNone, whaStatus, whaAll
  IdentityLabel* = object
    id*, label*: string
  Palette* = object
    identity*: IdentityLabel
    background*, foreground*, accent*: Rgb
    waybarHoverAnimation*: WaybarHoverAnimation
    roles*: array[PaletteRole, Rgb]
    ansi*: array[16, Rgb]
  QtStyle* = enum qtAdwaita, qtAdwaitaDark, qtBreeze, qtKvantum
  ThemeVariant* = object
    identity*: IdentityLabel
    dark*: bool
    style*: QtStyle
    qtSource*, kvantum*: Option[string]
    gtk*: string
    background*, foreground*, accent*: Rgb
  ThemeFamily* = object
    identity*: IdentityLabel
    variants*: seq[ThemeVariant]
  AssetCollection* = object
    identity*: IdentityLabel
    variants*: seq[string]
  Catalog* = object
    profiles*: seq[Palette]
    components*: seq[IdentityLabel]
    families*: seq[ThemeFamily]
    icons*, pointers*: seq[AssetCollection]
    profileIndex*: Table[string, int]
    variantIndex*: Table[string, tuple[family, variant: int]]

const
  RoleNames*: array[PaletteRole, string] = [
    "surface", "surface_alt", "hover", "pressed", "muted", "disabled",
    "selection_text", "accent_hover", "accent_pressed", "border", "glow",
    "shadow", "success", "warning", "error"]
  AllRoleNames = ["surface", "surface_alt", "hover", "pressed", "muted",
    "disabled", "selection_text", "accent_hover", "accent_pressed",
    "border", "glow", "shadow", "success", "warning", "error", "ansi"]
  QtStyleNames*: array[QtStyle, string] =
    ["Adwaita", "Adwaita-Dark", "Breeze", "kvantum"]
  WaybarHoverAnimationNames*: array[WaybarHoverAnimation, string] =
    ["none", "status", "all"]
  ProfileComponents = ["fuzzel", "waybar", "taskview", "calendar-popup", "dock",
    "greeter", "terminal", "swaylock", "mako", "tomat"]

proc rgb*(node: JsonNode): Rgb =
  let text = requireText(node, 7, 7)
  if text[0] != '#':
    invalid("invalid catalog RGB color")
  for i in 1 ..< text.len:
    if text[i] notin {'0'..'9', 'a'..'f'}:
      invalid("invalid catalog RGB color")
  return Rgb(text)

proc stableId(node: JsonNode): string =
  result = requireText(node, 1, 80)
  if result[0] notin {'a'..'z'}:
    invalid("invalid catalog identity")
  for ch in result:
    if ch notin {'a'..'z', '0'..'9', '-'}:
      invalid("invalid catalog identity")

proc assetName(node: JsonNode): string =
  result = requireText(node, 1, 128)
  if result[0] notin {'a'..'z', 'A'..'Z', '0'..'9'}:
    invalid("invalid asset provider name")
  for ch in result:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '.', '+', '-'}:
      invalid("invalid asset provider name")

proc optionalAsset(node: JsonNode): Option[string] =
  if node.kind == JNull:
    return none(string)
  return some(assetName(node))

proc identityLabel(node: JsonNode): IdentityLabel =
  return IdentityLabel(id: stableId(node["id"]),
    label: requireText(node["label"], 1, 256))

proc palette(node: JsonNode): Palette =
  exactKeys(node, ["id", "label", "background", "foreground", "accent",
    "waybar_hover_animation", "roles"])
  result.identity = identityLabel(node)
  result.background = rgb(node["background"])
  result.foreground = rgb(node["foreground"])
  result.accent = rgb(node["accent"])
  let anim = requireText(node["waybar_hover_animation"], 1, 16)
  var animFound = false
  for candidate in WaybarHoverAnimation:
    if anim == WaybarHoverAnimationNames[candidate]:
      result.waybarHoverAnimation = candidate
      animFound = true
      break
  if not animFound:
    invalid("unknown Waybar hover animation preset mode")
  let roles = node["roles"]
  exactKeys(roles, AllRoleNames)
  for role in PaletteRole:
    result.roles[role] = rgb(roles[RoleNames[role]])
  let ansi = roles["ansi"]
  requireArray(ansi, 16, 16)
  for i in 0 ..< 16:
    result.ansi[i] = rgb(ansi[i])

proc theme(node: JsonNode; family: string): ThemeVariant =
  exactKeys(node, ["id", "label", "dark", "qt_source", "style", "gtk", "kvantum",
    "background", "foreground", "accent"])
  result.identity = identityLabel(node)
  if not result.identity.id.startsWith(family & "-") or
      result.identity.id.len <= family.len + 1:
    invalid("desktop variant outside its family")
  result.dark = requireBool(node["dark"])
  let style = requireText(node["style"], 1, 32)
  var found = false
  for candidate in QtStyle:
    if style == QtStyleNames[candidate]:
      result.style = candidate
      found = true
      break
  if not found:
    invalid("unknown Qt provider style")
  result.qtSource = optionalAsset(node["qt_source"])
  result.kvantum = optionalAsset(node["kvantum"])
  result.gtk = assetName(node["gtk"])
  let generated = "Labwc-" & result.identity.id
  let gtk = if family == "adwaita":
              (if result.dark: "Adwaita-dark" else: "Adwaita")
            else: generated
  if result.gtk != gtk or (result.style == qtKvantum) != result.qtSource.isSome or
      result.qtSource.isSome != result.kvantum.isSome:
    invalid("invalid GTK/Qt provider pairing")
  if result.kvantum.isSome and result.kvantum.get() != generated:
    invalid("invalid Kvantum provider pairing")
  result.background = rgb(node["background"])
  result.foreground = rgb(node["foreground"])
  result.accent = rgb(node["accent"])

proc collections(node: JsonNode; entries: int): seq[AssetCollection] =
  requireArray(node, 20, 20)
  var ids = initHashSet[string]()
  var count = 0
  for item in node.items:
    exactKeys(item, ["id", "label", "variants"])
    var collection = AssetCollection(identity: identityLabel(item))
    if collection.identity.id in ids:
      invalid("duplicate asset collection")
    ids.incl(collection.identity.id)
    requireArray(item["variants"], 1, 48)
    var names = initHashSet[string]()
    for variant in item["variants"].items:
      let name = assetName(variant)
      if name in names:
        invalid("duplicate variant in asset collection")
      names.incl(name)
      collection.variants.add(name)
      inc count
    result.add(collection)
  if count != entries:
    invalid("asset variant inventory changed")

proc loadCatalog*(data: string): Catalog =
  let node = strictJson(data, CatalogJsonLimits)
  exactKeys(node, ["schema", "profiles", "components", "families", "icons", "pointers"])
  discard requireInt(node["schema"], 1, 1)
  result.profileIndex = initTable[string, int]()
  result.variantIndex = initTable[string, tuple[family, variant: int]]()
  requireArray(node["profiles"], 42, 42)
  for item in node["profiles"].items:
    let value = palette(item)
    if result.profileIndex.hasKey(value.identity.id):
      invalid("duplicate palette identity")
    result.profileIndex[value.identity.id] = result.profiles.len
    result.profiles.add(value)

  requireArray(node["components"], ProfileComponents.len, ProfileComponents.len)
  var component = 0
  for item in node["components"].items:
    exactKeys(item, ["id", "label"])
    let value = identityLabel(item)
    if value.id != ProfileComponents[component]:
      invalid("legacy profile component order or identity changed")
    result.components.add(value)
    inc component

  requireArray(node["families"], 20, 20)
  var familyIds = initHashSet[string]()
  for item in node["families"].items:
    exactKeys(item, ["id", "label", "variants"])
    var family = ThemeFamily(identity: identityLabel(item))
    if family.identity.id in familyIds:
      invalid("duplicate desktop theme family")
    familyIds.incl(family.identity.id)
    requireArray(item["variants"], 1, 50)
    for variant in item["variants"].items:
      let value = theme(variant, family.identity.id)
      if result.variantIndex.hasKey(value.identity.id):
        invalid("duplicate desktop theme variant")
      result.variantIndex[value.identity.id] = (result.families.len, family.variants.len)
      family.variants.add(value)
    result.families.add(family)
  if result.variantIndex.len != 50:
    invalid("desktop variant inventory changed")
  result.icons = collections(node["icons"], 42)
  result.pointers = collections(node["pointers"], 48)
