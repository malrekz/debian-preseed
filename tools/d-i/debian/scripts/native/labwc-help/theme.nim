## Presentation metadata is decorative, never an alternate theme authority.
import std/[json, tables]
import bounded_json
import content

type
  HelpTheme* = object
    icons*: Table[string, string]
    listMarker*: string
const Roles = ["application", "back", "bookmark", "bookmark-empty", "copy", "error",
  "forward", "home", "menu", "recents", "search"]

func fallbackTheme*(): HelpTheme = HelpTheme(listMarker: "•")

func iconValue(node: JsonNode): string = decorativeIcon(node)

const ThemeLimits = JsonLimits(bytes: 16384, depth: 4, nodes: 128,
  members: 32, stringBytes: 512)

proc themeData(raw: string): JsonNode =
  result = strictJson(raw, ThemeLimits)
  exactKeys(result, ["version", "icons", "font_family", "list_marker"])
  discard requireInt(result["version"], 1, 1)

proc markerValue(node: JsonNode): string =
  result = docText(node, 8)
  if '\n' in result or '\t' in result: invalid("invalid Help list marker")

proc validatePublishedTheme*(raw: string) =
  ## The installer must never publish an incomplete or malformed theme.
  ## Missing artwork in a selected icon theme is still a runtime concern:
  ## the GTK bridge uses text fallback if the named artwork is unavailable.
  let data = themeData(raw)
  exactKeys(data["icons"], Roles)
  for role in Roles:
    if iconValue(data["icons"][role]).len == 0:
      invalid("invalid Help icon name")
  let family = docText(data["font_family"], 128)
  if '\n' in family or '\t' in family: invalid("invalid Help font family")
  discard markerValue(data["list_marker"])

proc decodeTheme*(raw: string): HelpTheme =
  result = fallbackTheme()
  if raw.len == 0: return
  try:
    let data = themeData(raw)
    if data["icons"].kind == JObject:
      for role in Roles:
        if data["icons"].hasKey(role):
          result.icons[role] = iconValue(data["icons"][role])
    # Desktop GtkSettings owns the live font; this field remains compatible
    # installation metadata, not a forced global application font override.
    try:
      result.listMarker = markerValue(data["list_marker"])
    except DataError: discard
  except DataError:
    result = fallbackTheme()

func icon*(theme: HelpTheme; role: string): string = theme.icons.getOrDefault(role)
