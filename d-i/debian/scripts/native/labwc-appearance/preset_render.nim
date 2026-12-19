## Broader non-CSS preset and asset rendering. Pure document transformations;
## installed paths, provider preflight, journaling and reload are caller-owned.
import std/[options, strutils, tables]
import bounded_json, catalog_data, palette_math, selection, journal, prefs, spanedit,
  markup, cssfile

const
  Gtk4Start* = "/* labwc-appearance: desktop theme begin */"
  Gtk4End* = "/* labwc-appearance: desktop theme end */"
  FuzzelKeys = ["background", "text", "prompt", "placeholder", "input", "match",
    "selection", "selection-text", "selection-match", "counter", "border"]
  KittyKeys = ["foreground", "background", "selection_foreground", "selection_background",
    "cursor", "cursor_text_color", "url_color"]
  KittyStateKeys = ["active_border_color", "inactive_border_color", "bell_border_color",
    "active_tab_foreground", "active_tab_background", "inactive_tab_foreground",
    "inactive_tab_background", "tab_bar_background", "tab_bar_margin_color"]
  SwayKeys = ["color", "inside-color", "inside-clear-color", "inside-ver-color",
    "inside-wrong-color", "ring-color", "ring-clear-color", "ring-ver-color",
    "ring-wrong-color", "key-hl-color", "bs-hl-color", "separator-color", "text-color",
    "text-clear-color", "text-ver-color", "text-wrong-color"]
  DockKeys = ["backgroundColor", "backgroundColor2D", "backgroundColorMetal2D",
    "borderColor", "borderColorMetal2D", "activeIndicatorColor",
    "activeIndicatorColor2D", "activeIndicatorColorMetal2D", "inactiveIndicatorColor",
    "inactiveIndicatorColor2D", "inactiveIndicatorColorMetal2D"]

type NativeFile* = object
  path*, base*: string
  owner*: SelectionScope

proc identifyNative*(path: string): NativeFile =
  if not allowedImage(accountFields, path): invalid("unknown native preset path")
  result.path = path
  result.base = path[8 .. ^1]
  for suffix in [".internal", ".external"]:
    if result.base.endsWith(suffix):
      result.base.setLen(result.base.len - suffix.len)
      break
  let base = result.base
  if base == "waybar/style/taskview.css": result.owner = scopeTaskview
  elif base.startsWith("waybar/"): result.owner = scopeWaybar
  elif base.startsWith("fuzzel/"): result.owner = scopeFuzzel
  elif base.startsWith("labwc-calendar-popup/"): result.owner = scopeCalendarPopup
  elif base.startsWith("labwc-webapp-manager/"): result.owner = scopeCalendarPopup
  elif base.startsWith("tomat/"): result.owner = scopeTomat
  elif base.startsWith("crystal-dock/"): result.owner = scopeDock
  elif base.startsWith("foot/") or base.startsWith("kitty/"): result.owner = scopeTerminal
  elif base.startsWith("swaylock/"): result.owner = scopeSwaylock
  elif base.startsWith("mako/"): result.owner = scopeMako
  else: result.owner = scopeTheme # only admitted remaining desktop paths

proc iconManaged*(base: string): bool =
  base in ["fuzzel/base.ini", "gtk-3.0/settings.ini", "gtk-4.0/settings.ini",
    "qt5ct/qt5ct.conf", "qt6ct/qt6ct.conf", "waybar/modules/internal-taskbar",
    "waybar/modules/external-taskbar", "waybar/style/apps.css"]

proc pointerManaged*(base: string): bool =
  base in ["gtk-3.0/settings.ini", "gtk-4.0/settings.ini", "labwc/environment"]

proc checkProviderName(name: string) =
  if name.len == 0 or name.len > 128: invalid("invalid asset name")
  for ch in name:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '.', '+', '-'}:
      invalid("invalid asset name")

proc applySettings(raw: string; baseline: Option[string]; kind: PrefKind;
                   updates: PrefUpdates; reset: bool;
                   requireExisting = false): string =
  let original = parsePrefs(baseline.get(""), kind)
  var pending = updates
  if reset: resetFrom(pending, original)
  editPrefs(parsePrefs(raw, kind), pending, requireExisting,
    removeGeneratedSections = reset and kind in {prefIni, prefQt}, baseline = original)

proc assetSetting(raw: string; kind: PrefKind; section, key, name: string;
                  create = false): string =
  var updates = initPrefs()
  updates.put(section, key, name)
  editPrefs(parsePrefs(raw, kind), updates, requireExisting = not create)

proc jsonIcon(raw, name: string): string =
  var changes: seq[ByteEdit]
  for entry in indexedJsonStrings(raw, jsonc = true):
    if entry.member != "icon-theme": continue
    # Only the existing wlr/taskbar setting is managed by this asset owner.
    if entry.identity != "k11:wlr/taskbark10:icon-theme":
      invalid("unexpected Waybar icon-theme member")
    changes.add(ByteEdit(span: (entry.first, entry.last), value: "\"" & name & "\""))
  if changes.len != 1: invalid("missing or ambiguous Waybar icon theme")
  result = applyEdits(raw, changes).after
  var verified = false
  for entry in indexedJsonStrings(result, jsonc = true):
    if entry.identity == "k11:wlr/taskbark10:icon-theme":
      verified = entry.value == name
  if not verified: invalid("Waybar icon theme failed readback")

proc renderAsset*(catalog: Catalog; file: NativeFile; raw, name: string; pointer: bool): string =
  if not knownAsset(catalog, name, pointer): invalid("unknown appearance asset")
  checkProviderName(name)
  let base = file.base
  if pointer:
    if not pointerManaged(base): invalid("unmanaged pointer target")
    if base == "labwc/environment":
      return assetSetting(raw, prefEquals, "", "XCURSOR_THEME", name, create = true)
    return assetSetting(raw, prefIni, "Settings", "gtk-cursor-theme-name", name)
  if not iconManaged(base): invalid("unmanaged icon target")
  case base
  of "gtk-3.0/settings.ini", "gtk-4.0/settings.ini":
    assetSetting(raw, prefIni, "Settings", "gtk-icon-theme-name", name)
  of "qt5ct/qt5ct.conf", "qt6ct/qt6ct.conf":
    assetSetting(raw, prefIni, "Appearance", "icon_theme", name)
  of "fuzzel/base.ini":
    assetSetting(raw, prefIni, "main", "icon-theme", name)
  of "waybar/modules/internal-taskbar", "waybar/modules/external-taskbar":
    jsonIcon(raw, name)
  of "waybar/style/apps.css":
    replaceCssIconTheme(raw, name)
  else: invalid("unmanaged icon target")

proc svgForeground(raw: string; base: string; foreground: Rgb): string =
  let tag = if base.endsWith("/apps-symbolic.svg"): "g" else: "path"
  var spans: seq[ByteEdit]
  var count = 0
  for element in parseElements(raw, svgDocument):
    if element.name != tag: continue
    inc count
    for attr in element.attributes:
      if attr.name == "fill":
        if element.identity != "/svg:0/" & tag & ":0":
          invalid("unexpected symbolic icon fill")
        spans.add(ByteEdit(span: attr.span, value: string(foreground)))
  if count != 1 or spans.len != 1: invalid("ambiguous symbolic icon fill")
  result = applyEdits(raw, spans).after
  discard parseElements(result, svgDocument)

proc gtk4Import*(raw: string; baseline: Option[string]; theme: Option[ThemeVariant];
                 usrShare: string): Option[string] =
  documentInput(raw)
  var text = raw
  let starts = text.count(Gtk4Start)
  let ends = text.count(Gtk4End)
  if starts != 0 or ends != 0:
    if starts != 1 or ends != 1: invalid("ambiguous managed GTK4 theme import")
    let first = text.find(Gtk4Start)
    let stop = text.find(Gtk4End)
    if stop <= first: invalid("invalid managed GTK4 theme block")
    var finish = stop + Gtk4End.len
    if finish < text.len and text[finish] == '\r': inc finish
    if finish < text.len and text[finish] == '\n': inc finish
    text = text[0 ..< first] & text[finish ..< text.len]
  if theme.isSome and not theme.get().identity.id.startsWith("adwaita-"):
    if usrShare.len < 2 or usrShare[0] != '/' or usrShare.endsWith("/"):
      invalid("invalid installed share root")
    for ch in usrShare:
      if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '/', '_', '-', '.'}:
        invalid("invalid installed share root")
    for segment in usrShare[1 .. ^1].split('/'):
      if segment in ["", ".", ".."]: invalid("invalid installed share root")
    let gtk = theme.get().gtk
    checkProviderName(gtk)
    text = Gtk4Start & "\n@import url(\"file://" & usrShare & "/themes/" &
      gtk & "/gtk-4.0/gtk.css\");\n" & Gtk4End & "\n" & text
  documentInput(text)
  if baseline.isNone and text.strip().len == 0: return none(string)
  some(text)

proc makoColor(section, key: string; p: Palette): string =
  let lower = section.toLowerAscii()
  let critical = "critical" in lower or "error" in lower
  let r = p.roles
  case key
  of "background-color":
    let color = if critical: r[prError] elif lower in ["", "global"]: p.background
                elif lower == "urgency=normal": r[prSurfaceAlt] else: r[prSurface]
    string(color) & "f2"
  of "text-color":
    string(if critical: readableText(r[prError]) else: p.foreground) & "ff"
  of "progress-color":
    "over " & string(if critical: r[prError] else: p.accent) & "ff"
  of "border-color":
    let color = if critical: r[prError]
                elif "hidden" in lower or lower == "urgency=low": r[prMuted]
                elif "normal" in lower: r[prAccentHover]
                elif "actionable" in lower: p.accent else: r[prBorder]
    string(color) & "ff"
  else: invalid("unknown Mako color key")

proc recolorMako(raw: string; p: Palette): string =
  let doc = parsePrefs(raw, prefMako)
  var updates = initPrefs()
  for key, _ in values(doc).pairs:
    if key.key in ["background-color", "text-color", "progress-color", "border-color"]:
      updates.put(key.section, key.key, makoColor(key.section, key.key, p))
  if updates.len == 0: invalid("Mako has no managed color keys")
  editPrefs(doc, updates, requireExisting = true)

proc replaceLabwcColors(raw: string; color: Rgb): string =
  # Labwc uses #RRGGBB[AA], including comma-separated border values.
  const Hex = {'0'..'9', 'a'..'f', 'A'..'F'}
  var cursor = 0
  while cursor < raw.len:
    if raw[cursor] == '#':
      var finish = cursor + 1
      while finish < raw.len and raw[finish] in Hex: inc finish
      if finish - cursor in [7, 9] and
          (finish == raw.len or raw[finish] notin {'a'..'z', 'A'..'Z', '0'..'9', '_'}):
        result.add(string(color))
        if finish - cursor == 9: result.add(raw[cursor + 7 ..< finish])
        cursor = finish
        continue
    result.add(raw[cursor])
    inc cursor

proc labwcPalette(raw: string; baseline: Option[string]; p: Palette; reset: bool): string =
  let original = values(parsePrefs(baseline.get(""), prefColon))
  let r = p.roles
  var updates = initPrefs()
  for key, value in original.pairs:
    let name = key.key
    if not (name.endsWith(".color") or name.endsWith(".colorTo")): continue
    if reset: updates.put("", name, value); continue
    let selected = ".active." in name and name.startsWith("menu.")
    let color = if "shadow" in name: r[prShadow]
                elif "border" in name or "snapping" in name:
                  (if ".inactive." in name: r[prBorder] else: p.accent)
                elif "text.color" in name or "image.color" in name:
                  (if selected: r[prSelectionText]
                   elif ".inactive." in name: r[prMuted] else: p.foreground)
                elif selected: p.accent
                elif "hover" in name: r[prHover]
                elif name.endsWith(".colorTo"): r[prSurfaceAlt]
                elif "title" in name: r[prSurface]
                else: p.background
    updates.put("", name, replaceLabwcColors(value, color))
  editPrefs(parsePrefs(raw, prefColon), updates)

proc renderLabwcMenu*(raw: string; p: Palette): string =
  let r = p.roles
  let keys = ["menu.border.color", "menu.items.bg.color", "menu.items.text.color",
    "menu.items.active.bg.color", "menu.items.active.text.color", "menu.separator.color",
    "menu.title.bg.color", "menu.title.text.color"]
  let colors = [r[prBorder], p.background, p.foreground, p.accent,
    r[prSelectionText], r[prBorder], r[prSurface], p.foreground]
  var updates = initPrefs()
  for i, key in keys: updates.put("", key, string(colors[i]))
  editPrefs(parsePrefs(raw, prefColon), updates, requireExisting = true)

proc renderNonCss*(file: NativeFile; raw: string; baseline: Option[string];
                   p: Palette; theme: Option[ThemeVariant]; mode: ColorMode;
                   reset: bool; accountHome, usrShare: string): Option[string] =
  ## All 81 legacy destinations are admitted by identifyNative. CSS palette
  ## files are intentionally routed to the separate CSS renderer, never
  ## silently treated as successfully recolored.
  let base = file.base
  let r = p.roles
  documentInput(raw)
  if baseline.isSome: documentInput(baseline.get())
  if base == "mako/config":
    return if reset: some(baseline.get(raw)) else: some(recolorMako(raw, p))
  if base == "gtk-4.0/gtk.css": return gtk4Import(raw, baseline, theme, usrShare)
  if base in ["waybar/config", "waybar/style.css", "waybar/brightness-status.json",
      "labwc/environment"] or base.startsWith("waybar/modules/"):
    return if reset: baseline else: some(raw)
  if base in ["waybar/icons/apps-symbolic.svg", "waybar/icons/wayscriber-symbolic.svg"]:
    return if reset: some(baseline.get(raw)) else: some(svgForeground(raw, base, p.foreground))
  if base.endsWith(".css"): invalid("stylesheet requires CSS palette renderer")
  var updates = initPrefs()
  if file.owner == scopeFuzzel:
    let colors = [p.background, p.foreground, r[prAccentHover], r[prMuted],
      p.foreground, p.accent, p.accent, r[prSelectionText], r[prSelectionText],
      r[prDisabled], r[prGlow]]
    for i, key in FuzzelKeys: updates.put("colors", key, bare(colors[i]) & "ff")
    return some(applySettings(raw, baseline, prefIni, updates, reset))
  if file.owner == scopeDock:
    let colors = ["#e8" & bare(p.background), "#e8" & bare(r[prSurface]),
      "#e8" & bare(r[prSurfaceAlt]), string(r[prBorder]), string(r[prAccentHover]),
      string(p.accent), string(r[prAccentHover]), string(r[prGlow]), string(r[prDisabled]),
      string(r[prMuted]), string(r[prBorder])]
    for i, key in DockKeys: updates.put("", key, colors[i])
    return some(applySettings(raw, baseline, prefQt, updates, reset))
  if base == "foot/foot.ini":
    updates.put("main", "initial-color-theme", "dark")
    let original = values(parsePrefs(baseline.get(""), prefIni))
    for section in ["colors-dark", "colors-light"]:
      for i, key in ["foreground", "background", "selection-foreground", "selection-background", "urls"]:
        let colors = [p.foreground, p.background, r[prSelectionText], p.accent, p.accent]
        updates.put(section, key, bare(colors[i]))
      for i in 0 ..< 8:
        updates.put(section, "regular" & $i, bare(p.ansi[i]))
        updates.put(section, "bright" & $i, bare(p.ansi[8 + i]))
      for i, key in ["cursor", "jump-labels", "scrollback-indicator", "search-box-no-match", "search-box-match"]:
        let first = [readableText(r[prGlow]), readableText(r[prAccentHover]),
          p.foreground, readableText(r[prError]), p.foreground]
        let second = [r[prGlow], r[prAccentHover], r[prSurfaceAlt], r[prError], r[prHover]]
        updates.put(section, key, bare(first[i]) & " " & bare(second[i]))
      updates.put(section, "flash", bare(r[prWarning]))
      if section == "colors-light":
        updates.put(section, "alpha", original.getOrDefault(("colors-dark", "alpha"), "1.0"))
    return some(applySettings(raw, baseline, prefIni, updates, reset))
  if base == "kitty/kitty.conf":
    let colors = [p.foreground, p.background, r[prSelectionText], p.accent,
      r[prGlow], readableText(r[prGlow]), r[prAccentHover]]
    for i, key in KittyKeys: updates.put("", key, string(colors[i]))
    for i in 0 ..< 16: updates.put("", "color" & $i, string(p.ansi[i]))
    let states = [r[prGlow], r[prBorder], r[prWarning], r[prSelectionText], p.accent,
      r[prMuted], r[prSurfaceAlt], r[prSurface], p.background]
    for i, key in KittyStateKeys: updates.put("", key, string(states[i]))
    return some(applySettings(raw, baseline, prefSpace, updates, reset))
  if base == "swaylock/config":
    let colors = [bare(p.background), bare(p.background) & "cc",
      bare(r[prSurface]) & "cc", bare(p.accent) & "cc", bare(r[prError]) & "cc",
      bare(p.foreground) & "aa", bare(r[prAccentHover]) & "ff", bare(p.accent) & "ff",
      bare(r[prError]) & "ff", bare(r[prWarning]) & "ff", bare(r[prError]) & "ff",
      "00000000", bare(p.foreground) & "ff", bare(p.foreground) & "ff",
      bare(r[prSelectionText]) & "ff", bare(p.foreground) & "ff"]
    for i, key in SwayKeys: updates.put("", key, colors[i])
    if reset:
      let original = values(parsePrefs(baseline.get(""), prefEquals))
      for key in SwayKeys:
        if not original.hasKey(("", key)): invalid("missing captured Swaylock key")
    return some(applySettings(raw, baseline, prefEquals, updates, reset, requireExisting = true))
  if base in ["gtk-3.0/settings.ini", "gtk-4.0/settings.ini"]:
    updates.put("Settings", "gtk-theme-name", if theme.isSome: theme.get().gtk else: "Adwaita")
    updates.put("Settings", "gtk-application-prefer-dark-theme", if mode == darkMode: "1" else: "0")
    return some(applySettings(raw, baseline, prefIni, updates, reset))
  if base in ["qt5ct/qt5ct.conf", "qt6ct/qt6ct.conf"]:
    if accountHome.len < 2 or accountHome[0] != '/' or accountHome.endsWith("/") or
        accountHome.find('\n') >= 0 or accountHome.find('\r') >= 0:
      invalid("invalid account home for Qt palette")
    let qt5 = base.startsWith("qt5ct/")
    var style = if theme.isSome: QtStyleNames[theme.get().style] else: "Adwaita"
    if qt5 and style == "Breeze": style = "Fusion"
    updates.put("Appearance", "color_scheme_path", accountHome & "/.config/" &
      (if qt5: "qt5ct" else: "qt6ct") & "/colors/labwc-appearance.conf")
    updates.put("Appearance", "custom_palette", "true")
    updates.put("Appearance", "style", style)
    let candidate = applySettings(raw, baseline, prefIni, updates, reset)
    return if reset and baseline.isNone and candidate.strip().len == 0:
             none(string) else: some(candidate)
  if base in ["qt5ct/colors/labwc-appearance.conf", "qt6ct/colors/labwc-appearance.conf"]:
    return if reset: baseline else: some(qtPalette(p, base.startsWith("qt6ct/")))
  if base == "Kvantum/kvantum.kvconfig":
    if theme.isSome and theme.get().kvantum.isNone:
      return if raw.len > 0: some(raw) else: baseline
    updates.put("General", "theme", if theme.isSome: theme.get().kvantum.get() else: "")
    let candidate = applySettings(raw, baseline, prefIni, updates, reset)
    return if reset and baseline.isNone and candidate.strip().len == 0:
             none(string) else: some(candidate)
  if base == "labwc/themerc-override": return some(labwcPalette(raw, baseline, p, reset))
  invalid("unsupported native preset format")
