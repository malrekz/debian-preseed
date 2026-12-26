## Staged disposable-guest fixture; no installed target or real session effects.
import std/[json, options, os, strutils, tables]
import bounded_json, catalog_data, palette_math, selection, journal, prefs,
  preset_render, palette_css, registry, theme_plan, wallpaper_plan,
  sha256_identity, root_dispatch, installed_data, session_ops, coordinator, preview,
  menu_model, providers

const Token = "0123456789abcdef0123456789abcdef"

template rejects(body: untyped) =
  block:
    var rejected = false
    try:
      body
    except DataError:
      rejected = true
    doAssert rejected

proc target(path: string): TargetId =
  for id in low(TargetId) .. high(TargetId):
    if Targets[id].path == path: return id
  invalid("missing fixture target")

proc defaultsFixture(catalog: Catalog): InstalledDefaults =
  let node = newJObject()
  node["schema"] = newJInt(3)
  node["mode"] = newJString("dark")
  node["icon_theme"] = newJString(catalog.icons[0].variants[0])
  node["pointer_theme"] = newJString(catalog.pointers[0].variants[0])
  node["settings"] = %* {"color-scheme": "'prefer-dark'", "gtk-theme": "'Adwaita-dark'"}
  let files = newJObject()
  for name in LegacyNativeFiles:
    let path = ".config/" & name
    files[path] = if optionalBase(path): newJNull() else: newJString("")
  node["files"] = files
  node["greeter"] = %* {"gtkgreet.css": "window { color: #112233; }\n",
    "gtkgreet-power.css": "window { color: #112233; }\n"}
  result = loadDefaults(catalog, $node)
  doAssert result.files.len == LegacyNativeFiles.len
  node["files"]["../../unowned"] = newJString("")
  rejects:
    discard loadDefaults(catalog, $node)

proc paletteFixtures(catalog: Catalog; defaults: InstalledDefaults) =
  doAssert string(mix(Rgb("#000000"), Rgb("#010305"), 0.5)) == "#000202"
  doAssert string(readableText(Rgb("#000000"))) == "#ffffff"
  doAssert string(readableText(Rgb("#ffffff"))) == "#111111"
  rejects:
    discard mix(Rgb("#000000"), Rgb("#ffffff"), 2.0)
  let initial = initialSelection(defaults)
  doAssert parseSelection(catalog, encodeSelection(catalog, initial)) == initial
  let incomplete = parseJson(encodeSelection(catalog, initial))
  incomplete["profiles"].delete("tomat")
  rejects:
    discard parseSelection(catalog, $incomplete)
  for entry in catalog.profiles:
    for component in ProfileComponent:
      let change = selectAppearance(catalog, defaults, initial,
        ["apply", ProfileNames[component], entry.identity.id])
      doAssert change.state.profiles[component] == some(entry.identity.id)
      doAssert change.greeter == (component == pfGreeter)
      let restored = selectAppearance(catalog, defaults, change.state,
        ["reset", ProfileNames[component]])
      doAssert restored.state == initial
  var variants = 0
  for family in catalog.families:
    for theme in family.variants:
      inc variants
      let p = nativePalette(theme)
      doAssert string(p.background) == string(theme.background)
      doAssert string(p.ansi[4]) == string(theme.accent)
      for role in PaletteRole: discard channels(p.roles[role])
      for qt6 in [false, true]:
        let ini = qtPalette(p, qt6)
        var groups = 0
        for line in ini.splitLines():
          if not line.endsWith("]") and line.len > 0:
            inc groups
            let values = line.split('=', maxsplit = 1)[1].split(", ")
            doAssert values.len == (if qt6: 22 else: 21)
            for value in values:
              doAssert value.len == 9 and value.startsWith("#ff")
        doAssert groups == 3
      let change = selectAppearance(catalog, defaults, initial, ["theme", theme.identity.id])
      doAssert change.state.theme == some(theme.identity.id)
      doAssert (change.state.mode == darkMode) == theme.dark
      doAssert parseSelection(catalog, encodeSelection(catalog, change.state)) == change.state
      doAssert selectAppearance(catalog, defaults, change.state, ["reset", "all"]).state == initial
  doAssert variants == 50
  for group in catalog.icons:
    for name in group.variants:
      let change = selectAppearance(catalog, defaults, initial, ["apply", "icon", name])
      doAssert change.state.iconTheme == name
      doAssert selectAppearance(catalog, defaults, change.state, ["reset", "icon"]).state == initial
  for group in catalog.pointers:
    for name in group.variants:
      let change = selectAppearance(catalog, defaults, initial, ["apply", "pointer", name])
      doAssert change.state.pointerTheme == name
      doAssert selectAppearance(catalog, defaults, change.state, ["reset", "pointer"]).state == initial
  rejects:
    discard selectAppearance(catalog, defaults, initial, ["apply", "icon", "../outside"])

proc renderFixtures(catalog: Catalog; defaults: InstalledDefaults) =
  let p = profile(catalog, "midnight-slate")
  let base = "[main]\r\nfont=monospace\r\n[colors]\r\nbackground=123456ff\r\n"
  let file = identifyNative(".config/fuzzel/base.ini")
  let candidate = renderNative(file, base, some(base), p, none(ThemeVariant),
    darkMode, false, "/home/fixture", "/usr/share").get()
  doAssert candidate.startsWith("[main]\r\nfont=monospace\r\n")
  doAssert values(parsePrefs(candidate, prefIni))[("colors", "background")] == bare(p.background) & "ff"
  doAssert renderNative(file, candidate, some(base), p, none(ThemeVariant),
    darkMode, false, "/home/fixture", "/usr/share").get() == candidate
  let reset = renderNative(file, candidate, some(base), p, none(ThemeVariant),
    darkMode, true, "/home/fixture", "/usr/share").get()
  doAssert reset == base
  rejects:
    discard parsePrefs("[main]\nfont=a\nfont=b\n", prefIni)
  let kitty = "map ctrl+a first\nmap ctrl+b second\nsymbol_map U+E000 Font A\nsymbol_map U+E001 Font B\nforeground #123456\n"
  var kittyUpdates = initPrefs()
  kittyUpdates.put("", "foreground", "#abcdef")
  let kittyDoc = parsePrefs(kitty, prefSpace)
  doAssert editPrefs(kittyDoc, kittyUpdates) ==
    kitty.replace("foreground #123456", "foreground #abcdef")
  rejects:
    discard parsePrefs("foreground #123456\nforeground #abcdef\n", prefSpace)
  kittyUpdates.put("", "map", "ctrl+c third")
  rejects:
    discard editPrefs(kittyDoc, kittyUpdates)
  let qt = "[General]\nbackgroundColor=#112233\n[Other]\nkeep=yes\n"
  var updates = initPrefs()
  updates.put("", "backgroundColor", "#445566")
  updates.put("", "activeIndicatorColor", "#778899")
  let dock = editPrefs(parsePrefs(qt, prefQt), updates)
  doAssert values(parsePrefs(dock, prefQt))[("", "activeIndicatorColor")] == "#778899"
  doAssert dock.endsWith("[Other]\nkeep=yes\n")

  let stylesheet = "/* retained */\nwindow { color: #123456; padding: 5px; }\n" &
    "button:hover { background-color: rgba(1, 2, 3, 0.5); color: #abcdef; }\n"
  let id = target("waybar/style/gtk.css")
  let styled = renderPaletteCss(id, stylesheet, stylesheet, some(p), glow = true)
  doAssert styled.contains("/* retained */") and styled.contains("padding: 5px;")
  doAssert styled.contains(", 0.5)") and styled.count(GlowStart) == 1
  doAssert renderPaletteCss(id, styled, stylesheet, some(p), glow = true) == styled
  doAssert renderPaletteCss(id, styled, stylesheet, none(Palette), glow = false) == stylesheet

  # Waybar presets recolor 4-edge animation keyframes with distinct palette hues
  # and toggle animation-name according to each preset's hover animation mode.
  var seenModes: set[WaybarHoverAnimation]
  for entry in catalog.profiles:
    seenModes.incl(entry.waybarHoverAnimation)
  doAssert seenModes == {whaNone, whaStatus, whaAll}
  let pStatus = profile(catalog, "midnight-slate")
  let pAll = profile(catalog, "aurora-violet")
  let pNone = profile(catalog, "inkstone")
  doAssert pStatus.waybarHoverAnimation == whaStatus
  doAssert pAll.waybarHoverAnimation == whaAll
  doAssert pNone.waybarHoverAnimation == whaNone
  let kfCss = "@keyframes waybar-button-outline-cycle {\n" &
    "  0% {\n" &
    "    box-shadow: inset 2px 0 0 0 rgba(255, 104, 196, 0.99),\n" &
    "                inset 0 2px 0 0 rgba(87, 213, 255, 0.99),\n" &
    "                inset -2px 0 0 0 rgba(255, 205, 92, 0.99),\n" &
    "                inset 0 -2px 0 0 rgba(145, 117, 255, 0.99);\n" &
    "  }\n" &
    "  25% {\n" &
    "    box-shadow: inset 2px 0 0 0 rgba(87, 213, 255, 0.99),\n" &
    "                inset 0 2px 0 0 rgba(255, 205, 92, 0.99),\n" &
    "                inset -2px 0 0 0 rgba(145, 117, 255, 0.99),\n" &
    "                inset 0 -2px 0 0 rgba(255, 104, 196, 0.99);\n" &
    "  }\n" &
    "}\n"
  let commonId = target("waybar/style-common.css")
  let kfStyled = renderPaletteCss(commonId, kfCss, kfCss, some(pAll), glow = true)
  let anim = animationColors(pAll)
  for shade in anim:
    let rgb = channels(shade)
    doAssert kfStyled.contains("rgba(" & $rgb[0] & ", " & $rgb[1] & ", " & $rgb[2] & ", 0.99)")
  doAssert renderPaletteCss(commonId, kfStyled, kfCss, some(pAll), glow = true) == kfStyled
  doAssert renderPaletteCss(commonId, kfStyled, kfCss, none(Palette), glow = false) == kfCss

  let menuCss = "box:hover > #custom-launcher, #custom-launcher:hover {\n" &
    "  background: rgba(70, 40, 112, 0.65);\n" &
    "  animation-name: none;\n" &
    "}\n" &
    "box:hover > #custom-launcher.active, #custom-launcher.active:hover, #custom-launcher.active {\n" &
    "  background: rgba(70, 40, 112, 0.65);\n" &
    "  animation-name: none;\n" &
    "}\n"
  let menuId = target("waybar/style/menu.css")
  let menuAll = renderPaletteCss(menuId, menuCss, menuCss, some(pAll), glow = true)
  doAssert menuAll.contains("animation-name: waybar-active-outline-cycle;")
  doAssert menuAll.contains("animation-name: waybar-button-outline-cycle;")
  doAssert renderPaletteCss(menuId, menuAll, menuCss, some(pAll), glow = true) == menuAll
  let menuStatus = renderPaletteCss(menuId, menuAll, menuCss, some(pStatus), glow = true)
  doAssert menuStatus.count("animation-name: none;") == 2
  doAssert renderPaletteCss(menuId, menuAll, menuCss, none(Palette), glow = false) == menuCss

  let activeKfCss = "@keyframes waybar-active-outline-cycle {\n" &
    "  0% {\n" &
    "    box-shadow: inset 2px 0 0 0 rgba(167, 139, 250, 0.99),\n" &
    "                inset 0 2px 0 0 rgba(56, 239, 219, 0.99),\n" &
    "                inset -2px 0 0 0 rgba(110, 231, 183, 0.99),\n" &
    "                inset 0 -2px 0 0 rgba(251, 191, 36, 0.99);\n" &
    "  }\n" &
    "}\n"
  let activeKfStyled = renderPaletteCss(commonId, activeKfCss, activeKfCss, some(pAll), glow = true)
  for shade in activeAnimationColors(pAll):
    let rgb = channels(shade)
    doAssert activeKfStyled.contains("rgba(" & $rgb[0] & ", " & $rgb[1] & ", " & $rgb[2] & ", 0.99)")
  doAssert renderPaletteCss(commonId, activeKfStyled, activeKfCss, none(Palette), glow = false) == activeKfCss

  let cpuCss = "#cpu:hover, #cpu:active {\n" &
    "  animation-name: waybar-status-outline-cycle;\n" &
    "}\n"
  let cpuId = target("waybar/style/cpu.css")
  let cpuAll = renderPaletteCss(cpuId, cpuCss, cpuCss, some(pAll), glow = true)
  doAssert cpuAll.contains("animation-name: waybar-status-outline-cycle;")
  doAssert waybarTargetActiveAnimation(cpuId, whaAll) == ""
  doAssert renderPaletteCss(cpuId, cpuAll, cpuCss, none(Palette), glow = false) == cpuCss

  let systemCss = "#quick-controls:hover #custom-system,\n" &
    "#quick-controls.expanded #custom-system {\n" &
    "  animation-name: none;\n" &
    "}\n" &
    "#quick-controls box:hover > #custom-system, #quick-controls #custom-system:hover {\n" &
    "  animation-name: none;\n" &
    "}\n" &
    "#quick-controls.expanded box:hover > #custom-system, #quick-controls.expanded #custom-system {\n" &
    "  animation-name: none;\n" &
    "}\n"
  let systemId = target("waybar/style/system.css")
  let systemAll = renderPaletteCss(systemId, systemCss, systemCss, some(pAll), glow = true)
  doAssert systemAll.count("animation-name: waybar-active-outline-cycle;") == 2
  doAssert systemAll.count("animation-name: waybar-button-outline-cycle;") == 1
  doAssert renderPaletteCss(systemId, systemAll, systemCss, none(Palette), glow = false) == systemCss

  let audioCss = "#pulseaudio:hover, #pulseaudio:active {\n" &
    "  background: rgba(27, 48, 67, 0.98);\n" &
    "  animation-name: waybar-status-outline-cycle;\n" &
    "}\n"
  let audioId = target("waybar/style/audio.css")
  let audioNone = renderPaletteCss(audioId, audioCss, audioCss, some(pNone), glow = true)
  doAssert audioNone.contains("animation-name: none;")
  doAssert renderPaletteCss(audioId, audioNone, audioCss, some(pStatus), glow = true).contains("animation-name: waybar-status-outline-cycle;")
  doAssert renderPaletteCss(audioId, audioNone, audioCss, none(Palette), glow = false) == audioCss

  let clockCss = "window#waybar.internal #clock:hover, window#waybar.internal #clock:active {\n" &
    "  box-shadow: inset 0 0 0 2px rgba(190, 148, 247, 0.96);\n" &
    "  animation-name: waybar-clock-outline-cycle;\n" &
    "}\n"
  let clockId = target("waybar/style/clock.css")
  let clockNone = renderPaletteCss(clockId, clockCss, clockCss, some(pNone), glow = true)
  doAssert clockNone.contains("animation-name: none;")
  doAssert renderPaletteCss(clockId, clockNone, clockCss, some(pAll), glow = true).contains("animation-name: waybar-clock-outline-cycle;")
  doAssert renderPaletteCss(clockId, clockNone, clockCss, none(Palette), glow = false) == clockCss

  let taskviewCss = "box:hover > #custom-window-switcher, #custom-window-switcher:hover {\n" &
    "  background: rgba(66, 39, 108, 0.98);\n" &
    "  animation-name: none;\n" &
    "}\n"
  let taskviewId = target("waybar/style/taskview.css")
  let tvAll = renderPaletteCss(taskviewId, taskviewCss, taskviewCss, some(pAll), glow = true)
  doAssert tvAll.contains("animation-name: waybar-button-outline-cycle;")
  doAssert renderPaletteCss(taskviewId, tvAll, taskviewCss, none(Palette), glow = false) == taskviewCss

  # A small independent expected-image inventory tests the planner contract;
  # the production loader still insists on the complete captured inventory.
  var captured = defaults
  captured.files = initOrderedTable[string, Option[string]]()
  captured.files[file.path] = some(base)
  var images = initOrderedTable[string, Option[string]]()
  images[file.path] = some(base)
  let old = initialSelection(captured)
  let change = selectAppearance(catalog, captured, old, ["apply", "fuzzel", p.identity.id])
  let plan = prepareTheme(catalog, captured, old, change, images, none(string),
    none(Settings), Token, "/home/fixture", "/usr/share")
  doAssert plan.expected.len == 2 and plan.journal.images.len == 2
  doAssert not plan.dockQuiescence and not plan.journal.greeter
  doAssert parseJournal(encodeJournal(plan.journal), accountTheme).images == plan.journal.images
  images[file.path] = some(candidate)
  let stateRaw = some(encodeSelection(catalog, plan.state))
  let noop = prepareTheme(catalog, captured, plan.state, change, images, stateRaw,
    none(Settings), Token, "/home/fixture", "/usr/share")
  doAssert noop.noChanges()
  let greeter = prepareGreeterTheme(catalog, defaults, defaults.greeter,
    some(p.identity.id), Token, 1000)
  doAssert greeter.scope == rootGreeter and greeter.caller == 1000
  doAssert greeter.images.len == 2

proc wallpaperFixtures() =
  doAssert sha256Hex("") == "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"
  doAssert sha256Hex("abc") == "ba7816bf8f01cfea414140de5dae2223b00361a396177a9cb410ff61f20015ad"
  doAssert sha256Hex(repeat("a", 1000000)) ==
    "cdc76e5c9914fb9281a1c7e284d73e67f1809a48a497200e046d39ccc7112cd0"
  let data = "\x89PNG\r\n\x1a\nfixture"
  let name = wallpaperName(data)
  doAssert assetName(name) and name.endsWith(".png")
  doAssert not assetName("../" & name)
  let raw = "/* retained */\nwindow { color: #123456; background-image: none; background: #112233; }\n"
  let styled = renderWallpaper(raw, "/etc/greetd", name)
  doAssert styled.contains("color: #123456;") and styled.contains("background: #112233;")
  doAssert styled.count("background-image:") == 1
  doAssert currentWallpaper(styled, "/etc/greetd") == some(name)
  doAssert renderWallpaper(styled, "/etc/greetd", name) == styled
  doAssert currentWallpaper(renderWallpaper("", "/etc/greetd", name), "/etc/greetd") == some(name)
  rejects:
    discard wallpaperName("not an image")
  rejects:
    discard renderWallpaper(raw, "/etc/../greetd", name)

proc menuFixtures(catalog: Catalog) =
  var icons = initTable[string, string]()
  icons["Fuzzel Themes"] = "system-search"
  doAssert menuRows(["Fuzzel Themes", "Back"], icons) ==
    "Fuzzel Themes\0icon\x1fsystem-search\nBack\n"
  doAssert selectedLabel(["Back"], "Back\n", 0) == some("Back")
  doAssert selectedLabel(["Back"], "Back\n", 1).isNone
  for status in [3, 130]:
    var cancelled = false
    try: discard selectedLabel(["Back"], "Back\n", status)
    except MenuCancelled: cancelled = true
    doAssert cancelled
  rejects:
    discard selectedLabel(["Back"], "Other\n", 0)
  rejects:
    discard selectedLabel(["Back"], "Back\n", 2)
  rejects:
    discard menuRows(["Back", "Back"], icons)

  let choices = @["Fuzzel Themes", catalog.profiles[0].identity.label, "Cancel",
    catalog.profiles[1].identity.label, "Apply", "Back", "Back"]
  var prompts: seq[string]
  var applied: seq[seq[string]]
  var reports: seq[string]
  var next = 0
  var ops: MenuOps
  ops.choose = proc(labels: seq[string]; prompt: string): Option[string] =
    doAssert next < choices.len and choices[next] in labels
    prompts.add(prompt)
    result = some(choices[next])
    inc next
  ops.apply = proc(args: seq[string]): seq[string] =
    applied.add(args)
    @[]
  ops.help = proc() = discard
  ops.available = proc(name: string; pointer: bool): bool = true
  ops.report = proc(message: string; error: bool) =
    doAssert not error
    reports.add(message)
  runMenu(catalog, ops)
  doAssert next == choices.len
  doAssert applied == @[@["apply", "fuzzel", catalog.profiles[1].identity.id]]
  doAssert prompts == @["Desktop Appearance", "Fuzzel Themes",
    "Apply native appearance", "Fuzzel Themes", "Apply native appearance",
    "Fuzzel Themes", "Desktop Appearance"]
  doAssert reports == @["Appearance applied."]

proc providerFixtures(catalog: Catalog) =
  let theme = desktopVariant(catalog, "arc-dark")
  doAssert theme.kvantum.isSome
  let gtk = "themes/" & theme.gtk
  let qt = "Kvantum/" & theme.kvantum.get()
  let qtName = theme.kvantum.get()
  let assets = [gtk & "/gtk-3.0/gtk.css", gtk & "/gtk-4.0/gtk.css",
    qt & "/" & qtName & ".kvconfig", qt & "/" & qtName & ".svg"]
  let plugins = ["lib/fixture-linux-gnu/qt6/plugins/styles/libkvantum.so",
    "lib/fixture-linux-gnu/qt6/plugins/platformthemes/libqt6ct.so"]
  var manifest = newJObject()
  manifest["schema"] = %2
  manifest["variants"] = newJObject()
  for family in catalog.families:
    for variant in family.variants:
      manifest["variants"][variant.identity.id] = newJArray()
  manifest["variants"]["arc-dark"] = %(@[gtk, qt])
  manifest["files"] = newJObject()
  for path in assets:
    manifest["files"][path] = %* {"bytes": 17}
  # Unrelated providers must not enter the selected file plan.
  manifest["files"]["themes/other/gtk-4.0/gtk.css"] = %* {"bytes": 42}
  manifest["packages"] = newJObject()
  manifest["packages"]["multiarch"] = %"fixture-linux-gnu"
  manifest["packages"]["plugins"] = newJObject()
  for path in plugins:
    manifest["packages"]["plugins"][path] = %11
  let plan = providerPlan(catalog, $manifest, "arc-dark")
  doAssert plan.assets.len == assets.len and plan.plugins.len == plugins.len
  for i, file in plan.assets:
    doAssert file.path == assets[i] and file.size == some(17)
  for i, file in plan.plugins:
    doAssert file.path == plugins[i] and file.size == some(11)
  manifest["files"][assets[0]] = %* {"bytes": -1}
  rejects:
    discard providerPlan(catalog, $manifest, "arc-dark")
  manifest["files"][assets[0]] = %* {"bytes": 17}
  manifest["variants"]["arc-dark"] = %(@[qt, gtk])
  rejects:
    discard providerPlan(catalog, $manifest, "arc-dark")
  manifest["variants"]["arc-dark"] = %(@[gtk, qt])
  manifest["packages"]["plugins"] = newJObject()
  rejects:
    discard providerPlan(catalog, $manifest, "arc-dark")

proc dispatcherFixtures() =
  doAssert decodeRootArgs(["apply", "midnight-slate", "dark", Token]).action == rootApplyTheme
  doAssert decodeRootArgs(["commit", Token]).action == rootCommit
  doAssert decodeRootArgs(["rollback", Token]).action == rootRollback
  doAssert decodeRootArgs(["fields", Token]).action == rootApplyFields
  doAssert decodeRootArgs(["cache-icons", "fixture", Token]).action == rootCacheIcons
  doAssert decodeRootArgs(["wallpaper"]).action == rootApplyWallpaper
  rejects:
    discard decodeRootArgs(["fields", "invalid"])
  rejects:
    discard decodeRootArgs(["wallpaper", "/untrusted/path"])
  rejects:
    discard decodeRootArgs(["apply", "reset", "invalid", Token])
  doAssert anchorName(target("/etc/greetd/gtkgreet.css")) == "etc/greetd/gtkgreet.css"
  var pack = AnchorHeader
  for id in low(TargetId) .. high(TargetId):
    pack.add(anchorName(id) & "\t666978747572650a\n")
  let decoded = parseAnchorPack(pack)
  let rootOnly = parseAnchorPack(pack, greeterOnly = true)
  for id in low(TargetId) .. high(TargetId):
    doAssert decoded[id] == "fixture\n"
    doAssert rootOnly[id] == (if Targets[id].privileged: "fixture\n" else: "")
  rejects:
    discard parseAnchorPack(pack & "unowned\t00\n")
  rejects:
    discard parseAnchorPack(pack.replace("666978747572650a", "666978747572650A"))

when isMainModule:
  if paramCount() != 0: quit(64)
  let catalog = loadCatalog(readFile("catalog.json"))
  let defaults = defaultsFixture(catalog)
  paletteFixtures(catalog, defaults)
  renderFixtures(catalog, defaults)
  wallpaperFixtures()
  menuFixtures(catalog)
  providerFixtures(catalog)
  dispatcherFixtures()
