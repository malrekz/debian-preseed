## Whole-preset operation-local snapshot and journal planning.
## No command execution or filesystem publication. The caller supplies
## verified installed defaults, trusted provider roots and fresh images.
import std/[algorithm, options, tables, strutils]
import bounded_json, catalog_data, palette_math, selection, journal,
  registry, snapshot, preset_render, palette_css

type
  NativeImages* = OrderedTable[string, Option[string]]
  ThemePlan* = object
    journal*: Journal
    expected*: NativeImages
    state*: Selection
    affected*: set[SelectionScope]
    dockQuiescence*: bool
    iconCache*: bool
    greeterProfile*: Option[string]

proc selectedNative*(file: NativeFile; change: SelectionChange): bool =
  file.owner in change.affected or
    (scopeIcon in change.affected and iconManaged(file.base)) or
    (scopePointer in change.affected and pointerManaged(file.base))

proc selectedPaths*(defaults: InstalledDefaults; change: SelectionChange): seq[string] =
  for path, _ in defaults.files.pairs:
    if selectedNative(identifyNative(path), change): result.add(path)
  result.sort(proc(a, b: string): int = cmp(a, b))

proc cssTarget(base: string): TargetId =
  for id in low(TargetId) .. high(TargetId):
    if Targets[id].path == base: return id
  invalid("preset stylesheet has no explicit target identity")

proc renderNative*(file: NativeFile; raw: string; baseline: Option[string];
                   p: Palette; theme: Option[ThemeVariant]; mode: ColorMode;
                   reset: bool; accountHome, usrShare: string): Option[string] =
  if file.base.endsWith(".css") and file.base notin ["waybar/style.css", "gtk-4.0/gtk.css"]:
    let selected = if reset: none(Palette) else: some(p)
    return some(renderPaletteCss(cssTarget(file.base), raw, baseline.get(""),
      selected, glow = file.base != "tomat/overlay.css"))
  renderNonCss(file, raw, baseline, p, theme, mode, reset, accountHome, usrShare)

proc prepareTheme*(catalog: Catalog; defaults: InstalledDefaults; previous: Selection;
                   change: SelectionChange; images: NativeImages;
                   stateRaw: Option[string]; oldSettings: Option[Settings];
                   token, accountHome, usrShare: string): ThemePlan =
  validateSelection(catalog, previous)
  validateSelection(catalog, change.state)
  if (scopeTheme in change.affected) != oldSettings.isSome:
    invalid("desktop settings evidence must match the theme request")
  if scopeGreeter in change.affected: invalid("greeter selection crossed user renderer")
  if stateRaw.isSome:
    if parseSelection(catalog, stateRaw.get()) != previous:
      invalid("saved selection differs from operation input")
  elif previous != initialSelection(defaults):
    invalid("missing saved selection does not match installed defaults")
  let paths = selectedPaths(defaults, change)
  if images.len != paths.len: invalid("incomplete preset input inventory")
  result.state = change.state
  result.affected = change.affected
  result.greeterProfile = change.state.profiles[pfGreeter]
  result.expected = initOrderedTable[string, Option[string]]()
  result.journal = Journal(scope: accountTheme, phase: prepared, token: token,
    greeter: change.greeter, oldSettings: oldSettings)
  if oldSettings.isSome:
    result.journal.newSettings = some(selectedSettings(catalog, defaults, change.state))
  var theme: Option[ThemeVariant]
  if change.state.theme.isSome:
    theme = some(desktopVariant(catalog, change.state.theme.get()))
  var paletteCache: array[SelectionScope, Palette]
  var paletteLoaded: set[SelectionScope]
  var inputBytes, journalBytes = 0

  proc imageLength(value: Option[string]): int =
    if value.isSome: value.get().len else: 0

  proc addImage(value: var ThemePlan; path: string; before, after: Option[string]) =
    let size = imageLength(before) + imageLength(after)
    if imageLength(before) > MaxImageBytes or imageLength(after) > MaxImageBytes:
      invalid("preset file image exceeds limit")
    if before != after:
      journalBytes += size
      if journalBytes > MaxJournalImages: invalid("preset recovery image budget exceeded")
      value.journal.images.add(ImagePair(path: path, before: before, after: after))

  for path in paths:
    if not images.hasKey(path): invalid("missing preset source image")
    let before = images[path]
    let baseline = defaults.files[path]
    inputBytes += imageLength(before)
    if inputBytes > MaxSnapshotBytes: invalid("preset source image budget exceeded")
    if imageLength(before) > MaxImageBytes: invalid("preset source file exceeds limit")
    result.expected[path] = before
    let file = identifyNative(path)
    if before.isNone and baseline.isNone and
        (file.base in ["qt5ct/qt5ct.conf", "qt6ct/qt6ct.conf"] or
         (file.base == "labwc/environment" and change.skipAbsentPointerEnvironment)):
      continue
    var raw = before.get(baseline.get(""))
    if scopeIcon in change.affected and iconManaged(file.base):
      raw = renderAsset(catalog, file, raw, change.state.iconTheme, pointer = false)
    if scopePointer in change.affected and pointerManaged(file.base):
      raw = renderAsset(catalog, file, raw, change.state.pointerTheme, pointer = true)
    var after = some(raw)
    if file.owner in change.affected:
      let owner = file.owner
      let chosen = if owner == scopeTheme: change.state.theme
                   else: change.state.profiles[ProfileComponent(ord(owner))]
      if owner notin paletteLoaded:
        if owner == scopeTheme and theme.isSome:
          paletteCache[owner] = nativePalette(theme.get())
        else:
          paletteCache[owner] = if chosen.isSome: profile(catalog, chosen.get())
                                else: catalog.profiles[0]
        paletteLoaded.incl(owner)
      after = renderNative(file, raw, baseline, paletteCache[owner],
        (if owner == scopeTheme: theme else: none(ThemeVariant)),
        change.state.mode, chosen.isNone, accountHome, usrShare)
    addImage(result, path, before, after)
    if file.owner == scopeDock and before != after: result.dockQuiescence = true

  result.expected[UserStatePath] = stateRaw
  # The initial selection must be recorded, but a semantically unchanged
  # saved selection need not be rewritten merely to normalize whitespace.
  let stateAfter = if stateRaw.isSome and previous == change.state: stateRaw
                   else: some(encodeSelection(catalog, change.state))
  addImage(result, UserStatePath, stateRaw, stateAfter)
  result.journal.images.sort(proc(a, b: ImagePair): int = cmp(a.path, b.path))
  result.iconCache = scopeIcon in change.affected and
    (result.journal.images.len > 0 or result.journal.greeter or
     result.journal.oldSettings != result.journal.newSettings)
  validateJournal(result.journal)

proc noChanges*(plan: ThemePlan): bool =
  plan.journal.images.len == 0 and not plan.journal.greeter and
    plan.journal.oldSettings == plan.journal.newSettings

proc prepareGreeterTheme*(catalog: Catalog; defaults: InstalledDefaults;
                          images: array[2, string]; selected: Option[string];
                          token: string; caller: uint32): Journal =
  ## Root receives a catalog identity or reset only, and independently
  ## generates its own images. The greeter is never restarted by this code.
  if caller == 0 or caller == high(uint32): invalid("invalid greeter initiating account")
  let palette = if selected.isSome: some(profile(catalog, selected.get())) else: none(Palette)
  result = Journal(scope: rootGreeter, phase: prepared, token: token,
    caller: caller, greeterKind: greeterTheme)
  for i, name in GreeterNames:
    let after = renderPaletteCss(cssTarget("/etc/greetd/" & name),
      images[i], defaults.greeter[i], palette, glow = true)
    if after != images[i]:
      result.images.add(ImagePair(path: name, before: some(images[i]), after: some(after)))
  result.images.sort(proc(a, b: ImagePair): int = cmp(a.path, b.path))
  validateJournal(result)
