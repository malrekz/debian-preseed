## Authenticated privileged theme and wallpaper effects.
## Callers hold the existing root greeter lock; no untrusted paths or CSS.
import std/[options, strutils]
import bounded_json, catalog_data, selection, theme_plan, journal, safe_fs,
  effects, wallpaper_plan

proc readStyles(config: var Tree): array[2, string] =
  for i, name in GreeterNames:
    let data = config.read(name, MaxImageBytes, exactMode = 0o644)
    if data.isNone: invalid("required greeter stylesheet is missing")
    result[i] = data.get()

proc prepareRootTheme*(catalog: Catalog; defaults: InstalledDefaults;
                       state, config: var Tree; lease: var Lease;
                       selected: Option[string]; token: string; caller: uint32) =
  state.verifyFor(lease, RootLockPath)
  let previous = rootPending(state)
  let value = prepareGreeterTheme(catalog, defaults, readStyles(config),
    selected, token, caller)
  if previous.isSome:
    let pending = previous.get().journal
    if pending.scope != rootGreeter or pending.greeterKind != greeterTheme or
        pending.token != token or pending.caller != caller:
      invalid("another authenticated greeter operation requires recovery")
    checkImages(config, pending, true)
    if value.images.len != 0:
      invalid("greeter retry differs from the prepared theme")
    return
  let pending = beginJournal(state, lease, value)
  try:
    applyRootImages(state, config, lease, pending)
  except CatchableError:
    rollbackRootImages(state, config, lease, pending)
    finishRoot(state, config, lease, pending, false)
    raise

proc publishWallpaper*(state, config: var Tree; lease: var Lease;
                        configRoot, data: string) =
  ## Validate input and construct candidate before removing anything.
  ## Existing CSS stays usable while immutable assets are staged.
  state.verifyFor(lease, RootLockPath)
  let name = wallpaperName(data)
  let previous = rootPending(state)
  if previous.isSome:
    let pending = previous.get()
    if pending.journal.scope != rootWallpaper:
      invalid("finish the pending greeter appearance transaction first")
    let commitDecision = pending.journal.phase == committed
    if not commitDecision: rollbackRootImages(state, config, lease, pending)
    finishRoot(state, config, lease, pending, commitDecision)
  let before = readStyles(config)
  let candidate = renderWallpaper(before[0], configRoot, name)
  let references = before[0] & "\n" & before[1]
  # Inventory the entire directory before pruning. Only managed immutable
  # leaves absent from both stylesheets are eligible. Bound read/cleanup work
  # and never remove the incoming image, even if currently unreferenced.
  const PruneBudget = 128 * 1024 * 1024
  var obsolete: seq[tuple[name: string, size: int]]
  var bytes = 0
  for leaf in config.listLeaves():
    if leaf == name or not assetName(leaf) or leaf in references: continue
    let size = config.probeSize(leaf, MaxWallpaperBytes)
    if size.isNone: invalid("wallpaper inventory changed")
    bytes += size.get()
    if bytes > PruneBudget: invalid("wallpaper cleanup exceeds byte budget")
    obsolete.add((name: leaf, size: size.get()))
  let existing = config.read(name, MaxWallpaperBytes, exactMode = 0o644)
  if existing.isSome and existing.get() != data:
    invalid("greeter wallpaper asset does not match content identity")
  if readStyles(config) != before: invalid("greeter styles changed before cleanup")
  for item in obsolete:
    state.verifyFor(lease, RootLockPath)
    let old = config.read(item.name, item.size, exactMode = 0o644)
    if old.isNone or old.get().len != item.size: invalid("wallpaper inventory changed")
    config.replaceExpected(item.name, old, none(string), mode = 0o644, preserveMode = false)
  if existing.isNone:
    config.replaceExpected(name, none(string), some(data), mode = 0o644, preserveMode = false)
  if config.read(name, MaxWallpaperBytes, exactMode = 0o644) != some(data):
    invalid("wallpaper publication readback differs")
  if readStyles(config) != before: invalid("greeter styles changed during publication")
  if before[0] == candidate: return
  let value = Journal(scope: rootWallpaper, phase: prepared, token: randomToken(),
    images: @[ImagePair(path: GreeterNames[0], before: some(before[0]), after: some(candidate))])
  let pending = beginJournal(state, lease, value)
  try:
    applyRootImages(state, config, lease, pending)
    checkImages(config, value, true)
  except CatchableError:
    rollbackRootImages(state, config, lease, pending)
    finishRoot(state, config, lease, pending, false)
    raise
  # An ambiguous journal removal is not permission to roll the CSS back.
  finishRoot(state, config, lease, pending, true)
