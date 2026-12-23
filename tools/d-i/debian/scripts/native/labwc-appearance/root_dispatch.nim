## Native implementation of the six existing authenticated helper actions.
## This is a callable module, not an installed executable. Runtime roots must
## come from a generated, reviewed installer contract, never CLI/environment.
import std/[options, tables]
import bounded_json, bounded_transport, catalog_data, registry, selection,
  palette_math, providers, installed_data, safe_fs, journal, root_fields,
  root_appearance, wallpaper_plan

type RootRuntime* = object
  providers*: ProviderRoots
  etcRoot*, varLibRoot*: string

type RootAction* = enum
  rootApplyTheme, rootCommit, rootRollback, rootCacheIcons, rootApplyFields,
  rootApplyWallpaper

type RootRequest* = object
  action*: RootAction
  token*, name*: string
  mode*: ColorMode

proc decodeRootArgs*(args: openArray[string]): RootRequest =
  if args.len == 0: invalid("missing greeter operation")
  case args[0]
  of "apply":
    if args.len != 4: invalid("invalid greeter theme arguments")
    result.action = rootApplyTheme
    result.name = args[1]
    result.mode = modeFromName(args[2])
    result.token = args[3]
  of "commit", "rollback", "fields":
    if args.len != 2: invalid("invalid greeter transaction arguments")
    result.action = case args[0]
      of "commit": rootCommit
      of "rollback": rootRollback
      else: rootApplyFields
    result.token = args[1]
  of "cache-icons":
    if args.len != 3: invalid("invalid icon cache arguments")
    result.action = rootCacheIcons
    result.name = args[1]
    result.token = args[2]
  of "wallpaper":
    if args.len != 1: invalid("invalid greeter wallpaper arguments")
    result.action = rootApplyWallpaper
    return
  else: invalid("unknown greeter operation")
  if not validToken(result.token): invalid("invalid greeter transaction token")
  if result.action in {rootApplyTheme, rootCacheIcons}:
    if result.name.len == 0 or result.name.len > 128:
      invalid("invalid greeter selection identity")
    for ch in result.name:
      if ord(ch) < 32 or ord(ch) == 127: invalid("invalid greeter selection identity")

proc dispatchRoot*(roots: RootRuntime; args: openArray[string]) =
  # Parse the pure ABI first; authenticate before reading any payload or
  # opening any root-owned target. Invalid argv never reaches account lookup.
  let request = decodeRootArgs(args)
  let uid = authenticatedCaller()
  var catalog: Catalog
  var defaults: InstalledDefaults
  var reg: Registry
  var sources: array[TargetId, string]
  var selected = none(string)
  var updates: Table[string, string]
  var data: string
  case request.action
  of rootCacheIcons:
    var installed = openTree(roots.providers.registry, 0)
    catalog = installedCatalog(installed)
    let directory = installedAsset(catalog, roots.providers, request.name, pointer = false)
    let response = iconCacheCommand(directory)
    if response.status != 0: invalid("installed icon cache update failed")
    return
  of rootApplyTheme:
    var installed = openTree(roots.providers.registry, 0)
    catalog = installedCatalog(installed)
    if request.name != "reset":
      discard profile(catalog, request.name)
      selected = some(request.name)
    defaults = installedDefaults(installed, catalog)
  of rootApplyFields:
    data = readRequest(0, MaxFieldRequestBytes)
    var installed = openTree(roots.providers.registry, 0)
    reg = installedRegistry(installed)
    updates = decodeRootFields(reg, data)
    sources = installedSources(installed, greeterOnly = true)
  of rootApplyWallpaper:
    data = readRequest(0, MaxWallpaperBytes)
    discard imageSuffix(data)
  of rootCommit, rootRollback: discard
  # The root lock and journal names are shared with the Python implementation.
  var parent = openTree(roots.varLibRoot, 0)
  parent.mkdir("labwc-appearance")
  var state = openTree(roots.varLibRoot & "/labwc-appearance", 0, privateRoot = true)
  var lease = state.lock(RootLockPath)
  var config = openTree(roots.etcRoot & "/greetd", 0)
  case request.action
  of rootApplyTheme:
    prepareRootTheme(catalog, defaults, state, config, lease, selected, request.token, uid)
  of rootApplyFields:
    prepareRootFields(reg, state, config, lease, sources, updates, request.token, uid)
  of rootCommit, rootRollback:
    finalizeRootGreeter(state, config, lease, request.token, uid, request.action == rootCommit)
  of rootApplyWallpaper:
    publishWallpaper(state, config, lease, roots.etcRoot & "/greetd", data)
  of rootCacheIcons: invalid("icon cache operation crossed dispatcher scope")
