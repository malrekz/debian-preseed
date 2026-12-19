## Read-only installed theme and asset provider admission.
## Canonical roots are supplied by the future installer-owned runtime
## contract, never taken from user requests or inherited environment.
import std/[json, options, tables, strutils, monotimes, times]
import bounded_json, catalog_data, palette_math, selection, safe_fs

type
  ProviderRoots* = object
    registry*, usr*, share*, localShare*: string
  ProviderFile* = object
    path*: string
    size*: Option[int]
  ProviderPlan* = object
    assets*, plugins*: seq[ProviderFile]

const
  MaxProviderFile = 16 * 1024 * 1024
  MaxProviderBytes = 128 * 1024 * 1024
  ManifestLimits = JsonLimits(bytes: 6 * 1024 * 1024, depth: 10,
    nodes: 200000, members: 24000, stringBytes: 4096)

proc safeRelative(path: string): bool =
  if path.len == 0 or path.len > 4096 or path[0] == '/': return false
  for component in path.split('/'):
    if component.len == 0 or component.len > 255 or component in [".", ".."]:
      return false
    for ch in component:
      if ord(ch) < 32 or ord(ch) == 127: return false
  true

proc safeMultiarch(value: string): bool =
  if value.len < 1 or value.len > 80: return false
  for ch in value:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '_', '+', '-'}: return false
  true

proc providerPlan*(catalog: Catalog; raw, identity: string): ProviderPlan =
  let theme = desktopVariant(catalog, identity)
  let node = strictJson(raw, ManifestLimits)
  if node.kind != JObject or not node.hasKey("schema") or
      not node.hasKey("variants") or not node.hasKey("files") or not node.hasKey("packages"):
    invalid("incomplete installed desktop theme inventory")
  let schema = requireInt(node["schema"], 1, 2)
  let variants = node["variants"]
  if variants.kind != JObject or variants.len != catalog.variantIndex.len:
    invalid("installed variant inventory differs from catalog")
  for name, _ in variants.pairs:
    if not catalog.variantIndex.hasKey(name): invalid("unknown installed variant")
  var directories: seq[string]
  if not theme.identity.id.startsWith("adwaita-"):
    directories.add("themes/" & theme.gtk)
  if theme.kvantum.isSome: directories.add("Kvantum/" & theme.kvantum.get())
  let selected = variants[identity]
  requireArray(selected, directories.len, directories.len)
  for i, directory in directories:
    if requireText(selected[i], 1, 256) != directory:
      invalid("installed desktop theme provider pairing differs")
  let files = node["files"]
  if files.kind != JObject or files.len < 1 or files.len > 24000:
    invalid("invalid installed desktop theme files")
  var selectedPaths = initTable[string, bool]()
  var total = 0
  for path, metadata in files.pairs:
    if not safeRelative(path) or metadata.kind != JObject or not metadata.hasKey("bytes"):
      invalid("invalid installed desktop theme asset descriptor")
    let size = requireInt(metadata["bytes"], 0, MaxProviderFile)
    for directory in directories:
      if path.startsWith(directory & "/"):
        total += size
        if total > MaxProviderBytes: invalid("selected theme asset budget exceeded")
        result.assets.add(ProviderFile(path: path, size: some(size)))
        selectedPaths[path] = true
        break
  if not theme.identity.id.startsWith("adwaita-"):
    for version in ["3.0", "4.0"]:
      if not selectedPaths.hasKey("themes/" & theme.gtk & "/gtk-" & version & "/gtk.css"):
        invalid("selected GTK provider is incomplete")
  if theme.kvantum.isSome:
    let name = theme.kvantum.get()
    for extension in [".kvconfig", ".svg"]:
      if not selectedPaths.hasKey("Kvantum/" & name & "/" & name & extension):
        invalid("selected Kvantum provider is incomplete")
  let packages = node["packages"]
  if packages.kind != JObject or not packages.hasKey("multiarch") or
      not packages.hasKey("plugins") or packages["plugins"].kind != JObject:
    invalid("installed theme has no verified Qt engine inventory")
  let multiarch = requireText(packages["multiarch"], 1, 80)
  if not safeMultiarch(multiarch): invalid("invalid installed multiarch identity")
  let plugin = case theme.style
    of qtKvantum: "libkvantum.so"
    of qtBreeze: "breeze6.so"
    of qtAdwaita, qtAdwaitaDark: "adwaita.so"
  let prefix = "lib/" & multiarch & "/qt6/plugins/"
  for path in [prefix & "styles/" & plugin, prefix & "platformthemes/libqt6ct.so"]:
    var size: Option[int]
    let plugins = packages["plugins"]
    if schema == 2:
      if not plugins.hasKey(path): invalid("selected Qt engine is not installed")
      size = some(requireInt(plugins[path], 0, MaxProviderFile))
    result.plugins.add(ProviderFile(path: path, size: size))

proc checkProviderFiles(tree: var Tree; files: openArray[ProviderFile];
                        deadline: MonoTime) =
  for file in files:
    if getMonoTime() >= deadline: invalid("desktop provider preflight exceeded deadline")
    let actual = tree.probeSize(file.path, MaxProviderFile)
    if actual.isNone or (file.size.isSome and actual != file.size):
      invalid("installed desktop theme asset length changed or provider missing")

proc requireTheme*(catalog: Catalog; roots: ProviderRoots; identity: string) =
  let deadline = getMonoTime() + initDuration(seconds = 15)
  var registry = openTree(roots.registry, 0)
  if registry.read("themes-install-pending.json", 6 * 1024 * 1024).isSome:
    invalid("desktop theme installation retains recovery evidence")
  let manifest = registry.read("themes.json", 6 * 1024 * 1024, exactMode = 0o644)
  if manifest.isNone: invalid("installed desktop theme inventory missing")
  let plan = providerPlan(catalog, manifest.get(), identity)
  var share = openTree(roots.share, 0)
  var usr = openTree(roots.usr, 0)
  checkProviderFiles(share, plan.assets, deadline)
  checkProviderFiles(usr, plan.plugins, deadline)

proc installedAsset*(catalog: Catalog; roots: ProviderRoots; name: string;
                     pointer: bool): string =
  if not knownAsset(catalog, name, pointer):
    invalid("unknown installed appearance asset identity")
  # The catalog validator has already admitted a single safe component.
  for root in [roots.share, roots.localShare]:
    let candidate = root & "/icons/" & name
    try:
      var directory = openTree(candidate, 0)
      directory.close()
      return candidate
    except FsFailure:
      discard
  invalid("selected appearance asset is not safely installed")
