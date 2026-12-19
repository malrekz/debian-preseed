## Read-only trusted documentation capability. No writes or arbitrary paths.
import std/options
import safe_fs
import bounded_json
import content, contract, manifest

type
  AssetReader* = object
    tree: Tree
    charged: int
    manifest: Manifest
  GuideRead* = object
    guide*: Guide
    raw*: string

proc openAssets*(root: string): AssetReader =
  result.tree = openTree(root, 0)
  let raw = result.tree.read("manifest.json", MaxManifestBytes, nonExecutable = true)
  if raw.isNone: invalid("documentation manifest unavailable")
  result.manifest = parseManifest(raw.get())

proc readCatalog*(reader: var AssetReader): tuple[catalog: Catalog, raw: string] =
  let raw = reader.tree.read("catalog.json", MaxCatalogBytes, nonExecutable = true)
  if raw.isNone: invalid("documentation catalog unavailable")
  result.raw = raw.get()
  reader.charged.chargeLibrary(result.raw.len)
  if not reader.manifest.verify("catalog.json", result.raw): invalid("catalog generation mismatch")
  result.catalog = parseCatalog(result.raw)
  reader.manifest.verifyClosure(result.catalog)

proc readGuide*(reader: var AssetReader; topic: Topic): GuideRead =
  if not validTopic(topic.id) or topic.file != "articles/" & topic.id & ".json":
    return GuideRead(guide: Guide(status: guideInvalid))
  try:
    let raw = reader.tree.read(topic.file, MaxArticleBytes, nonExecutable = true)
    if raw.isNone: return GuideRead(guide: Guide(status: guideMissing))
    result.raw = raw.get()
  except FsFailure:
    return GuideRead(guide: Guide(status: guideInvalid))
  # Aggregate failure is a library-level error, not a way to admit only a
  # prefix of an oversized generation. Charge even malformed guides.
  reader.charged.chargeLibrary(result.raw.len)
  if not reader.manifest.verify(topic.file, result.raw):
    return GuideRead(guide: Guide(status: guideInvalid))
  try:
    result.guide = parseGuide(result.raw)
  except UnsupportedGuide:
    result.guide = Guide(status: guideUnsupported)
  except DataError:
    result.guide = Guide(status: guideInvalid)

proc sameCatalog*(reader: var AssetReader; admitted: string): bool =
  let current = reader.tree.read("catalog.json", MaxCatalogBytes, nonExecutable = true)
  let manifestRaw = reader.tree.read("manifest.json", MaxManifestBytes, nonExecutable = true)
  current.isSome and current.get() == admitted and manifestRaw.isSome and
    parseManifest(manifestRaw.get()).generation == reader.manifest.generation

proc readTheme*(reader: var AssetReader): string =
  let raw = reader.tree.read("theme.json", 16 * 1024, nonExecutable = true)
  if raw.isSome and reader.manifest.verify("theme.json", raw.get()):
    reader.charged.chargeLibrary(raw.get().len)
    return raw.get()
