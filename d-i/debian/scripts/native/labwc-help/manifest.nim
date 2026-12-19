## Manifest is generated from rendered bytes, not source templates. SHA-256
## binds byte identity inside the authenticated installer generation; it is
## not a substitute for installer authentication or descriptor admission.
import std/[json, tables, strutils]
import bounded_json
import sha256_identity
import contract, content

const
  MaxManifestBytes* = 64 * 1024
  ManifestLimits = JsonLimits(bytes: MaxManifestBytes, depth: 6,
    nodes: 4096, members: 258, stringBytes: 256)
type
  AssetIdentity* = object
    size*: int
    digest*: string
  Manifest* = object
    generation*: string
    entries: Table[string, AssetIdentity]

func validDigest(value: string): bool =
  if value.len != 64: return false
  for ch in value:
    if ch notin {'0'..'9', 'a'..'f'}: return false
  true

func validAssetPath(path: string): bool =
  if path in ["catalog.json", "theme.json"]: return true
  if not path.startsWith("articles/") or not path.endsWith(".json") or path.len <= 14:
    return false
  validTopic(path[9..<path.len-5])

proc parseManifest*(raw: string): Manifest =
  let data = strictJson(raw, ManifestLimits)
  exactKeys(data, ["version", "files"])
  discard requireInt(data["version"], 1, 1)
  requireArray(data["files"], 3, 258)
  result.entries = initTable[string, AssetIdentity]()
  var total = 0
  var previous = ""
  for item in data["files"]:
    exactKeys(item, ["path", "size", "sha256"])
    let path = requireText(item["path"], 1, 128)
    let digest = requireText(item["sha256"], 64, 64)
    if not validAssetPath(path) or not validDigest(digest) or path <= previous:
      invalid("invalid manifest path, digest or ordering")
    previous = path
    let limit = if path == "catalog.json": MaxCatalogBytes
      elif path == "theme.json": 16 * 1024 else: MaxArticleBytes
    let size = requireInt(item["size"], 1, limit)
    total.chargeLibrary(size)
    result.entries[path] = AssetIdentity(size: size, digest: digest)
  if "catalog.json" notin result.entries or "theme.json" notin result.entries:
    invalid("incomplete documentation manifest")
  result.generation = sha256Hex(raw)

proc verify*(manifest: Manifest; path, raw: string): bool =
  if path notin manifest.entries: return false
  let expected = manifest.entries[path]
  raw.len == expected.size and sha256Hex(raw) == expected.digest

proc verifyClosure*(manifest: Manifest; catalog: Catalog) =
  if manifest.entries.len != catalog.topics.len + 2:
    invalid("manifest/catalog size mismatch")
  for topic in catalog.topics:
    if topic.file notin manifest.entries: invalid("manifest missing guide")
