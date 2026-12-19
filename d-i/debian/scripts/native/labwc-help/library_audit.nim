## Shared headless release admission. The installer-only executable emits
## a manifest; the installed ELF's root-only verification checks that release.
## Reuse the exact native validators, trusted descriptor I/O and markup parser.
import std/[json, options, sets, algorithm, strutils]
when isMainModule:
  import std/os
import posix
import bounded_json, safe_fs, sha256_identity
import content, markup, manifest, runtime_contract, theme, reader_wire

proc required(tree: var Tree; path: string; limit: int): string =
  let raw = tree.read(path, limit, exactMode = 0o644, nonExecutable = true)
  if raw.isNone or raw.get().len == 0: invalid("missing Help library member")
  result = raw.get()
  if ("__" & "INSTALLER_") in result or ("__" & "THEME_") in result:
    invalid("unrendered Help library member")

proc auditLibrary(verifyPublished = false): string =
  var root = openTree(HelpDataRoot, 0)
  root.requireMode(0o755)
  var articles = root.openChild("articles")
  articles.requireMode(0o755)
  let baseMembers = toHashSet(["catalog.json", "theme.json", "articles"])
  let publishedMembers = toHashSet(["catalog.json", "theme.json", "articles", "manifest.json"])
  let rootMembers = root.listLeaves(4).toHashSet
  if rootMembers != publishedMembers and (verifyPublished or rootMembers != baseMembers):
    invalid("unexpected Help root inventory")
  var installed: Manifest
  var installedRaw = ""
  if verifyPublished:
    installedRaw = required(root, "manifest.json", MaxManifestBytes)
    installed = parseManifest(installedRaw)
  let catalogRaw = required(root, "catalog.json", MaxCatalogBytes)
  let catalog = parseCatalog(catalogRaw)
  if verifyPublished: installed.verifyClosure(catalog)
  let themeRaw = required(root, "theme.json", 16 * 1024)
  validatePublishedTheme(themeRaw)
  var total = 0
  var files: seq[tuple[path: string, size: int, digest: string]]
  template addFile(memberPath, memberRaw: string) =
    total.chargeLibrary(memberRaw.len)
    if verifyPublished and not installed.verify(memberPath, memberRaw):
      invalid("Help member digest mismatch")
    files.add((path: memberPath, size: memberRaw.len, digest: sha256Hex(memberRaw)))
  addFile("catalog.json", catalogRaw)
  addFile("theme.json", themeRaw)
  var expected = initHashSet[string]()
  for topic in catalog.topics:
    expected.incl(topic.id & ".json")
    let raw = required(articles, topic.id & ".json", MaxArticleBytes)
    let doc = prepareDocument(parseGuide(raw), catalog.topicIds)
    # Reject even structurally valid raw content if the actual reader
    # projection cannot cross the bounded worker protocol losslessly.
    if unpackDocument(packDocument(doc), catalog.topicIds).blocks != doc.blocks:
      invalid("Help reader projection mismatch")
    addFile(topic.file, raw)
  let observed = articles.listLeaves()
  if observed.len != expected.len: invalid("Help article inventory differs")
  for leaf in observed:
    if leaf notin expected: invalid("unexpected Help article")
  # Installer serialization ensures no concurrent writer; recheck all
  # authenticated bytes before allowing the manifest to be published.
  for item in files:
    let limit = if item.path == "catalog.json": MaxCatalogBytes
      elif item.path == "theme.json": 16 * 1024 else: MaxArticleBytes
    let current = required(root, item.path, limit)
    if current.len != item.size or sha256Hex(current) != item.digest:
      invalid("Help library changed during verification")
  # Reopen the named child from the pinned root for the final inventory,
  # and compare the manifest bytes before reporting the generation admitted.
  var finalArticles = root.openChild("articles")
  finalArticles.requireMode(0o755)
  root.requireMode(0o755)
  if finalArticles.listLeaves().toHashSet != expected or root.listLeaves(4).toHashSet != rootMembers:
    invalid("Help inventory changed")
  if verifyPublished and required(root, "manifest.json", MaxManifestBytes) != installedRaw:
    invalid("Help manifest changed during verification")
  files.sort(proc(a, b: tuple[path: string, size: int, digest: string]): int = cmp(a.path, b.path))
  var members = newJArray()
  for item in files:
    members.add(%*{"path": item.path, "size": item.size, "sha256": item.digest})
  result = $(%*{"version": 1, "files": members}) & "\n"
  parseManifest(result).verifyClosure(catalog)

proc verifyInstalledLibrary*() =
  if getuid() != 0 or geteuid() != 0: invalid("root release verification required")
  discard auditLibrary(true)

when isMainModule:
  if getuid() != 0 or geteuid() != 0 or paramCount() != 0:
    quit(1)
  try:
    stdout.write(auditLibrary())
  except CatchableError:
    stderr.writeLine("Help installer corpus validation failed")
    quit(1)
