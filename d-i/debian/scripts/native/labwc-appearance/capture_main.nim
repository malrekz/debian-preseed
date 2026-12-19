## Dedicated offline installer tool. Never install at a runtime entrypoint.
import std/[os, options, strutils, tables, json]
import posix
import bounded_json, bounded_transport, capture_data, installed_data,
  selection, journal, safe_fs, runtime_contract

proc setting(key: SettingKey): string =
  let response = installerSetting(key)
  if response.status != 0: invalid("compiled appearance setting unavailable")
  response.output.strip()

proc required(tree: var Tree; path: string; limit: int; mode = 0): string =
  let image = tree.read(path, limit, exactMode = mode)
  if image.isNone: invalid("missing installer capture input: " & path)
  image.get()

proc main(args: seq[string]): int =
  if args.len != 2 or args[0] notin ["--capture", "--verify"] or
      getuid() != 0 or geteuid() != 0:
    invalid("private offline appearance capture required")
  # The installer supplies only its private rendered defaults tree.
  if args[1] != VarLibRoot & "/installer-state/primary-defaults/desktop":
    invalid("invalid installer defaults root")
  var skeleton = openTree(args[1], 0, privateRoot = true)
  var greeterTree = openTree(EtcRoot & "/greetd", 0)
  var output = openTree(AppearanceData, 0)
  defer:
    skeleton.close()
    greeterTree.close()
    output.close()
  var files = initOrderedTable[string, Option[string]]()
  var total = 0
  for base in LegacyNativeFiles:
    let path = ".config/" & base
    for suffix in ["", ".internal", ".external"]:
      let relative = path & suffix
      if not allowedImage(accountFields, relative): continue
      let value = skeleton.read(relative, MaxImageBytes)
      if value.isNone:
        if suffix.len != 0: continue
        if not optionalBase(path): invalid("missing required installer default: " & path)
      else:
        total += value.get().len
        if total > 8 * 1024 * 1024: invalid("installer defaults exceed capture budget")
      files[relative] = value
  var greeter: array[2, string]
  for i, name in GreeterNames:
    greeter[i] = required(greeterTree, name, MaxImageBytes)
  let prior = required(output, "fields.json", RegistryJsonLimits.bytes, 0o644)
  let catalog = installedCatalog(output)
  let captured = captureData(catalog, prior, installedSources(output), files, greeter,
    Settings(colorScheme: setting(colorSchemeKey), gtkTheme: setting(gtkThemeKey)))
  let existing = output.read("defaults.json", 8 * 1024 * 1024, exactMode = 0o644)
  if existing.isSome:
    # Validate before comparing; never overwrite a previously captured reset
    # image, even if a different installed schema or input is now available.
    discard loadDefaults(catalog, existing.get())
    if strictJson(existing.get(), JsonLimits(bytes: 8 * 1024 * 1024,
        depth: 5, nodes: 4096, members: 256, stringBytes: MaxImageBytes)) !=
        strictJson(captured.defaultsBytes, JsonLimits(bytes: 8 * 1024 * 1024,
        depth: 5, nodes: 4096, members: 256, stringBytes: MaxImageBytes)):
      invalid("existing appearance defaults differ from native capture")
  if args[0] == "--verify":
    if existing.isNone or prior != captured.registryBytes:
      invalid("native capture verification requires complete reference capture")
    return 0
  # Registry readiness is published last. Interruption after defaults
  # publication leaves an uncaptured registry, which runtime readers reject.
  if existing.isNone:
    output.replaceExpected("defaults.json", none(string), some(captured.defaultsBytes),
      mode = 0o644, preserveMode = false)
  if prior != captured.registryBytes:
    output.replaceExpected("fields.json", some(prior), some(captured.registryBytes),
      mode = 0o644, preserveMode = false)
  0

when isMainModule:
  try:
    quit(main(commandLineParams()))
  except CatchableError as error:
    stderr.writeLine("appearance installer capture: " & error.msg)
    quit(1)
