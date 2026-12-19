## Staged native account entrypoint. No public activation or installer
## packaging until native parity and policy acceptance. --gtk hands off to
## the fixed staged GTK4 frontend, never to an arbitrary executable.
import std/[os, json]
import posix
import bounded_json, bounded_transport, safe_fs, installed_data,
  providers, session_ops, coordinator, menu_model, menu_driver, runtime_contract, snapshot

const roots = ProviderRoots(registry: AppearanceData, usr: UsrRoot,
  share: UsrShare, localShare: LocalShare)

proc main(args: seq[string]): int =
  # Reject impossible invocation before any installed-data or account read.
  if args == @["--validate-installed-data"]:
    # This installer admission operation is read-only and root-only. It
    # never resolves an account, opens an active session or dispatches Apply.
    if getuid() != 0 or geteuid() != 0: invalid("installation-only validation")
    var installed = openTree(AppearanceData, 0)
    let catalog = installedCatalog(installed)
    let reg = installedRegistry(installed)
    let defaults = installedDefaults(installed, catalog)
    let anchors = compileAnchors(reg, installedSources(installed))
    verifyCapturedData(reg, anchors, defaults)
    return 0
  if args.len != 0 and args notin [@["--catalog"], @["--gtk"]] and
      not ((args.len == 2 and args[0] in ["theme", "reset"]) or
           (args.len == 3 and args[0] == "apply")):
    invalid("invalid appearance command syntax")
  if args == @["--gtk"]:
    if getuid() == 0 or getuid() != geteuid(): invalid("ordinary desktop account required")
    const editor = LocalLibexec & "/labwc-appearance-native-editor"
    let argv = allocCStringArray([editor])
    defer: deallocCStringArray(argv)
    discard execv(editor.cstring, argv)
    raiseOSError(osLastError(), "native GTK4 editor")
  var installed = openTree(AppearanceData, 0)
  let catalog = installedCatalog(installed)
  if args == @["--catalog"]:
    stdout.writeLine(pretty(publicCatalog(catalog), 2))
    return 0
  if getuid() == 0 or getuid() != geteuid(): invalid("ordinary desktop account required")
  let homePath = accountHome(uint32(getuid()))
  # Load capture/registry once per invocation; never cache mutable account
  # state or native documents across transactions.
  let defaults = installedDefaults(installed, catalog)
  let reg = installedRegistry(installed)
  installed.close()
  let ops = sessionOps(catalog, reg, SessionRoots(providers: roots,
    greeterHelper: LocalLibexec & "/labwc-appearance-greeter"))
  proc apply(choice: seq[string]): seq[string] =
    var home = openTree(homePath, uint32(getuid()))
    var greeter: Tree # theme coordinator reconstructs root edits independently
    applyTheme(home, greeter, catalog, defaults, choice, homePath, UsrShare,
      randomToken(), ops).warnings
  if args.len == 0:
    driveMenu(catalog, MenuRuntime(providers: roots, localBin: LocalBin), apply)
  else:
    for warning in apply(args): stdout.writeLine(warning)
  0

when isMainModule:
  discard umask(Mode(0o077))
  try:
    quit(main(commandLineParams()))
  except MenuCancelled:
    quit(3)
  except EffectUncertain as error:
    stderr.writeLine("Desktop Appearance: " & error.msg)
    quit(4)
  except CatchableError as error:
    stderr.writeLine("Desktop Appearance: " & error.msg)
    quit(1)
