## User-owned registry CLI. Launch and maintenance verbs route strictly through
## the authenticated labwc-app supervisor or peer-verified instance sockets;
## labwc-webapp never executes labwc-webapp-runtime or opens network sockets.
import std/[json, os, posix, strutils, tables]
import ../session/account
import identity, preferences, registry, literal, contract_fixture, control_ipc, icon_store, predefined

const
  managedAppLauncher = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
  journalctlBin = "__INSTALLER_PATH_DIR_USR__/bin/journalctl"
  maxLogOutputBytes = 128 * 1024

proc usage() =
  stdout.writeLine("""labwc-webapp
  create --id ID --name NAME --url URL [--profile persistent|ephemeral] [--restore]
  seed-defaults
  list [--status] [--json]
  info ID [--json]
  validate ID [--json]
  status ID [--json]
  launch ID [--ephemeral]
  stop ID [--instance TOKEN]
  restart ID [--ephemeral]
  edit ID [--name NAME] [--url URL] [--profile MODE] [--set KEY LITERAL] [--unset KEY]
  Create/edit also accept repeated --category NAME and --clear-categories.
  clone ID NEW_ID
  defaults
  defaults edit [--set KEY LITERAL] [--unset KEY]
  defaults reset
  reconcile ID
  remove ID [--purge --confirm-purge]
  clear-cache ID
  clear-cookies ID
  reset-permissions ID
  clear-site-data ID
  update-icon ID (--file PATH | --reset | --discover)
  logs ID [--lines N]
  export ID
  import FILE [--confirm REVISION] (relative to account home, or absolute under it)

Local registry operations require no running broker or desktop session.
Launch and session/profile maintenance route through labwc-app supervision.""")

proc invalid() {.noreturn.} =
  raise newException(ValueError, "invalid web application command; see --help")

proc requireArg(args: seq[string]; i: var int): string =
  if i >= args.len: invalid()
  result = args[i]
  inc i

proc setChoice(settings: var Settings; field: WebSetting; value: string) =
  # Reuse the same closed literal parser and typed validators as files.
  let decoded = decodeLiteral("return {value=" & value & "}")
  if decoded.len != 1 or not decoded.hasKey("value"): invalid()
  settings[field] = decodeSetting(field, decoded["value"])

proc editSettings(settings: var Settings; args: seq[string]; i: var int;
                  option: string; seen: var set[WebSetting]) =
  if option notin ["--set", "--unset"]: invalid()
  let key = strictEnum[WebSetting](requireArg(args, i))
  if key in seen: invalid()
  seen.incl(key)
  if option == "--set": setChoice(settings, key, requireArg(args, i))
  else: settings.del(key)

proc editRecord(record: var WebRecord; args: seq[string]; i: var int;
                creation: bool): bool =
  var seen: seq[string]
  var settingsSeen: set[WebSetting]
  while i < args.len:
    let option = requireArg(args, i)
    if option notin ["--set", "--unset", "--category"]:
      if option in seen: invalid()
      seen.add(option)
    case option
    of "--id":
      if not creation: invalid()
      record.id = requireArg(args, i)
    of "--name":
      record.name = displayText(requireArg(args, i), true)
    of "--url":
      record.url = webUrl(requireArg(args, i))
    of "--profile":
      record.profile = strictEnum[ProfileMode](requireArg(args, i))
    of "--comment":
      record.comment = displayText(requireArg(args, i))
    of "--restore":
      if not creation: invalid()
      result = true
    of "--category":
      let category = categoryValue(requireArg(args, i))
      if category in record.categories or record.categories.len >= 16: invalid()
      record.categories.add(category)
    of "--clear-categories":
      record.categories.setLen(0)
    of "--set", "--unset":
      editSettings(record.settings, args, i, option, settingsSeen)
    else: invalid()
  if not validId(record.id) or record.name.len == 0 or record.url.canonical.len == 0:
    invalid()

proc row(record: WebRecord) =
  # Never include paths, fragments, credentials or query values in listing.
  stdout.writeLine(record.id & "\t" & record.name & "\t" & record.url.origin &
                   "\t" & $record.profile)

proc instanceJson(inst: LiveInstanceInfo): JsonNode =
  %*{
    "instance": inst.instance,
    "state": inst.state,
    "profile_mode": inst.profileMode,
    "network_profile": inst.networkProfile,
    "gpu_mode": inst.gpuMode,
    "online": inst.online,
  }

proc aggregateState(instances: seq[LiveInstanceInfo]; registered, retained: bool): string =
  if instances.len == 0:
    return if registered: "saved" elif retained: "retained" else: "unregistered"
  for inst in instances:
    if inst.state == "running": return "running"
  for inst in instances:
    if inst.state == "starting": return "starting"
  instances[0].state

proc recordJson(record: WebRecord; hasIcon = false): JsonNode =
  %*{"id": record.id, "name": record.name, "origin": record.url.origin,
     "profile": $record.profile, "categories": record.categories,
     "has_icon": hasIcon}

proc snapshotJson(r: Registry; snapshot: RegistrySnapshot): JsonNode =
  result = recordJson(snapshot.record, r.hasOwnedIcon(snapshot.record.id))
  result["record_revision"] = newJString(snapshot.recordRevision)
  result["personal_defaults_revision"] = newJString(snapshot.personalRevision)
  result["user_request_revision"] = newJString(snapshot.userRevision)
  result["system_policy"] = newJString(if snapshot.root.available: "available" else: "unavailable")
  result["network_policy"] = newJString(if snapshot.root.networkAvailable: "available" else: "unavailable")
  result["allowed_network_profiles"] = %snapshot.root.allowedNetworkProfiles
  result["launch_authorized"] = newJBool(false)
  try:
    let resolved = resolveSettings(snapshot.root.defaults, snapshot.personal,
      snapshot.record.settings, snapshot.root.policy)
    result["preferences"] = preferenceState(resolved, snapshot.root.defaults, snapshot.personal,
      snapshot.record.settings, snapshot.root.policy, snapshot.root.available)
    try:
      admitLocalResolved(snapshot.record, snapshot.root, snapshot.personal, resolved)
      result["valid_local_request"] = newJBool(true)
    except ValueError as error:
      result["valid_local_request"] = newJBool(false)
      result["validation_reason"] = newJString(error.msg)
  except ValueError:
    result["preferences"] = newJNull()
    result["valid_local_request"] = newJBool(false)
    result["validation_reason"] = newJString("requested preferences cannot be resolved under the current ceiling")

proc stopLiveInstances(runtimeDir: string; uid: uint32; id: string;
                       instanceFilter = ""): int =
  ## Stop verified live instances via authenticated SOCK_SEQPACKET and wait reactively
  ## via inotify for socket retirement within a bounded 10-second monotonic deadline.
  let live = queryLiveInstances(runtimeDir, uid, id)
  var targets: seq[LiveInstanceInfo]
  for inst in live:
    if instanceFilter.len == 0 or inst.instance == instanceFilter:
      targets.add(inst)
  if targets.len == 0:
    if instanceFilter.len > 0:
      raise newException(ValueError, "requested web application instance is not running")
    return 0
  var waitPaths: seq[string]
  for inst in targets:
    let reply = sendInstanceCommand(inst.socketPath, uid, "stop", timeoutMs = 2000)
    if not reply.ok and reply.error != "instance unavailable":
      raise newException(ValueError, "failed to stop running web application instance")
    waitPaths.add(inst.socketPath)
  let dir = instancesDir(runtimeDir)
  if not waitSocketsRetired(dir, waitPaths, 10_000):
    raise newException(ValueError, "timed out waiting for web application instance retirement")
  targets.len

proc execManagedLaunch(id: string; ephemeral: bool) {.noreturn.} =
  var argv = @[managedAppLauncher, desktopId(id)]
  if ephemeral: argv.add("--action=TemporaryProfile")
  argv.add("--")
  let cargv = allocCStringArray(argv)
  discard posix.execv(managedAppLauncher.cstring, cargv)
  deallocCStringArray(cargv)
  raise newException(ValueError, "unable to execute managed application launcher")

proc runManagedMaintenance(id, op: string) =
  let argv = @[managedAppLauncher, desktopId(id), "--", "--maintenance=" & op]
  let res = runBoundedProcess(argv, maxOutput = 0, timeoutMs = 25_000)
  if not res.ok or res.exitCode != 0:
    raise newException(ValueError, "supervised profile maintenance failed")

proc runSanitizedLogs(id: string; lines: int) =
  let unitGlob = "app-local.webapp." & escapeWebAppUnitId(id) & "@*.service"
  let argv = @[journalctlBin, "--user", "--no-pager", "--output=short-iso",
               "-n", $lines, "-u", unitGlob]
  let res = runBoundedProcess(argv, maxOutput = maxLogOutputBytes, timeoutMs = 5_000)
  if not res.ok:
    raise newException(ValueError, "failed to read user journal diagnostics")
  if res.output.len == 0:
    stdout.writeLine("(no diagnostics recorded for " & id & ")")
    return
  for line in res.output.splitLines():
    if line.len > 0:
      stdout.writeLine(redactLogLine(line))

proc main() =
  let args = commandLineParams()
  if args == @["--installer-self-test"]:
    quit(if webappSelfTest() and registryJournalSelfTest() and iconSelfTest() and predefinedSelfTest(): 0 else: 1)
  if args.len == 0 or args == @["--help"]:
    usage()
    return
  if args.len > 128: invalid()
  var bytes = 0
  for arg in args:
    if arg.len > maxLiteralBytes: invalid()
    bytes += arg.len
    if bytes > maxLiteralBytes: invalid()
  discard umask(Mode(0o077))

  if args[0] == "logs":
    var lines = 100
    if args.len == 2: discard
    elif args.len == 4 and args[2] == "--lines":
      try: lines = parseInt(args[3])
      except ValueError: invalid()
      if lines notin 1..500: invalid()
    else: invalid()
    let id = args[1]
    if not validId(id): invalid()
    runSanitizedLogs(id, lines)
    return

  let mutating = args[0] in ["create", "edit", "clone", "reconcile", "remove", "seed-defaults"] or
    (args[0] == "update-icon" and args.len >= 3 and args[2] in ["--file", "--reset"]) or
    (args[0] == "import" and args.len == 4 and args[2] == "--confirm") or
    (args[0] == "defaults" and args.len > 1)
  let r = openRegistry(mutating)
  defer: r.close()
  if mutating: r.recover()

  case args[0]
  of "create":
    var record = WebRecord(profile: persistent)
    var i = 1
    let restore = editRecord(record, args, i, true)
    r.save(record, restore = restore)
    stdout.writeLine(record.id)
  of "seed-defaults":
    if args.len != 1: invalid()
    let seeded = seedPredefined(r)
    stdout.writeLine("added=" & $seeded.added & "\tskipped=" & $seeded.skipped)
  of "list":
    var structured = false
    var withStatus = false
    for i in 1 ..< args.len:
      if args[i] == "--json" and not structured: structured = true
      elif args[i] == "--status" and not withStatus: withStatus = true
      else: invalid()
    var byId = initTable[string, seq[LiveInstanceInfo]]()
    if withStatus and r.account.runtime.len > 0:
      for inst in queryLiveInstances(r.account.runtime, r.account.uid):
        byId.mgetOrPut(inst.id, @[]).add(inst)
    var rows = newJArray()
    for entry in r.list():
      if structured:
        if entry.error.len == 0:
          var obj = recordJson(entry.record, r.hasOwnedIcon(entry.record.id))
          if withStatus:
            let insts = byId.getOrDefault(entry.record.id)
            obj["state"] = newJString(aggregateState(insts, true, false))
            obj["instance_count"] = newJInt(insts.len)
            var arr = newJArray()
            for inst in insts: arr.add(instanceJson(inst))
            obj["instances"] = arr
          rows.add(obj)
        else:
          rows.add(%*{"id": entry.record.id, "error": entry.error})
      elif entry.error.len == 0:
        if withStatus:
          let insts = byId.getOrDefault(entry.record.id)
          let st = aggregateState(insts, true, false)
          let net = if insts.len > 0: (if insts[0].online: insts[0].networkProfile else: "offline") else: "-"
          stdout.writeLine(entry.record.id & "\t" & entry.record.name & "\t" &
            entry.record.url.origin & "\t" & $entry.record.profile & "\t" &
            st & "\t" & $insts.len & "\t" & net)
        else:
          row(entry.record)
      else:
        stderr.writeLine("labwc-webapp: " & entry.record.id & ": " & entry.error)
    if structured: stdout.writeLine($rows)
  of "info", "validate":
    if args.len != 2 and (args.len != 3 or args[2] != "--json"): invalid()
    let snapshot = r.registrySnapshot(args[1])
    if args.len == 3:
      let fields = snapshotJson(r, snapshot)
      stdout.writeLine($fields)
      if args[0] == "validate" and not fields["valid_local_request"].getBool(): quit(64)
    elif args[0] == "info":
      row(snapshot.record)
      stdout.writeLine("has-icon=" & (if r.hasOwnedIcon(snapshot.record.id): "yes" else: "no"))
      stdout.writeLine("system-policy=" & (if snapshot.root.available: "available" else: "unavailable"))
      stdout.writeLine("network-policy=" & (if snapshot.root.networkAvailable: "available" else: "unavailable"))
      stdout.writeLine("record-revision=" & snapshot.recordRevision)
      stdout.writeLine("personal-defaults-revision=" & snapshot.personalRevision)
      stdout.writeLine("user-request-revision=" & snapshot.userRevision)
    else:
      admitLocalRequested(snapshot.record, snapshot.root, snapshot.personal)
      stdout.writeLine("valid local registration; system-policy=" &
        (if snapshot.root.available: "available" else: "unavailable") &
        "; network-policy=" & (if snapshot.root.networkAvailable: "available" else: "unavailable"))
  of "status":
    if args.len != 2 and (args.len != 3 or args[2] != "--json"): invalid()
    let id = args[1]
    if not validId(id): invalid()
    let structured = args.len == 3
    var registered = false
    var record: WebRecord
    try:
      record = r.readRecord(id)
      registered = true
    except ValueError:
      registered = false
    let retained = r.hasRetainedProfile(id)
    if not registered and not retained:
      raise newException(ValueError, "web application is not registered")
    let insts = if r.account.runtime.len > 0:
                  queryLiveInstances(r.account.runtime, r.account.uid, id)
                else: @[]
    let netCaps = loadWebAppNetworkCapabilities()
    let st = aggregateState(insts, registered, retained)
    if structured:
      var arr = newJArray()
      for inst in insts: arr.add(instanceJson(inst))
      var obj = %*{
        "id": id,
        "registered": registered,
        "retained_profile": retained,
        "has_icon": r.hasOwnedIcon(id),
        "state": st,
        "instance_count": insts.len,
        "instances": arr,
        "network_policy_available": netCaps.available,
        "default_network_profile": netCaps.defaultProfile,
        "allowed_network_profiles": netCaps.allowedProfiles,
      }
      if registered:
        obj["name"] = newJString(record.name)
        obj["origin"] = newJString(record.url.origin)
        obj["profile"] = newJString($record.profile)
      stdout.writeLine($obj)
    else:
      stdout.writeLine("id=" & id)
      stdout.writeLine("state=" & st)
      stdout.writeLine("registered=" & $registered)
      stdout.writeLine("retained-profile=" & $retained)
      stdout.writeLine("instances=" & $insts.len)
      for inst in insts:
        stdout.writeLine("instance=" & inst.instance & "\tstate=" & inst.state &
          "\tmode=" & inst.profileMode & "\tnetwork=" &
          (if inst.online: inst.networkProfile else: "offline") &
          "\tgpu=" & inst.gpuMode)
  of "launch":
    var ephemeral = false
    if args.len == 2: discard
    elif args.len == 3 and args[2] == "--ephemeral": ephemeral = true
    else: invalid()
    let id = args[1]
    let snapshot = r.registrySnapshot(id)
    admitLocalRequested(snapshot.record, snapshot.root, snapshot.personal)
    r.close()
    execManagedLaunch(id, ephemeral)
  of "stop":
    var instFilter = ""
    if args.len == 2: discard
    elif args.len == 4 and args[2] == "--instance":
      instFilter = args[3]
      if not validWebAppInstance(instFilter): invalid()
    else: invalid()
    let id = args[1]
    if not validId(id): invalid()
    let stopped = stopLiveInstances(r.account.runtime, r.account.uid, id, instFilter)
    if stopped == 0: stdout.writeLine("not running")
    else: stdout.writeLine("stopped " & $stopped)
  of "restart":
    var ephemeral = false
    if args.len == 2: discard
    elif args.len == 3 and args[2] == "--ephemeral": ephemeral = true
    else: invalid()
    let id = args[1]
    let snapshot = r.registrySnapshot(id)
    admitLocalRequested(snapshot.record, snapshot.root, snapshot.personal)
    discard stopLiveInstances(r.account.runtime, r.account.uid, id)
    r.close()
    execManagedLaunch(id, ephemeral)
  of "edit":
    if args.len < 3: invalid()
    let source = r.recordSource(args[1])
    var record = parseRecord(source, args[1])
    var i = 2
    discard editRecord(record, args, i, false)
    r.save(record, source)
    stdout.writeLine(record.id)
  of "clone":
    if args.len != 3: invalid()
    var record = r.readRecord(args[1])
    record.id = args[2]
    # No remembered permissions, profile files or secrets are cloned.
    for key in [permissions, originPermissions, userAgent, authOrigins]:
      record.settings.del(key)
    record.url = webUrl(record.url.origin & "/")
    r.save(record)
    stdout.writeLine(record.id)
  of "defaults":
    if args.len == 1:
      stdout.write(serializeDefaults(r.defaults()))
    elif args[1] == "reset" and args.len == 2:
      r.saveDefaults(initTable[WebSetting, SettingValue](), r.defaultsSource())
    elif args[1] == "edit" and args.len > 2:
      let source = r.defaultsSource()
      var choices = r.defaults()
      var i = 2
      var seen: set[WebSetting]
      while i < args.len:
        let option = requireArg(args, i)
        editSettings(choices, args, i, option, seen)
      r.saveDefaults(choices, source)
    else: invalid()
  of "reconcile":
    if args.len != 2: invalid()
    r.reconcile(args[1])
    stdout.writeLine(args[1])
  of "import":
    if args.len != 2 and (args.len != 4 or args[2] != "--confirm"): invalid()
    let candidate = r.importRecord(args[1])
    if args.len == 2:
      row(candidate.record)
      stdout.writeLine("preview-revision=" & candidate.revision)
      stdout.writeLine("preview only; confirm exactly this revision to save")
    else:
      if candidate.revision != args[3]:
        raise newException(ValueError, "import changed after preview; preview again")
      r.save(candidate.record)
      stdout.writeLine(candidate.record.id)
  of "remove":
    if args.len == 2:
      r.removeRegistration(args[1])
      stdout.writeLine(args[1])
    elif args.len == 3 and args[2] == "--purge":
      raise newException(ValueError,
        "profile purge permanently deletes private app data; pass --purge --confirm-purge")
    elif args.len == 4 and args[2] == "--purge" and args[3] == "--confirm-purge":
      r.purgeProfile(args[1])
      stdout.writeLine(args[1])
    else: invalid()
  of "clear-cache", "clear-cookies", "reset-permissions", "clear-site-data":
    if args.len != 2: invalid()
    let op = args[0]
    let id = args[1]
    let snapshot = r.registrySnapshot(id)
    admitLocalRequested(snapshot.record, snapshot.root, snapshot.personal)
    let live = if r.account.runtime.len > 0:
                 queryLiveInstances(r.account.runtime, r.account.uid, id)
               else: @[]
    var handledLive = false
    for inst in live:
      if inst.profileMode == "persistent":
        let reply = sendInstanceCommand(inst.socketPath, r.account.uid, op, timeoutMs = 15_000)
        if not reply.ok:
          raise newException(ValueError, "live maintenance rejected: " & reply.error)
        handledLive = true
    if not handledLive:
      r.close()
      runManagedMaintenance(id, op)
    stdout.writeLine(id & "\t" & op)
  of "update-icon":
    if args.len == 4 and args[2] == "--file":
      let id = args[1]
      discard r.recordSource(id)
      let png = rasterizeLocalIcon(r.account, args[3])
      r.installIconBytes(id, png)
      stdout.writeLine(id)
    elif args.len == 3 and args[2] == "--reset":
      let id = args[1]
      r.removeIcon(id)
      stdout.writeLine(id)
    elif args.len == 3 and args[2] == "--discover":
      discard applicationId(args[1])
      raise newException(ValueError,
        "remote icon discovery requires an admitted discovery worker; supply a local PNG, JPEG, or WebP file with --file")
    else: invalid()
  of "export":
    if args.len != 2: invalid()
    stdout.write(serializeRecord(portableRecord(r.readRecord(args[1]))))
  else: invalid()

try:
  main()
except ValueError as error:
  # Source diagnostics are fixed messages; do not print raw Lua, paths or URL.
  stderr.writeLine("labwc-webapp: " & error.msg)
  quit(64)
except CatchableError:
  stderr.writeLine("labwc-webapp: registry operation failed")
  quit(1)
