## GTK-independent manager model. All registry, NSS, Lua, icon, journal, and
## supervised launch/control operations run on ONE bounded worker thread, never
## in the GTK main context. Generation tokens prevent stale replies from winning.
import std/[json, monotimes, sets, strutils, tables, times]
import ../session/account
import identity, preferences, registry, literal, control_ipc, icon_store, predefined

const
  managedAppLauncher = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
  journalctlBin = "__INSTALLER_PATH_DIR_USR__/bin/journalctl"
  maxLogOutputBytes = 128 * 1024

type
  ManagerJob* = object
    generation*: int64
    operation*: string
    payload*: string

  ManagerReply* = object
    generation*: int64
    operation*: string
    jsonText*: string

  CachedRecord = object
    meta: LeafStat
    record: WebRecord
    error: string
    searchKey: string

  CachedIcon = object
    receiptMeta: LeafStat
    iconMeta: LeafStat
    iconRev: string

var
  modelCacheReady {.threadvar.}: bool
  recordCache {.threadvar.}: Table[string, CachedRecord]
  iconCache {.threadvar.}: Table[string, CachedIcon]

proc ensureModelCaches() =
  if not modelCacheReady:
    recordCache = initTable[string, CachedRecord]()
    iconCache = initTable[string, CachedIcon]()
    modelCacheReady = true

proc invalidateModelCaches() =
  if modelCacheReady:
    recordCache.clear()
    iconCache.clear()

proc casefoldRaw(value: cstring; length: clong): cstring {.importc: "g_utf8_casefold", cdecl.}
proc freeRaw(value: pointer) {.importc: "g_free", cdecl.}

proc folded*(s: string): string =
  let p = casefoldRaw(s.cstring, clong(s.len))
  if p == nil: raise newException(ValueError, "search normalization unavailable")
  try: result = $p
  finally: freeRaw(p)

proc invalid(message = "invalid manager operation") {.noreturn.} =
  raise newException(ValueError, message)

proc networkJson(caps: WebAppNetworkProjection): JsonNode =
  var profs = newJObject()
  for name, cap in caps.profiles.pairs:
    profs[name] = %*{
      "enabled": cap.enabled,
      "tcp": cap.tcp,
      "udp": cap.udp,
      "dns": cap.dns,
      "proxied": cap.proxied,
      "lan_access": cap.lanAccess,
      "ipv4": cap.ipv4,
      "ipv6": cap.ipv6,
      "firewall": cap.firewall,
      "namespace": cap.namespace,
      "topology": cap.topology,
      "limits": cap.limits,
    }
  %*{
    "available": caps.available,
    "from_broker": caps.fromBroker,
    "enabled": caps.enabled,
    "default_profile": caps.defaultProfile,
    "allowed_profiles": caps.allowedProfiles,
    "profiles": profs,
  }

proc securitySummaryText(root: RootConfiguration; netCaps: WebAppNetworkProjection;
                         profileMode: string): string =
  let netState =
    if netCaps.available and netCaps.enabled:
      "MN2 independent lease (default " & netCaps.defaultProfile & "; " &
        $netCaps.allowedProfiles.len & " allowed profiles)"
    else:
      "Managed-network capability projection unavailable (offline save only)"
  result =
    "Sandbox: Bubblewrap + AppArmor (labwc-webapp-bwrap//&labwc-webapp-runtime enforce)\n" &
    "D-Bus: Mandatory filtered webapp-session-bus (all modes including offline)\n" &
    "Profile: Isolated /home/webapp (" & profileMode & ")\n" &
    "Network: " & netState & "\n" &
    "System policy: " & (if root.available: "available" else: "unavailable")

proc listRowsJson(r: Registry): JsonNode =
  ensureModelCaches()
  var byId = initTable[string, seq[LiveInstanceInfo]]()
  if r.account.runtime.len > 0:
    for inst in queryLiveInstances(r.account.runtime, r.account.uid):
      byId.mgetOrPut(inst.id, @[]).add(inst)
  result = newJArray()
  var seenIds = initHashSet[string]()
  let deadline = getMonoTime() + initDuration(seconds = 5)
  for name in r.recordFilenames():
    if getMonoTime() >= deadline: invalid("registry snapshot deadline exceeded")
    let id = name[0 ..< name.len - 4]
    if not validId(id):
      result.add(%*{
        "id": "",
        "name": "Invalid registration",
        "origin": "invalid registration filename",
        "profile": "unavailable",
        "state": "error",
        "instance_count": 0,
        "network_profile": "",
        "has_icon": false,
        "icon_path": "",
        "icon_rev": "",
        "search_key": "",
        "error": "invalid registration filename",
      })
      continue
    seenIds.incl(id)
    var recMeta: LeafStat
    let statOk = r.statRecordLeaf(id, recMeta)
    var recPtr: ptr WebRecord = nil
    var skPtr: ptr string = nil
    if statOk:
      recordCache.withValue(id, cached):
        if cached[].meta == recMeta:
          if cached[].error.len != 0:
            result.add(%*{
              "id": cached[].record.id,
              "name": "Invalid registration",
              "origin": cached[].error,
              "profile": "unavailable",
              "state": "error",
              "instance_count": 0,
              "network_profile": "",
              "has_icon": false,
              "icon_path": "",
              "icon_rev": "",
              "search_key": cached[].searchKey,
              "error": cached[].error,
            })
            continue
          recPtr = addr cached[].record
          skPtr = addr cached[].searchKey
    var rec: WebRecord
    var recErr = ""
    var searchKey = ""
    if recPtr == nil:
      try:
        rec = r.readRecord(id)
        searchKey = folded(rec.id & " " & rec.name & " " & rec.url.origin & " " & rec.categories.join(" "))
      except ValueError:
        rec = WebRecord(id: id)
        recErr = "invalid registration"
        searchKey = folded(rec.id)
      if statOk:
        recordCache[id] = CachedRecord(meta: recMeta, record: rec, error: recErr, searchKey: searchKey)
        recordCache.withValue(id, stored):
          recPtr = addr stored[].record
          skPtr = addr stored[].searchKey
      else:
        recordCache.del(id)
        recPtr = addr rec
        skPtr = addr searchKey
      if recErr.len != 0:
        result.add(%*{
          "id": rec.id,
          "name": "Invalid registration",
          "origin": recErr,
          "profile": "unavailable",
          "state": "error",
          "instance_count": 0,
          "network_profile": "",
          "has_icon": false,
          "icon_path": "",
          "icon_rev": "",
          "search_key": searchKey,
          "error": recErr,
        })
        continue
    var st = "saved"
    var netProf = ""
    var instCount = 0
    byId.withValue(recPtr[].id, instsPtr):
      instCount = instsPtr[].len
      if instCount > 0:
        st = instsPtr[][0].state
        for idx in 0 ..< instCount:
          if instsPtr[][idx].state == "running":
            st = "running"
            netProf = if instsPtr[][idx].online: instsPtr[][idx].networkProfile else: "offline"
            break
        if netProf.len == 0:
          netProf = if instsPtr[][0].online: instsPtr[][0].networkProfile else: "offline"
    var rMeta, iMeta: LeafStat
    let iState = r.statIconLeaves(recPtr[].id, rMeta, iMeta)
    var iRev = ""
    if iState == 0:
      iconCache.del(recPtr[].id)
    else:
      var iconHit = false
      if iState == 1:
        iconCache.withValue(recPtr[].id, cachedIcon):
          if cachedIcon[].receiptMeta == rMeta and cachedIcon[].iconMeta == iMeta:
            iRev = cachedIcon[].iconRev
            iconHit = true
      if not iconHit:
        iRev = r.ownedIconRevision(recPtr[].id)
        if iState == 1:
          iconCache[recPtr[].id] = CachedIcon(receiptMeta: rMeta, iconMeta: iMeta, iconRev: iRev)
        else:
          iconCache.del(recPtr[].id)
    let iPath = if iRev.len > 0: r.account.home & "/.local/share/icons/hicolor/128x128/apps/" & iconLeaf(recPtr[].id) else: ""
    result.add(%*{
      "id": recPtr[].id,
      "name": recPtr[].name,
      "origin": recPtr[].url.origin,
      "profile": $recPtr[].profile,
      "categories": recPtr[].categories,
      "state": st,
      "instance_count": instCount,
      "network_profile": netProf,
      "has_icon": iPath.len > 0,
      "icon_path": iPath,
      "icon_rev": iRev,
      "search_key": skPtr[],
      "error": "",
    })
  var staleRec: seq[string]
  for k in recordCache.keys:
    if k notin seenIds: staleRec.add(k)
  for k in staleRec: recordCache.del(k)
  var staleIcon: seq[string]
  for k in iconCache.keys:
    if k notin seenIds: staleIcon.add(k)
  for k in staleIcon: iconCache.del(k)

proc applySettingsPatch*(settings: var Settings; patch: JsonNode) =
  ## Apply a structured JSON map of {WebSettingKey: typedValue | null} cleanly.
  if patch == nil or patch.kind != JObject: return
  for k, v in patch.pairs:
    let field = strictEnum[WebSetting](k)
    if v.kind == JNull:
      settings.del(field)
    else:
      settings[field] = decodeSetting(field, v)

proc spawnManagedLaunch(id: string; ephemeral: bool) =
  var argv = @[managedAppLauncher, desktopId(id)]
  if ephemeral: argv.add("--action=TemporaryProfile")
  argv.add("--")
  let res = runBoundedProcess(argv, maxOutput = 0, timeoutMs = 5_000)
  if not res.ok or res.exitCode != 0:
    invalid("unable to launch managed web application via labwc-app (exit " & $res.exitCode & ")")

proc stopAppInstances(r: Registry; id: string): int =
  let live = if r.account.runtime.len > 0:
               queryLiveInstances(r.account.runtime, r.account.uid, id)
             else: @[]
  if live.len == 0: return 0
  var paths: seq[string]
  for inst in live:
    let reply = sendInstanceCommand(inst.socketPath, r.account.uid, "stop", timeoutMs = 2000)
    if not reply.ok and reply.error != "instance unavailable":
      invalid("failed to stop running web application")
    paths.add(inst.socketPath)
  if not waitSocketsRetired(instancesDir(r.account.runtime), paths, 10_000):
    invalid("timed out waiting for instance retirement")
  live.len

proc fetchSanitizedLogs(id: string): string =
  let unitGlob = "app-local.webapp." & escapeWebAppUnitId(id) & "@*.service"
  let argv = @[journalctlBin, "--user", "--no-pager", "--output=short-iso", "-n", "100", "-u", unitGlob]
  let res = runBoundedProcess(argv, maxOutput = maxLogOutputBytes, timeoutMs = 5_000)
  if not res.ok:
    invalid("failed to read user journal diagnostics")
  if res.output.len == 0:
    return "(no diagnostics recorded for " & id & ")"
  var lines: seq[string]
  for line in res.output.splitLines():
    if line.len > 0: lines.add(redactLogLine(line))
  lines.join("\n")

proc explicitPermissionsJson(s: Settings): JsonNode =
  result = newJObject()
  if s.hasKey(permissions) and s[permissions].kind == permissionsValue:
    for grant in s[permissions].grants:
      result[$grant.feature] = newJString($grant.decision)

proc executeManager*(job: ManagerJob): ManagerReply =
  result.generation = job.generation
  result.operation = job.operation
  var resp = %*{"ok": false, "operation": job.operation, "generation": job.generation, "error": "", "message": ""}
  try:
    if job.payload.len > maxLiteralBytes * 2:
      invalid("manager request too large")
    let req = if job.payload.len > 0: parseJson(job.payload) else: newJObject()
    if req.kind != JObject: invalid()

    let mutating = job.operation in [
      "create", "save", "save-and-launch", "remove", "purge", "clone",
      "save-defaults", "reset-defaults", "update-icon", "import-confirm",
      "seed-defaults"
    ]
    let r = openRegistry(mutating)
    defer: r.close()
    if mutating:
      r.recover()
      invalidateModelCaches()
    defer:
      if mutating:
        invalidateModelCaches()
    let netCaps = loadWebAppNetworkCapabilities()

    case job.operation
    of "list":
      var rows = listRowsJson(r)
      if rows.len == 0 and not r.seededMarkerPresent():
        let rw = openRegistry(true)
        defer: rw.close()
        rw.recover()
        if not rw.seededMarkerPresent() and rw.list().len == 0:
          discard seedPredefined(rw)
        rows = listRowsJson(rw)
      resp["ok"] = newJBool(true)
      resp["rows"] = rows
      resp["network"] = networkJson(netCaps)
      resp["system_policy_available"] = newJBool(rootConfiguration().available)
      resp["message"] = newJString(if rows.len == 0: "No web apps registered yet" else: $rows.len & " web app(s)")
    of "seed-defaults":
      let seeded = seedPredefined(r)
      let rows = listRowsJson(r)
      resp["ok"] = newJBool(true)
      resp["rows"] = rows
      resp["added"] = newJInt(seeded.added)
      resp["skipped"] = newJInt(seeded.skipped)
      resp["network"] = networkJson(netCaps)
      resp["system_policy_available"] = newJBool(rootConfiguration().available)
      resp["message"] = newJString(
        if seeded.added > 0: "Added " & $seeded.added & " predefined web app(s)"
        else: "All predefined web apps are already registered")
    of "new-form":
      let root = rootConfiguration()
      let personal = r.defaults()
      let prefs = preferenceState(root.defaults, personal, initTable[WebSetting, SettingValue](), root.policy, root.available)
      resp["ok"] = newJBool(true)
      resp["preferences"] = prefs
      resp["explicit_permissions"] = newJObject()
      resp["network"] = networkJson(netCaps)
      resp["security_summary"] = newJString(securitySummaryText(root, netCaps, "persistent"))
      resp["message"] = newJString("Create a new web application")
    of "details":
      let id = req.getOrDefault("id").getStr("")
      let snap = r.registrySnapshot(id)
      let rec = snap.record
      let prefs = preferenceState(snap.root.defaults, snap.personal, rec.settings, snap.root.policy, snap.root.available)
      let insts = if r.account.runtime.len > 0:
                    queryLiveInstances(r.account.runtime, r.account.uid, id)
                  else: @[]
      resp["ok"] = newJBool(true)
      resp["id"] = newJString(id)
      resp["name"] = newJString(rec.name)
      resp["url"] = newJString(rec.url.canonical)
      resp["description"] = newJString(rec.comment)
      resp["profile"] = newJString($rec.profile)
      resp["categories"] = %rec.categories
      resp["revision"] = newJString(snap.recordRevision)
      resp["has_icon"] = newJBool(r.hasOwnedIcon(id))
      resp["icon_path"] = newJString(r.ownedIconPath(id))
      resp["running"] = newJBool(insts.len > 0)
      resp["user_agent"] = newJString(
        if rec.settings.hasKey(userAgent): rec.settings[userAgent].text else: "")
      resp["preferences"] = prefs
      resp["explicit_permissions"] = explicitPermissionsJson(rec.settings)
      resp["network"] = networkJson(netCaps)
      resp["security_summary"] = newJString(securitySummaryText(snap.root, netCaps, $rec.profile))
      resp["message"] = newJString("Editing " & rec.name)
    of "defaults":
      let source = r.defaultsSource()
      let root = rootConfiguration()
      let personal = r.defaults()
      let prefs = preferenceState(root.defaults, personal, initTable[WebSetting, SettingValue](), root.policy, root.available)
      resp["ok"] = newJBool(true)
      resp["revision"] = newJString(revision("labwc-webapp-defaults", "", source))
      resp["user_agent"] = newJString(
        if personal.hasKey(userAgent): personal[userAgent].text else: "")
      resp["preferences"] = prefs
      resp["explicit_permissions"] = explicitPermissionsJson(personal)
      resp["network"] = networkJson(netCaps)
      resp["security_summary"] = newJString(securitySummaryText(root, netCaps, "personal defaults"))
      resp["message"] = newJString("Editing personal defaults")
    of "create", "save", "save-and-launch":
      let creating = job.operation == "create" or (job.operation == "save-and-launch" and req.getOrDefault("creating").getBool(false))
      let id = req.getOrDefault("id").getStr("")
      let rev = req.getOrDefault("revision").getStr("")
      var source = ""
      var record: WebRecord
      if creating:
        if rev.len != 0 or not validId(id): invalid("invalid web application ID")
        record.id = id
      else:
        source = r.recordSource(id)
        if revision("labwc-webapp-record", id, source) != rev:
          invalid("registration changed on disk; reopen before saving")
        record = parseRecord(source, id)
      record.name = displayText(req.getOrDefault("name").getStr(""), true)
      record.url = webUrl(req.getOrDefault("url").getStr(""))
      record.profile = strictEnum[ProfileMode](req.getOrDefault("profile").getStr("persistent"))
      record.comment = displayText(req.getOrDefault("description").getStr(""))
      if req.hasKey("categories") and req["categories"].kind == JArray:
        record.categories.setLen(0)
        for item in req["categories"].items:
          if item.kind == JString:
            let c = categoryValue(item.getStr())
            if c notin record.categories and record.categories.len < 16:
              record.categories.add(c)
      applySettingsPatch(record.settings, req.getOrDefault("settings"))
      r.save(record, source, restore = creating and req.getOrDefault("restore").getBool(false))
      let iconFile = req.getOrDefault("icon_file").getStr("")
      if iconFile.len > 0:
        let png = rasterizeLocalIcon(r.account, iconFile)
        r.installIconBytes(record.id, png)
      resp["ok"] = newJBool(true)
      resp["id"] = newJString(record.id)
      resp["rows"] = listRowsJson(r)
      if job.operation == "save-and-launch":
        try:
          spawnManagedLaunch(record.id, false)
          resp["launched"] = newJBool(true)
          resp["message"] = newJString("Saved and launched " & record.name)
        except ValueError as le:
          resp["launched"] = newJBool(false)
          resp["message"] = newJString("Saved locally, but launch failed: " & le.msg)
      else:
        resp["message"] = newJString("Saved " & record.name)
    of "save-defaults":
      let rev = req.getOrDefault("revision").getStr("")
      let source = r.defaultsSource()
      if revision("labwc-webapp-defaults", "", source) != rev:
        invalid("personal defaults changed; reopen before saving")
      var choices = r.defaults()
      applySettingsPatch(choices, req.getOrDefault("settings"))
      r.saveDefaults(choices, source)
      resp["ok"] = newJBool(true)
      resp["rows"] = listRowsJson(r)
      resp["message"] = newJString("Personal defaults saved")
    of "reset-defaults":
      let source = r.defaultsSource()
      r.saveDefaults(initTable[WebSetting, SettingValue](), source)
      resp["ok"] = newJBool(true)
      resp["rows"] = listRowsJson(r)
      resp["message"] = newJString("Personal defaults reset to system defaults")
    of "launch":
      let id = req.getOrDefault("id").getStr("")
      let ephemeral = req.getOrDefault("ephemeral").getBool(false)
      let snap = r.registrySnapshot(id)
      admitLocalRequested(snap.record, snap.root, snap.personal)
      spawnManagedLaunch(id, ephemeral)
      resp["ok"] = newJBool(true)
      resp["id"] = newJString(id)
      resp["launched"] = newJBool(true)
      resp["message"] = newJString(if ephemeral: "Launched temporary session" else: "Launched " & snap.record.name)
    of "stop":
      let id = req.getOrDefault("id").getStr("")
      if not validId(id): invalid()
      let stopped = stopAppInstances(r, id)
      resp["ok"] = newJBool(true)
      resp["rows"] = listRowsJson(r)
      resp["message"] = newJString(if stopped == 0: "Application was not running" else: "Stopped " & $stopped & " instance(s)")
    of "restart":
      let id = req.getOrDefault("id").getStr("")
      let ephemeral = req.getOrDefault("ephemeral").getBool(false)
      let snap = r.registrySnapshot(id)
      admitLocalRequested(snap.record, snap.root, snap.personal)
      discard stopAppInstances(r, id)
      spawnManagedLaunch(id, ephemeral)
      resp["ok"] = newJBool(true)
      resp["rows"] = listRowsJson(r)
      resp["message"] = newJString("Restarted " & snap.record.name)
    of "clone":
      let id = req.getOrDefault("id").getStr("")
      let newId = req.getOrDefault("new_id").getStr("")
      if not validId(id) or not validId(newId): invalid("invalid web application ID")
      var rec = r.readRecord(id)
      rec.id = newId
      rec.name = displayText(rec.name & " Copy", true)
      for key in [permissions, originPermissions, userAgent, authOrigins]:
        rec.settings.del(key)
      rec.url = webUrl(rec.url.origin & "/")
      r.save(rec)
      resp["ok"] = newJBool(true)
      resp["id"] = newJString(newId)
      resp["rows"] = listRowsJson(r)
      resp["message"] = newJString("Cloned to " & newId)
    of "remove":
      let id = req.getOrDefault("id").getStr("")
      let rev = req.getOrDefault("revision").getStr("")
      if rev.len > 0 and r.recordRevision(id) != rev:
        invalid("registration changed; reopen before removing")
      r.removeRegistration(id)
      resp["ok"] = newJBool(true)
      resp["rows"] = listRowsJson(r)
      resp["message"] = newJString("Registration removed (profile data retained)")
    of "purge":
      let id = req.getOrDefault("id").getStr("")
      if not validId(id): invalid()
      r.purgeProfile(id)
      resp["ok"] = newJBool(true)
      resp["rows"] = listRowsJson(r)
      resp["message"] = newJString("Permanently purged registration and profile data")
    of "maintenance":
      let id = req.getOrDefault("id").getStr("")
      let op = req.getOrDefault("op").getStr("")
      if not validId(id) or op notin ["clear-cache", "clear-cookies", "reset-permissions", "clear-site-data"]:
        invalid("invalid maintenance operation")
      let snap = r.registrySnapshot(id)
      admitLocalRequested(snap.record, snap.root, snap.personal)
      let live = if r.account.runtime.len > 0:
                   queryLiveInstances(r.account.runtime, r.account.uid, id)
                 else: @[]
      var handled = false
      for inst in live:
        if inst.profileMode == "persistent":
          let rep = sendInstanceCommand(inst.socketPath, r.account.uid, op, timeoutMs = 15_000)
          if not rep.ok: invalid("live maintenance failed: " & rep.error)
          handled = true
      if not handled:
        let argv = @[managedAppLauncher, desktopId(id), "--", "--maintenance=" & op]
        let res = runBoundedProcess(argv, maxOutput = 0, timeoutMs = 25_000)
        if not res.ok or res.exitCode != 0:
          invalid("supervised maintenance failed")
      resp["ok"] = newJBool(true)
      resp["message"] = newJString("Completed " & op & " for " & id)
    of "update-icon":
      let id = req.getOrDefault("id").getStr("")
      let reset = req.getOrDefault("reset").getBool(false)
      let file = req.getOrDefault("file").getStr("")
      if reset:
        r.removeIcon(id)
        resp["message"] = newJString("Icon reset to default")
      else:
        let png = rasterizeLocalIcon(r.account, file)
        r.installIconBytes(id, png)
        resp["message"] = newJString("Icon updated")
      resp["ok"] = newJBool(true)
      resp["id"] = newJString(id)
      resp["has_icon"] = newJBool(r.hasOwnedIcon(id))
      resp["icon_path"] = newJString(r.ownedIconPath(id))
      resp["rows"] = listRowsJson(r)
    of "export":
      let id = req.getOrDefault("id").getStr("")
      let exported = serializeRecord(portableRecord(r.readRecord(id)))
      resp["ok"] = newJBool(true)
      resp["title"] = newJString("Export: " & id)
      resp["text"] = newJString(exported)
      resp["message"] = newJString("Portable registration exported (secrets omitted)")
    of "import-preview":
      let file = req.getOrDefault("file").getStr("")
      let cand = r.importRecord(file)
      resp["ok"] = newJBool(true)
      resp["id"] = newJString(cand.record.id)
      resp["name"] = newJString(cand.record.name)
      resp["origin"] = newJString(cand.record.url.origin)
      resp["profile"] = newJString($cand.record.profile)
      resp["revision"] = newJString(cand.revision)
      resp["file"] = newJString(file)
      resp["message"] = newJString("Confirm import of " & cand.record.name)
    of "import-confirm":
      let file = req.getOrDefault("file").getStr("")
      let rev = req.getOrDefault("revision").getStr("")
      let cand = r.importRecord(file)
      if cand.revision != rev:
        invalid("import file changed after preview; preview again")
      r.save(cand.record)
      resp["ok"] = newJBool(true)
      resp["rows"] = listRowsJson(r)
      resp["message"] = newJString("Imported " & cand.record.name)
    of "logs":
      let id = req.getOrDefault("id").getStr("")
      if not validId(id): invalid()
      resp["ok"] = newJBool(true)
      resp["title"] = newJString("Diagnostics: " & id)
      resp["text"] = newJString(fetchSanitizedLogs(id))
      resp["message"] = newJString("Loaded sanitized diagnostics")
    else:
      invalid()
  except ValueError as e:
    resp["ok"] = newJBool(false)
    resp["error"] = newJString(e.msg)
  except CatchableError:
    resp["ok"] = newJBool(false)
    resp["error"] = newJString("Registry operation failed")
  result.jsonText = $resp

proc managerModelSelfTest*(): bool =
  var settings: Settings
  applySettingsPatch(settings, %*{"zoom_percent": 125, "javascript": false})
  if not settings.hasKey(zoom) or settings[zoom].number != 125 or
      not settings.hasKey(javascript) or settings[javascript].enabled:
    return false
  applySettingsPatch(settings, %*{"zoom_percent": nil})
  if settings.hasKey(zoom): return false
  for bad in [%*{"zoom_percent": 999}, %*{"zoom_percent": true}, %*{"zoom_percent": "bad"}]:
    var rejected = false
    try: applySettingsPatch(settings, bad)
    except ValueError: rejected = true
    if not rejected: return false
  folded("MÄIL") == folded("mäil") and iconSelfTest() and predefinedSelfTest()
