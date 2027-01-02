## Ordinary-account registry. One durable intent per registry lock; the
## registration is canonical and desktop files are recoverable projections.
## No session/broker/runtime dependency is required to save.
import std/[algorithm, monotimes, posix, strutils, tables, times]
when defined(webappFlatBuild):
  import native_session_account
  import native_webapp_identity, native_webapp_preferences, native_webapp_literal
  import native_webapp_control_ipc
  {.compile: "native_webapp_registry_fs.c".}
else:
  import ../session/account
  import identity, preferences, literal, control_ipc
  {.compile: "registry_fs.c".}

const
  maxJournal = 160 * 1024
  maxIconBlobBytes* = 256 * 1024
  rootPolicy = "__INSTALLER_PATH_DIR_ETC__/labwc/web-apps"
  launcher = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
  systemDesktop = "__INSTALLER_PATH_DIR_USR_SHARE__/applications"
  localSystemDesktop = "__INSTALLER_PATH_DIR_USR_LOCAL__/share/applications"
  journalLeaf = "pending"
  seededLeaf = "predefined-seeded"
  configPath = [".config", "labwc", "web-apps"]
  statePath = [".local", "state", "labwc", "web-apps"]
  desktopPath = [".local", "share", "applications"]
  iconPath = [".local", "share", "icons", "hicolor", "128x128", "apps"]

type
  RegistryObj* = object
    account*: DesktopAccount
    home, config, records, state, receipts, desktops, icons, lock: cint
  Registry* = ref RegistryObj
  RegistryRow* = object
    record*: WebRecord
    error*: string
  LeafStat* = array[5, uint64]
  RootConfiguration* = object
    available*: bool
    revision*: string
    defaults*: Settings
    policy*: Policy
    networkAvailable*: bool
    defaultNetworkProfile*: string
    allowedNetworkProfiles*: seq[string]
  RegistrySnapshot* = object
    ## Ordinary-user request snapshot. Revisions identify immutable source
    ## bytes, not an admission receipt or trusted policy authorization.
    record*: WebRecord
    personal*: Settings
    root*: RootConfiguration
    recordRevision*, personalRevision*, userRevision*: string
  Intent = object
    id, oldRecord, newRecord, oldProjection, oldReservation, newReservation: string
    oldIconReceipt, newIconReceipt: string

proc homeRaw(path: cstring; uid: uint32): cint {.importc: "webapp_home", cdecl.}
proc runtimeRootRaw(path: cstring; uid: uint32): cint {.importc: "webapp_runtime_root", cdecl.}
proc dirRaw(parent: cint; name: cstring; uid: uint32; create, privateMode: cint): cint
  {.importc: "webapp_dir", cdecl.}
proc sameDirRaw(a,b: cint; uid: uint32): cint {.importc: "webapp_same_directory", cdecl.}
proc readRaw(parent: cint; name: cstring; uid: uint32; mode: cint; output: pointer;
             cap: csize_t): cint {.importc: "webapp_read", cdecl.}
proc statLeafRaw(parent: cint; name: cstring; uid: uint32; mode: cint;
                 meta: ptr uint64): cint {.importc: "webapp_stat_leaf", cdecl.}
proc healProjectionModeRaw(parent: cint; name: cstring; uid: uint32): cint
  {.importc: "webapp_heal_projection_mode", cdecl.}
proc snapshotRaw(records, config: cint; leaf: cstring; uid: uint32;
                 record, defaults: pointer; cap: csize_t; recordLen, defaultsLen: ptr csize_t): cint
  {.importc: "webapp_read_snapshot", cdecl.}
proc policyRaw(path: cstring; defaults, policy: pointer; cap: csize_t;
               defaultsLen, policyLen: ptr csize_t): cint {.importc: "webapp_policy_read", cdecl.}
proc collisionRaw(path, leaf: cstring): cint {.importc: "webapp_system_collision", cdecl.}
proc localCollisionRaw(dir: cint; leaf: cstring; uid: uint32): cint
  {.importc: "webapp_local_nested_collision", cdecl.}
proc importRaw(home: cint; relative: cstring; uid: uint32; output:pointer; cap:csize_t): cint
  {.importc: "webapp_import", cdecl.}
proc lockRaw(parent: cint; uid: uint32): cint {.importc: "webapp_lock", cdecl.}
proc lockCurrentRaw(parent, lock: cint; uid: uint32): cint {.importc: "webapp_lock_current", cdecl.}
proc listRaw(parent: cint; uid: uint32; output:pointer; cap:csize_t): cint
  {.importc: "webapp_list", cdecl.}
proc replaceRaw(parent: cint; name: cstring; uid: uint32; mode: cint;
                old: cstring; oldLen: csize_t; data: cstring; len: csize_t): cint
  {.importc: "webapp_replace", cdecl.}
proc removeRaw(parent: cint; name: cstring; uid: uint32; mode: cint;
               old: cstring; oldLen: csize_t): cint {.importc: "webapp_remove", cdecl.}
proc blobReadRaw(parent: cint; name: cstring; uid: uint32; mode: cint; output: pointer;
                 cap: csize_t): cint {.importc: "webapp_blob_read", cdecl.}
proc blobReplaceRaw(parent: cint; name: cstring; uid: uint32; mode: cint;
                    old: cstring; oldLen: csize_t; data: cstring; len: csize_t): cint
  {.importc: "webapp_blob_replace", cdecl.}
proc blobRemoveRaw(parent: cint; name: cstring; uid: uint32; mode: cint;
                   old: cstring; oldLen: csize_t): cint {.importc: "webapp_blob_remove", cdecl.}
proc tryWriterLockRaw(stateDir: cint; id: cstring; uid: uint32): cint
  {.importc: "webapp_try_writer_lock", cdecl.}
proc purgeTreeRaw(parent: cint; leaf: cstring; uid: uint32): cint
  {.importc: "webapp_purge_tree", cdecl.}
proc purgeTreeExactRaw(parentPath, leaf: cstring; uid: uint32; dev, ino: uint64): cint
  {.importc: "webapp_purge_tree_exact", cdecl.}

proc purgeChildDirExact*(parentDir, leaf: string; uid: uint32; dev, ino: uint64): bool =
  if parentDir.len == 0 or leaf.len == 0 or '/' in leaf or leaf in [".", ".."] or ino == 0:
    return false
  purgeTreeExactRaw(parentDir.cstring, leaf.cstring, uid, dev, ino) == 0

proc invalid(message = "unsafe or unavailable web application registry") {.noreturn.} =
  raise newException(ValueError, message)

proc release(fd: var cint) =
  if fd >= 0:
    discard posix.close(fd)
    fd = -1

proc `=copy`*(dest: var RegistryObj; src: RegistryObj)
  {.error: "web-app registries are non-copyable".}
proc `=destroy`*(reg: RegistryObj) {.raises: [].} =
  for fd in [reg.lock, reg.icons, reg.desktops, reg.receipts,
             reg.state, reg.records, reg.config, reg.home]:
    if fd >= 3:
      discard posix.close(fd)
  `=destroy`((unsafeAddr reg.account)[])

proc close*(r: Registry) =
  if r == nil: return
  release(r.lock)
  release(r.icons)
  release(r.desktops)
  release(r.receipts)
  release(r.state)
  release(r.records)
  release(r.config)
  release(r.home)

proc closeRegistry*(r: Registry) =
  close(r)

proc child(parent: cint; name: string; uid: uint32; create, privateMode: bool): cint =
  if parent == -2 and not create: return -2
  if parent < 0: invalid()
  result = dirRaw(parent, name.cstring, uid, (if create: 1.cint else: 0.cint), (if privateMode: 1.cint else: 0.cint))
  if result < 0 and result != -2: invalid("unsafe web application directory")

proc chain(home: cint; parts: openArray[string]; uid: uint32;
           create, privateLeaf: bool): cint =
  var previous: cint = home
  try:
    for i, leaf in parts:
      let next = child(previous, leaf, uid, create, privateLeaf and i == parts.high)
      if previous != home: release(previous)
      previous = next
      if next == -2: return -2
    result = previous
    previous = -1
  finally:
    if previous != home: release(previous)

proc openRegistry*(account: DesktopAccount; create = false): Registry =
  result = Registry(account: account, home: -1, config: -1, records: -1,
                    state: -1, receipts: -1, desktops: -1, icons: -1, lock: -1)
  try:
    result.home = homeRaw(account.home.cstring, account.uid)
    if result.home < 0: invalid()
    result.config = chain(result.home, configPath, account.uid, create, true)
    result.records = child(result.config, "applications.d", account.uid, create, true)
    result.state = chain(result.home, statePath, account.uid, create, true)
    result.receipts = child(result.state, "projections", account.uid, create, true)
    result.desktops = chain(result.home, desktopPath, account.uid, create, false)
    result.icons = chain(result.home, iconPath, account.uid, create, false)
    if create:
      if result.records < 0 or result.receipts < 0 or result.desktops < 0 or result.icons < 0: invalid()
      result.lock = lockRaw(result.state, account.uid)
      if result.lock == -3: invalid("registry is busy; retry after the current operation")
      if result.lock < 0: invalid()
  except CatchableError:
    close(result)
    raise

proc openRegistry*(create = false): Registry =
  openRegistry(discoverAccountIdentity(), create)

proc openRegistrySnapshot*(account: DesktopAccount): Registry =
  ## Lean read-only opener for launch/supervision callers: opens only home,
  ## config, applications.d, and state (never .local/share/applications or icons).
  result = Registry(account: account, home: -1, config: -1, records: -1,
                    state: -1, receipts: -1, desktops: -1, icons: -1, lock: -1)
  try:
    result.home = homeRaw(account.home.cstring, account.uid)
    if result.home < 0: invalid()
    result.config = chain(result.home, configPath, account.uid, false, true)
    result.records = child(result.config, "applications.d", account.uid, false, true)
    result.state = chain(result.home, statePath, account.uid, false, true)
  except CatchableError:
    close(result)
    raise

proc verifyRecordRoots(r: Registry) =
  # Read-only callers do not initialize registry directories or a lock.
  # Reconfirm the exact account home, config and records descriptors before
  # and after snapshot acquisition; a stale directory is not a launch hint.
  let uid = r.account.uid
  var home = homeRaw(r.account.home.cstring, uid)
  if home < 0: invalid("registry account home changed")
  defer: release(home)
  if sameDirRaw(home, r.home, uid) != 1: invalid("registry account home changed")
  var config = chain(home, configPath, uid, false, true)
  defer: release(config)
  var records = child(config, "applications.d", uid, false, true)
  defer: release(records)
  if sameDirRaw(config, r.config, uid) != 1 or sameDirRaw(records, r.records, uid) != 1:
    invalid("registry record roots changed")

proc verifyRoots(r: Registry) =
  let uid = r.account.uid
  if r.lock < 0 or lockCurrentRaw(r.state, r.lock, uid) != 1: invalid("registry lock changed")
  var home = homeRaw(r.account.home.cstring, uid)
  if home < 0: invalid()
  defer: release(home)
  if sameDirRaw(home, r.home, uid) != 1: invalid()
  var config = chain(home, configPath, uid, false, true)
  defer: release(config)
  var state = chain(home, statePath, uid, false, true)
  defer: release(state)
  var desktops = chain(home, desktopPath, uid, false, false)
  defer: release(desktops)
  var icons = chain(home, iconPath, uid, false, false)
  defer: release(icons)
  if sameDirRaw(config, r.config, uid) != 1 or sameDirRaw(state, r.state, uid) != 1 or
      sameDirRaw(desktops, r.desktops, uid) != 1 or
      (r.icons >= 0 and sameDirRaw(icons, r.icons, uid) != 1): invalid("registry roots changed")
  var records = child(config, "applications.d", uid, false, true)
  defer: release(records)
  var receipts = child(state, "projections", uid, false, true)
  defer: release(receipts)
  if sameDirRaw(records, r.records, uid) != 1 or sameDirRaw(receipts, r.receipts, uid) != 1:
    invalid("registry directories changed")

proc readLeaf(r: Registry; dir: cint; leaf: string; limit = maxLiteralBytes; mode = 0o600): string =
  if dir == -2: return ""
  if dir < 0 or leaf.len == 0 or '\0' in leaf: invalid()
  result = newString(limit + 1)
  let n = readRaw(dir, leaf.cstring, r.account.uid, cint(mode), addr result[0], csize_t(result.len))
  if n == -2: return ""
  if n <= 0 or n > limit: invalid("unsafe web application file")
  result.setLen(int(n))

proc replaceLeaf(r: Registry; dir: cint; leaf, old, data: string; mode = 0o600) =
  r.verifyRoots()
  if replaceRaw(dir, leaf.cstring, r.account.uid, cint(mode), old.cstring, csize_t(old.len),
                data.cstring, csize_t(data.len)) != 0:
    invalid("registry transaction conflict or uncertain write; reopen to reconcile")

proc removeLeaf(r: Registry; dir: cint; leaf, old: string; mode = 0o600) =
  r.verifyRoots()
  if removeRaw(dir, leaf.cstring, r.account.uid, cint(mode), old.cstring, csize_t(old.len)) != 0:
    invalid("registry transaction could not retire its exact journal")

proc readBlob(r: Registry; dir: cint; leaf: string; mode = 0o644): string =
  if dir == -2: return ""
  if dir < 0 or leaf.len == 0 or '\0' in leaf: invalid()
  result = newString(maxIconBlobBytes + 1)
  let n = blobReadRaw(dir, leaf.cstring, r.account.uid, cint(mode), addr result[0], csize_t(result.len))
  if n == -2: return ""
  if n <= 0 or n > maxIconBlobBytes: invalid("unsafe web application icon file")
  result.setLen(int(n))

proc replaceBlob(r: Registry; dir: cint; leaf, old, data: string; mode = 0o644) =
  r.verifyRoots()
  if blobReplaceRaw(dir, leaf.cstring, r.account.uid, cint(mode), old.cstring, csize_t(old.len),
                    data.cstring, csize_t(data.len)) != 0:
    invalid("icon replacement conflict or uncertain write")

proc removeBlob(r: Registry; dir: cint; leaf, old: string; mode = 0o644) =
  r.verifyRoots()
  if blobRemoveRaw(dir, leaf.cstring, r.account.uid, cint(mode), old.cstring, csize_t(old.len)) != 0:
    invalid("icon removal conflict or uncertain write")

proc iconLeaf*(id: string): string =
  applicationId(id) & ".png"

proc iconReceiptLeaf*(id: string): string =
  applicationId(id) & ".icon"

proc iconReceiptDigest(id, pngBytes: string): string =
  revisionBytes("labwc-webapp-icon", id, pngBytes) & "\n"

proc validIconReceipt(text: string): bool =
  result = false
  if text.len != 65 or text[^1] != '\n': return false
  for i in 0..<64:
    if text[i] notin {'0'..'9', 'a'..'f'}: return false
  result = true

proc hasOwnedIcon*(r: Registry; id: string): bool =
  discard applicationId(id)
  if r.receipts < 0 or r.icons < 0: return false
  let receipt = r.readLeaf(r.receipts, iconReceiptLeaf(id))
  if not validIconReceipt(receipt): return false
  let png = r.readBlob(r.icons, iconLeaf(id), mode = 0o644)
  png.len > 0 and iconReceiptDigest(id, png) == receipt

proc ownedIconPath*(r: Registry; id: string): string =
  result = ""
  if r.hasOwnedIcon(id):
    result = r.account.home & "/.local/share/icons/hicolor/128x128/apps/" & iconLeaf(id)

proc ownedIconRevision*(r: Registry; id: string): string =
  discard applicationId(id)
  if r.receipts < 0 or r.icons < 0: return ""
  let receipt = r.readLeaf(r.receipts, iconReceiptLeaf(id))
  if not validIconReceipt(receipt): return ""
  let png = r.readBlob(r.icons, iconLeaf(id), mode = 0o644)
  if png.len > 0 and iconReceiptDigest(id, png) == receipt:
    result = receipt[0..15]

proc rootConfiguration*(): RootConfiguration =
  result.policy = Policy(registryLimit: maxRegistrations, originLimit: maxOrigins,
    downloadLimit: maxDownloadBytes, deniedPermissions: {low(Permission)..high(Permission)})
  let netCaps = loadWebAppNetworkCapabilities()
  if netCaps.available and netCaps.enabled:
    result.networkAvailable = true
    result.defaultNetworkProfile = netCaps.defaultProfile
    result.allowedNetworkProfiles = netCaps.allowedProfiles
  var defaults = newString(maxLiteralBytes + 1)
  var policy = newString(maxLiteralBytes + 1)
  var dl, pl: csize_t
  if policyRaw(rootPolicy.cstring, addr defaults[0], addr policy[0], csize_t(defaults.len),
               addr dl, addr pl) != 0: return
  if dl == 0 or pl == 0 or dl > csize_t(maxLiteralBytes) or pl > csize_t(maxLiteralBytes): return
  defaults.setLen(int(dl))
  policy.setLen(int(pl))
  try:
    let parsed = parsePolicy(policy)
    let choices = parseDefaults(defaults)
    # Managed-network profile selection cannot be minted by WPE-wide
    # administrator defaults; the existing managed network policy owns it.
    if choices.hasKey(networkProfile): return
    let digest = revision("labwc-webapp-admin", defaults, policy)
    result.policy = parsed
    result.defaults = choices
    result.revision = digest
    result.available = true
  except ValueError: discard

proc defaults*(r: Registry): Settings =
  let raw = r.readLeaf(r.config, "defaults.lua")
  if raw.len != 0: result = parseDefaults(raw)

proc recordSource*(r: Registry; id: string): string =
  discard applicationId(id)
  result = r.readLeaf(r.records, id & ".lua")
  if result.len == 0: invalid("web application is not registered")

proc readRecord*(r: Registry; id: string): WebRecord =
  parseRecord(r.recordSource(id), id)

proc recover*(r: Registry) {.gcsafe.}

proc registrySnapshot*(r: Registry; id: string; recoverIfWritable = false): RegistrySnapshot =
  discard applicationId(id)
  if recoverIfWritable or r.lock >= 0:
    r.recover()
  elif r.readLeaf(r.state, journalLeaf, maxJournal).len > 0:
    invalid("incomplete registry transaction; run labwc-webapp reconcile")
  if r.records == -2 or r.config == -2: invalid("web application is not registered")
  r.verifyRecordRoots()
  var recordSource = newString(maxLiteralBytes + 1)
  var personalSource = newString(maxLiteralBytes + 1)
  var recordLen, personalLen: csize_t
  let leaf = id & ".lua"
  let rc = snapshotRaw(r.records, r.config, leaf.cstring, r.account.uid,
    addr recordSource[0], addr personalSource[0], csize_t(recordSource.len),
    addr recordLen, addr personalLen)
  if rc == -2: invalid("web application is not registered")
  if rc != 0 or recordLen == 0 or recordLen > csize_t(maxLiteralBytes) or
      personalLen > csize_t(maxLiteralBytes):
    invalid("web application snapshot changed or is unsafe; reopen")
  r.verifyRecordRoots()
  recordSource.setLen(int(recordLen))
  personalSource.setLen(int(personalLen))
  result.record = parseRecord(recordSource, id)
  if personalSource.len > 0: result.personal = parseDefaults(personalSource)
  result.recordRevision = revision("labwc-webapp-record", id, recordSource)
  result.personalRevision = revision("labwc-webapp-defaults", "", personalSource)
  result.userRevision = revision("labwc-webapp-user", result.recordRevision, result.personalRevision)
  result.root = rootConfiguration()

proc admitLocalResolved*(record: WebRecord; root: RootConfiguration; personal: Settings;
                         resolved: EffectiveSettings) =
  validateResolvedRequested(record, resolved, root.policy)
  if record.settings.hasKey(networkProfile) or personal.hasKey(networkProfile):
    let chosen = resolved.effective[networkProfile].text
    if not root.networkAvailable or chosen notin root.allowedNetworkProfiles:
      invalid("explicit network profile selection requires managed-network authorization")

proc admitLocalRequested*(record: WebRecord; root: RootConfiguration; personal: Settings) =
  admitLocalResolved(record, root, personal,
    resolveSettings(root.defaults, personal, record.settings, root.policy))

proc desktopText*(text: string): string =
  # XDG Desktop Entry escaping: escape backslashes, control chars, and
  # leading/trailing spaces only; keep internal spaces literal so Crystal-Dock,
  # Fuzzel, and custom menu parsers render readable names.
  result = newStringOfCap(text.len)
  for i, c in text:
    case c
    of '\\': result.add("\\\\")
    of '\n': result.add("\\n")
    of '\r': result.add("\\r")
    of '\t': result.add("\\t")
    of ' ':
      if i == 0 or i == text.high: result.add("\\s")
      else: result.add(' ')
    else: result.add(c)

proc projection*(record: WebRecord; hasIcon = false): string =
  let id = applicationId(record.id)
  let iconName = if hasIcon: id else: "web-browser"
  let categories = if record.categories.len == 0: "Network;" else: record.categories.join(";") & ";"
  result = "[Desktop Entry]\nType=Application\nName=" & desktopText(record.name) &
    "\nComment=" & desktopText(record.comment) &
    "\nIcon=" & iconName & "\nTerminal=false\nDBusActivatable=false\n" &
    "StartupNotify=false\nStartupWMClass=" & id & "\nCategories=" & categories &
    "\nExec=" & launcher & " %k --\nActions=TemporaryProfile;\n\n" &
    "[Desktop Action TemporaryProfile]\nName=Temporary Profile\nExec=" & launcher &
    " %k --action=TemporaryProfile --\n"

proc appendField(target: var string; value: string) =
  target.add($value.len & "\n")
  target.add(value)

proc takeField(raw: string; cursor: var int; limit: int): string =
  let newline = raw.find('\n', cursor)
  if newline < cursor or newline - cursor notin 1..6: invalid("invalid registry journal")
  let length = raw[cursor..<newline]
  if not length.allCharsInSet({'0'..'9'}) or (length.len > 1 and length[0] == '0'): invalid()
  let n = parseInt(length)
  cursor = newline + 1
  if n > limit or n > raw.len - cursor: invalid()
  result = raw[cursor ..< cursor + n]
  cursor += n

proc reservation(record: WebRecord): string =
  # Never persist the private URL or profile contents in a tombstone. A
  # deliberate restore is limited to the original ID and exact origin.
  revision("labwc-webapp-retained", record.id, record.url.origin) & "\n"

proc encode(intent: Intent): string =
  # Internal transaction frame, not a Lua configuration schema/version.
  result.appendField(intent.id)
  result.appendField(intent.oldRecord)
  result.appendField(intent.newRecord)
  result.appendField(intent.oldProjection)
  result.appendField(intent.oldReservation)
  result.appendField(intent.newReservation)
  result.appendField(intent.oldIconReceipt)
  result.appendField(intent.newIconReceipt)
  if result.len > maxJournal: invalid("registry journal limit exceeded")

proc decode(raw: string): Intent =
  var cursor = 0
  result.id = takeField(raw, cursor, 64)
  discard applicationId(result.id)
  result.oldRecord = takeField(raw, cursor, maxLiteralBytes)
  result.newRecord = takeField(raw, cursor, maxLiteralBytes)
  result.oldProjection = takeField(raw, cursor, maxLiteralBytes)
  result.oldReservation = takeField(raw, cursor, 65)
  result.newReservation = takeField(raw, cursor, 65)
  if cursor < raw.len:
    result.oldIconReceipt = takeField(raw, cursor, 65)
    result.newIconReceipt = takeField(raw, cursor, 65)
  if cursor != raw.len or (result.oldRecord.len == 0 and result.newRecord.len == 0):
    invalid("invalid registry journal")
  if result.oldIconReceipt.len > 0 and not validIconReceipt(result.oldIconReceipt):
    invalid("invalid registry icon receipt")
  if result.newIconReceipt.len > 0 and not validIconReceipt(result.newIconReceipt):
    invalid("invalid registry icon receipt")
  if result.newRecord.len == 0:
    let previous = parseRecord(result.oldRecord, result.id)
    let prevProjPlain = projection(previous, false)
    let prevProjIcon = projection(previous, true)
    if result.oldReservation.len != 0 or result.newIconReceipt.len != 0 or
        (result.newReservation.len > 0 and result.newReservation != reservation(previous)) or
        (result.oldProjection.len > 0 and result.oldProjection != prevProjPlain and
         result.oldProjection != prevProjIcon):
      invalid("invalid registry removal journal")
  else:
    let next = parseRecord(result.newRecord, result.id)
    if result.newReservation.len != 0 or
        (result.oldReservation.len > 0 and
         (result.oldRecord.len != 0 or result.oldReservation != reservation(next))) or
        (result.oldRecord.len == 0 and result.oldProjection.len != 0):
      invalid("invalid registry registration journal")
    if result.oldRecord.len > 0: discard parseRecord(result.oldRecord, result.id)

proc collision(r: Registry; id: string) =
  let leaf = desktopId(id)
  for root in [systemDesktop, localSystemDesktop]:
    if collisionRaw(root.cstring, leaf.cstring) != 0:
      invalid("reserved desktop ID collides with a system entry")
  if r.desktops >= 0 and localCollisionRaw(r.desktops, leaf.cstring, r.account.uid) != 0:
    invalid("reserved desktop ID collides with a nested local launcher")

proc retainedLeaf(id: string): string =
  discard applicationId(id)
  id & ".retained"

proc hasPrivateProfile(r: Registry; id: string): bool =
  discard applicationId(id)
  # Inspect only the exact roots of this registration. No browser database
  # is opened and no contents are enumerated or removed.
  for path in [@[".local", "share", "labwc", "web-apps"],
               @[".cache", "labwc", "web-apps"],
               @[".local", "state", "labwc", "web-apps"]]:
    var parent = chain(r.home, path, r.account.uid, false, true)
    defer: release(parent)
    var profile = child(parent, id, r.account.uid, false, true)
    defer: release(profile)
    if profile >= 0: result = true

proc hasRetainedProfile*(r: Registry; id: string): bool =
  discard applicationId(id)
  r.readLeaf(r.state, retainedLeaf(id)).len > 0 or r.hasPrivateProfile(id)

proc hasRegistration*(r: Registry; id: string): bool =
  discard applicationId(id)
  r.readLeaf(r.records, id & ".lua").len > 0

proc seededMarkerPresent*(r: Registry): bool =
  r.readLeaf(r.state, seededLeaf, 64).len > 0

proc markPredefinedSeeded*(r: Registry) =
  let current = r.readLeaf(r.state, seededLeaf, 64)
  if current != "v1\n":
    r.replaceLeaf(r.state, seededLeaf, current, "v1\n")

proc requireNoRuntime*(r: Registry; id: string) =
  discard applicationId(id)
  if r.account.runtime.len > 0:
    let live = queryLiveInstances(r.account.runtime, r.account.uid, id)
    if live.len > 0:
      invalid("web application is running; stop it before removal, purge, or restore")
  var runtime = runtimeRootRaw(r.account.runtime.cstring, r.account.uid)
  if runtime == -2: return
  if runtime < 0: invalid("unsafe web application runtime root")
  defer: release(runtime)
  var parent = chain(runtime, ["labwc", "web-apps"], r.account.uid, false, true)
  defer: release(parent)
  var app = child(parent, id, r.account.uid, false, true)
  defer: release(app)
  if app >= 0: invalid("web application may be active; stop it before removal or restore")

proc healProjectionModes(r: Registry; id: string) =
  ## Self-heal strictly owned, single-link, non-symlink 0600 -> 0644 projection drift.
  if r.desktops >= 0:
    discard healProjectionModeRaw(r.desktops, desktopId(id).cstring, r.account.uid)
  if r.icons >= 0:
    discard healProjectionModeRaw(r.icons, iconLeaf(id).cstring, r.account.uid)

proc applyIntent(r: Registry; raw: string) =
  r.verifyRoots()
  let intent = decode(raw)
  r.healProjectionModes(intent.id)
  let leaf = desktopId(intent.id)
  let recordLeaf = intent.id & ".lua"
  let iLeaf = iconLeaf(intent.id)
  let iReceiptLeaf = iconReceiptLeaf(intent.id)
  let removing = intent.newRecord.len == 0
  let restoring = intent.oldReservation.len != 0
  let desired = if removing: "" else: projection(parseRecord(intent.newRecord, intent.id), intent.newIconReceipt.len > 0)
  let current = r.readLeaf(r.records, recordLeaf)
  let receipt = r.readLeaf(r.receipts, leaf)
  let desktop = r.readLeaf(r.desktops, leaf, mode = 0o644)
  let currentIconReceipt = r.readLeaf(r.receipts, iReceiptLeaf)
  let tombstone = retainedLeaf(intent.id)
  let reserved = r.readLeaf(r.state, tombstone)
  if reserved != intent.oldReservation and reserved != intent.newReservation:
    invalid("retained profile reservation changed during recovery")
  if removing or intent.oldRecord.len == 0:
    r.requireNoRuntime(intent.id)
  if restoring and reserved.len == 0 and current != intent.newRecord:
    invalid("retained profile reservation disappeared before restoration")
  if (removing and intent.newReservation.len == 0) or
      (intent.oldRecord.len == 0 and not restoring):
    if r.hasPrivateProfile(intent.id):
      invalid("profile appeared during transaction; registry recovery requires review")
  if current != intent.oldRecord and current != intent.newRecord:
    invalid("registry record changed during recovery")
  if receipt != intent.oldProjection and receipt != desired:
    invalid("registry projection ownership changed")
  if currentIconReceipt != intent.oldIconReceipt and currentIconReceipt != intent.newIconReceipt:
    invalid("registry icon receipt ownership changed")
  # A missing derived launcher can be recovered; an unrelated existing
  # file is never accepted just because its name is in our namespace.
  if desktop.len != 0 and desktop != intent.oldProjection and desktop != desired:
    invalid("local launcher conflict; no unrelated launcher was replaced")
  if removing:
    # Reserve retained profile identity before the canonical registration
    # disappears. Recovery is idempotent after each durable transition.
    if reserved != intent.newReservation:
      r.replaceLeaf(r.state, tombstone, reserved, intent.newReservation)
    if current.len > 0: r.removeLeaf(r.records, recordLeaf, current)
    if desktop.len > 0: r.removeLeaf(r.desktops, leaf, desktop, 0o644)
    if receipt.len > 0: r.removeLeaf(r.receipts, leaf, receipt)
    if intent.oldIconReceipt.len > 0 and r.icons >= 0:
      let curPng = r.readBlob(r.icons, iLeaf, mode = 0o644)
      if curPng.len > 0 and iconReceiptDigest(intent.id, curPng) == intent.oldIconReceipt:
        r.removeBlob(r.icons, iLeaf, curPng, mode = 0o644)
    if currentIconReceipt.len > 0:
      r.removeLeaf(r.receipts, iReceiptLeaf, currentIconReceipt)
  else:
    r.collision(intent.id)
    if current != intent.newRecord:
      r.replaceLeaf(r.records, recordLeaf, current, intent.newRecord)
    if intent.newIconReceipt.len == 0 and intent.oldIconReceipt.len > 0 and r.icons >= 0:
      let curPng = r.readBlob(r.icons, iLeaf, mode = 0o644)
      if curPng.len > 0 and iconReceiptDigest(intent.id, curPng) == intent.oldIconReceipt:
        r.removeBlob(r.icons, iLeaf, curPng, mode = 0o644)
    if currentIconReceipt != intent.newIconReceipt:
      if intent.newIconReceipt.len == 0:
        if currentIconReceipt.len > 0: r.removeLeaf(r.receipts, iReceiptLeaf, currentIconReceipt)
      else:
        r.replaceLeaf(r.receipts, iReceiptLeaf, currentIconReceipt, intent.newIconReceipt)
    if desktop != desired:
      r.replaceLeaf(r.desktops, leaf, desktop, desired, 0o644)
    if receipt != desired:
      r.replaceLeaf(r.receipts, leaf, receipt, desired)
    if reserved.len > 0: r.removeLeaf(r.state, tombstone, reserved)
  r.removeLeaf(r.state, journalLeaf, raw)

proc recover*(r: Registry) {.gcsafe.} =
  var pending = r.readLeaf(r.state, journalLeaf, maxJournal)
  if pending.len == 0: return
  if r.lock < 0:
    # Read-only callers may open an existing registry without initializing
    # directories. Recovery requires the existing cooperating writer lock.
    if r.state < 0 or r.receipts < 0 or r.desktops < 0: invalid("incomplete registry transaction")
    r.lock = lockRaw(r.state, r.account.uid)
    if r.lock < 0: invalid("registry recovery is busy")
    pending = r.readLeaf(r.state, journalLeaf, maxJournal)
    if pending.len == 0: return
  r.applyIntent(pending)

proc filenames(r: Registry): seq[string] =
  if r.records == -2: return
  var bytes = newString(maxJournal)
  let n = listRaw(r.records, r.account.uid, addr bytes[0], csize_t(bytes.len))
  if n < 0 or n > bytes.len: invalid("registry enumeration limit exceeded")
  bytes.setLen(int(n))
  if n == 0: return
  if bytes[^1] != '\0': invalid()
  bytes.setLen(bytes.len - 1)
  result = bytes.split('\0')
  if result.len > maxRegistrations: invalid("registry contains too many records")
  result.sort()

proc recordFilenames*(r: Registry; recoverIfWritable = false): seq[string] =
  if recoverIfWritable or r.lock >= 0:
    r.recover()
  elif r.readLeaf(r.state, journalLeaf, maxJournal).len > 0:
    invalid("incomplete registry transaction; run labwc-webapp reconcile")
  r.filenames()

proc statRecordLeaf*(r: Registry; id: string; meta: var LeafStat): bool =
  if r.records < 0: return false
  statLeafRaw(r.records, (id & ".lua").cstring, r.account.uid, 0o600, addr meta[0]) == 0

proc statIconLeaves*(r: Registry; id: string; receiptMeta, iconMeta: var LeafStat): int =
  ## Returns 1 when owned receipt (0600) and icon PNG (0644) both pass stat checks,
  ## 0 when either is cleanly absent (ENOENT), or -1 on unsafe/drifted state.
  if r.receipts < 0 or r.icons < 0: return 0
  let rrc = statLeafRaw(r.receipts, iconReceiptLeaf(id).cstring, r.account.uid, 0o600, addr receiptMeta[0])
  if rrc == -2: return 0
  if rrc != 0: return -1
  let irc = statLeafRaw(r.icons, iconLeaf(id).cstring, r.account.uid, 0o644, addr iconMeta[0])
  if irc == -2: return 0
  if irc != 0: return -1
  1

proc list*(r: Registry; recoverIfWritable = false): seq[RegistryRow] =
  if recoverIfWritable or r.lock >= 0:
    r.recover()
  elif r.readLeaf(r.state, journalLeaf, maxJournal).len > 0:
    invalid("incomplete registry transaction; run labwc-webapp reconcile")
  let deadline = getMonoTime() + initDuration(seconds = 5)
  for name in r.filenames():
    if getMonoTime() >= deadline: invalid("registry snapshot deadline exceeded")
    let id = name[0 ..< name.len - 4]
    if not validId(id):
      result.add(RegistryRow(error: "invalid registration filename"))
      continue
    try: result.add(RegistryRow(record: r.readRecord(id)))
    except ValueError:
      result.add(RegistryRow(record: WebRecord(id: id), error: "invalid registration"))

proc save*(r: Registry; record: WebRecord; expected = ""; restore = false) =
  r.recover()
  r.verifyRoots()
  let id = record.id
  r.healProjectionModes(id)
  let desktop = desktopId(id)
  r.collision(id)
  let leaf = id & ".lua"
  let current = r.readLeaf(r.records, leaf)
  if current != expected: invalid("registration changed or ID is already registered")
  let reserved = r.readLeaf(r.state, retainedLeaf(id))
  if current.len == 0:
    r.requireNoRuntime(id)
    if restore:
      if reserved.len == 0 or reserved != reservation(record):
        invalid("restore requires a retained profile for this exact ID and origin")
    elif reserved.len > 0 or r.hasPrivateProfile(id):
      invalid("retained profile reserves this ID; use explicit restore or choose another ID")
  elif restore or reserved.len > 0:
    invalid("registration and retained profile reservation conflict")
  let root = rootConfiguration()
  let personal = r.defaults()
  if current.len == 0 and r.filenames().len >= root.policy.registryLimit:
    invalid("registry capacity reached")
  admitLocalRequested(record, root, personal)
  let nextRecord = serializeRecord(record)
  let previous = r.readLeaf(r.receipts, desktop)
  let published = r.readLeaf(r.desktops, desktop, mode = 0o644)
  let iconReceipt = r.readLeaf(r.receipts, iconReceiptLeaf(id))
  let hasIcon = validIconReceipt(iconReceipt) and r.hasOwnedIcon(id)
  let effIconReceipt = if hasIcon: iconReceipt else: ""
  if (published.len != 0 and previous != published) or
      (current.len == 0 and previous.len != 0):
    invalid("local launcher conflicts with registration projection")
  if current == nextRecord and previous == published and
      published == projection(record, hasIcon) and iconReceipt == effIconReceipt:
    return
  let intent = Intent(id: id, oldRecord: current, newRecord: nextRecord,
                      oldProjection: previous, oldReservation: reserved,
                      oldIconReceipt: iconReceipt, newIconReceipt: effIconReceipt)
  let pending = encode(intent)
  r.replaceLeaf(r.state, journalLeaf, "", pending)
  r.applyIntent(pending)

proc removeRegistration*(r: Registry; id: string) =
  ## Ordinary local unregister only: never remove cookies, cache, storage,
  ## permission history or any profile directory. Verified live instances block
  ## removal fail-closed.
  r.recover()
  r.verifyRoots()
  r.requireNoRuntime(id)
  r.healProjectionModes(id)
  let source = r.recordSource(id)
  let record = parseRecord(source, id)
  let leaf = desktopId(id)
  let previous = r.readLeaf(r.receipts, leaf)
  let published = r.readLeaf(r.desktops, leaf, mode = 0o644)
  let oldIconReceipt = r.readLeaf(r.receipts, iconReceiptLeaf(id))
  if r.readLeaf(r.state, retainedLeaf(id)).len > 0:
    invalid("registration and retained profile reservation conflict")
  let validPrev = previous == projection(record, false) or previous == projection(record, true)
  if (previous.len > 0 and not validPrev) or
      (published.len > 0 and published != previous):
    invalid("local launcher conflict; reconcile the registration before removal")
  let retained = if r.hasPrivateProfile(id): reservation(record) else: ""
  let pending = encode(Intent(id: id, oldRecord: source, oldProjection: previous,
                              newReservation: retained, oldIconReceipt: oldIconReceipt))
  r.replaceLeaf(r.state, journalLeaf, "", pending)
  r.applyIntent(pending)

proc reconcile*(r: Registry; id: string) =
  # Explicitly reconcile a direct edit without changing the canonical record.
  # The same lock, journal and policy checks protect derived publication.
  r.recover()
  r.verifyRoots()
  r.healProjectionModes(id)
  let source = r.recordSource(id)
  let record = parseRecord(source, id)
  if r.readLeaf(r.state, retainedLeaf(id)).len > 0:
    invalid("registration and retained profile reservation conflict")
  let root = rootConfiguration()
  admitLocalRequested(record, root, r.defaults())
  r.collision(id)
  let leaf = desktopId(id)
  let previous = r.readLeaf(r.receipts, leaf)
  let published = r.readLeaf(r.desktops, leaf, mode = 0o644)
  let iconReceipt = r.readLeaf(r.receipts, iconReceiptLeaf(id))
  let hasIcon = validIconReceipt(iconReceipt) and r.hasOwnedIcon(id)
  let effIconReceipt = if hasIcon: iconReceipt else: ""
  if published.len != 0 and published != previous:
    invalid("local launcher conflicts with registration projection")
  if previous == published and published == projection(record, hasIcon) and
      iconReceipt == effIconReceipt: return
  let pending = encode(Intent(id: id, oldRecord: source, newRecord: source,
                              oldProjection: previous,
                              oldIconReceipt: iconReceipt, newIconReceipt: effIconReceipt))
  r.replaceLeaf(r.state, journalLeaf, "", pending)
  r.applyIntent(pending)

proc installIconBytes*(r: Registry; id: string; pngBytes: string) =
  ## Atomically install a validated 128x128 PNG icon for an existing registration,
  ## record its owned SHA-256 receipt, and update the .desktop Icon= projection.
  if pngBytes.len < 8 or pngBytes.len > maxIconBlobBytes:
    invalid("invalid rasterized icon bytes")
  r.recover()
  r.verifyRoots()
  if r.icons < 0: invalid("icon directory unavailable")
  r.healProjectionModes(id)
  let source = r.recordSource(id)
  let record = parseRecord(source, id)
  let root = rootConfiguration()
  admitLocalRequested(record, root, r.defaults())
  let leaf = desktopId(id)
  let iLeaf = iconLeaf(id)
  let iReceiptLeaf = iconReceiptLeaf(id)
  let previous = r.readLeaf(r.receipts, leaf)
  let published = r.readLeaf(r.desktops, leaf, mode = 0o644)
  if published.len != 0 and published != previous:
    invalid("local launcher conflicts with registration projection")
  let oldReceipt = r.readLeaf(r.receipts, iReceiptLeaf)
  let oldPng = r.readBlob(r.icons, iLeaf, mode = 0o644)
  if oldPng.len > 0:
    if not validIconReceipt(oldReceipt) or iconReceiptDigest(id, oldPng) != oldReceipt:
      invalid("local hicolor icon conflicts with owned icon receipt; refusing overwrite")
  let newReceipt = iconReceiptDigest(id, pngBytes)
  r.replaceBlob(r.icons, iLeaf, oldPng, pngBytes, mode = 0o644)
  let pending = encode(Intent(id: id, oldRecord: source, newRecord: source,
                              oldProjection: previous,
                              oldIconReceipt: oldReceipt, newIconReceipt: newReceipt))
  r.replaceLeaf(r.state, journalLeaf, "", pending)
  r.applyIntent(pending)

proc removeIcon*(r: Registry; id: string) =
  ## Remove ONLY an owned hicolor icon and revert the .desktop launcher to Icon=web-browser.
  r.recover()
  r.verifyRoots()
  r.healProjectionModes(id)
  let source = r.recordSource(id)
  let record = parseRecord(source, id)
  let root = rootConfiguration()
  admitLocalRequested(record, root, r.defaults())
  let leaf = desktopId(id)
  let iLeaf = iconLeaf(id)
  let iReceiptLeaf = iconReceiptLeaf(id)
  let previous = r.readLeaf(r.receipts, leaf)
  let published = r.readLeaf(r.desktops, leaf, mode = 0o644)
  if published.len != 0 and published != previous:
    invalid("local launcher conflicts with registration projection")
  let oldReceipt = r.readLeaf(r.receipts, iReceiptLeaf)
  let oldPng = if r.icons >= 0: r.readBlob(r.icons, iLeaf, mode = 0o644) else: ""
  if oldReceipt.len == 0 and oldPng.len == 0:
    return
  if oldPng.len > 0 and (not validIconReceipt(oldReceipt) or iconReceiptDigest(id, oldPng) != oldReceipt):
    invalid("local hicolor icon is not owned by this registration")
  let pending = encode(Intent(id: id, oldRecord: source, newRecord: source,
                              oldProjection: previous,
                              oldIconReceipt: oldReceipt, newIconReceipt: ""))
  r.replaceLeaf(r.state, journalLeaf, "", pending)
  r.applyIntent(pending)

proc purgeProfile*(r: Registry; id: string) =
  ## Permanently remove registration (if present), owned icon/launcher projections,
  ## private profile directories (~/.local/share, ~/.cache, ~/.local/state), and
  ## retained tombstone. Fails closed if any live instance or persistent writer lock exists.
  discard applicationId(id)
  r.recover()
  r.verifyRoots()
  r.requireNoRuntime(id)
  var writerFd = tryWriterLockRaw(r.state, id.cstring, r.account.uid)
  if writerFd == -3:
    invalid("web application profile writer lock is active; stop the application first")
  if writerFd == -1:
    invalid("unsafe web application profile writer lock")
  defer: release(writerFd)
  # Double-check live sockets after acquiring the persistent writer lock
  r.requireNoRuntime(id)
  if r.readLeaf(r.records, id & ".lua").len > 0:
    r.removeRegistration(id)
  else:
    # Remove any lingering owned icon even if already unregistered
    let oldReceipt = r.readLeaf(r.receipts, iconReceiptLeaf(id))
    if validIconReceipt(oldReceipt) and r.icons >= 0:
      let curPng = r.readBlob(r.icons, iconLeaf(id), mode = 0o644)
      if curPng.len > 0 and iconReceiptDigest(id, curPng) == oldReceipt:
        r.removeBlob(r.icons, iconLeaf(id), curPng, mode = 0o644)
      r.removeLeaf(r.receipts, iconReceiptLeaf(id), oldReceipt)
  # Purge owned private profile subtrees via openat2(RESOLVE_BENEATH|NO_SYMLINKS|NO_XDEV)
  for path in [@[".local", "share", "labwc", "web-apps"],
               @[".cache", "labwc", "web-apps"],
               @[".local", "state", "labwc", "web-apps"]]:
    var parent = chain(r.home, path, r.account.uid, false, true)
    if parent == -2: continue
    defer: release(parent)
    if purgeTreeRaw(parent, id.cstring, r.account.uid) != 0:
      invalid("failed to safely purge owned web application profile directory")
  let tombstone = retainedLeaf(id)
  let reserved = r.readLeaf(r.state, tombstone)
  if reserved.len > 0:
    r.removeLeaf(r.state, tombstone, reserved)

proc saveDefaults*(r: Registry; choices: Settings; expected: string) =
  r.recover()
  let root = rootConfiguration()
  let candidate = WebRecord(settings: choices)
  admitLocalRequested(candidate, root, initTable[WebSetting, SettingValue]())
  r.replaceLeaf(r.config, "defaults.lua", expected, serializeDefaults(choices))

proc defaultsSource*(r: Registry): string =
  r.readLeaf(r.config, "defaults.lua")

proc recordRevision*(r: Registry; id: string): string =
  revision("labwc-webapp-record", id, r.recordSource(id))

proc importRecord*(r: Registry; selected: string): tuple[record: WebRecord, revision: string] =
  var relative = selected
  if selected.startsWith("/"):
    let prefix = r.account.home & "/"
    if not selected.startsWith(prefix): invalid("import must be under the verified account home")
    relative = selected[prefix.len..^1]
  if relative.len notin 1..4095 or '\0' in relative: invalid("invalid import file")
  var raw = newString(maxLiteralBytes + 1)
  let n = importRaw(r.home, relative.cstring, r.account.uid, addr raw[0], csize_t(raw.len))
  if n <= 0 or n > maxLiteralBytes: invalid("unsafe or unavailable import file")
  raw.setLen(int(n))
  result.record = parseImport(raw)
  result.revision = revision("labwc-webapp-import", result.record.id, raw)
  let root = rootConfiguration()
  admitLocalRequested(result.record, root, r.defaults())

proc registryJournalSelfTest*(): bool =
  # Pure contract source; no local account, profile, lock, or filesystem
  # access. The operator separately verifies each crash boundary on disk.
  let record = parseRecord("""return {id='mail',name='Mail',
    url='https://example.com/private?secret=x',profile='persistent'}""", "mail")
  let source = serializeRecord(record)
  let desktop = projection(record)
  let held = reservation(record)
  let retained = decode(encode(Intent(id: record.id, oldRecord: source,
    oldProjection: desktop, newReservation: held)))
  if retained.newRecord.len != 0 or retained.newReservation != held or
      "secret" in held or "example.com" in held: return false
  let restored = decode(encode(Intent(id: record.id, newRecord: source,
    oldReservation: held)))
  if restored.oldReservation != held or restored.newReservation.len != 0: return false
  let ordinary = decode(encode(Intent(id: record.id, oldRecord: source,
    oldProjection: desktop)))
  if ordinary.newRecord.len != 0 or ordinary.newReservation.len != 0: return false
  let iconDigest = iconReceiptDigest(record.id, "png-bytes")
  let iconUpdate = decode(encode(Intent(id: record.id, oldRecord: source, newRecord: source,
    oldProjection: desktop, newIconReceipt: iconDigest)))
  if iconUpdate.newIconReceipt != iconDigest or iconUpdate.oldIconReceipt.len != 0: return false
  let iconRemoval = decode(encode(Intent(id: record.id, oldRecord: source,
    oldProjection: projection(record, true), oldIconReceipt: iconDigest)))
  if iconRemoval.oldIconReceipt != iconDigest or iconRemoval.newIconReceipt.len != 0: return false
  for malformed in [Intent(id: record.id), Intent(id: record.id, oldRecord: source,
      oldProjection: "foreign desktop data"), Intent(id: record.id, newRecord: source,
      oldReservation: "foreign profile"), Intent(id: record.id, oldRecord: source,
      newRecord: source, newReservation: held), Intent(id: record.id, oldRecord: source,
      newRecord: source, newIconReceipt: "not-a-sha256")]:
    try:
      discard decode(encode(malformed))
      return false
    except ValueError: discard
  true
