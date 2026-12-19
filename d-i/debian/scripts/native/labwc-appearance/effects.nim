## File transaction primitives on the existing appearance locks and journals.
## This module has no GTK, Lua, session command or Polkit dependency.
## External effects are coordinated by a higher-level owner; a durable
## decision is never converted into rollback after a lost acknowledgement.
import std/[options, strutils]
import bounded_json, safe_fs, journal, registry, model, snapshot

type
  Pending* = object
    journal*: Journal
    raw*: string
  Completion* = object
    rootFinalized*, dockRestored*: bool
    settingsObserved*: Option[Settings]

proc loadPending*(state: var Tree; scope: JournalScope): Option[Pending] =
  let raw = state.read(journalPath(scope), MaxJournalBytes, exactMode = 0o600)
  if raw.isNone: return none(Pending)
  return some(Pending(journal: parseJournal(raw.get(), scope), raw: raw.get()))

proc accountPending*(home: var Tree): Option[Pending] =
  let fields = loadPending(home, accountFields)
  let theme = loadPending(home, accountTheme)
  if fields.isSome and theme.isSome:
    invalid("competing account appearance recovery records retained")
  return if fields.isSome: fields else: theme

proc rootPending*(state: var Tree): Option[Pending] =
  # Older distinct field evidence is never silently replayed or removed.
  if state.read("fields-pending.json", MaxJournalBytes).isSome:
    invalid("unresolved legacy greeter recovery evidence")
  let appearance = loadPending(state, rootGreeter)
  let wallpaper = loadPending(state, rootWallpaper)
  if appearance.isSome and wallpaper.isSome:
    invalid("competing greeter recovery records retained")
  return if appearance.isSome: appearance else: wallpaper

proc verifyScope(state: var Tree; lease: var Lease; scope: JournalScope) =
  state.verifyFor(lease, if scope in {accountFields, accountTheme}: UserLockPath else: RootLockPath)

proc durable(state: var Tree; lease: var Lease; pending: Pending): Journal =
  verifyScope(state, lease, pending.journal.scope)
  let raw = state.read(journalPath(pending.journal.scope), MaxJournalBytes, exactMode = 0o600)
  if raw.isNone or raw.get() != pending.raw:
    invalid("appearance journal no longer matches durable evidence")
  result = parseJournal(raw.get(), pending.journal.scope)
  if encodeJournal(result) != encodeJournal(pending.journal):
    invalid("in-memory appearance journal differs from durable evidence")

proc beginJournal*(state: var Tree; lease: var Lease; value: Journal): Pending =
  verifyScope(state, lease, value.scope)
  let previous = if value.scope in {accountFields, accountTheme}:
                   accountPending(state)
                 else: rootPending(state)
  if previous.isSome: invalid("appearance recovery must finish before new work")
  result.journal = value
  if value.phase != prepared or
      (value.scope in {accountFields, accountTheme} and value.filesStarted):
    invalid("new journal must be prepared before effects")
  result.raw = encodeJournal(value)
  state.replaceExpected(journalPath(value.scope), none(string), some(result.raw),
    mode = 0o600, preserveMode = false)

proc persist(state: var Tree; lease: var Lease; pending: var Pending; next: Journal) =
  if next.scope != pending.journal.scope or next.token != pending.journal.token:
    invalid("appearance journal identity changed")
  discard durable(state, lease, pending)
  let encoded = encodeJournal(next)
  state.replaceExpected(journalPath(next.scope), some(pending.raw), some(encoded),
    mode = 0o600, preserveMode = false)
  # Advance in-memory state only after durable publication. If the result is
  # uncertain, reload the actual journal and reconcile; never blindly retry.
  pending.raw = encoded
  pending.journal = next

proc replacePreparation*(state: var Tree; lease: var Lease; pending: var Pending;
                         replacement: Journal) =
  ## Crystal-Dock shutdown can legitimately rewrite QSettings. Retain the
  ## pre-stop journal until a fully fresh preparation has been published.
  let previous = pending.journal
  if previous.scope notin {accountFields, accountTheme} or
      previous.phase != prepared or previous.filesStarted or
      replacement.phase != prepared or replacement.filesStarted or
      replacement.scope != previous.scope or replacement.token != previous.token or
      replacement.greeter != previous.greeter or
      replacement.dockRunning != previous.dockRunning or
      replacement.oldSettings != previous.oldSettings or
      replacement.newSettings != previous.newSettings:
    invalid("invalid replacement of pre-write preparation")
  persist(state, lease, pending, replacement)

proc beginWrites*(state: var Tree; lease: var Lease; pending: var Pending) =
  if pending.journal.scope notin {accountFields, accountTheme} or
      pending.journal.phase != prepared or pending.journal.filesStarted:
    invalid("appearance file effects already started")
  var next = pending.journal
  next.filesStarted = true
  persist(state, lease, pending, next)

proc current(tree: var Tree; scope: JournalScope; path: string): Option[string] =
  let mode = if scope in {rootGreeter, rootWallpaper}: 0o644 else: 0
  return tree.read(path, journal.MaxImageBytes, exactMode = mode)

proc checkImages*(tree: var Tree; value: Journal; expectNew: bool) =
  validateJournal(value)
  for image in value.images:
    let expected = if expectNew: image.after else: image.before
    if current(tree, value.scope, image.path) != expected:
      invalid("appearance recovery images do not match authoritative files")

proc applyImages(tree: var Tree; lease: var Lease; value: Journal) =
  validateJournal(value)
  if value.phase != prepared or
      (value.scope in {accountFields, accountTheme} and not value.filesStarted):
    invalid("file publication requires durable prepared decision")
  lease.verify()
  checkImages(tree, value, false)
  let root = value.scope in {rootGreeter, rootWallpaper}
  for image in value.images:
    lease.verify()
    # replaceExpected rechecks each old image immediately before its
    # individual publication, not just once before a multi-file sequence.
    let preserve = not root and image.path != UserStatePath
    # The legacy account coordinator may create an absent optional native
    # file. Create only the validated journal path's parent and only after
    # the prepared decision is durable. Root journals cannot create CSS.
    if not root and image.before.isNone and image.after.isSome:
      let slash = image.path.rfind('/')
      if slash <= 0: invalid("missing account image parent")
      tree.mkdir(image.path[0 ..< slash])
    tree.replaceExpected(image.path, image.before, image.after,
      mode = (if root: 0o644 else: 0o600), preserveMode = preserve)
  checkImages(tree, value, true)

proc rollbackImages(tree: var Tree; lease: var Lease; value: Journal) =
  validateJournal(value)
  if value.phase != prepared: invalid("committed appearance must not be rolled back")
  if value.scope in {accountFields, accountTheme} and not value.filesStarted:
    return # Dock shutdown may have changed files before any appearance write.
  lease.verify()
  for image in value.images:
    let actual = current(tree, value.scope, image.path)
    if actual != image.before and actual != image.after:
      invalid("external appearance edit prevents automatic rollback")
  let root = value.scope in {rootGreeter, rootWallpaper}
  if value.images.len > 0:
    for index in countdown(value.images.high, 0):
      lease.verify()
      let image = value.images[index]
      let actual = current(tree, value.scope, image.path)
      if actual == image.before: continue
      if actual != image.after:
        invalid("external appearance edit during rollback; journal retained")
      if not root and image.after.isNone and image.before.isSome:
        let slash = image.path.rfind('/')
        if slash <= 0: invalid("missing account rollback parent")
        tree.mkdir(image.path[0 ..< slash])
      tree.replaceExpected(image.path, image.after, image.before,
        mode = (if root: 0o644 else: 0o600),
        preserveMode = not root and image.path != UserStatePath)
  checkImages(tree, value, false)

proc applyAccountImages*(home: var Tree; lease: var Lease; pending: Pending) =
  let value = durable(home, lease, pending)
  if value.scope notin {accountFields, accountTheme}: invalid("not an account journal")
  applyImages(home, lease, value)

proc rollbackAccountImages*(home: var Tree; lease: var Lease; pending: Pending) =
  let value = durable(home, lease, pending)
  if value.scope notin {accountFields, accountTheme}: invalid("not an account journal")
  rollbackImages(home, lease, value)

proc applyRootImages*(state, config: var Tree; lease: var Lease; pending: Pending) =
  let value = durable(state, lease, pending)
  if value.scope notin {rootGreeter, rootWallpaper}: invalid("not a privileged journal")
  applyImages(config, lease, value)

proc rollbackRootImages*(state, config: var Tree; lease: var Lease; pending: Pending) =
  let value = durable(state, lease, pending)
  if value.scope notin {rootGreeter, rootWallpaper}: invalid("not a privileged journal")
  rollbackImages(config, lease, value)

proc decideCommit*(home: var Tree; lease: var Lease; pending: var Pending) =
  ## Call only after all required root preparation and GSettings writes
  ## have succeeded. These external effects remain coordinator-owned.
  if pending.journal.scope notin {accountFields, accountTheme} or
      pending.journal.phase != prepared or not pending.journal.filesStarted:
    invalid("invalid account commit transition")
  discard durable(home, lease, pending)
  checkImages(home, pending.journal, true)
  var next = pending.journal
  next.phase = committed
  persist(home, lease, pending, next)

proc finishAccount*(home: var Tree; lease: var Lease; pending: Pending;
                    completion: Completion) =
  let value = durable(home, lease, pending)
  if value.scope notin {accountFields, accountTheme}:
    invalid("not an account recovery record")
  if value.greeter and value.filesStarted and not completion.rootFinalized:
    invalid("matching greeter recovery is not finalized")
  if value.dockRunning and not completion.dockRestored:
    invalid("prior Crystal-Dock state is not restored")
  if value.filesStarted:
    checkImages(home, value, value.phase == committed)
    let settings = if value.phase == committed: value.newSettings else: value.oldSettings
    if settings.isSome and completion.settingsObserved != settings:
      invalid("desktop settings recovery is not verified")
  lease.verify()
  home.replaceExpected(journalPath(value.scope), some(pending.raw), none(string),
    mode = 0o600, preserveMode = false)

proc finishRoot*(state, config: var Tree; lease: var Lease; pending: Pending;
                 commitDecision: bool) =
  ## Caller has independently authenticated the root action and matched its
  ## initiating UID/token. Root protocol has no account-only metadata.
  let value = durable(state, lease, pending)
  if value.scope notin {rootGreeter, rootWallpaper}:
    invalid("not a privileged recovery record")
  if not commitDecision and value.phase == committed:
    invalid("committed root appearance cannot be rolled back")
  checkImages(config, value, commitDecision)
  lease.verify()
  state.replaceExpected(journalPath(value.scope), some(pending.raw), none(string),
    mode = 0o600, preserveMode = false)

proc readSnapshotInputs*(home, greeter: var Tree;
    captured: array[TargetId, array[TargetVariant, bool]]): seq[TargetInput] =
  ## Resolve every path from fixed target identities. No user request can
  ## provide a path or mark a required base file optional.
  var total = 0
  for id in low(TargetId) .. high(TargetId):
    for variant in TargetVariant:
      if Targets[id].privileged and variant != baseVariant: continue
      var input = TargetInput(target: id, variant: variant,
        capturedVariant: captured[id][variant], status: inputAbsent)
      try:
        let bytes = if Targets[id].privileged:
                      greeter.read(Targets[id].path[12 .. ^1], journal.MaxImageBytes,
                        exactMode = 0o644)
                    else: home.read(relativeUserPath(id, variant), journal.MaxImageBytes)
        if bytes.isSome:
          input.status = inputPresent
          input.bytes = bytes.get()
      except FsFailure:
        input.status = inputUnreadable
      total += input.bytes.len
      if total > MaxSnapshotBytes: invalid("snapshot read budget exceeded")
      result.add(input)
