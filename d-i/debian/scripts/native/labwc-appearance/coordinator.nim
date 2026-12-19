## Headless transaction coordinator. No GTK main-loop blocking or ambient
## executable selection. The effect adapter has a typed, fixed contract;
## the same implementation can be driven by isolated failure fixtures.
import std/[options, strutils, tables]
import bounded_json, catalog_data, selection, palette_math, journal, safe_fs,
  effects, theme_plan, registry, model, snapshot, bounded_transport, sha256_identity

type
  EffectUncertain* = object of CatchableError
  SessionOps* = object
    dockActive*: proc(): bool {.closure.}
    dockStop*, dockStart*: proc() {.closure.}
    getSettings*: proc(): Settings {.closure.}
    putSettings*: proc(value: Settings) {.closure.}
    preflightTheme*: proc(identity: string) {.closure.}
    preflightAsset*: proc(name: string; pointer: bool) {.closure.}
    rootTheme*: proc(profile: Option[string]; mode: ColorMode; token: string) {.closure.}
    rootFields*: proc(updates: Table[string, string]; token: string) {.closure.}
    rootFinalize*: proc(token: string; commitDecision: bool) {.closure.}
    rootCache*: proc(name, token: string) {.closure.}
    refresh*: proc(scopes: set[SelectionScope]): seq[string] {.closure.}
  OperationResult* = object
    changed*: bool
    warnings*: seq[string]
  Operation = object
    journal: Journal
    expected: NativeImages
    scopes: set[SelectionScope]
    dockQuiescence: bool
    greeterProfile: Option[string]
    mode: ColorMode
    greeterFields: Table[string, string]
    iconCache: Option[string]
  Rebuild = proc(home, greeter: var Tree): Operation {.closure.}

proc checkOps(ops: SessionOps) =
  if ops.dockActive == nil or ops.dockStop == nil or ops.dockStart == nil or
      ops.getSettings == nil or ops.putSettings == nil or ops.preflightTheme == nil or
      ops.preflightAsset == nil or ops.rootTheme == nil or ops.rootFields == nil or
      ops.rootFinalize == nil or ops.rootCache == nil or ops.refresh == nil:
    invalid("incomplete appearance effect adapter")

proc scope(component: ComponentId): SelectionScope =
  case component
  of cLabwcMenu: scopeTheme
  of cFuzzel: scopeFuzzel
  of cWaybar: scopeWaybar
  of cTaskview: scopeTaskview
  of cCalendarPopup: scopeCalendarPopup
  of cDock: scopeDock
  of cGreeter: scopeGreeter
  of cTerminal: scopeTerminal
  of cSwaylock: scopeSwaylock
  of cMako: scopeMako

proc themeOperation(plan: ThemePlan): Operation =
  result.journal = plan.journal
  result.expected = plan.expected
  result.scopes = plan.affected
  result.dockQuiescence = plan.dockQuiescence
  result.greeterProfile = plan.greeterProfile
  result.mode = plan.state.mode
  if plan.iconCache: result.iconCache = some(plan.state.iconTheme)

proc fieldOperation(plan: FieldPlan; token: string): Operation =
  result.journal = fieldJournal(plan, token, dockWasRunning = false)
  result.expected = initOrderedTable[string, Option[string]]()
  result.greeterFields = plan.greeterUpdates
  result.dockQuiescence = plan.dockQuiescence
  for entry in plan.userExpected:
    result.expected[relativeUserPath(entry.target, entry.variant)] = entry.before
  for component in plan.affected:
    result.scopes.incl(scope(component))

proc noChanges(op: Operation): bool =
  op.journal.images.len == 0 and not op.journal.greeter and
    op.journal.oldSettings == op.journal.newSettings

proc checkExpected(home: var Tree; expected: NativeImages) =
  for path, before in expected.pairs:
    if not allowedImage(accountTheme, path):
      invalid("unexpected appearance preparation path")
    if home.read(path, MaxImageBytes) != before:
      invalid("appearance file changed during preparation")

proc verifySettings(ops: SessionOps; desired: Settings): Settings =
  result = ops.getSettings()
  if not validSettings(result) or result != desired:
    invalid("desktop settings did not retain the expected value")

proc restoreSettings(ops: SessionOps; journal: Journal): Option[Settings] =
  if journal.oldSettings.isNone: return none(Settings)
  let old = journal.oldSettings.get()
  let newer = journal.newSettings.get()
  let actual = ops.getSettings()
  if journal.phase == committed:
    if actual != newer: invalid("committed desktop settings changed externally")
    return some(actual)
  # A multi-key GSettings update is not atomic. A partial write may contain
  # either old/new per key. A third value is external drift, not rollback
  # authority; retain the journal instead of overwriting it.
  if actual.colorScheme notin [old.colorScheme, newer.colorScheme] or
      actual.gtkTheme notin [old.gtkTheme, newer.gtkTheme]:
    invalid("desktop settings changed externally; recovery retained")
  if actual != old: ops.putSettings(old)
  return some(verifySettings(ops, old))

proc recoverAccount*(home: var Tree; lease: var Lease; ops: SessionOps;
                     wanted: JournalScope): bool =
  checkOps(ops)
  home.verifyFor(lease, UserLockPath)
  let previous = accountPending(home)
  if previous.isNone: return false
  let pending = previous.get()
  let value = pending.journal
  if value.scope != wanted:
    invalid("another appearance entrypoint has pending recovery")
  let committedDecision = value.phase == committed
  if committedDecision: checkImages(home, value, true)
  var completion: Completion
  var rootFailed, localFailed, dockFailed = false
  if value.greeter and value.filesStarted:
    try:
      ops.rootFinalize(value.token, committedDecision)
      completion.rootFinalized = true
    except CatchableError:
      rootFailed = true
  if value.filesStarted:
    try:
      if not committedDecision: rollbackAccountImages(home, lease, pending)
      completion.settingsObserved = restoreSettings(ops, value)
    except CatchableError:
      localFailed = true
  if value.dockRunning:
    try:
      if not ops.dockActive(): ops.dockStart()
      completion.dockRestored = ops.dockActive()
      if not completion.dockRestored: dockFailed = true
    except CatchableError:
      dockFailed = true
  if rootFailed or localFailed or dockFailed:
    raise newException(EffectUncertain,
      "appearance recovery incomplete; durable journal retained")
  finishAccount(home, lease, pending, completion)
  true

proc uncertain(error: ref CatchableError): bool =
  if error of EffectUncertain: return true
  if error of FsFailure:
    return cast[ref FsFailure](error).kind == fsOutcomeUnknown
  if error of TransportFailure:
    # A transport failure may have reached an authenticated root operation.
    # Do not assume process-group cleanup establishes its effect outcome.
    return true
  false

proc execute(home, greeter: var Tree; lease: var Lease; ops: SessionOps;
             initial: Operation; rebuild: Rebuild): bool =
  if initial.noChanges: return false
  var current = initial
  home.verifyFor(lease, UserLockPath)
  checkExpected(home, current.expected)
  if current.journal.oldSettings.isSome:
    discard verifySettings(ops, current.journal.oldSettings.get())
  current.journal.dockRunning = current.dockQuiescence and ops.dockActive()
  # A failure publishing the journal is handled outside the effects block:
  # no service, settings or root effect has been requested yet.
  var pending = beginJournal(home, lease, current.journal)
  try:
    if current.journal.dockRunning:
      ops.dockStop()
      if ops.dockActive(): invalid("Crystal-Dock did not quiesce")
      var newer = rebuild(home, greeter)
      if newer.expected.len != current.expected.len or
          newer.greeterFields != current.greeterFields or
          newer.greeterProfile != current.greeterProfile:
        invalid("appearance intent changed during dock shutdown")
      # Only the dock's shutdown is an authorized change to the input
      # snapshots. Do not silently adopt a concurrent unrelated writer.
      for path, before in current.expected.pairs:
        if not newer.expected.hasKey(path) or
            (not path.startsWith(".config/crystal-dock/") and newer.expected[path] != before):
          invalid("unrelated appearance image changed during dock shutdown")
      newer.journal.dockRunning = true
      checkExpected(home, newer.expected)
      replacePreparation(home, lease, pending, newer.journal)
      current = newer
    if current.journal.oldSettings.isSome:
      discard verifySettings(ops, current.journal.oldSettings.get())
    checkExpected(home, current.expected)
    beginWrites(home, lease, pending)
    # Retain exact existing ordering: field operations prepare root CSS
    # before ordinary account images; theme operations prepare it after
    # account images/settings/cache effects.
    if current.journal.scope == accountFields and current.journal.greeter:
      ops.rootFields(current.greeterFields, current.journal.token)
    applyAccountImages(home, lease, pending)
    if current.journal.newSettings.isSome:
      let desired = current.journal.newSettings.get()
      if current.journal.oldSettings != current.journal.newSettings:
        ops.putSettings(desired)
      discard verifySettings(ops, desired)
    if current.iconCache.isSome:
      ops.rootCache(current.iconCache.get(), current.journal.token)
    if current.journal.scope == accountTheme and current.journal.greeter:
      ops.rootTheme(current.greeterProfile, current.mode, current.journal.token)
    decideCommit(home, lease, pending)
    var completion: Completion
    if current.journal.greeter:
      ops.rootFinalize(current.journal.token, true)
      completion.rootFinalized = true
    if current.journal.dockRunning:
      ops.dockStart()
      completion.dockRestored = ops.dockActive()
    if current.journal.newSettings.isSome:
      completion.settingsObserved = some(verifySettings(ops, current.journal.newSettings.get()))
    finishAccount(home, lease, pending, completion)
    return true
  except CatchableError as failure:
    # Never infer rollback from a failed acknowledgement. Re-read the
    # durable decision only for a known failure; uncertain publication or
    # transport retains evidence for a later explicit reconciliation.
    if uncertain(failure):
      raise newException(EffectUncertain,
        "appearance effect outcome uncertain; inspect retained journal")
    let actual = accountPending(home)
    if actual.isSome:
      if actual.get().journal.token != initial.journal.token or
          actual.get().journal.scope != initial.journal.scope:
        raise newException(EffectUncertain, "appearance recovery identity changed")
      if actual.get().journal.phase == committed:
        raise newException(EffectUncertain, "appearance committed; finalization retained")
      discard recoverAccount(home, lease, ops, initial.journal.scope)
    else:
      raise newException(EffectUncertain, "appearance journal unexpectedly absent")
    raise failure

proc readThemeImages(home: var Tree; defaults: InstalledDefaults;
                     change: SelectionChange): NativeImages =
  result = initOrderedTable[string, Option[string]]()
  var total = 0
  for path in selectedPaths(defaults, change):
    let value = home.read(path, MaxImageBytes)
    if value.isSome:
      total += value.get().len
      if total > MaxSnapshotBytes: invalid("preset read budget exceeded")
    result[path] = value

proc refreshResult(ops: SessionOps; changed: bool; scopes: set[SelectionScope];
                   greeter: bool; preset = true): OperationResult =
  result.changed = changed
  if not changed: return
  try:
    result.warnings = ops.refresh(scopes)
  except CatchableError:
    result.warnings.add("Appearance committed; session refresh could not be verified.")
  if preset and (scopeTerminal in scopes or scopeTheme in scopes):
    result.warnings.add("Existing terminals and applications may need reopening; running shells were not terminated.")
  if preset and greeter:
    result.warnings.add("Greeter colors apply at the next login screen; the running session was not restarted.")

proc selectionIdentity*(raw: Option[string]): string =
  ## Distinguish an absent record from an empty or differently encoded one.
  sha256Hex(if raw.isSome: "present\n" & raw.get() else: "absent\n")

proc applyTheme*(home, greeter: var Tree; catalog: Catalog; defaults: InstalledDefaults;
                 args: openArray[string]; accountHome, usrShare, token: string;
                 ops: SessionOps; expectedSelection: Option[string] = none(string);
                 explicitRecovery = false): OperationResult =
  checkOps(ops)
  if not validToken(token): invalid("invalid appearance operation token")
  home.mkdir(".local/state/labwc-appearance")
  var lease = home.lock(UserLockPath)
  if explicitRecovery and accountPending(home).isSome:
    invalid("pending appearance recovery; reconcile before applying")
  discard recoverAccount(home, lease, ops, accountTheme)
  let stateRaw = home.read(UserStatePath, MaxImageBytes)
  if expectedSelection.isSome and selectionIdentity(stateRaw) != expectedSelection.get():
    invalid("desktop selection changed; refresh the editor")
  let previous = if stateRaw.isSome: parseSelection(catalog, stateRaw.get())
                 else: initialSelection(defaults)
  let change = selectAppearance(catalog, defaults, previous, args)
  var settings: Option[Settings]
  if scopeTheme in change.affected: settings = some(ops.getSettings())
  let before = readThemeImages(home, defaults, change)
  let plan = prepareTheme(catalog, defaults, previous, change, before, stateRaw,
    settings, token, accountHome, usrShare)
  if plan.noChanges:
    lease.close()
    return OperationResult()
  if scopeTheme in change.affected and plan.state.theme.isSome:
    ops.preflightTheme(plan.state.theme.get())
  if scopeIcon in change.affected: ops.preflightAsset(plan.state.iconTheme, false)
  if scopePointer in change.affected: ops.preflightAsset(plan.state.pointerTheme, true)
  proc rebuild(home, greeter: var Tree): Operation =
    let fresh = readThemeImages(home, defaults, change)
    themeOperation(prepareTheme(catalog, defaults, previous, change, fresh,
      stateRaw, settings, token, accountHome, usrShare))
  let changed = execute(home, greeter, lease, ops, themeOperation(plan), rebuild)
  lease.close()
  refreshResult(ops, changed, plan.affected, plan.journal.greeter)

proc capturedVariants*(defaults: InstalledDefaults): array[TargetId, array[TargetVariant, bool]] =
  for id in low(TargetId) .. high(TargetId):
    if Targets[id].privileged: continue
    for variant in TargetVariant:
      let path = relativeUserPath(id, variant)
      result[id][variant] = defaults.files.hasKey(path) and defaults.files[path].isSome

type ExpectedFields* = proc(fresh: Snapshot): Table[string, FieldObservation] {.closure.}

proc applyFieldsVerified*(home, greeter: var Tree; reg: Registry; anchors: AnchorBundle;
                  defaults: InstalledDefaults; updates: Table[string, string];
                  expected: ExpectedFields; token: string;
                  ops: SessionOps; explicitRecovery = false): OperationResult =
  checkOps(ops)
  if not validToken(token): invalid("invalid appearance operation token")
  home.mkdir(".config/labwc")
  home.mkdir(".local/state/labwc-appearance")
  var lease = home.lock(UserLockPath)
  if expected == nil: invalid("missing expected field evidence")
  if explicitRecovery and accountPending(home).isSome:
    invalid("pending appearance recovery; reconcile before applying")
  discard recoverAccount(home, lease, ops, accountFields)
  let captured = capturedVariants(defaults)
  proc rebuild(home, greeter: var Tree): Operation =
    let fresh = buildSnapshot(reg, anchors, readSnapshotInputs(home, greeter, captured))
    fieldOperation(planFields(reg, anchors, fresh, updates, expected(fresh)), token)
  let operation = rebuild(home, greeter)
  let changed = execute(home, greeter, lease, ops, operation, rebuild)
  lease.close()
  refreshResult(ops, changed, operation.scopes, operation.journal.greeter, preset = false)

proc applyFields*(home, greeter: var Tree; reg: Registry; anchors: AnchorBundle;
                  defaults: InstalledDefaults; updates: Table[string, string];
                  expected: Table[string, FieldObservation]; token: string;
                  ops: SessionOps): OperationResult =
  proc previous(fresh: Snapshot): Table[string, FieldObservation] = expected
  applyFieldsVerified(home, greeter, reg, anchors, defaults, updates,
    previous, token, ops)
