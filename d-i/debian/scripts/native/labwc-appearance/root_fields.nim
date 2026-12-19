## Independent privileged field protocol. This module is not a public root
## entrypoint and does not implement theme/icon/wallpaper actions yet.
## No user paths, rendered CSS, serialized plans, GTK, Lua or shell authority.
import std/[json, options, tables, algorithm]
import bounded_json, colors, registry, cssfile, journal, safe_fs, effects

const
  MaxFieldRequestBytes* = 2 * 1024 * 1024
  FieldRequestLimits = JsonLimits(bytes: MaxFieldRequestBytes, depth: 2,
    nodes: MaxFields + 2, members: MaxFields, stringBytes: MaxValueBytes)

proc decodeRootFields*(reg: Registry; raw: string): Table[string, string] =
  if not reg.captured: invalid("root helper requires its own captured registry")
  let node = strictJson(raw, FieldRequestLimits)
  exactKeys(node, ["updates"])
  let updates = node["updates"]
  if updates.kind != JObject or updates.len == 0 or updates.len > MaxFields:
    invalid("invalid greeter field request")
  result = initTable[string, string]()
  for key, entry in updates.pairs:
    if not reg.fieldIndex.hasKey(key):
      invalid("unknown greeter field")
    let field = reg.fields[reg.fieldIndex[key]]
    let value = requireText(entry, 1, MaxValueBytes)
    if field.component != cGreeter or not validValue(field, value):
      invalid("unapproved privileged field value")
    for mapping in field.mappings:
      if not Targets[mapping.target].privileged:
        invalid("greeter registry field crosses privilege boundary")
    result[key] = value

proc rootFieldsPlan*(reg: Registry; config: var Tree;
                     sources: array[TargetId, string];
                     updates: Table[string, string]; token: string;
                     caller: uint32): Journal =
  ## Root reconstructs the plan using its own trusted authored anchors and
  ## the current owned greeter files. Never trust a UI's prepared image.
  if not reg.captured or not validToken(token) or caller == 0 or
      caller == high(uint32) or updates.len == 0 or updates.len > MaxFields:
    invalid("invalid authenticated greeter field operation")
  result = Journal(scope: rootGreeter, phase: prepared, token: token,
    caller: caller, greeterKind: greeterFields)
  var selected: array[TargetId, Table[string, string]]
  for id in low(TargetId) .. high(TargetId):
    selected[id] = initTable[string, string]()
  for key, value in updates.pairs:
    if not reg.fieldIndex.hasKey(key): invalid("unknown greeter field")
    let field = reg.fields[reg.fieldIndex[key]]
    if field.component != cGreeter or not validValue(field, value):
      invalid("unapproved greeter value")
    for mapping in field.mappings:
      if not Targets[mapping.target].privileged:
        invalid("greeter mapping crosses privilege boundary")
      selected[mapping.target][key] = value
  for id in low(TargetId) .. high(TargetId):
    if selected[id].len == 0: continue
    let path = Targets[id].path[12 .. ^1]
    let before = config.read(path, journal.MaxImageBytes, exactMode = 0o644)
    if before.isNone: invalid("required greeter stylesheet is missing")
    let anchors = compileCssAnchors(reg, id, sources[id])
    let doc = parseCss(id, before.get())
    let plan = renderCss(reg, doc, anchors, selected[id])
    if plan.changed:
      result.images.add(ImagePair(path: path, before: before, after: some(plan.after)))
  result.images.sort(proc(a, b: ImagePair): int = cmp(a.path, b.path))
  validateJournal(result)

proc sameInitiator(value: Journal; token: string; caller: uint32) =
  if value.scope != rootGreeter or value.token != token or value.caller != caller:
    invalid("greeter recovery belongs to a different authenticated operation")

proc prepareRootFields*(reg: Registry; state, config: var Tree; lease: var Lease;
                        sources: array[TargetId, string];
                        updates: Table[string, string]; token: string; caller: uint32) =
  ## The dispatcher must validate actual UID and PKEXEC_UID before entry,
  ## and hold the existing root greeter.lock. All effect paths are fixed.
  state.verifyFor(lease, RootLockPath)
  let previous = rootPending(state)
  if previous.isSome:
    let value = previous.get().journal
    sameInitiator(value, token, caller)
    if value.greeterKind != greeterFields:
      invalid("pending greeter theme operation cannot accept a field retry")
    # Idempotent lost reply: only return success if prepared images remain.
    checkImages(config, value, true)
    if rootFieldsPlan(reg, config, sources, updates, token, caller).images.len != 0:
      invalid("greeter retry differs from the prepared values")
    return
  let value = rootFieldsPlan(reg, config, sources, updates, token, caller)
  let pending = beginJournal(state, lease, value)
  try:
    applyRootImages(state, config, lease, pending)
  except CatchableError:
    # A failed rollback retains the exact prepared record. Do not lose
    # evidence merely because a transport or durability step failed.
    rollbackRootImages(state, config, lease, pending)
    finishRoot(state, config, lease, pending, false)
    raise

proc finalizeRootGreeter*(state, config: var Tree; lease: var Lease;
                          token: string; caller: uint32; commitDecision: bool) =
  if not validToken(token) or caller == 0 or caller == high(uint32):
    invalid("invalid authenticated greeter recovery identity")
  state.verifyFor(lease, RootLockPath)
  let previous = rootPending(state)
  if previous.isNone: return # Idempotent recovery after lost pkexec reply.
  let pending = previous.get()
  sameInitiator(pending.journal, token, caller)
  if not commitDecision: rollbackRootImages(state, config, lease, pending)
  finishRoot(state, config, lease, pending, commitDecision)
