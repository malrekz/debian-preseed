## Native write-ahead transaction core. The privileged worker supplies an
## identity-checked inventory and a durable journal sink. This module never
## interprets a journal identifier as a path or executes a command.
## Queryable controls and explicitly authorized release-only locks have distinct recovery semantics.
import std/[algorithm, json, monotimes, sets, strutils, tables]

type
  TuningError* = object of CatchableError
  UnsupportedControl* = object of TuningError
  UnknownMutation* = object of TuningError
  Reader* = proc(): JsonNode {.closure.}
  Writer* = proc(value: JsonNode) {.closure.}
  Validator* = proc(value: JsonNode) {.closure.}
  JournalSink* = proc(journal: JsonNode) {.closure.}
  OwnershipCheck* = proc() {.closure.}
  PairSide* = enum independent, lower, upper
  Control* = object
    id*, setting*, pair*, identity*: string
    side*: PairSide
    priority*: int
    strictPair*: bool
    releaseOnly*: bool # exclusive non-queryable lock; reset authority, never a measured baseline
    domains*: seq[string] # overlapping side-effect domains, not paths
    effects*: seq[string] # directional effects (e.g. firmware -> CPU/GT)
    read*: Reader
    write*: Writer
    restoreValue*: Writer # optional driver-specific default restoration
    validate*: Validator # verifies policy and driver bounds, not a write probe
  Inventory* = Table[string, Control]
  Request* = object
    candidates*: seq[JsonNode] # ordered, policy-approved alternatives
    adaptive*: bool # only an explicit UnsupportedControl may advance
    optional*: bool # only safe for an explicitly conditional request
  Plan* = Table[string, Request]
  Entry* = object
    id*, identity*: string
    before*, last*, requested*: JsonNode
    pending*: bool
  Journal* = object
    profile*: JsonNode
    entries*: seq[Entry]
  Engine* = object
    controls*: Inventory
    journal*: Journal
    persist*: JournalSink
    checkOwner*: OwnershipCheck
  ApplyResult* = object
    written*: int
    selected*: Table[string, JsonNode]
    skipped*: seq[string]
  RestoreResult* = object
    restored*: int
    yielded*: seq[string]

const exclusiveBaseline* = "exclusive-release"
const unverifiedReceipt* = "unverified"
const maxControls* = 8192
const maxAlternatives* = 4096

proc fail(message: string) {.noreturn.} =
  raise newException(TuningError,message)

proc validId(id: string): bool =
  if id.len notin 1..512 or ".." in id: return false
  for ch in id:
    if ord(ch) < 33 or ord(ch) > 126: return false
  true

proc valueOk(value: JsonNode; nullable = false): bool =
  if value == nil: return false
  case value.kind
  of JNull: nullable
  of JInt: true
  of JString:
    let s = value.getStr()
    if s.len notin 1..100: return false
    for ch in s:
      if ch notin {'A'..'Z','a'..'z','0'..'9','_',',','.','-'}: return false
    true
  of JArray:
    value.len == 2 and value[0].kind == JInt and value[1].kind == JInt
  else: false

proc journalJson*(journal: Journal): JsonNode =
  # Exactly one native schema, including an empty transaction. No reader
  # for earlier implementations or intermediate candidate schemas exists.
  result = %*{"schema":"native-hardware-transaction/1","entries":[],"profile": newJNull()}
  if journal.profile != nil: result["profile"] = journal.profile
  for entry in journal.entries:
    result["entries"].add(%*{"id":entry.id,"identity":entry.identity,"before":entry.before,"last":entry.last,
      "pending":entry.pending,"requested":entry.requested})

proc loadJournal*(node: JsonNode): Journal =
  if node == nil or node.kind != JObject or node.len != 3 or
      not node.hasKey("schema") or node["schema"].kind != JString or
      node["schema"].getStr()!="native-hardware-transaction/1" or not node.hasKey("entries") or
      node["entries"].kind != JArray or node["entries"].len > maxControls or
      not node.hasKey("profile"): fail("invalid transaction journal")
  result.profile = node["profile"]
  if node["entries"].len>0 and result.profile.kind==JNull:
    fail("nonempty native transaction requires profile identity")
  if result.profile.kind != JNull and (result.profile.kind != JString or
      result.profile.getStr() notin ["performance","high","balanced","silent"]):
    fail("invalid transaction profile")
  var ids = initHashSet[string]()
  for item in node["entries"].items:
    if item.kind != JObject or item.len != 6: fail("invalid transaction entry")
    for field in ["id","identity","before","last","pending","requested"]:
      if not item.hasKey(field): fail("missing transaction entry field")
    if item["id"].kind != JString or not validId(item["id"].getStr()) or
        item["identity"].kind != JString or not validId(item["identity"].getStr()) or
        item["pending"].kind != JBool or not valueOk(item["before"]) or
        not valueOk(item["last"],item["pending"].getBool()) or
        not valueOk(item["requested"],true): fail("invalid transaction entry value")
    if item["before"] == %exclusiveBaseline:
      if item["requested"].kind notin {JNull,JArray} or
          (item["requested"].kind==JArray and item["requested"][0].getBiggestInt()>item["requested"][1].getBiggestInt()) or
          (not item["pending"].getBool() and (item["last"] != %unverifiedReceipt or item["requested"].kind!=JArray)) or
          (item["pending"].getBool() and item["last"].kind!=JNull and item["last"] != %unverifiedReceipt):
        fail("invalid exclusive release journal")
    let id = item["id"].getStr()
    if id in ids: fail("duplicate transaction entry")
    ids.incl(id)
    result.entries.add(Entry(id:id,identity:item["identity"].getStr(),before:item["before"],last:item["last"],
      requested:item["requested"],pending:item["pending"].getBool()))

proc validateInventory(controls: Inventory) =
  if controls.len > maxControls: fail("inventory limit exceeded")
  var pairs = initTable[string, set[PairSide]]()
  var strict = initTable[string,bool]()
  for id, control in controls.pairs:
    if id != control.id or not validId(id) or not validId(control.identity) or control.setting.len == 0 or
        control.write == nil or control.validate == nil:
      fail("invalid control inventory")
    if control.releaseOnly:
      if control.read!=nil or control.restoreValue==nil or control.pair.len!=0:
        fail("invalid exclusive release control")
    elif control.read==nil: fail("missing hardware reader")
    if control.pair.len == 0:
      if control.side != independent: fail("missing pair identity")
    else:
      if control.side == independent or control.side in pairs.getOrDefault(control.pair):
        fail("duplicate/invalid paired control")
      if strict.hasKey(control.pair) and strict[control.pair] != control.strictPair:
        fail("inconsistent pair constraint")
      strict[control.pair] = control.strictPair
      pairs.mgetOrPut(control.pair,{}).incl(control.side)
  for pair, sides in pairs.pairs:
    if sides != {lower,upper}: fail("incomplete paired inventory: " & pair)

proc initEngine*(controls: Inventory; journal: Journal; persist: JournalSink;
    checkOwner: OwnershipCheck): Engine =
  validateInventory(controls)
  if persist == nil or checkOwner == nil: fail("missing transaction authority")
  result = Engine(controls:controls,journal:loadJournal(journalJson(journal)),
                  persist:persist,checkOwner:checkOwner)

proc observe(engine: Engine; id: string): JsonNode =
  if not engine.controls.hasKey(id): fail("control disappeared: " & id)
  if engine.controls[id].releaseOnly: fail("exclusive lock has no hardware observation")
  result = engine.controls[id].read()
  if not valueOk(result): fail("unqueryable control: " & id)

proc snapshot(engine: Engine; ids: HashSet[string]): Table[string,JsonNode] =
  result = initTable[string,JsonNode]()
  for id in ids:
    if not engine.controls[id].releaseOnly: result[id] = engine.observe(id)

proc orderedIds(ids: HashSet[string]): seq[string] =
  for id in ids: result.add(id)
  result.sort()

proc affected(engine: Engine; seeds: HashSet[string]): HashSet[string] =
  ## Close over all coupled controls, including transitive firmware effects.
  result = seeds
  var domains = initHashSet[string]()
  var pairs = initHashSet[string]()
  var changed = true
  while changed:
    changed = false
    for id in result:
      let c = engine.controls[id]
      for domain in c.domains: domains.incl(domain)
      for domain in c.effects: domains.incl(domain)
      if c.pair.len != 0: pairs.incl(c.pair)
    for id,c in engine.controls.pairs:
      if id in result or c.releaseOnly: continue
      var linked = c.pair.len != 0 and c.pair in pairs
      for domain in c.domains:
        if domain in domains: linked = true
      if linked:
        result.incl(id)
        changed = true

proc checkPairs(engine: Engine; values: Table[string,JsonNode]) =
  var groups = initTable[string,array[PairSide,string]]()
  for id,c in engine.controls.pairs:
    if c.pair.len != 0:
      groups.mgetOrPut(c.pair,default(array[PairSide,string]))[c.side] = id
  for pair, members in groups.pairs:
    let lo = members[lower]
    let hi = members[upper]
    if not values.hasKey(lo) and not values.hasKey(hi): continue
    let a = if values.hasKey(lo): values[lo] else: engine.observe(lo)
    let b = if values.hasKey(hi): values[hi] else: engine.observe(hi)
    if a.kind != JInt or b.kind != JInt or a.getBiggestInt() > b.getBiggestInt() or
        (engine.controls[lo].strictPair and a.getBiggestInt() == b.getBiggestInt()):
      fail("inverted/invalid paired limits: " & pair)

iterator writeOrder(engine: Engine; values: Table[string,JsonNode]; restoring=false): string =
  var keys: seq[string]
  for id in values.keys: keys.add(id)
  proc priority(id:string):int =
    # Auto Boost may require persistence. Enable first; disable last.
    if engine.controls[id].releaseOnly: (if restoring: -3 else: 9)
    elif engine.controls[id].setting=="PERSISTENCE_MODE" and values[id] == %0: 8
    else: engine.controls[id].priority
  keys.sort(proc(a,b:string):int =
    result = cmp(priority(a),priority(b))
    if result == 0: result = cmp(a,b))
  var done = initHashSet[string]()
  for id in keys:
    if id in done: continue
    let c = engine.controls[id]
    var lo,hi:string
    if c.pair.len != 0:
      for other in keys:
        let k = engine.controls[other]
        if k.pair == c.pair:
          case k.side
          of lower: lo = other
          of upper: hi = other
          else: discard
    if lo.len != 0 and hi.len != 0:
      let current = engine.observe(hi).getBiggestInt()
      let wanted = values[lo].getBiggestInt()
      let order = if wanted > current or (c.strictPair and wanted == current): [hi,lo] else: [lo,hi]
      for key in order:
        done.incl(key)
        yield key
    else:
      done.incl(id)
      yield id

proc save(engine: Engine) = engine.persist(journalJson(engine.journal))

proc verifyEntry(engine:Engine; entry:Entry) =
  if not engine.controls.hasKey(entry.id) or engine.controls[entry.id].identity!=entry.identity:
    fail("control identity changed or unavailable: " & entry.id)
  if engine.controls[entry.id].releaseOnly!=(entry.before == %exclusiveBaseline):
    fail("journal recovery contract changed: " & entry.id)

proc health*(engine: Engine): seq[string] =
  for entry in engine.journal.entries:
    try:
      engine.verifyEntry(entry)
      if entry.pending: result.add(entry.id & ": interrupted transaction")
      elif not engine.controls[entry.id].releaseOnly and engine.observe(entry.id) != entry.last:
        result.add(entry.id & ": control changed outside transaction")
    except CatchableError as exc:
      result.add(entry.id & ": " & exc.msg)

proc restore*(engine: var Engine): RestoreResult =
  if engine.journal.entries.len == 0: return
  var displaced = initHashSet[string]()
  var targets = initTable[string,JsonNode]()
  # No restoration if the identity or baseline of any journal member is
  # unknown. In particular never write an old value to a replacement device.
  for entry in engine.journal.entries:
    # An unarmed exclusive entry was never dispatched. Do not reset a lock
    # merely because an earlier independent operation failed.
    if entry.before == %exclusiveBaseline and entry.requested.kind==JNull: continue
    engine.verifyEntry(entry)
    if engine.controls[entry.id].releaseOnly: continue
    let current = engine.observe(entry.id)
    if not entry.pending and current != entry.last: displaced.incl(entry.id)
  # Inventory expansion can introduce a coupled control whose baseline was
  # never captured. Never restore through that changed topology.
  var journalIds = initHashSet[string]()
  for entry in engine.journal.entries:
    if entry.before != %exclusiveBaseline or entry.requested.kind!=JNull: journalIds.incl(entry.id)
  if engine.affected(journalIds) != journalIds:
    fail("coupled inventory changed; recovery journal retained")
  var yieldDomain = engine.affected(displaced)
  # If a journaled directional owner (firmware) can overwrite displaced
  # values, yield its entire affected domain, including the owner itself.
  var expanded=true
  while expanded:
    let size=yieldDomain.len
    for id in journalIds:
      if engine.controls[id].effects.len==0: continue
      var seed=initHashSet[string]()
      seed.incl(id)
      let scope=engine.affected(seed)
      var intersects=false
      for member in scope:
        if member in yieldDomain: intersects=true
      if intersects:
        for member in scope: yieldDomain.incl(member)
    expanded=yieldDomain.len!=size
  var retained: seq[Entry]
  for entry in engine.journal.entries:
    if entry.id notin journalIds: continue
    if entry.id in yieldDomain and not engine.controls[entry.id].releaseOnly:
      result.yielded.add(entry.id)
    else:
      var pending = entry
      pending.pending = true
      retained.add(pending)
      targets[entry.id] = entry.before
  # Journal intent before restoration. Retain all unresolved/related baselines
  # on any failure, including failure of a subsequent readback or journal save.
  checkPairs(engine,targets)
  let original = engine.journal
  engine.journal.entries = retained
  try: engine.save()
  except CatchableError:
    engine.journal = original
    raise
  for id in engine.writeOrder(targets,restoring=true):
    let control=engine.controls[id]
    if control.releaseOnly:
      control.restoreValue(targets[id]) # release command receipt only
    else:
      if engine.observe(id) != targets[id]:
        if control.restoreValue != nil: control.restoreValue(targets[id])
        else: control.write(targets[id])
      if engine.observe(id) != targets[id]: fail("restoration readback differs: " & id)
    inc result.restored
  for id,value in targets.pairs:
    if not engine.controls[id].releaseOnly and engine.observe(id) != value:
      fail("final restoration readback differs: " & id)
  let pending = engine.journal
  engine.journal = Journal(profile:newJNull())
  try: engine.save()
  except CatchableError:
    engine.journal = pending
    raise

proc apply*(engine: var Engine; profile: string; plan: Plan; cancel:OwnershipCheck=nil): ApplyResult =
  if profile notin ["performance","high","balanced","silent"]: fail("invalid profile")
  if cancel!=nil: cancel()
  engine.checkOwner()
  if engine.journal.entries.len != 0:
    let conflicts = engine.health()
    discard engine.restore()
    if conflicts.len != 0: fail("previous ownership conflict: " & conflicts.join("; "))
  var targets = initTable[string,JsonNode]()
  var changed = initHashSet[string]()
  for id,request in plan.pairs:
    if not engine.controls.hasKey(id): fail("unknown control: " & id)
    if request.candidates.len notin 1..maxAlternatives or
        (request.candidates.len > 1 and not request.adaptive) or
        (request.optional and not request.adaptive): fail("invalid adaptive request")
    if engine.controls[id].releaseOnly and (request.adaptive or request.optional or request.candidates.len!=1 or request.candidates[0].kind!=JArray):
      fail("exclusive lock requires one explicit, nonadaptive pair")
    for candidate in request.candidates:
      if not valueOk(candidate): fail("invalid control value")
      engine.controls[id].validate(candidate)
    targets[id] = request.candidates[0]
    if engine.controls[id].releaseOnly or engine.observe(id) != targets[id]: changed.incl(id)
  checkPairs(engine,targets)
  let ids = engine.affected(changed)
  if ids.len == 0:
    result.selected = targets
    return
  if cancel!=nil: cancel()
  let before = engine.snapshot(ids)
  var writes = initTable[string,JsonNode]()
  for id in ids:
    if targets.hasKey(id): writes[id] = targets[id]
  var entries:seq[Entry]
  for id in orderedIds(ids):
    let exclusive=engine.controls[id].releaseOnly
    entries.add(Entry(id:id,identity:engine.controls[id].identity,
      before:(if exclusive: %exclusiveBaseline else: before[id]),last:newJNull(),pending:true,
      requested:(if exclusive: newJNull() else: targets.getOrDefault(id,newJNull()))))
  let old = engine.journal
  engine.journal = Journal(profile: %profile, entries: entries)
  try: engine.save()
  except CatchableError:
    engine.journal = old
    raise
  try:
    # Resolve each pair's order after preceding writes. Adaptive candidates
    # must also satisfy the pair constraints against the final intended state.
    for id in engine.writeOrder(writes):
      let request = plan[id]
      if engine.controls[id].releaseOnly:
        if cancel!=nil: cancel()
        # Persist an armed record immediately before dispatch. The record
        # means this manager may own a lock; it is not measured lock state.
        for entry in engine.journal.entries.mitems:
          if entry.id==id: entry.requested=request.candidates[0]
        engine.save()
        engine.controls[id].write(request.candidates[0])
        inc result.written
        continue
      var accepted = false
      let expires=getMonoTime().ticks + 8_000_000_000'i64
      for candidate in request.candidates:
        if cancel!=nil: cancel()
        if request.adaptive and getMonoTime().ticks>=expires:
          fail("adaptive selection deadline exceeded: " & id)
        targets[id] = candidate
        checkPairs(engine,targets)
        if engine.observe(id) == candidate:
          accepted = true
          break
        let observation = if request.adaptive: engine.snapshot(ids)
                          else: initTable[string,JsonNode]()
        try:
          engine.controls[id].write(candidate)
          inc result.written
          if engine.observe(id)!=candidate: fail("immediate hardware readback differs: " & id)
          accepted = true
          break
        except UnsupportedControl:
          if not request.adaptive or engine.snapshot(ids) != observation: raise
      if not accepted:
        if not request.optional: fail("no working advertised candidate: " & id)
        targets.del(id)
        # A skipped endpoint must remain compatible with the peer that may
        # already have been applied. Never use an unsupported request as
        # evidence that a coupled limit reached its intended value.
        checkPairs(engine,targets)
        result.skipped.add(id & ": explicitly unsupported; unchanged")
    if cancel!=nil: cancel()
    for entry in engine.journal.entries.mitems:
      if engine.controls[entry.id].releaseOnly:
        entry.last= %unverifiedReceipt
        entry.pending=false
        continue
      entry.last = engine.observe(entry.id)
      entry.requested = targets.getOrDefault(entry.id,newJNull())
      if entry.requested.kind != JNull and entry.last != entry.requested:
        fail("final hardware readback differs: " & entry.id)
      entry.pending = false
    # Recheck even the independently equal controls before publishing success.
    for id,value in targets.pairs:
      if not engine.controls[id].releaseOnly and engine.observe(id) != value:
        fail("final requested control differs: " & id)
    engine.save()
    result.selected = targets
  except UnknownMutation:
    # A supervised command may still own the hardware after its deadline.
    # Do not race recovery against an uncertain child; retain pending intent.
    raise
  except CatchableError as original:
    let message = original.msg
    # A final journal save can fail after pending was cleared in memory. Treat
    # all members as pending until durable recovery succeeds.
    for entry in engine.journal.entries.mitems: entry.pending = true
    try: discard engine.restore()
    except UnknownMutation: raise
    except CatchableError as recovery:
      fail("apply failed (" & message & "); recovery failed (" & recovery.msg & ")")
    fail(message)
