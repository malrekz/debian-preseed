## Bounded journal candidate for the native coordinator. No network or GTK.
## This is a private transaction image, not the complete calendar database.
## An admitted operation never leaves this image merely because a UI exited.
import std/[algorithm, json, tables, options]
import "../labwc-appearance/bounded_json" as bounded
import "../labwc-appearance/sha256_identity"
import ./[identity, effects, linked_state, local_state, local_time, local_form, scheduler, remote_form, local_link_schedule]
export linked_state, local_state

const
  JournalSchema* = 12
  JournalMaxBytes* = 8 * 1024 * 1024
  MaxOperations* = 256
  MaxReceipts* = 4096
  LocalReceiptCompactAt = MaxReceipts*3 div 4
  MaxLocalEdits* = 2048
  MaxLocalCalendarItems* = 500
  MaxLocalCalendarCommands = 2048
  Limits = bounded.JsonLimits(bytes: JournalMaxBytes, depth: 12,
    nodes: 100_000, members: MaxReceipts, stringBytes: 32768)

type
  JournalErrorKind* = enum badJournal, revisionConflict, capacityReached, recoveryNeeded, invalidLocalForm
  JournalError* = object of CatchableError
    kind*: JournalErrorKind
  WriteKind* = enum createResource, updateResource, deleteResource
  WriteIntent* = object
    id*: OperationId
    identity*: RemoteIdentity
    accountGeneration*: Generation
    writeKind*: WriteKind
    expectedEtag*: string
    intendedDigest*: string
    effectFingerprint*: string
    expectedRevision*: Revision
    # Full typed local preference projection, durably bound to this intent.
    projection*: LinkPlan
  OperationRecord* = object
    intent*: WriteIntent
    phase*: OperationPhase
    acknowledgedEtag*: string
    revision*: Revision
  DeliveryRecord* = object
    # Digest of the canonical delivery key: avoid duplicating private URLs.
    keyDigest*: string
    scopeDigest*: string
    channel*: Channel
    generation*: Generation
    state*: ReceiptState
    revision*: Revision
    retryAt*, expiresAt*: int64
  LocalEditRecord* = object
    target*:LocalReminderId
    fingerprint*:string
    priorRevision*,revision*:Revision
  LocalControlReceipt* = object
    channel*:Channel
    paused*:bool
    priorRevision*,revision*:Revision
  LinkEditReceipt* = object
    scope*,fingerprint*:string
    priorRevision*,revision*:Revision
  LocalBulkReceipt* = object
    review*:LocalBulkReview
    revision*:Revision
  LocalViewRecord* = object
    record*:LocalRecord
    editable*:bool
  LocalViewSnapshot* = object
    store*:OperationId
    control*:ReminderControl
    bulk*:Option[LocalBulkReview]
    records*:seq[LocalViewRecord]
  LocalCalendarAction* = enum createLocalCalendarItem, editLocalCalendarItem, completeLocalCalendarItem, deleteLocalCalendarItem
  LocalCalendarRecord* = object
    token*:string
    kind*:CalendarKind
    form*:RemoteForm
    revision*:Revision
    completed*,deleted*:bool
  LocalCalendarReceipt = object
    target,fingerprint:string
    priorRevision,revision:Revision
  Journal* = object
    storeId: OperationId
    binding: string
    revision: Revision
    operations: Table[string, OperationRecord]
    receipts: Table[string, DeliveryRecord]
    links: Table[string, LinkRecord]
    locals: Table[string, LocalRecord]
    localControl,phoneControl: ReminderControl
    linkEdits:Table[string,LinkEditReceipt]
    localEdits: Table[string,LocalEditRecord]
    localControlReceipts: Table[string,LocalControlReceipt]
    localBulkReceipts: Table[string,LocalBulkReceipt]
    localCalendarItems:Table[string,LocalCalendarRecord]
    localCalendarReceipts:Table[string,LocalCalendarReceipt]
    localReceiptFloor:int64 # Expired local slot fence; never decreases.

proc fail*(kind: JournalErrorKind) {.noreturn.} =
  var error = newException(JournalError, "calendar journal " & $kind)
  error.kind = kind
  raise error

proc digest(value: string): string =
  if value.len != 64: fail(badJournal)
  for ch in value:
    if ch notin {'0'..'9','a'..'f'}: fail(badJournal)
  value

proc createdLocalId(store,operation:OperationId):LocalReminderId =
  let owner=string(operationId(string(store)))
  let key=string(operationId(string(operation)))
  localReminderId(sha256Hex("calendar-local-created:1:" & owner & ":" & key)[0..<32])

proc strongEtag(value: string): bool =
  if value.len < 3 or value.len > 258 or value[0] != '"' or value[^1] != '"':
    return false
  for i in 1 ..< value.len-1:
    let ch = ord(value[i])
    if ch < 0x21 or ch == 0x22 or ch > 0x7e: return false
  true

proc scopeDigest*(identity: RemoteIdentity): string =
  # A resource replacement with another UID or kind is a conflict on the
  # same HTTP resource, not a second independent mutation authority.
  discard nonRecurringOccurrence(identity)
  var framed = "resource-scope:1:"
  for value in [string(identity.account), string(identity.resource)]:
    framed.add($value.len & ":" & value)
  sha256Hex(framed)

proc validated(intent: WriteIntent) =
  discard operationId(string(intent.id))
  if intent.identity.isLocalCalendarIdentity:fail(badJournal)
  if intent.identity.isCalixIdentity:
    intent.identity.validateCalixIdentity()
    if int64(intent.accountGeneration)!=1:fail(badJournal)
  if intent.projection.kind==replaceLink:validateLinkSource(intent.identity,intent.projection.settings)
  discard scopeDigest(intent.identity)
  discard generation(int64(intent.accountGeneration))
  discard revision(int64(intent.expectedRevision))
  discard digest(intent.intendedDigest)
  discard digest(intent.effectFingerprint)
  discard planJson(intent.projection)
  if intent.writeKind == deleteResource and intent.projection.kind != retireLink:
    fail(badJournal)
  if intent.writeKind == createResource:
    if intent.expectedEtag != "*": fail(badJournal)
  elif not strongEtag(intent.expectedEtag): fail(badJournal)

proc identityJson(value: RemoteIdentity): JsonNode =
  %*{"account": string(value.account), "collection": string(value.collection),
     "resource": string(value.resource), "uid": string(value.uid),
     "kind": ord(value.kind)}

proc intentJson(intent: WriteIntent): JsonNode =
  %*{"id": string(intent.id), "identity": identityJson(intent.identity),
     "account_generation": int64(intent.accountGeneration), "method": ord(intent.writeKind),
     "expected_etag": intent.expectedEtag, "digest": intent.intendedDigest,
     "effect_fingerprint": intent.effectFingerprint,
     "expected_revision": int64(intent.expectedRevision),
     "projection": planJson(intent.projection)}

proc operationJson(record: OperationRecord): JsonNode =
  %*{"intent": intentJson(record.intent), "phase": ord(record.phase),
     "acknowledged_etag": record.acknowledgedEtag, "revision": int64(record.revision)}

proc receiptJson(record: DeliveryRecord): JsonNode =
  %*{"scope_digest": record.scopeDigest, "channel": ord(record.channel),
     "generation": int64(record.generation), "state": ord(record.state),
     "revision": int64(record.revision), "retry_at": record.retryAt,
     "expires_at": record.expiresAt}

proc integer(node: JsonNode): int64 =
  if node == nil or node.kind != JInt: fail(badJournal)
  let value = node.getBiggestInt()
  if value < 0: fail(badJournal)
  int64(value)

proc enumInt(node: JsonNode; maximum: int): int =
  let n = integer(node)
  if n > int64(maximum): fail(badJournal)
  int(n)

proc readIdentity(node: JsonNode): RemoteIdentity =
  bounded.exactKeys(node, ["account", "collection", "resource", "uid", "kind"])
  result = RemoteIdentity(
    account: accountId(bounded.requireText(node["account"], 32, 32)),
    collection: collectionId(bounded.requireText(node["collection"], 1, 4096)),
    resource: resourceId(bounded.requireText(node["resource"], 1, 4096)),
    uid: calendarUid(bounded.requireText(node["uid"], 1, 4096)),
    kind: CalendarKind(enumInt(node["kind"], ord(high(CalendarKind)))))

proc linkJson(record: LinkRecord): JsonNode =
  %*{"identity":identityJson(record.identity),"revision":int64(record.revision),
     "account_generation":int64(record.accountGeneration),"retired":record.retired,
     "settings":settingsJson(record.settings),"desktop_generation":int64(record.desktopGeneration),
     "phone_generation":int64(record.phoneGeneration)}

proc readLink(node: JsonNode): LinkRecord =
  bounded.exactKeys(node,["identity","revision","account_generation","retired","settings",
    "desktop_generation","phone_generation"])
  result = LinkRecord(identity:readIdentity(node["identity"]),
    revision:revision(integer(node["revision"])),
    accountGeneration:generation(integer(node["account_generation"])),
    retired:bounded.requireBool(node["retired"]),settings:readSettings(node["settings"]),
    desktopGeneration:generation(integer(node["desktop_generation"])),
    phoneGeneration:generation(integer(node["phone_generation"])))
  validateLinkSource(result.identity,result.settings)
  if result.identity.isCalixIdentity and int64(result.accountGeneration)!=1:fail(badJournal)
  if result.retired and (result.settings.desktop.enabled or result.settings.phone.enabled):
    fail(badJournal)

proc readIntent(node: JsonNode): WriteIntent =
  bounded.exactKeys(node, ["id", "identity", "account_generation", "method",
    "expected_etag", "digest", "effect_fingerprint", "expected_revision", "projection"])
  result = WriteIntent(
    id: operationId(bounded.requireText(node["id"], 32, 32)),
    identity: readIdentity(node["identity"]),
    accountGeneration: generation(integer(node["account_generation"])),
    writeKind: WriteKind(enumInt(node["method"], ord(high(WriteKind)))),
    expectedEtag: bounded.requireText(node["expected_etag"], 1, 4096),
    intendedDigest: digest(bounded.requireText(node["digest"], 64, 64)),
    effectFingerprint: digest(bounded.requireText(node["effect_fingerprint"],64,64)),
    expectedRevision: revision(integer(node["expected_revision"])),
    projection: readPlan(node["projection"]))
  validated(result)

proc isBlocking(phase: OperationPhase): bool =
  phase notin {remoteRejected, committed}

proc readOperation(node: JsonNode): OperationRecord =
  bounded.exactKeys(node, ["intent", "phase", "acknowledged_etag", "revision"])
  result = OperationRecord(intent: readIntent(node["intent"]),
    phase: OperationPhase(enumInt(node["phase"], ord(high(OperationPhase)))),
    acknowledgedEtag: bounded.requireText(node["acknowledged_etag"], 0, 4096),
    revision: revision(integer(node["revision"])))
  if result.acknowledgedEtag.len > 0 and
      (not strongEtag(result.acknowledgedEtag) or
       result.phase notin {remoteAcknowledged, reconciling, committed}):
    fail(badJournal)

proc readReceipt(key: string; node: JsonNode): DeliveryRecord =
  bounded.exactKeys(node, ["scope_digest", "channel", "generation", "state",
    "revision", "retry_at", "expires_at"])
  result = DeliveryRecord(keyDigest: digest(key),
    scopeDigest: digest(bounded.requireText(node["scope_digest"], 64, 64)),
    channel: Channel(enumInt(node["channel"], ord(high(Channel)))),
    generation: generation(integer(node["generation"])),
    state: ReceiptState(enumInt(node["state"], ord(high(ReceiptState)))),
    revision: revision(integer(node["revision"])),
    retryAt: integer(node["retry_at"]), expiresAt: integer(node["expires_at"]))
  if result.expiresAt <= 0 or
      (result.state == deferred and (result.retryAt <= 0 or result.retryAt >= result.expiresAt)) or
      (result.state != deferred and result.retryAt != 0):
    fail(badJournal)

proc currentRevision*(journal: Journal): Revision = journal.revision
proc identityToken*(journal: Journal): OperationId = journal.storeId
proc installationBinding*(journal: Journal): string = journal.binding

proc newJournal*(storeId: OperationId; binding: string): Journal =
  result.storeId = operationId(string(storeId))
  result.binding = digest(binding)
  result.revision = revision(0)
  result.operations = initTable[string, OperationRecord]()
  result.receipts = initTable[string, DeliveryRecord]()
  result.links = initTable[string, LinkRecord]()
  result.locals = initTable[string, LocalRecord]()
  result.localControl = ReminderControl(revision:revision(0))
  result.phoneControl = ReminderControl(revision:revision(0))
  result.linkEdits = initTable[string,LinkEditReceipt]()
  result.localEdits = initTable[string,LocalEditRecord]()
  result.localControlReceipts = initTable[string,LocalControlReceipt]()
  result.localBulkReceipts = initTable[string,LocalBulkReceipt]()
  result.localCalendarItems=initTable[string,LocalCalendarRecord]()
  result.localCalendarReceipts=initTable[string,LocalCalendarReceipt]()

proc calendarToken(journal:Journal; operation:OperationId):string =
  sha256Hex("calendar-local-item:1:" & string(journal.storeId) & ":" & string(operation))[0..<32]

proc localCalendarCollection*(journal:Journal; kind:CalendarKind):string =
  sha256Hex("calendar-local-collection:1:" & string(journal.storeId) & ":" & $ord(kind))[0..<32]

proc calendarRecordJson(record:LocalCalendarRecord):JsonNode =
  %*{"kind":ord(record.kind),"revision":int64(record.revision),"completed":record.completed,
    "deleted":record.deleted,"form":(if record.deleted:newJNull() else:remoteFormJson(record.form))}

proc localCalendarJson(journal:Journal):JsonNode =
  var records=newJObject()
  var receipts=newJObject()
  var keys:seq[string]
  for key in journal.localCalendarItems.keys:keys.add(key)
  keys.sort()
  for key in keys:records[key]=calendarRecordJson(journal.localCalendarItems[key])
  keys.setLen(0)
  for key in journal.localCalendarReceipts.keys:keys.add(key)
  keys.sort()
  for key in keys:
    let receipt=journal.localCalendarReceipts[key]
    receipts[key]= %*{"target":receipt.target,"fingerprint":receipt.fingerprint,
      "prior_revision":int64(receipt.priorRevision),"revision":int64(receipt.revision)}
  result= %*{"version":1,"items":records,"receipts":receipts}
  if journal.localReceiptFloor>0:result["linked_receipt_floor"]= %journal.localReceiptFloor

proc otherCommand(journal:Journal; key:string):bool =
  journal.operations.hasKey(key) or journal.localEdits.hasKey(key) or
    journal.localControlReceipts.hasKey(key) or journal.localBulkReceipts.hasKey(key) or
    journal.linkEdits.hasKey(key)

proc readLocalCalendar(journal:var Journal; node:JsonNode) =
  var keys= @["version","items","receipts"]
  if node.hasKey("linked_receipt_floor"):keys.add("linked_receipt_floor")
  bounded.exactKeys(node,keys)
  if node.hasKey("linked_receipt_floor"):
    journal.localReceiptFloor=integer(node["linked_receipt_floor"])
    if journal.localReceiptFloor notin 1'i64..MaxLinkEpoch:fail(badJournal)
  if integer(node["version"])!=1 or node["items"].kind!=JObject or
      node["items"].len>MaxLocalCalendarCommands or node["receipts"].kind!=JObject or
      node["receipts"].len>MaxLocalCalendarCommands:fail(badJournal)
  for token,item in node["items"].pairs:
    discard operationId(token)
    bounded.exactKeys(item,["kind","revision","completed","deleted","form"])
    var record=LocalCalendarRecord(token:token,kind:CalendarKind(enumInt(item["kind"],ord(high(CalendarKind)))),
      revision:revision(integer(item["revision"])),completed:bounded.requireBool(item["completed"]),
      deleted:bounded.requireBool(item["deleted"]))
    if int64(record.revision)<=0 or int64(record.revision)>int64(journal.revision) or
        (record.completed and record.kind!=taskKind):fail(badJournal)
    if record.deleted:
      if item["form"].kind!=JNull or record.completed:fail(badJournal)
    else:
      record.form=readRemoteForm(item["form"])
      record.form.validate(record.kind)
    journal.localCalendarItems[token]=record
  var live=0
  for record in journal.localCalendarItems.values:
    if not record.deleted:inc live
  if live>MaxLocalCalendarItems:fail(badJournal)
  var created=initTable[string,bool]()
  for key,item in node["receipts"].pairs:
    let operation=operationId(key)
    if journal.otherCommand(key):fail(badJournal)
    bounded.exactKeys(item,["target","fingerprint","prior_revision","revision"])
    let receipt=LocalCalendarReceipt(target:string(operationId(bounded.requireText(item["target"],32,32))),
      fingerprint:digest(bounded.requireText(item["fingerprint"],64,64)),
      priorRevision:revision(integer(item["prior_revision"])),revision:revision(integer(item["revision"])))
    if not journal.localCalendarItems.hasKey(receipt.target) or
        int64(receipt.revision)<=int64(receipt.priorRevision) or
        int64(receipt.revision)>int64(journal.localCalendarItems[receipt.target].revision):fail(badJournal)
    if int64(receipt.priorRevision)==0:
      if receipt.target!=journal.calendarToken(operation) or created.hasKey(receipt.target):fail(badJournal)
      created[receipt.target]=true
    journal.localCalendarReceipts[key]=receipt
  for key in journal.localCalendarItems.keys:
    if not created.hasKey(key):fail(badJournal)

proc encode*(journal: Journal): string =
  var ops = newJObject()
  var receipts = newJObject()
  var opKeys: seq[string]
  var receiptKeys: seq[string]
  var linkKeys: seq[string]
  var links = newJObject()
  var locals = newJObject()
  var localKeys: seq[string]
  var edits = newJObject()
  var editKeys:seq[string]
  var controls=newJObject()
  var controlKeys:seq[string]
  var bulk=newJObject()
  var bulkKeys:seq[string]
  var linkEdits=newJObject()
  var linkEditKeys:seq[string]
  for key in journal.operations.keys: opKeys.add(key)
  for key in journal.receipts.keys: receiptKeys.add(key)
  for key in journal.links.keys: linkKeys.add(key)
  for key in journal.locals.keys: localKeys.add(key)
  for key in journal.localEdits.keys: editKeys.add(key)
  for key in journal.localControlReceipts.keys:controlKeys.add(key)
  for key in journal.localBulkReceipts.keys:bulkKeys.add(key)
  for key in journal.linkEdits.keys:linkEditKeys.add(key)
  # Stable serialization for content identity and deterministic fixtures.
  opKeys.sort()
  receiptKeys.sort()
  linkKeys.sort()
  localKeys.sort()
  editKeys.sort()
  controlKeys.sort()
  bulkKeys.sort()
  linkEditKeys.sort()
  for key in opKeys: ops[key] = operationJson(journal.operations[key])
  for key in receiptKeys: receipts[key] = receiptJson(journal.receipts[key])
  for key in linkKeys: links[key] = linkJson(journal.links[key])
  for key in localKeys: locals[key] = localJson(journal.locals[key])
  for key in editKeys:
    let record = journal.localEdits[key]
    edits[key] = %*{"target":string(record.target),"fingerprint":record.fingerprint,
      "prior_revision":int64(record.priorRevision),"revision":int64(record.revision)}
  for key in controlKeys:
    let receipt=journal.localControlReceipts[key]
    controls[key]= %*{"channel":ord(receipt.channel),"paused":receipt.paused,"prior_revision":int64(receipt.priorRevision),
      "revision":int64(receipt.revision)}
  for key in bulkKeys:
    let receipt=journal.localBulkReceipts[key]
    bulk[key]= %*{"action":ord(receipt.review.action),"prior_revision":int64(receipt.review.revision),
      "count":receipt.review.count,"fingerprint":receipt.review.fingerprint,"revision":int64(receipt.revision)}
  for key in linkEditKeys:
    let receipt=journal.linkEdits[key]
    linkEdits[key]= %*{"scope":receipt.scope,"fingerprint":receipt.fingerprint,
      "prior_revision":int64(receipt.priorRevision),"revision":int64(receipt.revision)}
  var root = %*{"version": JournalSchema, "store_id": string(journal.storeId),
    "installation_binding": journal.binding, "revision": int64(journal.revision),
    "operations": ops, "receipts": receipts, "links": links, "locals": locals,
    "local_edits":edits,"local_control_receipts":controls,"local_bulk_receipts":bulk,
    "link_edits":linkEdits,
    "local_control": {"paused":journal.localControl.globalPaused,
      "revision":int64(journal.localControl.revision)},
    "phone_control": {"paused":journal.phoneControl.globalPaused,
      "revision":int64(journal.phoneControl.revision)}}
  # The independently versioned extension is absent in existing native images.
  # Never rewrite or initialize the journal just to add an empty calendar.
  if journal.localCalendarItems.len>0 or journal.localCalendarReceipts.len>0 or journal.localReceiptFloor>0:
    root["local_calendar"]=localCalendarJson(journal)
  result = $root & "\n"
  # Preserve bounded image headroom for admitted operations and receipt
  # transitions, rather than allowing unrelated additions to exhaust space
  # needed to record an acknowledged effect. This is serialized capacity,
  # not a promise that the filesystem cannot run out of free blocks.
  var headroom = int64(journal.receipts.len + journal.operations.len + journal.links.len + journal.locals.len*2 + journal.localEdits.len + journal.localControlReceipts.len + journal.localBulkReceipts.len + journal.linkEdits.len + 1) * 64
  for record in journal.operations.values:
    if record.phase in {prepared,dispatching}:
      headroom += 600 # max escaped strong ETag and phase/revision growth
    if isBlocking(record.phase):
      let scope = scopeDigest(record.intent.identity)
      let prior = if journal.links.hasKey(scope): some(journal.links[scope]) else: none(LinkRecord)
      let next = projectLink(prior,record.intent.identity,record.intent.accountGeneration,
        record.intent.projection,record.intent.expectedRevision,nextRevision(journal.revision))
      if next.isSome:
        let newBytes = ($linkJson(next.get())).len
        let oldBytes = if prior.isSome: ($linkJson(prior.get())).len else: 0
        headroom += int64(max(0,newBytes-oldBytes)+128)
  if int64(result.len)+headroom > int64(JournalMaxBytes): fail(capacityReached)

proc decodeJournal*(raw: string; expectedStore: OperationId;
                    expectedBinding: string): Journal =
  try:
    let root = bounded.strictJson(raw, Limits)
    var keys= @["version", "store_id", "installation_binding", "revision",
      "operations", "receipts", "links", "locals", "local_control", "local_edits", "local_control_receipts", "local_bulk_receipts",
      "phone_control","link_edits"]
    if root.hasKey("local_calendar"):keys.add("local_calendar")
    bounded.exactKeys(root,keys)
    if integer(root["version"]) != JournalSchema or
        bounded.requireText(root["store_id"], 32, 32) != string(expectedStore) or
        bounded.requireText(root["installation_binding"], 64, 64) != expectedBinding:
      fail(badJournal)
    result = newJournal(expectedStore, expectedBinding)
    result.revision = revision(integer(root["revision"]))
    if root["operations"].kind != JObject or root["operations"].len > MaxOperations or
        root["receipts"].kind != JObject or root["receipts"].len > MaxReceipts or
        root["links"].kind != JObject or root["links"].len > MaxLinks or
        root["locals"].kind != JObject or root["locals"].len > MaxLocalReminders or
        root["local_edits"].kind != JObject or root["local_edits"].len > MaxLocalEdits or
        root["local_control_receipts"].kind != JObject or
        root["local_control_receipts"].len > MaxLocalEdits-root["local_edits"].len or
        root["local_bulk_receipts"].kind != JObject or
        root["local_bulk_receipts"].len > MaxLocalEdits-root["local_edits"].len-root["local_control_receipts"].len or
        root["link_edits"].kind!=JObject or root["link_edits"].len >
          MaxLocalEdits-root["local_edits"].len-root["local_control_receipts"].len-root["local_bulk_receipts"].len:
      fail(badJournal)
    let control = root["local_control"]
    bounded.exactKeys(control,["paused","revision"])
    result.localControl = ReminderControl(globalPaused:bounded.requireBool(control["paused"]),
      revision:revision(integer(control["revision"])))
    if int64(result.localControl.revision)>int64(result.revision):fail(badJournal)
    let phone=root["phone_control"]
    bounded.exactKeys(phone,["paused","revision"])
    result.phoneControl=ReminderControl(globalPaused:bounded.requireBool(phone["paused"]),
      revision:revision(integer(phone["revision"])))
    if int64(result.phoneControl.revision)>int64(result.revision):fail(badJournal)
    for key,node in root["locals"].pairs:
      let record = readLocal(node)
      if string(record.id)!=key or int64(record.revision)>int64(result.revision):fail(badJournal)
      result.locals[key] = record
    for key, node in root["links"].pairs:
      let record = readLink(node)
      if scopeDigest(record.identity) != key or int64(record.revision) <= 0 or
          int64(record.revision) > int64(result.revision): fail(badJournal)
      result.links[key] = record
    var blockingScopes = initTable[string, bool]()
    for key, node in root["operations"].pairs:
      let record = readOperation(node)
      if string(record.intent.id) != key or int64(record.revision) <= 0 or
          int64(record.revision) > int64(result.revision):
        fail(badJournal)
      if isBlocking(record.phase):
        let scope = scopeDigest(record.intent.identity)
        if blockingScopes.hasKey(scope): fail(badJournal)
        blockingScopes[scope] = true
      result.operations[key] = record
    for key,node in root["local_edits"].pairs:
      discard operationId(key)
      if result.operations.hasKey(key):fail(badJournal)
      bounded.exactKeys(node,["target","fingerprint","prior_revision","revision"])
      let record = LocalEditRecord(
        target:localReminderId(bounded.requireText(node["target"],32,32)),
        fingerprint:digest(bounded.requireText(node["fingerprint"],64,64)),
        priorRevision:revision(integer(node["prior_revision"])),
        revision:revision(integer(node["revision"])))
      let target = string(record.target)
      # A zero prior revision is reserved for the exact store-scoped
      # creation identity, not an arbitrary preexisting reminder.
      if int64(record.priorRevision)==0 and
          target!=string(createdLocalId(expectedStore,operationId(key))):fail(badJournal)
      if int64(record.revision)<=int64(record.priorRevision) or
          int64(record.revision)>int64(result.revision) or
          not result.locals.hasKey(target) or
          int64(result.locals[target].revision)<int64(record.revision):fail(badJournal)
      result.localEdits[key] = record
    for key,node in root["local_control_receipts"].pairs:
      discard operationId(key)
      if result.operations.hasKey(key) or result.localEdits.hasKey(key):fail(badJournal)
      bounded.exactKeys(node,["channel","paused","prior_revision","revision"])
      let receipt=LocalControlReceipt(channel:Channel(enumInt(node["channel"],ord(high(Channel)))),
        paused:bounded.requireBool(node["paused"]),
        priorRevision:revision(integer(node["prior_revision"])),
        revision:revision(integer(node["revision"])))
      let current=if receipt.channel==phoneChannel:result.phoneControl else:result.localControl
      if int64(receipt.priorRevision)>int64(current.revision) or
          int64(receipt.revision)<=int64(receipt.priorRevision) or
          int64(receipt.revision)>int64(result.revision):fail(badJournal)
      result.localControlReceipts[key]=receipt
    for key,node in root["local_bulk_receipts"].pairs:
      discard operationId(key)
      if result.operations.hasKey(key) or result.localEdits.hasKey(key) or
          result.localControlReceipts.hasKey(key):fail(badJournal)
      bounded.exactKeys(node,["action","prior_revision","count","fingerprint","revision"])
      let review=LocalBulkReview(action:LocalBulkAction(bounded.requireInt(node["action"],0,ord(high(LocalBulkAction)))),
        revision:revision(integer(node["prior_revision"])),count:bounded.requireInt(node["count"],1,MaxBulkItems),
        fingerprint:digest(bounded.requireText(node["fingerprint"],64,64)))
      let committedRevision=revision(integer(node["revision"]))
      if int64(committedRevision)!=int64(nextRevision(review.revision)) or
          int64(committedRevision)>int64(result.revision):fail(badJournal)
      result.localBulkReceipts[key]=LocalBulkReceipt(review:review,revision:committedRevision)
    for key,node in root["link_edits"].pairs:
      discard operationId(key)
      if result.operations.hasKey(key) or result.localEdits.hasKey(key) or
          result.localControlReceipts.hasKey(key) or result.localBulkReceipts.hasKey(key):fail(badJournal)
      bounded.exactKeys(node,["scope","fingerprint","prior_revision","revision"])
      let receipt=LinkEditReceipt(scope:digest(bounded.requireText(node["scope"],64,64)),
        fingerprint:digest(bounded.requireText(node["fingerprint"],64,64)),
        priorRevision:revision(integer(node["prior_revision"])),revision:revision(integer(node["revision"])))
      if int64(receipt.revision)<=int64(receipt.priorRevision) or int64(receipt.revision)>int64(result.revision) or
          not result.links.hasKey(receipt.scope) or
          int64(result.links[receipt.scope].revision)<int64(receipt.revision):fail(badJournal)
      result.linkEdits[key]=receipt
    # Verify pending plans are still applicable to the exact durable link
    # revision. Terminal records may refer to a subsequently advanced link.
    for record in result.operations.values:
      if isBlocking(record.phase):
        let scope = scopeDigest(record.intent.identity)
        let prior = if result.links.hasKey(scope): some(result.links[scope]) else: none(LinkRecord)
        discard projectLink(prior, record.intent.identity, record.intent.accountGeneration,
          record.intent.projection, record.intent.expectedRevision, nextRevision(result.revision))
    for key, node in root["receipts"].pairs:
      let record = readReceipt(key, node)
      if int64(record.revision) <= 0 or int64(record.revision) > int64(result.revision):
        fail(badJournal)
      result.receipts[key] = record
    if root.hasKey("local_calendar"):result.readLocalCalendar(root["local_calendar"])
    for link in result.links.values:
      if not link.identity.isLocalCalendarIdentity:continue
      let token=string(link.identity.uid)
      if not result.localCalendarItems.hasKey(token):fail(badJournal)
      let item=result.localCalendarItems[token]
      let target=localCalendarIdentity(expectedStore,token,item.kind)
      if string(nonRecurringOccurrence(target))!=string(nonRecurringOccurrence(link.identity)) or
          int64(link.accountGeneration)!=1:fail(badJournal)
      if not link.retired:
        if item.deleted or item.completed or localLinkAnchor(item.form,item.kind).len==0 or
            not localLinkDigestMatches(target,item.form,link.settings.timezone,link.settings.scheduleDigest):
          fail(badJournal)
  except JournalError:
    raise
  except CatchableError:
    fail(badJournal)

proc checkRevision(journal: Journal; expected: Revision) =
  if int64(journal.revision) != int64(expected): fail(revisionConflict)

proc increment(journal: var Journal): Revision =
  journal.revision = nextRevision(journal.revision)
  journal.revision

proc localCalendarRows*(journal:Journal; kind:CalendarKind):seq[LocalCalendarRecord] =
  for record in journal.localCalendarItems.values:
    if record.kind==kind and not record.deleted:result.add(record)
  result.sort(proc(a,b:LocalCalendarRecord):int =
    let first=if a.kind==taskKind and a.form.due.len>0:a.form.due else:a.form.start
    let second=if b.kind==taskKind and b.form.due.len>0:b.form.due else:b.form.start
    result=cmp(first,second)
    if result==0:result=cmp(a.token,b.token))

proc localCalendarRecord*(journal:Journal; token:string):Option[LocalCalendarRecord] =
  discard operationId(token)
  if journal.localCalendarItems.hasKey(token) and not journal.localCalendarItems[token].deleted:
    return some(journal.localCalendarItems[token])

proc localCalendarTarget*(journal:Journal; token:string; kind:CalendarKind):RemoteIdentity =
  localCalendarIdentity(journal.storeId,token,kind)

proc localLinkedItem*(journal:Journal; target:RemoteIdentity):Option[LocalCalendarRecord] =
  if not target.isLocalCalendarIdentity:return
  let item=journal.localCalendarRecord(string(target.uid))
  if item.isNone or item.get().completed:return
  let expected=journal.localCalendarTarget(item.get().token,item.get().kind)
  if string(nonRecurringOccurrence(expected))!=string(nonRecurringOccurrence(target)):return
  item

proc localCalendarCommitted*(journal:Journal; operation:OperationId):bool =
  journal.localCalendarReceipts.hasKey(string(operationId(string(operation))))

proc changeLocalCalendar*(journal:var Journal; operation:OperationId; kind:CalendarKind;
                          action:LocalCalendarAction; token:string; observed,expected:Revision;
                          form:RemoteForm; createPreferences:Option[LinkPreferences]=none(LinkPreferences); now:int64 = -1):bool =
  journal.checkRevision(expected)
  let key=string(operationId(string(operation)))
  discard operationId(token)
  if journal.otherCommand(key):fail(revisionConflict)
  let target=if action==createLocalCalendarItem:journal.calendarToken(operation) else:token
  if action in {createLocalCalendarItem,editLocalCalendarItem}:
    try:form.validate(kind)
    except ValueError:fail(invalidLocalForm)
  var command= %*{"kind":ord(kind),"action":ord(action),"token":token,
    "revision":int64(observed),"form":(if action in {createLocalCalendarItem,editLocalCalendarItem}:remoteFormJson(form) else:newJNull())}
  if createPreferences.isSome:
    if action!=createLocalCalendarItem or int64(createPreferences.get().expected)!=0:fail(invalidLocalForm)
    command["creation_reminders"]=preferencesJson(createPreferences.get())
  let fingerprint=sha256Hex($command)
  if journal.localCalendarReceipts.hasKey(key):
    let receipt=journal.localCalendarReceipts[key]
    if receipt.target!=target or receipt.fingerprint!=fingerprint:fail(revisionConflict)
    return false
  if journal.localCalendarReceipts.len>=MaxLocalCalendarCommands:fail(capacityReached)
  var record:LocalCalendarRecord
  if action==createLocalCalendarItem:
    if token!=journal.localCalendarCollection(kind) or int64(observed)!=0 or
        journal.localCalendarItems.hasKey(target):fail(revisionConflict)
    var live=0
    for existing in journal.localCalendarItems.values:
      if not existing.deleted:inc live
    if live>=MaxLocalCalendarItems:fail(capacityReached)
    record=LocalCalendarRecord(token:target,kind:kind,form:form)
  else:
    let prior=journal.localCalendarRecord(target)
    if prior.isNone or prior.get().kind!=kind or
        int64(prior.get().revision)!=int64(observed):fail(revisionConflict)
    record=prior.get()
    case action
    of editLocalCalendarItem:record.form=form
    of completeLocalCalendarItem:
      if kind!=taskKind or record.completed or record.form.recurrence!=remoteOnce:fail(revisionConflict)
      record.completed=true
    of deleteLocalCalendarItem:
      record.deleted=true
      record.completed=false
      record.form=RemoteForm()
    of createLocalCalendarItem:fail(badJournal)
  record.revision=nextRevision(journal.revision)
  let identity=journal.localCalendarTarget(target,kind)
  let scope=scopeDigest(identity)
  let priorLink=if journal.links.hasKey(scope):some(journal.links[scope]) else:none(LinkRecord)
  if priorLink.isSome or (createPreferences.isSome and createPreferences.get().wantsDelivery):
    for receipt in journal.receipts.values:
      if receipt.scopeDigest==scope and receipt.state in {reserved,outcomeUnknown}:fail(recoveryNeeded)
    let linkRevision=if priorLink.isSome:priorLink.get().revision else:revision(0)
    var plan=LinkPlan(kind:retireLink)
    if not record.deleted and not record.completed:
      if createPreferences.isSome and createPreferences.get().wantsDelivery:
        var occupied=journal.links.len
        for pending in journal.operations.values:
          if isBlocking(pending.phase) and pending.intent.projection.kind==replaceLink and
              not journal.links.hasKey(scopeDigest(pending.intent.identity)):inc occupied
        if priorLink.isNone and occupied>=MaxLinks:fail(capacityReached)
        try:plan=localFormPlan(identity,record.form,createPreferences.get(),priorLink,now)
        except CatchableError:fail(invalidLocalForm)
      elif priorLink.isSome and not priorLink.get().retired:
        let prior=priorLink.get()
        if localLinkDigestMatches(identity,record.form,prior.settings.timezone,prior.settings.scheduleDigest):
          var settings=prior.settings
          settings.displayLabel=localLinkTitle(record.form)
          plan=LinkPlan(kind:replaceLink,settings:settings)
        elif now>0:
          try:plan=localFormPlan(identity,record.form,preferences(priorLink),priorLink,now)
          except CatchableError:fail(invalidLocalForm)
    try:
      let projected=projectLink(priorLink,identity,generation(1),plan,linkRevision,record.revision)
      if projected.isSome:journal.links[scope]=projected.get()
    except CatchableError:fail(invalidLocalForm)
  discard journal.increment()
  journal.localCalendarItems[target]=record
  journal.localCalendarReceipts[key]=LocalCalendarReceipt(target:target,fingerprint:fingerprint,
    priorRevision:observed,revision:record.revision)
  true

proc operation*(journal: Journal; id: OperationId): Option[OperationRecord] =
  let key = string(id)
  if journal.operations.hasKey(key): some(journal.operations[key])
  else: none(OperationRecord)

proc receipt*(journal: Journal; key: DeliveryKey): Option[DeliveryRecord] =
  let token = sha256Hex(string(key))
  if journal.receipts.hasKey(token): some(journal.receipts[token])
  else: none(DeliveryRecord)

proc link*(journal: Journal; identity: RemoteIdentity): Option[LinkRecord] =
  let key = scopeDigest(identity)
  if journal.links.hasKey(key): some(journal.links[key])
  else: none(LinkRecord)

proc blocksScope*(journal: Journal; scope: string): bool =
  discard digest(scope)
  for record in journal.operations.values:
    if isBlocking(record.phase) and scopeDigest(record.intent.identity) == scope: return true
  false

proc prepare*(journal: var Journal; intent: WriteIntent; expected: Revision): bool =
  ## No external call until prepare AND beginDispatch have been committed.
  journal.checkRevision(expected)
  validated(intent)
  let key = string(intent.id)
  if journal.localCalendarReceipts.hasKey(key) or journal.localEdits.hasKey(key) or journal.localControlReceipts.hasKey(key) or
      journal.localBulkReceipts.hasKey(key) or journal.linkEdits.hasKey(key):fail(revisionConflict)
  if journal.operations.hasKey(key):
    if intentJson(journal.operations[key].intent) != intentJson(intent): fail(revisionConflict)
    return false
  let scope = scopeDigest(intent.identity)
  if journal.blocksScope(scope): fail(recoveryNeeded)
  # A claimed provider attempt can already be in progress. Do not start a
  # conflicting mutation while its result is unresolved.
  for record in journal.receipts.values:
    if record.scopeDigest == scope and record.state in {reserved, outcomeUnknown}:
      fail(recoveryNeeded)
  if journal.operations.len >= MaxOperations: fail(capacityReached)
  # Reserve link slots for all admitted pending plans before dispatch. A
  # failed preflight cannot start an external effect.
  var occupied = journal.links.len
  for record in journal.operations.values:
    if isBlocking(record.phase) and record.intent.projection.kind == replaceLink and
        not journal.links.hasKey(scopeDigest(record.intent.identity)):
      inc occupied
  if intent.projection.kind == replaceLink and not journal.links.hasKey(scope):
    if occupied >= MaxLinks: fail(capacityReached)
  try:
    discard projectLink(journal.link(intent.identity), intent.identity, intent.accountGeneration,
      intent.projection, intent.expectedRevision, nextRevision(journal.revision))
  except ValueError:
    fail(revisionConflict)
  let rev = journal.increment()
  journal.operations[key] = OperationRecord(intent: intent, phase: prepared, revision: rev)
  true

proc advanceOperation*(journal: var Journal; id: OperationId; expected: Revision;
                       event: OperationEvent; acknowledgedEtag = "") =
  journal.checkRevision(expected)
  let key = string(id)
  if not journal.operations.hasKey(key): fail(badJournal)
  var record = journal.operations[key]
  let phase = transition(record.phase, event)
  if acknowledgedEtag.len > 0 and
      (event != acknowledgeRemote or not strongEtag(acknowledgedEtag)): fail(badJournal)
  # Commit the immutable local preference plan and terminal phase in the
  # same journal image. No external effect, credentials or UI required.
  if event == finishReconciliation:
    let next = nextRevision(journal.revision)
    let projected = projectLink(journal.link(record.intent.identity), record.intent.identity,
      record.intent.accountGeneration, record.intent.projection,
      record.intent.expectedRevision, next)
    if projected.isSome:
      let scope = scopeDigest(record.intent.identity)
      if not journal.links.hasKey(scope) and journal.links.len >= MaxLinks: fail(capacityReached)
      journal.links[scope] = projected.get()
  if event == acknowledgeRemote: record.acknowledgedEtag = acknowledgedEtag
  record.phase = phase
  record.revision = journal.increment()
  journal.operations[key] = record

proc localLinkedSlotAllowed*(journal:Journal; expiresAt:int64):bool =
  expiresAt>journal.localReceiptFloor

proc localLinkScope(journal:Journal; scope:string):bool =
  journal.links.hasKey(scope) and journal.links[scope].identity.isDeviceLinkedIdentity

proc compactLocalLinkedReceipts(journal:var Journal; now:int64) =
  ## Only expired, conclusively settled local-linked slots are reclaimed.
  ## Unknown/reserved outcomes and every other receipt namespace survive.
  ## The high-water fence is committed with the next reservation so a
  ## backward wall-clock adjustment cannot replay any reclaimed slot.
  if journal.receipts.len<LocalReceiptCompactAt:return
  var expiredKeys:seq[string]
  for key,record in journal.receipts.pairs:
    if record.expiresAt<=now and record.state in {accepted,rejected,notSent,deferred} and
        journal.localLinkScope(record.scopeDigest):
      expiredKeys.add(key)
      journal.localReceiptFloor=max(journal.localReceiptFloor,record.expiresAt)
  for key in expiredKeys:journal.receipts.del(key)

proc claim*(journal: var Journal; key: DeliveryKey; scope: string;
            admission: DeliveryAdmission; expected: Revision;
            now, expiresAt: int64): bool =
  ## Admission must be built from authoritative current preferences/occurrence
  ## and policy, not from caller-controlled IPC data. Receipt lookup is ours.
  journal.checkRevision(expected)
  discard digest(scope)
  if string(key).len notin 1..16512 or now < 0 or expiresAt <= now: fail(badJournal)
  var current = admission
  current.remoteEffectUnresolved = current.remoteEffectUnresolved or journal.blocksScope(scope)
  let local=journal.localLinkScope(scope)
  if local and (now>MaxLinkEpoch or expiresAt>MaxLinkEpoch or not journal.localLinkedSlotAllowed(expiresAt)):return false
  let token = sha256Hex(string(key))
  if journal.receipts.hasKey(token):
    let old = journal.receipts[token]
    if old.scopeDigest != scope or old.channel != admission.channel or
        int64(old.generation) != int64(admission.expectedGeneration) or
        old.expiresAt != expiresAt: fail(revisionConflict)
    current.previous = old.state
  else:
    current.previous = pending
  if not canClaim(current): return false
  if not journal.receipts.hasKey(token):
    if local:journal.compactLocalLinkedReceipts(now)
    if journal.receipts.len>=MaxReceipts:
      # No effect may cross a full durable fence. Do not stop unrelated
      # calendar work because a local reminder cannot reserve a new slot.
      if local:return false
      fail(capacityReached)
  let rev = journal.increment()
  journal.receipts[token] = DeliveryRecord(keyDigest: token, scopeDigest: scope,
    channel: admission.channel, generation: admission.expectedGeneration, state: reserved,
    revision: rev, expiresAt: expiresAt)
  true

proc advanceReceipt*(journal: var Journal; key: DeliveryKey; expected: Revision;
                     event: ReceiptEvent; now: int64; retryAt = 0'i64) =
  journal.checkRevision(expected)
  if string(key).len notin 1..16512: fail(badJournal)
  let token = sha256Hex(string(key))
  if not journal.receipts.hasKey(token) or now < 0: fail(badJournal)
  # Only claim() can cross the external-effect fence; defer/reopen are
  # local decisions and must be eligible for a subsequent claim.
  if event == claimSlot: fail(badJournal)
  var record = journal.receipts[token]
  let state = transition(record.state, event)
  if state == deferred:
    if retryAt <= now or retryAt >= record.expiresAt: fail(badJournal)
  elif retryAt != 0: fail(badJournal)
  if event == reopenDeferred and (now < record.retryAt or now >= record.expiresAt):
    fail(revisionConflict)
  record.state = state
  record.retryAt = retryAt
  record.revision = journal.increment()
  journal.receipts[token] = record

proc localRecord*(journal:Journal; id:LocalReminderId):Option[LocalRecord] =
  let key = string(id)
  if journal.locals.hasKey(key):some(journal.locals[key])
  else:none(LocalRecord)

proc localPause*(journal:Journal):ReminderControl = journal.localControl

proc localIds*(journal:Journal):seq[LocalReminderId] =
  var keys:seq[string]
  for key in journal.locals.keys:keys.add(key)
  keys.sort()
  for key in keys:result.add(localReminderId(key))

proc localInFlight(journal:Journal; record:LocalRecord):bool =
  let prior = journal.receipt(localKey(record))
  prior.isSome and prior.get().state==reserved

proc localView*(journal:Journal; id:LocalReminderId):Option[LocalViewRecord] =
  let prior = journal.localRecord(id)
  if prior.isNone:return none(LocalViewRecord)
  let record = prior.get()
  some(LocalViewRecord(record:record,editable:not record.archived and record.lifecycle in {scheduled,paused} and
    not record.reviewRequired and not journal.localInFlight(record)))

proc localViews*(journal:Journal):LocalViewSnapshot =
  result.store = journal.storeId
  result.control=journal.localControl
  for id in journal.localIds():
    result.records.add(journal.localView(id).get())

proc localEditRecord*(journal:Journal; id:OperationId):Option[LocalEditRecord] =
  let key = string(id)
  if journal.localEdits.hasKey(key):some(journal.localEdits[key])
  else:none(LocalEditRecord)

proc localCommandCommitted*(journal:Journal; operation:OperationId):bool =
  let key=string(operationId(string(operation)))
  journal.localEdits.hasKey(key) or journal.localBulkReceipts.hasKey(key) or
    (journal.localControlReceipts.hasKey(key) and journal.localControlReceipts[key].channel==desktopChannel)

proc linkedCommandCommitted*(journal:Journal; operation:OperationId):bool =
  let key=string(operationId(string(operation)))
  journal.linkEdits.hasKey(key) or
    (journal.localControlReceipts.hasKey(key) and journal.localControlReceipts[key].channel==phoneChannel)

proc localLinkedCommandCommitted*(journal:Journal; operation:OperationId):bool =
  let key=string(operationId(string(operation)))
  if not journal.linkEdits.hasKey(key):return false
  let scope=journal.linkEdits[key].scope
  journal.links.hasKey(scope) and journal.links[scope].identity.isDeviceLinkedIdentity

proc nonRemoteCommandCommitted*(journal:Journal; operation:OperationId):bool =
  journal.localCommandCommitted(operation) or journal.linkedCommandCommitted(operation) or journal.localCalendarCommitted(operation)

proc phonePause*(journal:Journal):ReminderControl = journal.phoneControl

proc linkedRecords*(journal:Journal):seq[LinkRecord] =
  var keys:seq[string]
  for key in journal.links.keys:keys.add(key)
  keys.sort()
  for key in keys:result.add(journal.links[key])

proc linkedDeliveryBlocked*(journal:Journal; scope:string):bool =
  discard digest(scope)
  for receipt in journal.receipts.values:
    if receipt.scopeDigest==scope and receipt.state in {reserved,outcomeUnknown}:return true


proc localBulkPreview*(journal:Journal; action:LocalBulkAction; now:int64):LocalViewSnapshot =
  if action==clearExpiredItems and now notin 0'i64..MaxEpoch:fail(invalidLocalForm)
  result.store=journal.storeId
  result.control=journal.localControl
  # Build a scope exclusion index once, including historical uncertainty.
  var excluded=initTable[string,bool]()
  for receipt in journal.receipts.values:
    if receipt.state in {reserved,outcomeUnknown}:excluded[receipt.scopeDigest]=true
  var framed="calendar-local-bulk:1:" & string(journal.storeId) & ":" &
    $ord(action) & ":" & $int64(journal.revision)
  for id in journal.localIds():
    let record=journal.locals[string(id)]
    if record.archived or record.reviewRequired or excluded.hasKey(localScope(id)):continue
    let eligible=case action
      of clearExpiredItems:record.lifecycle in {delivered,expired} and
        record.draft.recurrence==onceLocal and record.current.epoch<=now
      of clearPausedItems:record.lifecycle==paused
    if not eligible:continue
    framed.add(":" & string(id) & ":" & $int64(record.revision))
    result.records.add(LocalViewRecord(record:record,editable:record.lifecycle==paused))
  result.bulk=some(LocalBulkReview(action:action,revision:journal.revision,
    count:result.records.len,fingerprint:sha256Hex(framed)))

proc archiveLocalBulk*(journal:var Journal; operation:OperationId; review:LocalBulkReview;
                       expected:Revision; now:int64):seq[LocalReminderId] =
  journal.checkRevision(expected)
  let key=string(operationId(string(operation)))
  try:validateBulkReview(review)
  except ValueError:fail(invalidLocalForm)
  if review.count==0:fail(invalidLocalForm)
  if journal.localCalendarReceipts.hasKey(key) or journal.operations.hasKey(key) or journal.localEdits.hasKey(key) or
      journal.localControlReceipts.hasKey(key) or journal.linkEdits.hasKey(key):fail(revisionConflict)
  if journal.localBulkReceipts.hasKey(key):
    if not sameBulkReview(journal.localBulkReceipts[key].review,review):fail(revisionConflict)
    return
  if int64(review.revision)!=int64(expected):fail(revisionConflict)
  let fresh=journal.localBulkPreview(review.action,now)
  if not sameBulkReview(fresh.bulk.get(),review):fail(revisionConflict)
  if journal.localEdits.len+journal.localControlReceipts.len+journal.localBulkReceipts.len+journal.linkEdits.len>=MaxLocalEdits:
    fail(capacityReached)
  let committedRevision=journal.increment()
  for item in fresh.records:
    var record=item.record
    if review.action==clearPausedItems:record.lifecycle=cancelled
    record.archived=true
    record.revision=committedRevision
    journal.locals[string(record.id)]=record
    result.add(record.id)
  journal.localBulkReceipts[key]=LocalBulkReceipt(review:review,revision:committedRevision)

proc editFingerprint(id:LocalReminderId; expected:Revision; title,body:string):string =
  discard localReminderId(string(id))
  if int64(expected)<=0:fail(badJournal)
  var framed = "calendar-local-edit:1:"
  for value in [string(id),$int64(expected),title,body]:
    framed.add($value.len & ":" & value)
  sha256Hex(framed)

proc putLocal*(journal:var Journal; id:LocalReminderId; draft:LocalDraft;
                recordRevision,expected:Revision; reschedule=false) =
  journal.checkRevision(expected)
  let prior = journal.localRecord(id)
  if prior.isNone and journal.locals.len>=MaxLocalReminders:fail(capacityReached)
  if prior.isSome and journal.localInFlight(prior.get()):fail(recoveryNeeded)
  let next = updatedLocal(prior,id,draft,recordRevision,nextRevision(journal.revision),reschedule)
  journal.locals[string(id)] = next
  discard journal.increment()

proc createLocalCommand*(journal:var Journal; operation:OperationId; form:LocalForm;
                         expected:Revision):tuple[id:LocalReminderId,created:bool] =
  ## The operation ID is never a user-selected filesystem path or record ID.
  ## Derive a stable store-scoped record identity and retain the exact form
  ## fingerprint, so even a restart or changed tzdata cannot repeat creation.
  journal.checkRevision(expected)
  let key=string(operationId(string(operation)))
  var fingerprint:string
  try:fingerprint=sha256Hex("calendar-local-create:1:" & $formJson(form))
  except ValueError:fail(invalidLocalForm)
  if journal.localCalendarReceipts.hasKey(key) or journal.operations.hasKey(key) or journal.localControlReceipts.hasKey(key) or journal.localBulkReceipts.hasKey(key) or journal.linkEdits.hasKey(key):
    fail(revisionConflict)
  let id=createdLocalId(journal.storeId,operation)
  result.id=id
  let existing=journal.localEditRecord(operation)
  if existing.isSome:
    if existing.get().fingerprint!=fingerprint or string(existing.get().target)!=string(id) or
        int64(existing.get().priorRevision)!=0:fail(revisionConflict)
    return
  if journal.locals.hasKey(string(id)):fail(revisionConflict)
  if journal.locals.len>=MaxLocalReminders or
      journal.localEdits.len+journal.localControlReceipts.len+journal.localBulkReceipts.len+journal.linkEdits.len>=MaxLocalEdits:fail(capacityReached)
  var record:LocalRecord
  try:
    let draft=draftFromForm(form)
    record=updatedLocal(none(LocalRecord),id,draft,revision(0),nextRevision(journal.revision))
  except LocalTimeError:fail(invalidLocalForm)
  except ValueError:fail(invalidLocalForm)
  if form.paused:record.lifecycle=paused
  journal.locals[string(id)]=record
  discard journal.increment()
  journal.localEdits[key]=LocalEditRecord(target:id,fingerprint:fingerprint,
    priorRevision:revision(0),revision:currentRevision(journal))
  result.created=true

proc editLocalMetadata*(journal:var Journal; operation:OperationId; id:LocalReminderId;
                        recordRevision,expected:Revision; title,body:string):bool =
  ## A durable receipt belongs to the exact local command, not the current
  ## row's last revision. Later edits/delivery do not erase its outcome.
  journal.checkRevision(expected)
  let key = string(operationId(string(operation)))
  if title.len notin 1..512 or body.len>8192:fail(invalidLocalForm)
  let fingerprint = editFingerprint(id,recordRevision,title,body)
  if journal.localCalendarReceipts.hasKey(key) or journal.operations.hasKey(key) or journal.localControlReceipts.hasKey(key) or journal.localBulkReceipts.hasKey(key) or journal.linkEdits.hasKey(key):fail(revisionConflict)
  let existing = journal.localEditRecord(operation)
  if existing.isSome:
    if existing.get().fingerprint!=fingerprint or string(existing.get().target)!=string(id):
      fail(revisionConflict)
    return false
  let view = journal.localView(id)
  if view.isNone or int64(view.get().record.revision)!=int64(recordRevision):
    fail(revisionConflict)
  if not view.get().editable:fail(revisionConflict)
  if journal.localEdits.len+journal.localControlReceipts.len+journal.localBulkReceipts.len+journal.linkEdits.len>=MaxLocalEdits:fail(capacityReached)
  var form=formForRecord(view.get().record)
  form.title=title
  form.body=body
  var record:LocalRecord
  try:
    record=editedLocalForm(view.get().record,form,recordRevision,
      nextRevision(journal.revision),false,-1'i64)
  except ValueError:fail(invalidLocalForm)
  journal.locals[string(id)]=record
  discard journal.increment()
  journal.localEdits[key] = LocalEditRecord(target:id,fingerprint:fingerprint,
    priorRevision:recordRevision,revision:currentRevision(journal))
  true

proc editLocalFormCommand*(journal:var Journal; operation:OperationId; id:LocalReminderId;
                           recordRevision,expected:Revision; form:LocalForm;
                           reschedule:bool; now:int64):bool =
  journal.checkRevision(expected)
  let key=string(operationId(string(operation)))
  discard localReminderId(string(id))
  if int64(recordRevision)<=0:fail(revisionConflict)
  var fingerprint:string
  try:
    fingerprint=sha256Hex("calendar-local-full-edit:1:" & string(id) & ":" &
      $int64(recordRevision) & ":" & $reschedule & ":" & $formJson(form))
  except ValueError:fail(invalidLocalForm)
  if journal.localCalendarReceipts.hasKey(key) or journal.operations.hasKey(key) or journal.localControlReceipts.hasKey(key) or journal.localBulkReceipts.hasKey(key) or journal.linkEdits.hasKey(key):
    fail(revisionConflict)
  let existing=journal.localEditRecord(operation)
  if existing.isSome:
    if existing.get().fingerprint!=fingerprint or string(existing.get().target)!=string(id):
      fail(revisionConflict)
    return false
  let view=journal.localView(id)
  if view.isNone or int64(view.get().record.revision)!=int64(recordRevision) or
      not view.get().editable:fail(revisionConflict)
  if journal.localEdits.len+journal.localControlReceipts.len+journal.localBulkReceipts.len+journal.linkEdits.len>=MaxLocalEdits:fail(capacityReached)
  var record:LocalRecord
  try:
    record=editedLocalForm(view.get().record,form,recordRevision,
      nextRevision(journal.revision),reschedule,now)
  except LocalTimeError:fail(invalidLocalForm)
  except ValueError:fail(invalidLocalForm)
  journal.locals[string(id)]=record
  discard journal.increment()
  journal.localEdits[key]=LocalEditRecord(target:id,fingerprint:fingerprint,
    priorRevision:recordRevision,revision:currentRevision(journal))
  true

proc changeLocal*(journal:var Journal; id:LocalReminderId; change:LocalChange;
                   recordRevision,expected:Revision) =
  journal.checkRevision(expected)
  let prior = journal.localRecord(id)
  if prior.isNone:fail(badJournal)
  if journal.localInFlight(prior.get()):fail(recoveryNeeded)
  journal.locals[string(id)] = changedLocal(prior.get(),change,recordRevision,nextRevision(journal.revision))
  discard journal.increment()

proc changeLocalCommand*(journal:var Journal; operation:OperationId; id:LocalReminderId;
                         change:LocalChange; recordRevision,expected:Revision):bool =
  ## The immutable command receipt and lifecycle transition are one commit.
  ## The action is part of the fingerprint, independently of metadata edits.
  journal.checkRevision(expected)
  let key = string(operationId(string(operation)))
  discard localReminderId(string(id))
  if int64(recordRevision)<=0:fail(badJournal)
  let fingerprint = sha256Hex("calendar-local-lifecycle:1:" & string(id) &
    ":" & $int64(recordRevision) & ":" & $change)
  if journal.localCalendarReceipts.hasKey(key) or journal.operations.hasKey(key) or journal.localControlReceipts.hasKey(key) or journal.localBulkReceipts.hasKey(key) or journal.linkEdits.hasKey(key):fail(revisionConflict)
  let existing = journal.localEditRecord(operation)
  if existing.isSome:
    if existing.get().fingerprint!=fingerprint or string(existing.get().target)!=string(id):
      fail(revisionConflict)
    return false
  let view = journal.localView(id)
  if view.isNone or int64(view.get().record.revision)!=int64(recordRevision):
    fail(revisionConflict)
  let record = view.get().record
  # Lifecycle commands are not uncertainty resolution or implicit reopens.
  if not view.get().editable:fail(revisionConflict)
  case change
  of pauseReminder:
    if record.lifecycle!=scheduled:fail(revisionConflict)
  of resumeReminder:
    if record.lifecycle!=paused:fail(revisionConflict)
  of completeReminder,cancelReminder:
    if record.lifecycle notin {scheduled,paused}:fail(revisionConflict)
  if journal.localEdits.len+journal.localControlReceipts.len+journal.localBulkReceipts.len+journal.linkEdits.len>=MaxLocalEdits:fail(capacityReached)
  journal.changeLocal(id,change,recordRevision,expected)
  journal.localEdits[key]=LocalEditRecord(target:id,fingerprint:fingerprint,
    priorRevision:recordRevision,revision:currentRevision(journal))
  true

proc quarantineLocal*(journal:var Journal; id:LocalReminderId; recordRevision,expected:Revision) =
  journal.checkRevision(expected)
  let prior = journal.localRecord(id)
  if prior.isNone:fail(badJournal)
  var record = prior.get()
  if int64(record.revision)!=int64(recordRevision):fail(revisionConflict)
  if journal.localInFlight(record):fail(recoveryNeeded)
  if record.lifecycle!=scheduled:fail(badJournal)
  record.lifecycle = paused
  record.reviewRequired = true
  record.revision = journal.increment()
  journal.locals[string(id)] = record

proc setLocalPause*(journal:var Journal; paused:bool; controlRevision,expected:Revision):bool =
  journal.checkRevision(expected)
  if int64(journal.localControl.revision)!=int64(controlRevision):fail(revisionConflict)
  if journal.localControl.globalPaused==paused:return false
  journal.localControl = ReminderControl(globalPaused:paused,revision:journal.increment())
  true

proc setLocalPauseCommand*(journal:var Journal; operation:OperationId; paused:bool;
                           controlRevision,expected:Revision):bool =
  ## Global control is independent of every item's lifecycle and delivery key.
  ## Even an already-satisfied command obtains a durable receipt, without
  ## changing the overlay revision or granting any new delivery permission.
  journal.checkRevision(expected)
  let key=string(operationId(string(operation)))
  discard revision(int64(controlRevision))
  if journal.localCalendarReceipts.hasKey(key) or journal.operations.hasKey(key) or journal.localEdits.hasKey(key) or journal.localBulkReceipts.hasKey(key) or
      journal.linkEdits.hasKey(key):fail(revisionConflict)
  if journal.localControlReceipts.hasKey(key):
    let receipt=journal.localControlReceipts[key]
    if receipt.channel!=desktopChannel or receipt.paused!=paused or int64(receipt.priorRevision)!=int64(controlRevision):
      fail(revisionConflict)
    return false
  if int64(journal.localControl.revision)!=int64(controlRevision):fail(revisionConflict)
  if journal.localEdits.len+journal.localControlReceipts.len+journal.localBulkReceipts.len+journal.linkEdits.len>=MaxLocalEdits:fail(capacityReached)
  if not journal.setLocalPause(paused,controlRevision,expected):discard journal.increment()
  journal.localControlReceipts[key]=LocalControlReceipt(channel:desktopChannel,paused:paused,
    priorRevision:controlRevision,revision:currentRevision(journal))
  true

proc setPhonePauseCommand*(journal:var Journal; operation:OperationId; paused:bool;
                           controlRevision,expected:Revision):bool =
  journal.checkRevision(expected)
  let key=string(operationId(string(operation)))
  discard revision(int64(controlRevision))
  if journal.localCalendarReceipts.hasKey(key) or journal.operations.hasKey(key) or journal.localEdits.hasKey(key) or
      journal.localBulkReceipts.hasKey(key) or journal.linkEdits.hasKey(key):fail(revisionConflict)
  if journal.localControlReceipts.hasKey(key):
    let receipt=journal.localControlReceipts[key]
    if receipt.channel!=phoneChannel or receipt.paused!=paused or
        int64(receipt.priorRevision)!=int64(controlRevision):fail(revisionConflict)
    return false
  if int64(journal.phoneControl.revision)!=int64(controlRevision):fail(revisionConflict)
  if journal.localEdits.len+journal.localControlReceipts.len+journal.localBulkReceipts.len+journal.linkEdits.len>=MaxLocalEdits:
    fail(capacityReached)
  let rev=journal.increment()
  if journal.phoneControl.globalPaused!=paused:
    journal.phoneControl=ReminderControl(globalPaused:paused,revision:rev)
  journal.localControlReceipts[key]=LocalControlReceipt(channel:phoneChannel,paused:paused,
    priorRevision:controlRevision,revision:rev)
  true

proc editLinkCommand*(journal:var Journal; operation:OperationId; target:RemoteIdentity;
                      authGeneration:Generation; plan:LinkPlan;
                      linkRevision,expected:Revision):bool =
  ## Local consent only. Do not manufacture a remote write receipt.
  ## The trusted coordinator supplies a verified schedule plan and cutoff;
  ## unreviewed zero cutoffs cannot authorize a delivery.
  journal.checkRevision(expected)
  let key=string(operationId(string(operation)))
  let scope=scopeDigest(target)
  if plan.kind==preserveLink:fail(invalidLocalForm)
  let fingerprint=sha256Hex("calendar-link-edit:1:" & scope & ":" &
    sha256Hex(string(nonRecurringOccurrence(target))) & ":" &
    $int64(authGeneration) & ":" & $int64(linkRevision) & ":" & $planJson(plan))
  if journal.localCalendarReceipts.hasKey(key) or journal.operations.hasKey(key) or journal.localCommandCommitted(operation) or
      journal.localControlReceipts.hasKey(key):fail(revisionConflict)
  if journal.linkEdits.hasKey(key):
    if journal.linkEdits[key].fingerprint!=fingerprint:fail(revisionConflict)
    return false
  if journal.blocksScope(scope) or (plan.kind!=retireLink and journal.linkedDeliveryBlocked(scope)):
    fail(recoveryNeeded)
  if journal.localEdits.len+journal.localControlReceipts.len+journal.localBulkReceipts.len+journal.linkEdits.len>=MaxLocalEdits:
    fail(capacityReached)
  let prior=journal.link(target)
  if target.isCalixIdentity:
    target.validateCalixIdentity()
    if int64(authGeneration)!=1:fail(invalidLocalForm)
    if plan.kind==replaceLink:validateLinkSource(target,plan.settings)
    elif prior.isNone:fail(revisionConflict)
  if target.isLocalCalendarIdentity:
    if int64(authGeneration)!=1:fail(invalidLocalForm)
    let item=journal.localLinkedItem(target)
    if plan.kind==replaceLink:
      if item.isNone or localLinkAnchor(item.get().form,target.kind).len==0 or
          localLinkDigest(target,item.get().form,plan.settings.timezone)!=plan.settings.scheduleDigest:
        fail(invalidLocalForm)
    elif prior.isNone:fail(revisionConflict)
  if prior.isNone and (plan.kind!=replaceLink or journal.links.len>=MaxLinks):
    fail(revisionConflict)
  # Include capacity promised to any already admitted remote creation.
  if prior.isNone:
    var occupied=journal.links.len
    for record in journal.operations.values:
      if isBlocking(record.phase) and record.intent.projection.kind==replaceLink and
          not journal.links.hasKey(scopeDigest(record.intent.identity)):inc occupied
    if occupied>=MaxLinks:fail(capacityReached)
  let rev=nextRevision(journal.revision)
  var next:Option[LinkRecord]
  try:next=projectLink(prior,target,authGeneration,plan,linkRevision,rev)
  except ValueError:fail(revisionConflict)
  if next.isNone:fail(badJournal)
  journal.links[scope]=next.get()
  discard journal.increment()
  journal.linkEdits[key]=LinkEditReceipt(scope:scope,fingerprint:fingerprint,
    priorRevision:linkRevision,revision:rev)
  true

proc localDeadline*(journal:Journal; id:LocalReminderId):Option[DueEntry] =
  let prior = journal.localRecord(id)
  if prior.isNone or journal.localControl.globalPaused:return none(DueEntry)
  let record = prior.get()
  if record.lifecycle!=scheduled or record.reviewRequired:return none(DueEntry)
  let key = localKey(record)
  let receipt = journal.receipt(key)
  var due = dueEpoch(record)
  if receipt.isSome:
    case receipt.get().state
    of pending,notSent:discard
    of deferred:due = max(due,receipt.get().retryAt)
    else:return none(DueEntry)
  some(DueEntry(key:key,dueUnixSeconds:due,revision:record.revision))

proc localEntries*(journal:Journal):seq[tuple[id:LocalReminderId,entry:DueEntry]] =
  ## Derived snapshot of eligible work, never a dispatch permit.
  if journal.localControl.globalPaused:return
  for record in journal.locals.values:
    let due = journal.localDeadline(record.id)
    if due.isSome:result.add((id:record.id,entry:due.get()))

proc localQueue*(journal:Journal):DueQueue =
  ## Build on startup or an explicit global state/timezone change. Normal
  ## item updates use localDeadline and the indexed queue, not full scans.
  for item in journal.localEntries():
    discard result.upsert(item.entry)

proc claimLocal*(journal:var Journal; id:LocalReminderId; recordRevision,controlRevision,
                  expected:Revision; now:int64; dndAllows:bool):Option[LocalDispatch] =
  journal.checkRevision(expected)
  let prior = journal.localRecord(id)
  if prior.isNone:fail(badJournal)
  let record = prior.get()
  if int64(record.revision)!=int64(recordRevision) or
      int64(journal.localControl.revision)!=int64(controlRevision):fail(revisionConflict)
  if now notin 0'i64..MaxEpoch:fail(badJournal)
  if record.lifecycle!=scheduled or record.reviewRequired or journal.localControl.globalPaused or
      now<dueEpoch(record) or (not record.draft.allowDnd and not dndAllows):
    return none(LocalDispatch)
  verifyOccurrence(record)
  let key = localKey(record)
  let receipt = journal.receipt(key)
  if receipt.isSome and receipt.get().state==deferred:
    if now<receipt.get().retryAt:return none(LocalDispatch)
    journal.advanceReceipt(key,currentRevision(journal),reopenDeferred,now)
  let admission = DeliveryAdmission(lifecycle:record.lifecycle,
    preference:ChannelPreference(enabled:true,generation:record.generation,revision:record.revision),
    control:journal.localControl,expectedPreference:recordRevision,expectedControl:controlRevision,
    expectedGeneration:record.generation,channel:desktopChannel,freshness:standalone,
    dndAllows:record.draft.allowDnd or dndAllows,slotEligible:true)
  # Legacy standalone overdue reminders do not expire automatically.
  if not journal.claim(key,localScope(id),admission,currentRevision(journal),now,MaxEpoch+1):
    return none(LocalDispatch)
  some(dispatchFor(record))

proc settleLocal*(journal:var Journal; dispatch:LocalDispatch; outcome:LocalOutcome;
                   expected:Revision; now:int64; retryAt=0'i64) =
  journal.checkRevision(expected)
  let prior = journal.localRecord(dispatch.id)
  if prior.isNone or now notin 0'i64..MaxEpoch:fail(badJournal)
  var record = prior.get()
  if int64(record.revision)!=int64(dispatch.revision) or
      string(localKey(record))!=string(dispatch.key):fail(revisionConflict)
  let receipt = journal.receipt(dispatch.key)
  if receipt.isNone or receipt.get().state!=reserved or
      receipt.get().scopeDigest!=localScope(dispatch.id):fail(recoveryNeeded)
  let event = case outcome
    of localAccepted:providerAccepted
    of localUnknown:providerUnknown
    of localRejected:providerRejected
    of localDeferred:providerDeferred
    of localNotSent:provenNotSent
  # The accepted result and next recurrence are committed together.
  journal.advanceReceipt(dispatch.key,expected,event,now,retryAt)
  case outcome
  of localAccepted:
    record = advanceAccepted(record,now,currentRevision(journal))
  of localUnknown,localRejected:
    record.lifecycle = paused
    record.reviewRequired = true
    record.revision = currentRevision(journal)
  of localDeferred,localNotSent:
    # The next attempt is a new revision fence, even though its occurrence
    # and delivery identity remain unchanged. Reject late earlier replies.
    record.revision = currentRevision(journal)
  journal.locals[string(record.id)] = record

proc recover*(journal: var Journal): bool =
  ## No provider access, no GUI acknowledgment and no automatic replay.
  ## Locally acknowledged operations remain for the reconciliation adapter.
  var changed = false
  for record in journal.operations.mvalues:
    let decision = recoverOperation(record.phase)
    # A Calix prepared transaction never received a commit permit. The
    # worker rolls back on coordinator death/EOF; a dispatching transaction
    # remains unknown, just like a lost DAV acknowledgement.
    let recoveredPhase=if record.intent.identity.isCalixIdentity and record.phase==prepared:remoteRejected else:decision.phase
    if recoveredPhase != record.phase:
      record.phase = recoveredPhase
      journal.revision = nextRevision(journal.revision)
      record.revision = journal.revision
      changed = true
  for record in journal.receipts.mvalues:
    if record.state == reserved:
      record.state = recoverReceipt(record.state)
      journal.revision = nextRevision(journal.revision)
      record.revision = journal.revision
      changed = true
  # A reservation whose process died must not be scheduled again. The
  # journal owns both the receipt and affected lifecycle in one image.
  for record in journal.locals.mvalues:
    let token = sha256Hex(string(localKey(record)))
    if journal.receipts.hasKey(token) and
        journal.receipts[token].state==outcomeUnknown and not record.reviewRequired:
      record.lifecycle = paused
      record.reviewRequired = true
      journal.revision = nextRevision(journal.revision)
      record.revision = journal.revision
      changed = true
  changed

proc reconcileRecovered*(journal:var Journal):bool =
  ## Run only after recover() in a private startup transaction image.
  ## The immutable admitted plans and acknowledgments already authorize
  ## these local-only transitions. Never reconstruct a dispatch permit.
  var keys:seq[string]
  for key,record in journal.operations.pairs:
    if record.phase==reconciling:keys.add(key)
  keys.sort()
  for key in keys:
    journal.advanceOperation(operationId(key),currentRevision(journal),finishReconciliation)
    result = true
