## Headless presentation state for native GTK4 calendar/reminder windows.
## Only opaque coordinator tokens and redacted display projections enter here.
## Never infer authorization, scheduling decisions or durable commit from UI
## state. The coordinator must authenticate IPC and validate every mutation.
import std/[json, options, sets, unicode]
import ../core/serialization
import ./[identity, activation]

type
  RowKind* = enum eventRow, taskRow, reminderRow
  RowState* = enum currentRow, completedRow, pausedRow, deliveredRow,
    expiredRow, cancelledRow, recoveryRow, archivedRow
  RowToken* = distinct string
  ViewRow* = object
    token*: RowToken
    kind*: RowKind
    revision*: Revision
    title*, subtitle*: string
    state*: RowState
    editable*: bool
  CollectionChoice* = object
    token*:RowToken
    name*:string
  ListReply* = object
    requestId*: OperationId
    status*: ReplyStatus
    rows*: seq[ViewRow]
    control*:Option[ReminderControl]
    bulk*:Option[LocalBulkReview]
    omitted*:int # Unverified remote observations, never inferred deleted.
    collections*:seq[CollectionChoice]
  Draft* = object
    token*: RowToken
    revision*: Revision
    title*, description*: string
    dirty*, stale*: bool
  MutationEffect* = enum committedEffect, rejectedEffect, unknownEffect
  MutationReply* = object
    requestId*: OperationId
    status*: ReplyStatus
    effect*: MutationEffect
  Presentation* = object
    visibleRows: seq[ViewRow]
    selected: Option[RowToken]
    outstandingRead: Option[OperationId]
    outstandingWrite: Option[OperationId]
    activeDraft: Option[Draft]
    writeUncertain: bool
    readStatus, writeStatus: ReplyStatus

const
  MaxProjectionBytes* = 4 * 1024 * 1024
  MaxProjectionRows* = 500
  MaxTitleBytes = 4096
  MaxSubtitleBytes = 4096
  MaxDescriptionBytes = 16384

proc reject() {.noreturn.} =
  raise newException(ValueError, "invalid calendar presentation contract")

proc rowToken*(value: string): RowToken =
  discard operationId(value)
  RowToken(value)

proc same(a, b: RowToken): bool = string(a) == string(b)
proc same(a, b: OperationId): bool = string(a) == string(b)

proc checkedText(value: string; limit: int; multiline = false): string =
  if value.len > limit or validateUtf8(value) != -1: reject()
  for ch in value:
    if (ord(ch) < 32 or ord(ch) == 127) and
        not (multiline and ch in {'\n','\t'}): reject()
  value

proc exact(node: JsonNode; names: openArray[string]) =
  if node.kind != JObject or node.len != names.len: reject()
  for name in names:
    if not node.hasKey(name): reject()

proc field(node: JsonNode; key: string): string =
  if node[key].kind != JString: reject()
  node[key].getStr()

proc checkedVersion(node: JsonNode) =
  if node["schema_version"].kind != JInt or node["schema_version"].getBiggestInt() != 1:
    reject()

proc parseStatus(value: string): ReplyStatus =
  case value
  of "success": success
  of "cancelled": cancelledReply
  of "unavailable": unavailable
  of "busy": busy
  of "deadline": deadline
  of "conflict": conflict
  of "read_only": readOnly
  of "invalid": invalid
  of "protocol_error": protocolError
  of "recovery_required": recoveryRequired
  of "unknown": unknownReply
  else: reject()

proc parseKind(value: string): RowKind =
  case value
  of "event": eventRow
  of "task": taskRow
  of "reminder": reminderRow
  else: reject()

proc parseState(value: string): RowState =
  case value
  of "current": currentRow
  of "completed": completedRow
  of "paused": pausedRow
  of "delivered": deliveredRow
  of "expired": expiredRow
  of "cancelled": cancelledRow
  of "recovery": recoveryRow
  of "archived": archivedRow
  else: reject()

proc validateRow(row: ViewRow) =
  discard rowToken(string(row.token))
  discard revision(int64(row.revision))
  discard checkedText(row.title, MaxTitleBytes)
  discard checkedText(row.subtitle, MaxSubtitleBytes)
  if row.state in {recoveryRow, archivedRow} and row.editable: reject()

proc validateRows(rows: openArray[ViewRow]) =
  if rows.len > MaxProjectionRows: reject()
  var seen = initHashSet[string]()
  for row in rows:
    validateRow(row)
    let id = string(row.token)
    if id in seen: reject()
    seen.incl(id)

proc readBulkReview*(node:JsonNode):LocalBulkReview =
  exact(node,["action","revision","count","fingerprint"])
  if node["action"].kind!=JInt or node["revision"].kind!=JInt or node["count"].kind!=JInt:
    reject()
  let action=node["action"].getBiggestInt()
  let count=node["count"].getBiggestInt()
  if action notin 0..ord(high(LocalBulkAction)) or count notin 0..MaxBulkItems:reject()
  result=LocalBulkReview(action:LocalBulkAction(action),revision:revision(int64(node["revision"].getBiggestInt())),
    count:int(count),fingerprint:field(node,"fingerprint"))
  validateBulkReview(result)

proc bulkReviewJson*(review:LocalBulkReview):JsonNode =
  validateBulkReview(review)
  %*{"action":ord(review.action),"revision":int64(review.revision),
    "count":review.count,"fingerprint":review.fingerprint}

proc decodeListReply*(raw: string): ListReply =
  let node = parseManagedJson(raw, MaxProjectionBytes)
  if node.kind!=JObject:reject()
  if node.hasKey("bulk_review"):
    exact(node,["schema_version","request_id","status","rows","local_control","bulk_review"])
  elif node.hasKey("local_control"):
    exact(node,["schema_version","request_id","status","rows","local_control"])
  elif node.hasKey("remote_collections"):
    if node.hasKey("remote_omitted"):
      exact(node,["schema_version","request_id","status","rows","remote_collections","remote_omitted"])
    else:exact(node,["schema_version","request_id","status","rows","remote_collections"])
  elif node.hasKey("remote_omitted"):
    exact(node,["schema_version","request_id","status","rows","remote_omitted"])
  else:exact(node,["schema_version","request_id","status","rows"])
  checkedVersion(node)
  result.requestId = operationId(field(node, "request_id"))
  result.status = parseStatus(field(node, "status"))
  if node["rows"].kind != JArray or node["rows"].len > MaxProjectionRows: reject()
  if result.status != success and node["rows"].len != 0: reject()
  if node.hasKey("remote_omitted"):
    if result.status!=success or node["remote_omitted"].kind!=JInt:reject()
    let count=node["remote_omitted"].getBiggestInt()
    if count notin 1..MaxProjectionRows or count+int64(node["rows"].len)>MaxProjectionRows:reject()
    result.omitted=int(count)
  if node.hasKey("remote_collections"):
    let choices=node["remote_collections"]
    if result.status!=success or choices.kind!=JArray or choices.len notin 1..64:reject()
    var seen=initHashSet[string]()
    for choice in choices.items:
      exact(choice,["token","name"])
      let token=rowToken(field(choice,"token"))
      let name=checkedText(field(choice,"name"),1024)
      if name.len==0 or string(token) in seen:reject()
      seen.incl(string(token))
      result.collections.add(CollectionChoice(token:token,name:name))
  if node.hasKey("local_control"):
    let control=node["local_control"]
    exact(control,["paused","revision"])
    if result.status!=success or control["paused"].kind!=JBool or
        control["revision"].kind!=JInt:reject()
    result.control=some(ReminderControl(globalPaused:control["paused"].getBool(),
      revision:revision(int64(control["revision"].getBiggestInt()))))
  for item in node["rows"].items:
    exact(item, ["token","kind","revision","title","subtitle","state","editable"])
    if item["revision"].kind != JInt or item["editable"].kind != JBool: reject()
    result.rows.add(ViewRow(token: rowToken(field(item,"token")),
      kind: parseKind(field(item,"kind")),
      revision: revision(int64(item["revision"].getBiggestInt())),
      title: checkedText(field(item,"title"), MaxTitleBytes),
      subtitle: checkedText(field(item,"subtitle"), MaxSubtitleBytes),
      state: parseState(field(item,"state")), editable: item["editable"].getBool()))
  validateRows(result.rows)
  if node.hasKey("bulk_review"):
    let review=readBulkReview(node["bulk_review"])
    if result.status!=success or result.control.isNone or review.count!=result.rows.len:reject()
    for row in result.rows:
      if row.kind!=reminderRow or
          (review.action==clearExpiredItems and row.state notin {deliveredRow,expiredRow}) or
          (review.action==clearPausedItems and row.state!=pausedRow):reject()
    result.bulk=some(review)

proc validateMutation(reply: MutationReply) =
  discard operationId(string(reply.requestId))
  case reply.effect
  of committedEffect:
    if reply.status != success: reject()
  of rejectedEffect:
    if reply.status notin {conflict, invalid, readOnly, unavailable, busy, cancelledReply, deadline}: reject()
  of unknownEffect:
    if reply.status notin {unknownReply, recoveryRequired}: reject()

proc decodeMutationReply*(raw: string): MutationReply =
  let node = parseManagedJson(raw, 4096)
  exact(node, ["schema_version","request_id","status","effect"])
  checkedVersion(node)
  result.requestId = operationId(field(node, "request_id"))
  result.status = parseStatus(field(node, "status"))
  case field(node, "effect")
  of "committed": result.effect = committedEffect
  of "rejected": result.effect = rejectedEffect
  of "unknown": result.effect = unknownEffect
  else: reject()
  validateMutation(result)

proc rows*(view: Presentation): lent seq[ViewRow] = view.visibleRows
proc selection*(view: Presentation): Option[RowToken] = view.selected
proc draft*(view: Presentation): Option[Draft] = view.activeDraft
proc pendingRead*(view: Presentation): Option[OperationId] = view.outstandingRead
proc pendingWrite*(view: Presentation): Option[OperationId] = view.outstandingWrite
proc needsRecovery*(view: Presentation): bool = view.writeUncertain
proc lastReadStatus*(view: Presentation): ReplyStatus = view.readStatus
proc lastWriteStatus*(view: Presentation): ReplyStatus = view.writeStatus

proc initPresentation*(): Presentation =
  result.readStatus = unavailable
  result.writeStatus = unavailable

proc rowFor*(view: Presentation; token: RowToken): Option[ViewRow] =
  for row in view.visibleRows:
    if same(row.token, token): return some(row)

proc beginRead*(view: var Presentation; id: OperationId) =
  ## The caller allocates a new operation ID for each request. Replacing an
  ## earlier read invalidates its eventual reply, without touching the draft.
  discard operationId(string(id))
  if (view.outstandingRead.isSome and same(view.outstandingRead.get(), id)) or
      (view.outstandingWrite.isSome and same(view.outstandingWrite.get(), id)):
    reject()
  view.outstandingRead = some(id)
  view.readStatus = busy

proc cancelRead*(view: var Presentation): Option[OperationId] =
  result = view.outstandingRead
  view.outstandingRead = none(OperationId)
  if result.isSome: view.readStatus = cancelledReply

proc applyList*(view: var Presentation; reply: sink ListReply): bool =
  ## Read failure preserves existing rows, selection and draft. A successful
  ## refresh replaces only the projection, never an editor's unsaved values.
  if view.outstandingRead.isNone or not same(view.outstandingRead.get(), reply.requestId):
    return false
  if reply.status != success and reply.rows.len != 0: reject()
  validateRows(reply.rows)
  view.outstandingRead = none(OperationId)
  view.readStatus = reply.status
  if reply.status == success:
    view.visibleRows = move(reply.rows)
    if view.selected.isSome and view.rowFor(view.selected.get()).isNone:
      view.selected = none(RowToken)
    if view.activeDraft.isSome:
      var draft = view.activeDraft.get()
      let row = view.rowFor(draft.token)
      # A missing row is not proof of deletion. Preserve the draft and
      # require a fresh detail read/rebase instead of applying stale edits.
      draft.stale = draft.stale or row.isNone or
        (row.isSome and (int64(row.get().revision) != int64(draft.revision) or
                         not row.get().editable))
      view.activeDraft = some(draft)
  true

proc select*(view: var Presentation; token: RowToken): bool =
  if view.rowFor(token).isNone: return false
  view.selected = some(token)
  true

proc clearSelection*(view:var Presentation) =
  view.selected = none(RowToken)

proc beginEdit*(view: var Presentation; token: RowToken; expected: Revision;
                description: string) =
  ## expected and description are from a correlated fresh detail projection.
  if view.outstandingWrite.isSome or view.writeUncertain: reject()
  if view.activeDraft.isSome and view.activeDraft.get().dirty: reject()
  let row = view.rowFor(token)
  if row.isNone or not row.get().editable or
      int64(row.get().revision) != int64(expected): reject()
  view.activeDraft = some(Draft(token: token, revision: expected,
    title: row.get().title, description: checkedText(description, MaxDescriptionBytes, true)))

proc changeDraft*(view: var Presentation; title, description: string) =
  if view.activeDraft.isNone or view.outstandingWrite.isSome or view.writeUncertain: reject()
  var draft = view.activeDraft.get()
  draft.title = checkedText(title, MaxTitleBytes)
  draft.description = checkedText(description, MaxDescriptionBytes, true)
  draft.dirty = true
  view.activeDraft = some(draft)

proc discardDraft*(view: var Presentation) =
  if view.outstandingWrite.isSome or view.writeUncertain: reject()
  view.activeDraft = none(Draft)

proc beginEditWrite*(view: var Presentation; id: OperationId): Draft =
  ## Freeze the submitted draft and invalidate older list replies. The
  ## coordinator independently resolves the token and checks its revision.
  discard operationId(string(id))
  if view.outstandingWrite.isSome or view.writeUncertain or view.activeDraft.isNone or
      (view.outstandingRead.isSome and same(view.outstandingRead.get(), id)): reject()
  result = view.activeDraft.get()
  if not result.dirty or result.stale: reject()
  let row = view.rowFor(result.token)
  if row.isNone or not row.get().editable or
      int64(row.get().revision) != int64(result.revision): reject()
  discard view.cancelRead()
  view.outstandingWrite = some(id)
  view.writeStatus = busy

proc beginIndependentWrite*(view:var Presentation; id:OperationId) =
  ## Commands without a selected row (for example global pause). A caller
  ## must supply the fresh revision of the independent coordinator object.
  discard operationId(string(id))
  if view.outstandingWrite.isSome or view.writeUncertain or view.activeDraft.isSome or
      (view.outstandingRead.isSome and same(view.outstandingRead.get(),id)):reject()
  discard view.cancelRead()
  view.outstandingWrite=some(id)
  view.writeStatus=busy

proc beginRowWrite*(view:var Presentation; id:OperationId; token:RowToken;
                    expected:Revision) =
  ## Used by explicit selected-row commands, never by an activation alone.
  discard operationId(string(id))
  if view.outstandingWrite.isSome or view.writeUncertain or view.activeDraft.isSome or
      (view.outstandingRead.isSome and same(view.outstandingRead.get(),id)) or
      view.selected.isNone or not same(view.selected.get(),token):reject()
  let row=view.rowFor(token)
  if row.isNone or not row.get().editable or
      int64(row.get().revision)!=int64(expected):reject()
  discard view.cancelRead()
  view.outstandingWrite=some(id)
  view.writeStatus=busy

proc writeTransportLost*(view: var Presentation; id: OperationId): bool =
  result = false
  ## Timeout/disconnect is not cancellation. Keep the durable operation ID
  ## and draft for later authenticated reconciliation; never auto-replay.
  if view.outstandingWrite.isNone or not same(view.outstandingWrite.get(), id):
    return false
  view.writeUncertain = true
  view.writeStatus = recoveryRequired
  result = true

proc applyMutation*(view: var Presentation; reply: MutationReply): bool =
  if view.outstandingWrite.isNone or not same(view.outstandingWrite.get(), reply.requestId):
    return false
  validateMutation(reply)
  view.writeStatus = reply.status
  if reply.effect == unknownEffect:
    view.writeUncertain = true
    return true
  # Only an authenticated coordinator's durable terminal result can clear
  # an in-flight or uncertain operation. Ordinary reads cannot clear it.
  view.writeUncertain = false
  view.outstandingWrite = none(OperationId)
  discard view.cancelRead()
  if reply.effect == committedEffect:
    view.activeDraft = none(Draft)
    # Force a new projection before editing the committed target again.
    view.visibleRows.setLen(0)
    view.selected = none(RowToken)
    view.readStatus = unavailable
  elif view.activeDraft.isSome and reply.status == conflict:
    var draft = view.activeDraft.get()
    draft.stale = true
    view.activeDraft = some(draft)
    # A conflict invalidates the displayed target until a new list/detail
    # read arrives. Discarding the editor cannot restore its old permission
    # or allow a new write using the same stale row projection.
    for row in view.visibleRows.mitems:
      if same(row.token, draft.token): row.editable = false
  elif reply.status==conflict:
    # Selected-row command conflict requires an entirely fresh projection.
    view.visibleRows.setLen(0)
    view.selected=none(RowToken)
    view.readStatus=unavailable
  true
