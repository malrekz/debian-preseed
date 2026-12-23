## Owned disposable guest fixture. Never resolve HOME or installed state.
import std/[os, strutils, options]
import posix
import ../../scripts/native/calendar/[identity, effects, journal, journal_store, local_time,
  mutation_contract, mutation_wire, coordinator_effects, local_runtime,
  local_ui, ui_contract, presentation, activation, popup_local, popup_owner, popup_projection, popup_model]
import "../../scripts/native/labwc-appearance/sha256_identity"

if paramCount() != 1 or getuid() == 0 or getuid() != geteuid(): quit(1)
let root = paramStr(1)
# The isolated runner supplies a private 0700 root with no real state.
if not root.isAbsolute or root.lastPathPart != "fixture-state": quit(1)
let uid = uint32(getuid())
let id = operationId(repeat("a", 32))
let source = repeat("b", 64)
let remote = RemoteIdentity(account: accountId(repeat("c", 32)),
  collection: collectionId("https://fixture.invalid/cal/"),
  resource: resourceId("https://fixture.invalid/cal/a.ics"),
  uid: calendarUid("same"), kind: taskKind)
let op = operationId(repeat("d", 32))
let intent = WriteIntent(id: op, identity: remote, accountGeneration: generation(1),
  writeKind: createResource, expectedEtag: "*", intendedDigest: repeat("e", 64),
  effectFingerprint:repeat("6",64),
  projection: LinkPlan(kind:preserveLink), expectedRevision: revision(0))
template refused(code: untyped) =
  block:
    var failed = false
    try: code
    except CatchableError: failed = true
    doAssert failed

# Opening a missing image never initializes it.
refused:
  var missing = openJournal(root, uid, id, source)
  missing.close()
initializeFreshJournal(root, uid, id, source)
block:
  var owner = openJournal(root, uid, id, source)
  refused:
    var competing = openJournal(root, uid, id, source)
    competing.close()
  doAssert owner.prepareOperation(intent, revision(0))
  let expected = currentRevision(owner.snapshot())
  owner.changeOperation(op, expected, beginDispatch)
  refused:
    owner.changeOperation(op, expected, acknowledgeRemote)
  refused:
    owner.changeOperation(op, currentRevision(owner.snapshot()), finishReconciliation)
  owner.close()
block:
  var restarted = openJournal(root, uid, id, source)
  doAssert restarted.recoverJournal()
  doAssert restarted.snapshot().operation(op).get.phase == operationUnknown
  doAssert not restarted.recoverJournal()
  var target = remote
  target.resource = resourceId("https://fixture.invalid/cal/reconcile.ics")
  let op2 = operationId(repeat("e",32))
  let settings = LinkSettings(scheduleDigest:repeat("f",64),timezone:"UTC",
    desktop:LinkChannel(enabled:true,leadMinutes:0),
    phone:LinkChannel(enabled:false,leadMinutes:15),urgency:"normal")
  let nextIntent = WriteIntent(id:op2,identity:target,accountGeneration:generation(1),
    writeKind:createResource,expectedEtag:"*",intendedDigest:repeat("1",64),
    effectFingerprint:repeat("7",64),
    expectedRevision:revision(0),projection:LinkPlan(kind:replaceLink,settings:settings))
  doAssert restarted.prepareOperation(nextIntent,currentRevision(restarted.snapshot()))
  restarted.changeOperation(op2,currentRevision(restarted.snapshot()),beginDispatch)
  restarted.changeOperation(op2,currentRevision(restarted.snapshot()),acknowledgeRemote)
  restarted.close()
  var recovered = openJournal(root,uid,id,source)
  doAssert recovered.recoverJournal()
  doAssert recovered.snapshot().link(target).get().settings.desktop.enabled
  doAssert recovered.snapshot().operation(op2).get().phase == committed
  doAssert recovered.snapshot().operation(op).get().phase == operationUnknown
  doAssert not recovered.recoverJournal()
  doAssert not recovered.reconcileAcknowledged(op2,currentRevision(recovered.snapshot()))
  recovered.close()
  var confirmed = openJournal(root,uid,id,source)
  doAssert confirmed.snapshot().link(target).get().settings.desktop.enabled
  doAssert confirmed.snapshot().operation(op2).get().phase == committed
  # Coordinator grants only a freshly committed dispatch permit, records
  # receipt before reconciliation, and never reconstructs an earlier permit.
  var third = remote
  third.resource = resourceId("https://fixture.invalid/cal/third.ics")
  let descriptor = MutationDescriptor(id:operationId(repeat("f",32)),identity:third,
    accountGeneration:generation(1),action:createCalendarItem,expectedEtag:"*",
    bodyDigest:sha256Hex("fixture"))
  let decoded = decodeReady(encodeReady(descriptor))
  doAssert fingerprint(decoded) == fingerprint(descriptor)
  let permit = decodePermit(encodePermit(confirmed.issuePermit(decoded,LinkPlan(kind:preserveLink),
    revision(0),confirmed.ownerRevision())))
  doAssert matches(descriptor,permit)
  refused:
    discard decodeReady(encodeReady(descriptor).replace("\"schema_version\":1","\"schema_version\":1,\"schema_version\":1"))
  refused:
    discard decodePermit(encodePermit(permit).replace("\"type\":\"dispatch\"","\"type\":\"dispatch\",\"password\":\"fixture\""))
  refused:
    discard decodePermit(encodePermit(permit).replace("\"fence_revision\":" & $int64(permit.fenceRevision),"\"fence_revision\":0"))
  doAssert confirmed.snapshot().operation(descriptor.id).get().phase == dispatching
  refused:
    discard confirmed.issuePermit(descriptor,LinkPlan(kind:preserveLink),
      revision(0),currentRevision(confirmed.snapshot()))
  var wrong = receiptFor(permit,mutationAcknowledged,201,"\"v1\"")
  wrong.fingerprint = repeat("0",64)
  refused:
    discard confirmed.recordReceipt(permit,wrong)
  doAssert confirmed.snapshot().operation(descriptor.id).get().phase == dispatching
  let receipt = decodeReceipt(encodeReceipt(receiptFor(permit,mutationAcknowledged,201,"\"v1\"")))
  refused:
    discard decodeReceipt(encodeReceipt(receipt).replace("\"status\":201","\"status\":503"))
  doAssert confirmed.recordReceipt(permit,receipt) == committed
  refused:
    discard confirmed.recordReceipt(permit,receipt)
  let localId = localReminderId(repeat("1",32))
  var zone = openZone("UTC")
  let anchor = resolve(zone,parseCivil("2026-12-06T09:00:00"))
  let draft = LocalDraft(title:"One shot",timezone:"UTC",urgency:"normal",anchor:anchor)
  confirmed.putLocal(localId,draft,revision(0),confirmed.ownerRevision())
  var index:LocalIndex
  index.rebuild(confirmed)
  doAssert index.nextDeadline().get()==anchor.epoch
  var catalog:LocalUiCatalog
  let listId=operationId(repeat("2",32))
  let listing=decodeListReply(catalog.handleLocalUi(confirmed,index,
    ViewRequest(id:listId,scope:localRemindersView,verb:listView)).response)
  doAssert listing.rows.len==1 and listing.rows[0].editable
  let row=listing.rows[0]
  doAssert string(row.token)!=string(localId)
  let detail=decodeDetail(catalog.handleLocalUi(confirmed,index,
    ViewRequest(id:operationId(repeat("3",32)),scope:localRemindersView,verb:detailView,
      detailToken:row.token,detailRevision:row.revision)).response)
  doAssert detail.status==success
  let editId=operationId(repeat("4",32))
  let command=ViewRequest(id:editId,scope:localRemindersView,verb:editMetadataView,
    editToken:row.token,editRevision:row.revision,title:"Renamed",description:"Updated")
  let editResult=catalog.handleLocalUi(confirmed,index,command)
  doAssert not editResult.stopRequired
  doAssert decodeMutationReply(editResult.response).effect==committedEffect
  let editRevision=confirmed.ownerRevision()
  doAssert decodeMutationReply(catalog.handleLocalUi(confirmed,index,command).response).effect==committedEffect
  doAssert int64(confirmed.ownerRevision())==int64(editRevision)
  var different=command
  different.title="Conflicting request"
  doAssert decodeMutationReply(catalog.handleLocalUi(confirmed,index,different).response).status==conflict
  doAssert confirmed.localRecord(localId).get().draft.title=="Renamed"
  doAssert int64(confirmed.localRecord(localId).get().generation)==1
  doAssert index.nextDeadline().get()==anchor.epoch
  let due = index.takeReady(anchor.epoch)[0]
  doAssert index.admit(confirmed,due,anchor.epoch,dndActive).isNone
  doAssert index.parkedCount()==1 and index.nextDeadline().isNone
  index.readinessChanged(confirmed)
  doAssert index.parkedCount()==0 and index.nextDeadline().get()==anchor.epoch
  let claim = index.admit(confirmed,index.takeReady(anchor.epoch)[0],anchor.epoch,providerReady).get()
  index.finish(confirmed,claim,localAccepted,anchor.epoch)
  doAssert index.nextDeadline().isNone
  let linkedTarget=RemoteIdentity(account:accountId(repeat("e",32)),
    collection:collectionId("https://fixture.invalid/cal/"),
    resource:resourceId("https://fixture.invalid/cal/link-delivery.ics"),
    uid:calendarUid("link-delivery"),kind:taskKind)
  let consent=LinkSettings(scheduleDigest:repeat("a",64),timezone:"UTC",urgency:"normal",
    desktop:LinkChannel(leadMinutes:0),
    phone:LinkChannel(enabled:true,leadMinutes:15,repeatMinutes:5,consentAfter:1000))
  discard confirmed.editLinkCommand(operationId(repeat("9",32)),linkedTarget,generation(1),
    LinkPlan(kind:replaceLink,settings:consent),revision(0),confirmed.ownerRevision())
  let link=confirmed.linkRecord(linkedTarget).get()
  let control=confirmed.phonePause().revision
  template choose(now:int64; provider:int):untyped =
    confirmed.linkedCandidate(linkedTarget,link.revision,link.accountGeneration,
      consent.scheduleDigest,2000,now,phoneChannel,provider,control)
  template reserve(now:int64; slot:LinkedSlot; current:bool):untyped =
    confirmed.claimLinked(linkedTarget,link.revision,link.accountGeneration,
      consent.scheduleDigest,2000,now,slot,control,current,true)
  let tele=choose(1100,0).get()
  let ntfy=choose(1100,1).get()
  doAssert reserve(1100,tele,false).isNone
  let telegramClaim=reserve(1100,tele,true).get()
  confirmed.settleLinked(telegramClaim,providerDeferred,1100,1130)
  doAssert choose(1129,0).isNone
  let telegramRetry=reserve(1130,tele,true).get()
  confirmed.settleLinked(telegramRetry,providerAccepted,1130)
  doAssert choose(1130,0).isNone
  let ntfyClaim=reserve(1130,ntfy,true).get()
  confirmed.settleLinked(ntfyClaim,providerUnknown,1130)
  doAssert choose(1130,1).isNone
  confirmed.close()
  var localRestart = openJournal(root,uid,id,source)
  doAssert localRestart.localRecord(localId).get().lifecycle==delivered
  doAssert localRestart.snapshot().receipt(claim.key).get().state==accepted
  doAssert not localRestart.recoverJournal()
  var restartedCatalog:LocalUiCatalog
  var restartedIndex:LocalIndex
  restartedIndex.rebuild(localRestart)
  let recoveredEdit=decodeMutationReply(restartedCatalog.handleLocalUi(localRestart,restartedIndex,
    ViewRequest(id:operationId(repeat("5",32)),scope:localRemindersView,verb:recoverView,
      operation:editId)).response)
  doAssert recoveredEdit.effect==committedEffect and string(recoveredEdit.requestId)==string(editId)
  let unknownEdit=decodeMutationReply(restartedCatalog.handleLocalUi(localRestart,restartedIndex,
    ViewRequest(id:operationId(repeat("6",32)),scope:localRemindersView,verb:recoverView,
      operation:operationId(repeat("7",32)))).response)
  doAssert unknownEdit.effect==unknownEffect
  localRestart.close()
# Local calendar CRUD is routed through the same verified owner, independent
# of credentials or any provider worker. Reopening retains its exact receipt.
block:
  let createId=operationId("abcd0123abcd0123abcd0123abcd0123")
  let listId=operationId("abcd0123abcd0123abcd0123abcd0124")
  let completeId=operationId("abcd0123abcd0123abcd0123abcd0125")
  let recoverId=operationId("abcd0123abcd0123abcd0123abcd0126")
  var owner=openJournal(root,uid,id,source)
  let listed=decodeListReply(owner.handleLocalCalendarUi(ViewRequest(id:listId,scope:pendingTasksView,
    source:localCalendar,verb:listView)).response)
  doAssert listed.status==success and listed.collections.len==1 and listed.collections[0].name=="Local calendar"
  let created=decodeMutationReply(owner.handleLocalCalendarUi(ViewRequest(id:createId,scope:pendingTasksView,
    source:localCalendar,verb:remoteCreateView,collectionToken:listed.collections[0].token,
    remoteForm:RemoteForm(summary:"Offline task"))).response)
  doAssert created.effect==committedEffect
  owner.close()
  var reopened=openJournal(root,uid,id,source)
  let rows=decodeListReply(reopened.handleLocalCalendarUi(ViewRequest(id:listId,scope:pendingTasksView,
    source:localCalendar,verb:listView)).response).rows
  doAssert rows.len==1 and rows[0].title=="Offline task"
  let finished=decodeMutationReply(reopened.handleLocalCalendarUi(ViewRequest(id:completeId,scope:pendingTasksView,
    source:localCalendar,verb:remoteChangeView,changeToken:rows[0].token,
    changeRevision:rows[0].revision,change:completeItem)).response)
  doAssert finished.effect==committedEffect
  doAssert decodeListReply(reopened.handleLocalCalendarUi(ViewRequest(id:listId,scope:pendingTasksView,
    source:localCalendar,verb:listView)).response).rows.len==0
  doAssert decodeListReply(reopened.handleLocalCalendarUi(ViewRequest(id:listId,scope:allTasksView,
    source:localCalendar,verb:listView)).response).rows[0].state==completedRow
  doAssert decodeMutationReply(reopened.handleLocalCalendarUi(ViewRequest(id:recoverId,scope:allTasksView,
    source:localCalendar,verb:recoverView,operation:completeId)).response).effect==committedEffect
  # Popup data must remain available without Fruux, with source-bound day tokens.
  let eventId=operationId("abcd0123abcd0123abcd0123abcd0127")
  let eventCollection=rowToken(reopened.localCalendarCollection(eventKind))
  doAssert decodeMutationReply(reopened.handleLocalCalendarUi(ViewRequest(id:eventId,scope:eventsView,
    source:localCalendar,verb:remoteCreateView,collectionToken:eventCollection,
    remoteForm:RemoteForm(summary:"Monthly appointment",start:"20260131",finish:"20260201",recurrence:remoteMonthly))).response).effect==committedEffect
  var monthRequest=PopupRequest(id:listId,verb:monthOverview,source:deviceLocalPopup,year:2026,month:12,
    zone:displayZone("Europe/Stockholm"),includeEvents:true,includePendingTasks:true,includeCompletedTasks:true)
  doAssert popup_projection.decodeRequest(popup_projection.encodeRequest(monthRequest)).source==deviceLocalPopup
  let projection=projectLocalMonth(reopened,monthRequest)
  doAssert projection.completeness==completeRange
  var snapshot:PopupOwner
  let reply=snapshot.publishRows(monthRequest,projection.rows,projection.completeness,"fixture-local",1000,"fixture")
  doAssert reply.days.len==42 and reply.token.len>0
  var dayRequest=PopupRequest(id:recoverId,verb:dayOverview,source:deviceLocalPopup,date:"2026-12-31",
    zone:monthRequest.zone,includeEvents:true,includePendingTasks:true,includeCompletedTasks:true,snapshot:reply.token)
  let day=snapshot.dayReply(dayRequest,1100)
  doAssert day.rows.len==1 and day.rows[0].title=="Monthly appointment"
  dayRequest.source=fruuxPopup
  doAssert snapshot.dayReply(dayRequest,1100).token.len==0
  reopened.close()

# Preserve a missing committed ledger as recovery-required.
let state = root / "effect-journal.json"
moveFile(state, root / "retained-journal.json")
refused:
  var missing = openJournal(root, uid, id, source)
  missing.close()
refused:
  initializeFreshJournal(root, uid, id, source)
moveFile(root / "retained-journal.json", state)
# An unknown temp artifact also blocks rather than authorizing a reset.
writeFile(root / ".managed-fixture", "preserve")
refused:
  var unknown = openJournal(root, uid, id, source)
  unknown.close()
doAssert readFile(root / ".managed-fixture") == "preserve"
