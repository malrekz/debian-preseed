## Real asynchronous client, admitted server and durable local journal.
## Only an owned disposable guest runtime socket and fixture state root.
import std/[os,options,strutils,times]
import posix
import ../../scripts/native/core/deadlines
import ../../scripts/native/calendar/[identity,activation,presentation,ui_contract,ui_async,borrowed_text,
  ui_endpoint,ui_dispatch,journal,journal_store,local_runtime,local_ui,local_time,
  private_worker,network_wire,remote_ui,dav_protocol,mutation_contract,mutation_wire,
  effects,schedule_wake,linked_runtime,local_link_schedule,notification_wire,phone_wire]
{.compile:"calendar-native-ui-endpoint.c".}
proc fixtureListener(runtime:cstring):cint {.importc:"fixture_ui_listener",cdecl.}
proc iterate(context:pointer; mayBlock:cint):cint
  {.importc:"g_main_context_iteration",cdecl,header:"<glib.h>".}
proc waitRaw(fd:cint; events:cshort; deadline:int64):cint
  {.importc:"installer_native_wait_fd",cdecl.}

var done=false
var outputText:string
var transportStatus:cint
proc reply(transport:cint; output:BorrowedText; length:csize_t; data:pointer) {.cdecl, raises: [].} =
  transportStatus=transport
  if not output.absent and length>0 and length<=csize_t(UiResponseLimit):
    outputText=output.copyBytes(int(length))
  done=true

# Scripted private network child. It never imports native credentials,
# curl/libical, or reaches a real DAV provider. Only the exact inherited
# channel can select this role. The coordinator must supply the permit.
let fixtureAccount=repeat('e',32)
let fixtureCollection="https://fixture.invalid/cal/"
let fixtureTarget=RemoteIdentity(account:accountId(fixtureAccount),
  collection:collectionId(fixtureCollection),resource:resourceId(fixtureCollection & "fixture.ics"),
  uid:calendarUid("fixture-task"),kind:taskKind)
let fixtureItem=ItemProjection(identity:fixtureTarget,etag:"\"v1\"",title:"Remote fixture",
  description:"Original body",due:"20261206")
# Scripted providers: use the real framed readiness/permit/receipt protocol
# without a session bus, wallet, network or external notifications.
if commandLineParams() == @["--private-worker","local-notification"]:
  var channel=adoptWorkerChannel()
  let at=deadlineAfter(5000)
  channel.send(encodeReadiness(providerReady),at,limit=NotificationWireLimit)
  let command=decodeNotification(channel.receive(at,limit=NotificationWireLimit))
  doAssert command.title=="Local linked fixture"
  channel.send(encodeNotificationReceipt(notification_wire.receiptFor(command,notificationAccepted)),at,limit=NotificationWireLimit)
  quit(0)
if commandLineParams() == @["--private-worker","phone-notification"]:
  var channel=adoptWorkerChannel()
  let at=deadlineAfter(5000)
  let attempt=decodeAttempt(channel.receive(at,limit=PhoneWireLimit))
  doAssert attempt.message.startsWith("Local linked fixture")
  channel.send(phone_wire.encodeReady(attempt,true),at,limit=PhoneWireLimit)
  phone_wire.verifyPermit(channel.receive(at,limit=PhoneWireLimit),attempt)
  channel.send(phone_wire.encodeReceipt(phone_wire.receiptFor(attempt,phoneAccepted)),at,limit=PhoneWireLimit)
  quit(0)

if commandLineParams() == @["--private-worker","network"]:
  var channel=adoptWorkerChannel()
  let at=deadlineAfter(5000)
  let request=decodeNetworkRequest(channel.receive(at,limit=NetworkRequestLimit))
  case request.action
  of catalogQuery:
    doAssert request.account=="" and request.kind==taskKind
    channel.send(encodeNetworkReply(NetworkReply(id:request.id,action:catalogQuery,
      account:fixtureAccount,outcome:davSuccess,
      collections: @[CollectionProjection(url:fixtureCollection,name:"Fixture",readable:true)],
      items: @[fixtureItem])),at)
  of itemQuery:
    doAssert request.account==fixtureAccount and request.resource==string(fixtureTarget.resource)
    channel.send(encodeNetworkReply(NetworkReply(id:request.id,action:itemQuery,
      account:fixtureAccount,outcome:davSuccess,items: @[fixtureItem])),at)
  of mutationQuery:
    doAssert request.account==fixtureAccount and request.resource==string(fixtureTarget.resource)
    doAssert request.mutation==editCalendarMetadata and request.etag==fixtureItem.etag
    doAssert request.summary.get()=="Updated fixture" and request.description.isNone
    let descriptor=MutationDescriptor(id:request.id,identity:fixtureTarget,
      accountGeneration:request.accountGeneration,action:editCalendarMetadata,
      expectedEtag:request.etag,bodyDigest:repeat('c',64))
    channel.send(mutation_wire.encodeReady(descriptor),at,limit=MutationWireLimit)
    let permit=mutation_wire.decodePermit(channel.receive(at,limit=MutationWireLimit))
    doAssert matches(descriptor,permit)
    channel.send(mutation_wire.encodeReceipt(receiptFor(permit,mutationAcknowledged,204,"\"v2\"")),
      at,limit=MutationWireLimit)
  else:quit(1)
  quit(0)

if paramCount()!=2 or getuid()==0 or getuid()!=geteuid():quit(1)
let runtime=paramStr(1)
let root=paramStr(2)
if not runtime.isAbsolute or runtime.lastPathPart!="fixture-runtime" or
    not root.isAbsolute or root.lastPathPart!="fixture-ui-state":quit(1)
let uid=uint32(getuid())
let id=operationId(repeat("a",32))
let source=repeat("b",64)
initializeFreshJournal(root,uid,id,source)
var owner=openJournal(root,uid,id,source)
let fd=fixtureListener(runtime.cstring)
doAssert fd>=3
var listener=adoptUiListener(fd,runtime,uid)
var catalog:LocalUiCatalog
var index:LocalIndex
var zone=openZone("UTC")
let anchor=resolve(zone,parseCivil("2026-12-06T09:00:00"))
owner.putLocal(localReminderId(repeat("1",32)),
  LocalDraft(title:"Fixture",timezone:"UTC",urgency:"normal",anchor:anchor),
  revision(0),owner.ownerRevision())
index.rebuild(owner)

proc fixtureWall():int64 = anchor.epoch

proc roundTrip(request:ViewRequest):string =
  done=false
  outputText.setLen(0)
  doAssert startUiRequest(runtime,encodeRequest(request),reply)
  doAssert waitRaw(listener.descriptor(),1,deadlineAfter(3000))==0
  let turn=serveLocalUi(listener,catalog,owner,index,sampleWall=fixtureWall)
  doAssert turn.handled and turn.replySent and not turn.stopRequired
  let deadline=deadlineAfter(3000)
  while not done and remainingMillis(deadline)>0:
    discard iterate(nil,0)
    if not done:sleep(1)
  doAssert done and transportStatus==0
  outputText

let rows=decodeListReply(roundTrip(ViewRequest(id:operationId(repeat("2",32)),
  scope:localRemindersView,verb:listView)))
doAssert rows.rows.len==1 and rows.rows[0].title=="Fixture"
let equalDue=decodeListReply(roundTrip(ViewRequest(id:operationId("abababababababababababababababab"),
  scope:localRemindersView,verb:listView,listFilter:overdueLocal)))
doAssert equalDue.rows.len==1
let futureOnly=decodeListReply(roundTrip(ViewRequest(id:operationId("acacacacacacacacacacacacacacacac"),
  scope:localRemindersView,verb:listView,listFilter:upcomingLocal)))
doAssert futureOnly.rows.len==0
discard roundTrip(ViewRequest(id:operationId("adadadadadadadadadadadadadadadad"),
  scope:localRemindersView,verb:listView))
let row=rows.rows[0]
let detail=decodeDetail(roundTrip(ViewRequest(id:operationId(repeat("3",32)),
  scope:localRemindersView,verb:detailView,detailToken:row.token,detailRevision:row.revision)))
doAssert detail.status==success
let editId=operationId(repeat("4",32))
let saved=decodeMutationReply(roundTrip(ViewRequest(id:editId,scope:localRemindersView,
  verb:editMetadataView,editToken:row.token,editRevision:row.revision,
  title:"Updated",description:"Plain text")))
doAssert saved.effect==committedEffect
let recovered=decodeMutationReply(roundTrip(ViewRequest(id:operationId(repeat("5",32)),
  scope:localRemindersView,verb:recoverView,operation:editId)))
doAssert recovered.effect==committedEffect
let afterEdit=decodeListReply(roundTrip(ViewRequest(id:operationId(repeat("6",32)),
  scope:localRemindersView,verb:listView))).rows[0]
let pauseId=operationId(repeat("7",32))
let pauseRequest=ViewRequest(id:pauseId,scope:localRemindersView,verb:localChangeView,
  changeToken:afterEdit.token,changeRevision:afterEdit.revision,change:pauseItem)
doAssert decodeMutationReply(roundTrip(pauseRequest)).effect==committedEffect
let pausedRevision=owner.ownerRevision()
doAssert index.nextDeadline().isNone
doAssert decodeMutationReply(roundTrip(pauseRequest)).effect==committedEffect
doAssert int64(pausedRevision)==int64(owner.ownerRevision())
var collision=pauseRequest
collision.change=resumeItem
doAssert decodeMutationReply(roundTrip(collision)).status==conflict
let pausedProjection=decodeListReply(roundTrip(ViewRequest(id:operationId(repeat("8",32)),
  scope:localRemindersView,verb:listView))).rows[0]
doAssert pausedProjection.state==presentation.pausedRow
let resumeId=operationId(repeat("9",32))
let resumeRequest=ViewRequest(id:resumeId,scope:localRemindersView,verb:localChangeView,
  changeToken:pausedProjection.token,changeRevision:pausedProjection.revision,change:resumeItem)
doAssert decodeMutationReply(roundTrip(resumeRequest)).effect==committedEffect
doAssert index.nextDeadline().get()==anchor.epoch
let current=decodeListReply(roundTrip(ViewRequest(id:operationId(repeat("a",32)),
  scope:localRemindersView,verb:listView))).rows[0]
doAssert decodeMutationReply(roundTrip(ViewRequest(id:operationId(repeat("b",32)),
  scope:localRemindersView,verb:localChangeView,changeToken:current.token,
  changeRevision:current.revision,change:completeItem))).effect==committedEffect
doAssert index.nextDeadline().isNone
doAssert owner.localRecord(localReminderId(repeat("1",32))).get().lifecycle==completed
doAssert decodeMutationReply(roundTrip(ViewRequest(id:operationId(repeat("c",32)),
  scope:localRemindersView,verb:recoverView,operation:pauseId))).effect==committedEffect
# Global pause does not change item revisions or reopen terminal records.
let scheduledId=localReminderId(repeat("d",32))
let individualId=localReminderId(repeat("e",32))
for reminder in [scheduledId,individualId]:
  owner.putLocal(reminder,LocalDraft(title:"Overlay fixture",timezone:"UTC",
    urgency:"normal",anchor:anchor,recurrence:dailyLocal),revision(0),owner.ownerRevision())
owner.changeLocal(individualId,pauseReminder,owner.localRecord(individualId).get().revision,
  owner.ownerRevision())
index.rebuild(owner)
let itemBefore=owner.localRecord(scheduledId).get()
let individualBefore=owner.localRecord(individualId).get()
let control=decodeListReply(roundTrip(ViewRequest(id:operationId(repeat("d",32)),
  scope:localRemindersView,verb:listView))).control.get()
doAssert not control.globalPaused
let overlayId=operationId(repeat("e",32))
let overlay=ViewRequest(id:overlayId,scope:localRemindersView,verb:localPauseView,
  pauseValue:true,controlRevision:control.revision)
doAssert decodeMutationReply(roundTrip(overlay)).effect==committedEffect
let overlayRevision=owner.ownerRevision()
doAssert index.nextDeadline().isNone
doAssert decodeMutationReply(roundTrip(overlay)).effect==committedEffect
doAssert int64(owner.ownerRevision())==int64(overlayRevision)
var stale=overlay
stale.id=operationId(repeat("f",32))
stale.pauseValue=false
doAssert decodeMutationReply(roundTrip(stale)).status==conflict
let pausedControl=decodeListReply(roundTrip(ViewRequest(id:operationId(repeat("0",32)),
  scope:localRemindersView,verb:listView))).control.get()
doAssert pausedControl.globalPaused
let resumeGlobal=ViewRequest(id:operationId("01010101010101010101010101010101"),
  scope:localRemindersView,verb:localPauseView,pauseValue:false,
  controlRevision:pausedControl.revision)
doAssert decodeMutationReply(roundTrip(resumeGlobal)).effect==committedEffect
doAssert index.nextDeadline().get()==anchor.epoch
doAssert int64(owner.localRecord(scheduledId).get().revision)==int64(itemBefore.revision)
doAssert int64(owner.localRecord(scheduledId).get().generation)==int64(itemBefore.generation)
doAssert int64(owner.localRecord(individualId).get().revision)==int64(individualBefore.revision)
doAssert owner.localRecord(individualId).get().lifecycle==paused
doAssert owner.localRecord(localReminderId(repeat("1",32))).get().lifecycle==completed
let sameControl=owner.localPause()
let noOp=ViewRequest(id:operationId("02020202020202020202020202020202"),
  scope:localRemindersView,verb:localPauseView,pauseValue:false,
  controlRevision:sameControl.revision)
doAssert decodeMutationReply(roundTrip(noOp)).effect==committedEffect
doAssert int64(owner.localPause().revision)==int64(sameControl.revision)
doAssert decodeMutationReply(roundTrip(ViewRequest(id:operationId("03030303030303030303030303030303"),
  scope:localRemindersView,verb:recoverView,operation:noOp.id))).effect==committedEffect
# Full typed creation uses a named zone, not an asserted UTC timestamp.
let createId=operationId("04040404040404040404040404040404")
let form=LocalForm(title:"New recurring reminder",body:"Body",civil:"2026-12-07T08:30:12",
  timezone:"Europe/Stockholm",recurrence:weeklyLocal,leadMinutes:15,urgency:"critical",
  sound:true,allowDnd:false,paused:true)
let createRequest=ViewRequest(id:createId,scope:localRemindersView,verb:localCreateView,form:form)
doAssert decodeMutationReply(roundTrip(createRequest)).effect==committedEffect
let createdRevision=owner.ownerRevision()
doAssert decodeMutationReply(roundTrip(createRequest)).effect==committedEffect
doAssert int64(owner.ownerRevision())==int64(createdRevision)
var different=createRequest
different.form.title="Different command"
doAssert decodeMutationReply(roundTrip(different)).status==conflict
let created=owner.localEditRecord(createId).get()
let newRecord=owner.localRecord(created.target).get()
doAssert int64(created.priorRevision)==0
doAssert newRecord.lifecycle==paused and newRecord.draft.anchor.civil.second==12
doAssert newRecord.draft.leadMinutes==15 and newRecord.draft.recurrence==weeklyLocal
var gap=createRequest
gap.id=operationId("05050505050505050505050505050505")
gap.form.civil="2026-03-29T02:30:00"
doAssert decodeMutationReply(roundTrip(gap)).status==activation.invalid
var fold=gap
fold.id=operationId("06060606060606060606060606060606")
fold.form.civil="2026-10-25T02:30:00"
doAssert decodeMutationReply(roundTrip(fold)).status==activation.invalid
fold.form.offset=some(3600)
fold.form.title="Fold fixture"
doAssert decodeMutationReply(roundTrip(fold)).effect==committedEffect
doAssert decodeMutationReply(roundTrip(ViewRequest(id:operationId("07070707070707070707070707070707"),
  scope:localRemindersView,verb:recoverView,operation:createId))).effect==committedEffect
# A full policy edit retains the paused occurrence and delivery generation.
let editList=decodeListReply(roundTrip(ViewRequest(id:operationId("08080808080808080808080808080808"),
  scope:localRemindersView,verb:listView)))
var createdRow:ViewRow
for candidate in editList.rows:
  if candidate.title==form.title:createdRow=candidate
doAssert string(createdRow.token).len==32
let fullDetail=decodeDetail(roundTrip(ViewRequest(id:operationId("09090909090909090909090909090909"),
  scope:localRemindersView,verb:detailView,detailToken:createdRow.token,
  detailRevision:createdRow.revision))).detail.get()
doAssert fullDetail.localForm.isSome
var policy=fullDetail.localForm.get()
policy.title="Edited policy"
policy.sound=false
policy.allowDnd=true
let policyRequest=ViewRequest(id:operationId("10101010101010101010101010101010"),
  scope:localRemindersView,verb:localEditFormView,formToken:createdRow.token,
  formRevision:createdRow.revision,form:policy)
doAssert decodeMutationReply(roundTrip(policyRequest)).effect==committedEffect
let policyRecord=owner.localRecord(created.target).get()
doAssert policyRecord.lifecycle==paused
doAssert string(localKey(policyRecord))==string(localKey(newRecord))
doAssert not policyRecord.draft.sound and policyRecord.draft.allowDnd
var rescheduleRequest=ViewRequest(id:operationId("11101110111011101110111011101110"),
  scope:localRemindersView,verb:localEditFormView,formToken:createdRow.token,
  formRevision:policyRecord.revision,form:policy)
rescheduleRequest.form.civil="2026-12-08T10:00:00"
doAssert decodeMutationReply(roundTrip(rescheduleRequest)).status==activation.invalid
rescheduleRequest.reschedule=true
doAssert decodeMutationReply(roundTrip(rescheduleRequest)).effect==committedEffect
let rescheduled=owner.localRecord(created.target).get()
doAssert rescheduled.lifecycle==paused
doAssert int64(rescheduled.generation)==int64(policyRecord.generation)+1
doAssert string(localKey(rescheduled))!=string(localKey(policyRecord))
let revisionAfterReschedule=owner.ownerRevision()
doAssert decodeMutationReply(roundTrip(rescheduleRequest)).effect==committedEffect
doAssert int64(owner.ownerRevision())==int64(revisionAfterReschedule)
var past=rescheduleRequest
past.id=operationId("12121212121212121212121212121212")
past.formRevision=rescheduled.revision
past.form.civil="2026-12-05T10:00:00"
doAssert decodeMutationReply(roundTrip(past)).status==activation.invalid
let pausedOnly=decodeListReply(roundTrip(ViewRequest(id:operationId("aeaeaeaeaeaeaeaeaeaeaeaeaeaeaeae"),
  scope:localRemindersView,verb:listView,listFilter:pausedLocal)))
doAssert pausedOnly.rows.len>=2
for item in pausedOnly.rows:doAssert item.state==pausedRow
let finishedOnly=decodeListReply(roundTrip(ViewRequest(id:operationId("afafafafafafafafafafafafafafafaf"),
  scope:localRemindersView,verb:listView,listFilter:finishedLocal)))
doAssert finishedOnly.rows.len==1 and finishedOnly.rows[0].state==completedRow
# Clear-expired uses an explicitly reviewed terminal one-shot set.
let deliveredId=localReminderId("18181818181818181818181818181818")
owner.putLocal(deliveredId,LocalDraft(title:"Delivered fixture",timezone:"UTC",
  urgency:"normal",anchor:anchor),revision(0),owner.ownerRevision())
let reserved=owner.reserveLocal(deliveredId,owner.localRecord(deliveredId).get().revision,
  owner.localPause().revision,owner.ownerRevision(),anchor.epoch,true).get()
owner.settleLocal(reserved,localAccepted,owner.ownerRevision(),anchor.epoch)
index.refresh(owner,deliveredId)
let expiredPreview=decodeListReply(roundTrip(ViewRequest(id:operationId("19191919191919191919191919191919"),
  scope:localRemindersView,verb:listView,listFilter:archiveExpiredLocal)))
doAssert expiredPreview.rows.len==1 and expiredPreview.rows[0].state==deliveredRow
let expiredBulk=ViewRequest(id:operationId("20202020202020202020202020202020"),
  scope:localRemindersView,verb:localBulkView,bulk:expiredPreview.bulk.get())
doAssert decodeMutationReply(roundTrip(expiredBulk)).effect==committedEffect
let afterArchive=owner.ownerRevision()
doAssert owner.localRecord(deliveredId).get().archived
doAssert decodeMutationReply(roundTrip(expiredBulk)).effect==committedEffect
doAssert int64(owner.ownerRevision())==int64(afterArchive)
let pausedPreview=decodeListReply(roundTrip(ViewRequest(id:operationId("21212121212121212121212121212121"),
  scope:localRemindersView,verb:listView,listFilter:archivePausedLocal)))
doAssert pausedPreview.rows.len>=2
var staleBulk=ViewRequest(id:operationId("22222222222222222222222222222222"),
  scope:localRemindersView,verb:localBulkView,bulk:pausedPreview.bulk.get())
# An unrelated durable revision invalidates the reviewed set.
discard owner.setLocalPauseCommand(operationId("23232323232323232323232323232323"),
  true,owner.localPause().revision,owner.ownerRevision())
doAssert decodeMutationReply(roundTrip(staleBulk)).status==conflict
let freshPreview=decodeListReply(roundTrip(ViewRequest(id:operationId("24242424242424242424242424242424"),
  scope:localRemindersView,verb:listView,listFilter:archivePausedLocal)))
staleBulk.bulk=freshPreview.bulk.get()
staleBulk.id=operationId("25252525252525252525252525252525")
doAssert decodeMutationReply(roundTrip(staleBulk)).effect==committedEffect
doAssert owner.localRecord(created.target).get().archived
doAssert owner.localRecord(created.target).get().lifecycle==cancelled
let history=decodeListReply(roundTrip(ViewRequest(id:operationId("26262626262626262626262626262626"),
  scope:localRemindersView,verb:listView,listFilter:archivedLocal)))
doAssert history.rows.len==1+freshPreview.rows.len
for item in history.rows:doAssert item.state==archivedRow and not item.editable
discard owner.setLocalPauseCommand(operationId("27272727272727272727272727272727"),
  false,owner.localPause().revision,owner.ownerRevision())
# Actual async GTK transport -> admitted UI peer -> coordinator -> private
# scripted worker -> durable journal. The fixture never contacts a provider.
var remote:RemoteUiOwner
let binary=paramStr(0)
doAssert binary.isAbsolute
proc remoteRoundTrip(request:ViewRequest; deferred:bool):string =
  done=false
  outputText.setLen(0)
  doAssert startUiRequest(runtime,encodeRequest(request),reply)
  doAssert waitRaw(listener.descriptor(),1,deadlineAfter(3000))==0
  let turn=serveUi(listener,catalog,remote,owner,index,binary,root,runtime,sampleWall=fixtureWall)
  doAssert turn.handled and not turn.stopRequired and turn.deferred==deferred
  if deferred:
    doAssert not turn.replySent and remote.active()
    var wake=openScheduleWake()
    wake.arm(some(getTime().toUnix()+6))
    while remote.active():
      let reasons=wake.wait(-1,-1,worker=remote.responseDescriptor())
      doAssert workerWake in reasons and dueWake notin reasons
      discard remote.advanceRemote(owner,-1)
      doAssert not remote.needsStop()
  else:doAssert turn.replySent and not remote.active()
  let at=deadlineAfter(3000)
  while not done and remainingMillis(at)>0:
    discard iterate(nil,0)
    if not done:sleep(1)
  doAssert done and transportStatus==0
  outputText

let remoteList=ViewRequest(id:operationId("f001f001f001f001f001f001f001f001"),
  scope:pendingTasksView,verb:listView)
let remoteRows=decodeListReply(remoteRoundTrip(remoteList,true))
doAssert remoteRows.status==success and remoteRows.rows.len==1 and remoteRows.rows[0].editable
let remoteRow=remoteRows.rows[0]
let remoteEdit=ViewRequest(id:operationId("f002f002f002f002f002f002f002f002"),
  scope:pendingTasksView,verb:editMetadataView,editToken:remoteRow.token,
  editRevision:remoteRow.revision,title:"Updated fixture",description:"Original body")
doAssert decodeMutationReply(remoteRoundTrip(remoteEdit,false)).status==conflict
doAssert owner.operationRecord(remoteEdit.id).isNone
let remoteDetail=ViewRequest(id:operationId("f003f003f003f003f003f003f003f003"),
  scope:pendingTasksView,verb:detailView,detailToken:remoteRow.token,
  detailRevision:remoteRow.revision)
doAssert decodeDetail(remoteRoundTrip(remoteDetail,true)).detail.get().description=="Original body"
doAssert decodeMutationReply(remoteRoundTrip(remoteEdit,true)).effect==committedEffect
doAssert owner.operationRecord(remoteEdit.id).get().phase==committed
let remoteRevision=owner.ownerRevision()
doAssert decodeMutationReply(remoteRoundTrip(remoteEdit,false)).effect==rejectedEffect
doAssert int64(owner.ownerRevision())==int64(remoteRevision)
let recovery=ViewRequest(id:operationId("f004f004f004f004f004f004f004f004"),
  scope:pendingTasksView,verb:recoverView,operation:remoteEdit.id)
doAssert decodeMutationReply(remoteRoundTrip(recovery,false)).effect==committedEffect
doAssert decodeDetail(remoteRoundTrip(remoteDetail,false)).status==conflict
# Local calendar CRUD and linked consent enter through the same actual UI
# socket, but neither depends on the remote catalogue or DAV worker.
block:
  let listed=decodeListReply(roundTrip(ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0200"),
    scope:pendingTasksView,source:localCalendar,verb:listView)))
  let create=ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0201"),
    scope:pendingTasksView,source:localCalendar,verb:remoteCreateView,
    collectionToken:listed.collections[0].token,
    remoteForm:RemoteForm(summary:"Local linked fixture",due:"20261206T100000Z"))
  doAssert decodeMutationReply(roundTrip(create)).effect==committedEffect
  let localRow=decodeListReply(roundTrip(ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0202"),
    scope:pendingTasksView,source:localCalendar,verb:listView))).rows[0]
  let detail=decodeDetail(roundTrip(ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0203"),
    scope:pendingTasksView,source:localCalendar,verb:detailView,
    detailToken:localRow.token,detailRevision:localRow.revision)))
  doAssert detail.status==success and detail.detail.get().linkedForm.isSome
  var prefs=detail.detail.get().linkedForm.get()
  prefs.timezone="UTC"
  prefs.desktopEnabled=true
  prefs.desktopLead=15
  prefs.desktopRepeat=5
  prefs.phoneEnabled=true
  prefs.phoneLead=15
  prefs.phoneRepeat=0
  prefs.sound=true
  let consent=ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0204"),
    scope:pendingTasksView,source:localCalendar,verb:linkEditView,
    linkToken:localRow.token,linkRowRevision:localRow.revision,linkPreferences:prefs)
  doAssert decodeMutationReply(roundTrip(consent)).effect==committedEffect
  doAssert decodeMutationReply(roundTrip(ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0205"),
    scope:pendingTasksView,source:localCalendar,verb:recoverView,operation:consent.id))).effect==committedEffect
  let foreignRecovery=ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0206"),
    scope:pendingTasksView,verb:recoverView,operation:consent.id)
  doAssert decodeMutationReply(remoteRoundTrip(foreignRecovery,false)).effect==unknownEffect
  let target=owner.localCalendarTarget(string(localRow.token),taskKind)
  let link=owner.linkRecord(target).get()
  let epoch=localLinkEpochs(create.remoteForm,taskKind,"UTC",fixtureWall())[0]
  let wall=epoch-900
  let beforePause=owner.localPause()
  doAssert link.settings.desktop.repeatMinutes==5
  let desktopSlot=link.slotAt(epoch,wall,desktopChannel).get()
  let repeated=link.slotAt(epoch,wall+300,desktopChannel).get()
  doAssert repeated.slot==wall+300 and string(repeated.key)!=string(desktopSlot.key)
  doAssert link.nextSlotAt(epoch,wall,desktopChannel).get()==wall+300
  let phoneSlot=link.slotAt(epoch,wall,phoneChannel,0).get()
  # A slot-shaped but non-occurring epoch must never be admitted.
  doAssert owner.linkedCandidate(target,link.revision,link.accountGeneration,link.settings.scheduleDigest,
    epoch+60,wall+60,desktopChannel,-1,beforePause.revision).isNone
  doAssert owner.claimLinked(target,link.revision,link.accountGeneration,link.settings.scheduleDigest,
    epoch,wall,desktopSlot,beforePause.revision,true,false).isNone
  doAssert owner.claimLinked(target,link.revision,link.accountGeneration,link.settings.scheduleDigest,
    epoch,wall,phoneSlot,owner.phonePause().revision,false,true).isNone
  discard owner.setLocalPauseCommand(operationId("abcd0123abcd0123abcd0123abcd0214"),
    true,beforePause.revision,owner.ownerRevision())
  doAssert owner.linkedCandidate(target,link.revision,link.accountGeneration,link.settings.scheduleDigest,
    epoch,wall,desktopChannel,-1,owner.localPause().revision).isNone
  discard owner.setLocalPauseCommand(operationId("abcd0123abcd0123abcd0123abcd0215"),
    false,owner.localPause().revision,owner.ownerRevision())
  doAssert owner.linkedCandidate(target,link.revision,link.accountGeneration,link.settings.scheduleDigest,
    epoch,wall,desktopChannel,-1,beforePause.revision).isNone
  doAssert owner.linkedCandidate(target,link.revision,link.accountGeneration,link.settings.scheduleDigest,
    epoch,wall,desktopChannel,-1,owner.localPause().revision).isSome
  let mono=monotonicMillis()
  var lane:LinkedRuntime
  lane.synchronize(owner,mono,true,localOnly=true)
  # No process is needed until the first eligible slot.
  doAssert not lane.beginLocal(owner,binary,binary,root,runtime,fixtureWall(),mono,-1)
  doAssert lane.deadline().get()==mono+(wall-fixtureWall())*1000
  # Recompute after a synthetic clock change. Exercise the production
  # delivery owner and all three receipt identities through private workers.
  lane.invalidateClock(owner,wall,mono)
  doAssert lane.beginLocal(owner,binary,binary,root,runtime,wall,mono,-1)
  var wake=openScheduleWake()
  wake.arm(some(getTime().toUnix()+6))
  var sound=false
  while lane.active():
    let reasons=wake.wait(-1,-1,localLinked=lane.responseDescriptor())
    doAssert localLinkedWake in reasons and dueWake notin reasons
    let current=monotonicMillis()
    lane.advanceLinked(owner,binary,binary,root,runtime,wall+(current-mono) div 1000,current,-1)
    doAssert not lane.stopRequired
    sound=sound or lane.soundEligible
  doAssert sound
  for provider in -1..1:
    let channel=if provider<0:desktopChannel else:phoneChannel
    let slot=link.slotAt(epoch,wall,channel,provider).get()
    doAssert owner.deliveryRecord(slot.key).get().state==accepted
  var restarted:LinkedRuntime
  restarted.synchronize(owner,mono,true,localOnly=true)
  doAssert not restarted.beginLocal(owner,binary,binary,root,runtime,wall,mono,-1)
  doAssert not restarted.active()
  let manager=decodeListReply(roundTrip(ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0207"),
    scope:linkedRemindersView,verb:listView)))
  var found=false
  for row in manager.rows:
    if row.title=="Local linked fixture":
      found=true
      doAssert row.subtitle.startsWith("Local calendar")
  doAssert found
  let item=owner.localCalendarRecord(string(localRow.token)).get()
  var renamed=create.remoteForm
  renamed.summary="Renamed linked fixture"
  discard owner.changeLocalCalendar(operationId("abcd0123abcd0123abcd0123abcd0208"),taskKind,
    editLocalCalendarItem,item.token,item.revision,owner.ownerRevision(),renamed)
  let unchanged=owner.linkRecord(target).get()
  doAssert not unchanged.retired and int64(unchanged.desktopGeneration)==int64(link.desktopGeneration)
  doAssert unchanged.settings.displayLabel==renamed.summary
  renamed.due="20261206T110000Z"
  discard owner.changeLocalCalendar(operationId("abcd0123abcd0123abcd0123abcd0209"),taskKind,
    editLocalCalendarItem,item.token,owner.localCalendarRecord(item.token).get().revision,owner.ownerRevision(),renamed)
  let retired=owner.linkRecord(target).get()
  doAssert retired.retired and not retired.settings.desktop.enabled and not retired.settings.phone.enabled
  doAssert owner.linkedCandidate(target,link.revision,link.accountGeneration,link.settings.scheduleDigest,
    epoch,wall,desktopChannel,-1,owner.localPause().revision).isNone
  let managerRow=linkedRow(retired)
  let managerDetail=decodeDetail(roundTrip(ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0210"),
    scope:linkedRemindersView,verb:detailView,detailToken:managerRow.token,detailRevision:managerRow.revision)))
  var reconsent=managerDetail.detail.get().linkedForm.get()
  reconsent.desktopEnabled=true
  let edited=ViewRequest(id:operationId("abcd0123abcd0123abcd0123abcd0211"),
    scope:linkedRemindersView,verb:linkEditView,linkToken:managerRow.token,
    linkRowRevision:managerRow.revision,linkPreferences:reconsent)
  doAssert decodeMutationReply(roundTrip(edited)).effect==committedEffect
  doAssert not owner.linkRecord(target).get().retired
  let current=owner.localCalendarRecord(item.token).get()
  discard owner.changeLocalCalendar(operationId("abcd0123abcd0123abcd0123abcd0212"),taskKind,
    completeLocalCalendarItem,item.token,current.revision,owner.ownerRevision(),RemoteForm())
  doAssert owner.linkRecord(target).get().retired
  doAssert owner.localLinkedItem(target).isNone
  let completed=owner.localCalendarRecord(item.token).get()
  discard owner.changeLocalCalendar(operationId("abcd0123abcd0123abcd0123abcd0213"),taskKind,
    deleteLocalCalendarItem,item.token,completed.revision,owner.ownerRevision(),RemoteForm())
  doAssert owner.localCalendarRecord(item.token).isNone
  doAssert owner.linkRecord(target).get().settings.displayLabel.len==0
  lane.abortLinked(owner,wall)
  restarted.abortLinked(owner,wall)
remote.abortRemote(owner)
listener.close()
owner.close()
var reopened=openJournal(root,uid,id,source)
doAssert decodeMutationReply(remoteRecovery(reopened,recovery)).effect==committedEffect
doAssert reopened.localCommandCommitted(overlayId)
doAssert reopened.localCommandCommitted(noOp.id)
doAssert reopened.localCommandCommitted(createId)
doAssert reopened.localRecord(created.target).get().lifecycle==cancelled
doAssert reopened.localRecord(deliveredId).get().archived
doAssert reopened.localCommandCommitted(expiredBulk.id)
doAssert reopened.localCommandCommitted(staleBulk.id)
doAssert not reopened.localPause().globalPaused
doAssert reopened.localLinkedCommandCommitted(operationId("abcd0123abcd0123abcd0123abcd0204"))
reopened.close()
