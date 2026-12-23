## Pure journal fixture. No filesystem/network/clock authority.
import std/[json, options, strutils]
import ../../scripts/native/calendar/[identity, effects, journal, local_time, scheduler, remote_form, local_link_schedule]

template expectJournal(kind: JournalErrorKind; code: untyped) =
  block:
    var matched = false
    try: code
    except JournalError as error: matched = error.kind == kind
    doAssert matched

let storeId = operationId(repeat("a", 32))
let source = repeat("b", 64)
let account = accountId(repeat("c", 32))
let remote = RemoteIdentity(account: account, collection: collectionId("https://fixture.invalid/cal/"),
  resource: resourceId("https://fixture.invalid/cal/a.ics"), uid: calendarUid("same"),
  kind: eventKind)
let id = operationId(repeat("d", 32))
let intent = WriteIntent(id: id, identity: remote, accountGeneration: generation(1),
  writeKind: updateResource, expectedEtag: "\"v1\"", intendedDigest: repeat("e", 64),
  effectFingerprint: repeat("6",64),
  projection: LinkPlan(kind:preserveLink), expectedRevision: revision(0))
var state = newJournal(storeId, source)
doAssert state.prepare(intent, revision(0))
doAssert not state.prepare(intent, currentRevision(state))
var changed = intent
changed.intendedDigest = repeat("0", 64)
expectJournal(revisionConflict):
  discard state.prepare(changed, currentRevision(state))
expectJournal(revisionConflict):
  state.advanceOperation(id, revision(0), beginDispatch)
state.advanceOperation(id, currentRevision(state), beginDispatch)
doAssert state.blocksScope(scopeDigest(remote))
let afterDispatch = state.encode()
state = decodeJournal(afterDispatch, storeId, source)
doAssert state.recover()
doAssert state.operation(id).get.phase == operationUnknown
doAssert not state.recover()
changed = intent
changed.id = operationId(repeat("1", 32))
expectJournal(recoveryNeeded):
  discard state.prepare(changed, currentRevision(state))
changed.identity.uid = calendarUid("replacement-uid")
changed.identity.kind = taskKind
doAssert scopeDigest(changed.identity) == scopeDigest(remote)
expectJournal(recoveryNeeded):
  discard state.prepare(changed, currentRevision(state))
expectJournal(badJournal):
  discard decodeJournal(afterDispatch, storeId, repeat("0", 64))
expectJournal(badJournal):
  discard decodeJournal(afterDispatch.replace("\"version\":" & $JournalSchema, "\"version\":" & $JournalSchema & ",\"version\":" & $JournalSchema),
                        storeId, source)

var other = remote
other.resource = resourceId("https://fixture.invalid/cal/b.ics")
changed.identity = other
doAssert state.prepare(changed, currentRevision(state))
state.advanceOperation(changed.id, currentRevision(state), beginDispatch)
state.advanceOperation(changed.id, currentRevision(state), acknowledgeRemote, "\"v2\"")
state = decodeJournal(state.encode(), storeId, source)
doAssert state.recover()
doAssert state.operation(changed.id).get.phase == reconciling
doAssert state.operation(changed.id).get.acknowledgedEtag == "\"v2\""
state.advanceOperation(changed.id, currentRevision(state), finishReconciliation)
doAssert not state.blocksScope(scopeDigest(other))

let preference = ChannelPreference(enabled: true, generation: generation(1), revision: revision(2))
let control = ReminderControl(globalPaused: false, revision: revision(3))
let admission = DeliveryAdmission(lifecycle: scheduled, preference: preference, control: control,
  expectedPreference: revision(2), expectedControl: revision(3), expectedGeneration: generation(1),
  channel: desktopChannel, freshness: verifiedCurrent, slotEligible: true, dndAllows: true)
let blockedKey = deliveryKey(nonRecurringOccurrence(remote), 1, desktopChannel, generation(1))
doAssert not state.claim(blockedKey, scopeDigest(remote), admission, currentRevision(state), 100, 200)
let key = deliveryKey(nonRecurringOccurrence(other), 1, desktopChannel, generation(1))
doAssert state.claim(key, scopeDigest(other), admission, currentRevision(state), 100, 200)
state = decodeJournal(state.encode(), storeId, source)
doAssert state.recover()
doAssert state.receipt(key).get.state == outcomeUnknown
doAssert not state.claim(key, scopeDigest(other), admission, currentRevision(state), 101, 200)
let next = deliveryKey(nonRecurringOccurrence(other), 2, desktopChannel, generation(1))
doAssert state.claim(next, scopeDigest(other), admission, currentRevision(state), 101, 200)
state.advanceReceipt(next, currentRevision(state), providerDeferred, 102, 110)
expectJournal(revisionConflict):
  state.advanceReceipt(next, currentRevision(state), reopenDeferred, 109)
state.advanceReceipt(next, currentRevision(state), reopenDeferred, 110)
doAssert state.claim(next, scopeDigest(other), admission, currentRevision(state), 110, 200)
state.advanceReceipt(next, currentRevision(state), providerAccepted, 111)
doAssert not state.claim(next, scopeDigest(other), admission, currentRevision(state), 112, 200)
doAssert state.encode() == decodeJournal(state.encode(), storeId, source).encode()

# An in-flight or unknown receipt also blocks a conflicting remote write.
changed.id = operationId(repeat("2", 32))
expectJournal(recoveryNeeded):
  discard state.prepare(changed, currentRevision(state))


# A complete admitted linked preference plan survives restart and commits
# with the terminal operation, without credentials or network.
block:
  let linkId = operationId(repeat("3",32))
  var target = remote
  target.resource = resourceId("https://fixture.invalid/cal/link.ics")
  let settings = LinkSettings(scheduleDigest:repeat("9",64),timezone:"UTC",
    desktop:LinkChannel(enabled:true,leadMinutes:15),
    phone:LinkChannel(enabled:true,leadMinutes:30,repeatMinutes:10),
    sound:true,urgency:"normal")
  var request = WriteIntent(id:linkId,identity:target,accountGeneration:generation(1),
    writeKind:updateResource,expectedEtag:"\"v1\"",intendedDigest:repeat("8",64),
    effectFingerprint:repeat("7",64),
    expectedRevision:revision(0),projection:LinkPlan(kind:replaceLink,settings:settings))
  doAssert state.prepare(request,currentRevision(state))
  doAssert state.link(target).isNone
  state.advanceOperation(linkId,currentRevision(state),beginDispatch)
  state.advanceOperation(linkId,currentRevision(state),acknowledgeRemote,"\"v2\"")
  state = decodeJournal(state.encode(),storeId,source)
  doAssert state.recover()
  doAssert state.link(target).isNone
  state.advanceOperation(linkId,currentRevision(state),finishReconciliation)
  let before = state.link(target).get()
  doAssert before.settings.phone.enabled and int64(before.phoneGeneration) == 1
  doAssert state.operation(linkId).get().phase == committed
  request.id = operationId(repeat("4",32))
  expectJournal(revisionConflict):
    discard state.prepare(request,currentRevision(state))
  request.expectedRevision = before.revision
  request.projection.settings.sound = false
  doAssert state.prepare(request,currentRevision(state))
  state.advanceOperation(request.id,currentRevision(state),beginDispatch)
  state.advanceOperation(request.id,currentRevision(state),acknowledgeRemote)
  state.advanceOperation(request.id,currentRevision(state),beginReconciliation)
  state.advanceOperation(request.id,currentRevision(state),finishReconciliation)
  let after = state.link(target).get()
  doAssert int64(after.phoneGeneration) == int64(before.phoneGeneration)
  doAssert int64(after.desktopGeneration) == int64(before.desktopGeneration)
  doAssert not after.settings.sound
  request.id = operationId(repeat("5",32))
  request.expectedRevision = after.revision
  request.writeKind = deleteResource
  request.projection = LinkPlan(kind:retireLink)
  doAssert state.prepare(request,currentRevision(state))
  state.advanceOperation(request.id,currentRevision(state),beginDispatch)
  state.advanceOperation(request.id,currentRevision(state),acknowledgeRemote)
  state.advanceOperation(request.id,currentRevision(state),beginReconciliation)
  state.advanceOperation(request.id,currentRevision(state),finishReconciliation)
  state = decodeJournal(state.encode(),storeId,source)
  doAssert state.link(target).get().retired
  doAssert not state.link(target).get().settings.phone.enabled


# Standalone reminders share the durable receipt and lifecycle authority.
block:
  let id = localReminderId(repeat("a",32))
  var utc = openZone("UTC")
  let anchor = resolve(utc,parseCivil("2026-12-06T09:00:00"))
  var draft = LocalDraft(title:"Standalone",body:"Body\nText",timezone:"UTC",urgency:"normal",
    anchor:anchor,recurrence:dailyLocal,leadMinutes:15,sound:true)
  var localState = newJournal(storeId,source)
  localState.putLocal(id,draft,revision(0),currentRevision(localState))
  let before = localState.localRecord(id).get()
  let due = dueEpoch(before)
  doAssert localState.localQueue().nextDue().get().dueUnixSeconds==due
  doAssert localState.claimLocal(id,before.revision,revision(0),currentRevision(localState),
    due-1,true).isNone
  doAssert localState.claimLocal(id,before.revision,revision(0),currentRevision(localState),
    due,false).isNone
  let dispatch = localState.claimLocal(id,before.revision,revision(0),currentRevision(localState),
    due,true).get()
  expectJournal(recoveryNeeded):
    localState.putLocal(id,draft,before.revision,currentRevision(localState))
  localState.settleLocal(dispatch,localAccepted,currentRevision(localState),due)
  localState = decodeJournal(localState.encode(),storeId,source)
  let after = localState.localRecord(id).get()
  doAssert localState.receipt(dispatch.key).get().state==accepted
  doAssert after.current.epoch==anchor.epoch+86400
  doAssert int64(after.generation)==int64(before.generation)
  draft.title = "Renamed"
  localState.putLocal(id,draft,after.revision,currentRevision(localState))
  let renamed = localState.localRecord(id).get()
  doAssert renamed.current.epoch==after.current.epoch
  doAssert int64(renamed.generation)==int64(after.generation)
  let control = localState.localPause()
  doAssert localState.setLocalPause(true,control.revision,currentRevision(localState))
  doAssert localState.localQueue().len==0
  doAssert localState.setLocalPause(false,localState.localPause().revision,currentRevision(localState))
  let next = localState.claimLocal(id,renamed.revision,localState.localPause().revision,
    currentRevision(localState),dueEpoch(renamed),true).get()
  localState = decodeJournal(localState.encode(),storeId,source)
  doAssert localState.recover()
  let uncertain = localState.localRecord(id).get()
  doAssert uncertain.reviewRequired and uncertain.lifecycle==paused
  doAssert localState.receipt(next.key).get().state==outcomeUnknown
  doAssert localState.localQueue().len==0
  draft.anchor = resolve(utc,parseCivil("2026-12-10T09:00:00"))
  localState.putLocal(id,draft,uncertain.revision,currentRevision(localState),reschedule=true)
  let reopened = localState.localRecord(id).get()
  doAssert int64(reopened.generation)==2 and reopened.lifecycle==scheduled
  doAssert string(localKey(reopened))!=string(next.key)
  doAssert localState.receipt(next.key).get().state==outcomeUnknown
  let claimed = localState.claimLocal(id,reopened.revision,localState.localPause().revision,
    currentRevision(localState),dueEpoch(reopened),true).get()
  localState.settleLocal(claimed,localDeferred,currentRevision(localState),dueEpoch(reopened),
    dueEpoch(reopened)+60)
  let deferredRecord = localState.localRecord(id).get()
  doAssert int64(deferredRecord.revision)>int64(reopened.revision)
  doAssert localState.localDeadline(id).get().dueUnixSeconds==dueEpoch(reopened)+60
  doAssert localState.claimLocal(id,deferredRecord.revision,localState.localPause().revision,
    currentRevision(localState),dueEpoch(reopened)+59,true).isNone
  let retry = localState.claimLocal(id,deferredRecord.revision,localState.localPause().revision,
    currentRevision(localState),dueEpoch(reopened)+60,true).get()
  expectJournal(revisionConflict):
    localState.settleLocal(claimed,localAccepted,currentRevision(localState),dueEpoch(reopened)+60)
  localState.settleLocal(retry,localAccepted,currentRevision(localState),dueEpoch(reopened)+60)


# Proven no invocation is eligible again, but the prior attempt's fencing
# revision must never settle its successor.
block:
  let id = localReminderId(repeat("b",32))
  var utc = openZone("UTC")
  let anchor = resolve(utc,parseCivil("2026-12-06T09:00:00"))
  let draft = LocalDraft(title:"Proven no send",timezone:"UTC",urgency:"normal",anchor:anchor)
  var state = newJournal(storeId,source)
  state.putLocal(id,draft,revision(0),currentRevision(state))
  let record = state.localRecord(id).get()
  let first = state.claimLocal(id,record.revision,state.localPause().revision,
    currentRevision(state),anchor.epoch,true).get()
  state.settleLocal(first,localNotSent,currentRevision(state),anchor.epoch)
  doAssert state.receipt(first.key).get().state==notSent
  let next = state.localRecord(id).get()
  let second = state.claimLocal(id,next.revision,state.localPause().revision,
    currentRevision(state),anchor.epoch,true).get()
  expectJournal(revisionConflict):
    state.settleLocal(first,localAccepted,currentRevision(state),anchor.epoch)
  state.settleLocal(second,localAccepted,currentRevision(state),anchor.epoch)
  doAssert state.localRecord(id).get().lifecycle==delivered


# A decoded creation receipt must belong to its own derived record.
block:
  var image=newJournal(storeId,source)
  let operation=operationId(repeat("7",32))
  let form=LocalForm(title:"Created",civil:"2026-12-07T09:00:00",
    timezone:"UTC",urgency:"normal",paused:true)
  let creation=image.createLocalCommand(operation,form,currentRevision(image))
  doAssert creation.created
  var utc=openZone("UTC")
  let other=localReminderId(repeat("8",32))
  image.putLocal(other,LocalDraft(title:"Unrelated",timezone:"UTC",urgency:"normal",
    anchor:resolve(utc,parseCivil("2026-12-08T09:00:00"))),
    revision(0),currentRevision(image))
  let decoded=decodeJournal(image.encode(),storeId,source)
  doAssert decoded.localCommandCommitted(operation)
  var tampered=parseJson(image.encode())
  tampered["local_edits"][string(operation)]["target"]= %string(other)
  expectJournal(badJournal):
    discard decodeJournal($tampered,storeId,source)
  let before=image.localRecord(creation.id).get()
  doAssert image.editLocalMetadata(operationId(repeat("9",32)),creation.id,
    before.revision,currentRevision(image),"Renamed","New body")
  let after=image.localRecord(creation.id).get()
  doAssert after.lifecycle==paused and string(localKey(before))==string(localKey(after))

# Linked consent and phone pause are separate from standalone lifecycle and
# remote effects. Both have durable, disjoint command receipts.
block:
  let store=operationId(repeat("a",32))
  let source=repeat("b",64)
  var image=newJournal(store,source)
  let target=RemoteIdentity(account:accountId(repeat("c",32)),
    collection:collectionId("https://fixture.invalid/cal/"),
    resource:resourceId("https://fixture.invalid/cal/linked.ics"),
    uid:calendarUid("linked"),kind:eventKind)
  let settings=LinkSettings(scheduleDigest:repeat("d",64),timezone:"UTC",
    desktop:LinkChannel(enabled:true,leadMinutes:5,consentAfter:100),
    phone:LinkChannel(enabled:true,leadMinutes:15,repeatMinutes:5,consentAfter:101),urgency:"normal")
  let plan=LinkPlan(kind:replaceLink,settings:settings)
  let edit=operationId(repeat("e",32))
  doAssert image.editLinkCommand(edit,target,generation(1),plan,revision(0),image.currentRevision())
  doAssert image.linkedCommandCommitted(edit) and not image.localCommandCommitted(edit)
  doAssert not image.editLinkCommand(edit,target,generation(1),plan,revision(0),image.currentRevision())
  let pause=operationId(repeat("f",32))
  doAssert image.setPhonePauseCommand(pause,true,revision(0),image.currentRevision())
  doAssert image.phonePause().globalPaused and not image.localPause().globalPaused
  doAssert image.linkedCommandCommitted(pause) and not image.localCommandCommitted(pause)
  doAssert not image.setPhonePauseCommand(pause,true,revision(0),image.currentRevision())
  let restored=decodeJournal(image.encode(),store,source)
  doAssert restored.link(target).get().settings.phone.consentAfter==101
  doAssert restored.phonePause().globalPaused and restored.linkedRecords().len==1
  doAssert restored.linkedCommandCommitted(edit) and restored.linkedCommandCommitted(pause)

# No backlog, independent providers, consent lower bound and slot expiry.
block:
  let target=RemoteIdentity(account:accountId(repeat("1",32)),
    collection:collectionId("https://fixture.invalid/cal/"),
    resource:resourceId("https://fixture.invalid/cal/slots.ics"),
    uid:calendarUid("slot"),kind:taskKind)
  var record=LinkRecord(identity:target,revision:revision(1),accountGeneration:generation(1),
    settings:LinkSettings(scheduleDigest:repeat("2",64),timezone:"UTC",urgency:"normal",
      desktop:LinkChannel(enabled:true,leadMinutes:5,consentAfter:1000),
      phone:LinkChannel(enabled:true,leadMinutes:15,repeatMinutes:5,consentAfter:1000)),
    desktopGeneration:generation(1),phoneGeneration:generation(1))
  let epoch=2000'i64
  doAssert record.slotAt(epoch,1099,phoneChannel,0).isNone
  let first=record.slotAt(epoch,1100,phoneChannel,0).get()
  let other=record.slotAt(epoch,1100,phoneChannel,1).get()
  doAssert first.slot==1100 and first.expiresAt==1221 and string(first.key)!=string(other.key)
  doAssert record.slotAt(epoch,1221,phoneChannel,0).isNone
  doAssert record.nextSlotAt(epoch,1221,phoneChannel).get()==1400
  doAssert record.slotAt(epoch,1400,phoneChannel,0).get().slot==1400
  doAssert record.slotAt(epoch,2121,phoneChannel,0).isNone
  doAssert record.slotAt(epoch,1700,desktopChannel).get().slot==1700
  record.settings.phone.consentAfter=1101
  doAssert record.slotAt(epoch,1101,phoneChannel,0).isNone
  record.settings.phone.consentAfter=0
  doAssert record.slotAt(epoch,1400,phoneChannel,0).isNone
  doAssert record.nextSlotAt(epoch,1400,phoneChannel).isNone

# A separate local calendar shares only the native journal owner, not the
# Fruux resource namespace. Replays never create a second item.
block:
  var image=newJournal(storeId,source)
  let original=image.encode()
  doAssert not original.contains("local_calendar")
  let createId=operationId(repeat("1",32))
  let editId=operationId(repeat("2",32))
  let doneId=operationId(repeat("3",32))
  let deleteId=operationId(repeat("4",32))
  let collection=image.localCalendarCollection(taskKind)
  var form=RemoteForm(summary:"Private task",description:"Only this device",due:"20261210")
  doAssert image.changeLocalCalendar(createId,taskKind,createLocalCalendarItem,collection,revision(0),image.currentRevision(),form)
  doAssert not image.changeLocalCalendar(createId,taskKind,createLocalCalendarItem,collection,revision(0),image.currentRevision(),form)
  let item=image.localCalendarRows(taskKind)[0]
  doAssert image.localCalendarRows(eventKind).len==0
  expectJournal(revisionConflict):
    discard image.changeLocalCalendar(editId,eventKind,deleteLocalCalendarItem,item.token,item.revision,image.currentRevision(),RemoteForm())
  form.summary="Changed private task"
  doAssert image.changeLocalCalendar(editId,taskKind,editLocalCalendarItem,item.token,item.revision,image.currentRevision(),form)
  expectJournal(revisionConflict):
    discard image.changeLocalCalendar(doneId,taskKind,completeLocalCalendarItem,item.token,item.revision,image.currentRevision(),RemoteForm())
  let edited=image.localCalendarRecord(item.token).get()
  doAssert image.changeLocalCalendar(doneId,taskKind,completeLocalCalendarItem,item.token,edited.revision,image.currentRevision(),RemoteForm())
  image=decodeJournal(image.encode(),storeId,source)
  doAssert image.localCalendarCommitted(doneId)
  doAssert image.localCalendarRecord(item.token).get().completed
  let completed=image.localCalendarRecord(item.token).get()
  doAssert image.changeLocalCalendar(deleteId,taskKind,deleteLocalCalendarItem,item.token,completed.revision,image.currentRevision(),RemoteForm())
  let removed=image.encode()
  doAssert not removed.contains("Private task") and not removed.contains("Only this device")
  image=decodeJournal(removed,storeId,source)
  doAssert image.localCalendarRecord(item.token).isNone and image.localCalendarRows(taskKind).len==0
  doAssert image.localCalendarCommitted(deleteId)
  doAssert not image.changeLocalCalendar(createId,taskKind,createLocalCalendarItem,collection,revision(0),image.currentRevision(),
    RemoteForm(summary:"Private task",description:"Only this device",due:"20261210"))

# Long-running local-linked delivery cannot exhaust the receipt table merely
# by accumulating expired, known outcomes. Unknown and remote receipts
# survive; a durable expiry fence prevents rollback replay after compaction.
block:
  let localStore=operationId(repeat("a",32))
  var image=newJournal(localStore,source)
  let form=RemoteForm(summary:"Recurring local task",start:"20260101T100000Z",recurrence:remoteDaily)
  doAssert image.changeLocalCalendar(operationId(repeat("5",32)),taskKind,createLocalCalendarItem,
    image.localCalendarCollection(taskKind),revision(0),image.currentRevision(),form)
  let item=image.localCalendarRows(taskKind)[0]
  let target=image.localCalendarTarget(item.token,taskKind)
  var zone=openZone("UTC")
  let first=resolve(zone,parseCivil("2026-01-01T10:00:00")).epoch
  let settings=LinkSettings(scheduleDigest:localLinkDigest(target,form,"UTC"),timezone:"UTC",
    displayLabel:form.summary,desktop:LinkChannel(enabled:true,leadMinutes:0,consentAfter:first-1),
    phone:LinkChannel(leadMinutes:15),urgency:"normal")
  doAssert image.editLinkCommand(operationId(repeat("6",32)),target,generation(1),
    LinkPlan(kind:replaceLink,settings:settings),revision(0),image.currentRevision())
  let link=image.link(target).get()
  let admission=DeliveryAdmission(lifecycle:scheduled,
    preference:ChannelPreference(enabled:true,generation:link.desktopGeneration,revision:link.revision),
    control:image.localPause(),expectedPreference:link.revision,expectedControl:image.localPause().revision,
    expectedGeneration:link.desktopGeneration,channel:desktopChannel,freshness:verifiedCurrent,
    dndAllows:true,slotEligible:true)
  let unknownSlot=link.slotAt(first,first,desktopChannel).get()
  doAssert image.claim(unknownSlot.key,scopeDigest(target),admission,image.currentRevision(),first,unknownSlot.expiresAt)
  image.advanceReceipt(unknownSlot.key,image.currentRevision(),providerUnknown,first)
  let foreignKey=deliveryKey(nonRecurringOccurrence(remote),first,desktopChannel,link.desktopGeneration)
  doAssert image.claim(foreignKey,scopeDigest(remote),admission,image.currentRevision(),first,first+121)
  image.advanceReceipt(foreignKey,image.currentRevision(),providerAccepted,first)
  let old=link.slotAt(first+86400,first+86400,desktopChannel).get()
  for i in 1..MaxReceipts:
    let epoch=first+int64(i)*86400
    let slot=link.slotAt(epoch,epoch,desktopChannel).get()
    doAssert image.claim(slot.key,scopeDigest(target),admission,image.currentRevision(),epoch,slot.expiresAt)
    image.advanceReceipt(slot.key,image.currentRevision(),providerAccepted,epoch)
  doAssert image.receipt(old.key).isNone
  doAssert image.receipt(unknownSlot.key).get().state==outcomeUnknown
  doAssert image.receipt(foreignKey).get().state==accepted
  image=decodeJournal(image.encode(),localStore,source)
  doAssert not image.localLinkedSlotAllowed(old.expiresAt)
  doAssert not image.claim(old.key,scopeDigest(target),admission,image.currentRevision(),first+86400,old.expiresAt)
  doAssert image.receipt(unknownSlot.key).get().state==outcomeUnknown
  doAssert image.receipt(foreignKey).get().state==accepted
