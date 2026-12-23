## Pure native fixture: no host state, bus, network, clock or subprocess.
import std/[json, options, strutils]
import ../../scripts/native/calendar/[identity, effects, activation, scheduler, presentation]

template rejects(body: untyped) =
  block:
    var failed = false
    try:
      body
    except ValueError:
      failed = true
    doAssert failed

let account = accountId(repeat("a", 32))
let resource = RemoteIdentity(account: account,
  collection: collectionId("https://fixture.invalid/cal/"),
  resource: resourceId("https://fixture.invalid/cal/item.ics"),
  uid: calendarUid("same:uid"), kind: taskKind)
let original = TemporalIdentity(kind: zonedLocal, original: "20261025T023000",
                                tzid: "Fixture/Zone")
let occurrence = recurringOccurrence(resource, original)
var different = resource
different.collection = collectionId("https://fixture.invalid/other/")
doAssert string(occurrence) != string(recurringOccurrence(different, original))
doAssert string(occurrence) != string(nonRecurringOccurrence(resource))
let key = deliveryKey(occurrence, 0, desktopChannel, generation(1))
doAssert string(key) == string(deliveryKey(occurrence, 0, desktopChannel, generation(1)))
doAssert string(key) != string(deliveryKey(occurrence, 0, phoneChannel, generation(1)))
doAssert string(key) != string(deliveryKey(occurrence, 0, desktopChannel, generation(2)))
rejects:
  discard deliveryKey(occurrence, -1, desktopChannel, generation(1))
rejects:
  discard nextRevision(revision(high(int64)))
rejects:
  discard accountId("invalid")

let preference = ChannelPreference(enabled: true, revision: revision(4), generation: generation(2))
let control = ReminderControl(globalPaused: false, revision: revision(3))
let pausedControl = changePause(control, revision(3), true)
doAssert int64(pausedControl.revision) == 4
doAssert not eligible(scheduled, preference, pausedControl)
doAssert not eligible(completed, preference, control)
rejects:
  discard changePause(control, revision(2), true)

var admission = DeliveryAdmission(lifecycle: scheduled, preference: preference,
  control: control, expectedPreference: revision(4), expectedControl: revision(3),
  expectedGeneration: generation(2), channel: desktopChannel,
  freshness: standalone, dndAllows: true, slotEligible: true,
  previous: pending)
doAssert canClaim(admission)
admission.previous = reserved
doAssert not canClaim(admission)
admission.previous = outcomeUnknown
doAssert not canClaim(admission)
admission.previous = notSent
doAssert canClaim(admission)
admission.expectedGeneration = generation(1)
doAssert not canClaim(admission)
admission.expectedGeneration = generation(2)
admission.freshness = staleOrUnverified
doAssert not canClaim(admission)
admission.freshness = standalone
admission.channel = phoneChannel
admission.destinationCurrent = true
doAssert not canClaim(admission)
admission.freshness = verifiedCurrent
doAssert canClaim(admission)
admission.remoteEffectUnresolved = true
doAssert not canClaim(admission)

doAssert transition(prepared, beginDispatch) == dispatching
doAssert recoverOperation(dispatching) == (operationUnknown, quarantineUnknown)
doAssert recoverOperation(remoteAcknowledged) == (reconciling, reconcileLocally)
doAssert transition(reconciling, finishReconciliation) == committed
rejects:
  discard transition(operationUnknown, beginDispatch)
rejects:
  discard transition(prepared, acknowledgeRemote)
doAssert transition(pending, claimSlot) == reserved
doAssert transition(reserved, providerAccepted) == accepted
doAssert recoverReceipt(reserved) == outcomeUnknown
doAssert transition(reserved, provenNotSent) == notSent
for state in [reserved, accepted, rejected, outcomeUnknown]:
  doAssert not mayRetry(state)
  rejects:
    discard transition(state, claimSlot)

let requestId = repeat("b", 32)
proc packet(surface, action: string): string =
  $(%*{"schema_version": 1, "request_id": requestId,
       "surface": surface, "action": action})

for token in ["event-create", "event-manage", "tasks-pending", "tasks-all",
              "task-create", "task-edit", "task-details", "task-complete", "task-delete"]:
  let command = decodeActivation(packet("calendar", token))
  doAssert command.surface == calendarSurface
  doAssert command.calendarAction == parseCalendarAction(token)

for token in ["", "--pause-local", "--resume-local", "--pause-phone",
              "--resume-phone", "--upcoming", "--overdue", "--complete-selected",
              "--edit-selected", "--delete-selected", "--clear-expired"]:
  let command = decodeActivation(packet("manager", token))
  doAssert command.surface == managerSurface
  doAssert command.managerAction == parseManagerAction(token)
doAssert decodeActivation(packet("new", "")).surface == newReminderSurface
rejects:
  discard decodeActivation(packet("new", "--clear-expired"))
rejects:
  discard decodeActivation(packet("calendar", "task-delete; arbitrary"))
rejects:
  discard decodeActivation(packet("calendar", "task-create").replace(
    "\"schema_version\":1", "\"schema_version\":1,\"schema_version\":1"))
rejects:
  discard decodeActivation(packet("calendar", "task-create").replace(
    "\"schema_version\":1", "\"schema_version\":2"))
rejects:
  discard decodeActivation(repeat("x", ActivationLimit + 1))
doAssert cliStatus(recoveryRequired) == 4
doAssert cliStatus(busy) == 3
doAssert cliStatus(cancelledReply) == 2

# Only a positively identified provider deferral can be reopened. Admission
# still checks current preference, policy, occurrence and control revision.
doAssert transition(reserved, providerDeferred) == deferred
doAssert transition(deferred, reopenDeferred) == pending
rejects:
  discard transition(outcomeUnknown, providerDeferred)

var queue: DueQueue
doAssert queue.nextDue().isNone
doAssert queue.nextDelayMillis(100, 10_000).isNone
let early = deliveryKey(occurrence, 1, desktopChannel, generation(2))
let later = deliveryKey(occurrence, 2, desktopChannel, generation(2))
doAssert queue.upsert(DueEntry(key: later, dueUnixSeconds: 300, revision: revision(1)))
doAssert queue.upsert(DueEntry(key: early, dueUnixSeconds: 150, revision: revision(1)))
doAssert queue.len == 2
doAssert queue.nextDelayMillis(100, 10_000).get == 10_000
doAssert queue.nextDelayMillis(149, 10_000).get == 1000
doAssert queue.takeDue(149).len == 0
doAssert not queue.upsert(DueEntry(key: early, dueUnixSeconds: 150, revision: revision(1)))
rejects:
  discard queue.upsert(DueEntry(key: early, dueUnixSeconds: 151, revision: revision(1)))
doAssert queue.upsert(DueEntry(key: early, dueUnixSeconds: 350, revision: revision(2)))
doAssert not queue.cancel(early, revision(1))
doAssert not queue.upsert(DueEntry(key: early, dueUnixSeconds: 1, revision: revision(1)))
doAssert string(queue.nextDue().get.key) == string(later)
doAssert queue.nextDelayMillis(301, 10_000).get == 0
doAssert queue.takeDue(301).len == 1
doAssert queue.cancel(early, revision(2))
doAssert queue.len == 0

# Bounded batches, deterministic equal-time ordering, and no stale heap
# entries after repeated revisions/cancellations.
for i in 0 ..< MaxDueEntries:
  let id = localReminderId(toHex(i, 32).toLowerAscii())
  let slot = deliveryKey(localOccurrence(id, "20261206T120000"), 0,
                         desktopChannel, generation(1))
  doAssert queue.upsert(DueEntry(key: slot, dueUnixSeconds: 100, revision: revision(1)))
rejects:
  discard queue.upsert(DueEntry(key: key, dueUnixSeconds: 100, revision: revision(1)))
var drained = 0
var previousKey = ""
while queue.len > 0:
  let batch = queue.takeDue(100)
  doAssert batch.len > 0 and batch.len <= MaxDueBatch
  for entry in batch:
    doAssert previousKey < string(entry.key)
    previousKey = string(entry.key)
    inc drained
doAssert drained == MaxDueEntries
doAssert queue.nextDue().isNone


# Presentation contract: out-of-order reads, stable token selection, draft
# preservation, strict projections, and unknown-write recovery fencing.
block:
  let idA = operationId(repeat("1", 32))
  let idB = operationId(repeat("2", 32))
  let idC = operationId(repeat("3", 32))
  let idD = operationId(repeat("4", 32))
  let idE = operationId(repeat("5", 32))
  let idF = operationId(repeat("6", 32))
  let idG = operationId(repeat("7", 32))
  let idH = operationId(repeat("8", 32))
  let idI = operationId(repeat("9", 32))
  let idJ = operationId(repeat("a", 32))
  let idK = operationId(repeat("b", 32))
  let tokenA = rowToken(repeat("a", 32))
  let tokenB = rowToken(repeat("b", 32))
  let rowA = ViewRow(token: tokenA, kind: taskRow, revision: revision(1),
                     title: "Original", state: currentRow, editable: true)
  let rowB = ViewRow(token: tokenB, kind: taskRow, revision: revision(2),
                     title: "Second", state: currentRow, editable: true)
  var view = initPresentation()
  view.beginRead(idA)
  view.beginRead(idB)
  doAssert not view.applyList(ListReply(requestId: idA, status: success, rows: @[rowA]))
  doAssert view.applyList(ListReply(requestId: idB, status: success, rows: @[rowB, rowA]))
  doAssert view.select(tokenA)
  view.beginEdit(tokenA, revision(1), "Original description")
  view.changeDraft("Unsaved", "Unsaved description")
  view.beginRead(idC)
  doAssert view.applyList(ListReply(requestId: idC, status: success, rows: @[rowA, rowB]))
  doAssert string(view.selection().get()) == string(tokenA)
  doAssert view.draft().get().title == "Unsaved"
  view.beginRead(idD)
  doAssert view.applyList(ListReply(requestId: idD, status: unavailable))
  doAssert view.rows().len == 2
  doAssert view.draft().get().description == "Unsaved description"
  view.beginRead(idE)
  let frozen = view.beginEditWrite(idF)
  doAssert frozen.title == "Unsaved"
  doAssert not view.applyList(ListReply(requestId: idE, status: success))
  doAssert view.writeTransportLost(idF)
  doAssert view.needsRecovery()
  rejects:
    discard view.beginEditWrite(idG)
  rejects:
    view.discardDraft()
  doAssert not view.applyMutation(MutationReply(requestId: idE, status: success,
                                                effect: committedEffect))
  rejects:
    discard view.applyMutation(MutationReply(requestId: idF, status: success,
                                            effect: rejectedEffect))
  doAssert view.applyMutation(MutationReply(requestId: idF, status: recoveryRequired,
                                            effect: unknownEffect))
  doAssert view.draft().get().dirty
  doAssert view.applyMutation(MutationReply(requestId: idF, status: conflict,
                                            effect: rejectedEffect))
  doAssert not view.needsRecovery()
  doAssert view.draft().get().stale
  rejects:
    discard view.beginEditWrite(idG)
  view.discardDraft()
  rejects:
    view.beginEdit(tokenA, revision(1), "")
  view.beginRead(idG)
  var refreshed = rowA
  refreshed.revision = revision(3)
  doAssert view.applyList(ListReply(requestId: idG, status: success, rows: @[refreshed]))
  view.beginEdit(tokenA, revision(3), "")
  view.changeDraft("Saved", "")
  discard view.beginEditWrite(idH)
  doAssert view.applyMutation(MutationReply(requestId: idH, status: success,
                                            effect: committedEffect))
  doAssert view.draft().isNone and view.selection().isNone and view.rows().len == 0
  view.beginRead(idI)
  refreshed.revision = revision(4)
  doAssert view.applyList(ListReply(requestId: idI, status: success, rows: @[refreshed]))
  view.beginEdit(tokenA, revision(4), "")
  view.changeDraft("Still here", "")
  view.beginRead(idJ)
  doAssert view.applyList(ListReply(requestId: idJ, status: success, rows: @[rowB]))
  doAssert view.draft().get().stale
  doAssert view.draft().get().title == "Still here"
  let packet = $(%*{"schema_version": 1, "request_id": string(idA), "status": "success",
    "rows": [{"token": string(tokenA), "kind": "task", "revision": 1,
      "title": "Plain <text>", "subtitle": "Tomorrow", "state": "current", "editable": true}]})
  doAssert decodeListReply(packet).rows[0].title == "Plain <text>"
  rejects:
    discard decodeListReply(packet.replace("\"editable\":true", "\"editable\":true,\"password\":\"x\""))
  rejects:
    discard decodeListReply(packet.replace("\"revision\":1", "\"revision\":1.0"))
  rejects:
    discard decodeListReply(packet.replace("\"state\":\"current\"", "\"state\":\"recovery\""))
  doAssert decodeMutationReply($( %*{"schema_version": 1, "request_id": string(idK),
    "status": "recovery_required", "effect": "unknown"})).effect == unknownEffect
