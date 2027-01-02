## Descriptor-scoped, single-owner journal persistence candidate.
## No implicit initialization or access to external calendar configuration.
import std/[json, options]
import posix
import "../labwc-appearance/safe_fs"
import ./[identity, effects, journal, scheduler]
import ./[local_form,remote_form,local_link_schedule]

const
  OwnerLock = ".calendar-owner.lock"
  MarkerName = "journal-identity.json"
  StateName = "effect-journal.json"
  MarkerLimit = 1024

type
  JournalOwner* = object
    tree: Tree
    lease: Lease
    root: string
    uid: uint32
    storeId: OperationId
    binding: string
    image: Journal
    raw: string
    marker: string
    open, poisoned: bool

proc close*(owner: var JournalOwner) =
  owner.open = false
  owner.poisoned = true
  owner.raw.setLen(0)
  owner.marker.setLen(0)
  owner.lease.close()
  owner.tree.close()

proc `=destroy`*(owner: JournalOwner) {.raises: [].} =
  `=destroy`(owner.lease)
  `=destroy`(owner.tree)
  `=destroy`(owner.root)
  `=destroy`((unsafeAddr owner.storeId)[])
  `=destroy`(owner.binding)
  `=destroy`((unsafeAddr owner.image)[])
  `=destroy`(owner.raw)
  `=destroy`(owner.marker)
proc `=copy`*(destination: var JournalOwner; source: JournalOwner)
  {.error: "Calendar journal ownership is move-only".}

proc markerBytes(id: OperationId; binding: string): string =
  # Validate the external activation identity as strictly as the journal.
  discard newJournal(id, binding)
  $(%*{"version": JournalSchema, "store_id": string(id),
       "installation_binding": binding}) & "\n"

proc inventory(tree: var Tree; initializing: bool) =
  for leaf in tree.listLeaves(16):
    if leaf == OwnerLock: continue
    if not initializing and leaf in [MarkerName, StateName]: continue
    # Includes interrupted .managed-* publication candidates. Never remove
    # unknown files, even if they look like abandoned temporary artifacts.
    fail(recoveryNeeded)

proc verifyNamed(owner: var JournalOwner) =
  owner.tree.verifyFor(owner.lease, OwnerLock)
  var named = openTree(owner.root, owner.uid, true)
  named.verifyFor(owner.lease, OwnerLock)

proc verifyActive(owner: var JournalOwner) =
  if not owner.open or owner.poisoned: fail(recoveryNeeded)
  try:
    owner.verifyNamed()
    let marker = owner.tree.read(MarkerName, MarkerLimit, exactMode = 0o600)
    if marker.isNone or marker.get() != owner.marker: fail(recoveryNeeded)
    let size = owner.tree.probeSize(StateName, JournalMaxBytes)
    if size.isNone or size.get() != owner.raw.len: fail(recoveryNeeded)
  except CatchableError:
    owner.poisoned = true
    raise

proc acquire(root: string; uid: uint32; id: OperationId; binding: string): JournalOwner =
  if uid == 0 or uint32(getuid()) != uid or uint32(geteuid()) != uid:
    fail(badJournal)
  result.root = root
  result.uid = uid
  result.storeId = id
  result.binding = binding
  result.marker = markerBytes(id, binding)
  result.tree = openTree(root, uid, true)
  result.lease = result.tree.lock(OwnerLock)
  result.verifyNamed()

proc initializeFreshJournal*(root:string; uid:uint32; id:OperationId; binding:string) =
  ## Explicit fresh-install provisioning only, with an empty private root.
  ## There is no import, conversion, or repair path. Existing or incomplete
  ## native state requires review and is never overwritten by initialization.
  let image=newJournal(id,binding)
  let raw=encode(image)
  discard decodeJournal(raw,id,binding)
  var owner=acquire(root,uid,id,binding)
  owner.tree.inventory(true)
  owner.tree.replaceExpected(MarkerName,none(string),some(owner.marker),
                             mode=0o600,preserveMode=false)
  owner.verifyNamed()
  owner.tree.replaceExpected(StateName,none(string),some(raw),
                             mode=0o600,preserveMode=false)
  owner.verifyNamed()
  owner.tree.inventory(false)

proc openJournal*(root: string; uid: uint32; id: OperationId;
                  binding: string): JournalOwner =
  ## Expected identity MUST come from a separately trusted activation record.
  ## Never reconstruct it from a missing/replaced journal or automatically
  ## call initializeFreshJournal when opening fails.
  result = acquire(root, uid, id, binding)
  result.tree.inventory(false)
  let marker = result.tree.read(MarkerName, MarkerLimit, exactMode = 0o600)
  let state = result.tree.read(StateName, JournalMaxBytes, exactMode = 0o600)
  if marker.isNone or marker.get() != result.marker or state.isNone:
    fail(recoveryNeeded)
  result.raw = state.get()
  result.image = decodeJournal(result.raw, id, binding)
  result.verifyNamed()
  result.open = true

proc snapshot*(owner: var JournalOwner): Journal =
  owner.verifyActive()
  # A snapshot has no write authority. Reparse independent bytes so callers
  # cannot share mutable tables with the authoritative image under ARC.
  decodeJournal(owner.raw, owner.storeId, owner.binding)

proc ownerRevision*(owner: var JournalOwner): Revision =
  owner.verifyActive()
  currentRevision(owner.image)

proc operationRecord*(owner: var JournalOwner; id: OperationId): Option[OperationRecord] =
  owner.verifyActive()
  operation(owner.image,id)

proc linkRecord*(owner:var JournalOwner; target:RemoteIdentity):Option[LinkRecord] =
  owner.verifyActive()
  link(owner.image,target)

proc remoteBlocked*(owner:var JournalOwner; target:RemoteIdentity):bool =
  owner.verifyActive()
  blocksScope(owner.image,scopeDigest(target))

proc commitImage(owner: var JournalOwner; candidate: Journal; expected: Revision) =
  ## Private: arbitrary snapshots, including older ones with a forged higher
  ## revision, cannot replace the authoritative image via this interface.
  ## Durable CAS precedes every external effect. No network in this function.
  owner.verifyActive()
  if int64(currentRevision(owner.image)) != int64(expected):
    fail(revisionConflict)
  if string(identityToken(candidate)) != string(owner.storeId) or
      installationBinding(candidate) != owner.binding or
      int64(currentRevision(candidate)) <= int64(expected):
    fail(badJournal)
  let raw = encode(candidate)
  let checked = decodeJournal(raw, owner.storeId, owner.binding)
  try:
    owner.tree.replaceExpected(StateName, some(owner.raw), some(raw),
                               mode = 0o600, preserveMode = false)
    # A renamed/replaced root after publication is an unknown durable outcome.
    owner.verifyNamed()
    owner.tree.inventory(false)
    owner.raw = raw
    owner.image = checked
  except CatchableError:
    # Even a pre-effect rejection requires reopening and reviewing current
    # state before any new claim. No automatic replay after a failed commit.
    owner.poisoned = true
    raise

proc recoverJournal*(owner: var JournalOwner): bool =
  var candidate = owner.snapshot()
  let expected = currentRevision(candidate)
  let recovered = candidate.recover()
  let reconciled = candidate.reconcileRecovered()
  result = recovered or reconciled
  if result: owner.commitImage(candidate, expected)

# Each exported effect method derives its candidate from the current durable
# image and checks the caller's expected revision. There is no generic write
# or replace-snapshot operation available to IPC/client callers.
proc prepareOperation*(owner: var JournalOwner; intent: WriteIntent;
                       expected: Revision): bool =
  var candidate = owner.snapshot()
  result = candidate.prepare(intent, expected)
  if result: owner.commitImage(candidate, expected)

proc changeOperation*(owner: var JournalOwner; id: OperationId;
                      expected: Revision; event: OperationEvent;
                      acknowledgedEtag = "") =
  # Only the durable coordinator's typed transition can finish reconciliation.
  # advanceOperation applies its stored preference plan in this same image.
  var candidate = owner.snapshot()
  candidate.advanceOperation(id, expected, event, acknowledgedEtag)
  owner.commitImage(candidate, expected)

proc changeReceipt(owner: var JournalOwner; key: DeliveryKey; expected: Revision;
                    event: ReceiptEvent; now: int64; retryAt = 0'i64) =
  var candidate = owner.snapshot()
  candidate.advanceReceipt(key, expected, event, now, retryAt)
  owner.commitImage(candidate, expected)


proc deliveryRecord*(owner:var JournalOwner; key:DeliveryKey):Option[DeliveryRecord] =
  owner.verifyActive()
  receipt(owner.image,key)

proc linkedCandidate(image:Journal; target:RemoteIdentity; linkRevision:Revision;
                     authGeneration:Generation; scheduleDigest:string; epoch,now:int64;
                     channel:Channel; provider:int; controlRevision:Revision):Option[LinkedSlot] =
  let prior=image.link(target)
  if prior.isNone:return
  let record=prior.get()
  if string(nonRecurringOccurrence(record.identity))!=string(nonRecurringOccurrence(target)) or
      int64(record.revision)!=int64(linkRevision) or
      int64(record.accountGeneration)!=int64(authGeneration) or
      record.settings.scheduleDigest!=scheduleDigest or image.blocksScope(scopeDigest(target)):return
  let control=if channel==phoneChannel:image.phonePause() else:image.localPause()
  if control.globalPaused or int64(control.revision)!=int64(controlRevision):return
  let slot=slotAt(record,epoch,now,channel,provider)
  if slot.isNone:return
  let old=image.receipt(slot.get().key)
  if old.isSome:
    let state=old.get()
    if state.scopeDigest!=scopeDigest(target) or state.channel!=channel or
        int64(state.generation)!=int64(slot.get().generation) or state.expiresAt!=slot.get().expiresAt:
      fail(badJournal)
    if state.state notin {pending,notSent,deferred} or
        (state.state==deferred and state.retryAt>now):return
  # Only resolve civil recurrence after the inexpensive consent, time,
  # pause and receipt checks admit an actual candidate.
  if target.isDeviceLinkedIdentity and not image.localLinkedSlotAllowed(slot.get().expiresAt):return
  if target.isLocalCalendarIdentity:
    let item=image.localLinkedItem(target)
    if item.isNone:return
    try:
      if not localLinkDigestMatches(target,item.get().form,record.settings.timezone,scheduleDigest):return
      if epoch notin localLinkEpochs(item.get().form,target.kind,record.settings.timezone,now):return
    except CatchableError:return
  slot

proc localLinkedSlotAllowed*(owner:var JournalOwner; expiresAt:int64):bool =
  owner.verifyActive()
  owner.image.localLinkedSlotAllowed(expiresAt)

proc linkedCandidate*(owner:var JournalOwner; target:RemoteIdentity; linkRevision:Revision;
                      authGeneration:Generation; scheduleDigest:string; epoch,now:int64;
                      channel:Channel; provider:int; controlRevision:Revision):Option[LinkedSlot] =
  owner.verifyActive()
  linkedCandidate(owner.image,target,linkRevision,authGeneration,scheduleDigest,epoch,now,
    channel,provider,controlRevision)

proc claimLinked*(owner:var JournalOwner; target:RemoteIdentity; linkRevision:Revision;
                  authGeneration:Generation; scheduleDigest:string; epoch,now:int64;
                  expectedSlot:LinkedSlot; controlRevision:Revision;
                  destinationCurrent,dndAllows:bool):Option[LinkedClaim] =
  ## Called only with a fresh verified observation. Atomically recheck
  ## the exact consent, pause revision, slot and previous receipt.
  owner.verifyActive()
  let selected=linkedCandidate(owner.image,target,linkRevision,authGeneration,scheduleDigest,
    epoch,now,expectedSlot.channel,expectedSlot.provider,controlRevision)
  if selected.isNone:return
  let slot=selected.get()
  if string(slot.key)!=string(expectedSlot.key) or slot.expiresAt!=expectedSlot.expiresAt or
      int64(slot.generation)!=int64(expectedSlot.generation):return
  let record=owner.image.link(target).get()
  let control=if slot.channel==phoneChannel:owner.image.phonePause() else:owner.image.localPause()
  let preference=if slot.channel==phoneChannel:record.settings.phone else:record.settings.desktop
  if slot.channel==phoneChannel and not destinationCurrent:return
  if slot.channel==desktopChannel and not (dndAllows or record.settings.allowDnd):return
  let expected=currentRevision(owner.image)
  var candidate=owner.snapshot()
  let old=candidate.receipt(slot.key)
  if old.isSome and old.get().state==deferred:
    candidate.advanceReceipt(slot.key,currentRevision(candidate),reopenDeferred,now)
  let admission=DeliveryAdmission(lifecycle:scheduled,
    preference:ChannelPreference(enabled:preference.enabled,generation:slot.generation,revision:record.revision),
    control:control,expectedPreference:record.revision,expectedControl:controlRevision,
    expectedGeneration:slot.generation,channel:slot.channel,freshness:verifiedCurrent,
    destinationCurrent:destinationCurrent,dndAllows:dndAllows or record.settings.allowDnd,slotEligible:true)
  if not candidate.claim(slot.key,scopeDigest(target),admission,currentRevision(candidate),now,slot.expiresAt):return
  let reserved=candidate.receipt(slot.key).get()
  try:owner.commitImage(candidate,expected)
  except JournalError as error:
    # The serialized capacity check runs before publication. A real I/O
    # failure poisons the owner and must still stop the coordinator.
    if target.isDeviceLinkedIdentity and error.kind==capacityReached and not owner.poisoned:return
    raise
  some(LinkedClaim(slot:slot,revision:reserved.revision))

proc settleLinked*(owner:var JournalOwner; claimed:LinkedClaim; event:ReceiptEvent;
                   now:int64; retryAt=0'i64) =
  ## Settlement belongs to the immutable reservation, not the current
  ## consent/control revision. A pause after a permit cannot unsend it.
  owner.verifyActive()
  if now notin 0'i64..MaxLinkEpoch:fail(badJournal)
  let current=receipt(owner.image,claimed.slot.key)
  if current.isNone or current.get().state!=reserved or
      int64(current.get().revision)!=int64(claimed.revision) or
      current.get().expiresAt!=claimed.slot.expiresAt or
      current.get().channel!=claimed.slot.channel or
      int64(current.get().generation)!=int64(claimed.slot.generation):fail(revisionConflict)
  if event notin {providerAccepted,providerRejected,providerUnknown,providerDeferred,provenNotSent}:
    fail(badJournal)
  owner.changeReceipt(claimed.slot.key,owner.ownerRevision(),event,now,retryAt)

proc reconcileAcknowledged*(owner: var JournalOwner; id: OperationId;
                            expected: Revision): bool =
  ## Local-only idempotent finish, independent of wallet or UI. A dispatching
  ## or unknown operation never enters this path.
  var candidate = owner.snapshot()
  if int64(currentRevision(candidate)) != int64(expected): fail(revisionConflict)
  let record = candidate.operation(id)
  if record.isNone: fail(badJournal)
  case record.get().phase
  of committed: return false
  of remoteAcknowledged:
    candidate.advanceOperation(id, currentRevision(candidate), beginReconciliation)
  of reconciling: discard
  else: fail(recoveryNeeded)
  candidate.advanceOperation(id, currentRevision(candidate), finishReconciliation)
  owner.commitImage(candidate, expected)
  true


proc localRecord*(owner:var JournalOwner; id:LocalReminderId):Option[LocalRecord] =
  owner.verifyActive()
  localRecord(owner.image,id)

proc localIds*(owner:var JournalOwner):seq[LocalReminderId] =
  owner.verifyActive()
  localIds(owner.image)

proc localPause*(owner:var JournalOwner):ReminderControl =
  owner.verifyActive()
  localPause(owner.image)

proc localDeadline*(owner:var JournalOwner; id:LocalReminderId):Option[DueEntry] =
  owner.verifyActive()
  localDeadline(owner.image,id)

proc localEntries*(owner:var JournalOwner):seq[tuple[id:LocalReminderId,entry:DueEntry]] =
  owner.verifyActive()
  localEntries(owner.image)

proc localQueue*(owner:var JournalOwner):DueQueue =
  owner.verifyActive()
  localQueue(owner.image)

proc putLocal*(owner:var JournalOwner; id:LocalReminderId; draft:LocalDraft;
                recordRevision,expected:Revision; reschedule=false) =
  var candidate = owner.snapshot()
  candidate.putLocal(id,draft,recordRevision,expected,reschedule)
  owner.commitImage(candidate,expected)

proc changeLocal*(owner:var JournalOwner; id:LocalReminderId; change:LocalChange;
                   recordRevision,expected:Revision) =
  var candidate = owner.snapshot()
  candidate.changeLocal(id,change,recordRevision,expected)
  owner.commitImage(candidate,expected)

proc quarantineLocal*(owner:var JournalOwner; id:LocalReminderId; recordRevision,expected:Revision) =
  var candidate = owner.snapshot()
  candidate.quarantineLocal(id,recordRevision,expected)
  owner.commitImage(candidate,expected)

proc setLocalPause*(owner:var JournalOwner; paused:bool; controlRevision,expected:Revision):bool =
  var candidate = owner.snapshot()
  result = candidate.setLocalPause(paused,controlRevision,expected)
  if result:owner.commitImage(candidate,expected)

proc reserveLocal*(owner:var JournalOwner; id:LocalReminderId; recordRevision,controlRevision,
                    expected:Revision; now:int64; dndAllows:bool):Option[LocalDispatch] =
  var candidate = owner.snapshot()
  result = candidate.claimLocal(id,recordRevision,controlRevision,expected,now,dndAllows)
  if result.isSome:owner.commitImage(candidate,expected)

proc settleLocal*(owner:var JournalOwner; dispatch:LocalDispatch; outcome:LocalOutcome;
                   expected:Revision; now:int64; retryAt=0'i64) =
  var candidate = owner.snapshot()
  candidate.settleLocal(dispatch,outcome,expected,now,retryAt)
  owner.commitImage(candidate,expected)


proc localView*(owner:var JournalOwner; id:LocalReminderId):Option[LocalViewRecord] =
  owner.verifyActive()
  localView(owner.image,id)

proc localViews*(owner:var JournalOwner):LocalViewSnapshot =
  owner.verifyActive()
  localViews(owner.image)

proc localEditRecord*(owner:var JournalOwner; id:OperationId):Option[LocalEditRecord] =
  owner.verifyActive()
  localEditRecord(owner.image,id)

proc editLocalMetadata*(owner:var JournalOwner; operation:OperationId; id:LocalReminderId;
                        recordRevision,expected:Revision; title,body:string):bool =
  var candidate = owner.snapshot()
  result = candidate.editLocalMetadata(operation,id,recordRevision,expected,title,body)
  if result:owner.commitImage(candidate,expected)

proc changeLocalCommand*(owner:var JournalOwner; operation:OperationId; id:LocalReminderId;
                         change:LocalChange; recordRevision,expected:Revision):bool =
  var candidate=owner.snapshot()
  result=candidate.changeLocalCommand(operation,id,change,recordRevision,expected)
  if result:owner.commitImage(candidate,expected)

proc localCommandCommitted*(owner:var JournalOwner; operation:OperationId):bool =
  owner.verifyActive()
  localCommandCommitted(owner.image,operation)

proc linkedCommandCommitted*(owner:var JournalOwner; operation:OperationId):bool =
  owner.verifyActive()
  linkedCommandCommitted(owner.image,operation)

proc localLinkedCommandCommitted*(owner:var JournalOwner; operation:OperationId):bool =
  owner.verifyActive()
  localLinkedCommandCommitted(owner.image,operation)

proc nonRemoteCommandCommitted*(owner:var JournalOwner; operation:OperationId):bool =
  owner.verifyActive()
  nonRemoteCommandCommitted(owner.image,operation)

proc phonePause*(owner:var JournalOwner):ReminderControl =
  owner.verifyActive()
  phonePause(owner.image)

proc linkedRecords*(owner:var JournalOwner):seq[LinkRecord] =
  owner.verifyActive()
  linkedRecords(owner.image)

proc setPhonePauseCommand*(owner:var JournalOwner; operation:OperationId; paused:bool;
                           controlRevision,expected:Revision):bool =
  var candidate=owner.snapshot()
  result=candidate.setPhonePauseCommand(operation,paused,controlRevision,expected)
  if result:owner.commitImage(candidate,expected)

proc editLinkCommand*(owner:var JournalOwner; operation:OperationId; target:RemoteIdentity;
                      authGeneration:Generation; plan:LinkPlan;
                      linkRevision,expected:Revision):bool =
  var candidate=owner.snapshot()
  result=candidate.editLinkCommand(operation,target,authGeneration,plan,linkRevision,expected)
  if result:owner.commitImage(candidate,expected)

proc setLocalPauseCommand*(owner:var JournalOwner; operation:OperationId; paused:bool;
                           controlRevision,expected:Revision):bool =
  var candidate=owner.snapshot()
  result=candidate.setLocalPauseCommand(operation,paused,controlRevision,expected)
  if result:owner.commitImage(candidate,expected)

proc createLocalCommand*(owner:var JournalOwner; operation:OperationId; form:LocalForm;
                         expected:Revision):tuple[id:LocalReminderId,created:bool] =
  var candidate=owner.snapshot()
  result=candidate.createLocalCommand(operation,form,expected)
  if result.created:owner.commitImage(candidate,expected)

proc editLocalFormCommand*(owner:var JournalOwner; operation:OperationId; id:LocalReminderId;
                           recordRevision,expected:Revision; form:LocalForm;
                           reschedule:bool; now:int64):bool =
  var candidate=owner.snapshot()
  result=candidate.editLocalFormCommand(operation,id,recordRevision,expected,form,reschedule,now)
  if result:owner.commitImage(candidate,expected)

proc localBulkPreview*(owner:var JournalOwner; action:LocalBulkAction; now:int64):LocalViewSnapshot =
  owner.verifyActive()
  localBulkPreview(owner.image,action,now)

proc archiveLocalBulk*(owner:var JournalOwner; operation:OperationId; review:LocalBulkReview;
                       expected:Revision; now:int64):seq[LocalReminderId] =
  var candidate=owner.snapshot()
  result=candidate.archiveLocalBulk(operation,review,expected,now)
  if result.len>0:owner.commitImage(candidate,expected)

proc localCalendarRows*(owner:var JournalOwner; kind:CalendarKind):seq[LocalCalendarRecord] =
  owner.verifyActive()
  localCalendarRows(owner.image,kind)

proc localCalendarCollection*(owner:var JournalOwner; kind:CalendarKind):string =
  owner.verifyActive()
  localCalendarCollection(owner.image,kind)

proc localCalendarRecord*(owner:var JournalOwner; token:string):Option[LocalCalendarRecord] =
  owner.verifyActive()
  localCalendarRecord(owner.image,token)

proc localCalendarTarget*(owner:var JournalOwner; token:string; kind:CalendarKind):RemoteIdentity =
  owner.verifyActive()
  localCalendarTarget(owner.image,token,kind)

proc localLinkedItem*(owner:var JournalOwner; target:RemoteIdentity):Option[LocalCalendarRecord] =
  owner.verifyActive()
  localLinkedItem(owner.image,target)

proc localCalendarCommitted*(owner:var JournalOwner; operation:OperationId):bool =
  owner.verifyActive()
  localCalendarCommitted(owner.image,operation)

proc changeLocalCalendar*(owner:var JournalOwner; operation:OperationId; kind:CalendarKind;
                          action:LocalCalendarAction; token:string; observed,expected:Revision;
                          form:RemoteForm; createPreferences:Option[LinkPreferences]=none(LinkPreferences); now:int64 = -1):bool =
  var candidate=owner.snapshot()
  result=candidate.changeLocalCalendar(operation,kind,action,token,observed,expected,form,createPreferences,now)
  if result:owner.commitImage(candidate,expected)
