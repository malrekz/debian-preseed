## Bounded coordinator-side linked scheduling. A cached observation is only
## a wake hint, never a delivery permit. Fruux uses fresh exact resource GETs;
## device-local items use a separate lane and the durable journal projection.
## Every effect rechecks current journal state.
import std/[options,tables]
import ../core/deadlines
import "../labwc-appearance/sha256_identity"
import ./[identity,effects,journal,journal_store,network_wire,network_read_owner,
           linked_schedule,linked_delivery,local_link_schedule,private_worker,calix_contract,presentation,ui_contract]

const
  LinkedRetryMillis* = 30000'i64
  LinkedHealthMillis* = 300000'i64
type
  LinkWake = object
    record:LinkRecord
    at:int64
  LinkedRuntime* = object
    hints:Table[string,LinkWake]
    revision,desktopControl,phoneControl:Revision
    initialized:bool
    read:NetworkReadSession
    calixWorker:PrivateWorker
    calixReading:bool
    calixDeadline:int64
    calixProbe:CalixProbe
    delivery:LinkedDeliveryOwner
    request:NetworkRequest
    record:LinkRecord
    observation:Option[VerifiedLinked]
    key:string
    startedWall,startedMono:int64
    nextProvider:int
    localObservations:seq[VerifiedLinked]
    localCursor:int
    localNextAt:int64
    stopRequired*,soundEligible*:bool

proc active*(runtime:var LinkedRuntime):bool =
  runtime.calixReading or runtime.read.active() or runtime.delivery.active()

proc responseDescriptor*(runtime:var LinkedRuntime):cint =
  if runtime.calixReading:runtime.calixWorker.responseDescriptor()
  elif runtime.read.active():runtime.read.responseDescriptor()
  elif runtime.delivery.active():runtime.delivery.responseDescriptor()
  else: -1

proc deadline*(runtime:var LinkedRuntime):Option[int64] =
  if runtime.calixReading:return some(runtime.calixDeadline)
  if runtime.read.active():return runtime.read.deadline()
  if runtime.delivery.active():return runtime.delivery.deadline()
  for hint in runtime.hints.values:
    if hint.at!=high(int64) and (result.isNone or hint.at<result.get()):result=some(hint.at)

proc synchronize*(runtime:var LinkedRuntime; owner:var JournalOwner; mono:int64;
                   phoneAvailable:bool; reset=false; localOnly=false) =
  ## Read the in-memory journal projection only when its revision changes.
  ## Unrelated receipt commits do not reset unchanged resource wake hints.
  let rev=owner.ownerRevision()
  if runtime.initialized and not reset and int64(runtime.revision)==int64(rev):return
  let desktopState=owner.localPause()
  let phoneState=owner.phonePause()
  let desktopPaused=desktopState.globalPaused
  let phonePaused=phoneState.globalPaused
  let changedControl=int64(runtime.desktopControl)!=int64(desktopState.revision) or
    int64(runtime.phoneControl)!=int64(phoneState.revision)
  runtime.desktopControl=desktopState.revision
  runtime.phoneControl=phoneState.revision
  var next=initTable[string,LinkWake]()
  for record in owner.linkedRecords():
    if record.retired or record.identity.isDeviceLinkedIdentity!=localOnly:continue
    let desktop=not desktopPaused and record.settings.desktop.enabled and record.settings.desktop.consentAfter>0
    let phone=phoneAvailable and not phonePaused and record.settings.phone.enabled and record.settings.phone.consentAfter>0
    if not desktop and not phone:continue
    let key=string(nonRecurringOccurrence(record.identity))
    let previous=runtime.hints.getOrDefault(key)
    let unchanged=runtime.hints.hasKey(key) and
      int64(previous.record.revision)==int64(record.revision)
    next[key]=LinkWake(record:record,at:(if unchanged and not reset and not changedControl:previous.at else:mono))
  runtime.hints=move(next)
  runtime.revision=rev
  runtime.initialized=true

proc deferHint(runtime:var LinkedRuntime; at:int64) =
  if runtime.hints.hasKey(runtime.key) and
      int64(runtime.hints[runtime.key].record.revision)==int64(runtime.record.revision):
    runtime.hints[runtime.key].at=at

proc abortLinked*(runtime:var LinkedRuntime; owner:var JournalOwner; wall:int64) =
  if runtime.calixReading:
    if runtime.calixWorker.stop().kind==workerUncertain:runtime.stopRequired=true
    runtime.calixReading=false
  runtime.read.abortRead()
  runtime.delivery.abortDelivery(owner,wall)
  if runtime.delivery.stopRequired:runtime.stopRequired=true
  # Only an admitted read has a result; an idle owner has none.
  if runtime.key.len>0 and not runtime.record.identity.isDeviceLinkedIdentity:
    try:
      if runtime.read.readResult().stopRequired:runtime.stopRequired=true
    except ValueError:discard
  runtime.observation=none(VerifiedLinked)
  runtime.localObservations.setLen(0)
  runtime.soundEligible=false

proc invalidateClock*(runtime:var LinkedRuntime; owner:var JournalOwner; wall,mono:int64) =
  runtime.abortLinked(owner,wall)
  for hint in runtime.hints.mvalues:hint.at=mono

proc nextDelay(owner:var JournalOwner; verified:VerifiedLinked; wall:int64;
               phoneAvailable:bool):int64 =
  let record=verified.link
  var delay=if record.identity.isDeviceLinkedIdentity:high(int64) else:LinkedHealthMillis
  let epoch=verified.observation.epoch
  for channel in [desktopChannel,phoneChannel]:
    if channel==phoneChannel and (not phoneAvailable or owner.phonePause().globalPaused):continue
    if channel==desktopChannel and owner.localPause().globalPaused:continue
    let upcoming=record.nextSlotAt(epoch,wall,channel)
    if upcoming.isSome:
      let seconds=upcoming.get()-wall
      delay=min(delay,seconds*1000)
    # Retry only a still-live eligible slot, or a definitive deferral at
    # its requested retry deadline. Terminal/unknown receipts stay fenced.
    for provider in (if channel==phoneChannel:0 else: -1)..(if channel==phoneChannel:1 else: -1):
      let slot=record.slotAt(epoch,wall,channel,provider)
      if slot.isNone:continue
      if record.identity.isDeviceLinkedIdentity and not owner.localLinkedSlotAllowed(slot.get().expiresAt):continue
      let previous=owner.deliveryRecord(slot.get().key)
      if previous.isNone or previous.get().state in {pending,notSent}:
        delay=min(delay,LinkedRetryMillis)
      elif previous.get().state==deferred:
        delay=min(delay,max(1000'i64,(previous.get().retryAt-wall)*1000))
  if delay==high(int64):return delay
  max(1000'i64,delay)

proc startNextDelivery(runtime:var LinkedRuntime; owner:var JournalOwner;
                       notifier,phone,home,sessionRoot:string; wall,mono:int64;
                       cancel:cint):bool =
  while runtime.observation.isSome:
    let verified=runtime.observation.get()
    if verified.current(wall,mono):
      while runtime.nextProvider<3:
        let candidate=runtime.nextProvider
        inc runtime.nextProvider
        let channel=if candidate==0:desktopChannel else:phoneChannel
        let worker=if candidate==0:notifier else:phone
        if runtime.delivery.startDelivery(owner,verified,channel,candidate-1,worker,
          home,sessionRoot,wall,mono,cancel):return true
        if runtime.delivery.stopRequired:
          runtime.stopRequired=true
          return false
    let delay=nextDelay(owner,verified,wall,phone.len>0)
    let at=if delay==high(int64):delay else:mono+delay
    runtime.observation=none(VerifiedLinked)
    if not verified.link.identity.isDeviceLinkedIdentity and not verified.link.settings.simpleSeries:
      runtime.deferHint(at)
      return false
    # Process all bounded nearby occurrences, not only the first one.
    # A daily task's next lead slot can overlap its preceding repeat slot.
    runtime.localNextAt=min(runtime.localNextAt,at)
    inc runtime.localCursor
    if runtime.localCursor<runtime.localObservations.len:
      runtime.observation=some(runtime.localObservations[runtime.localCursor])
      runtime.nextProvider=0
    else:
      runtime.deferHint(runtime.localNextAt)
      runtime.localObservations.setLen(0)
  false

proc beginLocal*(runtime:var LinkedRuntime; owner:var JournalOwner;
                 notifier,phone,home,sessionRoot:string;
                 wall,mono:int64; cancel:cint; trustedCalix:string = ""):bool =
  if runtime.active() or runtime.stopRequired:return false
  var best=""
  var at=high(int64)
  for key,hint in runtime.hints.pairs:
    if not hint.record.identity.isDeviceLinkedIdentity:continue
    if hint.at<=mono and (hint.at<at or (hint.at==at and (best.len==0 or key<best))):
      best=key
      at=hint.at
  if best.len==0:return false
  runtime.key=best
  runtime.record=runtime.hints[best].record
  let record=runtime.record
  runtime.deferHint(mono+LinkedRetryMillis)
  if record.identity.isCalixIdentity:
    if trustedCalix.len==0 or record.settings.calix.isNone:
      runtime.deferHint(mono+LinkedHealthMillis)
      return false
    runtime.startedWall=wall
    runtime.startedMono=mono
    let id=operationId(sha256Hex("calix-linked-read:1:" & best & ":" & $mono)[0..<32])
    runtime.calixProbe=CalixProbe(id:id,token:rowToken(string(record.identity.uid)),
      locator:record.settings.calix.get())
    try:
      runtime.calixWorker=spawnWorker(trustedCalix,calixRole,home,sessionRoot)
      runtime.calixDeadline=deadlineAfter(7000)
      runtime.calixWorker.send(encodeProbe(runtime.calixProbe),deadlineAfter(1000),cancel,UiRequestLimit)
      runtime.calixReading=true
      return true
    except WorkerError as error:
      if error.kind==workerCleanupUnknown:runtime.stopRequired=true
      if runtime.calixWorker.stop().kind==workerUncertain:runtime.stopRequired=true
    except CatchableError:
      if runtime.calixWorker.stop().kind==workerUncertain:runtime.stopRequired=true
    runtime.deferHint(mono+LinkedHealthMillis)
    return false
  let item=owner.localLinkedItem(record.identity)
  if item.isNone:
    runtime.deferHint(high(int64))
    return false
  runtime.localObservations.setLen(0)
  runtime.localCursor=0
  runtime.localNextAt=high(int64)
  try:
    if not localLinkDigestMatches(record.identity,item.get().form,record.settings.timezone,
        record.settings.scheduleDigest):
      runtime.deferHint(high(int64))
      return false
    for epoch in localLinkEpochs(item.get().form,record.identity.kind,record.settings.timezone,wall):
      let observation=observeLocalSchedule(record.identity,item.get().form,record.settings.timezone,epoch)
      runtime.localObservations.add(VerifiedLinked(observation:observation,link:record,
        startedWall:wall,startedMono:mono))
  except CatchableError:
    # Invalid/unavailable timezone data never grants a permit. A bounded
    # health retry, clock discontinuity or new consent can recover it.
    runtime.deferHint(mono+LinkedHealthMillis)
    runtime.localObservations.setLen(0)
    return false
  if runtime.localObservations.len==0:
    runtime.deferHint(high(int64))
    return false
  runtime.observation=some(runtime.localObservations[0])
  runtime.nextProvider=0
  runtime.startNextDelivery(owner,notifier,phone,home,sessionRoot,wall,mono,cancel)

proc beginRead*(runtime:var LinkedRuntime; network,home,sessionRoot:string;
                wall,mono:int64; cancel:cint):bool =
  if runtime.active() or runtime.stopRequired or network.len==0:return false
  var best=""
  var at=high(int64)
  for key,hint in runtime.hints.pairs:
    if hint.record.identity.isDeviceLinkedIdentity:continue
    if hint.at<=mono and (hint.at<at or (hint.at==at and (best.len==0 or key<best))):
      best=key
      at=hint.at
  if best.len==0:return false
  runtime.key=best
  runtime.record=runtime.hints[best].record
  runtime.startedWall=wall
  runtime.startedMono=mono
  runtime.deferHint(mono+LinkedRetryMillis)
  let id=operationId(sha256Hex("linked-read:1:" & best & ":" & $mono)[0..<32])
  runtime.request=linkedReadRequest(runtime.record,id)
  if runtime.read.startRead(network,home,sessionRoot,runtime.request,deadlineAfter(40000),cancel):
    return true
  if runtime.read.readResult().stopRequired:runtime.stopRequired=true

proc advanceLinked*(runtime:var LinkedRuntime; owner:var JournalOwner;
                    notifier,phone,home,sessionRoot:string;
                    wall,mono:int64; cancel:cint) =
  runtime.soundEligible=false
  if runtime.delivery.active():
    if not runtime.delivery.advanceDelivery(owner,wall,mono,cancel):return
    if runtime.delivery.stopRequired:
      runtime.stopRequired=true
      return
    runtime.soundEligible=runtime.delivery.soundEligible
    discard runtime.startNextDelivery(owner,notifier,phone,home,sessionRoot,wall,mono,cancel)
    return
  if runtime.calixReading:
    var snapshot=none(CalixSnapshot)
    try:
      let frame=runtime.calixWorker.receiveStep(runtime.calixDeadline,UiRequestLimit)
      if frame.isNone:return
      let value=decodeSnapshot(frame.get(),runtime.calixProbe.id)
      if value.matches(runtime.calixProbe):snapshot=some(value)
    except CatchableError:discard
    if runtime.calixWorker.stop().kind==workerUncertain:runtime.stopRequired=true
    runtime.calixReading=false
    if runtime.stopRequired:return
    runtime.localObservations.setLen(0)
    runtime.localCursor=0
    runtime.localNextAt=high(int64)
    if snapshot.isNone:
      runtime.deferHint(mono+LinkedHealthMillis)
      return
    let value=snapshot.get()
    let record=runtime.record
    try:
      if value.form.start.len==8 and value.zone!=record.settings.timezone:
        raise newException(ValueError,"Calix civil timezone changed")
      if localLinkDigest(record.identity,value.form,record.settings.timezone)!=record.settings.scheduleDigest:
        raise newException(ValueError,"Calix event schedule changed")
      for epoch in localLinkEpochs(value.form,eventKind,record.settings.timezone,wall):
        let observation=observeLocalSchedule(record.identity,value.form,record.settings.timezone,epoch)
        let verified=VerifiedLinked(observation:observation,link:record,
          startedWall:runtime.startedWall,startedMono:runtime.startedMono)
        if not verified.current(wall,mono):raise newException(ValueError,"Calix observation expired")
        runtime.localObservations.add(verified)
    except CatchableError:
      runtime.localObservations.setLen(0)
      runtime.deferHint(mono+LinkedHealthMillis)
      return
    if runtime.localObservations.len==0:
      runtime.deferHint(high(int64))
      return
    runtime.observation=some(runtime.localObservations[0])
    runtime.nextProvider=0
    discard runtime.startNextDelivery(owner,notifier,phone,home,sessionRoot,wall,mono,cancel)
    return
  if not runtime.read.active():return
  if not runtime.read.advanceRead():return
  let result=runtime.read.readResult()
  if result.stopRequired:
    runtime.stopRequired=true
    return
  if result.reply.isNone:return
  runtime.localObservations=verifiedSchedules(runtime.record,runtime.request,result.reply.get(),
    runtime.startedWall,runtime.startedMono,wall,mono)
  runtime.localCursor=0
  runtime.localNextAt=high(int64)
  if runtime.localObservations.len==0:
    # Unsupported, changed, cancelled or missing resources cannot authorize
    # effects. Avoid a tight retry loop; a new consent revision resets hints.
    runtime.deferHint(mono+LinkedHealthMillis)
    return
  runtime.observation=some(runtime.localObservations[0])
  runtime.nextProvider=0
  discard runtime.startNextDelivery(owner,notifier,phone,home,sessionRoot,wall,mono,cancel)
