## Poll-driven linked delivery owner. The exact current consent and slot
## are durably reserved after readiness and before either provider permit.
## No provider credentials, HTTP, D-Bus or raw calendar parser here.
import std/options
import ../core/deadlines
import "../labwc-appearance/sha256_identity"
import ./[identity,effects,journal,journal_store,linked_schedule,private_worker,
           phone_wire,notification_wire]

type
  LinkedDeliveryPhase = enum deliveryIdle,deliveryReady,deliveryReceipt
  LinkedDeliveryOwner* = object
    child:PrivateWorker
    phase:LinkedDeliveryPhase
    verified:VerifiedLinked
    slot:LinkedSlot
    control:Revision
    claim:Option[LinkedClaim]
    phone:PhoneAttempt
    desktop:NotificationCommand
    deadlineAt:int64
    stopRequired*,soundEligible*:bool

proc active*(session:var LinkedDeliveryOwner):bool = session.phase!=deliveryIdle
proc responseDescriptor*(session:var LinkedDeliveryOwner):cint =
  if session.active():session.child.responseDescriptor() else: -1
proc deadline*(session:var LinkedDeliveryOwner):Option[int64] =
  if session.active():some(session.deadlineAt) else:none(int64)

proc retire(session:var LinkedDeliveryOwner) =
  if session.child.stop().kind==workerUncertain:session.stopRequired=true
  session.phase=deliveryIdle

proc unknown(session:var LinkedDeliveryOwner; owner:var JournalOwner; wall:int64) =
  if session.claim.isSome:
    try:
      owner.settleLinked(session.claim.get(),providerUnknown,wall)
      session.claim=none(LinkedClaim)
    except CatchableError:session.stopRequired=true

proc abortDelivery*(session:var LinkedDeliveryOwner; owner:var JournalOwner; wall:int64) =
  session.unknown(owner,wall)
  session.retire()

proc startDelivery*(session:var LinkedDeliveryOwner; owner:var JournalOwner;
                    verified:VerifiedLinked; channel:Channel; provider:int;
                    trustedExecutable,home,runtime:string; wall,mono:int64;
                    cancel:cint = -1):bool =
  if session.active() or session.stopRequired or not verified.current(wall,mono) or
      trustedExecutable.len==0:return false
  session.soundEligible=false
  session.verified=verified
  let link=verified.link
  let observed=verified.observation
  session.control=(if channel==phoneChannel:owner.phonePause() else:owner.localPause()).revision
  let slot=owner.linkedCandidate(link.identity,link.revision,link.accountGeneration,
    observed.digest,observed.epoch,wall,channel,provider,session.control)
  if slot.isNone:return false
  session.slot=slot.get()
  session.deadlineAt=min(deadlineAfter(20000),verified.startedMono+LinkedFreshMillis)
  let token=sha256Hex(string(session.slot.key))
  try:
    if remainingMillis(session.deadlineAt)==0:return false
    if channel==phoneChannel:
      session.phone=PhoneAttempt(token:token,provider:PhoneProvider(provider),
        revision:link.revision,message:observed.title & "\n" & observed.whenText)
      let raw=encodeAttempt(session.phone)
      session.child=spawnWorker(trustedExecutable,phoneNotificationRole,home,runtime)
      session.child.send(raw,min(session.deadlineAt,deadlineAfter(250)),cancel,PhoneWireLimit)
    else:
      session.desktop=NotificationCommand(token:token,revision:link.revision,
        title:observed.title,body:observed.whenText,urgency:link.settings.urgency,
        allowDnd:link.settings.allowDnd)
      discard encodeNotification(session.desktop)
      session.child=spawnWorker(trustedExecutable,localNotificationRole,home,runtime)
    session.phase=deliveryReady
    result=true
  except WorkerError as error:
    if error.kind==workerCleanupUnknown:session.stopRequired=true
    session.retire()
  except CatchableError:session.retire()

proc advanceDelivery*(session:var LinkedDeliveryOwner; owner:var JournalOwner;
                      wall,mono:int64; cancel:cint = -1):bool =
  if not session.active():return true
  var admissionStarted=false
  var settling=false
  let phone=session.slot.channel==phoneChannel
  try:
    let raw=session.child.receiveStep(session.deadlineAt,
      if phone:PhoneWireLimit else:NotificationWireLimit)
    if raw.isNone:return false
    if session.phase==deliveryReady:
      let ready=if phone:decodeReady(raw.get(),session.phone)
        else:
          let state=decodeReadiness(raw.get())
          state==providerReady or (state==dndActive and session.desktop.allowDnd)
      if not ready or not session.verified.current(wall,mono):
        session.retire()
        return true
      let record=session.verified.link
      let observed=session.verified.observation
      admissionStarted=true
      session.claim=owner.claimLinked(record.identity,record.revision,record.accountGeneration,
        observed.digest,observed.epoch,wall,session.slot,session.control,phone,true)
      if session.claim.isNone:
        session.retire()
        return true
      # Even a failed/partial permit write is ambiguous after reservation.
      if phone:
        session.child.send(encodePermit(session.phone),
          min(session.deadlineAt,deadlineAfter(250)),cancel,PhoneWireLimit)
      else:
        session.child.send(encodeNotification(session.desktop),
          min(session.deadlineAt,deadlineAfter(250)),cancel,NotificationWireLimit)
      session.phase=deliveryReceipt
      return false
    var event:ReceiptEvent
    var retryAt=0'i64
    if phone:
      let receipt=decodeReceipt(raw.get(),session.phone)
      case receipt.outcome
      of phoneAccepted:event=providerAccepted
      of phoneRejected:event=providerRejected
      of phoneUnknown:event=providerUnknown
      of phoneNotSent:event=provenNotSent
      of phoneDeferred:
        let retry=wall+int64(receipt.retrySeconds)
        if retry<session.slot.expiresAt:
          event=providerDeferred
          retryAt=retry
        else:event=providerRejected
    else:
      let receipt=decodeNotificationReceipt(raw.get())
      if not matches(receipt,session.desktop):
        raise newException(ValueError,"linked notification receipt mismatch")
      case receipt.outcome
      of notificationAccepted:event=providerAccepted
      of notificationNotSent:event=provenNotSent
      of notificationUnknown:event=providerUnknown
    settling=true
    owner.settleLinked(session.claim.get(),event,wall,retryAt)
    session.claim=none(LinkedClaim)
    session.soundEligible=not phone and event==providerAccepted and session.verified.link.settings.sound
  except CatchableError:
    if settling or (admissionStarted and session.claim.isNone):
      session.stopRequired=true
    else:session.unknown(owner,wall)
  session.retire()
  if session.stopRequired:session.soundEligible=false
  true
