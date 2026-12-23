## Coordinator half of the notification effect. No GIO, notification calls,
## sound execution, credentials or network. A fixed caller starts the child.
import std/options
import "../labwc-appearance/sha256_identity"
import ./[journal,journal_store,local_runtime,local_time,private_worker,notification_wire]

type
  LocalExchange* = object
    outcome*:Option[LocalOutcome]
    workerExit*:WorkerExit
    stopRequired*:bool
    soundEligible*:bool

proc commandFor(dispatch:LocalDispatch):NotificationCommand =
  NotificationCommand(token:sha256Hex(string(dispatch.key)),revision:dispatch.revision,
    title:dispatch.title,body:dispatch.body,urgency:dispatch.urgency,allowDnd:dispatch.allowDnd)

proc exchangeNotification*(index:var LocalIndex; owner:var JournalOwner;
                           child:var PrivateWorker; ready:LocalReady;
                           now:int64; deadline:int64; cancel:cint = -1; sampleWall:proc():int64 = nil):LocalExchange =
  ## One serial state owner. A service caller supplies a fresh wall-clock
  ## sample after the readiness handshake and after the provider effect.
  ## Deterministic fixtures can use the supplied fixed time instead.
  if now notin 0'i64..MaxEpoch:raise newException(ValueError,"invalid scheduling sample")
  var dispatch:Option[LocalDispatch]
  var admissionStarted = false
  var settling = false
  try:
    let readiness = decodeReadiness(child.receive(deadline,cancel,NotificationWireLimit))
    let claimNow = if sampleWall==nil:now else:sampleWall()
    if claimNow notin 0'i64..MaxEpoch:raise newException(ValueError,"invalid scheduling sample")
    admissionStarted = true
    dispatch = index.admit(owner,ready,claimNow,readiness)
    if dispatch.isSome:
      let claimed = dispatch.get()
      let command = commandFor(claimed)
      child.send(encodeNotification(command),deadline,cancel,NotificationWireLimit)
      let reply = decodeNotificationReceipt(child.receive(deadline,cancel,NotificationWireLimit))
      if not matches(reply,command):raise newException(ValueError,"notification receipt mismatch")
      let outcome = case reply.outcome
        of notificationAccepted:localAccepted
        of notificationNotSent:localNotSent
        of notificationUnknown:localUnknown
      settling = true
      let settledNow = if sampleWall==nil:now else:sampleWall()
      if settledNow notin 0'i64..MaxEpoch:raise newException(ValueError,"invalid settlement sample")
      index.finish(owner,claimed,outcome,settledNow)
      result.outcome = some(outcome)
      result.soundEligible = outcome==localAccepted and claimed.sound
      if outcome==localNotSent:index.park(ready.id)
  except CatchableError:
    if dispatch.isSome and not settling:
      try:
        index.finish(owner,dispatch.get(),localUnknown,now)
        result.outcome = some(localUnknown)
      except CatchableError:
        result.stopRequired = true
    elif admissionStarted:
      # Reservation/publication or settlement may already be durable.
      # Stop and recover rather than guessing whether it committed.
      result.stopRequired = true
    else:
      index.park(ready.id)
  finally:
    result.workerExit = child.stop()
    if result.workerExit.kind==workerUncertain:result.stopRequired = true
    if result.stopRequired:result.soundEligible = false
