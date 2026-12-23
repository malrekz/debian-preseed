## Pure decision layer for the durable state owner.
## The caller must commit every returned fence before crossing an I/O boundary.
## No transport or storage code is allowed to bypass these transitions.
import ./identity

type
  OperationPhase* = enum
    prepared, dispatching, remoteRejected, remoteAcknowledged, reconciling,
    committed, operationUnknown
  OperationEvent* = enum
    abandonPrepared, beginDispatch, rejectRemote, acknowledgeRemote,
    loseRemoteOutcome, beginReconciliation, finishReconciliation
  RecoveryAction* = enum
    noRecovery, abandonOrReviewPrepared, quarantineUnknown, reconcileLocally
  ReceiptState* = enum
    pending, reserved, accepted, deferred, rejected, notSent, outcomeUnknown
  ReceiptEvent* = enum
    claimSlot, providerAccepted, providerRejected, provenNotSent,
    providerUnknown, providerDeferred, deferSlot, reopenDeferred
  Freshness* = enum standalone, verifiedCurrent, staleOrUnverified
  DeliveryAdmission* = object
    lifecycle*: ReminderLifecycle
    preference*: ChannelPreference
    control*: ReminderControl
    expectedPreference*, expectedControl*: Revision
    expectedGeneration*: Generation
    channel*: Channel
    freshness*: Freshness
    remoteEffectUnresolved*: bool
    destinationCurrent*: bool
    dndAllows*: bool
    slotEligible*: bool
    previous*: ReceiptState

proc invalidTransition() {.noreturn.} =
  raise newException(ValueError, "invalid calendar effect transition")

proc transition*(phase: OperationPhase; event: OperationEvent): OperationPhase =
  case phase
  of prepared:
    case event
    of abandonPrepared: return remoteRejected
    of beginDispatch: return dispatching
    else: invalidTransition()
  of dispatching:
    case event
    of rejectRemote: return remoteRejected
    of acknowledgeRemote: return remoteAcknowledged
    of loseRemoteOutcome: return operationUnknown
    else: invalidTransition()
  of remoteAcknowledged:
    if event == beginReconciliation: return reconciling
    invalidTransition()
  of reconciling:
    if event == finishReconciliation: return committed
    invalidTransition()
  of remoteRejected, committed, operationUnknown:
    invalidTransition()

proc recoverOperation*(phase: OperationPhase): tuple[phase: OperationPhase, action: RecoveryAction] =
  case phase
  of prepared: (prepared, abandonOrReviewPrepared)
  of dispatching, operationUnknown: (operationUnknown, quarantineUnknown)
  of remoteAcknowledged, reconciling: (reconciling, reconcileLocally)
  of remoteRejected, committed: (phase, noRecovery)

proc mayRetry*(state: ReceiptState): bool =
  # Provider rejection may be permanent; its status must not itself permit
  # another attempt. Only positive proof of no send is retryable.
  state in {pending, notSent}

proc transition*(state: ReceiptState; event: ReceiptEvent): ReceiptState =
  case state
  of pending, notSent:
    case event
    of claimSlot: return reserved
    of deferSlot: return deferred
    else: invalidTransition()
  of reserved:
    case event
    of providerAccepted: return accepted
    of providerRejected: return rejected
    # Only a definitive provider deferral (for example an explicit 429).
    # Ambiguous transport failures must use providerUnknown instead.
    of providerDeferred: return deferred
    of provenNotSent: return notSent
    of providerUnknown: return outcomeUnknown
    else: invalidTransition()
  of deferred:
    if event == reopenDeferred: return pending
    invalidTransition()
  of accepted, rejected, outcomeUnknown:
    invalidTransition()

proc recoverReceipt*(state: ReceiptState): ReceiptState =
  # A process death after reservation is not proof of no provider effect.
  if state == reserved: outcomeUnknown else: state

proc canClaim*(admission: DeliveryAdmission): bool =
  if not eligible(admission.lifecycle, admission.preference, admission.control) or
      int64(admission.preference.revision) != int64(admission.expectedPreference) or
      int64(admission.control.revision) != int64(admission.expectedControl) or
      int64(admission.preference.generation) != int64(admission.expectedGeneration) or
      not admission.slotEligible or not mayRetry(admission.previous) or
      admission.remoteEffectUnresolved:
    return false
  if admission.freshness == staleOrUnverified:
    return false
  case admission.channel
  of desktopChannel:
    return admission.dndAllows
  of phoneChannel:
    # Standalone local reminders must not authorize remote delivery.
    return admission.freshness == verifiedCurrent and admission.destinationCurrent
