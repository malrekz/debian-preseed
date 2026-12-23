## Coordinator side of one private worker transaction. The state owner does
## not link libcurl, libical, wallet or GTK. The worker's exact installed
## path/role, preflight command and session are selected by its caller.
import std/options
import ../core/deadlines
import ./[identity, effects, journal, journal_store, mutation_contract,
          mutation_wire, coordinator_effects, private_worker, network_wire,dav_protocol]

type
  MutationExpectation* = object
    id*:OperationId
    identity*:RemoteIdentity
    accountGeneration*:Generation
    action*:MutationAction
    expectedEtag*:string
    expectedBodyDigest*:Option[string]
  ExchangeDiagnostic* = enum exchangeOk,invalidPreflight,admissionFailed,
    exchangeInterrupted,invalidReceipt,localRecoveryPending,cleanupUncertain
  MutationExchange* = object
    phase*:Option[OperationPhase]
    preflightOutcome*:Option[DavOutcome]
    diagnostic*:ExchangeDiagnostic
    workerExit*:WorkerExit
    stopRequired*:bool
  MutationStage = enum mutationIdle,waitingReady,waitingReceipt,mutationFinished
  MutationSession* = object
    ## One coordinator-owned exchange. The move-only child and correlation
    ## state cannot be detached or reused between operations.
    worker:PrivateWorker
    stage:MutationStage
    expected:MutationExpectation
    plan:LinkPlan
    linkRevision,expectedRevision:Revision
    deadlineAt:int64
    permit:Option[DispatchPermit]
    networkRequest:Option[NetworkRequest]
    admissionStarted:bool
    outcome:MutationExchange

proc matchesExpected(descriptor:MutationDescriptor; expected:MutationExpectation):bool =
  string(descriptor.id) == string(expected.id) and
    string(nonRecurringOccurrence(descriptor.identity)) ==
      string(nonRecurringOccurrence(expected.identity)) and
    int64(descriptor.accountGeneration) == int64(expected.accountGeneration) and
    descriptor.action == expected.action and descriptor.expectedEtag == expected.expectedEtag and
    (expected.expectedBodyDigest.isNone or
      expected.expectedBodyDigest.get() == descriptor.bodyDigest)

proc startMutation*(worker:var PrivateWorker; expected:MutationExpectation;
                    plan:LinkPlan; linkRevision,expectedRevision:Revision;
                    deadline:int64):MutationSession =
  ## The caller has sent the typed preflight command. Transfer ownership of
  ## the exact child; no journal mutation occurs before a correlated Ready.
  result.expected=expected
  result.plan=plan
  result.linkRevision=linkRevision
  result.expectedRevision=expectedRevision
  result.deadlineAt=deadline
  result.stage=waitingReady
  result.outcome.diagnostic=invalidPreflight
  result.worker=move(worker)

proc startNetworkMutation*(worker:var PrivateWorker; command:NetworkRequest;
                           plan:LinkPlan; linkRevision,expectedRevision:Revision;
                           deadline:int64):MutationSession =
  ## Bind the exact typed request to the worker before consuming any
  ## readiness. Only this variant admits typed preflight failures.
  command.validate()
  if command.action!=mutationQuery:
    raise newException(ValueError,"invalid calendar mutation admission")
  result=startMutation(worker,MutationExpectation(id:command.id,
    identity:command.targetIdentity(),accountGeneration:command.accountGeneration,
    action:command.mutation,expectedEtag:command.etag),plan,linkRevision,
    expectedRevision,deadline)
  result.networkRequest=some(command)

proc active*(session:var MutationSession):bool =
  session.stage in {waitingReady,waitingReceipt}

proc responseDescriptor*(session:var MutationSession):cint =
  if session.active():session.worker.responseDescriptor() else: -1

proc deadline*(session:var MutationSession):Option[int64] =
  if session.active():some(session.deadlineAt) else:none(int64)

proc mutationResult*(session:var MutationSession):MutationExchange =
  if session.stage!=mutationFinished:
    raise newException(ValueError,"calendar mutation is not finished")
  session.outcome

proc retire(session:var MutationSession) =
  session.outcome.workerExit=session.worker.stop()
  if session.outcome.workerExit.kind==workerUncertain:
    session.outcome.diagnostic=cleanupUncertain
    session.outcome.stopRequired=true
  session.stage=mutationFinished

proc recoverFailure(session:var MutationSession; owner:var JournalOwner) =
  # No automatic replay. Retain acknowledgement if it has already committed.
  # A permit may have reached the worker even if its send failed.
  if session.admissionStarted:
    try:
      let record=owner.operationRecord(session.expected.id)
      if record.isSome:
        if session.permit.isSome and record.get().phase==dispatching:
          let granted=session.permit.get()
          session.outcome.phase=some(owner.recordReceipt(granted,
            receiptFor(granted,mutationUnknown,0)))
        else:
          session.outcome.phase=some(record.get().phase)
        if session.outcome.phase.get() in {prepared,dispatching,remoteAcknowledged,reconciling}:
          session.outcome.diagnostic=localRecoveryPending
          # A partial admission or reconciliation still needs authoritative
          # recovery. Do not continue another writer turn over this state.
          session.outcome.stopRequired=true
    except CatchableError:
      session.outcome.diagnostic=localRecoveryPending
      session.outcome.stopRequired=true

proc abortMutation*(session:var MutationSession; owner:var JournalOwner) =
  ## On shutdown, clock/deadline failure or cancellation, settle the durable
  ## fence before dropping the child. Always call explicitly while active;
  ## destruction alone cannot recover a journal. Repeated abort is harmless.
  if not session.active():return
  try:session.recoverFailure(owner)
  finally:session.retire()

proc consume(session:var MutationSession; owner:var JournalOwner; raw:string;
             cancel:cint; boundedSend:bool) =
  case session.stage
  of waitingReady:
    var ready:MutationDescriptor
    try:ready=decodeReady(raw)
    except CatchableError:
      if session.networkRequest.isNone:raise
      let failure=decodeNetworkReply(raw,session.networkRequest.get())
      # A valid typed rejection is never a permit or a remote receipt.
      if failure.outcome==davSuccess:fail(badJournal)
      session.outcome.preflightOutcome=some(failure.outcome)
      session.retire()
      return
    if not matchesExpected(ready,session.expected):fail(badJournal)
    session.outcome.diagnostic=admissionFailed
    # A previous operation ID cannot be reported as a successful fresh
    # intent. Explicit recovery uses the original ID, not another dispatch.
    if owner.operationRecord(session.expected.id).isSome or
        owner.nonRemoteCommandCommitted(session.expected.id):fail(revisionConflict)
    session.admissionStarted=true
    # The serial state owner can service unrelated local reminders while
    # the network worker is running. Rebase only the global CAS; the
    # admitted link revision, scope fences and receipt exclusion remain
    # mandatory in prepareOperation. Sequential compatibility stays strict.
    let expected=if session.networkRequest.isSome:owner.ownerRevision()
      else:session.expectedRevision
    let granted=owner.issuePermit(ready,session.plan,session.linkRevision,expected)
    session.permit=some(granted)
    session.outcome.diagnostic=exchangeInterrupted
    # In a poll-driven coordinator, bound permit backpressure separately
    # from the overall network deadline. No partial send is ever retried.
    let sendAt=if boundedSend:min(session.deadlineAt,deadlineAfter(250))
      else:session.deadlineAt
    session.worker.send(encodePermit(granted),sendAt,cancel,MutationWireLimit)
    session.stage=waitingReceipt
  of waitingReceipt:
    session.outcome.diagnostic=invalidReceipt
    let granted=session.permit.get()
    let receipt=decodeReceipt(raw)
    if not validates(receipt,granted):fail(badJournal)
    session.outcome.diagnostic=localRecoveryPending
    session.outcome.phase=some(owner.recordReceipt(granted,receipt))
    session.outcome.diagnostic=exchangeOk
    session.retire()
  else:raise newException(ValueError,"inactive calendar mutation")

proc advanceMutation*(session:var MutationSession; owner:var JournalOwner;
                      cancel:cint = -1):bool =
  ## At most one bounded response slice and one state transition. The caller
  ## polls responseDescriptor, arms deadline(), gives shutdown precedence
  ## over response readiness, and explicitly aborts on shutdown. Call on
  ## either response readiness or expiry; no spinning while pending.
  if not session.active():return session.stage==mutationFinished
  try:
    let raw=session.worker.receiveStep(session.deadlineAt,MutationWireLimit)
    if raw.isSome:session.consume(owner,raw.get(),cancel,true)
  except CatchableError:
    session.abortMutation(owner)
  session.stage==mutationFinished

proc exchangeMutation*(owner:var JournalOwner; worker:var PrivateWorker;
                       expected:MutationExpectation; plan:LinkPlan;
                       linkRevision,expectedRevision:Revision;
                       deadline:int64; cancel:cint = -1):MutationExchange =
  ## Compatibility entry for isolated sequential callers. Both exchange
  ## styles share the same admission, receipt, recovery and teardown path.
  ## The installed event loop must use advanceMutation rather than this.
  var session=startMutation(worker,expected,plan,linkRevision,expectedRevision,deadline)
  try:
    while session.active():
      let raw=session.worker.receive(deadline,cancel,MutationWireLimit)
      session.consume(owner,raw,cancel,false)
  except CatchableError:
    session.abortMutation(owner)
  result=session.mutationResult()
