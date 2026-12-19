## Poll-driven owner for typed, read-only network work. The coordinator
## selects the trusted executable and verified account roots. No wallet,
## curl, libical, GTK, raw HTTP or journal authority is linked here.
import std/options
import ../core/deadlines
import ./[private_worker,network_wire]

type
  NetworkReadState* = enum readIdle,readPending,readComplete,readInvalid,
    readTimedOut,readInterrupted,readCleanupUncertain
  NetworkReadResult* = object
    state*:NetworkReadState
    reply*:Option[NetworkReply]
    workerExit*:WorkerExit
    stopRequired*:bool
  NetworkReadSession* = object
    worker:PrivateWorker
    request:NetworkRequest
    deadlineAt:int64
    outcome:NetworkReadResult

proc active*(session:var NetworkReadSession):bool =
  session.outcome.state==readPending

proc responseDescriptor*(session:var NetworkReadSession):cint =
  if session.active():session.worker.responseDescriptor() else: -1

proc deadline*(session:var NetworkReadSession):Option[int64] =
  if session.active():some(session.deadlineAt) else:none(int64)

proc readResult*(session:var NetworkReadSession):NetworkReadResult =
  if session.outcome.state in {readIdle,readPending}:
    raise newException(ValueError,"calendar read not finished")
  session.outcome

proc retire(session:var NetworkReadSession; state:NetworkReadState) =
  session.outcome.workerExit=session.worker.stop()
  session.outcome.state=state
  if session.outcome.workerExit.kind==workerUncertain:
    session.outcome.state=readCleanupUncertain
    session.outcome.stopRequired=true
  if session.outcome.state!=readComplete:
    session.outcome.reply=none(NetworkReply)

proc abortRead*(session:var NetworkReadSession) =
  if session.active():session.retire(readInterrupted)

proc startRead*(session:var NetworkReadSession; trustedExecutable,home,runtime:string;
                request:NetworkRequest; deadline:int64; cancel:cint = -1):bool =
  ## One typed read per child. A busy or cleanup-fenced owner cannot admit
  ## another request; no fallback or automatic retry.
  if session.active() or session.outcome.stopRequired:return false
  session.outcome=NetworkReadResult(state:readPending)
  try:
    if request.action==mutationQuery:
      raise newException(ValueError,"mutation cannot use read owner")
    let raw=encodeNetworkRequest(request)
    session.request=request
    session.deadlineAt=deadline
    if remainingMillis(deadline)==0:
      session.retire(readTimedOut)
      return false
    session.worker=spawnWorker(trustedExecutable,networkRole,home,runtime)
    session.worker.send(raw,min(deadline,deadlineAfter(250)),cancel,NetworkRequestLimit)
    result=true
  except WorkerError as error:
    session.retire(if error.kind==workerDeadline:readTimedOut else:readInterrupted)
    if error.kind==workerCleanupUnknown:
      session.outcome.state=readCleanupUncertain
      session.outcome.stopRequired=true
  except CatchableError:
    session.retire(readInvalid)

proc advanceRead*(session:var NetworkReadSession):bool =
  ## Call only on response readiness or expiry. The scheduler gives
  ## cancellation precedence and calls abortRead before dropping this owner.
  ## Partial frames remain private, and only a fully correlated decoded reply
  ## can leave the worker boundary. No retry on EOF, malformed data or timeout.
  if not session.active():return session.outcome.state!=readIdle
  try:
    let raw=session.worker.receiveStep(session.deadlineAt,NetworkReplyLimit)
    if raw.isNone:return false
    session.outcome.reply=some(decodeNetworkReply(raw.get(),session.request))
    session.retire(readComplete)
  except WorkerError as error:
    session.retire(if error.kind==workerDeadline:readTimedOut else:readInterrupted)
  except CatchableError:
    session.retire(readInvalid)
  true
