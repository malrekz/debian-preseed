## Advisory pidfd-owned Mako readiness watcher. No GIO, network, state
## writes or provider calls in the coordinator closure.
import std/options
import ../core/deadlines
import ./private_worker

const
  ReadinessWatchMillis* = 30000'i64
  ReadinessCooldownMillis* = 1000'i64
type
  ReadinessOwner* = object
    child:PrivateWorker
    until,retryAt:int64
  ReadinessResult* = enum readinessIdle,readinessChangedHint,readinessCleanupUnknown

proc descriptor*(owner:var ReadinessOwner):cint = owner.child.exitDescriptor()

proc deadline*(owner:var ReadinessOwner; parked:bool; now:int64):Option[int64] =
  if owner.descriptor()>=0:some(owner.until)
  elif parked and owner.retryAt>now:some(owner.retryAt)
  else:none(int64)

proc retire*(owner:var ReadinessOwner; observedExit:bool; now:int64):ReadinessResult =
  if owner.descriptor()<0:return readinessIdle
  let retired=owner.child.stop()
  owner.until=0
  if retired.kind==workerUncertain:return readinessCleanupUnknown
  if observedExit and retired.kind==workerOrderly and retired.status==0:
    owner.retryAt=now+ReadinessCooldownMillis
    return readinessChangedHint
  owner.retryAt=now+ReadinessWatchMillis
  readinessIdle

proc ensure*(owner:var ReadinessOwner; parked:bool; now:int64;
             executable,home,runtime:string):ReadinessResult =
  ## One watch only while useful. Failed children do not cause tight
  ## retry loops, and an event can rearm after a bounded coalescing interval.
  if not parked:
    if owner.descriptor()>=0:return owner.retire(false,now)
    owner.retryAt=0
    return readinessIdle
  if owner.descriptor()>=0 or now<owner.retryAt:return readinessIdle
  try:
    owner.child=spawnWorker(executable,localReadinessRole,home,runtime)
    owner.until=deadlineAfter(int(ReadinessWatchMillis))
  except WorkerError as error:
    if error.kind==workerCleanupUnknown:return readinessCleanupUnknown
    owner.retryAt=now+ReadinessWatchMillis
  readinessIdle
