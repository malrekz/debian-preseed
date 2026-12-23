## Advisory sound lifecycle; the coordinator is the sole direct-child
## owner. No audio queue/backlog, journal mutation, D-Bus or arbitrary argv.
## Only a newly durably accepted notification may offer playback.
import std/options
import ../core/deadlines
import ./private_worker

const
  SoundPermit* = "calendar-sound:1"
  SoundMillis* = 15000'i64
type
  SoundOutcome* = enum soundIdle,soundPlaying,soundCoalesced,soundCompleted,
    soundFailed,soundTimedOut,soundStopped,soundCleanupUncertain
  SoundOwner* = object
    child:PrivateWorker
    until:int64
    last:SoundOutcome

proc descriptor*(owner:var SoundOwner):cint =
  owner.child.exitDescriptor()

proc deadline*(owner:var SoundOwner):Option[int64] =
  if owner.descriptor()>=0:some(owner.until) else:none(int64)

proc outcome*(owner:SoundOwner):SoundOutcome = owner.last

proc retire*(owner:var SoundOwner; reason:SoundOutcome):SoundOutcome =
  if owner.descriptor()<0:return owner.last
  let retired=owner.child.stop()
  owner.until=0
  owner.last=if retired.kind==workerUncertain:soundCleanupUncertain
    elif reason in {soundTimedOut,soundStopped}:reason
    elif retired.kind==workerOrderly and retired.status==0:soundCompleted
    else:soundFailed
  owner.last

proc offer*(owner:var SoundOwner; trustedExecutable,home,runtime:string;
            cancel:cint):SoundOutcome =
  ## Coalesce simultaneous alarms; never accumulate or replay sound work.
  ## Cancellation/transport uncertainty may suppress audio but must not
  ## alter the already-committed notification receipt.
  if owner.last==soundCleanupUncertain:return soundCleanupUncertain
  if owner.descriptor()>=0:return soundCoalesced
  try:
    owner.child=spawnWorker(trustedExecutable,localSoundRole,home,runtime)
    owner.until=deadlineAfter(int(SoundMillis))
    owner.child.send(SoundPermit,deadlineAfter(500),cancel,64)
    owner.last=soundPlaying
  except WorkerError as error:
    if error.kind==workerCleanupUnknown:
      owner.last=soundCleanupUncertain
    elif owner.descriptor()>=0:
      discard owner.retire(soundFailed)
    else:owner.last=soundFailed
  except CatchableError:
    if owner.descriptor()>=0:discard owner.retire(soundFailed)
    else:owner.last=soundFailed
  owner.last
