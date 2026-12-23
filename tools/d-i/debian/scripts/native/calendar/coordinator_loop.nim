## Single-owner local coordinator loop. Activation must supply an already
## verified, exclusively opened native journal and adopted service socket.
## No state initialization or service start.
import std/[options,times]
import ../core/deadlines
import ../session/account
import ./[local_time,journal_store,local_runtime,local_ui,ui_endpoint,
           ui_dispatch,notification_exchange,private_worker,schedule_wake,sound_owner,readiness_owner,remote_ui,linked_runtime]

const ProviderHealthMillis* = 30000'i64
type
  ClockSample* = object
    wall*,mono*:int64 # seconds since epoch; monotonic milliseconds
  CoordinatorExit* = enum coordinatorStopped,coordinatorRecoveryRequired

{.emit: """
#include <errno.h>
#include <poll.h>
static int lc_coordinator_cancelled(int fd) {
    if (fd < 0) return 1;
    struct pollfd p = {fd,POLLIN,0};
    int n;
    do { n = poll(&p,1,0); } while (n < 0 && errno == EINTR);
    return n != 0;
}
""".}
proc cancelledRaw(fd:cint):cint {.importc:"lc_coordinator_cancelled",nodecl.}

proc wallNow():int64 =
  result=getTime().toUnix()
  if result notin 0'i64..MaxEpoch:raise newException(IOError,"calendar clock outside horizon")

proc sampleClock():ClockSample =
  result=ClockSample(wall:wallNow(),mono:monotonicMillis())

proc discontinuity*(before,after:ClockSample):bool =
  ## CLOCK_MONOTONIC excludes suspend; comparison also covers clock changes
  ## between timerfd arm/wait calls. Allow second quantization and jitter.
  if before.wall notin 0'i64..MaxEpoch or after.wall notin 0'i64..MaxEpoch or
      before.mono<0 or after.mono<before.mono:return true
  let elapsed=after.mono-before.mono
  let wallDelta=after.wall-before.wall
  abs(wallDelta-elapsed div 1000)>2

proc plannedWake*(due:Option[int64]; healthAt:Option[int64];
                  clock:ClockSample):Option[int64] =
  if clock.wall notin 0'i64..MaxEpoch or clock.mono<0:
    raise newException(ValueError,"invalid calendar clock")
  result=due
  if healthAt.isSome:
    let at=healthAt.get()
    if at<0:raise newException(ValueError,"invalid provider health deadline")
    let remaining=max(0'i64,at-clock.mono)
    # Round up: the bounded monotonic health deadline must not cause a
    # tight realtime wake loop just before it is reached.
    let seconds=remaining div 1000 + int64(remaining mod 1000 != 0)
    let target=clock.wall+min(seconds,MaxEpoch-clock.wall)
    if result.isNone or target<result.get():result=some(target)

proc runLoop(owner:var JournalOwner; listener:var UiListener;
             account:DesktopAccount; trustedNotifier,trustedSound,trustedNetwork,trustedPhone,trustedCalix:string;
             cancel:cint; sound:var SoundOwner; watcher:var ReadinessOwner;
             remote:var RemoteUiOwner; linked,localLinked:var LinkedRuntime):CoordinatorExit =
  ## One serial state writer. The service boundary must authenticate the
  ## account, fixed executable and cancel FD before calling this entry.
  ## A turn services at most one UI command and one due notification;
  ## blocked providers are parked and revisited only on bounded health wakes.
  if cancel<0:return coordinatorRecoveryRequired
  try:
    if cancelledRaw(cancel)!=0:return coordinatorStopped
    discard owner.recoverJournal()
    var index:LocalIndex
    index.rebuild(owner)
    var catalog:LocalUiCatalog
    var wake=openScheduleWake()
    var healthAt:Option[int64]
    var prior=sampleClock()
    while true:
      if cancelledRaw(cancel)!=0:return coordinatorStopped
      account.assertSessionOpen()
      let clock=sampleClock()
      if discontinuity(prior,clock):
        index.rebuild(owner)
        healthAt=none(int64)
        linked.invalidateClock(owner,clock.wall,clock.mono)
        localLinked.invalidateClock(owner,clock.wall,clock.mono)
      prior=clock
      localLinked.synchronize(owner,clock.mono,trustedPhone.len>0,localOnly=true)
      discard localLinked.beginLocal(owner,trustedNotifier,trustedPhone,account.home,account.runtime,clock.wall,clock.mono,cancel,trustedCalix)
      if localLinked.stopRequired:return coordinatorRecoveryRequired
      if trustedNetwork.len>0:
        linked.synchronize(owner,clock.mono,trustedPhone.len>0)
        discard linked.beginRead(trustedNetwork,account.home,account.runtime,clock.wall,clock.mono,cancel)
        if linked.stopRequired:return coordinatorRecoveryRequired
      if index.parkedCount()==0:healthAt=none(int64)
      elif healthAt.isNone:healthAt=some(clock.mono+ProviderHealthMillis)
      if watcher.ensure(index.parkedCount()>0,clock.mono,trustedNotifier,account.home,account.runtime)==readinessCleanupUnknown:
        return coordinatorRecoveryRequired
      let audioAt=sound.deadline()
      var monotonicWake=healthAt
      if audioAt.isSome and (monotonicWake.isNone or audioAt.get()<monotonicWake.get()):
        monotonicWake=audioAt
      let watchAt=watcher.deadline(index.parkedCount()>0,clock.mono)
      if watchAt.isSome and (monotonicWake.isNone or watchAt.get()<monotonicWake.get()):
        monotonicWake=watchAt
      let remoteAt=remote.deadline()
      if remoteAt.isSome and (monotonicWake.isNone or remoteAt.get()<monotonicWake.get()):
        monotonicWake=remoteAt
      let linkedAt=linked.deadline()
      if linkedAt.isSome and (monotonicWake.isNone or linkedAt.get()<monotonicWake.get()):
        monotonicWake=linkedAt
      let localLinkedAt=localLinked.deadline()
      if localLinkedAt.isSome and (monotonicWake.isNone or localLinkedAt.get()<monotonicWake.get()):
        monotonicWake=localLinkedAt
      wake.arm(plannedWake(index.nextDeadline(),monotonicWake,clock))
      let reasons=wake.wait(listener.descriptor(),cancel,sound.descriptor(),watcher.descriptor(),
        remote.responseDescriptor(),linked.responseDescriptor(),localLinked.responseDescriptor())
      if shutdownWake in reasons or cancelledRaw(cancel)!=0:return coordinatorStopped
      let awake=sampleClock()
      if readinessWake in reasons or
          (watcher.descriptor()>=0 and watcher.deadline(true,awake.mono).get()<=awake.mono):
        let observed=watcher.retire(readinessWake in reasons,awake.mono)
        if observed==readinessCleanupUnknown:return coordinatorRecoveryRequired
        if observed==readinessChangedHint:
          index.readinessChanged(owner)
          healthAt=none(int64)
      if childWake in reasons:
        if sound.retire(soundCompleted)==soundCleanupUncertain:return coordinatorRecoveryRequired
      elif sound.deadline().isSome and awake.mono>=sound.deadline().get():
        if sound.retire(soundTimedOut)==soundCleanupUncertain:return coordinatorRecoveryRequired
      if clockChangedWake in reasons or discontinuity(prior,awake):
        index.rebuild(owner)
        healthAt=none(int64)
        linked.invalidateClock(owner,awake.wall,awake.mono)
        localLinked.invalidateClock(owner,awake.wall,awake.mono)
      prior=awake
      if remote.active() and (workerWake in reasons or
          (remote.deadline().isSome and remote.deadline().get()<=awake.mono)):
        discard remote.advanceRemote(owner,cancel)
        if remote.needsStop():return coordinatorRecoveryRequired
      if cancelledRaw(cancel)!=0:return coordinatorStopped
      if controlWake in reasons:
        let turn=serveUi(listener,catalog,remote,owner,index,trustedNetwork,account.home,
          account.runtime,cancel,wallNow,trustedCalix=trustedCalix)
        if turn.stopRequired:return coordinatorRecoveryRequired
      if cancelledRaw(cancel)!=0:return coordinatorStopped
      account.assertSessionOpen()
      let current=sampleClock()
      if discontinuity(prior,current):
        index.rebuild(owner)
        healthAt=none(int64)
        linked.invalidateClock(owner,current.wall,current.mono)
        localLinked.invalidateClock(owner,current.wall,current.mono)
      prior=current
      if localLinked.stopRequired:return coordinatorRecoveryRequired
      if localLinked.active() and (localLinkedWake in reasons or
          (localLinked.deadline().isSome and localLinked.deadline().get()<=current.mono)):
        localLinked.advanceLinked(owner,trustedNotifier,trustedPhone,account.home,account.runtime,
          current.wall,current.mono,cancel)
        if localLinked.stopRequired:return coordinatorRecoveryRequired
        if localLinked.soundEligible and cancelledRaw(cancel)==0:
          account.assertSessionOpen()
          if sound.offer(trustedSound,account.home,account.runtime,cancel)==soundCleanupUncertain:
            return coordinatorRecoveryRequired
      if linked.stopRequired:return coordinatorRecoveryRequired
      if linked.active() and (linkedWake in reasons or
          (linked.deadline().isSome and linked.deadline().get()<=current.mono)):
        linked.advanceLinked(owner,trustedNotifier,trustedPhone,account.home,account.runtime,
          current.wall,current.mono,cancel)
        if linked.stopRequired:return coordinatorRecoveryRequired
        if linked.soundEligible and cancelledRaw(cancel)==0:
          account.assertSessionOpen()
          if sound.offer(trustedSound,account.home,account.runtime,cancel)==soundCleanupUncertain:
            return coordinatorRecoveryRequired
      if healthAt.isSome and current.mono>=healthAt.get():
        index.readinessChanged(owner)
        healthAt=none(int64)
      let ready=index.takeReady(current.wall,1)
      if ready.len==0:continue
      # Start only an exact executable chosen by the trusted service owner.
      # No child, process role or environment selection is exposed to IPC.
      var child:PrivateWorker
      try:
        child=spawnWorker(trustedNotifier,localNotificationRole,account.home,account.runtime)
      except WorkerError as error:
        if error.kind==workerCleanupUnknown:return coordinatorRecoveryRequired
        index.park(ready[0].id)
        continue
      let exchange=exchangeNotification(index,owner,child,ready[0],
        current.wall,deadlineAfter(20000),cancel,wallNow)
      if exchange.stopRequired:return coordinatorRecoveryRequired
      # Sound is advisory and independent of the durable delivery outcome.
      # Only a newly accepted notification can offer it; never replay it.
      if exchange.soundEligible and cancelledRaw(cancel)==0:
        account.assertSessionOpen()
        if sound.offer(trustedSound,account.home,account.runtime,cancel)==soundCleanupUncertain:
          return coordinatorRecoveryRequired
  except CatchableError:
    return coordinatorRecoveryRequired

proc runLocalCoordinator*(owner:var JournalOwner; listener:var UiListener;
                          account:DesktopAccount; trustedNotifier,trustedSound:string;
                          cancel:cint; trustedNetwork:string = ""; trustedPhone:string = ""; trustedCalix:string = ""):CoordinatorExit =
  var sound:SoundOwner
  var watcher:ReadinessOwner
  var remote:RemoteUiOwner
  var linked,localLinked:LinkedRuntime
  try:
    result=runLoop(owner,listener,account,trustedNotifier,trustedSound,trustedNetwork,trustedPhone,trustedCalix,
      cancel,sound,watcher,remote,linked,localLinked)
  finally:
    try:localLinked.abortLinked(owner,wallNow())
    except CatchableError:result=coordinatorRecoveryRequired
    if localLinked.stopRequired:result=coordinatorRecoveryRequired
    try:linked.abortLinked(owner,wallNow())
    except CatchableError:result=coordinatorRecoveryRequired
    if linked.stopRequired:result=coordinatorRecoveryRequired
    remote.abortRemote(owner)
    if remote.needsStop():result=coordinatorRecoveryRequired
    if watcher.retire(false,0)==readinessCleanupUnknown:
      result=coordinatorRecoveryRequired
    if sound.retire(soundStopped)==soundCleanupUncertain:
      result=coordinatorRecoveryRequired
