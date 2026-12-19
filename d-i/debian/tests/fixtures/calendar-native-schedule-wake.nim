## Isolated timerfd/pipe fixture. Never alter realtime or host services.
import std/options
import posix
import ../../scripts/native/calendar/schedule_wake

block:
  var control,cancel:array[2,cint]
  doAssert pipe(control)==0
  defer:
    for fd in control:discard posix.close(fd)
  doAssert pipe(cancel)==0
  defer:
    for fd in cancel:discard posix.close(fd)
  var wake = openScheduleWake()
  # Absolute epoch 1 is already due in the fixture; no clock changes needed.
  wake.arm(some(1'i64))
  doAssert dueWake in wake.wait(control[0],cancel[0])
  wake.arm(none(int64))
  var value:char = 'x'
  doAssert posix.write(control[1],addr value,1)==1
  doAssert wake.wait(control[0],cancel[0])=={controlWake}
  doAssert posix.read(control[0],addr value,1)==1
  wake.arm(some(1'i64))
  doAssert posix.write(cancel[1],addr value,1)==1
  doAssert wake.wait(control[0],cancel[0])=={shutdownWake}
  wake.close()

block:
  var cancel,child,watcher:array[2,cint]
  doAssert pipe(cancel)==0 and pipe(child)==0 and pipe(watcher)==0
  defer:
    for fd in cancel:discard posix.close(fd)
    for fd in child:discard posix.close(fd)
    for fd in watcher:discard posix.close(fd)
  var wake=openScheduleWake()
  wake.arm(none(int64))
  var value:char='x'
  doAssert posix.write(child[1],addr value,1)==1
  doAssert posix.write(watcher[1],addr value,1)==1
  doAssert wake.wait(-1,cancel[0],child[0],watcher[0])=={childWake,readinessWake}
  doAssert posix.write(cancel[1],addr value,1)==1
  doAssert wake.wait(-1,cancel[0],child[0],watcher[0])=={shutdownWake}

block:
  var cancel,worker:array[2,cint]
  doAssert pipe(cancel)==0 and pipe(worker)==0
  defer:
    for fd in cancel:discard posix.close(fd)
    for fd in worker:discard posix.close(fd)
  var wake=openScheduleWake()
  wake.arm(none(int64))
  var value:char='x'
  doAssert posix.write(worker[1],addr value,1)==1
  doAssert wake.wait(-1,cancel[0],worker=worker[0])=={workerWake}
  doAssert posix.write(cancel[1],addr value,1)==1
  doAssert wake.wait(-1,cancel[0],worker=worker[0])=={shutdownWake}

block:
  var cancel,remote,local:array[2,cint]
  doAssert pipe(cancel)==0 and pipe(remote)==0 and pipe(local)==0
  defer:
    for fd in cancel:discard posix.close(fd)
    for fd in remote:discard posix.close(fd)
    for fd in local:discard posix.close(fd)
  var wake=openScheduleWake()
  wake.arm(none(int64))
  var value:char='x'
  doAssert posix.write(remote[1],addr value,1)==1
  doAssert posix.write(local[1],addr value,1)==1
  doAssert wake.wait(-1,cancel[0],linked=remote[0],localLinked=local[0])=={linkedWake,localLinkedWake}
  doAssert posix.write(cancel[1],addr value,1)==1
  doAssert wake.wait(-1,cancel[0],linked=remote[0],localLinked=local[0])=={shutdownWake}
