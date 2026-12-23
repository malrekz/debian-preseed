## Isolated disposable guest only: this exact executable is its own worker.
## No network, service-manager, real home, credentials or desktop access.
import std/[os,strutils,options,times]
import posix
import ../../scripts/native/core/deadlines
import ../../scripts/native/calendar/[private_worker,schedule_wake]

if paramCount() == 2 and paramStr(1) == "--private-worker" and paramStr(2) == "network":
  var channel = adoptWorkerChannel()
  let raw = channel.receive(deadlineAfter(3000))
  case raw
  of "large":
    channel.send(repeat("x",8192),deadlineAfter(3000))
  of "wait":
    sleep(1500)
  else:
    channel.send(raw,deadlineAfter(3000))
  channel.close()
  quit(0)

if paramCount() != 2 or getuid() == 0 or getuid() != geteuid():quit(1)
let binary = paramStr(1)
let root = paramStr(2)
if not binary.isAbsolute or not root.isAbsolute or root.lastPathPart != "fixture-state":quit(1)

block:
  var worker = spawnWorker(binary,networkRole,root,root)
  let body = repeat("x",256*1024)
  worker.send(body,deadlineAfter(3000))
  doAssert worker.receive(deadlineAfter(3000)) == body
  let status = worker.stop()
  doAssert status.kind == workerOrderly and status.status == 0

block:
  var worker = spawnWorker(binary,networkRole,root,root)
  worker.send("large",deadlineAfter(3000))
  var rejected = false
  try:discard worker.receive(deadlineAfter(3000),limit=4096)
  except WorkerError as error:rejected = error.kind == workerInvalid
  doAssert rejected
  rejected = false
  try:discard worker.receive(deadlineAfter(3000))
  except WorkerError as error:rejected = error.kind == workerDisconnected
  doAssert rejected
  doAssert worker.stop().kind != workerUncertain

block:
  var worker = spawnWorker(binary,networkRole,root,root)
  worker.send("wait",deadlineAfter(3000))
  var expired = false
  try:discard worker.receive(deadlineAfter(50))
  except WorkerError as error:expired = error.kind == workerDeadline
  doAssert expired
  let status = worker.stop()
  doAssert status.kind == workerForced and status.status == 137

# A large response spans multiple coordinator turns; EOF is not success.
block:
  var worker=spawnWorker(binary,networkRole,root,root)
  let body=repeat("y",256*1024)
  worker.send(body,deadlineAfter(3000))
  var wake=openScheduleWake()
  wake.arm(none(int64))
  var cancel:array[2,cint]
  doAssert pipe(cancel)==0
  defer:
    for fd in cancel:discard posix.close(fd)
  let deadline=deadlineAfter(3000)
  var received:Option[string]
  var turns=0
  while received.isNone:
    # The ordinary absolute timer and worker readiness share this loop.
    wake.arm(some(getTime().toUnix()+3))
    let reasons=wake.wait(-1,cancel[0],worker=worker.responseDescriptor())
    doAssert workerWake in reasons
    received=worker.receiveStep(deadline)
    inc turns
  doAssert turns>=5 and received.get()==body
  doAssert worker.stop().kind==workerOrderly

block:
  var worker=spawnWorker(binary,networkRole,root,root)
  worker.send("large",deadlineAfter(3000))
  let deadline=deadlineAfter(3000)
  var rejected=false
  while not rejected:
    try:discard worker.receiveStep(deadline,limit=4096)
    except WorkerError as error:
      doAssert error.kind==workerInvalid
      rejected=true
    if not rejected:sleep(1)
  doAssert worker.stop().kind!=workerUncertain

block:
  var worker=spawnWorker(binary,networkRole,root,root)
  worker.send("wait",deadlineAfter(3000))
  doAssert worker.receiveStep(deadlineAfter(50)).isNone
  sleep(60)
  var expired=false
  try:discard worker.receiveStep(monotonicMillis())
  except WorkerError as error:expired=error.kind==workerDeadline
  doAssert expired
  doAssert worker.stop().kind!=workerUncertain
