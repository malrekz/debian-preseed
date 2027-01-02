## Single-owner private child transport. No credentials in arguments or
## environment; no user-controlled executable, service or process selection.
## A service owner supplies exact installed paths and verified account roots.
import std/[strutils,options]

{.compile: "private_worker.c".}
{.push importc,cdecl,header:"\"private_worker.h\"".}
proc lc_worker_spawn(path:cstring; argv,env:cstringArray; output:ptr pointer):cint
proc lc_worker_socket(handle:pointer):cint
proc lc_worker_pidfd(handle:pointer):cint
proc lc_worker_stop(handle:pointer; status:ptr cint):cint
proc lc_worker_adopt():cint
proc lc_worker_close_fd(fd:cint)
proc lc_frame_send(fd,pidfd,cancel:cint; data:cstring; length:csize_t; deadline:int64):cint
proc lc_frame_receive(fd,pidfd,cancel:cint; limit:csize_t; deadline:int64;
                      data:ptr cstring; length:ptr csize_t):cint
proc lc_worker_read_step(handle:pointer; limit:csize_t; deadline:int64;
                         data:ptr cstring; length:ptr csize_t):cint
proc lc_frame_free(data:cstring)
{.pop.}

type
  WorkerRole* = enum networkRole,localNotificationRole,phoneNotificationRole,credentialRole,localSoundRole,localReadinessRole,calixRole
  WorkerErrorKind* = enum workerInvalid,workerDeadline,workerCancelled,workerDisconnected,
    workerCleanupUnknown
  WorkerError* = object of CatchableError
    kind*:WorkerErrorKind
  WorkerExitKind* = enum workerOrderly,workerForced,workerUncertain
  WorkerExit* = object
    kind*:WorkerExitKind
    status*:int
  PrivateWorker* = object
    handle:pointer
    invalid,incrementalRead:bool
  InheritedChannel* = object
    handle:cint # FD + 1, zero closed
    invalid:bool

const
  PrivateFrameLimit* = 4*1024*1024
  PrivateRequestLimit* = 256*1024

proc fail(kind:WorkerErrorKind) {.noreturn.} =
  var error = newException(WorkerError,"private calendar worker " & $kind)
  error.kind = kind
  raise error

proc checkedPath(path:string) =
  if path.len notin 2..4096 or path[0] != '/' or path.endsWith("/"):fail(workerInvalid)
  for part in path[1..^1].split('/'):
    if part in ["",".",".."]:fail(workerInvalid)
    for ch in part:
      if ord(ch)<32 or ord(ch)==127:fail(workerInvalid)

proc roleToken(role:WorkerRole):string =
  case role
  of networkRole:"network"
  of localNotificationRole:"local-notification"
  of phoneNotificationRole:"phone-notification"
  of credentialRole:"credential"
  of localSoundRole:"local-sound"
  of localReadinessRole:"local-readiness"
  of calixRole:"calix-local"

proc workerEnvironment*(role:WorkerRole; home,runtime:string):seq[string] =
  ## These are independently verified account/runtime paths, never ambient
  ## HOME or a path received from the UI. No proxy, loader or TLS overrides.
  checkedPath(home)
  checkedPath(runtime)
  if ';' in runtime or ',' in runtime or '=' in runtime:fail(workerInvalid)
  result = @["PATH=/usr/bin:/bin","LC_ALL=C.UTF-8","HOME=" & home,
    "XDG_RUNTIME_DIR=" & runtime]
  if role in {networkRole,localNotificationRole,credentialRole,localReadinessRole}:
    result.add("DBUS_SESSION_BUS_ADDRESS=unix:path=" & runtime & "/bus")

proc exitDescriptor*(worker:var PrivateWorker):cint =
  ## Borrow the pinned exit descriptor only while the owner is alive.
  if worker.handle==nil:return -1
  lc_worker_pidfd(worker.handle)

proc responseDescriptor*(worker:var PrivateWorker):cint =
  ## Borrow the nonblocking response socket only while the owner is alive.
  ## Poll it for readable/HUP, not for successful delivery.
  if worker.handle==nil or worker.invalid:return -1
  lc_worker_socket(worker.handle)

proc stop*(worker:var PrivateWorker):WorkerExit =
  if worker.handle == nil:return WorkerExit(kind:workerOrderly,status:0)
  var status:cint = -1
  let rc = lc_worker_stop(worker.handle,addr status)
  worker.handle = nil
  worker.invalid = true
  worker.incrementalRead = false
  result = WorkerExit(kind:(if rc == 0:workerOrderly elif rc == 1:workerForced else:workerUncertain),
    status:int(status))

proc `=destroy`*(worker: PrivateWorker) {.raises: [].} =
  # Explicit stop() is required to observe cleanup status. The destructor is
  # bounded best effort; service-manager cgroup teardown is still mandatory.
  if worker.handle != nil:
    var status: cint = -1
    discard lc_worker_stop(worker.handle, addr status)
proc `=copy`*(dest: var PrivateWorker; source: PrivateWorker)
  {.error: "Private workers are move-only".}

proc close*(channel:var InheritedChannel) =
  if channel.handle > 0:lc_worker_close_fd(channel.handle-1)
  channel.handle = 0
  channel.invalid = true
proc `=destroy`*(channel: InheritedChannel) {.raises: [].} =
  if channel.handle > 0: lc_worker_close_fd(channel.handle - 1)
proc `=copy`*(dest: var InheritedChannel; source: InheritedChannel)
  {.error: "Inherited worker channels are move-only".}

proc spawnWorker*(trustedExecutable:string; role:WorkerRole;
                  verifiedHome,verifiedRuntime:string):PrivateWorker =
  ## Only the coordinator's fixed installed worker selection may invoke this.
  ## The fixture uses an isolated owned executable. This API is not an IPC
  ## method and does not by itself prove the installed executable's ownership.
  checkedPath(trustedExecutable)
  let argv = allocCStringArray(@[trustedExecutable,"--private-worker",roleToken(role)])
  defer:deallocCStringArray(argv)
  let env = allocCStringArray(workerEnvironment(role,verifiedHome,verifiedRuntime))
  defer:deallocCStringArray(env)
  let rc = lc_worker_spawn(trustedExecutable.cstring,argv,env,addr result.handle)
  if rc == -2:fail(workerCleanupUnknown)
  if rc != 0 or result.handle == nil:fail(workerInvalid)

proc descriptor*(channel:var InheritedChannel):cint =
  ## Borrow the admitted cancellation socket only during this channel's life.
  if channel.handle<=0 or channel.invalid:return -1
  channel.handle-1

proc adoptWorkerChannel*():InheritedChannel =
  let fd = lc_worker_adopt()
  if fd < 0:fail(workerInvalid)
  result.handle = fd+1

proc checkFrame(rc:cint) =
  case rc
  of 0:discard
  of -2:fail(workerDeadline)
  of -3:fail(workerCancelled)
  of -4:fail(workerDisconnected)
  else:fail(workerInvalid)

proc sendFrame(fd,pidfd,cancel:cint; raw:string; deadline:int64; limit:int) =
  if limit notin 1..PrivateFrameLimit or raw.len notin 1..limit:fail(workerInvalid)
  checkFrame(lc_frame_send(fd,pidfd,cancel,raw.cstring,csize_t(raw.len),deadline))

proc readFrame(fd,pidfd,cancel:cint; deadline:int64; limit:int):string =
  if limit notin 1..PrivateFrameLimit:fail(workerInvalid)
  var data:cstring
  var length:csize_t
  defer:lc_frame_free(data)
  checkFrame(lc_frame_receive(fd,pidfd,cancel,csize_t(limit),deadline,addr data,addr length))
  if data == nil or length == 0 or length > csize_t(limit):fail(workerInvalid)
  result = newString(int(length))
  copyMem(addr result[0],data,result.len)

proc send*(worker:var PrivateWorker; raw:string; deadline:int64;
           cancel:cint = -1; limit=PrivateRequestLimit) =
  if worker.handle == nil or worker.invalid:fail(workerDisconnected)
  try:
    sendFrame(lc_worker_socket(worker.handle),lc_worker_pidfd(worker.handle),cancel,raw,deadline,limit)
  except CatchableError:
    worker.invalid = true
    raise

proc receive*(worker:var PrivateWorker; deadline:int64; cancel:cint = -1;
              limit=PrivateFrameLimit):string =
  if worker.handle == nil or worker.invalid:fail(workerDisconnected)
  if worker.incrementalRead:fail(workerInvalid)
  try:
    readFrame(lc_worker_socket(worker.handle),lc_worker_pidfd(worker.handle),cancel,deadline,limit)
  except CatchableError:
    worker.invalid = true
    raise

proc receiveStep*(worker:var PrivateWorker; deadline:int64;
                  limit=PrivateFrameLimit):Option[string] =
  ## One nonblocking read turn. A pending result keeps the frame private to
  ## this child; caller must poll responseDescriptor and enforce cancellation.
  if worker.handle==nil or worker.invalid:fail(workerDisconnected)
  if limit notin 1..PrivateFrameLimit:fail(workerInvalid)
  worker.incrementalRead=true
  var data:cstring
  var length:csize_t
  defer:lc_frame_free(data)
  try:
    let rc=lc_worker_read_step(worker.handle,csize_t(limit),deadline,addr data,addr length)
    if rc==1:return none(string)
    checkFrame(rc)
    if data==nil or length==0 or length>csize_t(limit):fail(workerInvalid)
    var bytes=newString(int(length))
    copyMem(addr bytes[0],data,bytes.len)
    worker.incrementalRead=false
    result=some(move(bytes))
  except CatchableError:
    worker.invalid=true
    raise

proc send*(channel:var InheritedChannel; raw:string; deadline:int64;
           cancel:cint = -1; limit=PrivateFrameLimit) =
  if channel.handle <= 0 or channel.invalid:fail(workerDisconnected)
  try:
    sendFrame(channel.handle-1,-1,cancel,raw,deadline,limit)
  except CatchableError:
    channel.close()
    raise

proc receive*(channel:var InheritedChannel; deadline:int64; cancel:cint = -1;
              limit=PrivateRequestLimit):string =
  if channel.handle <= 0 or channel.invalid:fail(workerDisconnected)
  try:
    readFrame(channel.handle-1,-1,cancel,deadline,limit)
  except CatchableError:
    channel.close()
    raise
