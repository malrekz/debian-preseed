## Native GTK4 Layer Shell Web Apps Manager entrypoint.
## Modes:
##   --installer-self-test           Pure contract self-test (no GTK/display/disk)
##   --toggle [--output CONNECTOR]   Fast non-GTK session toggle controller
##   --open [--output CONNECTOR]     Fast non-GTK session open/focus controller
##   --close                         Fast non-GTK session close controller
##   --service [--output CONNECTOR]  Transient GTK4 Layer Shell overlay (exits on dismiss)
##   --consent-fd FD                 Trusted out-of-content GTK4 consent prompt
import std/[deques, locks, os, posix, strutils]
import ../session/account
import control_ipc, manager_control, manager_model

{.compile: "manager_gtk.c".}

type
  SubmitCb = proc(generation: int64; operation, payloadJson: cstring): cint {.cdecl.}
  DrainCb = proc(gui: pointer) {.cdecl.}

proc eventFdRaw(): cint {.importc: "webapp_manager_eventfd", cdecl.}
proc notifyRaw(fd: cint): cint {.importc: "webapp_manager_notify", cdecl.}
proc runRaw(connector, registryPath, instancesPath: cstring;
            completionFd, controlFd: cint; uid: uint32;
            submit: SubmitCb; drain: DrainCb): cint
  {.importc: "webapp_manager_run", cdecl.}
proc deliverRaw(gui: pointer; generation: int64; operation, replyJson: cstring)
  {.importc: "webapp_manager_deliver", cdecl.}
proc runConsentRaw(fd: cint; uid: uint32): cint
  {.importc: "webapp_manager_run_consent", cdecl.}

const
  maxPendingJobs = 16
  maxPendingReplies = 32

var
  qLock: Lock
  jobsCond: Cond
  repliesSpaceCond: Cond
  jobQueue: Deque[ManagerJob]
  replyQueue: Deque[ManagerReply]
  shuttingDown: bool

proc worker(fd: cint) {.thread.} =
  while true:
    var job: ManagerJob
    withLock qLock:
      while jobQueue.len == 0 and not shuttingDown:
        wait(jobsCond, qLock)
      if shuttingDown: break
      job = jobQueue.popFirst()
    if job.operation == "quit": break
    let reply = executeManager(job)
    var queued = false
    withLock qLock:
      while replyQueue.len >= maxPendingReplies and not shuttingDown:
        wait(repliesSpaceCond, qLock)
      if not shuttingDown:
        replyQueue.addLast(reply)
        queued = true
    if not queued: break
    if notifyRaw(fd) != 0: return

proc submit(generation: int64; operation, payloadJson: cstring): cint {.cdecl.} =
  if operation == nil: return 0
  try:
    let job = ManagerJob(
      generation: generation,
      operation: $operation,
      payload: (if payloadJson != nil: $payloadJson else: "{}"),
    )
    withLock qLock:
      if shuttingDown or jobQueue.len >= maxPendingJobs:
        return 0
      jobQueue.addLast(job)
      signal(jobsCond)
    1
  except CatchableError:
    0

proc drain(gui: pointer) {.cdecl.} =
  var batch: seq[ManagerReply]
  withLock qLock:
    while replyQueue.len > 0:
      batch.add(replyQueue.popFirst())
    if batch.len > 0:
      broadcast(repliesSpaceCond)
  for reply in batch:
    deliverRaw(gui, reply.generation, reply.operation.cstring, reply.jsonText.cstring)

proc bindManagerControlSocket(sockPath: string; uid: uint32;
                              dev, ino: var uint64): cint =
  ## Reuse control_ipc's authenticated SOCK_SEQPACKET binder.
  ## Remove a genuinely dead stale socket (ECONNREFUSED) before binding.
  let probe = sendInstanceCommand(sockPath, uid, "status", timeoutMs = 200,
    requireSupervisorLabel = false, requiredLabel = "labwc-webapp-manager (enforce)")
  if probe.ok:
    return -2 # Already owned by a live manager instance
  var st: Stat
  if posix.lstat(sockPath.cstring, st) == 0 and S_ISSOCK(st.st_mode) and st.st_uid == uid:
    discard posix.unlink(sockPath.cstring)
  bindSeqpacketSocket(sockPath, uid, dev, ino)

proc parseControlArgs(args: seq[string]): tuple[ok: bool, action, connector: string] =
  if args.len == 0: return
  let flag = args[0]
  let action =
    if flag == "--toggle": "toggle"
    elif flag == "--open": "open"
    elif flag == "--close": "close"
    else: return
  if args.len == 1:
    return (true, action, "")
  if action != "close" and args.len == 3 and args[1] == "--output" and validConnector(args[2]):
    return (true, action, args[2])

proc main(): int =
  let args = commandLineParams()
  if args == @["--installer-self-test"]:
    return (if managerModelSelfTest() and managerControlSelfTest(): 0 else: 1)

  # Fast non-GTK session toggle/open/close path
  let ctrl = parseControlArgs(args)
  if ctrl.ok:
    discard umask(Mode(0o077))
    return runManagerControl(ctrl.action, ctrl.connector)

  # Trusted out-of-content consent prompt mode (--consent-fd FD)
  if args.len == 2 and args[0] in ["--consent-fd", "--consent"]:
    var fdNum = -1
    try: fdNum = parseInt(args[1])
    except ValueError: return 64
    if fdNum < 3 or fdNum > 1024: return 64
    let account = discoverDesktopAccount()
    assertSessionOpen(account)
    if getEnv("XDG_RUNTIME_DIR") != account.runtime or getEnv("XDG_SESSION_TYPE") != "wayland":
      return 64
    let display = getEnv("WAYLAND_DISPLAY")
    if not display.startsWith("wayland-"): return 64
    discard runtimeSocket(account, display)
    putEnv("GDK_BACKEND", "wayland")
    discard umask(Mode(0o077))
    return int(runConsentRaw(cint(fdNum), account.uid))

  # Service mode: --service [--output CONNECTOR]
  var connector = ""
  if args.len == 1 and args[0] == "--service":
    connector = getEnv("LABWC_WEBAPP_MANAGER_OUTPUT").strip()
    if connector.len > 0 and not validConnector(connector):
      return 64
  elif args.len == 3 and args[0] == "--service" and args[1] == "--output" and validConnector(args[2]):
    connector = args[2]
  else:
    return 64

  let account = discoverDesktopAccount()
  assertSessionOpen(account)
  if getEnv("XDG_RUNTIME_DIR") != account.runtime or getEnv("XDG_SESSION_TYPE") != "wayland":
    return 64
  let display = getEnv("WAYLAND_DISPLAY")
  if not display.startsWith("wayland-"): return 64
  discard runtimeSocket(account, display)
  if not ensureWebAppRuntimeDirs(account.runtime, account.uid): return 1
  putEnv("GDK_BACKEND", "wayland")
  discard umask(Mode(0o077))

  let sockPath = managerSocketPath(account)
  var sockDev = 0'u64
  var sockIno = 0'u64
  var controlFd = -1.cint
  block:
    let lockFd = acquireToggleLock(managerDir(account.runtime), account.uid, 3000)
    if lockFd < 0: return 1
    defer: discard posix.close(lockFd)
    controlFd = bindManagerControlSocket(sockPath, account.uid, sockDev, sockIno)
  if controlFd == -2:
    # Already running in this session; exit cleanly without duplicating overlay.
    return 0
  if controlFd < 3:
    return 1
  defer:
    discard posix.close(controlFd)
    discard unlinkInstanceSocket(sockPath, account.uid, sockDev, sockIno)

  let compFd = eventFdRaw()
  if compFd < 0: return 1
  defer: discard posix.close(compFd)

  initLock(qLock)
  initCond(jobsCond)
  initCond(repliesSpaceCond)
  jobQueue = initDeque[ManagerJob]()
  replyQueue = initDeque[ManagerReply]()
  shuttingDown = false
  var thread: Thread[cint]
  createThread(thread, worker, compFd)
  defer:
    withLock qLock:
      shuttingDown = true
      jobQueue.clear()
      replyQueue.clear()
      broadcast(jobsCond)
      broadcast(repliesSpaceCond)
    joinThread(thread)
    deinitCond(repliesSpaceCond)
    deinitCond(jobsCond)
    deinitLock(qLock)

  let regRoot = account.home & "/.config/labwc/web-apps"
  let instRoot = instancesDir(account.runtime)
  int(runRaw(connector.cstring, regRoot.cstring, instRoot.cstring,
             compFd, controlFd, account.uid, submit, drain))

try:
  quit(main())
except CatchableError:
  stderr.writeLine("labwc-webapp-manager: operation rejected")
  quit(64)
