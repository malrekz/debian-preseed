## Fixed private Xwayland execution and nested-compositor readiness boundary.
## No server fallback, arbitrary launch, global display, TCP or ambient loader.
when not defined(linux):
  {.error: "Linux private XWayland runtime required".}
import std/[os, posix, strutils, sets]
import native_process, native_private_display

const
  privateServer = "__INSTALLER_PATH_DIR_OPT__/xwayland/usr/bin/Xwayland"
  privateLibraries = "__INSTALLER_PATH_DIR_OPT__/xwayland/usr/lib/x86_64-linux-gnu"

type ServerRequest = object
  argv:seq[string]
  listeners:seq[string]
  wm,displayFd,display:string

proc reject() {.noreturn.} =
  raise newException(ValueError,"private XWayland launch rejected")

proc descriptor(value:string):int =
  if value.len notin 1..7 or (value.len>1 and value[0]=='0'):reject()
  for ch in value:
    if ch notin {'0'..'9'}:reject()
    result=result*10+ord(ch)-ord('0')
  if result notin 3..1048575:reject()

proc serverRequest(arguments:openArray[string]):ServerRequest =
  if arguments.len notin 2..24:reject()
  result.display=arguments[0]
  discard displayNumber(result.display)
  result.argv = @[privateServer,result.display]
  var flags=initHashSet[string]()
  var descriptors=initHashSet[int]()
  var i=1
  while i<arguments.len:
    let option=arguments[i]
    if option in ["-rootless","-terminate","-core"]:
      if option in flags:reject()
      flags.incl(option)
      # Upstream wlroots may request core dumps; never grant them.
      if option!="-core":result.argv.add(option)
      inc i
    elif option in ["-listenfd","-wm","-displayfd"]:
      if i+1>=arguments.len:reject()
      let value=arguments[i+1]
      let fd=descriptor(value)
      if fd in descriptors:reject()
      descriptors.incl(fd)
      case option
      of "-listenfd":
        if result.listeners.len>=2:reject()
        result.listeners.add(value)
      of "-wm":
        if result.wm.len!=0:reject()
        result.wm=value
      of "-displayfd":
        if result.displayFd.len!=0:reject()
        result.displayFd=value
      else:reject()
      result.argv.add([option,value])
      i+=2
    else:reject()
  if "-rootless" notin flags or result.listeners.len notin 1..2 or result.wm.len==0:reject()
  result.argv.add(["-nolisten","tcp"])
  validateExecArguments(result.argv)

proc serverArguments*(arguments:openArray[string]):seq[string] =
  serverRequest(arguments).argv

proc serverEnvironment*(waylandFd:string):seq[string] =
  discard descriptor(waylandFd)
  @["HOME=" & privateRuntime,"XDG_RUNTIME_DIR=" & privateRuntime,
    "PATH=__INSTALLER_PATH_DIR_USR_BIN__:__INSTALLER_PATH_DIR_BIN__",
    "LANG=C.UTF-8","LC_ALL=C.UTF-8","TZ=UTC","WAYLAND_SOCKET=" & waylandFd,
    "LD_LIBRARY_PATH=" & privateLibraries]

proc selfTest():bool =
  if not privateDisplaySelfTest():return false
  let args = @[":7","-rootless","-terminate","-core","-listenfd","8","-listenfd","9",
               "-wm","10","-displayfd","11"]
  if serverArguments(args) != @[privateServer,":7","-rootless","-terminate",
      "-listenfd","8","-listenfd","9","-wm","10","-displayfd","11","-nolisten","tcp"]:return false
  for bad in [newSeq[string](), @["--installer-invalid-argument"],
      @[":7","-rootless","-ac","-listenfd","8","-wm","9"],
      @[":7","-rootless","-listenfd","8","-wm","8"],
      @[":7","-rootless","-listenfd","2","-wm","9"],
      @[":7","-rootless","-listenfd","8","-wm","9","-listen","tcp"],
      @[":7","-rootless","-listenfd","8","-wm","9","-auth","/foreign"],
      @[":7","-listenfd","8","-wm","9"]]:
    var refused=false
    try:discard serverArguments(bad)
    except ValueError:refused=true
    if not refused:return false
  if "WAYLAND_SOCKET=5" notin serverEnvironment("5"):return false
  for field in serverEnvironment("5"):
    if field.startsWith("DISPLAY=") or field.startsWith("LD_PRELOAD="):return false
  true

when isMainModule:
  let arguments=commandLineParams()
  if arguments == @["--installer-self-test"]:quit(if selfTest():0 else:1)
  try:
    if arguments == @["--report-ready"]:
      reportPrivateDisplayReady()
      quit(0)
    requirePrivateDisplayDomain()
    if getEnv("XDG_RUNTIME_DIR")!=privateRuntime:reject()
    let request=serverRequest(arguments)
    let waylandFd=getEnv("WAYLAND_SOCKET")
    var seen=initHashSet[int]()
    seen.incl(checkServerDescriptor(waylandFd,0))
    let wm=checkServerDescriptor(request.wm,0)
    if wm in seen:reject()
    seen.incl(wm)
    for listener in request.listeners:
      let fd=checkServerDescriptor(listener,1,privateXSocket(request.display))
      if fd in seen:reject()
      seen.incl(fd)
    if request.displayFd.len>0:
      let fd=checkServerDescriptor(request.displayFd,2)
      if fd in seen:reject()
      seen.incl(fd)
    let argv=request.argv
    let environment=serverEnvironment(waylandFd)
    var inherited:seq[int]
    for fd in seen:inherited.add(fd)
    prepareServerDescriptors(inherited)
    # Retain exactly the compositor's live listener/WM/Wayland descriptors.
    # The Xwayland server inherits wlroots' SIGUSR1 readiness disposition.
    execExplicit(argv,environment)
  except CatchableError:
    stderr.writeLine("private XWayland launch failed")
    quit(1)
