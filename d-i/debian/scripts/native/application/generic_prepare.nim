## Internal preparation module linked into the single labwc-app executable.
## Ordinary and explicitly temporary requests share native classification,
## session admission and cancellation. Named backends retain their own owners.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native generic application target".}
import std/[algorithm, json, os, posix, strutils, tables]
import native_session_dispatch, native_session_account, native_session_discovery
import native_app_capabilities, native_app_registry, native_app_preferences
import native_trusted_paths, native_credential_gate, native_child_process
import native_diagnostic_records, native_sandbox_process, native_deadlines
import native_gpu_selection, native_dbus_proxy, native_dbus_lifecycle

const
  anchor = "__INSTALLER_PATH_DIR_USR__"
  policyRoot = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps"
  discovery = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-discover"
  launcher = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
  bwrap = "__INSTALLER_PATH_DIR_USR__/bin/bwrap"
  prefix = "LABWC_GENERIC_LAUNCH_V2\0"
  environmentHeader = "LABWC_GENERIC_ENVIRONMENT_V1\0"
  limit = 512*1024
  required = ["PATH","LANG","HOME","USER","LOGNAME","XDG_RUNTIME_DIR","WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS","XDG_CONFIG_HOME","XDG_CACHE_HOME","XDG_DATA_HOME","XDG_STATE_HOME",
    "XDG_SESSION_TYPE","XDG_CURRENT_DESKTOP","XDG_SESSION_DESKTOP","LABWC_SESSION_OWNER",
    "SDL_VIDEODRIVER","SDL_VIDEO_DRIVER","CLUTTER_BACKEND","ELECTRON_OZONE_PLATFORM_HINT"]
  # Retain exact aliases for vendor executable paths not used as argv[0]
  # by their named profiles. The compiled registry supplies all other paths.
  aliases = [
    ("chromium","__INSTALLER_PATH_DIR_USR__/lib/chromium/chromium"),
    ("microsoft-edge","__INSTALLER_PATH_DIR_OPT__/microsoft/msedge/microsoft-edge"),
    ("vivaldi","__INSTALLER_PATH_DIR_OPT__/vivaldi/vivaldi"),
    ("vivaldi","__INSTALLER_PATH_DIR_OPT__/vivaldi/vivaldi-bin"),
    ("code","__INSTALLER_PATH_DIR_USR_SHARE__/code/code"),
    ("code","__INSTALLER_PATH_DIR_USR_SHARE__/code/bin/code"),
    ("mullvad-browser","__INSTALLER_PATH_DIR_USR__/lib/mullvad-browser/start-mullvad-browser"),
    ("tor-browser","__INSTALLER_PATH_DIR_OPT_TOR_BROWSER__/Browser/start-tor-browser"),
    ("tor-browser","__INSTALLER_PATH_DIR_OPT_TOR_BROWSER__/Browser/firefox"),
    ("tor-browser","__INSTALLER_PATH_DIR_OPT_TOR_BROWSER__/Browser/firefox.real"),
    ("spotify","__INSTALLER_PATH_DIR_USR_SHARE__/spotify/spotify"),
    ("qbittorrent","__INSTALLER_PATH_DIR_USR__/bin/qbittorrent")]
  diagnosticContext = ["LABWC_DEBUG_PROFILE","LABWC_DEBUG_SESSION","LABWC_DEBUG_DESKTOP_ID","LABWC_DEBUG_EXECUTABLE"]
  credentialPaths* = CredentialPaths(manager:"__INSTALLER_PATH_DIR_USR__/bin/systemd-run",
    control:"__INSTALLER_PATH_DIR_USR__/bin/systemctl",proof:"__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-primary-gpg",
    ownerAnchor:anchor,runtimeRoot:"__INSTALLER_PATH_DIR_RUN_USER__",path:"__INSTALLER_PATH_DIR_USR__/bin:/bin")

type Request = object
  kind, requested, desktopId: string
  payload: seq[string]

proc reject(reason = "invalid private generic application request") {.noreturn.} =
  raise newException(ValueError, reason)

proc parseRequest(args:seq[string]):Request =
  if args.len notin 4..4096 or args[0] notin ["wayland","electron"] or
      args[1] notin ["auto","launch","intel","nvidia","temporary"]:reject()
  var total=0
  for argument in args:
    if '\0' in argument or argument.len>131071:reject()
    total+=argument.len+1
    if total>limit:reject()
  result.kind=args[0]
  result.requested=args[1]
  var index=2
  if args[index]!="--":
    if not validDesktopId(args[index]):reject()
    result.desktopId=args[index]
    inc index
  if index+1>=args.len or args[index]!="--" or args[index+1].len==0:reject()
  result.payload=args[index+1..^1]

proc decodePacket(raw,requested:string):tuple[mode, policyRevision:string, fields:Table[string,string]] =
  if raw.len>limit+160 or not raw.startsWith(prefix) or raw[^1]!='\0':reject()
  let sep=raw.find('\0',prefix.len)
  if sep<0:reject()
  result.mode=raw[prefix.len..<sep]
  if result.mode notin ["launch","intel","nvidia","temporary"] or
      (requested=="auto" and result.mode=="temporary") or
      (requested!="auto" and result.mode!=requested):reject()
  let revSep=raw.find('\0',sep+1)
  if revSep<0:reject()
  result.policyRevision=raw[sep+1..<revSep]
  if not validPolicyRevision(result.policyRevision):reject()
  let start=revSep+1
  if raw.len<=start+environmentHeader.len or raw.len-start>limit or
      not raw[start..^1].startsWith(environmentHeader):reject()
  let records=raw[start+environmentHeader.len..^2].split('\0')
  if records.len>256:reject()
  result.fields=initTable[string,string]()
  for record in records:
    let eq=record.find('=')
    if eq<=0 or record.len>131071:reject()
    let key=record[0..<eq]
    if result.fields.hasKey(key) or not (key in required or genericInput(key)):reject()
    result.fields[key]=record[eq+1..^1]
  for key in required:
    if not result.fields.hasKey(key):reject()
  if result.fields["PATH"]!=applicationPath or result.fields["USER"]!=result.fields["LOGNAME"] or
      result.fields["USER"].len==0 or result.fields["HOME"].len==0 or
      result.fields["XDG_SESSION_TYPE"]!="wayland" or result.fields["LABWC_SESSION_OWNER"]!="desktop":reject()

proc environmentVector(fields:Table[string,string]):seq[string] =
  for name,value in fields:result.add(name & "=" & value)
  result.sort()

proc trustedOwnerExecutable(path:string):bool =
  trustedExecutable(path,systemOwnerUid(anchor))

proc readPreparationPacket*(argv,environment:seq[string]; cancel:cint; timeoutMs=10000):string =
  ## The bounded discovery process is shared by named and generic preparation.
  if argv.len<2 or argv[0]!=discovery or not trustedOwnerExecutable(discovery):
    reject("untrusted discovery helper")
  if timeoutMs notin 1..15000:reject("discovery timeout out of bounds")
  let deadline=deadlineAfter(timeoutMs)
  var pipe=pipePair()
  var child=emptyChild()
  var nullFd = -1.cint
  try:
    nullFd=posix.open("/dev/null",O_RDWR or O_CLOEXEC)
    if pipe[0]<3 or pipe[1]<3 or nullFd<3 or pollUntil([cancel],0)!=0:reject()
    var streams=[nullFd,pipe[1],nullFd]
    child=spawnOwned(argv,environment,[],false,stdio=addr streams)
    closeOwned(pipe[1])
    var packet=newStringOfCap(8192)
    while true:
      let ready=pollUntil([cancel,pipe[0]],deadline)
      if ready==0 or ready.marked(0):reject()
      let amount=min(8192,limit+65-packet.len)
      if amount<=0:reject()
      if appendChunk(pipe[0],packet,amount)==0:break
    if pollUntil([cancel,child.monitor],deadline)!=2'u64 or reapChild(child)!=0:reject()
    result=packet
  finally:
    closeOwned(pipe[0])
    closeOwned(pipe[1])
    closeOwned(nullFd)
    if not retireChild(child):raise newException(CleanupError,"discovery child retirement uncertain")

proc prepare(request:Request; cancel:cint):tuple[mode, policyRevision:string, fields:Table[string,string]] =
  var environment = @["PATH=" & applicationPath]
  for name,value in envPairs():
    if genericInput(name):environment.add(name & "=" & value)
  var argv = @[discovery,"--prepare-generic",request.kind,request.requested]
  if request.desktopId.len>0:argv.add(request.desktopId)
  decodePacket(readPreparationPacket(argv,environment,cancel),request.requested)

proc forbiddenAssignment(name:string):bool =
  not validEnvironmentName(name) or name in genericForbidden or name in genericUnset or
    name in required or name in diagnosticNames or name in ["SHELL","PWD","OLDPWD","GTK_PATH",
      "GTK_MODULES","GIO_EXTRA_MODULES","GIO_MODULE_DIR","GDK_PIXBUF_MODULE_FILE","GDK_PIXBUF_MODULEDIR",
      "QT_PLUGIN_PATH","QT_QPA_PLATFORM_PLUGIN_PATH","GSETTINGS_SCHEMA_DIR","ELECTRON_NO_SANDBOX"] or
    name.startsWith("DBUS_") or name.startsWith("LD_") or name.startsWith("LABWC_") or name.startsWith("SYSTEMD_") or name.startsWith("BASH_FUNC_") or
    name.startsWith("VK_") or name.startsWith("__VK_") or name.startsWith("XWAYLAND_")

proc unwrapEnv(args:seq[string]; fields:var Table[string,string]):seq[string] =
  if args.len==0:reject()
  if extractFilename(args[0])!="env":return args
  var index=1
  while index<args.len:
    let arg=args[index]
    if arg=="--":
      inc index
      break
    let eq=arg.find('=')
    if eq<0:
      if arg.startsWith("-"):reject()
      break
    let name=arg[0..<eq]
    if forbiddenAssignment(name):reject()
    fields[name]=arg[eq+1..^1]
    inc index
  if index>=args.len:reject()
  args[index..^1]

proc executablePath(name:string):string =
  if name.len notin 1..4096:reject()
  if '/' in name:
    let path=if name[0]=='/':name else:getCurrentDir() / name
    if fileExists(path) and access(path.cstring,X_OK)==0:return path
  else:
    for directory in applicationPath.split(':'):
      let path=directory / name
      if fileExists(path) and access(path.cstring,X_OK)==0:return path
  reject()

proc canonical(path:string):string =
  if path.len==0:return ""
  try:
    result=expandFilename(path)
  except OSError as error:
    # Missing optional vendor candidates are ordinary. Other resolution
    # errors are not evidence that an executable is unregistered.
    if error.errorCode notin [int32(ENOENT),int32(ENOTDIR)]:raise

proc samePath(path,actual:string):bool =
  path.len>0 and (path==actual or canonical(path)==actual)

proc addMatch(match:var string; candidate:string) =
  if match.len>0 and match!=candidate:reject()
  match=candidate

proc registeredApplication(actual:string):string =
  for profile in applicationProfiles:
    for path in @[profile.executable,profile.privacyExecutable] & profile.candidates & profile.privacyCandidates:
      if samePath(path,actual):addMatch(result,profile.id)
  for (app,path) in aliases:
    if samePath(path,actual):addMatch(result,app)

proc diagnosticPolicyFor*(preferences: ApplicationPreferences; label: string): DiagnosticPolicy =
  if preferences.diagnostics.enabled != gateTrue: return
  DiagnosticPolicy(
    enabled: true,
    recordEnvironment: preferences.diagnostics.recordEnvironment == gateTrue,
    recordGpu: preferences.diagnostics.recordGpu == gateTrue,
    recordLifecycle: preferences.diagnostics.recordLifecycle == gateTrue,
    maxBytes: preferences.diagnostics.maxBytes,
    retentionCount: preferences.diagnostics.retentionCount,
    label: label)

proc applyGraphics(fields:var Table[string,string]; mode:string;
                   preferences = ApplicationPreferences();
                   roots = gpuRoots; gpuOwner = systemOwnerUid(anchor);
                   icdOwner: uint32 = 0) =
  let modeVal = case mode
    of "intel": modeIntel
    of "nvidia": modeNvidia
    else: modeLaunch
  let gfx = preferences.effectiveGraphics("opengl", modeVal)
  var software = (not gfx.acceleration) or (gfx.renderer in ["software","cairo"])
  var vulkanSelection = GpuSelection()
  var vulkanIcd = ""
  if not software and gfx.vulkan:
    let probeMode = if mode in ["launch", "intel", "nvidia"]: mode else: "launch"
    try:
      vulkanSelection = discoverGpu(probeMode, roots, gpuOwner)
    except ValueError:
      if not gfx.fallbackSoftware: raise
    if vulkanSelection.available:
      vulkanIcd = resolveVulkanIcd(roots, icdOwner, vulkanSelection.vendor)
    if not vulkanSelection.available or vulkanIcd.len == 0:
      if not gfx.fallbackSoftware: reject()
      software = true
  fields["GDK_BACKEND"]="wayland"
  fields["MOZ_ENABLE_WAYLAND"]="1"
  fields["QT_QPA_PLATFORM"]="wayland"
  if software:
    for name in gpuSelectorNames: fields.del(name)
    fields["LIBGL_ALWAYS_SOFTWARE"]="1"
    fields["MOZ_WEBRENDER_SOFTWARE"]="1"
    fields["GSK_RENDERER"]="cairo"
    fields["GDK_DISABLE"]="vulkan,gl,egl"
    fields["QT_OPENGL"]="software"
    fields["QT_QUICK_BACKEND"]="software"
    fields["SDL_RENDER_DRIVER"]="software"
  elif gfx.vulkan:
    for name in gpuSelectorNames: fields.del(name)
    for name, value in gpuEnvironment(vulkanSelection, roots.dev, roots.egl,
        vulkan = true, vulkanIcd = vulkanIcd):
      if not gfx.videoDecode and name in ["LIBVA_DRIVER_NAME", "NVD_BACKEND"]: continue
      fields[name] = value.getStr()
    for (name,value) in [("ANGLE_DEFAULT_PLATFORM","vulkan"),("GSK_RENDERER","vulkan"),
        ("QT_OPENGL","desktop"),("QSG_RHI_BACKEND","vulkan"),
        ("SDL_RENDER_DRIVER","vulkan"),("WGPU_BACKEND","vulkan")]:fields[name]=value
    fields.del("GDK_DISABLE")
  else:
    for (name,value) in [("ANGLE_DEFAULT_PLATFORM","gl"),("GSK_RENDERER","gl"),
        ("GDK_DISABLE","vulkan"),("QT_OPENGL","desktop"),("QSG_RHI_BACKEND","opengl"),
        ("SDL_RENDER_DRIVER","opengl"),("WGPU_BACKEND","gl")]:fields[name]=value
    if mode=="intel" and gfx.videoDecode:fields["LIBVA_DRIVER_NAME"]="iHD"
    elif mode=="nvidia":
      for (name,value) in [("GBM_BACKEND","nvidia-drm"),("NVD_BACKEND","direct"),
          ("__GLX_VENDOR_LIBRARY_NAME","nvidia"),("__NV_PRIME_RENDER_OFFLOAD","1")]:fields[name]=value
      if not gfx.videoDecode: fields.del("NVD_BACKEND")

proc applyDiagnosticProfile(fields: var Table[string,string]; profile: string) =
  if profile in ["", "none", "xwayland"]: return
  for (name,value) in [("WAYLAND_DEBUG","client"),("LIBGL_DEBUG","verbose"),
      ("MESA_DEBUG","1"),("EGL_LOG_LEVEL","debug"),("__NV_GBM_TRACE_ENABLED","1"),
      ("VK_LOADER_DEBUG","error,warn,info,driver")]:fields[name]=value
  if profile in ["gtk","full"]:
    for (name,value) in [("GTK_DEBUG","interactive"),("G_MESSAGES_DEBUG","all"),
        ("GDK_DEBUG","misc"),("GSK_DEBUG","renderer")]:fields[name]=value
  if profile in ["qt","full"]:
    for (name,value) in [("QT_DEBUG_PLUGINS","1"),("QT_LOGGING_RULES","*.debug=true"),
        ("QML_IMPORT_TRACE","1"),("QSG_INFO","1")]:fields[name]=value
  if profile in ["electron","full"]:
    fields["ELECTRON_ENABLE_LOGGING"]="1"
    fields["ELECTRON_ENABLE_STACK_DUMPING"]="1"

proc applyDiagnostics*(fields:var Table[string,string];
                       preferences = ApplicationPreferences()) =
  if preferences.diagnostics.enabled == gateTrue:
    let policyProfile = case preferences.diagnostics.profile
      of diagGraphics: "wayland-graphics"
      of diagGtk: "gtk"
      of diagQt: "qt"
      of diagElectron: "electron"
      of diagXwayland: "xwayland"
      of diagFull: "full"
      else: "none"
    applyDiagnosticProfile(fields, policyProfile)
  if getEnv(diagnosticContext[0]).len==0:return
  for name in diagnosticContext:fields[name]=getEnv(name)
  if diagnosticSession(fields).len==0:reject()
  applyDiagnosticProfile(fields, fields[diagnosticContext[0]])

proc actionFor(requested:string):string =
  case requested
  of "auto":"Default"
  of "launch":"Launch"
  of "intel":"IntelAccelerated"
  of "nvidia":"NvidiaAccelerated"
  of "temporary":"TemporaryProfile"
  else:reject()

proc temporaryCommand(account:DesktopAccount; kind:string; payload:seq[string];
                      fields:var Table[string,string]; buses: TemporaryBuses;
                      preferences: ApplicationPreferences):seq[string] =
  ## Ephemeral application state, not a pure-privacy/network profile. The
  ## trusted GPU selection owns both the exposed devices and final flags.
  validateConfiguredIdentity(account,environmentVector(fields))
  let display=fields["WAYLAND_DISPLAY"]
  if display in ["bus", "no-system-bus"]:reject()
  let wayland=runtimeSocket(account,display)
  var busFields: seq[string]
  for key in fields.keys:
    if key.startsWith("DBUS_"): busFields.add(key)
  for key in busFields: fields.del(key)
  let accelMode = if preferences.accelerationAllowed(): "intel" else: "launch"
  let modeVal = if accelMode == "intel": modeIntel else: modeLaunch
  let gfx = preferences.effectiveGraphics("opengl", modeVal)
  var selection = GpuSelection()
  if gfx.acceleration:
    try:
      selection = discoverGpu("intel",gpuRoots,systemOwnerUid(anchor))
    except ValueError:
      if not gfx.fallbackSoftware: raise
  if gfx.acceleration and not selection.available and not gfx.fallbackSoftware: reject()
  var effectiveGfx = gfx
  if not selection.available:
    effectiveGfx.acceleration = false
    effectiveGfx.videoDecode = false
    effectiveGfx.videoEncode = false
    effectiveGfx.webgpu = false
  elif effectiveGfx.acceleration and effectiveGfx.vulkan:
    let vulkanIcd = resolveVulkanIcd(gpuRoots, 0, selection.vendor)
    if vulkanIcd.len == 0:
      if not effectiveGfx.fallbackSoftware: reject()
      effectiveGfx.vulkan = false
      if not effectiveGfx.opengl:
        effectiveGfx.acceleration = false
        effectiveGfx.renderer = "software"
        effectiveGfx.videoDecode = false
        effectiveGfx.videoEncode = false
        effectiveGfx.webgpu = false
      else:
        effectiveGfx.renderer = "opengl"
  var vendor=payload
  if kind=="electron" and extractFilename(canonical(payload[0])) in ["sh","bash","dash","zsh","fish"]:reject()
  projectGenericGraphics(kind,accelMode,vendor,0,fields,selection,effectiveGfx)
  if extractFilename(payload[0])=="pavucontrol":
    fields["GSK_RENDERER"]="cairo"
    fields["GDK_DISABLE"]="vulkan,gl,egl"
  let home=privateHome
  let runtime=account.runtime
  for (name,value) in [("HOME",home),("USER",account.name),("LOGNAME",account.name),
      ("XDG_RUNTIME_DIR",runtime),("XDG_CONFIG_HOME",home & "/.config"),
      ("XDG_CACHE_HOME",home & "/.cache"),("XDG_DATA_HOME",home & "/.local/share"),
      ("XDG_STATE_HOME",home & "/.local/state"),("TMPDIR",home & "/.tmp"),
      ("DBUS_SESSION_BUS_ADDRESS","unix:path=" & runtime & "/bus"),
      ("DBUS_SYSTEM_BUS_ADDRESS",temporarySystemAddress(runtime,buses.systemEndpoint))]:fields[name]=value
  result = @[bwrap,"--die-with-parent","--new-session","--unshare-user","--unshare-pid",
    "--unshare-ipc","--unshare-uts","--uid",$account.uid,"--gid",$account.gid,
    "--ro-bind","/","/","--proc","/proc","--dev","/dev","--tmpfs","/home",
    "--dir",home,"--chmod","0700",home,"--dir",home & "/.tmp","--chmod","0700",home & "/.tmp",
    "--tmpfs","/tmp"]
  if preferences.networkDisabled():
    result.add("--unshare-net")
  result.add(temporaryBusMounts(runtime,buses.sessionEndpoint,buses.systemEndpoint))
  result.add(["--bind",wayland,runtime & "/" & display,
    "--chdir",home,"--cap-drop","ALL","--clearenv"])
  if selection.available:
    result.add(gpuMountArguments(selection,gpuRoots.dev))
  var names:seq[string]
  for name in fields.keys:names.add(name)
  names.sort()
  for name in names:
    let value=fields[name]
    if not validEnvironmentName(name) or '\0' in value or '\n' in value or '\r' in value:reject()
    result.add(["--setenv",name,value])
  result.add("--")
  result.add(vendor)
  if selection.available:
    verifyGpuSelection(selection,gpuRoots,systemOwnerUid(anchor))

proc runTemporary(request:Request; payload:seq[string]; fields:var Table[string,string];
                  preferences: ApplicationPreferences; cancel:cint):int =
  ## Reuse the sandbox owners' pidfd-based lifecycle. Only the exact direct
  ## Bubblewrap child is signalled; the private PID namespace and parent-death
  ## contract retire its descendants. No numeric PID guessing or group kill.
  if armDispatch()!=0:reject()
  let account=discoverDesktopAccount()
  assertSessionOpen(account)
  if not trustedOwnerExecutable(bwrap):reject()
  let current=genericPreferences(anchor,policyRoot,request.desktopId,allowEnrolledProfile=true)
  if current.policyRevision!=preferences.policyRevision:
    stderr.writeLine("labwc-app: warning: generic policy revision changed; using fresh root-owned policy")
  if genericLaunchMode(current,request.requested)!="temporary":reject()
  let timeout=max(1,int(current.transient.timeoutStopSec))*1000
  assertSessionOpen(account)
  disarmDispatch()
  if pollUntil([cancel],0)!=0:return 128+max(1,stopSignal(cancel))
  var buses=startTemporaryBuses(account.uid,cancel,current,request.desktopId)
  var child=emptyChild()
  try:
    let command=temporaryCommand(account,request.kind,payload,fields,buses,current)
    assertSessionOpen(account)
    if pollUntil([cancel],0)!=0:reject()
    child=spawnOwned(command,@["PATH=" & applicationPath,"LANG=C.UTF-8"],[],false)
    result=superviseTemporaryPayload(buses,child,cancel,timeout)
  finally:
    let childClean=retireChild(child)
    let busesClean=stopTemporaryBuses(buses)
    if not childClean or not busesClean:
      raise newException(CleanupError,"temporary profile retirement uncertain")

proc runGenericPreparation*(args:seq[string]) {.noreturn.} =
  let request=parseRequest(args)
  if getuid()==0 or getuid()!=geteuid():reject()
  let inherited=matchesConfinementBase(genericDispatchLabel(), "labwc-app//app-bwrap")
  if inherited and (request.kind!="wayland" or request.desktopId notin ["thunar.desktop","l3afpad.desktop"] or
      request.requested=="temporary"):reject()
  let cancel=cancellationFd()
  if cancel<0:reject()
  defer:closeChildFd(cancel)
  var admitted=prepare(request,cancel)
  if armDispatch()!=0:reject()
  var fields=admitted.fields
  var payload=unwrapEnv(request.payload,fields)
  var executable=executablePath(payload[0])
  let actual=canonical(executable)
  if actual.len==0 or actual==launcher or
      extractFilename(actual) in ["labwc-app","labwc-session-dispatch"]:reject()
  # Debian's timeshift-launcher uses xhost + pkexec without forwarding
  # WAYLAND_DISPLAY/XDG_RUNTIME_DIR. Route pure-Wayland timeshift-gtk.desktop
  # through the bounded native Wayland helper instead of touching Xwayland.
  if request.kind=="wayland" and request.desktopId=="timeshift-gtk.desktop" and
      actual=="__INSTALLER_PATH_DIR_USR__/bin/timeshift-launcher" and payload.len==1:
    const timeshiftWayland="__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-timeshift-gtk"
    if not trustedOwnerExecutable(timeshiftWayland):reject()
    executable=timeshiftWayland
  payload[0]=executable
  var named: string
  if inherited:
    # No broader host launch identity from a no_new_privs sandbox. The
    # public resolver already admits these two exact desktop identities.
    if (request.desktopId=="thunar.desktop" and actual notin ["__INSTALLER_PATH_DIR_USR__/bin/thunar","__INSTALLER_PATH_DIR_USR__/bin/Thunar"]) or
        (request.desktopId=="l3afpad.desktop" and actual!="__INSTALLER_PATH_DIR_USR__/bin/l3afpad"):reject()
  else:
    named=registeredApplication(actual)
  if named.len>0:
    let id=desktopFromApplication(anchor,policyRoot,named)
    payload = @[launcher,id,"--action=" & actionFor(request.requested),"--"] & payload[1..^1]
  # Redirected managed applications use the canonical application policy.
  # Refuse ambiguous desktop-ID grants rather than silently ignoring them.
  var preferences: ApplicationPreferences
  if named.len > 0:
    if genericOverlayHasRestrictions(anchor, policyRoot, request.desktopId): reject()
  else:
    preferences = genericPreferences(anchor, policyRoot, request.desktopId, allowEnrolledProfile = true)
    if preferences.policyRevision != admitted.policyRevision:
      stderr.writeLine("labwc-app: warning: generic policy revision changed during preparation; using fresh root-owned policy")
    if admitted.mode != "temporary" and not hasNetworkSelectors(preferences) and
        not preferences.networkDisabled():
      # The ordinary direct generic path has no filtered-bus owner. An explicit
      # override must never be treated as applied on this launch path.
      if hasDbusOverrides(preferences): reject()
  let graphicsMode = if admitted.mode == "temporary":
    (if named.len == 0 and not preferences.accelerationAllowed(): "launch" else: "intel")
  else: admitted.mode
  applyGraphics(fields, graphicsMode, preferences)
  applyDiagnostics(fields, preferences)
  if request.kind=="wayland" and executable=="__INSTALLER_PATH_DIR_USR__/bin/labwc-tweaks" and getEnv("LABWC_PID").len>0:
    fields["LABWC_PID"]=getEnv("LABWC_PID")
  disarmDispatch()
  # Generic desktop applications (e.g. Files/Thunar, viewers, utilities) launch
  # without primary GPG unlock prompts; GPG gating is scoped strictly to
  # explicit secret-vault profiles (bitwarden, keepassxc, ledger-live).
  if named.len==0 and admitted.mode=="temporary":
    quit(runTemporary(request,payload,fields,preferences,cancel))
  if pollUntil([cancel],0)!=0:reject()
  let waited=getEnv("LABWC_MENU_ACTION_WAIT")=="1"
  let mode=admitted.mode
  submitGeneric(request.kind,mode,executable,request.desktopId,request.requested,waited,payload,fields)

proc genericPreparationSelfTest*():bool =
  let request=parseRequest(@["wayland","auto","fixture.desktop","--","/usr/bin/fixture","","--","a b"])
  if request.desktopId!="fixture.desktop" or request.payload != @["/usr/bin/fixture","","--","a b"]:return false
  for invalid in [newSeq[string](),@["wayland","auto","--"],@["bad","auto","--","a"],
      @["wayland","auto","%k","--","a"],@["wayland","auto","fixture.desktop","a"],
      @["wayland","auto","--",""]]:
    try:
      discard parseRequest(invalid)
      return false
    except ValueError:discard
  var fields=initTable[string,string]()
  if unwrapEnv(@["env","QT_SCALE_FACTOR=2","--","/usr/bin/fixture",""],fields) != @["/usr/bin/fixture",""] or
      fields.getOrDefault("QT_SCALE_FACTOR")!="2":return false
  for key in ["PATH","HOME","LD_PRELOAD","LABWC_NATIVE_APP_SESSION_UNIT","DISPLAY","GTK_MODULES"]:
    try:
      discard unwrapEnv(@["env",key & "=bad","fixture"],fields)
      return false
    except ValueError:discard
  if actionFor("auto")!="Default" or actionFor("temporary")!="TemporaryProfile":return false
  let fixtureRev=repeat('d',64)
  var packet=prefix & "intel\0" & fixtureRev & "\0" & environmentHeader
  for key in required:
    let value=case key
      of "PATH":applicationPath
      of "XDG_SESSION_TYPE":"wayland"
      of "LABWC_SESSION_OWNER":"desktop"
      else:"fixture"
    packet.add(key & "=" & value & '\0')
  let decoded=decodePacket(packet,"auto")
  if decoded.mode!="intel" or decoded.policyRevision!=fixtureRev:return false
  for invalid in [packet & "PATH=/bad\0",packet & "LD_PRELOAD=bad\0",packet[0..^2]]:
    try:
      discard decodePacket(invalid,"auto")
      return false
    except ValueError:discard
  var match=""
  addMatch(match,"one")
  addMatch(match,"one")
  try:
    addMatch(match,"two")
    return false
  except ValueError:discard
  # Vulkan ICD fail-closed rejection and software fallback in applyGraphics().
  let missingRoots = GpuRoots(dev: "/nonexistent-dev", sys: "/nonexistent-sys",
                              procfs: "/nonexistent-proc", egl: "/nonexistent-egl",
                              vulkanIcd: "/nonexistent-vk")
  var vkRejectPrefs = ApplicationPreferences()
  vkRejectPrefs.graphics.acceleration = gateTrue
  vkRejectPrefs.graphics.renderer = rendererVulkan
  vkRejectPrefs.graphics.gpuFallback = gpuFallbackReject
  vkRejectPrefs.graphics.rendererExplicitInOverlay = true
  vkRejectPrefs.graphics.fallbackExplicitInOverlay = true
  var vkFields = initTable[string, string]()
  try:
    applyGraphics(vkFields, "intel", vkRejectPrefs, missingRoots, uint32(getuid()), uint32(getuid()))
    return false
  except ValueError: discard
  var vkImplicitFallbackPrefs = vkRejectPrefs
  vkImplicitFallbackPrefs.graphics.gpuFallback = gpuFallbackSoftware
  vkImplicitFallbackPrefs.graphics.fallbackExplicitInOverlay = false
  vkImplicitFallbackPrefs.graphics.fallbackExplicitInDefaults = true
  vkFields.clear()
  applyGraphics(vkFields, "intel", vkImplicitFallbackPrefs, missingRoots, uint32(getuid()), uint32(getuid()))
  if vkFields.getOrDefault("GSK_RENDERER") != "cairo" or
      vkFields.getOrDefault("LIBGL_ALWAYS_SOFTWARE") != "1":
    return false
  var vkFallbackPrefs = vkRejectPrefs
  vkFallbackPrefs.graphics.gpuFallback = gpuFallbackSoftware
  vkFields.clear()
  vkFields["DRI_PRIME"] = "stale"
  applyGraphics(vkFields, "intel", vkFallbackPrefs, missingRoots, uint32(getuid()), uint32(getuid()))
  if vkFields.getOrDefault("GSK_RENDERER") != "cairo" or
      vkFields.getOrDefault("LIBGL_ALWAYS_SOFTWARE") != "1" or
      vkFields.hasKey("DRI_PRIME"):
    return false
  true

