## Fixed WPE WebKit 2.54+ runtime entry. No user-facing URL or path arguments.
## Supports --supervised (Wayland UI) and --maintenance <op> (headless data manager).
import std/[os, posix, strutils, tables]
import identity, runtime_policy
{.compile: "engine_wpe.c".}

type
  NavigationCheck = proc(raw: cstring; data: pointer): cint {.cdecl.}
  PermissionCheck = proc(origin, feature: cstring; data: pointer): cint {.cdecl.}
  PermissionRememberCb = proc(origin, feature: cstring; allow: cint; data: pointer) {.cdecl.}
  PermissionResetCb = proc(data: pointer) {.cdecl.}

  EngineConfig {.bycopy.} = object
    app_id: cstring
    title: cstring
    initial_uri: cstring
    external_links: cstring
    popups: cstring
    appearance: cstring
    autoplay: cstring
    user_agent: cstring
    gpu_mode: cstring
    ephemeral: cint
    allow_http: cint
    javascript: cint
    webassembly: cint
    webgl: cint
    webgpu: cint
    webrtc: cint
    site_storage: cint
    service_workers: cint
    tracking: cint
    spellcheck: cint
    audio: cint
    background_audio: cint
    developer_extras: cint
    maximized: cint
    fullscreen: cint
    resizable: cint
    restore_window: cint
    video_decode: cint
    video_encode: cint
    width: cint
    height: cint
    zoom: cint
    download_limit_bytes: int64
    portal_mask: uint32
    control_fd: cint
    navigation_cb: NavigationCheck
    auth_origin_cb: NavigationCheck
    permission_cb: PermissionCheck
    remember_cb: PermissionRememberCb
    reset_perms_cb: PermissionResetCb
    cb_data: pointer

  RuntimeState = object
    request: RuntimeRequest
    originCache: Table[string, Table[string, string]] # O(1) origin -> feature -> decision

proc readAdmissionRaw(snapshot, control: cint; data: pointer; cap: csize_t;
                      maintenanceMode: cint): cint
  {.importc: "webapp_read_admission", cdecl.}
proc engineRunRaw(cfg: ptr EngineConfig): cint
  {.importc: "webapp_engine_run", cdecl.}
proc engineMaintenanceRaw(op: cstring): cint
  {.importc: "webapp_engine_maintenance", cdecl.}

proc boundedCString(raw: cstring; limit: int): string =
  if raw == nil: return ""
  var n = 0
  while n <= limit and raw[n] != '\0': inc n
  if n == 0 or n > limit: return ""
  result = newString(n)
  copyMem(addr result[0], raw, n)

proc navigationCb(raw: cstring; data: pointer): cint {.cdecl.} =
  if raw == nil or data == nil: return 0
  let s = boundedCString(raw, maxUrlBytes)
  if s.len == 0: return 0
  try:
    cint(ord(permittedNavigation(cast[ptr RuntimeState](data).request, s)))
  except CatchableError: 0

proc authOriginCb(raw: cstring; data: pointer): cint {.cdecl.} =
  if raw == nil or data == nil: return 0
  let s = boundedCString(raw, maxUrlBytes)
  if s.len == 0: return 0
  try:
    cint(ord(permittedAuthOrigin(cast[ptr RuntimeState](data).request, s)))
  except CatchableError: 0

proc decisionCode(d: string): cint =
  case d
  of "allow": 1
  of "ask": 2
  else: 0

proc permissionCb(originRaw, featureRaw: cstring; data: pointer): cint {.cdecl.} =
  ## Unified O(1) origin-bound evaluator:
  ##   0 = DENY, 1 = ALLOW, 2 = ASK (trusted out-of-content consent IPC).
  if featureRaw == nil or data == nil: return 0
  try:
    let st = cast[ptr RuntimeState](data)
    let feature = boundedCString(featureRaw, 64)
    if feature.len == 0 or feature notin validPermissionNames: return 0
    let origin = boundedCString(originRaw, 512)
    # 1. Root-administrator policy denials are strictly unoverridable
    if feature in st.request.policyDeniedPermissions: return 0
    # 2. Explicit per-origin override or remembered persistent grant takes precedence over app default
    if origin.len > 0 and st.originCache.hasKey(origin):
      let row = st.originCache[origin]
      if row.hasKey(feature):
        return decisionCode(row[feature])
    # 3. App-wide default permission
    let defaultDec = st.request.permissions.getOrDefault(feature, "deny")
    decisionCode(defaultDec)
  except CatchableError: 0

proc rememberCb(originRaw, featureRaw: cstring; allow: cint; data: pointer) {.cdecl.} =
  if originRaw == nil or featureRaw == nil or data == nil: return
  try:
    let st = cast[ptr RuntimeState](data)
    if st.request.ephemeral or not st.request.rememberPermissions: return
    let origin = boundedCString(originRaw, 512)
    let feature = boundedCString(featureRaw, 64)
    if origin.len == 0 or feature notin validPermissionNames: return
    if not st.originCache.hasKey(origin):
      if st.originCache.len >= maxRuntimeOriginPerms: return
      st.originCache[origin] = initTable[string, string]()
    st.originCache[origin][feature] = if allow != 0: "allow" else: "deny"
  except CatchableError:
    discard

proc resetPermsCb(data: pointer) {.cdecl.} =
  if data == nil: return
  try:
    let st = cast[ptr RuntimeState](data)
    st.originCache.clear()
    # Restore static config origin overrides while dropping dynamically remembered decisions
    for op in st.request.originPermissions:
      st.originCache[op.origin] = op.grants
  except CatchableError:
    discard

proc main(): int =
  let args = commandLineParams()
  if args == @["--installer-self-test"]:
    return (if runtimePolicySelfTest(): 0 else: 1)
  var maintenanceOp = ""
  if args == @["--supervised"]:
    discard
  elif args.len == 2 and args[0] == "--maintenance" and
      args[1] in ["clear-cache", "clear-cookies", "clear-site-data", "reset-permissions"]:
    maintenanceOp = args[1]
  else:
    return 64

  var bytes = newString(maxRuntimePacket)
  let count = readAdmissionRaw(3, 4, addr bytes[0], csize_t(bytes.len),
    cint(ord(maintenanceOp.len > 0)))
  if count <= 0 or count > cint(bytes.len): return 64
  defer: discard posix.close(4)
  bytes.setLen(int(count))
  var st = RuntimeState(
    request: decodeRuntime(bytes, uint32(getuid())),
    originCache: initTable[string, Table[string, string]](),
  )
  bytes.setLen(0)
  if st.request.maintenanceOp != maintenanceOp: return 64
  if maintenanceOp.len > 0:
    return int(engineMaintenanceRaw(maintenanceOp.cstring))

  for op in st.request.originPermissions:
    st.originCache[op.origin] = op.grants
  let appId = applicationId(st.request.id)
  var cfg = EngineConfig(
    app_id: appId.cstring,
    title: st.request.name.cstring,
    initial_uri: st.request.url.canonical.cstring,
    external_links: st.request.externalLinks.cstring,
    popups: st.request.popups.cstring,
    appearance: st.request.appearance.cstring,
    autoplay: st.request.autoplay.cstring,
    user_agent: st.request.userAgent.cstring,
    gpu_mode: st.request.gpuMode.cstring,
    ephemeral: cint(ord(st.request.ephemeral)),
    allow_http: cint(ord(st.request.allowHttp)),
    javascript: cint(ord(st.request.javascript)),
    webassembly: cint(ord(st.request.webassembly)),
    webgl: cint(ord(st.request.webgl)),
    webgpu: cint(ord(st.request.webgpu)),
    webrtc: cint(ord(st.request.webrtc)),
    site_storage: cint(ord(st.request.siteStorage)),
    service_workers: cint(ord(st.request.serviceWorkers)),
    tracking: cint(ord(st.request.tracking)),
    spellcheck: cint(ord(st.request.spellcheck)),
    audio: cint(ord(st.request.audio)),
    background_audio: cint(ord(st.request.backgroundAudio)),
    developer_extras: cint(ord(st.request.developerExtras)),
    maximized: cint(ord(st.request.maximized)),
    fullscreen: cint(ord(st.request.fullscreen)),
    resizable: cint(ord(st.request.resizable)),
    restore_window: cint(ord(st.request.restoreWindow)),
    video_decode: cint(ord(st.request.videoDecode)),
    video_encode: cint(ord(st.request.videoEncode)),
    width: cint(st.request.width),
    height: cint(st.request.height),
    zoom: cint(st.request.zoom),
    download_limit_bytes: st.request.downloadLimitBytes,
    portal_mask: st.request.portalMask,
    control_fd: 4.cint,
    navigation_cb: navigationCb,
    auth_origin_cb: authOriginCb,
    permission_cb: permissionCb,
    remember_cb: rememberCb,
    reset_perms_cb: resetPermsCb,
    cb_data: addr st,
  )
  int(engineRunRaw(addr cfg))

try:
  quit(main())
except CatchableError:
  stderr.writeLine("labwc-webapp-runtime: admitted payload rejected")
  quit(64)
