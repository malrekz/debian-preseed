## Typed runtime payload, never a Lua configuration reader. This packet is
## an immutable projection of the managed supervisor admission, not a grant.
## Shared by the WPE supervisor (encoder) and labwc-webapp-runtime (decoder).
import std/[strutils, tables]
when defined(webappFlatBuild):
  import native_webapp_identity
else:
  import identity

const
  maxRuntimePacket* = 48 * 1024
  maxRuntimeOrigins* = 64
  maxRuntimeOriginPerms* = 64
  maxUserAgentBytes* = 256
  maxDownloadLimitBytes* = 1024'i64 * 1024 * 1024
  runtimePacketHeader* = "webapp-runtime-v2"

  # Admitted WebPortal bitmask (matches N/ipc/dbus_proxy.nim WebPortal enum order)
  portalBitSettings* = 1'u32 shl 0
  portalBitFileChooser* = 1'u32 shl 1
  portalBitDocuments* = 1'u32 shl 2
  portalBitOpenUri* = 1'u32 shl 3
  portalBitNotification* = 1'u32 shl 4
  portalBitScreenCast* = 1'u32 shl 5
  portalBitCamera* = 1'u32 shl 6
  portalMaskValid* = 0x7F'u32

  validNavScopes* = ["app", "origins", "http"]
  validExternalLinks* = ["deny", "ask", "system-browser"]
  validPopups* = ["deny", "ask", "restricted"]
  validAppearances* = ["system", "light", "dark"]
  validAutoplays* = ["deny", "user-gesture"]
  validMaintenanceOps* = ["", "clear-cache", "clear-cookies", "clear-site-data", "reset-permissions"]
  validGpuModes* = ["software", "opengl"]
  validPermissionNames* = [
    "microphone", "camera", "screen_capture", "clipboard_read", "clipboard_write",
    "notifications", "geolocation", "persistent_storage", "pointer_lock",
    "fullscreen", "upload", "download", "midi", "gamepad"
  ]

type
  RuntimeOriginPermissions* = object
    origin*: string
    grants*: Table[string, string] # permission_name -> deny|ask|allow

  RuntimeRequest* = object
    uid*: uint32
    id*, instance*, userRevision*, webRevision*, managedRevision*: string
    name*: string
    url*: WebUrl
    ephemeral*, allowHttp*: bool
    navigationScope*, externalLinks*, popups*, appearance*, autoplay*, userAgent*: string
    javascript*, webassembly*, webgl*, webgpu*, webrtc*, siteStorage*, serviceWorkers*: bool
    tracking*, spellcheck*, audio*, backgroundAudio*, developerExtras*: bool
    maximized*, fullscreen*, resizable*, restoreWindow*, rememberPermissions*: bool
    width*, height*, zoom*: int
    downloadLimitBytes*: int64
    portalMask*: uint32
    gpuMode*: string
    videoDecode*, videoEncode*: bool
    maintenanceOp*: string
    origins*, authOrigins*: seq[string]
    permissions*: Table[string, string] # default per-app feature -> deny|ask|allow
    policyDeniedPermissions*: seq[string] # unoverridable root-policy denied features
    originPermissions*: seq[RuntimeOriginPermissions]

proc invalid() {.noreturn.} =
  raise newException(ValueError, "invalid admitted web runtime payload")

proc hexField(s: string; size: int): bool =
  s.len == size and s.allCharsInSet({'0'..'9', 'a'..'f'})

proc integerField(s: string; lo, hi: int64): int64 =
  if s.len notin 1..19 or (s.len > 1 and s[0] == '0') or
      not s.allCharsInSet({'0'..'9'}): invalid()
  var n = 0'i64
  for c in s:
    if n > (high(int64) - 9) div 10: invalid()
    n = n * 10 + int64(ord(c) - ord('0'))
  if n < lo or n > hi: invalid()
  n

proc bit(s: string): bool =
  if s == "1": return true
  if s != "0": invalid()

proc bitStr(v: bool): string =
  if v: "1" else: "0"

func isPermissionDecision(s: string): bool =
  s == "deny" or s == "ask" or s == "allow"

func isPermissionName(s: string): bool =
  case s
  of "microphone", "camera", "screen_capture", "clipboard_read", "clipboard_write",
      "notifications", "geolocation", "persistent_storage", "pointer_lock",
      "fullscreen", "upload", "download", "midi", "gamepad": true
  else: false

func isNavScope(s: string): bool =
  s == "app" or s == "origins" or s == "http"

func isExternalLinkPolicy(s: string): bool =
  s == "deny" or s == "ask" or s == "system-browser"

func isPopupPolicy(s: string): bool =
  s == "deny" or s == "ask" or s == "restricted"

func isAppearancePolicy(s: string): bool =
  s == "system" or s == "light" or s == "dark"

func isAutoplayPolicy(s: string): bool =
  s == "deny" or s == "user-gesture"

func isGpuMode(s: string): bool =
  s == "software" or s == "opengl"

func isMaintenanceOp(s: string): bool =
  case s
  of "", "clear-cache", "clear-cookies", "clear-site-data", "reset-permissions": true
  else: false

proc encodePermissionMap(m: Table[string, string]): string =
  var parts: seq[string]
  for i in 0 ..< validPermissionNames.len:
    let name = validPermissionNames[i]
    if m.hasKey(name):
      let d = m[name]
      if not isPermissionDecision(d): invalid()
      parts.add(name & "=" & d)
  parts.join(",")

proc decodePermissionMap(raw: string): Table[string, string] =
  result = initTable[string, string]()
  if raw.len == 0: return
  for entry in raw.split(','):
    let eq = entry.find('=')
    if eq <= 0 or eq >= entry.len - 1: invalid()
    let name = entry[0..<eq]
    let decision = entry[eq+1..^1]
    if not isPermissionName(name) or not isPermissionDecision(decision): invalid()
    if result.hasKey(name): invalid()
    result[name] = decision

proc permittedNavigation*(r: RuntimeRequest; raw: string): bool =
  ## Exact canonical origin matching for main-frame navigation.
  ## Applies navigationScope ("app" | "origins" | "http") plus authOrigins.
  result = false
  try:
    let url = webUrl(raw)
    if url.insecure and not r.allowHttp: return false
    if url.origin == r.url.origin: return true
    if url.origin in r.authOrigins: return true
    case r.navigationScope
    of "app": result = false
    of "origins": result = url.origin in r.origins
    of "http": result = true
    else: result = false
  except ValueError: result = false

proc permittedAuthOrigin*(r: RuntimeRequest; raw: string): bool =
  ## Restrict OAuth / login popups strictly to app origin or declared auth_origins.
  result = false
  try:
    let url = webUrl(raw)
    if url.insecure and not r.allowHttp: return false
    result = url.origin == r.url.origin or url.origin in r.authOrigins
  except ValueError: result = false

proc encodeRuntime*(r: RuntimeRequest): string =
  ## Deterministic NUL-delimited encoder matching decodeRuntime().
  if r.uid == 0 or not validId(r.id) or not hexField(r.instance, 32) or
      not hexField(r.userRevision, 64) or not hexField(r.webRevision, 64) or
      not hexField(r.managedRevision, 64): invalid()
  discard applicationId(r.id)
  if displayText(r.name, true) != r.name or r.url.canonical.len == 0 or
      (r.url.insecure and not r.allowHttp): invalid()
  if not isNavScope(r.navigationScope) or not isExternalLinkPolicy(r.externalLinks) or
      not isPopupPolicy(r.popups) or not isAppearancePolicy(r.appearance) or
      not isAutoplayPolicy(r.autoplay) or not isGpuMode(r.gpuMode) or
      not isMaintenanceOp(r.maintenanceOp): invalid()
  if r.userAgent.len > maxUserAgentBytes or (r.userAgent.len > 0 and displayText(r.userAgent) != r.userAgent):
    invalid()
  if r.width notin 240..8192 or r.height notin 160..8192 or r.zoom notin 50..300 or
      r.downloadLimitBytes notin 0'i64..maxDownloadLimitBytes or
      (r.portalMask and not portalMaskValid) != 0'u32: invalid()
  if r.origins.len > maxRuntimeOrigins or r.authOrigins.len > maxRuntimeOrigins or
      r.originPermissions.len > maxRuntimeOriginPerms: invalid()
  var fields: seq[string] = @[
    runtimePacketHeader,
    $r.uid, r.id, r.instance, r.userRevision, r.webRevision, r.managedRevision,
    r.name, r.url.canonical,
    (if r.ephemeral: "ephemeral" else: "persistent"),
    bitStr(r.allowHttp), r.navigationScope, r.externalLinks, r.popups,
    r.appearance, r.autoplay, r.userAgent,
    bitStr(r.javascript), bitStr(r.webassembly), bitStr(r.webgl), bitStr(r.webgpu),
    bitStr(r.webrtc), bitStr(r.siteStorage), bitStr(r.serviceWorkers),
    bitStr(r.tracking), bitStr(r.spellcheck), bitStr(r.audio), bitStr(r.backgroundAudio),
    bitStr(r.developerExtras), bitStr(r.maximized), bitStr(r.fullscreen),
    bitStr(r.resizable), bitStr(r.restoreWindow), bitStr(r.rememberPermissions),
    $r.width, $r.height, $r.zoom, $r.downloadLimitBytes,
    $r.portalMask, r.gpuMode, bitStr(r.videoDecode), bitStr(r.videoEncode),
    r.maintenanceOp, encodePermissionMap(r.permissions),
    (block:
      var deniedParts: seq[string]
      for i in 0 ..< validPermissionNames.len:
        let name = validPermissionNames[i]
        if name in r.policyDeniedPermissions: deniedParts.add(name)
      deniedParts.join(",")),
    $r.origins.len,
  ]
  for o in r.origins:
    if exactOrigin(o & "/") != o or (o.startsWith("http://") and not r.allowHttp): invalid()
    fields.add(o)
  fields.add($r.authOrigins.len)
  for o in r.authOrigins:
    if exactOrigin(o & "/") != o or (o.startsWith("http://") and not r.allowHttp): invalid()
    fields.add(o)
  fields.add($r.originPermissions.len)
  for op in r.originPermissions:
    if exactOrigin(op.origin & "/") != op.origin: invalid()
    fields.add(op.origin)
    fields.add(encodePermissionMap(op.grants))
  fields.add("")
  result = fields.join("\0")
  if result.len > maxRuntimePacket: invalid()

proc decodeRuntime*(raw: string; uid: uint32): RuntimeRequest =
  if raw.len notin 1..maxRuntimePacket or raw[^1] != '\0': invalid()
  let maxFields = 49 + maxRuntimeOrigins * 2 + maxRuntimeOriginPerms * 2 + 4
  let f = raw.split('\0', maxsplit = maxFields)
  if f.len < 49 or f[^1].len != 0 or f[0] != runtimePacketHeader: invalid()
  result.uid = uint32(integerField(f[1], 1, int64(high(int32))))
  if result.uid != uid or not validId(f[2]) or not hexField(f[3], 32) or
      not hexField(f[4], 64) or not hexField(f[5], 64) or not hexField(f[6], 64): invalid()
  discard applicationId(f[2])
  result.id = f[2]
  result.instance = f[3]
  result.userRevision = f[4]
  result.webRevision = f[5]
  result.managedRevision = f[6]
  result.name = displayText(f[7], true)
  result.url = webUrl(f[8])
  if result.url.canonical != f[8]: invalid()
  if f[9] != "persistent" and f[9] != "ephemeral": invalid()
  result.ephemeral = f[9] == "ephemeral"
  result.allowHttp = bit(f[10])
  if result.url.insecure and not result.allowHttp: invalid()
  if not isNavScope(f[11]) or not isExternalLinkPolicy(f[12]) or
      not isPopupPolicy(f[13]) or not isAppearancePolicy(f[14]) or
      not isAutoplayPolicy(f[15]): invalid()
  result.navigationScope = f[11]
  result.externalLinks = f[12]
  result.popups = f[13]
  result.appearance = f[14]
  result.autoplay = f[15]
  if f[16].len > maxUserAgentBytes or (f[16].len > 0 and displayText(f[16]) != f[16]): invalid()
  result.userAgent = f[16]
  result.javascript = bit(f[17])
  result.webassembly = bit(f[18])
  result.webgl = bit(f[19])
  result.webgpu = bit(f[20])
  result.webrtc = bit(f[21])
  result.siteStorage = bit(f[22])
  result.serviceWorkers = bit(f[23])
  result.tracking = bit(f[24])
  result.spellcheck = bit(f[25])
  result.audio = bit(f[26])
  result.backgroundAudio = bit(f[27])
  result.developerExtras = bit(f[28])
  result.maximized = bit(f[29])
  result.fullscreen = bit(f[30])
  result.resizable = bit(f[31])
  result.restoreWindow = bit(f[32])
  result.rememberPermissions = bit(f[33])
  result.width = int(integerField(f[34], 240, 8192))
  result.height = int(integerField(f[35], 160, 8192))
  result.zoom = int(integerField(f[36], 50, 300))
  result.downloadLimitBytes = integerField(f[37], 0, maxDownloadLimitBytes)
  result.portalMask = uint32(integerField(f[38], 0, int64(portalMaskValid)))
  if not isGpuMode(f[39]): invalid()
  result.gpuMode = f[39]
  result.videoDecode = bit(f[40])
  result.videoEncode = bit(f[41])
  if not isMaintenanceOp(f[42]): invalid()
  result.maintenanceOp = f[42]
  result.permissions = decodePermissionMap(f[43])
  if f[44].len > 0:
    for name in f[44].split(','):
      if not isPermissionName(name) or name in result.policyDeniedPermissions: invalid()
      result.policyDeniedPermissions.add(name)
  var idx = 45
  let originCount = int(integerField(f[idx], 0, maxRuntimeOrigins))
  inc idx
  if idx + originCount + 2 > f.len: invalid()
  var originRem = originCount
  while originRem > 0:
    dec originRem
    let origin = exactOrigin(f[idx] & "/")
    if origin != f[idx] or origin == result.url.origin or origin in result.origins or
        (origin.startsWith("http://") and not result.allowHttp): invalid()
    result.origins.add(origin)
    inc idx
  let authCount = int(integerField(f[idx], 0, maxRuntimeOrigins))
  inc idx
  if idx + authCount + 2 > f.len: invalid()
  var authRem = authCount
  while authRem > 0:
    dec authRem
    let origin = exactOrigin(f[idx] & "/")
    if origin != f[idx] or origin in result.authOrigins or
        (origin.startsWith("http://") and not result.allowHttp): invalid()
    result.authOrigins.add(origin)
    inc idx
  let opCount = int(integerField(f[idx], 0, maxRuntimeOriginPerms))
  inc idx
  if idx + opCount * 2 + 1 != f.len: invalid()
  var seenOrigins: seq[string]
  var opRem = opCount
  while opRem > 0:
    dec opRem
    let origin = exactOrigin(f[idx] & "/")
    if origin != f[idx] or origin in seenOrigins: invalid()
    seenOrigins.add(origin)
    let grants = decodePermissionMap(f[idx + 1])
    result.originPermissions.add(RuntimeOriginPermissions(origin: origin, grants: grants))
    inc idx, 2

proc runtimePolicySelfTest*(): bool =
  var r = RuntimeRequest(
    uid: 1000, id: "mail", instance: repeat("a", 32),
    userRevision: repeat("b", 64), webRevision: repeat("c", 64), managedRevision: repeat("d", 64),
    name: "Mail", url: webUrl("https://example.com/"), ephemeral: true,
    allowHttp: false, navigationScope: "origins", externalLinks: "ask",
    popups: "restricted", appearance: "system", autoplay: "user-gesture",
    userAgent: "", javascript: true, webassembly: true, webgl: false, webgpu: false,
    webrtc: false, siteStorage: true, serviceWorkers: true, tracking: true,
    spellcheck: false, audio: true, backgroundAudio: true, developerExtras: false,
    maximized: false, fullscreen: false, resizable: true, restoreWindow: true,
    rememberPermissions: false, width: 1024, height: 768, zoom: 100,
    downloadLimitBytes: 1024'i64 * 1024 * 64,
    portalMask: portalBitSettings or portalBitFileChooser or portalBitDocuments,
    gpuMode: "opengl", videoDecode: true, videoEncode: false, maintenanceOp: "",
    origins: @["https://cdn.example.com"],
    authOrigins: @["https://auth.example.com"],
    permissions: {"notifications": "ask", "geolocation": "deny"}.toTable,
    originPermissions: @[RuntimeOriginPermissions(
      origin: "https://example.com", grants: {"notifications": "allow"}.toTable)],
  )
  let raw = encodeRuntime(r)
  let decoded = decodeRuntime(raw, 1000)
  if decoded.id != "mail" or not decoded.ephemeral or
      decoded.origins != @["https://cdn.example.com"] or
      decoded.authOrigins != @["https://auth.example.com"] or
      decoded.permissions.getOrDefault("notifications") != "ask" or
      decoded.originPermissions.len != 1 or
      decoded.originPermissions[0].grants.getOrDefault("notifications") != "allow":
    return false
  if not permittedNavigation(decoded, "https://example.com/inbox") or
      not permittedNavigation(decoded, "https://cdn.example.com/app") or
      not permittedNavigation(decoded, "https://auth.example.com/login"):
    return false
  if not permittedAuthOrigin(decoded, "https://auth.example.com/oauth") or
      permittedAuthOrigin(decoded, "https://cdn.example.com/other"):
    return false
  for url in ["https://example.com.evil.test/", "http://example.com/",
              "https://example.com:444/", "https://example.com@evil.test/",
              "file:///etc/passwd", "javascript:void(0)", "https://evil.test/"]:
    if permittedNavigation(decoded, url): return false
  for invalidPacket in [raw & "extra\0", raw[0..^2],
                        raw.replace("1000\0mail", "1001\0mail"),
                        raw.replace("https://auth.example.com", "http://auth.example.com")]:
    var rejected = false
    try: discard decodeRuntime(invalidPacket, 1000)
    except ValueError: rejected = true
    if not rejected: return false
  true
