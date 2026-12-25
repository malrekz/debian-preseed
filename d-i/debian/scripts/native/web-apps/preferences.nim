## One closed typed configuration vocabulary; no runtime Lua and no
## managed-app/network authority. Omitted choices remain inherited.
import std/[algorithm, json, strutils, tables]
when defined(webappFlatBuild):
  import native_webapp_identity, native_webapp_literal
else:
  import identity, literal

const
  maxRegistrations* = 1024
  maxOrigins* = 64
  maxDownloadBytes* = 1024'i64 * 1024 * 1024

type
  ProfileMode* = enum persistent = "persistent", ephemeral = "ephemeral"
  WebSetting* = enum
    width = "width", height = "height", zoom = "zoom_percent",
    maximized = "maximized", fullscreen = "fullscreen", resizable = "resizable",
    restoreWindow = "restore_window", appearance = "appearance",
    allowHttp = "allow_http", navigationScope = "navigation_scope",
    origins = "origins", authOrigins = "auth_origins",
    externalLinks = "external_links", popups = "popups",
    javascript = "javascript", webassembly = "webassembly", webgl = "webgl",
    webgpu = "webgpu", webrtc = "webrtc", siteStorage = "site_storage",
    serviceWorkers = "service_workers", trackingPrevention = "tracking_prevention",
    spellcheck = "spellcheck", autoplay = "autoplay", backgroundAudio = "background_audio",
    userAgent = "user_agent", developerExtras = "developer_extras",
    acceleration = "acceleration", renderer = "renderer", gpu = "gpu",
    gpuFallback = "gpu_fallback", videoDecode = "video_decode",
    videoEncode = "video_encode", audioOutput = "audio_output",
    networkOnline = "network_online", networkProfile = "network_profile",
    cpuWeight = "cpu_weight", memoryMax = "memory_max_bytes", tasksMax = "tasks_max",
    startTimeout = "start_timeout_sec", stopTimeout = "stop_timeout_sec",
    rememberPermissions = "remember_permissions", permissions = "permissions",
    originPermissions = "origin_permissions"
  Permission* = enum
    microphone, camera, screenCapture = "screen_capture",
    clipboardRead = "clipboard_read", clipboardWrite = "clipboard_write",
    notifications, geolocation, persistentStorage = "persistent_storage",
    pointerLock = "pointer_lock", fullScreenPermission = "fullscreen",
    upload, download, midi, gamepad
  Decision* = enum deny, ask, allow
  PermissionRequest* = object
    feature*: Permission
    decision*: Decision
  OriginPermissionRequest* = object
    origin*: string
    requests*: seq[PermissionRequest]
  ValueKind* = enum boolValue, intValue, choiceValue, textValue, originsValue,
                         permissionsValue, originPermissionsValue
  SettingValue* = object
    case kind*: ValueKind
    of boolValue: enabled*: bool
    of intValue: number*: BiggestInt
    of choiceValue, textValue: text*: string
    of originsValue: values*: seq[string]
    of permissionsValue: grants*: seq[PermissionRequest]
    of originPermissionsValue: byOrigin*: seq[OriginPermissionRequest]
  Settings* = Table[WebSetting, SettingValue]
  WebRecord* = object
    id*, name*, comment*: string
    url*: WebUrl
    profile*: ProfileMode
    categories*: seq[string]
    settings*: Settings
  Policy* = object
    allowHttp*, allowDeveloperExtras*, allowExternalOpen*, allowArbitraryOrigins*: bool
    registryLimit*, originLimit*: int
    downloadLimit*: BiggestInt
    deniedPermissions*: set[Permission]
  EffectiveSettings* = object
    requested*, effective*: Settings
    locked*: set[WebSetting]
    deniedPermissions*: set[Permission]

proc invalid() {.noreturn.} =
  raise newException(ValueError, "unknown or invalid web application preference")

proc strictEnum*[E: enum](value: string): E =
  for candidate in E:
    if $candidate == value: return candidate
  invalid()

proc stringValue(n: JsonNode): string =
  if n.kind != JString: invalid()
  n.getStr()

proc booleanValue(n: JsonNode): bool =
  if n.kind != JBool: invalid()
  n.getBool()

proc numberValue(n: JsonNode; lo, hi: BiggestInt): BiggestInt =
  if n.kind != JInt: invalid()
  result = n.getBiggestInt()
  if result < lo or result > hi: invalid()

proc arrayValue(n: JsonNode; maximum: int): seq[JsonNode] =
  if n.kind == JObject and n.len == 0: return
  if n.kind != JArray or n.len > maximum: invalid()
  for v in n.items: result.add(v)

proc choice(n: JsonNode; permitted: openArray[string]): SettingValue =
  let v = stringValue(n)
  if v notin permitted: invalid()
  SettingValue(kind: choiceValue, text: v)

proc permitMap(n: JsonNode): seq[PermissionRequest] =
  if n.kind != JObject: invalid()
  for key, value in n.pairs:
    let feature = strictEnum[Permission](key)
    let decision = strictEnum[Decision](stringValue(value))
    # These are requests, never OS grants. Capture is always ask-or-deny,
    # and permissions with no trusted enforcement cannot be auto-approved.
    if decision == allow and feature in {microphone, camera, screenCapture,
        clipboardRead, upload, download, geolocation, midi, gamepad}: invalid()
    result.add(PermissionRequest(feature: feature, decision: decision))

proc decodeSetting*(key: WebSetting; n: JsonNode): SettingValue =
  case key
  of width: result = SettingValue(kind: intValue, number: numberValue(n, 240, 8192))
  of height: result = SettingValue(kind: intValue, number: numberValue(n, 160, 8192))
  of zoom: result = SettingValue(kind: intValue, number: numberValue(n, 50, 300))
  of cpuWeight: result = SettingValue(kind: intValue, number: numberValue(n, 1, 10000))
  of memoryMax: result = SettingValue(kind: intValue, number: numberValue(n, 67108864, 1099511627776'i64))
  of tasksMax: result = SettingValue(kind: intValue, number: numberValue(n, 16, 4096))
  of startTimeout: result = SettingValue(kind: intValue, number: numberValue(n, 1, 120))
  of stopTimeout: result = SettingValue(kind: intValue, number: numberValue(n, 1, 20))
  of appearance: result = choice(n, ["system", "light", "dark"])
  of navigationScope: result = choice(n, ["app", "origins", "http"])
  of externalLinks: result = choice(n, ["deny", "ask", "system-browser"])
  of popups: result = choice(n, ["deny", "ask", "restricted"])
  of autoplay: result = choice(n, ["deny", "user-gesture"])
  of renderer: result = choice(n, ["auto", "opengl", "vulkan", "software", "cairo"])
  of gpu: result = choice(n, ["auto", "intel", "nvidia"])
  of gpuFallback: result = choice(n, ["reject", "software"])
  of acceleration, videoDecode, videoEncode:
    result = choice(n, ["auto", "required", "disabled"])
  of origins, authOrigins:
    result = SettingValue(kind: originsValue)
    for v in arrayValue(n, maxOrigins):
      let origin = exactOrigin(stringValue(v))
      if origin in result.values: invalid()
      result.values.add(origin)
  of userAgent:
    let v = displayText(stringValue(n))
    if v.len > 256: invalid()
    result = SettingValue(kind: textValue, text: v)
  of networkProfile:
    let v = stringValue(n)
    if v.len notin 1..64 or v[0] notin {'a'..'z'} or
        not v.allCharsInSet({'a'..'z', '0'..'9', '_', '-'}): invalid()
    result = SettingValue(kind: textValue, text: v)
  of permissions:
    result = SettingValue(kind: permissionsValue, grants: permitMap(n))
  of originPermissions:
    if n.kind != JObject or n.len > maxOrigins: invalid()
    result = SettingValue(kind: originPermissionsValue)
    for origin, grants in n.pairs:
      let canonical = exactOrigin(origin)
      for existing in result.byOrigin:
        if existing.origin == canonical: invalid()
      result.byOrigin.add(OriginPermissionRequest(origin: canonical, requests: permitMap(grants)))
  else: result = SettingValue(kind: boolValue, enabled: booleanValue(n))

proc decodeSettings(n: JsonNode): Settings =
  if n.kind != JObject: invalid()
  for name, value in n.pairs:
    let key = strictEnum[WebSetting](name)
    result[key] = decodeSetting(key, value)

proc parseDefaults*(source: string): Settings =
  # Defaults cannot contain an app ID, URL, profile, origin list, or grants
  # for a particular site. Administrator and personal precedence is separate.
  result = decodeSettings(decodeLiteral(source))
  for key in {origins, authOrigins, originPermissions}:
    if result.hasKey(key): invalid()

proc categoryValue*(category: string): string =
  case category
  of "Network", "Office", "Utility", "Development",
      "Education", "Game", "Graphics", "AudioVideo", "Science", "Settings": category
  else: invalid()

proc decodeRecord(n: JsonNode; expectedId: string): WebRecord =
  if n.kind != JObject: invalid()
  for key, value in n.pairs:
    case key
    of "id": result.id = stringValue(value)
    of "name": result.name = displayText(stringValue(value), true)
    of "comment": result.comment = displayText(stringValue(value))
    of "url": result.url = webUrl(stringValue(value))
    of "profile": result.profile = strictEnum[ProfileMode](stringValue(value))
    of "categories":
      for entry in arrayValue(value, 16):
        let category = categoryValue(stringValue(entry))
        if category in result.categories: invalid()
        result.categories.add(category)
    of "settings": result.settings = decodeSettings(value)
    else: invalid()
  if not n.hasKey("profile") or result.id != expectedId or result.name.len == 0 or
      result.url.canonical.len == 0: invalid()
  discard applicationId(result.id)

proc parseRecord*(source, expectedId: string): WebRecord =
  decodeRecord(decodeLiteral(source), expectedId)

# Portable preferences are explicitly allowlisted. Origin-specific requests,
# custom user agents, managed authority and prior permission choices stay local.
const portableSettings* = {width, height, zoom, maximized, fullscreen,
  resizable, restoreWindow, appearance, allowHttp, navigationScope, externalLinks,
  popups, javascript, webassembly, webgl, webgpu, webrtc, siteStorage,
  serviceWorkers, trackingPrevention, spellcheck, autoplay, backgroundAudio,
  developerExtras, acceleration, renderer, gpu, gpuFallback, videoDecode,
  videoEncode, audioOutput, networkOnline, rememberPermissions}

proc parseImport*(source: string): WebRecord =
  let table = decodeLiteral(source)
  if not table.hasKey("id"): invalid()
  result = decodeRecord(table, stringValue(table["id"]))
  for key in result.settings.keys:
    if key notin portableSettings: invalid()

proc portableRecord*(record: WebRecord): WebRecord =
  result = record
  result.url = webUrl(record.url.origin & "/")
  result.settings = initTable[WebSetting, SettingValue]()
  for key in portableSettings:
    if record.settings.hasKey(key):
      result.settings[key] = record.settings[key]

proc parsePolicy*(source: string): Policy =
  let n = decodeLiteral(source)
  # Require the complete closed policy to reject missing/corrupt root assets
  # in admission. No field grants firewall, portal or resource authority.
  if n.len != 8: invalid()
  for key, value in n.pairs:
    case key
    of "allow_http": result.allowHttp = booleanValue(value)
    of "allow_developer_extras": result.allowDeveloperExtras = booleanValue(value)
    of "allow_external_open": result.allowExternalOpen = booleanValue(value)
    of "allow_arbitrary_origins": result.allowArbitraryOrigins = booleanValue(value)
    of "registry_limit": result.registryLimit = int(numberValue(value, 1, maxRegistrations))
    of "origin_limit": result.originLimit = int(numberValue(value, 1, maxOrigins))
    of "download_limit_bytes": result.downloadLimit = numberValue(value, 1, maxDownloadBytes)
    of "deny_permissions":
      for entry in arrayValue(value, ord(high(Permission)) + 1):
        let feature = strictEnum[Permission](stringValue(entry))
        if feature in result.deniedPermissions: invalid()
        result.deniedPermissions.incl(feature)
    else: invalid()

proc luaString*(text: string): string =
  # The shared literal scanner permits exactly these escapes.
  result = "\""
  for c in text:
    if ord(c) < 32 or ord(c) == 127: invalid()
    if c in {'\\', '"'}: result.add('\\')
    result.add(c)
  result.add('"')

proc luaList(values: openArray[string]): string =
  var fields: seq[string]
  for v in values: fields.add(luaString(v))
  "{" & fields.join(", ") & "}"

proc luaPermissions(values: openArray[PermissionRequest]): string =
  var fields: seq[string]
  for feature in Permission:
    for v in values:
      if v.feature == feature:
        fields.add($feature & "=" & luaString($v.decision))
  "{" & fields.join(", ") & "}"

proc luaValue(v: SettingValue): string =
  case v.kind
  of boolValue: $(v.enabled)
  of intValue: $v.number
  of choiceValue, textValue: luaString(v.text)
  of originsValue: luaList(v.values)
  of permissionsValue: luaPermissions(v.grants)
  of originPermissionsValue:
    var fields: seq[string]
    # The Lua table iteration order is unspecified. Canonical serialization
    # must not depend on insertion order or a LuaJIT hash seed.
    var entries = v.byOrigin
    entries.sort(proc(a, b: OriginPermissionRequest): int = cmp(a.origin, b.origin))
    for entry in entries:
      fields.add("[" & luaString(entry.origin) & "]=" & luaPermissions(entry.requests))
    "{" & fields.join(", ") & "}"

proc luaSettings(settings: Settings): string =
  var fields: seq[string]
  for key in WebSetting:
    if settings.hasKey(key):
      fields.add($key & "=" & luaValue(settings[key]))
  "{" & fields.join(", ") & "}"

proc serializeDefaults*(settings: Settings): string =
  result = "return " & luaSettings(settings) & "\n"
  discard parseDefaults(result)

proc serializeRecord*(r: WebRecord): string =
  discard applicationId(r.id)
  result = "return {\n  id=" & luaString(r.id) & ",\n  name=" & luaString(r.name) &
    ",\n  url=" & luaString(r.url.canonical) & ",\n  profile=" & luaString($r.profile) &
    ",\n  comment=" & luaString(r.comment) & ",\n  categories=" & luaList(r.categories) &
    ",\n  settings=" & luaSettings(r.settings) & "\n}\n"
  discard parseRecord(result, r.id)

proc fallback(): Settings =
  # Truly compiled safe requests, without evaluating Lua or allocating a
  # second parsed tree for every effective-policy resolution.
  for (key, value) in [(width, 1024), (height, 768), (zoom, 100)]:
    result[key] = SettingValue(kind: intValue, number: BiggestInt(value))
  for (key, value) in [(appearance, "system"), (navigationScope, "app"),
      (externalLinks, "deny"), (popups, "deny"), (autoplay, "user-gesture"),
      (acceleration, "auto"), (renderer, "auto"), (gpu, "auto"),
      (gpuFallback, "reject"), (videoDecode, "auto"), (videoEncode, "disabled")]:
    result[key] = SettingValue(kind: choiceValue, text: value)
  for key in {maximized, fullscreen, allowHttp, webgl, webgpu, webrtc, spellcheck,
      backgroundAudio, developerExtras, rememberPermissions}:
    result[key] = SettingValue(kind: boolValue, enabled: false)
  for key in {resizable, restoreWindow, javascript, webassembly, siteStorage,
      serviceWorkers, trackingPrevention, audioOutput, networkOnline}:
    result[key] = SettingValue(kind: boolValue, enabled: true)
  var requests = SettingValue(kind: permissionsValue)
  for feature in Permission:
    requests.grants.add(PermissionRequest(feature: feature,
      decision: if feature in {geolocation, midi, gamepad}: deny else: ask))
  result[permissions] = requests

proc resolveSettings*(system, personal, app: Settings; policy: Policy): EffectiveSettings =
  result.requested = fallback()
  for overlay in [system, personal, app]:
    for key, value in overlay.pairs:
      if key == permissions and result.requested.hasKey(key):
        var merged = result.requested[key]
        for request in value.grants:
          var found = false
          for existing in merged.grants.mitems:
            if existing.feature == request.feature:
              existing.decision = request.decision
              found = true
              break
          if not found: merged.grants.add(request)
        result.requested[key] = merged
      else: result.requested[key] = value
  result.effective = result.requested
  result.deniedPermissions = policy.deniedPermissions
  template restrictBoolean(key: WebSetting; permitted: bool) =
    if not permitted:
      result.locked.incl(key)
      result.effective[key] = SettingValue(kind: boolValue, enabled: false)
  restrictBoolean(allowHttp, policy.allowHttp)
  restrictBoolean(developerExtras, policy.allowDeveloperExtras)
  if result.effective.hasKey(permissions):
    var restricted = result.effective[permissions]
    for request in restricted.grants.mitems:
      if request.feature in policy.deniedPermissions: request.decision = deny
    result.effective[permissions] = restricted
  if result.effective.hasKey(originPermissions):
    var restricted = result.effective[originPermissions]
    for entry in restricted.byOrigin.mitems:
      for request in entry.requests.mitems:
        if request.feature in policy.deniedPermissions: request.decision = deny
    result.effective[originPermissions] = restricted
  if not policy.allowExternalOpen:
    result.locked.incl(externalLinks)
    result.effective[externalLinks] = SettingValue(kind: choiceValue, text: "deny")
  if not policy.allowArbitraryOrigins and result.requested[navigationScope].text == "http":
    result.locked.incl(navigationScope)
    result.effective[navigationScope] = SettingValue(kind: choiceValue, text: "app")
  for key in {origins, authOrigins}:
    if result.requested.hasKey(key):
      let entries = result.requested[key].values
      if entries.len > policy.originLimit: invalid()
      for origin in entries:
        if origin.startsWith("http://") and not result.effective[allowHttp].enabled: invalid()
  if result.requested.hasKey(originPermissions):
    let entries = result.requested[originPermissions].byOrigin
    if entries.len > policy.originLimit: invalid()
    for entry in entries:
      if entry.origin.startsWith("http://") and not result.effective[allowHttp].enabled: invalid()

const
  unavailableRuntimeSettings* = {webassembly, resizable, videoEncode}

proc validateResolvedRequested*(r: WebRecord; resolved: EffectiveSettings; policy: Policy) =
  if r.url.insecure and not resolved.effective[allowHttp].enabled:
    raise newException(ValueError, "HTTP requires an explicitly permitted preference")
  if r.settings.hasKey(webassembly) and not r.settings[webassembly].enabled:
    raise newException(ValueError, "webassembly toggle is unavailable in WPE WebKit 2.54")
  if r.settings.hasKey(resizable) and not r.settings[resizable].enabled:
    raise newException(ValueError, "resizable toggle is unavailable in WPEPlatform 2.54")
  if r.settings.hasKey(videoEncode) and r.settings[videoEncode].text != "disabled":
    raise newException(ValueError, "video_encode toggle is unavailable in WPE WebKit 2.54")
  for key in resolved.locked:
    if r.settings.hasKey(key):
      let requested = r.settings[key]
      let effective = resolved.effective[key]
      if luaValue(requested) != luaValue(effective):
        raise newException(ValueError, "web preference is restricted by administrator policy")
  if r.settings.hasKey(permissions):
    for request in r.settings[permissions].grants:
      if request.feature in policy.deniedPermissions and request.decision != deny:
        raise newException(ValueError, "website permission is restricted by administrator policy")
  if r.settings.hasKey(originPermissions):
    for entry in r.settings[originPermissions].byOrigin:
      for request in entry.requests:
        if request.feature in policy.deniedPermissions and request.decision != deny:
          raise newException(ValueError, "origin permission is restricted by administrator policy")
  # OS grants, managed app/network ceilings and verified WPE API availability
  # are separate admission checks; this procedure does not authorize launch.

proc admitRequested*(r: WebRecord; system, personal: Settings; policy: Policy) =
  validateResolvedRequested(r, resolveSettings(system, personal, r.settings, policy), policy)

proc permissionJson(values: openArray[PermissionRequest]): JsonNode =
  result = newJObject()
  for feature in Permission:
    for request in values:
      if request.feature == feature:
        result[$feature] = newJString($request.decision)

proc preferenceJson*(key: WebSetting; value: SettingValue): JsonNode =
  ## Report typed, sanitized preferences rather than executable text or
  ## private browsing URLs. Custom user agents may contain identifiers and
  ## are represented only by whether they are configured.
  if key == userAgent:
    return %*{"configured": value.text.len > 0}
  case value.kind
  of boolValue: result = newJBool(value.enabled)
  of intValue: result = newJInt(value.number)
  of choiceValue, textValue: result = newJString(value.text)
  of originsValue: result = %value.values
  of permissionsValue: result = permissionJson(value.grants)
  of originPermissionsValue:
    result = newJObject()
    for entry in value.byOrigin:
      result[entry.origin] = permissionJson(entry.requests)

proc preferenceState*(resolved: EffectiveSettings; system, personal, app: Settings;
                      policy: Policy; rootAvailable: bool): JsonNode =
  ## This is an administrative preference projection only. Neither WebKit
  ## capabilities nor managed-app/network, portal or OS consent have been
  ## evaluated by this ordinary-user registry owner.
  result = newJObject()
  for key in WebSetting:
    if not resolved.requested.hasKey(key): continue
    let requested = preferenceJson(key, resolved.requested[key])
    let effective =
      if rootAvailable: preferenceJson(key, resolved.effective[key])
      else: newJNull()
    let source = if key == permissions: "merged"
                 elif app.hasKey(key): "application"
                 elif personal.hasKey(key): "personal"
                 elif system.hasKey(key): "system"
                 else: "compiled"
    var row = %*{"requested": requested, "policy_effective": effective,
                 "source": source, "locked": rootAvailable and key in resolved.locked,
                 "unavailable": key in unavailableRuntimeSettings,
                 "runtime_evaluated": false}
    if key in {permissions, originPermissions} and rootAvailable:
      var denied = newJArray()
      for feature in Permission:
        if feature in policy.deniedPermissions: denied.add(newJString($feature))
      row["administrator_denied"] = denied
    result[$key] = row

proc preferenceState*(system, personal, app: Settings; policy: Policy;
                      rootAvailable: bool): JsonNode =
  preferenceState(resolveSettings(system, personal, app, policy),
                  system, personal, app, policy, rootAvailable)
