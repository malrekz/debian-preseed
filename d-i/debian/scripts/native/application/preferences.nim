## Managed application preference input (Schema 2).
## Build/stage the C evaluator alongside this module with LuaJIT pkg-config.
## The admitted session reads defaults.lua and only the selected app overlay.
import std/[algorithm, strutils, tables]
from std/unicode import validateUtf8
import native_app_capabilities, native_trusted_paths

{.compile: "native_app_preferences_eval.c".}

const
  maxSourceBytes = 64 * 1024
  outputSize = 256
  aliasOutputSize = 4608
  preferenceOutputSize* = 16384
  prefVarOffset = 320
  prefAbiVersion* = 2'u8
  windowSize = 129
  profileSize = 65

  # Header offsets matching preferences_eval.c
  offMagic = 0
  offUsedBytes = 4
  offMode = 8
  offModeSet = 9
  offActions = 10
  offDisplayBackend = 15
  offDisplayXwayland = 16
  offGfxAccel = 17
  offGfxRenderer = 18
  offGfxFlags = 19
  offGfxReserved = 20
  offGfxVdec = 21
  offGfxVenc = 22
  offGfxWebgl = 23
  offGfxWebgpu = 24
  offGfxFallback = 25
  offStorMode = 26
  offStorPconfig = 27
  offStorPdata = 28
  offStorPcache = 29
  offStorPstate = 30
  offStorSharetmp = 31
  offStorDocportal = 32
  offStorIntTheme = 33
  offStorIntMedia = 34
  offStorIntWorkspace = 35
  offStorIntMessaging = 36
  offStorIntDatabase = 37
  offStorIntVendor = 38
  offStorIntShares = 39
  offStorMapsPresent = 40
  offNetEnabled = 41
  offNetProxy = 42
  offResources = 43
  offDbus = 56
  offDbusMprisApp = 63
  offPortalServices = 64
  offDiagEnabled = 72
  offDiagProfile = 73
  offDiagRecEnv = 74
  offDiagRecGpu = 75
  offDiagRecLife = 76
  offDiagRetention = 77
  offDiagMaxBytes = 78
  offTrCpuWeight = 82
  offTrIoWeight = 84
  offTrNice = 86
  offTrTimeoutStart = 88
  offTrTimeoutStop = 90
  offTrFlags = 92
  offTrMemMax = 96
  offTrTasksMax = 104
  offNetProfile = 108
  offWindowId = 173
  offPortalServicesExt = 302
  offNetAllowedPresent = 304
  offOverlayFlags = 305
  offActionNormal = 306

  modeNames* = ["auto", "launch", "intel", "nvidia", "pure-privacy", "temporary"]
  desktopActionNames* = ["Launch", "IntelAccelerated", "NvidiaAccelerated",
                         "PurePrivacy", "TemporaryProfile"]
  minMemoryMaxBytes* = 67108864'u64      # 64 MiB
  maxMemoryMaxBytes* = 1099511627776'u64 # 1 TiB
  minDiagMaxBytes* = 65536'u32           # 64 KiB
  maxDiagMaxBytes* = 8388608'u32         # 8 MiB

type
  PreferenceScope* = enum
    prefScopeNamed, prefScopeGeneric, prefScopeService
  GateState* = enum
    gateUnset, gateFalse, gateTrue
  DisplayBackend* = enum
    displayBackendUnset, displayBackendWayland, displayBackendNone
  GraphicsRenderer* = enum
    rendererUnset, rendererAuto, rendererOpengl, rendererVulkan,
    rendererSoftware, rendererCairo
  GpuFallback* = enum
    gpuFallbackUnset, gpuFallbackSoftware, gpuFallbackReject
  StorageModePreference* = enum
    storagePrefUnset, storagePrefAccount, storagePrefPersistent,
    storagePrefPrivateTmpfs, storagePrefRam, storagePrefDedicated
  MountAccess* = enum
    mountAccessUnset, mountDeny, mountRo, mountRw
  NetworkProxyPolicy* = enum
    proxyPolicyUnset, proxyPolicyProfile, proxyPolicyForbid
  ResourceGate* = enum
    resCamera, resUsb, resUsbHotplug, resHidraw, resGameDevices,
    resGpuDevices, resScreenCapture, resPrinting, resRemovableMedia,
    resSshAgent, resGpgAgent, resDevops, resContainerApi
  DbusPermission* = enum
    dbusPortals, dbusNotifications, dbusSecrets, dbusStatusNotifier,
    dbusUPower, dbusLoginInhibitor, dbusMediaPlayer
  PortalService* = enum
    portalFileChooser, portalDocuments, portalOpenUri,
    portalScreenCast, portalScreenshot, portalPrint, portalNotification,
    portalCamera, portalSettings
  DiagnosticsProfile* = enum
    diagProfileUnset, diagNone, diagGraphics, diagGtk, diagQt,
    diagElectron, diagXwayland, diagFull

  DisplayPreferences* = object
    backend*: DisplayBackend
    xwaylandCompatibility*: GateState
    windowId*: string

  GraphicsPreferences* = object
    acceleration*: GateState
    renderer*: GraphicsRenderer
    videoDecode*, videoEncode*, webgl*, webgpu*: GateState
    gpuFallback*: GpuFallback
    rendererExplicitInOverlay*, fallbackExplicitInOverlay*: bool
    rendererExplicitInDefaults*, fallbackExplicitInDefaults*: bool

  StorageIntegrationPreferences* = object
    theme*, media*: GateState
    workspace*: MountAccess
    nativeMessaging*, database*, vendorState*, externalShares*: GateState

  StoragePreferences* = object
    mode*: StorageModePreference
    persistConfig*, persistData*, persistCache*, persistState*: GateState
    shareTemp*, documentPortal*: GateState
    homeMountsExplicit*, persistentPathsExplicit*, runtimeMembersExplicit*,
      absoluteMembersExplicit*, integrationMembersExplicit*: bool
    homeMounts*: Table[string, MountAccess]
    persistentPaths*: Table[string, bool]
    runtimeMembers*: Table[string, bool]
    absoluteMembers*: Table[string, bool]
    integrationMembers*: Table[string, bool]
    integration*: StorageIntegrationPreferences

  NetworkPreferences* = object
    enabled*: GateState
    profile*: string
    allowedProfiles*: seq[string]
    allowedProfilesExplicit*: bool
    proxy*: NetworkProxyPolicy

  NetworkSelectorProjection* = object
    policyRevision*: string
    profile*: string
    allowedProfiles*: seq[string]
    disabled*: bool
    forbidProxy*: bool

  DiagnosticsPreferences* = object
    enabled*: GateState
    profile*: DiagnosticsProfile
    recordEnvironment*, recordGpu*, recordLifecycle*: GateState
    maxBytes*: uint32
    retentionCount*: int

  TransientPreferences* = object
    cpuWeight*, ioWeight*, niceEncoded*, timeoutStartSec*, timeoutStopSec*: int
    memoryMaxBytes*: uint64
    tasksMax*: uint32
    cpuWeightExplicit*, ioWeightExplicit*, niceExplicit*: bool
    memoryMaxExplicit*, tasksMaxExplicit*, argumentsExplicit*: bool
    arguments*: seq[string]

  ApplicationPreferences* = object
    scope*: PreferenceScope
    identity*: string
    overlayPresent*: bool
    policyRevision*: string
    transient*: TransientPreferences
    mode*: LaunchMode
    modeExplicit*: bool
    actions*: array[LaunchMode, GateState]
    normalAction*: GateState
    disabledActions*: set[LaunchMode]
    display*: DisplayPreferences
    graphics*: GraphicsPreferences
    storage*: StoragePreferences
    network*: NetworkPreferences
    resources*: array[ResourceGate, GateState]
    dbusGates*: array[DbusPermission, GateState]
    dbusMprisApp*: string
    portalServices*: array[PortalService, GateState]
    restrictedDbus*, enabledDbus*: set[DbusPermission]
    dbusExplicitInOverlay*, peripheralDenyExplicitInOverlay*: bool
    diagnostics*: DiagnosticsPreferences

proc evaluateRaw(mapping: cint; first: cstring; firstSize: csize_t;
                 second: cstring; secondSize: csize_t; output: pointer; outputSize: csize_t): cint
  {.importc: "managed_preferences_evaluate", cdecl.}
proc directoryRaw(path: cstring; owner: uint32; publication: cint): cint
  {.importc: "managed_preferences_directory", cdecl.}

proc reject(reason = "managed application preferences rejected") {.noreturn.} =
  raise newException(ValueError, reason)

# Compact pure-Nim SHA-256 for cryptographic policy revision binding without
# adding external module dependencies to every consumer build closure.
proc rotr32(x: uint32; n: int): uint32 {.inline.} =
  (x shr n) or (x shl (32 - n))

proc policyDigest*(defaults, application: string): string =
  const k: array[64, uint32] = [
    0x428a2f98'u32, 0x71374491'u32, 0xb5c0fbcf'u32, 0xe9b5dba5'u32,
    0x3956c25b'u32, 0x59f111f1'u32, 0x923f82a4'u32, 0xab1c5ed5'u32,
    0xd807aa98'u32, 0x12835b01'u32, 0x243185be'u32, 0x550c7dc3'u32,
    0x72be5d74'u32, 0x80deb1fe'u32, 0x9bdc06a7'u32, 0xc19bf174'u32,
    0xe49b69c1'u32, 0xefbe4786'u32, 0x0fc19dc6'u32, 0x240ca1cc'u32,
    0x2de92c6f'u32, 0x4a7484aa'u32, 0x5cb0a9dc'u32, 0x76f988da'u32,
    0x983e5152'u32, 0xa831c66d'u32, 0xb00327c8'u32, 0xbf597fc7'u32,
    0xc6e00bf3'u32, 0xd5a79147'u32, 0x06ca6351'u32, 0x14292967'u32,
    0x27b70a85'u32, 0x2e1b2138'u32, 0x4d2c6dfc'u32, 0x53380d13'u32,
    0x650a7354'u32, 0x766a0abb'u32, 0x81c2c92e'u32, 0x92722c85'u32,
    0xa2bfe8a1'u32, 0xa81a664b'u32, 0xc24b8b70'u32, 0xc76c51a3'u32,
    0xd192e819'u32, 0xd6990624'u32, 0xf40e3585'u32, 0x106aa070'u32,
    0x19a4c116'u32, 0x1e376c08'u32, 0x2748774c'u32, 0x34b0bcb5'u32,
    0x391c0cb3'u32, 0x4ed8aa4a'u32, 0x5b9cca4f'u32, 0x682e6ff3'u32,
    0x748f82ee'u32, 0x78a5636f'u32, 0x84c87814'u32, 0x8cc70208'u32,
    0x90befffa'u32, 0xa4506ceb'u32, 0xbef9a3f7'u32, 0xc67178f2'u32]
  var h: array[8, uint32] = [
    0x6a09e667'u32, 0xbb67ae85'u32, 0x3c6ef372'u32, 0xa54ff53a'u32,
    0x510e527f'u32, 0x9b05688c'u32, 0x1f83d9ab'u32, 0x5be0cd19'u32]
  let totalLen = uint64(defaults.len + 1 + application.len)
  var blockBuf: array[64, uint8]
  var blockPos = 0

  proc compress(blk: array[64, uint8]; state: var array[8, uint32]) =
    var w: array[64, uint32]
    for i in 0..<16:
      w[i] = (uint32(blk[i*4]) shl 24) or (uint32(blk[i*4+1]) shl 16) or
             (uint32(blk[i*4+2]) shl 8) or uint32(blk[i*4+3])
    for i in 16..<64:
      let s0 = rotr32(w[i-15], 7) xor rotr32(w[i-15], 18) xor (w[i-15] shr 3)
      let s1 = rotr32(w[i-2], 17) xor rotr32(w[i-2], 19) xor (w[i-2] shr 10)
      w[i] = w[i-16] + s0 + w[i-7] + s1
    var a = state[0]; var b = state[1]; var c = state[2]; var d = state[3]
    var e = state[4]; var f = state[5]; var g = state[6]; var hv = state[7]
    for i in 0..<64:
      let S1 = rotr32(e, 6) xor rotr32(e, 11) xor rotr32(e, 25)
      let ch = (e and f) xor ((not e) and g)
      let t1 = hv + S1 + ch + k[i] + w[i]
      let S0 = rotr32(a, 2) xor rotr32(a, 13) xor rotr32(a, 22)
      let maj = (a and b) xor (a and c) xor (b and c)
      let t2 = S0 + maj
      hv = g; g = f; f = e; e = d + t1
      d = c; c = b; b = a; a = t1 + t2
    state[0] += a; state[1] += b; state[2] += c; state[3] += d
    state[4] += e; state[5] += f; state[6] += g; state[7] += hv

  template pushByte(b: uint8) =
    blockBuf[blockPos] = b
    inc blockPos
    if blockPos == 64:
      compress(blockBuf, h)
      blockPos = 0

  for ch in defaults: pushByte(uint8(ord(ch)))
  pushByte(0'u8)
  for ch in application: pushByte(uint8(ord(ch)))
  pushByte(0x80'u8)
  while blockPos != 56: pushByte(0'u8)
  let bitLen = totalLen * 8'u64
  for shift in countdown(56, 0, 8):
    pushByte(uint8((bitLen shr shift) and 0xFF'u64))
  const hex = "0123456789abcdef"
  result = newString(64)
  for i in 0..<8:
    for nib in 0..<8:
      result[i*8 + nib] = hex[int((h[i] shr (28 - nib*4)) and 0xF'u32)]

proc policyRevision*(scope: PreferenceScope; identity, defaults: string;
                     overlayPresent: bool; overlaySource: string): string =
  let scopeName = case scope
    of prefScopeNamed: "named"
    of prefScopeGeneric: "generic"
    of prefScopeService: "service"
  let payload = "managed-app-policy-v2\0" & scopeName & "\0" & identity & "\0" &
    (if overlayPresent: "1" else: "0") & "\0" & overlaySource
  policyDigest(defaults, payload)

proc validPolicyRevision*(revision: string): bool =
  if revision.len != 64: return false
  for ch in revision:
    if ch notin {'0'..'9', 'a'..'f'}: return false
  true

proc validApplicationId*(id: string): bool =
  if id.len notin 1..64 or id[0] notin {'a'..'z'}: return false
  for ch in id:
    if ch notin {'a'..'z','0'..'9','-'}: return false
  true

proc reservedWebAppDesktopId*(id: string): bool =
  ## Reserved for typed, user-owned WPE admission. Root alias and generic
  ## readers must not accept even a malformed/case-spoofed reserved identity.
  id.toLowerAscii().startsWith("local.webapp.")

proc validDesktopId*(id: string): bool =
  if reservedWebAppDesktopId(id): return false
  if id.len notin 9..255 or not id.endsWith(".desktop"): return false
  for ch in id:
    if ch notin {'a'..'z','A'..'Z','0'..'9','.','_','-'}: return false
  id[0] in {'a'..'z','A'..'Z','0'..'9','_'}

proc validRelativeMemberPath(path: string): bool =
  if path.len notin 1..255 or path[0] == '/' or path[^1] == '/' or validateUtf8(path) != -1:
    return false
  for part in path.split('/'):
    if part.len == 0 or part == "." or part == "..": return false
    for ch in part:
      if ord(ch) < 32 or ord(ch) == 127: return false
  true

proc validLogicalMemberId(id: string): bool =
  if id.len notin 1..64 or id[0] notin {'a'..'z'}: return false
  for ch in id:
    if ch notin {'a'..'z', '0'..'9', '_', '-'}: return false
  true

proc evaluate[N: static[int]](mapping: range[0..9]; first, second: string): array[N, uint8] =
  if mapping in {5, 6}: reject()
  if first.len notin 1..maxSourceBytes or second.len notin 1..maxSourceBytes or
      '\0' in first or '\0' in second: reject()
  let status = evaluateRaw(cint(ord(mapping)), first.cstring, csize_t(first.len),
      second.cstring, csize_t(second.len), addr result[0], csize_t(result.len))
  if status == 1: reject()
  if status != 0:
    raise newException(IOError, "managed application preference worker failed")

proc readLE16(values: openArray[uint8]; offset: int): int =
  int(values[offset]) or (int(values[offset+1]) shl 8)

proc readLE32(values: openArray[uint8]; offset: int): uint32 =
  uint32(values[offset]) or (uint32(values[offset+1]) shl 8) or
    (uint32(values[offset+2]) shl 16) or (uint32(values[offset+3]) shl 24)

proc readLE64(values: openArray[uint8]; offset: int): uint64 =
  for i in 0..<8:
    result = result or (uint64(values[offset + i]) shl (i * 8))

proc decodeGate(v: uint8): GateState =
  if v > uint8(ord(high(GateState))): reject()
  GateState(v)

proc readFixedString(values: openArray[uint8]; offset, size: int): string =
  var cursor = offset
  let limit = offset + size
  while cursor < limit and values[cursor] != 0:
    result.add(char(values[cursor]))
    inc cursor
  if cursor == limit: reject()
  while cursor < limit:
    if values[cursor] != 0: reject()
    inc cursor

proc decodeBoolMap(values: openArray[uint8]; cursor: var int; usedBytes, limit: int;
                   logicalId: bool): Table[string, bool] =
  if cursor + 2 > usedBytes: reject()
  let count = readLE16(values, cursor)
  cursor += 2
  if count > limit: reject()
  result = initTable[string, bool](max(1, count))
  var previous = ""
  var remaining = count
  while remaining > 0:
    dec remaining
    if cursor + 3 > usedBytes: reject()
    let rawVal = values[cursor]
    if rawVal > 1'u8: reject()
    let keyLen = readLE16(values, cursor + 1)
    cursor += 3
    if keyLen notin 1..255 or cursor + keyLen > usedBytes: reject()
    var key = newString(keyLen)
    for i in 0..<keyLen: key[i] = char(values[cursor + i])
    cursor += keyLen
    if (if logicalId: not validLogicalMemberId(key) else: not validRelativeMemberPath(key)): reject()
    if previous.len > 0 and key <= previous: reject()
    previous = key
    result[key] = rawVal == 1'u8

proc decodeHomeMap(values: openArray[uint8]; cursor: var int; usedBytes: int): Table[string, MountAccess] =
  if cursor + 2 > usedBytes: reject()
  let count = readLE16(values, cursor)
  cursor += 2
  if count > 128: reject()
  result = initTable[string, MountAccess](max(1, count))
  var previous = ""
  var remaining = count
  while remaining > 0:
    dec remaining
    if cursor + 3 > usedBytes: reject()
    let rawVal = values[cursor]
    if rawVal notin 1'u8..3'u8: reject()
    let keyLen = readLE16(values, cursor + 1)
    cursor += 3
    if keyLen notin 1..255 or cursor + keyLen > usedBytes: reject()
    var key = newString(keyLen)
    for i in 0..<keyLen: key[i] = char(values[cursor + i])
    cursor += keyLen
    if not validRelativeMemberPath(key): reject()
    if previous.len > 0 and key <= previous: reject()
    previous = key
    result[key] = MountAccess(rawVal)

proc hasNetworkSelectors*(preferences: ApplicationPreferences): bool =
  preferences.network.profile.len != 0

proc xwaylandEnabled*(preferences: ApplicationPreferences): bool {.inline.} =
  preferences.display.xwaylandCompatibility == gateTrue

proc networkDisabled*(preferences: ApplicationPreferences): bool {.inline.} =
  preferences.network.enabled == gateFalse

proc normalActionEnabled*(preferences: ApplicationPreferences): bool {.inline.} =
  preferences.normalAction != gateFalse

proc accelerationAllowed*(preferences: ApplicationPreferences): bool {.inline.} =
  preferences.graphics.acceleration != gateFalse and
    preferences.resources[resGpuDevices] != gateFalse

proc gpuFallbackReject*(preferences: ApplicationPreferences): bool {.inline.} =
  preferences.graphics.gpuFallback == gpuFallbackReject

proc rendererName*(r: GraphicsRenderer): string {.inline.} =
  case r
  of rendererUnset, rendererAuto: "auto"
  of rendererOpengl: "opengl"
  of rendererVulkan: "vulkan"
  of rendererSoftware: "software"
  of rendererCairo: "cairo"

proc effectiveGraphics*(preferences: ApplicationPreferences; defaultRenderer: string;
                        mode: LaunchMode): EffectiveGraphics =
  let privacy = mode == modePurePrivacy
  result.acceleration = (not privacy) and preferences.accelerationAllowed()
  let req = rendererName(preferences.graphics.renderer)
  result.requestedRenderer = req
  result.explicitRenderer = preferences.graphics.renderer in {rendererOpengl, rendererVulkan, rendererSoftware, rendererCairo}
  result.fallbackSoftware = preferences.graphics.gpuFallback != gpuFallbackReject
  if privacy or not result.acceleration:
    if defaultRenderer == "cairo" or preferences.graphics.renderer == rendererCairo:
      result.renderer = "cairo"
    else:
      result.renderer = "software"
  else:
    result.renderer = case preferences.graphics.renderer
      of rendererUnset, rendererAuto:
        if defaultRenderer.len > 0: defaultRenderer else: "opengl"
      of rendererOpengl: "opengl"
      of rendererVulkan: "vulkan"
      of rendererSoftware: "software"
      of rendererCairo: "cairo"
  result.opengl = (not privacy) and result.acceleration and result.renderer == "opengl"
  result.vulkan = (not privacy) and result.acceleration and result.renderer == "vulkan"
  result.videoDecode = result.acceleration and (mode == modeIntel) and
                       preferences.graphics.videoDecode != gateFalse
  result.videoEncode = result.acceleration and (mode == modeIntel) and
                       preferences.graphics.videoEncode == gateTrue
  result.webgl = (not privacy) and preferences.graphics.webgl != gateFalse
  result.webgpu = result.acceleration and (not privacy) and preferences.graphics.webgpu == gateTrue

proc fallbackRejectedFor*(preferences: ApplicationPreferences; defaultRenderer: string;
                          mode: LaunchMode): bool {.inline.} =
  not preferences.effectiveGraphics(defaultRenderer, mode).fallbackSoftware

proc validManagedArgument*(argument: string): bool =
  ## Reject injected security, sandbox, loader or proxy bypass flags.
  if argument.len notin 1..1024 or argument == "--" or validateUtf8(argument) != -1:
    return false
  for ch in argument:
    if ord(ch) < 32 or ord(ch) == 127: return false
  var key = argument.split('=', maxsplit = 1)[0].toLowerAscii()
  if key.startsWith("-") and not key.startsWith("--"): key = "-" & key
  key notin ["--no-sandbox", "--no-zygote", "--single-process", "--disable-gpu-sandbox",
             "--disable-namespace-sandbox", "--disable-seccomp-filter-sandbox",
             "--disable-sandbox", "--in-process-gpu", "--proxy-server",
             "--proxy-pac-url", "--proxy-bypass-list", "--host-resolver-rules",
             "--load-extension", "--disable-extensions-except"]

proc preferencesFromSource*(defaults, application: string;
                            scope = prefScopeNamed; identity = "";
                            overlayPresent = true): ApplicationPreferences =
  let mapping = case scope
    of prefScopeNamed: 0
    of prefScopeGeneric: 8
    of prefScopeService: 9
  let values = evaluate[preferenceOutputSize](mapping, defaults, application)
  if values[offMagic] != uint8(ord('M')) or values[offMagic + 1] != uint8(ord('A')) or
      values[offMagic + 2] != uint8(ord('P')) or values[offMagic + 3] != prefAbiVersion:
    reject()
  let usedBytes = int(readLE32(values, offUsedBytes))
  if usedBytes < prefVarOffset or usedBytes > preferenceOutputSize: reject()
  if values[offGfxReserved] != 0 or values[71] != 0: reject()
  for i in 93..95:
    if values[i] != 0: reject()
  for i in 307..<prefVarOffset:
    if values[i] != 0: reject()
  for i in usedBytes..<preferenceOutputSize:
    if values[i] != 0: reject()

  let overlayFlags = values[offOverlayFlags]
  if (overlayFlags and not 0x03'u8) != 0: reject()
  result.dbusExplicitInOverlay = (overlayFlags and (1'u8 shl 0)) != 0
  result.peripheralDenyExplicitInOverlay = (overlayFlags and (1'u8 shl 1)) != 0

  result.scope = scope
  result.identity = identity
  result.overlayPresent = overlayPresent
  result.policyRevision = policyRevision(scope, identity, defaults, overlayPresent,
    if overlayPresent: application else: "")

  let rawMode = values[offMode]
  if rawMode <= uint8(ord(high(LaunchMode))):
    result.mode = LaunchMode(rawMode)
    result.modeExplicit = values[offModeSet] != 0'u8
  else: reject()

  for mode in modeLaunch..modeTemporary:
    let g = decodeGate(values[offActions + ord(mode) - 1])
    result.actions[mode] = g
    if g == gateFalse:
      result.disabledActions.incl(mode)
  result.normalAction = decodeGate(values[offActionNormal])

  if values[offDisplayBackend] > uint8(ord(high(DisplayBackend))): reject()
  result.display.backend = DisplayBackend(values[offDisplayBackend])
  result.display.xwaylandCompatibility = decodeGate(values[offDisplayXwayland])

  let windowId = readFixedString(values, offWindowId, windowSize)
  for ch in windowId:
    if ch notin {'a'..'z', 'A'..'Z', '0'..'9', '.', '-', '_'}: reject()
  result.display.windowId = windowId

  # Graphics
  result.graphics.acceleration = decodeGate(values[offGfxAccel])
  if values[offGfxRenderer] > uint8(ord(high(GraphicsRenderer))): reject()
  result.graphics.renderer = GraphicsRenderer(values[offGfxRenderer])
  let gfxFlags = values[offGfxFlags]
  if (gfxFlags and not 0x0F'u8) != 0: reject()
  result.graphics.rendererExplicitInOverlay = (gfxFlags and (1'u8 shl 0)) != 0
  result.graphics.fallbackExplicitInOverlay = (gfxFlags and (1'u8 shl 1)) != 0
  result.graphics.rendererExplicitInDefaults = (gfxFlags and (1'u8 shl 2)) != 0
  result.graphics.fallbackExplicitInDefaults = (gfxFlags and (1'u8 shl 3)) != 0
  result.graphics.videoDecode = decodeGate(values[offGfxVdec])
  result.graphics.videoEncode = decodeGate(values[offGfxVenc])
  result.graphics.webgl = decodeGate(values[offGfxWebgl])
  result.graphics.webgpu = decodeGate(values[offGfxWebgpu])
  if values[offGfxFallback] > uint8(ord(high(GpuFallback))): reject()
  result.graphics.gpuFallback = GpuFallback(values[offGfxFallback])

  # Storage
  if values[offStorMode] > uint8(ord(high(StorageModePreference))): reject()
  result.storage.mode = StorageModePreference(values[offStorMode])
  result.storage.persistConfig = decodeGate(values[offStorPconfig])
  result.storage.persistData = decodeGate(values[offStorPdata])
  result.storage.persistCache = decodeGate(values[offStorPcache])
  result.storage.persistState = decodeGate(values[offStorPstate])
  result.storage.shareTemp = decodeGate(values[offStorSharetmp])
  result.storage.documentPortal = decodeGate(values[offStorDocportal])
  result.storage.integration.theme = decodeGate(values[offStorIntTheme])
  result.storage.integration.media = decodeGate(values[offStorIntMedia])
  if values[offStorIntWorkspace] > uint8(ord(high(MountAccess))): reject()
  result.storage.integration.workspace = MountAccess(values[offStorIntWorkspace])
  result.storage.integration.nativeMessaging = decodeGate(values[offStorIntMessaging])
  result.storage.integration.database = decodeGate(values[offStorIntDatabase])
  result.storage.integration.vendorState = decodeGate(values[offStorIntVendor])
  result.storage.integration.externalShares = decodeGate(values[offStorIntShares])
  let mapsPresent = values[offStorMapsPresent]
  if (mapsPresent and not 0x1F'u8) != 0: reject()
  result.storage.homeMountsExplicit = (mapsPresent and (1'u8 shl 0)) != 0
  result.storage.persistentPathsExplicit = (mapsPresent and (1'u8 shl 1)) != 0
  result.storage.runtimeMembersExplicit = (mapsPresent and (1'u8 shl 2)) != 0
  result.storage.absoluteMembersExplicit = (mapsPresent and (1'u8 shl 3)) != 0
  result.storage.integrationMembersExplicit = (mapsPresent and (1'u8 shl 4)) != 0

  # Network
  result.network.enabled = decodeGate(values[offNetEnabled])
  if values[offNetProxy] > uint8(ord(high(NetworkProxyPolicy))): reject()
  result.network.proxy = NetworkProxyPolicy(values[offNetProxy])
  let profile = readFixedString(values, offNetProfile, profileSize)
  const alphaNumeric = {'A'..'Z', 'a'..'z', '0'..'9'}
  if profile.len > 0:
    if profile[0] notin alphaNumeric: reject()
    for ch in profile:
      if ch notin alphaNumeric + {'_', '-'}: reject()
  result.network.profile = profile

  # Resources
  for r in ResourceGate:
    result.resources[r] = decodeGate(values[offResources + ord(r)])

  # D-Bus & Portal services
  for p in DbusPermission:
    let g = decodeGate(values[offDbus + ord(p)])
    result.dbusGates[p] = g
    if g == gateFalse: result.restrictedDbus.incl(p)
    elif g == gateTrue: result.enabledDbus.incl(p)
  const mprisApps = ["", "vivaldi", "spotify", "chromium", "microsoft-edge", "mpv"]
  let rawMpris = values[offDbusMprisApp]
  if int(rawMpris) >= mprisApps.len: reject()
  result.dbusMprisApp = mprisApps[int(rawMpris)]
  for ps in portalFileChooser..portalNotification:
    result.portalServices[ps] = decodeGate(values[offPortalServices + ord(ps)])
  result.portalServices[portalCamera] = decodeGate(values[offPortalServicesExt])
  result.portalServices[portalSettings] = decodeGate(values[offPortalServicesExt + 1])

  # Diagnostics
  result.diagnostics.enabled = decodeGate(values[offDiagEnabled])
  if values[offDiagProfile] > uint8(ord(high(DiagnosticsProfile))): reject()
  result.diagnostics.profile = DiagnosticsProfile(values[offDiagProfile])
  result.diagnostics.recordEnvironment = decodeGate(values[offDiagRecEnv])
  result.diagnostics.recordGpu = decodeGate(values[offDiagRecGpu])
  result.diagnostics.recordLifecycle = decodeGate(values[offDiagRecLife])
  result.diagnostics.retentionCount = int(values[offDiagRetention])
  if result.diagnostics.retentionCount notin 0..10: reject()
  result.diagnostics.maxBytes = readLE32(values, offDiagMaxBytes)
  if result.diagnostics.maxBytes != 0 and
      (result.diagnostics.maxBytes < minDiagMaxBytes or result.diagnostics.maxBytes > maxDiagMaxBytes):
    reject()

  # Transient
  result.transient.cpuWeight = readLE16(values, offTrCpuWeight)
  result.transient.ioWeight = readLE16(values, offTrIoWeight)
  result.transient.niceEncoded = readLE16(values, offTrNice)
  result.transient.timeoutStartSec = readLE16(values, offTrTimeoutStart)
  result.transient.timeoutStopSec = readLE16(values, offTrTimeoutStop)
  let trFlags = values[offTrFlags]
  if (trFlags and not 0x7E'u8) != 0: reject()
  result.transient.memoryMaxExplicit = (trFlags and (1'u8 shl 1)) != 0
  result.transient.tasksMaxExplicit = (trFlags and (1'u8 shl 2)) != 0
  result.transient.argumentsExplicit = (trFlags and (1'u8 shl 3)) != 0
  result.transient.cpuWeightExplicit = (trFlags and (1'u8 shl 4)) != 0
  result.transient.ioWeightExplicit = (trFlags and (1'u8 shl 5)) != 0
  result.transient.niceExplicit = (trFlags and (1'u8 shl 6)) != 0
  result.transient.memoryMaxBytes = readLE64(values, offTrMemMax)
  result.transient.tasksMax = readLE32(values, offTrTasksMax)
  if result.transient.cpuWeight > 10000 or result.transient.ioWeight > 10000 or
      result.transient.niceEncoded > 20 or result.transient.timeoutStartSec > 120 or
      result.transient.timeoutStopSec > 20 or result.transient.tasksMax > 65535'u32:
    reject()
  if result.transient.memoryMaxBytes != 0 and
      (result.transient.memoryMaxBytes < minMemoryMaxBytes or
       result.transient.memoryMaxBytes > maxMemoryMaxBytes):
    reject()

  # Variable section
  var cursor = prefVarOffset
  if cursor >= usedBytes: reject()
  let argCount = int(values[cursor])
  inc cursor
  if argCount > 64: reject("too many transient arguments")
  result.transient.arguments = newSeqOfCap[string](argCount)
  var argRemaining = argCount
  while argRemaining > 0:
    dec argRemaining
    if cursor + 2 > usedBytes: reject("truncated transient argument length")
    let argLen = readLE16(values, cursor)
    cursor += 2
    if argLen notin 1..1024 or cursor + argLen > usedBytes: reject("invalid transient argument length")
    var argument = newString(argLen)
    for i in 0..<argLen: argument[i] = char(values[cursor + i])
    cursor += argLen
    if not validManagedArgument(argument): reject()
    result.transient.arguments.add(argument)
  result.storage.homeMounts = decodeHomeMap(values, cursor, usedBytes)
  result.storage.persistentPaths = decodeBoolMap(values, cursor, usedBytes, 64, false)
  result.storage.runtimeMembers = decodeBoolMap(values, cursor, usedBytes, 32, false)
  result.storage.absoluteMembers = decodeBoolMap(values, cursor, usedBytes, 64, true)
  result.storage.integrationMembers = decodeBoolMap(values, cursor, usedBytes, 64, true)
  if cursor >= usedBytes: reject()
  let allowedCount = int(values[cursor])
  inc cursor
  let allowedFlag = values[offNetAllowedPresent]
  if allowedFlag notin {0'u8, 1'u8}: reject()
  result.network.allowedProfilesExplicit = allowedFlag == 1'u8
  if (allowedFlag == 1'u8) != (allowedCount > 0) or allowedCount > 16: reject()
  if result.network.allowedProfilesExplicit and identity.len > 0 and identity != "webapp":
    reject()
  result.network.allowedProfiles = newSeqOfCap[string](allowedCount)
  var profileRemaining = allowedCount
  while profileRemaining > 0:
    dec profileRemaining
    if cursor >= usedBytes: reject()
    let pLen = int(values[cursor])
    inc cursor
    if pLen notin 1..64 or cursor + pLen > usedBytes: reject()
    var pName = newString(pLen)
    for i in 0..<pLen: pName[i] = char(values[cursor + i])
    cursor += pLen
    if pName[0] notin alphaNumeric: reject()
    for ch in pName:
      if ch notin alphaNumeric + {'_', '-'}: reject()
    if pName in result.network.allowedProfiles: reject()
    result.network.allowedProfiles.add(pName)
  if cursor != usedBytes: reject()

proc dbusPermission*(rule: string): DbusPermission =
  ## Classify only the reviewed, typed service groups. The proxy exec gate
  ## independently validates the exact string against its allowlist.
  if rule.startsWith("--see=org.freedesktop.portal.") or
      rule.startsWith("--talk=org.freedesktop.portal.") or
      rule.startsWith("--call=org.freedesktop.portal.") or
      rule.startsWith("--broadcast=org.freedesktop.portal."): dbusPortals
  elif rule == "--talk=org.freedesktop.Notifications": dbusNotifications
  elif rule == "--talk=org.freedesktop.secrets": dbusSecrets
  elif rule == "--talk=org.kde.StatusNotifierWatcher" or
      rule == "--own=org.freedesktop.StatusNotifierItem-2-1": dbusStatusNotifier
  elif rule.startsWith("--own=org.mpris.MediaPlayer2."): dbusMediaPlayer
  elif rule.startsWith("--see=org.freedesktop.UPower") or
      rule.startsWith("--talk=org.freedesktop.UPower") or
      rule.startsWith("--call=org.freedesktop.UPower=") or
      rule.startsWith("--broadcast=org.freedesktop.UPower="): dbusUPower
  elif rule.startsWith("--see=org.freedesktop.login1") or
      rule.startsWith("--call=org.freedesktop.login1=") or
      rule.startsWith("--broadcast=org.freedesktop.login1="): dbusLoginInhibitor
  else: reject()

proc restrictDbusRules*(rules: openArray[string]; disabled: set[DbusPermission]): seq[string] =
  for rule in rules:
    if dbusPermission(rule) notin disabled: result.add(rule)

proc hasDbusOverrides*(preferences: ApplicationPreferences): bool =
  if preferences.restrictedDbus != {} or preferences.enabledDbus != {}:
    return true
  for ps in PortalService:
    if preferences.portalServices[ps] in {gateFalse, gateTrue}:
      return true
  false

proc readMapping(values: array[outputSize, uint8]; maximum: int): string =
  var length = 0
  while length < values.len and values[length] != 0:
    inc length
  if length notin 1..maximum or length == values.len: reject()
  for i in length..<values.len:
    if values[i] != 0: reject()
  result = newString(length)
  for i in 0..<length:
    result[i] = char(values[i])

proc applicationFromDesktopSource*(source, desktopId: string): string =
  if not validDesktopId(desktopId): reject()
  result = readMapping(evaluate[outputSize](1, source, desktopId), 64)
  if not validApplicationId(result): reject()

proc optionalApplicationFromDesktopSource*(source, desktopId: string): string =
  if not validDesktopId(desktopId): reject()
  let values = evaluate[outputSize](7, source, desktopId)
  if values[0] == 0:
    for value in values:
      if value != 0: reject()
    return ""
  result = readMapping(values, 64)
  if not validApplicationId(result): reject()

proc desktopFromApplicationSource*(source, id: string): string =
  if not validApplicationId(id): reject()
  result = readMapping(evaluate[outputSize](2, source, id), 255)
  if not validDesktopId(result): reject()

proc requireDirectory*(path: string; owner: uint32; publication = false) =
  if path.len notin 1..4096 or '\0' in path: reject()
  let publicationFlag = if publication: 1.cint else: 0.cint
  if directoryRaw(path.cstring, owner, publicationFlag) != 0: reject()

proc applicationFromDesktop*(anchor, root, desktopId: string): string =
  if not validDesktopId(desktopId): reject()
  requireDirectory(root, systemOwnerUid(anchor))
  applicationFromDesktopSource(readTrustedFile(anchor, root & "/applications.lua",
    maxSourceBytes), desktopId)

proc optionalApplicationFromDesktop*(anchor, root, desktopId: string; publication = false): string =
  if not validDesktopId(desktopId): reject()
  requireDirectory(root, systemOwnerUid(anchor), publication)
  optionalApplicationFromDesktopSource(readTrustedFile(anchor, root & "/applications.lua",
    maxSourceBytes), desktopId)

proc desktopFromApplication*(anchor, root, id: string): string =
  if not validApplicationId(id): reject()
  requireDirectory(root, systemOwnerUid(anchor))
  desktopFromApplicationSource(readTrustedFile(anchor, root & "/applications.lua",
    maxSourceBytes), id)

proc desktopAliasesFromSource*(source, id: string): seq[string] =
  if not validApplicationId(id): reject()
  let values = evaluate[aliasOutputSize](4, source, id)
  if values[0] notin 1'u8..16'u8: reject()
  result = newSeqOfCap[string](int(values[0]))
  var cursor = 1
  var remaining = int(values[0])
  while remaining > 0:
    dec remaining
    var desktop: string
    while cursor < values.len and values[cursor] != 0:
      if desktop.len >= 255: reject()
      desktop.add(char(values[cursor]))
      inc cursor
    if cursor == values.len or not validDesktopId(desktop) or desktop in result: reject()
    inc cursor
    result.add(desktop)
  while cursor < values.len:
    if values[cursor] != 0: reject()
    inc cursor
  result.sort()

proc desktopAliases*(anchor, root, id: string): seq[string] =
  requireDirectory(root, systemOwnerUid(anchor))
  desktopAliasesFromSource(readTrustedFile(anchor, root & "/applications.lua", maxSourceBytes), id)

proc verifyDesktopMappingsSource*(source, pairs: string) =
  let values = evaluate[outputSize](3, source, pairs)
  if values[0] != 1: reject()
  for i in 1..<values.len:
    if values[i] != 0: reject()

proc verifyPublicationMappings*(anchor, root, pairs: string) =
  ## Read-only publication is allowed for the real root package reconciler.
  requireDirectory(root, systemOwnerUid(anchor), true)
  verifyDesktopMappingsSource(readTrustedFile(anchor, root & "/applications.lua",
    maxSourceBytes), pairs)

{.emit: """
#include <sys/stat.h>
#include <stdint.h>
static int pref_stat_key(const char *path, uint64_t *dev, uint64_t *ino,
                         int64_t *sz, int64_t *mt_sec, int64_t *mt_nsec) {
    struct stat st;
    if (!path || lstat(path, &st) != 0 || !S_ISREG(st.st_mode)) return -1;
    *dev = (uint64_t)st.st_dev;
    *ino = (uint64_t)st.st_ino;
    *sz = (int64_t)st.st_size;
    *mt_sec = (int64_t)st.st_mtim.tv_sec;
    *mt_nsec = (int64_t)st.st_mtim.tv_nsec;
    return 0;
}
""".}

proc prefStatKeyRaw(path: cstring; dev, ino: ptr uint64; sz, mtSec, mtNsec: ptr int64): cint
  {.importc: "pref_stat_key", nodecl.}

type
  PrefFileKey = tuple[present: bool, dev, ino: uint64, sz, mtSec, mtNsec: int64]
  PrefCacheKey = tuple[scope: PreferenceScope, id, root: string, publication: bool,
                       defKey, ovKey: PrefFileKey]
  PrefCacheEntry = object
    key: PrefCacheKey
    value: ApplicationPreferences

const maxPrefCacheEntries = 32
var prefCache {.threadvar.}: seq[PrefCacheEntry]
var prefCacheNext {.threadvar.}: int

proc statFileKey(path: string): PrefFileKey =
  var dev, ino: uint64
  var sz, ms, mn: int64
  if prefStatKeyRaw(path.cstring, addr dev, addr ino, addr sz, addr ms, addr mn) == 0:
    result = (true, dev, ino, sz, ms, mn)

proc lookupPrefCache(k: PrefCacheKey; outVal: var ApplicationPreferences): bool =
  for e in prefCache:
    if e.key == k:
      outVal = e.value
      return true
  false

proc storePrefCache(k: PrefCacheKey; val: ApplicationPreferences) =
  for i in 0..<prefCache.len:
    if prefCache[i].key == k:
      prefCache[i].value = val
      return
  if prefCache.len < maxPrefCacheEntries:
    prefCache.add(PrefCacheEntry(key: k, value: val))
  else:
    prefCache[prefCacheNext] = PrefCacheEntry(key: k, value: val)
    prefCacheNext = (prefCacheNext + 1) mod maxPrefCacheEntries

proc readPreferences(anchor, root, id: string; scope: PreferenceScope;
                     publication: bool): ApplicationPreferences =
  if not validApplicationId(id): reject()
  let owner = systemOwnerUid(anchor)
  requireDirectory(root, owner, publication)
  requireDirectory(root & "/applications.d", owner, publication)
  # Retain the native registry's historic application ID. The administrator
  # edits the conventional tuta.lua filename, not a second alias profile.
  let leaf = if id == "tutanota": "tuta" else: id
  let defPath = root & "/defaults.lua"
  let appPath = root & "/applications.d/" & leaf & ".lua"
  let defKey = statFileKey(defPath)
  let ovKey = statFileKey(appPath)
  if defKey.present and ovKey.present:
    let cacheKey: PrefCacheKey = (scope, id, root, publication, defKey, ovKey)
    if lookupPrefCache(cacheKey, result):
      return
    let defaults = readTrustedFile(anchor, defPath, maxSourceBytes)
    let application = readTrustedFile(anchor, appPath, maxSourceBytes)
    result = preferencesFromSource(defaults, application, scope, id, true)
    storePrefCache(cacheKey, result)
    return
  let defaults = readTrustedFile(anchor, defPath, maxSourceBytes)
  let application = readTrustedFile(anchor, appPath, maxSourceBytes)
  preferencesFromSource(defaults, application, scope, id, true)

proc applicationPreferences*(anchor, root, id: string): ApplicationPreferences =
  readPreferences(anchor, root, id, prefScopeNamed, false)

proc publicationPreferences*(anchor, root, id: string): ApplicationPreferences =
  ## Read-only projection, not a session or payload admission route.
  readPreferences(anchor, root, id, prefScopeNamed, true)

proc admitServicePreferences*(preferences: ApplicationPreferences; serviceId: string) =
  ## Service-only workloads (codex, podman) have no desktop actions or GUI.
  if serviceId != "codex" and serviceId != "podman": reject()
  if preferences.modeExplicit: reject()
  if preferences.display.backend notin {displayBackendUnset, displayBackendNone}:
    reject()
  if preferences.xwaylandEnabled() or preferences.display.windowId.len != 0: reject()
  if preferences.graphics.acceleration == gateTrue or
      preferences.graphics.renderer notin {rendererUnset, rendererAuto, rendererSoftware}:
    reject()
  for mode in modeLaunch..modeTemporary:
    if preferences.actions[mode] != gateUnset: reject()
  if preferences.normalAction != gateUnset: reject()
  if preferences.network.enabled != gateFalse and preferences.network.profile.len == 0:
    reject()

proc servicePreferences*(anchor, root, serviceId: string): ApplicationPreferences =
  if serviceId != "codex" and serviceId != "podman": reject()
  result = readPreferences(anchor, root, serviceId, prefScopeService, false)
  admitServicePreferences(result, serviceId)

proc projectNetworkSelectorFromSource*(defaults, overlaySource, identity: string;
                                       scope: PreferenceScope;
                                       overlayPresent = true): NetworkSelectorProjection =
  ## Single closed Schema 2 network selector projection shared by broker and
  ## validator. Eliminates divergent Lua parsers for application overlays.
  let prefs = preferencesFromSource(defaults, overlaySource, scope, identity, overlayPresent)
  if scope == prefScopeService:
    admitServicePreferences(prefs, identity)
  if prefs.network.profile.len == 0 and prefs.network.enabled != gateFalse:
    reject()
  result.policyRevision = prefs.policyRevision
  result.profile = if prefs.network.profile.len > 0: prefs.network.profile else: "isolated"
  result.allowedProfiles = prefs.network.allowedProfiles
  if prefs.network.allowedProfilesExplicit and not (prefs.network.enabled == gateFalse):
    if result.profile notin result.allowedProfiles: reject()
  result.disabled = prefs.network.enabled == gateFalse
  result.forbidProxy = prefs.network.proxy == proxyPolicyForbid

proc genericPreferences*(anchor, root: string; desktopId = ""; publication = false;
                         allowEnrolledProfile = false): ApplicationPreferences =
  ## Generic execution uses the scoped generic defaults envelope plus optional
  ## full desktop-ID overlay. A missing overlay is valid; malformed or
  ## unsupported policy is not. Full desktop IDs avoid collisions with the
  ## compiled registry's canonical overlay filenames.
  let owner = systemOwnerUid(anchor)
  requireDirectory(root, owner, publication)
  let defaults = readTrustedFile(anchor, root & "/defaults.lua", maxSourceBytes)
  var source = ""
  if desktopId.len > 0:
    if not validDesktopId(desktopId): reject()
    requireDirectory(root & "/applications.d", owner, publication)
    source = readOptionalTrustedFile(anchor, root & "/applications.d/" & desktopId & ".lua", maxSourceBytes)
  let overlayPresent = source.len > 0
  let overlayText = if overlayPresent: source else: "return {schema=2}"
  result = preferencesFromSource(defaults, overlayText, prefScopeGeneric, desktopId, overlayPresent)
  if not allowEnrolledProfile and hasNetworkSelectors(result): reject()

proc genericOverlayHasRestrictions*(anchor, root, desktopId: string): bool =
  ## Canonical redirects must not silently discard any explicit desktop-ID
  ## restriction (D-Bus, network, storage, graphics, resources, actions, mode).
  if desktopId.len == 0: return false
  if not validDesktopId(desktopId): reject()
  let owner = systemOwnerUid(anchor)
  requireDirectory(root, owner, false)
  requireDirectory(root & "/applications.d", owner, false)
  let source = readOptionalTrustedFile(anchor, root & "/applications.d/" & desktopId & ".lua", maxSourceBytes)
  if source.len == 0: return false
  let preferences = preferencesFromSource("return {schema=2}", source, prefScopeGeneric, desktopId, true)
  if hasNetworkSelectors(preferences) or preferences.network.enabled == gateFalse or
      preferences.network.proxy == proxyPolicyForbid or hasDbusOverrides(preferences) or
      preferences.modeExplicit or preferences.disabledActions != {} or
      preferences.normalAction == gateFalse or
      preferences.xwaylandEnabled() or preferences.display.windowId.len > 0 or
      preferences.graphics.acceleration == gateFalse or
      preferences.graphics.renderer != rendererUnset or
      preferences.graphics.gpuFallback != gpuFallbackUnset or
      preferences.storage.mode != storagePrefUnset or
      preferences.transient.argumentsExplicit:
    return true
  for r in ResourceGate:
    if preferences.resources[r] != gateUnset: return true
  false

proc genericDbusOverlay*(anchor, root, desktopId: string): bool =
  genericOverlayHasRestrictions(anchor, root, desktopId)

proc graphicsCompatible(preferences: ApplicationPreferences; family: AppFamily;
                        defaultRenderer: string; mode: string): bool {.raises: [].} =
  let accelOff = preferences.graphics.acceleration == gateFalse or
                 preferences.resources[resGpuDevices] == gateFalse
  if accelOff and (mode == "intel" or mode == "nvidia"):
    return false
  let req = preferences.graphics.renderer
  if req != rendererUnset:
    let rName = rendererName(req)
    if not familySupportsRenderer(family, defaultRenderer, rName):
      return false
    if accelOff and req in {rendererOpengl, rendererVulkan}:
      return false
    if mode == "pure-privacy" and req in {rendererOpengl, rendererVulkan}:
      return false
  true

proc storageMapsValid(preferences: ApplicationPreferences; profile: AppProfile): bool {.raises: [].} =
  if not profile.nativePersistentState:
    if preferences.storage.homeMounts.len > 0 or preferences.storage.persistentPaths.len > 0 or
        preferences.storage.runtimeMembers.len > 0 or preferences.storage.absoluteMembers.len > 0 or
        preferences.storage.integrationMembers.len > 0:
      return false
    return true
  for path, access in preferences.storage.homeMounts.pairs:
    var matched = false
    for mount in profile.homeMounts:
      if mount.path == path:
        matched = true
        if access == mountRw and mount.kind in {homeRequiredRoFile, homeOptionalRoFile, homeOptionalRoDirectory}:
          return false
        if access == mountDeny and mount.kind in {homeRequiredRoFile, homeRequiredRwFile}:
          return false
        break
    if not matched: return false
  for path in preferences.storage.persistentPaths.keys:
    if path notin profile.persistentPaths: return false
  for name, enabled in preferences.storage.runtimeMembers.pairs:
    var matched = false
    for mount in profile.runtimeMounts:
      if mount.path == name:
        matched = true
        if not enabled and mount.required: return false
        break
    if not matched: return false
  for id, enabled in preferences.storage.absoluteMembers.pairs:
    let idx = catalogAbsoluteIndex(profile, id)
    if idx < 0: return false
    if not enabled and idx < profile.absoluteMemberRequired.len and profile.absoluteMemberRequired[idx]:
      return false
  for id, enabled in preferences.storage.integrationMembers.pairs:
    let idx = catalogIntegrationIndex(profile, id)
    if idx < 0: return false
    if not enabled and profile.integrationMembers[idx].required:
      return false
  true

proc storageConsistent(preferences: ApplicationPreferences; profile: AppProfile;
                       mode: string): bool {.raises: [].} =
  let sm = preferences.storage.mode
  if sm != storagePrefUnset:
    case profile.normalBackend
    of backendPersistent:
      if sm notin {storagePrefPersistent, storagePrefPrivateTmpfs}: return false
    of backendDirect:
      if sm != storagePrefAccount: return false
    of backendRam:
      if sm != storagePrefRam: return false
    of backendDedicatedTorrent:
      if sm notin {storagePrefDedicated, storagePrefPrivateTmpfs}: return false
    else: return false
  if not storageMapsValid(preferences, profile): return false
  if preferences.storage.documentPortal == gateFalse:
    for mount in profile.runtimeMounts:
      if mount.path == "doc" and mount.required: return false
  if preferences.storage.documentPortal == gateTrue and
      (preferences.dbusGates[dbusPortals] == gateFalse or
       preferences.portalServices[portalDocuments] == gateFalse):
    return false
  true

proc dbusConsistent(preferences: ApplicationPreferences; profile: AppProfile;
                    mode: string): bool {.raises: [].} =
  result = false
  if preferences.dbusGates[dbusPortals] == gateFalse:
    for ps in PortalService:
      if preferences.portalServices[ps] == gateTrue: return false
  if profile.family != familyWpe and
      preferences.dbusGates[dbusNotifications] == gateFalse and
      preferences.portalServices[portalNotification] == gateTrue:
    return false
  if preferences.dbusGates[dbusMediaPlayer] == gateTrue and
      not hasReviewedMpris(profile.id):
    return false
  if preferences.dbusMprisApp.len > 0 and preferences.dbusMprisApp != profile.id:
    return false
  if preferences.resources[resScreenCapture] == gateFalse and
      (preferences.portalServices[portalScreenCast] == gateTrue or
       preferences.portalServices[portalScreenshot] == gateTrue):
    return false
  if preferences.resources[resPrinting] == gateFalse and
      preferences.portalServices[portalPrint] == gateTrue:
    return false
  if preferences.resources[resCamera] == gateFalse and
      preferences.portalServices[portalCamera] == gateTrue:
    return false
  if profile.normalBackend == backendDirect and mode != "temporary" and
      (if preferences.scope == prefScopeNamed: preferences.dbusExplicitInOverlay
       else: preferences.hasDbusOverrides()):
    return false
  result = true

proc resourcePreferencesAllowed(preferences: ApplicationPreferences; profile: AppProfile;
                                mode: string): bool {.raises: [].} =
  if preferences.resources[resUsbHotplug] == gateTrue and
      preferences.resources[resUsb] == gateFalse:
    return false
  if preferences.resources[resGpgAgent] == gateFalse and
      needPrimaryGpg in profile.needs:
    return false
  if preferences.network.enabled == gateFalse and
      (profile.requiredOnline or profile.id == "chatgpt") and mode != "pure-privacy":
    return false
  # Direct apps (other than offline-confined Help) do not own a private /dev
  # namespace; refuse explicit false on host-accessible peripherals that
  # direct execution cannot enforce.
  if profile.normalBackend == backendDirect and mode != "temporary":
    if profile.id != "help":
      if preferences.scope == prefScopeNamed:
        if preferences.peripheralDenyExplicitInOverlay: return false
      else:
        for r in {resCamera, resUsb, resUsbHotplug, resHidraw, resGameDevices, resRemovableMedia}:
          if preferences.resources[r] == gateFalse: return false
    if profile.id == "help" and preferences.network.enabled == gateTrue:
      return false
  if profile.id == "qbittorrent" and profile.normalBackend == backendDedicatedTorrent and
      (mode == "auto" or mode == "launch" or mode == "intel" or mode == "nvidia"):
    return true
  true

proc admitResourcePreferences*(preferences: ApplicationPreferences; profile: AppProfile;
                               mode: string) =
  if not resourcePreferencesAllowed(preferences, profile, mode): reject()

proc selectedMode(preferences: ApplicationPreferences; requested: LaunchMode): LaunchMode {.raises: [].} =
  if requested == modeAuto: return preferences.mode
  return requested

proc modeAllowed*(preferences: ApplicationPreferences; profile: AppProfile;
                  requested: LaunchMode): bool {.raises: [].} =
  ## Single non-throwing predicate shared by launcher admission and desktop
  ## action projection. Enforces both requested and effective resolved actions.
  result = false
  if preferences.scope == prefScopeService or preferences.display.backend == displayBackendNone:
    return
  if ord(requested) notin low(modeNames)..high(modeNames): return
  if requested in preferences.disabledActions: return
  let selected = selectedMode(preferences, requested)
  let index = ord(selected)
  if index notin low(modeNames)..high(modeNames): return
  if selected != modeAuto and selected in preferences.disabledActions: return
  let name = modeNames[index]
  if preferences.xwaylandEnabled() and not privateDisplayEligible(profile, name): return false
  if selected == modePurePrivacy and not profile.purePrivacy: return false
  if profile.id == "help" and selected notin {modeAuto, modeLaunch, modeIntel, modeNvidia}: return false
  if not graphicsCompatible(preferences, profile.family, profile.defaultRenderer, name): return false
  if not storageConsistent(preferences, profile, name): return false
  if not dbusConsistent(preferences, profile, name): return false
  result = resourcePreferencesAllowed(preferences, profile, name)

proc admittedMode*(preferences: ApplicationPreferences; profile: AppProfile;
                   requested: string): string =
  for mode in LaunchMode:
    if requested == modeNames[ord(mode)]:
      if not modeAllowed(preferences, profile, mode): reject()
      return modeNames[ord(selectedMode(preferences, mode))]
  reject()

proc visibleExplicitModes*(preferences: ApplicationPreferences; profile: AppProfile): set[LaunchMode] =
  for mode in modeLaunch..modeTemporary:
    if modeAllowed(preferences, profile, mode): result.incl(mode)

proc admittedGenericMode*(preferences: ApplicationPreferences; requested: string;
                          allowEnrolledProfile = false): string =
  if preferences.scope == prefScopeService or preferences.display.backend == displayBackendNone: reject()
  if (not allowEnrolledProfile and hasNetworkSelectors(preferences)) or
      preferences.xwaylandEnabled() or
      preferences.transient.arguments.len > 0 or preferences.display.windowId.len > 0:
    reject()
  if preferences.storage.mode notin {storagePrefUnset, storagePrefAccount, storagePrefPrivateTmpfs}:
    reject()
  if preferences.storage.homeMounts.len > 0 or preferences.storage.persistentPaths.len > 0 or
      preferences.storage.runtimeMembers.len > 0 or preferences.storage.absoluteMembers.len > 0 or
      preferences.storage.integrationMembers.len > 0:
    reject()
  for mode in {modeAuto, modeLaunch, modeIntel, modeNvidia, modeTemporary}:
    if requested == modeNames[ord(mode)]:
      if mode in preferences.disabledActions: reject()
      let selected = if mode == modeAuto: preferences.mode else: mode
      if selected == modePurePrivacy or (mode == modeAuto and selected == modeTemporary): reject()
      if selected != modeAuto and selected in preferences.disabledActions: reject()
      let name = modeNames[ord(selected)]
      if not graphicsCompatible(preferences, familyGeneric, "opengl", name): reject()
      if selected != modeTemporary:
        if preferences.hasDbusOverrides() or (not allowEnrolledProfile and preferences.network.enabled == gateFalse):
          reject()
        for r in {resCamera, resUsb, resUsbHotplug, resHidraw, resGameDevices, resRemovableMedia}:
          if preferences.resources[r] == gateFalse: reject()
      return name
  reject()

proc preferencesSelfTest*(): bool =
  for id in ["local.webapp.mail.desktop", "LOCAL.WEBAPP.mail.desktop",
             "Local.WebApp..desktop", "local.webapp.desktop"]:
    if validDesktopId(id) or not reservedWebAppDesktopId(id): return false
    let forgedMap = "return {schema=2, desktop_entries={['" & id & "']='code'}}"
    var refused = false
    try: discard desktopAliasesFromSource(forgedMap, "code")
    except ValueError: refused = true
    if not refused: return false
  let defaults = "return {schema=2, common={display={backend='wayland', xwayland_compatibility=false}}, named={mode='intel'}, generic={mode='auto'}, service={display={backend='none'}}}"
  var globalOptInRejected = false
  try: discard preferencesFromSource("return {schema=2, common={display={xwayland_compatibility=true}}}", "return {schema=2}")
  except ValueError: globalOptInRejected = true
  if not globalOptInRejected: return false
  # Duplicate lexical keys, versionless files, retired v1/obsolete keys and sentinels must be rejected.
  for bad in ["return {mode='intel'}",
              "return {schema=1, mode='intel'}",
              "return {schema=3, mode='intel'}",
              "return {schema=2, xwayland_compatibility=false}",
              "return {schema=2, resources={network_lease=true}}",
              "return {schema=2, resources={audio_playback=true}}",
              "return {schema=2, resources={microphone=false}}",
              "return {schema=2, resources={clipboard=false}}",
              "return {schema=2, graphics={opengl=true}}",
              "return {schema=2, graphics={vulkan=false}}",
              "return {schema=2, graphics={renderer='not-applicable'}}",
              "return {schema=2, storage={mode='not-applicable'}}",
              "return {schema=2, network={profile=''}}",
              "return {schema=2, mode='not-applicable'}",
              "return {schema=2, mode='intel', mode='nvidia'}",
              "return {schema=2, storage={runtime_members={['pipewire-0']=true}}}",
              "return {schema=2, dbus={notifications=true}}",
              "return {schema=2, dbus={portal_services={file_chooser=true}}}",
              "return {schema=2, storage={home_mounts={['Downloads']='ro', ['Downloads']='rw'}}}"]:
    var refused = false
    try: discard preferencesFromSource(defaults, bad)
    except ValueError: refused = true
    if not refused: return false
  let transient = preferencesFromSource(
    "return {schema=2, common={transient={cpu_weight=100, nice=3, timeout_start_sec=30}}}",
    "return {schema=2, display={window_id='org.example.App'}, transient={cpu_weight='default', memory_max_bytes=134217728, tasks_max=256, timeout_start_sec=45, timeout_stop_sec=9, arguments={'--flag', 'two words'}}}")
  if transient.transient.cpuWeight != 0 or not transient.transient.cpuWeightExplicit or
      transient.transient.niceEncoded != 4 or
      transient.transient.timeoutStartSec != 45 or transient.transient.timeoutStopSec != 9 or
      transient.transient.memoryMaxBytes != 134217728'u64 or transient.transient.tasksMax != 256'u32 or
      transient.display.windowId != "org.example.App" or
      transient.transient.arguments != @["--flag", "two words"] or
      transient.policyRevision.len != 64: return false
  for invalid in ["return {schema=2, transient={arguments={[2]='x'}}}",
      "return {schema=2, transient={arguments={'--'}}}",
      "return {schema=2, transient={arguments={'--no-sandbox'}}}",
      "return {schema=2, transient={cpu_weight=0}}",
      "return {schema=2, transient={io_weight='not-applicable'}}",
      "return {schema=2, transient={nice=-1}}",
      "return {schema=2, transient={timeout_stop_sec=21}}",
      "return {schema=2, transient={timeout_start_sec=121}}",
      "return {schema=2, transient={memory_max_bytes=1024}}",
      "return {schema=2, display={window_id='*'}}",
      "return {schema=2, transient={cpu_weight=1.5}}"]:
    var refused = false
    try: discard preferencesFromSource(defaults, invalid)
    except ValueError: refused = true
    if not refused: return false
  let dbus = preferencesFromSource(
    "return {schema=2, named={dbus={portals=false,services={['org.freedesktop.Notifications']=false,['org.freedesktop.UPower']=false}}}}",
    "return {schema=2, dbus={services={['org.freedesktop.Notifications']=true,['org.freedesktop.secrets']=false}, portal_services={['org.freedesktop.portal.FileChooser']=false,['org.freedesktop.portal.Camera']=true,['org.freedesktop.portal.Settings']=true}},transient={arguments={'--flag'}}}")
  if dbus.restrictedDbus != {dbusPortals, dbusSecrets, dbusUPower} or
      dbus.enabledDbus != {dbusNotifications} or
      dbus.portalServices[portalFileChooser] != gateFalse or
      dbus.portalServices[portalCamera] != gateTrue or
      dbus.portalServices[portalSettings] != gateTrue or
      dbus.transient.arguments != @["--flag"]: return false
  let webappSel = projectNetworkSelectorFromSource(defaults,
    "return {schema=2, network={enabled=true, profile='browser', allowed_profiles={'browser', 'browser_tun', 'tcp_only'}, proxy='profile'}}",
    "webapp", prefScopeNamed, true)
  if webappSel.profile != "browser" or webappSel.allowedProfiles != @["browser", "browser_tun", "tcp_only"]:
    return false
  for badAllowed in [
      "return {schema=2, network={enabled=true, profile='browser', allowed_profiles={'browser', 'browser'}}}",
      "return {schema=2, network={enabled=true, profile='browser', allowed_profiles={}}}",
      "return {schema=2, network={enabled=true, profile='browser', allowed_profiles={'tcp_only'}}}"]:
    var refused = false
    try: discard projectNetworkSelectorFromSource(defaults, badAllowed, "webapp", prefScopeNamed, true)
    except ValueError: refused = true
    if not refused: return false
  var nonWebappAllowedRefused = false
  try:
    discard projectNetworkSelectorFromSource(defaults,
      "return {schema=2, network={enabled=true, profile='browser', allowed_profiles={'browser'}}}",
      "chromium", prefScopeNamed, true)
  except ValueError: nonWebappAllowedRefused = true
  if not nonWebappAllowedRefused: return false
  let selectors = preferencesFromSource(defaults,
    "return {schema=2, transient={arguments={'--flag'}},network={enabled=true, profile='custom_2', proxy='forbid'}}")
  if not hasNetworkSelectors(selectors) or selectors.network.profile != "custom_2" or
      selectors.network.proxy != proxyPolicyForbid: return false
  let supported = AppProfile(id: "future-app", family: familyChromium, scope: scopeManaged,
                             normalBackend: backendPersistent, purePrivacy: true,
                             defaultRenderer: "opengl")
  let directProfile = AppProfile(id: "agenda", family: familyGtk, scope: scopeManaged,
                                 normalBackend: backendDirect, purePrivacy: false,
                                 defaultRenderer: "cairo")
  let namedDefaultsWithSandbox =
    "return {schema=2, named={mode='intel', storage={mode='persistent', document_portal=true}, " &
    "resources={camera=false, usb=false}, dbus={portals=true, portal_services={['org.freedesktop.portal.Documents']=true}, " &
    "services={['org.freedesktop.Notifications']=true}}}}"
  let directClean = preferencesFromSource(namedDefaultsWithSandbox,
    "return {schema=2, mode='launch', graphics={acceleration=true, renderer='cairo', gpu_fallback='software'}, storage={mode='account'}}",
    prefScopeNamed, "agenda", true)
  if directClean.dbusExplicitInOverlay or directClean.peripheralDenyExplicitInOverlay or
      not modeAllowed(directClean, directProfile, modeLaunch): return false
  let directBadDbus = preferencesFromSource(namedDefaultsWithSandbox,
    "return {schema=2, mode='launch', storage={mode='account'}, dbus={portals=true}}",
    prefScopeNamed, "agenda", true)
  if not directBadDbus.dbusExplicitInOverlay or modeAllowed(directBadDbus, directProfile, modeLaunch):
    return false
  let directBadPeriph = preferencesFromSource(namedDefaultsWithSandbox,
    "return {schema=2, mode='launch', storage={mode='account'}, resources={camera=false}}",
    prefScopeNamed, "agenda", true)
  if not directBadPeriph.peripheralDenyExplicitInOverlay or modeAllowed(directBadPeriph, directProfile, modeLaunch):
    return false
  let wpeProfile = AppProfile(id: "webapp", family: familyWpe, scope: scopeManaged,
                              normalBackend: backendPersistent, purePrivacy: false,
                              defaultRenderer: "opengl")
  let wpePortalNotify = preferencesFromSource(namedDefaultsWithSandbox,
    "return {schema=2, dbus={portals=true, portal_services={['org.freedesktop.portal.Notification']=true}, services={['org.freedesktop.Notifications']=false}}}",
    prefScopeNamed, "webapp", true)
  if not modeAllowed(wpePortalNotify, wpeProfile, modeIntel) or
      modeAllowed(wpePortalNotify, supported, modeIntel): return false
  let autoPrivacy = preferencesFromSource(defaults,
    "return {schema=2, actions={PurePrivacy=true}, graphics={acceleration=true, renderer='auto', gpu_fallback='software'}}")
  if not modeAllowed(autoPrivacy, supported, modePurePrivacy): return false
  let glPrivacy = preferencesFromSource(defaults,
    "return {schema=2, actions={PurePrivacy=true}, graphics={acceleration=true, renderer='opengl', gpu_fallback='software'}}")
  if modeAllowed(glPrivacy, supported, modePurePrivacy): return false
  let vulkanPref = preferencesFromSource(defaults,
    "return {schema=2, graphics={acceleration=true, renderer='vulkan', gpu_fallback='software'}}")
  if not modeAllowed(vulkanPref, supported, modeIntel): return false
  let effVk = effectiveGraphics(vulkanPref, supported.defaultRenderer, modeIntel)
  if effVk.renderer != "vulkan" or not effVk.vulkan or effVk.opengl or not effVk.fallbackSoftware:
    return false
  let disabledDefault = preferencesFromSource(
    "return {schema=2, named={mode='intel', actions={IntelAccelerated=false, NvidiaAccelerated=true}}}",
    "return {schema=2}")
  var defaultBlocked = false
  try: discard admittedMode(disabledDefault, supported, "auto")
  except ValueError: defaultBlocked = true
  if not defaultBlocked: return false
  if admittedMode(disabledDefault, supported, "nvidia") != "nvidia": return false
  let svc = preferencesFromSource(defaults,
    "return {schema=2, display={backend='none'}, network={enabled=true, profile='direct_tcp', proxy='profile'}}",
    prefScopeService, "codex", true)
  admitServicePreferences(svc, "codex")
  if modeAllowed(svc, supported, modeAuto): return false
  let normalDefaults = "return {schema=2, named={mode='intel', actions={Launch=true, Normal=true}}}"
  let normalOn = preferencesFromSource(normalDefaults, "return {schema=2, actions={Normal=true}}")
  if normalOn.normalAction != gateTrue or not normalOn.normalActionEnabled(): return false
  let normalOff = preferencesFromSource(normalDefaults, "return {schema=2, actions={Normal=false}}")
  if normalOff.normalAction != gateFalse or normalOff.normalActionEnabled(): return false
  let normalInherited = preferencesFromSource(normalDefaults, "return {schema=2}")
  if normalInherited.normalAction != gateTrue or not normalInherited.normalActionEnabled(): return false
  let map = "return {schema=2, desktop_entries={['code.desktop']='code',['code-url-handler.desktop']='code'}}"
  if applicationFromDesktopSource(map, "code-url-handler.desktop") != "code": return false
  if desktopAliasesFromSource(map, "code") != @["code-url-handler.desktop", "code.desktop"]: return false
  verifyDesktopMappingsSource(map, "code.desktop\tcode\ncode-url-handler.desktop\tcode\n")
  true
