## Pure capability resolution. This is a requirements plan, not authorization
## or an executable command. A scoped executor must independently validate
## arguments, paths, credentials, mounts, IPC and acquired resources.
import std/[strutils,tables]
from std/unicode import validateUtf8
import native_app_capabilities, native_app_registry

type
  LaunchPlan* = object
    app: string
    family: AppFamily
    scope: EntrypointScope
    backend: Backend
    mode, argumentMode: LaunchMode
    executable: string
    display: DisplayMode
    graphics: GraphicsMode
    graphicsPolicy: EffectiveGraphics
    network: NetworkMode
    networkId: string
    storage: StorageMode
    identity: IdentityMode
    bus: BusMode
    lifecycle: LifecycleMode
    needs: set[ResourceNeed]
    policyRevision: string

proc reject(reason = "application capability plan rejected") {.noreturn.} =
  raise newException(ValueError, reason)

func desktopDefaultKey(key: string): bool =
  case key
  of "LABWC_INTEL_ACCELERATION_AVAILABLE", "LABWC_NVIDIA_ACCELERATION_AVAILABLE": true
  else: false

proc assignmentWord(raw:string):string =
  ## One POSIX-quoted word, without shell evaluation, substitution or comments.
  var quote = '\0'
  var started = false
  var ended = false
  var i = 0
  while i < raw.len:
    let ch = raw[i]
    if quote == '\0':
      if ch in {' ', '\t', '\r', '\n'}:
        if started:ended = true
      else:
        if ended:reject()
        started = true
        case ch
        of '\'', '"':quote = ch
        of '\\':
          inc i
          if i >= raw.len:reject()
          result.add(raw[i])
        else:result.add(ch)
    elif ch == quote:
      quote = '\0'
    elif quote == '"' and ch == '\\':
      inc i
      if i >= raw.len:reject()
      if raw[i] notin {'"', '\\'}:result.add('\\')
      result.add(raw[i])
    else:
      result.add(ch)
    inc i
  if not started or quote != '\0':reject()

proc desktopDefaults*(data:string):Table[string,string] =
  ## Shared closed desktop.conf assignment grammar. No shell evaluation.
  if data.len>65536 or '\0' in data or validateUtf8(data)>=0:reject()
  result=initTable[string,string]()
  for raw in data.splitLines():
    let line=raw.strip()
    if line.len==0 or line[0]=='#':continue
    let eq=line.find('=')
    if eq<0:continue
    let key=line[0..<eq].strip()
    if not desktopDefaultKey(key):continue
    if result.hasKey(key):reject()
    result[key]=assignmentWord(line[eq+1..^1])

proc resolveHardwareMode*(data, selected: string; implicitDefault = false;
                          accelerationAllowed = true; fallbackReject = false;
                          disabledActions: set[LaunchMode] = {};
                          strictProbe = false): string =
  ## Hardware facts are independent of Lua policy. Fall back gracefully to
  ## another available GPU or software unless fallbackReject or strictProbe is set.
  if selected notin ["auto", "launch", "intel", "nvidia", "pure-privacy", "temporary"]:
    reject("unsupported hardware launch mode")
  let fields = desktopDefaults(data)
  let intel = fields.getOrDefault("LABWC_INTEL_ACCELERATION_AVAILABLE")
  let nvidia = fields.getOrDefault("LABWC_NVIDIA_ACCELERATION_AVAILABLE")
  if intel notin ["true", "false"] or nvidia notin ["true", "false"]:
    reject("invalid GPU availability metadata in desktop.conf")
  if selected == "auto":
    if accelerationAllowed and intel == "true" and modeIntel notin disabledActions:
      result = "intel"
    elif accelerationAllowed and nvidia == "true" and modeNvidia notin disabledActions:
      result = "nvidia"
    elif not fallbackReject and modeLaunch notin disabledActions:
      result = "launch"
    else:
      reject("no admissible GPU or software launch mode")
  else:
    result = selected
  if (result == "intel" and (intel != "true" or not accelerationAllowed)) or
      (result == "nvidia" and (nvidia != "true" or not accelerationAllowed)):
    if strictProbe or fallbackReject:
      reject("requested GPU unavailable: " & result)
    let requested = result
    if requested == "intel" and accelerationAllowed and nvidia == "true" and modeNvidia notin disabledActions:
      stderr.writeLine("labwc-app: notice: intel GPU unavailable; falling back to nvidia")
      result = "nvidia"
    elif requested == "nvidia" and accelerationAllowed and intel == "true" and modeIntel notin disabledActions:
      stderr.writeLine("labwc-app: notice: nvidia GPU unavailable; falling back to intel")
      result = "intel"
    elif modeLaunch notin disabledActions:
      stderr.writeLine("labwc-app: notice: " & requested & " GPU unavailable; falling back to software")
      result = "launch"
    else:
      reject("requested GPU unavailable and fallback action disabled: " & requested)
  if result == "temporary" and accelerationAllowed and intel != "true":
    if fallbackReject: reject("temporary intel GPU unavailable and fallback rejected")

proc admitConfiguredAcceleration*(data,mode:string) =
  if (mode != "launch" and mode != "intel" and mode != "nvidia"):reject()
  let fields=desktopDefaults(data)
  let intel=fields.getOrDefault("LABWC_INTEL_ACCELERATION_AVAILABLE")
  let nvidia=fields.getOrDefault("LABWC_NVIDIA_ACCELERATION_AVAILABLE")
  if (intel != "true" and intel != "false") or (nvidia != "true" and nvidia != "false") or
      (mode=="intel" and intel!="true") or (mode=="nvidia" and nvidia!="true"):reject()

proc profileIndex*(scope: EntrypointScope; id: string): int =
  ## Resolve an application without copying its profile record.
  result = -1
  for index in 0 ..< applicationProfiles.len:
    if applicationProfiles[index].id == id:
      if applicationProfiles[index].scope != scope: reject()
      return index

proc requireProfile*(scope: EntrypointScope; id: string) =
  ## Validate registration when no profile fields are needed.
  if profileIndex(scope, id) < 0: reject()

proc profileFor*(scope: EntrypointScope; id: string): lent AppProfile =
  ## Borrow the immutable registry entry for read-only consumers.
  let index = profileIndex(scope, id)
  if index < 0: reject()
  applicationProfiles[index]

proc validPath(path: string): bool =
  if path.len < 2 or path.len > 4096 or path[0] != '/': return false
  for ch in path:
    if ord(ch) < 32 or ord(ch) == 127: return false
  for part in path[1..^1].split('/'):
    if (part == "" or part == "." or part == ".."): return false
  true

proc selectExecutable(profile: AppProfile; mode: LaunchMode;
                      context: RuntimeContext): string =
  let privacy = mode == modePurePrivacy
  let candidates = if privacy: profile.privacyCandidates else: profile.candidates
  let fallback = if privacy: profile.privacyExecutable else: profile.executable
  for candidate in candidates:
    if not validPath(candidate): reject()
    if candidate in context.availableExecutables: return candidate
  if not validPath(fallback) or fallback notin context.availableExecutables: reject()
  fallback

proc defaultEffectiveGraphics*(profile: AppProfile; mode: LaunchMode): EffectiveGraphics =
  let privacy = mode == modePurePrivacy
  result.acceleration = not privacy
  result.renderer = if privacy: "software"
                    elif profile.defaultRenderer.len > 0: profile.defaultRenderer
                    else: "opengl"
  result.opengl = result.renderer != "cairo" and not privacy
  result.vulkan = false
  result.videoDecode = mode == modeIntel
  result.videoEncode = false
  result.webgl = not privacy
  result.webgpu = false
  result.fallbackSoftware = true

proc buildLaunchPlan*(scope: EntrypointScope; id: string; requested: LaunchMode;
                      context: RuntimeContext;
                      privateDisplay = false;
                      storageOverride = storageAccount;
                      networkDisabled = false;
                      policyRevision = "";
                      hasGraphicsPolicy = false;
                      graphicsPolicy = EffectiveGraphics()): LaunchPlan =
  let profile = profileFor(scope, id)
  var mode = requested
  if mode == modeAuto:
    mode = context.defaultMode
    if mode notin {modeLaunch, modeIntel, modeNvidia}: reject()
  if mode == modePurePrivacy and not profile.purePrivacy: reject()
  var effectiveMode = mode
  if mode == modeTemporary:
    effectiveMode = if context.temporaryAcceleration == modeAuto: modeIntel else: context.temporaryAcceleration
  if mode == modeTemporary and effectiveMode notin {modeLaunch, modeIntel, modeNvidia}: reject()
  if effectiveMode == modeIntel and not context.intelAvailable:
    if hasGraphicsPolicy and not graphicsPolicy.fallbackSoftware:
      reject("intel GPU unavailable and software fallback rejected")
    stderr.writeLine("labwc-app: notice: intel GPU unavailable for " & profile.id & "; falling back")
    effectiveMode = if context.nvidiaAvailable: modeNvidia else: modeLaunch
  elif effectiveMode == modeNvidia and not context.nvidiaAvailable:
    if hasGraphicsPolicy and not graphicsPolicy.fallbackSoftware:
      reject("nvidia GPU unavailable and software fallback rejected")
    stderr.writeLine("labwc-app: notice: nvidia GPU unavailable for " & profile.id & "; falling back")
    effectiveMode = if context.intelAvailable: modeIntel else: modeLaunch
  result.app = profile.id
  result.scope = scope
  result.family = profile.family
  result.mode = mode
  result.argumentMode = effectiveMode
  result.executable = selectExecutable(profile, effectiveMode, context)
  result.backend = profile.normalBackend
  result.graphics = case effectiveMode
    of modeIntel: graphicsIntel
    of modeNvidia: graphicsNvidia
    of modePurePrivacy: graphicsNoDevice
    else: graphicsDefault
  if hasGraphicsPolicy:
    if graphicsPolicy.renderer notin ["auto", "opengl", "vulkan", "software", "cairo"] or
        (graphicsPolicy.vulkan and graphicsPolicy.renderer != "vulkan") or
        not familySupportsRenderer(profile.family, profile.defaultRenderer, graphicsPolicy.renderer):
      reject()
    result.graphicsPolicy = graphicsPolicy
  else:
    result.graphicsPolicy = defaultEffectiveGraphics(profile, effectiveMode)
  result.display = if privateDisplay: displayPrivateXwayland else: displayWayland
  result.identity = identityAccount
  result.network = networkDelegated
  result.storage = storageAccount
  result.bus = busBackendOwned
  result.lifecycle = lifecycleExec
  result.policyRevision = policyRevision
  if needPrimaryGpg in profile.needs: result.needs.incl(needPrimaryGpg)
  if mode == modeTemporary:
    result.backend = backendTemporary
    result.network = if networkDisabled: networkOffline else: networkHost
    result.storage = storagePrivateTmpfs
    result.bus = busFiltered
    result.lifecycle = lifecycleSupervised
  elif mode == modePurePrivacy or profile.normalBackend == backendRam:
    result.backend = if profile.normalBackend == backendRam: backendRam else: backendPrivacy
    result.identity = identitySynthetic
    result.storage = if result.backend == backendRam: storageRamRequired else: storagePrivateTmpfs
    result.bus = busPrivacyPolicy
    result.lifecycle = lifecycleSupervised
    if mode == modePurePrivacy and needWorkspace in profile.needs:
      result.needs.incl(needWorkspace)
    if context.networkPolicyEnabled:
      result.network = networkLeaseRequired
      result.networkId = profile.id
    else:
      result.network = networkOffline
  elif profile.normalBackend == backendPersistent:
    result.storage = if storageOverride == storagePrivateTmpfs: storagePrivateTmpfs
                     else: storagePersistentIsolated
    result.bus = busFiltered
    result.lifecycle = lifecycleSupervised
    result.needs = profile.needs
    if profile.syntheticIdentity: result.identity = identitySynthetic
    if context.networkPolicyEnabled:
      result.network = networkLeaseRequired
      result.networkId = profile.id
    else:
      result.network = networkOffline
  elif profile.normalBackend == backendDedicatedTorrent:
    result.lifecycle = lifecycleDedicated
    if context.networkPolicyEnabled:
      result.network = networkLeaseRequired
      result.networkId = profile.id
    else:
      result.network = networkOffline
  else:
    if needWorkspace in profile.needs: result.needs.incl(needWorkspace)
    if not context.networkPolicyEnabled:
      result.network = networkOffline
      result.networkId = ""
  if privateDisplay and not privateDisplayEligible(profile,
      ["auto", "launch", "intel", "nvidia", "pure-privacy", "temporary"][ord(mode)]):
    reject()
  if mode == modePurePrivacy and (result.graphics != graphicsNoDevice or
      result.network notin {networkOffline, networkLeaseRequired} or
      result.needs - {needPrimaryGpg, needWorkspace} != {} or
      (needWorkspace in result.needs) != (needWorkspace in profile.needs)): reject()
  if (result.network == networkLeaseRequired) != (result.networkId.len > 0): reject()
  if needUsbHotplug in result.needs and needUsb notin result.needs: reject()

# Read-only value getters. No arbitrary constructor, mutable capability set,
# application-selected executable hook or execution API.
proc applicationId*(plan: LaunchPlan): string = plan.app
proc selectedFamily*(plan: LaunchPlan): AppFamily = plan.family
proc selectedBackend*(plan: LaunchPlan): Backend = plan.backend
proc selectedMode*(plan: LaunchPlan): LaunchMode = plan.mode
proc selectedArgumentMode*(plan: LaunchPlan): LaunchMode = plan.argumentMode
proc selectedExecutable*(plan: LaunchPlan): string = plan.executable
proc selectedDisplay*(plan: LaunchPlan): DisplayMode = plan.display
proc selectedGraphics*(plan: LaunchPlan): GraphicsMode = plan.graphics
proc selectedGraphicsPolicy*(plan: LaunchPlan): EffectiveGraphics = plan.graphicsPolicy
proc selectedNetwork*(plan: LaunchPlan): NetworkMode = plan.network
proc selectedNetworkId*(plan: LaunchPlan): string = plan.networkId
proc selectedStorage*(plan: LaunchPlan): StorageMode = plan.storage
proc selectedIdentity*(plan: LaunchPlan): IdentityMode = plan.identity
proc selectedBus*(plan: LaunchPlan): BusMode = plan.bus
proc selectedLifecycle*(plan: LaunchPlan): LifecycleMode = plan.lifecycle
proc requiredResources*(plan: LaunchPlan): set[ResourceNeed] = plan.needs
proc selectedPolicyRevision*(plan: LaunchPlan): string = plan.policyRevision
