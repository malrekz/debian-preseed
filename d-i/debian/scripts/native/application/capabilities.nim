## Closed vocabulary: family is behavior, never a permission grant.
## No interpreter, filesystem, process, graphics or network side effects.
import std/strutils
type
  AppFamily* = enum
    familyChromium, familyElectron, familyMozilla, familyGtk, familyQt,
    familySdl, familyMultimedia, familyGeneric, familyWpe
  EntrypointScope* = enum
    scopeManaged
  Backend* = enum
    backendDirect, backendPersistent, backendRam, backendDedicatedTorrent,
    backendPrivacy, backendTemporary
  LaunchMode* = enum
    modeAuto, modeLaunch, modeIntel, modeNvidia, modePurePrivacy, modeTemporary
  DisplayMode* = enum
    displayWayland, displayPrivateXwayland
  GraphicsMode* = enum
    graphicsDefault, graphicsIntel, graphicsNvidia, graphicsNoDevice
  NetworkMode* = enum
    networkDelegated, networkHost, networkOffline, networkLeaseRequired
  StorageMode* = enum
    storageAccount, storagePersistentIsolated, storagePrivateTmpfs, storageRamRequired
  IdentityMode* = enum
    identityAccount, identitySynthetic
  BusMode* = enum
    busBackendOwned, busFiltered, busPrivacyPolicy
  LifecycleMode* = enum
    lifecycleExec, lifecycleSupervised, lifecycleDedicated
  ResourceNeed* = enum
    needWorkspace, needCamera, needUsb, needUsbHotplug, needHidraw,
    needGameDevices, needDevops, needPrimaryGpg
  PersistentPathCategory* = enum
    ppathConfig, ppathData, ppathCache, ppathState
  HomeMountCategory* = enum
    homeCatTheme, homeCatWorkspace, homeCatDevops, homeCatUserDir
  CatalogMember* = tuple[id: string, required: bool]
  EffectiveGraphics* = object
    acceleration*, opengl*, vulkan*, videoDecode*, videoEncode*, webgl*, webgpu*: bool
    renderer*: string # "auto" | "opengl" | "vulkan" | "software" | "cairo"
    requestedRenderer*: string # "auto" | "opengl" | "vulkan" | "software" | "cairo"
    fallbackSoftware*: bool
    explicitRenderer*: bool
  EnvironmentField* = tuple[name, value: string]
  DirectoryBind* = tuple[source, destination: string]
  HomeMountKind* = enum
    homeRequiredRoFile, homeRequiredRwFile, homeOptionalRoFile,
    homeOptionalRoDirectory, homeOptionalRwDirectory
  HomeMount* = tuple[path: string, kind: HomeMountKind]
  RuntimeMount* = tuple[path: string, directory, required: bool]
  RuntimeStateFile* = tuple[path, seed: string]
  AbsoluteMountKind* = enum
    absoluteOptionalRo, absoluteRoDirectory, absoluteRwDirectory, absoluteRwPair
  AbsoluteMount* = tuple[source, destination: string, kind: AbsoluteMountKind]
  AppProfile* = object
    id*: string
    family*: AppFamily
    scope*: EntrypointScope
    normalBackend*: Backend
    executable*, privacyExecutable*: string
    candidates*, privacyCandidates*: seq[string]
    requiredRuntimeFiles*: seq[string]
    purePrivacy*, browserProxy*: bool
    syntheticIdentity*: bool
    defaultRenderer*: string
    requiredOnline*: bool
    initialEnvironment*: seq[EnvironmentField]
    nativePersistentState*, preservePersistentModes*: bool
    persistentPaths*, messagingPaths*: seq[string]
    runtimeStateDirectories*: seq[string]
    runtimeStateFiles*: seq[RuntimeStateFile]
    integrationBinds*, persistentBinds*: seq[DirectoryBind]
    homeMounts*: seq[HomeMount]
    runtimeMounts*: seq[RuntimeMount]
    userMediaDirectory*: bool
    absoluteMounts*: seq[AbsoluteMount]
    absoluteMemberIds*: seq[string]
    absoluteMemberRequired*: seq[bool]
    integrationMembers*: seq[CatalogMember]
    databaseDirectory*: string
    sharedTemp*: string
    needs*: set[ResourceNeed]
  RuntimeContext* = object
    defaultMode*: LaunchMode
    # Explicit temporary-profile acceleration; modeAuto preserves Intel default.
    temporaryAcceleration*: LaunchMode
    intelAvailable*, nvidiaAvailable*: bool
    # Observed policy inputs, not a lease grant. The caller must still acquire
    # and verify the actual broker lease before releasing a payload.
    networkPolicyEnabled*: bool
    # Only observations of the profile's approved candidates can be selected.
    availableExecutables*: seq[string]

proc classifyPersistentPath*(path: string): PersistentPathCategory =
  result = ppathData
  if path.startsWith(".cache/"): result = ppathCache
  elif path.startsWith(".local/state/"): result = ppathState
  elif path.startsWith(".config/") or path in [".mullvad-browser", ".mullvad/mullvadbrowser"]:
    result = ppathConfig

proc classifyHomeMount*(path: string): HomeMountCategory =
  result = homeCatDevops
  if path == "Workspace": result = homeCatWorkspace
  elif path in [".config/user-dirs.dirs", ".config/gtk-3.0", ".config/gtk-4.0",
                ".config/l3afpad", ".config/dconf", ".config/qt5ct", ".config/qt6ct",
                ".config/Kvantum", ".config/fontconfig", ".local/share/icons"]:
    result = homeCatTheme
  elif path in ["Downloads", "Documents", "Pictures", "Desktop", "Music", "Public",
                "Templates", "Videos", "Games", "Filen", "Syncthing",
                "Syncthing/keepassxc", "Syncthing/obsidian-md", "Syncthing/sleek",
                ".gitconfig", ".ssh/config", ".ssh/known_hosts"]:
    result = homeCatUserDir

proc catalogAbsoluteIndex*(profile: AppProfile; id: string): int =
  for i, memberId in profile.absoluteMemberIds:
    if memberId == id: return i
  -1

proc catalogIntegrationIndex*(profile: AppProfile; id: string): int =
  for i, member in profile.integrationMembers:
    if member.id == id: return i
  -1

proc hasReviewedMpris*(appId: string): bool =
  appId in ["vivaldi", "spotify", "chromium", "microsoft-edge", "mpv"]

proc hasReviewedTrayOwner*(appId: string): bool =
  appId in ["bitwarden", "tutanota"]

proc privateDisplayEligible*(profile: AppProfile; mode: string): bool =
  ## Display preference is independent of application identity or family.
  ## The currently wired route owns a private PID/network/mount namespace.
  ## Other backend adapters must preserve their own isolation before opting in.
  profile.normalBackend == backendPersistent and
    not profile.syntheticIdentity and mode in ["auto","launch","intel","nvidia"]

proc privateDisplayRoute*(profile: AppProfile): cint =
  ## Existing specialized Code execution policy is retained, not an
  ## eligibility exception. The wire values match the exact child labels.
  if profile.id=="code": return 2.cint
  return 1.cint

proc privateDisplayProfile*(profile: AppProfile): string =
  if privateDisplayRoute(profile)==2: return "labwc-app//private-display-code-bwrap"
  return "labwc-app//private-display-bwrap"

proc familySupportsRenderer*(family: AppFamily; defaultRenderer, renderer: string): bool {.raises: [].} =
  ## Closed applicability predicate for the five public graphics.renderer values.
  case renderer
  of "auto", "software": true
  of "cairo":
    defaultRenderer == "cairo" or family == familyGtk
  of "opengl":
    defaultRenderer != "cairo"
  of "vulkan":
    if defaultRenderer == "cairo": return false
    # familyWpe supports auto/opengl/software only unless verified enforceable.
    family in {familyChromium, familyElectron, familyGtk, familyQt, familySdl,
               familyMultimedia, familyGeneric}
  else: false

when defined(webappEnabled):
  proc webappFamilyProfile*(): AppProfile =
    ## Forky-gated compiled WPE Web Apps family capability descriptor.
    ## Never confers raw host access, XWayland, direct/host fallback, or ambient bus.
    AppProfile(
      id: "webapp",
      family: familyWpe,
      scope: scopeManaged,
      normalBackend: backendPersistent,
      executable: "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-webapp-runtime",
      privacyExecutable: "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-webapp-runtime",
      candidates: @[],
      privacyCandidates: @[],
      requiredRuntimeFiles: @[],
      purePrivacy: false,
      browserProxy: false,
      syntheticIdentity: true,
      defaultRenderer: "opengl",
      requiredOnline: false,
      initialEnvironment: @[],
      nativePersistentState: false,
      preservePersistentModes: false,
      needs: {})

proc encodeGraphicsPolicy*(g: EffectiveGraphics): string =
  if g.renderer notin ["auto", "opengl", "vulkan", "software", "cairo"]:
    raise newException(ValueError, "invalid effective graphics policy")
  if g.vulkan and g.renderer != "vulkan":
    raise newException(ValueError, "inconsistent vulkan graphics policy")
  let req = if g.requestedRenderer.len > 0: g.requestedRenderer else: g.renderer
  if req notin ["auto", "opengl", "vulkan", "software", "cairo"]:
    raise newException(ValueError, "invalid requested graphics renderer")
  (if g.acceleration: "1" else: "0") & ":" & g.renderer & ":" &
    (if g.opengl: "1" else: "0") & ":" &
    (if g.vulkan: "1" else: "0") & ":" &
    (if g.videoDecode: "1" else: "0") & ":" &
    (if g.videoEncode: "1" else: "0") & ":" &
    (if g.webgl: "1" else: "0") & ":" &
    (if g.webgpu: "1" else: "0") & ":" &
    (if g.fallbackSoftware: "1" else: "0") & ":" &
    req

proc decodeGraphicsPolicy*(raw: string): EffectiveGraphics =
  let parts = raw.split(':')
  if parts.len notin [9, 10] or parts[1] notin ["auto", "opengl", "vulkan", "software", "cairo"]:
    raise newException(ValueError, "invalid encoded graphics policy")
  for idx in [0, 2, 3, 4, 5, 6, 7, 8]:
    if parts[idx] notin ["0", "1"]:
      raise newException(ValueError, "invalid encoded graphics flag")
  let req = if parts.len == 10: parts[9] else: parts[1]
  if req notin ["auto", "opengl", "vulkan", "software", "cairo"]:
    raise newException(ValueError, "invalid decoded requested graphics renderer")
  result.acceleration = parts[0] == "1"
  result.renderer = parts[1]
  result.requestedRenderer = req
  result.opengl = parts[2] == "1"
  result.vulkan = parts[3] == "1"
  if result.vulkan and result.renderer != "vulkan":
    raise newException(ValueError, "inconsistent decoded vulkan graphics policy")
  result.videoDecode = parts[4] == "1"
  result.videoEncode = parts[5] == "1"
  result.webgl = parts[6] == "1"
  result.webgpu = parts[7] == "1"
  result.fallbackSoftware = parts[8] == "1"

proc hasWritableBind*(mounts: openArray[string]; path: string): bool =
  ## Native mount vectors contain ordered option/operand groups. Match exact
  ## self-binds; a read-only parent or a different destination is insufficient.
  var i = 0
  while i < mounts.len:
    case mounts[i]
    of "--bind", "--ro-bind", "--dev-bind", "--bind-try", "--ro-bind-try", "--dev-bind-try", "--symlink", "--chmod":
      if i + 2 >= mounts.len:
        raise newException(ValueError, "invalid sandbox mount vector")
      if mounts[i] == "--bind" and mounts[i + 1] == path and mounts[i + 2] == path:
        return true
      i += 3
    of "--dir", "--tmpfs", "--proc", "--dev", "--perms":
      if i + 1 >= mounts.len:
        raise newException(ValueError, "invalid sandbox mount vector")
      i += 2
    else:
      raise newException(ValueError, "invalid sandbox mount vector")
  false
