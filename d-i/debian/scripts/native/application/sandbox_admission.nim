## Named sandbox payload admission. The parent still owns trusted hardware,
## policy observation, mounts, argument validation, credentials and the lease.
## This final, pure check consumes no filesystem or IPC and grants no rights.
import std/strutils
from std/unicode import validateUtf8
import native_app_capabilities, native_app_plan, native_family_arguments
import native_help_contract

proc reject(reason = "named sandbox payload rejected") {.noreturn.} =
  raise newException(ValueError, reason)

proc parseMode(value: string): LaunchMode =
  case value
  of "launch": modeLaunch
  of "intel": modeIntel
  of "nvidia": modeNvidia
  of "pure-privacy": modePurePrivacy
  else: reject()

proc admitDedicatedTorrent(mode: LaunchMode; app, networkId, networkFlag: string;
                            payload: openArray[string]): LaunchPlan =
  if app != "qbittorrent" or networkId != app or mode notin {modeLaunch, modeIntel, modeNvidia}:
    reject()
  if networkFlag notin ["broker-host","broker-private","broker-isolated"] or payload.len notin 1..65:reject()
  # The dedicated owner binds the approved vendor payload; the registry's
  # ordinary executable is its outer wrapper, not the inner torrent binary.
  let profile = profileFor(scopeManaged, app)
  let online = networkFlag != "broker-isolated"
  let context = RuntimeContext(defaultMode: modeLaunch,
    intelAvailable: mode == modeIntel, nvidiaAvailable: mode == modeNvidia,
    networkPolicyEnabled: online,
    availableExecutables: @[profile.executable])
  result = buildLaunchPlan(scopeManaged, app, mode, context)
  if selectedBackend(result) != backendDedicatedTorrent or
      selectedLifecycle(result) != lifecycleDedicated: reject()
  if online:
    if selectedNetwork(result) != networkLeaseRequired or
        selectedNetworkId(result) != networkId: reject()
  elif selectedNetwork(result) != networkOffline: reject()
  if payload[0]!=profile.privacyExecutable:reject()
  const imported="__INSTALLER_PATH_DIR_HOME__/user/imports/"
  var total=0
  for argument in payload[1..^1]:
    if argument.len notin 1..8192 or validateUtf8(argument) != -1 or '|' in argument:reject()
    for ch in argument:
      if ord(ch)<32 or ord(ch)==127:reject()
    total+=argument.len+1
    if argument.startsWith(imported):
      let leaf=argument[imported.len..^1]
      if leaf.len!=72 or not leaf.endsWith(".torrent") or
          not leaf[0..<64].allCharsInSet({'0'..'9','a'..'f'}):reject()
    elif not ((argument.startsWith("magnet:?") and argument.len>8) or
              (argument.startsWith("http://") and argument.len>7) or
              (argument.startsWith("https://") and argument.len>8)):reject()
  if total>65535:reject()

proc admitOrdinaryNamed(app, modeName, backendName, networkId, networkFlag: string;
                        payload: openArray[string];
                        hasGraphics = false;
                        graphics = EffectiveGraphics()): tuple[plan: LaunchPlan, index: int] =
  if app == "help": reject()
  let mode = parseMode(modeName)
  let backend = case backendName
    of "persistent": backendPersistent
    of "ram": backendRam
    of "privacy": backendPrivacy
    of "direct":
      if app notin ["agenda", "calix"]: reject()
      backendDirect
    else: reject()
  if networkFlag notin ["broker-host","broker-private","broker-isolated","local-isolated"] or payload.len == 0:
    reject("invalid sandbox network flag or empty payload")
  let online = networkFlag notin ["broker-isolated", "local-isolated"]
  let profile = profileFor(scopeManaged, app)
  if networkId != profile.id: reject("network identity mismatch")
  # Ordinary named workloads consume only the broker-selected topology and
  # approved executable, not an app-local proxy-session or tunnel prefix.
  let index = 0
  # The selected executable must be an approved rendered candidate. The
  # parent's earlier existence and candidate-priority checks remain binding;
  # a sandbox's reduced filesystem view is not a second hardware discovery.
  let context = RuntimeContext(defaultMode: modeLaunch,
    intelAvailable: mode == modeIntel, nvidiaAvailable: mode == modeNvidia,
    networkPolicyEnabled: online,
    availableExecutables: @[payload[index]])
  let plan = buildLaunchPlan(scopeManaged, app, mode, context,
    hasGraphicsPolicy = hasGraphics, graphicsPolicy = graphics)
  if selectedBackend(plan) != backend or selectedExecutable(plan) != payload[index]:
    reject("sandbox backend or executable mismatch")
  if online:
    if backend == backendDirect:
      if selectedNetwork(plan) notin {networkLeaseRequired, networkDelegated}:
        reject("online direct sandbox requires delegated or leased network")
    elif selectedNetwork(plan) != networkLeaseRequired or
        selectedNetworkId(plan) != networkId:
      reject("online sandbox requires broker network lease")
  elif selectedNetwork(plan) != networkOffline:
    reject("offline sandbox requires offline network plan")
  (plan, index)

proc prepareNamedRendererArguments*(app, modeName, backendName, networkId, networkFlag: string;
                                    payload: openArray[string]; renderer: string): seq[string] =
  ## Only the native resource owner can insert internal GPU metadata. The
  ## external request must place the argument delimiter directly after argv[0].
  let admitted = admitOrdinaryNamed(app, modeName, backendName, networkId, networkFlag, payload)
  let boundary = argumentBoundary(admitted.plan, payload, admitted.index)
  if boundary != admitted.index + 1: reject()
  validateUserTail(admitted.plan, payload, boundary)
  result = @payload
  if renderer.len == 0 or backendName != "persistent": return
  var ozone = false
  for argument in managedPrefix(admitted.plan):
    if argument.startsWith("--ozone-platform="): ozone = true
  if ozone:
    result = @payload[0..<boundary] &
      @["--render-node-override=" & renderer, "--hardware-video-device-path=" & renderer] &
      @payload[boundary..^1]

proc materializeNamedSandbox*(app, modeName, backendName, networkId, networkFlag: string;
                              payload: openArray[string];
                              hasGraphics = false;
                              graphics = EffectiveGraphics()): seq[string] =
  if app == "help": reject()
  if backendName == "dedicated-torrent":
    discard admitDedicatedTorrent(parseMode(modeName), app, networkId, networkFlag, payload)
    return @payload
  let admitted = admitOrdinaryNamed(app, modeName, backendName, networkId, networkFlag, payload,
    hasGraphics, graphics)
  result = materializeArguments(admitted.plan, payload, admitted.index)
  if app=="freerdp":
    # The outer owner alone resolves a host directory. The in-namespace
    # gate accepts only its one fixed mapped argument, never a host path.
    var shares=0
    for argument in result:
      if argument.startsWith("/drive:"):
        inc shares
        if shares>1 or argument!="/drive:Shared,/rdp-shared":reject()

proc materializeUnleased*(app, modeName, scopeName: string;
                          payload: openArray[string];
                          hasGraphics = false;
                          graphics = EffectiveGraphics()): seq[string] =
  ## Exact existing direct/temporary contracts. This does not acquire a
  ## namespace, grant a capability or authorize a named leased sandbox.
  ## The caller has already checked credentials, executable metadata,
  ## hardware and (for temporary profiles) constructed private mounts.
  let mode = parseMode(modeName)
  if mode notin {modeLaunch, modeIntel, modeNvidia} or payload.len < 2:
    reject()
  if scopeName notin ["direct", "temporary"]: reject()
  if app == "help":
    # The offline Help reader has no sandbox, temporary profile, browser
    # GPU argument pair or arbitrary GTK option route. Admit the same
    # request grammar as session submission before selecting its fixed ELF.
    if scopeName != "direct" or payload[1] != "--" or
        payload[0] != "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-help-gtk" or
        not validManagedRequest(modeName, payload[2..^1]): reject()
  let requested = if scopeName == "temporary": modeTemporary else: mode
  let context = RuntimeContext(defaultMode: modeLaunch,
    temporaryAcceleration: mode, intelAvailable: mode == modeIntel,
    nvidiaAvailable: mode == modeNvidia, availableExecutables: @[payload[0]])
  let plan = buildLaunchPlan(scopeManaged, app, requested, context,
    hasGraphicsPolicy = hasGraphics, graphicsPolicy = graphics)
  if selectedExecutable(plan) != payload[0]: reject()
  if scopeName == "temporary":
    if selectedBackend(plan) != backendTemporary or selectedNetwork(plan) != networkHost or
        selectedStorage(plan) != storagePrivateTmpfs or selectedLifecycle(plan) != lifecycleSupervised or
        selectedBus(plan) != busFiltered:
      reject()
  else:
    # qBittorrent's approved outer wrapper remains its dedicated owner;
    # neither its inner executable nor a persistent/RAM backend is admitted.
    if selectedBackend(plan) notin {backendDirect, backendDedicatedTorrent} or
        selectedNetwork(plan) notin {networkDelegated, networkOffline} or
        selectedStorage(plan) != storageAccount:
      reject()
  if app == "help":
    # The native reader has no generated family argument template.
    return @[selectedExecutable(plan)] & payload[2..^1]
  materializeArguments(plan, payload, 0)


proc materializeCompatibility*(app: string; payload: openArray[string]): seq[string] =
  ## Retain only the negative admission contract for old test callers.
  ## There is no vendor-specific executable or compatibility fallback.
  reject()
