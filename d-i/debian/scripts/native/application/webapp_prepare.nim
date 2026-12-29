## WPE Web Apps session reentry preparation (Forky desktop only).
## Runs inside the XDG Application Naming transient user service under
## labwc-app (enforce), validates one verified user snapshot + root ceilings,
## short-circuits duplicate persistent launches with authenticated focus, and
## transitions into labwc-webapp-supervisor for MN2 brokered supervision.
when not defined(webappEnabled):
  {.error: "webapp_prepare requires -d:webappEnabled".}

import std/[json, os, posix, strutils, tables]
import native_descriptors, native_process, native_sandbox_process, native_session_account, native_trusted_paths
import native_app_capabilities, native_app_plan, native_app_preferences
import native_webapp_identity, native_webapp_preferences, native_webapp_registry
import native_webapp_control_ipc

const
  ownerAnchor = "__INSTALLER_PATH_DIR_USR__"
  managedPolicyRoot = "__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps"
  aaExec = "__INSTALLER_PATH_DIR_USR__/bin/aa-exec"
  supervisorBin = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-sandbox-supervisor"
  desktopConf = "__INSTALLER_PATH_DIR_ETC__/labwc/desktop.conf"

proc reject(msg = "webapp preparation rejected") {.noreturn.} =
  raise newException(ValueError, msg)

proc settingBool(s: Settings; k: WebSetting; def = false): bool =
  if s.hasKey(k) and s[k].kind == boolValue: s[k].enabled else: def

proc settingStr(s: Settings; k: WebSetting; def = ""): string =
  if s.hasKey(k) and s[k].kind in {choiceValue, textValue}: s[k].text else: def

proc resolveGpuChoice(managedPrefs: ApplicationPreferences; requestedGpu: string;
                      effective: Settings): string =
  ## Intersect CLI/action GPU request with user settings and managed-apps ceiling.
  let accelPref = settingStr(effective, acceleration, "auto")
  let managedMode =
    if requestedGpu == "nvidia": modeNvidia
    elif requestedGpu == "intel": modeIntel
    else: modeLaunch
  let managedGfx = managedPrefs.effectiveGraphics("opengl", managedMode)
  let fallbackReject = settingStr(effective, gpuFallback, "software") == "reject" or
    accelPref == "required" or not managedGfx.fallbackSoftware
  let rendererPref = settingStr(effective, renderer, "auto")
  if not managedPrefs.accelerationAllowed() or
      accelPref == "disabled" or
      rendererPref == "software" or rendererPref == "cairo":
    if accelPref == "required" or ((requestedGpu == "intel" or requestedGpu == "nvidia") and fallbackReject):
      reject("hardware acceleration disabled by policy")
    return "launch"
  case requestedGpu
  of "intel", "nvidia", "launch":
    if requestedGpu == "launch" and accelPref == "required":
      reject("hardware acceleration required by policy")
    return requestedGpu
  else: discard
  let userGpu = settingStr(effective, gpu, "auto")
  if userGpu == "intel" or userGpu == "nvidia": return userGpu
  # Default to intel if available in desktop.conf, else nvidia, else launch (or reject if required).
  let fields = desktopDefaults(readTrustedFile(ownerAnchor, desktopConf, 65536))
  if fields.getOrDefault("LABWC_INTEL_ACCELERATION_AVAILABLE") == "true":
    return "intel"
  if fields.getOrDefault("LABWC_NVIDIA_ACCELERATION_AVAILABLE") == "true":
    return "nvidia"
  if fallbackReject:
    reject("required GPU unavailable")
  "launch"

proc validActivationToken(raw: string): bool =
  result = false
  if raw.len notin 1..4096: return
  for ch in raw:
    if ord(ch) < 32 or ord(ch) == 127: return
  result = true

proc focusExistingPersistent(account: DesktopAccount; appId: string): bool =
  ## Fast-path focus when an authenticated live persistent instance already owns this app.
  result = false
  let live = queryLiveInstances(account.runtime, account.uid, appId)
  let actToken = getEnv("XDG_ACTIVATION_TOKEN")
  let extra = if validActivationToken(actToken): %*{"activation_token": actToken} else: nil
  for inst in live:
    if inst.profileMode == "persistent" and (inst.state == "starting" or inst.state == "running"):
      let reply = sendInstanceCommand(inst.socketPath, account.uid, "focus",
        extra = extra, timeoutMs = 1500)
      if reply.ok or reply.error == "focus-unsupported": return true

proc runWebAppPreparation*(args: seq[string]) {.noreturn.} =
  ## Expected args (from dispatch.nim transient unit):
  ## --webapp-reentry --id=<id> --instance=<32hex> --gpu=<auto|launch|intel|nvidia>
  ##   --profile=<default|ephemeral> --revision=<64hex> [--maintenance=<op>] --
  if args.len < 7 or args[0] != "--webapp-reentry": reject()
  let lbl = launcherConfinementLabel()
  if not matchesConfinementBase(lbl, "labwc-app") and not isUnconfinedOrAbsent(lbl):
    reject("webapp reentry requires labwc-app confinement")
  if isUnconfinedOrAbsent(lbl):
    stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")
  var appId, instance, gpuReq, profileOverride, managedRev, maintenanceOp: string
  var idx = 1
  while idx < args.len and args[idx] != "--":
    let arg = args[idx]
    if arg.startsWith("--id="): appId = arg[5..^1]
    elif arg.startsWith("--instance="): instance = arg[11..^1]
    elif arg.startsWith("--gpu="): gpuReq = arg[6..^1]
    elif arg.startsWith("--profile="): profileOverride = arg[10..^1]
    elif arg.startsWith("--revision="): managedRev = arg[11..^1]
    elif arg.startsWith("--maintenance="): maintenanceOp = arg[14..^1]
    else: reject()
    inc idx
  if idx != args.len - 1 or args[idx] != "--": reject()
  if not validId(appId) or not validWebAppInstance(instance) or
      gpuReq notin ["auto", "launch", "intel", "nvidia"] or
      profileOverride notin ["default", "ephemeral"] or
      not validPolicyRevision(managedRev) or
      maintenanceOp notin ["", "clear-cache", "clear-cookies", "clear-site-data", "reset-permissions"]:
    reject()

  let account = discoverDesktopAccount()
  assertSessionOpen(account)
  requireWebAppSession(appId, instance)

  # Re-verify root managed-apps webapp family policy revision
  let managedPrefs = applicationPreferences(ownerAnchor, managedPolicyRoot, "webapp")
  if managedPrefs.policyRevision != managedRev:
    stderr.writeLine("labwc-app: warning: webapp policy revision changed; using fresh root-owned policy")
    managedRev = managedPrefs.policyRevision

  # Read single verified user snapshot (reads only defaults + target <id>.lua, O(1))
  let reg = openRegistrySnapshot(account)
  defer: closeRegistry(reg)
  let snap = registrySnapshot(reg, appId)
  if not snap.root.available or snap.root.revision.len != 64:
    reject("root web-apps policy unavailable")
  let eff = resolveSettings(snap.root.defaults, snap.personal, snap.record.settings, snap.root.policy)
  if snap.record.url.insecure and not settingBool(eff.effective, allowHttp, false):
    reject("http URL disallowed by policy")

  let effectiveProfileMode =
    if maintenanceOp.len > 0: "persistent"
    elif profileOverride == "ephemeral": "ephemeral"
    elif snap.record.profile == ephemeral: "ephemeral"
    else: "persistent"

  # Duplicate persistent launch fast-path: focus live instance without wasting a broker lease
  if maintenanceOp.len == 0 and effectiveProfileMode == "persistent":
    if focusExistingPersistent(account, appId):
      quit(0)

  # Validate network selection against root webapp.lua ceiling
  let online =
    if maintenanceOp.len > 0: false
    else: settingBool(eff.effective, networkOnline, true) and managedPrefs.network.enabled != gateFalse
  var requestedProfile = settingStr(eff.effective, networkProfile, "")
  if online:
    let allowed =
      if managedPrefs.network.allowedProfiles.len > 0: managedPrefs.network.allowedProfiles
      elif managedPrefs.network.profile.len > 0: @[managedPrefs.network.profile]
      else: @[]
    if requestedProfile.len == 0:
      requestedProfile = managedPrefs.network.profile
    if requestedProfile.len == 0 or requestedProfile notin allowed:
      reject("requested network profile not authorized by root webapp policy")
  else:
    requestedProfile = ""

  let gpuMode =
    if maintenanceOp.len > 0: "launch"
    else: resolveGpuChoice(managedPrefs, gpuReq, eff.effective)

  let display = getEnv("WAYLAND_DISPLAY")
  if maintenanceOp.len == 0:
    if display.len == 0 or display == "bus" or not validRuntimeName(display):
      reject("active WAYLAND_DISPLAY required")
    discard runtimeSocket(account, display)
  discard runtimeSocket(account, "bus")

  let systemOwner = systemOwnerUid(ownerAnchor)
  if not trustedExecutable(aaExec, systemOwner) or not trustedExecutable(supervisorBin, systemOwner):
    reject("trusted supervisor binaries unavailable")

  proc validLangEnv(v: string): bool =
    result = false
    if v.len < 1 or v.len > 64 or v == "C" or v == "POSIX": return
    for ch in v:
      if ch notin {'A'..'Z', 'a'..'z', '0'..'9', '_', '.', '@', '-'}:
        return
    result = true

  proc validTzEnv(v: string): bool =
    result = false
    if v.len < 1 or v.len > 64: return
    let startIdx = if v[0] == ':': 1 else: 0
    if startIdx >= v.len: return
    var prevDot = false
    for i in startIdx ..< v.len:
      let ch = v[i]
      if ch notin {'A'..'Z', 'a'..'z', '0'..'9', '_', '/', '+', '.', '-'}:
        return
      if ch == '.':
        if prevDot: return
        prevDot = true
      else:
        prevDot = false
    result = true

  let rawLang = getEnv("LANG")
  let sessionLang = if validLangEnv(rawLang): rawLang else: "C.UTF-8"
  let rawTz = getEnv("TZ")
  let sessionTz = if validTzEnv(rawTz): rawTz else: ""

  # Canonical named-supervisor-v7 discriminated webapp packet:
  # [0]="named-supervisor-v7" [1]="webapp" [2]=gpuMode [3]=effectiveProfileMode
  # [4]=managedRev [5]=appId [6]=instance [7]=snap.userRevision [8]=snap.root.revision
  # [9]=(online:"1"/"0") [10]=requestedProfile [11]=display [12]=maintenanceOp
  # [13]=sessionLang [14]=sessionTz (carried inside the sealed packet so MN2
  # broker-spawned sessions preserve the user's validated UTF-8 locale/TZ while
  # the broker keeps a minimal LANG=C process environment).
  let packet = @[
    "named-supervisor-v7", "webapp", gpuMode, effectiveProfileMode,
    managedRev, appId, instance, snap.userRevision, snap.root.revision,
    (if online: "1" else: "0"), requestedProfile, display, maintenanceOp,
    sessionLang, sessionTz
  ]
  let planFd = createSealedArguments(packet)
  if planFd < 3: reject("cannot seal webapp supervisor plan")
  # Clear CLOEXEC on planFd so the supervisor inherits it cleanly
  let flags = fcntl(planFd, F_GETFD)
  if flags < 0 or fcntl(planFd, F_SETFD, flags and not FD_CLOEXEC) != 0:
    discard posix.close(planFd)
    reject()

  var cleanEnv = @[
    "PATH=__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin",
    "HOME=" & account.home,
    "USER=" & account.name,
    "LOGNAME=" & account.name,
    "XDG_RUNTIME_DIR=" & account.runtime,
    "DBUS_SESSION_BUS_ADDRESS=unix:path=" & account.runtime & "/bus",
    "WAYLAND_DISPLAY=" & display,
    "LANG=" & sessionLang,
  ]
  if sessionTz.len > 0:
    cleanEnv.add("TZ=" & sessionTz)
  unblockShutdown()
  let modeArg = if online: "--broker-launch" else: "--local-offline"
  execExplicit(@[aaExec, "--profile=labwc-webapp-supervisor", "--",
    supervisorBin, modeArg, $planFd], cleanEnv)
