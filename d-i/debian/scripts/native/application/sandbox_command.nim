## Named Bubblewrap command admission. The launcher owns the actual mount
## source selection, account credentials and lease. This pure parser checks
## the closed argument grammar and mandatory isolation invariants independently
## before Bubblewrap consumes the same immutable argument vector.
import std/[algorithm, posix, sets, strutils, tables]
import native_descriptors, native_sandbox_admission, native_dbus_proxy, native_app_capabilities

const
  bwrap = "__INSTALLER_PATH_DIR_USR__/bin/bwrap"
  aaExec = "__INSTALLER_PATH_DIR_USR__/bin/aa-exec"
  gate = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"
  procRoot = "__INSTALLER_PATH_DIR_PROC__"
  devRoot = "__INSTALLER_PATH_DIR_DEV__"
  runRoot = "__INSTALLER_PATH_DIR_RUN__"
  brokerRoot = runRoot & "/app-veth"
  managedPath* = "__INSTALLER_PATH_DIR_USR_LOCAL_SBIN__:__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin"

proc managedEnvironment*(): seq[string] =
  @["PATH=" & managedPath, "LANG=C.UTF-8", "LC_ALL=C.UTF-8", "TZ=UTC"]
type SandboxOption = enum
  soUnshareAll, soNewSession, soDieWithParent, soClearenv, soUid, soGid,
  soCapDrop, soProc, soDev, soChdir, soInfoFd, soBlockFd,
  soHostname, soShareNet, soOther

const requiredOptions = {soUnshareAll..soBlockFd}

func trackedOption(option: string): SandboxOption =
  case option
  of "--unshare-all": soUnshareAll
  of "--new-session": soNewSession
  of "--die-with-parent": soDieWithParent
  of "--clearenv": soClearenv
  of "--uid": soUid
  of "--gid": soGid
  of "--cap-drop": soCapDrop
  of "--proc": soProc
  of "--dev": soDev
  of "--chdir": soChdir
  of "--info-fd": soInfoFd
  of "--block-fd": soBlockFd
  of "--hostname": soHostname
  of "--share-net": soShareNet
  else: soOther

proc reject(reason = "named sandbox command rejected") {.noreturn.} =
  raise newException(ValueError, reason)

proc parseArgumentBlock*(data: string): seq[string] =
  if data.len == 0 or data.len > maxSandboxArgumentBytes or data[^1] != '\0':
    reject()
  var offset = 0
  while offset < data.len:
    let stop = data.find('\0', offset)
    if stop < offset or stop - offset > 131071 or result.len >= 8192: reject()
    result.add(data[offset..<stop])
    offset = stop + 1

type
  BubblewrapInvocation* = object
    optionsFd*, payloadFd*: cint
    argv*: seq[string]

proc splitBubblewrapCommand*(command: openArray[string]): tuple[options, payload: seq[string]] =
  # Bubblewrap's --args parser consumes options only. It does not return
  # the command found in the descriptor to the outer argv parser.
  # Walk option operands, so a literal "--" in a setenv value or path
  # cannot become the command boundary.
  var i = 0
  while i < command.len and command[i] != "--":
    let width = case command[i]
      of "--unshare-all", "--unshare-user", "--unshare-pid", "--unshare-net",
         "--unshare-ipc", "--unshare-uts", "--new-session", "--die-with-parent",
         "--clearenv", "--share-net": 1
      of "--uid", "--gid", "--hostname", "--cap-drop", "--proc", "--dev",
         "--chdir", "--dir", "--tmpfs", "--info-fd", "--block-fd",
         "--overlay-src", "--ro-overlay": 2
      of "--bind", "--bind-try", "--ro-bind", "--ro-bind-try", "--ro-bind-data",
         "--dev-bind", "--dev-bind-try", "--chmod", "--setenv", "--symlink": 3
      else: reject()
    if i + width > command.len: reject()
    inc i, width
  if i == 0 or i + 2 >= command.len or command[i] != "--" or
      command[i+1] != gate: reject()
  # The private variant is constructed only by the native supervisor.
  # validateNamedCommand intentionally does not admit it from callers.
  if command[i+2] notin ["--named-normal", "--named-graceful", "--normal", "--temporary",
                         "--named-private-display", "--webapp-graceful"]:
    reject()
  result.options = @command[0..<i]
  result.payload = @command[i+2..^1]

proc closeBubblewrapInvocation*(invocation: var BubblewrapInvocation) =
  for fd in [invocation.optionsFd, invocation.payloadFd]:
    if fd >= 0: discard posix.close(fd)
  invocation.optionsFd = -1
  invocation.payloadFd = -1

proc sealBubblewrapInvocation*(prefix, command: openArray[string]): BubblewrapInvocation =
  # The callers admit the complete command before splitting. Two immutable
  # descriptors keep mount/environment data and payload arguments off the
  # outer command line. The namespace child receives only the fixed gate.
  let parts = splitBubblewrapCommand(command)
  result = BubblewrapInvocation(optionsFd: -1, payloadFd: -1)
  try:
    result.optionsFd = createSealedArguments(parts.options)
    result.payloadFd = createSealedArguments(parts.payload)
    result.argv = @prefix & @["--args", $result.optionsFd, "--", gate,
                             "--sealed-payload", $result.payloadFd]
  except CatchableError:
    closeBubblewrapInvocation(result)
    raise

proc normalizedPath(path: string): bool =
  if path.len == 0 or path.len > 4096 or path[0] != '/': return false
  if path == "/": return true
  var first=1
  for i in 1..path.len:
    if i==path.len or path[i]=='/':
      let count=i-first
      if count==0 or (path[first]=='.' and
          (count==1 or (count==2 and path[first+1]=='.'))):return false
      first=i+1
    elif ord(path[i])<32 or ord(path[i])==127:return false
  return true

proc below(path, root: string): bool =
  return path==root or (path.len>root.len and path[root.len]=='/' and path.startsWith(root))

proc decimalLeaf(path, prefix: string; maxDigits: int): bool =
  if not path.startsWith(prefix) or path.len <= prefix.len or path.len > prefix.len + maxDigits:
    return false
  if path.len-prefix.len>1 and path[prefix.len]=='0':return false
  for i in prefix.len..<path.len:
    if path[i] notin {'0'..'9'}:return false
  return true

proc gpuPath(path: string): bool =
  below(path, devRoot & "/dri") or path == devRoot & "/kfd" or
    below(path, devRoot & "/accel") or path.startsWith(devRoot & "/nvidia")

func isBrokerNetworkMode(value: string): bool =
  value == "broker-host" or value == "broker-private" or value == "broker-isolated"

func isValidNetworkMode(value: string; brokerOwned: bool): bool =
  if brokerOwned: isBrokerNetworkMode(value)
  else: value == "local-isolated"

proc validateBind(option, source, destination: string) =
  for path in [source, destination]:
    if not normalizedPath(path) or path == "/" or path == procRoot or
        path == devRoot or path == runRoot or
        below(path, brokerRoot) or below(path, devRoot & "/snd") or
        path == devRoot & "/nvidia-modeset":
      reject()
    # Only the read-only metadata view of primary DRM nodes is admitted.
    # Device identity and the selected-renderer relationship remain checked
    # by the GPU inventory owner before it publishes these bindings.
    if below(path, devRoot & "/dri") and not
        decimalLeaf(path, devRoot & "/dri/renderD", 6):
      if option != "--ro-bind" or not decimalLeaf(path, devRoot & "/dri/card", 3):
        reject()
  # Private procfs and its fixed synthetic data mounts are native-owned.
  # No caller-selected file can replace or expose any part of procfs.
  if below(source,procRoot) or below(destination,procRoot):reject()

proc validName(name: string): bool =
  if name.len == 0 or name[0] notin {'a'..'z','A'..'Z','_'}: return false
  for ch in name:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_'}: return false
  true

proc buildNamedMounts*(mounts: openArray[string]; uid, gid, chdir, hostname: string;
                       hostNetwork = false; brokerOwned = false): seq[string] =
  ## The resource adapter provides ordered mount data only. Namespace flags,
  ## actual credentials and the mandatory private filesystem are native-owned.
  if uid == "0" or not normalizedPath(chdir): reject()
  result = newSeqOfCap[string](mounts.len+40)
  result.add(["--unshare-all", "--new-session", "--die-with-parent", "--clearenv",
             "--uid", uid, "--gid", gid, "--cap-drop", "ALL"])
  if hostNetwork:
    if not brokerOwned:reject()
    result.add("--share-net")
  if hostname.len > 0: result.add(["--hostname", hostname])
  result.add(["--proc", procRoot, "--dev", devRoot, "--chdir", chdir])
  for directory in ["__INSTALLER_PATH_DIR_TMP__", "__INSTALLER_PATH_DIR_VAR__/tmp", devRoot & "/shm"]:
    result.add(["--tmpfs", directory, "--chmod", "01777", directory])
  var index = 0
  while index < mounts.len:
    let option = mounts[index]
    let width = case option
      of "--dir", "--tmpfs": 2
      of "--chmod", "--bind", "--bind-try", "--ro-bind", "--ro-bind-try",
         "--dev-bind", "--dev-bind-try": 3
      else: reject()
    if index + width > mounts.len: reject()
    # The resource adapter may create directories and approved nested
    # binds, but cannot cover the mandatory private temp roots.
    if option != "--dir":
      let destination = mounts[index+width-1]
      for directory in ["__INSTALLER_PATH_DIR_TMP__", "__INSTALLER_PATH_DIR_VAR__/tmp", devRoot & "/shm"]:
        if destination == "/" or below(directory, destination): reject()
    for offset in 0..<width:result.add(mounts[index+offset])
    inc index, width

proc namedEnvironmentArguments*(fields: openArray[string]): seq[string] =
  ## Key/value fields remain private to sealed descriptors, never outer argv.
  if fields.len mod 2 != 0 or fields.len > 2048: reject()
  var values = initTable[string,string](max(1,fields.len div 2))
  result=newSeqOfCap[string](fields.len div 2*3)
  var index = 0
  while index < fields.len:
    var name = fields[index]
    let value = fields[index+1]
    if not validName(name) or name.startsWith("LABWC_PAYLOAD_") or '\0' in value: reject()
    if name == "LABWC_GRAPHICS_POLICY":
      discard decodeGraphicsPolicy(value)
      name = "LABWC_PAYLOAD_GRAPHICS"
    elif name.startsWith("LD_"):
      if name != "LD_PRELOAD" and name != "LD_LIBRARY_PATH": reject()
      name = "LABWC_PAYLOAD_" & name
    if name in values: reject()
    values[name] = value
    inc index, 2
  var keys=newSeqOfCap[string](values.len)
  for key in values.keys: keys.add(key)
  keys.sort()
  for key in keys: result.add(["--setenv", key, values[key]])

proc validateNamedCommand*(argv, prefix: openArray[string];
                           uid, gid: string; packetFd: cint; brokerOwned=false; dedicatedBroker=false) =
  var seen: set[SandboxOption]
  var envNames = initHashSet[string]()
  var infoFd, blockFd: cint
  var gpuNodes = initHashSet[string]()
  var renderer, rendererHint, rendererVendor: string
  var hasGraphics = false
  var graphics = EffectiveGraphics()
  var nvidiaControl, nvidiaDevice: bool
  var i = 0
  while i < argv.len and argv[i] != "--":
    let option = argv[i]
    let tracked = trackedOption(option)
    if tracked != soOther:
      if tracked in seen: reject()
      if tracked == soShareNet and soUnshareAll notin seen: reject()
      seen.incl(tracked)
    case option
    of "--unshare-all", "--new-session", "--die-with-parent", "--clearenv", "--share-net":
      inc i
    of "--uid", "--gid", "--cap-drop", "--proc", "--dev", "--chdir",
       "--hostname", "--dir", "--tmpfs", "--info-fd", "--block-fd":
      if i + 1 >= argv.len: reject()
      let value = argv[i+1]
      case option
      of "--uid":
        if value != uid or uid == "0": reject()
      of "--gid":
        if value != gid: reject()
      of "--cap-drop":
        if value != "ALL": reject()
      of "--proc":
        if value != procRoot: reject()
      of "--dev":
        if value != devRoot: reject()
      of "--info-fd": infoFd = parseDescriptor(value)
      of "--block-fd": blockFd = parseDescriptor(value)
      of "--hostname":
        if value.len == 0 or value.len > 64: reject()
        for ch in value:
          if ch notin {'a'..'z','A'..'Z','0'..'9','-','_','.'}: reject()
      else:
        if not normalizedPath(value): reject()
        if option == "--tmpfs" and (value == "/" or value == procRoot or value == devRoot): reject()
      inc i, 2
    of "--bind", "--bind-try", "--ro-bind", "--ro-bind-try",
       "--dev-bind", "--dev-bind-try":
      if i + 2 >= argv.len: reject()
      validateBind(option, argv[i+1], argv[i+2])
      let source=argv[i+1]
      if gpuPath(source) or gpuPath(argv[i+2]):
        # A renderer selection is a single writable render node plus its
        # exact vendor controls. Other DRM identities are metadata-only.
        # Neither the caller nor a second bind may alias that inventory.
        if source!=argv[i+2] or source in gpuNodes or gpuNodes.len>=34:reject()
        gpuNodes.incl(source)
        if decimalLeaf(source,devRoot & "/dri/renderD",6):
          if parseInt(source[(devRoot & "/dri/renderD").len..^1])<128:reject()
          if option=="--dev-bind":
            if renderer.len!=0:reject()
            renderer=source
          elif option!="--ro-bind":reject()
        elif decimalLeaf(source,devRoot & "/dri/card",3):
          if option!="--ro-bind" or parseInt(source[(devRoot & "/dri/card").len..^1])>=64:reject()
        elif source==devRoot & "/nvidiactl":
          if option!="--dev-bind" or nvidiaControl:reject()
          nvidiaControl=true
        elif decimalLeaf(source,devRoot & "/nvidia",3):
          if option!="--dev-bind" or nvidiaDevice or
              parseInt(source[(devRoot & "/nvidia").len..^1])>254:reject()
          nvidiaDevice=true
        else:reject()
      inc i, 3
    of "--chmod":
      if i + 2 >= argv.len or (argv[i+1] != "0700" and argv[i+1] != "01777") or
          not normalizedPath(argv[i+2]): reject()
      inc i, 3
    of "--setenv":
      if i + 2 >= argv.len: reject()
      let name = argv[i+1]
      if not validName(name) or name in envNames or name.startsWith("LD_"): reject()
      if name.startsWith("LABWC_PAYLOAD_") and
          name != "LABWC_PAYLOAD_LD_PRELOAD" and name != "LABWC_PAYLOAD_LD_LIBRARY_PATH" and
          name != "LABWC_PAYLOAD_GRAPHICS":
        reject()
      envNames.incl(name)
      if name == "LABWC_PAYLOAD_GRAPHICS":
        graphics = decodeGraphicsPolicy(argv[i+2])
        hasGraphics = true
      if name=="MOZ_DRM_DEVICE":rendererHint=argv[i+2]
      if name=="__GLX_VENDOR_LIBRARY_NAME":rendererVendor=argv[i+2]
      # Other values and payload arguments are opaque strings, never option tokens.
      inc i, 3
    else: reject()
  if not (requiredOptions <= seen): reject()
  if i >= argv.len or argv[i] != "--" or argv.len - i < 10: reject()
  inc i
  if argv[i] != gate or (argv[i+1] != "--named-normal" and argv[i+1] != "--named-graceful"): reject()
  let authorizationFd = parseDescriptor(argv[i+2])
  if infoFd == blockFd or infoFd == authorizationFd or infoFd == packetFd or
      blockFd == authorizationFd or blockFd == packetFd or authorizationFd == packetFd: reject()
  let app = argv[i+3]
  let networkMode = argv[i+7]
  if dedicatedBroker != (argv[i+5] == "dedicated-torrent") or
      not isValidNetworkMode(networkMode, brokerOwned) or
      (soShareNet in seen) != (brokerOwned and networkMode == "broker-host"):
    reject("invalid network mode in sandbox command")
  if dedicatedBroker and (app!="qbittorrent" or argv[i+1]!="--named-graceful"):reject()
  if argv[i+4]=="pure-privacy" and gpuNodes.len!=0:reject()
  if gpuNodes.len>0:
    if renderer.len==0 or rendererHint!=renderer or nvidiaControl!=nvidiaDevice:reject()
    if nvidiaControl!=(rendererVendor=="nvidia"):reject()
    if argv[i+4]=="nvidia" and not nvidiaControl:reject()
    if argv[i+4]=="intel" and nvidiaControl:reject()
  elif rendererHint.len>0:reject()
  # Tie the protected internal argument pair to the actual mount plan, not
  # merely to each other. The ordinary user-argument tail stays opaque.
  if argv[i+5]!="dedicated-torrent":
    const render="--render-node-override="
    const video="--hardware-video-device-path="
    for argument in argv[i+8..^1]:
      if argument=="--":break
      if argument.startsWith(render) and
          (renderer.len==0 or argument!=render & renderer):reject()
      if argument.startsWith(video) and
          (renderer.len==0 or argument!=video & renderer):reject()
  if app == "code" or app == "tor-browser":
    let expected = if app == "code": "--profile=labwc-app//code-bwrap"
                   else: "--profile=labwc-app//tor-bwrap"
    if @prefix != @[aaExec, expected, "--", bwrap]: reject()
  elif @prefix != @[bwrap]: reject()
  # Validate the exact existing application, mode, backend and executable
  # contract too. The in-namespace gate still independently authorizes exec.
  discard materializeNamedSandbox(app, argv[i+4], argv[i+5], argv[i+6],
                                  argv[i+7], argv[i+8..^1], hasGraphics, graphics)


proc torrentRecipeDescriptors*(options, payload: openArray[string]; runtime, account: string): seq[cint] =
  ## The unprivileged adapter may supply only its existing pipe/socket FDs.
  ## It may not choose any D-Bus address, runtime bus mount or proxy rules.
  if payload.len < 8 or payload[0]!="--named-graceful" or payload[2]!="qbittorrent" or
      payload[4]!="dedicated-torrent" or not isBrokerNetworkMode(payload[6]) or
      not normalizedPath(runtime):reject()
  var i = 0
  var displayFound = false
  var privateProfileFound = false
  while i < options.len:
    let option = options[i]
    case option
    of "--info-fd", "--block-fd":
      result.add(parseDescriptor(options[i+1]))
      inc i, 2
    of "--setenv":
      if options[i+1].startsWith("DBUS_"): reject()
      inc i, 3
    of "--bind", "--bind-try", "--ro-bind", "--ro-bind-try", "--dev-bind", "--dev-bind-try":
      let source = options[i+1]
      let destination = options[i+2]
      for path in [source, destination]:
        if below(path, runRoot) or below(runRoot, path) or below(path, "/var/run") or
            below("/var/run", path):
          if source == destination and option == "--bind" and
              decimalLeaf(path, runtime & "/wayland-", 5):
            discard
          elif source == destination and option == "--bind" and
              source == runRoot & "/media/" & account & "/bittorrent":
            discard
          elif source == runRoot & "/media/" & account & "/bittorrent/.qbittorrent-profile" and
              destination == "__INSTALLER_PATH_DIR_HOME__/user" and option == "--bind":
            if privateProfileFound: reject()
            privateProfileFound = true
          elif source.startsWith(runtime & "/labwc-qbittorrent-sandbox-") and
              source.endsWith("/resolv.conf") and option == "--ro-bind" and
              destination == "__INSTALLER_PATH_DIR_ETC__/resolv.conf":
            discard
          else: reject()
      if source.startsWith(runtime & "/wayland-"):
        if displayFound: reject()
        displayFound = true
      inc i, 3
    of "--chmod": inc i, 3
    of "--unshare-all", "--new-session", "--die-with-parent", "--clearenv", "--share-net": inc i
    else: inc i, 2 # Already admitted by validateNamedCommand.
  if result.len != 2 or not displayFound or not privateProfileFound: reject()
  result.add(parseDescriptor(payload[1]))
  for i, descriptor in result:
    for j in 0..<i:
      if descriptor == result[j]: reject()


const
  temporaryHome = "__INSTALLER_PATH_DIR_HOME__/user"
  temporaryHomeRoot = "__INSTALLER_PATH_DIR_HOME__"
  temporaryRoot = "__INSTALLER_PATH_DIR_TMP__"
  userRuntimeRoot = "__INSTALLER_PATH_DIR_RUN_USER__"

proc boundedCount(value: string; maximum: int): int =
  if value.len == 0 or value.len > 4 or (value.len > 1 and value[0] == '0'): reject()
  for ch in value:
    if ch notin {'0'..'9'}: reject()
    result = result * 10 + ord(ch) - ord('0')
  if result > maximum: reject()

proc temporaryDisplay(value: string): bool =
  if value.len == 0 or value.len > 128 or value == "bus" or value == "no-system-bus" or
      value[0] notin {'a'..'z','A'..'Z','0'..'9'}: return false
  for ch in value:
    if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','.'}: return false
  true

proc temporaryEnvironmentName(name: string): string =
  if not validName(name) or name.startsWith("LABWC_PAYLOAD_") or name.startsWith("DBUS_"): reject()
  if name == "LABWC_GRAPHICS_POLICY": return "LABWC_PAYLOAD_GRAPHICS"
  if name == "LD_PRELOAD" or name == "LD_LIBRARY_PATH": return "LABWC_PAYLOAD_" & name
  if name.startsWith("LD_"): reject()
  name

proc validateTemporaryGpu(mounts: openArray[string]; mode: string;
                          environment: Table[string,string]) =
  # Mount sources have already been identity-checked by the selected-device
  # owner. Accept only its exact GPU grammar, never arbitrary --bind options.
  if mode == "launch":
    if mounts.len != 0: reject()
    return
  if (mode != "intel" and mode != "nvidia") or mounts.len < 5 or
      mounts[0] != "--dir" or mounts[1] != devRoot & "/dri" or
      (mounts.len - 2) mod 3 != 0 or mounts.len > 104: reject()
  var seen = initHashSet[string]()
  var renderCount, controls, vendorNode: int
  var writable = false
  let selected = environment.getOrDefault("MOZ_DRM_DEVICE")
  if not decimalLeaf(selected, devRoot & "/dri/renderD", 6): reject()
  var i = 2
  while i < mounts.len:
    let option = mounts[i]
    let path = mounts[i+1]
    if path != mounts[i+2] or path in seen: reject()
    validateBind(option, path, path)
    seen.incl(path)
    case option
    of "--ro-bind":
      if writable or path == selected or not (
          decimalLeaf(path, devRoot & "/dri/card", 3) or
          decimalLeaf(path, devRoot & "/dri/renderD", 6)): reject()
    of "--dev-bind":
      writable = true
      if path == selected:
        if controls != 0 or vendorNode != 0: reject()
        inc renderCount
      elif mode == "nvidia" and path == devRoot & "/nvidiactl" and renderCount == 1 and vendorNode == 0:
        inc controls
      elif mode == "nvidia" and decimalLeaf(path, devRoot & "/nvidia", 3) and controls == 1:
        inc vendorNode
      else: reject()
    else: reject()
    inc i, 3
  if renderCount != 1 or (mode == "nvidia" and (controls != 1 or vendorNode != 1)) or
      (mode == "intel" and (controls != 0 or vendorNode != 0)): reject()

const temporaryBrowserDataDirs* = ["Downloads", "Documents", "Pictures", "Desktop", "Music",
                                   "Public", "Templates", "Videos", "Workspace"]

type TemporaryBrowserResources* = object
  home*: string
  directories*: seq[string]
  documents*, media*: bool

proc temporaryBrowser*(app: string): bool =
  app in ["chromium", "microsoft-edge", "vivaldi", "mullvad-browser"]

proc buildTemporaryCommand*(packet: openArray[string]; uid, gid: string;
                            sessionEndpoint, systemEndpoint: string;
                            resources = TemporaryBrowserResources()): seq[string] =
  ## Versioned data from the admitted account/resource owner. No raw
  ## Bubblewrap prefix, arbitrary host bind, namespace flag or command hook.
  ## The runtime paths are derived from the actual caller UID by the gate.
  if packet.len < 9 or packet[0] != "temporary-v1" or uid == "0": reject()
  let app = packet[1]
  let mode = packet[2]
  let display = packet[3]
  let account = packet[4]
  if mode notin ["launch", "intel", "nvidia"] or not temporaryDisplay(display) or
      account.len == 0 or account.len > 256: reject()
  for ch in account:
    if ord(ch) < 32 or ord(ch) == 127: reject()
  let mountCount = boundedCount(packet[5], 104)
  let envCount = boundedCount(packet[6], 256)
  let envStart = 7 + mountCount
  let payloadStart = envStart + envCount * 2
  if payloadStart + 2 > packet.len: reject()
  var environment = initTable[string,string]()
  var i = envStart
  while i < payloadStart:
    let name = temporaryEnvironmentName(packet[i])
    let value = packet[i+1]
    if name in environment or '\n' in value or '\r' in value or '\0' in value: reject()
    environment[name] = value
    inc i, 2
  if environment.getOrDefault("WAYLAND_DISPLAY", "wayland-0") != display: reject()
  let mounts = packet[7..<envStart]
  validateTemporaryGpu(mounts, mode, environment)
  var hasGraphics = false
  var graphics = EffectiveGraphics()
  if environment.hasKey("LABWC_PAYLOAD_GRAPHICS"):
    graphics = decodeGraphicsPolicy(environment["LABWC_PAYLOAD_GRAPHICS"])
    hasGraphics = true
  let payload = packet[payloadStart..^1]
  discard materializeUnleased(app, mode, "temporary", payload, hasGraphics, graphics)
  let runtime = userRuntimeRoot & "/" & uid
  for (name, value) in [("HOME", temporaryHome), ("USER", account), ("LOGNAME", account),
      ("XDG_RUNTIME_DIR", runtime), ("XDG_CONFIG_HOME", temporaryHome & "/.config"),
      ("XDG_CACHE_HOME", temporaryHome & "/.cache"), ("XDG_DATA_HOME", temporaryHome & "/.local/share"),
      ("XDG_STATE_HOME", temporaryHome & "/.local/state"), ("TMPDIR", temporaryHome & "/.tmp"),
      ("DBUS_SESSION_BUS_ADDRESS", "unix:path=" & runtime & "/bus"),
      ("DBUS_SYSTEM_BUS_ADDRESS", temporarySystemAddress(runtime, systemEndpoint))]:
    environment[name] = value
  # Preserve host networking, the read-only host root, and the private
  # PID/IPC/UTS/user namespace, HOME and /tmp. Materialize TMPDIR inside
  # the disposable HOME before exec: Chromium's singleton socket needs an
  # existing writable parent, not just an environment variable.
  result = @["--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid",
    "--unshare-ipc", "--unshare-uts", "--uid", uid, "--gid", gid,
    "--ro-bind", "/", "/", "--proc", procRoot, "--dev", devRoot,
    "--tmpfs", temporaryHomeRoot, "--dir", temporaryHome, "--chmod", "0700", temporaryHome,
    "--dir", temporaryHome & "/.tmp", "--chmod", "0700", temporaryHome & "/.tmp",
    "--tmpfs", temporaryRoot]
  result.add(temporaryBusMounts(runtime, sessionEndpoint, systemEndpoint))
  result.add(["--bind", runtime & "/" & display, runtime & "/" & display,
    "--chdir", temporaryHome, "--cap-drop", "ALL", "--clearenv"])
  # These resources are derived by the gate from the real account, never
  # decoded from the packet. Browser state remains inside disposable HOME.
  if resources.home.len > 0 or resources.directories.len > 0 or resources.documents or resources.media:
    if not temporaryBrowser(app) or not resources.home.startsWith(temporaryHomeRoot & "/") or
        resources.home == temporaryHomeRoot & "/" or resources.home.endsWith("/") or
        "/../" in resources.home or "/./" in resources.home or
        resources.home.endsWith("/..") or resources.home.endsWith("/."): reject()
    var seen = initHashSet[string]()
    for name in resources.directories:
      if name notin temporaryBrowserDataDirs or name in seen: reject()
      seen.incl(name)
      let source = resources.home & "/" & name
      let destination = temporaryHome & "/" & name
      result.add(["--bind", source, destination])
      # The host chooser may return the real account's absolute path.
      if source != destination: result.add(["--bind", source, source])
    if resources.documents:
      let path = runtime & "/doc"
      result.add(["--bind", path, path])
      environment["GTK_USE_PORTAL"]="1"
    if resources.media:
      for ch in account:
        if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','.','@'}: reject()
      if account in [".",".."]: reject()
      let path = runRoot & "/media/" & account
      result.add(["--bind", path, path])
  result.add(mounts)
  var keys: seq[string]
  for key in environment.keys: keys.add(key)
  keys.sort()
  for key in keys: result.add(["--setenv", key, environment[key]])
  result.add(["--", gate, "--temporary", app, mode])
  result.add(payload)
