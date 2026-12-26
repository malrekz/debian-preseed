## Shared family-specific argument admission and construction. The parent
## retains authoritative user validation, GPU discovery and mount ownership.
import std/[strutils, unicode, net]
import native_app_capabilities, native_app_plan, native_family_contract
import native_chromium_adapter, native_electron_adapter

proc argumentMode*(mode: LaunchMode): string =
  case mode
  of modeLaunch: "launch"
  of modeIntel: "intel"
  of modeNvidia: "nvidia"
  of modePurePrivacy: "pure-privacy"
  of modeTemporary: "intel"
  else: raise newException(ValueError, "unresolved application argument mode")

proc familyArguments*(plan: LaunchPlan): seq[string] =
  let mode = selectedArgumentMode(plan)
  let app = applicationId(plan)
  let gfx = selectedGraphicsPolicy(plan)
  case selectedFamily(plan)
  of familyChromium: result = chromiumArguments(app, mode, gfx)
  of familyElectron: result = electronArguments(app, mode, gfx)
  of familyMultimedia:
    result = literalArguments(app, argumentMode(mode))
    if app == "mpv":
      if not gfx.acceleration or gfx.renderer == "software":
        result.add(["--vo=wlshm", "--hwdec=no"])
      elif gfx.vulkan:
        result.add("--gpu-api=vulkan")
      elif gfx.requestedRenderer == "opengl":
        result.add("--gpu-api=opengl")
      if gfx.acceleration and not gfx.videoDecode:
        result.add("--hwdec=no")
  of familyGtk, familyQt, familyMozilla, familySdl, familyGeneric:
    result = literalArguments(app, argumentMode(mode))
  of familyWpe:
    raise newException(ValueError, "WPE web apps use sealed runtime admission")

proc managedPrefix*(plan: LaunchPlan): seq[string] =
  let mode = selectedMode(plan)
  let backend = selectedBackend(plan)
  # Normal RAM launches use build_argv; ANOM and ordinary privacy use
  # only inner-sandbox arguments. Chromium ANOM has its own full policy.
  if backend == backendPersistent:
    result = sandboxArguments(applicationId(plan), false)
  elif mode == modePurePrivacy and selectedFamily(plan) != familyChromium:
    result = sandboxArguments(applicationId(plan), true)
  result.add(familyArguments(plan))

proc validRenderNode(path: string): bool =
  const prefix = "__INSTALLER_PATH_DIR_DEV__/dri/renderD"
  if not path.startsWith(prefix) or path.len <= prefix.len or path.len > prefix.len + 6:
    return false
  let minor = path[prefix.len..^1]
  if minor[0] == '0': return false
  for ch in minor:
    if ch notin {'0'..'9'}: return false
  parseInt(minor) >= 128

proc argumentBoundary*(plan: LaunchPlan; payload: openArray[string];
                       executableIndex: int): int =
  var index = executableIndex + 1
  let mode = selectedMode(plan)
  # GPU selection prepends an exact same-device pair after argv[0]. It is
  # resolved by the parent against kernel identity, not here in masked sysfs.
  const render = "--render-node-override="
  const video = "--hardware-video-device-path="
  if index < payload.len and payload[index].startsWith(render):
    if mode == modePurePrivacy or selectedBackend(plan) in {backendTemporary, backendRam} or
        index+1 >= payload.len or
        not payload[index+1].startsWith(video) or
        payload[index][render.len..^1] != payload[index+1][video.len..^1] or
        not validRenderNode(payload[index][render.len..^1]):
      raise newException(ValueError, "invalid managed rendering argument pair")
    index += 2
  # The delimiter is part of the internal ABI, not a vendor argument. It
  # distinguishes the parent's selected GPU metadata from literal user argv.
  if index >= payload.len or payload[index] != "--":
    raise newException(ValueError, "missing managed argument boundary")
  index

proc validTorUri*(raw:string):bool =
  # The URI is an operand, never an executable or a command-line switch.
  # Deliberately reject ambiguous encoded authorities and user information.
  if raw.len notin 1..8192 or validateUtf8(raw) != -1:return false
  for ch in raw:
    if ord(ch)<32 or ord(ch)==127:return false
  let delimiter=raw.find("://")
  if delimiter<0 or raw[0..<delimiter].toLowerAscii() notin ["http","https"]:return false
  let first=delimiter+3
  var last=first
  while last<raw.len and raw[last] notin {'/','?','#'}:inc last
  if last==first:return false
  let authority=raw[first..<last]
  for ch in authority:
    if ch in {' ','@','\\','%'}:return false
  var host,port:string
  if authority[0]=='[':
    let close=authority.find(']')
    if close<=1:return false
    host=authority[1..<close]
    if ':' notin host:return false
    try:
      if parseIpAddress(host).family!=IpAddressFamily.IPv6:return false
    except ValueError:return false
    if close+1<authority.len:
      if authority[close+1]!=':':return false
      port=authority[close+2..^1]
      if port.len==0:return false
  else:
    let colon=authority.find(':')
    host=if colon<0:authority else:authority[0..<colon]
    if colon>=0:
      port=authority[colon+1..^1]
      if port.len==0:return false
    for ch in host:
      if ch notin {'a'..'z','A'..'Z','0'..'9','-','_','.'}:return false
  if host.len==0:return false
  if port.len>0:
    if port.len>5:return false
    for ch in port:
      if ch notin {'0'..'9'}:return false
    if parseInt(port)>65535:return false
  true

proc torArgumentSelfTest*():bool =
  for uri in ["https://example.invalid/", "http://example.onion:8080/a?b=c", "https://[::1]:443/"]:
    if not validTorUri(uri):return false
  for uri in ["file:///etc/passwd", "--help", "https:///empty", "https://user@host/", "https://%40host/",
              "https://[:::]/", "https://host:99999/", "https://host:bad/", "https://[::1/", "https://host\\evil/",
              "https://host/\n", "https://host/" & repeat('x',8192)]:
    if validTorUri(uri):return false
  true

proc validateUserTail*(plan: LaunchPlan; payload: openArray[string];
                       boundary: int) =
  if boundary < 0 or boundary >= payload.len or payload[boundary] != "--":
    raise newException(ValueError, "invalid user argument boundary")
  if applicationId(plan) == "tor-browser":
    if payload.len - boundary - 1 > 1:
      raise newException(ValueError, "too many Tor Browser arguments")
    if boundary + 1 < payload.len and not validTorUri(payload[boundary+1]):
      raise newException(ValueError, "invalid Tor Browser URI")
    return
  let mode = selectedArgumentMode(plan)
  const weakening = ["--disable-gpu-sandbox", "--disable-namespace-sandbox",
    "--disable-sandbox", "--disable-seccomp-filter-sandbox",
    "--disable-setuid-sandbox", "--no-sandbox", "--no-zygote",
    "--in-process-gpu", "--single-process"]
  const explicitValue = ["--ozone-platform", "--ozone-platform-hint",
    "--use-angle", "--use-gl", "--enable-features", "--disable-features"]
  const rendererValues = ["--use-angle", "--use-gl", "--use-vulkan",
    "--enable-features", "--disable-features", "--use-skia-renderer",
    "--skia-graphite-backend"]
  for position in boundary + 1..<payload.len:
    let argument = payload[position]
    # The application's own delimiter, unlike our internal delimiter,
    # is retained and ends switch inspection.
    if argument == "--": break
    if not argument.startsWith("-"): continue
    var normalized = argument.toLowerAscii()
    if not normalized.startsWith("--"): normalized = "-" & normalized
    let separator = normalized.find('=')
    let option = if separator < 0: normalized else: normalized[0..<separator]
    let renderer = if separator >= 0 and option in rendererValues:
      normalized else: option
    if applicationId(plan) == "chatgpt" and option in
        ["--proxy-server", "--proxy-pac-url", "--proxy-auto-detect", "--proxy-bypass-list"]:
      raise newException(ValueError, "ChatGPT requires direct transport")
    if option in weakening or option in ["--render-node-override", "--hardware-video-device-path"] or
        (option in explicitValue and separator < 0):
      raise newException(ValueError, "managed switch policy rejected")
    if (normalized.startsWith("--ozone-platform=") and
        normalized != "--ozone-platform=wayland") or
        (normalized.startsWith("--ozone-platform-hint=") and
        normalized != "--ozone-platform-hint=wayland") or
        (normalized.startsWith("--disable-features=") and
        "useozoneplatform" in normalized) or
        "vulkan" in renderer or "graphite" in renderer:
      raise newException(ValueError, "managed renderer policy rejected")
    if mode == modeLaunch:
      for token in ["angle", "gpu", "vaapi", "vulkan", "zero-copy"]:
        if token in renderer:
          raise newException(ValueError, "normal launch GPU override rejected")
    if mode in {modeIntel, modeNvidia, modePurePrivacy}:
      let angle = if mode == modeNvidia: "gles" else: "gl"
      if (normalized.startsWith("--use-angle=") and normalized != "--use-angle=" & angle) or
          (normalized.startsWith("--use-gl=") and normalized != "--use-gl=angle"):
        raise newException(ValueError, "managed OpenGL override rejected")
    if mode in {modeIntel, modeNvidia} and option in
        ["--disable-gpu", "--disable-gpu-compositing", "--disable-gpu-rasterization"]:
      raise newException(ValueError, "managed acceleration override rejected")

proc materializeArguments*(plan: LaunchPlan; payload: openArray[string];
                           executableIndex: int): seq[string] =
  let boundary = argumentBoundary(plan, payload, executableIndex)
  validateUserTail(plan, payload, boundary)
  # Reuse the admitted fixed supervisor prefix and selected GPU pair.
  # Native code alone constructs managed arguments. Preserve the user tail,
  # including a vendor delimiter and literal empty operands.
  result = newSeqOfCap[string](payload.len + 32)
  for position in 0..<boundary: result.add(payload[position])
  result.add(managedPrefix(plan))
  for position in boundary + 1..<payload.len: result.add(payload[position])
