## Electron behavior adapter. No family-derived device or service privileges.
import native_app_capabilities, native_family_contract, native_ozone

proc addUnique(target: var seq[string]; flag: string) =
  if flag notin target: target.add(flag)

proc filterOut(values, excluded: openArray[string]): seq[string] =
  for v in values:
    if v notin excluded: result.add(v)

proc electronArguments*(app: string; mode: LaunchMode; graphics: EffectiveGraphics): seq[string] =
  let policy = electronPolicy(app)
  if graphics.renderer == "cairo":
    raise newException(ValueError, "Cairo renderer is not supported for Electron")
  var features = @["UseOzonePlatform"] & policy.features
  let glArgs = if policy.customGl: policy.glArgs else: angleArguments(mode)
  let jsFlags = "--js-flags=--max-old-space-size=" & $policy.oldSpace
  let software = (not graphics.acceleration) or (graphics.renderer == "software")
  let useVulkan = (not software) and graphics.vulkan
  var disabled = if mode == modePurePrivacy: newSeq[string]() else: policy.disabled
  const vulkanDisable = ["Vulkan", "DefaultANGLEVulkan", "VulkanFromANGLE"]
  if useVulkan:
    disabled = filterOut(disabled, vulkanDisable)
    features.addUnique("Vulkan")
  else:
    features = filterOut(features, ["Vulkan"])
    for f in vulkanDisable: disabled.addUnique(f)
  if not graphics.webgpu or software:
    features = filterOut(features, ["WebGPUService"])
    disabled.addUnique("WebGPUService")
  else:
    disabled = filterOut(disabled, ["WebGPUService"])

  case mode
  of modeLaunch:
    result = waylandArguments(features, disabled)
    if software:
      result.addUnique("--disable-gpu")
      result.addUnique("--disable-gpu-compositing")
      result.addUnique("--disable-accelerated-video-decode")
      result.addUnique("--disable-accelerated-video-encode")
      result.addUnique(electronPassword)
    elif useVulkan:
      result.addUnique("--use-vulkan=native")
      result.addUnique(electronPassword)
    else:
      result.add(glArgs)
      result.add(["--ignore-gpu-blocklist", "--enable-gpu-rasterization", electronPassword])
    for flag in policy.launchExtra: result.addUnique(flag)
    if policy.launchHeap: result.add(jsFlags)
  of modeIntel, modeNvidia, modePurePrivacy:
    if policy.background: result.add(electronBackground)
    result.add(waylandArguments(features, disabled))
    result.add([electronPassword, jsFlags])
    if software:
      result.addUnique("--disable-gpu")
      result.addUnique("--disable-gpu-compositing")
      result.addUnique("--disable-accelerated-video-decode")
      result.addUnique("--disable-accelerated-video-encode")
    elif useVulkan and mode != modePurePrivacy:
      result.addUnique("--use-vulkan=native")
      if mode == modeIntel:
        for flag in policy.intelExtra: result.addUnique(flag)
      elif mode == modeNvidia:
        for flag in policy.nvidiaExtra: result.addUnique(flag)
        for flag in nvidiaVideo: result.addUnique(flag)
      if not graphics.videoDecode:
        result.addUnique("--disable-accelerated-video-decode")
      if not graphics.videoEncode:
        result.addUnique("--disable-accelerated-video-encode")
    else:
      result.add(["--ignore-gpu-blocklist", "--enable-gpu-rasterization"])
      result.add(glArgs)
      if mode == modeIntel:
        for flag in policy.intelExtra: result.addUnique(flag)
      elif mode == modeNvidia:
        for flag in policy.nvidiaExtra: result.addUnique(flag)
        for flag in nvidiaVideo: result.addUnique(flag)
      if not graphics.videoDecode:
        result.addUnique("--disable-accelerated-video-decode")
      if not graphics.videoEncode:
        result.addUnique("--disable-accelerated-video-encode")
  else:
    raise newException(ValueError, "unsupported Electron launch mode")
  if not graphics.webgl:
    result.addUnique("--disable-webgl")
    result.addUnique("--disable-webgl2")
  if graphics.webgpu and not software:
    result.addUnique(if useVulkan: "--use-webgpu-adapter=vulkan" else: "--use-webgpu-adapter=opengles")
  elif not graphics.webgpu:
    result.addUnique("--disable-unsafe-webgpu")

proc electronArguments*(app: string; mode: LaunchMode): seq[string] =
  let privacy = mode == modePurePrivacy
  electronArguments(app, mode, EffectiveGraphics(
    acceleration: not privacy,
    renderer: if privacy: "software" else: "opengl",
    opengl: not privacy,
    vulkan: false,
    videoDecode: mode == modeIntel,
    videoEncode: false,
    webgl: not privacy,
    webgpu: false,
    fallbackSoftware: true))

