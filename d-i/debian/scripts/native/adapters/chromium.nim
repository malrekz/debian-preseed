## Browser behavior only. The profile and scoped executor own all privileges.
import native_app_capabilities, native_family_contract, native_ozone

const
  videoDecodeFeatures = ["VaapiVideoDecoder", "VaapiVideoDecodeLinuxGL",
    "AcceleratedVideoDecoder", "AcceleratedVideoDecodeLinuxGL",
    "AcceleratedVideoDecodeLinuxZeroCopyGL"]
  videoEncodeFeatures = ["VaapiVideoEncoder", "AcceleratedVideoEncoder"]
  vulkanDisableFeatures = ["Vulkan", "DefaultANGLEVulkan", "VulkanFromANGLE"]

proc addUnique(target: var seq[string]; flag: string) =
  if flag notin target: target.add(flag)

proc filterOut(values, excluded: openArray[string]): seq[string] =
  for v in values:
    if v notin excluded: result.add(v)

proc chromiumArguments*(app: string; mode: LaunchMode; graphics: EffectiveGraphics): seq[string] =
  let policy = browserPolicy(app)
  if graphics.renderer == "cairo":
    raise newException(ValueError, "Cairo renderer is not supported for Chromium")
  let software = (not graphics.acceleration) or (graphics.renderer == "software")
  let useVulkan = (not software) and graphics.vulkan
  var features: seq[string]
  var disabled: seq[string]
  case mode
  of modeLaunch:
    features = @["UseOzonePlatform"]
    disabled = @policy.launchDisable
    if software:
      disabled.add(["AcceleratedVideoDecoder", "AcceleratedVideoDecodeLinuxGL", "AcceleratedVideoEncoder"])
  of modeIntel, modeNvidia:
    features = if mode == modeIntel: @policy.intelFeatures else: @policy.nvidiaFeatures
    disabled = if mode == modeIntel: @policy.intelDisable else: @policy.nvidiaDisable
    if software:
      features = filterOut(features, videoDecodeFeatures)
      features = filterOut(features, videoEncodeFeatures)
      disabled.add(["AcceleratedVideoDecoder", "AcceleratedVideoDecodeLinuxGL", "AcceleratedVideoEncoder"])
    else:
      if not graphics.videoDecode:
        features = filterOut(features, videoDecodeFeatures)
        disabled.add(["AcceleratedVideoDecoder", "AcceleratedVideoDecodeLinuxGL"])
      if not graphics.videoEncode:
        features = filterOut(features, videoEncodeFeatures)
        disabled.add("AcceleratedVideoEncoder")
      else:
        disabled = filterOut(disabled, videoEncodeFeatures)
  of modePurePrivacy:
    features = @["UseOzonePlatform"]
    disabled = @["InterestGroupStorage", "TopicsAPI",
      "AcceleratedVideoDecoder", "AcceleratedVideoDecodeLinuxGL", "AcceleratedVideoEncoder"]
    disabled.add(policy.privacyDisable)
  else:
    raise newException(ValueError, "unsupported Chromium launch mode")

  # Merge Vulkan and WebGPU feature controls into the single enable/disable lists.
  if useVulkan:
    disabled = filterOut(disabled, vulkanDisableFeatures)
    features.addUnique("Vulkan")
  else:
    features = filterOut(features, ["Vulkan"])
    for f in vulkanDisableFeatures: disabled.addUnique(f)
  if not graphics.webgpu or software:
    features = filterOut(features, ["WebGPUService"])
    disabled.addUnique("WebGPUService")
  else:
    disabled = filterOut(disabled, ["WebGPUService"])

  result = waylandArguments(features, disabled)

  case mode
  of modeLaunch:
    if software:
      result.addUnique("--disable-gpu")
      result.addUnique("--disable-gpu-compositing")
      result.addUnique("--disable-accelerated-video-decode")
      result.addUnique("--disable-accelerated-video-encode")
    elif useVulkan:
      result.addUnique("--use-vulkan=native")
    else:
      result.add(angleArguments(mode))
  of modeIntel, modeNvidia:
    if software:
      result.addUnique("--disable-gpu")
      result.addUnique("--disable-gpu-compositing")
      result.addUnique("--disable-accelerated-video-decode")
      result.addUnique("--disable-accelerated-video-encode")
    elif useVulkan:
      result.addUnique("--use-vulkan=native")
      for flag in (if mode == modeIntel: policy.intelExtra else: policy.nvidiaExtra):
        result.addUnique(flag)
      if not graphics.videoDecode:
        result.addUnique("--disable-accelerated-video-decode")
      if not graphics.videoEncode:
        result.addUnique("--disable-accelerated-video-encode")
    else:
      if policy.forceGpuRasterization:
        result.add(["--ignore-gpu-blocklist", "--enable-gpu-rasterization"])
      result.add(angleArguments(mode))
      for flag in (if mode == modeIntel: policy.intelExtra else: policy.nvidiaExtra):
        result.addUnique(flag)
      if not graphics.videoDecode:
        result.addUnique("--disable-accelerated-video-decode")
      if not graphics.videoEncode:
        result.addUnique("--disable-accelerated-video-encode")
  of modePurePrivacy:
    if software or not graphics.opengl:
      result.addUnique("--disable-gpu")
      result.addUnique("--disable-gpu-compositing")
    else:
      result.add(["--ignore-gpu-blocklist", "--enable-gpu-rasterization"])
      result.add(angleArguments(mode))
    for flag in ["--disable-accelerated-2d-canvas", "--disable-accelerated-video-decode",
        "--disable-accelerated-video-encode", "--disable-background-networking", "--no-pings",
        "--no-default-browser-check", "--disable-crash-reporter", "--disable-breakpad", "--disable-sync"]:
      result.addUnique(flag)
  else: discard

  if not graphics.webgl:
    result.addUnique("--disable-webgl")
    result.addUnique("--disable-webgl2")
  if graphics.webgpu and not software:
    result.addUnique(if useVulkan: "--use-webgpu-adapter=vulkan" else: "--use-webgpu-adapter=opengles")
  elif not graphics.webgpu:
    result.addUnique("--disable-unsafe-webgpu")

proc chromiumArguments*(app: string; mode: LaunchMode): seq[string] =
  let privacy = mode == modePurePrivacy
  chromiumArguments(app, mode, EffectiveGraphics(
    acceleration: not privacy,
    renderer: if privacy: "software" else: "opengl",
    opengl: not privacy,
    vulkan: false,
    videoDecode: mode == modeIntel,
    videoEncode: false,
    webgl: not privacy,
    webgpu: false,
    fallbackSoftware: true))
