## Generic vendor argument preparation. This pure adapter never chooses
## application identity, network policy, filesystem access or a GPU.
## The existing native GPU owner supplies the one admitted selection.
import std/[os, strutils]
import native_gpu_selection

const
  genericArgumentLimit* = 1024*1024
  genericArgumentCount = 4096
  genericArgumentSize = 131071
  genericGpuHeader* = "LABWC_GENERIC_GPU_V1"
  unsafeElectron = ["--no-sandbox","--no-zygote","--single-process",
    "--disable-gpu-sandbox","--disable-namespace-sandbox",
    "--disable-seccomp-filter-sandbox","--disable-sandbox","--in-process-gpu",
    "--enable-vulkan","--enable-skia-graphite","--use-vulkan"]
  valueOptions = ["--ozone-platform","--ozone-platform-hint","--use-gl",
    "--use-angle","--use-webgpu-adapter","--render-node-override",
    "--hardware-video-device-path"]
  featureOptions = ["--enable-features","--disable-features"]
  fixedFlags = ["--enable-wayland-ime","--disable-vulkan","--disable-skia-graphite",
    "--enable-gpu-rasterization","--disable-setuid-sandbox"]
  disabledFeatures = ["WaylandWindowDecorations","Vulkan","DefaultANGLEVulkan",
    "VulkanFromANGLE","ForceEnableWebGpuInterop"]
  baseDisabledFeatures = ["WaylandWindowDecorations","ForceEnableWebGpuInterop"]
  qtFlags = "--use-gl=angle --use-angle=gl --ozone-platform=wayland --disable-vulkan " &
    "--disable-features=Vulkan,DefaultANGLEVulkan,VulkanFromANGLE,ForceEnableWebGpuInterop"
  qtVulkanFlags = "--ozone-platform=wayland --use-vulkan=native --enable-features=Vulkan " &
    "--disable-features=ForceEnableWebGpuInterop"
  qtSoftwareFlags = "--ozone-platform=wayland --disable-gpu --disable-vulkan " &
    "--disable-features=Vulkan,DefaultANGLEVulkan,VulkanFromANGLE,ForceEnableWebGpuInterop"

proc reject() {.noreturn.} =
  raise newException(ValueError,"invalid generic vendor argument contract")

proc checkArguments(arguments:openArray[string]; maximum=genericArgumentCount) =
  if arguments.len notin 1..maximum or arguments[0].len==0 or arguments[0][0]!='/':reject()
  var total=0
  for argument in arguments:
    if '\0' in argument or argument.len>genericArgumentSize:reject()
    total+=argument.len+1
    if total>genericArgumentLimit:reject()

proc decodeGenericArguments*(packet:string):seq[string] =
  if packet.len notin 2..genericArgumentLimit or packet[^1]!='\0':reject()
  result=packet[0..^2].split('\0')
  checkArguments(result)

proc keyOf(argument:string):string =
  let separator=argument.find('=')
  result=(if separator<0:argument else:argument[0..<separator]).toLowerAscii()
  if result.startsWith("-") and not result.startsWith("--"):result="-" & result

proc addFeature(features:var seq[string]; value:string) =
  if value.len==0:return
  if value.len>4096 or features.len>=4096:reject()
  if value notin features:features.add(value)

proc admittedValue(arguments:openArray[string]; index:var int):string =
  let argument=arguments[index]
  let separator=argument.find('=')
  if separator>=0:return argument[separator+1..^1]
  if index+1>=arguments.len or arguments[index+1].startsWith("-"):reject()
  inc index
  arguments[index]

func isGenericRenderer(value: string): bool =
  case value
  of "auto", "opengl", "vulkan", "software", "cairo": true
  else: false

func isShellBinary(name: string): bool =
  case name
  of "sh", "bash", "dash", "zsh", "fish": true
  else: false

func isSoftwareRenderer(value: string): bool =
  value == "software" or value == "cairo"

func isManagedDisableFlag(key: string): bool =
  case key
  of "--disable-gpu", "--disable-gpu-compositing",
      "--disable-accelerated-video-decode", "--disable-accelerated-video-encode",
      "--disable-webgl", "--disable-webgl2", "--disable-unsafe-webgpu": true
  else: false

proc prepareGenericArguments*(kind,mode:string; arguments:seq[string];
    selection:GpuSelection; devRoot:string;
    acceleration = true; videoDecode = true; videoEncode = false;
    webgl = true; webgpu = false; renderer = "opengl"):seq[string] =
  if (kind != "wayland" and kind != "electron") or not validMode(mode) or
      not isGenericRenderer(renderer):reject()
  checkArguments(arguments)
  if kind=="wayland":return arguments
  if isShellBinary(extractFilename(arguments[0])):reject()
  let useHw = acceleration and selection.available and not isSoftwareRenderer(renderer)
  let useVulkan = useHw and renderer == "vulkan"
  var enabled= @["UseOzonePlatform","WebRTCPipeWireCapturer"]
  if useVulkan: enabled.add("Vulkan")
  var disabled= if useVulkan: @baseDisabledFeatures else: @disabledFeatures
  var remaining:seq[string]
  var index=1
  while index<arguments.len:
    let argument=arguments[index]
    if argument=="--":
      remaining.add(arguments[index..^1])
      break
    let key=keyOf(argument)
    if key in unsafeElectron:reject()
    if key in featureOptions:
      for feature in admittedValue(arguments,index).split(','):
        let lower=feature.toLowerAscii()
        # Feature parameters may follow ':' or '<'. Match the underlying
        # feature rather than allowing parameterized conflicting switches.
        let name=lower.split({':','<'},maxsplit=1)[0]
        if key=="--enable-features":
          if "vulkan" notin lower and "graphite" notin lower and name!="waylandwindowdecorations":
            addFeature(enabled,feature)
        elif name != "useozoneplatform" and name != "webrtcpipewirecapturer" and
            (not useVulkan or name != "vulkan"):
          addFeature(disabled,feature)
    elif key in valueOptions:
      discard admittedValue(arguments,index)
    elif key in fixedFlags or isManagedDisableFlag(key):
      discard
    else:
      remaining.add(argument)
    inc index
  result = @[arguments[0]]
  if useHw:
    let node=devRoot / selection.node
    result.add(["--render-node-override=" & node,"--hardware-video-device-path=" & node])
  result.add(["--ozone-platform=wayland","--enable-wayland-ime"])
  if not useVulkan:
    result.add(["--disable-vulkan","--disable-skia-graphite"])
  result.add(["--enable-features=" & enabled.join(","),
    "--disable-features=" & disabled.join(","),"--disable-setuid-sandbox"])
  if useHw:
    if useVulkan:
      result.add("--use-vulkan=native")
    else:
      result.add(["--use-gl=angle","--use-angle=" & (if mode=="nvidia":"gles" else:"gl"),
        "--enable-gpu-rasterization"])
    if webgpu:
      result.add(if useVulkan: "--use-webgpu-adapter=vulkan" else: "--use-webgpu-adapter=opengles")
    else:
      result.add("--disable-unsafe-webgpu")
    if mode=="nvidia" or not videoDecode: result.add("--disable-accelerated-video-decode")
    if not videoEncode: result.add("--disable-accelerated-video-encode")
  else:
    result.add(["--disable-gpu","--disable-gpu-compositing",
      "--disable-accelerated-video-decode","--disable-accelerated-video-encode",
      "--disable-unsafe-webgpu"])
  if not webgl:
    result.add(["--disable-webgl","--disable-webgl2"])
  result.add(remaining)
  checkArguments(result, genericArgumentCount+20)

proc genericQtFlags*(selection:GpuSelection; devRoot:string; acceleration = true;
    renderer = "opengl"):string =
  if not acceleration or isSoftwareRenderer(renderer): return qtSoftwareFlags
  let base = if renderer == "vulkan": qtVulkanFlags else: qtFlags
  if not selection.available: return base
  let node=devRoot / selection.node
  # The selected render node is an admitted kernel device name. Never
  # shell-parse or shell-quote arbitrary vendor arguments to build this field.
  "--render-node-override=" & node & " --hardware-video-device-path=" & node & " " & base

proc genericGpuPacket*(kind,mode:string; arguments:seq[string];
    selection:GpuSelection; roots:GpuRoots):string =
  let prepared=prepareGenericArguments(kind,mode,arguments,selection,roots.dev)
  result=genericGpuHeader & '\0' & selectionPacket(selection,roots.dev,roots.egl) &
    '\0' & genericQtFlags(selection,roots.dev) & '\0'
  for argument in prepared:
    result.add(argument)
    result.add('\0')
  if result.len>genericArgumentLimit+32768:reject()

proc genericGpuSelfTest*():bool =
  let original= @["/opt/demo","--enable-features=VendorFeature,Vulkan,WaylandWindowDecorations",
    "-disable-features=UseOzonePlatform,OtherFeature","--use-angle","vulkan",
    "--render-node-override=/dev/dri/renderD999","--ozone-platform=x11",
    "literal; $HOME","","--","--no-sandbox","%U"]
  let device=GpuSelection(available:true,vendor:"intel",pci:"0000:00:02.0",node:"dri/renderD131")
  let prepared=prepareGenericArguments("electron","intel",original,device,"/fixture/dev")
  if prepared[0]!=original[0] or
      prepared[1]!="--render-node-override=/fixture/dev/dri/renderD131" or
      prepared[2]!="--hardware-video-device-path=/fixture/dev/dri/renderD131" or
      "--enable-features=UseOzonePlatform,WebRTCPipeWireCapturer,VendorFeature" notin prepared or
      "--disable-features=WaylandWindowDecorations,Vulkan,DefaultANGLEVulkan,VulkanFromANGLE,ForceEnableWebGpuInterop,OtherFeature" notin prepared or
      prepared[^5..^1]!=original[^5..^1] or "--ozone-platform=x11" in prepared:return false
  if prepareGenericArguments("wayland","launch",original,device,"/fixture/dev")!=original:return false
  let none=prepareGenericArguments("electron","launch",@["/opt/demo"],GpuSelection(),"/fixture/dev")
  for argument in none:
    if argument.startsWith("--render-node-override="):return false
  for bad in [@["/bin/sh","-c","fixture"],@["/opt/demo","-NO-SANDBOX=false"],
      @["/opt/demo","--enable-vulkan"],@["/opt/demo","--use-gl","--"],
      @["/opt/demo","--hardware-video-device-path","--no-sandbox"]]:
    var refused=false
    try:discard prepareGenericArguments("electron","intel",bad,device,"/fixture/dev")
    except ValueError:refused=true
    if not refused:return false
  if decodeGenericArguments("/opt/demo\0\0literal\0") != @["/opt/demo","","literal"]:return false
  if not genericQtFlags(device,"/fixture/dev").startsWith(
      "--render-node-override=/fixture/dev/dri/renderD131 --hardware-video-device-path=/fixture/dev/dri/renderD131 "):return false
  let vk = prepareGenericArguments("electron","intel",@["/opt/demo"],device,"/fixture/dev",
      webgpu = true, renderer = "vulkan")
  if "--use-vulkan=native" notin vk or "--use-webgpu-adapter=vulkan" notin vk or
      "--disable-vulkan" in vk or "--disable-skia-graphite" in vk or
      "--enable-features=UseOzonePlatform,WebRTCPipeWireCapturer,Vulkan" notin vk or
      "--disable-features=WaylandWindowDecorations,ForceEnableWebGpuInterop" notin vk:
    return false
  let glWebgpu = prepareGenericArguments("electron","intel",@["/opt/demo"],device,"/fixture/dev",
      webgpu = true, renderer = "opengl")
  if "--use-webgpu-adapter=opengles" notin glWebgpu or "--disable-vulkan" notin glWebgpu:
    return false
  let sw = prepareGenericArguments("electron","intel",@["/opt/demo"],device,"/fixture/dev",
      webgpu = true, renderer = "software")
  if "--disable-gpu" notin sw or "--disable-unsafe-webgpu" notin sw or
      "--use-vulkan=native" in sw:
    return false
  let qtVk = genericQtFlags(device,"/fixture/dev", true, "vulkan")
  if "--use-vulkan=native" notin qtVk or "--disable-vulkan" in qtVk: return false
  let qtSw = genericQtFlags(device,"/fixture/dev", true, "software")
  if "--disable-gpu" notin qtSw: return false
  true
