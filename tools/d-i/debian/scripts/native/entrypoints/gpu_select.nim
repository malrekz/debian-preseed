## Fixed desktop client GPU identity endpoint. Only the mode is external.
when not defined(linux) or not defined(amd64):
  {.error: "unsupported native GPU target".}
import std/os
import native_gpu_selection, native_trusted_paths, native_generic_arguments

const roots = GpuRoots(dev: "__INSTALLER_PATH_DIR_DEV__", sys: "__INSTALLER_PATH_DIR_SYS__",
  procfs: "__INSTALLER_PATH_DIR_PROC__", egl: "__INSTALLER_PATH_DIR_USR_SHARE__/glvnd/egl_vendor.d",
  vulkanIcd: "__INSTALLER_PATH_DIR_USR_SHARE__/vulkan/icd.d")
const ownerAnchor = "__INSTALLER_PATH_DIR_USR__"

proc readArgumentPacket():string =
  var buffer:array[4096,char]
  while true:
    let amount=stdin.readBuffer(addr buffer[0],buffer.len)
    if amount==0:break
    if amount<0 or result.len+amount>genericArgumentLimit:
      raise newException(ValueError,"invalid generic argument packet")
    let offset=result.len
    result.setLen(offset+amount)
    copyMem(addr result[offset],addr buffer[0],amount)

let args = commandLineParams()
try:
  if args == @["--installer-self-test"]:
    quit(if gpuSelfTest() and genericGpuSelfTest(): 0 else: 1)
  if args.len==3 and args[0]=="--prepare-generic":
    if args[1] notin ["wayland","electron"] or not validMode(args[2]):quit(1)
    let arguments=decodeGenericArguments(readArgumentPacket())
    if args[1]=="electron" and extractFilename(expandFilename(arguments[0])) in
        ["sh","bash","dash","zsh","fish"]:quit(1)
    let selection=discoverGpu(args[2],roots,systemOwnerUid(ownerAnchor))
    stdout.write(genericGpuPacket(args[1],args[2],arguments,selection,roots))
    quit(0)
  if args.len != 1 or not validMode(args[0]): quit(1)
  echo selectionPacket(discoverGpu(args[0], roots, systemOwnerUid(ownerAnchor)), roots.dev, roots.egl)
except CatchableError as exc:
  if args.len>0 and args[0]=="--prepare-generic":
    stderr.writeLine("labwc-gpu-select: generic preparation failed")
  else:
    stderr.writeLine("labwc-gpu-select: " & exc.msg)
  quit(1)
