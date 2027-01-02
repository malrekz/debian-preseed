## Read-only GPU inventory and selection. No device opens, ioctl, udev
## changes, display authority, cache, or application-name policy.
import std/[algorithm, json, os, strutils]
import native_serialization

{.emit: """
#include <dirent.h>
#include <errno.h>
#include <fcntl.h>
#include <limits.h>
#include <stdint.h>
#include <stdlib.h>
#include <string.h>
#include <sys/stat.h>
#include <sys/sysmacros.h>
#include <unistd.h>

/* The directory is checked before and after the no-follow open. */
static void *gpu_open_dir(const char *path, uint32_t owner, int *missing) {
    struct stat s, opened;
    char resolved[PATH_MAX];
    *missing = 0;
    if (lstat(path,&s)) {
        *missing = errno == ENOENT;
        return NULL;
    }
    if (!S_ISDIR(s.st_mode) || s.st_uid != owner || (s.st_mode & 022) ||
        !realpath(path,resolved) || strcmp(path,resolved)) return NULL;
    int fd = open(path,O_RDONLY|O_DIRECTORY|O_NOFOLLOW|O_CLOEXEC);
    if (fd < 0) return NULL;
    if (fstat(fd,&opened) || opened.st_dev != s.st_dev || opened.st_ino != s.st_ino ||
        !S_ISDIR(opened.st_mode) || opened.st_uid != owner || (opened.st_mode & 022)) {
        close(fd);
        return NULL;
    }
    DIR *dir = fdopendir(fd);
    if (!dir) close(fd);
    return dir;
}
static int gpu_next(void *raw, char *out, size_t cap) {
    struct dirent *entry;
    do {
        errno = 0;
        entry = readdir((DIR *)raw);
        if (!entry) return errno ? -1 : 0;
    } while (!strcmp(entry->d_name,".") || !strcmp(entry->d_name,".."));
    size_t n = strlen(entry->d_name);
    if (!n || n >= cap) return -1;
    memcpy(out,entry->d_name,n);
    return (int)n;
}
static void gpu_close_dir(void *raw) { closedir((DIR *)raw); }

static int gpu_read_attribute(const char *path, uint32_t owner, char *out, size_t cap) {
    int fd = open(path,O_RDONLY|O_NOFOLLOW|O_NONBLOCK|O_CLOEXEC);
    if (fd < 0) return errno == ENOENT ? -2 : -1;
    struct stat s;
    int rc = -1;
    size_t used = 0;
    if (fstat(fd,&s) || !S_ISREG(s.st_mode) || s.st_uid != owner || (s.st_mode & 022)) goto done;
    /* sysfs and procfs do not provide useful st_size values. Bound actual bytes. */
    while (used < cap) {
        ssize_t n = read(fd,out+used,cap-used);
        if (n < 0 && errno == EINTR) continue;
        if (n < 0) goto done;
        if (n == 0) { rc = (int)used; break; }
        used += (size_t)n;
    }
done:
    close(fd);
    return rc;
}
static int gpu_link(const char *path, uint32_t owner, char *out, size_t cap) {
    struct stat s, current, target;
    char resolved[PATH_MAX];
    if (lstat(path,&s) || !S_ISLNK(s.st_mode) || s.st_uid != owner ||
        !realpath(path,resolved) || stat(resolved,&target) || !S_ISDIR(target.st_mode) ||
        lstat(path,&current) || current.st_dev != s.st_dev || current.st_ino != s.st_ino ||
        !S_ISLNK(current.st_mode) || current.st_uid != owner) return -1;
    size_t n = strlen(resolved);
    if (!n || n >= cap) return -1;
    memcpy(out,resolved,n);
    return (int)n;
}
static int gpu_device(const char *path, uint32_t owner, unsigned maj, unsigned min, uint64_t *ids) {
    struct stat s;
    char resolved[PATH_MAX];
    if (lstat(path,&s) || !S_ISCHR(s.st_mode) || s.st_uid != owner ||
        (s.st_mode & 07111) || !realpath(path,resolved) || strcmp(path,resolved) ||
        major(s.st_rdev) != maj || minor(s.st_rdev) != min) return -1;
    ids[0] = (uint64_t)s.st_dev;
    ids[1] = (uint64_t)s.st_ino;
    ids[2] = (uint64_t)s.st_rdev;
    return 0;
}
""".}
proc openDirRaw(path: cstring; owner: uint32; missing: ptr cint): pointer
  {.importc: "gpu_open_dir", nodecl.}
proc nextRaw(dir: pointer; output: pointer; cap: csize_t): cint
  {.importc: "gpu_next", nodecl.}
proc closeDirRaw(dir: pointer) {.importc: "gpu_close_dir", nodecl.}
proc attributeRaw(path: cstring; owner: uint32; output: pointer; cap: csize_t): cint
  {.importc: "gpu_read_attribute", nodecl.}
proc linkRaw(path: cstring; owner: uint32; output: pointer; cap: csize_t): cint
  {.importc: "gpu_link", nodecl.}
proc deviceRaw(path: cstring; owner: uint32; maj, min: cuint; ids: ptr uint64): cint
  {.importc: "gpu_device", nodecl.}

type
  GpuRoots* = object
    dev*, sys*, procfs*, egl*, vulkanIcd*: string
  GpuNode* = object
    name*: string # relative device name, not an arbitrary host path
    identity*: array[3, uint64]
  GpuSelection* = object
    available*: bool
    vendor*, vendorId*, deviceId*, pci*, node*: string
    bindings*, discovery*: seq[GpuNode]
  Candidate = object
    vendor, vendorId, deviceId, pci: string
    node: GpuNode

proc invalid(message: string) {.noreturn.} =
  raise newException(ValueError, message)

const gpuSelectorNames* = ["DRI_PRIME", "GBM_BACKEND", "LIBVA_DRIVER_NAME", "NVD_BACKEND",
      "NVD_DRM_DEVICE", "MOZ_DRM_DEVICE", "__EGL_VENDOR_LIBRARY_FILENAMES",
      "__EGL_VENDOR_LIBRARY_DIRS", "__GLX_VENDOR_LIBRARY_NAME", "__NV_PRIME_RENDER_OFFLOAD",
      "__NV_PRIME_RENDER_OFFLOAD_PROVIDER", "__VK_LAYER_NV_optimus", "VK_ICD_FILENAMES",
      "VK_DRIVER_FILES", "MESA_LOADER_DRIVER_OVERRIDE", "LIBGL_ALWAYS_SOFTWARE",
      "MESA_VK_DEVICE_SELECT", "MESA_VK_DEVICE_SELECT_FORCE_DEFAULT_DEVICE"]

proc validMode*(mode: string): bool = mode in ["launch", "intel", "nvidia"]

proc decimal(s: string; maximum: int): int =
  if s.len == 0 or (s.len > 1 and s[0] == '0'): return -1
  for ch in s:
    if ch notin {'0'..'9'}: return -1
    let digit = ord(ch) - ord('0')
    if digit > maximum or result > (maximum - digit) div 10: return -1
    result = result * 10 + digit

proc pciValid(s: string): bool =
  if s.len != 12: return false
  for i, ch in s:
    case i
    of 4, 7:
      if ch != ':': return false
    of 10:
      if ch != '.': return false
    of 11:
      if ch notin {'0'..'7'}: return false
    else:
      if ch notin {'0'..'9', 'a'..'f'}: return false
  true

proc attribute(path: string; owner: uint32; limit = 64; optional = false): string =
  result = newString(limit + 1)
  let length = attributeRaw(path.cstring, owner, addr result[0], csize_t(result.len))
  if length == -2 and optional: return ""
  if length < 0 or int(length) > limit: invalid("unsafe or unavailable GPU kernel attribute")
  result.setLen(int(length))
  for ch in result:
    if ord(ch) > 127 or ch == '\0': invalid("invalid GPU kernel attribute encoding")
  result = result.strip()

proc kernelLink(path, root: string; owner: uint32): string =
  result = newString(4096)
  let length = linkRaw(path.cstring, owner, addr result[0], csize_t(result.len))
  if length <= 0: invalid("unsafe or unavailable GPU kernel link")
  result.setLen(int(length))
  if not result.startsWith(root & "/"): invalid("GPU kernel link leaves its expected tree")

proc device(roots: GpuRoots; name: string; owner: uint32; major, minor: int): GpuNode =
  result.name = name
  let path = roots.dev / name
  if deviceRaw(path.cstring, owner, cuint(major), cuint(minor), addr result.identity[0]) != 0:
    invalid("unsafe GPU device identity")

proc nvidiaMinor(raw: string): int =
  result = -1
  for line in raw.splitLines():
    if line.startsWith("Device Minor:"):
      if result != -1: invalid("duplicate NVIDIA graphics minor")
      let value = line["Device Minor:".len..^1].strip()
      result = decimal(value, 254)
      if result < 0: invalid("invalid NVIDIA graphics minor")
  if result < 0: invalid("NVIDIA GPU lacks a valid graphics minor")

proc validateEgl(roots: GpuRoots; owner: uint32; vendor: string) =
  let manifest = if vendor == "nvidia": "10_nvidia.json" else: "50_mesa.json"
  let library = if vendor == "nvidia": "libEGL_nvidia.so.0" else: "libEGL_mesa.so.0"
  let document = parseManagedJson(attribute(roots.egl / manifest, owner, 16384), 16384)
  if document.kind != JObject or not document.hasKey("file_format_version") or
      document["file_format_version"].kind != JString or document["file_format_version"].getStr() != "1.0.0" or
      not document.hasKey("ICD") or document["ICD"].kind != JObject or
      not document["ICD"].hasKey("library_path") or document["ICD"]["library_path"].kind != JString or
      document["ICD"]["library_path"].getStr() != library:
    invalid("GPU EGL vendor manifest is unavailable or inconsistent")

proc vulkanIcdRoot(roots: GpuRoots): string =
  if roots.vulkanIcd.len > 0: roots.vulkanIcd
  else: "__INSTALLER_PATH_DIR_USR_SHARE__/vulkan/icd.d"

proc validateVulkanIcdFile(path: string; owner: uint32; expectedSubstr: string): bool =
  let raw = attribute(path, owner, 16384, optional = true)
  if raw.len == 0: return false
  try:
    let document = parseManagedJson(raw, 16384)
    if document.kind != JObject or not document.hasKey("file_format_version") or
        document["file_format_version"].kind != JString or
        not document.hasKey("ICD") or document["ICD"].kind != JObject or
        not document["ICD"].hasKey("library_path") or
        document["ICD"]["library_path"].kind != JString:
      return false
    let libPath = document["ICD"]["library_path"].getStr()
    libPath.len > 0 and expectedSubstr in libPath
  except CatchableError:
    false

proc resolveVulkanIcd*(roots: GpuRoots; owner: uint32; vendor: string): string =
  ## Validate root-owned vendor Vulkan ICD manifest under /usr/share/vulkan/icd.d.
  ## Returns the exact manifest path on success, or "" if unavailable/invalid.
  let dir = vulkanIcdRoot(roots)
  let candidates = case vendor
    of "nvidia": @[("nvidia_icd.json", "libGLX_nvidia.so")]
    of "intel": @[("intel_icd.json", "libvulkan_intel"),
                  ("intel_icd.x86_64.json", "libvulkan_intel"),
                  ("intel_hasvk_icd.json", "libvulkan_intel_hasvk"),
                  ("intel_hasvk_icd.x86_64.json", "libvulkan_intel_hasvk")]
    of "amd": @[("radeon_icd.json", "libvulkan_radeon"),
                ("radeon_icd.x86_64.json", "libvulkan_radeon")]
    else: @[]
  for (manifest, expected) in candidates:
    let path = dir / manifest
    if validateVulkanIcdFile(path, owner, expected):
      return path
  ""

proc pciHex4(raw: string): string =
  let s = if raw.startsWith("0x"): raw[2..^1] else: raw
  if s.len != 4: return ""
  for ch in s:
    if ch notin {'0'..'9', 'a'..'f'}: return ""
  s

proc discoverGpu*(mode: string; roots: GpuRoots; owner: uint32): GpuSelection =
  if not validMode(mode): invalid("unsupported native rendering mode")
  let directory = roots.dev / "dri"
  var missing: cint
  let dir = openDirRaw(directory.cstring, owner, addr missing)
  if dir == nil:
    if missing != 0 and mode == "launch": return
    invalid("unsafe or unavailable GPU device directory")
  defer: closeDirRaw(dir)
  var candidates: seq[Candidate]
  var discovery: seq[GpuNode]
  var count, primaryCount, renderCount: int
  var buffer: array[256, char]
  while true:
    let length = nextRaw(dir, addr buffer[0], csize_t(buffer.len))
    if length == 0: break
    if length < 0: invalid("GPU device enumeration failed")
    inc count
    if count > 256: invalid("GPU device enumeration exceeds its limit")
    var name = newString(int(length))
    copyMem(addr name[0], addr buffer[0], int(length))
    let primary = name.startsWith("card") and name.len in 5..7 and decimal(name[4..^1], 999) >= 0
    let render = name.startsWith("renderD") and name.len in 8..13 and
                 name[7] != '0' and decimal(name[7..^1], 999999) >= 0
    if not primary and not render: continue
    let minor = if primary: decimal(name[4..^1], 999) else: decimal(name[7..^1], 999999)
    if primary:
      inc primaryCount
      if primaryCount > 16 or minor >= 64: invalid("invalid GPU primary inventory")
    else:
      inc renderCount
      if renderCount > 16 or minor < 128: invalid("invalid GPU render inventory")
    let kernelNode = kernelLink(roots.sys / "class/drm" / name, roots.sys / "devices", owner)
    if attribute(kernelNode / "dev", owner) != "226:" & $minor:
      invalid("GPU device node and sysfs disagree")
    let current = device(roots, "dri/" & name, owner, 226, minor)
    discovery.add(current)
    if primary: continue
    let pciDevice = kernelLink(kernelNode / "device", roots.sys / "devices", owner)
    let vendorId = attribute(pciDevice / "vendor", owner, optional = true).toLowerAscii()
    let deviceId = attribute(pciDevice / "device", owner, optional = true).toLowerAscii()
    let vendor = case vendorId
      of "0x8086": "intel"
      of "0x10de": "nvidia"
      of "0x1002": "amd"
      else: ""
    # Unsupported/non-PCI adapters remain discoverable only. An unavailable
    # driver on an unselected vendor does not block explicit selection.
    if vendor.len == 0 or (mode != "launch" and vendor != mode): continue
    let driver = extractFilename(kernelLink(pciDevice / "driver", roots.sys / "bus", owner))
    let pci = extractFilename(pciDevice)
    if not pciValid(pci) or not (
        (vendor == "intel" and driver in ["i915", "xe"]) or
        (vendor == "nvidia" and driver == "nvidia") or
        (vendor == "amd" and driver in ["amdgpu", "radeon"])):
      invalid("unsupported GPU vendor, driver or PCI identity")
    candidates.add(Candidate(vendor: vendor, vendorId: pciHex4(vendorId),
      deviceId: pciHex4(deviceId), pci: pci, node: current))
  if candidates.len == 0 and mode == "launch": return
  var eligible: seq[Candidate]
  for candidate in candidates:
    if mode != "launch" or candidates.len == 1 or candidate.vendor == "intel":
      eligible.add(candidate)
  if eligible.len != 1: invalid("native rendering requires exactly one matching GPU")
  let chosen = eligible[0]
  validateEgl(roots, owner, chosen.vendor)
  result.available = true
  result.vendor = chosen.vendor
  result.vendorId = chosen.vendorId
  result.deviceId = chosen.deviceId
  result.pci = chosen.pci
  result.node = chosen.node.name
  result.bindings.add(chosen.node)
  if chosen.vendor == "nvidia":
    let minor = nvidiaMinor(attribute(roots.procfs / "driver/nvidia/gpus" / chosen.pci / "information", owner, 4096))
    result.bindings.add(device(roots, "nvidiactl", owner, 195, 255))
    result.bindings.add(device(roots, "nvidia" & $minor, owner, 195, minor))
  discovery.sort(proc(a, b: GpuNode): int = cmp(a.name, b.name))
  for node in discovery:
    if node.name != result.node: result.discovery.add(node)

proc gpuDeviceNumbers*(name: string): tuple[major, minor: int] =
  if name == "nvidiactl": return (195, 255)
  for (prefix, major, minimum, maximum) in [
      ("dri/card", 226, 0, 63), ("dri/renderD", 226, 128, 999999),
      ("nvidia", 195, 0, 254)]:
    if name.startsWith(prefix):
      let minor = decimal(name[prefix.len..^1], maximum)
      if minor >= minimum: return (major, minor)
      break
  invalid("invalid GPU device name")

proc verifyGpuSelection*(selection: GpuSelection; roots: GpuRoots; owner: uint32) =
  ## Recheck the exact selected nodes after resource preparation, immediately
  ## before the namespace owner starts Bubblewrap. Never select a second GPU.
  if not selection.available: return
  for inventory in [selection.discovery, selection.bindings]:
    for node in inventory:
      let numbers = gpuDeviceNumbers(node.name)
      if device(roots, node.name, owner, numbers.major, numbers.minor).identity != node.identity:
        invalid("GPU device changed during preparation")

proc gpuMountArguments*(selection: GpuSelection; devRoot: string): seq[string] =
  if not selection.available: return
  result = @["--dir", devRoot / "dri"]
  for node in selection.discovery:
    let path = devRoot / node.name
    result.add(["--ro-bind", path, path])
  for node in selection.bindings:
    let path = devRoot / node.name
    result.add(["--dev-bind", path, path])

proc nodePacket(node: GpuNode): JsonNode =
  var identity = newJArray()
  for value in node.identity: identity.add(%($value))
  %*{"name": node.name, "identity": identity}

proc gpuEnvironment*(selection: GpuSelection; devRoot, eglRoot: string;
                     vulkan = false; vulkanIcd = ""): JsonNode =
  ## The environment and device inventory derive from the same immutable
  ## selection. No ambient renderer variables or additional hardware lookup.
  if not selection.available: invalid("GPU environment requires a selection")
  result = %*{"MOZ_DRM_DEVICE": devRoot / selection.node}
  case selection.vendor
  of "nvidia":
    result["GBM_BACKEND"] = %"nvidia-drm"
    result["NVD_BACKEND"] = %"direct"
    result["__GLX_VENDOR_LIBRARY_NAME"] = %"nvidia"
    result["__NV_PRIME_RENDER_OFFLOAD"] = %"1"
    result["__EGL_VENDOR_LIBRARY_FILENAMES"] = %(eglRoot / "10_nvidia.json")
  of "intel", "amd":
    result["DRI_PRIME"] = %("pci-" & selection.pci.replace(":", "_").replace(".", "_"))
    result["__EGL_VENDOR_LIBRARY_FILENAMES"] = %(eglRoot / "50_mesa.json")
    if selection.vendor == "intel": result["LIBVA_DRIVER_NAME"] = %"iHD"
  else: invalid("unsupported GPU environment vendor")
  if vulkan and vulkanIcd.len == 0:
    invalid("Vulkan rendering requires a validated vendor ICD manifest")
  if vulkanIcd.len > 0:
    result["VK_DRIVER_FILES"] = %vulkanIcd
    result["VK_ICD_FILENAMES"] = %vulkanIcd
    if selection.vendor == "nvidia":
      result["__VK_LAYER_NV_optimus"] = %"NVIDIA_only"
    else:
      result["MESA_VK_DEVICE_SELECT_FORCE_DEFAULT_DEVICE"] = %"1"
      if selection.vendorId.len > 0 and selection.deviceId.len > 0:
        result["MESA_VK_DEVICE_SELECT"] = %(selection.vendorId & ":" & selection.deviceId)

proc selectionPacket*(selection: GpuSelection; devRoot, eglRoot: string): string =
  if not selection.available: return "null"
  var bindings = newJArray()
  var discovery = newJArray()
  for node in selection.bindings: bindings.add(nodePacket(node))
  for node in selection.discovery: discovery.add(nodePacket(node))
  let environment = gpuEnvironment(selection, devRoot, eglRoot)
  $(%*{"version": 2, "vendor": selection.vendor, "pci": selection.pci,
       "node": selection.node, "bindings": bindings, "discovery": discovery,
       "environment": environment})

proc gpuSelfTest*(): bool =
  if decimal("0", 254) != 0 or decimal("254", 254) != 254 or decimal("255", 254) != -1 or
      decimal("01", 254) != -1 or decimal("x", 254) != -1 or
      not pciValid("0000:2d:00.0") or pciValid("0000:2D:00.8") or
      nvidiaMinor("Model: fixture\nDevice Minor: 2\n") != 2 or
      validMode("auto") or selectionPacket(GpuSelection(), "/fixture/dev", "/fixture/egl") != "null": return false
  let intel = GpuSelection(available: true, vendor: "intel", pci: "0000:00:02.0", node: "dri/renderD131")
  let nvidia = GpuSelection(available: true, vendor: "nvidia", pci: "0000:2d:00.0", node: "dri/renderD128")
  var mounted = nvidia
  mounted.bindings = @[GpuNode(name:"dri/renderD128"), GpuNode(name:"nvidiactl"), GpuNode(name:"nvidia2")]
  mounted.discovery = @[GpuNode(name:"dri/card0"), GpuNode(name:"dri/renderD131")]
  if gpuDeviceNumbers("nvidia2") != (195, 2) or
      gpuDeviceNumbers("dri/renderD131") != (226, 131) or
      gpuMountArguments(GpuSelection(), "/dev").len != 0 or
      gpuMountArguments(mounted, "/dev") != @["--dir", "/dev/dri",
        "--ro-bind", "/dev/dri/card0", "/dev/dri/card0",
        "--ro-bind", "/dev/dri/renderD131", "/dev/dri/renderD131",
        "--dev-bind", "/dev/dri/renderD128", "/dev/dri/renderD128",
        "--dev-bind", "/dev/nvidiactl", "/dev/nvidiactl",
        "--dev-bind", "/dev/nvidia2", "/dev/nvidia2"]: return false
  let ie = gpuEnvironment(intel, "/fixture/dev", "/fixture/egl")
  let ne = gpuEnvironment(nvidia, "/fixture/dev", "/fixture/egl")
  if ie.len != 4 or ie["DRI_PRIME"].getStr() != "pci-0000_00_02_0" or
      ie["MOZ_DRM_DEVICE"].getStr() != "/fixture/dev/dri/renderD131" or
      ne.len != 6 or ne["__EGL_VENDOR_LIBRARY_FILENAMES"].getStr() != "/fixture/egl/10_nvidia.json" or
      ne.hasKey("DRI_PRIME") or ne.hasKey("LIBVA_DRIVER_NAME") or
      ie.hasKey("VK_DRIVER_FILES") or ne.hasKey("VK_DRIVER_FILES"): return false
  let intelVk = GpuSelection(available: true, vendor: "intel", vendorId: "8086", deviceId: "46a6",
    pci: "0000:00:02.0", node: "dri/renderD131")
  let ivk = gpuEnvironment(intelVk, "/fixture/dev", "/fixture/egl",
    vulkan = true, vulkanIcd = "/fixture/vk/intel_icd.x86_64.json")
  let ipinned = gpuEnvironment(intelVk, "/fixture/dev", "/fixture/egl",
    vulkan = false, vulkanIcd = "/fixture/vk/intel_icd.json")
  let nvk = gpuEnvironment(nvidia, "/fixture/dev", "/fixture/egl",
    vulkan = true, vulkanIcd = "/fixture/vk/nvidia_icd.json")
  if ivk["VK_DRIVER_FILES"].getStr() != "/fixture/vk/intel_icd.x86_64.json" or
      ivk["VK_ICD_FILENAMES"].getStr() != "/fixture/vk/intel_icd.x86_64.json" or
      ivk["MESA_VK_DEVICE_SELECT_FORCE_DEFAULT_DEVICE"].getStr() != "1" or
      ivk["MESA_VK_DEVICE_SELECT"].getStr() != "8086:46a6" or
      ipinned["VK_DRIVER_FILES"].getStr() != "/fixture/vk/intel_icd.json" or
      ipinned["MESA_VK_DEVICE_SELECT"].getStr() != "8086:46a6" or
      nvk["VK_DRIVER_FILES"].getStr() != "/fixture/vk/nvidia_icd.json" or
      nvk["__VK_LAYER_NV_optimus"].getStr() != "NVIDIA_only": return false
  block:
    var rejected = false
    try: discard gpuEnvironment(intel, "/fixture/dev", "/fixture/egl", vulkan = true, vulkanIcd = "")
    except ValueError: rejected = true
    if not rejected: return false
  for raw in ["", "Device Minor: 255", "Device Minor: 2\nDevice Minor: 3"]:
    var rejected = false
    try: discard nvidiaMinor(raw)
    except ValueError: rejected = true
    if not rejected: return false
  true
