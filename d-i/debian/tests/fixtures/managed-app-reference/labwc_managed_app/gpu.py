"""Native client rendering policy, resolved from kernel PCI/device identity.

Render-node numbers are enumeration order, never vendor identifiers. Select
once, use that identity for both toolkit hints and sandbox device access, and
reject a missing/ambiguous explicit accelerator before starting the client.
The separate private Xwayland runtime retains its own existing device policy.
"""

from __future__ import annotations

from dataclasses import dataclass
import json
import os
from pathlib import Path
import re
import shlex
import stat
import subprocess

from .integrity import system_owner
from .runtime import fail, managed_subprocess_environment
from . import diagnostics

PCI = re.compile(r"[0-9a-f]{4}:[0-9a-f]{2}:[0-9a-f]{2}\.[0-7]")
NATIVE_GPU_HELPER = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-gpu-select"
DEV_ROOT = Path("__INSTALLER_PATH_DIR_DEV__")
EGL_ROOT = Path("__INSTALLER_PATH_DIR_USR_SHARE__/glvnd/egl_vendor.d")
MAX_GPU_PACKET = 16_384
SELECTOR_NAMES = (
    "DRI_PRIME", "GBM_BACKEND", "LIBVA_DRIVER_NAME", "NVD_BACKEND", "NVD_DRM_DEVICE",
    "MOZ_DRM_DEVICE", "__EGL_VENDOR_LIBRARY_FILENAMES", "__EGL_VENDOR_LIBRARY_DIRS",
    "__GLX_VENDOR_LIBRARY_NAME", "__NV_PRIME_RENDER_OFFLOAD",
    "__NV_PRIME_RENDER_OFFLOAD_PROVIDER", "__VK_LAYER_NV_optimus",
    "VK_ICD_FILENAMES", "VK_DRIVER_FILES", "MESA_LOADER_DRIVER_OVERRIDE",
    "LIBGL_ALWAYS_SOFTWARE", "MESA_VK_DEVICE_SELECT", "MESA_VK_DEVICE_SELECT_FORCE_DEFAULT_DEVICE",
)


def _identity(metadata: os.stat_result) -> tuple[int, int, int]:
    return metadata.st_dev, metadata.st_ino, metadata.st_rdev


@dataclass(frozen=True)
class Selection:
    vendor: str
    pci: str
    node: Path
    bindings: tuple[tuple[Path, tuple[int, int, int]], ...]
    # The native worker owns vendor-specific environment construction.
    selectors: tuple[tuple[str, str], ...]
    discovery: tuple[tuple[Path, tuple[int, int, int]], ...] = ()

    @staticmethod
    def _unchanged(path: Path, identity: tuple[int, int, int]) -> bool:
        try:
            metadata = path.lstat()
        except OSError:
            return False
        return (stat.S_ISCHR(metadata.st_mode) and not metadata.st_mode & 0o7111
                and _identity(metadata) == identity)

    def add_binds(self, command: list[str], *, dev_root: Path = DEV_ROOT) -> None:
        candidate = ["--dir", "__INSTALLER_PATH_DIR_DEV__/dri"]
        # libdrm resolves the compositor's main_device by stat'ing primary
        # and render nodes, including an adapter other than the selected renderer.
        # The supplied feedback advertises Intel renderD128 while NVIDIA is
        # selected; primary nodes alone cannot match that render-node dev_t. These
        # nodev, read-only mounts expose identity only; --dev-bind remains
        # limited to the selected render device and its vendor controls.
        for path, identity in self.discovery:
            if not self._unchanged(path, identity):
                fail("GPU discovery device was replaced during selection")
            candidate.extend(["--ro-bind", str(path), "__INSTALLER_PATH_DIR_DEV__/" + str(path.relative_to(dev_root))])
        for path, identity in self.bindings:
            if not self._unchanged(path, identity):
                fail("GPU device was replaced during selection")
            candidate.extend(["--dev-bind", str(path), "__INSTALLER_PATH_DIR_DEV__/" + str(path.relative_to(dev_root))])
        command.extend(candidate)

    def apply_environment(self, environment: dict[str, str], *, qt_flags: str | None = None,
                          final: bool = True) -> None:
        for name in SELECTOR_NAMES:
            environment.pop(name, None)
        environment.update(self.selectors)
        diagnostics.record_gpu(self.vendor, self.pci, str(self.node), self.bindings, self.discovery)
        # QtWebEngine creates a separate Chromium command line. Bind its
        # allocator/GL and optional decoder to the same selected device too.
        if qt_flags is not None:
            environment["QTWEBENGINE_CHROMIUM_FLAGS"] = qt_flags
        elif "QTWEBENGINE_CHROMIUM_FLAGS" in environment:
            arguments = self.chromium_arguments([
                "QtWebEngineProcess", *shlex.split(environment["QTWEBENGINE_CHROMIUM_FLAGS"]),
            ])
            environment["QTWEBENGINE_CHROMIUM_FLAGS"] = shlex.join(arguments[1:])
        diagnostics.record_environment(environment, final=final)

    def chromium_arguments(self, arguments: list[str]) -> list[str]:
        """Bind GL and video selection to one GPU; preserve '--' operands."""
        result = []
        index = 0
        while index < len(arguments):
            argument = arguments[index]
            if argument == "--":
                result.extend(arguments[index:])
                break
            key, separator, _ = argument.partition("=")
            if key in {"--render-node-override", "-render-node-override",
                       "--hardware-video-device-path", "-hardware-video-device-path"}:
                if not separator:
                    if index + 1 >= len(arguments):
                        fail("GPU device override is missing its value")
                    if arguments[index + 1].startswith("-"):
                        fail("GPU device override has an invalid value")
                    index += 1
            else:
                result.append(argument)
            index += 1
        # All callers pass executable argv, including the Chromium shell
        # wrappers; the switch must precede any URL or '--' operands.
        return [result[0], "--render-node-override=" + str(self.node),
                "--hardware-video-device-path=" + str(self.node), *result[1:]]


def _unique_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate native GPU field")
        result[key] = value
    return result


def _device_numbers(name: str) -> tuple[int, int]:
    if match := re.fullmatch(r"dri/card(0|[1-9][0-9]{0,2})", name):
        minor = int(match[1])
        if minor < 64:
            return 226, minor
    if match := re.fullmatch(r"dri/renderD([1-9][0-9]{0,5})", name):
        minor = int(match[1])
        if minor >= 128:
            return 226, minor
    if name == "nvidiactl":
        return 195, 255
    if match := re.fullmatch(r"nvidia(0|[1-9][0-9]{0,2})", name):
        minor = int(match[1])
        if minor < 255:
            return 195, minor
    raise ValueError("invalid native GPU device name")


def _decode_selection(raw: bytes, mode: str, *, dev_root: Path = DEV_ROOT) -> Selection | None:
    """Validate the bounded fixed native data contract before publishing binds."""
    if len(raw) > MAX_GPU_PACKET or not raw:
        raise ValueError("invalid native GPU packet size")
    packet = json.loads(raw.decode("ascii"), object_pairs_hook=_unique_object)
    if packet is None:
        if mode != "launch":
            raise ValueError("explicit GPU selection is unavailable")
        return None
    if (type(packet) is not dict
            or set(packet) != {"version", "vendor", "pci", "node", "bindings", "discovery", "environment"}
            or type(packet["version"]) is not int or packet["version"] != 2
            or packet["vendor"] not in ("intel", "nvidia", "amd")
            or mode != "launch" and packet["vendor"] != mode
            or type(packet["pci"]) is not str or PCI.fullmatch(packet["pci"]) is None
            or type(packet["node"]) is not str or not packet["node"].startswith("dri/renderD")):
        raise ValueError("invalid native GPU selection identity")
    seen_names = set()
    seen_devices = set()

    def decode_rows(rows, bound):
        if type(rows) is not list or len(rows) > bound:
            raise ValueError("invalid native GPU device inventory")
        result = []
        for row in rows:
            if (type(row) is not dict or set(row) != {"name", "identity"}
                    or type(row["name"]) is not str or row["name"] in seen_names
                    or type(row["identity"]) is not list or len(row["identity"]) != 3):
                raise ValueError("invalid native GPU device record")
            name = row["name"]
            values = row["identity"]
            if any(type(value) is not str or re.fullmatch(r"0|[1-9][0-9]{0,19}", value) is None
                   for value in values):
                raise ValueError("invalid native GPU device metadata")
            identity = tuple(map(int, values))
            if (any(value > 2**64 - 1 for value in identity) or identity[2] in seen_devices
                    or identity[2] != os.makedev(*_device_numbers(name))):
                raise ValueError("inconsistent native GPU device metadata")
            seen_names.add(name)
            seen_devices.add(identity[2])
            result.append((dev_root / name, identity))
        return tuple(result)

    bindings = decode_rows(packet["bindings"], 3)
    discovery = decode_rows(packet["discovery"], 31)
    names = [str(path.relative_to(dev_root)) for path, _ in bindings]
    discovery_names = [str(path.relative_to(dev_root)) for path, _ in discovery]
    if (not names or names[0] != packet["node"] or _device_numbers(packet["node"])[0] != 226
            or any(not name.startswith("dri/") for name in discovery_names)
            or discovery_names != sorted(discovery_names)
            or sum(name.startswith("dri/card") for name in discovery_names) > 16
            or sum(name.startswith("dri/renderD") for name in discovery_names) > 15):
        raise ValueError("invalid native GPU inventory ordering")
    if packet["vendor"] == "nvidia":
        if len(names) != 3 or names[1] != "nvidiactl" or not re.fullmatch(r"nvidia[0-9]{1,3}", names[2]):
            raise ValueError("invalid NVIDIA control device inventory")
    elif len(names) != 1:
        raise ValueError("unexpected control devices for selected GPU")
    # The transport is a fixed root-owned executable, not an arbitrary
    # environment provider. Admit only the expected renderer selector shape
    # and tie its device and EGL identity to the checked inventory.
    selectors = packet["environment"]
    vendor = packet["vendor"]
    names = {"MOZ_DRM_DEVICE", "__EGL_VENDOR_LIBRARY_FILENAMES"}
    if vendor == "nvidia":
        names.update(("GBM_BACKEND", "NVD_BACKEND", "__GLX_VENDOR_LIBRARY_NAME", "__NV_PRIME_RENDER_OFFLOAD"))
    else:
        names.add("DRI_PRIME")
        if vendor == "intel":
            names.add("LIBVA_DRIVER_NAME")
    if (type(selectors) is not dict or set(selectors) != names
            or any(type(value) is not str or not value or len(value) > 4096
                   or any(ord(char) < 32 or ord(char) == 127 for char in value)
                   for value in selectors.values())
            or selectors["MOZ_DRM_DEVICE"] != str(dev_root / packet["node"])
            or selectors["__EGL_VENDOR_LIBRARY_FILENAMES"] != str(
                EGL_ROOT / ("10_nvidia.json" if vendor == "nvidia" else "50_mesa.json"))
            or (vendor != "nvidia" and selectors["DRI_PRIME"] !=
                "pci-" + packet["pci"].replace(":", "_").replace(".", "_"))
            or (vendor == "intel" and selectors["LIBVA_DRIVER_NAME"] != "iHD")
            or (vendor == "nvidia" and any(selectors[name] != value for name, value in (
                ("GBM_BACKEND", "nvidia-drm"), ("NVD_BACKEND", "direct"),
                ("__GLX_VENDOR_LIBRARY_NAME", "nvidia"), ("__NV_PRIME_RENDER_OFFLOAD", "1"))))):
        raise ValueError("invalid native GPU environment identity")
    return Selection(vendor, packet["pci"], dev_root / packet["node"], bindings,
                     tuple(selectors.items()), discovery)


def _native_request(arguments: list[str], packet: bytes | None = None) -> bytes:
    metadata = os.lstat(NATIVE_GPU_HELPER)
    owner = system_owner()
    if (not stat.S_ISREG(metadata.st_mode) or (metadata.st_uid, metadata.st_gid) != owner
            or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o755):
        raise ValueError("unsafe native GPU selection executable")
    source = {"stdin": subprocess.DEVNULL} if packet is None else {"input": packet}
    result = subprocess.run([NATIVE_GPU_HELPER, *arguments], cwd="/",
                            env=managed_subprocess_environment(), **source,
                            stdout=subprocess.PIPE, timeout=5, check=False)
    if result.returncode:
        raise ValueError("native GPU selection or argument preparation rejected")
    return result.stdout


def select(mode: str) -> Selection | None:
    """Discover the live GPU through the fixed native engine, never a fallback."""
    if mode not in {"launch", "intel", "nvidia"}:
        fail("unsupported native rendering mode")
    try:
        return _decode_selection(_native_request([mode]), mode)
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError) as exc:
        fail(f"native GPU identity is unavailable: {exc}")


def prepare_generic(kind: str, mode: str, arguments: list[str]) -> tuple[list[str], Selection | None, str]:
    """One native request selects hardware and constructs the vendor argv.

    Raw operands use a bounded NUL frame on private stdin/stdout rather than
    shell syntax, JSON Unicode coercion or a second process argument list.
    """
    try:
        if kind not in {"wayland", "electron"} or mode not in {"launch", "intel", "nvidia"}:
            raise ValueError("invalid native generic preparation scope")
        if not 1 <= len(arguments) <= 4096 or not os.path.isabs(arguments[0]):
            raise ValueError("invalid generic argument inventory")
        encoded = [os.fsencode(arg) for arg in arguments]
        if any(b"\0" in arg or len(arg) > 131071 for arg in encoded):
            raise ValueError("invalid generic argument")
        packet = b"\0".join(encoded) + b"\0"
        if len(packet) > 1024 * 1024:
            raise ValueError("oversized generic argument inventory")
        raw = _native_request(["--prepare-generic", kind, mode], packet)
        if not raw.endswith(b"\0") or len(raw) > 1024 * 1024 + 32768:
            raise ValueError("invalid native generic response size")
        fields = raw[:-1].split(b"\0")
        if not 4 <= len(fields) <= 4115 or fields[0] != b"LABWC_GENERIC_GPU_V1":
            raise ValueError("invalid native generic response framing")
        selection = _decode_selection(fields[1], mode)
        qt_flags = fields[2].decode("ascii")
        if not 1 <= len(qt_flags) <= 4096 or any(not 32 <= ord(ch) < 127 for ch in qt_flags):
            raise ValueError("invalid native Qt renderer flags")
        prepared = [os.fsdecode(arg) for arg in fields[3:]]
        if (prepared[0] != arguments[0] or any(len(arg) > 131071 for arg in fields[3:])
                or kind == "wayland" and prepared != arguments):
            raise ValueError("native generic executable or literal arguments changed")
        if selection is not None:
            node = str(selection.node)
            pair = f"--render-node-override={node} --hardware-video-device-path={node} "
            if not qt_flags.startswith(pair) or (kind == "electron" and prepared[1:3] != pair.split()):
                raise ValueError("native generic GPU identity differs from vendor arguments")
        return prepared, selection, qt_flags
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        # Never log vendor operands, environment values or pipe contents.
        fail("native generic GPU and vendor argument preparation unavailable")
