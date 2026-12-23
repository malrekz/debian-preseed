# Source-only historical parity oracle; not part of the installed package.
# Production generic requests use scripts/native/entrypoints/generic_prepare.nim.
"""Package-agnostic desktop launchers with user-manager owned lifetimes.

A separate transient service is used even when launched from a terminal. The
service is created by the host user manager, outside the compositor namespace. Native toolkit selection uses environment variables;
Chromium switches are passed only to Electron payloads.

This is lifecycle/resource ownership, not an application security boundary.
The same uid still controls its files, user manager and permitted IPC endpoints;
use an explicit AppArmor/bubblewrap policy (or a distinct uid/VM) for confinement.
"""
from __future__ import annotations

import argparse
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import tempfile
import uuid

from .recovery import assert_launch_allowed
from . import gpu, diagnostics
from .session import menu_action_wait_arguments, registered_desktop_id
from .profiles import APPS, INTEL_ACCELERATION_ENV, NVIDIA_ACCELERATION_ENV
from .runtime import (
    ANGLE_GL_ARGS, MANAGED_PATH,
    MANAGED_NATIVE_OPENGL_ENVIRONMENT, current_user_name,
    current_user_runtime_dir, current_user_runtime_socket, fail,
    require_root_owned_executable,
    require_primary_gpg,
    wayland_ozone_args,
)

GENERIC_WORKER = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-app-generic"
PUBLIC_LAUNCHER = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
CAPTURE_EXECUTABLES = frozenset({"__INSTALLER_PATH_DIR_USR__/bin/wireshark", "__INSTALLER_PATH_DIR_USR__/bin/tshark", "__INSTALLER_PATH_DIR_USR__/bin/dumpcap"})
WAYBAR_STATE_BUTTONS = frozenset({"cpu", "memory", "storage"})
WAYBAR_STATE_ID = re.compile(r"[0-9a-f]{32}\Z")
WAYBAR_STATE_HELPER = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state"
CONFIGURED_ENVIRONMENT_NAMES = "LABWC_CONFIGURED_ENVIRONMENT_NAMES"
CONFIGURED_SUPERVISOR_HELPER = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-configured-supervisor"
MAX_ENVIRONMENT_BYTES = 512 * 1024
MAX_ENVIRONMENT_ENTRIES = 256
MAX_ENVIRONMENT_ENTRY_BYTES = 128 * 1024 - 1
# Never let the user manager reintroduce X11, a different GPU or loader hooks.
# systemd's transient D-Bus API rejects duplicate UnsetEnvironment entries.
# GPU selectors overlap the general exclusions; retain each name exactly once.
UNSET_ENVIRONMENT = tuple(dict.fromkeys((
    "DISPLAY", "XAUTHORITY", "WAYLAND_SOCKET", "WLR_XWAYLAND", "XWAYLAND",
    "XWAYLAND_FORCE_SCALE", "XWAYLAND_NO_GLAMOR", "XWAYLAND_PATH", "XWAYLAND_RESTART_DELAY",
    "_XWAYLAND_GLOBAL_OUTPUT_SCALE", "GTK_THEME", "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH",
    "LD_ORIGIN_PATH", "LABWC_PID", "LABWC_MENU_ACTION_WAIT", "LABWC_SESSION_NESTED",
    "LABWC_NATIVE_APP_SESSION_UNIT", "LABWC_MANAGED_WAYLAND_COMPAT_SESSION_UNIT",
    "LABWC_MANAGED_APP_SESSION_UNIT", "SYSTEMD_BUS_ADDRESS", "SYSTEMD_UNIT_PATH",
    "DBUS_SYSTEM_BUS_ADDRESS", "PYTHONPATH", "PYTHONHOME", "PYTHONINSPECT", "PYTHONSTARTUP",
    "BASH_ENV", "ENV", "ELECTRON_RUN_AS_NODE",
    "GLIBC_TUNABLES", "GCONV_PATH", "LOCPATH", "LD_DEBUG", "LD_DEBUG_OUTPUT",
    "LD_PROFILE", "LD_PROFILE_OUTPUT", "LD_TRACE_LOADED_OBJECTS",
    "ELECTRON_NO_SANDBOX", "NODE_OPTIONS", "GBM_BACKEND", "DRI_PRIME",
    "LIBVA_DRIVER_NAME", "NVD_BACKEND", "__GLX_VENDOR_LIBRARY_NAME",
    "__NV_PRIME_RENDER_OFFLOAD", "__VK_LAYER_NV_optimus", "VK_ICD_FILENAMES",
    "VK_DRIVER_FILES", "MESA_LOADER_DRIVER_OVERRIDE", "LIBGL_ALWAYS_SOFTWARE",
    CONFIGURED_ENVIRONMENT_NAMES,
    *gpu.SELECTOR_NAMES,
)))
ELECTRON_UNSAFE_SWITCHES = {
    "--no-sandbox", "--no-zygote", "--single-process", "--disable-gpu-sandbox",
    "--disable-namespace-sandbox", "--disable-seccomp-filter-sandbox", "--disable-sandbox",
    "--in-process-gpu",
}
MANAGED_EXECUTABLE_ALIASES = {
    "chromium": ("__INSTALLER_PATH_DIR_USR__/lib/chromium/chromium",),
    "microsoft-edge": ("__INSTALLER_PATH_DIR_OPT__/microsoft/msedge/microsoft-edge",),
    "vivaldi": ("__INSTALLER_PATH_DIR_OPT__/vivaldi/vivaldi", "__INSTALLER_PATH_DIR_OPT__/vivaldi/vivaldi-bin"),
    "code": ("__INSTALLER_PATH_DIR_USR_SHARE__/code/code", "__INSTALLER_PATH_DIR_USR_SHARE__/code/bin/code"),
    "mullvad-browser": ("__INSTALLER_PATH_DIR_USR__/lib/mullvad-browser/start-mullvad-browser",),
    "tor-browser": (
        "__INSTALLER_PATH_DIR_OPT_TOR_BROWSER__/Browser/start-tor-browser",
        "__INSTALLER_PATH_DIR_OPT_TOR_BROWSER__/Browser/firefox",
        "__INSTALLER_PATH_DIR_OPT_TOR_BROWSER__/Browser/firefox.real",
    ),
    "spotify": ("__INSTALLER_PATH_DIR_USR_SHARE__/spotify/spotify",),
}


def electron_command(arguments: list[str], mode: str = "launch") -> list[str]:
    """Retain vendor arguments/field-code expansions, without policy overrides."""
    for argument in arguments[1:]:
        key = argument.split("=", 1)[0]
        # Chromium accepts a single '-' as well as '--'. A boolean switch is
        # present even when its supplied value is "false".
        if key.startswith("-") and not key.startswith("--"):
            key = "-" + key
        if key in ELECTRON_UNSAFE_SWITCHES:
            fail(f"Electron launcher refuses sandbox-disabling switch: {key}")
    # Do not pretend flags appended to a shell script become Electron switches.
    if Path(arguments[0]).name in {"sh", "bash", "dash", "zsh", "fish"}:
        fail("Electron desktop Exec must name the executable, not a shell -c script")
    from .runtime import NVIDIA_ANGLE_GL_ARGS, NVIDIA_VIDEO_ARGS
    gl_args = NVIDIA_ANGLE_GL_ARGS if mode == "nvidia" else ANGLE_GL_ARGS
    enforced = [
        *wayland_ozone_args(enable_features=("UseOzonePlatform", "WebRTCPipeWireCapturer")),
        *gl_args, "--enable-gpu-rasterization", "--disable-setuid-sandbox",
        *(NVIDIA_VIDEO_ARGS if mode == "nvidia" else ()),
    ]
    controlled = {item.split("=", 1)[0] for item in enforced}
    remaining = []
    extra_features: dict[str, list[str]] = {"--enable-features": [], "--disable-features": []}
    index = 1
    while index < len(arguments):
        argument = arguments[index]
        if argument == "--":
            remaining.extend(arguments[index:])
            break
        key, separator, value = argument.partition("=")
        if key.startswith("-") and not key.startswith("--"):
            key = "-" + key
        if key in controlled:
            if key in extra_features:
                if not separator and index + 1 < len(arguments):
                    index += 1
                    value = arguments[index]
                extra_features[key].extend(filter(None, value.split(",")))
            elif not separator and key in {"--ozone-platform", "--use-gl", "--use-angle", "--use-webgpu-adapter"}:
                if index + 1 >= len(arguments):
                    fail(f"Electron switch is missing its value: {key}")
                index += 1
        else:
            remaining.append(argument)
        index += 1
    for index, argument in enumerate(enforced):
        key, separator, value = argument.partition("=")
        if key in extra_features:
            features = [*value.split(","), *extra_features[key]]
            # The repository's Wayland/OpenGL policy wins over vendor Vulkan
            # toggles; unrelated vendor feature selections are retained.
            if key == "--enable-features":
                features = [f for f in features if "Vulkan" not in f and f != "WaylandWindowDecorations"]
            else:
                features = [f for f in features if f not in {"UseOzonePlatform", "WebRTCPipeWireCapturer"}]
            enforced[index] = key + "=" + ",".join(dict.fromkeys(features))
    return [arguments[0], *enforced, *remaining]


def unwrap_env(arguments: list[str], environment: dict[str, str]) -> list[str]:
    """Support the usual desktop 'env NAME=value command' without a shell."""
    if Path(arguments[0]).name != "env":
        return arguments
    remaining = arguments[1:]
    while remaining:
        item = remaining[0]
        if item == "--":
            return remaining[1:]
        if "=" not in item:
            if item.startswith("-"):
                fail("desktop env options are unsupported; use NAME=value assignments")
            return remaining
        name, value = item.split("=", 1)
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is None:
            fail("desktop env assignment has an invalid name")
        if name in UNSET_ENVIRONMENT or name.startswith(("LD_", "BASH_FUNC_", "VK_", "__VK_",
                                                         "LABWC_PAYLOAD_", "XWAYLAND_")):
            fail(f"desktop env assignment conflicts with launch isolation: {name}")
        if name in {"HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR", "DBUS_SESSION_BUS_ADDRESS",
                    "WAYLAND_DISPLAY", "XDG_SESSION_TYPE", "LABWC_SESSION_OWNER", "LABWC_SESSION_APP"}:
            fail(f"desktop env assignment cannot replace the account identity: {name}")
        environment[name] = value
        remaining = remaining[1:]
    return []


def validated_labwc_pid() -> str | None:
    value = os.environ.get("LABWC_PID", "")
    if value and (not re.fullmatch(r"[1-9][0-9]{0,9}", value)
                  or int(value) > 2_147_483_647):
        fail("invalid LABWC_PID in the compositor session environment")
    return value or None


_GENERIC_ENVIRONMENT_OPTIONAL = frozenset({
    "LANG", "LANGUAGE", "TZ", "TERM", "COLORTERM", "XDG_ACTIVATION_TOKEN",
    "QT_QPA_PLATFORMTHEME", "LABWC_WAYBAR_STATE_BUTTON", "LABWC_WAYBAR_ACTION_ID",
    "LABWC_TERMINAL_TITLE",
})
_GENERIC_ENVIRONMENT_REQUIRED = frozenset({
    "PATH", "LANG", "HOME", "USER", "LOGNAME", "XDG_RUNTIME_DIR", "WAYLAND_DISPLAY",
    "DBUS_SESSION_BUS_ADDRESS", "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME",
    "XDG_STATE_HOME", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP", "XDG_SESSION_DESKTOP",
    "LABWC_SESSION_OWNER", "SDL_VIDEODRIVER", "SDL_VIDEO_DRIVER", "CLUTTER_BACKEND",
    "ELECTRON_OZONE_PLATFORM_HINT",
})


def _generic_locale(name: str) -> bool:
    return re.fullmatch(r"LC_[A-Za-z0-9_]{1,125}", name) is not None


def accept_generic_environment(raw: bytes) -> dict[str, str]:
    """Decode the native owner's byte-preserving, closed session packet."""
    prefix = b"LABWC_GENERIC_ENVIRONMENT_V1\0"
    if (not raw.startswith(prefix) or not raw.endswith(b"\0")
            or len(raw) > MAX_ENVIRONMENT_BYTES):
        fail("invalid native generic environment packet")
    records = raw[len(prefix):-1].split(b"\0")
    if len(records) > MAX_ENVIRONMENT_ENTRIES:
        fail("oversized native generic environment packet")
    environment = {}
    for record in records:
        name, separator, value = record.partition(b"=")
        try:
            key = name.decode("ascii")
        except UnicodeError:
            fail("invalid native generic environment name")
        if (not separator or len(record) > MAX_ENVIRONMENT_ENTRY_BYTES or key in environment
                or (key not in _GENERIC_ENVIRONMENT_REQUIRED
                    and key not in _GENERIC_ENVIRONMENT_OPTIONAL and not _generic_locale(key))):
            fail("invalid native generic environment record")
        environment[key] = os.fsdecode(value)
    if (not _GENERIC_ENVIRONMENT_REQUIRED <= environment.keys()
            or environment["PATH"] != MANAGED_PATH
            or environment["USER"] != environment["LOGNAME"]
            or not environment["USER"] or not environment["HOME"]
            or not environment["XDG_RUNTIME_DIR"] or not environment["DBUS_SESSION_BUS_ADDRESS"]
            or not environment["WAYLAND_DISPLAY"]
            or environment["XDG_SESSION_TYPE"] != "wayland"
            or environment["LABWC_SESSION_OWNER"] != "desktop"):
        fail("incomplete native generic environment packet")
    return environment


def prepare_generic_launch(kind: str, requested: str, desktop_id: str = "") -> tuple[dict[str, str], str]:
    # The existing confined native discovery owner performs all account,
    # runtime and display admission and constructs the generic environment.
    # This transitional launcher decodes the packet without re-probing NSS,
    # socket metadata or the user manager, and applies the existing GPU policy.
    helper = require_root_owned_executable(
        "native session discovery", "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-discover")
    inputs = {"PATH": MANAGED_PATH}
    for name, value in os.environ.items():
        if (name in _GENERIC_ENVIRONMENT_OPTIONAL or _generic_locale(name)
                or name in {"DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY"}):
            inputs[name] = value
    try:
        outcome = subprocess.run(
            [helper, "--prepare-generic", kind, requested, *([desktop_id] if desktop_id else [])], env=inputs, cwd="/",
            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            stderr=subprocess.DEVNULL, timeout=7, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        fail("native generic session preparation unavailable")
    if outcome.returncode:
        fail("native generic session preparation rejected")
    prefix = b"LABWC_GENERIC_LAUNCH_V1\0"
    if not outcome.stdout.startswith(prefix) or len(outcome.stdout) > MAX_ENVIRONMENT_BYTES + 64:
        fail("invalid native generic launch packet")
    raw_mode, separator, packet = outcome.stdout[len(prefix):].partition(b"\0")
    if not separator or raw_mode not in (b"launch", b"intel", b"nvidia", b"temporary"):
        fail("invalid native generic launch mode")
    mode = raw_mode.decode("ascii")
    if ((requested == "auto" and mode == "temporary")
            or (requested != "auto" and mode != requested)):
        fail("native generic launch mode does not match request")
    environment = accept_generic_environment(packet)
    environment.update(MANAGED_NATIVE_OPENGL_ENVIRONMENT)
    return environment, mode


def managed_network_command(mode: str, arguments: list[str], *, kind: str = "wayland",
                            requested_mode: str | None = None) -> list[str] | None:
    """Keep generic desktop entries for known clients on the reviewed policy.

    Match installed executable paths, never desktop names or user data. This
    covers package updates and URI handlers before launcher synchronization.
    """
    executable = os.path.realpath(arguments[0])
    matches: list[str] = []
    for name, policy in APPS.items():
        paths = (policy["exec"], *policy.get("exec_candidates", ()),
                 *MANAGED_EXECUTABLE_ALIASES.get(name, ()))
        if name == "qbittorrent":
            paths = (*paths, "__INSTALLER_PATH_DIR_USR__/bin/qbittorrent")
        if not any(executable == os.path.realpath(path) for path in dict.fromkeys(paths)):
            continue
        matches.append(name)
    if len(matches) > 1:
        fail("ambiguous registered managed executable")
    if matches:
        # Even old vendor entries and temporary requests enter the common
        # desktop policy. Do not select a registered app's default GPU from
        # the generic wrapper or bypass the dedicated capture/torrent owner.
        selection = mode if requested_mode is None else requested_mode
        action = {"auto": "Default", "launch": "Launch", "intel": "IntelAccelerated",
                  "nvidia": "NvidiaAccelerated", "temporary": "TemporaryProfile"}.get(selection)
        if action is None:
            fail("invalid registered managed launch mode")
        return ["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app", registered_desktop_id(matches[0]),
                "--action=" + action, "--", *arguments[1:]]
    if mode == "temporary":
        return None
    # Keep the existing host administration/recovery entrypoints usable even
    # while an administrator is repairing a malformed network policy file.
    if any(executable == os.path.realpath(path) for path in (
            "__INSTALLER_PATH_DIR_USR__/bin/foot", "__INSTALLER_PATH_DIR_USR__/bin/footclient", "__INSTALLER_PATH_DIR_USR__/bin/kitty", "__INSTALLER_PATH_DIR_USR__/bin/terminal-emulator",
            *CAPTURE_EXECUTABLES,
            "__INSTALLER_PATH_DIR_USR__/bin/thunar", "__INSTALLER_PATH_DIR_USR__/bin/Thunar", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal",
            "__INSTALLER_PATH_DIR_USR__/bin/labwc-tweaks", "__INSTALLER_PATH_DIR_USR__/bin/qt6ct",
            "__INSTALLER_PATH_DIR_USR__/bin/timeshift-launcher", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/mullvad-vpn", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/waypaper",
            "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-desktop-appearance", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-remote-desktop",
            "__INSTALLER_PATH_DIR_OPT__/Mullvad VPN/mullvad-vpn", "__INSTALLER_PATH_DIR_OPT__/Mullvad VPN/mullvad-gui")):
        return None
    from .network_client import configured_executable_application
    name = configured_executable_application(executable)
    if name is not None:
        return [CONFIGURED_SUPERVISOR_HELPER, kind, mode, name, "--", *arguments]
    return None


def run_temporary_generic(arguments: list[str], environment: dict[str, str],
                          selected_gpu: gpu.Selection | None) -> int:
    """Launch an arbitrary desktop Exec in a disposable bwrap profile.

    This path intentionally keeps the host network namespace and omits the
    veth/proxy worker. Only the profile state is ephemeral, with tmpfs HOME,
    XDG roots and /tmp. The effective desktop Exec remains an argv list.
    """
    uid = os.getuid()
    gid = os.getgid()
    runtime = current_user_runtime_dir()
    display = environment.get("WAYLAND_DISPLAY", "wayland-0")
    if not re.fullmatch(r"[A-Za-z0-9._-]+", display):
        fail("invalid temporary profile Wayland display")
    wayland = current_user_runtime_socket("temporary profile Wayland socket", display)
    bus = Path(runtime) / "bus"
    if not bus.is_socket() or bus.is_symlink() or bus.stat().st_uid != uid:
        fail("temporary profile session bus is unavailable or unsafe")
    bwrap = require_root_owned_executable("bubblewrap", "__INSTALLER_PATH_DIR_USR__/bin/bwrap")
    home = "/home/user"
    sandbox_runtime = f"/run/user/{uid}"
    env = dict(environment)
    env.update({
        "HOME": home,
        "USER": current_user_name(),
        "LOGNAME": current_user_name(),
        "XDG_RUNTIME_DIR": sandbox_runtime,
        "XDG_CONFIG_HOME": f"{home}/.config",
        "XDG_CACHE_HOME": f"{home}/.cache",
        "XDG_DATA_HOME": f"{home}/.local/share",
        "XDG_STATE_HOME": f"{home}/.local/state",
        "TMPDIR": f"{home}/.tmp",
        "DBUS_SESSION_BUS_ADDRESS": f"unix:path={sandbox_runtime}/bus",
    })
    command = [
        bwrap, "--die-with-parent", "--new-session", "--unshare-user", "--unshare-pid",
        "--unshare-ipc", "--unshare-uts", "--uid", str(uid), "--gid", str(gid),
        "--ro-bind", "/", "/", "--proc", "/proc", "--dev", "/dev",
        "--tmpfs", "/home", "--dir", home, "--chmod", "0700", home,
        "--tmpfs", "/tmp", "--tmpfs", sandbox_runtime,
        "--bind", wayland, f"{sandbox_runtime}/{display}",
        "--bind", str(bus), f"{sandbox_runtime}/bus",
        "--chdir", home, "--cap-drop", "ALL", "--clearenv",
    ]
    if selected_gpu is not None:
        selected_gpu.add_binds(command)
    for name, value in sorted(env.items()):
        if "\x00" in name or "\x00" in value or "\n" in value or "\r" in value:
            fail("temporary profile environment contains an invalid value")
        command.extend(("--setenv", name, value))
    command.extend(("--", *arguments))
    return os.spawnvpe(os.P_WAIT, command[0], command, env)


WAYBAR_HANDOFF = ("LABWC_WAYBAR_STATE_BUTTON", "LABWC_WAYBAR_ACTION_ID", "LABWC_TERMINAL_TITLE")


def waybar_terminal_matches(arguments: list[str], environment: dict[str, str]) -> bool:
    """Historical oracle for the native one-shot terminal handoff."""
    if not arguments or arguments[0] not in {
        "__INSTALLER_PATH_DIR_USR__/bin/foot", "__INSTALLER_PATH_DIR_USR__/bin/kitty",
        "__INSTALLER_PATH_DIR_USR__/bin/terminal-emulator",
    }:
        return False
    button = environment.get("LABWC_WAYBAR_STATE_BUTTON", "")
    identity = environment.get("LABWC_WAYBAR_ACTION_ID", "")
    home = environment.get("HOME", "")
    if (button not in {"cpu", "memory", "storage"} or not WAYBAR_STATE_ID.fullmatch(identity)
            or not home.startswith("/") or len(home) > 4096
            or any(part in {"", ".", ".."} for part in home.split("/")[1:])
            or any(ord(char) < 32 or ord(char) == 127 for char in home)):
        return False
    title = "Labwc-" + {"cpu": "CPU", "memory": "Memory", "storage": "Storage"}[button] + "-" + identity[:8]
    if environment.get("LABWC_TERMINAL_TITLE") != title:
        return False
    expected = [arguments[0], "--title", title]
    if arguments[0] != "__INSTALLER_PATH_DIR_USR__/bin/kitty":
        expected.append("-e")
    if button == "storage":
        expected.extend(["__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-system-action", "--run", "storage-overview"])
    else:
        expected.extend(["__INSTALLER_PATH_DIR_USR_BIN__/env",
                         "XDG_CONFIG_HOME=" + home + "/.config/btop/profiles/" + button, "btop"])
    return arguments == expected


def foot_window_close_is_expected(arguments: list[str], environment: dict[str, str]) -> bool:
    """Limit Foot's PTY-HUP close status to reviewed invocations."""
    foot = "__INSTALLER_PATH_DIR_USR__/bin/foot"
    if arguments in ([foot], [foot, "-e", "btop"],
                     [foot, "-e", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/nmtui"]):
        return True
    return bool(arguments and arguments[0] == foot and waybar_terminal_matches(arguments, environment))


def prepare_generic_transient(kind: str, arguments: list[str], environment: dict[str, str],
                              application_arguments: list[str] | None):
    """Historical complete environment recipe for isolated parity regressions."""
    assert_launch_allowed()
    if kind == "wayland" and arguments[0] == "__INSTALLER_PATH_DIR_USR__/bin/labwc-tweaks":
        labwc_pid = validated_labwc_pid()
        if labwc_pid is not None:
            # labwc-tweaks uses the compositor-owned PID for its fixed
            # `labwc -r` reload.  Propagate it only to this reviewed control
            # surface; ordinary desktop clients never receive a signal target.
            environment["LABWC_PID"] = labwc_pid
    is_thunar = kind == "wayland" and arguments[0] in {"__INSTALLER_PATH_DIR_USR__/bin/thunar", "__INSTALLER_PATH_DIR_USR__/bin/Thunar"}
    if is_thunar:
        # GTK 3's GDK GL path can repaint a Thunar window erratically on this
        # desktop. Keep the diagnostic workaround local to the file manager.
        environment["GDK_DEBUG"] = "nogl"
        # Route native device unmount/eject through the ordered drive worker.
        # The managed monitor delegates inventory and mount dialogs to GVfs.
        environment["GIO_USE_VFS"] = "gvfs"
        environment["GIO_USE_VOLUME_MONITOR"] = "GProxyVolumeMonitorLabwc"
    # Native GTK settings own color mode, including labwc-tweaks.
    # The package's argument-free footclient entry has no server readiness
    # dependency; a transient unit can outrun foot-server and lose the launch.
    # Use the already managed standalone Foot path for this exact invocation.
    if kind == "wayland" and arguments == ["__INSTALLER_PATH_DIR_USR__/bin/footclient"]:
        arguments = ["__INSTALLER_PATH_DIR_USR__/bin/foot"]
    environment["LABWC_SESSION_APP"] = "1"
    application = arguments if application_arguments is None else application_arguments
    is_focuswriter = kind == "wayland" and application[0] == "__INSTALLER_PATH_DIR_USR__/bin/focuswriter"
    if is_focuswriter:
        # Qt's native single-instance socket and lock must survive a second
        # launcher's private /tmp. The user manager creates this shared 0700
        # directory; no wrapper creates or repairs paths in the user's home.
        environment["TMPDIR"] = f"__INSTALLER_PATH_DIR_RUN_USER__/{os.getuid()}/labwc-focuswriter-tmp"
    if arguments[0] == CONFIGURED_SUPERVISOR_HELPER:
        # The dispatcher consumes Waybar's one-shot fields; do not list
        # environment names that will intentionally be absent in the service.
        names = sorted(name for name in environment
                       if name != CONFIGURED_ENVIRONMENT_NAMES and name not in WAYBAR_HANDOFF)
        if not 1 <= len(names) <= 128 or len(" ".join(names)) > 8192:
            fail("oversized configured application environment names")
        environment[CONFIGURED_ENVIRONMENT_NAMES] = " ".join(names)
    label = re.sub(r"[^A-Za-z0-9_-]", "-", Path(application[0]).name)[:48] or "app"
    # Desktop Appearance is an administrative workflow rather than a normal
    # application. Give it a short, stable namespace while preserving the
    # family prefixes used by hardware-tuning and lifecycle drop-ins for all
    # ordinary managed applications.
    is_appearance = kind == "wayland" and arguments[0] == "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-desktop-appearance"
    if is_appearance:
        unit = f"labwc-desktop-appearance-{uuid.uuid4().hex}.service"
    else:
        unit = f"labwc-{kind}-{label}-{uuid.uuid4().hex}.service"
    diagnostics.register_unit(unit, application[0])
    diagnostics.record_environment(environment)
    return arguments, application, unit, label, is_thunar, is_focuswriter, is_appearance


def native_transient_dispatch_argv(dispatcher: str, kind: str, mode: str,
                                   arguments: list[str], environment: dict[str, str],
                                   *, application_arguments: list[str] | None = None,
                                   desktop_id: str = "", requested: str = "auto") -> list[str]:
    # The dispatcher now allocates its own unit identity and publishes its
    # final diagnostics. Pass the original executable for delegated labels.
    if kind == "wayland" and arguments[0] == "__INSTALLER_PATH_DIR_USR__/bin/labwc-tweaks":
        labwc_pid = validated_labwc_pid()
        if labwc_pid is not None:
            environment["LABWC_PID"] = labwc_pid
    application = arguments if application_arguments is None else application_arguments
    return [dispatcher, "--dispatch-generic", kind, mode,
            "--wait" if menu_action_wait_arguments() else "--detach",
            application[0], desktop_id, requested, "--", *arguments]


def transient_argv(kind: str, mode: str, arguments: list[str], environment: dict[str, str],
                   *, application_arguments: list[str] | None = None) -> list[str]:
    """Historical pure recipe retained for isolated parity regressions only."""
    arguments, application, unit, label, is_thunar, is_focuswriter, is_appearance = prepare_generic_transient(
        kind, arguments, environment, application_arguments)
    is_capture = kind == "wayland" and arguments[0] in CAPTURE_EXECUTABLES
    # These canonical administration launchers need host UID semantics.
    # User-manager filesystem/IPC namespaces implicitly enable PrivateUsers:
    # pkexec cannot become host root and Mullvad sees its root-owned daemon
    # socket as owned by nobody. Waypaper's post-command also validates the
    # root-owned ancestors of the user's wallpaper state; the user namespace
    # maps those ancestors to nobody and rejects every selection. Thunar needs
    # the host mount view and UID semantics for GVfs/UDisks removable-drive
    # controls and for mount/unmount changes to reach its Devices sidebar.
    # These apps retain their AppArmor profiles and session lifetime properties.
    # dumpcap's package capabilities belong to the initial user namespace.
    # PrivateTmp/ProtectSystem in a user unit implicitly create PrivateUsers,
    # where those capabilities cannot authorize host-interface packet sockets.
    host_administration = is_capture or (kind == "wayland" and arguments[0] in {
        "__INSTALLER_PATH_DIR_USR__/bin/foot", "__INSTALLER_PATH_DIR_USR__/bin/kitty", "__INSTALLER_PATH_DIR_USR__/bin/terminal-emulator",
        "__INSTALLER_PATH_DIR_USR__/bin/thunar", "__INSTALLER_PATH_DIR_USR__/bin/Thunar",
        "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal",
        "__INSTALLER_PATH_DIR_USR__/bin/timeshift-launcher", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/mullvad-vpn",
        "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/waypaper",
        "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-desktop-appearance",
        # Labwc Tweaks edits the account's compositor configuration and
        # signals the already-running labwc process.  Keep it in the host
        # UID/PID/IPC view used by Desktop Appearance so writes and HUP reach
        # the real session instead of a transient namespace.
        "__INSTALLER_PATH_DIR_USR__/bin/labwc-tweaks",
        "__INSTALLER_PATH_DIR_USR__/bin/qt6ct",
    }) or (kind == "wayland" and arguments[:2] == [
        "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-remote-desktop", "_connect",
    ]) or (kind == "electron" and arguments[0] in {
        "__INSTALLER_PATH_DIR_OPT__/Mullvad VPN/mullvad-vpn", "__INSTALLER_PATH_DIR_OPT__/Mullvad VPN/mullvad-gui",
    })
    # FreeRDP's file clipboard uses the package's setuid fusermount3 helper.
    # The connection worker needs the host root UID mapping for that helper;
    # its restricted AppArmor child owns the only permitted FUSE mount.
    is_foot = kind == "wayland" and arguments[0] == "__INSTALLER_PATH_DIR_USR__/bin/foot"
    is_debug_view = (is_foot and len(arguments) == 5
                     and arguments[1:4] == ["-e", "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-debug-session", "view"]
                     and re.fullmatch(r"[0-9a-f]{24}", arguments[4]) is not None)
    is_edge = kind == "electron" and Path(arguments[0]).name in {
        "microsoft-edge", "microsoft-edge-stable",
    }
    is_terminal = kind == "wayland" and arguments[0] in {
        "__INSTALLER_PATH_DIR_USR__/bin/foot", "__INSTALLER_PATH_DIR_USR__/bin/kitty", "__INSTALLER_PATH_DIR_USR__/bin/terminal-emulator",
        "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal",
    }
    is_compositor_settings = kind == "wayland" and arguments[0] in {
        "__INSTALLER_PATH_DIR_USR__/bin/labwc-tweaks", "__INSTALLER_PATH_DIR_USR__/bin/qt6ct",
    }
    waybar_state_button = environment.get("LABWC_WAYBAR_STATE_BUTTON")
    waybar_state_id = environment.get("LABWC_WAYBAR_ACTION_ID")
    has_state_fields = waybar_state_button is not None or waybar_state_id is not None
    if has_state_fields and (
            waybar_state_button not in WAYBAR_STATE_BUTTONS
            or waybar_state_id is None
            or not WAYBAR_STATE_ID.fullmatch(waybar_state_id)):
        fail("invalid Waybar lifecycle state identity")
    has_waybar_state = kind == "wayland" and has_state_fields and waybar_terminal_matches(arguments, environment)
    state_part_of = "labwc-session.target waybar.service" if has_waybar_state else "labwc-session.target"
    return [
        "__INSTALLER_PATH_DIR_USR__/bin/systemd-run", "--user", "--quiet", "--collect",
        *menu_action_wait_arguments(),
        "--service-type=exec", "--expand-environment=no", "--slice=app.slice",
        f"--unit={unit}", f"--description=Labwc {kind} application: {label}",
        "--property=Requisite=labwc-session.target",
        "--property=After=labwc-session.target" + (
            " gvfs-daemon.service labwc-gvfs-volume-monitor.service thunar.service" if is_thunar else ""),
        "--property=PartOf=" + state_part_of,
        *(["--property=RuntimeDirectory=labwc-focuswriter-tmp",
           "--property=RuntimeDirectoryMode=0700",
           # A secondary instance exits immediately. It must not remove the
           # primary instance's socket, lock, or temporary document state.
           "--property=RuntimeDirectoryPreserve=yes"] if is_focuswriter else []),
        *(["--property=Wants=gvfs-daemon.service",
           # Wait for the package GApplication owner, not a competing transient
           # primary that could own org.xfce.FileManager in a short-lived cgroup.
           "--property=Requires=labwc-gvfs-volume-monitor.service thunar.service",
           "--property=PrivateMounts=no"] if is_thunar else []),
        *(["--property=PrivateNetwork=no", "--property=PrivateMounts=no"] if is_capture else []),
        # The capture supervisor waits for the application's main process and
        # preserves its exit status. When the supervisor exits, systemd starts
        # bounded cleanup of remaining descendants in the service cgroup.
        "--property=ExitType=main",
        f"--property=ConditionPathExists=!__INSTALLER_PATH_DIR_RUN_USER__/{os.getuid()}/labwc-session-closing",
        "--property=KillMode=" + ("mixed" if is_foot else "control-group"),
        # Bound preparation/exec failure without limiting application runtime.
        "--property=TimeoutStartSec=10s", "--property=TimeoutStopSec=20s",
        "--property=SendSIGKILL=yes", "--property=Restart=no", "--property=UMask=0077",
        # Do not force NNP/seccomp before package AppArmor -> bwrap
        # transitions. Electron and Bubblewrap set NNP inside their sandboxes.
        "--property=StandardInput=null", "--property=StandardOutput=null",
        "--property=StandardError=null",
        f"--property=SyslogIdentifier=labwc-{label}",
        "--property=LimitCORE=0", "--property=NoNewPrivileges=no",
        # Signal the supervisor first; it forwards the signal to Foot so Foot
        # can close/reap its PTY client. systemd owns final cgroup cleanup.
        # Accept the observed PTY-HUP close only for the existing default
        # forms or the identity-bound fixed CPU/memory/storage invocation.
        # Other commands/options and Foot internal errors (230) stay errors.
        *(["--property=SuccessExitStatus=1"] if is_foot and
          foot_window_close_is_expected(arguments, environment) else []),
        # The managed Edge client returns 1 when its browser process closes as
        # the session target is stopped. Accept it only for this transient
        # browser family; other launch failures remain failures.
        *(["--property=SuccessExitStatus=1"] if is_edge else []),
        # The diagnostics terminal is a deliberately detached view of an
        # already collected session. Foot reports its close as status 2 in
        # this exact command shape; ordinary shells, applications and malformed
        # debug arguments retain their real failure status.
        *(["--property=SuccessExitStatus=2"] if is_debug_view else []),
        # Fuzzel uses status 3 for an intentional close of the appearance
        # workflow. Keep that user dismissal out of the failed-unit state while
        # preserving real nonzero failures.
        *(["--property=SuccessExitStatus=3"] if is_appearance else []),
        # Preserve the main process status. Record the actual failure after the
        # transient unit exits, including exec/namespace and Foot/parser errors.
        *(["--property=ExecStopPost=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-terminal-result"] if is_foot else []),
        *(["--property=PrivatePIDs=no", "--property=PrivateUsers=no"] if host_administration else [
            "--property=PrivateTmp=yes", "--property=PrivateIPC=yes",
            "--property=ProtectSystem=full",
        ]),
        *([
            "--property=ExecStartPre=" + WAYBAR_STATE_HELPER + " start "
            + waybar_state_button + " " + waybar_state_id,
            "--property=ExecStopPost=" + WAYBAR_STATE_HELPER + " cleanup "
            + waybar_state_button + " " + waybar_state_id,
        ] if has_waybar_state else []),
        *(["--property=PrivateIPC=no"] if is_compositor_settings else []),
        *(["--property=ProtectProc=default", "--property=ProcSubset=all"] if is_terminal else []),
        "--property=UnsetEnvironment=" + " ".join(name for name in dict.fromkeys(
            (*UNSET_ENVIRONMENT, *sorted(diagnostics.DIAGNOSTIC_NAMES), *WAYBAR_HANDOFF))
            if name not in environment or name in WAYBAR_HANDOFF),
        f"--working-directory={os.getcwd()}",
        # Passing only names keeps tokens and other values out of argv.
        *(f"--setenv={name}" for name in sorted(environment) if name not in WAYBAR_HANDOFF),
        "--", "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/rsyslog-app-run", f"labwc-{label}", "--", *arguments,
    ]


def main(kind: str, argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="labwc-app-generic (private)")
    parser.add_argument("mode", choices=("auto", "launch", "intel", "nvidia", "temporary"))
    parser.add_argument("command", nargs=argparse.REMAINDER)
    options = parser.parse_args(argv)
    arguments = options.command
    desktop_id = ""
    if len(arguments) >= 2 and arguments[1] == "--":
        desktop_id = arguments[0]
        arguments = arguments[2:]
    elif arguments[:1] == ["--"]:
        arguments = arguments[1:]
    if not arguments or os.geteuid() == 0:
        parser.error("a desktop-user command is required; root launches are forbidden")
    if options.mode != "temporary":
        fail("ordinary generic applications require native preparation")
    environment, mode = prepare_generic_launch(kind, options.mode, desktop_id)
    if mode != "temporary":
        fail("temporary-profile preparation mode mismatch")
    # The native owner resolves the mode from trusted defaults while it
    # rebuilds the account/session environment. Reapply the closed diagnostic
    # context before the remaining vendor argument and GPU preparation.
    diagnostics.apply(environment)
    gpu_mode = "intel" if mode == "temporary" else mode
    arguments = unwrap_env(arguments, environment)
    if not arguments:
        fail("desktop entry has no executable after env assignments")
    executable = shutil.which(arguments[0], path=environment["PATH"])
    if executable is None:
        fail(f"desktop executable is unavailable: {arguments[0]}")
    # which() preserves a supplied relative path. Anchor it before handing
    # off to the manager; preserve symlink/.. traversal and argv[0] spelling.
    if not os.path.isabs(executable):
        executable = os.path.join(os.getcwd(), executable)
    if os.path.realpath(executable) in {GENERIC_WORKER, PUBLIC_LAUNCHER}:
        fail("recursive desktop wrapper command")
    arguments[0] = executable
    environment.update(MANAGED_NATIVE_OPENGL_ENVIRONMENT)
    if mode == "temporary" and Path(executable).name == "pavucontrol":
        # GTK's GL renderer has no usable EGL configuration on this managed
        # Wayland stack. Pavucontrol is a control panel, so Cairo preserves
        # its UI without adding a GPU dependency or changing other clients.
        environment["GSK_RENDERER"] = "cairo"
        environment["GDK_DISABLE"] = "vulkan,gl,egl"
    # A vendor env prefix cannot replace the requested closed debug profile.
    diagnostics.apply(environment)
    environment.update(INTEL_ACCELERATION_ENV if gpu_mode == "intel" else NVIDIA_ACCELERATION_ENV if gpu_mode == "nvidia" else {})
    # The native worker routes registered executables before reaching this
    # backend. Recheck classification so a changed package/policy cannot turn
    # a named application into a generic temporary profile.
    if managed_network_command(mode, arguments, kind=kind, requested_mode=options.mode) is not None:
        fail("temporary profile requires an unregistered generic executable")
    arguments, selected_gpu, qt_flags = gpu.prepare_generic(kind, gpu_mode, arguments)
    if selected_gpu is not None:
        selected_gpu.apply_environment(environment, qt_flags=qt_flags)
    else:
        environment["QTWEBENGINE_CHROMIUM_FLAGS"] = qt_flags
    if executable not in {
        "__INSTALLER_PATH_DIR_USR__/bin/foot", "__INSTALLER_PATH_DIR_USR__/bin/footclient", "__INSTALLER_PATH_DIR_USR__/bin/kitty", "__INSTALLER_PATH_DIR_USR__/bin/terminal-emulator",
        "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-terminal", "__INSTALLER_PATH_DIR_USR__/bin/kleopatra",
        "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/scrcpy", "__INSTALLER_PATH_DIR_USR__/bin/kwalletmanager6", "__INSTALLER_PATH_DIR_USR__/bin/pinentry-qt",
        "__INSTALLER_PATH_DIR_USR__/bin/labwc-tweaks", "__INSTALLER_PATH_DIR_USR__/bin/qt6ct", "__INSTALLER_PATH_DIR_USR__/bin/pavucontrol",
        "__INSTALLER_PATH_DIR_USR__/bin/wdisplays", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/waypaper",
        "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-desktop-appearance", "__INSTALLER_PATH_DIR_USR__/bin/timeshift-launcher",
    }:
        require_primary_gpg()
    return run_temporary_generic(arguments, environment, selected_gpu)
