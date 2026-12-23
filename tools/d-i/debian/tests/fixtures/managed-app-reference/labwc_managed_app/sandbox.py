"""Stable Bubblewrap orchestration facade for managed applications."""

from __future__ import annotations

import fcntl
import json
import os
import pathlib
import stat
import subprocess
import sys

from . import mounts
from . import network_namespace
from .browsers import BROWSER_PROFILES
from .commands import build_argv, normalize_managed_arguments, resolved_executable, validate_managed_arguments
from .environment import (
    build_environment,
    resolve_home_relative_path,
)
from .profiles import (
    APPS,
    BROWSER_PROXY_POLICIES,
    PERSISTENT_SANDBOX_CONFIG,
    WAYLAND_COMPAT_APPS,
    WAYLAND_COMPAT_RUNTIME_ROOT,
)
from .runtime import (
    ANGLE_GL_ARGS,
    MANAGED_NATIVE_OPENGL_ENVIRONMENT,
    current_user_home,
    current_user_name,
    current_user_runtime_dir,
    current_user_runtime_socket,
    fail,
    managed_subprocess_environment,
    require_root_owned_executable,
    validate_absolute_path,
    validate_runtime_entry_name,
    wayland_ozone_args,
)

BWRAP_INFO_MAX_BYTES = network_namespace.BWRAP_INFO_MAX_BYTES
BWRAP_NETWORK_SETUP_TIMEOUT_SECONDS = network_namespace.BWRAP_NETWORK_SETUP_TIMEOUT_SECONDS
PRIVATE_TEMPORARY_DIRECTORIES = mounts.PRIVATE_TEMPORARY_DIRECTORIES
PRIVATE_X11_SOCKET_DIRECTORY = "__INSTALLER_PATH_DIR_TMP__/.X11-unix"
PRIVATE_XWAYLAND_BINARY = (
    f"{WAYLAND_COMPAT_RUNTIME_ROOT}__INSTALLER_PATH_DIR_USR__/bin/Xwayland"
)
PRIVATE_XWAYLAND_LIBRARY_DIRECTORY = (
    f"{WAYLAND_COMPAT_RUNTIME_ROOT}__INSTALLER_PATH_DIR_USR__/lib/x86_64-linux-gnu"
)
PRIVATE_XKBCOMP_SOURCE = f"{WAYLAND_COMPAT_RUNTIME_ROOT}__INSTALLER_PATH_DIR_USR__/bin/xkbcomp"
PRIVATE_XKBCOMP_OVERLAY_DIRECTORY = (
    f"{WAYLAND_COMPAT_RUNTIME_ROOT}__INSTALLER_PATH_DIR_USR__/lib/xkbcomp-overlay"
)
PRIVATE_XKBCOMP_DESTINATION = "__INSTALLER_PATH_DIR_USR__/bin/xkbcomp"
COMPATIBILITY_URI_OPENER = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-compat-open-uri"
COMPATIBILITY_URI_OPENER_DESTINATIONS = (
    "__INSTALLER_PATH_DIR_USR__/bin/xdg-open", "/bin/xdg-open", "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/xdg-open",
)
OUTER_WAYLAND_DISPLAY_ENVIRONMENT = (
    "LABWC_MANAGED_OUTER_WAYLAND_DISPLAY"
)


def _close_file_descriptor(file_descriptor: int | None) -> None:
    network_namespace.close_file_descriptor(file_descriptor)


run_native_named_sandbox = network_namespace.run_native_named_sandbox


add_dir_chain = mounts.add_dir_chain
add_private_tmpfs_mounts = mounts.add_private_tmpfs_mounts
add_optional_bind = mounts.add_optional_bind
add_gpu_device_binds = mounts.add_gpu_device_binds
validate_no_host_audio_device_binds = mounts.validate_no_host_audio_device_binds
validate_no_host_display_device_binds = mounts.validate_no_host_display_device_binds
validate_pure_privacy_device_isolation = mounts.validate_pure_privacy_device_isolation
resolve_home_relative_file = mounts.resolve_home_relative_file
resolve_optional_home_relative_directory = mounts.resolve_optional_home_relative_directory
add_home_directory_binds = mounts.add_home_directory_binds
add_optional_home_file_binds = mounts.add_optional_home_file_binds
add_absolute_directory_binds = mounts.add_absolute_directory_binds
add_absolute_directory_bind_pairs = mounts.add_absolute_directory_bind_pairs


def add_persistent_directory_binds(
    command: list[str],
    home_dir: str,
    path_pairs: tuple[tuple[str, str], ...],
) -> None:
    for source_relative, destination_relative in path_pairs:
        source_path = persistent_app_directory(home_dir, source_relative)
        destination_path = resolve_home_relative_path(
            home_dir,
            destination_relative,
        )
        add_dir_chain(command, destination_path)
        command.extend(["--bind", source_path, destination_path])


def filtered_resolv_conf() -> str:
    lines: list[str] = []
    try:
        with open("__INSTALLER_PATH_DIR_ETC__/resolv.conf", encoding="utf-8") as handle:
            for raw_line in handle:
                line = raw_line.strip()
                if not line or line.startswith("#"):
                    continue
                if line.startswith("nameserver ") or line.startswith("options "):
                    lines.append(line)
    except OSError:
        pass
    if not lines:
        # Keep fallback resolution inside the host resolver policy. Public
        # upstream selection belongs to Stubby/systemd-resolved, not this
        # application helper.
        lines.append("nameserver 127.0.0.53")
    return "\n".join(lines) + "\n"


def veth_resolv_conf() -> str:
    from .network_client import resolver_configuration
    return resolver_configuration()


def create_veth_resolver_file(temp_root: str) -> str:
    validate_absolute_path("veth temporary root", temp_root)
    resolver_path = os.path.join(temp_root, "veth-resolv.conf")
    try:
        with open(resolver_path, "x", encoding="utf-8") as handle:
            handle.write(veth_resolv_conf())
        os.chmod(resolver_path, 0o600)
    except OSError as exc:
        fail(f"cannot create the private veth resolver policy: {exc}")
    return resolver_path


def reserve_outer_wayland_socket_name(
    command: list[str],
    temp_root: str,
    sandbox_runtime_dir: str,
    wayland_display: str,
) -> int:
    validate_absolute_path("Wayland socket reservation root", temp_root)
    validate_absolute_path("sandbox runtime directory", sandbox_runtime_dir)
    wayland_display = validate_runtime_entry_name(
        "outer Wayland socket",
        wayland_display,
    )
    reservation_path = os.path.join(temp_root, "outer-wayland-display.lock")
    sandbox_lock_path = os.path.join(
        sandbox_runtime_dir,
        f"{wayland_display}.lock",
    )
    open_flags = os.O_CREAT | os.O_EXCL | os.O_RDWR | os.O_CLOEXEC
    if hasattr(os, "O_NOFOLLOW"):
        open_flags |= os.O_NOFOLLOW
    reservation_fd: int | None = None
    try:
        reservation_fd = os.open(reservation_path, open_flags, 0o600)
        os.fchmod(reservation_fd, 0o600)
        fcntl.flock(reservation_fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError as exc:
        _close_file_descriptor(reservation_fd)
        fail(f"cannot reserve the outer Wayland socket name: {exc}")
    command.extend(["--bind", reservation_path, sandbox_lock_path])
    return reservation_fd


def pure_privacy_environment(app_name: str, mode: str = "launch") -> dict[str, str]:
    env = build_environment(app_name, mode)
    sandbox_home = "__INSTALLER_PATH_DIR_HOME__/user"
    sandbox_runtime = f"__INSTALLER_PATH_DIR_RUN_USER__/{os.getuid()}"
    env.update(
        {
            "USER": "user",
            "LOGNAME": "user",
            "HOME": sandbox_home,
            "LANG": "C.UTF-8",
            "LC_ALL": "C.UTF-8",
            "TZ": "UTC",
            "XDG_RUNTIME_DIR": sandbox_runtime,
            "XDG_CONFIG_HOME": f"{sandbox_home}/.config",
            "XDG_CACHE_HOME": f"{sandbox_home}/.cache",
            "XDG_DATA_HOME": f"{sandbox_home}/.local/share",
            "XDG_STATE_HOME": f"{sandbox_home}/.local/state",
            "TMPDIR": f"{sandbox_home}/.tmp",
        }
    )
    env.update(MANAGED_NATIVE_OPENGL_ENVIRONMENT)
    for name in tuple(env):
        if name.startswith(("VK_", "__VK_", "MESA_VK_")):
            env.pop(name)
    env.pop("COLORTERM", None)
    env.pop("DBUS_SYSTEM_BUS_ADDRESS", None)
    if app_name == "mullvad-browser":
        env["MOZ_WEBRENDER"] = "1"
        env["MOZ_WEBRENDER_SOFTWARE"] = "1"
        env["MOZ_CRASHREPORTER_DISABLE"] = "1"
    return env


def named_sandbox_arguments(app_name: str, mode: str, extra_args: list[str]) -> list[str]:
    """Resolve the approved executable and validate only the caller's argv.

    The native readiness gate constructs the managed prefix after the
    parent has acquired resources. Private Xwayland retains its own argv.
    """
    if app_name in WAYLAND_COMPAT_APPS:
        fail("private Xwayland cannot use the named native argument owner")
    arguments = normalize_managed_arguments(app_name, extra_args)
    validate_managed_arguments(mode, arguments, app_name=app_name)
    return [resolved_executable(app_name, mode), *arguments]


# Internal environment ABI: the application's approved loader values must
# not be consumed by the dynamic loader of the native gate itself.
_NATIVE_LOADER_NAMES = ("LD_PRELOAD", "LD_LIBRARY_PATH")
_NATIVE_LOADER_PREFIX = "LABWC_PAYLOAD_"


def native_payload_environment(env: dict[str, str]) -> dict[str, str]:
    """Defer only declared loader fields to the native exec boundary."""
    for name in env:
        if name.startswith(_NATIVE_LOADER_PREFIX):
            fail("reserved native payload environment field")
        if name.startswith("LD_") and name not in _NATIVE_LOADER_NAMES:
            fail("unsupported managed payload loader field")
    if not any(name in env for name in _NATIVE_LOADER_NAMES):
        return env
    result = env.copy()
    for name in _NATIVE_LOADER_NAMES:
        if name in result:
            result[_NATIVE_LOADER_PREFIX + name] = result.pop(name)
    return result


def native_unleased_command(app_name: str, mode: str, scope: str, payload: list[str]) -> list[str]:
    """Use the installed native executor; do not create a second lifecycle."""
    if scope not in {"direct", "temporary"}:
        fail("invalid unleased native dispatch scope")
    helper = require_root_owned_executable("native managed payload executor",
                                            network_namespace.STARTUP_GATE_HELPER)
    return [helper, "--" + scope, app_name, mode, *payload]


def selected_gpu_arguments(app_name: str, mode: str, argv: list[str], selected_gpu,
                           *, persistent: bool = False) -> tuple[list[str], int]:
    """Keep the original Ozone detection and bind a single verified GPU.

    Profile lists are already constructed by the legacy migration reference;
    inspect them without constructing the full managed vector again. The
    returned boundary follows only the selected pair, never user operands.
    """
    if selected_gpu is None:
        return argv, 1
    profile = APPS[app_name]
    managed = profile.get(mode + "_args", profile["args"])
    sandbox = PERSISTENT_SANDBOX_CONFIG.get(app_name, {}) if persistent else {}
    if any(argument.startswith("--ozone-platform=")
           for values in (managed, sandbox.get("config_args", ()),
                          sandbox.get("inner_sandbox_args", ()), argv)
           for argument in values):
        return selected_gpu.chromium_arguments(argv), 3
    return argv, 1


def pure_privacy_argv(app_name: str, extra_args: list[str]) -> list[str]:
    """Legacy differential reference; production uses the native argument owner."""
    app = APPS[app_name]
    executable = resolved_executable(app_name, "pure-privacy")
    extra_args = normalize_managed_arguments(app_name, extra_args)
    validate_managed_arguments("pure-privacy", extra_args, app_name=app_name)
    if app_name in BROWSER_PROFILES:
        argv = [
            executable,
            *wayland_ozone_args(
                enable_features=("UseOzonePlatform",),
                disable_features=(
                    "InterestGroupStorage",
                    "TopicsAPI",
                    "AcceleratedVideoDecoder",
                    "AcceleratedVideoDecodeLinuxGL",
                    "AcceleratedVideoEncoder",
                    *BROWSER_PROFILES[app_name]["privacy_disable_features"],
                ),
            ),
            "--ignore-gpu-blocklist",
            "--enable-gpu-rasterization",
            *ANGLE_GL_ARGS,
            "--disable-accelerated-2d-canvas",
            "--disable-accelerated-video-decode",
            "--disable-accelerated-video-encode",
            "--disable-background-networking",
            "--no-pings",
            "--no-default-browser-check",
            "--disable-crash-reporter",
            "--disable-breakpad",
            "--disable-sync",
        ]
        argv.extend(extra_args)
        return argv
    argv = [
        executable,
        *PERSISTENT_SANDBOX_CONFIG.get(app_name, {}).get("inner_sandbox_args", ()),
    ]
    argv.extend(app.get("privacy_args", app["args"]))
    argv.extend(extra_args)
    return argv


def bwrap_command(app_name: str, bwrap: str) -> list[str]:
    if app_name == "tor-browser":
        aa_exec = require_root_owned_executable("aa-exec", "__INSTALLER_PATH_DIR_USR__/bin/aa-exec")
        return [aa_exec, "--profile=labwc-app//tor-bwrap", "--", bwrap]
    if app_name == "code":
        # Code's tools retain its existing application-specific execution
        # policy. Do not grant IDE execution rights to every browser payload.
        aa_exec = require_root_owned_executable("aa-exec", "__INSTALLER_PATH_DIR_USR__/bin/aa-exec")
        return [aa_exec, "--profile=labwc-app//code-bwrap", "--", bwrap]
    return [bwrap]


def run_pure_privacy(app_name: str, extra_args: list[str]) -> int:
    return _run_pure_privacy(app_name, extra_args)


def run_tor_ram(mode: str, extra_args: list[str]) -> int:
    if mode not in {"launch", "intel", "nvidia"}:
        fail("invalid Tor Browser RAM acceleration mode")
    return _run_pure_privacy("tor-browser", extra_args, accelerator_mode=mode)


def _run_pure_privacy(app_name: str, extra_args: list[str],
                      *, accelerator_mode: str | None = None) -> int:
    if accelerator_mode is not None and app_name != "tor-browser":
        fail("RAM acceleration is specific to Tor Browser")
    if not APPS[app_name].get("pure_privacy", False):
        fail(f"pure-privacy mode is not supported for {app_name}")
    env = (pure_privacy_environment(app_name) if accelerator_mode is None
           else pure_privacy_environment(app_name, accelerator_mode))
    host_runtime_dir = env["XDG_RUNTIME_DIR"]
    home_dir = env["HOME"]
    validate_absolute_path("host XDG_RUNTIME_DIR", host_runtime_dir)
    validate_absolute_path("sandbox HOME", home_dir)

    argv = named_sandbox_arguments(app_name, accelerator_mode or "pure-privacy", extra_args)
    argv.insert(1, "--")
    if app_name == "tor-browser" and not os.path.isdir(host_runtime_dir):
        fail("Tor Browser requires its private user runtime directory")
    env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    env.pop("DBUS_SYSTEM_BUS_ADDRESS", None)
    # All layout, proxy snapshots and resource lifetimes belong to the supervisor.
    return run_native_named_sandbox(
        argv, environment=env, chdir=home_dir,
        named_plan=(app_name, accelerator_mode or "pure-privacy",
                    "ram" if app_name == "tor-browser" else "privacy"),
    )


def persistent_app_directory(
    home_dir: str,
    relative_path: str,
    *,
    preserve_existing_mode: bool = False,
) -> str:
    if not relative_path or relative_path.startswith("/") or ".." in pathlib.PurePosixPath(relative_path).parts:
        fail(f"invalid persistent sandbox path: {relative_path or 'unset'}")
    # Resolve the existing ancestry before creating anything: a symlinked
    # parent must not cause directory creation outside HOME before rejection.
    directory = resolve_home_relative_path(home_dir, relative_path)
    validate_absolute_path("persistent sandbox directory", directory)
    existed = os.path.lexists(directory)
    if not existed:
        os.makedirs(directory, mode=0o700, exist_ok=True)
    home_real = os.path.realpath(home_dir)
    directory_real = os.path.realpath(directory)
    if os.path.commonpath((home_real, directory_real)) != home_real:
        fail(f"persistent sandbox directory escapes HOME: {directory}")
    directory_stat = os.lstat(directory)
    if not stat.S_ISDIR(directory_stat.st_mode) or stat.S_ISLNK(directory_stat.st_mode):
        fail(f"persistent sandbox path must be a real directory: {directory}")
    if directory_stat.st_uid != os.getuid():
        fail(f"persistent sandbox directory is not owned by the current user: {directory}")
    if not existed or not preserve_existing_mode:
        os.chmod(directory, 0o700)
    return directory


def persistent_runtime_directory(runtime_dir: str, entry_name: str) -> str:
    validate_absolute_path("persistent runtime directory root", runtime_dir)
    entry_name = validate_runtime_entry_name(
        "persistent runtime directory name",
        entry_name,
    )
    directory = os.path.join(runtime_dir, entry_name)
    validate_absolute_path("persistent runtime directory", directory)
    runtime_real = os.path.realpath(runtime_dir)
    directory_real = os.path.realpath(directory)
    if os.path.commonpath((runtime_real, directory_real)) != runtime_real:
        fail(f"persistent runtime directory escapes XDG_RUNTIME_DIR: {directory}")
    try:
        os.mkdir(directory, mode=0o700)
    except FileExistsError:
        pass
    except OSError as exc:
        fail(f"cannot create persistent runtime directory {directory}: {exc}")
    try:
        directory_stat = os.lstat(directory)
    except OSError as exc:
        fail(f"cannot inspect persistent runtime directory {directory}: {exc}")
    if (
        stat.S_ISLNK(directory_stat.st_mode)
        or not stat.S_ISDIR(directory_stat.st_mode)
        or directory_stat.st_uid != os.getuid()
    ):
        fail(
            "persistent runtime directory must be a real directory owned by "
            f"the current user: {directory}"
        )
    os.chmod(directory, 0o700)
    return directory




def add_runtime_bind(
    command: list[str],
    host_runtime_dir: str,
    sandbox_runtime_dir: str,
    relative_path: str,
    expected_kind: str,
    *,
    required: bool = False,
) -> None:
    relative = pathlib.PurePosixPath(relative_path)
    if (
        not relative_path
        or relative.is_absolute()
        or ".." in relative.parts
        or "\0" in relative_path
    ):
        fail(f"invalid runtime bind path: {relative_path or 'unset'}")

    source_path = os.path.join(host_runtime_dir, relative_path)
    destination_path = os.path.join(sandbox_runtime_dir, relative_path)
    host_runtime_real = os.path.realpath(host_runtime_dir)
    source_real = os.path.realpath(source_path)
    if os.path.commonpath((host_runtime_real, source_real)) != host_runtime_real:
        fail(f"runtime bind escapes XDG_RUNTIME_DIR: {source_path}")
    try:
        source_stat = os.lstat(source_path)
    except FileNotFoundError:
        if required:
            fail(f"required runtime {expected_kind} is unavailable: {source_path}")
        return
    except OSError as exc:
        fail(f"cannot inspect runtime bind source {source_path}: {exc}")

    if stat.S_ISLNK(source_stat.st_mode):
        fail(f"runtime bind source must not be a symlink: {source_path}")
    if source_stat.st_uid != os.getuid():
        fail(f"runtime bind source must be owned by the current user: {source_path}")
    if expected_kind == "directory":
        if not stat.S_ISDIR(source_stat.st_mode):
            fail(f"runtime directory bind is not a directory: {source_path}")
    elif expected_kind == "socket":
        if not stat.S_ISSOCK(source_stat.st_mode):
            fail(f"runtime bind source is not a socket: {source_path}")
    else:
        fail(f"unsupported runtime bind kind: {expected_kind}")

    add_dir_chain(command, os.path.dirname(destination_path))
    command.extend(["--bind", source_path, destination_path])


def require_root_owned_directory(label: str, path: str) -> str:
    validate_absolute_path(label, path)
    try:
        metadata = os.lstat(path)
    except OSError as exc:
        fail(f"{label} is unavailable: {path}: {exc}")
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISDIR(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_mode & 0o022
    ):
        fail(
            f"{label} must be a root-owned directory not writable by group "
            f"or others: {path}"
        )
    return path


def require_root_owned_regular_file(
    label: str,
    path: str,
    *,
    executable: bool = False,
) -> str:
    validate_absolute_path(label, path)
    try:
        metadata = os.lstat(path)
    except OSError as exc:
        fail(f"{label} is unavailable: {path}: {exc}")
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        or metadata.st_uid != 0
        or metadata.st_mode & 0o022
        or (executable and not metadata.st_mode & stat.S_IXUSR)
    ):
        suffix = " executable" if executable else ""
        fail(
            f"{label} must be a root-owned regular{suffix} file not writable "
            f"by group or others: {path}"
        )
    return path


def add_system_usr_mount(command: list[str]) -> None:
    command.extend(["--ro-bind", "__INSTALLER_PATH_DIR_USR__", "__INSTALLER_PATH_DIR_USR__"])


def add_compatibility_uri_opener(command: list[str]) -> None:
    opener = require_root_owned_regular_file(
        "compatibility URI opener", COMPATIBILITY_URI_OPENER, executable=True,
    )
    for destination in COMPATIBILITY_URI_OPENER_DESTINATIONS:
        # /usr is already read-only. An absent optional PATH entry needs no
        # replacement and cannot be created there by the sandboxed application.
        # The packaged __INSTALLER_PATH_DIR_USR__/bin entry is required; cover /bin's separate bind
        # too, since the sandbox mounts merged-/usr aliases independently.
        if destination != COMPATIBILITY_URI_OPENER_DESTINATIONS[0] and not os.path.lexists(destination):
            continue
        require_root_owned_regular_file(
            "compatibility URI opener mount point", destination, executable=True,
        )
        command.extend(["--ro-bind", opener, destination])


def require_private_xkbcomp_overlay(path: str) -> str:
    if path != PRIVATE_XKBCOMP_OVERLAY_DIRECTORY:
        fail("private XKB compiler overlay is outside the managed runtime")
    if os.path.lexists(PRIVATE_XKBCOMP_DESTINATION):
        fail("system XKB compiler must remain absent outside the managed sandbox")
    require_root_owned_directory("private XKB compiler overlay", path)
    try:
        overlay_metadata = os.lstat(path)
        overlay_entries = tuple(sorted(entry.name for entry in os.scandir(path)))
    except OSError as exc:
        fail(f"private XKB compiler overlay is unavailable: {path}: {exc}")
    if stat.S_IMODE(overlay_metadata.st_mode) != 0o555:
        fail("private XKB compiler overlay must be mode 0555")
    if overlay_entries != ("xkbcomp",):
        fail(
            "private XKB compiler overlay must contain only the managed "
            "xkbcomp entry"
        )
    overlay_entry = os.path.join(path, "xkbcomp")
    require_root_owned_regular_file(
        "private XKB compiler",
        PRIVATE_XKBCOMP_SOURCE,
        executable=True,
    )
    require_root_owned_regular_file(
        "private XKB compiler overlay entry",
        overlay_entry,
        executable=True,
    )
    try:
        same_file = os.path.samefile(PRIVATE_XKBCOMP_SOURCE, overlay_entry)
    except OSError as exc:
        fail(f"cannot compare private XKB compiler overlay entry: {exc}")
    if not same_file:
        fail("private XKB compiler overlay entry must hard-link the private binary")
    return path


def add_private_xkbcomp_overlay(command: list[str], overlay_directory: str) -> None:
    overlay_directory = require_private_xkbcomp_overlay(overlay_directory)
    command.extend(
        [
            "--overlay-src",
            "__INSTALLER_PATH_DIR_USR__/bin",
            "--overlay-src",
            overlay_directory,
            "--ro-overlay",
            "__INSTALLER_PATH_DIR_USR__/bin",
        ]
    )


def add_synthetic_sysfs_masks(command: list[str]) -> None:
    for path in (
        "__INSTALLER_PATH_DIR_SYS__/block",
        "__INSTALLER_PATH_DIR_SYS__/bus/scsi/devices",
        "__INSTALLER_PATH_DIR_SYS__/class/block",
        "__INSTALLER_PATH_DIR_SYS__/class/dmi/id",
        "__INSTALLER_PATH_DIR_SYS__/class/net",
        "__INSTALLER_PATH_DIR_SYS__/class/nvme",
        "__INSTALLER_PATH_DIR_SYS__/devices/virtual/block",
        "__INSTALLER_PATH_DIR_SYS__/devices/virtual/dmi/id",
        "__INSTALLER_PATH_DIR_SYS__/devices/virtual/net",
        "__INSTALLER_PATH_DIR_SYS__/firmware",
    ):
        if os.path.isdir(path) and not os.path.islink(path):
            command.extend(["--tmpfs", path])


def persistent_sandbox_argv(
    app_name: str,
    mode: str,
    extra_args: list[str],
    home_dir: str,
) -> list[str]:
    sandbox = PERSISTENT_SANDBOX_CONFIG.get(app_name)
    if sandbox is None:
        fail(f"persistent sandbox mode is not supported for {app_name}")

    argv = build_argv(app_name, mode, extra_args)
    argv[1:1] = [
        *(
            argument.replace("{HOME}", home_dir)
            for argument in sandbox["config_args"]
        ),
        *sandbox.get("inner_sandbox_args", ()),
    ]
    return argv


def select_persistent_sandbox_chdir(
    home_dir: str,
    sandbox: dict[str, object],
) -> str:
    # The native command grammar admits normalized paths, not a trailing /.
    fallback = os.path.normpath(os.path.join(home_dir, str(sandbox["chdir"])))
    validate_absolute_path("persistent sandbox working directory", fallback)
    if not os.path.isdir(fallback):
        fail(f"persistent sandbox working directory is unavailable: {fallback}")
    if not sandbox.get("preserve_working_directory", False):
        return fallback

    try:
        host_cwd = os.getcwd()
    except OSError as exc:
        fail(f"cannot resolve the physical working directory: {exc}")
    validate_absolute_path("physical working directory", host_cwd)
    if "\n" in host_cwd or "\r" in host_cwd:
        fail("physical working directory contains unsupported characters")
    if os.path.realpath(host_cwd) != host_cwd:
        fail(f"physical working directory must not traverse symlinks: {host_cwd}")

    allowed_roots = (
        *(
            os.path.join(home_dir, relative_path)
            for relative_path in sandbox.get("rw_bind_home_directories", ())
        ),
        *sandbox.get("rw_bind_paths", ()),
    )
    for allowed_root in allowed_roots:
        validate_absolute_path(
            "persistent sandbox writable working-directory root",
            allowed_root,
        )
        if allowed_root == "/" or os.path.normpath(allowed_root) != allowed_root:
            fail(
                "persistent sandbox writable working-directory root is unsafe: "
                f"{allowed_root}"
            )
        if host_cwd == allowed_root or host_cwd.startswith(f"{allowed_root}/"):
            return host_cwd
    return fallback


def prepare_document_portal(host_runtime_dir: str, *, required: bool = True) -> bool:
    """Activate the FUSE export before taking the sandbox's runtime snapshot."""
    def unavailable(message: str) -> bool:
        if required:
            fail(message)
        print(message, file=sys.stderr)
        return False

    # Browsers use an optional portal. Do not incur an extra D-Bus roundtrip
    # when the session already mounted its document filesystem.
    if not required and os.path.ismount(os.path.join(host_runtime_dir, "doc")):
        return True
    try:
        result = subprocess.run(
            ["__INSTALLER_PATH_DIR_USR__/bin/busctl", "--user", "--timeout=10" if required else "--timeout=2", "--json=short", "call",
             "org.freedesktop.portal.Documents", "/org/freedesktop/portal/documents",
             "org.freedesktop.portal.Documents", "GetMountPoint"],
            stdin=subprocess.DEVNULL, capture_output=True, timeout=12 if required else 3,
            env={**managed_subprocess_environment(), "XDG_RUNTIME_DIR": host_runtime_dir,
                 "DBUS_SESSION_BUS_ADDRESS": f"unix:path={host_runtime_dir}/bus"}, check=False,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        return unavailable(f"cannot activate {'ChatGPT' if required else 'browser'}'s document portal: {exc}")
    if result.returncode or len(result.stdout) > 16384:
        return unavailable("document portal is unavailable; check xdg-document-portal.service")
    try:
        value = json.loads(result.stdout)
        data = value["data"]
        if value["type"] != "ay" or not isinstance(data, list) or len(data) != 1:
            raise ValueError("invalid portal mount response")
        encoded = data[0]
        if (not isinstance(encoded, list) or not 1 <= len(encoded) <= 4096
                or any(type(number) is not int or not 0 <= number <= 255 for number in encoded)):
            raise ValueError("invalid portal mount bytes")
        mount_point = bytes(encoded).rstrip(b"\0").decode("utf-8")
        expected = os.path.join(host_runtime_dir, "doc")
        if mount_point not in {expected, expected + "/"}:
            raise ValueError("portal mount is outside the owned runtime")
    except (ValueError, KeyError, TypeError) as exc:
        return unavailable(f"document portal returned an invalid mount point: {exc}")
    return True


def _run_persistent_sandbox(app_name: str, mode: str, extra_args: list[str]) -> int:
    if app_name in {"discord", "zoom"}:
        fail("retired compatibility application")
    sandbox = PERSISTENT_SANDBOX_CONFIG.get(app_name)
    if sandbox is None:
        fail(f"persistent sandbox mode is not supported for {app_name}")
    if app_name == "qbittorrent":
        fail("persistent torrent execution requires its dedicated owner")
    if sandbox.get("share_net") is not (app_name == "chatgpt"):
        fail("named native sandbox has an invalid host-network policy")
    env = build_environment(app_name, mode)
    env.pop("DBUS_SYSTEM_BUS_ADDRESS", None)
    home_dir = env["HOME"]
    host_runtime_dir = env["XDG_RUNTIME_DIR"]
    validate_absolute_path("sandbox HOME", home_dir)
    validate_absolute_path("host XDG_RUNTIME_DIR", host_runtime_dir)
    home_stat = os.lstat(home_dir)
    if stat.S_ISLNK(home_stat.st_mode) or not stat.S_ISDIR(home_stat.st_mode) or home_stat.st_uid != os.getuid():
        fail(f"sandbox HOME is not a directory owned by the current user: {home_dir}")

    # Shared temporary state and mount placement are native-owned. The
    # environment retains only the expected runtime location for admission.
    shared_temp_entry = sandbox.get("shared_temp_directory")
    if shared_temp_entry is None and sandbox.get("shared_temp_directory_by_application", False):
        shared_temp_entry = f"labwc-{app_name}-tmp"
    if shared_temp_entry is not None:
        if not isinstance(shared_temp_entry, str):
            fail(f"persistent sandbox shared temp name is invalid for {app_name}")
        env["TMPDIR"] = os.path.join(host_runtime_dir, shared_temp_entry)
    sandbox_chdir = select_persistent_sandbox_chdir(home_dir, sandbox)

    synthetic_identity = bool(sandbox.get("synthetic_identity", False))
    if synthetic_identity != (app_name == "chatgpt"):
        fail("invalid persistent synthetic identity policy")
    # Native owner constructs the fixed system, HOME, runtime and browser layout.
    env.pop("DBUS_SESSION_BUS_ADDRESS", None)
    env.pop("DBUS_SYSTEM_BUS_ADDRESS", None)
    argv = named_sandbox_arguments(app_name, mode, extra_args)
    if synthetic_identity:
        env.update({"USER": "developer", "LOGNAME": "developer"})
        env.pop("HOSTNAME", None)
    argv.insert(1, "--")
    return run_native_named_sandbox(
        argv, named_plan=(app_name, mode, "persistent"),
        environment=env, chdir=sandbox_chdir,
    )


def run_temporary_profile(app_name: str, extra_args: list[str], *, mode: str = "temporary") -> int:
    """Run one disposable bwrap profile with ordinary host networking.

    The profile owns a tmpfs HOME, XDG state/cache/data roots and /tmp. The
    host network namespace and the current user's Wayland/D-Bus sockets remain
    available. Application state is disposable; explicitly admitted user data
    and portal-selected documents may be written back to the account.
    """
    if app_name in WAYLAND_COMPAT_APPS:
        fail(f"{app_name} must use the dedicated private XWayland compatibility entrypoint")
    if mode not in {"temporary", "launch", "intel", "nvidia"}:
        fail(f"unsupported temporary profile mode: {mode}")
    acceleration_mode = "intel" if mode == "temporary" else mode
    env = build_environment(app_name, acceleration_mode)
    argv = named_sandbox_arguments(app_name, acceleration_mode, extra_args)
    argv.insert(1, "--")
    # Resolve account-owned sockets before authorizing the native planner.
    # It derives their fixed destination paths from the actual caller UID.
    uid = os.getuid()
    host_runtime = current_user_runtime_dir()
    wayland_display = env.get("WAYLAND_DISPLAY", "wayland-0")
    current_user_runtime_socket("temporary profile Wayland socket", wayland_display)
    bus_source = os.path.join(host_runtime, "bus")
    try:
        bus_metadata = os.lstat(bus_source)
    except OSError as exc:
        fail(f"temporary profile session bus is unavailable: {exc}")
    if (stat.S_ISLNK(bus_metadata.st_mode) or not stat.S_ISSOCK(bus_metadata.st_mode)
            or bus_metadata.st_uid != uid):
        fail("temporary profile session bus has unsafe metadata")

    if app_name in BROWSER_PROXY_POLICIES:
        if prepare_document_portal(host_runtime, required=False):
            env["GTK_USE_PORTAL"] = "1"
    require_root_owned_executable("bubblewrap", "__INSTALLER_PATH_DIR_USR__/bin/bwrap")
    helper = require_root_owned_executable("native managed payload executor",
                                            network_namespace.STARTUP_GATE_HELPER)
    gpu_mounts: list[str] = []
    if acceleration_mode in {"intel", "nvidia"}:
        selected_gpu = add_gpu_device_binds(gpu_mounts, acceleration_mode)
        if selected_gpu is None:
            fail("temporary profile requires the explicitly selected GPU")
        selected_gpu.apply_environment(env)
    # Native owns temporary HOME/XDG overrides, ordered mount construction,
    # loader deferral and serialization. Values never appear in outer argv.
    from .bubblewrap import seal_argument_block
    packet = ["temporary-v1", app_name, acceleration_mode, wayland_display,
              current_user_name(), str(len(gpu_mounts)), str(len(env)), *gpu_mounts]
    for name, value in env.items():
        packet.extend((name, value))
    packet.extend(argv)
    fd = seal_argument_block(packet)
    try:
        result = subprocess.run([helper, "--prepare-temporary", str(fd)],
                                pass_fds=(fd,), cwd="/", env=managed_subprocess_environment(),
                                stdin=subprocess.DEVNULL, check=False)
        return result.returncode
    finally:
        os.close(fd)


def run_persistent_sandbox(app_name: str, mode: str, extra_args: list[str]) -> int:
    if app_name in WAYLAND_COMPAT_APPS:
        fail(
            f"{app_name} must use the dedicated native-Wayland compatibility entrypoint"
        )
    return _run_persistent_sandbox(app_name, mode, extra_args)
