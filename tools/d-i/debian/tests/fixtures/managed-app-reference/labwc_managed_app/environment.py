"""Environment construction and user-owned runtime state management."""

from __future__ import annotations

from . import diagnostics

import grp
import json
import os
import pathlib
import re
import shlex
import shutil
import stat
import subprocess
import tempfile

from .user_state import (
    ensure_managed_user_directory,
    ensure_managed_user_file,
    ensure_user_owned_directory,
    load_user_json_object,
    reject_duplicate_json_keys,
    replace_user_text_atomic,
    resolve_home_relative_path,
    validate_seed_file,
)
from .profiles import (
    APPS,
    CHATGPT_DEVOPS_READ_WRITE_HOME_DIRECTORIES,
    CHATGPT_DEVOPS_READ_WRITE_PATHS,
    INTEL_ACCELERATION_ENV,
    MANAGED_RUNTIME_STATE,
    NVIDIA_ACCELERATION_ENV,
)
from .runtime import (
    MANAGED_DEFAULTS_KEYS,
    MAX_MANAGED_DEFAULTS_BYTES,
    MANAGED_PATH,
    MANAGED_NO_VULKAN_ENVIRONMENT,
    MANAGED_NATIVE_OPENGL_ENVIRONMENT,
    MANAGED_WAYLAND_OPENGL_ENVIRONMENT,
    current_user_home,
    current_user_name,
    current_user_runtime_dir,
    fail,
    validate_absolute_path,
)

CHATGPT_FORBIDDEN_AMBIENT_ENVIRONMENT = (
    "BASH_ENV",
    "DESKTOP_STARTUP_ID",
    "DISPLAY",
    "ENV",
    "LD_AUDIT",
    "LD_DEBUG",
    "LD_PRELOAD",
    "PYTHONHOME",
    "PYTHONINSPECT",
    "PYTHONPATH",
    "PYTHONSTARTUP",
    "SESSION_MANAGER",
    "WINDOWID",
    "WLR_XWAYLAND",
    "XAUTHORITY",
    "XWAYLAND",
    "XWAYLAND_FORCE_SCALE",
    "XWAYLAND_NO_GLAMOR",
    "XWAYLAND_PATH",
    "XWAYLAND_RESTART_DELAY",
    "_XWAYLAND_GLOBAL_OUTPUT_SCALE",
)
CHATGPT_DEVOPS_ENVIRONMENT_RESERVED = frozenset(
    {
        "COLORTERM",
        "DBUS_SESSION_BUS_ADDRESS",
        "HOME",
        "LANG",
        "LC_ALL",
        "LC_CTYPE",
        "LOGNAME",
        "OLDPWD",
        "PWD",
        "QT_QPA_PLATFORMTHEME",
        "SHELL",
        "SHLVL",
        "TERM",
        "TZ",
        "USER",
        "WAYLAND_DISPLAY",
        "XDG_RUNTIME_DIR",
        "_",
    }
)
CHATGPT_DEVOPS_ENVIRONMENT_MAXIMUM_BYTES = 262_144
CHATGPT_DEVOPS_ENVIRONMENT_MAXIMUM_NAMES = 256
CHATGPT_DEVOPS_PATH_MAXIMUM_ENTRIES = 128
CHATGPT_POOL_STORAGE_ROOTS = (
    "__INSTALLER_PATH_DIR_POOL__/cache",
    "__INSTALLER_PATH_DIR_POOL__/build",
    "__INSTALLER_PATH_DIR_POOL__/db",
)
CHATGPT_POOL_ROOT_MODE = 0o3775
CHATGPT_POOL_STORAGE_MODE = 0o2770
CHATGPT_CODEX_ROOT_MODE = 0o3770
CHATGPT_SHARED_DOWNLOADS_ROOT_MODE = 0o2750
CHATGPT_CODEX_WRAPPER_DIRECTORY = "__INSTALLER_PATH_DIR_DATA__/codex/lib"
CHATGPT_CODEX_RELEASE_BINARY_DIRECTORY = "__INSTALLER_PATH_DIR_DATA__/codex/share/bin"


def validate_managed_work_directory(
    label: str,
    path: str,
    *,
    expected_uid: int,
    expected_gid: int | None = None,
    expected_mode: int | None = None,
) -> None:
    validate_absolute_path(label, path)
    if os.path.realpath(path) != path:
        fail(f"{label} must not traverse symlinks: {path}")
    try:
        metadata = os.lstat(path)
    except OSError as exc:
        fail(f"{label} is unavailable: {path}: {exc}")
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode):
        fail(f"{label} must be a real directory: {path}")
    if metadata.st_uid != expected_uid:
        fail(f"{label} has unexpected owner: {path}: {metadata.st_uid}")
    if expected_gid is not None and metadata.st_gid != expected_gid:
        fail(f"{label} has unexpected group: {path}: {metadata.st_gid}")
    mode = stat.S_IMODE(metadata.st_mode)
    if expected_mode is not None and mode != expected_mode:
        fail(f"{label} must remain mode {expected_mode:04o}: {path}")
    if not os.access(path, os.R_OK | os.W_OK | os.X_OK):
        fail(f"{label} must remain writable by the current desktop account: {path}")


def validate_chatgpt_work_areas(user_name: str, home_dir: str) -> None:
    if (
        not re.fullmatch(r"[A-Za-z0-9_.@-]+", user_name)
        or user_name in {".", ".."}
    ):
        fail("current desktop account name is unsafe for managed ChatGPT work areas")
    validate_absolute_path("current desktop account home", home_dir)

    try:
        devops_gid = grp.getgrnam("devops").gr_gid
    except (KeyError, OSError) as exc:
        fail(f"managed devops group is unavailable: {exc}")
    try:
        group_ids = {os.getgid(), *os.getgroups()}
    except OSError as exc:
        fail(f"cannot resolve current desktop account groups: {exc}")
    if devops_gid not in group_ids:
        fail("current desktop account is not a member of the managed devops group")

    account_uid = os.getuid()
    account_gid = os.getgid()
    for relative_path in CHATGPT_DEVOPS_READ_WRITE_HOME_DIRECTORIES:
        validate_managed_work_directory(
            f"managed ChatGPT {relative_path} directory",
            os.path.join(home_dir, relative_path),
            expected_uid=account_uid,
        )

    validate_managed_work_directory(
        "managed ChatGPT pool root",
        "__INSTALLER_PATH_DIR_POOL__",
        expected_uid=0,
        expected_gid=devops_gid,
        expected_mode=CHATGPT_POOL_ROOT_MODE,
    )
    for pool_root in CHATGPT_POOL_STORAGE_ROOTS:
        validate_managed_work_directory(
            f"managed ChatGPT {os.path.basename(pool_root)} root",
            pool_root,
            expected_uid=0,
            expected_gid=devops_gid,
            expected_mode=CHATGPT_POOL_STORAGE_MODE,
        )
        validate_managed_work_directory(
            f"managed ChatGPT {os.path.basename(pool_root)} account directory",
            os.path.join(pool_root, user_name),
            expected_uid=account_uid,
            expected_gid=devops_gid,
            expected_mode=CHATGPT_POOL_STORAGE_MODE,
        )
    validate_managed_work_directory(
        "managed ChatGPT Codex storage root",
        "__INSTALLER_PATH_DIR_DATA__/codex",
        expected_uid=0,
        expected_gid=devops_gid,
        expected_mode=CHATGPT_CODEX_ROOT_MODE,
    )
    validate_managed_work_directory(
        "managed ChatGPT shared downloads root",
        "__INSTALLER_PATH_DIR_DATA__/downloads",
        expected_uid=account_uid,
        expected_gid=account_gid,
        expected_mode=CHATGPT_SHARED_DOWNLOADS_ROOT_MODE,
    )

    expected_absolute_paths = (
        "__INSTALLER_PATH_DIR_POOL__",
        "__INSTALLER_PATH_DIR_DATA__/codex",
        "__INSTALLER_PATH_DIR_DATA__/downloads",
    )
    if CHATGPT_DEVOPS_READ_WRITE_PATHS != expected_absolute_paths:
        fail("managed ChatGPT absolute work-area policy is inconsistent")


def _read_validated_text(
    path: str | pathlib.Path, metadata: os.stat_result, maximum_bytes: int,
) -> str:
    """Read a bounded snapshot of the file whose metadata was validated."""
    if type(maximum_bytes) is not int or maximum_bytes <= 0:
        fail("managed text byte limit must be a positive integer")
    try:
        descriptor = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
        with os.fdopen(descriptor, "rb") as source:
            opened = os.fstat(source.fileno())
            if (not stat.S_ISREG(opened.st_mode)
                    or (opened.st_dev, opened.st_ino, opened.st_uid, opened.st_gid, opened.st_mode)
                    != (metadata.st_dev, metadata.st_ino, metadata.st_uid, metadata.st_gid, metadata.st_mode)):
                fail(f"managed text file changed while opening: {path}")
            if opened.st_size > maximum_bytes:
                fail(f"managed text file exceeds the size limit: {path}")
            payload = source.read(maximum_bytes + 1)
        if len(payload) > maximum_bytes:
            fail(f"managed text file exceeds the size limit: {path}")
        return payload.decode("utf-8")
    except (OSError, UnicodeError) as exc:
        fail(f"failed to read managed text file: {path}: {exc}")


def load_managed_defaults(path: pathlib.Path, *, owner_uid: int = 0) -> dict[str, str]:
    try:
        metadata = path.lstat()
    except OSError as exc:
        fail(f"managed desktop defaults are unavailable: {path}: {exc}")
    if stat.S_ISLNK(metadata.st_mode) or not stat.S_ISREG(metadata.st_mode):
        fail(f"managed desktop defaults must be a regular file: {path}")
    if metadata.st_uid != owner_uid or metadata.st_mode & 0o022:
        fail(
            "managed desktop defaults must be root-owned and not writable by "
            f"group or others: {path}"
        )
    if metadata.st_size > MAX_MANAGED_DEFAULTS_BYTES:
        fail(f"managed desktop defaults exceed {MAX_MANAGED_DEFAULTS_BYTES} bytes: {path}")

    values: dict[str, str] = {}
    lines = _read_validated_text(path, metadata, MAX_MANAGED_DEFAULTS_BYTES).splitlines()
    for line_number, raw_line in enumerate(lines, start=1):
        line = raw_line.strip()
        if not line or line.startswith("#") or "=" not in line:
            continue
        key, raw_value = line.split("=", 1)
        key = key.strip()
        if key not in MANAGED_DEFAULTS_KEYS:
            continue
        if key in values:
            fail(f"duplicate {key} assignment on line {line_number}")
        try:
            parsed = shlex.split(raw_value, comments=False, posix=True)
        except ValueError as exc:
            fail(f"invalid {key} assignment on line {line_number}: {exc}")
        if len(parsed) != 1:
            fail(f"invalid {key} assignment on line {line_number}")
        values[key] = parsed[0]

    return values


def acceleration_availability_from_defaults(values: dict[str, str]) -> dict[str, bool]:
    availability: dict[str, bool] = {}
    for mode, key in (
        ("intel", "LABWC_INTEL_ACCELERATION_AVAILABLE"),
        ("nvidia", "LABWC_NVIDIA_ACCELERATION_AVAILABLE"),
    ):
        value = values.get(key, "")
        if value not in {"true", "false"}:
            fail(f"{key} must be true or false in managed desktop defaults")
        availability[mode] = value == "true"
    return availability


def load_acceleration_availability(path: pathlib.Path) -> dict[str, bool]:
    return acceleration_availability_from_defaults(load_managed_defaults(path))


def validate_acceleration_mode(mode: str, availability: dict[str, bool]) -> None:
    if mode in {"intel", "nvidia"} and not availability[mode]:
        fail(f"{mode} acceleration is unavailable on this target")












def ensure_managed_runtime_state(app_name: str, home_dir: str) -> None:
    state_spec = MANAGED_RUNTIME_STATE.get(app_name)
    if state_spec is not None:
        validate_absolute_path("managed runtime HOME", home_dir)
        home_stat = os.lstat(home_dir)
        if stat.S_ISLNK(home_stat.st_mode) or not stat.S_ISDIR(home_stat.st_mode):
            fail(f"managed runtime HOME is not a real directory: {home_dir}")
        if home_stat.st_uid != os.getuid():
            fail(f"managed runtime HOME is not owned by the current user: {home_dir}")
        for relative_path, mode in state_spec["directories"]:
            ensure_managed_user_directory(
                home_dir,
                relative_path,
                mode,
                preserve_existing_mode=app_name == "chatgpt",
            )
        for relative_path, mode, seed_path in state_spec.get("files", ()):
            ensure_managed_user_file(home_dir, relative_path, mode, seed_path)






def require_root_owned_regular_file(
    path: str,
    *,
    executable: bool = False,
    nonempty: bool = True,
) -> os.stat_result:
    validate_absolute_path("managed root-owned file", path)
    try:
        file_stat = os.lstat(path)
    except OSError as exc:
        fail(f"managed root-owned file is unavailable: {path}: {exc}")
    if stat.S_ISLNK(file_stat.st_mode) or not stat.S_ISREG(file_stat.st_mode):
        fail(f"managed root-owned file must be a regular file: {path}")
    if file_stat.st_uid != 0 or file_stat.st_gid != 0 or file_stat.st_mode & 0o022:
        fail(
            "managed root-owned file must be owned by root:root and not "
            f"writable by group or others: {path}"
        )
    if nonempty and file_stat.st_size == 0:
        fail(f"managed root-owned file must not be empty: {path}")
    if executable and not file_stat.st_mode & 0o111:
        fail(f"managed root-owned executable is not executable: {path}")
    return file_stat


def load_root_owned_text(path: str, maximum_bytes: int) -> str:
    file_stat = require_root_owned_regular_file(path)
    return _read_validated_text(path, file_stat, maximum_bytes)


def load_root_json_object(path: str, maximum_bytes: int) -> dict[str, object]:
    raw = load_root_owned_text(path, maximum_bytes)
    try:
        value = json.loads(raw, object_pairs_hook=reject_duplicate_json_keys)
    except (json.JSONDecodeError, RecursionError) as exc:
        fail(f"managed root-owned JSON is invalid: {path}: {exc}")
    if not isinstance(value, dict):
        fail(f"managed root-owned JSON must contain an object: {path}")
    return value


def require_root_owned_directory(path: str) -> None:
    validate_absolute_path("managed root-owned directory", path)
    try:
        directory_stat = os.lstat(path)
    except OSError as exc:
        fail(f"managed root-owned directory is unavailable: {path}: {exc}")
    if (
        stat.S_ISLNK(directory_stat.st_mode)
        or not stat.S_ISDIR(directory_stat.st_mode)
        or directory_stat.st_uid != 0
        or directory_stat.st_gid != 0
        or directory_stat.st_mode & 0o022
    ):
        fail(
            "managed root-owned directory must be owned by root:root and not "
            f"writable by group or others: {path}"
        )


def write_user_json_atomic(path: str, value: dict[str, object], mode: int) -> None:
    replace_user_text_atomic(path, json.dumps(value, ensure_ascii=False, indent=2) + "\n", mode)


def chatgpt_devops_source_environment() -> dict[str, str]:
    """Build DevOps exports for a desktop launch without modifying the session."""
    if (os.environ.get("DEVOPS_DE_ACTIVE") == "1"
            and os.environ.get("DEVOPS_DE_ENVIRONMENT_READY") == "1"):
        return dict(os.environ)
    home = current_user_home()
    profile_directory = os.path.join(home, ".profile.d")
    profile = os.path.join(profile_directory, "71-devops-de.sh")
    for path, directory in ((profile_directory, True), (profile, False)):
        try:
            metadata = os.lstat(path)
        except OSError as exc:
            fail(f"ChatGPT DevOps profile is unavailable: {path}: {exc}")
        expected_type = stat.S_ISDIR if directory else stat.S_ISREG
        if (not expected_type(metadata.st_mode) or os.path.realpath(path) != path
                or metadata.st_uid != os.getuid() or metadata.st_mode & 0o022
                or (not directory and (metadata.st_nlink != 1
                    or metadata.st_size > CHATGPT_DEVOPS_ENVIRONMENT_MAXIMUM_BYTES))):
            fail(f"ChatGPT DevOps profile has unsafe ownership, type or mode: {path}")
    user = current_user_name()
    base = {
        "HOME": home, "USER": user, "LOGNAME": user,
        "XDG_RUNTIME_DIR": current_user_runtime_dir(), "PATH": MANAGED_PATH,
    }
    try:
        result = subprocess.run(
            ["/bin/sh", "-eu", "-c",
             '. "$1" >&2; devops_de_apply_environment >&2; exec __INSTALLER_PATH_DIR_USR__/bin/env -0',
             "chatgpt-devops-environment", profile],
            env=base, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
            check=False, timeout=15,
        )
    except (OSError, subprocess.TimeoutExpired) as exc:
        fail(f"ChatGPT could not activate 71-devops-de.sh: {exc}")
    if result.returncode:
        fail("ChatGPT could not activate 71-devops-de.sh; see the preceding profile error")
    if len(result.stdout) > CHATGPT_DEVOPS_ENVIRONMENT_MAXIMUM_BYTES:
        fail("ChatGPT DevOps environment exceeds the 256 KiB limit")
    environment = {}
    for entry in result.stdout.split(b"\0"):
        if not entry:
            continue
        name, separator, value = entry.partition(b"=")
        if not separator or os.fsdecode(name) in environment:
            fail("ChatGPT DevOps profile returned malformed environment data")
        environment[os.fsdecode(name)] = os.fsdecode(value)
    if (environment.get("DEVOPS_DE_ACTIVE") != "1"
            or environment.get("DEVOPS_DE_ENVIRONMENT_READY") != "1"):
        fail("ChatGPT DevOps environment activation did not complete")
    return environment


def is_chatgpt_proxy_environment(name: str) -> bool:
    # The application's network policy is direct, including for its tools.
    key = name.lower()
    return key.endswith(("_proxy", "_proxy_command")) or key in {
        "proxy", "npm_config_noproxy", "npm_config_proxy", "proxy_command",
    }


def validated_chatgpt_devops_environment() -> dict[str, str]:
    user_name = current_user_name()
    home_dir = current_user_home()
    source_environment = chatgpt_devops_source_environment()
    for name in CHATGPT_FORBIDDEN_AMBIENT_ENVIRONMENT:
        if os.environ.get(name) or source_environment.get(name):
            fail(f"ChatGPT launcher forbids ambient environment variable: {name}")

    devops_environment: dict[str, str] = {}
    environment_bytes = 0
    for name, value in sorted(source_environment.items()):
        if name in CHATGPT_DEVOPS_ENVIRONMENT_RESERVED or is_chatgpt_proxy_environment(name):
            continue
        if name in CHATGPT_FORBIDDEN_AMBIENT_ENVIRONMENT:
            continue
        if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is None:
            fail("ChatGPT received an unsafe DevOps environment variable name")
        environment_bytes += len(os.fsencode(f"{name}={value}")) + 1
        if environment_bytes > CHATGPT_DEVOPS_ENVIRONMENT_MAXIMUM_BYTES:
            fail("ChatGPT DevOps environment exceeds the 256 KiB limit")
        devops_environment[name] = value
    if len(devops_environment) > CHATGPT_DEVOPS_ENVIRONMENT_MAXIMUM_NAMES:
        fail("ChatGPT DevOps environment exceeds 256 variables")

    devops_path = devops_environment.get("PATH", "")
    path_entries = devops_path.split(":")
    if not devops_path or len(path_entries) > CHATGPT_DEVOPS_PATH_MAXIMUM_ENTRIES:
        fail("ChatGPT received an invalid DevOps PATH from 71-devops-de.sh")
    seen_entries: set[str] = set()
    for entry in path_entries:
        if (
            entry == "/"
            or re.fullmatch(r"/[A-Za-z0-9._/@+-]+", entry) is None
            or any(component in {"", ".", ".."} for component in entry.split("/")[1:])
            or entry in seen_entries
        ):
            fail("ChatGPT received an unsafe DevOps PATH from 71-devops-de.sh")
        seen_entries.add(entry)

    validate_chatgpt_work_areas(user_name, home_dir)
    return devops_environment


def chatgpt_sandbox_path(devops_path: str) -> str:
    entries = [
        entry
        for entry in devops_path.split(":")
        if entry
        not in {
            CHATGPT_CODEX_WRAPPER_DIRECTORY,
            CHATGPT_CODEX_RELEASE_BINARY_DIRECTORY,
        }
    ]
    entries.append(CHATGPT_CODEX_RELEASE_BINARY_DIRECTORY)
    return ":".join(entries)


def desktop_activation_environment() -> dict[str, str]:
    token = os.environ.get("XDG_ACTIVATION_TOKEN", "")
    if not token:
        return {}
    if len(token) > 4096 or any(ord(char) < 32 or ord(char) == 127 for char in token):
        fail("invalid desktop activation token")
    return {"XDG_ACTIVATION_TOKEN": token}


# The installed native helper emits a closed, byte-preserving environment
# packet during the existing service reentry check. Keep it process-local
# and consume it once; no state file, ambient marker or fallback grants
# admission to a named payload.
_NATIVE_BASE_INPUTS = (
    "XDG_ACTIVATION_TOKEN", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE",
    "TERM", "TZ", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY",
    "QT_QPA_PLATFORMTHEME", "SDL_VIDEODRIVER", "CLUTTER_BACKEND",
)
_NATIVE_BASE_REQUIRED = frozenset((
    "PATH", "USER", "LOGNAME", "SHELL", "HOME", "XDG_RUNTIME_DIR",
    "XDG_CONFIG_HOME", "XDG_CACHE_HOME", "XDG_DATA_HOME", "XDG_STATE_HOME",
    "WAYLAND_DISPLAY", "XDG_SESSION_TYPE", "XDG_CURRENT_DESKTOP",
    "XDG_SESSION_DESKTOP", "DESKTOP_SESSION", "FONTCONFIG_FILE",
    "FONTCONFIG_PATH", "GTK_CSD", "QT_QPA_PLATFORMTHEME",
    "QT_WAYLAND_DISABLE_WINDOWDECORATION", "SDL_VIDEODRIVER",
    "CLUTTER_BACKEND", "GTK_A11Y", "NO_AT_BRIDGE",
))
_NATIVE_BASE_OPTIONAL = frozenset(_NATIVE_BASE_INPUTS) - _NATIVE_BASE_REQUIRED
_native_base: tuple[str, str, dict[str, str], dict[str, str]] | None = None


def native_environment_input() -> dict[str, str]:
    return {"PATH": MANAGED_PATH, **{
        name: os.environ[name] for name in _NATIVE_BASE_INPUTS if name in os.environ
    }}


def accept_native_environment(app_name: str, raw: bytes, requested_mode: str) -> str:
    global _native_base
    _native_base = None
    if (app_name not in APPS or not isinstance(raw, bytes) or not 0 < len(raw) <= 512 * 1024
            or not raw.endswith(b"\0")):
        fail("invalid native application environment packet")
    header, separator, records = raw.partition(b"\0")
    prefix = b"LABWC_NATIVE_ENVIRONMENT_V3=" + app_name.encode("ascii") + b":"
    if not separator or not header.startswith(prefix):
        fail("native application environment identity mismatch")
    try:
        mode = header[len(prefix):].decode("ascii")
    except UnicodeError:
        fail("invalid native application environment mode")
    ordinary = {"launch", "intel", "nvidia"}
    profile = APPS[app_name]
    supported = ordinary | {"temporary"}
    if profile.get("pure_privacy", False):
        supported.add("pure-privacy")
    # Auto may now resolve to an authorized special mode through the
    # native session owner. Retain the independent Python capability check
    # until the remaining legacy preparation owners are retired.
    if (mode not in supported
            or (requested_mode != "auto" and requested_mode != mode)):
        fail("native application environment mode mismatch")
    authored = profile["env"]
    database_fields = frozenset()
    if profile.get("database_state_directory"):
        database_fields = frozenset({"DEVOPS_DATABASE_HOME"})
        if app_name == "qoredb":
            database_fields |= {"QOREDB_CONFIG_DIR"}
    allowed = _NATIVE_BASE_REQUIRED | _NATIVE_BASE_OPTIONAL | authored.keys() | database_fields
    records = records[:-1].split(b"\0")
    boundary = b"LABWC_NATIVE_FINAL_ENVIRONMENT_V3"
    if records.count(boundary) != 1:
        fail("missing or duplicate native final environment section")
    split = records.index(boundary)

    def decode(section, admitted):
        values = {}
        for record in section:
            key, separator, value = record.partition(b"=")
            try:
                name = key.decode("ascii")
            except UnicodeError:
                fail("invalid native application environment name")
            if (not separator or len(record) > 128 * 1024 - 1
                    or name not in admitted or name in values):
                fail("invalid native application environment record")
            values[name] = os.fsdecode(value)
        return values

    environment = decode(records[:split], allowed)
    effective = {"pure-privacy": "launch", "temporary": "intel"}.get(mode, mode)
    final_names = (MANAGED_WAYLAND_OPENGL_ENVIRONMENT.keys() |
                   MANAGED_NO_VULKAN_ENVIRONMENT.keys() |
                   profile.get("final_env", {}).keys())
    final_names |= MANAGED_NATIVE_OPENGL_ENVIRONMENT.keys()
    if effective == "intel":
        final_names |= profile.get("intel_env", {}).keys() | INTEL_ACCELERATION_ENV.keys()
    elif effective == "nvidia":
        final_names |= profile.get("nvidia_env", {}).keys() | NVIDIA_ACCELERATION_ENV.keys()
    library_dirs = profile.get("library_dirs", ())
    if library_dirs:
        final_names.add("LD_LIBRARY_PATH")
    final_environment = decode(records[split + 1:], final_names)
    renderer = profile.get("gsk_renderer", "opengl")
    if (final_environment.keys() != final_names
            or renderer not in {"opengl", "cairo"}
            or final_environment.get("GSK_RENDERER") != renderer
            or final_environment.get("GDK_DISABLE") !=
                ("vulkan,gl,egl" if renderer == "cairo" else "vulkan")
            or final_environment.get("LD_LIBRARY_PATH", "") != os.pathsep.join(library_dirs)):
        fail("invalid native final environment policy")
    if (not (_NATIVE_BASE_REQUIRED | authored.keys() | database_fields) <= environment.keys()
            or any(environment[name] != value for name, value in authored.items())
            or environment["PATH"] != MANAGED_PATH
            or not environment["USER"] or environment["USER"] != environment["LOGNAME"]
            or environment["XDG_SESSION_TYPE"] != "wayland"
            or not environment["HOME"] or not environment["XDG_RUNTIME_DIR"]
            or not environment["WAYLAND_DISPLAY"]):
        fail("incomplete native application environment packet")
    _native_base = (app_name, mode, environment, final_environment)
    return mode


def _take_native_environment(app_name: str, mode: str) -> tuple[dict[str, str], dict[str, str]]:
    global _native_base
    prepared, _native_base = _native_base, None
    if (prepared is None or prepared[0] != app_name
            or mode not in {prepared[1], {"pure-privacy": "launch", "temporary": "intel"}.get(prepared[1], prepared[1])}):
        fail("native application environment was not prepared for this launch")
    return prepared[2], prepared[3]


def build_environment(app_name: str, mode: str) -> dict[str, str]:
    app = APPS[app_name]
    env, final_environment = _take_native_environment(app_name, mode)
    home_dir = env["HOME"]
    # Initial application fields and database XDG identity are already
    # prepared by the native reentry owner; never reconstruct them here.
    if app.get("requires_devops_environment", False):
        env.update(validated_chatgpt_devops_environment())
    if app_name == "chatgpt":
        configured_shell = os.environ.get("SHELL", "")
        if configured_shell not in {
            "/bin/sh", "/bin/bash", "/bin/zsh",
            "/usr/bin/sh", "/usr/bin/bash", "/usr/bin/zsh",
        }:
            configured_shell = "/bin/sh"
        env["SHELL"] = configured_shell
        env["PATH"] = chatgpt_sandbox_path(env["PATH"])
    xdg_config_home = app.get("xdg_config_home")
    if xdg_config_home:
        env["XDG_CONFIG_HOME"] = resolve_home_relative_path(
            home_dir,
            xdg_config_home,
        )
    # The compiled native owner has already resolved precedence, acceleration
    # and renderer policy. Apply only after the dynamic DevOps overlay.
    env.update(final_environment)
    for name in tuple(env):
        if name.startswith(("VK_", "__VK_", "MESA_VK_")) or (
                app_name == "chatgpt" and is_chatgpt_proxy_environment(name)):
            env.pop(name)
    diagnostics.apply(env, compatibility=app_name in {"zoom", "discord"})
    diagnostics.record_environment(env, final=False)
    return env
