"""Minimal process transport for the remaining torrent and Codex adapters."""

from __future__ import annotations

import os
import stat
import subprocess
import sys
from typing import NoReturn

from .events import emit
from .integrity import system_owner

MANAGED_PATH = "__INSTALLER_PATH_DIR_USR_LOCAL_SBIN__:__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/sbin:__INSTALLER_PATH_DIR_USR__/bin:/sbin:/bin"

def fail(message: str) -> NoReturn:
    emit("failed", level="error", reason=message)
    print(f"fatal: {message}", file=sys.stderr)
    raise SystemExit(1)


def require_primary_gpg() -> None:
    """The fixed native gate owns the bounded host-user-manager transaction."""
    helper = require_root_owned_executable(
        "native primary GPG admission gate",
        "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-credential-gate",
    )
    try:
        # The native gate has a 130-second caller budget, then bounded direct
        # child reaping and an exact-unit stop request. Leave room for both.
        result = subprocess.run([helper], cwd="/", env=managed_subprocess_environment(),
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, timeout=145)
    except subprocess.TimeoutExpired:
        fail("primary GPG admission gate timed out; application launch denied")
    except OSError:
        fail("primary GPG unlock service is unavailable; application launch denied")
    if result.returncode:
        reason = {2: "primary GPG unlock is unavailable", 3: "primary GPG unlock was cancelled",
                  4: "primary GPG unlock proof failed", 5: "primary GPG unlock timed out",
                  6: "primary GPG unlock cleanup could not be confirmed"}.get(
                      result.returncode, "primary GPG unlock service failed")
        fail(reason + "; application launch denied")


def validate_absolute_path(label: str, value: str) -> None:
    if not value or not value.startswith("/"):
        fail(f"{label} must be an absolute path: {value or 'unset'}")


def require_root_owned_executable(label: str, path: str) -> str:
    validate_absolute_path(label, path)
    try:
        metadata = os.lstat(path)
    except OSError as exc:
        fail(f"{label} is unavailable: {path}: {exc}")
    if (
        stat.S_ISLNK(metadata.st_mode)
        or not stat.S_ISREG(metadata.st_mode)
        # A user-service filesystem namespace omits the host-root UID map.
        # Use the same validated /usr ownership anchor as package bootstrap;
        # never special-case or blindly trust the numeric overflow UID.
        or metadata.st_uid != system_owner()[0]
        or metadata.st_mode & (stat.S_IWGRP | stat.S_IWOTH)
        or not os.access(path, os.X_OK)
    ):
        fail(f"{label} must be a root-owned executable regular file: {path}")
    return path


def managed_subprocess_environment() -> dict[str, str]:
    return {
        "PATH": MANAGED_PATH,
        "LANG": "C.UTF-8",
        "LC_ALL": "C.UTF-8",
        "TZ": "UTC",
    }


_NATIVE_BASE_INPUTS = (
    "XDG_ACTIVATION_TOKEN", "COLORTERM", "LANG", "LC_ALL", "LC_CTYPE",
    "TERM", "TZ", "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY",
    "QT_QPA_PLATFORMTHEME", "SDL_VIDEODRIVER", "CLUTTER_BACKEND",
)


def native_environment_input() -> dict[str, str]:
    return {"PATH": MANAGED_PATH, **{
        name: os.environ[name] for name in _NATIVE_BASE_INPUTS if name in os.environ
    }}

