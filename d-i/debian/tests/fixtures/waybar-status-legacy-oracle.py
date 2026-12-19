# Historical descriptor/exec behavior oracle; isolated tests only.
"""Close Waybar-owned FDs before entering fixed helper profiles.

This executable shares waybar's AppArmor attachment. It does not
widen the destination helper profiles to accept inherited rfkill, procfs or
menu-file descriptors. Status reads and explicit direct callbacks have separate
fixed argv contracts; a direct action never enters the status allowlist.
"""
from __future__ import annotations
import os
import sys

COMMANDS = {
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-battery",),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-battery", "--watch"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-events", "notifications"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-events", "capture"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state", "status", "cpu"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state", "status", "memory"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state", "status", "storage"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state", "status", "taskview"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-waybar-state", "status", "wayscriber"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat", "watch"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-notifications", "status"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-capture", "status"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-brightness-control", "status"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-bluetooth", "status"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-keyboard-layout", "status"),
}
# High-frequency scroll and calendar callbacks already own their operation.
# Do not create a transient manager unit for each scroll tick.
DIRECT_COMMANDS = {
    ("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-brightness-control", "up"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-brightness-control", "down"),
    ("__INSTALLER_PATH_DIR_USR__/bin/wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "1%+", "--limit", "1.2"),
    ("__INSTALLER_PATH_DIR_USR__/bin/wpctl", "set-volume", "@DEFAULT_AUDIO_SINK@", "1%-"),
    ("__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-calendar-popup-control", "open"),
}
BLOCKED_ENVIRONMENT = (
    "LD_PRELOAD", "LD_AUDIT", "LD_LIBRARY_PATH", "PYTHONPATH", "PYTHONHOME",
    "GI_TYPELIB_PATH", "GIO_MODULE_DIR", "GTK_MODULES", "DISPLAY", "XAUTHORITY",
)


def command(arguments: list[str]) -> tuple[str, ...]:
    direct = bool(arguments and arguments[0] == "--direct")
    raw = arguments[1:] if direct else arguments
    if not raw or len(raw) > (6 if direct else 3):
        raise ValueError("exactly one managed Waybar command is required")
    executable, *parameters = raw
    if "/" not in executable:
        executable = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/" + executable
    result = (executable, *parameters)
    if result not in (DIRECT_COMMANDS if direct else COMMANDS):
        raise ValueError("unapproved Waybar command")
    return result


def close_inherited_fds() -> None:
    # CPython implements closerange with the kernel close_range/closefrom fast
    # path where available. This API takes a C int; sys.maxsize overflows on
    # 64-bit Python. Linux descriptors are strictly below this INT_MAX bound.
    os.closerange(3, 2147483647)


def main(arguments: list[str]) -> None:
    if os.getuid() == 0 or os.geteuid() != os.getuid():
        raise ValueError("status helpers require an unprivileged desktop user")
    argv = command(arguments)
    close_inherited_fds()
    # Fixed argv, no shell expansion, no eval, no command or profile override.
    environment = {key: value for key, value in os.environ.items()
                   if key not in BLOCKED_ENVIRONMENT}
    os.execve(argv[0], argv, environment)

