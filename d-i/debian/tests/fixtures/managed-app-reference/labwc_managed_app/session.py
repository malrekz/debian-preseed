"""Systemd session ownership for long-running managed applications."""

from __future__ import annotations

import os
import re
import subprocess
import uuid
from urllib.parse import unquote, urlsplit

from . import diagnostics
from .recovery import assert_launch_allowed
from .integrity import system_owner
from .environment import (
    desktop_activation_environment, native_environment_input, accept_native_environment,
    CHATGPT_DEVOPS_ENVIRONMENT_RESERVED, CHATGPT_FORBIDDEN_AMBIENT_ENVIRONMENT,
)

from .runtime import (
    current_user_home,
    current_user_name,
    current_user_runtime_dir,
    current_user_runtime_socket,
    fail,
    managed_subprocess_environment,
    require_root_owned_executable,
    validate_runtime_entry_name,
    validate_session_bus_address,
)

MANAGED_APP_PATH = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app"
CHATGPT_SESSION_PATH = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-chatgpt-session"
SESSION_DISPATCH_PATH = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-dispatch"
BITWARDEN_SESSION_UNIT_MARKER = "LABWC_MANAGED_APP_SESSION_UNIT"
NATIVE_SESSION_UNIT_MARKER = "LABWC_NATIVE_APP_SESSION_UNIT"
WAYLAND_COMPAT_SESSION_UNIT_MARKER = (
    "LABWC_MANAGED_WAYLAND_COMPAT_SESSION_UNIT"
)


def menu_action_wait_arguments() -> list[str]:
    """A timing request, never an authorization or sandbox-bypass flag.

    Consume this only in the launcher; do not export it into payload services.
    Ordinary desktop launches stay detached.
    """
    return ["--wait"] if os.environ.get("LABWC_MENU_ACTION_WAIT") == "1" else []


def _session_unit(prefix: str) -> str:
    if re.fullmatch(r"labwc-[a-z0-9-]+", prefix) is None:
        fail("invalid managed session unit prefix")
    unit = f"{prefix}-{uuid.uuid4().hex}.service"
    diagnostics.register_unit(unit, prefix)
    return unit


def _consume_session_marker(name: str, prefix: str, requested_mode: str) -> str | None:
    """Accept reentry only inside the expected manager-owned service cgroup.

    The flag is a loop guard, not authority by itself. Consume it before any
    payload is created so subsequently launched applications get new services.
    """
    marker = os.environ.pop(name, "")
    if not marker:
        return None
    if marker != "1":
        fail(f"{name} has an invalid value")
    if name == BITWARDEN_SESSION_UNIT_MARKER and prefix == "labwc-bitwarden":
        application = "bitwarden"
    elif name == NATIVE_SESSION_UNIT_MARKER and prefix.startswith("labwc-native-"):
        application = prefix.removeprefix("labwc-native-")
        if application in {"bitwarden", "discord", "zoom"}:
            fail("invalid managed session reentry scope")
    else:
        fail("invalid managed session reentry scope")
    helper = require_root_owned_executable(
        "native session discovery", "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-discover")
    operation = "--prepare-reentry"
    try:
        outcome = subprocess.run(
            [helper, operation, application, requested_mode],
            env=native_environment_input(), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=7, check=False,
        )
    except (OSError, subprocess.TimeoutExpired):
        fail("native managed session reentry unavailable")
    if outcome.returncode:
        fail("native managed session reentry rejected")
    return accept_native_environment(application, outcome.stdout, requested_mode)


def desktop_entry_id(reference: str) -> str:
    """Reduce a desktop entry's %k expansion to an inert, exact ID.

    Never open or interpret the supplied desktop file. The native policy
    resolves the ID and independently admits the registered application.
    """
    if not isinstance(reference, str) or not 1 <= len(reference) <= 4096:
        fail("invalid managed desktop entry reference")
    if reference.startswith("file:"):
        try:
            uri = urlsplit(reference)
            if uri.netloc not in {"", "localhost"} or uri.query or uri.fragment:
                fail("non-local desktop entry reference")
            reference = unquote(uri.path, encoding="utf-8", errors="strict")
        except (ValueError, UnicodeError):
            fail("invalid managed desktop entry reference")
    if any(ord(ch) < 32 or ord(ch) == 127 for ch in reference):
        fail("invalid managed desktop entry reference")
    if "/" in reference:
        if not reference.startswith("/") or any(part in {"", ".", ".."} for part in reference[1:].split("/")):
            fail("invalid managed desktop entry path")
        reference = reference.rsplit("/", 1)[-1]
    if (len(reference) > 255 or
            re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9_.-]*\.desktop", reference) is None):
        fail("invalid managed desktop entry ID")
    return reference


def registered_desktop_id(application: str) -> str:
    """Resolve a known executable's registered alias without a second map."""
    if re.fullmatch(r"[a-z][a-z0-9-]{0,63}", application) is None:
        fail("invalid managed application identity")
    helper = require_root_owned_executable(
        "native session discovery", "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-discover")
    try:
        outcome = subprocess.run(
            [helper, "--resolve-application-desktop", application],
            env=native_environment_input(), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=7, check=False,
        )
        if outcome.returncode or not 9 <= len(outcome.stdout) <= 255:
            fail("registered desktop identity lookup rejected")
        desktop_id = outcome.stdout.decode("ascii")
    except (OSError, UnicodeError, subprocess.TimeoutExpired):
        fail("registered desktop identity lookup unavailable")
    if desktop_entry_id(desktop_id) != desktop_id:
        fail("invalid registered desktop identity")
    return desktop_id


def admit_named_reentry(application: str, mode: str) -> str:
    # A private reentry request is never allowed to submit another unit.
    bitwarden = application == "bitwarden"
    marker = BITWARDEN_SESSION_UNIT_MARKER if bitwarden else NATIVE_SESSION_UNIT_MARKER
    other = NATIVE_SESSION_UNIT_MARKER if bitwarden else BITWARDEN_SESSION_UNIT_MARKER
    if os.environ.get(marker) != "1" or os.environ.get(other):
        fail("missing or conflicting managed session reentry marker")
    prefix = "labwc-bitwarden" if bitwarden else "labwc-native-" + application
    admitted = _consume_session_marker(marker, prefix, mode)
    if admitted is None or system_owner()[0] != 0:
        fail("managed session reentry did not admit host ownership")
    return admitted


def reject_ambient_reentry() -> None:
    if any(os.environ.get(name) for name in (
            BITWARDEN_SESSION_UNIT_MARKER, NATIVE_SESSION_UNIT_MARKER,
            WAYLAND_COMPAT_SESSION_UNIT_MARKER)):
        fail("managed service markers require the private reentry protocol")


def native_session_dispatch_argv(
    dispatcher: str, app_name: str, mode: str, extra_args: list[str],
) -> list[str]:
    """Allocate the diagnostic unit identity; the native owner builds its service."""
    assert_launch_allowed()
    if app_name in {"discord", "zoom"}:
        fail("retired managed application")
    if app_name == "bitwarden":
        prefix = "labwc-bitwarden"
    else:
        prefix = f"labwc-native-{app_name}"
    unit = _session_unit(prefix)
    wait = app_name == "chatgpt" or bool(menu_action_wait_arguments())
    return [dispatcher, "--dispatch", app_name, mode, unit,
            "--wait" if wait else "--detach", "--", *extra_args]


def managed_session_unit_environment(
    application_label: str, *, require_session_owner: bool = True,
    native_bus_fallback: bool = False,
) -> dict[str, str]:
    if require_session_owner and os.environ.get("LABWC_SESSION_OWNER") != "desktop":
        fail(f"{application_label} requires the managed Labwc desktop session")
    home_dir = current_user_home()
    user_name = current_user_name()
    runtime_dir = current_user_runtime_dir()
    raw_bus_address = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    if native_bus_fallback and not raw_bus_address:
        # A terminal/SSH environment can omit the address while the same
        # user's desktop and manager are active. Resolve only the existing,
        # owned socket in the validated private runtime directory. Explicit
        # foreign/malformed addresses still fail; no bus is spawned here.
        raw_bus_address = "unix:path=" + current_user_runtime_socket("DBUS session bus", "bus")
    session_bus_address = validate_session_bus_address(raw_bus_address)
    environment = managed_subprocess_environment()
    environment.update(desktop_activation_environment())
    environment.update(
        {
            "HOME": home_dir,
            "USER": user_name,
            "LOGNAME": user_name,
            "XDG_RUNTIME_DIR": runtime_dir,
            "DBUS_SESSION_BUS_ADDRESS": session_bus_address,
            "SYSTEMD_COLORS": "0",
            "LABWC_SESSION_OWNER": "desktop",
        }
    )
    environment.update(diagnostics.context())
    return environment


def native_dispatch_environment_input(app_name: str) -> dict[str, str]:
    """Pass only launch inputs; the native owner constructs account identity."""
    environment = managed_subprocess_environment()
    environment.update(desktop_activation_environment())
    environment.update(diagnostics.context())
    for name in ("DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY", "LABWC_SESSION_OWNER"):
        if name in os.environ:
            environment[name] = os.environ[name]
    if app_name != "bitwarden" and not environment.get("WAYLAND_DISPLAY"):
        # Rare missing-display recovery retains its separate, read-only
        # AppArmor domain. It validates the bus and account before querying.
        address = environment.get("DBUS_SESSION_BUS_ADDRESS", "").strip()
        if not address:
            address = f"unix:path=__INSTALLER_PATH_DIR_RUN_USER__/{os.getuid()}/bus"
        environment["WAYLAND_DISPLAY"] = recover_session_wayland_display(address)
        environment["DBUS_SESSION_BUS_ADDRESS"] = address
    return environment


def bitwarden_session_unit_environment() -> dict[str, str]:
    return native_dispatch_environment_input("bitwarden")


def recover_session_wayland_display(address: str) -> str:
    """Recover only the active user manager's validated native display."""
    helper = require_root_owned_executable(
        "native session discovery", "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-discover")
    try:
        result = subprocess.run(
            [helper, "--recover-wayland", address],
            env=managed_subprocess_environment(), stdin=subprocess.DEVNULL,
            stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=7, check=False,
        )
        data = result.stdout
        if result.returncode or not 2 <= len(data) <= 129 or not data.endswith(b"\n"):
            fail("cannot recover the active Labwc display")
        display = data[:-1].decode("ascii")
    except (OSError, UnicodeError, KeyError, ValueError, subprocess.TimeoutExpired) as exc:
        fail(f"cannot recover the active Labwc display: {type(exc).__name__}")
    display = validate_runtime_entry_name("WAYLAND_DISPLAY", display)
    if display == "bus":
        fail("Wayland display must not identify the session bus")
    return display


def native_session_wayland_display(environment: dict[str, str]) -> str:
    """Generic launcher retains explicit display/socket checks until cutover."""
    display = os.environ.get("WAYLAND_DISPLAY", "")
    if not display:
        display = recover_session_wayland_display(environment["DBUS_SESSION_BUS_ADDRESS"])
    display = validate_runtime_entry_name("WAYLAND_DISPLAY", display)
    if display == "bus":
        fail("Wayland display must not identify the session bus")
    current_user_runtime_socket("Wayland socket", display)
    return display


def redirect_bitwarden_to_session_unit(mode: str, extra_args: list[str]) -> str | None:
    admitted = _consume_session_marker(BITWARDEN_SESSION_UNIT_MARKER, "labwc-bitwarden", mode)
    if admitted is not None:
        return admitted

    dispatcher = require_root_owned_executable("native session dispatcher", SESSION_DISPATCH_PATH)
    environment = bitwarden_session_unit_environment()
    argv = native_session_dispatch_argv(dispatcher, "bitwarden", mode, extra_args)
    try:
        os.execve(dispatcher, argv, environment)
    except OSError as exc:
        fail(f"failed to create the managed Bitwarden session unit: {exc}")


def redirect_native_from_private_users(
    app_name: str, mode: str, extra_args: list[str],
) -> str | None:
    """Re-enter the host user manager before checking host-owned app data.

    The compositor's filesystem sandbox implicitly creates a user namespace.
    In it root and supplementary group ownership cannot be distinguished.
    Do not weaken all the later ownership checks or alter that sandbox: ask
    the same user's manager to execute the existing wrapper outside it.
    Only ChatGPT retains its private output pipes. Other applications use
    private file capture, never the panel/compositor stdout descriptors.
    """
    admitted = _consume_session_marker(NATIVE_SESSION_UNIT_MARKER, f"labwc-native-{app_name}", mode)
    private_users = system_owner()[0] != 0
    if admitted is not None:
        if private_users:
            fail("managed application user manager still hides host ownership")
        # Native reentry has already checked the Tor no-swap cgroup contract.
        return admitted
    assert_launch_allowed()
    # Every native launch gets its own service, including terminal launches.
    # Tuta requires the Secret Service provider because its GUI cannot open
    # without it. Pull the provider into the transaction and order behind it,
    # but do not use Requisite: Requisite fails the launch immediately when a
    # session target has not finished activating the provider, which produced
    # the observed transient "result=dependency" unit failures. The bounded
    # readiness preflight below still refuses to start Tuta when Secret Service
    # is genuinely unavailable.
    dispatcher = require_root_owned_executable("native session dispatcher", SESSION_DISPATCH_PATH)
    environment = native_dispatch_environment_input(app_name)
    if app_name == "chatgpt":
        if (os.environ.get("DEVOPS_DE_ACTIVE") == "1"
                and os.environ.get("DEVOPS_DE_ENVIRONMENT_READY") == "1"):
            for name, value in os.environ.items():
                if (name in CHATGPT_DEVOPS_ENVIRONMENT_RESERVED
                        or name in {"LABWC_SESSION_APP", "LABWC_SESSION_NESTED",
                                    "LABWC_SESSION_OWNER", "LABWC_MENU_ACTION_WAIT",
                                    BITWARDEN_SESSION_UNIT_MARKER, NATIVE_SESSION_UNIT_MARKER,
                                    WAYLAND_COMPAT_SESSION_UNIT_MARKER}
                        or name.startswith("SYSTEMD_")):
                    continue
                if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", name) is None:
                    fail("ChatGPT received an invalid environment variable name")
                # Reject loader/shell injection before execing systemd-run,
                # not just later in the host-side application validator.
                if (name in CHATGPT_FORBIDDEN_AMBIENT_ENVIRONMENT
                        or name in {"DBUS_SYSTEM_BUS_ADDRESS", "GCONV_PATH", "GLIBC_TUNABLES"}
                        or name.startswith(("LD_", "BASH_FUNC_"))):
                    if value:
                        fail(f"ChatGPT launcher forbids ambient environment variable: {name}")
                    continue
                # The native dispatcher reconstructs account/bus identity.
                environment[name] = value
        else:
            # Do not inherit stale activation markers from the user manager.
            # The host-side launcher will apply the authoritative fragment.
            environment["DEVOPS_DE_ACTIVE"] = "0"
            environment["DEVOPS_DE_ENVIRONMENT_READY"] = "0"
    argv = native_session_dispatch_argv(dispatcher, app_name, mode, extra_args)
    try:
        os.execve(dispatcher, argv, environment)
    except OSError as exc:
        fail(f"failed to create the managed {app_name} session unit: {exc}")
