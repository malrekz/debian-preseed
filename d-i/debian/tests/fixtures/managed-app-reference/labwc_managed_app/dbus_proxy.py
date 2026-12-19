"""Filtered D-Bus proxy lifecycle for managed application sandboxes."""

from __future__ import annotations

# Source-only historical parity fixtures. Installed D-Bus preparation and
# lifecycle are owned by the native supervisor; never import at runtime.

from collections.abc import Callable
from dataclasses import dataclass
import io
import os
import re
import signal
import socket
import stat
import subprocess
import time
from typing import NoReturn

from .profiles import (
    NOTIFICATIONS_DBUS_NAME,
    PORTAL_DBUS_BROADCAST_RULE,
    PORTAL_DBUS_NAMESPACE,
)


SYSTEM_BUS_SOCKET_PATH = "__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket"
SYSTEM_BUS_ADDRESS = f"unix:path={SYSTEM_BUS_SOCKET_PATH}"
# Firefox's battery observer needs only UPower enumeration and property reads.
# Do not expose a general system bus or any device/power control methods.
READ_ONLY_UPOWER_POLICY = (
    "--see=org.freedesktop.UPower",
    "--call=org.freedesktop.UPower=org.freedesktop.UPower.EnumerateDevices@/org/freedesktop/UPower",
    "--call=org.freedesktop.UPower=org.freedesktop.UPower.GetDisplayDevice@/org/freedesktop/UPower",
    *(
        f"--call=org.freedesktop.UPower=org.freedesktop.DBus.Properties.{method}@{path}"
        for method in ("Get", "GetAll")
        for path in ("/org/freedesktop/UPower", "/org/freedesktop/UPower/devices/*")
    ),
    "--broadcast=org.freedesktop.UPower=org.freedesktop.DBus.Properties.PropertiesChanged@/org/freedesktop/UPower/*",
    "--broadcast=org.freedesktop.UPower=org.freedesktop.UPower.DeviceAdded@/org/freedesktop/UPower",
    "--broadcast=org.freedesktop.UPower=org.freedesktop.UPower.DeviceRemoved@/org/freedesktop/UPower",
)
PROXY_READY_TIMEOUT_SECONDS = 5
PROXY_STOP_TIMEOUT_SECONDS = 2
PROXY_DIAGNOSTIC_MAX_CHARACTERS = 8_192
# xdg-dbus-proxy accepts a dot-prefix wildcard for a namespace, but does not
# accept arbitrary globbing. Keep the wildcard optional and terminal so a
# profile can request e.g. org.freedesktop.portal.* without admitting a
# caller-controlled pattern or an embedded wildcard.
DBUS_NAME_RE = re.compile(
    r"[A-Za-z_][A-Za-z0-9_-]*(?:\.[A-Za-z_][A-Za-z0-9_-]*)*(?:\.\*)?\Z"
)
DBUS_POLICY_ARGUMENT_PREFIXES = (
    "--see=",
    "--talk=",
    "--own=",
    "--call=",
    "--broadcast=",
)


@dataclass(frozen=True)
class ProxyRuntime:
    """Runtime operations supplied by the stable sandbox facade."""

    fail: Callable[[str], NoReturn]
    require_root_owned_executable: Callable[[str, str], str]
    managed_subprocess_environment: Callable[[], dict[str, str]]
    validate_session_bus_address: Callable[[str], str]


@dataclass(frozen=True)
class ProxySpec:
    root: str
    name: str
    address: str
    rules: tuple[str, ...]

    @property
    def path(self) -> str:
        return os.path.join(self.root, self.name)


def plan_filtered_dbus_proxy(temp_root: str, proxy_name: str, bus_address: str,
                             policy_arguments: tuple[str, ...], *, runtime: ProxyRuntime) -> ProxySpec:
    """Data only. The native parent owns creation and readiness."""
    if (proxy_name not in {"session-bus", "system-bus"} or not os.path.isabs(temp_root)
            or os.path.normpath(temp_root) != temp_root):
        runtime.fail("invalid managed filtered proxy destination")
    try:
        rules = _validated_policy_arguments(policy_arguments)
    except ValueError as exc:
        runtime.fail(str(exc))
    return ProxySpec(temp_root, proxy_name, bus_address, rules)


class _ProxyStartupError(Exception):
    """Startup failure before proxy ownership is transferred."""


def _close_socket(sock: socket.socket | None) -> None:
    if sock is None:
        return
    try:
        sock.close()
    except OSError:
        pass


def _bounded_proxy_stderr(proxy_process: subprocess.Popen | None) -> str:
    if proxy_process is None:
        return ""
    stderr_pipe = proxy_process.stderr
    if stderr_pipe is None or stderr_pipe.closed:
        return ""
    try:
        if isinstance(stderr_pipe, (io.StringIO, io.BytesIO)):
            payload = stderr_pipe.read(PROXY_DIAGNOSTIC_MAX_CHARACTERS + 1)
        else:
            # Reaping the direct proxy does not prove that every inherited
            # writer has closed stderr. Never wait for EOF during teardown.
            fd = stderr_pipe.fileno()
            os.set_blocking(fd, False)
            payload = os.read(fd, PROXY_DIAGNOSTIC_MAX_CHARACTERS + 1)
    except (OSError, ValueError):
        payload = ""
    finally:
        try:
            stderr_pipe.close()
        except OSError:
            pass
    if not isinstance(payload, str):
        payload = payload.decode("utf-8", errors="replace")
    truncated = len(payload) > PROXY_DIAGNOSTIC_MAX_CHARACTERS
    payload = payload[:PROXY_DIAGNOSTIC_MAX_CHARACTERS]
    message = " ".join(payload.replace("\0", "\\0").split())
    if truncated:
        message = f"{message} [truncated]" if message else "[truncated]"
    return message


def _proxy_socket_problem(proxy_socket: str) -> str | None:
    try:
        socket_stat = os.lstat(proxy_socket)
    except OSError as exc:
        return f"socket is unavailable: {exc}"
    if stat.S_ISLNK(socket_stat.st_mode):
        return "socket path is a symlink"
    if not stat.S_ISSOCK(socket_stat.st_mode):
        return "socket path is not a socket"
    if socket_stat.st_nlink != 1:
        return "socket path has an unexpected link count"
    if socket_stat.st_uid != os.getuid():
        return (
            "socket has the wrong owner: "
            f"expected={os.getuid()} actual={socket_stat.st_uid}"
        )
    socket_mode = stat.S_IMODE(socket_stat.st_mode)
    if socket_mode & (0o077 | stat.S_ISUID | stat.S_ISGID | stat.S_ISVTX):
        return "socket path is accessible by another user"
    return None


def _validated_dbus_names(label: str, names: tuple[str, ...]) -> tuple[str, ...]:
    if not isinstance(names, tuple):
        raise ValueError(f"{label} must be a tuple")
    result: list[str] = []
    seen: set[str] = set()
    for name in names:
        if (
            not isinstance(name, str)
            or len(name) > 255
            or DBUS_NAME_RE.fullmatch(name) is None
        ):
            raise ValueError(f"{label} contains an invalid D-Bus name")
        if name not in seen:
            seen.add(name)
            result.append(name)
    return tuple(result)


def _validated_policy_arguments(
    policy_arguments: tuple[str, ...],
) -> tuple[str, ...]:
    if not isinstance(policy_arguments, tuple):
        raise ValueError("D-Bus proxy policy arguments must be a tuple")
    for argument in policy_arguments:
        if (
            not isinstance(argument, str)
            or len(argument) > 1024
            or any(ord(character) < 0x20 for character in argument)
            or not argument.startswith(DBUS_POLICY_ARGUMENT_PREFIXES)
        ):
            raise ValueError("D-Bus proxy policy contains an invalid argument")
    return policy_arguments


def _unlink_proxy_socket(proxy_socket: str | None) -> None:
    if proxy_socket is None:
        return
    try:
        # Never remove an unexpected regular file or symlink after a
        # rejected startup. The containing root is private to the launch.
        info = os.lstat(proxy_socket)
        if not stat.S_ISSOCK(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1:
            return
        os.unlink(proxy_socket)
    except FileNotFoundError:
        pass
    except OSError:
        # Cleanup must not hide the payload status or an earlier failure.
        pass


def stop_dbus_proxy(
    proxy_process: subprocess.Popen | None,
    proxy_lifecycle: socket.socket | None,
    proxy_socket: str | None = None,
    *,
    deadline: float | None = None,
) -> str:
    """Stop one proxy and close every wrapper-owned resource.

    Closing the lifecycle socket is the normal xdg-dbus-proxy shutdown path.
    Signals are bounded fallbacks. Diagnostics are collected only after the
    child has been reaped, using a nonblocking read even if a descendant
    retains the pipe. Diagnostics must never hold up sandbox teardown.
    """

    _close_socket(proxy_lifecycle)
    if deadline is not None:
        from .compat_protocol import stop_processes
        stopped = stop_processes([proxy_process], deadline)
        diagnostics = _bounded_proxy_stderr(proxy_process) if stopped else "xdg-dbus-proxy cleanup deadline expired"
        if stopped:
            _unlink_proxy_socket(proxy_socket)
        return diagnostics
    if proxy_process is not None and proxy_process.poll() is None:
        try:
            proxy_process.wait(timeout=PROXY_STOP_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            try:
                proxy_process.send_signal(signal.SIGTERM)
            except OSError:
                pass
            try:
                proxy_process.wait(timeout=PROXY_STOP_TIMEOUT_SECONDS)
            except subprocess.TimeoutExpired:
                try:
                    proxy_process.kill()
                except OSError:
                    pass
                try:
                    proxy_process.wait(timeout=PROXY_STOP_TIMEOUT_SECONDS)
                except subprocess.TimeoutExpired:
                    pass
    if proxy_process is not None and proxy_process.poll() is None:
        stderr_pipe = proxy_process.stderr
        if stderr_pipe is not None and not stderr_pipe.closed:
            try:
                stderr_pipe.close()
            except OSError:
                pass
        diagnostics = "xdg-dbus-proxy could not be reaped"
    else:
        diagnostics = _bounded_proxy_stderr(proxy_process)
    if proxy_process is None or proxy_process.poll() is not None:
        _unlink_proxy_socket(proxy_socket)
    return diagnostics


def _fail_started_proxy(
    message: str,
    proxy_process: subprocess.Popen | None,
    proxy_lifecycle: socket.socket | None,
    proxy_socket: str | None,
    *,
    runtime: ProxyRuntime,
) -> NoReturn:
    diagnostics = stop_dbus_proxy(
        proxy_process,
        proxy_lifecycle,
        proxy_socket,
    )
    suffix = f": {diagnostics}" if diagnostics else ""
    runtime.fail(f"{message}{suffix}")


def require_running_dbus_proxy(
    proxy_process: subprocess.Popen | None,
    proxy_socket: str | None,
    *,
    runtime: ProxyRuntime,
) -> None:
    """Fail closed if a configured proxy cannot serve the payload."""

    if proxy_process is None and proxy_socket is None:
        return
    if proxy_process is None or proxy_socket is None:
        runtime.fail("managed D-Bus proxy state is incomplete")
    status = proxy_process.poll()
    if status is not None:
        diagnostics = _bounded_proxy_stderr(proxy_process)
        suffix = f": {diagnostics}" if diagnostics else ""
        runtime.fail(
            "xdg-dbus-proxy exited before the managed payload launch "
            f"(status {status}){suffix}"
        )
    problem = _proxy_socket_problem(proxy_socket)
    if problem is not None:
        runtime.fail(
            "xdg-dbus-proxy socket became unsafe before the managed payload "
            f"launch: {proxy_socket}: {problem}"
        )


def require_running_dbus_proxies(
    proxies: list[
        tuple[subprocess.Popen | None, str | None, socket.socket | None]
    ],
    *,
    runtime: ProxyRuntime,
) -> None:
    for proxy_process, proxy_socket, _proxy_lifecycle in proxies:
        require_running_dbus_proxy(
            proxy_process,
            proxy_socket,
            runtime=runtime,
        )


def start_filtered_dbus_proxy(
    temp_root: str,
    proxy_name: str,
    bus_address: str,
    policy_arguments: tuple[str, ...],
    *,
    runtime: ProxyRuntime,
) -> tuple[subprocess.Popen | None, str | None, socket.socket | None]:
    if not re.fullmatch(r"[A-Za-z0-9._-]{1,64}", proxy_name):
        runtime.fail(f"invalid D-Bus proxy name: {proxy_name or 'unset'}")
    if (
        not os.path.isabs(temp_root)
        or os.path.normpath(temp_root) != temp_root
        or os.path.realpath(temp_root) != temp_root
    ):
        runtime.fail(f"D-Bus proxy temporary root is unsafe: {temp_root}")
    try:
        temp_root_stat = os.lstat(temp_root)
    except OSError as exc:
        runtime.fail(f"D-Bus proxy temporary root is unavailable: {temp_root}: {exc}")
    if (
        stat.S_ISLNK(temp_root_stat.st_mode)
        or not stat.S_ISDIR(temp_root_stat.st_mode)
        or temp_root_stat.st_uid != os.getuid()
        or stat.S_IMODE(temp_root_stat.st_mode) != 0o700
    ):
        runtime.fail(
            "D-Bus proxy temporary root must be a private directory owned by "
            f"the current user: {temp_root}"
        )

    proxy_launcher = runtime.require_root_owned_executable(
        "native filtered D-Bus proxy launcher",
        "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-dbus-proxy-start",
    )
    proxy_socket = os.path.join(temp_root, proxy_name)
    if os.path.lexists(proxy_socket):
        runtime.fail(
            "refusing to replace a pre-existing D-Bus proxy socket path: "
            f"{proxy_socket}"
        )

    try:
        validated_policy_arguments = _validated_policy_arguments(policy_arguments)
    except ValueError as exc:
        runtime.fail(str(exc))

    readiness_parent = None
    readiness_child = None
    try:
        readiness_parent, readiness_child = socket.socketpair()
        readiness_parent.settimeout(PROXY_READY_TIMEOUT_SECONDS)
    except OSError as exc:
        _close_socket(readiness_parent)
        _close_socket(readiness_child)
        runtime.fail(f"cannot create the D-Bus proxy readiness channel: {exc}")

    # The native child authenticates the fixed packaged proxy and the
    # already-selected upstream, validates the lifecycle descriptor and
    # private socket again, and execs directly without a second child.
    proxy_argv = [
        proxy_launcher,
        str(readiness_child.fileno()),
        temp_root,
        proxy_name,
        bus_address,
        *validated_policy_arguments,
    ]
    try:
        proxy = subprocess.Popen(
            proxy_argv,
            cwd="/",
            env=runtime.managed_subprocess_environment(),
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.PIPE,
            pass_fds=[readiness_child.fileno()],
            umask=0o077,
            text=True,
            errors="replace",
        )
    except OSError as exc:
        _close_socket(readiness_child)
        _close_socket(readiness_parent)
        runtime.fail(f"cannot start xdg-dbus-proxy: {exc}")
    except BaseException:
        _close_socket(readiness_child)
        _close_socket(readiness_parent)
        raise
    # Until readiness is confirmed this function, not the caller, owns
    # the process and both channel endpoints. Cancellation must retire
    # the child before transferring (or abandoning) that ownership.
    try:
        _close_socket(readiness_child)
        try:
            readiness = readiness_parent.recv(1)
        except TimeoutError as exc:
            raise _ProxyStartupError(
                "xdg-dbus-proxy did not become ready before timeout"
            ) from exc
        except OSError as exc:
            raise _ProxyStartupError(
                f"cannot read xdg-dbus-proxy readiness: {exc}"
            ) from exc
        if readiness == b"":
            status = proxy.poll()
            status_suffix = f" (status {status})" if status is not None else ""
            raise _ProxyStartupError(
                "xdg-dbus-proxy closed its readiness channel without signaling "
                f"readiness{status_suffix}"
            )
        try:
            readiness_parent.settimeout(None)
        except OSError as exc:
            raise _ProxyStartupError(
                f"cannot preserve the xdg-dbus-proxy lifecycle channel: {exc}"
            ) from exc
        status = proxy.poll()
        if status is not None:
            raise _ProxyStartupError(
                "xdg-dbus-proxy exited immediately after signaling readiness "
                f"(status {status})"
            )
        problem = _proxy_socket_problem(proxy_socket)
        if problem is not None:
            raise _ProxyStartupError(
                "xdg-dbus-proxy did not create a safe sandbox socket at "
                f"{proxy_socket}: {problem}"
            )
    except _ProxyStartupError as exc:
        _fail_started_proxy(str(exc), proxy, readiness_parent, proxy_socket, runtime=runtime)
    except BaseException:
        try:
            _close_socket(readiness_child)
        finally:
            stop_dbus_proxy(proxy, readiness_parent, proxy_socket)
        raise
    return proxy, proxy_socket, readiness_parent


def plan_session_bus_proxy(
    temp_root: str,
    additional_talk_names: tuple[str, ...] = (),
    additional_own_names: tuple[str, ...] = (),
    *,
    required: bool = False,
    compatibility: bool = False,
    runtime: ProxyRuntime,
) -> ProxySpec | None:
    raw_bus_address = os.environ.get("DBUS_SESSION_BUS_ADDRESS", "")
    if not raw_bus_address:
        if required:
            runtime.fail(
                "DBUS_SESSION_BUS_ADDRESS is required for the managed "
                "secret-storage sandbox"
            )
        return None

    bus_address = runtime.validate_session_bus_address(raw_bus_address)
    try:
        additional_talk_names = _validated_dbus_names(
            "additional D-Bus talk names",
            additional_talk_names,
        )
        additional_own_names = _validated_dbus_names(
            "additional D-Bus own names",
            additional_own_names,
        )
    except ValueError as exc:
        runtime.fail(str(exc))
    if compatibility:
        methods = (
            "OpenURI.OpenURI", "FileChooser.OpenFile", "FileChooser.SaveFile", "FileChooser.SaveFiles",
            "ScreenCast.CreateSession", "ScreenCast.SelectSources", "ScreenCast.Start", "ScreenCast.OpenPipeWireRemote",
            "Camera.AccessCamera", "Camera.OpenPipeWireRemote", "Settings.Read", "Settings.ReadAll",
        )
        policy_arguments = (
            f"--talk={NOTIFICATIONS_DBUS_NAME}",
            "--see=org.freedesktop.portal.Desktop",
            *(f"--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.{method}@/org/freedesktop/portal/desktop" for method in methods),
            "--call=org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.Get@/org/freedesktop/portal/desktop",
            "--call=org.freedesktop.portal.Desktop=org.freedesktop.DBus.Properties.GetAll@/org/freedesktop/portal/desktop",
            "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Request.Close@/org/freedesktop/portal/desktop/request/*",
            "--call=org.freedesktop.portal.Desktop=org.freedesktop.portal.Session.Close@/org/freedesktop/portal/desktop/session/*",
            "--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Request.Response@/org/freedesktop/portal/desktop/request/*",
            "--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Session.Closed@/org/freedesktop/portal/desktop/session/*",
            "--broadcast=org.freedesktop.portal.Desktop=org.freedesktop.portal.Settings.SettingChanged@/org/freedesktop/portal/desktop",
            *(f"--talk={bus_name}" for bus_name in additional_talk_names),
            *(f"--own={bus_name}" for bus_name in additional_own_names),
        )
    else:
        policy_arguments = (
            f"--talk={NOTIFICATIONS_DBUS_NAME}",
            f"--see={PORTAL_DBUS_NAMESPACE}",
            f"--talk={PORTAL_DBUS_NAMESPACE}",
            f"--call={PORTAL_DBUS_NAMESPACE}=*",
            f"--broadcast={PORTAL_DBUS_NAMESPACE}={PORTAL_DBUS_BROADCAST_RULE}",
            *(f"--talk={bus_name}" for bus_name in additional_talk_names),
            *(f"--own={bus_name}" for bus_name in additional_own_names),
        )
    return plan_filtered_dbus_proxy(
        temp_root,
        "session-bus",
        bus_address,
        policy_arguments,
        runtime=runtime,
    )


def start_session_bus_proxy(
    temp_root: str, additional_talk_names: tuple[str, ...] = (),
    additional_own_names: tuple[str, ...] = (), *, required: bool = False,
    compatibility: bool = False, runtime: ProxyRuntime,
) -> tuple[subprocess.Popen | None, str | None, socket.socket | None]:
    spec = plan_session_bus_proxy(temp_root, additional_talk_names, additional_own_names,
                                  required=required, compatibility=compatibility, runtime=runtime)
    if spec is None:
        return None, None, None
    return start_filtered_dbus_proxy(spec.root, spec.name, spec.address, spec.rules, runtime=runtime)


def plan_system_bus_proxy(
    temp_root: str,
    additional_talk_names: tuple[str, ...] = (),
    *,
    required: bool = False,
    policy_arguments: tuple[str, ...] = (),
    runtime: ProxyRuntime,
) -> ProxySpec | None:
    try:
        system_bus_stat = os.lstat(SYSTEM_BUS_SOCKET_PATH)
    except FileNotFoundError:
        if required:
            runtime.fail(
                f"system D-Bus socket is unavailable: {SYSTEM_BUS_SOCKET_PATH}"
            )
        return None
    except OSError as exc:
        runtime.fail(
            f"cannot inspect system D-Bus socket: {SYSTEM_BUS_SOCKET_PATH}: {exc}"
        )
    if (
        stat.S_ISLNK(system_bus_stat.st_mode)
        or not stat.S_ISSOCK(system_bus_stat.st_mode)
        or system_bus_stat.st_uid != 0
        or system_bus_stat.st_nlink != 1
    ):
        runtime.fail(
            "system D-Bus socket must be a socket, not a symlink: "
            f"{SYSTEM_BUS_SOCKET_PATH}"
        )

    try:
        additional_talk_names = _validated_dbus_names(
            "additional system D-Bus talk names",
            additional_talk_names,
        )
    except ValueError as exc:
        runtime.fail(str(exc))
    policy_arguments = (*policy_arguments, *(
        f"--talk={bus_name}" for bus_name in additional_talk_names
    ))
    return plan_filtered_dbus_proxy(
        temp_root,
        "system-bus",
        SYSTEM_BUS_ADDRESS,
        policy_arguments,
        runtime=runtime,
    )


def start_system_bus_proxy(
    temp_root: str, additional_talk_names: tuple[str, ...] = (), *,
    required: bool = False, policy_arguments: tuple[str, ...] = (), runtime: ProxyRuntime,
) -> tuple[subprocess.Popen | None, str | None, socket.socket | None]:
    spec = plan_system_bus_proxy(temp_root, additional_talk_names, required=required,
                                 policy_arguments=policy_arguments, runtime=runtime)
    if spec is None:
        return None, None, None
    return start_filtered_dbus_proxy(spec.root, spec.name, spec.address, spec.rules, runtime=runtime)


def _wait_proxy_children(processes: list[subprocess.Popen], deadline: float) -> None:
    for process in processes:
        if process.poll() is None:
            try:
                process.wait(timeout=max(0, deadline - time.monotonic()))
            except subprocess.TimeoutExpired:
                continue


def stop_dbus_proxies(
    proxies: list[tuple[subprocess.Popen | None, str | None, socket.socket | None]],
    *, deadline: float | None = None,
) -> bool:
    # Notify every child before waiting for any child. Otherwise a single
    # stalled proxy delays the normal EOF shutdown of every later proxy.
    for _, _, lifecycle in reversed(proxies):
        _close_socket(lifecycle)
    if deadline is not None:
        # Keep the compatibility supervisor's existing deadline semantics.
        for process, proxy_socket, _ in reversed(proxies):
            stop_dbus_proxy(process, None, proxy_socket, deadline=deadline)
        return all(process is None or process.poll() is not None for process, _, _ in proxies)

    processes = [process for process, _, _ in reversed(proxies) if process is not None]
    _wait_proxy_children(processes, time.monotonic() + PROXY_STOP_TIMEOUT_SECONDS)
    for action in (signal.SIGTERM, signal.SIGKILL):
        survivors = [process for process in processes if process.poll() is None]
        if not survivors:
            break
        for process in survivors:
            try:
                process.send_signal(action)
            except OSError:
                pass
        _wait_proxy_children(survivors, time.monotonic() + PROXY_STOP_TIMEOUT_SECONDS)

    stopped = True
    for process, proxy_socket, _ in reversed(proxies):
        if process is None or process.poll() is not None:
            _bounded_proxy_stderr(process)
            _unlink_proxy_socket(proxy_socket)
        else:
            stopped = False
            # Keep the endpoint for diagnosis; never claim an unreaped child
            # has released it. The stderr reader still belongs to this owner.
            stderr_pipe = process.stderr
            if stderr_pipe is not None and not stderr_pipe.closed:
                try:
                    stderr_pipe.close()
                except OSError:
                    pass
    return stopped
