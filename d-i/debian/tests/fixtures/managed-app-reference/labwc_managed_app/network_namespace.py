"""Kernel namespace supervision for Bubblewrap sandboxes."""

from __future__ import annotations

from collections.abc import Callable
import errno
import json
import socket
import os
import select
import signal
import subprocess
import time

from .runtime import fail, managed_subprocess_environment, require_root_owned_executable
from .network_client import pin_sandbox_init, poll_readable, lease_poll_readers

BWRAP_INFO_MAX_BYTES = 16_384
BWRAP_NETWORK_SETUP_TIMEOUT_SECONDS = 15
PROCESS_STOP_TIMEOUT_SECONDS = 2
PROCESS_GRACEFUL_STOP_TIMEOUT_SECONDS = 15


# EOF on Bubblewrap's block-fd is insufficient authorization to start a payload.
STARTUP_GATE_HELPER = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"
NATIVE_SUPERVISOR = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-sandbox-supervisor"


def close_file_descriptor(file_descriptor: int | None) -> None:
    if file_descriptor is None:
        return
    try:
        os.close(file_descriptor)
    except OSError:
        pass


def _stop_subprocess(process: subprocess.Popen | None) -> None:
    if process is None or process.poll() is not None:
        return
    try:
        process.terminate()
    except ProcessLookupError:
        pass
    try:
        process.wait(timeout=PROCESS_STOP_TIMEOUT_SECONDS)
    except subprocess.TimeoutExpired:
        try:
            process.kill()
        except ProcessLookupError:
            pass
        try:
            process.wait(timeout=PROCESS_STOP_TIMEOUT_SECONDS)
        except subprocess.TimeoutExpired:
            pass


def _read_bwrap_sandbox_pid(
    info_fd: int,
    bwrap_process: subprocess.Popen,
    runtime_check: Callable[[], None] | None = None,
) -> int:
    deadline = time.monotonic() + BWRAP_NETWORK_SETUP_TIMEOUT_SECONDS
    payload = bytearray()

    while True:
        if runtime_check is not None:
            runtime_check()
        remaining = deadline - time.monotonic()
        if remaining <= 0:
            status = bwrap_process.poll()
            if status is not None:
                fail(
                    "Bubblewrap exited before reporting a sandbox process ID "
                    f"(status {status})"
                )
            fail("Bubblewrap did not report a sandbox process ID before timeout")

        try:
            readable = poll_readable((info_fd,), min(remaining, 0.25))
        except InterruptedError:
            continue
        if not readable:
            status = bwrap_process.poll()
            if status is not None:
                fail(
                    "Bubblewrap exited before reporting a sandbox process ID "
                    f"(status {status})"
                )
            continue

        remaining_bytes = BWRAP_INFO_MAX_BYTES + 1 - len(payload)
        if remaining_bytes <= 0:
            fail("Bubblewrap sandbox information exceeds the managed size limit")
        try:
            chunk = os.read(info_fd, min(4_096, remaining_bytes))
        except InterruptedError:
            continue
        if not chunk:
            break
        payload.extend(chunk)
        if len(payload) > BWRAP_INFO_MAX_BYTES:
            fail("Bubblewrap sandbox information exceeds the managed size limit")

    if not payload:
        fail("Bubblewrap returned empty sandbox information")
    try:
        information = json.loads(payload.decode("utf-8"))
    except (UnicodeError, json.JSONDecodeError):
        fail("Bubblewrap returned invalid sandbox information")
    if not isinstance(information, dict):
        fail("Bubblewrap sandbox information must be a JSON object")

    sandbox_pid = information.get("child-pid")
    if (
        isinstance(sandbox_pid, bool)
        or not isinstance(sandbox_pid, int)
        or sandbox_pid <= 1
    ):
        fail("Bubblewrap returned an invalid sandbox process ID")
    if bwrap_process.poll() is not None:
        fail(
            "Bubblewrap exited while preparing the isolated network namespace "
            f"(status {bwrap_process.returncode})"
        )
    return sandbox_pid


def _check_required_children(children: dict[int, subprocess.Popen], ready: set[int]) -> None:
    for descriptor in ready.intersection(children):
        status = children[descriptor].poll()
        fail(f"required managed D-Bus proxy exited during launch or supervision (status {status})")


def wait_for_payload(sandbox: subprocess.Popen, lease, on_network_change: Callable | None = None,
                     *, required_children: dict[int, subprocess.Popen] | None = None) -> int:
    """Watch the payload, live lease and pinned required proxy children."""
    children = required_children or {}
    status = sandbox.poll()
    if status is not None:
        return status
    if lease is None and not children:
        return sandbox.wait()
    try:
        monitor_fd = os.pidfd_open(sandbox.pid)
    except ProcessLookupError:
        return sandbox.wait()
    try:
        while True:
            status = sandbox.poll()
            if status is not None:
                return status
            if lease is not None:
                lease.maintain()
                if on_network_change is not None:
                    on_network_change(lease)
            readers = [monitor_fd, *children]
            if lease is not None:
                readers.extend(lease_poll_readers(lease))
            ready = poll_readable(readers, lease.retry_timeout() if lease is not None else None)
            # If the payload is already finished, preserve its real exit
            # result instead of inventing an infrastructure failure.
            if monitor_fd in ready:
                return sandbox.wait()
            _check_required_children(children, ready)
    finally:
        close_file_descriptor(monitor_fd)


def named_supervisor_packet(
    payload: list[str], *, named_plan: tuple[str, str, str],
    environment: dict[str, str], chdir: str,
) -> list[str]:
    """Pure v6 handoff: all resource placement and IPC policy are native-owned."""
    application, mode, backend = named_plan
    if {"DBUS_SESSION_BUS_ADDRESS", "DBUS_SYSTEM_BUS_ADDRESS"}.intersection(environment):
        raise ValueError("D-Bus environment belongs to the native supervisor")
    packet = ["named-supervisor-v6", application, mode, backend, chdir,
              str(len(environment))]
    for key, value in environment.items():
        packet.extend((key, value))
    packet.extend(payload)
    return packet


def run_native_named_sandbox(
    payload: list[str], *, named_plan: tuple[str, str, str],
    environment: dict[str, str], chdir: str,
) -> int:
    """Transfer application arguments and environment, never mount resources."""
    from .bubblewrap import seal_argument_block

    helper = require_root_owned_executable("native sandbox supervisor", NATIVE_SUPERVISOR)
    descriptors: set[int] = set()
    parent_writer = None
    process = None
    previous_handlers = {}
    watched = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)
    mask = signal.pthread_sigmask(signal.SIG_BLOCK, watched)

    def interrupted(signum, frame):
        # The native owner owns the signal-driven bounded transaction.
        # The adapter waits until the native owner has finished.
        if process is not None and process.poll() is None:
            try:
                process.send_signal(signum)
            except ProcessLookupError:
                pass

    try:
        for signum in watched:
            previous_handlers[signum] = signal.signal(signum, interrupted)
        packet = named_supervisor_packet(payload, named_plan=named_plan,
                                         environment=environment, chdir=chdir)
        descriptor = seal_argument_block(packet)
        descriptors.add(descriptor)
        parent_reader, parent_writer = os.pipe()
        descriptors.add(parent_reader)
        process = subprocess.Popen([helper, str(descriptor), str(parent_reader)],
                                   cwd="/", env=managed_subprocess_environment(),
                                   pass_fds=tuple(descriptors))
        for fd in descriptors:
            close_file_descriptor(fd)
        descriptors.clear()
        signal.pthread_sigmask(signal.SIG_SETMASK, mask)
        return process.wait()
    except (OSError, ValueError, RuntimeError) as exc:
        fail(f"native named sandbox failed: {exc}")
    finally:
        close_file_descriptor(parent_writer)
        for fd in descriptors:
            close_file_descriptor(fd)
        try:
            if process is not None and process.poll() is None:
                # EOF on the parent channel requests immediate cleanup. Only
                # escalate the exact native owner if its own bound is exceeded.
                try:
                    process.wait(timeout=40)
                except subprocess.TimeoutExpired:
                    process.kill()
                    process.wait(timeout=2)
        finally:
            signal.pthread_sigmask(signal.SIG_BLOCK, watched)
            for signum, handler in previous_handlers.items():
                signal.signal(signum, handler)
            signal.pthread_sigmask(signal.SIG_SETMASK, mask)


def run_veth_sandbox(
    command: list[str], payload_argv: list[str], temp_root: str,
    inherited_fds: tuple[int, ...], *, app: str,
    pre_payload_check: Callable[[], None] | None = None,
    runtime_check: Callable[[], None] | None = None,
    cleanup_deadline: Callable[[], float] | None = None,
    cleanup_failure: Callable[[], None] | None = None,
    on_network_ready: Callable | None = None,
    on_network_change: Callable | None = None,
    network: bool = True,
    graceful_shutdown: bool = False,
    named_plan: tuple[str, str, str] | None = None,
    required_proxies: tuple[subprocess.Popen, ...] = (),
) -> int:
    """Supervise the private PID namespace, lease and required native IPC."""
    if required_proxies and (named_plan is None or runtime_check is not None):
        raise ValueError("required proxy PID monitoring belongs to the named native scope")
    from .network_client import Lease, NativeLease
    descriptors = set()
    required_children: dict[int, subprocess.Popen] = {}
    sandbox = None
    pidfd = None
    lease = None
    payload_started = False
    stopping = False
    previous_handlers = {}

    def interrupted(signum, frame):
        nonlocal stopping
        stopping = True
        for watched in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            signal.signal(watched, signal.SIG_IGN)
        raise SystemExit(128 + signum)

    try:
        if graceful_shutdown:
            for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                previous_handlers[signum] = signal.signal(signum, interrupted)
        info_read, info_write = os.pipe()
        descriptors.update((info_read, info_write))
        block_read, block_write = os.pipe()
        descriptors.update((block_read, block_write))
        gate_read, gate_write = os.pipe()
        descriptors.update((gate_read, gate_write))
        if named_plan is not None:
            application, mode, backend = named_plan
            if app in ("discord", "zoom") or application in ("discord", "zoom"):
                raise ValueError("private compatibility scope cannot use named native admission")
            gate_argv = [STARTUP_GATE_HELPER, "--named-graceful" if graceful_shutdown else "--named-normal",
                         str(gate_read), application, mode, backend, app,
                         "online" if network else "offline"]
        elif app in ("discord", "zoom"):
            # Dedicated compatibility admission is not the generic or named
            # application route. The gate can execute only its fixed owner.
            gate_argv = [STARTUP_GATE_HELPER, "--compat-graceful" if graceful_shutdown else "--compat-normal",
                         str(gate_read), app]
        else:
            gate_argv = [STARTUP_GATE_HELPER, "--graceful" if graceful_shutdown else "--normal",
                         str(gate_read)]
        suffix = ["--info-fd", str(info_write), "--block-fd", str(block_read)]
        parent_close = [info_write, block_read, gate_read]
        if named_plan is not None:
            from .bubblewrap import seal_named_arguments
            args_fd, prefix = seal_named_arguments(command, [*suffix, "--", *gate_argv, *payload_argv])
            descriptors.add(args_fd)
            parent_close.append(args_fd)
            argv = [STARTUP_GATE_HELPER, "--prepare-sandbox", str(args_fd), *prefix]
        else:
            argv = [*command, *suffix, *gate_argv, *payload_argv]
        # Keep Bubblewrap's monitor/reaper alive through service-stop signals.
        # The authorized startup gate unblocks them for the application only.
        previous_mask = (signal.pthread_sigmask(signal.SIG_BLOCK,
            (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)) if graceful_shutdown else None)
        try:
            sandbox = subprocess.Popen(argv, cwd="/", env=managed_subprocess_environment(),
                pass_fds=tuple(dict.fromkeys((*inherited_fds, *parent_close))))
        finally:
            if previous_mask is not None:
                signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        for fd in parent_close:
            close_file_descriptor(fd)
            descriptors.remove(fd)
        pid = _read_bwrap_sandbox_pid(info_read, sandbox, runtime_check)
        pidfd = pin_sandbox_init(pid)
        if network:
            # Compatibility keeps its separate namespace and gate admission,
            # but uses the native worker's explicit compatibility protocol.
            # Ordinary legacy clients retain their original contract; never
            # fall back from native acquisition after failure.
            owner = NativeLease if named_plan is not None or app in {"discord", "zoom"} else Lease
            lease = owner.for_pid(pid, app)
        if on_network_ready is not None:
            if lease is None:
                raise ValueError("network readiness callback requires a lease")
            on_network_ready(lease)
        if pre_payload_check is not None:
            pre_payload_check()
        for proxy in required_proxies:
            if proxy.poll() is not None:
                fail("required managed D-Bus proxy stopped before payload readiness")
            try:
                proxy_fd = os.pidfd_open(proxy.pid)
            except ProcessLookupError:
                fail("required managed D-Bus proxy disappeared before payload readiness")
            descriptors.add(proxy_fd)
            required_children[proxy_fd] = proxy
        if runtime_check is not None:
            runtime_check()
        if lease is not None:
            lease.check()
            if on_network_change is not None:
                on_network_change(lease)
        if sandbox.poll() is not None:
            fail("Bubblewrap stopped before kernel network readiness")
        if required_children:
            _check_required_children(required_children, poll_readable(required_children, 0))
        os.write(block_write, b"1")
        os.write(gate_write, b"1")
        payload_started = True
        for fd in (block_write, gate_write, info_read):
            close_file_descriptor(fd)
            descriptors.remove(fd)
        if runtime_check is None:
            return wait_for_payload(sandbox, lease, on_network_change,
                                    **({"required_children": required_children} if required_children else {}))
        while True:
            if runtime_check is not None:
                runtime_check()
            status = sandbox.poll()
            if status is not None:
                return status
            if lease is not None:
                lease.maintain()
                if on_network_change is not None:
                    on_network_change(lease)
            try:
                return sandbox.wait(timeout=0.25)
            except subprocess.TimeoutExpired:
                continue
    except (OSError, ValueError, RuntimeError) as exc:
        fail(f"kernel private network failed: {exc}")
    finally:
        try:
            # Bubblewrap's monitor reports the initial payload's exit while
            # its PID-1 reaper can still own detached descendants. End the
            # pinned namespace on every exit, including normal completion.
            # Killing its init makes the kernel terminate every process in
            # that PID namespace; a recycled numeric PID is never targeted.
            if pidfd is not None:
                try:
                    # Group-wide service signals already reached the payload.
                    # Keep its namespace and lease for a bounded graceful stop;
                    # setup failure still prevents the payload from starting.
                    if stopping and payload_started:
                        try:
                            sandbox.wait(timeout=PROCESS_GRACEFUL_STOP_TIMEOUT_SECONDS)
                        except subprocess.TimeoutExpired:
                            pass
                finally:
                    try:
                        signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                    except ProcessLookupError:
                        pass
        finally:
            cleanup_ok = True
            try:
                deadline = cleanup_deadline() if cleanup_deadline is not None else None
                if deadline is not None:
                    from .compat_protocol import stop_processes
                    cleanup_ok = stop_processes([sandbox], deadline)
                else:
                    _stop_subprocess(sandbox)
            finally:
                try:
                    for fd in descriptors:
                        close_file_descriptor(fd)
                    close_file_descriptor(pidfd)
                    if lease is not None:
                        lease.close()
                finally:
                    for signum, handler in previous_handlers.items():
                        signal.signal(signum, handler)
            if not cleanup_ok and cleanup_failure is not None:
                cleanup_failure()
