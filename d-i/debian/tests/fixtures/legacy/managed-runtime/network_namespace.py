"""Kernel namespace supervision for Bubblewrap sandboxes."""

from __future__ import annotations

from collections.abc import Callable
import json
import os
import signal
import subprocess
import time

from .runtime import fail, managed_subprocess_environment
from .network_client import pin_sandbox_init, poll_readable, lease_poll_readers

BWRAP_INFO_MAX_BYTES = 16_384
BWRAP_NETWORK_SETUP_TIMEOUT_SECONDS = 15
PROCESS_STOP_TIMEOUT_SECONDS = 2
NATIVE_GATE_RETIRE_TIMEOUT_SECONDS = 15
PROCESS_GRACEFUL_STOP_TIMEOUT_SECONDS = 15


# EOF on Bubblewrap's block-fd is insufficient authorization to start a payload.
STARTUP_GATE_HELPER = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-payload-gate"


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
        process.wait(timeout=NATIVE_GATE_RETIRE_TIMEOUT_SECONDS)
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
) -> int:
    deadline = time.monotonic() + BWRAP_NETWORK_SETUP_TIMEOUT_SECONDS
    payload = bytearray()

    while True:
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


def wait_for_payload(sandbox: subprocess.Popen, lease, on_network_change: Callable | None = None) -> int:
    """Watch the payload and live lease."""
    status = sandbox.poll()
    if status is not None:
        return status
    if lease is None:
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
            readers = [monitor_fd]
            if lease is not None:
                readers.extend(lease_poll_readers(lease))
            ready = poll_readable(readers, lease.retry_timeout() if lease is not None else None)
            # If the payload is already finished, preserve its real exit
            # result instead of inventing an infrastructure failure.
            if monitor_fd in ready:
                return sandbox.wait()
    finally:
        close_file_descriptor(monitor_fd)


def run_torrent_sandbox(
    command: list[str], payload_argv: list[str],
    inherited_fds: tuple[int, ...], *, mode: str,
    on_network_ready: Callable | None = None,
    on_network_change: Callable | None = None,
    network: bool = True,
) -> int:
    """Supervise only the dedicated torrent PID namespace and network lease."""
    from .network_client import NativeLease
    descriptors = set()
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
        for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
            previous_handlers[signum] = signal.signal(signum, interrupted)
        info_read, info_write = os.pipe()
        descriptors.update((info_read, info_write))
        block_read, block_write = os.pipe()
        descriptors.update((block_read, block_write))
        gate_read, gate_write = os.pipe()
        descriptors.update((gate_read, gate_write))
        gate_argv = [STARTUP_GATE_HELPER, "--named-graceful", str(gate_read),
                     "qbittorrent", mode, "dedicated-torrent", "qbittorrent",
                     "online" if network else "offline"]
        suffix = ["--info-fd", str(info_write), "--block-fd", str(block_read)]
        from .bubblewrap import seal_named_arguments
        args_fd, prefix = seal_named_arguments(command, [*suffix, "--", *gate_argv, *payload_argv])
        descriptors.add(args_fd)
        parent_close = [info_write, block_read, gate_read, args_fd]
        argv = [STARTUP_GATE_HELPER, "--prepare-sandbox", str(args_fd), *prefix]
        # Keep Bubblewrap's monitor/reaper alive through service-stop signals.
        # The authorized startup gate unblocks them for the application only.
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK,
            (signal.SIGHUP, signal.SIGINT, signal.SIGTERM))
        try:
            sandbox = subprocess.Popen(argv, cwd="/", env=managed_subprocess_environment(),
                pass_fds=tuple(dict.fromkeys((*inherited_fds, *parent_close))))
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        for fd in parent_close:
            close_file_descriptor(fd)
            descriptors.remove(fd)
        pid = _read_bwrap_sandbox_pid(info_read, sandbox)
        pidfd = pin_sandbox_init(pid)
        if network:
            lease = NativeLease.for_pid(pid, "qbittorrent")
        if on_network_ready is not None:
            if lease is None:
                raise ValueError("network readiness callback requires a lease")
            on_network_ready(lease)
        if lease is not None:
            lease.check()
            if on_network_change is not None:
                on_network_change(lease)
        if sandbox.poll() is not None:
            fail("Bubblewrap stopped before kernel network readiness")
        os.write(block_write, b"1")
        os.write(gate_write, b"1")
        payload_started = True
        for fd in (block_write, gate_write, info_read):
            close_file_descriptor(fd)
            descriptors.remove(fd)
        return wait_for_payload(sandbox, lease, on_network_change)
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
            try:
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
