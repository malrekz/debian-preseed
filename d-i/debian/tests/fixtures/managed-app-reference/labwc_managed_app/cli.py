"""Command-line orchestration for managed Labwc applications."""

from __future__ import annotations

import io
import os
import selectors
import signal
import subprocess
import sys
import time
from collections.abc import Sequence

from .commands import resolved_executable
from .events import emit, event_context
from .profiles import APPS
from .runtime import fail, require_primary_gpg
from .sandbox import (
    run_persistent_sandbox, run_pure_privacy, run_temporary_profile, run_tor_ram,
)
from .session import (
    redirect_native_from_private_users,
    admit_named_reentry, reject_ambient_reentry,
)


# Keep shutdown inside the native service's existing 20-second stop budget.
_SPOTIFY_STOP_SECONDS = 15.0
_SPOTIFY_DRAIN_SECONDS = 0.2
_SPOTIFY_OUTPUT_LIMIT = 262144


def _run_spotify(command: list[str], environment: dict[str, str]) -> int:
    """Recognize the exact handoff without letting log backpressure block stop.

    Relay at most 256 KiB at a time. A full journal/pipe pauses reads from the
    child, not supervision or signal escalation. After the child exits, drain
    for a bounded interval: surviving descendants may retain its output pipe.
    """
    marker = b"Opening in existing browser session."
    pending = b""
    oversized = False
    handed_off = False
    stopping = False
    kill_sent = False
    stop_deadline = None
    drain_deadline = None
    previous_handlers = {}
    output = sys.stdout.buffer
    output_fd = None
    output_blocking = None
    queued = bytearray()
    child = subprocess.Popen(command, env=environment, stdout=subprocess.PIPE,
                             stderr=subprocess.STDOUT)
    assert child.stdout is not None

    def forward(signum, _frame):
        nonlocal stopping, stop_deadline
        stopping = True
        if child.poll() is None:
            try:
                child.send_signal(signum)
            except ProcessLookupError:
                pass
            if stop_deadline is None:
                stop_deadline = time.monotonic() + _SPOTIFY_STOP_SECONDS

    try:
        for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
            previous_handlers[signum] = signal.signal(signum, forward)
        try:
            output_fd = output.fileno()
        except (AttributeError, io.UnsupportedOperation):
            # In-memory streams in the regression harness have no descriptor.
            # Installed launchers use the service's journal socket (fd 1).
            pass
        if output_fd is not None:
            output_blocking = os.get_blocking(output_fd)
            os.set_blocking(output_fd, False)
        os.set_blocking(child.stdout.fileno(), False)
        # poll also accepts regular-file stdout; epoll rejects that case.
        with selectors.PollSelector() as selector:
            reading = False
            writing = False
            eof = False
            while True:
                now = time.monotonic()
                status = child.poll()
                if status is not None and drain_deadline is None:
                    drain_deadline = now + _SPOTIFY_DRAIN_SECONDS
                if stop_deadline is not None and now >= stop_deadline and status is None and not kill_sent:
                    child.kill()
                    kill_sent = True
                # Never use a blocking BufferedWriter.flush() on the journal:
                # the child may have moved out of this service's cgroup.
                if queued:
                    if output_fd is None:
                        output.write(queued)
                        output.flush()
                        queued.clear()
                    else:
                        try:
                            written = os.write(output_fd, queued)
                        except BlockingIOError:
                            written = 0
                        if written:
                            del queued[:written]
                if drain_deadline is not None and now >= drain_deadline:
                    break
                if status is not None and eof and not queued:
                    break
                can_read = not eof and len(queued) < _SPOTIFY_OUTPUT_LIMIT
                if can_read and not reading:
                    selector.register(child.stdout, selectors.EVENT_READ, "child")
                    reading = True
                elif reading and not can_read:
                    selector.unregister(child.stdout)
                    reading = False
                can_write = bool(queued) and output_fd is not None
                if can_write and not writing:
                    selector.register(output_fd, selectors.EVENT_WRITE, "output")
                    writing = True
                elif writing and not can_write:
                    selector.unregister(output_fd)
                    writing = False
                for key, _ in selector.select(0.05):
                    if key.data == "output":
                        continue  # Flush the bounded queue at the loop head.
                    try:
                        chunk = os.read(key.fd, min(65536, _SPOTIFY_OUTPUT_LIMIT - len(queued)))
                    except BlockingIOError:
                        continue
                    if not chunk:
                        selector.unregister(child.stdout)
                        reading = False
                        eof = True
                        continue
                    queued.extend(chunk)
                    # A bounded complete-line match, never a substring in a
                    # URI or an arbitrarily long application message.
                    parts = chunk.split(b"\n")
                    for index, part in enumerate(parts):
                        if not oversized:
                            pending += part
                            if len(pending) > len(marker) + 1:
                                pending = b""
                                oversized = True
                        if index < len(parts) - 1:
                            handed_off |= not oversized and pending.rstrip(b"\r") == marker
                            pending, oversized = b"", False
        status = child.wait()
        handed_off |= not oversized and pending.rstrip(b"\r") == marker
        # Do not convert cancellation or an undelivered handoff log to success.
        if status == 1 and handed_off and not stopping and not queued:
            emit("existing-instance-handoff", status=0)
            return 0
        return 128 - status if status < 0 else status
    finally:
        # Output/setup errors must not orphan the tracked process.
        if child.poll() is None:
            child.kill()
            child.wait()
        child.stdout.close()
        try:
            if output_fd is not None and output_blocking is not None:
                os.set_blocking(output_fd, output_blocking)
        finally:
            for signum, handler in previous_handlers.items():
                signal.signal(signum, handler)


_INTERNAL_MODES = frozenset({"auto", "launch", "intel", "nvidia", "pure-privacy", "temporary"})


def private_request(args: list[str]) -> tuple[str, str, list[str]]:
    """Parse only the service/capture envelope, never legacy positional IDs."""
    if args[:1] == ["--session-reentry"]:
        if (len(args) < 4 or not args[1].startswith("--application=")
                or not args[2].startswith("--mode=") or args[3] != "--"):
            fail("invalid managed service reentry request")
        application = args[1].partition("=")[2]
        mode = args[2].partition("=")[2]
        payload = args[4:]
    elif args[:1] == ["--chatgpt-capture"]:
        if len(args) < 3 or not args[1].startswith("--mode=") or args[2] != "--":
            fail("invalid ChatGPT capture request")
        application = "chatgpt"
        mode = args[1].partition("=")[2]
        payload = args[3:]
        if mode not in {"auto", "launch", "intel", "nvidia"}:
            fail("invalid ChatGPT capture mode")
    else:
        fail("invalid managed private request")
    if application not in APPS or mode not in _INTERNAL_MODES:
        fail("invalid managed private request identity")
    return application, mode, payload


def require_chatgpt_capture_domain() -> None:
    # Only the existing confined capture/session route owns this entry. The
    # ordinary public labwc-app profile must use the dedicated capture owner.
    try:
        with open("__INSTALLER_PATH_DIR_PROC__/self/attr/apparmor/current", "rb") as stream:
            label = stream.read(257)
    except OSError:
        fail("cannot verify ChatGPT capture confinement")
    if label != b"labwc-chatgpt (enforce)\n":
        fail("ChatGPT capture requires its dedicated confinement")


def main(
    *,
    wayland_compat: bool = False,
    argv: Sequence[str] | None = None,
) -> int:
    if wayland_compat:
        fail("the vendor-specific compatibility launcher has been retired")
    if os.geteuid() == 0:
        fail("managed desktop applications must never run as root")
    args = list(sys.argv[1:] if argv is None else argv)
    if args[:1] != ["--session-reentry"]:
        fail("public desktop launches require the native labwc-app entrypoint")
    application, requested, payload = private_request(args)
    if application != "chatgpt":
        fail("private preparation is reserved for ChatGPT")
    entrypoint = "native"
    transport = "stderr"

    with event_context(
        application=application,
        entrypoint=entrypoint,
        requested_mode=requested,
        transport=transport,
    ):
        emit("launch-requested")
        mode = admit_named_reentry(application, requested)

        # Only a successfully admitted reentry may reach the payload.
        if mode not in {"launch", "intel", "nvidia", "pure-privacy", "temporary"}:
            fail("native session admission did not provide a launch mode")

        require_primary_gpg()

        with event_context(mode=mode):
            app = APPS[application]
            executable = resolved_executable(application, mode)
            if not os.path.isfile(executable) or not os.access(executable, os.X_OK):
                fail(
                    "application executable is missing or not executable: "
                    f"{executable}"
                )

            # All direct application routes belong to the native launcher.
            # Persistent/ephemeral state is prepared by the native supervisor.
            if mode == "pure-privacy":
                emit("sandbox-starting", sandbox="ephemeral")
                result = run_pure_privacy(application, payload)
                emit("completed", status=result)
                return result

            if mode == "temporary":
                emit("sandbox-starting", sandbox="temporary-profile")
                result = run_temporary_profile(application, payload)
                emit("completed", status=result)
                return result

            if app.get("ram_sandbox", False):
                emit("sandbox-starting", sandbox="ram")
                result = run_tor_ram(mode, payload)
                emit("completed", status=result)
                return result

            if app.get("persistent_sandbox", False):
                emit("sandbox-starting", sandbox="persistent")
                result = run_persistent_sandbox(
                    application,
                    mode,
                    payload,
                )
                emit("completed", status=result)
                return result

            fail("direct application execution requires the native launcher")
