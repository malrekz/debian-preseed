"""Bounded foreground I/O and discovery for the managed desktop wrappers.

Interactive waits have no timer. Noninteractive deadlines include input,
streaming and the final wait. Commands that outlive their foreground client
must remain owned by the existing systemd service, not this process group.
"""
from __future__ import annotations

from contextlib import contextmanager
import os
from pathlib import Path
import selectors
import signal
import stat
import subprocess
import threading
import time

MAX_OUTPUT = 1024 * 1024
MAX_SCAN_ENTRIES = 8000
MAX_SCAN_DIRECTORIES = 256
ENVIRONMENT = frozenset('''HOME USER LOGNAME LANG LC_ALL TZ TERM COLORTERM
XDG_RUNTIME_DIR XDG_SESSION_TYPE XDG_CURRENT_DESKTOP XDG_SESSION_DESKTOP
XDG_CONFIG_HOME XDG_DATA_HOME XDG_STATE_HOME XDG_CACHE_HOME WAYLAND_DISPLAY
DBUS_SESSION_BUS_ADDRESS LABWC_SESSION_OWNER PIPEWIRE_REMOTE GDK_BACKEND
QT_QPA_PLATFORM NO_AT_BRIDGE GTK_A11Y LABWC_MENU_ACTION_WAIT
LABWC_FUZZEL_MANAGED_ICONS LABWC_FUZZEL_ROOT_MENU LABWC_FUZZEL_LOG_SCOPE
LABWC_FUZZEL_PALETTE'''.split())


class HelperError(OSError):
    """Fixed messages only; never include captured bytes or command operands."""


def environment(values=None):
    source = os.environ if values is None else values
    result = {key: value for key, value in source.items() if key in ENVIRONMENT
              and isinstance(value, str) and '\0' not in value}
    result.update(PATH='__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin', LC_ALL='C.UTF-8')
    return result


def runtime_root():
    uid = os.getuid()
    root = Path(os.environ.get('XDG_RUNTIME_DIR', ''))
    if (uid == 0 or os.geteuid() != uid or root != Path('__INSTALLER_PATH_DIR_RUN_USER__') / str(uid)):
        raise HelperError('a non-root desktop runtime directory is required')
    info = root.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
        raise HelperError('the desktop runtime directory has unsafe metadata')
    return root


def _cancel(child):
    """The unreaped session leader pins the numeric process-group identity."""
    deadline = time.monotonic() + 6
    try:
        for signum, budget in ((signal.SIGTERM, 4.5), (signal.SIGKILL, 1.5)):
            try:
                os.killpg(child.pid, signum)
            except ProcessLookupError:
                pass
            if signum == signal.SIGTERM:
                # Do not reap the leader before signalling remaining group members.
                end = min(deadline, time.monotonic() + budget)
                while time.monotonic() < end:
                    if os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                        break
                    time.sleep(0.02)
            else:
                child.wait(timeout=max(0.001, deadline - time.monotonic()))
    except (OSError, subprocess.SubprocessError) as error:
        # Callers retain private inputs on this result. A denied signal or
        # missing wait identity cannot establish that the worker has stopped.
        raise HelperError('foreground helper termination is outcome-unknown; retain owned state') from error


class _ForegroundStop:
    def __init__(self, fd):
        self.fd = fd
        self.signum = None

    def request(self, signum, _frame):
        # Record rather than raise during Popen or cleanup. The main thread
        # wakes its selector and performs the bounded cancellation exactly once.
        if self.signum is None:
            self.signum = signum
            try:
                os.write(self.fd, b"x")
            except BlockingIOError:
                pass

    def check(self):
        if self.signum is not None:
            raise SystemExit(128 + self.signum)


@contextmanager
def _foreground_signals():
    """Own only default handlers, restoring the caller's signal policy."""
    reader, writer = os.pipe2(os.O_NONBLOCK | os.O_CLOEXEC)
    stop = _ForegroundStop(writer)
    previous = {}
    try:
        if threading.current_thread() is threading.main_thread():
            for signum in (signal.SIGHUP, signal.SIGINT, signal.SIGTERM):
                handler = signal.getsignal(signum)
                if handler in (signal.SIG_DFL, signal.default_int_handler):
                    previous[signum] = signal.signal(signum, stop.request)
        yield reader, stop
        stop.check()
    finally:
        for signum, handler in previous.items():
            signal.signal(signum, handler)
        os.close(writer)
        os.close(reader)


def run(argv, *, input_text=None, capture=False, timeout=30, env=None,
        output_limit=MAX_OUTPUT, interactive=False):
    if (not isinstance(argv, (list, tuple)) or not argv or not isinstance(argv[0], str)
            or not argv[0].startswith('/') or any(not isinstance(arg, str) or '\0' in arg for arg in argv)
            or type(output_limit) is not int or not 1 <= output_limit <= 16 * MAX_OUTPUT
            or (timeout is not None and (not isinstance(timeout, (int, float)) or timeout <= 0))):
        raise HelperError('invalid foreground helper request')
    payload = None if input_text is None else input_text.encode('utf-8')
    if payload is not None and len(payload) > MAX_OUTPUT:
        raise HelperError('foreground helper input exceeds its byte limit')
    deadline = None if timeout is None else time.monotonic() + timeout
    with _foreground_signals() as (signal_fd, stop):
        stop.check()
        return _run_foreground(argv, payload, capture, timeout, deadline, env,
                               output_limit, interactive, signal_fd, stop)


def _run_foreground(argv, payload, capture, timeout, deadline, env,
                    output_limit, interactive, signal_fd, stop):
    child = subprocess.Popen(argv, env=environment(env),
        stdin=subprocess.PIPE if payload is not None else None if interactive else subprocess.DEVNULL,
        stdout=subprocess.PIPE if capture else None if interactive else subprocess.DEVNULL,
        stderr=subprocess.PIPE if capture else None if interactive else subprocess.DEVNULL,
        close_fds=True, start_new_session=True)
    streams = [stream for stream in (child.stdin, child.stdout, child.stderr) if stream is not None]
    output, diagnostics = bytearray(), bytearray()
    reaped = False
    pidfd = None
    try:
        stop.check()
        try:
            pidfd = os.pidfd_open(child.pid, 0)
        except (AttributeError, OSError):
            # A restricted or older kernel keeps the same bounded waitid
            # fallback; lack of pidfd never changes process-group ownership.
            pass
        with selectors.DefaultSelector() as selector:
            channels = set()
            selector.register(signal_fd, selectors.EVENT_READ)
            if pidfd is not None:
                selector.register(pidfd, selectors.EVENT_READ)
            for stream, target in ((child.stdout, output), (child.stderr, diagnostics)):
                if stream is not None:
                    os.set_blocking(stream.fileno(), False)
                    selector.register(stream, selectors.EVENT_READ, target)
                    channels.add(stream)
            offset = 0
            if child.stdin is not None:
                os.set_blocking(child.stdin.fileno(), False)
                if payload:
                    selector.register(child.stdin, selectors.EVENT_WRITE)
                    channels.add(child.stdin)
                else:
                    child.stdin.close()

            def finish_channel(stream):
                selector.unregister(stream)
                channels.remove(stream)

            exited_at = None
            while True:
                stop.check()
                now = time.monotonic()
                if deadline is not None and now >= deadline:
                    raise subprocess.TimeoutExpired(['desktop-helper'], timeout)
                if pidfd is None and exited_at is None:
                    if os.waitid(os.P_PID, child.pid, os.WEXITED | os.WNOHANG | os.WNOWAIT):
                        exited_at = now
                if exited_at is not None:
                    if not channels:
                        break
                    if now - exited_at >= 1:
                        raise HelperError('foreground helper exited with open channels')
                wait = None if deadline is None else max(0.0, deadline - now)
                if pidfd is None and exited_at is None:
                    wait = 0.1 if wait is None else min(0.1, wait)
                if exited_at is not None:
                    drain = max(0.0, 1 - (now - exited_at))
                    wait = drain if wait is None else min(drain, wait)
                # Healthy long-running/interactive children now wait on
                # descriptor readiness rather than ten periodic waitid calls
                # per second. Signal readiness interrupts even an infinite wait.
                for key, _ in selector.select(wait):
                    if key.fd == signal_fd:
                        stop.check()
                        continue
                    if pidfd is not None and key.fd == pidfd:
                        selector.unregister(pidfd)
                        exited_at = time.monotonic()
                        continue
                    if key.fileobj is child.stdin:
                        try:
                            offset += os.write(key.fd, payload[offset:offset + 4096])
                        except BlockingIOError:
                            continue
                        except BrokenPipeError:
                            offset = len(payload)
                        if offset == len(payload):
                            finish_channel(child.stdin)
                            child.stdin.close()
                    else:
                        try:
                            block = os.read(key.fd, min(16384, output_limit + 1))
                        except BlockingIOError:
                            continue
                        if not block:
                            finish_channel(key.fileobj)
                        else:
                            key.data.extend(block)
                            if len(output) + len(diagnostics) > output_limit:
                                raise HelperError('foreground helper output exceeds its byte limit')
        status = child.wait(timeout=0.1)
        reaped = True
        stop.check()
        return subprocess.CompletedProcess(argv, status,
            output.decode('utf-8', 'replace') if capture else None,
            diagnostics.decode('utf-8', 'replace') if capture else None)
    finally:
        try:
            if not reaped:
                _cancel(child)
        finally:
            if pidfd is not None:
                os.close(pidfd)
            for stream in streams:
                stream.close()


def choose_menu(prompt, rows, *, text_input=False, max_text_bytes=512):
    """Fixed Fuzzel protocol: cancel, whole-workflow dismissal, or one valid row."""
    rows = list(rows)
    if any(not isinstance(row, str) or not row or any(c in row for c in "\0\r\n") for row in rows):
        raise HelperError("invalid desktop menu catalog")
    env = dict(os.environ, LABWC_MENU_ACTION_WAIT="1")
    result = run(["__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-fuzzel", "menu", "--dmenu", "--prompt", prompt],
                 input_text="".join(row + "\n" for row in rows) or "\n",
                 capture=True, timeout=120, env=env, output_limit=16384)
    if result.returncode == 1:
        return None
    if result.returncode == 3:
        raise SystemExit(3)
    if result.returncode:
        # Never interpret partial stdout from a failed backend as a selection.
        # Log the numeric status only, not text or action operands.
        import sys
        print(f"fatal: menu picker failed (status {result.returncode})", file=sys.stderr)
        raise SystemExit(result.returncode if result.returncode > 0 else 128 - result.returncode)
    value = result.stdout.removesuffix("\n")
    if text_input:
        if len(value.encode("utf-8")) > max_text_bytes or any(not c.isprintable() for c in value):
            raise HelperError("invalid desktop menu text selection")
        return value or None
    return value if value in rows else None


def candidates(roots, *, files=True, suffixes=None, max_depth=3, limit=400, max_bytes=None):
    """One aggregate traversal budget, including nonmatching entries/empty dirs."""
    found, visited = set(), set()
    scanned = directories = 0
    deadline = time.monotonic() + 3
    for root in roots:
        try:
            info = root.lstat()
            if not stat.S_ISDIR(info.st_mode):
                continue
        except OSError:
            continue
        stack = [(root, 0)]
        while stack and len(found) < limit:
            if scanned >= MAX_SCAN_ENTRIES or directories >= MAX_SCAN_DIRECTORIES or time.monotonic() >= deadline:
                return sorted(found)
            directory, depth = stack.pop()
            try:
                metadata = directory.lstat()
                identity = (metadata.st_dev, metadata.st_ino)
                if not stat.S_ISDIR(metadata.st_mode) or metadata.st_dev != info.st_dev or identity in visited:
                    continue
                visited.add(identity)
                directories += 1
                with os.scandir(directory) as iterator:
                    for entry in iterator:
                        scanned += 1
                        if scanned > MAX_SCAN_ENTRIES or time.monotonic() >= deadline:
                            return sorted(found)
                        if any(ord(c) < 32 or ord(c) == 127 for c in entry.path) or len(entry.path.encode()) > 4096:
                            continue
                        try:
                            child = entry.stat(follow_symlinks=False)
                            is_directory = stat.S_ISDIR(child.st_mode)
                            if (is_directory and depth < max_depth and child.st_dev == info.st_dev
                                    and len(stack) + directories < MAX_SCAN_DIRECTORIES):
                                stack.append((Path(entry.path), depth + 1))
                            if not files and is_directory:
                                found.add(entry.path)
                            elif files and stat.S_ISREG(child.st_mode):
                                if (suffixes is None or Path(entry.name).suffix.lower() in suffixes) and (
                                        max_bytes is None or 0 < child.st_size <= max_bytes):
                                    found.add(entry.path)
                            if len(found) >= limit:
                                break
                        except OSError:
                            continue
            except OSError:
                continue
    return sorted(found)
