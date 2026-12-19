#!__INSTALLER_PATH_DIR_USR__/bin/python3 -IB
"""Full-output Tomat break surface owned by a transient user service.

The layer-shell overlay is deliberately separate from Tomat's daemon cgroup.
It owns the input grab and countdown, starts the approved calendar/agenda
launchers through the user manager, and exits automatically at the deadline.
It never sends compositor commands, injects input, or manipulates other PIDs.
"""
from __future__ import annotations

import os
import json
import contextlib
from pathlib import Path
import re
import secrets
import pwd
import selectors
import signal
import stat
import subprocess
import sys
import time

UNIT = "labwc-tomat-break-overlay.service"
SYSTEMCTL = "__INSTALLER_PATH_DIR_USR__/bin/systemctl"
LABWC = "__INSTALLER_PATH_DIR_USR__/bin/labwc"
DISPATCH = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-dispatch"
HOOK = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-hook"
NONCE = re.compile(r"[0-9a-f]{32}\Z")
APP_ID = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
WINDOW_ID = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
MAX_STATE = 16384
APPS_STATE = "break-apps.json"
ACTIVE_MARKER = "break-overlay.active"
SURFACE = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-surface"
SECONDS = re.compile(r"[1-9][0-9]{0,4}\Z")
KINDS = {"break": "Break", "long-break": "Long break"}
LAYOUT_BEGIN = "<!-- LABWC_TOMAT_LAYOUT_BEGIN -->"
LAYOUT_END = "<!-- LABWC_TOMAT_LAYOUT_END -->"


class Error(RuntimeError):
    pass


def managed_context(*, recovery=False) -> bool:
    uid = os.getuid()
    if uid == 0 or os.geteuid() != uid or not NONCE.fullmatch(os.environ.get("INVOCATION_ID", "")):
        return False
    runtime = Path(f"__INSTALLER_PATH_DIR_RUN_USER__/{uid}")
    for directory in (runtime, runtime / "labwc-tomat"):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or stat.S_IMODE(info.st_mode) != 0o700:
            return False
    if not recovery:
        if os.environ.get("GDK_BACKEND") != "wayland" or os.environ.get("XDG_SESSION_TYPE") != "wayland":
            return False
        display = os.environ.get("WAYLAND_DISPLAY", "")
        if not re.fullmatch(r"wayland-[0-9]+", display):
            return False
        socket_info = (runtime / display).lstat()
        if not stat.S_ISSOCK(socket_info.st_mode) or socket_info.st_uid != uid or socket_info.st_nlink != 1:
            return False
    expected = f"0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{UNIT}\n"
    return Path("__INSTALLER_PATH_DIR_PROC__/self/cgroup").read_text(encoding="ascii") == expected


def file_identity(info):
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns, info.st_mode)


def read_owned(path, maximum, *, private=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid() or before.st_nlink != 1
                or before.st_mode & 0o022 or (private and stat.S_IMODE(before.st_mode) != 0o600)
                or before.st_size > maximum):
            raise Error("unsafe managed file metadata")
        data = stream.read(maximum + 1)
        if len(data) != before.st_size or file_identity(before) != file_identity(os.fstat(fd)):
            raise Error("managed file changed during read")
    if file_identity(before) != file_identity(path.lstat()):
        raise Error("managed file changed before publication")
    return data, before


def publish_file(path, data, prefix, *, original=None):
    # The caller owns a private runtime directory or the validated Labwc
    # configuration directory. Preserve unrelated edits via the identity check.
    directory = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    temporary = prefix + secrets.token_hex(12)
    try:
        info = os.fstat(directory)
        if info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise Error("unsafe managed publication directory")
        fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC,
                     0o600, dir_fd=directory)
        with os.fdopen(fd, "wb") as stream:
            if original is not None:
                os.fchmod(fd, stat.S_IMODE(original.st_mode))
            stream.write(data)
            stream.flush()
            os.fsync(fd)
        if original is not None:
            current = os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            if file_identity(current) != file_identity(original):
                raise Error("concurrent Labwc configuration edit")
        else:
            # Runtime journal/marker is created only once by the fixed owner.
            # Link publication fails atomically if another file already exists.
            # Rename is used instead of linking so nlink remains one; check
            # absence first within the single manager-owned service boundary.
            try:
                os.stat(path.name, dir_fd=directory, follow_symlinks=False)
            except FileNotFoundError:
                pass
            else:
                raise Error("previous managed state has not been recovered")
        os.replace(temporary, path.name, src_dir_fd=directory, dst_dir_fd=directory)
        os.fsync(directory)
    finally:
        with contextlib.suppress(FileNotFoundError):
            os.unlink(temporary, dir_fd=directory)
        os.close(directory)


def layout_path():
    home = Path(pwd.getpwuid(os.getuid()).pw_dir)
    for directory in (home, home / ".config", home / ".config/labwc"):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o022:
            raise Error("unsafe Labwc configuration ancestry")
    return home / ".config/labwc/rc.xml"


def layout_block(source):
    if source.count(LAYOUT_BEGIN) != 1 or source.count(LAYOUT_END) != 1:
        raise Error("managed Labwc layout markers are missing or ambiguous")
    first = source.index(LAYOUT_BEGIN)
    last = source.index(LAYOUT_END) + len(LAYOUT_END)
    if last <= first or last - first > 4096:
        raise Error("invalid managed Labwc layout range")
    return source[first:last]


def render_layout(entries, nonce):
    if not entries:
        raise Error("empty break selection does not own a layout")
    regions = ("tomat-single",) if len(entries) == 1 else ("tomat-calendar", "tomat-agenda")
    rows = [LAYOUT_BEGIN, f"    <!-- Tomat break {nonce} -->"]
    for entry, region in zip(entries, regions):
        window = entry["window"]
        if not WINDOW_ID.fullmatch(window):
            raise Error("invalid managed window identity")
        rows.extend([f'    <windowRule identifier="{window}">',
                     f'      <action name="SnapToRegion" region="{region}" />',
                     '    </windowRule>'])
    return "\n".join([*rows, "    " + LAYOUT_END])


def reload_layout():
    # If the session is shutting down, the durable layout still needs repair;
    # the next compositor startup reads rc.xml without a reload request.
    runtime = Path(f"__INSTALLER_PATH_DIR_RUN_USER__/{os.getuid()}")
    if (runtime / "labwc-session-closing").exists():
        return
    display = os.environ.get("WAYLAND_DISPLAY", "")
    if not re.fullmatch(r"wayland-[0-9]+", display) or not (runtime / display).exists():
        return
    result = subprocess.run([LABWC, "--reconfigure"], stdin=subprocess.DEVNULL,
                            stdout=subprocess.DEVNULL, timeout=3, check=False)
    if result.returncode:
        raise Error("Labwc rejected the managed layout reload")


def replace_layout(before, after):
    path = layout_path()
    raw, info = read_owned(path, 65536)
    source = raw.decode("utf-8", errors="strict")
    current = layout_block(source)
    if current == after:
        reload_layout()
        return
    if current != before:
        raise Error("managed Labwc layout changed; preserving the concurrent edit")
    rendered = source.replace(before, after, 1).encode("utf-8")
    if len(rendered) > 65536:
        raise Error("managed layout exceeds configuration bound")
    publish_file(path, rendered, ".rc.xml.tomat-", original=info)
    reload_layout()


def unit_name(app, nonce):
    if not APP_ID.fullmatch(app) or not NONCE.fullmatch(nonce):
        raise Error("invalid managed break app identity")
    return ("labwc-bitwarden-" if app == "bitwarden" else f"labwc-native-{app}-") + nonce + ".service"


def service_environment() -> dict[str, str]:
    names = ("HOME", "USER", "LOGNAME", "PATH", "LANG", "LC_ALL", "TZ", "XDG_RUNTIME_DIR",
             "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY", "LABWC_SESSION_OWNER", "LABWC_SESSION_APP")
    environment = {name: os.environ[name] for name in names if name in os.environ}
    for value in environment.values():
        if len(value) > 4096 or any(ch in value for ch in "\0\n\r"):
            raise Error("break app environment is invalid")
    required = {"HOME", "USER", "LOGNAME", "PATH", "XDG_RUNTIME_DIR",
                "DBUS_SESSION_BUS_ADDRESS", "WAYLAND_DISPLAY"}
    if not required.issubset(environment):
        raise Error("break app environment is incomplete")
    environment.update({"LABWC_SESSION_OWNER": "desktop", "LABWC_SESSION_APP": "1"})
    return environment


def bounded_command(argv, timeout, maximum, *, env=None):
    child = subprocess.Popen(argv, env=env, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                             close_fds=True, bufsize=0)
    output = bytearray()
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Error("managed command timed out")
                for key, _ in selector.select(remaining):
                    data = os.read(key.fileobj.fileno(), min(4096, maximum + 1 - len(output)))
                    if not data:
                        selector.unregister(key.fileobj)
                    else:
                        output.extend(data)
                        if len(output) > maximum:
                            raise Error("managed command output exceeded bound")
        return child.wait(timeout=max(0.01, deadline - time.monotonic())), bytes(output)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=1)
        child.stdout.close()


def app_plan(apps, nonce):
    result = []
    environment = service_environment()
    for app in apps:
        code, output = bounded_command([DISPATCH, "--tomat-plan", app], 6, 129, env=environment)
        if code or not output.endswith(b"\n"):
            raise Error("managed break app admission failed: " + app)
        window = output[:-1].decode("ascii", errors="strict")
        if not WINDOW_ID.fullmatch(window) or any(row["window"] == window for row in result):
            raise Error("invalid or duplicate managed break window identity")
        result.append({"id": app, "unit": unit_name(app, nonce), "window": window})
    return result


def load_journal(path):
    try:
        raw, _info = read_owned(path, MAX_STATE, private=True)
    except FileNotFoundError:
        return None
    def unique(pairs):
        result = {}
        for key, value in pairs:
            if key in result:
                raise Error("duplicate Tomat journal key")
            result[key] = value
        return result
    data = json.loads(raw.decode("utf-8"), object_pairs_hook=unique)
    if not isinstance(data, dict):
        raise Error("invalid Tomat journal")
    if data.get("version") == 1:
        units = data.get("units")
        if (set(data) != {"version", "units"} or not isinstance(units, list) or len(units) > 2
                or any(not isinstance(unit, str) or not re.fullmatch(
                    r"labwc-native-(calix|agenda)-[0-9a-f]{32}\.service", unit) for unit in units)
                or len(set(units)) != len(units)):
            raise Error("invalid legacy Tomat journal")
        return data
    if (data.get("version") != 2 or set(data) != {"version", "nonce", "invocation", "apps", "layout"}
            or not isinstance(data["nonce"], str) or not NONCE.fullmatch(data["nonce"])
            or not isinstance(data["invocation"], str) or not NONCE.fullmatch(data["invocation"])
            or not isinstance(data["apps"], list) or len(data["apps"]) > 2):
        raise Error("invalid Tomat journal schema")
    for entry in data["apps"]:
        if (not isinstance(entry, dict) or set(entry) != {"id", "unit", "window"}
                or any(not isinstance(value, str) for value in entry.values())
                or entry["unit"] != unit_name(entry["id"], data["nonce"])
                or not WINDOW_ID.fullmatch(entry["window"])):
            raise Error("invalid Tomat journal application")
    if len({entry["id"] for entry in data["apps"]}) != len(data["apps"]) or len({entry["window"] for entry in data["apps"]}) != len(data["apps"]):
        raise Error("duplicate Tomat journal application")
    layout = data["layout"]
    if data["apps"]:
        if (not isinstance(layout, dict) or set(layout) != {"before", "after"}
                or not isinstance(layout["before"], str) or len(layout["before"].encode("utf-8")) > 4096
                or layout_block(layout["before"]) != layout["before"]
                or layout["after"] != render_layout(data["apps"], data["nonce"])):
            raise Error("invalid Tomat layout journal")
    elif layout is not None:
        raise Error("zero-app break cannot own a layout")
    return data


def unit_status(unit, description):
    code, output = bounded_command([SYSTEMCTL, "--user", "show", "--property=Id,Description,LoadState,ActiveState,ControlGroup", unit], 2, 4096)
    fields = dict(line.split("=", 1) for line in output.decode("utf-8").splitlines() if "=" in line)
    if fields.get("LoadState") == "not-found" and fields.get("ActiveState") == "inactive":
        return False
    if code or fields.get("Id") != unit or fields.get("Description") != description or fields.get("LoadState") != "loaded":
        raise Error("cannot verify exact break app service identity: " + unit)
    uid = os.getuid()
    expected = f"/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{unit}"
    if fields.get("ControlGroup") not in ("", expected):
        raise Error("break app control group mismatch")
    state = fields.get("ActiveState")
    if state not in {"active", "activating", "deactivating", "reloading", "inactive", "failed"}:
        raise Error("unknown break app manager state")
    return state not in {"inactive", "failed"} or bool(fields.get("ControlGroup"))


def stop_owned_apps(journal):
    if journal["version"] == 1:
        entries = [(unit, "Labwc-tomat-calendar" if unit.startswith("labwc-native-calix-") else "Labwc-tomat-agenda")
                   for unit in journal["units"]]
    else:
        entries = [(entry["unit"], f'Tomat break application {journal["nonce"]} {entry["id"]}')
                   for entry in journal["apps"]]
    units = [unit for unit, description in entries if unit_status(unit, description)]
    if units:
        # Stop in parallel through one manager transaction, then verify every
        # recorded unit. A successful enqueue alone is never cleanup evidence.
        result = subprocess.run([SYSTEMCTL, "--user", "--quiet", "stop", *units],
                                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, timeout=24, check=False)
        if result.returncode not in (0, 5):
            raise Error("Tomat app stop failed")
    if any(unit_status(unit, description) for unit, description in entries):
        raise Error("Tomat app cleanup has not reached terminal state")


def restore_legacy_layout():
    # The prior release used precisely these two fixed rules, without a nonce.
    # Only that exact legacy block may be replaced during migration recovery.
    entries = [{"window": "com.ianswope.Calix"}, {"window": "com.github.dahenson.agenda"}]
    old = render_layout(entries, "0" * 32).replace("    <!-- Tomat break " + "0" * 32 + " -->\n", "")
    center = old.replace('name="SnapToRegion" region="tomat-calendar"', 'name="AutoPlace" policy="center"').replace(
        'name="SnapToRegion" region="tomat-agenda"', 'name="AutoPlace" policy="center"')
    replace_layout(old, center)


def recover(runtime):
    directory = runtime / "labwc-tomat"
    path = directory / APPS_STATE
    marker = directory / ACTIVE_MARKER
    journal = load_journal(path)
    if journal is None:
        # Do not spawn another media/focus helper on a clean break start or
        # an already completed ExecStopPost. Detect dangling links as state,
        # so recovery does not silently ignore malformed journal artifacts.
        for candidate in (marker, directory / "break-media.json"):
            try:
                candidate.lstat()
            except FileNotFoundError:
                continue
            break
        else:
            return
    errors = []
    if journal is not None:
        try:
            stop_owned_apps(journal)
        except (Error, OSError, ValueError, subprocess.SubprocessError) as exc:
            errors.append(exc)
        try:
            if journal["version"] == 1:
                restore_legacy_layout()
            elif journal["layout"] is not None:
                replace_layout(journal["layout"]["after"], journal["layout"]["before"])
        except (Error, OSError, ValueError, subprocess.SubprocessError) as exc:
            errors.append(exc)
    try:
        nonce = journal["nonce"] if journal is not None and journal["version"] == 2 else "stale"
        result = subprocess.run([HOOK, "media-end", nonce], stdin=subprocess.DEVNULL,
                                stdout=subprocess.DEVNULL, timeout=5, check=False)
        if result.returncode:
            raise Error("Tomat media recovery failed")
    except (Error, OSError, subprocess.SubprocessError) as exc:
        errors.append(exc)
    if errors:
        # Retain exact intent if any recovery stage fails; retry next service
        # invocation. Do not lose the layout or unit ownership evidence.
        raise Error("; ".join(str(exc) for exc in errors))
    try:
        value, _info = read_owned(marker, 64, private=True)
        if journal is not None and journal["version"] == 2 and value != (journal["nonce"] + "\n").encode("ascii"):
            raise Error("Tomat active marker generation mismatch")
        if not re.fullmatch(rb"(?:[0-9a-f]{12}|[0-9a-f]{32})\n", value):
            raise Error("invalid Tomat active marker")
        marker.unlink()
    except FileNotFoundError:
        pass
    if journal is not None:
        path.unlink()
    fd = os.open(directory, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def read_overlay_css() -> bytes:
    """Read one bounded user-owned stylesheet without following symlinks."""
    home = Path(os.environ.get("HOME", ""))
    if not home.is_absolute() or ".." in home.parts:
        raise Error("invalid overlay home directory")
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC | os.O_NOFOLLOW
    uid = os.getuid()
    with contextlib.ExitStack() as stack:
        directory = os.open(home, flags)
        stack.callback(os.close, directory)
        info = os.fstat(directory)
        if info.st_uid != uid or info.st_mode & 0o022:
            raise Error("unsafe overlay home directory")
        for part in (".config", "tomat"):
            directory = os.open(part, flags, dir_fd=directory)
            stack.callback(os.close, directory)
            info = os.fstat(directory)
            if info.st_uid != uid or info.st_mode & 0o022:
                raise Error("unsafe overlay configuration directory")
        fd = os.open("overlay.css", os.O_RDONLY | os.O_CLOEXEC | os.O_NOFOLLOW |
                     os.O_NONBLOCK, dir_fd=directory)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or
                    info.st_nlink != 1 or info.st_mode & 0o022 or
                    not 1 <= info.st_size <= 65536):
                raise Error("unsafe overlay stylesheet")
            data = stream.read(65537)
            after = os.fstat(stream.fileno())
            if (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns) != (
                    after.st_dev, after.st_ino, after.st_size, after.st_mtime_ns, after.st_ctime_ns):
                raise Error("overlay stylesheet changed during read")
        if len(data) != info.st_size or b"\x00" in data:
            raise Error("invalid overlay stylesheet size or content")
        data.decode("utf-8", errors="strict")
        if re.search(rb"@import\b|\burl\s*\(", data, re.IGNORECASE):
            raise Error("external overlay stylesheet resources are unsupported")
        return data


class Overlay:
    def __init__(self, kind: str, seconds: int, deadline_us: int, nonce: str, flags: int, title: str, apps: list[str]):
        self.surface = None
        self.cancelled = False
        self.kind = kind
        self.seconds = seconds
        self.done = False
        self.status = 0
        self.deadline_us = deadline_us
        self.nonce = nonce
        self.flags = flags
        self.title = title
        self.apps = apps
        self.runtime = Path(f"__INSTALLER_PATH_DIR_RUN_USER__/{os.getuid()}")
        self.marker = self.runtime / "labwc-tomat" / ACTIVE_MARKER

    def publish_active_marker(self) -> None:
        publish_file(self.marker, (self.nonce + "\n").encode("ascii"), ".break-overlay.")

    def cancel(self, *_args) -> None:
        self.cancelled = True
        if self.surface is not None and self.surface.poll() is None:
            with contextlib.suppress(ProcessLookupError):
                self.surface.terminate()

    def start_surface(self, css: bytes) -> None:
        # Bind the timer to the controller's monotonic start, not to the
        # renderer's later CSS parse or first mapped frame.
        title = self.title if self.flags & 1 else ""
        help_text = ("Managed break applications: " + ", ".join(self.apps) if self.apps else "Take a break.") if self.flags & 2 else ""
        self.surface = subprocess.Popen(
            [SURFACE, self.kind, str(self.seconds), str(self.deadline_us), title, help_text], stdin=subprocess.PIPE,
            stdout=subprocess.PIPE, close_fds=True, bufsize=0)
        child = self.surface
        deadline = min(time.monotonic() + 8, self.deadline_us / 1_000_000)
        offset = 0
        with selectors.DefaultSelector() as selector:
            os.set_blocking(child.stdin.fileno(), False)
            selector.register(child.stdin, selectors.EVENT_WRITE)
            selector.register(child.stdout, selectors.EVENT_READ)
            while not self.cancelled:
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Error("native overlay readiness timed out")
                for key, _event in selector.select(remaining):
                    if key.fileobj is child.stdin:
                        try:
                            offset += os.write(child.stdin.fileno(), css[offset:])
                        except BlockingIOError:
                            continue
                        if offset == len(css):
                            selector.unregister(child.stdin)
                            child.stdin.close()
                    else:
                        ready = os.read(child.stdout.fileno(), 2)
                        if ready != b"R" or offset != len(css):
                            raise Error("native overlay did not map its surfaces")
                        return
        raise Error("overlay startup cancelled")

    def finish(self, status: int = 0) -> None:
        if self.done:
            return
        self.done = True
        self.status = status
        child = self.surface
        if child is not None:
            try:
                if child.poll() is None:
                    with contextlib.suppress(ProcessLookupError):
                        child.terminate()
                    try:
                        child.wait(timeout=1)
                    except subprocess.TimeoutExpired:
                        with contextlib.suppress(ProcessLookupError):
                            child.kill()
                        child.wait(timeout=1)
            except (OSError, subprocess.SubprocessError) as exc:
                # The service cgroup is the final owner; still restore layout.
                print(f"labwc-tomat-overlay: renderer cleanup: {exc}", file=sys.stderr)
                self.status = max(self.status, 3)
            finally:
                for stream in (child.stdin, child.stdout):
                    if stream is not None:
                        with contextlib.suppress(OSError):
                            stream.close()
        # ExecStopPost independently restores layout/media and stops app
        # units after this process and its input-grabbing renderer are gone.

    def launch_apps(self, entries) -> None:
        environment = service_environment()
        for entry in entries:
            if self.cancelled or self.surface.poll() is not None or time.monotonic_ns() // 1000 >= self.deadline_us:
                return
            # The dispatcher performs its own AppArmor/cgroup and registry
            # admission and constructs all app-specific systemd properties.
            result = subprocess.run([DISPATCH, "--tomat-dispatch", entry["id"], "auto", entry["unit"],
                                     "--detach", "--", entry["window"]], env=environment,
                                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                                    timeout=7, check=False)
            if result.returncode:
                raise Error("managed break application launch failed: " + entry["id"])

    def run(self) -> int:
        try:
            recover(self.runtime)
            if self.cancelled or time.monotonic_ns() // 1000 >= self.deadline_us:
                return 0
            entries = app_plan(self.apps, self.nonce)
            layout = None
            if entries:
                raw, _ = read_owned(layout_path(), 65536)
                before = layout_block(raw.decode("utf-8", errors="strict"))
                layout = {"before": before, "after": render_layout(entries, self.nonce)}
            css = read_overlay_css()
            if self.cancelled or time.monotonic_ns() // 1000 >= self.deadline_us:
                return 0
            journal = {"version": 2, "nonce": self.nonce, "invocation": os.environ["INVOCATION_ID"],
                       "apps": entries, "layout": layout}
            data = (json.dumps(journal, separators=(",", ":"), ensure_ascii=False) + "\n").encode("utf-8")
            if len(data) > MAX_STATE:
                raise Error("Tomat break journal exceeds bound")
            publish_file(self.runtime / "labwc-tomat" / APPS_STATE, data, ".break-apps.")
            if self.flags & 4:
                result = subprocess.run([HOOK, "media-start", self.nonce], stdin=subprocess.DEVNULL,
                                        stdout=subprocess.DEVNULL, timeout=5, check=False)
                if result.returncode:
                    raise Error("managed break media pause failed")
            if self.cancelled or time.monotonic_ns() // 1000 >= self.deadline_us:
                return 0
            self.start_surface(css)
            if not self.cancelled and self.surface.poll() is None:
                if layout is not None:
                    replace_layout(layout["before"], layout["after"])
                if not self.cancelled and self.surface.poll() is None:
                    self.publish_active_marker()
                    self.launch_apps(entries)
                status = self.surface.wait()
                self.status = 0 if self.cancelled else (status if status >= 0 else 1)
            elif not self.cancelled:
                self.status = 1
        except (Error, OSError, ValueError, subprocess.SubprocessError) as exc:
            if not self.cancelled:
                print(f"labwc-tomat-overlay: {exc}", file=sys.stderr)
                self.status = 1
        finally:
            self.finish(self.status)
        return self.status


def main(argv: list[str]) -> int:
    if argv == ["--recover"]:
        if not managed_context(recovery=True):
            raise Error("overlay recovery context is unavailable")
        recover(Path(f"__INSTALLER_PATH_DIR_RUN_USER__/{os.getuid()}"))
        return 0
    if not 6 <= len(argv) <= 8 or argv[0] not in KINDS or not SECONDS.fullmatch(argv[1]):
        raise Error("expected bounded immutable break policy")
    if (not re.fullmatch(r"[0-9]{1,18}", argv[2]) or not NONCE.fullmatch(argv[3])
            or not re.fullmatch(r"[0-7]", argv[4]) or not re.fullmatch(r"(?:[0-9a-f]{2}){1,128}", argv[5])):
        raise Error("invalid break policy handoff")
    seconds, deadline_us, nonce, flags = int(argv[1]), int(argv[2]), argv[3], int(argv[4])
    title = bytes.fromhex(argv[5]).decode("utf-8", errors="strict")
    apps = argv[6:]
    if (not 1 <= seconds <= 36000 or deadline_us > time.monotonic_ns() // 1000 + seconds * 1_000_000
            or any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in title)
            or len(set(apps)) != len(apps) or any(not APP_ID.fullmatch(app) for app in apps)):
        raise Error("invalid bounded break policy")
    if not managed_context():
        raise Error("overlay service context is unavailable")
    overlay = Overlay(argv[0], seconds, deadline_us, nonce, flags, title, apps)
    for signum in (signal.SIGTERM, signal.SIGINT, signal.SIGHUP):
        signal.signal(signum, overlay.cancel)
    return overlay.run()


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (Error, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"labwc-tomat-overlay: {exc}", file=sys.stderr)
        raise SystemExit(1)
