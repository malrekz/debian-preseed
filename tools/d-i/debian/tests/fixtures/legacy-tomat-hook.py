#!__INSTALLER_PATH_DIR_USR__/bin/python3 -IB
"""Own the managed Tomat break boundary inside the desktop user session.

The upstream hook runs in the Tomat service cgroup. This helper snapshots only
players that were demonstrably playing, starts or stops the separately owned
layer-shell service, and resumes only the matching snapshot entries. It never
uses a shell, PID lookup, root action, or process-wide pause.
"""
from __future__ import annotations

import contextlib
import fcntl
import json
import math
import os
from pathlib import Path
import pwd
import re
import secrets
import selectors
import struct
import stat
import subprocess
import sys
import time
import tomllib

PLAYERCTL = "__INSTALLER_PATH_DIR_USR__/bin/playerctl"
SYSTEMD_RUN = "__INSTALLER_PATH_DIR_USR__/bin/systemd-run"
SYSTEMCTL = "__INSTALLER_PATH_DIR_USR__/bin/systemctl"
WLRCTL = "__INSTALLER_PATH_DIR_USR__/bin/wlrctl"
OVERLAY = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-overlay"
CONFIG_EVAL = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-tomat-config"
POLICY_DIR = Path("__INSTALLER_PATH_DIR_ETC__/labwc/managed-tomat")
NONCE = re.compile(r"[0-9a-f]{32}\Z")
APP_ID = re.compile(r"[a-z][a-z0-9-]{0,63}\Z")
OVERLAY_UNIT = "labwc-tomat-break-overlay.service"
APPS_STATE = "break-apps.json"
ACTIVE_MARKER = "break-overlay.active"
MAX_CONFIG = 65_536
MAX_OUTPUT = 16_384
MAX_PLAYERS = 64
PLAYER_NAME = re.compile(r"[A-Za-z0-9._-]{1,128}\Z")
DISPLAY_NAME = re.compile(r"wayland-[0-9]+\Z")
EVENTS = {"break": "break_start", "long-break": "long_break_start",
          "end": {"break_end", "long_break_end", "stop", "skip"}}


class Error(RuntimeError):
    pass


def owned_directory(path: Path, uid: int, *, private: bool = False) -> None:
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != uid or info.st_mode & 0o022
            or (private and stat.S_IMODE(info.st_mode) != 0o700)):
        raise Error("unsafe managed directory")


def owned_file(path: Path, uid: int, *, mode: int = 0o600, maximum: int = MAX_CONFIG) -> None:
    info = path.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != uid or info.st_nlink != 1
            or info.st_mode & 0o022 or stat.S_IMODE(info.st_mode) != mode
            or info.st_size > maximum):
        raise Error("unsafe managed file")


def context(*, require_config: bool = True) -> tuple[Path, Path, dict[str, str]]:
    uid = os.getuid()
    if uid == 0 or os.geteuid() != uid:
        raise Error("hook requires the unprivileged desktop user")
    runtime = Path(f"__INSTALLER_PATH_DIR_RUN_USER__/{uid}")
    if os.environ.get("XDG_RUNTIME_DIR") != str(runtime):
        raise Error("invalid runtime directory")
    owned_directory(runtime, uid, private=True)
    bus = runtime / "bus"
    bus_info = bus.lstat()
    if not stat.S_ISSOCK(bus_info.st_mode) or bus_info.st_uid != uid or bus_info.st_nlink != 1:
        raise Error("invalid desktop session bus")
    home = Path(pwd.getpwuid(uid).pw_dir)
    if not home.is_absolute():
        raise Error("account home is not absolute")
    config_dir = home / ".config" / "tomat"
    config = config_dir / "config.toml"
    if require_config:
        for directory in (home, home / ".config", config_dir):
            owned_directory(directory, uid)
        owned_file(config, uid)
    display = os.environ.get("WAYLAND_DISPLAY", "")
    if require_config and not DISPLAY_NAME.fullmatch(display):
        raise Error("no managed Wayland display is available")
    user = pwd.getpwuid(uid).pw_name
    env = {
        "HOME": str(home), "USER": user, "LOGNAME": user,
        "PATH": "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__:__INSTALLER_PATH_DIR_USR__/bin:/bin", "LANG": "C.UTF-8", "LC_ALL": "C.UTF-8",
        "XDG_RUNTIME_DIR": str(runtime), "DBUS_SESSION_BUS_ADDRESS": f"unix:path={bus}",
        "XDG_CONFIG_HOME": str(home / ".config"), "XDG_CACHE_HOME": str(home / ".cache"),
        "XDG_DATA_HOME": str(home / ".local/share"), "XDG_STATE_HOME": str(home / ".local/state"),
        "XDG_SESSION_TYPE": "wayland", "GDK_BACKEND": "wayland",
        "XDG_CURRENT_DESKTOP": "labwc:wlroots", "XDG_SESSION_DESKTOP": "labwc",
        "SDL_VIDEODRIVER": "wayland", "SDL_VIDEO_DRIVER": "wayland",
        "CLUTTER_BACKEND": "wayland", "ELECTRON_OZONE_PLATFORM_HINT": "wayland",
        "WAYLAND_DISPLAY": display, "LABWC_SESSION_OWNER": "desktop", "LABWC_SESSION_APP": "1",
    }
    return runtime, config, env


def read_config(path: Path) -> dict:
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(fd)
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != os.getuid()
                or stat.S_IMODE(before.st_mode) != 0o600 or before.st_nlink != 1
                or not 1 <= before.st_size <= MAX_CONFIG):
            raise Error("unsafe Tomat configuration metadata")
        raw = stream.read(MAX_CONFIG + 1)
        identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode)
        if (len(raw) != before.st_size or identity(before) != identity(os.fstat(fd))
                or identity(before) != identity(path.lstat())):
            raise Error("Tomat configuration changed during read")
    try:
        data = tomllib.loads(raw.decode("utf-8"))
    except (UnicodeError, tomllib.TOMLDecodeError) as exc:
        raise Error("Tomat configuration is not valid TOML") from exc
    if not isinstance(data, dict):
        raise Error("Tomat configuration is not a table")
    return data


def overlays_enabled(data: dict) -> bool:
    display = data.get("display", {})
    if not isinstance(display, dict) or type(display.get("overlays", True)) is not bool:
        raise Error("Tomat display.overlays must be boolean")
    return display.get("overlays", True)


def break_seconds(data: dict, kind: str) -> int:
    timer = data.get("timer", {})
    if not isinstance(timer, dict):
        raise Error("Tomat timer configuration is invalid")
    key = "long_break" if kind == "long-break" else "break"
    value = timer.get(key, 15.0 if key == "long_break" else 5.0)
    if type(value) not in (int, float) or not math.isfinite(value) or not 0 < value <= 600:
        raise Error("Tomat break duration is invalid")
    return max(1, min(36_000, math.ceil(float(value) * 60)))


def bounded_output(argv, env, *, timeout, maximum, payload=None):
    """Drain a bounded pipe and enforce one absolute child deadline."""
    child = subprocess.Popen(argv, env=env, stdin=subprocess.PIPE if payload is not None else subprocess.DEVNULL,
                             stdout=subprocess.PIPE, close_fds=True, bufsize=0)
    output = bytearray()
    offset = 0
    deadline = time.monotonic() + timeout
    try:
        with selectors.DefaultSelector() as selector:
            selector.register(child.stdout, selectors.EVENT_READ)
            if payload is not None:
                os.set_blocking(child.stdin.fileno(), False)
                selector.register(child.stdin, selectors.EVENT_WRITE)
            while selector.get_map():
                remaining = deadline - time.monotonic()
                if remaining <= 0:
                    raise Error("managed command timed out")
                for key, _ in selector.select(remaining):
                    if key.fileobj is child.stdin:
                        try:
                            offset += os.write(child.stdin.fileno(), payload[offset:])
                        except BlockingIOError:
                            continue
                        if offset == len(payload):
                            selector.unregister(child.stdin)
                            child.stdin.close()
                    else:
                        data = os.read(child.stdout.fileno(), min(4096, maximum + 1 - len(output)))
                        if not data:
                            selector.unregister(child.stdout)
                        else:
                            output.extend(data)
                            if len(output) > maximum:
                                raise Error("managed command returned excessive output")
        return child.wait(timeout=max(0.01, deadline - time.monotonic())), bytes(output)
    finally:
        if child.poll() is None:
            child.kill()
            child.wait(timeout=1)
        for stream in (child.stdin, child.stdout):
            if stream is not None:
                stream.close()


def run(argv: list[str], env: dict[str, str], *, timeout: float, capture: bool = False) -> subprocess.CompletedProcess:
    if capture:
        status, output = bounded_output(argv, env, timeout=timeout, maximum=MAX_OUTPUT)
        return subprocess.CompletedProcess(argv, status, output.decode("utf-8", errors="strict"))
    return subprocess.run(argv, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.DEVNULL, timeout=timeout, check=False)


def read_policy_sources() -> tuple[bytes, bytes]:
    flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
    with contextlib.ExitStack() as stack:
        directory = os.open("/", flags)
        stack.callback(os.close, directory)
        for part in POLICY_DIR.parts[1:]:
            info = os.fstat(directory)
            if info.st_uid != 0 or info.st_mode & 0o022:
                raise Error("unsafe managed Tomat policy ancestry")
            directory = os.open(part, flags, dir_fd=directory)
            stack.callback(os.close, directory)
        info = os.fstat(directory)
        if info.st_uid != 0 or info.st_mode & 0o022:
            raise Error("unsafe managed Tomat policy directory")
        sources, snapshots = [], []
        for name in ("tomat.lua", "overlay.lua"):
            fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, dir_fd=directory)
            stream = stack.enter_context(os.fdopen(fd, "rb"))
            before = os.fstat(fd)
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0 or before.st_nlink != 1
                    or before.st_mode & 0o022 or not 1 <= before.st_size <= 32768):
                raise Error("unsafe managed Tomat policy file")
            data = stream.read(32769)
            if len(data) != before.st_size or b"\x00" in data:
                raise Error("invalid managed Tomat policy bytes")
            data.decode("utf-8", errors="strict")
            sources.append(data)
            snapshots.append((name, fd, before))
        for name, fd, before in snapshots:
            identity = lambda st: (st.st_dev, st.st_ino, st.st_size, st.st_mtime_ns, st.st_ctime_ns, st.st_mode)
            if (identity(before) != identity(os.fstat(fd)) or
                    identity(before) != identity(os.stat(name, dir_fd=directory, follow_symlinks=False))):
                raise Error("managed Tomat policy changed during evaluation setup")
        return tuple(sources)


def decode_policy(frame: bytes):
    if len(frame) != 265 or frame[0] != 1 or any(v > 1 for v in frame[1:5]) or frame[5] > 2:
        raise Error("invalid managed Tomat policy response")
    def string(slot):
        value, sep, rest = slot.partition(b"\0")
        if not sep or any(rest):
            raise Error("invalid managed Tomat policy string padding")
        return value.decode("utf-8", errors="strict")
    apps = [string(frame[6 + i * 65:71 + i * 65]) for i in range(2)]
    count = frame[5]
    if (any(not APP_ID.fullmatch(app) for app in apps[:count]) or any(apps[count:])
            or len(set(apps[:count])) != count):
        raise Error("invalid managed Tomat application selection")
    title = string(frame[136:])
    if not title or any(ord(ch) < 32 or 127 <= ord(ch) <= 159 for ch in title):
        raise Error("invalid managed Tomat title")
    return bool(frame[1]), bool(frame[2]), bool(frame[3]), bool(frame[4]), title, apps[:count]


def evaluate_policy(kind, env):
    first, second = read_policy_sources()
    status, output = bounded_output([CONFIG_EVAL, kind], env, timeout=3.2, maximum=265,
                                   payload=struct.pack("<II", len(first), len(second)) + first + second)
    if status:
        raise Error("restricted managed Tomat policy evaluation failed")
    return decode_policy(output)


def state_path(runtime: Path) -> Path:
    directory = runtime / "labwc-tomat"
    owned_directory(directory, os.getuid(), private=True)
    return directory / "break-media.json"


def apps_state_path(runtime: Path) -> Path:
    directory = runtime / "labwc-tomat"
    owned_directory(directory, os.getuid(), private=True)
    return directory / APPS_STATE


def clear_state(path: Path) -> None:
    try:
        info = path.lstat()
    except FileNotFoundError:
        return
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or info.st_nlink != 1):
        raise Error("unsafe Tomat break state")
    path.unlink()


def publish_state(path: Path, players: list[str], nonce: str) -> None:
    temporary = path.parent / f".break-media.{secrets.token_hex(12)}"
    fd = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW | os.O_CLOEXEC, 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as stream:
            json.dump({"version": 2, "nonce": nonce, "players": players}, stream, separators=(",", ":"))
            stream.write("\n")
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
        directory_fd = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(directory_fd)
        finally:
            os.close(directory_fd)
    finally:
        with contextlib.suppress(FileNotFoundError):
            temporary.unlink()


def playing_players(env: dict[str, str]) -> list[str]:
    result = run([PLAYERCTL, "--all-players", "--format", "{{playerInstance}}\t{{status}}", "status"],
                 env, timeout=2.5, capture=True)
    if result.returncode not in (0, 1):
        raise Error(f"playerctl status failed ({result.returncode})")
    players = []
    for line in (result.stdout or "").splitlines():
        name, separator, state = line.partition("\t")
        if len(line) > 256:
            raise Error("playerctl status line is too large")
        if separator and state == "Playing" and PLAYER_NAME.fullmatch(name) and name not in players:
            players.append(name)
    if len(players) > MAX_PLAYERS:
        raise Error("too many MPRIS players")
    return players


def pause_playing(env: dict[str, str], path: Path, nonce: str) -> None:
    # Persist intent before pausing. The manager's independent stop action
    # can recover even if this process is killed between pause and return.
    if path.exists():
        raise Error("previous Tomat media snapshot has not been recovered")
    players = playing_players(env)
    publish_state(path, players, nonce)
    if players:
        result = run([PLAYERCTL, "--player", ",".join(players), "pause"], env, timeout=1.5)
        if result.returncode:
            raise Error(f"playerctl pause failed ({result.returncode})")


def resume_snapshot(env: dict[str, str], path: Path, nonce: str | None) -> None:
    try:
        fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    except FileNotFoundError:
        return
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid() or info.st_nlink != 1
                or stat.S_IMODE(info.st_mode) != 0o600 or info.st_size > MAX_OUTPUT):
            raise Error("unsafe media recovery state")
        payload = json.loads(stream.read(MAX_OUTPUT + 1).decode("ascii"))
    if not isinstance(payload, dict) or payload.get("version") not in (1, 2):
        raise Error("invalid Tomat media state version")
    if payload["version"] == 2:
        if set(payload) != {"version", "nonce", "players"} or not NONCE.fullmatch(str(payload["nonce"])):
            raise Error("invalid Tomat media state identity")
        if nonce is not None and payload["nonce"] != nonce:
            raise Error("Tomat media generation mismatch")
    elif nonce is not None or set(payload) != {"version", "players"}:
        raise Error("legacy media state requires stale recovery")
    players = payload.get("players")
    if (not isinstance(players, list) or len(players) > MAX_PLAYERS
            or any(not isinstance(player, str) or not PLAYER_NAME.fullmatch(player) for player in players)
            or len(set(players)) != len(players)):
        raise Error("invalid Tomat break media state")
    if players:
        # Exited MPRIS instances are not cleanup failures. Do not select any
        # newly appearing player that was not recorded at break admission.
        listed = run([PLAYERCTL, "--list-all"], env, timeout=1.5, capture=True)
        if listed.returncode not in (0, 1):
            raise Error("cannot verify surviving MPRIS players")
        available = set((listed.stdout or "").splitlines())
        surviving = [player for player in players if player in available]
        if surviving and run([PLAYERCTL, "--player", ",".join(surviving), "play"], env, timeout=1.5).returncode:
            raise Error("Tomat media restoration failed")
    clear_state(path)


def overlay_command(env: dict[str, str], arguments: list[str]) -> list[str]:
    command = [SYSTEMD_RUN, "--user", "--quiet", "--collect", "--no-block",
               "--service-type=exec", "--expand-environment=no", "--slice=app.slice",
               f"--unit={OVERLAY_UNIT}", "--description=Labwc-tomat-break-overlay",
               "--property=Requisite=labwc-session.target", "--property=After=labwc-session.target",
               "--property=PartOf=labwc-session.target", "--property=ExitType=cgroup",
               "--property=KillMode=control-group", "--property=TimeoutStartSec=10s",
               "--property=TimeoutStopSec=45s", "--property=TasksMax=64", "--property=MemoryMax=256M",
               f"--property=ExecStopPost={OVERLAY} --recover"]
    command.extend(f"--setenv={name}={value}" for name, value in env.items())
    command.extend(["--", OVERLAY, *arguments])
    return command


def start_overlay(env: dict[str, str], arguments: list[str]) -> None:
    result = run(overlay_command(env, arguments), env, timeout=1.5)
    if result.returncode:
        raise Error(f"break overlay service failed to start ({result.returncode})")


def stop_overlay(env: dict[str, str]) -> None:
    result = run([SYSTEMCTL, "--user", "--quiet", "--no-block", "stop", OVERLAY_UNIT], env, timeout=1.5)
    if result.returncode not in (0, 5):
        raise Error(f"break overlay service failed to stop ({result.returncode})")


def overlay_state(env: dict[str, str]) -> str:
    result = run([SYSTEMCTL, "--user", "show", "--property=LoadState,ActiveState", OVERLAY_UNIT],
                 env, timeout=1, capture=True)
    fields = dict(line.split("=", 1) for line in (result.stdout or "").splitlines() if "=" in line)
    if fields.get("LoadState") == "not-found" and fields.get("ActiveState") == "inactive":
        return "absent"
    if result.returncode or fields.get("LoadState") != "loaded" or fields.get("ActiveState") not in {
            "active", "activating", "deactivating", "reloading", "inactive", "failed"}:
        raise Error("cannot verify Tomat overlay manager state")
    return fields["ActiveState"]


def restore_focus(env: dict[str, str]) -> None:
    # The compositor keeps the current workspace because the managed calendar
    # profiles do not bind a workspace. Ask wlroots to re-activate the one
    # remaining active toplevel after the break units have been stopped; if the
    # compositor has no matching toplevel, cleanup still succeeds.
    with contextlib.suppress(OSError, subprocess.SubprocessError):
        run([WLRCTL, "toplevel", "focus", "state:active"], env, timeout=1)


def acquire_lock(runtime: Path) -> int:
    fd = os.open(runtime / "labwc-tomat-control.lock",
                 os.O_RDWR | os.O_CREAT | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC, 0o600)
    info = os.fstat(fd)
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077 or info.st_nlink != 1):
        os.close(fd)
        raise Error("unsafe Tomat controller lock")
    try:
        deadline = time.monotonic() + 0.3
        while True:
            try:
                fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
                return fd
            except BlockingIOError:
                if time.monotonic() >= deadline:
                    raise Error("another Tomat break operation is still in progress")
                time.sleep(0.05)
    except BaseException:
        os.close(fd)
        raise


def service_context() -> bool:
    uid = os.getuid()
    expected = f"0::/user.slice/user-{uid}.slice/user@{uid}.service/app.slice/{OVERLAY_UNIT}\n"
    return (uid != 0 and uid == os.geteuid() and NONCE.fullmatch(os.environ.get("INVOCATION_ID", ""))
            and Path("__INSTALLER_PATH_DIR_PROC__/self/cgroup").read_text(encoding="ascii") == expected)


def main(argv: list[str]) -> int:
    # Only the single manager-owned overlay unit can invoke the fixed media
    # actions. Normal upstream timer hooks never wait for the renderer/apps.
    if argv and argv[0] in {"media-start", "media-end"}:
        if not service_context() or len(argv) != 2 or (argv[1] != "stale" and not NONCE.fullmatch(argv[1])):
            raise Error("invalid Tomat media recovery context")
        runtime, _config, env = context(require_config=False)
        if argv[0] == "media-start":
            if argv[1] == "stale":
                raise Error("invalid media generation")
            pause_playing(env, state_path(runtime), argv[1])
        else:
            resume_snapshot(env, state_path(runtime), None if argv[1] == "stale" else argv[1])
            restore_focus(env)
        return 0
    if len(argv) != 1 or argv[0] not in EVENTS:
        raise ValueError("expected break, long-break, or end")
    kind = argv[0]
    event = os.environ.get("TOMAT_EVENT")
    expected_event = EVENTS[kind]
    if event not in (expected_event if isinstance(expected_event, set) else {expected_event}):
        raise ValueError("hook event does not match its fixed action")
    started_us = time.monotonic_ns() // 1000
    runtime, config, env = context(require_config=kind != "end")
    lock = acquire_lock(runtime)
    try:
        if kind == "end":
            if event == "skip" and os.environ.get("TOMAT_PHASE") not in {"break", "long_break"}:
                return 0
            state = overlay_state(env)
            if state not in {"absent", "inactive", "failed"}:
                stop_overlay(env)
            elif any(path.exists() for path in (state_path(runtime), apps_state_path(runtime),
                                                runtime / "labwc-tomat" / ACTIVE_MARKER)):
                start_overlay(env, ["--recover"])
            return 0
        data = read_config(config)
        if not overlays_enabled(data):
            return 0
        enabled, pause, show_title, show_help, title, apps = evaluate_policy(kind, env)
        if not enabled:
            return 0
        seconds = break_seconds(data, kind)
        deadline_us = started_us + seconds * 1_000_000
        if time.monotonic_ns() // 1000 >= deadline_us:
            return 0
        # The fixed unit prevents overlap. Its controller recovers stale state
        # before admitting a new renderer, and never overwrites a live journal.
        if overlay_state(env) not in {"absent", "inactive", "failed"}:
            raise Error("previous Tomat break is still being recovered")
        flags = int(show_title) | (int(show_help) << 1) | (int(pause) << 2)
        start_overlay(env, [kind, str(seconds), str(deadline_us), secrets.token_hex(16),
                            str(flags), title.encode("utf-8").hex(), *apps])
        return 0
    finally:
        fcntl.flock(lock, fcntl.LOCK_UN)
        os.close(lock)


if __name__ == "__main__":
    try:
        raise SystemExit(main(sys.argv[1:]))
    except (Error, OSError, ValueError, subprocess.SubprocessError) as exc:
        print(f"labwc-tomat-hook: {exc}", file=sys.stderr)
        raise SystemExit(1)
