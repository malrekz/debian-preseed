#!__INSTALLER_PATH_DIR_USR__/bin/python3 -IB
"""Keep an application and its namespace-local foreground CONNECT proxy alive together."""

import os
import json
from contextlib import ExitStack
from pathlib import Path
import select
import re
import signal
import socket
import stat
import subprocess
import sys
import tempfile
import time

PROXY_ADDRESS = "127.0.0.1"
STOP_SIGNALS = (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)


def read_policy(path, maximum_bytes=65536):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as handle:
        metadata = os.fstat(handle.fileno())
        # The launcher validates host-root ownership before the read-only bind.
        # Host UID 0 is unmapped in the payload user namespace; fstat can report
        # its overflow UID instead. Check the immutable opened mount here.
        if (not stat.S_ISREG(metadata.st_mode)
                or metadata.st_nlink != 1 or metadata.st_mode & 0o022):
            raise ValueError("unsafe managed proxy configuration")
        if not os.fstatvfs(handle.fileno()).f_flag & os.ST_RDONLY:
            raise ValueError("managed proxy configuration must be bound read-only")
        payload = handle.read(maximum_bytes + 1)
    if not payload.strip() or len(payload) > maximum_bytes or b"__INSTALLER_" in payload:
        raise ValueError("invalid managed proxy configuration")
    return payload


def validate_proxy_config(raw: bytes, port: int, allow_lan_http: bool = False) -> None:
    """Validate the exact browser LAN exception and the CONNECT-only baseline."""
    lines = [line.split() for line in raw.decode('ascii').splitlines()
             if line.strip() and not line.lstrip().startswith('#')]
    if allow_lan_http:
        if len(lines) != 7 or lines[3] != ["allow","*","127.0.0.1","192.168.50.1","8443","HTTP"]:
            raise ValueError('invalid browser LAN HTTP exception')
        del lines[3]
    if len(lines) != 6 or [line[0] for line in lines] != ['maxconn','timeouts','auth','allow','deny','proxy']:
        raise ValueError('unsupported foreground CONNECT proxy configuration')
    maximum, timeouts, auth, allow, deny, listener = lines
    if (len(maximum) != 2 or not maximum[1].isdecimal() or not 1 <= int(maximum[1]) <= 65535
            # The rendered policy contract supplies all ten 3proxy timeout
            # fields.  Accepting the older eight-field shape caused every
            # browser proxy to fail closed before Chromium could start.
            or len(timeouts) != 11 or any(not value.isdecimal() or not 1 <= int(value) <= 86400 for value in timeouts[1:])
            or auth != ['auth','iponly'] or deny != ['deny','*']
            or len(allow) != 6 or allow[:4] != ['allow','*','127.0.0.1','*'] or allow[-1] != 'HTTP_CONNECT'
            or listener != ['proxy','-4','-a','-i127.0.0.1','-p'+str(port)]):
        raise ValueError('invalid CONNECT proxy policy or listener mismatch with session.json')
    ranges = allow[4].split(',')
    if not 1 <= len(ranges) <= 64:
        raise ValueError('invalid CONNECT destination port list')
    for item in ranges:
        if re.fullmatch(r'[0-9]{1,5}(?:-[0-9]{1,5})?', item) is None:
            raise ValueError('invalid CONNECT destination port range')
        values = [int(value) for value in item.split('-')]
        if not 1 <= values[0] <= values[-1] <= 65535:
            raise ValueError('invalid CONNECT destination port range')


def qbittorrent_proxy_config(data: bytes, port: int) -> bytes:
    """Pin the one native listener field to this launch's validated snapshot."""
    section, found, result = '', 0, []
    for line in data.decode('utf-8').splitlines(keepends=True):
        stripped = line.strip()
        if stripped.startswith('[') and stripped.endswith(']'):
            section = stripped
        if section == '[Network]' and line.partition('=')[0].strip() == 'Proxy\\Port':
            line = 'Proxy\\Port=' + str(port) + '\n'
            found += 1
        result.append(line)
    if found != 1 or type(port) is not int or not 1024 <= port <= 65535:
        raise ValueError('invalid qBittorrent native proxy listener field')
    return ''.join(result).encode('utf-8')


def copy_privacy_config(port):
    # The fresh private HOME keeps the native policy and this session's port.
    source = "__INSTALLER_PATH_DIR_ETC__/qbittorrent/qBittorrent.conf.d/20-managed-privacy.conf"
    payload = qbittorrent_proxy_config(read_policy(source, maximum_bytes=1024 * 1024), port)
    target = Path("__INSTALLER_PATH_DIR_HOME__/user/.config/qBittorrent/qBittorrent.conf")
    target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
    fd = os.open(target, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as handle:
        handle.write(payload)


def seed_vivaldi_search_caches():
    # Preserve the vendor signatures and any cache Vivaldi has already updated.
    # This runs inside either sandbox, so disposable profiles stay disposable.
    directory = Path(os.environ["HOME"]) / ".config/vivaldi"
    if not directory.is_absolute() or directory.resolve() != directory:
        raise ValueError("Vivaldi cache directory must have no symlink parents")
    directory.mkdir(mode=0o700, parents=True, exist_ok=True)
    info = directory.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid()
            or info.st_mode & 0o077):
        raise ValueError("Vivaldi cache directory must be private and user-owned")
    for leaf in ("search_engines.json", "search_engines_prompt.json"):
        target = directory / leaf
        try:
            info = target.lstat()
        except FileNotFoundError:
            data = read_policy(f"__INSTALLER_PATH_DIR_ETC__/vivaldi/search-engines/{leaf}.signed", 1024 * 1024)
            descriptor, temporary = tempfile.mkstemp(prefix=".search-engines-", dir=directory)
            try:
                with os.fdopen(descriptor, "wb") as handle:
                    handle.write(data)
                    handle.flush()
                    os.fsync(handle.fileno())
                try:
                    # Atomic publication without replacing a concurrent vendor
                    # update or another launcher's completed initialization.
                    os.link(temporary, target, follow_symlinks=False)
                except FileExistsError:
                    pass
            finally:
                os.unlink(temporary)
            info = target.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
                or info.st_nlink != 1 or info.st_mode & 0o022):
            raise ValueError("unsafe Vivaldi search cache")


def stop(process, signum):
    if process is None or process.poll() is not None:
        return
    try:
        process.send_signal(signum)
    except ProcessLookupError:
        return
    try:
        process.wait(timeout=10)
    except subprocess.TimeoutExpired:
        process.kill()
        process.wait(timeout=5)


def poll_ready(poller, timeout=None):
    """Wait for kernel events without select's FD_SETSIZE restriction."""
    events = poller.poll() if timeout is None else poller.poll(timeout)
    if any(flags & select.POLLNVAL for _, flags in events):
        raise RuntimeError("managed session lost an owned descriptor")
    return {descriptor for descriptor, _ in events}


def wait_for_session(proxy: subprocess.Popen, payload: subprocess.Popen) -> int:
    """Wake on either child's exit without a periodic polling loop."""
    with ExitStack() as resources:
        poller = select.poll()
        for process in (proxy, payload):
            descriptor = os.pidfd_open(process.pid)
            resources.callback(os.close, descriptor)
            poller.register(descriptor, select.POLLIN)
        poll_ready(poller)
        payload_status = payload.poll()
        if payload_status is not None:
            return payload_status
        proxy_status = proxy.poll()
        raise RuntimeError(f"CONNECT proxy exited during the application session (status {proxy_status})")


def peer_port_policy() -> tuple[int, ...]:
    policy = json.loads(read_policy("__INSTALLER_PATH_DIR_ETC__/app-veth.json"))
    apps = policy.get("apps") if isinstance(policy, dict) else None
    app = apps.get("qbittorrent") if isinstance(apps, dict) else None
    value = app.get("peer_port") if isinstance(app, dict) else None
    if type(value) is int and 1024 <= value <= 65535:
        return (value,)
    if (isinstance(value, dict) and set(value) == {"ethernet", "wifi"}
            and all(type(port) is int and 1024 <= port <= 65535 for port in value.values())
            and value["ethernet"] != value["wifi"]):
        return (value["ethernet"], value["wifi"])
    raise ValueError("invalid immutable qBittorrent peer-port policy")


def receive_peer_port(channel, allowed, *, current=None):
    # Coalesce a bounded burst; only the inherited controller FD is used.
    selected = current
    for _ in range(64):
        try:
            message, ancillary, flags, _address = channel.recvmsg(6)
        except BlockingIOError:
            break
        if (not message or ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                or not 4 <= len(message) <= 5 or not message.isdigit() or message[:1] == b"0"
                or int(message) not in allowed):
            raise ValueError("invalid or closed qBittorrent peer-port controller")
        selected = int(message)
    if selected is None:
        raise ValueError("qBittorrent peer-port controller has no initial selection")
    return selected


def restore_native_config(port):
    data = qbittorrent_proxy_config(read_policy("__INSTALLER_PATH_DIR_ETC__/qbittorrent/qBittorrent.conf.d/10-security.conf", 1024 * 1024), port)
    target = Path("__INSTALLER_PATH_DIR_HOME__/user/.config/qBittorrent/qBittorrent.conf")
    if target.parent.resolve() != target.parent:
        raise ValueError("qBittorrent configuration has symlink parents")
    for directory in (target.parent, target.parent.parent):
        info = directory.lstat()
        if not stat.S_ISDIR(info.st_mode) or info.st_uid != os.getuid() or info.st_mode & 0o077:
            raise ValueError("qBittorrent configuration directory is not private")
    info = target.lstat()
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != os.getuid()
            or info.st_nlink != 1 or info.st_mode & 0o077):
        raise ValueError("unsafe qBittorrent runtime configuration")
    descriptor, temporary = tempfile.mkstemp(prefix=".peer-port-", dir=target.parent)
    try:
        with os.fdopen(descriptor, "wb") as handle:
            handle.write(data)
            os.fchmod(handle.fileno(), 0o600)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(temporary, target)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def run_peer_payload(proxy, arguments, channel, proxy_port):
    allowed = peer_port_policy()
    payload = None
    first_arguments = arguments[1:]
    try:
        # Keep the proxy identity and controller registration for the entire
        # session. Only the changing payload pidfd needs to be replaced.
        with ExitStack() as session_resources:
            proxy_fd = os.pidfd_open(proxy.pid)
            session_resources.callback(os.close, proxy_fd)
            channel_fd = channel.fileno()
            poller = select.poll()
            poller.register(proxy_fd, select.POLLIN)
            poller.register(channel_fd, select.POLLIN)
            ready = poll_ready(poller, 2000)
            if proxy_fd in ready:
                raise RuntimeError("CONNECT proxy exited before initial peer-port selection")
            if channel_fd not in ready:
                raise RuntimeError("qBittorrent initial peer-port selection timed out")
            active_port = receive_peer_port(channel, allowed)
            while True:
                payload = subprocess.Popen([arguments[0], f"--torrenting-port={active_port}", *first_arguments],
                                           stdin=subprocess.DEVNULL)
                first_arguments = []  # Restored torrents come from the saved profile.
                with ExitStack() as resources:
                    payload_fd = os.pidfd_open(payload.pid)
                    resources.callback(os.close, payload_fd)
                    poller.register(payload_fd, select.POLLIN)
                    resources.callback(poller.unregister, payload_fd)
                    while True:
                        ready = poll_ready(poller)
                        # User close wins over simultaneous controller events.
                        if payload_fd in ready:
                            return payload.wait()
                        if proxy_fd in ready:
                            raise RuntimeError("CONNECT proxy exited during the qBittorrent session")
                        if channel_fd not in ready:
                            continue
                        selected = receive_peer_port(channel, allowed, current=active_port)
                        if selected == active_port:
                            continue
                        print(f"qBittorrent saving state for peer-port change {active_port} -> {selected}", file=sys.stderr)
                        payload.send_signal(signal.SIGINT)
                        try:
                            status = payload.wait(timeout=15)
                        except subprocess.TimeoutExpired:
                            payload.kill()
                            payload.wait(timeout=5)
                            raise RuntimeError("qBittorrent did not save and close in time; automatic restart refused") from None
                        if status != 0:
                            raise RuntimeError("qBittorrent did not close cleanly; automatic restart refused")
                        if proxy.poll() is not None:
                            raise RuntimeError("CONNECT proxy exited during the peer-port change")
                        active_port = receive_peer_port(channel, allowed, current=selected)
                        restore_native_config(proxy_port)
                        break
    finally:
        stop(payload, signal.SIGINT)


def main(native=False):
    # The reference lifecycle remains available to isolated parity fixtures.
    arguments = sys.argv[1:]
    commands = {
        "chromium": "__INSTALLER_PATH_DIR_USR__/bin/chromium",
        "microsoft-edge": "__INSTALLER_PATH_DIR_USR__/bin/microsoft-edge-stable",
        "vivaldi": "__INSTALLER_PATH_DIR_USR__/bin/vivaldi-stable",
        "mullvad-browser": "__INSTALLER_PATH_DIR_USR__/bin/mullvad-browser",
        "qbittorrent": "__INSTALLER_PATH_DIR_USR__/bin/qbittorrent",
    }
    if not arguments or arguments[0] not in commands:
        raise ValueError("unknown managed proxy application")
    app = arguments.pop(0)
    privacy = arguments[:1] == ["--privacy"]
    if privacy:
        arguments = arguments[1:]
    offline = arguments[:1] == ["--offline"]
    if offline:
        arguments = arguments[1:]
    peer_descriptor = None
    if arguments and arguments[0].startswith("--peer-port-fd="):
        value = arguments.pop(0).split("=", 1)[1]
        if (app != "qbittorrent" or privacy or offline or not value.isascii() or not value.isdigit()
                or len(value) > 7 or not 3 <= int(value) <= 1048576):
            raise ValueError("invalid qBittorrent peer-port controller descriptor")
        peer_descriptor = int(value)
    if os.geteuid() == 0 or not arguments or arguments[0] != commands[app]:
        raise ValueError("managed proxy session requires an unprivileged managed payload")
    if app == "qbittorrent" and any(argument.partition("=")[0] in {"--profile", "--configuration"}
           for argument in arguments[1:]):
        raise ValueError("managed qBittorrent forbids profile overrides")
    if peer_descriptor is not None and any(argument.partition("=")[0] == "--torrenting-port"
                                          for argument in arguments[1:]):
        raise ValueError("managed qBittorrent forbids peer-port overrides")
    if privacy:
        if app != "qbittorrent":
            raise ValueError("privacy configuration copy is specific to qBittorrent")
    if app == "vivaldi":
        seed_vivaldi_search_caches()
    settings = json.loads(read_policy("__INSTALLER_PATH_DIR_ETC__/labwc/3proxy/session.json"))
    if type(settings) is not dict or set(settings) != {"web_browser_port", "qbittorrent_port"} or any(
            type(port) is not int or not 1024 <= port <= 65535 for port in settings.values()):
        raise ValueError("invalid proxy listener configuration")
    port = settings["qbittorrent_port" if app == "qbittorrent" else "web_browser_port"]
    proxy_config = "__INSTALLER_PATH_DIR_ETC__/labwc/3proxy/" + app + ".conf"
    validate_proxy_config(read_policy(proxy_config), port, app != 'qbittorrent')
    if app == 'qbittorrent':
        if privacy:
            copy_privacy_config(port)
        else:
            restore_native_config(port)
    if native:
        # The new process keeps the same PID and sandbox label. Block service
        # stop signals across the exec handoff; the native signalfd owns them.
        mode = ("privacy-" if privacy else "") + ("offline" if offline else "online")
        supervisor = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-proxy-supervisor"
        previous = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
        try:
            os.execv(supervisor, [supervisor, app, mode, str(peer_descriptor or 0), *arguments])
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
        raise RuntimeError("native proxy supervisor exec did not complete")
    proxy = payload = None

    def interrupted(signum, frame):
        raise SystemExit(128 + signum)

    for signum in STOP_SIGNALS:
        signal.signal(signum, interrupted)
    try:
        # Offline callers keep Bubblewrap's unshared network namespace without
        # a broker lease. There is no route or reachable CONNECT proxy.
        if offline:
            payload = subprocess.Popen(arguments, stdin=subprocess.DEVNULL)
            return payload.wait()
        # No daemonization: both children remain in the existing transient unit
        # and bubblewrap namespaces. A failed proxy never falls back to HTTP.
        # The proxy inherits blocked service-stop signals, keeping CONNECT
        # connections alive while the application closes. Restore our own mask
        # only after recording the child so a pending signal cannot orphan it.
        previous_mask = signal.pthread_sigmask(signal.SIG_BLOCK, STOP_SIGNALS)
        try:
            proxy = subprocess.Popen(
                ["__INSTALLER_PATH_DIR_USR__/bin/3proxy", proxy_config],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
                stderr=subprocess.DEVNULL,
            )
        finally:
            signal.pthread_sigmask(signal.SIG_SETMASK, previous_mask)
        deadline = time.monotonic() + 10
        while True:
            proxy_status = proxy.poll()
            if proxy_status is not None:
                raise RuntimeError(f"CONNECT proxy exited before readiness (status {proxy_status})")
            try:
                with socket.create_connection((PROXY_ADDRESS, port), timeout=0.2):
                    break
            except OSError:
                if time.monotonic() >= deadline:
                    raise RuntimeError("CONNECT proxy readiness timed out") from None
                time.sleep(0.1)
        if peer_descriptor is not None:
            with socket.socket(fileno=peer_descriptor) as channel:
                if channel.family != socket.AF_UNIX or channel.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET:
                    raise ValueError("qBittorrent peer controller requires a private Unix seqpacket socket")
                os.set_inheritable(peer_descriptor, False)
                channel.setblocking(False)
                return run_peer_payload(proxy, arguments, channel, port)
        payload = subprocess.Popen(arguments, stdin=subprocess.DEVNULL)
        return wait_for_session(proxy, payload)
    finally:
        for signum in STOP_SIGNALS:
            signal.signal(signum, signal.SIG_IGN)
        try:
            stop(payload, signal.SIGINT)
        finally:
            # The foreground proxy has no persistent state or request logs.
            # Explicit kill bypasses its inherited blocked stop signals.
            stop(proxy, signal.SIGKILL)


if __name__ == "__main__":
    try:
        # main's finally blocks finish payload/proxy cleanup first. Preserve
        # raw Popen statuses internally; never wrap -SIGKILL into exit 247.
        if sys.argv[1:] == ["--restore-native-config"]:
            if os.getuid() == 0 or os.getuid() != os.geteuid():
                raise ValueError("configuration restoration requires the unprivileged payload identity")
            settings = json.loads(read_policy("__INSTALLER_PATH_DIR_ETC__/labwc/3proxy/session.json"))
            if type(settings) is not dict or set(settings) != {"web_browser_port", "qbittorrent_port"} or any(
                    type(port) is not int or not 1024 <= port <= 65535 for port in settings.values()):
                raise ValueError("invalid proxy listener configuration")
            port = settings["qbittorrent_port"]
            validate_proxy_config(read_policy("__INSTALLER_PATH_DIR_ETC__/labwc/3proxy/qbittorrent.conf"), port)
            restore_native_config(port)
            raise SystemExit(0)
        status = main(native=True)
        if status < 0:
            print(f"managed proxy exit_kind=signal signal={-status}", file=sys.stderr)
            status = 128 - status
        raise SystemExit(status)
    except (OSError, ValueError, RuntimeError) as exc:
        print(f"managed proxy session failed: {exc}", file=sys.stderr)
        raise SystemExit(1)
    except subprocess.TimeoutExpired:
        # Popen's timeout repr includes argv; torrent URIs can carry passkeys.
        print("managed proxy session process cleanup timed out", file=sys.stderr)
        raise SystemExit(1)
