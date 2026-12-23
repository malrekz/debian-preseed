"""Unprivileged, lifetime-bound client for the managed kernel network service."""

from __future__ import annotations

import array
import errno
import ipaddress
import json
import math
import os
from pathlib import Path
import pwd
import re
import select
import socket
import stat
import struct
import subprocess
import time

from .events import emit
from .integrity import IntegrityError, require_managed_module, system_owner

SOCKET_PATH = "__INSTALLER_PATH_DIR_RUN__/app-veth/control.sock"
NATIVE_LEASE_WORKER = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-veth-acquire"
STUB_RESOLVER_PATH = "__INSTALLER_PATH_DIR_RUN__/systemd/resolve/stub-resolv.conf"
CODEX_SOCKET_ROOT = Path("__INSTALLER_PATH_DIR_DATA__/codex/sockets")
CODEX_SOCKET_NAMES = (
    "app-server-backend.sock",
    "app-server-control.sock",
    "codex-mcp.sock",
)
CODEX_SOCKET_DAEMON_ROOT = Path("__INSTALLER_PATH_DIR_TMP__")
CODEX_SOCKET_DAEMON_NAME = re.compile(r"codex-daemon-[0-9]+")
LEASE_RETRY_SECONDS = 5
LEASE_SETUP_TIMEOUT_SECONDS = 15


def _lease_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("network lease handshake timed out")
    return remaining


def _configuration() -> dict:
    # Load lazily so Podman's installer-time adapter probe needs only its
    # minimal client package, before the security stage publishes this policy.
    owner = system_owner()
    try:
        require_managed_module(Path(__file__).parent.parent / "app_veth_policy.py", owner=owner)
        from app_veth_policy import read_configuration
        return read_configuration(owner_uid=owner[0])
    except (OSError, ValueError) as exc:
        raise IntegrityError(f"managed application network policy is unavailable or invalid: {exc}") from exc


def configured_network_policy(app: str) -> dict | None:
    return _configuration()["apps"].get(app)


def network_enabled(app: str) -> bool:
    policy = configured_network_policy(app)
    return policy is not None and policy["network"]


def configured_executable_application(executable: str) -> str | None:
    executable = os.path.realpath(executable)
    matches = [name for name, policy in _configuration()["apps"].items()
               if any(executable == os.path.realpath(path) for path in policy["executables"])]
    if len(matches) > 1:
        raise ValueError("executable matches more than one application network policy")
    return matches[0] if matches else None


def poll_readable(readers, timeout: float | None = None) -> set[int]:
    """Wait for readiness, hangup or error without the select FD_SETSIZE cap."""
    poller = select.poll()
    for reader in readers:
        poller.register(reader, select.POLLIN | select.POLLHUP | select.POLLERR)
    milliseconds = None if timeout is None else math.ceil(max(0.0, timeout) * 1000)
    ready = set()
    for descriptor, events in poller.poll(milliseconds):
        if events & select.POLLNVAL:
            raise OSError(errno.EBADF, "managed readiness descriptor is invalid")
        if events:
            ready.add(descriptor)
    return ready


def pin_sandbox_init(pid: int) -> int:
    """Pin only the init of a separate PID namespace, never a host process."""
    pidfd = os.pidfd_open(pid)
    namespace_fd = None
    try:
        namespace_fd = os.open(f"__INSTALLER_PATH_DIR_PROC__/{pid}/ns/pid", os.O_RDONLY | os.O_CLOEXEC)
        namespace = os.fstat(namespace_fd)
        current = os.stat("__INSTALLER_PATH_DIR_PROC__/self/ns/pid")
        if (namespace.st_dev, namespace.st_ino) == (current.st_dev, current.st_ino):
            raise ValueError("Bubblewrap did not create a separate PID namespace")
        with open(f"__INSTALLER_PATH_DIR_PROC__/{pid}/status", "rb") as source:
            status = source.read(65537)
        if len(status) > 65536:
            raise ValueError("oversized Bubblewrap process status")
        identities = [line.split()[1:] for line in status.splitlines() if line.startswith(b"NSpid:")]
        if len(identities) != 1 or len(identities[0]) < 2 or identities[0][-1] != b"1":
            raise ValueError("Bubblewrap child is not its private PID namespace init")
        if poll_readable((pidfd,), 0):
            raise ValueError("Bubblewrap PID namespace init has already exited")
        return pidfd
    except BaseException:
        os.close(pidfd)
        raise
    finally:
        if namespace_fd is not None:
            os.close(namespace_fd)


def resolver_configuration(dns_address: str | None = None) -> str:
    """Keep host search domains while directing every query to the local cache.

    Only search suffixes are imported. Nameservers and resolver options cannot
    redirect queries away from the broker's local cache. Cache misses go
    directly to Stubby's configured DoT/DNSSEC upstreams, independent of
    systemd-resolved's host and VPN DNS policy.
    """
    if dns_address is None:
        dns_address = _configuration()["network"]["dns_address"]
    # The native snapshot may supply the DNS address without rereading policy.
    dns_address = str(ipaddress.IPv4Address(dns_address))
    resolver = f"nameserver {dns_address}\noptions timeout:2 attempts:3\n"
    try:
        fd = os.open(STUB_RESOLVER_PATH, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    except FileNotFoundError:
        return resolver
    try:
        metadata = os.fstat(fd)
        parent_metadata = Path(STUB_RESOLVER_PATH).parent.lstat()
        if (not stat.S_ISREG(metadata.st_mode) or metadata.st_nlink != 1
                or not stat.S_ISDIR(parent_metadata.st_mode)
                or parent_metadata.st_mode & 0o022
                or (metadata.st_uid, metadata.st_gid)
                   != (parent_metadata.st_uid, parent_metadata.st_gid)
                or metadata.st_mode & 0o022 or metadata.st_size > 65536):
            raise ValueError("unsafe systemd-resolved search-domain file")
        with os.fdopen(fd, "rb", closefd=False) as source:
            raw = source.read(65537)
        if len(raw) > 65536:
            raise ValueError("oversized systemd-resolved search-domain file")
        domains = []
        for line in raw.decode("utf-8").splitlines():
            words = line.split("#", 1)[0].split()
            if not words or words[0] != "search":
                continue
            domains = ["." if word == "." else word.encode("idna").decode("ascii") for word in words[1:]]
            if len(domains) > 32:
                raise ValueError("too many systemd-resolved search domains")
            for domain in domains:
                if domain == ".":
                    continue  # resolved emits the DNS root for an empty search list.
                labels = (domain[:-1] if domain.endswith(".") else domain).split(".")
                if (len(domain) > 254 or any(re.fullmatch(
                        r"[A-Za-z0-9_](?:[A-Za-z0-9_-]{0,61}[A-Za-z0-9_])?", label) is None
                        for label in labels)):
                    raise ValueError("invalid systemd-resolved search domain")
        suffixes = "search " + " ".join(domains) + "\n" if domains else ""
        return resolver + suffixes
    finally:
        os.close(fd)


def control_socket_owner() -> int:
    """Authenticate host-root ownership even inside Podman's user namespace."""
    owner = system_owner()
    for path, kind, mode in (
            (Path("__INSTALLER_PATH_DIR_RUN__"), stat.S_ISDIR, None),
            (Path("__INSTALLER_PATH_DIR_RUN__/app-veth"), stat.S_ISDIR, 0o755),
            (Path(SOCKET_PATH), stat.S_ISSOCK, 0o666)):
        metadata = path.lstat()
        if (not kind(metadata.st_mode) or (metadata.st_uid, metadata.st_gid) != owner
                or (mode is None and metadata.st_mode & 0o022)
                or (mode is not None and stat.S_IMODE(metadata.st_mode) != mode)):
            raise ValueError("unsafe managed network service endpoint")
    return owner[0]


def podman_socket_arguments() -> list[str]:
    """Export the existing trusted operator API into a sandbox's private /run."""
    if not Path("__INSTALLER_PATH_DIR_ETC__/podman-devops/client.conf").exists():
        return []
    directory = Path("__INSTALLER_PATH_DIR_RUN__/podman-devops")
    try:
        account = pwd.getpwnam("devops")
        parent = directory.lstat()
    except (KeyError, FileNotFoundError):
        emit("optional_podman_api_unavailable", level="warning", cause="runtime-absent")
        return []
    if (not stat.S_ISDIR(parent.st_mode) or parent.st_uid != account.pw_uid
            or stat.S_IMODE(parent.st_mode) != 0o710):
        raise ValueError("unsafe managed Podman runtime directory")
    path = directory / "podman.sock"
    try:
        info = path.lstat()
    except FileNotFoundError:
        emit("optional_podman_api_unavailable", level="warning", cause="socket-absent")
        return []
    if (not stat.S_ISSOCK(info.st_mode) or info.st_uid != account.pw_uid
            or info.st_gid != account.pw_gid or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != 0o660):
        raise ValueError("unsafe managed Podman API socket")
    return ["--dir", str(directory), "--bind", str(path), str(path)]


def codex_socket_arguments() -> list[str]:
    """Bind the managed Codex control/MCP endpoints into a private bwrap root.

    The app-server backend is commonly a symlink into a per-UID directory below
    /tmp. Bind that exact directory because the sandboxes replace /tmp with a
    private tmpfs; binding only the symlink would leave the endpoint dangling.
    Missing endpoints are optional during startup and are left absent. Any
    endpoint that does exist must be a private, same-UID Unix socket.
    """
    root = CODEX_SOCKET_ROOT
    try:
        metadata = root.lstat()
    except FileNotFoundError:
        return []
    except OSError as exc:
        raise ValueError(f"cannot inspect managed Codex socket directory: {exc}") from exc
    if (stat.S_ISLNK(metadata.st_mode) or not stat.S_ISDIR(metadata.st_mode)
            or metadata.st_uid != os.getuid() or stat.S_IMODE(metadata.st_mode) != 0o700):
        raise ValueError("managed Codex socket directory has unsafe ownership or mode")

    arguments: list[str] = []
    daemon_directories: set[Path] = set()
    for name in CODEX_SOCKET_NAMES:
        path = root / name
        try:
            entry = path.lstat()
        except FileNotFoundError:
            continue
        except OSError as exc:
            raise ValueError(f"cannot inspect managed Codex socket: {path}: {exc}") from exc

        source = path
        if stat.S_ISLNK(entry.st_mode):
            if name != "app-server-backend.sock":
                raise ValueError(f"managed Codex socket must not be a symlink: {path}")
            resolved = Path(os.path.realpath(path))
            daemon_directory = resolved.parent
            expected_root = CODEX_SOCKET_DAEMON_ROOT
            if (daemon_directory.parent != expected_root
                    or CODEX_SOCKET_DAEMON_NAME.fullmatch(daemon_directory.name) is None):
                raise ValueError(f"managed Codex backend socket escapes its per-UID runtime: {path}")
            try:
                entry = resolved.lstat()
            except FileNotFoundError:
                continue
            except OSError as exc:
                raise ValueError(f"cannot inspect managed Codex backend socket: {resolved}: {exc}") from exc
            if (stat.S_ISLNK(entry.st_mode) or not stat.S_ISSOCK(entry.st_mode)
                    or entry.st_uid != os.getuid() or entry.st_nlink != 1
                    or stat.S_IMODE(entry.st_mode) & 0o077):
                raise ValueError(f"managed Codex backend socket has unsafe metadata: {resolved}")
            directory_metadata = daemon_directory.lstat()
            if (stat.S_ISLNK(directory_metadata.st_mode) or not stat.S_ISDIR(directory_metadata.st_mode)
                    or directory_metadata.st_uid != os.getuid()
                    or stat.S_IMODE(directory_metadata.st_mode) != 0o700):
                raise ValueError(f"managed Codex backend runtime directory has unsafe metadata: {daemon_directory}")
            daemon_directories.add(daemon_directory)
            continue

        if (not stat.S_ISSOCK(entry.st_mode) or entry.st_uid != os.getuid()
                or entry.st_nlink != 1 or stat.S_IMODE(entry.st_mode) & 0o077):
            raise ValueError(f"managed Codex socket has unsafe metadata: {path}")
        arguments.extend(("--bind", str(source), str(path)))

    for directory in sorted(daemon_directories):
        arguments.extend(("--bind", str(directory), str(directory)))
    return arguments


def _unique_json_object(pairs):
    result = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate network response key")
        result[key] = value
    return result


def _invalid_json_constant(_value):
    raise ValueError("nonfinite network response number")


def _decode_broker_packet(packet: bytes):
    # The wire contract is UTF-8 JSON, not UTF-16/32 or last-key-wins.
    try:
        return json.loads(packet.decode("utf-8"), object_pairs_hook=_unique_json_object,
                          parse_constant=_invalid_json_constant)
    except (UnicodeError, RecursionError, ValueError) as exc:
        raise ValueError("invalid network service response") from exc


def _lease_readable(channel: socket.socket) -> bool:
    # poll supports valid descriptors beyond select's FD_SETSIZE. A closed
    # peer or socket error also needs to reach recvmsg for lease recovery.
    return bool(poll_readable((channel,), 0))


class Lease:
    """The control socket is owned by the supervisor, never the application."""

    def __init__(self, namespace_fd: int, app: str, *, address: str | None = None):
        # Connection, request, reply and policy validation share one budget,
        # including reconnects performed while supervising a running payload.
        deadline = time.monotonic() + LEASE_SETUP_TIMEOUT_SECONDS
        self.namespace_fd = None
        self.app = app
        self.retry_at = None
        self.socket = socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
        try:
            expected_uid = control_socket_owner()
            self.socket.settimeout(_lease_timeout(deadline))
            self.socket.connect(SOCKET_PATH)
            _pid, uid, _gid = struct.unpack("3i", self.socket.getsockopt(
                socket.SOL_SOCKET, socket.SO_PEERCRED, struct.calcsize("3i")))
            if uid != expected_uid:
                raise ValueError("network service is not owned by root")
            request = {"app": app}
            if address is not None:
                request["address"] = address
            request = json.dumps(request, separators=(",", ":")).encode("ascii")
            self.socket.settimeout(_lease_timeout(deadline))
            self.socket.sendmsg([request], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                            array.array("i", [namespace_fd]))])
            self.socket.settimeout(_lease_timeout(deadline))
            response, ancillary, flags, _address = self.socket.recvmsg(4096)
            if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise ValueError("oversized network readiness response")
            if not response:
                raise ValueError("network service closed the request before readiness; see managed network log")
            result = _decode_broker_packet(response)
            if not isinstance(result, dict) or result.get("ready") is not True:
                if (isinstance(result, dict) and result.get("ready") is False
                        and isinstance(result.get("error"), str)
                        and isinstance(result.get("correlation_id"), str)
                        and re.fullmatch(r"[0-9a-f]{32}", result["correlation_id"])):
                    detail = " ".join(result["error"].split())[:512]
                    raise ValueError(f"network service rejected request: {detail} "
                                     f"(correlation {result['correlation_id']})")
                raise ValueError("kernel network setup failed; see managed network log")
            for field in ("address", "gateway", "interface"):
                if not isinstance(result.get(field), str):
                    raise ValueError(f"invalid network readiness field: {field}")
            self.address = str(ipaddress.IPv4Address(result["address"]))
            self.gateway = str(ipaddress.IPv4Address(result["gateway"]))
            self.interface = result["interface"]
            conf = _configuration()
            # _configuration authenticates the policy module before importing
            # it. Both endpoints derive the interface from the same contract.
            from app_veth_policy import namespace_interface
            policy = conf["apps"].get(app)
            if (policy is None or policy["network"] is not True
                    or self.interface != namespace_interface(conf["network"], app)
                    or self.address not in policy["addresses"]
                    or self.gateway != str(ipaddress.IPv4Address(self.address) - 1)):
                raise ValueError("invalid private interface")
            self.peer_port = result.get("peer_port")
            if self.peer_port is not None and (type(self.peer_port) is not int or not 1024 <= self.peer_port <= 65535):
                raise ValueError("invalid private peer forwarding port")
            self.peer_port_policy = policy["peer_port"]
            if (self.peer_port not in self.peer_port_policy.values() if isinstance(self.peer_port_policy, dict)
                    else self.peer_port != self.peer_port_policy):
                raise ValueError("private peer forwarding port differs from managed policy")
            _lease_timeout(deadline)
            self.socket.setblocking(False)
        except BaseException:
            self.socket.close()
            raise

    @classmethod
    def for_namespace(cls, namespace_fd: int, app: str) -> Lease:
        """Retain the caller's exact namespace for authenticated reconnection."""
        fd = os.dup(namespace_fd)
        try:
            lease = cls(fd, app)
            lease.namespace_fd = fd
            return lease
        except BaseException:
            os.close(fd)
            raise

    @classmethod
    def for_pid(cls, pid: int, app: str) -> Lease:
        # The caller pins its blocked child with a pidfd before opening this FD.
        fd = os.open(f"__INSTALLER_PATH_DIR_PROC__/{pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        try:
            return cls.for_namespace(fd, app)
        finally:
            os.close(fd)

    def check(self) -> None:
        # Startup remains strict: no application executes before the broker
        # has installed and acknowledged its private network policy.
        if self.socket is None:
            raise RuntimeError("kernel network lease is unavailable")
        if _lease_readable(self.socket) and not self._consume_updates():
            raise RuntimeError("kernel network lease ended before payload readiness")

    def _consume_updates(self) -> bool:
        """Read bounded port events; EOF still follows the broker-retry path."""
        for _ in range(64):
            try:
                data, ancillary, flags, _address = self.socket.recvmsg(4096)
            except BlockingIOError:
                return True
            if ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise ValueError("invalid peer port notification framing")
            if not data:
                return False
            update = _decode_broker_packet(data)
            if (not isinstance(update, dict) or set(update) != {"peer_port"}
                    or not isinstance(self.peer_port_policy, dict)
                    or type(update["peer_port"]) is not int
                    or update["peer_port"] not in self.peer_port_policy.values()):
                raise ValueError("peer port notification differs from managed policy")
            self.peer_port = update["peer_port"]
        return True

    def maintain(self) -> None:
        """Keep a running application alive while its broker is unavailable."""
        if self.socket is not None:
            if not _lease_readable(self.socket):
                return
            if self._consume_updates():
                return
            self.socket.close()
            self.socket = None
            self.retry_at = time.monotonic()
            emit("network_lease_paused", application=self.app)
        if self.namespace_fd is None:
            raise RuntimeError("network supervisor did not retain its namespace")
        if self.retry_at is not None and time.monotonic() < self.retry_at:
            return
        replacement = None
        try:
            # The same root-owner, socket credential, namespace ownership and
            # managed policy checks apply to every attachment. No host network
            # or direct proxy fallback is available while disconnected.
            replacement = type(self)(self.namespace_fd, self.app, address=self.address)
            if ((replacement.address, replacement.gateway, replacement.interface, replacement.peer_port_policy)
                    != (self.address, self.gateway, self.interface, self.peer_port_policy)):
                raise ValueError("reconnected network identity differs from the live application")
            self.peer_port = replacement.peer_port
            self.socket = replacement.socket
            replacement.socket = None
            self.retry_at = None
            emit("network_lease_restored", application=self.app)
        except (OSError, ValueError, RuntimeError) as exc:
            self.retry_at = time.monotonic() + LEASE_RETRY_SECONDS
            emit("network_lease_retry", level="warning", application=self.app,
                 cause=type(exc).__name__, retry_seconds=LEASE_RETRY_SECONDS)
        finally:
            if replacement is not None:
                replacement.close()

    def retry_timeout(self) -> float | None:
        return None if self.retry_at is None else max(0.0, self.retry_at - time.monotonic())

    def close(self) -> None:
        if self.socket is not None:
            self.socket.close()
            self.socket = None
        if self.namespace_fd is not None:
            os.close(self.namespace_fd)
            self.namespace_fd = None


def _native_worker_path() -> str:
    """Authenticate the fixed installed helper without fatal SystemExit on retry."""
    metadata = os.lstat(NATIVE_LEASE_WORKER)
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != system_owner()[0]
            or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o755
            or not os.access(NATIVE_LEASE_WORKER, os.X_OK)):
        raise IntegrityError("unsafe managed native lease worker")
    return NATIVE_LEASE_WORKER


def _receive_native_lease(channel: socket.socket, requested: str | None):
    """Adopt exactly one close-on-exec broker FD; close every right on rejection."""
    descriptor_size = array.array("i").itemsize
    packet, ancillary, flags, _ = channel.recvmsg(
        4096, socket.CMSG_SPACE(descriptor_size * 4), socket.MSG_CMSG_CLOEXEC)
    rights = []
    malformed = False
    try:
        # Even rejected packets may have delivered real descriptors. Inventory
        # all complete SCM_RIGHTS entries before checking framing or JSON.
        for level, kind, data in ancillary:
            if (level, kind) != (socket.SOL_SOCKET, socket.SCM_RIGHTS):
                malformed = True
                continue
            values = array.array("i")
            complete = len(data) - len(data) % descriptor_size
            values.frombytes(data[:complete])
            rights.extend(values)
            if complete != len(data):
                malformed = True
        if (malformed or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC)
                or len(ancillary) != 1 or len(rights) != 1 or not packet):
            raise ValueError("invalid native lease handoff; see managed network log")
        identity = _decode_broker_packet(packet)
        if (not isinstance(identity, dict)
                or set(identity) != {"address", "gateway", "interface", "peer_port", "ports"}):
            raise ValueError("invalid native lease identity")
        address = identity["address"]
        gateway = identity["gateway"]
        interface = identity["interface"]
        ports = identity["ports"]
        port = identity["peer_port"]
        if (type(address) is not str or str(ipaddress.IPv4Address(address)) != address
                or type(gateway) is not str or gateway != str(ipaddress.IPv4Address(address) - 1)
                or requested is not None and address != requested
                or type(interface) is not str or not re.fullmatch(r"[a-z][a-z0-9]{0,14}", interface)
                or type(ports) is not list or len(ports) > 2
                or any(type(value) is not int or not 1024 <= value <= 65535 for value in ports)
                or len(set(ports)) != len(ports)
                or ((type(port) is not int or port not in ports) if ports else port is not None)):
            raise ValueError("inconsistent native lease identity")
        peer_policy = None if not ports else ports[0] if len(ports) == 1 else dict(zip(("ethernet", "wifi"), ports))
        descriptor = rights[0]
        if os.get_inheritable(descriptor):
            raise ValueError("native lease descriptor is inheritable")
        adopted = socket.socket(fileno=descriptor)
        rights.clear()
        try:
            if (adopted.family != socket.AF_UNIX
                    or adopted.getsockopt(socket.SOL_SOCKET, socket.SO_TYPE) != socket.SOCK_SEQPACKET):
                raise ValueError("native lease descriptor is not a Unix seqpacket socket")
            adopted.getpeername()  # require a connected endpoint
            adopted.setblocking(False)
            return adopted, (address, gateway, interface, port, peer_policy)
        except BaseException:
            adopted.close()
            raise
    finally:
        for descriptor in rights:
            os.close(descriptor)


class _NativeLeaseCleanupError(RuntimeError):
    """The worker could not be retired; another attempt is unsafe."""


class _NativeLeaseAttempt:
    """One bounded worker transaction, driven by readiness rather than sleeps."""

    def __init__(self, namespace_fd: int, app: str, address: str | None):
        from .runtime import managed_subprocess_environment

        self.deadline = time.monotonic() + LEASE_SETUP_TIMEOUT_SECONDS
        self.requested = address
        self.process = None
        self.pidfd = None
        self.channel = None
        self.result = None
        helper = _native_worker_path()
        # The worker's ordinary protocol continues to reject compatibility
        # identities. Its distinct fixed-scope protocol has no payload exec.
        scope = (["--codex"] if app == "codex" else
                 ["--compatibility"] if app in {"discord", "zoom"} else [])
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
        self.channel = parent
        try:
            with child:
                self.process = subprocess.Popen(
                    [helper, *scope, app, address or "", str(namespace_fd), str(child.fileno())],
                    pass_fds=(namespace_fd, child.fileno()), cwd="/",
                    env=managed_subprocess_environment(),
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                self.pidfd = os.pidfd_open(self.process.pid)
            parent.setblocking(False)
        except BaseException:
            self.close()
            raise

    def readers(self):
        return [reader for reader in (self.channel, self.pidfd) if reader is not None]

    def remaining(self) -> float:
        return max(0.0, self.deadline - time.monotonic())

    def progress(self):
        """Return ownership only after the single FD handoff AND clean exit."""
        _lease_timeout(self.deadline)
        if self.channel is not None and poll_readable((self.channel,), 0):
            try:
                self.result = _receive_native_lease(self.channel, self.requested)
            except BlockingIOError:
                return None
            self.channel.close()
            self.channel = None
        status = self.process.poll()
        if status is None:
            return None
        if status != 0:
            raise ValueError("native network lease worker failed; see managed network log")
        if self.result is None:
            # The child may have completed between the nonblocking readiness
            # check and poll(). Its final packet must now be queued or EOF.
            self.result = _receive_native_lease(self.channel, self.requested)
            self.channel.close()
            self.channel = None
        _lease_timeout(self.deadline)
        result, self.result = self.result, None
        return result

    def close(self) -> None:
        try:
            if self.channel is not None:
                self.channel.close()
                self.channel = None
            if self.result is not None:
                self.result[0].close()
                self.result = None
        finally:
            try:
                if self.process is not None and self.process.poll() is None:
                    # Only this direct worker; it never spawns another child.
                    try:
                        self.process.kill()
                    except ProcessLookupError:
                        pass
                    self.process.wait(timeout=2)
            except (OSError, RuntimeError, subprocess.TimeoutExpired) as exc:
                raise _NativeLeaseCleanupError("native network lease worker did not stop") from exc
            finally:
                if self.pidfd is not None:
                    os.close(self.pidfd)
                    self.pidfd = None


class NativeLease(Lease):
    """Native managed or fixed compatibility acquisition; parent owns lifetime.

    Startup waits for authenticated readiness. Reconnection is asynchronous:
    the payload/proxy event loop watches the worker's private handoff and
    pidfd alongside its own descriptors. No interpreter acquisition fallback.
    """
    def __init__(self, namespace_fd: int, app: str, *, address: str | None = None):
        self.namespace_fd = None
        self.socket = None
        self.app = app
        self.retry_at = None
        self._attempt = None
        attempt = _NativeLeaseAttempt(namespace_fd, app, address)
        received = None
        try:
            try:
                while True:
                    result = attempt.progress()
                    if result is not None:
                        received, identity = result
                        break
                    poll_readable(attempt.readers(), attempt.remaining())
            finally:
                attempt.close()
            (self.address, self.gateway, self.interface,
             self.peer_port, self.peer_port_policy) = identity
            self.socket, received = received, None
        finally:
            if received is not None:
                received.close()

    def _close_attempt(self) -> None:
        attempt, self._attempt = self._attempt, None
        if attempt is not None:
            attempt.close()

    def maintain(self) -> None:
        if self.socket is not None:
            if not _lease_readable(self.socket) or self._consume_updates():
                return
            self.socket.close()
            self.socket = None
            self.retry_at = time.monotonic()
            emit("network_lease_paused", application=self.app)
        if self.namespace_fd is None:
            raise RuntimeError("network supervisor did not retain its namespace")
        received = None
        try:
            try:
                if self._attempt is None:
                    if self.retry_at is not None and time.monotonic() < self.retry_at:
                        return
                    self._attempt = _NativeLeaseAttempt(self.namespace_fd, self.app, self.address)
                    # Return to the payload/proxy wait immediately. Neither
                    # the handshake nor the worker exit may block supervision.
                    return
                result = self._attempt.progress()
                if result is None:
                    return
                received, identity = result
                address, gateway, interface, port, policy = identity
                if ((address, gateway, interface, policy) !=
                        (self.address, self.gateway, self.interface, self.peer_port_policy)):
                    raise ValueError("reconnected network identity differs from the live application")
            except _NativeLeaseCleanupError:
                raise
            except (OSError, ValueError, RuntimeError) as exc:
                # A failure to reap the worker is an infrastructure failure,
                # not another retry opportunity. Never accumulate workers.
                self._close_attempt()
                self.retry_at = time.monotonic() + LEASE_RETRY_SECONDS
                emit("network_lease_retry", level="warning", application=self.app,
                     cause=type(exc).__name__, retry_seconds=LEASE_RETRY_SECONDS)
                return
            self._close_attempt()
            self.peer_port = port
            self.socket, received = received, None
            self.retry_at = None
            emit("network_lease_restored", application=self.app)
        finally:
            if received is not None:
                received.close()

    def retry_timeout(self) -> float | None:
        return self._attempt.remaining() if self._attempt is not None else super().retry_timeout()

    def poll_readers(self):
        if self.socket is not None:
            return [self.socket]
        return self._attempt.readers() if self._attempt is not None else []

    def close(self) -> None:
        try:
            self._close_attempt()
        finally:
            super().close()


def lease_poll_readers(lease):
    # Legacy clients retain their original synchronous recovery semantics.
    if isinstance(lease, NativeLease):
        return lease.poll_readers()
    return [lease.socket] if lease.socket is not None else []
