"""Unprivileged, lifetime-bound client for the managed kernel network service."""

from __future__ import annotations

import array
import errno
import ipaddress
import json
import math
import os
from pathlib import Path
import re
import select
import socket
import stat
import subprocess
import time

from .events import emit
from .integrity import IntegrityError, system_owner

NATIVE_LEASE_WORKER = "__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-veth-acquire"
CODEX_SOCKET_ROOT = Path("__INSTALLER_PATH_DIR_DATA__/codex/sockets")
CODEX_SOCKET_NAMES = (
    "app-server-backend.sock",
    "app-server-control.sock",
    "codex-mcp.sock",
)
CODEX_SOCKET_DAEMON_ROOT = Path("__INSTALLER_PATH_DIR_TMP__")
CODEX_SOCKET_DAEMON_NAME = re.compile(r"codex-daemon-[0-9]+")
LEASE_SETUP_TIMEOUT_SECONDS = 15
_HEX64_RE = re.compile(r"[0-9a-f]{64}")


def render_resolver_config(dns: str, dns_mode: str, topology: str) -> bytes:
    """Render sealed resolv.conf bytes from a broker-issued MN2 service receipt."""
    if topology == "isolated" or dns_mode == "none" or dns == "-":
        return b"# Networking is disabled.\n"
    addresses = [part.strip() for part in dns.split(",") if part.strip()]
    if not addresses or len(addresses) > 2:
        raise ValueError("invalid managed DNS address list")
    lines: list[str] = []
    for raw in addresses:
        parsed = ipaddress.ip_address(raw)
        if str(parsed) != raw:
            raise ValueError("non-canonical managed DNS address")
        lines.append(f"nameserver {raw}\n")
    lines.append("options timeout:2 attempts:3\n")
    return "".join(lines).encode("ascii")


def _lease_timeout(deadline: float) -> float:
    remaining = deadline - time.monotonic()
    if remaining <= 0:
        raise TimeoutError("network lease handshake timed out")
    return remaining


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


def _native_worker_path() -> str:
    """Authenticate the fixed installed helper without fatal SystemExit on retry."""
    metadata = os.lstat(NATIVE_LEASE_WORKER)
    if (not stat.S_ISREG(metadata.st_mode) or metadata.st_uid != system_owner()[0]
            or metadata.st_nlink != 1 or stat.S_IMODE(metadata.st_mode) != 0o755
            or not os.access(NATIVE_LEASE_WORKER, os.X_OK)):
        raise IntegrityError("unsafe managed native lease worker")
    return NATIVE_LEASE_WORKER


def _receive_native_lease(channel: socket.socket):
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
        receipt = _decode_broker_packet(packet)
        expected_keys = {"version", "generation", "policyRevision", "topology", "dns", "dnsPort", "dnsMode"}
        if not isinstance(receipt, dict) or set(receipt) != expected_keys:
            raise ValueError("invalid native lease receipt")
        version = receipt["version"]
        generation = receipt["generation"]
        policy_revision = receipt["policyRevision"]
        topology = receipt["topology"]
        dns = receipt["dns"]
        dns_port = receipt["dnsPort"]
        dns_mode = receipt["dnsMode"]
        if (version != "mn2-service-v2"
                or type(generation) is not str or _HEX64_RE.fullmatch(generation) is None
                or type(policy_revision) is not str or _HEX64_RE.fullmatch(policy_revision) is None
                or topology not in {"host", "direct", "private", "isolated"}
                or type(dns) is not str or not dns
                or type(dns_port) is not int or not 0 <= dns_port <= 65535
                or dns_mode not in {"local", "private", "none"}):
            raise ValueError("inconsistent native lease receipt")
        resolver_bytes = render_resolver_config(dns, dns_mode, topology)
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
            return adopted, (generation, policy_revision, topology, dns, dns_port, dns_mode, resolver_bytes)
        except BaseException:
            adopted.close()
            raise
    finally:
        for descriptor in rights:
            os.close(descriptor)


class NativeLease:
    """Single-shot MN2 Codex service lease; parent owns lifetime.

    Startup waits for authenticated broker readiness and typed resolver
    receipt. Broker EOF is terminal; no reconnect loop or Python fallback.
    """
    def __init__(self, namespace_fd: int, pidfd: int, app: str = "codex"):
        from .runtime import managed_subprocess_environment

        if app != "codex" or pidfd < 3 or namespace_fd < 3 or pidfd == namespace_fd:
            raise ValueError("unsupported managed service lease consumer")
        self.socket = None
        self.app = app
        deadline = time.monotonic() + LEASE_SETUP_TIMEOUT_SECONDS
        helper = _native_worker_path()
        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET | socket.SOCK_CLOEXEC)
        process = None
        worker_pidfd = None
        received = None
        result = None
        try:
            try:
                with child:
                    process = subprocess.Popen(
                        [helper, "--codex", str(pidfd), str(namespace_fd), str(child.fileno())],
                        pass_fds=(pidfd, namespace_fd, child.fileno()), cwd="/",
                        env=managed_subprocess_environment(),
                        stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL)
                    worker_pidfd = os.pidfd_open(process.pid)
                parent.setblocking(False)
                while True:
                    remaining = _lease_timeout(deadline)
                    if result is None and poll_readable((parent,), 0):
                        try:
                            result = _receive_native_lease(parent)
                        except BlockingIOError:
                            pass
                        else:
                            parent.close()
                            parent = None
                    status = process.poll()
                    if status is not None:
                        if status != 0:
                            raise ValueError("native network lease worker failed; see managed network log")
                        if result is None:
                            if parent is None:
                                raise ValueError("native network lease handoff missing")
                            result = _receive_native_lease(parent)
                            parent.close()
                            parent = None
                        _lease_timeout(deadline)
                        break
                    readers = [fd for fd in (parent, worker_pidfd) if fd is not None]
                    poll_readable(readers, remaining)
                received, receipt = result
                (self.generation, self.policy_revision, self.topology,
                 self.dns, self.dns_port, self.dns_mode, self.resolver_bytes) = receipt
                self.socket, received = received, None
            finally:
                if parent is not None:
                    parent.close()
                if process is not None and process.poll() is None:
                    try:
                        process.kill()
                    except ProcessLookupError:
                        pass
                    process.wait(timeout=2)
                if worker_pidfd is not None:
                    os.close(worker_pidfd)
        finally:
            if received is not None:
                received.close()

    @classmethod
    def for_namespace(cls, namespace_fd: int, pidfd: int, app: str = "codex") -> NativeLease:
        return cls(namespace_fd, pidfd, app)

    @classmethod
    def for_pid(cls, pid: int, pidfd: int, app: str = "codex") -> NativeLease:
        # The caller pins its blocked child with a pidfd before opening this FD.
        fd = os.open(f"__INSTALLER_PATH_DIR_PROC__/{pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
        try:
            return cls(fd, pidfd, app)
        finally:
            os.close(fd)

    def check(self) -> None:
        if self.socket is None:
            raise RuntimeError("kernel network lease is unavailable")
        if _lease_readable(self.socket):
            try:
                data, ancillary, flags, _address = self.socket.recvmsg(4096)
            except BlockingIOError:
                return
            if not data or ancillary or flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC):
                raise RuntimeError("kernel network lease ended")
            raise RuntimeError("unexpected broker packet on Codex service lease")

    def poll_readers(self):
        return [self.socket] if self.socket is not None else []

    def close(self) -> None:
        if self.socket is not None:
            self.socket.close()
            self.socket = None


def lease_poll_readers(lease: NativeLease):
    return lease.poll_readers()
