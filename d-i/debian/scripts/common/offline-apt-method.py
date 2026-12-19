#!/usr/bin/python3 -I
"""Installer-owned APT acquire method. Never opens a network connection."""
from __future__ import annotations

from contextlib import contextmanager
import email.utils
import hashlib
import os
from pathlib import Path
import re
import stat
import sys
from urllib.parse import urlsplit

HEX = re.compile(r"[0-9a-f]{64}\Z")
PHASES = ("bootstrap", "pre-pkgsel", "finish")
MAX_MANIFEST = 8 * 1024 * 1024
MAX_OBJECT = 8 * 1024**3  # Retained Debian package object; not an index or download budget.
MAX_METADATA = 1024**3
CHUNK = 1024**2
HOSTS = frozenset("""
deb.debian.org security.debian.org ftp.debian.org mirrors.glesys.net
3proxy.org apt.pop-os.org apt.llvm.org deb.xanmod.org developer.download.nvidia.com
downloadcontent.opensuse.org mise.jdx.dev packagecloud.io packages.microsoft.com
pkg.cloudflare.com pkgs.tailscale.com pkgs.zabbly.com ppa.pika-os.com
repo.mysql.com repo.vivaldi.com repository.mullvad.net repository.spotify.com wayscriber.com
""".split())


def digest(value: str) -> str:
    if not HEX.fullmatch(value):
        raise ValueError("invalid digest")
    return value


def size(value: str, limit: int = MAX_OBJECT) -> int:
    if not re.fullmatch(r"[1-9][0-9]{0,18}", value):
        raise ValueError("invalid object size")
    number = int(value)
    if number > limit:
        raise ValueError(f"object size {number} exceeds limit {limit}")
    return number


def absolute(path: Path) -> Path:
    if not path.is_absolute() or any(part in (".", "..") for part in path.parts):
        raise ValueError("an absolute non-traversing path is required")
    return path


@contextmanager
def directory(path: Path, *, private: bool = False):
    """Pin every directory component without following a symbolic link."""
    path = absolute(path)
    fd = os.open("/", os.O_RDONLY | os.O_DIRECTORY | os.O_CLOEXEC)
    try:
        for part in path.parts[1:]:
            child = os.open(part, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                            os.O_CLOEXEC, dir_fd=fd)
            os.close(fd)
            fd = child
        info = os.fstat(fd)
        if info.st_uid != 0 or info.st_mode & (0o077 if private else 0o022):
            raise ValueError("unsafe directory ownership or permissions")
        yield fd
    finally:
        os.close(fd)


@contextmanager
def regular(path: Path, limit: int, *, private: bool = False):
    with directory(path.parent, private=private) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_nlink != 1
                    or info.st_mode & (0o077 if private else 0o022)
                    or not 0 < info.st_size <= limit):
                raise ValueError("unsafe or excessive object")
            yield stream, info


def manifest(path: Path, expected: str, *, private: bool = True) -> list[list[str]]:
    with regular(path, MAX_MANIFEST, private=private) as (stream, info):
        data = stream.read(MAX_MANIFEST + 1)
    if (len(data) != info.st_size or hashlib.sha256(data).hexdigest() != digest(expected)
            or not data.endswith(b"\n")):
        raise ValueError("manifest digest or size mismatch")
    lines = data.decode("ascii").split("\n")[:-1]
    if not 1 <= len(lines) <= 32768 or any(len(line) > 1024 or not line for line in lines):
        raise ValueError("manifest line limit exceeded")
    return [line.split("|") for line in lines]


def hash_file(path: Path, limit: int, *, private: bool = False) -> tuple[str, int]:
    with regular(path, limit, private=private) as (stream, info):
        hasher = hashlib.sha256()
        total = 0
        while block := stream.read(CHUNK):
            total += len(block)
            if total > limit:
                raise ValueError("object grew during read")
            hasher.update(block)
        if total != info.st_size:
            raise ValueError("object size changed")
        return hasher.hexdigest(), total


def request_key(uri: str) -> str:
    if len(uri) > 2048 or not re.fullmatch(r"https?://[A-Za-z0-9._~:/%+!(),=-]+", uri):
        raise ValueError("unsupported public URI")
    parsed = urlsplit(uri)
    if parsed.hostname not in HOSTS or parsed.username or parsed.password or parsed.query or parsed.fragment:
        raise ValueError("unapproved repository authority")
    return hashlib.sha256(("apt-public-v1|" + uri + "\n").encode("ascii")).hexdigest()


class Replay:
    def __init__(self, path: Path, expected: str):
        path = absolute(path)
        if path.name != "catalog.tsv":
            raise ValueError("invalid catalog leaf")
        rows = manifest(path, expected, private=False)
        head = rows[0]
        if (len(head) != 7 or head[0] != "apt-replay-v1" or head[1] not in ("forky", "trixie")
                or head[5] not in PHASES):
            raise ValueError("invalid APT replay catalog")
        for value in (head[2], head[3], head[4], head[6]):
            digest(value)
        self.root = path.parent / "objects"
        self.rows = {}
        for row in rows[1:]:
            if len(row) != 4 or row[0] not in ("package", "release", "index"):
                raise ValueError("invalid catalog row")
            kind, key, expected = row[0], digest(row[1]), digest(row[2])
            length = size(row[3], MAX_OBJECT if kind == "package" else MAX_METADATA)
            if (kind, key) in self.rows or (kind == "package" and key != expected):
                raise ValueError("ambiguous catalog row")
            self.rows[kind, key] = (expected, length)

    def acquire(self, fields: dict[str, str]) -> dict[str, str]:
        uri = fields["URI"]
        key = request_key(uri)
        expected = fields.get("Expected-SHA256", "")
        if urlsplit(uri).path.endswith(".deb"):
            # Never resolve package names or choose versions here. APT's
            # authenticated selected package record supplies the hash.
            row = self.rows.get(("package", digest(expected)))
        else:
            row = self.rows.get(("release", key)) or self.rows.get(("index", key))
        if row is None:
            raise ValueError("required snapshot object is absent")
        identity, length = row
        if expected and identity != digest(expected):
            raise ValueError("APT expected SHA256 disagrees with snapshot")
        for field in ("Expected-Checksum-FileSize", "Maximum-Size"):
            value = fields.get(field, "0")
            if not re.fullmatch(r"[0-9]{1,12}", value):
                raise ValueError("invalid APT size constraint")
            bound = int(value)
            if bound and (length != bound if field.startswith("Expected") else length > bound):
                raise ValueError("APT size constraint disagrees with snapshot")
        path = self.root / identity
        hashes = {"SHA256": hashlib.sha256(), "SHA512": hashlib.sha512(),
                  "SHA1": hashlib.sha1(usedforsecurity=False),
                  "MD5Sum": hashlib.md5(usedforsecurity=False)}
        with regular(path, MAX_OBJECT) as (stream, info):
            if info.st_size != length:
                raise ValueError("snapshot size mismatch")
            total = 0
            while block := stream.read(CHUNK):
                total += len(block)
                if total > length:
                    raise ValueError("snapshot object grew")
                for hasher in hashes.values():
                    hasher.update(block)
            if total != length or hashes["SHA256"].hexdigest() != identity:
                raise ValueError("snapshot object corrupted")
            for name, hasher in hashes.items():
                supplied = fields.get("Expected-" + name)
                if supplied and supplied.lower() != hasher.hexdigest():
                    raise ValueError("APT expected hash disagrees with snapshot")
            result = {"URI": uri, "Filename": str(path), "Size": str(length),
                      "Last-Modified": email.utils.formatdate(info.st_mtime, usegmt=True)}
            result.update({name + "-Hash": hasher.hexdigest() for name, hasher in hashes.items()})
            result["Checksum-FileSize-Hash"] = str(length)
            return result


def message(stream):
    first = stream.readline(8193)
    if not first:
        return None
    if len(first) > 8192 or not first.endswith(b"\n"):
        raise ValueError("APT protocol line limit")
    command = first.decode("ascii").strip()
    fields = []
    total = len(first)
    while True:
        line = stream.readline(16385)
        total += len(line)
        if not line or len(line) > 16384 or total > MAX_MANIFEST or not line.endswith(b"\n"):
            raise ValueError("APT protocol message limit")
        if line in (b"\n", b"\r\n"):
            break
        name, sep, value = line.decode("utf-8").rstrip("\r\n").partition(": ")
        if not sep or not re.fullmatch(r"[A-Za-z0-9-]+", name):
            raise ValueError("malformed APT protocol field")
        fields.append((name, value))
    return command, fields


def send(command, fields):
    print(command, flush=False)
    for name, value in fields.items():
        if "\n" in value or "\r" in value:
            raise ValueError("invalid response field")
        print(name + ": " + value)
    print(flush=True)


def method() -> int:
    send("100 Capabilities", {"Version": "1.0", "Single-Instance": "true",
                             "Local-Only": "true", "Send-Config": "true"})
    replay = None
    while (request := message(sys.stdin.buffer)) is not None:
        command, pairs = request
        if command == "601 Configuration":
            values = {}
            for name, value in pairs:
                if name == "Config-Item":
                    key, sep, item = value.partition("=")
                    if key in ("Acquire::OfflineReplay::Catalog", "Acquire::OfflineReplay::CatalogSHA256"):
                        if not sep or key in values:
                            raise ValueError("ambiguous replay configuration")
                        values[key] = item
            replay = Replay(Path(values["Acquire::OfflineReplay::Catalog"]),
                            values["Acquire::OfflineReplay::CatalogSHA256"])
        elif command == "600 URI Acquire":
            fields = dict(pairs)
            uri = fields.get("URI", "")
            if not uri or len(uri) > 2048 or any(ord(char) < 32 or ord(char) > 126 for char in uri):
                raise ValueError("invalid APT request")
            try:
                if len(fields) != len(pairs) or replay is None:
                    raise ValueError("invalid replay request")
                send("201 URI Done", replay.acquire(fields))
            except (OSError, ValueError, KeyError):
                send("400 URI Failure", {"URI": uri, "Message": "local APT snapshot miss or verification failure"})
        else:
            raise ValueError("unsupported APT protocol command")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(method())
    except (OSError, ValueError, KeyError) as error:
        print("offline APT method failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
