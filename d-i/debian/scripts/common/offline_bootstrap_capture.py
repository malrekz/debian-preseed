#!/usr/bin/env python3
"""Build a native local Debian mirror from an actual online installation.

The captured official Debian Release is authoritative. Reuse the APT CAS
and persistent bootstrap objects; retrieve only missing authenticated bytes
from an official HTTPS mirror during online capture.
"""
from __future__ import annotations

import gzip
import hashlib
import http.client
import lzma
import os
from pathlib import Path
import re
import subprocess
import tempfile
import time
from urllib.parse import quote

from offline_apt_replay import (MAX_OBJECT, CHUNK, absolute, clone_verified,
                                digest, directory, hash_file, manifest,
                                read_candidate, regular, request_key, size,
                                ensure_tree_proof, tree_members)
from offline_snapshot import private_child, read_pinned, select_current

MIRRORS = ("mirrors.glesys.net", "deb.debian.org", "ftp.debian.org")
COMPONENTS = ("main", "contrib", "non-free", "non-free-firmware")
MAX_INDEX = 256 * 1024**2
MAX_RELEASE = 4 * 1024**2
PATH_PATTERN = re.compile(r"[A-Za-z0-9_+.%~:/-]{1,512}\Z")


def relative_path(value: str, prefix: str = "") -> str:
    if (not PATH_PATTERN.fullmatch(value) or value.startswith("/")
            or any(part in ("", ".", "..") for part in value.split("/"))
            or prefix and not value.startswith(prefix)):
        raise ValueError("invalid native archive path")
    return value


def parse_release(raw: bytes, suite: str) -> dict[str, tuple[str, int]]:
    text = raw.decode("utf-8")
    if text.startswith("-----BEGIN PGP SIGNED MESSAGE-----"):
        if "\n\n" not in text or "-----BEGIN PGP SIGNATURE-----" not in text:
            raise ValueError("malformed Debian InRelease")
        text = text.split("\n\n", 1)[1].split("-----BEGIN PGP SIGNATURE-----", 1)[0]
    fields, hashes = {}, {}
    reading = False
    for line in text.splitlines():
        line = line.removeprefix("- ")
        if line == "SHA256:":
            reading = True
            continue
        if reading:
            row = re.fullmatch(r"\s+([a-f0-9]{64})\s+([0-9]+)\s+(\S+)", line)
            if row:
                name = relative_path(row[3])
                value = (row[1], int(row[2]))
                if name in hashes and hashes[name] != value:
                    raise ValueError("conflicting Debian Release checksum")
                hashes[name] = value
                continue
            reading = False
        if line and not line[0].isspace() and ": " in line:
            key, value = line.split(": ", 1)
            fields[key] = value
    if fields.get("Origin") != "Debian" or fields.get("Codename") != suite or not hashes:
        raise ValueError("captured Release is not the selected Debian archive")
    return hashes


def parse_package_index(path: Path, kind: str, arch: str):
    """Bounded Deb822 reader; only package identity and signed object fields."""
    if kind not in ("deb", "udeb"):
        raise ValueError("invalid native package type")
    fields = {}
    wanted = {"Package", "Version", "Architecture", "Filename", "SHA256", "Size"}

    def row():
        if not fields or fields.get("Architecture") not in (arch, "all"):
            return None
        name, version, architecture = (fields.get(k, "") for k in ("Package", "Version", "Architecture"))
        if (not re.fullmatch(r"[a-z0-9][a-z0-9+.-]{0,127}", name)
                or not re.fullmatch(r"[A-Za-z0-9.+:~%-]{1,180}", version)):
            raise ValueError("invalid native package identity")
        filename = relative_path(fields.get("Filename", ""), "pool/")
        if not filename.endswith("." + kind):
            raise ValueError("unexpected native package extension")
        # A signed Packages index also lists software that this installation
        # never selected. Parse its declared size as metadata, without
        # applying our local object retention ceiling to unrelated packages.
        raw_size = fields.get("Size", "")
        if not re.fullmatch(r"[1-9][0-9]{0,18}", raw_size):
            raise ValueError("invalid native package size")
        length = int(raw_size)
        if length > 2**63 - 1:
            raise ValueError("native package size exceeds signed 64-bit range")
        return (name, version, architecture), filename, digest(fields.get("SHA256", "")), length

    total, stanza = 0, 0
    with regular(path, MAX_INDEX) as (stream, _):
        while line := stream.readline(1024 * 1024 + 1):
            total += len(line)
            stanza += len(line)
            if len(line) > 1024 * 1024 or total > MAX_INDEX or stanza > 4 * 1024**2:
                raise ValueError("native Packages index exceeds bounds")
            if not line.strip():
                item = row()
                if item:
                    yield item
                fields.clear()
                stanza = 0
                continue
            if line[:1] in (b" ", b"\t"):
                continue
            key, separator, value = line.decode("utf-8").partition(":")
            if not separator:
                raise ValueError("invalid Deb822 field")
            if key in wanted:
                if key in fields:
                    raise ValueError("duplicate Deb822 field")
                fields[key] = value.strip()
        item = row()
        if item:
            yield item


def verify_release(path: Path, signature: Path | None, keyring: Path, workspace: Path):
    # Only the target's package-owned Debian archive keyring is used.
    keyring = absolute(keyring)
    home = workspace / "gnupg"
    home.mkdir(mode=0o700)
    command = ["/usr/bin/gpgv", "--homedir", str(home), "--status-fd", "1",
               "--keyring", str(keyring)]
    command.extend([str(signature), str(path)] if signature is not None else [str(path)])
    result = subprocess.run(command, stdin=subprocess.DEVNULL, capture_output=True,
                            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": str(home)},
                            timeout=30, check=False)
    valid = [line.split() for line in result.stdout.splitlines()
             if line.startswith(b"[GNUPG:] VALIDSIG ")]
    unknown = set(re.findall(rb"^\[GNUPG:\] NO_PUBKEY ([A-F0-9]+)", result.stdout, re.M))
    errors = [line.split() for line in result.stdout.splitlines()
              if line.startswith(b"[GNUPG:] ERRSIG ")]
    invalid = re.search(rb"^\[GNUPG:\] (?:BADSIG|EXPSIG|EXPKEYSIG|REVKEYSIG|KEYEXPIRED|SIGEXPIRED|FAILURE|NODATA)\b",
                        result.stdout, re.M)
    if (result.returncode not in (0, 2) or not any(len(line) >= 11 and line[9] in
            (b"8", b"9", b"10", b"11") for line in valid) or invalid
            or any(len(line) < 8 or line[2] not in unknown or line[7] != b"9" for line in errors)):
        raise ValueError("captured Debian Release signature verification failed")


class BootstrapStore:
    def __init__(self, cache: Path, host: str, usage: int, reserve: int, admissions=None):
        if host not in MIRRORS:
            raise ValueError("unsupported Debian bootstrap mirror")
        self.cache, self.host = cache, host
        self.admissions = admissions
        self.store = private_child(cache / "offline", "bootstrap-objects")
        self.usage, self.reserve = usage, reserve
        self.deadline = time.monotonic() + 540
        self.remaining = 8 * 1024**3
        self.verified: dict[tuple[str, int], Path] = {}

    def admit(self, length: int):
        info = os.statvfs(self.store)
        blocks = (length + info.f_frsize - 1) // info.f_frsize
        if (info.f_blocks <= 0 or (info.f_bavail - blocks) * info.f_frsize < self.reserve * 1024**3
                or (info.f_blocks - info.f_bfree + blocks) * 100 > info.f_blocks * self.usage):
            raise ValueError("bootstrap cache space budget reached")

    def get(self, relative: str, expected: str, length: int, *, index=False) -> Path:
        relative_path(relative)
        digest(expected)
        if not 0 < length <= MAX_OBJECT:
            raise ValueError("native object exceeds bounds")
        identity = (expected, length)
        if identity in self.verified:
            return self.verified[identity]
        for path in (self.cache / "apt/objects" / expected, self.store / expected):
            try:
                # A damaged same-sized object must not permanently block an
                # online refresh. Authenticate once per digest in this run.
                valid = (self.admissions.verify(path, expected, length)
                         if self.admissions is not None else
                         hash_file(path, MAX_OBJECT, private=True) == identity)
                if valid:
                    self.verified[identity] = path
                    return path
            except (OSError, ValueError):
                pass
        self.admit(length)
        if length > self.remaining:
            raise ValueError("bootstrap download budget reached")
        dest = self.store / expected
        with tempfile.TemporaryDirectory(prefix=".download-", dir=self.store) as work:
            temp = Path(work) / "object"
            last = None
            # Signed by-hash URLs remain valid when the mirror publishes
            # another Release during a long online installation.
            names = [relative]
            if index:
                names.insert(0, relative.rsplit("/", 1)[0] + "/by-hash/SHA256/" + expected)
            for name in names * 2:
                remaining = self.deadline - time.monotonic()
                if remaining <= 0:
                    raise ValueError("bootstrap download deadline reached")
                conn = http.client.HTTPSConnection(self.host, timeout=min(20, remaining))
                try:
                    conn.request("GET", "/debian/" + quote(name, safe="/+._~-:"), headers={
                        "Accept-Encoding": "identity", "User-Agent": "debian-preseed-bootstrap-cache/1"})
                    response = conn.getresponse()
                    if response.status != 200:
                        raise ValueError(f"bootstrap mirror HTTP {response.status}: {relative}")
                    announced = response.getheader("Content-Length")
                    if announced is not None and (not announced.isdigit() or int(announced) != length):
                        raise ValueError("bootstrap HTTP length differs from signed metadata")
                    hasher = hashlib.sha256()
                    total = 0
                    with temp.open("xb") as stream:
                        while block := response.read(min(CHUNK, length - total + 1)):
                            total += len(block)
                            self.remaining -= len(block)
                            if total > length or self.remaining < 0 or time.monotonic() > self.deadline:
                                raise ValueError("bootstrap transfer exceeds signed size or budget")
                            stream.write(block)
                            hasher.update(block)
                        if total != length or hasher.hexdigest() != expected:
                            raise ValueError("bootstrap transfer differs from signed metadata")
                        stream.flush()
                        os.fsync(stream.fileno())
                    temp.chmod(0o600)
                    if dest.is_symlink() or dest.exists() and not dest.is_file():
                        raise ValueError("unsafe bootstrap CAS destination")
                    os.replace(temp, dest)
                    with directory(dest.parent, private=True) as fd:
                        os.fsync(fd)
                    if self.admissions is not None:
                        with regular(dest, MAX_OBJECT, private=True) as (_, info):
                            self.admissions.remember(dest, expected, length, info)
                    self.verified[identity] = dest
                    return dest
                except (OSError, ValueError, http.client.HTTPException) as error:
                    last = error
                    temp.unlink(missing_ok=True)
                finally:
                    conn.close()
            raise ValueError("bootstrap download failed: " + relative) from last


def prepare_native_bootstrap(cache: Path, plan: str, candidate: str, suite: str,
                             arch: str, keyring: Path, usage: int, reserve: int,
                             *, checked_sources: set[tuple] | None = None,
                             admissions=None) -> tuple[str, str]:
    common, indexes, archives = read_candidate(cache, plan, candidate, "bootstrap")
    candidates = manifest(cache / "offline/snapshots" / plan / (candidate + ".tsv"), candidate)
    pins = [row[2] for row in candidates[1:] if row[:2] == ["component", "bootstrap-packages"]]
    if len(pins) != 1:
        raise ValueError("native bootstrap package inventory unavailable")
    pin = digest(pins[0])
    rows = manifest(cache / "offline/bootstrap-package-receipts" / plan / (pin + ".tsv"), pin)
    if rows[0] != ["bootstrap-packages-v1", *common, "all"]:
        raise ValueError("native bootstrap inventory identity differs")
    required = set()
    for row in rows[1:]:
        if len(row) != 3 or row[2] not in (arch, "all") or tuple(row) in required:
            raise ValueError("invalid native bootstrap package inventory")
        required.add(tuple(row))
    if not required or not any(row[0] == "python3" for row in required):
        raise ValueError("native bootstrap Python package capture unavailable")

    prefix = f"dists/{suite}/"
    # Third-party Release objects are not bootstrap authorities. Do not
    # impose the official Debian Release bound on unrelated vendor metadata.
    release_rows = {row[1]: (digest(row[3]), row[4])
                    for row in indexes if len(row) == 5 and row[0] == "release"}
    source = None
    for host in MIRRORS:
        for protocol in ("https", "http"):
            base = f"{protocol}://{host}/debian/{prefix}"
            for leaf in ("InRelease", "Release"):
                item = release_rows.get(request_key(base + leaf))
                signature = release_rows.get(request_key(base + "Release.gpg"))
                if item and (leaf == "InRelease" or signature):
                    if source is not None:
                        if source[0] != host or source[1] != protocol:
                            raise ValueError("ambiguous native Debian bootstrap mirror")
                        continue
                    item = (item[0], size(item[1], MAX_RELEASE))
                    signature = ((signature[0], size(signature[1], MAX_RELEASE))
                                 if leaf == "Release" else None)
                    source = (host, protocol, leaf, item, signature)
    if source is None:
        raise ValueError("official native Debian Release capture unavailable")
    host, _, leaf, release, signature = source
    parent = cache / "offline"
    for part in ("bootstrap", suite, arch):
        parent = private_child(parent, part)

    # Reuse an exact completed native capture, never a partial workspace.
    try:
        with regular(parent / "current", 65, private=True) as (stream, _):
            current = digest(stream.read(66).decode("ascii").strip())
        previous = read_pinned(parent / current / ".offline-bootstrap.tsv",
                               current, 32 * 1024**2, private=False)
        lines = previous.decode("ascii").splitlines()
        if lines[0] == f"bootstrap-media-v1|{suite}|{arch}|{candidate}|unqualified":
            members = tree_members((line.split("|") for line in lines[1:]), bootstrap=True)
            ensure_tree_proof(cache, parent / current, current, members)
            return current, candidate
    except (OSError, ValueError, UnicodeError):
        pass

    store = BootstrapStore(cache, host, usage, reserve, admissions=admissions)
    with tempfile.TemporaryDirectory(prefix=".native-bootstrap-", dir=parent) as work:
        workspace = Path(work)
        stage = workspace / "mirror"
        stage.mkdir(mode=0o755)
        stage.chmod(0o755)
        materialized = {}
        if checked_sources is None:
            checked_sources = set()
        def place(relative, expected, length, source_path=None):
            relative_path(relative)
            if relative in materialized:
                if materialized[relative] != (expected, length):
                    raise ValueError("conflicting native archive object")
                return stage / relative
            target = stage / relative
            target.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
            for directory_path in target.parents:
                if directory_path == stage:
                    break
                directory_path.chmod(0o755)
            origin = source_path if source_path is not None else store.get(relative, expected, length)
            clone_verified(origin, target, expected, length, False,
                           checked_sources=checked_sources, admissions=admissions)
            target.chmod(0o444)
            materialized[relative] = (expected, length)
            return target

        release_path = place(prefix + leaf, *release, cache / "apt/objects" / release[0])
        signature_path = (place(prefix + "Release.gpg", *signature, cache / "apt/objects" / signature[0])
                          if signature is not None else None)
        verify_release(release_path, signature_path, keyring, workspace)
        metadata = parse_release(release_path.read_bytes(), suite)

        cached = {row[2] for row in archives if len(row) == 4}
        found = set()
        packages = {}
        udeb_indexes = 0
        for component in COMPONENTS:
            for kind, index_base in (
                    ("deb", f"{component}/binary-{arch}/Packages"),
                    ("deb", f"{component}/binary-all/Packages"),
                    ("udeb", f"{component}/debian-installer/binary-{arch}/Packages"),
                    ("udeb", f"{component}/debian-installer/binary-all/Packages")):
                if index_base not in metadata or not metadata[index_base][1]:
                    continue
                variants = [name for name in (index_base + ".xz", index_base + ".gz")
                            if name in metadata and metadata[name][1] > 0]
                if kind == "udeb":
                    udeb_indexes += 1
                plain = workspace / "index"
                expected, length = metadata[index_base]
                if not 0 < length <= MAX_INDEX:
                    raise ValueError("uncompressed Packages index exceeds bounds")
                if variants:
                    for name in variants:
                        check, count = metadata[name]
                        if not 0 < count <= MAX_INDEX:
                            raise ValueError("compressed Packages index exceeds bounds")
                        origin = store.get(prefix + name, check, count, index=True)
                        path = place(prefix + name, check, count, origin)
                        place(prefix + name.rsplit("/", 1)[0] + "/by-hash/SHA256/" + check,
                              check, count, origin)
                        if name == variants[0]:
                            store.admit(length)
                            opener = lzma.open if name.endswith(".xz") else gzip.open
                            with opener(path, "rb") as stream, plain.open("xb") as output:
                                total = 0
                                while block := stream.read(CHUNK):
                                    total += len(block)
                                    if total > length:
                                        raise ValueError("expanded Packages exceeds signed size")
                                    output.write(block)
                            plain.chmod(0o600)
                    if hash_file(plain, MAX_INDEX, private=True) != (expected, length):
                        raise ValueError("expanded Packages differs from signed metadata")
                else:
                    origin = store.get(prefix + index_base, expected, length, index=True)
                    clone_verified(origin, plain, expected, length, False,
                                   checked_sources=checked_sources, admissions=admissions)
                    plain.chmod(0o600)
                place(prefix + index_base, expected, length, plain)
                place(prefix + index_base.rsplit("/", 1)[0] + "/by-hash/SHA256/" + expected,
                      expected, length, plain)
                for identity, relative, check, count in parse_package_index(plain, kind, arch):
                    if kind == "deb" and identity not in required and check not in cached:
                        continue
                    if count > MAX_OBJECT:
                        raise ValueError(f"selected native package {relative} size {count} exceeds object limit {MAX_OBJECT}")
                    if identity in required:
                        found.add(identity)
                    if relative in packages and packages[relative] != (check, count):
                        raise ValueError("conflicting signed package pathname")
                    packages[relative] = (check, count)
                    if len(packages) > 100000:
                        raise ValueError("native bootstrap package inventory exceeds bounds")
                plain.unlink()
        if not udeb_indexes or not any(name.endswith(".udeb") for name in packages):
            raise ValueError("native installer udeb inventory unavailable")
        if required - found:
            missing = sorted(required - found)
            raise ValueError("captured base package absent from signed Debian index: " + "|".join(missing[0]))
        for relative, (expected, length) in sorted(packages.items()):
            place(relative, expected, length)
        content = [f"bootstrap-media-v1|{suite}|{arch}|{candidate}|unqualified"]
        content.extend(f"{expected}|{length}|{relative}"
                       for relative, (expected, length) in sorted(materialized.items()))
        data = ("\n".join(content) + "\n").encode("ascii")
        if len(data) > 32 * 1024**2:
            raise ValueError("native bootstrap manifest exceeds bounds")
        media = hashlib.sha256(data).hexdigest()
        with (stage / ".offline-bootstrap.tsv").open("xb") as stream:
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        (stage / ".offline-bootstrap.tsv").chmod(0o444)
        dest = parent / media
        if dest.exists() or dest.is_symlink():
            if read_pinned(dest / ".offline-bootstrap.tsv", media, 32 * 1024**2, private=False) != data:
                raise ValueError("existing native bootstrap manifest differs")
            fresh = False
        else:
            os.rename(stage, dest)
            fresh = True
        ensure_tree_proof(cache, dest, media, materialized, fresh=fresh)
        with directory(parent, private=True) as fd:
            os.fsync(fd)
        select_current(parent, media)
        return media, candidate
