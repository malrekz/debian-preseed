#!/usr/bin/python3 -I
"""Export a pinned APT capture and serve it through the native acquire protocol.

No network client, package resolver, keyring import or APT configuration
mutation is implemented here. A candidate is not an installation-ready
snapshot. The native APT consumer remains responsible for signed Release,
index and selected package verification, including expiration policy.
"""
from __future__ import annotations

import argparse
import fcntl
import hashlib
import os
from pathlib import Path
import re
import resource
import subprocess
import sys
import tempfile
import time
import stat

# The installed method is authenticated installer source, not a second
# implementation maintained by the cache-export utility.
import importlib.util

_method_path = Path(__file__).resolve().with_name("offline-apt-method.py")
_spec = importlib.util.spec_from_file_location("installer_offline_apt_method", _method_path)
if _spec is None or _spec.loader is None:
    raise ImportError("installer offline APT method is unavailable")
_runtime = importlib.util.module_from_spec(_spec)
_spec.loader.exec_module(_runtime)
HEX = _runtime.HEX
PHASES = _runtime.PHASES
MAX_MANIFEST = _runtime.MAX_MANIFEST
MAX_OBJECT = _runtime.MAX_OBJECT
CHUNK = _runtime.CHUNK
HOSTS = _runtime.HOSTS
digest = _runtime.digest
size = _runtime.size
absolute = _runtime.absolute
directory = _runtime.directory
regular = _runtime.regular
manifest = _runtime.manifest
hash_file = _runtime.hash_file
request_key = _runtime.request_key
Replay = _runtime.Replay
message = _runtime.message
send = _runtime.send
method = _runtime.method

LEAF = re.compile(r"[A-Za-z0-9_.%+~:-]{1,240}\Z")
PACKAGE = re.compile(r"[a-z0-9][a-z0-9+.-]*_[A-Za-z0-9.+~:%-]+_[a-z0-9][a-z0-9-]*\.deb\Z")
MAX_INDEX = _runtime.MAX_METADATA
FICLONE = 0x40049409

# A verification record is a local-cache admission receipt, not a publisher
# signature. Bind it to the exact content manifest and the inode metadata
# observed after cold verification. Never use st_dev (mount-local) or atime.
TREE_PROOF_LIMIT = 64 * 1024**2
MAX_ARTIFACT_OBJECT = 16 * 1024**3
TREE_MEMBER = re.compile(r"[A-Za-z0-9_+.%~:/-]{1,512}\Z")


def tree_member(value: str) -> str:
    if (not TREE_MEMBER.fullmatch(value) or value.startswith("/")
            or any(part in ("", ".", "..") for part in value.split("/"))):
        raise ValueError("invalid verification member")
    return value


def tree_members(rows, *, bootstrap=False):
    """Deduplicate APT aliases by object path; keep distinct bootstrap leaves."""
    members = {}
    for row in rows:
        if bootstrap:
            if len(row) != 3:
                raise ValueError("invalid bootstrap verification row")
            expected, length, relative = digest(row[0]), size(row[1]), tree_member(row[2])
            if not relative.startswith(("dists/", "pool/")):
                raise ValueError("invalid bootstrap verification namespace")
        else:
            if len(row) != 4 or row[0] not in ("package", "index", "release"):
                raise ValueError("invalid replay verification row")
            expected = digest(row[2])
            length = size(row[3], MAX_OBJECT if row[0] == "package" else MAX_INDEX)
            relative = "objects/" + expected
        if relative in members and members[relative] != (expected, length):
            raise ValueError("conflicting verification member")
        if bootstrap and relative in members:
            raise ValueError("duplicate bootstrap verification member")
        members[relative] = (expected, length)
    if not members or len(members) > 200000:
        raise ValueError("invalid verification inventory")
    return members


def timestamp_ns(value: int) -> str:
    seconds, nanos = divmod(value, 10**9)
    return time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(seconds)) + f".{nanos:09d} +0000"


def object_fingerprint(path: Path, relative: str, info, length: int, mode=0o444) -> str:
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != mode
            or info.st_size != length):
        raise ValueError(f"unsafe or changed verification member: {relative}")
    return "|".join((relative, str(length), str(info.st_ino), "0", "0",
                     format(mode, "o"), "1", timestamp_ns(info.st_mtime_ns),
                     timestamp_ns(info.st_ctime_ns)))


class CasAdmissions:
    """One bounded private catalog of successfully authenticated CAS members.

    Used only by the target-side preparation owner, not to authenticate an
    APT download. A matching stable native fingerprint permits a CoW clone
    of previously checked contents; a copy or changed object is checked.
    """
    NAMESPACES = {"apt": "apt/objects", "bootstrap": "offline/bootstrap-objects",
                  "artifact": "artifacts/objects"}

    def __init__(self, cache: Path):
        self.cache = absolute(cache)
        self.parent = cache / "offline"
        self.path = self.parent / "cas-admissions.tsv"
        self.rows = {}
        self.dirty = False
        try:
            with regular(self.path, TREE_PROOF_LIMIT, private=True) as (stream, info):
                data = stream.read(TREE_PROOF_LIMIT + 1)
        except FileNotFoundError:
            return
        try:
            if len(data) != info.st_size or not data.endswith(b"\n"):
                raise ValueError("invalid CAS admission size")
            lines = data.decode("ascii").splitlines()
            if lines[0] != "cache-cas-admission-v1" or len(lines) > 200001:
                raise ValueError("invalid CAS admission header")
            for line in lines[1:]:
                fields = line.split("|")
                if (len(fields) != 10 or fields[0] not in self.NAMESPACES
                        or not fields[3].isdigit() or int(fields[3]) <= 0
                        or fields[4:6] != ["0", "0"] or fields[6] not in ("400", "600")
                        or fields[7] != "1" or len(fields[8]) != 35 or len(fields[9]) != 35):
                    raise ValueError("invalid CAS admission row")
                key = (fields[0], digest(fields[1]))
                size(fields[2], MAX_ARTIFACT_OBJECT)
                if key in self.rows:
                    raise ValueError("duplicate CAS admission")
                self.rows[key] = "|".join(fields[1:])
        except (ValueError, UnicodeError, IndexError):
            # A damaged but private catalog is a cache miss, not authority.
            self.rows.clear()
            self.dirty = True

    def key(self, path: Path, expected: str):
        for namespace, relative in self.NAMESPACES.items():
            if path == self.cache / relative / expected:
                return namespace, expected
        return None

    def fingerprint(self, info, expected: str, length: int):
        mode = stat.S_IMODE(info.st_mode)
        if mode not in (0o400, 0o600):
            raise ValueError("unsafe CAS admission mode")
        return object_fingerprint(self.path, expected, info, length, mode)

    def matches(self, path: Path, expected: str, length: int, info) -> bool:
        key = self.key(path, expected)
        return key is not None and self.rows.get(key) == self.fingerprint(info, expected, length)

    def remember(self, path: Path, expected: str, length: int, info):
        key = self.key(path, expected)
        if key is not None:
            fingerprint = self.fingerprint(info, expected, length)
            if self.rows.get(key) != fingerprint:
                self.rows[key] = fingerprint
                self.dirty = True

    def verify(self, path: Path, expected: str, length: int) -> bool:
        with regular(path, MAX_ARTIFACT_OBJECT, private=True) as (stream, info):
            before = self.fingerprint(info, expected, length)
            if not self.matches(path, expected, length, info):
                hasher = hashlib.sha256()
                total = 0
                while block := stream.read(CHUNK):
                    total += len(block)
                    if total > length:
                        return False
                    hasher.update(block)
                if total != length or hasher.hexdigest() != expected:
                    return False
            after = os.fstat(stream.fileno())
            if before != self.fingerprint(after, expected, length):
                return False
            self.remember(path, expected, length, after)
            return True

    def flush(self):
        if not self.dirty:
            return
        if len(self.rows) > 200000:
            # Drop advisory records, never objects. Re-admission is safe.
            self.rows.clear()
        data = ("cache-cas-admission-v1\n" + "".join(
            namespace + "|" + value + "\n"
            for (namespace, _), value in sorted(self.rows.items()))).encode("ascii")
        if len(data) > TREE_PROOF_LIMIT:
            raise ValueError("CAS admission catalog exceeds bounds")
        with directory(self.parent, private=True) as fd:
            with tempfile.TemporaryDirectory(prefix=".cas-admission-", dir=self.parent) as work:
                temp = Path(work) / "catalog"
                with temp.open("xb") as stream:
                    os.fchmod(stream.fileno(), 0o600)
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                if self.path.exists() or self.path.is_symlink():
                    with regular(self.path, TREE_PROOF_LIMIT, private=True):
                        pass
                os.replace(temp, self.path)
                os.fsync(fd)
        self.dirty = False


def tree_proof_data(tree: Path, pin: str, members, *, verify_bytes: bool,
                    private: bool = False, admissions=None) -> bytes:
    """Verify legacy bytes once, or snapshot metadata of just-verified exports."""
    digest(pin)
    lines = ["cache-tree-proof-v1|" + pin]
    with directory(tree, private=private):
        for relative, (expected, length) in sorted(members.items()):
            path = tree / tree_member(relative)
            with regular(path, MAX_ARTIFACT_OBJECT if private else MAX_OBJECT,
                         private=private) as (stream, info):
                mode = stat.S_IMODE(info.st_mode) if private else 0o444
                if private and mode not in (0o400, 0o600):
                    raise ValueError("unsafe private artifact mode")
                before = object_fingerprint(path, relative, info, length, mode)
                hit = (private and admissions is not None
                       and admissions.matches(path, expected, length, info))
                if verify_bytes and not hit:
                    hasher = hashlib.sha256()
                    total = 0
                    while block := stream.read(CHUNK):
                        total += len(block)
                        if total > length:
                            raise ValueError("verification object grew")
                        hasher.update(block)
                    if total != length or hasher.hexdigest() != expected:
                        raise ValueError(f"verification object digest differs: {relative}")
                after_info = os.fstat(stream.fileno())
                after = object_fingerprint(path, relative, after_info, length, mode)
                if before != after:
                    raise ValueError("verification object changed during admission")
                if private and verify_bytes and admissions is not None:
                    admissions.remember(path, expected, length, after_info)
                lines.append(after)
    data = ("\n".join(lines) + "\n").encode("ascii")
    if len(data) > TREE_PROOF_LIMIT:
        raise ValueError("verification inventory exceeds bounds")
    return data


def tree_proof_parent(cache: Path, pin: str) -> Path:
    digest(pin)
    parent = cache / "offline"
    for leaf in ("tree-proofs", pin):
        with directory(parent, private=True):
            parent = parent / leaf
            parent.mkdir(mode=0o700, exist_ok=True)
            with directory(parent, private=True):
                pass
    return parent


def tree_proof_read(parent: Path, pin: str, proof: str) -> bytes:
    digest(proof)
    with regular(parent / (proof + ".tsv"), TREE_PROOF_LIMIT, private=True) as (stream, info):
        data = stream.read(TREE_PROOF_LIMIT + 1)
    if (len(data) != info.st_size or hashlib.sha256(data).hexdigest() != proof
            or not data.startswith(("cache-tree-proof-v1|" + pin + "\n").encode("ascii"))
            or not data.endswith(b"\n")):
        raise ValueError("invalid tree verification receipt")
    return data


def tree_proof_current(parent: Path, pin: str) -> str | None:
    try:
        with regular(parent / "current", 65, private=True) as (stream, info):
            data = stream.read(66)
        if info.st_size != 65 or len(data) != 65 or not data.endswith(b"\n"):
            raise ValueError("invalid tree verification pointer")
        return digest(data[:-1].decode("ascii"))
    except FileNotFoundError:
        return None


def write_private_pointer(parent: Path, leaf: str, data: bytes):
    """Durably publish a small discovery record; do not overwrite special files."""
    with directory(parent, private=True) as fd:
        with tempfile.TemporaryDirectory(prefix=".proof-pointer-", dir=parent) as work:
            temp = Path(work) / "pointer"
            with temp.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            destination = parent / leaf
            if destination.exists() or destination.is_symlink():
                with regular(destination, 256, private=True):
                    pass
            os.replace(temp, destination)
            os.fsync(fd)


def ensure_tree_proof(cache: Path, tree: Path, pin: str, members, *, fresh=False,
                      private=False, admissions=None) -> str:
    """On a hit read metadata only. A missing proof is a one-time migration."""
    parent = tree_proof_parent(cache, pin)
    previous = tree_proof_current(parent, pin)
    if previous is not None and not fresh:
        expected = tree_proof_read(parent, pin, previous)
        if tree_proof_data(tree, pin, members, verify_bytes=False, private=private) == expected:
            return previous
        # A changed inode must be reauthenticated before a new proof can be
        # published. Never update a receipt based only on changed metadata.
    data = tree_proof_data(tree, pin, members, verify_bytes=not fresh,
                           private=private, admissions=admissions)
    proof = hashlib.sha256(data).hexdigest()
    dest = parent / (proof + ".tsv")
    with directory(parent, private=True) as fd:
        with tempfile.TemporaryDirectory(prefix=".tree-proof-", dir=parent) as work:
            temp = Path(work) / "receipt"
            with temp.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temp, dest, follow_symlinks=False)
            except FileExistsError:
                if tree_proof_read(parent, pin, proof) != data:
                    raise ValueError("existing tree verification differs")
            else:
                temp.unlink()
            os.fsync(fd)
    write_private_pointer(parent, "current", (proof + "\n").encode("ascii"))
    return proof


def clone_verified(source: Path, target: Path, expected: str, length: int, allow_copy: bool,
                   *, checked_sources: set[tuple] | None = None, admissions=None):
    """Reflink private CAS data and reuse stable admitted contents."""
    def identity(info):
        return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns,
                info.st_ctime_ns, expected)

    # A successful CoW clone snapshots the source extents. A streaming copy
    # always needs its own digest. Persistent admission is separate from APT.
    reflinked = False
    with regular(source, MAX_OBJECT, private=True) as (src, info):
        if info.st_size != length:
            raise ValueError("CAS size mismatch")
        source_identity = identity(info)
        with target.open("xb") as dst:
            try:
                fcntl.ioctl(dst.fileno(), FICLONE, src.fileno())
                reflinked = True
            except OSError:
                if not allow_copy:
                    raise ValueError("reflink unavailable; explicit --allow-copy required") from None
                dst.truncate(0)
                dst.seek(0)
                src.seek(0)
                total = 0
                while block := src.read(CHUNK):
                    total += len(block)
                    if total > length:
                        raise ValueError("CAS object grew")
                    dst.write(block)
                if total != length:
                    raise ValueError("CAS object truncated")
            dst.flush()
            os.fsync(dst.fileno())
        stable = source_identity == identity(os.fstat(src.fileno()))
        memo_hit = checked_sources is not None and source_identity in checked_sources
        durable_hit = (admissions is not None and
                       admissions.matches(source, expected, length, info))
        if not (reflinked and stable and (memo_hit or durable_hit)):
            if hash_file(target, MAX_OBJECT) != (expected, length):
                raise ValueError("CAS digest mismatch")
        after = os.fstat(src.fileno())
        if reflinked and stable and source_identity == identity(after):
            if checked_sources is not None:
                checked_sources.add(source_identity)
            if admissions is not None:
                admissions.remember(source, expected, length, after)


def decode_index(source: Path, target: Path):
    # apt-helper understands the same native list compression as APT.
    # Bound decompression in the child, never invoke a shell or use a
    # package-manager command to manufacture repository metadata.
    def limit_output():
        resource.setrlimit(resource.RLIMIT_FSIZE, (MAX_INDEX, MAX_INDEX))

    with target.open("xb") as output:
        subprocess.run(["/usr/lib/apt/apt-helper", "cat-file", str(source)],
                       stdin=subprocess.DEVNULL, stdout=output, stderr=subprocess.DEVNULL,
                       env={"PATH": "/usr/bin:/bin", "LC_ALL": "C"},
                       timeout=180, check=True, preexec_fn=limit_output)
        output.flush()
        os.fsync(output.fileno())


def read_candidate(cache: Path, plan: str, pin: str, phase: str):
    rows = manifest(cache / "offline/snapshots" / plan / (pin + ".tsv"), pin)
    header = rows[0]
    if (len(header) != 6 or header[0] != "offline-candidate-v1" or header[1] not in ("forky", "trixie")
            or header[2] != plan or header[5] != "unqualified"):
        raise ValueError("candidate identity mismatch")
    suite, _, archive, release = header[1:5]
    digest(archive)
    digest(release)
    components = {}
    seen = set()
    for row in rows[1:]:
        if (len(row) != 3 or row[0] not in ("component", "not-recorded", "unqualified")
                or not re.fullmatch(r"[a-z0-9-]{1,64}", row[1]) or row[1] in seen):
            raise ValueError("invalid candidate component")
        seen.add(row[1])
        if row[0] == "component":
            components[row[1]] = digest(row[2])
        elif row[2] != "-":
            raise ValueError("invalid missing component")
    common = [suite, plan, archive, release]
    index_pin = components.get("apt-" + phase)
    archive_pin = components.get("apt-archives")
    if not index_pin or not archive_pin:
        raise ValueError("candidate lacks selected APT phase or archive inventory")
    indexes = manifest(cache / "offline/apt-index-receipts" / plan / (index_pin + ".tsv"), index_pin)
    packages = manifest(cache / "offline/apt-archive-receipts" / plan / (archive_pin + ".tsv"), archive_pin)
    if indexes[0] != ["apt-indexes-v1", *common, phase] or packages[0] != ["apt-archives-v1", *common, "all"]:
        raise ValueError("APT receipt identity mismatch")
    if not 1 < len(indexes) <= 2049 or not 1 < len(packages) <= 16385:
        raise ValueError("empty or excessive APT component")
    return common, indexes[1:], packages[1:]


def export(cache: Path, plan: str, pin: str, phase: str, output: Path, allow_copy: bool,
           *, checked_sources: set[tuple] | None = None, admissions=None) -> str:
    digest(plan)
    digest(pin)
    if phase not in PHASES or os.geteuid() != 0:
        raise ValueError("root and an explicit capture phase are required")
    cache, output = absolute(cache), absolute(output)
    if output.name in ("", ".", "..") or output.exists() or output.is_symlink():
        raise ValueError("export destination must not exist")
    with directory(cache, private=True), directory(output.parent, private=True):
        common, indexes, packages = read_candidate(cache, plan, pin, phase)
        lock = output.parent / ("." + output.name + ".export-lock")
        lock.mkdir(mode=0o700)
        try:
            if output.exists() or output.is_symlink():
                raise ValueError("export destination already exists")
            with tempfile.TemporaryDirectory(prefix=".apt-export-", dir=output.parent) as temp:
                stage = Path(temp) / "export"
                stage.mkdir(mode=0o755)
                stage.chmod(0o755)
                objects = stage / "objects"
                objects.mkdir(mode=0o755)
                objects.chmod(0o755)
                rows = {}
                materialized = {}

                def install_object(expected, length):
                    existing = materialized.get(expected)
                    if existing is not None:
                        if existing != length:
                            raise ValueError("conflicting object sizes")
                        return
                    target = objects / expected
                    clone_verified(cache / "apt/objects" / expected, target, expected, length, allow_copy,
                                   checked_sources=checked_sources, admissions=admissions)
                    target.chmod(0o444)
                    materialized[expected] = length

                def add(kind, key, expected, length):
                    identity = (kind, key)
                    value = (expected, length)
                    if identity in rows and rows[identity] != value:
                        raise ValueError("conflicting APT request identity")
                    rows[identity] = value

                for row in packages:
                    if len(row) != 4 or row[0] not in ("bootstrap", "target") or not PACKAGE.fullmatch(row[1]):
                        raise ValueError("invalid APT archive receipt")
                    expected = digest(row[2])
                    try:
                        length = size(row[3])
                    except ValueError as error:
                        raise ValueError(f"APT {phase} archive {row[1]}: {error}") from error
                    install_object(expected, length)
                    add("package", expected, expected, length)

                for row in indexes:
                    if len(row) != 5 or row[0] not in ("index", "release") or not LEAF.fullmatch(row[2]) or row[2].startswith("."):
                        raise ValueError("invalid APT metadata receipt")
                    kind, key, leaf, expected, length = row[0], digest(row[1]), row[2], digest(row[3]), size(row[4], MAX_INDEX)
                    suffix = Path(leaf).suffix
                    if kind == "index" and suffix in (".lz4", ".xz", ".gz", ".bz2", ".lzma", ".zst"):
                        raw = Path(temp) / ("compressed" + suffix)
                        plain = Path(temp) / "uncompressed"
                        clone_verified(cache / "apt/objects" / expected, raw, expected, length, allow_copy,
                                   checked_sources=checked_sources, admissions=admissions)
                        decode_index(raw, plain)
                        raw.unlink()
                        decoded, decoded_length = hash_file(plain, MAX_INDEX)
                        if decoded not in materialized:
                            plain.chmod(0o444)
                            os.rename(plain, objects / decoded)
                            materialized[decoded] = decoded_length
                        else:
                            if materialized[decoded] != decoded_length:
                                raise ValueError("conflicting decoded size")
                            plain.unlink()
                        add(kind, key, decoded, decoded_length)
                    else:
                        install_object(expected, length)
                        add(kind, key, expected, length)
                if not any(kind == "release" for kind, _ in rows) or not any(kind == "index" for kind, _ in rows):
                    raise ValueError("no release or index evidence")
                content = ["|".join(["apt-replay-v1", *common, phase, pin])]
                content.extend(f"{kind}|{key}|{value[0]}|{value[1]}"
                               for (kind, key), value in sorted(rows.items()))
                data = ("\n".join(content) + "\n").encode("ascii")
                if len(data) > MAX_MANIFEST:
                    raise ValueError("APT replay catalog too large")
                with (stage / "catalog.tsv").open("xb") as stream:
                    stream.write(data)
                    stream.flush()
                    os.fsync(stream.fileno())
                (stage / "catalog.tsv").chmod(0o444)
                for path in (objects, stage):
                    with directory(path) as fd:
                        os.fsync(fd)
                os.rename(stage, output)
                with directory(output.parent) as fd:
                    os.fsync(fd)
                return hashlib.sha256(data).hexdigest()
        finally:
            lock.rmdir()


def publish_export(root: Path, plan: str, candidate: str, phase: str,
                   allow_copy: bool = False, *, checked_sources: set[tuple] | None = None,
                   admissions=None) -> str:
    """Publish a native replay catalog atomically, reusing an existing export."""
    root = absolute(root)
    digest(plan)
    digest(candidate)
    if phase not in PHASES:
        raise ValueError("invalid replay phase")
    parent = root
    with directory(root, private=True):
        for name in ("offline", "replay", plan, phase):
            parent = parent / name
            parent.mkdir(mode=0o700, exist_ok=True)
            with directory(parent, private=True):
                pass
    # Resolve exact candidate identity before allocating an export workspace.
    # This pointer is discovery-only; the pinned catalog and proof must agree.
    pointer = "candidate-" + candidate
    try:
        with regular(parent / pointer, 65, private=True) as (stream, info):
            raw = stream.read(66)
        if info.st_size != 65 or len(raw) != 65 or not raw.endswith(b"\n"):
            raise ValueError("invalid replay candidate pointer")
        result = digest(raw[:-1].decode("ascii"))
        destination = parent / result
        entries = manifest(destination / "catalog.tsv", result, private=False)
        common, _, _ = read_candidate(root, plan, candidate, phase)
        if entries[0] != ["apt-replay-v1", *common, phase, candidate]:
            raise ValueError("replay candidate pointer differs")
        ensure_tree_proof(root, destination, result, tree_members(entries[1:]))
        return result
    except FileNotFoundError:
        pass

    with tempfile.TemporaryDirectory(prefix=".publish-", dir=parent) as workspace:
        stage = Path(workspace) / "catalog"
        result = export(root, plan, candidate, phase, stage, allow_copy,
                        checked_sources=checked_sources, admissions=admissions)
        destination = parent / result
        fresh = False
        if not destination.exists() and not destination.is_symlink():
            try:
                os.rename(stage, destination)
                fresh = True
            except OSError:
                if not destination.exists():
                    raise
        existing = manifest(destination / "catalog.tsv", result, private=False)
        if stage.exists() and existing != manifest(stage / "catalog.tsv", result, private=False):
            raise ValueError("existing replay catalog differs")
        ensure_tree_proof(root, destination, result, tree_members(existing[1:]), fresh=fresh)
        with directory(parent, private=True) as fd:
            os.fsync(fd)
    write_private_pointer(parent, pointer, (result + "\n").encode("ascii"))
    return result


def main():
    if Path(sys.argv[0]).name in ("http", "https") or sys.argv[1:] == ["method"]:
        return method()
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--phase", choices=PHASES, required=True)
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument("--output", type=Path)
    destination.add_argument("--publish-cache", action="store_true",
                             help="publish to the installer's digest-addressed replay layout")
    parser.add_argument("--allow-copy", action="store_true")
    args = parser.parse_args()
    if args.publish_cache:
        result = publish_export(absolute(args.cache), args.plan, args.candidate_sha256,
                                args.phase, args.allow_copy)
        print("apt-replay-catalog=" + str(absolute(args.cache) / "offline/replay" /
                                          args.plan / args.phase / result))
    else:
        result = export(args.cache, args.plan, args.candidate_sha256, args.phase, args.output, args.allow_copy)
    print("apt-replay-catalog-sha256=" + result)
    print("qualification=unqualified; native signed Release and dependency replay still required")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, subprocess.SubprocessError) as error:
        print("offline APT replay failed: " + type(error).__name__, file=sys.stderr)
        raise SystemExit(1)
