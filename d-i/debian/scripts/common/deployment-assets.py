#!/usr/bin/python3
"""Public post-provisioning file pack. Never serialize arbitrary target state.

Only exact bytes from a member of the authenticated payload can enter the
pack. Ownership is a selection hint, not proof of public content. Restore
writes data to an isolated renderer workspace, never to archive-chosen paths.
The current renderer authorizes each destination and compares current bytes.
"""
from __future__ import annotations

import hashlib
import io
import os
from pathlib import Path
import re
import stat
import sys
import tarfile

FILE_LIMIT = 16 * 1024 * 1024
TOTAL_LIMIT = 256 * 1024 * 1024
PACK_LIMIT = TOTAL_LIMIT + 16 * 1024 * 1024
META_LIMIT = 8 * 1024 * 1024
COUNT_LIMIT = 10000
DIGEST = re.compile(r"[a-f0-9]{64}")
PATH = re.compile(r"[A-Za-z0-9_./@+ -]+")
PUBLIC = re.compile(r"/(?:usr/local/(?:bin|sbin|lib|libexec|share)|etc/(?:apparmor[.]d|systemd|xdg))/.*")
OBJECT = re.compile(r"object[.][0-9]{5}")
MODES = {"0644": 0o644, "0755": 0o755}
# Map provenance is safe metadata for personal retirement, but typed map
# output is not eligible for a public byte pack.
PACK_KINDS = {"plain", "scalar", "scalar-blocks", "appearance-registry", "resources"}
KINDS = PACK_KINDS | {"map"}


def normalized(value, absolute=False):
    if (len(value) > 1024 or not PATH.fullmatch(value)
            or value.startswith("/") != absolute
            or any(part in ("", ".", "..") for part in value.lstrip("/").split("/"))):
        raise ValueError("invalid public file path")
    return value


def fingerprint(info):
    return (info.st_dev, info.st_ino, info.st_mode, info.st_nlink, info.st_uid,
            info.st_gid, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def read_regular(path, maximum, mode=None):
    """No final symlink or special-file read; detect mutation during read."""
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                or before.st_gid != 0 or before.st_nlink != 1
                or before.st_mode & 0o022 or not 0 <= before.st_size <= maximum
                or (mode is not None and stat.S_IMODE(before.st_mode) != mode)):
            raise ValueError("unsafe public file metadata")
        data = stream.read(maximum + 1)
        if len(data) != before.st_size or fingerprint(os.fstat(stream.fileno())) != fingerprint(before):
            raise ValueError("public file changed during read")
        return data


def manifest(path):
    raw = read_regular(path, META_LIMIT)
    lines = raw.decode("ascii").splitlines()
    if not lines or lines.pop(0) != "format=3" or not 0 < len(lines) <= 65536:
        raise ValueError("invalid payload manifest")
    result = {}
    for line in lines:
        size, digest, member = line.split("\t")
        normalized(member)
        if (member in result or not re.fullmatch(r"0|[1-9][0-9]{0,11}", size)
                or not DIGEST.fullmatch(digest)):
            raise ValueError("invalid payload member")
        result[member] = (int(size), digest)
    return raw, result


def eligible_ownership(path, members):
    result = {}
    seen = set()
    lines = read_regular(path, META_LIMIT).decode("ascii").splitlines()
    if len(lines) > 20000:
        raise ValueError("excessive public ownership inventory")
    for line in lines:
        target, member, kind, phase, mode, digest = line.split("\t")
        normalized(target, True)
        normalized(member)
        if (target in seen or member not in members or members[member][1] != digest
                or kind not in KINDS or not re.fullmatch(r"[A-Za-z0-9_./@+:-]+", phase)
                or not re.fullmatch(r"0?[0-7]{3}", mode)):
            raise ValueError("invalid public ownership")
        seen.add(target)
        mode = mode.zfill(4)
        if (kind in PACK_KINDS and PUBLIC.fullmatch(target)
                and mode in MODES and members[member][0] <= FILE_LIMIT):
            result[target] = (member, mode, *members[member])
    return result


def public_bytes(root, target, expected):
    member, mode, size, digest = expected
    # Open only the exact root-owned path. Intermediate symlinks and writable
    # ancestry are ineligible; a private file never enters a temporary pack.
    fd = os.open(root, os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        parts = target.lstrip("/").split("/")
        for part in parts[:-1]:
            child = os.open(part, os.O_DIRECTORY | os.O_NOFOLLOW, dir_fd=fd)
            os.close(fd)
            fd = child
            info = os.fstat(fd)
            if info.st_uid != 0 or info.st_gid != 0 or info.st_mode & 0o022:
                return None
        leaf = os.open(parts[-1], os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=fd)
        with os.fdopen(leaf, "rb") as stream:
            before = os.fstat(stream.fileno())
            if (not stat.S_ISREG(before.st_mode) or before.st_uid != 0
                    or before.st_gid != 0 or before.st_nlink != 1
                    or stat.S_IMODE(before.st_mode) != MODES[mode]
                    or before.st_size != size):
                return None
            data = stream.read(size + 1)
            if (len(data) != size or fingerprint(os.fstat(stream.fileno())) != fingerprint(before)
                    or hashlib.sha256(data).hexdigest() != digest):
                return None
            return data
    except OSError:
        return None
    finally:
        os.close(fd)


def tar_bytes(archive, name, data):
    info = tarfile.TarInfo(name)
    info.size = len(data)
    info.mode = 0o600
    info.uid = info.gid = info.mtime = 0
    archive.addfile(info, io.BytesIO(data))


def capture(root, work, key):
    raw, members = manifest(work / "payload.manifest")
    owned = eligible_ownership(work / "ownership.tsv", members)
    rows = []
    total = 0
    with (work / "overlay.tar").open("xb") as output:
        os.fchmod(output.fileno(), 0o600)
        with tarfile.open(fileobj=output, mode="w", format=tarfile.USTAR_FORMAT) as archive:
            for target, expected in sorted(owned.items()):
                if len(rows) >= COUNT_LIMIT or total + expected[2] > TOTAL_LIMIT:
                    break
                data = public_bytes(root, target, expected)
                if data is None:
                    continue
                member, mode, size, digest = expected
                leaf = f"object.{len(rows)+1:05d}"
                tar_bytes(archive, leaf, data)
                rows.append(f"{target}\t{member}\t{mode}\t{size}\t{digest}\t{leaf}\n")
                total += size
            header = f"deployment-assets-v1\t{key}\t{hashlib.sha256(raw).hexdigest()}\n"
            tar_bytes(archive, "index.tsv", (header + "".join(rows)).encode("ascii"))
        output.flush()
        os.fsync(output.fileno())
    if not rows:
        raise ValueError("no byte-proven public files")
    if (work / "overlay.tar").stat().st_size > PACK_LIMIT:
        raise ValueError("public pack exceeds budget")
    print(f"public deployment files={len(rows)} bytes={total}")


def pack_member(archive, info, limit):
    if (not info.isreg() or info.type != tarfile.REGTYPE or info.pax_headers
            or info.sparse is not None or not 0 <= info.size <= limit
            or info.uid != 0 or info.gid != 0 or info.mode != 0o600):
        raise ValueError("invalid public pack object")
    stream = archive.extractfile(info)
    if stream is None:
        raise ValueError("missing public pack object")
    with stream:
        data = stream.read(limit + 1)
    if len(data) != info.size:
        raise ValueError("truncated public pack object")
    return data


def write_object(path, data, mode):
    fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
    with os.fdopen(fd, "wb") as stream:
        stream.write(data)
        stream.flush()
        os.fchown(stream.fileno(), 0, 0)
        os.fchmod(stream.fileno(), mode)
        # No inherited capabilities, ACLs or security attributes may travel
        # through the renderer's same-filesystem link optimization.
        for attr in os.listxattr(stream.fileno()):
            os.removexattr(stream.fileno(), attr)
        if os.listxattr(stream.fileno()):
            raise ValueError("public object has unexpected extended attributes")
        os.fsync(stream.fileno())


def restore(work, destination, key):
    old_raw, old = manifest(work / "old.manifest")
    current_raw, current = manifest(work / "current.manifest")
    owned = eligible_ownership(work / "ownership.tsv", old)
    pack = work / "overlay.tar"
    if not 0 < pack.stat().st_size <= PACK_LIMIT:
        raise ValueError("invalid public pack size")
    # Read a private, already digest-verified pack. Never extract paths.
    with tarfile.open(pack, "r:") as archive:
        objects = {}
        index = None
        total = 0
        for info in archive:
            if info.name == "index.tsv":
                if index is not None:
                    raise ValueError("duplicate public pack index")
                index = pack_member(archive, info, META_LIMIT)
            else:
                if (not OBJECT.fullmatch(info.name) or info.name in objects
                        or len(objects) >= COUNT_LIMIT or not info.isreg()
                        or info.size > FILE_LIMIT or info.size < 0
                        or (total := total + info.size) > TOTAL_LIMIT):
                    raise ValueError("invalid public pack membership")
                objects[info.name] = info
        if index is None or not objects:
            raise ValueError("missing public pack index")
        lines = index.decode("ascii").splitlines()
        expected_header = f"deployment-assets-v1\t{key}\t{hashlib.sha256(old_raw).hexdigest()}"
        if not lines or lines.pop(0) != expected_header or len(lines) != len(objects):
            raise ValueError("public pack identity mismatch")
        selected = []
        seen_targets, seen_objects = set(), set()
        for row in lines:
            target, member, mode, size, digest, leaf = row.split("\t")
            if (target in seen_targets or leaf in seen_objects or leaf not in objects
                    or not re.fullmatch(r"0|[1-9][0-9]{0,8}", size)
                    or owned.get(target) != (member, mode, int(size), digest)
                    or objects[leaf].size != int(size)):
                raise ValueError("public pack ownership mismatch")
            seen_targets.add(target)
            seen_objects.add(leaf)
            data = pack_member(archive, objects[leaf], FILE_LIMIT)
            if hashlib.sha256(data).hexdigest() != digest:
                raise ValueError("public pack content mismatch")
            if current.get(member) == (int(size), digest):
                selected.append((row, leaf, mode))
        if not selected:
            return
        destination.mkdir(mode=0o700)
        for row, leaf, mode in selected:
            data = pack_member(archive, objects[leaf], FILE_LIMIT)
            # Archive identity was verified before use; recheck exact bytes
            # when materializing the selected object after full preflight.
            if hashlib.sha256(data).hexdigest() != row.split("\t")[4]:
                raise ValueError("public pack changed while restoring")
            write_object(destination / leaf, data, MODES[mode])
        header = f"deployment-assets-v1\t{key}\t{hashlib.sha256(current_raw).hexdigest()}\n"
        write_object(destination / "index.tsv",
                     (header + "".join(row + "\n" for row, _, _ in selected)).encode("ascii"), 0o600)
        print(f"public deployment restored objects={len(selected)}")


def private_workspace(path):
    if not path.is_absolute():
        raise ValueError("private deployment workspace required")
    info = path.lstat()
    if (not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or stat.S_IMODE(info.st_mode) != 0o700 or path.resolve() != path):
        raise ValueError("unsafe deployment workspace")
    return path


def main():
    if len(sys.argv) not in (4, 5) or os.geteuid() != 0 or not DIGEST.fullmatch(sys.argv[3]):
        raise ValueError("invalid deployment asset arguments")
    action, work, key = sys.argv[1:4]
    work = private_workspace(Path(work))
    if action == "capture" and len(sys.argv) == 4:
        capture(Path("/"), work, key)
    elif action == "restore" and len(sys.argv) == 5:
        destination = Path(sys.argv[4])
        if destination != work / "restored":
            raise ValueError("invalid deployment asset destination")
        restore(work, destination, key)
    else:
        raise ValueError("unknown deployment asset action")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, UnicodeError, tarfile.TarError):
        # Do not log paths, source bytes or content-derived private values.
        print("public deployment asset pack unavailable", file=sys.stderr)
        sys.exit(1)
