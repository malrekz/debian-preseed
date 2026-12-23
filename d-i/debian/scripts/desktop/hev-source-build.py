#!/usr/bin/env python3
"""Installer-only extraction, binary authentication, and ELF admission of pinned HEV releases."""

import hashlib
import os
import re
import shutil
import stat
import struct
import sys
import tarfile
from pathlib import Path, PurePosixPath


ENGINES = {"hev-socks5-tproxy", "hev-socks5-tunnel", "hev-socks5-server"}
ALLOWED_LOADERS = {
    b"/lib64/ld-linux-x86-64.so.2\0",
    b"/lib/ld-musl-x86_64.so.1\0",
}


def trusted_regular(path, maximum, executable=False):
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_CLOEXEC | os.O_NONBLOCK)
    stream = os.fdopen(fd, "rb")
    try:
        info = os.fstat(fd)
        if (not stat.S_ISREG(info.st_mode) or info.st_nlink != 1
                or info.st_uid != os.geteuid() or info.st_gid != os.getegid()
                or info.st_mode & 0o6022 or not 0 < info.st_size <= maximum
                or (executable and not info.st_mode & 0o111)):
            raise ValueError("unsafe HEV input file")
        return stream
    except BaseException:
        stream.close()
        raise


def snapshot(stream):
    info = os.fstat(stream.fileno())
    return (info.st_dev, info.st_ino, info.st_size, info.st_mtime_ns, info.st_ctime_ns)


def extract_source(archive, destination, engine, version, digest, maximum, extracted_max):
    if (engine not in ENGINES or not re.fullmatch(r"[0-9]+\.[0-9]+\.[0-9]+", version)
            or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not 512 <= maximum <= 16777216
            or not maximum <= extracted_max <= 67108864):
        raise ValueError("invalid HEV release contract")
    destination = Path(destination)
    destination.mkdir(mode=0o700, exist_ok=False)
    try:
        with trusted_regular(archive, maximum) as stream:
            before = snapshot(stream)
            if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("HEV source digest mismatch")
            if snapshot(stream) != before:
                raise ValueError("HEV archive changed during verification")
            stream.seek(0)
            total = 0
            seen = set()
            with tarfile.open(fileobj=stream, mode="r:xz") as bundle:
                for member in bundle:
                    raw = member.name
                    path = PurePosixPath(raw)
                    if (path.is_absolute() or ".." in path.parts or "\x00" in raw
                            or "\\" in raw or any(ord(c) < 32 or ord(c) == 127 for c in raw)
                            or any(len(part) > 255 or part == ".git" for part in path.parts)
                            or len(raw) > 4096):
                        raise ValueError("unsafe HEV archive path")
                    if not path.parts:
                        if not member.isdir():
                            raise ValueError("invalid HEV archive root")
                        continue
                    if path in seen:
                        raise ValueError("duplicate HEV archive member")
                    seen.add(path)
                    out = destination.joinpath(*path.parts)
                    if member.isdir():
                        out.mkdir(mode=0o700, parents=True, exist_ok=True)
                        continue
                    if (not member.isfile() or member.issparse()
                            or member.size < 0 or member.size > extracted_max - total
                            or member.mode & 0o6000):
                        raise ValueError("unsupported HEV archive member")
                    total += member.size
                    out.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
                    source = bundle.extractfile(member)
                    if source is None:
                        raise ValueError("missing HEV archive member")
                    with source, out.open("xb") as target:
                        shutil.copyfileobj(source, target, 65536)
                    if out.stat().st_size != member.size:
                        raise ValueError("truncated HEV source member")
                    out.chmod(0o700 if member.mode & 0o111 else 0o600)
            if snapshot(stream) != before:
                raise ValueError("HEV archive changed during extraction")
        # Release bundles may be flat or carry the exact project/version
        # directory. Never search arbitrary nested trees for build scripts.
        if not (destination / "Makefile").is_file():
            entries = list(destination.iterdir())
            if (len(entries) != 1 or not entries[0].is_dir()
                    or entries[0].name not in {engine, f"{engine}-{version}"}):
                raise ValueError("unexpected HEV source root")
            nested = entries[0]
            for child in list(nested.iterdir()):
                child.rename(destination / child.name)
            nested.rmdir()
        if not (destination / "Makefile").is_file():
            raise ValueError("HEV release lacks Makefile")
    except BaseException:
        shutil.rmtree(destination)
        raise


def verify_binary(path, engine, digest, maximum):
    if (engine not in ENGINES or not re.fullmatch(r"[0-9a-f]{64}", digest)
            or not 512 <= maximum <= 16777216):
        raise ValueError("invalid HEV binary release contract")
    with trusted_regular(path, maximum, executable=False) as stream:
        before = snapshot(stream)
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest:
            raise ValueError("HEV binary digest mismatch")
        stream.seek(0)
        verify_program_headers(stream, before[2])
        if snapshot(stream) != before:
            raise ValueError("HEV binary changed during verification")


def verify_elf(path):
    with trusted_regular(path, 16777216, executable=True) as stream:
        before = snapshot(stream)
        verify_program_headers(stream, before[2])
        if snapshot(stream) != before:
            raise ValueError("HEV executable changed during verification")


def verify_program_headers(stream, size):
    interpreter = False
    header = stream.read(64)
    if len(header) != 64 or header[:7] != b'\x7fELF\x02\x01\x01':
        raise ValueError('expected little-endian ELF64')
    (_, kind, machine, version, entry, offset, _, _, ehsize, phsize,
     phcount, _, _, _) = struct.unpack('<16sHHIQQQIHHHHHH', header)
    if (kind not in (2, 3) or machine != 62 or version != 1
            or ehsize != 64 or phsize != 56 or not 1 <= phcount <= 128
            or offset < ehsize or offset + phsize * phcount > size):
        raise ValueError('invalid amd64 ELF headers')
    stream.seek(offset)
    table = stream.read(phsize * phcount)
    if len(table) != phsize * phcount:
        raise ValueError('truncated program headers')
    executable_entry = False
    for i in range(phcount):
        ptype, flags, pos, addr, _, filesz, memsz, _ = struct.unpack_from(
            '<IIQQQQQQ', table, phsize * i)
        if pos > size or filesz > size - pos:
            raise ValueError('segment exceeds ELF size')
        if ptype == 1:
            if filesz > memsz or flags & 3 == 3:
                raise ValueError('unsafe load segment')
            executable_entry |= bool(flags & 1 and addr <= entry < addr + filesz)
        elif ptype == 3:
            # HEV may be static or dynamically linked against glibc or musl on amd64.
            if interpreter or not 1 <= filesz <= 64:
                raise ValueError("invalid HEV interpreter")
            stream.seek(pos)
            if stream.read(filesz) not in ALLOWED_LOADERS:
                raise ValueError("foreign HEV interpreter")
            interpreter = True
        elif ptype == 0x6474e551 and flags & 1:
            raise ValueError('executable stack')
    if not executable_entry:
        raise ValueError('missing executable entry point')


def main(argv):
    if os.getuid() != 0 or os.geteuid() != 0 or os.getegid() != 0:
        raise ValueError("HEV installer helper requires root")
    if len(argv) == 9 and argv[1] == "extract":
        extract_source(*argv[2:7], int(argv[7]), int(argv[8]))
    elif len(argv) == 6 and argv[1] == "binary":
        verify_binary(argv[2], argv[3], argv[4], int(argv[5]))
    elif len(argv) == 3 and argv[1] == "elf":
        verify_elf(argv[2])
    else:
        raise ValueError("invalid HEV installer invocation")


if __name__ == "__main__":
    try:
        main(sys.argv)
    except (OSError, ValueError, tarfile.TarError) as exc:
        sys.exit(f"HEV release staging: {exc}")
