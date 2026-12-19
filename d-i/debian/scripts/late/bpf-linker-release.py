#!/usr/bin/python3
"""Prepare the upstream public BPF linker release and its replay inputs."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path, PurePosixPath
import re
import struct
import subprocess
import sys
import tarfile
import zipfile

API = "https://api.github.com/repos/aya-rs/bpf-linker/releases/latest"
REPOSITORY = "https://github.com/aya-rs/bpf-linker/releases/download/"
ASSET = "bpf-linker-x86_64-unknown-linux-musl.tar.zst"
METADATA_LIMIT = 4 * 1024**2
ARCHIVE_LIMIT = 512 * 1024**2
EXPANDED_LIMIT = 1024**3
CHUNK = 1024**2


def asset_identity(data: bytes) -> tuple[str, str, int]:
    if not 0 < len(data) <= METADATA_LIMIT:
        raise ValueError("invalid release metadata length")
    release = json.loads(data)
    tag = release["tag_name"]
    if (release.get("draft") is not False or release.get("prerelease") is not False
            or not re.fullmatch(r"v?\d+\.\d+\.\d+", tag)):
        raise ValueError("expected an upstream stable release")
    assets = [asset for asset in release["assets"] if asset.get("name") == ASSET]
    if len(assets) != 1:
        raise ValueError("expected one official Linux x86_64 asset")
    asset = assets[0]
    digest = asset["digest"]
    size = asset["size"]
    url = asset["browser_download_url"]
    if (asset.get("state") != "uploaded" or url != REPOSITORY + tag + "/" + ASSET
            or not re.fullmatch(r"sha256:[0-9a-f]{64}", digest)
            or type(size) is not int or not 0 < size <= ARCHIVE_LIMIT):
        raise ValueError("upstream release has no usable public SHA-256 identity")
    return url, digest.removeprefix("sha256:"), size


def acquire(curl: str, url: str, destination: Path, limit: int) -> None:
    subprocess.run([curl, "--disable", "--fail", "--silent", "--show-error", "--location",
                    "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
                    "--connect-timeout", "15", "--max-time", "300", "--retry", "2",
                    "--max-filesize", str(limit), "--output", str(destination), url],
                   check=True, timeout=330, stdin=subprocess.DEVNULL)
    if not 0 < destination.stat().st_size <= limit:
        raise ValueError("release download exceeds size ceiling")


def copy_bounded(source, target, maximum: int, expected: str | None = None) -> int:
    digest = hashlib.sha256()
    size = 0
    while chunk := source.read(CHUNK):
        size += len(chunk)
        if size > maximum:
            raise ValueError("release input exceeds size ceiling")
        digest.update(chunk)
        target.write(chunk)
    if expected is not None and (size != maximum or digest.hexdigest() != expected):
        raise ValueError("release SHA-256 or size mismatch")
    return size


def extract_binary(zstd: str, archive: Path, directory: Path) -> None:
    # Bound expanded bytes before letting the tar parser examine members.
    expanded = directory / "expanded.tar"
    with subprocess.Popen([zstd, "-q", "-d", "-c", "--", str(archive)],
                          stdout=subprocess.PIPE, stdin=subprocess.DEVNULL) as child:
        try:
            with expanded.open("xb") as target:
                copy_bounded(child.stdout, target, EXPANDED_LIMIT)
        except BaseException:
            child.kill()
            raise
        if child.wait() != 0:
            raise ValueError("invalid compressed upstream archive")
    selected = directory / "bpf-linker"
    names = set()
    with tarfile.open(expanded, "r:") as source:
        for member in source:
            name = member.name.removeprefix("./")
            if name in (".", "") and member.isdir():
                continue
            path = PurePosixPath(name)
            if (path.is_absolute() or ".." in path.parts or str(path) != name or name in names
                    or len(names) >= 64 or not (member.isdir() or member.isfile())
                    or member.issparse()):
                raise ValueError("unsafe upstream release archive member")
            names.add(name)
            if name != "bpf-linker":
                continue
            if not member.isfile() or not 0 < member.size <= EXPANDED_LIMIT:
                raise ValueError("invalid BPF linker binary member")
            stream = source.extractfile(member)
            if stream is None:
                raise ValueError("missing BPF linker binary bytes")
            with stream, selected.open("xb") as target:
                if copy_bounded(stream, target, member.size) != member.size:
                    raise ValueError("truncated BPF linker binary")
    expanded.unlink()
    with selected.open("rb") as binary:
        header = binary.read(20)
    if (len(header) != 20 or header[:6] != b"\x7fELF\x02\x01"
            or struct.unpack_from("<H", header, 18)[0] != 62):
        raise ValueError("BPF linker archive is not an x86_64 ELF executable")
    selected.chmod(0o444)


def prepare(mode: str, directory: Path, curl: str, zstd: str) -> None:
    metadata = directory / "release.json"
    archive = directory / ASSET
    bundle = directory / "inputs.zip"
    if mode == "capture":
        acquire(curl, API, metadata, METADATA_LIMIT)
        url, digest, size = asset_identity(metadata.read_bytes())
        acquire(curl, url, archive, size)
        with archive.open("rb") as stream:
            if archive.stat().st_size != size or hashlib.file_digest(stream, "sha256").hexdigest() != digest:
                raise ValueError("BPF linker release SHA-256 or size mismatch")
        with zipfile.ZipFile(bundle, "x", compression=zipfile.ZIP_STORED) as output:
            output.write(metadata, "release.json")
            output.write(archive, ASSET)
        bundle.chmod(0o600)
    else:
        if not 0 < bundle.stat().st_size <= ARCHIVE_LIMIT + METADATA_LIMIT + 65536:
            raise ValueError("invalid BPF linker input bundle length")
        with zipfile.ZipFile(bundle) as inputs:
            if sorted(inputs.namelist()) != sorted(["release.json", ASSET]):
                raise ValueError("unexpected BPF linker input bundle members")
            with inputs.open("release.json") as source, metadata.open("xb") as target:
                copy_bounded(source, target, METADATA_LIMIT)
            _, digest, size = asset_identity(metadata.read_bytes())
            with inputs.open(ASSET) as source, archive.open("xb") as target:
                copy_bounded(source, target, size, digest)
    extract_binary(zstd, archive, directory)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("capture", "restore"))
    parser.add_argument("directory", type=Path)
    parser.add_argument("curl")
    parser.add_argument("zstd")
    args = parser.parse_args()
    try:
        prepare(args.mode, args.directory, args.curl, args.zstd)
    except (OSError, ValueError, KeyError, TypeError, subprocess.SubprocessError,
            tarfile.TarError, zipfile.BadZipFile) as exc:
        print(f"BPF linker release preparation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
