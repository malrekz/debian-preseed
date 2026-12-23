#!/usr/bin/python3
"""Capture or replay the original Rustup distribution inputs for one toolchain.

Only the native v2 manifest, its checksum, and the selected compressed public
component archives are stored. No account home, installed binaries, registry
credentials, or installer scripts are accepted as input.
"""
from __future__ import annotations

import argparse
import hashlib
from pathlib import Path
import re
import subprocess
import sys
import tomllib
import urllib.parse
import zipfile

ORIGIN = "https://static.rust-lang.org"
LIMIT = 2 * 1024**3
MANIFEST_LIMIT = 16 * 1024**2
CHUNK = 1024**2
HEX = re.compile(r"[0-9a-f]{64}")
CHANNEL = re.compile(r"(?:nightly|beta|stable)(?:-\d{4}-\d{2}-\d{2})?|\d+\.\d+\.\d+")
# Rust architecture names include underscores, notably the selected x86_64.
TRIPLE = re.compile(r"[a-z0-9]+(?:_[a-z0-9]+)*(?:-[a-z0-9]+(?:_[a-z0-9]+)*){2,4}")


def manifest_paths(toolchain: str) -> tuple[str, str]:
    if not CHANNEL.fullmatch(toolchain):
        raise ValueError("unsupported Rustup channel")
    channel, _, date = toolchain.partition("-")
    base = f"dist/{date}/channel-rust-{channel}.toml" if date else f"dist/channel-rust-{channel}.toml"
    return base, base + ".sha256"


def verify_manifest(data: bytes, checksum: bytes, triple: str) -> dict[str, str]:
    if not 0 < len(data) <= MANIFEST_LIMIT or not 0 < len(checksum) <= 1024:
        raise ValueError("Rustup metadata exceeds size ceiling")
    pin = checksum.decode("ascii").split()[0]
    if not HEX.fullmatch(pin) or hashlib.sha256(data).hexdigest() != pin:
        raise ValueError("Rustup distribution manifest checksum mismatch")
    manifest = tomllib.loads(data.decode("utf-8"))
    if manifest.get("manifest-version") != "2":
        raise ValueError("unsupported Rustup manifest version")
    if not TRIPLE.fullmatch(triple):
        raise ValueError("invalid Rustup target triple")
    date = manifest["date"]
    if not re.fullmatch(r"\d{4}-\d{2}-\d{2}", date):
        raise ValueError("invalid Rustup release date")
    packages = manifest["pkg"]
    rust = packages["rust"]["target"][triple]
    if rust.get("available") is not True:
        raise ValueError("Rustup target is unavailable")
    minimal = manifest["profiles"]["minimal"]
    required = {"rustc", "cargo", "rust-std"}
    explicit = ("rustfmt", "rust-src")
    if (not isinstance(minimal, list) or not 1 <= len(minimal) <= 64
            or any(not isinstance(item, str) or not re.fullmatch(r"[a-z0-9][a-z0-9-]*", item)
                   for item in minimal)
            or len(set(minimal)) != len(minimal) or not required.issubset(minimal)):
        raise ValueError("invalid Rustup minimal profile")
    # Rustup's profile is release-wide, not a Linux package list. Project it
    # onto the selected host's component inventory (e.g. rust-mingw may be
    # listed in the profile but absent on Linux). Never omit the compiler,
    # standard library, Cargo or an explicitly requested component.
    renames = manifest.get("renames", {})
    rows = rust.get("components", []) + rust.get("extensions", [])
    result = {}
    for component in dict.fromkeys((*minimal, *explicit)):
        name = renames.get(component, {}).get("to", component)
        allowed = [row for row in rows
                   if row.get("pkg") == name and row.get("target") in (triple, "*")]
        if not allowed and component not in required and component not in explicit:
            continue
        if len(allowed) != 1:
            raise ValueError(f"missing or ambiguous Rustup component: {component}")
        selected = packages[name]["target"][allowed[0]["target"]]
        if selected.get("available") is not True:
            raise ValueError(f"unavailable Rustup component: {component}")
        # Match the native Rustup 1.29+ compression preference.
        for url_key, hash_key in (("zst_url", "zst_hash"), ("xz_url", "xz_hash"), ("url", "hash")):
            if url_key in selected and hash_key in selected:
                url, digest = selected[url_key], selected[hash_key]
                break
        else:
            raise ValueError(f"no Rustup archive for {component}")
        parsed = urllib.parse.urlsplit(url)
        path = parsed.path.removeprefix("/")
        if (parsed.scheme != "https" or parsed.netloc != "static.rust-lang.org"
                or parsed.query or parsed.fragment or not HEX.fullmatch(digest)
                or not re.fullmatch(r"dist/" + re.escape(date) + r"/[A-Za-z0-9._-]+\.tar\.(?:zst|xz|gz)", path)
                or path in result):
            raise ValueError("unexpected Rustup component archive identity")
        result[path] = digest
    return result


def download(curl: str, leaf: str, output: Path, maximum: int) -> None:
    output.parent.mkdir(parents=True, exist_ok=True)
    subprocess.run([curl, "--disable", "--fail", "--silent", "--show-error", "--location",
                    "--proto", "=https", "--proto-redir", "=https", "--tlsv1.2",
                    "--retry", "2", "--retry-delay", "2", "--connect-timeout", "15",
                    "--max-time", "600", "--max-filesize", str(maximum),
                    "--output", str(output), ORIGIN + "/" + leaf],
                   check=True, timeout=630, stdin=subprocess.DEVNULL)
    if not 0 < output.stat().st_size <= maximum:
        raise ValueError("Rustup download exceeds size ceiling")


def extract_member(archive: zipfile.ZipFile, leaf: str, output: Path, maximum: int,
                   expected: str | None = None) -> int:
    info = archive.getinfo(leaf)
    if info.compress_type != zipfile.ZIP_STORED or not 0 < info.file_size <= maximum:
        raise ValueError("invalid Rustup bundle member")
    output.parent.mkdir(parents=True, exist_ok=True)
    digest = hashlib.sha256()
    count = 0
    with archive.open(info) as source, output.open("xb") as target:
        while chunk := source.read(CHUNK):
            count += len(chunk)
            if count > info.file_size:
                raise ValueError("Rustup bundle member exceeds declared size")
            digest.update(chunk)
            target.write(chunk)
    if count != info.file_size or (expected is not None and digest.hexdigest() != expected):
        raise ValueError("Rustup bundle member checksum or length mismatch")
    return count


def prepare(mode: str, mirror: Path, bundle: Path, toolchain: str, triple: str, curl: str) -> None:
    metadata = manifest_paths(toolchain)
    mirror.mkdir(mode=0o700)
    if mode == "capture":
        download(curl, metadata[0], mirror / metadata[0], MANIFEST_LIMIT)
        download(curl, metadata[1], mirror / metadata[1], 1024)
        components = verify_manifest((mirror / metadata[0]).read_bytes(), (mirror / metadata[1]).read_bytes(), triple)
        total = sum((mirror / leaf).stat().st_size for leaf in metadata)
        for leaf, expected in components.items():
            output = mirror / leaf
            download(curl, leaf, output, LIMIT - total - 65536)
            with output.open("rb") as stream:
                if hashlib.file_digest(stream, "sha256").hexdigest() != expected:
                    raise ValueError("Rustup component checksum mismatch")
            total += output.stat().st_size
        with zipfile.ZipFile(bundle, "x", compression=zipfile.ZIP_STORED) as archive:
            for leaf in (*metadata, *components):
                archive.write(mirror / leaf, leaf)
        if bundle.stat().st_size > LIMIT:
            raise ValueError("Rustup distribution bundle exceeds size ceiling")
        bundle.chmod(0o600)
    else:
        if not 0 < bundle.stat().st_size <= LIMIT:
            raise ValueError("invalid Rustup bundle length")
        with zipfile.ZipFile(bundle, "r") as archive:
            infos = archive.infolist()
            if not 7 <= len(infos) <= 68 or len({info.filename for info in infos}) != len(infos):
                raise ValueError("unexpected Rustup bundle member count")
            total = extract_member(archive, metadata[0], mirror / metadata[0], MANIFEST_LIMIT)
            total += extract_member(archive, metadata[1], mirror / metadata[1], 1024)
            components = verify_manifest((mirror / metadata[0]).read_bytes(), (mirror / metadata[1]).read_bytes(), triple)
            if set(archive.namelist()) != {*metadata, *components}:
                raise ValueError("Rustup bundle does not match the selected manifest")
            for leaf, expected in components.items():
                total += extract_member(archive, leaf, mirror / leaf, LIMIT - total, expected)
    # Native Rustup runs under the managed account, with read-only public
    # inputs and its own writable RUSTUP_HOME. Never export the private cache.
    for path in mirror.rglob("*"):
        path.chmod(0o755 if path.is_dir() else 0o444)
    mirror.chmod(0o755)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("capture", "restore"))
    parser.add_argument("mirror", type=Path)
    parser.add_argument("bundle", type=Path)
    parser.add_argument("toolchain")
    parser.add_argument("triple")
    parser.add_argument("curl")
    args = parser.parse_args()
    try:
        prepare(args.mode, args.mirror, args.bundle, args.toolchain, args.triple, args.curl)
    except (OSError, ValueError, KeyError, TypeError, IndexError, subprocess.SubprocessError, zipfile.BadZipFile) as exc:
        print(f"Rustup distribution preparation failed: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
