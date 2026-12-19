#!/usr/bin/env python3
"""Materialize Debian bootstrap archive inputs from a pinned offline catalog.

This preparation command does not change APT configuration, devices, boot
loaders, or the installer. Native d-i and debootstrap qualification is separate.
By default it performs no network access; --fetch-missing explicitly permits
acquiring exact public, digest-pinned Debian archive objects during preparation.
"""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
from email.utils import parsedate_to_datetime
import hashlib
import json
import os
from pathlib import Path
import re
import sys
import tarfile
import tempfile
import time
import urllib.request
from urllib.parse import urlsplit

sys.dont_write_bytecode = True
sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline import PublicHTTPSConnection, package_paragraphs, pool_url, release_metadata, safe_relative
from offline_apt_replay import MAX_OBJECT, absolute, clone_verified, digest, directory, regular

MIRROR = "https://mirrors.glesys.net/debian"
SUITES = ("forky", "trixie")
ARCHES = ("amd64",)
MAX_BUNDLE = 512 * 1024**2
MAX_CATALOG = 32 * 1024**2
MAX_INDEX = 256 * 1024**2
MAX_RELEASE = 4 * 1024**2
CHUNK = 1024**2


def read_bundle(bundle: Path, expected: str) -> dict[str, bytes]:
    """Read only bounded data members; never extract executable bundle content."""
    result = {}
    seen = set()
    total = 0
    with regular(bundle, MAX_BUNDLE) as (stream, before):
        if hashlib.file_digest(stream, "sha256").hexdigest() != digest(expected):
            raise ValueError("trusted source bundle digest mismatch")
        stream.seek(0)
        with tarfile.open(fileobj=stream, mode="r|gz") as archive:
            for member in archive:
                safe_relative(member.name)
                if member.name in seen or not member.isfile() or member.size < 0:
                    raise ValueError("invalid or duplicate source bundle member")
                seen.add(member.name)
                total += member.size
                if len(seen) > 10000 or total > MAX_BUNDLE:
                    raise ValueError("source bundle exceeds expanded bounds")
                if member.name in ("official.json", "bundle.json"):
                    limit = MAX_CATALOG
                elif re.fullmatch(r"metadata/repositories/[0-9a-f]{24}/release(?:\.gpg)?", member.name):
                    limit = MAX_RELEASE
                else:
                    continue
                if not 0 < member.size <= limit:
                    raise ValueError("source bundle data member exceeds limit")
                with archive.extractfile(member) as source:
                    data = source.read(limit + 1)
                if len(data) != member.size:
                    raise ValueError("source bundle member size mismatch")
                result[member.name] = data
        after = os.fstat(stream.fileno())
        if (before.st_size, before.st_mtime_ns, before.st_ctime_ns) != (
                after.st_size, after.st_mtime_ns, after.st_ctime_ns):
            raise ValueError("source bundle changed during preparation")
    if json.loads(result["bundle.json"])["format"] != 3:
        raise ValueError("unsupported source bundle format")
    return result


def private_child(parent: Path, name: str) -> Path:
    child = parent / name
    with directory(parent, private=True):
        child.mkdir(mode=0o700, exist_ok=True)
    with directory(child, private=True):
        pass
    return child


def native_path(root: Path, relative: str) -> Path:
    safe_relative(relative)
    target = root / relative
    target.parent.mkdir(parents=True, mode=0o755, exist_ok=True)
    return target


def write_bytes(root: Path, relative: str, data: bytes):
    target = native_path(root, relative)
    with target.open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())
    target.chmod(0o444)


def official_repository(bundle, suite, arch):
    catalog = json.loads(bundle["official.json"])
    if catalog["format"] != 3 or catalog["mirror"] != MIRROR:
        raise ValueError("unsupported Debian catalog")
    repos = [repo for repo in catalog["repositories"]
             if repo["official"] and repo["url"] == MIRROR and repo["archive"] == suite
             and repo["status"] == "available" and arch in repo["architectures"]]
    if len(repos) != 1 or not re.fullmatch(r"[0-9a-f]{24}", repos[0]["id"]):
        raise ValueError("exact bootstrap repository unavailable")
    repo = repos[0]
    evidence = "metadata/repositories/" + repo["id"] + "/release"
    raw = bundle[evidence]
    release = repo["release"]
    if hashlib.sha256(raw).hexdigest() != digest(release["sha256"]):
        raise ValueError("release evidence mismatch")
    prefix = "dists/" + suite + "/"
    if release["url"] not in (MIRROR + "/" + prefix + "InRelease", MIRROR + "/" + prefix + "Release"):
        raise ValueError("unexpected bootstrap Release URI")
    fields, hashes = release_metadata(raw)
    if fields.get("Codename") != suite:
        raise ValueError("bootstrap Release codename mismatch")
    now = datetime.now(timezone.utc)
    for name in ("Date", "Valid-Until"):
        if name in fields:
            stamp = parsedate_to_datetime(fields[name])
            if stamp.tzinfo is None or (name == "Date" and (stamp - now).total_seconds() > 86400) or (
                    name == "Valid-Until" and stamp < now):
                raise ValueError("bootstrap Release outside its signed validity interval")
    return catalog, repo, prefix, evidence, raw, fields, hashes


class PublicArchive:
    """Explicit preparation-only transport; same public mirror, no proxies."""

    def __init__(self, maximum, seconds):
        self.remaining = maximum
        self.deadline = time.monotonic() + seconds

        class HTTPS(urllib.request.HTTPSHandler):
            def https_open(self, request):
                return self.do_open(PublicHTTPSConnection, request)

        class NoRedirect(urllib.request.HTTPRedirectHandler):
            def redirect_request(self, *args, **kwargs):
                return None

        self.opener = urllib.request.build_opener(
            HTTPS(), NoRedirect(), urllib.request.ProxyHandler({}))

    def download(self, url, target, expected, length):
        if not url.startswith(MIRROR + "/") or urlsplit(url).query or urlsplit(url).fragment:
            raise ValueError("unexpected archive download URL")
        if length > self.remaining:
            raise ValueError("archive preparation download budget exhausted")
        request = urllib.request.Request(url, headers={"User-Agent": "debian-offline-preparation/1"})
        remaining = self.deadline - time.monotonic()
        if remaining <= 0:
            raise ValueError("archive preparation deadline exhausted")
        hasher = hashlib.sha256()
        total = 0
        with self.opener.open(request, timeout=min(30, remaining)) as response:
            if response.status != 200 or response.geturl() != url:
                raise ValueError("archive response is not the selected object")
            with target.open("xb") as output:
                while block := response.read(CHUNK):
                    total += len(block)
                    self.remaining -= len(block)
                    if total > length or self.remaining < 0 or time.monotonic() > self.deadline:
                        raise ValueError("archive response exceeds preparation bounds")
                    hasher.update(block)
                    output.write(block)
                if total != length or hasher.hexdigest() != expected:
                    raise ValueError("download differs from pinned archive object")
                output.flush()
                os.fsync(output.fileno())
        target.chmod(0o600)


def package_row(row, kind):
    filename = row["filename"].removeprefix("./")
    safe_relative(filename)
    if not filename.startswith("pool/") or not filename.endswith("." + kind):
        raise ValueError("invalid archive package filename")
    expected = digest(row["sha256"])
    length = int(row["size"])
    if not 0 < length <= MAX_OBJECT:
        raise ValueError("invalid archive package size")
    return filename, expected, length


def prepare(bundle_path, bundle_pin, metadata_cache, cache, suite, arch,
            output, allow_copy=False, fetch_missing=False,
            max_download_bytes=32 * 1024**3, deadline_seconds=1800):
    if os.geteuid() != 0 or suite not in SUITES or arch not in ARCHES:
        raise ValueError("root and an explicit supported suite/architecture are required")
    if output.exists() or output.is_symlink():
        raise ValueError("bootstrap mirror output must not exist")
    bundle = read_bundle(bundle_path, bundle_pin)
    catalog, repo, prefix, evidence, release, fields, hashes = official_repository(bundle, suite, arch)
    with directory(cache, private=True), directory(output.parent, private=True):
        if metadata_cache is not None:
            with directory(metadata_cache, private=True):
                pass
        objects = private_child(private_child(cache, "apt"), "objects")
        retained = private_child(private_child(cache, "offline"), "apt-retained")
        transport = PublicArchive(max_download_bytes, deadline_seconds) if fetch_missing else None
        lock = output.parent / ("." + output.name + ".bootstrap-lock")
        lock.mkdir(mode=0o700)
        try:
            if output.exists() or output.is_symlink():
                raise ValueError("bootstrap mirror output already exists")
            with tempfile.TemporaryDirectory(prefix=".bootstrap-media-", dir=output.parent) as temp:
                stage = Path(temp) / "mirror"
                stage.mkdir(mode=0o755)
                rows = {}
                packages = {}

                def pin(expected):
                    marker = retained / expected
                    if marker.exists() or marker.is_symlink():
                        with regular(marker, 65, private=True):
                            pass
                        return
                    with tempfile.NamedTemporaryFile(dir=retained, prefix=".pin-", delete=False) as stream:
                        temporary = Path(stream.name)
                        stream.write((expected + "\n").encode("ascii"))
                        stream.flush()
                        os.fsync(stream.fileno())
                    try:
                        os.replace(temporary, marker)
                    finally:
                        temporary.unlink(missing_ok=True)

                def materialize(relative, expected, length, url, metadata=False):
                    safe_relative(relative)
                    digest(expected)
                    if not 0 < length <= MAX_OBJECT:
                        raise ValueError("invalid object length")
                    if relative in rows:
                        if rows[relative] != (expected, length):
                            raise ValueError("conflicting archive pathname")
                        return stage / relative
                    target = native_path(stage, relative)
                    source = objects / expected
                    if not source.exists() and not source.is_symlink():
                        metadata_source = (metadata_cache / ("url-" + hashlib.sha256(url.encode()).hexdigest())
                                           if metadata and metadata_cache is not None else None)
                        with tempfile.TemporaryDirectory(prefix=".acquire-", dir=objects) as scratch:
                            temporary = Path(scratch) / "object"
                            if metadata_source is not None and (metadata_source.exists() or metadata_source.is_symlink()):
                                clone_verified(metadata_source, temporary, expected, length, allow_copy)
                                temporary.chmod(0o600)
                            elif transport is not None:
                                transport.download(url, temporary, expected, length)
                            else:
                                raise ValueError("missing local archive object: " + relative)
                            # Atomically publish exact authenticated bytes. A
                            # concurrent publisher of the same digest is harmless.
                            os.replace(temporary, source)
                    clone_verified(source, target, expected, length, allow_copy)
                    target.chmod(0o444)
                    pin(expected)
                    rows[relative] = (expected, length)
                    return target

                release_leaf = repo["release"]["url"].rsplit("/", 1)[1]
                write_bytes(stage, prefix + release_leaf, release)
                rows[prefix + release_leaf] = (hashlib.sha256(release).hexdigest(), len(release))
                if release_leaf == "Release":
                    signature = bundle[evidence + ".gpg"]
                    write_bytes(stage, prefix + "Release.gpg", signature)
                    rows[prefix + "Release.gpg"] = (hashlib.sha256(signature).hexdigest(), len(signature))

                # Copy the signed original binary indexes, not a re-signed or
                # rewritten reduced Packages file. Include the native .gz
                # variant when available for d-i clients.
                selected = {}
                udeb_indexes = 0
                for index in repo["indexes"]:
                    if index["type"] not in ("deb", "udeb") or index["architecture"] not in (arch, "all"):
                        continue
                    if not index["url"].startswith(MIRROR + "/" + prefix):
                        raise ValueError("index outside bootstrap archive")
                    leaf = index["url"][len(MIRROR + "/" + prefix):]
                    safe_relative(leaf)
                    if hashes.get(leaf) != (digest(index["sha256"]), int(index["size"])):
                        raise ValueError("catalog index differs from signed Release")
                    base = re.sub(r"\.(?:xz|gz)$", "", leaf)
                    if base in selected:
                        if selected[base] != index["type"]:
                            raise ValueError("conflicting index type")
                        continue
                    selected[base] = index["type"]
                    # The original catalog's exact index is mandatory.
                    # Debian Release may advertise uncompressed checksums
                    # without serving that representation as an HTTP file.
                    # Do not download every equivalent representation.
                    variants = [leaf]
                    alternate = base + ".gz"
                    if alternate != leaf and alternate in hashes and hashes[alternate][1] > 0:
                        expected, _ = hashes[alternate]
                        alternate_url = MIRROR + "/" + prefix + alternate
                        alternate_cache = (metadata_cache / ("url-" + hashlib.sha256(
                            alternate_url.encode()).hexdigest()) if metadata_cache is not None else None)
                        if (transport is not None or (objects / expected).is_file()
                                or alternate_cache is not None and alternate_cache.is_file()):
                            variants.append(alternate)
                        else:
                            print("bootstrap archive: gzip variant not retained: " + prefix + alternate,
                                  file=sys.stderr)
                    parsed = None
                    for name in variants:
                        expected, length = hashes[name]
                        if length > MAX_INDEX:
                            raise ValueError("bootstrap index exceeds limit")
                        url = MIRROR + "/" + prefix + name
                        path = materialize(prefix + name, expected, length, url, metadata=True)
                        if fields.get("Acquire-By-Hash", "").lower() == "yes":
                            by_hash = name.rsplit("/", 1)[0] + "/by-hash/SHA256/" + expected
                            materialize(prefix + by_hash, expected, length, url, metadata=True)
                        if parsed is None:
                            parsed = (path, name)
                    if index["type"] == "udeb":
                        udeb_indexes += 1
                        # Hardware/anna may request udebs outside the authored
                        # package roots. Retain every udeb for this native arch.
                        path, name = parsed
                        with path.open("rb") as stream:
                            data = stream.read(MAX_INDEX + 1)
                        if len(data) > MAX_INDEX:
                            raise ValueError("udeb index exceeds limit")
                        for row in package_paragraphs(data, name, {"filename", "sha256", "size", "architecture"}):
                            if row["architecture"] not in (arch, "all"):
                                continue
                            filename, expected, length = package_row(row, "udeb")
                            if filename in packages and packages[filename] != (expected, length):
                                raise ValueError("conflicting udeb package pathname")
                            packages[filename] = (expected, length)
                if not udeb_indexes:
                    raise ValueError("native installer udeb index absent")

                # Reuse the compiled, dependency-aware ordinary Debian package
                # catalog; it is not a substitute for native debootstrap/APT.
                for row in catalog["packages"]:
                    if row["repository"] != repo["id"] or row["type"] != "deb" or row["architecture"] not in (arch, "all"):
                        continue
                    filename, expected, length = package_row(row, "deb")
                    if row["url"] != pool_url(MIRROR, filename):
                        raise ValueError("catalog package URI mismatch")
                    if filename in packages and packages[filename] != (expected, length):
                        raise ValueError("conflicting package pathname")
                    packages[filename] = (expected, length)
                if not packages or len(packages) > 100000:
                    raise ValueError("bootstrap package inventory outside bounds")
                for count, (filename, (expected, length)) in enumerate(sorted(packages.items()), 1):
                    materialize(filename, expected, length, pool_url(MIRROR, filename))
                    if count % 100 == 0:
                        print("bootstrap archive objects retained: " + str(count), flush=True)

                # Commit only a fully materialized *candidate* for the selected
                # inventory. No native boot or dependency qualification implied.
                header = ["bootstrap-media-v1", suite, arch, bundle_pin, "unqualified"]
                content = ["|".join(header)]
                content.extend(f"{expected}|{length}|{relative}"
                               for relative, (expected, length) in sorted(rows.items()))
                receipt = ("\n".join(content) + "\n").encode("ascii")
                write_bytes(stage, ".offline-bootstrap.tsv", receipt)
                with directory(stage) as fd:
                    os.fsync(fd)
                os.rename(stage, output)
                with directory(output.parent, private=True) as fd:
                    os.fsync(fd)
                return hashlib.sha256(receipt).hexdigest(), len(packages)
        finally:
            lock.rmdir()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--bundle", type=Path, required=True)
    parser.add_argument("--bundle-sha256", required=True)
    parser.add_argument("--metadata-cache", type=Path)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--suite", choices=SUITES, required=True)
    parser.add_argument("--arch", choices=ARCHES, required=True)
    destination = parser.add_mutually_exclusive_group(required=True)
    destination.add_argument("--output", type=Path)
    destination.add_argument("--publish-cache", action="store_true",
                             help="publish immutable bootstrap media below the cache")
    parser.add_argument("--allow-copy", action="store_true")
    parser.add_argument("--fetch-missing", action="store_true")
    parser.add_argument("--max-download-bytes", type=int, default=32 * 1024**3)
    parser.add_argument("--deadline-seconds", type=int, default=1800)
    args = parser.parse_args()
    if not 0 < args.max_download_bytes <= 1024**4 or not 1 <= args.deadline_seconds <= 86400:
        parser.error("invalid preparation budget")
    def materialize(output: Path):
        return prepare(
            absolute(args.bundle), digest(args.bundle_sha256),
            absolute(args.metadata_cache) if args.metadata_cache is not None else None,
            absolute(args.cache), args.suite, args.arch, output,
            args.allow_copy, args.fetch_missing, args.max_download_bytes, args.deadline_seconds)

    if args.publish_cache:
        parent = absolute(args.cache)
        for name in ("offline", "bootstrap", args.suite, args.arch):
            parent = private_child(parent, name)
        with tempfile.TemporaryDirectory(prefix=".publish-", dir=parent) as work:
            stage = Path(work) / "media"
            pin, count = materialize(stage)
            output = parent / pin
            if output.exists() or output.is_symlink():
                raise ValueError("bootstrap publication already exists")
            os.rename(stage, output)
            with directory(parent, private=True) as fd:
                os.fsync(fd)
        print(f"bootstrap-media-path={output}")
    else:
        pin, count = materialize(absolute(args.output))
    print(f"bootstrap-media-manifest-sha256={pin} packages={count} qualification=unqualified")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, EOFError) as error:
        print("offline bootstrap media preparation failed: " + str(error), file=sys.stderr)
        raise SystemExit(1)
