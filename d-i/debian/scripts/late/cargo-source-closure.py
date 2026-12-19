#!/usr/bin/env python3
"""Native locked Cargo source capture and replay, run only as the managed account.

Capture only the exact public source tree, Cargo's vendored locked sources
and its generated source-replacement mapping. No Cargo home, credentials,
installed binaries, compiled objects, or user files are retained.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile
import tomllib
from urllib.parse import urlsplit

MAX_ARCHIVE = 2 * 1024**3
MAX_EXPANDED = 8 * 1024**3
MAX_FILE = 512 * 1024**2
MAX_MEMBERS = 180000
MAX_METADATA = 32 * 1024**2
GITHUB = re.compile(r"https://github\.com/[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+(?:\.git)?\Z")
HEX40 = re.compile(r"[a-f0-9]{40}\Z")
HEX64 = re.compile(r"[a-f0-9]{64}\Z")
VERSION = re.compile(r"[0-9]+\.[0-9]+\.[0-9]+\Z")
REGISTRIES = frozenset(("registry+https://github.com/rust-lang/crates.io-index",
                        "sparse+https://index.crates.io/"))


def run(argv, cwd, env, *, capture=False):
    return subprocess.run(argv, cwd=cwd, env=env, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE if capture else None,
                          check=True).stdout


def identity(tool, version, repository, commit):
    if tool not in ("dotslash", "uv") or not VERSION.fullmatch(version):
        raise ValueError("invalid Cargo package identity")
    if tool == "dotslash":
        if not GITHUB.fullmatch(repository) or not HEX40.fullmatch(commit):
            raise ValueError("invalid pinned public Git source")
    elif (repository, commit) != ("-", "-"):
        raise ValueError("uv requires the exact public crates.io version")
    return {"format": 1, "tool": tool, "version": version,
            "repository": repository, "commit": commit}


def safe_member(value):
    if (not value or len(value) > 1024 or value.startswith("/")
            or "\\" in value or any(ord(char) < 32 for char in value)
            or any(part in ("", ".", "..", ".git") for part in value.split("/"))):
        raise ValueError("unsafe Cargo source member")
    return PurePosixPath(value)


def extract_archive(archive, destination, roots):
    count, total, seen = 0, 0, set()
    with tarfile.open(archive, "r|*") as source:
        for member in source:
            name = safe_member(member.name.rstrip("/"))
            if name.parts[0] not in roots or name in seen:
                raise ValueError("unexpected or repeated Cargo source member")
            seen.add(name)
            count += 1
            if count > MAX_MEMBERS or member.size > MAX_FILE or member.size < 0:
                raise ValueError("Cargo source member exceeds bounds")
            target = destination.joinpath(*name.parts)
            if member.isdir():
                if member.size:
                    raise ValueError("nonempty directory record")
                target.mkdir(mode=0o700, parents=True, exist_ok=True)
                if not target.is_dir() or target.is_symlink():
                    raise ValueError("unsafe Cargo source directory")
                continue
            if not member.isreg() or member.issparse():
                raise ValueError("non-regular Cargo source member")
            total += member.size
            if total > MAX_EXPANDED:
                raise ValueError("Cargo source closure exceeds expanded-size limit")
            target.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
            data = source.extractfile(member)
            if data is None:
                raise ValueError("unreadable Cargo source member")
            with data, target.open("xb") as output:
                shutil.copyfileobj(data, output, 1024 * 1024)
            if target.stat().st_size != member.size:
                raise ValueError("truncated Cargo source member")
            target.chmod(0o700 if member.mode & 0o111 else 0o600)


def git_source(value):
    if not value.startswith("git+"):
        return False
    parsed = urlsplit(value[4:])
    base = f"{parsed.scheme}://{parsed.netloc}{parsed.path}"
    if not GITHUB.fullmatch(base) or not HEX40.fullmatch(parsed.fragment):
        return False
    return (not parsed.query or re.fullmatch(r"(?:rev|branch|tag)=[A-Za-z0-9_.%/-]+", parsed.query) is not None)


def public_lock(source):
    lock = source / "Cargo.lock"
    if not lock.is_file() or lock.is_symlink() or not 0 < lock.stat().st_size <= MAX_METADATA:
        raise ValueError("source requires a bounded native Cargo.lock")
    data = tomllib.loads(lock.read_text(encoding="utf-8"))
    packages = data.get("package", [])
    if not isinstance(packages, list) or not 0 < len(packages) <= 20000:
        raise ValueError("invalid native Cargo lockfile")
    for package in packages:
        origin = package.get("source")
        if origin is None:
            continue
        if origin in REGISTRIES:
            if not HEX64.fullmatch(package.get("checksum", "")):
                raise ValueError("Cargo registry package lacks a locked checksum")
        elif not isinstance(origin, str) or not git_source(origin):
            raise ValueError("Cargo source closure references an unsupported repository")


def render_vendor_mapping(data, vendor):
    if not 0 < len(data) <= MAX_METADATA:
        raise ValueError("invalid Cargo source replacement mapping size")
    mapping = tomllib.loads(data.decode("utf-8"))
    if mapping.keys() != {"source"} or not isinstance(mapping["source"], dict):
        raise ValueError("Cargo vendor produced unsupported configuration")
    sources = mapping["source"]
    if not 1 <= len(sources) <= 200 or "vendored-sources" not in sources:
        raise ValueError("missing Cargo vendor source mapping")
    lines = []
    for name, fields in sorted(sources.items()):
        if not isinstance(fields, dict) or not isinstance(name, str) or len(name) > 2048:
            raise ValueError("invalid Cargo source mapping")
        if name == "vendored-sources":
            if fields.keys() != {"directory"} or fields["directory"] != "vendor":
                raise ValueError("unexpected Cargo vendor directory")
            fields = {"directory": str(vendor)}
        else:
            if fields.get("replace-with") != "vendored-sources":
                raise ValueError("Cargo source does not resolve to local vendor inputs")
            if name == "crates-io":
                if fields.keys() != {"replace-with"}:
                    raise ValueError("unexpected crates.io replacement configuration")
            else:
                if set(fields) - {"git", "rev", "branch", "tag", "replace-with"}:
                    raise ValueError("unsupported Cargo Git replacement field")
                if not GITHUB.fullmatch(fields.get("git", "")):
                    raise ValueError("unsupported Cargo Git source replacement")
                for key in ("rev", "branch", "tag"):
                    if key in fields and not re.fullmatch(r"[A-Za-z0-9_.%/-]+", fields[key]):
                        raise ValueError("invalid Cargo Git source revision")
        lines.append("[source." + json.dumps(name) + "]")
        for key, value in sorted(fields.items()):
            if not isinstance(value, str):
                raise ValueError("non-string Cargo replacement value")
            lines.append(key + " = " + json.dumps(value))
    return ("\n".join(lines) + "\n").encode()


def archive_closure(work, output):
    count, total = 0, 0
    with tarfile.open(output, "x:gz", compresslevel=1) as archive:
        for root in ("identity.json", "vendor.toml", "source", "vendor"):
            start = work / root
            paths = [start]
            if start.is_dir():
                for directory, subdirs, files in os.walk(start, followlinks=False):
                    subdirs.sort()
                    files.sort()
                    paths.extend(Path(directory) / item for item in subdirs + files)
                    if len(paths) > MAX_MEMBERS:
                        raise ValueError("Cargo source member limit exceeded")
            for path in paths:
                name = str(path.relative_to(work))
                safe_member(name)
                info = path.lstat()
                if not (stat.S_ISDIR(info.st_mode) or stat.S_ISREG(info.st_mode)):
                    raise ValueError("Cargo closure contains an indirect or special file")
                if stat.S_ISREG(info.st_mode) and info.st_nlink != 1:
                    raise ValueError("Cargo closure contains a hard-linked file")
                count += 1
                total += info.st_size if stat.S_ISREG(info.st_mode) else 0
                if count > MAX_MEMBERS or total > MAX_EXPANDED or info.st_size > MAX_FILE:
                    raise ValueError("Cargo source closure exceeds capture limits")
                item = tarfile.TarInfo(name)
                item.mtime = 0
                if stat.S_ISDIR(info.st_mode):
                    item.type = tarfile.DIRTYPE
                    item.mode = 0o700
                    archive.addfile(item)
                else:
                    item.size = info.st_size
                    item.mode = 0o700 if info.st_mode & 0o111 else 0o600
                    with path.open("rb") as stream:
                        archive.addfile(item, stream)
                if output.stat().st_size > MAX_ARCHIVE:
                    raise ValueError("compressed Cargo source closure exceeds limit")
    if not 0 < output.stat().st_size <= MAX_ARCHIVE:
        raise ValueError("invalid Cargo source closure length")
    output.chmod(0o600)


def native_environment():
    env = dict(os.environ)
    env.update(CARGO_NET_RETRY="3", GIT_CONFIG_NOSYSTEM="1",
               GIT_CONFIG_GLOBAL="/dev/null", GIT_TERMINAL_PROMPT="0",
               GIT_ALLOW_PROTOCOL="https")
    env.pop("SSH_AUTH_SOCK", None)
    return env


def download(url, output, maximum, work, env):
    run(["curl", "--disable", "--fail", "--silent", "--show-error", "--location",
         "--proto", "=https", "--proto-redir", "=https", "--max-redirs", "4",
         "--connect-timeout", "15", "--max-time", "180", "--retry", "2",
         "--max-filesize", str(maximum), "--output", str(output), "--url", url], work, env)
    if not 0 < output.stat().st_size <= maximum:
        raise ValueError("public Cargo acquisition exceeds size limit")


def acquire_source(work, expected, env):
    tool, version = expected["tool"], expected["version"]
    if tool == "dotslash":
        repo = work / "git-source"
        repo.mkdir(mode=0o700)
        run(["git", "init", "--quiet"], repo, env)
        run(["git", "-c", "credential.helper=", "-c", "core.hooksPath=/dev/null",
             "fetch", "--no-tags", "--depth=1", expected["repository"], expected["commit"]], repo, env)
        actual = run(["git", "rev-parse", "FETCH_HEAD"], repo, env, capture=True).decode().strip()
        if actual != expected["commit"]:
            raise ValueError("Cargo Git source does not match the pinned commit")
        archive = work / "source.tar"
        run(["git", "archive", "--format=tar", "--prefix=source/",
             "--output=" + str(archive), actual], repo, env)
        if archive.stat().st_size > MAX_ARCHIVE:
            raise ValueError("Cargo Git source archive exceeds limit")
        extract_archive(archive, work, {"source"})
        archive.unlink()
        shutil.rmtree(repo)
    else:
        metadata, archive = work / "crate.json", work / "source.crate"
        download("https://crates.io/api/v1/crates/uv/" + version, metadata, 4 * 1024**2, work, env)
        record = json.loads(metadata.read_bytes())["version"]
        if record.get("crate") != "uv" or record.get("num") != version or record.get("yanked"):
            raise ValueError("public Cargo registry source identity differs")
        checksum = record.get("checksum", "")
        if not HEX64.fullmatch(checksum):
            raise ValueError("public Cargo registry source checksum unavailable")
        download("https://static.crates.io/crates/uv/uv-" + version + ".crate",
                 archive, MAX_FILE, work, env)
        with archive.open("rb") as stream:
            if hashlib.file_digest(stream, "sha256").hexdigest() != checksum:
                raise ValueError("Cargo registry source checksum differs")
        extract_archive(archive, work, {"uv-" + version})
        (work / ("uv-" + version)).rename(work / "source")
        metadata.unlink()
        archive.unlink()
    public_lock(work / "source")


def prepare(work, expected):
    # The resolver cannot see the account's normal Cargo/SSH credentials or
    # cache. Its new source tree and native vendor directory are the only
    # captured data. The build later uses the existing managed Cargo policy.
    env = native_environment()
    home = work / "acquisition"
    home.mkdir(mode=0o700)
    env.update(HOME=str(home), CARGO_HOME=str(home / "cargo"),
               XDG_CONFIG_HOME=str(home / "config"), XDG_CACHE_HOME=str(home / "cache"),
               CARGO_NET_GIT_FETCH_WITH_CLI="true")
    env.pop("CARGO_NET_OFFLINE", None)
    acquire_source(work, expected, env)
    source = work / "source"
    mapping = run(["cargo", "vendor", "--locked", "--versioned-dirs",
                   "--manifest-path", str(source / "Cargo.toml"), "vendor"], work, env, capture=True)
    render_vendor_mapping(mapping, work / "vendor")
    (work / "vendor.toml").write_bytes(mapping)
    (work / "identity.json").write_text(json.dumps(expected, sort_keys=True), encoding="utf-8")
    shutil.rmtree(home)


def local_package(work, expected, env):
    if json.loads((work / "identity.json").read_bytes()) != expected:
        raise ValueError("Cargo closure identity differs from selected package")
    source = work / "source"
    public_lock(source)
    if not (work / "vendor").is_dir():
        raise ValueError("Cargo closure has no vendored dependencies")
    config = work / "native-vendor.toml"
    config.write_bytes(render_vendor_mapping((work / "vendor.toml").read_bytes(), work / "vendor"))
    data = run(["cargo", "--config", str(config), "metadata", "--locked", "--offline",
                "--no-deps", "--format-version", "1", "--manifest-path", str(source / "Cargo.toml")],
               work, env, capture=True)
    if len(data) > MAX_METADATA:
        raise ValueError("Cargo package metadata exceeds limit")
    packages = [item for item in json.loads(data)["packages"]
                if item["name"] == expected["tool"] and item["version"] == expected["version"]]
    if len(packages) != 1:
        raise ValueError("Cargo closure has no unique selected package")
    manifest = Path(packages[0]["manifest_path"])
    if not manifest.is_relative_to(source) or manifest.resolve(strict=True) != manifest:
        raise ValueError("Cargo package manifest is outside captured source")
    # Resolve the full locked graph locally before selecting the compiler
    # invocation. Missing vendor entries can then trigger a clean recapture
    # in prefer mode, not a second compilation after a build failure.
    run(["cargo", "--config", str(config), "fetch", "--locked", "--offline",
         "--manifest-path", str(manifest)], work, env)
    return config, manifest.parent


def native_online(expected, env, cwd):
    args = ["cargo", "install", "--locked", "--root", env["CARGO_INSTALL_ROOT"]]
    if expected["tool"] == "dotslash":
        args += ["--git", expected["repository"], "--rev", expected["commit"]]
    else:
        args += ["--version", "=" + expected["version"]]
    run(args + [expected["tool"]], cwd, env)


def install(args):
    if os.geteuid() == 0:
        raise ValueError("Cargo source installation requires the managed account")
    os.umask(0o077)
    expected = identity(args.tool, args.version, args.repository, args.commit)
    env = native_environment()
    parent = Path(env["CARGO_TARGET_DIR"])
    if not parent.is_absolute() or not parent.is_dir() or parent.is_symlink():
        raise ValueError("managed executable Cargo build directory unavailable")
    if args.action == "online":
        native_online(expected, env, parent)
        return
    # The actual build tree is on the existing executable managed build
    # filesystem, never the potentially noexec installer archive stage.
    with tempfile.TemporaryDirectory(prefix=".installer-cargo-", dir=parent) as temporary:
        work = Path(temporary)
        reused = False
        config = package = None
        if args.action in ("offline", "prefer"):
            try:
                info = args.input.lstat()
                if (not stat.S_ISREG(info.st_mode) or info.st_uid or info.st_nlink != 1
                        or info.st_mode & 0o222 or not 0 < info.st_size <= MAX_ARCHIVE):
                    raise ValueError("unsafe root-owned Cargo closure")
                extract_archive(args.input, work, {"identity.json", "vendor.toml", "source", "vendor"})
                config, package = local_package(work, expected, env)
                reused = True
            except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.CalledProcessError):
                if args.action == "offline":
                    raise
                # Only pre-build preparation can fall back. The actual
                # compiler invocation is never repeated after a failure.
                for path in work.iterdir():
                    if path.is_dir() and not path.is_symlink():
                        shutil.rmtree(path)
                    else:
                        path.unlink()
        if config is None:
            try:
                prepare(work, expected)
                config, package = local_package(work, expected, env)
            except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.CalledProcessError):
                print("warning: optional Cargo source capture unavailable; using native online installation",
                      file=sys.stderr)
                native_online(expected, env, parent)
                return
            capture = args.output / "capture.tar.gz"
            candidate = args.output / ".capture.tar.gz.partial"
            try:
                # The locked graph resolved successfully before compilation.
                # Publish only a closed complete archive to the root handoff.
                archive_closure(work, candidate)
                os.replace(candidate, capture)
            except (OSError, ValueError, tarfile.TarError):
                candidate.unlink(missing_ok=True)
                print("warning: optional Cargo source closure archive unavailable", file=sys.stderr)
        if reused:
            try:
                (args.output / "reused").touch(mode=0o600, exist_ok=False)
            except OSError:
                print("warning: optional Cargo reuse marker unavailable", file=sys.stderr)
        run(["cargo", "--config", str(config), "install", "--locked", "--offline",
             "--path", str(package), "--root", env["CARGO_INSTALL_ROOT"]], work, env)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("action", choices=("online", "capture", "prefer", "offline"))
    parser.add_argument("tool", choices=("dotslash", "uv"))
    parser.add_argument("version")
    parser.add_argument("repository")
    parser.add_argument("commit")
    parser.add_argument("input", type=Path)
    parser.add_argument("output", type=Path)
    try:
        install(parser.parse_args())
    except (OSError, ValueError, KeyError, TypeError, tarfile.TarError, subprocess.CalledProcessError) as error:
        print("Cargo source installation failed: " + type(error).__name__, file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
