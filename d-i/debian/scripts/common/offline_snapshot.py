#!/usr/bin/env python3
"""Assemble immutable offline selection inputs; never certify an installation.

Preparation is purely local. The installer checks actual inputs at boot.
Native qualification evidence can be attached for development/release review;
it is not a mandatory operator input for a prepared selection. Neither a
successful online capture nor an exported archive proves runtime readiness.
"""
from __future__ import annotations

import argparse
import hashlib
import os
from pathlib import Path
import tempfile
import sys
import subprocess

sys.dont_write_bytecode = True
# -I omits the script directory; this directory contains only authenticated
# installer source, staged outside the removable cache.
sys.path.insert(0, str(Path(__file__).resolve().parent))
from offline_apt_replay import (PHASES, absolute, digest, directory, manifest,
                                regular, publish_export, ensure_tree_proof, tree_members,
                                size, MAX_ARTIFACT_OBJECT, CasAdmissions)

COMPONENTS = frozenset(("payload", "public", "apt-archives", "apt-bootstrap",
                       "apt-pre-pkgsel", "apt-finish", "target-packages", "bootstrap-packages",
                       "python-digital-assets", "python-waypaper", "npm-wrangler", "packer-plugins", "rustup-dist", "bpf-linker-release", "cargo-dotslash", "cargo-uv"))
GATES = frozenset(("boot", "native-apt", "applications", "private-git", "no-egress", "finish"))


def read_pinned(path: Path, pin: str, limit: int, *, private: bool = True) -> bytes:
    with regular(path, limit, private=private) as (stream, info):
        data = stream.read(limit + 1)
    if (len(data) != info.st_size or hashlib.sha256(data).hexdigest() != digest(pin)
            or not data.endswith(b"\n")):
        raise ValueError("pinned input digest or size mismatch")
    return data


def qualification_report(data: bytes, prepared: str) -> None:
    lines = data.decode("ascii").splitlines()
    if not lines or lines[0] != "offline-qualification-v1|" + digest(prepared):
        raise ValueError("qualification does not bind this prepared selection")
    seen = set()
    for line in lines[1:]:
        row = line.split("|")
        if len(row) != 3 or row[0] not in GATES or row[0] in seen or row[1] != "pass":
            raise ValueError("missing, duplicate or failed native qualification gate")
        digest(row[2])
        seen.add(row[0])
    if seen != GATES:
        raise ValueError("incomplete native qualification")


def private_child(parent: Path, name: str) -> Path:
    child = parent / name
    with directory(parent, private=True):
        child.mkdir(mode=0o700, exist_ok=True)
        with directory(child, private=True):
            pass
    return child


def publish(parent: Path, data: bytes) -> str:
    """Publish without replacing an immutable name, even on a racing writer."""
    pin = hashlib.sha256(data).hexdigest()
    destination = parent / (pin + ".tsv")
    with directory(parent, private=True) as fd:
        with tempfile.TemporaryDirectory(prefix=".selection-", dir=parent) as work:
            temp = Path(work) / "manifest"
            with temp.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write(data)
                stream.flush()
                os.fsync(stream.fileno())
            try:
                os.link(temp, destination, follow_symlinks=False)
            except FileExistsError:
                if read_pinned(destination, pin, len(data)) != data:
                    raise ValueError("immutable publication differs") from None
            else:
                temp.unlink()
            os.fsync(fd)
    return pin


def select_current(parent: Path, pin: str) -> None:
    """Atomically update the advisory pointer for explicitly trusted media."""
    digest(pin)
    with directory(parent, private=True) as fd:
        with tempfile.TemporaryDirectory(prefix=".current-", dir=parent) as work:
            temp = Path(work) / "pin"
            with temp.open("xb") as stream:
                os.fchmod(stream.fileno(), 0o600)
                stream.write((pin + "\n").encode("ascii"))
                stream.flush()
                os.fsync(stream.fileno())
            os.replace(temp, parent / "current")
            os.fsync(fd)


def capture_components(cache: Path, plan: str, candidate: str):
    """Validate capture completeness before exporting any large objects."""
    digest(plan)
    digest(candidate)
    rows = manifest(cache / "offline/snapshots" / plan / (candidate + ".tsv"), candidate)
    head = rows[0]
    if (len(head) != 6 or head[0] != "offline-candidate-v1" or head[1] not in ("forky", "trixie")
            or head[2] != plan or head[5] != "unqualified"):
        raise ValueError("candidate identity mismatch")
    suite, _, archive, release = head[1:5]
    digest(archive)
    digest(release)
    components = {}
    seen = set()
    for row in rows[1:]:
        if (len(row) != 3 or row[0] not in ("component", "not-recorded", "unqualified")
                or row[1] in seen):
            raise ValueError("invalid candidate component")
        seen.add(row[1])
        if row[0] == "component":
            if row[1] not in COMPONENTS:
                raise ValueError("unknown candidate component")
            components[row[1]] = digest(row[2])
        elif row[2] != "-":
            raise ValueError("invalid absent component")
    required = COMPONENTS - {"bootstrap-packages", "python-digital-assets", "python-waypaper", "npm-wrangler", "packer-plugins", "rustup-dist", "bpf-linker-release", "cargo-dotslash", "cargo-uv"}
    missing = required - components.keys()
    if missing:
        raise ValueError("candidate lacks required capture components: " + ", ".join(sorted(missing)))
    if components["payload"] != archive:
        raise ValueError("candidate payload digest differs from its capture identity")
    return [suite, plan, archive, release], components


def artifact_pins(path: Path | None) -> list[tuple[str, int]]:
    """Read only the authenticated installer's bounded, profile-selected pin list."""
    if path is None:
        return []
    # An empty list is valid for profiles without direct archive inputs.
    with directory(path.parent, private=True) as parent:
        fd = os.open(path.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK, dir_fd=parent)
        with os.fdopen(fd, "rb") as stream:
            import stat
            info = os.fstat(stream.fileno())
            if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                    or info.st_nlink != 1 or info.st_mode & 0o077 or info.st_size > 8192):
                raise ValueError("unsafe direct artifact pin list")
            data = stream.read(8193)
    if len(data) != info.st_size or (data and not data.endswith(b"\n")):
        raise ValueError("invalid direct artifact pin list")
    result = []
    for line in data.decode("ascii").splitlines():
        expected, limit = line.split("|")
        result.append((digest(expected), size(limit, MAX_ARTIFACT_OBJECT)))
    if len(result) > 64:
        raise ValueError("excessive direct artifact inventory")
    return result


def add_artifact(members, expected: str, length: str, limit: int = 2 * 1024**3):
    expected = digest(expected)
    value = (expected, size(length, limit))
    relative = "objects/" + expected
    if relative in members and members[relative] != value:
        raise ValueError("conflicting artifact sizes")
    members[relative] = value


def prepare(cache: Path, plan: str, candidate: str, media: str, bundle: str,
            arch: str, phases: dict[str, str], *, direct_pins=(), admissions=None) -> bytes:
    if arch != "amd64" or set(phases) != set(PHASES):
        raise ValueError("invalid native architecture or phase inventory")
    for value in (plan, candidate, media, bundle, *phases.values()):
        digest(value)
    common, components = capture_components(cache, plan, candidate)
    suite = common[0]

    # Validate exact capture identity and prepare/pin durable verification receipts.
    proofs = {}
    for phase in PHASES:
        pin = phases[phase]
        catalog = cache / "offline/replay" / plan / phase / pin / "catalog.tsv"
        entries = manifest(catalog, pin, private=False)
        if entries[0] != ["apt-replay-v1", *common, phase, candidate]:
            raise ValueError("phase export identity mismatch")
        proofs["apt-" + phase] = ensure_tree_proof(cache, catalog.parent, pin, tree_members(entries[1:]))

    bootstrap = cache / "offline/bootstrap" / suite / arch / media / ".offline-bootstrap.tsv"
    data = read_pinned(bootstrap, media, 32 * 1024**2, private=False)
    if data.split(b"\n", 1)[0].decode("ascii").split("|") != [
            "bootstrap-media-v1", suite, arch, bundle, "unqualified"]:
        raise ValueError("bootstrap export identity mismatch")
    rows = (line.split("|") for line in data.decode("ascii").splitlines()[1:])
    proofs["bootstrap-media"] = ensure_tree_proof(cache, bootstrap.parent, media,
                                                   tree_members(rows, bootstrap=True))
    public = components["public"]
    receipt = manifest(cache / "offline/public-receipts" / plan / (public + ".tsv"), public)
    if receipt[0] != ["public-receipts-v1", *common]:
        raise ValueError("public receipt identity mismatch")

    artifacts = {}
    if not 1 < len(receipt) <= 4097:
        raise ValueError("invalid public artifact inventory")
    for row in receipt[1:]:
        if len(row) != 4 or row[3] not in ("artifact", "metadata", "signature"):
            raise ValueError("invalid public artifact row")
        digest(row[0])
        add_artifact(artifacts, row[1], row[2],
                     2 * 1024**3 if row[3] == "artifact" else 8 * 1024**2)

    lines = ["|".join(["offline-selection-v1", *common, "prepared"]),
             "candidate|" + candidate, "bootstrap-media|" + media, "bootstrap-bundle|" + bundle]
    lines.extend("apt-" + phase + "|" + phases[phase] for phase in PHASES)
    lines.append("public|" + public)
    for scope in ("digital-assets", "waypaper"):
        component = "python-" + scope
        if component not in components:
            continue
        pin = components[component]
        wheel = manifest(cache / "offline/python-receipts" / plan / scope / (pin + ".tsv"), pin)
        if wheel[0][:6] != ["python-wheels-v1", *common, scope] or len(wheel[0]) != 8:
            raise ValueError("wheel receipt identity mismatch")
        if not 1 < len(wheel) <= 129:
            raise ValueError("invalid wheel inventory")
        for row in wheel[1:]:
            if len(row) != 3:
                raise ValueError("invalid wheel receipt row")
            add_artifact(artifacts, row[0], row[1])
        lines.append(component + "|" + pin)
    for scope in ("npm-wrangler", "packer-plugins", "rustup-dist", "bpf-linker-release", "cargo-dotslash", "cargo-uv"):
        if scope not in components:
            continue
        pin = components[scope]
        closure = manifest(cache / "offline/dependency-receipts" / plan / (pin + ".tsv"), pin)
        if len(closure) != 2 or closure[0] != ["dependency-closure-v1", *common, scope]:
            raise ValueError("dependency closure identity mismatch: " + scope)
        if len(closure[1]) != 2 or not closure[1][1].isdigit() or not 0 < int(closure[1][1]) <= 2147483648:
            raise ValueError("invalid dependency closure")
        add_artifact(artifacts, closure[1][0], closure[1][1])
        lines.append(scope + "|" + pin)
    for expected, limit in direct_pins:
        expected = digest(expected)
        with regular(cache / "artifacts/objects" / expected, limit, private=True) as (_, info):
            add_artifact(artifacts, expected, str(info.st_size), limit)
    # Bind this complete private CAS inventory to the capture candidate. It
    # does not replace independent digest checks by artifact consumers.
    proofs["artifact"] = ensure_tree_proof(cache, cache / "artifacts", candidate,
                                           artifacts, private=True, admissions=admissions)
    lines.extend(name + "-proof|" + proof for name, proof in sorted(proofs.items()))
    return ("\n".join(lines) + "\n").encode("ascii")


def bootstrap_selection(cache: Path, plan: str, candidate: str, suite: str,
                        arch: str) -> tuple[str, str]:
    """Find a prepared mirror matching the captured signed bootstrap Release."""
    rows = manifest(cache / "offline/snapshots" / plan / (candidate + ".tsv"), candidate)
    indexes = [row[2] for row in rows[1:] if row[:2] == ["component", "apt-bootstrap"]]
    if len(indexes) != 1:
        raise ValueError("bootstrap APT capture unavailable")
    pin = digest(indexes[0])
    receipt = manifest(cache / "offline/apt-index-receipts" / plan / (pin + ".tsv"), pin)
    if receipt[0] != ["apt-indexes-v1", *rows[0][1:5], "bootstrap"]:
        raise ValueError("bootstrap APT receipt identity differs")
    releases = {digest(row[3]) for row in receipt[1:] if len(row) == 5 and row[0] == "release"}
    parent = cache / "offline/bootstrap" / suite / arch
    matches = []
    with directory(parent, private=True):
        for count, item in enumerate(parent.iterdir(), 1):
            if count > 256:
                raise ValueError("too many bootstrap mirror candidates")
            try:
                media = digest(item.name)
                data = read_pinned(item / ".offline-bootstrap.tsv", media, 32 * 1024**2, private=False)
                lines = data.decode("ascii").splitlines()
                head = lines[0].split("|")
                if len(head) != 5 or head[:3] != ["bootstrap-media-v1", suite, arch] or head[4] != "unqualified":
                    continue
                bundle = digest(head[3])
                for line in lines[1:]:
                    row = line.split("|")
                    if (len(row) == 3 and row[2] in (f"dists/{suite}/InRelease", f"dists/{suite}/Release")
                            and row[0] in releases):
                        matches.append((media, bundle))
                        break
            except (OSError, ValueError, UnicodeError):
                continue
    if not matches:
        raise ValueError("no local bootstrap mirror matches the captured Debian Release")
    # Equivalent release mirrors may have different inventories; prefer the
    # last explicitly published candidate, otherwise require an unambiguous one.
    current = parent / "current"
    try:
        with regular(current, 65, private=True) as (stream, info):
            choice = stream.read(66)
        if len(choice) == 65 and choice.endswith(b"\n"):
            selected = digest(choice[:-1].decode("ascii"))
            for media, bundle in matches:
                if media == selected:
                    return media, bundle
    except (OSError, ValueError, UnicodeError):
        pass
    if len(matches) != 1:
        raise ValueError("multiple matching bootstrap mirrors; no current mirror selected")
    return matches[0]


def space_available(root: Path, usage: int, reserve: int) -> bool:
    info = os.statvfs(root)
    return (info.f_blocks > 0 and info.f_bavail * info.f_frsize >= reserve * 1024**3
            and (info.f_blocks - info.f_bfree) * 100 <= info.f_blocks * usage)


def auto_prepare(cache: Path, plan: str, candidate: str, suite: str, arch: str,
                 usage: int, reserve: int, *, capture_bootstrap: bool = False,
                 archive_keyring: Path | None = None, direct_pins=(), publish_current=True) -> str:
    """Derive all phase exports and the next selection from this run's capture.

    Btrfs reflinks avoid duplicating package contents. Do not copy entire
    package sets if reflinks are unavailable. A failed or partial preparation
    never replaces the previous selection.
    """
    digest(plan)
    digest(candidate)
    if suite not in ("forky", "trixie") or arch != "amd64":
        raise ValueError("unsupported bootstrap identity")
    if not 1 <= usage <= 99 or not 0 <= reserve <= 99999:
        raise ValueError("invalid cache space policy")
    with directory(cache, private=True):
        common, components = capture_components(cache, plan, candidate)
        if common[0] != suite:
            raise ValueError("current capture identity differs")
        if capture_bootstrap and "bootstrap-packages" in components and archive_keyring is None:
            raise ValueError("native bootstrap capture requires the Debian archive keyring")
        phases = {}
        checked_sources = set()
        admissions = CasAdmissions(cache)
        for phase in PHASES:
            if not space_available(cache / "offline", usage, reserve):
                info = os.statvfs(cache / "offline")
                available = info.f_bavail * info.f_frsize
                used = (info.f_blocks - info.f_bfree) * 100 / max(info.f_blocks, 1)
                raise ValueError(f"cache space budget reached before {phase} APT export: "
                                 f"available={available / 1024**3:.2f} GiB, "
                                 f"reserve={reserve} GiB, used={used:.2f}%, limit={usage}%")
            phases[phase] = publish_export(cache, plan, candidate, phase, False,
                                           checked_sources=checked_sources, admissions=admissions)
        if capture_bootstrap and "bootstrap-packages" in components:
            from offline_bootstrap_capture import prepare_native_bootstrap
            media, bundle = prepare_native_bootstrap(cache, plan, candidate, suite, arch,
                                                    archive_keyring, usage, reserve,
                                                    checked_sources=checked_sources, admissions=admissions)
        else:
            media, bundle = bootstrap_selection(cache, plan, candidate, suite, arch)
        data = prepare(cache, plan, candidate, media, bundle, arch, phases,
                       direct_pins=direct_pins, admissions=admissions)
        admissions.flush()
        selections = private_child(private_child(cache / "offline", "selections"), plan)
        prepared = publish(selections, data)
        if publish_current:
            select_current(selections, prepared)
        return prepared


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--cache", type=Path, required=True)
    parser.add_argument("--plan", required=True)
    parser.add_argument("--candidate-sha256", required=True)
    parser.add_argument("--auto", action="store_true", help="prepare from the current online capture")
    parser.add_argument("--defer-current", action="store_true",
                        help="leave the final generation seal and current pointer to the installer")
    parser.add_argument("--suite", choices=("forky", "trixie"))
    parser.add_argument("--capture-bootstrap", action="store_true",
                        help="online installation only: retain missing signed bootstrap inputs")
    parser.add_argument("--archive-keyring", type=Path)
    parser.add_argument("--artifact-pins", type=Path, help="private selected digest/size-limit list")
    parser.add_argument("--max-usage-percent", type=int, default=85)
    parser.add_argument("--min-free-gib", type=int, default=10)
    parser.add_argument("--bootstrap-media-sha256")
    parser.add_argument("--bootstrap-bundle-sha256")
    parser.add_argument("--arch", choices=("amd64",), required=True)
    for phase in PHASES:
        parser.add_argument("--apt-" + phase + "-sha256")
    parser.add_argument("--qualification-report", type=Path)
    parser.add_argument("--qualification-sha256")
    args = parser.parse_args()
    if os.geteuid() != 0:
        raise ValueError("root-owned cache preparation requires root")
    if bool(args.qualification_report) != bool(args.qualification_sha256):
        parser.error("qualification report and its independently trusted SHA-256 are both required")
    root = absolute(args.cache)
    direct_pins = artifact_pins(absolute(args.artifact_pins) if args.artifact_pins else None)
    if args.auto:
        if not args.suite or args.qualification_report or args.bootstrap_media_sha256 or args.bootstrap_bundle_sha256 or any(
                getattr(args, "apt_" + phase.replace("-", "_") + "_sha256") for phase in PHASES):
            parser.error("--auto requires --suite and does not accept manual pins or a qualification report")
        prepared = auto_prepare(root, args.plan, args.candidate_sha256, args.suite, args.arch,
                                args.max_usage_percent, args.min_free_gib,
                                capture_bootstrap=args.capture_bootstrap,
                                archive_keyring=args.archive_keyring, direct_pins=direct_pins,
                                publish_current=not args.defer_current)
        print("offline_snapshot_sha256=" + prepared)
        return 0
    if args.defer_current:
        parser.error("--defer-current requires --auto")
    if args.capture_bootstrap or args.archive_keyring:
        parser.error("native bootstrap capture is only available in auto mode")
    if not args.bootstrap_media_sha256 or not args.bootstrap_bundle_sha256 or any(
            not getattr(args, "apt_" + phase.replace("-", "_") + "_sha256") for phase in PHASES):
        parser.error("manual preparation requires bootstrap and all APT phase pins")
    with directory(root, private=True):
        phases = {phase: getattr(args, "apt_" + phase.replace("-", "_") + "_sha256") for phase in PHASES}
        data = prepare(root, args.plan, args.candidate_sha256, args.bootstrap_media_sha256,
                       args.bootstrap_bundle_sha256, args.arch, phases, direct_pins=direct_pins)
        offline = private_child(root, "offline")
        selections = private_child(private_child(offline, "selections"), args.plan)
        prepared = publish(selections, data)
        print("prepared-selection-sha256=" + prepared)
        if not args.qualification_report:
            select_current(selections, prepared)
            print("offline_snapshot_sha256=" + prepared)
            print("qualification=not-tested; prepared inputs will be checked at boot")
            return 0
        report = read_pinned(absolute(args.qualification_report), args.qualification_sha256, 4096)
        qualification_report(report, prepared)
        reports = private_child(private_child(offline, "qualification"), args.plan)
        evidence = publish(reports, report)
        ready = publish(selections, data + ("qualification|" + evidence + "\n").encode("ascii"))
        select_current(selections, ready)
        print("offline_snapshot_sha256=" + ready)
        print("qualification=externally-approved; native evidence supplied, not executed by this command")
    return 0


if __name__ == "__main__":
    try:
        raise SystemExit(main())
    except (OSError, ValueError, UnicodeError, KeyError, subprocess.SubprocessError) as error:
        print("offline snapshot preparation failed: " + type(error).__name__ + ": " + str(error), file=sys.stderr)
        raise SystemExit(1)
