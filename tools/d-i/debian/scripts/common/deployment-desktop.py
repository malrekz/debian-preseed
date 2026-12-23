#!/usr/bin/python3
"""Build a native configured public package cohort in an independent base.

Never copy a live target's dpkg database or conffiles. Only exact previously
verified APT objects, scriptless packages and reviewed public data/ABI paths
are admitted. The native package manager owns configuration and triggers.
"""
import hashlib
import os
from pathlib import Path, PurePosixPath
import re
import shutil
import stat
import subprocess
import sys
import tarfile
import tempfile

MAX_ARCHIVE = 128 * 1024 * 1024
MAX_ARCHIVES = 2 * 1024 * 1024 * 1024
MAX_FILES = 100000
MAX_EXPANDED = 4 * 1024 * 1024 * 1024
MAX_PACKAGES = 1024
NAME = re.compile(r"[a-z0-9][a-z0-9+.-]*")
VERSION = re.compile(r"[A-Za-z0-9.+:~%-]+")
DIGEST = re.compile(r"[a-f0-9]{64}")
# Deliberately exclude boot, kernel modules, device rules, systemd units,
# package hooks, interpreter plugins, credentials, PAM and arbitrary /etc.
DATA = (
    "usr/share/doc/", "usr/share/man/", "usr/share/info/",
    "usr/share/icons/", "usr/share/themes/", "usr/share/fonts/",
    "usr/share/locale/", "usr/share/mime/", "usr/share/zoneinfo/",
    "usr/share/X11/xkb/", "usr/share/poppler/", "usr/share/tesseract-ocr/",
    "usr/share/qt5/translations/", "usr/share/qt6/translations/",
    "usr/share/applications/", "usr/share/metainfo/", "usr/share/appdata/",
    "usr/share/sounds/", "usr/share/wallpapers/", "usr/share/desktop-directories/",
)
LIBRARY = re.compile(r"usr/lib/x86_64-linux-gnu/lib[A-Za-z0-9_+.-]+[.]so(?:[.][A-Za-z0-9_+.-]+)*")
ALLOWED_CONTROL = {"control", "md5sums"}
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
       "HOME": "/root", "DEBIAN_FRONTEND": "noninteractive"}


def public_leaf(name):
    return any(name.startswith(prefix) for prefix in DATA) or bool(LIBRARY.fullmatch(name))


def clean_name(name):
    if name in (".", "./"):
        return ""
    if name.startswith("./"):
        name = name[2:]
    if (not name or name.startswith("/") or len(name) > 1024
            or any(part in ("", ".", "..") for part in name.split("/"))
            or any(ord(char) < 32 or ord(char) == 127 for char in name)):
        raise ValueError("invalid package member")
    return name


def native(args, *, check=True):
    return subprocess.run(args, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.PIPE, env=ENV, check=check)


def installed():
    rows = native(["/usr/bin/dpkg-query", "-W",
                   "-f=${db:Status-Status}\t${Package}\t${Version}\t${Architecture}\n"]).stdout
    result = {}
    for row in rows.decode("ascii").splitlines():
        status, name, version, arch = row.split("\t")
        if status != "installed" or not NAME.fullmatch(name) or not VERSION.fullmatch(version):
            raise ValueError("base package state is not configured")
        if arch not in ("all", "amd64") or (name, arch) in result:
            raise ValueError("unsupported base package identity")
        result[name, arch] = version
    if not result:
        raise ValueError("empty base package state")
    return result


def catalog(path):
    if not 0 < path.stat().st_size <= 16 * 1024 * 1024:
        raise ValueError("invalid package catalog size")
    lines = path.read_text(encoding="ascii").splitlines()
    if not lines or not lines[0].startswith(("deployment-pkgsel-v2\t", "deployment-pkgsel-v3\t")):
        raise ValueError("no verified native archive catalog")
    after, archives, manual = {}, {}, set()
    for line in lines[1:]:
        fields = line.split("\t")
        if fields[0] == "after":
            _, name, version, arch = fields
            if (not NAME.fullmatch(name) or not VERSION.fullmatch(version)
                    or arch not in ("all", "amd64") or (name, arch) in after):
                raise ValueError("unsupported package identity")
            after[name, arch] = version
        elif fields[0] == "manual-after":
            manual.add(fields[1])
        elif fields[0] == "archive":
            _, name, digest, size = fields
            if name in archives or not DIGEST.fullmatch(digest) or not size.isdecimal():
                raise ValueError("invalid archive identity")
            archives[name] = (digest, int(size))
    return after, archives, manual


def private_copy(source, destination, digest, size):
    fd = os.open(source, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        info = os.fstat(stream.fileno())
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
                or info.st_nlink != 1 or info.st_mode & 0o022 or info.st_size != size):
            raise ValueError("unsafe archive metadata")
        hasher = hashlib.sha256()
        with destination.open("xb") as output:
            remaining = size
            while remaining:
                data = stream.read(min(remaining, 1024 * 1024))
                if not data:
                    raise ValueError("truncated archive")
                hasher.update(data)
                output.write(data)
                remaining -= len(data)
            if stream.read(1) or hasher.hexdigest() != digest:
                raise ValueError("archive digest mismatch")


def inspect_tar(path, flag, visitor):
    process = subprocess.Popen(["/usr/bin/dpkg-deb", flag, str(path)],
                               stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                               stderr=subprocess.DEVNULL, env=ENV)
    try:
        count = size = 0
        with tarfile.open(fileobj=process.stdout, mode="r|") as archive:
            for info in archive:
                count += 1
                size += info.size
                if count > MAX_FILES or size > MAX_EXPANDED or info.size < 0:
                    raise ValueError("package expansion exceeds limits")
                visitor(info)
        # A tar reader may stop at the first end marker before dpkg-deb
        # has emitted its final padding. Drain only a bounded zero tail.
        tail = process.stdout.read(1024 * 1024 + 1)
        if len(tail) > 1024 * 1024 or any(tail):
            raise ValueError("unexpected package archive tail")
        process.stdout.close()
        if process.wait() != 0:
            raise ValueError("invalid native package archive")
    finally:
        if process.poll() is None:
            process.kill()
        process.wait()
        process.stdout.close()


def package_eligible(path, identity):
    # The caller already proved the archive's exact signed-index digest.
    name, version, arch = identity
    actual = native(["/usr/bin/dpkg-deb", "--show",
                     "--showformat=${Package}\t${Version}\t${Architecture}\n", str(path)]).stdout
    if actual.decode("ascii").strip() != "\t".join(identity):
        raise ValueError("package identity differs from archive catalog")
    seen_control = set()

    def control(info):
        leaf = clean_name(info.name)
        if not leaf and info.isdir():
            return
        if leaf not in ALLOWED_CONTROL or not info.isreg() or leaf in seen_control:
            raise ValueError("package has configuration scripts or triggers")
        seen_control.add(leaf)

    inspect_tar(path, "--ctrl-tarfile", control)
    if "control" not in seen_control:
        raise ValueError("missing package control record")
    leaves, directories, links = set(), set(), {}
    regular = set()

    def data(info):
        leaf = clean_name(info.name)
        if not leaf and info.isdir():
            return
        if (info.uid != 0 or info.gid != 0 or info.mode & 0o7000
                or (not info.issym() and info.mode & 0o022) or info.pax_headers):
            raise ValueError("nonpublic package metadata")
        if leaf in leaves or leaf in directories:
            raise ValueError("duplicate package path")
        if info.isdir():
            if info.mode != 0o755 or Path("/" + leaf).is_symlink():
                raise ValueError("unsafe public package directory")
            if not (leaf in ("usr", "usr/share", "usr/lib", "usr/lib/x86_64-linux-gnu")
                    or any(prefix.startswith(leaf + "/") for prefix in DATA)
                    or any((leaf + "/").startswith(prefix) for prefix in DATA)):
                raise ValueError("package has nonpublic directory")
            directories.add(leaf)
            return
        if not public_leaf(leaf):
            raise ValueError("nonpublic package path")
        leaves.add(leaf)
        # New files only. Do not let an archive override the independently
        # configured base, even when its declared Replaces permits it.
        if os.path.lexists("/" + leaf):
            raise ValueError("package would replace base content")
        parent = Path("/" + leaf).parent
        while parent != Path("/"):
            if parent.is_symlink():
                raise ValueError("package has indirect ancestry")
            parent = parent.parent
        if info.issym():
            target = info.linkname
            if target.startswith("/") or any(ord(char) < 32 for char in target):
                raise ValueError("unsafe package link")
            resolved = os.path.normpath(str(PurePosixPath(leaf).parent / target))
            if not public_leaf(resolved):
                raise ValueError("package link escapes reviewed paths")
            links[leaf] = resolved
        elif info.isreg():
            regular.add(leaf)
        else:
            raise ValueError("unsupported package member type")

    inspect_tar(path, "--fsys-tarfile", data)
    if not leaves:
        raise ValueError("empty public package")
    # Links may point only to a new regular member in the same archive.
    # Never permit descendants of a file/link, or link into existing base
    # state, even when dpkg would otherwise permit a Replaces relationship.
    if any(target not in regular for target in links.values()):
        raise ValueError("package link does not bind new public content")
    for member in leaves | directories:
        if any(str(parent) in leaves for parent in PurePosixPath(member).parents):
            raise ValueError("package has indirect member ancestry")
    return leaves, directories


def collect(work):
    before = installed()
    after, archives, manual = catalog(work / "pkgsel.tsv")
    directory = work / "packages"
    directory.mkdir(mode=0o700)
    selected, occupied, occupied_dirs = [], set(), set()
    before_names = {name for name, _ in before}
    copied = 0
    for (name, arch), version in sorted(after.items()):
        if name in before_names:
            continue
        filename = f"{name}_{version.replace(':', '%3a')}_{arch}.deb"
        record = archives.get(filename)
        if record is None:
            continue
        digest, size = record
        if not 0 < size <= MAX_ARCHIVE or copied + size > MAX_ARCHIVES:
            continue
        if len(selected) >= MAX_PACKAGES:
            break
        destination = directory / filename
        try:
            private_copy(work / "objects" / digest, destination, digest, size)
            leaves, directories = package_eligible(destination, (name, version, arch))
            # Track implicit ancestors too; tar directory entries are not
            # necessarily complete. Never allow cross-package file/dir aliasing.
            ancestors = {str(parent) for member in leaves | directories
                         for parent in PurePosixPath(member).parents if str(parent) != "."}
            directories.update(ancestors)
            if occupied.intersection(leaves | directories) or occupied_dirs.intersection(leaves):
                raise ValueError("overlapping package files")
        except (OSError, ValueError, UnicodeError, subprocess.SubprocessError, tarfile.TarError):
            destination.unlink(missing_ok=True)
            continue
        copied += size
        occupied.update(leaves)
        occupied_dirs.update(directories)
        selected.append((name, version, arch, filename))
    if not selected:
        raise ValueError("no eligible native package objects")
    (work / "selected.tsv").write_text(
        "".join("\t".join(item) + "\n" for item in selected), encoding="ascii")


def configure(work):
    before = installed()
    _, _, manual = catalog(work / "pkgsel.tsv")
    initial_manual = set(native(["/usr/bin/apt-mark", "showmanual"]).stdout.decode("ascii").splitlines())
    selected = []
    for line in (work / "selected.tsv").read_text(encoding="ascii").splitlines():
        name, version, arch, filename = line.split("\t")
        if (not NAME.fullmatch(name) or not VERSION.fullmatch(version) or arch not in ("amd64", "all")
                or filename != f"{name}_{version.replace(':', '%3a')}_{arch}.deb"
                or (name, arch) in before):
            raise ValueError("invalid selected package")
        selected.append((name, version, arch, filename))
    # No live repository configuration, download, upgrade or removal.
    with tempfile.TemporaryDirectory(prefix="apt-empty-sourceparts-") as empty_parts:
        options = ["/usr/bin/apt-get", "--no-download", "--no-remove", "--no-install-recommends",
                   "-o", "Dir::Etc::sourcelist=/dev/null",
                   "-o", f"Dir::Etc::sourceparts={empty_parts}",
                   "-o", "DPkg::Lock::Timeout=0"]
        # Prefer the largest satisfiable group. If it contains an unavailable
        # dependency, try only a bounded number of smaller independent cohorts.
        groups = [selected]
        attempts = configured = 0
        expected = dict(before)
        wanted_manual = {name.removesuffix(":amd64") for name in initial_manual}
        while groups and attempts < 16:
            group = groups.pop(0)
            attempts += 1
            args = [str(work / "packages" / item[3]) for item in group]
            simulation = native(options + ["-s", "install"] + args, check=False)
            text = simulation.stdout.decode("ascii", errors="strict")
            wanted = {item[0] for item in group}
            proposed = set()
            safe = simulation.returncode == 0
            for line in text.splitlines():
                if line.startswith(("Remv ", "Purg ")):
                    safe = False
                if line.startswith("Inst "):
                    fields = line.split()
                    package = fields[1].split(":")[0]
                    if package not in wanted or fields[2].startswith("["):
                        safe = False
                    proposed.add(package)
            if not safe or proposed != wanted:
                if len(group) > 1:
                    middle = len(group) // 2
                    groups.extend([group[:middle], group[middle:]])
                continue
            # No retry after an actual native package mutation. A failed stage
            # is discarded wholesale by the shell owner.
            native(options + ["-y", "install"] + args)
            expected.update({(name, arch): version for name, version, arch, _ in group})
            if installed() != expected or native(["/usr/bin/dpkg", "--audit"]).stdout:
                raise ValueError("configured package set differs from planned cohort")
            auto = [name if arch == "all" else f"{name}:{arch}"
                    for name, _, arch, _ in group
                    if name not in manual and f"{name}:{arch}" not in manual]
            if auto:
                native(["/usr/bin/apt-mark", "auto"] + auto)
            def canonical(names):
                return {name.removesuffix(":amd64") for name in names}
            wanted_manual.update(name for name, _, arch, _ in group
                                 if name in manual or f"{name}:{arch}" in manual)
            observed = native(["/usr/bin/apt-mark", "showmanual"]).stdout.decode("ascii").splitlines()
            if canonical(observed) != wanted_manual:
                raise ValueError("configured package manual selection differs")
            configured += len(group)
    if configured:
        return expected, configured
    raise ValueError("no satisfiable public package cohort")


def main():
    if len(sys.argv) != 4 or sys.argv[1] not in ("collect", "configure") or os.geteuid() != 0:
        raise ValueError("invalid desktop checkpoint command")
    action, path, key = sys.argv[1:]
    work = Path(path)
    if work != Path("/.installer-desktop-work") or not DIGEST.fullmatch(key):
        raise ValueError("invalid independent staging root")
    info = work.lstat()
    if not stat.S_ISDIR(info.st_mode) or info.st_uid != 0 or stat.S_IMODE(info.st_mode) != 0o700:
        raise ValueError("unsafe independent workspace")
    if action == "collect":
        collect(work)
    else:
        expected, count = configure(work)
        # The readonly Btrfs stream binds both exact package state and key.
        # Neither marker is carried into the real installed target.
        with Path("/.installer-desktop-packages.tsv").open("x") as output:
            output.write("".join(sorted(f"{n}\t{v}\t{a}\n" for (n, a), v in expected.items())))
        with Path("/.installer-desktop-key").open("x") as output:
            output.write(key + "\n")
        print(f"configured public package cohort: {count} additional packages")


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError, tarfile.TarError):
        print("optional configured package checkpoint unavailable", file=sys.stderr)
        sys.exit(1)
