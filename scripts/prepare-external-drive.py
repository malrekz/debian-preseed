#!/usr/bin/env python3
"""Prepare two shared Debian installation partitions on an external drive.

DEBIAN_CACHE (partition 1) serves all profiles. DEBIAN_SECRETS (partition 2)
is a separate root-only Btrfs volume, NOT encrypted. Store encrypted secrets
only unless an independently secured storage policy permits otherwise.
Runs as root on Linux hosts, WSL2, or live/privileged environments with direct
block-device access. No unattended erase.
Enter custom sizes for either or both partitions, or use automatic sizing.
If both are fixed, remaining space stays unallocated. Preparing replaces GPT.
Without an operation flag, select the drive and operation with arrow keys.
Verification is the safe default for paired media; preview is the default
otherwise. Reformatting always needs explicit erase confirmation.
Select USB storage or positively identified external PCIe storage.
Desktop-automounted volumes can be unmounted with explicit consent.
The cache has private online/offline namespaces; the secrets partition gets
empty root-owned folders for the checkout's actual host profiles.
--upgrade repairs the existing managed layout in place without erasing data.
"""

import argparse
import curses
from contextlib import contextmanager
from dataclasses import dataclass, field
from decimal import Decimal
import datetime as dt
import fcntl
import hashlib
import json
import re
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import textwrap
import uuid

VERSION = "10.4.0"

LABEL = "DEBIAN_CACHE"
SECRETS_LABEL = "DEBIAN_SECRETS"
LABELS = (LABEL, SECRETS_LABEL)
SECRETS_MARKER = ".debian-preseed-secrets"
LEGACY_LABELS = frozenset({"DEBIAN_CACHE_P15S", "DEBIAN_CACHE_FLEX",
                           "DEBIAN_CACHE_HP14G7", "DEBIAN_CACHE_HP8570",
                           "DEBIAN_CACHE_EXTRA"})
PROFILE_PATTERNS = ["*"]
PROFILE_ROOT = Path(__file__).resolve().parents[1] / "d-i/debian/hosts/profiles"
PROFILE_NAME = re.compile(r"(?:btrfs|f2fs)-(?:de|srv)(?:-[a-z0-9]+)*\Z")
DEFAULT_CHECKSUM = "xxhash"
BTRFS_SYS = Path("/sys/fs/btrfs")
CACHE_DIRS = (
    "metadata", "apt/objects", "apt/index", "artifacts/objects",
    "artifacts/index", "python/wheels", "bootstrap", "partial", "locks",
)
# Build and suite caches are optional for older media, but preparation and
# refresh must materialize them rather than waiting for the first consumer.
ACCELERATOR_DIRS = ("artifacts/compiled", "artifacts/repacked",
                    "bootstrap/forky", "bootstrap/trixie")
PROFILE_DIRS = ("git-bundles",)
# These are installer-owned data directories, not pre-created receipts.
# Older media may lack them; the installer creates them lazily.
OFFLINE_DIRS = (
    "offline/retained", "offline/snapshots", "offline/selections",
    "offline/public-receipts", "offline/public-requests", "offline/dependency-receipts",
    "offline/python-receipts", "offline/apt-archive-receipts",
    "offline/apt-index-receipts", "offline/bootstrap-objects",
    "offline/bootstrap", "offline/replay", "offline/apt-retained",
    "offline/target-package-receipts", "offline/bootstrap-package-receipts",
    "offline/qualification", "offline/tree-proofs",
)
# These namespaces contain private metadata and regular stream files.
# Missing roots are compatible with older prepared media.
DEPLOYMENT_DIRS = (
    "deployments", "deployment-base", "deployment-images",
    "deployment-image-links", "deployment-personal",
)
PERSONAL_MARKER = "metadata/personal-deployments"
PERSONAL_FORMAT = "debian-preseed-personal-deployments-v1\n"
PERSONAL_NAMESPACE = "metadata/personal-namespace-amd64"
PERSONAL_NAMESPACE_FILES = ("unshare", "ld-linux-x86-64.so.2", "libc.so.6")
PERSONAL_NAMESPACE_LIMIT = 16 * 1024 ** 2
MARKER = ".debian-preseed-cache"
POLICY = "metadata/cache-policy.json"
COMPRESS_DIRS = ("metadata", "apt/index", "artifacts/index")
RW_OPTIONS = "rw,nodev,nosuid,noexec,noatime,nodiscard,subvolid=5"
RO_OPTIONS = "ro,nodev,nosuid,noexec,noatime,nodiscard,subvolid=5,rescue=nologreplay"
CACHE_POLICY_V1 = {
    "policy_version": 1,
    "scope": "all-profiles",
    "recommended_mount_options": RW_OPTIONS.split(","),
    "compression_directories": {name: "zstd" for name in COMPRESS_DIRS},
    "space_management": {"max_usage_percent": 85, "reserve_target_bytes": 1024**3,
                         "reserve_cap_percent": 10},
    "object_identity": "sha256",
    "artifact_verification": "authenticated-expected-digest-required",
    "apt_identity": ["repository", "suite", "architecture", "package", "version", "digest"],
    "publish": "atomic-rename-after-verification",
}

# Advisory only; shared.env remains the authoritative installer policy.
# Recognize existing prepared media (v1/v2/v3) without forcing a reformat.
CACHE_POLICY_V2 = {
    **CACHE_POLICY_V1,
    "policy_version": 2,
    "space_management": {"max_usage_percent": 85, "min_free_gib": 10},
}

CACHE_POLICY = {
    **CACHE_POLICY_V1,
    "policy_version": 3,
    "space_management": {"max_usage_percent": 92, "min_free_gib": 2},
}

VALID_CACHE_POLICIES = (CACHE_POLICY_V1, CACHE_POLICY_V2, CACHE_POLICY)

MIB = 1024 ** 2
GIB = 1024 ** 3
SYS = Path("/sys/class/block")
COLUMNS = ("NAME,KNAME,PATH,TYPE,SIZE,MODEL,SERIAL,TRAN,RO,ROTA,"
           "MAJ:MIN,MOUNTPOINTS,FSTYPE,LABEL,PARTLABEL,UUID")
LINUX_DATA = "0FC63DAF-8483-4772-8E79-3D69D8477DE4"
ERASE_STARTED = False
RECONNECTED = set()
MIN_PARTITION_BYTES = GIB
MIN_PARTITION_MIB = MIN_PARTITION_BYTES // MIB
GPT_RESERVE_MIB = 2
DEFAULT_SECRETS_MIB = 4096
MIN_DISK_BYTES = 2 * MIN_PARTITION_BYTES + GPT_RESERVE_MIB * MIB
UPGRADE_STARTED = False


class PreparationError(Exception):
    pass


def require(condition, message):
    if not condition:
        raise PreparationError(message)


def run(*argv, capture=False, input_text=None, combined=False):
    try:
        result = subprocess.run(argv, check=True, text=True, input=input_text,
                                stdout=subprocess.PIPE if capture else None,
                                stderr=subprocess.STDOUT if combined else subprocess.PIPE if capture else None,
                                env={**os.environ, "LC_ALL": "C"})
    except subprocess.CalledProcessError as exc:
        detail = exc.stderr or exc.stdout
        if detail:
            print(detail.strip(), file=sys.stderr)
        raise
    return result.stdout


def settle():
    if shutil.which("udevadm"):
        try:
            run("udevadm", "settle", "--timeout=30")
        except subprocess.CalledProcessError:
            # Environments without a running udevd (e.g. minimal containers)
            # may return non-zero; fall back to kernel block state.
            pass


def scan():
    data = json.loads(run("lsblk", "--json", "--bytes", "--tree", "--output",
                          COLUMNS, capture=True))
    return data["blockdevices"]


def walk(nodes):
    for node in nodes:
        yield node
        yield from walk(node.get("children") or [])


def dev_number(path):
    info = os.stat(path)
    require(stat.S_ISBLK(info.st_mode), f"Not a block device: {path}")
    return f"{os.major(info.st_rdev)}:{os.minor(info.st_rdev)}"


def disk_identity(disk):
    base = SYS / disk["kname"]
    seq = base / "diskseq"
    return (dev_number(disk["path"]), str(base.resolve(strict=True)),
            seq.read_text().strip() if seq.exists() else None,
            int(disk["size"]), disk.get("serial"), disk.get("model"))


def read_attr(path):
    try:
        return path.read_text().strip().lower()
    except OSError:
        return ""


def external_connection(disk, *, allow_all_disks=False):
    """Use transport plus topology; RM/ROTA are not external-drive flags.

    USB transport is accepted without requiring a device-removable attribute.
    Existing DEBIAN_CACHE/DEBIAN_SECRETS media are accepted on any bus (NVMe
    or SATA/USB). Native PCIe NVMe requires positive external-facing PCI or
    Thunderbolt evidence unless explicitly selected via --all-disks / --device
    or interactive toggle (still protected by active/mounted/system-disk guards).
    """
    if disk.get("type") != "disk":
        return None
    try:
        base = (SYS / disk["kname"]).resolve(strict=True)
        if "virtual" in base.parts:
            return None
        transport = str(disk.get("tran") or "").lower()
        usb = transport == "usb"
        pci_external = False
        for ancestor in (base, *base.parents):
            subsystem = ancestor / "subsystem"
            if not subsystem.is_symlink():
                continue
            bus = subsystem.resolve(strict=True).name
            if bus == "usb" and (ancestor / "idVendor").is_file():
                usb = True
            elif bus == "thunderbolt":
                pci_external = True
            elif bus == "pci" and (read_attr(ancestor / "removable") == "removable"
                                     or read_attr(ancestor / "external_facing") in ("1", "yes", "true")):
                pci_external = True
        if usb:
            return "USB"
        if transport == "nvme" and pci_external:
            return "External PCIe NVMe"
        if transport == "nvme" and disk_identity(disk) in RECONNECTED:
            return "Reconnected NVMe"
        # Some UAS/USB bridges do not expose TRAN in lsblk.
        try:
            props = run("udevadm", "info", "--query=property", "--name=" + disk["path"], capture=True)
            props = dict(line.split("=", 1) for line in props.splitlines() if "=" in line)
            if props.get("ID_BUS") == "usb" or "-usb-" in props.get("ID_PATH", ""):
                return "USB"
        except (OSError, subprocess.CalledProcessError):
            pass
        # Already-prepared DEBIAN_CACHE / DEBIAN_SECRETS drives work on any bus
        # (including PCIe NVMe enclosures that omit external_facing in sysfs).
        if cache_state(disk) in ("paired", "legacy"):
            return "Managed NVMe" if transport == "nvme" else "Managed Drive"
        if allow_all_disks:
            return f"Unmounted {transport.upper()}" if transport else "Unmounted Disk"
    except (OSError, KeyError, RuntimeError):
        return None
    return None


def desktop_mounts(disk):
    """Only permit normal desktop data-volume mounts, never system paths."""
    mounts = set()
    for node in walk([disk]):
        for path in node.get("mountpoints") or []:
            if path and path.startswith(("/run/media/", "/media/")):
                mounts.add(path)
    return sorted(mounts, key=lambda x: (x.count("/"), len(x)), reverse=True)


def eligible_disks(tree, active, *, allow_all_disks=False):
    candidates = []
    for disk in tree:
        if disk.get("type") != "disk":
            continue
        connection = external_connection(disk, allow_all_disks=allow_all_disks)
        if not connection or int(disk.get("size") or 0) < MIN_DISK_BYTES:
            continue
        try:
            if busy_reasons(disk, active, allow_desktop_mounts=True):
                continue
            identity = disk_identity(disk)
        except (OSError, PreparationError, KeyError, RuntimeError):
            continue
        candidates.append((disk, identity, connection))
    return sorted(candidates, key=lambda item: item[0]["path"])


def current_disk(tree, path):
    found = [n for n in tree if n.get("type") == "disk" and n.get("path") == path]
    require(len(found) == 1, f"Selected whole disk no longer uniquely present: {path}")
    return found[0]


def mounted_devices():
    active = set()
    # Host PID 1 (when readable) and our own mount namespace, including bind mounts.
    for file in (Path("/proc/self/mountinfo"), Path("/proc/1/mountinfo")):
        try:
            lines = file.read_text().splitlines()
        except OSError:
            if file == Path("/proc/self/mountinfo"):
                raise
            continue
        for line in lines:
            fields = line.split()
            if len(fields) >= 5:
                active.add(fields[2])
    # Btrfs may use a synthetic mount device number; enumerate its live members.
    btrfs_root = Path("/sys/fs/btrfs")
    if btrfs_root.is_dir():
        for entry in btrfs_root.glob("*/devices/*"):
            dev = entry / "dev"
            if dev.is_file():
                active.add(dev.read_text().strip())
    # Swap partitions can be active without a regular filesystem mount.
    swaps = Path("/proc/swaps")
    if swaps.is_file():
        for line in swaps.read_text().splitlines()[1:]:
            path = line.split()[0].replace(r"\040", " ").replace(r"\134", "\\")
            if path.startswith("/dev/"):
                active.add(dev_number(path))
    return active


def busy_reasons(disk, active, *, allow_desktop_mounts=False):
    reasons = []
    if disk.get("ro") not in (False, 0, "0"):
        reasons.append("read-only or unknown read-only state")
    nodes = list(walk([disk]))
    known = {n["kname"] for n in nodes}
    for node in nodes:
        name = node["kname"]
        base = SYS / name
        if not base.exists():
            reasons.append(f"{name}: sysfs device unavailable")
            continue
        mounts = [m for m in (node.get("mountpoints") or []) if m]
        # A visible ordinary desktop mount is allowed for selection only.
        # All other mounts, active swap, holders and hidden filesystem members
        # remain blocked. Strict checks run again before any write.
        desktop_only = (allow_desktop_mounts and bool(mounts)
                        and all(m.startswith(("/run/media/", "/media/")) for m in mounts))
        if mounts and not desktop_only:
            reasons.append(f"{name}: mounted/active at {', '.join(mounts)}")
        if node.get("maj:min") in active and not desktop_only:
            reasons.append(f"{name}: active mount, Btrfs member or swap")
        if node is not disk and node.get("type") != "part":
            reasons.append(f"{name}: active dependent device ({node.get('type')})")
        holders = base / "holders"
        if not holders.is_dir():
            reasons.append(f"{name}: cannot inspect holders")
        else:
            names = [h.name for h in holders.iterdir()]
            if names:
                reasons.append(f"{name}: held by {', '.join(names)}")
    # Reject incomplete lsblk trees instead of overlooking an existing partition.
    for child in (SYS / disk["kname"]).resolve(strict=True).iterdir():
        if (child / "partition").is_file() and child.name not in known:
            reasons.append(f"{child.name}: partition missing from lsblk scan")
    return list(dict.fromkeys(reasons))


def check_exclusive(path):
    # Linux block-device exclusive open rejects active claims. Do not retain it
    # across commands, since the partitioner and mkfs need their own opens.
    fd = os.open(path, os.O_RDONLY | os.O_EXCL | os.O_CLOEXEC)
    os.close(fd)


def check_labels(tree, disk):
    own = {n["maj:min"] for n in walk([disk])}
    for n in walk(tree):
        if n.get("maj:min") not in own:
            for field in ("label", "partlabel"):
                if n.get(field) in LABELS:
                    raise PreparationError(f"Duplicate Debian volume {field} {n[field]}; disconnect the other drive first.")


def ensure_safe(path, identity, *, exclusive=False, allow_desktop_mounts=False, allow_all_disks=False):
    settle()
    tree = scan()
    disk = current_disk(tree, path)
    require(disk_identity(disk) == identity, "Selected disk identity changed; refusing to continue.")
    require(external_connection(disk, allow_all_disks=allow_all_disks),
            "External device classification changed or cannot be proven; refusing to continue.")
    require(int(disk.get("size") or 0) >= MIN_DISK_BYTES, "Selected disk is too small.")
    reasons = busy_reasons(disk, mounted_devices(), allow_desktop_mounts=allow_desktop_mounts)
    require(not reasons, "The selected whole drive is now in use or cannot be inspected safely. No further writes will be attempted.")
    check_labels(tree, disk)
    if exclusive:
        check_exclusive(path)
    return disk


@dataclass(frozen=True)
class PartitionPlan:
    disk_bytes: int
    sector_size: int
    sizes_mib: tuple[int, int]
    fixed: tuple[bool, bool]

    @property
    def available_bytes(self):
        return (self.disk_bytes // MIB - GPT_RESERVE_MIB) * MIB

    @property
    def allocated_bytes(self):
        return sum(self.sizes_mib) * MIB

    @property
    def unallocated_bytes(self):
        return self.available_bytes - self.allocated_bytes

    @property
    def reserved_bytes(self):
        return self.disk_bytes - self.available_bytes

    @property
    def geometry(self):
        sectors_per_mib = MIB // self.sector_size
        start = sectors_per_mib
        result = []
        for size in self.sizes_mib:
            count = size * sectors_per_mib
            result.append((start, count))
            start += count
        return tuple(result)

    @property
    def script(self):
        lines = ["label: gpt", "unit: sectors", ""]
        for label, (start, count) in zip(LABELS, self.geometry):
            lines.append(f'start={start}, size={count}, type={LINUX_DATA}, name="{label}"')
        return "\n".join(lines) + "\n"


def logical_sector_size(disk):
    value = int((SYS / disk["kname"] / "queue/logical_block_size").read_text())
    require(512 <= value <= 65536 and value & (value - 1) == 0 and MIB % value == 0,
            "Unsupported logical sector size.")
    return value


def partition_plan(size_bytes, sector_size, cache_mib=None, secrets_mib=None):
    require(type(sector_size) is int and 512 <= sector_size <= 65536
            and sector_size & (sector_size - 1) == 0 and MIB % sector_size == 0,
            "Unsupported logical sector size.")
    require(type(size_bytes) is int and size_bytes % sector_size == 0,
            "Invalid disk capacity or sector alignment.")
    available = size_bytes // MIB - GPT_RESERVE_MIB
    require(available >= 2 * MIN_PARTITION_MIB,
            "Drive too small for two 1 GiB partitions plus GPT/alignment space.")
    for value in (cache_mib, secrets_mib):
        require(value is None or (type(value) is int and value >= MIN_PARTITION_MIB),
                "Each partition must be at least 1 GiB (1024 MiB).")
    fixed = (cache_mib is not None, secrets_mib is not None)
    if not any(fixed):
        # Prefer cache capacity. Reserve 5% for secrets, bounded to 1-4 GiB.
        secrets_mib = min(DEFAULT_SECRETS_MIB, max(MIN_PARTITION_MIB, available // 20),
                          available - MIN_PARTITION_MIB)
        cache_mib = available - secrets_mib
    elif cache_mib is None:
        cache_mib = available - secrets_mib
    elif secrets_mib is None:
        secrets_mib = available - cache_mib
    require(cache_mib >= MIN_PARTITION_MIB and secrets_mib >= MIN_PARTITION_MIB
            and cache_mib + secrets_mib <= available,
            "Requested sizes exceed usable capacity or leave less than 1 GiB for the other partition.")
    return PartitionPlan(size_bytes, sector_size, (cache_mib, secrets_mib), fixed)


def parse_size_mib(text):
    """Bare numbers mean GiB; SI units are decimal. Round down to whole MiB."""
    match = re.fullmatch(r"([0-9]{1,12}(?:\.[0-9]{1,6})?)\s*(gib|gb|mib|mb|tib|tb)?",
                         text.strip(), re.IGNORECASE)
    require(match is not None, "Enter a size such as 100, 100GiB, 100GB or 102400MiB.")
    # Use integer arithmetic on Decimal's exact ratio, independent of decimal
    # context precision, so the allocated size cannot exceed the request.
    numerator, denominator = Decimal(match.group(1)).as_integer_ratio()
    unit = (match.group(2) or "gib").lower()
    multiplier = {"gib": GIB, "gb": 10**9, "mib": MIB, "mb": 10**6,
                  "tib": 1024**4, "tb": 10**12}[unit]
    result = numerator * multiplier // (denominator * MIB)
    require(result * MIB >= MIN_PARTITION_BYTES,
            "Each partition must be at least 1 GiB (1024 MiB).")
    return result


def format_capacity(value):
    return f"{value / GIB:.3f} GiB ({value / 10**9:.3f} GB; {value // MIB:,} MiB)"


def show_plan(plan):
    print("\n  Planned GPT layout (two Btrfs partitions)")
    print("  " + "-" * 76)
    for index, (label, size, fixed) in enumerate(zip(LABELS, plan.sizes_mib, plan.fixed), 1):
        print(f"  {index}  {label:<16} {format_capacity(size * MIB):<43} {'fixed' if fixed else 'auto'}")
    print("  " + "-" * 76)
    print(f"  Total allocated:  {format_capacity(plan.allocated_bytes)}")
    print(f"  Unallocated:      {format_capacity(plan.unallocated_bytes)} (excluding GPT reserve)")
    print(f"  GPT/alignment reserve: {GPT_RESERVE_MIB} MiB (+ {plan.reserved_bytes - GPT_RESERVE_MIB*MIB:,} bytes remainder)")


def choose_partition_plan(size_bytes, sector_size):
    automatic = partition_plan(size_bytes, sector_size)
    available = automatic.available_bytes // MIB
    print(f"\nUsable capacity: {format_capacity(automatic.available_bytes)}")
    print("Two partitions: shared cache for all profiles, then separate secrets storage.")
    print("Minimum: 1 GiB each. Bare numbers mean GiB; GB is decimal. Sizes round down to whole MiB.")
    print("Both auto: reserve 1-4 GiB for secrets (5% of usable capacity), use the rest for cache.")
    print("One fixed: the other receives the remaining capacity. Both fixed: unused space remains unpartitioned.")
    print("Preparing replaces the entire GPT; existing partitions are not preserved.")
    while True:
        requested = []
        for index, label in enumerate(LABELS):
            maximum = available - (requested[0] if index and requested[0] is not None else MIN_PARTITION_MIB)
            while True:
                value = input(f"  {label} size [Enter=auto; max {maximum / 1024:.3f} GiB; Q=cancel]: ").strip()
                if value.lower() in ("q", "quit"):
                    return None
                if value.lower() in ("", "auto"):
                    requested.append(None)
                    break
                try:
                    size = parse_size_mib(value)
                    require(size <= maximum, f"Too large. At most {maximum:,} MiB is available for this partition.")
                except PreparationError as exc:
                    print(f"  {exc}")
                    continue
                requested.append(size)
                break
        plan = partition_plan(size_bytes, sector_size, *requested)
        show_plan(plan)
        while True:
            confirm = input("Accept layout [Enter=accept | E=edit sizes | Q=cancel]: ").strip().lower()
            if confirm in ("", "y", "yes"):
                return plan
            if confirm in ("q", "quit"):
                return None
            if confirm in ("e", "edit"):
                break
            print("  Press Enter, E or Q.")


def cache_state(disk):
    labels = {n.get(field) for n in walk([disk]) for field in ("label", "partlabel")}
    if labels & LEGACY_LABELS:
        return "legacy"
    if set(LABELS) <= labels:
        return "paired"
    if LABEL in labels or SECRETS_LABEL in labels:
        return "legacy"
    return "new"


@dataclass(frozen=True)
class Partition:
    node: str
    label: str
    partuuid: str
    number: str
    size_bytes: int


def read_layout(disk, plan=None):
    table = json.loads(run("sfdisk", "--json", disk["path"], capture=True))["partitiontable"]
    sector = logical_sector_size(disk)
    capacity = int(disk["size"])
    require(table.get("label") == "gpt" and table.get("unit") == "sectors"
            and int(table.get("sectorsize", 0)) == sector, "Expected a matching GPT sector layout.")
    parts = table.get("partitions", [])
    require(len(parts) == len(LABELS), "Expected exactly two GPT partitions: DEBIAN_CACHE, DEBIAN_SECRETS.")
    if plan is not None:
        require((sector, capacity) == (plan.sector_size, plan.disk_bytes), "Disk geometry changed.")
    result = []
    previous_end = MIB // sector
    for index, (part, label) in enumerate(zip(parts, LABELS), 1):
        start, count = int(part["start"]), int(part["size"])
        require(start == previous_end and (count * sector) % MIB == 0
                and count * sector >= MIN_PARTITION_BYTES
                and (start + count) * sector <= capacity - MIB,
                f"Invalid or overlapping aligned partition geometry: {label}.")
        if plan is not None:
            require((start, count) == plan.geometry[index-1], "Partition geometry differs from the accepted plan.")
        node = part["node"]
        base = (SYS / Path(os.path.realpath(node)).name).resolve(strict=True)
        require(base.parent == (SYS / disk["kname"]).resolve(strict=True)
                and (base / "partition").read_text().strip() == str(index), "Wrong partition ownership or order.")
        require(part.get("name") == label and part.get("type", "").upper() == LINUX_DATA,
                f"Unexpected GPT partition name or type: {label}.")
        require(int((base / "start").read_text()) * 512 == start * sector
                and int((base / "size").read_text()) * 512 == count * sector,
                "Kernel and GPT geometry disagree.")
        result.append(Partition(node, label, str(uuid.UUID(part["uuid"])), dev_number(node), count * sector))
        previous_end = start + count
    require(len({p.partuuid for p in result}) == len(LABELS) and len({p.number for p in result}) == len(LABELS),
            "Duplicate partition UUID or device number.")
    return tuple(result)


def validate_fs(node, partuuid, label=LABEL):
    output = run("blkid", "-p", "-o", "export", node, capture=True)
    data = dict(line.split("=", 1) for line in output.splitlines() if "=" in line)
    require(data.get("TYPE") == "btrfs" and data.get("LABEL") == label,
            f"Incorrect Btrfs filesystem type or label: {label}.")
    require(data.get("PART_ENTRY_UUID", "").lower() == partuuid, "Partition UUID mismatch.")
    return str(uuid.UUID(data["UUID"]))


def verified_filesystems(parts):
    ids = {p.label: validate_fs(p.node, p.partuuid, p.label) for p in parts}
    require(len(set(ids.values())) == len(LABELS), "Duplicate filesystem UUIDs on selected disk.")
    return ids


def atomic_text(path, value, *, replace=False):
    fd, filename = tempfile.mkstemp(prefix=".cache-write-", dir=path.parent)
    temp = Path(filename)
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as fp:
            os.fchown(fp.fileno(), 0, 0)
            os.fchmod(fp.fileno(), 0o600)
            fp.write(value)
            fp.flush()
            os.fsync(fp.fileno())
        # Only advisory or redundant metadata can be replaced;
        # identity markers retain the original no-clobber contract.
        if replace:
            os.replace(temp, path)
        else:
            os.link(temp, path, follow_symlinks=False)
            temp.unlink()
        parent = os.open(path.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
    finally:
        temp.unlink(missing_ok=True)


def private_directory(path, *, device=None):
    info = path.lstat()
    require(device is None or info.st_dev == device,
            f"Unexpected filesystem boundary: {path.name}")
    require(stat.S_ISDIR(info.st_mode) and info.st_uid == info.st_gid == 0
            and stat.S_IMODE(info.st_mode) == 0o700,
            f"Unsafe cache directory: {path.name}")


def read_private_text(path, *, repair_probe=False):
    before = path.lstat()
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_size <= 65536, f"Unsafe cache metadata: {path.name}")
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as fp:
        info = os.fstat(fp.fileno())
        require((before.st_dev, before.st_ino) == (info.st_dev, info.st_ino)
                and stat.S_ISREG(info.st_mode) and info.st_nlink == 1
                and info.st_size <= 65536
                and (repair_probe or (info.st_uid == info.st_gid == 0
                     and stat.S_IMODE(info.st_mode) in (0o400, 0o600))),
                f"Unsafe cache metadata: {path.name}")
        data = fp.read(65537)
        require(len(data) <= 65536, "Cache metadata is too large.")
    return data.decode("utf-8")


def single_device_super(node, fsuuid):
    output = run("btrfs", "inspect-internal", "dump-super", node, capture=True)
    values = {}
    for line in output.splitlines():
        fields = line.split()
        if len(fields) >= 2 and fields[0] in ("fsid", "num_devices"):
            values.setdefault(fields[0], fields[1])
    require(values.get("num_devices") == "1" and values.get("fsid", "").lower() == fsuuid,
            "Expected a single-device Btrfs filesystem with the verified UUID.")


@contextmanager
def cache_mount(node, fsuuid, *, readonly):
    single_device_super(node, fsuuid)
    number = dev_number(node)
    for other in walk(scan()):
        if str(other.get("uuid") or "").lower() == fsuuid and other.get("maj:min") != number:
            raise PreparationError("Duplicate filesystem UUID; disconnect the other drive.")
    check_exclusive(node)
    # A mount obscures its mountpoint mode. Keep a separate private parent
    # so incorrectly permissive media roots are never exposed during repair.
    enclosure = Path(tempfile.mkdtemp(prefix="debian-cache-", dir="/run"))
    root = enclosure / "volume"
    mounted = False
    try:
        root.mkdir(mode=0o700)
        run("mount", "-t", "btrfs", "-o", RO_OPTIONS if readonly else RW_OPTIONS, node, str(root))
        mounted = True
        require(os.path.ismount(root), "Cache mount failed verification.")
        flags = os.statvfs(root).f_flag
        expected = os.ST_NOSUID | os.ST_NODEV | os.ST_NOEXEC
        require(flags & expected == expected and bool(flags & os.ST_RDONLY) == readonly,
                "Unexpected cache mount flags.")
        yield root
    finally:
        if mounted:
            try:
                run("umount", str(root))
            except BaseException:
                print(f"ERROR: could not unmount {root}; inspect manually.", file=sys.stderr)
                raise
        if root.exists():
            root.rmdir()
        enclosure.rmdir()


def read_cache_marker(root, partuuid, fsuuid, *, repair_probe=False):
    marker = json.loads(read_private_text(root / MARKER, repair_probe=repair_probe))
    expected = {"schema_version": 1, "kind": "debian-preseed-installation-cache",
                "label": LABEL, "filesystem": "btrfs", "filesystem_uuid": fsuuid,
                "partition_uuid": partuuid, "profile_patterns": PROFILE_PATTERNS,
                "scope": "all-profiles"}
    require(isinstance(marker, dict) and all(marker.get(k) == v for k, v in expected.items()),
            "Cache marker identity or shared-profile scope mismatch.")
    cache_id = marker.get("cache_id")
    require(isinstance(cache_id, str) and str(uuid.UUID(cache_id)) == cache_id,
            "Invalid cache identity.")
    return marker


def validate_cache_tree(root, partuuid, fsuuid):
    private_directory(root)
    device = root.lstat().st_dev
    for relative in CACHE_DIRS:
        path = root
        for component in Path(relative).parts:
            path /= component
            private_directory(path, device=device)
    # Older prepared drives may not yet have every offline directory. Check
    # existing ancestors without following a symlink; --upgrade adds missing ones.
    for relative in ACCELERATOR_DIRS + OFFLINE_DIRS + DEPLOYMENT_DIRS:
        path = root
        for component in Path(relative).parts:
            path /= component
            if not os.path.lexists(path):
                break
            private_directory(path, device=device)
    marker = read_cache_marker(root, partuuid, fsuuid)
    cache_id = marker["cache_id"]
    require(read_private_text(root / "metadata/schema-version").strip() == "1"
            and read_private_text(root / "metadata/cache-identity").strip() == cache_id,
            "Cache metadata disagrees with marker.")
    if os.path.lexists(root / POLICY):
        require(json.loads(read_private_text(root / POLICY)) in VALID_CACHE_POLICIES,
                "Unknown or changed advisory cache policy; refusing to overwrite it.")
    # This is the strict validator, used after repair and during ordinary
    # verification. Pre-consent repair probing uses read_cache_marker instead.
    personal_authorized(root)
    return marker


def personal_authorized(root):
    path = root / PERSONAL_MARKER
    if not os.path.lexists(path):
        return False
    require(read_private_text(path) == PERSONAL_FORMAT,
            "Unknown personal deployment authorization; preserve and inspect it.")
    return True


def personal_namespace_read(path, *, private):
    """Read only a direct, bounded, root-owned member; never execute media."""
    before = path.lstat()
    modes = (0o400, 0o600) if private else (0o644, 0o755)
    require(stat.S_ISREG(before.st_mode) and before.st_nlink == 1
            and before.st_uid == before.st_gid == 0
            and stat.S_IMODE(before.st_mode) in modes
            and 0 < before.st_size <= PERSONAL_NAMESPACE_LIMIT,
            f"Unsafe personal namespace member: {path.name}")

    def identity(info):
        return (info.st_dev, info.st_ino, info.st_mode, info.st_uid, info.st_gid,
                info.st_nlink, info.st_size, info.st_mtime_ns, info.st_ctime_ns)

    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC)
    with os.fdopen(fd, "rb") as stream:
        require(identity(os.fstat(stream.fileno())) == identity(before),
                "Personal namespace member changed before reading.")
        data = stream.read(PERSONAL_NAMESPACE_LIMIT + 1)
        require(len(data) == before.st_size
                and identity(os.fstat(stream.fileno())) == identity(before),
                "Personal namespace member changed while reading.")
    return data


def personal_namespace_source():
    require(os.uname().machine == "x86_64", "Personal namespace preparation requires AMD64 Debian.")
    lib = Path("/usr/lib/x86_64-linux-gnu")
    paths = (Path("/usr/bin/unshare"), lib / "ld-linux-x86-64.so.2", lib / "libc.so.6")
    data = {}
    for leaf, path in zip(PERSONAL_NAMESPACE_FILES, paths):
        for parent in path.parents:
            info = parent.lstat()
            require(stat.S_ISDIR(info.st_mode) and info.st_uid == 0 and not info.st_mode & 0o022,
                    f"Unsafe host namespace member directory: {parent}")
        content = personal_namespace_read(path, private=False)
        require(len(content) >= 64 and content[:6] == b"\x7fELF\x02\x01"
                and content[18:20] == b"\x3e\x00",
                f"Expected a native AMD64 ELF, not a wrapper: {leaf}")
        data[leaf] = content
    return data


def personal_namespace_receipt(data):
    return "personal-namespace-amd64-v1\n" + "".join(
        f"{hashlib.sha256(data[leaf]).hexdigest()} {len(data[leaf])} {leaf}\n"
        for leaf in PERSONAL_NAMESPACE_FILES)


def verify_personal_namespace(root):
    directory = root / PERSONAL_NAMESPACE
    private_directory(directory, device=root.lstat().st_dev)
    require({p.name for p in directory.iterdir()} == {*PERSONAL_NAMESPACE_FILES, "receipt.tsv"},
            "Unknown personal namespace bundle contents; preserve and inspect them.")
    data = {leaf: personal_namespace_read(directory / leaf, private=True)
            for leaf in PERSONAL_NAMESPACE_FILES}
    require(read_private_text(directory / "receipt.tsv") == personal_namespace_receipt(data),
            "Personal namespace bundle integrity failure; preserve and inspect it.")


def prepare_personal_namespace(root):
    """Publish a complete tool closure separately from all checkpoint streams."""
    private_directory(root / "metadata", device=root.lstat().st_dev)
    destination = root / PERSONAL_NAMESPACE
    if os.path.lexists(destination):
        verify_personal_namespace(root)
        return
    data = personal_namespace_source()
    stage = Path(tempfile.mkdtemp(prefix=".personal-namespace-", dir=destination.parent))
    try:
        for leaf, content in data.items():
            fd = os.open(stage / leaf, os.O_WRONLY | os.O_CREAT | os.O_EXCL | os.O_NOFOLLOW, 0o600)
            with os.fdopen(fd, "wb") as stream:
                stream.write(content)
                stream.flush()
                os.fsync(stream.fileno())
        atomic_text(stage / "receipt.tsv", personal_namespace_receipt(data))
        require(not os.path.lexists(destination), "Personal namespace bundle appeared concurrently.")
        stage.rename(destination)
        parent = os.open(destination.parent, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(parent)
        finally:
            os.close(parent)
        verify_personal_namespace(root)
    finally:
        if stage.exists():
            for leaf in (*PERSONAL_NAMESPACE_FILES, "receipt.tsv"):
                (stage / leaf).unlink(missing_ok=True)
            stage.rmdir()


def set_personal_authorization(root, enabled):
    private_directory(root)
    private_directory(root / "metadata", device=root.lstat().st_dev)
    current = personal_authorized(root)
    if enabled:
        prepare_personal_namespace(root)
        if not current:
            atomic_text(root / PERSONAL_MARKER, PERSONAL_FORMAT)
    elif current:
        (root / PERSONAL_MARKER).unlink()
        directory = os.open(root / "metadata", os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
        try:
            os.fsync(directory)
        finally:
            os.close(directory)


def compression_value(directory):
    return run("btrfs", "property", "get", "-t", "inode", str(directory), "compression", capture=True).strip().partition("=")[2].strip()


def ensure_private_tree(root, directories):
    """Add only missing private directories; never follow an indirect path."""
    private_directory(root)
    device = root.lstat().st_dev
    created = 0
    for relative in directories:
        parts = Path(relative).parts
        require(parts and not Path(relative).is_absolute()
                and all(part not in ("", ".", "..") for part in parts),
                "Invalid private directory name.")
        path = root
        for part in parts:
            path /= part
            try:
                path.mkdir(mode=0o700)
            except FileExistsError:
                pass
            else:
                os.chown(path, 0, 0, follow_symlinks=False)
                os.chmod(path, 0o700)
                created += 1
            private_directory(path, device=device)
    return created


# Only installer-owned namespaces are repaired. Native APT/boot exports
# deliberately expose 0755 directories and 0444 data below their digest
# directory; never convert those trees to private CAS permissions.
CACHE_ROOTS = tuple(sorted({Path(name).parts[0] for name in CACHE_DIRS + ACCELERATOR_DIRS + OFFLINE_DIRS + DEPLOYMENT_DIRS}))
NATIVE_ROOTS = {("offline", "bootstrap"), ("offline", "replay")}
HEX_DIGEST = re.compile(r"[0-9a-f]{64}\Z")


def native_export(parts):
    return (len(parts) >= 5 and tuple(parts[:2]) in NATIVE_ROOTS
            and HEX_DIGEST.fullmatch(parts[4]) is not None)


@dataclass
class RepairReport:
    directories: int = 0
    files: int = 0
    created: int = 0
    metadata: int = 0
    issues: list[str] = field(default_factory=list)


class LayoutRepair:
    """Metadata-only repair, confined to a privately mounted filesystem.

    Use directory-relative no-follow opens, pin identities before modifying
    metadata, never open a special file, and never modify a shared inode.
    Existing compliant objects are not opened or rehashed.
    """
    def __init__(self, root):
        self.root = root
        self.report = RepairReport()
        self.device = root.lstat().st_dev

    @staticmethod
    def identity(info):
        return info.st_dev, info.st_ino, stat.S_IFMT(info.st_mode)

    def normalize(self, fd, info, mode, *, directory):
        if info.st_uid != 0 or info.st_gid != 0:
            os.fchown(fd, 0, 0)
        if stat.S_IMODE(os.fstat(fd).st_mode) != mode:
            os.fchmod(fd, mode)
        current = os.fstat(fd)
        require(current.st_uid == current.st_gid == 0
                and stat.S_IMODE(current.st_mode) == mode,
                "Unable to apply managed ownership or permissions.")
        if directory:
            self.report.directories += 1
        else:
            self.report.files += 1

    def inspect(self, info, relative, *, directory):
        require(info.st_dev == self.device, f"Unexpected filesystem boundary: {relative}")
        require(stat.S_ISDIR(info.st_mode) if directory else
                stat.S_ISREG(info.st_mode) and info.st_nlink == 1,
                f"Unsafe managed entry: {relative}; preserved without following or replacing it.")

    @contextmanager
    def open_directory(self, parent, name, relative, *, create=False, mode=0o700):
        try:
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        except FileNotFoundError:
            if not create:
                raise
            os.mkdir(name, mode=0o700, dir_fd=parent)
            self.report.created += 1
            info = os.stat(name, dir_fd=parent, follow_symlinks=False)
        self.inspect(info, relative, directory=True)
        fd = os.open(name, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW |
                     os.O_CLOEXEC, dir_fd=parent)
        try:
            current = os.fstat(fd)
            require(self.identity(info) == self.identity(current), f"Directory changed: {relative}")
            if current.st_uid != 0 or current.st_gid != 0 or stat.S_IMODE(current.st_mode) != mode:
                self.normalize(fd, current, mode, directory=True)
            yield fd
        finally:
            os.close(fd)

    def repair_file(self, parent, name, relative, info, *, native=False):
        self.inspect(info, relative, directory=False)
        # Keep valid read-only private data read-only. Native exported files
        # must remain readable by the installer and native APT acquisition.
        mode = 0o444 if native else (0o400 if stat.S_IMODE(info.st_mode) == 0o400 else 0o600)
        if info.st_uid == info.st_gid == 0 and stat.S_IMODE(info.st_mode) == mode:
            return
        fd = os.open(name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK |
                     os.O_CLOEXEC, dir_fd=parent)
        try:
            current = os.fstat(fd)
            self.inspect(current, relative, directory=False)
            require(self.identity(info) == self.identity(current), f"File changed: {relative}")
            self.normalize(fd, current, mode, directory=False)
        finally:
            os.close(fd)

    def repair_children(self, parent, parts):
        # The enclosing root is private; scan each directory once and do not
        # read package, artifact, credential or bundle contents for chmod.
        with os.scandir(parent) as entries:
            for entry in entries:
                child = (*parts, entry.name)
                relative = "/".join(child)
                # Interrupted personal captures/receives can contain a
                # complete system tree, not cache metadata. Never traverse
                # or chmod its contents during a manual layout refresh.
                if (len(child) == 3 and child[0] == "deployment-personal"
                        and HEX_DIGEST.fullmatch(child[1])
                        and re.fullmatch(r"\.(?:candidate|deployment-base|prune)\.[A-Za-z0-9]{6}", child[2])):
                    continue
                try:
                    info = entry.stat(follow_symlinks=False)
                    native = native_export(child)
                    if stat.S_ISDIR(info.st_mode):
                        with self.open_directory(parent, entry.name, relative,
                                                 mode=0o755 if native else 0o700) as fd:
                            self.repair_children(fd, child)
                    else:
                        self.repair_file(parent, entry.name, relative, info, native=native)
                except PreparationError as exc:
                    # Do not let an unsafe indirect entry prevent independent
                    # ordinary metadata repairs. Never follow or delete it.
                    self.report.issues.append(str(exc))

    def repair(self, directories, marker, *, profiles=False):
        # The caller has verified the paired marker identities read-only.
        # Pin the mounted top-level filesystem itself before any changes.
        with self.open_directory(None, str(self.root), "volume") as root:
            marker_info = os.stat(marker, dir_fd=root, follow_symlinks=False)
            self.repair_file(root, marker, marker, marker_info)
            # Include older valid profile folders even if their source
            # profile has since been removed from the current checkout.
            if profiles:
                with os.scandir(root) as entries:
                    directories = tuple(sorted(set(directories) |
                                               {entry.name for entry in entries
                                                if PROFILE_NAME.fullmatch(entry.name)}))
            for name in directories:
                require("/" not in name and name not in ("", ".", ".."),
                        "Invalid managed root name.")
                try:
                    with self.open_directory(root, name, name, create=True) as fd:
                        self.repair_children(fd, (name,))
                        if profiles:
                            for leaf in PROFILE_DIRS:
                                try:
                                    with self.open_directory(fd, leaf, f"{name}/{leaf}", create=True):
                                        pass
                                except PreparationError as exc:
                                    self.report.issues.append(str(exc))
                except PreparationError as exc:
                    self.report.issues.append(str(exc))
        return self.report


def repair_cache_layout(root, partuuid, fsuuid):
    marker = read_cache_marker(root, partuuid, fsuuid, repair_probe=True)
    report = LayoutRepair(root).repair(CACHE_ROOTS, MARKER)
    device = root.lstat().st_dev
    # Complete independent directory repairs even if a different reserved
    # path is occupied by a symlink, hardlink, or another incompatible entry.
    for relative in CACHE_DIRS + ACCELERATOR_DIRS + OFFLINE_DIRS + DEPLOYMENT_DIRS:
        try:
            report.created += ensure_private_tree(root, (relative,))
        except PreparationError as exc:
            report.issues.append(str(exc))
        except (FileExistsError, NotADirectoryError):
            report.issues.append(f"Managed directory is occupied: {relative}")
    # These two files are redundant copies of the validated identity marker.
    # Restore missing, stale or invalid text without replacing the marker.
    for relative, expected in (("metadata/schema-version", "1\n"),
                               ("metadata/cache-identity", marker["cache_id"] + "\n")):
        path = root / relative
        try:
            private_directory(path.parent, device=device)
            exists = os.path.lexists(path)
            current = None
            if exists:
                try:
                    current = read_private_text(path).strip()
                except UnicodeDecodeError:
                    pass
            if current != expected.strip():
                atomic_text(path, expected, replace=exists)
                report.metadata += 1
        except PreparationError as exc:
            report.issues.append(str(exc))
        except (FileNotFoundError, NotADirectoryError):
            report.issues.append(f"Missing managed parent: {relative}")
    try:
        configure_policy(root, repair=True, issues=report.issues)
    except PreparationError as exc:
        report.issues.append(str(exc))
    except (FileNotFoundError, NotADirectoryError):
        report.issues.append("Missing managed cache policy parent.")
    if not report.issues:
        validate_cache_tree(root, partuuid, fsuuid)
    return report


def repair_secrets_layout(root, part, fsuuid, cache, cache_fsuuid, profiles):
    validate_secrets_tree(root, part, fsuuid, cache, cache_fsuuid, repair_probe=True)
    report = LayoutRepair(root).repair(profiles, SECRETS_MARKER, profiles=True)
    if not report.issues:
        validate_secrets_tree(root, part, fsuuid, cache, cache_fsuuid)
        for profile in profiles:
            private_directory(root / profile, device=root.lstat().st_dev)
            for leaf in PROFILE_DIRS:
                private_directory(root / profile / leaf, device=root.lstat().st_dev)
    return report


def show_repair(label, report):
    print(f"{label}: corrected {report.directories} directory and {report.files} file metadata entries; "
          f"created {report.created} managed directories; restored {report.metadata} identity metadata files.")
    for issue in dict.fromkeys(report.issues):
        print(f"  Unresolved: {issue}", file=sys.stderr)


def selected_profiles(extra=()):
    """Derive current profile stems, not templates or shared environments."""
    names = set(extra)
    for family, marker in (("desktop", "-de"), ("server", "-srv")):
        folder = PROFILE_ROOT / family
        if folder.is_dir():
            names.update(p.stem for p in folder.glob("*.env")
                         if p.is_file() and not p.is_symlink()
                         and PROFILE_NAME.fullmatch(p.stem) and marker in p.stem)
    require(all(PROFILE_NAME.fullmatch(name) for name in names),
            "Profile names must be actual btrfs/f2fs desktop/server profile stems.")
    return tuple(sorted(names))


def configure_policy(root, *, repair=False, issues=None):
    private_directory(root)
    device = root.lstat().st_dev
    if not repair:
        ensure_private_tree(root, ACCELERATOR_DIRS + OFFLINE_DIRS + DEPLOYMENT_DIRS)
    for name in COMPRESS_DIRS:
        try:
            # Validate every ancestor before using a path-based Btrfs command.
            path = root
            for component in Path(name).parts:
                path /= component
                private_directory(path, device=device)
            if compression_value(path) != "zstd":
                run("btrfs", "property", "set", "-t", "inode", str(path), "compression", "zstd")
                require(compression_value(path) == "zstd", f"Compression property not applied: {name}")
        except (PreparationError, FileNotFoundError, NotADirectoryError) as exc:
            if not repair or issues is None:
                raise
            issues.append(f"Compression policy unresolved for {name}: {exc}")
    current = None
    private_directory(root / "metadata", device=device)
    exists = os.path.lexists(root / POLICY)
    if exists:
        try:
            current = json.loads(read_private_text(root / POLICY))
        except (json.JSONDecodeError, UnicodeDecodeError):
            require(repair, "Malformed advisory policy; use --upgrade.")
        if current not in VALID_CACHE_POLICIES:
            # The advisory policy is generated data, not a source of runtime
            # settings. Repair old/damaged versions after explicit consent.
            # Do not downgrade an unknown future schema or follow a link.
            version = current.get("policy_version") if isinstance(current, dict) else None
            require(repair and (version is None or
                                type(version) is int and version in (1, 2, 3)),
                    "Unknown advisory policy version; preserved without replacement.")
    if current != CACHE_POLICY:
        atomic_text(root / POLICY, json.dumps(CACHE_POLICY, indent=2) + "\n",
                    replace=exists)
        require(json.loads(read_private_text(root / POLICY)) == CACHE_POLICY, "Cache policy mismatch.")


def mkfs_options(checksum=DEFAULT_CHECKSUM, bgt=True):
    require(checksum in ("xxhash", "crc32c"), "Unsupported checksum.")
    listing = run("mkfs.btrfs", "-O", "list-all", capture=True, combined=True)
    def available(name):
        return bool(re.search(r"(?<![\w-])" + re.escape(name) + r"(?![\w-])", listing))
    features = ["extref", "skinny-metadata", "no-holes", "free-space-tree"]
    require(all(available(name) for name in features), "Required Btrfs formatting features unavailable.")
    bgt_available = available("block-group-tree") or available("bgt")
    require(not bgt or bgt_available, "Block-group-tree unavailable; update btrfs-progs or use --no-block-group-tree.")
    if bgt_available:
        features.append("block-group-tree" if bgt else "^block-group-tree")
    return ["--nodiscard", "--data", "single", "--metadata", "dup", "--checksum", checksum,
            "-O", ",".join(features)]


def ensure_btrfs_support(checksum=None, bgt=None):
    if "btrfs" not in Path("/proc/filesystems").read_text().split():
        require(shutil.which("modprobe"), "Btrfs kernel module unavailable.")
        run("modprobe", "btrfs")
        require("btrfs" in Path("/proc/filesystems").read_text().split(), "Btrfs kernel support unavailable.")
    if checksum:
        supported = read_attr(BTRFS_SYS / "features/supported_checksums").split()
        require(checksum in supported or (checksum == "xxhash" and "xxhash64" in supported),
                f"Kernel does not advertise {checksum} support.")
    if bgt:
        require((BTRFS_SYS / "features/block_group_tree").is_file(), "Kernel does not advertise block-group-tree support.")


def inspect_features(fsuuid, checksum=None, bgt=None):
    root = BTRFS_SYS / fsuuid
    raw = read_attr(root / "checksum")
    require(bool(raw), "Unable to read mounted filesystem checksum.")
    actual = raw.split()[0]
    if actual == "xxhash64":
        actual = "xxhash"
    def enabled(name):
        path = root / "features" / name
        if not path.exists():
            return False
        value = read_attr(path)
        require(value in ("0", "1"), f"Unknown filesystem feature state: {name}")
        return value == "1"
    require((root / "features").is_dir(), "Cannot inspect Btrfs features.")
    actual_bgt = enabled("block_group_tree")
    if checksum is not None:
        require(actual == checksum, f"Checksum mismatch: {actual} != {checksum}.")
        require(all(enabled(name) for name in ("extended_iref", "skinny_metadata", "no_holes", "free_space_tree")),
                "Required on-disk Btrfs features missing.")
    if bgt is not None:
        require(actual_bgt == bgt, "Block-group-tree mismatch.")
    print(f"Checksum: {actual} | Block-group-tree: {'enabled' if actual_bgt else 'disabled'}")
    return actual, actual_bgt


def initialize(node, partuuid, fsuuid, checksum, bgt, *, personal=False):
    with cache_mount(node, fsuuid, readonly=False) as root:
        inspect_features(fsuuid, checksum, bgt)
        os.chown(root, 0, 0, follow_symlinks=False)
        os.chmod(root, 0o700)
        ensure_private_tree(root, CACHE_DIRS)
        cache_id = str(uuid.uuid4())
        marker = {"schema_version": 1, "kind": "debian-preseed-installation-cache",
                  "cache_id": cache_id, "label": LABEL, "filesystem": "btrfs",
                  "filesystem_uuid": fsuuid, "partition_uuid": partuuid,
                  "profile_patterns": PROFILE_PATTERNS, "scope": "all-profiles",
                  "created_at": dt.datetime.now(dt.timezone.utc).isoformat()}
        configure_policy(root)
        if personal:
            set_personal_authorization(root, True)
        atomic_text(root / "metadata/schema-version", "1\n")
        atomic_text(root / "metadata/cache-identity", cache_id + "\n")
        atomic_text(root / MARKER, json.dumps(marker, indent=2) + "\n")
        validate_cache_tree(root, partuuid, fsuuid)
        run("btrfs", "filesystem", "sync", str(root))


def secrets_identity(part, fsuuid, cache, cache_fsuuid):
    return {"schema_version": 1, "kind": "debian-preseed-secrets",
            "label": SECRETS_LABEL, "filesystem": "btrfs", "scope": "all-profiles",
            "filesystem_uuid": fsuuid, "partition_uuid": part.partuuid,
            "cache_filesystem_uuid": cache_fsuuid, "cache_partition_uuid": cache.partuuid,
            "encrypted": False}


def validate_secrets_tree(root, part, fsuuid, cache, cache_fsuuid, *, repair_probe=False):
    if not repair_probe:
        private_directory(root)
    marker = json.loads(read_private_text(root / SECRETS_MARKER, repair_probe=repair_probe))
    expected = secrets_identity(part, fsuuid, cache, cache_fsuuid)
    require(isinstance(marker, dict) and all(marker.get(k) == v for k, v in expected.items()),
            "Secrets marker identity or paired-cache mismatch.")
    return marker


def initialize_secrets(part, fsuuid, cache, cache_fsuuid, checksum, bgt, profiles):
    with cache_mount(part.node, fsuuid, readonly=False) as root:
        inspect_features(fsuuid, checksum, bgt)
        os.chown(root, 0, 0, follow_symlinks=False)
        os.chmod(root, 0o700)
        ensure_private_tree(root, tuple(f"{profile}/{leaf}" for profile in profiles for leaf in PROFILE_DIRS))
        marker = secrets_identity(part, fsuuid, cache, cache_fsuuid)
        marker["created_at"] = dt.datetime.now(dt.timezone.utc).isoformat()
        atomic_text(root / SECRETS_MARKER, json.dumps(marker, indent=2) + "\n")
        validate_secrets_tree(root, part, fsuuid, cache, cache_fsuuid)
        run("btrfs", "filesystem", "sync", str(root))


def verify_secrets(root, part, fsuuid, cache, cache_fsuuid, *, scrub=False,
                   upgrading=False, checksum=None, bgt=None):
    validate_secrets_tree(root, part, fsuuid, cache, cache_fsuuid, repair_probe=upgrading)
    inspect_features(fsuuid, checksum, bgt)
    usage = os.statvfs(root)
    print(f"Secrets volume: {usage.f_bavail * usage.f_frsize / GIB:.2f} GiB available; NOT encrypted.")
    if upgrading:
        print("Existing profile ownership and permissions will be repaired after confirmation.")
    else:
        print("Secrets filesystem root is private.")
    run("btrfs", "device", "stats", "-c", str(root))
    if scrub:
        run("btrfs", "scrub", "start", "-B", "-r", str(root))


def verify_cache(root, partuuid, fsuuid, *, scrub=False, upgrading=False, checksum=None, bgt=None):
    if upgrading:
        # Only validate volume identity before consent. Permissions, missing
        # managed directories and redundant metadata are repairable.
        marker = read_cache_marker(root, partuuid, fsuuid, repair_probe=True)
    else:
        marker = validate_cache_tree(root, partuuid, fsuuid)
    inspect_features(fsuuid, checksum, bgt)
    usage = os.statvfs(root)
    print(f"Cache {marker['cache_id']}: {usage.f_bavail * usage.f_frsize / GIB:.2f} GiB available.")
    if upgrading:
        print("Managed metadata and permissions will be repaired after confirmation.")
    elif os.path.lexists(root / POLICY):
        if json.loads(read_private_text(root / POLICY)) in (CACHE_POLICY_V1, CACHE_POLICY_V2):
            print("Legacy advisory policy remains compatible; use --upgrade to refresh it.")
        for name in COMPRESS_DIRS:
            if compression_value(root / name) != "zstd":
                require(upgrading, f"Compression property differs: {name}; use --upgrade.")
    else:
        print("Advisory policy missing; use --upgrade to initialize it.")
    if not upgrading:
        enabled = personal_authorized(root)
        print("Personal deployment capture/restore: " + ("AUTHORIZED" if enabled else "disabled"))
        if enabled:
            print("WARNING: personal checkpoints may contain passwords, keys and private data.")
    run("btrfs", "device", "stats", "-c", str(root))
    if scrub:
        run("btrfs", "scrub", "start", "-B", "-r", str(root))


def menu_text(value):
    # Device model/serial strings originate in hardware, not trusted UI text.
    return " ".join(str(value or "not reported").split()).encode(
        "ascii", "replace").decode("ascii")


def disk_menu(screen, *, allow_all_disks=False):
    """Display one row per eligible whole drive, never its children."""
    screen.keypad(True)
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    selected = 0
    candidates = []
    status = ""
    reconnect_baseline = None
    show_all = allow_all_disks

    def physical_nvme_ids(tree):
        result = set()
        for disk in tree:
            if disk.get("type") != "disk" or disk.get("tran") != "nvme":
                continue
            try:
                base = (SYS / disk["kname"]).resolve(strict=True)
                if "virtual" not in base.parts:
                    result.add(disk_identity(disk))
            except (OSError, KeyError, PreparationError, RuntimeError):
                continue
        return result

    def refresh(*, arm=False):
        nonlocal candidates, selected, status, reconnect_baseline
        # Keep the same physical drive highlighted if it survives refresh.
        previous = candidates[selected][1] if candidates else None
        try:
            settle()
            tree = scan()
            if arm:
                # User has explicitly disconnected the intended external NVMe.
                reconnect_baseline = physical_nvme_ids(tree)
                status = "Reconnect the external NVMe, then press R."
            elif reconnect_baseline is not None:
                new = physical_nvme_ids(tree) - reconnect_baseline
                if len(new) == 1:
                    RECONNECTED.update(new)
                    reconnect_baseline = None
                    status = "Reconnected NVMe detected; verify the model and capacity."
                elif len(new) > 1:
                    reconnect_baseline = None
                    status = "Multiple new NVMe devices; unplug the intended one and retry H."
                else:
                    status = "No new NVMe yet. Reconnect it and press R."
            else:
                status = "Showing all unmounted non-system disks (NVMe/SATA/USB)." if show_all else ""
            candidates = eligible_disks(tree, mounted_devices(), allow_all_disks=show_all)
            if not candidates and not status:
                status = "No external drives detected. Press A to show unmounted NVMe/SATA disks."
        except (PreparationError, OSError, subprocess.CalledProcessError,
                ValueError, KeyError, RuntimeError):
            candidates = []
            status = "Drive scan failed. Press R to retry."
        selected = next((i for i, (_, identity, _) in enumerate(candidates)
                         if identity == previous), 0)

    def write(y, x, value, attr=0):
        height, width = screen.getmaxyx()
        if 0 <= y < height and 0 <= x < width - 1:
            try:
                screen.addnstr(y, x, value, width - x - 1, attr)
            except curses.error:
                pass

    refresh()
    while True:
        screen.erase()
        height, width = screen.getmaxyx()
        if height < 10 or width < 40:
            write(0, 0, "Resize terminal to at least 40 x 10.")
            write(1, 0, "Q/Esc: quit")
            screen.refresh()
            if screen.getch() in (ord("q"), ord("Q"), 27):
                return None
            continue
        write(0, 2, f"DEBIAN EXTERNAL DRIVE  |  v{VERSION}", curses.A_BOLD)
        write(1, 2, "Select the whole drive (NVMe or SATA/USB) for CACHE + SECRETS.")
        write(2, 2, "-" * min(width - 4, 100))
        rows = height - 8
        start = min(max(0, selected - rows + 1), max(0, len(candidates) - rows))
        if candidates:
            for i in range(start, min(len(candidates), start + rows)):
                disk, _, connection = candidates[i]
                prefix = "> " if i == selected else "  "
                # No partition names, counts, mountpoints or excluded disks.
                line = (f"{prefix}{disk['path']:<18} {int(disk['size']) / GIB:7.1f} GiB  "
                        f"{menu_text(disk.get('model'))}  [{connection}]"
                        + (" [mounted]" if desktop_mounts(disk) else ""))
                attr = curses.A_REVERSE | curses.A_BOLD if i == selected else 0
                write(3 + i - start, 2, line.ljust(max(0, width - 4)), attr)
        else:
            write(3, 2, "No eligible whole drives detected.", curses.A_BOLD)
        write(height - 5, 2, status)
        write(height - 4, 2, "NVMe missing? Press A to show unmounted disks, or H then reconnect + R.")
        write(height - 3, 2, "-" * min(width - 4, 100))
        write(height - 2, 2, "Up/Down: select  Enter: confirm  A: all unmounted  R: refresh  H: hotplug  Q: quit",
              curses.A_BOLD)
        screen.refresh()
        key = screen.getch()
        if key in (ord("q"), ord("Q"), 27):
            return None
        if key in (ord("r"), ord("R")):
            refresh()
        elif key in (ord("a"), ord("A")):
            show_all = not show_all
            refresh()
        elif key in (ord("h"), ord("H")):
            refresh(arm=True)
        elif key in (curses.KEY_UP, ord("k")) and candidates:
            selected = (selected - 1) % len(candidates)
        elif key in (curses.KEY_DOWN, ord("j")) and candidates:
            selected = (selected + 1) % len(candidates)
        elif key == curses.KEY_HOME and candidates:
            selected = 0
        elif key == curses.KEY_END and candidates:
            selected = len(candidates) - 1
        elif key in (10, 13, curses.KEY_ENTER) and candidates:
            return (*candidates[selected], show_all)


def choose_disk(*, allow_all_disks=False):
    try:
        return curses.wrapper(lambda scr: disk_menu(scr, allow_all_disks=allow_all_disks))
    except curses.error as exc:
        raise PreparationError("Cannot open interactive menu. Use a normal terminal with a valid TERM setting.") from exc


@dataclass(frozen=True)
class DriveOperation:
    label: str
    description: str
    mode: str | None = None
    personal: bool | None = None
    reformat: bool = False
    dry_run: bool = False


def operation_choices(state):
    """Offer only applicable operations; keep a non-writing default."""
    require(state in ("new", "legacy", "paired"), "Unknown external drive layout.")
    format_choices = (
        DriveOperation("Preview reformat", "Preview sizes and GPT layout; no disk changes.",
                       reformat=True, dry_run=True),
        DriveOperation("Preview reformat + Personal", "Preview personal-enabled formatting; no writes.",
                       personal=True, reformat=True, dry_run=True),
        DriveOperation("Reformat (ERASE DATA)", "Erase both partitions; disable personal checkpoints.",
                       reformat=True),
        DriveOperation("Reformat + Personal (ERASE DATA)", "Erase both partitions; authorize private system checkpoints.",
                       personal=True, reformat=True),
    )
    if state != "paired":
        return format_choices
    return (
        DriveOperation("Verify (read-only)", "Check both managed volumes without writing.", mode="verify"),
        DriveOperation("Refresh", "Repair in place; keep personal authorization and cached data.",
                       mode="upgrade"),
        DriveOperation("Refresh + Personal", "Repair and authorize private checkpoints; preserve data.",
                       mode="upgrade", personal=True),
        DriveOperation("Refresh + Disable Personal", "Disable future personal checkpoints; preserve existing data.",
                       mode="upgrade", personal=False),
        DriveOperation("Scrub (read-only)", "Verify and scrub both Btrfs volumes without repair writes.", mode="scrub"),
        *format_choices,
    )


def operation_menu(screen, path, state):
    """Choose one operation before any disk write or unmount."""
    choices = operation_choices(state)
    screen.keypad(True)
    try:
        curses.curs_set(0)
    except curses.error:
        pass
    selected = 0

    def write(y, x, value, attr=0):
        height, width = screen.getmaxyx()
        if 0 <= y < height and 0 <= x < width - 1:
            try:
                screen.addnstr(y, x, value, width - x - 1, attr)
            except curses.error:
                pass

    while True:
        screen.erase()
        height, width = screen.getmaxyx()
        if height < 10 or width < 40:
            write(0, 0, "Resize terminal to at least 40 x 10.")
            write(1, 0, "Q/Esc: cancel")
            screen.refresh()
            if screen.getch() in (ord("q"), ord("Q"), 27):
                return None
            continue
        write(0, 2, f"DEBIAN EXTERNAL DRIVE  |  v{VERSION}", curses.A_BOLD)
        write(1, 2, f"Operation for {menu_text(path)} [{state}]")
        write(2, 2, "-" * min(width - 4, 100))
        rows = height - 7
        start = min(max(0, selected - rows + 1), max(0, len(choices) - rows))
        for i in range(start, min(len(choices), start + rows)):
            line = ("> " if i == selected else "  ") + choices[i].label
            attr = curses.A_REVERSE | curses.A_BOLD if i == selected else 0
            write(3 + i - start, 2, line.ljust(width - 4), attr)
        description = textwrap.wrap(choices[selected].description, width=width - 4)
        for i, line in enumerate(description[:2]):
            write(height - 4 + i, 2, line)
        write(height - 2, 2, f"{selected + 1}/{len(choices)}  Up/Down: select  Enter: confirm")
        write(height - 1, 2, "Home/End: first/last  Q/Esc: cancel")
        screen.refresh()
        key = screen.getch()
        if key in (ord("q"), ord("Q"), 27):
            return None
        if key in (curses.KEY_UP, ord("k")):
            selected = (selected - 1) % len(choices)
        elif key in (curses.KEY_DOWN, ord("j")):
            selected = (selected + 1) % len(choices)
        elif key == curses.KEY_HOME:
            selected = 0
        elif key == curses.KEY_END:
            selected = len(choices) - 1
        elif key in (10, 13, curses.KEY_ENTER):
            return choices[selected]


def choose_operation(path, state):
    try:
        return curses.wrapper(operation_menu, path, state)
    except curses.error as exc:
        raise PreparationError("Cannot open operation menu. Use a normal terminal with a valid TERM setting.") from exc


def approve_unmount(path, identity, *, allow_all_disks=False):
    disk = ensure_safe(path, identity, allow_desktop_mounts=True, allow_all_disks=allow_all_disks)
    mounts = desktop_mounts(disk)
    if mounts:
        if input("Unmount selected drive's desktop volumes normally? [y/N]: ").strip().lower() not in ("y", "yes"):
            return False
        for mountpoint in mounts:
            disk = ensure_safe(path, identity, allow_desktop_mounts=True, allow_all_disks=allow_all_disks)
            require(mountpoint in desktop_mounts(disk), "Mount changed; refusing to unmount.")
            run("umount", "--", mountpoint)
    return True


def recheck_pair(path, identity, parts, fsuuids=None, plan=None, *, allow_all_disks=False):
    disk = ensure_safe(path, identity, exclusive=True, allow_all_disks=allow_all_disks)
    require(read_layout(disk, plan) == parts, "Paired partition identity changed.")
    if fsuuids is not None:
        require(verified_filesystems(parts) == fsuuids, "Filesystem identity changed.")
    return disk


def verify_pair(path, identity, parts, fsuuids, *, scrub=False, upgrading=False,
                checksum=None, bgt=None, plan=None, allow_all_disks=False):
    cache, secrets = parts
    # Verify both partitions independently. Secrets contents are never printed.
    for part in parts:
        recheck_pair(path, identity, parts, fsuuids, plan, allow_all_disks=allow_all_disks)
        fsuuid = fsuuids[part.label]
        print(f"\nVerifying {part.label}: {part.node}")
        with cache_mount(part.node, fsuuid, readonly=True) as root:
            if part.label == LABEL:
                verify_cache(root, part.partuuid, fsuuid, scrub=scrub, upgrading=upgrading,
                             checksum=checksum, bgt=bgt)
            else:
                verify_secrets(root, part, fsuuid, cache, fsuuids[LABEL], scrub=scrub,
                               upgrading=upgrading, checksum=checksum, bgt=bgt)


def maintain(disk, identity, mode, profiles, *, personal=None, allow_all_disks=False):
    global UPGRADE_STARTED
    path = disk["path"]
    require(cache_state(disk) == "paired", "Maintenance requires both DEBIAN_CACHE and DEBIAN_SECRETS.")
    parts = read_layout(disk)
    fsuuids = verified_filesystems(parts)
    verify_pair(path, identity, parts, fsuuids, scrub=mode == "scrub", upgrading=mode == "upgrade",
                allow_all_disks=allow_all_disks)
    if mode == "upgrade":
        print("Repair both filesystems in place: ownership, permissions, missing managed directories,")
        print("identity metadata, deployment directories and cache policy. Existing bytes are preserved.")
        if personal is True:
            print("WARNING: personal checkpoints may contain plaintext private files, password hashes,")
            print("SSH keys, credentials and configured application state. This drive is NOT encrypted.")
            print("Only authorize a drive you physically control and trust as a root-code source.")
        elif personal is False:
            print("Disable future personal capture/restore; existing checkpoint bytes are NOT erased.")
        if input(f"Type 'UPGRADE {path}' to repair both volumes: ") != f"UPGRADE {path}":
            print("Cancelled; no upgrade changes.")
            return 0
        recheck_pair(path, identity, parts, fsuuids, allow_all_disks=allow_all_disks)
        cache = parts[0]
        UPGRADE_STARTED = True
        issues = []
        with cache_mount(cache.node, fsuuids[LABEL], readonly=False) as root:
            report = repair_cache_layout(root, cache.partuuid, fsuuids[LABEL])
            if not report.issues:
                if personal is not None:
                    set_personal_authorization(root, personal)
                elif personal_authorized(root):
                    prepare_personal_namespace(root)
            run("btrfs", "filesystem", "sync", str(root))
            show_repair(LABEL, report)
            issues.extend(report.issues)
        recheck_pair(path, identity, parts, fsuuids, allow_all_disks=allow_all_disks)
        secrets = parts[1]
        with cache_mount(secrets.node, fsuuids[SECRETS_LABEL], readonly=False) as root:
            report = repair_secrets_layout(root, secrets, fsuuids[SECRETS_LABEL],
                                           cache, fsuuids[LABEL], profiles)
            run("btrfs", "filesystem", "sync", str(root))
            show_repair(SECRETS_LABEL, report)
            issues.extend(report.issues)
        require(not issues, "Ordinary repairs completed on both volumes; unresolved unsafe entries "
                "were preserved and must be inspected. Rerun --upgrade after resolving them.")
        verify_pair(path, identity, parts, fsuuids, allow_all_disks=allow_all_disks)
    print(f"{mode.capitalize()} completed for both volumes. No partitioning or formatting performed.")
    return 0


def main():
    global ERASE_STARTED
    parser = argparse.ArgumentParser(description=__doc__,
                                     epilog="Without an operation or formatting flag, choose the operation interactively.")
    parser.add_argument("--version", action="version", version=f"%(prog)s {VERSION}")
    parser.add_argument("--dry-run", action="store_true", help="preview without unmounting or writing")
    parser.add_argument("--device", metavar="DEV",
                        help="target whole block device (e.g. /dev/nvme0n1 or /dev/sdb); still verified unmounted and non-system")
    parser.add_argument("--all-disks", action="store_true",
                        help="include all unmounted non-system NVMe/SATA/USB disks in the selection menu")
    parser.add_argument("--profile", action="append", default=[], metavar="STEM",
                        help="additional secrets profile folder (repeatable; checkout profiles are automatic)")
    modes = parser.add_mutually_exclusive_group()
    modes.add_argument("--reformat", action="store_true", help="replace existing cache layouts (ERASES DATA)")
    modes.add_argument("--verify", action="store_true", help="verify both volumes read-only")
    modes.add_argument("--scrub", action="store_true", help="verify and scrub both volumes read-only")
    modes.add_argument("--upgrade", "--refresh", dest="upgrade", action="store_true",
                       help="repair/refresh both managed filesystems in place without clearing data")
    personal_options = parser.add_mutually_exclusive_group()
    personal_options.add_argument("--personal", dest="personal", action="store_true",
                                  help="authorize private full-system checkpoints on this trusted drive")
    personal_options.add_argument("--disable-personal", dest="personal", action="store_false",
                                  help="disable personal checkpoints without deleting existing data")
    parser.set_defaults(personal=None)
    parser.add_argument("--checksum", choices=("xxhash", "crc32c"), help="new filesystem checksum (default xxhash)")
    bgt_options = parser.add_mutually_exclusive_group()
    bgt_options.add_argument("--modern-btrfs", dest="bgt", action="store_true", help="enable block-group-tree (default)")
    bgt_options.add_argument("--no-block-group-tree", dest="bgt", action="store_false", help="disable block-group-tree")
    parser.set_defaults(bgt=None)
    args = parser.parse_args()
    profiles = selected_profiles(args.profile)
    mode = "verify" if args.verify else "scrub" if args.scrub else "upgrade" if args.upgrade else None
    explicit_format = args.checksum is not None or args.bgt is not None
    require(args.personal is None or mode in (None, "upgrade"),
            "Personal authorization changes require --refresh, or initial formatting/--reformat.")
    require(not (mode and (args.dry_run or explicit_format)), "Maintenance modes do not accept formatting options or --dry-run.")
    require(os.geteuid() == 0, "Run with sudo (root privileges required).")
    require(sys.stdin.isatty() and sys.stdout.isatty(), "Interactive terminal required; unattended erase is disabled.")
    # Ensure standard sbin directories are searchable under minimal PATH / sudo.
    current_path = os.environ.get("PATH", "").split(os.pathsep)
    for directory in ("/usr/sbin", "/sbin", "/usr/bin", "/bin"):
        if directory not in current_path and Path(directory).is_dir():
            current_path.append(directory)
    os.environ["PATH"] = os.pathsep.join(p for p in current_path if p)
    Path("/run/lock").mkdir(parents=True, exist_ok=True)
    commands = ("lsblk", "sfdisk", "mkfs.btrfs", "btrfs", "blkid", "mount", "umount")
    missing = [c for c in commands if shutil.which(c) is None]
    require(not missing, "Missing tools: " + ", ".join(missing) + ". Install python3 fdisk util-linux btrfs-progs mount.")
    os.umask(0o077)
    allow_all_disks = bool(args.all_disks or args.device)
    if args.device:
        settle()
        tree = scan()
        resolved = os.path.realpath(args.device)
        disk = current_disk(tree, resolved)
        connection = external_connection(disk, allow_all_disks=True)
        require(connection, f"Device is not an eligible whole physical disk: {resolved}")
        require(int(disk.get("size") or 0) >= MIN_DISK_BYTES, "Selected disk is too small.")
        reasons = busy_reasons(disk, mounted_devices(), allow_desktop_mounts=True)
        require(not reasons, f"Selected drive {resolved} is in use or unsafe: {'; '.join(reasons)}")
        identity = disk_identity(disk)
        path = disk["path"]
    else:
        selection = choose_disk(allow_all_disks=allow_all_disks)
        if selection is None:
            print("Cancelled; no disk changes.")
            return 0
        disk, identity, connection, allow_all_disks = selection
        path = disk["path"]
    disk = ensure_safe(path, identity, allow_desktop_mounts=True, allow_all_disks=allow_all_disks)
    state = cache_state(disk)
    # Explicit command-line requests retain their existing behavior. Select an
    # operation before any write or unmount when no operation flags were given.
    if not (mode or args.reformat or args.dry_run or explicit_format or args.personal is not None):
        operation = choose_operation(path, state)
        if operation is None:
            print("Cancelled; no disk changes.")
            return 0
        disk = ensure_safe(path, identity, allow_desktop_mounts=True, allow_all_disks=allow_all_disks)
        require(cache_state(disk) == state, "Drive layout changed during operation selection; restart.")
        mode = operation.mode
        args.personal = operation.personal
        args.reformat = operation.reformat
        args.dry_run = operation.dry_run
        print(f"Selected operation: {operation.label}")
    print(f"\nSelected whole drive: {path}  |  {menu_text(disk.get('model'))}  |  {int(disk['size']) / GIB:.2f} GiB")
    print(f"Connection: {connection} | Serial: {menu_text(disk.get('serial'))}")
    if state == "legacy" and not args.reformat:
        print("Older or incomplete Debian cache/secrets layout detected. It will not be modified.")
        print("Back up any cache data and secrets you need; use --reformat to create both volumes.")
        return 0 if args.dry_run else 2
    if state == "paired" and not args.reformat and mode is None:
        require(not explicit_format, "Formatting options on existing caches require explicit --reformat.")
        if args.dry_run:
            print("Existing paired layout detected; no changes. Use --verify or --reformat --dry-run.")
            return 0
        mode = "upgrade" if args.personal is not None else "verify"
        print("Existing paired layout detected; " +
              ("refreshing authorization after consent." if mode == "upgrade" else "defaulting to read-only verification."))
    if mode:
        require(state == "paired", "Both Debian volumes are required on the selected drive.")
        read_layout(disk)
        with open("/run/lock/debian-cache-prepare.lock", "a", encoding="utf-8") as lock:
            fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
            if not approve_unmount(path, identity, allow_all_disks=allow_all_disks):
                print("Cancelled; no filesystem changes.")
                return 0
            disk = ensure_safe(path, identity, exclusive=True, allow_all_disks=allow_all_disks)
            ensure_btrfs_support()
            return maintain(disk, identity, mode, profiles, personal=args.personal, allow_all_disks=allow_all_disks)
    plan = choose_partition_plan(int(disk["size"]), logical_sector_size(disk))
    if plan is None:
        print("Cancelled; no disk changes.")
        return 0
    checksum = args.checksum or DEFAULT_CHECKSUM
    bgt = args.bgt is not False
    print(f"\nLayout: GPT / two Btrfs partitions / {LABEL} + {SECRETS_LABEL}")
    print("DEBIAN_SECRETS is root-only but NOT encrypted. Do not store plaintext credentials on it.")
    if args.personal:
        print("WARNING: personal system checkpoints on DEBIAN_CACHE may contain plaintext credentials,")
        print("private keys and account data. Keep this unencrypted drive physically secure.")
    print(f"Scope: all installation profiles | Checksum: {checksum} | BGT: {'enabled' if bgt else 'disabled'}")
    print("Data: single | Metadata: DUP | CoW and data checksums retained")
    print(f"Secrets profile folders to initialize: {len(profiles)}")
    if not profiles:
        print("No checkout profiles discovered. Add a profile with --profile or create its root-only folder later.")
    if plan.sizes_mib[0] <= 2 * 1024:
        print("WARNING: the default installer 2 GiB free-space reserve prevents writes on a cache this small.")
        print("Choose a larger cache or explicitly configure EXTERNAL_CACHE_MIN_FREE_GIB in shared.env.")
    if state == "legacy":
        print("The old layout, cached data and any secrets will be removed; no automatic migration.")
    if args.dry_run:
        print("Dry run complete. No disk changes or unmounts.")
        return 0
    options = mkfs_options(checksum, bgt)
    ensure_btrfs_support(checksum, bgt)
    print("\nWARNING: all existing partitions and data on this drive will be lost.")
    if input(f"Type exactly 'ERASE {path}' to proceed: ") != f"ERASE {path}":
        print("Cancelled; no disk changes.")
        return 0
    with open("/run/lock/debian-cache-prepare.lock", "a", encoding="utf-8") as lock:
        fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
        if not approve_unmount(path, identity, allow_all_disks=allow_all_disks):
            print("Cancelled; no disk changes.")
            return 0
        disk = ensure_safe(path, identity, exclusive=True, allow_all_disks=allow_all_disks)
        require(args.reformat or cache_state(disk) == "new", "Existing Debian cache/secrets layout detected; explicit --reformat is required.")
        require(int(disk["size"]) == plan.disk_bytes and logical_sector_size(disk) == plan.sector_size,
                "Disk geometry changed since preview.")
        ERASE_STARTED = True
        print("\nCreating GPT and two partitions...")
        run("sfdisk", "--lock=yes", "--wipe", "always", "--wipe-partitions", "always", path, input_text=plan.script)
        disk = ensure_safe(path, identity, exclusive=True, allow_all_disks=allow_all_disks)
        parts = read_layout(disk, plan)
        for part in parts:
            recheck_pair(path, identity, parts, plan=plan, allow_all_disks=allow_all_disks)
            check_exclusive(part.node)
            print(f"\nFormatting {part.node} as Btrfs: {part.label}")
            run("mkfs.btrfs", *options, "--label", part.label, part.node)
            settle()
        recheck_pair(path, identity, parts, plan=plan, allow_all_disks=allow_all_disks)
        fsuuids = verified_filesystems(parts)
        cache, secrets = parts
        # Initialize secrets first so a ready cache marker is not published
        # until both filesystems have been formatted and secrets initialized.
        recheck_pair(path, identity, parts, fsuuids, plan, allow_all_disks=allow_all_disks)
        print(f"\nInitializing {SECRETS_LABEL}...")
        initialize_secrets(secrets, fsuuids[SECRETS_LABEL], cache, fsuuids[LABEL], checksum, bgt, profiles)
        recheck_pair(path, identity, parts, fsuuids, plan, allow_all_disks=allow_all_disks)
        print(f"\nInitializing {LABEL}...")
        initialize(cache.node, cache.partuuid, fsuuids[LABEL], checksum, bgt, personal=bool(args.personal))
        print("\nFinal read-only verification:")
        verify_pair(path, identity, parts, fsuuids, checksum=checksum, bgt=bgt, plan=plan, allow_all_disks=allow_all_disks)
        print("\nReady:")
        for part in parts:
            print(f"  {part.node} | {part.label} | {part.size_bytes / GIB:.3f} GiB | UUID={fsuuids[part.label]}")
        print("Both volumes initialized, verified and unmounted.")
        print("The installer recognizes the two labels automatically when enabled.")
        print("For explicitly authorized private Git caching, configure EXTERNAL_SECRETS_UUID with the secrets filesystem UUID.")
        print("Secrets storage is NOT encrypted. Empty folders are optional inputs, not installation blockers.")
        print("Use the operation menu or --refresh to align the layout without erasing cached objects.")
        print("Use --refresh --personal to authorize private system checkpoints on existing media.")
    return 0


if __name__ == "__main__":
    try:
        sys.exit(main())
    except (PreparationError, OSError, subprocess.CalledProcessError, ValueError, KeyError, TypeError, EOFError, KeyboardInterrupt) as exc:
        print(f"\nERROR: {exc or 'interrupted'}", file=sys.stderr)
        if ERASE_STARTED:
            print("Disk modification began; it may now be partially initialized. Inspect it before reuse.", file=sys.stderr)
        elif UPGRADE_STARTED:
            print("In-place repair began; existing data was not reformatted. "
                  "Rerun --upgrade after addressing any reported unresolved entries.", file=sys.stderr)
        else:
            print("No partitioning or formatting was started.", file=sys.stderr)
        sys.exit(1)
