#!/usr/bin/python3
"""Transfer a completed personal target to an owned Btrfs staging tree.

The caller supplies a validated current mount plan. Native GNU tar preserves
numeric ownership, modes, ACLs, extended attributes, links and sparse data.
Both children are supervised by the enclosing installer process group.
"""
import errno
import fcntl
import hashlib
import heapq
import json
import os
from pathlib import Path
import re
import shutil
import stat
import struct
import subprocess
import tempfile
import sys

PATH = re.compile(r"/[A-Za-z0-9_./+@-]*")
ENV = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C", "HOME": "/root"}


def paths(file):
    if file.stat().st_size > 32768:
        raise ValueError("oversized mount plan")
    return validated_paths(file.read_text(encoding="ascii").splitlines())


def validated_paths(values, *, limit=128):
    if not values or len(values) > limit or len(set(values)) != len(values):
        raise ValueError("invalid mount plan")
    for value in values:
        if not PATH.fullmatch(value) or (value != "/" and (
                value.endswith("/") or any(part in ("", ".", "..")
                                           for part in value[1:].split("/")))):
            raise ValueError("invalid mount path")
    return values


def transfer_plan(mounts, excluded):
    if mounts.count("/") != 1 or "/" in excluded:
        raise ValueError("invalid root plan")
    for mount in mounts:
        if any(mount == path or mount.startswith(path + "/") for path in excluded):
            raise ValueError("excluded mount in backup plan")
    for mount in sorted(mounts, key=lambda path: (len(Path(path).parts), path)):
        prefix = mount.rstrip("/") + "/"
        # Exclude nested declared mounts explicitly, including Btrfs mounts
        # with a shared device number. Each is transferred once below.
        omissions = sorted({"./" + path[len(prefix):]
                            for path in (*mounts, *excluded)
                            if path != mount and path.startswith(prefix)})
        yield mount, omissions


OWNERSHIP_NAME = ".installer-personal-ownership.json"
PACKAGE_STATE_NAME = ".installer-personal-package-state.json"
TOPOLOGY_NAME = ".installer-personal-subvolumes.json"
TOPOLOGY_LIMIT = 8 * 1024 * 1024
TOPOLOGY_COUNT = 16384
DETACHED_ROOT = "/.installer-personal-physical"
TOP_VIEW_NAME = ".installer-native-top"


def capture_filesystems(fstab, mounts):
    if fstab.stat().st_size > 32768:
        raise ValueError("oversized filesystem plan")
    result = {}
    for line in fstab.read_text(encoding="ascii").splitlines():
        fields = line.split()
        if (len(fields) != 6 or fields[1] not in mounts
                or fields[1] in result
                or fields[2] not in ("btrfs", "xfs", "ext4", "f2fs")):
            raise ValueError("invalid filesystem plan")
        result[fields[1]] = fields[2]
    if set(result) != set(mounts):
        raise ValueError("incomplete filesystem plan")
    return result


def direct_directory(path):
    info = path.lstat()
    if not stat.S_ISDIR(info.st_mode) or path.resolve(strict=True) != path:
        raise ValueError("indirect checkpoint directory")
    return info


def btrfs_command(*args, timeout=60):
    tool = shutil.which("btrfs", path=ENV["PATH"])
    if tool is None:
        raise ValueError("Btrfs utility unavailable")
    return subprocess.run([tool, *map(os.fspath, args)], check=True,
                          stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                          stderr=subprocess.DEVNULL, env=ENV, timeout=timeout).stdout


# Linux UAPI, amd64 (the personal checkpoint policy currently admits amd64
# only). Fixed-size ioctl structs avoid parsing localized CLI path output.
U64_MAX = (1 << 64) - 1
ZERO_UUID = "0" * 32
UUID_HEX = re.compile(r"[0-9a-f]{32}")
QGROUP_LIMIT_FLAGS = 0x3f


def btrfs_ioctl(path, direction, number, buffer):
    if struct.calcsize("P") != 8 or sys.byteorder != "little":
        raise ValueError("unsupported Btrfs ioctl ABI")
    direct_directory(path)
    request = (direction << 30) | (len(buffer) << 16) | (0x94 << 8) | number
    fd = os.open(path, os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW)
    try:
        fcntl.ioctl(fd, request, buffer, True)
    finally:
        os.close(fd)
    return buffer


def filesystem_id(path):
    raw = btrfs_ioctl(path, 2, 31, bytearray(1024))  # BTRFS_IOC_FS_INFO
    if struct.unpack_from("=Q", raw, 8)[0] != 1:
        raise ValueError("unsupported multi-device Btrfs filesystem")
    fsid = raw[16:32].hex()
    if fsid == ZERO_UUID:
        raise ValueError("missing Btrfs filesystem identity")
    return fsid


def subvolume_info(path):
    if direct_directory(path).st_ino != 256:
        raise ValueError("not a Btrfs subvolume root")
    raw = btrfs_ioctl(path, 2, 60, bytearray(504))  # BTRFS_IOC_GET_SUBVOL_INFO
    identity = struct.unpack_from("=Q", raw, 0)[0]
    container, _, _, flags = struct.unpack_from("=4Q", raw, 264)
    if identity != 5 and not 256 <= identity < (1 << 48):
        raise ValueError("invalid native subvolume ID")
    return {"id": identity, "container": container, "readonly": bool(flags & 2),
            "uuid": raw[296:312].hex(), "parent_uuid": raw[312:328].hex(),
            "received_uuid": raw[328:344].hex()}


def subvolume_readonly(path):
    return subvolume_info(path)["readonly"]


def quota_items(path):
    # BTRFS_IOC_TREE_SEARCH on quota tree 8. The search key is 104 bytes;
    # every native result has a 32-byte header and a bounded item payload.
    # Advance lexicographically across pages without relying on CLI output.
    key = (0, 0, 0)
    total = 0
    while True:
        obj, typ, off = key
        raw = bytearray(4096)
        struct.pack_into("=7Q4I4Q", raw, 0,
                         8, obj, U64_MAX, off, U64_MAX, 0, U64_MAX,
                         typ, 255, 4096, 0, 0, 0, 0, 0)
        try:
            btrfs_ioctl(path, 3, 17, raw)
        except OSError as error:
            if error.errno == errno.ENOENT and total == 0:
                return  # the quota tree does not exist when disabled
            raise
        count = struct.unpack_from("=I", raw, 64)[0]
        if count == 0:
            return
        position = 104
        for _ in range(count):
            if position + 32 > len(raw):
                raise ValueError("truncated Btrfs quota search header")
            _, obj, off, typ, size = struct.unpack_from("=3Q2I", raw, position)
            position += 32
            if (obj, typ, off) < key or typ > 255 or position + size > len(raw):
                raise ValueError("invalid Btrfs quota search result")
            total += 1
            if total > 262144:
                raise ValueError("excessive Btrfs quota tree")
            yield obj, typ, off, bytes(raw[position:position + size])
            position += size
            if off < U64_MAX:
                key = (obj, typ, off + 1)
            elif typ < 255:
                key = (obj, typ + 1, 0)
            elif obj < U64_MAX:
                key = (obj + 1, 0, 0)
            else:
                return


def quota_config(items):
    mode = "off"
    groups, limits, relations = set(), {}, set()
    status = False
    for obj, kind, offset, data in items:
        if kind == 240 and obj == offset == 0 and len(data) >= 32 and not status:
            version, _, flags, _ = struct.unpack_from("<4Q", data)
            if version != 1 or flags & ~15:
                raise ValueError("unknown Btrfs quota status")
            status = True
            if flags & 1:
                mode = "simple" if flags & 8 else "full"
        elif kind == 242 and obj == 0 and len(data) >= 40:
            groups.add(offset)
        elif kind == 244 and obj == 0 and len(data) == 40:
            limits[offset] = list(struct.unpack("<5Q", data))
        elif kind == 246 and len(data) == 0:
            if obj >> 48 < offset >> 48:
                relations.add((obj, offset))
            elif obj >> 48 == offset >> 48:
                raise ValueError("invalid Btrfs quota group relation")
        else:
            raise ValueError("unknown Btrfs quota tree item")
    if mode == "off":
        if groups or limits or relations:
            raise ValueError("incomplete Btrfs quota disable")
        return {"mode": "off", "groups": [], "relations": []}
    if set(limits) != groups:
        raise ValueError("incomplete Btrfs qgroup metadata")
    return {"mode": mode, "groups": [[group, *limits[group]] for group in sorted(groups)],
            "relations": [list(pair) for pair in sorted(relations)]}


def native_quota_config(path):
    return quota_config(quota_items(path))


def root_backrefs(view):
    """Enumerate live Btrfs root backrefs without traversing ordinary files.

    Linux root tree (1), ROOT_BACKREF_KEY (144). Search uses ordered
    (objectid,type,offset) keys and bounded 4096-byte ioctl result pages.
    A root backref is a packed <QQH> directory inode, sequence, name size,
    followed by the raw filesystem name.
    """
    key = (256, 0, 0)
    maximum = (1 << 48) - 1
    total = 0
    while key[0] <= maximum:
        obj, typ, off = key
        raw = bytearray(4096)
        struct.pack_into("=7Q4I4Q", raw, 0,
                         1, obj, maximum, off, U64_MAX, 0, U64_MAX,
                         typ, 255, 4096, 0, 0, 0, 0, 0)
        btrfs_ioctl(view, 3, 17, raw)
        count = struct.unpack_from("=I", raw, 64)[0]
        if not count:
            return
        position = 104
        for _ in range(count):
            if position + 32 > len(raw):
                raise ValueError("truncated Btrfs root search")
            _, obj, off, typ, size = struct.unpack_from("=3Q2I", raw, position)
            position += 32
            if ((obj, typ, off) < key or obj > maximum or typ > 255
                    or position + size > len(raw)):
                raise ValueError("invalid Btrfs root search result")
            total += 1
            if total > 262144:
                raise ValueError("excessive Btrfs root tree")
            if typ == 144:
                if size < 19:
                    raise ValueError("truncated Btrfs root backref")
                directory, _, length = struct.unpack_from("<QQH", raw, position)
                name = bytes(raw[position + 18:position + size])
                if length != len(name) or not 1 <= length <= 255:
                    raise ValueError("invalid Btrfs root backref name")
                yield obj, off, directory, name
            position += size
            if off < U64_MAX:
                key = (obj, typ, off + 1)
            elif typ < 255:
                key = (obj, typ + 1, 0)
            else:
                key = (obj + 1, 0, 0)


def root_directory_name(view, tree, inode):
    if inode == 256:
        return b""
    raw = bytearray(4096)
    struct.pack_into("=2Q", raw, 0, tree, inode)
    btrfs_ioctl(view, 3, 18, raw)  # BTRFS_IOC_INO_LOOKUP
    name, separator, _ = bytes(raw[16:]).partition(b"\0")
    if not separator or not name or len(name) >= 4079 or not name.endswith(b"/"):
        raise ValueError("invalid Btrfs root directory lookup")
    logical_path("/" + os.fsdecode(name[:-1]))
    return name


def physical_root_paths(refs, directory_name):
    """Resolve the containment graph using raw names, never CLI path text."""
    parents = {}
    for child, parent, inode, name in refs:
        if (child in parents or not 256 <= child < 1 << 48
                or (parent != 5 and not 256 <= parent < 1 << 48)
                or inode < 256 or name in (b"", b".", b"..")
                or b"/" in name or b"\0" in name or len(parents) >= TOPOLOGY_COUNT):
            raise ValueError("invalid Btrfs containment graph")
        parents[child] = (parent, inode, name)
    locations = {5: "/"}
    directory_names = {}
    for child in parents:
        stack, visiting = [], set()
        current = child
        while current not in locations:
            if current in visiting or current not in parents:
                raise ValueError("unresolved Btrfs containment graph")
            visiting.add(current)
            stack.append(current)
            current = parents[current][0]
        while stack:
            current = stack.pop()
            parent, inode, name = parents[current]
            key = (parent, inode)
            if key not in directory_names:
                directory_names[key] = directory_name(parent, inode)
            suffix = directory_names[key] + name
            physical = locations[parent].rstrip("/") + "/" + os.fsdecode(suffix)
            locations[current] = logical_path(physical)
    if len(set(locations.values())) != len(locations):
        raise ValueError("ambiguous Btrfs physical locations")
    return locations


def top_view_map(views):
    result = {}
    direct_directory(views)
    for view in views.iterdir():
        if not view.name.isdecimal() or subvolume_info(view)["id"] != 5:
            raise ValueError("invalid native top-level view")
        fsid = filesystem_id(view)
        if fsid in result:
            raise ValueError("duplicate top-level view")
        result[fsid] = view
    return result


def path_below(path, parent):
    return path == parent or path.startswith(parent.rstrip("/") + "/")


def detached_path(row):
    return f"{DETACHED_ROOT}/{row['fsid']}/{row['id']}"


def detached_row(row):
    return not row["mounted"] and row["path"] == detached_path(row)


def physical_exclusions(nodes, excluded):
    # Project logical exclusions through every enclosing mount. This also
    # covers underlying directories hidden by a separate logical mount.
    result = {}
    for row in nodes:
        if not row["mounted"]:
            continue
        physical = result.setdefault(row["fsid"], set())
        for path in excluded:
            if path_below(path, row["path"]):
                suffix = path[len(row["path"].rstrip("/")):].lstrip("/")
                physical.add(row["physical"].rstrip("/") + "/" + suffix)
    return result


def inactive_selector(options, nodes, fsid, default_id=None):
    """Resolve an inactive fstab selector to a captured native identity."""
    fields = options.split(",")
    ids = [item[9:] for item in fields if item.startswith("subvolid=")]
    names = [item[7:] for item in fields if item.startswith("subvol=")]
    if len(ids) > 1 or len(names) > 1:
        raise ValueError("ambiguous inactive subvolume selector")
    if ids and not re.fullmatch(r"[0-9]{1,15}", ids[0]):
        raise ValueError("invalid inactive subvolume ID")
    identity = int(ids[0]) if ids else None
    if identity == 0:
        identity = 5
    physical = mountinfo_root("/" + names[0].lstrip("/")) if names else None
    if identity is None and physical is None:
        identity = default_id
        if identity is None:
            raise ValueError("inactive default subvolume is unknown")
    matches = [row["path"] for row in nodes.values() if row["fsid"] == fsid
               and (identity is None or row["id"] == identity)
               and (physical is None or row["physical"] == physical)]
    if len(matches) != 1:
        raise ValueError("inactive mount does not name one captured subvolume")
    return matches[0]


def capture_mount_policies(work, native):
    nodes = native_topology_validate(native)
    transient = (work / "unlisted-mounts").read_text(encoding="ascii").splitlines()
    if transient:
        validated_paths(transient)
        if not set(transient) <= set(native.get("extra", {})) | set(native.get("aliases", {})):
            raise ValueError("unlisted active mount lacks a captured owner")
        native["transient"] = sorted(transient)
    data = (work / "inactive-mounts").read_bytes()
    if len(data) > 32768:
        raise ValueError("oversized inactive mount plan")
    inactive, defaults = {}, {}
    for line in os.fsdecode(data).splitlines():
        logical, anchor, options = line.split("\t")
        validated_paths([logical, anchor] if logical != anchor else [logical])
        owner = nodes.get(anchor)
        if (logical in inactive or logical == "/" or owner is None
                or not owner["mounted"] or anchor in native["extra"]):
            raise ValueError("invalid inactive mount anchor")
        fsid = owner["fsid"]
        if not any(item.startswith(("subvol=", "subvolid=")) for item in options.split(",")):
            if fsid not in defaults:
                raw = btrfs_command("subvolume", "get-default", Path(anchor))
                match = re.match(rb"^ID ([0-9]{1,15})(?: |\n|$)", raw)
                if match is None:
                    raise ValueError("unavailable default subvolume identity")
                defaults[fsid] = int(match[1])
        target = inactive_selector(options, nodes, fsid, defaults.get(fsid))
        inactive[logical] = {"target": target, "flags": mount_flags(options)}
    if inactive:
        native["inactive"] = inactive
    native_topology_validate(native)


def detached_capture(work, destination, native, excluded):
    views = top_view_map(work / TOP_VIEW_NAME)
    if set(views) != set(native["quotas"]):
        raise ValueError("capture top-level filesystem set differs")
    known = {(row["fsid"], row["id"]): row for row in native["nodes"]}
    exclusions = physical_exclusions(native["nodes"], excluded)
    staged = []
    for fsid, view in views.items():
        # native_capture has already synchronized each writable native
        # filesystem. Do not request a write transaction on the ro view.
        locations = physical_root_paths(root_backrefs(view),
                                        lambda tree, inode: root_directory_name(view, tree, inode))
        blocked = exclusions.get(fsid, set())
        for (owner, identity), row in known.items():
            if owner == fsid and locations.get(identity) != row["physical"]:
                raise ValueError("visible root changed during physical discovery")
        # Each physical root is copied once. Reserved installer work roots
        # and projected exclusions never become additional archive members.
        for identity, physical in locations.items():
            if identity == 5 or (fsid, identity) in known:
                continue
            if (any(path_below(physical, item) for item in blocked)
                    or physical.split("/")[1].startswith((".installer-", ".deployment-base.",
                                                           ".deployment-scratch."))):
                continue
            source = view / physical[1:]
            info = subvolume_info(source)
            if info["id"] != identity or filesystem_id(source) != fsid:
                raise ValueError("physical root identity changed during capture")
            row = {"path": "", "mounted": False, "fsid": fsid, "physical": physical, **info}
            row["path"] = detached_path(row)
            staged.append((row, source))
        # Quota inventory belongs to the same synchronized authorized view.
        native["quotas"][fsid] = native_quota_config(view)
        # A later identity check after each transfer rejects a moved or
        # replaced subvolume. The enclosing installer phase has no
        # interactive desktop writers.
        if len(staged) + len(known) > TOPOLOGY_COUNT + 128:
            raise ValueError("too many physical subvolumes")
    if not staged:
        return
    native["format"] = 4
    native["nodes"].extend(row for row, _ in staged)
    nodes = native_topology_validate(native)
    by_location = {(row["fsid"], row["physical"]): path for path, row in nodes.items()}
    omissions = {row["path"]: set() for row, _ in staged}
    for path, row in nodes.items():
        if row["physical"] == "/":
            continue
        parent = Path(row["physical"]).parent
        while True:
            owner = by_location.get((row["fsid"], str(parent)))
            if owner is not None:
                if owner in omissions:
                    prefix = nodes[owner]["physical"].rstrip("/") + "/"
                    omissions[owner].add("./" + row["physical"][len(prefix):])
                break
            if parent == Path("/"):
                break
            parent = parent.parent
    for row, source in staged:
        prefix = row["physical"].rstrip("/") + "/"
        omit = omissions[row["path"]]
        omit.update("./" + item[len(prefix):] for item in exclusions.get(row["fsid"], ())
                    if item.startswith(prefix))
        output = destination / row["path"][1:]
        output.mkdir(mode=0o700, parents=True, exist_ok=False)
        transfer(str(source), output, sorted(omit))
        if subvolume_info(source) != {key: row[key] for key in
                                      ("id", "container", "readonly", "uuid", "parent_uuid", "received_uuid")}:
            raise ValueError("physical subvolume changed during transfer")


# A mountpoint and its physical Btrfs tree path are different identities.
# The installer passes mountinfo roots from its own namespace, not paths
# inferred from fstab options or localized btrfs command output.
MOUNT_FLAGS = {"rw", "ro", "suid", "nosuid", "dev", "nodev", "exec", "noexec",
               "atime", "noatime", "relatime", "strictatime", "diratime",
               "nodiratime", "lazytime", "nolazytime", "nofail", "noauto",
               "auto", "defaults"}
FLAG_PAIRS = ({"ro", "rw"}, {"suid", "nosuid"}, {"dev", "nodev"},
              {"exec", "noexec"}, {"atime", "noatime", "relatime", "strictatime"},
              {"diratime", "nodiratime"}, {"lazytime", "nolazytime"},
              {"auto", "noauto"})


def mount_flags(options):
    fields = options.split(",")
    if len(fields) != len(set(fields)) or any(not item for item in fields):
        raise ValueError("ambiguous mount options")
    chosen = set(fields) & MOUNT_FLAGS
    if any(len(chosen & pair) > 1 for pair in FLAG_PAIRS):
        raise ValueError("conflicting mount flags")
    # Filesystem-wide options are owned by the fresh layout, not replayed.
    chosen -= {"defaults", "rw", "auto"}
    return ",".join(sorted(chosen)) or "defaults"


def mountinfo_root(value):
    raw = os.fsencode(value)
    if re.search(rb"\\(?!040|011|012|134)", raw):
        raise ValueError("invalid mountinfo escape")
    raw = re.sub(rb"\\([0-7]{3})", lambda match: bytes([int(match[1], 8)]), raw)
    path = os.fsdecode(raw)
    if path != "/":
        logical_path(path)
    return path


def mount_alias_plan(roots, fsids, native, options, excluded, filesystems):
    """Select one physical transfer owner and retain safe additional mounts."""
    groups = {}
    for path, physical in roots.items():
        groups.setdefault((fsids[path], physical), []).append(path)
    aliases = {}

    def overlaps(a, b):
        return a == b or a.startswith(b.rstrip("/") + "/") or b.startswith(a.rstrip("/") + "/")

    for group in groups.values():
        if len(group) == 1:
            continue
        declared = set(group) & native
        if len(declared) > 1:
            raise ValueError("duplicate native layout roots")
        owner = next(iter(declared)) if declared else min(group, key=lambda p: (p.count("/"), p))
        for path in group:
            if path == owner:
                continue
            # The fresh layout remains authoritative. A nested mount under
            # an alias would need an independent physical/visible transfer
            # plan; do not silently drop it or bypass explicit exclusions.
            # A nonrecursive additional view of the root is safe: the
            # canonical "/" transfer still owns every exclusion and the
            # alias itself contributes no archive content. Other ancestor
            # aliases remain ambiguous, as do aliases with mounted children.
            if ((owner != "/" and overlaps(path, owner))
                    or any(overlaps(path, item) for item in excluded)
                    or any(item != path and item.startswith(path + "/") for item in filesystems)):
                raise ValueError("unsafe physical mount alias")
            aliases[path] = {"target": owner, "flags": mount_flags(options[path])}
    return aliases


def mount_capture_plan(work, filesystems, excluded):
    with (work / "mount-roots").open("rb") as stream:
        roots = {}
        data = stream.read(1048577)
        if len(data) > 1048576:
            raise ValueError("oversized mountinfo roots")
        for line in os.fsdecode(data).split("\n"):
            if not line:
                continue
            mount, physical = line.split("\t")
            if mount in roots:
                raise ValueError("overlapping Btrfs mounts")
            roots[mount] = mountinfo_root(physical)
    expected = {path for path, fs in filesystems.items() if fs == "btrfs"}
    if set(roots) != expected:
        raise ValueError("incomplete Btrfs mount roots")
    native = {line.split()[1] for line in (work / "native-fstab").read_text(
        encoding="ascii").splitlines() if line.strip()}
    if not native <= set(filesystems) or "/" not in native:
        raise ValueError("missing native mount layout")
    extra = {}
    fsids = {path: filesystem_id(Path(path)) for path in roots}
    native_fs = {fsids[path] for path in roots if path in native}
    options = {line.split()[1]: line.split()[3] for line in
               (work / "fstab").read_text(encoding="ascii").splitlines()}
    for path in set(filesystems) - native:
        if path not in roots or fsids[path] not in native_fs:
            raise ValueError("extra mount outside authorized Btrfs layout")
        extra[path] = mount_flags(options[path])
    aliases = mount_alias_plan(roots, fsids, native, options, excluded, filesystems)
    for path, alias in aliases.items():
        owner = alias["target"]
        # mountinfo names alone do not prove this is a subvolume root.
        if subvolume_info(Path(path))["id"] != subvolume_info(Path(owner))["id"]:
            raise ValueError("physical mount alias identity changed")
        del roots[path]
        del extra[path]
    # A top-level tree may be aliased when it is already the canonical
    # declared root. Never restore a distinct, undeclared top-level mount
    # from a historical record: the fresh layout owns root ID 5.
    if any(roots[path] == "/" for path in extra):
        raise ValueError("extra mount outside authorized Btrfs layout")
    # Exclude an extra subvolume's other visible directory entrance, and
    # reject entrances into an excluded subtree. No duplicate data transfer.
    omit = set(excluded) | set(aliases)
    for path, physical in roots.items():
        for other, ancestor in roots.items():
            if other == path or fsids[path] != fsids[other]:
                continue
            prefix = ancestor.rstrip("/") + "/"
            if not physical.startswith(prefix):
                continue
            alias = other.rstrip("/") + "/" + physical[len(prefix):]
            if alias == path:
                continue
            if any(alias == item or alias.startswith(item + "/") or
                   item.startswith(alias + "/") for item in excluded):
                raise ValueError("physical mount overlaps excluded data")
            if alias not in filesystems:
                # The alias is hidden when another mount covers it.
                covering = max((item for item in filesystems
                                if item == "/" or alias.startswith(item + "/")),
                               key=len)
                if covering == other:
                    omit.add(alias)
    return roots, extra, omit, aliases


def native_capture(found, filesystems, physical_roots=None, extra=None, aliases=None):
    nodes, quotas = [], {}
    mounts = {path for path, fs in filesystems.items() if fs == "btrfs"}
    mount_ids = {path: filesystem_id(Path(path)) for path in mounts}
    sync_anchors = {}
    for path in ordered_paths(mounts):
        if path not in (extra or {}):
            sync_anchors.setdefault(mount_ids[path], path)
    for path in ordered_paths(set(found) | mounts):
        owner = max((mount for mount in mounts if mount == "/" or path == mount
                     or path.startswith(mount + "/")), key=len)
        fsid = mount_ids[owner]
        info = subvolume_info(Path(path))
        if path not in mounts and found[path] != info["readonly"]:
            raise ValueError("subvolume flags changed during capture")
        row = {"path": path, "mounted": path in mounts, "fsid": fsid, **info}
        if physical_roots is not None:
            relative = path[len(owner):].lstrip("/") if owner != "/" else path.lstrip("/")
            row["physical"] = (physical_roots[owner].rstrip("/") + "/" + relative
                               if relative else physical_roots[owner])
        nodes.append(row)
        if fsid not in quotas:
            anchor = Path(sync_anchors[fsid])
            btrfs_command("filesystem", "sync", anchor, timeout=300)
            quotas[fsid] = native_quota_config(anchor)
    result = {"format": 2, "nodes": nodes, "quotas": quotas}
    if physical_roots is not None:
        result.update(format=3, extra=extra or {})
        if aliases:
            result["aliases"] = aliases
    native_topology_validate(result)
    return result


def logical_path(value):
    # JSON escapes arbitrary Linux file-name bytes (including newlines and
    # surrogateescaped non-UTF-8 names). Never parse a CLI's path listing.
    if (not isinstance(value, str) or not value.startswith("/") or value == "/"
            or "\0" in value or len(os.fsencode(value)) > 4095
            or any(part in ("", ".", "..") for part in value[1:].split("/"))):
        raise ValueError("invalid nested subvolume path")
    return value


def topology_rows(rows):
    if not isinstance(rows, list) or len(rows) > TOPOLOGY_COUNT:
        raise ValueError("invalid subvolume topology size")
    result = {}
    for row in rows:
        if not isinstance(row, dict) or set(row) != {"path", "readonly"}:
            raise ValueError("invalid subvolume topology record")
        path = logical_path(row["path"])
        if type(row["readonly"]) is not bool or path in result:
            raise ValueError("duplicate or invalid subvolume flag")
        if path.split("/")[1].startswith(".installer-"):
            raise ValueError("reserved subvolume name")
        result[path] = row["readonly"]
    return result


def ordered_paths(paths):
    return sorted(paths, key=lambda path: (path.count("/"), os.fsencode(path)))


def discover_subvolumes(source, omissions):
    # One physical traversal of each declared Btrfs mount. Nested subvolumes
    # are independent transfer roots, not silently skipped by tar -xdev.
    omitted = {entry[2:] for entry in omissions}
    device = direct_directory(source).st_dev
    pending = [(source, "", device)]
    found = {}
    while pending:
        parent, relative, owner_device = pending.pop()
        with os.scandir(parent) as entries:
            for entry in entries:
                child = relative + "/" + entry.name if relative else entry.name
                if child in omitted or not entry.is_dir(follow_symlinks=False):
                    continue
                info = entry.stat(follow_symlinks=False)
                if not stat.S_ISDIR(info.st_mode):
                    raise ValueError("checkpoint directory changed during planning")
                path = Path(entry.path)
                if info.st_ino == 256:
                    logical = str(path)
                    found[logical] = subvolume_readonly(path)
                    if len(found) > TOPOLOGY_COUNT:
                        raise ValueError("too many nested subvolumes")
                elif info.st_dev != owner_device:
                    raise ValueError("unexpected nested filesystem")
                pending.append((path, child, info.st_dev))
    return found


def save_topology(destination, found):
    rows = [{"path": path, "readonly": found[path]} for path in ordered_paths(found)]
    topology_rows(rows)
    data = json.dumps(rows, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(data) > TOPOLOGY_LIMIT:
        raise ValueError("oversized subvolume topology")
    with (destination / TOPOLOGY_NAME).open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def validate_quota_config(config):
    if (not isinstance(config, dict) or set(config) != {"mode", "groups", "relations"}
            or config["mode"] not in ("off", "full", "simple")
            or not isinstance(config["groups"], list) or len(config["groups"]) > 65536
            or not isinstance(config["relations"], list) or len(config["relations"]) > 131072):
        raise ValueError("invalid qgroup configuration")
    groups = {}
    for row in config["groups"]:
        if (not isinstance(row, list) or len(row) != 6
                or any(type(value) is not int or not 0 <= value <= U64_MAX for value in row)
                or row[0] in groups or row[1] & ~QGROUP_LIMIT_FLAGS):
            raise ValueError("invalid qgroup limits")
        groups[row[0]] = row[1:]
    relations = set()
    for pair in config["relations"]:
        if (not isinstance(pair, list) or len(pair) != 2
                or any(type(value) is not int or value not in groups for value in pair)
                or pair[0] >> 48 >= pair[1] >> 48 or tuple(pair) in relations):
            raise ValueError("invalid qgroup hierarchy")
        relations.add(tuple(pair))
    if config["mode"] == "off" and (groups or relations):
        raise ValueError("disabled quota configuration has active groups")
    return groups, relations


def native_topology_validate(value):
    if (not isinstance(value, dict) or type(value.get("format")) is not int
            or value["format"] not in (2, 3, 4)
            or set(value) != ({"format", "nodes", "quotas"} |
                              ({"extra"} if value["format"] in (3, 4) else set()) |
                              ({key for key in ("aliases", "inactive", "transient")
                                if value["format"] in (3, 4) and key in value}))
            or not isinstance(value["nodes"], list) or len(value["nodes"]) > TOPOLOGY_COUNT + 128
            or not isinstance(value["quotas"], dict)):
        raise ValueError("invalid native topology")
    nodes, identities, uuids, locations = {}, set(), set(), set()
    physical = value["format"] in (3, 4)
    for row in value["nodes"]:
        if not isinstance(row, dict) or set(row) != {
                "path", "mounted", "fsid", "id", "container", "readonly", "uuid",
                "parent_uuid", "received_uuid"} | ({"physical"} if physical else set()):
            raise ValueError("invalid native subvolume record")
        path = row["path"]
        if path != "/":
            logical_path(path)
            if (path.split("/")[1].startswith(".installer-")
                    and not (value["format"] == 4 and detached_row(row))):
                raise ValueError("reserved native subvolume path")
        if (path in nodes or type(row["mounted"]) is not bool
                or type(row["readonly"]) is not bool or (path == "/" and not row["mounted"])
                or type(row["id"]) is not int or (row["id"] != 5 and not 256 <= row["id"] < 1 << 48)
                or type(row["container"]) is not int or not 0 <= row["container"] < 1 << 48
                or any(not isinstance(row[key], str) or not UUID_HEX.fullmatch(row[key])
                       for key in ("fsid", "uuid", "parent_uuid", "received_uuid"))
                or row["fsid"] == ZERO_UUID or (row["id"] != 5 and row["uuid"] == ZERO_UUID)):
            raise ValueError("invalid native subvolume identity")
        identity = (row["fsid"], row["id"])
        uuid = (row["fsid"], row["uuid"])
        if identity in identities or (row["uuid"] != ZERO_UUID and uuid in uuids):
            raise ValueError("duplicate native subvolume")
        if physical:
            native_path = row["physical"]
            if native_path != "/":
                logical_path(native_path)
                if native_path.split("/")[1].startswith((".installer-", ".deployment-base.",
                                                         ".deployment-scratch.")):
                    raise ValueError("reserved physical subvolume path")
            location = (row["fsid"], native_path)
            if location in locations or (native_path == "/") != (row["id"] == 5):
                raise ValueError("invalid physical subvolume identity")
            locations.add(location)
        identities.add(identity)
        uuids.add(uuid)
        nodes[path] = row
    if value["format"] == 4 and not any(detached_row(row) for row in nodes.values()):
        raise ValueError("missing detached subvolume inventory")
    if set(value["quotas"]) != {row["fsid"] for row in nodes.values()}:
        raise ValueError("incomplete native quota inventory")
    extra = value.get("extra", {})
    if not isinstance(extra, dict) or len(extra) > 128:
        raise ValueError("invalid extra mount plan")
    for path, flags in extra.items():
        validated_paths([path])
        if (path == "/" or path not in nodes or not nodes[path]["mounted"]
                or nodes[path]["physical"] == "/" or not isinstance(flags, str)
                or flags != mount_flags(flags)):
            raise ValueError("invalid extra Btrfs mount")
    aliases = value.get("aliases", {})
    if not isinstance(aliases, dict) or len(aliases) + len(extra) > 128:
        raise ValueError("invalid physical alias inventory")
    for path, alias in aliases.items():
        validated_paths([path])
        if (path == "/" or path in nodes or path.split("/")[1].startswith(".installer-")
                or not isinstance(alias, dict) or set(alias) != {"target", "flags"}
                or not isinstance(alias["target"], str) or alias["target"] not in nodes
                or not nodes[alias["target"]]["mounted"]
                or (nodes[alias["target"]]["id"] == 5 and alias["target"] in extra)
                or (alias["target"] != "/" and path.startswith(alias["target"] + "/"))
                or any(item.startswith(path + "/") for item in (*nodes, *aliases))
                or not isinstance(alias["flags"], str) or alias["flags"] != mount_flags(alias["flags"])):
            raise ValueError("invalid physical mount alias")
    inactive = value.get("inactive", {})
    transient = value.get("transient", [])
    if (not isinstance(inactive, dict) or not isinstance(transient, list)
            or len(inactive) + len(extra) + len(aliases) > 128):
        raise ValueError("invalid additional mount policies")
    if transient:
        validated_paths(transient)
        if not set(transient) <= set(extra) | set(aliases):
            raise ValueError("invalid unlisted active mount")
    for path, entry in inactive.items():
        validated_paths([path])
        if (path == "/" or path in extra or path in aliases
                or path.split("/")[1].startswith(".installer-")
                or (path in nodes and nodes[path]["mounted"])
                or not isinstance(entry, dict) or set(entry) != {"target", "flags"}
                or not isinstance(entry["target"], str) or entry["target"] not in nodes
                or not isinstance(entry["flags"], str) or entry["flags"] != mount_flags(entry["flags"])):
            raise ValueError("invalid inactive subvolume mount")
    for fsid, config in value["quotas"].items():
        validate_quota_config(config)
        if not any(row["fsid"] == fsid and row["mounted"] and row["path"] not in extra
                   for row in nodes.values()):
            raise ValueError("native filesystem lacks a declared anchor")
    return nodes


def save_native_topology(destination, value):
    native_topology_validate(value)
    data = json.dumps(value, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(data) > TOPOLOGY_LIMIT:
        raise ValueError("oversized native topology")
    with (destination / TOPOLOGY_NAME).open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def read_topology(stream):
    data = stream.read(TOPOLOGY_LIMIT + 1)
    if len(data) > TOPOLOGY_LIMIT:
        raise ValueError("oversized subvolume topology")
    value = json.loads(data)
    if isinstance(value, dict):
        native_topology_validate(value)
        return value
    return topology_rows(value)


def current_mounts(root):
    # The shell owner already verified the live fstab against device and
    # subvolume identities; use only the fixed fresh-layout cache here.
    path = root / "etc/fstab.layout-cache"
    if not path.is_file() or path.resolve(strict=True) != path or path.stat().st_size > 65536:
        raise ValueError("missing current filesystem layout")
    result = {}
    for line in path.read_text(encoding="ascii").splitlines():
        fields = line.split()
        if not fields or line.lstrip().startswith("#"):
            continue
        if len(fields) != 6:
            raise ValueError("invalid current filesystem layout")
        mount = fields[1]
        if mount == "none" or fields[2] == "swap":
            continue
        validated_paths([mount])
        if mount in result:
            raise ValueError("duplicate current mount")
        result[mount] = fields[2]
    if "/" not in result:
        raise ValueError("missing current root mount")
    return result


def restore_plan(found, mounts):
    for path in found:
        owners = [mount for mount in mounts
                  if mount == "/" or path.startswith(mount + "/")]
        if not owners or mounts[max(owners, key=len)] != "btrfs":
            raise ValueError("nested subvolume requires a Btrfs destination")
        if path in mounts or any(mount.startswith(path + "/") for mount in mounts):
            # Replacing an already-mounted partman parent would require
            # remounting its children; the declared native layout owns it.
            raise ValueError("nested subvolume overlaps declared mount")
    return ordered_paths(found)


def physical_snapshot_order(nodes, extra):
    """Dependency graph using physical containment and historical ancestry."""
    locations = {(row["fsid"], row["physical"]): path for path, row in nodes.items()}
    uuids = {(row["fsid"], row["uuid"]): path for path, row in nodes.items()
             if row["uuid"] != ZERO_UUID}
    existing = {path for path, row in nodes.items() if row["mounted"] and path not in extra}
    dependencies, successors, parents = {}, {}, {}
    for path, row in nodes.items():
        if path in existing:
            continue
        required = set()
        parent = uuids.get((row["fsid"], row["parent_uuid"]))
        if parent == path:
            raise ValueError("self-referential snapshot ancestry")
        if parent is not None:
            parents[path] = parent
            if parent not in existing:
                required.add(parent)
        ancestor = Path(row["physical"]).parent
        while True:
            owner = locations.get((row["fsid"], str(ancestor)))
            if owner is not None:
                if owner not in existing:
                    required.add(owner)
                break
            if ancestor == Path("/"):
                break
            ancestor = ancestor.parent
        dependencies[path] = len(required)
        for dependency in required:
            successors.setdefault(dependency, []).append(path)
    pending = [path for path, count in dependencies.items() if count == 0]
    heapq.heapify(pending)
    result = []
    while pending:
        path = heapq.heappop(pending)
        result.append((path, parents.get(path)))
        for successor in successors.get(path, ()):
            dependencies[successor] -= 1
            if dependencies[successor] == 0:
                heapq.heappush(pending, successor)
    if len(result) != len(dependencies):
        raise ValueError("physical snapshot dependency cycle")
    return result


def extra_mount_anchors(value):
    if not isinstance(value, dict) or value.get("format") not in (3, 4):
        return {}
    nodes = native_topology_validate(value)
    anchors = {}
    for path in ordered_paths(nodes):
        row = nodes[path]
        if row["mounted"] and path not in value["extra"]:
            anchors.setdefault(row["fsid"], path)
    return {path: anchors[nodes[path]["fsid"]] for path in value["extra"]}


def physical_capacity_anchors(value):
    result = extra_mount_anchors(value)
    if not isinstance(value, dict) or value.get("format") != 4:
        return result
    nodes = native_topology_validate(value)
    anchors = {}
    for path in ordered_paths(nodes):
        row = nodes[path]
        if row["mounted"] and path not in value["extra"]:
            anchors.setdefault(row["fsid"], path)
    for row in nodes.values():
        if detached_row(row):
            result[f"{DETACHED_ROOT}/{row['fsid']}"] = anchors[row["fsid"]]
    return result


def hidden_mount_cover(nodes, extra, aliases, path, layout=None):
    """Return the physical root covering a logical mountpoint, if captured.

    The caller has already checked that the fresh layout is pristine. An
    alternate mount may cover a distinct restored subvolume or a directory
    containing one; only the explicit physical containment graph authorizes
    this, never historical device names or an arbitrary nonempty directory.
    """
    mounted = {name: row for name, row in nodes.items() if row["mounted"]}
    parents = [name for name in mounted if name != path and path_below(path, name)]
    if not parents:
        return None
    parent = mounted[max(parents, key=len)]
    if layout and any(name != path and path_below(path, name)
                      and len(name) > len(parent["path"]) for name in layout):
        # A closer non-Btrfs mount owns the logical path instead.
        return None
    physical = parent["physical"].rstrip("/") + "/" + path[len(parent["path"].rstrip("/")):].lstrip("/")
    hidden = [row for row in nodes.values() if detached_row(row)
              and row["fsid"] == parent["fsid"] and path_below(row["physical"], physical)]
    if not hidden:
        return None
    owners = [row for row in nodes.values() if row["fsid"] == parent["fsid"]
              and path_below(physical, row["physical"])]
    if not owners:
        raise ValueError("hidden mountpoint lacks physical owner")
    owner = max(owners, key=lambda row: len(row["physical"]))
    anchors = [name for name, row in mounted.items() if row["fsid"] == owner["fsid"]
               and name not in extra and name not in aliases]
    return owner["path"], min(anchors, key=lambda name: (name.count("/"), name))


def physical_destinations(root, value, views):
    nodes = native_topology_validate(value)
    anchors, _ = native_destination(root, value)
    current = {fsid: filesystem_id(anchor) for fsid, anchor in anchors.items()}
    by_fsid = top_view_map(views)
    if set(by_fsid) != set(current.values()):
        raise ValueError("unexpected top-level filesystem set")
    return {path: by_fsid[current[row["fsid"]]] / row["physical"][1:]
            for path, row in nodes.items()}


def validate_detached_stage(nodes):
    root = Path(DETACHED_ROOT)
    expected = {}
    for row in nodes.values():
        if detached_row(row):
            expected.setdefault(row["fsid"], set()).add(str(row["id"]))
    if not expected:
        if root.exists() or root.is_symlink():
            raise ValueError("unexpected physical checkpoint directory")
        return
    direct_directory(root)
    if {entry.name for entry in root.iterdir()} != set(expected):
        raise ValueError("unexpected detached filesystem archive")
    for fsid, identities in expected.items():
        directory = root / fsid
        direct_directory(directory)
        if {entry.name for entry in directory.iterdir()} != identities:
            raise ValueError("unexpected detached subvolume archive")
        for identity in identities:
            direct_directory(directory / identity)


def snapshot_order(nodes):
    # Snapshot ancestry and directory containment are different graphs.
    # Parent UUIDs refer only to the same Btrfs filesystem.
    by_uuid = {(row["fsid"], row["uuid"]): path for path, row in nodes.items()
               if row["uuid"] != ZERO_UUID}
    dependencies, successors, parents = {}, {}, {}
    for path, row in nodes.items():
        if row["mounted"]:
            continue
        required = set()
        parent = by_uuid.get((row["fsid"], row["parent_uuid"]))
        if parent is not None:
            if parent == path:
                raise ValueError("self-referential snapshot ancestry")
            parents[path] = parent
            if not nodes[parent]["mounted"]:
                required.add(parent)
        ancestor = Path(path).parent
        while str(ancestor) not in nodes and ancestor != Path("/"):
            ancestor = ancestor.parent
        owner = nodes.get(str(ancestor))
        if owner is None or owner["fsid"] != row["fsid"]:
            raise ValueError("nested subvolume lacks same-filesystem owner")
        if not owner["mounted"]:
            required.add(str(ancestor))
        dependencies[path] = len(required)
        for dependency in required:
            successors.setdefault(dependency, []).append(path)
    pending = [path for path, count in dependencies.items() if count == 0]
    heapq.heapify(pending)
    result = []
    while pending:
        path = heapq.heappop(pending)
        result.append((path, parents.get(path)))
        for successor in successors.get(path, ()):
            dependencies[successor] -= 1
            if dependencies[successor] == 0:
                heapq.heappush(pending, successor)
    if len(result) != len(dependencies):
        raise ValueError("snapshot/containment dependency cycle")
    return result


def quota_mapping(config, ids):
    groups, relations = validate_quota_config(config)
    mapping = {}
    linked = {group for relation in relations for group in relation}
    for group, limits in groups.items():
        if group >> 48:
            mapping[group] = group  # higher-level group IDs are policy IDs
        elif group in ids:
            mapping[group] = ids[group]
        elif group == 5:
            mapping[group] = 5
        elif limits[0] or group in linked:
            raise ValueError("quota policy refers to an uncaptured subvolume")
    if len(set(mapping.values())) != len(mapping):
        raise ValueError("qgroup ID remapping collision")
    return ({mapping[group]: limits for group, limits in groups.items() if group in mapping},
            {(mapping[child], mapping[parent]) for child, parent in relations})


def native_destination(root, value, *, complete=False, physical=None):
    nodes = native_topology_validate(value)
    actual, anchors, ids = {}, {}, {}
    reverse = {}
    for path, row in nodes.items():
        if not complete and (not row["mounted"] or path in value.get("extra", {})):
            continue
        if detached_row(row):
            if physical is None:
                raise ValueError("missing restored detached subvolume view")
            dest = physical[path]
        else:
            dest = root / path[1:]
        actual_fs = filesystem_id(dest)
        fsid = row["fsid"]
        if ((fsid in actual and actual[fsid] != actual_fs)
                or (actual_fs in reverse and reverse[actual_fs] != fsid)):
            raise ValueError("current filesystem grouping differs from checkpoint")
        actual[fsid], reverse[actual_fs] = actual_fs, fsid
        if row["mounted"] and path not in value.get("extra", {}):
            anchors.setdefault(fsid, dest)
        info = subvolume_info(dest)
        ids.setdefault(fsid, {})[row["id"]] = info["id"]
    if complete:
        for path, alias in value.get("aliases", {}).items():
            owner = nodes[alias["target"]]
            dest = root / path[1:]
            if (filesystem_id(dest) != actual[owner["fsid"]]
                    or subvolume_info(dest)["id"] != ids[owner["fsid"]][owner["id"]]):
                raise ValueError("restored physical alias identity differs")
    for fsid, config in value["quotas"].items():
        # Before target writes, validate the entire policy against the
        # historical set; after copying, remap every level-zero qgroup.
        mapping = (ids[fsid] if complete else
                   {row["id"]: row["id"] for row in nodes.values() if row["fsid"] == fsid})
        quota_mapping(config, mapping)
    return anchors, ids


def clear_snapshot_seed(path):
    # Only a newly-created, uniquely owned native snapshot is passed here.
    # Do not mutate its source, or descend into native child subvolumes.
    # The source is still the freshly partitioned, unpopulated target.
    for entry in path.iterdir():
        info = entry.lstat()
        if stat.S_ISDIR(info.st_mode):
            if info.st_ino == 256 or info.st_dev != path.lstat().st_dev:
                raise ValueError("unexpected child filesystem in new snapshot")
            shutil.rmtree(entry)
        else:
            entry.unlink()
    if any(path.iterdir()):
        raise ValueError("new snapshot seed is not empty")


def physical_topology_create(root, value, *, validate_only=False):
    nodes = native_topology_validate(value)
    extra = value["extra"]
    mounts = current_mounts(root)
    existing = {path for path, row in nodes.items() if row["mounted"] and path not in extra}
    if existing != {path for path, fs in mounts.items() if fs == "btrfs"}:
        raise ValueError("declared Btrfs mount set differs from checkpoint")
    aliases = value.get("aliases", {})
    inactive = value.get("inactive", {})
    transient = set(value.get("transient", []))
    if any(path in mounts or any(item.startswith(path + "/") for item in mounts)
           for path in (*extra, *aliases, *inactive)):
        raise ValueError("extra mount overlaps native layout")
    # Alias contents must not exist in the flat archive; copying them into
    # a second mount of the same root would duplicate or overwrite data.
    for path in aliases:
        staged = Path(path)
        if staged.exists() or staged.is_symlink():
            raise ValueError("physical alias unexpectedly present in archive")
        parent = root / path[1:]
        while parent != root:
            if parent.exists() or parent.is_symlink():
                direct_directory(parent)
            parent = parent.parent
    anchors, _ = native_destination(root, value)
    # The shell mounts only current authenticated Btrfs devices at these
    # private top-level views. Never use historical device names or UUIDs.
    views = root.parent / TOP_VIEW_NAME
    destinations = physical_destinations(root, value, views)
    by_fsid = top_view_map(views)
    validate_detached_stage(nodes)
    order = physical_snapshot_order(nodes, extra)
    # Prove every declared root still names its fresh partman subvolume.
    for path in existing:
        if subvolume_info(destinations[path])["id"] != subvolume_info(root / path[1:])["id"]:
            raise ValueError("native physical mount identity changed")
    for path, _ in order:
        direct_directory(Path(path))
        dest = destinations[path]
        view = by_fsid[filesystem_id(anchors[nodes[path]["fsid"]])]
        parent = dest.parent
        while parent != view:
            if parent.exists() or parent.is_symlink():
                direct_directory(parent)
            parent = parent.parent
        if dest.exists() or dest.is_symlink():
            direct_directory(dest)
            if dest.lstat().st_ino == 256 or any(dest.iterdir()):
                raise ValueError("physical subvolume destination is occupied")
    for fsid, anchor in anchors.items():
        if native_quota_config(anchor)["mode"] not in ("off", value["quotas"][fsid]["mode"]):
            raise ValueError("current Btrfs quota mode conflicts")
    if validate_only:
        return
    for fsid, anchor in anchors.items():
        if (value["quotas"][fsid]["mode"] == "simple"
                and native_quota_config(anchor)["mode"] == "off"):
            btrfs_command("quota", "enable", "--simple", anchor, timeout=300)
    for path, parent in order:
        dest = destinations[path]
        dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        direct_directory(dest.parent)
        if dest.exists():
            dest.rmdir()
        if parent is None:
            btrfs_command("subvolume", "create", dest)
        else:
            source = destinations[parent]
            btrfs_command("subvolume", "snapshot", source, dest)
            if subvolume_info(dest)["parent_uuid"] != subvolume_info(source)["uuid"]:
                raise ValueError("native snapshot ancestry verification failed")
            clear_snapshot_seed(dest)
        if subvolume_readonly(dest):
            raise ValueError("new native subvolume unexpectedly read-only")
    # Detached data has no logical mountpoint. Copy via the owned top-level
    # view before it is released; the ordinary system copy must exclude its
    # archive-only directory. Parent transfers omit native child roots.
    for path, _ in order:
        if detached_row(nodes[path]):
            transfer(path, destinations[path], [])
    # Return only validated logical paths, current numeric IDs and mount
    # policy. Physical names never enter the installer's shell parser.
    mount_anchors = extra_mount_anchors(value)
    for path in ordered_paths(set(extra) | set(aliases)):
        owner = aliases[path]["target"] if path in aliases else path
        anchor = mount_anchors.get(owner, owner)
        flags = aliases[path]["flags"] if path in aliases else extra[path]
        line = f"{path}\t{anchor}\t{subvolume_info(destinations[owner])['id']}\t{flags}"
        cover = hidden_mount_cover(nodes, extra, aliases, path, mounts)
        if cover is not None:
            cover_path, cover_anchor = cover
            line += f"\t{cover_anchor}\t{subvolume_info(destinations[cover_path])['id']}"
        if path in transient:
            if cover is None:
                line += "\t-\t-"
            line += "\ttransient"
        print(line)
    fresh_anchors = {}
    for path in ordered_paths(existing):
        fresh_anchors.setdefault(nodes[path]["fsid"], path)
    for path in ordered_paths(inactive):
        entry = inactive[path]
        owner = entry["target"]
        anchor = fresh_anchors[nodes[owner]["fsid"]]
        identity = subvolume_info(destinations[owner])["id"]
        print(f"{path}\t{anchor}\t{identity}\t{entry['flags']}\t-\t-\tinactive")


def native_topology_create(root, value, *, validate_only=False):
    if value["format"] in (3, 4):
        return physical_topology_create(root, value, validate_only=validate_only)
    validate_detached_stage({})
    nodes = native_topology_validate(value)
    nested = {path: row["readonly"] for path, row in nodes.items() if not row["mounted"]}
    mounts = current_mounts(root)
    restore_plan(nested, mounts)
    if {path for path, row in nodes.items() if row["mounted"]} != {
            path for path, fs in mounts.items() if fs == "btrfs"}:
        raise ValueError("declared Btrfs mount set differs from checkpoint")
    topology_create(root, nested, validate_only=True)
    order = snapshot_order(nodes)
    anchors, _ = native_destination(root, value)
    for fsid, anchor in anchors.items():
        wanted = value["quotas"][fsid]["mode"]
        current = native_quota_config(anchor)["mode"]
        if current not in ("off", wanted):
            raise ValueError("current Btrfs quota mode conflicts")
    if validate_only:
        return
    # Simple quota mode counts first allocation, so it must be enabled
    # before the new data is written. Full qgroups are rebuilt at finish.
    for fsid, anchor in anchors.items():
        if (value["quotas"][fsid]["mode"] == "simple"
                and native_quota_config(anchor)["mode"] == "off"):
            btrfs_command("quota", "enable", "--simple", anchor, timeout=300)
    for logical, snapshot_parent in order:
        dest = root / logical[1:]
        dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        direct_directory(dest.parent)
        if dest.exists():
            dest.rmdir()
        if snapshot_parent is None:
            btrfs_command("subvolume", "create", dest)
        else:
            source = root / snapshot_parent[1:]
            before = subvolume_info(source)
            btrfs_command("subvolume", "snapshot", source, dest)
            created = subvolume_info(dest)
            if created["parent_uuid"] != before["uuid"] or created["id"] == before["id"]:
                raise ValueError("native snapshot ancestry verification failed")
            clear_snapshot_seed(dest)
        if subvolume_readonly(dest):
            raise ValueError("new native subvolume unexpectedly read-only")
    native_destination(root, value, complete=True)


def topology_create(root, found, *, validate_only=False):
    if "format" in found:
        return native_topology_create(root, found, validate_only=validate_only)
    validate_detached_stage({})
    plan = restore_plan(found, current_mounts(root))
    if plan and shutil.which("btrfs", path=ENV["PATH"]) is None:
        raise ValueError("Btrfs utility unavailable")
    # Validate all sources and all existing destination ancestors before
    # crossing the activation receipt. Newly created parents are private
    # to the target, and cp will subsequently apply their captured metadata.
    for logical in plan:
        direct_directory(Path(logical))
        dest = root / logical[1:]
        parent = dest.parent
        while parent != root:
            if parent.exists() or parent.is_symlink():
                direct_directory(parent)
            parent = parent.parent
        if dest.exists() or dest.is_symlink():
            direct_directory(dest)
            if any(dest.iterdir()):
                raise ValueError("nonempty nested subvolume destination")
    if validate_only:
        return
    for logical in plan:
        dest = root / logical[1:]
        dest.parent.mkdir(mode=0o755, parents=True, exist_ok=True)
        direct_directory(dest.parent)
        if dest.exists():
            dest.rmdir()  # only the empty directory proven above
        btrfs_command("subvolume", "create", dest)
        if subvolume_readonly(dest):
            raise ValueError("new subvolume unexpectedly read-only")


def qgroup_name(identity):
    return f"{identity >> 48}/{identity & ((1 << 48) - 1)}"


def restore_qgroups(anchor, config, ids):
    expected, relations = quota_mapping(config, ids)
    mode = config["mode"]
    current = native_quota_config(anchor)
    if current["mode"] == "off" and mode != "off":
        options = ["--simple"] if mode == "simple" else []
        btrfs_command("quota", "enable", *options, anchor, timeout=300)
        btrfs_command("filesystem", "sync", anchor, timeout=300)
        current = native_quota_config(anchor)
    if current["mode"] != mode:
        raise ValueError("destination quota mode differs")
    if mode == "off":
        return
    current_groups, current_relations = validate_quota_config(current)
    # Never delete unrelated quota groups or silently change their policy.
    if current_relations - relations:
        raise ValueError("unexpected destination qgroup membership")
    for identity in sorted(expected.keys() - current_groups.keys()):
        btrfs_command("qgroup", "create", qgroup_name(identity), anchor)
    for child, parent in sorted(relations - current_relations):
        btrfs_command("qgroup", "assign", "--no-rescan",
                      qgroup_name(child), qgroup_name(parent), anchor)
    if mode == "full":
        btrfs_command("quota", "rescan", "-w", anchor, timeout=900)
    # Restore the exact native limit flags and values, rather than a
    # formatted human-readable size. Apply limits only after data copy.
    for identity, limits in expected.items():
        if current_groups.get(identity, [0] * 5) != limits and limits[0]:
            raw = bytearray(struct.pack("=6Q", identity, *limits))
            btrfs_ioctl(anchor, 2, 43, raw)  # BTRFS_IOC_QGROUP_LIMIT
    btrfs_command("filesystem", "sync", anchor, timeout=300)
    verified = native_quota_config(anchor)
    groups, actual_relations = validate_quota_config(verified)
    if (verified["mode"] != mode or actual_relations != relations
            or any(groups.get(identity) != limits for identity, limits in expected.items())):
        raise ValueError("restored qgroup configuration differs")


def write_native_provenance(root, value, current):
    # Historical UUIDs are provenance, not filesystem identities to force
    # onto a new disk. Preserve the mapping in root-private installer state.
    directory = root / "var/lib/installer-state"
    direct_directory(directory.parent)
    directory.mkdir(mode=0o700, exist_ok=True)
    direct_directory(directory)
    path = directory / "personal-btrfs-provenance.json"
    if path.exists() or path.is_symlink():
        info = path.lstat()
        if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
                or info.st_gid != 0 or info.st_nlink != 1 or stat.S_IMODE(info.st_mode) != 0o600):
            raise ValueError("unsafe existing Btrfs provenance")
    fd, temporary = tempfile.mkstemp(prefix=".personal-btrfs.", dir=directory)
    try:
        with os.fdopen(fd, "wb") as stream:
            data = json.dumps({"format": 1, "original": value, "restored": current},
                              ensure_ascii=True, separators=(",", ":")).encode("ascii")
            if len(data) > 2 * TOPOLOGY_LIMIT:
                raise ValueError("oversized native provenance")
            stream.write(data)
            stream.flush()
            os.fsync(stream.fileno())
        os.replace(temporary, path)
    finally:
        if os.path.exists(temporary):
            os.unlink(temporary)


def native_topology_seal(root, value):
    nodes = native_topology_validate(value)
    physical = (physical_destinations(root, value, root / TOP_VIEW_NAME)
                if value["format"] == 4 else None)
    anchors, ids = native_destination(root, value, complete=True, physical=physical)
    destinations = {path: physical[path] if detached_row(row) else root / path[1:]
                    for path, row in nodes.items()}
    current = {path: subvolume_info(dest) for path, dest in destinations.items()}
    order = (physical_snapshot_order(nodes, value["extra"]) if value["format"] in (3, 4)
             else snapshot_order(nodes))
    for path, parent in order:
        if parent is not None and current[path]["parent_uuid"] != current[parent]["uuid"]:
            raise ValueError("restored snapshot parent changed")
    for fsid, anchor in anchors.items():
        restore_qgroups(anchor, value["quotas"][fsid], ids[fsid])
    # Mounted partman roots remain under the new layout owner. Other
    # subvolumes are sealed child-first after the provisioning transactions.
    nested = {path: row["readonly"] for path, row in nodes.items()
              if not row["mounted"] or path in value.get("extra", {})}
    if value["format"] in (3, 4):
        # Physical containment need not match logical mountpoint depth.
        for path in sorted(nested, key=lambda p: nodes[p]["physical"].count("/"),
                           reverse=True):
            dest = destinations[path]
            if subvolume_readonly(dest) != nested[path]:
                btrfs_command("property", "set", "-ts", dest, "ro",
                              "true" if nested[path] else "false")
            if subvolume_readonly(dest) != nested[path]:
                raise ValueError("native physical read-only flag verification failed")
    else:
        topology_seal(root, nested)
    current = {path: subvolume_info(dest) for path, dest in destinations.items()}
    write_native_provenance(root, value, current)


def topology_seal(root, found):
    if "format" in found:
        return native_topology_seal(root, found)
    # Validate all restored subvolume roots first. Set children before
    # parents so a read-only ancestor cannot obstruct the next mutation.
    for logical in ordered_paths(found):
        subvolume_readonly(root / logical[1:])
    for logical in reversed(ordered_paths(found)):
        dest = root / logical[1:]
        desired = found[logical]
        if subvolume_readonly(dest) != desired:
            btrfs_command("property", "set", "-ts", dest, "ro",
                          "true" if desired else "false")
        if subvolume_readonly(dest) != desired:
            raise ValueError("nested subvolume flag verification failed")


# Large boundary sets must not exceed the native exec argument limit.
# Stream an explicit, byte-preserving file list only in that case; ordinary
# transfers retain GNU tar's fast native recursive traversal.
def transfer_members(source, omissions):
    source = Path(source)
    omitted = set(omissions)
    device = direct_directory(source).st_dev
    yield b".\0"
    pending = [(source, ".")]
    while pending:
        parent, relative = pending.pop()
        with os.scandir(parent) as entries:
            for entry in entries:
                child = relative + "/" + entry.name
                if child in omitted:
                    continue
                info = entry.stat(follow_symlinks=False)
                if info.st_dev != device:
                    raise ValueError("unexpected nested filesystem during transfer")
                yield os.fsencode(child) + b"\0"
                if stat.S_ISDIR(info.st_mode):
                    pending.append((Path(entry.path), child))


def transfer(source, destination, omissions):
    archive = ["/usr/bin/tar", "--format=pax", "--create", "--file=-",
               "--one-file-system", "--numeric-owner", "--acls", "--xattrs",
               "--xattrs-include=*", "--sparse", "--directory=" + source,
               "--anchored", "--no-wildcards"]
    # Keep a generous margin for argv pointers, environment and per-arg
    # limits even for thousands of arbitrarily named nested subvolumes.
    streaming = sum(len(os.fsencode(path)) + 32 for path in omissions) > 65536
    if streaming:
        archive += ["--no-recursion", "--null", "--verbatim-files-from", "--files-from=-"]
    else:
        archive += ["--exclude=" + path for path in omissions]
        archive += ["--", "."]
    extract = ["/usr/bin/tar", "--extract", "--file=-",
               "--directory=" + str(destination), "--numeric-owner", "--same-owner",
               "--same-permissions", "--acls", "--xattrs", "--xattrs-include=*",
               "--delay-directory-restore"]
    # Do not expose private file names or tar diagnostic contents to the
    # installer log. Failure of either child rejects the whole candidate.
    writer = subprocess.Popen(archive, stdin=subprocess.PIPE if streaming else subprocess.DEVNULL,
                              stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, env=ENV)
    reader = None
    try:
        reader = subprocess.Popen(extract, stdin=writer.stdout,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, env=ENV)
        writer.stdout.close()
        if streaming:
            with writer.stdin as filelist:
                for member in transfer_members(source, omissions):
                    filelist.write(member)
        extract_status = reader.wait()
        archive_status = writer.wait()
        if extract_status or archive_status:
            raise ValueError("native target transfer failed")
    finally:
        if reader is not None and reader.poll() is None:
            reader.kill()
            reader.wait()
        if writer.poll() is None:
            writer.kill()
            writer.wait()
        writer.stdout.close()


def package_command(*args):
    return subprocess.run(list(args), check=True, stdin=subprocess.DEVNULL,
                          stdout=subprocess.PIPE, stderr=subprocess.DEVNULL,
                          env=ENV, timeout=120).stdout


def package_lines(data, pattern):
    if len(data) > TOPOLOGY_LIMIT:
        raise ValueError("oversized package selection state")
    rows = data.decode("ascii").splitlines()
    if len(rows) > 65536 or len(set(rows)) != len(rows):
        raise ValueError("duplicate or excessive package selections")
    if any(not re.fullmatch(pattern, row) for row in rows):
        raise ValueError("invalid package selection")
    return sorted(rows)


PACKAGE_NAME = r"[a-z0-9][a-z0-9+.-]*"
ARCH = r"[a-z0-9][a-z0-9-]*"
PACKAGE_SELECTOR = PACKAGE_NAME + r"(?::" + ARCH + r")?"
PACKAGE_STATUS = (r"[uihrp][nciHUFwtW][ R]\t" + PACKAGE_NAME
                  + r"\t[A-Za-z0-9.+:~%-]*\t(?:" + ARCH + r")?")


def package_status(data):
    rows = package_lines(data, PACKAGE_STATUS)
    keys = set()
    for row in rows:
        status, name, version, arch = row.split("\t")
        key = (name, arch)
        if key in keys or (status[1] == "i" and (not version or not arch)):
            raise ValueError("inconsistent package identity")
        keys.add(key)
    if not rows:
        raise ValueError("empty package database")
    return rows


def package_state():
    # dpkg includes noninstalled/config-files records and selection/hold/error
    # flags; apt-mark adds the native manual/automatic dependency ownership.
    # No package lists, credentials, maintainer-script output or URL is stored.
    status = package_status(package_command(
        "/usr/bin/dpkg-query", "-W",
        "-f=" + "$" + "{db:Status-Abbrev}\\t$" + "{Package}\\t$" + "{Version}\\t$" + "{Architecture}\\n"))
    native = package_lines(package_command("/usr/bin/dpkg", "--print-architecture"), ARCH)
    if len(native) != 1:
        raise ValueError("invalid native architecture")
    foreign = package_lines(package_command("/usr/bin/dpkg", "--print-foreign-architectures"), ARCH)
    if native[0] in foreign:
        raise ValueError("duplicate native architecture")
    result = {"format": 1, "status": status, "native": native, "foreign": foreign}
    for key in ("manual", "auto", "hold"):
        result[key] = package_lines(package_command(
            "/usr/bin/apt-mark", "-o", "Dir::Cache::pkgcache=",
            "-o", "Dir::Cache::srcpkgcache=", "show" + key), PACKAGE_SELECTOR)
    return result


LATE_OWNERS = {"desktop-archives", "desktop-adopted", "mullvad", "tor-media",
               "dbus-broker", "network-sharing", "kanshi", "server-scx",
               "secure-boot", "grub-chain", "dualboot", "crowdsec"}
LATE_SELECTOR = PACKAGE_SELECTOR + r"(?:=[A-Za-z0-9.+:~%-]+|/[a-zA-Z0-9.+-]+)?"


def late_request_rows(rows):
    if (not isinstance(rows, list) or len(rows) > 65536
            or not all(isinstance(row, str) for row in rows)
            or rows != sorted(set(rows))):
        raise ValueError("invalid late request inventory")
    for row in rows:
        owner, selector = row.split("\t")
        if owner not in LATE_OWNERS or not re.fullmatch(LATE_SELECTOR, selector):
            raise ValueError("invalid late package request")
    return rows


def late_catalog(state):
    # Reuse the exact native retirement solver contract. Only historically
    # installed, explicitly requested identities become removal candidates.
    # An unqualified/virtual request never grants ownership of its provider.
    native = state["native"][0]
    installed = {}
    for row in state["status"]:
        status, name, version, arch = row.split("\t")
        if status[1:] == "i " and arch in (native, "all"):
            installed[name, arch] = version
    requests = set()
    for row in state.get("late_requests", []):
        owner, selector = row.split("\t")
        # Boot support has a separate native owner and may require signing
        # and firmware updates. Never retire it after boot-chain completion.
        name, _, version = selector.partition("=")
        name = name.split("/", 1)[0]
        name, sep, arch = name.partition(":")
        if owner in ("secure-boot", "grub-chain"):
            yield "protect\t" + name
            continue
        if sep and arch not in (native, "native", "all"):
            continue
        matching = [(key, value) for key, value in installed.items()
                    if key[0] == name and (not sep or arch in ("native", native) or key[1] == arch)]
        if len(matching) != 1 or (version and matching[0][1] != version):
            continue
        (name, arch), value = matching[0]
        if (name not in state["manual"] and name + ":" + arch not in state["manual"]):
            continue
        requests.add((name, value, arch))
    for name, version, arch in sorted(requests):
        yield "after\t" + "\t".join((name, version, arch))
        yield "final\t" + "\t".join((name, version, arch))
        yield "manual-after\t" + name
        yield "request\t" + name


def package_state_bytes(value):
    return json.dumps(value, ensure_ascii=True, sort_keys=True,
                      separators=(",", ":")).encode("ascii")


def read_package_state(stream):
    data = stream.read(TOPOLOGY_LIMIT + 1)
    if len(data) > TOPOLOGY_LIMIT:
        raise ValueError("oversized private package state")
    result = json.loads(data)
    fields = {"format", "status", "native", "foreign", "manual", "auto", "hold"}
    if (not isinstance(result, dict) or type(result.get("format")) is not int
            or result["format"] not in (1, 2)
            or set(result) != fields | ({"late_requests"} if result["format"] == 2 else set())):
        raise ValueError("invalid private package state format")
    if result["format"] == 2:
        late_request_rows(result["late_requests"])
    for key, pattern in (("native", ARCH), ("foreign", ARCH),
                         ("manual", PACKAGE_SELECTOR), ("auto", PACKAGE_SELECTOR),
                         ("hold", PACKAGE_SELECTOR), ("status", PACKAGE_STATUS)):
        rows = result[key]
        if (not isinstance(rows, list) or not all(isinstance(row, str) for row in rows)
                or len(rows) > 65536):
            raise ValueError("invalid private package state records")
        encoded = "\n".join(rows).encode("ascii")
        validated = package_status(encoded) if key == "status" else package_lines(encoded, pattern)
        if validated != rows:
            raise ValueError("noncanonical private package state")
    if len(result["native"]) != 1 or result["native"][0] in result["foreign"]:
        raise ValueError("invalid private architecture state")
    return result


def package_delta(old, new):
    def index(rows):
        return {(name, arch): (status, version)
                for status, name, version, arch in (row.split("\t") for row in rows)}
    previous, current = index(old["status"]), index(new["status"])
    result = {
        "added": len(current.keys() - previous.keys()),
        "removed": len(previous.keys() - current.keys()),
        "changed": sum(previous[key] != current[key] for key in previous.keys() & current.keys()),
        "unchanged": sum(previous[key] == current[key] for key in previous.keys() & current.keys()),
    }
    for field in ("manual", "auto", "hold", "foreign"):
        before, after = set(old[field]), set(new[field])
        result[field + "_added"] = len(after - before)
        result[field + "_removed"] = len(before - after)
    return result


def save_package_state(destination, work):
    state = package_state()
    with (work / "late-requests").open("rb") as stream:
        state["late_requests"] = late_request_rows(bounded_lines(stream))
    state["format"] = 2
    data = package_state_bytes(state)
    if len(data) > TOPOLOGY_LIMIT:
        raise ValueError("oversized private package state")
    with (destination / PACKAGE_STATE_NAME).open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


OWNED_PATH = re.compile(r"/[A-Za-z0-9_./@+ -]+")
MEMBER_PATH = re.compile(r"[A-Za-z0-9_./@+ -]+")
DIGEST = re.compile(r"[a-f0-9]{64}")
UNIT_PATHS = ("/etc/systemd/system/", "/etc/systemd/user/",
              "/usr/lib/systemd/system/", "/usr/lib/systemd/user/",
              "/lib/systemd/system/", "/lib/systemd/user/")
OWNED_KINDS = {"plain", "scalar", "scalar-blocks", "appearance-registry",
               "resources", "map", "template", "helper-doc"}


def bounded_lines(stream, limit=TOPOLOGY_LIMIT):
    data = stream.read(limit + 1)
    if len(data) > limit:
        raise ValueError("oversized private reconciliation input")
    return data.decode("ascii").splitlines()


def source_members(stream):
    lines = bounded_lines(stream)
    if not lines or lines[0] != "format=3" or len(lines) > 65537:
        raise ValueError("invalid payload manifest")
    result = {}
    for line in lines[1:]:
        size, digest, member = line.split("\t")
        if (not re.fullmatch(r"0|[1-9][0-9]{0,11}", size)
                or not DIGEST.fullmatch(digest)
                or not MEMBER_PATH.fullmatch(member)
                or any(part in ("", ".", "..") for part in member.split("/"))
                or member in result):
            raise ValueError("invalid payload member")
        result[member] = digest
    if not result:
        raise ValueError("empty payload membership")
    return result


def ownership_journal(stream):
    result = {}
    for line in bounded_lines(stream, 16 * 1024 * 1024):
        target, source, kind, phase, mode = line.split("\t")
        if (not OWNED_PATH.fullmatch(target) or logical_path(target) != target
                or target in result or len(result) >= 20000
                or not re.fullmatch(r"[A-Za-z0-9_./@+: -]+", source)
                or not re.fullmatch(r"[A-Za-z0-9_./@+:-]+", kind)
                or not re.fullmatch(r"[A-Za-z0-9_./@+:-]+", phase)
                or not re.fullmatch(r"0?[0-7]{3}", mode)):
            raise ValueError("invalid private ownership journal")
        result[target] = (source, kind, phase, int(mode, 8))
    return result


def retirement_scope(path):
    # All source-backed regular publications are inventoried privately.
    # Automatic retirement is narrower: no account, boot, package database,
    # mutable service data, credential store or user/application directory
    # may be removed merely because a repository publication disappeared.
    return bool(re.match(
        r"^/(?:usr/local/(?:bin|sbin|lib|libexec|share)|usr/libexec/install-tools|"
        r"etc/(?:apparmor(?:\.d)?|systemd|xdg|skel-base|skel-desktop|skel-server|"
        r"tmpfiles\.d|sysctl\.d|modprobe\.d|modules-load\.d|udev|polkit-1|"
        r"dbus-1|profile\.d|logrotate\.d|cron\.d))/", path))


def regular_fingerprint(root, target, mode):
    path = root / target[1:]
    try:
        info = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None
    if (not stat.S_ISREG(info.st_mode) or info.st_uid != 0
            or info.st_gid != 0 or info.st_nlink != 1
            or stat.S_IMODE(info.st_mode) != mode
            or path.resolve(strict=True) != path):
        return None
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    with os.fdopen(fd, "rb") as stream:
        before = os.fstat(stream.fileno())
        def identity(value):
            return (value.st_dev, value.st_ino, value.st_mode, value.st_uid,
                    value.st_gid, value.st_nlink, value.st_size,
                    value.st_mtime_ns, value.st_ctime_ns)
        if identity(info) != identity(before):
            raise ValueError("private ownership entry changed")
        digest = hashlib.file_digest(stream, "sha256").hexdigest()
        attrs = hashlib.sha256()
        for name in sorted(os.listxattr(stream.fileno()), key=os.fsencode):
            key = os.fsencode(name)
            value = os.getxattr(stream.fileno(), name)
            attrs.update(len(key).to_bytes(4, "big") + key)
            attrs.update(len(value).to_bytes(8, "big") + value)
        if identity(before) != identity(os.fstat(stream.fileno())):
            raise ValueError("private ownership entry changed while hashing")
    return {"digest": digest, "xattrs": attrs.hexdigest()}


def link_fingerprint(root, target, link):
    path = root / target[1:]
    try:
        info = path.lstat()
    except (FileNotFoundError, NotADirectoryError):
        return None
    if (not stat.S_ISLNK(info.st_mode) or info.st_uid != 0 or info.st_gid != 0
            or info.st_nlink != 1 or path.parent.resolve(strict=True) != path.parent
            or os.readlink(path) != link):
        return None
    return {"link": link}


def capture_ownership(work, destination):
    # Private-only inventory of every source-backed publication, not just
    # the public asset-cache allowlist. Hash actual restored bytes and xattrs
    # without exposing private paths or hashes to the public object store.
    with (work / "payload.manifest").open("rb") as stream:
        members = source_members(stream)
    with (work / "ownership.tsv").open("rb") as stream:
        journal = ownership_journal(stream)
    rows = []
    for target, (source, kind, phase, mode) in sorted(journal.items()):
        if kind == "unit-link":
            # Only links explicitly owned by the installer and associated
            # with a source-backed unit may be retired by this transport.
            unit = source
            if (not target.startswith(("/etc/systemd/system/", "/etc/systemd/user/"))
                    or not unit.startswith(UNIT_PATHS) or unit not in journal):
                continue
            unit_source, unit_kind, _, _ = journal[unit]
            if unit_kind not in OWNED_KINDS or unit_source not in members:
                continue
            fingerprint = link_fingerprint(destination, target, unit)
            source = unit_source
        else:
            if kind not in OWNED_KINDS or source not in members:
                continue
            fingerprint = regular_fingerprint(destination, target, mode)
        if fingerprint is not None:
            rows.append({"path": target, "source": source, "source_digest": members[source],
                         "kind": kind, "phase": phase, "mode": mode, **fingerprint})
    data = json.dumps(rows, ensure_ascii=True, separators=(",", ":")).encode("ascii")
    if len(data) > TOPOLOGY_LIMIT:
        raise ValueError("oversized private ownership ledger")
    with (destination / OWNERSHIP_NAME).open("xb") as stream:
        stream.write(data)
        stream.flush()
        os.fsync(stream.fileno())


def read_ownership(stream, members):
    data = stream.read(TOPOLOGY_LIMIT + 1)
    if len(data) > TOPOLOGY_LIMIT:
        raise ValueError("oversized private ownership ledger")
    rows = json.loads(data)
    if not isinstance(rows, list) or len(rows) > 20000:
        raise ValueError("invalid private ownership ledger")
    result = {}
    for row in rows:
        if not isinstance(row, dict):
            raise ValueError("invalid ownership record")
        common = {"path", "source", "source_digest", "kind", "phase", "mode"}
        kind = row.get("kind")
        extra = {"link"} if kind == "unit-link" else {"digest", "xattrs"}
        if (set(row) != common | extra or not isinstance(row["path"], str)
                or not OWNED_PATH.fullmatch(row["path"]) or logical_path(row["path"]) != row["path"]
                or row["path"] in result or not isinstance(row["source"], str)
                or row["source"] not in members or row["source_digest"] != members[row["source"]]
                or not isinstance(kind, str)
                or not isinstance(row["phase"], str)
                or not re.fullmatch(r"[A-Za-z0-9_./@+:-]+", row["phase"])
                or type(row["mode"]) is not int or not 0 <= row["mode"] <= 0o777):
            raise ValueError("invalid ownership record")
        if kind == "unit-link":
            if (not isinstance(row["link"], str) or not OWNED_PATH.fullmatch(row["link"])
                    or logical_path(row["link"]) != row["link"] or row["mode"] != 0o777
                    or not row["path"].startswith(("/etc/systemd/system/", "/etc/systemd/user/"))
                    or not row["link"].startswith(UNIT_PATHS)):
                raise ValueError("invalid owned unit link")
        elif (kind not in OWNED_KINDS
                or any(not isinstance(row[key], str) or not DIGEST.fullmatch(row[key])
                       for key in ("digest", "xattrs"))):
            raise ValueError("invalid owned file fingerprint")
        result[row["path"]] = row
    return result


def ownership_retirement_candidates(previous, selected, members=None):
    # Early pass: removed source members. Final pass: the actual completed
    # current ownership ledger also detects deselection and target renames.
    for target, row in sorted(previous.items()):
        if ((members is not None and row["source"] in members)
                or (members is None and target in selected)):
            continue
        yield target, row


def package_owns(target):
    result = subprocess.run(["/usr/bin/dpkg-query", "-S", target],
                            stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                            stderr=subprocess.PIPE, env=ENV, timeout=60)
    if result.returncode == 0:
        return True
    # A query error is not proof of absence. Only the exact native
    # no-match result authorizes retirement; never log private filenames.
    if (result.returncode != 1 or result.stdout
            or not result.stderr.startswith(b"dpkg-query: no path found matching pattern ")):
        raise ValueError("package ownership query failed")
    return False


def retire_owned(root, previous, selected, members=None):
    counts = dict(retired=0, preserved=0, protected=0)
    candidates = []
    for target, row in ownership_retirement_candidates(previous, selected, members):
        if not retirement_scope(target):
            counts["protected"] += 1
            continue
        if row["kind"] == "unit-link":
            expected = {"link": row["link"]}
            actual = link_fingerprint(root, target, row["link"])
        else:
            expected = {key: row[key] for key in ("digest", "xattrs")}
            actual = regular_fingerprint(root, target, row["mode"])
        if actual != expected or package_owns(target):
            counts["preserved"] += 1
            continue
        candidates.append((target, row, expected))
    # Resolve every candidate first. After mutation begins, any error is
    # terminal at the finish boundary; no successful receipt is fabricated.
    for target, row, expected in candidates:
        actual = (link_fingerprint(root, target, row["link"]) if row["kind"] == "unit-link"
                  else regular_fingerprint(root, target, row["mode"]))
        if actual != expected:
            counts["preserved"] += 1
            continue
        (root / target[1:]).unlink()
        counts["retired"] += 1
    return counts


def copy(work):
    mounts = paths(work / "paths")
    excluded = paths(work / "exclude")
    original_excluded = tuple(excluded)
    destination = work / "output"
    if Path(DETACHED_ROOT).exists() or Path(DETACHED_ROOT).is_symlink():
        raise ValueError("reserved physical checkpoint directory already exists")
    if not destination.is_mount() or destination.resolve(strict=True) != destination:
        raise ValueError("missing private output mount")
    if not any(str(work).startswith(path + "/") for path in excluded):
        raise ValueError("backup would include its own staging workspace")
    filesystems = capture_filesystems(work / "fstab", mounts)
    physical, extra, excluded, aliases = mount_capture_plan(work, filesystems, excluded)
    mounts = [path for path in mounts if path not in aliases]
    filesystems = {path: filesystems[path] for path in mounts}
    plan = list(transfer_plan(mounts, excluded))
    found = {}
    # Discover native boundaries before the first transfer. The flat
    # staging image remains one sendable subvolume; topology is explicit.
    for mount, omissions in plan:
        path = Path(mount)
        direct_directory(path)
        if filesystems[mount] == "btrfs":
            nested = discover_subvolumes(path, omissions)
            if found.keys() & nested.keys():
                raise ValueError("duplicate nested subvolume")
            found.update(nested)
    if len(found) > TOPOLOGY_COUNT:
        raise ValueError("too many nested subvolumes")
    native = native_capture(found, filesystems, physical, extra, aliases)
    # No quadratic all-descendants exclusion list for large trees. Each
    # transfer omits only its immediate child roots, plus fixed exclusions.
    roots = set(mounts) | set(found)
    omissions_by_root = {mount: [] for mount in roots}
    for path in roots | set(excluded):
        if path == "/":
            continue
        parent = Path(path).parent
        while str(parent) not in roots:
            parent = parent.parent
        owner = str(parent)
        omissions_by_root[owner].append("./" + path[len(owner.rstrip("/")) + 1:])
    for mount in ordered_paths(roots):
        omissions = sorted(omissions_by_root[mount])
        output = destination.joinpath(*Path(mount).parts[1:])
        if output.resolve(strict=False) != output:
            raise ValueError("indirect destination mount")
        output.mkdir(mode=0o700, parents=True, exist_ok=True)
        if output.resolve(strict=True) != output or not output.is_dir():
            raise ValueError("invalid destination mount")
        transfer(mount, output, omissions)
    detached_capture(work, destination, native, original_excluded)
    capture_mount_policies(work, native)
    capture_ownership(work, destination)
    save_native_topology(destination, native)
    save_package_state(destination, work)


# Distinguish sparse extents from compressed logical data without reading
# file contents. Unsupported extent seeking or excessive fragmentation
# conservatively charges the full logical length.
def extent_bytes(path, info):
    size = info.st_size

    def rounded(length):
        return ((length + 4095) // 4096) * 4096

    if not size or info.st_blocks * 512 >= size:
        return rounded(size)
    fd = os.open(path, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK)
    try:
        actual = os.fstat(fd)
        if ((actual.st_dev, actual.st_ino, actual.st_size, actual.st_mtime_ns)
                != (info.st_dev, info.st_ino, size, info.st_mtime_ns)):
            raise ValueError("checkpoint file changed during capacity planning")
        offset = total = 0
        for _ in range(4096):
            if offset >= size:
                return min(total, rounded(size))
            try:
                start = os.lseek(fd, offset, os.SEEK_DATA)
                if start >= size:
                    return min(total, rounded(size))
            except OSError as error:
                if error.errno == errno.ENXIO:
                    return min(total, rounded(size))
                if error.errno in (errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):
                    return rounded(size)
                raise
            try:
                end = min(os.lseek(fd, start, os.SEEK_HOLE), size)
            except OSError as error:
                if error.errno in (errno.ENXIO, errno.EINVAL, errno.ENOTSUP, errno.ENOSYS):
                    return rounded(size)
                raise
            if end <= start or start < offset:
                raise ValueError("invalid sparse extent map")
            total += rounded(end - (start // 4096) * 4096)
            offset = end
        return rounded(size)
    finally:
        os.close(fd)


def capacity_demands(root, mounts):
    mounts = validated_paths(mounts, limit=256)
    if "/" not in mounts:
        raise ValueError("missing root capacity owner")
    demands = dict.fromkeys(mounts, 0)
    # Count hardlinked data once per destination mount. Different subvolumes
    # cannot necessarily preserve a link even on the same backing device.
    links = set()
    pending = [(root, "/", "/")]
    while pending:
        parent, logical, owner = pending.pop()
        with os.scandir(parent) as entries:
            for entry in entries:
                child = logical.rstrip("/") + "/" + entry.name
                if child == "/lost+found":
                    continue
                info = entry.stat(follow_symlinks=False)
                selected = child if child in demands else owner
                if child in demands and not stat.S_ISDIR(info.st_mode):
                    raise ValueError("non-directory destination mount")
                if stat.S_ISREG(info.st_mode) and info.st_nlink > 1:
                    key = (selected, info.st_dev, info.st_ino)
                    if key in links:
                        demands[selected] += 4096
                        continue
                    links.add(key)
                # Allow per-entry space for metadata, ACLs and xattrs.
                demands[selected] += 16384
                if stat.S_ISDIR(info.st_mode):
                    pending.append((Path(entry.path), child, selected))
                elif stat.S_ISREG(info.st_mode):
                    demands[selected] += extent_bytes(entry.path, info)
                elif stat.S_ISLNK(info.st_mode):
                    demands[selected] += info.st_size
    return demands


def main():
    if len(sys.argv) == 2 and sys.argv[1] == "late-catalog":
        if os.geteuid() != 0:
            raise ValueError("invalid late package catalog invocation")
        with os.fdopen(3, "rb") as stream:
            for row in late_catalog(read_package_state(stream)):
                print(row)
        return
    if len(sys.argv) == 2 and sys.argv[1] in ("ownership-early", "ownership-final"):
        if os.geteuid() != 0:
            raise ValueError("invalid ownership reconciliation invocation")
        with os.fdopen(4, "rb") as stream:
            old_members = source_members(stream)
        with os.fdopen(3, "rb") as stream:
            previous = read_ownership(stream, old_members)
        with os.fdopen(5, "rb") as stream:
            if sys.argv[1] == "ownership-early":
                counts = retire_owned(Path("/"), previous, {}, source_members(stream))
            else:
                counts = retire_owned(Path("/"), previous, ownership_journal(stream))
        print("personal asset reconciliation " + " ".join(
            f"{key}={value}" for key, value in sorted(counts.items())))
        return
    if len(sys.argv) == 2 and sys.argv[1] in ("package-verify", "package-reconcile"):
        if os.geteuid() != 0:
            raise ValueError("invalid package state invocation")
        with os.fdopen(3, "rb") as stream:
            old = read_package_state(stream)
        current = package_state()
        if sys.argv[1] == "package-verify":
            expected = {key: value for key, value in old.items() if key != "late_requests"}
            expected["format"] = 1
            if expected != current:
                raise ValueError("restored package selection state differs")
        else:
            if old["native"] != current["native"]:
                raise ValueError("native package architecture changed")
            if package_command("/usr/bin/dpkg", "--audit").strip():
                raise ValueError("incomplete final package configuration")
            # Read-only native dependency check; no fetch, install or cache
            # generation. The final installed state is the authority.
            package_command("/usr/bin/apt-get", "-s", "-q",
                            "-o", "Debug::NoLocking=true",
                            "-o", "Dir::Cache::pkgcache=",
                            "-o", "Dir::Cache::srcpkgcache=", "check")
            print("personal package reconciliation " + " ".join(
                f"{key}={value}" for key, value in sorted(package_delta(old, current).items())))
        return
    if len(sys.argv) == 2 and sys.argv[1] in ("topology-validate", "topology-create", "topology-seal", "topology-copy-policy",
                                            "topology-views", "topology-seal-views", "topology-capacity-map"):
        if os.geteuid() != 0:
            raise ValueError("invalid topology invocation")
        with os.fdopen(3, "rb") as stream:
            found = read_topology(stream)
        if sys.argv[1] == "topology-views":
            print("yes" if isinstance(found, dict) and found.get("format") in (3, 4) else "no")
        elif sys.argv[1] == "topology-seal-views":
            print("yes" if isinstance(found, dict) and found.get("format") == 4 else "no")
        elif sys.argv[1] == "topology-capacity-map":
            for path, anchor in sorted(physical_capacity_anchors(found).items()):
                print(f"{path}\t{anchor}")
        elif sys.argv[1] == "topology-copy-policy":
            simple = "format" in found and any(q["mode"] == "simple" for q in found["quotas"].values())
            print("never" if simple else "auto")
        elif sys.argv[1] == "topology-seal":
            topology_seal(Path("/"), found)
        else:
            topology_create(Path("/.installer-target"), found,
                            validate_only=sys.argv[1] == "topology-validate")
        return
    if len(sys.argv) >= 3 and sys.argv[1] == "capacity":
        if os.geteuid() != 0:
            raise ValueError("invalid private capacity invocation")
        for mount, size in sorted(capacity_demands(Path("/"), sys.argv[2:]).items()):
            print(f"{mount}\t{(size + 1023) // 1024}")
        return
    if len(sys.argv) != 2 or os.geteuid() != 0:
        raise ValueError("invalid private checkpoint invocation")
    work = Path(sys.argv[1])
    info = work.lstat()
    if (not work.is_absolute() or work.resolve(strict=True) != work
            or not work.name.startswith(".personal-checkpoint.")
            or not stat.S_ISDIR(info.st_mode) or info.st_uid != 0
            or info.st_gid != 0 or stat.S_IMODE(info.st_mode) != 0o700):
        raise ValueError("unsafe personal staging workspace")
    copy(work)


if __name__ == "__main__":
    os.umask(0o077)
    try:
        main()
    except (OSError, ValueError, UnicodeError, subprocess.SubprocessError):
        print("personal checkpoint transfer unavailable", file=sys.stderr)
        sys.exit(1)
