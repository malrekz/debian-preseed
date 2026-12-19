"""Data-only regression fixtures for the personal checkpoint planner."""
import importlib.util
from pathlib import Path
import sys
import hashlib
import os
import subprocess
import tempfile
import unittest
from unittest.mock import patch

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from isolation import require_test_isolation
require_test_isolation()

SOURCE = Path(__file__).resolve().parents[2] / "d-i/debian/scripts/common/deployment-personal.py"
spec = importlib.util.spec_from_file_location("deployment_personal", SOURCE)
personal = importlib.util.module_from_spec(spec)
spec.loader.exec_module(personal)


class PersonalCheckpointTests(unittest.TestCase):
    def test_namespace_provider_rejects_success_only_shim(self):
        module = SOURCE.parent / "modules/deployment-personal.sh"
        command = r'''
. "$1"
readlink() { printf 'mnt:[1]\n'; }
command() { return 0; }
deployment_personal_target_unshare_ready() { return 0; }
fixture_cached=$3
deployment_personal_namespace_bundle_stage() { [ "$fixture_cached" = yes ]; }
deployment_stage_command() {
    [ "$1" = 15 ] && [ "$2" = deployment_personal_namespace_exec ] || return 76
    case "$8" in
      *'[ "$actual" != "$1" ] && mount --make-rprivate / && printf'*) ;;
      *) return 76 ;;
    esac
    case "$3" in
      native|busybox) return 0 ;;
      target|cached) printf 'namespace-verified\n' ;;
      *) return 76 ;;
    esac
}
deployment_personal_namespace_provider "$2"
'''
        for phase, cached, expected, provider in (("installer", "no", 1, ""),
                ("finish", "no", 0, "target"), ("installer", "yes", 0, "cached"),
                ("finish", "yes", 0, "cached")):
            with self.subTest(phase=phase):
                result = subprocess.run(["/bin/sh", "-c", command, "sh", str(module), phase, cached],
                                        text=True, capture_output=True, check=False)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual(result.stdout.strip(), provider)

    def test_namespace_selection_precedes_checkpoint_pin(self):
        source = (SOURCE.parent / "modules/deployment-personal.sh").read_text()
        preselect = source.split("installer_deployment_personal_preselect() (", 1)[1]
        preselect = preselect.split("deployment_personal_selected() (", 1)[0]
        self.assertIn("deployment_personal_policy quiet authorization-only", preselect)
        self.assertLess(preselect.index("deployment_personal_namespace_provider installer"),
                        preselect.index("deployment-personal.selected"))

    def test_cpu_identity_separates_incompatible_personal_checkpoints(self):
        module = SOURCE.parent / "modules/deployment-personal.sh"
        command = r'''
. "$1"
source_sha256() { sha256sum; }
external_digest_valid() { [ "${#1}" = 64 ] && case "$1" in *[!0-9a-f]*) false;; *) true;; esac; }
deployment_personal_cpu_key "$2"
'''
        def record(index, flags="sse2 avx2", model="142"):
            return (f"processor : {index}\nvendor_id : GenuineIntel\n"
                    f"cpu family : 6\nmodel : {model}\nstepping : 12\nflags : {flags}\n\n")
        with tempfile.TemporaryDirectory() as name:
            fixture = Path(name) / "cpuinfo"
            def key(data):
                fixture.write_text(data)
                return subprocess.run(["/bin/sh", "-c", command, "sh", str(module), str(fixture)],
                                      text=True, capture_output=True, check=False)
            first = key(record(0))
            self.assertEqual(first.returncode, 0, first.stderr)
            self.assertEqual(key(record(0) + record(1)).stdout, first.stdout)
            self.assertNotEqual(key(record(0, flags="sse2")).stdout, first.stdout)
            self.assertNotEqual(key(record(0, model="151")).stdout, first.stdout)
            self.assertNotEqual(key(record(0) + record(1, flags="sse2")).stdout, first.stdout)
            self.assertNotEqual(key("processor : 0\nmodel : 142\n").returncode, 0)

    def test_profile_checkpoint_identity_is_independent_of_suite_and_cpu_flags(self):
        module = SOURCE.parent / "modules/deployment-personal.sh"
        command = r'''
. "$1"
INSTALLER_SUITE=$2
INSTALLER_ARCH_CLASS=amd64
INSTALLER_RELEASE_ID=$3
# Shell function arguments shadow the command positional arguments.
state=$4
profile=$5
account=$6
layout=$7
installer_class_plan_path() { printf '%s/plan\n' "$state"; }
installer_runtime_state_dir() { printf '%s\n' "$state"; }
installer_plan_value() {
  case "$1" in release) printf '%s\n' "$INSTALLER_RELEASE_ID";;
    profile) printf '%s\n' "$profile";; *) return 1;; esac
}
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
deployment_volume_plan_validate() { [ -f "$1" ]; }
deployment_digest() { printf '%s\n' "$layout"; }
deployment_personal_account() { printf '%s\n' "$account"; }
deployment_personal_cpu_key() { return 99; }
deployment_compatibility_key() { return 99; }
source_sha256() { sha256sum; }
external_digest_valid() { [ "${#1}" = 64 ] && case "$1" in *[!0-9a-f]*) false;; *) true;; esac; }
deployment_personal_key
'''
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            for leaf in ("plan", "plan.ready", "deployment-layout.tsv"):
                (root / leaf).touch()
            def key(suite="forky", release="release-a", profile="desktop/fixture",
                    account="fixture", layout="a" * 64):
                result = subprocess.run(
                    ["/bin/sh", "-c", command, "sh", str(module), suite, release,
                     str(root), profile, account, layout],
                    text=True, capture_output=True, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                return result.stdout.strip()
            first = key()
            self.assertEqual(key(suite="trixie", release="release-b"), first)
            self.assertEqual(key(suite="future"), first)
            self.assertNotEqual(key(profile="desktop/other"), first)
            self.assertNotEqual(key(account="other"), first)
            self.assertNotEqual(key(layout="b" * 64), first)

    def test_selected_generation_rejects_foreign_release_or_key(self):
        module = SOURCE.parent / "modules/deployment-personal.sh"
        command = r'''
. "$1"
state=$2
INSTALLER_RELEASE_ID=release-a
installer_runtime_state_dir() { printf '%s\n' "$state"; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1" | tr -d ' '; }
external_digest_valid() { [ "${#1}" = 64 ] && case "$1" in *[!0-9a-f]*) false;; *) true;; esac; }
deployment_personal_keys() { printf '%s\n' 'aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa'; }
deployment_personal_selected
'''
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "deployment-personal.selected"
            def select(record):
                if record is not None:
                    path.write_text(record)
                return subprocess.run(
                    ["/bin/sh", "-c", command, "sh", str(module), name],
                    text=True, capture_output=True, check=False)
            self.assertEqual(select(None).returncode, 1)
            key, generation = "a" * 64, "b" * 64
            self.assertEqual(select(f"release-a {key} {generation}\n").stdout.strip(),
                             f"{key} {generation}")
            self.assertEqual(select(f"release-b {key} {generation}\n").returncode, 76)
            self.assertEqual(select(f"release-a {'c' * 64} {generation}\n").returncode, 76)

    def test_checkpoint_stream_checks_producer_and_hash(self):
        module = SOURCE.parent / "modules/deployment-personal.sh"
        command = r'''
. "$1"
deployment_personal_command() { shift; "$@"; }
external_digest_valid() { [ "${#1}" = 64 ] && case "$1" in *[!0-9a-f]*) false;; *) true;; esac; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1" | tr -d ' '; }
deployment_personal_send_stream 1024 "$2"
'''
        data = b"fixture checkpoint bytes"
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            tool = root / "btrfs"
            work = root / "work"
            work.mkdir(mode=0o700)
            tool.write_text("#!/bin/sh\nprintf '%s' 'fixture checkpoint bytes'\n")
            tool.chmod(0o700)
            env = dict(os.environ, PATH=f"{root}:/usr/bin:/bin")
            result = subprocess.run(["/bin/sh", "-c", command, "sh", str(module), str(work)],
                                    env=env, text=True, capture_output=True, check=False)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), f"{hashlib.sha256(data).hexdigest()}|{len(data)}")
            self.assertEqual((work / "image.btrfs").read_bytes(), data)
            self.assertFalse((work / "send.status").exists())
            self.assertFalse((work / "tee.status").exists())
            (work / "image.btrfs").unlink()
            tool.write_text("#!/bin/sh\nprintf '%s' 'incomplete stream'\nexit 1\n")
            result = subprocess.run(["/bin/sh", "-c", command, "sh", str(module), str(work)],
                                    env=env, text=True, capture_output=True, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, "")

    def test_nested_mounts_are_transferred_once(self):
        plan = dict(personal.transfer_plan(
            ["/home/user/Downloads", "/opt", "/", "/home", "/data"],
            ["/dev", "/proc", "/sys", "/var/tmp", "/home/user/.cache"]))
        self.assertEqual(list(plan), ["/", "/data", "/home", "/opt", "/home/user/Downloads"])
        self.assertIn("./home", plan["/"])
        self.assertIn("./user/Downloads", plan["/home"])
        self.assertIn("./user/.cache", plan["/home"])
        self.assertIn("./var/tmp", plan["/"])
        self.assertEqual(plan["/home/user/Downloads"], [])

    def test_invalid_mount_plans_are_rejected(self):
        for mounts, excluded in ((["/home"], ["/var/tmp"]),
                                 (["/", "/var/tmp"], ["/var/tmp"]),
                                 (["/", "/run/user"], ["/run"]),
                                 (["/"], ["/"])):
            with self.subTest(mounts=mounts, excluded=excluded):
                with self.assertRaises(ValueError):
                    list(personal.transfer_plan(mounts, excluded))

    def test_capture_requires_exact_filesystem_plan(self):
        with tempfile.TemporaryDirectory() as name:
            fstab = Path(name) / "fstab"
            fstab.write_text("UUID=a / btrfs defaults 0 0\n"
                             "UUID=b /pool xfs defaults 0 0\n")
            self.assertEqual(personal.capture_filesystems(fstab, ["/", "/pool"]),
                             {"/": "btrfs", "/pool": "xfs"})
            with self.assertRaises(ValueError):
                personal.capture_filesystems(fstab, ["/", "/home"])
            fstab.write_text("UUID=a / btrfs defaults 0 0\n"
                             "UUID=b / btrfs defaults 0 0\n")
            with self.assertRaises(ValueError):
                personal.capture_filesystems(fstab, ["/"])

    def test_topology_manifest_preserves_names_and_flags(self):
        import io
        import json
        rows = [{"path": "/home/user/a\nb", "readonly": True},
                {"path": "/home/user/a\nb/child", "readonly": False}]
        found = personal.read_topology(io.BytesIO(json.dumps(rows).encode("ascii")))
        self.assertEqual(personal.restore_plan(found, {"/": "btrfs", "/home": "btrfs"}),
                         [row["path"] for row in rows])
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            personal.save_topology(root, found)
            with (root / personal.TOPOLOGY_NAME).open("rb") as stream:
                self.assertEqual(personal.read_topology(stream), found)
        for bad in ([{"path": "/home/../root", "readonly": False}],
                    [rows[0], rows[0]], [{"path": "/a", "readonly": 1}],
                    [{"path": "/.installer-target/x", "readonly": True}]):
            with self.assertRaises(ValueError):
                personal.topology_rows(bad)

    def test_topology_requires_native_owner_and_no_declared_mount_overlap(self):
        for mounts in ({"/": "xfs"}, {"/": "btrfs", "/home": "xfs"},
                       {"/": "btrfs", "/home/user/nested/child": "btrfs"},
                       {"/": "btrfs", "/home/user/nested": "btrfs"}):
            with self.assertRaises(ValueError):
                personal.restore_plan({"/home/user/nested": False}, mounts)

    def test_seal_applies_child_before_parent(self):
        found = {"/home/a": True, "/home/a/child": True}
        flags = {Path(path): False for path in found}
        calls = []

        def command(*args):
            calls.append(args[3])
            flags[args[3]] = args[5] == "true"

        with patch.object(personal, "subvolume_readonly", side_effect=flags.__getitem__), \
                patch.object(personal, "btrfs_command", side_effect=command):
            personal.topology_seal(Path("/"), found)
        self.assertEqual(calls, [Path("/home/a/child"), Path("/home/a")])
        self.assertTrue(all(flags.values()))

    def test_native_snapshot_order_and_quota_id_remapping(self):
        fsid = "f" * 32
        def node(path, identity, uuid, parent, mounted=False):
            return {"path": path, "mounted": mounted, "fsid": fsid, "id": identity,
                    "container": 5, "readonly": not mounted, "uuid": uuid * 32,
                    "parent_uuid": parent * 32, "received_uuid": "0" * 32}
        root = node("/", 256, "a", "0", True)
        base = node("/snapshots/base", 257, "b", "a")
        child = node("/snapshots/child", 258, "c", "b")
        higher = (1 << 48) + 10
        config = {"mode": "full", "groups": [[257, 1, 1024, 0, 0, 0],
                  [258, 2, 0, 512, 0, 0], [higher, 0, 0, 0, 0, 0]],
                  "relations": [[257, higher], [258, higher]]}
        value = {"format": 2, "nodes": [child, root, base], "quotas": {fsid: config}}
        nodes = personal.native_topology_validate(value)
        self.assertEqual(personal.snapshot_order(nodes),
                         [("/snapshots/base", "/"), ("/snapshots/child", "/snapshots/base")])
        groups, edges = personal.quota_mapping(config, {257: 301, 258: 302})
        self.assertEqual(groups[301], [1, 1024, 0, 0, 0])
        self.assertEqual(edges, {(301, higher), (302, higher)})
        with self.assertRaises(ValueError):
            personal.quota_mapping(config, {257: 301})
        base["parent_uuid"] = "c" * 32
        with self.assertRaises(ValueError):
            personal.snapshot_order(nodes)

    def test_physical_mount_order_and_mount_anchors(self):
        fsid = "f" * 32
        def row(path, physical, identity, uuid, parent, mounted):
            return {"path": path, "physical": physical, "fsid": fsid, "id": identity,
                    "container": 5, "uuid": uuid * 32, "parent_uuid": parent * 32,
                    "received_uuid": "0" * 32, "mounted": mounted, "readonly": False}
        root = row("/", "/@", 256, "a", "0", True)
        first = row("/mnt/backup", "/@archive", 257, "b", "a", True)
        child = row("/mnt/backup/history", "/@archive/history", 258, "c", "b", False)
        sibling = row("/srv/old", "/@older", 259, "d", "c", True)
        value = {"format": 3, "nodes": [sibling, child, first, root],
                 "quotas": {fsid: {"mode": "off", "groups": [], "relations": []}},
                 "extra": {"/mnt/backup": "nosuid,ro", "/srv/old": "defaults"}}
        nodes = personal.native_topology_validate(value)
        self.assertEqual(personal.physical_snapshot_order(nodes, value["extra"]),
                         [("/mnt/backup", "/"), ("/mnt/backup/history", "/mnt/backup"),
                          ("/srv/old", "/mnt/backup/history")])
        self.assertEqual(personal.extra_mount_anchors(value),
                         {"/mnt/backup": "/", "/srv/old": "/"})
        self.assertEqual(personal.mount_flags("rw,compress=zstd:3,nosuid,nodev"),
                         "nodev,nosuid")
        self.assertEqual(personal.mountinfo_root(r"/@my\040files/a\134b"), "/@my files/a\\b")
        with self.assertRaises(ValueError):
            personal.mount_flags("ro,rw")
        with self.assertRaises(ValueError):
            personal.mountinfo_root(r"/@bad\777")
        sibling["physical"] = "/@archive"
        with self.assertRaises(ValueError):
            personal.native_topology_validate(value)

    def test_physical_alias_owner_and_exclusion_boundary(self):
        roots = {"/": "/@", "/home": "/@home", "/srv/home-view": "/@home",
                 "/mnt/a": "/@extra", "/mnt/b": "/@extra"}
        fsids = dict.fromkeys(roots, "f" * 32)
        options = dict.fromkeys(roots, "rw,nosuid")
        result = personal.mount_alias_plan(roots, fsids, {"/", "/home"},
                                           options, ["/var/log"], roots)
        self.assertEqual(result, {
            "/srv/home-view": {"target": "/home", "flags": "nosuid"},
            "/mnt/b": {"target": "/mnt/a", "flags": "nosuid"}})
        for excluded, native, filesystems in (
                (["/srv/home-view/secret"], {"/", "/home"}, roots),
                ([], {"/", "/home", "/srv/home-view"}, roots),
                ([], {"/", "/home"}, {**roots, "/srv/home-view/nested": "xfs"})):
            with self.assertRaises(ValueError):
                personal.mount_alias_plan(roots, fsids, native, options, excluded, filesystems)

    def test_nonrecursive_root_alias_has_no_second_transfer_owner(self):
        for physical in ("/@", "/"):
            roots = {"/": physical, "/srv/root-view": physical}
            fsids = dict.fromkeys(roots, "f" * 32)
            options = {"/": "rw", "/srv/root-view": "ro,nosuid"}
            aliases = personal.mount_alias_plan(roots, fsids, {"/"}, options,
                                                 ["/var/tmp", "/etc/fstab"], roots)
            self.assertEqual(aliases, {
                "/srv/root-view": {"target": "/", "flags": "nosuid,ro"}})
            with self.assertRaises(ValueError):
                personal.mount_alias_plan(roots, fsids, {"/"}, options,
                    ["/srv/root-view/private"], roots)
            with self.assertRaises(ValueError):
                personal.mount_alias_plan(roots, fsids, {"/"}, options,
                    ["/var/tmp"], {**roots, "/srv/root-view/data": "btrfs"})

    def test_alias_metadata_has_one_native_identity(self):
        fsid = "f" * 32
        def row(path, physical, identity, uuid):
            return {"path": path, "physical": physical, "fsid": fsid, "id": identity,
                    "container": 5, "uuid": uuid * 32, "parent_uuid": "0" * 32,
                    "received_uuid": "0" * 32, "mounted": True, "readonly": False}
        value = {"format": 3, "nodes": [row("/", "/@", 256, "a"),
                                       row("/home", "/@home", 257, "b")],
                 "quotas": {fsid: {"mode": "off", "groups": [], "relations": []}},
                 "extra": {}, "aliases": {"/srv/view": {"target": "/home", "flags": "nosuid,ro"}}}
        self.assertEqual(set(personal.native_topology_validate(value)), {"/", "/home"})
        self.assertEqual(personal.extra_mount_anchors(value), {})
        root_alias = dict(value, aliases={"/srv/view": {"target": "/", "flags": "ro"}})
        self.assertEqual(set(personal.native_topology_validate(root_alias)), {"/", "/home"})
        for path, target in (("/home", "/home"),
                             ("/home/recursive", "/home"), ("/.installer-target", "/home"),
                             ("/srv/view", "/missing")):
            with self.subTest(path=path, target=target):
                bad = dict(value, aliases={path: {"target": target, "flags": "defaults"}})
                with self.assertRaises(ValueError):
                    personal.native_topology_validate(bad)

    def test_physical_root_graph_preserves_raw_names_and_nested_parents(self):
        refs = [(258, 257, 256, b"child\xff"), (257, 5, 400, b"archive\n"),
                (256, 5, 256, b"@")]
        def directory_name(tree, inode):
            return b"history/" if (tree, inode) == (5, 400) else b""
        self.assertEqual(personal.physical_root_paths(refs, directory_name),
                         {5: "/", 256: "/@", 257: "/history/archive\n",
                          258: "/history/archive\n/child\udcff"})
        for bad in ([(256, 257, 256, b"a"), (257, 256, 256, b"b")],
                    [(256, 999, 256, b"a")], [(256, 5, 256, b"..")],
                    [(256, 5, 256, b"a"), (257, 5, 256, b"a")]):
            with self.assertRaises(ValueError):
                personal.physical_root_paths(bad, directory_name)

    def test_detached_capacity_and_physical_order(self):
        fsid = "f" * 32
        def row(path, physical, identity, uuid, parent, mounted):
            return {"path": path, "physical": physical, "fsid": fsid, "id": identity,
                    "container": 5, "uuid": uuid * 32, "parent_uuid": parent * 32,
                    "received_uuid": "0" * 32, "mounted": mounted, "readonly": False}
        first = f"{personal.DETACHED_ROOT}/{fsid}/257"
        second = f"{personal.DETACHED_ROOT}/{fsid}/258"
        root = row("/", "/@", 256, "a", "0", True)
        value = {"format": 4, "nodes": [root,
                 row(second, "/archive/nested", 258, "c", "b", False),
                 row(first, "/archive", 257, "b", "a", False)],
                 "quotas": {fsid: {"mode": "off", "groups": [], "relations": []}},
                 "extra": {}}
        nodes = personal.native_topology_validate(value)
        self.assertEqual(personal.physical_snapshot_order(nodes, {}),
                         [(first, "/"), (second, first)])
        self.assertEqual(personal.physical_capacity_anchors(value),
                         {f"{personal.DETACHED_ROOT}/{fsid}": "/"})
        self.assertEqual(personal.physical_exclusions([root], ["/etc/fstab", "/var/tmp"]),
                         {fsid: {"/@/etc/fstab", "/@/var/tmp"}})
        value["nodes"][1]["path"] = f"{personal.DETACHED_ROOT}/{fsid}/999"
        with self.assertRaises(ValueError):
            personal.native_topology_validate(value)

    def test_hidden_mount_cover_requires_captured_physical_root(self):
        fsid = "f" * 32
        other = "e" * 32
        detached = f"{personal.DETACHED_ROOT}/{fsid}/257"
        nodes = {"/": {"path": "/", "physical": "/@", "fsid": fsid, "id": 256, "mounted": True},
                 "/data": {"path": "/data", "physical": "/@data", "fsid": other, "id": 256, "mounted": True},
                 "/mnt/view": {"path": "/mnt/view", "physical": "/archive", "fsid": other, "id": 258, "mounted": True},
                 detached: {"path": detached, "physical": "/@/mnt/view/hidden", "fsid": fsid, "id": 257, "mounted": False}}
        self.assertEqual(personal.hidden_mount_cover(nodes, {"/mnt/view": "defaults"}, {}, "/mnt/view"),
                         ("/", "/"))
        nodes[detached]["physical"] = "/@/mnt/view"
        self.assertEqual(personal.hidden_mount_cover(nodes, {"/mnt/view": "defaults"}, {}, "/mnt/view"),
                         (detached, "/"))
        nodes[detached]["physical"] = "/@/other"
        self.assertIsNone(personal.hidden_mount_cover(nodes, {"/mnt/view": "defaults"}, {}, "/mnt/view"))

    def test_inactive_subvolume_selector_is_bound_to_physical_identity(self):
        fsid = "f" * 32
        nodes = {"/": {"path": "/", "fsid": fsid, "id": 256, "physical": "/@"},
                 "/archive": {"path": "/archive", "fsid": fsid, "id": 257,
                              "physical": "/history/archive name"},
                 "/other": {"path": "/other", "fsid": "e" * 32, "id": 257,
                            "physical": "/history/archive name"}}
        self.assertEqual(personal.inactive_selector("noauto,subvolid=257", nodes, fsid), "/archive")
        self.assertEqual(personal.inactive_selector(r"noauto,subvol=/history/archive\040name", nodes, fsid), "/archive")
        self.assertEqual(personal.inactive_selector("noauto", nodes, fsid, 256), "/")
        for options in ("noauto,subvolid=257,subvol=/@", "noauto,subvolid=258",
                        "noauto,subvolid=257,subvolid=257", "noauto"):
            with self.assertRaises(ValueError):
                personal.inactive_selector(options, nodes, fsid)

    def test_quota_tree_data_decodes_native_limits_and_relations(self):
        import struct
        parent = (1 << 48) + 9
        items = [(0, 240, 0, struct.pack("<4Q", 1, 4, 1, 0))]
        for identity in (256, parent):
            items.append((0, 242, identity, struct.pack("<5Q", 0, 0, 0, 0, 0)))
            items.append((0, 244, identity, struct.pack("<5Q", 1, 4096, 0, 0, 0)))
        items += [(256, 246, parent, b""), (parent, 246, 256, b"")]
        value = personal.quota_config(items)
        self.assertEqual(value["mode"], "full")
        self.assertEqual(value["relations"], [[256, parent]])
        self.assertEqual(personal.validate_quota_config(value)[0][256],
                         [1, 4096, 0, 0, 0])
        self.assertEqual(personal.quota_config([])["mode"], "off")

    def test_streamed_tar_members_preserve_literal_names_and_omit_nested_roots(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "nested").mkdir()
            (root / "nested" / "secret").write_bytes(b"omitted")
            (root / "ordinary").mkdir()
            (root / "ordinary" / "a\nb").write_bytes(b"kept")
            (root / "-literal").write_bytes(b"kept")
            (root / "link").symlink_to(root / "nested")
            members = set(personal.transfer_members(root, ["./nested"]))
            self.assertEqual(members, {b".\0", b"./ordinary\0",
                                       b"./ordinary/a\nb\0", b"./-literal\0",
                                       b"./link\0"})

    def test_complete_package_state_preserves_multiarch_and_selection_flags(self):
        import io
        old = {"format": 1, "native": ["amd64"], "foreign": ["i386"],
               "status": sorted(["hi \tlibfoo\t1:2.0\tamd64",
                                 "ii \tlibfoo\t1:2.0\ti386",
                                 "rc \told-tool\t1.0\tall"]),
               "manual": ["libfoo"], "auto": ["libfoo:i386"], "hold": ["libfoo"]}
        data = personal.package_state_bytes(old)
        self.assertEqual(personal.read_package_state(io.BytesIO(data)), old)
        new = dict(old, status=sorted(["ii \tlibfoo\t1:3.0\tamd64",
                                       "ii \tnew-tool\t1.0\tall"]),
                   foreign=[], hold=[], auto=[])
        delta = personal.package_delta(old, new)
        self.assertEqual((delta["added"], delta["removed"], delta["changed"]), (1, 2, 1))
        self.assertEqual(delta["hold_removed"], 1)
        self.assertEqual(delta["foreign_removed"], 1)
        with self.assertRaises(ValueError):
            personal.package_status(b"ii \tlibfoo\t1\tamd64\nii \tlibfoo\t2\tamd64\n")

    def test_late_catalog_has_only_explicit_installed_manual_identities(self):
        old = {"format": 2, "native": ["amd64"], "foreign": ["i386"],
               "status": sorted(["ii \tvendor-app\t2.0\tamd64",
                                 "ii \tshared\t1.0\tall", "ii \tauto\t1.0\tamd64",
                                 "ii \tforeign\t1.0\ti386"]),
               "manual": ["foreign:i386", "shared", "vendor-app"], "auto": ["auto"],
               "hold": [], "late_requests": sorted(["desktop-archives\tvendor-app:amd64",
                  "desktop-archives\tauto", "desktop-archives\tforeign:i386",
                  "desktop-archives\tvirtual", "network-sharing\tshared=1.0",
                  "grub-chain\tgrub-efi-amd64"])}
        import io
        self.assertEqual(personal.read_package_state(io.BytesIO(
            personal.package_state_bytes(old))), old)
        rows = list(personal.late_catalog(old))
        self.assertEqual([row for row in rows if row.startswith("request\t")],
                         ["request\tshared", "request\tvendor-app"])
        self.assertNotIn("request\tauto", rows)
        self.assertIn("protect\tgrub-efi-amd64", rows)
        with self.assertRaises(ValueError):
            personal.late_request_rows(["unknown\tapp"])
        with self.assertRaises(ValueError):
            personal.late_request_rows(["mullvad\t/path/to/archive.deb"])

    def test_ownership_retirement_compares_current_target_not_only_source(self):
        previous = {
            "/usr/local/bin/old": {"source": "hooks/old"},
            "/usr/local/bin/moved": {"source": "hooks/still-present"},
            "/usr/local/bin/kept": {"source": "hooks/kept"},
            "/var/lib/application/account": {"source": "hooks/old"},
        }
        early = list(personal.ownership_retirement_candidates(
            previous, {}, {"hooks/still-present": "a", "hooks/kept": "b"}))
        self.assertEqual([path for path, _ in early],
                         ["/usr/local/bin/old", "/var/lib/application/account"])
        final = list(personal.ownership_retirement_candidates(
            previous, {"/usr/local/bin/kept": ()}))
        self.assertEqual([path for path, _ in final],
                         ["/usr/local/bin/moved", "/usr/local/bin/old",
                          "/var/lib/application/account"])
        self.assertFalse(personal.retirement_scope("/var/lib/application/account"))
        self.assertFalse(personal.retirement_scope("/etc/ssh/ssh_host_ed25519_key"))
        self.assertTrue(personal.retirement_scope("/etc/systemd/system/example.service"))

    def test_private_ownership_fingerprint_includes_xattrs_and_link_identity(self):
        import os
        if os.geteuid() != 0 or os.getegid() != 0:
            self.skipTest("fixture needs root-owned files in isolated environment")
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            target = "/usr/local/bin/example"
            path = root / target[1:]
            path.parent.mkdir(parents=True)
            path.write_bytes(b"fixture")
            path.chmod(0o755)
            first = personal.regular_fingerprint(root, target, 0o755)
            self.assertIsNotNone(first)
            try:
                os.setxattr(path, "user.fixture", b"changed")
            except OSError:
                self.skipTest("isolated filesystem lacks user xattrs")
            second = personal.regular_fingerprint(root, target, 0o755)
            self.assertEqual(first["digest"], second["digest"])
            self.assertNotEqual(first["xattrs"], second["xattrs"])
            path.unlink()
            path.symlink_to("/usr/local/bin/another")
            self.assertIsNone(personal.regular_fingerprint(root, target, 0o755))

    def test_capacity_assigns_nested_mounts_and_hardlinks_once(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "home" / "downloads").mkdir(parents=True)
            data = root / "home" / "original"
            data.write_bytes(b"a" * 8192)
            (root / "home" / "copy").hardlink_to(data)
            (root / "home" / "downloads" / "separate").hardlink_to(data)
            (root / "home" / "link").symlink_to("/unavailable")
            sizes = personal.capacity_demands(root, ["/", "/home", "/home/downloads"])
            self.assertEqual(sizes["/"], 0)
            self.assertEqual(sizes["/home/downloads"], 16384 * 2 + 8192)
            self.assertEqual(sizes["/home"], 16384 * 3 + 8192 + 4096 + len("/unavailable"))

    def test_capacity_sparse_file_does_not_charge_holes_when_supported(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / "sparse"
            with path.open("wb") as stream:
                stream.seek(32 * 1024 * 1024)
                stream.write(b"x" * 4096)
            info = path.stat()
            charged = personal.extent_bytes(path, info)
            self.assertGreaterEqual(charged, 4096)
            self.assertLessEqual(charged, info.st_size)

    def test_capacity_rejects_indirect_mount_directory(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            (root / "home").symlink_to("/unavailable")
            with self.assertRaises(ValueError):
                personal.capacity_demands(root, ["/", "/home"])

    def test_path_file_rejects_duplicate_and_traversal(self):
        with tempfile.TemporaryDirectory() as name:
            file = Path(name) / "paths"
            for value in ("/\n/\n", "/\n/home/../root\n", "/\n//etc\n", "/\n/boot/\n"):
                file.write_text(value, encoding="ascii")
                with self.assertRaises(ValueError):
                    personal.paths(file)
            file.write_text("/\n/home/user/Downloads\n", encoding="ascii")
            self.assertEqual(personal.paths(file), ["/", "/home/user/Downloads"])


if __name__ == "__main__":
    unittest.main()
