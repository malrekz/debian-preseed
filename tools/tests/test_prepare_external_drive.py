"""Data-only regression coverage for the manual external drive preparation utility."""
import importlib.util
from contextlib import nullcontext
from pathlib import Path
import sys
import unittest
import json
import os
import stat
import tempfile
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from isolation import require_test_isolation
require_test_isolation()

SOURCE = Path(__file__).resolve().parents[2] / "scripts" / "prepare-external-drive.py"
spec = importlib.util.spec_from_file_location("prepare_external_drive", SOURCE)
module = importlib.util.module_from_spec(spec)
sys.modules[spec.name] = module
spec.loader.exec_module(module)


class ExternalDriveLayoutTests(unittest.TestCase):
    def setUp(self):
        # Never copy host executables into the data-only fixture.
        self.namespace_fixture = {leaf: b"fixture:" + leaf.encode()
                                  for leaf in module.PERSONAL_NAMESPACE_FILES}
        patcher = mock.patch.object(module, "personal_namespace_source",
                                    return_value=self.namespace_fixture)
        patcher.start()
        self.addCleanup(patcher.stop)

    def test_personal_namespace_bundle_is_independent_and_verified(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            root.chmod(0o700)
            module.ensure_private_tree(root, ("metadata",))
            module.set_personal_authorization(root, True)
            directory = root / module.PERSONAL_NAMESPACE
            module.verify_personal_namespace(root)
            for leaf, data in self.namespace_fixture.items():
                self.assertEqual((directory / leaf).read_bytes(), data)
                self.assertEqual(stat.S_IMODE((directory / leaf).stat().st_mode), 0o600)
            (directory / "unshare").write_bytes(b"corrupt")
            with self.assertRaises(module.PreparationError):
                module.prepare_personal_namespace(root)
            self.assertEqual((directory / "unshare").read_bytes(), b"corrupt")

    def test_partition_order_alignment_and_custom_sizes(self):
        for sector in (512, 4096):
            with self.subTest(sector=sector):
                plan = module.partition_plan(256 * module.GIB, sector, 100 * 1024, 4 * 1024)
                self.assertEqual(plan.sizes_mib, (102400, 4096))
                self.assertEqual(plan.unallocated_bytes, plan.available_bytes - 104 * module.GIB)
                first, second = plan.geometry
                self.assertEqual(first[0] * sector, module.MIB)
                self.assertEqual(first[0] + first[1], second[0])
                self.assertLess(plan.script.index("DEBIAN_CACHE"), plan.script.index("DEBIAN_SECRETS"))
                automatic = module.partition_plan(256 * module.GIB, sector)
                self.assertEqual(automatic.unallocated_bytes, 0)
                self.assertEqual(automatic.sizes_mib[1], 4096)

    def test_size_and_profiles(self):
        self.assertEqual(module.parse_size_mib("1.5GiB"), 1536)
        self.assertEqual(module.parse_size_mib("2GB"), 2_000_000_000 // module.MIB)
        profiles = module.selected_profiles(("btrfs-de-extra",))
        self.assertIn("btrfs-de-extra", profiles)
        self.assertIn("btrfs-de-p15s", profiles)
        self.assertIn("f2fs-srv-hp8570", profiles)
        self.assertNotIn("shared-de", profiles)
        with self.assertRaises(module.PreparationError):
            module.selected_profiles(("../unsafe",))
        self.assertEqual(module.CACHE_POLICY["space_management"]["min_free_gib"], 2)
        self.assertEqual(module.CACHE_POLICY["space_management"]["max_usage_percent"], 92)
        self.assertEqual(module.CACHE_POLICY_V2["space_management"]["min_free_gib"], 10)
        self.assertEqual(module.CACHE_POLICY_V1["policy_version"], 1)
        self.assertTrue({"offline/apt-retained", "offline/target-package-receipts",
                         "offline/bootstrap-package-receipts", "offline/qualification"}
                        .issubset(module.OFFLINE_DIRS))



class ExternalDriveOperationTests(unittest.TestCase):
    def test_paired_choices_map_to_exact_existing_operations(self):
        choices = module.operation_choices("paired")
        self.assertEqual([(c.mode, c.personal, c.reformat, c.dry_run) for c in choices], [
            ("verify", None, False, False),
            ("upgrade", None, False, False),
            ("upgrade", True, False, False),
            ("upgrade", False, False, False),
            ("scrub", None, False, False),
            (None, None, True, True),
            (None, True, True, True),
            (None, None, True, False),
            (None, True, True, False),
        ])
        self.assertTrue(all("ERASE DATA" in c.label for c in choices
                            if c.reformat and not c.dry_run))

    def test_new_and_legacy_disallow_maintenance_and_default_to_preview(self):
        for state in ("new", "legacy"):
            with self.subTest(state=state):
                choices = module.operation_choices(state)
                self.assertEqual(choices, module.operation_choices("paired")[5:])
                self.assertTrue(choices[0].dry_run)
                self.assertTrue(all(c.mode is None and c.reformat for c in choices))
        with self.assertRaises(module.PreparationError):
            module.operation_choices("unknown")

    def select(self, state, keys, size=(10, 40)):
        screen = mock.Mock()
        screen.getmaxyx.return_value = size
        screen.getch.side_effect = keys
        with mock.patch.object(module.curses, "curs_set"):
            return module.operation_menu(screen, "/dev/fixture", state)

    def test_keyboard_selection_wrap_home_end_and_cancel(self):
        down, up = module.curses.KEY_DOWN, module.curses.KEY_UP
        home, end = module.curses.KEY_HOME, module.curses.KEY_END
        choices = module.operation_choices("paired")
        for keys, expected in (
            ([10], choices[0]),
            ([down, down, 13], choices[2]),
            ([down, down, down, module.curses.KEY_ENTER], choices[3]),
            ([up, 10], choices[-1]),
            ([end, home, 10], choices[0]),
            ([end, up, 10], choices[-2]),
            ([27], None),
            ([down, ord("q")], None),
        ):
            with self.subTest(keys=keys):
                self.assertEqual(self.select("paired", keys), expected)
        self.assertEqual(self.select("new", [10]), module.operation_choices("new")[0])

    def test_small_terminal_never_confirms_operation(self):
        self.assertIsNone(self.select("paired", [10, 27], size=(8, 30)))


@unittest.skipUnless(os.geteuid() == 0, "root-owned isolated fixture required")
class ExternalDriveRepairTests(unittest.TestCase):
    def test_refresh_never_recurses_into_interrupted_personal_system_tree(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            root.chmod(0o700)
            module.ensure_private_tree(root, ("deployment-personal/" + "a" * 64,))
            stage = root / "deployment-personal" / ("a" * 64) / ".deployment-base.ABC123"
            stage.mkdir(mode=0o700)
            private = stage / "user-file"
            private.write_bytes(b"fixture user state")
            private.chmod(0o644)
            os.chown(private, 1000, 1000)
            descriptor = os.open(root / "deployment-personal", os.O_RDONLY | os.O_DIRECTORY)
            try:
                report = module.LayoutRepair(root)
                report.repair_children(descriptor, ("deployment-personal",))
                self.assertEqual(report.report.issues, [])
            finally:
                os.close(descriptor)
            self.assertEqual(private.read_bytes(), b"fixture user state")
            self.assertEqual(private.stat().st_uid, 1000)
            self.assertEqual(stat.S_IMODE(private.stat().st_mode), 0o644)

    def test_personal_authorization_refresh_preserves_checkpoint_bytes(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            root.chmod(0o700)
            module.ensure_private_tree(root, ("metadata", *module.DEPLOYMENT_DIRS))
            self.assertFalse(module.personal_authorized(root))
            checkpoint = root / "deployment-personal" / "fixture"
            checkpoint.write_bytes(b"fixture private state")
            checkpoint.chmod(0o600)
            module.set_personal_authorization(root, True)
            self.assertTrue(module.personal_authorized(root))
            module.set_personal_authorization(root, True)
            module.ensure_private_tree(root, module.DEPLOYMENT_DIRS)
            self.assertEqual(checkpoint.read_bytes(), b"fixture private state")
            module.set_personal_authorization(root, False)
            self.assertFalse(module.personal_authorized(root))
            self.assertEqual(checkpoint.read_bytes(), b"fixture private state")
            (root / module.PERSONAL_MARKER).symlink_to(checkpoint)
            with self.assertRaises(module.PreparationError):
                module.set_personal_authorization(root, True)

    def test_strict_cache_validation_checks_personal_marker(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            root.chmod(0o700)
            module.ensure_private_tree(root, module.CACHE_DIRS)
            identity = {
                "schema_version": 1, "kind": "debian-preseed-installation-cache",
                "label": module.LABEL, "filesystem": "btrfs",
                "filesystem_uuid": "fixture-fs", "partition_uuid": "fixture-part",
                "profile_patterns": ["*"], "scope": "all-profiles",
                "cache_id": "12345678-1234-1234-1234-123456789abc",
            }
            module.atomic_text(root / module.MARKER, json.dumps(identity))
            module.atomic_text(root / "metadata/schema-version", "1\n")
            module.atomic_text(root / "metadata/cache-identity", identity["cache_id"] + "\n")
            self.assertEqual(module.validate_cache_tree(root, "fixture-part", "fixture-fs"),
                             identity)
            module.set_personal_authorization(root, True)
            self.assertEqual(module.validate_cache_tree(root, "fixture-part", "fixture-fs"),
                             identity)
            module.atomic_text(root / module.PERSONAL_MARKER, "unknown-format\n", replace=True)
            with self.assertRaisesRegex(module.PreparationError, "Unknown personal deployment"):
                module.validate_cache_tree(root, "fixture-part", "fixture-fs")
            self.assertEqual((root / module.PERSONAL_MARKER).read_text(), "unknown-format\n")

    def test_refresh_personal_completes_both_volumes_and_final_verification(self):
        # Exercise the actual repair and strict verification functions using
        # only owned fixture directories. Mock every disk/mount/native boundary.
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            cache_root, secrets_root = root / "cache", root / "secrets"
            cache_root.mkdir(mode=0o700)
            secrets_root.mkdir(mode=0o700)
            cache = module.Partition("/dev/fixture1", module.LABEL, "fixture-part",
                                     "0:1", module.GIB)
            secrets = module.Partition("/dev/fixture2", module.SECRETS_LABEL,
                                       "fixture-secret-part", "0:2", module.GIB)
            ids = {module.LABEL: "fixture-fs", module.SECRETS_LABEL: "fixture-secret-fs"}
            identity = {
                "schema_version": 1, "kind": "debian-preseed-installation-cache",
                "label": module.LABEL, "filesystem": "btrfs",
                "filesystem_uuid": ids[module.LABEL], "partition_uuid": cache.partuuid,
                "profile_patterns": ["*"], "scope": "all-profiles",
                "cache_id": "12345678-1234-1234-1234-123456789abc",
            }
            module.atomic_text(cache_root / module.MARKER, json.dumps(identity))
            module.atomic_text(secrets_root / module.SECRETS_MARKER,
                               json.dumps(module.secrets_identity(
                                   secrets, ids[module.SECRETS_LABEL], cache, ids[module.LABEL])))
            # Include retained checkpoint data to prove that refresh never
            # replaces or removes the existing private stream.
            module.ensure_private_tree(cache_root, ("deployment-personal/" + "a" * 64 +
                                                    "/" + "b" * 64,))
            checkpoint = cache_root / "deployment-personal" / ("a" * 64) / ("b" * 64) / "image.btrfs"
            checkpoint.write_bytes(b"fixture checkpoint bytes")
            checkpoint.chmod(0o600)
            mounts = {cache.node: cache_root, secrets.node: secrets_root}

            def fixture_mount(node, fsuuid, *, readonly):
                self.assertEqual(fsuuid, ids[cache.label if node == cache.node else secrets.label])
                return nullcontext(mounts[node])

            disk = {"path": "/dev/fixture"}
            profiles = ("btrfs-de-flex",)
            with (
                mock.patch.object(module, "cache_state", return_value="paired"),
                mock.patch.object(module, "read_layout", return_value=(cache, secrets)),
                mock.patch.object(module, "verified_filesystems", return_value=ids),
                mock.patch.object(module, "recheck_pair", return_value=disk),
                mock.patch.object(module, "cache_mount", side_effect=fixture_mount) as mount,
                mock.patch.object(module, "inspect_features"),
                mock.patch.object(module, "compression_value", return_value="zstd"),
                mock.patch.object(module, "run") as native,
                mock.patch.object(module, "UPGRADE_STARTED", False),
                mock.patch("builtins.input", return_value="UPGRADE /dev/fixture"),
                mock.patch("builtins.print"),
            ):
                for personal, expected in ((True, True), (None, True), (False, False)):
                    with self.subTest(personal=personal):
                        mount.reset_mock()
                        native.reset_mock()
                        self.assertEqual(module.maintain(disk, "fixture", "upgrade", profiles,
                                                         personal=personal), 0)
                        self.assertEqual(module.personal_authorized(cache_root), expected)
                        self.assertEqual(checkpoint.read_bytes(), b"fixture checkpoint bytes")
                        self.assertTrue((secrets_root / profiles[0]).is_dir())
                        self.assertEqual(mount.call_args_list, [
                            mock.call(cache.node, ids[cache.label], readonly=True),
                            mock.call(secrets.node, ids[secrets.label], readonly=True),
                            mock.call(cache.node, ids[cache.label], readonly=False),
                            mock.call(secrets.node, ids[secrets.label], readonly=False),
                            mock.call(cache.node, ids[cache.label], readonly=True),
                            mock.call(secrets.node, ids[secrets.label], readonly=True),
                        ])
                        self.assertTrue(all(call.args[:3] in (
                            ("btrfs", "device", "stats"), ("btrfs", "filesystem", "sync")
                        ) for call in native.call_args_list))

    def test_repairs_existing_profile_and_files_preserves_contents_and_old_profiles(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            cache = module.Partition("/dev/fixture1", module.LABEL, "1" * 36, "0:1", module.GIB)
            secrets = module.Partition("/dev/fixture2", module.SECRETS_LABEL, "2" * 36, "0:2", module.GIB)
            identity = module.secrets_identity(secrets, "secrets-uuid", cache, "cache-uuid")
            marker = root / module.SECRETS_MARKER
            marker.write_text(json.dumps(identity))
            marker.chmod(0o644)
            profile = root / "btrfs-de-flex"
            profile.mkdir(mode=0o755)
            profile.chmod(0o755)
            os.chown(profile, 1000, 1000)
            credential = profile / "preseed.env"
            credential.write_bytes(b"fixture credential bytes\n")
            credential.chmod(0o644)
            os.chown(credential, 1000, 1000)
            old = root / "f2fs-srv-retired"
            old.mkdir(mode=0o755)
            old.chmod(0o755)
            root.chmod(0o755)
            profiles = ("btrfs-de-flex", "btrfs-de-new")
            report = module.repair_secrets_layout(root, secrets, "secrets-uuid",
                                                   cache, "cache-uuid", profiles)
            for path in (root, profile, old, root / "btrfs-de-new"):
                self.assertEqual((path.stat().st_uid, path.stat().st_gid,
                                  stat.S_IMODE(path.stat().st_mode)), (0, 0, 0o700))
            self.assertEqual((credential.stat().st_uid, credential.stat().st_gid,
                              stat.S_IMODE(credential.stat().st_mode)), (0, 0, 0o600))
            self.assertEqual(credential.read_bytes(), b"fixture credential bytes\n")
            self.assertEqual(json.loads(marker.read_text()), identity)
            self.assertGreaterEqual(report.directories, 3)
            self.assertEqual(report.created, 4)  # new profile plus three bundle directories
            for path in (profile, old, root / "btrfs-de-new"):
                self.assertTrue((path / "git-bundles").is_dir())
                self.assertEqual(stat.S_IMODE((path / "git-bundles").stat().st_mode), 0o700)
            again = module.repair_secrets_layout(root, secrets, "secrets-uuid",
                                                  cache, "cache-uuid", profiles)
            self.assertEqual(again, module.RepairReport())

    def test_cache_repairs_missing_metadata_and_native_export_modes(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            marker = root / module.MARKER
            identity = {"schema_version": 1, "kind": "debian-preseed-installation-cache",
                        "label": module.LABEL, "filesystem": "btrfs",
                        "filesystem_uuid": "fixture-fs", "partition_uuid": "fixture-part",
                        "profile_patterns": ["*"], "scope": "all-profiles",
                        "cache_id": "12345678-1234-1234-1234-123456789abc"}
            marker.write_text(json.dumps(identity))
            marker.chmod(0o644)
            root.chmod(0o755)
            obj = root / "apt/objects" / ("a" * 64)
            obj.parent.mkdir(parents=True)
            obj.write_bytes(b"cache object")
            obj.chmod(0o644)
            replay = root / "offline/replay" / ("b" * 64) / "bootstrap" / ("c" * 64)
            replay.mkdir(parents=True)
            catalog = replay / "catalog.tsv"
            catalog.write_bytes(b"native export")
            catalog.chmod(0o444)
            replay.chmod(0o755)
            with mock.patch.object(module, "compression_value", return_value="zstd"):
                report = module.repair_cache_layout(root, "fixture-part", "fixture-fs")
                self.assertEqual(report.metadata, 2)
                self.assertGreater(report.created, 0)
                for relative in module.ACCELERATOR_DIRS:
                    module.private_directory(root / relative, device=root.stat().st_dev)
                self.assertEqual(module.repair_cache_layout(root, "fixture-part", "fixture-fs"),
                                 module.RepairReport())
            self.assertEqual(obj.read_bytes(), b"cache object")
            self.assertEqual(stat.S_IMODE(obj.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(replay.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(catalog.stat().st_mode), 0o444)
            self.assertEqual(catalog.read_bytes(), b"native export")
            self.assertEqual((root / "metadata/cache-identity").read_text().strip(),
                             identity["cache_id"])
            (root / module.POLICY).write_bytes(b"damaged advisory policy")
            (root / "metadata/schema-version").write_bytes(b"\xff")
            with mock.patch.object(module, "compression_value", return_value="zstd"):
                report = module.repair_cache_layout(root, "fixture-part", "fixture-fs")
                self.assertEqual(report.metadata, 1)
                self.assertFalse(report.issues)
                self.assertEqual(json.loads((root / module.POLICY).read_text()), module.CACHE_POLICY)
                self.assertEqual((root / "metadata/schema-version").read_bytes(), b"1\n")

    def test_directory_checks_reject_cross_filesystem_boundaries(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            root.chmod(0o700)
            module.private_directory(root, device=root.stat().st_dev)
            with self.assertRaises(module.PreparationError):
                module.private_directory(root, device=root.stat().st_dev + 1)

    def test_unsafe_links_are_never_followed_or_modified(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name) / "volume"
            root.mkdir(mode=0o700)
            marker = root / module.SECRETS_MARKER
            marker.write_bytes(b"marker")
            marker.chmod(0o600)
            outside = Path(name) / "unrelated"
            outside.write_bytes(b"unchanged")
            outside.chmod(0o644)
            profile = root / "btrfs-de-flex"
            profile.mkdir(mode=0o700)
            link = profile / "preseed.env"
            link.symlink_to(outside)
            healthy = profile / "git_ed25519.pub"
            healthy.write_bytes(b"fixture")
            healthy.chmod(0o644)
            report = module.LayoutRepair(root).repair(("btrfs-de-flex",), module.SECRETS_MARKER,
                                                      profiles=True)
            self.assertTrue(report.issues)
            self.assertTrue(link.is_symlink())
            self.assertEqual(stat.S_IMODE(healthy.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o644)
            self.assertEqual(outside.read_bytes(), b"unchanged")
            link.unlink()
            os.link(outside, link)
            report = module.LayoutRepair(root).repair(("btrfs-de-flex",), module.SECRETS_MARKER,
                                                      profiles=True)
            self.assertTrue(report.issues)
            self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o644)
            self.assertEqual(outside.read_bytes(), b"unchanged")


if __name__ == "__main__":
    unittest.main()
