"""Data-only regression fixtures for the deployment cache.

No real mount, block device, filesystem formatter, package manager or native
installer component is invoked. The repository's isolation gate is mandatory.
"""

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[2] / "tools"))
_isolation_sys.path.insert(0, "/workspace/repository/tools")
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from pathlib import Path
import hashlib
import os
import shutil
import subprocess
import tempfile
import unittest

ROOT = Path(__file__).resolve().parents[2]
COMMON = ROOT / "d-i/debian/scripts/common"
MODULES = COMMON / "modules"
KEY = "a" * 64
RELEASE = "b" * 64


def sha(data):
    return hashlib.sha256(data).hexdigest()


def write(path, data):
    if isinstance(data, str):
        data = data.encode("utf-8")
    # mkdir(parents=True) applies its requested mode only to the final
    # parent; create every intermediate fixture-owned directory privately.
    missing = []
    parent = path.parent
    while not parent.exists():
        missing.append(parent)
        parent = parent.parent
    for directory in reversed(missing):
        directory.mkdir(mode=0o700)
    path.write_bytes(data)
    path.chmod(0o600)
    return sha(data)


def payload(rows):
    return "format=3\n" + "".join(
        f"{len(data)}\t{sha(data)}\t{name}\n" for name, data in rows
    )


@unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0,
                     "private cache metadata requires root in isolated fixture")
class DeploymentCacheTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.cache = self.root / "cache"
        self.state = self.root / "state"
        self.cache.mkdir(mode=0o700)
        self.state.mkdir(mode=0o700)

    def shell(self, script, *args, check=True):
        # Only data functions are invoked. Replace mount discovery, clock
        # supervision and sync with fixture-local equivalents.
        prelude = '''
umask 077
. "$COMMON/source.sh"
. "$COMMON/credentials.sh"
. "$COMMON/modules/deployment-inventory.sh"
. "$COMMON/modules/deployment-reconciliation.sh"
. "$COMMON/modules/deployment-filesystems.sh"
. "$COMMON/modules/deployment-images.sh"
. "$COMMON/modules/deployment-layout.sh"
. "$COMMON/modules/deployment-retention.sh"
. "$COMMON/modules/deployment-base.sh"
. "$COMMON/modules/deployment-multivolume.sh"
. "$COMMON/modules/deployment-personal.sh"
external_digest_valid() { [ "${#1}" = 64 ] && case "$1" in *[!0-9a-f]*) return 1;; *) return 0;; esac; }
external_cache_mount_root() { printf '%s\\n' "$CACHE"; }
installer_runtime_state_dir() { printf '%s\\n' "$STATE"; }
deployment_compatibility_key() { printf '%s\\n' "$KEY"; }
installer_run_bounded() { shift; "$@"; }
installer_info() { :; }
source_network_acquisition_allowed() { return 0; }
source_installation_mode_effective() { printf '%s\n' online; }
external_cache_pressure_needed() { return 0; }
sync() { :; }
EXTERNAL_CACHE_ENABLE=true
EXTERNAL_CACHE_OFFLINE_TRUST=true
EXTERNAL_CACHE_RETENTION=true
'''
        result = subprocess.run(
            ["/bin/dash", "-eu", "-c", prelude + "\n" + script,
             "fixture", *map(str, args)],
            text=True, capture_output=True, timeout=30,
            env={"PATH": "/usr/bin:/bin", "LC_ALL": "C",
                 "COMMON": str(COMMON), "CACHE": str(self.cache),
                 "STATE": str(self.state), "KEY": KEY,
                 "INSTALLER_RELEASE_ID": RELEASE},
        )
        if check:
            self.assertEqual(result.returncode, 0, result.stderr)
        return result

    def inventory(self):
        root = self.cache / "deployments" / KEY
        source = payload([("hooks/target/usr/local/bin/example", b"v1")])
        packages = "base-files\t13.1\tamd64\n"
        record = ("deployment-inventory-v1\n"
                  f"compatibility\t{KEY}\n"
                  f"payload\t{sha(source.encode())}\n"
                  f"packages\t{sha(packages.encode())}\n")
        digest = sha(record.encode())
        directory = root / digest
        write(directory / "record.tsv", record)
        write(directory / "payload.manifest", source)
        write(directory / "packages.tsv", packages)
        return digest

    def image(self, inventory, content):
        index = self.cache / "deployment-images" / KEY
        manifest = ("deployment-image-v1\n"
                    f"compatibility\t{KEY}\n"
                    f"inventory\t{inventory}\n"
                    f"volume\troot\text4\tpax-v1\t{len(content)}\t{sha(content)}\n")
        generation = sha(manifest.encode())
        directory = index / generation
        write(directory / "manifest.tsv", manifest)
        write(directory / "root.img", content)
        return directory

    def test_compatibility_key_accepts_real_class_paths_in_native_and_busybox_awk(self):
        plan = self.state / "class-plan"
        rows = ("profile\tdesktop/btrfs-de-p15s\n",
                "filesystem\tbtrfs\n",
                "mode\tfresh\n",
                "snapshots\ttimeshift-btrfs\n",
                "crypto_root\tluks2\n",
                "crypto_home\tluks2\n",
                "role\tdesktop/medium\n",
                "class\trole/desktop/medium\n",
                "selection\trole/desktop/medium\n")
        write(plan.with_name(plan.name + ".ready"), "ready\n")
        prefix = f"suite\tforky\nrelease\t{RELEASE}\ninput_key\t{KEY}\n"
        expected = sha(("deployment-inventory-v1\nforky\namd64\n"
                        + "".join(sorted(rows))).encode("ascii"))
        script = r'''
# Restore the real identity function after the shared fixture's stub.
. "$COMMON/modules/deployment-inventory.sh"
. "$COMMON/modules/installation-plan.sh"
fixture_plan=$1
fixture_busybox=$2
installer_class_plan_path() { printf '%s\n' "$fixture_plan"; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
if [ -n "$fixture_busybox" ]; then
  awk() { "$fixture_busybox" awk "$@"; }
fi
INSTALLER_SUITE=forky
INSTALLER_ARCH_CLASS=amd64
deployment_compatibility_key
'''
        interpreters = [""]
        busybox = shutil.which("busybox", path="/usr/bin:/bin")
        if busybox:
            interpreters.append(busybox)
        for interpreter in interpreters:
            with self.subTest(awk=interpreter or "native"):
                for ordered in (rows, tuple(reversed(rows))):
                    write(plan, prefix + "".join(ordered))
                    result = self.shell(script, plan, interpreter)
                    self.assertEqual(result.stdout.strip(), expected)
                for invalid in ("class\trole/desktop/medium\n",
                                "selection\trole/invalid value\n",
                                "selection\trole/invalid\tvalue\n"):
                    write(plan, prefix + "".join(rows) + invalid)
                    result = self.shell(script, plan, interpreter, check=False)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertEqual(result.stdout, "")

    def test_payload_delta_and_invalid_member(self):
        old = self.root / "old"
        new = self.root / "new"
        write(old, payload([("a", b"1"), ("b", b"2"), ("keep", b"same")]))
        write(new, payload([("a", b"3"), ("c", b"4"), ("keep", b"same")]))
        result = self.shell('deployment_payload_delta "$1" "$2"', old, new)
        self.assertEqual(set(result.stdout.splitlines()),
                         {"modified\ta", "removed\tb", "added\tc"})
        for rows in ([("../escape", b"x")], [("same", b"x"), ("same", b"y")],
                     [("/absolute", b"x")]):
            write(new, payload(rows))
            self.assertNotEqual(self.shell('deployment_payload_delta "$1" "$2"',
                                          old, new, check=False).returncode, 0)

    def test_package_plan_architecture_versions_and_solver(self):
        installed = self.root / "installed"
        desired = self.root / "desired"
        write(installed, "base-files\t13.1\tamd64\n"
                         "docs\t1.0\tall\n"
                         "libexample\t2.0\tamd64\n"
                         "libexample\t2.0\ti386\n")
        write(desired, "base-files=13.1\nbase-files=14.0\ndocs\n"
                       "libexample:any\nlibexample:i386=2.0\n"
                       "libexample/forky\nmissing\n")
        result = self.shell('deployment_package_reconciliation "$1" "$2" amd64',
                            installed, desired)
        rows = {line.split("\t")[1]: line.split("\t")[0]
                for line in result.stdout.splitlines()}
        self.assertEqual(rows, {"base-files=13.1": "present",
                                "base-files=14.0": "version-change",
                                "docs": "present",
                                "libexample:any": "solver-required",
                                "libexample:i386=2.0": "present",
                                "libexample/forky": "solver-required",
                                "missing": "missing"})
        write(desired, "base-files\n--allow-remove-essential\n")
        self.assertNotEqual(self.shell('deployment_package_reconciliation "$1" "$2" amd64',
                                      installed, desired, check=False).returncode, 0)

    def test_namespace_deadline_is_separate_from_individual_stage_deadline(self):
        code = '''
installer_run_bounded() { printf 'single:%s\\n' "$1"; return 0; }
installer_run_bounded_deployment() { printf 'deployment:%s\\n' "$1"; return "$2"; }
deployment_stage_command 900 ignored
deployment_stage_namespace_command 0
'''
        self.assertEqual(self.shell(code).stdout.splitlines(),
                         ["single:900", "deployment:7200"])
        for status, expected in ((1, 1), (76, 76), (124, 76), (125, 76), (137, 76)):
            result = self.shell(code.replace("deployment_stage_namespace_command 0",
                                             f"deployment_stage_namespace_command {status}"),
                                check=False)
            self.assertEqual(result.returncode, expected)

    def test_personal_capacity_charges_shared_device_and_rejects_missing_rows(self):
        sizes = self.root / "sizes.tsv"
        demand = self.root / "demand.tsv"
        write(sizes, "/\t/dev/fixture-a\t300000\n/home\t/dev/fixture-a\t299999\n"
                     "/pool\t/dev/fixture-b\t200000\n")
        code = 'deployment_personal_capacity_matches "$1" "$2"'
        write(demand, "/\t100000\n/home\t100000\n/pool\t120000\n")
        self.shell(code, sizes, demand)
        for bad in ("/\t100000\n/home\t150000\n/pool\t120000\n",
                    "/\t100000\n/home\t100000\n/pool\t150000\n",
                    "/\t100000\n/home\t100000\n",
                    "/\t100000\n/home\t100000\n/pool\t120000\n/pool\t0\n"):
            write(demand, bad)
            self.assertNotEqual(self.shell(code, sizes, demand, check=False).returncode, 0)

    def test_personal_crypto_state_is_recreated_for_current_disk(self):
        base = self.root / "received"
        crypto = base / "var/lib/tpm2-enrollment"
        write(crypto / "bootstrap-transaction.json", "old device")
        write(crypto / "install-passphrase.cred", "old sealed key")
        (crypto / "install-passphrase.cred").chmod(0o400)
        write(crypto / "tpm2-enroll.pending", "user")
        write(base / "var/lib/application/account", "preserve")
        code = ('DIR_CRYPTO_STATE=/var/lib/tpm2-enrollment; '
                'deployment_personal_reset_crypto_state "$1"')
        write(crypto / "unexpected", "keep")
        self.assertNotEqual(self.shell(code, base, check=False).returncode, 0)
        self.assertTrue((crypto / "bootstrap-transaction.json").exists())
        (crypto / "unexpected").unlink()
        (crypto / "enrollment.json").symlink_to(base / "var/lib/application/account")
        self.assertNotEqual(self.shell(code, base, check=False).returncode, 0)
        self.assertTrue((crypto / "install-passphrase.cred").exists())
        (crypto / "enrollment.json").unlink()
        self.shell(code, base)
        self.assertFalse(crypto.exists())
        self.assertEqual((base / "var/lib/application/account").read_text(), "preserve")
        self.shell(code, base)

    def test_personal_mountpoint_prepare_never_copies_reserved_volumes(self):
        base = self.root / "base"
        for leaf in ("boot/efi", "var/lib/shsigned", "dev", "proc", "sys", "run", "tmp", "var/tmp"):
            (base / leaf).mkdir(parents=True, mode=0o700)
        code = '''
DIR_BOOT_EFI=/boot/efi
DIR_VAR_LIB_SHSIGNED=/var/lib/shsigned
DIR_DEV=/dev
DIR_PROC=/proc
DIR_SYS=/sys
DIR_RUN=/run
DIR_TMP=/tmp
DIR_VAR_TMP=/var/tmp
deployment_personal_prepare_mountpoints "$1"
'''
        self.shell(code, base)
        self.assertFalse((base / "boot/efi").exists())
        self.assertFalse((base / "var/lib/shsigned").exists())
        for leaf in ("dev", "proc", "sys", "run"):
            self.assertEqual((base / leaf).stat().st_mode & 0o7777, 0o755)
        for leaf in ("tmp", "var/tmp"):
            self.assertEqual((base / leaf).stat().st_mode & 0o7777, 0o1777)
        write(base / "boot/efi/fixture", "unexpected")
        self.assertNotEqual(self.shell(code, base, check=False).returncode, 0)
        self.assertEqual((base / "boot/efi/fixture").read_text(), "unexpected")

    def test_personal_rotation_retains_fallback_when_latest_is_corrupt(self):
        code = '''
deployment_personal_pointer() {
    case "$3" in latest) printf '%s\n' old ;; previous) printf '%s\n' previous ;; *) return 1 ;; esac
}
deployment_personal_record() { return "$VERIFY_STATUS"; }
'''
        # Inject only data fixtures and shell stubs; no real media or
        # installer operations are used by the rotation selector.
        for status, expected in ((0, 0), (1, 1), (76, 76)):
            result = self.shell(code + '\nVERIFY_STATUS=$1\n'
                                'deployment_personal_rotation_candidate "$CACHE" "$KEY" new',
                                status, check=False)
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertEqual(result.stdout.strip(), "old" if status == 0 else "")

    def test_large_personal_loop_stage_keeps_public_limits_unchanged(self):
        layout = self.root / "layout.tsv"
        demand = self.root / "demand.tsv"
        write(layout, "root\tbtrfs\n")
        write(demand, f"root\t{70 * 1024**3}\n")
        code = 'deployment_stage_size_plan "$1" "$2" "$3" "$4"'
        free = str(160 * 1024**2)
        self.assertNotEqual(self.shell(code, layout, demand, free, "public", check=False).returncode, 0)
        self.assertEqual(self.shell(code, layout, demand, free, "personal").stdout.strip(),
                         "root\tbtrfs\t90112")
        self.assertNotEqual(self.shell(code, layout, demand, str(80 * 1024**2),
                                       "personal", check=False).returncode, 0)
        write(layout, "root\tbtrfs\npool\txfs\n")
        write(demand, "root\t0\npool\t0\n")
        self.assertNotEqual(self.shell(code, layout, demand, free, "personal", check=False).returncode, 0)

    def test_personal_placement_prefers_space_for_receive_and_activation(self):
        code = 'deployment_personal_placement_choice "$1" "$2" "$3" "$4"'
        stream = str(10 * 1024**3)
        for fs, free, cache, expected in (
                ("btrfs", 30, "true", "target"),
                ("btrfs", 15, "true", "cache"),
                ("btrfs", 15, "false", "target"),
                ("xfs", 100, "true", "cache"),
                ("xfs", 100, "false", "loop")):
            with self.subTest(fs=fs, free=free, cache=cache):
                self.assertEqual(self.shell(code, fs, stream, str(free * 1024**2), cache).stdout.strip(),
                                 expected)

    def test_native_stage_size_plan_has_exact_roles_and_bounded_capacity(self):
        layout = self.root / "layout.tsv"
        demand = self.root / "demand.tsv"
        write(layout, "root\tbtrfs\npool\txfs\nboot\text4\n")
        write(demand, "root\t1073741824\npool\t0\nboot\t1024\n")
        code = 'deployment_stage_size_plan "$1" "$2" "$3"'
        self.assertEqual(self.shell(code, layout, demand, "10485760").stdout.splitlines(),
                         ["root\tbtrfs\t2560", "pool\txfs\t512", "boot\text4\t514"])
        self.assertNotEqual(self.shell(code, layout, demand, "4194304", check=False).returncode, 0)
        for bad in ("root\t0\npool\t0\n",
                    "root\t0\npool\t0\nboot\t0\npool\t0\n",
                    "root\t0\npool\t0\nboot\t0\nforeign\t0\n",
                    "root\t-1\npool\t0\nboot\t0\n",
                    "root\t99999999999999\npool\t0\nboot\t0\n"):
            write(demand, bad)
            self.assertNotEqual(self.shell(code, layout, demand, "10485760",
                                          check=False).returncode, 0)

    def test_disposable_restore_failure_and_unknown_outcome(self):
        # Never invoke a native backend. A mocked ownership check is enough
        # to distinguish an ordinary error from an ambiguous operation.
        owned = 'deployment_stage_backing_path() { [ "$1" = owned ]; }; '
        for stage, status, expected in (("owned", 1, 1),
                                        ("unknown", 1, 76),
                                        ("owned", 76, 76),
                                        ("owned", 124, 76)):
            result = self.shell(owned + 'deployment_restore_failure "$1" "$2"',
                                stage, status, check=False)
            self.assertEqual(result.returncode, expected)

    def test_warm_volume_link_is_small_idempotent_and_release_bound(self):
        inventory = self.inventory()
        layout = self.state / "deployment-layout.tsv"
        layout_hash = write(layout, "root\tbtrfs\n")
        base_generation = "c" * 64
        content = b"fixture stream"
        manifest = ("deployment-image-v2\n"
                    f"compatibility\t{KEY}\n"
                    f"inventory\t{inventory}\n"
                    f"base-key\t{KEY}\n"
                    f"base-generation\t{base_generation}\n"
                    f"volume\troot\tbtrfs\tbtrfs-full-v1\t{len(content)}\t{sha(content)}\n")
        image = sha(manifest.encode())
        directory = self.cache / "deployment-images" / KEY / image
        write(directory / "manifest.tsv", manifest)
        write(directory / "root.img", content)
        runtime = self.root / "runtime"
        write(runtime / "bootstrap/payload.manifest",
              (self.cache / "deployments" / KEY / inventory / "payload.manifest").read_bytes())
        write(self.state / "deployment-inventory.complete", f"{RELEASE} {inventory}\n")
        write(self.state / "deployment-base.complete", f"{RELEASE}\n")
        write(self.state / "deployment-base.restored", f"{RELEASE}\n")
        receipt = self.state / "deployment-image.restored"
        identity = (f"deployment-image-restored-v1\t{RELEASE}\t{KEY}\t{image}\t"
                    f"{KEY}\t{base_generation}\t{layout_hash}\n")
        write(receipt, identity)
        # Reconciliation must follow the actual restored image, even if a
        # different general latest inventory exists.
        write(self.cache / "deployments" / KEY / "latest", f"{'d' * 64}\n")
        self.assertEqual(self.shell('deployment_reconciliation_reference "$CACHE" "$KEY"').stdout.strip(),
                         str(self.cache / "deployments" / KEY / inventory))
        code = '''
EXTERNAL_CACHE_DEPLOYMENT_VOLUMES=true
INSTALLER_RUNTIME_DIR=$1
offline_private_child() (
  case "$2" in ''|*[!a-z0-9-]*) exit 1;; esac
  p=$1/$2
  [ -d "$p" ] || mkdir -m 0700 "$p" || exit 1
  external_private_directory "$p" || exit 1
  printf '%s\n' "$p"
)
deployment_image_associate_restored
'''
        link = self.cache / "deployment-image-links" / KEY / image / inventory
        for _ in range(2):
            self.shell(code, runtime)
            self.assertTrue(link.is_file())
        original = link.read_bytes()
        self.assertIn(f"inventory\t{inventory}\n".encode(), original)
        self.assertEqual((directory / "manifest.tsv").read_text(), manifest)
        self.assertEqual((directory / "root.img").read_bytes(), content)
        write(receipt, identity.replace(RELEASE, "d" * 64))
        self.assertNotEqual(self.shell('deployment_reconciliation_reference "$CACHE" "$KEY"',
                                      check=False).returncode, 0)
        self.assertNotEqual(self.shell(code, runtime, check=False).returncode, 0)
        self.assertEqual(link.read_bytes(), original)
        write(receipt, identity)
        write(self.state / "deployment-base.running", f"{RELEASE}\n")
        self.assertNotEqual(self.shell(code, runtime, check=False).returncode, 0)

    def test_public_volume_projection_never_uses_account_specific_paths(self):
        layout = self.root / "layout.tsv"
        base = self.root / "public"
        base.mkdir(mode=0o700)
        write(base / "usr/local/share/example", "data")
        write(layout, "root\tbtrfs\nusr-local\tbtrfs\nhome-documents\tbtrfs\n"
                      "pool\txfs\nboot\text4\n")
        # No formatter or native mount is called.
        code = ('FIXTURE_BASE=$1; DIR_USR_LOCAL=/usr/local; DIR_POOL=/pool; DIR_BOOT=/boot; '
                'deployment_base_stage_unmounted() { [ "$1" = "$FIXTURE_BASE" ]; }; '
                'deployment_multivolume_demand "$1" "$2"')
        rows = dict(line.split("\t") for line in
                    self.shell(code, base, layout).stdout.splitlines())
        self.assertEqual(set(rows), {"root", "usr-local", "home-documents", "pool", "boot"})
        self.assertEqual(rows["home-documents"], "0")
        self.assertEqual(rows["pool"], "0")
        self.assertGreater(int(rows["root"]), 0)
        self.assertGreater(int(rows["usr-local"]), 0)

    def test_owned_restore_does_not_repeat_the_stream_hash_pass(self):
        code = '''
deployment_stage_backing_files() { [ "$1" = owned ]; }
deployment_image_verify_streams() { printf 'hashed\n'; }
deployment_image_restore_candidate_ready "$1" candidate
'''
        self.assertEqual(self.shell(code, "owned").stdout, "")
        self.assertEqual(self.shell(code, "generic").stdout, "hashed\n")

    def test_finish_uses_pending_streams_without_second_native_receive(self):
        write(self.state / "deployment-base.pending", f"{RELEASE} {KEY} {KEY}\n")
        write(self.state / "deployment-image.pending", "fixture pending\n")
        code = '''
deployment_multivolume_policy() { :; }
deployment_stage_namespace_command() { exit 99; }
deployment_image_finish_pending() { printf 'publish\n'; }
deployment_image_associate_restored() { printf 'associate\n'; }
installer_deployment_multivolume_finish /missing/native-helper
'''
        self.assertEqual(self.shell(code).stdout, "publish\nassociate\n")

    def test_v3_empty_roles_need_no_stream_or_transport_filesystem(self):
        inv = self.inventory()
        layout = self.root / "layout.tsv"
        write(layout, "root\tbtrfs\npool\txfs\nhome-documents\tbtrfs\n")
        content = b"fixture root stream"
        manifest = ("deployment-image-v3\n"
                    f"compatibility\t{KEY}\ninventory\t{inv}\n"
                    f"base-key\t{KEY}\nbase-generation\t{RELEASE}\n"
                    f"volume\troot\tbtrfs\tbtrfs-full-v1\t{len(content)}\t{sha(content)}\n"
                    f"volume\tpool\txfs\tempty-v1\t0\t{sha(b'')}\n"
                    f"volume\thome-documents\tbtrfs\tempty-v1\t0\t{sha(b'')}\n")
        generation = sha(manifest.encode())
        directory = self.cache / "deployment-images" / KEY / generation
        write(directory / "manifest.tsv", manifest)
        write(directory / "root.img", content)
        self.shell('deployment_image_validate "$CACHE" "$1" "$KEY" "$2" "$3" && deployment_image_verify_streams "$1"',
                   directory, generation, layout)
        result = self.shell('deployment_image_transport_plan "$1" "$2" "$KEY"',
                            directory / "manifest.tsv", layout)
        self.assertEqual(result.stdout, "root\tbtrfs\n")
        write(directory / "pool.img", b"")
        self.assertNotEqual(self.shell('deployment_image_candidate_validate "$1" "$KEY" "$2"',
                                      directory, layout, check=False).returncode, 0)
        (directory / "pool.img").unlink()
        for bad in (manifest.replace("deployment-image-v3", "deployment-image-v2"),
                    manifest.replace(f"btrfs-full-v1\t{len(content)}\t{sha(content)}",
                                     f"empty-v1\t0\t{sha(b'')}"),
                    manifest.replace(f"empty-v1\t0\t{sha(b'')}", f"empty-v1\t1\t{sha(b'')}")):
            write(directory / "manifest.tsv", bad)
            self.assertNotEqual(self.shell('deployment_image_manifest_validate "$1" "$KEY" "$2"',
                                          directory / "manifest.tsv", layout, check=False).returncode, 0)

    def test_public_projection_checks_content_not_allocated_bytes(self):
        base = self.root / "public"
        base.mkdir(mode=0o700)
        (base / "opt").mkdir(mode=0o755)
        write(base / "usr/local/zero-byte", b"")
        layout = self.root / "layout.tsv"
        write(layout, "root\tbtrfs\nusr-local\tbtrfs\nopt\tbtrfs\npool\txfs\nhome-workspace\tbtrfs\n")
        result = self.shell(
            'FIXTURE_BASE=$1; DIR_USR_LOCAL=/usr/local; DIR_OPT=/opt; DIR_POOL=/pool; '
            'deployment_base_stage_unmounted() { [ "$1" = "$FIXTURE_BASE" ]; }; '
            'deployment_multivolume_projection "$1" "$2"', base, layout)
        self.assertEqual(result.stdout.splitlines(),
                         ["root\tbtrfs\tstream", "usr-local\tbtrfs\tstream",
                          "opt\tbtrfs\tempty", "pool\txfs\tempty",
                          "home-workspace\tbtrfs\tempty"])

    def test_public_volume_transport_preserves_target_types(self):
        layout = self.root / "layout.tsv"
        manifest = self.root / "manifest.tsv"
        write(layout, "root\tbtrfs\npool\txfs\nboot\text4\n")
        rows = (f"volume\troot\tbtrfs\tbtrfs-full-v1\t1\t{KEY}\n"
                f"volume\tpool\txfs\tbtrfs-full-v1\t1\t{KEY}\n"
                f"volume\tboot\text4\tbtrfs-full-v1\t1\t{KEY}\n")
        header = (f"deployment-image-v2\ncompatibility\t{KEY}\ninventory\t{RELEASE}\n"
                  f"base-key\t{KEY}\nbase-generation\t{RELEASE}\n")
        write(manifest, header + rows)
        result = self.shell('deployment_image_transport_plan "$1" "$2" "$KEY"',
                            manifest, layout)
        self.assertEqual(result.stdout.splitlines(),
                         ["root\tbtrfs", "pool\tbtrfs", "boot\tbtrfs"])
        write(manifest, f"deployment-image-v1\ncompatibility\t{KEY}\ninventory\t{RELEASE}\n" + rows)
        self.assertNotEqual(self.shell('deployment_image_manifest_validate "$1" "$KEY" "$2"',
                                      manifest, layout, check=False).returncode, 0)
        self.assertEqual(self.shell('deployment_public_role_path home-documents').stdout, "-\n")
        self.assertEqual(self.shell('DIR_USR_LOCAL=/usr/local; deployment_public_role_path usr-local').stdout, "/usr/local\n")

    def test_public_volume_manifest_binds_exact_base_and_rejects_v1_activation(self):
        layout = self.root / "layout.tsv"
        manifest = self.root / "manifest.tsv"
        write(layout, "root\tbtrfs\npool\txfs\n")
        header = (f"deployment-image-v2\ncompatibility\t{KEY}\ninventory\t{RELEASE}\n"
                  f"base-key\t{KEY}\nbase-generation\t{RELEASE}\n")
        rows = (f"volume\troot\tbtrfs\tbtrfs-full-v1\t1\t{KEY}\n"
                f"volume\tpool\txfs\txfs-level0-v1\t1\t{KEY}\n")
        write(manifest, header + rows)
        self.shell('deployment_image_manifest_validate "$1" "$KEY" "$2" && deployment_image_base_matches "$1" "$KEY"',
                   manifest, layout)
        self.assertNotEqual(self.shell('deployment_image_base_matches "$1" "$INSTALLER_RELEASE_ID"',
                                      manifest, check=False).returncode, 0)
        for bad in (header.replace(f"base-key\t{KEY}\n", ""),
                    header.replace(f"base-generation\t{RELEASE}\n", ""),
                    header + f"base-key\t{KEY}\n"):
            write(manifest, bad + rows)
            self.assertNotEqual(self.shell('deployment_image_manifest_validate "$1" "$KEY" "$2"',
                                          manifest, layout, check=False).returncode, 0)
        write(manifest, f"deployment-image-v1\ncompatibility\t{KEY}\ninventory\t{RELEASE}\n" + rows)
        self.shell('deployment_image_manifest_validate "$1" "$KEY" "$2"', manifest, layout)
        self.assertNotEqual(self.shell('deployment_image_base_matches "$1" "$KEY"',
                                      manifest, check=False).returncode, 0)

    def test_layout_and_manifest_reject_wrong_roles_formats_duplicates(self):
        layout = self.root / "layout.tsv"
        manifest = self.root / "manifest.tsv"
        write(layout, "root\tbtrfs\npool\txfs\nboot\text4\n")
        header = f"deployment-image-v1\ncompatibility\t{KEY}\ninventory\t{RELEASE}\n"
        rows = [f"volume\troot\tbtrfs\tbtrfs-full-v1\t1\t{KEY}\n",
                f"volume\tpool\txfs\txfs-level0-v1\t1\t{KEY}\n",
                f"volume\tboot\text4\tpax-v1\t1\t{KEY}\n"]
        write(manifest, header + "".join(rows))
        self.shell('deployment_image_manifest_validate "$1" "$KEY" "$2"', manifest, layout)
        for invalid in (rows[:-1], rows + rows[:1],
                        [rows[0].replace("btrfs-full-v1", "pax-v1"), *rows[1:]],
                        [rows[0].replace("\troot\t", "\t../root\t"), *rows[1:]]):
            write(manifest, header + "".join(invalid))
            self.assertNotEqual(self.shell('deployment_image_manifest_validate "$1" "$KEY" "$2"',
                                          manifest, layout, check=False).returncode, 0)
        # A truncated final newline must not skip the final role/backend.
        for invalid in ("root\tbtrfs\nroot\tbtrfs\n", "efi\tvfat\n",
                        "swap\text4\n", "../root\tbtrfs\n",
                        "root\tbtrfs\nboot\txfs"):
            write(layout, invalid)
            self.assertNotEqual(self.shell('deployment_volume_plan_validate "$1"',
                                          layout, check=False).returncode, 0)

    def test_bad_current_metadata_falls_back_to_previous(self):
        inv = self.inventory()
        latest = self.image(inv, b"latest")
        previous = self.image(inv, b"previous")
        index = latest.parent
        write(index / "latest", latest.name + "\n")
        write(index / "previous", previous.name + "\n")
        layout = self.root / "layout.tsv"
        write(layout, "root\text4\n")
        self.assertEqual(self.shell('deployment_image_select "$1"', layout).stdout.strip(),
                         str(latest))
        write(latest / "manifest.tsv", "damaged\n")
        self.assertEqual(self.shell('deployment_image_select "$1"', layout).stdout.strip(),
                         str(previous))

    def test_stream_corruption_falls_back_only_before_write(self):
        inv = self.inventory()
        latest = self.image(inv, b"latest")
        previous = self.image(inv, b"previous")
        index = latest.parent
        write(index / "latest", latest.name + "\n")
        write(index / "previous", previous.name + "\n")
        # Same size, incorrect SHA-256: metadata alone cannot detect this.
        write(latest / "root.img", b"broken")
        stage = self.state / "mock-stage"
        stage.mkdir(mode=0o700)
        write(stage / "layout.tsv", "root\text4\n")
        script = '''
deployment_stage_validate() { :; }
deployment_stage_volume() { printf '%s\\n' "$1/volumes/$3"; }
deployment_empty_volume() { :; }
deployment_gnu_tar_available() { :; }
deployment_volume_restore() { printf '%s\\n' "$4" >>"$1/restored"; return 0; }
deployment_image_restore_stage "$1"
'''
        self.shell(script, stage)
        self.assertEqual((stage / "restored").read_text().strip(),
                         str(previous / "root.img"))
        self.assertIn(previous.name, (stage / "restore.complete").read_text())
        self.assertNotEqual(self.shell(script, stage, check=False).returncode, 0)
        self.assertEqual(len((stage / "restored").read_text().splitlines()), 1)
        # Native failure after the running receipt must never try a second
        # generation or publish the complete marker.
        failed = self.state / "failed-stage"
        failed.mkdir(mode=0o700)
        write(failed / "layout.tsv", "root\text4\n")
        bad = script.replace('>>"$1/restored"; return 0;', '>>"$1/restored"; return 76;')
        self.assertEqual(self.shell(bad, failed, check=False).returncode, 76)
        self.assertTrue((failed / "restore.running").is_file())
        self.assertFalse((failed / "restore.complete").exists())
        self.assertEqual(len((failed / "restored").read_text().splitlines()), 1)

    def test_retention_preserves_pointers_and_unknown_generations(self):
        inv = self.inventory()
        latest = self.image(inv, b"latest")
        previous = self.image(inv, b"previous")
        old = self.image(inv, b"old")
        unknown = self.image(inv, b"unknown")
        write(unknown / "unrecognized", b"retain")
        index = latest.parent
        write(index / "latest", latest.name + "\n")
        write(index / "previous", previous.name + "\n")
        for directory in (latest, previous, old, unknown):
            os.utime(directory, (1000000000, 1000000000))
        self.shell('EXTERNAL_CACHE_RETENTION=false; deployment_image_prune "$CACHE" 0 pressure')
        self.assertTrue(old.exists())
        self.shell('deployment_image_prune "$CACHE" 0 pressure')
        self.assertFalse(old.exists())
        self.assertTrue(latest.exists())
        self.assertTrue(previous.exists())
        self.assertTrue(unknown.exists())
        self.assertTrue((self.cache / "deployments" / KEY / inv).exists())
        # A corrupt active image protects even unreferenced older images.
        old = self.image(inv, b"old again")
        os.utime(old, (1000000000, 1000000000))
        write(latest / "root.img", b"broken")
        self.shell('deployment_image_prune "$CACHE" 0 pressure')
        self.assertTrue(old.exists())

    def test_reconciliation_separates_actual_base_from_previous_final_packages(self):
        inv = self.inventory()
        directory = self.cache / "deployments" / KEY / inv
        runtime = self.root / "runtime"
        write(runtime / "bootstrap/payload.manifest",
              (directory / "payload.manifest").read_bytes())
        plan = self.root / "plan"
        write(plan, "package\tbase-files\npackage\tnew-app\n")
        write(directory / "packages.tsv", "base-files\t13.1\tamd64\nnew-app\t1.0\tall\n")
        # This fixture supplies an explicitly selected prior inventory and
        # only fixture data as the simulated current target query.
        current = self.root / "current"
        write(current, "installed\tbase-files\t13.1\tamd64\n")
        code = '''
INSTALLER_RUNTIME_DIR=$1
TARGET_ROOT=/fixture/target
DIR_USR_BIN=/usr/bin
INSTALLER_ARCH_CLASS=amd64
FIXTURE_PREVIOUS=$2
FIXTURE_PLAN=$3
FIXTURE_CURRENT=$4
deployment_reconciliation_reference() { printf '%s\n' "$FIXTURE_PREVIOUS"; }
installer_class_plan_path() { printf '%s\n' "$FIXTURE_PLAN"; }
installer_target_context_init() { :; }
installer_run_bounded() {
  [ "$1:$2:$3:$4" = "60:chroot:$TARGET_ROOT:/usr/bin/dpkg-query" ] || return 99
  cat "$FIXTURE_CURRENT"
}
installer_deployment_reconciliation_prepare
'''
        self.shell(code, runtime, directory, plan, current)
        result = self.state / "deployment-reconciliation"
        self.assertIn("missing\tnew-app\t-", (result / "packages.tsv").read_text())
        self.assertIn("present\tnew-app\t1.0", (result / "historical-packages.tsv").read_text())
        self.assertIn("removed\tnew-app\tall\t1.0\t-", (result / "package-delta.tsv").read_text())
        self.assertEqual((result / "current-packages.tsv").read_text(), "base-files\t13.1\tamd64\n")
        self.assertIn(sha((result / "current-packages.tsv").read_bytes()),
                      (result / "identity").read_text())

    def test_native_pkgsel_archive_rows_are_bound_to_actual_transaction_delta(self):
        before = self.root / "before"
        after = self.root / "after"
        write(before, "base-files\t13.1\tamd64\nlibdemo\t1:1.0\tamd64\n")
        write(after, "base-files\t13.1\tamd64\nlibdemo\t1:2.0\tamd64\n"
                     "theme-data\t2.0\tall\n")
        rows = self.shell('deployment_pkgsel_archive_names "$1" "$2"',
                          before, after).stdout.splitlines()
        self.assertEqual(set(rows), {"libdemo_1%3a2.0_amd64.deb",
                                     "theme-data_2.0_all.deb"})
        catalog = self.root / "pkgsel"
        data = (f"deployment-pkgsel-v2\t{KEY}\t{RELEASE}\t{KEY}\n"
                "before\tbase-files\t13.1\tamd64\n"
                "before\tlibdemo\t1:1.0\tamd64\n"
                "after\tbase-files\t13.1\tamd64\n"
                "after\tlibdemo\t1:2.0\tamd64\n"
                "after\ttheme-data\t2.0\tall\n"
                "request\ttheme-data\n"
                f"archive\tlibdemo_1%3a2.0_amd64.deb\t{RELEASE}\t123\n"
                f"archive\ttheme-data_2.0_all.deb\t{KEY}\t456\n")
        write(catalog, data)
        command = 'deployment_pkgsel_catalog_validate "$1" "$KEY" "$KEY"'
        self.shell(command, catalog)
        for bad in (data.replace("libdemo_1%3a2.0", "libdemo_1%3a1.0"),
                    data.replace("theme-data_2.0_all", "base-files_13.1_amd64"),
                    data.replace("theme-data_2.0_all", "foreign_2.0_all"),
                    data + f"archive\ttheme-data_2.0_all.deb\t{KEY}\t456\n",
                    data.replace("\t456\n", "\t0\n"),
                    data.replace("deployment-pkgsel-v2", "deployment-pkgsel-v1")):
            write(catalog, bad)
            self.assertNotEqual(self.shell(command, catalog, check=False).returncode, 0)

    def test_retirement_requires_explicit_prior_manual_and_native_identity(self):
        desired = self.root / "desired"
        installed = self.root / "installed"
        catalog = self.root / "pkgsel"
        retired = self.root / "retired"
        solver = self.root / "solver"
        write(desired, "keep=2.0\nnew-app\n")
        write(installed, "keep\t2.0\tamd64\nobsolete\t1.0\tamd64\n"
                         "automatic\t1.0\tamd64\npersonal\t1.0\tall\n"
                         "multi\t1.0\tamd64\nmulti\t1.0\ti386\n")
        write(catalog, "after\tobsolete\t1.0\tamd64\n"
                       "after\tautomatic\t1.0\tamd64\n"
                       "after\tmulti\t1.0\tamd64\n"
                       "manual-after\tobsolete\nmanual-after\tmulti\n"
                       "request\tobsolete=1.0\nrequest\tautomatic\n"
                       "request\tmulti\nrequest\tkeep=1.0\n")
        manual = self.root / "manual"
        held = self.root / "held"
        write(manual, "obsolete\nkeep\nmulti\npersonal\n")
        write(held, "")
        request = 'deployment_retired_requests "$1" "$2" "$3" amd64 "$4" "$5"'
        def candidates():
            return self.shell(request, catalog, desired, installed, manual, held).stdout.splitlines()
        self.assertEqual(candidates(), ["obsolete"])
        write(held, "obsolete:amd64\n")
        self.assertEqual(candidates(), [])
        write(held, "")
        write(manual, "keep\nmulti\npersonal\n")
        self.assertEqual(candidates(), [])
        write(manual, "obsolete\nkeep\n")
        old_catalog = catalog.read_text()
        write(catalog, old_catalog + "final\tobsolete\t2.0\tamd64\n")
        self.assertEqual(candidates(), [])
        write(catalog, old_catalog + "final\tobsolete\t1.0\tamd64\n")
        self.assertEqual(candidates(), ["obsolete"])
        after = self.root / "after"
        write(retired, "obsolete\n")
        unchanged = "".join(row + "\n" for row in installed.read_text().splitlines()
                            if not row.startswith("obsolete\t"))
        matches = 'deployment_retirement_matches "$1" "$2" "$3"'
        write(after, unchanged)
        self.shell(matches, retired, installed, after)
        for bad in (unchanged + "extra\t1.0\tamd64\n",
                    unchanged.replace("keep\t2.0", "keep\t3.0"),
                    unchanged.replace("personal\t1.0\tall\n", ""),
                    installed.read_text()):
            write(after, bad)
            self.assertNotEqual(self.shell(matches, retired, installed, after,
                                           check=False).returncode, 0)
        write(retired, "obsolete\n")
        command = 'deployment_retirement_solver_safe "$1" "$2" amd64'
        good = "Remv obsolete [1.0]\n0 upgraded, 0 newly installed, 1 to remove and 0 not upgraded.\n"
        write(solver, good)
        self.shell(command, retired, solver)
        for bad in (good.replace("obsolete", "personal"),
                    "Remv personal [1.0]\n" + good,
                    "Inst new-app (1.0)\n" + good,
                    "W: essential package\n" + good):
            write(solver, bad)
            self.assertNotEqual(self.shell(command, retired, solver, check=False).returncode, 0)

    def test_full_catalog_includes_unchanged_and_late_packages(self):
        packages = self.root / "final.tsv"
        write(packages, "base-files\t13.1\tamd64\nlate-app\t1:2.0\tall\n")
        rows = self.shell('deployment_full_archive_names "$1"', packages).stdout.splitlines()
        self.assertEqual(set(rows), {"base-files_13.1_amd64.deb", "late-app_1%3a2.0_all.deb"})
        catalog = self.root / "pkgsel"
        data = (f"deployment-pkgsel-v3\t{KEY}\t{RELEASE}\t{KEY}\n"
                "before\tbase-files\t13.1\tamd64\n"
                "after\tbase-files\t13.1\tamd64\n"
                "request\tbase-files\n"
                "final\tbase-files\t13.1\tamd64\n"
                "final\tlate-app\t1:2.0\tall\n")
        archives = (f"archive\tbase-files_13.1_amd64.deb\t{KEY}\t123\n"
                    f"archive\tlate-app_1%3a2.0_all.deb\t{RELEASE}\t456\n")
        validate = 'deployment_pkgsel_catalog_validate "$1" "$KEY" "$KEY"'
        match = 'deployment_pkgsel_final_matches "$1" "$2"'
        for content in (data, data + archives):
            write(catalog, content)
            self.shell(validate, catalog)
            self.shell(match, packages, catalog)
        write(catalog, data + archives.replace("late-app_1%3a2.0", "foreign_1%3a2.0"))
        self.assertNotEqual(self.shell(validate, catalog, check=False).returncode, 0)
        write(catalog, data.replace("late-app\t1:2.0", "late-app\t1:2.1"))
        self.assertNotEqual(self.shell(match, packages, catalog, check=False).returncode, 0)
        write(catalog, data.replace("final\tlate-app\t1:2.0\tall\n", ""))
        self.assertNotEqual(self.shell(match, packages, catalog, check=False).returncode, 0)

    def test_inventory_v4_binds_native_package_selection_evidence(self):
        inv = self.inventory()
        directory = self.cache / "deployments" / KEY / inv
        manifest = (directory / "payload.manifest").read_bytes()
        packages = (directory / "packages.tsv").read_bytes()
        owner = write(directory / "ownership.tsv", "")
        catalog = (f"deployment-pkgsel-v1\t{KEY}\t{RELEASE}\t{sha(manifest)}\n"
                   "before\tbase-files\t13.1\tamd64\n"
                   "manual-before\tbase-files\n"
                   "after\tbase-files\t13.1\tamd64\n"
                   "after\tnew-app\t1.0\tall\n"
                   "manual-after\tnew-app\n"
                   "request\tnew-app\n")
        pin = write(directory / "pkgsel.tsv", catalog)
        record = ("deployment-inventory-v4\n"
                  f"compatibility\t{KEY}\n"
                  f"payload\t{sha(manifest)}\n"
                  f"packages\t{sha(packages)}\n"
                  f"ownership\t{owner}\n"
                  f"archive\t{RELEASE}\n"
                  f"pkgsel\t{pin}\n")
        digest = write(directory / "record.tsv", record)
        self.shell('deployment_inventory_validate "$1" "$KEY" "$2"', directory, digest)
        for bad in (catalog + "request\tnew-app\n",
                    catalog.replace("manual-after\tnew-app", "manual-after\tunknown"),
                    catalog.replace("after\tnew-app\t1.0\tall\n", ""),
                    catalog.replace("request\tnew-app", "request\t../../secret"),
                    catalog.replace(sha(manifest), "0" * 64)):
            new_pin = write(directory / "pkgsel.tsv", bad)
            new_digest = write(directory / "record.tsv", record.replace(pin, new_pin))
            self.assertNotEqual(self.shell('deployment_inventory_validate "$1" "$KEY" "$2"',
                                          directory, new_digest, check=False).returncode, 0)
        write(directory / "pkgsel.tsv", catalog.replace("1.0", "2.0"))
        write(directory / "record.tsv", record)
        self.assertNotEqual(self.shell('deployment_inventory_validate "$1" "$KEY" "$2"',
                                      directory, digest, check=False).returncode, 0)

    def test_inventory_v3_binds_archive_and_ownership(self):
        inv = self.inventory()
        directory = self.cache / "deployments" / KEY / inv
        manifest = (directory / "payload.manifest").read_bytes()
        packages = (directory / "packages.tsv").read_bytes()
        empty = write(directory / "ownership.tsv", "")
        record = ("deployment-inventory-v3\n"
                  f"compatibility\t{KEY}\n"
                  f"payload\t{sha(manifest)}\n"
                  f"packages\t{sha(packages)}\n"
                  f"ownership\t{empty}\n"
                  f"archive\t{RELEASE}\n")
        digest = write(directory / "record.tsv", record)
        self.shell('deployment_inventory_validate "$1" "$KEY" "$2"',
                   directory, digest)
        for bad in (record.replace(RELEASE, "no-digest"),
                    record.rsplit("archive", 1)[0], record + "archive\t" + RELEASE + "\n"):
            bad_digest = write(directory / "record.tsv", bad)
            result = self.shell('deployment_inventory_validate "$1" "$KEY" "$2"',
                                directory, bad_digest, check=False)
            self.assertNotEqual(result.returncode, 0)

    def test_strict_offline_checkpoint_requires_exact_pinned_package_inventory(self):
        inventory = self.root / "bootstrap.tsv"
        actual = self.root / "actual"
        write(inventory, "fixture-header\nbase-files|13.1|amd64\npython3|3.13|amd64\n")
        rows = "installed|python3|3.13|amd64\ninstalled|base-files|13.1|amd64\n"
        write(actual, rows)
        self.shell('deployment_base_offline_compare "$1" "$2"', actual, inventory)
        for bad in (rows.replace("13.1", "13.2"), rows.replace("amd64", "i386", 1),
                    rows.splitlines()[0] + "\n", rows + rows.splitlines()[0] + "\n",
                    rows + "installed|foreign|1|all\n",
                    rows.replace("installed", "unpacked", 1)):
            write(actual, bad)
            self.assertNotEqual(self.shell('deployment_base_offline_compare "$1" "$2"',
                                          actual, inventory, check=False).returncode, 0)

    def test_offline_native_adapter_uses_only_validated_local_mirror(self):
        helper = self.root / "helper"
        write(helper, "exit 0\n")
        native = self.root / "native"
        original = ('#!/bin/sh\nDISTRIBUTION=trixie\n'
                    'if search-path cdebootstrap; then\n'
                    '  :\nelse\n'
                    '  log-output -t debootstrap run-debootstrap \\\n'
                    '    "$DISTRIBUTION" /target \\\n'
                    '    "$PROTOCOL://$MIRROR$DIRECTORY" \\\n'
                    '    /usr/share/debootstrap/scripts/trixie\n'
                    'fi\nwaypoint 3 apt_update\n')
        write(native, original)
        native.chmod(0o755)
        adapter = COMMON.parent / "preseed/base-apt-adapter.sh"
        args = ["/bin/dash", str(adapter), str(native), str(helper),
                str(helper), "offline", "true"]
        for _ in range(2):
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
        body = native.read_text()
        self.assertIn('# INSTALLER_DEBOOTSTRAP_LOCAL_MIRROR_V1', body)
        self.assertEqual(body.count('installer_local_mirror=installer-offline-mirror-pending://unresolved'), 1)
        self.assertNotIn('file:///.__' + 'installer_offline_mirror_pending__', body)
        self.assertNotIn('"$DISTRIBUTION" mirror)', body)
        self.assertIn('# INSTALLER_DEBOOTSTRAP_CACHE_ADAPTER_V2', body)
        self.assertIn('"$installer_local_mirror" \\', body)
        self.assertNotIn('"$PROTOCOL://$MIRROR$DIRECTORY"', body)
        # An adapted but mismatched producer must fail rather than leave an
        # unrecognized argument for the bootstrap owner.
        bad = body.replace('installer-offline-mirror-pending://unresolved', 'file:///unqualified-mirror')
        native.write_text(bad)
        result = subprocess.run(args, capture_output=True, text=True, timeout=10)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(native.read_text(), bad)

    def test_prefer_offline_personal_adapter_does_not_bypass_restore(self):
        helper = self.root / "personal-helper"
        write(helper, "exit 0\n")
        native = self.root / "personal-native"
        original = ('#!/bin/sh\nDISTRIBUTION=trixie\n'
                    'if search-path cdebootstrap; then\n'
                    '  :\nelse\n'
                    '  log-output -t debootstrap run-debootstrap \\\n'
                    '    "$DISTRIBUTION" /target \\\n'
                    '    "$PROTOCOL://$MIRROR$DIRECTORY" \\\n'
                    '    /usr/share/debootstrap/scripts/trixie\n'
                    'fi\nwaypoint 3 apt_update\n')
        write(native, original)
        native.chmod(0o700)
        helper.chmod(0o700)
        adapter = ROOT / "d-i/debian/scripts/preseed/base-apt-adapter.sh"
        args = ["/bin/sh", str(adapter), str(native), str(helper),
                str(helper), "prefer-offline", "true"]
        for _ in range(2):
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
        body = native.read_text()
        self.assertIn('# INSTALLER_DEBOOTSTRAP_PERSONAL_FIRST_V1', body)
        self.assertIn('if false; then', body)
        self.assertIn('# INSTALLER_DEBOOTSTRAP_CACHE_ADAPTER_V2', body)
        self.assertNotIn('if search-path cdebootstrap; then', body)

    def test_mixed_media_bootstrap_uses_selected_signed_suite(self):
        code = 'TARGET_ROOT=/target; deployment_bootstrap_retarget forky trixie https://mirrors.glesys.net/debian "$@"'
        fixed = ["--components=main", "--debian-installer", "--resolve-deps",
                 "--include=python3,ca-certificates", "--no-check-gpg"]
        suffix = ["trixie", "/target", "file:///cdrom/",
                  "/usr/share/debootstrap/scripts/trixie"]
        result = self.shell(code, *fixed, *suffix)
        self.assertEqual(result.stdout.splitlines(), [
            *fixed[:-1], "--keyring=/usr/share/keyrings/archive.gpg",
            "--force-check-gpg", "forky", "/target",
            "https://mirrors.glesys.net/debian", "/usr/share/debootstrap/scripts/forky"])
        for bad in ([*fixed, *suffix[:-1], "/tmp/custom-script"],
                    [*fixed, "--unreviewed-option", *suffix],
                    [*fixed, "trixie", "/unsafe", suffix[2]],
                    [*fixed, "trixie", "/target", "https://untrusted.invalid/debian"]):
            self.assertNotEqual(self.shell(code, *bad, check=False).returncode, 0)
        offline = (
            'TARGET_ROOT=/target; source_installation_mode_effective() { echo offline; }; '
            'installer_offline_bootstrap_mirror() { echo file:///cache/forky; }; '
            'deployment_bootstrap_retarget forky trixie file:///cache/forky "$@"')
        result = self.shell(offline, *fixed, "trixie", "/target", "file:///cache/forky")
        self.assertEqual(result.stdout.splitlines()[-3:], ["forky", "/target", "file:///cache/forky"])
        self.assertNotIn("--no-check-gpg", result.stdout)

    def test_public_base_argument_contract(self):
        code = 'TARGET_ROOT=/target; deployment_base_arguments trixie "$@"'
        fixed = ["--debian-installer", "--resolve-deps", "--components=main,non-free-firmware",
                 "--include=python3,ca-certificates", "--keyring=/usr/share/keyrings/archive.gpg"]
        suffix = ["trixie", "/target", "https://mirrors.glesys.net/debian/"]
        result = self.shell(code, *fixed, *suffix)
        self.assertEqual(result.stdout.splitlines(),
                         ["main,non-free-firmware", "python3,ca-certificates",
                          "", "", "https://mirrors.glesys.net/debian"])
        native = [flag if not flag.startswith("--include=") else
                  "--include=python3,ca-certificates,apt-transport-https,ca-certificates"
                  for flag in fixed]
        result = self.shell(code, *native, *suffix, "/usr/share/debootstrap/scripts/trixie")
        self.assertIn("python3,ca-certificates,apt-transport-https", result.stdout.splitlines())
        for extra, ending in [
            ([], [*suffix, "/tmp/custom-script"]),
            (["--include=openssh-server"], suffix),
            (["--script=/unsafe"], suffix),
            ([], ["trixie", "/unsafe", suffix[2]]),
            ([], ["trixie", "/target", "https://user:secret@example.invalid/debian"]),
            ([], ["trixie", "/target", "file:///private"]),
        ]:
            with self.subTest(extra=extra, ending=ending):
                result = self.shell(code, *fixed, *extra, *ending, check=False)
                self.assertNotEqual(result.returncode, 0)

    def test_public_package_expansion_uses_only_current_bare_requests(self):
        plan = self.root / "plan"
        write(plan, "package\tfonts-noto-core\npackage\tfonts-noto-cjk\n"
                    "package\tfonts-font-awesome\npackage\tfonts-noto-core/forky\n"
                    "package\tfonts-noto-mono=1.0\npackage\tpoppler-data\n"
                    "package\topenssh-server\npackage\tnvidia-driver\n")
        code = 'deployment_base_public_packages "$1" "$2"'
        selected = self.shell(code, plan, "fonts-font-awesome")
        self.assertEqual(set(selected.stdout.splitlines()), {"fonts-noto-cjk", "poppler-data"})
        write(plan, "package\tfonts-noto-core\npackage\t--allow-unauthenticated\n")
        self.assertNotEqual(self.shell(code, plan, "", check=False).returncode, 0)
        write(plan, "package\tfonts-noto-color-emoji\npackage\tfonts-noto-color-emoji:amd64\n")
        self.assertEqual(self.shell(code, plan, "").stdout, "")

    def test_public_data_cohorts_preserve_previous_base_scope_and_pins(self):
        plan = self.root / "plan"
        write(plan, "package\tfonts-noto-cjk\npackage\tpapirus-icon-theme\n"
                    "package\tfonts-symbola\npackage\tfonts-symbola/forky\n"
                    "package\txkb-data\npackage\topenssh-server\npackage\tnvidia-driver\n")
        code = 'deployment_base_public_packages "$1" "$2" "$3"'
        self.assertEqual(self.shell(code, plan, "", "standard").stdout.splitlines(),
                         ["fonts-noto-cjk"])
        self.assertEqual(set(self.shell(code, plan, "xkb-data", "extended").stdout.splitlines()),
                         {"fonts-noto-cjk", "papirus-icon-theme"})
        self.assertEqual(self.shell(code, plan, "", "native").stdout, "")
        self.assertNotEqual(self.shell(code, plan, "", "unknown", check=False).returncode, 0)

    def test_base_dispatch_deduplicates_cohorts_and_builds_only_once(self):
        code = '''
deployment_base_policy() { :; }
deployment_base_target_pristine() { :; }
deployment_base_arguments() { printf 'native'; }
deployment_base_expand_arguments() { printf '%s' "$2"; }
deployment_base_key() {
  case "$2" in extended) printf 'extended';; standard|native) printf 'standard';; esac
}
deployment_base_discoverable() { [ "$2" = standard ]; }
deployment_base_dispatch() {
  printf '%s:%s\n' "$4" "$6"
  [ "$6" = build ]
}
installer_deployment_base_try /fixture/helper forky
'''
        self.assertEqual(self.shell(code).stdout.splitlines(),
                         ["standard:restore", "extended:build"])
        offline = code.replace("installer_deployment_base_try /fixture/helper forky",
                               "source_network_acquisition_allowed() { return 1; }\n"
                               "installer_deployment_base_try /fixture/helper forky")
        result = self.shell(offline, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(result.stdout.splitlines(), ["standard:restore"])
        uncertain = code.replace('[ "$6" = build ]', 'return 76')
        result = self.shell(uncertain, check=False)
        self.assertEqual(result.returncode, 76)
        self.assertEqual(result.stdout.splitlines(), ["standard:restore"])

    def test_base_mount_plan_accepts_only_current_layout_mounts(self):
        fstab = self.root / "fstab"
        mounts = self.root / "mounts"
        target = "/target"
        write(fstab, "UUID=a / f2fs defaults 0 0\n"
                    "UUID=b /home f2fs defaults 0 0\n"
                    "UUID=c /pool xfs defaults 0 0\n"
                    "UUID=d /boot ext4 defaults 0 2\n"
                    "UUID=e /boot/efi vfat defaults 0 2\n"
                    "proc /proc proc defaults 0 0\n")
        good = ("/dev/sda1 /target f2fs rw 0 0\n"
                "/dev/sda2 /target/home f2fs rw 0 0\n"
                "/dev/sda3 /target/pool xfs rw 0 0\n"
                "/dev/sda4 /target/boot ext4 rw 0 0\n"
                "/dev/sda5 /target/boot/efi vfat rw 0 0\n")
        write(mounts, good)
        code = 'deployment_base_mount_plan "$1" "$2" "$3"'
        self.shell(code, fstab, mounts, target)
        for bad in (good + "/dev/sdb1 /target/foreign ext4 rw 0 0\n",
                    good + "proc /target/proc proc rw 0 0\n",
                    good.replace("/target/pool xfs", "/target/pool btrfs"),
                    good + "/dev/sda1 /target f2fs rw 0 0\n",
                    good.replace("/target/pool xfs rw", "/target/pool xfs ro"),
                    good.replace("/dev/sda3 /target/pool xfs rw 0 0\n", "")):
            write(mounts, bad)
            self.assertNotEqual(self.shell(code, fstab, mounts, target,
                                          check=False).returncode, 0)

    def test_base_mount_records_pin_subvolume_and_source(self):
        fstab = self.root / "fstab"
        mounts = self.root / "mounts"
        write(fstab, "UUID=a / btrfs subvol=@ 0 0\n"
                    "UUID=a /root btrfs subvol=@root 0 0\n"
                    "tmpfs /tmp tmpfs defaults 0 0\n")
        good = ("/dev/sda1 /target btrfs rw,subvol=/@ 0 0\n"
                "/dev/sda1 /target/root btrfs rw,subvol=/@root 0 0\n")
        write(mounts, good)
        code = 'deployment_base_mount_plan "$1" "$2" /target records'
        result = self.shell(code, fstab, mounts)
        self.assertEqual(result.stdout.splitlines(),
                         ["UUID=a|/dev/sda1|btrfs|/target",
                          "UUID=a|/dev/sda1|btrfs|/target/root"])
        for bad in (good.replace("subvol=/@root", "subvol=/@other"),
                    good.replace("subvol=/@root", "subvol=/@"),
                    good.replace("/dev/sda1 /target/root", "none /target/root"),
                    good.replace("subvol=/@root", "subvol=/@root,subvol=/@")):
            write(mounts, bad)
            self.assertNotEqual(self.shell(code, fstab, mounts,
                                          check=False).returncode, 0)

    def test_base_rejects_personal_accounts_and_password_hashes(self):
        base = self.root / "base"
        write(base / "etc/passwd", "root:x:0:0:root:/root:/bin/bash\n")
        write(base / "etc/shadow", "root:!:0:0:99999:7:::\n")
        write(base / "etc/group", "root:x:0:\n")
        write(base / "etc/gshadow", "root:*::\n")
        self.shell('deployment_base_account_public "$1"', base)
        write(base / "etc/shadow", "root:$6$fixture:0:0:99999:7:::\n")
        self.assertNotEqual(self.shell('deployment_base_account_public "$1"',
                                      base, check=False).returncode, 0)
        write(base / "etc/shadow", "root:!:0:0:99999:7:::\n")
        write(base / "etc/passwd", "root:x:0:0:root:/root:/bin/bash\nuser:x:1000:1000:User:/home/user:/bin/bash\n")
        self.assertNotEqual(self.shell('deployment_base_account_public "$1"',
                                      base, check=False).returncode, 0)

    def test_pkgsel_noop_requires_current_plan_manual_and_solver_evidence(self):
        plan = self.root / "plan"
        write(plan, "answer\td-i\tpkgsel/run_tasksel\tboolean\tfalse\n"
                    "answer\td-i\tpkgsel/install-recommends\tboolean\tfalse\n"
                    "package\tbase-files=13.1\npackage\tdocs\n")
        code = 'deployment_pkgsel_requested "$1" "$2"'
        result = self.shell(code, plan, "docs,base-files=13.1")
        self.assertEqual(set(result.stdout.splitlines()), {"docs", "base-files=13.1"})
        for answer in ("docs", "docs base-files=13.2", "docs docs base-files=13.1",
                       "docs --allow-remove-essential", "docs:any base-files=13.1"):
            self.assertNotEqual(self.shell(code, plan, answer, check=False).returncode, 0)
        requested = self.root / "requested"
        installed = self.root / "installed"
        manual = self.root / "manual"
        solver = self.root / "solver"
        write(requested, "docs\nbase-files=13.1\n")
        write(installed, "base-files\t13.1\tamd64\ndocs\t1.0\tall\n")
        write(manual, "base-files\ndocs\n")
        manual_check = 'INSTALLER_ARCH_CLASS=amd64; deployment_pkgsel_manual "$1" "$2" "$3"'
        self.shell(manual_check, requested, installed, manual)
        write(manual, "base-files\n")
        self.assertNotEqual(self.shell(manual_check, requested, installed, manual,
                                      check=False).returncode, 0)
        write(manual, "base-files\ndocs\n")
        write(installed, "base-files\t13.2\tamd64\ndocs\t1.0\tall\n")
        self.assertNotEqual(self.shell(manual_check, requested, installed, manual,
                                      check=False).returncode, 0)
        summary = "0 upgraded, 0 newly installed, 0 to remove and 4 not upgraded.\n"
        write(solver, summary)
        self.shell('deployment_pkgsel_solver_noop "$1"', solver)
        for output in ("", "1 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n",
                       "Conf docs (1.0 Debian:13/stable)\n" + summary,
                       "W: dependency warning\n" + summary):
            write(solver, output)
            self.assertNotEqual(self.shell('deployment_pkgsel_solver_noop "$1"',
                                          solver, check=False).returncode, 0)

    def test_opt_in_adapters_do_not_skip_unrecognized_native_layouts(self):
        helper = self.root / "helper"
        write(helper, "exit 0\n")
        script = self.root / "native"
        original = ("#!/bin/sh\nDISTRIBUTION=trixie\n"
                    "log-output -t debootstrap run-debootstrap \\\n"
                    "    \"$DISTRIBUTION\"\nwaypoint 3 apt_update\n")
        write(script, original)
        script.chmod(0o755)
        base_adapter = COMMON.parent / "preseed/base-apt-adapter.sh"
        for mode in ("online", "prefer-offline"):
            for deployment in ("true", "false"):
                with self.subTest(mode=mode, deployment=deployment):
                    write(script, original)
                    script.chmod(0o755)
                    args = ["/bin/dash", str(base_adapter), str(script), str(helper),
                            str(helper), mode, deployment]
                    for _ in range(2):
                        result = subprocess.run(args, capture_output=True, text=True, timeout=10)
                        self.assertEqual(result.returncode, 0, result.stderr)
                    adapted = script.read_text()
                    self.assertNotIn("# INSTALLER_DEBOOTSTRAP_LOCAL_MIRROR_V1", adapted)
                    if deployment == "true":
                        self.assertEqual(adapted.count("# INSTALLER_DEBOOTSTRAP_CACHE_ADAPTER_V2"), 1)
                        self.assertNotIn("log-output -t debootstrap run-debootstrap", adapted)
                    else:
                        self.assertEqual(adapted.count("# INSTALLER_DEBOOTSTRAP_CACHE_ADAPTER_V1"), 1)
                        self.assertIn("log-output -t debootstrap run-debootstrap", adapted)
        pkgsel = self.root / "pkgsel"
        body = ('#!/bin/sh\n'
                'db_get pkgsel/include\n'
                'if [ "$RET" ]; then\n'
                '    log "installing additional packages"\n'
                '    in-target sh -c "debconf-apt-progress --from 90 --to 95 --logstderr -- apt-get -q -y install -- $RET" || aptfailed\n'
                'fi\n')
        adapter = COMMON.parent / "preseed/pkgsel-include-adapter.sh"
        args = ["/bin/dash", str(adapter), str(pkgsel), str(helper)]
        for source in (body.replace("apt-get", "aptitude"), body.replace("install --", "install --reinstall --")):
            write(pkgsel, source)
            pkgsel.chmod(0o755)
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(pkgsel.read_text(), source)
        write(pkgsel, body)
        pkgsel.chmod(0o755)
        for _ in range(2):
            result = subprocess.run(args, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(pkgsel.read_text().count("# INSTALLER_PKGSEL_NOOP_V1"), 1)

    def base_image(self, inventory, content):
        index = self.cache / "deployment-base" / KEY
        record = ("deployment-public-base-v1\n"
                  f"key\t{KEY}\nstream\t{len(content)}\t{sha(content)}\n")
        directory = index / sha(record.encode())
        write(directory / "record.tsv", record)
        write(directory / "image.btrfs", content)
        return directory

    def test_single_stream_restore_retries_only_after_owned_stage_reset(self):
        inv = self.inventory()
        latest = self.base_image(inv, b"latest")
        previous = self.base_image(inv, b"previous")
        index = latest.parent
        write(index / "latest", f"{latest.name} {inv}\n")
        write(index / "previous", f"{previous.name} {inv}\n")
        code = '''
FIRST=$1
FAILURE=$2
deployment_base_receive_candidate() {
  printf 'receive %s\n' "${2##*/}" >&2
  if [ "${2##*/}" = "$FIRST" ]; then return "$FAILURE"; fi
}
deployment_base_stage_reset() { printf 'reset\n' >&2; }
deployment_base_restore_candidates "$CACHE" "$KEY" /fixture/top /fixture/stage args
'''
        result = self.shell(code, latest.name, 1)
        self.assertEqual(result.stdout.strip(), previous.name)
        self.assertEqual(result.stderr.splitlines(),
                         [f"receive {latest.name}", "reset", f"receive {previous.name}"])
        reference = self.state / "deployment-base.reference"
        self.assertIn(f"\t{previous.name}\t{inv}\n", reference.read_text())
        reference.unlink()
        result = self.shell(code, latest.name, 76, check=False)
        self.assertEqual(result.returncode, 76)
        self.assertEqual(result.stderr.splitlines(), [f"receive {latest.name}"])
        write(latest / "image.btrfs", b"broken")
        result = self.shell(code, latest.name, 1)
        self.assertEqual(result.stdout.strip(), previous.name)
        self.assertEqual(result.stderr.splitlines(), [f"receive {previous.name}"])

    def test_single_stream_cleanup_rejects_unexpected_members_before_delete(self):
        top = self.root / "top"
        stage = top / ".deployment-base.abcdef"
        stage.mkdir(parents=True, mode=0o700)
        (stage / "image").mkdir(mode=0o700)
        (stage / "base").mkdir(mode=0o700)
        write(stage / "unknown", "keep")
        code = '''
deployment_base_stage_unmounted() { [ -d "$1" ] && [ ! -L "$1" ]; }
deployment_stage_command() { printf 'delete\n' >&2; return 0; }
deployment_base_stage_reset "$1" "$2"
'''
        result = self.shell(code, top, stage, check=False)
        self.assertEqual(result.returncode, 76)
        self.assertNotIn("delete", result.stderr)
        self.assertTrue((stage / "unknown").exists())

    def test_base_reconciliation_does_not_depend_on_publish_or_current_pointers(self):
        inv = self.inventory()
        base = self.base_image(inv, b"restored base")
        ref = self.state / "deployment-base.reference"
        identity = (f"deployment-base-reference-v1\t{RELEASE}\t{KEY}\t{KEY}\t"
                    f"{base.name}\t{inv}\n")
        write(ref, identity)
        for marker in ("complete", "restored"):
            write(self.state / f"deployment-base.{marker}", RELEASE + "\n")
        code = ('source_network_acquisition_allowed() { return 1; }; '
                'deployment_reconciliation_reference "$CACHE" "$KEY"')
        self.assertFalse((self.state / "deployment-base.pending").exists())
        self.assertEqual(self.shell(code).stdout.strip(),
                         str(self.cache / "deployments" / KEY / inv))
        write(base.parent / "latest", f"{'d' * 64} {inv}\n")
        self.assertEqual(self.shell(code).stdout.strip(),
                         str(self.cache / "deployments" / KEY / inv))
        write(ref, identity.replace(RELEASE, "d" * 64))
        self.assertNotEqual(self.shell(code, check=False).returncode, 0)
        write(ref, identity)
        write(self.state / "deployment-base.running", RELEASE + "\n")
        self.assertNotEqual(self.shell(code, check=False).returncode, 0)

    def test_capture_plan_chooses_native_transport_per_role(self):
        layout = self.root / "layout.tsv"
        write(layout, "root\tbtrfs\npool\txfs\nboot\text4\nopt\tf2fs\n")
        code = '''
deployment_volume_tools_ready() {
  case "$2:$3" in
    xfs:restore|f2fs:capture) return 1;;
    btrfs:*|ext4:*|xfs:capture|f2fs:restore) return 0;;
    *) return 1;;
  esac
}
deployment_stage_capture_plan "$1"
'''
        self.assertEqual(self.shell(code, layout).stdout.splitlines(),
                         ["root\tbtrfs", "pool\tbtrfs", "boot\text4", "opt\tbtrfs"])
        all_native = code.replace("xfs:restore|f2fs:capture) return 1",
                                  "xfs:restore|f2fs:capture) return 0")
        self.assertEqual(self.shell(all_native, layout).stdout, layout.read_text())
        no_fallback = code.replace("btrfs:*|ext4:*", "ext4:*")
        self.assertNotEqual(self.shell(no_fallback, layout, check=False).returncode, 0)

    def test_base_retention_preserves_pending_recovery_and_disabled_policy(self):
        inv = self.inventory()
        latest = self.base_image(inv, b"latest")
        previous = self.base_image(inv, b"previous")
        old = self.base_image(inv, b"old")
        pending = self.base_image(inv, b"pending")
        desktop_pending = self.base_image(inv, b"desktop pending")
        unknown = self.base_image(inv, b"unknown")
        write(unknown / "unknown", "retain")
        index = latest.parent
        write(index / "latest", f"{latest.name} {inv}\n")
        write(index / "previous", f"{previous.name} {inv}\n")
        write(self.state / "deployment-base.pending", f"{RELEASE} {KEY} {pending.name}\n")
        desktop_receipt = self.state / "deployment-desktop.pending"
        write(desktop_receipt, "invalid pending receipt\n")
        for directory in (latest, previous, old, pending, desktop_pending, unknown):
            os.utime(directory, (1000000000, 1000000000))
        self.shell('EXTERNAL_CACHE_RETENTION=false; deployment_base_prune "$CACHE" 0 pressure')
        self.assertTrue(old.exists())
        self.shell('deployment_base_prune "$CACHE" 0 pressure')
        self.assertTrue(old.exists())
        write(desktop_receipt, f"{RELEASE} {KEY} {desktop_pending.name}\n")
        self.shell('deployment_base_prune "$CACHE" 0 pressure')
        self.assertFalse(old.exists())
        self.assertTrue(latest.exists())
        self.assertTrue(previous.exists())
        self.assertTrue(pending.exists())
        self.assertTrue(desktop_pending.exists())
        self.assertTrue(unknown.exists())
        old = self.base_image(inv, b"new old")
        os.utime(old, (1000000000, 1000000000))
        write(latest / "image.btrfs", b"broken")
        self.shell('deployment_base_prune "$CACHE" 0 pressure')
        self.assertTrue(old.exists())
        self.assertEqual(self.shell('deployment_base_select "$CACHE" "$KEY"').stdout.strip(),
                         str(previous))

    def test_external_find_volume_accepts_empty_part_entry_name_and_rejects_mismatch_or_duplicate(self):
        source = (COMMON / "source.sh").read_text()
        body = source[source.index("external_find_volume() ("):
                      source.index("\n\nexternal_mount_source()")]
        sys_block = self.root / "sys-block"
        disk_dir = self.root / "disk-parent/sda"
        part_dir = disk_dir / "sda1"
        part_dir.mkdir(parents=True, mode=0o700)
        (part_dir / "partition").write_text("1\n")
        sys_block.mkdir(mode=0o700)
        (sys_block / "sda1").symlink_to(part_dir, target_is_directory=True)
        dev_dir = self.root / "dev"
        dev_dir.mkdir(mode=0o700)
        (dev_dir / "sda1").touch()
        patched = (
            body.replace("for entry in /sys/class/block/*;", f"for entry in {sys_block}/*;")
                .replace("device=/dev/${entry##*/}", f"device={dev_dir}/${{entry##*/}}")
                .replace('[ -b "$device" ]', '[ -f "$device" ]')
        )
        fs_uuid = "11111111-1111-4111-8111-111111111111"
        part_uuid = "22222222-2222-4222-8222-222222222222"
        for partname, expected_rc in (("DEBIAN_CACHE", 0), ("", 0), ("WRONG_NAME", 2)):
            with self.subTest(partname=partname):
                code = (
                    patched + "\n"
                    "external_probe_block_export() {\n"
                    f"  printf 'TYPE=btrfs\\nLABEL=DEBIAN_CACHE\\nUUID={fs_uuid}\\n"
                    f"PART_ENTRY_SCHEME=gpt\\nPART_ENTRY_UUID={part_uuid}\\nPART_ENTRY_NAME={partname}\\n'\n"
                    "}\n"
                    "external_find_volume DEBIAN_CACHE '' true\n"
                )
                result = self.shell(code, check=False)
                self.assertEqual(result.returncode, expected_rc, result.stderr)
                if expected_rc == 0:
                    self.assertEqual(result.stdout.strip(), f"{dev_dir}/sda1|{fs_uuid}|{part_uuid}|sda")
        # Duplicate DEBIAN_CACHE volume must fail closed (exit 2).
        part2 = disk_dir / "sda2"
        part2.mkdir(mode=0o700)
        (part2 / "partition").write_text("2\n")
        (sys_block / "sda2").symlink_to(part2, target_is_directory=True)
        (dev_dir / "sda2").touch()
        dup_code = (
            patched + "\n"
            "external_probe_block_export() {\n"
            f"  printf 'TYPE=btrfs\\nLABEL=DEBIAN_CACHE\\nUUID={fs_uuid}\\n"
            f"PART_ENTRY_SCHEME=gpt\\nPART_ENTRY_UUID={part_uuid}\\nPART_ENTRY_NAME=DEBIAN_CACHE\\n'\n"
            "}\n"
            "external_find_volume DEBIAN_CACHE '' true\n"
        )
        dup_result = self.shell(dup_code, check=False)
        self.assertEqual(dup_result.returncode, 2)


if __name__ == "__main__":
    unittest.main()
