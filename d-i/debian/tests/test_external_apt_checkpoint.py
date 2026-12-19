"""Fixture-only tests for installer APT cache checkpoints."""

import hashlib
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

from process_fixture import stop_test_tree
from test_environment import skip_unless_process_tree_visibility

SOURCE = Path(__file__).resolve().parents[1] / "scripts" / "common"
NAME = "demo_1%3a2.0_amd64.deb"
PAYLOAD = b"fixture package bytes\n"
DIGEST = hashlib.sha256(PAYLOAD).hexdigest()

SCRIPT = r"""
. "$1/lifecycle.sh"
. "$1/credentials.sh"
. "$1/modules/external-apt-cache.sh"
fixture=$2
shift 2
TARGET_ROOT=$fixture/target
DIR_VAR_CACHE=/var/cache
DIR_APT_LISTS=/var/lib/apt/lists
DIR_USR_BIN=/usr/bin
DIR_USR_LIB=/usr/lib
EXTERNAL_CACHE_APT=true
EXTERNAL_CACHE_DEBOOTSTRAP=true
# The fixture exercises cache copying, not installation mode selection or
# strict offline manifest export. Explicitly model these separate interfaces.
source_network_acquisition_allowed() { return 0; }
offline_apt_capture_dirs() { return 1; }
offline_apt_record_archive() {
    printf '%s\n' "$3" >>"$fixture/provenance"
    [ -z "$2" ]
}
installer_warn() { printf '%s\n' "$*" >&2; }
external_prefetch_workers() { printf '%s\n' "${FIXTURE_WORKERS:-1}"; }
external_cache_mount_root() { printf '%s\n' "$fixture/cache"; }
installer_runtime_state_dir() { printf '%s\n' "$fixture/state"; }
installer_apt_safe_path() {
    case "$1" in "$TARGET_ROOT"|"$TARGET_ROOT/"*) [ ! -L "$1" ];; *) return 1;; esac
}
installer_info() { printf '%s\n' "$*"; }
installer_class_plan_path() { printf '%s\n' "$fixture/plan"; }
installer_plan_value() { [ "$1" = release ] && printf '%s\n' "$INSTALLER_RELEASE_ID"; }
deployment_desired_packages() (
    command awk -F '\t' '$1=="package" && NF==2 {print $2}' "$1"
)
INSTALLER_RELEASE_ID=fixture-release
external_regular_size() {
    [ -f "$1" ] && [ ! -L "$1" ] || return 1
    wc -c <"$1" | awk '{print $1}'
}
external_digest_valid() {
    [ "$#" = 1 ] && [ "${#1}" -eq 64 ] || return 1
    case "$1" in *[!0-9a-f]*) return 1;; esac
}
external_artifact_digest_matches() {
    fixture_digest=$(sha256sum "$1") || return 1
    [ "${fixture_digest%% *}" = "$2" ]
}
external_cache_space_allows() { return 0; }
# The fixture mount query represents the selected private target only.
awk() {
    if [ "$#" = 4 ] && [ "$1" = -v ] &&
       [ "$2" = "target=$TARGET_ROOT" ] && [ "$4" = /proc/mounts ]; then
        return 0
    fi
    command awk "$@"
}
sha256sum() {
    printf '%s\n' "$*" >>"$fixture/hashes"
    command sha256sum "$@"
}
df() {
    printf 'Filesystem 1024-blocks Used Available Capacity Mounted on\nfixture 100000000 1000000 99000000 1%% /fixture\n'
}
chroot() {
    [ "$1" = "$TARGET_ROOT" ] && [ "$2" = "$DIR_USR_BIN/id" ] &&
      [ "$3" = -u ] && [ "$4" = _apt ] || return 99
    printf '42\n'
}
installer_run_bounded() {
    fixture_limit=$1
    shift
    if [ "$1" = external_apt_restore_serial ]; then
        [ "$fixture_limit" = 900 ] || return 99
        printf 'serial:restore\n' >>"$fixture/workers"
        "$@"; return $?
    fi
    if [ "$1" = external_apt_worker_group ]; then
        [ "$fixture_limit" = 900 ] || return 99
        printf 'group:%s\n' "$4" >>"$fixture/workers"
        "$@"; return $?
    fi
    [ "$1" = chroot ] && [ "$2" = "$TARGET_ROOT" ] || return 99
    case "$3" in
      "$DIR_USR_BIN/apt-get")
        if [ "$4" = -q ]; then
          printf 'solver\n' >>"$fixture/calls"
          cat "$fixture/transaction"
          return "$(cat "$fixture/solver-status")"
        fi
        printf 'indexes\n' >>"$fixture/calls"
        printf '%s\n' "$DIR_APT_LISTS/missing_Packages" "$DIR_APT_LISTS/fixture_Packages"
        return "$(cat "$fixture/index-list-status")"
        ;;
      "$DIR_USR_LIB/apt/apt-helper")
        [ "$#" = 5 ] && [ "$4" = cat-file ] &&
          [ "$5" = "$DIR_APT_LISTS/fixture_Packages" ] || return 99
        cat "$TARGET_ROOT$DIR_APT_LISTS/fixture_Packages"
        return "$(cat "$fixture/index-read-status")"
        ;;
      "$DIR_USR_BIN/dpkg-query")
        printf 'query\n' >>"$fixture/queries"
        cat "$fixture/installed"
        return "$(cat "$fixture/installed-status")";;
      "$DIR_USR_BIN/id") shift; chroot "$@";;
      *) return 99;;
    esac
}
case "$1" in
  bootstrap) shift; installer_external_debootstrap_checkpoint "$TARGET_ROOT" "$@" ;;
  rows) shift; external_apt_transaction_rows <"$fixture/transaction" ;;
  *) installer_external_apt_checkpoint "$TARGET_ROOT" "$@" ;;
esac
"""


class AptCheckpointTests(unittest.TestCase):
    def setUp(self):
        if os.geteuid() != 0:
            self.skipTest("installer archive ownership requires isolated root")
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.cache = self.root / "cache" / "apt"
        self.archives = self.root / "target" / "var" / "cache" / "apt" / "archives"
        self.spool = self.archives.parent / ".installer-archive-spool"
        self.index = self.root / "target" / "var" / "lib" / "apt" / "lists" / "fixture_Packages"
        for directory in (self.cache, self.cache / "objects", self.cache / "index",
                          self.archives / "partial", self.spool,
                          self.root / "state", self.index.parent,
                          self.cache.parent / "bootstrap",
                          self.cache.parent / "bootstrap" / "forky"):
            directory.mkdir(parents=True, exist_ok=True)
            directory.chmod(0o700)
        (self.root / "installed").write_text("")
        for receipt in ("index-list-status", "index-read-status", "installed-status"):
            (self.root / receipt).write_text("0")
        (self.root / "calls").write_text("")
        (self.root / "queries").write_text("")
        (self.root / "workers").write_text("")
        (self.root / "hashes").write_text("")
        (self.root / "provenance").write_text("")
        self.index.write_text(self.record(DIGEST))

    @staticmethod
    def record(digest):
        return ("Package: demo\nVersion: 1:2.0\nArchitecture: amd64\n"
                f"Size: {len(PAYLOAD)}\nSHA256: {digest}\n\n")

    def private_write(self, path, value):
        path.write_bytes(value)
        path.chmod(0o600)

    def invoke(self, action, *requests, workers=1, expected_status=0):
        result = subprocess.run(
            ["/bin/sh", "-eu", "-c", SCRIPT, "fixture", str(SOURCE),
             str(self.root), action, *requests],
            env={"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                 "HOME": str(self.root), "TMPDIR": str(self.root),
                 "FIXTURE_WORKERS": str(workers)},
            stdout=subprocess.PIPE, stderr=subprocess.PIPE,
            text=True, timeout=30, check=False,
        )
        self.assertEqual(result.returncode, expected_status, result.stderr + result.stdout)
        return result.stdout

    def seed(self, contents=PAYLOAD):
        self.private_write(self.cache / "objects" / DIGEST, contents)
        # A stale advisory hint must not override current metadata.
        self.private_write(self.cache / "index" / NAME, b"f" * 64 + b"\n")

    def transaction(self, lines, status=0):
        self.private_write(self.root / "plan", b"package\trequest/forky\n")
        self.private_write(self.root / "plan.ready", b"fixture\n")
        (self.root / "transaction").write_text(lines)
        (self.root / "solver-status").write_text(str(status))

    def test_cold_selection_does_not_run_solver_or_read_indexes(self):
        self.transaction("unused solver fixture\n")
        self.assertIn("staged=0", self.invoke("selection", workers=4))
        for log in ("calls", "queries", "workers"):
            self.assertEqual((self.root / log).read_text(), "")

    def test_cold_capture_coalesces_only_same_inode_spool_alias(self):
        self.private_write(self.archives / NAME, PAYLOAD)
        os.link(self.archives / NAME, self.spool / NAME)
        result = self.invoke("capture", workers=3)
        self.assertIn("captured=1", result)
        self.assertIn("coalesced_aliases=1", result)
        self.assertEqual((self.root / "provenance").read_text().splitlines(), [NAME])
        self.assertEqual((self.cache / "objects" / DIGEST).read_bytes(), PAYLOAD)
        self.assertEqual((self.archives / NAME).read_bytes(), PAYLOAD)
        self.assertFalse((self.spool / NAME).exists())

    def test_selection_reuses_solver_dependency_without_archive_hint(self):
        self.private_write(self.cache / "objects" / DIGEST, PAYLOAD)
        self.transaction(f"Reading package lists...\n"
                         f"'https://example.invalid/private' {NAME} {len(PAYLOAD)} MD5Sum:{'a' * 32}\n")
        result = self.invoke("selection")
        self.assertIn("staged=1", result)
        self.assertEqual((self.archives / NAME).read_bytes(), PAYLOAD)
        self.assertEqual((self.root / "calls").read_text().splitlines(),
                         ["solver", "indexes"])
        self.assertEqual((self.root / "queries").read_text(), "")
        self.assertNotIn("private", result)

    def test_selection_never_accepts_solver_hash_or_size_mismatch(self):
        self.private_write(self.cache / "objects" / DIGEST, PAYLOAD)
        for size, digest in ((len(PAYLOAD) + 1, DIGEST),
                             (len(PAYLOAD), "b" * 64)):
            self.transaction(f"'https://example.invalid/pkg' {NAME} {size} SHA256:{digest}\n")
            self.assertIn("staged=0", self.invoke("selection"))
            self.assertFalse((self.archives / NAME).exists())

    def test_selection_zero_downloads_avoids_index_scan(self):
        self.seed()
        self.transaction("0 upgraded, 0 newly installed, 0 to remove and 0 not upgraded.\n")
        self.assertIn("staged=0", self.invoke("selection"))
        self.assertEqual((self.root / "calls").read_text().splitlines(), ["solver"])

    def test_selection_unknown_solver_falls_back_to_native_index_hints(self):
        self.seed()
        self.transaction("unsupported solver output\n", status=100)
        self.assertIn("staged=1", self.invoke("selection"))
        self.assertEqual((self.archives / NAME).read_bytes(), PAYLOAD)

    def test_parallel_bootstrap_restore_keeps_good_candidates_and_skips_corruption(self):
        hintdir = self.cache.parent / "bootstrap" / "forky"
        for index, (name, payload) in enumerate((
                (NAME, PAYLOAD), ("other_1_amd64.deb", b"second archive"),
                ("third_1_amd64.deb", b"bad archive"))):
            digest = hashlib.sha256(payload).hexdigest()
            self.private_write(self.cache / "objects" / digest,
                               payload if index != 2 else b"corrupt!!!!")
            self.private_write(hintdir / name, (digest + "\n").encode())
        result = self.invoke("bootstrap", "restore", "forky", workers=3)
        self.assertIn("bootstrap archive restore workers=3", result)
        self.assertIn("candidates=2", result)
        self.assertEqual((self.archives / "partial" / NAME).read_bytes(), PAYLOAD)
        self.assertEqual((self.archives / "partial" / "other_1_amd64.deb").read_bytes(),
                         b"second archive")
        self.assertFalse((self.archives / "partial" / "third_1_amd64.deb").exists())
        self.assertEqual((self.root / "calls").read_text(), "")

    def test_bootstrap_promotion_reuses_verified_receipt_without_hashing(self):
        self.seed()
        hint = self.cache.parent / "bootstrap" / "forky" / NAME
        self.private_write(hint, (DIGEST + "\n").encode())
        self.assertIn("candidates=1", self.invoke("bootstrap", "restore", "forky", workers=3))
        partial = self.archives / "partial" / NAME
        partial.rename(self.archives / NAME)
        (self.root / "hashes").write_text("")
        hint_inode = hint.stat().st_ino
        result = self.invoke("bootstrap", "capture", "forky")
        self.assertIn("unchanged=1", result)
        self.assertEqual((self.root / "hashes").read_text(), "")
        self.assertEqual(hint.stat().st_ino, hint_inode)

    def test_bootstrap_replacement_archive_captures_new_content(self):
        self.seed()
        hint = self.cache.parent / "bootstrap" / "forky" / NAME
        self.private_write(hint, (DIGEST + "\n").encode())
        self.assertIn("candidates=1", self.invoke("bootstrap", "restore", "forky"))
        partial = self.archives / "partial" / NAME
        partial.unlink()
        replacement = b"newly acquired native archive"
        self.private_write(self.archives / NAME, replacement)
        (self.root / "hashes").write_text("")
        result = self.invoke("bootstrap", "capture", "forky")
        digest = hashlib.sha256(replacement).hexdigest()
        self.assertIn("unchanged=0", result)
        self.assertEqual(hint.read_text(), digest + "\n")
        self.assertEqual((self.cache / "objects" / digest).read_bytes(), replacement)
        hashes = (self.root / "hashes").read_text().splitlines()
        self.assertEqual(len(hashes), 1)
        self.assertTrue(hashes[0].startswith(str(self.cache / "objects" / ".incoming.")))

    def test_cold_bootstrap_capture_hashes_only_private_candidate(self):
        self.private_write(self.archives / NAME, PAYLOAD)
        result = self.invoke("bootstrap", "capture", "forky")
        self.assertIn("captured=1 unchanged=0", result)
        hashes = (self.root / "hashes").read_text().splitlines()
        self.assertEqual(len(hashes), 1)
        self.assertTrue(hashes[0].startswith(str(self.cache / "objects" / ".incoming.")))
        self.assertEqual((self.cache / "objects" / DIGEST).read_bytes(), PAYLOAD)
        self.assertEqual((self.cache / "index" / NAME).read_text(), DIGEST + "\n")
        self.assertEqual((self.cache.parent / "bootstrap" / "forky" / NAME).read_text(),
                         DIGEST + "\n")
        self.assertFalse(list((self.cache / "objects").glob(".incoming.*")))

    def test_capture_survives_retired_index_and_cleaned_archives(self):
        self.index.unlink()
        self.private_write(self.spool / NAME, PAYLOAD)
        self.assertIn("captured=1", self.invoke("capture"))
        self.assertEqual((self.cache / "objects" / DIGEST).read_bytes(), PAYLOAD)
        self.assertEqual((self.cache / "index" / NAME).read_text(), DIGEST + "\n")
        self.assertFalse((self.spool / NAME).exists())
        self.assertEqual((self.root / "calls").read_text(), "")

    def test_uncertain_native_index_or_inventory_query_retains_checkpoint(self):
        self.private_write(self.cache / "objects" / DIGEST, PAYLOAD)
        self.private_write(self.cache / "index" / NAME, (DIGEST + "\n").encode())
        for receipt in ("index-list-status", "index-read-status", "installed-status"):
            with self.subTest(receipt=receipt):
                status = self.root / receipt
                status.write_text("124")
                self.invoke("restore", expected_status=76)
                status.write_text("0")
                self.assertFalse((self.archives / NAME).exists())
                self.assertTrue(list((self.root / "state").glob(".apt-cache.*")))

    def test_serial_capture_and_restore_use_bounded_workers(self):
        self.private_write(self.cache / "objects" / DIGEST, PAYLOAD)
        self.private_write(self.cache / "index" / NAME, (DIGEST + "\n").encode())
        self.assertIn("staged=1", self.invoke("restore", workers=1))
        self.assertIn("serial:restore", (self.root / "workers").read_text())
        self.assertIn("unchanged=1", self.invoke("capture", workers=1))
        self.assertIn("group:capture", (self.root / "workers").read_text())

    @skip_unless_process_tree_visibility
    def test_real_bounded_group_returns_on_completion_or_later_lane_failure(self):
        # Exercise the actual deadline and group owner, not the mock in SCRIPT.
        # Workers only write synthetic records under this fixture's private root.
        code = r'''
. "$1/lifecycle.sh"
. "$1/modules/external-apt-cache.sh"
root=$2
mode=$3
scenario=$4
installer_warn() { printf '%s\n' "$*" >&2; }
fixture_worker() {
    case "$scenario:${1##*/}" in
      failure:shard.1)
        : >"$root/started"
        (sleep 8; : >"$root/unsafe") &
        wait $!
        ;;
      failure:shard.2)
        while [ ! -f "$root/started" ]; do sleep 1; done
        return 37
        ;;
      *) printf '1|0|0|0\n' >"$2" ;;
    esac
}
external_apt_capture_worker() { fixture_worker "$@"; }
external_apt_restore_worker() { fixture_worker "$@"; }
installer_run_bounded 900 external_apt_worker_group "$root" 2 "$mode"
'''
        for mode in ('capture', 'restore'):
            for scenario in ('success', 'failure'):
                with self.subTest(mode=mode, scenario=scenario):
                    root = self.root / (mode + '-' + scenario)
                    root.mkdir(mode=0o700)
                    for lane in (1, 2):
                        (root / f'shard.{lane}').write_text('fixture\n')
                    started = time.monotonic()
                    proc = subprocess.Popen(
                        ['/bin/sh', '-eu', '-c', code, 'fixture', str(SOURCE),
                         str(root), mode, scenario],
                        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                             'HOME': str(root), 'TMPDIR': str(root),
                             'TMP': str(root), 'TEMP': str(root)},
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    try:
                        out, err = proc.communicate(timeout=12)
                    except subprocess.TimeoutExpired:
                        stop_test_tree(proc)
                        self.fail('bounded worker group did not terminate')
                    self.assertLess(time.monotonic() - started, 6, out + err)
                    self.assertEqual(proc.returncode, 0 if scenario == 'success' else 76, err)
                    self.assertFalse((root / 'unsafe').exists())
                    if scenario == 'success':
                        for lane in (1, 2):
                            self.assertEqual((root / f'result.{lane}').read_text(), '1|0|0|0\n')
                    else:
                        self.assertIn('status=37', err)

    def test_restore_and_same_inode_receipts(self):
        self.seed()
        obj = self.cache / "objects" / DIGEST
        inode = obj.stat().st_ino
        self.assertIn("staged=1", self.invoke("restore"))
        archive = self.archives / NAME
        self.assertEqual(archive.read_bytes(), PAYLOAD)
        self.assertEqual(archive.stat().st_mode & 0o777, 0o644)
        self.assertFalse((self.archives / "partial" / NAME).exists())
        self.assertIn("staged=0", self.invoke("restore"))
        os.link(archive, self.spool / NAME)
        result = self.invoke("capture")
        self.assertIn("captured=0", result)
        self.assertIn("unchanged=1", result)
        self.assertIn("coalesced_aliases=1", result)
        self.assertEqual((self.root / "provenance").read_text().splitlines(), [NAME])
        self.assertEqual(obj.stat().st_ino, inode)
        self.assertFalse((self.spool / NAME).exists())

    def test_corrupt_archive_falls_back_and_recaptures(self):
        self.seed(b"z" * len(PAYLOAD))
        self.assertIn("staged=0", self.invoke("restore"))
        self.assertFalse((self.archives / NAME).exists())
        self.private_write(self.archives / NAME, PAYLOAD)
        self.assertIn("captured=1", self.invoke("capture"))
        self.assertEqual((self.cache / "objects" / DIGEST).read_bytes(), PAYLOAD)

    def test_parallel_capture_preserves_duplicate_name_order(self):
        self.private_write(self.spool / NAME, PAYLOAD)
        self.private_write(self.archives / NAME, b"new native package")
        other = "other_2.0_amd64.deb"
        self.private_write(self.spool / other, b"other package")
        result = self.invoke("capture", workers=3)
        self.assertIn("workers=3", result)
        self.assertIn("captured=3", result)
        digest = hashlib.sha256(b"new native package").hexdigest()
        self.assertEqual((self.cache / "index" / NAME).read_text(), digest + "\n")
        self.assertEqual((self.cache / "objects" / DIGEST).read_bytes(), PAYLOAD)
        self.assertFalse((self.spool / NAME).exists())
        self.assertFalse((self.spool / other).exists())

    def test_parallel_restore_keeps_good_candidates_and_rejects_bad_bytes(self):
        self.seed()
        other = "other_2.0_amd64.deb"
        third = "third_2.0_amd64.deb"
        other_payload = b"other package"
        other_digest = hashlib.sha256(other_payload).hexdigest()
        third_digest = hashlib.sha256(b"wanted third").hexdigest()
        self.private_write(self.cache / "objects" / other_digest, other_payload)
        self.private_write(self.cache / "objects" / third_digest, b"broken third")
        self.private_write(self.cache / "index" / other, (other_digest + "\n").encode())
        self.private_write(self.cache / "index" / third, (third_digest + "\n").encode())
        self.index.write_text(
            self.record(DIGEST)
            + f"Package: other\nVersion: 2.0\nArchitecture: amd64\nSize: {len(other_payload)}\nSHA256: {other_digest}\n\n"
            + f"Package: third\nVersion: 2.0\nArchitecture: amd64\nSize: 12\nSHA256: {third_digest}\n\n"
        )
        result = self.invoke("restore", workers=3)
        self.assertIn("restore workers=3", result)
        self.assertIn("staged=2", result)
        self.assertEqual((self.archives / NAME).read_bytes(), PAYLOAD)
        self.assertEqual((self.archives / other).read_bytes(), other_payload)
        self.assertFalse((self.archives / third).exists())

    def test_conflicting_current_records_are_not_staged(self):
        self.seed()
        self.index.write_text(self.record(DIGEST) + self.record("a" * 64))
        self.assertIn("staged=0", self.invoke("restore"))
        self.assertFalse((self.archives / NAME).exists())

    def test_installed_exact_versions_skip_untargeted_restore_at_every_phase(self):
        self.seed()
        (self.root / "installed").write_text("installed|demo|1:2.0|amd64\n")
        for action in ("restore", "both", "late"):
            with self.subTest(action=action):
                self.assertIn("staged=0", self.invoke(action))
                self.assertFalse((self.archives / NAME).exists())
        self.assertEqual((self.root / "calls").read_text(), "")
        self.assertIn("staged=1", self.invoke("restore", "demo/forky"))

    def test_old_installed_version_does_not_prevent_upgrade_cache_hit(self):
        self.seed()
        (self.root / "installed").write_text("installed|demo|1:1.0|amd64\n")
        self.assertIn("staged=1", self.invoke("restore"))
        self.assertEqual((self.archives / NAME).read_bytes(), PAYLOAD)

    def test_empty_checkpoint_does_not_start_workers_or_query_packages(self):
        result = self.invoke("both", workers=4)
        self.assertIn("captured=0", result)
        self.assertIn("staged=0", result)
        for log in ("calls", "queries", "workers"):
            self.assertEqual((self.root / log).read_text(), "")

    def test_explicit_reinstall_is_not_hidden_by_unrelated_hint_limit(self):
        self.seed()
        # The target sorts after the first 8192 unrelated regular hints.
        for n in range(8192):
            (self.cache / "index" / f"aaa-{n:04d}_1_amd64.deb").touch()
        self.assertIn("staged=1", self.invoke("restore", "demo/forky"))
        self.assertEqual((self.archives / NAME).read_bytes(), PAYLOAD)
        self.assertEqual((self.root / "queries").read_text(), "")

    def test_changed_version_is_not_staged(self):
        self.seed()
        self.index.write_text(self.record(DIGEST).replace("1:2.0", "1:3.0"))
        self.assertIn("staged=0", self.invoke("restore"))
        self.assertFalse((self.archives / NAME).exists())


if __name__ == "__main__":
    unittest.main()
