"""Fixture-only tests of pinned Rust archive staging without persistent media."""
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from isolation import require_test_isolation

require_test_isolation()

SOURCE = Path(__file__).resolve().parents[1] / "scripts/late/devops/upstream-rust.sh"


class RustArchiveCaptureTests(unittest.TestCase):
    def invoke(self, capture, *, mode="prefer-offline", scenario="miss"):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            (root / "stage").mkdir()
            source = SOURCE.read_text()
            start = source.index("devops_stage_rust_cli_archive() (\n")
            end = source.index("\n)\n", start) + 3
            body = source[start:end]
            code = r'''
target_root=$ROOT
DIR_USR_BIN=/fixture/bin
DIR_BIN=/fixture/bin
DEVOPS_UPSTREAM_DOWNLOAD_TIMEOUT_SECONDS=5
digest=$PIN
external_digest_valid() { [ "$1" = "$PIN" ]; }
installer_artifact_restore_wait() {
    [ "$1:$2:$3" = "$PIN:$ROOT/stage/$PIN:2147483648" ] || return 91
    printf 'restore\n' >>"$ROOT/trace"
    [ "$SCENARIO" = hit ] || return 1
    printf 'verified' >"$2"
}
devops_pinned_acquisition_code() { printf 'fixture\n'; }
run_in_target() {
    [ "$#" = 13 ] && [ "${11}" = "$PIN" ] || return 92
    printf 'download\n' >>"$ROOT/trace"
    printf 'verified' >"$ROOT/stage/$PIN"
}
installer_artifact_publish_verified() {
    [ "$1:$2:$3" = "$PIN:$ROOT/stage/$PIN:2147483648" ] || return 93
    printf 'publish\n' >>"$ROOT/trace"
    [ "$SCENARIO" != publish-error ]
}
installer_warn() { printf '%s\n' "$*" >&2; }
devops_stage_rust_cli_archive /stage "$PIN" https://fixture.invalid/archive "$MODE" "$CAPTURE"
'''
            pin = "a" * 64
            result = subprocess.run(
                ["/bin/dash", "-eu", "-c", body + "\n" + code],
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": work,
                     "TMPDIR": work, "TMP": work, "TEMP": work, "ROOT": work,
                     "PIN": pin, "CAPTURE": capture, "MODE": mode, "SCENARIO": scenario},
                cwd=root, capture_output=True, text=True, timeout=5)
            trace = (root / "trace").read_text().splitlines() if (root / "trace").exists() else []
            archive = root / "stage" / pin
            published_mode = archive.stat().st_mode & 0o777 if archive.exists() else None
            return result, trace, published_mode

    def test_local_spool_download_does_not_attempt_persistent_capture(self):
        result, trace, mode = self.invoke("false")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(trace, ["restore", "download"])
        self.assertEqual(mode, 0o444)
        self.assertNotIn("capture failed", result.stderr)

    def test_persistent_store_admits_verified_publication(self):
        result, trace, mode = self.invoke("true")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(trace, ["restore", "download", "publish"])
        self.assertEqual(mode, 0o444)

    def test_real_capture_failure_still_reports_artifact_identity(self):
        result, trace, mode = self.invoke("true", scenario="publish-error")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(trace, ["restore", "download", "publish"])
        self.assertIn("capture failed digest=" + "a" * 64, result.stderr)
        self.assertEqual(mode, 0o444)

    def test_offline_miss_never_downloads_or_publishes(self):
        result, trace, mode = self.invoke("false", mode="offline")
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(trace, ["restore"])
        self.assertIsNone(mode)

    def test_verified_hit_never_redownloads_or_republishes(self):
        result, trace, mode = self.invoke("true", scenario="hit")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(trace, ["restore"])
        self.assertEqual(mode, 0o444)


if __name__ == "__main__":
    unittest.main()
