"""Data-only regression cases. No native package operations are executed."""
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[2] / "tools"))
_isolation_sys.path.insert(0, "/workspace/repository/tools")
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import importlib.util
import subprocess
import tarfile
import tempfile
import unittest
from pathlib import Path
from unittest.mock import patch

SOURCE = Path(__file__).resolve().parents[2] / "d-i/debian/scripts/common/deployment-desktop.py"
SPEC = importlib.util.spec_from_file_location("deployment_desktop", SOURCE)
DESKTOP = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(DESKTOP)


def member(name, kind=tarfile.REGTYPE, link=""):
    result = tarfile.TarInfo(name)
    result.type = kind
    result.linkname = link
    result.mode = 0o777 if kind == tarfile.SYMTYPE else 0o755 if kind == tarfile.DIRTYPE else 0o644
    return result


class DesktopCheckpointTests(unittest.TestCase):
    def eligibility(self, control, data):
        def inspect(path, flag, visitor):
            for entry in control if flag == "--ctrl-tarfile" else data:
                visitor(entry)

        with patch.object(DESKTOP, "native",
                          return_value=subprocess.CompletedProcess([], 0, b"fixture\t1\tamd64\n", b"")), \
             patch.object(DESKTOP, "inspect_tar", side_effect=inspect), \
             patch.object(DESKTOP.os.path, "lexists", return_value=False), \
             patch.object(DESKTOP.Path, "is_symlink", return_value=False):
            return DESKTOP.package_eligible(Path("/fixture.deb"), ("fixture", "1", "amd64"))

    def test_exact_public_package_data_and_internal_links(self):
        leaf = "usr/lib/x86_64-linux-gnu/libfixture.so.1"
        link = "usr/lib/x86_64-linux-gnu/libfixture.so"
        files, _ = self.eligibility([member("control")], [
            member(leaf), member(link, tarfile.SYMTYPE, "libfixture.so.1")])
        self.assertEqual(files, {leaf, link})

    def test_rejects_scripts_config_identity_and_escaping_links(self):
        valid = [member("usr/share/icons/fixture.png")]
        with self.assertRaises(ValueError):
            self.eligibility([member("control"), member("postinst")], valid)
        for entry in (member("etc/shadow"), member("usr/lib/systemd/system/a.service"),
                      member("usr/share/icons/fixture", tarfile.SYMTYPE, "../../../../etc/shadow"),
                      member("usr/share/icons/fixture", tarfile.SYMTYPE, "unowned"),
                      member("usr/share/icons/fixture", tarfile.LNKTYPE, "unowned")):
            with self.subTest(path=entry.name, kind=entry.type), self.assertRaises(ValueError):
                self.eligibility([member("control")], [entry])

    def test_configure_rejects_solver_removals_without_native_mutation(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            (work / "selected.tsv").write_text("fixture\t1\tamd64\tfixture_1_amd64.deb\n")
            calls = []

            def native(args, *, check=True):
                calls.append(args)
                if args[0].endswith("apt-mark"):
                    return subprocess.CompletedProcess(args, 0, b"base-files\n", b"")
                if "-s" in args:
                    return subprocess.CompletedProcess(args, 0, b"Remv base-files [1]\nInst fixture (1 local [amd64])\n", b"")
                self.fail("unexpected native mutation")

            with patch.object(DESKTOP, "native", side_effect=native), \
                 patch.object(DESKTOP, "installed", return_value={("base-files", "amd64"): "1"}), \
                 patch.object(DESKTOP, "catalog", return_value=({}, {}, set())):
                with self.assertRaises(ValueError):
                    DESKTOP.configure(work)
            self.assertTrue(any("-s" in args for args in calls))
            self.assertFalse(any("-y" in args for args in calls))


if __name__ == "__main__":
    unittest.main()
