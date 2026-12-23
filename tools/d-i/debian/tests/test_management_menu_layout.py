"""Data-only management menu and private download-source wiring."""
from pathlib import Path
import subprocess
import sys
import types
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from isolation import require_test_isolation
require_test_isolation()

SEED = ROOT / "d-i/debian"
TARGET = SEED / "hooks/target/usr/local"


class ManagementMenuTests(unittest.TestCase):
    def setUp(self):
        path = TARGET / "bin/desktop/labmgmt"
        self.menu = types.ModuleType("management_fixture")
        exec(compile(path.read_text(encoding="utf-8"), str(path), "exec"), self.menu.__dict__)

    def test_downloader_dispatch_is_private_and_fixed(self):
        with mock.patch.object(self.menu.Path, "is_file", return_value=True), \
             mock.patch.object(self.menu.os, "access", return_value=True), \
             mock.patch.object(self.menu, "run_tool", return_value=7) as run:
            for label, script in self.menu.DOWNLOADS.items():
                self.assertEqual(self.menu.run_download_action(label), 7)
                run.assert_called_with(self.menu.PYTHON, "-IB", self.menu.LIBEXEC / script)
            with self.assertRaises(self.menu.MenuError):
                self.menu.run_download_action("unknown")

    def test_selector_uses_fixed_environment_and_rejects_unlisted_values(self):
        with mock.patch.object(self.menu, "executable"), \
             mock.patch.dict(self.menu.os.environ, {"HOME": "/fixture", "FZF_DEFAULT_OPTS": "--preview=unexpected"}), \
             mock.patch.object(self.menu.subprocess, "run", return_value=subprocess.CompletedProcess([], 0, b"Exit\n")) as run:
            self.assertEqual(self.menu.choose("Lab Management", ("Exit",)), "Exit")
            self.assertNotIn("FZF_DEFAULT_OPTS", run.call_args.kwargs["env"])
            run.return_value = subprocess.CompletedProcess([], 0, b"unexpected\n")
            with self.assertRaises(self.menu.MenuError):
                self.menu.choose("Lab Management", ("Exit",))
            run.return_value = subprocess.CompletedProcess([], 130, b"")
            self.assertIsNone(self.menu.choose("Lab Management", ("Exit",)))

    def test_download_sources_have_explicit_staging_and_no_bin_copy(self):
        staging = (SEED / "scripts/desktop/components/target-assets.sh").read_text()
        validation = (SEED / "scripts/firstboot/04-validation.sh.tmpl").read_text()
        for script in self.menu.DOWNLOADS.values():
            with self.subTest(script=script):
                self.assertTrue((TARGET / "libexec/desktop" / script).is_file())
                self.assertFalse((TARGET / "bin/desktop" / script).exists())
                self.assertIn(f"hooks/target/usr/local/libexec/desktop/{script} __INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/{script} 0644", staging)
                self.assertIn(f"__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/{script}", validation)


if __name__ == "__main__":
    unittest.main()
