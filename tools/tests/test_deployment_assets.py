"""Data-only regression cases for the public post-provisioning transport."""
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[2] / "tools"))
_isolation_sys.path.insert(0, "/workspace/repository/tools")
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import hashlib
import importlib.util
import os
from pathlib import Path
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[2] / "d-i/debian/scripts/common/deployment-assets.py"
SPEC = importlib.util.spec_from_file_location("deployment_assets", SOURCE)
ASSETS = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(ASSETS)


@unittest.skipUnless(os.geteuid() == 0, "root-owned isolated fixtures required")
class DeploymentAssetsTests(unittest.TestCase):
    def test_only_exact_public_bytes_and_current_members_are_restored(self):
        with tempfile.TemporaryDirectory() as temp:
            work = Path(temp)
            root = work / "target"
            root.mkdir()
            rows = []
            owned = []
            for name in ("unchanged", "changed", "removed", "private", "symlink"):
                data = name.encode()
                digest = hashlib.sha256(data).hexdigest()
                source = f"source/{name}"
                path = f"/usr/local/share/{name}"
                rows.append(f"{len(data)}\t{digest}\t{source}\n")
                owned.append(f"{path}\t{source}\tplain\tbase\t0644\t{digest}\n")
                dest = root / path.lstrip("/")
                dest.parent.mkdir(parents=True, exist_ok=True)
                if name == "symlink":
                    dest.symlink_to("unchanged")
                else:
                    dest.write_bytes(b"SECRET!" if name == "private" else data)
                    dest.chmod(0o644)
            old = "format=3\n" + "".join(rows)
            replacement = b"changed-new"
            replacement_row = (f"{len(replacement)}\t{hashlib.sha256(replacement).hexdigest()}"
                               "\tsource/changed\n")
            current = "format=3\n" + rows[0] + replacement_row + rows[3] + rows[4]
            (work / "payload.manifest").write_text(old, encoding="ascii")
            (work / "ownership.tsv").write_text("".join(owned), encoding="ascii")
            key = "a" * 64
            ASSETS.capture(root, work, key)
            (work / "old.manifest").write_text(old, encoding="ascii")
            (work / "current.manifest").write_text(current, encoding="ascii")
            ASSETS.restore(work, work / "restored", key)
            result = work / "restored"
            self.assertEqual(len(list(result.glob("object.*"))), 1)
            self.assertEqual(next(result.glob("object.*")).read_bytes(), b"unchanged")
            self.assertNotIn("source/removed", (result / "index.tsv").read_text())
            self.assertNotIn("source/changed", (result / "index.tsv").read_text())
            self.assertEqual(next(result.glob("object.*")).stat().st_mode & 0o777, 0o644)
            self.assertNotIn(b"SECRET!", (work / "overlay.tar").read_bytes())


if __name__ == "__main__":
    unittest.main()
