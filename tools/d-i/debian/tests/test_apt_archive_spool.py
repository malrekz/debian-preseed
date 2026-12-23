"""Native APT archive retention fixtures; no APT or host-state operations."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

SOURCE = Path(__file__).resolve().parents[1] / 'scripts/common/apt-archive-spool.pl'


@unittest.skipUnless(os.geteuid() == 0, 'root-private APT fixture required')
class AptArchiveSpoolTests(unittest.TestCase):
    def test_selected_archive_survives_native_clean_without_copy(self):
        with tempfile.TemporaryDirectory(prefix='apt-spool-') as name:
            root = Path(name)
            # The helper accepts canonical target paths; the fixture supplies
            # only its own directories and a deterministic df implementation.
            archives = root / 'archives'
            spool = root / '.installer-archive-spool'
            archives.mkdir()
            spool.mkdir(mode=0o700)
            df = root / 'df-fixture'
            df.write_text('#!/bin/sh\nprintf "Filesystem 1024-blocks Used Available Capacity Mounted on\\nfixture 100000000 1000000 99000000 1%% /fixture\\n"\n')
            df.chmod(0o700)
            source = archives / 'demo_1%3a2.0_amd64.deb'
            source.write_bytes(b'archive fixture')
            source.chmod(0o644)
            link = archives / 'indirect_1_amd64.deb'
            link.symlink_to(source)
            other = root / 'outside_1_amd64.deb'
            other.write_bytes(b'outside')
            result = subprocess.run(
                ['/usr/bin/perl', str(SOURCE), str(archives), str(spool), str(df)],
                input=f'{source}\n{link}\n{other}\n', cwd=root,
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(root),
                     'TMPDIR': str(root)}, text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            retained = spool / source.name
            self.assertEqual(retained.stat().st_ino, source.stat().st_ino)
            self.assertEqual({p.name for p in spool.iterdir()}, {source.name})
            source.unlink()
            self.assertEqual(retained.read_bytes(), b'archive fixture')
            self.assertEqual(other.read_bytes(), b'outside')


if __name__ == '__main__':
    unittest.main()
