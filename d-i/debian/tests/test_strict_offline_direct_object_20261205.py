"""Strict preflight direct-object admission, with synthetic filesystem only."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import hashlib
import subprocess
import tempfile
import unittest

SEED = Path(__file__).resolve().parents[1]


class StrictOfflineDirectObject(unittest.TestCase):
    def test_hashes_actual_bytes_and_deduplicates_within_preflight(self):
        source = (SEED / 'scripts/common/modules/offline-snapshot.sh').read_text()
        body = source.split('offline_selection_require_artifact() (', 1)[1].split('\n)\n', 1)[0]
        with tempfile.TemporaryDirectory(prefix='strict-offline-object-') as name:
            root = Path(name)
            objects = root / 'artifacts' / 'objects'
            objects.mkdir(parents=True)
            verified = root / 'verified'
            verified.mkdir()
            digest = hashlib.sha256(b'fixture').hexdigest()
            obj = objects / digest
            obj.write_bytes(b'corrupt')
            script = r'''
external_digest_valid() { [ "$1" = "$PIN" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1"; }
external_artifact_digest_matches() {
    printf 'hash\n' >>"$ROOT/calls"
    value=$(sha256sum <"$1") || return 1
    [ "${value%% *}" = "$2" ]
}
installer_warn() { :; }
offline_selection_require_artifact "$ROOT" "$PIN" "$MAXIMUM" "$ROOT/verified"
'''
            def invoke(maximum=1024):
                return subprocess.run(
                    ['/bin/sh', '-eu', '-c', 'offline_selection_require_artifact() (' + body + '\n)\n' + script],
                    env={'ROOT': name, 'PIN': digest, 'MAXIMUM': str(maximum),
                         'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, cwd=root,
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            self.assertNotEqual(invoke().returncode, 0)
            self.assertFalse((verified / digest).exists())
            obj.write_bytes(b'fixture')
            self.assertEqual(invoke().returncode, 0)
            self.assertEqual(invoke().returncode, 0)
            self.assertEqual((root / 'calls').read_text().splitlines(), ['hash', 'hash'])
            self.assertNotEqual(invoke(2).returncode, 0)


if __name__ == '__main__':
    unittest.main()
