"""Synthetic external artifact admission: never mount, fetch or run installers."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import hashlib
import os
import subprocess
import tempfile
import unittest

SEED = Path(__file__).resolve().parents[1]
MODULE = SEED / 'scripts/common/modules/external-storage.sh'


class CachePublicationTests(unittest.TestCase):
    def invoke(self, contents, expected, existing=None):
        source = MODULE.read_text()
        body = source.split('installer_artifact_publish_verified() (', 1)[1].split('\n)\n', 1)[0]
        record_use = source.split('external_artifact_record_use() (', 1)[1].split('\n)\n', 1)[0]
        with tempfile.TemporaryDirectory(prefix='artifact-publication-') as name:
            root = Path(name)
            objects = root / 'artifacts' / 'objects'
            objects.mkdir(parents=True)
            candidate = root / 'candidate'
            candidate.write_bytes(contents)
            digest = hashlib.sha256(expected).hexdigest()
            target = objects / digest
            if existing is not None:
                target.write_bytes(existing)
                target.chmod(0o600)
            driver = r'''
source_network_acquisition_allowed() { return 0; }
external_digest_valid() { [ "$1" = "$PIN" ]; }
external_cache_mount_root() { printf '%s\n' "$ROOT"; }
external_artifact_directory() { printf '%s\n' "$ROOT/artifacts/objects"; }
external_regular_size() { [ -f "$1" ] && [ ! -L "$1" ] && wc -c <"$1"; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_cache_space_allows() { return 0; }
external_artifact_digest_matches() {
    value=$(sha256sum <"$1") || return 1
    [ "${value%% *}" = "$2" ]
}
installer_offline_retain_artifact_digest() { printf '%s\n' "$2" >>"$ROOT/retained"; }
installer_artifact_publish_verified "$PIN" "$ROOT/candidate" 1024
'''
            result = subprocess.run(
                ['/bin/sh', '-eu', '-c', 'external_artifact_record_use() (' + record_use + '\n)\n'
                 + 'installer_artifact_publish_verified() (' + body + '\n)\n' + driver],
                env={'ROOT': name, 'PIN': digest, 'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                cwd=root, stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            return result.returncode, target.read_bytes() if target.exists() else None, \
                (root / 'retained').exists(), list(objects.glob('.partial.*'))

    def test_only_destination_bytes_matching_pin_are_published(self):
        self.assertEqual(self.invoke(b'correct', b'correct'), (0, b'correct', True, []))
        status, data, retained, leftovers = self.invoke(b'corrupt', b'correct')
        self.assertNotEqual(status, 0)
        self.assertIsNone(data)
        self.assertFalse(retained)
        self.assertEqual(leftovers, [])

    def test_corrupt_existing_object_is_repaired_only_with_verified_bytes(self):
        self.assertEqual(self.invoke(b'correct', b'correct', b'corrupt'),
                         (0, b'correct', True, []))
        status, data, retained, leftovers = self.invoke(b'invalid', b'correct', b'corrupt')
        self.assertNotEqual(status, 0)
        self.assertEqual(data, b'corrupt')
        self.assertFalse(retained)
        self.assertEqual(leftovers, [])


if __name__ == '__main__':
    unittest.main()
