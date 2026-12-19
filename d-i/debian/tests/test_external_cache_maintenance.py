"""Guarded installer cache-maintenance fixtures. No device or mount access."""
from pathlib import Path
import os
import subprocess
import sys
import tempfile
import time
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

SOURCE = Path(__file__).resolve().parents[1] / 'scripts/common/modules/external-storage.sh'


@unittest.skipUnless(os.geteuid() == 0, 'private cache ownership fixture requires root')
class ExternalCacheMaintenanceTests(unittest.TestCase):
    def test_prune_only_expired_direct_digest_objects(self):
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            directory = root / 'artifacts' / 'objects'
            directory.mkdir(parents=True, mode=0o700)
            expired, recent, unknown = (directory / n for n in ('a'*64, 'b'*64, 'not-an-object'))
            for path in (expired, recent, unknown):
                path.write_bytes(b'fixture')
                path.chmod(0o600)
            outside = root / 'outside'
            outside.write_bytes(b'preserve')
            indirect = directory / ('c'*64)
            indirect.symlink_to(outside)
            old = time.time() - 100*86400
            for path in (expired, unknown):
                os.utime(path, (old, old))
            body = r'''
set -eu
. "$1"
root=$2
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ] && [ "$(stat -c '%u:%g:%a:%h' "$1")" = 0:0:600:1 ]; }
installer_runtime_state_dir() { printf '%s\n' "$root"; }
installer_info() { :; }
external_cache_prune_dir "$root" "$root/artifacts/objects" object 90 expiry
'''
            result = subprocess.run(['/bin/sh', '-c', body, 'sh', str(SOURCE), str(root)],
                                    text=True, capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse(expired.exists())
            self.assertTrue(recent.exists())
            self.assertTrue(unknown.exists())
            self.assertTrue(indirect.is_symlink())
            self.assertEqual(outside.read_bytes(), b'preserve')


    def test_cache_key_generation_uses_target_csprng_without_installer_od(self):
        # Intercept the exact target boundary, not a real chroot or CSPRNG.
        script = r'''
set -eu
. "$1"
installer_run_bounded() {
    [ "$#" -eq 12 ] || return 90
    [ "$1" = 10 ] && [ "$2" = chroot ] && [ "$3" = /fixture-target ] &&
      [ "$4" = /usr/bin/env ] && [ "$5" = -i ] &&
      [ "$6" = PATH=/usr/bin:/bin ] && [ "$7" = LC_ALL=C ] &&
      [ "$8" = /usr/bin/python3 ] && [ "$9" = -I ] &&
      [ "${10}" = -B ] && [ "${11}" = -c ] &&
      [ "${12}" = 'import secrets; print(secrets.token_hex(32))' ] || return 91
    [ "$FAIL" = 0 ] || return 42
    printf '%064d\n' 1
}
od() { return 99; }
external_cache_generate_auth_key
'''
        for target, fail, expected in (('/fixture-target', '0', 0),
                                       ('/fixture-target', '1', 42),
                                       ('/', '0', 1), ('', '0', 1)):
            with self.subTest(target=target, fail=fail):
                result = subprocess.run(['/bin/sh', '-c', script, 'sh', str(SOURCE)],
                    env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'TARGET_ROOT': target,
                         'DIR_USR_BIN': '/usr/bin', 'DIR_BIN': '/bin', 'FAIL': fail},
                    text=True, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual(result.stdout, '0' * 63 + '1\n' if expected == 0 else '')

    def test_automatic_cache_key_lifecycle(self):
        # No actual media, kernel random device or sync operation is used.
        script = r'''
set -eu
. "$1"
external_cache_mount_root() { printf '%s\n' "$FIXTURE_ROOT"; }
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1" | awk '{print $1}'; }
installer_secret_asset_path() { printf '%s\n' "$FIXTURE_ROOT/independent"; }
source_network_acquisition_allowed() { [ "$MODE" = online ]; }
external_cache_space_allows() { [ "$SPACE" = yes ]; }
external_cache_generate_auth_key() { printf '%s' "$GENERATED"; }
sync() { :; }
external_cache_auth_key "$FIXTURE_ROOT"
'''
        with tempfile.TemporaryDirectory() as name:
            root = Path(name)
            metadata = root / 'metadata'
            metadata.mkdir(mode=0o700)
            key = metadata / 'native-cache.key'
            independent = root / 'independent'

            def run(mode='online', generated='a' * 64, space='yes', **settings):
                return subprocess.run(
                    ['/bin/sh', '-c', script, 'sh', str(SOURCE)],
                    env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                         'FIXTURE_ROOT': str(root), 'MODE': mode,
                         'GENERATED': generated, 'SPACE': space, **settings},
                    text=True, capture_output=True, timeout=10)

            self.assertNotEqual(run(mode='offline').returncode, 0)
            self.assertNotEqual(run(space='no').returncode, 0)
            self.assertNotEqual(run(generated='short').returncode, 0)
            self.assertNotEqual(run(EXTERNAL_CACHE_ARTIFACTS='false').returncode, 0)
            self.assertFalse(key.exists())
            result = run()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), str(key))
            self.assertEqual(key.read_text(), 'a' * 64)
            self.assertEqual(key.stat().st_mode & 0o777, 0o600)
            before = key.stat()
            self.assertEqual(run(generated='b' * 64).returncode, 0)
            self.assertEqual(run(mode='offline').returncode, 0)
            self.assertEqual(key.read_text(), 'a' * 64)
            self.assertEqual(key.stat().st_ino, before.st_ino)
            independent.write_text('c' * 64 + '\n')
            self.assertEqual(run().stdout.strip(), str(independent))
            independent.write_text('invalid')
            self.assertNotEqual(run().returncode, 0)
            independent.unlink()
            key.write_text('invalid')
            self.assertNotEqual(run(mode='offline').returncode, 0)
            self.assertEqual(key.read_text(), 'invalid')
            self.assertEqual(run(generated='b' * 64).returncode, 0)
            self.assertEqual(key.read_text(), 'b' * 64)
            key.unlink()
            outside = root / 'outside'
            outside.write_text('preserve')
            key.symlink_to(outside)
            self.assertNotEqual(run().returncode, 0)
            self.assertTrue(key.is_symlink())
            self.assertEqual(outside.read_text(), 'preserve')
            self.assertEqual(list(metadata.iterdir()), [key])

    def test_retention_master_and_requested_mode_gate_both_eviction_paths(self):
        # Record pruning decisions without mounting or deleting anything.
        script = r'''
set -eu
. "$1"
source_installation_mode_requested() { printf '%s\n' "$MODE"; }
external_cache_mount_root() { printf '%s\n' /fixture; }
external_private_directory() { return 0; }
external_cache_space_allows() { return 1; }
external_cache_pressure_needed() { return 0; }
external_cache_prune_dir() { printf '%s|%s|%s\n' "$3" "$4" "$5"; }
installer_warn() { :; }
installer_external_cache_maintain "$PHASE"
'''
        cases = [
            ({'EXTERNAL_CACHE_RETENTION': 'false'}, 'online', 'finish', []),
            ({'EXTERNAL_CACHE_RETENTION': 'false', 'EXTERNAL_CACHE_RETENTION_OFFLINE': 'true'},
             'offline', 'early', []),
            ({}, 'prefer-offline', 'finish', []),
            ({}, 'offline', 'early', []),
            ({'EXTERNAL_CACHE_RETENTION_ONLINE': 'false'}, 'online', 'early', []),
            ({'EXTERNAL_CACHE_RETENTION_PRESSURE': 'false',
              'EXTERNAL_CACHE_RETENTION_ONLINE_DAYS': '0'}, 'online', 'finish', []),
            ({'EXTERNAL_CACHE_RETENTION_PREFER_OFFLINE': 'true',
              'EXTERNAL_CACHE_RETENTION_PREFER_OFFLINE_DAYS': '7',
              'EXTERNAL_CACHE_RETENTION_PRESSURE': 'false'}, 'prefer-offline', 'finish',
             ['object|7|expiry', 'object|7|expiry', 'hint|7|expiry', 'artifact-hint|7|expiry']),
            ({'EXTERNAL_CACHE_RETENTION_OFFLINE': 'true'}, 'offline', 'early',
             ['object|0|pressure', 'object|0|pressure']),
        ]
        for settings, mode, phase, expected in cases:
            with self.subTest(settings=settings, mode=mode, phase=phase):
                result = subprocess.run(
                    ['/bin/sh', '-c', script, 'sh', str(SOURCE)],
                    env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'MODE': mode, 'PHASE': phase, **settings},
                    text=True, capture_output=True, timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), expected)


if __name__ == '__main__':
    unittest.main()
