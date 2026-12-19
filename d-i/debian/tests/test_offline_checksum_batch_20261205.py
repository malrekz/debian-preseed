"""Synthetic checksum batches for immutable offline export trees."""
from pathlib import Path
import hashlib
import os
import subprocess
import sys
import tempfile
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

MODULE = Path(__file__).resolve().parents[1] / 'scripts/common/modules/offline-apt-replay.sh'


class OfflineChecksumBatch(unittest.TestCase):
    def test_selected_bytes_not_presence_only(self):
        source = MODULE.read_text()
        body = source.split('offline_verify_public_tree() (', 1)[1].split('\n)\n', 1)[0]
        with tempfile.TemporaryDirectory(prefix='offline-tree-checksum-') as name:
            root = Path(name)
            mirror = root / 'mirror'
            (mirror / 'objects').mkdir(parents=True)
            data = b'authenticated fixture'
            digest = hashlib.sha256(data).hexdigest()
            obj = mirror / 'objects' / digest
            checks = root / 'checks'
            checks.write_text(f'{digest}  objects/{digest}\n', encoding='ascii')
            program = r'''
installer_info() { :; }
installer_run_bounded() {
    [ "$1" = 900 ] || return 125
    shift
    "$@"
}
offline_verify_public_tree "$MIRROR" "$CHECKS" fixture
'''
            def run():
                return subprocess.run(
                    ['/bin/sh', '-eu', '-c', 'offline_verify_public_tree() (' + body + '\n)\n' + program],
                    cwd=root, env={'MIRROR': str(mirror), 'CHECKS': str(checks),
                                   'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            obj.write_bytes(data)
            self.assertEqual(run().returncode, 0)
            obj.write_bytes(b'x' * len(data))
            self.assertNotEqual(run().returncode, 0)
            obj.unlink()
            self.assertNotEqual(run().returncode, 0)
            checks.write_bytes(b'')
            self.assertNotEqual(run().returncode, 0)


    def test_sealed_receipt_skips_payload_hash_but_unsealed_checks_bytes(self):
        with tempfile.TemporaryDirectory(prefix='offline-sealed-proof-') as name:
            root = Path(name)
            mirror = root / 'mirror'
            (mirror / 'objects').mkdir(parents=True)
            data = b'authenticated fixture'
            digest = hashlib.sha256(data).hexdigest()
            member = mirror / 'objects' / digest
            member.write_bytes(data)
            pin = 'a' * 64
            inventory = root / 'inventory'
            inventory.write_text(f'{digest}|{len(data)}|objects/{digest}\n', encoding='ascii')
            stamp = '2026-12-05 00:00:00.000000000 +0000'
            receipt = (f'cache-tree-proof-v1|{pin}\n'
                       f'objects/{digest}|{len(data)}|1|0|0|444|1|{stamp}|{stamp}\n').encode()
            proof = hashlib.sha256(receipt).hexdigest()
            receipts = root / 'offline/tree-proofs' / pin
            receipts.mkdir(parents=True)
            record = receipts / (proof + '.tsv')
            record.write_bytes(receipt)
            program = r'''
. "$MODULE"
external_digest_valid() { [ "${#1}" = 64 ]; }
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
external_regular_size() { wc -c <"$1"; }
source_verify_sha256() {
    actual=$(sha256sum <"$1") || return 1
    [ "${actual%% *}" = "$2" ]
}
installer_runtime_state_dir() { printf '%s\n' "$ROOT"; }
installer_info() { :; }
installer_run_bounded() {
    [ "$1" = 900 ] || return 125
    printf 'hash\n' >>"$ROOT/hash-calls"
    shift
    "$@"
}
offline_verify_tree_proof "$ROOT" "$ROOT/mirror" "$ROOT/inventory" "$PIN" "$PROOF" fixture public "$SEALED"
'''
            def run(sealed):
                return subprocess.run(
                    ['/bin/sh', '-eu', '-c', program], cwd=root,
                    env={'ROOT': str(root), 'MODULE': str(MODULE), 'PIN': pin,
                         'PROOF': proof, 'SEALED': str(sealed).lower(),
                         'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5)

            self.assertEqual(run(True).returncode, 0)
            self.assertFalse((root / 'hash-calls').exists())
            self.assertEqual(run(False).returncode, 0)
            self.assertEqual((root / 'hash-calls').read_text(), 'hash\n')
            member.write_bytes(b'x' * len(data))
            self.assertNotEqual(run(False).returncode, 0)
            member.unlink()
            self.assertNotEqual(run(False).returncode, 0)
            record.write_bytes(receipt + b'\n')
            self.assertNotEqual(run(True).returncode, 0)


    def test_generation_is_selected_before_all_fast_admission_calls(self):
        selector = MODULE.with_name('offline-snapshot.sh')
        source = selector.read_text()
        body = source.split('offline_selection_prepare() (', 1)[1].split('\n)\n', 1)[0]
        self.assertIn('external_cache_generation_pin "$fsuuid"', body)
        self.assertIn('"$proof" "$sealed"', body)
        self.assertIn('"$work/verified" "$sealed"', body)
        self.assertLess(body.index('sealed=false'), body.index('installer_offline_prepare_bootstrap'))
        self.assertLess(body.index('installer_offline_prepare_artifact_proof'),
                        body.index('installer_offline_prepare_public'))
        self.assertIn('rm -f "$state/offline-cache-generation"', body)


if __name__ == '__main__':
    unittest.main()
