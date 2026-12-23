"""Real native model publication with fixed private fixture downloads.

The privileged implementation is compiled with private, immutable fixture
roots and a synthetic curl executable. No network or installed helper is used.
"""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import fcntl
import hashlib
import os
import shutil
import subprocess
import tempfile
import time
import unittest

from ai_native_fixture import MODEL, build_fixture, environment

CURL = """#!/usr/bin/python3 -IB
import os, pathlib, shutil, sys
root = pathlib.Path(__file__).resolve().parent
target = pathlib.Path(sys.argv[sys.argv.index('--output') + 1])
assert target.is_relative_to(root / 'pool/cache') and target.parent.is_dir()
with (root / 'calls').open('a') as stream:
    stream.write(target.name + '\\n')
if (root / 'replace').exists():
    replacement = target.with_suffix('.replacement')
    shutil.copyfile(root / 'input', replacement)
    os.chmod(replacement, 0o600)
    os.replace(replacement, target)
else:
    shutil.copyfile(root / 'input', target)
"""


@unittest.skipUnless(os.geteuid() == 0, 'root-owned native fixture requires isolated root')
class ModelInstallTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix='native-model-install-')
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name)
        cls.binary = build_fixture('ai-model-install-root', cls.work, MODEL, model=True)

    def setUp(self):
        self.root = self.work / 'case'
        self.root.mkdir(mode=0o700)
        self.addCleanup(shutil.rmtree, self.root)
        (self.root / 'var/lib').mkdir(parents=True, mode=0o700)
        self.curl = self.root / 'curl'
        self.curl.write_text(CURL)
        self.curl.chmod(0o755)
        self.input = self.root / 'input'
        self.calls = self.root / 'calls'
        self.pending = self.root / 'var/lib/ai-model-download/pending'

    def prepare(self, family, magic=None):
        self.models = self.root / 'pool/cache' / family / 'models'
        self.models.mkdir(parents=True, mode=0o2750, exist_ok=True)
        self.models.chmod(0o2750)
        magic = magic if magic is not None else (b'GGUF' if family == 'llama' else b'lmgg')
        self.input.write_bytes(magic + b'x' * (1048576 - len(magic)))
        marker = self.models / f'.installer-{family}-managed'
        marker.write_text(f'managed={family}-models\n')
        marker.chmod(0o600)
        return 'fixture.gguf' if family == 'llama' else 'ggml-fixture.bin'

    def run_model(self, action, family, *args):
        return subprocess.run([str(self.binary), action, family, *args],
                              cwd=self.root, env=environment(self.root), stdin=subprocess.DEVNULL,
                              capture_output=True, text=True, timeout=15)

    def download(self, family, filename, digest=None, size='1048576'):
        return self.run_model('download', family, 'https://huggingface.co/fixture/model/resolve/main/model',
                              filename, digest or hashlib.sha256(self.input.read_bytes()).hexdigest(), size)

    def test_real_partial_validates_and_publishes_once_for_both_families(self):
        for family in ('llama', 'whisper'):
            with self.subTest(family=family):
                filename = self.prepare(family)
                for _ in range(2):
                    result = self.download(family, filename)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.strip(), str(self.models / filename))
                self.assertEqual((self.models / filename).read_bytes(), self.input.read_bytes())
                self.assertEqual((self.models / filename).stat().st_mode & 0o7777, 0o640)
                self.assertFalse(list(self.models.glob('*.partial.*')))
                self.assertFalse(self.pending.exists())
        self.assertEqual(len(self.calls.read_text().splitlines()), 2)

    def test_bad_content_size_digest_and_replaced_inode_never_publish(self):
        for attack in ('magic', 'size', 'digest', 'inode'):
            with self.subTest(attack=attack):
                filename = self.prepare('llama', b'NOPE' if attack == 'magic' else None)
                if attack == 'inode':
                    (self.root / 'replace').touch()
                result = self.download('llama', filename, '0' * 64 if attack == 'digest' else None,
                                       '1048577' if attack == 'size' else '1048576')
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse((self.models / filename).exists())
                if attack == 'inode':
                    # Identity loss is an unknown outcome, not authority to
                    # delete the replacement or dispatch a second writer.
                    self.assertEqual(result.returncode, 3, result.stderr)
                    self.assertTrue(self.pending.exists())
                    self.assertTrue(list(self.models.glob('*.partial.*')))
                    calls = self.calls.read_text()
                    self.assertNotEqual(self.download('llama', filename).returncode, 0)
                    self.assertEqual(self.calls.read_text(), calls)
                else:
                    self.assertFalse(self.pending.exists())
                    self.assertFalse(list(self.models.glob('*.partial.*')))

    def test_prune_uses_writer_lock_restats_and_preserves_recent_partials(self):
        filename = self.prepare('llama')
        active = self.models / f'.{filename}.partial.A_B123'
        stale = self.models / '.stale.gguf.partial.A_B123'
        recent = self.models / '.recent.gguf.partial.A_B123'
        for path in (active, stale, recent):
            path.write_bytes(b'partial')
            path.chmod(0o600)
        for path in (active, stale):
            os.utime(path, (time.time() - 90000,) * 2)
        lock = self.models / f'.{filename}.lock'
        with lock.open('w') as held:
            lock.chmod(0o600)
            fcntl.flock(held, fcntl.LOCK_EX)
            result = self.run_model('prune', 'llama')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), '1')
            self.assertTrue(active.exists())
            self.assertFalse(stale.exists())
            self.assertTrue(recent.exists())
        result = self.run_model('prune', 'llama')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(active.exists())
        self.assertTrue(recent.exists())

    def test_failure_after_publication_is_unknown_and_keeps_verified_final_bytes(self):
        filename = self.prepare('llama')
        (self.root / 'post-publish-fail').touch()
        result = self.download('llama', filename)
        self.assertEqual(result.returncode, 3, result.stderr)
        self.assertIn('outcome unknown', result.stderr)
        self.assertEqual((self.models / filename).read_bytes(), self.input.read_bytes())
        self.assertFalse(list(self.models.glob('*.partial.*')))
        # A retry checks the final bytes instead of dispatching another writer.
        self.assertEqual(self.download('llama', filename).returncode, 0)
        self.assertEqual(len(self.calls.read_text().splitlines()), 1)
