"""Isolated behavioral fixtures for descriptor-relative managed workflow I/O."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import fcntl
import importlib.util
import os
import stat
import tempfile
import unittest
from unittest.mock import patch

SOURCE = (Path(__file__).resolve().parents[1] /
          'hooks/target/usr/local/lib/common/python3/dist-packages/managed_workflows/fs.py')
SPEC = importlib.util.spec_from_file_location('fixture_managed_workflows_fs', SOURCE)
fs = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(fs)


class ManagedWorkflowFilesystemFixtures(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='managed-workflow-fs-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def test_descriptor_relative_reads_reject_links_special_files_and_unsafe_paths(self):
        with fs.Tree(self.root, private=True) as tree:
            tree.write('nested/value', b'exact', mode=0o600)
            self.assertEqual(tree.read('nested/value', 5), b'exact')
            self.assertIsNone(tree.read('missing', missing=True))
            with self.assertRaises(ValueError):
                tree.read('nested/value', 4)
            for name in ('', '.', '..', '../escape', '/absolute', 'nested//value',
                         'nested/./value', 'nested/value/', 'bad\nname'):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    tree.read(name)
            (self.root / 'alias').symlink_to('nested/value')
            with self.assertRaises(OSError):
                tree.read('alias')
            (self.root / 'directory-alias').symlink_to('nested')
            with self.assertRaises(OSError):
                tree.read('directory-alias/value')
            os.link(self.root / 'nested/value', self.root / 'hardlink')
            with self.assertRaises(ValueError):
                tree.read('nested/value')
            (self.root / 'hardlink').unlink()
            os.mkfifo(self.root / 'fifo', 0o600)
            with self.assertRaises(ValueError):
                tree.read('fifo')
            (self.root / 'nested/value').chmod(0o666)
            with self.assertRaises(ValueError):
                tree.read('nested/value')

    def test_publication_copy_and_no_clobber_preserve_exact_bytes_and_modes(self):
        with fs.Tree(self.root, private=True) as tree:
            identity = {}
            payload = b'\x00fixture\xff' * 150000
            tree.write('source', payload, publication=identity)
            info = (self.root / 'source').stat()
            self.assertEqual(identity['source'], (info.st_dev, info.st_ino))
            self.assertEqual(stat.S_IMODE(info.st_mode), 0o600)
            with self.assertRaises(FileExistsError):
                tree.write('source', b'wrong', replace=False)
            self.assertEqual(tree.read('source'), payload)
            tree.copy('dest/copy', tree, 'source', mode=0o640)
            self.assertEqual(tree.read('dest/copy'), payload)
            self.assertEqual(stat.S_IMODE((self.root / 'dest/copy').stat().st_mode), 0o640)
            with self.assertRaises(ValueError):
                tree.copy('dest/copy', tree, 'source', limit=len(payload)-1)
            self.assertEqual(tree.read('dest/copy'), payload)
            tree.put_json('state.json', {'state': 'ready'})
            self.assertEqual(tree.json('state.json'), {'state': 'ready'})
            tree.write('state.json', None)
            self.assertEqual(tree.json('state.json', 'missing'), 'missing')
            self.assertEqual(list(self.root.rglob('.managed-*')), [])

    def test_lock_keeps_inode_and_rejects_replaced_name_before_admission(self):
        with fs.Tree(self.root, private=True) as tree:
            with tree.lock('operation.lock'):
                identity = (self.root / 'operation.lock').stat().st_ino
                with self.assertRaises(RuntimeError):
                    with tree.lock('operation.lock'):
                        self.fail('second lock owner admitted')
            with tree.lock('operation.lock'):
                self.assertEqual((self.root / 'operation.lock').stat().st_ino, identity)
            real_flock = fcntl.flock

            def replace_during_admission(fd, flags):
                real_flock(fd, flags)
                (self.root / 'operation.lock').rename(self.root / 'old.lock')
                (self.root / 'operation.lock').touch(mode=0o600)

            with patch.object(fs.fcntl, 'flock', side_effect=replace_during_admission):
                with self.assertRaises(ValueError):
                    with tree.lock('operation.lock'):
                        self.fail('lock on replaced inode admitted')
            with tree.lock('operation.lock'):
                self.assertNotEqual((self.root / 'operation.lock').stat().st_ino, identity)
            os.link(self.root / 'operation.lock', self.root / 'alias.lock')
            with self.assertRaises(ValueError):
                with tree.lock('operation.lock'):
                    self.fail('hardlinked lock admitted')
