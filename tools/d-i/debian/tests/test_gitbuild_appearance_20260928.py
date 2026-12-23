#!/usr/bin/python3
"""Offline regression tests for the managed build and appearance boundaries."""
from __future__ import annotations

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import contextlib
import errno
import fcntl
import gzip
import hashlib
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import tempfile
import tarfile
import time
import types
import unittest
from unittest import mock
import xml.etree.ElementTree as ET
import zipfile

SEED = Path(__file__).resolve().parents[1]
TARGET = SEED / 'hooks/target'
LIB = TARGET / 'usr/local/lib/desktop/python3/dist-packages'
sys.path.insert(0, str(LIB))
_isolation_sys.path.insert(0, str(SEED / 'hooks/target/usr/local/lib/common/python3/dist-packages'))
_isolation_sys.path.insert(0, str(SEED / 'scripts/desktop'))
from managed_workflows.fs import Tree, open_directory, parts
from managed_workflows import process
from gitbuild import core, cli as build_cli, worker, publish, import_local
from appearance_setup import theme_archive, theme_assets, theme_resources
from payload_fixture import read_text, logging_text
from theme_fixture import render_theme_defaults

JOB = '20260928T120000-0123456789ab'


def checksum_field(files):
    return 'Checksums-Sha256:\n' + ''.join(' ' + hashlib.sha256(data).hexdigest() + ' ' +
                                         str(len(data)) + ' ' + name + '\n'
                                         for name, data in files.items())


def fixture_bundle(parent):
    job = parent / JOB
    job.mkdir(mode=0o700)
    (job / 'artifacts').mkdir(mode=0o700)
    files = {'hello_1.0.orig.tar.xz': b'upstream', 'hello_1.0-1.debian.tar.xz': b'packaging',
             'hello_1.0-1_amd64.deb': b'!<arch>\nfixture'}
    files['hello_1.0-1.dsc'] = ('Source: hello\n' + checksum_field({k: v for k, v in files.items() if k.endswith('.xz')})).encode()
    files['hello_1.0-1_amd64.buildinfo'] = checksum_field({k: v for k, v in files.items() if k.endswith('.deb')}).encode()
    files['hello_1.0-1_source.changes'] = checksum_field({k: v for k, v in files.items() if k.endswith(('.dsc', '.xz'))}).encode()
    files['hello_1.0-1_amd64.changes'] = checksum_field({k: v for k, v in files.items() if k.endswith(('.deb', '.buildinfo'))}).encode()
    with Tree(job) as tree:
        tree.put_json('job.json', {'schema': 1, 'kind': 'binary', 'status': 'pending'})
        for name, data in files.items():
            tree.write('artifacts/' + name, data)
    core.record_artifacts(job)
    return job


class Temporary(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)


class FilesystemTests(Temporary):
    def test_search_only_pki_parents_keep_store_io_readable(self):
        pki = self.root / 'pki'; pki.mkdir(mode=0o711)
        exports = pki / 'exports'; exports.mkdir(mode=0o711)
        store = exports / 'ssh'; store.mkdir(mode=0o700)
        protected = {(info.st_dev, info.st_ino) for info in (pki.stat(), exports.stat())}
        original_open = os.open
        def fixture_open(path, flags, *args, **options):
            fd = original_open(path, flags, *args, **options)
            info = os.fstat(fd)
            # Explicitly emulate the desktop user's missing read permission,
            # even when the disposable test image runs as root. Only these
            # two owned fixture directories receive the simulated denial.
            if not flags & os.O_PATH and (info.st_dev, info.st_ino) in protected:
                os.close(fd)
                raise PermissionError(errno.EACCES, 'fixture parent forbids listing', path)
            return fd
        with mock.patch('managed_workflows.fs.os.open', side_effect=fixture_open):
            with Tree(store, private=True) as tree, tree.lock('operation.lock'):
                tree.write('identity.pub', b'fixture public key')
                tree.copy('copy.pub', tree, 'identity.pub')
                self.assertEqual(tree.read('copy.pub'), b'fixture public key')
                self.assertIn('identity.pub', os.listdir(tree.fd))
                os.fsync(tree.fd)

    def test_metadata_directory_fd_does_not_require_listing(self):
        fd = open_directory(self.root, readable=False)
        try:
            self.assertEqual(os.fstat(fd).st_ino, self.root.stat().st_ino)
            self.assertTrue(fcntl.fcntl(fd, fcntl.F_GETFL) & os.O_PATH)
            with self.assertRaises(OSError) as failure:
                os.listdir(fd)
            self.assertEqual(failure.exception.errno, errno.EBADF)
        finally:
            os.close(fd)

    def test_absolute_directory_walk_refuses_symlink_components(self):
        directory = self.root / 'directory'; directory.mkdir()
        child = directory / 'child'; child.mkdir()
        link = self.root / 'link'; link.symlink_to(directory, target_is_directory=True)
        for path in (link, link / 'child'):
            for readable in (True, False):
                with self.subTest(path=path, readable=readable), self.assertRaises(OSError):
                    fd = open_directory(path, readable=readable)
                    os.close(fd)

    def test_atomic_read_write_copy_and_delete(self):
        with Tree(self.root) as tree:
            tree.write('a/one', b'content')
            tree.copy('b/two', tree, 'a/one')
            self.assertEqual(tree.read('b/two'), b'content')
            tree.write('b/two', None)
            self.assertIsNone(tree.read('b/two', missing=True))
            self.assertFalse(list(self.root.rglob('.managed-*')))

    def test_paths_are_strictly_relative(self):
        for value in ('', '.', '/etc/passwd', '../file', './file', 'a//file', 'a/../file', 'a\nfile'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                parts(value)

    def test_symlink_parent_and_leaf_refused(self):
        outside = self.root / 'outside'; outside.mkdir()
        (outside / 'secret').write_bytes(b'secret')
        (self.root / 'link').symlink_to(outside, target_is_directory=True)
        (self.root / 'file').symlink_to(outside / 'secret')
        with Tree(self.root) as tree:
            for name in ('link/secret', 'file'):
                with self.subTest(name=name), self.assertRaises((ValueError, OSError)):
                    tree.read(name)
                with self.assertRaises((ValueError, OSError)):
                    tree.write(name, b'bad')
        self.assertEqual((outside / 'secret').read_bytes(), b'secret')

    def test_hardlinks_fifo_and_shared_files_refused(self):
        (self.root / 'plain').write_bytes(b'bytes')
        os.link(self.root / 'plain', self.root / 'hardlink')
        os.mkfifo(self.root / 'fifo')
        (self.root / 'shared').write_bytes(b'bytes'); (self.root / 'shared').chmod(0o666)
        with Tree(self.root) as tree:
            for name in ('plain', 'hardlink', 'fifo', 'shared'):
                with self.subTest(name=name), self.assertRaises(ValueError):
                    tree.read(name)

    def test_nonblocking_lock(self):
        with Tree(self.root) as tree, tree.lock('work.lock'):
            with self.assertRaises(RuntimeError), tree.lock('work.lock'):
                pass

    def test_private_directory_and_size_limit(self):
        self.root.chmod(0o755)
        with self.assertRaises(ValueError): Tree(self.root, private=True)
        with Tree(self.root) as tree:
            tree.write('data', b'12345')
            with self.assertRaises(ValueError): tree.copy('copy', tree, 'data', limit=4)
            self.assertFalse((self.root / 'copy').exists())

    def test_copy_change_does_not_replace_destination(self):
        with Tree(self.root) as tree:
            tree.write('in', b'initial'); tree.write('out', b'original')
            original = os.fsync
            def changing(fd):
                original(fd)
                with open(self.root / 'in', 'ab') as f: f.write(b'changed')
            with mock.patch('managed_workflows.fs.os.fsync', side_effect=changing), self.assertRaises(ValueError):
                tree.copy('out', tree, 'in')
            self.assertEqual(tree.read('out'), b'original')

    def test_copy_bounds_growth_and_rejects_truncation(self):
        with Tree(self.root) as tree:
            tree.write('in', b'initial'); tree.write('out', b'original')
            metadata = (self.root / 'in').stat()
            for data in (b'initial' + b'excess' * 1000, b'short'):
                stream = io.BytesIO(data)
                with self.subTest(size=len(data)), mock.patch.object(
                        tree, 'open_read', return_value=contextlib.nullcontext((stream, metadata))):
                    with self.assertRaises(ValueError):
                        tree.copy('out', tree, 'in')
                    self.assertLessEqual(stream.tell(), metadata.st_size + 1)
                self.assertEqual(tree.read('out'), b'original')
                self.assertFalse(list(self.root.rglob('.managed-*')))


class SourceTests(Temporary):
    def setUp(self):
        super().setUp()
        self.repo = self.root / 'repo'; self.repo.mkdir()
        subprocess.run(['/usr/bin/git', 'init', '-q', str(self.repo)], check=True)
        (self.repo / '.gitignore').write_text('.env\nignored/\ntarget/\n')
        (self.repo / '.env').write_text('SECRET=private\n')
        (self.repo / 'tracked').write_text('old')
        subprocess.run(['/usr/bin/git', '-C', str(self.repo), 'add', 'tracked', '.gitignore'], check=True)
        (self.repo / 'tracked').write_text('uncommitted edit')
        (self.repo / 'new').write_text('untracked but included')
        self.ctx = object.__new__(core.Context); self.ctx.repo = self.repo

    def test_snapshot_tracks_edits_and_nonignored_files(self):
        destination = self.root / 'snapshot'
        core.snapshot(self.repo, destination, entries=self.ctx.source_files())
        self.assertEqual((destination / 'tracked').read_text(), 'uncommitted edit')
        self.assertTrue((destination / 'new').exists())
        self.assertFalse((destination / '.env').exists())
        self.assertFalse((destination / '.git').exists())

    def test_deleted_tracked_files_are_not_resurrected(self):
        (self.repo / 'tracked').unlink()
        destination = self.root / 'snapshot'
        core.snapshot(self.repo, destination, entries=self.ctx.source_files())
        self.assertFalse((destination / 'tracked').exists())

    def test_internal_symlink_preserved(self):
        (self.repo / 'link').symlink_to('tracked')
        destination = self.root / 'snapshot'
        core.snapshot(self.repo, destination, entries=self.ctx.source_files())
        self.assertEqual(os.readlink(destination / 'link'), 'tracked')

    def test_symlink_to_ignored_file_refused(self):
        (self.repo / 'link').symlink_to('.env')
        with self.assertRaises(ValueError):
            core.snapshot(self.repo, self.root / 'snapshot', entries=self.ctx.source_files())

    def test_external_symlink_refused(self):
        (self.repo / 'link').symlink_to('/etc/passwd')
        with self.assertRaises(ValueError):
            core.snapshot(self.repo, self.root / 'snapshot', entries=self.ctx.source_files())

    def test_gitlink_requires_explicit_flattening(self):
        with mock.patch.object(core, 'checked', return_value='160000 ' + 'a'*40 + ' 0\tsubmodule\0'):
            with self.assertRaisesRegex(ValueError, 'submodules'): self.ctx.source_files()

    def test_workspace_discovery_skips_symlinks_and_build_outputs(self):
        workspace = self.root / 'Workspace'; workspace.mkdir()
        project = workspace / 'group/project'; (project / '.git').mkdir(parents=True)
        skipped = workspace / 'target/hidden'; (skipped / '.git').mkdir(parents=True)
        (workspace / 'linked').symlink_to(self.repo, target_is_directory=True)
        self.assertEqual(core.workspace_repositories(workspace), [project])

    def test_orig_is_reproducible_and_excludes_packaging(self):
        source = self.root / 'hello-1.0'; source.mkdir()
        (source / 'debian').mkdir(); (source / 'debian/control').write_text('excluded')
        (source / 'main').write_text('included')
        a, b = self.root / 'one.tar.xz', self.root / 'two.tar.xz'
        worker.orig_archive(source, a, 123456789)
        worker.orig_archive(source, b, 123456789)
        self.assertEqual(a.read_bytes(), b.read_bytes())
        import tarfile
        with tarfile.open(a) as archive:
            self.assertEqual(archive.getnames(), ['hello-1.0', 'hello-1.0/main'])
        with self.assertRaises(ValueError): worker.orig_archive(source, a, 123456789)


class BuildTests(Temporary):
    def setUp(self):
        super().setUp()
        self.job = self.root / JOB; (self.job / 'work/hello-1.0').mkdir(parents=True)
        self.cache = self.root / 'cache'; self.cache.mkdir()

    def commands(self, kind, **extra):
        return worker.build_commands({'kind': kind, 'source': 'hello-1.0', 'jobs': 2, 'epoch': 123, **extra},
                                     self.job, self.cache, 'amd64')

    def test_debmake_native_and_quilt(self):
        for fmt, flags in (('native', ['-n']), ('quilt', ['-r', '1'])):
            command = self.commands('init', package='hello', version='1.0', name='A Developer', email='a@example.org', format=fmt)[0]
            self.assertIn('/usr/bin/debmake', command)
            self.assertEqual(command[-len(flags):], flags)
            self.assertNotIn('--enable-network', command)

    def test_local_sandbox_exposes_work_not_control_or_credentials(self):
        command = self.commands('local')[0]
        self.assertIn('--unshare-all', command)
        self.assertIn('--cap-drop', command)
        index = command.index('--bind')
        self.assertEqual(command[index+1:index+3], [str(self.job / 'work'), '/build'])
        self.assertNotIn(str(self.job / 'home'), command)
        self.assertIn('HOME=/home/build', command)
        self.assertIn('-j2', command)

    def test_source_generation_does_not_run_host_rules_clean(self):
        for kind in ('source', 'binary'):
            command = self.commands(kind)[0]
            for flag in ('-S', '-sa', '-us', '-uc', '-nc', '-d'): self.assertIn(flag, command)

    def test_bootstrap_streams_tar_without_access_to_private_output_path(self):
        command = self.commands('bootstrap')[0]
        self.assertEqual(command[-3:], ['forky', '-', 'https://deb.debian.org/debian'])
        self.assertIn('--mode=unshare', command)
        self.assertIn('--include=ca-certificates', command)

    def test_unknown_operation_and_unsafe_source_refused(self):
        with mock.patch.object(worker, 'validate_job'), mock.patch.object(worker, 'verified_artifacts', return_value=[]):
            with self.assertRaises(ValueError): self.commands('unknown')
        with self.assertRaises(ValueError): self.commands('local', source='../escape')

    def test_all_inspection_menu_actions_make_expected_commands(self):
        parent = self.root / 'bundles'; parent.mkdir()
        job = fixture_bundle(parent)
        with mock.patch.object(worker, 'validate_job'):
            for kind, exe in (('lintian', '/usr/bin/lintian'), ('inspect', '/usr/bin/dpkg-deb'), ('autopkgtest', '/usr/bin/autopkgtest')):
                command = self.commands(kind, bundle=str(job))[0]
                self.assertEqual(command[0], exe)
                if kind == 'autopkgtest':
                    self.assertIn('--tarball=' + str(self.cache / 'forky-amd64.tar'), command)
                    self.assertIn('unshare', command)
        self.assertIn('/usr/bin/dpkg-checkbuilddeps', self.commands('deps')[0])

    def test_requires_enforcing_profile(self):
        for value in ('unconfined', 'gitbuild-worker (complain)', 'other (enforce)'):
            with mock.patch.object(Path, 'read_text', return_value=value), self.assertRaises(ValueError):
                worker.require_confinement()
        with mock.patch.object(Path, 'read_text', return_value='gitbuild-worker (enforce)\n'):
            worker.require_confinement()

    def test_environment_drops_injection_and_session_authority(self):
        with mock.patch.dict(os.environ, {'PYTHONPATH': '/evil', 'LD_PRELOAD': '/evil', 'GIT_CONFIG_COUNT': '1',
                                         'DISPLAY': ':0', 'DBUS_SESSION_BUS_ADDRESS': 'secret'}):
            env = process.environment()
        self.assertFalse({'PYTHONPATH', 'LD_PRELOAD', 'GIT_CONFIG_COUNT', 'DISPLAY', 'DBUS_SESSION_BUS_ADDRESS'} & env.keys())

    def test_checked_preserves_explicit_empty_environment(self):
        with mock.patch.object(process.subprocess, 'run', return_value=subprocess.CompletedProcess([], 0)) as run:
            process.checked(['/usr/bin/true'], env={})
        self.assertEqual(run.call_args.kwargs['env'], {})

    def test_checked_capture_multiplexes_output_and_bounded_input(self):
        code = ("import sys; sys.stdout.buffer.write(b'x'*200000); sys.stdout.flush(); "
                "sys.stderr.buffer.write(b'y'*200000); sys.stderr.flush(); "
                "print(len(sys.stdin.buffer.read()))")
        output = process.checked(['/usr/bin/python3', '-I', '-c', code],
                                 env={'LC_ALL': 'C.UTF-8'}, capture=True,
                                 input='z' * 1000000, timeout=5)
        self.assertEqual(output, 'x' * 200000 + '1000000\n')

    def test_checked_capture_preserves_text_newlines_unicode_and_nul(self):
        code = "import os; os.write(1,b'\\xc3\\xa9\\r\\nA\\rB\\x00')"
        output = process.checked(['/usr/bin/python3', '-I', '-c', code],
                                 env={'LC_ALL': 'C.UTF-8'}, capture=True, timeout=5)
        self.assertEqual(output, '\u00e9\nA\nB\0')

    def test_checked_capture_handles_empty_input_and_early_stdin_close(self):
        for value in ('', 'x' * 1000000):
            with self.subTest(input_bytes=len(value)):
                code = 'import os; os.close(0); os.write(1,b"complete")'
                self.assertEqual(process.checked(['/usr/bin/python3', '-I', '-c', code],
                                 env={}, capture=True, input=value, timeout=5), 'complete')

    def test_checked_capture_bounds_both_output_streams(self):
        for stream in (1, 2):
            with self.subTest(stream=stream), mock.patch.object(process, 'MAX_CAPTURE_BYTES', 4096):
                code = f'import os,time; os.write({stream}, b"x"*20000); time.sleep(30)'
                start = time.monotonic()
                with self.assertRaisesRegex(process.CommandError, 'output exceeds the limit'):
                    process.checked(['/usr/bin/python3', '-I', '-c', code],
                                    env={}, capture=True, timeout=5)
                self.assertLess(time.monotonic() - start, 4)

    def test_checked_capture_honors_per_call_output_limit(self):
        with mock.patch.object(process, 'MAX_CAPTURE_BYTES', 4096):
            code = 'import os,time; os.write(1,b"x"*2048); time.sleep(30)'
            start = time.monotonic()
            with self.assertRaisesRegex(process.OutputLimitError, 'output exceeds the limit'):
                process.checked(['/usr/bin/python3', '-I', '-c', code], env={},
                                capture=True, timeout=5, max_output_bytes=1024)
            self.assertLess(time.monotonic() - start, 4)
            with mock.patch.object(process.subprocess, 'Popen') as popen:
                with self.assertRaisesRegex(ValueError, 'output limit'):
                    process.checked(['/fixture/command'], capture=True, env={},
                                    max_output_bytes=0)
                popen.assert_not_called()

    def test_checked_capture_failure_does_not_expose_captured_output(self):
        code = 'import sys; print("fixture-private-data", file=sys.stderr); sys.exit(17)'
        with self.assertRaisesRegex(process.CommandError, 'status 17') as caught:
            process.checked(['/usr/bin/python3', '-I', '-c', code],
                            env={}, capture=True, timeout=5)
        self.assertNotIn('fixture-private-data', str(caught.exception))

    def test_checked_capture_inherited_pipe_deadline_kills_remaining_group(self):
        pidfile = self.root / 'descendant.pid'
        code = ('import os,time; child=os.fork(); '
                'os._exit(0) if child else None; '
                f'open({str(pidfile)!r},"w").write(str(os.getpid())); time.sleep(30)')
        start = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            process.checked(['/usr/bin/python3', '-I', '-c', code],
                            env={}, capture=True, timeout=1)
        self.assertLess(time.monotonic() - start, 4)
        self.assertTrue(pidfile.is_file())
        state = Path('/proc') / pidfile.read_text() / 'stat'
        if state.exists():
            self.assertEqual(state.read_text().rsplit(')', 1)[1].split()[0], 'Z')

    def test_checked_capture_deadline_also_covers_closed_streams(self):
        code = 'import os,time; os.close(1); os.close(2); time.sleep(30)'
        start = time.monotonic()
        with self.assertRaises(subprocess.TimeoutExpired):
            process.checked(['/usr/bin/python3', '-I', '-c', code],
                            env={}, capture=True, timeout=1)
        self.assertLess(time.monotonic() - start, 4)

    def test_checked_capture_rejects_oversized_input_before_spawn(self):
        for value in ('x' * 5, '\u00e9' * 3):
            with self.subTest(value=value), mock.patch.object(process, 'MAX_CAPTURE_BYTES', 4), \
                    mock.patch.object(process.subprocess, 'Popen') as popen:
                with self.assertRaisesRegex(process.CommandError, 'input exceeds the limit'):
                    process.checked(['/fixture/command'], capture=True, env={}, input=value)
                popen.assert_not_called()

    def test_transient_service_has_cgroup_limits_and_unique_identity(self):
        child = mock.Mock(); child.wait.return_value = 0; child.poll.return_value = 0
        with mock.patch.object(process.subprocess, 'Popen', return_value=child) as popen:
            process.supervised([core.WORKER, str(self.job)], cwd=self.root)
        command = popen.call_args.args[0]
        self.assertIn('--property=KillMode=control-group', command)
        self.assertIn('--collect', command)
        self.assertIn('--expand-environment=no', command)
        self.assertIn('--property=RuntimeMaxSec=28800', command)
        for value in ('TasksMax=4096', 'MemoryMax=75%', 'OOMPolicy=stop', 'MemoryOOMGroup=yes'):
            self.assertIn('--property=' + value, command)
        self.assertRegex(next(x for x in command if x.startswith('--unit=')), r'^--unit=gitbuild-[a-f0-9]{32}\.service$')

    def test_interrupt_stops_exact_service_cgroup(self):
        child = mock.Mock(); child.wait.side_effect = KeyboardInterrupt; child.poll.return_value = 0
        with mock.patch.object(process.subprocess, 'Popen', return_value=child) as popen, \
             mock.patch.object(process.subprocess, 'run') as run, self.assertRaises(KeyboardInterrupt):
            process.supervised([core.WORKER, str(self.job)], cwd=self.root)
        unit = next(x.split('=', 1)[1] for x in popen.call_args.args[0] if x.startswith('--unit='))
        self.assertEqual(run.call_args.args[0], ['/usr/bin/systemctl', '--user', 'stop', unit])

    def test_menu_uses_arrows_and_has_no_shell_interpolation(self):
        result = subprocess.CompletedProcess([], 0, 'Build and test\n')
        with mock.patch.object(build_cli.subprocess, 'run', return_value=result) as run:
            self.assertEqual(build_cli.choose(list(build_cli.MENUS), 'gitbuild'), 'Build and test')
        self.assertEqual(run.call_args.args[0][0], '/usr/bin/fzf')
        self.assertNotIn('shell', run.call_args.kwargs)
        actions = {value for group in build_cli.MENUS.values() for value in group.values()}
        self.assertEqual(actions, worker.KINDS | {'orig', 'review', 'sign', 'aptly', 'obs', 'local-repo', 'repackage', 'artifacts', 'log', 'doctor'})

    def test_menu_distinguishes_cancel_failure_and_unknown_output(self):
        fixture_environment = {'PATH': '/usr/bin:/bin', 'HOME': str(self.root), 'LC_ALL': 'C.UTF-8'}
        picker_environment = mock.patch.object(build_cli, 'environment', return_value=fixture_environment)
        picker_environment.start()
        self.addCleanup(picker_environment.stop)
        for status in (1, 130):
            with self.subTest(status=status), mock.patch.object(build_cli.subprocess, 'run',
                    return_value=subprocess.CompletedProcess([], status, '')):
                self.assertIsNone(build_cli.choose(['Build'], 'Fixture'))
        with mock.patch.object(build_cli.subprocess, 'run',
                return_value=subprocess.CompletedProcess([], 2, '')), self.assertRaises(RuntimeError):
            build_cli.choose(['Build'], 'Fixture')
        with mock.patch.object(build_cli.subprocess, 'run',
                return_value=subprocess.CompletedProcess([], 0, 'unexpected\n')), self.assertRaises(ValueError):
            build_cli.choose(['Build'], 'Fixture')

    def test_desktop_launch_selects_explicit_workspace_repository(self):
        repository = self.root / 'Workspace' / 'project'
        context = mock.MagicMock()
        with mock.patch.object(build_cli, 'Context', side_effect=[core.RepositoryRequired('select'), context]) as constructor, \
             mock.patch('pwd.getpwuid', return_value=types.SimpleNamespace(pw_dir=str(self.root))), \
             mock.patch.object(build_cli, 'workspace_repositories', return_value=[repository]), \
             mock.patch.object(build_cli, 'choose', side_effect=['project', None]), \
             mock.patch.object(build_cli.sys.stdin, 'isatty', return_value=True), \
             mock.patch.object(build_cli.sys.stdout, 'isatty', return_value=True):
            self.assertEqual(build_cli.main([]), 0)
        self.assertEqual(constructor.call_args_list, [mock.call(), mock.call(repository)])
        context.tree.close.assert_called_once_with()


class BundleTests(Temporary):
    def setUp(self):
        super().setUp(); self.job = fixture_bundle(self.root)

    def test_all_descriptors_and_copy_are_verified(self):
        files = core.verified_artifacts(self.job)
        publish.validate_descriptors(files)
        stage = self.root / 'stage'; stage.mkdir(mode=0o700)
        copied = publish.copy_bundle(self.job, stage)
        self.assertEqual({p.name for p in copied}, {p.name for p in files})

    def test_modified_artifact_is_refused(self):
        (self.job / 'artifacts/hello_1.0-1_amd64.deb').write_bytes(b'changed')
        with self.assertRaisesRegex(ValueError, 'changed'): core.verified_artifacts(self.job)

    def test_descriptor_traversal_and_disagreeing_legacy_inventory_refused(self):
        path = self.job / 'artifacts/hello_1.0-1.dsc'
        original = path.read_text()
        path.write_text('Checksums-Sha256:\n ' + 'a'*64 + ' 10 ../secret\n')
        with self.assertRaises(ValueError): core.descriptor_files(path)
        path.write_text(original + 'Files:\n ' + 'a'*32 + ' 1 other_1.deb\n')
        with self.assertRaises(ValueError): core.descriptor_files(path)

    def test_sign_uses_full_fingerprint_no_user_config_and_verifies_signer(self):
        fingerprint = 'A' * 40
        def checked(argv, **kwargs):
            if argv[0] == '/usr/bin/gpg': return '[GNUPG:] VALIDSIG ' + fingerprint + ' fixture ' + fingerprint + '\n'
            return ''
        with mock.patch.object(publish, 'checked', side_effect=checked) as run:
            result = publish.signed_job(self.job, fingerprint)
        invocation = next(call.args[0] for call in run.call_args_list if call.args[0][0].endswith('/debsign'))
        self.assertEqual(invocation[1:4], ['--no-conf', '--no-re-sign', '-k' + fingerprint])
        self.assertEqual(len([p for p in invocation if p.endswith('.changes')]), 2)
        self.assertTrue(core.verified_artifacts(result))
        with self.assertRaises(ValueError): publish.signed_job(self.job, '12345678')

    def test_sign_wrong_signer_marks_job_failed(self):
        with mock.patch.object(publish, 'checked', return_value='[GNUPG:] VALIDSIG ' + 'B'*40 + '\n'):
            with self.assertRaisesRegex(ValueError, 'selected primary key'): publish.signed_job(self.job, 'A'*40)
        states = [json.loads(p.read_text()) for p in self.root.glob('*/job.json') if p.parent != self.job]
        self.assertEqual([s['status'] for s in states], ['failed'])

    def test_root_import_requires_authenticated_nonroot_caller(self):
        for value in ('', '0', '-1', 'not-a-uid'):
            with mock.patch.dict(os.environ, {'PKEXEC_UID': value}), self.assertRaises(ValueError):
                import_local.caller_source('/etc/passwd')


class ThemeArchiveTests(unittest.TestCase):
    @staticmethod
    def archive(rows):
        stream = io.BytesIO()
        with tarfile.open(fileobj=stream, mode='w') as archive:
            for path, value in rows:
                info = tarfile.TarInfo(path)
                if isinstance(value, str):
                    info.type = tarfile.SYMTYPE
                    info.linkname = value
                    archive.addfile(info)
                else:
                    info.size = len(value)
                    archive.addfile(info, io.BytesIO(value))
        return gzip.compress(stream.getvalue())

    def read_archive(self, rows, **options):
        return theme_archive.Archive(self.archive(rows), 'fixture.tar.gz',
                                     deadline=time.monotonic() + 10, **options)

    def test_selected_gtk_data_materializes_internal_links_without_filesystem_links(self):
        source = self.read_archive((('Theme/assets/a.svg', b'<svg/>'),
                                    ('Theme/gtk-4.0/assets', '../assets'),
                                    ('Theme/gtk-4.0/gtk.css', b'entry { color:#ffffff; }'),
                                    ('Theme/gtk-2.0/gtkrc', b'legacy theme')))
        selected = source.tree('Theme/gtk-4.0')
        self.assertEqual(selected['assets/a.svg'], b'<svg/>')
        self.assertIn('gtk.css', selected)
        self.assertNotIn('gtkrc', selected)
        self.assertTrue(all(isinstance(data, bytes) for data in selected.values()))

    def test_archive_traversal_duplicate_and_cyclic_links_are_rejected(self):
        for rows in ((('../escape', b'data'),),
                     (('/absolute', b'data'),),
                     (('Theme/data', b'one'), ('Theme/data', b'two')),
                     (('Theme/link', '../../escape'),)):
            with self.subTest(rows=rows), self.assertRaises(ValueError):
                self.read_archive(rows)
        source = self.read_archive((('Theme/a', 'b'), ('Theme/b', 'a')))
        with self.assertRaisesRegex(ValueError, 'cyclic'):
            source.read('Theme/a')

    def test_expansion_member_and_deadline_budgets_fail_before_publication(self):
        data = self.archive((('Theme/a', b'one'), ('Theme/b', b'two')))
        with mock.patch.object(theme_archive, 'MAX_MEMBERS', 1), self.assertRaisesRegex(ValueError, 'budget'):
            theme_archive.Archive(data, 'fixture.tar.gz', deadline=time.monotonic() + 10)
        with mock.patch.object(theme_archive, 'MAX_ARCHIVE', 100), self.assertRaisesRegex(ValueError, 'size limit'):
            theme_archive.Archive(data, 'fixture.tar.gz', deadline=time.monotonic() + 10)
        with self.assertRaises(TimeoutError):
            theme_archive.Archive(data, 'fixture.tar.gz', deadline=time.monotonic() - 1)

    def test_zip_directory_is_bounded_before_member_allocation(self):
        stream = io.BytesIO()
        with zipfile.ZipFile(stream, 'w') as archive:
            archive.writestr('Theme/gtk-4.0/gtk.css', b'window {}')
            archive.writestr('Theme/gtk-3.0/gtk.css', b'window {}')
        with mock.patch.object(theme_archive, 'MAX_MEMBERS', 1), self.assertRaisesRegex(ValueError, 'directory'):
            theme_archive.Archive(stream.getvalue(), 'fixture.zip', deadline=time.monotonic() + 10)


class ThemeResourceTests(unittest.TestCase):
    def test_desktop_release_archive_pins_are_present_in_every_host_profile(self):
        expected = {
            'LABWC_DESKTOP_THEMES_TAG': 'themes-v0.0.1',
            'LABWC_DESKTOP_THEMES_URL': 'https://github.com/mjcramerz/themes/releases/download/themes-v0.0.1/desktop-themes.tar.gz',
            'LABWC_DESKTOP_THEMES_SHA256': '3954a7573afeb6f47a2bb2ee22c690a84bd9d7ea538aa2ad8909702516105b03',
            'LABWC_WALLPAPERS_TAG': 'wallpapers-v0.0.2',
            'LABWC_WALLPAPERS_URL': 'https://github.com/mjcramerz/themes/releases/download/wallpapers-v0.0.2/wallpapers.tar.gz',
            'LABWC_WALLPAPERS_SHA256': '4259468664eaeb7f42cedfb24b9cae44f6e6a0bd1cca172dd511f67bda6aed12',
        }
        profiles = sorted((SEED / 'hosts/profiles').glob('*.env'))
        self.assertEqual(len(profiles), 10)
        for profile in profiles:
            profile_text = profile.read_text()
            with self.subTest(profile=profile.name):
                for name, value in expected.items():
                    self.assertIn(f'{name}="{value}"', profile_text)
        self.assertFalse((SEED / 'assets/desktop-themes').exists())
        self.assertFalse((SEED / 'hooks/target/usr/share/backgrounds/desktop/wallpapers.tar.gz').exists())

    def test_missing_asset_diagnostic_identifies_target_and_stylesheet(self):
        files = {'gtk-3.0/gtk.css': b'button { background-image:url("assets/unlisted.png"); }'}
        with self.assertRaisesRegex(ValueError, 'missing local asset') as caught:
            theme_resources.materialize(files, deadline=time.monotonic() + 10)
        self.assertIn('gtk-3.0/assets/unlisted.png', str(caught.exception))
        self.assertIn('stylesheet: gtk-3.0/gtk.css', str(caught.exception))

    def test_mocked_resource_namespaces_remain_separate_between_gtk_versions(self):
        files = {
            'gtk-3.0/gtk.css': b'@import url("resource:///org/gnome/theme/gtk.css");',
            'gtk-3.0/gtk.gresource': b'mocked GTK3 bundle',
            'gtk-4.0/gtk.css': b'@import url("resource:///org/gnome/theme/gtk.css");',
            'gtk-4.0/gtk.gresource': b'mocked GTK4 bundle',
        }
        bundles = ({'org/gnome/theme/gtk.css': b'window { color:#111111; }'},
                   {'org/gnome/theme/gtk.css': b'window { color:#222222; }'})
        with mock.patch.object(theme_resources, 'bundle_files', side_effect=bundles):
            result = theme_resources.materialize(files, deadline=time.monotonic() + 10)
        self.assertEqual(result['gtk-3.0/resources/org/gnome/theme/gtk.css'], bundles[0]['org/gnome/theme/gtk.css'])
        self.assertEqual(result['gtk-4.0/resources/org/gnome/theme/gtk.css'], bundles[1]['org/gnome/theme/gtk.css'])
        for version in ('3.0', '4.0'):
            self.assertIn(b'resources/org/gnome/theme/gtk.css', result['gtk-' + version + '/gtk.css'])
            self.assertNotIn('gtk-' + version + '/gtk.gresource', result)

    def test_vendor_css_cannot_fetch_external_or_missing_assets(self):
        for url in ('https://example.invalid/asset.svg', 'file:///etc/passwd',
                    '../../escape.svg', 'missing.svg', 'data:text/html,invalid'):
            css = ('window { background-image:url("' + url + '"); }').encode()
            with self.subTest(url=url), self.assertRaises(ValueError):
                theme_resources.rewrite_css(css, 'gtk-4.0/gtk.css', {},
                                            {'gtk-4.0/gtk.css'}, deadline=time.monotonic() + 10)

    def test_resource_urls_are_relative_to_the_actual_css_file(self):
        css = b'button { background-image:-gtk-recolor(url("resource:///org/gnome/theme/assets/a.svg")); }'
        path = 'gtk-4.0/resources/org/gnome/theme/gtk.css'
        target = 'gtk-4.0/resources/org/gnome/theme/assets/a.svg'
        result = theme_resources.rewrite_css(css, path, {'/org/gnome/theme/assets/a.svg': target},
                                            {path, target}, deadline=time.monotonic() + 10)
        self.assertIn(b'url("assets/a.svg")', result)
        self.assertNotIn(b'resource://', result)

    def test_asset_candidate_rejects_gtk2_and_aggregate_overflow(self):
        candidate = theme_assets.Candidate()
        with self.assertRaisesRegex(ValueError, 'prohibited'):
            candidate.add('themes/Labwc-fixture', {'gtk-2.0/gtkrc': b'legacy'})
        candidate = theme_assets.Candidate()
        with mock.patch.object(theme_assets, 'MAX_BYTES', 8), self.assertRaisesRegex(ValueError, 'aggregate'):
            candidate.add('themes/Labwc-fixture', {'gtk-4.0/gtk.css': b'123456789'})
        self.assertEqual(candidate.directories, {})


class IntegrationTests(unittest.TestCase):
    def test_installer_modules_stage_every_new_module(self):
        for package, script in (('gitbuild', 'scripts/late/devops/gitbuild.sh'),):
            text = (SEED / script).read_text()
            for path in (LIB / package).glob('*.py'):
                self.assertRegex(text, r'\b' + re.escape(path.stem) + r'\b')
        self.assertIn('desktop_capture_appearance_defaults', (SEED / 'scripts/desktop/labwc.sh').read_text())
        self.assertIn('devops_stage_gitbuild', (SEED / 'scripts/late/devops/main-orchestration.sh').read_text())

    def test_packaged_dependencies_and_devops_paths_are_wired(self):
        text = (SEED / 'classes/class-addon/devops.cfg').read_text()
        for package in ('sbuild', 'mmdebstrap', 'debmake', 'uidmap', 'autopkgtest', 'fzf', 'fakeroot', 'lintian'):
            self.assertRegex(text, r'\b' + package + r'\b')
        desktop = (SEED / 'classes/class-select/role/desktop.cfg').read_text()
        self.assertIn('python3-tinycss2', desktop)
        environment = (TARGET / 'etc/skel-desktop/.profile.d/71-devops-de.sh').read_text()
        for name in ('GITBUILD_WORKSPACE', 'GITBUILD_CACHE_HOME', 'GITBUILD_STATE_HOME', 'GITBUILD_DISTRIBUTION'):
            self.assertIn(name, environment)

    def test_computer_management_routes_appearance(self):
        text = (TARGET / 'usr/local/bin/labwc-computer-management').read_text()
        self.assertIn('Desktop Appearance', text)
        self.assertIn('labwc-desktop-appearance', text)

    def test_polkit_paths_are_exact_and_require_authentication(self):
        for name, helper in (('desktop-appearance', 'labwc-appearance-greeter'), ('gitbuild-import', 'gitbuild-import-local')):
            root = ET.parse(TARGET / ('usr/share/polkit-1/actions/org.labwc.' + name + '.policy')).getroot()
            action = root.find('action')
            self.assertEqual(action.find('annotate').text.strip(), '/usr/local/libexec/' + helper)
            self.assertEqual(action.find('defaults/allow_active').text, 'auth_admin_keep')
            self.assertEqual(action.find('defaults/allow_any').text, 'no')

    def test_worker_profile_uses_master_mode_and_refuses_unconfined_builds(self):
        text = (TARGET / 'etc/apparmor/modes.conf.tmpl').read_text()
        entries = [line for line in text.splitlines() if line.strip() and not line.lstrip().startswith('#')]
        self.assertIn('__DESKTOP_APPARMOR_STATE__ if-executable gitbuild-worker /usr/local/libexec/gitbuild-worker', entries)
        profile = (TARGET / 'etc/apparmor.d/gitbuild-worker').read_text()
        self.assertIn('profile gitbuild-worker /usr/local/libexec/gitbuild-worker', profile)
        self.assertNotRegex(profile, r'flags=\([^)]*complain')
        self.assertIn('deny /usr/bin/{pkexec,sudo,su} x', profile)
        self.assertIn('gitbuild-worker', (SEED / 'scripts/late/security.sh').read_text())

    @unittest.skipUnless(shutil.which('apparmor_parser'), 'AppArmor parser not installed')
    def test_root_import_can_traverse_caller_home_without_reading_its_secrets(self):
        text = (TARGET / 'etc/apparmor.d/gitbuild').read_text()
        profile = text.split('profile gitbuild-import-local ', 1)[1].split('profile gitbuild-publish ', 1)[0]
        self.assertIn('\n  @{HOME}/ r,', profile)
        self.assertIn('@{HOME}/Workspace/{,**/}target/gitbuild/*/artifacts/*.deb r,', profile)
        self.assertNotIn('@{HOME}/**', profile)
        self.assertNotIn('.gnupg', profile)

    @unittest.skipUnless(shutil.which('apparmor_parser') and
                         Path('/etc/apparmor.d/abstractions/base').is_file() and
                         Path('/usr/share/apparmor-features/features').is_file(),
                         'System AppArmor parser and policy files not installed')
    def test_all_new_and_modified_apparmor_profiles_parse_offline(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            shutil.copytree('/etc/apparmor.d', root, dirs_exist_ok=True)
            for folder in ('abstractions', 'local'):
                source = TARGET / 'etc/apparmor.d' / folder
                if source.is_dir(): shutil.copytree(source, root / folder, dirs_exist_ok=True)
            for name in ('gitbuild', 'gitbuild-worker', 'labwc-appearance', 'desktop-wrappers', 'debugsys'):
                path = root / name; path.write_text(render_theme_defaults(read_text(TARGET / 'etc/apparmor.d' / name)))
                # Offline parsing must neither load policy nor write host caches.
                result = subprocess.run(['apparmor_parser', '-Q', '-K', '-I', str(root), str(path)], capture_output=True, text=True, timeout=30)
                self.assertEqual(result.returncode, 0, result.stderr)

    def test_gitbuild_python_entrypoints_and_native_appearance_publication(self):
        for path in (TARGET / 'usr/local/bin/gitbuild',
                     *(TARGET / 'usr/local/libexec').glob('gitbuild-*')):
            self.assertFalse(path.stat().st_mode & 0o111, str(path))
            self.assertEqual(path.read_text().splitlines()[0], '#!/usr/bin/python3 -IB')
        self.assertIn('"/$path" 0755', (SEED / 'scripts/late/devops/gitbuild.sh').read_text())
        appearance = (SEED / 'scripts/desktop/components/appearance.sh').read_text()
        self.assertIn('cli|cli_main.nim|${DIR_USR_LOCAL_BIN}/labwc-desktop-appearance', appearance)
        self.assertIn('greeter|root_main.nim|${DIR_USR_LOCAL_LIBEXEC}/labwc-appearance-greeter', appearance)
        self.assertIn('"$destination" 0755', appearance)


if __name__ == '__main__':
    unittest.main()
