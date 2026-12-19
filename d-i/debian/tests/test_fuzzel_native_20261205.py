"""Compiled Fuzzel supervisor fixtures. Only inert children in an isolated guest."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import fcntl
import importlib.util
import json
import os
import shutil
import signal
import subprocess
import tempfile
import time
import unittest

SEED = Path(__file__).resolve().parents[1]


@unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                     'packaged native compiler required in the isolated guest')
class NativeFuzzelFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = tempfile.TemporaryDirectory(prefix='native-fuzzel-fixture-')
        cls.addClassCleanup(cls.workspace.cleanup)
        cls.work = Path(cls.workspace.name)
        cls.work.chmod(0o755)
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('fuzzel_native_build_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        (cls.work / 'source.nim').write_bytes((SEED / 'scripts/native/labwc-fuzzel-supervisor.nim').read_bytes())
        cls.executable = module.build(cls.work, 'fuzzel-supervisor', test=True)
        cls.executable.chmod(0o755)

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix='session-', dir=self.work)
        self.addCleanup(scratch.cleanup)
        self.base = Path(scratch.name)
        self.base.chmod(0o755)
        self.uid = 65534 if os.geteuid() == 0 else os.getuid()
        self.gid = 65534 if os.geteuid() == 0 else os.getgid()
        self.identity = (dict(user=self.uid, group=self.gid, extra_groups=[])
                         if os.geteuid() == 0 else {})
        self.runtime = self.base / 'runtime'
        self.runtime.mkdir(mode=0o700)
        self.own(self.runtime)
        self.lock_path = self.runtime / 'labwc-fuzzel.lock'
        self.lockfd = os.open(self.lock_path, os.O_CREAT | os.O_RDWR | os.O_CLOEXEC, 0o600)
        self.addCleanup(self.close_lock)
        if os.geteuid() == 0:
            os.fchown(self.lockfd, self.uid, self.gid)
        fcntl.flock(self.lockfd, fcntl.LOCK_EX | fcntl.LOCK_NB)
        self.child = self.base / 'child.py'
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': str(self.base), 'LC_ALL': 'C.UTF-8',
                    'XDG_RUNTIME_DIR': str(self.runtime)}

    def close_lock(self):
        if self.lockfd >= 0:
            os.close(self.lockfd)
            self.lockfd = -1

    def own(self, path):
        if os.geteuid() == 0:
            os.chown(path, self.uid, self.gid)

    def prepare(self, code, *, data=b'', mode='menu', managed=False, nul=False, mapping=None):
        self.child.write_text(code, encoding='utf-8')
        self.child.chmod(0o644)
        stage = self.runtime / 'labwc-fuzzel-menu.abcdefgh'
        stage.mkdir(mode=0o700)
        self.own(stage)
        state = {'argv': [str(self.child)], 'mode': mode, 'scope': 'desktop',
                 'managed': managed, 'nul': nul, 'picker': mode != 'launcher',
                 'mapping': mapping or {}}
        for name, value in (('state.json', json.dumps(state).encode('utf-8')), ('input', data)):
            path = stage / name
            path.write_bytes(value)
            path.chmod(0o600)
            self.own(path)
        return stage, [str(self.executable), '--prepared', str(self.runtime), stage.name, str(self.lockfd)]

    def run_picker(self, code, **kwargs):
        stage, command = self.prepare(code, **kwargs)
        result = subprocess.run(command, env=self.env, pass_fds=(self.lockfd,), **self.identity,
                                capture_output=True, timeout=10)
        self.assertFalse(stage.exists())
        self.assertFalse((self.runtime / 'labwc-fuzzel.pid').exists())
        return result

    def test_prepared_state_cannot_dispatch_development_check(self):
        for option in ('--check-config', '--check-config=yes', '--check', '--ch'):
            with self.subTest(option=option):
                stage, command = self.prepare('print("unexpected dispatch")')
                state = stage / 'state.json'
                document = json.loads(state.read_bytes())
                document['argv'].append(option)
                state.write_text(json.dumps(document), encoding='utf-8')
                result = subprocess.run(command, env=self.env, pass_fds=(self.lockfd,),
                                        **self.identity, capture_output=True, timeout=5)
                self.assertEqual((result.returncode, result.stdout), (2, b''), result.stderr)
                self.assertFalse(stage.exists())
                self.assertFalse((self.runtime / 'labwc-fuzzel.pid').exists())

    def test_native_fuzzel_preserves_selection_and_status_protocols(self):
        cases = [
            ('import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())',
             dict(data=b'Choice\n'), 0, b'Choice\n'),
            ('import sys; sys.stdout.buffer.write(sys.stdin.buffer.read())',
             dict(data=b'Choice\0', nul=True), 0, b'Choice\0'),
            ('print("Choice")', dict(managed=True, mapping={'Choice': 'Raw name'}), 0, b'Raw name\n'),
            ('print("Back")', dict(managed=True, mapping={'Back': ''}), 1, b''),
            ('print("Secret typed")', dict(managed=True, mapping={}), 0, b'Secret typed\n'),
            ('import sys; sys.stdout.buffer.write(b"Choice\\0icon\\x1ftest\\n")',
             dict(managed=True, mapping={'Choice': 'Raw'}), 0, b'Raw\n'),
            ('print("First\\nSecond")', {}, 2, b''),
            ('import sys; sys.stderr.write("warn: ordinary\\n"); sys.exit(1)', {}, 3, b''),
            ('import sys; sys.stderr.write("configuration failed\\n"); sys.exit(1)', {}, 2, b''),
            ('import sys; sys.exit(10)', {}, 1, b''),
            ('import sys; sys.exit(10)', dict(mode='launcher'), 10, b''),
        ]
        for code, options, status, output in cases:
            with self.subTest(code=code, options=options):
                result = self.run_picker(code, **options)
                self.assertEqual((result.returncode, result.stdout), (status, output), result.stderr)

    def test_native_fuzzel_renderer_downscale_is_not_a_picker_failure(self):
        warning = ('render: /fixture/private-icon.png: PNG is too large (1024x1024); '
                   'downscaling using a less precise filter (fast)\n')
        for action, expected in (('print("Choice")', (0, b'Choice\n')),
                                 ('sys.exit(1)', (3, b'')),
                                 ('sys.exit(10)', (1, b''))):
            with self.subTest(action=action):
                code = 'import sys; sys.stderr.write(' + repr(warning) + '); ' + action
                result = self.run_picker(code)
                self.assertEqual((result.returncode, result.stdout), expected, result.stderr)
                self.assertNotIn(b'private-icon', result.stderr)
        for diagnostic in (warning + 'err: invalid configuration\n',
                           warning.replace('1024x1024', 'invalid'),
                           'render: could not initialize renderer\n'):
            with self.subTest(diagnostic=diagnostic):
                code = ('import sys; sys.stderr.write(' + repr(diagnostic)
                        + '); print("Choice")')
                result = self.run_picker(code)
                self.assertEqual((result.returncode, result.stdout), (2, b''))
                self.assertNotIn(b'private-icon', result.stderr)

    def test_native_fuzzel_failure_diagnostics_are_bounded_and_redacted(self):
        for diagnostic, reason in (
                ('err: invalid configuration: private-fixture-token', b'invalid configuration'),
                ('err: private-fixture-token', b'child diagnostic')):
            with self.subTest(diagnostic=diagnostic):
                code = 'import sys; sys.stderr.write(' + repr(diagnostic + '\n') + '); sys.exit(1)'
                result = self.run_picker(code)
                self.assertEqual((result.returncode, result.stdout), (2, b''))
                self.assertIn(reason, result.stderr)
                self.assertIn(b'native status=1', result.stderr)
                self.assertNotIn(b'private-fixture-token', result.stderr)
                self.assertLess(len(result.stderr), 256)

    def test_native_fuzzel_bounds_diagnostics_and_inherited_writers(self):
        for code in ('import sys; sys.stderr.write("x"*65537)',
                     'print("x"*4161)',
                     'import os,time\nif os.fork() == 0:\n time.sleep(2.5); os._exit(0)\nos._exit(0)'):
            with self.subTest(code=code):
                started = time.monotonic()
                result = self.run_picker(code)
                self.assertEqual((result.returncode, result.stdout), (2, b''))
                self.assertLess(time.monotonic() - started, 7)

    def test_native_fuzzel_owns_exact_child_and_lock_until_cancellation(self):
        stage, command = self.prepare('import time; time.sleep(30)')
        marker = self.runtime / 'labwc-fuzzel.pid'
        process = subprocess.Popen(command, env=self.env, pass_fds=(self.lockfd,), **self.identity,
                                   stdout=subprocess.PIPE, stderr=subprocess.PIPE)
        try:
            deadline = time.monotonic() + 5
            while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(marker.exists())
            child_pid = int(marker.read_text())
            self.assertNotEqual(child_pid, process.pid)
            # Close the fixture parent's copy: only the native inherited
            # open file description now owns the lock.
            self.close_lock()
            separate = os.open(self.lock_path, os.O_RDWR | os.O_CLOEXEC)
            try:
                with self.assertRaises(BlockingIOError):
                    fcntl.flock(separate, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(separate)
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=6)
            self.assertEqual((process.returncode, stdout), (143, b''), stderr)
            self.assertFalse(marker.exists())
            self.assertFalse(stage.exists())
            separate = os.open(self.lock_path, os.O_RDWR | os.O_CLOEXEC)
            try:
                fcntl.flock(separate, fcntl.LOCK_EX | fcntl.LOCK_NB)
            finally:
                os.close(separate)
        finally:
            if process.poll() is None:
                process.terminate()
                process.communicate(timeout=6)

    def test_native_fuzzel_rejects_nonregular_prepared_input(self):
        stage, command = self.prepare('raise SystemExit("fixture must not run")')
        path = stage / 'input'
        path.unlink()
        os.mkfifo(path, 0o600)
        self.own(path)
        result = subprocess.run(command, env=self.env, pass_fds=(self.lockfd,), **self.identity,
                                capture_output=True, timeout=5)
        self.assertEqual((result.returncode, result.stdout), (2, b''))
        self.assertFalse(stage.exists())
        self.assertFalse((self.runtime / 'labwc-fuzzel.pid').exists())
