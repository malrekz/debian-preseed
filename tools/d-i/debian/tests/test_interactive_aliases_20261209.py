"""Exercise interactive alias dispatch with inert executables in an isolated guest."""
from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import errno
import os
import pty
import select
import signal
import subprocess
import tempfile
import time
import unittest


ASSETS = ROOT / 'd-i/debian/hooks/target/etc/skel-desktop'
PREFERENCES = ['-o', 'Dir::Etc::preferences=/dev/null',
               '-o', 'Dir::Etc::preferencesparts=/dev/null']


class InteractiveAliases(unittest.TestCase):
    def setUp(self):
        parent = ROOT / '.build/validation/interactive-alias-fixtures'
        parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        temporary = tempfile.TemporaryDirectory(prefix='dispatch-', dir=parent)
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {'PATH': str(self.root), 'HOME': str(self.root),
                    'LC_ALL': 'C', 'TERM': 'dumb',
                    **dict.fromkeys(('TMPDIR', 'TMP', 'TEMP'), str(self.root))}
        for name in ('apt', 'apt-cache', 'apt-get', 'rm', 'mv', 'wipefs'):
            stub = self.root / name
            stub.write_text('#!/bin/sh\nprintf "%s\\n" STUB-CALLED "${0##*/}" "$@"\n')
            stub.chmod(0o700)

    def shell_argv(self, shell, command):
        path = Path('/bin') / shell
        if not path.is_file():
            self.skipTest(f'{shell} unavailable in isolated guest')
        source = (ASSETS / f'.{shell}_aliases').read_text()
        source = source.replace('__INSTALLER_PATH_DIR_DEV__', '/dev')
        source = source.replace('__INSTALLER_PATH_DIR_USR__', '/usr')
        self.assertNotIn('__INSTALLER_', source)
        fixture = self.root / f'{shell}-aliases'
        fixture.write_text(source)
        flags = ['--noprofile', '--norc'] if shell == 'bash' else ['-f']
        return [str(path), *flags, '-c', '. "$1"; shift; ' + command,
                shell, str(fixture)]

    def invoke(self, shell, command, *args, input_text=''):
        return subprocess.run([*self.shell_argv(shell, command), *args],
                              env=self.env, cwd=self.root, input=input_text,
                              capture_output=True, text=True, timeout=5,
                              start_new_session=True)

    def test_shell_assets_remain_in_sync(self):
        self.assertEqual((ASSETS / '.bash_aliases').read_bytes(),
                         (ASSETS / '.zsh_aliases').read_bytes())

    def test_package_inspection_never_changes_installation_solver_pins(self):
        for shell in ('bash', 'zsh'):
            for tool, verb, unpinned in (
                    ('apt-cache', 'policy', True), ('apt-cache', 'depends', True),
                    ('apt', 'search', True), ('apt', 'show', True),
                    ('apt-get', 'check', True), ('apt', 'install', False),
                    ('apt-get', 'upgrade', False), ('apt', 'remove', False),
                    ('apt-get', 'dist-upgrade', False)):
                with self.subTest(shell=shell, tool=tool, verb=verb):
                    result = self.invoke(shell, 'mcr_apt_inspect "$@"',
                                         tool, verb, 'literal argument; $(not-a-command)')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout.splitlines(),
                                     ['STUB-CALLED', tool,
                                      *(PREFERENCES if unpinned else []),
                                      verb, 'literal argument; $(not-a-command)'])

    def test_piped_input_cannot_authorize_destructive_command(self):
        for shell in ('bash', 'zsh'):
            with self.subTest(shell=shell):
                result = self.invoke(shell, 'mcr_confirm_command "$@"',
                                     'rm', '-rf', 'fixture', input_text='yes\n')
                self.assertNotEqual(result.returncode, 0)
                self.assertNotIn('STUB-CALLED', result.stdout)

    def confirm(self, shell, answer, *args):
        argv = [*self.shell_argv(shell, 'mcr_confirm_command "$@"'), *args]
        pid, master = pty.fork()
        if pid == 0:
            try:
                os.chdir(self.root)
                os.execve(argv[0], argv, self.env)
            finally:
                os._exit(127)
        output = bytearray()
        sent = False
        deadline = time.monotonic() + 5
        try:
            while time.monotonic() < deadline:
                if not select.select([master], [], [], max(0, deadline - time.monotonic()))[0]:
                    break
                try:
                    chunk = os.read(master, 4096)
                except OSError as error:
                    if error.errno != errno.EIO:
                        raise
                    break
                if not chunk:
                    break
                output.extend(chunk)
                self.assertLess(len(output), 65536)
                if not sent and b'[y/N]' in output:
                    os.write(master, answer + b'\n')
                    sent = True
            else:
                self.fail('confirmation exceeded deadline')
            self.assertTrue(sent, output)
            # PTY EOF should coincide with exit, but bound the reap as well.
            while time.monotonic() < deadline:
                child, status = os.waitpid(pid, os.WNOHANG)
                if child == pid:
                    pid = 0
                    return os.waitstatus_to_exitcode(status), bytes(output)
                time.sleep(0.01)
            self.fail('confirmation child did not exit')
        finally:
            os.close(master)
            if pid:
                try:
                    os.kill(pid, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.waitpid(pid, 0)

    def test_tty_explicit_confirmation_is_required_even_with_force(self):
        for shell in ('bash', 'zsh'):
            with self.subTest(shell=shell):
                for answer in (b'', b'n', b'no'):
                    status, output = self.confirm(shell, answer, 'rm', '-rf', 'fixture')
                    self.assertNotEqual(status, 0)
                    self.assertNotIn(b'STUB-CALLED', output)
                status, output = self.confirm(shell, b'yes', 'rm', '-rf', 'fixture name')
                self.assertEqual(status, 0, output)
                self.assertIn(b'STUB-CALLED', output)
                self.assertIn(b'fixture name', output)


if __name__ == '__main__':
    unittest.main()
