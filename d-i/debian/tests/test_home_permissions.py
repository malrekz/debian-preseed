#!/usr/bin/env python3
"""Exercise desktop and finish-install permissions without touching a live account.

find traversal and chmod are real. Mixed-ownership tests replace only find's
UID predicate because some containers cannot create foreign-UID fixtures. The
chmod guard models EPERM on protected paths; no immutable flag is cleared.
"""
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

import errno
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

SOURCE = Path(__file__).resolve().parents[1] / 'scripts/desktop/components/user-config.sh'
FINISH_SOURCE = Path(__file__).resolve().parents[1] / 'hooks/installer/finish-install.d/99-normalize-finish'
SHELLS = [['/bin/sh']]
if shutil.which('busybox'):
    SHELLS.append([shutil.which('busybox'), 'sh'])


class HomePermissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory(prefix='home-permissions-')
        self.addCleanup(self.tmp.cleanup)
        self.root = Path(self.tmp.name)
        self.home = self.root/'home/mcramer'
        self.units = self.home/'.config/systemd/user'
        self.units.mkdir(parents=True)
        self.data = self.home/'private data.txt'
        self.data.write_text('private account data\n')
        self.program = self.home/'account-program'
        self.program.write_text('#!/bin/sh\nexit 0\n')
        self.unit = self.units/'fixture.service'
        self.unit.write_text('[Service]\nExecStart=/bin/true\n')
        self.bin = self.root/'bin'
        self.bin.mkdir()
        self.log = self.root/'chmod.jsonl'
        self.env = dict(os.environ, PATH=str(self.bin)+':'+os.environ.get('PATH', '/usr/bin:/bin'),
                        PERMISSION_TEST_LOG=str(self.log), PERMISSION_TEST_DENY='[]',
                        PERMISSION_TEST_FOREIGN='[]', PERMISSION_TEST_FIND=shutil.which('find'),
                        PERMISSION_TEST_CHMOD=shutil.which('chmod'))
        text = SOURCE.read_text()
        start = text.index('\nfind ', text.index('# Only normalize account-owned entries.'))
        self.block = text[start+1:text.index('\nzsh_path=', start)]
        guard = '''import json, os, sys
from pathlib import Path
with open(os.environ['PERMISSION_TEST_LOG'], 'a') as stream:
    stream.write(json.dumps(sys.argv[1:]) + '\\n')
denied = [Path(p) for p in json.loads(os.environ['PERMISSION_TEST_DENY'])]
if any(Path(p) == root or root in Path(p).parents for p in sys.argv[2:] for root in denied):
    print('chmod: changing permissions: Operation not permitted', file=sys.stderr)
    raise SystemExit(1)
os.execv(os.environ['PERMISSION_TEST_CHMOD'], ['chmod', *sys.argv[1:]])
'''
        self.write_tool('chmod', guard)
        self.reset_private_modes()

    def write_tool(self, name, program):
        path = self.bin/name
        path.write_text('#!'+sys.executable+'\n'+program)
        path.chmod(0o700)

    def reset_private_modes(self):
        for path in (self.home, self.home/'.config', self.home/'.config/systemd', self.units):
            path.chmod(0o755)
        self.data.chmod(0o644)
        self.program.chmod(0o755)
        self.unit.chmod(0o755)
        self.log.unlink(missing_ok=True)

    def simulate_foreign_ownership(self, paths):
        # Translate just -uid into an equivalent fixture ownership predicate.
        # Preserve find's real -P/-xdev, boolean operators, prune and exec actions.
        self.env['PERMISSION_TEST_FOREIGN'] = json.dumps([str(p) for p in paths])
        self.write_tool('find', '''import json, os, sys
foreign = json.loads(os.environ['PERMISSION_TEST_FOREIGN'])
argv = []
index = 1
while index < len(sys.argv):
    if sys.argv[index] == '-uid':
        assert sys.argv[index+1] == '1000'
        predicate = ['(']
        for path in foreign:
            if len(predicate) > 1:
                predicate.append('-a')
            predicate.extend(['!', '-path', path])
        predicate.append(')')
        argv.extend(predicate)
        index += 2
    else:
        argv.append(sys.argv[index])
        index += 1
os.execv(os.environ['PERMISSION_TEST_FIND'], ['find', *argv])
''')

    def run_block(self, shell, uid=None):
        program = 'set -eu\naccount_home=$1\nuid=$2\n'+self.block+'\nprintf "completed\\n"\n'
        return subprocess.run([*shell, '-c', program, 'permission-test', str(self.home),
                               str(os.geteuid() if uid is None else uid)],
                              env=self.env, capture_output=True, text=True, timeout=20)

    def mode(self, path):
        return stat.S_IMODE(path.lstat().st_mode)

    def assert_private_modes(self):
        for path in (self.home, self.home/'.config', self.home/'.config/systemd', self.units):
            self.assertEqual(self.mode(path), 0o700, path)
        self.assertEqual(self.mode(self.data), 0o600)
        self.assertEqual(self.mode(self.program), 0o700)
        self.assertEqual(self.mode(self.unit), 0o600, 'systemd units are data, never executables')

    def test_account_data_programs_and_units_keep_their_private_contract(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset_private_modes()
                result = self.run_block(shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, 'completed\n')
                self.assert_private_modes()

    def test_root_managed_sharing_and_custom_parents_are_pruned_before_chmod(self):
        parents = [self.home/'Sharing', self.home/'ServerShare', self.home/'ClientShare']
        for parent in parents:
            for endpoint in ('nfs-client', 'nested/nfs-server'):
                (parent/endpoint).mkdir(parents=True)
                (parent/endpoint).chmod(0o000)
            parent.chmod(0o755)
        before = {p:self.mode(p) for parent in parents for p in [parent, *parent.rglob('*')]}
        self.simulate_foreign_ownership(parents)
        self.env['PERMISSION_TEST_DENY'] = json.dumps([str(p) for p in parents])
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset_private_modes()
                result = self.run_block(shell, uid=1000)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, 'completed\n')
                self.assert_private_modes()
                self.assertEqual({p:self.mode(p) for p in before}, before)
                calls = [json.loads(line) for line in self.log.read_text().splitlines()]
                self.assertTrue(calls)
                self.assertFalse(any(Path(p) == root or root in Path(p).parents
                                     for call in calls for p in call[1:] for root in parents))

    def test_foreign_files_and_unit_dropins_are_not_normalized(self):
        foreign_file = self.home/'root-managed.conf'
        foreign_file.write_text('root policy\n'); foreign_file.chmod(0o640)
        dropin = self.units/'root-managed.service.d'
        dropin.mkdir(); dropin.chmod(0o750)
        child = dropin/'policy.conf'
        child.write_text('[Service]\n'); child.chmod(0o640)
        foreign_unit = self.units/'root-managed.service'
        foreign_unit.write_text('[Service]\n'); foreign_unit.chmod(0o644)
        self.simulate_foreign_ownership([foreign_file, dropin, foreign_unit])
        for shell in SHELLS:
            with self.subTest(shell=shell):
                result = self.run_block(shell, uid=1000)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.mode(foreign_file), 0o640)
                self.assertEqual(self.mode(dropin), 0o750)
                self.assertEqual(self.mode(child), 0o640, 'a foreign parent must prune its owned descendants')
                self.assertEqual(self.mode(foreign_unit), 0o644)
                self.assert_private_modes()

    def test_foreign_uid_tree_is_pruned_with_real_find_metadata(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                result = self.run_block(shell, uid=os.geteuid()+1)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.mode(self.home), 0o755)
                self.assertEqual(self.mode(self.data), 0o644)
                self.assertEqual(self.mode(self.unit), 0o755)
                self.assertFalse(self.log.exists())

    def test_physical_walk_does_not_follow_links_outside_home(self):
        outside = self.root/'outside'
        outside.mkdir(); outside.chmod(0o755)
        exported = outside/'data'
        exported.write_text('external\n'); exported.chmod(0o644)
        (self.home/'linked-export').symlink_to(outside, target_is_directory=True)
        (self.units/'linked.service').symlink_to(exported)
        for shell in SHELLS:
            with self.subTest(shell=shell):
                result = self.run_block(shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.mode(outside), 0o755)
                self.assertEqual(self.mode(exported), 0o644)
                self.assertEqual(exported.read_text(), 'external\n')

    def test_account_chmod_failure_still_aborts_installation(self):
        self.env['PERMISSION_TEST_DENY'] = json.dumps([str(self.data)])
        for shell in SHELLS:
            with self.subTest(shell=shell):
                result = self.run_block(shell)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('Operation not permitted', result.stderr)
                self.assertNotIn('completed', result.stdout)

    def test_real_foreign_parent_prunes_same_owner_descendants(self):
        sharing = self.home/'Sharing'
        sharing.mkdir(); sharing.chmod(0o755)
        endpoint = sharing/'nfs-client'
        endpoint.mkdir(); endpoint.chmod(0o000)
        try:
            os.chown(sharing, os.geteuid()+1, -1)
        except OSError as error:
            if error.errno in (errno.EINVAL, errno.EPERM, errno.EACCES):
                self.skipTest('runtime cannot create a foreign-UID ownership fixture')
            raise
        self.env['PERMISSION_TEST_DENY'] = json.dumps([str(sharing)])
        for shell in SHELLS:
            with self.subTest(shell=shell):
                result = self.run_block(shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.mode(sharing), 0o755)
                self.assertEqual(self.mode(endpoint), 0o000)
                self.assert_private_modes()


class FinishHomePermissionTests(HomePermissionTests):
    """Run the final hook's real functions with explicitly simulated ownership.

    The target passwd file, traversal, chmod and error propagation are real.
    Only the account UID predicate is mapped onto the fixture's current UID;
    protected parents are excluded by path and chmod models their EPERM.
    Native ownership tests below do not use this mapping.
    """

    def setUp(self):
        super().setUp()
        self.finish_text = FINISH_SOURCE.read_text()
        functions = []
        for name in ('require_absolute_path', 'target_path_for', 'normalize_account_home_permissions'):
            start = self.finish_text.index(name + '() {')
            functions.append(self.finish_text[start:self.finish_text.index('\n}\n', start) + 3])
        self.functions = '\n'.join(functions)
        self.passwd = self.root/'etc/passwd'
        self.passwd.parent.mkdir()
        self.account_record = 'mcramer:x:1000:1000:Fixture:/home/mcramer:/bin/sh\n'
        self.passwd.write_text('root:x:0:0:root:/root:/bin/sh\n' + self.account_record)
        self.env['PERMISSION_TEST_AWK'] = shutil.which('awk')
        self.write_tool('awk', '''import json, os, sys
command = json.loads(os.environ['PERMISSION_TEST_AWK_ARGV'])
os.execv(command[0], command + sys.argv[1:])
''')
        self.simulate_foreign_ownership([])

    def reset_private_modes(self):
        super().reset_private_modes()
        # The earlier desktop pass already normalized user units as data.
        self.unit.chmod(0o600)

    def simulate_foreign_ownership(self, paths):
        self.env['PERMISSION_TEST_FOREIGN'] = json.dumps([str(p) for p in paths])
        self.env['PERMISSION_TEST_FIXTURE_UID'] = str(os.geteuid())
        self.write_tool('find', '''import json, os, sys
foreign = json.loads(os.environ['PERMISSION_TEST_FOREIGN'])
argv = []
index = 1
while index < len(sys.argv):
    if sys.argv[index] == '-user' and sys.argv[index+1] == '1000':
        argv.extend(['(', '-user', os.environ['PERMISSION_TEST_FIXTURE_UID']])
        for path in foreign:
            argv.extend(['!', '-path', path])
        argv.append(')')
        index += 2
    else:
        argv.append(sys.argv[index])
        index += 1
command = json.loads(os.environ['PERMISSION_TEST_FIND_ARGV'])
os.execv(command[0], command + argv)
''')

    def fixture_environment(self, shell):
        env = dict(self.env)
        # Exercise BusyBox's find applet too, not just ash with GNU find.
        find = [shell[0], 'find'] if len(shell) > 1 else [self.env['PERMISSION_TEST_FIND']]
        env['PERMISSION_TEST_FIND_ARGV'] = json.dumps(find)
        awk = [shell[0], 'awk'] if len(shell) > 1 else [self.env['PERMISSION_TEST_AWK']]
        env['PERMISSION_TEST_AWK_ARGV'] = json.dumps(awk)
        return env

    def run_block(self, shell, uid=None, *, home='/home/mcramer', username='mcramer'):
        program = ('set -eu\nTARGET=$1\nACCOUNT_HOME=$2\nACCOUNT_USERNAME=$3\n'
                   'log() { printf "%s\\n" "$*" >&2; }\n' + self.functions +
                   '\nnormalize_account_home_permissions\nprintf "completed\\n"\n')
        return subprocess.run([*shell, '-c', program, 'finish-permission-test',
                               str(self.root), home, username],
                              env=self.fixture_environment(shell), capture_output=True,
                              text=True, timeout=20)

    def test_finish_find_uses_portable_physical_traversal(self):
        self.assertNotIn('find -P ', self.functions)
        self.assertNotIn('-perm /0100', self.functions)
        self.assertIn('-perm -0100', self.functions)
        self.assertIn('! -user "$account_uid" \\) -prune', self.functions)
        self.assertIn('$target_home/.local/share/applications', self.functions)
        self.assertIn('$target_home/.local/share/icons/hicolor/128x128/apps', self.functions)

    def test_webapp_projection_files_preserve_0644_mode(self):
        apps_dir = self.home / '.local/share/applications'
        icons_dir = self.home / '.local/share/icons/hicolor/128x128/apps'
        apps_dir.mkdir(parents=True)
        icons_dir.mkdir(parents=True)
        desktop = apps_dir / 'local.webapp.example.desktop'
        icon = icons_dir / 'local.webapp.example.png'
        desktop.write_text('[Desktop Entry]\nName=Example\n')
        icon.write_bytes(b'\x89PNG\r\n\x1a\n')
        desktop.chmod(0o644)
        icon.chmod(0o644)
        for shell in SHELLS:
            with self.subTest(shell=shell):
                self.reset_private_modes()
                desktop.chmod(0o644)
                icon.chmod(0o644)
                result = self.run_block(shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assert_private_modes()
                self.assertEqual(self.mode(desktop), 0o644)
                self.assertEqual(self.mode(icon), 0o644)

    def test_foreign_uid_tree_is_pruned_with_real_find_metadata(self):
        # A foreign home root must fail rather than silently pruning everything.
        (self.bin/'find').unlink()
        uid = os.geteuid()+1
        self.passwd.write_text(self.account_record.replace(':1000:1000:', f':{uid}:1000:'))
        for shell in SHELLS:
            with self.subTest(shell=shell):
                result = self.run_block(shell)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('not owned by the selected account', result.stderr)
                self.assertEqual(self.mode(self.home), 0o755)
                self.assertEqual(self.mode(self.data), 0o644)
                self.assertFalse(self.log.exists())

    def test_missing_malformed_or_ambiguous_target_identity_fails_before_chmod(self):
        cases = ('', self.account_record.replace('mcramer:', 'another:'),
                 self.account_record*2, self.account_record.replace(':1000:1000:', ':0:0:'),
                 self.account_record.replace(':1000:1000:', ':invalid:1000:'),
                 self.account_record.replace('/home/mcramer:', '/home/another:'),
                 self.account_record.replace(':/bin/sh', ''),
                 self.account_record.replace(':1000:1000:', ':01000:1000:'))
        for record in cases:
            self.passwd.write_text(record)
            for shell in SHELLS:
                with self.subTest(record=record, shell=shell):
                    result = self.run_block(shell)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('target account identity', result.stderr)
                    self.assertFalse(self.log.exists())
        self.passwd.unlink()
        for shell in SHELLS:
            with self.subTest(shell=shell, missing_passwd=True):
                result = self.run_block(shell)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('target account identity', result.stderr)
                self.assertFalse(self.log.exists())

    def test_missing_account_username_fails_before_chmod(self):
        for shell in SHELLS:
            with self.subTest(shell=shell):
                result = self.run_block(shell, username='')
                self.assertNotEqual(result.returncode, 0)
                self.assertIn('target account identity', result.stderr)
                self.assertFalse(self.log.exists())

    def test_unsafe_or_indirect_home_fails_before_chmod(self):
        outside = self.root/'outside'
        outside.mkdir(); outside.chmod(0o755)
        link = self.root/'home/indirect'
        link.symlink_to(outside, target_is_directory=True)
        for home in ('', '/', 'home/mcramer', '/home/../outside', '/home//mcramer', '/home/indirect'):
            for shell in SHELLS:
                with self.subTest(home=home, shell=shell):
                    result = self.run_block(shell, home=home)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertFalse(self.log.exists())
                    self.assertEqual(self.mode(outside), 0o755)

    def test_directory_and_executable_chmod_errors_remain_fatal(self):
        for path, message in ((self.home/'.config', 'home directories'),
                              (self.program, 'executable target account files')):
            self.env['PERMISSION_TEST_DENY'] = json.dumps([str(path)])
            for shell in SHELLS:
                with self.subTest(path=path, shell=shell):
                    self.reset_private_modes()
                    result = self.run_block(shell)
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('Operation not permitted', result.stderr)
                    self.assertIn(message, result.stderr)
                    self.assertNotIn('completed', result.stdout)

    def test_native_immutable_sharing_parent_retains_flags_and_modes(self):
        if os.geteuid() != 0 or not shutil.which('chattr'):
            self.skipTest('native immutable fixture requires root and chattr')
        try:
            for path in (self.home, *self.home.rglob('*')):
                os.chown(path, 1000, 1000)
        except OSError as error:
            if error.errno in (errno.EINVAL, errno.EPERM, errno.EACCES):
                self.skipTest('runtime cannot create a native account-UID fixture')
            raise
        sharing = self.home/'Sharing'
        endpoint = sharing/'nfs-client'
        endpoint.mkdir(parents=True)
        sharing.chmod(0o755); endpoint.chmod(0o000)
        result = subprocess.run(['chattr', '+i', '--', str(sharing)], capture_output=True, text=True)
        if result.returncode:
            self.skipTest('native immutable flags unavailable: '+result.stderr.strip())
        self.addCleanup(subprocess.run, ['chattr', '-i', '--', str(sharing)], check=True)
        # Forward to the actual selected find, without mapping any metadata.
        self.write_tool('find', '''import json, os, sys
command = json.loads(os.environ['PERMISSION_TEST_FIND_ARGV'])
os.execv(command[0], command + sys.argv[1:])
''')
        for shell in SHELLS:
            with self.subTest(shell=shell):
                result = self.run_block(shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(self.mode(sharing), 0o755)
                self.assertEqual(self.mode(endpoint), 0o000)
                self.assert_private_modes()
                with self.assertRaises(PermissionError):
                    sharing.chmod(0o700)

    def test_complete_finish_hook_preserves_protected_parents_and_is_idempotent(self):
        sharing = self.home/'Sharing'
        endpoint = sharing/'nfs-client'
        endpoint.mkdir(parents=True)
        sharing.chmod(0o755); endpoint.chmod(0o000)
        self.simulate_foreign_ownership([sharing])
        self.env['PERMISSION_TEST_DENY'] = json.dumps([str(sharing)])
        env_dir = self.root/'env'; env_dir.mkdir()
        (env_dir/'account.env').write_text('ACCOUNT_USERNAME=mcramer\nACCOUNT_HOME=/home/mcramer\n')
        (env_dir/'host.env').write_text('''DIR_TMP=/tmp
DIR_VAR_TMP=/var/tmp
DIR_VAR_SPOOL=/var/spool
DIR_VAR_SPOOL_RSYSLOG=/var/spool/rsyslog
SECURE_BOOT_MODE=direct
TMPFS_VAR_LOG=false
TMPFS_VAR_SPOOL_RSYSLOG=false
TMPFS_VAR_CACHE=false
TMPFS_DEV_SHM=false
TMPFS_DATA_RUN=false
TMPFS_SYSTEMD_COREDUMP=false
''')
        (self.root/'etc/fstab').write_text('tmpfs /tmp tmpfs rw,nodev,nosuid,mode=1777 0 0\n')
        # Relocate installer-only paths; never touch the host log or os-prober.
        script = self.finish_text.replace('/tmp/installer.log', str(self.root/'installer.log'))
        for name in ('TEMPORARY_OS_PROBER_PATH', 'TEMPORARY_OS_PROBER_REAL_PATH',
                     'TEMPORARY_OS_PROBER_STATE_PATH'):
            start = script.index(name+'=')
            end = script.index('\n', start)
            script = script[:start]+name+'='+str(self.root/name)+script[end:]
        hook = self.root/'finish-hook'; hook.write_text(script)
        for shell in SHELLS:
            env = dict(self.fixture_environment(shell), INSTALLER_TARGET_DIR=str(self.root),
                       INSTALLER_ENV_DIR=str(env_dir), INSTALLER_RUNTIME_DIR=str(self.root/'runtime'),
                       INSTALLER_ASSUME_TARGET_MOUNTED='1')
            for attempt in range(2):
                with self.subTest(shell=shell, attempt=attempt):
                    result = subprocess.run([*shell, str(hook)], env=env, capture_output=True,
                                            text=True, timeout=20)
                    log = (self.root/'var/lib/installer-state/installer.log').read_text()
                    self.assertEqual(result.returncode, 0, log+result.stderr)
                    self.assertIn('completed final target normalization hook', log)
                    self.assert_private_modes()
                    self.assertEqual(self.mode(sharing), 0o755)
                    self.assertEqual(self.mode(endpoint), 0o000)
                    self.assertEqual(self.mode(self.root/'tmp'), 0o1777)
                    self.assertEqual(self.mode(self.root/'var/tmp'), 0o1777)


if __name__ == '__main__':
    unittest.main()
