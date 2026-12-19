"""Filen policy and failure fixtures; requires the disposable test image.

No login, release download, package install, service operation or host helper is
performed. These fixtures are not native Bun, AppArmor or cloud acceptance.
"""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import hashlib
import io
import json
import os
import stat
import subprocess
import tempfile
import types
import unittest
from unittest import mock
import urllib.error

SEED = Path(__file__).resolve().parents[1]
installer = types.ModuleType('filen_installer_fixture')
exec(compile((SEED / 'scripts/common/filen-install.py').read_bytes(), 'filen-fixture', 'exec'), installer.__dict__)


class DownloadPolicyTests(unittest.TestCase):
    def test_redirect_target_is_checked_before_request_and_no_secret_url_is_logged(self):
        for target in ('http://github.com/asset', 'https://example.invalid/asset',
                       'https://user:password@github.com/asset', 'https://github.com:444/asset'):
            opener = mock.Mock()
            opener.open.side_effect = urllib.error.HTTPError('https://github.com/release', 302, 'redirect',
                {'Location': target}, io.BytesIO())
            with self.subTest(target=target), mock.patch.object(installer.urllib.request, 'build_opener', return_value=opener):
                with self.assertRaisesRegex(ValueError, 'redirect violates'):
                    installer.download('https://github.com/release', '0' * 64, 1024)
            self.assertEqual(opener.open.call_count, 1)

    def test_bad_hash_and_oversized_stream_fail_before_publication(self):
        for data, digest, maximum, error in ((b'good', '0' * 64, 16, 'SHA-256'),
                (b'overflow', hashlib.sha256(b'overflow').hexdigest(), 2, 'exceeds')):
            opener = mock.Mock()
            opener.open.return_value = io.BytesIO(data)
            with self.subTest(error=error), mock.patch.object(installer.urllib.request, 'build_opener', return_value=opener), \
                    mock.patch.object(installer, 'publish') as publish:
                with self.assertRaisesRegex(ValueError, error):
                    installer.download('https://github.com/release', digest, maximum)
            publish.assert_not_called()

    def test_redirect_hops_are_bounded(self):
        opener = mock.Mock()
        def redirect(*args, **kwargs):
            raise urllib.error.HTTPError('https://github.com/release', 302, 'redirect',
                {'Location': 'https://github.com/another'}, io.BytesIO())
        opener.open.side_effect = redirect
        with mock.patch.object(installer.urllib.request, 'build_opener', return_value=opener), self.assertRaises(ValueError):
            installer.download('https://github.com/release', '0' * 64, 1024)
        self.assertEqual(opener.open.call_count, 5)

    def test_valid_bytes_arriving_after_deadline_are_rejected(self):
        now = [0.0]
        class SlowResponse(io.BytesIO):
            def read1(self, count):
                now[0] = 301.0
                return super().read1(count)
        opener = mock.Mock()
        opener.open.return_value = SlowResponse(b'fixture')
        with mock.patch.object(installer.time, 'monotonic', side_effect=lambda: now[0]), \
                mock.patch.object(installer.urllib.request, 'build_opener', return_value=opener), \
                self.assertRaisesRegex(ValueError, 'deadline exceeded'):
            installer.download('https://github.com/release', hashlib.sha256(b'fixture').hexdigest(), 1024)


class ManualServiceTests(unittest.TestCase):
    def test_second_account_compile_failure_prevents_all_enablement(self):
        identities = {name: types.SimpleNamespace(pw_uid=uid, pw_gid=uid)
                      for name, uid in (('private', 991), ('offsec', 992))}
        def command(argv, **kwargs):
            if kwargs.get('identity') is identities['offsec']:
                raise subprocess.CalledProcessError(2, argv)
            return b'glibc 2.44\n' if argv[0] == '/usr/bin/getconf' else b''
        with mock.patch.object(installer, 'command', side_effect=command) as commands, \
                mock.patch.object(installer, 'read', return_value=b'\x7fELF'), \
                self.assertRaises(subprocess.CalledProcessError):
            installer.validate_services(identities)
        compiles = [call for call in commands.call_args_list if '--installer-self-test' in call.args[0]]
        self.assertEqual(len(commands.call_args_list), 3)
        self.assertEqual([call.kwargs['identity'] for call in compiles], list(identities.values()))
        self.assertFalse(any(call.args[0][0] == '/usr/bin/systemctl' for call in commands.call_args_list))

    def test_unavailable_native_libc_probe_prevents_all_enablement(self):
        identity = types.SimpleNamespace(pw_uid=991, pw_gid=991)
        for content, response, error in ((b'#!/bin/sh', b'glibc 2.44\n', None),
                (b'\x7fELF', b'', None), (b'\x7fELF', b'musl 1.2.5\n', None),
                (b'\x7fELF', b'glibc 2.44\nextra\n', None),
                (b'\x7fELF', b'', subprocess.CalledProcessError(1, ['/usr/bin/getconf'])),
                (b'\x7fELF', b'', subprocess.TimeoutExpired(['/usr/bin/getconf'], 30))):
            with self.subTest(content=content, error=type(error).__name__, response=response):
                def command(argv, **kwargs):
                    if argv[0] == '/usr/bin/getconf':
                        self.assertIs(kwargs['identity'], identity)
                        if error:
                            raise error
                        return response
                    return b''
                with mock.patch.object(installer, 'read', return_value=content), \
                        mock.patch.object(installer, 'command', side_effect=command) as commands, \
                        self.assertRaises((ValueError, subprocess.SubprocessError)):
                    installer.validate_services({'private': identity})
                self.assertFalse(any(call.args[0][0] == '/usr/bin/systemctl' for call in commands.call_args_list))

    def test_native_command_drops_uid_gid_and_supplementary_groups(self):
        identity = types.SimpleNamespace(pw_uid=991, pw_gid=992)
        # Mock the process and readiness/ownership leaves, not a removed
        # subprocess.run implementation. No target command is executed.
        with mock.patch.object(installer.subprocess, 'Popen') as spawn, \
                mock.patch.object(installer.os, 'pidfd_open', return_value=123), \
                mock.patch.object(installer.os, 'close'), \
                mock.patch.object(installer.selectors, 'DefaultSelector') as selector:
            selector.return_value.get_map.return_value = {}
            spawn.return_value.wait.return_value = 0
            installer.command(['/fixture/filen-sync-supervisor', '--installer-self-test'], identity=identity)
        self.assertEqual(spawn.call_args.kwargs['user'], 991)
        self.assertEqual(spawn.call_args.kwargs['group'], 992)
        self.assertEqual(spawn.call_args.kwargs['extra_groups'], [])
        self.assertEqual(spawn.call_args.kwargs['env'], installer.ENV)
        self.assertTrue(spawn.call_args.kwargs['start_new_session'])

    def test_valid_services_are_checked_without_boot_enablement(self):
        identities = {name: types.SimpleNamespace(pw_uid=uid, pw_gid=uid)
                      for name, uid in (('private', 991), ('offsec', 992))}
        def command(argv, **kwargs):
            return b'glibc 2.44\n' if argv[0] == '/usr/bin/getconf' else b''
        with mock.patch.object(installer, 'command', side_effect=command) as commands, \
                mock.patch.object(installer, 'read', return_value=b'\x7fELF'):
            installer.validate_services(identities)
        self.assertEqual(len(commands.call_args_list), 4)
        self.assertFalse(any(call.args[0][0] == '/usr/bin/systemctl' for call in commands.call_args_list))
        unit = (SEED / 'hooks/target/etc/systemd/common/system/filen-sync@.service.tmpl').read_text()
        self.assertNotIn('WantedBy=', unit)
        self.assertNotIn('[Install]', unit)
        self.assertIn('filen-sync-supervisor --run %i', unit)
        self.assertNotIn('perl -T', unit)


@unittest.skipUnless(os.geteuid() == 0, 'native credential fixtures require disposable-image root')
class RuntimeOutputTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        import importlib.util
        import shutil
        from fixture_render import rendered_path_text
        if shutil.which('nim') != '/usr/bin/nim' or not shutil.which('gcc'):
            raise unittest.SkipTest('native compiler required in the isolated guest')
        temporary = tempfile.TemporaryDirectory(prefix='filen-native-fixture-')
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name)
        cls.root = cls.work / 'private'
        cls.root.mkdir(mode=0o700)
        cls.config = cls.root / 'etc/filen'
        cls.credentials = cls.root / 'credentials/filen-sync@private.service'
        cls.local = cls.root / 'sharing/filen-private'
        cls.home = cls.root / 'state/filen-private'
        for path in (cls.config, cls.credentials, cls.local, cls.home):
            path.mkdir(mode=0o700, parents=True)
        cls.remote = '/日本語 Invalid credentials No such cloud file or directory: notes'
        cls.clock = cls.root / 'synchronized'
        cls.clock.write_bytes(b'')
        source = SEED / 'scripts/native/filen-sync-supervisor.nim'
        spec = importlib.util.spec_from_file_location('filen_native_fixture', source.parent / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        raw = source.read_text()
        assert raw.count('if identity(account.cstring) == 0:') == 1
        raw = raw.replace('if identity(account.cstring) == 0:', 'if false:')
        raw = raw.replace('__INSTALLER_PATH_DIR_RUN__/systemd/timesync/synchronized', str(cls.clock))
        (cls.work / 'source.nim').write_text(rendered_path_text(raw))
        boot = (source.parent / 'filen/bootstrap.nim').read_text()
        # Substitute only fixed paths, never the actual descriptor, metadata,
        # parser, authentication or lifecycle implementations.
        for marker, path in (
            ('__INSTALLER_PATH_DIR_ETC__/filen', cls.config),
            ('__INSTALLER_PATH_DIR_ETC__', cls.config.parent),
            ('__INSTALLER_PATH_DIR_RUN__/credentials/filen-sync@', cls.credentials.parent / 'filen-sync@'),
            ('__INSTALLER_PATH_DIR_VAR_LIB__/filen-', cls.home.parent / 'filen-'),
            ('__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/filen', cls.root / 'worker'),
            ('__INSTALLER_PATH_DIR_USR__/bin/oathtool', cls.root / 'otp'),
            ('__INSTALLER_PATH_DIR_TMP__', cls.root),
        ):
            assert marker in boot
            boot = boot.replace(marker, str(path))
        (cls.work / 'native_filen_bootstrap.nim').write_text(rendered_path_text(boot))
        (cls.work / 'native_serialization.nim').write_text(
            (source.parent / 'core/serialization.nim').read_text())
        cls.binary = compiler.build(cls.work, 'filen-supervisor')
        compiler.executable_admission_smoke(cls.binary, cls.work, 'filen-supervisor')
        compiler.appearance_smoke(cls.binary, cls.work, 'filen-supervisor')
        cls.env = dict(compiler.environment(cls.work), CREDENTIALS_DIRECTORY=str(cls.credentials))
        # Fixed inert fixture programs; no network, manager, account lookup or
        # real vendor process. The seed can reach only this OTP child's stdin.
        otp = cls.root / 'otp'
        otp.write_text('''#!/usr/bin/python3 -I
import os, sys
assert sys.argv[1:] == ["--totp=SHA1", "--base32", "-"]
assert sys.stdin.buffer.read(1032) == b"JBSWY3DPEHPK3PXP\\n"
assert not any(key.startswith("FILEN_") for key in os.environ)
print("123456")
''')
        otp.chmod(0o700)
        worker = cls.root / 'worker'
        worker.write_text('''#!/usr/bin/python3 -I
import json, os, signal, sys
from pathlib import Path
assert sys.argv[1] == "--skip-update" and sys.argv[2] == "sync"
assert sys.argv[4:] == ["--continuous"]
assert os.environ["FILEN_EMAIL"] == "fixture@example.invalid"
assert os.environ["FILEN_PASSWORD"] == "fixture-password"
assert os.environ["FILEN_2FA_CODE"] == "123456"
assert "CREDENTIALS_DIRECTORY" not in os.environ
assert not any("JBSWY3DPEHPK3PXP" in value for value in os.environ.values())
home = Path(os.environ["HOME"])
assert os.environ["FILEN_CLI_DATA_DIR"] == str(home)
mode = (home / "case").read_text()
row = json.loads(Path(sys.argv[3]).read_text())[0]
local, remote = row["local"], row["remote"]
initial = ("Syncing " + local + " to " + remote + " (twoWay)...\\n").encode()
if mode == "worker-exit":
    sys.exit(7)
os.write(1, b"x" * 8192)
os.write(1, b"Invalid credentials!\\n")
os.write(1, b"Error in filename: Invalid credentials!\\n")
os.write(1, b"No such cloud file or directory: /different\\n")
os.write(1, initial[:11])
os.write(1, initial[11:])
if mode == "auth":
    os.write(2, b"Invalid Two Factor Auth")
    os.write(2, b"entication code!\\n")
    sys.exit(7)
if mode == "remote":
    os.write(1, ("\\x1b[31mNo such cloud file or directory: " + remote + "\\x1b[0m\\n").encode())
    sys.exit(7)
while True:
    signal.pause()
''')
        worker.chmod(0o700)

    def setUp(self):
        cfg = {'version': 1, 'account': 'private', 'local': str(self.local),
               'remote': self.remote, 'sync_mode': 'twoWay'}
        registry = [{'local': cfg['local'], 'remote': self.remote, 'syncMode': 'twoWay',
                     'disableLocalTrash': False, 'excludeDotFiles': False}]
        (self.config / 'private.json').write_text(json.dumps(cfg))
        (self.config / 'private.sync.json').write_text(json.dumps(registry))
        self.credentials.chmod(0o700)
        for name, value in (('email', b'fixture@example.invalid'), ('password', b'fixture-password'),
                            ('seed', b'JBSWY3DPEHPK3PXP')):
            path = self.credentials / name
            path.unlink(missing_ok=True)
            path.write_bytes(value)
            path.chmod(0o400)
        (self.home / 'case').write_text('auth')

    def test_native_filen_monitor_handoff_and_bounded_stream(self):
        import signal
        import select
        import time
        for mode, cause in (('auth', 'authentication'), ('remote', 'remote-directory'),
                            ('worker-exit', 'worker-exit'), ('cancel', 'service-cgroup-cleanup')):
            with self.subTest(mode=mode):
                (self.home / 'case').write_text(mode)
                child = subprocess.Popen([str(self.binary), '--run', 'private'],
                    env=self.env, cwd=self.root, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    start_new_session=True)
                try:
                    prefix = b''
                    if mode == 'cancel':
                        deadline = time.monotonic() + 15
                        while b'cause=sync-initializing' not in prefix:
                            remaining = deadline - time.monotonic()
                            self.assertGreater(remaining, 0)
                            self.assertTrue(select.select([child.stderr], [], [], remaining)[0])
                            chunk = os.read(child.stderr.fileno(), 4096)
                            self.assertTrue(chunk)
                            prefix += chunk
                        child.send_signal(signal.SIGTERM)
                    out, error = child.communicate(timeout=20)
                    error = prefix + error
                    self.assertEqual(child.returncode, 0 if mode == 'cancel' else 1, error)
                    self.assertEqual(out, b'')
                    self.assertIn(('cause=' + cause).encode(), error)
                    for secret in (str(self.local).encode(), self.remote.encode(), b'fixture-password',
                                   b'JBSWY3DPEHPK3PXP', b'123456'):
                        self.assertNotIn(secret, error)
                    if mode != 'worker-exit':
                        self.assertIn(b'cause=sync-initializing', error)
                finally:
                    if child.poll() is None:
                        os.killpg(child.pid, signal.SIGKILL)
                        child.communicate(timeout=3)
                    child.stdout.close()
                    child.stderr.close()

    def check_credential_status(self, expected):
        result = subprocess.run([str(self.binary), '--run', 'private'], cwd=self.root,
                                env=self.env, capture_output=True, timeout=20)
        self.assertEqual(result.returncode, expected, result.stderr)
        self.assertIn(b'cause=credentials' if expected == 78 else b'cause=authentication', result.stderr)
        self.assertNotIn(b'fixture-password', result.stderr)
        self.assertEqual(result.stdout, b'')

    def test_native_credentials_reject_nonprivate_modes_and_links(self):
        seed = self.credentials / 'seed'
        for mode, accepted in ((0o400, True), (0o600, True), (0o440, True),
                (0o640, False), (0o444, False), (0o460, False), (0o700, False)):
            with self.subTest(mode=oct(mode)):
                seed.chmod(mode)
                self.check_credential_status(1 if accepted else 78)
        seed.chmod(0o400)
        link = self.root / 'extra-link'
        os.link(seed, link)
        try:
            self.check_credential_status(78)
        finally:
            link.unlink()
        seed.unlink()
        seed.symlink_to(self.credentials / 'password')
        try:
            self.check_credential_status(78)
        finally:
            seed.unlink()

    def test_native_credential_directory_and_environment_are_fixed(self):
        for mode, accepted in ((0o750, True), (0o700, True), (0o755, False), (0o770, False)):
            with self.subTest(mode=oct(mode)):
                self.credentials.chmod(mode)
                self.check_credential_status(1 if accepted else 78)
        self.credentials.chmod(0o700)
        result = subprocess.run([str(self.binary), '--run', 'private'], cwd=self.root,
            env=dict(self.env, CREDENTIALS_DIRECTORY=str(self.root)), capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 78, result.stderr)
        self.assertIn(b'cause=credentials', result.stderr)

    def test_retired_external_handoff_is_rejected(self):
        result = subprocess.run([str(self.binary), 'private', '123', '3', '4'],
            cwd=self.root, env=self.env, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 2, result.stderr)
        self.assertEqual(result.stdout, b'')


class RuntimeProbeTests(unittest.TestCase):
    def test_target_glibc_probe_succeeds_without_a_shell_or_ldd(self):
        # Native libc-bin from the disposable image, not a fixture returning
        # an invented version. detect-libc 1.0.3 falls back to ldd only when
        # this exact command fails. No Filen account or cloud input is used.
        self.assertEqual(Path('/usr/bin/getconf').read_bytes()[:4], b'\x7fELF')
        with tempfile.TemporaryDirectory(prefix='filen-libc-') as temporary:
            result = subprocess.run(['/usr/bin/getconf', 'GNU_LIBC_VERSION'],
                cwd=temporary, env={'PATH': '/usr/bin', 'LC_ALL': 'C', 'HOME': temporary},
                stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=5)
        self.assertEqual(result.returncode, 0)
        self.assertRegex(result.stdout, rb'\Aglibc [0-9]+\.[0-9]+(?:\.[0-9]+)?\n\Z')

    def test_probe_policy_retains_own_account_and_no_shell_boundaries(self):
        source = (SEED / 'hooks/target/etc/apparmor.d/common/filen-sync.tmpl').read_text()
        for account, other in (('private', 'offsec'), ('offsec', 'private')):
            with self.subTest(account=account):
                policy = source.replace('__ACCOUNT__', account).replace('__SHARING_ROOT__', '/data/sharing')
                self.assertIn('/usr/bin/getconf rix,', policy)
                self.assertIn('/usr/bin/ldd r,', policy)
                self.assertIn('/var/{,lib/} r,', policy)
                self.assertNotRegex(policy, r'/usr/bin/ldd [^,]*x')
                self.assertIn('deny /{,usr/}bin/{sh,bash,dash} x,', policy)
                self.assertIn('owner @{PROC}/@{pid}/{stat,statm,status,', policy)
                self.assertIn(r'@{sys}/fs/cgroup/system.slice/system-filen\\x2dsync.slice/'
                    + f'filen-sync@{account}.service/memory.{{high,max}} r,', policy)
                self.assertNotIn(f'filen-sync@{other}.service', policy)
                self.assertNotIn('capability ', policy)
                self.assertNotIn('Ux', policy)


@unittest.skipUnless(os.geteuid() == 0, 'private publication fixtures require disposable-image root')
class PublicationTests(unittest.TestCase):
    def test_private_umask_keeps_public_parents_traversable_and_private_parents_private(self):
        with tempfile.TemporaryDirectory(prefix='filen-publication-') as temporary:
            root = Path(temporary)
            previous = os.umask(0o077)
            try:
                installer.directory(root / 'modules' / 'FilenSync')
                installer.directory(root / 'credentials', 0o700)
                installer.publish(root / 'modules' / 'FilenSync' / 'Fixture.pm', b'fixture')
                installer.publish(root / 'credentials' / 'password', b'fixture-secret', 0o600)
            finally:
                os.umask(previous)
            for path in (root / 'modules', root / 'modules' / 'FilenSync'):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)
                self.assertEqual((path.stat().st_uid, path.stat().st_gid), (0, 0))
            self.assertEqual(stat.S_IMODE((root / 'credentials').stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((root / 'credentials' / 'password').stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE((root / 'modules' / 'FilenSync' / 'Fixture.pm').stat().st_mode), 0o644)
            self.assertEqual(stat.S_IMODE(root.stat().st_mode), 0o700)  # Existing private parent is preserved.

    def test_ownership_failure_preserves_previous_bytes_and_removes_candidate(self):
        with tempfile.TemporaryDirectory(prefix='filen-publication-') as temporary:
            path = Path(temporary) / 'owned'
            path.write_bytes(b'previous')
            path.chmod(0o644)
            with mock.patch.object(installer.os, 'fchown', side_effect=PermissionError('fixture')):
                with self.assertRaises(PermissionError):
                    installer.publish(path, b'candidate')
            self.assertEqual(path.read_bytes(), b'previous')
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o644)
            self.assertEqual(list(path.parent.iterdir()), [path])


class ConfigurationTests(unittest.TestCase):
    def test_remote_paths_reject_ambiguous_and_control_input_without_shell_restrictions(self):
        for value in ('relative', '//other', '/a/../b', '/a//b', '/a\nprivate', '/a\0'):
            with self.subTest(value=value), self.assertRaises(ValueError):
                installer.remote_value(value)
        for value in ('/', '/my files', '/a:twoWay:b', '/日本語'):
            self.assertEqual(installer.remote_value(value), value)

    def environment(self):
        return {'INSTALLER_ROLE_FAMILY': 'server',
                'FILEN_CLI_VERSION': '0.0.36', 'FILEN_CLI_ARCHITECTURE': 'amd64',
                'FILEN_CLI_URL': 'https://github.com/FilenCloudDienste/filen-cli/releases/download/v0.0.36/filen-cli-v0.0.36-linux-x64',
                'FILEN_CLI_SHA256': 'b' * 64, 'FILEN_CLI_MAXIMUM_BYTES': '411041792',
                'NETWORK_SHARING_ROOT_PATH': '/data/sharing', 'NETWORK_SHARING_HOME_BIND_PATH': 'Sharing',
                'ACCOUNT_HOME': '/home/fixture', 'ACCOUNT_USERNAME': 'fixture',
                'FILEN_CLI_PRIV_ENABLE': 'true', 'FILEN_CLI_OFFSEC_ENABLE': 'true',
                'FILEN_CLI_PRIV_SYNC_MODE': 'twoWay', 'FILEN_CLI_OFFSEC_SYNC_MODE': 'cloudBackup',
                'FILEN_CLI_PRIV_REMOTE_PATH': '/', 'FILEN_CLI_OFFSEC_REMOTE_PATH': '/'}

    def test_bad_private_inputs_and_modes_fail_without_download_or_external_writes(self):
        env = self.environment()
        sharing = json.dumps({'version': 3, 'profile': env, 'storage_root': '/data/.sharing-store/root'}).encode()
        for changed, secret in (({'FILEN_CLI_PRIV_SYNC_MODE': 'twoWay;sh'}, b'valid'),
                                ({}, b'bad\npassword'), ({}, b'bad\0password'),
                                ({}, b'AAAAAAAAAAAAAAAAA')):
            def read(path, *args, **kwargs):
                if str(path) == '/etc/network-sharing/config.json':
                    return sharing
                return secret
            with self.subTest(changed=changed, secret_length=len(secret)), \
                    mock.patch.object(installer, 'command', return_value=b'amd64\n'), \
                    mock.patch.object(installer.pwd, 'getpwnam', return_value=types.SimpleNamespace(pw_uid=1000, pw_dir='/home/fixture')), \
                    mock.patch.object(installer, 'read', side_effect=read), \
                    mock.patch.object(installer, 'download') as download, \
                    mock.patch.object(installer, 'publish') as publish, self.assertRaises(ValueError):
                installer.install(Path('/private-fixture'), {**env, **changed})
            download.assert_not_called()
            publish.assert_not_called()

    def test_both_disabled_accounts_do_not_read_credentials_or_download(self):
        env = {**self.environment(), 'FILEN_CLI_PRIV_ENABLE': 'false', 'FILEN_CLI_OFFSEC_ENABLE': 'false'}
        def read(path, *args, **kwargs):
            if str(path) != '/etc/network-sharing/config.json':
                raise AssertionError('unexpected secret or host input')
            return json.dumps({'version': 3, 'profile': env, 'storage_root': '/data/.sharing-store/root'}).encode()
        with mock.patch.object(installer, 'command', return_value=b'amd64\n'), \
                mock.patch.object(installer.pwd, 'getpwnam', return_value=types.SimpleNamespace(pw_uid=1000, pw_dir='/home/fixture')), \
                mock.patch.object(installer, 'read', side_effect=read), \
                mock.patch.object(installer, 'download') as download, mock.patch.object(installer, 'publish') as publish:
            installer.install(Path('/private-fixture'), env)
        download.assert_not_called()
        publish.assert_not_called()


@unittest.skipUnless(os.geteuid() == 0, 'isolated native ACL fixture requires disposable-image root')
class SyncTreeACLTests(unittest.TestCase):
    def test_default_acl_inherits_both_uids_without_granting_other_access(self):
        # The test image has no capabilities. Mock ownership publication;
        # exercise actual packaged ACL inheritance only in this private tree.
        desktop_uid, service_uid = 55010, 55011
        with tempfile.TemporaryDirectory(prefix='filen-acl-') as temporary:
            parent = Path(temporary)
            parent.chmod(0o755)
            local = parent / 'sync'
            with mock.patch.object(installer.os, 'chown') as ownership:
                installer.sync_tree(local, types.SimpleNamespace(pw_uid=service_uid, pw_gid=service_uid), desktop_uid)
            ownership.assert_called_once_with(local, service_uid, service_uid)
            child = local / 'directory'
            child.mkdir()
            document = child / 'document'
            document.write_bytes(b'fixture')
            for path, permissions in ((child, 'rwx'), (document, 'rw-')):
                acl = installer.command(['/usr/bin/getfacl', '--absolute-names', '--numeric', '--omit-header', '--', str(path)]).decode()
                self.assertIn('user:' + str(desktop_uid) + ':rwx', acl)
                self.assertIn('user:' + str(service_uid) + ':rwx', acl)
                self.assertIn('mask::' + permissions, acl)
                self.assertIn('other::---', acl)
            self.assertIn('default:user:' + str(service_uid) + ':rwx',
                installer.command(['/usr/bin/getfacl', '--numeric', '--omit-header', '--', str(child)]).decode())


if __name__ == '__main__':
    unittest.main()
