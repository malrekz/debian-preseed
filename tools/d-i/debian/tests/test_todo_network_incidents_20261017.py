"""Disposable-only fixtures for the supplied Bitwarden and USB Ethernet logs."""
from __future__ import annotations

from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation
sys.path.pop(0)
require_test_isolation()

from contextlib import redirect_stderr, redirect_stdout
import io
import importlib.util
import json
import os
import shlex
import shutil
import stat
import subprocess
import tempfile
import types
import unittest
from unittest import mock

from payload_fixture import python_library, read_text

TARGET = Path(__file__).resolve().parents[1] / 'hooks/target'
sys.path.insert(0, str(python_library(TARGET / 'usr/local/lib/python3/dist-packages', historical_managed_apps=True)))
from labwc_managed_app import profiles

hotplug = types.ModuleType('hotplug_fixture')
exec(compile(read_text(TARGET / 'usr/local/libexec/network-ifup-hotplug'),
             'network-ifup-hotplug', 'exec'), hotplug.__dict__)


class NetworkReadinessTests(unittest.TestCase):
    """Run the shell adapter only in the guarded image, with HTTP replaced."""
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.control = self.root / 'reply.json'
        self.calls = self.root / 'calls.json'
        self.curl = self.root / 'curl-fixture'
        self.curl.write_text('#!' + sys.executable + ' -I\n' +
            'from pathlib import Path\nimport json, os, sys, time\n' +
            f'config = json.loads(Path({str(self.control)!r}).read_text())\n' +
            f'Path({str(self.calls)!r}).write_text(json.dumps([sys.argv[1:], sorted(os.environ)]))\n' +
            'if config.get("sleep"):\n    time.sleep(30)\n' +
            'print(config["response"], end="")\n' +
            'print("fixture transport diagnostic", file=sys.stderr)\n' +
            'sys.exit(config["status"])\n')
        self.curl.chmod(0o700)
        self.helper = self.root / 'network-online-check'
        source = read_text(TARGET / 'usr/local/libexec/network-online-check')
        self.assertEqual(source.count('/usr/bin/curl'), 2)
        # Only the HTTP delegate is replaced. The image owns sh/env/timeout.
        # Shorten the private copy's deadline for the termination fixture.
        self.helper.write_text(source.replace('/usr/bin/curl', shlex.quote(str(self.curl)))
                               .replace('10s', '0.1s').replace('2s', '0.2s'))

    def invoke(self, response='200', status=0, *, sleep=False, args=()):
        self.control.write_text(json.dumps({'response': response, 'status': status, 'sleep': sleep}))
        return subprocess.run(['/bin/sh', str(self.helper), *args],
            env={'PATH': '/usr/bin:/bin', 'HOME': str(self.root), 'LC_ALL': 'C',
                 'HTTPS_PROXY': 'http://fixture-secret@invalid',
                 'CURL_CA_BUNDLE': '/untrusted-fixture-ca', 'CURL_HOME': '/untrusted-fixture-home'},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)

    def test_success_checks_https_without_inheriting_proxy_or_curl_configuration(self):
        result = self.invoke()
        self.assertEqual(result.returncode, 0, result.stderr)
        argv, environment = json.loads(self.calls.read_text())
        self.assertEqual(argv[0], '-q')
        self.assertIn('--head', argv)
        self.assertIn('--fail', argv)
        self.assertEqual(argv[argv.index('--proto') + 1], '=https')
        self.assertEqual(argv[argv.index('--max-redirs') + 1], '0')
        self.assertEqual(argv[-1], 'https://deb.debian.org/debian/')
        self.assertFalse(set(environment) & {'HTTPS_PROXY', 'CURL_CA_BUNDLE', 'CURL_HOME'})
        self.assertEqual(result.stdout + result.stderr, '')

    def test_dns_tls_http_transport_failure_and_redirect_skip_work_without_raw_diagnostics(self):
        for response, status in (('000', 6), ('000', 7), ('000', 28), ('000', 60),
                                 ('503', 22), ('302', 0), ('invalid', 0), ('200', 1)):
            with self.subTest(response=response, status=status):
                result = self.invoke(response, status)
                self.assertEqual(result.returncode, 1)
                self.assertIn('status=skipped', result.stdout)
                self.assertNotIn('fixture-secret', result.stdout + result.stderr)
                self.assertNotIn('transport diagnostic', result.stdout + result.stderr)

    def test_timeout_is_bounded_and_missing_delegate_is_a_configuration_failure(self):
        result = self.invoke(sleep=True)
        self.assertEqual(result.returncode, 1)
        self.curl.chmod(0o600)
        result = self.invoke()
        self.assertEqual(result.returncode, 255)
        self.assertIn('missing-delegate', result.stderr)

    def test_unsupported_arguments_never_reach_the_probe(self):
        result = self.invoke(args=('https://untrusted.invalid/',))
        self.assertEqual(result.returncode, 255)
        self.assertFalse(self.calls.exists())


@unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                     'native toolchain required in the isolated guest')
class BitwardenProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        from test_kernel_veth_networking import build_payload_helper
        build_directory = tempfile.TemporaryDirectory(prefix='native-bitwarden-integration-')
        cls.addClassCleanup(build_directory.cleanup)
        cls.build_root = Path(build_directory.name)
        build_payload_helper(cls.build_root, 'sandbox-supervisor')
        native = TARGET.parents[1] / 'scripts/native'
        spec = importlib.util.spec_from_file_location('bitwarden_seed_compiler',
                                                     native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        (cls.build_root / 'source.nim').write_text(
            'import std/[os,posix]\n'
            'import native_app_capabilities, native_app_plan, native_session_account, native_persistent_resources\n'
            'try:\n'
            '  let account=DesktopAccount(uid: uint32(getuid()), gid: uint32(getgid()), home: paramStr(1), runtime: paramStr(1))\n'
            '  let profile=profileFor(scopeManaged,"bitwarden")\n'
            '  prepareBitwardenIntegration(profile,account,uint32(getuid()),paramStr(2))\n'
            'except ValueError:quit(1)\n', encoding='utf-8')
        cls.probe = compiler.build(cls.build_root, 'sandbox-supervisor')
        cls.environment = compiler.environment(cls.build_root)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / 'home'
        self.home.mkdir(mode=0o700)
        self.paths = profiles.BITWARDEN_NATIVE_MESSAGING_PATHS
        for relative in self.paths:
            (self.home / relative).mkdir(parents=True, mode=0o700)
        self.payload = b'fixture proxy bytes, never executed\n'
        self.vendor = self.root / 'vendor-proxy'
        self.vendor.write_bytes(self.payload)
        self.vendor.chmod(0o700)

    def command(self):
        return [str(self.probe), str(self.home), str(self.vendor)]

    def prepare(self, status=0):
        result = subprocess.run(self.command(), cwd=self.build_root,
                                env=self.environment, capture_output=True, timeout=5)
        self.assertEqual(result.returncode, status, result.stderr)

    def test_all_nine_missing_proxies_get_complete_private_copies(self):
        self.prepare()
        self.assertEqual(len(self.paths), 9)
        inodes = set()
        for relative in self.paths:
            directory = self.home / relative
            path = directory / '.bitwarden_desktop_proxy'
            self.assertEqual(path.read_bytes(), self.payload)
            self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
            self.assertEqual(path.stat().st_nlink, 1)
            self.assertEqual(list(directory.iterdir()), [path])
            inodes.add(path.stat().st_ino)
        self.assertEqual(len(inodes), 9)

    def test_repeated_launch_preserves_existing_proxy_bytes_and_mode(self):
        self.prepare()
        first = self.home / self.paths[0] / '.bitwarden_desktop_proxy'
        first.write_bytes(b'account existing proxy')
        first.chmod(0o500)
        identity = first.stat().st_ino
        self.vendor.unlink()  # A healthy launch must not open the vendor.
        self.prepare()
        self.assertEqual(first.read_bytes(), b'account existing proxy')
        self.assertEqual(first.stat().st_ino, identity)
        self.assertEqual(stat.S_IMODE(first.stat().st_mode), 0o500)

    def test_deleted_proxy_is_repaired_on_the_next_launch(self):
        self.prepare()
        path = self.home / self.paths[3] / '.bitwarden_desktop_proxy'
        path.unlink()
        self.prepare()
        self.assertEqual(path.read_bytes(), self.payload)

    def test_symlinked_destination_is_rejected_without_touching_its_target(self):
        unrelated = self.root / 'unrelated'
        unrelated.write_bytes(b'preserve')
        path = self.home / self.paths[-1] / '.bitwarden_desktop_proxy'
        path.symlink_to(unrelated)
        self.prepare(1)
        self.assertEqual(unrelated.read_bytes(), b'preserve')
        self.assertEqual(list((self.home / self.paths[0]).iterdir()), [])

    def test_symlinked_parent_is_rejected_before_any_copy(self):
        directory = self.home / self.paths[-1]
        directory.rmdir()
        unrelated = self.root / 'other-directory'
        unrelated.mkdir()
        directory.symlink_to(unrelated, target_is_directory=True)
        self.prepare(1)
        self.assertEqual(list(unrelated.iterdir()), [])
        self.assertEqual(list((self.home / self.paths[0]).iterdir()), [])

    def test_source_failure_leaves_no_partial_proxy_or_temporary_file(self):
        self.vendor.unlink()
        self.prepare(1)
        for relative in self.paths:
            self.assertEqual(list((self.home / relative).iterdir()), [])

    def test_write_failure_removes_incomplete_temporary_file(self):
        # Apply the limit only to the inert native fixture child. Ignore the
        # corresponding signal so write(2) returns EFBIG and exercises cleanup.
        wrapper = ('import os, resource, signal, sys; '
                   'resource.setrlimit(resource.RLIMIT_FSIZE, (1, 1)); '
                   'signal.signal(signal.SIGXFSZ, signal.SIG_IGN); '
                   'os.execv(sys.argv[1], sys.argv[1:])')
        result = subprocess.run([sys.executable, '-I', '-c', wrapper, *self.command()],
                                cwd=self.build_root, env=self.environment,
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 1, result.stderr)
        for relative in self.paths:
            self.assertEqual(list((self.home / relative).iterdir()), [])

    def test_vendor_read_is_bounded_and_rejects_nonregular_files(self):
        with self.vendor.open('r+b') as stream:
            stream.truncate(32 * 1024 * 1024 + 1)
        self.prepare(1)
        self.vendor.unlink()
        os.mkfifo(self.vendor, 0o600)
        self.prepare(1)
        for relative in self.paths:
            self.assertEqual(list((self.home / relative).iterdir()), [])

    def test_concurrent_publication_keeps_complete_private_files(self):
        with subprocess.Popen(self.command(), cwd=self.build_root, env=self.environment,
                              stdout=subprocess.DEVNULL, stderr=subprocess.PIPE) as first:
            self.prepare()
            _, error = first.communicate(timeout=5)
            self.assertEqual(first.returncode, 0, error)
        for relative in self.paths:
            directory = self.home / relative
            path = directory / '.bitwarden_desktop_proxy'
            self.assertEqual(path.read_bytes(), self.payload)
            self.assertEqual(path.stat().st_nlink, 1)
            self.assertEqual(list(directory.iterdir()), [path])


class HotplugIfupTests(unittest.TestCase):
    def invoke(self, status, identities):
        with mock.patch.object(hotplug, 'device_identity', side_effect=identities), \
                mock.patch.object(hotplug.subprocess, 'run', return_value=types.SimpleNamespace(returncode=status)) as run, \
                redirect_stdout(io.StringIO()), redirect_stderr(io.StringIO()):
            result = hotplug.main(['eth0'])
        return result, run

    def test_usb_removal_converts_only_ifups_ordinary_failure_to_cancellation(self):
        self.assertEqual(self.invoke(1, [(1, 2, 3), None])[0], 0)
        for status in (2, 124, -15, -9):
            with self.subTest(status=status):
                self.assertEqual(self.invoke(status, [(1, 2, 3)])[0], status)

    def test_present_or_replaced_device_does_not_hide_configuration_failure(self):
        for after in ((1, 2, 3), (1, 9, 10)):
            self.assertEqual(self.invoke(1, [(1, 2, 3), after])[0], 1)
        self.assertEqual(self.invoke(0, [(1, 2, 3), (1, 9, 10)])[0], 1)

    def test_absent_device_does_not_execute_ifup_and_success_keeps_exact_argv(self):
        result, run = self.invoke(0, [None])
        self.assertEqual(result, 0)
        run.assert_not_called()
        result, run = self.invoke(0, [(1, 2, 3), (1, 2, 3)])
        self.assertEqual(result, 0)
        self.assertEqual(run.call_args.args[0], ['/usr/sbin/ifup', '--allow=hotplug', 'eth0'])
        self.assertEqual(run.call_args.kwargs['env'],
                         {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C'})

    def test_invalid_names_never_reach_sysfs_or_a_command(self):
        with mock.patch.object(hotplug, 'device_identity') as identity, \
                mock.patch.object(hotplug.subprocess, 'run') as run, redirect_stderr(io.StringIO()):
            for value in ('../eth0', '-bad', 'lo', '', 'a' * 16):
                self.assertEqual(hotplug.main([value]), 2)
        identity.assert_not_called()
        run.assert_not_called()

    def test_identity_is_read_from_owned_fixture_sysfs_only(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            directory = root / 'eth0'
            directory.mkdir()
            (directory / 'ifindex').write_text('7\n', encoding='ascii')
            with mock.patch.object(hotplug, 'Path', return_value=root):
                self.assertEqual(hotplug.device_identity('eth0')[2], 7)
                self.assertIsNone(hotplug.device_identity('absent'))
                (directory / 'ifindex').write_text('invalid\n', encoding='ascii')
                with self.assertRaises(ValueError):
                    hotplug.device_identity('eth0')

    def test_public_adapter_preserves_term_and_kill_as_signals(self):
        # Run the real adapter in a disposable child, with both sysfs and
        # ifup replaced before execution. Only that child's PID is signalled.
        program = r'''
import pathlib, subprocess, sys, types
source = pathlib.Path(sys.argv[1]).read_text()
root = pathlib.Path(sys.argv[2])
status = int(sys.argv[3])
def fixture_path(value):
    if value != '/sys/class/net':
        raise AssertionError('unexpected device path')
    return root
pathlib.Path = fixture_path
subprocess.run = lambda *args, **kwargs: types.SimpleNamespace(returncode=status)
sys.argv = ['network-ifup-hotplug', 'eth0']
exec(compile(source, 'network-ifup-hotplug', 'exec'), {'__name__': '__main__'})
'''
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            device = root / 'eth0'
            device.mkdir()
            (device / 'ifindex').write_text('7\n', encoding='ascii')
            for status in (-15, -9):
                with self.subTest(status=status):
                    result = subprocess.run(
                        [sys.executable, '-I', '-B', '-c', program,
                         str(TARGET / 'usr/local/libexec/network-ifup-hotplug'), str(root), str(status)],
                        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(root)},
                        stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                    )
                    self.assertEqual(result.returncode, status, result.stderr)
