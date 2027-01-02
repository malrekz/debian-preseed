"""Isolated regression tests for the actual standalone native ZRAM entrypoints.

No successful privileged operation is attempted. Self-tests exercise pure
policy, protocol and process-local signal handling; rejected requests never
reach a storage device, systemd manager or production socket.
"""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import importlib.util
import re
import subprocess
import tempfile
import unittest

from test_zram_config_boundaries_20261205 import policy_text

NATIVE = Path(__file__).resolve().parents[1] / 'scripts/native'
PATHS = {'DEV': '/dev', 'SYS': '/sys', 'PROC': '/proc',
         'RUN': '/run', 'VAR_LIB': '/var/lib', 'ETC': '/etc',
         'USR': '/usr', 'USR_LOCAL_LIBEXEC': '/usr/local/libexec'}

CONTROLLER = {
    'source.nim': 'zram-controller.nim',
    'zram_config.nim': 'zram-config.nim',
    'zram_core.nim': 'zram-native.nim',
    'zram_maintenance.nim': 'zram-maintenance.nim',
    'zram_owner.nim': 'zram-controller-owner.nim',
}
STORAGE = {
    'source.nim': 'zram-storage.nim',
    'zram_config.nim': 'zram-config.nim',
}
SOURCES = {
    'zram-controller': CONTROLLER,
    'zram-writeback': {**CONTROLLER, 'zram_client.nim': 'zram-client.nim'},
    'zram-storage': STORAGE,
    'zram-device-setup': {**STORAGE, 'zram_setup.nim': 'zram-setup-owner.nim'},
}


def stage_native_sources(work, members):
    for leaf, original in members.items():
        source = (NATIVE / original).read_text(encoding='utf-8')
        source = re.sub(r'__INSTALLER_PATH_DIR_([A-Z_]+)__',
                        lambda match: PATHS[match.group(1)], source)
        if '__INSTALLER_' in source:
            raise ValueError('unresolved native fixture placeholder')
        (work / leaf).write_text(source, encoding='utf-8')


class NativeZramExecutables(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        temporary = tempfile.TemporaryDirectory(prefix='zram-executables-')
        cls.addClassCleanup(temporary.cleanup)
        cls.root = Path(temporary.name)
        spec = importlib.util.spec_from_file_location(
            'zram_executable_build_fixture', NATIVE / 'build-waybar-run.py')
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cls.executables = {}
        for kind, members in SOURCES.items():
            work = cls.root / kind
            work.mkdir(mode=0o700)
            stage_native_sources(work, members)
            cls.executables[kind] = module.build(work, kind)

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='zram-executable-data-')
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.config = self.work / 'policy.ini'
        self.config.write_text(policy_text(), encoding='ascii')
        self.config.chmod(0o600)

    def invoke(self, kind, *args):
        return subprocess.run(
            [str(self.executables[kind]), *map(str, args)], cwd=self.work,
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(self.work),
                 'TMPDIR': str(self.work), 'TMP': str(self.work), 'TEMP': str(self.work)},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)

    def expect(self, kind, code, *args):
        result = self.invoke(kind, *args)
        self.assertEqual(result.returncode, code, result.stderr)
        self.assertEqual(result.stdout, '')
        if code == 0:
            self.assertEqual(result.stderr, '')
        return result

    def test_native_controller_and_client_policy_protocol_and_signals(self):
        for kind in ('zram-controller', 'zram-writeback'):
            with self.subTest(kind=kind):
                self.expect(kind, 0, '--installer-self-test')
                self.expect(kind, 64)
                self.expect(kind, 64, '--config', self.config, 'unknown')
        result = self.invoke('zram-writeback', '--version')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'zram-writeback 1.0\n')

    def test_native_disabled_controller_never_acquires_runtime_authority(self):
        for section, key in (('daemon', 'enabled'), ('policy', 'pressure_enabled')):
            self.config.write_text(policy_text(section, key, '0'), encoding='ascii')
            for action in ('daemon', 'validate-runtime'):
                self.expect('zram-controller', 0, '--config', self.config, action)

    def test_native_disabled_setup_gates_controller_preflight_and_daemon(self):
        defaults = self.config.parent / 'setup.conf'
        defaults.write_text('ZRAM_ENABLE="0"\n', encoding='ascii')
        defaults.chmod(0o600)
        for action in ('daemon', 'validate-runtime'):
            self.expect('zram-controller', 0, '--config', self.config, action)
        defaults.write_text('ZRAM_ENABLE="invalid"\n', encoding='ascii')
        for action in ('daemon', 'validate-runtime'):
            self.expect('zram-controller', 65, '--config', self.config, action)

    def test_native_setup_sizing_health_and_argument_admission(self):
        self.assertNotIn('nanosleep(', (NATIVE / 'zram-setup-owner.nim').read_text(encoding='utf-8'))
        self.expect('zram-device-setup', 0, '--installer-self-test')
        for args in ((), ('start', 'extra'), ('stop', 'extra'),
                     ('provision',), ('provision', '--confirm=wrong')):
            with self.subTest(args=args):
                self.expect('zram-device-setup', 64, *args)

    def test_native_storage_rejects_unproven_policy_before_device_access(self):
        for operation in ('--mapper-open', '--mapper-close', '--swap-on', '--swap-off'):
            with self.subTest(operation=operation):
                result = self.expect('zram-storage', 65, operation,
                                     self.config, '0', '0' * 64)
                self.assertIn('policy changed since transaction start', result.stderr)
        self.expect('zram-storage', 64, '--unknown', self.config, '0', '0' * 64)

    def test_native_client_refuses_nonproduction_kernel_roots(self):
        self.config.write_text(policy_text('paths', 'sysfs_root', str(self.work / 'sys')),
                               encoding='ascii')
        result = self.expect('zram-writeback', 65, '--config', self.config, 'status', '--json')
        self.assertIn('nonproduction roots', result.stderr)
