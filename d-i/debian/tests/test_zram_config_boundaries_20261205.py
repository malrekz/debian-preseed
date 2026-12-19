"""Regression coverage for the actual AOT ZRAM configuration executable.

The private isolated guest builds the same production entrypoint and uses only
data files; no service, device, swap or sysfs operation is invoked.
"""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import atexit
from functools import lru_cache
import importlib.util
import json
import os
import re
import subprocess
import tempfile
import unittest

NATIVE = Path(__file__).resolve().parents[1] / 'scripts/native'
POLICY = {
    'writeback': {
        'enabled': '0',
        'writeback_batch_size': '64',
        'writeback_batch_size_adaptive': '1',
        'writeback_batch_size_normal': '8',
        'writeback_batch_size_pressure': '32',
        'writeback_batch_size_emergency': '64',
        'writeback_batch_size_rotational_max': '4',
        'writeback_max_pages_pressure': '32768',
        'writeback_max_pages_emergency': '65536',
    },
    'limits': {
        'writeback_batch_size_max': '64',
        'writeback_pass_pages_max': '65536',
        'block_state_max_lines': '262144',
        'block_state_fallback_lines': '65536',
        'logical_block_size_fallback': '4096',
        'writeback_spec_max_bytes': '4096',
        'writeback_chunks_per_class_max': '32',
        'psi_window_min_us': '1000000',
        'psi_window_max_us': '10000000',
        'daemon_seconds_max': '86400',
    },
}


def policy_text(section=None, key=None, value=None):
    data = {name: fields.copy() for name, fields in POLICY.items()}
    if section is not None:
        data.setdefault(section, {})[key] = value
    return ''.join(f'[{name}]\n' + ''.join(f'{k}={v}\n' for k, v in fields.items())
                   for name, fields in data.items())


@lru_cache(maxsize=1)
def native_config_executable():
    temporary = tempfile.TemporaryDirectory(prefix='zram-config-build-')
    atexit.register(temporary.cleanup)
    work = Path(temporary.name)
    compiler = importlib.util.spec_from_file_location(
        'zram_config_build_fixture', NATIVE / 'build-waybar-run.py')
    module = importlib.util.module_from_spec(compiler)
    compiler.loader.exec_module(module)
    source = (NATIVE / 'zram-config.nim').read_text(encoding='utf-8')
    paths = {'DEV': '/dev', 'SYS': '/sys', 'PROC': '/proc',
             'RUN': '/run', 'VAR_LIB': '/var/lib'}
    source = re.sub(r'__INSTALLER_PATH_DIR_([A-Z_]+)__',
                    lambda match: paths[match.group(1)], source)
    if '__INSTALLER_' in source:
        raise ValueError('unresolved native configuration fixture placeholder')
    (work / 'source.nim').write_text(source, encoding='utf-8')
    return module.build(work, 'zram-config')



def normalize_fixture(policy, *, check=True):
    with tempfile.TemporaryDirectory(prefix='zram-normalize-') as tmp:
        path = Path(tmp) / 'policy.conf'
        path.write_text(''.join(f'[{section}]\n' + ''.join(f'{key}={value}\n' for key, value in fields.items())
                                for section, fields in policy.items()), encoding='utf-8')
        path.chmod(0o600)
        result = subprocess.run([str(native_config_executable()), '--normalize', str(path)],
                                cwd=tmp, capture_output=True, text=True, timeout=5,
                                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': tmp,
                                     'TMPDIR': tmp, 'TMP': tmp, 'TEMP': tmp})
    if not check:
        return result
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


class ZramConfigBoundaries(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.executable = native_config_executable()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='zram-config-data-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def invoke(self, path, mode='policy'):
        option = '--normalize' if mode == 'policy' else '--setup-enabled'
        return subprocess.run(
            [str(self.executable), option, str(path)], cwd=self.root,
            env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(self.root),
                 'TMPDIR': str(self.root), 'TMP': str(self.root), 'TEMP': str(self.root)},
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)

    def accept(self, path, mode='policy'):
        result = self.invoke(path, mode)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        return json.loads(result.stdout) if mode == 'policy' else int(result.stdout)

    def reject(self, path, mode='policy'):
        result = self.invoke(path, mode)
        self.assertEqual(result.returncode, 65, result.stderr)
        self.assertEqual(result.stdout, '')
        self.assertIn('invalid ZRAM configuration:', result.stderr)

    def test_policy_parser_preserves_literal_values_and_rejects_duplicate_or_oversized_data(self):
        path = self.root / 'policy.conf'
        path.write_text(policy_text() + '[Zram]\r\nAlgorithm="lz4"\r\n'
                        'algorithm_params="level=3"\r\nmem_limit=2GiB # comment\n'
                        'device_name=\n', encoding='utf-8')
        path.chmod(0o600)
        cfg = self.accept(path)
        self.assertEqual(cfg['ZRAM_COMPRESSION_ALGORITHM'], 'lz4')
        self.assertEqual(cfg['ZRAM_ALGORITHM_PARAMS'], 'level=3')
        self.assertEqual(cfg['ZRAM_MEM_LIMIT_BYTES'], '2147483648')
        self.assertEqual(cfg['ZRAM_SWAP_DEVICE_NAME'], 'zram0')
        for data in ('Value=outside\n', '[global]\nvalue=a\n',
                     '[writeback]\nENABLED=0\n',
                     '[zram]\nalgorithm=\x00\n',
                     '[zram]\nalgorithm=' + 'x'*4097,
                     '[zram]\nalgorithm_params="$(not-executed) # data"\n',
                     '[zram]\nunknown=1\n', '#'*65537):
            with self.subTest(data=data[:40]):
                path.write_text(policy_text() + data, encoding='utf-8')
                self.reject(path)

    def test_setup_assignments_are_literal_bounded_and_keep_enable_semantics(self):
        path = self.root / 'setup.conf'
        for enabled in (0, 1):
            path.write_text(f'# fixture\nZRAM_ENABLE="{enabled}"\r\n'
                            'ZRAM_SWAP_DEVICE=/dev/zram0\n', encoding='utf-8')
            path.chmod(0o600)
            self.assertEqual(self.accept(path, 'setup'), enabled)
        for data in ('ZRAM_ENABLE=2\n', 'ZRAM_ENABLE=1\nZRAM_ENABLE=0\n',
                     'ZRAM_SWAP_DEVICE=$(not-a-command)\n',
                     'ZRAM_SWAP_DEVICE=' + 'x'*513, '# comment\n'*6554,
                     'ZRAM_BACKING_RESERVE_MIB=-1\n',
                     'ZRAM_BACKING_RESERVE_MIB=17592186044416\n'):
            with self.subTest(data=data[:40]):
                path.write_text(data, encoding='utf-8')
                self.reject(path, 'setup')

    def test_numeric_contracts_are_exact_and_reject_overflow(self):
        path = self.root / 'numeric.conf'
        for section, key, value, normalized, expected in (
                ('writeback', 'daily_writeback_limit', '18446744073709551615',
                 'ZRAM_DAILY_WRITEBACK_LIMIT_BYTES', '18446744073709551615'),
                ('writeback', 'rolling_writeback_limit', '2GiB',
                 'ZRAM_ROLLING_WRITEBACK_LIMIT_BYTES', '2147483648'),
                ('writeback', 'lifetime_writeback_limit', '4096',
                 'ZRAM_LIFETIME_WRITEBACK_LIMIT_BYTES', '4096'),
                ('zram', 'swap_priority', '-1', 'ZRAM_SWAP_PRIORITY', '-1'),
                ('zram', 'swap_priority', '32767', 'ZRAM_SWAP_PRIORITY', '32767'),
                ('io_pressure', 'some_avg10_min', '99.999999',
                 'ZRAM_IO_PSI_SOME_AVG10_THRESHOLD_UNITS', '99999999'),
                ('writeback', 'maintenance_page_indexes',
                 'page_indexes=0-18446744073709551614',
                 'ZRAM_MAINTENANCE_PAGE_INDEXES', 'page_indexes=0-18446744073709551614')):
            with self.subTest(section=section, key=key, value=value):
                path.write_text(policy_text(section, key, value), encoding='utf-8')
                path.chmod(0o600)
                self.assertEqual(self.accept(path)[normalized], expected)
        for section, key, value in (
                ('writeback', 'daily_writeback_limit', '18446744073709551616'),
                ('zram', 'swap_priority', '9223372036854775808'),
                ('zram', 'swap_priority', '-9223372036854775809'),
                ('zram', 'swap_priority', '32768'),
                ('zram', 'swap_priority', '-2'),
                ('io_pressure', 'some_avg10_min', '18446744073709.551616'),
                ('io_pressure', 'some_avg10_min', '100.000001'),
                ('writeback', 'rolling_writeback_limit', '16777216TiB'),
                ('writeback', 'daily_writeback_limit', '4095'),
                ('writeback', 'rolling_writeback_limit', '4095'),
                ('writeback', 'lifetime_writeback_limit', '4095'),
                ('writeback', 'maintenance_page_indexes', 'page_indexes=0-18446744073709551615'),
                ('writeback', 'maintenance_page_indexes', 'page_indexes=0-18446744073709551614 page_index=0'),
                ('writeback', 'maintenance_page_indexes', 'page_index=18446744073709551616'),
                ('writeback', 'maintenance_page_indexes', 'page_indexes=0-18446744073709551616')):
            with self.subTest(section=section, key=key, value=value):
                path.write_text(policy_text(section, key, value), encoding='utf-8')
                self.reject(path)

    def test_both_config_readers_reject_aliases_fifos_and_writable_files(self):
        path = self.root / 'input'
        for mode, valid in (('policy', policy_text()), ('setup', 'ZRAM_ENABLE=0\n')):
            path.write_text(valid, encoding='utf-8')
            path.chmod(0o600)
            self.accept(path, mode)
            alias = self.root / 'alias'
            os.link(path, alias)
            self.reject(path, mode)
            alias.unlink()
            alias.symlink_to(path)
            self.reject(alias, mode)
            alias.unlink()
            fifo = self.root / 'fifo'
            os.mkfifo(fifo, 0o600)
            self.reject(fifo, mode)
            fifo.unlink()
            path.chmod(0o666)
            self.reject(path, mode)
            path.chmod(0o600)
            replacement = self.root / 'replacement'
            replacement.write_text(valid, encoding='utf-8')
            replacement.chmod(0o600)
            os.replace(replacement, path)
            self.accept(path, mode)

    def test_native_policy_rejects_missing_required_keys_and_state_collisions(self):
        path = self.root / 'policy.conf'
        for data in (policy_text().replace('writeback_batch_size_max=64\n', ''),
                     policy_text('runtime', 'metrics_file', '/run/zram/controller.state'),
                     policy_text('runtime', 'control_socket', '/run/zram/zram-writeback.lock'),
                     policy_text('writeback', 'enabled', '1')):
            with self.subTest(data=data[-100:]):
                path.write_text(data, encoding='utf-8')
                path.chmod(0o600)
                self.reject(path)
