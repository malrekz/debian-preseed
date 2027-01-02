"""Native migration contracts and isolated executable core tests."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import importlib.util
import json
import os
import shutil
import subprocess
import tempfile
import unittest

from zram_native_fixture import NativeCoreFixture, Output, native_fixture_executable

SEED = Path(__file__).resolve().parents[1]
TARGET = SEED / 'hooks/target'
NATIVE = SEED / 'scripts/native'


class NativeZramContract(unittest.TestCase):
    def test_foundation_builds_before_activation_and_preserves_setup(self):
        foundation = (SEED / 'scripts/common/system-foundation.sh').read_text()
        self.assertIn('provision --confirm=I_UNDERSTAND_ZRAM_DESTRUCTIVE_INIT', foundation)
        self.assertLess(foundation.index('installer_compile_native_helper zram-config'),
                        foundation.index('for unit_path in "$FILE_ZRAM_SETUP_SERVICE"'))
        common = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        self.assertIn('scripts/native/zram-native.nim "$native_stage/zram_core.nim"', common)
        self.assertIn('native_source=scripts/native/zram-config.nim', common)
        self.assertLess(foundation.index('installer_compile_native_helper zram-config'),
                        foundation.index('provision --confirm=I_UNDERSTAND_ZRAM_DESTRUCTIVE_INIT'))
        self.assertNotIn('zram-native.so', common)

    def test_only_single_writer_links_core(self):
        owner = (NATIVE / 'zram-controller-owner.nim').read_text()
        run = owner.split('proc ownerRun(', 1)[1]
        self.assertLess(run.index('ownerLock('), run.index('ownerListen('))
        self.assertLess(run.index('ownerValidate(cfg)'), run.index('runtimeRefresh(cfg)'))
        controller_source = (NATIVE / 'zram-controller.nim').read_text()
        self.assertIn('include zram_core', controller_source)
        self.assertIn('include zram_maintenance', controller_source)
        policy = (TARGET / 'etc/apparmor.d/common/system-wrappers.tmpl').read_text()
        controller = policy.split('profile zram-controller ', 1)[1].split('\n}', 1)[0]
        self.assertNotIn('zram-native.so mr,', controller)
        self.assertIn('abstractions/wrapper-base', controller)
        self.assertIn('installer_compile_native_helper zram-controller', (SEED / 'scripts/common/system-foundation.sh').read_text())
        self.assertNotIn('installer_compile_native_helper zram ||', (SEED / 'scripts/common/system-foundation.sh').read_text())
        client = policy.split('profile zram-writeback ', 1)[1].split('\n}', 1)[0]
        self.assertNotIn('zram-native.so mr,', client)
        self.assertIn('/{meminfo,stat,swaps,uptime,vmstat,mounts,cgroups} r,', client)
        self.assertIn('/kernel/mm/lru_gen/{enabled,min_ttl_ms} r,', client)
        self.assertNotIn('/pressure/{memory,cpu,io} rw,', client)
        self.assertNotIn('/block/** rw,', client)
        unit = (TARGET / 'etc/systemd/common/system/zram-controller.service.tmpl').read_text()
        self.assertIn('MemoryDenyWriteExecute=yes', unit)
        self.assertNotIn('\nRuntimeDirectory=zram\n', unit)
        setup_unit = (TARGET / 'etc/systemd/common/system/zram-setup.service.tmpl').read_text()
        self.assertIn('\nRuntimeDirectory=zram\n', setup_unit)
        self.assertIn('RemainAfterExit=yes', setup_unit)
        self.assertIn('ownerControlWait(fd,controllerSignal,0,cint(left))', owner)
        self.assertIn('ownerControlWait(fd,controllerSignal,1,cint(left))', owner)
        self.assertIn('ownerControlWait(-1, fd, 0, 1000) == 2', owner)
        self.assertIn('accept4(fd,NULL,NULL,SOCK_NONBLOCK|SOCK_CLOEXEC)', owner)
        self.assertIn('struct ucred cred;', owner)
        self.assertIn('fileExists(attr) and runtimeBackingAttached(cfg)', owner)
        self.assertIn('zram_native_reactor_arm(0.001)==1', owner)
        source = (SEED / 'scripts/native/zram-native.nim').read_text()
        self.assertIn('O_RDONLY or O_CLOEXEC or O_NONBLOCK', source)
        self.assertIn('O_WRONLY or O_CLOEXEC or O_NONBLOCK or linuxNoFollow', source)
        # Native mutations are limited to runtime attributes and private state.
        self.assertIn('proc atomicPrivateState(', source)
        self.assertIn('proc registerTrigger(', source)
        self.assertEqual(source.count('posix.write('), 3)
        self.assertNotIn('exportc', source)
        self.assertNotIn('dynlib', source)

    def test_native_build_uses_pie_and_no_jit(self):
        compiler = (NATIVE / 'build-waybar-run.py').read_text()
        self.assertIn("'--mm:arc'", compiler)
        self.assertIn("'--opt:speed'", compiler)
        self.assertIn("'--passC:-fPIE'", compiler)
        self.assertIn("'--passL:-pie'", compiler)
        self.assertNotIn('zram-native.so', compiler)
        self.assertNotIn('zram_native_abi', compiler)

    def test_zram_setup_event_first_and_controller_byte_buffer_contracts(self):
        setup = (NATIVE / 'zram-setup-owner.nim').read_text(encoding='utf-8')
        self.assertIn('signalfd(-1, &chld, SFD_CLOEXEC | SFD_NONBLOCK)', setup)
        self.assertIn('sigprocmask(SIG_BLOCK, &chld, &oldmask)', setup)
        self.assertIn('sigprocmask(SIG_SETMASK, &oldmask, NULL)', setup)
        self.assertIn('inotify_init1(IN_CLOEXEC | IN_NONBLOCK)', setup)
        self.assertIn('zs_wait_interruptible', setup)
        self.assertNotIn('nanosleep(', setup)
        write_fn = setup.split('proc setupWrite(', 1)[1].split('proc setupMustWrite(', 1)[0]
        self.assertIn('while offset<data.len:', write_fn)
        self.assertIn('OSErrorCode(EINTR)', write_fn)
        controller = (NATIVE / 'zram-controller-owner.nim').read_text(encoding='utf-8')
        self.assertNotIn('{.noinit.}', controller)
        self.assertIn('var buffer: array[4097, byte]', controller)
        self.assertIn('newStringOfCap(2048)', controller)


@unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                     'packaged native compiler required in the isolated guest')
class NativeZramFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.executable = native_fixture_executable()

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='zram-core-data-')
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name).resolve()
        self.core = NativeCoreFixture(self.executable, self.work)
        self.addCleanup(self.core.close)

    def test_attachment_admission_precedes_native_accounting_and_budget(self):
        maintenance = (NATIVE / 'zram-maintenance.nim').read_text()
        refresh = maintenance.split('proc runtimeRefresh(', 1)[1].split('proc runtimeBudget(', 1)[0]
        allowance = maintenance.split('proc runtimeBudget(', 1)[1].split('proc runtimeIo(', 1)[0]
        self.assertLess(refresh.index('runtimeBackingAttached(cfg)'), refresh.index('zram_native_refresh_ledger('))
        self.assertLess(allowance.index('runtimeBackingAttached(cfg)'), allowance.index('zram_native_ledger_allowance('))
        verify = self.core.verify_attachment
        # Invalid or missing ownership can never authorize a backing write.
        self.assertEqual(verify(None, None, None, None, None, None), 0)
        root = self.work / 'absent-attachment'
        self.assertEqual(verify(os.fsencode(root / 'backing.identity'),
                                os.fsencode(root / 'disk/by-partuuid/12345678-01'),
                                os.fsencode(root / 'mapper/owned'), b'owned',
                                os.fsencode(root / 'sys'),
                                os.fsencode(root / 'sys/block/zram0')), 0)

    def test_native_recompression_admission_and_selector_backoff(self):
        plan = self.core.recompress_pages
        # complete scan, cold and huge candidates; cap the tier by pass
        self.assertEqual(plan(1, 2, 15, 400, 256, 200, 80, 100, 512, 256, 128), 128)
        self.assertEqual(plan(1, 2, 15, 400, 256, 200, 180, 100, 512, 256, 128), 0)
        self.assertEqual(plan(0, 0, 3, 0, 256, 0, 0, 128, 512, 256, 128), 0)
        self.assertEqual(plan(1, 0, 3, 0, 256, 0, 0, 128, 512, 256, 128), 128)
        self.assertEqual(plan(2, 1, 13, 400, 256, 200, 0, 128, 512, 256, 128), 0)
        self.assertEqual(plan(2, 1, 15, 400, 256, 200, 0, 128, 512, 256, 0), 0)
        backoff = self.core.recompress_backoff
        first = b'type=idle priority=1 threshold=2048 max_pages=128'
        second = b'type=idle priority=1 threshold=2048 max_pages=16'
        other = b'type=huge priority=2 threshold=2048 max_pages=128'
        self.assertEqual(backoff(first, 1, 0), 0)
        self.assertEqual(backoff(first, 1, 1), 1)
        self.assertEqual(backoff(second, 2, 0), 1)
        self.assertEqual(backoff(other, 2, 0), 0)
        self.assertEqual(backoff(second, 601, 0), 0)
        self.assertEqual(backoff(b'type=idle priority=4 threshold=2 max_pages=1', 1, 0), -1)

    def test_native_resource_limits_and_runtime_write_boundary(self):
        limit = self.core.limit
        self.assertEqual(limit(512, 256, 64, 0, 32), 32)
        self.assertEqual(limit(0, 256, 64, 0, 32), 0)
        self.assertEqual(limit(512, 0, 0, 0, 0), 512)
        write = self.core.write
        root = self.work / 'runtime-write' / 'block' / 'zram0'
        root.mkdir(parents=True)
        leaf = root / 'writeback_batch_size'
        leaf.write_bytes(b'')
        self.assertEqual(write(os.fsencode(root), b'writeback_batch_size', b'64'), 0)
        self.assertEqual(leaf.read_bytes(), b'64\n')
        self.assertNotEqual(write(os.fsencode(root), b'reset', b'1'), 0)
        self.assertFalse((root / 'reset').exists())
        (root / 'compact').symlink_to(leaf)
        self.assertNotEqual(write(os.fsencode(root), b'compact', b'1'), 0)
        self.assertEqual(leaf.read_bytes(), b'64\n')

    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, 'root-private isolated fixture')
    def test_native_checkpoint_rejects_future_duplicate_and_foreign_boot(self):
        root = self.work / 'checkpoint-fixture'
        root.mkdir(mode=0o700)
        path, boot = root / 'controller.state', root / 'boot_id'
        boot_id = '12345678-1234-1234-1234-123456789abc'
        boot.write_text(boot_id + '\n')
        data = ('schema_version=1\nboot_id=' + boot_id +
                '\nstate=elevated\ntuning_state=pressure\nlast_pass_at=10\n'
                'last_emergency_pass_at=\nnormal_since=\ncandidate_since=7\n'
                'last_idle_mark_generation=0\ncapability_generation=0\n'
                'last_operation=maintenance-pressure\nlast_fault=\nrecovery_backoff_seconds=0\n').encode()
        save = self.core.checkpoint_save
        read = self.core.checkpoint_read
        args = (os.fsencode(path), os.fsencode(boot))
        status = Output(-1)
        self.assertIsNone(read(*args, 20, status))
        self.assertEqual(status.value, 1)
        self.assertEqual(save(*args, data, 20), 1)
        self.assertEqual(read(*args, 20, status), data)
        self.assertEqual(status.value, 0)
        inode = path.stat().st_ino
        self.assertEqual(save(*args, data, 20), 1)
        self.assertEqual(path.stat().st_ino, inode)
        self.assertEqual(save(*args, data + b'state=normal\n', 20), 0)
        self.assertEqual(save(*args, data.replace(b'last_pass_at=10', b'last_pass_at=21'), 20), 0)
        self.assertIsNone(read(*args, 5, status))
        boot.write_text('22345678-1234-1234-1234-123456789abc\n')
        self.assertIsNone(read(*args, 20, status))
        self.assertEqual(status.value, 2)

    def test_native_reactor_control_signal_and_policy_deadlines(self):
        import time
        root = self.work / 'absent-psi'
        root.mkdir()
        control_r, control_w = os.pipe()
        signal_r, signal_w = os.pipe()
        self.core.pass_fds = (control_r, signal_r)
        try:
            self.assertEqual(self.core.reactor_open(
                os.fsencode(root), 1, 1, 100000, 100000, 1000000, 1, 60), 0)
            self.assertTrue(self.core.reactor_wait(control_r, signal_r) & 1)
            os.write(control_w, b'x')
            self.assertTrue(self.core.reactor_wait(control_r, signal_r) & 2)
            os.read(control_r, 1)
            os.write(signal_w, b'T')
            self.assertTrue(self.core.reactor_wait(control_r, signal_r) & 4)
            os.read(signal_r, 1)
            self.assertEqual(self.core.reactor_arm(0.06), 1)
            start = time.monotonic()
            self.assertTrue(self.core.reactor_wait(control_r, signal_r) & 1)
            self.assertGreaterEqual(time.monotonic() - start, 0.045)
            self.assertLess(time.monotonic() - start, 1)
        finally:
            self.core.reactor_close()
            for fd in (control_r, control_w, signal_r, signal_w):
                os.close(fd)

    @unittest.skipUnless(os.geteuid() == 0 and os.getegid() == 0, 'root-private isolated fixture')
    def test_native_ledger_reboot_calendar_and_unsafe_input(self):
        root = self.work / 'wear-fixture'
        root.mkdir(mode=0o700)
        identity, ledger = root / 'backing.identity', root / 'wear-ledger.state'
        boot, sysfs = root / 'boot_id', root / 'zram0'
        sysfs.mkdir()
        raw = str(root / 'dev/disk/by-partuuid/12345678-01')
        identity.write_text('identity_schema_version=1\ndedicated_evidence=installer-partman-dedicated\n'
                            'ownership_generation=1\nraw_partuuid=12345678-01\nraw_path=' + raw + '\n')
        identity.chmod(0o600)
        boot.write_text('12345678-1234-1234-1234-123456789abc\n')
        (sysfs / 'writeback_limit_enable').write_text('1\n')
        (sysfs / 'writeback_limit').write_text('1000\n')
        def args(date):
            return [os.fsencode(x) for x in (ledger, identity, raw, boot, sysfs, date)]
        def refresh(date, writes):
            (sysfs / 'bd_stat').write_text(f'0 0 {writes}\n')
            return self.core.refresh_ledger(*args(date))
        def allowance(date):
            return self.core.ledger_allowance(*args(date), 2, 100, 200, 1000, 1, 100, 1)
        self.assertEqual(refresh('2026-11-28', 12), 1)
        self.assertEqual(allowance('2026-11-28'), 88)
        inode = ledger.stat().st_ino
        self.assertEqual(refresh('2026-11-28', 12), 1)
        self.assertEqual(ledger.stat().st_ino, inode)
        boot.write_text('22345678-1234-1234-1234-123456789abc\n')
        self.assertEqual(allowance('2026-11-28'), 0)
        self.assertEqual(refresh('2026-11-28', 20), 1)
        self.assertIn('lifetime_pages=32\n', ledger.read_text())
        self.assertEqual(allowance('2026-11-28'), 68)
        self.assertEqual(refresh('2026-12-05', 25), 1)
        self.assertIn('rolling_pages=5\n', ledger.read_text())
        self.assertIn('lifetime_pages=37\n', ledger.read_text())
        saved = ledger.read_bytes()
        boot_record = b'boot_id=22345678-1234-1234-1234-123456789abc\n'
        for invalid in (
            saved.replace(boot_record, b''),
            saved.replace(boot_record, b'boot_id=\n'),
            saved.replace(b'identity_key=partuuid-v2:12345678-01',
                          b'identity_key=raw_partuuid=12345678-01'),
        ):
            self.assertNotEqual(invalid, saved)
            ledger.write_bytes(invalid)
            self.assertEqual(refresh('2026-12-05', 25), 0)
            self.assertEqual(allowance('2026-12-05'), 0)
            self.assertEqual(ledger.read_bytes(), invalid)
        ledger.write_bytes(saved)
        self.assertEqual(refresh('2026-12-04', 26), 0)
        self.assertEqual(ledger.read_bytes(), saved)
        ledger.chmod(0o644)
        self.assertEqual(refresh('2026-12-05', 26), 0)
        self.assertEqual(allowance('2026-12-05'), 0)
        self.assertEqual(ledger.read_bytes(), saved)

    def test_native_pressure_classification_separates_memory_and_resource_constraints(self):
        def classify(available, total=1000, some=0, full=0, cpu=90_000_000, io=90_000_000):
            percent, reasons = Output(-1), Output(-1)
            state = self.core.classify_pressure(
                available, total, some, full, cpu, 0, io, 0, 20, 5,
                10_000_000, 2_000_000, 30_000_000, 5_000_000, 0,
                2_000_000, 1_000_000, 10_000_000, 2_000_000, 1, 1,
                percent, reasons)
            return state, percent.value, reasons.value
        self.assertEqual(classify(800), (0, 80, 0))
        self.assertEqual(classify(200), (1, 20, 1 | 16 | 64))
        self.assertEqual(classify(201), (0, 21, 0))
        self.assertEqual(classify(50), (2, 5, 1))
        self.assertEqual(classify(800, some=30_000_000), (2, 80, 2))
        self.assertEqual(classify(800, cpu=-1), (4, 80, 0))
        self.assertEqual(classify(2**62, total=2**63-1), (0, 51, 0))
        self.assertEqual(classify(1001), (4, -1, 0))

    def test_native_io_pair_is_strict_without_json(self):
        path = self.work / 'io-pair'
        path.write_text('some avg10=1.25 avg60=2.00 avg300=3.00 total=4\n'
                        'full avg10=0.25 avg60=1.00 avg300=2.00 total=3\n')
        some, full = Output(), Output()
        self.assertEqual(self.core.io_pair(
            os.fsencode(path), some, full), 0)
        self.assertEqual((some.value, full.value), (1250000, 250000))
        path.write_text('some avg10=1\n')
        self.assertEqual(self.core.io_pair(
            os.fsencode(path), some, full), 6)
        self.assertEqual((some.value, full.value), (-1, -1))

    def test_native_wear_budget_and_media_health(self):
        wear = self.core.wear_allowance
        media = self.core.media_factor
        self.assertEqual(wear(50, 2, 100, 44, 200, 108, 1000, 172, 12, 1, 100, 1), 44)
        self.assertEqual(wear(50, 2, 100, 44, 200, 108, 1000, 172, 12, 1, 50, 1), 0)
        self.assertEqual(wear(50, 2, 100, 44, 200, 108, 1000, 172, 12, 1, 100, 4), 11)
        self.assertEqual(wear(50, 2, 100, 0, 200, 0, 1000, 0, 2**64-1, 1, 100, 1), 0)
        self.assertEqual(wear(1, 2, 100, 0, 200, 0, 0, 0, 0, 1, 100, 1), 0)
        self.assertEqual(media(1, 0, -1, 1, 5, 6), 100)
        self.assertEqual(media(1, 0, -1, 1, 8, 9), 50)
        self.assertEqual(media(1, 0, -1, 2, 5, 6), 25)
        self.assertEqual(media(1, 2, -1, 3, 5, 6), 0)
        self.assertEqual(media(1, 2, -1, 1, 11, 6), 0)
        self.assertEqual(media(1, 0, -1, -1, -1, -1), 0)
        self.assertEqual(media(1, 1, -1, -1, -1, -1), 25)
        for gate in (0, 1, 2):
            self.assertEqual(media(3, gate, -1, -1, -1, -1), 100)
            self.assertEqual(media(3, gate, 1, -1, -1, -1), 100)
            self.assertEqual(media(3, gate, 0, -1, -1, -1), 0)
        self.assertEqual(media(2, 2, 0, -1, -1, -1), 0)

    def query(self, kind, contents, options=None):
        fixture = self.work / 'input'
        fixture.write_text(contents, encoding='ascii')
        raw = self.core.query(kind.encode(), os.fsencode(fixture),
                                             json.dumps(options or {}).encode())
        return json.loads(raw)

    @staticmethod
    def options(limit=100, **builder):
        bounds = {'max_pages': 0, 'chunk_page_limit': 2, 'max_spec_bytes': 256,
                  'max_chunks': 64, **builder}
        return {'line_limit': limit, 'uptime': 100, 'hot_age': 5, 'idle_age': 20,
                'builders': {name: bounds for name in ('idle', 'huge_idle', 'incompressible')}}

    def test_batched_sysfs_stats_and_trigger_counters_preserve_reference_semantics(self):
        directory = self.work / 'stat-fixture'
        directory.mkdir(exist_ok=True)
        for name, value in {
            'mm_stat': ' 9  8  18446744073709551615  4 bad 6 7 8 9\n',
            'io_stat': '0 1 bad 3\n',
            'bd_stat': ' 0 1 18446744073709551615\n',
            'debug_stat': '  1  \n',
            'writeback_limit': '16 \t\n',
        }.items():
            (directory / name).write_text(value, encoding='ascii')

        def native(kind):
            return json.loads(self.core.query(
                kind.encode(), os.fsencode(directory), b'{}'))

        result = native('stat-attrs')
        self.assertEqual(result['raw']['mm_stat'], '9 8 18446744073709551615 4 bad 6 7 8 9')
        self.assertEqual(result['fields']['mm_stat'],
                         ['9', '8', '18446744073709551615', '4', None, '6', '7', '8', '9'])
        self.assertEqual(result['fields']['io_stat'], ['0', '1', None, '3'])
        self.assertEqual(native('trigger-counters'),
                         {'mem_used': '18446744073709551615',
                          'bd_writes': '18446744073709551615', 'remaining': '16'})
        (directory / 'bd_stat').unlink()
        (directory / 'writeback_limit').write_text(' 16\n')
        self.assertEqual(native('trigger-counters'),
                         {'mem_used': '18446744073709551615',
                          'bd_writes': None, 'remaining': None})
        self.assertIsNone(native('stat-attrs')['raw']['bd_stat'])
        (directory / 'debug_stat').write_bytes(b'x' * 65537)
        self.assertEqual(native('stat-attrs'),
                         {'error': 'attribute-too-large', 'attribute': 'debug_stat'})

    def test_native_batched_adapters_match_scalar_expectations(self):
        # Independent expected values replace the old Perl adapter oracle.
        root = self.work / 'adapter-fixture'
        root.mkdir()
        (root / 'mm_stat').write_text(' 9  8  18446744073709551615  4 bad 6 7 8 9\n')
        (root / 'io_stat').write_text('0 1 bad 3\n')
        (root / 'bd_stat').write_text('0 1 18446744073709551615\n')
        (root / 'debug_stat').write_text('  1  \n')
        (root / 'writeback_limit').write_text('16 \t\n')
        expected = ['9', '8', '18446744073709551615', '4', None, '6', '7', '8', '9']
        batch = json.loads(self.core.query(b'stat-attrs', os.fsencode(root), b'{}'))
        self.assertEqual(batch['fields']['mm_stat'], expected)
        self.assertEqual(batch['fields']['io_stat'], ['0', '1', None, '3'])
        self.assertEqual(batch['fields']['bd_stat'], ['0', '1', '18446744073709551615'])
        self.assertEqual(json.loads(self.core.query(b'trigger-counters', os.fsencode(root), b'{}')),
                         {'mem_used': '18446744073709551615',
                          'bd_writes': '18446744073709551615', 'remaining': '16'})

    def test_native_scalar_batches_and_padded_fill_gate_match_reference(self):
        directory = self.work / 'scalar-fixture'
        directory.mkdir(exist_ok=True)
        (directory / 'queue').mkdir(exist_ok=True)
        for name, value in {
            'disksize': '1000\n', 'mm_stat': '  750   10  9\n',
            'queue/logical_block_size': '4096\n', 'writeback_batch_size': '32\n',
            'writeback_limit_enable': '1\n', 'writeback_limit': '18446744073709551615\n',
            'queue/nr_requests': '64\n', 'queue/rotational': '0\n',
        }.items():
            (directory / name).write_text(value, encoding='ascii')
        def native(kind, root=directory):
            return json.loads(self.core.query(
                kind.encode(), os.fsencode(root), b'{}'))
        self.assertEqual(native('fill-sample'), {'disksize': '1000', 'mm_stat': '750'})
        self.assertEqual(native('metric-scalars'), {
            'disksize': '1000', 'queue/logical_block_size': '4096', 'writeback_batch_size': '32',
            'writeback_limit_enable': '1', 'writeback_limit': '18446744073709551615'})
        self.assertEqual(native('queue-scalars', directory / 'queue'),
                         {'nr_requests': '64', 'rotational': '0'})
        sample = native('fill-sample')
        self.assertEqual(int(sample['mm_stat']) * 100 // int(sample['disksize']), 75)
        (directory / 'mm_stat').write_text('75bad 2 3\n')
        self.assertIsNone(native('fill-sample')['mm_stat'])
        (directory / 'disksize').write_text('0\n')
        (directory / 'mm_stat').write_bytes(b'x' * 65537)
        self.assertEqual(native('fill-sample'), {'disksize': '0', 'mm_stat': None})
        (directory / 'disksize').write_text('1000\n')
        self.assertEqual(native('fill-sample'), {'error': 'attribute-too-large', 'attribute': 'mm_stat'})

    def test_native_reject_unsigned_counter_overflow(self):
        directory = self.work / 'overflow-fixture'
        directory.mkdir(exist_ok=True)
        for name, value in {
            'disksize': '18446744073709551616\n',
            'mm_stat': '1 2 18446744073709551616 4 5 6 7 8 9\n',
            'bd_stat': '1 2 18446744073709551615\n',
            'writeback_limit': '99999999999999999999\n',
        }.items():
            (directory / name).write_text(value, encoding='ascii')
        def native(kind):
            return json.loads(self.core.query(
                kind.encode(), os.fsencode(directory), b'{}'))
        self.assertEqual(native('fill-sample'), {'disksize': None, 'mm_stat': None})
        self.assertEqual(native('trigger-counters'),
                         {'mem_used': None, 'bd_writes': '18446744073709551615', 'remaining': None})
        self.assertIsNone(native('stat-attrs')['fields']['mm_stat'][2])

    def test_fixed_point_and_missing_pressure(self):
        self.assertEqual(self.query('pressure', 'some avg10=1.23456789\nfull avg10=0.1\n'),
                         {'some': 1234567, 'full': 100000, 'valid': 1})
        self.assertEqual(self.query('pressure', 'some avg10=1\n'),
                         {'some': 1000000, 'full': None, 'valid': 0})
        self.assertEqual(self.query('meminfo', 'MemAvailable: 4 kB\nMemTotal: 8 kB\n'),
                         {'available': 4096, 'total': 8192, 'valid': 1})

    def test_ambiguous_pressure_and_vmstat_are_never_valid_admission_evidence(self):
        invalid_psi = {'some': None, 'full': None, 'valid': 0}
        invalid_mem = {'available': None, 'total': None, 'valid': 0}
        cases = [
            ('pressure', 'some avg10=1\nsome avg10=0\nfull avg10=0\n', invalid_psi),
            ('pressure', 'some avg10=1 avg10=0\nfull avg10=0\n', invalid_psi),
            ('pressure', 'some avg10=101\nfull avg10=0\n', invalid_psi),
            ('pressure', 'some avg10=0\nfull avg10=1\n', invalid_psi),
            ('meminfo', 'MemAvailable: 4 kB\nMemTotal: 8 kB\nMemTotal: 9 kB\n', invalid_mem),
            ('meminfo', 'MemAvailable: 9 kB\nMemTotal: 8 kB\n', invalid_mem),
            ('meminfo', 'MemAvailable: 0 kB\nMemTotal: 0 kB\n', invalid_mem),
        ]
        for kind, content, expected in cases:
            with self.subTest(kind=kind, content=content):
                self.assertEqual(self.query(kind, content), expected)
        for content, reason in (
            ('allocstall_dma 1\nallocstall_dma 2\n', 'duplicate'),
            ('allocstall_dma not-a-counter\n', 'malformed'),
            ('allocstall_dma 9223372036854775807\nallocstall_normal 1\n', 'counter-overflow'),
        ):
            self.assertEqual(self.query('vmstat', content), {'valid': 0, 'reason': reason})

    def test_io_sample_rejects_malformed_and_duplicate_records(self):
        some = 'some avg10=1.25 avg60=2.00 avg300=3.00 total=1\n'
        full = 'full avg10=0.50 avg60=1.00 avg300=2.00 total=2\n'
        self.assertEqual(self.query('io', some + full),
                         {'sample': {'some': 1250000, 'full': 500000}, 'reason': 'sampled'})
        self.assertEqual(self.query('io', some + some + full)['reason'], 'duplicate')
        self.assertEqual(self.query('io', some + full.replace('avg10=0.50', 'avg10='))['reason'],
                         'malformed')
        # The executable must classify complete, ambiguous and
        # malformed records, including unsigned kernel counter boundaries.
        for contents, reason in (
            (some + full, 'sampled'),
            (some + some + full, 'duplicate'),
            (some + some.replace('total=1', 'total=') + full, 'malformed'),
            (some + full.replace('avg10=0.50', 'avg10='), 'malformed'),
            (some.replace('total=1', 'total=18446744073709551615') + full, 'sampled'),
            (some.replace('total=1', 'total=18446744073709551616') + full, 'malformed'),
            (some.replace('total=1', 'total=00000000000000000001') + full, 'sampled'),
            (some + full.replace('avg300=2.00', 'avg300=101'), 'out-of-range'),
            (some + full.replace('avg10=0.50', 'avg10=2'), 'inconsistent'),
            (some + '\x00' + full, 'malformed'),
            (some, 'incomplete'),
        ):
            with self.subTest(contents=contents):
                native = self.query('io', contents)
                self.assertEqual(native['reason'], reason)

    def test_scan_classification_and_range_limits(self):
        content = ('1 10.1 hi\n2 10.2 hi\n3 10.3 si\n4 99.0 ni\n'
                   '5 10.0 n\n6 10.0 iw\n8 10.0 i\n9 10.0 i\n10 10.0 i')
        result = self.query('block', content, self.options())
        self.assertEqual(result['available'], 1)
        self.assertEqual(result['scanned_lines'], 9)
        self.assertEqual(result['truncated'], 0)
        self.assertEqual(result['stats']['tracked_pages'], 9)
        self.assertEqual(result['stats']['skipped_same_or_written_pages'], 2)
        self.assertEqual(result['stats']['max_page_age_sec'], 90)
        self.assertEqual(result['builders']['idle']['chunks'],
                         ['page_indexes=1-2', 'page_indexes=8-9', 'page_index=10'])
        self.assertEqual(result['builders']['huge_idle']['chunks'], ['page_indexes=1-2'])
        self.assertEqual(result['builders']['incompressible']['chunks'], ['page_index=5'])
        capped = self.query('block', content, self.options(max_pages=2))
        self.assertEqual(capped['builders']['idle']['emitted_pages'], 2)
        self.assertEqual(capped['builders']['idle']['capped'], 1)
        truncated = self.query('block', content, self.options(max_chunks=1))
        self.assertEqual(truncated['builders']['idle']['truncated'], 1)
        self.assertEqual(truncated['builders']['idle']['emitted_pages'], 2)

    def test_scan_eof_limit_and_error_distinctions(self):
        result = self.query('block', '1 1 i\nmalformed\n3 1 hi\n', self.options(limit=2))
        self.assertEqual((result['scanned_lines'], result['truncated']), (3, 1))
        self.assertEqual(result['stats']['tracked_pages'], 1)
        self.assertEqual(self.query('block', 'x' * 4097, self.options()), {'error': 'line-too-long'})
        self.assertEqual(self.query('block', '1 1 i\n', self.options(limit=262145)),
                         {'unsupported': 1})
        self.assertEqual(self.query('block', '1 1 i', self.options())['scanned_lines'], 1)


    def test_block_state_bad_records_cannot_authorize_targeted_writeback(self):
        for text, tracked in (
            ('1 1 i\n1 1 hi\n2 1 i\n', 2),
            ('4 1 i\n2 1 hi\n', 1),
            ('1 1 ix\n2 1 i\n', 1),
            ('1 1 i trailing\n2 1 i\n', 1),
            ('1 1 i\nmalformed\n2 1 i\n', 2),
            ('9223372036854775808 1 i\n', 0),
        ):
            with self.subTest(text=text):
                sample = self.query('block', text, self.options())
                self.assertEqual(sample['available'], 1)
                self.assertEqual(sample['truncated'], 1)
                self.assertEqual(sample['stats']['tracked_pages'], tracked)

    def test_vmstat_aliases_and_missing_required_counter(self):
        text = ('workingset_refault_anon 12\nworkingset_refault_file 13\n'
                'workingset_activate_anon 2\nworkingset_activate_file 3\n'
                'allocstall_dma 4\nallocstall_normal 5\ncompact_stall 6\n')
        sample = self.query('vmstat', text)
        self.assertEqual(sample['valid'], 1)
        self.assertEqual(sample['counters']['allocstall'], 9)
        self.assertEqual(sample['counters']['compaction_stall'], 6)
        missing = self.query('vmstat', text.replace('compact_stall 6\n', ''))
        self.assertEqual(missing['valid'], 0)
        self.assertIn('compaction_stall', missing['missing'])

    def test_vmstat_span_parser_retains_exact_admission(self):
        required = ('workingset_refault_anon 12\nworkingset_refault_file 13\n'
                    'workingset_activate_anon 2\nworkingset_activate_file 3\n'
                    'allocstall 9\ncompaction_stall 6')
        baseline = self.query('vmstat', required)
        self.assertEqual(baseline['valid'], 1)
        ignored = ('unknown_counter invalid extra\n allocstall 999\n'
                   'allocstall_bad-name invalid\n' + 'x' * 513 + '\n')
        self.assertEqual(self.query('vmstat', ignored + required), baseline)
        self.assertEqual(self.query('vmstat', required.replace('allocstall 9', 'allocstall\t9 \t')), baseline)
        for malformed in ('allocstall', 'allocstall 9 extra', 'allocstall +9', 'allocstall 9.0'):
            self.assertEqual(self.query('vmstat', required.replace('allocstall 9', malformed)),
                             {'valid': 0, 'reason': 'malformed'})

    def test_nofollow_and_bounded_input(self):
        fixture = self.work / 'psi-real'
        fixture.write_text('some avg10=1\nfull avg10=0\n')
        link = self.work / 'psi-link'
        link.symlink_to(fixture)
        sample = json.loads(self.core.query(
            b'pressure', os.fsencode(link), b'{}'))
        self.assertEqual(sample, {'some': None, 'full': None, 'valid': 0})
        self.assertEqual(self.query('pressure', 'x' * 65537), {'error': 'oversized'})

    def test_batched_pressure_is_fresh_and_disabled_resources_are_not_read(self):
        root = self.work / 'proc'
        pressure = root / 'pressure'
        pressure.mkdir(parents=True, exist_ok=True)
        (root / 'meminfo').write_text('MemAvailable: 4 kB\nMemTotal: 8 kB\n')
        psi = 'some avg10=1.25\nfull avg10=0.5\n'
        (pressure / 'memory').write_text(psi)
        (pressure / 'cpu').write_text(psi)
        (pressure / 'io').write_text('x' * 65537)
        def sample(cpu, io):
            return json.loads(self.core.query(
                b'pressure-set', os.fsencode(root),
                json.dumps({'cpu': cpu, 'io': io}).encode()))
        first = sample(1, 0)
        self.assertEqual(first['mem_available_bytes'], 4096)
        self.assertEqual(first['cpu_some_avg10_millionths'], 1250000)
        self.assertIsNone(first['io_some_avg10_millionths'])
        self.assertEqual(sample(1, 1), {'error': 'oversized'})
        (pressure / 'cpu').write_text(psi.replace('1.25', '2.50'))
        self.assertEqual(sample(1, 0)['cpu_some_avg10_millionths'], 2500000)

    def test_native_working_set_baseline_and_swap_churn(self):
        path = self.work / 'guard-vmstat'
        keys = ('workingset_refault_anon', 'workingset_refault_file',
                'workingset_activate_anon', 'workingset_activate_file',
                'allocstall', 'compact_stall', 'pswpin', 'pswpout')
        def observe(now, counters):
            path.write_text(''.join(f'{key} {value}\n' for key, value in zip(keys, counters)))
            return self.core.working_set(os.fsencode(path), now, 2, 2, 5)
        self.assertEqual(observe(10, [100] * 8), 1)
        self.assertEqual(observe(11, [100] * 8), 0)
        self.assertEqual(observe(12, [100] * 6 + [110, 110]), 8)
        self.assertEqual(observe(13, [100] * 6 + [110, 110]), 8)
        self.assertEqual(observe(18, [100] * 6 + [110, 110]), 0)
        self.assertEqual(observe(19, [0] * 8), 1)
        self.assertEqual(observe(20, [0] * 7), 1)
        self.assertEqual(observe(21, [0] * 8), 1)

    def test_native_controller_deadlines_and_recovery(self):
        def observe(state, now, last, candidate=-1, normal=-1, last_pass=-1, emergency=-1, tuning=0):
            last_state = Output(last)
            ns, cs, delay = Output(normal), Output(candidate), Output(-1)
            bits = self.core.observe(
                state, tuning, now, last_pass, emergency, 120, 90, 180, 3, 5, 0,
                last_state, ns, cs, delay)
            return bits, last_state.value, ns.value, cs.value, delay.value
        self.assertEqual(observe(1, 100, 0), (8, 0, -1, 100, 3))
        self.assertEqual(observe(1, 103, 0, candidate=100), (9, 0, -1, 100, 120))
        self.assertEqual(observe(2, 104, 1, candidate=100, last_pass=103, tuning=1)[0], 9)
        self.assertEqual(observe(2, 110, 2, candidate=100, last_pass=104, emergency=104, tuning=2)[-1], 84)
        self.assertEqual(observe(0, 110, 2, tuning=2), (8, 2, 110, -1, 180))
        self.assertEqual(observe(0, 290, 2, normal=110), (2, 0, 110, -1, -1))
        self.assertEqual(observe(4, 291, 2, tuning=2), (12, 4, -1, -1, -1))

    def test_typed_pressure_set_does_not_read_disabled_resources_or_reuse_stale_data(self):
        root = self.work / 'typed-proc'
        pressure = root / 'pressure'
        pressure.mkdir(parents=True, exist_ok=True)
        (root / 'meminfo').write_text('MemAvailable: 4 kB\nMemTotal: 8 kB\n')
        (pressure / 'memory').write_text('some avg10=1.25\nfull avg10=0.5\n')
        (pressure / 'io').write_text('x' * 65537)
        def sample(cpu, io):
            values = [Output(123) for _ in range(8)]
            status = self.core.pressure_set(
                os.fsencode(root), cpu, io, *(v for v in values))
            return status, tuple(v.value for v in values)
        self.assertEqual(sample(0, 0), (0, (4096, 8192, 1250000, 500000, -1, -1, -1, -1)))
        self.assertEqual(sample(0, 1), (1, (-1,) * 8))
        (pressure / 'memory').write_text('some avg10=1\nfull avg10=2\n')
        self.assertEqual(sample(0, 0), (0, (4096, 8192, -1, -1, -1, -1, -1, -1)))

    def test_direct_attribute_distinguishes_empty_missing_and_oversized(self):
        fixture = self.work / 'attribute'
        def read():
            status = Output(-1)
            raw = self.core.attr(os.fsencode(fixture), status)
            return status.value, raw
        fixture.write_bytes(b'42\n')
        self.assertEqual(read(), (0, b'42\n'))
        fixture.write_bytes(b'')
        self.assertEqual(read(), (0, b''))
        fixture.write_bytes(b'42\x00tail')
        self.assertEqual(read(), (1, None))
        fixture.unlink()
        os.mkfifo(fixture, 0o600)
        self.assertEqual(read(), (1, None))
        fixture.unlink()
        fixture.write_bytes(b'x' * 65537)
        self.assertEqual(read(), (2, None))
        fixture.unlink()
        self.assertEqual(read(), (1, None))

    def test_allocator_table_requires_complete_device_accounting(self):
        table = ('class size 10% 20% 30% 40% 50% 60% 70% 80% 90% 99% 100% '
                 'obj_allocated obj_used pages_used pages_per_zspage freeable\n'
                 '30 512 0 0 0 0 0 0 0 0 0 0 0 100 50 20 1 4\n'
                 'Total 0 0 0 0 0 0 0 0 0 0 0 100 50 20 4\n')
        self.assertEqual(self.query('zsmalloc', table),
                         {'valid': 1, 'reason': 'ok', 'total_pages': 20,
                          'freeable_pages': 4, 'freeable_ratio_percent': 20})
        for content, valid in (
            (table, 1),
            (table.split('Total')[0], 0),
            (table.replace('20 4\n', '20 21\n'), 0),
            (table.replace('20 4\n', '20 5\n'), 0),
            (table.replace('50 20 4\n', '51 20 4\n'), 0),
            (table + '1 2 3\n', 0),
            (table.replace('pages_used', 'unknown'), 0),
        ):
            native = self.query('zsmalloc', content)
            self.assertEqual(native['valid'], valid)

