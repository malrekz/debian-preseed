"""Native I/O PSI, tuning and bounded-maintenance regression matrix.

All executable fixtures run only inside the reviewed isolated guest, using
owned regular files and the production Nim controller functions. Backing
storage remains disabled in these fixtures; live writeback is a separate
privileged acceptance gate.
"""
from pathlib import Path
import sys
sys.path.insert(0,str(Path(__file__).resolve().parents[3]/'tools'))
from isolation import require_test_isolation
require_test_isolation()

import copy
import errno
import json
import os
import tempfile
import time
import unittest

from test_dynamic_storage_sizing_20260921 import (
    FORKY, TARGET, ALL_PROFILES, normalize, rendered_policy,
)
from test_zram_config_boundaries_20261205 import POLICY, normalize_fixture
from zram_native_fixture import NativeCoreFixture, native_fixture_executable

NATIVE=FORKY/'scripts/native'


def sample(some='0.00',full='0.00'):
    return (f'some avg10={some} avg60=0.00 avg300=0.00 total=123\n'
            f'full avg10={full} avg60=0.00 avg300=0.00 total=12\n')


class IOFixture(unittest.TestCase):
    def setUp(self):
        tmp=tempfile.TemporaryDirectory(prefix='zram-io-native-')
        self.addCleanup(tmp.cleanup)
        self.root=Path(tmp.name).resolve()
        self.core=NativeCoreFixture(native_fixture_executable(),self.root)
        self.addCleanup(self.core.close)
        self.proc=self.root/'proc'
        (self.proc/'pressure').mkdir(parents=True)
        self.io=self.proc/'pressure/io'
        self.io.write_text(sample())
        self.sysfs=self.root/'sys/block/zram0'
        self.sysfs.mkdir(parents=True)
        self.runtime=self.root/'run'
        self.runtime.mkdir(mode=0o700)
        self.debug=self.root/'debug'
        self.debug.mkdir()
        self.block_state=self.debug/'block_state'
        self.block_state.write_text(''.join(f'{n} 1 i\n' for n in range(1,513)))
        for name,value in {'writeback_batch_size':'64\n','writeback_limit':'100001\n',
                           'writeback':'','recompress':'','compact':'','idle':'',
                           'disksize':str(64*1024*1024),
                           'mm_stat':f'{32*1024*1024} 2048 4096 8388608 9000\n',
                           'bd_stat':'0 0 10\n'}.items():
            (self.sysfs/name).write_text(value)
        (self.proc/'uptime').write_text('3600.00 0.00\n')
        keys=('workingset_refault_anon','workingset_refault_file','workingset_activate_anon',
              'workingset_activate_file','allocstall','compact_stall','pswpin','pswpout')
        (self.proc/'vmstat').write_text(''.join(f'{key} 100\n' for key in keys))
        self.config=normalize_fixture(copy.deepcopy(POLICY))
        self.config.update(ZRAM_PROCFS_ROOT=str(self.proc),ZRAM_SYSFS=str(self.sysfs),
                           ZRAM_SYSFS_ROOT=str(self.root/'sys'),ZRAM_RUNTIME_DIR=str(self.runtime),
                           ZRAM_DEBUGFS_ROOT=str(self.debug),ZRAM_BLOCK_STATE=str(self.block_state),
                           ZRAM_IDENTITY_FILE=str(self.runtime/'identity'),
                           ZRAM_LEDGER_FILE=str(self.runtime/'ledger'),
                           ZRAM_LOCK_FILE=str(self.runtime/'lock'),
                           ZRAM_CONTROL_SOCKET=str(self.runtime/'socket'),
                           ZRAM_METRICS_FILE=str(self.runtime/'metrics'),
                           ZRAM_SWAP_DEVICE=str(self.root/'zram0'),ZRAM_BACKING_RAW_DEVICE='',
                           ZRAM_BACKING_DEVICE='',ZRAM_WRITEBACK_ENABLED='0',
                           ZRAM_CPU_PSI_ENABLE='0',ZRAM_COLD_TIER_COMPACT_ENABLE='0',
                           ZRAM_DAEMON_MIN_DWELL_SEC='0',
                           ZRAM_WRITEBACK_MAX_PAGES_PRESSURE='8192',
                           ZRAM_WRITEBACK_MAX_PAGES_EMERGENCY='8192',
                           ZRAM_IO_PSI_BATCH_SIZE_PRESSURE='8',
                           ZRAM_IO_PSI_BATCH_SIZE_EMERGENCY='8',
                           ZRAM_IO_PSI_MAX_PAGES_PRESSURE='1024',
                           ZRAM_IO_PSI_MAX_PAGES_EMERGENCY='2048')

    def encoded(self):
        return json.dumps({key:str(value) for key,value in self.config.items()})

    def snap(self):
        return json.loads(self.core.io_pressure(self.encoded()))

    def tuning(self,state='pressure',budget=2**64-1):
        result=json.loads(self.core.io_tune(self.encoded(),{'normal':0,'pressure':1,'emergency':2}[state],budget))
        return {**result,'batch':int(result['batch']),'pass':int(result['pass'])}

    def queue(self,depth=3,rotational=1):
        device=self.root/'fixture-block'
        device.touch()
        alias=self.root/'alias-block'
        alias.symlink_to(device)
        queue=self.root/'sys/class/block/fixture-block/queue'
        queue.mkdir(parents=True)
        (queue/'nr_requests').write_text(str(depth))
        (queue/'rotational').write_text(str(rotational))
        self.config.update(ZRAM_BACKING_RAW_DEVICE=str(device),ZRAM_BACKING_DEVICE=str(alias))
        return queue

    def warm_guard(self):
        now=time.monotonic()
        path=self.proc/'vmstat'
        self.core.working_set(path,now-4,2,2,0)
        self.assertEqual(self.core.working_set(path,now-2,2,2,0),0)

    def plan(self,state=1,spec=''):
        self.warm_guard()
        return json.loads(self.core.runtime_maintenance(self.encoded(),state,spec))

    def select_tier(self):
        for tier in (1,2,3):
            self.config[f'ZRAM_TIER{tier}_ENABLE']='1' if tier==1 else '0'
        self.config.update(ZRAM_TIER1_PRIORITY='1',ZRAM_TIER1_ALGORITHM='zstd',
                           ZRAM_TIER1_TYPE='idle',ZRAM_TIER1_MAX_PAGES_NORMAL='32',
                           ZRAM_TIER1_MAX_PAGES_PRESSURE='32',
                           ZRAM_TIER1_MAX_PAGES_EMERGENCY='32',
                           ZRAM_COLD_TIER_MIN_COLD_PAGES='1',
                           ZRAM_COLD_TIER_MIN_IDLE_PAGES='1')
        (self.sysfs/'recomp_algorithm').write_text('#1: lz4 [zstd]\n')


class IOParserTests(IOFixture):
    def test_low_and_exact_threshold_samples(self):
        for some,full,expected in (('0.00','0.00','low'),('9.999999','1.999999','low'),
                                   ('10.00','0.00','high'),('2.00','2.00','high'),
                                   ('100.00','100.00','high')):
            with self.subTest(some=some,full=full):
                self.io.write_text(sample(some,full))
                value=self.snap()
                self.assertEqual(value['state'],expected)
                self.assertEqual(value['throttled'],expected=='high')
                self.assertEqual(value['some'],round(float(some)*1000000))

    def test_bad_samples_are_conservative_not_fatal(self):
        for payload in ('','some avg10=0.00\n',sample()+sample(),sample('101.00'),
                        sample('0.00','1.00'),sample('-1.00'),sample('1e9'),
                        sample('0.1234567'),sample()+'\0','x'*4097,
                        sample().replace('avg60=0.00','avg60=100.01'),
                        sample().replace('total=123','total='+'9'*21)):
            with self.subTest(payload=payload[:100]):
                self.io.write_text(payload)
                value=self.snap()
                self.assertEqual((value['state'],value['throttled']),('unknown',True))
                self.assertEqual((value['some'],value['full']),(-1,-1))

    def test_missing_symlink_directory_and_fifo_do_not_block(self):
        self.io.unlink()
        self.assertEqual(self.snap()['state'],'unknown')
        target=self.root/'sample';target.write_text(sample())
        self.io.symlink_to(target)
        self.assertEqual(self.snap()['state'],'unknown')
        self.io.unlink();self.io.mkdir()
        self.assertEqual(self.snap()['reason'],'not-regular')
        self.io.rmdir();os.mkfifo(self.io)
        self.assertEqual(self.snap()['reason'],'not-regular')

    def test_disabled_reader_does_not_need_procfs(self):
        self.config['ZRAM_IO_PSI_ENABLE']='0'
        del self.config['ZRAM_PROCFS_ROOT']
        self.assertEqual(self.snap(),{'state':'disabled','reason':'policy-disabled',
                                      'throttled':False,'some':-1,'full':-1})

    def test_log_fields_never_call_missing_telemetry_zero(self):
        self.io.unlink()
        value=self.snap()
        self.assertEqual((value['state'],value['some'],value['full']),('unknown',-1,-1))


class IOConfigurationTests(unittest.TestCase):
    def test_all_profiles_render_and_normalize_every_io_control(self):
        self.assertTrue(ALL_PROFILES)
        for suite in ('forky','trixie'):
            for profile in ALL_PROFILES:
                with self.subTest(profile=profile,suite=suite):
                    raw=rendered_policy(profile,suite)
                    cfg=normalize(raw)
                    for key in ('ENABLE','SOME_AVG10_THRESHOLD_UNITS','FULL_AVG10_THRESHOLD_UNITS',
                                'BATCH_SIZE_PRESSURE','BATCH_SIZE_EMERGENCY',
                                'MAX_PAGES_PRESSURE','MAX_PAGES_EMERGENCY'):
                        self.assertIn('ZRAM_IO_PSI_'+key,cfg)
                    self.assertLessEqual(cfg['ZRAM_IO_PSI_BATCH_SIZE_PRESSURE'],
                                         cfg['ZRAM_WRITEBACK_BATCH_SIZE_PRESSURE'])
                    self.assertLessEqual(cfg['ZRAM_IO_PSI_MAX_PAGES_EMERGENCY'],
                                         cfg['ZRAM_WRITEBACK_MAX_PAGES_EMERGENCY'])

    def test_invalid_thresholds_caps_relationships_and_keys_rejected(self):
        for key,value in (('some_avg10_min','100.01'),('full_avg10_min','-1'),
                          ('enabled','maybe'),('max_pages_pressure','0'),
                          ('max_pages_emergency','-1'),('batch_size_pressure','0'),
                          ('batch_size_pressure','999999'),('batch_size_emergency','129'),
                          ('max_pages_pressure','999999'),('max_pages_emergency','999999'),
                          ('unrecognized','1')):
            with self.subTest(key=key,value=value):
                raw=copy.deepcopy(POLICY)
                raw.setdefault('io_pressure',{})[key]=value
                self.assertNotEqual(normalize(raw,check=False).returncode,0)

    def test_omitted_section_gets_secure_defaults(self):
        cfg=normalize(copy.deepcopy(POLICY))
        self.assertEqual(cfg['ZRAM_IO_PSI_ENABLE'],1)
        self.assertEqual(cfg['ZRAM_IO_PSI_MAX_PAGES_EMERGENCY'],4096)


class IOTuningTests(IOFixture):
    def test_low_high_unknown_matrix(self):
        for status in ('low','high','unknown'):
            for state,normal,cap in (('pressure',32,1024),('emergency',64,2048)):
                with self.subTest(status=status,state=state):
                    self.io.write_text(sample('30.00','4.00') if status=='high' else
                                       '' if status=='unknown' else sample())
                    value=self.tuning(state)
                    self.assertEqual(self.snap()['state'],status)
                    self.assertEqual(value['batch'],normal if status=='low' else 8)
                    self.assertEqual(value['pass'],8192 if status=='low' else cap)

    def test_normal_never_gets_writeback_pages(self):
        self.io.write_text(sample('100.00','100.00'))
        self.assertEqual(self.tuning('normal')['pass'],0)

    def test_budget_zero_and_smaller_quotas_win(self):
        self.io.write_text(sample('30.00','4.00'))
        for budget in (0,1,7,511):
            self.assertEqual(self.tuning(budget=budget)['pass'],budget)

    def test_adaptive_disabled_still_obeys_io_caps(self):
        self.config['ZRAM_WRITEBACK_BATCH_SIZE_ADAPTIVE']='0'
        self.io.write_text(sample('30.00','4.00'))
        self.assertEqual(self.tuning()['batch'],8)

    def test_queue_rotational_and_global_limits_cannot_be_loosened(self):
        self.queue()
        self.config['ZRAM_WRITEBACK_BATCH_SIZE_ROTATIONAL_MAX']='2'
        self.io.write_text(sample('30.00','4.00'))
        self.assertEqual(self.tuning('emergency',50)['batch'],2)
        self.assertEqual(self.tuning('emergency',50)['pass'],50)
        self.config['ZRAM_WRITEBACK_BATCH_SIZE']='1'
        self.assertEqual(self.tuning()['batch'],1)

    def test_paired_queue_sampling_deduplicates_device_aliases_and_resamples(self):
        queue=self.queue(8,0)
        self.assertEqual(json.loads(self.core.queue_paths(self.encoded())),[str(queue.parent)])
        self.assertEqual(self.tuning()['batch'],8)
        (queue/'nr_requests').write_text('4')
        self.assertEqual(self.tuning()['batch'],4)

    def test_disabled_io_retains_existing_pressure_limits(self):
        self.config['ZRAM_IO_PSI_ENABLE']='0'
        self.io.unlink()
        self.assertEqual(self.tuning()['batch'],32)
        self.assertEqual(self.tuning()['pass'],8192)


class IOAdmissionTests(IOFixture):
    def test_missing_writeback_trigger_does_not_consume_recompression_budget(self):
        (self.sysfs/'writeback').unlink()
        self.select_tier()
        self.assertEqual(self.plan()['written'],'0')
        self.assertIn('priority=1',(self.sysfs/'recompress').read_text())

    def test_recompression_requires_the_selected_priority_not_an_advertised_name(self):
        self.select_tier()
        (self.sysfs/'recomp_algorithm').write_text('#1: zstd [lz4]\n#2: [zstd]\n')
        self.assertEqual(self.plan()['recompressed'],'0')
        self.assertEqual((self.sysfs/'recompress').read_text(),'')

    def test_normal_recompression_only_and_bounded_pressure_emergency_plans(self):
        self.select_tier()
        self.config['ZRAM_IDLE_WRITEBACK_ENABLE']='1'
        self.config['ZRAM_COLD_TIER_MIN_ZRAM_FILL_PCT']='1'
        self.assertEqual(self.plan(0)['written'],'0')
        self.assertEqual(self.tuning('normal')['pass'],0)
        self.assertEqual(self.core.remaining(8192,2048,1024),1024)

    def test_emergency_recompression_and_writeback_share_one_work_envelope(self):
        self.select_tier()
        self.config['ZRAM_EMERGENCY_WORK_MAX_PAGES']='8'
        result=self.plan(2)
        self.assertLessEqual(int(result['recompressed'])+int(result['written']),8)
        self.assertEqual(self.core.remaining(128,64,8),8)

    def test_manual_page_ranges_cannot_bypass_shared_budget(self):
        result=json.loads(self.core.page_spec('page_indexes=0-99 page_indexes=200-399',4096,128,4096))
        self.assertEqual(result['pages'],'128')
        self.assertEqual(result['spec'],'page_indexes=0-99 page_indexes=200-227')
        self.assertEqual(json.loads(self.core.page_spec('page_indexes=0-99 page_index=4096',
                                                       4096,1,4096))['pages'],'0')

    def test_io_is_resampled_after_recompression_and_shared_cap_truncates(self):
        initial=self.tuning()['pass']
        self.io.write_text(sample('30.00','4.00'))
        fresh=self.tuning()['pass']
        self.assertEqual(self.core.remaining(initial,fresh,4096),1024)

    def test_emergency_high_io_still_allows_a_bounded_pass(self):
        self.io.write_text(sample('30.00','4.00'))
        self.assertEqual(self.tuning('emergency')['pass'],2048)

    def test_missing_batch_knob_bounds_total_pass_to_one_effective_batch(self):
        # Native policy is stricter: no writeback at all without a proven
        # positive batch readback, instead of guessing one effective batch.
        (self.sysfs/'writeback_batch_size').unlink()
        self.assertEqual(self.core.batch_accepted(0,8),0)
        self.assertEqual(self.core.batch_accepted(9,8),0)
        self.assertEqual(self.core.batch_accepted(8,8),1)

    def test_unknown_recheck_still_allows_only_a_throttled_pass(self):
        initial=self.tuning()['pass']
        self.io.write_text('malformed\n')
        self.assertEqual(self.core.remaining(initial,self.tuning()['pass'],8192),1024)

    def test_existing_plan_cap_is_never_expanded_by_low_io_recheck(self):
        self.io.write_text(sample('30.00','4.00'))
        initial=self.tuning()['pass']
        self.io.write_text(sample())
        self.assertEqual(self.core.remaining(initial,self.tuning()['pass'],8192),1024)

    def test_exhausted_budget_suppresses_disk_io_without_suppressing_recompression(self):
        self.select_tier()
        self.assertEqual(self.tuning(budget=0)['pass'],0)
        result=self.plan()
        self.assertEqual(result['written'],'0')
        self.assertGreater(int(result['recompressed']),0)

    def test_dry_run_tuning_does_not_change_sysfs(self):
        self.config['ZRAM_DRY_RUN']='1'
        path=self.sysfs/'writeback_batch_size'
        before=path.read_bytes()
        self.assertEqual(self.core.runtime_attribute(self.encoded(),'writeback_batch_size','8'),errno.EPERM)
        self.assertEqual(path.read_bytes(),before)
        self.assertEqual(self.plan()['reason'],'deferred')

    def test_metrics_publish_io_values_and_log_unknown_as_unknown(self):
        path=Path(self.config['ZRAM_METRICS_FILE'])
        for data,expected in ((sample('30.00','4.00'),'high'),('invalid\n','unknown')):
            self.io.write_text(data)
            self.assertEqual(self.core.metrics(self.encoded(),1),1)
            fields=dict(line.split('=',1) for line in path.read_text().splitlines() if '=' in line)
            self.assertEqual(fields['io_psi_state'],expected)
            self.assertEqual(fields['io_psi_some_avg10_millionths'],
                             '30000000' if expected=='high' else 'unknown')

    def test_explicit_diagnostic_command_cannot_bypass_high_io_page_bound(self):
        self.io.write_text(sample('30.00','4.00'))
        budget=self.tuning()['pass']
        result=json.loads(self.core.page_spec('page_indexes=0-8191',8192,budget,4096))
        self.assertEqual(result,{'spec':'page_indexes=0-1023','pages':'1024'})

    def test_explicit_low_io_diagnostic_and_high_io_no_knob_paths(self):
        self.assertEqual(self.tuning()['pass'],8192)
        self.assertEqual(self.core.batch_accepted(0,self.tuning()['batch']),0)
        self.assertEqual(json.loads(self.core.page_spec('page_indexes=0-8191',8192,0,4096))['pages'],'0')


class IOStagingTests(unittest.TestCase):
    def test_complete_native_runtime_is_staged_in_all_installer_shells(self):
        for relative in ('scripts/common/system-foundation.sh','scripts/late/zram-swap.sh'):
            source=(FORKY/relative).read_text()
            for binary in ('zram-config','zram-storage','zram-device-setup','zram-controller','zram-writeback'):
                self.assertIn('installer_compile_native_helper '+binary,source)
            self.assertNotIn('installer_compile_native_helper zram ||',source)


if __name__=='__main__':
    unittest.main()
