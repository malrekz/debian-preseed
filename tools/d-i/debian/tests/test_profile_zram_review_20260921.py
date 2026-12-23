"""Native ZRAM policy, lifecycle and logging review regressions in the isolated guest."""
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

from payload_fixture import installed_argv as payload_installed_argv
from payload_fixture import read_text as payload_read_text
import errno
import time
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from test_dynamic_storage_sizing_20260921 import FORKY, TARGET, ALL_PROFILES, layout, profile_values
from test_io_psi_review_20260921 import IOFixture

NATIVE = FORKY / 'scripts/native'


class ProfileWiringReviewTests(unittest.TestCase):
    def test_exact_profile_inventory_and_class_pairing(self):
        selected = json.loads((FORKY/'catalog/selection.json').read_text())['profiles']
        self.assertEqual({p['id'] for p in selected}, set(ALL_PROFILES))
        for p in selected:
            with self.subTest(profile=p['id']):
                self.assertTrue((FORKY/p['source']).is_file())
                for suite in ('forky','trixie'):
                    self.assertTrue((FORKY.parent/suite/'classes/class-profile'/p['family']/(p['id']+'.cfg')).is_file())
                    self.assertIn('ZRAM_PCT', profile_values(p['id'],suite))

    def test_shared_iocost_calibration_never_targets_the_unmeasured_p15s_wdc(self):
        for profile in ('btrfs-de-p15s', 'btrfs-de-p15s-duo'):
            values = profile_values(profile)
            self.assertEqual(values['IOCOST_DEVICE_MODEL_MATCH'], 'KXG6AZNV512G TOSHIBA')
            self.assertEqual(values['IOCOST_DEVICE_FWREV_MATCH'], '*')
            self.assertEqual(values['IOCOST_CALIBRATE_ENABLE'], 'false')

    def test_p15s_disk_capacity_matrix(self):
        for profile in ('btrfs-de-p15s', 'btrfs-de-p15s-duo'):
            previous_root = 0
            for gb in (64, 128, 256, 512.11, 1024, 2048):
                disk = int(gb * 10**9)
                preserved = int(disk / 4) if profile.endswith('-duo') else 0
                with self.subTest(profile=profile, gb=gb):
                    vals, recipe = layout(profile, disk=disk, ram=32768, preserved=preserved)
                    self.assertEqual(vals['RUNTIME_DISK_TOTAL_MB'], disk // 10**6)
                    self.assertLessEqual(vals['RUNTIME_BASE_LAYOUT_MB'], vals['RUNTIME_USABLE_BUDGET_MB'])
                    self.assertGreaterEqual(vals['DEV_PART_ROOT_MB'], previous_root)
                    self.assertLessEqual(vals['DEV_PART_RAW_ZRAM_MB'], 30065)
                    self.assertIn('1000000000', recipe)  # root remains the remainder grower
                    previous_root = vals['DEV_PART_ROOT_MB']

    def test_too_small_disk_is_rejected_not_overallocated(self):
        self.assertNotEqual(layout('btrfs-de-p15s', disk=8*10**9, check=False).returncode, 0)


class TailAlignmentReviewTests(unittest.TestCase):
    def check_size(self, delta, *, target='/dev/fixturep13', shell='dash', context=''):
        code = f'''set -eu
DIR_DEV=/dev
. {shlex.quote(str(FORKY/'scripts/common/modules/raw-storage.sh'))}
DEV_PART_RAW_ZRAM=/dev/fixturep13
RUNTIME_DEBIAN_START_SLOT=3
RUNTIME_DEBIAN_END_SLOT=13
RUNTIME_RAW_ZRAM_SLOT=13
DUALBOOT_ENABLED=true
{context}
raw_storage_partition_size_is_acceptable 17180 {17180000000+delta} {shlex.quote(target)}
'''
        cmd = ['busybox', 'sh'] if shell == 'busybox' else [shell]
        return subprocess.run(payload_installed_argv([*cmd, '-c', code]), capture_output=True, text=True, timeout=5)

    def test_reported_17177_mb_failure_and_4k_alignment_are_accepted(self):
        for shell in ('dash', 'bash', 'busybox'):
            if not shutil.which(shell): continue
            for actual in (17177000000, 17177999999, (17177000000//4096)*4096):
                with self.subTest(shell=shell, actual=actual):
                    self.assertEqual(self.check_size(actual-17180000000, shell=shell).returncode, 0)

    def test_tail_budget_is_bounded_in_both_directions(self):
        budget = 13 * 1048576  # 11 newly-created slots plus two boundary MiB
        for delta in (-budget, budget, 0):
            self.assertEqual(self.check_size(delta).returncode, 0)
        for delta in (-budget-1, budget+1, -100000000, 100000000):
            self.assertNotEqual(self.check_size(delta).returncode, 0)

    def test_non_tail_raw_swap_keeps_two_mib_bound(self):
        self.assertNotEqual(self.check_size(-3000000, target='/dev/fixturep12').returncode, 0)
        self.assertEqual(self.check_size(-2097152, target='/dev/fixturep12').returncode, 0)

    def test_invalid_or_missing_tail_context_fails_closed(self):
        for context in ('unset RUNTIME_RAW_ZRAM_SLOT', 'RUNTIME_DEBIAN_START_SLOT=03',
                        'RUNTIME_DEBIAN_END_SLOT=12', 'RUNTIME_DEBIAN_START_SLOT=14',
                        'DUALBOOT_ENABLED=unknown', 'RUNTIME_DEBIAN_START_SLOT=0',
                        'RUNTIME_DEBIAN_END_SLOT=100; RUNTIME_RAW_ZRAM_SLOT=100',
                        'RUNTIME_RAW_ZRAM_SLOT=999999999999999999999'):
            with self.subTest(context=context):
                self.assertNotEqual(self.check_size(0, context=context).returncode, 0)

    def test_new_esp_adds_only_one_mib(self):
        budget = 14 * 1048576
        self.assertEqual(self.check_size(-budget, context='DUALBOOT_ENABLED=false').returncode, 0)
        self.assertNotEqual(self.check_size(-budget-1, context='DUALBOOT_ENABLED=false').returncode, 0)


class LoggerAndPressureReviewTests(IOFixture):
    def test_logger_info_default_bounded_normalization_and_error_state(self):
        result = self.core.safe_log("hello\nforged\x00\t" + "x"*9000)
        self.assertIn(b'hello forged??', result)
        self.assertLessEqual(len(result), 4096)
        self.assertIn(b'[truncated]', result)
        self.assertEqual(len(result.splitlines()), 1)
        self.assertEqual(self.config['ZRAM_LOG_LEVEL'], 'info')

    def test_syslog_success_has_no_duplicate_stderr_record(self):
        self.assertEqual(self.core.safe_log('literal %s message'), b'literal %s message')
        self.assertEqual(self.core.runtime_attribute(self.encoded(), 'writeback', 'page_index=1'), 0)
        records = self.core.stderr_path.read_text().splitlines()
        self.assertEqual(len(records), 2)
        self.assertIn('event=trigger-start', records[0])
        self.assertIn('event=trigger-end', records[1])
        self.assertIn('result=accepted', records[1])

    def test_poll_uses_seconds_and_actual_short_deadline(self):
        control_r,control_w=os.pipe()
        signal_r,signal_w=os.pipe()
        self.core.pass_fds=(control_r,signal_r)
        try:
            self.assertEqual(self.core.reactor_open(self.proc,0,0,100000,100000,1000000,1,60),0)
            self.assertTrue(self.core.reactor_wait(control_r,signal_r) & 1)
            self.assertEqual(self.core.reactor_arm(0.06),1)
            started=time.monotonic()
            self.assertTrue(self.core.reactor_wait(control_r,signal_r) & 1)
            self.assertGreaterEqual(time.monotonic()-started,0.045)
            self.assertLess(time.monotonic()-started,1)
        finally:
            self.core.reactor_close()
            for fd in (control_r,control_w,signal_r,signal_w):
                os.close(fd)

    def test_pressure_bypasses_idle_fill_gate_and_avoids_second_full_scan(self):
        self.config['ZRAM_COLD_TIER_MIN_ZRAM_FILL_PCT']='70'
        self.select_tier()
        self.assertFalse(self.plan(0)['scan_sampled'])
        for state in (1,2):
            result=self.plan(state)
            self.assertTrue(result['scan_sampled'])
            self.assertEqual(result['scanned'],512)
        owner=(NATIVE/'zram-maintenance.nim').read_text().split('proc runtimeMaintenance(',1)[1]
        self.assertEqual(owner.count('runtimeScan(cfg,'),1)

    def test_info_defaults_and_managed_log_route(self):
        self.assertEqual(self.config['ZRAM_LOG_LEVEL'],'info')
        route=(TARGET/'etc/rsyslog.d/36-zram.conf.tmpl').read_text()
        for value in ('zram-controller','zram-writeback','zram-device-setup','__INSTALLER_LOG_ZRAM_FILE__'):
            self.assertIn(value,route)
        values=(FORKY/'hosts/logging/observability.env').read_text()
        for value in ('LOG_ZRAM_FILE=', 'LOG_FILE_MODE="0640"', 'LOG_DIRECTORY_MODE="0750"'):
            self.assertIn(value,values)


class SysfsBudgetReviewTests(IOFixture):
    def test_trigger_audits_observed_4k_deltas_and_memory(self):
        audit=self.core.trigger_audit(json.dumps({'bd_writes':'10','mem_used':'4096','remaining':'100'}),
                                     json.dumps({'bd_writes':'13','mem_used':'2048','remaining':'97'}))
        self.assertIn(b'bd_writes_delta_4k=3 backing_written_bytes=12288',audit)
        self.assertIn(b'mem_used_delta_bytes=-2048 writeback_limit_remaining_4k=97',audit)
        self.assertEqual(self.core.runtime_attribute(self.encoded(),'writeback','page_indexes=1-3'),0)
        records=self.core.stderr_path.read_text()
        self.assertIn('result=accepted',records)
        ids=re.findall(r'id=(\d+-\d+)',records)
        self.assertEqual(len(ids),2)
        self.assertEqual(ids[0],ids[1])

    def test_missing_counters_are_unknown_not_claimed_zero(self):
        for leaf in ('mm_stat','bd_stat','writeback_limit','writeback'):
            (self.sysfs/leaf).unlink()
        self.assertNotEqual(self.core.runtime_attribute(self.encoded(),'writeback','page_index=1'),0)
        records=self.core.stderr_path.read_text()
        self.assertIn('result=failed',records)
        self.assertIn('bd_writes_delta_4k=unknown backing_written_bytes=unknown',records)

    def test_dry_run_does_not_touch_sysfs_or_budget_date(self):
        self.config['ZRAM_DRY_RUN']='1'
        before={p.name:p.read_bytes() for p in self.sysfs.iterdir()}
        self.assertEqual(self.core.runtime_attribute(self.encoded(),'writeback','page_index=1'),errno.EPERM)
        self.assertEqual(self.plan(1)['reason'],'deferred')
        self.assertEqual(before,{p.name:p.read_bytes() for p in self.sysfs.iterdir()})
        self.assertFalse((self.runtime/'ledger').exists())

    def test_sysfs_uint_parser_rejects_suffixes_and_compaction_preserves_peak(self):
        for bad in ('12oops','-1','123456789012345678901'):
            (self.sysfs/'writeback_limit').write_text(bad)
            counters=json.loads(self.core.query('trigger-counters',self.sysfs,'{}'))
            self.assertIsNone(counters['remaining'])
        peak=self.sysfs/'mem_used_max'
        peak.write_text('1000\n')
        self.assertEqual(self.core.runtime_attribute(self.encoded(),'compact','1'),0)
        self.assertEqual(peak.read_text(),'1000\n')


class MaintenanceIsolationReviewTests(unittest.TestCase):
    def test_maintenance_units_are_bounded_and_follow_setup_lifetime(self):
        text = (TARGET / 'etc/systemd/common/system/zram-controller.service.tmpl').read_text()
        for required in ('Type=exec', 'KillMode=control-group', 'TimeoutStopSec=20s',
                         'TasksMax=16', 'NoNewPrivileges=yes', 'RestrictAddressFamilies=AF_UNIX',
                         'CapabilityBoundingSet=\n', 'RestrictNamespaces=yes',
                         'OOMPolicy=stop', 'BindsTo=__INSTALLER_ZRAM_SETUP_UNIT__',
                         'PartOf=__INSTALLER_ZRAM_SETUP_UNIT__', 'MemoryDenyWriteExecute=yes'):
            self.assertIn(required, text)
        self.assertNotIn('PrivatePIDs=yes', text)
        self.assertNotIn('ProtectKernelTunables=yes', text)

    def test_apparmor_maintenance_has_no_blanket_privilege_or_block_write(self):
        text=(TARGET/'etc/apparmor.d/common/system-wrappers.tmpl').read_text()
        for name in ('zram-controller','zram-writeback'):
            block=text.split('profile '+name+' ',1)[1].split('\n}',1)[0]
            for forbidden in ('  capability,','  network,','  mount,','  userns,',
                              'cryptsetup','wipefs','/bin/perl','/libexec/zram-storage rix'):
                self.assertNotIn(forbidden,block)
            self.assertIn('deny __INSTALLER_PATH_DIR_RUN__/zram/nvme-health.state{,.tmp.*} wkl,',block)
            if name=='zram-controller':
                self.assertIn('{idle,recompress,writeback,compact,writeback_batch_size} w,',block)
                self.assertIn('deny __INSTALLER_PATH_DIR_VAR_LIB__/zram-writeback/backing.identity wkl,',block)
            else:
                self.assertNotIn('capability sys_resource,',block)
                self.assertNotIn('writeback_batch_size} w,',block)

    @unittest.skipUnless(shutil.which('apparmor_parser'), 'AppArmor parser unavailable')
    def test_apparmor_profile_parses_without_loading_kernel_policy(self):
        from fixture_render import rendered_path_text
        text=(TARGET/'etc/apparmor.d/common/system-wrappers.tmpl').read_text()
        with tempfile.TemporaryDirectory() as tmp:
            root=Path(tmp)
            base=root/'apparmor.d'
            shutil.copytree('/etc/apparmor.d',base,symlinks=True)
            wrapper=next((TARGET/'etc/apparmor.d').rglob('wrapper-base.tmpl'),None)
            if wrapper is None:
                wrapper=next((TARGET/'etc/apparmor.d').rglob('wrapper-base'))
            dest=base/'abstractions/wrapper-base'
            dest.unlink(missing_ok=True)
            dest.write_text(rendered_path_text(wrapper.read_text()))
            cache=root/'cache';cache.mkdir()
            config=root/'parser.conf';config.write_text('')
            for name in ('zram-device-setup','zram-controller','zram-writeback'):
                block=text.split('profile '+name+' ',1)[1].split('\n}',1)[0]
                path=root/name
                path.write_text('#include <tunables/global>\n'+rendered_path_text('profile '+name+' '+block+'\n}\n'))
                result=subprocess.run(['apparmor_parser','--config-file',str(config),
                                       '--cache-loc',str(cache),'-b',str(base),'-I',str(base),
                                       '--skip-kernel-load','--skip-cache','-j','1','-d',str(path)],
                                      text=True,capture_output=True,timeout=15)
                self.assertEqual(result.returncode,0,result.stderr)


if __name__ == '__main__':
    unittest.main()
