"""Native lifecycle, ownership and bounded control regressions in the isolated guest."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import json
import os
import socket
import tempfile
import unittest

from zram_native_fixture import NativeCoreFixture, native_fixture_executable, setup_fixture

SEED = Path(__file__).resolve().parents[1]
NATIVE = SEED / 'scripts/native'


class ZramLifecycleHandoffTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='zram-handoff-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name).resolve()
        self.core = NativeCoreFixture(native_fixture_executable(), self.root)
        self.addCleanup(self.core.close)

    def setup_call(self, operation, *args):
        return setup_fixture(self.root, operation, *args)

    def test_fresh_secondary_slots_are_configured_and_rejected_slots_skip_parameters(self):
        selected = self.core.secondary_algorithms
        self.assertEqual(json.loads(selected('#1: lz4 [zstd]\n#2: [zstd] lz4\n')), ['zstd','zstd',''])
        self.assertEqual(json.loads(selected('#1: [zstd]\n#2: zstd lz4\n')), ['zstd','',''])
        self.assertEqual(json.loads(selected('#1: [zstd]\n#1: [lz4]\n')), ['','',''])
        self.assertEqual(json.loads(selected('#1: [zstd] [lz4]\n')), ['','',''])
        source = (NATIVE / 'zram-setup-owner.nim').read_text()
        body = source.split('proc setupAlgorithms(',1)[1].split('proc setupRaw(',1)[0]
        self.assertLess(body.index('secondaryAlgorithms('), body.index('discard setupWrite(ctx,"algorithm_params"'))
        self.assertIn('selected[slot]!=algo:', body)

    def test_secondary_readback_accepts_only_exact_kernel_zero_padding(self):
        selected = self.core.secondary_algorithms
        raw = ''
        for row in ('#1: lz4 [zstd]\n', '#2: [lz4] zstd\n', '#3: [zstd] lz4\n'):
            raw += row + '\0' * (len(raw) + 4)
        self.assertEqual(json.loads(selected(raw)), ['zstd','lz4','zstd'])
        for malformed in (raw[:-1], raw + '\0', raw.replace('lz4', 'l\0z4', 1),
                          raw.replace('\0', ' ', 1), '#1: [zstd]\n\0'):
            self.assertEqual(json.loads(selected(malformed)), ['','',''])

    def test_block_state_capability_does_not_read_large_stream_as_scalar(self):
        path = self.root / 'block_state'
        path.write_text(''.join(f'{n} 1 i\n' for n in range(1,20001)))
        self.assertGreater(path.stat().st_size, 65536)
        options = json.dumps({'line_limit':262144,'uptime':1000,'hot_age':10,'idle_age':20,
                              'builders':{'idle':{'max_pages':64,'chunk_page_limit':32,
                                                  'max_spec_bytes':256,'max_chunks':10}}})
        result = json.loads(self.core.query('block', path, options))
        self.assertEqual(result['available'], 1)
        self.assertEqual(result['scanned_lines'], 20000)
        path.unlink()
        os.mkfifo(path, 0o600)
        result = json.loads(self.core.query('block', path, options))
        self.assertEqual(result.get('available',0), 0)

    def test_einval_defers_only_rejected_selector_across_changing_page_budgets(self):
        bad = 'type=idle priority=1 threshold=2048 max_pages=8192'
        smaller = bad.replace('8192','4096')
        good = 'type=huge_idle priority=2 threshold=3000 max_pages=2048'
        self.assertEqual(self.core.recompress_backoff(bad,100,1),1)
        self.assertEqual(self.core.recompress_backoff(smaller,101,0),1)
        self.assertEqual(self.core.recompress_backoff(good,101,0),0)
        self.assertEqual(self.core.recompress_backoff(smaller,700,0),0)

    def test_block_state_limits_preserve_config_order_and_runtime_ceiling(self):
        for args,expected in (
                ((28*1024**3,4096,4194304,1000000),262144),
                ((0,4096,4194304,1000000),262144),
                ((4096*15,4096,4194304,1000000),16),
                ((0,4096,1000,100),100),
                ((4096*5000,4096,1000,100),1000),
                ((0,4096,1000,1001),0), ((0,4096,0,1),0),
                ((0,4096,1000,0),0), ((0,0,1000,100),0)):
            self.assertEqual(self.core.scan_limit(*args),expected)

    def test_identity_survives_nvme_renumbering_but_not_changed_ownership(self):
        path='/dev/disk/by-partuuid/12345678-01'
        cfg={'ZRAM_BACKING_RAW_DEVICE':path,'ZRAM_BACKING_MAPPER_NAME':'zram-writeback',
             'ZRAM_BACKING_DEVICE':'/dev/mapper/zram-writeback','ZRAM_MEDIA_CLASS':'nvme',
             'ZRAM_INTEGRITY_STATE':'unavailable'}
        attrs={'logical_block_size':'4096','rotational':'0','removable':'0'}
        marker={'identity_schema_version':'1','dedicated_evidence':'installer-partman-dedicated',
                'ownership_generation':'1','raw_partuuid':'12345678-01','raw_path':path,
                'raw_canonical':'/dev/nvme0n1p12','raw_major':'259','raw_minor':'12',
                'mapper_source':'/dev/nvme0n1p12','mapper_name':'zram-writeback',
                'mapper_path':cfg['ZRAM_BACKING_DEVICE'],'policy_hash':'policy',
                'media_class':'nvme','integrity_state':'unavailable','device_size_bytes':'8192',**attrs}
        def verify(data,capacity='16',current=attrs):
            return self.setup_call('owner',cfg,''.join(f'{k}={v}\n' for k,v in data.items()),
                                   'policy',capacity,current)
        self.assertEqual(verify(marker),{'value':True})
        # Device numbers and canonical paths are observational, not ownership.
        self.assertEqual(verify(dict(marker,raw_minor='28',raw_canonical='/dev/nvme1n1p12',
                                     mapper_source=path)),{'value':True})
        for key in ('raw_path','raw_partuuid','mapper_source','mapper_name','mapper_path',
                    'device_size_bytes','policy_hash','dedicated_evidence','ownership_generation',
                    'media_class','integrity_state'):
            with self.subTest(key=key):
                self.assertIn('error',verify(dict(marker,**{key:'foreign'})))
        self.assertIn('error',verify(marker,'17'))
        self.assertIn('error',verify(marker,current=dict(attrs,rotational='1')))

    def test_only_confirmed_blank_probe_can_publish_identity(self):
        self.assertEqual(self.setup_call('blank',0,'',''),{'value':True})
        for status,stdout,stderr in ((1,'',''),(124,'',''),(125,'',''),
                                     (0,'ext4',''),(0,'','warning')):
            self.assertEqual(self.setup_call('blank',status,stdout,stderr),{'value':False})
        path=self.root/'identity'
        self.assertEqual(self.setup_call('publish',str(path),'confirmed marker\n'),{'value':True})
        self.assertEqual(path.stat().st_mode & 0o777,0o600)
        self.assertEqual(self.setup_call('publish',str(path),'foreign marker\n'),{'value':False})
        self.assertEqual(path.read_text(),'confirmed marker\n')

    def test_lifecycle_status_is_not_perl_boolean(self):
        # The production executable independently exercises invalid arguments
        # and policy admission; verify the distinct documented return paths.
        setup=(NATIVE/'zram-setup-owner.nim').read_text().split('proc setupMain()',1)[1]
        self.assertIn('if lock<0:return 75',setup)
        self.assertIn('except SetupUncertain',setup)
        self.assertIn('return 125',setup)
        self.assertIn('return 65',setup)
        self.assertIn('return 0',setup)

    def test_stats_parser_keeps_padded_kernel_field_positions(self):
        path=self.root/'zram0'
        path.mkdir()
        (path/'mm_stat').write_text('    9    8    7    4194304    6\n')
        result=json.loads(self.core.query('stat-attrs',path,'{}'))
        self.assertEqual(result['fields']['mm_stat'][3],'4194304')
        counters=json.loads(self.core.query('trigger-counters',path,'{}'))
        self.assertEqual(int(counters['mem_used']),7)

    def test_runtime_budget_preserves_kernel_ceiling_and_charges_reset_writes(self):
        root=self.root
        identity,ledger,boot,sysfs=(root/x for x in ('identity','ledger','boot','zram0'))
        sysfs.mkdir()
        raw=root/'disk/by-partuuid/12345678-01'
        identity.write_text('identity_schema_version=1\ndedicated_evidence=installer-partman-dedicated\n'
                            'ownership_generation=1\nraw_partuuid=12345678-01\nraw_path='+str(raw)+'\n')
        identity.chmod(0o600)
        boot.write_text('12345678-1234-1234-1234-123456789abc\n')
        (sysfs/'writeback_limit_enable').write_text('1\n')
        (sysfs/'writeback_limit').write_text('50\n')
        args=(ledger,identity,raw,boot,sysfs,'2026-11-28')
        def refresh(counter):
            (sysfs/'bd_stat').write_text(f'0 0 {counter}\n')
            return self.core.refresh_ledger(*args)
        self.assertEqual(refresh(12),1)
        self.assertEqual(self.core.ledger_allowance(*args,2,100,200,1000,1,100,1),48)
        self.assertEqual(refresh(4),1)
        self.assertIn('lifetime_pages=16\n',ledger.read_text())
        self.assertEqual(self.core.ledger_allowance(*args,2,100,200,1000,1,100,1),48)
        (sysfs/'writeback_limit_enable').write_text('0\n')
        self.assertEqual(self.core.ledger_allowance(*args,2,100,200,1000,1,100,1),0)

    def test_control_requests_require_one_complete_bounded_frame(self):
        for frame,expected in ((b'apply\n',b'apply'),(b'apply',b''),
                               (b'apply\nwake\n',b''),(b'x'*4096+b'\n',b'x'*4096),
                               (b'x'*4097+b'\n',b'')):
            with self.subTest(length=len(frame)):
                reader,writer=socket.socketpair()
                fixture=NativeCoreFixture(native_fixture_executable(),self.root)
                try:
                    fixture.pass_fds=(reader.fileno(),)
                    writer.sendall(frame)
                    writer.shutdown(socket.SHUT_WR)
                    self.assertEqual(fixture.control_frame(reader.fileno()),expected)
                finally:
                    fixture.close()
                    reader.close()
                    writer.close()

    def test_lock_rejects_nonregular_or_shared_inode(self):
        for scenario in ('fifo','hardlink','regular'):
            with self.subTest(scenario=scenario):
                path=self.root/scenario
                if scenario=='fifo':
                    os.mkfifo(path,0o600)
                else:
                    path.touch(mode=0o600)
                    if scenario=='hardlink':os.link(path,self.root/'alias')
                expected=scenario=='regular'
                self.assertEqual(bool(self.core.owner_lock(path)),expected)
                self.assertEqual(self.setup_call('lock',str(path)),{'value':expected})


if __name__ == '__main__':
    unittest.main()
