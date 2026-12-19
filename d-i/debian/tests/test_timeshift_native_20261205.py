"""Synthetic native retention ABI; no snapshot or storage operations."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import ctypes
import importlib.util
import json
import random
import shutil
import subprocess
import tempfile
import unittest

SEED = Path(__file__).resolve().parents[1]
PERL = SEED / 'hooks/target/usr/local/lib/common/perl5/site_perl/timeshift'


@unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                     'packaged native compiler required in the isolated guest')
class NativeTimeshiftFixture(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.workspace = tempfile.TemporaryDirectory(prefix='timeshift-native-fixture-')
        cls.addClassCleanup(cls.workspace.cleanup)
        cls.work = Path(cls.workspace.name)
        compiler = SEED / 'scripts/native/build-waybar-run.py'
        spec = importlib.util.spec_from_file_location('timeshift_native_build_fixture', compiler)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        (cls.work / 'source.nim').write_bytes((SEED / 'scripts/native/timeshift-retention.nim').read_bytes())
        cls.release = module.build(cls.work, 'timeshift-retention')
        cls.library = ctypes.CDLL(str(cls.release))
        cls.library.timeshift_native_init.argtypes = []
        cls.library.timeshift_native_init.restype = None
        cls.library.timeshift_native_abi.argtypes = []
        cls.library.timeshift_native_abi.restype = ctypes.c_int
        cls.library.timeshift_native_plan.argtypes = [ctypes.c_char_p] + [ctypes.c_uint] * 4
        cls.library.timeshift_native_plan.restype = ctypes.c_char_p
        cls.library.timeshift_native_listing.argtypes = [ctypes.c_char_p, ctypes.c_size_t]
        cls.library.timeshift_native_listing.restype = ctypes.c_char_p
        if cls.library.timeshift_native_abi() != 2:
            raise RuntimeError('unexpected Timeshift fixture ABI')
        cls.library.timeshift_native_init()

    def plan(self, masks, limits):
        return self.library.timeshift_native_plan(bytes(65 + mask for mask in masks), *limits)

    def test_native_retention_matches_independent_tag_allowances(self):
        rng = random.Random(20261205)
        for size in (0, 1, 32, 63, 64, 65, 4096, 32768):
            masks = [rng.randrange(1, 32) for _ in range(size)]
            for limits in ((0, 0, 0, 0), (1, 2, 3, 4), (100, 100, 100, 100)):
                keep = {index for index, mask in enumerate(masks) if mask & 16}
                for tag, limit in enumerate(limits):
                    matches = [index for index, mask in enumerate(masks)
                               if not mask & 16 and mask & (1 << tag)]
                    keep.update(matches[:limit])
                expected = bytes(ord('0') if i in keep else ord('1') for i in range(size))
                self.assertEqual(self.plan(masks, limits), expected)

    def test_native_retention_rejects_invalid_masks_and_limits(self):
        self.assertIsNone(self.plan([0], (1, 1, 1, 1)))
        self.assertIsNone(self.plan([32], (1, 1, 1, 1)))
        self.assertIsNone(self.plan([1], (101, 0, 0, 0)))
        self.assertIsNone(self.plan([1] * 32769, (1, 1, 1, 1)))

    def test_native_listing_matches_reference_and_rejects_duplicate_records(self):
        listing = '\n'.join((
            'header  not a record',
            '0  >  2026-11-30_00-00-00  D,W D  pinned snapshot',
            '1  >  2026-11-29_00-00-00  BD',
            '2  >  2026-11-28_00-00-00  H',
            '3  >  2026-11-27_00-00-00  O',
            '4  >  2026-11-26_00-00-00  X',
            '5  >  malformed  D',
            '6  >  2026-11-25_00-00-00  M W',
        )) + '\n'
        code = ('use TimeshiftManaged::Retention; use JSON::PP qw(encode_json); '
                'local $/; print encode_json([TimeshiftManaged::Retention::_reference_listing(<STDIN>)]);')
        result = subprocess.run(['/usr/bin/perl', '-I' + str(PERL), '-e', code],
                                input=listing, capture_output=True, text=True, timeout=5, check=True)
        raw = listing.encode('ascii')
        parser = self.library.timeshift_native_listing
        self.assertEqual(json.loads(parser(raw, len(raw))), json.loads(result.stdout))
        self.assertIsNone(parser(raw + raw, 2 * len(raw)))
        self.assertIsNone(parser(b'\xff', 1))

    def test_perl_retention_dispatch_preserves_protection_and_reference_parity(self):
        code = r'''
use strict;
use warnings;
use JSON::PP qw(decode_json encode_json);
use FFI::Platypus;
use TimeshiftManaged::Retention;
my $ffi = FFI::Platypus->new(api => 2, lib => [$ARGV[0]]);
$ffi->function('timeshift_native_init' => [] => 'void')->call();
my $function = $ffi->function('timeshift_native_plan' =>
    ['string', 'uint', 'uint', 'uint', 'uint'] => 'string');
my $fixture = decode_json(do { local $/; <STDIN> });
my ($records, $limit) = @{$fixture};
my $reference = TimeshiftManaged::Retention::_reference_plan($records, $limit);
my $called = 0;
{
    no warnings 'redefine';
    local *TimeshiftManaged::Retention::_native_function = sub { ++$called; $function };
    my $native = TimeshiftManaged::Retention::_plan_records($records, $limit);
    print encode_json({reference => $reference, native => $native, called => $called});
}
'''
        tags = ('daily', 'weekly', 'monthly', 'ondemand')
        for size in (0, 32, 63, 64, 65, 512):
            with self.subTest(size=size):
                records = [{'name': str(index), 'tags': [tag for bit, tag in enumerate(tags)
                                                        if (index % 15 + 1) & (1 << bit)],
                            'protected': int(index % 7 == 0)} for index in range(size)]
                limits = dict(zip(tags, (11, 23, 3, 7)))
                result = subprocess.run(['/usr/bin/perl', '-I' + str(PERL), '-e', code, str(self.release)],
                                        input=json.dumps([records, limits]), text=True,
                                        capture_output=True, timeout=15, check=True)
                value = json.loads(result.stdout)
                self.assertEqual(value['called'], int(size > 0))
                self.assertEqual(value['reference'], value['native'])
                self.assertTrue(all(not row['protected'] for row in value['native']))
