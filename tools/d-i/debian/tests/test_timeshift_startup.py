"""Timeshift child-shell startup only; guarded isolated execution required.

The real startup prefix loads the real target library's function definitions.
No target command, storage probe, staging operation or service is executed.
"""
from __future__ import annotations

from pathlib import Path
import sys

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import json
import shutil
import subprocess
import tempfile
import unittest


COMMON = ROOT / 'd-i/debian/scripts/common'


class TimeshiftStartupTests(unittest.TestCase):
    def setUp(self):
        self.scratch = tempfile.TemporaryDirectory(prefix='timeshift-startup-')
        self.addCleanup(self.scratch.cleanup)
        self.root = Path(self.scratch.name)
        source = (COMMON / 'timeshift.sh').read_text(encoding='utf-8')
        self.startup, boundary, _rest = source.partition('\ninstaller_snapshots_enabled ')
        self.assertTrue(boundary, 'startup must end before policy, device and staging work')
        self.bootstrap = self.root / 'bootstrap.sh'
        self.bootstrap.write_text('''
bootstrap_source_common_lib() { :; }
installer_seed_base() { printf 'fixture-source\\n'; }
installer_ensure_context_loaded() { :; }
bootstrap_source_common_support_libs() {
  [ "$FIXTURE_LOAD_STATUS" -eq 0 ] || return "$FIXTURE_LOAD_STATUS"
  [ "$1" = fixture-source ] || return 88
  shift 2
  [ "$#" -eq 1 ] && [ "$1" = target ] || return 89
  . "$FIXTURE_TARGET_LIB"
}
installer_assert_class_plan() {
  command -v run_in_target >/dev/null 2>&1 || exit 97
  printf 'target-helper-ready\\n'
}
''', encoding='utf-8')

    def run_startup(self, shell, *, status=0, source=None, conditional=False):
        entrypoint = self.root / 'startup.sh'
        entrypoint.write_text((self.startup if source is None else source) + '\n', encoding='utf-8')
        env = {
            'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
            'TMPDIR': str(self.root), 'TMP': str(self.root), 'TEMP': str(self.root),
            'INSTALLER_BOOTSTRAP_LIB': str(self.bootstrap),
            'INSTALLER_RUNTIME_DIR': str(self.root / 'runtime'),
            'DIR_INSTALLER_LATE_ENV': str(self.root / 'env'),
            'FIXTURE_TARGET_LIB': str(COMMON / 'target.sh'),
            'FIXTURE_LOAD_STATUS': str(status),
        }
        command = [*shell, '-eu', str(entrypoint)]
        if conditional:
            command = [*shell, '-eu', '-c', 'if . "$1"; then printf "startup-complete\\n"; fi',
                       'timeshift-startup', str(entrypoint)]
        return subprocess.run(command, env=env, cwd=self.root,
                              capture_output=True, text=True, timeout=5)

    def shells(self):
        yield ['/bin/dash']
        busybox = shutil.which('busybox', path='/usr/bin:/bin')
        self.assertIsNotNone(busybox, 'the isolated fixture must provide BusyBox')
        yield [busybox, 'sh']

    def test_fresh_child_loads_target_helpers_before_policy_or_publication(self):
        for shell in self.shells():
            with self.subTest(shell=shell):
                result = self.run_startup(shell)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, 'target-helper-ready\n')

    def test_loader_failure_stops_startup_even_under_a_conditional_caller(self):
        for shell in self.shells():
            with self.subTest(shell=shell):
                result = self.run_startup(shell, status=73, conditional=True)
                self.assertEqual(result.returncode, 73, result.stderr)
                self.assertEqual(result.stdout, '')

    def test_negative_control_reproduces_missing_helper_in_a_fresh_child(self):
        broken = '\n'.join(line for line in self.startup.splitlines()
                           if not line.startswith('bootstrap_source_common_support_libs '))
        self.assertNotEqual(broken, self.startup)
        for shell in self.shells():
            with self.subTest(shell=shell):
                result = self.run_startup(shell, source=broken)
                self.assertEqual(result.returncode, 97, result.stderr)
                self.assertEqual(result.stdout, '')

    def test_managed_retention_prunes_each_tag_and_does_not_retry_creates(self):
        retention = (ROOT / 'd-i/debian/hooks/target/usr/local/lib/common/perl5'
                     '/site_perl/timeshift/TimeshiftManaged/Retention.pm').read_text()
        snapshot = (ROOT / 'd-i/debian/hooks/target/usr/local/lib/common/perl5'
                    '/site_perl/timeshift/TimeshiftManaged/Snapshot.pm').read_text()
        self.assertIn("'--list', '--scripted', '--btrfs'", retention)
        self.assertIn("'--delete', '--scripted', '--yes', '--quiet'", retention)
        self.assertIn('default => sub { 2 }', retention)
        self.assertIn('return 0;', snapshot)
        self.assertIn('Persistent=true schedule another create', snapshot)


    def test_retention_plans_only_owned_unpinned_snapshots(self):
        # The command and logger are fixtures. The module reads only this
        # private configuration and computes names; no Timeshift execution.
        library = ROOT / 'd-i/debian/hooks/target/usr/local/lib/common/perl5/site_perl/timeshift'
        import importlib.util
        import shutil
        if shutil.which('nim') != '/usr/bin/nim' or not shutil.which('gcc'):
            self.skipTest('native compiler required in the isolated guest')
        native = ROOT / 'd-i/debian/scripts/native'
        spec = importlib.util.spec_from_file_location('retention_fixture_build', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        build = self.root / 'native'
        build.mkdir(mode=0o700)
        (build / 'source.nim').write_bytes((native / 'timeshift-retention.nim').read_bytes())
        release = compiler.build(build, 'timeshift-retention')
        config = self.root / 'retention.json'
        config.write_text(json.dumps({'count_daily': 1, 'count_weekly': 1, 'count_monthly': 1}))
        code = r'''
use JSON::PP qw(encode_json);
use TimeshiftManaged::Retention;
{ package FixtureCommand;
  sub capture { return (0, $_[0]->{listing}); }
}
{ package FixtureLogger;
  sub warning { die "unexpected listing failure"; }
}
my ($library, $config, $listing) = @ARGV;
require FFI::Platypus;
my $ffi = FFI::Platypus->new(api => 2, lib => [$library]);
$ffi->function('timeshift_native_init' => [] => 'void')->call();
my $parser = $ffi->function('timeshift_native_listing' => ['string','size_t'] => 'string');
my $planner = $ffi->function('timeshift_native_plan' => ['string','uint','uint','uint','uint'] => 'string');
no warnings 'redefine';
local *TimeshiftManaged::Retention::_native_parser = sub { $parser };
local *TimeshiftManaged::Retention::_native_function = sub { $planner };
my $command = bless {listing => $listing}, 'FixtureCommand';
my $logger = bless {}, 'FixtureLogger';
my $retention = TimeshiftManaged::Retention->new(
    binary => '/fixture/timeshift', config_file => $config,
    command => $command, logger => $logger);
print encode_json([map { $_->{name} } @{$retention->retention_plan()}]);
'''
        listing = '\n'.join((
            '0  >  2026-11-30_00-00-00  D  pinned snapshot',
            '1  >  2026-11-29_00-00-00  B D',
            '2  >  2026-11-28_00-00-00  H',
            '3  >  2026-11-27_00-00-00  DW',
            '4  >  2026-11-26_00-00-00  D',
            '5  >  2026-11-25_00-00-00  W',
            '6  >  2026-11-24_00-00-00  O',
            '7  >  2026-11-23_00-00-00  O',
            '8  >  2026-11-22_00-00-00  O',
            '9  >  2026-11-21_00-00-00  O  keep this manual snapshot',
        ))
        env = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(self.root),
               'TMPDIR': str(self.root), 'TMP': str(self.root), 'TEMP': str(self.root)}
        command = ['/usr/bin/perl', '-I' + str(library), '-e', code, '--', str(release), str(config)]
        result = subprocess.run([*command, listing], cwd=self.root, env=env,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout), [
            '2026-11-26_00-00-00', '2026-11-25_00-00-00', '2026-11-22_00-00-00'])
        duplicate = subprocess.run([*command, listing + '\n10  >  2026-11-27_00-00-00  O'],
                                   cwd=self.root, env=env, capture_output=True, text=True, timeout=5)
        self.assertNotEqual(duplicate.returncode, 0)
        self.assertIn('ambiguous duplicate', duplicate.stderr)
