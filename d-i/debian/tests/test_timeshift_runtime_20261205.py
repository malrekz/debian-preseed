"""Isolated Timeshift behavior fixtures; never invoke real snapshot or GRUB commands."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import json
import os
import subprocess
import tempfile
import unittest

LIB = Path(__file__).resolve().parents[1] / 'hooks/target/usr/local/lib/common/perl5/site_perl'


class TimeshiftRuntimeFixtures(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='timeshift-contract-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)

    def perl(self, code, *args, data=None):
        result = subprocess.run(
            ['/usr/bin/perl', '-I' + str(LIB / 'timeshift'), '-I' + str(LIB / 'runtime'),
             '-e', code, '--', *map(str, args)],
            input=json.dumps(data), text=True, capture_output=True, timeout=8,
            cwd=self.root, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(self.root)})
        self.assertEqual(result.returncode, 0, result.stderr)
        return json.loads(result.stdout)

    def test_cli_dispatch_is_closed_before_constructing_privileged_workers(self):
        code = r'''
use strict;
use warnings;
use JSON::PP qw(encode_json);
use TimeshiftManaged::CLI;
my ($program, @args) = @ARGV;
my @calls;
{
    package FixtureSnapshot;
    sub run { push @{$main::fixture_calls}, ['snapshot-run']; return 42; }
    package FixtureGrub;
    sub run { my ($self,@args)=@_; push @{$main::fixture_calls}, ['grub-run',@args]; return 17; }
}
our $fixture_calls = \@calls;
no warnings 'redefine';
local *TimeshiftManaged::Snapshot::from_environment = sub {
    my ($class,$kind) = @_;
    push @calls, ['snapshot-new',$kind];
    return bless {}, 'FixtureSnapshot';
};
local *TimeshiftManaged::GrubRefresh::new = sub {
    push @calls, ['grub-new'];
    return bless {}, 'FixtureGrub';
};
my $status = TimeshiftManaged::CLI->new(program => $program)->run(@args);
print encode_json({status => $status, calls => \@calls});
'''
        for program, args in (
                ('unknown', []), ('unknown', ['--help']),
                ('timeshift-snapshot', []), ('timeshift-snapshot', ['--wait']),
                ('timeshift-snapshot', ['daily', 'manual']),
                ('grub-btrfs-refresh', ['--force']),
                ('grub-btrfs-refresh', ['--wait', '--wait'])):
            with self.subTest(program=program, args=args):
                self.assertEqual(self.perl(code, program, *args),
                                 {'status': 1, 'calls': []})
        for program in ('timeshift-snapshot', 'grub-btrfs-refresh'):
            self.assertEqual(self.perl(code, program, '--help'),
                             {'status': 0, 'calls': []})
        for kind in ('daily', 'weekly', 'monthly', 'manual'):
            self.assertEqual(self.perl(code, 'timeshift-snapshot', kind),
                             {'status': 42, 'calls': [['snapshot-new', kind], ['snapshot-run']]})
        for args in ([], ['--wait']):
            self.assertEqual(self.perl(code, 'grub-btrfs-refresh', *args),
                             {'status': 17, 'calls': [['grub-new'], ['grub-run', *args]]})

    def test_logger_preserves_exception_and_closes_failed_syslog_delivery(self):
        code = r'''
use strict;
use warnings;
use JSON::PP qw(encode_json);
use TimeshiftManaged::Logger;
my ($mode) = @ARGV;
my @calls;
no warnings 'redefine';
local *TimeshiftManaged::Logger::openlog = sub {
    push @calls, ['open', $_[0]];
    die "unavailable\n" if $mode eq 'open';
};
local *TimeshiftManaged::Logger::syslog = sub {
    push @calls, ['send', $_[1], $_[2]];
    die "delivery failed\n" if $mode eq 'send';
};
local *TimeshiftManaged::Logger::closelog = sub { push @calls, ['close']; };
my $logger = TimeshiftManaged::Logger->new(tag => 'fixture');
eval { die "original exception\n"; };
$logger->log('debug', "line\r\n%\x00" . ('x' x 3000));
my $preserved = $@;
print encode_json({calls => \@calls, exception => $preserved});
'''
        for mode in ('ok', 'send', 'open'):
            result = self.perl(code, mode)
            self.assertEqual(result['exception'], 'original exception\n')
            if mode == 'open':
                self.assertEqual(result['calls'], [['open', 'fixture']])
            else:
                self.assertEqual(result['calls'],
                                 [['open', 'fixture'],
                                  ['send', '%s', 'line %?' + 'x' * 2041],
                                  ['close']])

    def test_config_uses_literal_assignments_and_rejects_unsafe_file_types(self):
        code = r'''
use strict;
use warnings;
use JSON::PP qw(encode_json);
use TimeshiftManaged::Config;
my $parser = TimeshiftManaged::Config->new(
    path => $ARGV[0], allowed_keys => ['VALUE'], maximum_bytes => 64);
my $value = eval { $parser->load() };
print encode_json({value => $value, accepted => $@ ? 0 : 1});
'''
        config = self.root / 'config'
        for data, expected in (("VALUE='literal $(not-executed)'\n", 'literal $(not-executed)'),
                               ('VALUE=alpha # comment\n', 'alpha'),
                               ('VALUE="alpha\nbeta"\n', 'alpha\nbeta')):
            config.write_text(data)
            config.chmod(0o600)
            self.assertEqual(self.perl(code, config),
                             {'value': {'VALUE': expected}, 'accepted': 1})
        for data in ('VALUE=$(unsafe)\n', 'VALUE=a\nVALUE=b\n', 'OTHER=x\n',
                     'VALUE=' + 'x' * 65, 'VALUE="unterminated\n'):
            config.write_text(data)
            self.assertEqual(self.perl(code, config)['accepted'], 0)
        config.write_text('VALUE=ok\n')
        config.chmod(0o666)
        self.assertEqual(self.perl(code, config)['accepted'], 0)
        config.chmod(0o600)
        link = self.root / 'alias'
        link.symlink_to(config)
        self.assertEqual(self.perl(code, link)['accepted'], 0)
        fifo = self.root / 'fifo'
        os.mkfifo(fifo, 0o600)
        self.assertEqual(self.perl(code, fifo)['accepted'], 0)

    def test_lock_keeps_one_inode_rejects_aliases_and_never_steals_live_owner(self):
        # The production helper requires every ancestor to belong to the
        # effective owner. The isolated test guest runs this fixture as root.
        if os.geteuid() != 0:
            self.skipTest('root-owned isolated lock ancestry required')
        code = r'''
use strict;
use warnings;
use JSON::PP qw(encode_json);
use TimeshiftManaged::Lock qw(acquire_lock);
use Fcntl qw(F_GETFD FD_CLOEXEC);
my ($path, $alias) = @ARGV;
my $first = acquire_lock($path, 0) or die 'initial lock unavailable';
my @before = stat $first;
my $second = acquire_lock($path, 0);
my $protected = (fcntl($first, F_GETFD, 0) & FD_CLOEXEC) ? 1 : 0;
close $first or die 'first close failed';
my $third = acquire_lock($path, 0) or die 'released lock unavailable';
my @after = stat $third;
close $third or die 'third close failed';
link($path, $alias) or die 'fixture link failed';
my $linked = eval { acquire_lock($path, 0); 1 };
unlink $alias or die 'fixture unlink failed';
symlink($path, $alias) or die 'fixture symlink failed';
my $symlink = eval { acquire_lock($alias, 0); 1 };
print encode_json({busy => defined($second) ? 0 : 1, cloexec => $protected,
    same_inode => $before[0] == $after[0] && $before[1] == $after[1] ? 1 : 0,
    hardlink_rejected => $linked ? 0 : 1, symlink_rejected => $symlink ? 0 : 1});
'''
        self.assertEqual(self.perl(code, self.root / 'lock', self.root / 'alias'),
                         dict(busy=1, cloexec=1, same_inode=1,
                              hardlink_rejected=1, symlink_rejected=1))

    def test_event_queue_publishes_exact_records_and_prunes_only_old_owned_names(self):
        code = r'''
use strict;
use warnings;
use JSON::PP qw(encode_json);
use TimeshiftManaged::EventQueue;
my $root = $ARGV[0];
my ($gid) = split /\s+/, $);
my $queue = TimeshiftManaged::EventQueue->new(event_root => $root,
    owner_uid => $>, owner_gid => $gid, logger => bless({}, 'FixtureLogger'));
$queue->emit(status => 'started', kind => 'daily');
$queue->emit(status => 'failed', kind => 'weekly', detail => 75);
my $rejected = eval { $queue->emit(status => 'failed', kind => 'manual', detail => 256); 1 };
print encode_json({rejected => $rejected ? 0 : 1});
'''
        root = self.root / 'events'
        directory = root / 'timeshift'
        directory.mkdir(parents=True)
        old = directory / '1000000000-0000000001-0001.event'
        old.write_text('old')
        os.utime(old, (1000000000, 1000000000))
        unrelated = directory / 'unrelated'
        unrelated.write_text('keep')
        alias = directory / '1000000000-0000000001-0002.event'
        alias.symlink_to(unrelated)
        self.assertEqual(self.perl(code, root), {'rejected': 1})
        self.assertFalse(old.exists())
        self.assertTrue(alias.is_symlink())
        self.assertEqual(unrelated.read_text(), 'keep')
        events = [path for path in directory.glob('*.event') if not path.is_symlink()]
        self.assertEqual(sorted(path.read_text() for path in events),
                         ['failed|weekly|75\n', 'started|daily|-\n'])
        self.assertFalse(list(directory.glob('.*.tmp')))

    def test_snapshot_create_and_retention_failures_never_replay_mutation(self):
        code = r'''
use strict;
use warnings;
use JSON::PP qw(encode_json);
use TimeshiftManaged::Snapshot;
{ package FixtureCommand;
  sub run { my ($self, @argv) = @_; push @{$self->{calls}}, \@argv; return $self->{status}; }
}
{ package FixtureLogger;
  sub info {} sub warning {} sub error {}
}
{ package FixtureQueue;
  sub emit { my ($self, %event) = @_; push @{$self->{events}}, \%event; }
}
my ($kind, $status, $busy, $retention_fail) = @ARGV;
my $command = bless {status => $status, calls => []}, 'FixtureCommand';
my $queue = bless {events => []}, 'FixtureQueue';
my $retention_calls = 0;
my $snapshot = TimeshiftManaged::Snapshot->new(
    binary => '/fixture/timeshift', event_root => '/fixture/events',
    event_owner_gid => 0, event_owner_uid => 0, kind => $kind,
    lock_file => '/fixture/lock', lock_timeout_seconds => 1,
    logger => bless({}, 'FixtureLogger'), command => $command);
{
    no warnings 'redefine';
    local *TimeshiftManaged::Snapshot::_validate = sub {};
    local *TimeshiftManaged::Snapshot::_queue = sub { $queue };
    local *TimeshiftManaged::Snapshot::_acquire_lock = sub { $busy ? undef : 1 };
    local *TimeshiftManaged::Retention::run = sub {
        ++$retention_calls;
        die 'fixture pruning failed' if $retention_fail;
        return 0;
    };
    my $result = $snapshot->run();
    print encode_json({result => $result, calls => $command->{calls},
        events => $queue->{events}, retention_calls => $retention_calls});
}
'''
        for kind, tag in (('daily', 'D'), ('weekly', 'W'), ('monthly', 'M'), ('manual', 'O')):
            with self.subTest(kind=kind):
                for status, busy, pruning, expected, final, count in (
                        (0, 0, 0, 0, 'completed', 1),
                        (0, 0, 1, 0, 'failed', 1),
                        (42, 0, 0, 42, 'failed', 0),
                        (0, 1, 0, 75, 'failed', 0)):
                    result = self.perl(code, kind, status, busy, pruning)
                    self.assertEqual(int(result['result']), expected)
                    self.assertEqual(result['retention_calls'], count)
                    self.assertEqual(result['events'][-1]['status'], final)
                    self.assertEqual(result['calls'], [] if busy else [[
                        '/fixture/timeshift', '--create', '--scripted', '--yes',
                        '--quiet', '--btrfs', '--tags', tag]])

    def test_grub_replaces_only_snapshot_subvolume_flags_and_rejects_unsafe_paths(self):
        code = r'''
use strict;
use warnings;
use JSON::PP qw(encode_json);
use TimeshiftManaged::GrubRefresh;
my $helper = TimeshiftManaged::GrubRefresh->new();
my $value = eval { $helper->_snapshot_root_flags(@ARGV) };
print encode_json({value => $value, accepted => $@ ? 0 : 1});
'''
        snapshot = '2026-12-01_11-22-33'
        flags = 'quiet rootflags=subvol=@,compress=zstd,subvolid=5 rootflags=ssd,noatime'
        self.assertEqual(self.perl(code, flags, 'timeshift-btrfs/snapshots', snapshot, '@'),
                         {'value': 'quiet rootflags=subvol=timeshift-btrfs/snapshots/'
                                   + snapshot + '/@,compress=zstd,ssd,noatime', 'accepted': 1})
        for args in ((flags, '../escape', snapshot, '@'),
                     (flags, '/absolute', snapshot, '@'),
                     (flags, 'snapshots', '../snapshot', '@'),
                     ('quiet; unsafe', 'snapshots', snapshot, '@')):
            self.assertEqual(self.perl(code, *args)['accepted'], 0)

    def test_logger_deduplicates_stderr_under_journal_stream_and_baseline_dgram_qlen(self):
        code = r'''
use strict;
use warnings;
use JSON::PP qw(encode_json);
use TimeshiftManaged::Logger;
my ($journal, $fail_send) = @ARGV;
local $ENV{JOURNAL_STREAM} = $journal ne '' ? $journal : undef;
delete $ENV{JOURNAL_STREAM} if $journal eq '';
no warnings 'redefine';
local *TimeshiftManaged::Logger::openlog = sub { 1 };
local *TimeshiftManaged::Logger::syslog = sub { die "send failed\n" if $fail_send; 1 };
local *TimeshiftManaged::Logger::closelog = sub { 1 };
my $captured = '';
open my $err, '>', \$captured or die $!;
local *STDERR = $err;
TimeshiftManaged::Logger->new(tag => 'fixture')->info('refreshed');
close $err;
print encode_json({stderr => $captured});
'''
        self.assertEqual(self.perl(code, '', 0), {'stderr': 'info: refreshed\n'})
        self.assertEqual(self.perl(code, '8:12345', 0), {'stderr': ''})
        self.assertEqual(self.perl(code, '8:12345', 1), {'stderr': 'info: refreshed\n'})
        grub_pm = (LIB / 'timeshift/TimeshiftManaged/GrubRefresh.pm').read_text(encoding='utf-8')
        self.assertIn('return $changed;', grub_pm)
        self.assertIn('$refreshed = $self->_install_menu($menu);', grub_pm)
        baseline = (Path(__file__).resolve().parents[1] / 'hooks/target/etc/sysctl.d/common/10-baseline.conf').read_text(encoding='utf-8')
        self.assertIn('net.unix.max_dgram_qlen     = 4096', baseline)
