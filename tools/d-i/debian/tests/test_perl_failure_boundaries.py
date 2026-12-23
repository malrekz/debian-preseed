"""Isolated failure-boundary regressions for the managed Perl runtimes.

The real method bodies are exercised with fixture objects and private files.
No installed service, real user state, network capture or kernel write is used.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation

require_test_isolation()

import json
import re
import subprocess
import tempfile
import unittest

LIB = Path(__file__).resolve().parents[1] / 'hooks/target/usr/local/lib'


def method(path, name):
    source = (LIB / path).read_text(encoding='utf-8')
    match = re.search(r'^sub ' + re.escape(name) + r' \{.*?^\}', source,
                      re.MULTILINE | re.DOTALL)
    if not match:
        raise AssertionError(f'missing method {name}: {path}')
    return match.group()


class PerlFailureBoundaryTests(unittest.TestCase):
    def perl(self, program, scenario):
        with tempfile.TemporaryDirectory(prefix='perl-boundary-') as tmp:
            result = subprocess.run(
                ['/usr/bin/perl', '-e', program, tmp, scenario],
                cwd=tmp, env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                              'HOME': tmp, 'TMPDIR': tmp, 'TMP': tmp, 'TEMP': tmp},
                text=True, capture_output=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            return json.loads(result.stdout)

    def test_agenda_delivery_is_tied_to_original_append(self):
        from ai_native_fixture import core_run
        stem = '2026-12-02-10-20-30'
        prior = 'f,same text\n'
        for scenario in ('new', 'before', 'partial', 'complete', 'legacy', 'legacy-done', 'conflict'):
            with self.subTest(scenario=scenario), tempfile.TemporaryDirectory(prefix='native-agenda-') as name:
                home = Path(name)
                root = home / '.local/share/agenda'
                root.mkdir(parents=True, mode=0o700)
                tasks = root / 'tasks'
                tasks.write_text(prior)
                tasks.chmod(0o600)
                identity = tasks.stat()
                ledger = root / '.whisper-agenda-sources'
                if scenario in ('before', 'partial', 'complete', 'conflict'):
                    ledger.write_text(f'{stem}\tpending\t{identity.st_dev}\t{identity.st_ino}\t{len(prior)}\t0\n')
                    with tasks.open('a') as output:
                        output.write({'partial': 'f,same', 'complete': prior,
                                      'conflict': 'f,other\n'}.get(scenario, ''))
                elif scenario == 'legacy':
                    ledger.write_text(f'{stem}\tpending\n')
                elif scenario == 'legacy-done':
                    ledger.write_text(f'{stem}\n')
                original_ledger = ledger.read_bytes() if ledger.exists() else None
                if ledger.exists():
                    ledger.chmod(0o600)
                result = core_run('agenda', home)
                if scenario in ('legacy', 'legacy-done', 'conflict'):
                    self.assertNotEqual(result.returncode, 0)
                    self.assertIn('reconcile', result.stderr)
                    self.assertEqual(tasks.read_text(), prior + ('f,other\n' if scenario == 'conflict' else ''))
                    self.assertEqual(ledger.read_bytes(), original_ledger)
                else:
                    self.assertEqual(result.returncode, 0, result.stderr)
                    again = core_run('agenda', home)
                    self.assertEqual(again.returncode, 0, again.stderr)
                    self.assertEqual(tasks.read_text(), prior * 2)
                    self.assertTrue(ledger.read_text().endswith(f'{stem}\tdone\n'))

    def test_capture_collision_and_failed_writer_preserve_owned_files(self):
        path = ('desktop/perl5/site_perl/labwc-network-scan-action/'
                'LabwcNetworkScanAction/Command.pm')
        program = r'''
use strict;
use warnings;
use JSON::PP;
use Fcntl qw(O_CREAT O_EXCL O_WRONLY O_NOFOLLOW S_ISREG);
use Errno qw(EINTR ENOENT);
use POSIX qw(_exit);
my ($root, $scenario) = @ARGV;
my $path = "$root/capture";
sub status_from_wait { $_[0] & 127 ? 128 + ($_[0] & 127) : $_[0] >> 8 }
if ($scenario eq 'collision') {
    open my $fh, '>', $path or die $!;
    print {$fh} 'existing capture';
    close $fh or die $!;
}
''' + '\n'.join(method(path, name) for name in (
            '_capture_identity_matches', '_discard_owned_capture',
            'run_to_new_file')) + r'''
my $self = bless {}, 'main';
my $status = eval {
    $self->run_to_new_file($path, '/usr/bin/perl', '-e',
        $scenario eq 'failure' ? 'print "partial"; exit 7' : 'print "new capture"');
};
my $error = $@;
my $content;
if (-f $path) {
    open my $fh, '<', $path or die $!;
    local $/;
    $content = <$fh>;
}
print encode_json({status=>$status, error=>$error, content=>$content});
'''
        collision = self.perl(program, 'collision')
        self.assertIn('cannot create capture file', collision['error'])
        self.assertEqual(collision['content'], 'existing capture')
        failed = self.perl(program, 'failure')
        self.assertEqual(failed['status'], 7)
        self.assertIsNone(failed['content'])
        completed = self.perl(program, 'success')
        self.assertEqual(completed['status'], 0)
        self.assertEqual(completed['content'], 'new capture')


    def test_notification_semantics_cannot_poison_delivery_queue(self):
        path = 'common/perl5/site_perl/apt-repo-local/APTRepoLocal/Servicing/Notifier.pm.tmpl'
        source = (LIB / path).read_text(encoding='utf-8')
        declarations = []
        for name in ('APP_LABEL', 'FAILURE_BODY'):
            match = re.search(r'^my %' + name + r' = \(\n.*?^\);', source,
                              re.MULTILINE | re.DOTALL)
            self.assertIsNotNone(match)
            declarations.append(match.group())
        program = 'use strict; use warnings; use JSON::PP;\n' + '\n'.join(declarations)
        program += '\n' + method(path, '_event_fields') + r'''
my @valid;
for my $line ("bogus|all|-|-\n", "failed|chatgpt|unsupported|-\n",
              "updated|unknown|1|2\n", "updated|chatgpt|1|2\n",
              "failed|chatgpt|install|-\n", "updated|chatgpt|bad detail|2\n",
              "updated|tomat|1|2\n") {
    my @event = _event_fields($line);
    push @valid, \@event if @event;
}
print encode_json({events=>\@valid});
'''
        self.assertEqual(self.perl(program, 'events')['events'],
                         [['updated', 'chatgpt', '1', '2'],
                          ['failed', 'chatgpt', 'install', '-'],
                          ['updated', 'tomat', '1', '2']])

    def test_rule_generator_lock_does_not_change_linked_file_mode(self):
        path = ('desktop/perl5/site_perl/labwc-security-action/'
                'LabwcSecurityAction/AppArmor/RuleGenerator.pm.tmpl')
        program = r'''
use strict;
use warnings;
use JSON::PP;
use Fcntl qw(LOCK_EX LOCK_NB O_CREAT O_NOFOLLOW O_NONBLOCK O_RDWR F_SETFD FD_CLOEXEC);
use POSIX qw(mkfifo);
my ($root, $scenario) = @ARGV;
sub backup_dir { $root }
sub trusted_uid { $< }
my $lock = "$root/.generator.lock";
if ($scenario eq 'fifo') {
    mkfifo($lock, 0600) == 0 or die $!;
} elsif ($scenario eq 'hardlink') {
    open my $fh, '>', "$root/original" or die $!;
    print {$fh} 'preserve';
    close $fh or die $!;
    chmod 0644, "$root/original" or die $!;
    link "$root/original", $lock or die $!;
}
''' + method(path, '_acquire_lock') + r'''
my $self = bless {}, 'main';
my $ok = eval { my $held = $self->_acquire_lock(); defined $held };
my $mode = $scenario eq 'hardlink' ? ((stat("$root/original"))[2] & 0777) : 0;
print encode_json({ok=>$ok ? 1 : 0, mode=>$mode});
'''
        self.assertEqual(self.perl(program, 'regular')['ok'], 1)
        self.assertEqual(self.perl(program, 'fifo')['ok'], 0)
        self.assertEqual(self.perl(program, 'hardlink'), {'ok': 0, 'mode': 0o644})


    def test_scanner_termination_escalates_and_reaps_owned_child(self):
        path = ('desktop/perl5/site_perl/labwc-security-action/'
                'LabwcSecurityAction/ScannerLog.pm.tmpl')
        program = r'''
use strict;
use warnings;
use JSON::PP;
use POSIX qw(WNOHANG _exit);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC sleep);
use Errno qw(EINTR ECHILD);
''' + method(path, '_terminate_child') + r'''
pipe(my $reader, my $writer) or die $!;
my $pid = fork();
defined $pid or die $!;
if (!$pid) {
    close $reader;
    $SIG{TERM} = 'IGNORE';
    print {$writer} "ready\n" or _exit(1);
    close $writer or _exit(1);
    sleep 60;
    _exit(0);
}
close $writer or die $!;
my $ready = <$reader>;
close $reader;
defined $ready && $ready eq "ready\n" or die 'child not ready';
my $reaped = _terminate_child($pid);
my $waited = waitpid($pid, WNOHANG);
print encode_json({reaped=>$reaped ? 1 : 0,
                   no_child=>$waited == -1 && $! == ECHILD ? 1 : 0});
'''
        self.assertEqual(self.perl(program, 'terminate'),
                         {'reaped': 1, 'no_child': 1})


    def test_software_event_producer_and_receiver_agree_for_every_registered_app(self):
        root = 'common/perl5/site_perl/apt-repo-local/APTRepoLocal/Servicing/'
        cli = (LIB / (root + 'CLI.pm')).read_text(encoding='utf-8')
        notifier = (LIB / (root + 'Notifier.pm.tmpl')).read_text(encoding='utf-8')
        names = set(re.findall(r"^\s*name\s*=>\s*'([a-z]+)',", cli, re.MULTILINE))
        names.update(('all', 'chatgpt', 'discord', 'postman', 'ledger', 'tuta'))
        self.assertIn('tomat', names)
        declarations = re.findall(r'^my %(?:APP_LABEL|FAILURE_BODY) = \(\n.*?^\);',
                                  notifier, re.MULTILINE | re.DOTALL)
        self.assertEqual(len(declarations), 2)
        program = r'''
use strict;
use warnings;
use JSON::PP;
my @wire;
{ package APTRepoLocal::Servicing::Atomic;
  sub ensure_root_directory { 1 }
  sub assert_child { "$_[1]/$_[2]" }
  sub write_text { push @wire, $_[2]; }
}
sub directory { '/fixture/events' }
sub sequence { $_[0]->{sequence} = $_[1] if @_ == 2; $_[0]->{sequence} // 0 }
''' + '\n'.join(declarations) + '\n' + '\n'.join((
            method(root + 'Event.pm', '_token'),
            method(root + 'Event.pm', 'emit'),
            method(root + 'Notifier.pm.tmpl', '_event_fields'))) + r'''
my $self = bless {}, 'main';
for my $application (@{decode_json($ARGV[1])}) {
    $self->emit('updated', $application, '1.0', '2.0');
}
my @received;
for my $line (@wire) {
    my @event = _event_fields($line);
    die "producer emitted an incompatible event" unless @event;
    push @received, $event[1];
}
print encode_json({received=>\@received});
'''
        self.assertEqual(self.perl(program, json.dumps(sorted(names)))['received'],
                         sorted(names))


if __name__ == '__main__':
    unittest.main()
