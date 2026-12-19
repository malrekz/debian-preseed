#!/usr/bin/env python3
"""Exercise the core-only Perl supervisor with real Linux child processes."""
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

from payload_fixture import installed_argv as payload_installed_argv, source_exists as payload_source_exists
from payload_fixture import read_text as payload_read_text

import json
import os
import resource
import types
from pathlib import Path
import signal
import subprocess
import tempfile
import time
import unittest

FORKY = Path(__file__).resolve().parents[1]
os.environ["INSTALLER_SOURCE_LIBRARY"] = str(FORKY / "scripts/common/source.sh")
COMMON_LIB = FORKY / "hooks/target/usr/local/lib/common/perl5/site_perl"
DESKTOP_LIB = FORKY / "hooks/target/usr/local/lib/desktop/perl5/site_perl"
LIB = COMMON_LIB / "runtime"
RUNNER = r'''
use Managed::Process qw(capture_command);
use JSON::PP qw(encode_json);
my ($seconds, $limit) = (shift @ARGV, shift @ARGV);
local $/; my $input = <STDIN>;
my $result = capture_command(argv => \@ARGV, timeout => $seconds,
    limit => $limit, input => $input);
print encode_json($result);
'''


class ProcessCaptureTests(unittest.TestCase):
    def test_adb_file_runner_bounds_an_unresponsive_timeout_delegate(self) -> None:
        libraries = DESKTOP_LIB
        with tempfile.TemporaryDirectory(prefix='adb-deadline-') as directory:
            root = Path(directory)
            delegate = root / 'timeout'
            delegate.write_text('#!/usr/bin/python3\nimport signal,time\n'
                                'signal.signal(signal.SIGTERM, signal.SIG_IGN)\n'
                                'time.sleep(30)\n')
            delegate.chmod(0o700)
            code = r'''
use AndroidADB::Command;
{ package FixtureConfig;
  sub require_tool { return $_[0]->{timeout}; }
  sub tool { return undef; }
}
my $config = bless {timeout => $ARGV[0]}, 'FixtureConfig';
my $command = AndroidADB::Command->new(config => $config);
print $command->run_to_file_signal('TERM', 1, 1, $ARGV[1], $ARGV[2], '/bin/true'), "\n";
'''
            started = time.monotonic()
            result = subprocess.run(['/usr/bin/perl', '-I' + str(LIB),
                '-I' + str(libraries / 'labwc-adb'), '-e', code, str(delegate),
                str(root / 'stdout'), str(root / 'stderr')],
                env={'PATH': '/usr/bin:/bin', 'HOME': str(root), 'LC_ALL': 'C'},
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, '124\n')
            self.assertLess(time.monotonic() - started, 8)

    def test_adb_stdin_failure_reaps_owned_delegate(self) -> None:
        # Fault injection is deterministic: the actual private delegate is
        # forked, but the input adapter reports a delivery failure.
        with tempfile.TemporaryDirectory(prefix='adb-stdin-failure-') as directory:
            root = Path(directory)
            delegate = root / 'timeout'
            delegate.write_text('#!/usr/bin/python3\nimport time\ntime.sleep(30)\n')
            delegate.chmod(0o700)
            code = r'''
use AndroidADB::Command;
use POSIX qw(WNOHANG);
{ package FixtureConfig;
  sub require_tool { return $_[0]->{timeout}; }
  sub tool { return '/fixture/adb'; }
}
my $config = bless {timeout => $ARGV[0]}, 'FixtureConfig';
my $command = AndroidADB::Command->new(config => $config);
no warnings 'redefine';
local *AndroidADB::Command::_write_stdin = sub {
    close $_[0];
    return 'fixture input delivery failed';
};
eval { $command->run_with_stdin(10, "123456\n", '/bin/true'); };
my $error = $@;
die "missing input failure\n" unless $error =~ /fixture input delivery failed/;
die "child was not reaped\n" unless waitpid(-1, WNOHANG) == -1;
print "reaped\n";
'''
            result = subprocess.run(['/usr/bin/perl', '-I' + str(LIB),
                '-I' + str(DESKTOP_LIB / 'labwc-adb'), '-e', code, str(delegate)],
                env={'PATH': '/usr/bin:/bin', 'HOME': str(root), 'LC_ALL': 'C'},
                stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=6)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, 'reaped\n')

    def test_adb_closed_stdin_cannot_signal_the_supervisor(self) -> None:
        code = r'''
use AndroidADB::Command;
pipe(my $reader, my $writer) or die $!;
close $reader or die $!;
my $error = AndroidADB::Command::_write_stdin($writer, "123456\n");
die "closed stdin was reported as success\n" unless defined($error);
print "handled\n";
'''
        result = subprocess.run(['/usr/bin/perl', '-I' + str(LIB),
            '-I' + str(DESKTOP_LIB / 'labwc-adb'), '-e', code],
            stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout, 'handled\n')

    def command(self, *argv: str, seconds: float = 3, limit: int = 1048576) -> list[str]:
        return ["/usr/bin/perl", "-I", str(LIB), "-e", RUNNER, str(seconds), str(limit), *argv]

    def run_capture(self, *argv: str, input: str = "", seconds: float = 3,
                    limit: int = 1048576) -> subprocess.CompletedProcess[str]:
        return subprocess.run(payload_installed_argv(self.command(*argv, seconds=seconds, limit=limit)),
                              input=input, text=True, capture_output=True, timeout=10)

    def test_exit_status_stdout_and_stderr(self) -> None:
        result = self.run_capture("/bin/sh", "-c", "printf hello; printf error >&2; exit 17")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout),
                         {"stdout": "hello", "stderr": "error", "status": 17 << 8, "error": ""})

    def test_signal_is_raw_and_adapters_decode_exactly_once(self) -> None:
        result = self.run_capture('/bin/sh', '-c', 'kill -TERM $$')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)['status'] & 127, signal.SIGTERM)
        environment = {'PATH': '/usr/bin:/bin', 'HOME': '/nonexistent', 'LC_ALL': 'C'}
        probe = subprocess.run(['/usr/bin/perl', '-MMoo', '-MMooX::StrictConstructor',
                                '-MMooX::TypeTiny', '-MTypes::Standard', '-e', '1'],
                               env=environment, capture_output=True, timeout=5)
        if probe.returncode:
            self.skipTest('packaged Perl adapter dependencies unavailable')
        libraries = DESKTOP_LIB
        code = r'''
use Managed::Process qw(status_from_wait);
use AndroidADB::Command;
use LabwcSecurityAction::Command;
use LabwcNetworkControlAction::Command;
use LabwcNetworkScanAction::Command;
use TimeshiftManaged::Command;
my $adb = AndroidADB::Command->new(config => bless({}, 'FixtureConfig'));
for my $raw (0, 17 << 8, 9, 9 | 128, 124 << 8, -1, undef) {
    # Exercise the real adapters, not copies of their status conversion.
    # Every call receives fresh capture state so no adapter can decode twice.
    my $capture = sub { {status => $raw, stdout => 'out', stderr => 'err', error => ''} };
    no warnings 'redefine';
    local *Managed::Process::capture_command = $capture;
    local *LabwcSecurityAction::Command::capture_command = $capture;
    local *LabwcNetworkControlAction::Command::capture_command = $capture;
    local *LabwcNetworkScanAction::Command::capture_command = $capture;
    local *TimeshiftManaged::Command::capture_command = $capture;
    my $android = $adb->_capture('/fixture/timeout', '-s', '--kill-after=1s', '1s', '/fixture/command');
    my @security = LabwcSecurityAction::Command->new->capture(argv => ['/fixture/command']);
    my @network = LabwcNetworkControlAction::Command->new->capture(argv => ['/fixture/command']);
    my @scan = LabwcNetworkScanAction::Command->new->capture(argv => ['/fixture/command']);
    my @timeshift = TimeshiftManaged::Command->new->capture(argv => ['/fixture/command']);
    die "adapter output contract changed\n" unless @security == 3 && @network == 2
        && @scan == 2 && @timeshift == 2 && $android->{stdout} eq 'out'
        && $android->{stderr} eq 'err' && $security[2] eq 'err'
        && !grep { $_ ne 'out' } ($security[1], $network[1], $scan[1], $timeshift[1]);
    print join(',', status_from_wait($raw), $android->{status}, $security[0],
        $network[0], $scan[0], $timeshift[0],
        TimeshiftManaged::Command::status_from_wait($raw)), "\n";
}
'''
        decoded = subprocess.run(['/usr/bin/perl', '-I' + str(LIB),
                                  '-I' + str(libraries / 'labwc-adb'),
                                  '-I' + str(libraries / 'labwc-security-action'),
                                  '-I' + str(libraries / 'labwc-network-control-action'),
                                  '-I' + str(libraries / 'labwc-network-scan-action'),
                                  '-I' + str(COMMON_LIB / 'timeshift'), '-e', code],
                                 env=environment, capture_output=True, text=True, timeout=5)
        self.assertEqual(decoded.returncode, 0, decoded.stderr)
        self.assertEqual(decoded.stdout.splitlines(),
                         [','.join([str(value)] * 7) for value in (0, 17, 137, 137, 124, 255, 255)])

    def test_input_adapters_reject_successful_child_with_incomplete_input(self) -> None:
        code = r'''
use strict;
use warnings;
use LabwcSecurityAction::Command;
use LabwcNetworkControlAction::Command;
use LabwcNetworkScanAction::Command;
use TimeshiftManaged::Command;
my $input = 'x' x 2_097_152;
for my $class (qw(LabwcSecurityAction::Command LabwcNetworkControlAction::Command
                  LabwcNetworkScanAction::Command TimeshiftManaged::Command)) {
    my $command = $class->new();
    my ($status) = $command->capture(argv => ['/usr/bin/true'],
                                     input => $input, timeout => 5);
    die "$class accepted incomplete input: $status\n" unless $status == 125;
    my ($ok, $output) = $command->capture(
        argv => ['/usr/bin/perl', '-e', 'local $/; print length(<STDIN>)'],
        input => $input, timeout => 5);
    die "$class failed complete input: $ok\n"
        unless $ok == 0 && $output eq length($input);
    print "$class\n";
}
'''
        with tempfile.TemporaryDirectory(prefix='input-adapters-') as work:
            environment = {'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                           **dict.fromkeys(('HOME', 'TMPDIR', 'TMP', 'TEMP'), work)}
            result = subprocess.run(
                ['/usr/bin/perl', '-I' + str(LIB),
                 '-I' + str(DESKTOP_LIB / 'labwc-security-action'),
                 '-I' + str(DESKTOP_LIB / 'labwc-network-control-action'),
                 '-I' + str(DESKTOP_LIB / 'labwc-network-scan-action'),
                 '-I' + str(COMMON_LIB / 'timeshift'), '-e', code],
                cwd=work, env=environment, stdin=subprocess.DEVNULL,
                capture_output=True, text=True, timeout=50)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.splitlines(),
                         ['LabwcSecurityAction::Command', 'LabwcNetworkControlAction::Command',
                          'LabwcNetworkScanAction::Command', 'TimeshiftManaged::Command'])

    def test_native_whisper_preserves_child_outcomes(self) -> None:
        from ai_native_fixture import core_run
        with tempfile.TemporaryDirectory(prefix='native-whisper-capture-') as name:
            for scenario, status, outcome in (('ok', 0, 'childExited'), ('exit17', 17, 'childExited'),
                                               ('signal', 137, 'childExited'), ('timeout', 125, 'childUnknown')):
                with self.subTest(scenario=scenario):
                    result = core_run('capture', Path(name), scenario)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    reply = json.loads(result.stdout)
                    self.assertEqual((reply['status'], reply['outcome']), (status, outcome))
                    if scenario == 'ok':
                        self.assertEqual((reply['stdout'], reply['stderr']), ('out', 'err'))

    def test_native_zram_setup_child_status_and_streams(self):
        from zram_native_fixture import native_fixture_executable, setup_fixture
        native_fixture_executable('setup')
        with tempfile.TemporaryDirectory(prefix='native-zram-capture-') as name:
            root=Path(name)
            for scenario,status in (('exit17',17),('signal',125),('streams',0),
                                    ('oversized',124),('timeout',124),('inherited',124)):
                with self.subTest(scenario=scenario):
                    started=time.monotonic()
                    result=setup_fixture(root,'capture',scenario)['value']
                    self.assertEqual(result['status'],status)
                    self.assertLess(time.monotonic()-started,8)
                    if scenario=='streams':
                        self.assertEqual(result['stdout'],'o'*60000)
                        self.assertEqual(result['stderr'],'e'*60000)

    def test_direct_child_cleanup_requires_owned_identity_and_has_one_deadline(self) -> None:
        code = r'''
use Managed::Process qw(stop_direct_child);
use POSIX ();
local $SIG{CHLD} = 'DEFAULT';
pipe(my $reader, my $writer) or die $!;
my $pid = fork;
defined($pid) or die $!;
if (!$pid) {
    close $reader;
    $SIG{TERM} = 'IGNORE';
    syswrite($writer, '1') == 1 or POSIX::_exit(3);
    close $writer;
    close STDOUT; close STDERR;
    sleep 5;
    POSIX::_exit(4);
}
close $writer;
sysread($reader, my $ready, 1) == 1 or die "child readiness failed";
close $reader;
my $status = stop_direct_child($pid);
die "child was not killed" unless ($status & 127) == 9;
eval { stop_direct_child($pid); };
die "reaped PID was accepted" unless $@ =~ /child identity is unavailable/;
print "reaped once\n";
'''
        with tempfile.TemporaryDirectory(prefix='direct-child-cleanup-') as name:
            started = time.monotonic()
            result = subprocess.run(['/usr/bin/perl', '-I', str(LIB), '-e', code],
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                     **dict.fromkeys(('HOME', 'TMPDIR', 'TMP', 'TEMP'), name)},
                cwd=name, stdin=subprocess.DEVNULL, capture_output=True,
                text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, 'reaped once\n')
            self.assertLess(time.monotonic() - started, 4)

    def test_simultaneous_large_input_and_output_cannot_deadlock(self) -> None:
        code = "import sys; sys.stdout.write('x'*500000); sys.stdout.flush(); print(len(sys.stdin.read()))"
        result = self.run_capture("/usr/bin/python3", "-c", code, input="y" * 1000000)
        self.assertEqual(result.returncode, 0, result.stderr)
        data = json.loads(result.stdout)
        self.assertEqual(data["status"], 0)
        self.assertEqual(data["stdout"], "x" * 500000 + "1000000\n")

    def test_capture_handles_descriptors_above_fd_setsize(self) -> None:
        if resource.getrlimit(resource.RLIMIT_NOFILE)[0] < 1200:
            self.skipTest('high descriptor fixture requires RLIMIT_NOFILE >= 1200')
        code = r'''
use Managed::Process qw(capture_command);
use JSON::PP qw(encode_json);
my @owned;
for (1..1100) {
    open(my $fh, '<', '/dev/null') or die $!;
    push @owned, $fh;
}
my $result = capture_command(argv => ['/usr/bin/perl', '-e',
    'local $/; print <STDIN>; print STDERR "diagnostic"'],
    input => 'fixture', timeout => 5, limit => 4096);
print encode_json($result);
'''
        result = subprocess.run(['/usr/bin/perl', '-I', str(LIB), '-e', code],
                                capture_output=True, text=True, timeout=10)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout),
                         {'stdout': 'fixture', 'stderr': 'diagnostic', 'status': 0, 'error': ''})

    def test_python_capture_preserves_complete_input_and_exit_deadline(self) -> None:
        path = (FORKY / 'hooks/target/usr/local/lib/common/python3/dist-packages'
                / 'managed_workflows/process.py')
        module = types.ModuleType('fixture_managed_workflows_process')
        exec(compile(path.read_text(), str(path), 'exec'), module.__dict__)
        with tempfile.TemporaryDirectory(prefix='workflow-capture-') as name:
            env = {'PATH': '/usr/bin:/bin', 'HOME': name, 'LC_ALL': 'C'}
            value = 'fixture' * 100000
            result = module.checked(['/usr/bin/python3', '-I', '-S', '-c',
                                     'import sys; print(len(sys.stdin.read()))'],
                                    env=env, capture=True, input=value, timeout=5)
            self.assertEqual(result, str(len(value)) + '\n')
            for capture in (True, False):
                with self.assertRaises(module.CommandStatusError) as failed:
                    module.checked(['/usr/bin/python3', '-I', '-S', '-c', 'raise SystemExit(17)'],
                                   env=env, capture=capture, input='', timeout=5)
                self.assertEqual(failed.exception.status, 17)
                self.assertIsInstance(failed.exception, module.CommandError)
            with self.assertRaisesRegex(module.CommandError, 'complete input delivery'):
                module.checked(['/usr/bin/true'], env=env, capture=True,
                               input=value, timeout=5)
            with self.assertRaises(subprocess.TimeoutExpired):
                module.checked(['/usr/bin/python3', '-I', '-S', '-c',
                    'import os,time; os.close(1); os.close(2); time.sleep(30)'],
                    env=env, capture=True, timeout=0.25)

    def test_output_overflow_cleans_up_instead_of_blocking_in_wait(self) -> None:
        code = "import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); os.write(2,b'x'*20000); time.sleep(30)"
        start = time.monotonic()
        result = self.run_capture("/usr/bin/python3", "-c", code, limit=4096)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("exceeds 4096", result.stderr)
        self.assertLess(time.monotonic() - start, 4)

    def test_timeout_covers_term_resistant_child_and_descendant(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            pidfile = Path(name) / "pids"
            code = ("import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    "child=os.fork(); "
                    f"open({str(pidfile)!r},'a').write(str(os.getpid())+'\\n'); "
                    "time.sleep(30)")
            result = self.run_capture("/usr/bin/python3", "-c", code, seconds=0.3)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)["status"], 124 << 8)
            for pid in map(int, payload_read_text(pidfile).splitlines()):
                path = Path(f"/proc/{pid}/stat")
                if payload_source_exists(path):
                    self.assertEqual(payload_read_text(path).split(") ", 1)[1][0], "Z")

    def test_artifact_progress_renews_only_the_opted_in_inactivity_deadline(self) -> None:
        runner = r'''
use Managed::Process qw(capture_command);
use JSON::PP qw(encode_json);
my ($path, $mode) = (shift @ARGV, shift @ARGV);
my %options;
$options{progress} = sub { return -e $path ? -s $path : 0; } if $mode ne 'total';
my $result = capture_command(argv => \@ARGV, timeout => 0.6, limit => 4096, %options);
print encode_json($result);
'''
        writer = ("import sys,time; "
                  "f=open(sys.argv[1],'wb',buffering=0); "
                  "[(f.write(b'x'),time.sleep(0.15)) for _ in range(12)]")
        noisy_stall = ("import sys,time; "
                       "f=open(sys.argv[1],'wb',buffering=0); f.write(b'x'); "
                       "[(print('waiting',flush=True),time.sleep(0.1)) for _ in range(30)]")
        with tempfile.TemporaryDirectory(prefix='capture-progress-') as directory:
            for mode, child, expected in (
                ('progress', writer, 0),
                ('total', writer, 124 << 8),
                ('stalled', noisy_stall, 124 << 8),
            ):
                with self.subTest(mode=mode):
                    path = Path(directory) / mode
                    result = subprocess.run(
                        ['/usr/bin/perl', '-I', str(LIB), '-e', runner, str(path), mode,
                         '/usr/bin/python3', '-I', '-S', '-c', child, str(path)],
                        env={'PATH': '/usr/bin:/bin', 'HOME': directory, 'LC_ALL': 'C'},
                        stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=6)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(result.stdout)['status'], expected)
                    if mode == 'progress':
                        self.assertEqual(path.read_bytes(), b'x' * 12)

    def test_descendant_retaining_pipe_is_bounded_after_parent_exit(self) -> None:
        code = "import os,time; child=os.fork(); os._exit(0) if child else time.sleep(30)"
        result = self.run_capture("/usr/bin/python3", "-c", code, seconds=0.2)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["error"], "timeout")

    def test_early_stdin_close_does_not_kill_supervisor_with_sigpipe(self) -> None:
        result = self.run_capture("/bin/true", input="x" * 1000000)
        self.assertEqual(result.returncode, 0, result.stderr)
        payload = json.loads(result.stdout)
        self.assertEqual(payload["status"], 0)  # raw child status is unchanged
        self.assertEqual(payload["error"], "incomplete-input")

    def test_relative_executable_rejected(self) -> None:
        result = self.run_capture("true")
        self.assertNotEqual(result.returncode, 0)
        self.assertIn("absolute executable", result.stderr)

    def test_exec_failure_is_reported(self) -> None:
        result = self.run_capture("/no-such-x-process-test-command")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(json.loads(result.stdout)["status"], 127 << 8)

    def test_invalid_limits_rejected_before_fork(self) -> None:
        for seconds, limit in [(0, 100), (-1, 100), (1, 0), (1, 16777217)]:
            with self.subTest(seconds=seconds, limit=limit):
                result = self.run_capture("/bin/true", seconds=seconds, limit=limit)
                self.assertNotEqual(result.returncode, 0)

    def test_repeated_term_does_not_interrupt_reaping(self) -> None:
        with tempfile.TemporaryDirectory() as name:
            pidfile = Path(name) / "pid"
            code = ("import os, signal, time; signal.signal(signal.SIGTERM, signal.SIG_IGN); "
                    f"open({str(pidfile)!r},'w').write(str(os.getpid())); time.sleep(30)")
            process = subprocess.Popen(payload_installed_argv(self.command("/usr/bin/python3", "-c", code)),
                                       stdin=subprocess.DEVNULL, stdout=subprocess.PIPE,
                                       stderr=subprocess.PIPE, text=True)
            try:
                deadline = time.monotonic() + 3
                while not payload_source_exists(pidfile) and time.monotonic() < deadline:
                    time.sleep(0.01)
                self.assertTrue(payload_source_exists(pidfile))
                process.send_signal(signal.SIGTERM)
                time.sleep(0.05)
                process.send_signal(signal.SIGTERM)
                _out, err = process.communicate(timeout=4)
                self.assertNotEqual(process.returncode, 0)
                self.assertIn("interrupted by TERM", err)
                self.assertFalse(payload_source_exists(Path(f"/proc/{int(payload_read_text(pidfile))}")))
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate()


if __name__ == "__main__":
    unittest.main()
