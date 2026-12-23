"""Production output functions with mocked Wayland/systemd endpoints.

No compositor, DRM device, power action, or real service is accessed. The lock
contention test uses real flock/fork on a private temporary directory.
"""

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
from output_native_fixture import bind_native_fixture
from pathlib import Path
import os
import re
import subprocess
import tempfile
import unittest

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY/'hooks/target'


class OutputReconcileTests(unittest.TestCase):
    def perl(self, script):
        source = Path(os.environ.get('LABWC_OUTPUT_TEST_SOURCE', str(TARGET/'usr/local/libexec/labwc-output-watch')))
        main = bind_native_fixture(payload_read_text(source)).split('package main;', 1)[1].split('unless (caller) {', 1)[0]
        code = 'use strict; use warnings; package main;\n'+main
        code += '\nsub test_defaults { %defaults = @_; }\nno warnings "redefine";\n'+script
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp)/'test.pl'; path.write_text(code)
            result = subprocess.run(payload_installed_argv(['perl', '-I'+str(TARGET/'usr/local/lib/common/perl5/site_perl/runtime'), str(path)]),
                                    capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout+result.stderr)
        return result

    def test_defaults_are_bounded_and_special_files_do_not_block(self):
        self.perl(r'''
use File::Temp qw(tempdir);
my $root = tempdir(CLEANUP => 1);
my $path = "$root/defaults";
open my $out, '>', $path or die $!;
print {$out} "LABWC_OUTPUT_POLICY='auto'\n"; close $out or die $!;
my %values = load_defaults($path);
die 'valid defaults lost' unless $values{LABWC_OUTPUT_POLICY} eq 'auto';
chmod 0666, $path; %values = load_defaults($path); die 'writable defaults accepted' if %values;
unlink $path; POSIX::mkfifo($path, 0600) == 0 or die $!;
%values = load_defaults($path); die 'FIFO defaults accepted' if %values;
unlink $path; symlink '/dev/null', $path or die $!;
%values = load_defaults($path); die 'symlink defaults accepted' if %values;
unlink $path; open $out, '>', $path or die $!;
print {$out} ('#' x 65537); close $out or die $!;
%values = load_defaults($path); die 'oversized defaults accepted' if %values;
''')

    def test_wired_external_layout_extends_and_restores_internal(self):
        self.perl(r'''
test_defaults(LABWC_OUTPUT_POLICY => 'auto', LABWC_OUTPUT_EXTERNAL_SCALE => '1.5');
sub fixture_head {
    my ($name, $width, $height, $transform) = @_;
    return "$name monitor\n  ".$width."x".$height." px, 60 Hz (preferred, current)\n"
         . "  Enabled: yes\n  Position: 0,0\n  Transform: $transform\n  Scale: 1\n";
}
my $internal = fixture_head('eDP-1', 1920, 1080, 'normal');
for my $pair (['HDMI-A-1', 'HDMI-A-2'], ['HDMI-A-1', 'DP-1'], ['DP-1', 'DP-1-2']) {
    my ($first, $second) = @$pair;
    my $snapshot = fixture_head($second, 1920, 1080, 'normal') . $internal
                 . fixture_head($first, 2560, 1440, '90');
    my @lines = split /\n/, $snapshot;
    my ($plans, $off) = selection_plan(\@lines, connected_outputs(@lines));
    die 'wrong connector ordering' unless join(',', map { $_->{name} } @$plans) eq "$first,$second";
    die 'wrong extended position' unless $plans->[0]{position} eq '0,0' && $plans->[1]{position} eq '960,0';
    die 'wrong MST mode' unless $plans->[0]{mode} eq '2560x1440@60Hz';
    die 'internal panel not disabled' unless "@$off" eq 'eDP-1';
}
my @single = split /\n/, $internal;
my ($plans, $off) = selection_plan(\@single, connected_outputs(@single));
die 'internal fallback lost' unless @$plans == 1 && $plans->[0]{name} eq 'eDP-1' && !@$off;
my @unknown = split /\n/, $internal . "DP-1 monitor\n  Enabled: no\n";
($plans, $off) = selection_plan(\@unknown, connected_outputs(@unknown));
die 'incomplete geometry published' if defined $plans;
''')

    def test_menu_selection_uses_enabled_primary_output_and_bar_class(self):
        self.perl(r'''
test_defaults(LABWC_OUTPUT_INTERNAL_PREFIXES => 'eDP LVDS DSI');
my $snapshot = "eDP-1 panel\n  1920x1080 px, 60 Hz (current)\n  Enabled: yes\n  Position: 1920,0\n  Transform: normal\n  Scale: 1\n"
             . "HDMI-A-2 external\n  1920x1080 px, 120 Hz (current)\n  Enabled: yes\n  Position: 0,0\n  Transform: normal\n  Scale: 1\n"
             . "DP-1 detached\n  Enabled: no\n";
die 'keyboard selected compact panel' unless menu_output($snapshot, '') eq 'HDMI-A-2';
die 'bar class lost' unless menu_output($snapshot, 'INTERNAL') eq 'eDP-1';
die 'external bar drifted' unless menu_output($snapshot, 'EXTERNAL') eq 'HDMI-A-2';
for my $class ('DEFAULT', 'EXTERNAL;bad') {
  my $ok = eval { menu_output($snapshot, $class); 1 };
  die 'unsafe class accepted' if $ok;
}
my $ok = eval { menu_output("eDP-1 panel\n  Enabled: no\n", ''); 1 };
die 'disabled output selected' if $ok;
''')

    def test_menu_query_cannot_commit_modes_or_restart_chrome(self):
        self.perl(r'''
test_defaults(LABWC_OUTPUT_INTERNAL_PREFIXES => 'eDP LVDS DSI');
*find_command = sub { '/mock/wlr-randr' };
*run_command = sub {
  die 'query budget lost' unless $_[0] == 3 && $_[1] == 65536 && @_ == 3;
  return {status=>0, stdout=>"eDP-1 panel\n  1920x1080 px, 60 Hz (current)\n  Enabled: yes\n  Position: 0,0\n  Transform: normal\n  Scale: 1\n"};
};
*run_refresh_action = sub { die 'menu mutated topology' };
*apply_output_transaction = sub { die 'menu issued a DRM commit' };
*refresh_waybar = sub { die 'menu restarted Waybar' };
delete $ENV{LABWC_FUZZEL_OUTPUT_CLASS};
print_menu_output();
''')

    def test_policy_does_not_probe_idle_in_a_separate_transaction(self):
        self.perl(r'''
my @actions; *run_refresh_action = sub { push @actions, $_[0]; 1 };
apply_output_policy();
die 'split check/action lock' unless @actions == 1 && $actions[0] eq q{};
''')

    def test_manual_and_periodic_refresh_leave_sleeping_outputs_alone(self):
        self.perl(r'''
*session_is_active = sub { 1 }; *idle_topology_active = sub { 1 };
*idle_topology_restore_requested = sub { 0 };
*find_command = sub { die 'ordinary refresh reached a display endpoint while idle' };
die 'unexpected mutation' if refresh_outputs(q{});
''')

    def test_idle_decision_is_made_only_after_the_refresh_lock_is_acquired(self):
        self.perl(r'''
my $idle = 0; my $locked = 0;
*session_is_active = sub { 1 };
*with_refresh_lock = sub { $idle = 1; $locked = 1; my $result = $_[0]->(); $locked = 0; $result };
*idle_topology_active = sub { die 'unlocked idle probe' unless $locked; $idle };
*idle_topology_restore_requested = sub { 0 };
*find_command = sub { die 'stale awake probe re-enabled sleeping display' };
run_refresh_action(q{});
''')

    def test_requested_idle_restore_uses_the_same_locked_reconcile(self):
        self.perl(r'''
*session_is_active = sub { 1 }; *idle_topology_active = sub { 1 };
*idle_topology_restore_requested = sub { 1 };
*find_command = sub { '/mock/wlr-randr' }; *prepare_dock_for_output_change = sub { 1 };
my $restores = 0; *restore_idle_topology = sub { $restores++; 300000 };
*capture_command = sub { die 'normal plan ran during restore' };
die 'restore lost' unless refresh_outputs(q{}) == 300000 && $restores == 1;
''')

    def test_omitted_mode_is_a_true_noop_but_changed_scale_or_position_is_not(self):
        self.perl(r'''
*scale_for_output = sub { 1 };
my $current = {enabled=>'yes', mode=>'1920x1080@60.000Hz', position=>'0,0', scale=>1};
for my $mode (undef, q{}, '1920x1080@60Hz') {
  die 'omitted/equivalent mode forced a commit' unless output_plan_is_current($current, {name=>'eDP-1', mode=>$mode, position=>'0,0'});
}
die 'changed position missed' if output_plan_is_current($current, {name=>'eDP-1', position=>'1,0'});
die 'changed mode missed' if output_plan_is_current($current, {name=>'eDP-1', mode=>'1280x720@60Hz', position=>'0,0'});
$current->{scale}=1.25;
die 'changed scale missed' if output_plan_is_current($current, {name=>'eDP-1', position=>'0,0'});
$current->{scale}=1; $current->{enabled}='no';
die 'disabled output missed' if output_plan_is_current($current, {name=>'eDP-1', position=>'0,0'});
''')

    def test_zero_geometry_and_unconfirmed_commit_never_publish(self):
        self.perl(r'''
*scale_for_output = sub { 1 };
die 'zero mode accepted' if valid_output_mode('0x1080@60Hz') || valid_output_mode('1920x0@60Hz')
    || valid_output_mode('1920x1080@0Hz');
die 'zero logical geometry accepted' if valid_logical_size('0x0');
my $base = "HDMI-A-2 monitor\n  Enabled: yes\n  Position: 0,0\n  Scale: 1.0\n  Transform: normal\n  Current mode: 1920x1080\@120Hz\n";
my $plan = [{name=>'HDMI-A-2', position=>'0,0', mode=>'1920x1080@120Hz'}];
my $off = "eDP-1 panel\n  Enabled: no\n";
die 'explicit invalid geometry repaired' if observed_output_plan_matches($base."  Logical size: 0x0\n".$off, $plan, ['eDP-1']);
die 'missing disabled head accepted' if observed_output_plan_matches($base, $plan, ['eDP-1']);
die 'converged plan rejected' unless observed_output_plan_matches($base."  Logical size: 1920x1080\n".$off, $plan, ['eDP-1']);
''')

    def test_active_head_requests_only_changed_fields(self):
        self.perl(r'''
*scale_for_output = sub { 1 };
my $current = {enabled=>'yes', mode=>'1920x1080@60.000Hz', position=>'0,0', scale=>1};
my $plan = {name=>'eDP-1', mode=>'1920x1080@60Hz', position=>'20,0'};
my @args = output_plan_arguments($current, $plan);
die 'position change requested an unnecessary mode or enable' unless join(' ', @args) eq '--output eDP-1 --pos 20,0';
$current->{enabled} = 'no';
@args = output_plan_arguments($current, $plan);
die 'disabled head missing complete activation' unless join(' ', @args) eq '--output eDP-1 --on --mode 1920x1080@60Hz --scale 1 --pos 20,0';
''')

    def fixture(self):
        return r'''
*session_is_active = sub { 1 }; *idle_topology_active = sub { 0 };
*find_command = sub { '/mock/wlr-randr' }; *load_saved_topology = sub { "snapshot\n" };
*save_topology = sub {}; *scale_for_output = sub { 1 }; *usleep = sub {};
*connected_outputs = sub { 'eDP-1' };
*parse_output_topology = sub { ({name=>'eDP-1', enabled=>'yes'}) };
*topology_restart_delay_us = sub { 300000 };
*selection_plan = sub { ([{name=>'eDP-1', position=>'0,0', mode=>'1920x1080@60Hz'}], []) };
test_defaults();
'''

    def test_steady_state_never_requeries_restarts_chrome_sleeps_or_mutates(self):
        self.perl(self.fixture()+r'''
my $queries = 0; *capture_command = sub { $queries++; "snapshot\n" };
*output_plan_is_current = sub { 1 };
*prepare_dock_for_output_change = sub { die 'unnecessary chrome stop' };
*apply_output_transaction = sub { die 'redundant output request' };
*usleep = sub { die 'unnecessary convergence delay' };
die 'no-op result' if refresh_outputs(q{});
die 'no-op repeated its inventory' unless $queries == 1;
''')

    def test_connector_change_during_dock_stop_defers_the_stale_plan(self):
        result = self.perl(self.fixture()+r'''
my $queries = 0; *capture_command = sub { ++$queries == 1 ? "snapshot\n" : "different connector\n" };
*output_plan_is_current = sub { 0 }; *prepare_dock_for_output_change = sub { 1 };
*apply_output_transaction = sub { die 'submitted stale output plan' };
die 'stale plan did not defer' if refresh_outputs(q{});
die 'missing revalidation query' unless $queries == 2;
''')
        self.assertIn('deferring stale transaction', result.stderr)

    def test_missing_snapshot_after_dock_stop_cannot_submit_a_plan(self):
        self.perl(self.fixture()+r'''
my $queries = 0; *capture_command = sub { ++$queries == 1 ? "snapshot\n" : q{} };
*output_plan_is_current = sub { 0 }; *prepare_dock_for_output_change = sub { 1 };
*apply_output_transaction = sub { die 'submitted without a live snapshot' };
refresh_outputs(q{});
''')

    def test_mutations_have_paired_bounded_monotonic_records_and_no_replay(self):
        result = self.perl(r'''
*session_is_active = sub { 1 }; my $calls = 0;
*run_command_capture_stderr = sub { ++$calls; return $calls == 1 ? (1,q{}) : (0,"hard failure\n"); };
die 'success lost' unless apply_output_transaction('/mock/wlr-randr', '--output', 'eDP-1', '--on');
die 'failure lost' if apply_output_transaction('/mock/wlr-randr', '--output', 'eDP-1', "\e" . ('x' x 3000));
die 'replayed command' unless $calls == 2;
''')
        begin = re.findall(r'transaction=(\d+-\d+) phase=begin monotonic=([\d.]+) command=([^\n]*)', result.stderr)
        end = re.findall(r'transaction=(\d+-\d+) phase=end monotonic=([\d.]+) result=(accepted|rejected)', result.stderr)
        self.assertEqual(len(begin), 2); self.assertEqual(len(end), 2)
        self.assertEqual([a[0] for a in begin], [a[0] for a in end])
        self.assertEqual([a[2] for a in end], ['accepted', 'rejected'])
        for start, finish in zip(begin, end):
            self.assertLessEqual(float(start[1]), float(finish[1]))
            self.assertLessEqual(len(start[2]), 1024)
        self.assertNotIn('\x1b', result.stderr)

    def test_atomic_busy_is_returned_without_replaying_an_uncertain_mutation(self):
        self.perl(r'''
*session_is_active = sub { 1 }; *usleep = sub {};
*capture_command = sub { "eDP-1 panel\n" };
my $calls = 0;
*run_command_capture_stderr = sub {
    ++$calls;
    return $calls < 3 ? (0, "Device or resource busy\n") : (1, q{});
};
die 'rejected transaction reported success'
    if apply_output_transaction('/mock/wlr-randr', '--output', 'eDP-1', '--on');
die 'replayed an uncertain modeset' unless $calls == 1;
''')

    def test_watcher_rejection_keeps_owner_alive_without_immediate_retry(self):
        self.perl(r'''
my $calls = 0;
*session_is_active = sub { 1 };
*idle_topology_active = sub { 0 };
*find_command = sub { '/mock/wayland-info' };
my $snapshot = "interface: 'wl_output', version: 4\nflags: current\n";
*capture_command_with_timeout = sub { $snapshot };
*run_refresh_action = sub { ++$calls; die "injected output rejection\n" };
die 'working display scheduled retry' if apply_output_policy();
die 'replayed policy after rejection' unless $calls == 1;
$snapshot = q{};
die 'missing display did not schedule deferred observation' unless apply_output_policy();
die 'deferred recovery replayed policy immediately' unless $calls == 2;
''')

    def test_initial_reconcile_never_waits_on_its_own_dock_dependency(self):
        self.perl(r'''
*session_is_active = sub { 1 };
*find_command = sub { '/mock/systemctl' };
*dock_active_state = sub { 'activating' };
*run_quiet_command = sub { die 'joined dock job before watcher readiness' };
$initial_refresh_context = 1;
die 'unsafe initial dock state accepted' if prepare_dock_for_output_change(1);
die 'missing post-READY fresh reconciliation' unless $initial_dock_deferred;
''')

    def test_startup_repairs_disabled_heads_once_and_then_accepts_current_output(self):
        self.perl(r'''
*session_closing = sub { 0 };
*find_command = sub { "/mock/$_[0]" };
my $queries = 0; my $repairs = 0;
*capture_command_with_timeout = sub {
    return "DP-1 monitor\n" if $_[1] eq '/mock/wlr-randr';
    return ++$queries == 1 ? q{} : "interface: 'wl_output',\n  flags: current\n";
};
*run_refresh_action = sub { ++$repairs; 0 };
die 'initial disabled-head repair failed' if wait_for_wayland_output(1, 1);
die 'initial repair replayed' unless $repairs == 1 && $queries == 2;
''')

    def test_incomplete_wake_never_restarts_dock_or_waybar(self):
        self.perl(r'''
*session_is_active = sub { 1 }; *idle_topology_active = sub { 1 };
*pause_output_authority = sub {};
*run_optional = sub { 1 }; *find_command = sub { '/mock/wlr-randr' };
*request_idle_topology_restore = sub {}; *restore_idle_topology = sub { 0 };
*refresh_output_chrome_after_dpms = sub { die 'chrome restarted before geometry restored' };
die 'incomplete wake reported committed' if refresh_outputs('--dpms-on');
*with_refresh_lock = sub { $_[0]->() };
*refresh_outputs = sub { $dock_restore_requested = 1; 0 };
*refresh_output_chrome = sub { die 'pending restore released chrome' };
die 'pending restoration reported success' unless run_refresh_action('--restore-idle-topology') == 1;
''')

    def test_closing_marker_rejects_manager_calls_and_broken_symlinks(self):
        self.perl(r'''
my $dir = File::Temp::tempdir(CLEANUP=>1);
local $ENV{XDG_RUNTIME_DIR} = $dir;
my $marker = "$dir/labwc-session-closing";
*find_command = sub { die 'queried manager during logout' };
open my $fh, '>', $marker or die $!; close $fh;
die 'closing session accepted' if session_is_active();
unlink $marker or die $!;
symlink "$dir/absent", $marker or die $!;
die 'broken marker accepted' if session_is_active();
unlink $marker or die $!;
die 'open session rejected' if session_closing();
''')

    def test_dpms_uses_the_same_logged_bounded_mutation_path(self):
        self.perl(r'''
*find_command = sub { '/mock/wlopm' };
my @seen; *apply_output_transaction = sub { @seen = @_; 1 };
*run_quiet_command = sub { die 'unobserved DPMS request' };
die 'DPMS failed' unless run_optional('wlopm', '--off', '*');
die 'wrong DPMS request' unless join('|', @seen) eq '/mock/wlopm|--off|*';
''')

    def test_teardown_prevents_mutation_and_empty_transactions_are_read_only(self):
        self.perl(r'''
*run_command_capture_stderr = sub { die 'late/no-op mutation' };
*session_is_active = sub { 0 };
die 'teardown accepted' if apply_output_transaction('/mock', '--off');
*session_is_active = sub { 1 };
die 'empty transaction failed' unless apply_output_transaction('/mock');
''')

    def test_concurrent_processes_never_enter_the_refresh_section_together(self):
        self.perl(r'''
my $dir = File::Temp::tempdir(CLEANUP=>1); *session_state_dir = sub { $dir };
my @children;
for (1..4) {
  my $pid = fork(); defined $pid or die $!;
  if (!$pid) {
    with_refresh_lock(sub {
      sysopen(my $fh, "$dir/entered", O_WRONLY|O_CREAT|O_EXCL, 0600) or die 'overlapping output writer';
      sleep 0.04; close $fh; unlink "$dir/entered" or die $!;
    });
    POSIX::_exit(0);
  }
  push @children, $pid;
}
for (@children) { waitpid($_,0); die 'lock serialization failed' if $?; }
die 'stale lock section' if -e "$dir/entered";
''')


if __name__ == '__main__':
    unittest.main()
