"""Native-session output-authority and thumbnail-theme regressions.

The Perl harness executes production functions with external endpoints stubbed.
It does not start a compositor or claim live Wayland acceptance. Source-builder
and source-patcher tests were retired with those implementations on 2026-09-20.
"""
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
from output_native_fixture import bind_native_fixture
from theme_fixture import render_theme_defaults, render_theme_bytes, theme_values
from pathlib import Path
import subprocess
import tempfile
import unittest
import xml.etree.ElementTree as ET

ROOT = Path(__file__).resolve().parents[3]
FORKY = ROOT / 'd-i/forky'
TARGET = FORKY / 'hooks/target'


class OutputAuthorityTests(unittest.TestCase):
    def perl(self, script):
        production = bind_native_fixture(render_theme_defaults(payload_read_text(TARGET / 'usr/local/libexec/labwc-output-watch')))
        # Only skip the Moo-based CLI classes and the executable entry point.
        # The production main-package functions are not rewritten.
        main = production.split('package main;', 1)[1].split('unless (caller) {', 1)[0]
        text = ('use strict; use warnings;\npackage main;\n' + main
                + '\nsub test_defaults { %defaults = @_; }\n'
                + 'no warnings "redefine";\n' + script)
        with tempfile.TemporaryDirectory() as tmp:
            p = Path(tmp) / 'case.pl'
            p.write_text(text)
            result = subprocess.run(payload_installed_argv(['perl', '-I' + str(TARGET / 'usr/local/lib/common/perl5/site_perl/runtime'), str(p)]),
                                    capture_output=True, text=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr + result.stdout)


    def test_startup_watcher_owns_reconciliation_before_notifying_clients(self):
        watcher = render_theme_defaults(payload_read_text(
            TARGET / 'etc/skel-desktop/.config/systemd/user/labwc-output-watch.service'))
        autostart = render_theme_defaults(payload_read_text(TARGET / 'usr/local/libexec/labwc-autostart'))
        source = payload_read_text(TARGET / 'usr/local/libexec/labwc-output-watch')
        self.assertIn('Type=notify', watcher)
        self.assertIn('ExecStart=/usr/local/libexec/labwc-output-watch --session-watch', watcher)
        self.assertLess(source.index('wait_for_wayland_output(1, 1);'), source.index("run_quiet_command($notify, '--ready',"))
        self.assertNotIn('--refresh', autostart)
        for unit in ('waybar', 'crystal-dock', 'swaybg', 'swayidle'):
            text = payload_read_text(TARGET / f'etc/skel-desktop/.config/systemd/user/{unit}.service')
            self.assertRegex(text, r'(?m)^After=.*labwc-output-watch\.service')

    def test_missing_dock_recovery_does_not_restart_running_service(self):
        self.perl(r'''
*session_is_active = sub { 1 }; *find_command = sub { '/mock/systemctl' };
my $state = 'active'; *dock_active_state = sub { $state };
my @calls; *run_quiet_command = sub { push @calls, [@_]; 1 };
refresh_dock(1); die 'running dock restarted' if @calls;
$state = 'inactive'; refresh_dock(1);
die 'missing dock not recovered' unless @calls == 1 && grep($_ eq 'start', @{$calls[0]});
$state = 'activating'; refresh_dock(1);
die 'pending start replaced' unless @calls == 1;
''')

    def test_single_policy_batches_and_skips_noop(self):
        self.perl(r'''
*session_is_active = sub { 1 }; *find_command = sub { '/mock/wlr-randr' };
*capture_command = sub { "snapshot\n" }; *load_saved_topology = sub { "snapshot\n" };
*save_topology = sub {}; *topology_changed = sub { 0 }; *usleep = sub {};
*connected_outputs = sub { qw(eDP-1 DP-1 HDMI-A-1) };
*topology_restart_delay_us = sub { 300000 }; *scale_for_output = sub { 1 };
my @plans = map { +{ name => $_, mode => '1920x1080@60.000Hz', position => '0,0' } } qw(eDP-1 DP-1);
*selection_plan = sub { (\@plans, ['HDMI-A-1']) };
my $current = 0;
*parse_output_topology = sub { map { +{ name => $_, enabled => $current && $_ eq 'HDMI-A-1' ? 'no' : 'yes' } } qw(eDP-1 DP-1 HDMI-A-1) };
*output_plan_is_current = sub { $current };
my $stops = 0; *prepare_dock_for_output_change = sub { $stops++; 1 };
my @calls; *apply_output_transaction = sub { push @calls, [@_]; 1 };
test_defaults(); refresh_outputs(q{});
die 'single policy split the topology' unless @calls == 1 && $stops == 1;
my @expected = ('/mock/wlr-randr');
for (qw(eDP-1 DP-1)) { push @expected, '--output', $_, '--on', '--mode', '1920x1080@60.000Hz', '--scale', 1, '--pos', '0,0'; }
push @expected, '--output', 'HDMI-A-1', '--off';
die 'wrong output transaction' unless join("\0", @{$calls[0]}) eq join("\0", @expected);
@calls = (); $current = 1; refresh_outputs(q{});
die 'no-op caused modeset or dock restart' if @calls || $stops != 1;
''')

    def test_idle_noop_and_multihead_transaction(self):
        self.perl(r'''
my @outputs = map { { name => $_, enabled => 'yes', mode => '1920x1080@60.000Hz', scale => 1,
  transform => 'normal', position => '0,0', logical_size => '1920x1080' } } qw(eDP-1 DP-1);
*capture_command = sub { 'snapshot' }; *parse_output_topology = sub { @outputs };
my @transactions; *apply_output_transaction = sub { push @transactions, [@_]; 1 };
die 'noop failed' unless apply_idle_topology('/mock', \@outputs);
die 'noop issued modeset' if @transactions;
my @changed = map { +{ %$_, position => '1920,0' } } @outputs;
die 'batch failed' unless apply_idle_topology('/mock', \@changed);
die 'not one transaction' unless @transactions == 1;
my @args = @{$transactions[0]}; die 'lost head' unless grep($_ eq 'eDP-1', @args) && grep($_ eq 'DP-1', @args);
@transactions=(); $changed[1]->{name}='missing';
die 'missing head accepted' if apply_idle_topology('/mock', \@changed);
die 'partial transaction' if @transactions;
''')




    def test_rejected_transaction_is_not_replayed(self):
        self.perl(r'''
*session_is_active = sub { 1 }; my $count=0;
*run_command_capture_stderr = sub { $count++; (0, "busy\nunsafe\e") };
my $warning=q{}; local $SIG{__WARN__}=sub { $warning .= $_[0] };
die 'failure lost' if apply_output_transaction('/mock', '--output', 'eDP-1', '--on');
die 'stale transaction replayed' unless $count==1;
die 'diagnostic suppressed' unless $warning =~ /busy unsafe/;
die 'unsafe control retained' if $warning =~ /\e/;
''')



class ThemeTests(unittest.TestCase):
    def test_native_thumbnail_emerald_uses_alpha_not_global_opacity(self):
        theme = render_theme_defaults(payload_read_text(TARGET / 'etc/skel-desktop/.config/labwc/themerc-override'))
        prefix = 'osd.window-switcher.style-thumbnail.item.active.'
        self.assertIn(prefix + 'bg.color: #50C87826', theme)
        self.assertIn(prefix + 'border.color: #50C878', theme)
        rc = ET.fromstring(render_theme_defaults(payload_read_text(TARGET / 'etc/skel-desktop/.config/labwc/rc.xml.tmpl')))
        action = rc.find(".//keybind[@key='F13']/action")
        self.assertEqual(action.get('name'), 'NextWindow')
        self.assertIsNone(action.get('menu'))


if __name__ == '__main__':
    unittest.main()
