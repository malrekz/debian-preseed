"""Notification placement/click/size regression tests, without live host changes."""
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
from theme_fixture import render_theme_defaults, render_theme_bytes, theme_values

import contextlib
import configparser
import ctypes.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest
from unittest import mock
import xml.etree.ElementTree as ET
from fixture_render import render_scalar_fixture, rendered_path_text
from health_fixture import load_health, fixture_states

from test_native_tomat_20260920 import FORKY, SKEL, bars, load


def rendered_profile_styles(output_class='external'):
    from waybar_fixture import profiles, style
    return {p.stem: style(p, output_class) for p in profiles()}


class NotificationsFollowupTests(unittest.TestCase):
    def test_mako_enforces_urgency_timeouts_without_application_overrides(self):
        policy = configparser.ConfigParser(interpolation=None)
        policy.read_string('[global]\n' + payload_read_text(SKEL / 'mako/config'))
        self.assertEqual(policy.get('global', 'ignore-timeout'), '1')
        self.assertEqual(policy.get('global', 'default-timeout'), '5000')
        for urgency, timeout in (('low', '5000'), ('normal', '10000'), ('critical', '15000')):
            self.assertEqual(policy.get('urgency=' + urgency, 'default-timeout'), timeout)
        for section in policy.sections():
            if section != 'global':
                self.assertFalse(policy.has_option(section, 'ignore-timeout'), section)
                if not section.startswith('urgency='):
                    self.assertFalse(policy.has_option(section, 'default-timeout'), section)

    def test_both_real_bar_layouts_end_with_controls_notifications_lock_power(self):
        configurations = bars()
        self.assertEqual(len(configurations), 2)
        for bar in configurations:
            with self.subTest(bar=bar['name']):
                controls = 'group/quick-controls'
                right = bar['modules-right']
                self.assertEqual(right[-4:], [controls, 'custom/notifications', 'custom/lock', 'custom/power'])
                self.assertEqual(right.count('custom/notifications'), 1)
                self.assertEqual(right[right.index(controls) - 2], 'memory')
                self.assertEqual(right[right.index(controls) - 1], 'tray')
                self.assertNotIn('custom/notifications', bar[controls]['modules'])

    def test_forky_waybar_enables_sni_tray_by_default(self):
        for bar in bars():
            self.assertIn('tray', bar['modules-left'] + bar['modules-right'])

    def test_every_host_profile_declares_the_same_enabled_tray_policy(self):
        from waybar_fixture import profiles
        host_profiles = profiles()
        self.assertEqual(len(host_profiles), 15)
        for profile in host_profiles:
            values = dict(line.split('=', 1) for line in profile.read_text().splitlines())
            self.assertEqual(shlex.split(values['LABWC_WAYBAR_TRAY_ENABLE']), ['true'], profile.name)

    def test_json_bell_is_outside_the_drawer_on_every_output_profile(self):
        from waybar_fixture import profiles, rendered_assets
        host_profiles = profiles()
        self.assertEqual(len(host_profiles), 15)
        for profile in host_profiles:
            configurations = json.loads(rendered_assets(profile)['config'])
            self.assertEqual([bar['name'] for bar in configurations], ['internal', 'external'])
            for bar in configurations:
                with self.subTest(profile=profile.name, output=bar['name']):
                    self.assertEqual(bar['modules-right'].count('custom/notifications'), 1)
                    self.assertNotIn('custom/notifications', bar['group/quick-controls']['modules'])
                    self.assertEqual(bar['modules-right'][-3:],
                                     ['custom/notifications', 'custom/lock', 'custom/power'])
                    entry = bar['custom/notifications']
                    self.assertEqual(entry['format'], '{}')
                    self.assertEqual(entry['return-type'], 'json')
                    self.assertTrue(entry['escape'])
                    self.assertEqual(entry['exec'], '/usr/local/libexec/labwc-waybar-exec '
                                     '/usr/local/libexec/labwc-waybar-events notifications')
                    self.assertEqual(entry['restart-interval'], 120)
                    self.assertFalse(entry['exec-on-event'])
                    for key in ('exec-if', 'interval', 'signal', 'hide-empty-text'):
                        self.assertNotIn(key, entry)
                    self.assertTrue(entry['tooltip'])
                    self.assertNotIn('tooltip-format', entry)

    def test_left_click_opens_the_same_native_gtk_dropdown_on_all_profiles(self):
        from waybar_fixture import profiles, rendered_assets
        for profile in profiles():
            assets = rendered_assets(profile)
            menu = ET.fromstring(assets['gtk/notifications-menu.xml'])
            self.assertIsNotNone(menu.find('./object[@class="GtkMenu"][@id="menu"]'))
            actions = {item.get('id') for item in menu.iter('object')
                       if item.get('class') == 'GtkMenuItem' and item.get('id')}
            for bar in json.loads(assets['config']):
                with self.subTest(profile=profile.name, output=bar['name']):
                    entry = bar['custom/notifications']
                    self.assertEqual(entry['menu'], 'on-click')
                    self.assertNotIn('on-click', entry)
                    self.assertNotIn('on-click-release', entry)
                    self.assertNotIn('on-click', entry.get('actions', {}))
                    self.assertEqual(entry['menu-file'], '~/.config/waybar/gtk/notifications-menu.xml')
                    self.assertEqual(set(entry['menu-actions']), actions)

    def test_native_left_click_menu_has_no_competing_left_click_command(self):
        for bar in bars():
            entry = bar['custom/notifications']
            self.assertEqual(entry['menu'], 'on-click')
            self.assertNotIn('on-click', entry)
            self.assertNotIn('on-click-release', entry)
            self.assertTrue(entry['on-click-middle'].endswith(' -- /usr/local/libexec/labwc-notifications dnd'))
            self.assertTrue(entry['on-click-right'].endswith(' -- /usr/local/libexec/labwc-notifications dnd-dismiss'))
            self.assertEqual(entry['format'], '{}')
            self.assertTrue(entry['escape'])
            self.assertEqual(entry['return-type'], 'json')
            self.assertEqual(entry['menu-file'], '~/.config/waybar/gtk/notifications-menu.xml')
            self.assertEqual(set(entry['menu-actions']), {
                'notifications_dnd', 'notifications_clear', 'notifications_center',
                'notifications_dnd_on', 'notifications_dnd_off', 'notifications_restore', 'notifications_dismiss'})
            for action in entry['menu-actions'].values():
                for option in ('--user', '--service-type=exec', '--expand-environment=no',
                               '--property=Requisite=labwc-session.target',
                               '--property=PartOf=labwc-session.target',
                               '--property=ExitType=cgroup', '--property=KillMode=control-group'):
                    self.assertIn(option, action)

    def test_status_uses_bell_icons_and_describes_actual_mouse_bindings(self):
        helper = load('labwc-notifications')
        for modes, icon, state in (('default\n', '\U0001f514', 'normal'),
                                   ('default\ndo-not-disturb\n', '\U0001f515', 'dnd')):
            with self.subTest(state=state), mock.patch.object(helper, 'environment', return_value={}), \
                    mock.patch.object(helper, 'mako', return_value=modes) as mako:
                output = io.StringIO()
                with contextlib.redirect_stdout(output):
                    self.assertEqual(helper.main(['status']), 0)
                result = json.loads(output.getvalue())
                self.assertEqual(result['text'], icon)
                self.assertEqual(result['class'], state)
                self.assertIn('Left: menu | Middle: DND | Right: DND on + dismiss all', result['tooltip'])
                mako.assert_called_once_with(['mode'], {})

    def test_right_click_enables_dnd_before_dismissing_all_and_never_toggles(self):
        helper = load('labwc-notifications')
        with mock.patch.object(helper, 'environment', return_value={}), \
                mock.patch.object(helper, 'dnd_store', return_value=contextlib.nullcontext(11)), \
                mock.patch.object(helper, 'read_expiry', return_value=None), \
                mock.patch.object(helper, 'write_expiry'), \
                mock.patch.object(helper, 'mako', return_value='') as mako:
            for _ in range(2):
                self.assertEqual(helper.main(['dnd-dismiss']), 0)
            self.assertEqual(mako.call_args_list, [
                mock.call(['mode', '-a', 'do-not-disturb'], {}),
                mock.call(['dismiss', '--all'], {}),
            ] * 2)

    def test_right_click_propagates_each_failure_without_retry_or_unmuting(self):
        helper = load('labwc-notifications')
        expected = [mock.call(['mode', '-a', 'do-not-disturb'], {}),
                    mock.call(['dismiss', '--all'], {})]
        for failure_index in (0, 1):
            error = helper.Error('fixture request failed')
            with self.subTest(failure_index=failure_index), \
                    mock.patch.object(helper, 'environment', return_value={}), \
                    mock.patch.object(helper, 'dnd_store', return_value=contextlib.nullcontext(11)), \
                    mock.patch.object(helper, 'read_expiry', return_value=None), \
                    mock.patch.object(helper, 'write_expiry'), \
                    mock.patch.object(helper, 'mako', side_effect=[''] * failure_index + [error]) as mako:
                with self.assertRaises(helper.OutcomeUnknown) as raised:
                    helper.main(['dnd-dismiss'])
                self.assertIs(raised.exception.__cause__, error)
                self.assertEqual(mako.call_args_list, expected[:failure_index + 1])

    def test_every_desktop_profile_css_resolves_session_geometry(self):
        styles = rendered_profile_styles()
        self.assertEqual(len(styles), 10)
        for name, css in styles.items():
            with self.subTest(profile=name):
                self.assertNotIn('__INSTALLER_', css)
                for module in ('notifications', 'lock', 'power'):
                    self.assertIn('#custom-' + module + ' {', css)
                    self.assertIn('#custom-' + module + ' {', css)
                self.assertIn('#custom-notifications:hover {\n  background: ' +
                              theme_values()['WAYBAR_BUTTON_NOTIFICATIONS_HOVER_BACKGROUND_COLOR'] + ';', css)

    def test_native_gtk_sizes_fonts_and_gold_hover_for_all_profiles(self):
        if not shutil.which('xvfb-run') or not ctypes.util.find_library('gtk-3'):
            self.skipTest('native GTK3 / Xvfb unavailable')
        with tempfile.TemporaryDirectory() as work:
            paths = []
            for name, css in rendered_profile_styles().items():
                path = Path(work) / (name + '.css')
                path.write_text(css)
                paths.append(str(path))
            # This probes GTK labels with Waybar's CSS names/classes; it does not
            # claim Wayland compositor or input-event integration acceptance.
            result = subprocess.run(
                payload_installed_argv(['xvfb-run', '-a', '/usr/bin/python3', '-I', '-B',
                 str(FORKY / 'tests/fixtures/waybar-session-buttons-gtk.py'), *paths]),
                env={**os.environ, 'GDK_BACKEND': 'x11', 'NO_AT_BRIDGE': '1'},
                text=True, capture_output=True, timeout=45)
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            report = json.loads(result.stdout)
            self.assertEqual(report['gtk_cases'], 15 * 2 * 2 * 2)
            self.assertEqual(len(report['records']), report['gtk_cases'])
            for record in report['records']:
                if record['hover']:
                    self.assertEqual(record['hover_rgb'], [236, 184, 96])


class TimedDndFixtures(unittest.TestCase):
    """Unexecuted: private runtime state, no real service or Mako operations."""

    def setUp(self):
        temporary = tempfile.TemporaryDirectory(prefix='timed-dnd-')
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.env = {'XDG_RUNTIME_DIR': str(self.root)}
        self.helper = load('labwc-notifications')
        for operation in ('run', 'Popen'):
            patcher = mock.patch.object(self.helper.subprocess, operation,
                side_effect=AssertionError('fixture attempted external execution'))
            patcher.start()
            self.addCleanup(patcher.stop)
        patcher = mock.patch.object(self.helper, 'mako', return_value='')
        self.mako = patcher.start()
        self.addCleanup(patcher.stop)
        patcher = mock.patch.object(self.helper, 'start_expiry')
        self.start = patcher.start()
        self.addCleanup(patcher.stop)

    def record(self):
        with self.helper.dnd_store(self.env) as directory:
            return self.helper.read_expiry(directory)

    def test_newer_request_and_manual_actions_invalidate_old_expiry(self):
        helper = self.helper
        helper.control('dnd-15m', self.env)
        old = self.record()['token']
        helper.control('dnd-4h', self.env)
        new = self.record()['token']
        self.assertNotEqual(old, new)
        self.mako.reset_mock()
        self.assertIsNone(helper.expire_once(self.env, old))
        self.mako.assert_not_called()
        self.assertGreater(helper.expire_once(self.env, new), 0)
        for action in ('dnd', 'dnd-on', 'dnd-off', 'dnd-dismiss'):
            with self.subTest(action=action):
                helper.control('dnd-1h', self.env)
                token = self.record()['token']
                helper.control(action, self.env)
                self.mako.reset_mock()
                self.assertIsNone(helper.expire_once(self.env, token))
                self.mako.assert_not_called()

    def test_failed_start_and_busy_writer_preserve_exact_previous_bytes(self):
        helper = self.helper
        helper.control('dnd-15m', self.env)
        record = self.root / 'labwc-notifications/expiry.json'
        before = record.read_bytes()
        self.mako.reset_mock()
        self.start.side_effect = helper.Error('fixture start failed')
        with self.assertRaises(helper.Error):
            helper.control('dnd-4h', self.env)
        self.assertEqual(record.read_bytes(), before)
        self.mako.assert_not_called()
        with helper.dnd_store(self.env), self.assertRaises(helper.Busy):
            helper.control('dnd-off', self.env)
        self.assertEqual(record.read_bytes(), before)
        self.mako.assert_not_called()

    def test_expiry_failure_retains_evidence_without_automatic_retry(self):
        helper = self.helper
        helper.control('dnd-15m', self.env)
        with helper.dnd_store(self.env) as directory:
            record = helper.read_expiry(directory)
            record['deadline'] = 0
            helper.write_expiry(directory, record)
        path = self.root / 'labwc-notifications/expiry.json'
        before = path.read_bytes()
        self.mako.reset_mock()
        self.mako.side_effect = helper.Error('fixture Mako timeout')
        with self.assertRaises(helper.OutcomeUnknown):
            helper.expire(self.env, record['token'])
        self.assertEqual(path.read_bytes(), before)
        self.mako.assert_called_once_with(['mode', '-r', helper.DND_MODE], self.env)

    def test_invalid_or_replaced_state_is_rejected_before_any_control(self):
        helper = self.helper
        with helper.dnd_store(self.env):
            pass
        record = self.root / 'labwc-notifications/expiry.json'
        for content in ('[]', '{"schema":1,"token":[],"deadline":0}',
                        '{"schema":1,"token":"' + 'a' * 32 + '","deadline":NaN}'):
            record.write_text(content)
            record.chmod(0o600)
            with self.assertRaises(helper.Error):
                helper.control('dnd-on', self.env)
        record.unlink()
        other = self.root / 'unchanged'
        other.write_text('owned fixture data')
        record.symlink_to(other)
        with self.assertRaises(OSError):
            helper.control('dnd-on', self.env)
        self.assertEqual(other.read_text(), 'owned fixture data')
        self.mako.assert_not_called()
        self.start.assert_not_called()

    def test_worker_start_has_session_cgroup_and_total_lifetime_limits(self):
        helper = self.helper
        # Use the real function with only the process boundary replaced.
        with mock.patch.object(helper.subprocess, 'run',
                               return_value=subprocess.CompletedProcess([], 0)) as run:
            # The source loader gives a fresh function without calling main.
            fresh = load('labwc-notifications')
            fresh.start_expiry(self.env, 'a' * 32, 900)
        command = run.call_args.args[0]
        for value in ('--service-type=exec', '--expand-environment=no',
                      '--property=PartOf=labwc-session.target',
                      '--property=Requisite=labwc-session.target',
                      '--property=ExitType=cgroup', '--property=KillMode=control-group',
                      '--property=RuntimeMaxSec=930'):
            self.assertIn(value, command)
        self.assertNotIn('--no-block', command)
        self.assertEqual(command[-3:], ['/usr/local/libexec/labwc-notifications', 'expire', 'a' * 32])
        self.assertEqual(run.call_args.kwargs['timeout'], 12)


class PerlNotificationArgumentTests(unittest.TestCase):
    """Capture arguments without loading managed modules or invoking senders."""

    def source(self, relative):
        role = 'common' if relative.startswith('apt-repo-local/') else 'desktop'
        source = FORKY / 'hooks/target/usr/local/lib' / role / 'perl5/site_perl' / relative
        return rendered_path_text(source.read_text())

    def function(self, source, name):
        match = re.search(r'^sub ' + re.escape(name) + r' \{.*?^\}', source, re.M | re.S)
        self.assertIsNotNone(match, name)
        return match[0]

    def perl(self, program, *arguments):
        with tempfile.TemporaryDirectory() as work:
            result = subprocess.run(['/usr/bin/perl', '-e', program, *arguments], cwd=work,
                                    env={'PATH': '/usr/bin:/bin', 'HOME': work, 'LC_ALL': 'C',
                                         'DBUS_SESSION_BUS_ADDRESS': 'fixture-only'},
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, '')
        return json.loads(result.stdout)

    def test_action_success_and_failure_keep_content_and_urgency(self):
        cases = (
            ('labwc-security-action/LabwcSecurityAction/Client.pm.tmpl', '_notify',
             'Security Maintenance', 'Security action'),
            ('labwc-network-scan-action/LabwcNetworkScanAction/Client.pm.tmpl', '_notify',
             'Network Scanning', 'Network scan'),
            ('labwc-adb/AndroidADB/Notification.pm.tmpl', 'notify_result',
             'Android Device', 'Android action'),
        )
        for relative, method, app_name, title in cases:
            with self.subTest(sender=relative):
                function = self.function(self.source(relative), method)
                program = '''use strict; use warnings; use JSON::PP qw(encode_json);
our @calls;
sub command { return $_[0]; }
sub config { return $_[0]; }
sub executable { return '/fixture/notify-send'; }
sub tool { return '/fixture/notify-send'; }
sub run { shift; push @calls, [@_]; return 0; }
sub run_quiet { shift; my $deadline = shift; die 'changed delivery deadline' unless $deadline == 10;
                push @calls, [@_]; return 0; }
''' + function + '''
my $self = bless {}, 'main';
my $method = $ARGV[0];
$self->$method(0, 'fixture-action');
$self->$method(17, 'fixture-action');
print encode_json(\\@calls);
'''
                calls = self.perl(program, method)
                self.assertEqual(len(calls), 2)
                for call, status in zip(calls, (0, 17)):
                    self.assertEqual(call[:5], ['/fixture/notify-send', '-a', app_name, '-u',
                                                'normal' if status == 0 else 'critical'])
                    self.assertEqual(call[5], '-i')
                    self.assertTrue(call[6])
                    self.assertEqual(call[7:9], ['-c', 'x-labwc.maintenance'])
                    self.assertEqual(call[9:], [title + (' completed' if status == 0 else ' failed'),
                        'The fixture-action action ' + ('completed successfully.' if status == 0
                                                       else 'failed with status 17.')])

    def test_software_statuses_delegate_expiry_and_preserve_command_deadline(self):
        source = self.source('apt-repo-local/APTRepoLocal/Servicing/Notifier.pm.tmpl')
        declarations = '\n'.join(re.findall(r'^my %(?:APP_LABEL|FAILURE_BODY) = \(.*?^\);',
                                            source, re.M | re.S))
        self.assertEqual(declarations.count('my %'), 2)
        program = '''use strict; use warnings; use JSON::PP qw(encode_json decode_json);
our @calls;
BEGIN { *CORE::GLOBAL::system = sub { push @main::calls, [@_]; return 0; }; }
''' + declarations + '\n' + self.function(source, '_notify') + '\n' + self.function(source, '_deliver') + '''
my $self = bless {}, 'main';
$self->_deliver(@$_) for @{decode_json($ARGV[0])};
print encode_json(\\@calls);
'''
        events = [
            ('checking', 'all', '-', '-'), ('downloading', 'bitwarden', '1', '2'),
            ('downloaded', 'bitwarden', '1', '2'), ('applying', 'bitwarden', '1', '2'),
            ('updated', 'bitwarden', '1', '2'), ('failed', 'bitwarden', 'install', '-'),
            ('download-complete', 'all', '2', '1'), ('apply-complete', 'all', '2', '1'),
            ('no-updates', 'all', '-', '-'), ('updated', 'tomat', '1', '2'),
        ]
        calls = self.perl(program, json.dumps(events))
        self.assertEqual(len(calls), len(events))
        summaries = ['Checking managed software updates', 'Downloading Bitwarden Desktop',
                     'Bitwarden Desktop download ready', 'Applying Bitwarden Desktop',
                     'Bitwarden Desktop updated', 'Bitwarden Desktop update failed',
                     'Managed software download complete', 'Managed software update complete',
                     'Managed software is current', 'Tomat updated']
        for call, event, summary in zip(calls, events, summaries):
            self.assertEqual(call[:8], ['/usr/bin/timeout', '--kill-after=1s', '3s', '/usr/bin/notify-send',
                                       '-a', 'Software Updater', '-u',
                                       'critical' if event[0] == 'failed' else 'normal'])
            self.assertEqual(call[8], '-i')
            self.assertTrue(call[9])
            self.assertEqual(call[10:14], ['-c', 'system.software-update', '--', summary])
            self.assertEqual(len(call), 15)
            self.assertTrue(call[14])


class NotificationExpiryQueueTests(unittest.TestCase):
    """Exercise the production wire format and relay only in private fixtures."""

    def test_security_reader_failure_survives_conditional_context(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            module = load_health(root)
            signals = root / 'signals'
            signals.mkdir(mode=0o700)
            (signals / 'auth.signal').write_text('fixture\n')
            health = module.Health({'HOME': str(root), 'ROOT_EVENT_OWNER_UID': str(os.getuid())})
            with fixture_states(module, health, {'security': root / 'state'}), \
                    module.trusted_directory(signals, os.getuid()) as directory, \
                    mock.patch.object(health.states['security'], 'read', side_effect=module.HealthError('unsafe')), \
                    mock.patch.object(health.states['security'], 'write') as write, \
                    mock.patch.object(health, 'notify') as notify, contextlib.redirect_stderr(io.StringIO()) as errors:
                self.assertFalse(health.check_security_signal(directory, '11111111-1111-1111-1111-111111111111',
                                 'auth', 'critical', 'icon', 'category', 'summary', 'fixture.log'))
                self.assertIn('reason=unsafe-security-state', errors.getvalue())
                notify.assert_not_called()
                write.assert_not_called()

    def test_one_failed_security_signal_does_not_hide_failure_or_skip_later_signals(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            boot = root / 'proc/sys/kernel/random/boot_id'
            boot.parent.mkdir(parents=True)
            boot.write_text('11111111-1111-1111-1111-111111111111\n')
            module = load_health(root, {'PATH_DIR_PROC': str(root / 'proc')})
            health = module.Health({'HOME': str(root), 'ROOT_EVENT_OWNER_UID': str(os.getuid()),
                                    'SECURITY_SIGNAL_DIR': str(root)})
            with mock.patch.object(health, 'check_security_signal',
                                   side_effect=[False, True, True, True, True]) as check:
                self.assertFalse(health.check_security_signals())
            self.assertEqual([call.args[2] for call in check.call_args_list],
                             ['auth', 'usb', 'storage', 'apparmor', 'firewall'])

    def test_health_cycle_stops_after_transport_failure(self):
        with tempfile.TemporaryDirectory() as temporary:
            module = load_health(Path(temporary))
            health = module.Health({'HOME': temporary})

            def delivery_failed(*args):
                health.transport_failed = True
                return False

            with mock.patch.object(health, 'check_queue', side_effect=delivery_failed) as queue, \
                    mock.patch.object(health, 'check_security_signals') as security, \
                    mock.patch.object(health, 'check_failed_services') as services:
                self.assertEqual(health.run_checks(), 1)
            queue.assert_called_once()
            security.assert_not_called()
            services.assert_not_called()

    def test_queue_fields_use_ascii_byte_bounds_and_no_external_commands(self):
        source = (FORKY / 'hooks/target/usr/local/sbin/desktop/labwc-notify.tmpl').read_text()
        functions = source[source.index('printable_field() {'):source.index('validate_queue() {')]
        for forbidden in ('/bin/wc', '/bin/tr', '/bin/grep', '$('):
            self.assertNotIn(forbidden, functions)
        cases = (
            ('printable_field', ['Printable ASCII! ~', '160', 'yes'], 0),
            ('printable_field', ['', '512', 'no'], 0),
            ('printable_field', ['', '160', 'yes'], 1),
            ('printable_field', ['a' * 161, '160', 'yes'], 1),
            ('printable_field', ['a' * 160, '160', 'yes'], 0),
            ('printable_field', ['a|b', '160', 'yes'], 1),
            ('printable_field', ['a\nb', '160', 'yes'], 1),
            ('printable_field', ['a\rb', '160', 'yes'], 1),
            ('printable_field', ['a\tb', '160', 'yes'], 1),
            ('printable_field', ['café', '160', 'yes'], 1),
            ('validate_app_name', ['Fixture App-1.0_test'], 0),
            ('validate_app_name', [' App'], 1),
            ('validate_app_name', ['App!'], 1),
            ('validate_token', ['system.health-1_test', '96'], 0),
            ('validate_token', ['.system', '96'], 1),
            ('validate_token', ['system health', '96'], 1),
        )
        with tempfile.TemporaryDirectory() as work:
            for method, args, expected in cases:
                with self.subTest(method=method, args=args):
                    result = subprocess.run(['/bin/sh', '-c', functions + '\n"$@"',
                        'fixture', method, *args], env={'PATH': '/nonexistent',
                        'HOME': work, 'LC_ALL': 'C'}, cwd=work, capture_output=True, timeout=3)
                    self.assertEqual(result.returncode, expected, result.stderr)

    def test_queue_writer_serializes_content_without_expiry(self):
        source = (FORKY / 'hooks/target/usr/local/sbin/desktop/labwc-notify.tmpl').read_text()
        writer = re.search(r"^printf '%s\|.*? >\"\$EVENT_TMP\"", source, re.M | re.S)[0]
        fields = dict(app_name='Fixture App', urgency='critical', icon='dialog-error',
                      category='device.error', summary='Fixture summary', body='Fixture body')
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'event'
            script = 'EVENT_TMP=$1\n' + '\n'.join(key + '=' + shlex.quote(value)
                                                  for key, value in fields.items()) + '\n' + writer
            result = subprocess.run(['/bin/sh', '-eu', '-c', script, 'queue-writer', str(path)],
                                    env={'PATH': '/usr/bin:/bin', 'HOME': work, 'LC_ALL': 'C.UTF-8'},
                                    stdin=subprocess.DEVNULL, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(path.read_text(), '|'.join(fields.values()) + '\n')

    def relay(self, record, *, failure=False):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            module = load_health(root)
            events, seen = root / 'events', root / 'seen'
            events.mkdir(mode=0o700)
            name = '0000000001-0000000001-0001.event'
            (events / name).write_text(record + '\n')
            (events / name).chmod(0o600)
            health = module.Health({'HOME': work, 'SYSTEM_EVENT_DIR': str(events),
                                    'SYSTEM_EVENT_OWNER_UID': str(os.getuid())})
            with fixture_states(module, health, {'system': seen}), \
                    mock.patch.object(health, 'notify', return_value=not failure) as notify:
                self.assertEqual(health.check_queue('system', 1024, module.parse_system), not failure)
            return (list(notify.call_args.args) if notify.called else [], (seen / (name + '.seen')).exists())

    def test_only_canonical_six_field_records_deliver(self):
        prefix = 'Fixture App|critical|dialog-error|device.error|'
        arguments, acknowledged = self.relay(prefix + 'Fixture summary|Fixture body')
        self.assertEqual(arguments, ['-a', 'Fixture App', '-u', 'critical', '-i', 'dialog-error',
                                     '-c', 'device.error', '--', 'Fixture summary', 'Fixture body'])
        self.assertTrue(acknowledged)

    def test_retired_expiry_and_extra_delimiters_are_not_delivered(self):
        prefix = 'Fixture App|critical|dialog-error|device.error|'
        for tail in ('0|Summary|Body', '12000|Summary|Body', '600000|Summary|Body',
                     'bad|Summary|Body', 'Summary|Body|extra', '|Body'):
            with self.subTest(tail=tail):
                self.assertEqual(self.relay(prefix + tail), ([], False))

    def test_failed_relay_retains_pending_record_without_acknowledging(self):
        arguments, acknowledged = self.relay(
            'Fixture App|critical|dialog-error|device.error|Summary|Body', failure=True)
        self.assertTrue(arguments)
        self.assertFalse(acknowledged)

    def test_health_deduplication_keeps_summary_and_body_after_removing_expiry(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            module = load_health(root)
            health = module.Health({'HOME': work})
            with fixture_states(module, health, {'base': root / 'state'}), \
                    mock.patch.object(health, 'notify', return_value=True) as notify:
                for _ in range(2):
                    self.assertTrue(health.send_notification('fixture', 'critical', 'dialog-error', 'device.error',
                                                            'Fixture summary', 'Fixture body'))
                notify.assert_called_once_with('-a', 'Desktop Health', '-u', 'critical', '-i', 'dialog-error',
                                               '-c', 'device.error', '--', 'Fixture summary', 'Fixture body')
            self.assertEqual((root / 'state/fixture.state').read_text().splitlines(), [
                'critical', 'dialog-error', 'device.error', 'Fixture summary', 'Fixture body'])

    def test_private_state_rejects_symlink_and_fifo_without_touching_target(self):
        with tempfile.TemporaryDirectory() as work:
            root = Path(work)
            module = load_health(root)
            health = module.Health({'HOME': work})
            victim = root / 'victim'
            victim.write_text('unchanged')
            with fixture_states(module, health, {'base': root / 'state'}):
                state = health.states['base']
                path = root / 'state/fixture.state'
                path.symlink_to(victim)
                with self.assertRaises(OSError):
                    state.write('fixture.state', 'changed')
                path.unlink()
                os.mkfifo(path, 0o600)
                with self.assertRaises(module.HealthError):
                    state.read('fixture.state')
            self.assertEqual(victim.read_text(), 'unchanged')


if __name__ == '__main__':
    unittest.main()
