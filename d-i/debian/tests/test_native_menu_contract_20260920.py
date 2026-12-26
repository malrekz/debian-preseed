"""Native menu dispatch, hostile data, cancellation and installer wiring.

All backends are fixtures; no real power, audio, calendar, or user-manager
operation is run. Actual GTK Builder tests live in test_native_tomat_20260920.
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

from payload_fixture import installed_argv as payload_installed_argv, source_exists as payload_source_exists, source_is_file as payload_source_is_file, source_path as payload_source_path
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text

import contextlib
import ctypes.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import shutil
import stat
import subprocess
import sys
import tempfile
import threading
import time
from types import SimpleNamespace
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

from test_native_tomat_20260920 import FORKY, TARGET, SKEL, LIBEXEC, bars, load

CALENDAR = {'calendar_open': ['/usr/local/bin/labwc-calendar'],
            'calendar_agenda': ['/usr/local/bin/labwc-agenda']}
CALENDAR.update({key: ['/usr/local/libexec/labwc-calendar-actions', action]
                for key, action in {'calendar_new_event': 'event-create', 'calendar_edit_event': 'event-manage',
                    'calendar_tasks': 'tasks-pending', 'calendar_all_tasks': 'tasks-all', 'calendar_new_task': 'task-create',
                    'calendar_edit_task': 'task-edit', 'calendar_show_task': 'task-details',
                    'calendar_done_task': 'task-complete', 'calendar_delete_task': 'task-delete'}.items()})

MODULES = (('custom/tomat', 'tomat', 'on-click'),
           ('pulseaudio', 'audio', 'on-click'),
           ('custom/notifications', 'notifications', 'on-click'),
            ('custom/power', 'power', 'on-click'),
            ('custom/wayscriber', 'wayscriber', 'on-click'),
           ('clock', 'calendar', 'on-click'),
           ('backlight', 'brightness', 'on-click'))
POPUP_MODULES = MODULES

RELEASE_BINDINGS = (
    ('custom/launcher', 'on-click-release', 'on-click'),
    ('custom/wayscriber', 'on-click-right-release', 'on-click-right'),
    ('network', 'on-click-right-release', 'on-click-right'),
    ('bluetooth', 'on-click-right-release', 'on-click-right'),
    ('custom/screenshot', 'on-click-release', 'on-click'),
    ('custom/screenshot', 'on-click-right-release', 'on-click-right'),
)


class MenuContractTests(unittest.TestCase):
    def test_installer_validates_dispatch_and_status_without_running_backend(self):
        import runpy
        validator = runpy.run_path(str(FORKY / 'scripts/desktop/waybar-menus.py'))
        runner = Path('/usr/local/libexec/labwc-waybar-run')
        dispatcher = load('labwc-waybar-run')
        system_menu = load('labwc-system-menu-action')
        from fixture_render import rendered_path_text
        build = runpy.run_path(str(FORKY / 'scripts/native/build-waybar-run.py'))
        status = build['load_status_contract'](rendered_path_text(
            (FORKY / 'scripts/native/waybar-status-contract.json').read_text()))
        validate = validator['validate_callbacks']
        for bar in bars():
            for name, value in bar.items():
                if isinstance(value, dict):
                    validate(runner, dispatcher, system_menu, status, value, name)
                    for action in value.get('menu-actions', {}).values():
                        argv = shlex.split(action)
                        self.assertEqual(argv.pop(0), str(runner))
                        validator['validate_dispatch'](runner, dispatcher, system_menu, argv)
        for callback in (
                {'on-click': str(runner) + ' -- /usr/local/libexec/labwc-system-menu-action typo_action'},
                {'actions': {'on-click': str(runner) + ' -- labwc-power-settings arbitrary'}},
                {'exec': '/usr/local/libexec/labwc-waybar-exec /bin/sh -c true'},
                {'exec': '/usr/local/libexec/labwc-waybar-exec --direct /usr/bin/wpctl set-volume @DEFAULT_AUDIO_SINK@ 1%-'},
                {'on-click': '/usr/local/libexec/labwc-waybar-exec labwc-keyboard-layout status'},
                {'on-click': str(runner) + ' -- labwc-power-settings lock; true'},
                {'on-click': '/bin/sh -c true'}):
            with self.subTest(callback=callback), self.assertRaises(ValueError):
                validate(runner, dispatcher, system_menu, status, callback)

    def test_audio_scroll_is_one_percentage_point(self):
        for bar in bars():
            audio = bar['pulseaudio']
            self.assertEqual(audio['scroll-step'], 1)
            self.assertEqual(shlex.split(audio['on-scroll-up'])[-3:], ['1%+', '--limit', '1.2'])
            self.assertEqual(shlex.split(audio['on-scroll-down'])[-1], '1%-')
            self.assertEqual(audio['max-volume'], 120)

    def test_release_binding_matrix_preserves_native_controls(self):
        for bar in bars():
            self.assertEqual(bar['backlight']['menu'], 'on-click')
            self.assertNotIn('on-click', bar['backlight'])
            self.assertNotIn('on-click-release', bar['backlight'])
            for module in ('custom/battery', 'clock'):
                self.assertEqual(bar[module]['menu'], 'on-click')
                self.assertNotIn('on-click', bar[module])
                self.assertNotIn('on-click-release', bar[module])
            for module, release, press in RELEASE_BINDINGS:
                self.assertIn(release, bar[module])
                self.assertNotIn(press, bar[module])
            self.assertNotIn('on-click', bar['custom/keyboard'])
            self.assertIn('on-click-release', bar['custom/keyboard'])
            self.assertEqual(bar['ext/workspaces']['on-click'], 'activate')
            taskbar = bar.get('wlr/taskbar')
            if taskbar:
                self.assertEqual(taskbar['on-click'], 'minimize-raise')
                self.assertEqual(taskbar['on-click-right'], 'minimize-raise')
                self.assertEqual(taskbar['on-click-middle'], 'close')

    def test_all_native_menu_actions_are_nonblocking_and_session_owned(self):
        count = 0
        for bar in bars():
            for module, name, event in MODULES:
                entry = bar[module]
                self.assertNotIn(event, entry)
                self.assertEqual(entry['menu'], event)
                self.assertNotIn(event + '-release', entry)
                self.assertNotIn(event, entry.get('actions', {}))
                tree = ET.parse(payload_source_path(SKEL / 'waybar' / 'gtk' / (name + '-menu.xml')))
                roots = tree.findall('./object[@class="GtkMenu"][@id="menu"]')
                self.assertEqual(len(roots), 1)
                ids = [node.get('id') for node in tree.iter('object') if node.get('id')]
                self.assertEqual(len(ids), len(set(ids)))
                leaves = [node for node in tree.iter('object')
                          if node.get('class') == 'GtkMenuItem'
                          and node.find('./child[@type="submenu"]') is None]
                self.assertTrue(all(node.get('id') for node in leaves))
                self.assertEqual({node.get('id') for node in leaves}, set(entry['menu-actions']))
                for action in entry['menu-actions'].values():
                    argv = shlex.split(action)
                    self.assertEqual(argv[0], '/usr/local/libexec/labwc-waybar-run')
                    boundary = argv.index('--')
                    self.assertEqual(argv[:boundary], ['/usr/local/libexec/labwc-waybar-run'])
                    self.assertGreater(len(argv[boundary + 1:]), 0)
                    count += 1
        self.assertGreater(count, 0)

    def test_calendar_mapping_and_secondary_clicks(self):
        for bar in bars():
            entry = bar['clock']
            self.assertEqual(entry['menu-file'], '~/.config/waybar/gtk/calendar-menu.xml')
            self.assertEqual(set(entry['menu-actions']), set(CALENDAR))
            for key, action in CALENDAR.items():
                argv = shlex.split(entry['menu-actions'][key])
                self.assertEqual(argv[0], '/usr/local/libexec/labwc-waybar-run')
                self.assertEqual(argv[argv.index('--') + 1:], action)
            self.assertEqual(shlex.split(entry['on-click-right-release']),
                             ['/usr/local/libexec/labwc-waybar-exec', '--direct',
                              '/usr/local/libexec/labwc-calendar-popup-control', 'open'])
            self.assertNotIn('on-click-right', entry)
            self.assertNotIn('on-click-middle', entry)
            self.assertNotIn('on-click-middle-release', entry)
            self.assertFalse(entry.get('actions'))
            self.assertNotIn('format-alt', entry)
            self.assertNotIn('format-alt-click', entry)
            self.assertNotIn('tooltip-format', entry)
            self.assertIs(entry['tooltip'], False)
            self.assertNotIn('labwc-calendar menu', json.dumps(entry))

    def test_secondary_clicks_preserve_previous_primary_actions(self):
        for bar in bars():
            tomat = shlex.split(bar['custom/tomat']['on-click-right'])
            self.assertEqual(tomat[0], '/usr/local/libexec/labwc-waybar-run')
            self.assertEqual(tomat[tomat.index('--') + 1:], ['/usr/local/libexec/labwc-tomat', 'toggle'])
            audio = shlex.split(bar['pulseaudio']['on-click-right'])
            self.assertEqual(audio[0], '/usr/local/libexec/labwc-waybar-run')
            self.assertEqual(audio[audio.index('--') + 1:], ['pavucontrol'])

    def test_labwc_atomic_scanout_avoids_experimental_tearing_and_vrr(self):
        tree = ET.fromstring(payload_read_text(SKEL / 'labwc/rc.xml'))
        self.assertEqual(tree.findtext('./core/adaptiveSync'), 'no')
        self.assertEqual(tree.findtext('./core/allowTearing'), 'no')
        self.assertEqual(tree.findtext('./core/autoEnableOutputs'), 'yes')
        self.assertEqual(tree.findtext('./core/decoration'), 'server')

    def test_touchpad_keeps_a_physical_right_button_and_two_finger_right_tap(self):
        tree = ET.fromstring(payload_read_text(SKEL / 'labwc/rc.xml'))
        devices = tree.findall('./libinput/device[@category="touchpad"]')
        self.assertEqual(len(devices), 1)
        self.assertEqual(devices[0].findtext('clickMethod'), 'buttonAreas')
        self.assertEqual(devices[0].findtext('tapButtonMap'), 'lrm')

    def test_notification_mapping_is_the_controller_allowlist(self):
        helper = load('labwc-notifications')
        for bar in bars():
            actual = set()
            for command in bar['custom/notifications']['menu-actions'].values():
                argv = shlex.split(command)
                target = argv[argv.index('--') + 1:]
                self.assertEqual(target[0], '/usr/local/libexec/labwc-notifications')
                self.assertEqual(len(target), 2)
                actual.add(target[1])
            self.assertEqual(actual, set(helper.ACTIONS) | {'center'})

    def test_all_seven_menu_assets_are_explicitly_staged(self):
        source = payload_read_text(FORKY / 'scripts/desktop/components.sh')
        start = source.index('desktop_stage_waybar_native_menus() {')
        function = source[start:source.index('\n}\n', start) + 3]
        with tempfile.TemporaryDirectory() as work:
            script = ('desktop_render_waybar_asset() { printf "etc/skel-desktop/.config/waybar/gtk/%s\\t/etc/skel-desktop/.config/waybar/gtk/%s\\t0644\\n" "$1" "$1"; }\n'
                      'desktop_stage_role_asset() { printf "%s\\t%s\\t%s\\n" "$1" "$2" "$3"; }\n'
                      'desktop_whisper_class_selected() { return 1; }\n'
                      'run_in_target() { :; }\n' + function + '\ndesktop_stage_waybar_native_menus\n')
            result = subprocess.run(payload_installed_argv(['/bin/sh', '-eu', '-c', script]), text=True,
                                    capture_output=True, timeout=5, cwd=work, check=True)
        staged = [line.split('\t') for line in result.stdout.splitlines()]
        for _, name, _ in POPUP_MODULES:
            path = f'etc/skel-desktop/.config/waybar/gtk/{name}-menu.xml'
            self.assertIn([path, '/' + path, '0644'], staged)
            self.assertTrue(payload_source_is_file(TARGET / path))

    def test_wayscriber_left_menu_keeps_right_click_toggle_and_light_passthrough(self):
        for bar in bars():
            entry = bar['custom/wayscriber']
            self.assertEqual(entry['menu'], 'on-click')
            self.assertNotIn('on-click-release', entry)
            self.assertEqual(shlex.split(entry['on-click-right-release']),
                             ['/usr/local/libexec/labwc-waybar-run', '--',
                              '/usr/local/bin/labwc-wayscriber-toggle'])
            self.assertEqual(entry['menu-actions']['wayscriber_read_only'],
                             '/usr/local/libexec/labwc-waybar-run -- /usr/bin/wayscriber --light-toggle')
            self.assertEqual(entry['menu-file'], '~/.config/waybar/gtk/wayscriber-menu.xml')
        # Every GTK dropdown submenu across all Waybar menus must carry the purple 'submenu' CSS class.
        gtk_dir = TARGET / 'etc/skel-desktop/.config/waybar/gtk'
        for xml_path in sorted(gtk_dir.glob('*.xml.tmpl')):
            tree = ET.parse(xml_path)
            for child in tree.iter('child'):
                if child.get('type') != 'submenu':
                    continue
                menu = child.find('object[@class="GtkMenu"]')
                self.assertIsNotNone(menu, f'missing GtkMenu submenu in {xml_path.name}')
                classes = {el.get('name') for el in menu.findall('./style/class')}
                self.assertIn('submenu', classes, f'submenu missing purple CSS class in {xml_path.name}')

    def test_optional_whisper_is_disabled_not_dangling_and_reversible(self):
        source = payload_read_text(FORKY / 'scripts/desktop/components.sh')
        code = source.split('run_in_target "configure optional native audio menu" /usr/bin/python3 -I -c \'\n', 1)[1].split("\n' \"$native_menu_whisper\"", 1)[0]
        with tempfile.TemporaryDirectory() as work:
            path = Path(work) / 'audio-menu.xml'
            path.write_bytes(payload_read_bytes(SKEL / 'waybar/gtk/audio-menu.xml'))
            original_ids = {obj.get('id') for obj in ET.parse(path).iter('object') if obj.get('id')}
            for enabled in ('0', '1', '0'):
                with mock.patch('pathlib.Path', return_value=path), mock.patch.object(sys, 'argv', ['fixture', enabled]):
                    exec(compile(code, 'native-audio-staging', 'exec'), {})
                tree = ET.parse(path)
                self.assertEqual({obj.get('id') for obj in tree.iter('object') if obj.get('id')}, original_ids)
                parent = next(obj for obj in tree.iter('object') if obj.get('class') == 'GtkMenuItem'
                              and obj.find('.//object[@id="whisper_record"]') is not None)
                self.assertEqual(parent.findtext('./property[@name="sensitive"]'), 'True' if enabled == '1' else 'False')
                self.assertEqual(parent.findtext('./child/object[@class="GtkBox"]/child/object[@class="GtkLabel"]/property[@name="label"]'), 'Whisper' if enabled == '1' else 'Whisper (not installed)')

    def test_actual_gtk_honors_optional_whisper_sensitive_property(self):
        if not shutil.which('xvfb-run') or not ctypes.util.find_library('gtk-3'):
            self.skipTest('native GTK3 / Xvfb unavailable')
        result = subprocess.run(
            payload_installed_argv(['xvfb-run', '-a', '/usr/bin/python3', '-I', '-B',
             str(FORKY / 'tests/fixtures/native-menu-whisper-gtk.py'), str(FORKY)]),
            env={**os.environ, 'GDK_BACKEND': 'x11', 'NO_AT_BRIDGE': '1'},
            text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        self.assertEqual(result.stdout.count('PASS: actual staged GtkMenu'), 3)

    def test_installer_checks_every_menu_and_required_gtk_dependency(self):
        packages = payload_read_text(FORKY / 'classes/class-select/role/desktop.cfg').split()
        for package in ('python3-gi', 'gir1.2-gtk-3.0', 'gir1.2-gtklayershell-0.1',
                        'mako-notifier', 'libgtk4-layer-shell0'):
            self.assertIn(package, packages)


class CalendarPopupContractTests(unittest.TestCase):
    """Static contract checks for the native GTK4 popup cutover."""

    def test_clock_routes_right_release_to_native_controller(self):
        clock = payload_read_text(SKEL / 'waybar/modules/clock')
        self.assertIn('/usr/local/libexec/labwc-calendar-popup-control open', clock)
        self.assertNotIn('waycal', clock.lower())

    def test_popup_service_is_fixed_and_on_demand(self):
        service = payload_read_text(SKEL / 'systemd/user/labwc-calendar-popup.service')
        self.assertIn('ExecStart=/usr/local/libexec/labwc-calendar-popup --service', service)
        self.assertIn('EnvironmentFile=-%t/labwc-calendar-popup.env', service)
        self.assertIn('Restart=no', service)
        self.assertIn('RestrictAddressFamilies=AF_UNIX', service)
        self.assertNotIn('systemd-run', service)

    def test_native_assets_replace_legacy_waycal_assets(self):
        source = payload_read_text(FORKY / 'scripts/desktop/components/target-assets.sh')
        self.assertIn('labwc-calendar-popup/style.css', source)
        self.assertNotIn('labwc-waycal-control', source)
        self.assertNotIn('labwc-waycal-popup', source)
        self.assertFalse(payload_source_exists(SKEL / 'waycal/style.css'))
        self.assertTrue(payload_source_exists(SKEL / 'labwc-calendar-popup/style.css'))

    def test_layer_shell_popup_source_has_native_ownership(self):
        source = (FORKY / 'scripts/native/calendar/popup_gtk.c').read_text(encoding='utf-8')
        self.assertIn('gtk_layer_init_for_window', source)
        self.assertIn('gtk_layer_set_namespace', source)
        self.assertIn('labwc-calendar-popup', source)
        self.assertNotIn('GtkLayerShell', source)


class NotificationDataTests(unittest.TestCase):
    def setUp(self):
        self.helper = load('labwc-notifications')

    def test_actual_mako_111_nulls_and_field_names(self):
        row = {'id': 12, 'app_name': 'Mail', 'app_icon': None, 'category': None,
               'desktop_entry': None, 'summary': None, 'body': None,
               'urgency': 'normal', 'actions': {}}
        self.assertEqual(self.helper.notification_list(json.dumps([row])),
                         [{'summary': 'Notification', 'body': '', 'app': 'Mail'}])

    def test_text_controls_are_neutralized_without_interpreting_markup(self):
        raw = '<b>plain</b> $(touch /no)\n\t\0\x1b\x7f\ud800'
        row = self.helper.notification_list(json.dumps([{'summary': raw}]))[0]
        self.assertTrue(row['summary'].startswith('<b>plain</b> $(touch /no)\n\t'))
        for character in ('\0', '\x1b', '\x7f', '\ud800'):
            self.assertNotIn(character, row['summary'])

    def test_invalid_types_and_nested_json_fail_closed(self):
        for value in (1, True, {}, []):
            for key in ('summary', 'body', 'app_name'):
                with self.subTest(value=value, key=key), self.assertRaises(self.helper.Error):
                    self.helper.notification_list(json.dumps([{key: value}]))
        for text in ('invalid', '[' * 2000, 'x' * (self.helper.MAX_OUTPUT + 1)):
            with self.assertRaises(self.helper.Error):
                self.helper.notification_list(text)

    def test_named_actions_have_distinct_history_and_dnd_semantics(self):
        expected = {'dnd': ['mode', '-t', 'do-not-disturb'],
                    'dnd-on': ['mode', '-a', 'do-not-disturb'],
                    'dnd-off': ['mode', '-r', 'do-not-disturb'],
                    'dismiss': ['dismiss', '--all'],
                    'clear': ['dismiss', '--all', '--no-history'], 'restore': ['restore']}
        for action, argv in expected.items():
            with mock.patch.object(self.helper, 'environment', return_value={}), \
                    mock.patch.object(self.helper, 'mako', return_value='') as request:
                self.assertEqual(self.helper.main([action]), 0)
                request.assert_called_once_with(argv, {})

    def test_unknown_or_extra_arguments_do_not_touch_environment_or_backend(self):
        for args in ([], ['center', 'extra'], ['dnd-on', '--set'], ['clear-history'], ['menu']):
            with mock.patch.object(self.helper, 'environment') as environment, self.assertRaises(self.helper.Error):
                self.helper.main(args)
            environment.assert_not_called()

    def test_partial_history_failure_does_not_hide_current_or_dnd(self):
        with mock.patch.object(self.helper, 'mako', side_effect=[
                '[{"summary":"Hello"}]', self.helper.Error('history unavailable'), 'default\ndo-not-disturb\n']):
            result = self.helper.snapshot({})
        self.assertEqual(result['active'][0]['summary'], 'Hello')
        self.assertIsNone(result['history'])
        self.assertTrue(result['dnd'])
        self.assertEqual(result['errors'], ['History: history unavailable'])

    def test_failed_action_still_refreshes_views(self):
        with mock.patch.object(self.helper, 'mako', side_effect=[
                self.helper.Error('no history entry'), '[]', '[]', 'default\n']):
            result = self.helper.snapshot({}, 'restore')
        self.assertEqual(result['active'], [])
        self.assertEqual(result['history'], [])
        self.assertFalse(result['dnd'])
        self.assertEqual(result['errors'], ['Action: no history entry'])

    def test_cancelled_snapshot_launches_no_new_requests(self):
        event = threading.Event(); event.set()
        with mock.patch.object(self.helper, 'mako') as request:
            result = self.helper.snapshot({}, cancel=event)
        request.assert_not_called()
        self.assertIsNone(result['active'])

    def test_content_is_not_logged_or_launched_and_gui_refresh_is_bounded(self):
        source = payload_read_text(LIBEXEC / 'labwc-notifications')
        for unsafe in ('set_markup(', 'set_uri(', 'shell=True', 'os.system(', 'webbrowser.'):
            self.assertNotIn(unsafe, source)
        for required in ('max_workers=1', 'self.cancel.set()', 'wait=True, cancel_futures=True',
                         'entries == self.page_cache[index]', 'entries[:MAX_VISIBLE]'):
            self.assertIn(required, source)


class NotificationCaptureTests(unittest.TestCase):
    def setUp(self):
        self.helper = load('labwc-notifications')
        self.original_popen = subprocess.Popen
        self.children = []

    def request(self, code, **kwargs):
        def spawn(argv, **options):
            self.assertEqual(argv, ['/usr/bin/makoctl', 'list', '-j'])
            self.assertNotIn('shell', options)
            child = self.original_popen([sys.executable, '-I', '-c', code], **options)
            self.children.append(child)
            return child
        with mock.patch.object(self.helper.subprocess, 'Popen', side_effect=spawn):
            return self.helper.mako(['list', '-j'], {}, **kwargs)

    def tearDown(self):
        for child in self.children:
            self.assertIsNotNone(child.poll(), 'a Mako child leaked')
            self.assertTrue(child.stdout.closed)
            self.assertTrue(child.stderr.closed)

    def test_stderr_does_not_corrupt_json(self):
        text = self.request('import sys; print("[]"); print("diagnostic", file=sys.stderr)')
        self.assertEqual(json.loads(text), [])

    def test_nonzero_error_does_not_disclose_payload_or_stderr(self):
        with self.assertRaises(self.helper.Error) as result:
            self.request('import sys; print("PRIVATE_BODY"); print("PRIVATE_ERROR",file=sys.stderr); sys.exit(7)')
        self.assertIn('exit 7', str(result.exception))
        self.assertNotIn('PRIVATE', str(result.exception))

    def test_stdout_and_stderr_are_jointly_bounded(self):
        with mock.patch.object(self.helper, 'MAX_OUTPUT', 128):
            for descriptor in (1, 2):
                with self.subTest(fd=descriptor), self.assertRaises(self.helper.Error):
                    self.request(f'import os; os.write({descriptor}, b"x" * 1024)')

    def test_invalid_utf8_is_a_controlled_error(self):
        with self.assertRaises(self.helper.Error):
            self.request('import os; os.write(1,b"\\xff")')

    def test_timeout_kills_and_reaps_the_exact_child(self):
        with mock.patch.object(self.helper, 'REQUEST_TIMEOUT', 0.15), self.assertRaises(self.helper.Error):
            self.request('import time; time.sleep(10)')
        self.assertEqual(self.children[-1].returncode, -9)

    def test_closed_pipes_cannot_bypass_the_deadline(self):
        with mock.patch.object(self.helper, 'REQUEST_TIMEOUT', 0.15), self.assertRaises(self.helper.Error):
            self.request('import os,time; os.close(1); os.close(2); time.sleep(10)')
        self.assertEqual(self.children[-1].returncode, -9)

    def test_close_cancels_an_inflight_request_promptly(self):
        event = threading.Event()
        timer = threading.Timer(0.1, event.set)
        timer.start()
        try:
            start = time.monotonic()
            with self.assertRaises(self.helper.Error):
                self.request('import time; time.sleep(10)', cancel=event)
            self.assertLess(time.monotonic() - start, 1.5)
        finally:
            timer.join()

    def test_pre_cancel_and_unsafe_command_never_spawn(self):
        event = threading.Event(); event.set()
        with mock.patch.object(self.helper.subprocess, 'Popen') as child:
            with self.assertRaises(self.helper.Error):
                self.helper.mako(['list', '-j'], {}, cancel=event)
            with self.assertRaises(self.helper.Error):
                self.helper.mako(['menu', 'sh'], {})
        child.assert_not_called()


if __name__ == '__main__':
    unittest.main()
