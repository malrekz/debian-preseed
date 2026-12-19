"""Non-destructive regressions for the September 13 keyboard/power/audit fixes.

All power-manager calls are mocked. Real subprocess tests use disposable helpers
only. Audit checks cover source-rule intent, not kernel AppArmor enforcement.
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

from power_handoff_fixture import handoff_argv, is_handoff
from payload_fixture import installed_argv as payload_installed_argv, source_exists as payload_source_exists
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text
import contextlib
import io
import json
import os
from pathlib import Path
import re
import selectors
import signal
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

TARGET = Path(__file__).resolve().parents[1] / 'hooks/target'
FIXTURE = Path(__file__).parent / 'fixtures/installed-apparmor-20260913-power-keyboard.json'


def module(name):
    path = TARGET / 'usr/local/libexec' / name
    result = types.ModuleType(name.replace('-', '_'))
    result.__file__ = str(path)
    exec(compile(payload_read_bytes(path), str(path), 'exec'), result.__dict__)
    if hasattr(result, 'Worker'):
        result.os = types.SimpleNamespace(**{**vars(result.os), 'sync': mock.Mock()})
    return result


def block(filename, name):
    text = payload_read_text(TARGET / 'etc/apparmor.d' / filename)
    if name in {'firstboot', 'secondboot-cleanup', 'crowdsec-firstboot', 'tailscale-up', 'tpm2-enroll'}:
        text = payload_read_text(TARGET.parents[1] / 'scripts/firstboot/assets/etc/apparmor.d/firstboot.tmpl')
    return text.split('profile ' + name + ' ', 1)[1].split('\nprofile ', 1)[0]


class KeyboardTests(unittest.TestCase):
    def setUp(self):
        tmp = tempfile.TemporaryDirectory()
        self.addCleanup(tmp.cleanup)
        self.base = Path(tmp.name)
        self.log = self.base / 'calls'
        self.state = self.base / 'state/labwc/keyboard-layout'
        self.env = dict(os.environ, HOME=str(self.base), XDG_CONFIG_HOME=str(self.base / 'config'),
                        XDG_STATE_HOME=str(self.base / 'state'), XDG_RUNTIME_DIR='/run/user/1000',
                        WAYLAND_DISPLAY='wayland-1', LABWC_SESSION_OWNER='desktop',
                        CALL_LOG=str(self.log), STATE_FILE=str(self.state),
                        RECONFIGURE_DELAY='0', FAIL_RECONFIGURE='',
                        LABWC_KEYBOARD_LAYOUTS='us se', LABWC_KEYBOARD_DEFAULT_LAYOUT='us',
                        PATH=str(self.base) + ':/usr/bin:/bin')
        self.script('labwc', '''#!/bin/sh
printf 'reconfigure-start\\n' >> "$CALL_LOG"
[ -z "$FAIL_RECONFIGURE" ] || exit 1
sleep "$RECONFIGURE_DELAY"
printf 'reconfigure-complete\\n' >> "$CALL_LOG"
''')
        self.script('systemctl', '''#!/bin/sh
case "$*" in
  *is-active*) exit 0 ;;
  *kill*) printf 'refresh:%s:%s\\n' "$*" "$(cat "$STATE_FILE")" >> "$CALL_LOG" ;;
  *) exit 2 ;;
esac
''')
        self.script('labwc-terminal', '#!/bin/sh\nprintf "UNEXPECTED-TERMINAL\\n" >> "$CALL_LOG"\nexit 99\n')
        action = payload_read_text(TARGET / 'usr/local/libexec/labwc-system-action')
        helper = self.script('labwc-system-action', action)
        keyboard = payload_read_text(TARGET / 'usr/local/bin/labwc-keyboard-layout')
        keyboard = keyboard.replace('/usr/local/libexec/labwc-system-action', str(helper))
        keyboard = keyboard.replace('/etc/labwc/desktop.conf', str(self.base / 'no-defaults'))
        keyboard = keyboard.replace('/usr/bin/labwc', str(self.base / 'labwc'))
        self.env.pop('DBUS_SESSION_BUS_ADDRESS', None)
        self.keyboard = self.script('keyboard', keyboard)

    def script(self, name, text):
        path = self.base / name
        path.write_text(text)
        path.chmod(0o755)
        return path

    def invoke(self, *args):
        return subprocess.run(payload_installed_argv([str(self.keyboard), *args]), env=self.env,
                              capture_output=True, text=True, timeout=10)

    def test_repeated_clicks_alternate_and_refresh_only_after_reconfigure(self):
        for expected in ('se', 'us', 'se', 'us'):
            result = self.invoke('waybar-toggle')
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(json.loads(result.stdout)['class'], expected)
            self.assertEqual(payload_read_text(self.state).strip(), expected)
        lines = payload_read_text(self.log).splitlines()
        self.assertEqual(len(lines), 12)
        for offset in range(0, len(lines), 3):
            self.assertEqual(lines[offset:offset+2], ['reconfigure-start', 'reconfigure-complete'])
            self.assertIn('--signal=RTMIN+7', lines[offset+2])
        self.assertNotIn('UNEXPECTED-TERMINAL', payload_read_text(self.log))

    def test_overlapping_clicks_are_queued_not_discarded(self):
        self.env['RECONFIGURE_DELAY'] = '0.08'
        children = [subprocess.Popen(payload_installed_argv([str(self.keyboard), 'waybar-toggle']), env=self.env,
                                     stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
                    for _ in range(6)]
        try:
            statuses = []
            for child in children:
                output, error = child.communicate(timeout=10)
                self.assertEqual(child.returncode, 0, error)
                statuses.append(json.loads(output)['class'])
            self.assertEqual(statuses.count('us'), 3)
            self.assertEqual(statuses.count('se'), 3)
            self.assertEqual(payload_read_text(self.state).strip(), 'us')
            self.assertEqual(payload_read_text(self.log).count('refresh:'), 18)
        finally:
            for child in children:
                if child.poll() is None:
                    child.kill()
                child.wait()

    def test_reconfigure_failure_rolls_back_without_success_refresh(self):
        self.env['FAIL_RECONFIGURE'] = '1'
        result = self.invoke('waybar-toggle')
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(payload_read_text(self.state).strip(), 'us')
        self.assertNotIn('refresh:', payload_read_text(self.log))

    def test_set_and_cli_toggle_share_the_completion_path(self):
        self.assertEqual(json.loads(self.invoke('set', 'sv').stdout)['class'], 'se')
        self.assertEqual(json.loads(self.invoke('toggle').stdout)['class'], 'us')
        self.assertNotEqual(self.invoke('set', 'de').returncode, 0)
        self.assertEqual(payload_read_text(self.state).strip(), 'us')
        self.assertEqual(payload_read_text(self.log).count('refresh:'), 6)

    def test_offline_set_does_not_try_to_refresh_a_desktop(self):
        self.env.pop('WAYLAND_DISPLAY')
        result = self.invoke('set', 'se')
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertFalse(payload_source_exists(self.log))

    def test_status_is_read_only_and_rejects_unsafe_state(self):
        self.assertEqual(json.loads(self.invoke('status').stdout)['class'], 'us')
        self.assertFalse(self.state.parent.exists())
        self.state.parent.mkdir(parents=True)
        other = self.base / 'unrelated'
        other.write_text('se\n')
        self.state.symlink_to(other)
        self.assertNotEqual(self.invoke('status').returncode, 0)
        self.assertEqual(other.read_text(), 'se\n')

    def test_status_rejects_hardlinks_special_files_and_unbounded_input(self):
        self.state.parent.mkdir(parents=True)
        self.state.write_text('se\n')
        alias = self.state.with_name('alias')
        os.link(self.state, alias)
        self.assertNotEqual(self.invoke('status').returncode, 0)
        alias.unlink()
        self.state.write_text('x' * 33)
        self.assertNotEqual(self.invoke('status').returncode, 0)
        self.state.unlink()
        os.mkfifo(self.state, 0o600)
        self.assertNotEqual(self.invoke('status').returncode, 0)
        self.state.unlink()
        self.state.write_text('us\n')
        self.state.chmod(0o666)
        self.assertNotEqual(self.invoke('status').returncode, 0)
        self.state.chmod(0o600)
        self.assertEqual(json.loads(self.invoke('status').stdout)['class'], 'us')

    def test_keyboard_lock_rejects_replaced_inode_after_flock(self):
        controller = types.ModuleType('fixture_keyboard_lock')
        exec(compile(self.keyboard.read_text(), str(self.keyboard), 'exec'), controller.__dict__)
        directory = self.base / 'lock-fixture'
        path = directory / 'keyboard-layout-waybar.lock'
        real_flock = controller.fcntl.flock

        def replace(fd, operation):
            real_flock(fd, operation)
            path.rename(directory / 'old.lock')
            path.touch(mode=0o600)

        with mock.patch.object(controller.fcntl, 'flock', side_effect=replace):
            with self.assertRaisesRegex(ValueError, 'lock changed'):
                with controller.layout_lock(directory):
                    self.fail('replaced lock admitted')
        self.assertNotEqual(path.stat().st_ino, (directory / 'old.lock').stat().st_ino)
        with controller.layout_lock(directory):
            self.assertTrue(path.is_file())

    def test_both_waybar_definitions_use_completion_driven_refresh(self):
        # Exercise the real renderer, including workspace-dependent module
        # selection, without weakening the keyboard-refresh assertions.
        rendered = self.base / 'rendered'
        rendered.mkdir()
        fixture = Path(__file__).parent / 'fixtures/workspaces/render.sh'
        result = subprocess.run(payload_installed_argv(['/bin/sh', str(fixture), str(TARGET.parents[3]), str(rendered)]),
                                capture_output=True, text=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stderr)
        configurations = json.loads(payload_read_text(rendered / 'etc/skel-desktop/.config/waybar/config'))
        self.assertEqual(len(configurations), 2)
        for configuration in configurations:
            keyboard = configuration['custom/keyboard']
            self.assertFalse(keyboard['exec-on-event'])
            self.assertEqual(keyboard['signal'], 7)
            self.assertNotIn('on-click', keyboard)
            self.assertIn('--no-block', keyboard['on-click-release'])
            self.assertIn('labwc-keyboard-layout waybar-toggle', keyboard['on-click-release'])
        text = payload_read_text(TARGET / 'usr/local/bin/labwc-keyboard-layout')
        self.assertIn('time.sleep(0.03)', text)
        self.assertIn('fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)', text)
        self.assertIn('deadline = time.monotonic() + 5.0', text)

    def test_refresh_rejects_extra_arguments_without_terminal(self):
        result = subprocess.run(payload_installed_argv([str(self.base / 'labwc-system-action'),
                                 'refresh-waybar-custom-module', 'unexpected']),
                                env=self.env, text=True, capture_output=True, timeout=5)
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse(payload_source_exists(self.log))


class PanelTests(unittest.TestCase):
    def test_only_dock_uses_the_supervisor(self):
        panel = module('labwc-panel-run')
        with mock.patch.object(panel.os, 'getuid', return_value=1000), \
             mock.patch.object(panel, 'supervise', return_value=0) as supervise:
            self.assertEqual(panel.main(['waybar']), 2)
            supervise.assert_not_called()
            panel.main(['crystal-dock'])
            supervise.assert_called_once_with(['/usr/bin/crystal-dock'], panel.MESSAGES['crystal-dock'])

    def test_supervisor_actually_forwards_all_three_refresh_signals(self):
        with tempfile.TemporaryDirectory() as directory:
            child = Path(directory) / 'child.py'
            child.write_text('''import signal, time
for offset in (7, 8, 9):
    signal.signal(signal.SIGRTMIN + offset, lambda number, frame: print(number, flush=True))
print('READY', flush=True)
while True: time.sleep(0.02)
''')
            path = TARGET / 'usr/local/libexec/labwc-panel-run'
            code = ("import runpy,sys; m=runpy.run_path(sys.argv[1]); "
                    "sys.exit(m['supervise']([sys.executable, '-u', sys.argv[2]], set(), "
                    "signals=m['SIGNALS']+tuple(m['signal'].SIGRTMIN+i for i in (7,8,9))))")
            process = subprocess.Popen(payload_installed_argv([sys.executable, '-B', '-u', '-c', code, str(path), str(child)]),
                                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
            def line():
                with selectors.DefaultSelector() as selector:
                    selector.register(process.stdout, selectors.EVENT_READ)
                    self.assertTrue(selector.select(timeout=5), 'supervisor did not produce output')
                return process.stdout.readline().strip()
            try:
                self.assertEqual(line(), 'READY')
                for offset in (7, 8, 9):
                    process.send_signal(signal.SIGRTMIN + offset)
                    self.assertEqual(line(), str(signal.SIGRTMIN + offset))
                    self.assertIsNone(process.poll())
            finally:
                process.terminate()
                process.communicate(timeout=8)


class SessionPreparationTests(unittest.TestCase):
    def setUp(self):
        self.session = module('labwc-session-state')
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.runtime = self.root / 'runtime'
        self.runtime.mkdir(mode=0o700)
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.ctl = self.stack.enter_context(mock.patch.object(self.session, 'ctl', return_value=''))
        self.run = self.stack.enter_context(mock.patch.object(self.session, 'run', return_value=''))
        self.windows = self.stack.enter_context(mock.patch.object(self.session, 'windows', return_value=''))
        self.notify = self.stack.enter_context(mock.patch.object(self.session, 'notify'))
        self.sleep = self.stack.enter_context(mock.patch.object(self.session.time, 'sleep'))
        self.clipboard = self.stack.enter_context(mock.patch.object(self.session, 'clear_clipboard'))

    def test_power_close_sends_one_request_without_window_or_service_gates(self):
        self.windows.side_effect = AssertionError('power close must not inspect windows')
        self.session.close(self.runtime)
        self.run.assert_called_once_with(['/usr/bin/wlrctl', 'toplevel', 'close'], timeout=5, accepted=(0, 1))
        self.ctl.assert_not_called()
        self.sleep.assert_not_called()
        self.notify.assert_not_called()
        self.assertTrue((self.runtime / 'labwc-session-closing').is_file())

    def test_logout_only_waits_for_actual_windows_without_generic_save_warning(self):
        self.windows.side_effect = ['browser: page', 'editor: Save changes?', '']
        self.session.prepare(self.runtime)
        self.assertEqual(self.sleep.call_args_list, [mock.call(0.2), mock.call(0.2)])
        self.run.assert_called_once()
        self.notify.assert_not_called()
        self.clipboard.assert_called_once()
        self.assertEqual(sorted(p.name for p in self.root.iterdir()), ['runtime'])

    def test_windowless_background_apps_cannot_block_logout(self):
        self.session.prepare(self.runtime, timeout=0)
        self.sleep.assert_not_called()
        self.notify.assert_not_called()
        self.assertFalse(hasattr(self.session, 'protected_still_running'))
        self.assertFalse(hasattr(self.session, 'services'))

    def test_remaining_window_cancels_logout_and_removes_marker(self):
        self.windows.return_value = 'editor: Save changes?'
        with self.assertRaises(self.session.Cancelled):
            self.session.prepare(self.runtime, timeout=0)
        self.assertFalse((self.runtime / 'labwc-session-closing').exists())
        self.clipboard.assert_not_called()

    def test_failed_window_probe_cancels_logout_without_stranding_marker(self):
        self.windows.side_effect = self.session.Error('Wayland unavailable')
        with self.assertRaises(self.session.Error):
            self.session.prepare(self.runtime)
        self.assertFalse((self.runtime / 'labwc-session-closing').exists())

    def test_clipboard_failure_does_not_block_closed_logout(self):
        self.clipboard.side_effect = self.session.Error('clipboard unavailable')
        with contextlib.redirect_stderr(io.StringIO()):
            self.session.prepare(self.runtime)
        self.assertTrue((self.runtime / 'labwc-session-closing').exists())

    def test_restore_and_persistent_capture_are_absent(self):
        for name in ('restore', 'collect', 'descriptor', 'load', 'atomic', 'confirm_close'):
            self.assertFalse(hasattr(self.session, name))
        with (
            mock.patch.object(self.session.os, 'getuid', return_value=1000),
            mock.patch.object(self.session.os, 'geteuid', return_value=1000),
            self.assertRaises(self.session.Error),
        ):
            self.session.main(['restore'])

    def test_session_helper_refuses_root(self):
        with mock.patch.object(self.session.os, 'getuid', return_value=0), self.assertRaisesRegex(self.session.Error, 'never root'):
            self.session.main(['close'])


class PowerWorkerTests(unittest.TestCase):
    def setUp(self):
        self.power = module('labwc-admin-action-worker')
        self.worker = self.power.Worker(1000, 'testuser', 'reboot')
        self.worker.package_locks = mock.Mock()

    def execution(self):
        stack = contextlib.ExitStack()
        self.addCleanup(stack.close)
        events = []
        stack.enter_context(mock.patch.object(self.power, 'PackageLocks'))
        stack.enter_context(mock.patch.object(self.power, 'hold_reservation', side_effect=lambda: events.append(('hold', ()))))
        stack.enter_context(mock.patch.object(self.worker, 'session_identity', return_value='a' * 32))
        for name in ('userctl', 'protect_other_sessions', 'helper', 'terminate_user', 'final_power_action',
                     'lock', 'stop_optional_guests', 'prepare_machine_shutdown'):
            stack.enter_context(mock.patch.object(self.worker, name,
                side_effect=lambda *args, _name=name, **kwargs: events.append((_name, args))))
        def accepted_handoff():
            self.worker.committed = self.worker.handoff_attempted = True
            events.append(('final_power_action', ()))
        self.worker.final_power_action.side_effect = accepted_handoff
        stack.enter_context(mock.patch.object(self.power, 'ready', side_effect=lambda: events.append(('ready', ()))))
        stack.enter_context(mock.patch.object(self.power, 'run', return_value=''))
        stack.enter_context(mock.patch.object(self.power.time, 'sleep'))
        return events

    def test_readiness_close_and_cleanup_precede_single_force_handoff(self):
        events = self.execution()
        self.worker.execute()
        self.assertEqual(events, [('ready', ()), ('helper', ('reboot',)), ('userctl', ('stop', 'foot-server.socket', 'foot-server.service', 'app.slice')), ('stop_optional_guests', ()),
                                  ('prepare_machine_shutdown', ()), ('final_power_action', ()), ('hold', ())])
        self.worker.session_identity.assert_not_called()
        self.worker.protect_other_sessions.assert_not_called()

    def test_close_failure_cannot_skip_power_handoff(self):
        self.execution()
        self.worker.helper.side_effect = self.power.Error('user manager unavailable')
        with contextlib.redirect_stderr(io.StringIO()):
            self.worker.execute()
        self.worker.final_power_action.assert_called_once()
        self.worker.terminate_user.assert_not_called()

    def test_partial_machine_cleanup_failure_cannot_skip_power_handoff(self):
        self.execution()
        self.worker.prepare_machine_shutdown.side_effect = self.power.Error('failed service')
        with contextlib.redirect_stderr(io.StringIO()):
            self.worker.execute()
        self.worker.final_power_action.assert_called_once()

    def test_logout_retains_graceful_preparation_without_machine_power(self):
        self.worker.action = 'logout'
        self.execution()
        self.worker.execute()
        self.worker.helper.assert_called_once_with('prepare')
        self.worker.terminate_user.assert_called_once()
        self.worker.final_power_action.assert_not_called()

    def test_suspend_locks_without_closing_apps(self):
        self.worker.action = 'suspend'
        self.execution()
        self.worker.execute()
        self.worker.lock.assert_called_once()
        self.worker.helper.assert_called_once_with('locked')
        self.worker.terminate_user.assert_not_called()
        self.worker.final_power_action.assert_not_called()

    def test_cleanup_failure_does_not_skip_term_and_kill(self):
        self.worker.action = 'logout'
        calls = []
        def run(argv, **kwargs):
            calls.append(argv)
            if argv[0].endswith('loginctl'):
                raise self.power.Error('logind unavailable')
            return ''
        with mock.patch.object(self.worker, 'userctl', side_effect=self.power.Error('user bus closed')), \
             mock.patch.object(self.power, 'run', side_effect=run), \
             mock.patch.object(self.worker, 'wait_for_exit', side_effect=[False, False, True]), \
             contextlib.redirect_stderr(io.StringIO()):
            self.worker.terminate_user()
        self.assertTrue(any('--signal=TERM' in a for a in calls))
        self.assertTrue(any('--signal=KILL' in a for a in calls))
        self.assertTrue(any('user@1000.service' in a and '--no-block' in a for a in calls))
        for argv in calls:
            self.assertNotIn('/usr/bin/pkill', argv)
            self.assertNotIn('/usr/bin/pgrep', argv)

    def test_already_empty_user_slice_needs_no_kill_wait(self):
        self.worker.action = 'logout'
        with mock.patch.object(self.worker, 'userctl'), mock.patch.object(self.power, 'run', return_value='') as run, \
             mock.patch.object(self.worker, 'wait_for_exit', return_value=True) as wait:
            self.worker.terminate_user()
        self.assertFalse(any('kill' in c.args[0] for c in run.call_args_list))
        wait.assert_called_once_with(1)

    def test_account_teardown_rejects_machine_power_actions(self):
        with mock.patch.object(self.power, 'run') as run, mock.patch.object(self.worker, 'userctl') as userctl:
            for action in ('reboot', 'poweroff', 'suspend'):
                self.worker.action = action
                with self.subTest(action=action), self.assertRaisesRegex(self.power.Error, 'only valid for logout'):
                    self.worker.terminate_user()
            run.assert_not_called()
            userctl.assert_not_called()


def expand_braces(pattern):
    match = re.search(r'\{([^{}]*)\}', pattern)
    if not match:
        return [pattern]
    return [expanded for choice in match[1].split(',')
            for expanded in expand_braces(pattern[:match.start()] + choice + pattern[match.end():])]


def source_file_rules(text):
    # Deliberately limited source matcher for these logged file operations. Not
    # an AppArmor compiler: ignores non-file rules and does not model mediation.
    for line in text.splitlines():
        match = re.match(r'\s*(?:owner\s+)?(\S+)\s+([rwmalkixPUCpuc]+),', line)
        if not match:
            continue
        pattern, modes = match.groups()
        pattern = pattern.replace('@{PROC}', '/proc').replace('@{sys}', '/sys').replace('@{HOME}', '/home/*')
        for name in expand_braces(pattern):
            expression = ''
            while name:
                if name.startswith('**'):
                    expression += '.*'; name = name[2:]
                elif name.startswith('*'):
                    expression += '[^/]*'; name = name[1:]
                elif name.startswith('['):
                    end = name.index(']') + 1
                    expression += name[:end]; name = name[end:]
                else:
                    expression += re.escape(name[0]); name = name[1:]
            yield re.compile(expression + r'\Z'), set(modes)


class AuditPolicyTests(unittest.TestCase):
    def test_every_supplied_complain_event_has_a_scoped_source_fix(self):
        fixture = json.loads(payload_read_text(FIXTURE))
        firstboot = block('system-wrappers', 'firstboot')
        desktop = payload_read_text(TARGET / 'etc/apparmor.d/abstractions/wrapper-desktop')
        policies = {'firstboot': firstboot,
                    'desktop-launcher': block('desktop-utilities', 'desktop-launcher'),
                    'session-controls': block('labwc-session', 'session-controls'),
                    'waybar': block('labwc-session', 'waybar'),
                    'labwc-bluetooth': block('desktop-wrappers', 'labwc-bluetooth') + desktop,
                    'labwc-capture': block('desktop-wrappers', 'labwc-capture') + desktop}
        self.assertEqual(fixture['events'], 329)
        self.assertEqual(sum(r['count'] for r in fixture['records']), fixture['events'])
        for record in fixture['records']:
            with self.subTest(record=record):
                # Historical audit records retain the identity emitted on that host.
                profile = record['profile'].split('//null-', 1)[0].removeprefix('x-')
                policy = policies[profile]
                if record['operation'] == 'ptrace':
                    self.assertIn('ptrace (read) peer=' + record['peer'].removeprefix('x-') + ',', policy)
                    self.assertIn('ptrace (readby) peer=session-controls,',
                                  block('labwc-session', 'labwc-compositor'))
                    continue
                requested = set(record['mask'].replace('c', 'w').replace('a', 'w'))
                granted = set()
                # Preserve historical bytes; translate the one renamed executable
                # identity before checking the current confined policy.
                current_name = {'/usr/local/libexec/x-nvidia-char-links':
                                '/usr/local/libexec/nvidia-char-links'}.get(record['name'], record['name'])
                for pattern, modes in source_file_rules(policy):
                    if pattern.fullmatch(current_name):
                        granted.update(modes)
                self.assertTrue(requested <= granted, (record, granted))
        self.assertIn('/usr/bin/printf rix,', firstboot)
        self.assertIn('/usr/local/libexec/nvidia-char-links rix,', firstboot)
        self.assertNotIn('profile firstboot//null-', firstboot)

    def test_keyboard_refresh_has_confined_exec_and_user_bus_permissions(self):
        keyboard = block('desktop-wrappers', 'labwc-keyboard-layout')
        self.assertIn('/usr/local/libexec/labwc-system-action rPx -> labwc-system-action,', keyboard)
        action = block('desktop-wrappers', 'labwc-system-action')
        self.assertIn('/usr/bin/systemctl rix,', action)
        self.assertIn('owner /run/user/[0-9]*/{bus,systemd/private} rw,', action)
        self.assertIn('dbus (send) bus=session peer=(name=org.freedesktop.systemd1),', action)
        self.assertIn('/{run,var}/log/journal/** r,', action)
        self.assertIn('/sys/fs/cgroup/** r,', action)

    def test_signal_permissions_cover_both_sides_and_kernel_rt_base(self):
        self.assertEqual(int(signal.SIGRTMIN), 34, 'this fixture targets Debian glibc')
        panel = block('labwc-session', 'labwc-panel-run')
        waybar = block('labwc-session', 'waybar')
        names = ', '.join('rtmin+' + str(int(signal.SIGRTMIN) + offset - 32) for offset in (7, 8, 9))
        self.assertNotIn('peer=waybar,', panel)
        self.assertNotIn('peer=labwc-panel-run,', waybar)
        self.assertIn(f'signal (receive) set=({names}) peer=unconfined,', waybar)

    def test_power_controller_does_not_need_cross_domain_ptrace_or_kill(self):
        worker = block('desktop-wrappers', 'labwc-admin-action-worker')
        self.assertNotIn('ptrace (read)', worker)
        self.assertIn('capability kill,', worker)
        self.assertIn('set=(kill chld) peer=labwc-admin-action-worker', worker)
        self.assertNotIn('signal (send),', worker)
        self.assertIn('/run/systemd/notify w,', worker)
        self.assertIn('signal (send, receive) set=(kill chld) peer=labwc-admin-action-worker,', worker)


if __name__ == '__main__':
    unittest.main()
