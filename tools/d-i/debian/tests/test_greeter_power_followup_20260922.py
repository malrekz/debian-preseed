"""Greeter power integration regressions: never contact host PID 1 or logind.

Shell fixtures change only absolute executable paths to isolated test adapters.
Worker tests execute production flow with every host transport intercepted.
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
from payload_fixture import read_text as payload_read_text
import ast
import contextlib
import errno
import io
import json
import os
from pathlib import Path
import shutil
import stat
import subprocess
import tempfile
import types
from types import SimpleNamespace
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
TARGET = ROOT / 'd-i/debian/hooks/target'
WORKER = TARGET / 'usr/local/libexec/labwc-admin-action-worker'


def power_buttons():
    """Real button controller, with GTK/timers/transports replaced before use."""
    source = TARGET / 'usr/local/libexec/labwc-greeter-power'
    tree = ast.parse(payload_read_text(source), filename=str(source))
    definitions = [node for node in tree.body if isinstance(node, (ast.ClassDef, ast.Assign))]
    fixture = types.ModuleType('greeter_power_buttons')
    fixture.Gtk = mock.Mock()
    fixture.Gtk.Button.new_with_label.side_effect = lambda label: mock.Mock(name=label)
    fixture.GtkLayerShell = mock.Mock()
    fixture.GLib = SimpleNamespace(SOURCE_REMOVE=False, SOURCE_CONTINUE=True,
        timeout_add_seconds=mock.Mock(return_value=11), timeout_add=mock.Mock(return_value=12),
        source_remove=mock.Mock())
    fixture.subprocess = SimpleNamespace(Popen=mock.Mock(), DEVNULL=subprocess.DEVNULL)
    fixture.sys = SimpleNamespace(stderr=io.StringIO())
    exec(compile(ast.Module(body=definitions, type_ignores=[]), str(source), 'exec'), fixture.__dict__)
    return fixture, fixture.GreeterPower()


class ButtonDispatchTests(unittest.TestCase):
    def setUp(self):
        self.gui, self.ui = power_buttons()

    def confirm(self, action):
        button = self.ui.buttons[action][0]
        self.ui.request_action(button, action)
        self.ui.request_action(button, action)
        return button

    def test_both_buttons_dispatch_exact_helper_after_confirmation(self):
        for action in ('reboot', 'poweroff'):
            with self.subTest(action=action):
                self.gui, self.ui = power_buttons()
                button = self.ui.buttons[action][0]
                self.ui.request_action(button, action)
                self.gui.subprocess.Popen.assert_not_called()
                self.ui.request_action(button, action)
                self.gui.subprocess.Popen.assert_called_once_with(
                    ['/usr/local/sbin/greetd-power-action', action],
                    stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=None,
                    close_fds=True, start_new_session=True)
                self.gui.GLib.source_remove.assert_called_once_with(11)
                for current, _ in self.ui.buttons.values():
                    current.set_sensitive.assert_called_with(False)

    def test_running_request_cannot_dispatch_a_duplicate(self):
        button = self.confirm('reboot')
        self.gui.subprocess.Popen.return_value.poll.return_value = None
        self.assertTrue(self.ui.check_action())
        self.ui.request_action(button, 'reboot')
        self.gui.subprocess.Popen.assert_called_once()

    def test_failed_job_is_visible_and_does_not_retry_automatically(self):
        for action in ('reboot', 'poweroff'):
            with self.subTest(action=action):
                self.gui, self.ui = power_buttons()
                button = self.confirm(action)
                self.gui.subprocess.Popen.return_value.poll.return_value = 127
                self.assertFalse(self.ui.check_action())
                button.set_label.assert_called_with('Reboot failed' if action == 'reboot' else 'Shutdown failed')
                button.set_sensitive.assert_called_with(True)
                self.assertIsNone(self.ui.pending_action)
                self.assertIsNone(self.ui.action_process)
                self.assertIn('status=failed', self.gui.sys.stderr.getvalue())
                self.assertIn('exit_status=127', self.gui.sys.stderr.getvalue())
                self.gui.subprocess.Popen.assert_called_once()

    def test_spawn_failure_is_visible_and_restores_both_buttons(self):
        self.gui.subprocess.Popen.side_effect = OSError(errno.EACCES, 'Permission denied')
        button = self.confirm('reboot')
        button.set_label.assert_called_with('Reboot failed')
        self.assertIn('errno=13', self.gui.sys.stderr.getvalue())
        self.assertIsNone(self.ui.action_process)
        for current, _ in self.ui.buttons.values():
            current.set_sensitive.assert_called_with(True)

    def test_changing_confirmation_cancels_previous_timeout(self):
        self.ui.request_action(self.ui.buttons['reboot'][0], 'reboot')
        self.ui.request_action(self.ui.buttons['poweroff'][0], 'poweroff')
        self.gui.GLib.source_remove.assert_called_once_with(11)
        self.assertEqual(self.ui.pending_action, 'poweroff')
        self.gui.subprocess.Popen.assert_not_called()

    def test_completed_or_cancelled_request_restores_confirmation_state(self):
        button = self.confirm('reboot')
        self.gui.subprocess.Popen.return_value.poll.return_value = 0
        self.assertFalse(self.ui.check_action())
        button.set_label.assert_called_with('Reboot')
        self.assertIsNone(self.ui.pending_action)
        self.assertIsNone(self.ui.action_process)
        self.assertEqual(self.gui.sys.stderr.getvalue(), '')

    def test_failed_request_requires_a_new_confirmation_to_retry(self):
        button = self.confirm('reboot')
        self.gui.subprocess.Popen.return_value.poll.return_value = 127
        self.ui.check_action()
        self.ui.request_action(button, 'reboot')
        button.set_label.assert_called_with('Confirm reboot')
        self.gui.subprocess.Popen.assert_called_once()
        self.ui.request_action(button, 'reboot')
        self.assertEqual(self.gui.subprocess.Popen.call_count, 2)


def module():
    result = types.ModuleType('greeter_power_followup')
    exec(compile(payload_read_text(WORKER), str(WORKER), 'exec'), result.__dict__)
    if hasattr(result, 'Worker'):
        result.os = types.SimpleNamespace(**{**vars(result.os), 'sync': mock.Mock()})
    return result


def session_listing(text):
    records = []
    for line in text.splitlines():
        fields = line.split()
        records.append([fields[0], int(fields[1]), fields[2], fields[3],
                        '/org/freedesktop/login1/session/' + fields[0]])
    return json.dumps({'type': 'a(susso)', 'data': [records]})


def session(**overrides):
    values = dict(User='109', Name='greeter', Class='user-light', Active='yes',
                  Remote='no', Service='greetd-greeter', Leader='321')
    values.update(overrides)
    return '\n'.join(f'{key}={value}' for key, value in values.items()) + '\n'


class GreeterIdentityTests(unittest.TestCase):
    def setUp(self):
        self.power = module()
        self.worker = self.power.Worker(109, 'greeter', 'reboot', greeter=True)
        self.listing = 'c1 109 greeter seat0 321 greeter tty1 no -\n'
        self.properties = session()
        self.transport = mock.patch.object(self.power, 'run', side_effect=self.run_command)
        self.run = self.transport.start()
        self.addCleanup(self.transport.stop)

    def run_command(self, argv, **kwargs):
        if argv[-1] == 'ListSessions':
            self.assertEqual(argv[0], '/usr/bin/busctl')
            return session_listing(self.listing)
        self.assertEqual(argv[0], '/usr/bin/loginctl')
        if '--property=Class' in argv and '--value' in argv:
            return 'user\n'
        self.assertIn('show-session', argv)
        return self.properties

    def test_active_local_managed_greeter_is_retained_across_checks(self):
        self.worker.protect_other_sessions()
        self.worker.protect_other_sessions()
        self.assertEqual(self.worker.greeter_identity, ('c1', '321'))
        self.assertEqual(self.run.call_count, 4)
        self.assertTrue(all(c.kwargs.get('max_output') for c in self.run.call_args_list))

    def test_no_greeter_session_fails_closed(self):
        self.listing = ''
        with self.assertRaises(self.power.Error):
            self.worker.protect_other_sessions()

    def test_remote_inactive_wrong_account_class_and_service_are_rejected(self):
        for changes in (dict(Remote='yes'), dict(Active='no'), dict(User='1000'),
                        dict(Name='desktop'), dict(Class='user'), dict(Class='greeter'), dict(Service='sshd'),
                        dict(Leader='0'), dict(Leader='-1'), dict(Leader='1;id')):
            with self.subTest(changes=changes):
                self.properties = session(**changes)
                with self.assertRaises(self.power.Error):
                    self.worker.protect_other_sessions()

    def test_missing_duplicate_unknown_or_malformed_properties_fail_closed(self):
        for value in ('', session().replace('Remote=no\n', ''),
                      session() + 'Active=yes\n', session() + 'garbage\n',
                      session() + 'Unknown=1\n'):
            with self.subTest(value=value):
                self.properties = value
                with self.assertRaises(self.power.Error):
                    self.worker.protect_other_sessions()

    def test_replaced_session_does_not_inherit_an_old_authorization(self):
        self.worker.protect_other_sessions()
        self.listing = self.listing.replace('c1 ', 'c2 ')
        with self.assertRaisesRegex(self.power.Error, 'greeter session changed'):
            self.worker.protect_other_sessions()

    def test_replaced_leader_does_not_inherit_an_old_authorization(self):
        self.worker.protect_other_sessions()
        self.properties = session(Leader='322')
        with self.assertRaisesRegex(self.power.Error, 'greeter session changed'):
            self.worker.protect_other_sessions()

    def test_ambiguous_greeter_sessions_fail_closed(self):
        self.listing += self.listing.replace('c1 ', 'c2 ')
        with self.assertRaises(self.power.Error):
            self.worker.protect_other_sessions()

    def test_manager_session_does_not_invalidate_the_actual_greeter(self):
        self.listing += '2 109 greeter - 400 manager - no -\n'
        original = self.run_command
        def transport(argv, **kwargs):
            if 'show-session' in argv and '2' in argv:
                return session(Class='manager', Active='no', Service='systemd-user', Leader='400')
            return original(argv, **kwargs)
        self.run.side_effect = transport
        self.worker.protect_other_sessions()
        self.assertEqual(self.worker.greeter_identity, ('c1', '321'))

    def test_other_interactive_user_vetoes_greeter_power(self):
        self.listing += 'c2 1000 desktop seat0 900 user tty2 no -\n'
        with self.assertRaisesRegex(self.power.Error, 'another interactive'):
            self.worker.protect_other_sessions()

    def test_greeter_authorization_is_not_a_desktop_save_dialog_bypass(self):
        self.worker = self.power.Worker(1000, 'desktop', 'reboot', greeter=True)
        self.listing = 'c2 1000 desktop seat0 900 user tty2 no -\n'
        self.properties = session(User='1000', Name='desktop', Class='user', Service='greetd')
        with self.assertRaises(self.power.Error):
            self.worker.protect_other_sessions()

    def test_lost_logind_transport_is_not_success(self):
        self.run.side_effect = self.power.Error('bus unavailable')
        with self.assertRaisesRegex(self.power.Error, 'bus unavailable'):
            self.worker.protect_other_sessions()


class DesktopAfterLogoutTests(unittest.TestCase):
    """An automatically respawned greetd seat cannot turn power into logout."""

    def setUp(self):
        self.power = module()
        self.worker = self.power.Worker(1000, 'desktop', 'poweroff')
        self.properties = session()

    def transport(self, argv, **kwargs):
        if argv[-1] == 'ListSessions':
            return session_listing('c2 1000 desktop seat0 900 user tty2 no -\n'
                                   'c1 109 greeter seat0 321 greeter tty1 no -\n')
        if '--property=Class' in argv and '--value' in argv:
            return 'user-light\n'
        return self.properties

    def test_verified_local_greetd_session_does_not_block_desktop_power(self):
        with mock.patch.object(self.power, 'run', side_effect=self.transport) as calls, \
             mock.patch.object(self.power.pwd, 'getpwuid',
                               return_value=SimpleNamespace(pw_name='greeter')):
            self.worker.protect_other_sessions()
        self.assertEqual(calls.call_count, 3)

    def test_other_login_or_spoofed_greeter_still_vetoes(self):
        for changes in (dict(Service='sshd'), dict(Remote='yes'), dict(User='1001'),
                        dict(Name='desktop'), dict(Class='user'), dict(Leader='0')):
            with self.subTest(changes=changes):
                self.properties = session(**changes)
                with mock.patch.object(self.power, 'run', side_effect=self.transport), \
                     mock.patch.object(self.power.pwd, 'getpwuid',
                                       return_value=SimpleNamespace(pw_name='greeter')), \
                     self.assertRaisesRegex(self.power.Error, 'another interactive'):
                    self.worker.protect_other_sessions()


class GreeterFlowTests(unittest.TestCase):
    def setUp(self):
        self.power = module()
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(contextlib.redirect_stderr(io.StringIO()))
        self.calls = []
        self.fail_on = None
        self.stack.enter_context(mock.patch.object(self.power, 'run', side_effect=self.run_command))
        self.stack.enter_context(mock.patch.object(self.power, 'ready'))
        self.stack.enter_context(mock.patch.object(self.power, 'hold_reservation'))
        self.stack.enter_context(mock.patch.object(self.power, 'sharing_stop_groups', return_value=[]))

    def run_command(self, argv, **kwargs):
        self.calls.append(argv)
        if self.fail_on and self.fail_on(argv):
            raise self.power.Error('injected transport failure')
        if is_handoff(argv):
            self.assertEqual(kwargs, {'timeout': 25, 'max_output': 4096})
        else:
            self.assertIn(argv[0], ('/usr/bin/systemctl', '/usr/bin/loginctl', '/usr/bin/sync'))
            self.assertGreater(kwargs['timeout'], 0)
            self.assertLessEqual(kwargs['timeout'], 10)
        return ''

    def execute(self, action='reboot'):
        worker = self.power.Worker(109, 'greeter', action, greeter=True)
        with (
            mock.patch.object(worker, 'user_run', side_effect=AssertionError('greeter must not run desktop helpers')),
            mock.patch.object(worker, 'protect_other_sessions', side_effect=AssertionError('no second authorization gate')),
            mock.patch.object(self.power, 'PackageLocks', side_effect=AssertionError('shutdown cannot wait for packages')),
        ):
            worker.execute()
        return worker

    def test_both_greeter_actions_attempt_cleanup_and_submit_once(self):
        for action in ('reboot', 'poweroff'):
            with self.subTest(action=action):
                self.calls.clear()
                worker = self.execute(action)
                self.assertEqual(self.calls[-1], handoff_argv(action))
                self.assertEqual(sum(is_handoff(c) for c in self.calls), 1)
                self.assertEqual(sum(c[-2:] == ['start', self.power.EXTERNAL_DRIVES_UNIT] for c in self.calls), 1)
                self.assertFalse(any('--user' in c or 'show-session' in c or 'ListInhibitors' in c for c in self.calls))
                self.assertTrue(worker.committed and worker.handoff_attempted)

    def test_failed_guest_drive_or_service_cleanup_never_vetoes_greeter_power(self):
        for target in ('podman-devops-restart.service', self.power.EXTERNAL_DRIVES_UNIT,
                       'greetd.service', 'zram-setup.service', 'swap-fallback.service', '/usr/bin/sync'):
            for action in ('reboot', 'poweroff'):
                with self.subTest(target=target, action=action):
                    self.calls.clear()
                    self.fail_on = lambda argv: target in argv
                    self.execute(action)
                    self.assertEqual(self.calls[-1], handoff_argv(action))
                    self.assertEqual(sum(is_handoff(c) for c in self.calls), 1)

    def test_snapshot_service_is_not_a_dependency(self):
        self.execute()
        self.assertFalse(any('power-log-capture.service' in c for c in self.calls))


class ShellDispatchTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.directory = Path(self.temp.name)
        self.record = self.directory / 'calls.jsonl'
        adapter = '''#!/usr/bin/python3 -I
import json,os,pathlib,sys
name=pathlib.Path(sys.argv[0]).name
if name=='systemctl':
 with open(os.environ['TEST_CALLS'],'a') as f: f.write(json.dumps(sys.argv[1:])+'\\n')
elif name=='id': print('0')
elif name=='getent': print(os.environ.get('TEST_INVOKER_NAME','greeter')+':x:'+os.environ['PKEXEC_UID']+':109::/:/usr/sbin/nologin')
elif name=='pkexec':
 assert sys.argv[1]=='--disable-internal-agent'
 if os.environ.get('TEST_REQUIRE_UNSET_SHELL')=='1' and 'SHELL' in os.environ:
  print('fixture pkexec rejected SHELL before authorization',file=sys.stderr)
  sys.exit(127)
 os.execve(sys.argv[2],sys.argv[2:],dict(os.environ))
else: raise AssertionError(name)
'''
        mapping = {}
        for name in ('pkexec', 'systemctl', 'id', 'getent'):
            path = self.directory / name
            path.write_text(adapter); path.chmod(0o755)
            mapping['/usr/bin/' + name] = str(path)
        sources = ['usr/local/libexec/labwc-admin-action-root',
                   'usr/local/libexec/greetd-power-action-root',
                   'usr/local/sbin/greetd-power-action']
        for relative in sources:
            mapping['/' + relative] = str(self.directory / Path(relative).name)
        for relative in sources:
            source = payload_read_text(TARGET / relative)
            for old, new in sorted(mapping.items(), key=lambda pair: -len(pair[0])):
                source = source.replace(old, new)
            path = Path(mapping['/' + relative])
            path.write_text(source); path.chmod(0o755)
        self.entry = self.directory / 'greetd-power-action'
        self.env = dict(os.environ, PKEXEC_UID='109', TEST_CALLS=str(self.record))

    def invoke(self, args):
        return subprocess.run(payload_installed_argv([str(self.entry), *args]), env=self.env,
                              capture_output=True, text=True, timeout=5)

    def test_reboot_poweroff_and_shutdown_alias_reach_waited_greeter_instance(self):
        for action, normalized in (('reboot', 'reboot'), ('poweroff', 'poweroff')):
            with self.subTest(action=action):
                result = self.invoke([action])
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(json.loads(payload_read_text(self.record).splitlines()[-1]),
                                 ['--wait', 'start', f'labwc-admin-action@109-greeter-{normalized}.service'])

    def test_nologin_shell_does_not_block_the_fixed_power_helper(self):
        self.env['TEST_REQUIRE_UNSET_SHELL'] = '1'
        self.env['PKEXEC_UID'] = '989'
        self.env['TEST_INVOKER_NAME'] = '_greetd'
        for shell in ('/usr/sbin/nologin', '/bin/false', '/bin/sh'):
            for action in ('reboot', 'poweroff'):
                with self.subTest(shell=shell, action=action):
                    self.env['SHELL'] = shell
                    result = self.invoke([action])
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(json.loads(payload_read_text(self.record).splitlines()[-1]),
                                     ['--wait', 'start', f'labwc-admin-action@989-greeter-{action}.service'])
                    self.assertEqual(self.env['SHELL'], shell)

    def test_confirmed_buttons_with_nologin_shell_reach_the_waited_worker(self):
        environment = {**self.env, 'SHELL': '/usr/sbin/nologin', 'PKEXEC_UID': '989',
                       'TEST_INVOKER_NAME': '_greetd', 'TEST_REQUIRE_UNSET_SHELL': '1'}
        for action in ('reboot', 'poweroff'):
            with self.subTest(action=action):
                gui, controller = power_buttons()
                # Only isolated helper copies may be spawned; their privileged
                # commands are test adapters, never host pkexec or PID 1.
                gui.ACTION_HELPER = str(self.entry)
                gui.subprocess.Popen = subprocess.Popen
                button = controller.buttons[action][0]
                with mock.patch.dict(os.environ, environment):
                    controller.request_action(button, action)
                    controller.request_action(button, action)
                process = controller.action_process
                try:
                    self.assertEqual(process.wait(timeout=5), 0)
                finally:
                    if process.poll() is None:
                        process.kill()
                        process.wait(timeout=5)
                self.assertFalse(controller.check_action())
                self.assertEqual(json.loads(payload_read_text(self.record).splitlines()[-1]),
                                 ['--wait', 'start', f'labwc-admin-action@989-greeter-{action}.service'])

    def test_unsupported_or_injected_actions_never_contact_systemctl(self):
        for args in ([], ['reboot', '--force'], ['--force'], ['suspend'], ['logout'],
                     ['reboot;id'], ['../../reboot'], ['poweroff\nreboot']):
            with self.subTest(args=args):
                self.assertNotEqual(self.invoke(args).returncode, 0)
        self.assertFalse(payload_source_exists(self.record))

    def test_invalid_pkexec_identity_never_reaches_systemctl(self):
        for uid in ('', '0', '0109', '109;id', '-1'):
            with self.subTest(uid=uid):
                self.env['PKEXEC_UID'] = uid
                self.assertNotEqual(self.invoke(['reboot']).returncode, 0)
        self.assertFalse(payload_source_exists(self.record))


class WiringTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native compiler required in the isolated guest')
    def test_native_confirmation_and_gtk_abi_without_power_or_display(self):
        import importlib.util
        from fixture_render import rendered_path_text
        from native_compile_fixture import strict_native_build
        native = ROOT / 'd-i/debian/scripts/native'
        spec = importlib.util.spec_from_file_location('greeter_power_native_fixture', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        source = rendered_path_text((native / 'labwc-greeter-power.nim').read_text())
        with tempfile.TemporaryDirectory(prefix='native-greeter-power-') as name:
            work = Path(name)
            (work / 'source.nim').write_text(source)
            compiler.gtk_surface_abi_smoke(work, 'greeter-power')
            binary = strict_native_build(compiler, work, 'greeter-power')
            compiler.executable_admission_smoke(binary, work, 'greeter-power')
            compiler.appearance_smoke(binary, work, 'greeter-power')
            self.assertIn('g_child_watch_add', source)
            self.assertNotIn('waitpid(', source)
            self.assertIn('POSIX_SPAWN_SETSID', source)
            self.assertIn('posix_spawn_file_actions_addclosefrom_np', source)
            self.assertNotIn('addopen(&actions,2', source)
        stage = (ROOT / 'd-i/debian/scripts/desktop/components/target-assets.sh').read_text()
        self.assertIn('installer_compile_native_helper greeter-power || return', stage)
        self.assertNotIn('desktop_stage_role_asset hooks/target/usr/local/libexec/desktop/labwc-greeter-power ',stage)

    def test_worker_can_reach_user_bus_without_opening_home_directories(self):
        unit = payload_read_text(TARGET / 'etc/systemd/system/labwc-admin-action@.service')
        self.assertIn('ProtectHome=read-only\n', unit)
        self.assertIn('InaccessiblePaths=/home /root\n', unit)
        for retained in ('NoNewPrivileges=yes', 'PrivatePIDs=no', 'PrivateUsers=no',
                         'ProtectSystem=strict', 'RestrictAddressFamilies=AF_UNIX',
                         'KillMode=control-group', 'AppArmorProfile=labwc-admin-action-worker'):
            self.assertIn(retained, unit)
        self.assertNotIn('BindPaths=/home', unit)

    def test_greeter_failures_reach_the_service_journal(self):
        client = (ROOT / 'd-i/debian/scripts/native/labwc-greeter-client.nim').read_text()
        self.assertIn('labwc-greeter-power', client)
        self.assertIn('start(children[1], @[powerHelper], 2, reader)', client)
        self.assertIn('stderr.writeLine("labwc-greeter-client: optional power helper failed', client)
        self.assertIn('stopAll(children, fd)', client)
        tree = ast.parse(payload_read_text(TARGET / 'usr/local/libexec/labwc-greeter-power'))
        calls = [n for n in ast.walk(tree) if isinstance(n, ast.Call)
                 and isinstance(n.func, ast.Attribute) and n.func.attr == 'Popen']
        self.assertEqual(len(calls), 1)
        stderr = next((kw.value for kw in calls[0].keywords if kw.arg == 'stderr'), None)
        self.assertTrue(stderr is None or isinstance(stderr, ast.Constant) and stderr.value is None)

    def test_native_greeter_client_is_the_only_installed_entrypoint(self):
        stage = (ROOT / 'd-i/debian/scripts/desktop/components/target-assets.sh').read_text()
        validation = (ROOT / 'd-i/debian/scripts/firstboot/04-validation.sh.tmpl').read_text()
        self.assertIn('installer_compile_native_helper greeter-client || return', stage)
        self.assertNotIn('desktop_stage_role_asset hooks/target/usr/local/libexec/desktop/labwc-greeter-client ', stage)
        self.assertIn('desktop_native_greeter_client_matches &&', validation)
        self.assertNotIn("grep -Fq '[OUTPUT_WATCHER, ", validation)
        self.assertFalse((TARGET / 'usr/local/libexec/desktop/labwc-greeter-client').exists())

    def test_greeter_output_lifetime_pipe_wakes_without_periodic_parent_checks(self):
        source = payload_read_text(TARGET / 'usr/local/libexec/labwc-greeter-output')
        functions = []
        import re
        for name in ('owner_pipe_available', 'wait_output_event'):
            match = re.search(r'^sub ' + name + r' \{.*?^\}', source, re.M | re.S)
            self.assertIsNotNone(match, name)
            functions.append(match[0])
        program = r'''
use strict;
use warnings;
use IO::Poll qw(POLLIN POLLERR POLLHUP POLLNVAL);
use Time::HiRes qw(clock_gettime CLOCK_MONOTONIC);
use Errno qw(EINTR);
''' + '\n'.join(functions) + r'''
pipe(my $owner_reader, my $owner_writer) or die $!;
pipe(my $monitor, my $event_writer) or die $!;
open STDOUT, '>&', $owner_writer or die $!;
close $owner_writer or die $!;
$ENV{LABWC_GREETER_OWNER_PID} = getppid();
die 'not a lifetime pipe' unless owner_pipe_available(getppid());
my $poll = IO::Poll->new();
$poll->mask($monitor, POLLIN);
$poll->mask(\*STDOUT, POLLERR | POLLHUP);
syswrite($event_writer, "x") == 1 or die $!;
die 'monitor event missing' unless wait_output_event($poll, $monitor, 1, undef) == 1;
sysread($monitor, my $byte, 1) == 1 or die $!;
my $start = clock_gettime(CLOCK_MONOTONIC);
die 'retry did not expire' unless wait_output_event($poll, $monitor, 1, $start + 0.02) == 0;
die 'retry busy spin' if clock_gettime(CLOCK_MONOTONIC) - $start < 0.01;
close $owner_reader or die $!;
die 'owner exit missed' unless wait_output_event($poll, $monitor, 1, undef) == -1;
'''
        with tempfile.TemporaryDirectory(prefix='greeter-owner-pipe-') as name:
            result = subprocess.run(['/usr/bin/perl', '-e', program], cwd=name,
                env={'PATH': '/usr/bin:/bin', 'HOME': name, 'TMPDIR': name, 'LC_ALL': 'C'},
                stdin=subprocess.DEVNULL, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)

    def test_firstboot_checks_the_actual_greeter_handoff_contract(self):
        source = payload_read_text(ROOT / 'd-i/debian/scripts/firstboot/04-validation.sh')
        for expected in ('desktop-greeter-power-handoff', 'ProtectHome=read-only',
                         'InaccessiblePaths=/home /root', 'greeter_identity',
                         'run(["/usr/bin/systemctl", "--force", self.action],'):
            self.assertIn(expected, source)

    @unittest.skipUnless(shutil.which('node'), 'node is required to exercise polkit JavaScript')
    def test_polkit_grants_only_fixed_helper_to_active_local_greeter(self):
        rule = payload_read_text(TARGET / 'etc/polkit-1/rules.d/10-greetd-power.rules.tmpl')
        rule = rule.replace('__INSTALLER_LABWC_GREETER_USER__', 'greeter')
        script = '''let callback;
const polkit={Result:{YES:'yes',NO:'no',NOT_HANDLED:'other'},addRule:r=>callback=r};
''' + rule + '''
const subject={user:'greeter',active:true,local:true};
const helper='/usr/local/libexec/greetd-power-action-root';
function check(id,program,s,want){
 const got=callback({id:id,lookup:key=>key==='program'?program:null},s);
 if(got!==want) throw Error(JSON.stringify({id,program,s,got,want}));
}
check('org.freedesktop.policykit.exec',helper,subject,'yes');
for(const change of [{active:false},{local:false}])
 check('org.freedesktop.policykit.exec',helper,{...subject,...change},'no');
check('org.freedesktop.policykit.exec',helper,{...subject,user:'desktop'},'other');
check('org.freedesktop.policykit.exec','/usr/bin/systemctl',subject,'other');
check('org.freedesktop.policykit.exec',helper+'-evil',subject,'other');
for(const id of ['power-off','reboot','power-off-ignore-inhibit','reboot-multiple-sessions'])
 check('org.freedesktop.login1.'+id,null,subject,'no');
'''
        result = subprocess.run(payload_installed_argv([shutil.which('node'), '-']), input=script,
                                capture_output=True, text=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)


if __name__ == '__main__':
    unittest.main()
