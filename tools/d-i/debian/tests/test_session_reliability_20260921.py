"""Non-destructive regressions for the September 21 log-driven repairs.

All power calls and desktop applications are mocked. FD tests run only in an
isolated Python child; root-file tests use a temporary directory, not /etc.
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

from payload_fixture import installed_argv as payload_installed_argv, source_exists as payload_source_exists, source_stat as payload_source_stat
from payload_fixture import python_library
from payload_fixture import installed_script
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text
from theme_fixture import render_theme_defaults, render_theme_bytes, theme_values
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import signal
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

TARGET = Path(__file__).resolve().parents[1] / 'hooks/target'


def load(leaf):
    loader = importlib.machinery.SourceFileLoader(leaf, str(installed_script(TARGET/'usr/local/libexec'/leaf)))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class FootResults(unittest.TestCase):
    def setUp(self):
        sys.path.insert(0, str(python_library(TARGET/'usr/local/lib/python3/dist-packages', historical_managed_apps=True)))
        self.addCleanup(sys.path.pop, 0)
        from labwc_managed_app import generic
        self.m = generic

    def command(self, arguments, kind='wayland', environment=None):
        with mock.patch.object(self.m, 'assert_launch_allowed'), \
             mock.patch.object(self.m, 'menu_action_wait_arguments', return_value=[]):
            return self.m.transient_argv(kind, 'auto', arguments,
                                         {} if environment is None else environment)

    def test_normal_default_shell_hangup_is_success_without_wrapper(self):
        command = self.command(['/usr/bin/foot'])
        self.assertEqual(command[command.index('--')+1:], ['/usr/bin/foot'])
        self.assertIn('--property=SuccessExitStatus=1', command)
        self.assertNotIn('labwc-foot-supervisor', ' '.join(command))

    def test_explicit_commands_and_options_keep_their_exit_status(self):
        for tail in (['-e', '/bin/false'], ['/bin/false'], ['--login-shell'], ['--version']):
            with self.subTest(tail=tail):
                command = self.command(['/usr/bin/foot', *tail])
                self.assertEqual(command[command.index('--')+1:], ['/usr/bin/foot', *tail])
                self.assertFalse(any(item.startswith('--property=SuccessExitStatus=') for item in command))

    def test_internal_error_is_never_hidden(self):
        for arguments in (['/usr/bin/foot'], ['/usr/bin/foot', '/bin/false']):
            command = self.command(arguments)
            statuses = [item.split('=', 2)[2].split() for item in command
                        if item.startswith('--property=SuccessExitStatus=')]
            self.assertFalse(any('230' in item for item in statuses))

    def test_native_stop_keeps_cgroup_cleanup_and_session_lifetime(self):
        command = self.command(['/usr/bin/foot'])
        for item in ('KillMode=mixed', 'ExitType=main', 'TimeoutStopSec=20s',
                     'SendSIGKILL=yes', 'Restart=no', 'Requisite=labwc-session.target',
                     'After=labwc-session.target', 'PartOf=labwc-session.target'):
            self.assertIn('--property='+item, command)
        self.assertIn('--collect', command)
        self.assertIn('--service-type=exec', command)

    def test_other_executables_do_not_inherit_terminal_exception(self):
        for kind, executable in (('wayland', '/tmp/foot'), ('wayland', '/usr/bin/kitty'),
                                 ('wayland', '/usr/bin/l3afpad'), ('electron', '/usr/bin/foot')):
            with self.subTest(kind=kind, executable=executable):
                command = self.command([executable], kind)
                self.assertIn('--property=KillMode=control-group', command)
                self.assertFalse(any(item.startswith('--property=SuccessExitStatus=') for item in command))

    def test_application_units_do_not_capture_restart_commands(self):
        environment = {}
        command = self.command(['/usr/bin/foot'], environment=environment)
        self.assertEqual(environment['LABWC_SESSION_APP'], '1')
        self.assertNotIn('LABWC_SESSION_RESTORE', environment)
        self.assertFalse(any('LABWC_SESSION_RESTORE' in value for value in command))

    def test_removed_helpers_have_no_installer_or_runtime_dependencies(self):
        for name in ('labwc-foot-supervisor', 'labwc-stage-waybar-icons'):
            self.assertFalse(payload_source_exists(TARGET/'usr/local/libexec'/name))
            for relative in ('scripts/desktop/components.sh', 'scripts/desktop/labwc.sh'):
                self.assertNotIn(name, render_theme_defaults(payload_read_text(TARGET.parents[1]/relative)))


class SaveVeto(unittest.TestCase):
    def setUp(self):
        self.session = load('labwc-session-state')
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


class PowerWarnings(unittest.TestCase):
    def setUp(self):
        self.session = load('labwc-session-state')

    def test_advisory_warning_failure_is_logged_but_not_raised(self):
        with mock.patch.object(self.session, 'run', side_effect=self.session.Error('unavailable')), \
             contextlib.redirect_stderr(io.StringIO()) as log:
            self.session.notify('advisory')
        self.assertIn('notification unavailable', log.getvalue())

    def test_required_warning_failure_cancels_both_power_operations(self):
        for action in ('poweroff', 'reboot'):
            with self.subTest(action=action), \
                 mock.patch.object(self.session, 'close') as close, \
                 mock.patch.object(self.session, 'windows', return_value='editor: Save changes?') as windows, \
                 mock.patch.object(self.session, 'run', side_effect=self.session.Error('notification unavailable')), \
                 self.assertRaisesRegex(self.session.Cancelled, 'save-window notification failed'):
                self.session.wait_power(Path('/unused-fixture-runtime'), action)
            close.assert_called_once()
            windows.assert_called_once()

    def test_empty_window_inventory_needs_no_warning(self):
        with mock.patch.object(self.session, 'close') as close, \
             mock.patch.object(self.session, 'windows', return_value=''), \
             mock.patch.object(self.session, 'run') as run:
            self.session.wait_power(Path('/unused-fixture-runtime'), 'reboot')
        close.assert_called_once()
        run.assert_not_called()


class WorkerVeto(unittest.TestCase):
    def setUp(self):
        self.m=load('labwc-admin-action-worker'); self.worker=self.m.Worker(1000,'desktop','reboot')

    def test_verified_zero_preparation_result_allows_next_phase(self):
        with mock.patch.object(self.worker,'userctl',side_effect=['','','ActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\n','']):
            self.worker.helper('prepare')

    def test_verified_veto_is_not_permission_for_shutdown(self):
        with mock.patch.object(self.worker,'userctl',side_effect=['','','ActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=77\n','']), \
             self.assertRaises(self.m.Cancelled):
            self.worker.helper('prepare')
        self.assertFalse(self.worker.committed)

    def test_missing_malformed_and_failed_preparation_never_authorize(self):
        for response in ('', 'ActiveState=inactive\nResult=success',
                         'ActiveState=inactive\nResult=exit-code\nExecMainStatus=77',
                         'ActiveState=active\nResult=success\nExecMainStatus=0',
                         'ActiveState=inactive\nResult=success\nExecMainStatus=42'):
            with mock.patch.object(self.worker,'userctl',side_effect=['','',response,'']), self.assertRaises(self.m.Error):
                self.worker.helper('prepare')

    def test_retained_result_is_read_before_release_and_duplicate_fields_fail(self):
        response='ActiveState=active\nSubState=exited\nResult=success\nExecMainStatus=0\n'
        with mock.patch.object(self.worker,'userctl',side_effect=['','',response,'']) as ctl:
            self.worker.helper('prepare')
        self.assertEqual([c.args[0] for c in ctl.call_args_list],['stop','start','show','stop'])
        for invalid in (response+'ExecMainStatus=77\n', response.replace('active','inactive',1)):
            with mock.patch.object(self.worker,'userctl',side_effect=['','',invalid]), self.assertRaises(self.m.Error):
                self.worker.helper('prepare')

    def test_direct_transport_drops_groups_and_uses_canonical_bus(self):
        account=SimpleNamespace(pw_uid=1000,pw_gid=1000,pw_name='desktop',pw_dir='/home/desktop')
        child=mock.Mock(returncode=0); child.communicate.return_value=('ok','')
        with mock.patch.object(self.m.subprocess,'Popen',return_value=child) as start:
            self.assertEqual(self.m.run(['/usr/bin/systemctl','--user','show'],account=account),'ok')
        kw=start.call_args.kwargs
        self.assertEqual((kw['user'],kw['group'],kw['extra_groups']),(1000,1000,()))
        self.assertEqual(kw['env']['DBUS_SESSION_BUS_ADDRESS'],'unix:path=/run/user/1000/bus')
        self.assertTrue(kw['close_fds']); self.assertTrue(kw['start_new_session'])
        self.assertNotIn('LD_PRELOAD',kw['env'])
        self.assertNotIn('PYTHONPATH',kw['env'])

    def test_direct_transport_rejects_root_identity(self):
        account=SimpleNamespace(pw_uid=0,pw_gid=0,pw_name='root',pw_dir='/root')
        with self.assertRaises(self.m.Error): self.m.run(['/bin/false'],account=account)


class DescriptorBoundary(unittest.TestCase):
    def setUp(self):
        import runpy
        from fixture_render import rendered_path_text
        seed = Path(__file__).resolve().parents[1]
        compiler = runpy.run_path(str(seed / 'scripts/native/build-waybar-run.py'))
        self.m = compiler['load_status_contract'](rendered_path_text(
            (seed / 'scripts/native/waybar-status-contract.json').read_text()))

    def test_fixed_allowlist_accepts_only_status_paths(self):
        for pair in self.m.COMMANDS:
            self.assertEqual(self.m.command(list(pair)),pair)
        self.assertEqual(self.m.command(['labwc-capture','status']),('/usr/local/bin/labwc-capture','status'))
        for args in ([], ['/bin/sh','status'], ['labwc-capture','start'],
                     ['../labwc-capture','status'], ['labwc-capture','status','extra']):
            with self.assertRaises(ValueError): self.m.command(args)

    def test_direct_callbacks_are_separate_from_status_contract(self):
        for command in self.m.DIRECT_COMMANDS:
            self.assertEqual(self.m.command(['--direct', *command]), command)
            with self.assertRaises(ValueError):
                self.m.command(list(command))
        for command in self.m.COMMANDS:
            with self.assertRaises(ValueError):
                self.m.command(['--direct', *command])
        for argv in (['--direct'], ['--direct', '/bin/sh'],
                     ['--direct', 'labwc-brightness-control', 'set', '100']):
            with self.assertRaises(ValueError):
                self.m.command(argv)

    def test_actual_inherited_fd_above_lowered_limit_is_closed(self):
        # This child has no contact with a desktop or PID 1.
        program = """
import importlib.machinery, importlib.util, os, resource
loader=importlib.machinery.SourceFileLoader('boundary',%r)
spec=importlib.util.spec_from_loader(loader.name,loader)
m=importlib.util.module_from_spec(spec);loader.exec_module(m)
fd=os.open('/dev/null',os.O_RDONLY);os.dup2(fd,200);os.close(fd)
soft,hard=resource.getrlimit(resource.RLIMIT_NOFILE)
resource.setrlimit(resource.RLIMIT_NOFILE,(64,hard))
m.close_inherited_fds()
try: os.fstat(200)
except OSError: pass
else: raise AssertionError('inherited descriptor was not closed')
os.write(1,b'closed; stdout retained')
""" % str(Path(__file__).parent/'fixtures/waybar-status-legacy-oracle.py')
        result=subprocess.run(payload_installed_argv([sys.executable,'-I','-B','-c',program]),capture_output=True,text=True,timeout=5)
        self.assertEqual(result.returncode,0,result.stderr)
        self.assertEqual(result.stdout,'closed; stdout retained')


class AtomicKMS(unittest.TestCase):
    def test_all_shipped_profiles_default_to_atomic_without_hostname_allowlist(self):
        paths = (TARGET/'etc/labwc/desktop.conf.tmpl',
                 TARGET/'usr/local/libexec/labwc-session.tmpl',
                 TARGET.parents[1]/'scripts/desktop/components.sh', TARGET.parents[1]/'scripts/desktop/detect.sh')
        for path in paths:
            text = render_theme_defaults(payload_read_text(path))
            self.assertNotIn('select_drm_no_atomic', text, str(path))
        profiles = TARGET.parents[1]/'hosts/profiles'
        selected = [p.name for p in profiles.glob('*.env')
                    if 'LABWC_WLR_DRM_NO_ATOMIC="1"' in p.read_text()]
        self.assertEqual(selected, [])
        session = payload_read_text(TARGET/'usr/local/libexec/labwc-session.tmpl')
        self.assertNotIn('LPL-264', render_theme_defaults(payload_read_text(TARGET/'usr/local/libexec/labwc-session.tmpl')))
        module = self.load_login()
        policy = dict(module['DEFAULTS'], LABWC_WLR_DRM_NO_ATOMIC='0',
                      LABWC_WLR_EGL_NO_MODIFIERS='0', LABWC_WLR_DRM_NO_MODIFIERS='0')
        environment = module['environment_for'](Path('/fixture/run'), 1000, Path('/fixture/home'),
                                                 policy, {'WLR_DRM_NO_ATOMIC': '1'})
        self.assertNotIn('WLR_DRM_NO_ATOMIC', environment)
        policy['LABWC_WLR_DRM_NO_ATOMIC'] = '1'
        environment = module['environment_for'](Path('/fixture/run'), 1000, Path('/fixture/home'), policy, {})
        self.assertEqual(environment['WLR_DRM_NO_ATOMIC'], '1')

    @staticmethod
    def load_login():
        namespace = {'__name__': 'fixture_labwc_login'}
        source = render_theme_defaults(payload_read_text(TARGET/'usr/local/libexec/labwc-session.tmpl'))
        exec(compile(source, 'fixture_labwc_login', 'exec'), namespace)
        return namespace

    def test_environment_import_omits_unset_overrides_but_keeps_exported_empty_values(self):
        select = self.load_login()['selected_environment_names']
        allowed = ('PATH', 'WLR_DRM_NO_ATOMIC', 'WLR_RENDERER')
        self.assertEqual(select({'PATH': '/fixture/bin', 'SECRET': 'not-imported'}, allowed), ['PATH'])
        self.assertEqual(select({'PATH': '/fixture/bin', 'WLR_DRM_NO_ATOMIC': '1', 'WLR_RENDERER': ''}, allowed),
                         list(allowed))
        with self.assertRaises(ValueError):
            select({'SECRET': 'not-imported'}, allowed)

    def test_inherited_override_is_cleared_before_profile_value_is_imported(self):
        module = self.load_login()
        self.assertIn('WLR_DRM_NO_ATOMIC', module['cleanup_environment_names'])
        self.assertIn('WLR_DRM_NO_ATOMIC', module['compositor_environment_names'])
        for name in module['labwc_x11_environment_names'].split():
            self.assertIn(name, module['cleanup_environment_names'])
        source = payload_read_text(TARGET/'usr/local/libexec/labwc-session.tmpl')
        self.assertIn('os.execve(helper, [helper, str(lock)], environment)', source)
        native = (TARGET.parents[1] / 'scripts/native/labwc-session-supervisor.nim').read_text()
        self.assertLess(native.index('if not clearState(runtime): return 1'),
                        native.index('let activated = manager(@["import-environment"]'))
        self.assertLess(native.index('let activated = manager(@["import-environment"]'),
                        native.index('result = startSession(w)'))

    def test_desktop_start_requires_both_units_even_with_blank_separators(self):
        ready = self.load_login()['both_units_active']
        self.assertTrue(ready(b'active\n\nactive\n'))
        self.assertTrue(ready(b'active\nactive\n'))
        self.assertFalse(ready(b'active\n'))
        self.assertFalse(ready(b'active\n\ninactive\n'))

    def test_native_session_contract_and_lifetime(self):
        import fcntl
        import importlib.util
        import pwd
        import shutil
        import subprocess
        import time
        from fixture_render import rendered_path_text
        if shutil.which('nim') != '/usr/bin/nim' or not shutil.which('gcc'):
            self.skipTest('native compiler required in the isolated guest')
        native = TARGET.parents[1] / 'scripts/native'
        spec = importlib.util.spec_from_file_location('desktop_session_native_fixture',native/'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        reference = self.load_login()
        with tempfile.TemporaryDirectory(prefix='desktop-session-native-') as name:
            work = Path(name)
            work.chmod(0o755)
            identity = {}
            uid, gid = os.getuid(), os.getgid()
            if uid == 0:
                account = pwd.getpwnam('nobody')
                uid, gid = account.pw_uid, account.pw_gid
                identity = dict(user=uid, group=gid, extra_groups=[])
            runtime_base = work/'runtime'
            runtime_base.mkdir(mode=0o755)
            runtime = runtime_base/str(uid)
            runtime.mkdir(mode=0o700)
            if identity: os.chown(runtime,uid,gid)
            manager = work/'manager'
            manager.write_text('#!/usr/bin/python3 -I\n'
                'import json,os,sys,time\nfrom pathlib import Path\n'
                'root=Path(os.environ["XDG_RUNTIME_DIR"]); args=sys.argv[1:]\n'
                'assert args[0]=="--user"\n'
                'with (root/"calls").open("a") as out: out.write(json.dumps(args[1:])+"\\n")\n'
                'if args[1]=="--wait":\n'
                ' (root/"waiter").write_text(str(os.getpid()))\n'
                ' time.sleep(30)\n'
                'elif args[1]=="show": print("active\\n\\nactive")\n'
                'elif args[1]=="stop" and (root/"waiter").exists():\n'
                ' if os.getenv("FIXTURE_STOP_FAIL")=="1": sys.exit(7)\n'
                'else: assert args[1] in ("stop","unset-environment","import-environment")\n')
            manager.chmod(0o755)
            source = rendered_path_text((native/'labwc-session-supervisor.nim').read_text())
            source = source.replace(json.dumps('/usr/bin/systemctl'),json.dumps(str(manager)))
            source = source.replace(json.dumps('/run/user'),json.dumps(str(runtime_base)))
            (work/'source.nim').write_text(source)
            (work/'desktop_picker_runtime.nim').write_text(rendered_path_text((native/'desktop-picker-runtime.nim').read_text()))
            binary = compiler.build(work,'desktop-session')
            compiler.executable_admission_smoke(binary,work,'desktop-session')
            data = subprocess.run([str(binary),'--installer-contract'],cwd=work,env=compiler.environment(work),
                                  capture_output=True,timeout=5,check=True)
            contract=json.loads(data.stdout)
            self.assertEqual(contract['cleanup'],list(reference['cleanup_environment_names']))
            self.assertEqual(contract['activation'],list(reference['compositor_environment_names']))
            lock = runtime/'labwc-session.lock'
            lock.touch(mode=0o600)
            if identity: os.chown(lock,uid,gid)
            fd=os.open(lock,os.O_RDWR|os.O_NOFOLLOW)
            try:
                fcntl.flock(fd,fcntl.LOCK_EX|fcntl.LOCK_NB)
                for failing in (False,True):
                    for leaf in ('calls','waiter'):
                        (runtime/leaf).unlink(missing_ok=True)
                    idle=runtime/'labwc-idle.json'
                    idle.write_text('{}')
                    if identity: os.chown(idle,uid,gid)
                    env=dict(compiler.environment(work),XDG_RUNTIME_DIR=str(runtime),
                        LABWC_SESSION_UID=str(uid),LABWC_SESSION_OWNER='desktop',
                        DBUS_SESSION_BUS_ADDRESS='unix:path='+str(runtime/'bus'),
                        FIXTURE_STOP_FAIL=str(int(failing)),SECRET='not-imported')
                    process=subprocess.Popen([str(binary),str(fd)],cwd=work,env=env,pass_fds=(fd,),
                        stdout=subprocess.DEVNULL,stderr=subprocess.PIPE,**identity)
                    try:
                        deadline=time.monotonic()+5
                        while time.monotonic()<deadline:
                            if (runtime/'calls').exists() and '"show"' in (runtime/'calls').read_text() and (runtime/'waiter').exists(): break
                            time.sleep(.01)
                        self.assertTrue((runtime/'waiter').exists())
                        child=int((runtime/'waiter').read_text())
                        process.terminate()
                        _,diagnostics=process.communicate(timeout=10)
                        self.assertEqual(process.returncode,1 if failing else 143,diagnostics)
                        calls=[json.loads(line) for line in (runtime/'calls').read_text().splitlines()]
                        self.assertEqual(calls[0],['stop','labwc-session.target','labwc-compositor.service'])
                        self.assertEqual(calls[1][0],'unset-environment')
                        self.assertEqual(calls[2][0],'import-environment')
                        self.assertNotIn('SECRET',calls[2])
                        self.assertEqual(sum(call[0]=='unset-environment' for call in calls),1 if failing else 2)
                        with self.assertRaises(ProcessLookupError): os.kill(child,0)
                    finally:
                        if process.poll() is None:
                            process.kill()
                            process.wait(timeout=5)
            finally: os.close(fd)

    def test_greeter_inventory_requires_current_login_and_greeter_release(self):
        inventory = self.load_login()['session_inventory']
        current = {'session': '3', 'uid': 1000}
        greeter = {'session': '2', 'uid': 105}
        self.assertTrue(inventory(json.dumps([current]).encode(), 1000, 105, '3'))
        self.assertFalse(inventory(json.dumps([current, greeter]).encode(), 1000, 105, '3'))
        self.assertFalse(inventory(json.dumps([current]).encode(), 1000, 105, '4'))
        self.assertFalse(inventory(b'[]', 1000, 105))
        with self.assertRaises(ValueError):
            inventory(b'[{"session":"3","uid":true}]', 1000, 105)


@unittest.skipUnless(os.getuid()==0,'installer root-file tests require disposable root-owned fixtures')
class ScannerOnlyPolicy(unittest.TestCase):
    def setUp(self):
        self.m=load('labwc-configure-session-repairs')
        tmp=tempfile.TemporaryDirectory();self.addCleanup(tmp.cleanup);self.root=Path(tmp.name)
        self.path=self.root/'freshclam.conf'
        self.path.write_text('DatabaseOwner clamav\nNotifyClamd /etc/clamav/clamd.conf\nHTTPProxyPassword secret\n')
        self.path.chmod(0o600)
    def test_exact_missing_daemon_only_and_idempotent_preserving_secrets_mode(self):
        self.assertTrue(self.m.reconcile_clamd_notification(self.root))
        text=render_theme_defaults(payload_read_text(self.path));self.assertNotIn('\nNotifyClamd ',text)
        self.assertIn('HTTPProxyPassword secret',text)
        self.assertEqual(stat.S_IMODE(payload_source_stat(self.path).st_mode),0o600)
        self.assertFalse(self.m.reconcile_clamd_notification(self.root))
        self.assertEqual(render_theme_defaults(payload_read_text(self.path)),text)
    def test_present_daemon_is_untouched(self):
        (self.root/'clamd.conf').write_text('LocalSocket /run/clamav/clamd.ctl\n')
        before=render_theme_bytes(payload_read_bytes(self.path));self.assertFalse(self.m.reconcile_clamd_notification(self.root))
        self.assertEqual(render_theme_bytes(payload_read_bytes(self.path)),before)
    def test_custom_daemon_path_is_untouched(self):
        self.path.write_text('NotifyClamd /etc/company/clamd.conf\n')
        self.assertFalse(self.m.reconcile_clamd_notification(self.root))
    def test_symlinked_freshclam_is_rejected(self):
        real=self.root/'real'; self.path.rename(real);self.path.symlink_to(real)
        with self.assertRaises(OSError): self.m.reconcile_clamd_notification(self.root)
    def test_symlinked_daemon_is_rejected(self):
        (self.root/'clamd.conf').symlink_to(self.path)
        with self.assertRaises(RuntimeError): self.m.reconcile_clamd_notification(self.root)
    def test_writable_root_directory_is_rejected(self):
        self.root.chmod(0o777)
        with self.assertRaises(RuntimeError): self.m.reconcile_clamd_notification(self.root)


class Wiring(unittest.TestCase):
    def test_wlsunset_controller_runs_in_host_user_namespace(self):
        unit=render_theme_defaults(payload_read_text(TARGET/'etc/skel-desktop/.config/systemd/user/labwc-wlsunset-start.service'))
        self.assertIn('PrivateUsers=no',unit);self.assertIn('PrivatePIDs=no',unit)
        self.assertIn('Requisite=labwc-session.target',unit)
        self.assertIn('/usr/local/libexec/labwc-wlsunset start',unit)
        autostart=render_theme_defaults(payload_read_text(TARGET/'usr/local/libexec/labwc-autostart'))
        self.assertIn('units.append("labwc-wlsunset-start.service")',autostart)
        self.assertIn('manager(environment, "--no-block", "start", *units, required=False)',autostart)
        self.assertIn('After=labwc-session.target labwc-compositor.service labwc-output-watch.service',unit)
    def test_cancel_status_is_checked_not_blanket_success(self):
        unit=render_theme_defaults(payload_read_text(TARGET/'etc/skel-desktop/.config/systemd/user/labwc-session-state@.service'))
        self.assertNotIn('SuccessExitStatus=77',unit)
        retained=render_theme_defaults(payload_read_text(TARGET/'etc/skel-desktop/.config/systemd/user/labwc-session-state@prepare.service.d/retain-result.conf'))
        self.assertIn('RemainAfterExit=yes',retained)
        self.assertIn('SuccessExitStatus=77',retained)
        helper=payload_read_text(TARGET/'usr/local/libexec/labwc-session-state')
        self.assertIn('sys.exit(77 if sys.argv[1:] == ["prepare"] else 1)', helper)
        worker=render_theme_defaults(payload_read_text(TARGET/'usr/local/libexec/labwc-admin-action-worker'))
        self.assertIn('props.get("ExecMainStatus") == "77"',worker)
        self.assertIn('except Cancelled as exc:',worker)
    def test_status_transition_has_no_rfkill_permission_widening(self):
        text=render_theme_defaults(payload_read_text(TARGET/'etc/apparmor.d/waybar-menus'))
        profile=text.split('profile labwc-notifications ',1)[1].split('\nprofile ',1)[0]
        self.assertNotIn('/dev/rfkill',profile)
        waybar=render_theme_defaults(payload_read_text(TARGET/'etc/apparmor.d/labwc-session'))
        self.assertIn('local/libexec/labwc-waybar-exec',waybar)
        self.assertNotIn('/usr/local/share/labwc/waybar-icons/',waybar)



class NotificationSessionPolicy(unittest.TestCase):
    def test_clean_environment_keeps_existing_accessibility_policy(self):
        m = load('labwc-notifications')
        info = SimpleNamespace(st_mode=stat.S_IFDIR | 0o700, st_uid=1000)
        account = SimpleNamespace(pw_dir='/home/test', pw_name='test')
        with mock.patch.object(m.os, 'getuid', return_value=1000), \
             mock.patch.object(m.os, 'geteuid', return_value=1000), \
             mock.patch.object(m.Path, 'lstat', return_value=info), \
             mock.patch.object(m.pwd, 'getpwuid', return_value=account), \
             mock.patch.dict(m.os.environ, {'WAYLAND_DISPLAY': 'wayland-0'}, clear=True):
            env = m.environment()
        session = render_theme_defaults(payload_read_text(TARGET/'etc/skel-desktop/.config/labwc/environment.d/10-wayland.env.tmpl'))
        for key, value in (('NO_AT_BRIDGE', '1'), ('GTK_A11Y', 'none')):
            self.assertIn(key + '=' + value, session.splitlines())
            self.assertEqual(env[key], value)
        self.assertNotIn('DISPLAY', env)
        self.assertNotIn('AT_SPI_BUS_ADDRESS', env)

    def test_dock_metadata_relaunch_is_session_owned(self):
        import configparser
        import shlex
        entry = configparser.ConfigParser(interpolation=None)
        entry.read_string(render_theme_defaults(payload_read_text(TARGET/'usr/local/share/applications/labwc-notifications.desktop')))
        item = entry['Desktop Entry']
        self.assertEqual(item['NoDisplay'], 'true')
        self.assertEqual(item['Icon'], 'preferences-system-notifications-symbolic')
        argv = shlex.split(item['Exec'])
        self.assertEqual(argv[0], '/usr/bin/systemd-run')
        for word in ('--user', '--collect', '--expand-environment=no',
                     '--property=PartOf=labwc-session.target',
                     '--property=Requisite=labwc-session.target',
                     '--property=After=labwc-session.target',
                     '--property=ExitType=cgroup', '--property=KillMode=control-group'):
            self.assertIn(word, argv)
        self.assertEqual(argv[-3:], ['--', '/usr/local/libexec/labwc-notifications', 'center'])
        self.assertNotIn('sh', argv)
        components = render_theme_defaults(payload_read_text(TARGET.parents[1]/'scripts/desktop/components.sh'))
        self.assertIn('usr/local/share/applications/labwc-notifications.desktop /usr/local/share/applications/labwc-notifications.desktop 0644', components)

if __name__ == '__main__': unittest.main()
