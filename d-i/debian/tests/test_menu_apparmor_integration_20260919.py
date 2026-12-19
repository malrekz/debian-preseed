"""Menu contracts and AppArmor integration; no privileged actions are executed.

Python wrappers are inspected as source and their fixed argv/menu contracts are
checked without claiming kernel mediation or a live Wayland session.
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

from payload_fixture import installed_argv as payload_installed_argv, source_exists as payload_source_exists, source_is_file as payload_source_is_file
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text
from fuzzel_fixture import geometry_environment, wrapper_script, mock_menu_logging
from theme_fixture import render_theme_defaults, render_theme_bytes, theme_values
import io
import fcntl
import json
import os
from pathlib import Path
import re
import shutil
import signal
import subprocess
import tempfile
import time
import types
import unittest
from theme_fixture import render_theme_tree
from unittest import mock

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'
BIN = TARGET / 'usr/local/bin'
AA = TARGET / 'etc/apparmor.d'


PRIVATE_MENUS = frozenset(('labwc-users-groups-menu', 'labwc-firewall-menu',
                           'labwc-network-scan-menu', 'labwc-recovery-action',
                           'labwc-power-profile-menu'))


def menu_source(name):
    return (TARGET / 'usr/local/libexec' if name in PRIVATE_MENUS else BIN) / name


def load(name):
    path = menu_source(name)
    module = types.ModuleType('menu_fixture_' + name.replace('-', '_'))
    module.__file__ = str(path)
    with mock_menu_logging():
        exec(compile(render_theme_bytes(payload_read_bytes(path)), str(path), 'exec'), module.__dict__)
    return module


def profile(source, name):
    # Top-level policy boundaries only; braces in AppArmor path globs do not
    # affect the source-file convention of closing a top-level block at col 0.
    found = re.search(r'^profile ' + re.escape(name) + r' .*?^\}',
                      render_theme_defaults(payload_read_text(source)), re.M | re.S)
    if not found:
        raise AssertionError('missing profile: ' + name)
    return found.group(0)


PYTHON_MENUS = ('labwc-bluetooth', 'labwc-capture', 'labwc-external-drives',
                'labwc-maintenance-menu', 'labwc-network-control-menu',
                'labwc-digital-assets', 'labwc-wayscriber-toggle',
                'labwc-adb-menu', 'labwc-firewall-menu', 'labwc-network-scan-menu',
                'labwc-brightness-control', 'labwc-power-profile-menu',
                'labwc-users-groups-menu')


class PickerFailureTests(unittest.TestCase):
    def test_shared_picker_distinguishes_cancellation_and_failed_stdout(self):
        menu = load('labwc-power-profile-menu')
        for status in (1, 2, 3, 126, 127, 143, -15):
            with self.subTest(status=status), mock.patch.object(menu.desktop_runtime, 'run',
                    return_value=types.SimpleNamespace(returncode=status, stdout='Power off\n')):
                if status == 1:
                    self.assertIsNone(menu.desktop_runtime.choose_menu('power', ['Power off']))
                else:
                    with self.assertRaises(SystemExit) as failure:
                        menu.desktop_runtime.choose_menu('power', ['Power off'])
                    self.assertEqual(failure.exception.code, status if status > 0 else 128 - status)

    def test_power_and_account_menus_use_fixed_routes(self):
        power = payload_read_text(menu_source('labwc-power-menu'))
        self.assertIn('/bin/luajit -E', power)
        self.assertIn('C.execv(SETTINGS, argv)', power)
        self.assertNotIn('os.execute(', power)
        policy = profile(AA / 'desktop-wrappers', 'labwc-power-menu')
        self.assertIn('labwc-power-settings rPx -> labwc-power-settings,', policy)
        self.assertIn('labwc-fuzzel rPx -> labwc-fuzzel,', policy)
        self.assertNotIn('wrapper-python', policy)
        accounts = load('labwc-users-groups-menu')
        self.assertEqual(len(accounts.ACTIONS), 6)
        self.assertEqual(accounts.ACTION, '/usr/local/libexec/labwc-security-action')
        self.assertIn('/usr/local/libexec/labwc-users-groups-menu',
                      profile(AA / 'desktop-wrappers', 'labwc-users-groups-menu'))

    @unittest.skipUnless(shutil.which('luajit'), 'LuaJIT required')
    def test_native_power_picker_protocol(self):
        with tempfile.TemporaryDirectory(prefix='power-picker-fixture-') as temporary:
            root = Path(temporary)
            root.chmod(0o755)
            picker, action, source = (root / name for name in ('picker', 'action', 'menu.lua'))
            picker.write_text("""#!/bin/sh
[ "$*" = 'menu --dmenu --prompt power' ] || exit 91
[ "$LABWC_MENU_ACTION_WAIT" = 1 ] || exit 92
[ "$(cat)" = 'Lock screen
Logout session
Suspend
Reboot
Power off' ] || exit 93
case "$TERM" in
  ok) printf 'Power off\\n' ;;
  lock) printf 'Lock screen\\n' ;;
  logout) printf 'Logout session\\n' ;;
  suspend) printf 'Suspend\\n' ;;
  reboot) printf 'Reboot\\n' ;;
  cancel) printf 'Power off\\n'; exit 1 ;;
  failed) printf 'Power off\\n'; exit 2 ;;
  dismiss) printf 'Power off\\n'; exit 3 ;;
  unknown) printf 'Power off\\nextra\\n' ;;
  signal) kill -TERM $ ;;
  flood) head -c 16385 /dev/zero ;;
  *) exit 94 ;;
esac
""")
            action.write_text('#!/bin/sh\nprintf "action:%s\\n" "$@"\n')
            for path in (picker, action):
                path.chmod(0o755)
            native = payload_read_text(menu_source('labwc-power-menu'))
            source.write_text(native.replace('"/usr/local/bin/labwc-fuzzel"', json.dumps(str(picker)))
                              .replace('"/usr/local/bin/labwc-power-settings"', json.dumps(str(action))))
            source.chmod(0o644)

            def drop():
                os.setgroups([])
                os.setgid(65534)
                os.setuid(65534)

            for mode, status, output in (
                    ('ok', 0, 'action:poweroff\n'),
                    ('lock', 0, 'action:lock\n'), ('logout', 0, 'action:logout\n'),
                    ('suspend', 0, 'action:suspend\n'), ('reboot', 0, 'action:reboot\n'),
                    ('cancel', 0, ''),
                    ('failed', 2, ''), ('dismiss', 3, ''), ('unknown', 0, ''),
                    ('signal', 143, ''), ('flood', 1, '')):
                with self.subTest(mode=mode):
                    result = subprocess.run(['/usr/bin/luajit', '-E', str(source)],
                        env={'HOME': str(root), 'PATH': '/usr/bin:/bin', 'TERM': mode},
                        preexec_fn=drop if os.getuid() == 0 else None,
                        capture_output=True, text=True, timeout=10)
                    self.assertEqual((result.returncode, result.stdout), (status, output),
                                     result.stderr)

    def test_network_picker_preserves_error_not_partial_stdout(self):
        menu = load('labwc-network-scan-menu')
        for status, value in ((0, 'Allowed'), (1, None)):
            with mock.patch.object(menu.desktop_runtime, 'run',
                    return_value=types.SimpleNamespace(returncode=status, stdout='Allowed\n')):
                self.assertEqual(menu.desktop_runtime.choose_menu('Prompt', ['Allowed']), value)
        for status in (2, 3, 127):
            with mock.patch.object(menu.desktop_runtime, 'run',
                    return_value=types.SimpleNamespace(returncode=status, stdout='Allowed\n')):
                with self.assertRaises(SystemExit) as failure:
                    menu.desktop_runtime.choose_menu('Prompt', ['Allowed'])
                self.assertEqual(failure.exception.code, status)
        with mock.patch.object(menu.desktop_runtime, 'run',
                return_value=types.SimpleNamespace(returncode=0, stdout='Allowed\n\n')):
            self.assertIsNone(menu.desktop_runtime.choose_menu('Prompt', ['Allowed']))

    def test_migrated_menus_are_python_with_bounded_picker_and_fixed_subprocesses(self):
        for name in PYTHON_MENUS:
            source = payload_read_text(menu_source(name))
            self.assertTrue(source.startswith('#!/usr/bin/python3 -IB'), name)
            self.assertTrue(any(call in source for call in ('subprocess.Popen(', 'subprocess.run(', 'desktop_runtime.run(', 'desktop_runtime.choose_menu(')), name)
            if 'desktop_runtime.choose_menu(' not in source:
                self.assertIn('timeout=', source, name)
            self.assertNotIn('shell=True', source, name)
            if name != 'labwc-wayscriber-toggle' and 'desktop_runtime.choose_menu(' not in source:
                self.assertIn('LABWC_MENU_ACTION_WAIT', source, name)

    def test_remote_picker_closed_selection_and_errors(self):
        menu = load('labwc-remote-desktop')
        with mock.patch.object(menu.shutil, 'which', return_value='/fixture/picker'):
            for code in (0, 1, 2, 127):
                with self.subTest(code=code), mock.patch.object(menu.subprocess, 'run',
                        return_value=types.SimpleNamespace(returncode=code, stdout='Allowed\n')):
                    if code > 1:
                        with self.assertRaises(SystemExit):
                            menu.run_fuzzel('Prompt', ['Allowed'])
                    else:
                        self.assertEqual(menu.run_fuzzel('Prompt', ['Allowed']), 'Allowed' if code == 0 else None)
            for value in ('Allowed\nExtra\n', 'unknown\n', 'Allowed\n\n'):
                with mock.patch.object(menu.subprocess, 'run',
                        return_value=types.SimpleNamespace(returncode=0, stdout=value)):
                    self.assertIsNone(menu.run_fuzzel('Prompt', ['Allowed']))
            with mock.patch.object(menu.subprocess, 'run', return_value=types.SimpleNamespace(
                    returncode=0, stdout='value\nextra\n')), self.assertRaises(SystemExit):
                menu.run_fuzzel('Prompt', [], text_input=True)

    def test_podman_choice_and_text_errors_are_not_cancel(self):
        menu = load('labwc-podman-menu')
        for chooser in (lambda: menu.menu('Prompt', ['Allowed']), lambda: menu.entry('Prompt')):
            for code in (1, 2, 127):
                with self.subTest(code=code), mock.patch.object(menu.subprocess, 'run',
                        return_value=types.SimpleNamespace(returncode=code, stdout='Allowed\n')):
                    if code == 1:
                        self.assertIsNone(chooser())
                    else:
                        with self.assertRaises(RuntimeError): chooser()
        with mock.patch.object(menu.subprocess, 'run', return_value=types.SimpleNamespace(
                returncode=0, stdout='Allowed\n\n')):
            self.assertIsNone(menu.menu('Prompt', ['Allowed']))
            with self.assertRaises(ValueError): menu.entry('Prompt')




class ActionContractTests(unittest.TestCase):
    def test_native_maintenance_catalog_and_fixed_recovery_route(self):
        import importlib.util
        import pwd
        from fixture_render import rendered_path_text
        if shutil.which('nim') != '/usr/bin/nim' or not shutil.which('gcc'):
            self.skipTest('native compiler required in the isolated guest')
        native = FORKY / 'scripts/native'
        spec = importlib.util.spec_from_file_location('maintenance_native_fixture', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        reference = rendered_path_text((FORKY/'hooks/target/usr/local/bin/desktop/labwc-maintenance-menu.tmpl').read_text())
        with tempfile.TemporaryDirectory(prefix='maintenance-native-') as name:
            work = Path(name)
            work.chmod(0o755)
            identity = {}
            if os.getuid()==0:
                account=pwd.getpwnam('nobody')
                identity=dict(user=account.pw_uid,group=account.pw_gid,extra_groups=[])
            state, log, picker, action, discovery = (work/key for key in ('state','log','picker','action','discovery'))
            picker.write_text('#!/usr/bin/python3 -I\nimport json,sys\nfrom pathlib import Path\n'
                              'rows=sys.stdin.read().splitlines(); p=Path('+repr(str(state))+')\n'
                              'steps=json.loads(p.read_text()); answer=steps.pop(0); p.write_text(json.dumps(steps))\n'
                              'if answer=="CLOSE": sys.exit(3)\n'
                              'if answer=="CANCEL": sys.exit(1)\n'
                              'print(answer)\n')
            action.write_text('#!/usr/bin/python3 -I\nimport json,sys\nfrom pathlib import Path\n'
                              'Path('+repr(str(log))+').write_text(json.dumps(sys.argv[1:]))\n')
            discovery.write_text('#!/bin/sh\n[ "$*" = "--discover nvme" ] || exit 91\nprintf "/dev/nvme0\\n"\n')
            for path in (picker, action, discovery): path.chmod(0o755)
            (work/'desktop_picker_runtime.nim').write_text(rendered_path_text((native/'desktop-picker-runtime.nim').read_text()))
            (work/'reference.py').write_text(reference)
            (work/'maintenance_menu_contract.nim').write_text(compiler.emit_maintenance_contract(reference.encode()))
            source=rendered_path_text((native/'labwc-maintenance-menu.nim').read_text())
            for old,new in (('/usr/local/bin/labwc-fuzzel',picker),('/usr/local/libexec/labwc-system-action',action),
                            ('/usr/local/libexec/labwc-recovery-action',action),('/usr/local/libexec/labwc-maintenance-discovery',discovery)):
                source=source.replace(json.dumps(old),json.dumps(str(new)))
            (work/'source.nim').write_text(source)
            if identity: os.chown(work,identity['user'],identity['group'])
            release=compiler.build(work,'maintenance-menu')
            compiler.executable_admission_smoke(release,work,'maintenance-menu')
            compiler.maintenance_smoke(release,work)
            env={'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'}
            def run(steps,*args):
                state.write_text(json.dumps(steps))
                if identity: os.chown(state,identity['user'],identity['group'])
                log.unlink(missing_ok=True)
                return subprocess.run([str(release),*args],cwd=work,env=env,capture_output=True,timeout=10,**identity)
            result=run(['Overview & Health','Show System Overview','← Back','← Back'],'system')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(log.read_text()),['system-overview'])
            result=run(['Desktop & Services','Restart NetworkManager','Cancel','← Back','← Back'],'recovery')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertFalse(log.exists())
            result=run(['Desktop & Services','Restart NetworkManager','Continue with authorized recovery action','← Back','← Back'],'recovery')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(log.read_text()),['restart-networkmanager','confirmed-recovery-action'])
            result=run([], 'system','nvme-smart-health')
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(log.read_text()),['nvme-smart-health','/dev/nvme0'])
            self.assertEqual(run(['CLOSE'],'security').returncode,3)
            self.assertFalse(log.exists())

    def test_native_account_and_network_routes_use_closed_pickers(self):
        import importlib.util
        import pwd
        from fixture_render import rendered_path_text
        if shutil.which('nim') != '/usr/bin/nim' or not shutil.which('gcc'):
            self.skipTest('native compiler required in the isolated guest')
        native = FORKY / 'scripts/native'
        spec = importlib.util.spec_from_file_location('menu_native_fixture', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='fixed-native-menus-') as name:
            work = Path(name)
            work.chmod(0o755)
            identity = {}
            if os.getuid() == 0:
                account = pwd.getpwnam('nobody')
                identity = dict(user=account.pw_uid, group=account.pw_gid, extra_groups=[])
            state, log, picker, action, nmcli = (work / key for key in ('state','log','picker','action','nmcli'))
            picker.write_text('#!/usr/bin/python3 -I\nimport json,sys\nfrom pathlib import Path\n'
                              'rows=sys.stdin.read().splitlines(); p=Path(' + repr(str(state)) + ')\n'
                              'steps=json.loads(p.read_text()); answer=steps.pop(0); p.write_text(json.dumps(steps))\n'
                              'if answer=="CLOSE": sys.exit(3)\n'
                              'if answer=="CANCEL": sys.exit(1)\n'
                              'print(answer)\n')
            action.write_text('#!/usr/bin/python3 -I\nimport json,os,sys\nfrom pathlib import Path\n'
                              'Path(' + repr(str(log)) + ').write_text(json.dumps([sys.argv[1:],os.getenv("LABWC_MENU_ACTION_WAIT")]))\n')
            nmcli.write_text('#!/usr/bin/python3 -I\nprint("12345678-1234-1234-1234-123456789abc:wireguard:Example")\n')
            for path in (picker, action, nmcli):
                path.chmod(0o755)
            (work / 'desktop_picker_runtime.nim').write_text(rendered_path_text((native / 'desktop-picker-runtime.nim').read_text()))
            if identity: os.chown(work, identity['user'], identity['group'])
            env = {'PATH':'/usr/bin:/bin','LC_ALL':'C.UTF-8'}
            def run(release, steps, *args):
                state.write_text(json.dumps(steps))
                if identity: os.chown(state, identity['user'], identity['group'])
                log.unlink(missing_ok=True)
                return subprocess.run([str(release),*args],cwd=work,env=env,capture_output=True,timeout=10,**identity)
            for kind, file, backend in (
                ('users-groups-menu','labwc-users-groups-menu','labwc-security-action'),
                ('network-control-menu','labwc-network-control-menu','labwc-network-control-action'),
            ):
                source = rendered_path_text((native / (file+'.nim')).read_text())
                for old,new in (('/usr/local/bin/labwc-fuzzel',picker),('/usr/local/libexec/'+backend,action),('/usr/bin/nmcli',nmcli)):
                    source = source.replace(json.dumps(old),json.dumps(str(new)))
                (work/'source.nim').write_text(source)
                release = compiler.build(work,kind)
                compiler.executable_admission_smoke(release,work,kind)
                if kind=='users-groups-menu':
                    for label, command in load('labwc-users-groups-menu').ACTIONS.items():
                        result=run(release,[label,'← Back'])
                        self.assertEqual(result.returncode,0,result.stderr)
                        self.assertEqual(json.loads(log.read_text()),[[command],'1'])
                    self.assertEqual(run(release,['unknown']).returncode,0)
                    self.assertFalse(log.exists())
                    self.assertEqual(run(release,['CLOSE']).returncode,3)
                else:
                    identifier='12345678-1234-1234-1234-123456789abc'
                    result=run(release,[identifier+'  Example [wireguard]'],'wireguard-activate')
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(json.loads(log.read_text()),[['activate-wireguard',identifier],'1'])
                    self.assertEqual(run(release,['unknown'],'wireguard-activate').returncode,0)
                    self.assertFalse(log.exists())
                    self.assertEqual(run(release,['CLOSE'],'wireguard-activate').returncode,3)
                    self.assertEqual(run(release,['Cancel'],'dns-flush').returncode,0)
                    self.assertFalse(log.exists())
                    result=run(release,['Continue with network change'],'dns-flush')
                    self.assertEqual(result.returncode,0,result.stderr)
                    self.assertEqual(json.loads(log.read_text()),[['flush-dns-cache','confirmed-network-action'],'1'])

    def test_main_menu_has_fixed_management_route_with_strict_profile_transition(self):
        menu = load('labwc-main-menu')
        self.assertEqual(menu.ACTIONS['Computer Management'], ('/usr/local/bin/labwc-computer-management',))
        policy = profile(AA / 'desktop-wrappers', 'labwc-main-menu')
        self.assertIn('/usr/local/bin/labwc-computer-management rPx -> labwc-computer-management,', policy)

    def test_all_twenty_five_management_routes_execute_only_their_fixed_argv(self):
        menu = load('labwc-computer-management')
        routes = [route for items in menu.MENUS.values() for route in items.values()]
        # The NFS submenu adds one fixed route without replacing an existing one.
        self.assertEqual(len(set(routes)), 26)
        self.assertIn(('labwc-network-sharing',), routes)
        with mock.patch.object(menu.Path, 'is_file', return_value=False):
            for route in routes:
                expected = route if route[0].startswith('/') else ('/usr/local/bin/' + route[0], *route[1:])
                if expected[0] == '/usr/local/bin/labwc-desktop-appearance':
                    expected = ('/usr/local/bin/labwc-wayland-app', 'auto', '--', *expected)
                with self.subTest(route=route), mock.patch.object(menu.subprocess, 'run',
                        return_value=types.SimpleNamespace(returncode=7)) as run:
                    self.assertEqual(menu.run_action(route), 7)
                    self.assertEqual(run.call_args.args[0], expected)
                    self.assertNotIn('shell', run.call_args.kwargs)

    def test_every_management_local_executable_exists_and_is_staged(self):
        menu = load('labwc-computer-management')
        staging = (render_theme_defaults(payload_read_text(FORKY / 'scripts/desktop/components.sh'))
                   + render_theme_defaults(payload_read_text(FORKY / 'scripts/common/hardware-tuning.sh')))
        for entries in menu.MENUS.values():
            for route in entries.values():
                command = route[0]
                path = command if command.startswith('/') else '/usr/local/bin/' + command
                if path.startswith('/usr/local/'):
                    with self.subTest(path=path):
                        self.assertTrue(payload_source_is_file(TARGET / path.lstrip('/')))
                        self.assertIn(Path(path).name, staging)

    def test_wan_prompts_allow_text_only_after_explicit_authorization(self):
        menu = load('labwc-network-scan-menu')
        for approved in (False, True):
            with self.subTest(approved=approved), mock.patch.object(menu.desktop_runtime, 'choose_menu',
                    side_effect=[menu.WAN_APPROVAL, '203.0.113.17'] if approved else ['Cancel']) as picker, \
                    mock.patch.object(menu, 'run_network_action') as action:
                menu.run_specific_wan_scan()
                self.assertEqual(picker.call_count, 2 if approved else 1)
                self.assertFalse(picker.call_args_list[0].kwargs.get('text_input', False))
                if approved:
                    self.assertTrue(picker.call_args_list[1].kwargs['text_input'])
                    action.assert_called_once_with('nmap-common-ports', '203.0.113.17', 'authorized-wan-scan')
                else:
                    action.assert_not_called()

    def test_network_capture_discovery_is_bounded_and_read_only(self):
        menu = load('labwc-network-scan-menu')
        with tempfile.TemporaryDirectory(prefix='network-capture-menu-') as temporary:
            home = Path(temporary)
            root = home / 'Captures/network-scanning'
            root.mkdir(parents=True)
            valid = root / 'valid.pcap'
            valid.write_bytes(b'fixture')
            (root / 'indirect.pcapng').symlink_to(valid)
            (root / 'not-a-capture.txt').write_text('fixture')
            self.assertEqual(menu.capture_rows(home), [str(valid)])
        self.assertIsNone(menu.private_suggestion('203.0.113.17', host=True))
        self.assertIsNone(menu.private_suggestion('192.168.1.0/16', host=False))
        self.assertEqual(menu.private_suggestion('192.168.1.4', host=True), '192.168.1.4')

    def test_ai_picker_does_not_inherit_user_command_bindings_or_loader_environment(self):
        menu = load('labwc-ai-copilots')
        env = menu.fzf_environment({
            'HOME': '/home/example', 'TERM': 'xterm-256color',
            'FZF_DEFAULT_OPTS': '--bind=enter:execute(touch /not-run)',
            'FZF_DEFAULT_COMMAND': 'not-run', 'FZF_DEFAULT_OPTS_FILE': '/not-read',
            'PYTHONPATH': '/not-imported',
        })
        argv = menu.fzf_argv('Models', 2)
        self.assertEqual(set(env), {'HOME', 'TERM', 'PATH', 'LANG', 'LC_ALL'})
        self.assertIn('--no-ansi', argv)
        self.assertIn('--header-lines=2', argv)
        self.assertEqual(env['TERM'], 'xterm-256color')
        self.assertNotIn('PYTHONPATH', env)

    def test_ai_terminal_reader_and_writer_are_separate_nonseekable_streams(self):
        menu = load('labwc-ai-copilots')
        reader = io.StringIO('literal $HOME\n')
        writer = io.StringIO()
        writer.close = lambda: None
        with mock.patch('builtins.open', side_effect=[reader, writer]) as opened:
            self.assertEqual(menu.choose_text('Prompt', 'example'), 'literal $HOME')
        self.assertEqual([call.args[1] for call in opened.call_args_list], ['r', 'w'])
        self.assertIn('Suggestion: example', writer.getvalue())

    def test_ai_catalog_and_closed_selection_contract(self):
        menu = load('labwc-ai-copilots')
        self.assertEqual(len(menu.MENUS), 29)
        self.assertEqual(sum(len(actions) for _, actions in menu.MENUS.values()), 218)
        self.assertEqual(menu.MENUS['root'][1]['⮞ Codex'], ('menu', 'codex-root'))
        self.assertEqual(menu.MENUS['whisper-models'][1]['Change Model…'],
                         ('choose', 'whisper_model', 'whisper-set-active-model'))
        self.assertEqual(menu.MENUS['llama-models'][1]['Set Model Alias'], ('alias',))
        with mock.patch.object(menu.subprocess, 'run',
                return_value=types.SimpleNamespace(returncode=0, stdout=b'not-a-row\n')):
            with self.assertRaises(menu.MenuError):
                menu.choose_fzf_input('Models', ['valid'])
        with mock.patch.object(menu.subprocess, 'run',
                return_value=types.SimpleNamespace(returncode=130, stdout=b'')):
            self.assertIsNone(menu.choose_fzf_input('Models', ['valid']))
        with mock.patch.object(menu, 'run_action') as run:
            menu.dispatch(('run', 'llama-diagnostic', 'runtime'), Path('/home/example'))
            run.assert_called_once_with('llama-diagnostic', 'runtime')

    def test_digital_catalog_rejects_bad_later_row_and_duplicate_action_or_label(self):
        source = payload_read_text(BIN / 'labwc-digital-assets')
        self.assertTrue(source.startswith('#!/usr/bin/python3 -IB'))
        for contract in ('MAX_CATALOG_BYTES', 'MAX_CATALOG_ROWS', 'ACTION_NAME',
                         'load_catalog', 'selector', 'seen_actions', 'seen_labels',
                         'Digital Assets action catalog is malformed'):
            self.assertIn(contract, source)

    def test_power_profile_is_an_exact_closed_choice(self):
        menu = load('labwc-power-profile-menu')
        current, available = menu.profile_snapshot('  performance:\n* balanced:\n  power-saver:\n')
        self.assertEqual(current, 'balanced')
        choices = menu.profile_choices(current, available)
        self.assertEqual(choices, {'performance': 'performance', 'balanced (current)': 'balanced',
                                   'power-saver': 'power-saver'})
        for value in ('performance', 'power-saver', 'balanced (current)'):
            self.assertEqual(menu.selected_profile(value, choices), value.removesuffix(' (current)'))
        for value in ('balanced', 'performance arbitrary', 'balanced; touch /not-run', 'power-saver-extra'):
            with self.assertRaises(menu.PowerProfileError):
                menu.selected_profile(value, choices)
        self.assertEqual(menu.profile_choices('balanced', {'balanced'}), {'balanced (current)': 'balanced'})
        for listing in ('* balanced:\n* performance:\n', 'balanced:\nbalanced:\n'):
            with self.assertRaises(menu.PowerProfileError):
                menu.profile_snapshot(listing)

    def test_power_profile_menu_uses_single_list_snapshot_when_active_marker_exists(self):
        menu = load('labwc-power-profile-menu')
        with mock.patch.object(menu.os, 'access', return_value=True), \
                mock.patch.object(menu, 'query', return_value='  performance:\n* balanced:\n') as query, \
                mock.patch.object(menu.desktop_runtime, 'choose_menu', return_value='balanced (current)'), \
                mock.patch.object(menu.os, 'execv') as execute:
            self.assertEqual(menu.profile_menu(), 0)
            query.assert_called_once_with('list')
            execute.assert_not_called()
        with mock.patch.object(menu.os, 'access', return_value=True), \
                mock.patch.object(menu, 'query', side_effect=['  performance:\n  balanced:\n', 'balanced\n']) as query, \
                mock.patch.object(menu.desktop_runtime, 'choose_menu', return_value='performance'), \
                mock.patch.object(menu.os, 'execv') as execute:
            self.assertEqual(menu.profile_menu(), 0)
            self.assertEqual(query.call_args_list, [mock.call('list'), mock.call('get')])
            execute.assert_called_once_with(menu.POWERPROFILESCTL, [menu.POWERPROFILESCTL, 'set', 'performance'])

    def test_all_maintenance_and_recovery_actions_dispatch_validated_requests(self):
        import ast
        source = payload_read_text(BIN / 'labwc-maintenance-menu')
        tree = ast.parse(source)
        values = {}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in {'SYSTEM_GROUPS', 'RECOVERY_GROUPS', 'SYSTEM_ACTIONS'}:
                        values[target.id] = ast.literal_eval(node.value)
        self.assertEqual(sum(len(items) for items in values['SYSTEM_GROUPS'].values()), 42)
        self.assertEqual(sum(len(items) for items in values['RECOVERY_GROUPS'].values()), 21)
        self.assertGreaterEqual(len(values['SYSTEM_ACTIONS']), 30)
        for marker in ('confirmed-system-action', 'confirmed-recovery-action',
                       'confirmed-apparmor-profile-tool', 'confirmed-apparmor-profile-state-change'):
            self.assertIn(marker, source)

    def test_bluetooth_does_not_convert_device_picker_error_into_success(self):
        source = payload_read_text(BIN / 'labwc-bluetooth')
        self.assertIn('if result.returncode == 1:', source)
        self.assertIn('if result.returncode == 3:', source)
        self.assertIn('raise SystemExit(3)', source)
        self.assertIn('return 1', source)

    def test_cancelled_network_address_does_not_fail_the_parent_menu(self):
        menu = load('labwc-network-scan-menu')
        for responses, invoke in (
                (['Authorized WAN IPv4 host', menu.WAN_APPROVAL, None],
                 lambda: menu.run_selected_nmap_action('nmap-tls-settings', 'host')),
                ([menu.WAN_APPROVAL, None], menu.run_specific_wan_scan)):
            with mock.patch.object(menu.desktop_runtime, 'choose_menu', side_effect=responses), \
                    mock.patch.object(menu, 'run_network_action') as action:
                self.assertIsNone(invoke())
                action.assert_not_called()

    def test_confirmation_condition_cannot_swallow_picker_failure(self):
        menu = load('labwc-firewall-menu')
        with mock.patch.object(menu.desktop_runtime, 'run',
                return_value=types.SimpleNamespace(returncode=2, stdout='Apply validated firewall change\n')):
            with self.assertRaises(SystemExit) as failure:
                menu.confirm_firewall_change('Prompt')
            self.assertEqual(failure.exception.code, 2)

    def test_firewall_picker_distinguishes_back_dismissal_and_invalid_output(self):
        menu = load('labwc-firewall-menu')
        for status, output, expected in ((0, 'Allowed\n', 'Allowed'), (1, 'Allowed\n', None),
                                         (0, 'Allowed\n\n', None), (0, 'Other\n', None)):
            with self.subTest(status=status, output=output), mock.patch.object(menu.desktop_runtime, 'run',
                    return_value=types.SimpleNamespace(returncode=status, stdout=output)):
                self.assertEqual(menu.desktop_runtime.choose_menu('Prompt', ['Allowed']), expected)
        with mock.patch.object(menu.desktop_runtime, 'run',
                return_value=types.SimpleNamespace(returncode=3, stdout='')):
            with self.assertRaises(SystemExit) as dismissed:
                menu.desktop_runtime.choose_menu('Prompt', ['Allowed'])
            self.assertEqual(dismissed.exception.code, 3)

    def test_firewall_normalizes_before_confirmation_and_never_retries_uncertain_action(self):
        menu = load('labwc-firewall-menu')
        with mock.patch.object(menu.desktop_runtime, 'choose_menu', side_effect=['TCP', '00443', '192.0.2.7/24']), \
                mock.patch.object(menu, 'confirm_firewall_change', return_value=True) as confirm, \
                mock.patch.object(menu, 'run_firewall_action') as action:
            menu.add_rule('incoming', 'allow', 'ip')
            confirm.assert_called_once_with('allow incoming tcp/443 scope=ip cidr=192.0.2.0/24')
            action.assert_called_once_with('add-rule', 'incoming', 'allow', 'tcp', '443', 'ip',
                                           '192.0.2.0/24', 'confirmed-firewall-action')
        with mock.patch.object(menu.desktop_runtime, 'run',
                return_value=types.SimpleNamespace(returncode=75)) as run:
            with self.assertRaises(SystemExit) as unknown:
                menu.run_firewall_action('reset-rules', 'confirmed-firewall-action')
            self.assertEqual(unknown.exception.code, 75)
            run.assert_called_once()

    def test_firewall_private_paths_and_reciprocal_signal_policy(self):
        source = AA / 'desktop-wrappers'
        for name in ('labwc-firewall-menu', 'labwc-firewall-action'):
            self.assertTrue(payload_source_is_file(TARGET / 'usr/local/libexec' / name))
            self.assertIn(f'profile {name} /usr/local/libexec/{name}', profile(source, name))
        parent = profile(source, 'labwc-firewall-menu')
        for child in ('labwc-fuzzel', 'labwc-firewall-action'):
            self.assertIn(f'signal (send) set=(term kill) peer={child},', parent)
            self.assertIn(f'signal (receive) set=(term kill) peer=labwc-firewall-menu,', profile(source, child))
        self.assertIn('/usr/local/libexec/labwc-firewall-menu rPx -> labwc-firewall-menu,',
                      profile(source, 'labwc-maintenance-menu'))

    def test_recovery_private_dispatch_preserves_confirmation_and_unknown_result(self):
        recovery = load('labwc-recovery-action')
        self.assertEqual(len(recovery.ROOT_ACTIONS), 17)
        self.assertEqual(len(recovery.USER_ACTIONS), 4)
        for action in recovery.ROOT_ACTIONS:
            self.assertEqual(recovery.validate_request_shape([action, recovery.CONFIRMATION]),
                             (action, [recovery.CONFIRMATION]))
            with self.assertRaises(recovery.RecoveryError):
                recovery.validate_request_shape([action])
        for action in recovery.USER_ACTIONS:
            with self.assertRaises(recovery.RecoveryError):
                recovery.validate_request_shape([action, recovery.CONFIRMATION])
        with mock.patch.object(recovery.os, 'access', return_value=True), \
                mock.patch.object(recovery.subprocess, 'run', side_effect=subprocess.TimeoutExpired(['fixture'], 120)) as run:
            self.assertEqual(recovery.run_action('restart-audio', []), 75)
            run.assert_called_once()
        with mock.patch.object(recovery, 'require_helper'), \
                mock.patch.object(recovery.os, 'access', return_value=True), \
                mock.patch.object(recovery.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0)) as run:
            self.assertEqual(recovery.run_action('repair-apt', [recovery.CONFIRMATION]), 0)
            self.assertNotIn('timeout', run.call_args.kwargs)
            self.assertEqual(run.call_args.args[0],
                             [recovery.PKEXEC, recovery.ROOT_HELPER, 'repair-apt', recovery.CONFIRMATION])

    def test_adb_python_menu_replays_bounded_picker_input(self):
        menu = load('labwc-adb-menu')
        calls = []
        responses = [types.SimpleNamespace(returncode=2, stdout=''),
                     types.SimpleNamespace(returncode=0, stdout='Allowed\n')]

        def fake_run(*args, **kwargs):
            calls.append(kwargs)
            return responses.pop(0)

        with mock.patch.object(menu, '_run', side_effect=fake_run), \
                mock.patch.dict(menu.os.environ, {'LABWC_FUZZEL_MENU_WIDTH_OVERRIDE': '40'}):
            self.assertEqual(menu._picker('Prompt', ['Allowed']), 'Allowed')
        self.assertEqual([call['input_text'] for call in calls], ['Allowed\n', 'Allowed\n'])
        self.assertNotIn('LABWC_FUZZEL_MENU_WIDTH_OVERRIDE', calls[1]['environment'])

    def test_adb_python_menu_rejects_unsafe_device_serial(self):
        menu = load('labwc-adb-menu')
        with self.assertRaises(menu.MenuError):
            menu._device_rows('unsafe! device\n')

    def test_multi_file_picker_failure_cleans_its_private_lists_and_propagates(self):
        source = payload_read_text(BIN / 'labwc-digital-assets')
        self.assertIn('def choose_multiple_files', source)
        self.assertIn('return None', source)
        self.assertIn('write_private', source)
        self.assertIn('unlink(missing_ok=True)', source)

    def test_hardware_menu_rejects_backend_failure_and_nonexact_output(self):
        from hardware_native_fixture import run_driver
        for code, output, expected in ((0, 'Allowed\n', (0, 'Allowed')),
                (1, '', (0, '')), (2, '', (2, '')), (3, '', (3, '')),
                (0, 'Allowed\n\n', (2, '')), (0, ' Allowed\n', (2, ''))):
            with self.subTest(code=code, output=output):
                reply = json.loads(run_driver('picker', code, input=output).stdout)
                self.assertEqual((reply['status'], reply['value']), expected)


class AppArmorIntegrationTests(unittest.TestCase):
    def test_all_named_transitions_resolve_to_managed_or_declared_vendor_profiles(self):
        files = [p for p in AA.rglob('*') if payload_source_is_file(p)]
        sources = '\n'.join(render_theme_defaults(payload_read_text(p)) for p in files)
        names = set(re.findall(r'^\s*profile\s+([^\s{]+)', sources, re.M))
        targets = {name.removeprefix('&') for name in
                   re.findall(r'\b[rcw]*[pPcCiIuUxX]+\s+->\s+([^,\s]+)', sources)}
        # Chromium-family attachments are owned by vendor packages and adapted
        # by security.sh; nested // transitions are relative to their parent.
        missing = {name for name in targets if name not in names and '//' not in name}
        self.assertEqual(missing, {'chromium', 'microsoft-edge-stable', 'mullvad-browser'})
        security = render_theme_defaults(payload_read_text(FORKY / 'scripts/late/security.sh'))
        for name in missing: self.assertIn(name, security)

    def test_required_managed_includes_exist_and_have_installer_staging_references(self):
        security = render_theme_defaults(payload_read_text(FORKY / 'scripts/late/security.sh'))
        hardware = render_theme_defaults(payload_read_text(FORKY / 'scripts/common/hardware-tuning.sh'))
        expanded = hardware
        # These native local includes are staged from literal here-document
        # inventories, not hard-coded per-file calls. Expand only those two
        # explicitly invoked inventory functions, not every available file.
        for inventory in ('apparmor_managed_local_include_files', 'apparmor_support_local_include_files'):
            self.assertIn('for apparmor_local_include in $(' + inventory + '); do', security)
            match = re.search(r'^' + inventory + r"\(\) \{\n  cat <<'EOF'\n(.*?)\nEOF\n\}", security, re.M | re.S)
            self.assertIsNotNone(match, inventory)
            for name in match.group(1).splitlines():
                self.assertRegex(name, r'^[a-z0-9][a-z0-9._-]*$')
                expanded += security.replace('${apparmor_local_include}', name)
        for variable, values in (('hardware_bridge', ('desktop-parent', 'fuzzel-parent', 'management-parent')),
                                 ('hardware_vendor', ('intel', 'nvidia'))):
            self.assertIn('${' + variable + '}', hardware)
            for value in values:
                expanded += hardware.replace('${' + variable + '}', value)
        for path in AA.rglob('*'):
            if not payload_source_is_file(path): continue
            for optional, include in re.findall(r'^\s*#?include\s+(if exists\s+)?<([^>]+)>', render_theme_defaults(payload_read_text(path)), re.M):
                if not include.startswith(('abstractions/', 'local/')): continue
                # Check every project-owned include, regardless of its name.
                # Distribution-owned abstractions are checked by the native parser.
                if not payload_source_exists(AA / include):
                    if optional: continue
                    self.assertTrue((Path('/etc/apparmor.d') / include).is_file(), include)
                    continue
                with self.subTest(source=path.name, include=include):
                    destination = AA / include
                    if optional and not payload_source_exists(destination): continue
                    self.assertTrue(payload_source_is_file(destination), include)
                    self.assertIn(include, security + expanded)

    def test_fuzzel_cleanup_signal_has_both_confined_endpoints(self):
        sender = profile(AA / 'desktop-wrappers', 'labwc-fuzzel')
        recipient = profile(AA / 'desktop-utilities', 'desktop-launcher')
        self.assertIn('signal (send) set=(term, kill) peer=desktop-launcher,', sender)
        self.assertIn('signal (receive) set=(term, kill) peer=labwc-fuzzel,', recipient)
        self.assertIn('/usr/bin/fuzzel rPx,', sender)

    def test_ai_fzf_has_read_only_terminal_database_access(self):
        policy = profile(AA / 'desktop-wrappers', 'labwc-ai-copilots')
        for path in ('/etc/terminfo/{,**}', '/{,usr/}lib/terminfo/{,**}', '/usr/share/terminfo/{,**}'):
            self.assertIn(path + ' r,', policy)
        self.assertIn('/usr/bin/fzf rix,', policy)
        self.assertIn('abstractions/wrapper-python', policy)
        self.assertIn('labwc_desktop_runtime.py r,', policy)
        self.assertNotIn('/usr/bin/{find,fzf,id,sed,sort}', policy)
        self.assertNotIn('flags=(unconfined', policy)

    @unittest.skipUnless(shutil.which('apparmor_parser') and payload_source_is_file(Path('/etc/apparmor.d/abstractions/base')),
                         'AppArmor parser/system abstractions unavailable; source contracts still tested')
    def test_every_managed_top_level_policy_compiles_offline(self):
        with tempfile.TemporaryDirectory(prefix='menu-apparmor-') as temporary:
            base = Path(temporary) / 'apparmor.d'
            shutil.copytree('/etc/apparmor.d', base, symlinks=True)
            # Installer templates replace the installed destination. A copied
            # host policy at that name must not become a second source in this
            # disposable fixture; source-tree ambiguity remains an error.
            for template in AA.rglob('*.tmpl'):
                destination = base / template.relative_to(AA).with_name(template.name[:-5])
                destination.unlink(missing_ok=True)
            shutil.copytree(AA, base, dirs_exist_ok=True, symlinks=True)
            render_theme_tree(base)
            for path in sorted(AA.iterdir()):
                if not payload_source_is_file(path): continue
                with self.subTest(policy=path.name):
                    result = subprocess.run(payload_installed_argv(['apparmor_parser', '-Q', '-K', '-T',
                        '--base', str(base), '-I', str(base), str(base / path.name.removesuffix('.tmpl'))]),
                        text=True, capture_output=True, timeout=60)
                    self.assertEqual(result.returncode, 0, result.stderr)


class FuzzelLifecycleTests(unittest.TestCase):
    def test_term_stops_and_reaps_child_and_removes_runtime_pid(self):
        # Native Wayland display is unavailable: run the real wrapper with a
        # child executable that waits, never performs actions or starts a GUI.
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            (root / 'bin').mkdir()
            child = root / 'bin/fuzzel'
            child.write_text('#!/usr/bin/python3 -I\nimport os,signal,time\n'
                'with open(os.environ["FIXTURE_PID"], "w") as f: f.write(str(os.getpid()))\n'
                'signal.signal(signal.SIGTERM, lambda *_: exit(0))\nwhile True: time.sleep(.02)\n')
            child.chmod(0o700)
            (root / 'config/fuzzel').mkdir(parents=True)
            for name in ('fuzzel.ini', 'menu.ini', 'launcher.ini'):
                (root / 'config/fuzzel' / name).write_text('[main]\n')
            environment = {'PATH': str(root/'bin') + ':/usr/bin:/bin',
                'HOME': str(root), 'XDG_CONFIG_HOME': str(root/'config'), 'XDG_RUNTIME_DIR': str(root),
                'LABWC_FUZZEL_MANAGED_ICONS': '0', 'LABWC_MENU_BACKEND': 'fuzzel',
                **geometry_environment(),
                'FIXTURE_PID': str(root/'child.pid')}
            wrapper = wrapper_script(root, child)
            process = subprocess.Popen(payload_installed_argv(['/usr/bin/python3', '-I', '-B', str(wrapper), 'menu', '--dmenu']),
                env=environment, stdin=subprocess.DEVNULL, stdout=subprocess.PIPE, stderr=subprocess.PIPE)
            try:
                deadline = time.monotonic() + 5
                while not payload_source_exists(root/'child.pid') and process.poll() is None and time.monotonic() < deadline:
                    time.sleep(.02)
                if not payload_source_exists(root/'child.pid'):
                    output, errors = process.communicate(timeout=2)
                    self.fail('fixture child did not start: ' + errors.decode())
                child_pid = int(render_theme_defaults(payload_read_text(root/'child.pid')))
                for name in ('labwc-fuzzel.lock', 'labwc-fuzzel.pid'):
                    self.assertEqual((root/name).stat().st_mode & 0o777, 0o600)
                for arguments, expected in ((['launcher'], 0), (['menu', '--dmenu'], 3)):
                    # A duplicate hotkey/click is bounded and leaves the real
                    # flock holder and its child/PID intact. No Wayland mock
                    # can substitute for this kernel file-lock contention.
                    duplicate = subprocess.run(['/usr/bin/python3', '-I', '-B', str(wrapper), *arguments],
                        env=environment, stdin=subprocess.DEVNULL,
                        capture_output=True, timeout=2)
                    self.assertEqual(duplicate.returncode, expected, duplicate.stderr.decode())
                    self.assertEqual(duplicate.stdout, b'')
                    self.assertEqual(duplicate.stderr, b'')
                    self.assertIsNone(process.poll())
                    self.assertEqual((root/'labwc-fuzzel.pid').read_text(encoding='utf-8').strip(), str(child_pid))
                    self.assertEqual((root/'child.pid').read_text(encoding='utf-8').strip(), str(child_pid))
                process.send_signal(signal.SIGTERM)
                output, errors = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 143, errors.decode())
                self.assertFalse(payload_source_exists(root/'labwc-fuzzel.pid'))
                # The persistent lock pathname is not itself a held lock.
                with (root/'labwc-fuzzel.lock').open('a', encoding='utf-8') as lock:
                    fcntl.flock(lock, fcntl.LOCK_EX | fcntl.LOCK_NB)
                with self.assertRaises(ProcessLookupError): os.kill(child_pid, 0)
            finally:
                if process.poll() is None:
                    process.kill()
                    process.communicate(timeout=2)
                if payload_source_exists(root/'child.pid'):
                    try: os.kill(int(render_theme_defaults(payload_read_text(root/'child.pid'))), signal.SIGTERM)
                    except ProcessLookupError: pass


if __name__ == '__main__':
    unittest.main()
