"""Unexecuted desktop guard fixtures; no compositor or host helper access.

All paths, metadata replies and executables belong to a private fixture tree.
The Unix socket is an inert filesystem object: nothing connects or listens.
"""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from pathlib import Path
from contextlib import ExitStack, contextmanager, redirect_stderr
import io
import ast
import json
import os
import re
import shlex
import socket
import stat
import struct
import subprocess
import sys
import tempfile
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock
from fixture_render import render_scalar_fixture, rendered_path_text
from payload_fixture import source_path


TARGET = Path(__file__).resolve().parents[1] / 'hooks/target'
SOURCE = source_path(TARGET / 'usr/local/libexec/labwc-window-switcher')
LIBEXEC = TARGET / 'usr/local/libexec'


def target_source(relative):
    return source_path(TARGET / relative)


def target_text(relative):
    with tempfile.TemporaryDirectory(prefix='waybar-target-render-') as temporary:
        return render_scalar_fixture(target_source(relative), Path(temporary)).decode('utf-8')


class FixedShellArgumentFixtures(unittest.TestCase):
    def test_synchronous_desktop_lifecycle_policy_handoffs(self):
        sources = {
            'wrappers': target_source('etc/apparmor.d/desktop-wrappers.tmpl').read_text(),
            'session': target_source('etc/apparmor.d/labwc-session').read_text(),
            'menus': target_source('etc/apparmor.d/waybar-menus').read_text(),
            'calendars': target_source('etc/apparmor.d/calendars').read_text(),
        }

        def profile(source, name):
            return sources[source].split(f'profile {name} ', 1)[1].split('\n}', 1)[0]

        def has_signal(policy, direction, signal, peer):
            for line in policy.splitlines():
                match = re.fullmatch(r'\s*signal \(([^)]+)\) set=\(([^)]+)\) peer=([^,]+|\{[^}]+\}),',
                                     line)
                if (match and direction in match[1].replace(',', ' ').split()
                        and signal in match[2].replace(',', ' ').split()
                        and peer in match[3].strip('{}').split(',')):
                    return True
            return False

        edges = (
            ('session', 'waybar', 'session', 'labwc-waybar-run', True),
            ('session', 'waybar', 'session', 'labwc-waybar-menu', True),
            ('session', 'waybar', 'calendars', 'labwc-calendar-popup-control', True),
            ('session', 'waybar', 'session', 'wpctl', True),
            ('session', 'waybar', 'wrappers', 'labwc-app', True),
            ('session', 'waybar', 'wrappers', 'labwc-generic-app', True),
            ('session', 'waybar', 'wrappers', 'labwc-terminal', True),
            ('wrappers', 'labwc-idle-toggle', 'wrappers', 'labwc-output-watch', True),
            ('session', 'session-controls', 'wrappers', 'labwc-output-watch', False),
            ('session', 'session-controls', 'wrappers', 'labwc-lock', False),
            ('wrappers', 'labwc-swaylock', 'wrappers', 'labwc-wallpaper-save', False),
            ('wrappers', 'labwc-swaylock', 'session', 'session-controls', False),
            ('wrappers', 'labwc-greeter-output', 'session', 'session-controls', True),
            ('wrappers', 'labwc-system-menu-action', 'session', 'session-controls', True),
            ('wrappers', 'labwc-system-menu-action', 'session', 'wpctl', True),
            ('wrappers', 'labwc-system-menu-action', 'session', 'labwc-wlsunset', True),
            ('wrappers', 'labwc-system-menu-action', 'menus', 'labwc-notifications', True),
        )
        for parent_source, parent, child_source, child, bounded in edges:
            with self.subTest(parent=parent, child=child):
                caller, callee = profile(parent_source, parent), profile(child_source, child)
                self.assertTrue(has_signal(caller, 'receive', 'chld', child))
                self.assertTrue(has_signal(callee, 'send', 'chld', parent))
                if bounded:
                    self.assertTrue(has_signal(caller, 'send', 'kill', child))
                    self.assertTrue(has_signal(callee, 'receive', 'kill', parent))
        dispatcher = profile('wrappers', 'labwc-system-menu-action')
        self.assertIn('__INSTALLER_PATH_DIR_USR__/bin/wpctl rpx -> wpctl,', dispatcher)

    def test_power_paths_retain_exact_backend_permissions(self):
        source = target_source('etc/apparmor.d/desktop-wrappers.tmpl').read_text()
        def profile(name):
            return source.split(f'profile {name} ', 1)[1].split('\n}', 1)[0]
        admin = profile('labwc-admin-action')
        self.assertIn('unix (bind) type=stream addr="@*/bus/busctl/busctl",', admin)
        self.assertIn('signal (receive) set=(hup int term kill) peer=unconfined,', admin)
        self.assertIn('owner __INSTALLER_PATH_DIR_RUN_USER__/[0-9]*/wayland-[0-9]* rw,', profile('labwc-session-state'))
        self.assertIn('unix (bind) type=stream addr="@*/bus/loginctl/",', profile('labwc-admin-action-worker'))
        self.assertIn('peer={labwc-admin-action,labwc-greeter-power}', profile('labwc-admin-action-root'))
        self.assertIn('peer=labwc-greeter-power,', profile('greetd-power-action'))
        self.assertIn('peer=labwc-greeter-power,', profile('greetd-power-action-root'))
        self.assertIn('peer={greetd-power-action,greetd-power-action-root,labwc-admin-action-root,unconfined}', profile('labwc-greeter-power'))

    def test_fixed_status_trampoline_has_strict_policy_transitions_and_lifecycle(self):
        contract = json.loads((Path(__file__).resolve().parents[1] /
                               'scripts/native/waybar-status-contract.json').read_text())
        executables = {argv[0] for argv in contract['commands']}
        session = target_source('etc/apparmor.d/labwc-session').read_text()
        wrappers = target_source('etc/apparmor.d/desktop-wrappers.tmpl').read_text()
        waybar = session.split('profile waybar ', 1)[1].split('\n}', 1)[0]
        policies = (session, wrappers,
                    target_source('etc/apparmor.d/waybar-menus').read_text(),
                    target_source('etc/apparmor.d/tomat').read_text())
        for executable in sorted(executables):
            name = executable.rsplit('/', 1)[1]
            with self.subTest(executable=executable):
                named = f'{executable} rPx -> {name},'
                automatic = f'{executable} rPx,'
                self.assertTrue(named in waybar or automatic in waybar)
                if automatic in waybar:
                    attachment = f'profile {name} {executable} flags='
                    self.assertEqual(sum(policy.count(attachment) for policy in policies), 1)
        for name in ('labwc-waybar-state', 'labwc-capture', 'labwc-brightness-control',
                     'labwc-bluetooth', 'labwc-keyboard-layout'):
            with self.subTest(profile=name):
                child = wrappers.split(f'profile {name} ', 1)[1].split('\n}', 1)[0]
                self.assertIn('signal (receive) set=(term kill) peer=waybar,', child)
                self.assertIn('signal (send) set=(chld) peer=waybar,', child)
                for operation, signals in (('send', 'term kill'), ('receive', 'chld')):
                    prefix = f'signal ({operation}) set=({signals}) peer='
                    self.assertTrue(any(name in line.partition('peer=')[2].strip('{},').split(',')
                                        for line in waybar.splitlines() if prefix in line))

    def test_every_configured_trampoline_status_call_crosses_the_shell_and_allowlist(self):
        seed = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix='waybar-status-shell-') as temporary:
            root = Path(temporary)
            import runpy
            source = seed / 'scripts/native/waybar-status-contract.json'
            build = runpy.run_path(str(seed / 'scripts/native/build-waybar-run.py'))
            trampoline = build['load_status_contract'](render_scalar_fixture(source, root))
            sink = root / 'argument sink'
            sink.write_text('#!/usr/bin/python3 -IB\nimport json,os,sys\n'
                            'with open(os.environ["ARGV_RESULT"],"w") as f: json.dump(sys.argv[1:],f)\n')
            sink.chmod(0o700)
            count = 0
            for module in sorted((seed / 'hooks/target/etc/skel-desktop/.config/waybar/modules').glob('*.tmpl')):
                if 'labwc-waybar-exec ' not in module.read_text():
                    continue
                for entry in json.loads(render_scalar_fixture(module, root)).values():
                    command = entry.get('exec', '')
                    prefix = '/usr/local/libexec/labwc-waybar-exec '
                    if not command.startswith(prefix):
                        continue  # Launcher state has its own read-only LuaJIT owner.
                    result = root / 'arguments.json'
                    subprocess.run(['/bin/sh', '-eu', '-c', command.replace(prefix, shlex.quote(str(sink)) + ' ', 1)],
                                   cwd=root, env={'PATH': '/usr/bin:/bin', 'HOME': str(root / 'home ;literal'),
                                                  'ARGV_RESULT': str(result), 'TMPDIR': str(root),
                                                  'TMP': str(root), 'TEMP': str(root)}, check=True, timeout=5)
                    arguments = json.loads(result.read_text())
                    with self.subTest(module=module.name):
                        self.assertTrue(trampoline.command(arguments))
                        with self.assertRaises(ValueError):
                            trampoline.command(arguments + ['extra'])
                    count += 1
            self.assertGreaterEqual(count, 6)
            with self.assertRaises(ValueError):
                trampoline.command(['/usr/local/libexec/labwc-waybar-state', 'status', 'power'])
            self.assertTrue(
                trampoline.command(['/usr/local/libexec/labwc-waybar-state', 'status', 'wayscriber']))

    def test_rendered_cpu_memory_commands_cross_the_real_shell_without_expansion(self):
        seed = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix='waybar-shell-') as temporary:
            root = Path(temporary)
            runner_path = seed / 'hooks/target/usr/local/libexec/desktop/labwc-waybar-run'
            runner = ModuleType('fixed_shell_runner')
            exec(compile(render_scalar_fixture(runner_path, root), str(runner_path), 'exec'), vars(runner))
            sink = root / 'argument sink'
            sink.write_text('#!/usr/bin/python3 -IB\nimport json,os,sys\n'
                            'with open(os.environ["ARGV_RESULT"],"w") as f: json.dump(sys.argv[1:],f)\n')
            sink.chmod(0o700)
            for button in ('cpu', 'memory'):
                source = seed / ('hooks/target/etc/skel-desktop/.config/waybar/modules/' + button + '.tmpl')
                value = json.loads(render_scalar_fixture(source, root))[button]
                command = value['on-click-release']
                self.assertTrue(command.startswith('/usr/local/libexec/labwc-waybar-run '))
                command = command.replace('/usr/local/libexec/labwc-waybar-run', shlex.quote(str(sink)), 1)
                for home in ('home with spaces', "home [literal] ;$(false) ' !"):
                    result = root / 'arguments.json'
                    subprocess.run(['/bin/sh', '-eu', '-c', command], cwd=root,
                                   env={'PATH': '/usr/bin:/bin', 'HOME': str(root / home),
                                        'ARGV_RESULT': str(result), 'TMPDIR': str(root),
                                        'TMP': str(root), 'TEMP': str(root)}, check=True, timeout=5)
                    arguments = json.loads(result.read_text())
                    normalized, output_class = runner.normalize_command(arguments)
                    self.assertIsNone(output_class)
                    self.assertEqual(normalized, ('/usr/local/bin/labwc-terminal', '-e', 'btop', '--config',
                                                  '~/.config/btop/btop-' + button + '.conf'))
                    for bad in (arguments + ['extra'], arguments + [';', 'false'],
                                ['--', '/usr/local/bin/../bin/labwc-terminal', *normalized[1:]],
                                ['--', '/usr/local/bin/labwc-terminal-modified', *normalized[1:]],
                                ['--', *normalized[:-1], str(root / 'arbitrary.conf')]):
                        with self.assertRaises(ValueError):
                            runner.normalize_command(bad)


def load_helper(name):
    # The legacy popup is an isolated historical oracle, never an installed asset.
    legacy_oracles = {'labwc-waybar-menu': 'waybar-popup-legacy-oracle.py',
                      'labwc-waybar-exec': 'waybar-status-legacy-oracle.py'}
    path = (Path(__file__).parent / 'fixtures' / legacy_oracles[name]
            if name in legacy_oracles else source_path(LIBEXEC / name))
    module = ModuleType('fixture_' + name.replace('-', '_').replace('.', '_'))
    module.__file__ = str(path)
    with tempfile.TemporaryDirectory(prefix='waybar-helper-render-') as temporary:
        rendered = render_scalar_fixture(path, Path(temporary))
    exec(compile(rendered, str(path), 'exec'), module.__dict__)
    return module


class ConfiguredFootCloseFixtures(unittest.TestCase):
    # Terminal argv parity is covered by the production Nim compiler fixture.
    def test_real_transient_only_accepts_identity_bound_cpu_memory_close(self):
        seed = Path(__file__).resolve().parents[1]
        with tempfile.TemporaryDirectory(prefix='configured-foot-') as temporary:
            root = Path(temporary)
            library = root / 'library'
            package = seed / 'hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_managed_app'
            for source in sorted([*package.rglob('*.py'), *package.rglob('*.py.tmpl')]):
                target = library / 'labwc_managed_app' / source.relative_to(package).as_posix().removesuffix('.tmpl')
                target.parent.mkdir(parents=True, exist_ok=True)
                target.write_bytes(render_scalar_fixture(source, root))
            cases = []
            identity = '01234567' + 'a' * 24
            for button in ('cpu', 'memory'):
                for home in ('/home/fixture', "/home/with spaces ;$(literal) ! ' [punctuation]"):
                    title = 'Labwc-' + ('CPU' if button == 'cpu' else 'Memory') + '-' + identity[:8]
                    environment = {'HOME': home, 'LABWC_WAYBAR_STATE_BUTTON': button,
                                   'LABWC_WAYBAR_ACTION_ID': identity, 'LABWC_TERMINAL_TITLE': title}
                    arguments = ['/usr/bin/foot', '--title', title, '-e', '/usr/bin/env',
                                 'XDG_CONFIG_HOME=' + home + '/.config/btop/profiles/' + button, 'btop']
                    cases.append((arguments, environment, True))
                    for argv, changes in (
                        (arguments + ['extra'], {}),
                        ([arguments[0] + '-modified', *arguments[1:]], {}),
                        ([*arguments[:5], 'XDG_CONFIG_HOME=' + home + '/.config/btop/profiles/../' + button, 'btop'], {}),
                        ([*arguments[:5], 'XDG_CONFIG_HOME=/arbitrary', 'btop'], {}),
                        (arguments, {'LABWC_WAYBAR_ACTION_ID': 'f' * 32}),
                        (arguments, {'LABWC_TERMINAL_TITLE': title + 'x'}),
                        (arguments, {'HOME': '/home/../fixture'}),
                        ([*arguments[:4], 'sh', '-c', 'exit 1'], {}),
                    ):
                        cases.append((argv, {**environment, **changes}, False))
            probe = root / 'probe.py'
            probe.write_text("import json,sys\nfrom unittest import mock\n"
                             "sys.path.insert(0,sys.argv[1])\n"
                             "from labwc_managed_app import generic\n"
                             "result=[]\n"
                             "with mock.patch.object(generic,'assert_launch_allowed'), "
                             "mock.patch.object(generic,'menu_action_wait_arguments',return_value=[]):\n"
                             " for arguments,environment,_ in json.load(sys.stdin):\n"
                             "  result.append(generic.transient_argv('wayland','auto',arguments,environment))\n"
                             "print(json.dumps(result))\n")
            result = subprocess.run([sys.executable, '-I', '-B', str(probe), str(library)],
                                    input=json.dumps(cases), text=True, capture_output=True,
                                    env={'PATH': '/usr/bin:/bin', 'HOME': str(root),
                                         'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root)},
                                    check=True, timeout=15)
            replies = json.loads(result.stdout)
            self.assertEqual(len(replies), len(cases))
            for (arguments, environment, expected), command in zip(cases, replies):
                with self.subTest(arguments=arguments, title=environment['LABWC_TERMINAL_TITLE']):
                    self.assertEqual('--property=SuccessExitStatus=1' in command, expected)
                    self.assertNotIn('--property=SuccessExitStatus=230', command)
                    self.assertNotIn('--property=SuccessExitStatus=7', command)
                    self.assertEqual('--property=PartOf=labwc-session.target waybar.service' in command, expected)
                    for name in ('LABWC_WAYBAR_STATE_BUTTON', 'LABWC_WAYBAR_ACTION_ID', 'LABWC_TERMINAL_TITLE'):
                        self.assertNotIn('--setenv=' + name, command)
                    if expected:
                        for operation, phase in (('ExecStartPre', 'start'), ('ExecStopPost', 'cleanup')):
                            self.assertIn('--property=' + operation + '=/usr/local/libexec/labwc-waybar-state '
                                          + phase + ' ' + environment['LABWC_WAYBAR_STATE_BUTTON']
                                          + ' ' + identity, command)


class DesktopRuntimeIdentityFixtures(unittest.TestCase):
    def invoke(self, name, *, directory_mode=0o700, directory_owner=1000,
               directory_type=stat.S_IFDIR, socket_mode=0o666, socket_owner=1000,
               socket_type=stat.S_IFSOCK, socket_links=1):
        helper = load_helper(name)
        metadata = {
            '/run/user/1000': SimpleNamespace(st_mode=directory_type | directory_mode,
                                              st_uid=directory_owner, st_nlink=8),
            '/run/user/1000/bus': SimpleNamespace(st_mode=socket_type | socket_mode,
                                                  st_uid=socket_owner, st_nlink=socket_links),
        }
        def lstat(path):
            self.assertIn(str(path), metadata)  # No fallback to host filesystem.
            return metadata[str(path)]
        gi = ModuleType('gi')
        gi.require_version = mock.Mock()
        repository = ModuleType('gi.repository')
        repository.Gio = repository.GLib = repository.GLibUnix = object()
        gi.repository = repository
        with ExitStack() as stack:
            stack.enter_context(mock.patch.object(helper.os, 'getuid', return_value=1000))
            stack.enter_context(mock.patch.object(helper.os, 'geteuid', return_value=1000))
            stack.enter_context(mock.patch.object(Path, 'lstat', lstat))
            stack.enter_context(mock.patch.dict(os.environ, {
                'LABWC_SESSION_OWNER': 'desktop', 'XDG_SESSION_TYPE': 'wayland',
                'XDG_RUNTIME_DIR': '/run/user/1000', 'WAYLAND_DISPLAY': 'wayland-0',
            }, clear=True))
            if name == 'labwc-waybar-events.tmpl':
                stack.enter_context(mock.patch.dict(sys.modules, {'gi': gi, 'gi.repository': repository}))
                reader = stack.enter_context(mock.patch.object(helper, 'Reader'))
                reader.return_value.run.return_value = 0
                return helper.main(['notifications'])
            stack.enter_context(mock.patch.object(helper.pwd, 'getpwuid',
                return_value=SimpleNamespace(pw_dir='/home/fixture', pw_name='fixture')))
            return helper.environment()

    def test_private_runtime_accepts_bus_socket_modes_for_status_controls(self):
        for name in ('labwc-waybar-events.tmpl', 'labwc-notifications.tmpl'):
            for mode in (0o600, 0o660, 0o700, 0o666, 0o755, 0o777):
                with self.subTest(helper=name, mode=oct(mode)):
                    result = self.invoke(name, socket_mode=mode)
                    if isinstance(result, dict):
                        self.assertEqual(result['DBUS_SESSION_BUS_ADDRESS'], 'unix:path=/run/user/1000/bus')
                    else:
                        self.assertEqual(result, 0)

    def test_unsafe_identity_is_rejected_before_bus_or_gtk_access(self):
        cases = (
            {'directory_mode': 0o755}, {'directory_owner': 1001},
            {'directory_type': stat.S_IFLNK}, {'socket_owner': 1001},
            {'socket_type': stat.S_IFREG}, {'socket_type': stat.S_IFLNK},
            {'socket_links': 2},
        )
        for name in ('labwc-waybar-events.tmpl', 'labwc-notifications.tmpl'):
            for case in cases:
                with self.subTest(helper=name, case=case), self.assertRaises(Exception) as raised:
                    self.invoke(name, **case)
                self.assertEqual(type(raised.exception).__name__,
                                 'ValueError' if name == 'labwc-waybar-events.tmpl' else 'Error')



@unittest.skipUnless(os.access('/usr/bin/luajit', os.X_OK), 'packaged LuaJIT required')
class TaskviewRuntimeFixtures(unittest.TestCase):
    def invoke(self, *, foreign_directory=False, directory_mode=0o700,
               foreign_socket=False, socket_links=1, runtime_mismatch=False,
               directory_alias=False, socket_kind='socket', socket_mode=0o755,
               display='wayland-0', owner='desktop', session_type='wayland'):
        root_guest = os.geteuid() == 0
        uid = 65534 if root_guest else os.getuid()
        if not root_guest and (foreign_directory or foreign_socket):
            self.skipTest('foreign ownership cases require the isolated root guest')
        with tempfile.TemporaryDirectory(prefix='taskview-fixture-') as name:
            root = Path(name)
            root.chmod(0o755)
            runtime = root / str(uid)
            actual = root / 'actual-runtime' if directory_alias else runtime
            actual.mkdir(mode=0o700)
            endpoint = actual / 'wayland-0'
            if socket_kind == 'socket':
                with socket.socket(socket.AF_UNIX) as inert:
                    inert.bind(str(endpoint))
            elif socket_kind == 'file':
                endpoint.write_bytes(b'not a socket')
            else:
                target = actual / 'actual-socket'
                with socket.socket(socket.AF_UNIX) as inert:
                    inert.bind(str(target))
                endpoint.symlink_to(target)
            if socket_kind != 'alias':
                endpoint.chmod(socket_mode)
                if root_guest:
                    os.chown(endpoint, uid - 1 if foreign_socket else uid, uid)
            if socket_links > 1:
                os.link(endpoint, actual / 'second-link')
            if root_guest:
                os.chown(actual, uid - 1 if foreign_directory else uid, uid)
            actual.chmod(directory_mode)
            if directory_alias:
                runtime.symlink_to(actual, target_is_directory=True)
            wtype = root / 'wtype'
            wtype.write_text('#!/bin/sh\nprintf "%s\\n" "$@"\n')
            wtype.chmod(0o755)
            wrapper = root / 'switcher.lua'
            source = rendered_path_text(SOURCE.read_text())
            wrapper.write_text(source.replace('"/run/user"', json.dumps(str(root)))
                               .replace('"/usr/bin/wtype"', json.dumps(str(wtype))))
            wrapper.chmod(0o644)
            environment = {
                'PATH': '/usr/bin:/bin', 'HOME': str(root),
                'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                'LABWC_SESSION_OWNER': owner, 'XDG_SESSION_TYPE': session_type,
                'XDG_RUNTIME_DIR': str(root / str(uid + 1) if runtime_mismatch else runtime),
                'WAYLAND_DISPLAY': display,
                'LUA_INIT': 'error("must not execute")',
            }

            def drop():
                os.setgroups([])
                os.setgid(uid)
                os.setuid(uid)

            return subprocess.run(['/usr/bin/luajit', '-E', str(wrapper)],
                                  env=environment, preexec_fn=drop if root_guest else None,
                                  text=True, capture_output=True, timeout=5)

    def test_private_parent_accepts_compositor_socket_permissions(self):
        for mode in (0o600, 0o660, 0o700, 0o755, 0o777):
            with self.subTest(mode=oct(mode)):
                result = self.invoke(socket_mode=mode)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.splitlines(), ['-P', 'F13', '-p', 'F13'])

    def test_unsafe_runtime_or_endpoint_never_reaches_key_dispatch(self):
        cases = (
            {'runtime_mismatch': True}, {'directory_alias': True},
            {'directory_mode': 0o755}, {'socket_kind': 'file'},
            {'socket_kind': 'alias'}, {'socket_links': 2},
            {'display': '../wayland-0'}, {'display': 'wayland..0'},
            {'display': 'wayland/0'}, {'display': ''},
            {'owner': 'greeter'}, {'session_type': 'x11'},
        )
        for case in cases:
            with self.subTest(case=case):
                result = self.invoke(**case)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')

    @unittest.skipUnless(os.geteuid() == 0, 'requires isolated root ownership fixture')
    def test_foreign_directory_or_endpoint_is_rejected(self):
        for case in ({'foreign_directory': True}, {'foreign_socket': True}):
            with self.subTest(case=case):
                result = self.invoke(**case)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, '')


class WaybarDescriptorFixtures(unittest.TestCase):
    """Mock the descriptor syscall; never close a fixture runner descriptor."""

    def test_volume_presets_accept_only_fixed_sink_levels_and_a_unity_limit(self):
        helper = load_helper('labwc-waybar-run')
        prefix = ['/usr/bin/wpctl', 'set-volume', '@DEFAULT_AUDIO_SINK@']
        for level in ('25%', '45%', '65%', '85%', '100%'):
            command = [*prefix, level, '--limit', '1.0']
            self.assertEqual(helper.normalize_command(['--', *command]),
                             (tuple(command), None))
        rejected = [
            [*prefix, level, '--limit', '1.0']
            for level in ('0%', '40%', '101%', '25%+', '65%;id')
        ] + [
            [*prefix, '25%'],
            [*prefix, '25%', '--limit', '1.2'],
            [*prefix, '25%', '--limit', '1.0', '--mute'],
            ['/usr/bin/wpctl', 'set-volume', '@DEFAULT_AUDIO_SOURCE@', '25%', '--limit', '1.0'],
        ]
        for command in rejected:
            with self.subTest(command=command), self.assertRaises(ValueError):
                helper.normalize_command(['--', *command])

    def test_both_wrappers_use_a_valid_c_int_endpoint_without_procfs(self):
        for name in ('labwc-waybar-run', 'labwc-waybar-exec'):
            helper = load_helper(name)
            def closerange(first, end):
                # Model CPython's argument conversion, which rejects
                # sys.maxsize on the 64-bit target before calling close_range.
                if not -(2**31) <= end <= 2**31 - 1:
                    raise OverflowError('Python int too large to convert to C int')
                self.assertEqual(first, 3)
                self.assertEqual(end, 2**31 - 1)
            with self.subTest(helper=name), \
                    mock.patch.object(helper.os, 'closerange', side_effect=closerange) as close, \
                    mock.patch.object(helper.os, 'listdir', side_effect=AssertionError('procfs discovery')):
                helper.close_inherited_fds()
            close.assert_called_once()

    def test_exec_wrapper_removes_loader_and_gui_injection_variables(self):
        helper = load_helper('labwc-waybar-exec')
        captured = {}
        with mock.patch.object(helper, 'command', return_value=('/usr/local/libexec/labwc-waybar-battery',)), \
                mock.patch.object(helper, 'close_inherited_fds'), \
                mock.patch.object(helper.os, 'getuid', return_value=1000), \
                mock.patch.object(helper.os, 'geteuid', return_value=1000), \
                mock.patch.object(helper.os, 'execve', side_effect=lambda path, argv, env: captured.update(
                    path=path, argv=argv, env=env)), \
                mock.patch.dict(helper.os.environ, {
                    'LD_PRELOAD': '/tmp/fixture.so', 'PYTHONPATH': '/tmp/fixture',
                    'GTK_MODULES': 'fixture', 'DISPLAY': ':99', 'WAYLAND_DISPLAY': 'wayland-0',
                }, clear=True):
            helper.main(['labwc-waybar-battery'])
        self.assertEqual(captured['argv'], ('/usr/local/libexec/labwc-waybar-battery',))
        self.assertNotIn('LD_PRELOAD', captured['env'])
        self.assertNotIn('PYTHONPATH', captured['env'])
        self.assertNotIn('GTK_MODULES', captured['env'])
        self.assertNotIn('DISPLAY', captured['env'])
        self.assertEqual(captured['env']['WAYLAND_DISPLAY'], 'wayland-0')


class WaybarSeparationFixtures(unittest.TestCase):
    """Source-only cases; native execution remains prohibited."""


    def test_every_native_menu_leaf_has_one_scoped_action(self):
        import xml.etree.ElementTree as ET
        root = TARGET / 'etc/skel-desktop/.config/waybar'
        count = 0
        for path in sorted((root / 'modules').glob('*.tmpl')):
            # This checks authored leaf/action identity. The native fixture
            # separately exercises the complete producer and final rendering.
            text = rendered_path_text(path.read_text(encoding='utf-8'))
            text = re.sub(r'__[A-Z0-9_]+__(?=\s*[,}\]])', '0', text)
            for entry in json.loads(text).values():
                if 'menu-file' not in entry:
                    continue
                relative = entry['menu-file'].removeprefix('~/.config/waybar/')
                self.assertRegex(relative, r'^gtk/[a-z-]+\.xml$')
                tree = ET.fromstring((root / (relative + '.tmpl')).read_text())
                ids = [item.get('id') for item in tree.iter('object')
                       if item.get('class') == 'GtkMenuItem'
                       and item.find('./child[@type="submenu"]') is None]
                self.assertEqual(len(ids), len(set(ids)))
                self.assertEqual(set(ids), set(entry['menu-actions']))
                for action in entry['menu-actions'].values():
                    argv = shlex.split(action)
                    self.assertEqual(argv[0], '/usr/local/libexec/labwc-waybar-run')
                    self.assertEqual(argv[:argv.index('--')], ['/usr/local/libexec/labwc-waybar-run'])
                count += 1
        self.assertGreater(count, 0)


class PopupIdentityFixtures(unittest.TestCase):
    """Historical oracle and current XML; GTK/processes are mocked in the guest."""

    def test_popup_data_is_bounded_and_reads_the_current_file(self):
        helper = load_helper('labwc-waybar-menu')
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            path = root / 'menu.xml'
            path.write_text('first')
            path.chmod(0o600)
            self.assertEqual(helper.read_regular(path, 8), 'first')
            replacement = root / 'replacement'
            replacement.write_text('second')
            replacement.chmod(0o600)
            os.replace(replacement, path)
            self.assertEqual(helper.read_regular(path, 8), 'second')
            with self.assertRaises(ValueError):
                helper.read_regular(path, 5)
            alias = root / 'alias'
            os.link(path, alias)
            with self.assertRaises(ValueError):
                helper.read_regular(path, 8)
            alias.unlink()
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                helper.read_regular(alias, 8)
            fifo = root / 'fifo'
            os.mkfifo(fifo, 0o600)
            with self.assertRaises(ValueError):
                helper.read_regular(fifo, 8)
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                helper.read_regular(path, 8)
            path.chmod(0o600)
            path.write_bytes(b'\xff')
            with self.assertRaises(UnicodeError):
                helper.read_regular(path, 8)

    def test_tomat_popup_keeps_preset_labels_stable_without_rewriting_the_asset(self):
        import xml.etree.ElementTree as ET
        helper = load_helper('labwc-waybar-menu')
        source = TARGET / 'etc/skel-desktop/.config/waybar/gtk/tomat-menu.xml.tmpl'
        tree = ET.fromstring(source.read_text())
        # Icon decoding belongs to the GTK fixture. Keep this check limited to
        # the actual menu's preset labels and preserve its action identities.
        for parent in tree.iter():
            for child in list(parent):
                if child.get('class') == 'GtkImage':
                    parent.remove(child)
        with tempfile.TemporaryDirectory() as temporary:
            path = Path(temporary) / 'tomat-menu.xml'
            path.write_text(ET.tostring(tree, encoding='unicode'))
            before = path.read_bytes()
            xml, _icons = helper.prepared_menu_xml(path)
            prepared_menu = ET.fromstring(xml)
            for identity, expected in (('tomat_25_label', '25 / 5'),
                                       ('tomat_50_label', '50 / 10'),
                                       ('tomat_90_label', '90 / 15')):
                label = prepared_menu.find(f".//object[@id='{identity}']/property[@name='label']")
                self.assertEqual(label.text, expected)
            self.assertEqual(path.read_bytes(), before)

    def toolkit(self, xml):
        import xml.etree.ElementTree as ET

        class Item:
            def __init__(self, identity, submenu=False):
                self.identity, self.submenu, self.callbacks = identity, submenu, {}

            def get_name(self):
                return 'GtkMenuItem'  # CSS name deliberately differs from XML ID.

            def get_submenu(self):
                return object() if self.submenu else None

            def connect(self, event, callback, *data):
                self.callbacks[event] = (callback, data)

        class Separator(Item):
            pass

        class Menu:
            def __init__(self, identity, _submenu=False):
                self.identity, self.callbacks = identity, {}

            def connect(self, event, callback, *data):
                self.callbacks[event] = (callback, data)

            def popdown(self):
                for event in ('deactivate', 'selection-done', 'hide'):
                    if event in self.callbacks:
                        callback, data = self.callbacks[event]
                        callback(self, *data)

            def popup_at_pointer(self, _event):
                pass

        objects = {}
        for element in ET.fromstring(xml).iter('object'):
            kind, identity = element.get('class'), element.get('id')
            if kind in ('GtkMenu', 'GtkMenuItem', 'GtkSeparatorMenuItem'):
                cls = Menu if kind == 'GtkMenu' else Separator if kind == 'GtkSeparatorMenuItem' else Item
                objects[identity] = cls(identity, element.find('./child[@type="submenu"]') is not None)
        builder = SimpleNamespace(add_from_string=lambda _xml: None,
                                  get_object=objects.get, get_objects=lambda: list(objects.values()))
        gtk = SimpleNamespace(Menu=Menu, MenuItem=Item, SeparatorMenuItem=Separator,
                              Buildable=SimpleNamespace(get_name=lambda obj: obj.identity),
                              Builder=lambda: builder,
                              CssProvider=lambda: SimpleNamespace(load_from_path=lambda _path: None),
                              StyleContext=SimpleNamespace(add_provider_for_screen=lambda *_args: None),
                               STYLE_PROVIDER_PRIORITY_USER=800,
                               get_current_event=lambda: None,
                              main_level=lambda: 1, main_quit=mock.Mock())
        glib = SimpleNamespace(PRIORITY_DEFAULT=0, child_watch_add=mock.Mock(),
                               idle_add=mock.Mock())
        gdk = SimpleNamespace(Screen=SimpleNamespace(get_default=lambda: object()),
                              EventType=SimpleNamespace(BUTTON_PRESS=4))
        return (gdk, glib, gtk, None), objects

    def popup(self, button):
        helper = load_helper('labwc-waybar-menu')
        root = TARGET / 'etc/skel-desktop/.config/waybar'
        text = rendered_path_text((root / 'modules' / (button + '.tmpl')).read_text())
        module = json.loads(re.sub(r'__[A-Z0-9_]+__(?=\s*[,}\]])', '0', text))
        entry = module['custom/' + button]
        xml = (root / 'gtk' / (button + '-menu.xml.tmpl')).read_text()
        # Identity/dispatch fixtures isolate icon decoding; native fixtures
        # separately exercise recoverable pixbuf loading and the fallback.
        helper.prepared_menu_xml = lambda _path: (xml, [])
        toolkit, objects = self.toolkit(xml)
        actions = {key: helper.fixed_action(value) for key, value in entry['menu-actions'].items()}
        popup = helper.Popup(toolkit, button, Path('fixture.xml'), Path('fixture.css'), actions)
        # Native layer-shell anchoring is exercised in the disconnected GTK
        # guest; these fixtures isolate builder identity and dispatch ordering.
        popup.prepare_surfaces = mock.Mock()
        return helper, popup, objects

    def test_all_four_action_maps_use_builder_leaf_ids_not_css_names(self):
        for button in ('notifications', 'power', 'tomat', 'wayscriber'):
            with self.subTest(button=button):
                _helper, popup, objects = self.popup(button)
                popup.activate()
                bound = {identity for identity, obj in objects.items() if 'activate' in obj.callbacks}
                self.assertEqual(bound, set(popup.actions))
                for identity in bound:
                    self.assertEqual(objects[identity].callbacks['activate'][1], (identity,))
                popup.actions['not_an_xml_leaf'] = ['/not-executed']
                with self.assertRaisesRegex(ValueError, 'leaves'):
                    popup.activate()

    def test_popdown_clears_exact_marker_but_waits_for_one_child_result(self):
        helper, popup, objects = self.popup('wayscriber')
        popup.activate()
        child = SimpleNamespace(pid=1234, returncode=None)
        with mock.patch.dict(os.environ, {'LABWC_WAYBAR_ACTION_ID': 'a' * 32}, clear=True), \
                mock.patch.object(helper.subprocess, 'run') as clear, \
                mock.patch.object(helper.subprocess, 'Popen', return_value=child) as start:
            action_id = next(iter(popup.actions))
            popup.action(objects[action_id], action_id)
            popup.action(objects[action_id], action_id)
            self.assertEqual(start.call_count, 1)
            self.assertEqual(clear.call_count, 1)
            self.assertEqual(clear.call_args.args[0][-3:], ['cleanup', 'wayscriber', 'a' * 32])
            self.assertFalse(popup.done)
            popup.Gtk.main_quit.assert_not_called()
            popup.action_done(child.pid, 1 << 8)
            self.assertEqual(popup.status, 3)
            self.assertEqual(child.returncode, 1)
            popup.Gtk.main_quit.assert_called_once()

    def test_dismissal_and_marker_failure_have_distinct_results(self):
        for error, status in ((None, 0), (OSError('fixture failure'), 3)):
            _helper, popup, _objects = self.popup('wayscriber')
            with mock.patch.dict(os.environ, {'LABWC_WAYBAR_ACTION_ID': 'b' * 32}, clear=True), \
                    mock.patch.object(subprocess, 'run', side_effect=error) as clear, redirect_stderr(io.StringIO()):
                popup.dismiss()
                if error is None:
                    self.assertFalse(popup.done)
                    popup.dismissed()
                popup.dismiss()  # Later GTK close/destroy callbacks must not retry.
                clear.assert_called_once()
            self.assertTrue(popup.done)
            self.assertEqual(popup.status, status)

    def test_gtk_deactivation_before_activation_does_not_discard_action(self):
        helper, popup, objects = self.popup('wayscriber')
        popup.activate()
        child = SimpleNamespace(pid=1234, returncode=None)
        with mock.patch.dict(os.environ, {'LABWC_WAYBAR_ACTION_ID': 'c' * 32}, clear=True), \
                mock.patch.object(helper.subprocess, 'run') as clear, \
                mock.patch.object(helper.subprocess, 'Popen', return_value=child) as start:
            # GTK 3.24 gtk_menu_shell_activate_item deactivates before
            # gtk_widget_activate emits the leaf's activation signal.
            popup.menu.popdown()
            self.assertFalse(popup.done)
            self.assertTrue(popup.dismiss_pending)
            popup.GLib.idle_add.assert_called_once_with(popup.dismissed)
            action_id = next(iter(popup.actions))
            popup.action(objects[action_id], action_id)
            popup.dismissed()
            self.assertFalse(popup.done)
            start.assert_called_once()
            clear.assert_called_once()
            popup.action_done(child.pid, 0)
            self.assertEqual(popup.status, 0)

    def test_menu_grab_routes_anchor_click_through_its_release(self):
        helper, popup, _objects = self.popup('wayscriber')
        popup.activate()
        anchor = SimpleNamespace(hide=mock.Mock(), destroy=mock.Mock())
        popup.windows = [anchor]
        event = SimpleNamespace(button=1, x=100, y=100)
        with mock.patch.dict(os.environ, {'LABWC_WAYBAR_ACTION_ID': 'e' * 32}, clear=True), \
                mock.patch.object(helper.subprocess, 'run') as clear, \
                mock.patch.object(popup.Gtk, 'get_event_widget', create=True, return_value=anchor):
            self.assertTrue(popup.menu_button_press(popup.menu, event))
            self.assertEqual(popup.buttons, {1})
            clear.assert_not_called()
            self.assertTrue(popup.menu_button_release(popup.menu, event))
            self.assertEqual(popup.buttons, set())
            clear.assert_called_once()
            popup.dismissed()
            self.assertTrue(popup.done)
            self.assertEqual(popup.status, 0)


class WaybarMenuSourceFixtures(unittest.TestCase):

    def test_interactive_modules_enable_waybar_cursor(self):
        root = TARGET / 'etc/skel-desktop/.config/waybar/modules'
        expected = {
            'backlight', 'battery', 'clock', 'cpu', 'disk', 'lock', 'memory',
            'notifications', 'power', 'pulseaudio', 'tomat', 'wayscriber',
        }
        for path in sorted(root.glob('*.tmpl')):
            text = path.read_text(encoding='utf-8')
            rendered = re.sub(r'__[A-Z0-9_]+__', '0', text)
            value = json.loads(rendered)
            for module_name, configuration in value.items():
                with self.subTest(file=path.name, module=module_name):
                    if path.stem in expected:
                        self.assertIs(configuration.get('cursor'), True)

    @staticmethod
    def dispatcher():
        path = target_source('usr/local/libexec/labwc-system-menu-action')
        module = ModuleType('system_menu_fixture')
        module.__file__ = str(path)
        with tempfile.TemporaryDirectory(prefix='fixed-dispatcher-render-') as temporary:
            rendered = render_scalar_fixture(path, Path(temporary))
        exec(compile(rendered, str(path), 'exec'), module.__dict__)
        return module

    def test_status_and_reload_actions_do_not_restart_services(self):
        helper = self.dispatcher()
        for key, action in (('help_waybar_status', 'waybar-status'),
                            ('help_crystal_dock_status', 'dock-status'),
                            ('session_show_idle_dpms', 'idle-status')):
            self.assertEqual(helper.COMMANDS[key], ('/usr/local/libexec/labwc-system-action', action))
        self.assertEqual(helper.COMMANDS['help_reload_waybar'],
                         ('/usr/bin/systemctl', '--user', '--no-block', 'reload', 'waybar.service'))

    def test_capture_menu_uses_controller_actions_and_allows_new_clipboard_ownership(self):
        helper = self.dispatcher()
        for key, action in (('capture_ocr', 'ocr-capture'), ('capture_ocr_last', 'ocr-last'),
                            ('capture_open_folder', 'open-folder'), ('capture_copy_last_path', 'copy-last-path')):
            self.assertEqual(helper.COMMANDS[key], ('/usr/local/bin/labwc-capture', action))
        root = TARGET / 'etc/skel-desktop/.config/waybar'
        entry = json.loads((root / 'modules/system.tmpl').read_text())['custom/settings']
        self.assertNotIn('capture_copy_last_path', entry['menu-actions'])
        self.assertIn('capture_screenshot_full', entry['menu-actions'])
        launcher = load_helper('labwc-waybar-run')
        identifiers = [SimpleNamespace(hex='a' * 32), SimpleNamespace(hex='b' * 32)]
        with mock.patch.object(launcher.uuid, 'uuid4', side_effect=identifiers):
            first = launcher.systemd_command(('/usr/local/bin/labwc-capture', 'record-full'), None)
            second = launcher.systemd_command(('/usr/local/bin/labwc-capture', 'record-full'), None)
        self.assertNotEqual(next(x for x in first if x.startswith('--unit=')),
                            next(x for x in second if x.startswith('--unit=')))
        for command in (first, second):
            self.assertIn('--property=ExitType=cgroup', command)
            self.assertIn('--property=KillMode=control-group', command)
            self.assertIn('--property=PartOf=labwc-session.target waybar.service', command)
            self.assertIn(
                '--property=ConditionPathExists=!/run/user/' + str(os.getuid())
                + '/labwc-session-closing', command)
            self.assertNotIn('--no-block', command)

    def test_system_and_reminder_labels_use_matching_reviewed_workflows(self):
        helper = self.dispatcher()
        expected = {
            'system_cpu_load': ('/usr/local/libexec/labwc-system-action', 'cpu-load'),
            'system_battery_power': ('/usr/local/libexec/labwc-system-action', 'battery-power'),
            'connectivity_listening_ports': ('/usr/local/libexec/labwc-system-action', 'network-listening'),
            'connectivity_veth_lease': ('/usr/local/libexec/labwc-system-action', 'network-namespace'),
            'help_wayland_output_info': ('/usr/local/bin/labwc-terminal', '-e', '/usr/bin/wlr-randr'),
            'help_test_audio': ('/usr/local/bin/labwc-terminal', '-e', '/usr/bin/paplay',
                                '/usr/share/sounds/freedesktop/stereo/alarm-clock-elapsed.oga'),
            'reminder_upcoming': ('/usr/local/libexec/labwc-reminder-manager', '--upcoming'),
            'reminder_overdue': ('/usr/local/libexec/labwc-reminder-manager', '--overdue'),
            'reminder_mark_selected_complete': ('/usr/local/libexec/labwc-reminder-manager', '--complete-selected'),
            'reminder_edit_selected': ('/usr/local/libexec/labwc-reminder-manager', '--edit-selected'),
            'reminder_delete_selected': ('/usr/local/libexec/labwc-reminder-manager', '--delete-selected'),
            'reminder_clear_expired': ('/usr/local/libexec/labwc-reminder-manager', '--clear-expired'),
        }
        for key, command in expected.items():
            with self.subTest(key=key):
                self.assertEqual(helper.COMMANDS[key], command)

    def test_reminder_manager_routes_have_real_filters_and_selected_operations(self):
        activation = (Path(__file__).resolve().parents[1] /
                      'scripts/native/calendar/activation.nim').read_text()
        routes = (Path(__file__).resolve().parents[1] /
                  'scripts/native/calendar/window_route.nim').read_text()
        for flag in ('--upcoming', '--overdue', '--complete-selected', '--edit-selected',
                     '--delete-selected', '--clear-expired'):
            self.assertIn(flag, activation)
        self.assertIn('filter=upcomingLocal', routes)
        self.assertIn('filter=overdueLocal', routes)
        self.assertIn('filter=archiveExpiredLocal', routes)
        self.assertIn('of "labwc-reminder-manager":', routes)

    def test_interactive_delegate_replaces_dispatcher_without_foreground_timer(self):
        helper = self.dispatcher()
        env = {'HOME': '/fixture/home', 'PATH': '/usr/bin:/bin'}
        for action in ('reminder_manager', 'display_appearance', 'help_main_menu'):
            with self.subTest(action=action), \
                    mock.patch.object(helper, 'desktop_environment', return_value=env), \
                    mock.patch.object(helper.os, 'chdir') as chdir, \
                    mock.patch.object(helper.os, 'execvpe', side_effect=StopIteration) as execute, \
                    mock.patch.object(helper.subprocess, 'run', side_effect=AssertionError('unexpected child')):
                with self.assertRaises(StopIteration):
                    helper.main([action])
                chdir.assert_called_once_with('/fixture/home')
                command = helper.COMMANDS[action]
                execute.assert_called_once_with(command[0], command, env)

    def test_mute_feedback_recognizes_wpctl_bracketed_state(self):
        helper = self.dispatcher()
        for output, expected in (('Volume: 0.40 [MUTED]\n', True), ('Volume: 0.40\n', False)):
            with mock.patch.object(helper.subprocess, 'run',
                                   return_value=SimpleNamespace(returncode=0, stdout=output)):
                self.assertIs(helper.audio_muted({'HOME': '/fixture/home'}, '@DEFAULT_AUDIO_SINK@'), expected)

    @staticmethod
    def network_menu():
        path = target_source('usr/local/bin/labwc-network-control-menu')
        module = ModuleType('network_menu_fixture')
        module.__file__ = str(path)
        runtime = ModuleType('labwc_desktop_runtime')
        rendered = target_text('usr/local/bin/labwc-network-control-menu')
        with mock.patch.dict(sys.modules, {'labwc_desktop_runtime': runtime}):
            exec(compile(rendered, str(path), 'exec'), module.__dict__)
        return module

    def test_wireguard_native_actions_keep_selected_identity_and_failure_result(self):
        helper = self.network_menu()
        selected = 'aabbccdd-1234-5678-9876-001122334455'
        for verb, state in (('activate', 'saved'), ('deactivate', 'active')):
            with self.subTest(verb=verb), \
                    mock.patch.object(helper, 'choose_connection', return_value=selected) as choose, \
                    mock.patch.object(helper, 'network_action', return_value=4) as backend:
                self.assertEqual(helper.single_action('wireguard-' + verb), 4)
                choose.assert_called_once_with('wireguard', state)
                backend.assert_called_once_with(verb + '-wireguard', selected)
        with mock.patch.object(helper, 'choose_connection', return_value=None), \
                mock.patch.object(helper, 'network_action') as backend:
            self.assertEqual(helper.single_action('wireguard-activate'), 0)
            backend.assert_not_called()

    def test_dns_restore_requires_confirmation_and_never_reports_backend_failure_as_success(self):
        helper = self.network_menu()
        selected = 'aabbccdd-1234-5678-9876-001122334455'
        for confirmed in (False, True):
            with self.subTest(confirmed=confirmed), \
                    mock.patch.object(helper, 'choose_connection', return_value=selected), \
                    mock.patch.object(helper, 'confirm', return_value=confirmed), \
                    mock.patch.object(helper, 'network_action', return_value=1) as backend:
                self.assertEqual(helper.single_action('dns-restore'), 1 if confirmed else 0)
                if confirmed:
                    backend.assert_called_once_with('restore-automatic-dns', selected, 'confirmed-network-action')
                else:
                    backend.assert_not_called()

    def test_network_picker_dismissal_is_distinct_from_backend_status_three(self):
        helper = self.network_menu()
        with mock.patch.object(helper, 'run', return_value=SimpleNamespace(returncode=3, stdout='')):
            with self.assertRaises(SystemExit) as closed:
                helper.picker(['entry'], 'Select')
            self.assertEqual(closed.exception.code, 3)
            with redirect_stderr(io.StringIO()) as diagnostics:
                self.assertEqual(helper.network_action('activate-wireguard', 'fixture-uuid'), 1)
            self.assertIn('status 3', diagnostics.getvalue())

    def test_network_timeout_propagates_uncertain_outcome_without_retry(self):
        helper = self.network_menu()
        with mock.patch.object(helper, 'run', side_effect=subprocess.TimeoutExpired(['fixture'], 1)) as run, \
                redirect_stderr(io.StringIO()):
            self.assertEqual(helper.network_action('activate-wireguard', 'fixture-uuid'), 4)
            run.assert_called_once()


class AppArmorExecutePermissionFixtures(unittest.TestCase):
    """Exercise the static check against private policy text, without a parser."""

    def check_policy(self, rule):
        checker = Path(__file__).resolve().parents[3] / 'tools/post_change_check.py'
        tree = ast.parse(checker.read_text(encoding='utf-8'), filename=str(checker))
        function = next(node for node in tree.body
                        if isinstance(node, ast.FunctionDef) and node.name == 'check_apparmor')
        with tempfile.TemporaryDirectory(prefix='apparmor-rule-fixture-') as name:
            root = Path(name)
            target = root / 'target'
            policy = target / 'etc/apparmor.d/fixture'
            policy.parent.mkdir(parents=True)
            policy.write_text('profile fixture {\n  ' + rule + '\n}\n', encoding='utf-8')
            namespace = {'Path': Path, 're': re, 'ROOT': root, 'TARGET_ROOT': target,
                         '_read_text': lambda path: path.read_text(encoding='utf-8')}
            exec(compile(ast.Module(body=[function], type_ignores=[]), str(checker), 'exec'), namespace)
            errors, counts = [], {}
            namespace['check_apparmor']([policy], errors, counts)
            self.assertEqual(counts['apparmor_files'], 1)
            return errors

    def test_allow_directory_execute_requires_a_qualifier(self):
        for rule in ('owner /run/user/[0-9]*/ rwx,', 'audit owner /fixture/** x,',
                     'allow "/fixture path/tool" rx, # invalid allow execution'):
            with self.subTest(rule=rule):
                errors = self.check_policy(rule)
                self.assertEqual(len(errors), 1)
                self.assertIn('execution qualifier', errors[0])

    def test_qualified_execution_and_explicit_deny_execute_are_valid(self):
        for rule in ('owner /run/user/[0-9]*/ rw,', '/usr/bin/helper rix,',
                     '/fixture/tool rPx -> fixture-child,', '/fixture/tool pux,',
                     'deny owner @{HOME}/Downloads/** x,', 'audit deny /fixture/** rwx,'):
            with self.subTest(rule=rule):
                self.assertEqual(self.check_policy(rule), [])

# Calendar state, recurrence, delivery and GTK activation are exercised by
# the actual native binaries in test_calendar_native_core.py.
