"""Forky mate-polkit compatibility, native-session lifetime and package selection.

Source fixtures only; never executed under the repository static-only boundary.
All helper calls in these cases are mocked; no APT or systemd fixture is retained.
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

import contextlib
import io
import os
from pathlib import Path
import stat
import subprocess
from types import ModuleType, SimpleNamespace
import unittest
from unittest import mock

SEED = Path(__file__).resolve().parents[1]
TARGET = SEED / 'hooks/target'
HELPER = TARGET / 'usr/local/libexec/desktop/labwc-polkit-agent'
UNIT = TARGET / 'etc/systemd/desktop/user/labwc-polkit-agent.service'
DESKTOP = TARGET / 'usr/local/share/desktop/applications/labwc-polkit-agent.desktop.tmpl'


def load_helper():
    source = HELPER.read_text(encoding='utf-8')
    for name, value in {'DIR_USR': '/usr', 'DIR_USR_LIBEXEC': '/usr/libexec',
                        'DIR_USR_LOCAL_LIBEXEC': '/usr/local/libexec'}.items():
        source = source.replace('__INSTALLER_PATH_' + name + '__', value)
    module = ModuleType('polkit_agent_fixture')
    exec(compile(source, str(HELPER), 'exec'), module.__dict__)
    return module


def metadata(version='1.26.1-4+b1', depends=None, state='installed'):
    depends = depends if depends is not None else 'libgtk-3-0t64, libpolkit-agent-1-0, polkitd'
    return f'{state}\n{version}\n{depends}\n'


class AgentGuardTests(unittest.TestCase):
    def setUp(self):
        self.m = load_helper()

    def test_valid_mate_polkit_metadata_is_accepted(self):
        for version in ('1.26.1-4+b1', '1.28.0-1'):
            with self.subTest(version=version):
                self.assertEqual(self.m.check_metadata(metadata(version)), version)

    def test_malformed_or_incomplete_metadata_is_rejected(self):
        for record in ('', 'installed\n1.26.1-4\n', metadata(state='unpacked'),
                       metadata(version='1;true'), metadata(depends='libc6')):
            with self.subTest(record=record), self.assertRaises(ValueError):
                self.m.check_metadata(record)

    def valid_info(self, path, target):
        kind = stat.S_IFREG if path == target else stat.S_IFDIR
        return SimpleNamespace(st_mode=kind | 0o755, st_uid=0)

    def test_binary_requires_exact_debian_ownership(self):
        target = self.m.CANDIDATE_BINARIES[0]
        for owner in (f'mate-polkit: {target}\n',
                      f'mate-polkit:amd64: {target}\n',
                      f'mate-polkit-bin: {target}\n'):
            with mock.patch.object(Path, 'lstat', lambda path: self.valid_info(path, target)), \
                 mock.patch.object(self.m, 'package_query', return_value=owner):
                self.m.check_binary(target)
        for owner in (f'other: {target}', f'local diversion from: {target}',
                      f'mate-polkit: {target}\nother: {target}'):
            with mock.patch.object(Path, 'lstat', lambda path: self.valid_info(path, target)), \
                 mock.patch.object(self.m, 'package_query', return_value=owner), \
                 self.assertRaises(ValueError):
                self.m.check_binary(target)

    def test_binary_and_parents_cannot_be_symlinked_writable_or_unowned(self):
        target = self.m.CANDIDATE_BINARIES[0]
        for bad_path in (*target.parents, target):
            for bad in (SimpleNamespace(st_mode=stat.S_IFLNK | 0o777, st_uid=0),
                        SimpleNamespace(st_mode=stat.S_IFREG | 0o777, st_uid=0),
                        SimpleNamespace(st_mode=stat.S_IFDIR | 0o775, st_uid=0),
                        SimpleNamespace(st_mode=stat.S_IFREG | 0o4755, st_uid=0),
                        SimpleNamespace(st_mode=stat.S_IFREG | 0o755, st_uid=1000)):
                def info(path):
                    return bad if path == bad_path else self.valid_info(path, target)
                with self.subTest(path=bad_path, info=bad), mock.patch.object(Path, 'lstat', info), \
                     mock.patch.object(self.m, 'package_query') as query, self.assertRaises(ValueError):
                    self.m.check_binary(target)
                query.assert_not_called()

    def test_package_query_is_read_only_absolute_and_bounded(self):
        with mock.patch.object(self.m.subprocess, 'run', return_value=SimpleNamespace(stdout='record')) as run:
            self.assertEqual(self.m.package_query('-W', 'mate-polkit'), 'record')
        self.assertEqual(run.call_args.args[0], ['/usr/bin/dpkg-query', '-W', 'mate-polkit'])
        self.assertEqual(run.call_args.kwargs['timeout'], 5)
        self.assertTrue(run.call_args.kwargs['check'])
        self.assertEqual(run.call_args.kwargs['env']['LC_ALL'], 'C')
        self.assertNotIn('shell', run.call_args.kwargs)

    def test_read_only_check_does_not_require_or_start_a_session(self):
        target = self.m.CANDIDATE_BINARIES[0]
        with mock.patch.object(self.m, 'check', return_value=('1.26.1-4', target)), \
             mock.patch.object(self.m.os, 'execve') as execute, \
             mock.patch.dict(os.environ, {}, clear=True), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(self.m.main(['--check']), 0)
        execute.assert_not_called()

    def test_exec_replaces_guard_with_mate_polkit_and_wayland_environment(self):
        target = self.m.CANDIDATE_BINARIES[0]
        env = {'LABWC_SESSION_OWNER': 'desktop', 'XDG_SESSION_TYPE': 'wayland',
               'WAYLAND_DISPLAY': 'wayland-1', 'XDG_RUNTIME_DIR': '/run/user/1000',
               'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/1000/bus',
               'DISPLAY': ':0', 'XAUTHORITY': '/tmp/should-not-be-used',
               'DESKTOP_AUTOSTART_ID': 'stale-autostart-id',
               'GDK_BACKEND': 'x11'}
        with mock.patch.dict(os.environ, env, clear=True), \
             mock.patch.object(self.m, 'check', return_value=('1.26.1-4', target)), \
             mock.patch.object(self.m.os, 'execve', side_effect=SystemExit(0)) as execute, \
             self.assertRaises(SystemExit):
            self.m.main(['--exec'])
        binary, argv, launched = execute.call_args.args
        self.assertEqual(binary, str(target))
        self.assertEqual(argv, [binary])
        self.assertEqual(launched['GDK_BACKEND'], 'wayland')
        self.assertEqual(launched['GTK_USE_PORTAL'], '0')
        self.assertEqual(launched['DBUS_SESSION_BUS_ADDRESS'], env['DBUS_SESSION_BUS_ADDRESS'])
        for key in ('DISPLAY', 'XAUTHORITY', 'DESKTOP_AUTOSTART_ID', 'QSG_RHI_BACKEND', 'QMLSCENE_DEVICE'):
            self.assertNotIn(key, launched)
        self.assertEqual(env['GDK_BACKEND'], 'x11')

    def test_non_desktop_or_non_wayland_launch_is_rejected(self):
        for env in ({}, {'LABWC_SESSION_OWNER': 'greeter'},
                    {'LABWC_SESSION_OWNER': 'desktop', 'XDG_SESSION_TYPE': 'x11'},
                    {'LABWC_SESSION_OWNER': 'desktop', 'XDG_SESSION_TYPE': 'wayland'}):
            with mock.patch.dict(os.environ, env, clear=True), self.assertRaises(ValueError):
                self.m.launch_environment()

    def test_invalid_package_timeout_and_usage_do_not_start_or_loop(self):
        for failure in (ValueError('missing mate-polkit'), OSError('missing package'),
                        subprocess.TimeoutExpired('dpkg-query', 5)):
            with mock.patch.object(self.m, 'check', side_effect=failure), \
                 mock.patch.object(self.m.os, 'execve') as execute, contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(self.m.main(['--exec']), 78)
            execute.assert_not_called()
        with mock.patch.object(self.m, 'check') as check, contextlib.redirect_stderr(io.StringIO()):
            self.assertEqual(self.m.main(['--exec', '--other-agent']), 78)
            self.assertEqual(self.m.main([]), 78)
        check.assert_not_called()


class AgentWiringTests(unittest.TestCase):
    def test_forky_desktops_select_mate_polkit_without_hyprpolkitagent_pin(self):
        root = SEED.parent / 'forky'
        for tier in ('base', 'medium', 'full'):
            text = (root / 'classes/class-select/role/desktop' / (tier + '.cfg')).read_text()
            self.assertIn('mate-polkit', text.split())
            self.assertNotIn('hyprpolkitagent', text.split())
            self.assertNotIn('lxqt-policykit', text.split())
        self.assertFalse((root / 'hooks/target/etc/apt/desktop/preferences.d/10-hyprpolkitagent.pref').exists())

    def test_native_session_and_bounded_failure_contract_remain(self):
        session = UNIT.read_text()
        for line in ('Requisite=labwc-session.target', 'PartOf=labwc-session.target',
                     'ConditionEnvironment=LABWC_SESSION_OWNER=desktop',
                     'ConditionEnvironment=XDG_SESSION_TYPE=wayland',
                     'ExecCondition=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-session-check session-ready',
                     'ExecStart=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-polkit-agent --exec',
                     'RestartPreventExitStatus=78', 'KillMode=control-group',
                     'StartLimitBurst=5', 'TimeoutStopSec=10s',
                     'Environment=GDK_BACKEND=wayland',
                     'UnsetEnvironment=DISPLAY XAUTHORITY DESKTOP_AUTOSTART_ID',
                     'UMask=0077', 'LimitCORE=0', 'Slice=session.slice'):
            self.assertIn(line, session)
        self.assertNotIn('Environment=DESKTOP_AUTOSTART_ID', session)
        self.assertNotIn('NoNewPrivileges=yes', session)
        self.assertNotIn('PrivateUsers=yes', session)
        desktop = DESKTOP.read_text()
        self.assertIn('labwc-polkit-agent.service', desktop)
        self.assertIn('StartupWMClass=polkit-mate-authentication-agent-1', desktop)
