"""Offline regressions for the supplied September 11 installed-system failures.

Audit coverage checks the scoped source rules and masks, not kernel enforcement.
No test starts host services, rewrites installed applications or loads policy.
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

from payload_fixture import installed_argv as payload_installed_argv, source_exists as payload_source_exists, source_is_file as payload_source_is_file, source_stat as payload_source_stat
from payload_fixture import python_library
from native_environment_fixture import base_environment, encode_environment, initial_environment, late_environment
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text

from collections import Counter
from contextlib import ExitStack
import importlib.util
import json
import os
from pathlib import Path
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock
import xml.etree.ElementTree as ET

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'
PACKAGE = python_library(TARGET / 'usr/local/lib/python3/dist-packages', historical_managed_apps=True)
sys.path.insert(0, str(PACKAGE))
from labwc_managed_app import generic, runtime, session


def load_sync():
    path = TARGET / 'usr/local/libexec/labwc-sync-application-launchers'
    module = types.ModuleType('installed_failure_sync')
    module.__file__ = str(path)
    exec(compile(payload_read_bytes(path), str(path), 'exec'), module.__dict__)
    return module


class AutostartPermissionTests(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        self.addCleanup(self.tmp.cleanup)
        self.home = Path(self.tmp.name)
        self.parent = self.home / '.config/autostart'
        self.parent.mkdir(parents=True, mode=0o700)
        (self.home / '.config').chmod(0o700)
        self.file = self.parent / 'bitwarden.desktop'
        self.file.write_text('[Desktop Entry]\nType=Application\nName=Bitwarden\nExec=/opt/Bitwarden/bitwarden\n')
        self.file.chmod(0o660)
        self.sync = load_sync()
        self.uid, self.gid = os.geteuid(), os.getegid()

    def adopt(self):
        return self.sync.normalize_bitwarden_autostart_mode(
            str(self.home), str(self.file), self.file.lstat(), self.uid, self.gid)

    def test_private_owner_created_0660_is_adopted_as_0600(self):
        self.assertTrue(self.adopt())
        self.assertEqual(stat.S_IMODE(payload_source_stat(self.file).st_mode), 0o600)
        self.assertFalse(self.adopt())

    def test_hardlink_is_not_adopted(self):
        os.link(self.file, self.parent / 'other')
        with self.assertRaises(RuntimeError):
            self.adopt()
        self.assertEqual(stat.S_IMODE(payload_source_stat(self.file).st_mode), 0o660)

    def test_group_accessible_parent_is_not_adopted(self):
        self.parent.chmod(0o770)
        with self.assertRaises(RuntimeError):
            self.adopt()

    def test_wrong_owner_is_not_adopted(self):
        with self.assertRaises(RuntimeError):
            self.sync.normalize_bitwarden_autostart_mode(
                str(self.home), str(self.file), self.file.lstat(), self.uid + 1, self.gid)

    def test_replaced_inode_is_not_adopted(self):
        before = self.file.lstat()
        self.file.rename(self.parent / 'old')
        self.file.write_text('different')
        self.file.chmod(0o660)
        with self.assertRaises(RuntimeError):
            self.sync.normalize_bitwarden_autostart_mode(
                str(self.home), str(self.file), before, self.uid, self.gid)

    def test_symlink_is_rejected_before_synchronizing(self):
        self.file.rename(self.parent / 'original')
        self.file.symlink_to('original')
        with self.assertRaises(RuntimeError):
            self.sync.synchronize_bitwarden_autostart(str(self.home), self.uid, self.gid, None)

    def test_general_reader_still_rejects_writable_input(self):
        with self.assertRaises(RuntimeError):
            self.sync.read_regular_text(str(self.file), {self.uid})

    def test_world_writable_file_is_not_normalized(self):
        self.file.chmod(0o666)
        self.assertFalse(self.adopt())
        with self.assertRaises(RuntimeError):
            self.sync.read_regular_text(str(self.file), {self.uid})


class NativeSessionBusTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        self.bus = self.root / 'bus'
        # Socket metadata is a syscall-boundary fixture. The execution
        # platform forbids bind(), including for private Unix socket tests.
        # No bus or service is created or contacted by these unit tests.
        self.bus.write_text('socket metadata fixture', encoding='utf-8')
        self.socket_metadata = True
        self.socket_owner = os.getuid()
        self.socket_paths = {str(self.bus)}
        original_lstat = os.lstat
        def metadata(path, *args, **kwargs):
            result = original_lstat(path, *args, **kwargs)
            if str(path) in self.socket_paths and self.socket_metadata and stat.S_ISREG(result.st_mode):
                values = list(result)
                values[0] = stat.S_IFSOCK | 0o600
                values[4] = self.socket_owner
                return os.stat_result(values)
            return result
        self.enterContext(mock.patch.object(runtime.os, 'lstat', side_effect=metadata))
        self.enterContext(mock.patch.object(runtime, 'current_user_runtime_dir', return_value=str(self.root)))
        self.enterContext(mock.patch.object(session, 'current_user_runtime_dir', return_value=str(self.root)))
        self.enterContext(mock.patch.object(session, 'current_user_home', return_value='/home/fixture'))
        self.enterContext(mock.patch.object(session, 'current_user_name', return_value='fixture'))
        self.enterContext(mock.patch.dict(os.environ, {}, clear=True))

    def environment(self):
        return session.managed_session_unit_environment('vivaldi', require_session_owner=False,
                                                     native_bus_fallback=True)

    def test_named_parent_does_not_repeat_account_or_socket_discovery(self):
        with mock.patch.dict(os.environ, {'HOME': '/foreign', 'USER': 'foreign',
            'XDG_RUNTIME_DIR': '/foreign', 'WAYLAND_DISPLAY': 'wayland-7'}, clear=True), \
             mock.patch.object(session, 'current_user_home', side_effect=AssertionError('duplicate NSS')), \
             mock.patch.object(session, 'current_user_runtime_socket', side_effect=AssertionError('duplicate socket check')):
            source = session.native_dispatch_environment_input('filen')
            self.assertEqual(source['WAYLAND_DISPLAY'], 'wayland-7')
            self.assertNotIn('HOME', source)
            self.assertNotIn('USER', source)
            self.assertNotIn('XDG_RUNTIME_DIR', source)
            self.assertNotIn('DBUS_SESSION_BUS_ADDRESS', source)

    def test_native_terminal_launch_recovers_only_the_owned_user_bus(self):
        for value in (None, ''):
            with self.subTest(value=value):
                if value is None:
                    os.environ.pop('DBUS_SESSION_BUS_ADDRESS', None)
                else:
                    os.environ['DBUS_SESSION_BUS_ADDRESS'] = value
                self.assertEqual(self.environment()['DBUS_SESSION_BUS_ADDRESS'], 'unix:path=' + str(self.bus))

    def test_explicit_foreign_and_multi_transport_addresses_still_fail(self):
        for address in ('unix:path=/tmp/foreign', 'unix:path=' + str(self.bus) + ';unix:path=/tmp/other',
                        'tcp:host=localhost,port=12345'):
            with self.subTest(address=address), self.assertRaises(SystemExit):
                os.environ['DBUS_SESSION_BUS_ADDRESS'] = address
                self.environment()

    def test_absent_symlinked_or_non_socket_bus_is_never_recovered(self):
        self.bus.unlink()
        with self.assertRaises(SystemExit):
            self.environment()
        self.bus.write_text('not a socket', encoding='utf-8')
        self.socket_metadata = False
        with self.assertRaises(SystemExit):
            self.environment()
        self.bus.unlink()
        self.bus.symlink_to(self.root / 'foreign')
        with self.assertRaises(SystemExit):
            self.environment()

    def test_foreign_owned_socket_is_rejected(self):
        self.socket_owner += 1
        with self.assertRaises(SystemExit):
            self.environment()

    def test_other_launch_paths_keep_the_existing_missing_bus_requirement(self):
        # Bitwarden and the private Zoom/Discord path retain the default.
        with self.assertRaises(SystemExit):
            session.managed_session_unit_environment('fixture', require_session_owner=False)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in isolated guest')
    def test_native_activation_discovery_contract(self):
        from fixture_render import rendered_path_text, rendered_native_application_policy
        native = FORKY / 'scripts/native'
        spec = importlib.util.spec_from_file_location('activation_compiler', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='native-activation-discovery-') as name:
            root = Path(name)
            for source, target in (
                ('entrypoints/session_discover.nim','source.nim'),
                ('session/account.nim','native_session_account.nim'),
                ('session/discovery.nim','native_session_discovery.nim'),
                ('application/preferences.nim','native_app_preferences.nim'),
                ('application/preferences_eval.c','native_app_preferences_eval.c'),
                ('security/trusted_paths.nim','native_trusted_paths.nim'),
                ('application/capabilities.nim','native_app_capabilities.nim'),
                ('application/launch_plan.nim','native_app_plan.nim'),
                ('application/policy_compiler.py','application_policy_compiler.py'),
                ('application/profiles.lua','application_profiles.lua'),
            ):
                (root / target).write_text(rendered_path_text((native / source).read_text()), encoding='utf-8')
            (root / 'application_policy.json').write_text(
                rendered_native_application_policy(native / 'application/policy.json'), encoding='ascii')
            from unittest.mock import patch
            with patch.object(compiler, 'checked_file',
                              side_effect=lambda path, maximum=65536: path.read_bytes()):
                compiler.prepare_application_registry(root, families=False, session_environment=True)
            release = compiler.build(root, 'session-discover')
            compiler.executable_admission_smoke(release, root, 'session-discover')
            compiler.appearance_smoke(release, root, 'session-discover')

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in isolated guest')
    def test_native_transient_session_dispatch_contract(self):
        from fixture_render import rendered_path_text, rendered_native_application_policy
        native = FORKY / 'scripts/native'
        spec = importlib.util.spec_from_file_location('dispatch_compiler', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='native-session-dispatch-') as name:
            root = Path(name)
            modules = {
                'entrypoints/session_dispatch.nim': 'source.nim',
                'session/dispatch.nim': 'native_session_dispatch.nim',
                'adapters/generic.nim': 'native_generic_arguments.nim',
                'core/diagnostic_records.nim': 'native_diagnostic_records.nim',
                'labwc-help/contract.nim': 'native_help_contract.nim',
                'session/account.nim': 'native_session_account.nim',
                'session/discovery.nim': 'native_session_discovery.nim',
                'application/preferences.nim': 'native_app_preferences.nim',
                'application/preferences_eval.c': 'native_app_preferences_eval.c',
                'hardware/gpu_selection.nim': 'native_gpu_selection.nim',
                'core/serialization.nim': 'native_serialization.nim',
                'security/trusted_paths.nim': 'native_trusted_paths.nim',
                'core/process.nim': 'native_process.nim',
                'application/capabilities.nim': 'native_app_capabilities.nim',
                'application/launch_plan.nim': 'native_app_plan.nim',
                'application/policy_compiler.py': 'application_policy_compiler.py',
                'application/profiles.lua': 'application_profiles.lua',
            }
            for source, target in modules.items():
                (root / target).write_text(rendered_path_text((native / source).read_text()), encoding='utf-8')
            (root / 'application_policy.json').write_text(
                rendered_native_application_policy(native / 'application/policy.json'), encoding='ascii')
            from unittest.mock import patch
            with patch.object(compiler, 'checked_file',
                              side_effect=lambda path, maximum=65536: path.read_bytes()):
                compiler.prepare_application_registry(root, families=False, session_environment=True)
            release = compiler.build(root, 'session-dispatch')
            compiler.executable_admission_smoke(release, root, 'session-dispatch')
            compiler.appearance_smoke(release, root, 'session-dispatch')
            for invalid in (['--dispatch-generic'],
                            ['--dispatch-generic', 'wayland', 'launch',
                             '--detach', '/usr/bin/true', '--', '/usr/bin/true'],
                            ['--dispatch-generic', 'wayland', 'launch',
                             'labwc-wayland-true-' + 'a' * 32 + '.service',
                             '--detach', '/usr/bin/true', '--', '/usr/bin/true'],
                            ['--dispatch', 'bitwarden', 'launch',
                             'labwc-bitwarden-' + 'a' * 32 + '.service', '--detach', '--'],
                            ['--dispatch', 'discord', 'launch',
                             'labwc-compat-discord-' + 'a' * 32 + '.service', '--detach', '--'],
                            ['--help-launch'], ['--help-launch', '--', '--help'],
                            ['--help-reentry', 'temporary', '--'],
                            ['--help-reentry', 'auto', '--', '--verify-installed-library'],
                            ['--dispatch', 'help', 'auto', 'labwc-native-help-' + 'a' * 32 + '.service',
                             '--detach', '--', '--topic', 'start.help']):
                result = subprocess.run([str(release), *invalid], capture_output=True,
                                        env=compiler.environment(root), cwd=root, timeout=5)
                self.assertEqual(result.returncode, 1, result.stderr)
            binary = release.read_bytes()
            self.assertTrue(binary.startswith(b'\x7fELF\x02\x01\x01'))
            for prop in (
                b'--property=After=labwc-session.target labwc-kwallet-portal.service',
                b'--property=Requisite=labwc-session.target',
                b'--property=Requires=labwc-kwallet-portal.service',
                b'--property=PartOf=labwc-session.target labwc-kwallet-portal.service',
            ):
                self.assertIn(prop, binary)

    def display_fixture(self, data=b'wayland-7\n', status=0):
        display = self.root / 'wayland-7'
        display.write_text('socket metadata fixture', encoding='utf-8')
        self.socket_paths.add(str(display))
        self.display_calls = []
        def run(argv, **kwargs):
            self.display_calls.append(argv)
            self.assertEqual(kwargs['timeout'], 7)
            self.assertEqual(kwargs['stdin'], subprocess.DEVNULL)
            self.assertEqual(kwargs['stdout'], subprocess.PIPE)
            self.assertEqual(kwargs['stderr'], subprocess.DEVNULL)
            self.assertNotIn('XDG_ACTIVATION_TOKEN', kwargs['env'])
            return types.SimpleNamespace(returncode=status, stdout=data)
        self.enterContext(mock.patch.object(session, 'require_root_owned_executable',
            return_value='/usr/local/libexec/labwc-session-discover'))
        self.enterContext(mock.patch.object(session.subprocess, 'run', side_effect=run))
        return self.environment()

    def test_missing_display_recovers_the_actual_owned_manager_socket_and_cleans_capture(self):
        environment = self.display_fixture()
        self.assertEqual(session.native_session_wayland_display(environment), 'wayland-7')
        self.assertEqual(self.display_calls, [['/usr/local/libexec/labwc-session-discover',
            '--recover-wayland', 'unix:path=' + str(self.bus)]])
        self.assertEqual(list(self.root.glob('labwc-activation-*')), [])

    def test_explicit_display_is_validated_without_manager_recovery(self):
        environment = self.display_fixture()
        os.environ['WAYLAND_DISPLAY'] = 'wayland-7'
        self.assertEqual(session.native_session_wayland_display(environment), 'wayland-7')
        self.assertEqual(self.display_calls, [])
        for display in ('../wayland-7', '/tmp/wayland-7', 'wayland-7;bad', 'bus'):
            with self.subTest(display=display), self.assertRaises(SystemExit):
                os.environ['WAYLAND_DISPLAY'] = display
                session.native_session_wayland_display(environment)
        self.assertEqual(self.display_calls, [])

    def test_recovery_requires_both_target_and_compositor_active(self):
        environment = self.display_fixture(status=1)
        with self.assertRaises(SystemExit):
            session.native_session_wayland_display(environment)
        self.assertEqual(len(self.display_calls), 1)

    def test_recovery_rejects_partial_or_extra_active_state_output(self):
        environment = self.display_fixture()
        for data in (b'', b'wayland-7', b'wayland-7\nwayland-8\n', b'active\n',
                     b'\xff\n', b'../wayland-7\n', b'bus\n', b'x' * 129 + b'\n'):
            with self.subTest(data=data), mock.patch.object(session.subprocess, 'run',
                    return_value=types.SimpleNamespace(returncode=0, stdout=data)) as manager:
                with self.assertRaises(SystemExit):
                    session.native_session_wayland_display(environment)
                manager.assert_called_once()

    def test_recovery_rejects_oversized_foreign_duplicate_and_malformed_manager_state(self):
        # The production helper owns manager field validation; the Python
        # handoff must not treat a failed or timed-out helper as a display.
        environment = self.display_fixture(status=1)
        with self.assertRaises(SystemExit):
            session.native_session_wayland_display(environment)
        with mock.patch.object(session.subprocess, 'run',
                side_effect=subprocess.TimeoutExpired('fixture', 7)), self.assertRaises(SystemExit):
            session.native_session_wayland_display(environment)
        self.assertEqual(list(self.root.glob('labwc-activation-*')), [])


class GenericNativeEnvironmentTests(unittest.TestCase):
    def packet(self):
        values = {name: "fixture" for name in generic._GENERIC_ENVIRONMENT_REQUIRED}
        values.update(PATH=generic.MANAGED_PATH, USER="fixture", LOGNAME="fixture",
                      HOME="/home/fixture", XDG_RUNTIME_DIR="/run/user/1000",
                      DBUS_SESSION_BUS_ADDRESS="unix:path=/run/user/1000/bus",
                      WAYLAND_DISPLAY="wayland-7", XDG_SESSION_TYPE="wayland",
                      LABWC_SESSION_OWNER="desktop", LC_MESSAGES="sv_SE.UTF-8",
                      LABWC_WAYBAR_STATE_BUTTON="cpu", LABWC_WAYBAR_ACTION_ID="a" * 32)
        return b"LABWC_GENERIC_ENVIRONMENT_V1\0" + b"".join(
            os.fsencode(name + "=" + value) + b"\0" for name, value in values.items())

    def test_generic_session_consumes_native_packet_and_filters_inputs(self):
        helper = "/fixture/native-session-discover"
        with mock.patch.object(generic, "require_root_owned_executable", return_value=helper), \
                mock.patch.object(generic.subprocess, "run",
                    return_value=types.SimpleNamespace(returncode=0,
                        stdout=b"LABWC_GENERIC_LAUNCH_V1\0intel\0" + self.packet())) as run, \
                mock.patch.dict(os.environ, {"HOME": "/foreign", "WAYLAND_DISPLAY": "wayland-7",
                    "LC_MESSAGES": "sv_SE.UTF-8", "LD_PRELOAD": "/foreign.so",
                    "UNRELATED_TOKEN": "fixture-secret"}, clear=True):
            result, mode = generic.prepare_generic_launch("wayland", "auto")
        self.assertEqual(mode, "intel")
        self.assertEqual(result["HOME"], "/home/fixture")
        self.assertEqual(result["WAYLAND_DISPLAY"], "wayland-7")
        self.assertEqual(result["LABWC_WAYBAR_ACTION_ID"], "a" * 32)
        self.assertEqual(result["GDK_BACKEND"], "wayland")
        self.assertEqual(run.call_args.args[0], [helper, "--prepare-generic", "wayland", "auto"])
        self.assertEqual(run.call_args.kwargs["timeout"], 7)
        self.assertEqual(run.call_args.kwargs["env"], {
            "PATH": generic.MANAGED_PATH, "WAYLAND_DISPLAY": "wayland-7",
            "LC_MESSAGES": "sv_SE.UTF-8"})

    def test_generic_launch_packet_rejects_wrong_mode_and_malformed_envelope(self):
        for prefix, requested in ((b"invalid\0intel\0", "intel"),
                (b"LABWC_GENERIC_LAUNCH_V1\0auto\0", "auto"),
                (b"LABWC_GENERIC_LAUNCH_V1\0temporary\0", "auto"),
                (b"LABWC_GENERIC_LAUNCH_V1\0intel\0", "nvidia"),
                (b"LABWC_GENERIC_LAUNCH_V1\0intel", "intel")):
            with self.subTest(prefix=prefix, requested=requested), \
                    mock.patch.object(generic, "require_root_owned_executable", return_value="/fixture/native"), \
                    mock.patch.object(generic.subprocess, "run",
                        return_value=types.SimpleNamespace(returncode=0, stdout=prefix + self.packet())), \
                    self.assertRaises(SystemExit):
                generic.prepare_generic_launch("wayland", requested)

    def test_generic_packet_rejects_duplicate_partial_and_unknown_records(self):
        packet = self.packet()
        for bad in (b"", packet[:-1], packet + b"HOME=/foreign\0",
                    packet + b"LD_PRELOAD=/foreign.so\0", packet + b"\xff=bad\0",
                    packet.replace(b"XDG_SESSION_TYPE=wayland\0", b"XDG_SESSION_TYPE=x11\0")):
            with self.subTest(data=bad[:80]), mock.patch.object(generic, "fail",
                    side_effect=ValueError("native packet rejected")), self.assertRaises(ValueError):
                generic.accept_generic_environment(bad)


class SessionOwnershipTests(unittest.TestCase):
    def launch(self, app='filen', owner=65534, marker='', args=None):
        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {
                session.NATIVE_SESSION_UNIT_MARKER: marker, 'WAYLAND_DISPLAY': 'wayland-1'}, clear=True))
            stack.enter_context(mock.patch.object(session, 'system_owner', return_value=(owner, owner)))
            stack.enter_context(mock.patch.object(session, 'require_root_owned_executable', side_effect=lambda label, path: path))
            # Native dispatcher owns identity and socket admission; no Python lookup.
            stack.enter_context(mock.patch.object(session, 'assert_launch_allowed'))
            stack.enter_context(mock.patch.object(session.subprocess, 'run',
                return_value=types.SimpleNamespace(returncode=0, stdout=b'fixture')))
            stack.enter_context(mock.patch.object(session, 'accept_native_environment', return_value='intel'))
            call = stack.enter_context(mock.patch.object(session.os, 'execve'))
            session.redirect_native_from_private_users(app, 'intel', args or [])
            return call

    def test_private_namespace_handoff_preserves_arguments_and_output(self):
        call = self.launch(args=['--example', 'a b', '$HOME', ';false'])
        executable, argv, env = call.call_args.args
        self.assertEqual(executable, session.SESSION_DISPATCH_PATH)
        self.assertEqual(argv[:4], [executable, '--dispatch', 'filen', 'intel'])
        self.assertRegex(argv[4], r'^labwc-native-filen-[0-9a-f]{32}\.service$')
        self.assertEqual(argv[5:7], ['--detach', '--'])
        self.assertEqual(argv[7:], ['--example', 'a b', '$HOME', ';false'])
        self.assertEqual(env['WAYLAND_DISPLAY'], 'wayland-1')
        self.assertNotIn('HOME', env)
        self.assertNotIn('LABWC_SESSION_APP', env)

    def test_chatgpt_handoff_preserves_its_dedicated_profile_and_log_pipes(self):
        argv = self.launch(app='chatgpt', args=['a b', '$HOME']).call_args.args[1]
        self.assertEqual(argv[:4], [session.SESSION_DISPATCH_PATH, '--dispatch', 'chatgpt', 'intel'])
        self.assertRegex(argv[4], r'^labwc-native-chatgpt-[0-9a-f]{32}\.service$')
        self.assertEqual(argv[5:], ['--wait', '--', 'a b', '$HOME'])
        policy = payload_read_text(TARGET / 'etc/apparmor.d/desktop-wrappers')
        block = policy.split('profile labwc-chatgpt-session ', 1)[1].split('\nprofile ', 1)[0]
        self.assertIn('/usr/local/bin/labwc-app rPx -> labwc-chatgpt,', block)
        stub = payload_read_text(TARGET / 'usr/local/libexec/labwc-chatgpt-session')
        self.assertIn('exec /usr/local/bin/labwc-app "$mode" chatgpt "$@"', stub)
        self.assertNotIn('log-runner', stub)
        self.assertNotIn('/dev/null', stub)
        self.assertIn('usr/local/libexec/labwc-chatgpt-session /usr/local/libexec/labwc-chatgpt-session 0755',
                      payload_read_text(FORKY / 'scripts/desktop/components.sh'))

    def test_host_namespace_also_isolates_normal_apps(self):
        call = self.launch(owner=0)
        call.assert_called_once()
        argv = call.call_args.args[1]
        self.assertEqual(argv[:4], [session.SESSION_DISPATCH_PATH, '--dispatch', 'filen', 'intel'])
        self.assertEqual(argv[5:], ['--detach', '--'])

    def test_native_marker_prevents_loop(self):
        self.launch(owner=0, marker='1').assert_not_called()
        with self.assertRaises(SystemExit):
            self.launch(owner=65534, marker='1')

    def test_invalid_marker_is_rejected(self):
        with self.assertRaises(SystemExit):
            self.launch(marker='yes')

    def test_native_reentry_is_bounded_and_fail_closed(self):
        for name, prefix, app in (
            (session.NATIVE_SESSION_UNIT_MARKER, 'labwc-native-tor-browser', 'tor-browser'),
            (session.NATIVE_SESSION_UNIT_MARKER, 'labwc-native-filen', 'filen'),
            (session.BITWARDEN_SESSION_UNIT_MARKER, 'labwc-bitwarden', 'bitwarden'),
        ):
            for status in (0, 1):
                with self.subTest(app=app, status=status), ExitStack() as stack:
                    stack.enter_context(mock.patch.dict(os.environ, {name: '1'}, clear=True))
                    stack.enter_context(mock.patch.object(session, 'require_root_owned_executable',
                        return_value='/usr/local/libexec/labwc-session-discover'))
                    stack.enter_context(mock.patch.object(session, 'native_environment_input',
                        return_value={'PATH': '/usr/bin:/bin'}))
                    admission = stack.enter_context(mock.patch.object(session, 'accept_native_environment', return_value='intel'))
                    call = stack.enter_context(mock.patch.object(session.subprocess, 'run',
                        return_value=types.SimpleNamespace(returncode=status, stdout=b'fixture')))
                    if status:
                        with self.assertRaises(SystemExit):
                            session._consume_session_marker(name, prefix, 'intel')
                    else:
                        self.assertEqual(session._consume_session_marker(name, prefix, 'intel'), 'intel')
                    self.assertNotIn(name, os.environ)
                    if status:
                        admission.assert_not_called()
                    else:
                        admission.assert_called_once_with(app, b'fixture', 'intel')
                    call.assert_called_once_with(
                        ['/usr/local/libexec/labwc-session-discover', '--prepare-reentry', app, 'intel'],
                        env={'PATH': '/usr/bin:/bin'}, stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=7, check=False)

    def test_compatibility_reentry_uses_native_cgroup_admission(self):
        for application in ('discord', 'zoom'):
            for status, output in ((0, b'fixture'), (1, b'')):
                with self.subTest(application=application, status=status, output=output), ExitStack() as stack:
                    name = session.WAYLAND_COMPAT_SESSION_UNIT_MARKER
                    stack.enter_context(mock.patch.dict(os.environ, {name: '1'}, clear=True))
                    stack.enter_context(mock.patch.object(session, 'require_root_owned_executable',
                        return_value='/usr/local/libexec/labwc-session-discover'))
                    stack.enter_context(mock.patch.object(session, 'native_environment_input',
                        return_value={'PATH': '/usr/bin:/bin'}))
                    base = stack.enter_context(mock.patch.object(session, 'accept_native_environment', return_value='intel'))
                    call = stack.enter_context(mock.patch.object(session.subprocess, 'run',
                        return_value=types.SimpleNamespace(returncode=status, stdout=output)))
                    prefix = 'labwc-compat-' + application
                    if status:
                        with self.assertRaises(SystemExit):
                            session._consume_session_marker(name, prefix, 'intel')
                        base.assert_not_called()
                    else:
                        self.assertEqual(session._consume_session_marker(name, prefix, 'intel'), 'intel')
                        base.assert_called_once_with(application, output, 'intel')
                    self.assertNotIn(name, os.environ)
                    call.assert_called_once_with(
                        ['/usr/local/libexec/labwc-session-discover', '--admit-compatibility', application, 'intel'],
                        env={'PATH': '/usr/bin:/bin'}, stdin=subprocess.DEVNULL,
                        stdout=subprocess.PIPE, stderr=subprocess.DEVNULL, timeout=7, check=False)

    def test_native_base_environment_packet_is_scoped_and_consumed_once(self):
        from labwc_managed_app import environment
        with mock.patch.dict(os.environ, {'WAYLAND_DISPLAY': 'wayland-7',
                                         'LANG': 'C.UTF-8', 'TERM': 'literal=with\nnewline',
                                         'XDG_ACTIVATION_TOKEN': 'opaque-token',
                                         'LD_PRELOAD': 'forbidden'}, clear=True):
            self.assertNotIn('LD_PRELOAD', environment.native_environment_input())
        base = base_environment(environment.MANAGED_PATH, LANG='C.UTF-8',
                                TERM='literal=with\nnewline', XDG_ACTIVATION_TOKEN='opaque-token')
        packet = encode_environment(base, 'filen')
        with self.assertRaises(SystemExit):
            environment.accept_native_environment('filen', packet.replace(b'LABWC_NATIVE_ENVIRONMENT_V3', b'LABWC_NATIVE_ENVIRONMENT_V1'), 'launch')
        with self.assertRaises(SystemExit):
            environment.accept_native_environment('filen', packet.replace(b'GTK_USE_PORTAL=1\0', b'GTK_USE_PORTAL=0\0'), 'launch')
        self.assertEqual(environment.accept_native_environment('filen', packet, 'auto'), 'launch')
        self.assertEqual(environment._take_native_environment('filen', 'launch'), (initial_environment(base, 'filen'), late_environment('filen', 'launch')))
        with self.assertRaises(SystemExit):
            environment._take_native_environment('filen', 'launch')
        environment.accept_native_environment('filen', packet, 'launch')
        with self.assertRaises(SystemExit):
            environment._take_native_environment('chromium', 'launch')
        for bad in (b'', packet[:-1], packet + b'HOME=/foreign\0',
                    packet.replace(b'LABWC_NATIVE_FINAL_ENVIRONMENT_V3\0', b''),
                    packet + b'LABWC_NATIVE_FINAL_ENVIRONMENT_V3\0',
                    packet.replace(b'GDK_DISABLE=vulkan\0', b'GDK_DISABLE=\0'),
                    packet + b'LD_PRELOAD=/foreign\0', packet + b'\xff=x\0',
                    b'HOME=/fixture\0', packet + b'TERM=' + b'x' * 131072 + b'\0'):
            with self.subTest(length=len(bad)), self.assertRaises(SystemExit):
                environment.accept_native_environment('filen', bad, 'launch')
        with self.assertRaises(SystemExit):
            environment.accept_native_environment('filen', packet, 'intel')
        with self.assertRaises(SystemExit):
            environment.accept_native_environment('chromium', packet, 'launch')
        environment.accept_native_environment('filen', encode_environment(base, 'filen', 'temporary'), 'temporary')
        self.assertEqual(environment._take_native_environment('filen', 'intel'), (initial_environment(base, 'filen'), late_environment('filen', 'intel')))
        environment.accept_native_environment('filen', encode_environment(base, 'filen', 'pure-privacy'), 'pure-privacy')
        self.assertEqual(environment._take_native_environment('filen', 'launch'), (initial_environment(base, 'filen'), late_environment('filen', 'launch')))
        environment.accept_native_environment('filen', packet, 'launch')
        with self.assertRaises(SystemExit):
            environment._take_native_environment('filen', 'nvidia')
        for app in ('discord', 'zoom'):
            with self.assertRaises(SystemExit):
                environment.accept_native_environment(app, encode_environment(base, app), 'launch')
            explicit = {**base, 'DBUS_SESSION_BUS_ADDRESS': 'unix:path=/run/user/1000/bus'}
            environment.accept_native_environment(app, encode_environment(explicit, app), 'launch')
            self.assertEqual(environment._take_native_environment(app, 'launch'), (initial_environment(explicit, app), late_environment(app, 'launch')))
            environment.accept_native_environment(app, encode_environment(explicit, app), 'launch')
            with self.assertRaises(SystemExit):
                environment._take_native_environment('filen', 'launch')

    def test_tuta_waits_for_secret_service_even_on_host(self):
        argv = self.launch(app='tutanota', owner=0).call_args.args[1]
        self.assertEqual(argv[:4], [session.SESSION_DISPATCH_PATH, '--dispatch', 'tutanota', 'intel'])
        self.assertEqual(argv[5:], ['--detach', '--'])
        # The compiled dispatcher contract tests provider Wants, ordering and readiness.

    def test_executable_owner_uses_anchor_without_loosening_modes(self):
        metadata = types.SimpleNamespace(st_uid=65534, st_mode=stat.S_IFREG | 0o755)
        with mock.patch.object(runtime.os, 'lstat', return_value=metadata), \
             mock.patch.object(runtime.os, 'access', return_value=True), \
             mock.patch.object(runtime, 'system_owner', return_value=(65534, 65534)):
            self.assertEqual(runtime.require_root_owned_executable('tool', '/usr/bin/tool'), '/usr/bin/tool')
            metadata.st_mode = stat.S_IFREG | 0o775
            with self.assertRaises(SystemExit):
                runtime.require_root_owned_executable('tool', '/usr/bin/tool')
            metadata.st_mode = stat.S_IFLNK | 0o777
            with self.assertRaises(SystemExit):
                runtime.require_root_owned_executable('tool', '/usr/bin/tool')
            metadata.st_mode = stat.S_IFREG | 0o755
            metadata.st_uid = 1000
            with self.assertRaises(SystemExit):
                runtime.require_root_owned_executable('tool', '/usr/bin/tool')


class InstallerFailureContractTests(unittest.TestCase):
    def test_busybox_public_parent_creation_keeps_private_parents(self):
        busybox = shutil.which('busybox')
        if not busybox:
            self.skipTest('BusyBox is unavailable')
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'target'
            root.mkdir()
            private = root / 'private'
            private.mkdir(mode=0o700)
            script = r'''
set -eu
INSTALLER_TARGET_DIR=$1
. "$2"
installer_fatal() { echo "$*" >&2; exit 1; }
target_normalize_systemd_config_parent_modes() { :; }
install() { "$BUSYBOX" install "$@"; }
umask 077
ensure_target_asset_parent /usr/local/share/icons/test.png
ensure_target_asset_parent /private/subdir/data
[ "$(umask)" = 0077 ]
'''
            result = subprocess.run(payload_installed_argv([busybox, 'ash', '-c', script, 'test', str(root),
                                     str(FORKY / 'scripts/late/target-assets.sh')]),
                                    env={**os.environ, 'BUSYBOX': busybox}, capture_output=True, text=True, timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            for relative in ('usr', 'usr/local', 'usr/local/share', 'usr/local/share/icons'):
                self.assertEqual(stat.S_IMODE(payload_source_stat(root / relative).st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(payload_source_stat(private).st_mode), 0o700)

    def test_global_portals_do_not_require_account_local_compositor(self):
        for name in ('xdg-desktop-portal', 'xdg-desktop-portal-gtk', 'xdg-desktop-portal-wlr', 'xdg-desktop-portal-lxqt'):
            text = payload_read_text(TARGET / f'etc/systemd/user/{name}.service.d/10-labwc-session.conf')
            self.assertNotIn('BindsTo=labwc-compositor.service', text)
            self.assertIn('ConditionEnvironment=LABWC_SESSION_OWNER=desktop', text)
            self.assertIn('PartOf=labwc-session.target', text)
        self.assertIn('"GDK_DEBUG": "no-portals"', payload_read_text(TARGET / 'usr/local/libexec/labwc-greeter-session.tmpl'))

    def test_greeter_bus_policy_blocks_portal_activation_without_affecting_desktop_user(self):
        template = payload_read_text(
            TARGET / 'etc/dbus-1/session.d/70-labwc-greeter-no-portals.conf.tmpl')
        self.assertEqual(template.count('__INSTALLER_LABWC_GREETER_USER__'), 1)
        root = ET.fromstring(template.replace('__INSTALLER_LABWC_GREETER_USER__', '_greetd')
                             .replace('__INSTALLER_ACCOUNT_USERNAME__', 'desktop-user'))
        self.assertEqual(root.tag, 'busconfig')
        self.assertEqual(len(root), 2)
        desktop = root[1]
        self.assertEqual(desktop.attrib, {'user': 'desktop-user'})
        self.assertEqual(len(desktop), 1)
        self.assertEqual(desktop[0].tag, 'allow')
        self.assertEqual(desktop[0].attrib, {
            'send_destination': 'org.freedesktop.portal.Desktop',
            'send_path': '/org/freedesktop/portal/desktop',
            'send_interface': 'org.freedesktop.DBus.Properties',
            'send_member': 'Get', 'send_type': 'method_call',
        })
        policy = root[0]
        self.assertEqual(policy.tag, 'policy')
        self.assertEqual(policy.attrib, {'user': '_greetd'})
        self.assertIn({'send_destination': 'org.freedesktop.portal.Desktop'},
                      [rule.attrib for rule in policy.findall('deny')])
        # Unowned names cannot satisfy send_destination. The path and interface
        # rules match the outgoing request before activation of the service.
        self.assertIn({'send_path': '/org/freedesktop/portal/desktop'},
                      [rule.attrib for rule in policy.findall('deny')])
        self.assertIn({'send_interface': 'org.freedesktop.portal.Settings'},
                      [rule.attrib for rule in policy.findall('deny')])
        staging = payload_read_text(FORKY / 'scripts/desktop/components/target-assets.sh')
        self.assertIn('/etc/dbus-1/session.d/70-labwc-greeter-no-portals.conf 0644', staging)
        validation = payload_read_text(FORKY / 'scripts/firstboot/04-validation.sh.tmpl')
        self.assertIn('desktop-greeter-portal-bus-policy', validation)
        self.assertIn('send_path=\\\"/org/freedesktop/portal/desktop\\\"', validation)

    def test_bitwarden_managed_policy_is_wired_without_transformer(self):
        software = payload_read_text(FORKY / 'scripts/late/software.sh')
        cli = payload_read_text(TARGET / 'usr/local/lib/perl5/site_perl/apt-repo-local/APTRepoLocal/Servicing/CLI.pm')
        bitwarden_path = TARGET / 'usr/local/lib/perl5/site_perl/apt-repo-local/APTRepoLocal/Servicing/Bitwarden.pm'
        self.assertTrue(payload_source_is_file(bitwarden_path))
        bitwarden = payload_read_text(bitwarden_path)
        self.assertNotIn('x-bitwarden-package', software)
        self.assertIn('APTRepoLocal/Servicing/Bitwarden.pm', software)
        self.assertIn('use APTRepoLocal::Servicing::Bitwarden;', cli)
        self.assertRegex(
            cli,
            r'return APTRepoLocal::Servicing::Bitwarden->new\(\)->policy_valid\(\)\s+'
            r"if \$app->\{name\} eq 'bitwarden';",
        )
        self.assertIn('sub policy_valid', bitwarden)
        self.assertNotIn('sub repack', bitwarden)
        self.assertNotIn("'transform'", bitwarden)
        for fragment in (
            'ELECTRON_OZONE_PLATFORM_HINT',
            '--password-store=gnome-libsecret',
            'UseOzonePlatform',
            'labwc-kwallet-portal.service',
            'org.freedesktop.secrets',
            '/etc/apparmor.d/opt.Bitwarden.bitwarden',
            'profile ksecretd',
        ):
            self.assertIn(fragment, bitwarden)
        self.assertRegex(software, r'software_queue_deb\s+\\\n\s*"Bitwarden Desktop"\s+\\\n\s*"\$bitwarden_deb"')
        self.assertFalse(payload_source_exists(TARGET / 'usr/local/libexec/x-bitwarden-package'))
        self.assertNotIn('x-bitwarden-package',
                         payload_read_text(TARGET / 'etc/apparmor.d/desktop-wrappers'))
        self.assertNotIn('bitwarden_vendor_digest_matches', cli)
        self.assertNotIn('$vendor_installed &&', cli)
        repository = payload_read_text(TARGET / 'usr/local/lib/perl5/site_perl/apt-repo-local/APTRepoLocal/Servicing/Repository.pm')
        self.assertNotIn('bitwarden_published_digest_matches', repository)
        engine = payload_read_text(TARGET / 'usr/local/libexec/apt-repo-local')
        self.assertIn('payload_path == path', engine)
        self.assertNotIn('.vendor-sha256', engine)
        self.assertNotIn('.published-sha256', engine)
        self.assertIn('immutable pool object has a different size', engine)
        self.assertNotIn('digest_file(destination) != sha', engine)

    def test_misc_failure_contracts(self):
        templates = TARGET / 'data/config/podman/templates/devops'
        reboot = payload_read_text(templates / 'podman-devops-restart.service.tmpl')
        # --service is supported only by the native CLI, never the API client.
        self.assertIn('ExecStop=/usr/bin/podman --remote=false stop --service --all --time 20', reboot)
        self.assertNotIn('ExecStop=/usr/bin/podman --remote --url=', reboot)
        self.assertIn('ExecStart=/usr/local/libexec/podman-devops-host serve',
                      payload_read_text(templates / 'podman-devops.service.tmpl'))
        engine = payload_read_text(TARGET / 'usr/local/libexec/podman-devops-host')
        self.assertIn("os.execv(binary, [binary, '--remote=false', '--log-level=info', 'system', 'service', '--time=0'])", engine)
        self.assertIn('--skip-read-cache --write-cache', payload_read_text(TARGET / 'etc/systemd/system/mullvad-apparmor.service'))
        network = payload_read_text(FORKY / 'scripts/late/templates/network/inet6.tmpl')
        self.assertIn('keep_addr_on_down=1', network)
        components = payload_read_text(FORKY / 'scripts/desktop/components.sh')
        self.assertIn('find -P "$account_home/.config/systemd/user" -xdev ! -uid "$uid" -prune -o -type f -exec chmod 0600 {} +', components)
        for app, wm_class in (('labwc-tweaks', 'labwc-tweaks'),
                              ('labwc-polkit-agent', 'polkit-mate-authentication-agent-1')):
            text = payload_read_text(TARGET / f'usr/local/share/applications/{app}.desktop')
            self.assertIn(f'StartupWMClass={wm_class}', text)


class RecordedAppArmorCoverageTests(unittest.TestCase):
    """A finite regression of observed masks against explicit scoped grants."""
    def test_fixture_exactly_matches_the_supplied_raw_audit_events(self):
        data = json.loads(payload_read_text(FORKY / 'tests/fixtures/installed-apparmor-20260911.json'))
        raw_path = FORKY.parents[1] / 'todo/managed/apparmor/apparmor.log'
        if not payload_source_is_file(raw_path):
            self.skipTest('original managed/apparmor/apparmor.log not supplied; parsed fixture checks remain enabled')
        raw_text = payload_read_text(raw_path)
        raw_lines = [
            line for line in raw_text.splitlines()
            if 'apparmor="ALLOWED"' in line
        ]
        fixture_fields = sorted(
            {key for row in data['records'] for key in row} - {'count'}
        )

        def field(line, name):
            match = re.search(
                rf'(?:^| ){re.escape(name)}=(?:"([^"]*)"|([^ ]+))',
                line,
            )
            if match is None:
                return None
            return match.group(1) if match.group(1) is not None else match.group(2)

        raw_records = Counter()
        for line in raw_lines:
            row = {}
            for name in fixture_fields:
                value = field(line, name)
                if value is None:
                    continue
                if name in {'name', 'target'}:
                    value = re.sub(r'\A/home/[^/]+/', '/home/ACCOUNT/', value)
                row[name] = value
            raw_records[tuple(sorted(row.items()))] += 1

        fixture_records = Counter()
        for row in data['records']:
            record = tuple(sorted(
                (key, str(value)) for key, value in row.items() if key != 'count'
            ))
            fixture_records[record] += row['count']

        self.assertEqual(len(raw_lines), data['events'])
        self.assertEqual(raw_records, fixture_records)
        self.assertNotIn('apparmor="DENIED"', raw_text)

    def test_all_592_records_have_scoped_grants(self):
        data = json.loads(payload_read_text(FORKY / 'tests/fixtures/installed-apparmor-20260911.json'))
        self.assertEqual(data['events'], 592)
        self.assertEqual(sum(row['count'] for row in data['records']), 592)
        policies = '\n'.join(payload_read_text(TARGET / f'etc/apparmor.d/{name}') for name in
                             ('labwc-session', 'desktop-utilities', 'desktop-wrappers'))
        for row in data['records']:
            with self.subTest(profile=row['profile'], operation=row['operation'], name=row.get('name')):
                # Preserve the supplied audit evidence; translate only its old profile identity.
                name = row['profile'].split('//')[0].removeprefix('x-')
                start = policies.index(f'profile {name} ')
                end = policies.find('\nprofile ', start + 1)
                block = policies[start:] if end < 0 else policies[start:end]
                if 'deleted entry' in row.get('info', ''):
                    self.assertIn('mediate_deleted', block.split('{\n', 1)[0])
                if row['class'] == 'cap':
                    self.assertIn(f"capability {row['capname']},", block)
                elif row['class'] == 'namespace':
                    self.assertIn('userns,', block)
                elif row['class'] == 'net':
                    self.assertEqual((row['family'], row['sock_type']), ('inet6', 'dgram'))
                    self.assertIn('network inet6 dgram,', block)
                elif row['class'] == 'signal':
                    self.assertIn(f"signal ({row['denied_mask']}) set=(kill term) peer={row['peer'].removeprefix('x-')},", block)
                else:
                    # Exec target is a complain-mode null profile, not a path.
                    for path in (row['name'], row.get('target') if row['operation'] == 'link' else None):
                        if path is not None:
                            rule, permissions = self.file_grant(name, path)
                            self.assertIn(rule, block)
                            mask = row['denied_mask'].replace('c', 'w').replace('d', 'w')
                            self.assertLessEqual(set(mask), set(permissions))
                            if rule.startswith('owner '):
                                self.assertEqual(row['fsuid'], row['ouid'])

    @staticmethod
    def file_grant(profile, path):
        if profile == 'session-glycin-bwrap':
            if path.startswith('/usr/share/backgrounds/'):
                return '/usr/share/backgrounds/** r,', 'r'
            if path.startswith('/usr/share/icons/'):
                return '/usr/{,local/}share/icons/** r,', 'r'
        if profile == 'crystal-dock' and path.startswith('/home/ACCOUNT/.config/crystal-dock/'):
            return 'owner @{HOME}/.config/crystal-dock/** rwkl,', 'rwkl'
        if profile == 'labwc-chatgpt' and re.fullmatch(r'/run/user/\d+/python/pycache/', path):
            return 'owner /run/user/[0-9]*/python/pycache/ rw,', 'rw'
        if profile == 'desktop-launcher' and path == '/run/mount/utab':
            return '/run/mount/utab r,', 'r'
        if profile == 'desktop-media':
            rules = (
                (r'/usr/lib/qt6/libexec/QtWebEngineProcess', '/usr/lib/qt6/libexec/QtWebEngineProcess rix,', 'rx'),
                (r'/proc/', '@{PROC}/ r,', 'r'),
                (r'/proc/sys/fs/inotify/max_user_watches', '@{PROC}/sys/fs/inotify/max_user_watches r,', 'r'),
                (r'/proc/sys/kernel/yama/ptrace_scope', '@{PROC}/sys/kernel/yama/ptrace_scope r,', 'r'),
                (r'/proc/\d+/(cmdline|stat|statm|fd/)', 'owner @{PROC}/[0-9]*/{cmdline,stat,statm,fd/} r,', 'r'),
                (r'/proc/\d+/task/', 'owner @{PROC}/[0-9]*/task/ r,', 'r'),
                (r'/proc/\d+/task/\d+/status', 'owner @{PROC}/[0-9]*/task/[0-9]*/status r,', 'r'),
                (r'/proc/\d+/(setgroups|gid_map|uid_map|oom_score_adj)', 'owner @{PROC}/[0-9]*/{setgroups,gid_map,uid_map,oom_score_adj} rw,', 'rw'),
                (r'/usr/share/qt6/resources/locales/', '/usr/share/qt6/resources/locales/ rw,', 'rw'),
                (r'/home/ACCOUNT/\.config/Recoll\.org/.+', 'owner @{HOME}/.config/Recoll.org/** rwkl,', 'rwkl'),
                (r'/home/ACCOUNT/\.cache/Recoll\.org/.+', 'owner @{HOME}/.cache/Recoll.org/** rwkl,', 'rwkl'),
                (r'/home/ACCOUNT/\.cache/qtshadercache-[^/]+/.+', 'owner @{HOME}/.cache/qtshadercache-*/** rwkl,', 'rwkl'),
                (r'/run/user/\d+/recoll-[^/]+-index.pid', 'owner /run/user/[0-9]*/recoll-*-index.pid rwk,', 'rwk'),
            )
            for regex, rule, permissions in rules:
                if re.fullmatch(regex, path):
                    return rule, permissions
        raise AssertionError(f'Uncovered record: {profile}: {path}')


if __name__ == '__main__':
    unittest.main()
