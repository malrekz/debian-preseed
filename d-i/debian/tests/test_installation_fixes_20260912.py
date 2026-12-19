"""Offline regressions for the requested environment, launch and firstboot fixes.

No target services, installer stages, credentials or kernel profiles are run.
Atomic publication tests mock fsync (durability needs a real target filesystem).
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
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text

from contextlib import ExitStack
import json
import os
from pathlib import Path
import shlex
import stat
import subprocess
import sys
import tempfile
import types
import unittest
from unittest import mock

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'
sys.path.insert(0, str(python_library(TARGET / 'usr/local/lib/python3/dist-packages', historical_managed_apps=True)))
from labwc_managed_app import environment, generic, integrity, profiles, runtime, session


def load_source(path: Path, name: str):
    module = types.ModuleType(name)
    module.__file__ = str(path)
    sys.modules[name] = module
    exec(compile(payload_read_bytes(path), str(path), 'exec'), module.__dict__)
    return module


def shell_function(source: str, name: str) -> str:
    start = source.index(name + '() {')
    return source[start:source.index('\n}', start) + 2]


class DesktopHookTests(unittest.TestCase):
    def setUp(self):
        self.hook = load_source(TARGET / 'usr/local/libexec/labwc-wrap-desktop-files', 'tested_desktop_hook')
        self.prefix = '/usr/local/bin/labwc-electron-app nvidia'
        self.text = '[Desktop Entry]\nType=Application\nName=Example\nExec="/opt/My App/demo" --title "a b" %U\nDBusActivatable=true\n\n[Desktop Action New]\nName=New\nExec="/opt/My App/demo" --new %f\n'

    def test_original_command_quoting_and_dbus_without_vendor_actions(self):
        result = self.hook.rewrite_desktop(self.text, self.prefix)
        self.assertIn('Exec=' + self.prefix + ' -- "/opt/My App/demo" --title "a b" %U\n', result)
        self.assertNotIn('[Desktop Action New]', result)
        self.assertNotIn('Actions=', result)
        self.assertNotIn('--new %f', result)
        self.assertIn('DBusActivatable=false\n', result)
        self.assertIn('Name=Example\n', result)

    def test_project_managed_actions_survive_while_vendor_actions_are_removed(self):
        source = ('[Desktop Entry]\nType=Application\nName=Example\n'
                  'Exec=/opt/My App/demo %U\nActions=IntelAccelerated;VendorAction;\n'
                  '[Desktop Action IntelAccelerated]\nName=Intel\n'
                  'Exec=/usr/local/bin/labwc-wayland-app intel -- /opt/My App/demo %U\n'
                  '[Desktop Action UndeclaredManaged]\nName=Hidden\n'
                  'Exec=/usr/local/bin/labwc-app launch hidden %U\n'
                  '[Desktop Action VendorAction]\nName=Vendor\nExec=/opt/My App/demo --vendor %U\n')
        result = self.hook.rewrite_desktop(source, self.prefix)
        self.assertIn('Actions=IntelAccelerated;\n', result)
        self.assertIn('[Desktop Action IntelAccelerated]\n', result)
        self.assertIn('Exec=/usr/local/bin/labwc-wayland-app intel -- /opt/My App/demo %U\n', result)
        self.assertNotIn('[Desktop Action UndeclaredManaged]', result)
        self.assertNotIn('[Desktop Action VendorAction]', result)
        self.assertNotIn('--vendor %U', result)

    def test_repeat_execution_does_not_stack_wrappers(self):
        once = self.hook.rewrite_desktop(self.text, self.prefix)
        self.assertEqual(self.hook.rewrite_desktop(once, self.prefix), once)

    def test_changing_default_gpu_replaces_only_our_prefix(self):
        once = self.hook.rewrite_desktop(self.text, self.prefix)
        updated = self.hook.rewrite_desktop(once, '/usr/local/bin/labwc-electron-app intel')
        self.assertEqual(updated, once.replace('labwc-electron-app nvidia', 'labwc-electron-app intel'))
        self.assertEqual(self.hook.rewrite_desktop(updated, '/usr/local/bin/labwc-electron-app intel'), updated)

    def test_hidden_and_nonapplication_unchanged(self):
        for entry in ('Hidden=true',):
            text = self.text.replace('Type=Application', 'Type=Application\n' + entry)
            self.assertEqual(self.hook.rewrite_desktop(text, self.prefix), text)
        text = self.text.replace('Type=Application', 'Type=Link')
        self.assertEqual(self.hook.rewrite_desktop(text, self.prefix), text)

    def test_managed_entries_untouched(self):
        for command in ('/usr/local/bin/labwc-app intel filen %U',
                        '"/usr/local/bin/labwc-app" nvidia filen %U',
                        '"/usr/local/bin/labwc-app nvidia" filen %U',
                        '/usr/local/bin/chatgpt auto %U',
                        '/usr/local/bin/labwc-calendar'):
            text = '[Desktop Entry]\nType=Application\nExec=' + command + '\n'
            self.assertEqual(self.hook.rewrite_desktop(text, self.prefix), text)

    def test_duplicate_keys_rejected(self):
        with self.assertRaises(ValueError):
            self.hook.rewrite_desktop('[Desktop Entry]\nExec=one\nExec=two\n', self.prefix)

    def test_crlf_and_literal_dollar_are_preserved(self):
        text = '[Desktop Entry]\r\nType=Application\r\nExec=/usr/bin/demo "$HOME" %% %F\r\n'
        result = self.hook.rewrite_desktop(text, self.prefix)
        self.assertEqual(result, text.replace('Exec=', 'Exec=' + self.prefix + ' -- '))

    def test_package_query_is_read_only_and_checks_app_asar(self):
        with tempfile.TemporaryDirectory() as temp:
            asar = Path(temp) / 'resources/app.asar'
            asar.parent.mkdir(); asar.write_text('fixture')
            with mock.patch.object(self.hook, 'query', return_value=str(asar) + '\n') as query:
                self.assertTrue(self.hook.is_electron('example:amd64'))
                query.assert_called_once_with(['/usr/bin/dpkg', '-L', '--', 'example:amd64'])
            with mock.patch.object(self.hook, 'query', return_value='/opt/demo/app.asar\n'):
                self.assertFalse(self.hook.is_electron('example'))

    def test_multiarch_package_ownership(self):
        result = types.SimpleNamespace(returncode=0, stdout='example:amd64: /usr/share/applications/demo.desktop\n')
        with mock.patch.object(self.hook.subprocess, 'run', return_value=result):
            self.assertEqual(self.hook.package_for(Path('/usr/share/applications/demo.desktop')), 'example:amd64')

    def test_configuration_never_evaluates_shell(self):
        for value in ('"/usr/local/bin/labwc-electron-app nvidia; touch /oops"',
                      '"$(touch /oops)"', '"/usr/local/bin/labwc-electron-app amd"'):
            with tempfile.TemporaryDirectory() as temp:
                config = Path(temp) / 'defaults'
                config.write_text('LABWC_ELECTRON_APP_DEFAULT_EXEC=' + value + '\n')
                with mock.patch.object(self.hook, 'DEFAULTS', config), mock.patch.object(self.hook, 'trusted_file'):
                    with self.assertRaises(ValueError): self.hook.load_defaults()

    @unittest.skipUnless(os.geteuid() == 0, 'root-owned package metadata fixture')
    def test_root_group_writable_vendor_file_only(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'demo.desktop'; path.write_text(self.text); path.chmod(0o775)
            os.chown(path, 0, 0)
            self.hook.trusted_file(path, vendor=True)
            with self.assertRaises(ValueError): self.hook.trusted_file(path)
            path.chmod(0o777)
            with self.assertRaises(ValueError): self.hook.trusted_file(path, vendor=True)

    def test_symlink_publication_replaces_link_not_target(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp); source = root / 'original.desktop'; source.write_text('original')
            link = root / 'alias.desktop'; link.symlink_to(source)
            before = link.lstat()
            with mock.patch.object(self.hook.os, 'fsync'):
                self.hook.write_atomic(link, 'wrapped', before)
            self.assertFalse(link.is_symlink())
            self.assertEqual(payload_read_text(link), 'wrapped')
            self.assertEqual(payload_read_text(source), 'original')

    def test_atomic_replace_rejects_inode_change(self):
        with tempfile.TemporaryDirectory() as temp:
            path = Path(temp) / 'demo.desktop'; path.write_text('before'); before = payload_source_stat(path)
            path.rename(Path(temp) / 'old'); path.write_text('concurrent update')
            with mock.patch.object(self.hook.os, 'fsync'), self.assertRaises(ValueError):
                self.hook.write_atomic(path, 'wrapped', before)
            self.assertEqual(payload_read_text(path), 'concurrent update')
            self.assertFalse(list(Path(temp).glob('.*.labwc-*')))

    def test_foreign_dpkg_root_does_not_touch_host(self):
        with mock.patch.object(self.hook.os, 'geteuid', return_value=0), \
             mock.patch.dict(os.environ, {'DPKG_ROOT': '/some/offline/root'}, clear=True), \
             mock.patch.object(self.hook, 'load_defaults') as load:
            self.assertEqual(self.hook.main([]), 0)
            load.assert_not_called()


class GenericWrapperTests(unittest.TestCase):
    def setUp(self):
        # These tests cover argv/environment construction, not a live runtime.
        # The launch barrier itself has dedicated session-power regressions.
        self.enterContext(mock.patch.object(generic, 'assert_launch_allowed'))
        # GPU identity has private source fixtures; argv tests must never
        # discover the development host hardware through the new delegate.
        self.enterContext(mock.patch.object(generic.gpu, 'select', return_value=None))
        # Only temporary launch fixtures need the GPU packet helper.
        # Ordinary transient handoff must preserve literal vendor arguments.
        self.enterContext(mock.patch.object(generic.gpu, 'prepare_generic',
            side_effect=lambda kind, mode, args: (
                generic.electron_command(args, mode) if kind == 'electron' else args,
                None, runtime.MANAGED_NATIVE_OPENGL_ENVIRONMENT['QTWEBENGINE_CHROMIUM_FLAGS'])))

    def test_electron_flags_keep_zygote_and_namespace_sandbox(self):
        command = generic.electron_command(['/opt/demo', '--ozone-platform=x11', '--use-gl=desktop', 'a b', '%', '$HOME'])
        self.assertIn('--ozone-platform=wayland', command)
        self.assertIn('--use-gl=angle', command)
        self.assertIn('--use-angle=gl', command)
        self.assertIn('--disable-setuid-sandbox', command)
        self.assertEqual(command[-3:], ['a b', '%', '$HOME'])
        self.assertNotIn('--no-sandbox', command)
        self.assertNotIn('--no-zygote', command)
        self.assertNotIn('--ozone-platform=x11', command)

    def test_sandbox_disabling_arguments_rejected(self):
        for switch in sorted(generic.ELECTRON_UNSAFE_SWITCHES):
            with self.subTest(switch=switch), self.assertRaises(SystemExit):
                generic.electron_command(['/opt/demo', switch])

    def test_vendor_features_merged_without_vulkan(self):
        command = generic.electron_command(['/opt/demo', '--enable-features=VendorFeature,Vulkan', '--disable-features=UseOzonePlatform,OtherFeature'])
        self.assertTrue(any('VendorFeature' in item for item in command))
        self.assertTrue(any('OtherFeature' in item for item in command))
        enable = next(item for item in command if item.startswith('--enable-features='))
        self.assertNotIn('Vulkan', enable)
        self.assertIn('UseOzonePlatform', enable)

    def test_shell_electron_entry_does_not_receive_fake_flags(self):
        with self.assertRaises(SystemExit): generic.electron_command(['/bin/sh', '-c', 'demo'])

    def test_transient_cgroup_lifetime_and_argument_integrity(self):
        env = {'HOME': '/home/alice', 'LIBVA_DRIVER_NAME': 'nvidia', 'TOKEN': 'secret-value'}
        args = ['/opt/demo', 'one two', '$HOME', '%U', ';false']
        one = generic.transient_argv('electron', 'nvidia', args, env)
        two = generic.transient_argv('electron', 'nvidia', args, env)
        self.assertNotEqual(next(x for x in one if x.startswith('--unit=')), next(x for x in two if x.startswith('--unit=')))
        for value in ('--collect', '--service-type=exec', '--expand-environment=no', '--property=ExitType=main', '--property=KillMode=control-group', '--property=PartOf=labwc-session.target'):
            self.assertIn(value, one)
        self.assertEqual(one[one.index('--') + 1:],
                         ['/usr/local/libexec/rsyslog-app-run', 'labwc-demo', '--', *args])
        self.assertIn('--setenv=TOKEN', one); self.assertNotIn('secret-value', ' '.join(one))
        unset = next(x for x in one if x.startswith('--property=UnsetEnvironment='))
        self.assertNotIn('LIBVA_DRIVER_NAME', unset)
        self.assertIn('DISPLAY', unset)
        self.assertIn('--property=NoNewPrivileges=no', one)
        self.assertFalse(any('RestrictSUIDSGID=' in x for x in one))

    def test_native_desktop_controls_keep_capture_and_host_identity_for_both_gpus(self):
        for mode in ('intel', 'nvidia'):
            for executable in ('foot', 'footclient', 'kitty', 'thunar', 'Thunar',
                               'labwc-desktop-appearance'):
                with self.subTest(mode=mode, executable=executable):
                    path = ('/usr/local/bin/' if executable.startswith('labwc-')
                            else '/usr/bin/') + executable
                    argv = generic.transient_argv('wayland', mode, [path], {})
                    # The package's argument-free footclient entry uses the
                    # standalone Foot path, with the same capture supervisor.
                    payload = '/usr/bin/foot' if executable == 'footclient' else path
                    label = Path(payload).name
                    self.assertEqual(argv[argv.index('--') + 1:], [
                        '/usr/local/libexec/rsyslog-app-run', 'labwc-' + label, '--', payload,
                    ])
                    self.assertIn('--property=StandardInput=null', argv)
                    self.assertIn('--property=PrivateUsers=no', argv)
                    self.assertIn('--property=PrivatePIDs=no', argv)
                    self.assertIn('--property=KillMode=' + (
                        'mixed' if payload == '/usr/bin/foot' else 'control-group'), argv)

    def test_transient_unset_environment_accepts_overlapping_gpu_exclusions(self):
        # The service manager rejects duplicates before creating the service. Exercise
        # the reported terminals/file manager and both generic toolkit routes,
        # without contacting a manager or discovering devices.
        self.enterContext(mock.patch.object(generic, 'menu_action_wait_arguments', return_value=[]))
        self.enterContext(mock.patch.object(generic.os, 'getuid', return_value=1000))
        self.enterContext(mock.patch.object(generic.os, 'getcwd', return_value='/fixture'))
        for mode, selectors in (
            ('launch', {}),
            ('intel', profiles.INTEL_ACCELERATION_ENV),
            ('nvidia', profiles.NVIDIA_ACCELERATION_ENV),
        ):
            for kind, executable in (
                ('wayland', '/usr/bin/foot'), ('wayland', '/usr/bin/footclient'),
                ('wayland', '/usr/bin/kitty'), ('wayland', '/usr/bin/thunar'),
                ('wayland', '/usr/bin/Thunar'), ('wayland', '/usr/bin/l3afpad'),
                ('electron', '/opt/fixture-electron'),
            ):
                with self.subTest(mode=mode, kind=kind, executable=executable):
                    environment = {'HOME': '/fixture', **selectors}
                    argv = generic.transient_argv(kind, mode, [executable], environment)
                    properties = [value for value in argv
                                  if value.startswith('--property=UnsetEnvironment=')]
                    self.assertEqual(len(properties), 1)
                    names = properties[0].split('=', 2)[2].split()
                    self.assertEqual(len(names), len(set(names)))
                    for name in names:
                        self.assertRegex(name, r'^[A-Za-z_][A-Za-z0-9_]*$')
                    # Check coverage independently of the combined constant:
                    # deduplication must not drop a GPU or loader exclusion.
                    required = set(generic.gpu.SELECTOR_NAMES) | {
                        'DISPLAY', 'XAUTHORITY', 'LD_PRELOAD', 'LD_AUDIT',
                        'LD_LIBRARY_PATH', 'PYTHONPATH', 'PYTHONHOME', 'BASH_ENV',
                        'ENV', 'NODE_OPTIONS', 'ELECTRON_RUN_AS_NODE',
                        'ELECTRON_NO_SANDBOX', 'LABWC_MENU_ACTION_WAIT',
                    }
                    self.assertTrue((required - environment.keys()).issubset(names))
                    self.assertFalse(set(names) & environment.keys())
                    for name in selectors:
                        self.assertIn('--setenv=' + name, argv)

    def test_env_assignments_are_not_shell_evaluated(self):
        env = {}
        args = generic.unwrap_env(['/usr/bin/env', 'EXAMPLE=$(touch /oops)', '/usr/bin/demo', '%U'], env)
        self.assertEqual(args, ['/usr/bin/demo', '%U']); self.assertEqual(env['EXAMPLE'], '$(touch /oops)')
        for name in ('HOME', 'DISPLAY', 'LD_PRELOAD', 'DBUS_SESSION_BUS_ADDRESS',
                     'WAYLAND_DISPLAY', 'WAYLAND_SOCKET', 'WLR_XWAYLAND', 'XWAYLAND_PATH',
                     'XWAYLAND_FUTURE', 'LABWC_PID', 'LABWC_SESSION_OWNER',
                     'LABWC_SESSION_APP', 'LABWC_NATIVE_APP_SESSION_UNIT',
                     'PYTHONSTARTUP', 'NODE_OPTIONS', 'SYSTEMD_BUS_ADDRESS'):
            with self.assertRaises(SystemExit): generic.unwrap_env(['env', name + '=bad', 'demo'], {})

    def test_generic_recipe_unsets_manager_display_and_lifecycle_authority(self):
        for executable in ('/usr/bin/demo', '/usr/bin/labwc-tweaks'):
            environment = {}
            with mock.patch.object(generic, 'assert_launch_allowed'), \
                    mock.patch.dict(generic.os.environ, {'LABWC_PID': '4567'}, clear=True):
                argv = generic.transient_argv('wayland', 'launch', [executable], environment)
            unset = next(arg.split('=', 2)[2].split() for arg in argv
                         if arg.startswith('--property=UnsetEnvironment='))
            for name in ('DISPLAY', 'XAUTHORITY', 'WAYLAND_SOCKET', 'WLR_XWAYLAND',
                         'LABWC_NATIVE_APP_SESSION_UNIT', 'LABWC_MANAGED_APP_SESSION_UNIT'):
                self.assertEqual(unset.count(name), 1)
            self.assertEqual('LABWC_PID' in unset, executable != '/usr/bin/labwc-tweaks')
            self.assertEqual('--setenv=LABWC_PID' in argv, executable == '/usr/bin/labwc-tweaks')

    def test_native_dispatch_defers_service_environment_to_native_owner(self):
        env = {"PATH": runtime.MANAGED_PATH}
        with mock.patch.object(generic.diagnostics, "register_unit") as register, \
                mock.patch.object(generic.diagnostics, "record_environment") as record:
            argv = generic.native_transient_dispatch_argv(
                "/usr/local/libexec/labwc-session-dispatch", "wayland", "launch",
                ["/usr/bin/thunar"], env)
        self.assertEqual(argv[-3:], ["/usr/bin/thunar", "--", "/usr/bin/thunar"])
        self.assertNotIn("GDK_DEBUG", env)
        self.assertNotIn("GIO_USE_VOLUME_MONITOR", env)
        self.assertNotIn("LABWC_SESSION_APP", env)
        register.assert_not_called()
        record.assert_not_called()
        self.assertEqual(argv[4], "--detach")
        self.assertEqual(argv[5], "/usr/bin/thunar")

    def test_native_wrapper_uses_toolkit_environment_not_electron_arguments(self):
        for mode, expected in (('intel', 'iHD'), ('nvidia', 'nvidia')):
            with ExitStack() as stack:
                stack.enter_context(mock.patch.object(generic.os, 'geteuid', return_value=1000))
                stack.enter_context(mock.patch.object(generic, 'prepare_generic_launch',
                    return_value=({'PATH': runtime.MANAGED_PATH}, mode)))
                stack.enter_context(mock.patch.object(generic.shutil, 'which', return_value='/usr/bin/demo'))
                stack.enter_context(mock.patch.object(generic, 'require_root_owned_executable', return_value='/usr/local/libexec/labwc-session-dispatch'))
                unlocked = stack.enter_context(mock.patch.object(generic, 'require_primary_gpg'))
                execute = stack.enter_context(mock.patch.object(generic.os, 'execve'))
                generic.main('wayland', [mode, '--', 'demo', 'a b'])
                unlocked.assert_called_once_with()
                _, argv, env = execute.call_args.args
                self.assertEqual(argv[:4], ['/usr/local/libexec/labwc-session-dispatch',
                                            '--dispatch-generic', 'wayland', mode])
                self.assertIn(argv[4], ("--wait", "--detach"))
                self.assertEqual(argv[5:], ['/usr/bin/demo', '--', '/usr/bin/demo', 'a b'])
                self.assertEqual(env['LIBVA_DRIVER_NAME'], expected)
                self.assertEqual(env['QT_QPA_PLATFORM'], 'wayland')
                execute.reset_mock()
                with mock.patch.object(generic, 'require_primary_gpg', side_effect=SystemExit(1)), self.assertRaises(SystemExit):
                    generic.main('wayland', [mode, '--', 'demo', 'a b'])
                execute.assert_not_called()

    def test_relative_lookup_result_becomes_absolute_before_capture_handoff(self):
        with tempfile.TemporaryDirectory(prefix='generic-relative-launch-') as temporary:
            directory = Path(temporary) / 'project'; directory.mkdir()
            for lookup, expected in (
                ('./fixture app', f'{directory}/./fixture app'),
                ('../bin/fixture', f'{directory}/../bin/fixture'),
                ('linked/../fixture', f'{directory}/linked/../fixture'),
            ):
                with self.subTest(lookup=lookup), ExitStack() as stack:
                    stack.enter_context(mock.patch.object(generic.os, 'geteuid', return_value=1000))
                    stack.enter_context(mock.patch.object(generic.os, 'getuid', return_value=1000))
                    stack.enter_context(mock.patch.object(generic.os, 'getcwd', return_value=str(directory)))
                    stack.enter_context(mock.patch.object(generic, 'prepare_generic_launch',
                        return_value=({'PATH': '/usr/bin:/bin'}, 'launch')))
                    stack.enter_context(mock.patch.object(generic.shutil, 'which', return_value=lookup))
                    network = stack.enter_context(mock.patch.object(generic, 'managed_network_command', return_value=None))
                    stack.enter_context(mock.patch.object(generic, 'require_root_owned_executable', return_value='/usr/local/libexec/labwc-session-dispatch'))
                    stack.enter_context(mock.patch.object(generic, 'require_primary_gpg'))
                    execute = stack.enter_context(mock.patch.object(generic.os, 'execve'))
                    arguments = ['a b', '$(literal)', ';literal', '--literal']
                    generic.main('wayland', ['launch', '--', lookup, *arguments])
                    _, argv, _ = execute.call_args.args
                    self.assertEqual(argv[:4], ['/usr/local/libexec/labwc-session-dispatch',
                                                '--dispatch-generic', 'wayland', 'launch'])
                    self.assertEqual(argv[5:], [expected, '--', expected, *arguments])
                    network.assert_called_once_with('launch', [expected, *arguments], kind='wayland',
                                                    requested_mode='launch')

    def test_apparmor_module_grants_cover_trusted_bootstrap_scopes(self):
        # Compare the real source manifest with the exact read allowlists.
        # Parent/child domains remain distinct; no recursive module grant.
        wrappers = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        wrappers = wrappers.replace('#include <abstractions/managed-app-payload>',
            (TARGET / 'etc/apparmor.d/desktop/abstractions/managed-app-payload').read_text())
        compat = (TARGET / 'etc/apparmor.d/desktop/zoom-discord-compat.tmpl').read_text()

        def grants(policy, name):
            body = policy.split(f'profile {name} ', 1)[1]
            rule = next(line.strip() for line in body.splitlines()
                        if line.strip().startswith(
                            '__INSTALLER_PATH_DIR_PYTHON3_SITE_PACKAGES__/labwc_managed_app/{')
                        and line.endswith('}.py r,'))
            return {module + '.py' for module in rule.split('/{', 1)[1].split('}', 1)[0].split(',')}

        cases = (
            (wrappers, 'labwc-app', (integrity.PackageScope.NATIVE,)),
            (wrappers, 'labwc-chatgpt', (integrity.PackageScope.NATIVE,)),
            (wrappers, 'app-bwrap', (integrity.PackageScope.WAYLAND,)),
            (compat, 'labwc-wayland-compat-app', (integrity.PackageScope.WAYLAND_COMPAT,)),
            (compat, 'wayland-compat-app-bwrap',
             (integrity.PackageScope.COMPAT_PORTAL,)),
        )
        for policy, name, scopes in cases:
            with self.subTest(profile=name):
                required = {module for scope in scopes for module in integrity.MODULES_BY_SCOPE[scope]}
                allowed = grants(policy, name)
                self.assertFalse(required - allowed, f'missing module grants: {required - allowed}')
                if policy is wrappers:
                    self.assertFalse(allowed.intersection(integrity.COMPATIBILITY_MODULES))

    def test_new_scopes_participate_in_integrity_inventory(self):
        for scope in (integrity.PackageScope.ELECTRON, integrity.PackageScope.WAYLAND):
            self.assertIn('generic.py', integrity.MODULES_BY_SCOPE[scope])
        self.assertIn('generic.py', integrity.ALL_MODULES)


class ChatGPTEnvironmentTests(unittest.TestCase):
    def test_both_native_log_spellings_bind_the_same_managed_runtime_directory(self):
        pairs = profiles.PERSISTENT_SANDBOX_CONFIG['chatgpt']['rw_bind_directory_pairs']
        selected = [(source, destination) for source, destination in pairs
                    if destination in ('/data/codex/log', '/data/codex/usr/home/log')]
        self.assertEqual({destination for _, destination in selected},
                         {'/data/codex/log', '/data/codex/usr/home/log'})
        self.assertEqual({source for source, _ in selected},
                         {'/var/log/managed/models/openai/chatgpt/runtime'})
        tmpfiles = payload_read_text(TARGET / 'etc/tmpfiles.d/80-codex-storage.conf')
        self.assertIn('d __INSTALLER_DEVOPS_CODEX_HOME__/log 2770 ', tmpfiles)

    def test_private_capture_precedes_authoritative_environment_activation(self):
        wrapper = payload_read_text(TARGET / 'usr/local/bin/chatgpt')
        self.assertIn('exec /usr/bin/env -i', wrapper)
        self.assertIn('/usr/local/libexec/labwc-chatgpt-log-runner', wrapper)
        self.assertNotIn('. "$profile_path"', wrapper)
        self.assertNotIn('/bin/sh -eu -c', wrapper)
        loader = payload_read_text(TARGET / 'usr/local/lib/python3/dist-packages/labwc_managed_app/environment.py')
        self.assertIn("'. \"$1\" >&2; devops_de_apply_environment >&2; exec /usr/bin/env -0'", loader)

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(); self.addCleanup(self.temporary.cleanup)
        self.home = Path(self.temporary.name); directory = self.home / '.profile.d'; directory.mkdir(mode=0o700)
        self.profile = directory / '71-devops-de.sh'
        self.profile.write_text('devops_de_apply_environment() {\nexport DEVOPS_DE_ACTIVE=1 DEVOPS_DE_ENVIRONMENT_READY=1\nexport CODEX_HOME=/data/codex/usr/home\nexport PATH=/data/codex/lib:/usr/bin:/bin\nexport PACKER_CONFIG="$HOME/.config/packer/config"\nexport EXTRA_PROFILE_EXPORT="space value"\n}\n')
        self.profile.chmod(0o600)
        self.stack = ExitStack(); self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(environment, 'current_user_home', return_value=str(self.home)))
        self.stack.enter_context(mock.patch.object(environment, 'current_user_name', return_value='alice'))
        self.stack.enter_context(mock.patch.object(environment, 'current_user_runtime_dir', return_value='/run/user/1000'))
        self.stack.enter_context(mock.patch.object(environment, 'validate_chatgpt_work_areas'))
        self.stack.enter_context(mock.patch.object(session, 'assert_launch_allowed'))

    def test_inactive_desktop_launch_collects_all_exports(self):
        with mock.patch.dict(os.environ, {}, clear=True): result = environment.validated_chatgpt_devops_environment()
        self.assertEqual(result['CODEX_HOME'], '/data/codex/usr/home')
        self.assertEqual(result['EXTRA_PROFILE_EXPORT'], 'space value')
        self.assertEqual(result['PACKER_CONFIG'], str(self.home) + '/.config/packer/config')
        self.assertNotIn('HOME', result)
        self.assertEqual(result['DEVOPS_DE_ENVIRONMENT_READY'], '1')

    def test_chatgpt_filters_proxy_exports_without_discarding_devops_settings(self):
        names = ('HTTP_PROXY', 'https_proxy', 'ALL_PROXY', 'NO_PROXY',
                 'npm_config_https_proxy', 'npm_config_noproxy', 'GIT_PROXY_COMMAND')
        with self.profile.open('a') as profile:
            for name in names:
                profile.write(f'export {name}=ignored\n')
        with mock.patch.dict(os.environ, {'HTTPS_PROXY': 'ambient'}, clear=True):
            result = environment.validated_chatgpt_devops_environment()
        for name in (*names, 'HTTPS_PROXY'):
            self.assertNotIn(name, result)
        self.assertEqual(result['EXTRA_PROFILE_EXPORT'], 'space value')
        self.assertEqual(result['CODEX_HOME'], '/data/codex/usr/home')

    def test_partial_activation_marker_is_repaired(self):
        with mock.patch.dict(os.environ, {'DEVOPS_DE_ACTIVE': '1'}, clear=True):
            result = environment.chatgpt_devops_source_environment()
        self.assertEqual(result['DEVOPS_DE_ENVIRONMENT_READY'], '1')
        self.assertEqual(result['CODEX_HOME'], '/data/codex/usr/home')

    def test_writable_profile_is_rejected(self):
        self.profile.chmod(0o666)
        with mock.patch.dict(os.environ, {}, clear=True), self.assertRaises(SystemExit):
            environment.chatgpt_devops_source_environment()

    def test_backend_identity_and_canonical_wrapper(self):
        text = payload_read_text(TARGET / 'etc/skel-desktop/.config/systemd/user/codex-app-server.service')
        for expected in ('Environment=HOME=%h USER=%u LOGNAME=%u XDG_RUNTIME_DIR=%t',
                         'Environment=CODEX_HOME=/data/codex/usr/home',
                         'ExecStart=/usr/local/libexec/rsyslog-app-run codex-app-server -- /data/codex/lib/codex app-server --listen unix:///data/codex/sockets/app-server-backend.sock'):
            self.assertIn(expected, text)
        wrapper = payload_read_text(TARGET / 'data/codex/lib/codex')
        self.assertIn('devops_de_apply_environment', wrapper)

    def test_chatgpt_handoff_preserves_exports_not_untrusted_identity(self):
        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, {'DEVOPS_DE_ACTIVE': '1', 'DEVOPS_DE_ENVIRONMENT_READY': '1', 'HOME': '/bad', 'WAYLAND_DISPLAY': 'wayland-1', 'CODEX_HOME': '/data/codex/usr/home', 'CUSTOM_TOKEN': 'private-token'}, clear=True))
            stack.enter_context(mock.patch.object(session, 'system_owner', return_value=(0, 0)))
            stack.enter_context(mock.patch.object(session, 'require_root_owned_executable', side_effect=lambda label, path: path))
            execute = stack.enter_context(mock.patch.object(session.os, 'execve'))
            session.redirect_native_from_private_users('chatgpt', 'intel', [])
            _, argv, env = execute.call_args.args
            self.assertNotIn('HOME', env)  # Native owner derives the account identity.
            self.assertEqual(env['CUSTOM_TOKEN'], 'private-token')
            self.assertNotIn('CUSTOM_TOKEN', ' '.join(argv))
            self.assertNotIn('private-token', ' '.join(argv))
            self.assertEqual(argv[:4], [session.SESSION_DISPATCH_PATH, '--dispatch', 'chatgpt', 'intel'])
            self.assertEqual(argv[5:], ['--wait', '--'])

    def test_active_handoff_rejects_loader_injection_before_exec(self):
        for name in ('LD_PRELOAD', 'LD_LIBRARY_PATH', 'PYTHONPATH', 'BASH_ENV', 'GCONV_PATH',
                     'DBUS_SYSTEM_BUS_ADDRESS', 'GLIBC_TUNABLES'):
            with ExitStack() as stack:
                stack.enter_context(mock.patch.dict(os.environ, {
                    'DEVOPS_DE_ACTIVE': '1', 'DEVOPS_DE_ENVIRONMENT_READY': '1',
                    'WAYLAND_DISPLAY': 'wayland-1', name: '/bad'}, clear=True))
                stack.enter_context(mock.patch.object(session, 'system_owner', return_value=(0, 0)))
                stack.enter_context(mock.patch.object(session, 'require_root_owned_executable', side_effect=lambda label, path: path))
                execute = stack.enter_context(mock.patch.object(session.os, 'execve'))
                with self.assertRaises(SystemExit):
                    session.redirect_native_from_private_users('chatgpt', 'intel', [])
                execute.assert_not_called()


class InstallerRegressionTests(unittest.TestCase):
    def test_codex_backend_command_matches_the_actual_installer_guard(self):
        source = payload_read_text(FORKY / 'scripts/late/devops/codex-appserver.sh')
        failure = source.index('devops_fatal "Codex app-server backend does not use the managed wrapper command"')
        start = source.rfind('  grep -Fqx', 0, failure)
        self.assertGreaterEqual(start, 0)
        command = shlex.split(source[start:failure].replace('\\\n', ''))
        self.assertEqual(command[:2], ['grep', '-Fqx'])
        self.assertEqual(command[3:], ['$service_tmp', '||'])
        backend = payload_read_text(TARGET / 'etc/skel-desktop/.config/systemd/user/codex-app-server.service')
        self.assertIn(command[2], backend.splitlines())

    def test_every_host_profile_defines_both_launchers(self):
        profiles = list((FORKY / 'hosts/profiles').glob('*.env')); self.assertTrue(profiles)
        for path in profiles:
            text = payload_read_text(path)
            if 'LABWC_MANAGED_APP_DEFAULT_EXEC=' not in text: continue
            for kind in ('ELECTRON', 'WAYLAND'):
                self.assertIn(f'LABWC_{kind}_APP_DEFAULT_EXEC="/usr/local/bin/labwc-{kind.lower()}-app nvidia"', text)

    def test_generic_hardware_fallback_matches_selected_hardware(self):
        source = payload_read_text(FORKY / 'scripts/desktop/detect.sh')
        function = source[source.index('desktop_resolve_generic_app_default_exec() ('):source.index('\ndesktop_resolve_generic_app_defaults()')]
        for intel, nvidia, expected in (('true', 'true', 'nvidia'), ('true', 'false', 'intel'), ('false', 'false', 'launch')):
            script = f'LABWC_INTEL_ACCELERATION_AVAILABLE={intel}\nLABWC_NVIDIA_ACCELERATION_AVAILABLE={nvidia}\n' + function + '\ndesktop_resolve_generic_app_default_exec labwc-electron-app "/usr/local/bin/labwc-electron-app nvidia"\n'
            result = subprocess.run(payload_installed_argv(['/bin/sh', '-eu', '-c', script]), capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.strip(), '/usr/local/bin/labwc-electron-app ' + expected)

    def test_tuta_is_home_scoped_and_installed_with_ownership(self):
        self.assertFalse(payload_source_exists(TARGET / 'usr/share/applications/tuta-mail.desktop'))
        self.assertTrue(payload_source_is_file(TARGET / 'etc/skel-desktop/.local/share/applications/tutanota-desktop.desktop'))
        components = payload_read_text(FORKY / 'scripts/desktop/components.sh')
        self.assertIn('"$account_home/.local/share/applications/tutanota-desktop.desktop"', components)
        self.assertIn('chown "$uid:$gid" "$account_home/.local/share/applications/tutanota-desktop.desktop"', components)

    def test_firstboot_renderer_nested_shell_is_not_truncated(self):
        function = shell_function(payload_read_text(FORKY / 'scripts/firstboot/04-validation.sh'), 'desktop_renderer_policy_matches')
        with tempfile.TemporaryDirectory() as temp:
            recorder, capture = Path(temp) / 'record.py', Path(temp) / 'argv.json'
            recorder.write_text('import json,os,sys\nwith open(os.environ["CAPTURE"],"w") as f: json.dump(sys.argv[1:],f)\n')
            def record(body):
                body = body.replace('/bin/sh -eu -c', shlex.quote(sys.executable) + ' ' + shlex.quote(str(recorder)), 1)
                run = subprocess.run(payload_installed_argv(['/bin/sh', '-c', body + '\ndesktop_renderer_policy_matches']), env={**os.environ, 'CAPTURE': str(capture)}, capture_output=True, timeout=5)
                self.assertEqual(run.returncode, 0, run.stderr)
                return json.loads(payload_read_text(capture))
            fixed = record(function)
            self.assertEqual(len(fixed), 2)  # complete script, then argv[0]=sh
            check = subprocess.run(payload_installed_argv(['/bin/sh', '-n', '-c', fixed[0]]), capture_output=True, timeout=5)
            self.assertEqual(check.returncode, 0, check.stderr)
            broken = record(function.replace("'\"'\"'", "'"))
            check = subprocess.run(payload_installed_argv(['/bin/sh', '-n', '-c', broken[0]]), capture_output=True, timeout=5)
            self.assertNotEqual(check.returncode, 0)

    def test_optional_tool_diagnostics_are_private_and_codex_install_is_not_probed(self):
        tools = load_source(FORKY / 'scripts/late/devops-tools.py', 'tested_devops_version_probe')
        captured = {}
        def verify(policy, env):
            captured.update(env); self.assertTrue(Path(env['HOME']).is_dir())
            self.assertEqual(env['CHECKPOINT_DISABLE'], '1')
            for name in ('XDG_CONFIG_HOME', 'XDG_CACHE_HOME', 'XDG_DATA_HOME', 'XDG_STATE_HOME'):
                self.assertTrue(env[name].startswith(env['HOME'] + '/'))
        with mock.patch.object(tools, '_verify_installation', side_effect=verify): tools.verify_installation(object())
        self.assertNotEqual(captured['HOME'], '/')
        self.assertFalse(payload_source_exists(Path(captured['HOME'])))
        devops = payload_read_text(FORKY / 'scripts/late/devops.sh')
        self.assertNotIn('codex_verify_version', devops)
        self.assertIn('[ -x "$candidate_binary_path" ] && [ ! -L "$candidate_binary_path" ] ||', devops)
        self.assertIn('[ -x "$binary_path" ] && [ ! -L "$binary_path" ] ||', devops)

    def test_apparmor_covers_root_cause_not_null_profiles_or_root_codex(self):
        policy = payload_read_text(TARGET / 'etc/apparmor.d/desktop-utilities')
        self.assertIn('/usr/bin/bwrap rCx -> editor-glycin-bwrap,', policy)
        self.assertIn('owner @{PROC}/[0-9]*/cgroup r,', policy)
        for peer in ('bitwarden', 'filen', 'vivaldi-bin', 'vivaldi-stable'):
            self.assertIn('ptrace (read) peer=' + peer + ',', policy)
        self.assertNotIn('null-/usr/bin/bwrap', policy)
        self.assertNotIn('/.codex', policy)


if __name__ == '__main__':
    unittest.main()
