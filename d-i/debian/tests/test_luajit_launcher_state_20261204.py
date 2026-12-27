"""Static wiring and isolated native fixture for the LuaJIT launcher reader."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import json
import os
import shutil
import subprocess
import tempfile
import unittest

from payload_fixture import read_text
from fixture_render import rendered_path_text
from help_launch_vectors import LAUNCH_CASES, LOCAL_CASES, USAGE

SEED = Path(__file__).resolve().parents[1]
TARGET = SEED / 'hooks/target'
SOURCE = TARGET / 'usr/local/libexec/desktop/labwc-waybar-launcher-state'


class LauncherState(unittest.TestCase):
    def test_both_bars_and_suites_select_the_same_reader(self):
        for name in ('internal-launcher', 'external-launcher'):
            module = (TARGET / 'etc/skel-desktop/.config/waybar/modules' / (name + '.tmpl')).read_text()
            self.assertIn('labwc-waybar-launcher-state"', module)
            self.assertNotIn('labwc-waybar-exec menu-state', module)
        for suite in ('forky', 'trixie'):
            for tier in ('base', 'medium', 'full'):
                role = SEED.parent / suite / 'classes/class-select/role/desktop' / (tier + '.cfg')
                self.assertIn(' luajit ', role.read_text())
        self.assertIn('labwc-waybar-launcher-state 0755',
                      (SEED / 'scripts/desktop/components/target-assets.sh').read_text())
        policy = read_text(TARGET / 'etc/apparmor.d/labwc-session')
        self.assertIn('labwc-waybar-launcher-state rix,', policy)
        source = SOURCE.read_text()
        self.assertIn('/bin/luajit -E', source)
        self.assertIn('C.close_range(3, 0xffffffff, 0)', source)
        self.assertNotIn('os.execute(', source)

    @unittest.skipUnless(shutil.which('luajit') == '/usr/bin/luajit',
                         'requires packaged LuaJIT in the isolated guest')
    def test_marker_protocol_and_no_follow_behavior(self):
        with tempfile.TemporaryDirectory() as temp:
            root = Path(temp)
            root_guest = os.geteuid() == 0
            uid = 65534 if root_guest else os.getuid()
            root.chmod(0o755)
            runtime = root / str(uid)
            runtime.mkdir(mode=0o700)
            if root_guest:
                os.chown(runtime, uid, uid)
            source = root / 'reader.lua'
            source.write_text(rendered_path_text(SOURCE.read_text()).replace(
                '"/run/user/"', '"' + str(root) + '/"'))
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root),
                   'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
                   'LUA_INIT': 'error("must not execute")'}
            source.chmod(0o644)

            def drop():
                os.setgroups([])
                os.setgid(uid)
                os.setuid(uid)

            def state():
                result = subprocess.run(['/usr/bin/luajit', '-E', str(source)], env=env,
                                        preexec_fn=drop if root_guest else None,
                                        capture_output=True, text=True, timeout=3, check=True)
                return json.loads(result.stdout)['class']

            marker = runtime / 'labwc-main-menu.pid'
            self.assertEqual(state(), 'idle')
            marker.write_text('123\n')
            marker.chmod(0o600)
            if root_guest:
                os.chown(marker, uid, uid)
            self.assertEqual(state(), 'active')
            marker.write_text('0\n')
            self.assertEqual(state(), 'idle')
            marker.write_text('123\n')
            marker.chmod(0o644)
            self.assertEqual(state(), 'idle')
            marker.unlink()
            os.mkfifo(marker, 0o600)
            if root_guest:
                os.chown(marker, uid, uid)
            self.assertEqual(state(), 'idle')
            marker.unlink()
            other = root / 'other'
            other.write_text('123\n')
            other.chmod(0o600)
            marker.symlink_to(other)
            self.assertEqual(state(), 'idle')


class PowerDispatcher(unittest.TestCase):
    def test_exact_native_frontend_and_separate_interactive_profile(self):
        source = (TARGET / 'usr/local/bin/desktop/labwc-power-settings').read_text()
        self.assertIn('/bin/luajit -E', source)
        self.assertIn('jit.off()', source)
        self.assertIn('C.close_range(3, 0xffffffff, 0)', source)
        self.assertNotIn('os.execute(', source)
        staging = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        self.assertIn('labwc-power-profile-menu 0755', staging)
        policy = read_text(TARGET / 'etc/apparmor.d/desktop-wrappers')
        router = policy.split('profile labwc-power-settings ', 1)[1].split('\n}', 1)[0]
        picker = policy.split('profile labwc-power-profile-menu ', 1)[1].split('\n}', 1)[0]
        self.assertIn('labwc-power-profile-menu rPx -> labwc-power-profile-menu,', router)
        self.assertNotIn('wrapper-python', router)
        self.assertNotIn('labwc-admin-action', picker)
        self.assertNotIn('labwc-logout', picker)
        self.assertIn('peer={labwc-computer-management,unconfined}', picker)
        management = policy.split('profile labwc-computer-management ', 1)[1].split('\n}', 1)[0]
        self.assertIn('peer={labwc-podman-menu,labwc-fuzzel,labwc-power-profile-menu}', management)
        diagnostics = (SEED / 'scripts/firstboot/04-validation.sh.tmpl').read_text()
        self.assertIn('labwc-power-profile-menu __INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-network-scan-menu', diagnostics)

    @unittest.skipUnless(shutil.which('luajit'),
                         'requires packaged LuaJIT in the isolated guest')
    def test_fixed_argv_with_inert_backends(self):
        with tempfile.TemporaryDirectory(prefix='power-dispatch-fixture-') as temp:
            root = Path(temp)
            source = rendered_path_text(
                (TARGET / 'usr/local/bin/desktop/labwc-power-settings').read_text())
            for installed in ('/usr/local/bin/labwc-lock', '/usr/local/bin/labwc-logout',
                              '/usr/local/libexec/labwc-admin-action',
                              '/usr/local/libexec/labwc-power-profile-menu'):
                backend = root / Path(installed).name
                backend.write_text('#!/bin/sh\nprintf "%s\\n" "${0##*/}" "$@"\nexit 23\n')
                backend.chmod(0o700)
                source = source.replace('"' + installed + '"', '"' + str(backend) + '"')
            script = root / 'dispatcher.lua'
            script.write_text(source)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'TMPDIR': str(root),
                   'LUA_INIT': 'error("must not execute")'}
            for args, expected in (([], ['labwc-power-profile-menu']),
                                   (['lock'], ['labwc-lock']),
                                   (['logout'], ['labwc-logout']),
                                   (['suspend'], ['labwc-admin-action', 'suspend']),
                                   (['reboot'], ['labwc-admin-action', 'reboot']),
                                   (['poweroff'], ['labwc-admin-action', 'poweroff'])):
                with self.subTest(args=args):
                    result = subprocess.run(['/usr/bin/luajit', '-E', str(script), *args],
                                            env=env, capture_output=True, text=True, timeout=3)
                    self.assertEqual(result.returncode, 23, result.stderr)
                    self.assertEqual(result.stdout.splitlines(), expected)
            for args in (['shutdown'], ['poweroff', 'extra'], ['reboot;id']):
                result = subprocess.run(['/usr/bin/luajit', '-E', str(script), *args],
                                        env=env, capture_output=True, text=True, timeout=3)
                self.assertEqual(result.returncode, 64)
                self.assertEqual(result.stdout, '')


class HelpLauncher(unittest.TestCase):
    @unittest.skipUnless(shutil.which('luajit') == '/usr/bin/luajit',
                         'requires packaged LuaJIT in the isolated guest')
    def test_fixed_help_launch_and_topic_validation(self):
        source = rendered_path_text(
            (TARGET / 'usr/local/bin/desktop/labwc-help').read_text())
        with tempfile.TemporaryDirectory(prefix='help-launch-fixture-') as temp:
            root = Path(temp)
            backend = root / 'app'
            backend.write_text('#!/bin/sh\n[ -z "${LABWC_MENU_ACTION_WAIT+x}${LUA_INIT+x}${HELP_PRIVATE_TEST+x}" ] || exit 99\n[ "$WAYLAND_DISPLAY" = "wayland-7" ] || exit 98\nprintf "%s\\n" "$@"\nexit 23\n')
            backend.chmod(0o700)
            launcher = root / 'help.lua'
            self.assertEqual(source.count('"/usr/local/libexec/labwc-session-dispatch"'), 1)
            launcher.write_text(source.replace('"/usr/local/libexec/labwc-session-dispatch"', json.dumps(str(backend))))
            env = {'PATH': '/usr/bin:/bin', 'HOME': temp, 'TMPDIR': temp,
                   'LABWC_MENU_ACTION_WAIT': '1', 'LUA_INIT': 'error("must not execute")',
                   'HELP_PRIVATE_TEST': 'not-forwarded', 'WAYLAND_DISPLAY': 'wayland-7'}
            def run(args):
                return subprocess.run(['/usr/bin/luajit', '-E', str(launcher), *args],
                                      env=env, capture_output=True, text=True, timeout=3)
            for args, accepted in LAUNCH_CASES:
                with self.subTest(args=args):
                    result = run(args)
                    self.assertEqual(result.returncode, 23 if accepted else 2, result.stderr)
                    if accepted:
                        self.assertEqual(result.stdout.splitlines(), ['--help-launch', '--', *args])
                        self.assertEqual(result.stderr, '')
                    else:
                        self.assertEqual(result.stdout, '')
                        self.assertEqual(result.stderr, USAGE + '\n')
            for args, output in LOCAL_CASES:
                with self.subTest(args=args):
                    result = run(args)
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stdout, output + '\n')
                    self.assertEqual(result.stderr, '')


class RetiredCompatibilityLaunchers(unittest.TestCase):
    def test_vendor_specific_wrappers_are_absent(self):
        for app in ('discord', 'zoom'):
            self.assertFalse((TARGET / 'usr/local/bin/desktop' / app).exists())


class WayscriberConfig(unittest.TestCase):
    @unittest.skipUnless(shutil.which('luajit') == '/usr/bin/luajit',
                         'requires packaged LuaJIT in the isolated guest')
    def test_config_editor_identity_metadata_and_fixed_argv(self):
        with tempfile.TemporaryDirectory(prefix='wayscriber-config-fixture-') as name:
            root = Path(name)
            root.chmod(0o755)
            root_guest = os.geteuid() == 0
            uid = 65534 if root_guest else os.getuid()
            home = root / 'account-home'
            directory = home / '.config/wayscriber'
            directory.mkdir(parents=True, mode=0o700)
            if root_guest:
                for path in (home, home / '.config', directory):
                    os.chown(path, uid, uid)
            config = directory / 'config.toml'
            backend = root / 'terminal'
            backend.write_text('#!/bin/sh\n[ -z "${PYTHONPATH+x}" ] || exit 99\n'
                               'printf "%s\\0" "$@" "$HOME" "$PATH"\nexit 23\n')
            backend.chmod(0o755)
            source = rendered_path_text((TARGET / 'usr/local/libexec/desktop/labwc-wayscriber-config').read_text())
            self.assertIn('local home = ffi.string(record[0].pw_dir)', source)
            script = root / 'editor.lua'
            script.write_text(source.replace('local home = ffi.string(record[0].pw_dir)',
                                             'local home = ' + json.dumps(str(home)))
                                    .replace('"/usr/local/bin/labwc-terminal"', json.dumps(str(backend))))
            script.chmod(0o644)
            def drop():
                os.setgroups([])
                os.setgid(uid)
                os.setuid(uid)
            env = {'PATH': '/usr/bin:/bin', 'HOME': '/not-the-account', 'TMPDIR': name,
                   'LABWC_SESSION_OWNER': 'desktop', 'PYTHONPATH': '/untrusted',
                   'LUA_INIT': 'error("must not execute")'}
            def run(args=(), **updates):
                return subprocess.run(['/usr/bin/luajit', '-E', str(script), *args],
                    env=dict(env, **updates), preexec_fn=drop if root_guest else None,
                    capture_output=True, timeout=3)
            def accepted():
                result = run()
                self.assertEqual(result.returncode, 23, result.stderr)
                self.assertEqual(result.stdout, b'\0'.join(os.fsencode(value) for value in
                    ('--micro', config, home, '/usr/local/bin:/usr/bin:/bin')) + b'\0')
            accepted()  # The editor may create a missing config.
            config.write_text('fixture')
            config.chmod(0o600)
            if root_guest:
                os.chown(config, uid, uid)
            accepted()
            config.chmod(0o666)
            self.assertEqual(run().returncode, 1)
            config.chmod(0o600)
            alias = directory / 'alias'
            os.link(config, alias)
            self.assertEqual(run().returncode, 1)
            alias.unlink()
            config.unlink()
            config.symlink_to(directory / 'missing')
            self.assertEqual(run().returncode, 1)
            config.unlink()
            os.mkfifo(config, 0o600)
            if root_guest:
                os.chown(config, uid, uid)
            self.assertEqual(run().returncode, 1)
            config.unlink()
            directory.chmod(0o777)
            self.assertEqual(run().returncode, 1)
            directory.chmod(0o700)
            self.assertEqual(run(['--unexpected']).returncode, 64)
            self.assertEqual(run(LABWC_SESSION_OWNER='greeter').returncode, 1)
            if root_guest:
                result = subprocess.run(['/usr/bin/luajit', '-E', str(script)], env=env,
                                        capture_output=True, timeout=3)
                self.assertEqual(result.returncode, 64)

    def test_editor_keeps_terminal_profile_transition(self):
        policy = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        profile = policy.split('profile labwc-wayscriber-config ', 1)[1].split('\n}', 1)[0]
        self.assertIn('luajit{,-*} rix,', profile)
        self.assertIn('labwc-terminal rPx -> labwc-terminal,', profile)
        self.assertNotIn('wrapper-python', profile)
        installer = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        self.assertIn('labwc-wayscriber-config 0755', installer)

class SattyLauncher(unittest.TestCase):
    @unittest.skipUnless(shutil.which('luajit') == '/usr/bin/luajit'
                         and os.uname().machine == 'x86_64',
                         'requires the pinned amd64 LuaJIT target in an isolated guest')
    def test_private_loader_metadata_and_exact_argv(self):
        with tempfile.TemporaryDirectory(prefix='satty-launch-fixture-') as name:
            root = Path(name)
            runtime = root / 'private-glibc'
            loader = runtime / 'usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2'
            loader.parent.mkdir(parents=True)
            binary = root / 'satty-binary'
            binary.write_text('fixture only')
            binary.chmod(0o755)
            loader.write_text('#!/bin/sh\n[ -z "${GTK_THEME+x}" ] || exit 99\n'
                              'printf "%s\\0" "$@" "$PATH" "$LC_ALL"\nexit 23\n')
            loader.chmod(0o755)
            source = rendered_path_text((TARGET / 'usr/local/bin/desktop/satty').read_text())
            source = source.replace('"/opt/glibc/2.44-1/satty"', json.dumps(str(runtime)))
            source = source.replace('"/usr/local/libexec/satty/satty"', json.dumps(str(binary)))
            # The production trusted owner is always root. A non-root
            # isolated guest tests the identical metadata contract using only
            # its own fixture UID; it does not change installed authority.
            source = source.replace('local trusted_uid = 0', 'local trusted_uid = ' + str(os.getuid()))
            script = root / 'satty.lua'
            script.write_text(source)
            env = {'PATH': '/usr/bin:/bin', 'HOME': name, 'TMPDIR': name,
                   'GTK_THEME': 'fixture-theme', 'LUA_INIT': 'error("must not execute")'}
            def run(args=()):
                return subprocess.run(['/usr/bin/luajit', '-E', str(script), *args],
                    env=env, capture_output=True, timeout=3)
            args = ['--filename', 'space here.png', '', 'café', '$(false)']
            result = run(args)
            self.assertEqual(result.returncode, 23, result.stderr)
            library_path = (f'{runtime}/usr/lib/x86_64-linux-gnu:'
                            f'{runtime}/lib/x86_64-linux-gnu:/usr/local/lib/x86_64-linux-gnu:'
                            '/usr/lib/x86_64-linux-gnu:/lib/x86_64-linux-gnu')
            self.assertEqual(result.stdout, b'\0'.join(os.fsencode(value) for value in
                ['--library-path', library_path, binary, *args,
                 '/usr/local/bin:/usr/bin:/bin', 'C.UTF-8']) + b'\0')
            runtime.chmod(0o777)
            self.assertEqual(run().returncode, 1)
            runtime.chmod(0o755)
            binary.chmod(0o777)
            self.assertEqual(run().returncode, 1)
            binary.chmod(0o755)
            loader.chmod(0o777)
            self.assertEqual(run().returncode, 1)
            loader.chmod(0o755)
            other = root / 'other-runtime'
            runtime.rename(other)
            runtime.symlink_to(other, target_is_directory=True)
            self.assertEqual(run().returncode, 1)
            runtime.unlink()
            other.rename(runtime)
            binary.unlink()
            binary.symlink_to(loader)
            self.assertEqual(run().returncode, 1)

    def test_private_loader_and_capture_profile_wiring(self):
        policy = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        wrapper = policy.split('profile satty ', 1)[1].split('\n}', 1)[0]
        self.assertIn('luajit{,-*} rix,', wrapper)
        self.assertNotIn('/bin/find rix,', wrapper)
        self.assertIn('ld-linux-x86-64.so.2 rPx -> satty-runtime,', wrapper)
        runtime = policy.split('profile satty-runtime ', 1)[1].split('\n}', 1)[0]
        self.assertIn('signal (receive) set=(term kill) peer=labwc-capture,', runtime)
        self.assertIn('signal (send) set=(chld) peer=labwc-capture,', runtime)
        self.assertIn('__INSTALLER_PATH_DIR_USR__/bin/wl-copy rix,', runtime)
        self.assertIn('__INSTALLER_PATH_DIR_RUN__/dbus/system_bus_socket rw,', runtime)
        self.assertIn('member={Hello,AddMatch,RemoveMatch,GetNameOwner,StartServiceByName}', runtime)
        self.assertIn('__INSTALLER_PATH_DIR_ETC__/fstab r,', runtime)
        self.assertIn('__INSTALLER_PATH_DIR_RUN__/mount/utab r,', runtime)
        self.assertIn('owner @{PROC}/@{pid}/{cmdline,mountinfo,mounts} r,', runtime)
        capture = policy.split('profile labwc-capture ', 1)[1].split('\n}', 1)[0]
        self.assertIn('signal (send) set=(term kill) peer={satty,satty-runtime},', capture)
        self.assertIn('signal (receive) set=(chld) peer={satty,satty-runtime},', capture)
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL__/cuda-*/targets/*/lib/libOpenCL.so* mr,', capture)
        self.assertIn('@{sys}/devices/system/node/ r,', capture)
        satty_cfg = (TARGET / 'etc/skel-desktop/.config/satty/config.toml.tmpl').read_text()
        self.assertIn('floating-hack = false', satty_cfg)
        rc_xml = (TARGET / 'etc/skel-desktop/.config/labwc/rc.xml.tmpl').read_text()
        self.assertIn('<windowRule identifier="org.satty.satty" serverDecoration="no" />', rc_xml)
        source = (TARGET / 'usr/local/bin/desktop/satty').read_text()
        self.assertIn('/bin/luajit -E', source)
        self.assertIn('C.close_range(3, 0xffffffff, 0)', source)
        self.assertNotIn('os.execute(', source)


class ApplicationLauncher(unittest.TestCase):
    @unittest.skipUnless(shutil.which('luajit') == '/usr/bin/luajit',
                         'requires the packaged LuaJIT target in an isolated guest')
    def test_rendered_launcher_config_exec_and_guard(self):
        with tempfile.TemporaryDirectory(prefix='application-launcher-') as name:
            root = Path(name)
            root.chmod(0o755)
            root_guest = os.getuid() == 0
            uid = 65534 if root_guest else os.getuid()

            def drop():
                os.setgroups([])
                os.setgid(uid)
                os.setuid(uid)

            config = root / 'desktop.conf'
            script = root / 'launcher.lua'
            source = rendered_path_text((TARGET / 'usr/local/bin/desktop/labwc-run').read_text())
            source = source.replace('local trusted_uid = 0', 'local trusted_uid = ' + str(os.getuid()))
            source = source.replace('"/etc/labwc/desktop.conf"', json.dumps(str(config)))
            source = source.replace('"/run/user"', json.dumps(str(root / 'runtime')))
            for backend, path in (('labwc-fuzzel', '/usr/local/bin/labwc-fuzzel'),
                                  ('labwc-main-menu', '/usr/local/bin/labwc-main-menu'),
                                  ('fuzzel', '/usr/bin/fuzzel')):
                fixture = root / backend
                fixture.write_text('#!/bin/sh\nprintf "%s\\0" "${0##*/}" "$@" "$$"\nexit 23\n')
                fixture.chmod(0o755)
                source = source.replace(json.dumps(path), json.dumps(str(fixture)))
            script.write_text(source)
            script.chmod(0o644)
            runtime = root / 'runtime' / str(uid)
            state = runtime / 'labwc-tomat'
            state.mkdir(parents=True, mode=0o700)
            runtime.chmod(0o700)
            if root_guest:
                os.chown(runtime, uid, uid)
                os.chown(state, uid, uid)
            marker = state / 'break-overlay.active'
            env = {'PATH': str(root), 'HOME': name, 'LC_ALL': 'C',
                   'XDG_RUNTIME_DIR': str(runtime), 'LUA_INIT': 'error("must not execute")'}

            def run(**overrides):
                child = subprocess.Popen(['/usr/bin/luajit', '-E', str(script)],
                    env={**env, **overrides}, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                    preexec_fn=drop if root_guest else None)
                try:
                    out, err = child.communicate(timeout=3)
                finally:
                    if child.poll() is None:
                        child.kill()
                        child.communicate(timeout=3)
                return child.returncode, out, err, child.pid

            def expect(*args, **overrides):
                status, out, err, pid = run(**overrides)
                self.assertEqual(status, 23, err)
                self.assertEqual(out, b'\0'.join(os.fsencode(value) for value in (*args, str(pid))) + b'\0')

            expect('labwc-fuzzel', 'launcher', '--show-actions', '--filter-desktop')
            expect('labwc-main-menu', '--search', LABWC_LAUNCHER_COMMAND='labwc-main-menu --search')
            config.write_text("IGNORED=$(touch should-not-exist)\n"
                              "LABWC_LAUNCHER_COMMAND='labwc-fuzzel launcher --show-actions --filter-desktop'\n")
            config.chmod(0o644)
            expect('labwc-fuzzel', 'launcher', '--show-actions', '--filter-desktop',
                   LABWC_LAUNCHER_COMMAND='labwc-main-menu --search')
            config.write_text('LABWC_LAUNCHER_COMMAND="labwc-main-menu --search"\n')
            expect('labwc-main-menu', '--search')
            config.write_text('LABWC_LAUNCHER_COMMAND=fuzzel --dmenu\n')
            expect('fuzzel', '--dmenu')
            for invalid in ("'labwc-fuzzel; true'", "'$(true)'", "'labwc-fuzzel > output'",
                            "'/tmp/labwc-fuzzel'", "''", "'labwc-fuzzel " + 'x'*4096 + "'",
                            "'labwc-fuzzel " + 'x '*128 + "'"):
                config.write_text('LABWC_LAUNCHER_COMMAND=' + invalid + '\n')
                self.assertEqual(run()[0], 1, invalid)
            config.write_text("LABWC_LAUNCHER_COMMAND='labwc-fuzzel'\n"
                              "LABWC_LAUNCHER_COMMAND='labwc-main-menu'\n")
            self.assertEqual(run()[0], 1)
            config.write_bytes(b'#' * 65537)
            self.assertEqual(run()[0], 1)
            config.write_text("LABWC_LAUNCHER_COMMAND='labwc-main-menu --search'\n")
            config.chmod(0o666)
            self.assertEqual(run()[0], 1)
            config.chmod(0o644)
            alternate = root / 'alternate.conf'
            config.rename(alternate)
            config.symlink_to(alternate)
            self.assertEqual(run()[0], 1)
            config.unlink()
            os.mkfifo(config, 0o644)
            self.assertEqual(run()[0], 1)
            config.unlink()
            alternate.rename(config)
            marker.write_text('0123456789ab\n')
            marker.chmod(0o600)
            if root_guest:
                os.chown(marker, uid, uid)
            expect('labwc-main-menu', '--search')
            for invalid_marker in ('g' * 32 + '\n', 'a' * 32, 'a' * 32 + '\nextra'):
                marker.write_text(invalid_marker)
                expect('labwc-main-menu', '--search')
            marker.write_text('0123456789abcdef' * 2 + '\n')
            self.assertEqual(run()[:2], (0, b''))
            expect('labwc-main-menu', '--search', XDG_RUNTIME_DIR=str(root / 'invalid-runtime'))
            marker.unlink()
            marker.symlink_to(config)
            expect('labwc-main-menu', '--search')
            self.assertFalse((root / 'should-not-exist').exists())

    def test_application_launcher_policy_and_installation(self):
        source = (TARGET / 'usr/local/bin/desktop/labwc-run').read_text()
        self.assertIn('/bin/luajit -E', source)
        self.assertIn('C.close_range(3, 0xffffffff, 0)', source)
        self.assertNotIn('os.execute(', source)
        policy = (TARGET / 'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        profile = policy.split('profile labwc-run ', 1)[1].split('\n}', 1)[0]
        self.assertIn('luajit{,-*} rix,', profile)
        self.assertNotIn('wrapper-python', profile)
        self.assertIn('labwc-fuzzel rPx -> labwc-fuzzel,', profile)
        self.assertIn('labwc-main-menu rPx -> labwc-main-menu,', profile)
        self.assertIn('/bin/fuzzel rPx,', profile)
        # The original compositor child PID remains unchanged by exec, so
        # the initial and every final launcher domain need the owner edge.
        utilities = (TARGET / 'etc/apparmor.d/desktop/desktop-utilities').read_text()
        for name, text in (('labwc-run', policy), ('labwc-fuzzel', policy),
                           ('labwc-main-menu', policy), ('desktop-launcher', utilities)):
            section = text.split('profile ' + name + ' ', 1)[1].split('\n}', 1)[0]
            self.assertIn('signal (receive) set=(term kill) peer=labwc-compositor,', section)
            self.assertIn('signal (send) set=(chld) peer=labwc-compositor,', section)
        installer = (SEED / 'scripts/desktop/components/target-assets.sh').read_text()
        self.assertIn('/bin/labwc-run 0755', installer)
        detect = (SEED / 'scripts/desktop/detect.sh.tmpl').read_text()
        self.assertIn('desktop_validate_launcher_command "${LABWC_LAUNCHER_COMMAND:-', detect)
