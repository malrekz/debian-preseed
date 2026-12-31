"""Profile-scoped hardware and native menu regressions (no live host changes).

Unit/fixture tests use temporary roots and mocked systemd/HTTP endpoints. Native
GTK builder and AppArmor parser tests run only when their host tools exist.
These are not a boot, hardware, vendor-binary or kernel-mediation qualification.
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

from payload_fixture import waybar_config_text
from payload_fixture import installed_argv as payload_installed_argv, source_exists as payload_source_exists, source_path as payload_source_path, source_stat as payload_source_stat
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text
from theme_fixture import render_theme_defaults, render_theme_bytes, theme_values
import contextlib
import copy
import ctypes.util
import io
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import shutil
import socket
import stat
import subprocess
import tempfile
import threading
import types
import unittest
from unittest import mock

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'
LIBEXEC = TARGET / 'usr/local/libexec'
SKEL = TARGET / 'etc/skel-desktop/.config'


def load(name):
    path = LIBEXEC / name
    module = types.ModuleType('fixture_' + name.replace('-', '_'))
    module.__file__ = str(path)
    if name in ('labwc-tomat-hook', 'labwc-tomat-overlay.tmpl'):
        # Retired implementations are parity fixtures, never installed helpers.
        from fixture_render import rendered_path_text
        fixture = FORKY / 'tests/fixtures' / (
            'legacy-tomat-hook.py' if name == 'labwc-tomat-hook' else 'legacy-tomat-overlay.py')
        source = rendered_path_text(fixture.read_text(encoding='utf-8')).encode('utf-8')
    else:
        source = payload_read_bytes(path)
    exec(compile(render_theme_bytes(source), str(path), 'exec'), module.__dict__)
    return module


def bars():
    from waybar_fixture import rendered_assets
    assets = rendered_assets(FORKY / 'hosts/profiles/btrfs-de.env')
    return json.loads(assets['config'])


class HardwareProfileTests(unittest.TestCase):
    def test_exact_profile_assignments_and_no_cpu_inference(self):
        from fixture_render import compiled_profile_values
        from waybar_fixture import profiles
        hardware = {'btrfs-de': '', 'btrfs-de-p15s': '79-thinkpad-acpi.conf',
                    'btrfs-de-flex': '79-ideapad-acpi.conf',
                    'f2fs-de-hp14': '79-chromebook.conf', 'f2fs-de-x360': '79-chromebook.conf'}
        expected = {base + suffix + '.env': selected for base, selected in hardware.items()
                    for suffix in ('', '-duo', '-trio')}
        self.assertEqual({profile.name for profile in profiles()}, set(expected))
        for name, selected in expected.items():
            self.assertEqual(compiled_profile_values(name)['SYSTEM_HARDWARE_SPEC'], selected, name)
        chromebook = render_theme_defaults(payload_read_text(TARGET / 'etc/modprobe.d/79-chromebook.conf'))
        self.assertIn('options mmc_block mmcblk.perdev_minors=16', chromebook)
        self.assertNotIn('options mmc_block perdev_minors=', chromebook)
        self.assertIn('options i915 enable_dpcd_backlight=1', render_theme_defaults(payload_read_text(TARGET / 'etc/modprobe.d/79-thinkpad-acpi.conf')))
        for name in ('79-ideapad-acpi.conf', '79-chromebook.conf'):
            active = '\n'.join(line for line in render_theme_defaults(payload_read_text(TARGET / 'etc/modprobe.d' / name)).splitlines() if not line.startswith('#'))
            self.assertNotIn('fan_control', active)
            self.assertNotIn('options f2fs', active)
        self.assertFalse(payload_source_exists(TARGET / 'etc/udev/hwdb.d/90-thinkpad-extra-buttons.hwdb'))

    def stage(self, target, selected):
        q = shlex.quote
        code = f'''
BOOTPROFILE_DEFAULT=balanced; BOOTPROFILE_HARDENED=hardened; BOOTPROFILE_PERFORMANCE=performance
INSTALLER_SOURCE_ROOT={q(str(FORKY))}
INSTALLER_SOURCE_LIBRARY={q(str(FORKY / 'scripts/common/source.sh'))}
. {q(str(FORKY / 'hosts/installer/runtime.env'))}
. {q(str(FORKY / 'scripts/common/lib.sh'))}
. {q(str(FORKY / 'scripts/common/target.sh'))}
. {q(str(FORKY / 'scripts/late/target-assets.sh'))}
INSTALLER_TARGET_DIR={q(str(target))}
DIR_HOOKS_TARGET={q(str(TARGET))}
SYSTEM_HARDWARE_SPEC={q(selected)}
installer_repo_join_var() {{ printf '%s/%s\\n' "$DIR_HOOKS_TARGET" "$2"; }}
fetch_hook() {{ fixture_input=$1; [ -f "$fixture_input" ] || fixture_input=$fixture_input.tmpl; cp "$fixture_input" "$2"; }}
stage_target_hardware_spec
'''
        return subprocess.run(payload_installed_argv(['/bin/sh', '-eu', '-c', code]), text=True, capture_output=True, timeout=10)

    def test_real_publish_switch_cleanup_and_unowned_preservation(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work)
            destination = target / 'etc/modprobe.d'
            destination.mkdir(parents=True)
            admin = destination / '79-site.conf'
            admin.write_text('# unowned\n')
            for name in ('79-thinkpad-acpi.conf', '79-ideapad-acpi.conf', '79-chromebook.conf', ''):
                result = self.stage(target, name)
                self.assertEqual(result.returncode, 0, result.stderr)
                managed = sorted(p.name for p in destination.glob('79-*.conf') if p != admin)
                self.assertEqual(managed, [name] if name else [])
                self.assertEqual(render_theme_defaults(payload_read_text(admin)), '# unowned\n')
                if name:
                    self.assertEqual(render_theme_bytes(payload_read_bytes(destination / name)), render_theme_bytes(payload_read_bytes(TARGET / 'etc/modprobe.d' / name)))
                    self.assertEqual(stat.S_IMODE(payload_source_stat(destination / name).st_mode), 0o644)

    def test_invalid_selection_fails_before_deleting_existing_policy(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work)
            self.assertEqual(self.stage(target, '79-thinkpad-acpi.conf').returncode, 0)
            before = {p.name: render_theme_bytes(payload_read_bytes(p)) for p in (target / 'etc/modprobe.d').iterdir()}
            for name in ('../../etc/passwd', '79-site.conf', '*', '79-thinkpad-acpi.conf;true'):
                self.assertNotEqual(self.stage(target, name).returncode, 0)
                self.assertEqual(before, {p.name: render_theme_bytes(payload_read_bytes(p)) for p in (target / 'etc/modprobe.d').iterdir()})

    def test_symlink_directory_is_not_followed(self):
        with tempfile.TemporaryDirectory() as work:
            target = Path(work) / 'target'
            (target / 'etc').mkdir(parents=True)
            outside = Path(work) / 'outside'; outside.mkdir()
            (target / 'etc/modprobe.d').symlink_to(outside)
            self.assertNotEqual(self.stage(target, '79-thinkpad-acpi.conf').returncode, 0)
            self.assertEqual(list(outside.iterdir()), [])


class TomatControllerTests(unittest.TestCase):
    def setUp(self):
        self.mod = load('labwc-tomat')
        self.text = render_theme_defaults(payload_read_text(SKEL / 'tomat/config.toml'))

    def test_defaults_and_hooks_are_valid(self):
        data = self.mod.validate_config(self.text)
        self.assertEqual(data['timer'], dict(work=45.0, long_break=15.0, sessions=3, auto_advance='to-break', **{'break': 5.0}))
        self.assertEqual(set(data['hooks']), {
            'on_break_start', 'on_long_break_start', 'on_break_end',
            'on_long_break_end', 'on_stop', 'on_skip',
        })
        self.assertEqual(data['hooks']['on_break_start']['timeout'], 5)
        self.assertNotIn('timeout', data['notification'])

    def test_open_config_executes_l3afpad_with_native_wayland_environment(self):
        with tempfile.TemporaryDirectory() as work:
            ctx = self.context(work)
            # Repair must remain available for an invalid config without starting
            # the daemon or entering the TOML/settings path.
            ctx.config.write_text('invalid = [\n')
            with mock.patch.object(self.mod, 'Context', return_value=ctx), \
                 mock.patch.dict(os.environ, {'WAYLAND_DISPLAY': 'wayland-1', 'DISPLAY': ':9'}, clear=True), \
                 mock.patch.object(self.mod.os, 'execve', side_effect=SystemExit(0)) as launch:
                with self.assertRaises(SystemExit):
                    self.mod.main(['config'])
            executable, arguments, environment = launch.call_args.args
            self.assertEqual(executable, '/usr/local/bin/labwc-terminal')
            self.assertEqual(arguments, ['/usr/local/bin/labwc-terminal', '--micro', str(ctx.config)])
            self.assertEqual(environment['XDG_SESSION_TYPE'], 'wayland')
            self.assertEqual(environment['WAYLAND_DISPLAY'], 'wayland-1')
            self.assertNotIn('DISPLAY', environment)
            ctx.session_ready.assert_called_once_with()
            ctx.run.assert_not_called()

    def test_reject_invalid_types_limits_keys_and_hook_authority(self):
        for old, new in [('work = 45.0', 'work = nan'), ('work = 45.0', 'work = true'),
                         ('work = 45.0', 'work = 601'), ('sessions = 3', 'sessions = 0'),
                         ('volume = 0.3', 'volume = 2.0'),
                         ('timeout = 5', 'timeout = 0'), ('capture_output = true', 'capture_output = false'),
                         ('text_format = "{icon} {time}"', 'text_format = 7'),
                         ('cmd = "/usr/local/libexec/labwc-tomat-hook"', 'cmd = "/bin/sh"'),
                         ('args = ["break"]', 'args = ["break", "extra"]'),
                         ('sessions = 3', 'session = 3')]:
            with self.subTest(replacement=new), self.assertRaises((ValueError, self.mod.Error)):
                self.mod.validate_config(self.text.replace(old, new))
        with self.assertRaises(self.mod.Error):
            self.mod.validate_config(self.text + '\ncwd = "/tmp"\n')
        with self.assertRaises(self.mod.Error):
            self.mod.validate_config(' ' * (self.mod.MAX_CONFIG + 1))

    def test_notification_expiry_belongs_to_mako(self):
        for timeout in (-1, 0, 5000, 8000):
            text = self.text.replace('[notification]', '[notification]\ntimeout = ' + str(timeout))
            with self.subTest(timeout=timeout), self.assertRaises(self.mod.Error):
                self.mod.validate_config(text)

    def test_toggles_preserve_unrelated_config_and_comments(self):
        for setting, section, key, changed in [('notifications', 'notification', 'enabled', False), ('sounds', 'sound', 'mode', 'none')]:
            result, message = self.mod.change_setting(self.text, setting)
            self.assertEqual(self.mod.validate_config(result)[section][key], changed)
            again, _ = self.mod.change_setting(result, setting)
            self.assertEqual(again, self.text)
            self.assertTrue(message)
        text, _ = self.mod.change_setting('[sound]\nvolume = 0.4', 'sounds')
        self.assertEqual(self.mod.validate_config(text)['sound']['mode'], 'none')

    def test_ambiguous_layout_is_not_rewritten(self):
        with self.assertRaises(self.mod.Error):
            self.mod.change_setting('sound = {mode="embedded"}\n', 'sounds')

    def context(self, work):
        ctx = self.mod.Context.__new__(self.mod.Context)
        ctx.uid = os.getuid(); ctx.directory = Path(work); ctx.config = ctx.directory / 'config.toml'
        ctx.runtime = Path(work); ctx.env = {'PATH': '/usr/bin:/bin'}
        ctx.config.write_text(self.text); ctx.config.chmod(0o600)
        ctx.show = mock.Mock(return_value={'LoadState': 'loaded', 'ActiveState': 'active', 'Transient': 'yes', 'Description': self.mod.DESCRIPTION})
        ctx.run = mock.Mock(); ctx.wait_ready = mock.Mock(); ctx.session_ready = mock.Mock()
        return ctx

    def test_settings_atomic_permissions_and_restart_only_owned_unit(self):
        with tempfile.TemporaryDirectory() as work:
            ctx = self.context(work)
            before = payload_source_stat(ctx.config).st_ino
            with contextlib.redirect_stdout(io.StringIO()): ctx.setting('sounds')
            self.assertEqual(stat.S_IMODE(payload_source_stat(ctx.config).st_mode), 0o600)
            self.assertNotEqual(payload_source_stat(ctx.config).st_ino, before)
            self.assertEqual(self.mod.validate_config(render_theme_defaults(payload_read_text(ctx.config)))['sound']['mode'], 'none')
            ctx.run.assert_any_call([self.mod.SYSTEMCTL, '--user', 'restart', self.mod.UNIT])
            self.assertEqual(sorted(p.name for p in Path(work).iterdir()), ['config.toml'])

    def test_reverse_presets_persist_without_restarting_the_timer(self):
        with tempfile.TemporaryDirectory() as work:
            ctx = self.context(work)
            original = ctx.config.read_bytes()
            self.assertFalse(ctx.reverse_enabled())
            with contextlib.redirect_stdout(io.StringIO()):
                ctx.toggle_reverse()
            self.assertTrue(ctx.reverse_enabled())
            self.assertEqual(ctx.config.read_bytes(), original)
            for name, pair in (('25', ('25', '5')), ('50', ('50', '10')), ('90', ('90', '15'))):
                self.assertEqual(self.mod.preset_values(name), pair)
                self.assertEqual(self.mod.preset_values(name, ctx.reverse_enabled()), pair[::-1])
            ctx.show.assert_not_called()
            ctx.wait_ready.assert_not_called()
            with contextlib.redirect_stdout(io.StringIO()):
                ctx.toggle_reverse()
            self.assertFalse(ctx.reverse_enabled())

    def test_reverse_action_does_not_ensure_a_daemon(self):
        ctx = mock.MagicMock()
        with mock.patch.object(self.mod, 'Context', return_value=ctx):
            self.assertEqual(self.mod.main(['settings', 'reverse']), 0)
        ctx.toggle_reverse.assert_called_once_with()
        ctx.ensure.assert_not_called()

    def test_concurrent_config_edit_is_not_overwritten(self):
        with tempfile.TemporaryDirectory() as work:
            ctx = self.context(work)
            original = render_theme_defaults(payload_read_text(ctx.config))
            def edit(*_):
                ctx.config.write_text(original + '\n# concurrent user edit\n')
                return 'fixture'
            with mock.patch.object(self.mod.secrets, 'token_hex', side_effect=edit), self.assertRaises(self.mod.Error):
                ctx.setting('sounds')
            self.assertIn('# concurrent user edit', render_theme_defaults(payload_read_text(ctx.config)))
            ctx.run.assert_not_called()

    def test_symlink_fifo_hardlink_and_world_writable_config_rejected(self):
        for kind in ('symlink', 'fifo', 'hardlink', 'permissions'):
            with self.subTest(kind=kind), tempfile.TemporaryDirectory() as work:
                ctx = self.context(work)
                if kind == 'permissions': ctx.config.chmod(0o666)
                else:
                    original = ctx.directory / 'original'; ctx.config.rename(original)
                    if kind == 'symlink': ctx.config.symlink_to(original)
                    elif kind == 'fifo': os.mkfifo(ctx.config, 0o600)
                    else: os.link(original, ctx.config)
                with self.assertRaises((OSError, self.mod.Error)), ctx.config_file(): pass

    def test_lock_refuses_symlink_and_checks_private_mode(self):
        with tempfile.TemporaryDirectory() as work:
            ctx = self.context(work)
            lock = Path(work) / 'labwc-tomat-control.lock'
            lock.symlink_to(ctx.config)
            with self.assertRaises(OSError), ctx.locked(): pass
            lock.unlink(); lock.touch(mode=0o644)
            with self.assertRaises(self.mod.Error), ctx.locked(): pass
            lock.chmod(0o600)
            with ctx.locked(): pass

    def test_transient_daemon_contract_no_implicit_privileged_features(self):
        with tempfile.TemporaryDirectory() as work:
            ctx = self.context(work); ctx.show.return_value = {'LoadState': 'not-found'}
            ctx.ensure()
            command = ctx.run.call_args.args[0]
            self.assertEqual(command[-3:], ['/usr/bin/tomat', 'daemon', 'run'])
            for item in ('--property=PartOf=labwc-session.target', '--property=KillMode=control-group',
                         '--property=NoNewPrivileges=yes', '--property=RestrictAddressFamilies=AF_UNIX',
                         '--property=RuntimeDirectoryPreserve=restart', '--property=TasksMax=64'):
                self.assertIn(item, command)
            self.assertNotIn('--collect', command)
            self.assertFalse(any('AppArmorProfile=' in item for item in command))
            self.assertNotIn('daemon start', ' '.join(command))

    def test_failed_or_foreign_unit_is_not_reset_or_replaced(self):
        with tempfile.TemporaryDirectory() as work:
            ctx = self.context(work)
            for transient, description, state in [('no', self.mod.DESCRIPTION, 'active'),
                                                  ('yes', 'Other daemon', 'inactive'),
                                                  ('yes', self.mod.DESCRIPTION, 'failed')]:
                ctx.show.return_value = dict(LoadState='loaded', Transient=transient, Description=description, ActiveState=state)
                with self.assertRaises(self.mod.Error): ctx.ensure()
                ctx.run.assert_not_called()

    def test_readiness_checks_actual_unix_peer_pid_and_protocol(self):
        for correct_pid, success in ((True, True), (False, True), (True, False)):
            with self.subTest(correct_pid=correct_pid, success=success), tempfile.TemporaryDirectory() as work:
                ctx = self.context(work); directory = Path(work) / 'labwc-tomat'; directory.mkdir(mode=0o700)
                server = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                server.bind(str(directory / 'tomat.sock')); server.listen(1); server.settimeout(2)
                def serve():
                    with server:
                        connection, _ = server.accept()
                        with connection:
                            connection.settimeout(2)
                            if connection.recv(4096):
                                connection.sendall(json.dumps({'success': success}).encode() + b'\n')
                thread = threading.Thread(target=serve); thread.start()
                try:
                    if correct_pid and success: ctx.ready(os.getpid())
                    else:
                        with self.assertRaises(self.mod.Error): ctx.ready(os.getpid() if correct_pid else os.getpid() + 1)
                finally: thread.join(3)
                self.assertFalse(thread.is_alive())

    def test_root_and_invalid_dispatch_rejected_before_manager_use(self):
        with mock.patch.object(self.mod.os, 'getuid', return_value=0), self.assertRaises(self.mod.Error): self.mod.Context()
        for args in ([], ['start', '999'], ['toggle', 'extra'], ['settings', 'arbitrary'], ['daemon', 'start']):
            with self.subTest(args=args), mock.patch.object(self.mod, 'Context') as ctx, self.assertRaises(self.mod.Error):
                self.mod.main(args)
            ctx.assert_not_called()


class MenuAndHookTests(unittest.TestCase):
    def test_xml_ids_match_every_bar_action_and_no_fuzzel_power_binding(self):
        import xml.etree.ElementTree as ET
        for bar in bars():
            for module, name, event in [('custom/tomat','tomat','on-click'), ('pulseaudio','audio','on-click'),
                                       ('custom/notifications','notifications','on-click'), ('custom/power','power','on-click'),
                                       ('clock','calendar','on-click')]:
                entry = bar[module]
                self.assertEqual(entry['menu'], event)
                self.assertNotIn(event, entry)
                tree = ET.parse(payload_source_path(SKEL / 'waybar' / 'gtk' / (name + '-menu.xml')))
                ids = [node.get('id') for node in tree.iter('object') if node.get('class') == 'GtkMenuItem' and node.get('id')]
                self.assertEqual(len(ids), len(set(ids)))
                self.assertEqual(set(ids), set(entry['menu-actions']))
                for command in entry['menu-actions'].values():
                    self.assertEqual(shlex.split(command)[0], '/usr/local/libexec/labwc-waybar-run')
                self.assertNotIn('labwc-power-menu', json.dumps(entry))
            self.assertEqual(bar['custom/tomat']['restart-interval'], 120)
            self.assertFalse(bar['custom/tomat']['exec-on-event'])

    def test_gtk_builder_accepts_all_five_nested_native_menus(self):
        if not shutil.which('xvfb-run') or not ctypes.util.find_library('gtk-3'):
            self.skipTest('native GTK3 / Xvfb unavailable')
        code = r'''
import ctypes as C, ctypes.util, sys, xml.etree.ElementTree as ET
G=C.CDLL(ctypes.util.find_library("gtk-3")); O=C.CDLL(ctypes.util.find_library("gobject-2.0"))
G.gtk_init_check.argtypes=[C.c_void_p,C.c_void_p]; G.gtk_init_check.restype=C.c_int
assert G.gtk_init_check(None,None)
G.gtk_builder_new.restype=C.c_void_p
G.gtk_builder_add_from_file.argtypes=[C.c_void_p,C.c_char_p,C.POINTER(C.c_void_p)]; G.gtk_builder_add_from_file.restype=C.c_uint
G.gtk_builder_get_object.argtypes=[C.c_void_p,C.c_char_p]; G.gtk_builder_get_object.restype=C.c_void_p
O.g_object_unref.argtypes=[C.c_void_p]
for path in sys.argv[1:]:
    builder=G.gtk_builder_new(); error=C.c_void_p()
    assert G.gtk_builder_add_from_file(builder,path.encode(),C.byref(error)), path
    for obj in ET.parse(path).iter("object"):
        if obj.get("id"): assert G.gtk_builder_get_object(builder,obj.get("id").encode()), obj.get("id")
    O.g_object_unref(builder)
print("GTK3 native menu builders: 5 passed")
'''
        from waybar_fixture import rendered_assets
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            menus = []
            for name, text in rendered_assets(FORKY/'hosts/profiles/btrfs-de.env').items():
                if name.endswith('-menu.xml'):
                    path = root/name; path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_text(text); menus.append(str(path))
            result = subprocess.run(payload_installed_argv(['xvfb-run', '-a', '/usr/bin/python3', '-I', '-c', code, *menus]),
                                    text=True, capture_output=True, timeout=15)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_media_pause_and_recovery_use_generation_owned_snapshot(self):
        hook = load('labwc-tomat-hook')
        nonce = 'a' * 32
        with mock.patch.object(hook, 'playing_players', return_value=['fixture.player']), \
             mock.patch.object(hook, 'publish_state') as publish, \
             mock.patch.object(hook, 'run', return_value=types.SimpleNamespace(returncode=0)) as run:
            path = mock.Mock()
            path.exists.return_value = False
            hook.pause_playing({}, path, nonce)
            publish.assert_called_once_with(path, ['fixture.player'], nonce)
            run.assert_called_once_with([hook.PLAYERCTL, '--player', 'fixture.player', 'pause'], {}, timeout=1.5)
            path.exists.return_value = True
            with self.assertRaises(hook.Error):
                hook.pause_playing({}, path, nonce)
        with mock.patch.dict(os.environ, {'TOMAT_EVENT': 'wrong'}, clear=True), self.assertRaises(ValueError):
            hook.main(['break'])

    def test_policy_response_bounds_and_selection(self):
        hook = load('labwc-tomat-hook')
        for apps in ([], ['calix'], ['calix', 'agenda'], ['future-app']):
            frame = bytearray(265)
            frame[:6] = bytes([1, 1, 1, 1, 1, len(apps)])
            for i, app in enumerate(apps):
                frame[6 + i * 65:6 + i * 65 + len(app)] = app.encode('ascii')
            frame[136:141] = b'Break'
            self.assertEqual(hook.decode_policy(bytes(frame)), (True, True, True, True, 'Break', apps))
            for invalid in (frame[:-1], frame + b'x', bytes([2]) + frame[1:], frame[:5] + bytes([3]) + frame[6:]):
                with self.assertRaises(hook.Error):
                    hook.decode_policy(invalid)
        frame[70] = 1  # nonzero padding after the application ID
        with self.assertRaises(hook.Error):
            hook.decode_policy(frame)

    def test_break_apps_use_registry_dispatch_and_fixed_unit_identity(self):
        overlay = load('labwc-tomat-overlay.tmpl')
        nonce = 'a' * 32
        environment = {'HOME': '/fixture'}
        for application in ('calix', 'agenda', 'future-app', 'bitwarden'):
            unit = overlay.unit_name(application, nonce)
            expected_prefix = 'labwc-bitwarden-' if application == 'bitwarden' else 'labwc-native-' + application + '-'
            self.assertEqual(unit, expected_prefix + nonce + '.service')
            with mock.patch.object(overlay, 'service_environment', return_value=environment), \
                 mock.patch.object(overlay, 'bounded_command', return_value=(0, b'org.fixture.Window\n')) as run:
                entries = overlay.app_plan([application], nonce)
                self.assertEqual(entries, [{'id': application, 'unit': unit, 'window': 'org.fixture.Window'}])
                run.assert_called_once_with([overlay.DISPATCH, '--tomat-plan', application], 6, 129, env=environment)
        with self.assertRaises(overlay.Error):
            overlay.unit_name('/bin/sh', nonce)
        with mock.patch.object(overlay, 'service_environment', return_value=environment), \
             mock.patch.object(overlay, 'bounded_command', return_value=(0, b'org.fixture.Window\n')):
            with self.assertRaises(overlay.Error):
                overlay.app_plan(['calix', 'agenda'], nonce)

    def test_overlay_cancellation_and_renderer_cleanup(self):
        overlay = load('labwc-tomat-overlay.tmpl')
        def make():
            return overlay.Overlay('break', 60, 10**17, 'a' * 32, 7, 'Break', [])
        owner = make()
        owner.cancelled = True
        with mock.patch.object(overlay, 'recover') as recover, \
             mock.patch.object(owner, 'start_surface') as start:
            self.assertEqual(owner.run(), 0)
            self.assertTrue(owner.done)
            recover.assert_called_once()
            start.assert_not_called()
        owner = make()
        child = mock.Mock()
        child.poll.return_value = None
        child.wait.side_effect = subprocess.TimeoutExpired('fixture-renderer', 1)
        owner.surface = child
        owner.finish()
        child.terminate.assert_called_once()
        child.kill.assert_called_once()
        self.assertEqual(owner.status, 3)

    def test_break_app_cleanup_preserves_failed_stop_identities(self):
        overlay = load('labwc-tomat-overlay.tmpl')
        nonce = 'a' * 32
        entries = [{'id': app, 'unit': overlay.unit_name(app, nonce), 'window': 'org.fixture.' + app}
                   for app in ('calix', 'agenda')]
        journal = {'version': 2, 'nonce': nonce, 'apps': entries}
        with mock.patch.object(overlay, 'unit_status', return_value=True) as status, \
             mock.patch.object(overlay.subprocess, 'run', return_value=types.SimpleNamespace(returncode=1)) as stop:
            with self.assertRaises(overlay.Error):
                overlay.stop_owned_apps(journal)
            self.assertEqual(status.call_count, 2)
            self.assertEqual(stop.call_args.args[0][-2:], [row['unit'] for row in entries])
        with mock.patch.object(overlay, 'unit_status', side_effect=[True, True, False, False]), \
             mock.patch.object(overlay.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0)):
            overlay.stop_owned_apps(journal)

    def test_break_journal_layout_is_versioned_and_exact(self):
        overlay = load('labwc-tomat-overlay.tmpl')
        nonce = 'a' * 32
        entries = [{'id': app, 'unit': overlay.unit_name(app, nonce), 'window': 'org.fixture.' + app}
                   for app in ('calix', 'agenda')]
        before = overlay.LAYOUT_BEGIN + '\n    ' + overlay.LAYOUT_END
        for selected in ([], entries[:1], entries):
            layout = None if not selected else {'before': before, 'after': overlay.render_layout(selected, nonce)}
            if len(selected) == 1:
                self.assertIn('region="tomat-single"', layout['after'])
            if len(selected) == 2:
                self.assertIn('region="tomat-calendar"', layout['after'])
                self.assertIn('region="tomat-agenda"', layout['after'])
            journal = {'version': 2, 'nonce': nonce, 'invocation': 'b' * 32,
                       'apps': selected, 'layout': layout}
            with mock.patch.object(overlay, 'read_owned', return_value=(json.dumps(journal).encode(), None)):
                self.assertEqual(overlay.load_journal(Path('/fixture/journal')), journal)
            if selected:
                corrupted = copy.deepcopy(journal)
                corrupted['apps'][0]['unit'] = 'foreign.service'
                with mock.patch.object(overlay, 'read_owned', return_value=(json.dumps(corrupted).encode(), None)):
                    with self.assertRaises(overlay.Error):
                        overlay.load_journal(Path('/fixture/journal'))

    def test_notification_data_bounds_and_plain_text(self):
        mod = load('labwc-notifications')
        text = '<b>not markup</b> $(not-a-command)'
        data = mod.notification_list(json.dumps([{'summary':text,'body':'x'*10000}]))
        self.assertEqual(data[0]['summary'], text)
        self.assertEqual(len(data[0]['body']),8192)
        for bad in ({}, [1], [{}]*1025):
            with self.assertRaises(mod.Error): mod.notification_list(json.dumps(bad))
        source = render_theme_defaults(payload_read_text(LIBEXEC / 'labwc-notifications'))
        self.assertNotIn('set_markup(', source)
        self.assertIn('"dismiss", "--all", "--no-history"', source)
        self.assertIn('max_workers=1', source)

    def test_tomat_hook_overlay_confinement_and_reload_contracts(self):
        policy = render_theme_defaults(payload_read_text(TARGET / 'etc/apparmor.d/tomat'))
        for name in ('tomat', 'labwc-tomat-overlay', 'labwc-tomat-dispatch'):
            marker = f'profile {name} '
            self.assertIn(marker, policy)
            body = policy.split(marker, 1)[1].split('\n}\n', 1)[0]
            self.assertIn('/run/systemd/system/ r,', body, name)
        tomat_body = policy.split('profile tomat ', 1)[1].split('\n}\n', 1)[0]
        self.assertIn('unix (bind) type=stream addr="@*/bus/systemctl/",', tomat_body)
        self.assertIn('unix (bind) type=stream addr="@*/bus/systemd-run/",', tomat_body)
        self.assertIn('/home/ r,', tomat_body)
        self.assertIn(
            'dbus (send) bus=session path=/org/freedesktop/DBus interface=org.freedesktop.DBus.Properties member={Get,GetAll} peer=(name=org.freedesktop.DBus),',
            tomat_body,
        )
        self.assertNotIn('member=AddMatch', tomat_body)
        self.assertNotIn('member=StartServiceByName', tomat_body)
        overlay_body = policy.split('profile labwc-tomat-overlay ', 1)[1].split('\n}\n', 1)[0]
        self.assertIn('signal (send, receive) peer=labwc-tomat-overlay,', overlay_body)
        dispatch_body = policy.split('profile labwc-tomat-dispatch ', 1)[1].split('\n}\n', 1)[0]
        self.assertIn('/usr/bin/{,**} r,', dispatch_body)
        self.assertIn('/usr/local/bin/{,**} r,', dispatch_body)
        self.assertIn('/opt/{,**} r,', dispatch_body)
        surface_body = policy.split('profile labwc-tomat-surface ', 1)[1].split('\n}', 1)[0]
        self.assertIn('signal (send, receive) peer=labwc-tomat-surface,', surface_body)
        self.assertIn('/etc/ssl/openssl.cnf.d/{,*.cnf} r,', surface_body)
        self.assertIn('owner @{HOME}/.config/ r,', surface_body)
        hook_src = (FORKY / 'scripts/native/labwc-tomat-hook.nim').read_text(encoding='utf-8')
        self.assertIn('readOwned(ctx.config,"config.toml",maxConfig,privateFile=false)', hook_src)
        self.assertIn('readOwned(ctx.state,mediaLeaf,maxOutput,privateFile=true,optional=true)', hook_src)
        self.assertNotIn('SYS_openat2', hook_src)
        self.assertIn('DBUS_SYSTEM_BUS_ADDRESS=unix:path=" & runtime & "/labwc-tomat/no-system-bus', hook_src)
        self.assertIn('env=ctx.playerctlEnvironment', hook_src)
        overlay_src = (FORKY / 'scripts/native/labwc-tomat-overlay.nim').read_text(encoding='utf-8')
        self.assertNotIn('--reconfigure', overlay_src)
        self.assertIn('"kill","--kill-whom=main","--signal=SIGHUP",\n    compositorUnit', overlay_src)
        self.assertIn('result.dispatchEnvironment = @[', overlay_src)
        dispatch_env_block = overlay_src.split('result.dispatchEnvironment = @[', 1)[1].split(']', 1)[0]
        for forbidden_env in ('GDK_BACKEND=', 'XDG_CONFIG_HOME=', 'XDG_SESSION_TYPE=', 'INVOCATION_ID='):
            self.assertNotIn(forbidden_env, dispatch_env_block)
        self.assertIn('cancel,ctx.dispatchEnvironment)', overlay_src)
        self.assertIn('stopped,ctx.dispatchEnvironment)', overlay_src)
        wrapper_src = render_theme_defaults(payload_read_text(LIBEXEC / 'labwc-tomat'))
        self.assertIn('daemon_env["WAYLAND_DISPLAY"] = display', wrapper_src)

    def test_apparmor_profiles_parse_offline_and_are_staged(self):
        parser=shutil.which('apparmor_parser')
        if not parser: self.skipTest('AppArmor parser unavailable')
        for name in ('tomat','waybar-menus'):
            result=subprocess.run(payload_installed_argv([parser,'-Q','-T','-I',str(TARGET/'etc/apparmor.d'),str(TARGET/'etc/apparmor.d'/name)]),
                                  text=True,capture_output=True,timeout=20)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertIn(name,render_theme_defaults(payload_read_text(FORKY/'scripts/late/security.sh')))
            self.assertIn('__DESKTOP_APPARMOR_STATE__ required '+name+' -',render_theme_defaults(payload_read_text(TARGET/'etc/apparmor/modes.conf.tmpl')))


class TomatRepositoryTests(unittest.TestCase):
    def setUp(self):
        self.mod=load('apt-repo-local')
        self.source=self.mod.source_for('https://github.com/jolars/tomat/releases/latest/download/tomat_amd64.deb')
        self.release={'id':1,'tag_name':'v2.13.0','published_at':'2026-01-01T00:00:00Z','draft':False,'prerelease':False,
                      'assets':[{'id':2,'name':'tomat_amd64.deb','browser_download_url':'https://github.com/jolars/tomat/releases/download/v2.13.0/tomat_amd64.deb',
                                 'size':1000000,'digest':'sha256:'+'a'*64,'state':'uploaded'}]}

    def discover(self, release):
        with tempfile.TemporaryDirectory() as work:
            discovery=self.mod.Discovery(Path(work))
            with mock.patch.object(discovery,'metadata',return_value=json.dumps([release]).encode()):
                return discovery.release(self.source,'tomat','amd64',Path(work))

    def test_updater_follows_only_the_approved_stable_asset(self):
        result=self.discover(self.release)
        self.assertEqual(result['sha256'],'a'*64)
        self.assertEqual(result['name'],'tomat_amd64.deb')
        self.assertEqual(result['version'],'2.13.0')

    def test_updater_rejects_missing_digest_bounds_wrong_origin_and_ambiguity(self):
        for key,value in [('digest',None),('size',1),('size',134217729),
                          ('browser_download_url','https://github.com/other/project/releases/download/v2.13.0/tomat_amd64.deb')]:
            release=copy.deepcopy(self.release); release['assets'][0][key]=value
            with self.subTest(key=key,value=value), self.assertRaises(self.mod.Error): self.discover(release)
        release=copy.deepcopy(self.release);release['assets'].append(copy.deepcopy(release['assets'][0]))
        with self.assertRaises(self.mod.Error):self.discover(release)

    def test_no_dedicated_tomat_upgrade_assets_or_installer_wiring(self):
        retired = (
            'etc/systemd/system/apt-repo-local-tomat-upgrade.service',
            'etc/systemd/system/apt-repo-local-refresh.service.d/70-tomat-upgrade.conf',
            'etc/apt/tomat-unattended.conf',
            'usr/local/share/software/tomat/apt.conf',
        )
        stage = render_theme_defaults(payload_read_text(FORKY / 'scripts/late/software.sh'))
        for relative in retired:
            with self.subTest(relative=relative):
                self.assertFalse(payload_source_exists(TARGET / relative))
                self.assertFalse((TARGET / relative).is_symlink())
                self.assertNotIn(relative, stage)
        self.assertFalse(payload_source_exists(TARGET / 'etc/systemd/system/apt-repo-local-tomat-upgrade.timer'))

    def test_shared_refresh_and_normal_apt_maintenance_remain(self):
        service = render_theme_defaults(payload_read_text(TARGET / 'etc/systemd/system/apt-repo-local-refresh.service'))
        timer = render_theme_defaults(payload_read_text(TARGET / 'etc/systemd/system/apt-repo-local-refresh.timer'))
        periodic = render_theme_defaults(payload_read_text(TARGET / 'etc/apt/apt.conf.d/20auto-upgrades'))
        self.assertIn('ExecStart=/usr/local/bin/apt-repo-init --refresh', service)
        self.assertNotIn('unattended-upgrade', service)
        self.assertNotIn('OnSuccess=', service)
        self.assertIn('OnCalendar=weekly', timer)
        self.assertIn('APT::Periodic::Unattended-Upgrade "1";', periodic)
        self.assertIn('tomat', render_theme_defaults(payload_read_text(FORKY / 'scripts/late/software.sh')))

    def test_perl_bootstrap_release_metadata_validation(self):
        from test_managed_external_software import ManagedAPTRepoLocalTests
        code=r'''
use APTRepoLocal::Servicing::Tomat;
use JSON::PP;
my $adapter=APTRepoLocal::Servicing::Tomat->new(http=>bless({},'Fixture'),deb=>bless({},'Fixture'));
my $value=$adapter->_release($ARGV[0]); print JSON::PP->new->canonical->encode($value);
'''
        with tempfile.TemporaryDirectory() as work:
            path=Path(work)/'release.json';path.write_text(json.dumps(self.release))
            result=ManagedAPTRepoLocalTests.run_perl(self,code,path)
            self.assertEqual(result.returncode,0,result.stderr)
            self.assertEqual(json.loads(result.stdout)['sha256'],'a'*64)
            self.release['assets'][0]['digest']=None;path.write_text(json.dumps(self.release))
            result=ManagedAPTRepoLocalTests.run_perl(self,code,path)
            self.assertNotEqual(result.returncode,0)


if __name__ == '__main__': unittest.main()
