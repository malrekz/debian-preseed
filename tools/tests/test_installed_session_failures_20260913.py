#!/usr/bin/python3
"""Installed-log regressions: no live services, devices, compiler or compositor.

NVIDIA cases use real temporary directories/symlinks and synthetic character
metadata, because these tests must neither create devices nor require hardware.
"""

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[2] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import ast
import contextlib
import importlib.machinery
import importlib.util
import io
import json
import os
from pathlib import Path
import re
import shlex
import signal
import stat
import subprocess
import sys
import tempfile
from types import SimpleNamespace
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[2] / "d-i/debian/tests"))
from payload_fixture import waybar_config_text
from payload_fixture import read_text as payload_read_text, installed_script as payload_installed_script, python_library as payload_python_library

ROOT = Path(__file__).resolve().parents[2]
TARGET = ROOT / 'd-i/debian/hooks/target'
LIBEXEC = TARGET / 'usr/local/libexec'
USER_UNITS = TARGET / 'etc/skel-desktop/.config/systemd/user'


def load(leaf):
    loader = importlib.machinery.SourceFileLoader('regression_' + leaf.replace('-', '_'), str(payload_installed_script(LIBEXEC / leaf)))
    spec = importlib.util.spec_from_loader(loader.name, loader)
    module = importlib.util.module_from_spec(spec)
    loader.exec_module(module)
    return module


class NvidiaLinkTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.dev = Path(self.temporary.name)
        self.helper = load('nvidia-char-links')
        self.real_stat = os.stat
        self.metadata = {}
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(self.helper.os, 'stat', side_effect=self.device_stat))
        self.output = io.StringIO()
        self.stack.enter_context(contextlib.redirect_stdout(self.output))
        self.stack.enter_context(contextlib.redirect_stderr(self.output))
        # Test directory trust independently of the test runner's UID.
        real_fstat = os.fstat
        def directory_stat(fd):
            st = real_fstat(fd)
            return SimpleNamespace(st_uid=0, st_mode=st.st_mode)
        self.stack.enter_context(mock.patch.object(self.helper.os, 'fstat', side_effect=directory_stat))

    def device_stat(self, *args, **kwargs):
        st = self.real_stat(*args, **kwargs)
        return self.metadata.get((st.st_dev, st.st_ino), st)

    def device(self, name='nvidia0', major=195, minor=0, uid=0):
        path = self.dev / name
        path.write_bytes(b'fixture, not a real device')
        st = self.real_stat(path)
        self.metadata[st.st_dev, st.st_ino] = SimpleNamespace(
            st_mode=stat.S_IFCHR | 0o660, st_uid=uid, st_rdev=os.makedev(major, minor))
        return path

    def test_check_is_read_only_and_reports_all_missing_links(self):
        self.device(); self.device('nvidia-uvm', 511, 0)
        self.assertEqual(self.helper.reconcile(self.dev, check=True), 2)
        self.assertFalse((self.dev / 'char').exists())
        self.assertIn('195:0', self.output.getvalue())
        self.assertIn('511:0', self.output.getvalue())

    def test_creates_links_then_is_idempotent(self):
        self.device(); self.device('nvidiactl', 195, 255)
        self.assertEqual(self.helper.reconcile(self.dev), 0)
        link = self.dev / 'char/195:0'
        before = link.lstat().st_ino
        self.assertEqual(os.readlink(link), '../nvidia0')
        self.assertEqual(self.helper.reconcile(self.dev, check=True), 0)
        self.assertEqual(self.helper.reconcile(self.dev), 0)
        self.assertEqual(link.lstat().st_ino, before)
        self.assertEqual(sorted(p.name for p in link.parent.iterdir()), ['195:0', '195:255'])

    def test_repairs_wrong_symlink_but_not_a_regular_file(self):
        self.device(); char = self.dev / 'char'; char.mkdir()
        link = char / '195:0'; link.symlink_to('../missing')
        self.assertEqual(self.helper.reconcile(self.dev, check=True), 1)
        self.assertEqual(os.readlink(link), '../missing')
        self.assertEqual(self.helper.reconcile(self.dev), 0)
        link.unlink(); link.write_text('do not overwrite')
        self.assertEqual(self.helper.reconcile(self.dev), 1)
        self.assertEqual(payload_read_text(link), 'do not overwrite')

    def test_reconciles_late_nodes_and_dynamic_major(self):
        self.device(); self.helper.reconcile(self.dev)
        self.device('nvidia-uvm-tools', 507, 1)
        self.assertEqual(self.helper.reconcile(self.dev), 0)
        self.assertEqual(os.readlink(self.dev / 'char/507:1'), '../nvidia-uvm-tools')

    def test_rejects_symlink_device_without_following_it(self):
        source = self.device('real-device')
        (self.dev / 'nvidia0').symlink_to(source.name)
        self.assertEqual(self.helper.reconcile(self.dev), 1)
        self.assertFalse((self.dev / 'char').exists())

    def test_rejects_untrusted_devices_and_directories(self):
        self.device(uid=1000)
        self.assertEqual(self.helper.reconcile(self.dev), 1)
        self.device(uid=0)
        char = self.dev / 'char'; char.symlink_to(self.dev, target_is_directory=True)
        with self.assertRaises(OSError): self.helper.reconcile(self.dev)
        char.unlink(); char.mkdir(mode=0o777); char.chmod(0o777)
        with self.assertRaises(ValueError): self.helper.reconcile(self.dev)

    def test_no_devices_and_unrelated_files_are_untouched(self):
        (self.dev / 'unrelated').write_text('preserve')
        self.assertEqual(self.helper.reconcile(self.dev), 0)
        self.assertEqual(payload_read_text(self.dev / 'unrelated'), 'preserve')
        self.assertFalse((self.dev / 'char').exists())

    def test_cli_rejects_nonroot_and_caller_supplied_paths(self):
        with mock.patch.object(self.helper.os, 'geteuid', return_value=1000):
            self.assertEqual(self.helper.main([]), 1)
        for arguments in (['/tmp/other'], ['--check', '/tmp/other'], ['--force']):
            self.assertEqual(self.helper.main(arguments), 2)


class UserStateTests(unittest.TestCase):
    def setUp(self):
        self.helper = load('labwc-session-state')
        self.stack = contextlib.ExitStack(); self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(self.helper.os, 'getuid', return_value=1000))
        self.stack.enter_context(mock.patch.object(self.helper.os, 'geteuid', return_value=1000))
        self.stack.enter_context(mock.patch.object(self.helper.os, 'umask'))
        self.stack.enter_context(mock.patch.dict(os.environ, {}, clear=True))
        self.unlink = self.stack.enter_context(mock.patch.object(Path, 'unlink'))
        self.runtime_mode = stat.S_IFDIR | 0o700
        self.bus_mode = stat.S_IFSOCK | 0o600
        self.uid = 1000
        self.stack.enter_context(mock.patch.object(Path, 'lstat', autospec=True, side_effect=self.path_stat))

    def path_stat(self, path):
        mode = self.bus_mode if path.name == 'bus' else self.runtime_mode
        return SimpleNamespace(st_mode=mode, st_uid=self.uid)

    def test_reconstructs_only_the_invoking_users_canonical_bus(self):
        self.assertEqual(self.helper.main(['cancel']), 0)
        self.assertEqual(os.environ['XDG_RUNTIME_DIR'], '/run/user/1000')
        self.assertEqual(os.environ['DBUS_SESSION_BUS_ADDRESS'], 'unix:path=/run/user/1000/bus')
        self.unlink.assert_called_once_with(missing_ok=True)

    def test_foreign_environment_is_rejected(self):
        for key, value in [('XDG_RUNTIME_DIR', '/run/user/1001'),
                           ('DBUS_SESSION_BUS_ADDRESS', 'unix:path=/tmp/fake-bus')]:
            with self.subTest(key=key), mock.patch.dict(os.environ, {key: value}, clear=True):
                with self.assertRaises(self.helper.Error): self.helper.main(['cancel'])
        self.unlink.assert_not_called()

    def test_symlink_world_writable_and_wrong_owner_are_rejected(self):
        for runtime, bus, uid in [(stat.S_IFLNK | 0o700, self.bus_mode, 1000),
                                 (stat.S_IFDIR | 0o777, self.bus_mode, 1000),
                                 (self.runtime_mode, stat.S_IFLNK | 0o600, 1000),
                                 (self.runtime_mode, stat.S_IFREG | 0o600, 1000),
                                 (self.runtime_mode, self.bus_mode, 1001)]:
            self.runtime_mode, self.bus_mode, self.uid = runtime, bus, uid
            with self.assertRaises(self.helper.Error): self.helper.main(['cancel'])
        self.unlink.assert_not_called()

    def test_root_remains_forbidden(self):
        with mock.patch.object(self.helper.os, 'getuid', return_value=0):
            with self.assertRaisesRegex(self.helper.Error, 'never root'): self.helper.main(['cancel'])

    def test_state_helper_is_explicitly_a_user_unit(self):
        for name in ('labwc-session-state@.service',):
            content = payload_read_text(USER_UNITS / name)
            for required in ('Environment=XDG_RUNTIME_DIR=%t',
                             'Environment=DBUS_SESSION_BUS_ADDRESS=unix:path=%t/bus',
                             'PartOf=labwc-session.target', 'KillMode=control-group'):
                self.assertIn(required, content)
            self.assertNotIn('User=', content)
            self.assertFalse((TARGET / 'etc/systemd/system' / name).exists())
        source = payload_read_text(LIBEXEC / 'labwc-admin-action-worker')
        self.assertIn('"start", "labwc-session-state@" + action + ".service"', source)
        self.assertNotIn('self.machine', source)
        self.assertIn('account=account', source)


class RendererValidationTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory(); self.addCleanup(temporary.cleanup)
        self.root = Path(temporary.name)
        for path in ('etc/labwc', 'etc/environment.d', 'usr/local/bin', 'usr/local/libexec', 'etc/skel-desktop/.config/labwc/environment.d'):
            (self.root / path).mkdir(parents=True, exist_ok=True)
        policy = {'LABWC_WLR_RENDERER':'gles2', 'LABWC_GSK_RENDERER':'opengl',
                  'LABWC_GDK_DISABLE':'vulkan', 'LABWC_WLR_NO_HARDWARE_CURSORS':'1',
                  'LABWC_WLR_SCENE_DISABLE_DIRECT_SCANOUT':'1', 'LABWC_GREETER_WLR_RENDERER':'gles2',
                  'LABWC_GREETER_GSK_RENDERER':'opengl', 'LABWC_GREETER_GDK_DISABLE':'vulkan',
                  'LABWC_GREETER_WLR_NO_HARDWARE_CURSORS':'1'}
        self.defaults = self.root / 'etc/labwc/desktop.conf'
        self.defaults.write_text('\n'.join(f'{k}={v}' for k,v in policy.items()) + '\n')
        for leaf in ('labwc-session', 'labwc-greeter-session', 'labwc-autostart'):
            directory = 'usr/local/libexec'
            source = TARGET / directory / leaf
            if not source.exists(): source = source.with_suffix('.tmpl')
            (self.root / directory / leaf).write_bytes(source.read_bytes())
        renderer = "WLR_EGL_NO_MODIFIERS WLR_DRM_NO_MODIFIERS WLR_DRM_NO_ATOMIC WLR_RENDERER GSK_RENDERER WLR_NO_HARDWARE_CURSORS WLR_SCENE_DISABLE_DIRECT_SCANOUT".split()
        x11 = "DISPLAY XAUTHORITY WLR_XWAYLAND XWAYLAND XWAYLAND_PATH XWAYLAND_NO_GLAMOR XWAYLAND_FORCE_SCALE XWAYLAND_RESTART_DELAY _XWAYLAND_GLOBAL_OUTPUT_SCALE WINDOWID SESSION_MANAGER DESKTOP_STARTUP_ID".split()
        required = "GDK_DISABLE QT_OPENGL QSG_RHI_BACKEND XDG_RUNTIME_DIR DBUS_SESSION_BUS_ADDRESS LABWC_SESSION_UID LABWC_SESSION_OWNER".split()
        self.contract = {"cleanup": renderer + x11, "activation": renderer + required}
        self.write_contract()
        env = Path('etc/skel-desktop/.config/labwc/environment.d/10-wayland.env')
        (self.root / env).write_bytes((TARGET / (str(env) + ".tmpl")).read_bytes())
        content = payload_read_text(ROOT / 'd-i/debian/scripts/firstboot/04-validation.sh')
        self.function = content.split('desktop_renderer_policy_matches() {',1)[1].split('\n}\n',1)[0]
        for prefix in ('/usr/local/bin/', '/usr/local/libexec/', '/etc/'):
            self.function = self.function.replace(prefix, str(self.root) + prefix)

    def write_contract(self):
        helper = self.root / 'usr/local/libexec/labwc-session-supervisor'
        helper.write_text('#!/bin/sh\n[ "$1" = "--installer-contract" ] || exit 2\nprintf "%s\\n" ' +
                          shlex.quote(json.dumps(self.contract)) + '\n')
        helper.chmod(0o755)

    def check(self):
        return subprocess.run(['/bin/sh', '-eu', '-c', self.function], capture_output=True, text=True, timeout=5)

    def test_real_guarded_exports_pass(self):
        result = self.check(); self.assertEqual(result.returncode, 0, result.stderr)

    def test_bad_policy_is_not_hidden(self):
        self.defaults.write_text(payload_read_text(self.defaults).replace('LABWC_WLR_RENDERER=gles2', 'LABWC_WLR_RENDERER=pixman'))
        self.assertNotEqual(self.check().returncode, 0)

    def test_missing_cleanup_membership_is_not_hidden(self):
        session = self.root / 'usr/local/libexec/labwc-session'
        session.write_text(payload_read_text(session).replace('GTK_THEME " + labwc_x11_environment_names).split()', 'GTK_THEME ").split()'))
        self.assertNotEqual(self.check().returncode, 0)

    def test_missing_native_cleanup_is_not_hidden(self):
        self.contract['cleanup'].remove('DISPLAY')
        self.write_contract()
        self.assertNotEqual(self.check().returncode, 0)

    def test_native_activation_must_exclude_x11(self):
        self.contract['activation'].append('DISPLAY')
        self.write_contract()
        self.assertNotEqual(self.check().returncode, 0)

    def test_missing_native_renderer_export_is_not_hidden(self):
        self.contract['activation'].remove('GDK_DISABLE')
        self.write_contract()
        self.assertNotEqual(self.check().returncode, 0)

    def test_missing_export_is_not_hidden(self):
        session = self.root / 'usr/local/libexec/labwc-session'
        session.write_text(payload_read_text(session).replace('"WLR_RENDERER"', '"WRONG_RENDERER"'))
        self.assertNotEqual(self.check().returncode, 0)


class PanelAndWiringTests(unittest.TestCase):
    def test_wrapper_preserves_child_signals_and_real_exit_failures(self):
        source = payload_read_text(LIBEXEC / 'labwc-panel-run')
        for exit_code, number in ((7, None), (143, None), (None, signal.SIGTERM), (None, signal.SIGABRT)):
            child = f'import sys; sys.exit({exit_code})' if number is None else f'import os; os.kill(os.getpid(), {int(number)})'
            command = "supervise([sys.executable, '-c', " + repr(child) + "], set())"
            script = source.replace('status = main(sys.argv[1:])', 'status = ' + command)
            # Disable core files, but do not replace the real supervisor/epilogue.
            script = 'import resource; resource.setrlimit(resource.RLIMIT_CORE, (0, 0))\n' + script
            result = subprocess.run([sys.executable, '-B', '-c', script], capture_output=True, timeout=10)
            expected = exit_code if number is None else -int(number)
            self.assertEqual(result.returncode, expected, result.stderr)

    def test_all_panel_click_commands_use_session_bound_user_services(self):
        content = waybar_config_text(TARGET / 'etc/skel-desktop/.config/waybar')
        entries = re.findall(r'"(on-(?:click(?:-middle|-right)?|scroll-up|scroll-down))"\s*:\s*("(?:[^"\\]|\\.)*")', content)
        count = 0
        for key, literal in entries:
            command = json.loads(literal)
            if command in ('activate', 'minimize-raise', 'close'): continue
            if key.startswith('on-scroll'):
                self.assertFalse(command.startswith('/usr/bin/systemd-run'))
                continue
            args = shlex.split(command)
            self.assertEqual(args[0], '/usr/local/libexec/labwc-waybar-run')
            self.assertEqual(args[:args.index('--')], ['/usr/local/libexec/labwc-waybar-run'])
            count += 1
        # Clock right-clicks now toggle date/week formatting inside Waybar.
        # Retain exact coverage of ordinary callbacks, and require both native
        # menu assets instead of silently accepting removed calendar actions.
        self.assertEqual(count, 54)
        self.assertEqual(len(re.findall(
            r'"menu-file"\s*:\s*"[^"\n]+/calendar-menu\.xml"', content)), 2)
        self.assertNotRegex(content,
            r'"on-click-right"\s*:\s*"[^"\n]*/labwc-calendar menu"')

    def test_user_bus_helpers_inherit_bounded_apparmor_profile(self):
        text = payload_read_text(TARGET / 'etc/apparmor.d/desktop-wrappers')
        profile = text.split('profile labwc-session-state ',1)[1].split('\n}\n',1)[0]
        self.assertIn('/usr/bin/{systemctl,wlrctl,wl-copy,cliphist,notify-send} rix,', profile)
        self.assertIn('owner /run/user/[0-9]*/{bus,systemd/private} rw,', profile)
        self.assertNotIn('/dev/rfkill', profile)
        for line in profile.splitlines():
            if not line.lstrip().startswith('#'):
                self.assertNotRegex(line, r'\b(?:PUx|pux|Ux|ux),')
        panel = payload_read_text(TARGET / 'etc/apparmor.d/labwc-session')
        self.assertIn('signal (send, receive) peer=labwc-panel-run,', panel)

    def test_session_login_allows_only_busctl_abstract_bind(self):
        rendered = payload_read_text(TARGET / 'etc/apparmor.d/desktop-wrappers')
        profile = rendered.split('profile labwc-session ', 1)[1].split('\n}\n', 1)[0]
        self.assertIn('unix (bind) type=stream addr="@*/bus/busctl/busctl",', profile)
        self.assertIn('owner /run/user/[0-9]*/bus rw,', profile)
        self.assertIn('/usr/bin/busctl rix,', profile)
        self.assertIn('member={Hello,GetId}', profile)
        self.assertIn('/usr/bin/{awk,gawk,mawk,nawk,', profile)
        self.assertNotRegex(profile, r'(?m)^\s*(unix|network unix stream),')
        self.assertNotIn('/usr/bin/busctl ux,', profile)

    def test_nvidia_runtime_policy_reload_bypasses_cache_config(self):
        source = (ROOT / 'd-i/debian/scripts/native/hardware/privileged_main.nim').read_text()
        reload = source.split('proc reloadPolicy()', 1)[1].split('proc main()', 1)[0]
        self.assertIn('--config-file=__INSTALLER_PATH_DIR_DEV__/null', reload)
        self.assertIn('--policy-features=__INSTALLER_PATH_DIR_USR_SHARE__/apparmor-features/features', reload)
        for flag in ('-K', '-r', '-T', '-j'):
            self.assertIn('"' + flag + '"', reload)
        self.assertNotIn('"-Q"', reload)
        self.assertNotIn('--write-cache', reload)
        self.assertIn('hardware-tuning-worker (enforce)', reload)

    def test_nvidia_udev_reconciliation_is_bounded_without_path_watcher(self):
        units = TARGET / 'etc/systemd/system'
        self.assertFalse((units / 'nvidia-char-links.path').exists())
        service = payload_read_text(units / 'nvidia-char-links.service')
        rules = payload_read_text(TARGET / 'etc/udev/rules.d/71-nvidia-char-links.rules')
        active_rules = [line for line in rules.splitlines() if line and not line.startswith('#')]
        self.assertEqual(len(active_rules), 2)
        for rule in active_rules:
            self.assertIn('ACTION=="add|change"', rule)
            self.assertIn('KERNEL=="nvidia', rule)
            self.assertIn('TAG+="systemd"', rule)
            self.assertIn('ENV{SYSTEMD_WANTS}+="nvidia-char-links.service"', rule)
        self.assertIn('StartLimitIntervalSec=30s', service)
        self.assertIn('StartLimitBurst=5', service)
        self.assertNotIn('RemainAfterExit=yes', service)
        self.assertIn('Before=greetd.service firstboot.service', service)
        self.assertIn('CapabilityBoundingSet=\n', service)
        source = payload_read_text(LIBEXEC / 'nvidia-char-links')
        ast.parse(source)
        self.assertNotIn('os.mknod', source)
        self.assertNotIn('subprocess', source)


class SecondaryDiagnosticTests(unittest.TestCase):
    def test_networkd_disabled_is_distinct_from_failed_or_expected_backend(self):
        text = payload_read_text(ROOT / 'd-i/debian/scripts/firstboot/03-network.sh')
        body = 'capture_networkctl_status() {' + text.split('capture_networkctl_status() {', 1)[1].split('\n}\n', 1)[0] + '\n}\n'
        for active, enabled, skip in [('inactive','disabled',True), ('inactive','masked',True),
                                      ('active','enabled',False), ('failed','disabled',False),
                                      ('inactive','enabled',False), ('','',False)]:
            prelude = ('timeout() { shift; shift; "$@"; }\n'
                       'capture() { printf "%s\\n" "$*"; }\n'
                       'systemctl() { case "$1" in show) printf "%s\\n" ' + shlex.quote(active) +
                       ' ;; is-enabled) printf "%s\\n" ' + shlex.quote(enabled) + ' ;; esac; }\n')
            result = subprocess.run(['/bin/sh', '-eu', '-c', prelude + body + 'capture_networkctl_status'],
                                    text=True, capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual('NOT_APPLICABLE:' in result.stdout, skip, (active, enabled, result.stdout))
            self.assertEqual('networkctl status --no-pager' in result.stdout, not skip)

    def test_bouncer_package_operation_overrides_only_child_locale(self):
        line = next(line for line in payload_read_text(ROOT / 'd-i/debian/scripts/late/crowdsec.sh').splitlines()
                    if line.startswith('run_in_target "install CrowdSec bouncer after engine configuration"'))
        args = shlex.split(line)
        boundary = args.index('apt-get')
        self.assertIn('LC_ALL=C', args[args.index('env') + 1:boundary])
        # Substitute only apt-get, and execute the real env argument prefix.
        result = subprocess.run(args[args.index('env'):boundary] + ['/usr/bin/locale'],
                                env=dict(os.environ, LC_ALL='missing_LOCALE'), text=True,
                                capture_output=True, timeout=5)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn('LC_ALL=C', result.stdout)
        self.assertNotIn('Cannot set', result.stderr)


if __name__ == '__main__':
    unittest.main()
