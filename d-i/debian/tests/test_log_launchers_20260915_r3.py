#!/usr/bin/env python3
"""r3 launch/policy regressions. No compiler, target service or GUI is used."""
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
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text

import configparser
import io
import json
import os
from pathlib import Path
import re
import shlex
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
from labwc_managed_app import electron, generic, profiles, session


def script_module(relative):
    path = TARGET / relative
    module = types.ModuleType('fixture_' + path.name.replace('-', '_'))
    module.__file__ = str(path)
    exec(compile(payload_read_bytes(path), str(path), 'exec'), module.__dict__)
    return module


def profile(name):
    text = payload_read_text(TARGET / 'etc/apparmor.d/desktop-wrappers')
    start = text.index('profile ' + name + ' ')
    end = text.find('\nprofile ', start + 1)
    return text[start:end if end >= 0 else len(text)]


class MullvadNamespaceTests(unittest.TestCase):
    def command(self, kind, path, *args):
        with mock.patch.object(generic, 'assert_launch_allowed'), \
             mock.patch.object(generic, 'menu_action_wait_arguments', return_value=[]):
            return generic.transient_argv(kind, 'auto', [path, *args], {})

    def test_only_canonical_bootstrap_and_vendor_gui_keep_root_uid_view(self):
        for kind, path in (('wayland', '/usr/local/bin/mullvad-vpn'),
                           ('electron', '/opt/Mullvad VPN/mullvad-vpn')):
            with self.subTest(kind=kind):
                cmd = self.command(kind, path)
                for prop in ('PrivateTmp=', 'PrivateIPC=', 'ProtectSystem='):
                    self.assertFalse(any(v.startswith('--property=' + prop) for v in cmd))
                for prop in ('PrivateUsers=no', 'PrivatePIDs=no', 'NoNewPrivileges=no', 'Requisite=labwc-session.target',
                             'PartOf=labwc-session.target', 'KillMode=control-group',
                             'ExitType=main', 'TimeoutStopSec=20s', 'SendSIGKILL=yes'):
                    self.assertIn('--property=' + prop, cmd)
                self.assertNotIn('--uid=0', cmd)
                self.assertEqual(cmd[-1], path)

    def test_same_basename_untrusted_paths_and_wrong_wrapper_keep_namespaces(self):
        for kind, path in (('wayland', '/tmp/mullvad-vpn'),
                           ('wayland', '/opt/Mullvad VPN/mullvad-vpn'),
                           ('electron', '/usr/local/bin/mullvad-vpn'),
                           ('electron', '/tmp/Mullvad VPN/mullvad-vpn'),
                           ('electron', '/opt/Mullvad VPN/mullvad-vpn-evil'),
                           ('electron', '/opt/Other/other')):
            with self.subTest(kind=kind, path=path):
                cmd = self.command(kind, path)
                for prop in ('PrivateTmp=yes', 'PrivateIPC=yes', 'ProtectSystem=full'):
                    self.assertIn('--property=' + prop, cmd)

    def test_wallpaper_state_handoff_keeps_host_ownership_view(self):
        waypaper = self.command('wayland', '/usr/local/bin/waypaper')
        self.assertIn('--property=PrivateUsers=no', waypaper)
        self.assertNotIn('--property=PrivateTmp=yes', waypaper)
        self.assertIn('--property=ExitType=main', waypaper)
        self.assertIn('--property=KillMode=control-group', waypaper)
        self.assertIn('--property=ExecStartPre=/usr/bin/systemctl --user stop swaybg.service', waypaper)
        self.assertIn('--property=ExecStopPost=/usr/bin/systemctl --user start swaybg.service', waypaper)
        supervisor = payload_read_text(TARGET / 'etc/skel-desktop/.config/systemd/user/swaybg.service')
        self.assertIn('StartLimitIntervalSec=60s', supervisor)
        self.assertIn('StartLimitBurst=20', supervisor)
        untrusted = self.command('wayland', '/tmp/waypaper')
        self.assertIn('--property=PrivateTmp=yes', untrusted)
        self.assertIn('--property=ExitType=main', untrusted)
        self.assertFalse(any('swaybg.service' in part for part in untrusted))
        policy = profile('waypaper')
        self.assertIn('/usr/bin/swaybg rPx -> waypaper-swaybg,', policy)
        self.assertIn('signal (send) set=(kill term) peer=waypaper-swaybg,', policy)
        self.assertIn('signal (send) set=(kill term) peer=waypaper-swaybg,',
                      policy.split('profile waypaper-kill ', 1)[1])
        self.assertNotIn('signal (send) set=(kill term) peer=session-controls,', policy)
        self.assertNotIn('peer=unconfined,', policy.split('profile waypaper-kill ', 1)[1])
        renderer = profile('waypaper-swaybg')
        self.assertIn('signal (receive) set=(kill term) peer=waypaper//waypaper-kill,', renderer)
        self.assertIn('/usr/bin/bwrap rPx -> session-glycin-bwrap,', renderer)
        session = payload_read_text(TARGET / 'etc/apparmor.d/labwc-session')
        self.assertIn('signal (receive) set=(kill, term) peer=waypaper-swaybg,',
                      session.split('profile session-glycin-bwrap ', 1)[1])

    def test_argument_free_footclient_uses_standalone_foot_lifecycle(self):
        footclient = self.command('wayland', '/usr/bin/footclient')
        self.assertEqual(footclient[-1], '/usr/bin/foot')
        self.assertIn('--property=PrivateUsers=no', footclient)
        self.assertIn('--property=KillMode=mixed', footclient)
        self.assertIn('--property=SuccessExitStatus=1', footclient)
        # Do not reinterpret footclient's distinct option syntax.
        with_option = self.command('wayland', '/usr/bin/footclient', '--server-socket=custom')
        self.assertEqual(with_option[-2:], ['/usr/bin/footclient', '--server-socket=custom'])

    def test_mullvad_electron_keeps_native_wayland_and_rejects_sandbox_bypass(self):
        cmd = generic.electron_command(['/opt/Mullvad VPN/mullvad-vpn'])
        self.assertIn('--ozone-platform=wayland', cmd)
        self.assertNotIn('--no-sandbox', cmd)
        with self.assertRaises(SystemExit):
            generic.electron_command(['/opt/Mullvad VPN/mullvad-vpn', '--no-sandbox'])


class MullvadHandoffTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.source = payload_read_text(TARGET / 'usr/local/bin/mullvad-vpn')
        self.cgroup = self.root / 'cgroup'
        self.uid_map = self.root / 'uid_map'
        self.cgroup.write_text('0::/user.slice/user-1000.slice/user@1000.service/session.slice/labwc-compositor.service\n')
        self.uid_map.write_text('         0          0 4294967295\n')
        self.trace = self.root / 'trace'
        self.active = self.root / 'active'
        self.unit = 'labwc-wayland-mullvad-vpn-' + 'a' * 32 + '.service'

    def function(self, name):
        text = self.source.split(name + '() {', 1)[1].split('\n}\n', 1)[0]
        return name + '() {' + text + '\n}\n'

    def predicate(self, name):
        text = ('set -eu\nfatal() { echo "$*" >&2; exit 65; }\n' + self.function(name) + name)
        text = text.replace('/proc/self/cgroup', str(self.cgroup)).replace('/proc/self/uid_map', str(self.uid_map))
        return subprocess.run(payload_installed_argv(['/bin/sh', '-c', text]), capture_output=True, text=True, timeout=5)

    def test_membership_requires_unified_cgroup_exact_prefix_and_32_hex_token(self):
        self.cgroup.write_text('0::/user.slice/' + self.unit + '\n')
        self.assertEqual(self.predicate('in_managed_host_unit').returncode, 0)
        for value in ('0::/labwc-compositor.service',
                      '0::/' + self.unit + '/child',
                      '0::/labwc-wayland-mullvad-vpn-a.service',
                      '0::/labwc-wayland-mullvad-vpn-' + 'g' * 32 + '.service',
                      '0::/labwc-wayland-mullvad-vpn-' + 'a' * 33 + '.service',
                      '1:name=systemd:/' + self.unit,
                      '0::/evil-' + self.unit, ''):
            with self.subTest(cgroup=value):
                self.cgroup.write_text(value + '\n')
                self.assertNotEqual(self.predicate('in_managed_host_unit').returncode, 0)

    def test_root_uid_must_map_to_real_host_root(self):
        for content, status in (('0 0 4294967295\n', 0), ('1000 1000 1\n', 1),
                                ('0 1000 1\n', 1), ('0 0 0\n', 1), ('', 1)):
            with self.subTest(mapping=content):
                self.uid_map.write_text(content)
                self.assertEqual(self.predicate('has_host_root_mapping').returncode, status)

    def test_missing_cgroup_fails_closed(self):
        self.cgroup.unlink()
        result = self.predicate('in_managed_host_unit')
        self.assertEqual(result.returncode, 65)
        self.assertIn('cannot verify', result.stderr)

    def fixture(self, *, managed=False, active=False, auth_status=0, bad_root=False, args=(),
                userns_enabled='1', userns_limit='1024'):
        if managed:
            self.cgroup.write_text('0::/user.slice/' + self.unit + '\n')
        if active:
            self.active.touch()
        if bad_root:
            self.uid_map.write_text('1000 1000 1\n')
        replacements = {}
        commands = {
            '/usr/local/bin/labwc-wayland-app': 'printf "handoff:%s\\n" "$*" >>"$TRACE"\n',
            '/usr/local/bin/labwc-electron-app': 'printf "electron:%s:display=%s\\n" "$*" "${DISPLAY-unset}" >>"$TRACE"\n',
            '/usr/bin/systemctl': '[ -f "$ACTIVE" ]\n',
            '/usr/bin/pkexec': 'printf "pkexec:%s\\n" "$*" >>"$TRACE"\n[ "$AUTH_STATUS" -eq 0 ] || exit "$AUTH_STATUS"\ntouch "$ACTIVE"\n',
            '/usr/local/libexec/mullvad-daemon-start': 'exit 0\n',
            '/opt/Mullvad VPN/mullvad-gui': 'exit 0\n',
        }
        for index, (original, body) in enumerate(commands.items()):
            target = self.root / ('tool-' + str(index))
            target.write_text('#!/bin/sh\nset -eu\n' + body)
            target.chmod(0o700)
            replacements[original] = str(target)
        text = self.source
        # Only bypass session validation for routing fixtures, not in production.
        # The production ordering and retained validation are asserted separately.
        text = text.replace('\nvalidate_wayland_session\n', '\n:\n')
        text = text.replace('/proc/self/cgroup', str(self.cgroup)).replace('/proc/self/uid_map', str(self.uid_map))
        for name, value, original in (
            ('userns-enabled', userns_enabled, '/proc/sys/kernel/unprivileged_userns_clone'),
            ('userns-limit', userns_limit, '/proc/sys/user/max_user_namespaces'),
        ):
            path = self.root / name
            path.write_text(value + '\n')
            text = text.replace(original, str(path))
        for original, target in replacements.items():
            text = text.replace(original, target)
        wrapper = self.root / 'wrapper'
        wrapper.write_text(text)
        result = subprocess.run(payload_installed_argv(['/bin/sh', str(wrapper), *args]), env=dict(os.environ,
                                TRACE=str(self.trace), ACTIVE=str(self.active), AUTH_STATUS=str(auth_status),
                                DISPLAY=':123', LABWC_SESSION_APP='1', LABWC_MULLVAD_HOST='1'),
                                capture_output=True, text=True, timeout=5)
        return result, payload_read_text(self.trace) if payload_source_exists(self.trace) else ''

    def test_fuzzel_context_hands_off_before_pkexec_even_with_spoofed_environment(self):
        result, trace = self.fixture()
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(trace.startswith('handoff:auto -- '))
        self.assertNotIn('pkexec:', trace)
        self.assertNotIn('electron:', trace)

    def test_host_unit_authenticates_then_launches_native_gui(self):
        result, trace = self.fixture(managed=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(trace.startswith('pkexec:'))
        self.assertIn('\nelectron:auto -- ', trace)
        self.assertIn('display=unset', trace)
        self.assertNotIn('handoff:', trace)

    def test_already_running_daemon_needs_no_authentication(self):
        result, trace = self.fixture(managed=True, active=True)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertTrue(trace.startswith('electron:'))
        self.assertNotIn('pkexec:', trace)

    def test_cancelled_authorization_does_not_launch_gui(self):
        result, trace = self.fixture(managed=True, auth_status=126)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('status 126', result.stderr)
        self.assertNotIn('electron:', trace)

    def test_wrong_root_mapping_fails_instead_of_recursive_handoff_or_auth(self):
        result, trace = self.fixture(managed=True, bad_root=True)
        self.assertNotEqual(result.returncode, 0)
        self.assertIn('host root UID mapping', result.stderr)
        self.assertEqual(trace, '')

    def test_invalid_arguments_rejected_before_handoff(self):
        result, trace = self.fixture(args=('--arbitrary',))
        self.assertNotEqual(result.returncode, 0)
        self.assertEqual(trace, '')

    def test_disabled_namespaces_do_not_authenticate_or_launch_an_unsandboxed_gui(self):
        for settings in (dict(userns_enabled='0'), dict(userns_limit='0'), dict(userns_limit='invalid')):
            with self.subTest(settings=settings):
                result, trace = self.fixture(managed=True, **settings)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(trace, '')

    def test_argument_and_session_checks_still_precede_handoff(self):
        self.assertLess(self.source.index('[ "$#" -eq 0 ]'), self.source.index('\nvalidate_wayland_session\n'))
        self.assertLess(self.source.index('\nvalidate_wayland_session\n'), self.source.index('if ! in_managed_host_unit;'))
        self.assertLess(self.source.index('if ! in_managed_host_unit;'), self.source.index('daemon_unit='))
        self.assertIn('[ "$runtime_mode" = 700 ]', self.source)
        self.assertIn('[ "$wayland_links" = 1 ]', self.source)
        self.assertIn('[ "$current_uid" -gt 0 ]', self.source)


class ChromiumFlagTests(unittest.TestCase):
    def setUp(self):
        self.temp = tempfile.TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.root = Path(self.temp.name)
        self.directory = self.root / 'apparmor.d'
        self.directory.mkdir()
        text = payload_read_text(FORKY / 'scripts/late/security.sh')
        self.production = text
        self.function = 'apparmor_require_disconnected_profile_flags() {' + text.split(
            'apparmor_require_disconnected_profile_flags() {', 1)[1].split('\napparmor_disable_superseded_edge_profile()', 1)[0]
        self.function = self.function.replace('/target/etc/apparmor.d/', str(self.directory) + '/')
        self.path = self.directory / 'chromium'

    def normalize(self, path=None):
        return subprocess.run(payload_installed_argv(['/bin/sh', '-c', 'set -eu\ninstaller_fatal() { echo "$*" >&2; exit 65; }\n' +
                              self.function + '\napparmor_require_disconnected_profile_flags "$1" chromium strip-unconfined',
                              'fixture', str(path or self.path)]), text=True, capture_output=True, timeout=5)

    def test_actual_installer_call_targets_package_chromium_not_an_unused_local_header(self):
        self.assertRegex(self.production, r'apparmor_require_disconnected_profile_flags\s*\\\n\s*"/target/etc/apparmor.d/chromium"\s*\\\n\s*chromium\s*\\\n\s*strip-unconfined')

    def test_adds_flags_and_preserves_attachment_and_local_include(self):
        for flags in ('', ' flags=(unconfined)', ' flags=(complain)',
                      ' flags=(attach_disconnected, mediate_deleted)'):
            with self.subTest(flags=flags):
                self.path.write_text('profile chromium /usr/lib/chromium/chromium' + flags + ' {\n  include if exists <local/chromium>\n}\n')
                result = self.normalize()
                self.assertEqual(result.returncode, 0, result.stderr)
                first = payload_read_bytes(self.path)
                self.assertIn(b'flags=(', first)
                self.assertEqual(first.count(b'attach_disconnected'), 1)
                self.assertEqual(first.count(b'mediate_deleted'), 1)
                self.assertNotIn(b'unconfined', first)
                self.assertIn(b'profile chromium /usr/lib/chromium/chromium', first)
                self.assertIn(b'include if exists <local/chromium>', first)
                self.assertEqual(self.normalize().returncode, 0)
                self.assertEqual(payload_read_bytes(self.path), first)
                self.assertEqual(payload_source_stat(self.path).st_mode & 0o777, 0o644)

    def test_default_allow_unknown_header_and_duplicate_label_fail_without_publish(self):
        for source in ('profile chromium flags=(default_allow) {\n}\n',
                       'profile different {\n}\n',
                       'profile chromium {\n}\nprofile chromium {\n}\n'):
            with self.subTest(source=source):
                self.path.write_text(source)
                self.assertNotEqual(self.normalize().returncode, 0)
                self.assertEqual(payload_read_text(self.path), source)
                self.assertEqual(list(self.directory.glob('*.flags.*')), [])

    def test_symlink_source_rejected(self):
        target = self.root / 'untrusted'
        target.write_text('profile chromium {\n}\n')
        self.path.symlink_to(target)
        self.assertNotEqual(self.normalize().returncode, 0)
        self.assertEqual(payload_read_text(target), 'profile chromium {\n}\n')

    def test_nested_path_and_oversized_source_rejected(self):
        nested = self.directory / 'nested'
        nested.mkdir()
        child = nested / 'chromium'
        child.write_text('profile chromium {\n}\n')
        self.assertNotEqual(self.normalize(child).returncode, 0)
        self.path.write_text('#' * 1048577)
        self.assertNotEqual(self.normalize().returncode, 0)


class AppArmorCoverageTests(unittest.TestCase):
    def test_both_git_entrypoints_use_named_confined_transition(self):
        for name in ('codex-wrapper', 'labwc-chatgpt'):
            self.assertIn('/usr/local/bin/git-ssh rpx -> git-ssh,', profile(name))
        helper = profile('git-ssh')
        self.assertIn('peer=(name=org.freedesktop.systemd1)', helper)
        self.assertIn('openssh_agent} rw,', helper)
        self.assertIn('/usr/local/libexec/ssh-checks r,', helper)
        self.assertNotRegex(helper, r'network\s+inet')
        self.assertNotRegex(helper, r'capability\s')
        self.assertNotIn('PUx', helper)
        self.assertNotRegex(helper, r'flags=\([^)]*unconfined')
        self.assertNotIn('-> unconfined', helper)
        self.assertIn('dbus (receive) bus=session path=/org/freedesktop/systemd1{,/**} peer=(label=unconfined),', helper)
        self.assertNotIn('*.gpg rw', helper)

    def test_git_helper_shutdown_permissions_cover_both_sides_without_global_attachment(self):
        helper = profile('git-ssh')
        self.assertTrue(helper.startswith('profile git-ssh flags='))
        for name in ('codex-wrapper', 'labwc-chatgpt'):
            self.assertIn('signal (send) set=(hup int quit kill term) peer=git-ssh,',
                          profile(name))
            self.assertIn('signal (receive) set=(hup int quit kill term) peer=' + name + ',',
                          helper)

    def test_mullvad_pts_and_handoff_permissions_are_limited(self):
        wrapper = profile('mullvad-vpn')
        root = profile('mullvad-daemon-start')
        self.assertIn('owner /dev/pts/[0-9]* rw,', wrapper)
        self.assertIn('/dev/pts/[0-9]* rw,', root)
        self.assertIn('uid_map r,', wrapper)
        self.assertIn('/usr/local/bin/labwc-wayland-app rPx -> labwc-generic-app,', wrapper)
        self.assertNotIn('/dev/** rw', wrapper + root)

    def test_terminal_repository_edits_stay_account_owned_and_system_paths_read_only(self):
        text = payload_read_text(TARGET / 'etc/apparmor.d/desktop-utilities')
        text = text.split('profile desktop-launcher ', 1)[1].split('\nprofile ', 1)[0]
        self.assertIn('/usr/lib/git-core/git rix,', text)
        self.assertIn('/var/lib/apt/lists/** r,', text)
        self.assertIn('owner /data/codex/usr/ rw,', text)
        self.assertIn('owner /data/codex/usr/** rwklm,', text)
        self.assertIn('/data/codex/usr/** r,', text)
        self.assertNotIn('/data/codex/share/** rw', text)
        self.assertNotRegex(text, r'/var/lib/(apt|dpkg)/[^\n]*\s+[a-z]*w')
        runtime = payload_read_text(TARGET / 'etc/apparmor.d/abstractions/codex-runtime')
        self.assertNotIn('deny /data/codex/usr/etc/', runtime)
        self.assertIn('deny /data/codex/{lib,share}/** wkl,', runtime)

    def test_gtk_apps_follow_appearance_mode_and_thunar_disables_gl(self):
        with mock.patch.object(generic, 'assert_launch_allowed'), \
             mock.patch.object(generic, 'menu_action_wait_arguments', return_value=[]):
            environment = {}
            argv = generic.transient_argv('wayland', 'auto', ['/usr/bin/thunar'], environment)
            self.assertIn('--setenv=GDK_DEBUG', argv)
            self.assertEqual(environment['GDK_DEBUG'], 'nogl')
            for executable in ('/usr/bin/labwc-tweaks', '/usr/bin/gnumeric'):
                environment = {}
                argv = generic.transient_argv('wayland', 'auto', [executable], environment)
                self.assertNotIn('--setenv=GTK_THEME', argv)
                self.assertNotIn('GTK_THEME', environment)
                self.assertNotIn('--setenv=GDK_DEBUG', argv)
        self.assertNotIn('GTK_THEME', profiles.APPS['bitwarden']['env'])
        skel = TARGET / 'etc/skel-desktop/.config'
        menu = payload_read_text(skel / 'labwc/menu.xml')
        shortcuts = payload_read_text(skel / 'labwc/rc.xml')
        waybar = payload_read_text(skel / 'waybar/config')
        command = '/usr/local/bin/labwc-wayland-app auto -- /usr/bin/thunar'
        self.assertIn('command="' + command + '"', menu)
        self.assertEqual(shortcuts.count('command="' + command + '"'), 2)
        self.assertEqual(waybar.count('/usr/local/bin/labwc-wayland-app auto -- __INSTALLER_LABWC_FILE_MANAGER_COMMAND__'), 2)
        for command, count in (('/usr/local/bin/labwc-terminal', 2),
                               ('/usr/local/bin/labwc-terminal --micro', 2),
                               ('/usr/local/libexec/labwc-system-action storage-overview', 2),
                               ('/usr/local/bin/labwc-terminal -e btop', 4)):
            self.assertEqual(waybar.count('"on-click": "' + command + '"'), count)
        preferences = ET.fromstring(payload_read_text(skel / 'xfce4/xfconf/xfce-perchannel-xml/thunar.xml'))
        self.assertEqual(preferences.find('property[@name="misc-volume-management"]').get('value'), 'false')
        reuse = preferences.find('property[@name="misc-open-new-window-as-tab"]')
        self.assertEqual((reuse.get('type'), reuse.get('value')), ('bool', 'true'))
        for profile in (FORKY / 'hosts/profiles').glob('*.env'):
            self.assertIn('LABWC_FILE_MANAGER_COMMAND="thunar"', profile.read_text())

    def test_qtwebengine_cannot_fall_back_to_vulkan(self):
        # QtWebEngine is used by Recoll and is not controlled by Electron's
        # Chromium switches. The managed Wayland environment must force its
        # software compositor so an NVIDIA GBM probe cannot select Vulkan.
        from labwc_managed_app import browsers, runtime
        flags = runtime.MANAGED_WAYLAND_OPENGL_ENVIRONMENT['QTWEBENGINE_CHROMIUM_FLAGS']
        self.assertIn('--disable-gpu', flags)
        self.assertIn('--disable-vulkan', flags)
        self.assertIn('--disable-features=Vulkan,DefaultANGLEVulkan,VulkanFromANGLE,ForceEnableWebGpuInterop', flags)
        self.assertNotIn('--enable-features=Vulkan', flags)
        for mode in ('launch', 'intel', 'nvidia'):
            with self.subTest(vivaldi_mode=mode):
                browser = browsers.browser_args('vivaldi', mode)
                self.assertIn('--use-gl=angle', browser)
                self.assertIn('--use-angle=' + ('gles' if mode == 'nvidia' else 'gl'), browser)
                self.assertNotIn('--disable-gpu', browser)

    def test_thunar_hotkeys_and_files_menu_use_the_same_managed_entrypoint(self):
        skel = TARGET / 'etc/skel-desktop/.config/labwc'
        shortcuts = ET.fromstring(payload_read_text(skel / 'rc.xml'))
        menu = ET.fromstring(payload_read_text(skel / 'menu.xml'))
        expected = ['/usr/local/bin/labwc-wayland-app', 'auto', '--', '/usr/bin/thunar']
        for key in ('W-f', 'C-A-f'):
            bindings = shortcuts.findall(f'.//keybind[@key="{key}"]')
            self.assertEqual(len(bindings), 1)
            actions = bindings[0].findall('action')
            self.assertEqual(len(actions), 1)
            self.assertEqual(actions[0].get('name'), 'Execute')
            self.assertEqual(shlex.split(actions[0].get('command')), expected)
        actions = menu.findall('.//item[@label="Files"]/action')
        self.assertEqual(len(actions), 1)
        self.assertEqual(shlex.split(actions[0].get('command')), expected)

    def test_codex_source_etc_is_editable_but_deployed_etc_is_root_owned(self):
        release = payload_read_text(FORKY / 'scripts/late/devops/codex-release.sh')
        layout = payload_read_text(FORKY / 'scripts/late/devops/codex-layout.sh')
        wrapper = payload_read_text(TARGET / 'data/codex/lib/codex')
        self.assertIn('codex_chmod_without_special_bits 0750 "$repository_staging/etc"', release)
        self.assertIn('find "$repository_staging" -xdev -type d -exec chmod u+rwx,a-s,go-w -- {} +', release)
        self.assertIn('find "$repository_staging" -xdev -type f -exec chmod u+rw,a-s,go-w -- {} +', release)
        self.assertIn('codex_verify_stat "${account_uid}:${devops_gid}:750" "$user_root/etc"', layout)
        self.assertIn('chown -R root:root "$config_staging"', release)
        self.assertNotIn('f"{CODEX_USER_ROOT}/etc"):', wrapper)
        self.assertIn('f"{CODEX_STORAGE_ROOT}/share"):', wrapper)

    def test_vivaldi_file_read_keeps_bwrap_inherited_host_socket_denied(self):
        local = payload_read_text(TARGET / 'etc/apparmor.d/local/vivaldi-bin')
        self.assertIn('owner @{HOME}/Workspace/codex-home.zip r,', local)
        child = local.split('profile vivaldi-bwrap ', 1)[1]
        self.assertIn('deny network inet dgram,', child)
        self.assertNotRegex(child, r'(?m)^\s*network inet dgram,')
        self.assertNotIn('network (send, receive) inet dgram,', child)

    def test_crashpad_memory_is_owner_read_only_and_shm_already_permitted(self):
        local = payload_read_text(TARGET / 'etc/apparmor.d/local/chromium')
        self.assertIn('owner @{PROC}/[0-9]*/mem r,', local)
        runtime = payload_read_text(TARGET / 'etc/apparmor.d/abstractions/electron-runtime')
        self.assertIn('owner /dev/shm/** rwkl,', runtime)

    def test_bitwarden_retains_libsecret_and_ready_dbus_keyring(self):
        self.assertEqual(electron.electron_password_store_arg('bitwarden'),
                         '--password-store=gnome-libsecret')
        keyring = payload_read_text(TARGET / 'etc/skel-desktop/.config/systemd/user/labwc-kwallet-portal.service')
        self.assertIn('Type=dbus', keyring)
        self.assertIn('BusName=org.freedesktop.secrets', keyring)
        self.assertIn('ExecStartPost=', keyring)
        self.assertNotIn('--password-store=basic', keyring)

    def test_bitwarden_token_warning_is_not_filtered_or_converted_to_success(self):
        panel = payload_read_text(TARGET / 'usr/local/libexec/labwc-panel-run')
        self.assertNotIn('Refresh token', panel)
        source = payload_read_text(FORKY / 'scripts/native/session/dispatch.nim').split('proc dispatchSelfTest*', 1)[0]
        self.assertIn('--property=Requires=labwc-kwallet-portal.service', source)
        self.assertEqual(source.count('SuccessExitStatus='), 1)
        self.assertIn('if app == "microsoft-edge": result.add("--property=SuccessExitStatus=1")', source)
        self.assertNotIn('PrivateUsers', source)
        self.assertEqual(set(profiles.WAYLAND_COMPAT_APPS), {'zoom', 'discord'})


class NativeActivationTests(unittest.TestCase):
    def command(self, arguments, environment):
        with (
            mock.patch.object(generic, 'assert_launch_allowed'),
            mock.patch.object(generic, 'menu_action_wait_arguments', return_value=[]),
            mock.patch.object(generic.os, 'getuid', return_value=1000),
            mock.patch.object(generic.os, 'getcwd', return_value='/fixture/documents'),
        ):
            return generic.transient_argv('wayland', 'launch', arguments, environment)

    def test_focuswriter_launches_share_only_their_private_native_ipc_directory(self):
        environments = [{}, {}]
        commands = [self.command(['/usr/bin/focuswriter', '/fixture/draft.odt'], env)
                    for env in environments]
        self.assertEqual(environments[0]['TMPDIR'], '/run/user/1000/labwc-focuswriter-tmp')
        self.assertEqual(environments[0]['TMPDIR'], environments[1]['TMPDIR'])
        for command in commands:
            for property_ in ('RuntimeDirectory=labwc-focuswriter-tmp', 'RuntimeDirectoryMode=0700',
                              'RuntimeDirectoryPreserve=yes', 'PrivateTmp=yes', 'PrivateIPC=yes',
                              'ExitType=main', 'PartOf=labwc-session.target'):
                self.assertIn('--property=' + property_, command)
            self.assertIn('--setenv=TMPDIR', command)
            self.assertNotIn('--property=PrivateTmp=no', command)
            self.assertEqual(command[-2:], ['/usr/bin/focuswriter', '/fixture/draft.odt'])
        units = [next(arg for arg in command if arg.startswith('--unit=')) for command in commands]
        self.assertNotEqual(units[0], units[1])
        policy = payload_read_text(TARGET / 'etc/apparmor.d/document-applications')
        focuswriter = policy.split('profile focuswriter ', 1)[1].split('\n}', 1)[0]
        self.assertIn('owner /run/user/[0-9]*/labwc-focuswriter-tmp/{,**} rwk,', focuswriter)
        self.assertNotIn('owner /run/user/[0-9]*/**', focuswriter)

    def test_shared_directory_is_limited_to_the_canonical_focuswriter_executable(self):
        for executable in ('/tmp/focuswriter', '/usr/bin/gnumeric', '/usr/bin/qimgv'):
            with self.subTest(executable=executable):
                environment = {}
                command = self.command([executable], environment)
                self.assertNotIn('TMPDIR', environment)
                self.assertFalse(any(arg.startswith('--property=RuntimeDirectory=') for arg in command))

    def test_native_editor_preferences_and_workspace_trust(self):
        from theme_fixture import render_theme_defaults
        skel = TARGET / 'etc/skel-desktop/.config'
        # Upstream load_config_file reads eight positional lines, not INI keys.
        l3afpad = payload_read_text(skel / 'l3afpad/l3afpadrc').splitlines()
        self.assertEqual(len(l3afpad), 8)
        self.assertEqual(l3afpad[0], '0.8.18.1.11')
        self.assertEqual([int(value) for value in l3afpad[1:3]], [960, 720])
        self.assertEqual(l3afpad[3], 'Monospace 12')
        self.assertEqual(l3afpad[4:], ['1', '1', '1', '4'])
        code = json.loads(render_theme_defaults(payload_read_text(skel / 'Code/User/settings.json')))
        for key in ('window.openFilesInNewWindow', 'window.openFoldersInNewWindow',
                    'window.openWithoutArgumentsInNewWindow'):
            self.assertEqual(code[key], 'off')
        self.assertTrue(code['security.workspace.trust.enabled'])
        self.assertEqual(code['security.workspace.trust.untrustedFiles'], 'newWindow')


class DockDiagnosticTests(unittest.TestCase):
    def setUp(self):
        self.panel = script_module('usr/local/libexec/labwc-panel-run')
    def test_waybar_is_not_wrapped_or_filtered(self):
        self.assertEqual(set(self.panel.MESSAGES), {'crystal-dock'})
        unit = payload_read_text(TARGET/'etc/skel-desktop/.config/systemd/user/waybar.service')
        self.assertIn('ExecStart=/usr/bin/waybar ', unit)
    def test_unknown_and_waybar_diagnostics_remain_lossless(self):
        out = io.BytesIO()
        counter = self.panel.Coalescer(self.panel.MESSAGES['crystal-dock'])
        lines = [b'(waybar:123): Gtk-CRITICAL **: unknown assertion failed\n',
                 b'normal message\n', b'Refresh token not found in secure storage.\n']
        for line in lines * 2: counter.line(out, line)
        counter.flush(final=True)
        self.assertEqual(out.getvalue(), b''.join(lines * 2))
    def test_known_dock_assertions_coalesce_and_keep_first_occurrence(self):
        out = io.BytesIO()
        counter = self.panel.Coalescer(self.panel.MESSAGES['crystal-dock'])
        for message in sorted(self.panel.MESSAGES['crystal-dock']):
            for _ in range(3): counter.line(out, message+b'\n')
            self.assertIn(message+b'\n', out.getvalue())
        counter.flush(final=True)
        self.assertEqual(out.getvalue().count(b'repeated 2 times:'), len(counter.messages))
    def test_stderr_stdout_are_counted_independently_and_periodic_summary_is_bounded(self):
        first, second = io.BytesIO(), io.BytesIO()
        counter = self.panel.Coalescer(self.panel.MESSAGES['crystal-dock'], interval=0)
        line = next(iter(counter.messages)) + b'\n'
        for output in (first, second):
            counter.line(output, line); counter.line(output, line)
        counter.flush()
        for output in (first, second):
            self.assertIn(line, output.getvalue())
            self.assertIn(b'repeated 1 times:', output.getvalue())
        self.assertEqual(counter.repeats, {})
        self.assertEqual(len(counter.seen), 2)

if __name__ == '__main__':
    unittest.main()
