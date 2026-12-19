"""Exact socket and editor configuration permissions from the December audit."""
from pathlib import Path
import re
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

from test_apparmor_incidents_20261004 import body
from fixture_render import rendered_path_text


class DecemberAuditTests(unittest.TestCase):
    def test_editor_gvfs_and_system_bus(self):
        rules = rendered_path_text(body('desktop/desktop-utilities', 'desktop-editors'))
        self.assertIn('owner /run/user/[0-9]*/gvfsd/socket-* rw,', rules)
        self.assertIn('/run/dbus/system_bus_socket rw,', rules)
        self.assertIn('owner @{HOME}/.bazelrc r,', rules)

    def test_wpctl_local_bus_connections(self):
        rules = rendered_path_text(body('desktop/labwc-session', 'wpctl'))
        self.assertIn('owner /run/user/[0-9]*/bus rw,', rules)
        self.assertIn('/run/dbus/system_bus_socket rw,', rules)
        self.assertIn('#include <abstractions/pipewire-audio>', rules)

    def test_private_display_reuses_ordinary_payload_policy(self):
        policy = Path(__file__).resolve().parents[1] / 'hooks/target/etc/apparmor.d/desktop'
        wrappers = (policy / 'desktop-wrappers.tmpl').read_text()
        def child(name):
            return wrappers.split('  profile ' + name + ' ', 1)[1].split('\n  }', 1)[0]
        normal = child('app-bwrap')
        private = child('private-display-bwrap')
        code = child('private-display-code-bwrap')
        marker = '#include <abstractions/managed-app-payload>'
        display = '#include <abstractions/private-display-runtime>'
        self.assertIn(marker, normal)
        self.assertIn(marker, private)
        self.assertNotIn(display, normal)
        self.assertIn(display, private)
        self.assertIn(display, code)
        self.assertIn('include <local/code>', code)
        self.assertNotIn(marker, code)
        self.assertIn('deny ptrace (read, trace) peer=labwc-app//private-display-bwrap,', private)
        self.assertIn('deny ptrace (read, trace) peer=labwc-app//private-display-code-bwrap,', code)
        for rules in (private, code):
            self.assertIn('deny __INSTALLER_PATH_DIR_RUN_USER__/[0-9]*/wayland-[0-9]* rw,', rules)
        common = (policy / 'abstractions/managed-app-payload').read_text()
        self.assertIn('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-proxy-session mrix,', common)
        self.assertNotIn('deny __INSTALLER_PATH_DIR_TMP__/.X11-unix/', common)
        self.assertNotIn('mpv,retroarch,telegram-desktop,xkbcomp', private)

    def test_managed_desktop_integration_scope_and_installation(self):
        seed = Path(__file__).resolve().parents[1]
        policy = seed / 'hooks/target/etc/apparmor.d/desktop'
        shared = (policy / 'abstractions/managed-app-payload').read_text()
        wrappers = (policy / 'desktop-wrappers.tmpl').read_text()
        rules = (
            '/{,usr/}bin/{xdg-desktop-menu,xdg-icon-resource} rix,',
            '/{,usr/}bin/{chmod,cp,mktemp,rm,whoami} rix,',
            '/{,usr/}bin/{gtk-update-icon-cache,update-desktop-database} rix,',
            '/{,usr/}bin/{thunar,Thunar} rix,',
        )
        for rule in rules:
            self.assertEqual(shared.count(rule), 1)
            self.assertNotIn(rule, wrappers)
        marker = '#include <abstractions/managed-app-payload>'
        self.assertEqual(wrappers.count(marker), 2)
        for name in ('code-bwrap', 'private-display-code-bwrap', 'tor-bwrap'):
            child = wrappers.split('  profile ' + name + ' ', 1)[1].split('\n  }', 1)[0]
            self.assertNotIn(marker, child)
        # The same shared abstraction is staged before the target policy is
        # loaded. No separate local override or duplicate attachment is needed.
        security = (seed / 'scripts/late/security.sh').read_text()
        self.assertIn('hooks/target/etc/apparmor.d/desktop/abstractions/managed-app-payload',
                      security)
        self.assertIn('__INSTALLER_PATH_DIR_ETC__/apparmor.d/abstractions/managed-app-payload',
                      security)
        for suite in ('forky', 'trixie'):
            for role in ('base', 'medium', 'full'):
                with self.subTest(suite=suite, role=role):
                    source = (seed.parent / suite / 'classes/class-select/role/desktop' /
                              (role + '.cfg')).read_text()
                    packages = set(source.split())
                    self.assertLessEqual({'xdg-utils', 'desktop-file-utils',
                                          'gtk-update-icon-cache', 'thunar'}, packages)

    def test_managed_launcher_fits_named_transition_table(self):
        # The parent and its nested Bubblewrap profiles have independent
        # named-transition tables. Count distinct targets, not rule lines.
        parent = rendered_path_text(body('desktop/desktop-wrappers', 'labwc-app'))
        parent = parent.split('  profile app-bwrap ', 1)[0]
        names = set(re.findall(
            r'(?m)^  (?!#).*?(?:[pPcC][iIuU]?x\s+->|change_profile\s+->)\s*([^,]+),',
            parent))
        self.assertEqual(names, {
            'app-bwrap', 'labwc-app//code-bwrap', 'labwc-app//tor-bwrap',
            'labwc-app//private-display-bwrap', 'labwc-app//private-display-code-bwrap',
            'code', 'spotify',
        })
        self.assertLessEqual(len(names), 12)
        # Exact mandatory transitions preserve both confinement and the
        # existing secure-exec environment handling. Test the attachments
        # independently of the caller, including every supported alias.
        policy = Path(__file__).resolve().parents[1] / 'hooks/target/etc/apparmor.d/desktop'
        routes = (
            ('/usr/local/libexec/labwc-session-discover', 'rPx', 'desktop-wrappers.tmpl',
             'labwc-session-discover', '/usr/local/libexec/labwc-session-discover'),
            ('/usr/local/bin/chatgpt', 'rPx', 'desktop-wrappers.tmpl',
             'labwc-chatgpt', '/usr/local/bin/chatgpt'),
            ('/opt/Bitwarden/bitwarden', 'rpx', 'opt.Bitwarden.bitwarden',
             'bitwarden', '/opt/Bitwarden/bitwarden'),
            ('/opt/Filen/Filen', 'rpx', 'opt.Filen.Filen',
             'filen', '/{usr/bin/{filen,filen-desktop},opt/Filen/Filen}'),
            ('/usr/bin/{filen,filen-desktop}', 'rpx', 'opt.Filen.Filen',
             'filen', '/{usr/bin/{filen,filen-desktop},opt/Filen/Filen}'),
            ('/opt/Obsidian/obsidian', 'rpx', 'obsidian',
             'obsidian', '/{usr/bin/obsidian,opt/Obsidian/obsidian}'),
            ('/usr/bin/obsidian', 'rpx', 'obsidian',
             'obsidian', '/{usr/bin/obsidian,opt/Obsidian/obsidian}'),
            ('/opt/postman/app/Postman', 'rpx', 'opt.postman.app.Postman',
             'postman', '/opt/postman/app/{Postman,postman}'),
            ('/opt/sleek/sleek', 'rpx', 'sleek',
             'sleek', '/{usr/bin/sleek,opt/sleek/sleek}'),
            ('/usr/bin/sleek', 'rpx', 'sleek',
             'sleek', '/{usr/bin/sleek,opt/sleek/sleek}'),
            ('/opt/microsoft/msedge/microsoft-edge', 'rPx', 'desktop-wrappers.tmpl',
             'labwc-microsoft-edge-launcher',
             '/{usr/bin/microsoft-edge-stable,opt/microsoft/msedge/microsoft-edge}'),
            ('/usr/lib/mullvad-browser/start-mullvad-browser', 'rPx', 'desktop-wrappers.tmpl',
             'labwc-mullvad-browser-launcher',
             '/{usr/bin/mullvad-browser,usr/lib/mullvad-browser/{start-mullvad-browser,mullvadbrowser}}'),
            ('/usr/local/bin/labwc-qbittorrent', 'rPx', 'desktop-wrappers.tmpl',
             'labwc-qbittorrent', '/usr/local/bin/labwc-qbittorrent'),
        )
        rules = {line.strip() for line in parent.splitlines() if not line.lstrip().startswith('#')}
        for executable, mode, filename, label, attachment in routes:
            with self.subTest(executable=executable, label=label):
                self.assertIn(f'{executable} {mode},', rules)
                source = rendered_path_text((policy / filename).read_text(encoding='utf-8'))
                self.assertIn(f'profile {label} {attachment} flags=', source)
