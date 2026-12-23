"""Native icon protocol and confined management-to-tuning routing fixtures.

No Wayland session, hardware write, live systemd operation or broker is started.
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

from payload_fixture import read_text as payload_read_text
from theme_fixture import render_theme_defaults, render_theme_bytes, theme_values
import ast
import json
import os
from pathlib import Path
import subprocess
import types
import unittest
from unittest import mock

import test_kanshi_fuzzel_followup_20260919 as native

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / 'hooks/target'
BIN = TARGET / 'usr/local/bin'
AA = TARGET / 'etc/apparmor.d'
CLIENT = FORKY / 'scripts/native/hardware/client_main.nim'
PROFILES = ('performance', 'high', 'balanced', 'silent')
TOP = ['Set Single Tuning Profile', 'Generate Hardware Tuning Report', 'Start Automatic Tuning',
       'Stop Automatic Tuning', 'Enable Autostart Tuning at Boot', 'Disable Autostart Tuning at Boot', 'Reset Hardware Tuning']
CANCEL = 'Cancel - leave power policy unchanged'
CONFIRM = 'Confirm: start custom tuning'
BOOT_CONFIRM = 'Confirm: enable custom tuning at boot'


class NativeTuningIconTests(unittest.TestCase):
    setUp = native.NativeShellProtocolTests.setUp
    pick = native.NativeShellProtocolTests.pick

    def test_every_tuning_action_profile_and_confirmation_has_exact_native_icon(self):
        icons = dict(zip(TOP, ('preferences-system', 'text-x-generic', 'media-playback-start',
                              'media-playback-stop', 'system-run', 'process-stop', 'edit-undo')))
        icons['Hardware Tuning'] = 'preferences-system'
        icons['Reset Profiles [All]'] = 'edit-undo'
        for vendor in ('Intel', 'Nvidia'):
            for profile, icon in zip(PROFILES, ('utilities-system-monitor', 'go-up', 'preferences-system-power-management', 'battery')):
                icons[f'Set {profile.title()} Profile [{vendor}]'] = icon
        icons.update({CANCEL: 'dialog-cancel', CONFIRM: 'dialog-warning', BOOT_CONFIRM: 'dialog-warning'})
        result, payload = self.pick(list(icons), root=False)
        self.assertEqual(result.returncode, 0, result.stderr)
        rows = payload.rstrip(b'\n').split(b'\n')
        self.assertEqual(len(rows), len(icons) + 1)
        for (label, icon), row in zip(icons.items(), rows):
            self.assertEqual(row, (label + '\0icon\x1f' + icon).encode())
        self.assertEqual(rows[-1], b'Back\0icon\x1fgo-previous')

    def test_each_tuning_label_roundtrips_to_unchanged_dispatch_value(self):
        labels = TOP + ['Reset Profiles [All]'] + [f'Set {p.title()} Profile [{v}]' for v in ('Intel', 'Nvidia') for p in PROFILES]
        for index, label in enumerate(labels):
            with self.subTest(label=label):
                result, _ = self.pick(labels, index=index)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.decode(), label + '\n')


class MenuBoundaryTests(unittest.TestCase):
    def test_main_refuses_protocol_control_labels_before_spawning_picker(self):
        menu = native.load(BIN / 'labwc-main-menu')
        for label in ('A\nB', 'A\0icon\x1finjected', 'A\rB', 'A\x1fB', 'A\u2028B', 'A\ud800B'):
            with self.subTest(label=repr(label)), mock.patch.object(menu.subprocess, 'run') as run:
                with self.assertRaises(ValueError):
                    menu.choose({label: ()}, 'Main Menu')
                run.assert_not_called()

    def test_main_uses_native_utf8_rows_and_preserves_theme_selection(self):
        menu = native.load(BIN / 'labwc-main-menu')
        with mock.patch.object(menu.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0, stdout='Computer Management\n')) as run:
            self.assertEqual(menu.choose({'Computer Management': ()}, 'Main Menu'), 'Computer Management')
        self.assertEqual(run.call_args.kwargs['input'], 'Computer Management\0icon\x1fcomputer\n')
        self.assertEqual(run.call_args.kwargs['encoding'], 'utf-8')
        self.assertEqual(run.call_args.kwargs['env']['LABWC_FUZZEL_MANAGED_ICONS'], '0')
        self.assertNotIn('--icon-theme', ' '.join(run.call_args.args[0]))
        for name in ('base.ini.tmpl', 'menu.ini.tmpl', 'fuzzel.ini.tmpl'):
            self.assertIn('icons-enabled=yes', render_theme_defaults(payload_read_text(TARGET / 'etc/skel-desktop/.config/fuzzel' / name)))
        self.assertIn('icon-theme=' + theme_values()['FUZZEL_MENU_ICON_THEME'], render_theme_defaults(payload_read_text(TARGET / 'etc/skel-desktop/.config/fuzzel/base.ini.tmpl')))

    def test_standalone_hardware_chooser_owns_metadata_contract_without_changing_explicit_backend(self):
        source = CLIENT.read_text()
        self.assertIn('putEnv("LABWC_FUZZEL_MANAGED_ICONS","1")', source)
        self.assertIn('putEnv("LABWC_FUZZEL_ROOT_MENU","0")', source)
        self.assertNotIn('putEnv("LABWC_MENU_BACKEND"', source)
        self.assertIn('dpRun(@[picker,"menu","--dmenu","--prompt",prompt]', source)

    def test_hardware_route_is_in_devices_and_desktop_with_fixed_argv(self):
        menu = native.load(BIN / 'labwc-computer-management')
        self.assertEqual(menu.MENUS['Devices & Desktop']['Hardware Tuning'], ('labwc-hardware-tuning', 'menu'))
        self.assertEqual(sum('Hardware Tuning' in entries for entries in menu.MENUS.values()), 1)
        with mock.patch.object(menu.subprocess, 'run', return_value=types.SimpleNamespace(returncode=0)) as run, \
                mock.patch.object(menu.Path, 'is_file', return_value=False):
            self.assertEqual(menu.run_action(menu.MENUS['Devices & Desktop']['Hardware Tuning']), 0)
        self.assertEqual(run.call_args.args[0], ('/usr/local/bin/labwc-hardware-tuning', 'menu'))
        self.assertNotIn('shell', run.call_args.kwargs)

    def test_hardware_unavailable_is_hidden_without_mutating_catalogue(self):
        for is_file, executable, available in ((False, True, False), (True, False, False), (True, True, True)):
            with self.subTest(is_file=is_file, executable=executable):
                menu = native.load(BIN / 'labwc-computer-management')
                responses = ['Devices & Desktop'] + (['Hardware Tuning'] if available else []) + ['Back', 'Exit']
                with mock.patch.object(menu, 'choose', side_effect=responses) as choose, \
                        mock.patch.object(menu.Path, 'is_file', return_value=is_file), \
                        mock.patch.object(menu.os, 'access', return_value=executable), \
                        mock.patch.object(menu, 'run_action', return_value=0) as action:
                    self.assertEqual(menu.run_menu(), 0)
                self.assertEqual('Hardware Tuning' in choose.call_args_list[1].args[0], available)
                self.assertIn('Hardware Tuning', menu.MENUS['Devices & Desktop'])
                if available:
                    action.assert_called_once_with(('labwc-hardware-tuning', 'menu'))
                    self.assertEqual(choose.call_args_list[2].args[1], 'Computer Management / Devices & Desktop')
                else:
                    action.assert_not_called()

    def test_optional_confined_transition_and_signal_endpoints_are_staged(self):
        bridge = AA / 'abstractions/hardware-tuning-management-parent'
        self.assertIn('/usr/local/bin/labwc-hardware-tuning rPx,', render_theme_defaults(payload_read_text(bridge)))
        self.assertNotIn('rPUx', render_theme_defaults(payload_read_text(bridge)))
        self.assertIn('signal (receive) set=(chld) peer=hardware-tuning-client,', render_theme_defaults(payload_read_text(bridge)))
        self.assertIn('signal (send) set=(chld) peer=labwc-computer-management,', render_theme_defaults(payload_read_text(AA / 'hardware-tuning')))
        wrappers = render_theme_defaults(payload_read_text(AA / 'desktop-wrappers'))
        self.assertIn('include if exists <abstractions/hardware-tuning-management-parent>', wrappers)
        installer = render_theme_defaults(payload_read_text(FORKY / 'scripts/common/hardware-tuning.sh'))
        self.assertIn('hardware_bridges="desktop-parent fuzzel-parent management-parent"', installer)
        self.assertLess(installer.index('if [ -z "$hardware_vendors" ]'), installer.index('for hardware_bridge'))


if __name__ == '__main__':
    unittest.main()
