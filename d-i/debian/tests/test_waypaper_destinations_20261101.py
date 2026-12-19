"""Unexecuted wallpaper regression/failure fixtures; no host IO or GUI imports.

Only selected AST function definitions are evaluated against an in-memory file
store. No managed entrypoint, import, image decoder or process is invoked.
The repository's test execution prohibition still applies to this file.
"""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import ast
import contextlib
import io
from pathlib import Path
import re
import stat
from types import SimpleNamespace
import unittest


TARGET = Path(__file__).resolve().parents[1] / 'hooks/target'


def functions(path, names, namespace):
    source = ast.parse(path.read_text(encoding='utf-8'))
    body = [ast.ImportFrom(module='__future__', names=[ast.alias(name='annotations')], level=0)]
    body.extend(node for node in source.body if isinstance(node, ast.FunctionDef) and node.name in names)
    if len(body) != len(names) + 1:
        raise AssertionError('fixture function contract changed')
    exec(compile(ast.fix_missing_locations(ast.Module(body=body, type_ignores=[])), str(path), 'exec'), namespace)
    return namespace


class WallpaperControllerContracts(unittest.TestCase):
    def test_state_identity_and_stream_deadlines_remain_explicit(self):
        controller = (TARGET/'usr/local/libexec/desktop/labwc-wallpaper-control').read_text()
        self.assertIn("component not in ('swaybg', 'swaylock')", controller)
        self.assertIn('os.O_NOFOLLOW', controller)
        self.assertIn('meta.st_nlink != 1', controller)
        self.assertIn('fcntl.LOCK_EX | fcntl.LOCK_NB', controller)
        adapter = (TARGET/'usr/local/libexec/desktop/labwc-waypaper.tmpl').read_text()
        self.assertIn('timeout=195', adapter)
        self.assertIn('except subprocess.TimeoutExpired', adapter)
        self.assertIn('outcome is unknown', adapter)
        self.assertNotIn('shell=True', adapter)
        self.assertIn("'Swaybg': 'swaybg', 'Swaylock': 'swaylock', 'GtkGreet': 'gtkgreet'", adapter)


class DesktopDecoderPolicyContracts(unittest.TestCase):
    def test_waypaper_loader_has_only_named_anonymous_stream_peer(self):
        policy = (TARGET/'etc/apparmor.d/desktop/desktop-wrappers.tmpl').read_text()
        profile = policy.split('profile waypaper /{', 1)[1].split('\nprofile ', 1)[0]
        parent, child = profile.split('  profile waypaper-bwrap flags=', 1)
        child = child.split('  profile ', 1)[0]
        self.assertIn('unix (send, receive) type=stream addr=none peer=(label=waypaper//waypaper-bwrap, addr=none),', parent)
        self.assertIn('unix (send, receive) type=stream addr=none peer=(label=waypaper, addr=none),', child)
        self.assertIn('signal (receive) set=(chld) peer=waypaper//waypaper-bwrap,', parent)
        self.assertIn('signal (send) set=(chld) peer=waypaper,', child)
        self.assertNotIn('  unix,', child)
        self.assertIn('__INSTALLER_PATH_DIR_ETC__/ssl/openssl.cnf.d/ r,', parent)
        self.assertIn('__INSTALLER_PATH_DIR_ETC__/ssl/openssl.cnf.d/*.cnf r,', parent)
        self.assertIn('glycin-image-rs,glycin-svg} rix,', child)

    def test_native_appearance_worker_and_gtk4_settings_are_mediated(self):
        policy = (TARGET/'etc/apparmor.d/desktop/labwc-appearance').read_text()
        parent = policy.split('profile labwc-desktop-appearance ', 1)[1].split('\nprofile ', 1)[0]
        editor = policy.split('profile labwc-appearance-native-editor ', 1)[1].split('\nprofile ', 1)[0]
        self.assertIn('unix (send, receive) type=stream addr=none peer=(label=labwc-appearance-native-editor, addr=none),', parent)
        self.assertIn('unix (send, receive) type=stream addr=none peer=(label=labwc-desktop-appearance, addr=none),', editor)
        self.assertIn('member={RequestName,ReleaseName,ListActivatableNames}', editor)
        self.assertIn('dbus (bind) bus=session name=org.labwc.DesktopAppearance,', editor)
        self.assertIn('deny network inet,', editor)
        gui = (TARGET/'etc/apparmor.d/desktop/abstractions/wrapper-gui').read_text()
        self.assertIn('__INSTALLER_PATH_DIR_ETC__/xdg/gtk-{3,4}.0/settings.ini r,', gui)


class NativeWaypaperBridgeFixtures(unittest.TestCase):
    def setUp(self):
        self.adapter = TARGET/'usr/local/libexec/desktop/labwc-waypaper.tmpl'
        self.calls = []
        self.response = (0, '')
        def command(args, *, timeout):
            self.calls.append((args, timeout))
            return self.response
        self.code = functions(self.adapter, {'native_current', 'native_apply', 'current', 'apply'}, {
            'native_command': command,
            'GREETER_ROOT': '/fixture/greetd',
            'DEFAULTS': {'GtkGreet': '/fixture/default.png'},
            'Path': Path, 're': re,
        })

    def test_release_selection_requires_exact_root_owned_regular_data(self):
        code = functions(self.adapter, {'require_native_release'}, {'stat': stat})
        payload = b'native\n'
        info = SimpleNamespace(st_uid=0, st_gid=0, st_nlink=1,
                               st_mode=stat.S_IFREG | 0o644, st_size=len(payload))
        tree = SimpleNamespace(open_read=lambda name, *, limit:
                               contextlib.nullcontext((io.BytesIO(payload), info)))
        self.assertIsNone(code['require_native_release'](tree))
        for payload, overrides in (
                (b'native', {}), (b'reference\n', {}), (b'unknown\n', {}), (b'native\n\n', {}),
                (b'native\n', {'st_uid': 1000}), (b'native\n', {'st_gid': 1000}),
                (b'native\n', {'st_nlink': 2}), (b'native\n', {'st_size': 3}),
                (b'native\n', {'st_mode': stat.S_IFREG | 0o666}),
                (b'native\n', {'st_mode': stat.S_IFLNK | 0o644})):
            with self.subTest(payload=payload, overrides=overrides):
                info = SimpleNamespace(**({'st_uid': 0, 'st_gid': 0, 'st_nlink': 1,
                    'st_mode': stat.S_IFREG | 0o644, 'st_size': len(payload)} | overrides))
                tree = SimpleNamespace(open_read=lambda name, *, limit:
                                       contextlib.nullcontext((io.BytesIO(payload), info)))
                with self.assertRaises(ValueError):
                    code['require_native_release'](tree)

    def test_native_selection_is_explicit_and_never_uses_reference(self):
        self.assertIn('check_native_release()', self.adapter.read_text())
        self.assertNotIn('GREETER_BACKEND', self.adapter.read_text())
        self.assertNotIn('from labwc_appearance', self.adapter.read_text())
        self.response = (2, '')
        self.assertEqual(self.code['current']('GtkGreet'), Path('/fixture/default.png'))
        self.assertEqual(self.calls, [(['--current'], 5)])
        valid = '/fixture/greetd/waypaper-wallpaper-' + 'a' * 64 + '.png'
        self.response = (0, valid + '\n')
        self.assertEqual(self.code['current']('GtkGreet'), Path(valid))
        for output in (valid, valid + '\nextra\n', '/fixture/other.png\n', valid + '\x00\n'):
            self.response = (0, output)
            with self.assertRaisesRegex(ValueError, 'Invalid native'):
                self.code['current']('GtkGreet')
        self.response = (1, '')
        with self.assertRaisesRegex(ValueError, 'Unable to read'):
            self.code['current']('GtkGreet')

    def test_apply_dispatches_once_and_distinguishes_failure_classes(self):
        path = '/fixture/Pictures/with space.png'
        for status, message in ((3, 'cancelled'), (1, 'rejected'),
                                (4, 'unknown'), (-9, 'unknown')):
            with self.subTest(status=status):
                self.calls.clear()
                self.response = (status, '')
                with self.assertRaisesRegex(ValueError, message):
                    self.code['apply']('GtkGreet', path)
                self.assertEqual(self.calls, [(['--apply', '--', path], 195)])
        self.calls.clear()
        self.response = (0, '')
        self.code['apply']('GtkGreet', path)
        self.assertEqual(self.calls, [(['--apply', '--', path], 195)])
        self.response = (0, 'unexpected')
        with self.assertRaisesRegex(ValueError, 'unknown'):
            self.code['apply']('GtkGreet', path)


if __name__ == '__main__':
    unittest.main()
