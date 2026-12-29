#!/usr/bin/python3
"""Offline regression tests; no target services, mounts, or credentials required.

Run from any directory with Python 3.11+:
    python3 -B d-i/debian/tests/test_desktop_sandbox.py -v
These tests validate code and generated policy, not kernel AppArmor enforcement.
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
from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text
from theme_fixture import render_theme_defaults, render_theme_bytes, theme_values
from fuzzel_fixture import geometry_environment, wrapper_script
import ast
from contextlib import ExitStack
import io
import json
import os
from pathlib import Path
import re
import signal
import stat
import struct
import subprocess
import tarfile
import tempfile
import types
import unittest
from unittest import mock

from test_environment import skip_unless_filesystem_unix_socket

import warnings
import zipfile

ROOT = Path(__file__).resolve().parents[1]
DESKTOP = ROOT / 'hooks/target'
SHARED = ROOT / 'hooks/target'


def load_script(path: Path, name: str) -> types.ModuleType:
    module = types.ModuleType(name)
    module.__file__ = str(path)
    exec(compile(render_theme_bytes(payload_read_bytes(path)), str(path), 'exec'), module.__dict__)
    return module


def document(body: str, namespace: str = 'http://schemas.openxmlformats.org/wordprocessingml/2006/main') -> bytes:
    return (f'<w:document xmlns:w="{namespace}" xmlns:mc="http://schemas.openxmlformats.org/markup-compatibility/2006">'
            f'<w:body>{body}</w:body></w:document>').encode()


class LauncherSynchronizationTests(unittest.TestCase):
    def setUp(self):
        self.launcher = load_script(
            SHARED / 'usr/local/libexec/labwc-sync-application-launchers',
            'tested_labwc_sync_application_launchers',
        )
        self.temporary = tempfile.TemporaryDirectory(prefix='labwc-launcher-sync-')
        self.addCleanup(self.temporary.cleanup)
        self.desktop = Path(self.temporary.name) / 'code.desktop'
        self.desktop.write_text('[Desktop Entry]\nName=Code\nType=Application\n')

    def test_tor_actions_follow_target_gpu_availability_and_keep_anom(self):
        wrapper = load_script(
            SHARED / 'usr/local/libexec/labwc-wrap-desktop-files',
            'tested_labwc_wrap_desktop_files_tor',
        )
        source = payload_read_text(SHARED / 'usr/local/share/applications/tor-browser.desktop')
        self.assertNotIn('nvidia', source.lower())
        self.assertIn('[Desktop Action Normal]', source)
        for intel, nvidia in ((False, False), (True, False), (False, True), (True, True)):
            with self.subTest(intel=intel, nvidia=nvidia):
                gpu_actions = tuple(
                    action for action, ok in (
                        ('IntelAccelerated', intel),
                        ('NvidiaAccelerated', nvidia),
                    ) if ok
                )
                allowed = frozenset({'Launch', 'Normal', 'ANOM', 'PurePrivacy', *gpu_actions})
                rendered = wrapper.rewrite_desktop(
                    source,
                    name='tor-browser.desktop',
                    actions=gpu_actions,
                    allowed_actions=allowed,
                )
                parser = self.launcher.configparser.ConfigParser(interpolation=None)
                parser.optionxform = str
                parser.read_string(rendered)
                expected = ['ANOM', 'Launch', 'Normal']
                if intel:
                    expected.append('IntelAccelerated')
                if nvidia:
                    expected.append('NvidiaAccelerated')
                self.assertEqual(parser['Desktop Entry']['Actions'], ';'.join(expected) + ';')
                self.assertEqual(parser.has_section('Desktop Action NvidiaAccelerated'), nvidia)
                self.assertEqual(parser.has_section('Desktop Action IntelAccelerated'), intel)
                self.assertEqual(parser['Desktop Action Normal']['Exec'],
                                 '/usr/local/libexec/tor-browser-run --normal %u')
                self.assertEqual(parser['Desktop Action ANOM']['Exec'],
                                 '/usr/local/bin/labwc-app %k --action=ANOM --')
                action_name = parser['Desktop Action ANOM']['Name']
                self.assertEqual(action_name, 'ANOM (temporary state, Safest security)')
                menu_name = parser['Desktop Entry']['Name'] + ' — ' + action_name
                self.assertEqual(menu_name.count('Tor Browser'), 1)
                for action in ('IntelAccelerated', 'NvidiaAccelerated'):
                    if action in expected:
                        self.assertEqual(parser[f'Desktop Action {action}']['Exec'],
                                         f'/usr/local/bin/labwc-app %k --action={action} -- %u')

    def read_with_metadata(self, *, mode: int, uid: int, gid: int,
                           allow_root_group_write: bool) -> str:
        metadata = types.SimpleNamespace(
            st_mode=stat.S_IFREG | mode,
            st_uid=uid,
            st_gid=gid,
            st_size=payload_source_stat(self.desktop).st_size,
        )
        with mock.patch.object(self.launcher.os, 'fstat', return_value=metadata):
            return self.launcher.read_regular_text(
                str(self.desktop),
                {0},
                allow_root_group_write=allow_root_group_write,
            )

    def test_system_vendor_reader_accepts_root_group_writable_code_launcher(self):
        metadata = types.SimpleNamespace(
            st_mode=stat.S_IFREG | 0o775,
            st_uid=0,
            st_gid=0,
            st_size=payload_source_stat(self.desktop).st_size,
        )
        with mock.patch.object(self.launcher.os, 'fstat', return_value=metadata):
            content = self.launcher.read_system_desktop_text(str(self.desktop))
        self.assertIn('[Desktop Entry]', content)

    def test_default_reader_keeps_rejecting_group_writable_input(self):
        with self.assertRaisesRegex(RuntimeError, 'untrusted principal'):
            self.read_with_metadata(
                mode=0o775,
                uid=0,
                gid=0,
                allow_root_group_write=False,
            )

    def test_system_vendor_exception_remains_fail_closed(self):
        unsafe_metadata = (
            (0o777, 0, 0),
            (0o775, 0, 1000),
            (0o775, 1000, 0),
            (0o2775, 0, 0),
            (0o770, 0, 0),
        )
        for mode, uid, gid in unsafe_metadata:
            with self.subTest(mode=oct(mode), uid=uid, gid=gid):
                with self.assertRaises(RuntimeError):
                    self.read_with_metadata(
                        mode=mode,
                        uid=uid,
                        gid=gid,
                        allow_root_group_write=True,
                    )

    def test_system_vendor_reader_keeps_the_input_size_bound(self):
        metadata = types.SimpleNamespace(
            st_mode=stat.S_IFREG | 0o775,
            st_uid=0,
            st_gid=0,
            st_size=self.launcher.MAX_DESKTOP_FILE_BYTES + 1,
        )
        with mock.patch.object(self.launcher.os, 'fstat', return_value=metadata):
            with self.assertRaisesRegex(RuntimeError, 'exceeds'):
                self.launcher.read_system_desktop_text(str(self.desktop))


class FuzzelOutputSizingTests(unittest.TestCase):
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='labwc-fuzzel-output-')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.home = self.root / 'home'
        self.runtime = self.root / 'runtime'
        self.bin = self.root / 'bin'
        self.config = self.home / '.config/fuzzel'
        for directory in (self.home, self.runtime, self.bin, self.config):
            directory.mkdir(parents=True, exist_ok=True)
            directory.chmod(0o700)
        for name in ('base.ini', 'fuzzel.ini', 'menu.ini', 'computer-management.ini'):
            (self.config / name).write_text('[main]\nfont=Noto Sans,Noto Color Emoji,Font Awesome 6 Free,Symbols Nerd Font Mono\n' if name == 'base.ini' else '[main]\n')

        self.wrapper = wrapper_script(self.root, self.bin / 'fuzzel')

        fake = self.bin / 'fuzzel'
        fake.write_text(
            '#!/bin/sh\n'
            'printf "%s\\0" "$@" >"$FUZZEL_ARGUMENTS"\n'
        )
        fake.chmod(0o700)
        self.arguments_file = self.root / 'arguments'
        self.environment = {
            'HOME': str(self.home),
            'PATH': f'{self.bin}:/usr/bin:/bin',
            'XDG_CONFIG_HOME': str(self.home / '.config'),
            'XDG_RUNTIME_DIR': str(self.runtime),
            'FUZZEL_ARGUMENTS': str(self.arguments_file),
            **geometry_environment(),

        }

    def invoke(self, *arguments: str, output: str | None = None,
               extra_environment: dict[str, str] | None = None) -> tuple[subprocess.CompletedProcess[bytes], list[str]]:
        environment = dict(self.environment)
        if output is not None:
            environment['WAYBAR_OUTPUT_NAME'] = output
        if extra_environment:
            environment.update(extra_environment)
        self.arguments_file.unlink(missing_ok=True)
        result = subprocess.run(
            payload_installed_argv(['/usr/bin/python3', '-I', '-B', str(self.wrapper), *arguments]),
            input=b'',
            capture_output=True,
            env=environment,
            timeout=10,
        )
        captured = []
        if payload_source_exists(self.arguments_file):
            captured = [
                value.decode()
                for value in render_theme_bytes(payload_read_bytes(self.arguments_file)).split(b'\0')
                if value
            ]
        return result, captured

    def test_waybar_output_selects_geometry_with_one_config(self):
        internal, internal_args = self.invoke('launcher', output='eDP-1')
        self.assertEqual(internal.returncode, 0, internal.stderr.decode())
        self.assertIn('--output=eDP-1', internal_args)
        self.assertIn(f'--config={self.config}/fuzzel.ini', internal_args)
        self.assertIn('--width=' + self.environment['FUZZEL_LAUNCHER_INTERNAL_WIDTH'], internal_args)

        external, external_args = self.invoke('launcher', output='DP-1')
        self.assertEqual(external.returncode, 0, external.stderr.decode())
        self.assertIn('--output=DP-1', external_args)
        self.assertIn(f'--config={self.config}/fuzzel.ini', external_args)
        self.assertNotIn(f'--config={self.config}/fuzzel-internal.ini', external_args)

    def test_explicit_internal_output_ignores_retired_category_overrides(self):
        result, arguments = self.invoke(
            'menu',
            '--dmenu',
            '--output=eDP-1',
            extra_environment={
                'LABWC_FUZZEL_MENU_WIDTH_OVERRIDE': '40',
                'LABWC_FUZZEL_MENU_LINES_OVERRIDE': '20',
                'LABWC_FUZZEL_MENU_FONT_SIZE_OVERRIDE': '16',
            },
        )
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn(f'--config={self.config}/menu.ini', arguments)
        self.assertIn('--width=50', arguments)
        self.assertIn('--lines=14', arguments)
        self.assertIn(
            '--font=Noto Sans:size=12,Noto Color Emoji:size=12,'
            'Font Awesome 6 Free:size=12,Symbols Nerd Font Mono:size=12',
            arguments,
        )
        self.assertNotIn('--width=40', arguments)
        self.assertNotIn('--font=Noto Sans:size=16', arguments)

    def test_power_confirmation_has_fixed_compact_geometry(self):
        result, arguments = self.invoke('power-confirm', '--dmenu', '--index', output='eDP-1')
        self.assertEqual(result.returncode, 0, result.stderr.decode())
        self.assertIn('--width=60', arguments)
        self.assertIn('--lines=4', arguments)
        self.assertIn(f'--config={self.config}/menu.ini', arguments)
        failure, arguments = self.invoke('power-confirm', '--dmenu', '--width=200')
        self.assertEqual(failure.returncode, 2)
        self.assertFalse(arguments)

    def test_untrusted_waybar_output_is_rejected_before_fuzzel(self):
        result, arguments = self.invoke('launcher', output='eDP-1;touch')
        self.assertEqual(result.returncode, 2)
        self.assertFalse(arguments)
        self.assertIn(b'unsupported characters', result.stderr)

    def test_profiles_and_renderer_define_shared_dimensions(self):
        expected = {
            'FUZZEL_LAUNCHER_INTERNAL_WIDTH': '50',
            'FUZZEL_LAUNCHER_EXTERNAL_WIDTH': '60',
            'FUZZEL_LAUNCHER_DEFAULT_WIDTH': '50',
            'FUZZEL_MENU_INTERNAL_WIDTH': '50',
            'FUZZEL_MENU_EXTERNAL_WIDTH': '60',
            'FUZZEL_MENU_DEFAULT_WIDTH': '50',
            'FUZZEL_MENU_INTERNAL_LINES': '14',
            'FUZZEL_INTERNAL_FONT_SIZE': '12',
            'FUZZEL_INTERNAL_HORIZONTAL_PADDING': '10',
            'FUZZEL_INTERNAL_VERTICAL_PADDING': '8',
            'FUZZEL_INTERNAL_INNER_PADDING': '5',
            'FUZZEL_INTERNAL_LINE_HEIGHT': '20',
        }
        for profile in (ROOT / 'hosts/profiles').glob('*.env'):
            values = {}
            for line in render_theme_defaults(payload_read_text(profile)).splitlines():
                name, separator, value = line.partition('=')
                if separator and name in expected:
                    values[name] = value.strip('"')
            self.assertEqual(values, expected, profile.name)

        renderer = render_theme_defaults(payload_read_text(ROOT / 'scripts/desktop/components.sh'))
        self.assertIn('for fuzzel_config in base fuzzel menu computer-management', renderer)
        self.assertNotIn('fuzzel_suffix', renderer)
        validator = render_theme_defaults(payload_read_text(ROOT / 'scripts/desktop/detect.sh'))
        self.assertIn('desktop_validate_fuzzel_geometry', validator)
        self.assertIn('INTERNAL EXTERNAL DEFAULT', validator)



class CodexTests(unittest.TestCase):
    def setUp(self):
        self.codex = load_script(SHARED / 'data/codex/lib/codex', 'tested_codex')

    def test_app_server_reads_execution_credential_without_ambient_fallback(self):
        c = self.codex
        c.CODEX_APP_SERVER_MODE = True
        with tempfile.TemporaryDirectory(prefix='codex-credential-') as temporary:
            directory = Path(temporary)
            credential = directory / 'codex-mcp.env'
            credential.write_text('CODEX_MCP_API_KEY="fixture-$literal\\\\value"\n')
            credential.chmod(0o600)
            with mock.patch.dict(os.environ, {'CREDENTIALS_DIRECTORY': str(directory),
                    'CODEX_APP_SERVER_SECRET_ENV_NAMES': 'CODEX_MCP_API_KEY',
                    'CODEX_MCP_API_KEY': 'ambient-must-not-win'}, clear=True):
                self.assertEqual(c.codex_capture_app_server_environment(),
                                 {'CODEX_MCP_API_KEY': 'fixture-$literal\\value'})
                self.assertNotIn('CODEX_MCP_API_KEY', os.environ)
                self.assertNotIn('CREDENTIALS_DIRECTORY', os.environ)
            credential.write_text('# deliberately empty credential\n')
            with mock.patch.dict(os.environ, {'CREDENTIALS_DIRECTORY': str(directory),
                    'CODEX_APP_SERVER_SECRET_ENV_NAMES': 'CODEX_MCP_API_KEY',
                    'CODEX_MCP_API_KEY': 'ambient-must-not-win'}, clear=True):
                self.assertEqual(c.codex_capture_app_server_environment(), {})

    def test_app_server_rejects_unsafe_credential_before_exposing_values(self):
        c = self.codex
        c.CODEX_APP_SERVER_MODE = True
        with tempfile.TemporaryDirectory(prefix='codex-credential-') as temporary:
            directory = Path(temporary)
            credential = directory / 'codex-mcp.env'
            for text in ('LD_PRELOAD=/fixture/forbidden\n', 'CODEX_MCP_API_KEY=a\nCODEX_MCP_API_KEY=b\n',
                         'CODEX_MCP_API_KEY="unterminated\n', 'CODEX_MCP_API_KEY=' + 'x' * 65537 + '\n'):
                credential.write_text(text)
                credential.chmod(0o600)
                with mock.patch.dict(os.environ, {'CREDENTIALS_DIRECTORY': str(directory),
                        'CODEX_APP_SERVER_SECRET_ENV_NAMES': 'CODEX_MCP_API_KEY'}, clear=True), \
                        self.assertRaises(c.CodexError):
                    c.codex_capture_app_server_environment()
                self.assertEqual(c.CODEX_APP_SERVER_ENVIRONMENT, {})
            credential.unlink()
            target = directory / 'other'
            target.write_text('CODEX_MCP_API_KEY=fixture\n')
            target.chmod(0o600)
            credential.symlink_to(target)
            with mock.patch.dict(os.environ, {'CREDENTIALS_DIRECTORY': str(directory),
                    'CODEX_APP_SERVER_SECRET_ENV_NAMES': 'CODEX_MCP_API_KEY'}, clear=True), \
                    self.assertRaises(OSError):
                c.codex_capture_app_server_environment()

    def test_memories_git_metadata_is_not_a_wrapper_precondition(self):
        c = self.codex
        with tempfile.TemporaryDirectory() as tmp:
            root = Path(tmp) / 'usr'
            root.mkdir(mode=0o750)
            home = root / 'home'
            memories = home / 'memories'
            memories.mkdir(parents=True)
            home.chmod(0o2770)
            memories.chmod(0o2770)
            with mock.patch.object(c, 'CODEX_USER_ROOT', str(root)), \
                 mock.patch.object(c, 'CODEX_RUNTIME_HOME', str(home)), \
                 mock.patch.object(c, '_group_name', return_value='devops'):
                c.codex_prepare_memory_area()
                (memories / '.git').mkdir()
                c.codex_prepare_memory_area()
                memories.chmod(0o777)
                with self.assertRaises(c.CodexError):
                    c.codex_prepare_memory_area()

    def test_internal_function_references_resolve(self):
        tree = ast.parse(render_theme_defaults(payload_read_text(Path(self.codex.__file__))))
        defined = {n.name for n in tree.body if isinstance(n, (ast.FunctionDef, ast.ClassDef))}
        called = {n.func.id for n in ast.walk(tree) if isinstance(n, ast.Call)
                  and isinstance(n.func, ast.Name) and n.func.id.startswith('codex_')}
        self.assertFalse(called - defined)

    def test_appserver_requires_isolation(self):
        c = self.codex
        self.assertEqual(
            c.CODEX_APP_SERVER_ARGUMENTS,
            (
                'app-server',
                '--listen',
                'unix:///data/codex/sockets/app-server-backend.sock',
            ),
        )
        with self.assertRaises(c.CodexError):
            c.codex_parse_arguments(['--no-bwrap', *c.CODEX_APP_SERVER_ARGUMENTS])
        enabled, args = c.codex_parse_arguments(c.CODEX_APP_SERVER_ARGUMENTS)
        self.assertTrue(enabled)
        self.assertTrue(c.CODEX_APP_SERVER_MODE)
        self.assertEqual(args, list(c.CODEX_APP_SERVER_ARGUMENTS))

    def test_injected_secret_environment_names_rejected(self):
        c = self.codex
        for name in ['LD_PRELOAD', 'PYTHONPATH', 'PERL5OPT', 'PATH', 'HOME', 'BASH_ENV',
                     'CODEX_HOME', 'HTTPS_PROXY', 'ALL_PROXY', 'NPM_CONFIG_PROXY',
                     'lowercase', 'BAD-NAME', 'X' * 129]:
            with self.subTest(name=name):
                self.assertFalse(c._app_server_secret_environment_name_is_safe(name))
        self.assertTrue(c._app_server_secret_environment_name_is_safe('MCP_ACCESS_TOKEN'))

    def test_private_proc_must_be_unobstructed(self):
        c = self.codex
        base = ['bwrap', '--unshare-pid', '--proc', '/proc']
        c.validate_private_procfs(base)
        for suffix in [['--tmpfs', '/proc/sys'], ['--ro-bind', '/proc/cpuinfo', '/proc/cpuinfo'],
                       ['--proc', '/proc'], ['--unshare-pid']]:
            with self.subTest(suffix=suffix), self.assertRaises(c.CodexError):
                c.validate_private_procfs(base + suffix)
        with self.assertRaises(c.CodexError):
            c.validate_private_procfs(['--proc', '/proc'])

    def test_cwd_keeps_spaces_and_unicode(self):
        with mock.patch.dict(os.environ, HOME='/home/test'):
            for directory in ['/pool/build/test/a project', '/data/tmp/caf\u00e9', '/home/test/Workspace/a b']:
                self.assertEqual(self.codex.codex_select_sandbox_cwd(directory), directory)
            self.assertEqual(self.codex.codex_select_sandbox_cwd('/etc'), '/home/test/Workspace')

    def test_cwd_rejects_masked_control_state(self):
        with self.assertRaises(self.codex.CodexError):
            self.codex.codex_select_sandbox_cwd('/data/codex/runtime/control')

    def test_media_workspace_is_optional_pinned_and_rejects_indirection(self):
        c = self.codex
        with tempfile.TemporaryDirectory(prefix='codex-media-') as work, \
             mock.patch.object(c, 'CODEX_MEDIA_ROOT', work), \
             mock.patch.object(c, 'codex_media_volume_is_mounted', return_value=True), \
             mock.patch.dict(os.environ, {'USER': 'fixture', 'HOME': work}, clear=True):
            media = Path(work) / 'fixture/warehouse/extra'
            self.assertIsNone(c.codex_open_media_workspace())
            self.assertEqual(list(Path(work).iterdir()), [])
            media.mkdir(parents=True)
            path, fd = c.codex_open_media_workspace()
            try:
                self.assertEqual(path, str(media))
                original = media.stat()
                renamed = media.with_name('original')
                media.rename(renamed)
                media.mkdir()
                self.assertEqual(os.fstat(fd).st_ino, original.st_ino)
                self.assertNotEqual(os.fstat(fd).st_ino, media.stat().st_ino)
                nested = str(media / 'project with spaces/caf\u00e9')
                self.assertEqual(c.codex_select_sandbox_cwd(nested, media_workspace=(path, fd)), nested)
                self.assertEqual(c.codex_select_sandbox_cwd(str(media.parent / 'private')), work + '/Workspace')
            finally:
                os.close(fd)
            media.rmdir()
            media.symlink_to(renamed, target_is_directory=True)
            self.assertIsNone(c.codex_open_media_workspace())
            media.unlink()
            media.parent.rename(Path(work) / 'elsewhere')
            media.parent.symlink_to(Path(work) / 'elsewhere', target_is_directory=True)
            self.assertIsNone(c.codex_open_media_workspace())

    def test_media_workspace_skips_invalid_account_and_unwritable_tree(self):
        c = self.codex
        for user in ('', '.', '..', 'bad/name', 'bad\nname'):
            with mock.patch.dict(os.environ, {'USER': user}, clear=True):
                self.assertIsNone(c.codex_open_media_workspace())
        with tempfile.TemporaryDirectory(prefix='codex-media-') as work, \
             mock.patch.object(c, 'CODEX_MEDIA_ROOT', work), \
             mock.patch.object(c, 'codex_media_volume_is_mounted', return_value=True), \
             mock.patch.dict(os.environ, {'USER': 'fixture'}, clear=True):
            (Path(work) / 'fixture/warehouse/extra').mkdir(parents=True)
            with mock.patch.object(c.os, 'access', return_value=False):
                self.assertIsNone(c.codex_open_media_workspace())

    def test_media_probe_failure_cannot_prevent_codex_startup(self):
        c = self.codex
        for error in (PermissionError('fixture mount table unavailable'), c.CodexError('fixture identity unavailable')):
            with mock.patch.object(c, '_codex_open_media_workspace', side_effect=error):
                self.assertIsNone(c.codex_open_media_workspace())
        self.assertNotIn('--bind-fd', self.bwrap_arguments())

    def test_unmounted_media_directory_is_skipped_without_creating_or_binding_it(self):
        c = self.codex
        with tempfile.TemporaryDirectory(prefix='codex-media-') as work, \
             mock.patch.object(c, 'CODEX_MEDIA_ROOT', work), \
             mock.patch.object(c, 'codex_media_volume_is_mounted', return_value=False), \
             mock.patch.dict(os.environ, {'USER': 'fixture'}, clear=True):
            volume = Path(work) / 'fixture/warehouse'
            volume.mkdir(parents=True)
            self.assertIsNone(c.codex_open_media_workspace())
            self.assertFalse((volume / 'extra').exists())

    def test_media_probe_never_traverses_below_an_untriggered_automount(self):
        c = self.codex
        with tempfile.TemporaryDirectory(prefix='codex-media-') as work, \
             mock.patch.object(c, 'CODEX_MEDIA_ROOT', work), \
             mock.patch.dict(os.environ, {'USER': 'fixture'}, clear=True):
            volume = Path(work) / 'fixture/warehouse'
            volume.mkdir(parents=True)
            # Model an autofs directory pinned at warehouse. Other ancestors
            # have usable mount evidence. No child lookup may trigger autofs.
            with mock.patch.object(c, 'codex_media_volume_is_mounted',
                                   side_effect=lambda path, fd: path is None), \
                 mock.patch.object(c.os, 'open', wraps=os.open) as opened:
                self.assertIsNone(c.codex_open_media_workspace())
            paths = [call.args[0] for call in opened.call_args_list]
            self.assertIn('warehouse', paths)
            self.assertNotIn('extra', paths)
            for call in opened.call_args_list:
                self.assertTrue(call.args[1] & os.O_PATH)
                self.assertTrue(call.args[1] & os.O_NOFOLLOW)

    def test_media_mount_evidence_matches_exact_path_and_pinned_mount_id(self):
        c = self.codex
        path = '/run/media/fixture/warehouse'
        row = f'42 11 8:1 / {path} rw,nosuid,nodev - ext4 /dev/fixture rw\n'
        def read(name, *_):
            return 'mnt_id:\t42\n' if '/fdinfo/' in name else row
        with mock.patch.object(c, '_read_bounded_text', side_effect=read):
            self.assertTrue(c.codex_media_volume_is_mounted(path, 7))
            self.assertFalse(c.codex_media_volume_is_mounted(path + '-other', 7))
            self.assertTrue(c.codex_media_volume_is_mounted(None, 7))
        automount = f'42 11 0:99 / {path} rw - autofs systemd-1 rw\n'
        for expected in (path, None):
            with mock.patch.object(c, '_read_bounded_text', side_effect=['mnt_id:\t42\n', automount]):
                self.assertFalse(c.codex_media_volume_is_mounted(expected, 7))
        for fdinfo in ('mnt_id:\t41\n', '', 'mnt_id:\tbad\n'):
            with mock.patch.object(c, '_read_bounded_text', side_effect=[fdinfo, row]):
                self.assertFalse(c.codex_media_volume_is_mounted(path, 7))

    def bwrap_arguments(self, service=False, installation_id_fd=123, login=False, media_workspace=None):
        c = self.codex
        c.CODEX_CONTROL_DIR = '/control'
        c.CODEX_SANDBOX_PATH = '/usr/bin:/bin'
        c.CODEX_APP_SERVER_MODE = service
        c.CODEX_LOGIN_MODE = login
        def bind(source, destination):
            c.BWRAP_ARGS.extend(['--ro-bind', source, destination])
        with ExitStack() as stack:
            stack.enter_context(mock.patch.dict(os.environ, HOME='/home/test'))
            stack.enter_context(mock.patch.object(c, 'codex_select_sandbox_cwd', return_value='/pool/build/test/a project'))
            stack.enter_context(mock.patch.object(c, '_read_bounded_text', return_value='codex-test'))
            stack.enter_context(mock.patch.object(c, 'codex_append_tmpfs_if_present'))
            stack.enter_context(mock.patch.object(c, 'codex_append_accelerator_device_binds'))
            stack.enter_context(mock.patch.object(c, 'codex_append_home_bind_if_present'))
            stack.enter_context(mock.patch.object(c, 'codex_append_ro_bind_if_present', side_effect=bind))
            stack.enter_context(mock.patch.object(c, 'codex_append_ro_bind_to_existing_path', side_effect=bind))
            stack.enter_context(mock.patch.object(c, 'codex_append_required_ro_bind_to_existing_path', side_effect=lambda _, s, d: bind(s, d)))
            stack.enter_context(mock.patch.object(c, 'codex_require_private_runtime_file'))
            stack.enter_context(mock.patch.object(c, 'codex_prepare_installation_id_target',
                                                  return_value='/data/codex/usr/home/installation_id'))
            return c.codex_build_bwrap_args(1000, 1000, installation_id_fd, media_workspace=media_workspace)

    def test_media_mount_uses_pinned_fd_after_private_run_without_exposing_siblings(self):
        media = '/run/media/test/warehouse/extra'
        args = self.bwrap_arguments(media_workspace=(media, 71))
        binding = args.index('--bind-fd')
        self.assertEqual(args[binding:binding + 3], ['--bind-fd', '71', media])
        self.assertGreater(binding, args.index('/run'))
        self.assertEqual(args.count('--bind-fd'), 1)
        for option in ('--bind', '--ro-bind'):
            sources = [args[index + 1] for index, value in enumerate(args) if value == option]
            self.assertNotIn('/run/media', sources)
            self.assertNotIn('/run/media/test', sources)
            self.assertNotIn('/run/media/test/warehouse', sources)

    def test_mount_plan_writable_roots_and_readonly_release(self):
        args = self.bwrap_arguments()
        binds = [args[i+1:i+3] for i, value in enumerate(args) if value == '--bind']
        for path in ['/pool', '/data/codex', '/data/downloads', '/data/tmp', '/tmp',
                     '/data/codex/usr/home', '/home/test/Workspace']:
            self.assertIn([path, path], binds)
        readonly = [args[i+1:i+3] for i, value in enumerate(args) if value == '--ro-bind']
        for path in ['/data/codex/lib', '/data/codex/share']:
            self.assertIn([path, path], readonly)
        self.assertNotIn(['/data/codex/usr/etc', '/data/codex/usr/etc'], readonly)
        self.assertIn(['--cap-drop', 'ALL'], [args[i:i+2] for i in range(len(args)-1)])
        self.assertEqual(args.count('/proc'), 1)
        self.assertFalse(any('/usr/bin/uname' == x for x in args))

    def test_service_protects_auth_and_uses_disposable_id_after_writable_home(self):
        args = self.bwrap_arguments(service=True)
        self.assertEqual(args.count('--bind-data'), 1)
        self.assertNotIn('--ro-bind-data', args)
        self.assertIn(['--perms', '0644', '--bind-data', '123', '/data/codex/usr/home/installation_id'],
                      [args[i:i+5] for i in range(len(args)-4)])
        binds = [args[i+1:i+3] for i, value in enumerate(args) if value == '--bind']
        self.assertIn(['/data/codex/usr/home', '/data/codex/usr/home'], binds)
        self.assertIn(['--tmpfs', '/data/codex/credentials'],
                      [args[i:i+2] for i in range(len(args)-1)])
        auth = '/data/codex/usr/home/auth.json'
        readonly = [args[i+1:i+3] for i, value in enumerate(args) if value == '--ro-bind']
        self.assertIn([auth, auth], readonly)
        self.assertGreater(args.index(auth), args.index('/data/codex/usr/home'))
        self.assertGreater(args.index('/data/codex/usr/home/installation_id'),
                           args.index('/data/codex/usr/home'))
        self.assertNotIn([auth, auth], binds)
        self.assertNotIn('/data/codex/credentials/auth.json', args)

    def test_native_identity_fallback_has_no_spoof_mount(self):
        args = self.bwrap_arguments(installation_id_fd=None)
        self.assertNotIn('--bind-data', args)
        self.assertNotIn('--ro-bind-data', args)
        self.assertNotIn('/data/codex/usr/home/installation_id', args)
        self.assertIn('/data/codex/usr/home/auth.json', args)

    def test_explicit_login_keeps_uuid_mount_and_allows_auth_writes(self):
        args = self.bwrap_arguments(login=True)
        self.assertIn('/data/codex/usr/home/installation_id', args)
        self.assertNotIn('/data/codex/usr/home/auth.json', args)
        self.assertNotIn('--unshare-net', args)
        self.assertIn('--unshare-pid', args)

    def test_generated_launcher_compiles_and_accepts_empty_bounding_set(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, status = Path(tmp) / 'launcher', Path(tmp) / 'status'
            self.codex.codex_render_payload_launcher(str(path), process_status_path=str(status))
            status.write_text(''.join(f'{name}:\t00000000\n' for name in ['CapInh','CapPrm','CapEff','CapBnd','CapAmb']) + 'NoNewPrivs:\t1\n')
            payload = load_script(path, 'payload')
            payload.validate_outer_capabilities()
            self.assertEqual(stat.S_IMODE(payload_source_stat(path).st_mode), 0o600)

    def test_generated_launcher_rejects_active_caps_and_missing_nnp(self):
        with tempfile.TemporaryDirectory() as tmp:
            path, status = Path(tmp) / 'launcher', Path(tmp) / 'status'
            self.codex.codex_render_payload_launcher(str(path), process_status_path=str(status))
            payload = load_script(path, 'payload')
            for caps, nnp in [(1,1),(0,0)]:
                status.write_text(f'CapInh: 0\nCapPrm: 0\nCapEff: {caps:x}\nCapBnd: 0\nCapAmb: 0\nNoNewPrivs: {nnp}\n')
                with mock.patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit):
                    payload.validate_outer_capabilities()

    def test_nested_probe_command_compiles_and_marker_is_private(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'launcher'
            self.codex.codex_render_payload_launcher(str(path))
            payload = load_script(path, 'payload')
            seen = []
            def run(command, **kwargs):
                marker = Path(command[-1])
                self.assertTrue(payload_source_is_file(marker))
                self.assertEqual(stat.S_IMODE(payload_source_stat(marker).st_mode), 0o600)
                compile(command[command.index('-c')+1], '<nested-probe>', 'exec')
                self.assertEqual(command.count('--unshare-pid'),1)
                self.assertEqual(command.count('--proc'),1)
                seen.append(marker)
                return subprocess.CompletedProcess(command, 0, stderr=b'')
            with mock.patch.object(payload.subprocess, 'run', side_effect=run):
                payload.nested_bubblewrap_probe()
            self.assertEqual(len(seen),1)
            self.assertFalse(payload_source_exists(seen[0]))

    def test_nested_probe_failure_is_fatal(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'launcher'
            self.codex.codex_render_payload_launcher(str(path))
            payload = load_script(path, 'payload')
            result = subprocess.CompletedProcess([], 1, stderr=b'namespace denied')
            with mock.patch.object(payload.subprocess, 'run', return_value=result), mock.patch('sys.stderr', new=io.StringIO()), self.assertRaises(SystemExit):
                payload.nested_bubblewrap_probe()

    def test_pid_information_validation(self):
        c = self.codex
        self.assertEqual(c.codex_parse_sandbox_pid(b'{"child-pid": 4321}'), 4321)
        for pid in [True, 0, 1, -1, 2**32, '2', None]:
            with self.subTest(pid=pid), self.assertRaises(c.CodexError):
                c.codex_parse_sandbox_pid(json.dumps({'child-pid':pid}))

    def test_oversized_valid_json_is_not_accepted(self):
        c = self.codex
        payload = b'{"child-pid": 4321,"padding":"' + b'x' * c.MAX_BWRAP_INFO_BYTES + b'"}'
        chunks = [payload[i:i+4096] for i in range(0,len(payload),4096)]
        process = mock.Mock()
        process.poll.return_value = None
        with mock.patch.object(c.os,'set_blocking'), mock.patch.object(c.os,'read',side_effect=chunks), mock.patch.object(c.select,'select',return_value=([7],[],[])), self.assertRaises(c.CodexError):
            c._read_json_fd(7,process)

    def test_signal_uses_pinned_pidfd(self):
        c = self.codex
        c.CODEX_SANDBOX_PIDFD = 42
        with mock.patch.object(c.signal,'pidfd_send_signal') as send, mock.patch.object(c.os,'kill',side_effect=AssertionError('numeric PID signal')):
            c._signal_sandbox(signal.SIGTERM)
        send.assert_called_once_with(42,signal.SIGTERM)


class DocumentImportTests(unittest.TestCase):
    def setUp(self):
        self.importer = load_script(DESKTOP / 'usr/local/libexec/labwc-focuswriter-import', 'tested_importer')

    def test_simple_transitional_docx(self):
        self.assertEqual(self.importer.extract_text(document('<w:p><w:r><w:t>Hello</w:t></w:r></w:p>')), 'Hello\n')

    def test_strict_docx_and_arbitrary_namespace_prefix(self):
        data = document('<w:p><w:r><w:t>Modern Word</w:t></w:r></w:p>', 'http://purl.oclc.org/ooxml/wordprocessingml/main')
        data = data.replace(b'w:', b'word:').replace(b'xmlns:w=',b'xmlns:word=')
        self.assertEqual(self.importer.extract_text(data),'Modern Word\n')

    def test_content_controls_hyperlinks_and_tables(self):
        data = document('<w:sdt><w:sdtContent><w:p><w:hyperlink><w:r><w:t>Linked</w:t></w:r></w:hyperlink></w:p></w:sdtContent></w:sdt>'
                        '<w:tbl><w:tr><w:tc><w:p><w:r><w:t>Cell</w:t></w:r></w:p></w:tc></w:tr></w:tbl>')
        text = self.importer.extract_text(data)
        self.assertIn('Linked',text)
        self.assertIn('Cell',text)

    def test_tracked_deletions_are_not_imported(self):
        data = document('<w:p><w:del><w:r><w:t>deleted</w:t></w:r></w:del><w:ins><w:r><w:t>kept</w:t></w:r></w:ins></w:p>')
        self.assertEqual(self.importer.extract_text(data),'kept\n')

    def test_alternate_content_not_duplicated(self):
        data = document('<mc:AlternateContent><mc:Choice><w:p><w:r><w:t>choice</w:t></w:r></w:p></mc:Choice>'
                        '<mc:Fallback><w:p><w:r><w:t>fallback</w:t></w:r></w:p></mc:Fallback></mc:AlternateContent>')
        self.assertEqual(self.importer.extract_text(data),'choice\n')

    def test_tabs_and_linebreaks(self):
        data = document('<w:p><w:r><w:t>first</w:t><w:tab/><w:t>second</w:t><w:br/><w:t>third</w:t></w:r></w:p>')
        self.assertEqual(self.importer.extract_text(data),'first\tsecond\nthird\n')

    def test_empty_document_rejected(self):
        with self.assertRaises(self.importer.ImportFailure):
            self.importer.extract_text(document('<w:p/>'))

    def test_embedded_alternate_chunk_rejected(self):
        with self.assertRaises(self.importer.ImportFailure):
            self.importer.extract_text(document('<w:altChunk/>'))

    def test_dtd_entities_rejected_in_utf8_and_utf16(self):
        data = '<!DOCTYPE w:document [<!ENTITY evil SYSTEM "file:///etc/passwd">]>' + document('<w:p><w:r><w:t>&evil;</w:t></w:r></w:p>').decode()
        for encoding in ['utf-8','utf-16']:
            with self.subTest(encoding=encoding), self.assertRaises(self.importer.ImportFailure):
                self.importer.extract_text(data.encode(encoding))

    def test_deep_structure_rejected(self):
        with self.assertRaises(self.importer.ImportFailure):
            self.importer.extract_text(document('<w:sdt>' * 260 + '<w:t>x</w:t>' + '</w:sdt>' * 260))

    def test_malformed_xml_rejected(self):
        with self.assertRaises(self.importer.ImportFailure):
            self.importer.extract_text(b'<not-xml')

    def test_xml_size_limit(self):
        with mock.patch.object(self.importer, 'MAX_XML', 100), self.assertRaises(self.importer.ImportFailure):
            self.importer.extract_text(document('<w:p><w:r><w:t>long</w:t></w:r></w:p>'))

    def make_archive(self, path, duplicate=False):
        with warnings.catch_warnings():
            warnings.simplefilter('ignore',UserWarning)
            with zipfile.ZipFile(path,'w',zipfile.ZIP_DEFLATED) as archive:
                for _ in range(2 if duplicate else 1):
                    archive.writestr('word/document.xml',document('<w:p><w:r><w:t>Draft</w:t></w:r></w:p>'))
                archive.writestr('../../never-extracted','not executable')

    def test_archive_only_reads_document_never_extracts_members(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'a.docx'
            self.make_archive(path)
            before = render_theme_bytes(payload_read_bytes(path))
            with mock.patch.object(zipfile.ZipFile,'extractall',side_effect=AssertionError('must not extract')):
                self.assertEqual(self.importer.read_docx(path),'Draft\n')
            self.assertEqual(render_theme_bytes(payload_read_bytes(path)),before)
            self.assertEqual(sorted(p.name for p in Path(tmp).iterdir()),['a.docx'])

    def test_duplicate_document_member_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'a.docx'
            self.make_archive(path,True)
            with self.assertRaises(self.importer.ImportFailure):
                self.importer.read_docx(path)

    def test_central_directory_bounded_before_zipfile(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'a.docx'
            self.make_archive(path)
            data = bytearray(render_theme_bytes(payload_read_bytes(path)))
            eocd = data.rfind(b'PK\x05\x06')
            struct.pack_into('<HH',data,eocd+8,10001,10001)
            path.write_bytes(data)
            with mock.patch.object(zipfile,'ZipFile',side_effect=AssertionError('must reject before allocation')), self.assertRaises(self.importer.ImportFailure):
                self.importer.read_docx(path)

    def test_truncated_archive_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'a.docx'
            path.write_bytes(b'PK\x03\x04')
            with self.assertRaises(self.importer.ImportFailure):
                self.importer.read_docx(path)

    def test_fifo_is_rejected_without_blocking(self):
        with tempfile.TemporaryDirectory() as tmp:
            path = Path(tmp) / 'a.docx'
            os.mkfifo(path)
            with self.assertRaises(self.importer.ImportFailure):
                self.importer.read_docx(path)

    def test_new_private_draft_preserves_source(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp)
            source = home / 'a.docx'
            source.write_bytes(b'original')
            first = self.importer.create_draft(source,'text\n',home)
            second = self.importer.create_draft(source,'text\n',home)
            self.assertNotEqual(first,second)
            self.assertEqual(render_theme_bytes(payload_read_bytes(source)),b'original')
            self.assertEqual(stat.S_IMODE(payload_source_stat(first.parent).st_mode),0o700)
            self.assertEqual(stat.S_IMODE(payload_source_stat(first).st_mode),0o600)
            self.assertIn('TEXT-ONLY COPY',render_theme_defaults(payload_read_text(first.parent/'IMPORT-NOTICE.txt')))

    def test_symlinked_document_output_directory_rejected(self):
        with tempfile.TemporaryDirectory() as tmp:
            home = Path(tmp) / 'home'
            home.mkdir()
            elsewhere = Path(tmp) / 'elsewhere'
            elsewhere.mkdir()
            (home/'Documents').symlink_to(elsewhere)
            with self.assertRaises(self.importer.ImportFailure):
                self.importer.create_draft(home/'source.docx','draft',home)


class SessionAndIntegrationTests(unittest.TestCase):
    def setUp(self):
        self.helper = load_script(DESKTOP / 'usr/local/libexec/labwc-session-check','tested_session')
        self.codex_ready = load_script(
            DESKTOP / 'usr/local/libexec/codex-app-server-wait-ready',
            'tested_codex_app_server_wait_ready',
        )

    def test_arbitrary_commands_are_not_accepted(self):
        for args in [[],['sh','-c','true'],['session-ready','extra']]:
            self.assertEqual(self.helper.main(args),2)

    def test_missing_wayland_environment_is_not_ready(self):
        with mock.patch.dict(os.environ,{},clear=True):
            self.assertEqual(self.helper.main(['session-ready']),1)

    @skip_unless_filesystem_unix_socket
    def test_ready_socket_checks_target_with_bounded_timeout(self):
        import socket
        with tempfile.TemporaryDirectory() as tmp, socket.socket(socket.AF_UNIX) as sock:
            sock.bind(str(Path(tmp)/'wayland-1'))
            result = subprocess.CompletedProcess([],0)
            with mock.patch.dict(os.environ,XDG_RUNTIME_DIR=f'/run/user/{os.getuid()}',WAYLAND_DISPLAY='wayland-1'), \
                 mock.patch.object(self.helper, 'Path', return_value=Path(tmp)), \
                 mock.patch.object(self.helper.subprocess,'run',return_value=result) as run:
                self.assertEqual(self.helper.main(['session-ready']),0)
            self.assertEqual(run.call_args.args[0][-1],'labwc-session.target')
            self.assertEqual(run.call_args.kwargs['timeout'],3)

    def test_session_target_probe_distinguishes_inactive_and_failed(self):
        for status, expected in ((0, 0), (3, 1), (1, 255), (4, 255), (-15, 255)):
            with self.subTest(status=status), \
                    mock.patch.object(self.helper.subprocess, 'run',
                                      return_value=subprocess.CompletedProcess([], status)), \
                    mock.patch('sys.stderr', new=io.StringIO()):
                self.assertEqual(self.helper.session_target_ready(), expected)
        for error in (OSError('transport unavailable'), subprocess.TimeoutExpired([], 3)):
            with self.subTest(error=type(error).__name__), \
                    mock.patch.object(self.helper.subprocess, 'run', side_effect=error), \
                    mock.patch('sys.stderr', new=io.StringIO()):
                self.assertEqual(self.helper.session_target_ready(), 255)

    def test_calendar_credentials_require_active_managed_wallet(self):
        unit = payload_read_text(DESKTOP / 'etc/skel-desktop/.config/systemd/user/labwc-calendar-credentials.service')
        self.assertIn('BindsTo=labwc-kwallet-portal.service\n', unit)
        self.assertIn('After=labwc-session.target labwc-kwallet-portal.service\n', unit)
        self.assertIn('ConditionEnvironment=XDG_SESSION_TYPE=wayland\n', unit)
        self.assertIn('ConditionPathExists=%h/.config/calix/fruux-account.json\n', unit)
        self.assertNotIn('ConditionPathExists=%h/.config/calix/fruux-bootstrap.json\n', unit)
        self.assertIn('RemainAfterExit=yes\n', unit)
        self.assertIn('PartOf=labwc-session.target\n', unit)
        self.assertIn('Restart=no\n', unit)

    def test_reload_rejects_unsafe_pids(self):
        for pid in ['0','1','-1','2147483648','abc','12;id','\u0661\u0662']:
            with self.subTest(pid=pid), mock.patch.object(os,'pidfd_open',side_effect=AssertionError('must not open')):
                self.assertEqual(self.helper.main(['reload-waybar',pid]),1)

    def test_codex_unit_leaves_nnp_to_bubblewrap(self):
        data = render_theme_defaults(payload_read_text(DESKTOP/'etc/skel-desktop/.config/systemd/user/codex-app-server.service'))
        self.assertIn('NoNewPrivileges=no\n',data)
        for line in data.splitlines():
            if line and not line.startswith('#'):
                self.assertFalse(line.startswith(('BindReadOnlyPaths=','RestrictNamespaces=',
                                                  'ProtectProc=','ProcSubset=','CapabilityBoundingSet=',
                                                  'RestrictSUIDSGID=','SystemCallFilter=')))
        active = '\n'.join(
            line for line in data.splitlines()
            if line.strip() and not line.lstrip().startswith(('#', ';'))
        )
        self.assertNotIn('auth.json', active)
        self.assertIn('LoadCredential=codex-mcp.env:/data/codex/credentials/mcp.env\n',data)
        self.assertNotIn('EnvironmentFile=-%d/',data)

    def test_codex_app_server_is_socket_owned_and_survives_proxy_idle(self):
        unit_dir = DESKTOP / 'etc/skel-desktop/.config/systemd/user'
        backend = render_theme_defaults(payload_read_text(unit_dir / 'codex-app-server.service'))
        proxy = render_theme_defaults(payload_read_text(unit_dir / 'codex-app-server-proxy.service'))
        socket_unit = render_theme_defaults(payload_read_text(unit_dir / 'codex-app-server.socket'))

        self.assertIn('StopWhenUnneeded=no\n', backend)
        self.assertIn('PartOf=codex-app-server.socket\n', backend)
        self.assertIn('PartOf=codex-app-server.socket\n', proxy)
        self.assertNotIn('ExecStartPre=/usr/bin/test -r /etc/codex/app-server.env', backend)
        self.assertIn(
            'ExecStart=/usr/local/libexec/rsyslog-app-run codex-app-server -- '
            '/data/codex/lib/codex app-server --listen '
            'unix:///data/codex/sockets/app-server-backend.sock\n',
            backend,
        )
        self.assertIn('ExecStartPost=/usr/local/libexec/rsyslog-app-run codex-app-server -- /usr/local/libexec/codex-app-server-wait-ready\n', backend)
        self.assertIn('SuccessExitStatus=143 SIGTERM\n', backend)
        self.assertNotIn('/data/codex/share/bin/codex app-server', backend)
        self.assertNotIn('WantedBy=', backend)

        self.assertIn('ListenStream=/data/codex/sockets/app-server-control.sock\n', socket_unit)
        self.assertIn('Accept=no\n', socket_unit)
        self.assertIn('SocketMode=0600\n', socket_unit)
        self.assertIn('Service=codex-app-server-proxy.service\n', socket_unit)
        self.assertIn('WantedBy=sockets.target\n', socket_unit)

        self.assertIn(
            'Requires=codex-app-server.socket codex-app-server.service\n',
            proxy,
        )
        self.assertIn(
            'ExecStart=/usr/lib/systemd/systemd-socket-proxyd '
            '--exit-idle-time=10min '
            '/data/codex/sockets/app-server-backend.sock\n',
            proxy,
        )
        self.assertNotIn('WantedBy=', proxy)

        process_exec_starts = [
            line
            for unit in (backend, proxy, socket_unit)
            for line in unit.splitlines()
            if line.startswith('ExecStart=')
        ]
        payload_starts = [
            line for line in process_exec_starts
            if ' app-server --listen ' in line
        ]
        self.assertEqual(len(payload_starts), 1)
        self.assertIn('/data/codex/lib/codex app-server', payload_starts[0])

    @skip_unless_filesystem_unix_socket
    def test_codex_backend_ready_helper_accepts_only_private_owned_socket(self):
        import socket
        with tempfile.TemporaryDirectory() as tmp:
            endpoint = Path(tmp) / 'backend.sock'
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(str(endpoint))
                listener.listen(1)
                endpoint.chmod(0o600)
                with mock.patch.object(self.codex_ready, 'BACKEND_SOCKET', str(endpoint)):
                    self.assertEqual(self.codex_ready.main([]), 0)

                endpoint.chmod(0o660)
                with mock.patch.object(self.codex_ready, 'BACKEND_SOCKET', str(endpoint)), \
                        mock.patch('sys.stderr', new=io.StringIO()):
                    self.assertEqual(self.codex_ready.main([]), 1)

            endpoint.unlink()
            endpoint.write_text('not a socket')
            with mock.patch.object(self.codex_ready, 'BACKEND_SOCKET', str(endpoint)), \
                    mock.patch('sys.stderr', new=io.StringIO()):
                self.assertEqual(self.codex_ready.main([]), 1)
        with mock.patch('sys.stderr', new=io.StringIO()):
            self.assertEqual(self.codex_ready.main(['unexpected']), 1)

    def test_codex_policy_has_no_systemd_auth_credential_access(self):
        apparmor = render_theme_defaults(payload_read_text(DESKTOP/'etc/apparmor.d/desktop-wrappers'))
        self.assertNotIn('codex-auth.json', apparmor)

    def test_codex_tmpfiles_does_not_create_prelogin_auth(self):
        data = render_theme_defaults(payload_read_text(DESKTOP/'etc/tmpfiles.d/80-codex-storage.conf.tmpl'))
        self.assertNotIn('__INSTALLER_DEVOPS_CODEX_HOME__/auth.json', data)
        self.assertNotIn('__INSTALLER_DEVOPS_CODEX_ROOT__/credentials/auth.json', data)
        self.assertIn('__INSTALLER_DEVOPS_CODEX_ROOT__/credentials/mcp.env', data)

    def test_zathura_selection_uses_regular_clipboard(self):
        data = render_theme_defaults(payload_read_text(DESKTOP/'etc/skel-desktop/.config/zathura/zathurarc'))
        self.assertIn('set selection-clipboard clipboard',data)
        self.assertIn('set recolor false',data)
        self.assertNotIn('window-icon-document',data)

    def test_docx_default_remains_focuswriter(self):
        data = render_theme_defaults(payload_read_text(DESKTOP/'etc/skel-desktop/.config/mimeapps.list'))
        matches = [line for line in data.splitlines() if line.startswith('application/vnd.openxmlformats-officedocument.wordprocessingml.document=')]
        self.assertEqual(len(matches),2)
        self.assertTrue(all('=focuswriter.desktop;' in line for line in matches))

    def test_new_desktop_assets_are_explicitly_staged(self):
        staging = render_theme_defaults(payload_read_text(ROOT/'scripts/desktop/components.sh'))
        for path in ['.config/zathura/zathurarc','usr/local/libexec/labwc-focuswriter-import',
                     'usr/local/libexec/labwc-session-check',
                     'usr/local/libexec/codex-app-server-wait-ready',
                     '.config/systemd/user/codex-app-server-proxy.service',
                     '.config/systemd/user/codex-app-server.socket',
                     'usr/local/share/applications/labwc-focuswriter-import.desktop']:
            self.assertIn(path,staging)
        native = payload_read_text(ROOT/'scripts/common/modules/target-publication.sh')
        whisper = payload_read_text(ROOT/'scripts/late/whisper.sh')
        self.assertIn('native_output="$DIR_USR_LOCAL_LIBEXEC/whisper-record-timed"', native)
        self.assertIn('installer_compile_native_helper whisper-record-timed', whisper)

    def test_new_policies_are_staged_and_required(self):
        staging = render_theme_defaults(payload_read_text(ROOT/'scripts/late/security.sh'))
        modes = render_theme_defaults(payload_read_text(SHARED/'etc/apparmor/modes.conf.tmpl'))
        for name in ['document-applications','desktop-utilities','labwc-session']:
            self.assertIn(name,staging)
            self.assertIn(name,modes)
            self.assertTrue(payload_source_is_file(SHARED/'etc/apparmor.d'/name))
        for name in ['devops-toolchain-data','user-documents','document-runtime',
                     'session-client']:
            self.assertIn('abstractions/'+name,staging)

    def test_shared_tmp_directory_created_for_fresh_install(self):
        path = next(SHARED.rglob('80-codex-storage.conf.tmpl'))
        self.assertIn('d /data/tmp 3770 root devops -',render_theme_defaults(payload_read_text(path)))


class InstalledFailureRegressionTests(unittest.TestCase):
    def test_desktop_skeleton_namespace_and_config_layout(self):
        skeleton = DESKTOP / 'etc/skel-desktop'
        legacy = DESKTOP / 'etc' / 'skel' / 'primary'

        self.assertTrue(skeleton.is_dir())
        self.assertFalse(payload_source_exists(legacy))
        self.assertFalse(payload_source_exists(skeleton / 'btop'))
        self.assertFalse(payload_source_exists(skeleton / 'fzf'))
        self.assertTrue(payload_source_is_file(skeleton / '.config/btop/btop.conf'))
        self.assertTrue(payload_source_is_file(skeleton / '.config/fzf/default-opts'))
        self.assertTrue(
            payload_source_is_file(skeleton / '.config/systemd/user/codex-app-server.service')
        )

        account = render_theme_defaults(payload_read_text(ROOT / 'scripts/late/account.sh'))
        staging = render_theme_defaults(payload_read_text(ROOT / 'scripts/desktop/components.sh'))
        firstboot = render_theme_defaults(payload_read_text(ROOT / 'scripts/firstboot/04-validation.sh'))
        self.assertIn('install -d -m 0700 /target/etc/skel-desktop', account)
        for source in (account, staging):
            self.assertIn('installer_publish_primary_defaults desktop "$ACCOUNT_USERNAME" "$ACCOUNT_HOME"', source)
            self.assertNotRegex(source, r'src="/etc/skel-desktop/')
        for relative_path in (
            '.config/btop/btop.conf',
            '.config/fzf/default-opts',
        ):
            staged_path = f'etc/skel-desktop/{relative_path}'
            installed_path = f'/etc/skel-desktop/{relative_path}'
            account_path = f'"$account_home/{relative_path}"'
            self.assertIn(staged_path, staging)
            self.assertIn(installed_path, staging)
            self.assertIn(installed_path, firstboot)
        self.assertIn('desktop-skeleton-metadata', firstboot)

        repository = ROOT.parents[1]
        obsolete = 'skel/' + 'primary'
        ignored_parts = {'.git', '__pycache__', 'todo', 'validation'}
        offenders = []
        for path in sorted(repository.rglob('*')):
            relative = path.relative_to(repository)
            if any(part in ignored_parts for part in relative.parts):
                continue
            if path.is_symlink() or not payload_source_is_file(path):
                continue
            data = payload_read_bytes(path)
            if b'\0' in data:
                continue
            try:
                text = data.decode('utf-8')
            except UnicodeDecodeError:
                continue
            for line_number, line in enumerate(text.splitlines(), 1):
                if obsolete in line:
                    offenders.append(f'{relative}:{line_number}')
        self.assertEqual(offenders, [])

    def test_auth_log_signals_only_explicit_failures(self):
        policy = render_theme_defaults(payload_read_text(DESKTOP / 'etc/rsyslog.d/20-auth.conf'))
        start = policy.index('  if (\n    $msg contains')
        end = policy.index('  ) then {', start)
        patterns = [
            line.split('"', 2)[1]
            for line in policy[start:end].splitlines()
            if '$msg contains "' in line
        ]
        self.assertGreaterEqual(len(patterns), 8)
        routine_messages = (
            'pam_unix(sudo:session): session opened for user root(uid=0)',
            'pam_unix(sudo:session): session closed for user root',
            'mcramer : TTY=pts/0 ; PWD=/home/mcramer ; USER=root ; COMMAND=/usr/bin/id',
            'Accepted publickey for mcramer from 192.0.2.10 port 4242 ssh2',
        )
        failed_messages = (
            'pam_unix(sudo:auth): authentication failure; logname=mcramer',
            'Failed password for invalid user example from 192.0.2.10 port 4242 ssh2',
            'mcramer is not in the sudoers file; user NOT in sudoers',
        )
        for message in routine_messages:
            self.assertFalse(any(pattern in message for pattern in patterns), message)
        for message in failed_messages:
            self.assertTrue(any(pattern in message for pattern in patterns), message)
        self.assertLess(policy.index('name="auth_log"'), start)
        notifier = render_theme_defaults(payload_read_text(DESKTOP / 'usr/local/libexec/labwc-health-notify'))
        self.assertIn('"Failed authentication detected"', notifier)
        self.assertNotIn('"Authentication activity detected"', notifier)

    @unittest.skipUnless(payload_source_is_file(Path('/usr/sbin/rsyslogd')), 'rsyslogd is unavailable')
    def test_auth_rainerscript_parses(self):
        source = render_theme_defaults(payload_read_text(DESKTOP / 'etc/rsyslog.d/20-auth.conf'))
        sanitized = '\n'.join(
            line for line in source.splitlines()
            if not line.lstrip().startswith(('fileOwner=', 'fileGroup=', 'dirOwner=', 'dirGroup='))
        ) + '\n'
        with tempfile.TemporaryDirectory(prefix='auth-rsyslog-') as tmp:
            tmp_path = Path(tmp)
            fragment = tmp_path / '20-auth.conf'
            fragment.write_text(sanitized)
            config = tmp_path / 'rsyslog.conf'
            config.write_text(
                'module(load="imuxsock")\n'
                f'include(file="{fragment}" mode="required")\n'
            )
            result = subprocess.run(
                payload_installed_argv(['/usr/sbin/rsyslogd', '-N1', '-f', str(config)]),
                capture_output=True,
                text=True,
                timeout=10,
            )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_failed_desktop_service_contracts_are_repaired(self):
        plans = render_theme_defaults(payload_read_text(DESKTOP / 'etc/skel-desktop/.config/systemd/user/labwc-calendar-native.service'))
        self.assertNotIn('\nEnvironmentFile=', plans)
        self.assertIn('ExecStart=/usr/local/libexec/labwc-calendar-native-coordinator --service\n', plans)
        self.assertNotIn('LoadCredential=', plans)
        self.assertNotIn('EnvironmentFile=%d/', plans)
        # Root-owned live policy must retain UID 0 inside this user service.
        # User-manager mount/UTS hardening implicitly creates PrivateUsers=self.
        settings = {line.split('=', 1)[0] for line in plans.splitlines()
                    if '=' in line and not line.lstrip().startswith('#')}
        self.assertFalse(settings & {
            'PrivateUsers', 'PrivateTmp', 'PrivateDevices', 'ProtectSystem',
            'ProtectHome', 'ReadOnlyPaths', 'ReadWritePaths', 'ProtectClock',
            'ProtectControlGroups', 'ProtectHostname', 'ProtectKernelLogs',
            'ProtectKernelModules', 'ProtectKernelTunables', 'ProtectProc', 'ProcSubset',
        })
        for restriction in ('NoNewPrivileges=yes', 'RestrictNamespaces=yes',
                            'MemoryDenyWriteExecute=yes', 'UMask=0077'):
            self.assertIn(restriction + '\n', plans)

        staging = render_theme_defaults(payload_read_text(ROOT / 'scripts/desktop/components.sh'))
        self.assertIn('installer_compile_native_helper microphone-privacy', staging)
        self.assertIn('desktop_normalize_system_perl_module_parents', staging)
        whisper_staging = payload_read_text(ROOT / 'scripts/late/whisper.sh')
        self.assertIn('installer_compile_native_helper whisper-record-toggle', whisper_staging)
        self.assertNotIn('whisper_stage_mode_perl_modules', whisper_staging)
        self.assertIn('software_normalize_system_perl_module_parents',
                      render_theme_defaults(payload_read_text(ROOT / 'scripts/late/software.sh')))

        apparmor = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/desktop-wrappers'))
        self.assertNotIn('/usr/local/lib/perl5/site_perl/whisper/** r,', apparmor)
        for executable in ('flock', 'head', 'mktemp', 'mv', 'find', 'timeout'):
            self.assertIn(executable, apparmor)

    def test_removed_cpu_accounting_directive_is_not_staged(self):
        staged_systemd = DESKTOP / 'etc/systemd'
        offenders = []
        for path in staged_systemd.rglob('*'):
            if not payload_source_is_file(path):
                continue
            for line_number, line in enumerate(render_theme_defaults(payload_read_text(path)).splitlines(), 1):
                if re.match(r'^[ \t]*CPUAccounting[ \t]*=', line):
                    offenders.append(f'{path.relative_to(DESKTOP)}:{line_number}')
        self.assertEqual(offenders, [])

        user_slice = render_theme_defaults(payload_read_text(staged_systemd / 'system/user-1000.slice.d/50-resource-accounting.conf'))
        self.assertIn('MemoryAccounting=yes\n', user_slice)
        self.assertIn('TasksAccounting=yes\n', user_slice)
        self.assertIn('IOAccounting=yes\n', user_slice)

        sanitizer = render_theme_defaults(payload_read_text(ROOT / 'scripts/late/storage-maintenance.sh'))
        self.assertIn("sed '/^[[:space:]]*CPUAccounting[[:space:]]*=/d'", sanitizer)
        self.assertIn('CPUAccounting directive:', sanitizer)
        self.assertIn('target_systemd_unit_path xfs_healer_start.service system', sanitizer)
        self.assertIn('20-refresh-unit-cache.conf 0644 || return 1', sanitizer)
        ordering = payload_read_text(staged_systemd / 'system/xfs_healer_start.service.d/20-refresh-unit-cache.conf')
        self.assertIn('ExecStartPre=/usr/bin/timeout --signal=TERM --kill-after=2s 15s /usr/bin/systemctl --no-ask-password daemon-reload', ordering)
        self.assertNotIn('ExecStart=', ordering)

        self.assertIn('xfs_healer@.service', sanitizer)
        self.assertIn('xfs_healer_start.service', sanitizer)
        self.assertIn('system-xfs_healer.slice', sanitizer)

    def test_wallpaper_and_xwayland_boot_contracts_are_explicit(self):
        expected = '/' + theme_values()['LABWC_WALLPAPER_DESKTOP_SWAYBG'].removeprefix('hooks/target/')
        self.assertFalse((DESKTOP / 'usr/share/backgrounds/desktop/wallpapers.tar.gz').exists())
        profiles = sorted((ROOT / 'hosts/profiles').glob('*.env'))
        self.assertEqual(len(profiles), 10)
        for profile in profiles:
            self.assertIn('LABWC_WALLPAPERS_URL=', profile.read_text(), profile.name)
        for profile in (ROOT / 'hosts/profiles').glob('*.env'):
            profile_text = render_theme_defaults(payload_read_text(profile))
            if 'LABWC_WALLPAPER_PATH=' in profile_text:
                self.assertIn(f'LABWC_WALLPAPER_PATH="{expected}"', profile_text, profile.name)
        fallback = DESKTOP / expected.lstrip('/')
        self.assertTrue(payload_source_is_file(fallback))
        fallback_bytes = render_theme_bytes(payload_read_bytes(fallback))
        self.assertGreaterEqual(len(fallback_bytes), 24)
        self.assertEqual(fallback.suffix, '.jpg')
        self.assertEqual(fallback_bytes[:3], b'\xff\xd8\xff')
        self.assertEqual(fallback_bytes[-2:], b'\xff\xd9')
        helper = render_theme_defaults(payload_read_text(DESKTOP / 'usr/local/libexec/labwc-swaybg'))
        self.assertIn(f'LABWC_WALLPAPER_PATH:-{expected}', helper)
        self.assertIn('exec /usr/local/libexec/labwc-wallpaper-supervisor', helper)
        controller = render_theme_defaults(payload_read_text(DESKTOP / 'usr/local/libexec/labwc-wallpaper-control'))
        self.assertIn('candidate.resolve(strict=True)', controller)
        self.assertIn('candidate.relative_to(ROOT)', controller)
        self.assertIn('os.O_NOFOLLOW', controller)
        self.assertIn(f'wallpaper = {expected}',
                      render_theme_defaults(payload_read_text(DESKTOP / 'etc/skel-desktop/.config/waypaper/config.ini')))

        staging = render_theme_defaults(payload_read_text(ROOT / 'scripts/desktop/components.sh'))
        self.assertEqual(staging.count('  desktop_normalize_background_directories\n'), 1)
        self.assertIn('chown root:root -- "$background_directory_host"', staging)
        self.assertIn('chmod 0755 -- "$background_directory_host"', staging)
        for directory in (
            '/usr/share/backgrounds',
            '/usr/share/backgrounds/desktop',
            '/usr/share/backgrounds/login',
        ):
            self.assertIn(directory, staging)

        tmpfiles = render_theme_defaults(payload_read_text(DESKTOP / 'etc/tmpfiles.d/tmp.conf'))
        self.assertIn('d /tmp/.X11-unix 1777 root root -', tmpfiles)
        compositor = render_theme_defaults(payload_read_text(DESKTOP / 'etc/skel-desktop/.config/systemd/user/labwc-compositor.service'))
        self.assertNotIn('Environment=WLR_XWAYLAND=', compositor)
        self.assertIn('UnsetEnvironment=DISPLAY XAUTHORITY WLR_XWAYLAND ', compositor)
        self.assertIn('InaccessiblePaths=-/opt/xwayland', compositor)
        packages = render_theme_defaults(payload_read_text(ROOT / 'classes/class-select/role/desktop.cfg')).split()
        self.assertNotIn('xwayland', packages)
        xwayland = render_theme_defaults(payload_read_text(ROOT / 'scripts/desktop/xwayland.sh'))
        self.assertIn('purge xwayland', xwayland)
        self.assertIn('public /usr/bin/Xwayland must not exist', xwayland)
        for minor in ('12.8', '12.9'):
            wrapper = render_theme_defaults(payload_read_text(
                ROOT / f'usr/local/bin/common/cuda-{minor}-nvcc'))
            self.assertIn('arch=compute_61,code=sm_61', wrapper)
            self.assertIn(f'/usr/local/cuda-{minor}/bin/nvcc', wrapper)
            self.assertIn('CMAKE_CUDA_ARCHITECTURES=61', wrapper)
            self.assertIn('TORCH_CUDA_ARCH_LIST=6.1', wrapper)
            self.assertIn('-u LD_LIBRARY_PATH', wrapper)
            self.assertIn('architecture flags are fixed to sm_61', wrapper)
        profiles = render_theme_defaults(payload_read_text(DESKTOP / 'usr/local/lib/python3/dist-packages/labwc_managed_app/profiles.py'))
        sandbox = render_theme_defaults(payload_read_text(DESKTOP / 'usr/local/lib/python3/dist-packages/labwc_managed_app/sandbox.py'))
        self.assertIn('WAYLAND_COMPAT_APPS = ("discord", "zoom")', profiles)
        self.assertIn('WAYLAND_COMPAT_RUNTIME_ROOT = "/opt/xwayland"', profiles)
        self.assertIn('if private_xwayland_binary is not None and app_name not in WAYLAND_COMPAT_APPS:', sandbox)
        self.assertIn('private Xwayland is not permitted for {app_name}', sandbox)
        firstboot = render_theme_defaults(payload_read_text(ROOT / 'scripts/firstboot/04-validation.sh'))
        self.assertIn('desktop-x11-socket-directory-metadata', firstboot)
        self.assertIn('desktop-public-xwayland-binary', firstboot)
        self.assertIn('desktop-public-xwayland-package-absent', firstboot)
        self.assertIn('desktop-wallpaper-config', firstboot)
        firstboot_unit = render_theme_defaults(payload_read_text(DESKTOP / 'etc/systemd/system/firstboot.service'))
        # Additional AppArmor dependencies must not make this unrelated
        # lifecycle assertion depend on the serialization order of unit names.
        properties = dict(line.split('=', 1) for line in firstboot_unit.splitlines()
                          if line.startswith(('Requires=', 'Wants=', 'After=')))
        self.assertLessEqual({'apparmor.service', 'local-fs.target',
                              'systemd-tmpfiles-setup.service'}, set(properties['Requires'].split()))
        self.assertLessEqual({'network-online.target', 'apparmor-modes.service'},
                             set(properties['Wants'].split()))
        self.assertLessEqual({'apparmor.service', 'local-fs.target', 'systemd-tmpfiles-setup.service',
                              'systemd-journald.socket', 'journal-sealing.service',
                              'network-online.target', 'apparmor-modes.service'},
                             set(properties['After'].split()))
        self.assertIn('WantedBy=multi-user.target', firstboot_unit)
        self.assertNotIn('Before=sysinit.target', firstboot_unit)

    def test_background_directory_normalizer_repairs_modes_and_rejects_symlinks(self):
        normalizer = r"""
set -eu
INSTALLER_TARGET_DIR=$1
target_assets=$2
components=$3
installer_fatal() {
  printf 'fatal: %s\n' "$*" >&2
  return 1
}
target_normalize_systemd_config_parent_modes() { :; }
desktop_log() { :; }
chown() { :; }
. "$target_assets"
. "$components"
desktop_normalize_background_directories
"""
        target_assets = ROOT / 'scripts/late/target-assets.sh'
        components = ROOT / 'scripts/desktop/components.sh'

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            directories = (
                target / 'usr/share/backgrounds',
                target / 'usr/share/backgrounds/desktop',
                target / 'usr/share/backgrounds/login',
            )
            for directory in directories:
                directory.mkdir(parents=True, exist_ok=True)
                directory.chmod(0o700)
            subprocess.run(
                payload_installed_argv(['/bin/sh', '-c', normalizer, 'background-mode-test',
                 str(target), str(target_assets), str(components)]),
                check=True,
                capture_output=True,
                timeout=5,
            )
            self.assertEqual(
                [stat.S_IMODE(payload_source_stat(directory).st_mode) for directory in directories],
                [0o755, 0o755, 0o755],
            )

        with tempfile.TemporaryDirectory() as tmp:
            target = Path(tmp)
            share = target / 'usr/share'
            alternate = target / 'alternate-backgrounds'
            share.mkdir(parents=True)
            alternate.mkdir()
            (share / 'backgrounds').symlink_to(alternate)
            completed = subprocess.run(
                payload_installed_argv(['/bin/sh', '-c', normalizer, 'background-symlink-test',
                 str(target), str(target_assets), str(components)]),
                check=False,
                capture_output=True,
                timeout=5,
            )
            self.assertNotEqual(completed.returncode, 0)
            self.assertIn(b'managed background directory is unsafe', completed.stderr)

    def test_pool_and_apparmor_cache_contracts_are_consistent(self):
        codex = render_theme_defaults(payload_read_text(DESKTOP / 'data/codex/lib/codex'))
        environment = render_theme_defaults(payload_read_text(DESKTOP / 'usr/local/lib/python3/dist-packages/labwc_managed_app/environment.py'))
        self.assertIn('CODEX_DEVOPS_GROUP, 0o3775, True', codex)
        self.assertIn('CHATGPT_POOL_ROOT_MODE = 0o3775', environment)
        self.assertIn('desktop-pool-root-metadata',
                      render_theme_defaults(payload_read_text(ROOT / 'scripts/firstboot/04-validation.sh')))

        cache = render_theme_defaults(payload_read_text(DESKTOP / 'etc/tmpfiles.d/50-var-cache.conf.tmpl'))
        self.assertIn('__INSTALLER_DIR_VAR_CACHE__/apparmor 0755 root root -', cache)
        dropin = DESKTOP / 'etc/systemd/system/apparmor.service.d/20-cache.conf'
        self.assertTrue(payload_source_is_file(dropin))
        self.assertIn('ExecStartPre=/usr/bin/install -d -o root -g root -m 0700 /var/lib/apparmor/cache',
                      render_theme_defaults(payload_read_text(dropin)))
        self.assertIn('20-cache.conf', render_theme_defaults(payload_read_text(ROOT / 'scripts/late/security.sh')))
        parser = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor/parser.conf'))
        self.assertIn('cache-loc=/var/lib/apparmor/cache', parser)
        self.assertNotIn('cache-loc=/var/cache/apparmor', parser)
        for unit in ('apparmor-modes.service', 'labwc-apparmor-policy@.service'):
            service = render_theme_defaults(payload_read_text(DESKTOP / 'etc/systemd/system' / unit))
            self.assertTrue(any('/var/lib/apparmor/cache' in line.split() or
                                line == 'ReadWritePaths=/var/lib/apparmor/cache'
                                for line in service.splitlines() if line.startswith('ReadWritePaths=')), unit)

    def test_named_apparmor_runtime_gaps_are_covered(self):
        def profile_block(source, name):
            marker = f'profile {name} '
            start = source.index(marker)
            end = source.find('\nprofile ', start + len(marker))
            return source[start:] if end < 0 else source[start:end]

        def direct_device_link_grants(source):
            grants = []
            for raw_line in source.splitlines():
                line = raw_line.strip()
                if '/dev/char/' not in line or line.startswith(('#', 'deny ')):
                    continue
                if line.startswith(('link ', 'owner link ')):
                    grants.append(line)
                    continue
                fields = line.rstrip(',').split()
                if len(fields) >= 2 and 'l' in fields[-1]:
                    grants.append(line)
            return grants

        policy = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/labwc-session'))
        compositor = profile_block(policy, 'labwc-compositor')
        for rule in (
            '/usr/local/share/** r,',
            '/usr/bin/systemd-run rix,',
            'owner /run/user/[0-9]*/systemd/private rw,',
            'owner /proc/[0-9]*/uid_map r,',
            'owner /tmp/.X[0-9]*-lock rwk,',
            'owner /run/user/[0-9]*/labwc-greeter.*/** rwkl,',
            'owner @{HOME}/.local/share/applications/*.desktop r,',
            'include if exists <local/desktop-graphics>',
            'deny /dev/char/*:* l,',
            'deny /var/cache/fontconfig/ w,',
        ):
            self.assertIn(rule, compositor)
        self.assertEqual(direct_device_link_grants(compositor), [])

        waybar = profile_block(policy, 'waybar')
        for rule in (
            '/usr/bin/bwrap rPx -> session-glycin-bwrap,',
            '/proc/[0-9]*/net/dev r,',
            'owner /proc/[0-9]*/task/[0-9]*/comm rw,',
            '/dev/rfkill r,',
            'owner @{HOME}/.local/share/gvfs-metadata/{root,root-*.log} r,',
            'owner @{HOME}/.local/share/tutanota-desktop/ r,',
            'owner @{HOME}/Desktop/ r,',
            'signal (send) set=(kill) peer=session-glycin-bwrap,',
        ):
            self.assertIn(rule, waybar)
        self.assertNotIn('owner /proc/[0-9]*/net/dev r,', waybar)

        controls = profile_block(policy, 'session-controls')
        for rule in (
            'deny network inet,',
            'deny network inet6,',
            'owner @{HOME}/.cache/{nwg-look,qt6ct,wayscriber}/ rw,',
            'owner @{HOME}/.cache/glycin/ rw,',
            'owner @{HOME}/.cache/glycin/** rwkl,',
            'owner /run/user/[0-9]*/wayscriber/** rwkl,',
            'owner /run/user/[0-9]*/labwc-swaylock.lock a,',
            'signal (send) set=(kill) peer=session-glycin-bwrap,',
        ):
            self.assertIn(rule, controls)
        glycin = profile_block(policy, 'session-glycin-bwrap')
        for rule in (
            '/dev/rfkill r,',
            '/usr/libexec/glycin-loaders/2+/{glycin-image-rs,glycin-svg} rix,',
            '/usr/{,local/}share/icons/ r,',
            '/usr/{,local/}share/icons/** r,',
            '/usr/share/backgrounds/** r,',
            'owner @{HOME}/.config/swaylock/config r,',
            'owner @{HOME}/.cache/glycin/** rwkl,',
            'owner /run/user/[0-9]*/labwc-swaylock.lock a,',
        ):
            self.assertIn(rule, glycin)
        explicit_link_rules = [line.strip() for line in policy.splitlines() if ' link ' in line]
        for rule in (
            'owner link "@{HOME}/.config/crystal-dock/labwc/appearance.conf.*" -> "@{HOME}/.config/crystal-dock/labwc/#[0-9]*",',
            'owner link "@{HOME}/.config/crystal-dock/labwc/panel_[0-9]*.conf.*" -> "@{HOME}/.config/crystal-dock/labwc/#[0-9]*",',
            'owner link "@{HOME}/.config/kwalletrc.*" -> "@{HOME}/.config/#[0-9]*",',
            'owner link "@{HOME}/.local/share/kwalletd/*.{kwl,json}.*" -> "@{HOME}/.local/share/kwalletd/#[0-9]*",',
        ):
            self.assertIn(rule, explicit_link_rules)
        self.assertTrue(all(' subset ' not in rule for rule in explicit_link_rules))
        self.assertIn('@{PROC}/sys/kernel/core_pattern r,', policy)
        self.assertIn('@{PROC}/[0-9]*/mountinfo r,', policy)

        wrappers = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/desktop-wrappers'))
        autostart = profile_block(wrappers, 'labwc-autostart')
        self.assertIn('#include <abstractions/wrapper-python>', autostart)
        self.assertNotIn('/usr/bin/{sleep,find,rm,timeout} rix,', autostart)
        self.assertIn('owner /run/user/[0-9]*/systemd/ r,', autostart)

        calendar = profile_block(wrappers, 'labwc-app')
        self.assertIn('/opt/calix/calix rpx,', calendar)
        self.assertIn('/usr/local/bin/com.github.dahenson.agenda rpx,', calendar)
        agenda = profile_block(payload_read_text(DESKTOP / 'etc/apparmor.d/calendars'), 'agenda')
        self.assertIn('owner @{PROC}/@{pid}/cmdline r,', agenda)
        self.assertIn('/usr/lib/x86_64-linux-gnu/ld-linux-x86-64.so.2 rix,', agenda)

        output_watch = profile_block(wrappers, 'labwc-output-watch')
        for rule in (
            'network netlink raw,',
            '/usr/bin/{systemctl,timeout,udevadm,wlopm,wlr-randr} rix,',
            '/usr/bin/wayland-info rix,',
            '/etc/udev/udev.conf r,',
            '/etc/udev/udev.conf.d/** r,',
            '/dev/dri/ r,',
            '/dev/dri/card[0-9]* rw,',
            '/dev/shm/wlroots-* r,',
            '@{sys}/devices/pci*/**/{device,subsystem_device,subsystem_vendor,uevent,vendor} r,',
        ):
            self.assertIn(rule, output_watch)
        self.assertNotIn(' pux,', output_watch)

        codex = profile_block(wrappers, 'codex-wrapper')
        for rule in (
            '/dev/pts/[0-9]* rw,',
            '@{PROC}/[0-9]*/fd/ r,',
            'owner /run/user/[0-9]*/{ansible,python}/ rw,',
            'owner /run/user/[0-9]*/ansible/{pc,ssh,tmp}/ rw,',
            'owner /run/user/[0-9]*/python/pycache/ rw,',
        ):
            self.assertIn(rule, codex)
        self.assertIn('#include <abstractions/app-veth-client>', codex)
        self.assertNotIn('profile codex-slirp4netns ', wrappers)

        for profile_name in (
            'labwc-bluetooth',
            'labwc-brightness-control',
            'labwc-capture',
            'labwc-keyboard-layout',
        ):
            self.assertIn('/dev/rfkill r,', profile_block(wrappers, profile_name))
        keyboard = profile_block(wrappers, 'labwc-keyboard-layout')
        self.assertIn('/sys/devices/**/power_supply/*/status r,', keyboard)
        bluetooth = profile_block(wrappers, 'labwc-bluetooth')
        self.assertIn('/sys/devices/**/power_supply/*/status r,', bluetooth)
        brightness = profile_block(wrappers, 'labwc-brightness-control')
        self.assertIn('@{sys}/devices/**/power_supply/*/{online,status} r,', brightness)
        capture = profile_block(wrappers, 'labwc-capture')
        self.assertIn('/sys/devices/**/power_supply/*/status r,', capture)
        self.assertIn('/dev/rfkill r,', profile_block(wrappers, 'labwc-app'))
        self.assertIn('/dev/rfkill r,', profile_block(wrappers, 'labwc-terminal'))

        health = profile_block(wrappers, 'labwc-health-notify')
        self.assertIn('abstractions/wrapper-python', health)
        self.assertIn('labwc_desktop_runtime.py r,', health)
        for executable in ('flock', 'head', 'mktemp', 'mv', 'find', 'timeout'):
            self.assertNotIn('/usr/bin/' + executable + ' rix,', health)
        waypaper = profile_block(wrappers, 'waypaper')
        self.assertIn('/usr/share/poppler/cMap/** r,', waypaper)
        self.assertIn('owner @{HOME}/.cache/glycin/** rwkl,', waypaper)
        swaybg = profile_block(wrappers, 'labwc-swaybg')
        self.assertIn('/usr/bin/readlink rix,', swaybg)
        session = profile_block(wrappers, 'labwc-session')
        self.assertIn('#include <abstractions/wrapper-python>', session)
        self.assertIn('/usr/bin/{grep,id,sleep,find} rix,', session)
        self.assertIn('owner /run/user/[0-9]*/labwc-session.lock rwk,', session)
        microphone = profile_block(wrappers, 'labwc-mute-default-microphone')
        self.assertNotIn('/usr/local/lib/perl5/site_perl/whisper/** r,', microphone)
        self.assertNotIn('wrapper-perl', microphone)
        self.assertIn('owner /run/user/[0-9]*/whisper-record-toggle.{lock,recording} rwk,', microphone)
        whisper = profile_block(wrappers, 'whisper-record-toggle')
        self.assertIn('network inet6 dgram,', whisper)
        self.assertIn('#include <abstractions/desktop-graphics>', whisper)
        nvidia_graphics = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/local/desktop-graphics'))
        self.assertIn('/dev/char/195:* rw,', nvidia_graphics)
        self.assertIn('/dev/char/234:* rw,', nvidia_graphics)
        self.assertEqual(direct_device_link_grants(whisper), [])
        lock = profile_block(wrappers, 'labwc-swaylock')
        self.assertIn('/usr/bin/{awk,gawk,mawk,nawk,flock,id,find} rix,', lock)
        self.assertIn('owner /run/user/[0-9]*/labwc-swaylock{,.launch}.lock rwk,', lock)
        managed_modes = profile_block(wrappers, 'apparmor-modes')
        self.assertIn(
            '/var/lib/installer-state/logs/firstboot/data/validation-results.txt a,',
            managed_modes,
        )
        external_notify = profile_block(wrappers, 'apt-repo-local-software-notify')
        self.assertIn('/usr/bin/timeout rix,', external_notify)

        firstboot = render_theme_defaults(payload_read_text(DESKTOP.parents[1] / 'scripts/firstboot/assets/etc/apparmor.d/firstboot.tmpl'))
        crowdsec = profile_block(firstboot, 'crowdsec-firstboot')
        self.assertIn('#include <abstractions/wrapper-python>', crowdsec)
        self.assertIn('/usr/local/libexec/crowdsec-bouncer-verify rix,', crowdsec)
        self.assertIn('/usr/local/libexec/ r,', crowdsec)
        managed_firstboot = profile_block(firstboot, 'firstboot')
        for rule in (
            'capability audit_write,',
            'capability chown,',
            'capability dac_read_search,',
            'capability fowner,',
            'capability net_admin,',
            'capability setgid,',
            'capability setuid,',
            'capability sys_admin,',
            'capability sys_ptrace,',
            'capability syslog,',
            'network create inet dgram,',
            'network (create, bind, getattr, getopt, setopt, send, receive) netlink raw,',
            'ptrace (read) peer=unconfined,',
            'ptrace (read) peer=firstboot,',
            'ptrace (read) peer=labwc-compositor,',
            'ptrace (read) peer=labwc-greeter-session,',
            'ptrace (read) peer=zram-writeback,',
            'ptrace (read) peer=usr.sbin.tailscaled,',
            '/usr/bin/{dpkg-query,passwd,perl,readlink} rix,',
            '/var/lib/firstboot/lib/service-account-processes.py r,',
            '/usr/sbin/runuser rix,',
            '/dev/{kmsg,tty,urandom} r,',
            '/home/*/.config/qt6ct/qt6ct.conf r,',
            '/var/lib/dpkg/** r,',
            '/etc/labwc/desktop.conf rw,',
        ):
            self.assertIn(rule, managed_firstboot)
        for executable in ('mktemp', 'find', 'timeout'):
            self.assertIn(executable, crowdsec)

        launcher = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/desktop-utilities'))
        for rule in (
            'capability sys_ptrace,',
            '/usr/ r,',
            '/data/bin/ r,',
            '/data/codex/lib/ r,',
            '/data/llama/{bin,lib}/ r,',
            '/var/log/ r,',
            '/run/log/journal/ r,',
            '/var/log/journal/*/user-[0-9]*.journal r,',
            '/var/lib/systemd/catalog/database r,',
        ):
            self.assertIn(rule, launcher)
        for peer in (
            'codex-wrapper',
            'codex-wrapper//codex-bwrap',
            'crystal-dock',
            'ksecretd',
            'labwc-bluetooth',
            'labwc-calendar-native-ui',
            'labwc-compositor',
            'labwc-fuzzel',
            'labwc-health-notify',
            'labwc-app',
            'labwc-app//app-bwrap',
            'labwc-output-watch',
            'labwc-calendar-native-coordinator',
            'labwc-session',
            'session-controls',
            'session-glycin-bwrap',
            'waybar',
            'whisper-record-toggle',
            'unconfined',
        ):
            self.assertIn(f'ptrace (read) peer={peer},', launcher)

        session_client = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/abstractions/session-client'))
        self.assertIn('/dev/shm/ r,', session_client)
        self.assertIn('owner /dev/shm/** rwkl,', session_client)
        self.assertIn('owner /proc/[0-9]*/cgroup r,', session_client)

        audio = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/abstractions/pipewire-audio'))
        self.assertIn('owner @{HOME}/.config/pulse/ rw,', audio)
        graphics = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/abstractions/desktop-graphics'))
        self.assertIn('deny /dev/char/*:* l,', graphics)
        self.assertEqual(direct_device_link_grants(graphics), [])
        aa_status = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/usr.sbin.aa-status'))
        self.assertIn(
            '/var/lib/installer-state/logs/firstboot/data/apparmor-status.json w,',
            aa_status,
        )

    def test_apparmor_complain_incident_is_fully_mapped(self):
        from collections import Counter

        incident = ROOT.parents[1] / 'todo/apparmor.log'
        if not payload_source_is_file(incident):
            self.skipTest('original todo/apparmor.log not supplied; policy/fixture checks remain enabled')
        field_re = re.compile(
            r'(?:\A|[\s\x1d])([A-Za-z_][A-Za-z0-9_]*)='
            r'(?:"((?:\\.|[^"\\])*)"|([^\s\x1d]+))'
        )
        events = []
        for line_number, line in enumerate(
                render_theme_defaults(payload_read_text(incident, errors='surrogateescape')).splitlines(), 1):
            fields = {
                match.group(1): (
                    match.group(2) if match.group(2) is not None
                    else match.group(3)
                )
                for match in field_re.finditer(line)
            }
            if fields.get('apparmor') == 'ALLOWED':
                fields['line_number'] = str(line_number)
                events.append(fields)

        if not events:
            self.skipTest('current todo/apparmor.log is not the historical complain-mode capture; '
                          'enforced namespace denials are covered by native policy checks')

        firstboot_capabilities = {
            'audit_write', 'dac_read_search', 'net_admin', 'setgid', 'setuid',
            'sys_admin', 'sys_ptrace', 'syslog',
        }
        firstboot_peers = {
            'unconfined', 'firstboot', 'labwc-compositor',
            'labwc-greeter-session', 'zram-writeback',
            'usr.sbin.tailscaled',
        }
        firstboot_exec = {
            '/usr/bin/dpkg-query', '/usr/bin/env', '/usr/bin/passwd',
            '/usr/bin/perl', '/usr/bin/ps', '/usr/bin/readlink',
            '/usr/sbin/runuser',
        }
        firstboot_null_profiles = {
            'firstboot//null-/usr/bin/dpkg-query',
            'firstboot//null-/usr/bin/passwd',
            'firstboot//null-/usr/bin/ps',
            'firstboot//null-/usr/bin/readlink',
            'firstboot//null-/usr/sbin/runuser',
            'firstboot//null-/usr/sbin/runuser//null-/usr/bin/env',
            ('firstboot//null-/usr/sbin/runuser//null-/usr/bin/env'
             '//null-/usr/bin/perl'),
        }

        def inherited_firstboot_file(fields):
            name = fields.get('name', '')
            operation = fields.get('operation', '')
            denied = fields.get('denied_mask', '')
            if operation == 'exec':
                return name in firstboot_exec and denied == 'x'
            if denied not in {'r', 'rm', 'a', 'w'}:
                return False
            if name == '/':
                return denied == 'r'
            if name in {'/dev/null', '/dev/tty', '/dev/urandom'}:
                return denied in {'r', 'w'}
            if name.startswith((
                '/etc/', '/proc/', '/sys/', '/usr/lib/', '/usr/local/',
                '/usr/share/', '/var/lib/dpkg/',
                '/var/lib/installer-state/',
            )):
                return True
            if name in {'/proc/', '/usr/lib/'}:
                return denied == 'r'
            return name in firstboot_exec | {'/usr/bin/pwd'} and denied == 'r'

        exact = {
            ('apparmor-modes', 'file_inherit',
             '/var/lib/installer-state/logs/firstboot/data/validation-results.txt', 'a'):
                'modes-inherited-validation',
            ('aa-status-reader', 'file_inherit',
             '/var/lib/installer-state/logs/firstboot/data/apparmor-status.json', 'w'):
                'aa-status-inherited-output',
            ('labwc-bluetooth', 'file_inherit',
             '/sys/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0A08:00/device:19/PNP0C09:00/PNP0C0A:00/power_supply/BAT0/status', 'r'):
                'bluetooth-inherited-power',
            ('labwc-brightness-control', 'file_inherit',
             '/sys/devices/pci0000:00/0000:00:1f.0/PNP0C09:00/ACPI0003:00/power_supply/AC/online', 'r'):
                'brightness-inherited-power',
            ('labwc-capture', 'file_inherit',
             '/sys/devices/LNXSYSTM:00/LNXSYBUS:00/PNP0A08:00/device:19/PNP0C09:00/PNP0C0A:00/power_supply/BAT0/status', 'r'):
                'capture-inherited-power',
            ('session-controls', 'file_inherit',
             '/run/user/1000/labwc-swaylock.lock', 'a'):
                'swaylock-inherited-lifetime-lock',
            ('session-glycin-bwrap', 'file_inherit',
             '/home/mcramer/.config/swaylock/config', 'r'):
                'glycin-inherited-swaylock-config',
            ('session-glycin-bwrap', 'file_inherit',
             '/run/user/1000/labwc-swaylock.lock', 'a'):
                'glycin-inherited-lifetime-lock',
            ('session-glycin-bwrap', 'file_inherit',
             '/usr/share/backgrounds/desktop/wallpaper-1920x1080.png', 'r'):
                'glycin-inherited-desktop-background',
            ('session-glycin-bwrap', 'file_inherit',
             '/usr/share/backgrounds/login/lock-1920x1080.png', 'r'):
                'glycin-inherited-lock-background',
            ('labwc-compositor', 'symlink', '/dev/char/195:0', 'c'):
                'compositor-nvidia-device-link',
            ('labwc-compositor', 'symlink', '/dev/char/195:255', 'c'):
                'compositor-nvidia-device-link',
            ('whisper-record-toggle', 'symlink', '/dev/char/234:0', 'c'):
                'whisper-nvidia-device-link',
        }

        coverage = Counter()
        unmapped = []
        for event in events:
            profile = event.get('profile', '')
            event_class = event.get('class', '')
            operation = event.get('operation', '')
            name = event.get('name', '')
            denied = event.get('denied_mask', '')
            category = None

            if profile == 'firstboot':
                if (event_class == 'cap' and operation == 'capable'
                        and event.get('capname') in firstboot_capabilities):
                    category = 'firstboot-capability'
                elif (event_class == 'ptrace' and operation == 'ptrace'
                        and denied == 'read'
                        and event.get('peer') in firstboot_peers):
                    category = 'firstboot-ptrace'
                elif event_class == 'net':
                    if (event.get('family') == 'inet'
                            and event.get('sock_type') == 'dgram'
                            and operation == denied == 'create'):
                        category = 'firstboot-inet-dgram'
                    elif (event.get('family') == 'netlink'
                          and event.get('sock_type') == 'raw'
                          and denied in {'create', 'bind', 'getattr', 'getopt',
                                         'setopt', 'send', 'receive'}):
                        category = 'firstboot-netlink'
                elif event_class == 'file':
                    if (operation == 'exec' and name in firstboot_exec
                            and denied == 'x'):
                        category = 'firstboot-inherited-exec'
                    elif (operation, name, denied) in {
                        ('open', '/', 'r'), ('open', '/dev/', 'r'),
                        ('open', '/dev/kmsg', 'r'),
                    }:
                        category = 'firstboot-direct-file'
                    elif (denied == 'r' and re.fullmatch(
                            r'/home/[^/]+/[.]config/qt6ct/qt6ct[.]conf',
                            name)):
                        category = 'firstboot-user-qt-config'
            elif profile in firstboot_null_profiles:
                if (event_class == 'cap' and operation == 'capable'
                        and event.get('capname') in firstboot_capabilities):
                    category = 'firstboot-null-capability-eliminated'
                elif (event_class == 'ptrace' and operation == 'ptrace'
                        and denied == 'read'
                        and event.get('peer') in firstboot_peers):
                    category = 'firstboot-null-ptrace-eliminated'
                elif event_class == 'file' and inherited_firstboot_file(event):
                    category = 'firstboot-null-file-eliminated'
            elif profile in {
                'labwc-lock//null-/usr/bin/id',
                'labwc-lock//null-/usr/bin/stat',
            } and event_class == 'file':
                category = 'lock-null-profile-eliminated'
            elif profile == 'labwc-lock' and event_class == 'file':
                if (operation == 'exec' and name in {
                        '/usr/bin/id', '/usr/bin/stat'} and denied == 'x'):
                    category = 'lock-inherited-exec'
                elif (name == '/run/user/1000/labwc-swaylock.launch.lock'
                      and denied in {'c', 'ac'}):
                    category = 'lock-launch-file'
            elif (profile == 'crystal-dock'
                  and event_class == 'file' and operation == 'link'
                  and denied == 'l'
                  and re.fullmatch(
                      r'/home/[^/]+/[.]config/crystal-dock/labwc/'
                      r'(?:#[0-9]+|appearance[.]conf[.][A-Za-z]+)', name)
                  and (not event.get('target') or re.fullmatch(
                      r'/home/[^/]+/[.]config/crystal-dock/labwc/#[0-9]+',
                      event['target']))):
                category = 'crystal-dock-qsave-link'
            else:
                category = exact.get((profile, operation, name, denied))

            if category:
                coverage[category] += 1
            else:
                unmapped.append(event)

        self.assertEqual(unmapped, [])
        self.assertEqual(len(events), 7223)
        self.assertEqual(sum(coverage.values()), len(events))
        self.assertEqual(coverage, Counter({
            'firstboot-null-file-eliminated': 3241,
            'firstboot-ptrace': 3160,
            'firstboot-null-capability-eliminated': 14,
            'firstboot-capability': 11,
            'firstboot-null-ptrace-eliminated': 453,
            'firstboot-netlink': 200,
            'lock-null-profile-eliminated': 75,
            'crystal-dock-qsave-link': 32,
            'firstboot-inherited-exec': 8,
            'compositor-nvidia-device-link': 4,
            'lock-inherited-exec': 4,
            'firstboot-direct-file': 3,
            'firstboot-inet-dgram': 3,
            'modes-inherited-validation': 2,
            'lock-launch-file': 2,
            'firstboot-user-qt-config': 1,
            'aa-status-inherited-output': 1,
            'whisper-nvidia-device-link': 1,
            'capture-inherited-power': 1,
            'brightness-inherited-power': 1,
            'bluetooth-inherited-power': 1,
            'glycin-inherited-desktop-background': 1,
            'swaylock-inherited-lifetime-lock': 1,
            'glycin-inherited-swaylock-config': 1,
            'glycin-inherited-lock-background': 1,
            'glycin-inherited-lifetime-lock': 1,
        }))

    def test_unix_chkpwd_local_policy_is_staged(self):
        include = DESKTOP / 'etc/apparmor.d/local/unix-chkpwd'
        self.assertTrue(payload_source_is_file(include))
        self.assertIn('/dev/pts/[0-9]* rw,', render_theme_defaults(payload_read_text(include)))
        self.assertNotIn('owner /dev/pts/[0-9]* rw,', render_theme_defaults(payload_read_text(include)))
        security = render_theme_defaults(payload_read_text(ROOT / 'scripts/late/security.sh'))
        support = security.split('apparmor_support_local_include_files() {', 1)[1].split('\n}', 1)[0]
        entries = support.split("cat <<'EOF'\n", 1)[1].split('\nEOF', 1)[0].splitlines()
        self.assertEqual(len(entries), len(set(entries)))
        self.assertIn('unix-chkpwd', entries)
        self.assertIn('fusermount3', entries)
        self.assertNotIn('usr.bin.pasta', security)
        self.assertIn('for apparmor_local_include in $(apparmor_support_local_include_files); do',
                      security)

        account = render_theme_defaults(payload_read_text(ROOT / 'scripts/late/account.sh'))
        for fragment in (
            'dpkg-query -S /usr/sbin/unix_chkpwd',
            '^libpam-modules-bin(:[^:[:space:]]+)?: /usr/sbin/unix_chkpwd$',
            'chown root:shadow -- /etc/shadow /usr/sbin/unix_chkpwd',
            'chmod 0640 -- /etc/shadow',
            'chmod 2755 -- /usr/sbin/unix_chkpwd',
            '"0:${shadow_gid}:640"',
            '"0:${shadow_gid}:2755"',
        ):
            self.assertIn(fragment, account)

        firstboot = render_theme_defaults(payload_read_text(ROOT / 'scripts/firstboot/04-validation.sh'))
        for source in (firstboot,):
            self.assertIn('findmnt -n -o OPTIONS -T /usr/sbin/unix_chkpwd', source)
            self.assertIn('*,nosuid,*', source)
            self.assertIn('/usr/sbin/unix_chkpwd', source)
            self.assertIn('/etc/shadow', source)
        self.assertIn('desktop-swaylock-authentication-chain', firstboot)
        self.assertIn('grep -Fxq "@include common-auth" /etc/pam.d/swaylock', firstboot)
        self.assertIn('grep -Fxq "@include common-account" /etc/pam.d/swaylock', firstboot)
        self.assertIn('pam_permit[.]so', firstboot)

        wrappers = render_theme_defaults(payload_read_text(DESKTOP / 'etc/apparmor.d/desktop-wrappers'))
        lock_start = wrappers.index('profile labwc-lock ')
        lock_end = wrappers.index('\nprofile ', lock_start + 1)
        lock_profile = wrappers[lock_start:lock_end]
        self.assertNotIn('/etc/shadow', lock_profile)

    def test_installed_service_and_sandbox_failures_are_repaired(self):
        staging = render_theme_defaults(payload_read_text(ROOT / 'scripts/desktop/components.sh'))
        for fragment in (
            'desktop_normalize_system_dbus_service_directories',
            'desktop_stage_wireplumber_user_conditions',
            'etc/systemd/user/wireplumber.service.d/20-no-root.conf.tmpl',
            'LABWC_GREETER_USER "$LABWC_GREETER_USER"',
            'etc/udev/rules.d/71-nvidia-char-links.rules',
        ):
            self.assertIn(fragment, staging)

        nvidia_rule_asset = (
            'desktop_stage_role_asset etc/udev/rules.d/71-nvidia-char-links.rules '
            '/etc/udev/rules.d/71-nvidia-char-links.rules 0644'
        )
        self.assertEqual(staging.count(nvidia_rule_asset), 1)
        nvidia_asset_offset = staging.index(nvidia_rule_asset)
        nvidia_branch_start = staging.rfind(
            '  if [ "${LABWC_NVIDIA_ACCELERATION_AVAILABLE:-false}" = true ]; then\n',
            0,
            nvidia_asset_offset,
        )
        self.assertNotEqual(nvidia_branch_start, -1)
        nvidia_branch_else = staging.index('\n  else\n', nvidia_asset_offset)
        nvidia_branch_end = staging.index('\n  fi\n', nvidia_branch_else)
        self.assertLess(nvidia_branch_start, nvidia_asset_offset)
        self.assertLess(nvidia_asset_offset, nvidia_branch_else)
        nvidia_false_branch = staging[nvidia_branch_else:nvidia_branch_end]
        self.assertIn(
            '/target/etc/udev/rules.d/71-nvidia-char-links.rules',
            nvidia_false_branch,
        )

        wireplumber = render_theme_defaults(payload_read_text(DESKTOP / 'etc/systemd/user/wireplumber.service.d/20-no-root.conf.tmpl'))
        self.assertIn('ConditionUser=!root', wireplumber)
        self.assertIn('ConditionUser=!__INSTALLER_LABWC_GREETER_USER__', wireplumber)
        nvidia_rules = render_theme_defaults(payload_read_text(DESKTOP / 'etc/udev/rules.d/71-nvidia-char-links.rules'))
        self.assertIn('KERNEL=="nvidia[0-9]*"', nvidia_rules)
        self.assertIn('KERNEL=="nvidiactl|nvidia-modeset|nvidia-uvm|nvidia-uvm-tools"', nvidia_rules)
        self.assertEqual(nvidia_rules.count('SYMLINK+="char/%M:%m"'), 2)

        firstboot_early = render_theme_defaults(payload_read_text(ROOT / 'scripts/firstboot/01-early.sh'))
        self.assertIn('[ ! -f "$desktop_defaults" ] || [ -L "$desktop_defaults" ]', firstboot_early)
        self.assertIn('chown root:root "$desktop_defaults"', firstboot_early)
        self.assertIn('chmod 0644 "$desktop_defaults"', firstboot_early)
        firstboot_validation = render_theme_defaults(payload_read_text(ROOT / 'scripts/firstboot/04-validation.sh'))
        for label in (
            'desktop-defaults-metadata',
            'desktop-system-dbus-service-directory-metadata',
            'desktop-wireplumber-user-conditions',
            'desktop-nvidia-char-device-links',
        ):
            self.assertIn(label, firstboot_validation)
        self.assertNotIn('validation_deferred=true', firstboot_validation)

        apparmor_modes = render_theme_defaults(payload_read_text(DESKTOP / 'etc/systemd/system/apparmor-modes.service'))
        self.assertIn('After=apparmor.service mullvad-apparmor.service', apparmor_modes)
        greeter = render_theme_defaults(payload_read_text(DESKTOP / 'usr/local/libexec/labwc-greeter-session.tmpl'))
        self.assertIn('"GTK_USE_PORTAL": "0"', greeter)
        self.assertIn('"GIO_USE_PORTALS": "0"', greeter)

        native = payload_read_text(ROOT / 'scripts/native/application/supervisor.nim')
        self.assertIn('result.system = busOptional', native)
        self.assertIn('--talk=org.freedesktop.UPower', native)

    def test_tooling_resolves_python_when_sys_executable_is_empty(self):
        modules = (
            load_script(ROOT.parents[1] / 'tools/check_build.py', 'tested_build_checks'),
            load_script(ROOT.parents[1] / 'tools/validate.py', 'tested_validate'),
        )
        with tempfile.TemporaryDirectory(prefix='python-interpreter-') as directory:
            candidate = Path(directory) / 'python3'
            candidate.write_text('#!/bin/sh\nexit 0\n')
            candidate.chmod(0o755)
            for module in modules:
                with self.subTest(module=module.__file__), \
                     mock.patch.object(module.sys, 'executable', ''), \
                     mock.patch.object(module.shutil, 'which', return_value=str(candidate)):
                    self.assertEqual(module.resolve_python_interpreter(), str(candidate))
                with self.subTest(module=module.__file__), \
                     mock.patch.object(module.sys, 'executable', ''), \
                     mock.patch.object(module.shutil, 'which', return_value=None), \
                     self.assertRaises(ValueError):
                    module.resolve_python_interpreter()

        validate = modules[1]
        with mock.patch.dict(validate.os.environ, {'PATH': '/caller-specific',
                                                  'HOME': '/workspace/home/fixture',
                                                  'DBUS_SESSION_BUS_ADDRESS': 'discard-this'}, clear=True):
            child_environment = validate.validation_environment()
            self.assertEqual(child_environment['PATH'], validate.VALIDATION_PATH)
            self.assertEqual(validate.os.environ['PATH'], '/caller-specific')
            self.assertNotIn('DBUS_SESSION_BUS_ADDRESS', child_environment)
        self.assertEqual(
            validate.VALIDATION_PATH,
            '/usr/sbin:/usr/bin:/sbin:/bin',
        )

    def test_wayscriber_self_update_watcher_is_disabled(self):
        unit = render_theme_defaults(payload_read_text(DESKTOP / 'etc/systemd/user/wayscriber.service.d/10-labwc-session.conf'))
        self.assertIn('Environment=WAYSCRIBER_DISABLE_UPDATE_CHECK=1\n', unit)


if __name__ == '__main__':
    unittest.main()
