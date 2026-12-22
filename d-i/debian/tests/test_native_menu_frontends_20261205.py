"""Differential compiled desktop frontends; isolated guest, inert picker endpoints."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import fcntl
import importlib.util
import json
import os
import shutil
import signal
import socket
import subprocess
import tempfile
import time
import types
import unittest
from unittest import mock

from fixture_render import compiled_profile_values, compiled_runtime_paths, rendered_path_text
from theme_fixture import render_theme_defaults, theme_values

SEED = Path(__file__).resolve().parents[1]
NATIVE = SEED / 'scripts/native'
BIN = SEED / 'hooks/target/usr/local/bin/desktop'


def compiler():
    spec = importlib.util.spec_from_file_location('desktop_frontend_compiler', NATIVE / 'build-waybar-run.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rendered(name):
    source = SEED / 'tests/fixtures/legacy' / name if name == 'labwc-main-menu.tmpl' else BIN / name
    return rendered_path_text(render_theme_defaults(source.read_text(encoding='utf-8')))


def reference(name):
    module = types.ModuleType('native_frontend_reference_' + name.replace('-', '_').replace('.', '_'))
    with mock.patch.dict(sys.modules, {module.__name__: module,
                                       'labwc_fuzzel_logging': types.SimpleNamespace(log_event=lambda *a: None)}):
        exec(compile(rendered(name), name, 'exec'), module.__dict__)
    return module


def native_available():
    return (shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc')
            and shutil.which('pkg-config'))


def fixture_env(root):
    return {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'LC_ALL': 'C.UTF-8',
            'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root)}


class FuzzelIniFixtures(unittest.TestCase):
    @unittest.skipUnless(shutil.which('fuzzel') == '/usr/bin/fuzzel',
                         'packaged Fuzzel required in the isolated guest')
    def test_native_fuzzel_accepts_rendered_font_option(self):
        # Development-only test inside the approved disposable guest. Never
        # publish this command as an installer or installed runtime action.
        # No compositor or installed account configuration is used.
        template = SEED / 'hooks/target/etc/skel-desktop/.config/fuzzel/base.ini.tmpl'
        source = render_theme_defaults(template.read_text(encoding='utf-8'))
        entries = [line for line in source.splitlines() if line.startswith('font=')]
        self.assertEqual(len(entries), 1)
        self.assertNotIn('__THEME_', entries[0])
        with tempfile.TemporaryDirectory(prefix='fuzzel-native-ini-') as name:
            root = Path(name)
            config = root / 'fuzzel.ini'
            config.write_text('[main]\n' + entries[0] + '\n', encoding='utf-8')
            env = dict(fixture_env(root), XDG_CONFIG_HOME=str(root), XDG_CACHE_HOME=str(root),
                       XDG_RUNTIME_DIR=str(root), XDG_DATA_HOME=str(root),
                       XDG_DATA_DIRS=str(root), XDG_CONFIG_DIRS=str(root),
                       DBUS_SESSION_BUS_ADDRESS='unix:path=/nonexistent')
            result = subprocess.run(['/usr/bin/fuzzel', '--check-config', '--config=' + str(config)],
                                    stdin=subprocess.DEVNULL, capture_output=True, timeout=5,
                                    env=env, cwd=root)
            self.assertEqual(result.returncode, 0, result.stderr)


class NativeFrontendFixture(unittest.TestCase):
    @classmethod
    def compile_frontend(cls, kind, source, reference_name, contract_name, emit):
        scratch = tempfile.TemporaryDirectory(prefix='nf-')
        cls.addClassCleanup(scratch.cleanup)
        cls.work = Path(scratch.name)
        cls.work.chmod(0o755)
        for authored, staged in ((source, 'source.nim'), ('desktop-picker-runtime.nim', 'desktop_picker_runtime.nim')):
            (cls.work / staged).write_text(rendered_path_text((NATIVE / authored).read_text()), encoding='utf-8')
        if kind == 'fuzzel-frontend':
            (cls.work / 'fuzzel_frontend.nim').write_text(
                rendered_path_text((NATIVE / 'fuzzel-frontend.nim').read_text()), encoding='utf-8')
        module = compiler()
        if kind == 'main-ui':
            (cls.work / contract_name).write_text(rendered_path_text(render_theme_defaults((NATIVE / contract_name).read_text())), encoding='utf-8')
        else:
            (cls.work / contract_name).write_text(getattr(module, emit)(rendered(reference_name)), encoding='utf-8')
        cls.binary = module.build(cls.work, kind, test=True)
        cls.binary.chmod(0o755)
        cls.reference = reference(reference_name)
        cls.uid = 65534 if os.geteuid() == 0 else os.getuid()
        cls.gid = 65534 if os.geteuid() == 0 else os.getgid()
        cls.identity = dict(user=cls.uid, group=cls.gid, extra_groups=[]) if os.geteuid() == 0 else {}

    def setUp(self):
        scratch = tempfile.TemporaryDirectory(prefix='case-', dir=self.work)
        self.addCleanup(scratch.cleanup)
        self.root = Path(scratch.name)
        self.root.chmod(0o755)
        self.runtime = self.root / 'run'
        self.runtime.mkdir(mode=0o700)
        self.own(self.runtime)
        self.env = fixture_env(self.root)
        self.env.update(XDG_RUNTIME_DIR=str(self.runtime), XDG_DATA_HOME=str(self.root / 'data'),
                        XDG_DATA_DIRS=str(self.root / 'vendor'), XDG_CURRENT_DESKTOP='labwc:wlroots',
                        DBUS_SESSION_BUS_ADDRESS='unix:path=/nonexistent')

    def own(self, path):
        if os.geteuid() == 0:
            os.chown(path, self.uid, self.gid)

    def call(self, args, data=None, *, status=0, identity=False, env=None, timeout=15):
        result = subprocess.run([str(self.binary), *args],
            input=json.dumps(data, ensure_ascii=False).encode('utf-8') if data is not None else b'',
            capture_output=True, timeout=timeout, env=self.env if env is None else env,
            cwd=self.root, **(self.identity if identity else {}))
        self.assertEqual(result.returncode, status, result.stderr)
        return json.loads(result.stdout) if result.stdout else None

    def script(self, name, source):
        path = self.root / name
        path.write_text('#!/usr/bin/python3 -I\n' + source, encoding='utf-8')
        path.chmod(0o755)
        return path


@unittest.skipUnless(native_available(), 'packaged native compiler required in the isolated guest')
class NativeMainUiFixtures(NativeFrontendFixture):
    @classmethod
    def setUpClass(cls):
        cls.compile_frontend('main-ui', 'labwc-main-ui.nim', 'labwc-main-menu.tmpl',
                             'main_menu_contract.nim', None)

    @staticmethod
    def row(identity, name, categories='Utility;', icon='folder', action='', executable='fixture'):
        return dict(id=identity, action=action, name=name, categories=categories, icon=icon,
                    executable=executable, filename='/fixture/' + identity)

    def test_presentation_matches_reference(self):
        rows = [self.row('a.desktop', 'Straße', 'Network;Email;'),
                self.row('b.desktop', 'STRASSE', 'Network;'),
                self.row('qoredb.desktop', 'QoreDB', 'Utility;'),
                self.row('org.libretro.RetroArch.desktop', 'RetroArch', 'System;Emulator;'),
                self.row('calc.desktop', 'İstanbul Σ ς ﬃ'),
                self.row('back.desktop', 'Back'), self.row('back2.desktop', 'Back'),
                self.row('back2.desktop', 'Back', action='A'),
                self.row('ctrl.desktop', 'Line\nTab\t\\\u202e', icon='relative/path'),
                self.row('icon.desktop', 'Name $(not-a-command); & |', icon='bad\x01icon'),
                self.row('network-client.desktop', 'Network Client', 'Network;', executable='network-client'),
                self.row('network-client.desktop', 'Network Client action', 'Network;', action='A', executable='network-client'),
                self.row('labwc-tweaks.desktop', 'Excluded')]
        menu = self.reference
        expected = menu.normalize_native_catalog(rows)
        for category, debug in (('', ''), ('Development', ''), ('Internet', ''),
                                ('Utilities', ''), ('', 'xwayland'), ('', 'gtk')):
            with self.subTest(category=category, debug=debug):
                apps = expected
                compat = set().union(*menu.XWAYLAND_EXECUTABLES.values())
                if debug == 'xwayland':
                    apps = [app for app in apps if app['executable'] in compat and not app['action']]
                elif debug:
                    apps = [app for app in apps if app['executable'] not in compat]
                icons = {app['id']: menu.safe_icon(app['icon']) for app in apps}
                choices = menu.app_choices(apps, category or None)
                value = self.call(['--contract'], dict(rows=rows, category=category, debug=debug))
                self.assertEqual(value['apps'], expected)
                self.assertEqual(value['choices'], [
                    [label, identity, action, icons[identity]]
                    for label, (identity, action) in choices.items()])
        self.call(['--contract'], dict(rows=rows + [rows[0]], category='', debug=''), status=1)

    def picker(self, selections):
        path = self.script('picker.py', r'''
import json, os, sys
from pathlib import Path
root = Path(os.environ["XDG_RUNTIME_DIR"])
assert (root / "labwc-main-menu.pid").is_file()
assert os.environ["LABWC_FUZZEL_MANAGED_ICONS"] == "0"
assert sys.argv[1:4] == ["menu", "--dmenu", "--prompt"]
assert len(sys.argv) == 5
raw = sys.stdin.buffer.read(1048577)
assert len(raw) <= 1048576
rows = raw.splitlines()
labels = [row.split(b"\0icon\x1f", 1)[0].decode("utf-8") for row in rows]
assert all(b"\0icon\x1f" in row for row in rows)
log = root / "transcript"
prior = log.read_text().splitlines() if log.exists() else []
with log.open("a") as out:
    out.write(json.dumps({"prompt": sys.argv[4], "labels": labels}) + "\n")
selection = json.loads(os.environ["MENU_FIXTURE_SELECTIONS"])[len(prior)]
if isinstance(selection, int):
    raise SystemExit(selection)
print(selection)
''')
        return dict(self.env, MENU_FIXTURE_PICKER=str(path),
                    MENU_FIXTURE_SELECTIONS=json.dumps(selections),
                    MENU_FIXTURE_CATALOG=json.dumps([
                        self.row('alpha.desktop', 'Alpha', 'Development;'),
                        self.row('network-client.desktop', 'Network Client', 'Network;', executable='network-client')]))

    def navigation(self, selections, args=(), status=0):
        log = self.runtime / 'transcript'
        log.unlink(missing_ok=True)
        (self.runtime / 'labwc-main-menu-catalog.json').unlink(missing_ok=True)
        result = self.call(list(args), identity=True, env=self.picker(selections), status=status)
        self.assertFalse((self.runtime / 'labwc-main-menu.pid').exists())
        return result, [json.loads(line) for line in log.read_text().splitlines()]

    def test_navigation_exact_selection_and_dismissal(self):
        result, trace = self.navigation(['Development', 1, 'Search Applications', 'Alpha'])
        self.assertEqual(result, dict(id='alpha.desktop', action='', debug=''))
        self.assertEqual([row['prompt'] for row in trace],
                         ['Main Menu: ', 'Development: ', 'Main Menu: ', 'Search Applications: '])
        result, trace = self.navigation(['Search Applications', 'Alpha\nNetwork Client', 3], status=3)
        self.assertIsNone(result)
        self.assertEqual(len(trace), 3)
        result, trace = self.navigation(['Power', 3], status=3)
        self.assertEqual(result, list(self.reference.ACTIONS['Power']))
        self.assertEqual(len(trace), 2)
        result, trace = self.navigation(['Desktop Settings', 'Audio'])
        self.assertEqual(result, list(self.reference.SETTINGS_ACTIONS['Audio']))
        result, trace = self.navigation(['Back', 2], args=['--debug=xwayland'], status=1)
        self.assertIsNone(result)
        self.assertEqual(trace[0]['labels'], ['Back'])
        result, trace = self.navigation([2], status=1)
        self.assertIsNone(result)

    def test_quiet_child_reaping_does_not_depend_on_pipe_readiness(self):
        child = self.script('quiet.py', 'pass\n')
        self.call(['--quiet-reap-contract', str(child)], timeout=15)

    def test_native_navigation_lease_prevents_marker_overwrite(self):
        path = self.runtime / 'labwc-main-menu.lock'
        marker = self.runtime / 'labwc-main-menu.pid'
        marker.write_text('12345\n')
        marker.chmod(0o600)
        self.own(marker)
        env = self.picker([3])
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_CLOEXEC, 0o600)
        try:
            self.own(path)
            fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
            self.call([], identity=True, env=env, status=3)
            self.assertEqual(marker.read_text(), '12345\n')
            self.assertFalse((self.runtime / 'transcript').exists())
            inode = path.stat().st_ino
        finally:
            os.close(fd)
        result, transcript = self.navigation([3], status=3)
        self.assertIsNone(result)
        self.assertEqual(len(transcript), 1)
        self.assertEqual(path.stat().st_ino, inode)
        os.link(path, self.runtime / 'alias')
        self.call([], identity=True, env=env, status=1)
        self.assertFalse(marker.exists())

    def test_successful_selection_requires_complete_pipe_delivery(self):
        child = self.script('early.py', 'print("Allowed")\n')
        value = self.call(['--transport-contract', str(child)],
                          dict(input='x' * 1048576, limit=100, timeout=5000))
        self.assertEqual(value, dict(status=125, output='', unknown=False))
        child = self.script('early.py', 'raise SystemExit(1)\n')
        value = self.call(['--transport-contract', str(child)],
                          dict(input='x' * 1048576, limit=100, timeout=5000))
        self.assertEqual(value, dict(status=1, output='', unknown=False))

    def test_transport_bounds_and_cancellation(self):
        # Both directions can exceed a pipe buffer: writing all input first
        # would deadlock. The fixture never contacts a service or desktop.
        writer = self.script('transport.py', r'''
import sys
sys.stdout.write("x" * 100000)
sys.stdout.flush()
raw = sys.stdin.buffer.read(200001)
sys.stdout.write(str(len(raw)))
''')
        value = self.call(['--transport-contract', str(writer)],
                          dict(input='y' * 200000, limit=100020, timeout=5000))
        self.assertEqual(value, dict(status=0, output='x' * 100000 + '200000', unknown=False))
        value = self.call(['--transport-contract', str(writer)],
                          dict(input='y' * 200000, limit=100, timeout=5000))
        self.assertEqual(value, dict(status=125, output='', unknown=False))
        resistant = self.script('resistant.py', r'''
import os, signal, time
from pathlib import Path
signal.signal(signal.SIGTERM, signal.SIG_IGN)
Path(os.environ["XDG_RUNTIME_DIR"], "child").write_text(str(os.getpid()))
time.sleep(30)
''')
        process = subprocess.Popen([str(self.binary), '--transport-contract', str(resistant)],
            stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE, env=self.env, cwd=self.root)
        try:
            process.stdin.write(json.dumps(dict(input='', limit=100, timeout=10000)).encode())
            process.stdin.close()
            process.stdin = None
            marker = self.runtime / 'child'
            deadline = time.monotonic() + 5
            while not marker.exists() and process.poll() is None and time.monotonic() < deadline:
                time.sleep(0.01)
            self.assertTrue(marker.exists())
            child = int(marker.read_text())
            process.send_signal(signal.SIGTERM)
            stdout, stderr = process.communicate(timeout=6)
            self.assertEqual(process.returncode, 0, stderr)
            self.assertEqual(json.loads(stdout), dict(status=143, output='', unknown=False))
            with self.assertRaises(ProcessLookupError):
                os.kill(child, 0)
        finally:
            if process.poll() is None:
                process.terminate()
                process.communicate(timeout=6)


@unittest.skipUnless(native_available(), 'packaged native compiler required in the isolated guest')
class NativeFuzzelFrontendFixtures(NativeFrontendFixture):
    @classmethod
    def setUpClass(cls):
        cls.compile_frontend('fuzzel-frontend', 'labwc-fuzzel-supervisor.nim', 'labwc-fuzzel.tmpl',
                             'fuzzel_contract.nim', 'emit_fuzzel_contract')

    def setUp(self):
        super().setUp()
        self.home = self.root / 'home'
        self.home.mkdir(mode=0o755)
        self.own(self.home)
        configs = self.home / '.config/fuzzel'
        configs.mkdir(parents=True)
        for name in ('base.ini','fuzzel.ini','menu.ini','computer-management.ini'):
            path = configs / name
            path.write_text(render_theme_defaults((SEED / 'hooks/target/etc/skel-desktop/.config/fuzzel/base.ini.tmpl').read_text())
                            if name == 'base.ini' else '[main]\n')
            path.chmod(0o644)
            self.own(path)

    def settings(self, profile='btrfs-de-p15s.env'):
        settings = {key: value for key, value in compiled_profile_values(profile).items()
                    if key.startswith('FUZZEL_') or key == 'LABWC_OUTPUT_INTERNAL_PREFIXES'}
        settings.update(HOME=str(self.home), XDG_RUNTIME_DIR=str(self.runtime))
        return settings

    def test_literal_settings_parity(self):
        # Compare with the real reference loader on owned fixture files.
        if os.geteuid() != 0:
            self.skipTest('root-owned synthetic installed configuration required')
        path = self.root / 'desktop.conf'
        path.write_text('')
        path.chmod(0o644)
        cases = [
            ("FUZZEL_ONE='quoted $(not-executed) # data'\nFUZZEL_TWO=\"a\\\\b\"\n"
             "FUZZEL_EMPTY=''\nFUZZEL_JOIN=a' b'\\ c # comment\nIGNORED=$(not-run)\n", True),
            ("FUZZEL_ONE=a\r\nFUZZEL_TWO=\"a\\q\"\nLABWC_OUTPUT_INTERNAL_PREFIXES='eDP LVDS'\n", True),
            ('FUZZEL_ONE=one\nFUZZEL_ONE=two\n', False),
            ('FUZZEL_ONE=one two\n', False),
            ('FUZZEL_ONE="unclosed\n', False),
            ('FUZZEL_ONE= # empty\n', False),
            ('FUZZEL_BAD-KEY=one\n', False),
            ('FUZZEL_ONE="nul\x00value"\n', False),
        ]
        for data, valid in cases:
            with self.subTest(data=data):
                path.write_bytes(data.encode('utf-8'))
                env = {'FUZZEL_ONE': 'before', 'UNCHANGED': 'keep'}
                with mock.patch.object(self.reference, 'DESKTOP_CONFIG', path), \
                     mock.patch.dict(os.environ, env, clear=True):
                    if valid:
                        expected = self.reference.installed_settings()
                        self.assertEqual(self.call(['--settings-contract'], dict(settings=env, config=data)),
                                         expected)
                    else:
                        with self.assertRaises(ValueError):
                            self.reference.installed_settings()
                        self.call(['--settings-contract'], dict(settings=env, config=data), status=2)

    def compare_profile(self, args, settings, data, resolved=''):
        module = self.reference
        options = module.parse_options(args, settings)
        with mock.patch.object(module.pwd, 'getpwuid', return_value=types.SimpleNamespace(pw_dir=str(self.home))), \
             mock.patch.object(module.os, 'getuid', return_value=self.uid), \
             mock.patch.object(module, 'resolve_menu_output', return_value=resolved):
            argv = module.profile_arguments(options, settings, self.runtime)
        config = argv[0].removeprefix('--config=')
        managed = options.picker and options.managed_icons and not options.nul_delimited
        raw = data.encode('utf-8') if options.picker else b''
        mapping = {}
        if options.picker:
            rows = module.input_rows(raw, managed=managed, nul_delimited=options.nul_delimited)
            if managed:
                raw, mapping = module.managed_rows(rows, options)
        actual = self.call(['--contract'], dict(settings=settings, args=args, data=data,
                                               resolved=resolved, configPath=config,
                                               fontConfig=Path(config).with_name('base.ini').read_text()))
        self.assertEqual(actual, dict(argv=argv, mode=options.mode, scope=options.scope,
            picker=options.picker, nul=options.nul_delimited, managed=managed,
            mapping={key.decode(): value.decode() for key, value in mapping.items()},
            data=raw.decode(), configName=Path(config).name))

    def test_profile_and_picker_parity(self):
        profiles = sorted((SEED / 'hosts/profiles/desktop').glob('*.env'))
        self.assertTrue(profiles)
        for profile in profiles:
            settings = self.settings(profile.name)
            for args in (['launcher'], ['menu','--output=eDP-1'], ['power-confirm','-o','DP-2']):
                with self.subTest(profile=profile.name, args=args):
                    self.compare_profile(args, settings, 'Choice\n')
        settings = self.settings()
        settings.update(LABWC_FUZZEL_MANAGED_ICONS='1', LABWC_FUZZEL_ROOT_MENU='0',
                        LABWC_FUZZEL_LOG_SCOPE='computer-management')
        cases = [
            (['menu','--prompt','System'], '⮞ Show Timers\nShow Timers\nCancel\n', ''),
            (['action','--prompt=PDF Actions'], "Convert PDF to Plain Text\nMerge Multiple PDF's\n", ''),
            (['computer-management','--prompt=ADB Server'], 'Wait for Any Device (60s)\n', ''),
            (['menu','--dmenu0'], 'first\0second\0', ''),
            (['action','-pSecret','--password'], '', ''),
            (['menu','--output=LVDS1'], 'Back\nBack\n', ''),
        ]
        for args, data, resolved in cases:
            with self.subTest(args=args):
                self.compare_profile(args, settings, data, resolved)
        # Exercise every exact icon table entry and contextual regex ordering.
        labels = list(dict.fromkeys(label for index in range(1,7)
                                    for label in getattr(self.reference, f'ICON_EXACT_{index}')))
        labels += ['Set Performance Profile [Intel]', 'Set Silent Profile [Nvidia]',
                   'No PDF files detected in Downloads, Documents, or Desktop',
                   'Inspect LAN', 'Remove VPN', 'Resize Image', 'Read Metadata',
                   'Show Server Status', 'Restart PipeWire', 'Unknown item']
        for prompt in ('System','DOCX Actions','PDF Actions','Image Actions','ADB Server','Digital Assets'):
            self.compare_profile(['menu','--prompt',prompt], settings, '\n'.join(labels) + '\n')
        self.compare_profile(['menu'], dict(settings, LABWC_FUZZEL_ROOT_MENU='1'), 'Choice\n')
        self.compare_profile(['menu'], dict(settings, LABWC_FUZZEL_PALETTE='computer-management',
                                            WAYLAND_DISPLAY='wayland-7'), 'Choice\n', 'DP-3')
        self.compare_profile(['menu'], dict(settings, WAYBAR_OUTPUT_NAME='eDP-2'), 'Choice\n')

    def test_existing_ini_font_changes_apply_without_recompilation(self):
        base = self.home / '.config/fuzzel/base.ini'
        settings = self.settings()
        fixture = dict(settings=settings, args=['menu'], data='Choice\n', resolved='',
                       configPath=str(base.with_name('menu.ini')))
        size = settings['FUZZEL_DEFAULT_FONT_SIZE']
        for families in ('Example Sans,Example Emoji', 'Other Font,Another Font'):
            data = '[main]\nfont=' + families + '\n'
            base.write_text(data)
            self.compare_profile(['menu'], settings, 'Choice\n')
            result = self.call(['--contract'], dict(fixture, fontConfig=data))
            self.assertIn('--font=' + ','.join(f + ':size=' + size for f in families.split(',')),
                          result['argv'])
        for data in ('[main]\nfont=x:size=99\n', '[main]\nfont=../escape\n',
                     '[main]\nfont=a\nfont=b\n', '[main]\nfont=a,,b\n',
                     '[main]\nfont=' + 'x'*129 + '\n', '[main]\nfont=x\0y\n'):
            self.call(['--contract'], dict(fixture, fontConfig=data), status=2)
            with self.assertRaises(ValueError):
                self.reference.parse_font_families(data.encode())
        self.assertEqual(self.reference.parse_font_families(b'[main]\n'), ['sans-serif', 'emoji'])

    def test_invalid_configuration_and_picker_input(self):
        settings = self.settings()
        fixture = dict(settings=settings, args=['menu'], data='Choice\n', resolved='',
                       configPath=str(self.home / '.config/fuzzel/menu.ini'))
        for args in (['--config=/fixture/unsafe'], ['--font=x'], ['--width=99'],
                     ['--output=DP-1','-oDP-2'], ['--output=../DP-1'],
                     ['menu','--prompt'], ['--unknown']):
            with self.subTest(args=args):
                self.call(['--contract'], dict(fixture, args=args), status=2)
        for value in ('012','99','-1','', '12x'):
            self.call(['--contract'], dict(fixture, settings=dict(settings, FUZZEL_DEFAULT_FONT_SIZE=value)),
                      status=2)
        for data in ('x' * 4097, 'x\n' * 4098, 'a\0icon\x1fother\n', 'x\r\n'):
            self.call(['--contract'], dict(fixture, data=data,
                settings=dict(settings, LABWC_FUZZEL_MANAGED_ICONS='1')), status=2)

    def test_frontend_rejects_configuration_check_before_picker(self):
        settings = self.settings()
        fixture = dict(settings=settings, data='', resolved='',
                       configPath=str(self.home / '.config/fuzzel/menu.ini'))
        for mode in ('launcher', 'menu', 'action', 'computer-management', 'power-confirm'):
            for option in ('--check-config', '--check-config=yes', '--check', '--ch'):
                with self.subTest(mode=mode, option=option):
                    self.call(['--contract'], dict(fixture, args=[mode, option]), status=2)
        accepted = self.call(['--contract'], dict(fixture, args=['menu', '--prompt=--check-config']))
        self.assertIn('--prompt=--check-config', accepted['argv'])

    def test_native_frontend_lifecycle_and_topology_cache(self):
        if os.geteuid() != 0:
            self.skipTest('root-owned synthetic installed configuration required')
        values = self.settings()
        config = self.root / 'desktop.conf'
        # Root-owned rendered configuration, not inherited environment.
        import shlex
        config.write_text(''.join(f'{key}={shlex.quote(value)}\n' for key, value in values.items()
                                  if key.startswith('FUZZEL_') or key == 'LABWC_OUTPUT_INTERNAL_PREFIXES'))
        config.chmod(0o644)
        picker = self.script('fuzzel.py', r'''
import json, os, sys, time
from pathlib import Path
root = Path(os.environ["XDG_RUNTIME_DIR"])
marker = root / "labwc-fuzzel.pid"
deadline = time.monotonic() + 2
while not marker.exists() and time.monotonic() < deadline: time.sleep(0.01)
assert int(marker.read_text()) == os.getpid()
assert any(word == "--output=DP-1" for word in sys.argv)
assert "--log-level=warning" in sys.argv
data = sys.stdin.buffer.read(2097153)
assert len(data) <= 2097152
(root / "seen").write_text(json.dumps({"args":sys.argv[1:], "input":data.decode()}))
print(data.split(b"\n",1)[0].split(b"\0",1)[0].decode())
''')
        resolver = self.script('resolver.py', r'''
import os, sys
from pathlib import Path
assert sys.argv[1:] == ["--menu-output"]
path = Path(os.environ["XDG_RUNTIME_DIR"], "resolves")
with path.open("a") as stream: stream.write("1\n")
print("DP-1")
''')
        directory = self.runtime / 'labwc'
        directory.mkdir(mode=0o700)
        self.own(directory)
        topology = directory / 'output-topology.state'
        topology.write_text('generation1')
        topology.chmod(0o600)
        self.own(topology)
        endpoint = self.runtime / 'wayland-7'
        sock = socket.socket(socket.AF_UNIX)
        self.addCleanup(sock.close)
        sock.bind(str(endpoint))
        self.own(endpoint)
        env = dict(self.env, HOME=str(self.home), WAYLAND_DISPLAY='wayland-7',
                   LABWC_FUZZEL_MANAGED_ICONS='1', FUZZEL_FIXTURE_CONFIG=str(config),
                   FUZZEL_FIXTURE_HOME=str(self.home), FUZZEL_FIXTURE_PICKER=str(picker),
                   FUZZEL_FIXTURE_RESOLVER=str(resolver))
        cache = self.runtime / 'labwc-fuzzel-output.json'
        base = self.home / '.config/fuzzel/base.ini'
        font_size = values['FUZZEL_EXTERNAL_FONT_SIZE']
        for index, generation in enumerate(('generation1', 'generation1', 'generation2')):
            if index:
                # Set a freshly observed timestamp without altering the key:
                # prove reuse/invalidation independent of guest scheduling delays.
                record = json.loads(cache.read_text())
                record['observed'] = time.monotonic_ns()
                cache.write_text(json.dumps(record))
            if topology.read_text() != generation:
                topology.write_text(generation)
            families = ('Example Sans', 'Example Emoji') if index == 0 else ('Other Sans', 'Other Emoji')
            replacement = base.with_name('base.ini.replacement')
            replacement.write_text('[main]\nfont=' + ','.join(families) + '\n', encoding='utf-8')
            replacement.chmod(0o644)
            self.own(replacement)
            os.replace(replacement, base)
            result = subprocess.run([str(self.binary), 'menu', '--prompt', 'System'],
                input=b'Show Timers\nShow Timers\n', capture_output=True, timeout=10,
                env=env, cwd=self.root, **self.identity)
            self.assertEqual((result.returncode, result.stdout), (0,b'Show Timers\n'), result.stderr)
            seen = json.loads((self.runtime / 'seen').read_text())
            self.assertIn('--font=' + ','.join(f + ':size=' + font_size for f in families), seen['args'])
            self.assertIn('Show Timers [2:1]\0icon\x1f', seen['input'])
            self.assertFalse((self.runtime / 'labwc-fuzzel.pid').exists())
            self.assertFalse(list(self.runtime.glob('labwc-fuzzel-menu.*')))
        self.assertEqual((self.runtime / 'resolves').read_text(), '1\n1\n')


class NativeContractGeneration(unittest.TestCase):
    def test_main_menu_has_no_runtime_reference(self):
        source = SEED / 'scripts'
        ui = (source / 'native/labwc-main-ui.nim').read_text()
        worker = (source / 'native/labwc-main-catalog.nim').read_text()
        publication = (source / 'common/modules/target-publication.sh').read_text()
        assets = (source / 'desktop/components/target-assets.sh').read_text()
        self.assertNotIn('labwc-main-menu-reference', ui)
        self.assertIn('startDebug(id, debug, field(catalogField(item, 3)))', worker)
        self.assertIn('labwc-debug-session', worker)
        self.assertIn('scripts/native/main_menu_contract.nim "$native_stage/main_menu_contract.nim" 0600', publication)
        self.assertNotIn("main-menu-data.py", publication)
        self.assertFalse((BIN / "labwc-main-menu.tmpl").exists())
        self.assertNotIn('desktop_stage_role_asset hooks/target/usr/local/bin/desktop/labwc-main-menu.tmpl', assets)
        self.assertIn('remove_target_asset "${DIR_USR_LOCAL_LIBEXEC}/labwc-main-menu-reference"', assets)

    def test_fuzzel_contract_is_private_build_input_not_installed_reference(self):
        source = Path(__file__).resolve().parents[1] / 'scripts'
        publication = (source / 'common/modules/target-publication.sh').read_text()
        assets = (source / 'desktop/components/target-assets.sh').read_text()
        self.assertIn('"$native_stage/fuzzel-data.py" 0600', publication)
        self.assertIn('installer_target_ownership_forget "$native_stage/fuzzel-data.py"', publication)
        self.assertNotIn('desktop_stage_role_asset hooks/target/usr/local/bin/desktop/labwc-fuzzel.tmpl', assets)
        self.assertIn('remove_target_asset "${DIR_USR_LOCAL_LIBEXEC}/labwc-fuzzel-reference"', assets)
        self.assertIn("checked_file(work / 'fuzzel-data.py'", (source / 'native/build-waybar-run.py').read_text())

    def test_native_generation_is_literal_and_refuses_unreviewed_rule_syntax(self):
        module = compiler()
        self.assertFalse(hasattr(module, 'emit_main_menu_contract'))
        fuzzel = rendered('labwc-fuzzel.tmpl')
        self.assertIn('proc iconFor', module.emit_fuzzel_contract(fuzzel))
        with self.assertRaises(ValueError):
            module.emit_fuzzel_contract(fuzzel.replace('exact = ICON_EXACT_1.get(label)',
                                                     'unreviewed_call(label)'))

    def test_main_menu_contract_renders_all_placeholders_via_render_pl(self):
        uid, gid = os.geteuid(), os.getegid()
        identity = {}
        parent = SEED.parents[2]
        if uid == 0:
            uid = gid = 65534
            identity = dict(user=uid, group=gid, extra_groups=[])
            parent = Path('/workspace')
        themes = theme_values()
        paths = compiled_runtime_paths()
        with tempfile.TemporaryDirectory(prefix='menu-render-', dir=parent) as directory:
            checkout = Path(directory)
            root = checkout
            directories = [checkout]
            for part in ('.build', 'validation', 'nim-run', 'run-fixture', 'render-input'):
                root = root / part
                root.mkdir(mode=0o700)
                directories.append(root)
            contract = (NATIVE / 'main_menu_contract.nim').read_bytes()
            payload = {
                'render.pl': (SEED / 'scripts/common/render.pl').read_bytes(),
                'input': contract,
                'paths.map': ''.join(f'{k}={v}\n' for k, v in paths.items()).encode('utf-8'),
                'logging.map': b'',
                'themes.map': ''.join(f'{k}={v}\n' for k, v in themes.items()).encode('utf-8'),
            }
            for leaf, data in payload.items():
                target = root / leaf
                target.write_bytes(data)
                target.chmod(0o600)
            if identity:
                for path in directories + [root / leaf for leaf in payload]:
                    os.chown(path, uid, gid)
            result = subprocess.run(
                ['/usr/bin/perl', '-f', str(root / 'render.pl'),
                 '--native-compile-input', str(root), 'scripts/native/main_menu_contract.nim'],
                cwd=root, env=fixture_env(root), capture_output=True, timeout=30, **identity)
            self.assertEqual(result.returncode, 0, result.stderr)
            text = result.stdout.decode('utf-8')
            self.assertNotIn('__THEME_', text)
            self.assertNotIn('__INSTALLER_', text)
            self.assertIn(f'const defaultMenuIcon = "{themes["FUZZEL_MENU_DEFAULT_ICON_NAME"]}"', text)
            self.assertIn(f'of "Back": "{themes["FUZZEL_MENU_ACTION_BACK_ICON_NAME"]}"', text)
