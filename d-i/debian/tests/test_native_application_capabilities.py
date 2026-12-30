"""Pure application capability plans; never launch or mutate target resources."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import ast
import copy
import importlib.util
import shutil
import subprocess
import tempfile
import unittest

from fixture_render import rendered_path_text, rendered_application_reference, rendered_native_application_policy

SEED = Path(__file__).resolve().parents[1]
NATIVE = SEED / 'scripts/native'
REFERENCE = SEED / 'tests/fixtures/managed-app-reference/labwc_managed_app/profiles.py.tmpl'


def load_module(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def rendered(path):
    return rendered_path_text(path.read_text(encoding='utf-8')).encode('utf-8')


class NativeApplicationCapabilities(unittest.TestCase):
    def setUp(self):
        self.catalog = load_module('native_application_catalog', SEED / 'tests/fixtures/managed-application-catalog-oracle.py')
        self.source = rendered(NATIVE / 'application/profiles.lua')
        self.reference = rendered_application_reference(REFERENCE).encode('utf-8')

    def test_native_data_compiler_exact_policy_projection(self):
        import json
        native = load_module('native_policy_compiler', NATIVE / 'application/policy_compiler.py')
        family = load_module('native_family_parity_oracle', SEED / 'tests/fixtures/managed-application-family-oracle.py')
        data = rendered_native_application_policy(NATIVE / 'application/policy.json').encode('ascii')
        runtime = rendered(REFERENCE.parent / 'runtime.py')
        products = native.compile_policy(self.source, data, families=True, session_environment=True)
        registry = products['native_app_registry.nim'].decode('ascii')
        self.assertIn('needHidraw', registry)
        self.assertIn('needUsbHotplug', registry)
        self.assertIn('needDevops', registry)
        self.assertIn('absoluteMemberIds:', registry)
        self.assertIn('integrationMembers:', registry)
        self.assertEqual(products['native_session_environment_contract.nim'],
                         self.catalog.emit_session_environment(runtime, self.reference).encode('ascii'))
        self.assertEqual(products['native_family_contract.nim'],
                         family.emit_family_contract(runtime, rendered(REFERENCE.parent / 'browsers.py'),
                                                     rendered(REFERENCE.parent / 'electron.py'),
                                                     self.reference).encode('ascii'))
        self.assertEqual(products, native.compile_policy(self.source, data,
                                                         families=True, session_environment=True))
        self.assertEqual(set(native.compile_policy(self.source, data, families=False,
                                                   session_environment=True)),
                         {'native_app_registry.nim', 'native_session_environment_contract.nim'})
        # Duplicate fields, unknown owners, invalid modes and authority
        # injection fail even for a session-only compiler owner.
        with self.assertRaises(ValueError):
            native.compile_policy(self.source, data.replace(b'"schema": 1,', b'"schema": 1, "schema": 1,', 1))
        for mutate in (
            lambda policy: policy['applications'].pop('chromium'),
            lambda policy: policy['applications']['calix'].pop('required_runtime_files'),
            lambda policy: policy['applications']['calix']['required_runtime_files'].append('/home/fixture/private'),
            lambda policy: policy['applications']['calix']['required_runtime_files'].append('/opt/../foreign'),
            lambda policy: policy['applications']['calix']['required_runtime_files'].extend(
                policy['applications']['calix']['required_runtime_files']),
            lambda policy: policy['applications']['calix']['initial_environment'].update(HOME='/foreign'),
            lambda policy: policy['applications']['chatgpt']['resources']['paths'].append('../foreign'),
            lambda policy: policy['applications']['chatgpt']['resources']['absolute_mounts'].append(
                ['/proc', '/proc', 'absoluteRwDirectory']),
            lambda policy: policy['applications']['keepassxc']['state']['directories'].append(['foreign', 511]),
            lambda policy: policy['families']['electron']['code'].update(old_space=2024),
            lambda policy: policy['applications']['agenda']['sandbox']['inner'].append('{dynamic}'),
            lambda policy: policy['applications']['agenda']['graphics'].update(renderer='vulkan'),
        ):
            changed = json.loads(data)
            mutate(changed)
            with self.subTest(mutator=mutate), self.assertRaises(ValueError):
                native.compile_policy(self.source, json.dumps(changed).encode('ascii'),
                                      families=False, session_environment=True)

    def test_required_runtime_file_projection_is_complete(self):
        required = self.catalog.required_runtime_projection(self.reference)
        self.assertEqual({app for app, files in required.items() if files},
                         {'agenda', 'bitwarden', 'calix', 'code', 'filen',
                          'obsidian', 'postman', 'sleek', 'tor-browser'})
        self.assertEqual(len(required['tor-browser']), 6)
        self.assertTrue(required['agenda'][1].endswith('/libgtk-nocsd.so.0'))

    def test_literal_catalog_and_native_membership(self):
        rows = self.catalog.validate_profiles(self.source, self.reference)
        shared = set(self.catalog.legacy_projection(self.reference))
        self.assertNotIn('help', shared)
        self.assertEqual(self.catalog.NATIVE_ONLY_IDS, {'help'})
        self.assertEqual({row['id'] for row in rows}, shared | {'help'})
        help_row = next(row for row in rows if row['id'] == 'help')
        self.assertEqual(help_row['executable'], rendered_path_text(
            '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-help-gtk'))
        self.assertFalse(help_row['gpg'])
        self.assertEqual(help_row['normal_backend'], 'direct')
        duplicate = self.add_fixture_member(self.reference, 'APPS', 'calix', 'help')
        with self.assertRaises(ValueError):
            self.catalog.validate_profiles(self.source, duplicate)
        self.assertEqual({row['id'] for row in rows if row['scope'] != 'managed'}, set())
        self.assertFalse({'discord', 'zoom'} & {row['id'] for row in rows})
        self.assertEqual({row['id'] for row in rows if row['normal_backend'] == 'ram'},
                         {'tor-browser'})
        self.assertEqual(self.catalog.emit_registry(self.source, self.reference),
                         self.catalog.emit_registry(self.source, self.reference))

    def test_initial_environment_is_closed_and_compiled(self):
        projected = self.catalog.initial_environment_projection(self.reference)
        self.assertEqual(set(projected), set(self.catalog.legacy_projection(self.reference)))
        self.assertFalse({'discord', 'zoom'} & set(projected))
        self.assertEqual(dict(projected['qbittorrent'])['QT_STYLE_OVERRIDE'], 'Fusion')
        self.assertTrue(dict(projected['agenda'])['LD_PRELOAD'].endswith('/libgtk-nocsd.so.0'))
        for key in ('HOME', 'LD_AUDIT', 'LABWC_SESSION_OWNER'):
            bad = self.reference.replace(b'"VIVALDI_FFMPEG_AUTO": "0"',
                                         ('"' + key + '": "/foreign"').encode(), 1)
            self.assertNotEqual(bad, self.reference)
            with self.assertRaises(ValueError):
                self.catalog.initial_environment_projection(bad)
        self.assertIn('initialEnvironment:', self.catalog.emit_registry(self.source, self.reference))

    def test_static_graphics_environment_keeps_scope_and_precedence(self):
        runtime = rendered(REFERENCE.parent / 'runtime.py')
        rows = self.catalog.late_environment_projection(runtime, self.reference)
        self.assertEqual(set(rows), set(self.catalog.legacy_projection(self.reference)))
        for modes in rows.values():
            self.assertEqual(set(modes), {'launch', 'intel', 'nvidia'})
            self.assertEqual(dict(modes['intel'])['LIBVA_DRIVER_NAME'], 'iHD')
            self.assertEqual(dict(modes['nvidia'])['GBM_BACKEND'], 'nvidia-drm')
        for app in ('agenda', 'calix'):
            for fields in rows[app].values():
                self.assertEqual(dict(fields)['GSK_RENDERER'], 'cairo')
                self.assertEqual(dict(fields)['GDK_DISABLE'], 'vulkan,gl,egl')
        self.assertTrue(dict(rows['chromium']['nvidia'])['QTWEBENGINE_CHROMIUM_FLAGS'].startswith('--use-gl=angle '))
        self.assertFalse({'discord', 'zoom'} & set(rows))
        self.assertEqual(self.catalog.emit_session_environment(runtime, self.reference),
                         self.catalog.emit_session_environment(runtime, self.reference))
        poisoned = runtime.replace(b'"LIBVA_DRIVER_NAME": "iHD"', b'"LD_PRELOAD": "/foreign"', 1)
        self.assertNotEqual(poisoned, runtime)
        with self.assertRaises(ValueError):
            self.catalog.late_environment_projection(poisoned, self.reference)

    def test_persistent_resource_policy_uses_literal_profiles(self):
        rows = self.catalog.validate_profiles(self.source, self.reference)
        resources = self.catalog.persistent_resource_projection(self.reference)
        self.assertEqual(set(resources), {row['id'] for row in rows
                        if row['normal_backend'] == 'persistent'})
        (paths, preserve, shared, messaging, integration, persistent_binds,
         home_mounts, runtime_mounts, user_media, absolute_mounts, database) = resources['chromium']
        self.assertEqual((messaging, integration, persistent_binds), ((), (), ()))
        self.assertIn(('.config/gtk-3.0', 'homeOptionalRoDirectory'), home_mounts)
        self.assertIn(('Downloads', 'homeOptionalRwDirectory'), home_mounts)
        self.assertEqual(runtime_mounts, (('doc', True, False), ('pipewire-0', False, False),
                                          ('pulse/native', False, False)))
        self.assertTrue(user_media)
        # All persistent web browsers expose the same approved visible data
        # directories and the account-scoped removable media mount.
        for browser in ('chromium', 'microsoft-edge', 'vivaldi', 'mullvad-browser'):
            with self.subTest(browser=browser):
                data = resources[browser]
                self.assertEqual({name for name, kind in data[6] if kind == 'homeOptionalRwDirectory'},
                                 {'Downloads', 'Documents', 'Pictures', 'Desktop', 'Music',
                                  'Public', 'Templates', 'Videos', 'Workspace'})
                self.assertTrue(data[8])
        self.assertEqual(absolute_mounts, (('/etc/opt/chrome', '/etc/opt/chrome', 'absoluteOptionalRo'),))
        self.assertEqual(database, '')
        self.assertIn('.pki/nssdb', paths)
        self.assertIn('.local/share/pki/nssdb', paths)
        self.assertTrue(preserve)
        self.assertEqual(shared, 'labwc-chromium-tmp')
        self.assertNotIn('discord', resources)
        self.assertNotIn('zoom', resources)
        (chatgpt, preserve, shared, messaging, integration, persistent_binds,
         home_mounts, runtime_mounts, user_media, absolute_mounts, database) = resources['chatgpt']
        self.assertEqual(chatgpt, ('.cache/Codex', '.config/Codex',
                                  '.local/share/Codex', '.local/state/Codex'))
        self.assertTrue(preserve)
        self.assertEqual(shared, 'labwc-chatgpt-tmp')
        self.assertIn(('/pool', '/pool', 'absoluteRwDirectory'), absolute_mounts)
        self.assertIn(('/data', '/data', 'absoluteRoDirectory'), absolute_mounts)
        self.assertEqual([destination for _, destination, kind in absolute_mounts
                          if kind == 'absoluteRwPair'],
                         ['/data/codex/log', '/data/codex/usr/home/log'])
        self.assertEqual(resources['qoredb'][-1], 'qoredb')
        self.assertEqual([source for source, _, kind in absolute_mounts if kind == 'absoluteRwPair'],
                         ['/fixture/chatgpt/runtime'] * 2)
        self.assertIn(('.profile.d/71-devops-de.sh', 'homeOptionalRoFile'), home_mounts)
        self.assertIn(('Workspace', 'homeOptionalRwDirectory'), home_mounts)
        self.assertNotIn(('.ssh', 'homeOptionalRwDirectory'), home_mounts)
        self.assertEqual(runtime_mounts, (('doc', True, True), ('pipewire-0', False, True),
                                          ('pulse/native', False, True)))
        (tuta, preserve, shared, messaging, integration, persistent_binds,
         home_mounts, runtime_mounts, user_media, absolute_mounts, database) = resources['tutanota']
        self.assertIn('.config/tutanota-desktop', tuta)
        self.assertFalse(preserve)
        self.assertEqual(shared, 'labwc-tutanota-tmp')
        self.assertIn(('.config/user-dirs.dirs', 'homeRequiredRoFile'), home_mounts)
        self.assertTrue(user_media)
        self.assertTrue(resources['mpv'][8])
        self.assertEqual([destination for _, destination in integration],
                         ['.config', '.local/share/applications', '.local/share/icons'])
        self.assertEqual(persistent_binds, ())
        postman = resources['postman']
        self.assertEqual(postman[4], (('.local/share/Postman/cli-bin', '.local/bin'),))
        self.assertEqual(postman[5], ())
        (bitwarden, preserve, shared, messaging, integration, persistent_binds,
         home_mounts, runtime_mounts, user_media, absolute_mounts, database) = resources['bitwarden']
        self.assertEqual(len(bitwarden), 13)
        self.assertIn('.config/chromium/NativeMessagingHosts', bitwarden)
        self.assertTrue(preserve)
        self.assertEqual(shared, 'labwc-bitwarden-tmp')
        self.assertEqual(len(messaging), 9)
        self.assertTrue(set(messaging) <= set(bitwarden))
        self.assertIn('.mozilla/native-messaging-hosts', messaging)
        compiled = self.catalog.emit_registry(self.source, self.reference)
        self.assertIn('nativePersistentState: true', compiled)
        self.assertIn('messagingPaths: @[".config/chromium/NativeMessagingHosts"', compiled)

    def test_specialized_state_uses_literal_native_policy(self):
        resources = self.catalog.specialized_runtime_projection(self.reference)
        self.assertEqual(set(resources), {'bitwarden', 'keepassxc', 'telegram-desktop'})
        self.assertEqual(resources['bitwarden'], (('.config/autostart',), ()))
        directories, files = resources['keepassxc']
        self.assertIn('Syncthing/keepassxc/backups', directories)
        self.assertEqual(files, (('.config/keepassxc/keepassxc.ini',
                                  rendered_path_text('__INSTALLER_PATH_DIR_USR_LOCAL_SHARE__/keepassxc/keepassxc.ini')),))
        self.assertEqual(resources['telegram-desktop'][1],
                         (('.local/share/TelegramDesktop/log.txt', ''),))
        for before, after in (
            (b'("Syncthing", 0o700)', b'("../escape", 0o700)'),
            (b'("Syncthing", 0o700)', b'("Syncthing", 0o777)'),
            (b'".config/keepassxc/keepassxc.ini"', b'"outside/default.ini"'),
            (b'(".local/share/TelegramDesktop/log.txt", 0o600, None)',
             b'(".local/share/TelegramDesktop/log.txt", 0o600, open("seed"))'),
        ):
            with self.subTest(after=after):
                altered = self.reference.replace(before, after)
                self.assertNotEqual(altered, self.reference)
                with self.assertRaises((ValueError, SyntaxError)):
                    self.catalog.specialized_runtime_projection(altered)
        compiled = self.catalog.emit_registry(self.source, self.reference)
        self.assertIn('runtimeStateFiles: @[(path: ".config/keepassxc/keepassxc.ini"', compiled)

    def test_persistent_tuple_reference_is_data_only(self):
        for before, after in (
            (b'"persistent_paths": CHATGPT_PERSISTENT_PATHS',
             b'"persistent_paths": tuple(CHATGPT_PERSISTENT_PATHS)'),
            (b'*BITWARDEN_NATIVE_MESSAGING_PATHS', b'*UNKNOWN_PATHS'),
            (b'"integration_directory_binds": TUTA_INTEGRATION_DIRECTORY_BINDS',
             b'"integration_directory_binds": list(TUTA_INTEGRATION_DIRECTORY_BINDS)'),
            (b'(".local/share/Postman/cli-bin", ".local/bin")',
             b'("../escape", ".local/bin")'),
            (b'(".local/share/Postman/cli-bin", ".local/bin")',
             b'(".local/share/Postman/cli-bin", "/outside")'),
            (b'"ro_bind_home_optional_files": (".config/user-dirs.dirs",)',
             b'"ro_bind_home_optional_files": ("../escape",)'),
            (b'"rw_bind_home_directories": ("Downloads", "Documents", "Pictures"),',
             b'"rw_bind_home_directories": ("Downloads", "Downloads"),'),
            (b'"runtime_sockets": ("pipewire-0", "pulse/native"),',
             b'"runtime_sockets": ("bus", "pulse/native"),'),
            (b'"required_runtime_directories": ("doc",),',
             b'"required_runtime_directories": ("missing",),'),
            (b'"user_media_directory": True,', b'"user_media_directory": "yes",'),
            (b'"rw_bind_paths": ("/pool",),', b'"rw_bind_paths": ("/",),'),
            (b'"database_state_directory": "qoredb",',
             b'"database_state_directory": "../other",'),
        ):
            with self.subTest(after=after):
                altered = self.reference.replace(before, after)
                self.assertNotEqual(altered, self.reference)
                with self.assertRaises(ValueError):
                    self.catalog.persistent_resource_projection(altered)

    @staticmethod
    def add_fixture_member(source, table_name, original, new, *, value=None):
        """Clone one AST data row, never import or execute a policy module."""
        tree = ast.parse(source)
        table = next(statement.value for statement in tree.body
                     if isinstance(statement, ast.Assign)
                     and any(isinstance(target, ast.Name) and target.id == table_name
                             for target in statement.targets))
        assert isinstance(table, ast.Dict)
        if value is None:
            index = next(i for i, key in enumerate(table.keys)
                         if isinstance(key, ast.Constant) and key.value == original)
            value = copy.deepcopy(table.values[index])
            for node in ast.walk(value):
                if isinstance(node, ast.Constant) and node.value == original:
                    node.value = new
        table.keys.append(ast.Constant(value=new))
        table.values.append(value)
        return ast.unparse(ast.fix_missing_locations(tree)).encode('utf-8')

    @staticmethod
    def add_fixture_profile(source, original, new, *, browser_proxy=False, gpg=False):
        source = source.decode('ascii')
        start = source.index('    {\n      id = "' + original + '",')
        end = source.index('    },', start) + len('    },')
        row = source[start:end]
        for field in ('id',):
            row = row.replace(field + ' = "' + original + '"', field + ' = "' + new + '"')
        if not browser_proxy:
            row = row.replace('browser_proxy = true', 'browser_proxy = false')
        if gpg:
            row = row.replace('gpg = false', 'gpg = true')
        else:
            row = row.replace('gpg = true', 'gpg = false')
        return (source[:end] + '\n' + row + source[end:]).encode('ascii')

    def test_future_literal_application_needs_no_core_family_allowlist(self):
        # The fixture executable is never launched; the same approved path
        # and explicitly declared literal behavior suffice for a new ID.
        source = self.add_fixture_profile(self.source, 'calix', 'fixture-next')
        reference = self.add_fixture_member(self.reference, 'APPS', 'calix', 'fixture-next')
        result = self.catalog.validate_profiles(source, reference)
        self.assertIn('fixture-next', {row['id'] for row in result})
        self.assertEqual(len(result), len(self.catalog.validate_profiles(self.source, self.reference)) + 1)

    def test_future_chromium_and_electron_adapters_are_data_driven(self):
        family = load_module('native_application_family_fixture', SEED / 'tests/fixtures/managed-application-family-oracle.py')
        source, reference = self.source, self.reference
        browsers, electron = rendered(REFERENCE.parent / 'browsers.py'), rendered(REFERENCE.parent / 'electron.py')
        runtime = rendered(REFERENCE.parent / 'runtime.py')
        for original, new in (('chromium', 'fixture-browser'), ('code', 'fixture-electron')):
            source = self.add_fixture_profile(source, original, new)
            reference = self.add_fixture_member(reference, 'APPS', original, new)
            reference = self.add_fixture_member(reference, 'PERSISTENT_SANDBOX_CONFIG', original, new)
        browsers = self.add_fixture_member(browsers, 'BROWSER_PROFILES', 'chromium', 'fixture-browser')
        electron = self.add_fixture_member(electron, 'ELECTRON_PROFILES', 'code', 'fixture-electron')
        electron = self.add_fixture_member(electron, 'ELECTRON_OLD_SPACE_SIZE_MB', 'code',
                                           'fixture-electron', value=ast.Constant(value=1234))
        rows = {row['id']: row for row in self.catalog.validate_profiles(source, reference)}
        self.assertEqual(rows['fixture-browser']['family'], 'chromium')
        self.assertEqual(rows['fixture-electron']['family'], 'electron')
        self.assertFalse(rows['fixture-browser']['browser_proxy'])
        self.assertFalse(rows['fixture-electron']['browser_proxy'])
        contract = family.emit_family_contract(runtime, browsers, electron, reference)
        self.assertIn('of "fixture-browser":', contract)
        self.assertIn('of "fixture-electron":', contract)
        self.assertIn('oldSpace: 1234', contract)
        self.assertEqual(contract, family.emit_family_contract(runtime, browsers, electron, reference))
        # A mismatched constructor cannot silently select another mode.
        old = b"electron_args('fixture-electron', 'nvidia')"
        bad = reference.replace(old, b"electron_args('fixture-electron', 'intel')", 1)
        self.assertNotEqual(bad, reference)
        with self.assertRaises(ValueError):
            family.emit_family_contract(runtime, browsers, electron, bad)
        # A catalog-only proxy flag is not an implicit CONNECT permission.
        unauthorized = self.add_fixture_profile(self.source, 'chromium', 'fixture-browser', browser_proxy=True)
        reference_without_proxy = self.add_fixture_member(self.reference, 'APPS', 'chromium', 'fixture-browser')
        reference_without_proxy = self.add_fixture_member(reference_without_proxy, 'PERSISTENT_SANDBOX_CONFIG',
                                                         'chromium', 'fixture-browser')
        with self.assertRaises(ValueError):
            self.catalog.validate_profiles(unauthorized, reference_without_proxy)

    def test_no_lua_execution_or_capability_escalation(self):
        for bad in (b'return os.execute("fixture")', b'return {x = function() end}',
                    b'return {x = true, x = false}', b'return {x = 01}',
                    b'return {x = "a" .. "b"}', b'return {} return {}',
                    b'return ' + b'{'*20 + b'}'*20):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                self.catalog.parse_lua(bad)
        for old, new in ((b'pure_privacy = false', b'pure_privacy = true'),
                         (b'scope = "managed"', b'scope = "compatibility"'),
                         (b'game_devices = false,', b'game_devices = false, private_clipboard = false,'),
                         (b'family = "gtk"', b'family = "private-xwayland"'),
                         (b'family = "gtk"', b'family = "electron"'),
                         (b'gpg = false', b'gpg = true'),
                         (b'browser_proxy = false', b'browser_proxy = true'),
                         (b'usb = false', b'usb = true'),
                         (b'id = "help"', b'id = "unknown"'),
                         (b'id = "help",', b'id = "help", privacy_network_id = "other",'),
                         (b'labwc-help-gtk"', b'labwc-other-gtk"')):
            changed = self.source.replace(old, new, 1)
            self.assertNotEqual(changed, self.source)
            with self.subTest(old=old), self.assertRaises(ValueError):
                self.catalog.validate_profiles(changed, self.reference)


class NativeApplicationProduction(unittest.TestCase):
    """Native build and admission tests have no legacy runtime fixture setup."""

    def setUp(self):
        self.source = rendered(NATIVE / 'application/profiles.lua')

    def test_registry_generation_without_legacy_package(self):
        from unittest.mock import patch

        compiler = load_module('native_application_registry_builder', NATIVE / 'build-waybar-run.py')
        with tempfile.TemporaryDirectory(prefix='native-app-registry-') as name:
            work = Path(name)
            sources = {
                'application_policy_compiler.py': rendered(NATIVE / 'application/policy_compiler.py'),
                'application_profiles.lua': self.source,
                'application_policy.json': rendered_native_application_policy(
                    NATIVE / 'application/policy.json').encode('ascii'),
            }
            for leaf, data in sources.items():
                (work / leaf).write_bytes(data)
            outputs = {'native_app_registry.nim', 'native_family_contract.nim',
                       'native_session_environment_contract.nim'}
            self.assertEqual({path.name for path in work.iterdir()}, set(sources))
            # The guest fixture does not install or grant root ownership to
            # these inputs. Exercise the real compilation driver and atomic
            # writer; mock only its source-file authentication boundary.
            with patch.object(compiler, 'checked_file',
                              side_effect=lambda path, maximum=65536: path.read_bytes()):
                compiler.prepare_application_registry(work, families=True, session_environment=True)
                self.assertEqual({path.name for path in work.iterdir()}, set(sources) | outputs)
                first = {leaf: (work / leaf).read_bytes() for leaf in outputs}
                self.assertTrue(all(first.values()))
                compiler.prepare_application_registry(work, families=True, session_environment=True)
                self.assertEqual(first, {leaf: (work / leaf).read_bytes() for leaf in outputs})

                # The two log aliases must be concrete in the compiled registry.
                for destination in ('/data/codex/log', '/data/codex/usr/home/log'):
                    self.assertIn(
                        ('(source: "/fixture/chatgpt/runtime", destination: "' + destination
                         + '", kind: absoluteRwPair)').encode('ascii'),
                        first['native_app_registry.nim'])
                self.assertTrue(all(b'__INSTALLER_' not in data for data in first.values()))

                # Bypass only the fixture renderer to reproduce a failed handoff.
                policy = sources['application_policy.json']
                self.assertEqual(policy.count(b'/fixture/chatgpt/runtime'), 2)
                unresolved = policy.replace(b'/fixture/chatgpt/runtime',
                                            b'__INSTALLER_LOG_CHATGPT_RUNTIME_DIR__')
                (work / 'application_policy.json').write_bytes(unresolved)
                with self.assertRaisesRegex(ValueError, 'invalid rendered native policy string'):
                    compiler.prepare_application_registry(work, families=True, session_environment=True)
                self.assertEqual(first, {leaf: (work / leaf).read_bytes() for leaf in outputs})
                self.assertEqual({path.name for path in work.iterdir()}, set(sources) | outputs)

                (work / 'application_policy.json').write_bytes(b'{"schema": 1, "schema": 1}')
                with self.assertRaises(ValueError):
                    compiler.prepare_application_registry(work, families=True, session_environment=True)
                self.assertEqual(first, {leaf: (work / leaf).read_bytes() for leaf in outputs})
                self.assertEqual({path.name for path in work.iterdir()}, set(sources) | outputs)

    def test_managed_owners_production_compiler_and_admission(self):
        # Use the real installer's literal staging blocks, not a second
        # hand-maintained module list or a directory containing every source.
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged native build tools in isolated guest')
        import platform
        import re
        from unittest.mock import patch
        from native_compile_fixture import strict_native_build

        arch = {'x86_64': 'amd64', 'aarch64': 'arm64'}.get(platform.machine())
        if arch is None:
            self.skipTest('unsupported native installer architecture')
        recipe = NATIVE / 'build-waybar-run.py'
        compiler = load_module('managed_application_production_compiler', recipe)
        publisher = (SEED / 'scripts/common/modules/target-publication.sh').read_text()
        owners = (
            'payload-gate', 'configured-payload', 'session-discover', 'session-dispatch',
            'private-xwayland', 'podman-acquire', 'gpu-select',
            'credential-gate', 'dbus-proxy-start', 'managed-lease', 'veth-firewall-policy', 'sandbox-supervisor',
            'configured-supervisor', 'torrent-storage', 'proxy-supervisor',
        )
        self.assertTrue(set(owners) <= set(compiler.PURE_POLICY_SELF_TEST_OWNERS))
        blocks = re.findall(r'^  if (.*); then\n((?:    installer_asset_batch_add plain [^\n]+\n)+)  fi$',
                            publisher, re.M)
        for kind in owners:
            with self.subTest(kind=kind), tempfile.TemporaryDirectory(prefix=kind + '-') as name:
                work = Path(name)
                entry = re.search(r'^    ' + re.escape(kind) + r'\)\n      native_source=(\S+)$',
                                  publisher, re.M)
                self.assertIsNotNone(entry)
                sources = {'build.py': recipe, 'source.nim': SEED / entry[1]}
                for condition, block in blocks:
                    selected = re.findall(r'\[ "\$native_kind" = ([a-z-]+) \]', condition)
                    if kind not in selected:
                        continue
                    self.assertEqual(condition, ' || '.join('[ "$native_kind" = ' + owner + ' ]'
                                                            for owner in selected))
                    for line in block.splitlines():
                        row = re.fullmatch(r'    installer_asset_batch_add plain (\S+) "\$native_stage/([A-Za-z0-9._-]+)" 0600 \|\| exit \$\?',
                                           line)
                        self.assertIsNotNone(row, line)
                        self.assertNotIn(row[2], sources)
                        sources[row[2]] = SEED / row[1]
                for leaf, path in sources.items():
                    data = (rendered_native_application_policy(path).encode('ascii')
                            if leaf == 'application_policy.json' else rendered(path))
                    self.assertNotIn(b'__' + b'INSTALLER_', data, str(path))
                    (work / leaf).write_bytes(data)
                self.assertFalse(set(sources) & {
                    'application_reference.py', 'application_catalog.py', 'family_runtime.py',
                    'family_catalog.py', 'family_browsers.py', 'family_electron.py',
                })
                session_environment = kind in ('session-discover', 'session-dispatch')
                with patch.object(compiler, 'checked_file',
                                  side_effect=lambda path, maximum=65536: path.read_bytes()):
                    if kind in ('payload-gate', 'sandbox-supervisor', 'configured-supervisor',
                                'session-discover', 'session-dispatch'):
                        compiler.prepare_application_registry(
                            work, families=not session_environment,
                            session_environment=session_environment)
                    self.assertEqual(set(compiler.native_input_names(work, kind)),
                                     {path.name for path in work.iterdir()})
                    first = compiler.input_fingerprint(work, kind, arch)
                    self.assertEqual(first, compiler.input_fingerprint(work, kind, arch))
                release = strict_native_build(compiler, work, kind)
                compiler.verify_elf(release, arch, kind)
                compiler.executable_admission_smoke(release, work, kind)
                compiler.appearance_smoke(release, work, kind)
                if kind == 'veth-firewall-policy':
                    def project(data):
                        return subprocess.run([str(release), '--project'], input=data,
                                              cwd=work, env=compiler.environment(work),
                                              capture_output=True, timeout=6)
                    accepted = project(b'return {}' + b' ' * (65536 - len(b'return {}')))
                    self.assertEqual((accepted.returncode, accepted.stdout), (0, b'{}\n'))
                    for invalid in (b'', b'return {}' + b' ' * 65536,
                                    b'return {}\x00', b'return {} return {}'):
                        with self.subTest(policy_bytes=len(invalid)):
                            rejected = project(invalid)
                            self.assertNotEqual(rejected.returncode, 0)
                            self.assertEqual(rejected.stdout, b'')
                    # Exec preserves an explicitly ignored SIGCHLD. The
                    # evaluator must not acquire an unproven child PID.
                    for setup in ('import signal; signal.signal(signal.SIGCHLD, signal.SIG_IGN)',
                                  'os.close(0)'):
                        rejected = subprocess.run(
                            ['/usr/bin/python3', '-I', '-B', '-c',
                             'import os, sys; ' + setup + '; os.execv(sys.argv[1], sys.argv[1:])',
                             str(release), '--project'], input=b'return {}',
                            cwd=work, env=compiler.environment(work),
                            capture_output=True, timeout=6)
                        self.assertNotEqual(rejected.returncode, 0)
                        self.assertEqual(rejected.stdout, b'')

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'packaged native compiler required in the isolated guest')
    def test_native_scope_and_mode_plans(self):
        compiler = load_module('native_application_plan_compiler', NATIVE / 'build-waybar-run.py')
        with tempfile.TemporaryDirectory(prefix='native-app-plan-') as name:
            work = Path(name)
            for source, target in (('capabilities.nim', 'native_app_capabilities.nim'),
                                   ('launch_plan.nim', 'native_app_plan.nim')):
                (work / target).write_bytes((NATIVE / 'application' / source).read_bytes())
            policy = load_module('native_application_policy_fixture', NATIVE / 'application/policy_compiler.py')
            products = policy.compile_policy(self.source, rendered_native_application_policy(
                NATIVE / 'application/policy.json').encode('ascii'), families=False)
            (work / 'native_app_registry.nim').write_bytes(products['native_app_registry.nim'])
            (work / 'source.nim').write_text('''import native_app_capabilities, native_app_registry, native_app_plan
proc require(condition: bool) =
  if not condition: quit(1)
proc rejected(scope: EntrypointScope; id: string; mode: LaunchMode; context: RuntimeContext): bool =
  try: discard buildLaunchPlan(scope, id, mode, context)
  except ValueError: return true
  false
var context = RuntimeContext(defaultMode: modeLaunch, intelAvailable: true,
  nvidiaAvailable: true, networkPolicyEnabled: true)
for profile in applicationProfiles:
  context.availableExecutables.add(profile.executable)
  context.availableExecutables.add(profile.privacyExecutable)
  for candidate in profile.candidates: context.availableExecutables.add(candidate)
  for candidate in profile.privacyCandidates: context.availableExecutables.add(candidate)
for profile in applicationProfiles:
  for mode in [modeAuto, modeLaunch, modeIntel, modeNvidia]:
    let plan = buildLaunchPlan(profile.scope, profile.id, mode, context)
    require(applicationId(plan) == profile.id)
    require(selectedFamily(plan) == profile.family)
    require(selectedBackend(plan) == profile.normalBackend)
    require(selectedDisplay(plan) == displayWayland)
  if profile.purePrivacy:
    let plan = buildLaunchPlan(profile.scope, profile.id, modePurePrivacy, context)
    require(selectedGraphics(plan) == graphicsNoDevice)
    require(selectedIdentity(plan) == identitySynthetic)
    let normal = buildLaunchPlan(profile.scope, profile.id, modeLaunch, context)
    require(selectedNetwork(plan) == selectedNetwork(normal))
    require(selectedNetworkId(plan) == selectedNetworkId(normal))
    require(requiredResources(plan) - {needPrimaryGpg, needWorkspace} == {})
    require((needWorkspace in requiredResources(plan)) == (needWorkspace in profile.needs))
  else:
    require(rejected(profile.scope, profile.id, modePurePrivacy, context))
  let temporaryPlan = buildLaunchPlan(profile.scope, profile.id, modeTemporary, context)
  require(selectedNetwork(temporaryPlan) == networkHost)
  require(selectedBus(temporaryPlan) == busFiltered)
  require(selectedStorage(temporaryPlan) == storagePrivateTmpfs)
  require(selectedGraphics(temporaryPlan) == graphicsIntel)
let privacy = buildLaunchPlan(scopeManaged, "qbittorrent", modePurePrivacy, context)
require(selectedNetworkId(privacy) == "qbittorrent")
let codePrivacy = buildLaunchPlan(scopeManaged, "code", modePurePrivacy, context)
require(requiredResources(codePrivacy) == {needWorkspace})
let bitwardenPrivacy = buildLaunchPlan(scopeManaged, "bitwarden", modePurePrivacy, context)
require(requiredResources(bitwardenPrivacy) == {needPrimaryGpg})
let keepass = buildLaunchPlan(scopeManaged, "keepassxc", modeLaunch, context)
require(needPrimaryGpg in requiredResources(keepass))
let torrent = buildLaunchPlan(scopeManaged, "qbittorrent", modeLaunch, context)
require(selectedLifecycle(torrent) == lifecycleDedicated)
require(selectedNetwork(torrent) == selectedNetwork(privacy))
require(selectedNetworkId(torrent) == selectedNetworkId(privacy))
let tor = buildLaunchPlan(scopeManaged, "tor-browser", modeLaunch, context)
require(selectedStorage(tor) == storageRamRequired)
context.temporaryAcceleration = modeNvidia
let temporaryNvidia = buildLaunchPlan(scopeManaged, "chromium", modeTemporary, context)
require(selectedArgumentMode(temporaryNvidia) == modeNvidia)
require(selectedGraphics(temporaryNvidia) == graphicsNvidia)
require(selectedBackend(temporaryNvidia) == backendTemporary)
context.temporaryAcceleration = modeLaunch
require(selectedGraphics(buildLaunchPlan(scopeManaged, "chromium", modeTemporary, context)) == graphicsDefault)
context.temporaryAcceleration = modePurePrivacy
require(rejected(scopeManaged, "chromium", modeTemporary, context))
context.temporaryAcceleration = modeAuto
let help = buildLaunchPlan(scopeManaged, "help", modeLaunch, context)
require(needPrimaryGpg notin requiredResources(help))
let chat = buildLaunchPlan(scopeManaged, "chatgpt", modeLaunch, context)
require(needDevops in requiredResources(chat))
require(selectedIdentity(chat) == identitySynthetic)
require(selectedNetwork(chat) == networkLeaseRequired)
require(selectedNetworkId(chat) == "chatgpt")
require(selectedLifecycle(chat) == lifecycleSupervised)
let chromium = buildLaunchPlan(scopeManaged, "chromium", modeLaunch, context)
require(needUsbHotplug in requiredResources(chromium))
require(needHidraw in requiredResources(chromium))
require(needDevops notin requiredResources(chromium))
let ledger = buildLaunchPlan(scopeManaged, "ledger-live", modeLaunch, context)
require(needPrimaryGpg in requiredResources(ledger))
require(needUsb in requiredResources(ledger))
require(needUsbHotplug in requiredResources(ledger))
require(needHidraw in requiredResources(ledger))
context.networkPolicyEnabled = false
require(selectedNetwork(buildLaunchPlan(scopeManaged, "chatgpt", modeLaunch, context)) == networkOffline)
require(selectedNetwork(buildLaunchPlan(scopeManaged, "chromium", modeLaunch, context)) == networkOffline)
require(selectedNetwork(buildLaunchPlan(scopeManaged, "chromium", modePurePrivacy, context)) == networkOffline)
require(selectedNetwork(buildLaunchPlan(scopeManaged, "help", modeLaunch, context)) == networkOffline)
require(selectedNetwork(buildLaunchPlan(scopeManaged, "qbittorrent", modeLaunch, context)) == networkOffline)
context.nvidiaAvailable = false
# Graceful GPU fallback by default (fallbackSoftware = true), strict rejection when fallbackSoftware = false.
let fallbackNvidia = buildLaunchPlan(scopeManaged, "chromium", modeNvidia, context)
require(selectedGraphics(fallbackNvidia) == graphicsIntel)
var rejectPolicy = defaultEffectiveGraphics(profileFor(scopeManaged, "chromium"), modeNvidia)
rejectPolicy.fallbackSoftware = false
var strictNvidiaRejected = false
try:
  discard buildLaunchPlan(scopeManaged, "chromium", modeNvidia, context,
                          hasGraphicsPolicy = true, graphicsPolicy = rejectPolicy)
except ValueError:
  strictNvidiaRejected = true
require(strictNvidiaRejected)
context.intelAvailable = false
let fallbackTemp = buildLaunchPlan(scopeManaged, "chromium", modeTemporary, context)
require(selectedGraphics(fallbackTemp) == graphicsDefault)
var strictTempRejected = false
try:
  discard buildLaunchPlan(scopeManaged, "chromium", modeTemporary, context,
                          hasGraphicsPolicy = true, graphicsPolicy = rejectPolicy)
except ValueError:
  strictTempRejected = true
require(strictTempRejected)
require(rejected(scopeManaged, "unknown", modeLaunch, context))
context.availableExecutables = @[]
require(rejected(scopeManaged, "chromium", modeLaunch, context))
''', encoding='utf-8')
            executable = compiler.build(work, 'application-capability-fixture')
            completed = subprocess.run([str(executable)], cwd=work,
                env=compiler.environment(work), capture_output=True, timeout=5)
            self.assertEqual(completed.returncode, 0, completed.stderr)
            self.assertFalse(completed.stdout)
