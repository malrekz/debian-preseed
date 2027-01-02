"""Appearance build inventory and isolated LuaJIT sandbox acceptance."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import ast
import hashlib
import os
import re
import shlex
import shutil
import signal
import subprocess
import tempfile
import unittest

SEED = Path(__file__).resolve().parents[1]
NATIVE = SEED / 'scripts/native/labwc-appearance'
BUILD = SEED / 'scripts/native/build-waybar-run.py'


class CandidateInventory(unittest.TestCase):
    def setUp(self):
        tree = ast.parse(BUILD.read_text(encoding='utf-8'))
        names = {'APPEARANCE_CANDIDATES', 'APPEARANCE_PKGCONFIG', 'CALENDAR_CANDIDATES', 'HARDWARE_OWNERS'}
        self.namespace = {'re': re, 'CALENDAR_CANDIDATES': {}}
        for node in tree.body:
            if isinstance(node, ast.Assign):
                for target in node.targets:
                    if isinstance(target, ast.Name) and target.id in names:
                        self.namespace[target.id] = ast.literal_eval(node.value)
        self.raw = (NATIVE / 'build-inputs.tsv').read_bytes()

        def checked_file(path, maximum):
            self.assertEqual(path.name, 'appearance-build-inputs.tsv')
            self.assertLessEqual(len(self.raw), maximum)
            return self.raw

        self.namespace['checked_file'] = checked_file
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'appearance_build_inputs')
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(BUILD), 'exec'),
             self.namespace)
        self.admit = self.namespace['appearance_build_inputs']

    def test_inventory_owners_and_dependency_boundaries(self):
        rows = [line.split('\t') for line in self.raw.decode('ascii').splitlines()]
        self.assertEqual(len(rows), len({(owner, leaf) for owner, _, leaf in rows}))
        self.assertEqual(set(owner for owner, _, _ in rows),
                         set(self.namespace['APPEARANCE_CANDIDATES']))
        for owner, source, leaf in rows:
            self.assertTrue((SEED / source).is_file(), source)
            self.assertIn(leaf, self.admit(Path('/fixture'), owner))
        shared = [(owner, source) for owner, source, leaf in rows if leaf == 'bounded_json.nim']
        self.assertEqual({owner for owner, _ in shared},
                         set(self.namespace['APPEARANCE_CANDIDATES']) - {'appearance-extension'})
        self.assertEqual({source for _, source in shared}, {'scripts/native/labwc-appearance/bounded_json.nim'})
        self.assertEqual(self.namespace['APPEARANCE_PKGCONFIG'], {
            'appearance-cli': ('gio-unix-2.0',),
            'appearance-editor': ('gtk4',),
            'appearance-extension': ('luajit',),
        })
        extension = set(self.admit(Path('/fixture'), 'appearance-extension'))
        self.assertEqual(extension, {'extension_sandbox.c', 'extension_sandbox.h',
                                     'bounded_transport.c', 'bounded_transport.h'})
        for owner in set(self.namespace['APPEARANCE_CANDIDATES']) - {'appearance-extension'}:
            self.assertTrue(extension.isdisjoint(
                set(self.admit(Path('/fixture'), owner)) - {'bounded_transport.c', 'bounded_transport.h'}))

    def test_exact_input_closure_is_bound_and_rejects_foreign_sources(self):
        tree = ast.parse(BUILD.read_text(encoding='utf-8'))
        wanted = {'add_identity', 'appearance_input_fingerprint', 'input_fingerprint'}
        functions = [node for node in tree.body if isinstance(node, ast.FunctionDef)
                     and node.name in wanted]
        self.assertEqual({node.name for node in functions}, wanted)
        files = {'build.py': b'fixture recipe', 'source.nim': b'fixture main',
                 'appearance-build-inputs.tsv': self.raw}
        owner = 'appearance-editor'
        leaves = self.admit(Path('/fixture'), owner)
        for leaf in leaves:
            files[leaf] = leaf.encode('ascii')

        class Workspace:
            def __truediv__(self, name):
                return Path('/fixture') / name

            def iterdir(self):
                return (Path('/fixture') / name for name in files)

        def checked_file(path, maximum):
            if path.name not in files or not 0 < len(files[path.name]) <= maximum:
                raise ValueError('missing or oversized fixture source')
            return files[path.name]

        namespace = {**self.namespace, 'hashlib': hashlib, 'checked_file': checked_file,
                     'MAX_ARTIFACT': 16 * 1024 * 1024,
                     'native_tuning': lambda _work: ((), b'fixture CPU')}
        exec(compile(ast.Module(body=functions, type_ignores=[]), str(BUILD), 'exec'),
             namespace)
        fingerprint = namespace['input_fingerprint']
        root = Workspace()
        first = fingerprint(root, owner, 'amd64')
        self.assertEqual(first, fingerprint(root, owner, 'amd64'))
        files['cache-key'] = b'cache metadata is not a source input'
        self.assertEqual(first, fingerprint(root, owner, 'amd64'))
        leaf = leaves[0]
        files[leaf] += b'changed'
        second = fingerprint(root, owner, 'amd64')
        self.assertNotEqual(first, second)
        self.assertNotEqual(second, fingerprint(root, owner, 'arm64'))
        saved = files.pop(leaf)
        with self.assertRaises(ValueError):
            fingerprint(root, owner, 'amd64')
        files[leaf] = saved
        for foreign in ('native_app_registry.nim', 'application_profiles.lua', 'extra.h', 'nim.cfg'):
            files[foreign] = b'not owned by appearance'
            with self.assertRaisesRegex(ValueError, 'undeclared appearance build input'):
                fingerprint(root, owner, 'amd64')
            del files[foreign]

    def test_dispatch_preserves_other_native_owners(self):
        tree = ast.parse(BUILD.read_text(encoding='utf-8'))
        function = next(node for node in tree.body if isinstance(node, ast.FunctionDef)
                        and node.name == 'dispatch_native_build')
        calls = []
        class Arguments:
            argv = []
        namespace = {'sys': Arguments, 'APPEARANCE_CANDIDATES': self.namespace['APPEARANCE_CANDIDATES'],
                     'CALENDAR_CANDIDATES': self.namespace['CALENDAR_CANDIDATES'],
                     'HARDWARE_OWNERS': self.namespace['HARDWARE_OWNERS'],
                     'main': lambda: calls.append('ordinary'),
                     'appearance_main': lambda: calls.append('appearance'),
                     'help_main': lambda: calls.append('help')}
        exec(compile(ast.Module(body=[function], type_ignores=[]), str(BUILD), 'exec'),
             namespace)
        for kind in sorted(self.namespace['APPEARANCE_CANDIDATES']):
            Arguments.argv = ['build.py', kind, '/fixture']
            namespace['dispatch_native_build']()
            self.assertEqual(calls.pop(), 'appearance')
        for kind in sorted(self.namespace['CALENDAR_CANDIDATES']):
            Arguments.argv = ['build.py', kind, '/fixture']
            namespace['dispatch_native_build']()
            self.assertEqual(calls.pop(), 'appearance')
        for kind in sorted(self.namespace['HARDWARE_OWNERS']):
            Arguments.argv = ['build.py', kind, '/fixture']
            namespace['dispatch_native_build']()
            self.assertEqual(calls.pop(), 'appearance')
        Arguments.argv = ['build.py', 'help-gtk', '/fixture']
        namespace['dispatch_native_build']()
        self.assertEqual(calls.pop(), 'help')
        for args in ([], ['build.py'], ['build.py', 'appearance-unknown'],
                     ['build.py', 'waybar'], ['build.py', 'sandbox-supervisor'],
                     ['build.py', 'configured-supervisor'], ['build.py', 'session-discover']):
            Arguments.argv = args
            namespace['dispatch_native_build']()
            self.assertEqual(calls.pop(), 'ordinary')
        self.assertEqual(calls, [])

    def test_build_dependencies_are_selected_for_each_desktop_tier(self):
        required = {'libgtk-4-dev', 'libluajit-5.1-dev'}
        for suite in ('trixie', 'forky'):
            for tier in ('base', 'medium', 'full'):
                path = SEED.parent / suite / 'classes/class-select/role/desktop' / (tier + '.cfg')
                packages = next(line for line in path.read_text().splitlines()
                                if line.startswith('d-i pkgsel/include string ')).split()[3:]
                self.assertTrue(required <= set(packages))
                for package in required:
                    self.assertEqual(packages.count(package), 1)
            for path in (SEED.parent / suite / 'classes/class-select/role/server').glob('*.cfg'):
                for line in path.read_text().splitlines():
                    if line.startswith('d-i pkgsel/include string '):
                        self.assertTrue(required.isdisjoint(line.split()[3:]))

    def test_capture_is_private_and_never_promoted_to_runtime(self):
        capture = set(self.admit(Path('/fixture'), 'appearance-capture'))
        self.assertIn('capture_data.nim', capture)
        self.assertIn('runtime_contract.nim', capture)
        self.assertNotIn('editor_async.c', capture)
        self.assertNotIn('extension_sandbox.c', capture)
        for owner in set(self.namespace['APPEARANCE_CANDIDATES']) - {'appearance-capture'}:
            self.assertNotIn('capture_data.nim', self.admit(Path('/fixture'), owner))
        stage = (SEED / 'scripts/desktop/components/appearance.sh').read_text()
        promotion = stage.split('desktop_publish_native_appearance_runtime() (', 1)[1]
        rows = [line.split('|') for line in promotion.splitlines()
                if re.fullmatch(r'[a-z]+\|[a-z_]+\.nim\|.*', line)]
        self.assertEqual({row[0] for row in rows},
                         {'cli', 'greeter', 'worker', 'editor', 'wallpaper', 'extension'})
        self.assertEqual(len(rows), 6)
        self.assertIn('[ "$INSTALLER_HOST_VARIANT" = desktop ]', promotion)
        self.assertNotIn('desktop_appearance_release()', stage)
        self.assertNotIn('desktop_run_appearance_setup defaults', stage)
        self.assertIn("\nnative\nEOF", stage)
        capture_route = stage.split('desktop_capture_appearance_defaults() {', 1)[1].split(
            '# Private installer-only execution', 1)[0]
        self.assertLess(capture_route.index('desktop_run_native_appearance_capture --capture'),
                        capture_route.index('desktop_build_appearance_runtime_candidates'))
        self.assertLess(capture_route.index('desktop_build_appearance_runtime_candidates'),
                        capture_route.index('desktop_publish_native_appearance_runtime'))
        self.assertLess(capture_route.index('desktop_publish_native_appearance_runtime'),
                        capture_route.index('/release-mode'))

    def test_firstboot_and_publish_cover_complete_native_release(self):
        stage = (SEED / 'scripts/desktop/components/appearance.sh').read_text()
        validation = (SEED / 'scripts/firstboot/04-validation.sh.tmpl').read_text()
        guard = validation.split('desktop_appearance_release_matches() (', 1)[1].split(
            'validate_desktop_role() {', 1)[0]
        self.assertIn('fields-pending.json', stage)
        self.assertIn('appearance runtime destination changed before publication', stage)
        self.assertIn('check_command desktop-appearance-release desktop_appearance_release_matches', validation)
        self.assertIn('desktop_native_artifacts_matches', guard)
        for executable in ('labwc-desktop-appearance', 'labwc-appearance-greeter',
                           'labwc-appearance-editor-worker', 'labwc-appearance-native-editor',
                           'labwc-appearance-wallpaper', 'labwc-appearance-extension-worker'):
            self.assertIn(executable, guard)
        self.assertNotIn('appearance-candidates/capture', guard)
        self.assertIn('retired=__INSTALLER_PATH_DIR_PYTHON3_SITE_PACKAGES__/labwc_appearance', guard)
        self.assertIn('[ ! -e "$retired" ] && [ ! -L "$retired" ]', guard)
        self.assertNotIn('reference)', guard)

    def test_invalid_inventory_is_not_admitted(self):
        valid = self.raw
        for invalid in (
            valid + valid.splitlines(keepends=True)[0],
            valid + b'appearance-cli\tscripts/native/../file.nim\tfile.nim\n',
            valid + b'appearance-cli\tscripts/native/labwc-appearance/file.nim\tother.nim\n',
            b'appearance-unknown\tscripts/native/labwc-appearance/file.nim\tfile.nim\n',
            valid + b'appearance-cli\tscripts/native/core/process.nim\tprocess.nim\n',
            valid.replace(b'scripts/native/labwc-appearance/bounded_json.nim',
                          b'scripts/native/core/bounded_json.nim'),
        ):
            self.raw = invalid
            with self.assertRaises(ValueError):
                self.admit(Path('/fixture'), 'appearance-cli')


class NativeBuildAcceptance(unittest.TestCase):
    """Compile the exact owner closures without installing or activating them."""

    SOURCES = {
        'appearance-capture': ('capture_main.nim', 1),
        'appearance-cli': ('cli_main.nim', 1),
        'appearance-greeter': ('root_main.nim', 1),
        'appearance-worker': ('editor_worker.nim', 1),
        'appearance-editor': ('gtk_editor.nim', 64),
        'appearance-wallpaper': ('wallpaper_main.nim', 1),
        'appearance-extension': ('extension_worker.nim', 64),
    }
    PACKAGES = {
        'appearance-cli': ('gio-unix-2.0',),
        'appearance-editor': ('gtk4',),
        'appearance-extension': ('luajit',),
    }

    def setUp(self):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            self.skipTest('requires packaged compiler tools inside the isolated guest')
        temporary = tempfile.TemporaryDirectory(prefix='appearance-build-fixture-')
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.work.chmod(0o755)
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': str(self.work),
                    'TMPDIR': str(self.work), 'TMP': str(self.work),
                    'TEMP': str(self.work), 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
        self.identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
        self.rows = [row.split('\t') for row in (NATIVE / 'build-inputs.tsv').read_text(encoding='ascii').splitlines()]

    def render_contract(self, source, destination):
        # Deliberately nonexistent, fixture-owned runtime roots. Invalid
        # invocation must never depend on an installed desktop or account.
        fixture = self.work / 'uninstalled-target'
        paths = {
            'USR': 'usr', 'USR_SHARE': 'usr/share',
            'USR_LOCAL_SHARE': 'usr/local/share',
            'USR_LOCAL_SHARE_LABWC_APPEARANCE': 'usr/local/share/labwc-appearance',
            'USR_LOCAL_BIN': 'usr/local/bin', 'USR_LOCAL_LIBEXEC': 'usr/local/libexec',
            'ETC': 'etc', 'VAR_LIB': 'var/lib', 'USR_SHARE_BACKGROUNDS': 'usr/share/backgrounds',
        }
        value = source.read_text(encoding='utf-8')
        for marker, relative in paths.items():
            value = value.replace('__INSTALLER_PATH_DIR_' + marker + '__', str(fixture / relative))
        self.assertNotIn('__INSTALLER_', value)
        destination.write_text(value, encoding='utf-8')

    def stage(self, directory, source, leaf):
        target = directory / leaf
        if source.name == 'runtime_contract.nim.tmpl':
            self.render_contract(source, target)
        else:
            shutil.copyfile(source, target)

    def compile(self, directory, source, *, packages=(), defines=()):
        for package in packages:
            minimum = {'gtk4': '4.10', 'luajit': '2.1'}.get(package)
            query = ['--atleast-version=' + minimum] if minimum else ['--exists']
            if subprocess.run(['/usr/bin/pkg-config', *query, package], cwd=directory,
                              env=self.env, timeout=10).returncode:
                self.skipTest('missing packaged development ABI: ' + package)
        binary = directory / ('fixture-' + Path(source).stem)
        command = ['/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on', '--skipParentCfg:on',
                   '--skipProjCfg:on', '--noNimblePath', '--mm:arc', '--threads:off',
                   '-d:release', '-d:useMalloc', '--opt:speed', '--checks:on', '--overflowChecks:on',
                   '--boundChecks:on', '--assertions:on', '--parallelBuild:1',
                   '--passC:-D_GNU_SOURCE', '--passC:-fstack-protector-strong',
                   '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                   '--passC:-I' + str(directory), '--passL:-pie',
                   '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                   '--nimcache:' + str(directory / 'nimcache'), '--out:' + str(binary)]
        command.extend('-d:' + value for value in defines)
        for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
            for package in packages:
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, package],
                                                cwd=directory, env=self.env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
        subprocess.run([*command, str(directory / source)], cwd=directory,
                       env=self.env, timeout=180, check=True)
        binary.chmod(0o755)
        return binary

    def invoke(self, binary, *args, timeout=15, data=b''):
        return subprocess.run([str(binary), *args], input=data, capture_output=True,
                              cwd=binary.parent, env=self.env, timeout=timeout, **self.identity)

    def assert_native_linkage(self, binary, owner):
        dynamic = subprocess.check_output(
            ['/usr/bin/readelf', '--dynamic', '--wide', str(binary)],
            cwd=binary.parent, env=self.env, timeout=10, text=True)
        needed = set(re.findall(r'\(NEEDED\).*?\[([^\]]+)\]', dynamic))
        self.assertTrue(needed, 'expected a dynamically linked native executable')
        self.assertFalse(any(name.startswith('libpython') for name in needed), needed)
        self.assertEqual('libgtk-4.so.1' in needed, owner == 'appearance-editor', needed)
        self.assertEqual('libluajit-5.1.so.2' in needed, owner == 'appearance-extension', needed)
        self.assertNotRegex(dynamic, r'\((?:RPATH|RUNPATH)\)')

    def test_all_owner_closures_compile_and_reject_invalid_invocations(self):
        # Check prerequisites before starting the matrix: a missing optional
        # compiler ABI must not be reported as a successful partial matrix.
        if shutil.which('readelf') != '/usr/bin/readelf':
            self.skipTest('requires packaged readelf inside the isolated guest')
        for package, minimum in (('gtk4', '4.10'), ('luajit', '2.1')):
            if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=' + minimum, package],
                              env=self.env, timeout=10).returncode:
                self.skipTest('missing packaged development ABI: ' + package)
        for owner, (source, expected) in self.SOURCES.items():
            with self.subTest(owner=owner):
                directory = self.work / owner
                directory.mkdir(mode=0o755)
                directory.chmod(0o755)
                for selected, path, leaf in self.rows:
                    if selected == owner:
                        self.stage(directory, SEED / path, leaf)
                self.stage(directory, NATIVE / source, 'source.nim')
                binary = self.compile(directory, 'source.nim', packages=self.PACKAGES.get(owner, ()),
                                      defines=('appearanceInstallerCapture',) if owner == 'appearance-capture' else ())
                self.assert_native_linkage(binary, owner)
                result = self.invoke(binary, '--invalid-appearance-fixture-option')
                self.assertEqual(result.returncode, expected, result.stderr)
                self.assertEqual(result.stdout, b'')
                if owner == 'appearance-extension':
                    result = self.invoke(binary, data=b'return {COLOR_ONE="123456"}')
                    self.assertEqual(result.returncode, 0, result.stderr)
                    self.assertEqual(result.stderr, b'')
                    self.assertEqual(result.stdout, b'appearance-extension-v1\nCOLOR_ONE\t123456\n')

    def test_transport_refuses_auto_reaping_parent_before_spawn(self):
        # The link wrapper records whether the real transport attempts spawn.
        # This fixture never launches a child or uses any installed path.
        source = self.work / 'reaping-probe.c'
        source.write_text(r"""
#include <errno.h>
#include <signal.h>
#include <spawn.h>
#include <sys/types.h>
#include "bounded_transport.h"

static unsigned attempts;
int __wrap_posix_spawn(pid_t *pid, const char *path,
                       const posix_spawn_file_actions_t *actions,
                       const posix_spawnattr_t *attrs,
                       char *const argv[], char *const envp[]) {
    (void)pid; (void)path; (void)actions; (void)attrs; (void)argv; (void)envp;
    ++attempts;
    return EACCES;
}
static int capture(void) {
    char *args[] = {"/nonexistent-fixture-child", 0}, *env[] = {0};
    char out[32], err[32];
    size_t olen = 0, elen = 0;
    int status = -1;
    return ap_capture_command(args, env, "", 0, out, &olen,
                              err, &elen, sizeof out, 1000, &status);
}
int main(void) {
    struct sigaction sa = {0};
    sigemptyset(&sa.sa_mask);
    sa.sa_handler = SIG_IGN;
    if (sigaction(SIGCHLD, &sa, 0) || capture() != -ECHILD || attempts) return 1;
    sa.sa_handler = SIG_DFL;
    sa.sa_flags = SA_NOCLDWAIT;
    if (sigaction(SIGCHLD, &sa, 0) || capture() != -ECHILD || attempts) return 2;
    sa.sa_flags = 0;
    if (sigaction(SIGCHLD, &sa, 0) || capture() != -EACCES || attempts != 1) return 3;
    return 0;
}
""", encoding='ascii')
        binary = self.work / 'reaping-probe'
        subprocess.run(['/usr/bin/gcc', '-O2', '-I' + str(NATIVE), str(source),
                        str(NATIVE / 'bounded_transport.c'), '-Wl,--wrap=posix_spawn',
                        '-o', str(binary)], cwd=self.work, env=self.env, timeout=60, check=True)
        binary.chmod(0o755)
        result = self.invoke(binary)
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_core_protocol_and_recovery_fixtures(self):
        directory = self.work / 'pure'
        directory.mkdir(mode=0o755)
        directory.chmod(0o755)
        # Shared test closure; production binaries above receive only their
        # own declared dependency rows, never this test union.
        for source in NATIVE.iterdir():
            if source.is_file() and source.suffix in ('.nim', '.c', '.h'):
                self.stage(directory, source, source.name)
        # Shared sources are resolved from the reviewed owner inventory, not
        # duplicated in the Appearance directory or globbed from all of core.
        for path, leaf in sorted({(path, leaf) for _, path, leaf in self.rows
                                  if path.startswith('scripts/native/core/')}):
            self.stage(directory, SEED / path, leaf)
        self.render_contract(NATIVE / 'runtime_contract.nim.tmpl', directory / 'runtime_contract.nim')
        data = SEED / 'hooks/target/usr/local/share/desktop/labwc-appearance'
        for leaf in ('catalog.json', 'fields.json.tmpl'):
            shutil.copyfile(data / leaf, directory / leaf)
            (directory / leaf).chmod(0o644)
        for row in (NATIVE / 'anchor-sources.tsv').read_text(encoding='ascii').splitlines():
            leaf, source = row.split('\t')
            target = directory / 'fixture_sources' / leaf
            target.parent.mkdir(parents=True, exist_ok=True)
            # The compiler may run as guest root under a restrictive umask,
            # while the fixture itself runs as an ordinary account.
            for parent in target.parents:
                if parent == directory:
                    break
                parent.chmod(0o755)
            shutil.copyfile(SEED / source, target)
            target.chmod(0o644)
        state = directory / 'fixture_fs'
        state.mkdir(mode=0o700)
        state.chmod(0o700)
        if self.identity:
            os.chown(state, self.identity['user'], self.identity['group'])
        for source in ('core_test.nim', 'preset_test.nim', 'editor_protocol_test.nim',
                       'editor_view_model_test.nim', 'extension_protocol_test.nim',
                       'wallpaper_account_test.nim', 'effects_test.nim'):
            with self.subTest(source=source):
                binary = self.compile(directory, source,
                                      defines=('appearanceTransportFixture',) if source == 'effects_test.nim' else ())
                result = self.invoke(binary, timeout=90)
                self.assertEqual(result.returncode, 0, result.stderr)


class ExtensionSandbox(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        if any(shutil.which(tool) != '/usr/bin/' + tool for tool in ('nim', 'gcc', 'pkg-config')):
            raise unittest.SkipTest('requires packaged compiler tools inside the isolated guest')
        temporary = tempfile.TemporaryDirectory(prefix='appearance-extension-fixture-')
        cls.addClassCleanup(temporary.cleanup)
        cls.work = Path(temporary.name)
        cls.work.chmod(0o755)
        cls.env = {'PATH': '/usr/bin:/bin', 'HOME': str(cls.work),
                   'TMPDIR': str(cls.work), 'TMP': str(cls.work),
                   'TEMP': str(cls.work), 'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
        if subprocess.run(['/usr/bin/pkg-config', '--atleast-version=2.1', 'luajit'],
                          cwd=cls.work, env=cls.env, timeout=10).returncode:
            raise unittest.SkipTest('requires packaged LuaJIT development ABI in isolated guest')
        files = ('extension_worker.nim', 'extension_sandbox.c', 'extension_sandbox.h',
                 'bounded_transport.c', 'bounded_transport.h')
        for name in files:
            shutil.copyfile(NATIVE / name, cls.work / name)
        cflags, libs = [
            shlex.split(subprocess.check_output(['/usr/bin/pkg-config', query, 'luajit'],
                                               cwd=cls.work, env=cls.env, text=True, timeout=10))
            for query in ('--cflags', '--libs')
        ]
        cls.worker = cls.work / 'extension-worker'
        command = ['/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on', '--skipParentCfg:on',
                   '--skipProjCfg:on', '--noNimblePath', '--mm:arc', '--threads:off',
                   '-d:release', '-d:useMalloc', '--opt:speed', '--checks:on', '--overflowChecks:on',
                   '--boundChecks:on', '--assertions:on', '--parallelBuild:1',
                   '--passC:-D_GNU_SOURCE', '--passC:-fstack-protector-strong',
                   '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE',
                   '--passC:-I' + str(cls.work), '--passL:-pie',
                   '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                   '--nimcache:' + str(cls.work / 'nimcache'), '--out:' + str(cls.worker)]
        command.extend('--passC:' + flag for flag in cflags)
        command.extend('--passL:' + flag for flag in libs)
        subprocess.run([*command, str(cls.work / 'extension_worker.nim')],
                       cwd=cls.work, env=cls.env, timeout=180, check=True)
        cls.worker.chmod(0o755)

        # Compile an independent, fixture-only executable using the actual
        # filter. No probe dispatch or bypass is present in the release worker.
        # All forbidden probes use invalid arguments and cannot access a file
        # or create a memory mapping even if filter installation is broken.
        probe = cls.work / 'probe.c'
        probe.write_text(
            '#include "extension_sandbox.c"\n'
            'int main(int argc, char **argv) {\n'
            '    if (argc != 2 || getuid() == 0 || !restrict_syscalls()) return 98;\n'
            '    if (!strcmp(argv[1], "file")) syscall(SYS_openat, -1, "", 0, 0);\n'
            '    else if (!strcmp(argv[1], "exec-map")) syscall(SYS_mmap, 0, 0,\n'
            '        PROT_READ | PROT_EXEC, MAP_PRIVATE | MAP_ANONYMOUS, -1, 0);\n'
            '    else if (!strcmp(argv[1], "file-map")) syscall(SYS_mmap, 0, 0,\n'
            '        PROT_READ, MAP_PRIVATE, -1, 0);\n'
            '    else return 97;\n'
            '    _exit(99);\n'
            '}\n', encoding='ascii')
        cls.probe = cls.work / 'seccomp-probe'
        subprocess.run(['/usr/bin/gcc', '-O2', '-D_GNU_SOURCE', '-fPIE', '-pie',
                        '-Wl,-z,relro,-z,now,-z,noexecstack', *cflags,
                        str(probe), str(cls.work / 'bounded_transport.c'), *libs,
                        '-o', str(cls.probe)], cwd=cls.work, env=cls.env,
                       timeout=60, check=True)
        cls.probe.chmod(0o755)

    def invoke(self, executable, *args, data=b''):
        identity = {'user': 65534, 'group': 65534, 'extra_groups': ()} if os.geteuid() == 0 else {}
        return subprocess.run([str(executable), *args], input=data, capture_output=True,
                              cwd=self.work, env=self.env, timeout=10, **identity)

    def test_valid_table_and_absent_libraries(self):
        script = (b'if os or io or require or load or loadfile or dofile or package or '
                  b'ffi or jit or debug or coroutine or string or table or math or _G '
                  b'then return false end\nreturn {COLOR_ONE="123456", COLOR_TWO="abcdef"}')
        result = self.invoke(self.worker, data=script)
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stderr, b'')
        lines = result.stdout.splitlines()
        self.assertEqual(lines[0], b'appearance-extension-v1')
        self.assertCountEqual(lines[1:], [b'COLOR_ONE\t123456', b'COLOR_TWO\tabcdef'])

    def test_invalid_inputs_and_resource_bounds(self):
        for script in (
            b'', b'\x1bLJ\x02', b'return {COLOR_ONE="123456"}\x00',
            b' ' * (64 * 1024 + 1), b'return {}',
            b'return {COLOR_ONE=123456}', b'return {COLOR_ONE={}}',
            b'return {COLOR_ONE="bad\\nvalue"}', b'return {["bad/key"]="123456"}',
            b'return {COLOR_ONE="123456"}, 2', b'return require("ffi")',
            b'while true do end',
            b'local s="a"; for i=1,28 do s=s..s end; return {COLOR_ONE=s}',
        ):
            with self.subTest(script=script[:48]):
                result = self.invoke(self.worker, data=script)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, b'')

    def test_lua_errors_reject_without_seccomp_death(self):
        for script in (b'return {', b'local missing; return missing()',
                       b'return require("ffi")', b'while true do end'):
            with self.subTest(script=script):
                result = self.invoke(self.worker, data=script)
                self.assertEqual(result.returncode, 1, result.stderr)
                self.assertEqual(result.stdout, b'')
                self.assertEqual(result.stderr, b'')

    def test_filter_kills_forbidden_syscalls(self):
        for name in ('file', 'exec-map', 'file-map'):
            with self.subTest(name=name):
                result = self.invoke(self.probe, name)
                self.assertEqual(result.returncode, -signal.SIGSYS)
                self.assertEqual(result.stdout, b'')

    def test_pass5_appearance_raii_pidfd_and_lua_stack_contracts(self):
        safe_fs = (NATIVE / 'safe_fs.nim').read_text(encoding='utf-8')
        self.assertIn('proc `=destroy`*(tree: Tree) {.raises: [].}', safe_fs)
        self.assertIn('proc `=destroy`*(lease: Lease) {.raises: [].}', safe_fs)
        self.assertNotIn(': var Tree)', safe_fs)
        self.assertNotIn(': var Lease)', safe_fs)
        transport = (NATIVE / 'bounded_transport.c').read_text(encoding='utf-8')
        self.assertIn('SYS_pidfd_open', transport)
        self.assertIn('terminate_and_reap(pid, &pidfd)', transport)
        self.assertIn('ERANGE', transport)
        sandbox = (NATIVE / 'extension_sandbox.c').read_text(encoding='utf-8')
        self.assertIn('lua_checkstack(state, 16)', sandbox)


if __name__ == '__main__':
    unittest.main()
