"""Isolated native Help acceptance. No installed desktop or host services."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import ast
import importlib.util
import json
import os
import re
import shlex
import shutil
import subprocess
import tempfile
import unittest

from help_launch_vectors import LAUNCH_CASES, LOCAL_CASES, USAGE

SEED = Path(__file__).resolve().parents[1]
NATIVE = SEED / 'scripts/native/labwc-help'
BUILD = SEED / 'scripts/native/build-waybar-run.py'
ASSETS = SEED / 'hooks/target/usr/local/share/desktop/labwc-help'


def help_compiler():
    # The installer-only module has no import-time installer action.
    # This fixture is gated by require_test_isolation above.
    spec = importlib.util.spec_from_file_location('help_native_compiler_fixture', BUILD)
    builder = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(builder)
    return builder


class HelpCandidateInventory(unittest.TestCase):
    def test_exact_owner_and_documentation_closure(self):
        tree = ast.parse(BUILD.read_text(encoding='utf-8'))
        owner = next(ast.literal_eval(node.value) for node in tree.body
                     if isinstance(node, ast.Assign) and any(
                         isinstance(target, ast.Name) and target.id == 'HELP_BUILD_INPUTS'
                         for target in node.targets))
        rows = [line.split('\t') for line in (NATIVE / 'build-inputs.tsv').read_text().splitlines()]
        self.assertEqual(len(rows), len(owner))
        self.assertEqual({name for name, _, _ in rows}, {'help-gtk'})
        self.assertEqual({leaf: source for _, source, leaf in rows}, owner)
        self.assertEqual(owner['bounded_json.nim'], 'scripts/native/labwc-appearance/bounded_json.nim')
        appearance_rows = (SEED / 'scripts/native/labwc-appearance/build-inputs.tsv').read_text().splitlines()
        self.assertEqual({row.split('\t')[1] for row in appearance_rows
                          if row.endswith('\tbounded_json.nim')}, {owner['bounded_json.nim']})
        self.assertFalse((SEED / 'scripts/native/core/bounded_json.nim').exists())
        # Calendar's independent native source owners may be present after
        # integration. Their hierarchical closure must remain valid and
        # must reuse the exact same parser, not a duplicate implementation.
        calendar = SEED / 'scripts/native/calendar/build-inputs.tsv'
        if calendar.is_file():
            calendar_rows = [line.split('\t') for line in calendar.read_text().splitlines()]
            shared = [(source, leaf) for _, source, leaf in calendar_rows
                      if Path(leaf).name == 'bounded_json.nim']
            self.assertTrue(shared)
            self.assertEqual({source for source, _ in shared}, {owner['bounded_json.nim']})
            for _, source, leaf in calendar_rows:
                self.assertTrue((SEED / source).is_file(), source)
                self.assertEqual(source, 'scripts/native/' + leaf)
        for _, source, leaf in rows:
            self.assertTrue((SEED / source).is_file(), source)
            self.assertEqual(Path(source).name.removesuffix('.tmpl'), leaf)
        catalog = json.loads((ASSETS / 'catalog.json.tmpl').read_text())
        self.assertEqual({entry['file'] for entry in catalog['articles']},
                         {str(p.relative_to(ASSETS)) for p in (ASSETS / 'articles').glob('*.json')})
        self.assertEqual(len(catalog['categories']), 8)
        self.assertEqual(len(catalog['articles']), 52)
        self.assertEqual(len(catalog['featured']), 5)


    def test_exact_native_dependency_contract(self):
        builder = help_compiler()

        def table(names):
            return '\n'.join(' 0x0000000000000001 (NEEDED) Shared library: [' + name + ']'
                             for name in names)

        gui = ['libc.so.6', 'libgtk-4.so.1', 'libadwaita-1.so.0',
               'libgio-2.0.so.0', 'libgobject-2.0.so.0',
               'libglib-2.0.so.0', 'libpango-1.0.so.0']
        self.assertEqual(builder.help_dynamic_dependencies(table(gui)), frozenset(gui))
        optional = gui + ['libm.so.6', 'libgraphene-1.0.so.0']
        self.assertEqual(builder.help_dynamic_dependencies(table(optional)), frozenset(optional))
        self.assertEqual(builder.help_dynamic_dependencies(table(['libc.so.6', 'libm.so.6']), audit=True),
                         {'libc.so.6', 'libm.so.6'})
        for invalid in (table(gui[:-1]), table(gui + [gui[0]]),
                        table(gui + ['/private/libfixture.so']),
                        table(gui + ['libpython3.13.so.1.0']),
                        table(gui + ['libluajit-5.1.so.2']),
                        table(gui + ['liblua5.4.so.0']),
                        table(gui + ['libfixture.so.1']),
                        table(gui + ['libgtk-3.so.0']),
                        table(gui + ['libcurl.so.4']),
                        table(gui) + '\n 0x000000000000001d (RUNPATH) Library runpath: [/private]',
                        table(gui) + '\n (AUDIT) Audit library: [libfixture.so.1]',
                        table(gui) + '\n (DEPAUDIT) Dependency audit library: [libfixture.so.1]',
                        table(gui) + '\n (FILTER) Filter library: [libfixture.so.1]',
                        table(gui) + '\n (AUXILIARY) Auxiliary library: [libfixture.so.1]',
                        table(gui) + '\n (TEXTREL) 0x0',
                        table(gui) + '\n (NEEDED) malformed'):
            with self.subTest(dynamic=invalid), self.assertRaises(ValueError):
                builder.help_dynamic_dependencies(invalid)
        for invalid in (table([]), table(['libc.so.6', 'libgtk-4.so.1']),
                        table(['libc.so.6', 'libglib-2.0.so.0']),
                        table(['libc.so.6', 'libluajit-5.1.so.2'])):
            with self.subTest(auditor=invalid), self.assertRaises(ValueError):
                builder.help_dynamic_dependencies(invalid, audit=True)


    def test_role_receipt_rejects_skipped_ambiguous_and_missing_results(self):
        from validate import HELP_ROLE_SELECTORS, help_role_outcomes
        native = 'test_help_native_candidates_20261206.HelpNativeAcceptance.'
        self.assertIn(native + 'test_native_release_verifier_accepts_only_the_published_generation',
                      HELP_ROLE_SELECTORS['root'])
        self.assertIn(native + 'test_private_state_storage_faults_and_conflicts',
                      HELP_ROLE_SELECTORS['ordinary'])
        self.assertIn(native + 'test_native_help_capture_shutdown_and_fault_cleanup',
                      HELP_ROLE_SELECTORS['ordinary'])
        case = 'test_fixture.Example.test_one'
        passed = f'test_one ({case}) ... ok\n'
        summary = '\nRan 1 test in 0.001s\n\nOK\n'
        self.assertTrue(help_role_outcomes(passed + summary, (case,))['accepted'])
        for bad in (passed + passed + summary,
                    passed.replace('... ok', "... skipped 'wrong identity'") +
                    summary.replace('OK', 'OK (skipped=1)'),
                    passed.replace('... ok', '... FAIL') + summary,
                    summary):
            self.assertFalse(help_role_outcomes(bad, (case,))['accepted'])
        self.assertFalse(help_role_outcomes(passed + summary, (case + '_missing',))['accepted'])


class HelpNativeAcceptance(unittest.TestCase):
    PACKAGES = ('gtk4', 'libadwaita-1', 'gio-2.0', 'pango')

    def setUp(self):
        for tool in ('nim', 'gcc', 'pkg-config', 'readelf', 'glib-compile-resources'):
            if shutil.which(tool) != '/usr/bin/' + tool:
                self.skipTest('requires packaged ' + tool + ' inside the isolated guest')
        # The real verifier rejects privileged roots below writable ancestors,
        # including a sticky /tmp. The checked isolation gate owns this
        # exact private root HOME; never loosen production ancestry checks.
        parent = Path('/workspace/home/0') if os.geteuid() == 0 else None
        temporary = tempfile.TemporaryDirectory(prefix='help-native-fixture-', dir=parent)
        self.addCleanup(temporary.cleanup)
        self.work = Path(temporary.name)
        self.work.chmod(0o755)
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': str(self.work),
                    'TMPDIR': str(self.work), 'TMP': str(self.work), 'TEMP': str(self.work),
                    'LC_ALL': 'C', 'SOURCE_DATE_EPOCH': '0'}
        # The approved rootless fixture drops ALL capabilities, including
        # SETUID/SETGID/CHOWN. Pure tests and local CLI checks are safe at its
        # current uid. Actual ordinary-account state tests must be started by
        # the disposable fixture owner as an ordinary account, not by trying
        # to acquire or restore a capability here.
        self.identity = {}
        for row in (NATIVE / 'build-inputs.tsv').read_text(encoding='ascii').splitlines():
            owner, source, leaf = row.split('\t')
            self.assertEqual(owner, 'help-gtk')
            path = SEED / source
            if path.name in ('runtime_contract.nim.tmpl', 'account.nim'):
                # Render every shared account path into the nonexistent
                # fixture tree; never let a test discover the installed host.
                paths = {'USR_LOCAL_SHARE_LABWC_HELP': 'uninstalled-data',
                         'RUN_USER': 'run/user', 'HOME': 'home', 'USR_LOCAL_SBIN': 'usr/local/sbin',
                         'USR_LOCAL_BIN': 'usr/local/bin', 'USR': 'usr',
                         'ETC': 'etc', 'PROC': 'proc', 'SYS': 'sys'}
                value = path.read_text()
                for marker, relative in paths.items():
                    value = value.replace('__INSTALLER_PATH_DIR_' + marker + '__',
                                          str(self.work / relative))
                self.assertNotIn('__INSTALLER_', value)
                (self.work / leaf).write_text(value)
            else:
                shutil.copyfile(path, self.work / leaf)
        shutil.copyfile(NATIVE / 'main.nim', self.work / 'source.nim')

    def compile(self, source, packages=(), *, threads=True, link_flags=()):
        for package in packages:
            minimum = {'gtk4': '4.10', 'libadwaita-1': '1.6', 'gio-2.0': '2.74', 'pango': '1.50'}.get(package)
            query = ['--atleast-version=' + minimum] if minimum else ['--exists']
            if subprocess.run(['/usr/bin/pkg-config', *query, package], cwd=self.work,
                              env=self.env, timeout=10).returncode:
                self.skipTest('missing packaged ABI: ' + package)
        binary = self.work / ('fixture-' + Path(source).stem)
        command = ['/usr/bin/nim', 'c', '--cc:gcc', '--skipUserCfg:on', '--skipParentCfg:on',
                   '--skipProjCfg:on', '--noNimblePath', '--mm:arc',
                   '--threads:on' if threads else '--threads:off',
                   '-d:release', '-d:noSignalHandler', '-d:useMalloc', '--opt:speed', '--checks:on',
                   '--overflowChecks:on', '--boundChecks:on', '--assertions:on', '--parallelBuild:1',
                   '--passC:-D_GNU_SOURCE', '--passC:-fstack-protector-strong',
                   '--passC:-D_FORTIFY_SOURCE=3', '--passC:-fPIE', '--passC:-I' + str(self.work),
                   '--passL:-pie', '--passL:-Wl,-z,relro,-z,now,-z,noexecstack',
                   '--passL:-Wl,--as-needed',
                   '--nimcache:' + str(self.work / ('cache-' + Path(source).stem)),
                   '--out:' + str(binary)]
        for query, prefix in (('--cflags', '--passC:'), ('--libs', '--passL:')):
            for package in packages:
                flags = subprocess.check_output(['/usr/bin/pkg-config', query, package],
                                                cwd=self.work, env=self.env, timeout=10, text=True)
                command.extend(prefix + flag for flag in shlex.split(flags))
        command.extend('--passL:' + flag for flag in link_flags)
        subprocess.run([*command, str(self.work / source)], cwd=self.work, env=self.env,
                       timeout=240, check=True)
        binary.chmod(0o755)
        return binary

    def invoke(self, binary, *args):
        return subprocess.run([str(binary), *args], capture_output=True, cwd=self.work,
                              env=self.env, timeout=20, **self.identity)

    def compile_gui(self):
        subprocess.run(['/usr/bin/glib-compile-resources', '--generate-source', '--manual-register',
                        '--c-name=labwc_help', '--sourcedir=' + str(self.work),
                        '--target=' + str(self.work / 'help_resources.c'), str(self.work / 'help.gresource.xml')],
                       cwd=self.work, env=self.env, timeout=20, check=True)
        return self.compile('source.nim', self.PACKAGES)

    def test_native_candidate_compiles_and_headless_cli_is_exact(self):
        binary = self.compile_gui()
        builder = help_compiler()
        builder.verify_help_dependencies(binary, self.work)
        builder.verify_help_local_cli(binary, self.work)
        for args, output in LOCAL_CASES:
            with self.subTest(args=args):
                result = self.invoke(binary, *args)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout, (output + '\n').encode())
                self.assertEqual(result.stderr, b'')
        for args, accepted in LAUNCH_CASES:
            with self.subTest(args=args):
                result = self.invoke(binary, *args)
                # Syntax-valid requests still require an admitted desktop.
                self.assertEqual(result.returncode, 1 if accepted else 2, result.stderr)
                self.assertEqual(result.stdout, b'')
                expected = 'labwc-help: admitted desktop session required' if accepted else USAGE
                self.assertEqual(result.stderr, (expected + '\n').encode())
        # Even a complete-looking ambient marker is not authority. The
        # fixture account module uses a nonexistent fixture proc root, so
        # this invocation cannot pass the kernel membership admission.
        fake = dict(self.env, LABWC_SESSION_OWNER="desktop", XDG_SESSION_TYPE="wayland",
                    XDG_RUNTIME_DIR=str(self.work / "run/user/65534"),
                    WAYLAND_DISPLAY="wayland-0",
                    DBUS_SESSION_BUS_ADDRESS="unix:path=" + str(self.work / "run/user/65534/bus"))
        result = subprocess.run([str(binary)], cwd=self.work, env=fake,
                                capture_output=True, timeout=15, **self.identity)
        self.assertEqual(result.returncode, 1, result.stderr)
        if os.geteuid() == 0:
            self.assertIn(b"admitted desktop session required", result.stderr)
        else:
            self.assertIn(b"managed session identity rejected", result.stderr)
        private = self.invoke(binary, '--verify-installed-library')
        self.assertEqual(private.returncode, 1 if os.getuid() == 0 else 2, private.stderr)
        self.assertEqual(private.stdout, b'')
        # Compile the actual installer audit as well; it never uses host data.
        auditor = self.compile('library_audit.nim', threads=False)
        builder.verify_help_dependencies(auditor, self.work, audit=True)

    def test_native_release_verifier_accepts_only_the_published_generation(self):
        if os.getuid() != 0 or os.geteuid() != 0:
            self.skipTest("requires isolated guest root for root-owned publication fixture")
        root = self.work / 'uninstalled-data'
        articles = root / 'articles'
        articles.mkdir(parents=True, mode=0o755)
        root.chmod(0o755)
        articles.chmod(0o755)

        def write(name, raw):
            path = root / name
            path.write_bytes(raw)
            path.chmod(0o644)

        write('catalog.json', json.dumps({
            'version': 1, 'categories': [{'id': 'a', 'title': 'Fixture',
                                         'icon': 'fixture-icon', 'order': 1}],
            'articles': [{'id': 'a.b', 'category': 'a', 'title': 'Guide',
                          'summary': 'A fixture guide', 'keywords': ['fixture'],
                          'order': 1, 'icon': 'fixture-icon', 'related': [],
                          'file': 'articles/a.b.json', 'updated': '2026-01-01'}],
            'featured': ['a.b']}).encode())
        roles = ('application', 'back', 'bookmark', 'bookmark-empty', 'copy', 'error',
                 'forward', 'home', 'menu', 'recents', 'search')
        write('theme.json', json.dumps({'version': 1, 'icons': dict.fromkeys(roles, 'fixture-icon'),
                                       'font_family': 'Sans', 'list_marker': '•'}).encode())
        article = b'{"version":1,"blocks":[{"type":"paragraph","text":"Fixture guide."}]}'
        write('articles/a.b.json', article)
        auditor = self.compile('library_audit.nim', threads=False)
        output = self.invoke(auditor)
        self.assertEqual(output.returncode, 0, output.stderr)
        manifest = output.stdout
        write('manifest.json', manifest)
        binary = self.compile_gui()

        def verify(expected):
            result = self.invoke(binary, '--verify-installed-library')
            self.assertEqual(result.returncode, expected, result.stderr)
            self.assertEqual(result.stdout, b'')
            if expected == 0:
                self.assertEqual(result.stderr, b'')

        verify(0)
        write('articles/a.b.json', b'{"version":2,"blocks":[]}')
        verify(1)
        write('articles/a.b.json', article)
        write('articles/extra.json', b'{}')
        verify(1)
        (articles / 'extra.json').unlink()
        write('unexpected', b'{}')
        verify(1)
        (root / 'unexpected').unlink()
        (root / 'catalog.json').chmod(0o666)
        verify(1)
        (root / 'catalog.json').chmod(0o644)
        articles.chmod(0o700)
        verify(1)
        articles.chmod(0o755)
        (articles / 'a.b.json').unlink()
        (articles / 'a.b.json').symlink_to('../theme.json')
        verify(1)
        (articles / 'a.b.json').unlink()
        write('articles/a.b.json', article)
        duplicate = manifest.replace(b'"version":1', b'"version":1,"version":1', 1)
        self.assertNotEqual(manifest, duplicate)
        write('manifest.json', duplicate)
        verify(1)
        write('manifest.json', manifest)
        verify(0)
        for args in (['--verify-installed-library', str(root)], ['--verify-installed-library=1']):
            rejected = self.invoke(binary, *args)
            self.assertEqual(rejected.returncode, 2, rejected.stderr)

    def test_pure_state_search_and_mailbox_fixtures(self):
        for source, packages in (('core_fixtures.nim', ()),
                                 ('search_fixtures.nim', ('glib-2.0', 'pango')),
                                 ('mailbox_fixtures.nim', ('glib-2.0',))):
            with self.subTest(source=source):
                shutil.copyfile(NATIVE / source, self.work / source)
                binary = self.compile(source, packages)
                result = self.invoke(binary)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

        # Directly inject allocation failures into the same staged C lane.
        # The link wrapper is fixture-only; no test switch enters the GUI.
        source = SEED / 'tests/fixtures/help-lane-allocation.c'
        binary = self.work / 'fixture-lane-allocation'
        flags = subprocess.check_output(
            ['/usr/bin/pkg-config', '--cflags', '--libs', 'glib-2.0'],
            cwd=self.work, env=self.env, timeout=10, text=True)
        subprocess.run(['/usr/bin/gcc', '-O2', '-Wall', '-Wextra',
                        '-I' + str(self.work), str(source), str(self.work / 'lane.c'),
                        '-Wl,--wrap=malloc', '-o', str(binary), *shlex.split(flags)],
                       cwd=self.work, env=self.env, timeout=60, check=True)
        result = self.invoke(binary)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_full_corpus_wire_search_and_latency(self):
        target = self.work / 'fixture-corpus'
        (target / 'articles').mkdir(parents=True, mode=0o755)
        target.chmod(0o755)
        (target / 'articles').chmod(0o755)
        # This is a deliberately inert substitution, not the installer
        # renderer. The production corpus auditor independently verifies
        # the authenticated, actually rendered release before publication.
        def stage(source, destination):
            raw = source.read_text(encoding='utf-8')
            raw = re.sub(r'__INSTALLER_PATH_[A-Z0-9_]+__', '/fixture', raw)
            raw = re.sub(r'__THEME_[A-Z0-9_]+__', 'fixture-icon', raw)
            destination.write_text(raw, encoding='utf-8')
            destination.chmod(0o644)
        stage(ASSETS / 'catalog.json.tmpl', target / 'catalog.json')
        for article in sorted((ASSETS / 'articles').glob('*.json')):
            stage(article, target / 'articles' / article.name)
        shutil.copyfile(NATIVE / 'corpus_fixtures.nim', self.work / 'corpus_fixtures.nim')
        binary = self.compile('corpus_fixtures.nim', ('glib-2.0', 'pango'))
        result = self.invoke(binary)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
        report = json.loads(result.stdout)
        self.assertEqual(report['corpus_articles'], 52)
        self.assertEqual([row['query'] for row in report['queries']], [
            "desktop", "waybar", "network", "app", "apparmor", "storage",
            "systemd", "apt", "desktop wayland", "ctrl", "zzqhelpfixtureunknownzzq",
        ])
        self.assertEqual(len(report['query_samples_ns']), 30 * len(report['queries']))
        articles = json.loads((target / 'catalog.json').read_text(encoding='utf-8'))['articles']
        order = {item['id']: item['order'] for item in articles}
        for row in report['queries']:
            ranking = row['ranking']
            self.assertLessEqual(len(ranking), 100)
            self.assertEqual(len({item[0] for item in ranking}), len(ranking))
            self.assertTrue(all(item[0] in order and type(item[1]) is int and item[1] > 0
                                for item in ranking))
            self.assertEqual(ranking, sorted(ranking, key=lambda item: (-item[1], order[item[0]], item[0])))
        self.assertEqual(report['queries'][-1]['ranking'], [])
        self.assertIs(type(report['index_ns']), int)
        self.assertGreaterEqual(report['index_ns'], 0)
        samples = report['query_samples_ns']
        self.assertTrue(samples and all(type(value) is int and value >= 0 for value in samples))
        ordered = sorted(samples)
        # Native-only baseline; no reference executable or runtime import.
        print(json.dumps({'corpus_articles': report['corpus_articles'],
                          'native_index_ns': report['index_ns'],
                          'native_queries': {'samples_ns': samples, 'p50_ns': ordered[len(ordered) // 2],
                                             'p95_ns': ordered[(len(ordered) * 95 + 99) // 100 - 1]}},
                         sort_keys=True))

    def test_private_state_storage_faults_and_conflicts(self):
        if os.getuid() == 0 or os.getuid() != os.geteuid():
            self.skipTest("requires an ordinary account in the reviewed isolated fixture")
        home = self.work / 'state-home'
        home.mkdir(mode=0o700)
        binary = self.work / 'fixture-private-state'
        source = SEED / 'tests/fixtures/help-native-state.c'
        subprocess.run(['/usr/bin/gcc', '-std=c11', '-O2', '-Wall', '-Wextra',
                        '-fstack-protector-strong', '-D_FORTIFY_SOURCE=3',
                        '-I' + str(self.work), str(source),
                        str(self.work / 'private_state.c'), str(self.work / 'safe_fs.c'),
                        '-Wl,--wrap=getpwuid_r,--wrap=fsync,-z,relro,-z,now,-z,noexecstack',
                        '-o', str(binary)], cwd=self.work, env=self.env, timeout=60, check=True)
        binary.chmod(0o755)
        result = self.invoke(binary)
        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)

    def test_native_help_capture_shutdown_and_fault_cleanup(self):
        """Actual native capture, a private child and deterministic poll failure.

        No desktop, service manager, installed helper or privilege transition.
        The child owns only fixture files, and is killed by the kernel if its
        supervisor exits unexpectedly. Run in the ordinary-account fixture.
        """
        if os.getuid() == 0 or os.getuid() != os.geteuid():
            self.skipTest("requires an ordinary account in the reviewed isolated fixture")
        import signal
        from time import monotonic, sleep

        child_source = self.work / 'capture-child.c'
        child_source.write_text(r'''
#include <errno.h>
#include <signal.h>
#include <stdio.h>
#include <sys/prctl.h>
#include <time.h>
#include <unistd.h>
int main(void) {
    pid_t parent = getppid();
    if (parent <= 1 || prctl(PR_SET_PDEATHSIG, SIGKILL) || getppid() != parent)
        return 2;
    sigset_t signals;
    if (sigemptyset(&signals) || sigaddset(&signals, SIGTERM) ||
        sigaddset(&signals, SIGINT) || sigaddset(&signals, SIGHUP) ||
        sigaddset(&signals, SIGUSR1) || sigaddset(&signals, SIGUSR2) ||
        sigprocmask(SIG_BLOCK, &signals, NULL)) return 3;
    FILE *ready = fopen("capture-ready", "w");
    if (!ready || fclose(ready)) return 4;
    if (write(STDOUT_FILENO, "ready\n", 6) != 6) return 5;
    int received = 0;
    if (sigwait(&signals, &received) || received != SIGTERM) return 6;
    struct timespec remaining = {3, 0};
    while (nanosleep(&remaining, &remaining)) {
        if (errno != EINTR) return 7;
    }
    FILE *done = fopen("capture-drained", "w");
    if (!done || fclose(done)) return 8;
    return 0;
}
''', encoding='ascii')
        child = self.work / 'capture-child'
        subprocess.run(['/usr/bin/gcc', '-std=gnu11', '-O2', '-Wall', '-Wextra',
                        '-fstack-protector-strong', '-D_FORTIFY_SOURCE=3',
                        '-Wl,-z,relro,-z,now,-z,noexecstack', str(child_source), '-o', str(child)],
                       cwd=self.work, env=self.env, timeout=30, check=True)
        source = (SEED / 'scripts/native/application-log-supervisor.nim').read_text(encoding='utf-8')
        for marker, replacement in {
                '__INSTALLER_LOG_APPS_SOCKET__': str(self.work / 'unavailable.sock'),
                '__INSTALLER_LOG_CHATGPT_SOCKET__': str(self.work / 'unavailable-chat.sock'),
                '__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__': str(self.work),
                '__INSTALLER_PATH_DIR_USR_LOCAL_BIN__': str(self.work)}.items():
            source = source.replace(marker, replacement)
        self.assertNotIn('__INSTALLER_', source)
        (self.work / 'capture.nim').write_text(source, encoding='utf-8')
        ordinary = self.compile('capture.nim', threads=False)

        # Link-time injection: fail exactly the poll following the first
        # readable stdout record. Subsequent cleanup polls are unmodified.
        (self.work / 'capture-poll-fault.c').write_text(r'''
#include <errno.h>
#include <poll.h>
extern int __real_poll(struct pollfd *, nfds_t, int);
int __wrap_poll(struct pollfd *fds, nfds_t count, int timeout) {
    static int stage;
    if (stage == 1 && count == 3) {
        stage = 2;
        errno = EIO;
        return -1;
    }
    int result = __real_poll(fds, count, timeout);
    if (!stage && result > 0 && count == 3 && (fds[1].revents & POLLIN))
        stage = 1;
    return result;
}
''', encoding='ascii')
        (self.work / 'capture-fault.nim').write_text(
            '{.compile: "capture-poll-fault.c".}\n' + source, encoding='utf-8')
        fault = self.compile('capture-fault.nim', threads=False,
                             link_flags=('-Wl,--wrap=poll',))
        ready = self.work / 'capture-ready'
        drained = self.work / 'capture-drained'

        def exercise(binary, identifier, *, forward=False, status, expect_drain):
            ready.unlink(missing_ok=True)
            drained.unlink(missing_ok=True)
            with subprocess.Popen([str(binary), identifier, '--', str(child)],
                                  cwd=self.work, env=self.env, stdin=subprocess.DEVNULL,
                                  stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL) as process:
                try:
                    deadline = monotonic() + 5
                    while not ready.is_file() and process.poll() is None and monotonic() < deadline:
                        sleep(.01)
                    self.assertTrue(ready.is_file(), 'private child never became ready')
                    if forward:
                        for number in (signal.SIGUSR1, signal.SIGUSR2):
                            process.send_signal(number)
                            sleep(.1)
                            self.assertIsNone(process.poll(), 'unsupported signal retired Help')
                        process.send_signal(signal.SIGHUP)
                    self.assertEqual(process.wait(timeout=8), status)
                    self.assertEqual(drained.is_file(), expect_drain)
                finally:
                    if process.poll() is None:
                        # Only this Popen child is signalled; the fixture
                        # reader has the kernel parent-death guard above.
                        process.kill()
                        process.wait(timeout=3)

        exercise(ordinary, 'labwc-help', forward=True, status=0, expect_drain=True)
        exercise(fault, 'labwc-help', status=1, expect_drain=True)
        exercise(fault, 'fixture-app', status=1, expect_drain=False)

    def test_help_value_destroy_and_worker_lane_stop_contracts(self):
        store = (NATIVE / 'state_store.nim').read_text(encoding='utf-8')
        self.assertIn('proc `=destroy`*(store: StateStore) {.raises: [].}', store)
        self.assertNotIn(': var StateStore)', store)
        app = (NATIVE / 'application.nim').read_text(encoding='utf-8')
        self.assertIn('u.stateLane.stop()', app)
        self.assertIn('u.contentLane.stop()', app)
        log_sup = (SEED / 'scripts/native/application-log-supervisor.nim').read_text(encoding='utf-8')
        self.assertIn('frames: array[2, seq[byte]]', log_sup)
        self.assertIn('var data: array[8192, byte]', log_sup)
        self.assertNotIn('{.noinit.}', log_sup)
