"""Source-contract checks for the explicit manual native compiler.

These tests do not invoke host APT, compile native programs or run the manual
entrypoint. Test execution remains subject to the normal isolation gate.
"""
from pathlib import Path
import sys

sys.path.insert(0, str(Path(__file__).resolve().parents[1]))
from isolation import require_test_isolation
require_test_isolation()

import ast
import hashlib
import importlib.util
import json
import os
import shlex
import subprocess
import tempfile
import unittest
from unittest.mock import patch

import native_build_plan as plan
import nim_compile_test

SEED = Path(__file__).resolve().parents[2] / 'd-i' / 'debian'


class ManualNativeContract(unittest.TestCase):
    def test_manual_workspace_filesystem_must_be_verified_disk(self):
        path = Path('/home/user/checkout/.build/validation')
        disk = '1 0 8:1 / / rw - ext4 /dev/fixture rw\n'
        self.assertEqual(nim_compile_test.workspace_filesystem(path, 1, disk), 'ext4')
        with self.assertRaisesRegex(ValueError, 'disk-backed'):
            nim_compile_test.workspace_filesystem(
                path, 2,
                disk + '2 1 0:40 / /home/user/checkout/.build rw - tmpfs tmpfs rw\n')
        with self.assertRaisesRegex(ValueError, 'cannot identify'):
            nim_compile_test.workspace_filesystem(path, 99, disk)
        with self.assertRaisesRegex(ValueError, 'cannot identify'):
            nim_compile_test.workspace_filesystem(
                path, 1, disk + '1 0 8:1 / / rw - ext4 /dev/fixture rw\n')
        with self.assertRaisesRegex(ValueError, 'does not contain'):
            nim_compile_test.workspace_filesystem(
                path, 3, disk + '3 1 8:2 / /other rw - ext4 /dev/other rw\n')

    def test_btrfs_subvolume_mount_identity_is_not_stat_device(self):
        # The Btrfs mount has device 0:27, while an implicit nested
        # subvolume may report st_dev 0:79. fdinfo still names mount 23.
        path = Path('/home/user/checkout/.build/validation')
        mounts = ('1 0 8:1 / / rw - ext4 /dev/root rw\n'
                  '23 1 0:27 /@home /home rw - btrfs /dev/fixture rw\n')
        fdinfo = 'pos:\t0\nflags:\t012000000\nmnt_id:\t23\nino:\t256\n'
        mount = nim_compile_test.mount_id_from_fdinfo(fdinfo)
        self.assertEqual(mount, 23)
        self.assertEqual(nim_compile_test.workspace_filesystem(path, mount, mounts), 'btrfs')
        # Multiple mounts may share a device or target. The actual
        # descriptor selects the effective mount, never the longest prefix.
        mounts += ('24 23 0:27 /@other /home/user/checkout/.build rw - btrfs /dev/fixture rw\n'
                   '25 24 0:40 / /home/user/checkout/.build rw - tmpfs tmpfs rw\n')
        self.assertEqual(nim_compile_test.workspace_filesystem(path, 24, mounts), 'btrfs')
        with self.assertRaisesRegex(ValueError, 'disk-backed'):
            nim_compile_test.workspace_filesystem(path, 25, mounts)
        escaped = '26 1 0:27 /@home /home/user/my\\040checkout rw - btrfs /dev/fixture rw\n'
        self.assertEqual(nim_compile_test.workspace_filesystem(
            Path('/home/user/my checkout/.build'), 26, escaped), 'btrfs')

    def test_mount_id_from_fdinfo_fails_closed(self):
        for fdinfo in ('pos:\t0\n', 'mnt_id:\t0\n', 'mnt_id:\tinvalid\n',
                       'mnt_id:\t23\nmnt_id:\t24\n'):
            with self.subTest(fdinfo=fdinfo), self.assertRaisesRegex(ValueError, 'mount ID'):
                nim_compile_test.mount_id_from_fdinfo(fdinfo)

    def test_owner_projection_matches_installer_matrix(self):
        publisher = (SEED / plan.PUBLISHER).read_text()
        lifecycle = (SEED / plan.LIFECYCLE).read_text()
        owners, isolated = plan.publisher_projection(publisher)
        manual_owners, manual = plan.publisher_projection(
            publisher, lifecycle=lifecycle, manual_identity=(1000, 1000))
        self.assertEqual(owners, manual_owners)
        self.assertEqual(len(owners), len(set(owners)))
        self.assertTrue(set(plan.ZRAM).issubset(owners))
        self.assertIn('help-gtk', owners)
        self.assertIn('0:0:600:1|0:0:644:1', isolated)
        self.assertNotIn('0:0:600:1|0:0:644:1', manual)
        self.assertIn('1000:1000:600:1|1000:1000:644:1', manual)
        self.assertNotIn('. "$BOOTSTRAP_PREPARED_SOURCE_ROOT/scripts/common/lifecycle.sh"', manual)
        self.assertIn('installer_metadata_value() (', manual)
        with self.assertRaises(ValueError):
            plan.publisher_projection(publisher, lifecycle=lifecycle, manual_identity=(0, 0))

    def test_webapp_owner_is_forky_only(self):
        publisher = (SEED / plan.PUBLISHER).read_text()
        forky, forky_shell = plan.publisher_projection(publisher, suite='forky')
        trixie, trixie_shell = plan.publisher_projection(publisher, suite='trixie')
        self.assertEqual(set(forky) - set(trixie), {'webapp-cli', 'webapp-manager', 'webapp-runtime'})
        self.assertFalse(any(owner.startswith('webapp-') for owner in trixie))
        for suite, shell in (('forky', forky_shell), ('trixie', trixie_shell)):
            self.assertIn(f'\nINSTALLER_SUITE={suite}\nINSTALLER_DESKTOP_ROLE=desktop/base\n', shell)
            self.assertNotIn('\\nINSTALLER_DESKTOP_ROLE=', shell)
        # Ensure manual compiler and matrix stage webapp-enabled for the exact
        # same Forky feature owners declared in the production compiler recipe.
        recipe_text = (SEED / plan.RECIPE).read_text()
        for owner in plan.WEBAPP_FEATURE_OWNERS:
            self.assertIn(f"'{owner}'", recipe_text)
        self.assertTrue(plan.WEBAPP_FEATURE_OWNERS.issubset(set(forky)))

    def test_webapp_production_role_predicate(self):
        publisher = (SEED / plan.PUBLISHER).read_text()
        start = 'installer_webapp_target_enabled() {\n'
        predicate = start + plan.unique_section(
            publisher, start, '\n# Compile authenticated project helpers after pkgsel,')
        for suite in ('forky', 'trixie', ''):
            for variant in ('desktop', 'server', ''):
                for role in ('desktop/base', 'desktop/medium', 'desktop/full',
                             'server/base', 'desktop/unknown', ''):
                    with self.subTest(suite=suite, variant=variant, role=role):
                        expected = suite == 'forky' and variant == 'desktop' and role in (
                            'desktop/base', 'desktop/medium', 'desktop/full')
                        result = subprocess.run(
                            ['/bin/dash', '-eu', '-c', predicate + '\n'
                             'INSTALLER_SUITE=$1 INSTALLER_HOST_VARIANT=$2 '
                             'INSTALLER_DESKTOP_ROLE=$3 installer_webapp_target_enabled',
                             'webapp-target', suite, variant, role],
                            capture_output=True, timeout=5, check=False)
                        self.assertEqual(result.returncode, 0 if expected else 1)

    def test_prerequisites_derive_from_native_recipe(self):
        recipe = (SEED / plan.RECIPE).read_bytes()
        forky = set(nim_compile_test.dependencies(recipe, 'forky'))
        trixie = set(nim_compile_test.dependencies(recipe, 'trixie'))
        self.assertEqual(forky - trixie, {'nim', 'clang-21', 'llvm-21', 'libwpewebkit-2.0-dev',
                                          'libpng-dev', 'libjpeg62-turbo-dev', 'libwebp-dev'})
        self.assertEqual(trixie - forky, {'nim/trixie-backports', 'clang-21/trixie-backports',
                                          'llvm-21/trixie-backports'})
        self.assertTrue({'build-essential', 'gcc', 'pkg-config', 'luajit',
                         'libluajit-5.1-dev', 'libgtk-4-dev',
                         'libgtk4-layer-shell-dev', 'libglib2.0-dev',
                         'libcurl4-openssl-dev', 'libical-dev', 'libsqlite3-dev'}.issubset(forky))

    def test_apt_noop_requires_explicit_zero_changes(self):
        classic = '0 upgraded, 0 newly installed, 0 to remove and 5 not upgraded.\n'
        modern = 'Summary:\n  Upgrading: 0, Installing: 0, Removing: 0, Not Upgrading: 5\n'
        self.assertTrue(nim_compile_test.apt_plan_is_noop(classic))
        self.assertTrue(nim_compile_test.apt_plan_is_noop(modern))
        for text in ('', 'nim is already the newest version.\n',
                     classic + 'Conf nim (2.4.2-3 Debian:testing)\n',
                     classic + '1 not fully installed or removed.\n',
                     classic.replace('0 upgraded', '1 upgraded'),
                     classic.replace('0 newly installed', '1 newly installed'),
                     classic.replace('0 to remove', '1 to remove'),
                     modern.replace('Installing: 0', 'Installing: 1')):
            with self.subTest(text=text):
                self.assertFalse(nim_compile_test.apt_plan_is_noop(text))

    def test_plan_rejects_bad_members_and_duplicate_destinations(self):
        source = {plan.RECIPE: b'recipe'}
        entry = (plan.RECIPE + '\tbuild.py\n').encode()
        destination = b'OUTPUT\t/usr/local/libexec/example\n'
        self.assertEqual(nim_compile_test.parse_plan(entry + destination, source),
                         ('/usr/local/libexec/example', {'build.py': plan.RECIPE}))
        for invalid in ('', '.', '..', '../file', '/absolute', 'x/../y'):
            with self.subTest(invalid=invalid), self.assertRaises(ValueError):
                nim_compile_test.member_name(invalid)
        with self.assertRaises(ValueError):
            nim_compile_test.parse_plan(entry + entry + destination, source)
        with self.assertRaises(ValueError):
            nim_compile_test.parse_plan(entry + b'OUTPUT\t../unsafe\n', source)

    @staticmethod
    def renderer_source():
        members = (
            nim_compile_test.RENDERER,
            'catalog/runtime-paths.tsv',
            'scripts/common/logging-validate.awk',
            'hosts/logging/observability-schema.tsv',
            'hosts/logging/observability.env',
            'scripts/late/theme-validate.awk',
            'hosts/themes/theme-schema.tsv',
            'hosts/themes/base.env',
            'hosts/themes/apps.env',
            'hosts/themes/office.env',
        )
        return {member: (SEED / member).read_bytes() for member in members}

    def test_renderer_preserves_catalog_identity_and_validates_all_groups(self):
        # Exercise the actual AWK validators on captured catalog data inside
        # the gated test environment, without APT or a native compilation.
        source = self.renderer_source()
        expected = {}
        for group in ('base', 'apps', 'office'):
            for line in source[f'hosts/themes/{group}.env'].decode().splitlines():
                if not line.strip() or line.lstrip().startswith('#'):
                    continue
                key, value = line.split('=', 1)
                self.assertNotIn(key, expected)
                expected[key] = value[1:-1]
        with tempfile.TemporaryDirectory(prefix='manual-render-') as directory:
            renderer = nim_compile_test.Renderer(source, {}, Path(directory))
            for member, data in source.items():
                if member.startswith(('hosts/', 'scripts/late/')) or member == 'scripts/common/logging-validate.awk':
                    self.assertEqual((renderer.work / member).read_bytes(), data, member)
            lines = (renderer.work / 'themes.map').read_text(encoding='utf-8').splitlines()
            schema_keys = [
                line.split('\t')[1]
                for line in source['hosts/themes/theme-schema.tsv'].decode().splitlines()
                if line and not line.startswith('#')
            ]
            self.assertEqual(lines, [f'{key}={expected[key]}' for key in schema_keys])
            self.assertEqual(len(lines), len(expected))
            self.assertIn('DOCK_ACTIVE_INDICATOR_2D_COLOR', expected)
            self.assertTrue((renderer.work / 'logging.map').read_bytes())

    def test_manual_renderer_accepts_checkout_local_run_and_rejects_unsafe_mode(self):
        # The isolation gate above guarantees a disposable /workspace.
        # Test the actual Perl entrypoint under an ordinary account; the
        # fixture creates no host files, invokes no native code or APT.
        uid, gid = os.geteuid(), os.getegid()
        identity = {}
        parent = nim_compile_test.ROOT
        if uid == 0:
            uid = gid = 65534
            identity = dict(user=uid, group=gid, extra_groups=[])
            parent = Path('/workspace')
        with tempfile.TemporaryDirectory(prefix='manual-render-', dir=parent) as directory:
            checkout = Path(directory)
            parts = ('.build', 'validation', 'nim-run', 'run-fixture', 'render-input')
            root = checkout
            directories = [checkout]
            for part in parts:
                root = root / part
                root.mkdir(mode=0o700)
                directories.append(root)
            payload = {
                'render.pl': (SEED / nim_compile_test.RENDERER).read_bytes(),
                'input': b'path=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__\n',
                'paths.map': b'PATH_DIR_USR_LOCAL_LIBEXEC=/usr/local/libexec\n',
                'logging.map': b'',
                'themes.map': b'',
            }
            for leaf, data in payload.items():
                target = root / leaf
                target.write_bytes(data)
                target.chmod(0o600)
            if identity:
                for path in directories + [root / leaf for leaf in payload]:
                    os.chown(path, uid, gid)
            command = ['/usr/bin/perl', '-f', str(root / 'render.pl'),
                       '--native-compile-input', str(root), plan.RECIPE]

            def render():
                return subprocess.run(command, cwd=root,
                                      env=nim_compile_test.private_environment(root),
                                      capture_output=True, timeout=30, **identity)

            result = render()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout, b'path=/usr/local/libexec\n')
            root.chmod(0o755)
            try:
                result = render()
                self.assertNotEqual(result.returncode, 0)
                self.assertIn(b'must be mode 0700', result.stderr)
                self.assertEqual(result.stdout, b'')
            finally:
                root.chmod(0o700)

    def test_manual_renderer_expands_native_theme_tokens_and_rejects_unknown(self):
        uid, gid = os.geteuid(), os.getegid()
        identity = {}
        parent = nim_compile_test.ROOT
        if uid == 0:
            uid = gid = 65534
            identity = dict(user=uid, group=gid, extra_groups=[])
            parent = Path('/workspace')
        with tempfile.TemporaryDirectory(prefix='manual-render-theme-', dir=parent) as directory:
            checkout = Path(directory)
            root = checkout
            directories = [checkout]
            for part in ('.build', 'validation', 'nim-run', 'run-fixture', 'render-input'):
                root = root / part
                root.mkdir(mode=0o700)
                directories.append(root)
            payload = {
                'render.pl': (SEED / nim_compile_test.RENDERER).read_bytes(),
                'input': b'const icon = "__THEME_FUZZEL_MENU_DEFAULT_ICON_NAME__"\n'
                         b'const bin = "__INSTALLER_PATH_DIR_USR_LOCAL_BIN__"\n',
                'paths.map': b'PATH_DIR_USR_LOCAL_BIN=/usr/local/bin\n',
                'logging.map': b'',
                'themes.map': b'FUZZEL_MENU_DEFAULT_ICON_NAME=applications-other\n',
            }
            for leaf, data in payload.items():
                target = root / leaf
                target.write_bytes(data)
                target.chmod(0o600)
            if identity:
                for path in directories + [root / leaf for leaf in payload]:
                    os.chown(path, uid, gid)
            command = ['/usr/bin/perl', '-f', str(root / 'render.pl'),
                       '--native-compile-input', str(root), 'scripts/native/main_menu_contract.nim']

            def render():
                return subprocess.run(command, cwd=root,
                                      env=nim_compile_test.private_environment(root),
                                      capture_output=True, timeout=30, **identity)

            result = render()
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout,
                             b'const icon = "applications-other"\n'
                             b'const bin = "/usr/local/bin"\n')
            (root / 'input').write_bytes(b'const bad = "__THEME_UNKNOWN__"\n')
            if identity:
                os.chown(root / 'input', uid, gid)
            result = render()
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(result.stdout, b'')

    def test_shared_recipe_render_failure_stops_before_owner_attempts(self):
        from types import SimpleNamespace
        with tempfile.TemporaryDirectory(prefix='manual-render-failure-') as directory:
            root = Path(directory)
            args = SimpleNamespace(profile_explicit=True, contract_variants=False,
                                   strict_diagnostics=False, verbose=True, hide_gcc_warnings=False, lua=False,
                                   no_install_deps=True)
            log = root / 'renderer-logs' / 'recipe.log'

            def version(command, work, output_log, timeout):
                output_log.write_text('fixture version\n', encoding='utf-8')

            def fail_recipe(member):
                self.assertEqual(member, plan.RECIPE)
                log.parent.mkdir(mode=0o700)
                log.write_text('target payload rendering failed: fixture admission failure\n',
                               encoding='utf-8')
                raise nim_compile_test.RenderFailure(
                    member, {'reason': 'fixture admission failure', 'failure_log': str(log),
                             'returncode': 1, 'timed_out': False})

            with patch.object(nim_compile_test, 'invoke', side_effect=version), \
                    patch.object(nim_compile_test, 'Renderer') as renderer:
                renderer.return_value.render.side_effect = fail_recipe
                with self.assertRaises(nim_compile_test.RenderFailure) as failure:
                    nim_compile_test.run_matrix(root, {}, {}, 'fixture', 'forky',
                                                'btrfs-de-flex', 'amd64',
                                                ['waybar', 'waybar-status'], '', [], args)
            nim_compile_test.finish_problem(root, 'failed', str(failure.exception),
                                            error=failure.exception)
            import json
            report = json.loads((root / 'report.json').read_text(encoding='utf-8'))
            self.assertEqual(report['compilation_status'], 'not-started')
            self.assertEqual(report['summary']['attempted'], 0)
            self.assertEqual(report['summary']['unattempted'], 2)
            self.assertEqual(report['summary']['diagnostics']['error'], 1)
            self.assertEqual(report['failure_source'], plan.RECIPE)
            self.assertFalse((root / 'owners').exists())

    def test_renderer_still_rejects_misowned_theme_variable(self):
        source = self.renderer_source()
        base = 'hosts/themes/base.env'
        apps = 'hosts/themes/apps.env'
        key = b'DOCK_ACTIVE_INDICATOR_2D_COLOR='
        line, = [line for line in source[base].splitlines(keepends=True)
                 if line.startswith(key)]
        source[base] = source[base].replace(line, b'', 1)
        source[apps] += b'\n' + line
        with tempfile.TemporaryDirectory(prefix='manual-render-') as directory:
            root = Path(directory)
            with self.assertRaisesRegex(ValueError, 'status=1'):
                nim_compile_test.Renderer(source, {}, root)
            diagnostic = (root / 'renderer-logs/themes.log').read_text(encoding='utf-8')
            self.assertIn('hosts/themes/apps.env:', diagnostic)
            self.assertIn('variable DOCK_ACTIVE_INDICATOR_2D_COLOR belongs in base.env', diagnostic)
            self.assertEqual((root / 'render-input/themes.map').read_bytes(), b'')

    def test_diagnostics_include_source_locations_and_actual_messages(self):
        work = Path('/fixture/owners/example')
        lines = [
            'Hint: used config file /etc/nim/nim.cfg [Conf]\n',
            str(work / 'source.nim') + '(20, 7) Warning: comparison spacing [Spacing]\n',
            str(work / 'shared.nim') + '(33, 2) Error: invalid expression\n',
            'Expression: bad()\n',
            '  candidate: good()\n',
            str(work / 'cache-release/@msource.nim.c') + ':47:3: error: implicit declaration [-Wimplicit-function-declaration]\n',
            '/usr/bin/luajit: source.lua:3: unexpected symbol near end\n',
            'ValueError: Native dependency error: sqlite3 requires >= 3.31; pkg-config detected unavailable\n',
        ]
        rows = nim_compile_test.parse_diagnostics(
            lines, work=work, inputs={'source.nim': 'scripts/native/example.nim',
                                     'shared.nim': 'scripts/native/shared.nim',
                                     'source.lua': 'scripts/native/example.lua'},
            log='compile.log')
        self.assertEqual([row['severity'] for row in rows],
                         ['warning', 'error', 'error', 'error', 'error'])
        self.assertEqual(rows[0]['source'], 'scripts/native/example.nim')
        self.assertEqual((rows[0]['line'], rows[0]['column']), (20, 7))
        self.assertEqual(rows[0]['category'], 'Spacing')
        self.assertIn('Expression: bad()', rows[1]['details'])
        self.assertNotIn('source', rows[2])  # generated C is not Nim source
        self.assertEqual(rows[3]['source'], 'scripts/native/example.lua')
        self.assertIn('sqlite3 requires >= 3.31', rows[4]['message'])

    def test_diagnostics_ignore_only_nim_progress_not_actionable_hints(self):
        work = Path('/fixture/owners/zram-writeback')
        lines = [
            'Hint: used config file /etc/nim/nim.cfg [Conf]\n',
            'Hint: codegen mm: arc; opt: speed; options: -d:release\n',
            'Hint: gcc -c -w -fmax-errors=3 -Wall -fmax-errors=0 a.c [Exec]\n',
            'Hint: CC: system.nim [CC]\n',
            'Hint: [Link]\n',
            'Hint: mm: arc; opt: speed; options: -d:release\n',
            'Hint: codegen mm: arc; threads: on; opt: speed; options: -d:release\n',
            'Hint: mm: arc; threads: on; opt: speed; options: -d:release\n',
            'Hint: 100 lines; 1s; out: release [SuccessX]\n',
            str(work / 'zram_core.nim') + "(16, 3) Hint: 'maxResponse' is declared but not used [XDeclaredButNotUsed]\n",
            'Hint: actionable hint without location [User]\n',
            'module.c:5:4: warning: real C warning [-Wunused-variable]\n',
        ]
        rows = nim_compile_test.parse_diagnostics(
            lines, work=work, inputs={'zram_core.nim': 'scripts/native/zram-native.nim'},
            log='compile.log')
        self.assertEqual([row['severity'] for row in rows], ['hint', 'hint', 'warning'])
        self.assertEqual(rows[0]['source'], 'scripts/native/zram-native.nim')
        self.assertEqual(rows[0]['category'], 'XDeclaredButNotUsed')
        self.assertEqual(rows[0]['log_line'], 10)
        self.assertEqual(rows[2]['category'], '-Wunused-variable')
        self.assertEqual(nim_compile_test.parse_diagnostics(
            lines[:9], work=work, inputs={}, log='compile.log'), [])

    def test_diagnostics_distinguish_generated_c_library_and_source_without_hiding_warnings(self):
        work = Path('/fixture/owners/session-discover')
        inputs = {'source.nim': 'scripts/native/session/discovery.nim',
                  'bridge.c': 'scripts/native/bridge.c'}
        lines = [
            str(work / 'source.nim') + ':34:9: warning: generated comparison [-Wdiscarded-qualifiers]\n',
            str(work / 'bridge.c') + ':11:2: warning: invalid pointer [-Wincompatible-pointer-types]\n',
            '/usr/lib/nim/lib/system/memory.nim:9:2: warning: unused temporary [-Wunused-but-set-variable=]\n',
            str(work / 'cache-release/@msource.nim.c') + ':40:3: warning: unused label [-Wunused-label]\n',
            str(work / 'cache-release/@psystem.nim.c') + ':50:7: error: invalid code\n',
            'unmapped.c:7:1: warning: review me [-Wmaybe-uninitialized]\n',
        ]
        rows = nim_compile_test.parse_diagnostics(lines, work=work, inputs=inputs, log='compile.log')
        self.assertEqual([row['origin'] for row in rows],
                         ['source', 'source', 'nim-library', 'nim-generated-c', 'nim-generated-c', 'other'])
        self.assertEqual(rows[0]['source'], inputs['source.nim'])
        self.assertTrue(all(row['phase'] == 'c-compiler' for row in rows))
        self.assertNotIn('source', rows[3])
        self.assertEqual(rows[4]['severity'], 'error')
        origins = nim_compile_test.diagnostics_by_origin(rows)
        self.assertEqual(origins['source']['warning'], 2)
        self.assertEqual(origins['nim-library']['warning'], 1)
        self.assertEqual(origins['nim-generated-c']['warning'], 1)
        self.assertEqual(origins['nim-generated-c']['error'], 1)
        self.assertEqual(origins['other']['warning'], 1)

    def test_c_diagnostic_locations_and_context_preserve_warning_counts(self):
        work = Path('/fixture/owners/calendar-ui')
        path = str(work / 'source.nim')
        generated = str(work / 'cache-release/@msource.nim.c')
        lines = [
            path + ": In function 'buildLabels':\n",
            path + ':7:9: warning: const qualifier [-Wdiscarded-qualifiers]\n',
            '    7 | generated pointer assignment\n',
            '      | ^\n',
            path + ':8:3: warning: unused label [-Wunused-label]\n',
            'other.c:2:1: note: declaration\n',
            generated + ': At top level:\n',
            generated + ':12:1: warning: initializer [-Wdiscarded-qualifiers]\n',
            'Hint: CC: another.nim [CC]\n',
            generated + ':15:1: warning: unused label [-Wunused-label]\n',
        ]
        rows = nim_compile_test.parse_diagnostics(
            lines, work=work, inputs={'source.nim': 'scripts/native/example.nim'},
            log='compile.log')
        self.assertEqual(len(rows), 5)
        self.assertEqual([row['severity'] for row in rows],
                         ['warning', 'warning', 'note', 'warning', 'warning'])
        self.assertEqual([row['location_kind'] for row in rows],
                         ['nim-line-map', 'nim-line-map', 'c-location',
                          'generated-c', 'generated-c'])
        self.assertEqual(rows[0]['c_context'], "In function 'buildLabels'")
        self.assertEqual(rows[1]['c_context'], rows[0]['c_context'])
        self.assertNotIn('c_context', rows[2])
        self.assertEqual(rows[3]['c_context'], 'At top level')
        self.assertNotIn('c_context', rows[4])
        self.assertEqual(rows[0]['source'], 'scripts/native/example.nim')

    def test_isolated_compiler_retains_c_context_across_line_switch(self):
        work = Path('/fixture/owners/example')
        generated = str(work / 'cache-release/@mexample.nim.c')
        lines = [
            generated + ": In function 'eqcopy__u15__example':\n",
            str(work / 'source.nim') + ':7:45: warning: variable \'colontmp_1\' set but not used [-Wunused-but-set-variable=]\n',
        ]
        isolated = nim_compile_test.parse_diagnostics(
            lines, work=work, inputs={}, log='compile.log', isolated_compiler=True)
        self.assertEqual(isolated[0]['c_context'], "In function 'eqcopy__u15__example'")
        mixed = nim_compile_test.parse_diagnostics(
            lines, work=work, inputs={}, log='compile.log', isolated_compiler=False)
        self.assertNotIn('c_context', mixed[0])

    def test_eqcopy_colontmp_signature_is_classified_without_waiving(self):
        work = Path('/fixture/owners/example')
        generated = str(work / 'cache-release/@mexample.nim.c')
        lines = [
            generated + ": In function 'eqcopy__u15__example':\n",
            str(work / 'source.nim') + ':7:45: warning: variable \'colontmp_1\' set but not used [-Wunused-but-set-variable=]\n',
        ]
        diagnostics = nim_compile_test.parse_diagnostics(
            lines, work=work, inputs={}, log='compile.log', isolated_compiler=True)
        record = {'unit': {'kind': 'nim-generated-c'}}
        nim_compile_test.annotate_eqcopy_colontmp_signature(diagnostics, record)
        self.assertEqual(
            diagnostics[0]['root_cause_signature']['id'],
            'nim-eqcopy-variant-colontmp-unused')
        data = {
            'expected_owners': ['example'], 'results': [{
                'owner': 'example', 'status': 'passed',
                'diagnostics': diagnostics,
                'diagnostics_by_origin': nim_compile_test.diagnostics_by_origin(diagnostics),
                'diagnostic_counts': {'error': 0, 'warning': 1, 'hint': 0, 'note': 0},
            }],
        }
        with tempfile.TemporaryDirectory(prefix='manual-eqcopy-report-') as directory:
            root = Path(directory)
            nim_compile_test.publish_matrix_report(root, data)
            self.assertEqual(
                data['summary']['actionable_summary']['upstream_nim_codegen_warnings'], 1)
            self.assertEqual(data['summary']['actionable_summary']['actionable_nim_source_c_warnings'], 0)

    def test_isolated_compiler_retains_c_context_across_5digit_gcc_snippet(self):
        work = Path('/fixture/owners/example')
        source = str(work / 'source.nim')
        lines = [
            source + ": In function 'eqcopy__u54__source':\n",
            source + ":11466:61: warning: passing argument 2 of 'nimCopyMem' discards 'const' qualifier from pointer target type [-Wdiscarded-qualifiers]\n",
            "11466 |         try:discard privateNftCommand(ns)\n",
            "      |                                          ^\n",
            source + ":11249:45: warning: variable 'colontmp__5' set but not used [-Wunused-but-set-variable=]\n",
            "11249 |   if not canReconcileRoutedStage(staged):\n",
            "      |                                         ^\n",
        ]
        diagnostics = nim_compile_test.parse_diagnostics(
            lines, work=work, inputs={'source.nim': 'scripts/native/example.nim'},
            log='stderr.log', isolated_compiler=True)
        record = {'unit': {'kind': 'nim-generated-c'}}
        nim_compile_test.annotate_eqcopy_colontmp_signature(diagnostics, record)
        self.assertEqual(len(diagnostics), 2)
        self.assertEqual(diagnostics[1]['c_context'], "In function 'eqcopy__u54__source'")
        self.assertEqual(
            diagnostics[1]['root_cause_signature']['id'],
            'nim-eqcopy-variant-colontmp-unused')

    def test_manual_gcc_driver_keeps_diagnostics_for_generated_and_authored_c(self):
        # Exercise only a private fake compiler; no host compiler or target
        # executable is launched. The enclosing test isolation gate applies.
        recipe = ast.parse((SEED / nim_compile_test.RECIPE).read_bytes())
        driver_source = next(ast.literal_eval(node.value) for node in recipe.body
                             if isinstance(node, ast.Assign)
                             and any(isinstance(target, ast.Name)
                                     and target.id == 'MANUAL_GCC_DRIVER'
                                     for target in node.targets))
        with tempfile.TemporaryDirectory(prefix='manual-gcc-driver-') as directory:
            work = Path(directory)
            compiler = work / 'fake-gcc'
            compiler.write_text('#!/bin/dash\n'
                                'printf "%s\\n" "fixture warning" >&2\n'
                                'exit 17\n', encoding='utf-8')
            compiler.chmod(0o700)
            driver = work / 'gcc-diagnostics'
            driver.write_bytes(driver_source.replace(b'/usr/bin/gcc',
                               shlex.quote(str(compiler)).encode()))
            driver.chmod(0o700)
            records = work / 'gcc-invocations'
            records.mkdir(mode=0o700)
            env = {**nim_compile_test.private_environment(work),
                   'NATIVE_MANUAL_VARIANT': 'release'}
            for unit in ('cache-release/@msource.nim.c', 'bridge.c'):
                with self.subTest(unit=unit):
                    result = subprocess.run(
                        [str(driver), '-c', unit, '-w', '-Wno-unused-label',
                         '-Wno-maybe-uninitialized', '-Wfatal-errors',
                         '-fmax-errors=3', '-O3', '-fPIE'],
                        cwd=work, env=env, capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, 17)
                    record, = records.iterdir()
                    argv = (record / 'argv.nul').read_bytes().split(b'\0')[:-1]
                    self.assertEqual(argv, [os.fsencode(compiler), b'-c', unit.encode(),
                                           b'-O3', b'-fPIE', b'-Wall',
                                           b'-fmax-errors=0', b'-fdiagnostics-color=never'])
                    self.assertEqual((record / 'stderr.log').read_bytes(), b'fixture warning\n')
                    self.assertEqual((record / 'exit.status').read_bytes(), b'17\n')
                    self.assertEqual((record / 'variant').read_bytes(), b'release\n')
                    for path in record.iterdir():
                        path.unlink()
                    record.rmdir()

    def test_per_compiler_invocation_preserves_uncapped_unit_and_category(self):
        with tempfile.TemporaryDirectory(prefix='manual-gcc-evidence-') as directory:
            work = Path(directory)
            (work / 'compile.log').write_text('Hint: used config [Conf]\n', encoding='utf-8')
            for name, unit, diagnostic in (
                    ('12345678', 'cache-release/@msource.nim.c',
                     'source.nim:9:1: warning: set but unused [-Wunused-but-set-variable=]'),
                    ('abcdefgh', 'bridge.c',
                     'bridge.c:7:1: warning: "_GNU_SOURCE" redefined')):
                record = work / 'gcc-invocations' / ('invocation.' + name)
                record.mkdir(parents=True)
                argv = ['/usr/bin/gcc', '-c', unit, '-Wall', '-fmax-errors=0']
                (record / 'argv.nul').write_bytes(b'\0'.join(x.encode() for x in argv) + b'\0')
                (record / 'stderr.log').write_text(diagnostic + '\n', encoding='utf-8')
                (record / 'exit.status').write_text('0\n', encoding='ascii')
            row = {'owner': 'example', 'status': 'passed'}
            nim_compile_test.collect_diagnostics(row, work, work,
                                                {'source.nim': 'source.nim', 'bridge.c': 'bridge.c'})
            self.assertTrue(row['compiler_provenance_complete'])
            self.assertEqual(row['diagnostic_counts']['warning'], 2)
            first, second = row['diagnostics']
            self.assertEqual(first['category'], '-Wunused-but-set-variable')
            self.assertEqual(first['category_raw'], '-Wunused-but-set-variable=')
            self.assertEqual(first['compiler_unit']['kind'], 'nim-generated-c')
            self.assertEqual(second['category'], '_GNU_SOURCE redefined')
            self.assertEqual(second['compiler_unit']['kind'], 'authored-c')
            self.assertEqual(second['compiler_unit']['source'], 'bridge.c')

    def test_thread_macro_signature_keeps_warning_and_requires_exact_evidence(self):
        with tempfile.TemporaryDirectory(prefix='manual-thread-macro-') as directory:
            work = Path(directory)
            unit = 'cache-release/@pstd@stypedthreads.nim.c'
            record = work / 'gcc-invocations' / 'invocation.12345678'
            record.mkdir(parents=True)
            argv = ['/usr/bin/gcc', '-c', unit, '-Wall', '-fmax-errors=0']
            (record / 'argv.nul').write_bytes(b'\0'.join(x.encode() for x in argv) + b'\0')
            (record / 'exit.status').write_text('0\n', encoding='ascii')
            (record / 'variant').write_text('release\n', encoding='ascii')
            log = record / 'stderr.log'
            header = ('/usr/lib/nim/lib/nimbase.h:80:11: note: '
                      'this is the location of the previous definition\n'
                      '   80 | #  define _GNU_SOURCE 1\n')
            warning = (f"{work / unit}:168:9: warning: '_GNU_SOURCE' redefined\n"
                       '  168 | #define _GNU_SOURCE\n')
            for name, output, owner, variant, signature in (
                    ('exact', warning + header, 'help-gtk', 'release', True),
                    ('missing note', warning, 'help-gtk', 'release', False),
                    ('different macro', warning.replace('#define _GNU_SOURCE\n',
                                                       '#define _GNU_SOURCE 2\n') + header,
                     'help-gtk', 'release', False),
                    ('other header', warning + header.replace('nimbase.h', 'other.h'),
                     'help-gtk', 'release', False),
                    ('other owner', warning + header, 'example', 'release', False),
                    ('other variant', warning + header, 'help-gtk', 'audit', False)):
                with self.subTest(name=name):
                    log.write_text(output, encoding='utf-8')
                    (record / 'variant').write_text(variant + '\n', encoding='ascii')
                    row = {'owner': owner, 'status': 'passed'}
                    nim_compile_test.collect_diagnostics(row, work, work, {})
                    item = row['diagnostics'][0]
                    self.assertEqual(item['severity'], 'warning')
                    self.assertEqual(row['diagnostic_counts']['warning'], 1)
                    self.assertEqual('root_cause_signature' in item, signature)
                    self.assertEqual(item['root_cause_status'], 'unverified')
                    if signature:
                        self.assertEqual(item['root_cause_signature']['id'],
                                         'nim-thread-gnu-source-redefinition')
                        self.assertEqual(item['root_cause_signature']['previous_definition']['line'], 80)
                        self.assertTrue(row['compiler_provenance_complete'])
                        data = {'status': 'failed', 'strict_diagnostics': True,
                                'expected_owners': [owner], 'results': [row]}
                        nim_compile_test.publish_matrix_report(work, data, final=True)
                        self.assertEqual(data['diagnostic_status'], 'issues')
                        self.assertIn('nim-thread-gnu-source-redefinition',
                                      (work / 'report.txt').read_text(encoding='utf-8'))

    def test_thread_macro_signature_matches_webapp_manager_release_unit(self):
        with tempfile.TemporaryDirectory(prefix='manual-thread-macro-webapp-') as directory:
            work = Path(directory)
            unit = 'cache-release/@mmanager_main.nim.c'
            record = work / 'gcc-invocations' / 'invocation.abcdef01'
            record.mkdir(parents=True)
            argv = ['/usr/bin/gcc', '-c', unit, '-Wall', '-fmax-errors=0']
            (record / 'argv.nul').write_bytes(b'\0'.join(x.encode() for x in argv) + b'\0')
            (record / 'exit.status').write_text('0\n', encoding='ascii')
            (record / 'variant').write_text('release\n', encoding='ascii')
            header = ('/usr/lib/nim/lib/nimbase.h:80:11: note: '
                      'this is the location of the previous definition\n'
                      '   80 | #  define _GNU_SOURCE 1\n')
            warning = (f"{work / unit}:168:9: warning: '_GNU_SOURCE' redefined\n"
                       '  168 | #define _GNU_SOURCE\n')
            (record / 'stderr.log').write_text(warning + header, encoding='utf-8')
            row = {'owner': 'webapp-manager', 'status': 'passed'}
            nim_compile_test.collect_diagnostics(row, work, work, {})
            item = row['diagnostics'][0]
            self.assertEqual(item['severity'], 'warning')
            self.assertEqual(item['root_cause_signature']['id'],
                             'nim-thread-gnu-source-redefinition')
            # Reject other owners and non-release variants even with identical excerpts.
            for owner, variant in (('example', 'release'), ('webapp-manager', 'audit')):
                with self.subTest(owner=owner, variant=variant):
                    (record / 'variant').write_text(variant + '\n', encoding='ascii')
                    other = {'owner': owner, 'status': 'passed'}
                    nim_compile_test.collect_diagnostics(other, work, work, {})
                    self.assertNotIn('root_cause_signature', other['diagnostics'][0])

    def test_abi_floor_mismatch_annotates_without_waiving_failure(self):
        with tempfile.TemporaryDirectory(prefix='manual-abi-floor-') as directory:
            root = Path(directory)
            os_release = root / 'os-release'
            os_release.write_text('ID=debian\nVERSION_CODENAME="trixie"\n', encoding='utf-8')
            codename = nim_compile_test.host_suite_codename(os_release)
            self.assertEqual(codename, 'trixie')
            self.assertIsNone(nim_compile_test.host_suite_codename(root / 'missing'))
            cases = (
                ('webapp-runtime', 'wpe-webkit-2.0', '2.54', '2.48.3'),
                ('calendar-ui', 'gtk4', '4.20', '4.18.6'),
            )
            results = []
            for owner, pkg, required, detected in cases:
                row = {
                    'owner': owner,
                    'status': 'failed',
                    'diagnostic_counts': {'error': 1, 'warning': 0, 'hint': 0, 'note': 0},
                    'diagnostics': [{
                        'severity': 'error',
                        'phase': 'build-tool',
                        'origin': 'source',
                        'log': str(root / f'{owner}.log'),
                        'log_line': 1,
                        'message': (f'ValueError: Native dependency error: {pkg} requires >= '
                                    f'{required}; pkg-config detected {detected}'),
                        'details': [],
                    }],
                }
                self.assertTrue(nim_compile_test.annotate_abi_floor_mismatch(row, 'forky', codename))
                self.assertEqual(row['status'], 'failed')
                self.assertEqual(row['host_suite_codename'], 'trixie')
                self.assertTrue(row['abi_floor_mismatch'])
                self.assertEqual(row['abi_floor_details'],
                                 [{'package': pkg, 'required': required, 'detected': detected}])
                results.append(row)
            # Same-suite hosts and missing (unavailable) packages are never flagged as ABI mismatch.
            same_suite = dict(results[0])
            same_suite.pop('abi_floor_mismatch', None)
            same_suite.pop('abi_floor_details', None)
            same_suite.pop('host_suite_codename', None)
            self.assertFalse(nim_compile_test.annotate_abi_floor_mismatch(same_suite, 'forky', 'forky'))
            unavailable = {
                'owner': 'example',
                'status': 'failed',
                'diagnostics': [{
                    'severity': 'error',
                    'message': 'ValueError: Native dependency error: foo requires >= 1.0; pkg-config detected unavailable',
                }],
            }
            self.assertFalse(nim_compile_test.annotate_abi_floor_mismatch(unavailable, 'forky', 'trixie'))
            data = {'status': 'failed', 'suite': 'forky', 'host_suite_codename': 'trixie',
                    'expected_owners': [r['owner'] for r in results], 'results': results}
            nim_compile_test.publish_matrix_report(root, data, final=True)
            self.assertEqual(data['compilation_status'], 'failed')
            report_text = (root / 'report.txt').read_text(encoding='utf-8')
            self.assertIn('host_suite_codename: trixie', report_text)
            self.assertIn('abi_floor_mismatch: True', report_text)
            self.assertIn('build in a Debian forky environment', report_text)

    def test_retained_generated_sources_and_incomplete_invocations(self):
        with tempfile.TemporaryDirectory(prefix='manual-c-retention-') as directory:
            work = Path(directory)
            cache = work / 'cache-release'
            cache.mkdir()
            unit = cache / '@msource.nim.c'
            unit.write_bytes(b'int fixture;\n')
            record = work / 'gcc-invocations' / 'invocation.12345678'
            record.mkdir(parents=True)
            argv = ['/usr/bin/gcc', '-c', str(unit), '-Wall', '-fmax-errors=0']
            (record / 'argv.nul').write_bytes(b'\0'.join(x.encode() for x in argv) + b'\0')
            (record / 'stderr.log').write_bytes(b'')
            row = {'owner': 'example', 'status': 'passed'}
            def collect():
                nim_compile_test.collect_diagnostics(row, work, work, {}, expect_retained_c=True)
                return row['compiler_invocations'][0]
            self.assertFalse(collect()['complete'])  # no terminal status
            (record / 'exit.status').write_text('0\n', encoding='ascii')
            self.assertEqual(collect()['generated_source_sha256'], hashlib.sha256(unit.read_bytes()).hexdigest())
            self.assertTrue(row['compiler_provenance_complete'])
            self.assertTrue(row['generated_c_retention_complete'])
            unit.unlink()
            self.assertFalse(collect()['generated_source_retained'])
            self.assertFalse(row['generated_c_retention_complete'])
            (record / 'argv.nul').write_bytes(b'\0'.join(x.encode() for x in argv + ['-Wno-unused-label']) + b'\0')
            self.assertFalse(collect()['complete'])
            self.assertEqual(row['compiler_invocations'][0]['suppression_flags'], ['-Wno-unused-label'])
            (record / 'exit.status').write_text('999\n', encoding='ascii')
            self.assertIsNone(collect()['exit_code'])

    def test_variant_evidence_requires_exact_command_link_and_artifact(self):
        recipe = (SEED / nim_compile_test.RECIPE).read_bytes()
        self.assertEqual(nim_compile_test.expected_variants(recipe, ['waybar', 'help-gtk', 'archive-manager'], True),
                         {'waybar': ['release', 'contract'], 'help-gtk': ['release', 'audit'],
                          'archive-manager': ['release']})
        with tempfile.TemporaryDirectory(prefix='manual-variant-evidence-') as directory:
            work = Path(directory)
            row = {'owner': 'waybar', 'status': 'passed',
                   'expected_variants': ['release', 'contract']}
            records = []
            for i, variant in enumerate(row['expected_variants']):
                leaf, cache = nim_compile_test.ARTIFACT_VARIANTS[variant]
                unit = work / cache / '@msource.nim.c'
                unit.parent.mkdir()
                unit.write_bytes(b'int fixture;\n')
                artifact = work / leaf
                artifact.write_bytes(bytes(range(64)))
                artifact.chmod(0o600)
                (work / f'manual-artifact-{variant}.json').write_text(json.dumps({
                    'variant': variant, 'artifact': leaf, 'size': 64,
                    'sha256': hashlib.sha256(artifact.read_bytes()).hexdigest()}))
                (work / f'nim-command-{variant}.json').write_text(json.dumps([
                    '/usr/bin/nim', 'c', '--out:' + str(artifact), '--nimcache:' + str(unit.parent)]))
                for j, args in enumerate((['-c', str(unit)], ['-o', str(artifact), str(unit) + '.o'])):
                    record = work / 'gcc-invocations' / f'invocation.{i}{j}123456'
                    record.mkdir(parents=True)
                    argv = ['/usr/bin/gcc', *args, '-Wall', '-fmax-errors=0']
                    (record / 'argv.nul').write_bytes(b'\0'.join(x.encode() for x in argv) + b'\0')
                    (record / 'stderr.log').write_bytes(b'')
                    (record / 'exit.status').write_text('0\n')
                    (record / 'variant').write_text(variant + '\n')
                    records.append(record)
            def collect():
                nim_compile_test.collect_diagnostics(row, work, work, {}, expect_retained_c=True)
                return row['variant_evidence_complete']
            self.assertTrue(collect())
            (records[-1] / 'variant').write_text('release\n')
            self.assertFalse(collect())
            (records[-1] / 'variant').write_text('contract\n')
            (records[-1] / 'exit.status').write_text('1\n')
            self.assertFalse(collect())
            (records[-1] / 'exit.status').write_text('0\n')
            self.assertTrue(collect())
            (work / 'contract-test').write_bytes(b'x' * 64)
            self.assertFalse(collect())
            self.assertIn('digest mismatch', row['manual_artifact_errors']['contract'])

    def test_exact_generated_manifest_does_not_attribute_foreign_paths(self):
        with tempfile.TemporaryDirectory(prefix='manual-generated-provenance-') as directory:
            work = Path(directory)
            metadata = {'kind': 'nim', 'sha256': 'a' * 64, 'generator': 'fixture'}
            resource = {'kind': 'c', 'sha256': 'b' * 64, 'generator': 'fixture-resource'}
            (work / 'manual-provenance.json').write_text(json.dumps({'generated_inputs': {
                'main_menu_contract.nim': metadata, 'help_resources.c': resource}}))
            (work / 'compile.log').write_text(
                'main_menu_contract.nim:9:1: warning: generated [-Wunused-label]\n'
                '/foreign/main_menu_contract.nim:9:1: warning: foreign [-Wunused-label]\n'
                '../main_menu_contract.nim:9:1: warning: foreign [-Wunused-label]\n')
            row = {'owner': 'example', 'status': 'passed'}
            nim_compile_test.collect_diagnostics(row, work, work, {})
            self.assertEqual(row['diagnostic_counts']['warning'], 3)
            self.assertEqual(row['diagnostics'][0]['location_origin'], 'generated-input')
            self.assertEqual(row['diagnostics'][0]['generated_input']['sha256'], 'a' * 64)
            self.assertTrue(all('generated_input' not in d for d in row['diagnostics'][1:]))
            self.assertEqual(nim_compile_test.compiler_unit(
                ['/usr/bin/gcc', '-c', 'help_resources.c'], work, {},
                {'help_resources.c': resource})['kind'], 'generated-resource-c')

    def test_cpp_bridge_and_console_filter_preserve_evidence(self):
        work = Path('/fixture/owner')
        inputs = {'tomat_hook_toml.cpp': 'scripts/native/tomat_hook_toml.cpp'}
        unit = nim_compile_test.compiler_unit(
            ['/usr/bin/gcc', '-c', '-std=gnu++17', str(work / 'tomat_hook_toml.cpp')], work, inputs)
        self.assertEqual(unit, {'kind': 'authored-cxx', 'path': 'tomat_hook_toml.cpp',
                                'source': inputs['tomat_hook_toml.cpp']})
        self.assertEqual(nim_compile_test.compiler_unit(
            ['/usr/bin/gcc', '-c', 'unexpected.cpp'], work, inputs)['kind'], 'unclassified-c')
        diagnostics = nim_compile_test.parse_diagnostics([
            'tomat_hook_toml.cpp:1:2: warning: example [-Wdiscarded-qualifiers]',
            'cc1plus: warning: example',
            'tomat_hook_toml.cpp:2:2: error: example',
        ], work=work, inputs=inputs, log='gcc.log', isolated_compiler=True)
        self.assertEqual([item['phase'] for item in diagnostics], ['c-compiler'] * 3)
        self.assertEqual([nim_compile_test.console_diagnostic_visible(item, True)
                          for item in diagnostics], [False, False, True])
        self.assertTrue(all(nim_compile_test.console_diagnostic_visible(item, False)
                            for item in diagnostics))
        nim_warning = {'severity': 'warning', 'phase': 'nim'}
        self.assertTrue(nim_compile_test.console_diagnostic_visible(nim_warning, True))

    def test_literal_policy_is_inventoried_separately_from_runtime_lua(self):
        webapps_lua = 'hooks/target/etc/labwc/web-apps/'
        managed_net_lua = 'hooks/target/etc/labwc/managed-network/'
        schema2_managed_net = (
            managed_net_lua + 'defaults.lua',
            managed_net_lua + 'profiles.lua',
            managed_net_lua + 'backends.lua',
            managed_net_lua + 'proxies.lua.tmpl',
            managed_net_lua + 'limits.lua',
            managed_net_lua + 'firewall.lua.tmpl',
            managed_net_lua + 'dns.lua.tmpl',
            managed_net_lua + 'veth.lua.tmpl',
        )
        required = {name: b'fixture' for name in (
            nim_compile_test.APPLICATION_PROFILES, nim_compile_test.APPLICATION_POLICY,
            nim_compile_test.APPLICATION_GENERATOR, nim_compile_test.MANAGED_LUA + 'defaults.lua',
            nim_compile_test.MANAGED_LUA + 'applications.lua',
            nim_compile_test.TOMAT_LUA + 'tomat.lua', nim_compile_test.TOMAT_LUA + 'overlay.lua',
            webapps_lua + 'defaults.lua', webapps_lua + 'policy.lua',
            *schema2_managed_net)}
        template = nim_compile_test.MANAGED_LUA + 'applications.d/app.lua.template'
        required[template] = b'return {}'
        members = nim_compile_test.lua_members(required)
        self.assertIn(nim_compile_test.APPLICATION_PROFILES, members)
        self.assertIn(template, members)
        for member in schema2_managed_net:
            self.assertIn(member, members)
        self.assertNotIn(nim_compile_test.APPLICATION_GENERATOR, members)
        self.assertNotIn(nim_compile_test.APPLICATION_POLICY, members)
        del required[managed_net_lua + 'firewall.lua.tmpl']
        with self.assertRaisesRegex(ValueError, 'incomplete native Lua/policy inputs'):
            nim_compile_test.lua_members(required)
        required[managed_net_lua + 'firewall.lua.tmpl'] = b'fixture'
        del required[nim_compile_test.APPLICATION_POLICY]
        with self.assertRaisesRegex(ValueError, 'incomplete native Lua/policy inputs'):
            nim_compile_test.lua_members(required)

    def test_stdlib_bare_basename_origin_and_actionable_summary(self):
        work = Path('/fixture/owners/terminal')
        inputs = {'source.nim': 'scripts/native/terminal.nim',
                  'bridge.c': 'scripts/native/bridge.c'}
        lines = [
            'source.nim(1, 1) Warning: unused import [UnusedImport]\n',
            'source.nim:10:2: warning: unused [-Wunused-but-set-variable]\n',
            'source.nim:11:2: warning: const [-Wdiscarded-qualifiers]\n',
            'source.nim:12:2: warning: signedness [-Wpointer-sign]\n',
            'bridge.c:4:1: warning: unused param [-Wunused-parameter]\n',
            'iterators.nim:309:7: warning: unused [-Wunused-but-set-variable]\n',
            'unmapped.c:7:1: warning: review me [-Wmaybe-uninitialized]\n',
        ]
        rows = nim_compile_test.parse_diagnostics(lines, work=work, inputs=inputs, log='compile.log')
        self.assertEqual([r['origin'] for r in rows],
                         ['source', 'source', 'source', 'source', 'source', 'nim-library', 'other'])
        with tempfile.TemporaryDirectory(prefix='manual-actionable-') as directory:
            root = Path(directory)
            data = {'status': 'failed', 'expected_owners': ['terminal'],
                    'results': [{'owner': 'terminal', 'status': 'passed',
                                 'diagnostic_counts': {'error': 0, 'warning': 7, 'hint': 0, 'note': 0},
                                 'diagnostics': rows}]}
            nim_compile_test.publish_matrix_report(root, data, final=True)
            summary = data['summary']['actionable_summary']
            self.assertEqual(summary['nim_warnings'], 1)
            self.assertEqual(summary['authored_c_warnings'], 1)
            self.assertEqual(summary['actionable_nim_source_c_warnings'], 2)
            self.assertEqual(summary['upstream_nim_codegen_warnings'], 2)
            self.assertIn('Actionable summary:', (root / 'report.txt').read_text(encoding='utf-8'))

    def test_managed_network_lua_templates_render_with_production_initializer(self):
        values = {
            'DIR_ETC': '/etc',
            'DIR_ETC_STUBBY': '/etc/stubby',
            'DIR_USR_LOCAL_LIBEXEC': '/usr/local/libexec',
            'RUNTIME_PROXY_SERVER': 'hev',
            'SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE': 'false',
            'SYSTEM_DNS_CACHE_SIZE': '10000',
            'SYSTEM_DNS_CACHE_MIN_TTL': '60',
            'SYSTEM_NAMESERVERS_PORT': '853',
            'SYSTEM_NAMESERVERS_IPV4_DNS1': '192.0.2.53',
            'SYSTEM_NAMESERVERS_IPV6_DNS1': '2001:db8::53',
            'SYSTEM_NAMESERVERS_HOSTNAME_DNS1': 'resolver.example',
            'APP_VETH_IPV4_CIDR': '10.203.0.0/23',
            'APP_VETH_MAX_LEASES': '128',
            'APP_VETH_HOST_INTERFACE_PREFIX': 'veth',
            'APP_VETH_HOST_INTERFACE_SUFFIX': '-app',
            'APP_VETH_PEER_INTERFACE_SUFFIX': '-peer',
            'APP_VETH_NAMESPACE_INTERFACE': 'eth0',
            'APP_VETH_DNS_ADDRESS': '10.0.2.3',
            'APP_VETH_TLS_HOST_ADDRESS': '127.0.0.1',
            'APP_VETH_TLS_HOST_PORT': '53054',
            'APP_VETH_DNS_HOST_ADDRESS': '127.0.0.1',
            'APP_VETH_DNS_HOST_PORT': '53053',
            'LABWC_QBITTORRENT_PORT': '50308,50408',
        }
        raw_map = nim_compile_test.managed_network_policy_map(values)
        lines = dict(line.split('=', 1) for line in raw_map.decode('ascii').splitlines())
        self.assertEqual(len(lines), 19)
        self.assertEqual(lines['MANAGED_NETWORK_PROXY_DRIVER'], 'hev-socks5-server')
        self.assertEqual(lines['LABWC_QBITTORRENT_ETHERNET_PORT'], '50308')
        self.assertEqual(lines['LABWC_QBITTORRENT_WIFI_PORT'], '50408')
        self.assertEqual(lines['SYSTEM_DNS_UPSTREAM_TLS_CA_FILE'], '/etc/ssl/certs/ca-certificates.crt')
        bad_proxy = dict(values, RUNTIME_PROXY_SERVER='invalid')
        with self.assertRaisesRegex(ValueError, 'invalid RUNTIME_PROXY_SERVER'):
            nim_compile_test.managed_network_policy_map(bad_proxy)
        bad_ports = dict(values, LABWC_QBITTORRENT_PORT='50308,50308')
        with self.assertRaisesRegex(ValueError, 'invalid LABWC_QBITTORRENT_PORT'):
            nim_compile_test.managed_network_policy_map(bad_ports)
        # Render actual authored managed-network templates via stubby-config.py.
        source = {
            nim_compile_test.MANAGED_NETWORK_INITIALIZER: (
                SEED / nim_compile_test.MANAGED_NETWORK_INITIALIZER).read_bytes(),
        }
        for leaf in nim_compile_test.MANAGED_NETWORK_SOURCES:
            member = nim_compile_test.MANAGED_NETWORK_LUA + leaf
            source[member] = (SEED / member).read_bytes()
        with tempfile.TemporaryDirectory(prefix='manual-mn-lua-') as directory:
            root = Path(directory)
            renderer = object.__new__(nim_compile_test.Renderer)
            renderer.source = source
            renderer.values = values
            renderer.paths = {'PATH_DIR_ETC': '/etc', 'PATH_DIR_ETC_STUBBY': '/etc/stubby',
                              'PATH_DIR_USR_LOCAL_LIBEXEC': '/usr/local/libexec'}
            renderer.work = root / 'render-input'
            renderer.work.mkdir(mode=0o700)
            renderer.log_dir = root / 'renderer-logs'
            renderer.log_dir.mkdir(mode=0o700)
            renderer.cache = {}
            renderer.failures = {}
            for leaf in ('dns.lua.tmpl', 'firewall.lua.tmpl', 'proxies.lua.tmpl', 'veth.lua.tmpl'):
                member = nim_compile_test.MANAGED_NETWORK_LUA + leaf
                rendered = renderer.render(member)
                self.assertNotIn(b'__INSTALLER_', rendered)
                self.assertIn(b'return {', rendered)
            self.assertIn(b'"hev-socks5-server"',
                          renderer.cache[nim_compile_test.MANAGED_NETWORK_LUA + 'proxies.lua.tmpl'])
            self.assertIn(b'ethernet = 50308,',
                          renderer.cache[nim_compile_test.MANAGED_NETWORK_LUA + 'firewall.lua.tmpl'])

    def test_build_waybar_dedupe_compiler_flags_preserves_pairs_and_link_order(self):
        spec = importlib.util.spec_from_file_location('build_waybar_dedupe', SEED / plan.RECIPE)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        cflags = ['-I/usr/include/glib-2.0', '-isystem', '/usr/include/mit-krb5',
                  '-pthread', '-I/usr/include/glib-2.0', '-isystem', '/usr/include/mit-krb5',
                  '-D_REENTRANT', '-D_REENTRANT']
        self.assertEqual(module.dedupe_compiler_flags(cflags),
                         ['-I/usr/include/glib-2.0', '-isystem', '/usr/include/mit-krb5',
                          '-pthread', '-D_REENTRANT'])
        libs = ['-lgtk4-layer-shell', '-lgtk-4', '-lglib-2.0',
                '-lwayland-client', '-lgtk-4', '-lglib-2.0', '-lwayland-client']
        deduped_libs = module.dedupe_compiler_flags(libs)
        self.assertEqual(deduped_libs,
                         ['-lgtk4-layer-shell', '-lgtk-4', '-lglib-2.0', '-lwayland-client'])
        self.assertLess(deduped_libs.index('-lgtk4-layer-shell'), deduped_libs.index('-lgtk-4'))
        self.assertLess(deduped_libs.index('-lgtk4-layer-shell'), deduped_libs.index('-lwayland-client'))

    def test_matrix_distinguishes_strict_diagnostic_failure_from_compile_failure(self):
        with tempfile.TemporaryDirectory(prefix='manual-diagnostic-status-') as directory:
            root = Path(directory)
            log = root / 'compile.log'
            log.write_text('source.nim(1, 1) Warning: test [Spacing]\n', encoding='utf-8')
            row = {'owner': 'example', 'status': 'passed'}
            nim_compile_test.collect_diagnostics(row, root, root, {'source.nim': 'example.nim'})
            self.assertEqual(row['diagnostics'][0]['phase'], 'nim')
            data = {'status': 'failed', 'strict_diagnostics': True,
                    'expected_owners': ['example'], 'results': [row]}
            nim_compile_test.publish_matrix_report(root, data, final=True)
            self.assertEqual(data['compilation_status'], 'passed')
            self.assertEqual(data['diagnostic_status'], 'issues')
            self.assertEqual(data['summary']['failed'], 0)
            self.assertIn('compilation_status: passed',
                          (root / 'report.txt').read_text(encoding='utf-8'))
            row['status'] = 'failed'
            nim_compile_test.publish_matrix_report(root, data, final=True)
            self.assertEqual(data['compilation_status'], 'failed')
            self.assertEqual(data['diagnostic_status'], 'incomplete')

    def test_diagnostic_report_retains_uncapped_errors(self):
        with tempfile.TemporaryDirectory(prefix='manual-diagnostics-') as directory:
            root = Path(directory)
            log = root / 'compile.log'
            log.write_text('source.nim(1, 1) Warning: test [Spacing]\n'
                           + ''.join(f'source.nim({i}, 1) Error: bad\n'
                                     for i in range(2, 502)), encoding='utf-8')
            row = {'owner': 'example', 'status': 'failed'}
            nim_compile_test.collect_diagnostics(row, root, root, {'source.nim': 'example.nim'})
            self.assertEqual(row['diagnostic_counts']['error'], 500)
            self.assertEqual(row['diagnostic_counts']['warning'], 1)
            data = {'status': 'failed', 'expected_owners': ['example', 'not-run'],
                    'results': [row]}
            nim_compile_test.publish_matrix_report(root, data, final=True)
            self.assertEqual(data['summary']['unattempted'], 1)
            self.assertEqual(data['summary']['diagnostics']['error'], 500)
            self.assertIn('ERROR example.nim:501:1: bad',
                          (root / 'report.txt').read_text(encoding='utf-8'))
            self.assertIn('test [Spacing]', (root / 'report.json').read_text(encoding='utf-8'))

    def test_successful_compile_warnings_and_failed_renderer_output_are_retained(self):
        with tempfile.TemporaryDirectory(prefix='manual-diagnostics-') as directory:
            root = Path(directory)
            log = root / 'compile.log'
            log.write_text('source.nim(1, 1) Warning: test [Spacing]\n', encoding='utf-8')
            row = {'owner': 'example', 'status': 'passed'}
            nim_compile_test.collect_diagnostics(row, root, root, {'source.nim': 'example.nim'})
            self.assertEqual(row['diagnostic_counts']['warning'], 1)
            self.assertNotIn('failure_output', row)
            failed_log = root / 'renderer.log'
            failed_log.write_text('specific renderer failure\n', encoding='utf-8')
            error = nim_compile_test.StageFailure(
                type('Stage', (), {'returncode': 1, 'timed_out': False})(), failed_log)
            rendered = nim_compile_test.RenderFailure(
                'scripts/native/example.nim', nim_compile_test.failure_fields(error))
            failed = {'owner': 'example', 'status': 'failed',
                      **nim_compile_test.failure_fields(rendered)}
            nim_compile_test.collect_diagnostics(failed, root, root, {})
            self.assertEqual(failed['returncode'], 1)
            self.assertEqual(failed['failure_source'], 'scripts/native/example.nim')
            self.assertIn('specific renderer failure', failed['failure_output'][str(failed_log)])

    def test_uncertain_cleanup_diagnostics_use_finite_log_snapshot(self):
        with tempfile.TemporaryDirectory(prefix='manual-diagnostics-') as directory:
            root = Path(directory)
            log = root / 'compile.log'
            log.write_text('source.nim(1, 1) Warning: first [Spacing]\n'
                           'source.nim(2, 1) Warning: second [Spacing]\n',
                           encoding='utf-8')
            lines = nim_compile_test.snapshot_lines(log)
            self.assertIn('first', next(lines))
            with log.open('a', encoding='utf-8') as stream:
                stream.write('source.nim(3, 1) Warning: appended [Spacing]\n')
            self.assertEqual(len(list(lines)), 1)
            row = {'owner': 'example', 'status': 'outcome-unknown'}
            nim_compile_test.collect_diagnostics(row, root, root, {})
            self.assertTrue(row['diagnostics_provisional'])
            self.assertEqual(row['diagnostic_counts']['warning'], 3)

    def test_compile_entrypoint_does_not_run_runtime_smokes_or_cache(self):
        tree = ast.parse((SEED / plan.RECIPE).read_bytes())
        functions = {node.name: node for node in tree.body
                     if isinstance(node, ast.FunctionDef)}
        def calls(name):
            return {node.func.id for node in ast.walk(functions[name])
                    if isinstance(node, ast.Call) and isinstance(node.func, ast.Name)}
        self.assertIn('prepare_native_inputs', calls('main'))
        manual_calls = calls('manual_compile')
        self.assertTrue({'prepare_native_inputs', 'build', 'verify_elf'}.issubset(manual_calls))
        self.assertTrue({'restore_release', 'retain_release',
                         'executable_admission_smoke', 'zram_executable_smoke',
                         'appearance_smoke'}.isdisjoint(manual_calls))

    def test_authored_module_note_attribution_surfaces_hidden_actionable_warnings(self):
        work = Path('/fixture/owners/appearance-cli')
        inputs = {'palette_css.nim': 'scripts/native/labwc-appearance/palette_css.nim'}
        lines = [
            "/usr/lib/nim/lib/system.nim: In function 'states_u0__palette95css':\n",
            "/usr/lib/nim/lib/system.nim:409:9: warning: 'result' may be used uninitialized [-Wmaybe-uninitialized]\n",
            str(work / 'palette_css.nim') + ":69:46: note: 'result' was declared here\n",
            "iterators.nim: In function 'other_u0__palette95css':\n",
            "iterators.nim:205:9: warning: 'result' may be used uninitialized [-Wmaybe-uninitialized]\n",
            "/usr/lib/nim/lib/system.nim:10:5: note: 'result' was declared here\n",
        ]
        diagnostics = nim_compile_test.parse_diagnostics(
            lines, work=work, inputs=inputs, log='stderr.log', isolated_compiler=True)
        authored_record = {'unit': {'kind': 'nim-generated-c', 'path': 'cache-release/@mpalette_css.nim.c'}}
        nim_compile_test.annotate_authored_source_note_attribution(diagnostics, authored_record)
        self.assertEqual(diagnostics[0]['origin'], 'nim-library')
        self.assertEqual(diagnostics[0]['authored_note_attribution']['source'],
                         'scripts/native/labwc-appearance/palette_css.nim')
        self.assertEqual(diagnostics[0]['authored_note_attribution']['line'], 69)
        self.assertNotIn('authored_note_attribution', diagnostics[2])
        self.assertEqual(
            nim_compile_test.console_diagnostic_summary(diagnostics[0]),
            "  WARNING scripts/native/labwc-appearance/palette_css.nim:69 "
            "(via /usr/lib/nim/lib/system.nim:409): "
            "'result' may be used uninitialized [-Wmaybe-uninitialized]")
        self.assertIsNone(nim_compile_test.console_diagnostic_summary(diagnostics[2]))

        # Stdlib translation units (@p*.nim.c) are never reattributed.
        stdlib_diags = nim_compile_test.parse_diagnostics(
            lines[:3], work=work, inputs=inputs, log='stderr.log', isolated_compiler=True)
        stdlib_record = {'unit': {'kind': 'nim-generated-c', 'path': 'cache-release/@psystem.nim.c'}}
        nim_compile_test.annotate_authored_source_note_attribution(stdlib_diags, stdlib_record)
        self.assertNotIn('authored_note_attribution', stdlib_diags[0])

        with tempfile.TemporaryDirectory(prefix='manual-authored-note-') as directory:
            root = Path(directory)
            data = {
                'expected_owners': ['appearance-cli'],
                'results': [{
                    'owner': 'appearance-cli', 'status': 'passed',
                    'diagnostics': diagnostics,
                    'diagnostics_by_origin': nim_compile_test.diagnostics_by_origin(diagnostics),
                    'diagnostic_counts': {'error': 0, 'warning': 2, 'hint': 0, 'note': 2},
                }],
            }
            nim_compile_test.publish_matrix_report(root, data, final=True)
            summary = data['summary']['actionable_summary']
            self.assertEqual(summary['actionable_nim_source_c_warnings'], 1)
            self.assertEqual(summary['upstream_nim_codegen_warnings'], 1)
            self.assertIn('Authored note attribution:',
                          (root / 'report.txt').read_text(encoding='utf-8'))

    def test_lua_validation_reporting_and_llvm_strip_plain_string_probe(self):
        with tempfile.TemporaryDirectory(prefix='manual-lua-status-') as directory:
            root = Path(directory)
            skipped = {
                'expected_owners': ['example'],
                'results': [{'owner': 'example', 'status': 'passed',
                             'diagnostic_counts': {'error': 0, 'warning': 0, 'hint': 0, 'note': 0},
                             'diagnostics': []}],
                'lua_requested': False,
                'expected_lua_sources': [],
                'lua_results': [],
            }
            nim_compile_test.publish_matrix_report(root, skipped, final=True)
            self.assertEqual(skipped['lua_validation'], 'skipped (--lua not passed)')
            self.assertIn('lua_validation: skipped (--lua not passed)',
                          (root / 'report.txt').read_text(encoding='utf-8'))
            executed = {
                **skipped,
                'lua_requested': True,
                'expected_lua_sources': ['a.lua', 'b.lua'],
                'lua_results': [
                    {'source': 'a.lua', 'status': 'passed', 'diagnostics': [],
                     'diagnostic_counts': {'error': 0, 'warning': 0, 'hint': 0, 'note': 0}},
                    {'source': 'b.lua', 'status': 'passed', 'diagnostics': [],
                     'diagnostic_counts': {'error': 0, 'warning': 0, 'hint': 0, 'note': 0}},
                ],
            }
            nim_compile_test.publish_matrix_report(root, executed, final=True)
            self.assertEqual(executed['lua_validation'], '2/2 passed')
            self.assertIn('lua_validation: 2/2 passed',
                          (root / 'report.txt').read_text(encoding='utf-8'))
        # Ensure llvm-strip-21 is appended as a plain tool name string (not a tuple).
        source = (Path(__file__).resolve().parents[1] / 'nim_compile_test.py').read_text(encoding='utf-8')
        self.assertIn("if Path('/usr/bin/llvm-strip-21').is_file():\n            toolchain_tools.append('llvm-strip-21')", source)


if __name__ == '__main__':
    unittest.main()
