"""Minimal-Perl batch regressions; execute only in the reviewed private image."""
from __future__ import annotations

from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()

import hashlib
import collections
import json
import os
import re
import resource
import shlex
import shutil
import subprocess
import tarfile
import tempfile
import unittest
from fixture_render import compiled_runtime_paths


RENDERER = Path(__file__).resolve().parents[1] / 'scripts/common/render.pl'
PUBLICATION = RENDERER.parent / 'modules/files-logging.sh'
RUNTIME_FIELDS = dict(line.split('\t') for line in
                      (RENDERER.parents[2] / 'catalog/runtime-paths.tsv').read_text(encoding='utf-8').splitlines()
                      if line and not line.startswith('#'))
SELECTORS = {'scripts': 'scripts', 'target': 'assets', 'installer': 'hooks/installer',
             'late': 'scripts/late', 'desktop': 'scripts/desktop', 'firstboot': 'scripts/firstboot',
             'appearance-registry': 'assets/appearance/fields.json.tmpl',
             'perl-assets': 'catalog/perl.tsv', 'profile-assets': 'catalog/profile.tsv'}


class PreparedBootstrapTests(unittest.TestCase):
    """Adoption starts from bootstrap.sh alone, as the supervised late shell does."""

    def prepared_receipt(self, stage, archive, manifest, identity):
        members = {'member': b'fixture\n', '.hidden': b'hidden\n',
                   '.config/nested': b'nested\n'}
        for name, data in members.items():
            path = stage / 'source' / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            path.chmod(0o644)
        index = ''.join(name + '\n' for name in sorted(members)).encode('ascii')
        (stage / 'inputs/prepared-members').write_bytes(index)
        (stage / 'inputs/prepared-members').chmod(0o600)
        (stage / 'inputs/paths.map').write_bytes(b'')
        (stage / 'inputs/paths.map').chmod(0o600)
        published = b'fixture\n'
        (stage / 'inputs/published-assets.tsv').write_bytes(published)
        (stage / 'inputs/published-assets.tsv').chmod(0o600)
        receipt = {'format': 2, 'members': len(members), 'input_bytes': sum(map(len, members.values())),
                   'rendered_files': 0, 'rendered_bytes': 0, 'published_perl_files': 1,
                   'source_archive_sha256': archive, 'source_manifest_sha256': manifest,
                   'source_identity': identity}
        (stage / 'receipt.json').write_text(json.dumps(receipt, separators=(',', ':')) + '\n', encoding='ascii')
        (stage / 'receipt.json').chmod(0o600)

    def test_fresh_shell_loads_lifecycle_before_prepared_payload_checks(self):
        common = RENDERER.parent
        with tempfile.TemporaryDirectory(prefix='prepared-bootstrap-', dir='/workspace') as temporary:
            root = Path(temporary)
            runtime = root / 'runtime'
            stage = root / 'target/stage'
            (runtime / 'bootstrap').mkdir(parents=True)
            (stage / 'inputs').mkdir(parents=True)
            (stage / 'source').mkdir()
            stage.chmod(0o700)
            marker = runtime / 'ready'
            archive = 'a' * 64
            manifest = 'b' * 64
            identity = f'verified-v1 {archive} {manifest} /fixture-seed\n'
            for path in (marker, stage / 'identity', runtime / 'bootstrap/payload.ready'):
                path.write_text(identity, encoding='ascii')
                path.chmod(0o600)
            self.prepared_receipt(stage, archive, manifest, '/fixture-seed')
            (stage / 'inputs/published-assets.tsv').write_text('fixture\n', encoding='ascii')
            (stage / 'inputs/published-assets.tsv').chmod(0o600)
            shells = [['/bin/dash']]
            if shutil.which('busybox'):
                shells.append([shutil.which('busybox'), 'sh'])
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'TMPDIR': str(root),
                   'TMP': str(root), 'TEMP': str(root), 'LC_ALL': 'C',
                   'INSTALLER_SOURCE_LIBRARY': str(common / 'source.sh'),
                   'INSTALLER_RUNTIME_DIR': str(runtime), 'DIR_INSTALLER_RUNTIME': str(runtime),
                   'TARGET_ROOT': str(root / 'target'), 'DIR_INSTALLER_TARGET_STAGE': '/stage',
                   'FILE_INSTALLER_TARGET_RENDER_READY': str(marker)}
            code = '\n'.join((
                '. ' + shlex.quote(str(common / 'bootstrap.sh')),
                'sha256sum() { printf "UNEXPECTED_HASH\\n" >&2; return 97; }',
                'ls() { case "$1" in -lnR|-R) printf "UNEXPECTED_SCAN\\n" >&2; return 96 ;; esac; command ls "$@"; }',
                'if command -v installer_lifecycle_parent_safe >/dev/null 2>&1; then exit 98; fi',
                'bootstrap_load_prepared_source file://localhost/fixture-seed/preseed.cfg?fixture=1',
                'command -v installer_lifecycle_parent_safe >/dev/null',
                '[ "$BOOTSTRAP_PREPARED_SOURCE_ROOT" = "$TARGET_ROOT/stage/source" ]',
                '[ "$BOOTSTRAP_PREPARED_SEED_BASE" = /fixture-seed ]',
                'bootstrap_copy_prepared_file /fixture-seed .config/nested "$TARGET_ROOT/result"',
                '[ "$(cat "$TARGET_ROOT/result")" = nested ]',
                'bootstrap_load_prepared_source /fixture-seed'))
            for shell in shells:
                with self.subTest(shell=shell):
                    result = subprocess.run([*shell, '-eu', '-c', code], env=env,
                                            capture_output=True, timeout=15, check=False)
                    self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))

    def test_prepared_seed_identity_must_match_authenticated_request(self):
        common = RENDERER.parent
        with tempfile.TemporaryDirectory(prefix='prepared-seed-mismatch-', dir='/workspace') as temporary:
            root = Path(temporary)
            runtime = root / 'runtime'
            stage = root / 'target/stage'
            (runtime / 'bootstrap').mkdir(parents=True)
            (stage / 'inputs').mkdir(parents=True)
            (stage / 'source').mkdir()
            stage.chmod(0o700)
            marker = runtime / 'ready'
            archive = 'c' * 64
            manifest = 'd' * 64
            identity = f'verified-v1 {archive} {manifest} /other-seed\n'
            for path in (marker, stage / 'identity', runtime / 'bootstrap/payload.ready'):
                path.write_text(identity, encoding='ascii')
                path.chmod(0o600)
            self.prepared_receipt(stage, archive, manifest, '/other-seed')
            (stage / 'inputs/published-assets.tsv').write_text('fixture\n', encoding='ascii')
            (stage / 'inputs/published-assets.tsv').chmod(0o600)
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'TMPDIR': str(root),
                   'TMP': str(root), 'TEMP': str(root), 'LC_ALL': 'C',
                   'INSTALLER_SOURCE_LIBRARY': str(common / 'source.sh'),
                   'INSTALLER_RUNTIME_DIR': str(runtime), 'DIR_INSTALLER_RUNTIME': str(runtime),
                   'TARGET_ROOT': str(root / 'target'), 'DIR_INSTALLER_TARGET_STAGE': '/stage',
                   'FILE_INSTALLER_TARGET_RENDER_READY': str(marker)}
            code = '\n'.join((
                '. ' + shlex.quote(str(common / 'bootstrap.sh')),
                'bootstrap_load_prepared_source /fixture-seed'))
            result = subprocess.run(['/bin/dash', '-eu', '-c', code], env=env,
                                    capture_output=True, timeout=15, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn(
                b'prepared target payload seed identity differs from selected request',
                result.stderr)

    def test_prepared_mutations_fail_without_fetching_or_replacing_destination(self):
        common = RENDERER.parent
        for mutation in ('symlink', 'hardlink', 'sentinel', 'ready', 'receipt', 'index'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(prefix='prepared-identity-', dir='/workspace') as temporary:
                root = Path(temporary)
                runtime = root / 'runtime'
                stage = root / 'target/stage'
                (runtime / 'bootstrap').mkdir(parents=True)
                (stage / 'inputs').mkdir(parents=True)
                (stage / 'source').mkdir()
                stage.chmod(0o700)
                marker = runtime / 'ready'
                archive = 'a' * 64
                manifest = 'b' * 64
                identity = f'verified-v1 {archive} {manifest} /fixture-seed\n'
                for path in (marker, stage / 'identity', runtime / 'bootstrap/payload.ready'):
                    path.write_text(identity, encoding='ascii')
                    path.chmod(0o600)
                self.prepared_receipt(stage, archive, manifest, '/fixture-seed')
                published = stage / 'inputs/published-assets.tsv'
                published.write_text('fixture\n', encoding='ascii')
                published.chmod(0o600)
                if mutation == 'symlink':
                    other = root / 'other'
                    other.write_bytes(b'fixture\n')
                    (stage / 'source/member').unlink()
                    (stage / 'source/member').symlink_to(other)
                elif mutation == 'hardlink':
                    os.link(stage / 'source/member', root / 'linked')
                elif mutation == 'sentinel':
                    (stage / 'source/prepared-sentinel').write_bytes(b'unexpected\n')
                elif mutation == 'ready':
                    marker.unlink()
                elif mutation == 'receipt':
                    receipt = (stage / 'receipt.json').read_text(encoding='ascii')
                    (stage / 'receipt.json').write_text(receipt.replace(archive, 'c' * 64), encoding='ascii')
                else:
                    (stage / 'inputs/prepared-members').write_text('invalid\n', encoding='ascii')
                destination = root / 'destination'
                destination.write_bytes(b'previous\n')
                env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'TMPDIR': str(root),
                       'TMP': str(root), 'TEMP': str(root), 'LC_ALL': 'C',
                       'INSTALLER_SOURCE_LIBRARY': str(common / 'source.sh'),
                       'INSTALLER_RUNTIME_DIR': str(runtime), 'DIR_INSTALLER_RUNTIME': str(runtime),
                       'TARGET_ROOT': str(root / 'target'), 'DIR_INSTALLER_TARGET_STAGE': '/stage',
                       'FILE_INSTALLER_TARGET_RENDER_READY': str(marker)}
                code = '\n'.join((
                    '. ' + shlex.quote(str(common / 'bootstrap.sh')),
                    'source_fetch() { printf "UNEXPECTED_FETCH\\n" >&2; return 99; }',
                    'bootstrap_load_prepared_source /fixture-seed',
                    'bootstrap_copy_prepared_file /fixture-seed ' +
                    ('prepared-sentinel' if mutation == 'sentinel' else 'member') + ' ' +
                    shlex.quote(str(destination))))
                result = subprocess.run(['/bin/dash', '-eu', '-c', code], env=env,
                                        capture_output=True, timeout=15, check=False)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn(b'UNEXPECTED_FETCH', result.stderr)
                self.assertEqual(destination.read_bytes(), b'previous\n')


class PreparedPerlReuseTests(unittest.TestCase):
    """Keep base-stage libraries across late cleanup, restoration and reruns.

    Only fixture file bytes are copied. The real bootstrap and network cleanup
    functions run in the guarded image; no Perl module or network helper runs.
    """

    @classmethod
    def setUpClass(cls):
        cls.catalogs = {}
        for suite in ('forky', 'trixie'):
            with tarfile.open(RENDERER.parents[3] / suite / 'payload.tar.gz', 'r:gz') as archive:
                member = archive.getmember('catalog/compiled/shared-perl-assets.tsv')
                if not member.isfile() or member.size > 1024 * 1024:
                    raise ValueError('invalid fixture Perl catalog')
                stream = archive.extractfile(member)
                if stream is None:
                    raise ValueError('missing fixture Perl catalog')
                with stream:
                    cls.catalogs[suite] = [line.split('\t') for line in
                                           stream.read(1024 * 1024 + 1).decode('ascii').splitlines()]

    def fixture(self, root, suite):
        target = root / 'target'
        prepared = root / 'prepared'
        inputs = prepared / 'inputs'
        inputs.mkdir(parents=True)
        target.mkdir()
        rows = []
        for source, relative, family in self.catalogs[suite]:
            self.assertIn(family, ('common', 'desktop', 'server'))
            self.assertNotIn('..', Path(source).parts)
            self.assertNotIn('..', Path(relative).parts)
            self.assertFalse(Path(source).is_absolute())
            self.assertFalse(Path(relative).is_absolute())
            path = prepared / 'source' / source
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(('prepared fixture: ' + source + '\n').encode('ascii'))
            path.chmod(0o644)
            rows.append(f'{source}\t/modules/{relative}\t0644\n')
        (inputs / 'published-assets.tsv').write_text(''.join(rows), encoding='ascii')
        (inputs / 'prepared-members').write_text(''.join(
            source + '\n' for source, _relative, _family in self.catalogs[suite]), encoding='ascii')
        env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'LC_ALL': 'C',
               'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root),
               'TARGET_ROOT': str(target), 'FIXTURE_INPUTS': str(inputs),
               'BOOTSTRAP_PREPARED_SOURCE_ROOT': str(prepared / 'source'),
               'BOOTSTRAP_PREPARED_SEED_BASE': '/fixture-seed',
               'SOURCE_LIBRARY': str(RENDERER.parent / 'source.sh'),
               'BOOTSTRAP_LIBRARY': str(RENDERER.parent / 'bootstrap.sh')}
        return target, env

    def shell(self, shell, code, env):
        setup = '\n'.join((
            '. "$SOURCE_LIBRARY"', '. "$BOOTSTRAP_LIBRARY"',
            'bootstrap_fatal() { printf "%s\\n" "$*" >&2; exit 93; }',
            'source_fetch() { printf "UNEXPECTED_FETCH\\n" >&2; return 97; }',
            'sha256sum() { printf "UNEXPECTED_HASH\\n" >&2; return 96; }',
            'BOOTSTRAP_PREPARED_MEMBER_INDEX=$(cat "$FIXTURE_INPUTS/prepared-members")',
            'BOOTSTRAP_PREPARED_PUBLISHED_ASSETS=$(cat "$FIXTURE_INPUTS/published-assets.tsv")'))
        return subprocess.run([*shell, '-eu', '-c', setup + '\n' + code],
                              env=env, capture_output=True, timeout=90, check=False)

    def test_every_catalog_member_can_be_reused_and_restored_without_fetching(self):
        shells = [['/bin/dash']]
        if shutil.which('busybox'):
            shells.append([shutil.which('busybox'), 'sh'])
        for suite in self.catalogs:
            for shell in shells:
                with self.subTest(suite=suite, shell=shell), tempfile.TemporaryDirectory(
                        prefix='prepared-perl-reuse-', dir='/workspace') as temporary:
                    root = Path(temporary)
                    target, env = self.fixture(root, suite)
                    code = '\n'.join((
                        'while IFS="$(printf "\\t")" read -r source target mode; do',
                        '  if bootstrap_prepared_asset_published "$source" "$target" "$mode"; then',
                        '    [ "$EXPECT_PRESENT" = true ] || exit 94',
                        '  else',
                        '    [ "$EXPECT_PRESENT" = false ] || exit 95',
                        '    bootstrap_fetch_seed_file /fixture-seed "$source" "$TARGET_ROOT$target" "$mode"',
                        '    bootstrap_prepared_asset_published "$source" "$target" "$mode"',
                        '  fi',
                        'done <"$FIXTURE_INPUTS/published-assets.tsv"'))
                    identities = {}
                    for present in ('false', 'true'):
                        result = self.shell(shell, code, {**env, 'EXPECT_PRESENT': present})
                        self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
                        self.assertNotIn(b'UNEXPECTED_', result.stderr)
                        for source, relative, _family in self.catalogs[suite]:
                            path = target / 'modules' / relative
                            self.assertEqual(path.read_bytes(),
                                             ('prepared fixture: ' + source + '\n').encode('ascii'))
                            self.assertEqual(path.stat().st_mode & 0o7777, 0o644)
                            if present == 'false':
                                identities[relative] = path.stat().st_ino
                            else:
                                self.assertEqual(path.stat().st_ino, identities[relative])

    def test_unsafe_published_members_fail_without_touching_previous_bytes(self):
        for mutation in ('symlink', 'dangling-symlink', 'hardlink', 'directory', 'mode'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                    prefix='prepared-perl-unsafe-', dir='/workspace') as temporary:
                root = Path(temporary)
                target, env = self.fixture(root, 'forky')
                source, relative, _family = next(row for row in self.catalogs['forky']
                                                 if row[1] == 'network/ManagedNetwork/CLI.pm')
                destination = target / 'modules' / relative
                destination.parent.mkdir(parents=True)
                protected = root / 'protected'
                protected.write_bytes(b'previous\n')
                protected.chmod(0o644)
                if mutation in ('symlink', 'dangling-symlink'):
                    destination.symlink_to(protected if mutation == 'symlink' else root / 'absent')
                elif mutation == 'hardlink':
                    os.link(protected, destination)
                elif mutation == 'directory':
                    destination.mkdir()
                else:
                    destination.write_bytes(b'previous\n')
                    destination.chmod(0o600)
                before = destination.lstat()
                code = 'bootstrap_prepared_asset_published ' + ' '.join(map(shlex.quote, (
                    source, '/modules/' + relative, '0644')))
                result = self.shell(['/bin/dash'], code, env)
                self.assertEqual(result.returncode, 93, result.stdout + result.stderr)
                self.assertIn(b'published prepared Perl member', result.stderr)
                self.assertNotIn(b'UNEXPECTED_', result.stderr)
                self.assertEqual(destination.lstat().st_ino, before.st_ino)
                self.assertEqual(destination.lstat().st_mode, before.st_mode)
                self.assertEqual(protected.read_bytes(), b'previous\n')
                if mutation == 'mode':
                    self.assertEqual(destination.read_bytes(), b'previous\n')

    def test_restoration_requires_the_prepared_member_without_remote_fallback(self):
        for mutation in ('missing', 'symlink', 'hardlink'):
            with self.subTest(mutation=mutation), tempfile.TemporaryDirectory(
                    prefix='prepared-perl-source-', dir='/workspace') as temporary:
                root = Path(temporary)
                target, env = self.fixture(root, 'forky')
                source, relative, _family = next(row for row in self.catalogs['forky']
                                                 if row[1] == 'network/ManagedNetwork/CLI.pm')
                prepared = Path(env['BOOTSTRAP_PREPARED_SOURCE_ROOT']) / source
                prepared.unlink()
                protected = root / 'protected'
                protected.write_bytes(b'previous\n')
                protected.chmod(0o644)
                if mutation == 'symlink':
                    prepared.symlink_to(protected)
                elif mutation == 'hardlink':
                    os.link(protected, prepared)
                args = ' '.join(map(shlex.quote, (source, '/modules/' + relative, '0644')))
                code = '\n'.join((
                    'if bootstrap_prepared_asset_published ' + args + '; then exit 94; fi',
                    'bootstrap_fetch_seed_file /fixture-seed ' + ' '.join(map(shlex.quote, (
                        source, str(target / 'modules' / relative), '0644')))))
                result = self.shell(['/bin/dash'], code, env)
                self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
                self.assertNotIn(b'UNEXPECTED_', result.stderr)
                self.assertFalse((target / 'modules' / relative).exists())
                self.assertEqual(protected.read_bytes(), b'previous\n')

    def test_network_cleanup_preserves_base_stage_perl_libraries(self):
        with tempfile.TemporaryDirectory(prefix='prepared-network-cleanup-', dir='/workspace') as temporary:
            root = Path(temporary)
            _target, env = self.fixture(root, 'forky')
            removals = root / 'removals'
            code = '\n'.join((
                '. "$NETWORK_LIBRARY"',
                'remove_target_asset() { printf "%s\\n" "$1" >>"$REMOVALS"; }',
                'remove_target_managed_network_handoff',
                'remove_target_managed_network_handoff'))
            result = self.shell(['/bin/dash'], code, {
                **env, 'NETWORK_LIBRARY': str(RENDERER.parents[1] / 'late/network.sh'),
                'REMOVALS': str(removals), 'DIR_PERL5_SITE_PERL': '/modules',
                'FILE_MANAGED_NETWORK_DEFAULT': '/config/host.conf'})
            self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            removed = removals.read_text(encoding='ascii').splitlines()
            self.assertEqual(removed.count('/config/host.conf'), 2)
            self.assertFalse(any(path.startswith('/modules/') for path in removed), removed)


class BatchRenderTests(unittest.TestCase):
    # The guest image root is read-only; /workspace is the owned writable
    # fixture mount and also satisfies the renderer's strict ancestry checks.
    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='target-render-', dir='/workspace')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'work'
        self.root.mkdir(mode=0o700)
        self.source = self.root / 'source'
        self.source.mkdir()
        (self.root / 'inputs').mkdir()
        self.destination = self.root.parent / 'published'
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': str(self.root),
                    'TMPDIR': str(self.root), 'TMP': str(self.root), 'TEMP': str(self.root), 'LC_ALL': 'C'}

    def candidate(self, assets, paths=None, logging=None, themes=None, templates=None, resources=None, modules=None):
        assets = dict(assets)
        assets.setdefault('catalog/perl.tsv', b'assets/Fixture.pm\tfixture/Fixture.pm\tcommon\n')
        assets.setdefault('catalog/profile.tsv', b'')
        assets['assets/Fixture.pm'] = b'package Fixture; 1;\n'
        rows = ['format=3\n']
        for name, data in assets.items():
            path = self.source / name
            path.parent.mkdir(parents=True, exist_ok=True)
            path.write_bytes(data)
            rows.append(f'{len(data)}\t{hashlib.sha256(data).hexdigest()}\t{name}\n')
        (self.root / 'inputs/payload.manifest').write_text(''.join(rows), encoding='ascii')
        for name, values in (('paths', paths), ('logging', logging), ('themes', themes), ('perl', {}),
                             ('templates', templates), ('resources', resources), ('modules', modules)):
            (self.root / ('inputs/' + name + '.map')).write_bytes(
                b''.join(key + b'=' + value + b'\n' for key, value in (values or {}).items()))
        for snapshot in ('host', 'layout', 'account'):
            (self.root / f'inputs/{snapshot}.records').write_bytes(b'__INSTALLER_DATA_END__\n')

    def run_render(self, *, succeeds=True, filesize_limit=None, family='desktop'):
        argv = ['/usr/bin/perl', '-f', str(RENDERER), str(self.root)]
        options = dict(SELECTORS, **{'perl-root': str(self.destination), 'family': family,
                                   'snapshots': 'false'})
        for key, value in options.items():
            argv += ['--' + key, value]
        def limit_output():
            resource.setrlimit(resource.RLIMIT_FSIZE, (filesize_limit, filesize_limit))
        result = subprocess.run(argv, capture_output=True, env=self.env, timeout=30, check=False,
                                preexec_fn=limit_output if filesize_limit is not None else None)
        self.assertEqual(result.returncode == 0, succeeds, result.stderr.decode(errors='replace'))
        if succeeds:
            return json.loads((self.root / 'receipt.json').read_text(encoding='ascii'))
        self.assertFalse((self.root / 'receipt.json').exists())
        self.assertTrue(self.root.is_dir())
        return result

    def test_restored_namespace_updates_only_changed_members(self):
        self.candidate({
            'catalog/perl.tsv': b'assets/Fixture.pm\tfixture/Fixture.pm\tcommon\n'
                                b'assets/Second.pm\tfixture/Second.pm\tcommon\n',
            'assets/Second.pm': b'package Second; 1;\n',
        })
        namespace = self.destination / 'fixture'
        namespace.mkdir(parents=True)
        same = namespace / 'Fixture.pm'
        changed = namespace / 'Second.pm'
        same.write_bytes(b'package Fixture; 1;\n')
        changed.write_bytes(b'package Second; 0;\n')
        for path in (same, changed):
            path.chmod(0o644)
        inode = same.stat().st_ino
        changed_inode = changed.stat().st_ino
        marker = self.root / 'inputs/deployment-restored'
        marker.write_text(f"deployment-restored-v1 {'a'*64} {'b'*64}\n")
        marker.chmod(0o600)
        report = self.run_render()
        self.assertEqual(report['published_perl_files'], 2)
        self.assertEqual(same.stat().st_ino, inode)
        self.assertNotEqual(changed.stat().st_ino, changed_inode)
        self.assertEqual(changed.read_bytes(), b'package Second; 1;\n')

    def test_restored_namespace_rejects_unowned_files_before_writes(self):
        self.candidate({})
        namespace = self.destination / 'fixture'
        namespace.mkdir(parents=True)
        prior = namespace / 'Fixture.pm'
        prior.write_bytes(b'old')
        prior.chmod(0o644)
        foreign = namespace / 'Unexpected.pm'
        foreign.write_bytes(b'unowned')
        foreign.chmod(0o644)
        marker = self.root / 'inputs/deployment-restored'
        marker.write_text(f"deployment-restored-v1 {'a'*64} {'b'*64}\n")
        marker.chmod(0o600)
        result = self.run_render(succeeds=False)
        self.assertIn(b'unexpected member', result.stderr)
        self.assertEqual(prior.read_bytes(), b'old')
        self.assertEqual(foreign.read_bytes(), b'unowned')

    def test_complete_renderer_compiles_before_any_entrypoint_inputs(self):
        result = subprocess.run(['/usr/bin/perl', '-f', '-c', str(RENDERER)],
                                capture_output=True, env=self.env, timeout=15, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertEqual(result.stdout, b'')
        self.assertIn(b'syntax OK', result.stderr)
        self.assertFalse(self.destination.exists())
        self.assertEqual(list((self.root / 'inputs').iterdir()), [])

    def test_literal_at_and_plus_survive_source_workspace_and_canonical_paths(self):
        renamed = self.root.with_name('work@+fixture')
        self.root.rename(renamed)
        self.root = renamed
        self.source = renamed / 'source'
        self.destination = renamed.parent / 'published@+fixture'
        self.env.update({name: str(renamed) for name in ('HOME', 'TMPDIR', 'TMP', 'TEMP')})
        member = 'assets/unit@+fixture/config@+.tmpl'
        self.candidate({member: b'path=__INSTALLER_PATH_DIR_FIXTURE__\n'},
                       paths={b'PATH_DIR_FIXTURE': b'/etc/unit@+fixture'})
        report = self.run_render()
        self.assertEqual(report['rendered_files'], 1)
        self.assertEqual((self.source / member).read_bytes(), b'path=/etc/unit@+fixture\n')
        self.assertEqual((self.destination / 'fixture/Fixture.pm').read_bytes(), b'package Fixture; 1;\n')

    def test_paths_logging_theme_and_literal_replacements_preserve_typed_inputs(self):
        self.candidate({'assets/config.tmpl': b'__INSTALLER_PATH_A____INSTALLER_PATH_B__\n'
                        b'__INSTALLER_LOG_ROOT__ __THEME_COLOR__ __INSTALLER_ACCOUNT_USERNAME__\n'},
                       {b'PATH_A': b'/a&|\\b', b'PATH_B': b'/bin'},
                       {b'LOG_ROOT': b'/logs'}, {b'COLOR': b'#123456'})
        report = self.run_render()
        self.assertEqual((self.source / 'assets/config.tmpl').read_bytes(),
                         b'/a&|\\b/bin\n/logs #123456 __INSTALLER_ACCOUNT_USERNAME__\n')
        self.assertEqual(report['rendered_files'], 1)
        self.assertEqual((self.destination / 'fixture/Fixture.pm').stat().st_mode & 0o777, 0o644)

    def test_native_fuzzel_source_receives_logging_and_path_fields(self):
        member = 'scripts/native/labwc-fuzzel-supervisor.nim'
        source = (RENDERER.parents[2] / member).read_bytes()
        socket = b'/run/rsyslog/apps/fixture.sock'
        self.candidate({member: source},
                       paths={b'PATH_DIR_USR': b'/usr', b'PATH_DIR_RUN_USER': b'/run/user'},
                       logging={b'LOG_APPS_SOCKET': socket})
        self.run_render()
        result = (self.source / member).read_bytes()
        self.assertIn(b'const char *path = "' + socket + b'";', result)
        self.assertIn(b'"/usr/bin/fuzzel"', result)
        self.assertIn(b'"/run/user/"', result)
        self.assertNotIn(b'__INSTALLER_', result)

    def test_missing_native_logging_field_fails_before_prepared_receipt(self):
        member = 'scripts/native/labwc-fuzzel-supervisor.nim'
        source = (RENDERER.parents[2] / member).read_bytes()
        self.candidate({member: source},
                       paths={b'PATH_DIR_USR': b'/usr', b'PATH_DIR_RUN_USER': b'/run/user'})
        result = self.run_render(succeeds=False)
        self.assertIn(b'missing render field: LOG_APPS_SOCKET', result.stderr)

    def native_application_policy_inputs(self):
        members = ('scripts/native/application/policy.json',
                   'scripts/native/application/profiles.lua')
        assets = {member: (RENDERER.parents[2] / member).read_bytes() for member in members}
        fields = set(re.findall(rb'__INSTALLER_(PATH_[A-Z0-9_]+)__',
                                b'\n'.join(assets.values())))
        self.assertLessEqual(fields, {name.encode() for name in RUNTIME_FIELDS})
        paths = {name: b'/fixture/' + name.lower() for name in fields}
        return assets, paths

    def test_native_application_policy_receives_logging_and_path_fields(self):
        assets, paths = self.native_application_policy_inputs()
        runtime = b'/fixture/private/chatgpt/runtime'
        self.candidate(assets, paths=paths, logging={b'LOG_CHATGPT_RUNTIME_DIR': runtime})
        self.run_render()
        for member in assets:
            self.assertNotIn(b'__INSTALLER_', (self.source / member).read_bytes(), member)
        policy = json.loads((self.source / 'scripts/native/application/policy.json').read_bytes())
        applications = policy['applications']
        data = paths[b'PATH_DIR_DATA'].decode('ascii')
        mounts = applications['chatgpt']['resources']['absolute_mounts']
        self.assertEqual([row for row in mounts if row[2] == 'absoluteRwPair'],
                         [[runtime.decode('ascii'), data + '/codex/log', 'absoluteRwPair'],
                          [runtime.decode('ascii'), data + '/codex/usr/home/log', 'absoluteRwPair']])
        for app, record in applications.items():
            if app != 'chatgpt':
                self.assertNotIn(runtime.decode('ascii'), json.dumps(record), app)

    def test_native_application_policy_missing_logging_field_rejects_candidate(self):
        assets, paths = self.native_application_policy_inputs()
        self.candidate(assets, paths=paths)
        result = self.run_render(succeeds=False)
        self.assertIn(b'missing render field: LOG_CHATGPT_RUNTIME_DIR', result.stderr)

    def test_installer_dkms_helpers_are_rendered_in_the_same_batch(self):
        self.candidate({'hooks/installer/pre-pkgsel.d/dkms.sh': b'__INSTALLER_PATH_A__/dkms\n'},
                       {b'PATH_A': b'/etc'})
        self.run_render()
        self.assertEqual((self.source / 'hooks/installer/pre-pkgsel.d/dkms.sh').read_bytes(), b'/etc/dkms\n')

    def test_base_stage_consumes_legacy_and_installer_scalars_without_expanding_runtime_variables(self):
        self.candidate({'catalog/profile.tsv': b'assets/policy.tmpl\tprofile\n',
                        'assets/policy.tmpl': b'__ZRAM_PCT____INSTALLER_ACCOUNT_USERNAME__\n'
                        b'empty=__ZRAM_ALGORITHM_PARAMS__\nconfig=$RUNTIME_CONFIG\n'
                        b'__INSTALLER_LATE_ONLY__\n',
                        'hosts/config.env': b'VALUE=__ZRAM_PCT__\n'},
                       templates={b'ZRAM_PCT': b'60', b'ACCOUNT_USERNAME': b'alice',
                                  b'ZRAM_ALGORITHM_PARAMS': b''})
        self.run_render()
        self.assertEqual((self.source / 'assets/policy.tmpl').read_bytes(),
                         b'60alice\nempty=\nconfig=$RUNTIME_CONFIG\n__INSTALLER_LATE_ONLY__\n')
        self.assertEqual((self.source / 'hosts/config.env').read_bytes(), b'VALUE=__ZRAM_PCT__\n')

    def test_a_typed_account_template_keeps_its_primary_and_future_account_fields(self):
        self.candidate({'assets/account.tmpl': b'__INSTALLER_ACCOUNT_USERNAME__ $HOME\n'},
                       templates={b'ACCOUNT_USERNAME': b'primary-user'})
        self.run_render()
        self.assertEqual((self.source / 'assets/account.tmpl').read_bytes(),
                         b'__INSTALLER_ACCOUNT_USERNAME__ $HOME\n')

    def test_base_stage_emits_module_blocks_once_and_preserves_surrounding_lines(self):
        self.candidate({'assets/modules.tmpl': b'before\n__INITRAMFS_PLATFORM_MODULES__\n'
                        b'__INSTALLER_GRAPHICS_INITRAMFS_MODULES__\nafter\n'},
                       modules={b'INITRAMFS_PLATFORM_MODULES': b'nvme nvme ext4',
                                b'GRAPHICS_INITRAMFS_MODULES': b''})
        self.run_render()
        self.assertEqual((self.source / 'assets/modules.tmpl').read_bytes(),
                         b'before\nnvme\next4\nafter\n')

    def test_absent_hardware_module_values_are_deferred_rather_than_rendered_empty(self):
        original = b'before\n__INSTALLER_GRAPHICS_INITRAMFS_MODULES__\nafter\n'
        self.candidate({'assets/modules.tmpl': original})
        self.run_render()
        self.assertEqual((self.source / 'assets/modules.tmpl').read_bytes(), original)

    def test_declared_profile_assets_use_snapshots_without_publishing_authority_or_secrets(self):
        self.candidate({'catalog/profile.tsv': b'assets/config.tmpl\tprofile\n',
                        'assets/config.tmpl': b'__INSTALLER_ACCOUNT_USERNAME__ __PROFILE_VALUE__ '
                        b'__INSTALLER_TARGET_ROOT__ __ACCOUNT_PASSWORD__\n'})
        (self.root / 'inputs/host.records').write_bytes(
            b'PROFILE_VALUE\nvalidated\nTARGET_ROOT\n/forbidden\n__INSTALLER_DATA_END__\n')
        (self.root / 'inputs/account.records').write_bytes(
            b'ACCOUNT_USERNAME\nalice\nACCOUNT_PASSWORD\nprivate-fixture\n__INSTALLER_DATA_END__\n')
        self.run_render()
        self.assertEqual((self.source / 'assets/config.tmpl').read_bytes(),
                         b'alice validated __INSTALLER_TARGET_ROOT__ __ACCOUNT_PASSWORD__\n')

    def run_file_operation(self, payload, mapping, kind='scalar', *, value=None, succeeds=True):
        """Execute the real Perl data operation in the guarded guest fixture."""
        operation = self.root / 'operation'
        operation.mkdir(mode=0o700)
        (operation / 'input').write_bytes(payload)
        (operation / 'map').write_bytes(mapping)
        if value is not None:
            (operation / 'value').write_bytes(value)
        shutil.copyfile(RENDERER, self.root / 'render.pl')
        result = subprocess.run(['/usr/bin/perl', '-f', str(self.root / 'render.pl'),
                                 '--file', str(operation), kind], env=self.env,
                                capture_output=True, timeout=10, check=False)
        self.assertEqual(result.returncode == 0, succeeds, result.stderr.decode(errors='replace'))
        if succeeds:
            return (operation / 'output').read_bytes()
        self.assertFalse((operation / 'output').exists())
        self.assertEqual((operation / 'input').read_bytes(), payload)
        return result.stderr

    def test_deferred_perl_scalars_use_exact_aliases_and_keep_runtime_environment_references(self):
        self.assertEqual(self.run_file_operation(
            b'__VALUE____INSTALLER_VALUE__ __INSTALLER_DEBUG_LOGS__ $RUNTIME_CONFIG __EMPTY__\n',
            b'VALUE=a&|b\nINSTALLER_DEBUG_LOGS=1\nEMPTY=\n'),
            b'a&|ba&|b 1 $RUNTIME_CONFIG \n')

    def test_deferred_perl_map_rejects_two_owners_for_the_same_exact_token(self):
        error = self.run_file_operation(b'__INSTALLER_VALUE__\n',
                                        b'VALUE=one\nINSTALLER_VALUE=two\n', succeeds=False)
        self.assertIn(b'duplicate exact scalar token owner', error)

    def test_deferred_perl_module_blocks_accept_real_multiline_hardware_lists(self):
        self.assertEqual(self.run_file_operation(
            b'__INSTALLER_GRAPHICS_INITRAMFS_MODULES__\n',
            b'GRAPHICS_INITRAMFS_MODULES=i915\nnvidia\nnvidia_modeset\ni915\n', 'modules'),
            b'i915\nnvidia\nnvidia_modeset\n')

    def test_deferred_perl_line_block_rejects_duplicates_before_output_publication(self):
        error = self.run_file_operation(b'__BLOCK__\n__BLOCK__\n', b'__BLOCK__',
                                        'line', value=b'one\ntwo', succeeds=False)
        self.assertIn(b'declared line block must occur exactly once', error)

    def test_deferred_apparmor_policy_keeps_fixed_profiles_enforced(self):
        fixed = (b'enforce optional hardware-tuning -\n'
                 b'enforce optional incus-host -\nenforce optional incus-desktop-ui -\n'
                 b'enforce required app-veth -\n'
                 b'enforce if-executable web-apps /usr/local/libexec/labwc-webapp-runtime\n')
        result = self.run_file_operation(fixed + b'__DESKTOP_APPARMOR_STATE__ required desktop -\n',
                                         b'DESKTOP_APPARMOR_STATE=complain\n', 'apparmor-modes')
        self.assertEqual(result, fixed + b'complain required desktop -\n')

    def test_deferred_apparmor_policy_rejects_relaxing_a_fixed_profile_before_publication(self):
        error = self.run_file_operation(b'complain optional hardware-tuning -\n',
                                        b'DESKTOP_APPARMOR_STATE=complain\n',
                                        'apparmor-modes', succeeds=False)
        self.assertIn(b'fixed AppArmor profile must remain enforced', error)
        webapp_error = self.run_file_operation(
            b'complain if-executable web-apps /usr/local/libexec/labwc-webapp-runtime\n',
            b'DESKTOP_APPARMOR_STATE=complain\n',
            'apparmor-modes', succeeds=False)
        self.assertIn(b'web-apps AppArmor profile must remain enforced', webapp_error)

    def test_resource_renderer_applies_controller_policy_without_changing_other_fields(self):
        result = self.run_file_operation(
            b'[Slice]\nMemoryHigh=__MEMORY__\nIOWeight=100\nStartupCPUWeight=200\n',
            b'MEMORY=75%\nSYSTEMD_IOWEIGHT_ENABLE=false\nSYSTEMD_CPUWEIGHT_ENABLE=false\n', 'resources')
        self.assertEqual(result, b'[Slice]\nMemoryHigh=75%\n')

    def test_every_canonical_runtime_map_field_is_rendered(self):
        names = sorted(RUNTIME_FIELDS)
        self.assertIn('GITBUILD_DISTRIBUTION', names)
        values = {
            name.encode(): (
                ('profile-' + name.lower().replace('_', '-')).encode()
                if name.startswith('APPARMOR_PROFILE_')
                else ('forky' if name == 'GITBUILD_DISTRIBUTION' else
                      '/canonical/' + name.lower()).encode()
            )
            for name in names
        }
        self.candidate({'assets/all-runtime-fields': b''.join(
            b'__INSTALLER_' + name + b'__' for name in values)}, values)
        self.run_render()
        self.assertEqual((self.source / 'assets/all-runtime-fields').read_bytes(), b''.join(values.values()))

    def test_template_map_does_not_duplicate_canonical_keys(self):
        templates = (RENDERER.parents[1] / 'late/templates.sh').read_text(encoding='utf-8').split(
            'render_target_template_placeholder_map() {', 1)[1].split('\n}', 1)[0]
        keys = list(RUNTIME_FIELDS)
        keys += re.findall(r'^([A-Z][A-Z0-9_]*)=', templates, re.M)
        duplicates = [key for key, count in collections.Counter(keys).items() if count != 1]
        self.assertEqual(duplicates, [])

    def assert_gitbuild_assets_rendered(self, suite):
        target = RENDERER.parents[2] / 'hooks/target'
        assets = {name: (target / name).read_bytes() for name in (
            'usr/local/lib/common/python3/dist-packages/gitbuild/core.py',
            'usr/local/share/common/gitbuild/sbuild.conf')}
        fields = set(re.findall(rb'__INSTALLER_(PATH_[A-Z0-9_]+)__', b'\n'.join(assets.values())))
        values = {name: b'/canonical/' + name.lower() for name in fields}
        values[b'GITBUILD_DISTRIBUTION'] = suite.encode()
        self.candidate({'assets/' + name: data for name, data in assets.items()}, values)
        self.run_render()
        for name, data in assets.items():
            with self.subTest(asset=name, suite=suite):
                expected = re.sub(rb'__INSTALLER_([A-Z0-9_]+)__', lambda match: values[match[1]], data)
                actual = (self.source / 'assets' / name).read_bytes()
                self.assertEqual(actual, expected)
                self.assertNotIn(b'__INSTALLER_', actual)

    def test_forky_gitbuild_module_and_sbuild_policy_are_rendered(self):
        self.assert_gitbuild_assets_rendered('forky')

    def test_trixie_gitbuild_module_and_sbuild_policy_are_rendered(self):
        self.assert_gitbuild_assets_rendered('trixie')

    def test_missing_canonical_suite_retains_candidate_without_receipt(self):
        self.candidate({'assets/module.py': b"DISTRIBUTION = '__INSTALLER_GITBUILD_DISTRIBUTION__'\n"})
        result = self.run_render(succeeds=False)
        self.assertIn(b'missing render field: GITBUILD_DISTRIBUTION', result.stderr)

    def test_literal_plain_staging_calls_have_no_deferred_scalar_fields(self):
        seed = RENDERER.parents[2]
        canonical = set(RUNTIME_FIELDS)
        source_word = (r'(?:"(?:hooks|scripts|frontends)/[^"\n$]+"|'
                       r"'(?:hooks|scripts|frontends)/[^'\n$]+'|"
                       r'''(?:hooks|scripts|frontends)/[^\s;)'"$]+)''')
        call = re.compile(
            r'^\s*(?:desktop_stage_role_asset|stage_target_asset|devops_stage_target_asset)\s+'
            r'(?:"\$\(\s*installer_repo_file_value\s+)?(' + source_word + r')', re.M)
        count = 0
        for source in sorted((seed / 'scripts').rglob('*.sh*')):
            records = re.sub(r'\\\n[ \t]*', ' ', source.read_text(encoding='utf-8'))
            for match in call.finditer(records):
                member = shlex.split(match[1])[0]
                asset = seed / member
                count += 1
                self.assertTrue(asset.is_file() and not asset.is_symlink(), f'missing staging source: {member} ({asset})')
                data = asset.read_bytes()
                if b'\0' in data:
                    continue
                names = {name.decode() for name in re.findall(
                    rb'__INSTALLER_([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*)__', data)}
                with self.subTest(caller=str(source.relative_to(seed)), member=member):
                    self.assertFalse({name for name in names - canonical if not name.startswith('LOG_')})
        self.assertGreater(count, 500)
        print(f'PLAIN_STAGING_PASS checked_sources={count}')

    def test_dynamic_plain_staging_lists_have_no_deferred_installer_fields(self):
        seed = RENDERER.parents[2]
        selectors = {'INSTALLER_SUITE': 'forky'}
        for line in (seed / 'repo.env').read_text(encoding='utf-8').splitlines():
            if not line or line.startswith('#'):
                continue
            key, _, value = line.partition('=')
            selectors[key] = re.sub(r'\$\{([A-Z0-9_]+)\}', lambda match: selectors[match[1]], shlex.split(value)[0])
        canonical = set(RUNTIME_FIELDS)
        aliases = {}
        # Both target assets and staged firstboot scripts are explicit fixture
        # data. Runtime selection resolves exact members in the captured source
        # snapshot, including the existing .tmpl convention.
        source_roots = ('DIR_HOOKS_TARGET', 'DIR_REPO_SCRIPTS')
        for asset in sorted(asset for name in source_roots
                            for asset in (seed / selectors[name]).rglob('*')):
            if not asset.is_file() or asset.is_symlink():
                continue
            relative = asset.relative_to(seed).as_posix()
            logical = relative
            for group in ('DIR_TARGET_AA', 'DIR_TARGET_APPARMOR', 'DIR_TARGET_TMPFILES_D',
                          'DIR_TARGET_SYSCTL_D', 'DIR_TARGET_BIN', 'DIR_TARGET_SBIN',
                          'DIR_TARGET_LIBEXEC', 'DIR_TARGET_LIB', 'DIR_TARGET_SHARE'):
                logical = re.sub(r'^' + re.escape(selectors[group]) + r'/(?:common|desktop|server)/',
                                 selectors[group] + '/', logical)
            logical = re.sub(r'/systemd/(?:common|desktop|server)/', '/systemd/', logical)
            for name in (relative, logical):
                aliases.setdefault(name, set()).add(seed / relative)
                if name.endswith('.tmpl'):
                    aliases.setdefault(name[:-5], set()).add(seed / relative)
        checked = 0
        callers = set()
        for source in sorted((seed / 'scripts').rglob('*.sh*')):
            records = re.sub(r'\\\n[ \t]*', ' ', source.read_text(encoding='utf-8'))
            for loop in re.finditer(r'\bfor\s+([a-z_][a-z0-9_]*)\s+in\s+([^\n;]+)'
                                    r'(?:;\s*|\n\s*)do\b(.*?)\n\s*done', records, re.S):
                variable, words, body = loop.groups()
                reference = r'\$(?:' + re.escape(variable) + r'\b|\{' + re.escape(variable) + r'\})'
                assignment = re.search(r'^\s*' + re.escape(variable) + r'="(' + reference + r')([^"$\n]*)"', body, re.M)
                assigned_suffix = assignment[2] if assignment else ''
                calls = re.finditer(r'\b((?:devops_)?stage_target_asset|desktop_stage_role_asset|'
                                    r'profile_hardware_stage_asset)\s+"('
                                    r'\$\(installer_repo_asset_path\s+DIR_[A-Z0-9_]+\s+"[^"\n]+"\)'
                                    r'|[^"\n]+)"', body)
                for call in calls:
                    expression = call[2]
                    indirect = re.fullmatch(r'\$(?:([a-z_][a-z0-9_]*)|\{([a-z_][a-z0-9_]*)\})', expression)
                    if indirect and (indirect[1] or indirect[2]) != variable:
                        assigned = re.search(r'^\s*' + re.escape(indirect[1] or indirect[2]) +
                                             r'="([^"\n]*)"', body[:call.start()], re.M)
                        if assigned:
                            expression = assigned[1]
                    directory = re.fullmatch(r'\$\(installer_repo_asset_path\s+(DIR_[A-Z0-9_]+)\s+"([^"\n]+)"\)', expression)
                    if directory:
                        expression = directory[2]
                        base = selectors[directory[1]] + '/'
                    elif call[1] in ('desktop_stage_role_asset', 'profile_hardware_stage_asset'):
                        base = selectors['DIR_HOOKS_TARGET'] + '/'
                    else:
                        continue
                    if not re.search(reference, expression):
                        continue
                    prefix, suffix = re.split(reference, expression, maxsplit=1)
                    for leaf in shlex.split(words):
                        if '$' in leaf:
                            continue  # Policy-selected branches are audited separately.
                        wanted = base + prefix + leaf + assigned_suffix + suffix
                        assets = aliases.get(wanted, set())
                        self.assertTrue(assets, f'missing dynamic staging source: {source}: {wanted}')
                        for asset in assets:
                            data = asset.read_bytes()
                            if b'\0' in data:
                                continue
                            names = {name.decode() for name in re.findall(
                                rb'__INSTALLER_([A-Z][A-Z0-9]*(?:_[A-Z0-9]+)*)__', data)}
                            with self.subTest(caller=str(source.relative_to(seed)), asset=str(asset.relative_to(seed))):
                                self.assertFalse({name for name in names - canonical if not name.startswith('LOG_')})
                            callers.add(source.relative_to(seed).as_posix())
                            checked += 1
        self.assertGreater(checked, 100)
        self.assertTrue({'scripts/common/hardware-tuning.sh', 'scripts/late/core.sh',
                         'scripts/late/devops/gitbuild.sh',
                         'scripts/late/podman.sh', 'scripts/late/security.sh'} <= callers)
        print(f'DYNAMIC_STAGING_PASS checked_sources={checked}')

    def test_unknown_path_retains_candidate_without_receipt(self):
        self.candidate({'scripts/helper': b'__INSTALLER_PATH_UNKNOWN__'})
        self.run_render(succeeds=False)

    def test_failed_output_write_preserves_previous_bytes_and_mode(self):
        previous = b'__INSTALLER_PATH_A__\n'
        self.candidate({'assets/config': previous}, {b'PATH_A': b'/' + b'a' * 8192})
        candidate = self.source / 'assets/config'
        candidate.chmod(0o755)
        self.run_render(succeeds=False, filesize_limit=4096)
        self.assertEqual(candidate.read_bytes(), previous)
        self.assertEqual(candidate.stat().st_mode & 0o777, 0o755)
        self.assertFalse(self.destination.exists())

    def test_invalid_provenance_fails_before_rendering_or_target_publication(self):
        previous = b'__INSTALLER_PATH_A__\n'
        self.candidate({'assets/config': previous}, {b'PATH_A': b'/etc'})
        (self.root / 'identity').write_text('invalid identity\n', encoding='ascii')
        result = self.run_render(succeeds=False)
        self.assertIn(b'prepared payload identity is malformed', result.stderr)
        self.assertEqual((self.source / 'assets/config').read_bytes(), previous)
        self.assertFalse(self.destination.exists())

    def test_manifest_is_a_render_work_list_without_file_hash_verification(self):
        self.candidate({'assets/data': b'original'})
        (self.source / 'assets/data').write_bytes(b'replaced')
        self.run_render()
        self.assertEqual((self.source / 'assets/data').read_bytes(), b'replaced')

    def test_hidden_members_are_included_without_recursive_discovery(self):
        self.candidate({'assets/.config/nested': b'__INSTALLER_PATH_DIR_ETC__\n'},
                       {b'PATH_DIR_ETC': b'/etc'})
        report = self.run_render()
        self.assertEqual(report['format'], 2)
        self.assertEqual((self.source / 'assets/.config/nested').read_bytes(), b'/etc\n')
        self.assertIn('assets/.config/nested',
                      (self.root / 'inputs/prepared-members').read_text(encoding='ascii').splitlines())
        self.assertFalse((self.root / 'inputs/rendered.checksums').exists())

    def test_missing_copy_is_rejected(self):
        self.candidate({'assets/data': b'original'})
        (self.source / 'assets/data').unlink()
        self.run_render(succeeds=False)

    def test_indirect_copy_is_rejected(self):
        self.candidate({'scripts/helper': b'fixture'})
        helper = self.source / 'scripts/helper'
        helper.unlink()
        helper.symlink_to(self.root / 'unpublished')
        self.run_render(succeeds=False)

    def test_hardlinked_copy_is_rejected(self):
        self.candidate({'scripts/helper': b'fixture'})
        os.link(self.source / 'scripts/helper', self.source / 'scripts/other')
        self.run_render(succeeds=False)

    def test_manifest_budget_is_rejected_before_publication(self):
        self.candidate({'assets/data': b'12345'})
        manifest = self.root / 'inputs/payload.manifest'
        data = manifest.read_text(encoding='ascii').replace('5\t', '268435457\t', 1)
        manifest.write_text(data, encoding='ascii')
        self.run_render(succeeds=False)

    def test_registry_defaults_preserve_mapping_metadata_and_editor_grammar(self):
        self.candidate({'assets/appearance/fields.json.tmpl':
                        b'"key": "COLOR",\n"default": "__THEME_COLOR__",\n"tokens": ["__THEME_COLOR__"]\n',
                        'assets/theme.css': b'window { color: __THEME_COLOR__; }\n',
                        'scripts/desktop/components/appearance.sh': b'prefix="__THEME_"\n'},
                       themes={b'COLOR': b'#abcdef'})
        self.run_render()
        registry = (self.source / 'assets/appearance/fields.json.tmpl').read_bytes()
        self.assertIn(b'"default": "#abcdef"', registry)
        self.assertIn(b'"tokens": ["__THEME_COLOR__"]', registry)
        self.assertEqual((self.source / 'assets/theme.css').read_bytes(),
                         b'window { color: #abcdef; }\n')

    def test_binary_files_are_byte_identical(self):
        self.candidate({'assets/icon.png': b'\x89PNG\0__THEME_COLOR__'})
        self.run_render()
        self.assertEqual((self.source / 'assets/icon.png').read_bytes(), b'\x89PNG\0__THEME_COLOR__')

    def test_non_renderable_members_keep_manifest_size_and_type_checks(self):
        self.candidate({'assets/icon.png': b'fixture', 'catalog/opaque': b'opaque'})
        (self.source / 'assets/icon.png').write_bytes(b'short')
        result = self.run_render(succeeds=False)
        self.assertIn(b'prepared input size differs from manifest', result.stderr)

    def test_non_renderable_member_is_not_followed(self):
        self.candidate({'assets/icon.png': b'fixture'})
        icon = self.source / 'assets/icon.png'
        icon.unlink()
        icon.symlink_to(self.source / 'assets/Fixture.pm')
        self.run_render(succeeds=False)

    def test_server_preparation_classifies_desktop_registry_without_publishing_desktop_perl(self):
        self.candidate({
            'assets/appearance/fields.json.tmpl':
                b'"key": "COLOR",\n"default": "__THEME_COLOR__",\n'
                b'"tokens": ["__THEME_COLOR__"]\n',
            'assets/theme.css': b'window { color: __THEME_COLOR__; }\n',
            'assets/Desktop.pm': b'package Desktop; 1;\n',
            'catalog/perl.tsv': b'assets/Fixture.pm\tfixture/Fixture.pm\tcommon\n'
                b'assets/Desktop.pm\tdesktop/Desktop.pm\tdesktop\n',
        }, themes={b'COLOR': b'#abcdef'})
        report = self.run_render(family='server')
        registry = (self.source / 'assets/appearance/fields.json.tmpl').read_bytes()
        self.assertIn(b'"default": "#abcdef"', registry)
        self.assertIn(b'"tokens": ["__THEME_COLOR__"]', registry)
        self.assertEqual((self.source / 'assets/theme.css').read_bytes(),
                         b'window { color: #abcdef; }\n')
        self.assertEqual(report['published_perl_files'], 1)
        self.assertTrue((self.destination / 'fixture/Fixture.pm').is_file())
        self.assertFalse((self.destination / 'desktop').exists())

    def test_cleanup_retains_incomplete_candidate(self):
        self.candidate({'assets/data': b'fixture'})
        result = subprocess.run(['/usr/bin/perl', '-f', str(RENDERER), str(self.root), '--cleanup'],
                                capture_output=True, env=self.env, timeout=10, check=False)
        self.assertNotEqual(result.returncode, 0)
        self.assertTrue(self.root.is_dir())

    def test_cleanup_preserves_unrelated_files_and_published_modules(self):
        self.candidate({'assets/data': b'fixture'})
        self.run_render()
        (self.root / 'identity').write_bytes(b'fixture identity\n')
        shutil.copyfile(RENDERER, self.root / 'render.pl')
        retained = self.root.parent / 'unrelated'
        retained.write_bytes(b'preserve')
        result = subprocess.run(['/usr/bin/perl', '-f', str(RENDERER), str(self.root), '--cleanup'],
                                capture_output=True, env=self.env, timeout=10, check=False)
        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
        self.assertFalse(self.root.exists())
        self.assertEqual(retained.read_bytes(), b'preserve')
        self.assertTrue((self.destination / 'fixture/Fixture.pm').is_file())


class TypedPublicationTests(unittest.TestCase):
    """Exercise publication and its typed consumers inside the private guest."""

    def setUp(self):
        self.temporary = tempfile.TemporaryDirectory(prefix='typed-publication-', dir='/workspace')
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name)
        self.target = self.root / 'target'
        (self.target / 'tmp').mkdir(parents=True)
        self.seed = RENDERER.parents[2]
        self.prepared = self.root / 'prepared'
        (self.prepared / 'inputs').mkdir(parents=True)
        (self.prepared / 'source').mkdir()
        self.paths = compiled_runtime_paths()
        (self.prepared / 'inputs/paths.map').write_text(''.join(
            key + '=' + value + '\n' for key, value in self.paths.items()), encoding='utf-8')
        self.env = {'PATH': '/usr/bin:/bin', 'HOME': str(self.root), 'LC_ALL': 'C',
                    'TMPDIR': str(self.root), 'TMP': str(self.root), 'TEMP': str(self.root),
                    'BOOTSTRAP_PREPARED_SOURCE_ROOT': str(self.prepared / 'source'),
                    'FIXTURE_PYTHON': sys.executable,
                    'FIXTURE_PUBLISHER': str(Path(__file__).with_name('fixture_publication.py'))}
        self.modules = [self.prepare(name) for name in (
            'scripts/common/modules/files-logging.sh', 'scripts/common/lifecycle.sh',
            'scripts/late/target-assets.sh', 'scripts/desktop/components/appearance.sh',
            'scripts/late/security.sh')]
        self.prepare('scripts/common/modules/target-publication.sh')
        self.base = '\n'.join((
            '. "$1"', '. "$2"', '. "$3"', '. "$4"', '. "$5"',
            'TARGET_ROOT=$6; SEED=$7; DIR_TMP=/tmp',
            'DIR_ETC_STUBBY=/etc/stubby',
            '. "$SEED/scripts/common/modules/target-publication.sh"',
            'installer_fatal() { printf "%s\\n" "$*" >&2; exit 93; }',
            'installer_fatal_status() { exit "$1"; }',
            'installer_operation_context_repo() { :; }',
            'bootstrap_prepared_asset_published() { return 1; }',
            'target_normalize_systemd_config_parent_modes() { :; }',
            'installer_capture_primary_default() { :; }',
            'installer_target_ownership_record() { :; }',
            'installer_mounts_find_record() { [ "$1" = "$TARGET_ROOT" ] || return 1; INSTALLER_MOUNT_POINT=$TARGET_ROOT; }',
            'fetch_hook() { cp "$SEED/$1" "$2"; }',
            'publish_target_asset() {',
            ' case "$4" in helper-doc) publish_target_typed_asset "$@"; return $? ;; esac',
            ' "$FIXTURE_PYTHON" -I -B "$FIXTURE_PUBLISHER" "$HOME" "${SEED%/source}" "$TARGET_ROOT" "$1" "$2" "$3" "$4" || return $?',
            ' installer_target_ownership_record "$1" "$2" "$4" "$3";',
            '}'))

    def prepare(self, relative):
        data = (self.seed / relative).read_text(encoding='utf-8')
        data = re.sub(r'__INSTALLER_(PATH_[A-Z0-9]+(?:_[A-Z0-9]+)*|'
                      r'APPARMOR_PROFILE_[A-Z0-9]+(?:_[A-Z0-9]+)*|GITBUILD_DISTRIBUTION)__',
                      lambda match: self.paths[match[1]], data)
        output = self.prepared / 'source' / relative
        output.parent.mkdir(parents=True, exist_ok=True)
        output.write_text(data, encoding='utf-8')
        return output

    def shell(self, code, *arguments, shell=None):
        return subprocess.run([*(shell or ['/bin/dash']), '-eu', '-c', self.base + '\n' + code,
                               'typed-publication', *map(str, self.modules), str(self.target),
                               str(self.prepared / 'source'), *map(str, arguments)],
                              env=self.env, capture_output=True, timeout=20, check=False)

    def test_entry_lookup_preserves_links_and_file_publication_rejects_them(self):
        protected = self.root / 'protected'
        protected.write_bytes(b'previous\n')
        (self.target / 'etc').mkdir()
        link = self.target / 'etc/fixture'
        for destination in (protected, self.root / 'missing'):
            with self.subTest(destination=destination):
                link.symlink_to(destination)
                before = link.lstat()
                result = self.shell('target_asset_entry_host_path /etc/fixture')
                self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                self.assertEqual(result.stdout.decode().strip(), str(link))
                result = self.shell('target_asset_host_path /etc/fixture')
                self.assertEqual(result.returncode, 93, result.stderr.decode(errors='replace'))
                self.assertIn(b'destination must not be a symlink', result.stderr)
                self.assertEqual(link.lstat().st_ino, before.st_ino)
                self.assertEqual(protected.read_bytes(), b'previous\n')
                link.unlink()
        os.link(protected, link)
        result = self.shell('target_asset_host_path /etc/fixture')
        self.assertEqual(result.returncode, 93, result.stderr.decode(errors='replace'))
        self.assertIn(b'destination must not be hardlinked', result.stderr)
        self.assertEqual(protected.read_bytes(), b'previous\n')

    def test_entry_lookup_and_removal_reject_symlinked_parents_and_traversal(self):
        protected = self.root / 'protected'
        protected.mkdir()
        marker = protected / 'marker'
        marker.write_bytes(b'previous\n')
        (self.target / 'etc').mkdir()
        (self.target / 'etc/alias').symlink_to(protected, target_is_directory=True)
        for command in ('target_asset_entry_host_path', 'target_asset_host_path',
                        'ensure_target_asset_parent', 'remove_target_asset',
                        'remove_target_asset_and_empty_parent'):
            for path in ('/etc/alias/marker', '/etc/../marker', '/etc//marker'):
                with self.subTest(command=command, path=path):
                    result = self.shell(command + ' ' + shlex.quote(path))
                    self.assertNotEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                    self.assertEqual(marker.read_bytes(), b'previous\n')

    def test_link_cleanup_unlinks_only_the_entry_and_forgets_it(self):
        protected = self.root / 'protected'
        protected.write_bytes(b'previous\n')
        shells = [['/bin/dash']]
        if shutil.which('busybox'):
            shells.append([shutil.which('busybox'), 'sh'])
        for shell in shells:
            for command in ('remove_target_asset', 'remove_target_asset_and_empty_parent'):
                for destination in (protected, self.root / 'missing'):
                    with self.subTest(shell=shell, command=command, destination=destination):
                        parent = self.target / 'etc/fixture.target.wants'
                        parent.mkdir(parents=True, exist_ok=True)
                        link = parent / 'fixture.service'
                        link.symlink_to(destination)
                        code = ('installer_target_ownership_forget() { printf "%s\\n" "$1"; }\n'
                                + command + ' /etc/fixture.target.wants/fixture.service')
                        result = self.shell(code, shell=shell)
                        self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                        self.assertEqual(result.stdout.strip(), b'/etc/fixture.target.wants/fixture.service')
                        self.assertFalse(link.is_symlink())
                        self.assertEqual(protected.read_bytes(), b'previous\n')

    def test_link_replacement_is_idempotent_without_following_the_previous_link(self):
        protected = self.root / 'protected'
        protected.write_bytes(b'previous\n')
        parent = self.target / 'usr/local/bin'
        parent.mkdir(parents=True)
        alias = parent / 'fixture-alias'
        alias.symlink_to(protected)
        code = '''
ensure_target_asset_parent /usr/local/bin/fixture-alias
alias_host=$(target_asset_entry_host_path /usr/local/bin/fixture-alias)
ln -sfnT labwc-app "$alias_host"
'''
        for _attempt in range(2):
            result = self.shell(code)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            self.assertEqual(alias.readlink(), Path('labwc-app'))
            self.assertEqual(protected.read_bytes(), b'previous\n')

    def test_codex_desktop_accepts_only_the_managed_packages_link(self):
        self.prepare('scripts/desktop/labwc.sh')
        files = {
            'home/account/.profile.d/71-devops-de.sh': 0o644,
            'data/codex/share/bin/codex': 0o755,
            'usr/local/bin/codex-standalone-install': 0o755,
            'data/codex/.installer-codex-standalone.session.py': 0o700,
        }
        for directory in ('data/codex/usr/.git', 'data/codex/usr/home', 'data/codex/packages'):
            (self.target / directory).mkdir(parents=True, exist_ok=True)
        link = self.target / 'data/codex/usr/home/packages'
        code = '''
. "$SEED/scripts/desktop/labwc.sh"
ACCOUNT_USERNAME=account
ACCOUNT_HOME=/home/account
DEVOPS_CODEX_ROOT=/data/codex
DEVOPS_CODEX_BINARY_PATH=/data/codex/share/bin/codex
DEVOPS_CODEX_USER_ROOT=/data/codex/usr
DEVOPS_CODEX_PACKAGES_ROOT=/data/codex/packages
DEVOPS_CODEX_HOME=/data/codex/usr/home
DEVOPS_CODEX_STANDALONE_INSTALLER_URL=https://fixture.invalid/install.sh
DEVOPS_CODEX_STANDALONE_INSTALLER_SHA256=fixture
installer_tools_class_selected() { return 0; }
fatal() { installer_fatal "$@"; }
desktop_log() { :; }
chroot() {
  case "$4" in
    "$installer_helper") printf '0:0:755' ;;
    "$session_helper") printf '0:0:700' ;;
    *) return 94 ;;
  esac
}
run_in_target() {
  [ "$#" -eq 10 ] || return 95
  printf '%s\\n' called >"$HOME/supervisor-called"
}
desktop_install_codex_standalone
'''
        for destination in ('/data/codex/packages', '/data/codex/other', '../packages', None):
            with self.subTest(destination=destination):
                for relative, mode in files.items():
                    path = self.target / relative
                    path.parent.mkdir(parents=True, exist_ok=True)
                    path.write_bytes(b'fixture\n')
                    path.chmod(mode)
                if destination is not None:
                    link.symlink_to(destination)
                result = self.shell(code)
                if destination == '/data/codex/packages':
                    self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                else:
                    self.assertEqual(result.returncode, 93, result.stderr.decode(errors='replace'))
                    self.assertIn(b'CODEX_HOME package link does not target', result.stderr)
                self.assertTrue((self.root / 'supervisor-called').is_file())
                self.assertFalse((self.target / 'data/codex/.installer-codex-standalone.session.py').exists())
                if destination is not None:
                    self.assertEqual(str(link.readlink()), destination)
                    link.unlink()

    def test_temporary_program_cleanup_removes_ownership_and_preserves_status(self):
        source = self.prepared / 'source/hooks/target/cleanup-fixture'
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
        helper = self.target / 'usr/local/libexec/installer-fixture'
        ledger = self.root / 'owned-helper'
        shells = [['/bin/dash']]
        if shutil.which('busybox'):
            shells.append([shutil.which('busybox'), 'sh'])
        code = '''
installer_target_ownership_record() { printf '%s\\n' "$2" >"$HOME/owned-helper"; }
installer_target_ownership_forget() { rm -f -- "$HOME/owned-helper"; }
installer_error() { printf '%s\\n' "$*" >&2; }
helper=/usr/local/libexec/installer-fixture
trap 'cleanup_target_assets "$?" "$helper"' 0
stage_target_asset hooks/target/cleanup-fixture "$helper" 0700
exit "$8"
'''
        for shell in shells:
            for status in (0, 37, 129, 130, 143):
                with self.subTest(shell=shell, status=status):
                    result = self.shell(code, status, shell=shell)
                    self.assertEqual(result.returncode, status, result.stderr.decode(errors='replace'))
                    self.assertFalse(helper.exists())
                    self.assertFalse(ledger.exists())

    def test_helper_docs_keep_the_existing_user_owned_publication_boundary(self):
        directory = self.target / 'data/docs'
        directory.mkdir(parents=True)
        os.chown(directory, 12345, 12346)
        directory.chmod(0o2750)
        for name in ('README.md', 'fixture.md'):
            source = self.prepared / 'source/hooks/target/data/docs' / name
            source.parent.mkdir(parents=True, exist_ok=True)
            source.write_text('prepared documentation ' + name + '\n', encoding='ascii')
        code = '''
DIR_TARGET_DOCS=hooks/target/data/docs
DIR_DATA_DOCS=/data/docs
TARGET_HELPER_DOC_OWNER_IDS=12345:12346
installer_repo_file_value() { printf '%s\\n' "$1"; }
installer_repo_asset_path() { printf '%s/%s\\n' "$DIR_TARGET_DOCS" "$2"; }
stage_target_docs_index
stage_target_helper_doc_file fixture.md fixture.md
'''
        for attempt in range(2):
            with self.subTest(attempt=attempt):
                result = self.shell(code)
                self.assertEqual(result.returncode, 0, result.stderr)
                for name in ('README.md', 'fixture.md'):
                    path = directory / name
                    self.assertEqual(path.read_text(), 'prepared documentation ' + name + '\n')
                    info = path.stat()
                    self.assertEqual((info.st_uid, info.st_gid, info.st_mode & 0o7777, info.st_nlink),
                                     (12345, 12346, 0o644, 1))
                self.assertEqual(directory.stat().st_mode & 0o7777, 0o2750)
                self.assertFalse(list(directory.glob('.installer-asset.*')))

    def test_helper_doc_scope_and_indirect_destination_fail_without_modifying_sibling(self):
        directory = self.target / 'data/docs'
        directory.mkdir(parents=True)
        source = self.prepared / 'source/hooks/target/data/docs/README.md'
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text('prepared documentation\n', encoding='ascii')
        sibling = self.root / 'sibling-document'
        sibling.write_bytes(b'preserved\n')
        output = directory / 'README.md'
        code = '''
DIR_TARGET_DOCS=hooks/target/data/docs
DIR_DATA_DOCS=/data/docs
publish_target_asset hooks/target/data/docs/README.md /data/docs/README.md 0644 helper-doc
'''
        for kind in ('symlink', 'hardlink'):
            with self.subTest(kind=kind):
                if kind == 'symlink': output.symlink_to(sibling)
                else: os.link(sibling, output)
                result = self.shell(code)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(sibling.read_bytes(), b'preserved\n')
                output.unlink()
        result = self.shell(code.replace('/data/docs/README.md 0644', '/etc/escaped.md 0644'))
        self.assertNotEqual(result.returncode, 0)
        self.assertFalse((self.target / 'etc/escaped.md').exists())

    def test_temporary_program_removal_failure_retains_ownership_and_fails(self):
        source = self.prepared / 'source/hooks/target/cleanup-fixture'
        source.parent.mkdir(parents=True, exist_ok=True)
        source.write_text('#!/bin/sh\nexit 0\n', encoding='ascii')
        code = '''
installer_target_ownership_record() { printf '%s\\n' "$2" >"$HOME/owned-helper"; }
installer_target_ownership_forget() { rm -f -- "$HOME/owned-helper"; }
installer_error() { printf '%s\\n' "$*" >&2; }
helper=/usr/local/libexec/installer-fixture
trap 'cleanup_target_assets "$?" "$helper"' 0
stage_target_asset hooks/target/cleanup-fixture "$helper" 0700
rm() {
  case "$3" in "$TARGET_ROOT$helper") return 23 ;; esac
  command rm "$@"
}
exit "$8"
'''
        for status, expected in ((0, 1), (37, 37)):
            with self.subTest(status=status):
                result = self.shell(code, status)
                self.assertEqual(result.returncode, expected, result.stderr.decode(errors='replace'))
                self.assertTrue((self.target / 'usr/local/libexec/installer-fixture').is_file())
                self.assertTrue((self.root / 'owned-helper').is_file())
                self.assertIn(b'temporary target asset cleanup failed', result.stderr)

    def test_template_inputs_require_a_private_root_and_preserve_grammar_until_the_consumer(self):
        relative = 'hooks/target/etc/stubby/stubby.yml.tmpl'
        self.prepare(relative)
        code = '\n'.join((
            'stage=$(target_private_stage_dir stubby)',
            'case "$8" in public) stage=/etc ;; shared) chmod 0755 "$TARGET_ROOT$stage" ;; esac',
            'stage_target_template_input "$9" "$stage" "${10}"',
            'cat "$TARGET_ROOT$stage/${10}"'))
        shells = [['/bin/dash']]
        if shutil.which('busybox'):
            shells.append([shutil.which('busybox'), 'sh'])
        for shell in shells:
            for mode, leaf, succeeds in (('private', 'nested/stubby.yml.tmpl', True),
                                         ('public', 'input', False), ('shared', 'input', False),
                                         ('private', '../escape', False), ('private', '', False)):
                with self.subTest(shell=shell, mode=mode, leaf=leaf):
                    result = self.shell(code, mode, relative, leaf, shell=shell)
                    self.assertEqual(result.returncode == 0, succeeds, result.stderr.decode(errors='replace'))
                    if succeeds:
                        self.assertIn(b'__INSTALLER_SYSTEM_NAMESERVERS_UPSTREAMS__', result.stdout)
                        self.assertNotIn(b'__INSTALLER_PATH_', result.stdout)
                    self.assertFalse((self.target / 'etc').exists())

    def test_registry_retains_only_its_literal_mapping_grammar(self):
        relative = 'hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl'
        source = self.prepare(relative)
        original = source.read_text(encoding='utf-8')
        output = self.target / 'usr/local/share/fields.json'
        output.parent.mkdir(parents=True)
        for unknown in (False, True):
            with self.subTest(unknown=unknown):
                source.write_text(original + ('\n__INSTALLER_UNKNOWN_FIELD__\n' if unknown else ''), encoding='utf-8')
                output.write_text('previous', encoding='ascii')
                result = self.shell('publish_target_asset "$8" /usr/local/share/fields.json 0644 appearance-registry', relative)
                self.assertEqual(result.returncode == 0, not unknown, result.stderr.decode(errors='replace'))
                if unknown:
                    self.assertEqual(output.read_text(), 'previous')
                else:
                    registry = json.loads(output.read_text(encoding='utf-8'))
                    self.assertGreater(len(registry['fields']), 500)
                    self.assertIn('__INSTALLER_LABWC_WAYBAR_INTERNAL_ACTIVE_SHADOW__', output.read_text())
                self.assertFalse(list(output.parent.glob('.installer-asset.*')))

    def test_actual_stubby_handoff_renders_before_publication_and_retains_previous_output_on_failure(self):
        helper = 'scripts/late/stubby-config.py'
        template = 'hooks/target/etc/stubby/stubby.yml.tmpl'
        helper_path = self.prepare(helper)
        helper_source = helper_path.read_text(encoding='utf-8')
        input_path = self.prepare(template)
        original = input_path.read_text(encoding='utf-8')
        lua_template = 'scripts/late/managed-network-config/dns.lua.tmpl'
        self.prepare(lua_template)
        policy = self.root / 'policy.map'
        policy.write_text('SYSTEM_DNS_UPSTREAM_TLS_CA_CUSTOM_ENABLE=false\n'
                          'SYSTEM_DNS_UPSTREAM_TLS_CA_FILE=/etc/ssl/certs/ca-certificates.crt\n'
                          'SYSTEM_NAMESERVERS_UPSTREAMS_JSON=[{"dns_index":1,"address_data":"192.0.2.53",'
                          '"tls_port":853,"tls_auth_name":"dns.fixture.invalid"}]\n'
                          'APP_VETH_TLS_HOST_ADDRESS=127.0.0.1\nAPP_VETH_TLS_HOST_PORT=53001\n'
                          'SYSTEM_DNS_CACHE_SIZE=10000\nSYSTEM_DNS_CACHE_MIN_TTL=60\n', encoding='ascii')
        runner = self.root / 'target-python.py'
        runner.write_text('''from pathlib import Path
import runpy
import sys
root = Path(sys.argv[1]).resolve(strict=True)
assert sys.argv[3:5] == ['--installation-mode', 'online']
paths = [root / value.lstrip('/') for value in (sys.argv[2], *sys.argv[5:7], sys.argv[8])]
assert all(path.resolve(strict=True).is_relative_to(root) for path in paths)
module = runpy.run_path(str(paths[0]), run_name='fixture_stubby')
context = module['main'].__globals__
context['OUTPUT'] = root / 'etc/stubby/stubby.yml'
context['DNS_POLICY_OUTPUT'] = root / 'etc/labwc/managed-network/dns.lua'
def verified(upstreams):
    assert len(upstreams) == 1 and upstreams[0]['tls_auth_name'] == 'dns.fixture.invalid'
    print('fixture_tls_authentication=mocked', flush=True)
context['verify_public'] = verified
raise SystemExit(module['main']([*sys.argv[3:5], str(paths[1]), str(paths[2]), sys.argv[7], str(paths[3])]))
''', encoding='utf-8')
        code = '\n'.join((
            'require_in_target() { :; }',
            'installer_repo_file_value() { case "$1" in',
            ' scripts/late/stubby-config.py) printf "%s\\n" scripts/late/stubby-config.py ;;',
            ' hooks/target/etc/stubby/stubby.yml.tmpl) printf "%s\\n" hooks/target/etc/stubby/stubby.yml.tmpl ;;',
            ' scripts/late/managed-network-config/dns.lua.tmpl) printf "%s\\n" scripts/late/managed-network-config/dns.lua.tmpl ;;',
            ' *) exit 94 ;; esac; }',
            'policy=$8; runner=$9; fixture_python=${10}',
            'app_veth_dns_placeholder_map() { cat "$policy"; }',
            'source_installation_mode_effective() { printf "%s\\n" online; }',
            'run_in_target() { shift; [ "$1" = /usr/bin/python3 ]; shift 3;',
            ' "$fixture_python" -I -B "$runner" "$TARGET_ROOT" "$@"; }',
            'configure_target_stubby'))
        output = self.target / 'etc/stubby/stubby.yml'
        lua_output = self.target / 'etc/labwc/managed-network/dns.lua'
        for variant in ('reported-failure', 'rendered', 'unknown-field', 'duplicate-field',
                        'missing-field', 'duplicate-block', 'unknown-application-field'):
            with self.subTest(variant=variant):
                helper_path.write_text(helper_source.replace(
                    "UPSTREAM_BLOCK_TOKEN = '  __INSTALLER_SYSTEM_NAMESERVERS_UPSTREAMS__'",
                    "UPSTREAM_BLOCK_TOKEN = '  __INSTALLER_SYSTEM_NAMESERVERS_UPSTREAMS_MISSING__'")
                    if variant == 'reported-failure' else helper_source, encoding='utf-8')
                template_data = original
                if variant == 'unknown-field':
                    template_data += '\n__INSTALLER_UNKNOWN_FIELD__\n'
                elif variant == 'unknown-application-field':
                    template_data += '\n__UNKNOWN_APPLICATION_FIELD__\n'
                elif variant == 'duplicate-field':
                    template_data += '\n__INSTALLER_APP_VETH_TLS_HOST_PORT__\n'
                elif variant == 'missing-field':
                    template_data = template_data.replace('__INSTALLER_APP_VETH_TLS_HOST_PORT__', '53001')
                elif variant == 'duplicate-block':
                    template_data += '\n  __INSTALLER_SYSTEM_NAMESERVERS_UPSTREAMS__\n'
                input_path.write_text(template_data, encoding='utf-8')
                output.parent.mkdir(parents=True, exist_ok=True)
                output.write_text('previous', encoding='ascii')
                lua_output.parent.mkdir(parents=True, exist_ok=True)
                lua_output.write_text('previous', encoding='ascii')
                result = self.shell(code, policy, runner, sys.executable)
                self.assertEqual(result.returncode == 0, variant == 'rendered', result.stderr.decode(errors='replace'))
                if variant != 'rendered':
                    self.assertEqual(output.read_text(), 'previous')
                    self.assertEqual(lua_output.read_text(), 'previous')
                    self.assertNotIn(b'fixture_tls_authentication=mocked', result.stdout)
                    if variant == 'reported-failure':
                        self.assertIn(b'Stubby template requires one upstream block placeholder', result.stderr)
                else:
                    data = output.read_text(encoding='utf-8')
                    self.assertNotIn('__INSTALLER_', data)
                    self.assertIn('  - address_data: "192.0.2.53"', data)
                    self.assertIn(b'fixture_tls_authentication=mocked', result.stdout)
                    self.assertIn('address = "192.0.2.53"', lua_output.read_text())
                    self.assertIn('min_ttl = 60', lua_output.read_text())
                    self.assertNotIn('__INSTALLER_', lua_output.read_text())
                self.assertFalse(list((self.target / 'tmp').iterdir()))


class ScalarPublicationTests(unittest.TestCase):
    """The shared copy fast path must recognize canonical non-path fields too."""

    def test_complete_resource_assets_avoid_an_interpreter_and_a_rewrite(self):
        templates = RENDERER.parent.parent / 'late/templates.sh'
        with tempfile.TemporaryDirectory(prefix='resource-copy-', dir='/workspace') as temporary:
            root = Path(temporary)
            source = root / 'asset'
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'TMPDIR': str(root),
                   'TMP': str(root), 'TEMP': str(root), 'LC_ALL': 'C',
                   'BOOTSTRAP_PREPARED_SOURCE_ROOT': str(root / 'source'),
                   'SYSTEMD_IOWEIGHT_ENABLE': 'false', 'SYSTEMD_CPUWEIGHT_ENABLE': 'true'}
            command = ('. "$1"; installer_fatal() { exit 93; }; '
                       'installer_metadata_value() { printf 1; }; '
                       'installer_target_perl_render() { return 23; }; '
                       'apply_systemd_resource_placeholders "$2"')
            # Only the adapter is exercised here; the separate resource test
            # executes the actual Perl renderer inside the same guarded guest.
            for data, expected in ((b'[Slice]\nMemoryHigh=75%\n', 0),
                                   (b'[Slice]\nCPUWeight=100\n', 0),
                                   (b'[Slice]\nIOWeight=100\n', 23),
                                   (b'[Slice]\nMemoryHigh=__VALUE__\n', 23)):
                source.write_bytes(data)
                before = source.stat()
                result = subprocess.run(['/bin/dash', '-eu', '-c', command,
                                         'resource-copy', str(templates), str(source)], env=env,
                                        capture_output=True, timeout=10, check=False)
                self.assertEqual(result.returncode, expected, result.stderr.decode(errors='replace'))
                self.assertEqual(source.read_bytes(), data)
                self.assertEqual((source.stat().st_ino, source.stat().st_mtime_ns),
                                 (before.st_ino, before.st_mtime_ns))

    def test_logging_aliases_preserve_threshold_and_error_policy(self):
        seed = RENDERER.parents[2]
        levels = ['', 'debug', 'DEBUG', 'info', 'INFO', 'warn', 'WARN', 'warning',
                  'WARNING', 'error', 'ERROR', 'fatal', 'FATAL', 'none', 'NONE', 'unexpected']
        ranks = {'debug': 10, 'info': 20, 'warn': 30, 'warning': 30,
                 'error': 40, 'fatal': 40, 'none': 99}
        with tempfile.TemporaryDirectory(prefix='log-threshold-', dir='/workspace') as temporary:
            env = {'PATH': '/usr/bin:/bin', 'HOME': temporary, 'TMPDIR': temporary,
                   'TMP': temporary, 'TEMP': temporary, 'LC_ALL': 'C'}
            for owner, prefix, variable, default in (
                ('scripts/common/modules/runtime-console.sh', 'installer', 'INSTALLER_LOG_LEVEL', 'debug'),
                ('scripts/firstboot/logging.sh', 'firstboot', 'SYSTEMD_LOG_LEVEL', 'error'),
            ):
                source = (seed / owner).read_text()
                functions = '\n'.join(re.search(r'^' + prefix + '_' + name +
                    r'\(\) \{\n.*?^\}', source, re.M | re.S).group()
                    for name in ('log_level_value', 'log_should_emit'))
                code = functions + '\ninstaller_logging_enabled() { return 0; };\n' + (
                    'for requested in "$@"; do for active in "$@"; do\n'
                    f'  {variable}=$active\n'
                    f'  if {prefix}_log_should_emit "$requested"; then state=0; else state=$?; fi\n'
                    '  printf "%s\\t%s\\t%s\\n" "$requested" "$active" "$state"\n'
                    'done; done\n')
                result = subprocess.run(['/bin/dash', '-eu', '-c', code, 'log-threshold', *levels],
                                        env=env, capture_output=True, text=True, timeout=10, check=False)
                self.assertEqual(result.returncode, 0, result.stderr)
                rows = [row.split('\t') for row in result.stdout.splitlines()]
                self.assertEqual(len(rows), len(levels) ** 2)
                for requested, active, status in rows:
                    request_rank = ranks.get(requested.lower(), 20)
                    active_name = (active or default).lower()
                    expected = ((prefix == 'firstboot' and request_rank == 40)
                                or active_name != 'none' and request_rank >= ranks.get(active_name, 20))
                    self.assertEqual(status, '0' if expected else '1', (owner, requested, active))

    def test_shared_gpu_helpers_reject_missing_policy_before_any_publication(self):
        seed = RENDERER.parents[2]
        with tempfile.TemporaryDirectory(prefix='gpu-policy-', dir='/workspace') as temporary:
            marker = Path(temporary) / 'published'
            env = {'PATH': '/usr/bin:/bin', 'HOME': temporary, 'TMPDIR': temporary,
                   'TMP': temporary, 'TEMP': temporary, 'LC_ALL': 'C'}
            for name, owner in (
                ('stage_target_graphics_kernel_tunables', 'scripts/late/target-assets.sh'),
                ('stage_target_common_boot_policy', 'scripts/late/core.sh'),
            ):
                function = re.search(r'^' + name + r'\(\) \{\n.*?^}',
                                     (seed / owner).read_text(), re.M | re.S).group()
                code = function + '\n' + (
                    'installer_fatal() { return 1; }; '
                    'stage_target_asset_if_path() { : >"$MARKER"; }; '
                    f'{name} "${{1-}}"')
                for value in ('', 'unknown'):
                    result = subprocess.run(['/bin/dash', '-eu', '-c', code, 'gpu-policy', value],
                                            env={**env, 'MARKER': str(marker)}, capture_output=True,
                                            timeout=10, check=False)
                    self.assertEqual(result.returncode, 1)
                    self.assertFalse(marker.exists())

    def test_failed_scalar_render_keeps_previous_bytes_mode_and_cleans_stage(self):
        with tempfile.TemporaryDirectory(prefix='scalar-atomic-', dir='/workspace') as temporary:
            root = Path(temporary)
            source = root / 'source'
            destination = root / 'output'
            source.write_text('__INSTALLER_VALUE__', encoding='ascii')
            destination.write_text('previous', encoding='ascii')
            destination.chmod(0o751)
            tools = root / 'tools'
            tools.mkdir()
            sed = tools / 'sed'
            sed.write_text('#!/bin/sh\nif [ "$1" = -f ]; then printf partial; exit 73; fi\n'
                           'exec /bin/sed "$@"\n', encoding='ascii')
            sed.chmod(0o755)
            environment = {'PATH': str(tools) + ':/usr/bin:/bin', 'HOME': str(root),
                           'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root), 'LC_ALL': 'C'}
            result = subprocess.run(['/bin/dash', '-eu', '-c',
                                     '. "$1"; installer_fatal() { exit 93; }; '
                                     'installer_apply_scalar_placeholders "$2" "$3" VALUE rendered',
                                     'scalar-atomic', str(PUBLICATION), str(source), str(destination)],
                                    env=environment, capture_output=True, timeout=10, check=False)
            self.assertNotEqual(result.returncode, 0)
            self.assertEqual(destination.read_text(encoding='ascii'), 'previous')
            self.assertEqual(destination.stat().st_mode & 0o777, 0o751)
            self.assertEqual(list(root.glob('.installer-scalars.*')), [])

    def test_suite_only_input_and_suite_in_scalar_value_render_in_dash_and_busybox(self):
        shells = [['/bin/dash']]
        if shutil.which('busybox'):
            shells.append([shutil.which('busybox'), 'sh'])
        batch = BatchRenderTests('test_unknown_path_retains_candidate_without_receipt')
        batch.setUp()
        self.addCleanup(batch.doCleanups)
        data = PUBLICATION.read_bytes()
        fields = set(re.findall(rb'__INSTALLER_(PATH_[A-Z0-9_]+|APPARMOR_PROFILE_[A-Z0-9_]+|GITBUILD_DISTRIBUTION)__', data))
        batch.candidate({'scripts/publication.sh': data},
                        {name: b'/canonical/' + name.lower() for name in fields})
        batch.run_render()
        publications = (PUBLICATION, batch.source / 'scripts/publication.sh')
        with tempfile.TemporaryDirectory(prefix='scalar-publication-', dir='/workspace') as temporary:
            root = Path(temporary)
            source = root / 'input'
            output = root / 'output'
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'TMPDIR': str(root),
                   'TMP': str(root), 'TEMP': str(root), 'LC_ALL': 'C'}
            for shell, publication in ((shell, path) for shell in shells for path in publications):
                for suite in ('forky', 'trixie'):
                    for explicit in (False, True):
                        with self.subTest(shell=shell, publication=str(publication), suite=suite, explicit=explicit):
                            source.write_text('__INSTALLER_VALUE__' if explicit else
                                              '__INSTALLER_GITBUILD_DISTRIBUTION__', encoding='ascii')
                            code = '\n'.join((
                                '. "$1"', 'GITBUILD_DISTRIBUTION=$4',
                                'installer_fatal() { printf "%s\\n" "$*" >&2; exit 93; }',
                                'if [ "$5" = true ]; then',
                                '  installer_apply_scalar_placeholders "$2" "$3" VALUE __INSTALLER_GITBUILD_DISTRIBUTION__',
                                'else installer_apply_scalar_placeholders "$2" "$3"; fi',
                                'installer_assert_no_unresolved_installer_placeholders "$3"'))
                            result = subprocess.run(
                                [*shell, '-eu', '-c', code, 'publication-fixture', str(publication),
                                 str(source), str(output), suite, 'true' if explicit else 'false'],
                                env=env, capture_output=True, timeout=10, check=False)
                            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
                            self.assertEqual(output.read_text(encoding='ascii'), suite)

    def test_plain_publication_renders_suite_and_rejects_unknown_scalar_before_replacement(self):
        from fixture_publication import plan_fixture, run_fixture
        with tempfile.TemporaryDirectory(prefix='plain-publication-', dir='/workspace') as temporary:
            root = Path(temporary)
            prepared = root / 'prepared'
            source = prepared / 'source/hooks/target/policy'
            source.parent.mkdir(parents=True)
            target = root / 'target'
            output = target / 'etc/output'
            output.parent.mkdir(parents=True)
            for token, success, expected in (
                    ('__INSTALLER_UNKNOWN_SCALAR__', False, 'original'),
                    ('__INSTALLER_GITBUILD_DISTRIBUTION__', True, 'forky')):
                with self.subTest(token=token):
                    source.write_text(token, encoding='ascii')
                    output.write_text('original', encoding='ascii')
                    output.chmod(0o644)
                    work = plan_fixture(prepared, target, [
                        ('plain', 'hooks/target/policy', '/etc/output', '0644', ())])
                    result = run_fixture(prepared, work)
                    self.assertEqual(result.returncode == 0, success, result.stderr)
                    self.assertEqual(output.read_text(encoding='ascii'), expected)
                    self.assertEqual(output.stat().st_mode & 0o777, 0o644)
                    if not success:
                        self.assertTrue((work / 'plan').is_file())
                        self.assertFalse((work / 'ownership.tsv').exists())

    def test_devops_shell_profile_renders_policy_with_the_cached_canonical_map(self):
        profile = RENDERER.parents[2] / 'hooks/target/etc/skel-desktop/.profile.d/71-devops-de.sh'
        with tempfile.TemporaryDirectory(prefix='devops-profile-render-', dir='/workspace') as temporary:
            root = Path(temporary)
            prepared = root / 'prepared'
            (prepared / 'source').mkdir(parents=True)
            (prepared / 'inputs').mkdir()
            fields = sorted(set(re.findall(rb'__INSTALLER_(PATH_[A-Z0-9_]+)__', profile.read_bytes())))
            (prepared / 'inputs/paths.map').write_bytes(b''.join(
                field + b'=/canonical/' + field.lower() + b'\n' for field in fields) +
                b'GITBUILD_DISTRIBUTION=forky\n')
            output = root / 'profile'
            operation = prepared / 'operation'
            operation.mkdir(mode=0o700)
            (operation / 'input').write_bytes(profile.read_bytes())
            (operation / 'map').write_bytes(b'')
            shutil.copyfile(RENDERER, prepared / 'render.pl')
            env = {'PATH': '/usr/bin:/bin', 'HOME': str(root), 'TMPDIR': str(root),
                   'TMP': str(root), 'TEMP': str(root), 'LC_ALL': 'C',
                   'BOOTSTRAP_PREPARED_SOURCE_ROOT': str(prepared / 'source')}
            result = subprocess.run(['/usr/bin/perl', '-f', str(prepared / 'render.pl'),
                                     '--file', str(operation), 'scalar'],
                                    env=env, capture_output=True, timeout=10, check=False)
            self.assertEqual(result.returncode, 0, result.stderr.decode(errors='replace'))
            data = (operation / 'output').read_bytes()
            self.assertNotIn(b'__INSTALLER_', data)
            self.assertNotIn(b'DEVOPS_DE_SCX_WORKER_PERFORMANCE', data)


class ParallelRenderInputTests(unittest.TestCase):
    def test_map_producers_join_before_publication(self):
        module = RENDERER.parent / 'modules/install-performance.sh'
        for workers in (1, 2, 3, 4):
            for failing in ('none', 'templates', 'resources', 'logging', 'themes'):
                with self.subTest(workers=workers, failing=failing):
                    with tempfile.TemporaryDirectory(prefix='render-maps-', dir='/workspace') as temporary:
                        root = Path(temporary)
                        (root / 'source').mkdir(mode=0o700)
                        (root / 'paths.map').write_text('PATH_FIXTURE=/fixture\n')
                        (root / 'paths.map').chmod(0o600)
                        code = r'''
set -eu
. "$1"
input=$2
workers=$3
failing=$4
external_private_directory() { [ -d "$1" ] && [ ! -L "$1" ]; }
external_private_file() { [ -f "$1" ] && [ ! -L "$1" ]; }
render_target_template_placeholder_map() {
    printf 'TEMPLATE=fixture\n'
    [ "$failing" != templates ] || return 37
}
systemd_resource_placeholder_map() {
    printf 'RESOURCE=fixture\n'
    [ "$failing" != resources ] || return 38
}
installer_render_logging_input() {
    printf 'LOGGING=fixture\n'
    [ "$failing" != logging ] || return 39
}
installer_render_theme_input() {
    printf 'THEME=fixture\n'
    [ "$failing" != themes ] || return 40
}
SYSTEMD_IOWEIGHT_ENABLE=true
SYSTEMD_CPUWEIGHT_ENABLE=false
installer_render_input_maps "$input" "$workers" "$input/source"
'''
                        result = subprocess.run(
                            ['/bin/dash', '-c', code, 'fixture', str(module),
                             str(root), str(workers), failing],
                            capture_output=True, timeout=10, check=False)
                        expected = {'none': 0, 'templates': 37, 'resources': 38,
                                    'logging': 39, 'themes': 40}[failing]
                        self.assertEqual(result.returncode, expected, result.stderr)
                        if failing == 'none':
                            self.assertEqual((root / 'templates.map').read_text(),
                                             'TEMPLATE=fixture\n')
                            self.assertEqual((root / 'resources.map').read_text(),
                                             'RESOURCE=fixture\nSYSTEMD_IOWEIGHT_ENABLE=true\n'
                                             'SYSTEMD_CPUWEIGHT_ENABLE=false\n')
                            self.assertEqual((root / 'logging.map').read_text(), 'LOGGING=fixture\n')
                            self.assertEqual((root / 'themes.map').read_text(), 'THEME=fixture\n')
                        else:
                            self.assertFalse((root / 'templates.map').exists())
                            self.assertFalse((root / 'resources.map').exists())
                            self.assertFalse((root / 'logging.map').exists())
                            self.assertFalse((root / 'themes.map').exists())


if __name__ == '__main__':
    unittest.main()
