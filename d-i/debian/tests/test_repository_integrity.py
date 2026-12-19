#!/usr/bin/env python3
"""Repository boundaries, preserved profiles and relocation contracts."""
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

from payload_fixture import read_bytes as payload_read_bytes, read_text as payload_read_text
import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shlex
import subprocess
import sys
import tempfile
import unittest

FORKY = Path(__file__).resolve().parents[1]
ROOT = FORKY.parents[1]
ROLE = re.search(r'^REPOSITORY_ROLE="([^"]+)"', payload_read_text(FORKY/'repo.env'), re.M).group(1)

def records():
    for file in sorted((FORKY/'classes/configs').glob('*.cfg')):
        for stanza in re.split(r'\n\s*\n', payload_read_text(file)):
            fields = dict(line.split(': ', 1) for line in stanza.splitlines()
                          if ': ' in line and not line.startswith('#'))
            if fields.get('Type') == 'class':
                yield fields

class RepositoryIntegrityTests(unittest.TestCase):
    def test_layout_only_expected_scopes(self):
        self.assertEqual({p.name for p in (FORKY/'hooks').iterdir() if p.is_dir()}, {'installer','target'})
        for name in ('apt-setup','base-stage.d','d-i','finish-install.d','partman','pre-pkgsel.d'):
            self.assertTrue((FORKY/'hooks/installer'/name).is_dir(), name)
        self.assertTrue((FORKY/'hooks/installer/late_command.sh').is_file())
        self.assertFalse(any(p.is_dir() for p in (FORKY/'hosts/profiles').iterdir()))
        self.assertFalse((FORKY/'hosts/shared').exists())
    def test_profiles_match_current_or_original_provenance(self):
        ledger = json.loads(payload_read_text(ROOT/'d-i/debian/tests/fixtures/contracts/profile-provenance.json'))
        profile_records = {item['destination']:item for item in ledger['files']
                           if item['destination'].startswith('d-i/debian/hosts/profiles/')}
        files = list((FORKY/'hosts/profiles').glob('*.env'))
        self.assertEqual(len(profile_records), len(files))
        for path in files:
            with self.subTest(profile=path.name):
                item = profile_records[str(path.relative_to(ROOT))]
                self.assertEqual(hashlib.sha256(payload_read_bytes(path)).hexdigest(), item.get('current_sha256', item['source_sha256']))
    def test_each_flat_profile_composes(self):
        override_names = {r['Name'] for r in records() if r['Group'] == 'profile'}
        profiles = sorted((FORKY/'hosts/profiles').glob('*.env'))
        with tempfile.TemporaryDirectory() as temp:
            commands = ['. "$INSTALLER_SOURCE_ROOT/scripts/common/bootstrap.sh"',
                        'bootstrap_source_common_lib "$INSTALLER_SOURCE_ROOT"',
                        'installer_ensure_repo_env "$INSTALLER_SOURCE_ROOT"',
                        'installer_classes_cache_ensure']
            for profile in profiles:
                logical = ('override-' if profile.stem in override_names else '') + profile.stem
                out = Path(temp)/profile.name
                commands.append(f'installer_fetch_host_env "$INSTALLER_SOURCE_ROOT" {shlex.quote(logical)} {shlex.quote(str(out))}')
                commands.append(f'/bin/sh -n {shlex.quote(str(out))}')
            env = {**os.environ, 'INSTALLER_RUNTIME_DIR':temp, 'INSTALLER_CMDLINE':'',
                   'INSTALLER_SOURCE_ROOT':str(FORKY),
                   'INSTALLER_SOURCE_LIBRARY':str(FORKY/'scripts/common/source.sh')}
            result = subprocess.run(['/bin/sh','-eu','-c','; '.join(commands)],
                capture_output=True,text=True,env=env,timeout=45)
            self.assertEqual(result.returncode,0,result.stderr)
            for profile in profiles:
                with self.subTest(profile=profile.name):
                    self.assertTrue(payload_read_bytes(Path(temp)/profile.name).startswith(payload_read_bytes(profile)))
    def test_role_scoped_entries(self):
        other = 'desktop' if ROLE == 'server' else 'server'
        self.assertTrue((FORKY/'classes/class-select/role'/f'{ROLE}.cfg').exists())
        self.assertFalse((FORKY/'classes/class-select/role'/f'{other}.cfg').exists())
        self.assertTrue((FORKY/'scripts/late'/f'{ROLE}.sh').exists())
        self.assertFalse((FORKY/'scripts/late'/f'{other}.sh').exists())
        if ROLE == 'desktop':
            self.assertFalse(any('gitlab-runner' in p.name for p in FORKY.rglob('*')))
            self.assertFalse((FORKY/'classes/class-select/service').exists())
        else:
            self.assertTrue((FORKY/'scripts/late/gitlab-runner.sh').exists())
            self.assertFalse((FORKY/'scripts/desktop').exists())
            self.assertFalse((FORKY/'hooks/target/usr/local/libexec/desktop/labwc-session.tmpl').exists())
    def test_class_dependency_references_are_local(self):
        items=list(records())
        names={r['Group']+'/'+r['Name'] for r in items}
        for record in items:
            for field in ('RequiresClasses','RejectedClasses','AllowedHardwareClasses'):
                for name in re.split(r'[,\s]+',record.get(field,'')):
                    if name:
                        self.assertIn(name,names,f"{record['Name']}: {field}")
    def test_no_legacy_path_references_in_active_installer(self):
        old = re.compile(r'hooks/(?:shared|role|hardware|services)/|hosts/shared/|hosts/profiles/(?:btrfs|f2fs|vm|override)/')
        for directory in ('scripts','hooks/installer'):
            for path in (FORKY/directory).rglob('*'):
                if path.is_file():
                    self.assertIsNone(old.search(payload_read_text(path)),str(path.relative_to(FORKY)))
    def test_no_symlinks_published(self):
        for path in FORKY.rglob('*'):
            self.assertFalse(path.is_symlink(),str(path.relative_to(FORKY)))
    def test_build_products_are_current(self):
        result=subprocess.run([sys.executable,'-B',str(ROOT/'tools/build.py'),'--check'],capture_output=True,text=True,timeout=30)
        self.assertEqual(result.returncode,0,result.stderr+result.stdout)

    def test_preseed_checker_imports_with_python_safe_path(self):
        checker = ROOT / 'tools/check_preseeds.py'
        result = subprocess.run(
            [sys.executable, '-B', '-c',
             f'import runpy; runpy.run_path({str(checker)!r})'],
            env={**os.environ, 'PYTHONSAFEPATH': '1'},
            capture_output=True,
            text=True,
            timeout=10,
        )
        self.assertEqual(result.returncode, 0, result.stderr)

    def test_native_acceptance_never_counts_skips_or_missing_inventory(self):
        namespace = runpy.run_path(str(ROOT / 'tools/validate.py'))
        cases = namespace['NATIVE_CASES']
        gate = namespace['native_acceptance']
        records = [{'path': path, 'kind': 'nim' if path.endswith('.nim') else 'luajit',
                    'check': 'inventory-only' if path.endswith('.nim') else 'pass',
                    'sha256': 'a' * 64} for path in cases]
        lines = [case.rsplit('.', 1)[-1] + ' (' + case + ') ... ok'
                 for case in dict.fromkeys(case for group in cases.values() for case in group)]
        log = '\n'.join(lines)
        self.assertTrue(gate(log, {'files': records})['success'])
        self.assertFalse(gate(log.replace(' ... ok', ' ... skipped \'missing tool\'', 1),
                              {'files': records})['success'])
        self.assertFalse(gate('\n'.join(lines[1:]), {'files': records})['success'])
        self.assertFalse(gate(log, {'files': records[1:]})['success'])
        unknown = {'path': 'new.nim', 'kind': 'nim', 'check': 'inventory-only', 'sha256': 'b' * 64}
        self.assertFalse(gate(log, {'files': [*records, unknown]})['success'])

    def test_runtime_evidence_mappings_reference_exact_files_and_test_definitions(self):
        import ast
        namespace = runpy.run_path(str(ROOT / 'tools/validate.py'))
        definitions = {}
        for directory in (FORKY / 'tests', ROOT / 'tools/tests'):
            for path in directory.glob('test_*.py'):
                tree = ast.parse(path.read_bytes(), filename=str(path))
                for cls in tree.body:
                    if not isinstance(cls, ast.ClassDef):
                        continue
                    for method in cls.body:
                        if isinstance(method, (ast.FunctionDef, ast.AsyncFunctionDef)) and method.name.startswith('test_'):
                            identity = '.'.join((path.stem, cls.name, method.name))
                            definitions[identity] = definitions.get(identity, 0) + 1
        for source, cases in namespace['RUNTIME_FIXTURE_CASES'].items():
            with self.subTest(source=source):
                self.assertTrue((ROOT / source).is_file())
                self.assertTrue(cases)
                self.assertEqual(len(set(cases)), len(cases))
                for case in cases:
                    self.assertEqual(definitions.get(case), 1, case)

    def test_per_file_behavioral_evidence_never_confuses_unmapped_or_missing_results(self):
        namespace = runpy.run_path(str(ROOT / 'tools/validate.py'))
        source = 'd-i/debian/hooks/target/usr/local/bin/desktop/labwc-help'
        fixture, = namespace['RUNTIME_FIXTURE_CASES'][source]
        report = namespace['runtime_fixture_evidence']
        known = {'path': source, 'runtime_role': 'desktop', 'kind': 'luajit',
                 'check': 'pass', 'sha256': 'a' * 64}
        unknown = dict(known, path='fixture/unmapped')
        audit = {'files': [known, unknown]}
        line = fixture.rsplit('.', 1)[-1] + ' (' + fixture + ') ... '
        for suffix, expected in (('ok', 'mapped-fixtures-passed'), ('FAIL', 'failed'),
                                 ('ERROR', 'failed'), ("skipped 'fixture'", 'skipped')):
            with self.subTest(suffix=suffix):
                result = report(line + suffix, audit)
                self.assertEqual(result['files'][source]['fixture_state'], expected)
                self.assertEqual(result['files'][unknown['path']]['fixture_state'], 'unmapped')
                self.assertEqual(result['mapped'], 1)
                self.assertEqual(result['total'], 2)
                self.assertFalse(result['exhaustive_behavioral_verification'])
        self.assertEqual(report('', audit)['files'][source]['fixture_state'], 'pending')
        self.assertEqual(report((line + 'ok\n') * 2, audit)['files'][source]['fixture_state'],
                         'ambiguous')
        self.assertEqual(report(line + 'ok', {'files': [dict(known, sha256=None)]})
                         ['files'][source]['fixture_state'], 'missing-digest')
        self.assertIn(source, report(line + 'ok', {'files': [unknown]})['missing_inventory'])
        result = report(line + 'ok', {'files': [known, unknown, known],
                                      'runtime_inventory': {'total': 3}})
        self.assertFalse(result['inventory_complete'])
        self.assertEqual(result['duplicate_inventory'], [source])
        self.assertEqual(result['files'][source]['fixture_state'], 'ambiguous-inventory')
        self.assertEqual(result['unmapped_paths'], [unknown['path']])
        self.assertEqual(result['unresolved_paths'], sorted([source, unknown['path']]))
        self.assertEqual(result['by_role']['desktop']['fixture_passed'], 0)
        self.assertFalse(result['all_inventory_files_have_passing_mapped_fixtures'])

    def test_validator_counts_skips_from_failed_unittest_run(self):
        namespace = runpy.run_path(str(ROOT / 'tools/validate.py'))
        parse_counts = namespace['unittest_counts']
        failed = 'Ran 563 tests in 1.0s\n\nFAILED (failures=217, errors=30, skipped=67)\n'
        passed = 'Ran 29 tests in 1.0s\n\nOK\n'
        self.assertEqual(parse_counts(failed), (563, 67))
        self.assertEqual(parse_counts(passed), (29, 0))

if __name__ == '__main__':
    unittest.main()
