"""Language classification is based on policy location, not executable names."""

# Refuse host execution before importing runtime helpers or creating fixtures.
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[2] / 'tools'))
# Copied checker/GUI fixtures still use the verified private checkout gate.
_isolation_sys.path.insert(0, '/workspace/repository/tools')
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

from pathlib import Path
import runpy
import json
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest

ROOT=Path(__file__).resolve().parents[2]
class PolicyFileClassification(unittest.TestCase):
    def test_release_inventory_classifies_directory_links_without_traversing(self):
        checker = runpy.run_path(str(ROOT / 'tools/release_audit.py'))
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            root = base / 'source'
            root.mkdir()
            outside = base / 'outside'
            outside.mkdir()
            (outside / 'must-not-read').write_text('fixture')
            (root / 'escape').symlink_to(outside, target_is_directory=True)
            entries = list(checker['release_entries'](root, root / 'evidence/report.json'))
            self.assertEqual([path.name for path, _ in entries], ['escape'])
            self.assertTrue(stat.S_ISLNK(entries[0][1].st_mode))

    def test_release_inventory_excludes_actual_and_previous_evidence(self):
        checker = runpy.run_path(str(ROOT / 'tools/release_audit.py'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'source.txt').write_text('source')
            for name in ('custom-evidence/old-run', '.build/validation/prior-run'):
                folder = root / name
                folder.mkdir(parents=True)
                (folder / 'old.json').write_text('stale')
            entries = list(checker['release_entries'](root, root / 'custom-evidence/new.json'))
            self.assertEqual([path.name for path, _ in entries], ['source.txt'])

    def test_release_inventory_rejects_evidence_escape_and_bounds_enumeration(self):
        checker = runpy.run_path(str(ROOT / 'tools/release_audit.py'))
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'source.txt').write_text('source')
            with self.assertRaisesRegex(ValueError, 'parent traversal'):
                list(checker['release_entries'](root, root / '../report.json'))
            checker['release_entries'].__globals__['MAX_SOURCE_ENTRIES'] = 0
            with self.assertRaisesRegex(ValueError, 'entry limit'):
                list(checker['release_entries'](root, root / 'report.json'))

    def test_apparmor_peer_condition_commas_are_not_bare_glob_alternation(self):
        checker = runpy.run_path(str(ROOT / 'tools/post_change_check.py'))
        issues = checker['apparmor_peer_condition_issues']
        cases = (
            ('unix (send, receive) type=stream peer=(label=worker-{network,phone}, addr=none),', [1]),
            ('unix type=stream peer=(\n  label=worker-{network,phone},\n  addr=none),', [2]),
            ('dbus (send, receive) bus=session peer=(name={org.A,org.B}),', [1]),
            ('unix peer=(addr=@socket-{a,b}),', [1]),
            ('unix type=stream peer=(label="worker-{network,phone}", addr=none),', []),
            ('unix type=stream peer=(label=worker-network, addr=none),', []),
            ('unix peer=(addr="@socket-label=a{b,c}"),', []),
            ('signal (send) peer=worker-{network,phone},', []),
            ('/usr/{bin,sbin}/example rix,', []),
            ('# unix peer=(label=worker-{a,b}),\n  unix peer=(label=worker-a),', []),
            ('unix peer=(label=worker-a), # peer=(label=worker-{a,b})', []),
        )
        for source, expected in cases:
            with self.subTest(source=source):
                self.assertEqual(issues(source), expected)

    def test_apparmor_named_transition_budget_is_per_profile_and_destination(self):
        checker = runpy.run_path(str(ROOT / 'tools/post_change_check.py'))
        issues = checker['apparmor_named_transition_issues']
        twelve = [f'  /fixture/bin/a{n} rPx -> name-{n},' for n in range(12)]
        valid = ['profile parent /fixture/parent flags=(attach_disconnected) {',
                 *twelve,
                 '  /fixture/bin/alias rpx -> name-0,',
                 '  /fixture/bin/attached rPx,',
                 '  # /fixture/bin/comment rPx -> not-a-target,',
                 '  /fixture/bin/link l -> /fixture/other,',
                 '  profile child {',
                 *['  ' + rule for rule in twelve],
                 '  }',
                 '}']
        self.assertEqual(issues('\n'.join(valid)), [])
        invalid = valid[:13] + ['  /fixture/bin/overflow rPx -> name-12,'] + valid[13:]
        self.assertEqual(issues('\n'.join(invalid)), [(1, 'parent', 13)])
        local = valid[:13] + ['  /fixture/bin/local rCx -> name-0,'] + valid[13:]
        self.assertEqual(issues('\n'.join(local)), [(1, 'parent', 13)])
        change = valid[:13] + ['  change_profile -> name-12,'] + valid[13:]
        self.assertEqual(issues('\n'.join(change)), [(1, 'parent', 13)])
        nested = valid[:-2] + ['    /fixture/bin/overflow rPx -> name-12,'] + valid[-2:]
        self.assertEqual(issues('\n'.join(nested)), [(18, 'parent//child', 13)])
        quoted = ['profile "parent" {', *twelve,
                  '  "/fixture/bin/with # hash" rPx -> "name-0", # duplicate',
                  '}']
        self.assertEqual(issues('\n'.join(quoted)), [])

    def test_shell_named_apparmor_profile_is_not_parsed_as_shell(self):
        checker=runpy.run_path(str(ROOT/'tools/check_shells.py'))
        with tempfile.TemporaryDirectory() as directory:
            root=Path(directory);policy=root/'etc/apparmor.d/usr.local.sbin.example.sh'
            policy.parent.mkdir(parents=True)
            policy.write_text('profile example /usr/local/sbin/example.sh flags=(attach_disconnected) { }\n')
            script=root/'example.sh';script.write_text('#!/bin/sh\nexit 0\n')
            self.assertEqual(list(checker['shell_sources'](root)),[(script,'posix')])
            policy.write_text('#!/bin/sh\nexit 0\n')
            self.assertEqual(len(list(checker['shell_sources'](root))),2)

    def test_audit_does_not_count_policy_attachment_as_a_shell_failure_or_pass(self):
        checker=runpy.run_path(str(ROOT/'d-i/debian/tests/audit_codebase.py'))
        with tempfile.TemporaryDirectory(dir='/workspace') as directory:
            root=Path(directory);script=root/'d-i/debian/tests/audit_codebase.py'
            script.parent.mkdir(parents=True)
            shutil.copyfile(ROOT/'d-i/debian/tests/audit_codebase.py',script)
            for name in checker['REQUIRED_SCOPES']:
                scope=root/name
                scope.mkdir(parents=True,exist_ok=True)
                (scope/'fixture-data').write_text('owned fixture data\n')
            renderer=root/'d-i/debian/scripts/common/render.pl'
            renderer.parent.mkdir(parents=True)
            renderer.write_text('use strict; use warnings; 1;\n')
            policy=root/'d-i/debian/hooks/target/etc/apparmor.d/usr.local.sbin.example.sh'
            policy.parent.mkdir(parents=True)
            policy.write_text('profile example /usr/local/sbin/example.sh flags=(attach_disconnected) { }\n')
            report=root/'audit.json'
            result=subprocess.run([sys.executable,'-B',str(script),'--source-only','--output',str(report)],
                                  capture_output=True,text=True,timeout=20)
            self.assertEqual(result.returncode,0,result.stderr)
            record=next(item for item in json.loads(report.read_text())['files']
                        if item['path']==policy.relative_to(root).as_posix())
            self.assertEqual(record['kind'],'apparmor-policy')
            self.assertEqual(record['check'],'inventory-only')


    def test_runtime_native_languages_are_not_generic_data(self):
        checker = runpy.run_path(str(ROOT/'d-i/debian/tests/audit_codebase.py'))
        self.assertTrue(checker['is_luajit'](Path('extensionless'), '#!/usr/bin/luajit -E'))
        self.assertTrue(checker['is_luajit'](Path('extensionless'), '#!__INSTALLER_PATH_DIR_USR__/bin/luajit -E'))
        self.assertFalse(checker['is_luajit'](Path('fixture'), '#!/bin/sh'))
        for owner in ('common', 'desktop', 'server'):
            path = f'd-i/debian/hooks/target/usr/local/libexec/{owner}/example'
            self.assertEqual(checker['runtime_role'](path), owner)
        self.assertIsNone(checker['runtime_role']('d-i/debian/scripts/native/example.nim'))
        self.assertIsNone(checker['runtime_role']('d-i/debian/hooks/target/usr/local/share/desktop/config'))
