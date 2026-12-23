"""R5: independent pins through real build and shell dispatch paths.

Alternate releases and digests below are synthetic offline configuration data.
No artifact is downloaded or executed; run_in_target is intercepted.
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

import hashlib
import json
import os
from pathlib import Path
import re
import runpy
import shutil
import subprocess
import sys
import tarfile
import tempfile
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
SEED = ROOT / 'd-i/forky'


def tomat_fixture(number: int) -> dict[str, str]:
    version = f'2.{13 + number}.0'
    return {
        'SOFTWARE_TOMAT_TAG': f'v{version}',
        'SOFTWARE_TOMAT_URL': ('https://github.com/jolars/tomat/releases/download/'
                               f'v{version}/tomat_{version}-{number + 1}_amd64.deb'),
        'SOFTWARE_TOMAT_SHA256': hashlib.sha256(f'synthetic Tomat {number}'.encode()).hexdigest(),
    }


def update_profile(path: Path, number: int, *, append_missing: bool = False) -> None:
    values = tomat_fixture(number)
    text = path.read_text()
    for key, value in values.items():
        text, count = re.subn(r'^' + key + r'="[^"\n]*"$', f'{key}="{value}"', text, flags=re.M)
        if count == 0 and append_missing:
            text += f'{key}="{value}"\n'
        elif count != 1:
            raise AssertionError(f'{path.name}: expected exactly one {key}')
    path.write_text(text)


class IndependentPreflightTests(unittest.TestCase):
    def setUp(self):
        temporary = tempfile.TemporaryDirectory()
        self.addCleanup(temporary.cleanup)
        self.seed = Path(temporary.name)
        self.profiles = self.seed / 'hosts/profiles'
        self.profiles.mkdir(parents=True)
    def test_tomat_also_accepts_distinct_profiles_and_checks_each(self):
        build = runpy.run_path(str(ROOT / 'tools/check_build.py'), run_name='profile_build_checks')
        namespace = build['validate_tomat_profiles'].__globals__
        with mock.patch.dict(namespace, {'SEED': self.seed}):
            for number in range(13):
                (self.profiles / f'{number:02}.env').write_text(
                    ''.join(f'{k}="{v}"\n' for k, v in tomat_fixture(number).items()))
            build['validate_tomat_profiles']()
            last = self.profiles / '12.env'
            last.write_text(last.read_text().replace('v2.25.0', 'v9.99.0', 1))
            with self.assertRaisesRegex(ValueError, r'12.env: Tomat URL'):
                build['validate_tomat_profiles']()


class BuildAndDispatchTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('make'), 'make is needed for the real build entry point')
    def test_real_make_build_and_check_preserve_ten_distinct_pin_sets(self):
        with tempfile.TemporaryDirectory() as temporary:
            root = Path(temporary)
            for directory in ('d-i', 'tools'):
                shutil.copytree(ROOT / directory, root / directory,
                                ignore=shutil.ignore_patterns('tests', '__pycache__', '.pytest_cache'))
            shutil.copyfile(ROOT / 'Makefile', root / 'Makefile')
            seed = root / 'd-i/forky'
            profiles = sorted((seed / 'hosts/profiles').glob('*.env'))
            self.assertEqual(len(profiles), 10)
            for index, profile in enumerate(profiles):
                update_profile(profile, index)
                # Directly edited profiles must survive both real build targets.
            before = {str(p.relative_to(seed)): p.read_bytes() for p in profiles}
            env = dict(os.environ, PYTHONDONTWRITEBYTECODE='1')
            for target in ('build', 'check'):
                result = subprocess.run(['make', target, 'PYTHON=' + sys.executable],
                                        cwd=root, env=env, capture_output=True, text=True, timeout=120)
                self.assertEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertEqual(before, {str(p.relative_to(seed)): p.read_bytes() for p in profiles})
            manifest = dict(line.split('  ', 1)[::-1]
                            for line in (seed / 'payload.manifest').read_text().splitlines())
            with tarfile.open(seed / 'payload.tar.gz', 'r:gz') as archive:
                for name, data in before.items():
                    with self.subTest(profile=name), archive.extractfile(name) as stream:
                        self.assertEqual(stream.read(), data)
                        self.assertEqual(manifest[name], hashlib.sha256(data).hexdigest())
            products = {name: (seed / name).read_bytes()
                        for name in ('payload.tar.gz', 'payload.manifest', 'preseed.cfg')}
            # Generation packages edited bytes; only the explicit check rejects
            # invalid policy, without replacing any generated products.
            last = profiles[-1]
            last.write_text(last.read_text().replace('SOFTWARE_TOMAT_URL="', 'SOFTWARE_TOMAT_URL="https://invalid.example/', 1))
            result = subprocess.run(['make', 'check', 'PYTHON=' + sys.executable],
                                    cwd=root, env=env, capture_output=True, text=True, timeout=120)
            self.assertNotEqual(result.returncode, 0, result.stdout + result.stderr)
            self.assertIn('Tomat', result.stderr + result.stdout)
            self.assertEqual(products, {name: (seed / name).read_bytes() for name in products})

if __name__ == '__main__':
    unittest.main()
