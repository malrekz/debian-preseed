"""Build the actual Nim regression driver only inside the approved guest."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()
import atexit
import functools
import os
import shutil
import subprocess
import tempfile
import unittest

SEED = Path(__file__).resolve().parents[1]
NATIVE = SEED / 'scripts/native/hardware'


@functools.lru_cache(maxsize=1)
def build_driver():
    if shutil.which('nim') != '/usr/bin/nim' or not shutil.which('gcc'):
        raise unittest.SkipTest('native compiler required in the isolated guest')
    from fixture_render import rendered_path_text
    directory = tempfile.TemporaryDirectory(prefix='hardware-regression-native-')
    atexit.register(directory.cleanup)
    work = Path(directory.name)
    # Keep compiler inputs closed; unrelated GPU selectors and entrypoints
    # cannot add placeholder dependencies to this fixture.
    for leaf in ('transaction', 'selection', 'capability', 'installer_policy',
                 'installer_plan', 'profile_policy', 'nvidia_smi', 'nvidia_policy',
                 'state_store', 'intel_backend', 'local_socket', 'client_menu',
                 'broker_protocol', 'child_runner', 'system_state', 'policy_owner', 'nvidia_backend', 'regression_fixture'):
        source = NATIVE / (leaf + '.nim')
        (work / source.name).write_text(rendered_path_text(source.read_text()), encoding='utf-8')
    source = NATIVE.parent / 'labwc-appearance/sha256_identity.nim'
    (work / source.name).write_bytes(source.read_bytes())
    env = {'PATH': '/usr/bin:/bin', 'HOME': str(work), 'LC_ALL': 'C',
           'TMPDIR': str(work), 'TMP': str(work), 'TEMP': str(work)}
    binary = work / 'regression'
    subprocess.run(['/usr/bin/nim', 'c', '--skipUserCfg:on', '--skipParentCfg:on',
                    '--skipProjCfg:on', '--noNimblePath', '--mm:arc', '--threads:off',
                    '-d:release', '-d:useMalloc', '-d:hardwareRegression', '--checks:on', '--assertions:on',
                    '--passC:-D_GNU_SOURCE', '--passC:-D_FORTIFY_SOURCE=3',
                    '--nimcache:' + str(work / 'cache'), '--out:' + str(binary),
                    str(work / 'regression_fixture.nim')], cwd=work, env=env,
                   timeout=240, check=True)
    return binary, env


def run_driver(*arguments, input='', check=True, timeout=15):
    binary, env = build_driver()
    return subprocess.run([str(binary), *map(str, arguments)], input=input, text=True,
                          capture_output=True, check=check, timeout=timeout,
                          cwd=binary.parent, env=env)


def private_root(prefix):
    if os.geteuid() != 0:
        raise unittest.SkipTest('root-owned private filesystem fixture requires guest root')
    return tempfile.TemporaryDirectory(prefix=prefix, dir='/root')
