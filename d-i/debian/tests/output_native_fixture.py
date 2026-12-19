"""Isolated test-library wiring; production never accepts a path override."""
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0,str(_IsolationPath(__file__).resolve().parents[3]/'tools'))
from isolation import require_test_isolation
require_test_isolation()
from functools import lru_cache
import unittest

def fixture_native_library():
    """Compile the native parser once in the approved isolated guest."""
    import atexit
    import importlib.util
    import shutil
    import tempfile
    from pathlib import Path
    if shutil.which('nim') != '/usr/bin/nim' or shutil.which('gcc') is None:
        raise unittest.SkipTest('packaged native compiler required in the isolated guest')
    seed = Path(__file__).resolve().parents[1]
    spec = importlib.util.spec_from_file_location('output_fixture_compiler', seed/'scripts/native/build-waybar-run.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    temporary = tempfile.TemporaryDirectory(prefix='native-output-ffi-')
    atexit.register(temporary.cleanup)
    work = Path(temporary.name)
    (work/'source.nim').write_bytes((seed/'scripts/native/output-topology.nim').read_bytes())
    return module.build(work, 'output-topology')


@lru_cache(maxsize=1)
def native_library():
    return fixture_native_library()


def bind_native_fixture(source):
    # Substitute only the artifact path in the isolated source copy. The
    # production loader, ownership checks and real native ABI remain in use.
    # Fixture artifacts are built as the isolated guest's user and mode 0644.
    path = native_library()
    path.chmod(0o644)
    old = "'__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-output-topology.so'"
    rendered = "'" + str(path).replace("\\", "\\\\").replace("'", "\\'") + "'"
    if source.count(old) != 1:
        raise AssertionError('topology library path contract changed')
    source = source.replace(old, rendered)
    original = '$meta[4] != 0 || $meta[5] != 0 || $meta[3] != 1'
    if source.count(original) != 1:
        raise AssertionError('topology ABI ownership contract changed')
    meta = path.stat()
    return source.replace(original, f'$meta[4] != {meta.st_uid} || $meta[5] != {meta.st_gid} || $meta[3] != 1')
