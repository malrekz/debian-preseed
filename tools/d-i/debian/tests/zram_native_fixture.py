"""Private executable transport for native ZRAM core regression cases.

No dynamic library, ctypes, FFI, or installed runtime is used. Each test owns
one short-lived fixture process so native reactor and policy state survive
between commands without leaking into other cases.
"""
from pathlib import Path
import atexit
from functools import lru_cache
import importlib.util
import tempfile
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation
require_test_isolation()
import json
import os
import select
import subprocess
import time


@lru_cache(maxsize=2)
def native_fixture_executable(kind='controller'):
    """Build the exact production sources with a private test-only entrypoint."""
    from test_zram_executables_20261205 import CONTROLLER, SOURCES, stage_native_sources
    seed = Path(__file__).resolve().parents[1]
    temporary = tempfile.TemporaryDirectory(prefix='zram-fixture-build-')
    atexit.register(temporary.cleanup)
    work = Path(temporary.name)
    spec = importlib.util.spec_from_file_location(
        'zram_fixture_builder', seed / 'scripts/native/build-waybar-run.py')
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    if kind == 'controller':
        members, build_kind = CONTROLLER, 'zram-controller'
        tail = ('when isMainModule:\n'
                '  when defined(zramClient): quit(clientMain())\n'
                '  else: quit(main())\n')
        include = 'include zram_test_driver\n'
        fixture = 'zram-core-executable.nim'
    elif kind == 'setup':
        members, build_kind = SOURCES['zram-device-setup'], 'zram-device-setup'
        tail = ('when defined(zramSetupOwner):\n'
                '  include zram_setup\n'
                '  quit(setupMain())\n'
                'else:\n'
                '  quit(main())\n')
        include = 'include zram_setup\ninclude zram_test_driver\n'
        fixture = 'zram-setup-executable.nim'
    else:
        raise ValueError('unknown fixture kind')
    stage_native_sources(work, members)
    entry = work / 'source.nim'
    source = entry.read_text(encoding='utf-8')
    if not source.endswith(tail):
        raise ValueError('unexpected production entrypoint')
    entry.write_text(source[:-len(tail)] + include, encoding='utf-8')
    (work / 'zram_test_driver.nim').write_bytes((seed / 'tests/fixtures' / fixture).read_bytes())
    return module.build(work, build_kind)


def setup_fixture(root, operation, *args):
    """Fixed, bounded setup fixture operations; no live storage invocation."""
    root = Path(root).resolve()
    request = json.dumps({'operation': operation, 'args': list(args)})
    if len(request) > 65536:
        raise ValueError('oversized fixture request')
    result = subprocess.run(
        [str(native_fixture_executable('setup')), str(root)], cwd=root,
        input=request, capture_output=True, text=True, timeout=8,
        env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(root),
             'TMPDIR': str(root), 'TMP': str(root), 'TEMP': str(root)})
    if result.returncode:
        raise AssertionError(result.stderr)
    return json.loads(result.stdout)


class Output:
    def __init__(self, value=0):
        self.value = value


SIGNATURES = {
    'io_pressure': ('s', 's'),
    'io_tune': ('siu', 's'),
    'queue_paths': ('s', 's'),
    'scan_limit': ('uuuu', 'u'),
    'active_tiers': ('s', 's'),
    'secondary_algorithms': ('s', 's'),
    'page_spec': ('suui', 's'),
    'remaining': ('uuu', 'u'),
    'batch_accepted': ('uu', 'i'),
    'runtime_attribute': ('sss', 'i'),
    'runtime_maintenance': ('sis', 's'),
    'metrics': ('si', 'i'),
    'control_request': ('si', 's'),
    'control_frame': ('i', 's'),
    'owner_lock': ('p', 'i'),
    'safe_log': ('s', 's'),
    'trigger_audit': ('ss', 's'),
    'query': ('sps', 's'),
    'attr': ('pI', 's'),
    'verify_attachment': ('pppspp', 'i'),
    'recompress_pages': ('iiiuuuuuuuu', 'u'),
    'recompress_backoff': ('sdi', 'i'),
    'limit': ('uuuuu', 'u'),
    'write': ('pss', 'i'),
    'checkpoint_save': ('ppsd', 'i'),
    'checkpoint_read': ('ppdI', 's'),
    'reactor_open': ('piiiiiii', 'i'),
    'reactor_wait': ('ii', 'i'),
    'reactor_arm': ('d', 'i'),
    'reactor_close': ('', 'v'),
    'refresh_ledger': ('ppppps', 'i'),
    'ledger_allowance': ('pppppsuuuuiii', 'u'),
    'classify_pressure': ('lllllllliiuuuuuuuuuiiII', 'i'),
    'io_pair': ('pLL', 'i'),
    'wear_allowance': ('uuuuuuuuuiii', 'u'),
    'media_factor': ('iiiiii', 'i'),
    'working_set': ('pdiii', 'i'),
    'observe': ('iidddiiiiiiIDDD', 'i'),
    'pressure_set': ('piiLLLLLLLL', 'i'),
}


class NativeCoreFixture:
    def __init__(self, executable, root):
        self.executable = executable
        self.root = root.resolve()
        self.process = None
        self.pass_fds = ()
        self.pending = b''
        self.stderr_path = None

    def close(self):
        if self.process is None:
            return
        proc = self.process
        try:
            proc.stdin.close()
            try:
                proc.wait(timeout=2)
            except subprocess.TimeoutExpired:
                proc.kill()
                proc.wait(timeout=2)
        finally:
            proc.stdout.close()
            self.process = None

    def start(self):
        if self.process is not None:
            return
        # A regular private log avoids deadlock if many kernel audit records
        # are emitted while the Python side waits for a response.
        with tempfile.NamedTemporaryFile(prefix='native-stderr-',dir=self.root,delete=False) as log:
            self.stderr_path = Path(log.name)
            self.process = subprocess.Popen(
                [str(self.executable), str(self.root)], cwd=self.root,
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': str(self.root),
                     'TMPDIR': str(self.root), 'TMP': str(self.root), 'TEMP': str(self.root)},
                stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=log,
                pass_fds=self.pass_fds, bufsize=0)

    def invoke(self, name, *args):
        types, result_type = SIGNATURES[name]
        if len(types) != len(args):
            raise ValueError('incorrect fixture arity')
        values = []
        outputs = []
        for kind, value in zip(types, args):
            if kind.isupper():
                if not isinstance(value, Output):
                    raise TypeError('expected fixture output holder')
                outputs.append((kind, value))
                value = value.value
            if kind == 'p' and value is not None:
                path = Path(os.fsdecode(value))
                if not path.is_absolute() or not path.resolve().is_relative_to(self.root):
                    raise ValueError('fixture path outside private root')
            values.append(None if value is None else
                          os.fsdecode(value) if isinstance(value, bytes) else str(value))
        request = json.dumps({'operation': name, 'args': values}).encode('ascii') + b'\n'
        if len(request) > 65536:
            raise ValueError('oversized fixture request')
        self.start()
        view = memoryview(request)
        while view:
            written = self.process.stdin.write(view)
            if not written:
                raise RuntimeError('native fixture request pipe closed')
            view = view[written:]
        self.process.stdin.flush()
        deadline = time.monotonic() + 5
        while b'\n' not in self.pending:
            remaining = deadline - time.monotonic()
            if remaining <= 0 or not select.select([self.process.stdout], [], [], remaining)[0]:
                raise TimeoutError('native fixture response deadline')
            data = os.read(self.process.stdout.fileno(), 65536)
            if not data:
                raise RuntimeError('native fixture exited without a response')
            self.pending += data
            if len(self.pending) > 32 * 1024 * 1024:
                raise ValueError('oversized fixture response')
        line, self.pending = self.pending.split(b'\n', 1)
        reply = json.loads(line)
        if 'error' in reply:
            raise RuntimeError(reply['error'])
        if len(reply['outputs']) != len(outputs):
            raise ValueError('native fixture output count')
        for (kind, output), value in zip(outputs, reply['outputs']):
            output.value = float(value) if kind == 'D' else int(value)
        value = reply['value']
        if value is None:
            return None
        return value.encode('utf-8') if result_type == 's' else int(value)

    def __getattr__(self, name):
        if name not in SIGNATURES:
            raise AttributeError(name)
        return lambda *args: self.invoke(name, *args)
