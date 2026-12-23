"""Unexecuted static fixtures for the filtered D-Bus proxy contract.

The repository forbids running these fixtures on the host. They inspect source
text only and never start a bus, proxy, service manager, or desktop session.
"""
from __future__ import annotations

from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / 'tools'))
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import ast
import importlib.util
import json
import os
import shutil
import socket
import subprocess
import sys
import tempfile
from unittest import mock
from pathlib import Path
import unittest


class DbusProxyReviewFixtures(unittest.TestCase):
    root = Path(__file__).resolve().parents[1]

    def test_proxy_starts_with_private_socket_creation_and_validated_policy(self):
        source = (self.root / 'hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/dbus_proxy.py').read_text(encoding='utf-8')
        tree = ast.parse(source)
        self.assertIn('umask=0o077', source)
        self.assertIn('_validated_policy_arguments', source)
        self.assertIn('_validated_dbus_names', source)
        self.assertIn('socket path is accessible by another user', source)
        self.assertTrue(any(isinstance(node, ast.FunctionDef) and node.name == 'start_filtered_dbus_proxy' for node in tree.body))

    def test_unreaped_proxy_socket_is_retained_for_diagnosis(self):
        source = (self.root / 'hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/dbus_proxy.py').read_text(encoding='utf-8')
        sandbox = (self.root / 'hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/sandbox.py').read_text(encoding='utf-8')
        self.assertIn('if stopped:', source)
        self.assertIn('if proxy_process is None or proxy_process.poll() is not None:', source)
        self.assertIn('xdg-dbus-proxy cleanup deadline expired', source)
        supervisor = (self.root / 'scripts/native/application/supervisor.nim').read_text()
        self.assertNotIn('cleanup_private_temp_root', sandbox)
        self.assertLess(supervisor.index('stopOwnedProxies(owner.proxies'),
                        supervisor.index('closeProxyDirectory(proxyDirectory'))
        self.assertIn('if cleanupOk and not closeProxyDirectory', supervisor)

    def test_session_bus_parser_rejects_duplicate_or_nonlocal_transport_options(self):
        source = (self.root / 'hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/runtime.py').read_text(encoding='utf-8')
        self.assertIn('key in transport_options', source)
        self.assertIn('key not in {"path", "guid"}', source)
        self.assertIn('must reference the current desktop session bus', source)

    def test_broker_refresh_validates_all_aliases_before_publication(self):
        source = (self.root / 'hooks/target/usr/local/libexec/common/dbus-broker-maintain').read_text(encoding='utf-8')
        self.assertIn('validate_activation_alias', source)
        self.assertIn('planned_aliases', source)
        self.assertIn('All vendor inputs and existing aliases are validated before', source)
        self.assertIn('atomic_write(SESSION, rendered_session)', source)


def build_native_proxy_fixture(root, proxy_binary, session_socket, anchor):
    """Compile the real admission/exec module; fixture paths are compile-time."""
    from fixture_render import rendered_path_text
    native = DbusProxyReviewFixtures.root / 'scripts/native'
    spec = importlib.util.spec_from_file_location('dbus_native_compiler', native / 'build-waybar-run.py')
    compiler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compiler)
    root.mkdir(mode=0o700)
    modules = [('ipc/dbus_proxy.nim', 'native_dbus_proxy.nim'),
               ('core/descriptors.nim', 'native_descriptors.nim'),
               ('core/process.nim', 'native_process.nim'),
               ('security/trusted_paths.nim', 'native_trusted_paths.nim')]
    for source, target in modules:
        (root / target).write_text(rendered_path_text((native / source).read_text()))
    (root / 'source.nim').write_text(rendered_path_text(
        (native / 'entrypoints/dbus_proxy_start.nim').read_text()))
    production = compiler.build(root, 'dbus-proxy-start')
    compiler.executable_admission_smoke(production, root, 'dbus-proxy-start')
    compiler.appearance_smoke(production, root, 'dbus-proxy-start')
    fixture = root / 'fixture'
    fixture.mkdir(mode=0o700)
    for _, target in modules:
        shutil.copyfile(root / target, fixture / target)
    # No production path override or test mode in the installed executable.
    paths = (f'binary: {json.dumps(str(proxy_binary))}, ownerAnchor: {json.dumps(str(anchor))}, '
             f'sessionSocket: {json.dumps(str(session_socket))}, systemSocket: "/fixture/no-system-bus", '
             'managedPath: "/usr/bin:/bin"')
    (fixture / 'source.nim').write_text(
        'import std/[os, posix]\nimport native_dbus_proxy, native_descriptors\n'
        'try:\n'
        '  let args = commandLineParams()\n'
        '  if args.len < 4: quit(1)\n'
        f'  let paths = ProxyPaths({paths})\n'
        '  executeProxy(paths, uint32(getuid()), parseDescriptor(args[0]), args[1], args[2], args[3], args[4..^1])\n'
        'except CatchableError: quit(1)\n')
    return compiler.build(fixture, 'dbus-proxy-start')


@unittest.skipUnless(shutil.which('/usr/bin/nim') and shutil.which('/usr/bin/gcc'),
                     'native toolchain required in the isolated guest')
class NativeDbusProxyTests(unittest.TestCase):
    def test_native_filtered_proxy_exec_preserves_direct_child_and_lifecycle(self):
        from payload_fixture import python_library
        package = DbusProxyReviewFixtures.root / 'hooks/target/usr/local/lib/python3/dist-packages'
        sys.path.insert(0, str(python_library(package)))
        from labwc_managed_app import dbus_proxy
        with tempfile.TemporaryDirectory(prefix='native-dbus-') as name:
            root = Path(name)
            proxy_binary, trace, anchor = (root / leaf for leaf in ('proxy', 'trace', 'usr'))
            anchor.mkdir(mode=0o755)
            upstream = root / 'upstream'
            proxy_binary.write_text(
                '#!/usr/bin/python3 -IB\nimport json, os, socket, sys\nfrom pathlib import Path\n'
                'fd = int(sys.argv[1].removeprefix("--fd="))\n'
                'path = sys.argv[3]\n'
                f'Path({str(trace)!r}).write_text(json.dumps({{"pid":os.getpid(), "argv":sys.argv[1:]}}))\n'
                'with socket.socket(fileno=fd) as lifecycle, socket.socket(socket.AF_UNIX) as endpoint:\n'
                '    endpoint.bind(path)\n'
                '    endpoint.listen()\n'
                '    lifecycle.sendall(b"1")\n'
                '    assert lifecycle.recv(1) == b""\n'
                '    os.unlink(path)\n')
            proxy_binary.chmod(0o755)
            with socket.socket(socket.AF_UNIX) as bus:
                bus.bind(str(upstream))
                bus.listen()
                binary = build_native_proxy_fixture(root / 'build', proxy_binary, upstream, anchor)
                address = 'unix:path=' + str(upstream)
                runtime = dbus_proxy.ProxyRuntime(
                    fail=lambda message: self.fail(message),
                    require_root_owned_executable=lambda *args: str(binary),
                    managed_subprocess_environment=lambda: {'PATH': '/usr/bin:/bin'},
                    validate_session_bus_address=lambda value: value)
                policy = ('--talk=org.freedesktop.Notifications', '--see=org.freedesktop.portal.*')
                proxy = lifecycle = endpoint = None
                try:
                    proxy, endpoint, lifecycle = dbus_proxy.start_filtered_dbus_proxy(
                        str(root), 'session-bus', address, policy, runtime=runtime)
                    record = json.loads(trace.read_text())
                    self.assertEqual(record['pid'], proxy.pid)
                    self.assertEqual(record['argv'][1:], [address, endpoint, '--filter', *policy])
                    dbus_proxy.require_running_dbus_proxy(proxy, endpoint, runtime=runtime)
                finally:
                    dbus_proxy.stop_dbus_proxy(proxy, lifecycle, endpoint)
                self.assertEqual(proxy.returncode, 0)
                self.assertFalse(Path(endpoint).exists())
                trace.unlink()
                for fault in ('address', 'transport', 'policy', 'socket', 'fd'):
                    with self.subTest(fault=fault):
                        first, second = socket.socketpair()
                        with first, second:
                            target = root / 'session-bus'
                            if fault == 'socket':
                                target.touch()
                            candidate = [str(binary), str(second.fileno()), str(root), 'session-bus', address, *policy]
                            if fault == 'address':
                                candidate[4] = 'unix:path=/fixture/not-upstream'
                            elif fault == 'transport':
                                candidate[4] += ',path=/fixture/duplicate'
                            elif fault == 'policy':
                                candidate.append('--log')
                            elif fault == 'fd':
                                candidate[1] = '2'
                            result = subprocess.run(candidate, pass_fds=(second.fileno(),),
                                cwd=root, env={'PATH': '/usr/bin:/bin'}, capture_output=True, timeout=5)
                            self.assertEqual(result.returncode, 1)
                            self.assertFalse(trace.exists())
                            if fault == 'socket':
                                self.assertTrue(target.is_file())
                                target.unlink()


if __name__ == '__main__':
    raise SystemExit(unittest.main())
