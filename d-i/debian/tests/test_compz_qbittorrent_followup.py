"""Offline checks for the dedicated torrent launcher and display profile wiring."""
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

import configparser
import contextlib
import io
import hashlib
import importlib.util
import os
from pathlib import Path
import pwd
import runpy
import shutil
import signal
import socket
import stat
import struct
import subprocess
import sys
import tempfile
import threading
import time
import types
import unittest
from unittest import mock

from payload_fixture import python_library, network_identity_text
from fixture_render import rendered_path_text
from native_environment_fixture import base_environment, encode_environment

FORKY = Path(__file__).resolve().parents[1]
TARGET = FORKY / "hooks/target"
QBIT_SOURCE = FORKY / "tests/fixtures/legacy/labwc-qbittorrent"
QBIT = {"__name__": "test", "__file__": str(QBIT_SOURCE)}
exec(compile(rendered_path_text(QBIT_SOURCE.read_text()), str(QBIT_SOURCE), "exec"), QBIT)
sys.path.insert(0, str(python_library(TARGET / 'usr/local/lib/desktop/python3/dist-packages', historical_managed_apps=True)))
from labwc_managed_app import network_namespace, network_client
LAUNCHERS = runpy.run_path(
    str(TARGET / "usr/local/libexec/desktop/labwc-sync-application-launchers.tmpl"),
    run_name="test",
)
QBIT_CONFIG_TEMPLATE = TARGET / "etc/qbittorrent/qBittorrent.conf.d/10-security.conf.tmpl"


def rendered_managed_config(port: str = "50309", username: str = "fixture") -> bytes:
    text = network_identity_text(QBIT_CONFIG_TEMPLATE.read_text(encoding="utf-8"))
    return text.replace("__INSTALLER_LABWC_QBITTORRENT_ETHERNET_PORT__", port).replace(
        "__INSTALLER_ACCOUNT_USERNAME__", username
    ).replace("__INSTALLER_QBITTORRENT_SAVE_ROOT__", f"/run/media/{username}/bittorrent").encode("utf-8")


def fixture_storage_command(operation, root, *paths, policy=None, runtime=Path("/run")):
    # Only the isolated fixture driver accepts a test root and policy file.
    executable = _storage_fixture()
    with tempfile.TemporaryDirectory() as work:
        policy_file = Path(work) / "policy"
        policy_file.write_bytes(rendered_managed_config() if policy is None else policy)
        result = subprocess.run(
            [str(executable), operation, str(root), str(runtime), str(policy_file),
             *(str(path) for path in paths)],
            capture_output=True, timeout=30, check=False,
        )
    if result.returncode:
        raise SystemExit(1)
    return result.stdout.decode("ascii").splitlines()


_STORAGE_FIXTURE = None


def _storage_fixture():
    global _STORAGE_FIXTURE
    if _STORAGE_FIXTURE is None:
        work = tempfile.TemporaryDirectory(prefix="native-torrent-storage-")
        unittest.addModuleCleanup(work.cleanup)
        root = Path(work.name)
        native = FORKY / "scripts/native"
        spec = importlib.util.spec_from_file_location("torrent_storage_compiler", native / "build-waybar-run.py")
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        for source, target in (("session/account.nim", "native_session_account.nim"),
                               ("security/trusted_paths.nim", "native_trusted_paths.nim"),
                               ("labwc-qbittorrent-storage.nim", "native_torrent_storage.nim")):
            (root / target).write_text(rendered_path_text((native / source).read_text()), encoding="utf-8")
        # Validate the production ELF separately from the isolated data-path
        # driver; only the latter is allowed to accept fixture roots.
        (root / "source.nim").write_bytes((root / "native_torrent_storage.nim").read_bytes())
        production = compiler.build(root, "torrent-storage")
        compiler.verify_elf(production, {"x86_64": "amd64", "aarch64": "arm64"}[compiler.platform.machine()],
                            "torrent-storage")
        compiler.executable_admission_smoke(production, root, "torrent-storage")
        compiler.appearance_smoke(production, root, "torrent-storage")
        (root / "source.nim").write_text("""
import std/[os,strutils]
import native_torrent_storage
try:
  let args=commandLineParams()
  if args.len<4:quit(1)
  if args[0]=="prepare-launch":
    if args.len<6 or args[3] notin ["online","offline"] or args[5]!="--":quit(1)
    prepareLaunch(args[1],args[6..^1],args[3]=="online",cint(parseInt(args[4])),args[2])
    quit(0)
  let policy=if args[0]=="publish":readFile(args[3]) else:""
  for name in storageOperation(args[0],args[1],args[2],policy,args[4..^1]):echo name
except CatchableError:quit(1)
""", encoding="utf-8")
        _STORAGE_FIXTURE = compiler.build(root, "torrent-storage", test=True)
    return _STORAGE_FIXTURE


def fixture_prepare_storage(root):
    fixture_storage_command("prepare", root)
    return QBIT['storage_paths'](root)


def fixture_prepare_launch(root, arguments, *, allow_forward=True):
    binary = str(_storage_fixture())
    original = subprocess.Popen
    def spawn(argv, **kwargs):
        if argv[0].endswith('/labwc-qbittorrent-storage') and argv[1] == 'prepare-launch':
            return original([binary, argv[1], argv[2], '/run', *argv[3:]], **kwargs)
        raise AssertionError('unexpected fixture command')
    with mock.patch.object(subprocess, 'Popen', side_effect=spawn):
        return QBIT['prepare_native_launch'](root, arguments, allow_forward=allow_forward)


def setUpModule():
    patch = mock.patch.dict(QBIT, run_storage=fixture_storage_command,
                            prepare_storage=fixture_prepare_storage)
    patch.start()
    unittest.addModuleCleanup(patch.stop)


def copy_profile_home(profile_home: Path, port: str = "50309", username: str = "fixture") -> Path:
    fixture_storage_command("publish", profile_home.parent,
                            policy=rendered_managed_config(port, username))
    return profile_home / ".config/qBittorrent/qBittorrent.conf"


def copy_profile(paths, port: str = "50309", username: str = "fixture") -> Path:
    return copy_profile_home(paths["profile_home"], port, username)


class TorrentIntegrationTests(unittest.TestCase):
    def test_defaults_reader_rejects_special_oversize_and_malformed_inputs(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'desktop.conf'
            globals_ = QBIT['load_defaults'].__globals__
            # Ownership is a fixture seam; open/read/type/size checks are real.
            original = globals_['os'].fstat
            def owned(fd):
                values = list(original(fd)); values[4] = 0
                return os.stat_result(values)
            for data in (b'x' * (QBIT['MAX_DEFAULTS_BYTES'] + 1), b'\xff'):
                path.write_bytes(data)
                metadata = list(path.lstat()); metadata[4] = 0; metadata[6] = 0
                with mock.patch.object(Path, 'lstat', return_value=os.stat_result(metadata)), \
                        mock.patch.object(globals_['os'], 'fstat', side_effect=owned), \
                        contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    QBIT['load_defaults'](path)
            path.unlink(); os.mkfifo(path)
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                QBIT['load_defaults'](path)

    def test_network_ready_and_disabled_network_copy_the_install_rendered_profile(self):
        for policy in ({"network": True, "peer_port": 50309},
                       {"network": True, "peer_port": None},
                       {"network": False, "peer_port": None}, None):
            with self.subTest(policy=policy), tempfile.TemporaryDirectory() as directory:
                root = Path(directory)
                paths = QBIT['prepare_storage'](root)
                account = pwd.struct_passwd(('fixture', 'x', os.getuid(), os.getgid(), '', directory, '/bin/sh'))
                online = policy is not None and policy['network']
                expected_port = 50309
                runtime = types.SimpleNamespace(VETH_DNS_ADDRESS='10.0.2.3',
                    veth_resolv_conf=lambda: 'nameserver 10.0.2.3\n')
                def launch(command, payload, temporary, descriptors, **options):
                    self.assertTrue(options['graceful_shutdown'])
                    self.assertEqual(options['named_plan'], ('qbittorrent', 'launch', 'dedicated-torrent'))
                    self.assertEqual(options['network'], online)
                    self.assertEqual((Path(temporary) / 'resolv.conf').read_text(encoding='ascii'),
                                     'nameserver 10.0.2.3\n' if online else '# Networking is disabled.\n')
                    if online:
                        options['on_network_ready'](types.SimpleNamespace(
                            peer_port=policy['peer_port'], interface='eth0', address='10.203.0.194'))
                    else:
                        self.assertIsNone(options['on_network_ready'])
                    config = configparser.ConfigParser(interpolation=None)
                    config.optionxform = str
                    config.read(paths['profile_home'] / '.config/qBittorrent/qBittorrent.conf', encoding='utf-8')
                    self.assertEqual(config['BitTorrent'][r'Session\Port'], str(expected_port))
                    self.assertEqual(config['BitTorrent'][r'Session\AnnouncePort'], '0')
                    self.assertEqual(config['BitTorrent'][r'Session\Interface'], 'eth0')
                    self.assertEqual(config['BitTorrent'][r'Session\InterfaceAddress'], '10.203.0.194')
                    return 0
                runtime.run_veth_sandbox = launch
                globals_ = QBIT['run_new_instance'].__globals__
                temporary_directory = tempfile.TemporaryDirectory
                with mock.patch.object(network_client, 'configured_network_policy', return_value=policy), \
                        mock.patch.dict(globals_, network_runtime=lambda: runtime,
                                        build_command=lambda *args: ['bwrap', '/usr/bin/qbittorrent']), \
                        mock.patch.dict(globals_, copy_managed_config=copy_profile_home), \
                        mock.patch.object(globals_['signal'], 'signal'), \
                        mock.patch.object(tempfile, 'TemporaryDirectory',
                                          side_effect=lambda **options: temporary_directory(dir=directory)):
                    if online and policy['peer_port'] is None:
                        with self.assertRaises(SystemExit):
                            QBIT['run_new_instance'](account, root, paths, 'launch', [], 50309, network_policy=policy)
                        self.assertFalse((paths['profile_home'] / '.config/qBittorrent/qBittorrent.conf').exists())
                    else:
                        self.assertEqual(QBIT['run_new_instance'](account, root, paths, 'launch', [], 50309, network_policy=policy), 0)

    def test_ready_peer_port_must_match_the_launcher_before_config_is_published(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = QBIT['prepare_storage'](root)
            account = pwd.struct_passwd(('fixture', 'x', os.getuid(), os.getgid(), '', str(root), '/bin/sh'))
            globals_ = QBIT['run_new_instance'].__globals__
            temporary_directory = tempfile.TemporaryDirectory
            for broker_port in (50309, 50308, None):
                (paths['profile_home'] / '.config/qBittorrent/qBittorrent.conf').unlink(missing_ok=True)
                runtime = types.SimpleNamespace(VETH_DNS_ADDRESS='10.0.2.3',
                    veth_resolv_conf=lambda: 'nameserver 10.0.2.3\nsearch fixture.example\n')
                def ready(command, payload, temporary, descriptors, **options):
                    self.assertEqual(options['app'], 'qbittorrent')
                    self.assertEqual((Path(temporary) / 'resolv.conf').read_text(encoding='ascii'),
                                     runtime.veth_resolv_conf())
                    options['on_network_ready'](types.SimpleNamespace(
                        peer_port=broker_port, interface='eth0', address='10.203.0.194'))
                    return 0
                runtime.run_veth_sandbox = ready
                with self.subTest(broker_port=broker_port), \
                        mock.patch.object(network_client, "configured_network_policy", return_value={"network": True, "peer_port": 50309}), \
                        mock.patch.dict(globals_, network_runtime=lambda: runtime,
                                        build_command=lambda *args: ['bwrap', '/usr/bin/qbittorrent']), \
                        mock.patch.dict(globals_, copy_managed_config=copy_profile_home), \
                        mock.patch.object(globals_['signal'], 'signal'), \
                        mock.patch.object(tempfile, 'TemporaryDirectory',
                                          side_effect=lambda **options: temporary_directory(dir=directory)):
                    if broker_port == 50309:
                        self.assertEqual(QBIT['run_new_instance'](account, root, paths, 'launch', [], 50309, network_policy={'network': True, 'peer_port': 50309}), 0)
                    else:
                        with self.assertRaises(SystemExit):
                            QBIT['run_new_instance'](account, root, paths, 'launch', [], 50309, network_policy={'network': True, 'peer_port': 50309})
                        self.assertFalse((paths['profile_home'] / '.config/qBittorrent/qBittorrent.conf').exists())

    def test_profile_pair_reaches_the_inherited_controller_without_runtime_config_rendering(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = QBIT['prepare_storage'](root)
            account = pwd.struct_passwd(('fixture', 'x', os.getuid(), os.getgid(), '', str(root), '/bin/sh'))
            policy = {'network': True, 'peer_port': {'ethernet': 50309, 'wifi': 50409}}
            def launch(command, payload, temporary, descriptors, **options):
                self.assertEqual(len(descriptors), 1)
                self.assertIn(f'--peer-port-fd={descriptors[0]}', payload)
                with socket.socket(fileno=os.dup(descriptors[0])) as receiver:
                    receiver.settimeout(1)
                    lease = types.SimpleNamespace(peer_port=50309)
                    options['on_network_ready'](lease)
                    self.assertEqual(receiver.recv(16), b'50309')
                    lease.peer_port = 50409
                    options['on_network_change'](lease)
                    self.assertEqual(receiver.recv(16), b'50409')
                    options['on_network_change'](lease)
                    receiver.setblocking(False)
                    with self.assertRaises(BlockingIOError):
                        receiver.recv(16)
                config = paths['profile_home'] / '.config/qBittorrent/qBittorrent.conf'
                self.assertEqual(config.read_bytes(), rendered_managed_config())
                return 0
            runtime = types.SimpleNamespace(run_veth_sandbox=launch, veth_resolv_conf=lambda: 'nameserver 10.0.2.3\n')
            temporary_directory = tempfile.TemporaryDirectory
            globals_ = QBIT['run_new_instance'].__globals__
            with mock.patch.object(network_client, 'configured_network_policy', return_value=policy), \
                    mock.patch.dict(globals_, network_runtime=lambda: runtime,
                                    build_command=lambda *args: ['bwrap', '/usr/bin/qbittorrent'],
                                    copy_managed_config=copy_profile_home), \
                    mock.patch.object(globals_['signal'], 'signal'), \
                    mock.patch.object(tempfile, 'TemporaryDirectory',
                                      side_effect=lambda **options: temporary_directory(dir=directory)):
                self.assertEqual(QBIT['run_new_instance'](account, root, paths, 'launch', [], (50309, 50409), network_policy=policy), 0)
                with self.assertRaises(SystemExit):
                    QBIT['run_new_instance'](account, root, paths, 'launch', [], (50309, 50410), network_policy=policy)

    def test_copy_replaces_previous_profile_configuration_with_install_policy(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = QBIT['prepare_storage'](Path(directory))
            config = copy_profile(paths)
            config.write_text('[BitTorrent]\nSession\\Port=22\n'
                              '[Preferences]\nGeneral\\Locale=sv\n', encoding='utf-8')
            copy_profile_home(paths['profile_home'])
            parser = configparser.ConfigParser(interpolation=None)
            parser.optionxform = str
            parser.read(config, encoding='utf-8')
            self.assertEqual(parser['BitTorrent'][r'Session\Port'], '50309')
            self.assertNotIn(r'General\Locale', parser['Preferences'])
    def test_payload_command_keeps_namespace_isolation_and_drops_all_capabilities(self):
        account = pwd.struct_passwd(('fixture', 'x', os.getuid(), os.getgid(), '', '/home/fixture', '/bin/sh'))
        globals_ = QBIT['build_command'].__globals__
        proxy_policy_reader = mock.Mock(return_value=b'fixture proxy policy\n')
        theme_binds = mock.Mock()
        # Command construction only. Socket availability, optional host binds,
        # and GPU discovery are explicit fixtures; no namespace is created.
        with mock.patch.dict(os.environ, {'XDG_RUNTIME_DIR': f'/run/user/{os.getuid()}',
                                         'WAYLAND_DISPLAY': 'wayland-7',
                                         'QT_STYLE_OVERRIDE': 'Adwaita'}, clear=True), \
             mock.patch.dict(globals_, {'require_socket': mock.Mock(),
                                       'read_managed_config': proxy_policy_reader,
                                       'optional_ro_bind': mock.Mock(),
                                       'add_qt_theme_binds': theme_binds,
                                       'add_gpu_device_binds': mock.Mock(return_value=None)}), \
             mock.patch.object(shutil, 'which', side_effect=lambda name: '/usr/bin/' + name):
            command = QBIT['build_command'](account, Path('/run/media/fixture/bittorrent'),
                                             Path('/run/media/fixture/bittorrent/.qbittorrent-profile'), 'launch', [],
                                             Path('/run/user/1000/fixture/resolv.conf'))
        self.assertEqual(command[0], '/usr/bin/bwrap')
        self.assertEqual(proxy_policy_reader.call_args_list, [
            mock.call(Path('/etc/labwc/3proxy/qbittorrent.conf')),
            mock.call(Path('/etc/labwc/3proxy/session.json')),
            mock.call(Path('/etc/labwc/managed-network/proxy.lua')),
        ])
        self.assertEqual(command[-1], '/usr/bin/qbittorrent')
        self.assertEqual(command[command.index('--cap-drop') + 1], 'ALL')
        for argument in ('--unshare-all', '--new-session', '--die-with-parent', '--clearenv'):
            self.assertIn(argument, command)
        self.assertNotIn('--cap-add', command)
        self.assertNotIn('--no-sandbox', command)
        self.assertNotIn('--share-net', command)
        self.assertNotIn('/dev/net/tun', command)
        self.assertIn(['/run/user/1000/fixture/resolv.conf', '/etc/resolv.conf'],
                      [command[i+1:i+3] for i, item in enumerate(command) if item == '--ro-bind'])
        index = command.index('QT_QPA_PLATFORM')
        self.assertEqual(command[index - 1:index + 2], ['--setenv', 'QT_QPA_PLATFORM', 'wayland'])
        index = command.index('QT_STYLE_OVERRIDE')
        self.assertEqual(command[index - 1:index + 2], ['--setenv', 'QT_STYLE_OVERRIDE', 'Fusion'])
        self.assertNotIn('Adwaita', command)
        theme_binds.assert_called_once_with(command, account, Path('/home/user'))

    def test_application_modes_keep_the_qbittorrent_style_override_scoped(self):
        with mock.patch.object(sys, 'path', [
                str(python_library(TARGET / 'usr/local/lib/desktop/python3/dist-packages', historical_managed_apps=True)), *sys.path]):
            from labwc_managed_app import environment
        with mock.patch.multiple(environment, desktop_activation_environment=lambda: {},
                                 current_user_home=lambda: '/home/fixture',
                                 current_user_name=lambda: 'fixture',
                                 current_user_runtime_dir=lambda: '/run/user/1000',
                                 managed_library_path=lambda name: ''), \
             mock.patch.dict(os.environ, {'WAYLAND_DISPLAY': 'wayland-7',
                                         'QT_STYLE_OVERRIDE': 'Adwaita'}, clear=True):
            base = base_environment(environment.MANAGED_PATH)
            for mode in ('launch', 'intel', 'nvidia', 'pure-privacy'):
                with self.subTest(mode=mode):
                    packet = encode_environment(base, 'qbittorrent', mode)
                    environment.accept_native_environment('qbittorrent', packet, mode)
                    values = environment.build_environment('qbittorrent', mode)
                    self.assertEqual(values['QT_STYLE_OVERRIDE'], 'Fusion')
                    self.assertEqual(values['QT_QPA_PLATFORM'], 'wayland')
            environment.accept_native_environment('retroarch', encode_environment(base, 'retroarch'), 'launch')
            self.assertNotIn('QT_STYLE_OVERRIDE', environment.build_environment('retroarch', 'launch'))

    def test_desktop_entry_uses_the_common_native_session_service(self):
        config = next(item for item in LAUNCHERS["APP_CONFIG"]
                      if item["action_app"] == "qbittorrent")
        self.assertNotIn("default_mode", config)
        self.assertEqual(LAUNCHERS["managed_default_exec"]("qbittorrent", "%U", "auto"),
                         "/usr/local/bin/labwc-app %k -- %U")
        self.assertEqual(LAUNCHERS["managed_exec"]("intel", "qbittorrent", "%U"),
                         "/usr/local/bin/labwc-app %k --action=IntelAccelerated -- %U")

    def test_absent_storage_fails_without_creating_a_home_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            account = pwd.struct_passwd(
                ("user", "x", os.getuid(), os.getgid(), "", str(home), "/bin/sh")
            )
            with self.assertRaises(SystemExit):
                fixture_storage_command("check", home / "missing" / "bittorrent")
            self.assertEqual(list(home.iterdir()), [])

    def test_storage_left_on_run_fails_without_creating_a_home_fallback(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            account = pwd.struct_passwd(
                ("user", "x", os.getuid(), os.getgid(), "", str(home), "/bin/sh")
            )
            configured = home / "volume"
            configured.mkdir()
            with self.assertRaises(SystemExit):
                fixture_storage_command("prepare", configured, runtime=home)
            self.assertEqual(list(home.iterdir()), [configured])
            self.assertEqual(list(configured.iterdir()), [])

    def test_install_rendered_config_covers_all_native_policy_sections(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = QBIT["prepare_storage"](root)
            config = copy_profile(paths)
            parser = configparser.ConfigParser(interpolation=None)
            parser.optionxform = str
            parser.read(config)
            self.assertEqual(parser["BitTorrent"][r"Session\Port"], "50309")
            for key in (r"Session\DHTEnabled", r"Session\PeXEnabled",
                        r"Session\LSDEnabled", r"Session\ValidateHTTPSTrackerCertificate"):
                self.assertEqual(parser["BitTorrent"][key],
                                 "true" if "Validate" in key else "false")
            self.assertEqual(parser["Preferences"][r"WebUI\Enabled"], "false")
            self.assertEqual(parser["Network"]["PortForwardingEnabled"], "false")
            self.assertEqual(parser['Network'][r'Proxy\Type'], '1')
            self.assertEqual(parser['Network'][r'Proxy\IP'], '127.0.0.1')
            self.assertEqual(parser['Network'][r'Proxy\Port'], '3128')
            for profile in ('BitTorrent', 'RSS', 'Misc'):
                self.assertEqual(parser['Network']['Proxy\\Profiles\\' + profile], 'true')
            self.assertEqual(parser['BitTorrent'][r'Session\ProxyPeerConnections'], 'false')
            self.assertEqual(parser['BitTorrent'][r'Session\Interface'], 'eth0')
            self.assertEqual(parser['BitTorrent'][r'Session\InterfaceAddress'], '10.203.0.194')
            for key in (r'Session\AnnounceToAllTiers', r'Session\AnnounceToAllTrackers'):
                self.assertEqual(parser['BitTorrent'][key], 'false')
            self.assertEqual(parser['BitTorrent'][r'Session\AnnouncePort'], '0')
            self.assertEqual(parser['BitTorrent'][r'Session\BlockPeersOnPrivilegedPorts'], 'true')
            self.assertEqual(parser['Application'][r'FileLogger\Path'],
                             '/home/user/.local/share/qBittorrent/logs')
            self.assertEqual(parser['BitTorrent'][r'Session\BTProtocol'], '0')
            for key in ('TrackerEnabled', 'MergeTrackersEnabled',
                        r'Session\IPFilteringEnabled', r'Session\TrackerFilteringEnabled',
                        r'Session\MultiConnectionsPerIp'):
                self.assertEqual(parser['BitTorrent'][key], 'false')
            for key in (r'Session\SaveResumeDataInterval', r'Session\SaveStatisticsInterval',
                        r'Session\StopTrackerTimeout'):
                self.assertEqual(parser['BitTorrent'][key], '5')
            self.assertEqual(parser['AutoRun']['enabled'], 'false')
            self.assertEqual(parser['AutoRun'][r'OnTorrentAdded\Enabled'], 'false')

    def test_wrapper_contains_no_native_configuration_keys_or_renderer(self):
        wrapper = (FORKY / 'scripts/native/application/torrent_session.nim').read_text(encoding='utf-8')
        for token in ('configparser', 'managed_settings', 'write_config',
                      r'Session\Port', r'Session\Interface', r'Preferences',
                      r'FileLogger\Enabled', r'BlockPeersOnPrivilegedPorts'):
            self.assertNotIn(token, wrapper)
        self.assertIn('torrentPublish(owner,root,lease)', wrapper)
        self.assertIn('readTrustedFile(', wrapper)

    def test_tracker_proxy_failure_reaps_torrent_without_direct_fallback(self):
        source = FORKY / 'tests/fixtures/legacy-proxy-session.py'
        module = types.ModuleType('tested_qbittorrent_session')
        exec(compile(rendered_path_text(network_identity_text(source.read_text(encoding='utf-8'))),
                     str(source), 'exec'), module.__dict__)
        proxy, torrent = mock.Mock(), mock.Mock()
        # Readiness succeeds, then the proxy fails while qBittorrent is alive.
        proxy.poll.side_effect = [None, 1, 1]
        torrent.poll.return_value = None
        with mock.patch.object(module.os, 'geteuid', return_value=1000), \
                mock.patch.object(module, 'read_policy', return_value=b'{"web_browser_port":3128,"qbittorrent_port":3128}'), \
                mock.patch.object(module, 'validate_proxy_config'), \
                mock.patch.object(module, 'restore_native_config'), \
                mock.patch.object(module.sys, 'argv', ['session', 'qbittorrent', '/usr/bin/qbittorrent']), \
                mock.patch.object(module.signal, 'signal'), \
                mock.patch.object(module.socket, 'create_connection'), \
                mock.patch.object(module.os, 'pidfd_open', side_effect=[81, 82]), \
                mock.patch.object(module.os, 'close'), \
                mock.patch.object(module, 'poll_ready', return_value={81}), \
                mock.patch.object(module.subprocess, 'Popen', side_effect=[proxy, torrent]) as launch:
            with self.assertRaisesRegex(RuntimeError, 'during the application session'):
                module.main()
        torrent.send_signal.assert_called_once_with(module.signal.SIGINT)
        torrent.wait.assert_called_once_with(timeout=10)
        self.assertEqual(launch.call_args_list[1].args[0], ['/usr/bin/qbittorrent'])

    def test_session_wait_uses_native_exit_notifications_and_closes_its_pidfds(self):
        source = FORKY / 'tests/fixtures/legacy-proxy-session.py'
        module = types.ModuleType('tested_qbittorrent_session')
        exec(compile(rendered_path_text(source.read_text(encoding='utf-8')), str(source), 'exec'), module.__dict__)
        native_pidfd_open = os.pidfd_open
        for failed_proxy in (False, True):
            with self.subTest(failed_proxy=failed_proxy), contextlib.ExitStack() as resources:
                processes = []
                descriptors = []

                def stop_fixture(process):
                    if process.poll() is None:
                        process.kill()
                    process.wait(timeout=3)

                for index in range(2):
                    exits_first = index == (0 if failed_proxy else 1)
                    code = ('import time; time.sleep(0.05); raise SystemExit(23)' if exits_first
                            else 'import time; time.sleep(30)')
                    process = subprocess.Popen([sys.executable, '-I', '-B', '-c', code],
                                               stdin=subprocess.DEVNULL)
                    resources.callback(stop_fixture, process)
                    processes.append(process)

                def pin(pid):
                    descriptor = native_pidfd_open(pid)
                    descriptors.append(descriptor)
                    return descriptor

                # These are real private fixture children. Any supervisor sleep
                # would fail; exit readiness comes from the kernel, not a mock.
                with mock.patch.object(module.os, 'pidfd_open', side_effect=pin), \
                        mock.patch.object(module.time, 'sleep', side_effect=AssertionError('periodic polling')):
                    if failed_proxy:
                        with self.assertRaisesRegex(RuntimeError, 'session \\(status 23\\)'):
                            module.wait_for_session(*processes)
                    else:
                        self.assertEqual(module.wait_for_session(*processes), 23)
                self.assertEqual(len(descriptors), 2)
                self.assertIsNone(processes[1 if failed_proxy else 0].poll())
                for descriptor in descriptors:
                    with self.assertRaises(OSError):
                        os.fstat(descriptor)

    def test_group_stop_keeps_the_proxy_alive_until_the_torrent_has_closed(self):
        for stop_signal in (signal.SIGINT, signal.SIGTERM):
            with self.subTest(stop_signal=stop_signal):
                self.check_group_stop(stop_signal)

    def check_group_stop(self, stop_signal):
        source = FORKY / 'tests/fixtures/legacy-proxy-session.py'
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            (root / 'proxy.py').write_text('''import os, sys, time
from pathlib import Path
root = Path(sys.argv[1])
(root / 'proxy.pid').write_text(str(os.getpid()))
time.sleep(30)
''', encoding='utf-8')
            (root / 'torrent.py').write_text('''import os, select, signal, sys, time
from pathlib import Path
root = Path(sys.argv[1])
def stopped(signum, frame):
    for watched in (signal.SIGINT, signal.SIGTERM):
        signal.signal(watched, signal.SIG_IGN)
    time.sleep(0.1)
    try:
        descriptor = os.pidfd_open(int((root / 'proxy.pid').read_text()))
        exited = bool(select.select([descriptor], [], [], 0)[0])
        os.close(descriptor)
    except ProcessLookupError:
        exited = True
    (root / 'torrent.closed').write_text('proxy-exited' if exited else 'proxy-alive')
    raise SystemExit(0)
signal.signal(signal.SIGINT, stopped)
signal.signal(signal.SIGTERM, stopped)
(root / 'torrent.ready').write_text('ready')
time.sleep(30)
''', encoding='utf-8')
            source = root / 'session.py'
            source.write_text(rendered_path_text((FORKY / 'tests/fixtures/legacy-proxy-session.py').read_text()))
            worker = '''import contextlib, runpy, subprocess, sys
from pathlib import Path
source, root = sys.argv[1:]
namespace = runpy.run_path(source, run_name='fixture')
scope = namespace['main'].__globals__
scope['os'].geteuid = lambda: 1000
scope['read_policy'] = lambda path: b'{"web_browser_port":3128,"qbittorrent_port":3128}'
scope['validate_proxy_config'] = lambda *a: None
scope['restore_native_config'] = lambda *a: None
scope['sys'].argv = ['session', 'qbittorrent', '/usr/bin/qbittorrent']
scope['socket'].create_connection = lambda *a, **kw: contextlib.nullcontext()
native_popen = subprocess.Popen
def fixture_popen(argv, **options):
    scripts = {'/usr/bin/3proxy': 'proxy.py', '/usr/bin/qbittorrent': 'torrent.py'}
    return native_popen([sys.executable, '-I', '-B', str(Path(root) / scripts[argv[0]]), root], **options)
scope['subprocess'].Popen = fixture_popen
raise SystemExit(namespace['main']())
'''
            # Real child processes and a private process group model systemd's
            # control-group signal. Neither packaged application is executed.
            process = subprocess.Popen([sys.executable, '-I', '-B', '-c', worker, str(source), directory],
                stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
                start_new_session=True)
            try:
                deadline = time.monotonic() + 5
                while not all((root / name).exists() for name in ('proxy.pid', 'torrent.ready')):
                    if process.poll() is not None or time.monotonic() >= deadline:
                        self.fail('private session fixture did not become ready')
                    time.sleep(0.01)
                os.killpg(process.pid, stop_signal)
                _, errors = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 128 + stop_signal, errors.decode('utf-8'))
                self.assertEqual((root / 'torrent.closed').read_text(encoding='utf-8'), 'proxy-alive')
                with self.assertRaises(ProcessLookupError):
                    os.pidfd_open(int((root / 'proxy.pid').read_text(encoding='utf-8')))
            finally:
                if process.poll() is None:
                    os.killpg(process.pid, signal.SIGKILL)
                process.communicate(timeout=5)

    def test_failed_tracker_proxy_never_starts_qbittorrent(self):
        source = FORKY / 'tests/fixtures/legacy-proxy-session.py'
        module = types.ModuleType('tested_qbittorrent_session')
        exec(compile(rendered_path_text(network_identity_text(source.read_text(encoding='utf-8'))),
                     str(source), 'exec'), module.__dict__)
        proxy = mock.Mock()
        proxy.poll.return_value = 1
        with mock.patch.object(module.os, 'geteuid', return_value=1000), \
                mock.patch.object(module, 'read_policy', return_value=b'{"web_browser_port":3128,"qbittorrent_port":3128}'), \
                mock.patch.object(module, 'validate_proxy_config'), \
                mock.patch.object(module, 'restore_native_config'), \
                mock.patch.object(module.sys, 'argv', ['session', 'qbittorrent', '/usr/bin/qbittorrent']), \
                mock.patch.object(module.signal, 'signal'), \
                mock.patch.object(module.subprocess, 'Popen', return_value=proxy) as launch:
            with self.assertRaisesRegex(RuntimeError, 'before readiness'):
                module.main()
        launch.assert_called_once()

    def test_offline_session_runs_without_proxy_in_the_unshared_namespace(self):
        source = FORKY / 'tests/fixtures/legacy-proxy-session.py'
        module = types.ModuleType('tested_qbittorrent_session')
        exec(compile(rendered_path_text(source.read_text(encoding='utf-8')), str(source), 'exec'), module.__dict__)
        torrent = mock.Mock()
        torrent.wait.return_value = 0
        torrent.poll.return_value = 0
        with mock.patch.object(module.os, 'geteuid', return_value=1000), \
                mock.patch.object(module, 'read_policy', return_value=b'{"web_browser_port":3128,"qbittorrent_port":3128}'), \
                mock.patch.object(module, 'validate_proxy_config'), \
                mock.patch.object(module, 'restore_native_config'), \
                mock.patch.object(module.sys, 'argv', ['session', 'qbittorrent', '--offline', '/usr/bin/qbittorrent']), \
                mock.patch.object(module.signal, 'signal'), \
                mock.patch.object(module.subprocess, 'Popen', return_value=torrent) as launch, \
                mock.patch.object(module.socket, 'create_connection') as readiness:
            self.assertEqual(module.main(), 0)
        launch.assert_called_once_with(['/usr/bin/qbittorrent'], stdin=subprocess.DEVNULL)
        readiness.assert_not_called()

    def test_session_rejects_native_profile_overrides_before_launch(self):
        source = FORKY / 'tests/fixtures/legacy-proxy-session.py'
        module = types.ModuleType('tested_qbittorrent_session')
        exec(compile(rendered_path_text(source.read_text(encoding='utf-8')), str(source), 'exec'), module.__dict__)
        for argument in ('--profile=/tmp/other', '--configuration=other', '--profile', '--configuration'):
            with self.subTest(argument=argument), \
                    mock.patch.object(module.os, 'geteuid', return_value=1000), \
                mock.patch.object(module, 'read_policy', return_value=b'{"web_browser_port":3128,"qbittorrent_port":3128}'), \
                mock.patch.object(module, 'validate_proxy_config'), \
                mock.patch.object(module, 'restore_native_config'), \
                    mock.patch.object(module.sys, 'argv', ['session', 'qbittorrent', '--privacy', '/usr/bin/qbittorrent', argument]), \
                    mock.patch.object(module.subprocess, 'Popen') as launch, \
                    self.assertRaisesRegex(ValueError, 'profile overrides'):
                module.main()
            launch.assert_not_called()

    def test_install_stage_renders_both_profiles_from_the_canonical_template(self):
        source = (FORKY / 'scripts/desktop/components/target-assets.sh').read_text(encoding='utf-8')
        start = source.index('  if [ "$desktop_qbittorrent_enabled" = true ]; then')
        end = source.index('  fi\n  desktop_render_role_target_template', start) + len('  fi\n')
        block = source[start:end]
        with tempfile.TemporaryDirectory() as directory:
            script = '''set -eu
. "$1/scripts/common/modules/files-logging.sh"
. "$1/scripts/late/target-assets.sh"
. "$1/scripts/desktop/components/rendering-access.sh"
seed=$1; output=$2
INSTALLER_TARGET_DIR=$output
TMP_ENV_DIR=$output/work
mkdir -p "$TMP_ENV_DIR"
desktop_fatal() { printf '%s\\n' "$*" >&2; exit 1; }
installer_fatal() { desktop_fatal "$@"; }
installer_repo_join_var() { [ "$1" = DIR_HOOKS_TARGET ]; printf '%s/hooks/target/%s\\n' "$seed" "$2"; }
fetch_hook() { cp -- "$1" "$2"; }
target_normalize_systemd_config_parent_modes() { :; }
desktop_log() { :; }
desktop_stage_role_asset() { stage_target_asset "$(installer_repo_join_var DIR_HOOKS_TARGET "$1")" "$2" "$3"; }
desktop_qbittorrent_enabled=true
desktop_qbittorrent_address=10.203.0.194
APP_VETH_NAMESPACE_INTERFACE=eth0
ACCOUNT_USERNAME=fixture
''' + block
            result = subprocess.run(['/bin/sh', '-c', script, 'render-qbittorrent', str(FORKY), directory],
                                    env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': directory},
                                    capture_output=True, text=True, encoding='utf-8', timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            for name, address, root in (
                ('10-security.conf', '10.203.0.194', '/run/media/fixture/bittorrent'),
                ('20-managed-privacy.conf', '', '/home/user/Downloads'),
            ):
                path = Path(directory) / 'etc/qbittorrent/qBittorrent.conf.d' / name
                data = path.read_text(encoding='utf-8')
                self.assertNotIn('__INSTALLER_', data)
                parser = configparser.ConfigParser(interpolation=None); parser.optionxform = str
                parser.read_string(data)
                self.assertEqual(parser['Network'][r'Proxy\IP'], '127.0.0.1')
                self.assertEqual(parser['BitTorrent'][r'Session\InterfaceAddress'], address)
                self.assertEqual(parser['BitTorrent'][r'Session\DefaultSavePath'], root + '/completed')
            self.assertIn('installer_compile_native_helper proxy-supervisor', source)
            publication = (FORKY / 'scripts/common/modules/target-publication.sh').read_text()
            self.assertIn('native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-proxy-session"', publication)

    def test_native_imports_are_bounded_content_addressed_and_no_follow(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = QBIT["prepare_storage"](root)
            source = root / "fixture.TORRENT"
            source.write_bytes(b"fixture torrent")
            expected = hashlib.sha256(source.read_bytes()).hexdigest() + ".torrent"
            self.assertEqual(fixture_storage_command("stage", root, source), [expected])
            target = paths["imports"] / expected
            self.assertEqual(target.read_bytes(), source.read_bytes())
            self.assertEqual(stat.S_IMODE(target.stat().st_mode), 0o600)
            alias = root / "alias.torrent"
            alias.symlink_to(source)
            empty = root / "empty.torrent"
            empty.touch()
            large = root / "large.torrent"
            with large.open("wb") as stream:
                stream.truncate(16 * 1024 * 1024 + 1)
            for unsafe in (alias, empty, large):
                with self.assertRaises(SystemExit):
                    fixture_storage_command("stage", root, unsafe)
            target.unlink()
            target.symlink_to(source)
            with self.assertRaises(SystemExit):
                fixture_storage_command("stage", root, source)
            self.assertEqual(source.read_bytes(), b"fixture torrent")

    def test_copy_preserves_exact_install_rendered_bytes(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = QBIT['prepare_storage'](Path(directory))
            config = copy_profile(paths, port='50308')
            self.assertEqual(config.read_bytes(), rendered_managed_config(port='50308'))

    def test_copy_is_atomic_and_restores_private_permissions(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = QBIT['prepare_storage'](Path(directory))
            config = copy_profile(paths)
            content = config.read_text(encoding='utf-8') + '# stale profile data\n'
            config.write_text(content, encoding='utf-8')
            config.chmod(0o644)
            with config.open("rb") as old:
                old_inode = os.fstat(old.fileno()).st_ino
                copy_profile_home(paths['profile_home'])
                self.assertEqual(old.read(), content.encode("utf-8"))
                self.assertNotEqual(config.stat().st_ino, old_inode)
            self.assertNotIn('stale profile data', config.read_text(encoding='utf-8'))
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)

    def test_copy_rejects_unsafe_profile_destinations(self):
        with tempfile.TemporaryDirectory() as directory:
            paths = QBIT['prepare_storage'](Path(directory))
            config = copy_profile(paths)
            for kind in ('symlink', 'hardlink', 'fifo'):
                config.unlink()
                source = Path(directory) / 'input'
                source.unlink(missing_ok=True)
                source.write_bytes(rendered_managed_config())
                if kind == 'symlink':
                    config.symlink_to(source)
                elif kind == 'hardlink':
                    os.link(source, config)
                elif kind == 'fifo':
                    os.mkfifo(config)
                with self.subTest(kind=kind), contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
                    QBIT['copy_managed_config'](paths['profile_home'])


    def test_install_policy_contains_the_managed_qt_style(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            paths = QBIT['prepare_storage'](root)
            config = copy_profile(paths)
            parser = configparser.ConfigParser(interpolation=None)
            parser.optionxform = str
            parser.read(config, encoding='utf-8')
            self.assertEqual(parser['Appearance']['Style'], 'Fusion')
            self.assertEqual(config.stat().st_mode & 0o777, 0o600)

    def test_existing_transient_storage_is_preserved_and_symlink_refused(self):
        with tempfile.TemporaryDirectory() as directory:
            home = Path(directory)
            account = pwd.struct_passwd(
                ("user", "x", os.getuid(), os.getgid(), "", str(home), "/bin/sh")
            )
            configured = home / "bittorrent-volume"
            configured.mkdir()
            self.assertEqual(fixture_storage_command("check", configured), [])
            configured.rmdir()
            configured.symlink_to("/etc")
            with self.assertRaises(SystemExit):
                fixture_storage_command("check", configured)

    def test_removed_home_fallback_has_no_apparmor_write_grant(self):
        for path in (TARGET / 'etc/apparmor.d/desktop-wrappers.tmpl',
                     TARGET / 'etc/apparmor.d/abstractions/qbittorrent-runtime'):
            self.assertFalse('@{HOME}/bittorrent/' in path.read_text(encoding='utf-8'), str(path))

    def test_qbittorrent_overlay_declares_no_host_input_service(self):
        import yaml
        overlay = (TARGET / "etc/nftables/services/qbittorrent.yml.tmpl").read_text()
        self.assertEqual(yaml.safe_load(overlay)['services'], {})
        self.assertNotIn('__INSTALLER_', overlay)
        self.assertNotIn('direction:', overlay)

    def test_software_does_not_automatically_select_a_qbittorrent_host_overlay(self):
        code = '''set -eu
. "$1/scripts/late/security.sh"
installer_fatal() { printf '%s\\n' "$*" >&2; exit 91; }
installer_info() { :; }
installer_selected_class_reference_is_selected() { [ "$1" = addon/software ]; }
NFT_SERVICES=$2
INSTALLER_HOST_VARIANT=desktop
SSH_SERVER_ENABLED=false
NFS_SERVER_ENABLE=false
NFS_CLIENT_ENABLE=false
late_command_nftables_effective_services
'''
        for selected in ('none', 'lan-share', 'qbittorrent'):
            result = subprocess.run(['/bin/sh', '-c', code, 'qbit-selection-fixture', str(FORKY), selected],
                env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'}, capture_output=True, text=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.split().count('qbittorrent'), int(selected == 'qbittorrent'))
            self.assertEqual(result.stdout.split().count('dns-client'), 1)

    def test_install_profile_peer_port_is_rendered_and_announcements_follow_the_listener(self):
        for value in ('1024', '50308', '50309', '65535'):
            port = QBIT['configured_peer_port']({'LABWC_QBITTORRENT_PORT': value})
            with tempfile.TemporaryDirectory() as directory:
                paths = QBIT['prepare_storage'](Path(directory))
                config = copy_profile(paths, port=value)
                parser = configparser.ConfigParser(interpolation=None)
                parser.optionxform = str; parser.read(config, encoding='utf-8')
                self.assertEqual(parser['BitTorrent'][r'Session\Port'], value)
                self.assertEqual(parser['BitTorrent'][r'Session\AnnouncePort'], '0')
        for value in ('50308,50408', '50309,50409', '50309,50410'):
            self.assertEqual(QBIT['configured_peer_ports']({'LABWC_QBITTORRENT_PORT': value}),
                             tuple(map(int, value.split(','))))
        for value in ('', '22', '1023', '65536', '-50309', '050309', '50309;id', '9' * 1024,
                      '50309,50309', '50309, 50409', '50309,50409,50410', ',50409', '50309,'):
            with self.subTest(invalid_port=value[:20]), self.assertRaises(SystemExit):
                QBIT['configured_peer_port']({'LABWC_QBITTORRENT_PORT': value})

    def test_explicit_qbittorrent_overlay_publisher_and_generator_never_open_host_ports(self):
        import yaml
        code = '''set -eu
QBIT_SEED=$1
installer_fatal() { printf '%s\\n' "$*" >&2; exit 91; }
. "$QBIT_SEED/scripts/common/modules/files-logging.sh"
. "$QBIT_SEED/scripts/common/modules/app-veth-identity.sh"
. "$QBIT_SEED/scripts/common/target.sh"
. "$QBIT_SEED/scripts/late/target-assets.sh"
. "$QBIT_SEED/scripts/late/security.sh"
installer_repo_join_var() { printf '%s/hooks/target/%s\\n' "$QBIT_SEED" "$2"; }
fetch_hook() { cp "$1.tmpl" "$2"; }
stage_target_nftables_service_assets qbittorrent
'''
        ports = {next(line.split('=', 1)[1].strip('"') for line in profile.read_text(encoding='utf-8').splitlines()
                      if line.startswith('LABWC_QBITTORRENT_PORT='))
                 for profile in (FORKY/'hosts/profiles').glob('*.env')}
        self.assertTrue(ports)
        shells = [['/bin/dash']]
        if shutil.which('busybox'):
            shells.append([shutil.which('busybox'), 'sh'])
        for shell in shells:
            for port in sorted(ports):
                with tempfile.TemporaryDirectory() as directory:
                    environment = {'PATH': '/usr/sbin:/usr/bin:/sbin:/bin', 'LC_ALL': 'C',
                                   'INSTALLER_TARGET_DIR': directory, 'TMP_ENV_DIR': directory,
                                   'LABWC_QBITTORRENT_PORT': str(port)}
                    result = subprocess.run([*shell, '-c', code, 'qbit-port-fixture', str(FORKY)],
                        env=environment, capture_output=True, text=True, encoding='utf-8', timeout=10)
                    published = Path(directory)/'etc/nftables/services/qbittorrent.yml'
                    with self.subTest(shell=shell, port=port):
                        self.assertEqual(result.returncode, 0, result.stderr)
                        text = published.read_text(encoding='utf-8')
                        self.assertEqual(yaml.safe_load(text)['services'], {})
                        self.assertNotIn('__INSTALLER_', text)
                        self.assertEqual(published.stat().st_mode & 0o777, 0o644)
                        profile = Path(directory) / 'desktop.yml'
                        profile.write_text(network_identity_text(
                            (TARGET / 'etc/nftables/profiles/desktop.yml.tmpl').read_text()).replace(
                            '__INSTALLER_MANAGED_NETWORK_ETHERNET_IFACE__', 'enp1s0').replace(
                            '__INSTALLER_MANAGED_NETWORK_WIFI_IFACE__', 'wlan0'), encoding='utf-8')
                        generated = subprocess.run([sys.executable, '-I', '-B',
                            str(TARGET / 'usr/local/sbin/nft-policy-generate.py'), '--profile', str(profile),
                            '--overlay', str(published), '--print'], env={
                                'PATH': '/usr/bin:/bin', 'LC_ALL': 'C', 'HOME': directory},
                            capture_output=True, text=True, timeout=10)
                        self.assertEqual(generated.returncode, 0, generated.stderr)
                        self.assertNotIn('service qbittorrent', generated.stdout)
                        for candidate in port.split(','):
                            self.assertNotIn('dport ' + candidate, generated.stdout)

    def test_repeated_launch_sends_qt_ipc_without_starting_another_network_helper(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, lock = fixture_prepare_launch(root, [])
            self.assertIsNotNone(lock)
            try:
                ipc = root / '.qbittorrent-profile/.config/qBittorrent/ipc-socket'
                ipc.parent.mkdir(parents=True, mode=0o700)
                received = []
                value = b'magnet:?xt=urn:btih:fixture'
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                    server.bind(str(ipc)); server.listen(1); server.settimeout(5)
                    def receive():
                        with server.accept()[0] as channel:
                            channel.settimeout(5)
                            payload = bytearray()
                            while len(payload) < len(value) + 4:
                                chunk = channel.recv(len(value) + 4 - len(payload))
                                if not chunk: break
                                payload.extend(chunk)
                            received.append(bytes(payload))
                            channel.sendall(b'a'); channel.sendall(b'ck')
                    worker = threading.Thread(target=receive); worker.start()
                    self.assertEqual(fixture_prepare_launch(root, [value.decode()]), ([], None))
                    worker.join(timeout=5); self.assertFalse(worker.is_alive())
                self.assertEqual(received, [struct.pack('!I', len(value)) + value])
            finally:
                os.close(lock)

    def test_concurrent_start_waits_for_first_instances_real_ipc(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, first_lock = fixture_prepare_launch(root, [])
            self.assertIsInstance(first_lock, int)
            ipc = root/'.qbittorrent-profile/.config/qBittorrent/ipc-socket'
            ipc.parent.mkdir(parents=True, mode=0o700)
            received = []
            value = b'magnet:?xt=urn:btih:fixture'
            def serve():
                time.sleep(.2)
                with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as server:
                    server.bind(str(ipc)); server.listen(1); server.settimeout(5)
                    with server.accept()[0] as channel:
                        channel.settimeout(5)
                        payload = bytearray()
                        while len(payload) < len(value) + 4:
                            chunk = channel.recv(len(value) + 4 - len(payload))
                            if not chunk: break
                            payload.extend(chunk)
                        received.append(bytes(payload)); channel.sendall(b'ack')
            worker = threading.Thread(target=serve); worker.start()
            try:
                self.assertEqual(fixture_prepare_launch(root, [value.decode()]), ([], None))
            finally:
                os.close(first_lock); worker.join(timeout=5)
            self.assertFalse(worker.is_alive())
            self.assertEqual(received, [struct.pack('!I', len(value)) + value])

    def test_native_lock_rejects_offline_contender_and_unsafe_paths(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            _, first = fixture_prepare_launch(root, [])
            try:
                with self.assertRaises(SystemExit):
                    fixture_prepare_launch(root, ['magnet:?xt=fixture'], allow_forward=False)
            finally:
                os.close(first)
            profile = root/'.qbittorrent-profile'; outside = profile/'outside'
            outside.write_text('preserved', encoding='ascii')
            lock = profile/'.launcher.lock'; lock.unlink(); lock.symlink_to(outside)
            with self.assertRaises(SystemExit): fixture_prepare_launch(root, [])
            self.assertEqual(outside.read_text(encoding='ascii'), 'preserved')
            lock.unlink(); lock.write_text('', encoding='ascii'); lock.chmod(0o666)
            with self.assertRaises(SystemExit): fixture_prepare_launch(root, [])


    def test_external_fuzzel_geometry_across_profiles(self):
        profiles = sorted((FORKY / "hosts/profiles").glob("*.env"))
        self.assertEqual(len(profiles), 10)
        for path in profiles:
            with self.subTest(profile=path.name):
                assignments = dict(
                    line.split("=", 1) for line in path.read_text().splitlines()
                    if line.startswith("FUZZEL_") and "=" in line
                )
                for mode in ("LAUNCHER", "MENU"):
                    self.assertEqual(assignments[f"FUZZEL_{mode}_EXTERNAL_WIDTH"], '"60"')
                self.assertEqual(assignments["FUZZEL_EXTERNAL_FONT_SIZE"], '"19"')
                self.assertEqual(assignments["FUZZEL_EXTERNAL_LINE_HEIGHT"], '"32"')


if __name__ == "__main__":
    unittest.main()
