"""Kernel networking contracts: offline administration mocks and real local IPC.

No host routes, firewall rules, services, or namespaces are changed here.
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

import array
import contextlib
import fcntl
import hashlib
import importlib.util
import ipaddress
import io
import json
import os
import pwd
import grp
import re
from pathlib import Path
import runpy
import select
import shlex
import signal
import socket
import shutil
import stat
import struct
import subprocess
import sys
import tempfile
import time
import types
import unittest
from unittest import mock

from payload_fixture import python_library, read_text, network_identity_text, network_identity_environment, network_identity_values

SEED = Path(__file__).resolve().parents[1]
TARGET = SEED / "hooks/target"
LIBRARY = python_library(TARGET / "usr/local/lib/python3/dist-packages", historical_managed_apps=True)
sys.path.insert(0, str(LIBRARY))
import app_veth_policy as policy_parser
from labwc_managed_app import network_client as client
from labwc_managed_app import network_namespace as supervisor
from labwc_managed_app import bubblewrap, generic, profiles, sandbox

DEFAULT_CONFIG_RAW = network_identity_text((TARGET / "etc/app-veth.json.tmpl").read_text(encoding="utf-8")).replace(
    "__INSTALLER_ACCOUNT_USERNAME__", "desktop").replace("__INSTALLER_LABWC_QBITTORRENT_PORT__", "50309")
DEFAULT_CONFIGURATION = policy_parser.parse_configuration(DEFAULT_CONFIG_RAW.encode())
DEFAULT_POLICIES = DEFAULT_CONFIGURATION["apps"]


def fixture_raw(apps):
    """Complete current policy with explicit, isolated fixture reservations."""
    pool = ipaddress.IPv4Network(DEFAULT_CONFIGURATION["network"]["ipv4_cidr"])
    return json.dumps({"version": 2, "desktop_user": "desktop",
                       "network": DEFAULT_CONFIGURATION["network"],
                       "apps": {name: {"slots": [slot],
                                       "addresses": [str(pool.network_address + slot * 4 + 2)], **policy}
                                for slot, (name, policy) in enumerate(apps.items())}}).encode()


def fixture_configuration(apps):
    return policy_parser.parse_configuration(fixture_raw(apps))


broker = types.ModuleType("tested_veth_broker")
broker.__file__ = str(TARGET / "usr/local/sbin/app-veth")
exec(compile(Path(broker.__file__).read_text(encoding="utf-8"), broker.__file__, "exec"), broker.__dict__)
# Only the prepared image's private fixture directory backs command captures.
broker.COMMAND_TEMP_DIRECTORY = os.environ['TMPDIR']
# Read canonical fixture bytes, never the image/host installed ruleset.
broker.read_ruleset_template = lambda: network_identity_text(
    (TARGET / "etc/app-veth.nft.tmpl").read_text(encoding="ascii"))
broker.apply_network_identity(DEFAULT_CONFIGURATION["network"])
podman_adapter = types.ModuleType("tested_podman_adapter")
podman_adapter.__file__ = str(TARGET / "usr/local/libexec/app-veth-podman")
exec(compile(Path(podman_adapter.__file__).read_text(encoding="utf-8"), podman_adapter.__file__, "exec"), podman_adapter.__dict__)


class DbusProxyLifecycleTests(unittest.TestCase):
    def test_invalid_proxy_policy_does_not_allocate_readiness_sockets(self):
        from labwc_managed_app import dbus_proxy
        def fail(message):
            raise ValueError(message)
        runtime = dbus_proxy.ProxyRuntime(fail, lambda *args: '/fixture/proxy',
                                          dict, str)
        with tempfile.TemporaryDirectory() as directory:
            with mock.patch.object(dbus_proxy.socket, 'socketpair') as pair:
                with self.assertRaisesRegex(ValueError, 'invalid argument'):
                    dbus_proxy.start_filtered_dbus_proxy(
                        directory, 'proxy', 'unix:path=/fixture/bus',
                        ('--invalid',), runtime=runtime)
                pair.assert_not_called()

    def test_started_proxy_is_retired_on_readiness_cancellation(self):
        from labwc_managed_app import dbus_proxy

        def fail(message):
            raise ValueError(message)

        runtime = dbus_proxy.ProxyRuntime(fail, lambda *args: '/fixture/proxy', dict, str)
        with tempfile.TemporaryDirectory() as directory:
            for failure, expected in ((KeyboardInterrupt(), KeyboardInterrupt),
                                      (SystemExit(3), SystemExit),
                                      (TimeoutError(), ValueError)):
                with self.subTest(failure=type(failure).__name__):
                    parent, child, process = mock.Mock(), mock.Mock(), mock.Mock()
                    parent.recv.side_effect = failure
                    child.fileno.return_value = 10
                    with mock.patch.object(dbus_proxy.socket, 'socketpair', return_value=(parent, child)), \
                            mock.patch.object(dbus_proxy.subprocess, 'Popen', return_value=process), \
                            mock.patch.object(dbus_proxy, 'stop_dbus_proxy', return_value='') as stop:
                        with self.assertRaises(expected):
                            dbus_proxy.start_filtered_dbus_proxy(
                                directory, 'session-bus', 'unix:path=/fixture/bus',
                                ('--see=org.freedesktop.portal.Desktop',), runtime=runtime)
                        stop.assert_called_once_with(process, parent,
                                                     os.path.join(directory, 'session-bus'))
                        child.close.assert_called()

    def test_proxy_cleanup_preserves_non_socket_paths(self):
        from labwc_managed_app import dbus_proxy
        with tempfile.TemporaryDirectory() as directory:
            regular = os.path.join(directory, 'regular')
            alias = os.path.join(directory, 'alias')
            endpoint = os.path.join(directory, 'socket')
            with open(regular, 'w', encoding='utf-8') as output:
                output.write('preserve')
            os.symlink(regular, alias)
            dbus_proxy._unlink_proxy_socket(regular)
            dbus_proxy._unlink_proxy_socket(alias)
            self.assertTrue(os.path.isfile(regular))
            self.assertTrue(os.path.islink(alias))
            with socket.socket(socket.AF_UNIX) as listener:
                listener.bind(endpoint)
            dbus_proxy._unlink_proxy_socket(endpoint)
            self.assertFalse(os.path.lexists(endpoint))

    def test_proxy_shutdown_closes_all_lifecycles_and_shares_phase_deadlines(self):
        from labwc_managed_app import dbus_proxy
        events = []
        clock = [0.0]

        class Child:
            def __init__(self, name, stuck):
                self.name = name
                self.stuck = stuck
                self.status = None
                self.stderr = io.BytesIO()
            def poll(self):
                return self.status
            def wait(self, timeout):
                self.assert_closed()
                events.append(('wait', self.name, timeout))
                clock[0] += timeout
                raise subprocess.TimeoutExpired(self.name, timeout)
            def assert_closed(self):
                if ('close', 'first') not in events or ('close', 'second') not in events:
                    raise AssertionError('wait preceded lifecycle closure')
            def send_signal(self, action):
                events.append(('signal', self.name, action))
                if action == signal.SIGKILL and not self.stuck:
                    self.status = -signal.SIGKILL

        first, second = Child('first', False), Child('second', True)
        def lifecycle(name):
            return types.SimpleNamespace(close=lambda: events.append(('close', name)))
        with mock.patch.object(dbus_proxy.time, 'monotonic', side_effect=lambda: clock[0]), \
                mock.patch.object(dbus_proxy, '_unlink_proxy_socket') as unlink:
            self.assertFalse(dbus_proxy.stop_dbus_proxies([
                (first, '/fixture/first', lifecycle('first')),
                (second, '/fixture/second', lifecycle('second')),
            ]))
        self.assertEqual(clock[0], 3 * dbus_proxy.PROXY_STOP_TIMEOUT_SECONDS)
        self.assertEqual(events[:2], [('close', 'second'), ('close', 'first')])
        self.assertEqual([event for event in events if event[0] == 'signal'], [
            ('signal', 'second', signal.SIGTERM), ('signal', 'first', signal.SIGTERM),
            ('signal', 'second', signal.SIGKILL), ('signal', 'first', signal.SIGKILL),
        ])
        unlink.assert_called_once_with('/fixture/first')
        self.assertTrue(first.stderr.closed)
        self.assertTrue(second.stderr.closed)


class PolicyParsingTests(unittest.TestCase):
    def parse(self, apps):
        return fixture_configuration(apps)

    def test_firewall_projection_is_bounded_and_only_attenuates(self):
        row = dict(network=False, lan=True, tcp=[443, 53], udp=False,
                   deny_tcp=[23], deny_udp=[])
        projection = policy_parser.parse_firewall_projection(json.dumps({"bitwarden": row}))
        self.assertEqual(projection["bitwarden"]["tcp"], (53, 443))
        effective = policy_parser.apply_firewall_projection(DEFAULT_POLICIES, projection)
        self.assertTrue(effective["bitwarden"]["block_lan"])
        self.assertEqual(effective["bitwarden"]["network"], DEFAULT_POLICIES["bitwarden"]["network"])
        self.assertFalse(effective["bitwarden"]["firewall"]["network"])
        self.assertEqual(effective["chromium"], DEFAULT_POLICIES["chromium"])
        for bad in (dict(row, tcp=[True]), dict(row, udp=[0]),
                    dict(row, deny_tcp=[23, 23]), dict(row, raw="accept"),
                    dict(row, lan=1), dict(row, tcp=list(range(1, 66)))):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policy_parser.parse_firewall_projection(json.dumps({"bitwarden": bad}))
        with self.assertRaises(ValueError):
            policy_parser.apply_firewall_projection(DEFAULT_POLICIES, {"unknown": projection["bitwarden"]})

    def test_installed_firewall_envelope_is_bounded_and_peer_ingress_explicit(self):
        row = dict(network=True, lan=False, tcp=True, udp=True, deny_tcp=[], deny_udp=[])
        raw = dict(schema=1, applications={"qbittorrent": row},
                   ipv4_lan=["198.51.100.0/24"], log_rate=9, log_burst=31,
                   peer_ingress={"qbittorrent": False})
        projection, envelope = policy_parser.parse_installed_firewall_projection(json.dumps(raw))
        self.assertEqual(envelope["ipv4_lan"], (ipaddress.IPv4Network("198.51.100.0/24"),))
        policies = broker.effective_lease_policies(DEFAULT_POLICIES, projection, envelope)
        self.assertFalse(policies["qbittorrent"]["peer_ingress"])
        self.assertEqual(policies["qbittorrent"]["peer_port"], DEFAULT_POLICIES["qbittorrent"]["peer_port"])
        for bad in (dict(raw, ipv4_lan=["198.51.100.1/24"]),
                    dict(raw, ipv4_lan=["0.0.0.0/0"]), dict(raw, log_rate=True),
                    dict(raw, log_burst=10001), dict(raw, peer_ingress={"chromium": True})):
            with self.subTest(bad=bad), self.assertRaises(ValueError):
                policy_parser.parse_installed_firewall_projection(json.dumps(bad))
        with mock.patch.object(broker, "RULESET", broker.RULESET):
            broker.apply_network_identity(DEFAULT_CONFIGURATION["network"], envelope)
            self.assertIn("limit rate 9/second burst 31 packets", broker.RULESET)
            self.assertNotIn("limit rate 5/second burst 20 packets", broker.RULESET)

    def test_firewall_source_admission_and_broker_startup_snapshot(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "firewall.lua"
            path.write_bytes(b"return {}")
            path.chmod(0o644)
            self.assertEqual(policy_parser.read_firewall_source(str(path), owner_uid=os.getuid()), b"return {}")
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                policy_parser.read_firewall_source(str(path), owner_uid=os.getuid())
            path.chmod(0o644)
            alias = Path(directory) / "alias"
            alias.symlink_to(path)
            with self.assertRaises(OSError):
                policy_parser.read_firewall_source(str(alias), owner_uid=os.getuid())
            alias.unlink()
            os.link(path, alias)
            with self.assertRaises(ValueError):
                policy_parser.read_firewall_source(str(path), owner_uid=os.getuid())
        row = dict(network=False, lan=True, tcp=True, udp=True, deny_tcp=[], deny_udp=[])
        projection = policy_parser.parse_firewall_projection(json.dumps({"chromium": row}))
        with mock.patch.object(broker, "read_configuration", return_value=DEFAULT_CONFIGURATION) as read_identity, \
                mock.patch.object(broker, "ACTIVE_CONFIGURATION", None), \
                mock.patch.object(broker, "read_firewall_preferences", return_value=(projection, {"ipv4_lan": (), "log_rate": 5, "log_burst": 20,
                                    "peer_ingress": {"qbittorrent": True}}, (1,))) as load, \
                mock.patch.object(broker, "firewall_source_revision", return_value=(1,)) as revision, \
                mock.patch.object(broker, "ACTIVE_FIREWALL_REVISION", None), \
                mock.patch.object(broker.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_uid=1000)), \
                mock.patch.object(broker, "apply_network_identity"), \
                mock.patch.object(broker, "ACTIVE_FIREWALL_ENVELOPE", {}), \
                mock.patch.object(broker, "ACTIVE_FIREWALL_POLICIES", {}):
            _, first = broker.configuration(activate=True)
            _, later = broker.configuration()
            self.assertEqual(first, later)
            self.assertFalse(later["chromium"]["firewall"]["network"])
            load.assert_called_once_with()
            revision.return_value = (2,)
            with self.assertRaisesRegex(ValueError, "restart app-veth"):
                broker.configuration()
            revision.return_value = (1,)
            read_identity.return_value = dict(DEFAULT_CONFIGURATION, desktop_user="different-user")
            with self.assertRaisesRegex(ValueError, "lease identity changed"):
                broker.configuration()

    def test_full_catalog_projection_uses_canonical_torrent_identity(self):
        restriction = dict(network=False, lan=False, tcp=(443,), udp=False,
                           deny_tcp=(23,), deny_udp=())
        selected_apps = {"qbittorrent": DEFAULT_POLICIES["qbittorrent"]}
        selected = broker.select_firewall_preferences(selected_apps, {
            "qbittorrent": restriction, "chromium": restriction})
        self.assertEqual(selected, {"qbittorrent": restriction})
        effective = policy_parser.apply_firewall_projection(selected_apps, selected)
        self.assertEqual(effective["qbittorrent"]["firewall"], restriction)
        self.assertNotIn("qbittorrent-privacy", DEFAULT_POLICIES)
        with self.assertRaises(ValueError):
            policy_parser.apply_firewall_projection(selected_apps, {
                "qbittorrent-privacy": restriction})

    def test_typed_policy_defaults_and_optional_peer_forwarding(self):
        rows = self.parse({"future-client": {"network": True, "peer_port": 4242,
                                           "executables": ["/opt/future-client/client"]},
                           "offline": {"network": False}})["apps"]
        self.assertTrue(rows["future-client"]["pin_route"])
        self.assertEqual(rows["future-client"]["executables"], ("/opt/future-client/client",))
        self.assertIsNone(rows["offline"]["peer_port"])

    def test_qbittorrent_accepts_exact_distinct_ethernet_wifi_ports(self):
        ports = {"ethernet": 50309, "wifi": 50409}
        row = self.parse({"qbittorrent": {"network": True, "peer_port": ports}})["apps"]["qbittorrent"]
        self.assertEqual(row["peer_port"], ports)
        self.assertTrue(row["pin_route"])
        invalid = ({"ethernet": 50309}, {"ethernet": 50309, "wifi": 50309},
                   {"ethernet": True, "wifi": 50409}, {"ethernet": 50309, "wifi": 65536},
                   {"ethernet": 50309, "wifi": "50409"}, {**ports, "extra": 50410})
        for value in invalid:
            with self.subTest(value=value), self.assertRaises(ValueError):
                self.parse({"qbittorrent": {"network": True, "peer_port": value}})
        with self.assertRaises(ValueError):
            self.parse({"future-client": {"network": True, "peer_port": ports}})

    def test_explicit_slots_are_stable_across_launch_order_and_reuse(self):
        rows = DEFAULT_POLICIES
        self.assertEqual(broker.application_slot(rows['qbittorrent'], {}), 48)
        self.assertEqual(rows['qbittorrent']['addresses'], ('10.203.0.194',))
        active = {'browser': types.SimpleNamespace(slot=4), 'code': types.SimpleNamespace(slot=6)}
        self.assertEqual(broker.application_slot(rows['qbittorrent'], active), 48)
        active['torrent'] = types.SimpleNamespace(slot=48)
        with self.assertRaisesRegex(ValueError, 'reserved network slots'):
            broker.application_slot(rows['qbittorrent'], active)
        del active['torrent']
        self.assertEqual(broker.application_slot(rows['qbittorrent'], active), 48)
        self.assertEqual(broker.application_slot(rows['chromium'], active), 14)
        active['second-browser'] = types.SimpleNamespace(slot=14)
        with self.assertRaisesRegex(ValueError, 'reserved network slots'):
            broker.application_slot(rows['chromium'], active)
        del active['browser']
        self.assertEqual(broker.application_slot(rows['chromium'], active), 14)

    def test_builtin_apps_have_explicit_concurrency_slots_with_singleton_qbittorrent_and_future_capacity(self):
        self.assertEqual(len(DEFAULT_POLICIES), 21)
        used = set()
        for app, policy in DEFAULT_POLICIES.items():
            with self.subTest(app=app):
                expected = {'chatgpt': 12, 'codex': 12}.get(app, 1 if app == 'qbittorrent' else 2)
                self.assertEqual(len(policy['slots']), expected)
                self.assertFalse(used.intersection(policy['slots']))
                used.update(policy['slots'])
        self.assertEqual(used, set(range(67)) - {30, 31, 49, 50, 61, 62})
        self.assertEqual(DEFAULT_CONFIGURATION['network']['max_leases'], 128)
        self.assertEqual(len(set(range(128)) - used), 67)
        for app in ('chatgpt', 'codex'):
            leases = {}
            policy = DEFAULT_POLICIES[app]
            for index, expected in enumerate(policy['slots']):
                with self.subTest(app=app, index=index):
                    self.assertEqual(broker.application_slot(policy, leases), expected)
                leases[f'{app}-{index}'] = types.SimpleNamespace(slot=expected)
            with self.subTest(app=app, exhausted=True), self.assertRaisesRegex(
                    ValueError, 'reserved network slots'):
                broker.application_slot(policy, leases)

    def test_future_apps_accept_unused_slots_without_a_builtin_allowlist(self):
        source = json.loads(DEFAULT_CONFIG_RAW)
        source['apps']['future-client'] = {
            'network': True, 'executables': ['/opt/future-client/client'],
            'slots': [67, 68], 'addresses': ['10.203.1.14', '10.203.1.18']}
        policy = policy_parser.parse_configuration(json.dumps(source).encode())['apps']['future-client']
        self.assertEqual(broker.application_slot(policy, {}), 67)
        occupied = {'first': types.SimpleNamespace(slot=67)}
        self.assertEqual(broker.application_slot(policy, occupied), 68)
        occupied['second'] = types.SimpleNamespace(slot=68)
        with self.assertRaisesRegex(ValueError, 'reserved network slots'):
            broker.application_slot(policy, occupied)

    def test_route_pinning_and_peer_forwarding_require_singleton_slots(self):
        for settings in ({'pin_route': True}, {'peer_port': 4242}):
            source = json.loads(DEFAULT_CONFIG_RAW)
            source['apps']['bitwarden'].update(settings)
            with self.subTest(settings=settings), self.assertRaisesRegex(ValueError, 'reserved application network slots'):
                policy_parser.parse_configuration(json.dumps(source).encode())

    def test_reconnection_uses_its_own_exact_reserved_slot(self):
        policy = DEFAULT_POLICIES['chromium']
        self.assertEqual(broker.application_slot(policy, {}, policy['addresses'][1]), policy['slots'][1])
        occupied = {'other-instance': types.SimpleNamespace(slot=policy['slots'][1])}
        with self.assertRaisesRegex(ValueError, 'slot is in use'):
            broker.application_slot(policy, occupied, policy['addresses'][1])
        for address in (DEFAULT_POLICIES['qbittorrent']['addresses'][0], [], '10.203.0.999'):
            with self.subTest(address=address), self.assertRaisesRegex(ValueError, 'not reserved'):
                broker.application_slot(policy, {}, address)

    def test_version_two_rejects_missing_unsafe_and_colliding_identities(self):
        source = json.loads(DEFAULT_CONFIG_RAW)
        for field, value in (('ipv4_cidr', '192.0.2.0/24'), ('ipv4_cidr', '10.203.0.1/24'),
                             ('max_leases', True), ('max_leases', 44), ('max_leases', 129),
                             ('host_interface_prefix', 'veth;exec'), ('namespace_interface', 'lo'),
                             ('dns_address', '10.203.0.2'), ('dns_host_address', '0.0.0.0')):
            conf = json.loads(DEFAULT_CONFIG_RAW)
            conf['network'][field] = value
            with self.subTest(field=field, value=value), self.assertRaises(ValueError):
                policy_parser.parse_configuration(json.dumps(conf).encode())
        for slots in ([], [True], [64], [0, 0], [4]):
            conf = json.loads(DEFAULT_CONFIG_RAW)
            conf['apps']['bitwarden']['slots'] = slots
            with self.subTest(slots=slots), self.assertRaises(ValueError):
                policy_parser.parse_configuration(json.dumps(conf).encode())
        del source['network']
        with self.assertRaises(ValueError):
            policy_parser.parse_configuration(json.dumps(source).encode())
        for version in (1, 3):
            source = json.loads(DEFAULT_CONFIG_RAW)
            source['version'] = version
            with self.subTest(version=version), self.assertRaises(ValueError):
                policy_parser.parse_configuration(json.dumps(source).encode())
        source = json.loads(DEFAULT_CONFIG_RAW)
        del source['apps']['bitwarden']['slots']
        with self.assertRaises(ValueError):
            policy_parser.parse_configuration(json.dumps(source).encode())
        for addresses in (None, [], ['10.203.0.6'], ['010.203.0.2', '10.203.0.6']):
            source = json.loads(DEFAULT_CONFIG_RAW)
            source['apps']['bitwarden']['addresses'] = addresses
            with self.subTest(addresses=addresses), self.assertRaises(ValueError):
                policy_parser.parse_configuration(json.dumps(source).encode())

    def test_configured_subnet_conflict_never_selects_a_different_address_pool(self):
        with mock.patch.object(broker, 'run', return_value='[{"dst":"10.203.0.0/16"}]'):
            with self.assertRaisesRegex(ValueError, 'overlaps'):
                broker.select_pool()
        with mock.patch.object(broker, 'run', return_value='[{"dst":"default"}]'):
            self.assertEqual(str(broker.select_pool()), '10.203.0.0/23')
        with mock.patch.object(broker, 'run', return_value='[{"dst":"0.0.0.0/1","dev":"tun0"},{"dst":"128.0.0.0/1","dev":"tun0"}]'):
            self.assertEqual(str(broker.select_pool()), '10.203.0.0/23')

    def test_unknown_keys_malformed_flags_ports_paths_and_duplicates_fail_closed(self):
        bad = ({}, {"network": "true"}, {"network": True, "block_lan": 1},
               {"network": True, "pin_route": "false"}, {"network": True, "peer_port": True},
               {"network": True, "peer_port": 1023}, {"network": True, "peer_port": 65536},
               {"network": False, "peer_port": 4242}, {"network": True, "peer_port": 4242, "pin_route": False},
               {"network": True, "shell": "malicious"}, {"network": True, "executables": ["/tmp/app"]},
               {"network": True, "executables": ["/opt/../tmp/app"]},
               {"network": True, "executables": ["/usr/bin/app", "/usr/bin/app"]})
        for row in bad:
            with self.subTest(row=row), self.assertRaises(ValueError):
                self.parse({"client": row})
        with self.assertRaises(ValueError):
            self.parse({"../client": {"network": True}})
        with self.assertRaisesRegex(ValueError, "duplicate"):
            policy_parser.parse_configuration(b'{"version":2,"desktop_user":"desktop","apps":{"client":{"network":true,"network":false}}}')
        with self.assertRaises(ValueError):
            policy_parser.parse_configuration(b"x" * (policy_parser.MAX_CONFIG_BYTES + 1))

    def test_real_file_reload_and_unsafe_symlink_mode_and_hardlink_guards(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            def write(apps):
                path.write_bytes(fixture_raw(apps))
                path.chmod(0o644)
            write({"future-client": {"network": True}})
            self.assertIn("future-client", policy_parser.read_configuration(str(path), owner_uid=os.getuid())["apps"])
            write({})
            self.assertEqual(policy_parser.read_configuration(str(path), owner_uid=os.getuid())["apps"], {})
            path.chmod(0o666)
            with self.assertRaises(ValueError):
                policy_parser.read_configuration(str(path), owner_uid=os.getuid())
            path.chmod(0o644)
            link = Path(directory) / "link"
            link.symlink_to(path)
            with self.assertRaises(OSError):
                policy_parser.read_configuration(str(link), owner_uid=os.getuid())
            os.link(path, Path(directory) / "hardlink")
            with self.assertRaises(ValueError):
                policy_parser.read_configuration(str(path), owner_uid=os.getuid())


class ConfigurationPublisherTests(unittest.TestCase):
    """Exercise the production POSIX map renderer, not string replacement."""

    def render(self, directory, *, account="desktop", port=None, app_veth_override=None, network_overrides=None):
        script = r'''
set -eu
. "$1/scripts/common/modules/files-logging.sh"
. "$1/scripts/late/target-assets.sh"
. "$1/scripts/late/security.sh"
. "$1/scripts/common/modules/app-veth-identity.sh"
installer_fatal() { printf '%s\n' "$*" >&2; exit 1; }
TMP_ENV_DIR=$2
cp "$1/hooks/target/etc/app-veth.json.tmpl" "$2/config.json"
apply_placeholder_map_to_target "$2/config.json" app_veth_placeholder_map
installer_assert_no_unresolved_installer_placeholders "$2/config.json" app-veth
cp "$1/hooks/target/etc/nftables/desktop/profiles/desktop.yml.tmpl" "$2/firewall.yml"
apply_placeholder_map_to_target "$2/firewall.yml" nftables_app_veth_profile_placeholder_map
cp "$1/hooks/target/etc/NetworkManager/conf.d/70-app-veth.conf.tmpl" "$2/network-manager.conf"
apply_placeholder_map_to_target "$2/network-manager.conf" app_veth_identity_placeholder_map
cp "$1/hooks/target/etc/apparmor.d/desktop/app-veth.tmpl" "$2/apparmor.conf"
apply_placeholder_map_to_target "$2/apparmor.conf" app_veth_identity_placeholder_map
'''
        environment = {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin", "LC_ALL": "C",
                       "ACCOUNT_USERNAME": account, **network_identity_environment()}
        environment.update(network_overrides or {})
        if port is not None:
            environment["LABWC_QBITTORRENT_PORT"] = port
        if app_veth_override is not None:
            environment["APP_VETH_OVERRIDE"] = app_veth_override
        shells = [["/bin/sh"]]
        if shutil.which("busybox"):
            shells.append([shutil.which("busybox"), "sh"])
        for shell in shells:
            with self.subTest(shell=shell):
                yield subprocess.run([*shell, "-c", script, "fixture", str(SEED), str(directory)],
                                     env=environment, capture_output=True, text=True, timeout=10)

    def test_default_and_explicit_ports_render_valid_broker_configuration(self):
        for port in (None, "1024", "50309", "65535"):
            with self.subTest(port=port), tempfile.TemporaryDirectory() as directory:
                for result in self.render(directory, port=port):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    path = Path(directory) / "config.json"
                    data = json.loads(path.read_text(encoding="utf-8"))
                    self.assertEqual(data["desktop_user"], "desktop")
                    self.assertEqual(data["version"], 2)
                    self.assertEqual(data["apps"]["qbittorrent"]["peer_port"], int(port or "50309"))
                    self.assertNotIn("keepassxc", data["apps"])
                    import yaml
                    host_policy = yaml.safe_load((Path(directory)/'firewall.yml').read_text())['app_veth']
                    self.assertEqual(host_policy['interfaces'], [f'veth{slot}-app' for slot in range(data['network']['max_leases'])])
                    self.assertEqual(host_policy['dns_host_address'], data['network']['dns_host_address'])
                    self.assertEqual(host_policy['dns_host_port'], data['network']['dns_host_port'])
                    for name in ('config.json', 'firewall.yml', 'network-manager.conf', 'apparmor.conf'):
                        self.assertNotIn('__INSTALLER_', (Path(directory)/name).read_text())
                    # Target-root ownership is modeled here; the parser itself
                    # and the rendered bytes are production code.
                    metadata = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_nlink=1)
                    with mock.patch.object(broker, "CONFIG", str(path)), \
                            mock.patch.object(broker.os, "fstat", return_value=metadata), \
                            mock.patch.object(broker.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_uid=1000)):
                        self.assertEqual(broker.configuration(), (1000, policy_parser.parse_configuration(path.read_bytes())["apps"]))

    def test_invalid_network_policy_fails_during_rendering(self):
        for account, port in (("root", "50309"), ("desktop", "1023"), ("desktop", "65536"),
                              ("desktop", "050309"), ("desktop", "50309\nmalformed"),
                              ("desktop", "50309,50309"), ("desktop", "50309,65536"),
                              ("desktop", "50309,50409,50410")):
            with self.subTest(account=account, port=port), tempfile.TemporaryDirectory() as directory:
                for result in self.render(directory, account=account, port=port):
                    self.assertNotEqual(result.returncode, 0)

    def test_each_profile_pair_renders_the_typed_qbittorrent_policy(self):
        for port in ("50308,50408", "50309,50408", "50309,50409", "50309,50410"):
            with self.subTest(port=port), tempfile.TemporaryDirectory() as directory:
                for result in self.render(directory, port=port):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    data = (Path(directory) / "config.json").read_bytes()
                    row = policy_parser.parse_configuration(data)["apps"]["qbittorrent"]
                    self.assertEqual(row["peer_port"], dict(zip(("ethernet", "wifi"), map(int, port.split(',')))))
                    self.assertEqual(row["slots"], (48,))

    def test_app_veth_override_renders_only_selected_two_slot_apps(self):
        with tempfile.TemporaryDirectory() as directory:
            for result in self.render(directory, app_veth_override="bitwarden,vivaldi"):
                self.assertEqual(result.returncode, 0, result.stderr)
                data = json.loads((Path(directory) / "config.json").read_text(encoding="utf-8"))
                self.assertEqual(set(data["apps"]), {"bitwarden", "vivaldi"})
                self.assertEqual(data["apps"]["bitwarden"]["slots"], [0, 1])
                self.assertEqual(data["apps"]["vivaldi"]["slots"], [2, 3])
                self.assertEqual(data["apps"]["vivaldi"]["addresses"],
                                 ["10.203.0.10", "10.203.0.14"])
                self.assertNotIn("__INSTALLER_", (Path(directory) / "config.json").read_text(encoding="ascii"))

    def test_f2fs_host_profiles_keep_spare_slots_and_render_all_identity_consumers(self):
        for name in ('f2fs-de-hp14', 'f2fs-de-hp14-duo', 'f2fs-de-x360', 'f2fs-de-x360-duo'):
            text = (SEED / 'hosts/profiles' / (name + '.env')).read_text(encoding='utf-8')
            overrides = {key: shlex.split(value)[0] for key, value in
                         re.findall(r'^(APP_VETH_[A-Z0-9_]+)=(.*)$', text, re.M) if shlex.split(value)[0]}
            with self.subTest(profile=name), tempfile.TemporaryDirectory() as directory:
                for result in self.render(directory, network_overrides=overrides):
                    self.assertEqual(result.returncode, 0, result.stderr)
                    data = policy_parser.parse_configuration((Path(directory) / 'config.json').read_bytes())
                    self.assertEqual(set(data['apps']), set(overrides['APP_VETH_OVERRIDE'].split(',')))
                    self.assertEqual(len(data['apps']), 7)
                    self.assertTrue(all(len(policy['slots']) == 2 for policy in data['apps'].values()))
                    self.assertEqual(data['network']['max_leases'], 64)
                    self.assertEqual(sum(len(policy['slots']) for policy in data['apps'].values()), 14)
                    import yaml
                    firewall = yaml.safe_load((Path(directory) / 'firewall.yml').read_text(encoding='utf-8'))['app_veth']
                    self.assertEqual(len(firewall['interfaces']), 64)
                    for asset in ('config.json', 'firewall.yml', 'network-manager.conf', 'apparmor.conf'):
                        self.assertNotIn('__INSTALLER_', (Path(directory) / asset).read_text(encoding='utf-8'))

    def test_config_check_cli_validates_without_network_side_effects(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            path.write_text(DEFAULT_CONFIG_RAW, encoding="ascii")
            open_file = os.open
            def mapped_open(value, flags, *arguments, **options):
                return open_file(path if value == "/etc/app-veth.json" else value,
                                 flags, *arguments, **options)
            metadata = types.SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=0, st_nlink=1)
            output = io.StringIO()
            with mock.patch.object(sys, "argv", [broker.__file__, "--check-config"]), \
                    mock.patch.object(os, "open", side_effect=mapped_open), \
                    mock.patch.object(os, "fstat", return_value=metadata), \
                    mock.patch.object(broker.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_uid=1000)), \
                    mock.patch.object(broker.signal, "signal"), \
                    mock.patch.object(subprocess, "run") as commands, \
                    contextlib.redirect_stdout(output):
                runpy.run_path(broker.__file__, run_name="__main__")
            commands.assert_not_called()
            self.assertEqual(json.loads(output.getvalue())["event"], "network_configuration_validated")

    def test_configuration_rejects_a_fifo_without_waiting_for_a_writer(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "config.json"
            os.mkfifo(path, mode=0o600)
            # Exercise the real open and metadata guard in a bounded child so
            # a regression cannot hang the entire validation process.
            code = ('import runpy,sys; sys.path.insert(0,sys.argv[3]); module=runpy.run_path(sys.argv[1]); '
                    'check=module["configuration"]; check.__globals__["CONFIG"]=sys.argv[2]; check()')
            result = subprocess.run([sys.executable, "-I", "-B", "-c", code, broker.__file__, str(path), str(LIBRARY)],
                                    capture_output=True, text=True, timeout=5)
            self.assertNotEqual(result.returncode, 0)
            self.assertIn("unsafe managed network configuration", result.stderr)


class AuthorizationTests(unittest.TestCase):
    def setUp(self):
        configured = fixture_configuration({"qbittorrent": {"network": True, "peer_port": 50309}})
        self.patch = mock.patch.object(client, "_configuration", return_value=configured)
        self.patch.start(); self.addCleanup(self.patch.stop)

    def test_omitted_and_disabled_apps_are_rejected_and_new_configured_apps_are_accepted(self):
        policies = fixture_configuration({"new-client": {"network": True}, "keepassxc": {"network": False}})["apps"]
        for app in ("codex", "keepassxc"):
            with self.subTest(app=app), self.assertRaises(ValueError):
                self.request({"app": app}, policies=policies)
        _pid, _uid, app, descriptor, _address = self.request({"app": "new-client"}, policies=policies)
        os.close(descriptor)
        self.assertEqual(app, "new-client")

    def test_client_preserves_broker_error_and_distinguishes_early_disconnect(self):
        for response, expected in ((b"", "closed the request"),
                (json.dumps({"ready": False, "error": "Nexthop has invalid gateway.",
                             "correlation_id": "a" * 32}).encode(), "Nexthop has invalid gateway")):
            channel = mock.Mock()
            channel.getsockopt.return_value = struct.pack("3i", 12, 0, 0)
            channel.recvmsg.return_value = (response, [], 0, None)
            with self.subTest(response=response), mock.patch.object(client, "control_socket_owner", return_value=0), \
                    mock.patch.object(client.socket, "socket", return_value=channel), self.assertRaisesRegex(ValueError, expected):
                client.Lease(3, "codex")
            channel.close.assert_called_once()

    def test_host_namespace_is_rejected_without_admin_commands(self):
        fd = os.open("/proc/self/ns/net", os.O_RDONLY)
        try:
            with self.assertRaisesRegex(ValueError, "host namespace"), mock.patch.object(broker, "run") as commands:
                broker.namespace_owner(fd, os.getuid())
            commands.assert_not_called()
        finally:
            os.close(fd)

    def test_non_namespace_fd_is_rejected(self):
        with open("/dev/null", "rb") as stream, self.assertRaises(OSError):
            broker.namespace_owner(stream.fileno(), os.getuid())

    def request(self, request, *, count=1, uid=None, authorize=True, policies=DEFAULT_POLICIES):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        descriptor = os.open("/dev/null", os.O_RDONLY)
        try:
            raw = json.dumps(request).encode("ascii")
            left.sendmsg([raw], [(socket.SOL_SOCKET, socket.SCM_RIGHTS,
                                  array.array("i", [descriptor] * count))])
            with mock.patch.object(broker.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_uid=123)), \
                    mock.patch.object(broker, "namespace_owner") as ownership:
                if not authorize:
                    ownership.side_effect = ValueError("foreign namespace")
                return broker.receive(right, os.getuid() if uid is None else uid, policies)
        finally:
            left.close(); right.close(); os.close(descriptor)

    def test_real_fd_transfer_is_cloexec_and_ownership_checked(self):
        _pid, uid, app, fd, _address = self.request({"app": "codex"})
        try:
            self.assertEqual((uid, app), (os.getuid(), "codex"))
            self.assertFalse(os.get_inheritable(fd))
        finally:
            os.close(fd)

    def test_reconnect_address_is_validated_before_namespace_transfer(self):
        address = DEFAULT_POLICIES['codex']['addresses'][1]
        _pid, _uid, _app, fd, requested = self.request({'app': 'codex', 'address': address})
        try:
            self.assertEqual(requested, address)
            self.assertFalse(os.get_inheritable(fd))
        finally:
            os.close(fd)
        for invalid in (None, [], DEFAULT_POLICIES['qbittorrent']['addresses'][0], '127.0.0.1'):
            with self.subTest(address=invalid), self.assertRaisesRegex(ValueError, 'not reserved'):
                self.request({'app': 'codex', 'address': invalid})

    def test_untrusted_app_or_extra_request_fields_fail_closed(self):
        before = len(list(Path("/proc/self/fd").iterdir()))
        for request in ({"app": []}, {"app": "unknown"}, {"app": "codex", "port": 22}, [], {"app": True}):
            with self.subTest(request=request), self.assertRaises(ValueError):
                self.request(request)
        self.assertEqual(len(list(Path("/proc/self/fd").iterdir())), before)

    def test_multiple_fds_and_wrong_uid_are_rejected_without_leaks(self):
        before = len(list(Path("/proc/self/fd").iterdir()))
        with self.assertRaises(ValueError):
            self.request({"app": "codex"}, count=2)
        with self.assertRaises(ValueError):
            self.request({"app": "codex"}, uid=os.getuid()+1)
        with self.assertRaises(ValueError):
            self.request({"app": "codex"}, authorize=False)
        self.assertEqual(len(list(Path("/proc/self/fd").iterdir())), before)

    def test_truncated_ancillary_is_distinct_and_closes_delivered_fds(self):
        for flag, diagnostic in ((socket.MSG_CTRUNC, "file_receive"),
                                 (socket.MSG_TRUNC, "oversized network lease request")):
            descriptor = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
            channel = mock.Mock()
            channel.getsockopt.return_value = struct.pack("3i", 1234, 1000, 1000)
            channel.recvmsg.return_value = (
                b'{"app":"codex"}',
                [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [descriptor]).tobytes())],
                flag, None)
            try:
                with self.subTest(flag=flag), mock.patch.object(
                        broker.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_uid=999)), \
                        mock.patch.object(broker, "namespace_owner") as owner, \
                        self.assertRaisesRegex(ValueError, diagnostic):
                    broker.receive(channel, 1000, DEFAULT_POLICIES)
                owner.assert_not_called()
                with self.assertRaises(OSError):
                    os.fstat(descriptor)
            finally:
                supervisor.close_file_descriptor(descriptor)

    def test_invalid_ancillary_shape_closes_all_delivered_fds(self):
        for extra in ("partial", "unexpected", "second-record"):
            descriptor = os.open("/dev/null", os.O_RDONLY | os.O_CLOEXEC)
            descriptors = [descriptor]
            data = array.array("i", descriptors).tobytes()
            ancillary = [(socket.SOL_SOCKET, socket.SCM_RIGHTS, data)]
            if extra == "partial":
                ancillary[0] = (socket.SOL_SOCKET, socket.SCM_RIGHTS, data + b"x")
            elif extra == "unexpected":
                ancillary.append((socket.SOL_SOCKET, socket.SCM_CREDENTIALS, b""))
            else:
                second = os.dup(descriptor)
                descriptors.append(second)
                ancillary.append((socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array("i", [second]).tobytes()))
            channel = mock.Mock()
            channel.getsockopt.return_value = struct.pack("3i", 1234, 1000, 1000)
            channel.recvmsg.return_value = (b'{"app":"codex"}', ancillary, 0, None)
            try:
                with self.subTest(extra=extra), mock.patch.object(
                        broker.pwd, "getpwnam", return_value=types.SimpleNamespace(pw_uid=999)), \
                        mock.patch.object(broker, "namespace_owner") as owner, \
                        self.assertRaisesRegex(ValueError, "exactly one bounded"):
                    broker.receive(channel, 1000, DEFAULT_POLICIES)
                owner.assert_not_called()
                for fd in descriptors:
                    with self.assertRaises(OSError):
                        os.fstat(fd)
            finally:
                for fd in descriptors:
                    supervisor.close_file_descriptor(fd)

    def test_namespace_identity_includes_device_and_inode(self):
        with mock.patch.object(broker.os, "fstat", return_value=types.SimpleNamespace(st_dev=7, st_ino=42)):
            self.assertEqual(broker.namespace_identity(10), (7, 42))

    def test_desktop_cannot_request_podman_identity(self):
        with self.assertRaises(ValueError):
            self.request({"app": "podman"})

    def test_client_rejects_non_root_server(self):
        channel = mock.Mock()
        channel.getsockopt.return_value = struct.pack("3i", 12, 1000, 1000)
        with mock.patch.object(client, "control_socket_owner", return_value=0), \
                mock.patch.object(client.socket, "socket", return_value=channel), self.assertRaises(ValueError):
            client.Lease(3, "codex")
        channel.sendmsg.assert_not_called()
        channel.close.assert_called_once()

    def test_client_handshake_uses_one_deadline_and_keeps_successful_channel(self):
        channel = mock.Mock()
        channel.getsockopt.return_value = struct.pack("3i", 12, 0, 0)
        channel.recvmsg.return_value = (json.dumps({"ready": True, "address": "10.203.0.2",
            "gateway": "10.203.0.1", "interface": "eth0", "peer_port": 50309}).encode(), [], 0, None)
        with mock.patch.object(client, "control_socket_owner", return_value=0), \
                mock.patch.object(client.socket, "socket", return_value=channel), \
                mock.patch.object(client.time, "monotonic", side_effect=(100, 100, 104, 111, 114)):
            lease = client.Lease(3, "qbittorrent")
        self.addCleanup(lease.close)
        self.assertEqual(channel.settimeout.call_args_list, [mock.call(15), mock.call(11), mock.call(4)])
        channel.setblocking.assert_called_once_with(False)
        channel.close.assert_not_called()
        self.assertEqual(lease.peer_port, 50309)

    def test_client_deadline_expiry_closes_channel_before_later_operations(self):
        cases = (
            ((100, 115), 0, 0, 0),
            ((100, 100, 115), 1, 0, 0),
            ((100, 100, 105, 115), 1, 1, 0),
            ((100, 100, 105, 110, 115), 1, 1, 1),
        )
        for clock_values, connections, requests, replies in cases:
            channel = mock.Mock()
            channel.getsockopt.return_value = struct.pack("3i", 12, 0, 0)
            channel.recvmsg.return_value = (json.dumps({"ready": True, "address": "10.203.0.2",
                "gateway": "10.203.0.1", "interface": "eth0", "peer_port": 50309}).encode(), [], 0, None)
            with self.subTest(clock=clock_values), \
                    mock.patch.object(client, "control_socket_owner", return_value=0), \
                    mock.patch.object(client.socket, "socket", return_value=channel), \
                    mock.patch.object(client.time, "monotonic", side_effect=clock_values), \
                    self.assertRaisesRegex(TimeoutError, "network lease handshake timed out"):
                client.Lease(3, "qbittorrent")
            self.assertEqual(channel.connect.call_count, connections)
            self.assertEqual(channel.sendmsg.call_count, requests)
            self.assertEqual(channel.recvmsg.call_count, replies)
            channel.setblocking.assert_not_called()
            channel.close.assert_called_once()

    def test_client_rejects_invalid_readiness_and_closes_socket(self):
        for response, flags in ((b'{"ready":false}', 0), (b'[]', 0), (b'{}', socket.MSG_TRUNC),
                                (b'{"ready":true,"address":"::1","gateway":"1.2.3.4","interface":"eth0"}', 0)):
            channel = mock.Mock()
            channel.getsockopt.return_value = struct.pack("3i", 12, 0, 0)
            channel.recvmsg.return_value = (response, [], flags, None)
            with self.subTest(response=response), mock.patch.object(client, "control_socket_owner", return_value=0), \
                    mock.patch.object(client.socket, "socket", return_value=channel), self.assertRaises(ValueError):
                client.Lease(3, "codex")
            channel.close.assert_called_once()

    def test_client_rejects_missing_and_non_text_network_readiness_fields(self):
        ready = {"ready": True, "address": "10.203.0.2", "gateway": "10.203.0.1", "interface": "eth0"}
        for field in ('address', 'gateway', 'interface'):
            for value in (None, True, 1, [], {}):
                response = dict(ready, **{field: value})
                if value is None:
                    del response[field]
                channel = mock.Mock()
                channel.getsockopt.return_value = struct.pack('3i', 12, 0, 0)
                channel.recvmsg.return_value = (json.dumps(response).encode(), [], 0, None)
                with self.subTest(field=field, value=value), \
                        mock.patch.object(client, 'control_socket_owner', return_value=0), \
                        mock.patch.object(client.socket, 'socket', return_value=channel), self.assertRaises(ValueError):
                    client.Lease(3, 'codex')
                channel.close.assert_called_once()

    def test_peer_forwarding_port_requires_a_canonical_ready_integer(self):
        for port in (None, True, "50309", 1023, 65536, 50309):
            channel = mock.Mock()
            channel.getsockopt.return_value = struct.pack("3i", 12, 0, 0)
            channel.recvmsg.return_value = (json.dumps({"ready": True, "address": "10.203.0.2",
                "gateway": "10.203.0.1", "interface": "eth0", "peer_port": port}).encode(), [], 0, None)
            with self.subTest(port=port), mock.patch.object(client, "control_socket_owner", return_value=0), \
                    mock.patch.object(client.socket, "socket", return_value=channel):
                if type(port) is int and port == 50309:
                    lease = client.Lease(3, "qbittorrent")
                    self.assertEqual(lease.peer_port, port)
                    lease.close()
                else:
                    with self.assertRaises(ValueError):
                        client.Lease(3, "qbittorrent")
            channel.close.assert_called_once()

    def test_client_authenticates_root_translated_by_podman_user_namespace(self):
        for root_uid in (0, 65534):
            with self.subTest(root_uid=root_uid):
                metadata = [types.SimpleNamespace(st_mode=kind | mode, st_uid=root_uid, st_gid=root_uid)
                            for kind, mode in ((stat.S_IFDIR, 0o755), (stat.S_IFDIR, 0o755), (stat.S_IFSOCK, 0o666))]
                channel = mock.Mock()
                channel.getsockopt.return_value = struct.pack("3i", 12, root_uid, root_uid)
                channel.recvmsg.return_value = (b'{"ready":true,"address":"10.203.0.2","gateway":"10.203.0.1","interface":"tap0"}', [], 0, None)
                with mock.patch.object(client, "_configuration", return_value=fixture_configuration({"podman": {"network": True}})), \
                        mock.patch.object(client, "system_owner", return_value=(root_uid, root_uid)), \
                        mock.patch.object(client.Path, "lstat", side_effect=metadata), \
                        mock.patch.object(client.socket, "socket", return_value=channel):
                    lease = client.Lease(3, "podman")
                    lease.close()
                channel.sendmsg.assert_called_once()

    def test_client_rejects_mutable_or_symlink_control_endpoints_before_fd_transfer(self):
        for kind, mode, owner in ((stat.S_IFLNK, 0o755, 0), (stat.S_IFDIR, 0o777, 0), (stat.S_IFDIR, 0o755, 1000)):
            metadata = types.SimpleNamespace(st_mode=kind | mode, st_uid=owner, st_gid=owner)
            channel = mock.Mock()
            with self.subTest(kind=kind, mode=mode, owner=owner), \
                    mock.patch.object(client, "system_owner", return_value=(0, 0)), \
                    mock.patch.object(client.Path, "lstat", return_value=metadata), \
                    mock.patch.object(client.socket, "socket", return_value=channel), self.assertRaises(ValueError):
                client.Lease(3, "podman")
            channel.sendmsg.assert_not_called()


class LeaseRecoveryTests(unittest.TestCase):
    def test_native_lease_handoff_adopts_only_one_noninheritable_socket(self):
        for fault in ('valid', 'extra-right', 'bad-json', 'bad-port', 'wrong-address', 'not-socket'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as name:
                sender, receiver = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                broker, candidate = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                with sender, receiver, broker, candidate, (Path(name) / 'fixture').open('wb+') as plain:
                    receiver.settimeout(2)
                    broker.settimeout(2)
                    identity = {'address': '10.203.0.2', 'gateway': '10.203.0.1',
                                'interface': 'eth0', 'peer_port': 50309, 'ports': [50309, 50409]}
                    if fault == 'bad-port':
                        identity['peer_port'] = True
                    packet = b'bad json' if fault == 'bad-json' else json.dumps(identity).encode()
                    descriptors = [plain.fileno() if fault == 'not-socket' else candidate.fileno()]
                    if fault == 'extra-right':
                        descriptors.append(candidate.fileno())
                    sender.sendmsg([packet], [(socket.SOL_SOCKET, socket.SCM_RIGHTS, array.array('i', descriptors))])
                    candidate.close()
                    if fault == 'valid':
                        adopted, values = client._receive_native_lease(receiver, '10.203.0.2')
                        with adopted:
                            self.assertEqual(values[-1], {'ethernet': 50309, 'wifi': 50409})
                            self.assertFalse(os.get_inheritable(adopted.fileno()))
                            self.assertFalse(adopted.getblocking())
                            broker.send(b'{"peer_port":50409}')
                            self.assertEqual(adopted.recv(4096), b'{"peer_port":50409}')
                    else:
                        with self.assertRaises((ValueError, OSError)):
                            client._receive_native_lease(receiver, '10.203.0.3' if fault == 'wrong-address' else None)
                    self.assertEqual(broker.recv(1), b'')

    def test_native_lease_reconnect_keeps_retained_identity_and_uses_same_constructor(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        replacement, peer = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        with right, peer, replacement, tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'namespace.fixture'
            path.write_bytes(b'namespace')
            namespace = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            lease = object.__new__(client.NativeLease)
            lease.namespace_fd, lease.app, lease.socket, lease.retry_at = namespace, 'qbittorrent', left, None
            lease._attempt = None
            lease.address, lease.gateway, lease.interface = '10.203.0.2', '10.203.0.1', 'eth0'
            lease.peer_port_policy = {'ethernet': 50309, 'wifi': 50409}
            lease.peer_port = 50309
            right.close()
            attempt = mock.Mock()
            attempt.readers.return_value = [17, 18]
            attempt.remaining.return_value = 11
            attempt.progress.side_effect = [None, (socket.socket(fileno=os.dup(replacement.fileno())),
                (lease.address, lease.gateway, lease.interface, 50409, lease.peer_port_policy))]
            try:
                with mock.patch.object(client, '_NativeLeaseAttempt', return_value=attempt) as init, \
                        mock.patch.object(client.Lease, '__init__', side_effect=AssertionError('legacy fallback')):
                    lease.maintain()
                    init.assert_called_once_with(namespace, 'qbittorrent', '10.203.0.2')
                    attempt.progress.assert_not_called()
                    self.assertIsNone(lease.socket)
                    self.assertEqual(client.lease_poll_readers(lease), [17, 18])
                    self.assertEqual(lease.retry_timeout(), 11)
                    lease.maintain()
                    self.assertIsNone(lease.socket)
                    lease.maintain()
                    attempt.close.assert_called_once()
                self.assertEqual(lease.peer_port, 50409)
                self.assertIsNone(lease.retry_at)
                self.assertEqual(lease.namespace_fd, namespace)
                self.assertEqual(client.lease_poll_readers(lease), [lease.socket])
            finally:
                lease.close()

    def test_native_recovery_does_not_retry_an_unreaped_worker(self):
        lease = object.__new__(client.NativeLease)
        lease.socket, lease.namespace_fd, lease.retry_at, lease._attempt = None, 21, 0, None
        lease.app, lease.address = 'fixture-browser', '10.203.0.2'
        with mock.patch.object(client, '_NativeLeaseAttempt',
                side_effect=client._NativeLeaseCleanupError('unreaped')) as acquire:
            with self.assertRaises(client._NativeLeaseCleanupError):
                lease.maintain()
            acquire.assert_called_once()
        self.assertIsNone(lease._attempt)
        self.assertEqual(lease.retry_at, 0)

    def test_native_recovery_cancellation_closes_worker_before_namespace(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'namespace.fixture'
            path.write_bytes(b'namespace')
            descriptor = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            lease = object.__new__(client.NativeLease)
            lease.namespace_fd, lease.socket = descriptor, None
            attempt = mock.Mock()
            attempt.close.side_effect = lambda: os.fstat(descriptor)
            lease._attempt = attempt
            lease.close()
            attempt.close.assert_called_once()
            self.assertIsNone(lease._attempt)
            with self.assertRaises(OSError):
                os.fstat(descriptor)

    def make_lease(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        left.setblocking(False)
        lease = object.__new__(client.Lease)
        lease.socket = left
        lease.namespace_fd = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
        lease.app = 'qbittorrent'
        lease.address = DEFAULT_POLICIES[lease.app]['addresses'][0]
        lease.gateway = str(ipaddress.IPv4Address(lease.address) - 1)
        lease.interface = DEFAULT_CONFIGURATION['network']['namespace_interface']
        lease.peer_port = DEFAULT_POLICIES[lease.app]['peer_port']
        lease.peer_port_policy = lease.peer_port
        lease.retry_at = None
        self.addCleanup(lease.close)
        self.addCleanup(right.close)
        return lease, right

    def channel(self, lease, *, uid=0):
        channel = mock.Mock()
        channel.getsockopt.return_value = struct.pack('3i', 12, uid, uid)
        response = {'ready': True, 'address': lease.address, 'gateway': lease.gateway,
                    'interface': lease.interface, 'peer_port': lease.peer_port}
        channel.recvmsg.return_value = (json.dumps(response).encode(), [], 0, None)
        return channel

    def test_live_lease_has_no_periodic_retry_or_reconnection(self):
        lease, _peer = self.make_lease()
        with mock.patch.object(client, 'control_socket_owner') as ownership, \
                mock.patch.object(client.time, 'monotonic') as clock:
            lease.maintain()
            self.assertIsNone(lease.retry_timeout())
        ownership.assert_not_called()
        clock.assert_not_called()

    def test_typed_peer_port_notification_updates_the_live_lease_without_reconnecting(self):
        lease, peer = self.make_lease()
        lease.peer_port_policy = {"ethernet": 50309, "wifi": 50409}
        peer.send(b'{"peer_port":50409}')
        with mock.patch.object(client, 'control_socket_owner') as ownership:
            lease.maintain()
        self.assertEqual(lease.peer_port, 50409)
        self.assertIsNone(lease.retry_at)
        ownership.assert_not_called()

    def test_broker_packet_rejects_duplicate_fields_nonfinite_numbers_and_non_utf8(self):
        for packet in (b'{"ready":false,"ready":true}', b'{"ready":true,"extra":NaN}',
                       '{"ready":true}'.encode('utf-16'), b'{"ready":"\xff"}',
                       b'[' * 2000 + b']' * 2000):
            with self.subTest(packet=packet[:60]), self.assertRaises(ValueError):
                client._decode_broker_packet(packet)
        self.assertEqual(client._decode_broker_packet(b'{"ready":true}'), {"ready": True})

    def test_peer_port_notifications_reject_unknown_and_malformed_frames(self):
        for data in (b'{"peer_port":50410}', b'{"peer_port":true}', b'{"peer_port":"50409"}',
                     b'{"peer_port":50409,"extra":1}', b'{"peer_port":50309,"peer_port":50409}',
                     b'bad', b'x' * 4097):
            with self.subTest(data=data[:60]):
                lease, peer = self.make_lease()
                lease.peer_port_policy = {"ethernet": 50309, "wifi": 50409}
                peer.send(data)
                with self.assertRaises(ValueError):
                    lease.maintain()
                self.assertEqual(lease.peer_port, 50309)

    def test_reconnect_accepts_another_selected_port_from_the_same_typed_policy(self):
        lease, peer = self.make_lease()
        ports = {"ethernet": 50309, "wifi": 50409}
        lease.peer_port_policy = ports
        configuration = json.loads(DEFAULT_CONFIG_RAW)
        configuration['apps']['qbittorrent']['peer_port'] = ports
        configuration = policy_parser.parse_configuration(json.dumps(configuration).encode())
        channel = self.channel(lease)
        response = {'ready': True, 'address': lease.address, 'gateway': lease.gateway,
                    'interface': lease.interface, 'peer_port': 50409}
        channel.recvmsg.return_value = (json.dumps(response).encode(), [], 0, None)
        peer.close()
        with mock.patch.object(client, '_configuration', return_value=configuration), \
                mock.patch.object(client, 'control_socket_owner', return_value=0), \
                mock.patch.object(client.socket, 'socket', return_value=channel), \
                mock.patch.object(client, 'emit'):
            lease.maintain()
        self.assertIs(lease.socket, channel)
        self.assertEqual(lease.peer_port, 50409)
        self.assertEqual(lease.peer_port_policy, ports)

    def test_broker_restart_authenticates_and_requests_the_same_namespace_and_address(self):
        lease, peer = self.make_lease()
        peer.close()
        namespace = lease.namespace_fd
        channel = self.channel(lease)
        with mock.patch.object(client, '_configuration', return_value=DEFAULT_CONFIGURATION), \
                mock.patch.object(client, 'control_socket_owner', return_value=0), \
                mock.patch.object(client.socket, 'socket', return_value=channel), \
                mock.patch.object(client, 'emit'):
            lease.maintain()
        self.assertIs(lease.socket, channel)
        self.assertIsNone(lease.retry_at)
        packet, ancillary = channel.sendmsg.call_args.args
        self.assertEqual(json.loads(packet[0]), {'app': 'qbittorrent', 'address': lease.address})
        self.assertEqual(list(ancillary[0][2]), [namespace])
        self.assertFalse(os.get_inheritable(namespace))
        lease.close()
        channel.close.assert_called_once()
        with self.assertRaises(OSError):
            os.fstat(namespace)

    def test_untrusted_broker_leaves_gui_offline_and_retries_only_after_deadline(self):
        lease, peer = self.make_lease()
        peer.close()
        channel = self.channel(lease, uid=1000)
        with mock.patch.object(client, 'control_socket_owner', return_value=0), \
                mock.patch.object(client.socket, 'socket', return_value=channel) as connect, \
                mock.patch.object(client.time, 'monotonic', return_value=100), \
                mock.patch.object(client, 'emit'):
            lease.maintain()
            lease.maintain()
            self.assertEqual(lease.retry_timeout(), 5)
        self.assertIsNone(lease.socket)
        self.assertEqual(lease.retry_at, 105)
        self.assertEqual(connect.call_count, 1)
        channel.sendmsg.assert_not_called()
        channel.close.assert_called_once()
        self.assertGreaterEqual(lease.namespace_fd, 0)

    def test_timed_out_reconnection_retains_namespace_and_schedules_retry(self):
        lease, _peer = self.make_lease()
        lease.socket.close()
        lease.socket = None
        lease.retry_at = 100
        namespace = lease.namespace_fd
        channel = self.channel(lease)
        with mock.patch.object(client, "_configuration", return_value=DEFAULT_CONFIGURATION), \
                mock.patch.object(client, "control_socket_owner", return_value=0), \
                mock.patch.object(client.socket, "socket", return_value=channel), \
                mock.patch.object(client.time, "monotonic", side_effect=(100, 100, 100, 105, 110, 115, 115)), \
                mock.patch.object(client, "emit") as events:
            lease.maintain()
        self.assertIsNone(lease.socket)
        self.assertEqual(lease.namespace_fd, namespace)
        self.assertEqual(lease.retry_at, 120)
        os.fstat(namespace)
        channel.close.assert_called_once()
        channel.setblocking.assert_not_called()
        events.assert_called_once_with("network_lease_retry", level="warning", application="qbittorrent",
                                       cause="TimeoutError", retry_seconds=5)
        with mock.patch.object(client.time, "monotonic", return_value=119), \
                mock.patch.object(client.socket, "socket") as reconnect:
            lease.maintain()
        reconnect.assert_not_called()

    def test_acquisition_failure_closes_the_retained_descriptor(self):
        source = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
        duplicate = os.dup(source)
        try:
            with mock.patch.object(client.os, 'dup', return_value=duplicate), \
                    mock.patch.object(client.Lease, '__init__', side_effect=ValueError('untrusted')):
                with self.assertRaisesRegex(ValueError, 'untrusted'):
                    client.Lease.for_namespace(source, 'qbittorrent')
            with self.assertRaises(OSError):
                os.fstat(duplicate)
            os.fstat(source)
        finally:
            os.close(source)


class CommandResultTests(unittest.TestCase):
    def test_transaction_budget_clamps_commands_and_does_not_renew_on_recovery(self):
        with mock.patch.object(broker.time, "monotonic", return_value=10):
            with broker.operation_budget(12, recovery_deadline=15):
                self.assertEqual(broker.remaining_budget(5), 2)
                with broker.operation_budget(20):
                    self.assertEqual(broker.remaining_budget(5), 2)
                with broker.recovery_budget():
                    self.assertEqual(broker.remaining_budget(10), 5)
                    with broker.recovery_budget():
                        self.assertEqual(broker.remaining_budget(10), 5)
            self.assertEqual(broker.remaining_budget(5), 5)
        with mock.patch.object(broker.time, "monotonic", return_value=12), \
                broker.operation_budget(12), mock.patch.object(broker.subprocess, "run") as run:
            with self.assertRaises(broker.TransactionExpired):
                broker.run(["/usr/sbin/ip", "link", "show"])
            run.assert_not_called()

    def test_nft_timeout_retains_uncertain_transaction_as_cleanup_error(self):
        with mock.patch.object(broker, "run", side_effect=subprocess.TimeoutExpired("nft", 1)):
            with self.assertRaises(broker.NetworkCleanupError):
                broker.nft("fixture")

    def test_snapshot_json_excludes_successful_command_stderr(self):
        def result(argv, **options):
            self.assertIsNot(options['stdout'], options['stderr'])
            self.assertEqual(options['env'], broker.ENV)
            self.assertEqual(options['stdin'], subprocess.DEVNULL)
            options['stderr'].write(b'Warning: fixture network changed.\n')
            options['stdout'].write(b'[{"ifname":"fixture0"}]\n')
            return types.SimpleNamespace(returncode=0)
        with mock.patch.object(broker.subprocess, 'run', side_effect=result):
            self.assertEqual(broker.ip_snapshot(['/usr/sbin/ip', '-j', 'link', 'show']),
                             [{'ifname': 'fixture0'}])

    def test_interrupted_snapshot_is_discarded_before_bounded_read_only_retry(self):
        command = ['/usr/sbin/ip', '-j', '-4', 'route', 'show', 'scope', 'link']
        attempts = []
        def result(argv, **options):
            attempts.append(argv)
            options['stdout'].write(b'[{"dst":"192.0.2.0/24"}]' if len(attempts) == 1 else b'[]')
            if len(attempts) == 1:
                options['stderr'].write(b'Dump was interrupted and may be inconsistent.\n')
            return types.SimpleNamespace(returncode=0)
        with mock.patch.object(broker.subprocess, 'run', side_effect=result) as commands, \
                mock.patch.object(broker.time, 'monotonic', side_effect=[100, 100, 103]):
            self.assertEqual(broker.ip_snapshot(command), [])
        self.assertEqual(attempts, [command, command])
        self.assertEqual([call.kwargs['timeout'] for call in commands.call_args_list], [5, 2])

    def test_interruptions_stop_at_attempt_or_total_deadline_limit(self):
        command = ['/usr/sbin/ip', '-j', 'link', 'show']
        for ticks, expected in (([100, 100, 101, 102], 3), ([100, 100, 105], 1)):
            with self.subTest(ticks=ticks), \
                    mock.patch.object(broker, 'run', side_effect=broker.SnapshotInterrupted('fixture')) as run, \
                    mock.patch.object(broker.time, 'monotonic', side_effect=ticks):
                with self.assertRaises(RuntimeError):
                    broker.ip_snapshot(command)
                self.assertEqual(run.call_count, expected)

    def test_malformed_or_wrong_shape_snapshot_is_not_retried_or_logged(self):
        for data in ('', 'fixture-private-payload', '{}', '[null]', '[1]'):
            with self.subTest(data=data), mock.patch.object(broker, 'run', return_value=data) as run:
                with self.assertRaises(ValueError) as failure:
                    broker.ip_snapshot(['/usr/sbin/ip', '-j', 'link', 'show'])
                self.assertNotIn('fixture-private-payload', str(failure.exception))
                run.assert_called_once()

    def test_command_errors_and_oversized_snapshots_fail_without_retry(self):
        for status, stdout, stderr in ((2, b'[]', b'fixture-sensitive-error'),
                                        (0, b'x' * (broker.MAX_COMMAND_OUTPUT_BYTES + 1), b''),
                                        (0, b'[]', b'x' * broker.MAX_COMMAND_OUTPUT_BYTES)):
            def result(argv, **options):
                options['stdout'].write(stdout)
                options['stderr'].write(stderr)
                return types.SimpleNamespace(returncode=status)
            with self.subTest(status=status, stdout_bytes=len(stdout), stderr_bytes=len(stderr)), \
                    mock.patch.object(broker.subprocess, 'run', side_effect=result) as run:
                with self.assertRaises(RuntimeError) as failure:
                    broker.ip_snapshot(['/usr/sbin/ip', '-j', 'link', 'show'])
                self.assertNotIn('fixture-sensitive-error', str(failure.exception))
                run.assert_called_once()

    def test_definitive_link_add_rejection_is_distinct_from_unknown_failure(self):
        command = ['/usr/sbin/ip', 'link', 'add', 'name', 'veth3-app', 'type', 'veth', 'peer', 'name', 'veth3-peer']
        for status, diagnostic, rejected in (
            (2, b'RTNETLINK answers: File exists\n', True),
            (2, b'RTNETLINK answers: Operation not permitted\n', True),
            (2, b'fixture-sensitive-error', False),
            (-9, b'RTNETLINK answers: File exists\n', False),
        ):
            def result(argv, **options):
                options['stderr'].write(diagnostic)
                return types.SimpleNamespace(returncode=status)
            with self.subTest(status=status, rejected=rejected), mock.patch.object(broker.subprocess, 'run', side_effect=result) as run:
                with self.assertRaises(RuntimeError) as failure:
                    broker.run(command)
                self.assertEqual(isinstance(failure.exception, broker.EndpointCreationRejected), rejected)
                self.assertNotIn('fixture-sensitive-error', str(failure.exception))
                run.assert_called_once()

    def test_mutation_is_never_retried_as_a_snapshot(self):
        command = ['/usr/sbin/ip', 'link', 'set', 'dev', 'fixture0', 'down']
        def result(argv, **options):
            options['stderr'].write(b'Dump was interrupted and may be inconsistent.\n')
            return types.SimpleNamespace(returncode=2)
        with mock.patch.object(broker.subprocess, 'run', side_effect=result) as run:
            with self.assertRaises(RuntimeError):
                broker.run(command)
        run.assert_called_once()

    def test_empty_conntrack_delete_is_distinguished_from_administrative_errors(self):
        command = ['/usr/sbin/conntrack', '-D', '-f', 'ipv4', '--orig-src', '10.203.0.194']
        cases = ((1, b'conntrack v1.4.9 (conntrack-tools): 0 flow entries have been deleted.\n', True),
                 (1, b'conntrack v1.4.9 (conntrack-tools): Operation failed: Permission denied\n', False),
                 (1, b'', False), (2, b'0 flow entries have been deleted.\n', False))
        for status, output, accepted in cases:
            def result(argv, **options):
                self.assertEqual(argv, command)
                self.assertEqual(options['env'], broker.ENV)
                self.assertEqual(options['timeout'], 5)
                self.assertEqual(options['stdout'], subprocess.DEVNULL)
                options['stderr'].write(output)
                return types.SimpleNamespace(returncode=status)
            with self.subTest(status=status, output=output), \
                    mock.patch.object(broker.subprocess, 'run', side_effect=result):
                if accepted:
                    self.assertEqual(broker.run(command, empty_conntrack_delete=True), output.decode())
                else:
                    with self.assertRaises(RuntimeError):
                        broker.run(command, empty_conntrack_delete=True)


class ResolverTests(unittest.TestCase):
    def setUp(self):
        patch = mock.patch.object(client, "_configuration", return_value=DEFAULT_CONFIGURATION)
        patch.start(); self.addCleanup(patch.stop)

    def test_only_resolved_search_suffixes_enter_the_private_resolver(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "stub-resolv.conf"
            path.write_text("# resolved\nnameserver 127.0.0.53\nsearch lan.example vpn.example.\noptions edns0 trust-ad\n", encoding="ascii")
            with mock.patch.object(client, "STUB_RESOLVER_PATH", str(path)):
                self.assertEqual(client.resolver_configuration(), "nameserver 10.0.2.3\noptions timeout:2 attempts:3\n" + "search lan.example vpn.example.\n")

    def test_unsafe_domain_data_and_nonregular_files_fail_boundedly(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "resolver"
            for text in ("search ../escape\n", "search ~vpn.example\n", "search lan..\n", "x" * 65537):
                path.write_text(text, encoding="ascii")
                with self.subTest(text=text[:20]), mock.patch.object(client, "STUB_RESOLVER_PATH", str(path)), self.assertRaises(ValueError):
                    client.resolver_configuration()
            path.unlink()
            os.mkfifo(path)
            with mock.patch.object(client, "STUB_RESOLVER_PATH", str(path)), self.assertRaises(ValueError):
                client.resolver_configuration()
            path.unlink()
            path.symlink_to("/dev/null")
            with mock.patch.object(client, "STUB_RESOLVER_PATH", str(path)), self.assertRaises(OSError):
                client.resolver_configuration()

    def test_resolved_empty_search_root_and_international_domains_are_valid(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / "stub"
            for text, expected in (("search .\n", "."), ("search büro.example\n", "xn--bro-hoa.example")):
                path.write_text(text, encoding="utf-8")
                with self.subTest(text=text), mock.patch.object(client, "STUB_RESOLVER_PATH", str(path)):
                    self.assertEqual(client.resolver_configuration(), "nameserver 10.0.2.3\noptions timeout:2 attempts:3\n" + "search " + expected + "\n")

    def test_missing_resolved_snapshot_keeps_broker_stub_without_public_fallback(self):
        with mock.patch.object(client.os, "open", side_effect=FileNotFoundError):
            self.assertEqual(client.resolver_configuration(), "nameserver 10.0.2.3\noptions timeout:2 attempts:3\n")


class CodexSocketBindTests(unittest.TestCase):
    def test_missing_codex_socket_tree_is_optional(self):
        with tempfile.TemporaryDirectory(prefix="codex-sockets-missing-") as directory:
            with mock.patch.object(client, "CODEX_SOCKET_ROOT", Path(directory) / "absent"):
                self.assertEqual(client.codex_socket_arguments(), [])

    def test_codex_socket_bind_arguments_include_control_mcp_and_backend_runtime(self):
        with tempfile.TemporaryDirectory(prefix="codex-sockets-") as directory:
            base = Path(directory)
            socket_root = base / "sockets"
            socket_root.mkdir(mode=0o700)
            daemon_root = base / "tmp"
            daemon_root.mkdir(mode=0o755)
            daemon_directory = daemon_root / f"codex-daemon-{os.getuid()}"
            daemon_directory.mkdir(mode=0o700)

            open_sockets = []
            try:
                for path in (socket_root / "app-server-control.sock",
                             socket_root / "codex-mcp.sock",
                             daemon_directory / "backend"):
                    channel = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
                    channel.bind(str(path))
                    path.chmod(0o600)
                    open_sockets.append(channel)
                (socket_root / "app-server-backend.sock").symlink_to(
                    daemon_directory / "backend"
                )
                with mock.patch.object(client, "CODEX_SOCKET_ROOT", socket_root), \
                        mock.patch.object(client, "CODEX_SOCKET_DAEMON_ROOT", daemon_root):
                    arguments = client.codex_socket_arguments()
                triples = list(zip(arguments, arguments[1:], arguments[2:]))
                self.assertIn(
                    ("--bind", str(socket_root / "app-server-control.sock"),
                     str(socket_root / "app-server-control.sock")), triples)
                self.assertIn(
                    ("--bind", str(socket_root / "codex-mcp.sock"),
                     str(socket_root / "codex-mcp.sock")), triples)
                self.assertIn(
                    ("--bind", str(daemon_directory), str(daemon_directory)), triples)
            finally:
                for channel in open_sockets:
                    channel.close()


class RecoveryTests(unittest.TestCase):
    def pair(self, *, alias="", flags=None):
        return [{"ifname": "veth3-app", "ifindex": 11, "link": "veth3-peer", "ifalias": alias,
                 "flags": flags or [], "linkinfo": {"info_kind": "veth"}},
                {"ifname": "veth3-peer", "ifindex": 12, "link": "veth3-app", "flags": [],
                 "linkinfo": {"info_kind": "veth"}}]

    def recover(self, links, addresses=None):
        calls = []
        def run(argv, **options):
            calls.append(argv)
            if argv == ["/usr/sbin/ip", "-j", "-d", "link", "show"]:
                return json.dumps(links)
            if "addr" in argv:
                return json.dumps([{"addr_info": addresses or []}])
            return ""
        with mock.patch.object(broker, "run", side_effect=run):
            broker.recover_endpoints()
        return [argv for argv in calls if argv[:3] == ["/usr/sbin/ip", "link", "del"]]

    def test_untagged_reserved_down_pair_is_preserved_with_foreign_state(self):
        self.assertEqual(self.recover(self.pair()), [])
        for links, addresses in ((self.pair(alias="administrator"), []),
                                 (self.pair(flags=["UP"]), []),
                                 (self.pair(), [{"local": "192.0.2.1", "prefixlen": 24}]),
                                 ([self.pair()[0]], [])):
            with self.subTest(links=links, addresses=addresses):
                self.assertEqual(self.recover(links, addresses), [])
        unrelated = self.pair()
        unrelated[0]["link"] = "veth4-peer"
        self.assertEqual(self.recover(unrelated), [])

    def test_only_tagged_reserved_veth_names_can_recover_an_active_lease(self):
        row = {"ifname": "veth3-app", "ifindex": 11, "ifalias": "app-veth:" + "a" * 32,
               "flags": ["UP"], "linkinfo": {"info_kind": "veth"}}
        self.assertEqual(self.recover([row]), [["/usr/sbin/ip", "link", "del", "dev", "veth3-app"]])
        for changes in ({"ifname": "veth128-app"}, {"ifname": "eth0"}, {"ifname": "veth3-vivaldi"},
                        {"ifalias": "app-veth:not-a-tag"}, {"linkinfo": {"info_kind": "bridge"}},
                        {"ifalias": ""}):
            with self.subTest(changes=changes):
                self.assertEqual(self.recover([{**row, **changes}]), [])


class ManagedLinkFixture:
    """Minimal inert link inventory for administration command fixtures."""

    def __init__(self):
        self.links = {}
        self.next_index = 100

    def run(self, argv, **kwargs):
        if argv == ["/usr/sbin/ip", "-j", "-d", "link", "show"]:
            return json.dumps(list(self.links.values()))
        if argv[:4] == ["/usr/sbin/ip", "link", "add", "name"]:
            name = argv[4]
            self.next_index += 1
            self.links[name] = {"ifname": name, "ifindex": self.next_index,
                                "ifalias": "", "linkinfo": {"info_kind": "veth"}}
        elif argv == ["/usr/sbin/ip", "-batch", "-"]:
            for row in kwargs.get("data", "").splitlines():
                words = row.split()
                if words[:3] == ["link", "set", "dev"] and words[4:5] == ["alias"]:
                    self.links[words[3]]["ifalias"] = words[5]
        elif argv[:4] == ["/usr/sbin/ip", "link", "del", "dev"]:
            self.links.pop(argv[4], None)
        if argv[-3:] == ["-j", "link", "show"]:
            return '[{"ifname":"lo"}]'
        return ""


class AdministrationTests(unittest.TestCase):
    def commands(self, argv, **kwargs):
        self.calls.append((argv, kwargs))
        return self.link_fixture.run(argv, **kwargs)

    def setUp(self):
        self.link_fixture = ManagedLinkFixture()
        self.calls = []
        self.transactions = []
        self.original_route = broker.route
        self.stack = contextlib.ExitStack()
        self.addCleanup(self.stack.close)
        self.stack.enter_context(mock.patch.object(broker, "run", side_effect=self.commands))
        self.stack.enter_context(mock.patch.object(broker, "route", return_value=("wg0", "192.0.2.8", 1420)))
        self.stack.enter_context(mock.patch.object(broker, "nft", side_effect=self.transactions.append))
        self.stack.enter_context(mock.patch.object(broker, "event"))
        self.stack.enter_context(mock.patch.object(broker.Network, "reserve"))
        self.endpoints = broker.EndpointPool(ipaddress.IPv4Network("10.203.0.0/24"))
        self.addCleanup(self.endpoints.close)
        self.boot_calls = list(self.calls)
        self.calls.clear()

    def network(self, app="codex"):
        policy = dict(DEFAULT_POLICIES.get(app, {"network": True, "peer_port": None, "pin_route": False, "block_lan": False}),
                      peer_ingress=app == "qbittorrent")
        return broker.Network(3, 70, app, 1000, policy, ipaddress.IPv4Network("10.203.0.0/24"), self.endpoints)

    def test_kernel_link_is_tagged_and_route_mtu_preserved_without_tun(self):
        network = self.network()
        self.addCleanup(network.close)
        self.assertEqual(self.boot_calls, [])
        self.assertEqual(set(self.endpoints.ids), {3})
        self.assertEqual([argv for argv, _ in self.calls if argv[:3] == ["/usr/sbin/ip", "link", "add"]],
                         [["/usr/sbin/ip", "link", "add", "name", "veth3-app", "type", "veth", "peer", "name", "veth3-peer"]])
        batch = next(options["data"] for argv, options in self.calls if argv == ["/usr/sbin/ip", "-batch", "-"])
        self.assertIn("app-veth:" + self.endpoints.ids[3], batch)
        self.assertIn("addr add 10.203.0.13/30 dev veth3-app", batch)
        self.assertIn((["/usr/sbin/ip", "link", "set", "dev", "veth3-app", "mtu", "1420", "up"], {}), self.calls)
        self.assertEqual(sum('/usr/bin/nsenter' not in argv and argv[:3] == ['/usr/sbin/ip', 'link', 'set']
                             and 'mtu' in argv for argv, _ in self.calls), 1)
        self.assertTrue(any("/proc/self/fd/70" in argv and "veth3-peer" in argv for argv, _ in self.calls))
        self.assertNotIn("/dev/net/tun", str(self.calls))
        self.assertEqual((network.gateway, network.address), ("10.203.0.13", "10.203.0.14"))
        self.assertFalse(any("tc" in argv for argv, _ in self.calls))

    def test_tuta_tcp_mtu_recovery_is_namespace_scoped_and_preserves_uplink_mtu(self):
        network = self.network("tutanota")
        self.addCleanup(network.close)
        probing = [(argv, options) for argv, options in self.calls
                   if "net.ipv4.tcp_mtu_probing=1" in argv]
        self.assertEqual(probing, [(["/usr/bin/nsenter", "--net=/proc/self/fd/70", "--",
                                     "/usr/sbin/sysctl", "-q", "-w",
                                     "net.ipv6.conf.all.disable_ipv6=1",
                                     "net.ipv4.tcp_mtu_probing=1"], {"fds": (70,)})])
        self.assertIn((["/usr/sbin/ip", "link", "set", "dev", "veth3-app",
                        "mtu", "1420", "up"], {}), self.calls)
        network.close()
        self.calls.clear()
        other = self.network("codex")
        self.addCleanup(other.close)
        self.assertFalse(any("net.ipv4.tcp_mtu_probing=1" in argv for argv, _ in self.calls))

    def test_tuta_guest_tcp_recovery_failure_does_not_admit_traffic(self):
        def command(argv, **kwargs):
            result = self.commands(argv, **kwargs)
            if "net.ipv4.tcp_mtu_probing=1" in argv:
                raise RuntimeError("guest TCP setup failed")
            return result
        with mock.patch.object(broker, "run", side_effect=command), \
                self.assertRaisesRegex(RuntimeError, "guest TCP setup failed"):
            self.network("tutanota")
        self.assertFalse(any("veth3-app" in argv and argv[-1] == "up" for argv, _ in self.calls))
        self.assertEqual(self.endpoints.ids, {})
        self.assertEqual(self.transactions, [])

    def test_failed_creation_does_not_delete_a_colliding_name(self):
        active = self.endpoints.acquire(2)
        try:
            with mock.patch.object(broker, "run", side_effect=broker.EndpointCreationRejected("create rejected")) as command:
                with self.assertRaises(broker.EndpointCreationRejected):
                    self.endpoints.acquire(3)
            command.assert_called_once()
            self.assertEqual(self.endpoints.ids, {2: active})
        finally:
            self.endpoints.release(2, active)

    def test_uncertain_creation_requires_recovery_without_deleting_a_name(self):
        with mock.patch.object(broker, "run", side_effect=subprocess.TimeoutExpired("ip", 5)) as command:
            with self.assertRaises(broker.NetworkCleanupError):
                self.endpoints.acquire(3)
        command.assert_called_once()
        self.assertEqual(self.endpoints.ids, {})

    def test_host_setup_failure_removes_owned_pair_before_releasing_slot(self):
        def command(argv, **kwargs):
            result = self.commands(argv, **kwargs)
            if argv == ["/usr/sbin/ip", "-batch", "-"]:
                raise RuntimeError("tag/address setup failed")
            return result
        with mock.patch.object(broker, "run", side_effect=command):
            with self.assertRaisesRegex(RuntimeError, "tag/address setup failed"):
                self.endpoints.acquire(3)
        self.assertEqual(self.endpoints.ids, {})
        self.assertIn((["/usr/sbin/ip", "link", "del", "dev", "veth3-app"], {}), self.calls)

    def test_stale_close_does_not_delete_a_reassigned_slot(self):
        first = self.network()
        first.close()
        second = self.network()
        self.addCleanup(second.close)
        self.calls.clear()
        first.close()
        self.assertEqual(self.calls, [])
        self.assertEqual(self.endpoints.ids[3], second.endpoint_id)

    def test_guest_link_is_up_before_default_route_and_host_link_after_firewall_commit(self):
        events = []
        def command(argv, **kwargs):
            events.append(("command", argv, kwargs))
            return self.commands(argv, **kwargs)
        with mock.patch.object(broker, "run", side_effect=command), \
                mock.patch.object(broker, "nft", side_effect=lambda text: events.append(("firewall", text))):
            network = self.network()
        self.addCleanup(network.close)
        transaction = next(i for i,e in enumerate(events) if e[0] == "firewall")
        guest = next(i for i,e in enumerate(events) if e[0] == "command" and "--" in e[1] and e[1][-2:] == ["-batch", "-"])
        setup = events[guest][2]["data"].splitlines()
        self.assertLess(setup.index("link set eth0 up"), setup.index("route add default via 10.203.0.13 dev eth0"))
        host_up = next(i for i,e in enumerate(events) if e[0] == "command" and e[1] ==
                       ["/usr/sbin/ip", "link", "set", "dev", "veth3-app", "mtu", "1420", "up"])
        self.assertLess(guest, transaction)
        self.assertLess(transaction, host_up)

    def test_failed_guest_batch_removes_the_pair_without_enabling_host_access(self):
        def command(argv, **kwargs):
            result = self.commands(argv, **kwargs)
            if "--" in argv and argv[-2:] == ["-batch", "-"]:
                raise RuntimeError("guest batch failed")
            return result
        with mock.patch.object(broker, "run", side_effect=command), \
                self.assertRaisesRegex(RuntimeError, "guest batch failed"):
            self.network()
        self.assertFalse(any('veth3-app' in argv and argv[-1] == 'up' for argv, _ in self.calls))
        self.assertIn((["/usr/sbin/ip", "link", "del", "dev", "veth3-app"], {}), self.calls)
        self.assertEqual(self.endpoints.ids, {})
        self.assertEqual(self.transactions, [])

    def test_podman_cannot_acknowledge_uninitialized_uplink(self):
        with mock.patch.object(broker.Network, "refresh_route"), \
                self.assertRaisesRegex(RuntimeError, "uplink setup did not complete"):
            self.network("podman")
        self.assertFalse(any("veth3-app" in argv and argv[-1] == "up" for argv, _ in self.calls))
        self.assertIn((["/usr/sbin/ip", "link", "del", "dev", "veth3-app"], {}), self.calls)
        self.assertEqual(self.endpoints.ids, {})

    def test_qbittorrent_dnat_is_exact_tcp_udp_and_route_pinned(self):
        network = self.network("qbittorrent")
        self.addCleanup(network.close)
        transaction = ''.join(self.transactions)
        for transport in ("tcp", "udp"):
            self.assertIn(f'192.0.2.8 . {transport} . 50309 : 10.203.0.14 . 50309', transaction)
            self.assertIn(f'"veth3-app" . {transport} . 50309 : 192.0.2.8 . 50309', transaction)
        self.assertIn('snat ip to iifname . meta l4proto . th sport map @peer_snat', broker.RULESET)
        self.assertIn('add element inet app_veth snat_map { "veth3-app" : 192.0.2.8 }', transaction)
        self.assertNotIn('add element inet app_veth snat {', transaction)
        self.assertIn('pinned { "veth3-app" . "wg0" }', transaction)
        self.assertNotIn('outbound {', transaction)
        self.assertEqual(broker.Network.reserve.call_count, 2)
        self.assertIn('add element inet app_veth no_http { "veth3-app" }', transaction)
        forward = broker.RULESET.split('chain forward_guard {', 1)[1]
        self.assertLess(forward.index('iifname @no_http'), forward.index('iifname @outbound accept'))
        self.assertLess(forward.index('iifname @no_http'), forward.index('iifname . oifname @pinned accept'))
        network.close()
        self.assertIn('delete element inet app_veth no_http { "veth3-app" }', self.transactions[-1])

    def dual_port_network(self):
        policy = {**DEFAULT_POLICIES['qbittorrent'], 'peer_port': {'ethernet': 50309, 'wifi': 50409}, 'peer_ingress': True}
        # No real sysfs discovery: this fixture's two names define the link type.
        self.stack.enter_context(mock.patch.object(broker, 'wireless_interface', side_effect=lambda name: name == 'wifi-fixture'))
        return broker.Network(3, 70, 'qbittorrent', 1000, policy,
                              ipaddress.IPv4Network('10.203.0.0/24'), self.endpoints)

    def test_peer_ingress_exists_only_in_the_active_route_transaction(self):
        for route, port in ((('ethernet-fixture', '192.0.2.8', 1500), 50309),
                            (('wifi-fixture', '192.0.2.9', 1500), 50409), (None, None)):
            with self.subTest(route=route), mock.patch.object(broker, 'route', return_value=route):
                self.transactions.clear()
                network = self.dual_port_network()
                try:
                    self.assertNotIn('incoming {', self.transactions[0])
                    self.assertFalse(any('incoming {' in row for row in network.remove))
                    if port is None:
                        self.assertEqual(network.route_remove, [])
                        self.assertEqual(len(self.transactions), 1)
                    else:
                        self.assertEqual(len(self.transactions), 2)
                        transaction = self.transactions[1]
                        self.assertEqual(transaction.count('add element inet app_veth incoming'), 2)
                        for protocol in ('tcp', 'udp'):
                            self.assertIn(f'incoming {{ "veth3-app" . 10.203.0.14 . {protocol} . {port} }}', transaction)
                        other = 50409 if port == 50309 else 50309
                        self.assertNotIn(f' . {other}', transaction)
                        self.assertEqual(sum('incoming {' in row for row in network.route_remove), 2)
                finally:
                    network.close()

    def test_disabled_peer_ingress_keeps_pinned_egress_without_peer_maps(self):
        policy = dict(DEFAULT_POLICIES["qbittorrent"], peer_ingress=False)
        network = broker.Network(3, 70, "qbittorrent", 1000, policy,
                                 ipaddress.IPv4Network("10.203.0.0/24"), self.endpoints)
        self.addCleanup(network.close)
        transaction = "".join(self.transactions)
        self.assertIn("add element inet app_veth pinned", transaction)
        for name in ("incoming", "forwards", "peer_snat"):
            self.assertNotIn(f"add element inet app_veth {name}", transaction)
        self.assertEqual(network.peer_port, policy["peer_port"])

    def test_wifi_switch_replaces_both_transport_maps_and_notifies_only_its_owner(self):
        network = self.dual_port_network()
        self.addCleanup(network.close)
        network.channel = mock.Mock()
        network.channel.send.side_effect = len
        self.calls.clear(); self.transactions.clear()
        network.refresh_route(('wifi-fixture', '192.0.2.9', 1500))
        self.assertEqual(network.peer_port, 50409)
        transaction = ''.join(self.transactions)
        self.assertEqual(len(self.transactions), 1)
        for protocol in ('tcp', 'udp'):
            self.assertIn(f'delete element inet app_veth incoming {{ "veth3-app" . 10.203.0.14 . {protocol} . 50309 }}', transaction)
            self.assertIn(f'add element inet app_veth incoming {{ "veth3-app" . 10.203.0.14 . {protocol} . 50409 }}', transaction)
            self.assertIn(f'delete element inet app_veth forwards {{ 192.0.2.8 . {protocol} . 50309 }}', transaction)
            self.assertIn(f'192.0.2.9 . {protocol} . 50409 : 10.203.0.14 . 50409', transaction)
            self.assertIn(f'"veth3-app" . {protocol} . 50409 : 192.0.2.9 . 50409', transaction)
        self.assertEqual(json.loads(network.channel.send.call_args.args[0]), {'peer_port': 50409})
        network.channel.send.reset_mock()
        self.transactions.clear()
        network.refresh_route(('wifi-fixture', '192.0.2.9', 1400))
        network.channel.send.assert_not_called()
        self.assertEqual(self.transactions, [])
        network.refresh_route(None)
        self.assertEqual(network.peer_port, 50409)
        self.assertEqual(network.route_remove, [])
        offline = self.transactions[-1]
        self.assertNotIn('add element', offline)
        for protocol in ('tcp', 'udp'):
            self.assertIn(f'delete element inet app_veth incoming {{ "veth3-app" . 10.203.0.14 . {protocol} . 50409 }}', offline)
        network.channel.send.assert_not_called()
        network.refresh_route(('ethernet-fixture', '192.0.2.10', 1500))
        self.assertEqual(network.peer_port, 50309)
        self.assertEqual(json.loads(network.channel.send.call_args.args[0]), {'peer_port': 50309})

    def test_ingress_and_nat_commit_together_between_host_link_down_and_up(self):
        network = self.dual_port_network()
        self.addCleanup(network.close)
        events = []
        def command(argv, **options):
            events.append(('command', argv))
            return self.commands(argv, **options)
        with mock.patch.object(broker, 'run', side_effect=command), \
                mock.patch.object(broker, 'nft', side_effect=lambda text: events.append(('nft', text))):
            network.update_route(('wifi-fixture', '192.0.2.9', 1500))
        commits = [i for i, event in enumerate(events) if event[0] == 'nft']
        self.assertEqual(len(commits), 1)
        down = events.index(('command', ['/usr/sbin/ip', 'link', 'set', 'dev', 'veth3-app', 'down']))
        up = events.index(('command', ['/usr/sbin/ip', 'link', 'set', 'dev', 'veth3-app', 'mtu', '1500', 'up']))
        self.assertLess(down, commits[0]); self.assertLess(commits[0], up)
        transaction = events[commits[0]][1]
        for element in ('incoming', 'forwards', 'peer_snat'):
            self.assertIn(f'delete element inet app_veth {element}', transaction)
            self.assertIn(f'add element inet app_veth {element}', transaction)
        self.assertFalse(any('50309' in row for row in transaction.splitlines()
                             if row.startswith('add element')))

    def test_rejected_route_transaction_keeps_exact_old_ingress_cleanup_for_retry(self):
        network = self.dual_port_network()
        self.addCleanup(network.close)
        previous = list(network.route_remove)
        self.calls.clear()
        target = ('wifi-fixture', '192.0.2.9', 1500)
        with mock.patch.object(broker, 'nft', side_effect=RuntimeError('fixture atomic rejection')), \
                mock.patch.object(broker.time, 'monotonic', return_value=100):
            network.refresh_route(target)
        self.assertEqual(network.route_remove, previous)
        self.assertEqual(network.peer_port, 50309)
        self.assertEqual(network.route_retry_at, 105)
        self.assertFalse(any(argv[-1] == 'up' for argv, _ in self.calls))
        with mock.patch.object(broker.time, 'monotonic', return_value=105):
            network.refresh_route(target)
        for protocol in ('tcp', 'udp'):
            self.assertIn(f'delete element inet app_veth incoming {{ "veth3-app" . 10.203.0.14 . {protocol} . 50309 }}', self.transactions[-1])
        self.assertEqual(network.peer_port, 50409)

    def test_post_commit_failure_retains_new_ingress_cleanup_and_link_stays_down(self):
        network = self.dual_port_network()
        self.addCleanup(network.close)
        target = ('wifi-fixture', '192.0.2.9', 1500)
        self.calls.clear()
        def command(argv, **options):
            result = self.commands(argv, **options)
            if argv[0] == '/usr/sbin/conntrack':
                raise RuntimeError('fixture conntrack failure after commit')
            return result
        with mock.patch.object(broker, 'run', side_effect=command), \
                mock.patch.object(broker.time, 'monotonic', return_value=100):
            network.refresh_route(target)
        self.assertFalse(any(argv[-1] == 'up' for argv, _ in self.calls))
        self.assertEqual(network.peer_port, 50309)
        self.assertTrue(any('incoming {' in row and '50409' in row for row in network.route_remove))
        self.assertFalse(any('50309' in row for row in network.route_remove))
        with mock.patch.object(broker.time, 'monotonic', return_value=105):
            network.refresh_route(target)
        self.assertEqual(network.peer_port, 50409)
        network.close()
        for protocol in ('tcp', 'udp'):
            self.assertIn(f'delete element inet app_veth incoming {{ "veth3-app" . 10.203.0.14 . {protocol} . 50409 }}', self.transactions[-1])
        self.assertEqual(network.route_remove, [])

    def test_stalled_port_receiver_leaves_host_link_down_until_bounded_retry(self):
        network = self.dual_port_network()
        self.addCleanup(network.close)
        network.channel = mock.Mock()
        network.channel.send.side_effect = BlockingIOError('fixture receiver full')
        self.calls.clear()
        with mock.patch.object(broker.time, 'monotonic', return_value=100):
            network.refresh_route(('wifi-fixture', '192.0.2.9', 1500))
        self.assertEqual(network.peer_port, 50309)
        self.assertEqual(network.route_retry_at, 105)
        self.assertTrue(any(argv[-2:] == ['veth3-app', 'down'] for argv, _ in self.calls))
        self.assertFalse(any(argv[-1] == 'up' for argv, _ in self.calls))

    def test_firewall_lease_sets_are_atomic_and_retired_exactly(self):
        row = dict(network=True, lan=False, tcp=[443, 53], udp=False,
                   deny_tcp=[23], deny_udp=[])
        projection = policy_parser.parse_firewall_projection(json.dumps({"chromium": row}))
        policy = policy_parser.apply_firewall_projection(DEFAULT_POLICIES, projection)["chromium"]
        network = broker.Network(3, 70, "chromium", 1000, policy,
                                 ipaddress.IPv4Network("10.203.0.0/24"), self.endpoints)
        self.addCleanup(network.close)
        transaction = self.transactions[0]
        members = ('policy_restricted { "veth3-app" }',
                   'policy_lan_off { "veth3-app" }',
                   'policy_tcp_limited { "veth3-app" }',
                   'policy_tcp_allow { "veth3-app" . 443 }',
                   'policy_tcp_allow { "veth3-app" . 53 }',
                   'policy_udp_off { "veth3-app" }',
                   'policy_tcp_deny { "veth3-app" . 23 }',
                   'lan_blocked { "veth3-app" }')
        for member in members:
            self.assertIn("add element inet app_veth " + member, transaction)
        self.assertNotIn("self_hosted_https", transaction)
        network.close()
        for member in members:
            self.assertIn("delete element inet app_veth " + member, self.transactions[-1])

    def test_offline_torrent_keeps_identity_without_peer_or_route_grants(self):
        row = dict(network=False, lan=True, tcp=True, udp=True, deny_tcp=[], deny_udp=[])
        projection = policy_parser.parse_firewall_projection(json.dumps({"qbittorrent": row}))
        policy = dict(policy_parser.apply_firewall_projection(DEFAULT_POLICIES, projection)["qbittorrent"],
                      peer_ingress=True)
        network = broker.Network(3, 70, "qbittorrent", 1000, policy,
                                 ipaddress.IPv4Network("10.203.0.0/24"), self.endpoints)
        self.addCleanup(network.close)
        self.assertTrue(network.route_initialized)
        self.assertIn('policy_offline { "veth3-app" }', self.transactions[0])
        for grant in ("outbound", "pinned", "incoming", "forwards", "peer_snat", "snat_map"):
            self.assertNotIn("add element inet app_veth " + grant, "".join(self.transactions))
        broker.Network.reserve.assert_not_called()
        previous = len(self.transactions)
        network.refresh_route(("new-route", "192.0.2.9", 1500))
        self.assertEqual(len(self.transactions), previous)
        network.close()
        self.assertIn('delete element inet app_veth policy_offline { "veth3-app" }', self.transactions[-1])

    def test_firewall_policy_runs_before_nat_and_route_accepts(self):
        rules = broker.RULESET
        source = rules.split("chain source_guard {", 1)[1].split("chain dns_and_peers", 1)[0]
        self.assertIn("iifname @policy_restricted jump policy_egress", source)
        egress = rules.split("chain policy_egress {", 1)[1].split("chain policy_ingress", 1)[0]
        self.assertIn("ct direction original iifname . tcp dport @policy_tcp_deny", egress)
        self.assertIn("ct direction original iifname @policy_udp_limited", egress)
        forward = rules.split("chain forward_guard {", 1)[1].split("chain nat {", 1)[0]
        self.assertLess(forward.index("oifname @policy_restricted jump policy_ingress"),
                        forward.index("ct state established,related"))
        self.assertLess(forward.index("iifname @lan_blocked"), forward.index("iifname @web_browsers"))
        self.assertIn("chain output_guard", rules)

    def test_app_veth_denials_are_counted_and_logging_cannot_bypass_verdict(self):
        rules = broker.RULESET
        import re
        reasons = re.findall(r"counter jump deny_(\w+)", rules)
        self.assertGreaterEqual(len(reasons), 16)
        for reason in set(reasons):
            with self.subTest(reason=reason):
                chain = rules.split(f"chain deny_{reason} {{", 1)[1].split("}", 1)[0]
                self.assertIn(f'log prefix "nftables drop app-veth {reason} "', chain)
                self.assertIn("limit rate 5/second burst 20 packets", chain)
                self.assertTrue(chain.strip().endswith("drop"))
                active = reason in {"tor_dns", "dns", "torrent_http", "wan_port",
                                    "lan", "policy_tcp", "host_service"}
                self.assertEqual("reject with tcp reset" in chain, active)
                if active:
                    self.assertIn("iifname @links ct state new ct direction original meta l4proto tcp", chain)
                    self.assertIn("tcp flags & (fin|syn|rst|psh|ack|urg) == syn counter reject with tcp reset", chain)
                    self.assertLess(chain.index("limit rate"), chain.index("counter reject"))
                    self.assertLess(chain.index("counter reject"), chain.rindex("drop"))
        for hook in ("source_guard", "host_guard", "forward_guard"):
            chain = rules.split(f"chain {hook} {{", 1)[1].split("    chain ", 1)[0]
            self.assertNotRegex(chain, r"(?m)^\s*[^#\n]*\bdrop\s*$")

    def test_fast_tcp_refusal_preserves_source_validation_and_offline_ingress(self):
        rules = broker.RULESET
        source = rules.split("chain source_guard {", 1)[1].split("chain dns_and_peers", 1)[0]
        self.assertLess(source.index("jump deny_source"), source.index("jump policy_egress"))
        self.assertLess(source.index("jump deny_policy_state"), source.index("jump policy_egress"))
        output = rules.split("chain output_guard {", 1)[1].split("chain forward_guard", 1)[0]
        rst = next(line for line in output.splitlines() if "counter accept" in line)
        self.assertIn("oifname @policy_tcp_off oifname != @policy_offline", rst)
        self.assertIn("ct state { established, related } ct direction reply", rst)
        self.assertIn("oifname . ip daddr @sources ip length 40", rst)
        self.assertIn("== (rst|ack)", rst)
        self.assertLess(output.index("counter accept"), output.index("jump policy_ingress"))
        host = rules.split("chain host_guard {", 1)[1].split("chain output_guard", 1)[0]
        self.assertLess(host.index("tcp dport @web_ports accept"), host.index("jump deny_host_service"))
        self.assertLess(host.index("jump deny_host_service"), host.index("jump deny_ungranted_egress"))

    def test_browser_port_guard_is_lease_owned_and_precedes_egress_accepts(self):
        for app in ("chromium", "microsoft-edge", "vivaldi", "mullvad-browser"):
            with self.subTest(app=app):
                network = self.network(app)
                transaction = self.transactions[-1]
                self.assertIn('add element inet app_veth web_browsers { "veth3-app" }', transaction)
                private = 'element inet app_veth web_tcp_only { "veth3-app" }'
                self.assertEqual('add ' + private in transaction, app == "mullvad-browser")
                network.close()
                self.assertIn('delete element inet app_veth web_browsers { "veth3-app" }', self.transactions[-1])
                self.assertEqual('delete ' + private in self.transactions[-1], app == "mullvad-browser")
        forward = broker.RULESET.split('chain forward_guard {', 1)[1]
        for guard in ('meta l4proto != { tcp, udp }', 'tcp dport @web_blocked_ports',
                      'iifname @web_tcp_only ip daddr != @lan_ipv4 meta l4proto udp'):
            self.assertLess(forward.index(guard), forward.index('iifname @outbound accept'))
            self.assertLess(forward.index(guard), forward.index('iifname . oifname @pinned accept'))
        host = broker.RULESET.split('chain host_guard {', 1)[1].split('chain forward_guard', 1)[0]
        self.assertIn('iifname @web_browsers iifname != @lan_blocked', host)
        self.assertIn('set web_blocked_ports', broker.RULESET)
        self.assertNotIn('tcp dport != @web_ports', broker.RULESET)

    def test_browser_udp_permissions_are_installed_and_retired(self):
        for udp in ([53, 443, 3478, 49152], True, False, []):
            with self.subTest(udp=udp):
                row = dict(network=True, lan=False, tcp=[53, 80, 443], udp=udp,
                           deny_tcp=[], deny_udp=[1900])
                projection = policy_parser.parse_firewall_projection(json.dumps({"chromium": row}))
                policy = policy_parser.apply_firewall_projection(DEFAULT_POLICIES, projection)["chromium"]
                network = broker.Network(3, 70, "chromium", 1000, policy,
                                         ipaddress.IPv4Network("10.203.0.0/24"), self.endpoints)
                try:
                    transaction = self.transactions[-1]
                    members = ['policy_udp_deny { "veth3-app" . 1900 }']
                    if udp is False or udp == []:
                        members.append('policy_udp_off { "veth3-app" }')
                    elif isinstance(udp, list):
                        members.append('policy_udp_limited { "veth3-app" }')
                        members.extend(f'policy_udp_allow {{ "veth3-app" . {port} }}' for port in udp)
                    else:
                        self.assertNotIn('policy_udp_off', transaction)
                        self.assertNotIn('policy_udp_limited', transaction)
                    self.assertNotIn('web_tcp_only', transaction)
                    for member in members:
                        self.assertIn("add element inet app_veth " + member, transaction)
                finally:
                    network.close()
                for member in members:
                    self.assertIn("delete element inet app_veth " + member, self.transactions[-1])
        forward = broker.RULESET.split('chain forward_guard {', 1)[1]
        self.assertIn('meta l4proto != { tcp, udp, icmp }', forward)
        self.assertNotIn('iifname @web_browsers ip daddr != @lan_ipv4 meta l4proto udp counter', forward)

    def test_tor_lease_blocks_dns_before_dnat_and_randomizes_only_the_guest_mac(self):
        with mock.patch.object(broker.os, 'urandom', return_value=b'\xff\x01\x02\x03\x04\x05'):
            network = self.network('tor-browser')
        self.addCleanup(network.close)
        transaction = self.transactions[-1]
        self.assertIn('add element inet app_veth tor_transport { "veth3-app" }', transaction)
        self.assertIn('add element inet app_veth lan_blocked { "veth3-app" }', transaction)
        self.assertNotIn('web_browsers', transaction)
        guest = next(options['data'] for argv, options in self.calls
                     if '--' in argv and argv[-2:] == ['-batch', '-'])
        self.assertIn('link set eth0 address fe:01:02:03:04:05\n', guest)
        self.assertLess(guest.index(' address '), guest.index('link set eth0 up'))
        self.assertFalse(any('address' in argv and '--' not in argv for argv, _ in self.calls))
        guard = broker.RULESET.split('chain source_guard {', 1)[1].split('chain dns_and_peers', 1)[0]
        self.assertIn('priority -150', guard)
        self.assertIn('iifname @tor_transport meta l4proto { tcp, udp } th dport 53 counter jump deny_tor_dns', guard)
        self.assertIn('iifname @tor_transport meta l4proto != tcp counter jump deny_tor_protocol', guard)
        network.close()
        self.assertIn('delete element inet app_veth tor_transport { "veth3-app" }', self.transactions[-1])

    def test_discord_rpc_is_only_fixed_host_loopback_ports(self):
        network = self.network("discord")
        self.addCleanup(network.close)
        transaction = self.transactions[0]
        self.assertEqual(transaction.count("add element inet app_veth rpc"), 10)
        self.assertEqual(transaction.count("add element inet app_veth incoming"), 10)
        self.assertIn("6463 : 10.203.0.14 . 16463", transaction)
        self.assertIn('"veth3-app" . 10.203.0.14 . tcp . 16463', transaction)
        for call in broker.Network.reserve.call_args_list:
            self.assertEqual(call.args[0], "127.0.0.1")

    def test_torrent_lease_without_peer_ingress_keeps_http_guard(self):
        policy = dict(DEFAULT_POLICIES["qbittorrent"], peer_ingress=False)
        network = broker.Network(3, 70, "qbittorrent", 1000, policy,
                                 ipaddress.IPv4Network("10.203.0.0/24"), self.endpoints)
        self.addCleanup(network.close)
        transaction = "".join(self.transactions)
        self.assertIn('add element inet app_veth no_http { "veth3-app" }', transaction)
        self.assertIn('pinned { "veth3-app" . "wg0" }', transaction)
        self.assertNotIn('outbound { "veth3-app" }', transaction)
        self.assertNotIn('add element inet app_veth incoming', transaction)
        network.close()
        self.assertIn('delete element inet app_veth no_http { "veth3-app" }', self.transactions[-1])

    def test_freerdp_egress_is_routed_to_lan_and_wan_without_destination_or_port_pin(self):
        network = self.network("freerdp")
        self.addCleanup(network.close)
        self.assertIn('outbound { "veth3-app" }', self.transactions[0])
        self.assertNotIn('pinned {', self.transactions[0])
        self.assertNotIn('incoming {', self.transactions[0])
        self.assertNotIn('no_http {', self.transactions[0])
        broker.route.assert_called_with(allow_lan=True)
        forward = broker.RULESET.split('chain forward_guard {', 1)[1].split('chain nat {', 1)[0]
        self.assertIn('iifname @outbound accept', forward)
        self.assertIn('oifname @links ct state established,related accept', forward)
        self.assertNotIn('lan_blocked {', self.transactions[0])
        self.assertLess(forward.index('iifname @lan_blocked ip daddr @lan_ipv4 counter jump deny_lan'),
                        forward.index('iifname @outbound accept'))
        self.assertIn('iifname @outbound masquerade', broker.RULESET)

    def test_lan_only_route_uses_active_connected_links_without_requiring_wan(self):
        def replies(argv, **options):
            if argv[-2:] == ['get', '1.1.1.1']:
                raise RuntimeError('Network is unreachable')
            if argv[-3:] == ['show', 'scope', 'link']:
                return json.dumps([
                    {'dst':'10.203.0.0/30','dev':'veth0-app','prefsrc':'10.203.0.1'},
                    {'dst':'192.168.4.0/24','dev':'eth0','prefsrc':'192.168.4.7'},
                    {'dst':'10.1.0.0/24','dev':'eth1','prefsrc':'10.1.0.7'}])
            return json.dumps([{'mtu':9000 if argv[-1] == 'eth1' else 1500,'flags':['UP']}])
        with mock.patch.object(broker, "run", side_effect=replies), \
                mock.patch.object(broker, "route", wraps=self.original_route):
            self.assertEqual(broker.route(allow_lan=True), ('eth0', '192.168.4.7', 1500))
            with self.assertRaises(RuntimeError):
                broker.route(allow_lan=False)

    def test_failed_transaction_removes_the_endpoint_without_releasing_payload(self):
        with mock.patch.object(broker, "nft", side_effect=RuntimeError("reject")), self.assertRaises(RuntimeError):
            self.network()
        self.assertIn((["/usr/sbin/ip", "link", "set", "dev", "veth3-app", "down"], {}), self.calls)
        self.assertIn((["/usr/sbin/ip", "link", "del", "dev", "veth3-app"], {}), self.calls)
        self.assertEqual(self.endpoints.ids, {})
        self.assertFalse(any('veth3-app' in argv and argv[-1] == 'up' for argv, _ in self.calls))

    def test_internet_route_rejects_a_down_interface(self):
        for flags, operstate, route_flags in (([], 'DOWN', []),
                (['UP', 'NO-CARRIER'], 'DOWN', []), (['UP'], 'LOWERLAYERDOWN', []),
                (['UP', 'LOWER_UP'], 'UP', ['linkdown'])):
            with self.subTest(flags=flags, operstate=operstate, route_flags=route_flags):
                def replies(argv, **options):
                    if argv[-2:] == ['get', '1.1.1.1']:
                        return json.dumps([{'dev': 'eth0', 'prefsrc': '192.0.2.56', 'flags': route_flags}])
                    return json.dumps([{'mtu': 1500, 'flags': flags, 'operstate': operstate}])
                with mock.patch.object(broker, 'run', side_effect=replies), \
                        self.assertRaisesRegex(ValueError, 'Internet interface is down'):
                    self.original_route()

    def test_kernel_selected_ethernet_wifi_and_vpn_use_the_same_route_reader(self):
        for iface, source, state in (('eth0', '192.0.2.56', 'UP'),
                                    ('wifi0', '192.0.2.57', 'UP'),
                                    ('wg0', '198.51.100.2', 'UNKNOWN')):
            with self.subTest(iface=iface):
                def replies(argv, **options):
                    if argv[-2:] == ['get', '1.1.1.1']:
                        return json.dumps([{'dev': iface, 'prefsrc': source}])
                    return json.dumps([{'mtu': 1500, 'flags': ['UP'], 'operstate': state}])
                with mock.patch.object(broker, 'run', side_effect=replies) as commands:
                    self.assertEqual(self.original_route(), (iface, source, 1500))
                self.assertEqual(commands.call_args_list[0].args[0],
                    ['/usr/sbin/ip', '-j', '-4', 'route', 'get', '1.1.1.1'])

    def test_malformed_route_and_link_snapshots_fail_with_a_controlled_error(self):
        for route in (None, [], {}, {'dev': []}, {'dev': 'eth0', 'prefsrc': True}):
            with self.subTest(route=route), self.assertRaises(ValueError):
                broker.route_interface(route)
        for links in ([], {}, [None], [{'mtu': 1500}], [{'mtu': True, 'flags': ['UP']}],
                      [{'mtu': 1500, 'flags': 'UP'}], [{'mtu': 1500, 'flags': ['UP'], 'operstate': {}}]):
            with self.subTest(links=links), mock.patch.object(broker, 'run', return_value=json.dumps(links)), \
                    self.assertRaises(ValueError):
                broker.route_interface({'dev': 'eth0', 'prefsrc': '192.0.2.8'})
        for flags in (None, 'linkdown', [False]):
            with self.subTest(route_flags=flags), mock.patch.object(broker, 'run',
                    return_value=json.dumps([{'mtu': 1500, 'flags': ['UP']}])), self.assertRaises(ValueError):
                broker.route_interface({'dev': 'eth0', 'prefsrc': '192.0.2.8', 'flags': flags})

    def test_close_removes_packet_path_before_rule_elements(self):
        network = self.network()
        events = []
        def command(argv, **kwargs):
            if argv[:2] == ["/usr/sbin/ip", "link"]:
                events.append("link")
            return self.commands(argv, **kwargs)
        with mock.patch.object(broker, "run", side_effect=command), \
                mock.patch.object(broker, "nft", side_effect=lambda *_: events.append("rules")):
            network.close()
        self.assertEqual(events, ["link", "link", "rules"])
        self.assertEqual(self.endpoints.ids, {})
        self.assertEqual(network.name, "veth3-app")

    def test_failed_link_cleanup_revokes_access_and_can_be_retried(self):
        network = self.network()
        with mock.patch.object(broker, "run", side_effect=RuntimeError("delete failed")), \
                self.assertRaises(broker.NetworkCleanupError):
            network.close()
        self.assertTrue(network.attached)
        self.assertFalse(network.installed)
        self.assertIn('delete element inet app_veth sources', self.transactions[-1])
        network.close()
        self.assertFalse(network.attached)

    def test_foreign_replacement_is_never_lowered_or_deleted(self):
        network = self.network()
        name = network.name
        original = dict(self.link_fixture.links[name])
        self.link_fixture.links[name]["ifalias"] = "administrator-owned"
        self.calls.clear()
        with self.assertRaises(broker.NetworkCleanupError):
            network.close()
        self.assertFalse(any(argv[:2] == ["/usr/sbin/ip", "link"] for argv, _ in self.calls))
        self.assertFalse(network.installed)
        self.assertIn(network.slot, self.endpoints.ids)
        # Restore the fixture's original owned endpoint for test teardown.
        self.link_fixture.links[name] = original
        network.close()

    def test_failed_firewall_cleanup_retains_the_exact_retry_transaction(self):
        network = self.network()
        removal = list(network.remove)
        with mock.patch.object(broker, "nft", side_effect=RuntimeError("delete failed")), \
                self.assertRaises(broker.NetworkCleanupError):
            network.close()
        self.assertFalse(network.attached)
        self.assertTrue(network.installed)
        self.assertEqual(network.remove, removal)
        network.close()
        self.assertFalse(network.installed)

    def test_namespace_with_existing_links_is_rejected_before_host_mutation(self):
        with mock.patch.object(broker, "run", return_value='[{"ifname":"eth0"}]') as commands, self.assertRaises(ValueError):
            self.network()
        self.assertEqual(commands.call_count, 1)

    def test_podman_bridge_uses_abi_uplink_and_never_replaces_existing_interfaces(self):
        def with_bridge(argv, **options):
            if "--" in argv and argv[-3:] == ["-j", "link", "show"]:
                return '[{"ifname":"lo"},{"ifname":"podman0"},{"ifname":"eth0"}]'
            return self.commands(argv, **options)
        with mock.patch.object(broker, "run", side_effect=with_bridge):
            network = self.network("podman")
            self.assertEqual(network.interface, "tap0")
            network.close()
        self.assertFalse(any("eth0" in argv or "podman0" in argv for argv, _ in self.calls))
        self.assertTrue(any("tap0" in argv for argv, _ in self.calls))
        with mock.patch.object(broker, "run", return_value='[{"ifname":"lo"},{"ifname":"tap0"}]') as commands, self.assertRaises(ValueError):
            self.network("podman")
        self.assertEqual(commands.call_count, 1)

    def test_podman_uplink_does_not_depend_on_desktop_interface_override(self):
        network = dict(DEFAULT_CONFIGURATION["network"], namespace_interface="guest0")
        self.assertEqual(policy_parser.namespace_interface(network, "podman"), "tap0")
        for app in DEFAULT_POLICIES:
            if app != "podman":
                self.assertEqual(policy_parser.namespace_interface(network, app), "guest0")

    def test_packet_guard_blocks_cross_namespace_before_established(self):
        rules = broker.RULESET
        forward = rules.split("chain forward_guard {", 1)[1].split("chain nat {", 1)[0]
        self.assertLess(forward.index(f'iifname {broker.INTERFACE_MATCH} oifname {broker.INTERFACE_MATCH} counter jump deny_lateral'), forward.index('ct state established,related'))
        self.assertIn('iifname . ip saddr != @sources counter jump deny_source', rules)
        self.assertIn(f'iifname {broker.INTERFACE_MATCH} meta nfproto != ipv4 counter jump deny_ipv6', rules)
        self.assertIn('dnat to 127.0.0.1:53053', rules)
        dns_guard = 'iifname @links meta l4proto { tcp, udp } th dport 53 counter jump deny_dns'
        self.assertLess(forward.index(dns_guard), forward.index('iifname @outbound accept'))
        self.assertLess(forward.index(dns_guard), forward.index('iifname . oifname @pinned accept'))
        self.assertNotIn('flush ruleset', rules)

    def test_block_lan_is_lease_specific_and_precedes_established_or_outbound_allow(self):
        network = self.network("bitwarden")
        self.addCleanup(network.close)
        self.assertIn('lan_blocked { "veth3-app" }', self.transactions[0])
        rules = broker.RULESET.split("chain forward_guard {", 1)[1].split("chain nat {", 1)[0]
        self.assertLess(rules.index("iifname @lan_blocked ip daddr @lan_ipv4 counter jump deny_lan"), rules.index("iifname @outbound accept"))
        self.assertLess(rules.index("iifname @lan_blocked ip daddr @lan_ipv4 counter jump deny_lan"), rules.index("ct state established,related"))
        network.close()
        self.assertIn('delete element inet app_veth lan_blocked', self.transactions[-1])

    def test_lan_snapshot_covers_public_connected_subnets_but_preserves_tunnel_internet(self):
        def replies(argv, **options):
            if argv[-2:] == ["scope", "link"]:
                return json.dumps([{"dst": "203.0.113.0/24", "dev": "eth0"},
                                   {"dst": "0.0.0.0/1", "dev": "tun0"}])
            return json.dumps([{"ifname": "eth0"}, {"ifname": "tun0", "linkinfo": {"info_kind": "tun"}}])
        with mock.patch.object(broker, "run", side_effect=replies):
            values = broker.refresh_lan_networks(None)
            self.assertIn("203.0.113.0/24", values)
            self.assertIn("100.64.0.0/10", values)
            self.assertNotIn("0.0.0.0/1", values)
            count = len(self.transactions)
            broker.refresh_lan_networks(values)
            self.assertEqual(len(self.transactions), count)
        self.assertIn("flush set inet app_veth lan_ipv4", self.transactions[0])

    def test_peer_forwarding_policy_works_for_a_new_app_without_a_broker_code_change(self):
        policy = fixture_configuration({"new-client": {"network": True, "peer_port": 4242}})["apps"]["new-client"]
        policy = dict(policy, peer_ingress=True)
        network = broker.Network(3, 70, "new-client", 1000, policy, ipaddress.IPv4Network("10.203.0.0/24"), self.endpoints)
        self.addCleanup(network.close)
        self.assertIn('192.0.2.8 . tcp . 4242 : 10.203.0.14 . 4242', ''.join(self.transactions))
        self.assertIn('192.0.2.8 . udp . 4242 : 10.203.0.14 . 4242', ''.join(self.transactions))
        self.assertIn('pinned { "veth3-app" . "wg0" }', ''.join(self.transactions))

    def test_uplink_switch_and_prolonged_outage_keep_the_same_namespace_and_lease(self):
        network = self.network('qbittorrent')
        self.addCleanup(network.close)
        channel = mock.Mock()
        leases = {channel: network}
        original = (network.nsfd, network.slot, network.address, network.interface)
        for current in (('eth0', '192.0.2.56', 1500), ('wifi0', '192.0.2.57', 1500), None, None,
                        ('eth0', '192.0.2.56', 1400), ('tailscale0', '100.64.0.1', 1280)):
            self.calls.clear()
            self.transactions.clear()
            kwargs = {'return_value': current} if current is not None else {'side_effect': ValueError('offline')}
            with mock.patch.object(broker, 'route', **kwargs):
                broker.refresh_routes(leases)
            self.assertEqual((network.nsfd, network.slot, network.address, network.interface), original)
            self.assertEqual(leases, {channel: network})
            channel.close.assert_not_called()
            self.assertEqual(network.uplink, current)
            if current is None:
                self.assertFalse(any(argv[-1] == 'up' for argv, _ in self.calls))
                self.assertEqual(network.route_remove, [])
            else:
                transaction = ''.join(self.transactions)
                self.assertIn(f'"veth3-app" . "{current[0]}"', transaction)
                self.assertIn(f'{current[1]} . tcp . 50309 : 10.203.0.14 . 50309', transaction)
                self.assertIn(f'{current[1]} . udp . 50309 : 10.203.0.14 . 50309', transaction)
                self.assertEqual([argv for argv, _ in self.calls if argv[0] == '/usr/sbin/conntrack'],
                    [['/usr/sbin/conntrack', '-D', '-f', 'ipv4', direction, '10.203.0.14']
                     for direction in ('--orig-src', '--reply-src')])
                self.assertIn((['/usr/sbin/ip', 'link', 'set', 'dev', 'veth3-app', 'mtu', str(current[2]), 'up'], {}), self.calls)

    def test_offline_initial_launch_retains_guards_and_recovers_without_recreating_links(self):
        for app in ('qbittorrent', 'vivaldi'):
            with self.subTest(app=app), mock.patch.object(broker, 'route', side_effect=ValueError('offline')):
                network = self.network(app)
            self.addCleanup(network.close)
            self.assertTrue(network.installed)
            self.assertTrue(network.attached)
            self.assertIsNone(network.uplink)
            self.calls.clear()
            network.refresh_route(('wifi0', '192.0.2.9', 1500))
            self.assertEqual(network.uplink, ('wifi0', '192.0.2.9', 1500))
            self.assertFalse(any('netns' in argv or 'add' in argv for argv, _ in self.calls))
            network.close()

    def test_failed_route_transaction_keeps_link_down_and_retries_without_closing_lease(self):
        network = self.network('qbittorrent')
        self.addCleanup(network.close)
        self.calls.clear()
        target = ('wifi0', '192.0.2.9', 1500)
        with mock.patch.object(broker, 'nft', side_effect=RuntimeError('atomic update failed')), \
                mock.patch.object(broker.time, 'monotonic', return_value=100):
            network.refresh_route(target)
            network.refresh_route(target)  # Its own DOWN notification must not busy-loop.
        self.assertEqual(network.route_retry_at, 105)
        self.assertEqual(sum(argv[-1] == 'down' for argv, _ in self.calls), 1)
        self.assertFalse(any(argv[-1] == 'up' for argv, _ in self.calls))
        self.assertTrue(network.attached)
        self.assertTrue(network.installed)
        with mock.patch.object(broker.time, 'monotonic', return_value=105):
            network.refresh_route(target)
        self.assertIsNone(network.route_retry_at)
        self.assertIn('delete element inet app_veth pinned { "veth3-app" . "wg0" }', self.transactions[-1])
        self.assertIn('add element inet app_veth pinned { "veth3-app" . "wifi0" }', self.transactions[-1])

    def test_unchanged_route_does_not_reset_live_connections_or_spawn_commands(self):
        network = self.network('qbittorrent')
        self.addCleanup(network.close)
        self.calls.clear()
        self.transactions.clear()
        network.refresh_route(network.uplink)
        self.assertEqual(self.calls, [])
        self.assertEqual(self.transactions, [])

    def test_mtu_only_change_preserves_firewall_ports_and_conntrack(self):
        network = self.network('qbittorrent')
        self.addCleanup(network.close)
        self.calls.clear()
        self.transactions.clear()
        reserves = broker.Network.reserve.call_count
        network.refresh_route(('wg0', '192.0.2.8', 1400))
        self.assertEqual(network.uplink, ('wg0', '192.0.2.8', 1400))
        self.assertEqual(len(self.calls), 2)
        self.assertTrue(all('mtu' in argv and argv[-1] == '1400' for argv, _ in self.calls))
        self.assertEqual(self.transactions, [])
        self.assertEqual(broker.Network.reserve.call_count, reserves)

    def test_all_current_and_future_app_policies_reuse_fixed_host_names_without_renaming(self):
        for app in sorted(set(DEFAULT_POLICIES) | {"future-desktop-app"}):
            with self.subTest(app=app):
                self.calls.clear()
                network = self.network(app)
                self.assertEqual(network.name, "veth3-app")
                network.close()
                self.assertEqual(network.name, "veth3-app")
                self.assertEqual(self.endpoints.ids, {})
                self.assertIsNone(network.endpoint_id)
                for argv, _options in self.calls:
                    if argv[:5] == ["/usr/sbin/ip", "link", "set", "dev", "veth3-app"]:
                        self.assertNotIn("name", argv)
                        self.assertNotIn("alias", argv)
                self.assertEqual(sum(argv[:3] == ["/usr/sbin/ip", "link", "add"] for argv, _ in self.calls), 1)
                self.assertEqual(sum(argv[:3] == ["/usr/sbin/ip", "link", "del"] for argv, _ in self.calls), 1)
                self.assertTrue(any(call.kwargs.get("app") == app and call.kwargs.get("interface") == "veth3-app"
                                    for call in broker.event.call_args_list))


class DNSFrontendReadinessTests(unittest.TestCase):
    def test_native_listener_ready_immediately_or_after_a_refused_connection(self):
        create_connection = socket.create_connection
        for delayed in (False, True):
            with self.subTest(delayed=delayed), socket.socket() as listener:
                listener.bind(("127.0.0.1", 0))
                listener.settimeout(1)
                if not delayed:
                    listener.listen(1)
                calls = []
                def connect(address, timeout):
                    self.assertEqual(address, ("127.0.0.1", 53053))
                    self.assertGreater(timeout, 0)
                    self.assertLessEqual(timeout, .25)
                    if delayed and calls:
                        listener.listen(1)
                    calls.append(address)
                    return create_connection(listener.getsockname(), timeout=timeout)
                with mock.patch.object(broker.socket, "create_connection", side_effect=connect):
                    broker.wait_dns_frontend()
                self.assertEqual(len(calls), 2 if delayed else 1)
                channel, _ = listener.accept()
                with channel:
                    channel.settimeout(1)
                    self.assertEqual(channel.recv(1), b"", "readiness connection leaked")

    def test_unavailable_listener_fails_when_readiness_deadline_expires(self):
        clock = types.SimpleNamespace(monotonic=mock.Mock(side_effect=(0, 0, 5)), sleep=mock.Mock())
        cause = ConnectionRefusedError("listener unavailable")
        with mock.patch.object(broker, "time", clock), \
                mock.patch.object(broker.socket, "create_connection", side_effect=cause), \
                self.assertRaisesRegex(RuntimeError, "DNS frontend did not become ready") as failure:
            broker.wait_dns_frontend()
        self.assertIs(failure.exception.__cause__, cause)
        clock.sleep.assert_not_called()

    def test_denied_listener_fails_immediately_without_retry(self):
        with mock.patch.object(broker.socket, "create_connection", side_effect=PermissionError("denied")) as connect, \
                mock.patch.object(broker, "time", types.SimpleNamespace(monotonic=lambda: 0, sleep=mock.Mock())) as clock, \
                self.assertRaises(PermissionError):
            broker.wait_dns_frontend()
        connect.assert_called_once()
        clock.sleep.assert_not_called()

    def test_failed_readiness_does_not_publish_firewall_or_endpoint_pool(self):
        with mock.patch.object(broker.os, "geteuid", return_value=0), \
                mock.patch.object(broker, "configuration", return_value=(1000, DEFAULT_POLICIES)), \
                mock.patch.object(broker, "recover_endpoints"), \
                mock.patch.object(broker, "select_pool", return_value=ipaddress.IPv4Network("10.203.0.0/24")), \
                mock.patch.object(broker.Path, "read_text", return_value="1"), \
                mock.patch.object(broker, "wait_dns_frontend", side_effect=RuntimeError("DNS unavailable")), \
                mock.patch.object(broker, "nft") as firewall, \
                mock.patch.object(broker, "EndpointPool") as pool, \
                self.assertRaisesRegex(RuntimeError, "DNS unavailable"):
            broker.main()
        firewall.assert_not_called()
        pool.assert_not_called()


class BrokerLifecycleTests(unittest.TestCase):
    def test_single_worker_allows_selector_to_observe_completion_without_waiting(self):
        import threading
        entered, release = threading.Event(), threading.Event()
        worker = broker.MutationWorker()
        def blocked():
            entered.set()
            if not release.wait(5):
                raise TimeoutError("fixture did not release worker")
            return "complete"
        try:
            with broker.selectors.DefaultSelector() as selector:
                selector.register(worker.reader, broker.selectors.EVENT_READ)
                worker.submit("route", None, blocked)
                self.assertTrue(entered.wait(2))
                self.assertFalse(worker.done())
                with self.assertRaises(RuntimeError):
                    worker.submit("route", None, blocked)
                self.assertEqual(selector.select(0), [])
                release.set()
                self.assertTrue(selector.select(2))
                worker.drain()
                self.assertTrue(worker.done())
                kind, key, future = worker.take()
                self.assertEqual((kind, key, future.result()), ("route", None, "complete"))
        finally:
            release.set()
            worker.close()

    def test_only_failed_administrative_updates_have_retry_deadlines(self):
        healthy = types.SimpleNamespace(route_retry_at=None)
        offline = types.SimpleNamespace(route_retry_at=None)
        with mock.patch.object(broker.time, 'monotonic', return_value=102) as clock:
            self.assertIsNone(broker.route_retry_timeout({}))
            self.assertIsNone(broker.route_retry_timeout({1: healthy, 2: offline}))
            clock.assert_not_called()
            failed = {1: types.SimpleNamespace(route_retry_at=105),
                      2: types.SimpleNamespace(route_retry_at=106)}
            self.assertEqual(broker.route_retry_timeout(failed), 3)
        with mock.patch.object(broker.time, 'monotonic', return_value=107):
            self.assertEqual(broker.route_retry_timeout(failed), 0)

    def test_main_route_notification_updates_lease_and_only_shutdown_closes_it(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            nsfd = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
            network = mock.Mock(nsfd=nsfd, slot=48, address='10.203.0.194',
                gateway='10.203.0.193', interface='eth0', pinned=True, route_retry_at=None)
            channel, listener, watcher, selector = [mock.Mock() for _ in range(4)]
            listener.accept.return_value = (channel, None)
            channel.send.side_effect = len
            watcher.recv.side_effect = BlockingIOError
            waits = []
            def select_events(timeout):
                waits.append(timeout)
                if len(waits) == 1:
                    return [(types.SimpleNamespace(fileobj=listener), 1)]
                if len(waits) == 2:
                    return [(types.SimpleNamespace(fileobj=channel), 1)]
                if len(waits) == 3:
                    return [(types.SimpleNamespace(fileobj=watcher), 1)]
                network.close.assert_not_called()
                channel.close.assert_not_called()
                selector.unregister.assert_not_called()
                raise KeyboardInterrupt
            selector.select.side_effect = select_events
            from concurrent.futures import Future
            class ImmediateExecutor:
                def __init__(self, **kwargs):
                    pass
                def submit(self, function, *args):
                    future = Future()
                    try:
                        future.set_result(function(*args))
                    except BaseException as exc:
                        future.set_exception(exc)
                    return future
                def shutdown(self, **kwargs):
                    pass
            stack.enter_context(mock.patch.object(broker, 'ThreadPoolExecutor', ImmediateExecutor))
            for name, value in (('recover_endpoints', None), ('wait_dns_frontend', None),
                    ('select_pool', ipaddress.IPv4Network('10.203.0.0/23')),
                    ('configuration', (1000, DEFAULT_POLICIES)), ('refresh_lan_networks', ()),
                    ('EndpointPool', mock.Mock()), ('Network', network), ('nft', None)):
                stack.enter_context(mock.patch.object(broker, name, return_value=value))
            stack.enter_context(mock.patch.object(broker, 'peer_credentials', return_value=(1234, 1000, 999)))
            stack.enter_context(mock.patch.object(broker, 'receive', return_value=(1234, 1000, 'qbittorrent', nsfd, None)))
            stack.enter_context(mock.patch.object(broker, 'reauthorize_lease'))
            stack.enter_context(mock.patch.object(broker, 'route', side_effect=ValueError('offline')))
            stack.enter_context(mock.patch.object(broker, 'event'))
            stack.enter_context(mock.patch.object(broker.os, 'geteuid', return_value=0))
            stack.enter_context(mock.patch.object(broker.os, 'chmod'))
            stack.enter_context(mock.patch.object(broker.Path, 'read_text', return_value='1'))
            stack.enter_context(mock.patch.object(broker, 'SOCKET_PATH', str(Path(directory) / 'control.sock')))
            stack.enter_context(mock.patch.object(broker.selectors, 'DefaultSelector', return_value=selector))
            stack.enter_context(mock.patch.object(broker.socket, 'socket', side_effect=(watcher, listener)))
            stack.enter_context(mock.patch.dict(broker.os.environ, {'NOTIFY_SOCKET': ''}))
            stack.enter_context(mock.patch.object(broker.signal, 'signal'))
            with self.assertRaises(KeyboardInterrupt):
                broker.main()
            self.assertIsNone(waits[0])
            self.assertGreater(waits[1], 0)
            self.assertLessEqual(waits[1], broker.REQUEST_TIMEOUT_SECONDS)
            self.assertEqual(waits[2:], [None, None])
            network.refresh_route.assert_called_once_with(None)
            network.close.assert_called_once()
            channel.close.assert_called_once()
            with self.assertRaises(OSError):
                os.fstat(nsfd)

    def test_pending_handshake_does_not_read_or_block_and_expires(self):
        channel, listener, selector = mock.Mock(), mock.Mock(), mock.Mock()
        listener.accept.return_value = (channel, None)
        pending = {}
        with mock.patch.object(broker, "configuration", return_value=(1000, DEFAULT_POLICIES)), \
                mock.patch.object(broker, "peer_credentials", return_value=(1234, 1000, 999)), \
                mock.patch.object(broker.time, "monotonic", return_value=10):
            broker.queue_request(selector, listener, pending)
            self.assertEqual(pending, {channel: 12})
            self.assertEqual(broker.broker_wait_timeout({}, pending), 2)
        channel.setblocking.assert_called_once_with(False)
        channel.recvmsg.assert_not_called()
        selector.register.assert_called_once_with(channel, broker.selectors.EVENT_READ)
        with mock.patch.object(broker.time, "monotonic", return_value=12), \
                mock.patch.object(broker, "reject_request") as reject:
            broker.expire_requests(selector, pending)
        reject.assert_called_once()
        self.assertIn("timed out", str(reject.call_args.args[1]))
        self.assertEqual(pending, {})
        selector.unregister.assert_called_once_with(channel)
        channel.close.assert_called_once()

    def test_pending_capacity_is_bounded_and_excess_client_closed(self):
        pending = {mock.Mock(): 12 for _ in range(broker.MAX_PENDING_REQUESTS)}
        channel, listener, selector = mock.Mock(), mock.Mock(), mock.Mock()
        listener.accept.return_value = (channel, None)
        with mock.patch.object(broker, "configuration") as configure, \
                mock.patch.object(broker, "reject_request") as reject:
            broker.queue_request(selector, listener, pending)
        configure.assert_not_called()
        selector.register.assert_not_called()
        reject.assert_called_once()
        self.assertEqual(len(pending), broker.MAX_PENDING_REQUESTS)
        channel.close.assert_called_once()

    def test_base_rules_replace_only_owned_table_handle(self):
        with mock.patch.object(broker, "owned_table_handle", side_effect=(27, 28)), \
                mock.patch.object(broker, "nft") as transaction:
            broker.install_base_rules()
        transaction.assert_called_once_with("delete table inet handle 27\n" + broker.RULESET)
        with mock.patch.object(broker, "owned_table_handle", side_effect=ValueError("foreign")), \
                mock.patch.object(broker, "nft") as transaction:
            with self.assertRaises(ValueError):
                broker.install_base_rules()
        transaction.assert_not_called()

    def test_base_table_identity_rejects_foreign_or_ambiguous_table(self):
        valid = {"family": "inet", "name": "app_veth", "handle": 27,
                 "comment": "labwc-managed-veth-v1"}
        inventory = lambda *rows: {"nftables": [{"table": row} for row in rows]}
        self.assertEqual(broker.parse_owned_table(inventory(valid)), 27)
        self.assertIsNone(broker.parse_owned_table(inventory()))
        self.assertIsNone(broker.parse_owned_table(inventory({**valid, "name": "unrelated"})))
        for invalid in ({**valid, "handle": 0}, {**valid, "handle": True},
                        {**valid, "comment": "foreign"}, {**valid, "flags": ["dormant"]}):
            with self.assertRaises(ValueError):
                broker.parse_owned_table(inventory(invalid))
        with self.assertRaises(ValueError):
            broker.parse_owned_table(inventory(valid, valid))
        with self.assertRaises(ValueError):
            broker.parse_owned_table({"nftables": [{"chain": valid}]})

    def test_startup_failure_closes_owned_resources_and_preserves_unsafe_socket_paths(self):
        for fault in ('route', 'unsafe-socket', 'pool'):
            with self.subTest(fault=fault), tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
                path = Path(directory) / 'control.sock'
                if fault == 'unsafe-socket':
                    path.write_text('preserve', encoding='ascii')
                pool = mock.Mock()
                selector = mock.Mock()
                route_watch = mock.Mock()
                listener = mock.Mock()
                if fault == 'route':
                    route_watch.bind.side_effect = OSError('route watch failed')
                stack.enter_context(mock.patch.object(broker.os, 'geteuid', return_value=0))
                stack.enter_context(mock.patch.object(broker, 'configuration', return_value=(1000, DEFAULT_POLICIES)))
                stack.enter_context(mock.patch.object(broker, 'service_owner_lock', return_value=contextlib.nullcontext()))
                stack.enter_context(mock.patch.object(broker, 'recover_endpoints'))
                stack.enter_context(mock.patch.object(broker, 'owned_table_handle', side_effect=(None, 42)))
                stack.enter_context(mock.patch.object(broker, 'select_pool', return_value=ipaddress.IPv4Network('10.203.0.0/24')))
                stack.enter_context(mock.patch.object(broker.Path, 'read_text', return_value='1'))
                stack.enter_context(mock.patch.object(broker.socket, 'create_connection'))
                firewall = stack.enter_context(mock.patch.object(broker, 'nft'))
                stack.enter_context(mock.patch.object(broker, 'EndpointPool', return_value=pool,
                    side_effect=RuntimeError('pool failed') if fault == 'pool' else None))
                stack.enter_context(mock.patch.object(broker.selectors, 'DefaultSelector', return_value=selector))
                sockets = stack.enter_context(mock.patch.object(broker.socket, 'socket', side_effect=(route_watch, listener)))
                stack.enter_context(mock.patch.object(broker, 'refresh_lan_networks', return_value=()))
                stack.enter_context(mock.patch.object(broker.signal, 'signal'))
                stack.enter_context(mock.patch.object(broker, 'SOCKET_PATH', str(path)))
                expected = {'route': 'route watch failed', 'unsafe-socket': 'socket is unsafe', 'pool': 'pool failed'}[fault]
                with self.assertRaisesRegex((OSError, ValueError, RuntimeError), expected):
                    broker.main()
                if fault == 'pool':
                    pool.close.assert_not_called()
                    sockets.assert_not_called()
                    firewall.assert_called_once_with(broker.RULESET)
                else:
                    pool.close.assert_called_once()
                    selector.close.assert_called_once()
                    route_watch.close.assert_called_once()
                    firewall.assert_called_once_with(broker.RULESET)  # retain base guards
                if fault == 'unsafe-socket':
                    self.assertEqual(path.read_bytes(), b'preserve')
                    listener.close.assert_called_once()

    def test_unregister_failure_keeps_the_lease_owned_for_service_cleanup(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        namespace_fd = os.open('/dev/null', os.O_RDONLY)
        network = mock.Mock(nsfd=namespace_fd)
        leases = {left: network}
        try:
            with broker.selectors.DefaultSelector() as selector:
                with self.assertRaises(KeyError):
                    broker.release_lease(selector, leases, left)
                self.assertIs(leases[left], network)
                network.close.assert_not_called()
                os.fstat(namespace_fd)
                selector.register(left, broker.selectors.EVENT_READ)
                broker.release_lease(selector, leases, left)
                self.assertEqual(leases, {})
                network.close.assert_called_once()
                with self.assertRaises(OSError):
                    os.fstat(namespace_fd)
        finally:
            supervisor.close_file_descriptor(namespace_fd)
            left.close()
            right.close()


def build_payload_helper(root, kind, *, plan_probe=False, media_probe_root=None):
    """Compile the actual entrypoint with only private fixture substitutions."""
    from fixture_render import rendered_path_text, rendered_native_application_policy
    native = SEED / 'scripts/native'
    spec = importlib.util.spec_from_file_location('payload_helper_compiler', native / 'build-waybar-run.py')
    compiler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compiler)
    modules = [('core/process.nim', 'native_process.nim')]
    if kind in ('payload-gate', 'sandbox-supervisor', 'configured-supervisor'):
        source = {'payload-gate': 'entrypoints/payload_gate.nim',
                  'sandbox-supervisor': 'entrypoints/sandbox_supervisor.nim',
                  'configured-supervisor': 'entrypoints/configured_supervisor.nim'}[kind]
        modules.extend((
            ('core/descriptors.nim', 'native_descriptors.nim'),
            ('application/capabilities.nim', 'native_app_capabilities.nim'),
            ('application/launch_plan.nim', 'native_app_plan.nim'),
            ('application/sandbox_admission.nim', 'native_sandbox_admission.nim'),
            ('labwc-help/contract.nim', 'native_help_contract.nim'),
            ('application/sandbox_command.nim', 'native_sandbox_command.nim'),
            ('adapters/ozone.nim', 'native_ozone.nim'),
            ('adapters/chromium.nim', 'native_chromium_adapter.nim'),
            ('adapters/electron.nim', 'native_electron_adapter.nim'),
            ('adapters/family_arguments.nim', 'native_family_arguments.nim'),
        ))
        modules.extend((
            ('application/private_display.nim', 'native_private_display.nim'),
            ('application/preferences.nim', 'native_app_preferences.nim'),
            ('application/preferences_eval.c', 'native_app_preferences_eval.c'),
            ('networking/managed_network_catalog.nim', 'managed_network_catalog.nim'),
            ('networking/managed_network_eval.c', 'managed_network_eval.c'),
            ('ipc/seqpacket.nim', 'native_seqpacket.nim'),
            ('networking/managed_network_workload_ipc.nim', 'managed_network_workload_ipc.nim'),
            ('networking/managed_network_transport.nim', 'managed_network_transport.nim'),
            ('session/account.nim', 'native_session_account.nim'),
            ('core/sandbox_process.nim', 'native_sandbox_process.nim'),
            ('core/child_process.nim', 'native_child_process.nim'),
            ('core/deadlines.nim', 'native_deadlines.nim'),
            ('core/serialization.nim', 'native_serialization.nim'),
            ('security/trusted_paths.nim', 'native_trusted_paths.nim'),
            ('ipc/dbus_proxy.nim', 'native_dbus_proxy.nim'),
            ('ipc/dbus_lifecycle.nim', 'native_dbus_lifecycle.nim'),
        ))
        if kind in ('payload-gate', 'sandbox-supervisor'):
            modules.append(('application/document_portal.nim', 'native_document_portal.nim'))
        if kind in ('sandbox-supervisor', 'configured-supervisor'):
            modules.extend((
                ('application/supervisor.nim', 'native_supervisor.nim'),
                ('networking/policy.nim', 'native_veth_policy.nim'),
                ('networking/resolver.nim', 'native_resolver.nim'),
            ))
        if kind == 'sandbox-supervisor':
            modules.extend((
                ('application/persistent_resources.nim', 'native_persistent_resources.nim'),
                ('hardware/gpu_selection.nim', 'native_gpu_selection.nim'),
                ('core/diagnostic_records.nim', 'native_diagnostic_records.nim'),
                ('labwc-appearance/bounded_json.nim', 'bounded_json.nim'),
                ('labwc-appearance/sha256_identity.nim', 'sha256_identity.nim'),
            ))
        if kind == 'configured-supervisor':
            modules.extend((('application/configured_scope.nim', 'native_configured_scope.nim'),
                            ('core/environment.nim', 'native_environment.nim')))
        policy_spec = importlib.util.spec_from_file_location('payload_policy_fixture',
                                                              native / 'application/policy_compiler.py')
        policy = importlib.util.module_from_spec(policy_spec)
        policy_spec.loader.exec_module(policy)
        products = policy.compile_policy(
            rendered_path_text((native / 'application/profiles.lua').read_text()).encode('ascii'),
            rendered_native_application_policy(native / 'application/policy.json').encode('ascii'))
        for leaf, data in products.items():
            (root / leaf).write_bytes(data)
    elif kind == 'configured-payload':
        source = 'entrypoints/configured_payload.nim'
        modules.extend((('core/environment.nim', 'native_environment.nim'),
                        ('core/descriptors.nim', 'native_descriptors.nim')))
    else:
        raise AssertionError('unexpected fixture kind')
    for path, target in modules:
        (root / target).write_text(rendered_path_text((native / path).read_text()), encoding='utf-8')
    data = rendered_path_text((native / source).read_text())
    if plan_probe:
        # Inert driver exists only in this isolated fixture. It invokes the
        # exact production materializer but cannot authorize or exec an app.
        assert kind == 'payload-gate'
        data = """import std/[os, json]
import native_sandbox_admission, native_sandbox_command, native_descriptors
try:
  let args = commandLineParams()
  if args.len >= 5 and args[0] == "sandbox-command":
    let fd = parseDescriptor(args[1])
    validateNamedCommand(parseArgumentBlock(readSealedArguments(fd)), args[4..^1], args[2], args[3], fd, true)
  elif args.len >= 3 and args[0] == "compatibility":
    echo $(%materializeCompatibility(args[1], args[2..^1]))
  elif args.len == 2 and args[0] in ["temporary-command", "temporary-transfer-command", "temporary-bad-transfer-command"]:
    let fd = parseDescriptor(args[1])
    let packet = parseArgumentBlock(readSealedArguments(fd))
    var resources = TemporaryBrowserResources()
    if args[0] != "temporary-command":
      resources = TemporaryBrowserResources(home: "/home/fixture",
        directories: @["Downloads", "Documents"], documents: true, media: true)
    if args[0] == "temporary-bad-transfer-command":
      resources.directories.add(".ssh")
    let command = buildTemporaryCommand(packet, "1000", "1000",
      "/run/user/1000/labwc-temporary-sandbox-aB1234/session-bus",
      "/run/user/1000/labwc-temporary-sandbox-aB1234/system-bus", resources)
    let sealed = createSealedArguments(command)
    echo $(%parseArgumentBlock(readSealedArguments(sealed)))
  elif args.len > 0 and args[0] in ["direct", "temporary"]:
    if args.len < 5: quit(1)
    let payload = materializeUnleased(args[1], args[2], args[0], args[3..^1])
    echo $(%payload)
  else:
    if args.len < 6: quit(1)
    let payload = materializeNamedSandbox(args[0], args[1], args[2], args[3], args[4], args[5..^1])
    echo $(%payload)
except CatchableError:
  quit(1)
"""
    if media_probe_root is not None:
        assert kind == 'sandbox-supervisor' and not plan_probe
        # Compile the real inventory checker with only test-local paths.
        fixture = str(media_probe_root)
        path = root / 'native_persistent_resources.nim'
        text = path.read_text()
        text = text.replace('vivaldiMedia = "/var/opt/vivaldi"',
                            'vivaldiMedia = ' + json.dumps(fixture + '/var/opt/vivaldi'))
        start = text.index('proc compatibleVivaldiMedia*(')
        end = text.index('proc prepareBrowserResources*(', start)
        body = text[start:end]
        for original in ('/opt/vivaldi/vivaldi', '/opt/vivaldi', '/opt', '/var/opt', '/var'):
            body = body.replace(json.dumps(original), json.dumps(fixture + original))
        path.write_text(text[:start] + body + text[end:])
        data = """import std/[os, strutils]
import native_persistent_resources
try:
  if paramCount()!=2:quit(2)
  if compatibleVivaldiMedia(paramStr(1),uint32(parseUInt(paramStr(2)))):echo "compatible"
  else:echo "unavailable"
except CatchableError:quit(3)
"""
    (root / 'source.nim').write_text(data, encoding='utf-8')
    executable = compiler.build(root, kind)
    if not plan_probe and media_probe_root is None:
        compiler.executable_admission_smoke(executable, root, kind)
        compiler.appearance_smoke(executable, root, kind)
    compiler.verify_elf(executable, {'x86_64': 'amd64', 'aarch64': 'arm64'}[compiler.platform.machine()], kind)
    return executable


def fixture_runtime_socket(path):
    """Create only an inert Unix socket inode in the caller's private fixture."""
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as listener:
        listener.bind(str(path))


def prepare_runtime_resource_fixture(runtime, *, audio=False):
    fixture_runtime_socket(runtime / 'wayland-7')
    if audio:
        (runtime / 'doc').mkdir(mode=0o700)
        (runtime / 'pulse').mkdir(mode=0o700)
        fixture_runtime_socket(runtime / 'pipewire-0')
        fixture_runtime_socket(runtime / 'pulse/native')


def build_persistent_resource_probe(root):
    """Compile the real resource owner; never start a sandbox or payload."""
    build_payload_helper(root, 'sandbox-supervisor')
    spec = importlib.util.spec_from_file_location('persistent_resource_probe_compiler',
        SEED / 'scripts/native/build-waybar-run.py')
    compiler = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(compiler)
    (root / 'source.nim').write_text(
        'import std/[json,os,posix]\n'
        'import native_app_capabilities, native_app_plan, native_session_account, native_persistent_resources\n'
        'try:\n'
        '  let app=paramStr(1)\n'
        '  let name = if paramCount() == 4: paramStr(4) else: "fixture"\n'
        '  let account=DesktopAccount(uid: uint32(getuid()), gid: uint32(getgid()), name: name, home: paramStr(2), runtime: paramStr(3))\n'
        '  var profile=profileFor(scopeManaged,app)\n'
        '  # HOME/runtime tests must not discover real system resources.\n'
        '  profile.absoluteMounts = @[]\n'
        '  profile.databaseDirectory=""\n'
        '  # Fixture-owned seed only: no installed defaults are opened.\n'
        '  for entry in profile.runtimeStateFiles.mitems:\n'
        '    if entry.seed.len>0:entry.seed=account.runtime & "/fixture-state-seed"\n'
        '  let display=runtimeSocket(account,"wayland-7")\n'
        '  var mounts = @[optionalSystemMarker,"--tmpfs",account.home,stateMarker,requiredSystemMarker,"--dir",account.runtime,"--chmod","0700",account.runtime]\n'
        '  var env = @["WAYLAND_DISPLAY","wayland-7"]\n'
        '  if profile.sharedTemp.len>0:\n'
        '    mounts.add(sharedMarker)\n'
        '    env.add(["TMPDIR",account.runtime & "/" & profile.sharedTemp])\n'
        '  mounts.add(runtimeMarker)\n'
        '  let plan=preparePersistentResources(profile,account,"persistent",mounts,env,display,account.uid,account.runtime & "/fixture-media")\n'
        '  ensurePersistentResources(plan,account)\n'
        '  if app=="tutanota":prepareTutaIntegration(profile,account)\n'
        '  if app=="obsidian":prepareObsidianRegistry(profile,account)\n'
        '  echo $(%plan.mounts)\n'
        'except CatchableError:quit(1)\n', encoding='utf-8')
    return compiler.build(root, 'sandbox-supervisor'), compiler.environment(root)


class SupervisorTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_sealed_sandbox_command_admission(self):
        with tempfile.TemporaryDirectory(prefix='native-sandbox-command-') as name:
            executable = build_payload_helper(Path(name), 'payload-gate', plan_probe=True)
            command = ['/usr/bin/bwrap', '--unshare-all', '--new-session',
                       '--die-with-parent', '--clearenv', '--uid', '1000',
                       '--gid', '1000', '--cap-drop', 'ALL', '--proc', '/proc',
                       '--dev', '/dev', '--chdir', '/home/test',
                       '--setenv', 'FIXTURE_VALUE', '--proc']
            suffix = ['--info-fd', '100', '--block-fd', '101', '--',
                      '/usr/local/libexec/labwc-payload-gate', '--named-normal',
                      '102', 'chromium', 'launch', 'persistent', 'chromium', 'broker-private',
                      '/usr/bin/chromium', '--', 'literal; $HOME', '']
            def probe(candidate, tail, expected):
                fd, prefix = bubblewrap.seal_named_arguments(candidate, tail)
                try:
                    self.assertFalse(os.get_inheritable(fd))
                    self.assertEqual(os.pread(fd, 1024 * 1024, 0),
                                     b''.join(os.fsencode(x) + b'\0' for x in candidate[1:] + tail))
                    with self.assertRaises(OSError):
                        os.pwrite(fd, b'x', 0)
                    result = subprocess.run([str(executable), 'sandbox-command', str(fd),
                                             '1000', '1000', *prefix], pass_fds=(fd,),
                                            capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    self.assertEqual(os.lseek(fd, 0, os.SEEK_CUR), 0)
                finally:
                    os.close(fd)
            probe(command, suffix, 0)
            for retired_mode in ('online', 'offline', 'transparent'):
                bad = list(suffix)
                bad[12] = retired_mode
                probe(command, bad, 1)
            probe(command, suffix[:13] + ['/usr/local/libexec/labwc-proxy-session', 'chromium'] + suffix[13:], 1)
            render = '/dev/dri/renderD128'
            other = '/dev/dri/renderD129'
            gpu = ['--dev-bind', render, render, '--setenv', 'MOZ_DRM_DEVICE', render]
            probe(command + gpu, suffix, 0)
            probe(command + gpu + ['--ro-bind', other, other], suffix, 0)
            probe(command + gpu + ['--dev-bind', other, other], suffix, 1)
            probe(command + gpu + ['--ro-bind', render, render], suffix, 1)
            probe(command + gpu + ['--dev-bind', '/dev/nvidiactl', '/dev/nvidiactl'], suffix, 1)
            probe(command + ['--dev-bind', render, render], suffix, 1)
            probe(command + ['--dev-bind', render, render, '--setenv', 'MOZ_DRM_DEVICE', other], suffix, 1)
            probe(command + ['--ro-bind', other, other], suffix, 1)
            boundary = suffix.index('/usr/bin/chromium') + 1
            paired = suffix[:boundary] + ['--render-node-override=' + render,
                                         '--hardware-video-device-path=' + render] + suffix[boundary:]
            probe(command + gpu, paired, 0)
            probe(command, paired, 1)
            for extra in (['--share-net'], ['--proc', '/proc'],
                          ['--bind', '/run/app-veth', '/fixture'],
                          ['--ro-bind', '/proc', '/fixture'],
                          ['--ro-bind', '/fixture', '/proc/1/status'],
                          ['--ro-bind', '/fixture/boot', '/proc/sys/kernel/random/boot_id'],
                          ['--dev-bind', '/dev/dri/card0', '/dev/dri/card0'],
                          ['--dev-bind', '/dev/nvidia-modeset', '/dev/nvidia-modeset'],
                          ['--ro-bind-data', '30', '/etc/resolv.conf'],
                          ['--setenv', 'FIXTURE_VALUE', 'duplicate'],
                          ['--setenv', 'LD_PRELOAD', '/fixture.so']):
                with self.subTest(extra=extra):
                    probe(command + extra, suffix, 1)
            for index in (2, 4, 7):
                bad = list(suffix)
                bad[index] = '100' if index == 2 else 'invalid'
                probe(command, bad, 1)
            with self.assertRaises(ValueError):
                bubblewrap.seal_named_arguments(command, ['embedded\0nul'])
            fd = os.memfd_create('unsealed-fixture', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
            try:
                os.write(fd, b'--unshare-all\0')
                os.lseek(fd, 0, os.SEEK_SET)
                result = subprocess.run([str(executable), 'sandbox-command', str(fd),
                                         '1000', '1000', '/usr/bin/bwrap'], pass_fds=(fd,),
                                        capture_output=True, timeout=5)
                self.assertEqual(result.returncode, 1)
            finally:
                os.close(fd)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_temporary_mount_and_environment_construction(self):
        with tempfile.TemporaryDirectory(prefix='native-temporary-plan-') as name:
            executable = build_payload_helper(Path(name), 'payload-gate', plan_probe=True)
            env = {'WAYLAND_DISPLAY': 'wayland-1', 'HOME': '/old/home',
                   'XDG_RUNTIME_DIR': '/old/runtime', 'LD_LIBRARY_PATH': '/fixture/vendor',
                   'FIXTURE_VALUE': 'private value; $HOME', 'MOZ_DRM_DEVICE': '/dev/dri/renderD131'}
            mounts = ['--dir', '/dev/dri',
                      '--ro-bind', '/dev/dri/card0', '/dev/dri/card0',
                      '--dev-bind', '/dev/dri/renderD131', '/dev/dri/renderD131']
            payload = ['/usr/bin/chromium', '--', 'literal; $HOME', '']
            def probe(mode='intel', app='chromium', display='wayland-1', gpu_mounts=mounts,
                      environment=env, tail=payload, expected=0, operation='temporary-command'):
                packet = ['temporary-v1', app, mode, display, 'fixture', str(len(gpu_mounts)),
                          str(len(environment)), *gpu_mounts]
                for key, value in environment.items():
                    packet.extend((key, value))
                packet.extend(tail)
                fd = bubblewrap.seal_argument_block(packet)
                try:
                    result = subprocess.run([str(executable), operation, str(fd)],
                                            pass_fds=(fd,), capture_output=True, timeout=5)
                    self.assertEqual(result.returncode, expected, result.stderr)
                    if expected:
                        self.assertFalse(result.stdout)
                        return None
                    return json.loads(result.stdout)
                finally:
                    os.close(fd)

            command = probe()
            prefix = ['--die-with-parent', '--new-session', '--unshare-user', '--unshare-pid',
                      '--unshare-ipc', '--unshare-uts', '--uid', '1000', '--gid', '1000',
                      '--ro-bind', '/', '/', '--proc', '/proc', '--dev', '/dev',
                      '--tmpfs', '/home', '--dir', '/home/user', '--chmod', '0700', '/home/user',
                      '--dir', '/home/user/.tmp', '--chmod', '0700', '/home/user/.tmp',
                      '--tmpfs', '/tmp', '--tmpfs', '/run', '--dir', '/run/user',
                      '--dir', '/run/user/1000', '--chmod', '0700', '/run/user/1000',
                      '--tmpfs', '/var/tmp', '--chmod', '01777', '/var/tmp',
                      '--bind', '/run/user/1000/labwc-temporary-sandbox-aB1234/session-bus', '/run/user/1000/bus',
                      '--dir', '/run/dbus', '--bind',
                      '/run/user/1000/labwc-temporary-sandbox-aB1234/system-bus', '/run/dbus/system_bus_socket',
                      '--bind', '/run/user/1000/wayland-1', '/run/user/1000/wayland-1',
                      '--chdir', '/home/user', '--cap-drop', 'ALL', '--clearenv']
            expected_env = dict(env, HOME='/home/user', USER='fixture', LOGNAME='fixture',
                                XDG_RUNTIME_DIR='/run/user/1000', XDG_CONFIG_HOME='/home/user/.config',
                                XDG_CACHE_HOME='/home/user/.cache', XDG_DATA_HOME='/home/user/.local/share',
                                XDG_STATE_HOME='/home/user/.local/state', TMPDIR='/home/user/.tmp',
                                DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/1000/bus',
                                DBUS_SYSTEM_BUS_ADDRESS='unix:path=/run/dbus/system_bus_socket')
            expected_env['LABWC_PAYLOAD_LD_LIBRARY_PATH'] = expected_env.pop('LD_LIBRARY_PATH')
            expected = prefix + mounts
            for key, value in sorted(expected_env.items()):
                expected.extend(('--setenv', key, value))
            expected.extend(['--', '/usr/local/libexec/labwc-payload-gate', '--temporary',
                             'chromium', 'intel', *payload])
            self.assertEqual(command, expected)
            # Browser transfer paths are synthesized outside the sealed packet.
            transfer = probe(operation='temporary-transfer-command')
            binds = [transfer[i:i+3] for i in range(len(transfer)-2) if transfer[i] == '--bind']
            self.assertIn(['--bind', '/home/fixture/Downloads', '/home/user/Downloads'], binds)
            self.assertIn(['--bind', '/home/fixture/Documents', '/home/fixture/Documents'], binds)
            self.assertIn(['--bind', '/run/user/1000/doc', '/run/user/1000/doc'], binds)
            self.assertIn(['--bind', '/run/media/fixture', '/run/media/fixture'], binds)
            self.assertNotIn('/home/fixture/.ssh', transfer)
            self.assertNotIn(['--bind', '/home/fixture', '/home/user'], binds)
            probe(operation='temporary-bad-transfer-command', expected=1)
            self.assertNotIn('--unshare-net', command)
            self.assertNotIn('--unshare-all', command)
            self.assertIsNotNone(probe(mode='launch', gpu_mounts=[]))
            for changes in (
                {'app': 'discord'}, {'display': '../wayland-1'}, {'display': 'bus'},
                {'mode': 'launch'}, {'gpu_mounts': []},
                {'gpu_mounts': mounts + ['--bind', '/fixture', '/fixture']},
                {'gpu_mounts': mounts + ['--dev-bind', '/dev/dri/card1', '/dev/dri/card1']},
                {'environment': dict(env, MOZ_DRM_DEVICE='/dev/dri/renderD129')},
                {'environment': dict(env, DBUS_SESSION_BUS_ADDRESS='unix:path=/run/user/1000/bus')},
                {'environment': dict(env, DBUS_SYSTEM_BUS_ADDRESS='unix:path=/run/dbus/system_bus_socket')},
                {'environment': dict(env, DBUS_STARTER_ADDRESS='unix:abstract=/bad')},
                {'environment': dict(env, LD_AUDIT='/fixture/bad')},
                {'environment': dict(env, LABWC_PAYLOAD_LD_PRELOAD='/fixture/bad')},
                {'environment': dict(env, FIXTURE_VALUE='bad\nvalue')},
                {'tail': ['/fixture/unapproved', '--']},
            ):
                with self.subTest(changes=changes):
                    probe(**changes, expected=1)

    def test_temporary_parent_passes_private_plan_and_closes_descriptor(self):
        for fail_spawn in (False, True):
            with self.subTest(fail_spawn=fail_spawn):
                captured = []
                def run(command, **kwargs):
                    self.assertEqual(command[:2], [supervisor.STARTUP_GATE_HELPER, '--prepare-temporary'])
                    self.assertNotIn('private fixture value', command)
                    fd = int(command[2])
                    captured.append(fd)
                    self.assertEqual(kwargs['pass_fds'], (fd,))
                    self.assertFalse(os.get_inheritable(fd))
                    data = os.pread(fd, 1024 * 1024, 0)
                    self.assertIn(b'FIXTURE_VALUE\0private fixture value\0', data)
                    self.assertTrue(data.endswith(b'--\0literal\0\0'))
                    if fail_spawn:
                        raise OSError('fixture spawn failure')
                    return types.SimpleNamespace(returncode=37)
                with mock.patch.object(sandbox, 'build_environment', return_value={
                            'WAYLAND_DISPLAY': 'wayland-0', 'FIXTURE_VALUE': 'private fixture value'}), \
                        mock.patch.object(sandbox, 'named_sandbox_arguments',
                                          return_value=['/usr/bin/chromium', 'literal', '']), \
                        mock.patch.object(sandbox, 'current_user_runtime_dir', return_value='/fixture/runtime'), \
                        mock.patch.object(sandbox, 'current_user_runtime_socket'), \
                        mock.patch.object(sandbox.os, 'lstat', return_value=types.SimpleNamespace(
                            st_mode=stat.S_IFSOCK | 0o600, st_uid=os.getuid())), \
                        mock.patch.object(sandbox, 'current_user_name', return_value='fixture'), \
                        mock.patch.object(sandbox, 'require_root_owned_executable', side_effect=lambda label, path: path), \
                        mock.patch.object(sandbox.subprocess, 'run', side_effect=run):
                    if fail_spawn:
                        with self.assertRaises(OSError):
                            sandbox.run_temporary_profile('chromium', [], mode='launch')
                    else:
                        self.assertEqual(sandbox.run_temporary_profile('chromium', [], mode='launch'), 37)
                self.assertEqual(len(captured), 1)
                with self.assertRaises(OSError):
                    os.fstat(captured[0])

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_absolute_resource_policy_uses_only_exact_fixture_paths(self):
        # The isolation gate creates this exact private account fixture.
        # The production policy deliberately refuses /tmp as a system root.
        fixture_home = Path('/workspace/home') / str(os.geteuid())
        with tempfile.TemporaryDirectory(prefix='native-absolute-owner-', dir=fixture_home) as name:
            root = Path(name)
            build = root / 'build'
            build.mkdir()
            build_payload_helper(build, 'sandbox-supervisor')
            fixture = root / 'resources'
            fixture.mkdir(mode=0o700)
            for relative in ('read-only', 'read-only/work', 'read-only/writable', 'logs', 'db/fixture/qoredb'):
                (fixture / relative).mkdir(parents=True, mode=0o700)
            (fixture / 'vendor').write_text('fixture')
            (fixture / 'vendor-alias').symlink_to('vendor')
            spec = importlib.util.spec_from_file_location('native_absolute_compiler',
                SEED / 'scripts/native/build-waybar-run.py')
            compiler = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(compiler)
            (build / 'source.nim').write_text(
                'import std/[json,os,posix]\n'
                'import native_app_capabilities, native_session_account, native_persistent_resources\n'
                'try:\n'
                '  let root=paramStr(1)\n'
                '  let account=DesktopAccount(uid: uint32(getuid()), gid: uint32(getgid()), name: "fixture")\n'
                '  var profile=AppProfile(id: "fixture", databaseDirectory: "qoredb")\n'
                '  profile.absoluteMounts = @[(source: root & "/vendor-alias", destination: root & "/vendor-alias", kind: absoluteOptionalRo),\n'
                '    (source: root & "/missing", destination: root & "/missing", kind: absoluteOptionalRo),\n'
                '    (source: root & "/read-only", destination: root & "/read-only", kind: absoluteRoDirectory),\n'
                '    (source: root & "/read-only/work", destination: root & "/read-only/work", kind: absoluteRwDirectory),\n'
                '    (source: root & "/logs", destination: root & "/read-only/writable", kind: absoluteRwPair)]\n'
                '  let mounts=prepareAbsoluteResources(profile,account,account.uid,root)\n'
                '  echo $(%(mounts.optional & mounts.required))\n'
                'except ValueError:quit(1)\n', encoding='utf-8')
            probe = compiler.build(build, 'sandbox-supervisor')
            env = compiler.environment(build)
            def run(status):
                result = subprocess.run([str(probe), str(fixture)], cwd=build, env=env,
                    capture_output=True, timeout=5)
                self.assertEqual(result.returncode, status, result.stderr)
                return json.loads(result.stdout) if status == 0 else []
            command = run(0)
            binds = [(command[i], *command[i+1:i+3]) for i, value in enumerate(command)
                     if value in ('--bind', '--ro-bind')]
            self.assertIn(('--ro-bind', str(fixture / 'vendor-alias'), str(fixture / 'vendor-alias')), binds)
            self.assertNotIn(str(fixture / 'missing'), command)
            self.assertLess(binds.index(('--ro-bind', str(fixture / 'read-only'), str(fixture / 'read-only'))),
                            binds.index(('--bind', str(fixture / 'read-only/work'), str(fixture / 'read-only/work'))))
            self.assertEqual(binds[-1], ('--bind', str(fixture / 'logs'), str(fixture / 'read-only/writable')))
            self.assertIn(('--bind', str(fixture / 'db/fixture/qoredb'), str(fixture / 'db/fixture/qoredb')), binds)
            (fixture / 'read-only/work').chmod(0o777)
            run(1)
            (fixture / 'read-only/work').chmod(0o700)
            (fixture / 'logs').rmdir()
            (fixture / 'logs').symlink_to('read-only/work', target_is_directory=True)
            run(1)
            self.assertTrue((fixture / 'read-only/work').is_dir())
            (fixture / 'logs').unlink()
            (fixture / 'logs').mkdir(mode=0o700)
            (fixture / 'db/fixture/qoredb').rmdir()
            # Planning alone must not create even the database leaf.
            command = run(0)
            self.assertIn(str(fixture / 'db/fixture/qoredb'), command)
            self.assertFalse((fixture / 'db/fixture/qoredb').exists())


    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_database_state_preserves_healthy_directories_and_rejects_unsafe_parents(self):
        fixture_home = Path('/workspace/home') / str(os.geteuid())
        with tempfile.TemporaryDirectory(prefix='native-database-owner-', dir=fixture_home) as name:
            root = Path(name)
            build = root / 'build'
            build.mkdir()
            build_payload_helper(build, 'sandbox-supervisor')
            pool = root / 'pool'
            account = pool / 'db/fixture'
            account.mkdir(parents=True)
            pool.chmod(0o3775)
            (pool / 'db').chmod(0o2770)
            account.chmod(0o2770)
            spec = importlib.util.spec_from_file_location('native_database_compiler',
                SEED / 'scripts/native/build-waybar-run.py')
            compiler = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(compiler)
            (build / 'source.nim').write_text(
                'import std/[os,posix]\n'
                'import native_session_account, native_persistent_resources\n'
                'try:\n'
                '  let account=DesktopAccount(uid: uint32(getuid()), gid: uint32(getgid()), name: paramStr(2))\n'
                '  ensureDatabaseState(paramStr(3),account,account.uid,account.gid,paramStr(1))\n'
                'except ValueError:quit(1)\n', encoding='utf-8')
            probe = compiler.build(build, 'sandbox-supervisor')
            env = compiler.environment(build)
            def run(status, user='fixture', app='qoredb'):
                result = subprocess.run([str(probe), str(pool), user, app], cwd=build, env=env,
                    capture_output=True, timeout=5)
                self.assertEqual(result.returncode, status, result.stderr)
            state = account / 'qoredb'
            run(0)
            paths = [state, *(state / leaf for leaf in ('cache', 'config', 'data', 'state'))]
            for path in paths:
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o700)
                self.assertEqual(path.stat().st_uid, os.getuid())
                self.assertEqual(path.stat().st_gid, os.getgid())
            record = state / 'config/existing'
            record.write_text('preserve')
            before = [(path.stat().st_ino, path.stat().st_ctime_ns) for path in paths]
            run(0)
            self.assertEqual(before, [(path.stat().st_ino, path.stat().st_ctime_ns) for path in paths])
            self.assertEqual(record.read_text(), 'preserve')
            (state / 'cache').chmod(0o750)
            run(0)
            self.assertEqual(stat.S_IMODE((state / 'cache').stat().st_mode), 0o700)
            account.chmod(0o777)
            run(1, app='never-created')
            self.assertFalse((account / 'never-created').exists())
            account.chmod(0o2770)
            (state / 'data').rmdir()
            unrelated = root / 'unrelated'
            unrelated.mkdir(mode=0o750)
            (state / 'data').symlink_to(unrelated, target_is_directory=True)
            run(1)
            self.assertEqual(stat.S_IMODE(unrelated.stat().st_mode), 0o750)
            self.assertEqual(list(unrelated.iterdir()), [])
            run(1, user='../outside')
            run(1, app='../outside')
            self.assertFalse((pool / 'outside').exists())


    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_specialized_state_creation_and_preservation(self):
        with tempfile.TemporaryDirectory(prefix='native-specialized-state-') as name:
            root = Path(name)
            home, runtime, build = (root / part for part in ('home', 'runtime', 'build'))
            for directory in (home, runtime, build):
                directory.mkdir(mode=0o700)
            prepare_runtime_resource_fixture(runtime, audio=True)
            seed = runtime / 'fixture-state-seed'
            seed.write_text('fixture defaults\n')
            seed.chmod(0o644)
            probe, env = build_persistent_resource_probe(build)
            def run(app, status):
                result = subprocess.run([str(probe), app, str(home), str(runtime)],
                    cwd=build, env=env, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, status, result.stderr)
                return json.loads(result.stdout) if status == 0 else None
            mounts = run('keepassxc', 0)
            config = home / '.config/keepassxc/keepassxc.ini'
            backups = home / 'Syncthing/keepassxc/backups'
            self.assertEqual(config.read_text(), 'fixture defaults\n')
            self.assertEqual(stat.S_IMODE(config.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(backups.stat().st_mode), 0o700)
            bind = str(backups.parent)
            self.assertTrue(any(mounts[i:i+3] == ['--bind', bind, bind]
                                for i in range(len(mounts))))
            config.write_text('existing state\n')
            inode = config.stat().st_ino
            seed.unlink()
            run('keepassxc', 0)
            self.assertEqual(config.read_text(), 'existing state\n')
            self.assertEqual(config.stat().st_ino, inode)
            config.unlink()
            run('keepassxc', 1)
            self.assertFalse(config.exists())
            self.assertEqual(list(config.parent.glob('.labwc-state-*')), [])
            seed.write_text('new defaults\n')
            seed.chmod(0o644)
            run('keepassxc', 0)
            log = home / '.local/share/TelegramDesktop/log.txt'
            run('telegram-desktop', 0)
            self.assertEqual(log.read_bytes(), b'')
            log.write_bytes(b'preserve log')
            inode = log.stat().st_ino
            log.chmod(0o640)
            run('telegram-desktop', 0)
            self.assertEqual(log.read_bytes(), b'preserve log')
            self.assertEqual(log.stat().st_ino, inode)
            self.assertEqual(stat.S_IMODE(log.stat().st_mode), 0o600)
            log.unlink()
            outside = root / 'outside'
            outside.write_text('unrelated')
            outside.chmod(0o644)
            for kind in ('symlink', 'hardlink', 'fifo', 'directory'):
                with self.subTest(kind=kind):
                    if kind == 'symlink':
                        log.symlink_to(outside)
                    elif kind == 'hardlink':
                        os.link(outside, log)
                    elif kind == 'fifo':
                        os.mkfifo(log)
                    else:
                        log.mkdir()
                    run('telegram-desktop', 1)
                    self.assertEqual(outside.read_text(), 'unrelated')
                    self.assertEqual(stat.S_IMODE(outside.stat().st_mode), 0o644)
                    if kind == 'directory':
                        log.rmdir()
                    else:
                        log.unlink()

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_obsidian_registry_is_bounded_and_preserves_existing_vaults(self):
        with tempfile.TemporaryDirectory(prefix='native-obsidian-registry-') as name:
            root = Path(name)
            home, runtime, build = (root / part for part in ('home', 'runtime', 'build'))
            for folder in (home, runtime, build):
                folder.mkdir(mode=0o700)
            prepare_runtime_resource_fixture(runtime, audio=True)
            vault = home / 'Syncthing/obsidian-md'
            vault.mkdir(parents=True, mode=0o750)
            registry = home / '.config/obsidian/obsidian.json'
            registry.parent.mkdir(parents=True, mode=0o750)
            registry.write_text(json.dumps({'frame': 'native', 'vaults': {
                'other': {'path': '/fixture/other', 'open': True, 'ts': 123}}}))
            probe, env = build_persistent_resource_probe(build)
            def run(status):
                result = subprocess.run([str(probe), 'obsidian', str(home), str(runtime)],
                    cwd=build, env=env, capture_output=True, timeout=5)
                self.assertEqual(result.returncode, status, result.stderr)
            run(0)
            identity = hashlib.sha256(str(vault).encode()).hexdigest()[:16]
            data = json.loads(registry.read_text())
            self.assertEqual(data['frame'], 'native')
            self.assertEqual(data['vaults']['other'], {'path': '/fixture/other', 'open': True, 'ts': 123})
            self.assertEqual(data['vaults'][identity]['path'], str(vault))
            self.assertNotIn('open', data['vaults'][identity])
            self.assertGreater(data['vaults'][identity]['ts'], 0)
            self.assertEqual(stat.S_IMODE(registry.stat().st_mode), 0o600)
            self.assertEqual(stat.S_IMODE(vault.stat().st_mode), 0o700)
            inode = registry.stat().st_ino
            content = registry.read_bytes()
            run(0)
            self.assertEqual(registry.stat().st_ino, inode)
            self.assertEqual(registry.read_bytes(), content)
            registry.write_text('{"vaults":{}}')
            run(0)
            self.assertTrue(json.loads(registry.read_text())['vaults'][identity]['open'])
            for bad in (b'{"vaults":{},"vaults":{}}', b'{"vaults":[]}',
                        b'{"vaults":{"bad":1}}', b'{' + b' ' * (1024*1024),
                        json.dumps({'vaults': {identity: {'path': '/other'}}}).encode()):
                with self.subTest(length=len(bad)):
                    registry.write_bytes(bad)
                    run(1)
                    self.assertEqual(registry.read_bytes(), bad)
                    self.assertEqual(list(registry.parent.glob('.labwc-obsidian-*')), [])
            registry.unlink()
            outside = root / 'outside.json'
            outside.write_text('{"vaults":{}}')
            for kind in ('symlink', 'hardlink', 'fifo'):
                if kind == 'symlink':
                    registry.symlink_to(outside)
                elif kind == 'hardlink':
                    os.link(outside, registry)
                else:
                    os.mkfifo(registry)
                run(1)
                self.assertEqual(outside.read_text(), '{"vaults":{}}')
                registry.unlink()
            run(1)
            self.assertFalse(registry.exists())

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_persistent_resource_discovery_and_creation(self):
        with tempfile.TemporaryDirectory(prefix='native-resource-owner-') as name:
            root = Path(name)
            build_payload_helper(root, 'sandbox-supervisor')
            home, runtime, outside = (root / part for part in ('home', 'runtime', 'outside'))
            for directory in (home, runtime, outside):
                directory.mkdir(mode=0o700)
            prepare_runtime_resource_fixture(runtime, audio=True)
            (home / '.local/share/pki/nssdb').mkdir(parents=True, mode=0o750)
            (home / '.local/share/pki/nssdb').chmod(0o750)
            (home / '.config/Codex').mkdir(parents=True, mode=0o750)
            (home / '.config/Codex').chmod(0o750)
            (home / '.config/tutanota-desktop').mkdir(mode=0o750)
            (home / '.config/tutanota-desktop').chmod(0o750)
            (home / '.config/user-dirs.dirs').write_text('fixture user directories')
            messaging = home / '.config/chromium/NativeMessagingHosts'
            messaging.mkdir(parents=True, mode=0o750)
            messaging.chmod(0o750)
            ordinary = home / '.config/Bitwarden'
            ordinary.mkdir(mode=0o750)
            ordinary.chmod(0o750)
            (home / 'linked').symlink_to(outside, target_is_directory=True)
            spec = importlib.util.spec_from_file_location('native_resource_compiler',
                SEED / 'scripts/native/build-waybar-run.py')
            compiler = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(compiler)
            (root / 'source.nim').write_text(
                'import std/[os,posix]\n'
                'import native_app_capabilities, native_app_plan, native_session_account, native_persistent_resources\n'
                'let home=paramStr(1)\n'
                'let runtime=paramStr(2)\n'
                'let account=DesktopAccount(uid: uint32(getuid()), gid: uint32(getgid()), name: "fixture", home: home, runtime: runtime)\n'
                'var profile=profileFor(scopeManaged,"chromium")\n'
                'profile.absoluteMounts = @[]\n'
                'let display=runtimeSocket(account,"wayland-7")\n'
                'let mounts = @[optionalSystemMarker,"--tmpfs",home,stateMarker,requiredSystemMarker,"--dir",runtime,"--chmod","0700",runtime,sharedMarker,runtimeMarker]\n'
                'let env = @["TMPDIR",runtime & "/labwc-chromium-tmp","WAYLAND_DISPLAY","wayland-7"]\n'
                'let resources=preparePersistentResources(profile,account,"persistent",mounts,env,display,account.uid,runtime & "/fixture-media")\n'
                'if paramCount()==3:\n'
                '  if paramStr(3)!="concurrent":quit(1)\n'
                '  ensurePersistentResources(resources,account)\n'
                '  quit(0)\n'
                'if display notin resources.mounts or runtime & "/pulse/native" notin resources.mounts:quit(1)\n'
                'if home & "/.pki/nssdb" in resources.mounts:quit(1)\n'
                'if home & "/.local/share/pki/nssdb" notin resources.mounts:quit(1)\n'
                'if dirExists(home & "/.cache/chromium"):quit(1)\n'
                'ensurePersistentResources(resources,account)\n'
                'if not dirExists(home & "/.cache/chromium"):quit(1)\n'
                'for app in ["chatgpt","bitwarden","tutanota"]:\n'
                '  var specialized=profileFor(scopeManaged,app)\n'
                '  specialized.absoluteMounts = @[]\n'
                '  if not specialized.nativePersistentState:quit(1)\n'
                '  let tmp=runtime & "/" & specialized.sharedTemp\n'
                '  let plan=preparePersistentResources(specialized,account,"persistent",mounts,@["TMPDIR",tmp,"WAYLAND_DISPLAY","wayland-7"],display,account.uid,runtime & "/fixture-media")\n'
                '  for path in specialized.persistentPaths:\n'
                '    if home & "/" & path notin plan.mounts:quit(1)\n'
                '  ensurePersistentResources(plan,account)\n'
                '  for path in specialized.persistentPaths:\n'
                '    if not dirExists(home & "/" & path):quit(1)\n'
                '  if not dirExists(tmp):quit(1)\n'
                'let codex=home & "/.config/Codex/"\n'
                'let first=openChatgptLock(account)\n'
                'let second=openChatgptLock(account)\n'
                'if not tryChatgptLock(first,true):quit(1)\n'
                'if tryChatgptLock(second,true) or tryChatgptLock(second,false):quit(1)\n'
                'verifyChatgptLock(account,first)\n'
                'createSymlink("/fixture/never-follow",codex & "SingletonSocket")\n'
                'writeFile(codex & "SingletonLock","invalid regular file")\n'
                'var refused=false\n'
                'try:cleanChatgptSingletons(account,first)\n'
                'except ValueError:refused=true\n'
                'if not refused or not symlinkExists(codex & "SingletonSocket"):quit(1)\n'
                'removeFile(codex & "SingletonLock")\n'
                'createSymlink("fixture-cookie",codex & "SingletonCookie")\n'
                'createSymlink("fixture-lock",codex & "SingletonLock")\n'
                'cleanChatgptSingletons(account,first)\n'
                'for name in ["SingletonSocket","SingletonCookie","SingletonLock"]:\n'
                '  if symlinkExists(codex & name):quit(1)\n'
                'if not tryChatgptLock(first,false) or not tryChatgptLock(second,false):quit(1)\n'
                'createSymlink("live",codex & "SingletonSocket")\n'
                'refused=false\n'
                'try:cleanChatgptSingletons(account,first)\n'
                'except ValueError:refused=true\n'
                'if not refused or not symlinkExists(codex & "SingletonSocket"):quit(1)\n'
                'discard posix.close(first)\n'
                'discard posix.close(second)\n'
                'let lock=runtime & "/labwc-chatgpt-launch.lock"\n'
                'removeFile(lock)\n'
                'createSymlink(home & "/.config/Codex",lock)\n'
                'refused=false\n'
                'try:discard openChatgptLock(account)\n'
                'except ValueError:refused=true\n'
                'if not refused:quit(1)\n'
                'removeFile(lock)\n'
                'var bad=profile\n'
                'bad.id="fixture"\n'
                'bad.persistentPaths = @["linked/escape"]\n'
                'let invalid=preparePersistentResources(bad,account,"persistent",mounts,env,display,account.uid,runtime & "/fixture-media")\n'
                'try:\n'
                '  ensurePersistentResources(invalid,account)\n'
                '  quit(1)\n'
                'except ValueError:discard\n'
                'try:\n'
                '  discard preparePersistentResources(profile,account,"privacy",mounts,env,display,account.uid,runtime & "/fixture-media")\n'
                '  quit(1)\n'
                'except ValueError:discard\n'
                'quit(0)\n', encoding='utf-8')
            probe = compiler.build(root, 'sandbox-supervisor')
            result = subprocess.run([str(probe), str(home), str(runtime)], cwd=root,
                                    env=compiler.environment(root), capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertFalse((home / '.pki').exists())
            self.assertFalse((outside / 'escape').exists())
            self.assertEqual(stat.S_IMODE((home / '.local/share/pki/nssdb').stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE((runtime / 'labwc-chromium-tmp').stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((home / '.config/Codex').stat().st_mode), 0o750)
            self.assertEqual(stat.S_IMODE((home / '.config/tutanota-desktop').stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(messaging.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE((home / '.config/autostart').stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(ordinary.stat().st_mode), 0o750)
            for app in ('chatgpt', 'bitwarden', 'tutanota'):
                self.assertEqual(stat.S_IMODE((runtime / f'labwc-{app}-tmp').stat().st_mode), 0o700)

            # Competing first launches share the same application runtime.
            # Exercise cold directory creation without mounting or running
            # any browser. All children are bounded and reaped in the guest.
            race_home = root / 'concurrent-home'
            race_runtime = root / 'concurrent-runtime'
            race_home.mkdir(mode=0o700)
            race_runtime.mkdir(mode=0o700)
            prepare_runtime_resource_fixture(race_runtime, audio=True)
            children = []
            deadline = time.monotonic() + 10
            try:
                for _ in range(8):
                    children.append(subprocess.Popen(
                        [str(probe), str(race_home), str(race_runtime), 'concurrent'],
                        cwd=root, env=compiler.environment(root),
                        stdout=subprocess.PIPE, stderr=subprocess.PIPE))
                for child in children:
                    _, errors = child.communicate(timeout=max(0.1, deadline - time.monotonic()))
                    self.assertEqual(child.returncode, 0, errors)
            finally:
                for child in children:
                    if child.poll() is None:
                        child.kill()
                for child in children:
                    child.communicate(timeout=2)
            shared = race_runtime / 'labwc-chromium-tmp'
            self.assertTrue(shared.is_dir())
            self.assertEqual(stat.S_IMODE(shared.stat().st_mode), 0o700)
            self.assertFalse(shared.is_symlink())

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_named_parent_contract_and_owned_child_retirement(self):
        with tempfile.TemporaryDirectory(prefix='native-named-owner-') as name:
            root = Path(name)
            executable = build_payload_helper(root, 'sandbox-supervisor')
            # Production self-test admits an actual named command and rejects
            # malformed packet fields. No namespaces or applications are run.
            result = subprocess.run([str(executable), '--installer-self-test'],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            # Exercise the actual child/pidfd and polling modules against an
            # inert direct child. No host service or managed payload is used.
            spec = importlib.util.spec_from_file_location('native_owner_compiler',
                SEED / 'scripts/native/build-waybar-run.py')
            compiler = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(compiler)
            (root / 'source.nim').write_text(
                'import std/[os,posix]\n'
                'import native_sandbox_process, native_deadlines\n'
                'var child=spawnOwned(@["/usr/bin/sleep","30"], @["PATH=/usr/bin:/bin"], [], false)\n'
                'if pollUntil([child.monitor],0)!=0: quit(1)\n'
                '# Inert proc-metadata fixture: no real namespace or lease creation.\n'
                'let fixture=getCurrentDir() & "/proc-fixture"\n'
                'let target=fixture & "/" & $child.pid\n'
                'createDir(fixture & "/self/ns")\n'
                'createDir(target & "/ns")\n'
                'writeFile(target & "/status","NSpid: 100 1\\n")\n'
                'writeFile(fixture & "/self/ns/pid","parent")\n'
                'writeFile(target & "/ns/pid","child")\n'
                'for name in ["mnt","user","ipc","uts"]:\n'
                '  writeFile(fixture & "/self/ns/" & name,"parent")\n'
                '  writeFile(target & "/ns/" & name,"child")\n'
                'writeFile(fixture & "/self/ns/net","parent")\n'
                'createHardlink(fixture & "/self/ns/net",target & "/ns/net")\n'
                'var init, net = -1.cint\n'
                'for online in [false,true]:\n'
                '  var rejected=false\n'
                '  try: pinInit(fixture,child.pid,online,init,net)\n'
                '  except ValueError: rejected=true\n'
                '  if not rejected or init>=0 or net>=0: quit(1)\n'
                'pinInit(fixture,child.pid,false,init,net,true)\n'
                'if init<0 or net>=0: quit(1)\n'
                'closeOwned(init)\n'
                'var rejectedShared=false\n'
                'try: pinInit(fixture,child.pid,true,init,net,true)\n'
                'except ValueError: rejectedShared=true\n'
                'if not rejectedShared or init>=0 or net>=0: quit(1)\n'
                'removeFile(target & "/ns/net")\n'
                'writeFile(target & "/ns/net","child")\n'
                'for online in [false,true]:\n'
                '  pinInit(fixture,child.pid,online,init,net)\n'
                '  if init<0 or ((net>=0)!=online): quit(1)\n'
                '  closeOwned(init)\n'
                '  closeOwned(net)\n'
                'rejectedShared=false\n'
                'try: pinInit(fixture,child.pid,false,init,net,true)\n'
                'except ValueError: rejectedShared=true\n'
                'if not rejectedShared or init>=0 or net>=0: quit(1)\n'
                '# Reject each shared or absent required namespace independently.\n'
                'for name in ["pid","mnt","user","ipc","uts","net"]:\n'
                '  let parent=fixture & "/self/ns/" & name\n'
                '  let member=target & "/ns/" & name\n'
                '  removeFile(member)\n'
                '  createHardlink(parent,member)\n'
                '  for online in [false,true]:\n'
                '    var rejected=false\n'
                '    try: pinInit(fixture,child.pid,online,init,net)\n'
                '    except ValueError: rejected=true\n'
                '    if not rejected or init>=0 or net>=0: quit(1)\n'
                '  removeFile(member)\n'
                '  var rejected=false\n'
                '  try: pinInit(fixture,child.pid,false,init,net)\n'
                '  except ValueError: rejected=true\n'
                '  if not rejected or init>=0 or net>=0: quit(1)\n'
                '  writeFile(member,"child")\n'
                'pinInit(fixture,child.pid,true,init,net)\n'
                'if init<0 or net<0: quit(1)\n'
                'closeOwned(init)\n'
                'closeOwned(net)\n'
                'if not retireChild(child): quit(1)\n'
                'if child.pid>1 or child.monitor>=0: quit(1)\n'
                'var complete=spawnOwned(@["/usr/bin/true"], @["PATH=/usr/bin:/bin"], [], false)\n'
                'if waitChild(complete,deadlineAfter(2000))!=0: quit(1)\n'
                'if complete.pid>1 or complete.monitor>=0: quit(1)\n'
                '# Inject lost wait ownership: cleanup must remain uncertain.\n'
                'var lost=spawnOwned(@["/usr/bin/true"], @["PATH=/usr/bin:/bin"], [], false)\n'
                'if pollUntil([lost.monitor],deadlineAfter(2000))==0: quit(1)\n'
                'var status:cint\n'
                'if waitpid(Pid(lost.pid),status,0)!=Pid(lost.pid): quit(1)\n'
                'if reapChild(lost)!= -2 or retireChild(lost): quit(1)\n'
                'if retireChildUntil(lost,deadlineAfter(100)) or signalOwned(lost,SIGKILL): quit(1)\n'
                'quit(0)\n', encoding='utf-8')
            probe = compiler.build(root, 'sandbox-supervisor')
            result = subprocess.run([str(probe)], cwd=root, env=compiler.environment(root),
                                    capture_output=True, timeout=8)
            self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_proxy_owner_parallel_readiness_and_bounded_retirement(self):
        with tempfile.TemporaryDirectory(prefix='native-proxy-owner-') as name:
            root = Path(name)
            executable = build_payload_helper(root, 'sandbox-supervisor')
            self.assertEqual(subprocess.run([str(executable), '--installer-self-test'],
                             capture_output=True, timeout=5).returncode, 0)
            spec = importlib.util.spec_from_file_location('proxy_owner_compiler',
                SEED / 'scripts/native/build-waybar-run.py')
            compiler = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(compiler)
            launcher = root / 'inert-proxy'
            launcher.write_text(
                '#!/usr/bin/python3 -IB\nimport os, socket, sys\n'
                'fd, root, name = int(sys.argv[1]), sys.argv[2], sys.argv[3]\n'
                'os.umask(0o077)\n'
                'with socket.socket(fileno=fd) as channel, socket.socket(socket.AF_UNIX) as endpoint:\n'
                '    endpoint.bind(os.path.join(root, name))\n'
                '    endpoint.listen()\n'
                '    channel.sendall(b"1")\n'
                '    assert channel.recv(1) == b""\n'
                '    os.unlink(os.path.join(root, name))\n')
            launcher.chmod(0o700)
            sockets = root / 'sockets'
            sockets.mkdir(mode=0o700)
            (root / 'source.nim').write_text(
                'import std/[os,posix]\n'
                'import native_dbus_proxy,native_dbus_lifecycle,native_sandbox_process,native_deadlines\n'
                'let args=commandLineParams()\n'
                'let paths=ProxyPaths(binary: "/fixture/proxy", sessionSocket: "/fixture/session", systemSocket: "/fixture/system")\n'
                'var proxies:seq[OwnedProxy]\n'
                'for name in ["session-bus","system-bus"]:\n'
                '  let address=if name=="session-bus": "unix:path=/fixture/session" else: "unix:path=/fixture/system"\n'
                '  proxies.add(startOwnedProxy(ProxySpec(root: args[1], name: name, address: address),paths,args[0],@["PATH=/usr/bin:/bin"]))\n'
                'let deadline=deadlineAfter(5000)\n'
                'for proxy in proxies.mitems:\n'
                '  if pollUntil([proxy.lifecycle],deadline)==0: quit(1)\n'
                '  admitReadiness(proxy,uint32(getuid()))\n'
                '  verifyReady(proxy,uint32(getuid()))\n'
                'if not stopOwnedProxies(proxies,uint32(getuid())): quit(1)\n'
                'for proxy in proxies:\n'
                '  if not proxy.retired or proxy.lifecycle>=0 or proxy.child.monitor>=0: quit(1)\n'
                'quit(0)\n', encoding='utf-8')
            probe = compiler.build(root, 'sandbox-supervisor')
            result = subprocess.run([str(probe), str(launcher), str(sockets)], cwd=root,
                                    env=compiler.environment(root), capture_output=True, timeout=15)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(list(sockets.iterdir()), [])

    def test_native_parent_handoff_keeps_resource_owner_and_closes_descriptors(self):
        for spawn_fails in (False, True):
            with self.subTest(spawn_fails=spawn_fails), tempfile.TemporaryDirectory() as name:
                captured = []
                process = mock.Mock()
                process.wait.return_value = 37
                process.poll.return_value = 37
                def spawn(argv, **kwargs):
                    self.assertEqual(argv[0], supervisor.NATIVE_SUPERVISOR)
                    self.assertEqual(len(argv), 3)
                    packet, parent = map(int, argv[1:])
                    self.assertNotIn('private-fixture-value', argv)
                    captured.extend(kwargs['pass_fds'])
                    self.assertCountEqual(captured, [packet, parent])
                    data = os.pread(packet, 1024 * 1024, 0)
                    self.assertIn(b'named-supervisor-v6\0chromium\0launch\0persistent\0/home/fixture\0', data)
                    self.assertNotIn(b'--talk=org.freedesktop.Notifications\0', data)
                    self.assertIn(b'private-fixture-value\0', data)
                    self.assertTrue(data.endswith(b'--\0literal\0\0'))
                    if spawn_fails:
                        raise OSError('inert spawn failure')
                    return process
                with mock.patch.object(supervisor, 'require_root_owned_executable', side_effect=lambda label, path: path), \
                        mock.patch.object(supervisor.subprocess, 'Popen', side_effect=spawn):
                    payload = ['/usr/bin/chromium', '--', 'literal', '']
                    args = dict(named_plan=('chromium', 'launch', 'persistent'),
                                environment={'FIXTURE_VALUE': 'private-fixture-value'},
                                chdir='/home/fixture')
                    if spawn_fails:
                        with self.assertRaises(SystemExit):
                            supervisor.run_native_named_sandbox(payload, **args)
                    else:
                        self.assertEqual(supervisor.run_native_named_sandbox(payload, **args), 37)
                self.assertEqual(len(captured), 2)
                for fd in captured:
                    with self.assertRaises(OSError):
                        os.fstat(fd)

    def test_named_supervisor_seals_and_closes_argument_descriptor(self):
        for spawn_fails in (False, True):
            with self.subTest(spawn_fails=spawn_fails), tempfile.TemporaryDirectory() as name:
                path = Path(name) / 'pid.fixture'
                path.write_bytes(b'fixture')
                pidfd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                process = mock.Mock(pid=1234)
                process.poll.return_value = None
                captured = []

                def spawn(argv, **kwargs):
                    self.assertEqual(argv[:2], [supervisor.STARTUP_GATE_HELPER, '--prepare-sandbox'])
                    self.assertEqual(argv[3:], ['/usr/bin/bwrap'])
                    self.assertNotIn('private-fixture-value', argv)
                    fd = int(argv[2])
                    captured.append(fd)
                    self.assertIn(fd, kwargs['pass_fds'])
                    self.assertFalse(os.get_inheritable(fd))
                    data = os.pread(fd, 1024 * 1024, 0)
                    self.assertIn(b'--setenv\0FIXTURE_VALUE\0private-fixture-value\0', data)
                    self.assertIn(b'--named-normal\0', data)
                    self.assertTrue(data.endswith(b'--\0literal-operand\0\0'))
                    if spawn_fails:
                        raise OSError('inert spawn failure')
                    return process

                try:
                    with mock.patch.object(supervisor.subprocess, 'Popen', side_effect=spawn), \
                            mock.patch.object(supervisor, '_read_bwrap_sandbox_pid', return_value=1234), \
                            mock.patch.object(supervisor, 'pin_sandbox_init', return_value=pidfd), \
                            mock.patch.object(supervisor, '_stop_subprocess'), \
                            mock.patch.object(supervisor.signal, 'pidfd_send_signal'), \
                            mock.patch.object(supervisor.os, 'write') as release, \
                            mock.patch.object(supervisor, 'wait_for_payload', return_value=37):
                        command = ['/usr/bin/bwrap', '--setenv', 'FIXTURE_VALUE', 'private-fixture-value']
                        payload = ['/usr/bin/chromium', '--', 'literal-operand', '']
                        if spawn_fails:
                            with self.assertRaises(SystemExit):
                                supervisor.run_veth_sandbox(command, payload, name, (), app='chromium',
                                    network=False, named_plan=('chromium', 'launch', 'persistent'))
                            release.assert_not_called()
                        else:
                            self.assertEqual(supervisor.run_veth_sandbox(command, payload, name, (), app='chromium',
                                network=False, named_plan=('chromium', 'launch', 'persistent')), 37)
                            self.assertEqual(release.call_count, 2)
                    self.assertEqual(len(captured), 1)
                    with self.assertRaises(OSError):
                        os.fstat(captured[0])
                finally:
                    if spawn_fails:
                        os.close(pidfd)

    def test_sandbox_wrapper_forwards_shutdown_policy_and_callbacks_to_real_signature(self):
        command = ['/usr/bin/bwrap', '--unshare-all', '--proc', '/proc']
        payload = ['/usr/bin/chromium']
        precheck, runtime_check, deadline, failure = (mock.Mock() for _ in range(4))
        for graceful in (False, True):
            with self.subTest(graceful=graceful), mock.patch.object(
                    supervisor, 'run_veth_sandbox', autospec=True, return_value=37) as launch:
                self.assertEqual(sandbox.run_veth_sandbox(
                    command, payload, '/fixture', (7,), app='chromium',
                    pre_payload_check=precheck, runtime_check=runtime_check,
                    cleanup_deadline=deadline, cleanup_failure=failure,
                    network=False, graceful_shutdown=graceful), 37)
                launch.assert_called_once_with(
                    command, payload, '/fixture', (7,), app='chromium',
                    pre_payload_check=precheck, runtime_check=runtime_check,
                    cleanup_deadline=deadline, cleanup_failure=failure,
                    network=False, graceful_shutdown=graceful)
        with mock.patch.object(supervisor, 'run_veth_sandbox', autospec=True, return_value=0) as launch:
            self.assertEqual(sandbox.run_veth_sandbox(command, payload, '/fixture', (), app='keepassxc'), 0)
            self.assertFalse(launch.call_args.kwargs['graceful_shutdown'])
            self.assertTrue(launch.call_args.kwargs['network'])

    def test_readiness_supports_high_descriptors_and_peer_hangup(self):
        reader, writer = os.pipe()
        high = None
        try:
            try:
                high = fcntl.fcntl(reader, fcntl.F_DUPFD_CLOEXEC, 1024)
            except OSError:
                self.skipTest("isolated fixture descriptor limit is below 1025")
            self.assertEqual(client.poll_readable((high,), 0), set())
            os.write(writer, b'x')
            self.assertEqual(client.poll_readable((high,), 0.01), {high})
            self.assertEqual(os.read(high, 1), b'x')
            os.close(writer)
            writer = None
            self.assertEqual(client.poll_readable((high,), 0), {high})
            os.close(high)
            closed, high = high, None
            with self.assertRaises(OSError):
                client.poll_readable((closed,), 0)
        finally:
            os.close(reader)
            if writer is not None:
                os.close(writer)
            if high is not None:
                os.close(high)

    def test_native_wait_observes_child_exit_without_polling(self):
        with subprocess.Popen([sys.executable, '-I', '-B', '-c', 'raise SystemExit(37)']) as process:
            self.assertEqual(supervisor.wait_for_payload(process, None), 37)

    def test_native_wait_observes_payload_exit_with_a_live_lease(self):
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        lease = object.__new__(client.Lease)
        lease.socket = left
        lease.retry_at = None
        opened = []
        native_open = os.pidfd_open
        with subprocess.Popen([sys.executable, '-I', '-B', '-c',
                               'import sys; sys.stdin.buffer.read(1); raise SystemExit(37)'],
                              stdin=subprocess.PIPE) as process:
            def open_then_release(pid):
                descriptor = native_open(pid)
                opened.append(descriptor)
                process.stdin.write(b'x')
                process.stdin.flush()
                return descriptor
            try:
                with mock.patch.object(supervisor.os, 'pidfd_open', side_effect=open_then_release):
                    self.assertEqual(supervisor.wait_for_payload(process, lease), 37)
                self.assertEqual(len(opened), 1)
                with self.assertRaises(OSError):
                    os.fstat(opened[0])
            finally:
                process.stdin.close()
                if process.poll() is None:
                    process.terminate()
                process.wait(timeout=3)
                left.close()
                right.close()

    def test_required_proxy_exit_wakes_named_payload_wait_even_when_offline(self):
        for completed in (False, True):
            with self.subTest(completed=completed), tempfile.TemporaryDirectory() as name:
                path = Path(name) / 'pid.fixture'
                path.write_bytes(b'fixture')
                payload_fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                proxy_fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                process, proxy = mock.Mock(pid=1234), mock.Mock(pid=1235)
                process.poll.return_value = None
                process.wait.return_value = 37
                proxy.poll.return_value = 9
                try:
                    with mock.patch.object(supervisor.os, 'pidfd_open', return_value=payload_fd), \
                            mock.patch.object(supervisor, 'poll_readable',
                                return_value={proxy_fd, payload_fd} if completed else {proxy_fd}) as wait:
                        if completed:
                            self.assertEqual(supervisor.wait_for_payload(process, None,
                                required_children={proxy_fd: proxy}), 37)
                            proxy.poll.assert_not_called()
                        else:
                            with self.assertRaises(SystemExit):
                                supervisor.wait_for_payload(process, None, required_children={proxy_fd: proxy})
                            proxy.poll.assert_called_once()
                        wait.assert_called_once_with([payload_fd, proxy_fd], None)
                    with self.assertRaises(OSError):
                        os.fstat(payload_fd)
                    os.fstat(proxy_fd)  # remains owned by the outer transaction
                finally:
                    os.close(proxy_fd)

    def test_required_proxy_failure_before_release_keeps_payload_blocked(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'pid.fixture'
            path.write_bytes(b'fixture')
            pidfd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            proxyfd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            process, proxy = mock.Mock(pid=1234), mock.Mock(pid=1235)
            process.poll.return_value = None
            proxy.poll.side_effect = [None, 9]
            with mock.patch.object(supervisor.subprocess, 'Popen', return_value=process), \
                    mock.patch.object(supervisor, '_read_bwrap_sandbox_pid', return_value=1234), \
                    mock.patch.object(supervisor, 'pin_sandbox_init', return_value=pidfd), \
                    mock.patch.object(supervisor.os, 'pidfd_open', return_value=proxyfd), \
                    mock.patch.object(supervisor, 'poll_readable', return_value={proxyfd}), \
                    mock.patch.object(supervisor.os, 'write') as release, \
                    mock.patch.object(supervisor.signal, 'pidfd_send_signal') as stop, \
                    mock.patch.object(supervisor, '_stop_subprocess'):
                with self.assertRaises(SystemExit):
                    supervisor.run_veth_sandbox(['/usr/bin/bwrap'], ['app'], name, (), app='fixture',
                        network=False, named_plan=('fixture', 'launch', 'persistent'),
                        required_proxies=(proxy,))
                release.assert_not_called()
                stop.assert_called_once_with(pidfd, signal.SIGKILL)
            for descriptor in (pidfd, proxyfd):
                with self.assertRaises(OSError):
                    os.fstat(descriptor)

    def test_payload_exit_during_native_reconnect_does_not_wait_for_worker(self):
        with tempfile.TemporaryDirectory() as name:
            path = Path(name) / 'fixture'
            path.write_bytes(b'fixture')
            fd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
            process = mock.Mock(pid=1234)
            process.poll.return_value = None
            process.wait.return_value = 37
            lease = object.__new__(client.NativeLease)
            lease.socket, lease.namespace_fd, lease.retry_at = None, 21, 0
            lease.app, lease.address = 'fixture-browser', '10.203.0.2'
            lease._attempt = None
            attempt = mock.Mock()
            attempt.readers.return_value = [17, 18]
            attempt.remaining.return_value = 12
            with mock.patch.object(client, '_NativeLeaseAttempt', return_value=attempt), \
                    mock.patch.object(supervisor.os, 'pidfd_open', return_value=fd), \
                    mock.patch.object(supervisor, 'poll_readable', return_value={fd}) as wait:
                self.assertEqual(supervisor.wait_for_payload(process, lease), 37)
                wait.assert_called_once_with([fd, 17, 18], 12)
                attempt.progress.assert_not_called()
            # Outer namespace owner cancels the pending worker on teardown.
            lease.namespace_fd = None
            lease.close()
            attempt.close.assert_called_once()
            with self.assertRaises(OSError):
                os.fstat(fd)

    def test_payload_wait_survives_broker_loss_until_normal_process_exit(self):
        descriptor = os.open('/dev/null', os.O_RDONLY | os.O_CLOEXEC)
        process = mock.Mock(pid=1234)
        process.poll.return_value = None
        process.wait.return_value = 37
        lease = mock.Mock(socket=mock.Mock())
        lease.retry_timeout.return_value = None
        def disconnected():
            lease.socket = None
            lease.retry_timeout.return_value = 5
        lease.maintain.side_effect = disconnected
        with mock.patch.object(supervisor.os, 'pidfd_open', return_value=descriptor), \
                mock.patch.object(supervisor, 'poll_readable', return_value={descriptor}) as wait:
            self.assertEqual(supervisor.wait_for_payload(process, lease), 37)
        wait.assert_called_once_with([descriptor], 5)
        lease.check.assert_not_called()
        process.terminate.assert_not_called()
        with self.assertRaises(OSError):
            os.fstat(descriptor)

    def test_offline_payload_is_gated_and_its_namespace_is_reaped_without_a_lease(self):
        process = mock.Mock()
        process.poll.side_effect = [None, 0]
        pidfd = os.open("/dev/null", os.O_RDONLY)
        with mock.patch.object(supervisor.subprocess, "Popen", return_value=process), \
                mock.patch.object(supervisor, "_read_bwrap_sandbox_pid", return_value=1234), \
                mock.patch.object(supervisor, "pin_sandbox_init", return_value=pidfd), \
                mock.patch.object(client.Lease, "for_pid") as acquire, \
                mock.patch.object(supervisor.os, "write", return_value=1) as release, \
                mock.patch.object(supervisor.signal, "pidfd_send_signal") as stop, \
                mock.patch.object(supervisor, "_stop_subprocess"):
            self.assertEqual(supervisor.run_veth_sandbox(["bwrap"], ["app"], "/unused", (), app="keepassxc", network=False), 0)
        acquire.assert_not_called()
        self.assertEqual(release.call_count, 2)
        stop.assert_called_once_with(pidfd, supervisor.signal.SIGKILL)

    def test_named_supervisor_requires_native_lease_without_legacy_fallback(self):
        for fail_acquire in (False, True):
            with self.subTest(fail_acquire=fail_acquire):
                process = mock.Mock()
                process.poll.return_value = None
                process.wait.return_value = 37
                lease = mock.Mock()
                with tempfile.TemporaryDirectory() as name:
                    path = Path(name) / 'pid.fixture'
                    path.write_bytes(b'fixture')
                    pidfd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                    with mock.patch.object(supervisor.subprocess, 'Popen', return_value=process), \
                            mock.patch.object(supervisor, '_read_bwrap_sandbox_pid', return_value=1234), \
                            mock.patch.object(supervisor, 'pin_sandbox_init', return_value=pidfd), \
                            mock.patch.object(client.NativeLease, 'for_pid',
                                side_effect=ValueError('rejected') if fail_acquire else None,
                                return_value=lease) as acquire, \
                            mock.patch.object(client.Lease, 'for_pid', side_effect=AssertionError('legacy fallback')), \
                            mock.patch.object(supervisor.os, 'write') as release, \
                            mock.patch.object(supervisor.signal, 'pidfd_send_signal') as stop, \
                            mock.patch.object(supervisor, '_stop_subprocess'), \
                            mock.patch.object(supervisor, 'wait_for_payload', return_value=37):
                        if fail_acquire:
                            with self.assertRaises(SystemExit):
                                supervisor.run_veth_sandbox(['/usr/bin/bwrap'], ['app'], name, (), app='fixture-browser',
                                    named_plan=('fixture-browser', 'launch', 'persistent'))
                            release.assert_not_called()
                        else:
                            self.assertEqual(supervisor.run_veth_sandbox(['/usr/bin/bwrap'], ['app'], name, (), app='fixture-browser',
                                named_plan=('fixture-browser', 'launch', 'persistent')), 37)
                            self.assertEqual(release.call_count, 2)
                            lease.close.assert_called_once()
                        acquire.assert_called_once_with(1234, 'fixture-browser')
                        stop.assert_called_once_with(pidfd, signal.SIGKILL)
                    with self.assertRaises(OSError):
                        os.fstat(pidfd)

    def test_compatibility_supervisor_uses_native_lease_without_named_gate_or_fallback(self):
        for app in ('discord', 'zoom'):
            for fail_acquire in (False, True):
                with self.subTest(app=app, fail_acquire=fail_acquire):
                    process = mock.Mock()
                    process.poll.return_value = None
                    process.wait.return_value = 37
                    lease = mock.Mock()
                    with tempfile.TemporaryDirectory() as name:
                        path = Path(name) / 'pid.fixture'
                        path.write_bytes(b'fixture')
                        pidfd = os.open(path, os.O_RDONLY | os.O_CLOEXEC)
                        with mock.patch.object(supervisor.subprocess, 'Popen', return_value=process) as spawn, \
                                mock.patch.object(supervisor, '_read_bwrap_sandbox_pid', return_value=1234), \
                                mock.patch.object(supervisor, 'pin_sandbox_init', return_value=pidfd), \
                                mock.patch.object(client.NativeLease, 'for_pid',
                                    side_effect=ValueError('rejected') if fail_acquire else None,
                                    return_value=lease) as acquire, \
                                mock.patch.object(client.Lease, 'for_pid', side_effect=AssertionError('legacy fallback')), \
                                mock.patch.object(supervisor.os, 'write') as release, \
                                mock.patch.object(supervisor.signal, 'pidfd_send_signal') as stop, \
                                mock.patch.object(supervisor, '_stop_subprocess'), \
                                mock.patch.object(supervisor, 'wait_for_payload', return_value=37):
                            if fail_acquire:
                                with self.assertRaises(SystemExit):
                                    supervisor.run_veth_sandbox(['/usr/bin/bwrap'], ['app'], name, (), app=app)
                                release.assert_not_called()
                            else:
                                self.assertEqual(supervisor.run_veth_sandbox(['/usr/bin/bwrap'], ['app'],
                                    name, (), app=app), 37)
                                self.assertEqual(release.call_count, 2)
                                lease.close.assert_called_once()
                            command = spawn.call_args.args[0]
                            self.assertIn('--compat-normal', command)
                            self.assertNotIn('--named-normal', command)
                            acquire.assert_called_once_with(1234, app)
                            stop.assert_called_once_with(pidfd, signal.SIGKILL)
                        with self.assertRaises(OSError):
                            os.fstat(pidfd)

    def test_failed_network_kills_pinned_init_before_closing_release_fds(self):
        events = []
        sandbox = mock.Mock()
        sandbox.poll.return_value = None
        pidfd = os.open("/dev/null", os.O_RDONLY)
        original_close = supervisor.close_file_descriptor
        def close(fd):
            events.append(("close", fd))
            original_close(fd)
        with mock.patch.object(supervisor.subprocess, "Popen", return_value=sandbox), \
                mock.patch.object(supervisor, "_read_bwrap_sandbox_pid", return_value=1234), \
                mock.patch.object(supervisor, "pin_sandbox_init", return_value=pidfd), \
                mock.patch.object(client.Lease, "for_pid", side_effect=ValueError("rejected")), \
                mock.patch.object(supervisor.signal, "pidfd_send_signal", side_effect=lambda *a: events.append(("kill", a))), \
                mock.patch.object(supervisor, "close_file_descriptor", side_effect=close), \
                mock.patch.object(supervisor, "_stop_subprocess") as stop, \
                mock.patch.object(supervisor.os, "write") as release, self.assertRaises(SystemExit):
            supervisor.run_veth_sandbox(["/usr/bin/bwrap"], ["/usr/bin/true"], "/unused", (), app="codex")
        stop.assert_called_once_with(sandbox)
        release.assert_not_called()
        kill_index = next(i for i,item in enumerate(events) if item[0] == "kill")
        self.assertTrue(all(i > kill_index for i,item in enumerate(events) if item == ("close", pidfd)))

    def test_runtime_network_pause_does_not_stop_the_payload(self):
        process = mock.Mock()
        process.poll.return_value = None
        process.wait.return_value = 37
        lease = mock.Mock()
        pidfd = os.open('/dev/null', os.O_RDONLY)
        with mock.patch.object(supervisor.subprocess, 'Popen', return_value=process), \
                mock.patch.object(supervisor, '_read_bwrap_sandbox_pid', return_value=1234), \
                mock.patch.object(supervisor, 'pin_sandbox_init', return_value=pidfd), \
                mock.patch.object(client.Lease, 'for_pid', return_value=lease), \
                mock.patch.object(supervisor.signal, 'pidfd_send_signal'), \
                mock.patch.object(supervisor.os, 'write'), \
                mock.patch.object(supervisor, '_stop_subprocess'):
            self.assertEqual(supervisor.run_veth_sandbox(['/usr/bin/bwrap'], ['/usr/bin/true'],
                '/unused', (), app='codex', runtime_check=mock.Mock()), 37)
        lease.check.assert_called_once()  # Strict startup acknowledgment.
        lease.maintain.assert_called_once()  # Runtime recovery does not throw for broker loss.
        lease.close.assert_called_once()

    def test_normal_payload_exit_ends_pinned_namespace_before_releasing_network(self):
        events = []
        process = mock.Mock()
        process.poll.side_effect = [None, 0]
        lease = mock.Mock()
        lease.close.side_effect = lambda: events.append("lease-close")
        pidfd = os.open("/dev/null", os.O_RDONLY)
        with mock.patch.object(supervisor.subprocess, "Popen", return_value=process), \
                mock.patch.object(supervisor, "_read_bwrap_sandbox_pid", return_value=1234), \
                mock.patch.object(supervisor, "pin_sandbox_init", return_value=pidfd), \
                mock.patch.object(client.Lease, "for_pid", return_value=lease), \
                mock.patch.object(supervisor.os, "write"), \
                mock.patch.object(supervisor.signal, "pidfd_send_signal", side_effect=lambda *args: events.append("namespace-stop")) as stop, \
                mock.patch.object(supervisor, "_stop_subprocess"):
            self.assertEqual(supervisor.run_veth_sandbox(["bwrap"], ["app"], "/unused", (), app="mpv"), 0)
        stop.assert_called_once_with(pidfd, supervisor.signal.SIGKILL)
        self.assertEqual(events, ["namespace-stop", "lease-close"])

    def test_requested_shutdown_waits_only_for_an_authorized_payload_before_namespace_cleanup(self):
        for outcome in ('exit', 'timeout', 'setup-stop', 'lease-loss'):
            with self.subTest(outcome=outcome):
                events = []
                handlers = {}
                process = mock.Mock()
                process.poll.return_value = None
                lease = mock.Mock()
                lease.close.side_effect = lambda: events.append('lease-close')
                pidfd = os.open('/dev/null', os.O_RDONLY)
                original_mask = signal.pthread_sigmask(signal.SIG_BLOCK, ())

                def wait(timeout):
                    self.assertEqual(timeout, supervisor.PROCESS_GRACEFUL_STOP_TIMEOUT_SECONDS)
                    events.append('graceful-wait')
                    if outcome == 'timeout':
                        raise subprocess.TimeoutExpired('fixture', timeout)
                    return 0

                process.wait.side_effect = wait
                def interrupted(*args):
                    if outcome == 'lease-loss':
                        raise RuntimeError('lease lost')
                    handlers[signal.SIGINT](signal.SIGINT, None)

                def register(signum, handler):
                    previous = handlers.get(signum, signal.SIG_DFL)
                    handlers[signum] = handler
                    return previous

                setup_check = interrupted if outcome == 'setup-stop' else None
                with mock.patch.object(supervisor.subprocess, 'Popen', return_value=process), \
                        mock.patch.object(supervisor, '_read_bwrap_sandbox_pid', return_value=1234), \
                        mock.patch.object(supervisor, 'pin_sandbox_init', return_value=pidfd), \
                        mock.patch.object(client.Lease, 'for_pid', return_value=lease), \
                        mock.patch.object(supervisor.os, 'write'), \
                        mock.patch.object(supervisor, 'wait_for_payload', side_effect=interrupted), \
                        mock.patch.object(supervisor.signal, 'signal', side_effect=register), \
                        mock.patch.object(supervisor.signal, 'pidfd_send_signal',
                                          side_effect=lambda *args: events.append('namespace-stop')), \
                        mock.patch.object(supervisor, '_stop_subprocess'), self.assertRaises(SystemExit):
                    supervisor.run_veth_sandbox(['bwrap'], ['app'], '/unused', (), app='qbittorrent',
                        pre_payload_check=setup_check, graceful_shutdown=True)
                expected = ['namespace-stop', 'lease-close']
                if outcome in ('exit', 'timeout'):
                    expected.insert(0, 'graceful-wait')
                self.assertEqual(events, expected)
                self.assertEqual(handlers, {watched: signal.SIG_DFL for watched in
                                           (signal.SIGHUP, signal.SIGINT, signal.SIGTERM)})
                self.assertEqual(signal.pthread_sigmask(signal.SIG_BLOCK, ()), original_mask)
                with self.assertRaises(OSError):
                    os.fstat(pidfd)

    def test_teardown_errors_still_close_every_pipe_pidfd_and_network_lease(self):
        for fault in ('stop', 'deadline'):
            with self.subTest(fault=fault), contextlib.ExitStack() as stack:
                process = mock.Mock()
                process.poll.side_effect = [None, 0]
                lease = mock.Mock()
                pidfd = os.open('/dev/null', os.O_RDONLY)
                pipes = []
                native_pipe = os.pipe
                def pipe():
                    pair = native_pipe()
                    pipes.extend(pair)
                    return pair
                stack.enter_context(mock.patch.object(supervisor.os, 'pipe', side_effect=pipe))
                stack.enter_context(mock.patch.object(supervisor.subprocess, 'Popen', return_value=process))
                stack.enter_context(mock.patch.object(supervisor, '_read_bwrap_sandbox_pid', return_value=1234))
                stack.enter_context(mock.patch.object(supervisor, 'pin_sandbox_init', return_value=pidfd))
                stack.enter_context(mock.patch.object(client.Lease, 'for_pid', return_value=lease))
                stack.enter_context(mock.patch.object(supervisor.os, 'write'))
                stack.enter_context(mock.patch.object(supervisor.signal, 'pidfd_send_signal'))
                stack.enter_context(mock.patch.object(supervisor, '_stop_subprocess',
                    side_effect=OSError('stop failed') if fault == 'stop' else None))
                deadline = mock.Mock(side_effect=RuntimeError('deadline failed')) if fault == 'deadline' else None
                with self.assertRaisesRegex((OSError, RuntimeError), f'{fault} failed'):
                    supervisor.run_veth_sandbox(['bwrap'], ['app'], '/unused', (), app='codex',
                        pre_payload_check=mock.Mock(side_effect=ValueError('payload readiness failed')),
                        cleanup_deadline=deadline)
                lease.close.assert_called_once()
                for descriptor in (*pipes, pidfd):
                    with self.assertRaises(OSError):
                        os.fstat(descriptor)

    def test_pid_namespace_cleanup_rejects_the_current_host_namespace(self):
        with self.assertRaisesRegex(ValueError, "separate PID namespace"):
            supervisor.pin_sandbox_init(os.getpid())

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_gate_authorization_signal_mask_and_literal_argv(self):
        with tempfile.TemporaryDirectory(prefix='native-gate-') as name:
            root = Path(name)
            executable = build_payload_helper(root, 'payload-gate')
            marker = root / 'payload'
            probe = ('import os, signal, sys; from pathlib import Path; '
                     'assert int(sys.argv[3]) not in range(0,3); '
                     'assert (signal.SIGTERM in signal.pthread_sigmask(signal.SIG_BLOCK, [])) == (sys.argv[4] == "normal"); '
                     'assert not os.path.exists("/proc/self/fd/" + sys.argv[3]); '
                     'Path(sys.argv[1]).write_text(sys.argv[2])')
            literal = 'literal $(touch unsafe); "two words"'
            for mode in ('--normal', '--graceful'):
                for readiness in (b'', b'0', b'1'):
                    with self.subTest(mode=mode, readiness=readiness):
                        marker.unlink(missing_ok=True)
                        reader, writer = os.pipe()
                        previous = signal.pthread_sigmask(signal.SIG_BLOCK,
                            (signal.SIGHUP, signal.SIGINT, signal.SIGTERM))
                        try:
                            process = subprocess.Popen([str(executable), mode, str(reader),
                                sys.executable, '-I', '-B', '-c', probe, str(marker),
                                literal, str(reader), mode[2:]], pass_fds=(reader,),
                                cwd=root, env={'PATH': '/usr/bin:/bin', 'HOME': name, 'LC_ALL': 'C'})
                        finally:
                            signal.pthread_sigmask(signal.SIG_SETMASK, previous)
                            os.close(reader)
                        try:
                            if readiness:
                                os.write(writer, readiness)
                        finally:
                            os.close(writer)
                        try:
                            self.assertEqual(process.wait(timeout=5), 0 if readiness == b'1' else 1)
                        finally:
                            if process.poll() is None:
                                process.kill()
                                process.wait(timeout=5)
                        if readiness == b'1':
                            self.assertEqual(marker.read_text(), literal)
                        else:
                            self.assertFalse(marker.exists())

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_named_gate_rejects_scope_backend_network_and_payload_drift(self):
        with tempfile.TemporaryDirectory(prefix='native-named-gate-') as name:
            root = Path(name)
            executable = build_payload_helper(root, 'payload-gate')
            # Exercise the pure materializer separately from the real sealed
            # gate. All real gate invocations have an EOF authorization pipe.
            planner_root = root / 'planner'
            planner_root.mkdir()
            planner = build_payload_helper(planner_root, 'payload-gate', plan_probe=True)
            chromium = ['/usr/bin/chromium', '--']
            tor = ['/usr/local/libexec/tor-browser-run', '--']
            proxy = '/usr/local/libexec/labwc-proxy-session'
            rows = (
                ("chromium", "launch", "persistent", "chromium", "broker-private", chromium, True),
                ("chromium", "launch", "persistent", "chromium", "broker-isolated", chromium, True),
                ("chromium", "launch", "persistent", "chromium", "broker-host", chromium, True),
                ("chromium", "launch", "persistent", "chromium", "local-isolated", chromium, True),
                ("chromium", "launch", "persistent", "chromium", "online", chromium, False),
                ("chromium", "launch", "persistent", "chromium", "offline", [proxy, "chromium", "--offline", *chromium], False),
                ("chromium", "launch", "persistent", "chromium", "transparent", [proxy, "chromium", "--transparent=" + "a"*64, *chromium], False),
                ("chromium", "launch", "persistent", "chromium", "broker-private", [proxy, "chromium", *chromium], False),
                ("discord", "launch", "persistent", "discord", "broker-private", ["/usr/bin/true"], False),
                ("chromium", "launch", "ram", "chromium", "broker-private", chromium, False),
                ("chromium", "launch", "persistent", "wrong", "broker-private", chromium, False),
                ("keepassxc", "pure-privacy", "privacy", "keepassxc", "broker-private", ["/usr/bin/keepassxc"], False),
                ("qbittorrent", "pure-privacy", "privacy", "qbittorrent", "broker-isolated", ["/usr/bin/true"], False),
                ("help", "launch", "persistent", "help", "broker-isolated", ["/usr/bin/true"], False),
                ("tor-browser", "pure-privacy", "ram", "tor-browser", "broker-isolated", tor, True),
                ("tor-browser", "pure-privacy", "ram", "tor-browser", "broker-isolated", tor[:1], False),
                ("tor-browser", "intel", "ram", "tor-browser", "broker-isolated", tor, True),
                ("qbittorrent", "launch", "dedicated-torrent", "qbittorrent", "broker-isolated",
                 ["/usr/bin/qbittorrent"], True),
                ("qbittorrent", "intel", "dedicated-torrent", "qbittorrent", "broker-private",
                 ["/usr/bin/qbittorrent"], True),
                ("qbittorrent", "launch", "dedicated-torrent", "qbittorrent", "broker-host",
                 ["/usr/bin/qbittorrent"], True),
                ("qbittorrent", "launch", "dedicated-torrent", "qbittorrent", "local-isolated",
                 ["/usr/bin/qbittorrent"], False),
                ("qbittorrent", "launch", "dedicated-torrent", "qbittorrent", "offline",
                 [proxy, "qbittorrent", "--offline", "/usr/bin/qbittorrent"], False),
                ("qbittorrent", "intel", "dedicated-torrent", "qbittorrent", "online",
                 [proxy, "qbittorrent", "--peer-port-fd=4096", "/usr/bin/qbittorrent"], False),
            )
            for app, mode, backend, network_id, transport, payload, accepted in rows:
                with self.subTest(app=app, backend=backend, transport=transport):
                    env = {'PATH': '/usr/bin:/bin', 'HOME': name, 'LC_ALL': 'C'}
                    completed = subprocess.run([str(planner), app, mode, backend, network_id,
                                                transport, *payload], cwd=root, env=env,
                                               capture_output=True, timeout=5)
                    self.assertEqual(completed.returncode == 0, accepted, completed.stderr)
                    if not accepted:
                        self.assertFalse(completed.stdout)
                    reader, writer = os.pipe()
                    os.close(writer)
                    try:
                        packet = ['--named-normal', str(reader), app, mode, backend,
                                  network_id, transport, *payload]
                        # Public argv cannot substitute for a sealed payload.
                        result = subprocess.run([str(executable), *packet],
                            pass_fds=(reader,), cwd=root, env=env,
                            capture_output=True, timeout=5)
                        self.assertEqual(result.returncode, 1)
                        self.assertFalse(result.stdout)
                        fd, _ = bubblewrap.seal_named_arguments(['/usr/bin/bwrap'], packet)
                        try:
                            result = subprocess.run([str(executable), '--sealed-payload', str(fd)],
                                pass_fds=(reader, fd), cwd=root, env=env,
                                capture_output=True, timeout=5)
                            self.assertEqual(result.returncode, 1)
                            self.assertFalse(result.stdout)
                        finally:
                            os.close(fd)
                    finally:
                        os.close(reader)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_family_argument_parity_for_existing_browser_and_electron_profiles(self):
        # Also cover every non-Chromium managed persistent/RAM/privacy
        # profile. The driver prints exact argv but never execs a vendor app.
        with tempfile.TemporaryDirectory(prefix='native-family-parity-') as name:
            root = Path(name)
            executable = build_payload_helper(root, 'payload-gate', plan_probe=True)
            for app, profile in profiles.APPS.items():
                if app in profiles.WAYLAND_COMPAT_APPS:
                    continue
                ram = profile.get('ram_sandbox', False)
                modes = ['launch', 'intel', 'nvidia'] if ram or profile.get('persistent_sandbox') else []
                if profile['pure_privacy']:
                    modes.append('pure-privacy')
                for mode in modes:
                    privacy = mode == 'pure-privacy'
                    backend = 'ram' if ram else 'privacy' if privacy else 'persistent'
                    network_id = app
                    approved = profile.get('privacy_exec', profile['exec']) if privacy else profile['exec']
                    tail = ['https://example.invalid/'] if ram else ['literal; $HOME', '', '--', '--literal']
                    with self.subTest(app=app, mode=mode):
                        with mock.patch.object(sandbox, 'resolved_executable', return_value=approved), \
                                mock.patch.object(sandbox, 'build_argv', side_effect=lambda name, mode, args: [
                                    approved, *profiles.APPS[name].get(mode + '_args', profiles.APPS[name]['args']), *args]):
                            raw = sandbox.named_sandbox_arguments(app, mode, tail)
                            raw.insert(1, '--')
                            if privacy:
                                expected = sandbox.pure_privacy_argv(app, tail)
                            elif ram:
                                expected = sandbox.build_argv(app, mode, tail)
                            else:
                                expected = sandbox.persistent_sandbox_argv(app, mode, tail, '/fixture')
                        command = [str(executable), app, mode, backend, network_id, 'broker-isolated']
                        env = {'PATH': '/usr/bin:/bin', 'HOME': name, 'LC_ALL': 'C'}
                        result = subprocess.run(command + raw, cwd=root, env=env,
                                                capture_output=True, timeout=5, check=True)
                        self.assertEqual(json.loads(result.stdout), expected)
                        self.assertFalse(result.stderr)
                        # Remove the internal boundary, not the user's "--".
                        boundary = raw.index('--', raw.index(approved) + 1)
                        invalid = raw[:boundary] + raw[boundary+1:]
                        result = subprocess.run(command + invalid, cwd=root, env=env,
                                                capture_output=True, timeout=5)
                        self.assertNotEqual(result.returncode, 0)
                        self.assertFalse(result.stdout)

            # All managed temporary profiles, and the direct and dedicated
            # outer-wrapper profiles, use the same materializer without a
            # lease. Persistent/RAM payloads cannot enter the direct scope.
            for app, profile in profiles.APPS.items():
                if app in profiles.WAYLAND_COMPAT_APPS:
                    continue
                direct = not profile.get('ram_sandbox') and not profile.get('persistent_sandbox')
                tail = (['https://example.invalid/'] if app == 'tor-browser' else
                        ['literal; $HOME', '', '--', '--literal'])
                for scope in ('temporary', 'direct'):
                    for mode in ('launch', 'intel', 'nvidia'):
                        with self.subTest(app=app, scope=scope, mode=mode):
                            raw = [profile['exec'], '--', *tail]
                            completed = subprocess.run(
                                [str(executable), scope, app, mode, *raw], cwd=root,
                                env=env, capture_output=True, timeout=5)
                            if scope == 'direct' and not direct:
                                self.assertNotEqual(completed.returncode, 0)
                                self.assertFalse(completed.stdout)
                            else:
                                self.assertEqual(completed.returncode, 0, completed.stderr)
                                expected = [profile['exec'], *profile.get(mode + '_args', profile['args']), *tail]
                                self.assertEqual(json.loads(completed.stdout), expected)
            # Help is deliberately stricter than generic desktop clients.
            # The installer-only verification switch must never reach the
            # managed GUI payload; neither may untrusted GPU argv or a
            # second internal delimiter.
            from fixture_render import rendered_path_text
            self.assertNotIn('help', profiles.APPS)
            help_exec = rendered_path_text('__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/labwc-help-gtk')
            for mode in ('launch', 'intel', 'nvidia'):
                refused = subprocess.run(
                    [str(executable), 'temporary', 'help', mode, help_exec, '--'],
                    cwd=root, env=env, capture_output=True, timeout=5)
                self.assertNotEqual(refused.returncode, 0)
                self.assertFalse(refused.stdout)
                for tail in ([], ['--topic', 'start.help'], ['--topic', 'a.' + 'x' * 98]):
                    completed = subprocess.run(
                        [str(executable), 'direct', 'help', mode, help_exec, '--', *tail],
                        cwd=root, env=env, capture_output=True, timeout=5, check=True)
                    self.assertEqual(json.loads(completed.stdout), [help_exec, *tail])
                for tail in (['--help'], ['--version'], ['--verify-installed-library'],
                             ['--topic'], ['--topic', 'a..b'], ['--topic', 'a.' + 'x' * 99],
                             ['--topic', 'start.help', 'extra'], ['--', '--topic', 'start.help']):
                    completed = subprocess.run(
                        [str(executable), 'direct', 'help', mode, help_exec, '--', *tail],
                        cwd=root, env=env, capture_output=True, timeout=5)
                    self.assertNotEqual(completed.returncode, 0)
                    self.assertFalse(completed.stdout)
            for scope in ('direct', 'temporary'):
                for app in ('discord', 'zoom', 'unknown'):
                    completed = subprocess.run(
                        [str(executable), scope, app, 'launch', '/usr/bin/true', '--'],
                        cwd=root, env=env, capture_output=True, timeout=5)
                    self.assertNotEqual(completed.returncode, 0)
                    self.assertFalse(completed.stdout)

            # Compare the real native admission with the retained parent
            # switch policy, including boolean values, one-dash switches,
            # exact feature values, literal operands and per-mode OpenGL.
            cases = (
                ['--no-sandbox=false'], ['-NO-SANDBOX'],
                ['--disable-seccomp-filter-sandbox'], ['--single-process'],
                ['--ozone-platform', 'wayland'], ['--ozone-platform=x11'],
                ['--ozone-platform=wayland'], ['--ozone-platform-hint=x11'],
                ['--disable-features=UseOzonePlatform'],
                ['--enable-features=Vulkan'], ['--enable-features=SkiaGraphite'],
                ['--disable-gpu'], ['--use-angle=gl'], ['--use-angle=gles'],
                ['--use-gl=angle'], ['--use-gl=desktop'],
                ['--profile-directory=Vulkan'], ['--enable-zero-copy'],
                ['--', '--no-sandbox', 'literal; $HOME', ''],
            )
            for mode in ('launch', 'intel', 'nvidia', 'pure-privacy'):
                backend = 'privacy' if mode == 'pure-privacy' else 'persistent'
                command = [str(executable), 'chromium', mode, backend,
                           'chromium', 'broker-isolated']
                raw = ['/usr/bin/chromium', '--']
                for tail in cases:
                    with self.subTest(mode=mode, tail=tail):
                        accepted = True
                        try:
                            with mock.patch.object(sandbox, 'resolved_executable', return_value='/usr/bin/chromium'):
                                sandbox.named_sandbox_arguments('chromium', mode, tail)
                        except SystemExit:
                            accepted = False
                        result = subprocess.run(command + raw + tail, cwd=root,
                                                env=env, capture_output=True, timeout=5)
                        self.assertEqual(result.returncode == 0, accepted, result.stderr)
                        if accepted and tail:
                            self.assertEqual(json.loads(result.stdout)[-len(tail):], tail)
                        elif not accepted:
                            self.assertFalse(result.stdout)

            command = [str(executable), 'tor-browser', 'launch', 'ram',
                       'tor-browser', 'broker-isolated', '/usr/local/libexec/tor-browser-run', '--']
            for tail in (['https://example.invalid/', 'https://other.invalid/'],
                         ['https://example.invalid/\n']):
                result = subprocess.run(command + tail, cwd=root, env=env,
                                        capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
                self.assertFalse(result.stdout)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_real_startup_gate_rejects_eof_and_preserves_literal_arguments(self):
        # The retired compatibility gate rejects even previously valid Cage
        # contracts. Keep the pure admission probe independent of any vendor
        # installation or running display server.
        with tempfile.TemporaryDirectory(prefix='native-compat-gate-') as name:
            root = Path(name)
            executable = build_payload_helper(root, 'payload-gate', plan_probe=True)
            helper = '/usr/local/libexec/labwc-compat-cage-owner'
            literal = 'literal $(touch unsafe); "two words"'
            for app, vendor in (('discord', '/opt/discord/Discord'), ('zoom', '/usr/bin/zoom')):
                payload = [helper, '--supervise-cage', app, 'intel', '--', vendor, literal, '']
                retired = subprocess.run([str(executable), 'compatibility', app, *payload],
                                         capture_output=True, timeout=5)
                self.assertNotEqual(retired.returncode, 0)
                self.assertFalse(retired.stdout)
                for index, value in ((0, '/fixture/other'), (1, '--run-masked-application'),
                                     (2, 'other'), (3, 'pure-privacy'), (4, 'missing-delimiter'),
                                     (5, '/fixture/other')):
                    altered = list(payload)
                    altered[index] = value
                    rejected = subprocess.run([str(executable), 'compatibility', app, *altered],
                                              capture_output=True, timeout=5)
                    self.assertNotEqual(rejected.returncode, 0)
                    self.assertFalse(rejected.stdout)

        # Even a valid authorization byte cannot reopen a retired mode.
        # The actual production gate must never execute a vendor here.
        with tempfile.TemporaryDirectory(prefix='native-compat-authorization-') as name:
            executable = build_payload_helper(Path(name), 'payload-gate')
            for mode in ('--compat-normal', '--compat-graceful'):
                for readiness in (b'', b'0', b'1'):
                    reader, writer = os.pipe()
                    try:
                        if readiness:
                            os.write(writer, readiness)
                        os.close(writer)
                        writer = None
                        result = subprocess.run([str(executable), mode, str(reader), 'discord',
                            helper, '--supervise-cage', 'discord', 'launch', '--',
                            '/opt/discord/Discord', literal, ''], pass_fds=(reader,),
                            capture_output=True, timeout=5)
                        self.assertNotEqual(result.returncode, 0)
                    finally:
                        os.close(reader)
                        if writer is not None:
                            os.close(writer)


class DesktopLaunchTests(unittest.TestCase):
    def test_native_loader_environment_is_deferred_without_mutating_payload_policy(self):
        env = {'HOME': '/fixture', 'LD_PRELOAD': '/fixture/libgtk.so',
               'LD_LIBRARY_PATH': '/fixture/vendor:literal; $HOME'}
        original = env.copy()
        result = sandbox.native_payload_environment(env)
        self.assertEqual(env, original)
        self.assertEqual(result, {'HOME': '/fixture',
                                 'LABWC_PAYLOAD_LD_PRELOAD': env['LD_PRELOAD'],
                                 'LABWC_PAYLOAD_LD_LIBRARY_PATH': env['LD_LIBRARY_PATH']})
        self.assertEqual(sandbox.native_payload_environment({'LD_LIBRARY_PATH': ''}),
                         {'LABWC_PAYLOAD_LD_LIBRARY_PATH': ''})
        plain = {'HOME': '/fixture'}
        self.assertIs(sandbox.native_payload_environment(plain), plain)
        for invalid in ('LABWC_PAYLOAD_HOME', 'LABWC_PAYLOAD_LD_PRELOAD', 'LD_AUDIT', 'LD_DEBUG'):
            with self.subTest(invalid=invalid), self.assertRaises(SystemExit):
                sandbox.native_payload_environment({invalid: 'fixture'})

    def setUp(self):
        # Policies come from the rendered production template; only installed
        # file ownership/path access is modeled for these mount-plan fixtures.
        patch = mock.patch.object(client, "_configuration", return_value=DEFAULT_CONFIGURATION)
        patch.start()
        self.addCleanup(patch.stop)

    def test_tor_actions_accept_web_uris_and_reject_runtime_switches(self):
        for mode in ('launch', 'intel', 'nvidia', 'pure-privacy'):
            for arguments in ([], ['https://example.org/'], ['http://example.onion/']):
                with self.subTest(mode=mode, arguments=arguments):
                    sandbox.validate_managed_arguments(mode, arguments, app_name='tor-browser')
            for arguments in (['--profile=/tmp/unsafe'], ['--no-sandbox'], ['--anon'],
                              ['file:///etc/passwd'], ['https://user:password@example.org/'],
                              ['https://example.org/\n'], ['https://example.org/', 'https://second.org/']):
                with self.subTest(mode=mode, arguments=arguments), self.assertRaises(SystemExit):
                    sandbox.validate_managed_arguments(mode, arguments, app_name='tor-browser')

    def test_known_desktop_executables_and_aliases_reenter_managed_launchers(self):
        for app, policy in profiles.APPS.items():
            for executable in (policy["exec"], *generic.MANAGED_EXECUTABLE_ALIASES.get(app, ())):
                with self.subTest(app=app, executable=executable):
                    # The bounded inverse Lua lookup is tested independently
                    # in the native preference owner; inject its inert ID here.
                    with mock.patch.object(generic, 'registered_desktop_id', return_value=app + '.desktop') as lookup:
                        command = generic.managed_network_command("intel", [executable, "literal argument; $HOME"])
                        lookup.assert_called_once_with(app)
                        self.assertEqual(command, ["/usr/local/bin/labwc-app", app + ".desktop",
                            "--action=IntelAccelerated", "--", "literal argument; $HOME"])
                        lookup.reset_mock()
                        self.assertEqual(generic.managed_network_command("intel", [executable], requested_mode="auto"),
                            ["/usr/local/bin/labwc-app", app + ".desktop", "--action=Default", "--"])
                        self.assertEqual(generic.managed_network_command("temporary", [executable]),
                            ["/usr/local/bin/labwc-app", app + ".desktop", "--action=TemporaryProfile", "--"])
        self.assertIsNone(generic.managed_network_command("launch", ["/usr/bin/thunar"]))
        self.assertIsNone(generic.managed_network_command("launch", ["/home/user/code"]))

    def test_future_executable_policy_reenters_the_user_service_worker_with_literal_arguments(self):
        future = fixture_configuration({"new-client": {"network": True, "block_lan": True,
                                    "executables": ["/opt/new-client/client"]}})
        with mock.patch.object(client, "_configuration", return_value=future):
            self.assertEqual(generic.managed_network_command("intel", ["/opt/new-client/client", "literal; $HOME"], kind="electron"),
                ["/usr/local/libexec/labwc-configured-supervisor", "electron", "intel", "new-client", "--", "/opt/new-client/client", "literal; $HOME"])
        with mock.patch.object(client, "_configuration", return_value={"apps": {}}):
            self.assertIsNone(generic.managed_network_command("intel", ["/opt/new-client/client"]))

    def test_executable_aliases_are_fresh_and_ambiguous_policies_are_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            first, second, alias = (Path(directory) / name for name in ('first', 'second', 'alias'))
            first.write_text('', encoding='ascii')
            second.write_text('', encoding='ascii')
            alias.symlink_to(first)
            apps = {'first': {'executables': (str(first),)}, 'second': {'executables': (str(second),)}}
            with mock.patch.object(client, '_configuration', return_value={'network': DEFAULT_CONFIGURATION['network'], 'apps': apps}):
                self.assertEqual(client.configured_executable_application(str(alias)), 'first')
                alias.unlink()
                alias.symlink_to(second)
                self.assertEqual(client.configured_executable_application(str(alias)), 'second')
                apps['first']['executables'] = (str(second),)
                with self.assertRaisesRegex(ValueError, 'more than one'):
                    client.configured_executable_application(str(alias))

    def test_future_client_keeps_vendor_label_without_restart_metadata(self):
        original = ["/opt/new-client/client", "literal; $HOME"]
        worker = ["/usr/local/libexec/labwc-configured-supervisor", "electron", "intel", "new-client", "--", *original]
        environment = {}
        with mock.patch.object(generic, "assert_launch_allowed"):
            command = generic.transient_argv("electron", "intel", worker, environment,
                                             application_arguments=original)
        self.assertNotIn("LABWC_SESSION_RESTORE", environment)
        self.assertEqual(command[command.index("--") + 1:], worker)
        self.assertTrue(any(value.startswith("--unit=labwc-electron-client-") for value in command))
        self.assertEqual(set(environment[generic.CONFIGURED_ENVIRONMENT_NAMES].split()), {"LABWC_SESSION_APP"})

    def test_administration_launchers_do_not_depend_on_network_policy_availability(self):
        with mock.patch.object(client, "configured_executable_application", side_effect=ValueError("malformed JSON")) as policy:
            for executable in ("/usr/bin/foot", "/usr/bin/thunar", "/usr/local/bin/labwc-terminal",
                               "/usr/bin/labwc-tweaks", "/usr/bin/qt6ct"):
                self.assertIsNone(generic.managed_network_command("launch", [executable]))
        policy.assert_not_called()

    def test_compositor_settings_keep_host_identity_ipc_and_persistent_config(self):
        for executable in ("/usr/bin/labwc-tweaks", "/usr/bin/qt6ct"):
            environment = {"HOME": "/home/desktop", "XDG_CONFIG_HOME": "/home/desktop/.config"}
            with self.subTest(executable=executable), mock.patch.object(generic, "assert_launch_allowed"), \
                    mock.patch.dict(os.environ, {"LABWC_PID": "4567"}, clear=True):
                command = generic.transient_argv("wayland", "auto", [executable], environment)
            for option in ("PrivatePIDs=no", "PrivateUsers=no", "PrivateIPC=no"):
                self.assertIn("--property=" + option, command)
            self.assertNotIn("--property=PrivateTmp=yes", command)
            self.assertEqual(environment["XDG_CONFIG_HOME"], "/home/desktop/.config")
            self.assertEqual(environment.get("LABWC_PID"), "4567" if executable.endswith("labwc-tweaks") else None)
        with mock.patch.object(generic, "assert_launch_allowed"), \
                mock.patch.dict(os.environ, {"LABWC_PID": "1; kill -9 1"}, clear=True), \
                contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit):
            generic.transient_argv("wayland", "auto", ["/usr/bin/labwc-tweaks"], {})

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_configured_payload_replaces_environment_without_interpreter(self):
        with tempfile.TemporaryDirectory(prefix='native-env-') as name:
            root = Path(name)
            executable = build_payload_helper(root, 'configured-payload')
            output = root / 'output'
            expected = {'TOKEN': 'literal; $HOME\nvalue', 'RAW': os.fsdecode(b'\xff'),
                        'EMPTY': '', 'PATH': '/usr/bin:/bin'}
            valid = b''.join(name.encode('ascii') + b'=' + os.fsencode(value) + b'\0'
                             for name, value in sorted(expected.items()))
            probe = ('import os,sys; from pathlib import Path; '
                     'assert "UNRELATED_MANAGER_SECRET" not in os.environ; '
                     'assert os.environb[b"RAW"] == b"\\xff"; '
                     'assert os.environ["EMPTY"] == ""; '
                     'assert not os.path.exists("/proc/self/fd/" + sys.argv[2]); '
                     'Path(sys.argv[1]).write_bytes(os.environb[b"TOKEN"])')
            seals = fcntl.F_SEAL_WRITE | fcntl.F_SEAL_GROW | fcntl.F_SEAL_SHRINK | fcntl.F_SEAL_SEAL
            for data, sealed, offset, accepted in (
                    (valid, True, 0, True), (valid, False, 0, False),
                    (valid, True, 1, False), (b'X=1\0X=2\0', True, 0, False),
                    (b'BROKEN', True, 0, False), (b'\0', True, 0, False)):
                with self.subTest(sealed=sealed, offset=offset, accepted=accepted):
                    output.unlink(missing_ok=True)
                    fd = os.memfd_create('configured-payload-fixture', os.MFD_CLOEXEC | os.MFD_ALLOW_SEALING)
                    try:
                        self.assertEqual(os.write(fd, data), len(data))
                        os.lseek(fd, offset, os.SEEK_SET)
                        if sealed:
                            fcntl.fcntl(fd, fcntl.F_ADD_SEALS, seals)
                        result = subprocess.run([str(executable), str(fd), sys.executable, '-I', '-B',
                            '-c', probe, str(output), str(fd)], cwd=root, pass_fds=(fd,), env={
                                'PATH': '/usr/bin:/bin', 'LC_ALL': 'C',
                                'UNRELATED_MANAGER_SECRET': 'not-forwarded'},
                            capture_output=True, timeout=5)
                    finally:
                        os.close(fd)
                    self.assertEqual(result.returncode, 0 if accepted else 1, result.stderr)
                    if accepted:
                        self.assertEqual(output.read_bytes(), expected['TOKEN'].encode())
                    else:
                        self.assertFalse(output.exists())
            regular = root / 'ordinary-file'
            regular.write_bytes(valid)
            fd = os.open(regular, os.O_RDONLY | os.O_CLOEXEC)
            try:
                result = subprocess.run([str(executable), str(fd), '/usr/bin/true'], cwd=root,
                    pass_fds=(fd,), env={'PATH': '/usr/bin:/bin', 'LC_ALL': 'C'},
                    capture_output=True, timeout=5)
                self.assertNotEqual(result.returncode, 0)
            finally:
                os.close(fd)

    def test_configured_generic_launch_submits_direct_native_worker(self):
        class ExecReplacement(Exception):
            pass
        for kind in ("wayland", "electron"):
            with self.subTest(kind=kind), contextlib.ExitStack() as stack:
                vendor = ["/usr/bin/true", "literal; $HOME"]
                worker = ["/usr/local/libexec/labwc-configured-supervisor", kind, "intel", "new-client", "--", *vendor]
                stack.enter_context(mock.patch.object(generic.os, "geteuid", return_value=1000))
                stack.enter_context(mock.patch.object(generic, "assert_launch_allowed"))
                stack.enter_context(mock.patch.object(generic, "prepare_generic_launch",
                    return_value=({"PATH": "/usr/bin:/bin", "XDG_RUNTIME_DIR": "/run/user/1000"}, "intel")))
                gpu_prepare = stack.enter_context(mock.patch.object(generic.gpu, "prepare_generic",
                    side_effect=AssertionError("transient GPU preparation belongs to the dispatcher")))
                stack.enter_context(mock.patch.object(generic, "managed_network_command", return_value=worker))
                stack.enter_context(mock.patch.object(generic, "require_primary_gpg"))
                stack.enter_context(mock.patch.object(generic, "require_root_owned_executable",
                    side_effect=lambda label, path: path))
                stack.enter_context(mock.patch.dict(os.environ, {"UNRELATED_MANAGER_SECRET": "not-forwarded"}, clear=True))
                def replace(executable, argv, environment):
                    self.assertEqual(executable, "/usr/local/libexec/labwc-session-dispatch")
                    self.assertEqual(argv[6:11], worker[:5])
                    self.assertEqual(argv[11], vendor[0])
                    self.assertEqual(argv[-1], vendor[-1])
                    self.assertEqual(argv[11:], vendor)
                    gpu_prepare.assert_not_called()
                    self.assertNotIn("UNRELATED_MANAGER_SECRET", environment)
                    # The exact forwarding inventory is now created by the
                    # native dispatcher after all service preparation.
                    self.assertNotIn(generic.CONFIGURED_ENVIRONMENT_NAMES, environment)
                    raise ExecReplacement()
                stack.enter_context(mock.patch.object(generic.os, "execve", side_effect=replace))
                with self.assertRaises(ExecReplacement):
                    generic.main(kind, ["intel", *vendor])

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_configured_native_supervisor_fixed_scope(self):
        with tempfile.TemporaryDirectory(prefix='native-configured-supervisor-') as name:
            root = Path(name)
            executable = build_payload_helper(root, 'configured-supervisor')
            result = subprocess.run([str(executable), '--installer-self-test'],
                                    capture_output=True, timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            # Pure admission/command construction is exercised by the exact
            # binary self-test. A separately compiled probe uses the actual
            # resource owner with a private fixture root, never the host.
            spec = importlib.util.spec_from_file_location('configured_owner_compiler',
                SEED / 'scripts/native/build-waybar-run.py')
            compiler = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(compiler)
            machine = "0123456789abcdef0123456789abcdef"
            seed = hashlib.sha256(b"labwc-app/chatgpt-identity/v1\0" +
                                  bytes.fromhex(machine) + b"\0" + (1000).to_bytes(8, "big")).digest()
            stable_machine = hashlib.sha256(seed + b"\0machine-id").hexdigest()[:32]
            boot = bytearray(hashlib.sha256(seed + b"\0boot-id").digest()[:16])
            boot[6] = (boot[6] & 15) | 80
            boot[8] = (boot[8] & 63) | 128
            stable_boot = f"{boot.hex()[:8]}-{boot.hex()[8:12]}-{boot.hex()[12:16]}-{boot.hex()[16:20]}-{boot.hex()[20:]}"
            (root / 'source.nim').write_text(
                'import native_configured_scope, native_descriptors, std/[os,posix]\n'
                'var plan=parseConfiguredRequest(@["wayland","launch","fixture","--","/usr/bin/true"],'
                '"/home/fixture","LABWC_SESSION_APP=1\\0TOKEN=one=two\\nvalue\\0")\n'
                'plan.resolver="# Networking is disabled.\\n"\n'
                'let base="nameserver 10.0.2.3\\noptions timeout:2 attempts:3\\n"\n'
                'let fixture=getCurrentDir() & "/resolved"\n'
                'createDir(fixture)\n'
                'let stub=fixture & "/stub-resolv.conf"\n'
                'if readConfiguredResolver(true,"10.0.2.3",fixture)!=base: quit(1)\n'
                'writeFile(stub,"nameserver 8.8.8.8\\nsearch home.arpa .\\n")\n'
                'if readConfiguredResolver(true,"10.0.2.3",fixture)!=base & "search home.arpa .\\n": quit(1)\n'
                'setFilePermissions(stub,{fpUserRead,fpUserWrite,fpGroupWrite})\n'
                'var rejected=false\n'
                'try: discard readConfiguredResolver(true,"10.0.2.3",fixture)\n'
                'except ValueError: rejected=true\n'
                'if not rejected: quit(1)\n'
                'if readConfiguredResolver(false,"10.0.2.3",fixture)!="# Networking is disabled.\\n": quit(1)\n'
                'removeFile(stub)\n'
                'createSymlink("/nonexistent-fixture",stub)\n'
                'rejected=false\n'
                'try: discard readConfiguredResolver(true,"10.0.2.3",fixture)\n'
                'except ValueError: rejected=true\n'
                'if not rejected: quit(1)\n'
                'removeFile(stub)\n'
                'if namedResolverContents("tor-browser",true,"10.0.2.3",fixture)!=torNoDns: quit(1)\n'
                'if namedResolverContents("chromium",false,"10.0.2.3",fixture)!="# Networking is disabled.\\n": quit(1)\n'
                'removeDir(fixture)\n'
                'var named=createNamedResolver(base)\n'
                'let namedFds=namedResourceDescriptors(named)\n'
                'if namedFds.len!=1 or readSealedData(namedFds[0],65536)!=base:quit(1)\n'
                'let mounts = @["--dir","/etc"]\n'
                'if namedResourceArguments(named,mounts)!= @["--ro-bind-data",$namedFds[0],"/etc/resolv.conf"]:quit(1)\n'
                'for injected in [@["--ro-bind","/fixture/resolv.conf","/etc/resolv.conf"],'
                '@["--ro-bind","/fixture/etc","/etc"],@["--ro-bind-data","30","/etc/resolv.conf"]]:\n'
                '  rejected=false\n'
                '  try:discard namedResourceArguments(named,injected)\n'
                '  except ValueError:rejected=true\n'
                '  if not rejected:quit(1)\n'
                'if not closeNamedResolver(named) or fcntl(namedFds[0],F_GETFD)!= -1:quit(1)\n'
                'var first=createNamedResolver(base)\n'
                'var second=createNamedResolver(base)\n'
                'let host=preparePrivacyIdentity(first,1000,1000,"/home/user")\n'
                'let other=preparePrivacyIdentity(second,1000,1000,"/home/user")\n'
                'let firstFds=namedResourceDescriptors(first)\n'
                'let secondFds=namedResourceDescriptors(second)\n'
                'if host.len!=17 or host==other or firstFds.len!=8 or secondFds.len!=8:quit(1)\n'
                'if readSealedData(firstFds[3],4096)!=host & "\\n":quit(1)\n'
                'if readSealedData(firstFds[4],4096)!="user:x:1000:1000:Sandbox User:/home/user:/bin/sh\\n":quit(1)\n'
                'if readSealedData(firstFds[1],4096)!=readSealedData(firstFds[2],4096):quit(1)\n'
                'if readSealedData(firstFds[1],4096)==readSealedData(secondFds[1],4096):quit(1)\n'
                'let privacyMounts=namedResourceArguments(first,mounts)\n'
                'if privacyMounts.len!=24 or privacyMounts[5]!="/etc/machine-id" or '
                'privacyMounts[8]!="/var/lib/dbus/machine-id":quit(1)\n'
                'rejected=false\n'
                'try:discard namedResourceArguments(first,@["--ro-bind","/fixture/passwd","/etc/passwd"])\n'
                'except ValueError:rejected=true\n'
                'if not rejected:quit(1)\n'
                'for fd in firstFds & secondFds:\n'
                '  if (fcntl(fd,F_GETFD) and FD_CLOEXEC)==0:quit(1)\n'
                '  var changed="x"\n'
                '  if posix.write(fd,addr changed[0],1)!= -1:quit(1)\n'
                'if not closeNamedResolver(first) or not closeNamedResolver(second):quit(1)\n'
                'for fd in firstFds & secondFds:\n'
                '  if fcntl(fd,F_GETFD)!= -1:quit(1)\n'
                'let stable=stableChatgptIdentity("0123456789abcdef0123456789abcdef\\n",1000)\n'
                f'if stable.machine!="{stable_machine}" or stable.boot!="{stable_boot}":quit(1)\n'
                'if stable.hostname!="chatgpt-" & stable.machine[0..11]:quit(1)\n'
                'if stableChatgptIdentity("0123456789abcdef0123456789abcdef",1001)==stable:quit(1)\n'
                'for bad in ["","0123456789ABCDEF0123456789abcdef","0123456789abcdef0123456789abcdeg"]:\n'
                '  rejected=false\n'
                '  try:discard stableChatgptIdentity(bad,1000)\n'
                '  except ValueError:rejected=true\n'
                '  if not rejected:quit(1)\n'
                'var chat=createNamedResolver(base)\n'
                'rejected=false\n'
                'try:discard prepareChatgptIdentity(chat,"0123456789abcdef0123456789abcdef",1000,1000,'
                '"/home/fixture","/bin/zsh",@["/proc/cmdline"])\n'
                'except ValueError:rejected=true\n'
                'if not rejected:quit(1)\n'
                'if prepareChatgptIdentity(chat,"0123456789abcdef0123456789abcdef",1000,1000,'
                '"/home/fixture","/bin/zsh",@["/proc/diskstats","/proc/modules"])!=stable.hostname:quit(1)\n'
                'let chatFds=namedResourceDescriptors(chat)\n'
                'if chatFds.len!=13 or readSealedData(chatFds[1],4096)!=stable.machine & "\\n":quit(1)\n'
                'if readSealedData(chatFds[8],4096)!=stable.boot & "\\n":quit(1)\n'
                'let chatMounts=namedResourceArguments(chat,mounts)\n'
                'if chatMounts.len!=39 or chatMounts[^1]!="/proc/modules":quit(1)\n'
                'var byteValue:char\n'
                'if posix.read(chatFds[^1],addr byteValue,1)!=0:quit(1)\n'
                'if posix.write(chatFds[^1],addr byteValue,1)!= -1:quit(1)\n'
                'if not closeNamedResolver(chat):quit(1)\n'
                'var owned=createResources(plan)\n'
                'let resolverFd=owned.files[0]\n'
                'let environmentFd=owned.files[1]\n'
                'if resolverFd==environmentFd or resolverFd<3 or environmentFd<3:quit(1)\n'
                'if readSealedData(resolverFd,65536)!=plan.resolver:quit(1)\n'
                'if readSealedData(environmentFd,524288)!=plan.environment:quit(1)\n'
                'for fd in owned.files:\n'
                '  if (fcntl(fd,F_GETFD) and FD_CLOEXEC)==0:quit(1)\n'
                '  var changed="x"\n'
                '  if posix.write(fd,addr changed[0],1)!= -1:quit(1)\n'
                '  rejected=false\n'
                '  try:discard readSealedArguments(fd)\n'
                '  except ValueError:rejected=true\n'
                '  if not rejected:quit(1)\n'
                'if not closeResources(owned) or owned.files!=[-1.cint,-1.cint]:quit(1)\n'
                'if fcntl(resolverFd,F_GETFD)!= -1 or fcntl(environmentFd,F_GETFD)!= -1:quit(1)\n'
                'if not closeResources(owned):quit(1)\n'
                'quit(0)\n', encoding='utf-8')
            probe=compiler.build(root,'configured-supervisor')
            result=subprocess.run([str(probe)], cwd=root, env=compiler.environment(root),
                                  capture_output=True, timeout=5)
            self.assertEqual(result.returncode,0,result.stderr)

    def test_native_persistent_launches_gate_payload_and_preserve_only_configured_state(self):
        apps = set(profiles.PERSISTENT_SANDBOX_CONFIG) - {"chatgpt", "discord", "zoom", "tutanota", "qbittorrent", "qoredb"}
        for app in sorted(apps):
            with self.subTest(app=app), tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
                root = Path(directory)
                home, runtime = root / "home", root / "runtime"
                home.mkdir(); runtime.mkdir(mode=0o700)
                for path in ("Downloads", "Documents", "Pictures", "Workspace", "Music", "Videos"):
                    (home/path).mkdir()
                env = {"HOME": str(home), "XDG_RUNTIME_DIR": str(runtime), "WAYLAND_DISPLAY": "wayland-0"}
                stack.enter_context(mock.patch.object(sandbox, "build_environment", return_value=env))
                stack.enter_context(mock.patch.object(sandbox, "resolved_executable", return_value=profiles.APPS[app]["exec"]))
                stack.enter_context(mock.patch.object(sandbox, "prepare_document_portal", return_value=True))
                read_policy = stack.enter_context(mock.patch.object(client, "_configuration", side_effect=AssertionError("Python network read")))
                def launch(payload, **options):
                    self.assertEqual(payload, [profiles.APPS[app]["exec"], "--", "literal-url"])
                    self.assertEqual(options, dict(named_plan=(app, "launch", "persistent"),
                        environment=env, chdir=str(home / profiles.PERSISTENT_SANDBOX_CONFIG[app]["chdir"]) if profiles.PERSISTENT_SANDBOX_CONFIG[app]["chdir"] != "." else str(home)))
                    return 37
                stack.enter_context(mock.patch.object(sandbox, "run_native_named_sandbox", side_effect=launch))
                self.assertEqual(sandbox.run_persistent_sandbox(app, "launch", ["literal-url"]), 37)
                read_policy.assert_not_called()
                self.assertEqual(list(runtime.iterdir()), [])

    def test_privacy_and_ram_handoff_has_no_caller_network_or_ipc_authority(self):
        for app, mode, backend in (("chromium", "pure-privacy", "privacy"),
                                   ("keepassxc", "pure-privacy", "privacy"),
                                   ("tor-browser", "launch", "ram"),
                                   ("tor-browser", "intel", "ram"),
                                   ("tor-browser", "nvidia", "ram"),
                                   ("tor-browser", "pure-privacy", "ram")):
            with self.subTest(app=app, mode=mode), tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
                env = {"HOME": "/home/user", "XDG_RUNTIME_DIR": directory,
                       "WAYLAND_DISPLAY": "wayland-0", "DBUS_SESSION_BUS_ADDRESS": "unix:path=/unexpected",
                       "DBUS_SYSTEM_BUS_ADDRESS": "unix:path=/unexpected-system"}
                executable = profiles.APPS[app]["exec"]
                stack.enter_context(mock.patch.object(sandbox, "pure_privacy_environment", return_value=env))
                stack.enter_context(mock.patch.object(sandbox, "resolved_executable", return_value=executable))
                policy = stack.enter_context(mock.patch.object(client, "_configuration", side_effect=AssertionError("Python network read")))
                def launch(payload, **options):
                    self.assertEqual(payload, [executable, "--"])
                    self.assertEqual(options, dict(named_plan=(app, mode, backend), environment=env, chdir="/home/user"))
                    self.assertNotIn("DBUS_SESSION_BUS_ADDRESS", env)
                    self.assertNotIn("DBUS_SYSTEM_BUS_ADDRESS", env)
                    return 37
                stack.enter_context(mock.patch.object(sandbox, "run_native_named_sandbox", side_effect=launch))
                result = sandbox.run_tor_ram(mode, []) if backend == "ram" and mode != "pure-privacy" else sandbox.run_pure_privacy(app, [])
                self.assertEqual(result, 37)
                policy.assert_not_called()
                self.assertEqual(list(Path(directory).iterdir()), [])

    def test_qbittorrent_privacy_handoff_preserves_only_fixed_policy_resources(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            env = {"HOME": "/home/user", "XDG_RUNTIME_DIR": directory, "WAYLAND_DISPLAY": "wayland-0"}
            stack.enter_context(mock.patch.object(sandbox, "pure_privacy_environment", return_value=env))
            stack.enter_context(mock.patch.object(sandbox, "resolved_executable", return_value="/usr/bin/qbittorrent"))
            stack.enter_context(mock.patch.object(sandbox, "require_root_owned_regular_file", side_effect=lambda label, path, **options: path))
            launch = stack.enter_context(mock.patch.object(sandbox, "run_native_named_sandbox", return_value=37))
            self.assertEqual(sandbox.run_pure_privacy("qbittorrent", []), 37)
            (payload,) = launch.call_args.args
            self.assertEqual(payload, ["/usr/bin/qbittorrent", "--"])
            self.assertEqual(launch.call_args.kwargs["named_plan"], ("qbittorrent", "pure-privacy", "privacy"))
            self.assertNotIn("mounts", launch.call_args.kwargs)

    def test_browser_supervisor_failure_creates_no_caller_setup_directory(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            env = {"HOME": "/home/user", "XDG_RUNTIME_DIR": directory, "WAYLAND_DISPLAY": "wayland-0"}
            stack.enter_context(mock.patch.object(sandbox, "pure_privacy_environment", return_value=env))
            stack.enter_context(mock.patch.object(sandbox, "resolved_executable", return_value="/usr/bin/chromium"))
            launch = stack.enter_context(mock.patch.object(sandbox, "run_native_named_sandbox", side_effect=ValueError("snapshot failed")))
            with self.assertRaisesRegex(ValueError, "snapshot failed"):
                sandbox.run_pure_privacy("chromium", [])
            launch.assert_called_once()
            self.assertEqual(list(Path(directory).iterdir()), [])

    def test_persistent_payload_plan_failure_reclaims_private_setup_directory(self):
        with tempfile.TemporaryDirectory() as directory, contextlib.ExitStack() as stack:
            root = Path(directory)
            home, runtime = root/"home", root/"runtime"
            home.mkdir(); runtime.mkdir(mode=0o700)
            env = {"HOME": str(home), "XDG_RUNTIME_DIR": str(runtime), "WAYLAND_DISPLAY": "wayland-0"}
            stack.enter_context(mock.patch.object(sandbox, "build_environment", return_value=env))
            stack.enter_context(mock.patch.object(sandbox, "prepare_document_portal", return_value=True))
            stack.enter_context(mock.patch.object(sandbox, "named_sandbox_arguments", side_effect=ValueError("payload-plan failed")))
            launch = stack.enter_context(mock.patch.object(sandbox, "run_native_named_sandbox"))
            with self.assertRaisesRegex(ValueError, "payload-plan failed"):
                sandbox.run_persistent_sandbox("chromium", "launch", [])
            launch.assert_not_called()
            self.assertEqual(list(runtime.iterdir()), [])


class PodmanAdapterTests(unittest.TestCase):
    @staticmethod
    def native_compiler():
        native = SEED / 'scripts/native'
        spec = importlib.util.spec_from_file_location('managed_native_fixture', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        return native, compiler

    @staticmethod
    def stage_native_policy(native, root):
        from fixture_render import rendered_path_text
        for source, target in (('core/serialization.nim', 'native_serialization.nim'),
                               ('core/deadlines.nim', 'native_deadlines.nim'),
                               ('security/trusted_paths.nim', 'native_trusted_paths.nim'),
                               ('ipc/seqpacket.nim', 'native_seqpacket.nim'),
                               ('networking/managed_network_workload_ipc.nim', 'managed_network_workload_ipc.nim'),
                               ('networking/managed_network_transport.nim', 'managed_network_transport.nim'),
                               ('networking/managed_network_catalog.nim', 'managed_network_catalog.nim'),
                               ('networking/managed_network_eval.c', 'managed_network_eval.c'),
                               ('session/account.nim', 'native_session_account.nim')):
            (root / target).write_text(rendered_path_text((native / source).read_text()), encoding='utf-8')

    def test_native_input_manifest_fingerprints_every_required_module(self):
        _, compiler = self.native_compiler()
        with tempfile.TemporaryDirectory(prefix='native-inputs-') as directory:
            root = Path(directory)
            names = ('source.nim', 'build.py', 'native_serialization.nim', 'native_deadlines.nim',
                     'native_trusted_paths.nim', 'native_seqpacket.nim',
                     'managed_network_workload_ipc.nim', 'managed_network_transport.nim',
                     'managed_network_catalog.nim', 'managed_network_eval.c',
                     'native_session_account.nim')
            for name in names:
                (root / name).write_bytes(name.encode())
            # Trust checks are independent; only exercise the input identity
            # here, using bytes in the fixture-owned private tree.
            with mock.patch.object(compiler, 'native_tuning', return_value=((), b'fixture')), \
                    mock.patch.object(compiler, 'native_gcc_hardening', return_value=()), \
                    mock.patch.object(compiler, 'checked_file', side_effect=lambda path, _: path.read_bytes()):
                first = compiler.input_fingerprint(root, 'podman-acquire', 'amd64')
                (root / 'native_serialization.nim').write_bytes(b'changed leaf')
                second = compiler.input_fingerprint(root, 'podman-acquire', 'amd64')
                self.assertNotEqual(first, second)
                (root / 'unexpected.nim').write_bytes(b'undeclared')
                with self.assertRaises(ValueError):
                    compiler.input_fingerprint(root, 'podman-acquire', 'amd64')
                (root / 'unexpected.nim').unlink()
                for leaf in ('nim.cfg', 'config.nims', 'unexpected.cpp', 'unexpected.hpp'):
                    (root / leaf).write_bytes(b'undeclared')
                    with self.subTest(leaf=leaf), self.assertRaises(ValueError):
                        compiler.input_fingerprint(root, 'podman-acquire', 'amd64')
                    (root / leaf).unlink()
                (root / 'nested').mkdir()
                (root / 'nested/hidden.nim').write_bytes(b'undeclared')
                with self.assertRaises(ValueError):
                    compiler.input_fingerprint(root, 'podman-acquire', 'amd64')
                (root / 'nested/hidden.nim').unlink()
                (root / 'nested').rmdir()
                (root / 'unexpected-link').symlink_to(root / 'source.nim')
                with self.assertRaises(ValueError):
                    compiler.input_fingerprint(root, 'podman-acquire', 'amd64')
                (root / 'unexpected-link').unlink()
                (root / 'native_veth_policy.nim').unlink()
                with self.assertRaises(FileNotFoundError):
                    compiler.input_fingerprint(root, 'podman-acquire', 'amd64')

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_policy_differential(self):
        native, compiler = self.native_compiler()
        with tempfile.TemporaryDirectory(prefix='native-veth-policy-') as directory:
            root = Path(directory)
            self.stage_native_policy(native, root)
            # This is an inert test-only driver; the installed acquisition
            # worker has no policy path override or generic parser command.
            (root / 'source.nim').write_text(
                'import native_veth_policy\n'
                'try:\n  echo parsePolicy(stdin.readAll()).desktopUser\nexcept CatchableError:\n  quit(1)\n')
            binary = compiler.build(root, 'podman-acquire')
            valid = fixture_raw({'podman': {'network': True}, 'disabled': {'network': False}})
            variants = [DEFAULT_CONFIG_RAW.encode(), valid,
                        valid.replace(b'"version": 2', b'"version": 2, "version": 2'),
                        valid.replace(b'"version": 2', b'"version": true'),
                        valid.replace(b'"network": true', b'"network": 1'),
                        valid.replace(b'"slots": [1]', b'"slots": [0]'),
                        valid.replace(b'"desktop_user": "desktop"', b'"desktop_user": "root"'),
                        valid.replace(b'"network": true', b'"network": true, "unknown": 1')]
            for packet in variants:
                try:
                    parsed = policy_parser.parse_configuration(packet)
                    expected = 0
                except ValueError:
                    expected = 1
                result = subprocess.run([str(binary)], input=packet, cwd=root,
                    env=compiler.environment(root), capture_output=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected == 0:
                    self.assertEqual(result.stdout.strip().decode('ascii'), parsed['desktop_user'])

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_acquisition_worker_contract(self):
        from fixture_render import rendered_path_text
        native, compiler = self.native_compiler()
        with tempfile.TemporaryDirectory(prefix='veth-a-') as directory:
            root = Path(directory)
            worker_dir, parent_dir = root / 'worker', root / 'parent'
            anchor, run, etc = root / 'usr', root / 'run', root / 'etc'
            endpoint_dir = run / 'app-veth'
            for path in (worker_dir, parent_dir, anchor, run, etc, endpoint_dir):
                path.mkdir(mode=0o755)
            endpoint_dir.chmod(0o755)
            endpoint = endpoint_dir / 'control.sock'
            policy_raw = fixture_raw({'podman': {'network': True}})
            policy = policy_parser.parse_configuration(policy_raw)
            address = policy['apps']['podman']['addresses'][0]
            gateway = str(ipaddress.IPv4Address(address) - 1)
            (etc / 'app-veth.json').write_bytes(policy_raw)
            namespace = root / 'namespace.fixture'
            namespace.write_bytes(b'namespace fixture')
            self.stage_native_policy(native, worker_dir)
            source = rendered_path_text((native / 'app-veth-podman-acquire.nim').read_text())
            for original, replacement in (('ownerAnchor = "/usr"', 'ownerAnchor = ' + json.dumps(str(anchor))),
                    ('runRoot = "/run"', 'runRoot = ' + json.dumps(str(run))),
                    ('policyPath = "/etc/app-veth.json"', 'policyPath = ' + json.dumps(str(etc / 'app-veth.json')))):
                self.assertIn(original, source)
                source = source.replace(original, replacement)
            (worker_dir / 'source.nim').write_text(source)
            worker = compiler.build(worker_dir, 'podman-acquire')
            compiler.executable_admission_smoke(worker, worker_dir, 'podman-acquire')
            compiler.appearance_smoke(worker, worker_dir, 'podman-acquire')
            source = rendered_path_text((native / 'app-veth-podman.nim').read_text())
            source = source.replace(json.dumps('/usr/local/libexec/app-veth-podman-acquire'), json.dumps(str(worker)))
            (parent_dir / 'source.nim').write_text(source)
            parent = compiler.build(parent_dir, 'podman-network')
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
                server.bind(str(endpoint))
                endpoint.chmod(0o666)
                server.listen(4)
                server.settimeout(5)
                for valid, reply in ((True, {'ready': True, 'address': address, 'gateway': gateway, 'interface': 'tap0'}),
                                     (False, {'ready': True, 'address': address, 'gateway': gateway, 'interface': 'eth0'})):
                    ready_r, ready_w = os.pipe()
                    exit_r, exit_w = os.pipe()
                    process = None
                    try:
                        process = subprocess.Popen([str(parent), '-c', '-r', str(ready_w),
                            '-e', str(exit_r), '--netns-type=path', str(namespace), 'tap0'],
                            pass_fds=(ready_w, exit_r), cwd=parent_dir, env=compiler.environment(parent_dir),
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        os.close(ready_w)
                        ready_w = -1
                        os.close(exit_r)
                        exit_r = -1
                        channel, _ = server.accept()
                        with channel:
                            channel.settimeout(5)
                            packet, ancillary, flags, _ = channel.recvmsg(512, socket.CMSG_SPACE(16))
                            rights = []
                            try:
                                for level, kind, data in ancillary:
                                    if level == socket.SOL_SOCKET and kind == socket.SCM_RIGHTS:
                                        values = array.array('i')
                                        values.frombytes(data)
                                        rights.extend(values)
                                self.assertFalse(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
                                self.assertEqual(json.loads(packet), {'app': 'podman'})
                                self.assertEqual(len(rights), 1)
                                self.assertEqual(os.read(rights[0], 64), b'namespace fixture')
                            finally:
                                for fd in rights:
                                    os.close(fd)
                            channel.send(json.dumps(reply).encode())
                            self.assertTrue(select.select([ready_r], [], [], 5)[0])
                            self.assertEqual(os.read(ready_r, 1), b'1' if valid else b'')
                            if valid:
                                os.write(exit_w, b'x')
                            self.assertEqual(process.wait(timeout=5), 0 if valid else 1)
                            self.assertEqual(channel.recv(1), b'')
                    finally:
                        if process is not None:
                            if process.poll() is None:
                                process.kill()
                                process.wait(timeout=5)
                            process.stdout.close()
                            process.stderr.close()
                        for fd in (ready_r, ready_w, exit_r, exit_w):
                            if fd >= 0:
                                os.close(fd)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_managed_lease_worker_handoff(self):
        from fixture_render import rendered_path_text
        native, compiler = self.native_compiler()
        with tempfile.TemporaryDirectory(prefix='veth-managed-') as name:
            root = Path(name)
            worker_dir, anchor, run, etc = (root / leaf for leaf in ('worker', 'usr', 'run', 'etc'))
            for directory in (worker_dir, anchor, run, etc):
                directory.mkdir(mode=0o755)
            endpoint_dir = run / 'app-veth'
            endpoint_dir.mkdir(mode=0o755)
            endpoint_dir.chmod(0o755)
            endpoint = endpoint_dir / 'control.sock'
            raw = fixture_raw({'fixture-browser': {'network': True},
                               'qbittorrent': {'network': True, 'peer_port': {'ethernet': 50309, 'wifi': 50409}}})
            policy = policy_parser.parse_configuration(raw)
            (etc / 'app-veth.json').write_bytes(raw)
            namespace = root / 'namespace.fixture'
            namespace.write_bytes(b'namespace fixture')
            self.stage_native_policy(native, worker_dir)
            (worker_dir / 'native_descriptors.nim').write_text((native / 'core/descriptors.nim').read_text())
            source = rendered_path_text((native / 'entrypoints/managed_lease.nim').read_text())
            for original, replacement in (('ownerAnchor = "/usr"', 'ownerAnchor = ' + json.dumps(str(anchor))),
                    ('runRoot = "/run"', 'runRoot = ' + json.dumps(str(run))),
                    ('policyPath = "/etc/app-veth.json"', 'policyPath = ' + json.dumps(str(etc / 'app-veth.json')))):
                self.assertIn(original, source)
                source = source.replace(original, replacement)
            (worker_dir / 'source.nim').write_text(source)
            worker = compiler.build(worker_dir, 'managed-lease')
            compiler.executable_admission_smoke(worker, worker_dir, 'managed-lease')
            compiler.appearance_smoke(worker, worker_dir, 'managed-lease')
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
                server.bind(str(endpoint))
                endpoint.chmod(0o666)
                server.listen(4)
                server.settimeout(5)
                for app, valid in (('fixture-browser', True), ('qbittorrent', True), ('fixture-browser', False)):
                    address = policy['apps'][app]['addresses'][0]
                    gateway = str(ipaddress.IPv4Address(address) - 1)
                    ports = [] if app != 'qbittorrent' else [50309, 50409]
                    peer_port = ports[0] if ports else None
                    with namespace.open('rb') as ns:
                        parent, child = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
                        with parent, child:
                            parent.settimeout(5)
                            process = subprocess.Popen([str(worker), app, address, str(ns.fileno()), str(child.fileno())],
                                pass_fds=(ns.fileno(), child.fileno()), cwd=worker_dir,
                                env=compiler.environment(worker_dir), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
                            try:
                                child.close()
                                connection, _ = server.accept()
                                with connection:
                                    connection.settimeout(5)
                                    packet, ancillary, flags, _ = connection.recvmsg(512, socket.CMSG_SPACE(16))
                                    rights = array.array('i')
                                    try:
                                        for level, kind, data in ancillary:
                                            self.assertEqual((level, kind), (socket.SOL_SOCKET, socket.SCM_RIGHTS))
                                            rights.frombytes(data)
                                        self.assertFalse(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
                                        self.assertEqual(json.loads(packet), {'app': app, 'address': address})
                                        self.assertEqual(len(rights), 1)
                                        self.assertEqual(os.read(rights[0], 64), b'namespace fixture')
                                    finally:
                                        for fd in rights:
                                            os.close(fd)
                                    reply = {'ready': True, 'address': address, 'gateway': gateway,
                                             'interface': 'eth0' if valid else 'tap0', 'peer_port': peer_port}
                                    connection.send(json.dumps(reply).encode())
                                    packet, ancillary, flags, _ = parent.recvmsg(4096, socket.CMSG_SPACE(16), socket.MSG_CMSG_CLOEXEC)
                                    rights = array.array('i')
                                    try:
                                        for level, kind, data in ancillary:
                                            self.assertEqual((level, kind), (socket.SOL_SOCKET, socket.SCM_RIGHTS))
                                            rights.frombytes(data)
                                        self.assertFalse(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
                                        self.assertEqual(process.wait(timeout=5), 0 if valid else 1)
                                        if valid:
                                            self.assertEqual(len(rights), 1)
                                            self.assertEqual(json.loads(packet), {'address': address, 'gateway': gateway,
                                                'interface': 'eth0', 'peer_port': peer_port, 'ports': ports})
                                            if ports:
                                                connection.send(b'{"peer_port":50409}')
                                                with socket.socket(fileno=os.dup(rights[0])) as transferred:
                                                    transferred.settimeout(5)
                                                    self.assertEqual(transferred.recv(4096), b'{"peer_port":50409}')
                                        else:
                                            self.assertFalse(packet)
                                            self.assertFalse(rights)
                                    finally:
                                        for fd in rights:
                                            os.close(fd)
                                    self.assertEqual(connection.recv(1), b'')
                            finally:
                                if process.poll() is None:
                                    process.kill()
                                    process.wait(timeout=5)
                                process.stderr.close()

                # Exercise the production Python adapter with the real
                # compiled worker and only the private fixture broker. The
                # initial lease must survive worker exit and close on owner exit.
                from concurrent.futures import ThreadPoolExecutor
                from labwc_managed_app import runtime
                address = policy['apps']['fixture-browser']['addresses'][0]
                gateway = str(ipaddress.IPv4Address(address) - 1)

                def broker_session():
                    connection, _ = server.accept()
                    with connection:
                        connection.settimeout(5)
                        packet, ancillary, flags, _ = connection.recvmsg(512, socket.CMSG_SPACE(16))
                        rights = array.array('i')
                        try:
                            for level, kind, data in ancillary:
                                self.assertEqual((level, kind), (socket.SOL_SOCKET, socket.SCM_RIGHTS))
                                rights.frombytes(data)
                            self.assertFalse(flags & (socket.MSG_TRUNC | socket.MSG_CTRUNC))
                            self.assertEqual(json.loads(packet), {'app': 'fixture-browser'})
                            self.assertEqual(len(rights), 1)
                            self.assertEqual(os.read(rights[0], 64), b'namespace fixture')
                        finally:
                            for descriptor in rights:
                                os.close(descriptor)
                        connection.send(json.dumps({'ready': True, 'address': address,
                            'gateway': gateway, 'interface': 'eth0'}).encode())
                        self.assertEqual(connection.recv(1), b'')

                with ThreadPoolExecutor(max_workers=1) as pool, namespace.open('rb') as ns:
                    broker_result = pool.submit(broker_session)
                    with mock.patch.object(client, '_native_worker_path', return_value=str(worker)), \
                            mock.patch.object(runtime, 'managed_subprocess_environment',
                                              return_value=compiler.environment(worker_dir)):
                        lease = client.NativeLease.for_namespace(ns.fileno(), 'fixture-browser')
                    try:
                        self.assertEqual((lease.address, lease.gateway, lease.interface), (address, gateway, 'eth0'))
                        self.assertIsNone(lease.peer_port_policy)
                        self.assertFalse(os.get_inheritable(lease.socket.fileno()))
                        self.assertNotEqual(lease.namespace_fd, ns.fileno())
                        self.assertIsNone(lease._attempt)
                        lease.check()
                        self.assertFalse(broker_result.done())
                    finally:
                        lease.close()
                    broker_result.result(timeout=5)

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_native_descriptor_handoff_and_bounded_readiness(self):
        from fixture_render import rendered_path_text
        native = SEED / 'scripts/native'
        spec = importlib.util.spec_from_file_location('podman_native_fixture', native / 'build-waybar-run.py')
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        with tempfile.TemporaryDirectory(prefix='podman-native-lease-') as directory:
            root = Path(directory)
            endpoint = root / 'lease.sock'
            worker = root / 'worker'
            namespace = root / 'namespace.fixture'
            namespace.write_bytes(b'namespace fixture')
            # No real network namespace or broker. The worker verifies only
            # the fixture descriptor and hands over a private Unix socket.
            worker.write_text(
                '#!/usr/bin/python3 -I\n'
                'import array,os,socket,sys\n'
                'assert os.read(3,64)==b"namespace fixture"\n'
                'assert sys.argv[1] in ("","10.203.0.2")\n'
                'with socket.socket(fileno=4) as handoff, socket.socket(socket.AF_UNIX,socket.SOCK_SEQPACKET) as lease:\n'
                '    lease.connect(' + repr(str(endpoint)) + ')\n'
                '    identity=b"10.203.0.2|10.203.0.1|tap0|none"\n'
                '    assert handoff.sendmsg([identity],[(socket.SOL_SOCKET,socket.SCM_RIGHTS,array.array("i",[lease.fileno()]))])==len(identity)\n')
            worker.chmod(0o700)
            source = rendered_path_text((native / 'app-veth-podman.nim').read_text())
            source = source.replace(json.dumps('/usr/local/libexec/app-veth-podman-acquire'),
                                    json.dumps(str(worker)))
            (root / 'source.nim').write_text(source)
            executable = compiler.build(root, 'podman-network')
            compiler.executable_admission_smoke(executable, root, 'podman-network')
            compiler.appearance_smoke(executable, root, 'podman-network')
            with socket.socket(socket.AF_UNIX, socket.SOCK_SEQPACKET) as server:
                server.bind(str(endpoint))
                server.listen(4)
                server.settimeout(4)
                for full, already_exiting in ((False,False),(True,False),(False,True)):
                    ready_read, ready_write = os.pipe()
                    exit_read, exit_write = os.pipe()
                    extra_read, extra_write = os.pipe()
                    process = None
                    connection = None
                    try:
                        if full:
                            os.set_blocking(ready_write, False)
                            try:
                                while True:
                                    os.write(ready_write, b'x'*4096)
                            except BlockingIOError:
                                pass
                            os.set_blocking(ready_write, True)
                        if already_exiting:
                            os.write(exit_write, b'x')
                        process = subprocess.Popen([str(executable), '-c', '-r', str(ready_write),
                            '-e', str(exit_read), '--netns-type=path', str(namespace), 'tap0'],
                            pass_fds=(ready_write, exit_read, extra_write),
                            env=compiler.environment(root), cwd=root,
                            stdout=subprocess.PIPE, stderr=subprocess.PIPE)
                        for fd in (ready_write,exit_read,extra_write):
                            os.close(fd)
                        ready_write=exit_read=extra_write=-1
                        if already_exiting:
                            self.assertEqual(process.wait(timeout=4),0)
                            self.assertEqual(os.read(ready_read,1),b'')
                            self.assertFalse(select.select([server],[],[],0)[0])
                        else:
                            connection,_=server.accept()
                            connection.settimeout(4)
                            self.assertTrue(select.select([extra_read],[],[],4)[0])
                            self.assertEqual(os.read(extra_read,1),b'')
                            if full:
                                self.assertEqual(process.wait(timeout=4),1)
                            else:
                                self.assertTrue(select.select([ready_read],[],[],4)[0])
                                self.assertEqual(os.read(ready_read,2),b'1')
                                os.write(exit_write,b'x')
                                self.assertEqual(process.wait(timeout=4),0)
                            self.assertEqual(connection.recv(1),b'')
                    finally:
                        if connection is not None: connection.close()
                        if process is not None:
                            if process.poll() is None: process.kill()
                            process.communicate(timeout=4)
                        for fd in (ready_read,ready_write,exit_read,exit_write,extra_read,extra_write):
                            if fd>=0: os.close(fd)

    def test_shared_ready_exit_descriptor_is_rejected_before_namespace_access(self):
        with mock.patch.object(podman_adapter.os, 'open') as opened, self.assertRaisesRegex(ValueError, 'distinct'):
            podman_adapter.main(['-c', '-r', '3', '-e', '3', '--netns-type=path', '/dev/null', 'tap0'])
        opened.assert_not_called()

    def test_version_probe_is_side_effect_free_before_any_namespace_import(self):
        with contextlib.redirect_stdout(io.StringIO()) as output, \
                mock.patch.object(podman_adapter.os, "open") as opened, \
                mock.patch.object(podman_adapter, "network_lease_type") as constructor:
            self.assertEqual(podman_adapter.main(["--version"]), 0)
        self.assertEqual(output.getvalue(), "app-veth-podman version 1.0.0\n")
        opened.assert_not_called()
        constructor.assert_not_called()

    def test_ready_and_exit_fds_follow_the_configured_bridge_helper_lifecycle(self):
        ready_read, ready_write = os.pipe()
        exit_read, exit_write = os.pipe()
        left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
        lease = mock.Mock(socket=left, interface="tap0")
        lease.retry_timeout.return_value = None
        lease.close.side_effect = left.close
        os.write(exit_write, b"stop")
        try:
            with mock.patch.object(podman_adapter, "Lease") as constructor:
                constructor.for_namespace.return_value = lease
                status = podman_adapter.main(["-c", "-r", str(ready_write), "-e", str(exit_read),
                                              "--netns-type=path", "--disable-host-loopback", "--mtu=65520",
                                              "/dev/null", "tap0"])
                self.assertEqual(constructor.for_namespace.call_args.args[1], "podman")
            self.assertEqual(status, 0)
            self.assertEqual(os.read(ready_read, 2), b"1")
            lease.check.assert_called_once()
            lease.close.assert_called_once()
            for descriptor in (ready_write, exit_read):
                with self.assertRaises(OSError):
                    os.fstat(descriptor)
        finally:
            os.close(ready_read); os.close(exit_write)
            left.close(); right.close()

    def test_failed_lease_closes_both_lifecycle_pipes_without_readiness(self):
        ready_read, ready_write = os.pipe()
        exit_read, exit_write = os.pipe()
        try:
            with mock.patch.object(podman_adapter, "Lease") as constructor:
                constructor.for_namespace.side_effect = ValueError("fixture lease rejected")
                with self.assertRaisesRegex(ValueError, "fixture lease rejected"):
                    podman_adapter.main(["-c", "-r", str(ready_write), "-e", str(exit_read),
                                         "--netns-type=path", "/dev/null", "tap0"])
            self.assertEqual(os.read(ready_read, 1), b"")
            for fd in (ready_write, exit_read):
                with self.assertRaises(OSError):
                    os.fstat(fd)
        finally:
            os.close(ready_read)
            os.close(exit_write)

    def test_poll_accepts_large_descriptor_numbers_and_prioritizes_exit(self):
        poller = mock.Mock()
        poller.poll.return_value = [(2048, select.POLLHUP)]
        with mock.patch.object(podman_adapter.select, "poll", return_value=poller):
            self.assertTrue(podman_adapter.lifecycle_events(None, 2048, 0.0001))
        poller.register.assert_called_once_with(2048, select.POLLIN | select.POLLHUP | select.POLLERR)
        poller.poll.assert_called_once_with(1)

    def test_unsupported_routing_is_rejected_before_namespace_access(self):
        for option in ("--enable-ipv6", "--outbound-addr=192.0.2.8", "--api-socket=/tmp/api.sock", "--cidr=10.0.2.0/24"):
            with self.subTest(option=option), mock.patch.object(podman_adapter.os, "open") as opened, self.assertRaises(ValueError):
                podman_adapter.main(["-c", "-r", "3", "--netns-type=path", option, "/run/podman-devops/netns", "tap0"])
            opened.assert_not_called()
        with contextlib.redirect_stdout(io.StringIO()) as output:
            self.assertEqual(podman_adapter.main(["--help"]), 0)
        self.assertNotIn("--enable-ipv6", output.getvalue())


class KernelFixtureTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("unshare") and shutil.which("ip"), "native iproute2 tools unavailable")
    def test_native_gateway_rejects_down_guest_and_accepts_up_guest_with_host_peer_down(self):
        commands = []
        def command(argv, **options):
            commands.append((argv, options))
            return '[{"ifname":"lo"}]' if argv[-3:] == ['-j', 'link', 'show'] else ''
        with mock.patch.object(broker, 'run', side_effect=command), \
                mock.patch.object(broker, 'route', return_value=('eth0', '192.0.2.1', 1500)), \
                mock.patch.object(broker, 'nft'), mock.patch.object(broker, 'event'):
            endpoints = types.SimpleNamespace(ids={0: 'fixture'}, host_fd=70)
            network = broker.Network(0, 70, 'codex', 1000, DEFAULT_POLICIES['codex'],
                                     ipaddress.IPv4Network('10.203.0.0/24'), endpoints)
            network.close()
        batch = next(options['data'] for argv, options in commands if '--' in argv and argv[-2:] == ['-batch', '-'])
        script = '''import json,subprocess,sys
def ip(*args,data=None):
    return subprocess.run(["/usr/sbin/ip",*args],input=data,capture_output=True,text=True,encoding="utf-8",timeout=3)
for args in (("link","add","eth0","type","veth","peer","name","host0"),
             ("addr","add","10.203.0.2/30","dev","eth0")):
    result=ip(*args);assert result.returncode==0,result.stderr
bad=ip("-batch","-",data="route add default via 10.203.0.1 dev eth0\\nlink set eth0 up\\n")
assert bad.returncode!=0 and "invalid gateway" in bad.stderr,bad.stderr
assert "UP" not in json.loads(ip("-j","link","show","dev","eth0").stdout)[0]["flags"]
result=ip("addr","del","10.203.0.2/30","dev","eth0");assert result.returncode==0,result.stderr
good=ip("-batch","-",data=sys.stdin.read())
assert good.returncode==0,good.stderr
assert "UP" not in json.loads(ip("-j","link","show","dev","host0").stdout)[0]["flags"]
assert json.loads(ip("-j","route","show","default").stdout)[0]["gateway"]=="10.203.0.1"
'''
        result = subprocess.run(["/usr/bin/unshare", "-Urn", sys.executable, "-I", "-B", "-c", script],
                                input=batch, capture_output=True, text=True, encoding="utf-8", timeout=10)
        if result.returncode and result.stderr.startswith("unshare: unshare failed: Operation not permitted"):
            self.skipTest("unprivileged kernel namespaces are unavailable")
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(shutil.which("unshare") and shutil.which("ip"), "native iproute2 tools unavailable")
    def test_native_on_demand_pairs_use_fixed_names_and_recover_after_interruption(self):
        # Native link creation/recovery run in a fresh user/net namespace.
        # Sysctl policy is verified separately: this check does not write it.
        commands = []
        links = ManagedLinkFixture()
        def command(argv, **options):
            commands.append((argv, options))
            return links.run(argv, **options)
        with mock.patch.object(broker, "run", side_effect=command), \
                mock.patch.object(broker, "event"):
            endpoints = broker.EndpointPool(ipaddress.IPv4Network("10.203.0.0/24"))
            self.assertEqual(commands, [])
            for slot in (0, 1, 31):
                endpoints.acquire(slot)
            identities = dict(endpoints.ids)
            creation = [(argv[1:], options.get("data")) for argv, options in commands
                        if argv[0] == "/usr/sbin/ip"]
            for slot, identity in identities.items():
                endpoints.release(slot, identity)
            endpoints.close()
        script = '''import ipaddress,json,subprocess,sys
sys.path.insert(0,sys.argv[2])
fixture=json.load(sys.stdin)
def ip(*args, data=None):
    result=subprocess.run(["/usr/sbin/ip",*args],input=data,capture_output=True,text=True,timeout=5)
    assert result.returncode == 0, result.stderr
    return result.stdout
for argv,data in fixture["creation"]:
    ip(*argv,data=data)
links={row["ifname"]:row for row in json.loads(ip("-j","-d","link","show"))}
addresses={row["ifname"]:row for row in json.loads(ip("-j","-4","addr","show"))}
assert len(links) == len(fixture["ids"])*2+1
for slot in map(int,fixture["ids"]):
    for name in (f"veth{slot}-app",f"veth{slot}-peer"):
        assert links[name]["linkinfo"]["info_kind"] == "veth"
        assert "UP" not in links[name]["flags"]
    name=f"veth{slot}-app"
    assert links[name]["ifalias"] == "app-veth:"+fixture["ids"][str(slot)]
    addr=addresses[name]["addr_info"]
    assert len(addr) == 1 and addr[0]["prefixlen"] == 30
    assert addr[0]["local"] == str(ipaddress.IPv4Address(int(ipaddress.IPv4Address("10.203.0.0"))+slot*4+1))
for slot in (0,1,31):
    name=f"veth{slot}-app"
    ip("link","set","dev",name,"mtu","1420","up")
    current=json.loads(ip("-j","link","show","dev",name))[0]
    assert current["ifindex"] == links[name]["ifindex"] and current["ifname"] == name
    assert current["ifalias"] == "app-veth:"+fixture["ids"][str(slot)]
    assert "UP" in current["flags"] and current["mtu"] == 1420
    ip("link","set","dev",name,"down")
import runpy
module=runpy.run_path(sys.argv[1])
module["apply_network_identity"].__globals__["read_ruleset_template"]=lambda:fixture["ruleset"]
module["apply_network_identity"](fixture["network"])
recovery=module["recover_endpoints"]
recovery()
assert [row["ifname"] for row in json.loads(ip("-j","link","show"))] == ["lo"]
ip("link","add","name","veth0-app","type","veth","peer","name","veth0-peer")
recovery()
assert {row["ifname"] for row in json.loads(ip("-j","link","show"))} == {"lo","veth0-app","veth0-peer"}
print("native boot pool: fixed pairs DOWN, gateway addresses, stable names/indexes and recovery passed")
'''
        result = subprocess.run(["/usr/bin/unshare", "-Urn", sys.executable, "-I", "-B", "-c", script, broker.__file__, str(LIBRARY)],
                                input=json.dumps({"creation": creation, "ids": identities, "network": DEFAULT_CONFIGURATION["network"], "ruleset": broker.read_ruleset_template()}), capture_output=True,
                                text=True, encoding="utf-8", timeout=20)
        if result.returncode and result.stderr.startswith("unshare: unshare failed: Operation not permitted"):
            self.skipTest("unprivileged kernel namespaces are unavailable")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("fixed pairs DOWN", result.stdout)

    @unittest.skipUnless(shutil.which("bwrap") and hasattr(os, "pidfd_open"), "native Bubblewrap or pidfds unavailable")
    def test_real_blocked_bubblewrap_init_can_be_inspected_and_pinned_by_its_creator(self):
        # This exercises Linux namespace ownership and real pidfds. It does
        # not load or prove enforcement of the repository's AppArmor policy.
        info_read, info_write = os.pipe()
        block_read, block_write = os.pipe()
        process = None
        pidfd = None
        try:
            process = subprocess.Popen([shutil.which("bwrap"), "--unshare-user", "--unshare-pid", "--unshare-net",
                "--tmpfs", "/", "--ro-bind", "/usr", "/usr",
                "--symlink", "usr/bin", "/bin", "--symlink", "usr/lib", "/lib",
                "--symlink", "usr/lib64", "/lib64", "--proc", "/proc",
                "--dev", "/dev", "--cap-drop", "ALL", "--info-fd", str(info_write),
                "--block-fd", str(block_read), "/usr/bin/true"],
                pass_fds=(info_write, block_read), stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
            os.close(info_write); info_write = None
            os.close(block_read); block_read = None
            pid = supervisor._read_bwrap_sandbox_pid(info_read, process)
            pidfd = client.pin_sandbox_init(pid)
            namespace_fd = os.open(f"/proc/{pid}/ns/net", os.O_RDONLY | os.O_CLOEXEC)
            try:
                broker.namespace_owner(namespace_fd, os.getuid())
            finally:
                os.close(namespace_fd)
            self.assertIsNone(process.poll())
            signal.pidfd_send_signal(pidfd, signal.SIGKILL)
            process.wait(timeout=5)
        finally:
            if pidfd is not None:
                try:
                    signal.pidfd_send_signal(pidfd, signal.SIGKILL)
                except ProcessLookupError:
                    pass
                os.close(pidfd)
            for fd in (info_read, info_write, block_read, block_write):
                if fd is not None:
                    os.close(fd)
            if process is not None:
                if process.poll() is None:
                    process.kill()
                process.wait(timeout=5)
                process.stderr.close()

    @unittest.skipUnless(shutil.which('bwrap') and hasattr(os, 'pidfd_open')
                         and shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native Bubblewrap, pidfds and compiler required')
    def test_real_bubblewrap_monitor_survives_group_stop_until_the_payload_closes(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            gate_dir = root / 'gate'
            gate_dir.mkdir()
            gate = build_payload_helper(gate_dir, 'payload-gate')
            payload = root / 'payload.py'
            payload.write_text('''import signal, sys, time
from pathlib import Path
root = Path(sys.argv[1])
def stopped(signum, frame):
    signal.signal(signal.SIGINT, signal.SIG_IGN)
    time.sleep(0.1)
    (root / 'closed').write_text('graceful')
    raise SystemExit(0)
signal.signal(signal.SIGINT, stopped)
(root / 'ready').write_text('ready')
time.sleep(30)
''', encoding='utf-8')
            worker = '''import subprocess, sys
from pathlib import Path
library, directory, bwrap, gate = sys.argv[1:]
sys.path.insert(0, library)
from labwc_managed_app import network_namespace as supervisor
supervisor.STARTUP_GATE_HELPER = gate
root = Path(directory)
native_pin = supervisor.pin_sandbox_init
native_popen = subprocess.Popen
def pin(pid):
    descriptor = native_pin(pid)
    (root / 'init.pid').write_text(str(pid))
    return descriptor
def launch(*args, **options):
    process = native_popen(*args, **options)
    (root / 'monitor.pid').write_text(str(process.pid))
    return process
supervisor.pin_sandbox_init = pin
supervisor.subprocess.Popen = launch
command = [bwrap, '--unshare-user', '--unshare-pid', '--unshare-net', '--new-session',
           '--die-with-parent', '--tmpfs', '/', '--ro-bind', '/usr', '/usr',
           '--symlink', 'usr/bin', '/bin', '--symlink', 'usr/lib', '/lib',
           '--symlink', 'usr/lib64', '/lib64', '--ro-bind', library, library,
           '--bind', directory, directory, '--proc', '/proc', '--dev', '/dev',
           '--cap-drop', 'ALL']
raise SystemExit(supervisor.run_veth_sandbox(command,
    [sys.executable, '-I', '-B', str(root / 'payload.py'), directory], directory, (),
    app='qbittorrent', network=False, graceful_shutdown=True))
'''
            process = subprocess.Popen([sys.executable, '-I', '-B', '-c', worker,
                str(LIBRARY), directory, shutil.which('bwrap'), str(gate)], stdin=subprocess.DEVNULL,
                stdout=subprocess.DEVNULL, stderr=subprocess.PIPE, start_new_session=True)
            payload_pidfd = monitor_pidfd = None
            try:
                deadline = time.monotonic() + 5
                while not (root / 'ready').exists():
                    if process.poll() is not None or time.monotonic() >= deadline:
                        self.fail('private Bubblewrap fixture did not become ready')
                    time.sleep(0.01)
                init_pid = int((root / 'init.pid').read_text(encoding='utf-8'))
                children = Path(f'/proc/{init_pid}/task/{init_pid}/children').read_text(encoding='ascii').split()
                self.assertEqual(len(children), 1)
                payload_pidfd = os.pidfd_open(int(children[0]))
                monitor_pidfd = os.pidfd_open(int((root / 'monitor.pid').read_text(encoding='utf-8')))
                # Model systemd's control-group SIGINT: the monitor and payload
                # are in different process groups because of --new-session.
                signal.pidfd_send_signal(monitor_pidfd, signal.SIGINT)
                signal.pidfd_send_signal(payload_pidfd, signal.SIGINT)
                process.send_signal(signal.SIGINT)
                _, errors = process.communicate(timeout=5)
                self.assertEqual(process.returncode, 130, errors.decode('utf-8'))
                self.assertTrue((root / 'closed').is_file(), 'Bubblewrap ended the payload before graceful close')
                self.assertEqual((root / 'closed').read_text(encoding='utf-8'), 'graceful')
            finally:
                if process.poll() is None:
                    process.kill()
                process.communicate(timeout=5)
                for descriptor in (payload_pidfd, monitor_pidfd):
                    if descriptor is not None:
                        os.close(descriptor)

    @unittest.skipUnless(shutil.which("unshare") and shutil.which("nft"), "native nftables tools unavailable")
    def test_native_nftables_accepts_static_rules_and_all_lease_transactions(self):
        transactions = []
        links = ManagedLinkFixture()
        def command(argv, **options):
            return links.run(argv, **options)
        with mock.patch.object(broker, "run", side_effect=command), \
                mock.patch.object(broker, "route", return_value=("wg0", "192.0.2.8", 1420)), \
                mock.patch.object(broker, "nft", side_effect=transactions.append), \
                mock.patch.object(broker, "event"), mock.patch.object(broker.Network, "reserve"):
            endpoints = broker.EndpointPool(ipaddress.IPv4Network("10.203.0.0/24"))
            for app in ("codex", "podman", "qbittorrent", "discord"):
                network = broker.Network(0, 70, app, 1000, DEFAULT_POLICIES[app], ipaddress.IPv4Network("10.203.0.0/24"), endpoints)
                network.close()
            endpoints.close()
        result = subprocess.run(["/usr/bin/unshare", "-Urn", "/usr/sbin/nft", "--check", "-f", "-"],
                                input=broker.RULESET + "".join(transactions), capture_output=True,
                                text=True, encoding="utf-8", timeout=15)
        if result.returncode and result.stderr.startswith("unshare: unshare failed: Operation not permitted"):
            self.skipTest("unprivileged kernel namespaces are unavailable")
        self.assertEqual(result.returncode, 0, result.stderr)

    @unittest.skipUnless(all(shutil.which(tool) for tool in ("unshare", "ip", "nft", "nsenter", "conntrack")), "kernel networking tools unavailable")
    def test_real_veth_dns_and_host_isolation_inside_unprivileged_namespaces(self):
        # All links, sysctls and nft state belong to this new user/network
        # namespace. The host network is never entered or modified. A local
        # UDP echo endpoint stands in for resolved; this verifies packet/NAT
        # plumbing, not resolved's DNS processing or any Internet access.
        script = '''import importlib.machinery, importlib.util, ipaddress, json, os, select, socket, subprocess, sys, threading
sys.path.insert(0,sys.argv[2])
policies=json.loads(sys.argv[3])
loader=importlib.machinery.SourceFileLoader("fixture_broker",sys.argv[1])
spec=importlib.util.spec_from_loader(loader.name,loader)
b=importlib.util.module_from_spec(spec); loader.exec_module(b)
b.run(["/usr/sbin/ip","link","set","lo","up"])
b.run(["/usr/sbin/sysctl","-q","-w","net.ipv4.ip_forward=1"])
b.run(["/usr/sbin/ip","link","add","dummy0","type","dummy"])
b.run(["/usr/sbin/ip","addr","add","192.0.2.1/24","dev","dummy0"])
b.run(["/usr/sbin/ip","link","set","dummy0","up"])
b.route=lambda **options:("dummy0","192.0.2.1",1500)
b.read_ruleset_template=lambda:sys.argv[4]
b.apply_network_identity(json.loads(sys.argv[5]))
b.nft(b.RULESET)
endpoints=b.EndpointPool(ipaddress.IPv4Network("10.203.0.0/24"))
child=subprocess.Popen(["/usr/bin/unshare","-n","/usr/bin/sleep","30"])
fd=None; network=None; remote=None; remote_fd=None
try:
    import time
    for attempt in range(100):
        time.sleep(.01)
        fd=os.open(f"/proc/{child.pid}/ns/net",os.O_RDONLY)
        if os.fstat(fd).st_ino != os.stat("/proc/self/ns/net").st_ino: break
        os.close(fd);fd=None
    assert fd is not None
    network=b.Network(0,fd,"chromium",os.getuid(),policies["chromium"],ipaddress.IPv4Network("10.203.0.0/24"),endpoints)
    with socket.socket(socket.AF_INET,socket.SOCK_DGRAM) as dns:
        dns.bind(("127.0.0.1",53053));dns.settimeout(5)
        def answer():
            data,peer=dns.recvfrom(1024);dns.sendto(data,peer)
        thread=threading.Thread(target=answer);thread.start()
        query="import socket;s=socket.socket(socket.AF_INET,socket.SOCK_DGRAM);s.settimeout(3);s.sendto(b'fixture',('10.0.2.3',53));assert s.recv(1024)==b'fixture'"
        b.run(["/usr/bin/nsenter",f"--net=/proc/self/fd/{fd}","--",sys.executable,"-I","-B","-c",query],fds=(fd,))
        thread.join(timeout=5);assert not thread.is_alive()
    blocked="import socket;s=socket.socket();s.settimeout(.2);assert s.connect_ex(('10.203.0.1',53053)) != 0"
    b.run(["/usr/bin/nsenter",f"--net=/proc/self/fd/{fd}","--",sys.executable,"-I","-B","-c",blocked],fds=(fd,))
    network.close();network=None
    # Model an Internet peer behind an isolated routed uplink. The peer's
    # public test address is outside the LAN blocklist; no real network exists.
    remote=subprocess.Popen(["/usr/bin/unshare","-n","/usr/bin/sleep","30"])
    for attempt in range(100):
        time.sleep(.01)
        remote_fd=os.open(f"/proc/{remote.pid}/ns/net",os.O_RDONLY)
        if os.fstat(remote_fd).st_ino != os.stat("/proc/self/ns/net").st_ino: break
        os.close(remote_fd);remote_fd=None
    assert remote_fd is not None
    b.run(["/usr/sbin/ip","link","del","dummy0"])
    b.run(["/usr/sbin/ip","link","add","dummy0","type","veth","peer","name","wanpeer"])
    b.run(["/usr/sbin/ip","link","set","wanpeer","netns",f"/proc/self/fd/{remote_fd}"],fds=(remote_fd,))
    b.run(["/usr/sbin/ip","-batch","-"],data="addr add 192.0.2.1/24 dev dummy0\\nlink set dummy0 up\\nroute add 203.0.113.2/32 via 192.0.2.2 dev dummy0\\n")
    b.run(["/usr/bin/nsenter",f"--net=/proc/self/fd/{remote_fd}","--","/usr/sbin/ip","-batch","-"],
          data="link set lo up\\naddr add 203.0.113.2/32 dev lo\\naddr add 192.0.2.2/24 dev wanpeer\\nlink set wanpeer up\\nroute add default via 192.0.2.1 dev wanpeer\\n",fds=(remote_fd,))
    b.refresh_lan_networks(None)
    # A second forward hook defaults to drop, as the installed base policy does.
    b.nft('table inet fixture_base { chain forward { type filter hook forward priority 0; policy drop; '
          'iifname '+b.INTERFACE_MATCH+' accept; oifname '+b.INTERFACE_MATCH+' accept; } }')
    network=b.Network(0,fd,"qbittorrent",os.getuid(),dict(policies["qbittorrent"],peer_ingress=True),ipaddress.IPv4Network("10.203.0.0/24"),endpoints)
    port=policies["qbittorrent"]["peer_port"]
    server_code="""import socket,sys
kind=int(sys.argv[1]); address=sys.argv[2]; port=int(sys.argv[3]); expected=sys.argv[4]
with socket.socket(socket.AF_INET,kind) as listener:
    listener.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    listener.settimeout(4); listener.bind((address,port))
    if kind==socket.SOCK_STREAM: listener.listen(1)
    print('ready',flush=True)
    if kind==socket.SOCK_DGRAM:
        data,peer=listener.recvfrom(2048)
        assert peer[0]==expected
        if expected=='192.0.2.1': assert peer[1]==int(sys.argv[5])
        listener.sendto(data,peer)
    else:
        connection,peer=listener.accept()
        with connection:
            connection.settimeout(4); assert peer[0]==expected
            if expected=='192.0.2.1': assert peer[1]==int(sys.argv[5])
            received=b''
            while len(received)<131072:
                part=connection.recv(65536); assert part; received+=part
            connection.sendall(received)
"""
    client_code="""import socket,sys
kind=int(sys.argv[1]); address=sys.argv[2]; port=int(sys.argv[3]); source=sys.argv[4]; source_port=int(sys.argv[5])
payload=b'p'*(1024 if kind==socket.SOCK_DGRAM else 131072)
with socket.socket(socket.AF_INET,kind) as connection:
    connection.setsockopt(socket.SOL_SOCKET,socket.SO_REUSEADDR,1)
    connection.settimeout(4); connection.bind((source,source_port)); connection.connect((address,port))
    connection.sendall(payload); received=b''
    while len(received)<len(payload):
        part=connection.recv(65536); assert part; received+=part
    assert received==payload
"""
    def exchange(server_fd,client_fd,kind,server_address,destination,listen_port,source,source_port,expected):
        prefix=["/usr/bin/nsenter",f"--net=/proc/self/fd/{server_fd}","--",sys.executable,"-I","-B","-c"]
        server=subprocess.Popen([*prefix,server_code,str(kind),server_address,str(listen_port),expected,str(port)],
                                pass_fds=(server_fd,),stdout=subprocess.PIPE,stderr=subprocess.PIPE,text=True,encoding='utf-8')
        try:
            assert select.select([server.stdout],[],[],5)[0], 'peer fixture did not become ready'
            assert server.stdout.readline()=='ready\\n'
            b.run(["/usr/bin/nsenter",f"--net=/proc/self/fd/{client_fd}","--",sys.executable,"-I","-B","-c",
                   client_code,str(kind),destination,str(listen_port),source,str(source_port)],fds=(client_fd,))
            output,error=server.communicate(timeout=5)
            assert server.returncode==0,error
        finally:
            if server.poll() is None: server.kill()
            server.communicate(timeout=5)
    for kind in (socket.SOCK_STREAM,socket.SOCK_DGRAM):
        exchange(remote_fd,fd,kind,'203.0.113.2','203.0.113.2',4242,network.address,port,'192.0.2.1')
        exchange(fd,remote_fd,kind,network.address,'192.0.2.1',port,'203.0.113.2',0,'203.0.113.2')
    b.run(["/usr/bin/nsenter",f"--net=/proc/self/fd/{fd}","--",sys.executable,"-I","-B","-c",blocked],fds=(fd,))
    network.close();network=None
    print("isolated kernel veth UDP DNS NAT, host guard and qBittorrent bidirectional TCP/UDP payloads passed")
finally:
    if network is not None: network.close()
    endpoints.close()
    if fd is not None: os.close(fd)
    if remote_fd is not None: os.close(remote_fd)
    if remote is not None: remote.terminate();remote.wait(timeout=5)
    child.terminate();child.wait(timeout=5)
'''
        result = subprocess.run(["/usr/bin/unshare", "-Urnmpf", "--mount-proc", sys.executable, "-I", "-B", "-c", script, broker.__file__, str(LIBRARY), json.dumps(DEFAULT_POLICIES), broker.RULESET, json.dumps(DEFAULT_CONFIGURATION["network"])],
                                capture_output=True, text=True, encoding="utf-8", timeout=30)
        if result.returncode and result.stderr.startswith("unshare: unshare failed: Operation not permitted"):
            self.skipTest("unprivileged kernel namespaces are unavailable")
        if result.returncode and 'sysctl: permission denied on key "net.ipv4.ip_forward"' in result.stderr:
            self.skipTest("environment denies sysctl writes even in an isolated user/network namespace")
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("isolated kernel veth UDP DNS NAT", result.stdout)


class DNSFrontendFixtureTests(unittest.TestCase):
    @unittest.skipUnless(shutil.which("dnsmasq"), "packaged dnsmasq is required for the loopback fixture")
    def test_native_frontend_caches_valid_answers_clears_ad_and_flushes_on_hup(self):
        # Only this private high-port daemon and handcrafted loopback upstream
        # run. No host resolver, service, firewall, route or DNS data changes.
        def wire_name(name):
            return b"".join(bytes([len(label)]) + label.encode("ascii") for label in name.split(".")) + b"\0"

        def response(query, data, *, authenticated=False, failure=False):
            end = 12
            while query[end]:
                end += query[end] + 1
            question = query[12:end + 5]
            kind, dns_class = struct.unpack("!HH", question[-4:])
            flags = (0x8180 | (struct.unpack("!H", query[2:4])[0] & 0x10)
                     | (0x20 if authenticated else 0) | (2 if failure else 0))
            # A short upstream TTL exercises the configured local minimum.
            answer = b"" if failure else b"\xc0\x0c" + struct.pack("!HHIH", kind, dns_class, 5, len(data)) + data
            return query[:2] + struct.pack("!HHHHH", flags, 1, 0 if failure else 1, 0, 0) + question + answer

        def receive_exact(channel, count):
            data = b""
            while len(data) < count:
                part = channel.recv(count - len(data))
                self.assertTrue(part, "fixture TCP stream closed early")
                data += part
            return data

        with tempfile.TemporaryDirectory(prefix="veth-dns-frontend-") as directory, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as upstream, \
                socket.socket(socket.AF_INET, socket.SOCK_STREAM) as tcp_upstream, \
                socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as client_socket:
            upstream.bind(("127.0.0.1", 0))
            upstream.settimeout(3)
            upstream_port = upstream.getsockname()[1]
            tcp_upstream.bind(("127.0.0.1", upstream_port))
            tcp_upstream.listen(1)
            tcp_upstream.settimeout(3)
            client_socket.settimeout(3)
            with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as reservation:
                reservation.bind(("127.0.0.1", 0))
                port = reservation.getsockname()[1]
            config = Path(directory) / "dnsmasq.conf"
            text = read_text(TARGET / "etc/dnsmasq-app-veth.conf")
            rendered = SystemDNSRenderingTests().mapping()
            self.assertEqual(rendered.returncode, 0, rendered.stderr)
            values = dict(line.split("=", 1) for line in rendered.stdout.splitlines())
            for name, value in values.items():
                text = text.replace("__INSTALLER_" + name + "__", value)
            self.assertNotIn("__INSTALLER_", text)
            text = text.replace("port=53053\n", f"port={port}\n").replace(
                "server=127.0.0.1#53054\n", f"server=127.0.0.1#{upstream_port}\n")
            config.write_text(text, encoding="ascii")
            with (Path(directory) / "daemon.log").open("w+", encoding="utf-8") as log:
                process = subprocess.Popen([shutil.which("dnsmasq"), "--keep-in-foreground",
                    "--conf-file=" + str(config), "--pid-file=",
                    "--user=" + pwd.getpwuid(os.getuid()).pw_name,
                    "--group=" + grp.getgrgid(os.getgid()).gr_name], stdout=log, stderr=log)
                try:
                    deadline = time.monotonic() + 5
                    while True:
                        if process.poll() is not None:
                            log.seek(0)
                            self.fail("dnsmasq exited before readiness: " + log.read(2000))
                        try:
                            with socket.create_connection(("127.0.0.1", port), timeout=.1):
                                break
                        except OSError:
                            if time.monotonic() >= deadline:
                                self.fail("fixture dnsmasq listener did not become ready")
                            time.sleep(.01)
                    # Dnsmasq's own interface discovery opens NETLINK_ROUTE.
                    netlink = Path("/proc/net/netlink").read_text(encoding="ascii")
                    self.assertTrue(any(row.split()[1:3] == ["0", str(process.pid)]
                                        for row in netlink.splitlines()[1:]), netlink)
                    cases = (("host.private", 1, socket.inet_aton("10.1.2.3"), False, False),
                             ("authenticated.private", 1, socket.inet_aton("10.9.8.7"), True, False),
                             ("printer", 1, socket.inet_aton("192.168.1.4"), False, False),
                             ("host.private", 28, socket.inet_pton(socket.AF_INET6, "fd00::123"), False, False),
                             ("3.2.1.10.in-addr.arpa", 12, wire_name("host.private"), False, False),
                             ("text.private", 16, b"\x05hello", True, False),
                             ("bogus.example", 1, b"", False, True))
                    for name, kind, data, authenticated, failure in cases:
                        with self.subTest(name=name, kind=kind, authenticated=authenticated):
                            query = struct.pack("!HHHHHH", 1234, 0x120, 1, 0, 0, 0) + wire_name(name) + struct.pack("!HH", kind, 1)
                            client_socket.sendto(query, ("127.0.0.1", port))
                            forwarded, peer = upstream.recvfrom(4096)
                            upstream.sendto(response(forwarded, data, authenticated=authenticated, failure=failure), peer)
                            # Dnsmasq may retry a SERVFAIL before returning it.
                            # Bound and answer those retries on the same fixture.
                            for attempt in range(4):
                                ready, _, _ = select.select([client_socket, upstream], [], [], 3)
                                self.assertTrue(ready, "fixture DNS response timed out")
                                if client_socket in ready:
                                    reply = client_socket.recv(4096)
                                    break
                                forwarded, peer = upstream.recvfrom(4096)
                                upstream.sendto(response(forwarded, data, authenticated=authenticated, failure=failure), peer)
                            else:
                                self.fail("fixture DNS retry limit reached")
                            flags = struct.unpack("!H", reply[2:4])[0]
                            self.assertEqual(flags & 0xf, 2 if failure else 0)
                            # The cache owns the frontend response; Stubby's
                            # authenticated AD bit is intentionally not
                            # proxied through cached dnsmasq answers.
                            self.assertFalse(flags & 0x20)
                            if data:
                                self.assertTrue(reply.endswith(data), reply)
                            if not failure and kind in (1, 16):
                                client_socket.sendto(query, ("127.0.0.1", port))
                                ready, _, _ = select.select([client_socket, upstream], [], [], 3)
                                self.assertIn(client_socket, ready, "cache hit contacted upstream")
                                self.assertNotIn(upstream, ready, "cache hit contacted upstream")
                                cached = client_socket.recv(4096)
                                self.assertTrue(cached.endswith(data), cached)
                                self.assertFalse(struct.unpack("!H", cached[2:4])[0] & 0x20)
                                end = 12
                                while cached[end]:
                                    end += cached[end] + 1
                                answer_start = end + 5
                                ttl = struct.unpack("!I", cached[answer_start + 6:answer_start + 10])[0]
                                self.assertGreaterEqual(ttl, int(values["SYSTEM_DNS_CACHE_MIN_TTL"]) - 1)
                    # Policy changes require a Stubby restart (which also
                    # restarts this PartOf frontend). SIGHUP is also a native
                    # dnsmasq cache flush, verified here without host services.
                    process.send_signal(signal.SIGHUP)
                    query = struct.pack("!HHHHHH", 1236, 0x120, 1, 0, 0, 0) + wire_name("host.private") + struct.pack("!HH", 1, 1)
                    deadline = time.monotonic() + 3
                    while True:
                        client_socket.sendto(query, ("127.0.0.1", port))
                        ready, _, _ = select.select([client_socket, upstream], [], [], .1)
                        if upstream in ready:
                            forwarded, peer = upstream.recvfrom(4096)
                            updated = socket.inet_aton("10.5.6.7")
                            upstream.sendto(response(forwarded, updated, authenticated=True), peer)
                            break
                        if client_socket in ready:
                            client_socket.recv(4096)
                        self.assertLess(time.monotonic(), deadline, "SIGHUP did not clear cache")
                    reply = client_socket.recv(4096)
                    self.assertTrue(reply.endswith(updated), reply)
                    self.assertFalse(struct.unpack("!H", reply[2:4])[0] & 0x20)
                    # Negative caching uses the upstream SOA's TTL/minimum.
                    # Keep the negative record separate from all positive cases.
                    query = struct.pack("!HHHHHH", 1237, 0x100, 1, 0, 0, 0) + wire_name("absent.example") + struct.pack("!HH", 1, 1)
                    client_socket.sendto(query, ("127.0.0.1", port))
                    forwarded, peer = upstream.recvfrom(4096)
                    end = 12
                    while forwarded[end]:
                        end += forwarded[end] + 1
                    question = forwarded[12:end + 5]
                    soa = wire_name("ns.example") + wire_name("hostmaster.example") + struct.pack("!IIIII", 1, 60, 60, 600, 5)
                    authority = wire_name("example") + struct.pack("!HHIH", 6, 1, 5, len(soa)) + soa
                    negative = forwarded[:2] + struct.pack("!HHHHH", 0x8183, 1, 0, 1, 0) + question + authority
                    upstream.sendto(negative, peer)
                    reply = client_socket.recv(4096)
                    self.assertEqual(struct.unpack("!H", reply[2:4])[0] & 0xf, 3)
                    client_socket.sendto(query, ("127.0.0.1", port))
                    ready, _, _ = select.select([client_socket, upstream], [], [], 3)
                    self.assertIn(client_socket, ready, "negative cache hit contacted upstream")
                    self.assertNotIn(upstream, ready, "negative cache hit contacted upstream")
                    cached = client_socket.recv(4096)
                    self.assertEqual(struct.unpack("!H", cached[2:4])[0] & 0xf, 3)
                    # A client's explicit Checking Disabled request must not
                    # populate the shared cache used by validating clients.
                    question = wire_name("checking-disabled.example") + struct.pack("!HH", 1, 1)
                    query = struct.pack("!HHHHHH", 1238, 0x110, 1, 0, 0, 0) + question
                    client_socket.sendto(query, ("127.0.0.1", port))
                    forwarded, peer = upstream.recvfrom(4096)
                    self.assertTrue(struct.unpack("!H", forwarded[2:4])[0] & 0x10)
                    unchecked = socket.inet_aton("192.0.2.10")
                    upstream.sendto(response(forwarded, unchecked), peer)
                    self.assertTrue(client_socket.recv(4096).endswith(unchecked))
                    query = struct.pack("!HHHHHH", 1239, 0x100, 1, 0, 0, 0) + question
                    client_socket.sendto(query, ("127.0.0.1", port))
                    ready, _, _ = select.select([client_socket, upstream], [], [], 3)
                    self.assertIn(upstream, ready, "checking-disabled answer contaminated the shared cache")
                    self.assertNotIn(client_socket, ready, "validating client received an unchecked cached answer")
                    forwarded, peer = upstream.recvfrom(4096)
                    self.assertFalse(struct.unpack("!H", forwarded[2:4])[0] & 0x10)
                    checked = socket.inet_aton("192.0.2.20")
                    upstream.sendto(response(forwarded, checked), peer)
                    self.assertTrue(client_socket.recv(4096).endswith(checked))
                    # TCP clients must retain the same upstream policy.
                    with socket.create_connection(("127.0.0.1", port), timeout=3) as tcp_client:
                        query = struct.pack("!HHHHHH", 1235, 0x120, 1, 0, 0, 0) + wire_name("tcp.private") + struct.pack("!HH", 1, 1)
                        tcp_client.sendall(struct.pack("!H", len(query)) + query)
                        channel, _ = tcp_upstream.accept()
                        with channel:
                            channel.settimeout(3)
                            forwarded = receive_exact(channel, struct.unpack("!H", receive_exact(channel, 2))[0])
                            answer = response(forwarded, socket.inet_aton("10.2.3.4"), authenticated=True)
                            channel.sendall(struct.pack("!H", len(answer)) + answer)
                        reply = receive_exact(tcp_client, struct.unpack("!H", receive_exact(tcp_client, 2))[0])
                        self.assertTrue(reply.endswith(socket.inet_aton("10.2.3.4")))
                        self.assertFalse(struct.unpack("!H", reply[2:4])[0] & 0x20)
                finally:
                    if process.poll() is None:
                        process.terminate()
                    try:
                        process.wait(timeout=5)
                    except subprocess.TimeoutExpired:
                        process.kill()
                        process.wait(timeout=5)


class SystemDNSRenderingTests(unittest.TestCase):
    stubby_binary = shutil.which("stubby")
    root_key = Path("/usr/share/dns/root.key")

    @staticmethod
    def identity_policy():
        # Read the canonical public policy as literal data; tests must not pin
        # production provider addresses or TLS names to their current defaults.
        text = read_text(SEED / "hosts/installer/identity.env")
        return dict(re.findall(r'^SYSTEM_NAMESERVERS_([A-Z0-9_]+)="([^"\n]*)"$', text, re.M))

    def mapping(self, overrides=None, *, cache_overrides=None):
        arguments = [str(SEED / "scripts/late/security.sh"), str(SEED / "hosts/installer/identity.env")]
        if cache_overrides is not None and overrides is None:
            policy = self.identity_policy()
            overrides = tuple(policy[name] for name in ("IPV4_DNS1", "IPV6_DNS1", "HOSTNAME_DNS1",
                              "IPV4_DNS2", "IPV6_DNS2", "HOSTNAME_DNS2", "PORT"))
        if overrides is not None:
            arguments.extend(overrides)
        if cache_overrides is not None:
            arguments.extend(cache_overrides)
        code = '''
. "$2"
if [ "$#" -ge 9 ]; then
  SYSTEM_NAMESERVERS_IPV4_DNS1=$3
  SYSTEM_NAMESERVERS_IPV6_DNS1=$4
  SYSTEM_NAMESERVERS_HOSTNAME_DNS1=$5
  SYSTEM_NAMESERVERS_IPV4_DNS2=$6
  SYSTEM_NAMESERVERS_IPV6_DNS2=$7
  SYSTEM_NAMESERVERS_HOSTNAME_DNS2=$8
  SYSTEM_NAMESERVERS_PORT=$9
fi
if [ "$#" -eq 11 ]; then
  SYSTEM_DNS_CACHE_SIZE=${10}
  SYSTEM_DNS_CACHE_MIN_TTL=${11}
fi
. "$1"
identity_root=${2%/hosts/installer/identity.env}
. "$identity_root/scripts/common/modules/app-veth-identity.sh"
app_veth_dns_placeholder_map
'''
        return subprocess.run(["/bin/sh", "-eu", "-c", code, "dns-fixture", *arguments],
                              capture_output=True, text=True, encoding="utf-8", timeout=5)

    def test_default_upstreams_and_firewall_follow_the_canonical_identity_policy(self):
        result = self.mapping()
        self.assertEqual(result.returncode, 0, result.stderr)
        values = dict(line.split("=", 1) for line in result.stdout.splitlines())
        policy = self.identity_policy()
        for family in (4, 6):
            addresses = [policy[f"IPV{family}_DNS{i}"] for i in (1, 2) if policy[f"IPV{family}_DNS{i}"]]
            self.assertEqual(json.loads(values[f"SYSTEM_NAMESERVERS_IPV{family}_ALLOWLIST"]), addresses)
        upstreams = values["SYSTEM_NAMESERVERS_UPSTREAMS"]
        endpoints = [(policy[f"IPV{family}_DNS{i}"], policy[f"HOSTNAME_DNS{i}"])
                     for i in (1, 2) for family in (4, 6) if policy[f"IPV{family}_DNS{i}"]]
        self.assertEqual(upstreams.count("address_data:"), len(endpoints))
        previous = -1
        for address, name in endpoints:
            self.assertIn('{address_data: "' + address + '", tls_auth_name: "' + name + '", tls_port: ' + str(int(policy["PORT"])) + '}', upstreams)
            position = upstreams.index('address_data: "' + address + '"')
            self.assertGreater(position, previous)
            previous = position
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            mapping = root / "map"
            mapping.write_text(result.stdout, encoding="ascii")
            for source, name in ((TARGET / "etc/stubby/stubby.yml.tmpl", "stubby.yml"),
                                 (TARGET / "etc/dnsmasq-app-veth.conf.tmpl", "dnsmasq.conf"),
                                 (TARGET / "etc/systemd/resolved.conf.d/60-app-veth.conf.tmpl", "resolved.conf"),
                                 (TARGET / "etc/nftables/services/dns-client.yml.tmpl", "dns-client.yml")):
                destination = root / name
                destination.write_text(read_text(source), encoding="ascii")
                rendered = subprocess.run(["/bin/sh", "-eu", "-c",
                    '. "$1"; . "$2"; . "$3"; . "$4"; identity_root=${4%/hosts/installer/identity.env}; . "$identity_root/scripts/common/modules/app-veth-identity.sh"; TMP_ENV_DIR=$6; '
                    'apply_placeholder_map_to_target "$5" app_veth_dns_placeholder_map', "render-fixture",
                    str(SEED / "scripts/common/modules/files-logging.sh"),
                    str(SEED / "scripts/late/target-assets.sh"), str(SEED / "scripts/late/security.sh"),
                    str(SEED / "hosts/installer/identity.env"), str(destination), str(root)],
                    capture_output=True, text=True, encoding="utf-8", timeout=5)
                self.assertEqual(rendered.returncode, 0, rendered.stderr)
                text = destination.read_text(encoding="ascii")
                self.assertNotIn("__INSTALLER_", text)

    def test_cache_policy_is_bounded_and_rejects_injection_without_partial_output(self):
        result = self.mapping(cache_overrides=("10000", "60"))
        self.assertEqual(result.returncode, 0, result.stderr)
        values = dict(line.split("=", 1) for line in result.stdout.splitlines())
        self.assertEqual(values["SYSTEM_DNS_CACHE_SIZE"], "10000")
        self.assertEqual(values["SYSTEM_DNS_CACHE_MIN_TTL"], "60")
        for size, ttl in (("0", "60"), ("1000001", "60"), ("-1", "60"),
                          ("10000\nINJECT=yes", "60"), ("10000", "3601"),
                          ("10000", "-1"), ("10000", "$(id)"), ("10000", "")):
            with self.subTest(size=size, ttl=ttl):
                result = self.mapping(cache_overrides=(size, ttl))
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("fatal: invalid SYSTEM_DNS_CACHE", result.stderr)
                self.assertEqual(result.stdout, "")

    def test_native_stubby_loads_dnssec_anchors_instead_of_accepting_an_empty_list(self):
        if not self.stubby_binary or not self.root_key.is_file():
            self.skipTest("packaged Stubby and dns-root-data are required for native anchor validation")
        result = self.mapping()
        self.assertEqual(result.returncode, 0, result.stderr)
        values = dict(line.split("=", 1) for line in result.stdout.splitlines())
        with tempfile.TemporaryDirectory(prefix="stubby-anchor-fixture-") as directory:
            root = Path(directory)
            cache = root / "cache"
            cache.mkdir(mode=0o700)
            text = read_text(TARGET / "etc/stubby/stubby.yml.tmpl")
            text = text.replace("__INSTALLER_SYSTEM_NAMESERVERS_UPSTREAMS__", values["SYSTEM_NAMESERVERS_UPSTREAMS"])
            text = text.replace("__INSTALLER_SYSTEM_DNS_UPSTREAM_TLS_CA_FILE__", values["SYSTEM_DNS_UPSTREAM_TLS_CA_FILE"])
            text = text.replace("/usr/share/dns/root.key", str(self.root_key)).replace("/var/cache/stubby", str(cache))
            config = root / "stubby.yml"
            config.write_text(text, encoding="utf-8")
            result = subprocess.run([self.stubby_binary, "-i", "-C", str(config)],
                capture_output=True, text=True, encoding="utf-8", timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            anchors = re.search(r'"dnssec_trust_anchors":\s*(\[.*?\])', result.stdout, re.S)
            self.assertIsNotNone(anchors, "native context did not report DNSSEC trust anchors")
            self.assertIn('"type": GETDNS_RRTYPE_DNSKEY', anchors[1], "native context loaded no DNSKEY trust anchors")
            self.assertIn("GETDNS_AUTHENTICATION_REQUIRED", result.stdout)
            self.assertIn("GETDNS_TRANSPORT_TLS", result.stdout)
            self.assertRegex(result.stdout, r'"round_robin_upstreams":\s*0\b')
            previous = -1
            for address in re.findall(r'address_data: "([^"]+)"', values["SYSTEM_NAMESERVERS_UPSTREAMS"]):
                position = result.stdout.index("<bindata for " + str(ipaddress.ip_address(address)) + ">")
                self.assertGreater(position, previous, "native upstream ordering changed")
                previous = position

    def test_optional_dns2_independent_address_families_and_custom_port(self):
        for overrides, expected in ((("192.0.2.53", "", "dns.example", "", "", "", "443"), 1),
            (("", "2001:db8::53", "dns.example", "", "", "", "853"), 1),
            (("192.0.2.53", "2001:db8::53", "dns.example", "", "", "", "853"), 2),
            (("192.0.2.53", "", "one.example", "", "2001:db8::54", "two.example", "8853"), 2),
            (("", "2001:db8::53", "one.example", "192.0.2.54", "", "two.example", "853"), 2)):
            with self.subTest(overrides=overrides):
                result = self.mapping(overrides)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertEqual(result.stdout.count("address_data:"), expected)
                self.assertIn("tls_port: " + overrides[6], result.stdout)
                if not any(overrides[3:6]):
                    self.assertEqual(result.stdout.count("tls_auth_name:"), expected)

    def test_malformed_policy_is_rejected_without_partial_output(self):
        valid = ["192.0.2.53", "2001:db8::53", "dns.example", "192.0.2.54", "2001:db8::54", "dns2.example", "853"]
        for index, invalid in ((0, "999.2.3.4"), (0, "192.0.2.1 192.0.2.2"),
                               (0, "01.2.3.4"), (1, "2001:::53"), (1, "2001::db8::53"),
                               (1, "12345::53"), (1, "2001:db8:1:2:3:4:5:6:7"),
                               (2, "-dns.example"), (2, "dns-.example"), (2, "dns..example"),
                               (2, "x" * 64 + ".example"), (2, "dns.example\nINJECT=yes"),
                               (2, "$(id)"), (2, ""), (3, "999.2.3.4"), (4, "2001:::54"),
                               (5, ""), (5, "dns2.example dns3.example"),
                               (6, "0"), (6, "65536"), (6, "853;id")):
            with self.subTest(index=index, invalid=invalid):
                policy = valid.copy()
                policy[index] = invalid
                result = self.mapping(policy)
                self.assertNotEqual(result.returncode, 0)
                self.assertIn("fatal: invalid SYSTEM_NAMESERVERS", result.stderr)
                self.assertEqual(result.stdout, "")
        for policy in (("", "", "dns.example", "", "", "", "853"),
                       ("", "", "", "192.0.2.54", "", "dns2.example", "853"),
                       ("192.0.2.53", "", "dns.example", "", "", "dns2.example", "853"),
                       ("192.0.2.53", "", "dns.example", "192.0.2.54", "", "", "853")):
            with self.subTest(policy=policy):
                result = self.mapping(policy)
                self.assertNotEqual(result.returncode, 0)
                self.assertEqual(result.stdout, "")

    def test_new_identity_variables_keep_target_network_on_global_dns(self):
        code = '''
. "$1"
. "$2"
if [ "$3" = single ]; then
  SYSTEM_NAMESERVERS_IPV4_DNS2=
  SYSTEM_NAMESERVERS_IPV6_DNS2=
  SYSTEM_NAMESERVERS_HOSTNAME_DNS2=
fi
network_mode=static
target_managed_network_state_target_path() { printf /etc/network/host.conf; }
target_host_variant_class() { printf btrfs-de; }
write_shell_config_var() { printf "%s=%s\\n" "$1" "$2"; }
network_input_placeholder_map
'''
        for mode in ("dual", "single"):
            result = subprocess.run(["/bin/sh", "-e", "-c", code, "network-dns-fixture",
                str(SEED / "scripts/late/network.sh"), str(SEED / "hosts/installer/identity.env"), mode],
                capture_output=True, text=True, encoding="utf-8", timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn("MANAGED_NETWORK_DNS_MODE=global\n", result.stdout)

    def test_dns_overlay_is_required_and_custom_tls_port_reaches_both_firewall_families(self):
        code = '''
. "$1"
selected=$2
late_command_nftables_services() { printf "%s\\n" "$selected"; }
installer_selected_class_reference_is_selected() { return 1; }
nftables_tailscale_selected() { return 1; }
nftables_qemu_selected() { return 1; }
nftables_software_selected() { return 1; }
installer_info() { :; }
SSH_SERVER_ENABLED=false
NFS_SERVER_ENABLE=false
NFS_CLIENT_ENABLE=false
late_command_nftables_effective_services
'''
        for selected in ("", "lan-share", "egress", "dns-client"):
            result = subprocess.run(["/bin/sh", "-eu", "-c", code, "dns-overlay-fixture",
                str(SEED / "scripts/late/security.sh"), selected], capture_output=True,
                text=True, encoding="utf-8", timeout=5)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual(result.stdout.split().count("dns-client"), 1)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            # Use the real YAML merge/renderer; the host nft ruleset is untouched.
            profile = root / "desktop.yml"
            text = read_text(TARGET / "etc/nftables/profiles/desktop.yml")
            text = text.replace("__INSTALLER_MANAGED_NETWORK_ETHERNET_IFACE__", "enp1s0").replace(
                "__INSTALLER_MANAGED_NETWORK_WIFI_IFACE__", "wlan0")
            profile.write_text(text, encoding="utf-8")
            overlay = root / "dns-client.yml"
            overlay.write_text(read_text(TARGET / "etc/nftables/services/dns-client.yml.tmpl").replace(
                "__INSTALLER_SYSTEM_NAMESERVERS_PORT__", "8853").replace(
                "__INSTALLER_SYSTEM_NAMESERVERS_IPV4_ALLOWLIST__", '["192.0.2.53"]').replace(
                "__INSTALLER_SYSTEM_NAMESERVERS_IPV6_ALLOWLIST__", '["2001:db8::53"]'), encoding="ascii")
            result = subprocess.run([sys.executable, "-I", "-B",
                str(TARGET / "usr/local/sbin/nft-policy-generate.py"), "--profile", str(profile),
                "--overlay", str(TARGET / "etc/nftables/services/egress.yml"), "--overlay", str(overlay),
                "--print"], capture_output=True, text=True, encoding="utf-8", timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            rules = [line for line in result.stdout.splitlines() if "dns_over_tls_client outbound" in line]
            self.assertEqual(len(rules), 2, rules)
            self.assertTrue(any("ip daddr" in line for line in rules), rules)
            self.assertTrue(any("ip6 daddr" in line for line in rules), rules)
            self.assertTrue(all("tcp dport 8853" in line for line in rules), rules)
            self.assertNotIn("udp dport 8853", result.stdout)
            for slot in range(int(network_identity_values()['APP_VETH_MAX_LEASES'])):
                self.assertIn(f'"veth{slot}-app"', result.stdout)
            self.assertNotIn('"veth128-app"', result.stdout)
            self.assertIn('th dport 53053 ct status dnat accept', result.stdout)

    def test_base_firewall_rejects_wildcards_and_unsafe_dns_identity(self):
        nft_policy = runpy.run_path(str(TARGET/'usr/local/sbin/nft-policy-generate.py'))
        valid = {'interfaces': ['veth0-app', 'veth63-app'],
                 'dns_host_address': '127.0.0.2', 'dns_host_port': 54053}
        self.assertEqual(nft_policy['app_veth_identity']({'app_veth': valid}),
                         ('{ "veth0-app", "veth63-app" }', '127.0.0.2', 54053))
        for key, value in (('interfaces', ['veth*']), ('interfaces', ['eth0']),
                           ('interfaces', ['veth0-app', 'veth0-app']),
                           ('dns_host_address', '0.0.0.0'), ('dns_host_port', True),
                           ('dns_host_port', 53)):
            with self.subTest(key=key, value=value), self.assertRaises(nft_policy['PolicyError']):
                nft_policy['app_veth_identity']({'app_veth': {**valid, key: value}})

    def test_installer_nameserver_is_rendered_from_identity_for_every_site(self):
        answers = read_text(SEED / "scripts/preseed/answers.sh")
        read_function = answers[answers.index("read_static_network_answers() {"):
                                answers.index("\nread_wifi_answers() {")]
        write_function = answers[answers.index("write_installer_nameserver_answers() {"):
                                 answers.index("\nwrite_include_list() {")]
        validator = answers[answers.index("validate_ipv4_address() {"):
                            answers.index("\nvalidate_ipv4_address_list() {")]
        code = '''
. "$1"
NETWORK_MODE=$2
if [ "$#" -eq 3 ]; then STATIC_INSTALLER_NAMESERVER=$3; fi
static_network_requested() { [ "$NETWORK_MODE" = static ]; }
installer_fatal() { exit 1; }
answer_value() {
  case "$1" in
    netcfg/get_ipaddress) printf "%s\\n" 192.0.2.20 ;;
    netcfg/get_netmask) printf "%s\\n" 255.255.255.0 ;;
    netcfg/get_gateway) printf "%s\\n" 192.0.2.1 ;;
    netcfg/get_nameservers) printf "%s\\n" 192.0.2.53 ;;
  esac
}
''' + validator + read_function + write_function + "\nread_static_network_answers\nwrite_static_network_answers\nwrite_installer_nameserver_answers\n"
        default = re.search(r'^STATIC_INSTALLER_NAMESERVER="([^"\n]+)"$',
                            read_text(SEED / "hosts/installer/identity.env"), re.M).group(1)
        for mode in ("static", "dhcp"):
            for override in (None, "192.0.2.54"):
                arguments = [str(SEED / "hosts/installer/identity.env"), mode]
                if override:
                    arguments.append(override)
                result = subprocess.run(["/bin/sh", "-eu", "-c", code, "installer-fixture", *arguments],
                                        capture_output=True, text=True, encoding="utf-8", timeout=5)
                self.assertEqual(result.returncode, 0, result.stderr)
                self.assertIn("d-i netcfg/get_nameservers string " + (override or default) + "\n", result.stdout)
                self.assertIn("d-i netcfg/get_nameservers seen true", result.stdout)
        for site in ("prod", "lab", "dmz"):
            self.assertNotIn("netcfg/get_nameservers string", read_text(SEED / "classes/class-select/site" / (site + ".cfg")))

    @unittest.skipUnless(shutil.which("perl"), "packaged Perl is required for the network generator fixture")
    def test_target_interfaces_use_global_dns_without_bootstrap_servers(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            target = root / "target"
            target.mkdir()
            sysnet = root / "sysnet"
            interface = sysnet / "enp1s0"
            (interface / "device").mkdir(parents=True)
            for key, value in {"type": "1", "address": "02:00:00:00:00:01", "carrier": "1", "operstate": "up"}.items():
                (interface / key).write_text(value + "\n", encoding="ascii")
            values = {"MANAGED_NETWORK_TARGET_ROOT": str(target), "MANAGED_NETWORK_SYS_CLASS_NET": str(sysnet),
                      "MANAGED_NETWORK_WAIT_SECONDS": "1", "MANAGED_NETWORK_DOMAIN": "example.test",
                      "MANAGED_NETWORK_IPV4_ADDRESS": "192.0.2.20", "MANAGED_NETWORK_IPV4_NETMASK": "255.255.255.0",
                      "MANAGED_NETWORK_IPV4_GATEWAY": "192.0.2.1", "MANAGED_NETWORK_IPV4_DNS": "192.0.2.53",
                      "MANAGED_NETWORK_IPV6_ENABLED": "true", "MANAGED_NETWORK_IPV6_ADDRESS": "2001:db8::20/64",
                      "MANAGED_NETWORK_IPV6_GATEWAY": "2001:db8::1", "MANAGED_NETWORK_IPV6_DNS": "2001:db8::53"}
            for mode in ("link", "global"):
                values["MANAGED_NETWORK_DNS_MODE"] = mode
                config = root / "network-input.env"
                config.write_text("".join(key + "='" + value + "'\n" for key, value in values.items()), encoding="ascii")
                result = subprocess.run([shutil.which("perl"), str(SEED / "scripts/late/network-generate.pl"),
                    "--input", str(config), "--target-templates", str(TARGET),
                    "--fragments", str(SEED / "scripts/late/templates/network")],
                    capture_output=True, text=True, encoding="utf-8", timeout=10)
                self.assertEqual(result.returncode, 0, result.stderr)
                network = (target / "etc/network/interfaces.d/50-network").read_text(encoding="ascii")
                self.assertIn("iface eth0 inet6 static", network)
                self.assertIn("dns-search example.test", network)
                if mode == "global":
                    self.assertNotIn("dns-nameservers", network)
                    self.assertNotIn(values["MANAGED_NETWORK_IPV4_DNS"], network)
                else:
                    self.assertIn("dns-nameservers " + values["MANAGED_NETWORK_IPV4_DNS"], network)
                self.assertIn("MANAGED_NETWORK_DNS_MODE='" + mode + "'", (target / "etc/network/host.conf").read_text(encoding="ascii"))


class InstallationTests(unittest.TestCase):
    def test_command_capture_never_probes_default_temporary_directories(self):
        def result(argv, **options):
            options['stdout'].write(b'[]')
            return types.SimpleNamespace(returncode=0)
        with mock.patch.object(broker.tempfile, 'gettempdir', side_effect=AssertionError('default temp probe')), \
                mock.patch.object(broker.subprocess, 'run', side_effect=result):
            self.assertEqual(broker.run(['/usr/sbin/ip', '-j', 'link', 'show']), '[]')

    def test_captured_editor_and_python_probe_permissions_are_scoped(self):
        import fnmatch
        editor = read_text(TARGET / 'etc/apparmor.d/desktop-utilities')
        editor = editor.split('profile desktop-editors ', 1)[1].split('\nprofile desktop-media ', 1)[0]
        self.assertIn('owner @{HOME}/.wget-hsts r,', editor)
        policy = read_text(TARGET / 'etc/apparmor.d/app-veth')
        pattern = '[a-z0-9_]' * 8
        self.assertIn('owner __INSTALLER_PATH_DIR_VAR__/tmp/' + pattern + ' rw,', policy)
        for leaf in ('mlysnpq4', '8jtl2_1o', '_3zdtyo_'):
            self.assertTrue(fnmatch.fnmatchcase(leaf, pattern))
        for leaf in ('outside/path', 'too-long-probe', '.hidden'):
            self.assertFalse(fnmatch.fnmatchcase(leaf, pattern))

    def test_descriptor_limit_covers_full_future_pool_with_peer_and_rpc_reservations(self):
        service = read_text(TARGET / 'etc/systemd/system/app-veth.service')
        limit = int(re.search(r'(?m)^LimitNOFILE=([0-9]+)$', service).group(1))
        # Namespace FD + lifecycle socket + TCP/UDP reservation per slot,
        # two Discord RPC listeners and margin for manager/command descriptors.
        self.assertGreaterEqual(limit, 4 * 128 + 2 * 10 + 32)

    def test_allocator_and_guards_are_ready_before_socket_publication_and_greeter_ordering(self):
        source = Path(broker.__file__).read_text(encoding="utf-8")
        main = source[source.index("def main():"):]
        self.assertLess(main.index("endpoints = EndpointPool(pool)"), main.index("listener.bind(SOCKET_PATH)"))
        self.assertLess(main.index("endpoints = EndpointPool(pool)"), main.index("serve_requests("))
        serving = source[source.index("def serve_requests("):source.index("def main():")]
        self.assertLess(serving.index("worker = MutationWorker()"), serving.index('b"READY=1"'))
        constructor = source[source.index("class Network:"):source.index("def receive(")]
        self.assertNotIn('"link", "add"', constructor)
        self.assertLess(constructor.index("namespace already has network interfaces"),
                        constructor.index("endpoints.acquire(slot)"))
        allocator = source.split("class EndpointPool:", 1)[1].split("def wireless_interface", 1)[0]
        self.assertNotIn("run(", allocator.split("def acquire", 1)[0])
        service = read_text(TARGET / "etc/systemd/system/app-veth.service")
        self.assertIn("Before=podman-devops.service greetd.service", service)
        self.assertIn("Requires=stubby.service dnsmasq-app-veth.service apparmor.service", service)
        for dependency in ("Requires", "After", "BindsTo", "PartOf"):
            self.assertNotRegex(service, rf"(?m)^{dependency}=.*(?:^| )nftables\.service(?: |$)")
        identity = read_text(SEED / "hosts/installer/identity.env")
        for name in ("IPV4_DNS1", "IPV6_DNS1", "HOSTNAME_DNS1", "IPV4_DNS2", "IPV6_DNS2", "HOSTNAME_DNS2", "PORT"):
            self.assertRegex(identity, r'(?m)^SYSTEM_NAMESERVERS_' + name + r'="[^"\n]*"$')
        stubby = read_text(TARGET / "etc/stubby/stubby.yml.tmpl")
        self.assertIn("listen_addresses:\n  - 127.0.0.1@53054", stubby)
        self.assertIn("dns_transport_list:\n  - GETDNS_TRANSPORT_TLS", stubby)
        self.assertIn("tls_authentication: GETDNS_AUTHENTICATION_REQUIRED", stubby)
        self.assertIn("round_robin_upstreams: 0", stubby)
        self.assertIn("dnssec: GETDNS_EXTENSION_TRUE", stubby)
        self.assertIn('dnssec_trust_anchors: "/usr/share/dns/root.key"', stubby)
        self.assertIn("__INSTALLER_SYSTEM_NAMESERVERS_UPSTREAMS__", stubby)
        self.assertRegex(identity, r'(?m)^STATIC_INSTALLER_NAMESERVER="[^"\n]+"$')
        self.assertNotIn("STATIC_NAMESERVERS_DEFAULT", identity)
        dnsmasq = read_text(TARGET / "etc/dnsmasq-app-veth.conf")
        self.assertIn("listen-address=127.0.0.1", dnsmasq)
        self.assertIn("port=53053", dnsmasq)
        self.assertIn("server=127.0.0.1#53054", dnsmasq)
        self.assertIn("cache-size=__INSTALLER_SYSTEM_DNS_CACHE_SIZE__", dnsmasq)
        self.assertIn("min-cache-ttl=__INSTALLER_SYSTEM_DNS_CACHE_MIN_TTL__", dnsmasq)
        self.assertIn("clear-on-reload", dnsmasq)
        self.assertNotIn("proxy-dnssec", dnsmasq)
        for option in ("dnssec", "domain-needed", "bogus-priv", "stop-dns-rebind"):
            self.assertNotIn(option, dnsmasq.splitlines())
        dns_service = read_text(TARGET / "etc/systemd/system/dnsmasq-app-veth.service")
        self.assertIn("Type=exec\n", dns_service)
        self.assertIn("Group=nogroup", dns_service)
        self.assertIn("ExecStart=/usr/sbin/dnsmasq", dns_service)
        self.assertIn("RestrictAddressFamilies=AF_UNIX AF_INET AF_INET6 AF_NETLINK", dns_service)
        self.assertIn("RestartMode=direct", dns_service)
        self.assertNotIn("systemd-resolved.service", dns_service)
        self.assertIn("PartOf=stubby.service", dns_service)
        self.assertIn("RestartMode=direct", read_text(TARGET / "etc/systemd/system/stubby.service.d/60-app-veth.conf"))
        resolved = read_text(TARGET / "etc/systemd/resolved.conf.d/60-app-veth.conf.tmpl")
        self.assertIn("DNS=127.0.0.1:53054", resolved)
        self.assertIn("FallbackDNS=\n", resolved)
        self.assertIn("DNSOverTLS=no\n", resolved)
        self.assertIn("DNSSEC=no\n", resolved)
        self.assertNotIn("DNSSEC=allow-downgrade", resolved)
        self.assertIn("Cache=yes\nCacheFromLocalhost=yes", resolved)
        policy = read_text(TARGET / "etc/NetworkManager/conf.d/70-app-veth.conf")
        patterns = policy.split("match-device=", 1)[1].splitlines()[0].split(";")
        self.assertTrue(all(pattern.startswith("interface-name:=") for pattern in patterns))
        patterns = [pattern.removeprefix("interface-name:=") for pattern in patterns]
        self.assertEqual(len(set(patterns)), 2 * int(network_identity_values()["APP_VETH_MAX_LEASES"]))
        for slot in range(int(network_identity_values()["APP_VETH_MAX_LEASES"])):
            for name in (f"veth{slot}-app", f"veth{slot}-peer"):
                self.assertIn(name, patterns)
        for name in ("eth0", "tailscale0", "podman0", "vethabcd123", "veth128-app"):
            self.assertNotIn(name, patterns)
        self.assertIn("managed=0", policy)
        installer = (TARGET.parents[1] / "scripts/late/security.sh").read_text()
        self.assertIn("etc/NetworkManager/conf.d/70-app-veth.conf", installer)
        self.assertIn("etc/stubby/stubby.yml.tmpl", installer)
        self.assertIn("app_veth_dns_placeholder_map", installer)

    def test_namespace_inspection_and_cleanup_permissions_cover_shared_callers(self):
        shared = read_text(TARGET / "etc/apparmor.d/abstractions/app-veth-client")
        self.assertIn("capability sys_ptrace,", shared)
        rules = read_text(TARGET / "etc/apparmor.d/desktop-wrappers")
        for setting in ("signal (send) set=(kill term) peer=labwc-app//app-bwrap,",
                        "signal (receive) set=(kill term) peer=labwc-app,"):
            self.assertIn(setting, rules)
        self.assertIn("/usr/share/iproute2/{,**} r,", read_text(TARGET / "etc/apparmor.d/app-veth"))

    def test_podman_adapter_and_import_are_staged_before_offline_setup_on_a_fresh_target(self):
        from fixture_render import rendered_path_text
        # The source module is rendered as fixture data. The execution
        # boundary below is a recorder, never a real engine or compiler.
        script = r'''
set -eu
SEED=$1
INSTALLER_TARGET_DIR=$2
INSTALLER_HOST_VARIANT=server
ACCOUNT_USERNAME=fixture
DIR_PYTHON3_SITE_PACKAGES=/usr/local/lib/python3/dist-packages
DIR_ETC_SKEL_DESKTOP=/etc/skel-desktop
installer_fatal() { printf '%s\n' "$*" >&2; exit 1; }
installer_info() { :; }
installer_repo_file_value() {
  case "$1" in hooks/target/*) printf '%s/%s\n' "$SEED" "$1" ;; *) return 1 ;; esac
}
installer_repo_asset_path() {
  case "$1" in
    DIR_TARGET_CONFIG_PODMAN_TEMPLATES_DEVOPS)
      installer_repo_file_value "hooks/target/data/config/podman/templates/devops/$2" ;;
    DIR_TARGET_BIN) installer_repo_file_value "hooks/target/usr/local/bin/desktop/$2" ;;
    *) return 1 ;;
  esac
}
stage_target_asset() {
  destination="$INSTALLER_TARGET_DIR$2"
  mkdir -p -- "$(dirname -- "$destination")"
  cp -- "$1" "$destination"
  chmod "$3" "$destination"
}
installer_stage_profile_file() {
  stage_target_asset "$(installer_repo_file_value "$1")" "$2" "$3"
}
stage_target_helper_docs() { :; }
installer_compile_native_helper() {
  case "$1" in
    podman-crun) leaf=podman-devops-crun ;;
    podman-serve) leaf=podman-devops-serve ;;
    podman-acquire) leaf=app-veth-podman-acquire ;;
    podman-network) leaf=app-veth-podman ;;
    *) exit 1 ;;
  esac
  # Publication seam only: an inert artifact marker, never a real build.
  destination="$INSTALLER_TARGET_DIR/usr/local/libexec/$leaf"
  mkdir -p "$(dirname -- "$destination")"
  printf 'fixture native artifact: %s\n' "$1" >"$destination"
  chmod 0755 "$destination"
  printf '%s\n' "$1" >> "$INSTALLER_TARGET_DIR/native-builds"
}
install_target_account_shell_assets() { :; }
run_in_target() {
  [ "$1" = 'provision locked devops rootless engine' ] || exit 1
  shift
  [ "$1" = /usr/local/libexec/podman-devops-host ] && [ "$2" = setup ]
  [ "$(cat "$INSTALLER_TARGET_DIR/native-builds")" = "$(printf 'podman-crun\npodman-serve\npodman-acquire\npodman-network\n')" ]
  for leaf in app-veth-podman app-veth-podman-acquire podman-devops-crun podman-devops-serve; do
    [ -x "$INSTALLER_TARGET_DIR/usr/local/libexec/$leaf" ] || exit 1
  done
  [ ! -e "$INSTALLER_TARGET_DIR/usr/local/lib/python3/dist-packages/labwc_managed_app" ] || exit 1
  printf '%s\n' 'offline setup received its staged native and network dependencies'
}
. "$3"
configure_target_rootless_podman
'''
        for family in ('btrfs-family.sh', 'f2fs-family.sh'):
            body = read_text(SEED / 'scripts/late' / family)
            self.assertLess(body.index('\nconfigure_target_rootless_podman_if_selected\n'),
                            body.index('\nconfigure_target_apparmor_auditd\n'))
        with tempfile.TemporaryDirectory(prefix='podman-install-order-') as directory:
            target = Path(directory) / 'target'
            target.mkdir()
            source = Path(directory) / 'podman.sh'
            source.write_text(rendered_path_text((SEED / 'scripts/late/podman.sh').read_text()))
            result = subprocess.run(['/bin/dash', '-c', script, 'fixture', str(SEED), str(target), str(source)],
                env={'PATH': '/usr/bin:/bin', 'HOME': directory, 'LC_ALL': 'C'},
                capture_output=True, text=True, encoding='utf-8', timeout=10)
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertIn('offline setup received its staged native and network dependencies', result.stdout)
            self.assertEqual((target / 'native-builds').read_text().splitlines(), ['podman-crun', 'podman-serve', 'podman-acquire', 'podman-network'])
            for leaf in ('app-veth-podman', 'app-veth-podman-acquire', 'podman-devops-crun', 'podman-devops-serve'):
                published = target / 'usr/local/libexec' / leaf
                self.assertEqual(stat.S_IMODE(published.stat().st_mode), 0o755)
                self.assertTrue(published.read_text().startswith('fixture native artifact: '))
            self.assertFalse((target / 'usr/local/lib/python3/dist-packages/labwc_managed_app').exists())

    @unittest.skipUnless(shutil.which('nim') == '/usr/bin/nim' and shutil.which('gcc'),
                         'native toolchain required in the isolated guest')
    def test_freerdp_selected_folder_has_an_explicit_bind_path_without_exposing_host_home(self):
        with tempfile.TemporaryDirectory(prefix='freerdp-share-') as directory:
            root = Path(directory)
            home, runtime, media = (root / leaf for leaf in ('home', 'runtime', 'media'))
            for folder in (home, runtime, media):
                folder.mkdir(mode=0o700)
            prepare_runtime_resource_fixture(runtime, audio=True)
            shared = home / 'Shared folder with spaces'
            shared.mkdir()
            outside = root / 'outside'
            outside.mkdir()
            inside_link, outside_link = home / 'contained', home / 'escaped'
            inside_link.symlink_to(shared, target_is_directory=True)
            outside_link.symlink_to(outside, target_is_directory=True)
            media_user = media / 'fixture'
            media_user.mkdir(mode=0o700)
            (home / 'file').write_text('not a directory')
            build_payload_helper(root, 'sandbox-supervisor')
            spec = importlib.util.spec_from_file_location('rdp_share_compiler',
                SEED / 'scripts/native/build-waybar-run.py')
            compiler = importlib.util.module_from_spec(spec)
            spec.loader.exec_module(compiler)
            (root / 'source.nim').write_text(
                'import std/[json,os,posix]\n'
                'import native_app_capabilities,native_app_plan,native_session_account,native_persistent_resources,native_sandbox_admission\n'
                'let account=DesktopAccount(uid:uint32(getuid()),gid:uint32(getgid()),name:"fixture",home:paramStr(1),runtime:paramStr(2))\n'
                'var profile=profileFor(scopeManaged,"freerdp")\n'
                'profile.absoluteMounts = @[]\n'
                'var payload = @[profile.executable,"--"]\n'
                'for i in 5..paramCount():payload.add(paramStr(i))\n'
                'var share=FreeRdpShare(descriptor: -1)\n'
                'try:\n'
                '  share=resolveFreeRdpShare(profile,account,"persistent",payload,account.uid,paramStr(3))\n'
                '  if paramStr(4)=="replace":\n'
                '    moveDir(share.source,share.source & ".old")\n'
                '    createDir(share.source)\n'
                '  verifyFreeRdpShare(share)\n'
                '  var mounts = @[optionalSystemMarker,"--tmpfs",account.home,stateMarker,requiredSystemMarker,"--dir",account.runtime,"--chmod","0700",account.runtime]\n'
                '  var env = @["WAYLAND_DISPLAY","wayland-7"]\n'
                '  if profile.sharedTemp.len>0:\n'
                '    mounts.add(sharedMarker)\n'
                '    env.add(["TMPDIR",account.runtime & "/" & profile.sharedTemp])\n'
                '  mounts.add(runtimeMarker)\n'
                '  if paramStr(4)=="inject":mounts.add(["--bind",account.home,"/rdp-shared"])\n'
                '  let plan=preparePersistentResources(profile,account,"persistent",mounts,env,runtimeSocket(account,"wayland-7"),account.uid,paramStr(3),share.source)\n'
                '  let args=materializeNamedSandbox("freerdp","launch","persistent","freerdp","broker-private",share.payload)\n'
                '  echo $(%*{"source":share.source,"argv":args,"mounts":plan.mounts})\n'
                'except ValueError:quit(1)\n'
                'finally:closeFreeRdpShare(share)\n', encoding='utf-8')
            executable = compiler.build(root, 'sandbox-supervisor')
            def probe(arguments, *, action='normal', expected=0):
                result = subprocess.run([str(executable), str(home), str(runtime), str(media),
                                         action, *arguments], cwd=root,
                                        env=compiler.environment(root), capture_output=True, timeout=5)
                self.assertEqual(result.returncode, expected, result.stderr)
                if expected == 0:
                    return json.loads(result.stdout)
            server = '/v:192.168.10.25'
            for selected, canonical in ((shared, shared), (inside_link, shared), (media_user, media_user)):
                result = probe([server, '/drive:Shared,' + str(selected)])
                self.assertEqual(result['source'], str(canonical))
                self.assertEqual(result['argv'][-2:], [server, '/drive:Shared,/rdp-shared'])
                i = result['mounts'].index('/rdp-shared')
                self.assertEqual(result['mounts'][i-1:i+4],
                                 ['--dir', '/rdp-shared', '--bind', str(canonical), '/rdp-shared'])
                self.assertEqual(result['mounts'].count('/rdp-shared'), 2)
            result = probe([server])
            self.assertEqual(result['source'], '')
            self.assertEqual(result['argv'][-1], server)
            self.assertNotIn('/rdp-shared', result['mounts'])
            for selected in (str(outside), str(outside_link), str(shared) + ',ro',
                             'relative', str(home / 'file'), str(home / 'missing')):
                with self.subTest(selected=selected):
                    probe(['/drive:Shared,' + selected], expected=1)
            probe(['/drive:Other,' + str(shared)], expected=1)
            probe(['/drive:Shared,' + str(shared)] * 2, expected=1)
            probe([server], action='inject', expected=1)
            probe(['/drive:Shared,' + str(shared)], action='replace', expected=1)

    def test_online_managed_apps_have_private_veth_policies(self):
        expected = {
            "chromium", "microsoft-edge", "vivaldi", "code", "mullvad-browser",
            "bitwarden", "chatgpt", "obsidian", "qoredb", "postman", "sleek",
            "spotify", "filen", "discord", "ledger-live", "tutanota", "zoom",
            "telegram-desktop", "retroarch", "keepassxc", "mpv", "liferea", "freerdp",
        }
        self.assertTrue(expected <= set(profiles.PERSISTENT_SANDBOX_CONFIG))
        for app in expected:
            with self.subTest(app=app):
                self.assertTrue(profiles.APPS[app]["persistent_sandbox"])
                policy = profiles.PERSISTENT_SANDBOX_CONFIG[app]
                self.assertEqual(policy["share_net"], app == "chatgpt")
                self.assertNotIn("veth", policy)
        for app in ("keepassxc", "sleek", "mpv", "retroarch"):
            self.assertNotIn(app, DEFAULT_POLICIES)
        for app in ("chromium", "microsoft-edge", "vivaldi", "mullvad-browser"):
            with self.subTest(ledger_browser=app):
                self.assertTrue(profiles.PERSISTENT_SANDBOX_CONFIG[app]["usb_devices"])
                self.assertTrue(profiles.PERSISTENT_SANDBOX_CONFIG[app]["usb_hotplug"])
        self.assertTrue(profiles.PERSISTENT_SANDBOX_CONFIG["ledger-live"]["usb_devices"])
        self.assertNotIn("usb_hotplug", profiles.PERSISTENT_SANDBOX_CONFIG["ledger-live"])

    def test_packages_do_not_install_packet_proxies(self):
        for path in (SEED/"classes").rglob("*.cfg"):
            for line in path.read_text(encoding="utf-8").splitlines():
                if line.startswith("d-i pkgsel/include "):
                    self.assertNotIn("slirp4netns", line.split(), path)
                    self.assertNotIn("passt", line.split(), path)
        config = read_text(TARGET/"data/config/podman/templates/devops/containers.conf")
        self.assertIn('network_cmd_path = "/usr/local/libexec/app-veth-podman"', config)
        self.assertIn('network_backend = "netavark"', config)
        self.assertIn('netns = "bridge"', config)

    def test_installer_and_logging_include_new_assets(self):
        source = read_text(SEED/"scripts/late/security.sh")
        self.assertIn("  configure_target_app_veth\n", source)
        for path in ("/usr/local/sbin/app-veth", "/usr/local/libexec/app-veth-podman",
                     "/etc/app-veth.json",
                     "/etc/systemd/resolved.conf.d/60-app-veth.conf",
                     "/etc/stubby/stubby.yml", "/etc/dnsmasq-app-veth.conf",
                     "/etc/systemd/system/dnsmasq-app-veth.service",
                     "/etc/systemd/system/stubby.service.d/60-app-veth.conf"):
            self.assertIn(path, source)
        self.assertNotIn("/usr/local/lib/python3/dist-packages/labwc_managed_app/network_client.py", source)
        self.assertIn('/usr/local/sbin/app-veth --check-config', source)
        managed_apps = read_text(SEED/"scripts/desktop/components/apps.sh")
        self.assertNotIn("managed application package destination already exists in fresh target", managed_apps)
        self.assertIn('mv -- "$managed_app_stage_dir" "$managed_app_package_dir"', managed_apps)
        self.assertIn('LOG_VETH_FILE="${LOG_NETWORK_DIR}/veth.log"', (SEED/"hosts/logging/observability.env").read_text(encoding="utf-8"))
        for file in ("usr/local/libexec/log-layout", "usr/local/libexec/rsyslog-size-rotate", "etc/tmpfiles.d/59-log-layout.conf"):
            self.assertIn("/var/log/managed/network/veth.log", read_text(TARGET/file))

    def test_caller_and_payload_apparmor_authority_are_separate(self):
        rules = read_text(TARGET/"etc/apparmor.d/app-veth")
        self.assertIn("capability net_admin,", rules)
        self.assertNotIn("capability sys_ptrace,", rules)
        self.assertNotIn("/dev/net/tun", rules)
        # Both the sender and the receiver must be able to access the exact
        # nsfs leaf. Testing the combined file alone missed the receiver.
        broker_rules, adapter_and_dns = rules.split("profile app-veth-podman ", 1)
        adapter_rules = adapter_and_dns.split("profile app-veth-dns-cache ", 1)[0]
        leaf = "/run/podman-devops/**/rootless-netns/rootless-netns r,"
        self.assertIn(leaf, broker_rules)
        self.assertIn(leaf, adapter_rules)
        self.assertNotIn("/run/podman-devops/** r,", broker_rules)
        self.assertNotIn("/run/podman-devops/** rw,", broker_rules)
        self.assertIn("enforce required app-veth -", read_text(TARGET/"etc/apparmor/modes.conf"))
        for file in ("etc/apparmor.d/desktop-wrappers", "etc/apparmor.d/zoom-discord-compat"):
            self.assertIn("abstractions/app-veth-client", read_text(TARGET/file))
        self.assertIn("/run/podman-devops/podman.sock rw,", read_text(TARGET/"etc/apparmor.d/abstractions/codex-runtime"))
        for file in ("etc/apparmor.d/abstractions/bwrap-desktop-runtime",
                     "etc/apparmor.d/abstractions/codex-runtime"):
            self.assertIn("@{PROC}/@{pid}/net/{tcp,tcp6,udp,udp6} r,", read_text(TARGET/file))

    def test_resolved_dbus_property_readers_exit_variant_container(self):
        source = (SEED / "scripts/native/networking/managed_network_resolved.nim").read_text(encoding="utf-8")
        for proc_name, required in (
            ("proc property(", "sd_bus_message_exit_container(reply)>=0 and sd_bus_message_at_end(reply,1)>0"),
            ("proc mainPid(", "sd_bus_message_exit_container(reply)>=0 and sd_bus_message_at_end(reply,1)>0"),
            ("proc dnsProperty(", "sd_bus_message_exit_container(reply)>=0 and\n    sd_bus_message_exit_container(reply)>=0 and sd_bus_message_at_end(reply,1)>0"),
            ("proc domainProperty(", "sd_bus_message_exit_container(reply)>=0 and\n    sd_bus_message_exit_container(reply)>=0 and sd_bus_message_at_end(reply,1)>0"),
        ):
            body = source.split(proc_name, 1)[1].split("\nproc ", 1)[0]
            self.assertIn(required, body, proc_name)
        self.assertIn('property(owner,systemdBus,unitPath,systemdService,"ControlGroup",deadline)', source)
        self.assertIn('property(result,systemdBus,unitPath,systemdService,"ControlGroup",deadline)', source)
        self.assertNotIn('systemdUnit,"ControlGroup"', source)
        app_veth_policy = (TARGET / "etc/apparmor.d/desktop/app-veth.tmpl").read_text(encoding="utf-8")
        self.assertIn('dbus (send) bus=system path=/org/freedesktop/resolve1\n    interface=org.freedesktop.DBus.Properties member=Get\n    peer=(label=unconfined),', app_veth_policy)
        self.assertIn('dbus (receive) bus=system path=/org/freedesktop/resolve1{,/**}\n    interface=org.freedesktop.DBus.Properties member=PropertiesChanged\n    peer=(label=unconfined),', app_veth_policy)
        self.assertIn('dbus (receive) bus=system path=/org/freedesktop/systemd1/unit/systemd_2dresolved_2eservice\n    interface=org.freedesktop.DBus.Properties member=PropertiesChanged\n    peer=(label=unconfined),', app_veth_policy)
        dropin = (TARGET / "etc/systemd/desktop/resolved.conf.d/60-managed-network.conf").read_text(encoding="utf-8")
        self.assertIn("FallbackDNS=\n", dropin)
        self.assertIn("LLMNR=no\n", dropin)
        self.assertIn("MulticastDNS=no", dropin)

    def test_cgroup_bpf_guards_null_owner_and_copies_skb_ipv6_before_mapped_checks(self):
        bpf_source = (SEED / "scripts/native/networking/managed_network_cgroup.bpf.c").read_text(encoding="utf-8")
        helper = bpf_source.split("static __always_inline int private_socket_family_allowed(", 1)[1].split("\n}", 1)[0]
        self.assertIn("if(!o)return 0;", helper)
        self.assertLess(helper.index("if(!o)return 0;"), helper.index("o->related_errors"))
        for call_site in (
            "if(!o||!private_socket_family_allowed(o,sk->family,sk->protocol)||",
            "if(!o||!private_socket_family_allowed(o,MN_INET6,ctx->protocol)||",
            "if(!o||!private_socket_family_allowed(o,MN_INET6,proto)||",
            "if(!o||!selected(o,MN_INET,ctx->protocol)||",
            "if(!o||!selected(o,MN_INET,proto)||",
            "if(!o||!private_socket_family_allowed(o,family,proto)||o->host_local>1)return 0;",
        ):
            self.assertIn(call_site, bpf_source)
        self.assertNotIn("private_loopback4_mapped6(skb->local_ip6)", bpf_source)
        self.assertNotIn("private_loopback4_mapped6(skb->remote_ip6)", bpf_source)
        self.assertNotIn("__builtin_memcpy(address,&ctx->user_ip4,4)", bpf_source)
        self.assertNotIn("__builtin_memcpy(address,&sk->src_ip4,4)", bpf_source)
        sockopt = bpf_source.split("int mn_sockopt(", 1)[1].split("static __always_inline int quoted_socket_addresses(", 1)[0]
        self.assertIn("__u32 proto=sk->protocol;", sockopt)
        self.assertLess(sockopt.index("__u32 proto=sk->protocol;"), sockopt.index("const struct mn_owner *o=owner("))
        tune_fn = bpf_source.split("static __always_inline int tune(", 1)[1].split("static __always_inline int address_check(", 1)[0]
        self.assertIn("__u32 sk_state=sk->state;", tune_fn)
        self.assertLess(tune_fn.index("__u32 sk_state=sk->state;"), tune_fn.index("bpf_get_socket_cookie(ctx)"))
        addr_fn = bpf_source.split("static __always_inline int address_check(", 1)[1].split("SEC(\"cgroup/connect4\")", 1)[0]
        self.assertNotIn("ctx->sk->", addr_fn)

    def test_service_and_probe_apparmor_transitions_precede_no_new_privs(self):
        service_owner = (SEED / "scripts/native/networking/managed_network_service_owner.nim").read_text(encoding="utf-8")
        creds_fn = service_owner.split("static int ms_creds(", 1)[1].split("\n}", 1)[0]
        self.assertNotIn("PR_SET_NO_NEW_PRIVS", creds_fn)
        spawn_fn = service_owner.split("static int ms_spawn(", 1)[1].split("static int ms_launch_stream(", 1)[0]
        self.assertLess(spawn_fn.index("ms_service_profile(profile)"), spawn_fn.index("prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)"))
        self.assertLess(spawn_fn.index("prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)"), spawn_fn.index("ms_install_engine_filter(caps)"))
        probe_fn = service_owner.split("static int ms_probe_spawn(", 1)[1].split("static int ms_reap(", 1)[0]
        self.assertLess(probe_fn.index("ms_probe_profile(host_dns)"), probe_fn.index("prctl(PR_SET_NO_NEW_PRIVS,1,0,0,0)"))
        app_veth_policy = (TARGET / "etc/apparmor.d/desktop/app-veth.tmpl").read_text(encoding="utf-8")
        for label in (
            "app-veth-dns-tls",
            "app-veth-dns-cache",
            "app-veth-private-proxy",
            "app-veth-hev-server",
            "app-veth-hev-tproxy",
            "app-veth-hev-tunnel",
        ):
            self.assertIn(f"change_profile -> {label},", app_veth_policy)
        for binary_rule in (
            "__INSTALLER_PATH_DIR_USR__/sbin/dnsmasq mrix,",
            "__INSTALLER_PATH_DIR_USR__/bin/stubby mrix,",
            "__INSTALLER_PATH_DIR_USR__/bin/3proxy mrix,",
            "__INSTALLER_PATH_DIR_USR__/bin/hev-socks5-server mrix,",
            "__INSTALLER_PATH_DIR_USR__/bin/hev-socks5-tproxy mrix,",
            "__INSTALLER_PATH_DIR_USR__/bin/hev-socks5-tunnel mrix,",
        ):
            self.assertIn(binary_rule, app_veth_policy)

    def test_bootstrap_dual_stack_recovery_and_admin_proxy_listener_rc(self):
        bootstrap = (SEED / "scripts/native/networking/managed_network_bootstrap.nim").read_text(encoding="utf-8")
        ports_fn = bootstrap.split("proc recordedDns6Ports(", 1)[1].split("proc qualifiedDns6Receipt*", 1)[0]
        self.assertIn('(intent.role=="host-resolved" and intent.tag=="tcp6-53")', ports_fn)
        recovery_fn = bootstrap.split("proc preProjectionRecoveryEligible*", 1)[1].split("proc preProjectionRecoveryCgroups*", 1)[0]
        self.assertIn("inputs.hostDualStack=true", recovery_fn)
        self_test_fn = bootstrap.split("proc nativeBootstrapSelfTest*()", 1)[1]
        self.assertIn("recordedDns6Ports(dualDns6Intents)!=[1053,1054]", self_test_fn)
        self.assertIn('role:"host-resolved",tag:"tcp6-1053"', self_test_fn)
        admin_fn = bootstrap.split("proc stageAdminHttpProxy*", 1)[1].split("proc retireAdminHttpProxy*", 1)[0]
        self.assertIn("if rc==0 and listenerCookie!=0: break", admin_fn)
        self.assertIn("check(rc==1 and remainingMillis(deadline)>0", admin_fn)

    def test_tailscaled_apparmor_scopes_dbus_receives_for_dbus_broker(self):
        policy = (TARGET / "etc/apparmor.d/common/usr.sbin.tailscaled").read_text(encoding="utf-8")
        for forbidden in (
            "dbus (receive) bus=system peer=(name=org.freedesktop.login1),",
            "dbus (receive) bus=system peer=(name=org.freedesktop.resolve1),",
            "dbus (receive) bus=system peer=(name=org.freedesktop.NetworkManager),",
            "dbus (send, receive) bus=system peer=(name=org.freedesktop.resolve1),",
        ):
            self.assertNotIn(forbidden, policy)
        for required in (
            "dbus (receive) bus=system path=/org/freedesktop/login1{,/**}\n    peer=(label=unconfined),",
            "dbus (receive) bus=system path=/org/freedesktop/resolve1{,/**}\n    peer=(label=unconfined),",
            "dbus (receive) bus=system path=/org/freedesktop/NetworkManager{,/**}\n    peer=(label=unconfined),",
        ):
            self.assertIn(required, policy)

    def test_all_apparmor_profiles_avoid_dbus_broker_well_known_receive_peers(self):
        aa_root = TARGET / "etc/apparmor.d"
        offenders = []
        for path in sorted(aa_root.rglob("*")):
            if not path.is_file():
                continue
            lines = path.read_text(encoding="utf-8").splitlines()
            idx = 0
            while idx < len(lines):
                stripped = lines[idx].strip()
                if stripped.startswith("dbus") and not stripped.startswith("#"):
                    start = idx + 1
                    rule = stripped
                    while not rule.rstrip().endswith(",") and idx + 1 < len(lines):
                        idx += 1
                        rule += " " + lines[idx].strip()
                    if "receive" in rule and "peer=(" in rule and "name=" in rule and "name=org.freedesktop.DBus" not in rule:
                        offenders.append(f"{path.relative_to(aa_root)}:{start}: {rule}")
                idx += 1
        self.assertEqual(offenders, [])
        app_veth = (aa_root / "desktop/app-veth.tmpl").read_text(encoding="utf-8")
        dns_probe = app_veth.split("profile app-veth-dns-probe ", 1)[1].split("\n}", 1)[0]
        self.assertIn("ptrace (readby) peer=app-veth-native,", dns_probe)

    def test_dbus_proxy_apparmor_profiles_declare_least_privilege_dbus_rules(self):
        wrappers = (TARGET / "etc/apparmor.d/desktop/desktop-wrappers.tmpl").read_text(encoding="utf-8")
        for label in ("chatgpt-dbus-proxy", "named-dbus-proxy", "torrent-dbus-proxy", "configured-dbus-proxy"):
            body = wrappers.split(f"profile {label} ", 1)[1].split("\n  }", 1)[0]
            self.assertIn("dbus (send, receive) bus=session peer=(name=org.freedesktop.DBus),", body, label)
            self.assertIn("dbus (send, receive) bus=session path=/org/freedesktop/portal/{desktop,documents}{,/**} peer=(label=unconfined),", body, label)
            expected_sys = (
                "dbus (send, receive) bus=system path=/org/freedesktop/{UPower,login1}{,/**} peer=(label=unconfined),"
                if label == "named-dbus-proxy"
                else "dbus (send, receive) bus=system path=/org/freedesktop/UPower{,/**} peer=(label=unconfined),"
            )
            self.assertIn(expected_sys, body, label)
        temp_proxies = wrappers.split("profile temporary-dbus-proxy ")[1:]
        self.assertEqual(len(temp_proxies), 2)
        for idx, chunk in enumerate(temp_proxies):
            body = chunk.split("\n  }", 1)[0]
            self.assertIn("dbus (send, receive) bus=session peer=(name=org.freedesktop.DBus),", body, f"temporary-dbus-proxy[{idx}]")
            self.assertIn("dbus (send, receive) bus=session path=/org/freedesktop/portal/{desktop,documents}{,/**} peer=(label=unconfined),", body, f"temporary-dbus-proxy[{idx}]")
            self.assertIn("dbus (send, receive) bus=system path=/org/freedesktop/UPower", body, f"temporary-dbus-proxy[{idx}]")
        webapps = (TARGET / "etc/apparmor.d/desktop/web-apps.tmpl").read_text(encoding="utf-8")
        wa_proxy = webapps.split("profile labwc-webapp-dbus-proxy ", 1)[1].split("\n}", 1)[0]
        self.assertIn("dbus (send, receive) bus=session peer=(name=org.freedesktop.DBus),", wa_proxy)
        self.assertIn("dbus (send, receive) bus=session path=/org/freedesktop/portal/{desktop,documents}{,/**} peer=(label=unconfined),", wa_proxy)
        self.assertNotIn("bus=system", wa_proxy)
        self.assertNotIn("org.freedesktop.secrets", wa_proxy)

    def test_bpf_sockopt_bitmasks_readonly_scan_and_elf_validation(self):
        import importlib.util
        import struct

        bpf_source = (SEED / "scripts/native/networking/managed_network_cgroup.bpf.c").read_text(encoding="utf-8")
        self.assertNotIn("switch(", bpf_source)
        self.assertNotIn("size_t", bpf_source)
        self.assertNotIn("{.prefix_length=", bpf_source)
        self.assertNotIn("{.cgroup=", bpf_source)
        self.assertIn("static __always_inline int opt_in_mask(", bpf_source)
        self.assertIn("MN_OPT_LO(SO_KEEPALIVE)", bpf_source)
        self.assertIn("MN_OPT_HI(SO_SNDTIMEO_NEW)", bpf_source)
        self.assertIn("MN_OPT_HI(IPV6_TCLASS)", bpf_source)

        loader = (SEED / "scripts/native/networking/managed_network_bpf_loader.c").read_text(encoding="utf-8")
        self.assertIn("int mn_bpf_object_selftest(const void *elf,size_t len)", loader)
        self.assertIn("static int mn_bpf_map_fd_readonly(uint32_t id)", loader)
        self.assertIn(".open_flags=BPF_F_RDONLY", loader)
        self.assertIn("bpf_map_get_fd_by_id_opts(id,&opts)", loader)
        self.assertIn("if(err==ENOENT&&attempt+1<8)", loader)
        self.assertIn("mn_bpf_map_fd_readonly(id)", loader)
        self.assertIn('managed-veth-broker: bpf load failed stage=', loader)
        self.assertIn('managed-veth-broker: bpf candidate scan failed kind=', loader)

        bpf_nim = (SEED / "scripts/native/networking/managed_network_bpf.nim").read_text(encoding="utf-8")
        self.assertIn('proc objectSelfTestRaw(data:pointer; size:csize_t):cint {.importc:"mn_bpf_object_selftest".}', bpf_nim)
        self.assertIn("objectSelfTestRaw(cast[pointer](elf),csize_t(bpfElfLen))!=1", bpf_nim)

        bootstrap = (SEED / "scripts/native/networking/managed_network_bootstrap.nim").read_text(encoding="utf-8")
        self.assertIn('managed-veth-broker: native infrastructure preparation failed stage=', bootstrap)
        self.assertIn('managed-veth-broker: native replacement preparation failed stage=', bootstrap)

        spec = importlib.util.spec_from_file_location("build_waybar_run_bpf_elf", SEED / "scripts/native/build-waybar-run.py")
        builder = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(builder)

        def make_bpf_elf(sections):
            strtab = bytearray()
            offsets = []
            for name in sections:
                offsets.append(len(strtab))
                strtab.extend(name + b"\x00")
            shoff = 64 + len(strtab)
            header = (
                b"\x7fELF\x02\x01\x01" + b"\x00" * 9
                + struct.pack("<HHIQQQIHHHHHH", 1, 247, 1, 0, 0, shoff, 0, 64, 0, 0, 64, len(sections), len(sections) - 1)
            )
            shdrs = bytearray()
            for idx, name_off in enumerate(offsets):
                is_strtab = idx == len(sections) - 1
                shdrs.extend(struct.pack(
                    "<IIQQQQIIQQ",
                    name_off, 3 if is_strtab else 1, 0, 0,
                    64 if is_strtab else 0, len(strtab) if is_strtab else 0,
                    0, 0, 0, 0,
                ))
            return header + bytes(strtab) + bytes(shdrs)

        builder.validate_managed_network_bpf_elf(
            make_bpf_elf([b"", b".maps", b".BTF", b"license", b".shstrtab"]),
            stripped=False,
        )
        builder.validate_managed_network_bpf_elf(
            make_bpf_elf([b"", b".maps", b".BTF", b"license", b".shstrtab"]),
            stripped=True,
        )
        builder.validate_managed_network_bpf_elf(
            make_bpf_elf([b"", b".maps", b".BTF", b".debug_info", b"license", b".shstrtab"]),
            stripped=False,
        )
        with self.assertRaisesRegex(ValueError, "unstripped debug section"):
            builder.validate_managed_network_bpf_elf(
                make_bpf_elf([b"", b".maps", b".BTF", b".debug_info", b"license", b".shstrtab"]),
                stripped=True,
            )
        for forbidden in (b".rodata", b".rodata.cst16", b".rodata.str1.1", b".data", b".bss"):
            with self.subTest(section=forbidden), self.assertRaisesRegex(ValueError, "forbidden data section"):
                builder.validate_managed_network_bpf_elf(
                    make_bpf_elf([b"", b".maps", b".BTF", forbidden, b".shstrtab"])
                )
        with self.assertRaisesRegex(ValueError, "missing .maps"):
            builder.validate_managed_network_bpf_elf(make_bpf_elf([b"", b".BTF", b"license", b".shstrtab"]))
        with self.assertRaisesRegex(ValueError, "missing .BTF"):
            builder.validate_managed_network_bpf_elf(make_bpf_elf([b"", b".maps", b"license", b".shstrtab"]))

    def test_bpf_recvmsg_host_dns_decoupling_offline_fallback_and_apparmor_denials(self):
        # 1. BPF recvmsg4/recvmsg6 must satisfy kernel verifier [1, 1] range.
        bpf_source = (SEED / "scripts/native/networking/managed_network_cgroup.bpf.c").read_text(encoding="utf-8")
        self.assertIn("static __always_inline int address_check(struct bpf_sock_addr *ctx,int v6,int connecting)", bpf_source)
        self.assertIn('SEC("cgroup/recvmsg4")\nint mn_recv4(struct bpf_sock_addr *ctx){(void)ctx;return 1;}', bpf_source)
        self.assertIn('SEC("cgroup/recvmsg6")\nint mn_recv6(struct bpf_sock_addr *ctx){(void)ctx;return 1;}', bpf_source)

        # 2. Desktop unmasks stubby/dnsmasq and enables standalone host Stubby on a non-colliding loopback port.
        identity_sh = (SEED / "scripts/common/modules/app-veth-identity.sh").read_text(encoding="utf-8")
        self.assertIn("app_veth_host_stubby_port()", identity_sh)
        security_sh = (SEED / "scripts/late/security.sh").read_text(encoding="utf-8")
        desktop_veth = security_sh.split("configure_target_app_veth() {", 1)[1].split("\n}\n", 1)[0]
        self.assertNotIn("security_mask_target_systemd_unit_if_available stubby.service", desktop_veth)
        self.assertNotIn("security_mask_target_systemd_unit_if_available dnsmasq.service", desktop_veth)
        self.assertIn("configure_target_stubby desktop_host_stubby_dns_placeholder_map", desktop_veth)
        self.assertIn("55-stubby.conf 0644 desktop_host_stubby_dns_placeholder_map", desktop_veth)
        self.assertIn("stage_target_systemd_unit_enabled stubby.service system", desktop_veth)
        self.assertLess(desktop_veth.index("configure_target_fresh_managed_network"),
                        desktop_veth.index("configure_target_stubby desktop_host_stubby_dns_placeholder_map"))

        # 3. Host units are decoupled from hard Requires/BindsTo/PartOf on app-veth.service.
        caddy_unit = (TARGET / "etc/systemd/desktop/system/caddy-home-arpa.service").read_text(encoding="utf-8")
        self.assertIn("Requires=apparmor.service nftables.service\n", caddy_unit)
        self.assertIn("Wants=app-veth.service\n", caddy_unit)
        ts_override = (TARGET / "etc/systemd/desktop/system/tailscaled.service.d/override.conf.tmpl").read_text(encoding="utf-8")
        self.assertIn("Requires=nftables.service stubby.service apparmor.service\n", ts_override)
        self.assertNotIn("Requires=nftables.service app-veth.service", ts_override)
        self.assertNotIn("BindsTo=nftables.service app-veth.service", ts_override)
        self.assertNotIn("PartOf=nftables.service app-veth.service", ts_override)
        tailscale_sh = (SEED / "scripts/late/tailscale.sh").read_text(encoding="utf-8")
        self.assertIn("tailscale_dns_port=$(app_veth_host_stubby_port)", tailscale_sh)

        # 4. Agenda is strictly offline and managed apps fall back to fail-closed isolated offline sandboxes.
        agenda_lua = (TARGET / "etc/labwc/managed-apps/applications.d/agenda.lua").read_text(encoding="utf-8")
        self.assertIn("enabled = false,", agenda_lua)
        self.assertIn('profile = "isolated",', agenda_lua)
        self.assertIn('proxy = "forbid",', agenda_lua)
        ipc_nim = (SEED / "scripts/native/networking/managed_network_workload_ipc.nim").read_text(encoding="utf-8")
        self.assertIn("BrokerUnavailableError* = object of ValueError", ipc_nim)
        self.assertIn("raise newException(BrokerUnavailableError,", ipc_nim)
        sup_entry = (SEED / "scripts/native/entrypoints/sandbox_supervisor.nim").read_text(encoding="utf-8")
        self.assertIn("except BrokerUnavailableError:", sup_entry)
        self.assertIn("superviseLocalOfflineNamed(plan)", sup_entry)
        self.assertIn("superviseLocalOfflineWebApp(offlineWebApp)", sup_entry)
        cfg_scope = (SEED / "scripts/native/application/configured_scope.nim").read_text(encoding="utf-8")
        self.assertIn("except BrokerUnavailableError:", cfg_scope)

        # 5. AppArmor profiles cover bpffs probe, DynamicUser stubby private dir, hostname1 read-only query, and tailscale-netkit stubby.yml.
        app_veth_aa = (TARGET / "etc/apparmor.d/desktop/app-veth.tmpl").read_text(encoding="utf-8")
        self.assertIn("__INSTALLER_PATH_DIR_SYS__/fs/bpf/ r,", app_veth_aa)
        self.assertIn("owner __INSTALLER_PATH_DIR_RUN__/{,private/}stubby/{,**} rw,", app_veth_aa)
        desktop_util_aa = (TARGET / "etc/apparmor.d/desktop/desktop-utilities").read_text(encoding="utf-8")
        launcher_aa = desktop_util_aa.split("profile desktop-launcher ", 1)[1].split("\n}\n", 1)[0]
        self.assertIn("path=/org/freedesktop/hostname1", launcher_aa)
        self.assertIn("interface=org.freedesktop.DBus.Properties member={Get,GetAll}", launcher_aa)
        ts_aa = (TARGET / "etc/apparmor.d/common/usr.sbin.tailscaled").read_text(encoding="utf-8")
        self.assertIn("__INSTALLER_PATH_DIR_ETC__/stubby/stubby.yml r,", ts_aa)

        # 6. Native IPC & DNS probe reliability/latency optimizations.
        seqpacket_nim = (SEED / "scripts/native/ipc/seqpacket.nim").read_text(encoding="utf-8")
        self.assertIn("while (rc && errno == EINTR);", seqpacket_nim)
        dns_nim = (SEED / "scripts/native/networking/managed_network_dns.nim").read_text(encoding="utf-8")
        self.assertIn("while(rc && errno==EINTR);", dns_nim)
        self.assertIn("unsigned char wire[2 + 1232];", dns_nim)

    def test_cgroup_bpf_avoids_modified_ctx_ptr_sink_in_ipv4_ipv6_helpers(self):
        bpf_source = (SEED / "scripts/native/networking/managed_network_cgroup.bpf.c").read_text(encoding="utf-8")
        ptl = bpf_source.split("static __always_inline int private_transparent_listener(", 1)[1].split("\n}", 1)[0]
        self.assertIn("__u32 l4=skb->local_ip4;", ptl)
        self.assertIn("__u32 r4=skb->remote_ip4;", ptl)
        self.assertIn("barrier_var(l4);", ptl)
        self.assertIn("barrier_var(r4);", ptl)
        self.assertIn("barrier_var(any);", ptl)
        self.assertNotIn("return !skb->local_ip4&&!skb->remote_ip4;", ptl)
        self.assertNotIn("skb->remote_ip6[3]==0;", ptl)
        self.assertIn("#ifndef barrier_var", bpf_source)
        for helper_name in (
            "static __always_inline int private_proxy_loopback_packet(",
            "static __always_inline int dns_listener_packet(",
            "static __always_inline int listener_udp_socket_peer(",
            "static __always_inline int listener_udp_packet_peer(",
            "static __always_inline int quoted_socket_addresses(",
            "static __always_inline int private_packet_allowed(",
        ):
            body = bpf_source.split(helper_name, 1)[1].split("\n}", 1)[0]
            self.assertIn("barrier_var(", body, helper_name)
        bind6 = bpf_source.split("int mn_bind6(", 1)[1].split("SEC(\"cgroup/sendmsg4\")", 1)[0]
        self.assertEqual(bind6.count("ctx->user_ip6[0]"), 1)
        self.assertEqual(bind6.count("ctx->user_ip6[3]"), 1)


if __name__ == "__main__":
    unittest.main()
