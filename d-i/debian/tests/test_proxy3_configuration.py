"""Proxy installation and input-boundary regressions; disposable image only."""
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / "tools"))
_isolation_sys.path.insert(0, "/workspace/repository/tools")
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import ast
from contextlib import ExitStack
import fcntl
import json
import os
import resource
import select
from pathlib import Path
import re
import stat
import signal
import socket
import subprocess
import sys
import tempfile
import unittest
from types import SimpleNamespace
from unittest.mock import Mock, patch

SEED = Path(__file__).resolve().parents[1]
TARGET = SEED / "hooks/target"
MODULE = SEED / "scripts/common/modules/app-veth-identity.sh"
PROFILES = tuple(sorted((SEED / "hosts/profiles").glob("*.env")))
TOKEN = re.compile(r"__INSTALLER_(PROXY3_[A-Z0-9_]+)__")


class PeerPortControllerTests(unittest.TestCase):
    def test_native_lifecycle_admission_and_policy(self):
        native = SEED / "scripts/native"
        self.assertFalse((native / "labwc-proxy-supervisor.nim").exists())
        self.assertFalse((native / "networking/proxy_config.nim").exists())
        self.assertFalse((TARGET / "usr/local/libexec/desktop/labwc-proxy-session").exists())
        for retired in ("session.json.tmpl", "chromium.conf.tmpl", "vivaldi.conf.tmpl",
                        "microsoft-edge.conf.tmpl", "mullvad-browser.conf.tmpl", "qbittorrent.conf.tmpl"):
            self.assertFalse((TARGET / "etc/labwc/3proxy" / retired).exists())
        bootstrap = (native / "networking/managed_network_bootstrap.nim").read_text()
        self.assertIn("proc stageAdminHttpProxy*", bootstrap)
        self.assertIn("proc retireAdminHttpProxy*", bootstrap)
        self.assertIn("startHostAdminProxy", bootstrap)
        proxy_owner = (native / "networking/managed_network_proxy_owner.nim").read_text()
        self.assertIn("preparePrivateCredentials", proxy_owner)
        self.assertIn("revokeAllLiveRelayAssociations", proxy_owner)

    def test_native_proxy_descriptor_inheritance(self):
        native = SEED / "scripts/native"
        self.assertFalse((native / "labwc-proxy-supervisor.nim").exists())
        service_owner = (native / "networking/managed_network_service_owner.nim").read_text()
        self.assertIn("startHostAdminProxy*", service_owner)
        self.assertIn("F_SEAL_WRITE|F_SEAL_GROW|F_SEAL_SHRINK|F_SEAL_SEAL", service_owner)

    def functions(self, **overrides):
        source = (SEED / 'tests/fixtures/legacy-proxy-session.py').read_text()
        names = {'peer_port_policy', 'receive_peer_port', 'run_peer_payload', 'poll_ready'}
        nodes = [node for node in ast.parse(source).body
                 if isinstance(node, ast.FunctionDef) and node.name in names]
        namespace = {'socket': socket, 'json': json, 'signal': signal, 'sys': sys,
                     'ExitStack': ExitStack, 'select': select, 'os': os, **overrides}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), 'fixture-peer-controller', 'exec'), namespace)
        return namespace

    def test_private_controller_coalesces_selections_and_rejects_bad_frames(self):
        receive = self.functions()['receive_peer_port']
        for messages, expected in (((b'50309', b'50409'), 50409), ((b'50409', b'50309'), 50309)):
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with left, right:
                left.setblocking(False)
                for message in messages:
                    right.send(message)
                self.assertEqual(receive(left, (50309, 50409)), expected)
        for message in (b'50410', b'050309', b'50409x', b'x' * 7, b''):
            left, right = socket.socketpair(socket.AF_UNIX, socket.SOCK_SEQPACKET)
            with left, right, self.subTest(message=message):
                left.setblocking(False)
                if message:
                    right.send(message)
                else:
                    right.close()
                with self.assertRaises(ValueError):
                    receive(left, (50309, 50409))

    def lifecycle(self, *, saved_status=0, timeout=False, user_close=False):
        channel = Mock()
        channel.fileno.return_value = 13
        proxy = Mock(pid=1); proxy.poll.return_value = None
        first = Mock(pid=2); second = Mock(pid=3)
        first.wait.return_value = 37 if user_close else saved_status
        second.wait.return_value = 37
        if timeout:
            first.wait.side_effect = [subprocess.TimeoutExpired(['/usr/bin/qbittorrent'], 15), 0]
        events = []
        def start(arguments, **options):
            events.append(('start', arguments))
            return first if len([event for event in events if event[0] == 'start']) == 1 else second
        popen = Mock(side_effect=start)
        poller = Mock()
        poll_results = [[(13, select.POLLIN)],
                        [(12, select.POLLIN), (13, select.POLLIN)] if user_close else [(13, select.POLLIN)]]
        if not (user_close or timeout or saved_status):
            poll_results.append([(14, select.POLLIN)])
        poller.poll.side_effect = poll_results
        namespace = self.functions(
            os=SimpleNamespace(pidfd_open=Mock(side_effect=[11, 12, 14]), close=Mock()),
            select=SimpleNamespace(poll=Mock(return_value=poller),
                                   POLLIN=select.POLLIN, POLLNVAL=select.POLLNVAL),
            subprocess=SimpleNamespace(Popen=popen, DEVNULL=subprocess.DEVNULL,
                                       TimeoutExpired=subprocess.TimeoutExpired),
            stop=Mock(), restore_native_config=Mock(side_effect=lambda port: events.append(('restore', port))))
        namespace['peer_port_policy'] = Mock(return_value=(50309, 50409))
        namespace['receive_peer_port'] = Mock(side_effect=[50309, 50409, 50409])
        return namespace, proxy, first, second, channel, events

    def test_port_change_saves_then_restores_config_and_restarts_without_replaying_inputs(self):
        namespace, proxy, first, _second, channel, events = self.lifecycle()
        self.assertEqual(namespace['run_peer_payload'](
            proxy, ['/usr/bin/qbittorrent', 'magnet:?xt=urn:btih:fixture'], channel, 3128), 37)
        first.send_signal.assert_called_once_with(signal.SIGINT)
        first.wait.assert_called_once_with(timeout=15)
        self.assertEqual(events, [
            ('start', ['/usr/bin/qbittorrent', '--torrenting-port=50309', 'magnet:?xt=urn:btih:fixture']),
            ('restore', 3128), ('start', ['/usr/bin/qbittorrent', '--torrenting-port=50409'])])

        self.assertEqual([call.args for call in namespace['os'].pidfd_open.call_args_list],
                         [(1,), (2,), (3,)])
        self.assertEqual([call.args for call in namespace['os'].close.call_args_list],
                         [(12,), (14,), (11,)])
        self.assertEqual([call.args for call in namespace['select'].poll.return_value.unregister.call_args_list],
                         [(12,), (14,)])

    def test_high_descriptor_readiness_and_invalid_descriptor(self):
        if resource.getrlimit(resource.RLIMIT_NOFILE)[0] <= 2048:
            self.skipTest("fixture requires descriptors above FD_SETSIZE")
        ready = self.functions()['poll_ready']
        with ExitStack() as resources:
            reader, writer = os.pipe2(os.O_CLOEXEC)
            resources.callback(os.close, reader)
            resources.callback(os.close, writer)
            high = fcntl.fcntl(reader, fcntl.F_DUPFD_CLOEXEC, 2048)
            try:
                poller = select.poll()
                poller.register(high, select.POLLIN)
                self.assertEqual(ready(poller, 0), set())
                os.write(writer, b'x')
                self.assertEqual(ready(poller, 1000), {high})
            finally:
                os.close(high)
            with self.assertRaisesRegex(RuntimeError, 'lost an owned descriptor'):
                ready(poller, 0)

    def test_initial_proxy_exit_prevents_payload_launch(self):
        namespace, proxy, _first, _second, channel, _events = self.lifecycle()
        namespace['select'].poll.return_value.poll.side_effect = [
            [(11, select.POLLIN), (13, select.POLLIN)]]
        with self.assertRaisesRegex(RuntimeError, 'before initial peer-port selection'):
            namespace['run_peer_payload'](proxy, ['/usr/bin/qbittorrent'], channel, 3128)
        namespace['subprocess'].Popen.assert_not_called()
        namespace['receive_peer_port'].assert_not_called()
        namespace['os'].close.assert_called_once_with(11)

    def test_failed_save_refuses_restart_and_user_close_takes_priority(self):
        for options in ({'saved_status': 2}, {'timeout': True}, {'user_close': True}):
            namespace, proxy, first, _second, channel, _events = self.lifecycle(**options)
            with self.subTest(options=options):
                if options.get('user_close'):
                    self.assertEqual(namespace['run_peer_payload'](proxy, ['/usr/bin/qbittorrent'], channel, 3128), 37)
                    first.send_signal.assert_not_called()
                else:
                    with self.assertRaisesRegex(RuntimeError, 'automatic restart refused'):
                        namespace['run_peer_payload'](proxy, ['/usr/bin/qbittorrent'], channel, 3128)
                namespace['subprocess'].Popen.assert_called_once()
                namespace['restore_native_config'].assert_not_called()
                if options.get('timeout'):
                    first.kill.assert_called_once()


class ProxyConfigurationTests(unittest.TestCase):
    def test_namespace_reader_accepts_unmapped_root_only_on_an_immutable_mount(self):
        source = (SEED / "tests/fixtures/legacy-proxy-session.py").read_text()
        reader = next(node for node in ast.parse(source).body
                      if isinstance(node, ast.FunctionDef) and node.name == "read_policy")
        namespace = {"os": os, "stat": stat}
        exec(compile(ast.Module(body=[reader], type_ignores=[]), "fixture-policy-reader", "exec"), namespace)
        with tempfile.TemporaryDirectory() as directory:
            policy = Path(directory) / "policy.conf"
            policy.write_bytes(b"deny *\n")
            metadata = SimpleNamespace(st_mode=stat.S_IFREG | 0o644, st_uid=65534, st_nlink=1)
            with patch.object(os, "fstat", return_value=metadata), patch.object(
                    os, "fstatvfs", return_value=SimpleNamespace(f_flag=os.ST_RDONLY)):
                self.assertEqual(namespace["read_policy"](str(policy)), b"deny *\n")
            with patch.object(os, "fstat", return_value=metadata), patch.object(
                    os, "fstatvfs", return_value=SimpleNamespace(f_flag=0)):
                with self.assertRaisesRegex(ValueError, "bound read-only"):
                    namespace["read_policy"](str(policy))
            for mode, links in ((stat.S_IFREG | 0o666, 1), (stat.S_IFREG | 0o644, 2)):
                unsafe = SimpleNamespace(st_mode=mode, st_uid=65534, st_nlink=links)
                with patch.object(os, "fstat", return_value=unsafe):
                    with self.assertRaisesRegex(ValueError, "unsafe managed proxy configuration"):
                        namespace["read_policy"](str(policy))
        native = (SEED / "scripts/native/application/torrent_session.nim").read_text()
        self.assertIn("readTrustedFile(ownerAnchor,path,1024*1024)", native)
        self.assertIn('["--ro-bind",path,path]', native)

    def test_managed_directory_permissions_do_not_change_vendor_assets(self):
        source = (SEED / "scripts/desktop/components/stage-assets.sh").read_text()
        function = re.search(r"^desktop_normalize_proxy3_directories\(\) \{.*?^\}", source, re.M | re.S)
        self.assertIsNotNone(function)
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            vendor = root / "etc/3proxy"
            vendor.mkdir(parents=True, mode=0o700)
            vendor_file = vendor / "3proxy.cfg"
            vendor_file.write_bytes(b"private vendor configuration\n")
            vendor_file.chmod(0o600)
            managed = root / "etc/labwc/3proxy"
            managed.mkdir(parents=True, mode=0o700)
            managed.parent.chmod(0o700)
            helper = root / "normalize.sh"
            helper.write_text(
                "#!/bin/sh\nset -eu\nfixture_root=$1\n"
                "installer_fatal() { printf '%s\\n' \"$*\" >&2; exit 1; }\n"
                "ensure_target_asset_parent() { mkdir -p -- \"$fixture_root${1%/*}\"; }\n"
                "target_asset_host_path() { printf '%s%s\\n' \"$fixture_root\" \"$1\"; }\n"
                # Ownership is recorded by an explicit fixture implementation;
                # the real ownership command is never reached by this test.
                "chown() { [ \"$1\" = root:root ]; printf '%s\\n' \"$2\" >>\"$fixture_root/owners\"; }\n"
                + function.group() + "\ndesktop_normalize_proxy3_directories\n"
            )
            result = subprocess.run(
                ["/bin/sh", "-eu", str(helper), str(root)],
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": directory},
                capture_output=True, text=True, timeout=5,
            )
            self.assertEqual(result.returncode, 0, result.stderr)
            self.assertEqual((root / "owners").read_text().splitlines(),
                             [str(managed.parent), str(managed)])
            for path in (managed.parent, managed):
                self.assertEqual(stat.S_IMODE(path.stat().st_mode), 0o755)
            self.assertEqual(stat.S_IMODE(vendor.stat().st_mode), 0o700)
            self.assertEqual(stat.S_IMODE(vendor_file.stat().st_mode), 0o600)
            self.assertEqual(vendor_file.read_bytes(), b"private vendor configuration\n")
        staging = (SEED / "scripts/desktop/components/target-assets.sh").read_text()
        self.assertLess(staging.index("desktop_normalize_proxy3_directories"),
                        staging.index("for proxy3_app in"))

    def map(self, profile):
        with tempfile.TemporaryDirectory() as directory:
            fixture = Path(directory) / "selected-proxy-values.env"
            # Exercise the production map with only the selected profile fields.
            # Other installer profile assignments do not belong to this fixture.
            source = profile.read_text()
            if profile in PROFILES:
                source = "\n".join(re.findall(r"^PROXY3_[A-Z0-9_]+=.*$", source, re.M)) + "\n"
            fixture.write_text(source)
            return subprocess.run(
                ["/bin/sh", "-eu", "-c", '. "$1"; . "$2"; proxy3_placeholder_map',
                 "proxy-fixture", str(fixture), str(MODULE)],
                env={"PATH": "/usr/bin:/bin", "LC_ALL": "C", "HOME": directory}, capture_output=True, text=True, timeout=5)

    def test_each_profile_renders_every_proxy_and_browser_policy_without_tokens(self):
        assets = list((TARGET / "etc/labwc/3proxy").glob("*.tmpl"))
        assets += list((TARGET / "etc").glob("**/policies/managed/3proxy.json.tmpl"))
        assets += [TARGET / "usr/lib/mullvad-browser/distribution/policies.json.tmpl"]
        for profile in PROFILES:
            with self.subTest(profile=profile.name):
                result = self.map(profile)
                self.assertEqual(result.returncode, 0, result.stderr)
                values = dict(line.split("=", 1) for line in result.stdout.splitlines())
                self.assertEqual(len(values), 8)
                for asset in assets:
                    rendered = TOKEN.sub(lambda match: values[match[1]], asset.read_text())
                    self.assertNotIn("__INSTALLER_", rendered)
                    if asset.name.endswith("json.tmpl"):
                        policy = json.loads(rendered)
                        if asset.name == "3proxy.json.tmpl":
                            self.assertEqual(policy["ProxySettings"], {"ProxyMode": "direct"})
                            self.assertEqual(policy["DnsOverHttpsMode"], "off")
                            self.assertNotIn("DnsOverHttpsTemplates", policy)
                            self.assertNotIn("QuicAllowed", policy)
                            self.assertNotIn("WebRtcIPHandling", policy)
                        elif asset.name == "policies.json.tmpl":
                            self.assertEqual(policy["policies"]["Proxy"], {"Mode": "none", "Locked": True})
                            self.assertEqual(policy["policies"]["DNSOverHTTPS"], {"Enabled": False, "Locked": True})
                            self.assertNotIn("network.trr.mode", policy["policies"]["Preferences"])
                    else:
                        exception = "allow * 127.0.0.1 192.168.50.1 8443 HTTP"
                        if asset.name == "qbittorrent.conf.tmpl":
                            self.assertNotIn(exception, rendered)
                        else:
                            self.assertEqual(rendered.splitlines().count(exception), 1)
                        if asset.name == "qbittorrent.conf.tmpl":
                            self.assertIn(" HTTP_CONNECT\ndeny *\nproxy -4 -a -i127.0.0.1", rendered)
                        else:
                            lines = rendered.splitlines()
                            self.assertEqual(lines.count("deny * 127.0.0.1 * 22-25,53,69,110-111,119,135-139,161-162,389,445,465,514-515,587,631,873,993,995,1433,1521,1900,2049,2375-2376,3306,3389,5353,5355,5432,5900,6379,6667,9200,9300,11211,27017 HTTP,HTTP_CONNECT"), 1)
                            self.assertLess(lines.index("deny * 127.0.0.1 * 22-25,53,69,110-111,119,135-139,161-162,389,445,465,514-515,587,631,873,993,995,1433,1521,1900,2049,2375-2376,3306,3389,5353,5355,5432,5900,6379,6667,9200,9300,11211,27017 HTTP,HTTP_CONNECT"), lines.index("allow * 127.0.0.1 * 1-65535 HTTP"))
                            self.assertLess(lines.index("deny * 127.0.0.1 * 22-25,53,69,110-111,119,135-139,161-162,389,445,465,514-515,587,631,873,993,995,1433,1521,1900,2049,2375-2376,3306,3389,5353,5355,5432,5900,6379,6667,9200,9300,11211,27017 HTTP,HTTP_CONNECT"), lines.index("allow * 127.0.0.1 * 1-65535 HTTP_CONNECT"))
                            self.assertIn("allow * 127.0.0.1 * 1-65535 HTTP", lines)
                            self.assertIn("allow * 127.0.0.1 * 1-65535 HTTP_CONNECT", lines)
                        if asset.name in ("chromium.conf.tmpl", "microsoft-edge.conf.tmpl", "vivaldi.conf.tmpl"):
                            self.assertIn("# flush\n# maxconn 128\n", rendered)
                            self.assertIn("# allow * 127.0.0.1 * * UDPASSOC\n# deny *\n# socks -4 -u -i127.0.0.1 -p1080", rendered)
                        else:
                            self.assertNotIn("UDPASSOC", rendered)
                        self.assertNotRegex(rendered, r"(?m)^(?:daemon|log|socks|admin|users|parent)\b")
                        self.assertNotRegex(rendered, r"(?m)^flush\s*$")

    def test_browser_plain_http_exception_is_exact_and_torrent_stays_connect_only(self):
        source = (SEED / "tests/fixtures/legacy-proxy-session.py").read_text()
        validator = next(node for node in ast.parse(source).body
                         if isinstance(node, ast.FunctionDef) and node.name == "validate_proxy_config")
        namespace = {"re": re}
        exec(compile(ast.Module(body=[validator], type_ignores=[]),
                     "fixture-proxy-validator", "exec"), namespace)
        validate = namespace["validate_proxy_config"]
        connect = (b"maxconn 100\ntimeouts 1 1 1 1 1 1 1 1 1 1\nauth iponly\n"
                   b"allow * 127.0.0.1 * 443 HTTP_CONNECT\ndeny *\n"
                   b"proxy -4 -a -i127.0.0.1 -p3128\n")
        browser = connect.replace(b"auth iponly\n", b"auth iponly\nallow * 127.0.0.1 192.168.50.1 8443 HTTP\n")
        validate(connect, 3128)
        validate(browser, 3128, True)
        for candidate in (connect, browser.replace(b"192.168.50.1", b"192.168.50.2"),
                          browser.replace(b"8443 HTTP", b"80 HTTP"),
                          browser.replace(b"8443 HTTP", b"8443 HTTPS"),
                          browser.replace(b"192.168.50.1", b"*")):
            with self.subTest(candidate=candidate), self.assertRaises(ValueError):
                validate(candidate, 3128, True)
        with self.assertRaises(ValueError):
            validate(browser, 3128)

    def test_unsafe_port_and_timeout_inputs_fail_before_publication(self):
        values = {
            "PROXY3_PORTS_ALLOW_WEB_BROWSER": ("", "443,80", "443,443", "0", "65536", "443\nallow *", "443;8443"),
            "PROXY3_PORT_LISTEN_WEB_BROWSER": ("0", "65536"),
            "PROXY3_PORT_LISTEN_QBITTORRENT": ("0", "443", "65536", "3128\nlog /tmp/leak"),
            "PROXY3_MAXCONN_WEB_BROWSER": ("0", "4097", "-1"),
            "PROXY3_TIMEOUTS_WEB_BROWSER": ("1 5", "1 5 30 60 180 1800 15 60 0 5"),
        }
        for name, bad_values in values.items():
            for bad in bad_values:
                with self.subTest(name=name, bad=bad), tempfile.TemporaryDirectory() as directory:
                    # Minimal fixture profile, never an environment override of
                    # a real profile: the profile itself owns production values.
                    profile = Path(directory) / "profile.env"
                    quoted = "'" + bad.replace("'", "'\"'\"'") + "'"
                    profile.write_text(name + "=" + quoted + "\n")
                    result = self.map(profile)
                    if bad == "":
                        # Empty optional values intentionally select defaults.
                        self.assertEqual(result.returncode, 0, result.stderr)
                    else:
                        self.assertNotEqual(result.returncode, 0)
                        self.assertIn("fatal: invalid ", result.stderr)

    def test_mullvad_overlay_retains_bundled_extensions_and_vendor_policy(self):
        source = (SEED / "scripts/native/application/persistent_resources.nim").read_text()
        self.assertIn('policy=mergeMullvadPolicy(', source)
        self.assertIn('result.add(["--ro-bind",stage.path & "/" & overlay,target])\n  result.add(vendorMounts)', source)
        self.assertIn('if leaf=="policies.json":', source)
        self.assertIn('vendorMounts.add(["--ro-bind",source,source])', source)
        self.assertIn('for name,preference in value.pairs:previous[name]=preference', source)

    def test_browser_supervisor_is_shared_without_qbittorrent_profile_state(self):
        self.assertFalse((SEED / "scripts/native/labwc-proxy-supervisor.nim").exists())
        self.assertFalse((SEED / "scripts/native/networking/proxy_config.nim").exists())
        staging = (SEED / "scripts/desktop/components/target-assets.sh").read_text()
        self.assertNotIn("hooks/target/usr/local/libexec/desktop/labwc-proxy-session ", staging)
        self.assertNotIn("installer_compile_native_helper proxy-supervisor", staging)
        publication = (SEED / "scripts/common/modules/target-publication.sh").read_text()
        self.assertNotIn('native_output="$DIR_USR_LOCAL_LIBEXEC/labwc-proxy-session"', publication)
        supervisor = (SEED / "scripts/native/application/supervisor.nim").read_text()
        named_owner = supervisor.split("proc superviseSandbox(", 1)[1].split("proc supervisorSelfTest", 1)[0]
        self.assertNotIn("proc projectNamedProxy(", supervisor)
        self.assertIn("prepareBrowserResources(browser,profile,account,plan.backend,ownerAnchor,systemOwner)", named_owner)
        browser = (SEED / "scripts/native/application/persistent_resources.nim").read_text()
        self.assertNotIn("proxyResourcePolicy", browser)
        self.assertNotIn("tun2socks.lua", browser)
        self.assertNotIn("nativeTransport", browser)
        self.assertIn("retireChildUntil(owner.sandbox", supervisor)
