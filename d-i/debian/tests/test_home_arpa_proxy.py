"""Private HTTPS renderer contracts; execute only in the approved fixture."""
from pathlib import Path as _IsolationPath
import sys as _isolation_sys
_isolation_sys.path.insert(0, str(_IsolationPath(__file__).resolve().parents[3] / "tools"))
_isolation_sys.path.insert(0, "/workspace/repository/tools")
from isolation import require_test_isolation as _require_test_isolation
_isolation_sys.path.pop(0)
_require_test_isolation()

import ast
import json
from pathlib import Path
import re
import unittest

TARGET = Path(__file__).resolve().parents[1] / "hooks/target"
HELPER = TARGET / "usr/local/libexec/desktop/home-arpa-proxy"
UNIT = TARGET / "etc/systemd/desktop/system/caddy-home-arpa.service"
ROUTES = TARGET / "etc/home-arpa-proxy/routes.json"


class HomeArpaProxyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        # Execute only pure data-processing functions; never the target
        # account, service, filesystem publication or command execution paths.
        parsed = ast.parse(HELPER.read_text())
        selected = [node for node in parsed.body if isinstance(node, ast.FunctionDef)
                    and node.name in {"unique_object", "decode", "render"}]
        cls.namespace = {"json": json, "re": re, "MAX_BYTES": 16384, "MAX_ROUTES": 64,
                         "NAME": re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.home\.arpa"),
                         "REQUIRED": {"search.home.arpa", "podman.home.arpa"},
                         "BACKEND_MIN": 18000, "BACKEND_MAX": 18999, "LISTENER": "127.0.0.2",
                         "ADMIN": "unix//run/caddy-home-arpa/admin.sock",
                         "STATE": Path("/var/lib/caddy-home-arpa"),
                         "CONFIG": Path("/etc/home-arpa-proxy/routes.json")}
        exec(compile(ast.Module(body=selected, type_ignores=[]), "pure-proxy-renderer", "exec"), cls.namespace)

    def render(self, routes):
        return self.namespace["render"](json.dumps({"version": 1, "routes": routes}).encode()).decode()

    def test_default_routes_never_proxy_to_unverified_backend(self):
        rendered = self.namespace["render"](ROUTES.read_bytes()).decode()
        self.assertIn("https://search.home.arpa {", rendered)
        self.assertIn("https://podman.home.arpa {", rendered)
        self.assertEqual(rendered.count('respond "Application not configured" 503'), 2)
        self.assertNotIn("reverse_proxy", rendered)
        self.assertIn("auto_https disable_redirects", rendered)
        self.assertIn("skip_install_trust", rendered)
        self.assertIn("strict_sni_host on", rendered)
        self.assertIn("protocols h1 h2", rendered)
        self.assertNotIn("on_demand_tls", rendered)

    def test_explicit_routes_preserve_https_and_websocket_transport(self):
        pin = "a" * 64
        text = self.render({"search.home.arpa": "searxng-tls:" + pin, "podman.home.arpa": None, "notes.home.arpa": 18001})
        self.assertIn("reverse_proxy https://127.0.0.1:8888", text)
        self.assertIn("tls_server_name searxng", text)
        self.assertIn("tls_trusted_ca_certs /etc/home-arpa-proxy/search-ca-" + pin + ".crt", text)
        self.assertIn("header_up Host search.home.arpa", text)
        self.assertIn("reverse_proxy 127.0.0.1:18001", text)
        self.assertIn("not header Origin https://notes.home.arpa", text)
        self.assertIn("respond @foreign_origin 403", text)
        self.assertNotIn("header_up Connection", text)
        self.assertNotIn("tls_insecure_skip_verify", text)
        self.assertNotIn("0.0.0.0", text)
        self.assertEqual(text.count("tls internal"), 3)
        self.assertEqual(text.count("bind 127.0.0.2"), 3)

    def test_search_legacy_route_fails_closed(self):
        for port in (8888, 18001):
            rendered = self.render({"search.home.arpa": port, "podman.home.arpa": None})
            self.assertNotIn("reverse_proxy", rendered)
            self.assertEqual(rendered.count('respond "Application not configured" 503'), 2)
        for bad in ("searxng-tls:../ca", "searxng-tls:" + "A" * 64, "searxng-tls:" + "a" * 63):
            with self.assertRaises(ValueError):
                self.render({"search.home.arpa": bad, "podman.home.arpa": None})
        with self.assertRaises(ValueError):
            self.render({"search.home.arpa": None, "podman.home.arpa": None, "notes.home.arpa": "searxng-tls:" + "a" * 64})

    def test_reject_injection_arbitrary_endpoints_and_premature_management(self):
        initial = {"search.home.arpa": None, "podman.home.arpa": None}
        for name, port in (("bad.example", 18001), ("*.home.arpa", 18001),
                           ("notes.home.arpa\n}", 18001), ("notes.home.arpa", "127.0.0.1:2019"),
                           ("notes.home.arpa", 2019), ("notes.home.arpa", 443),
                           ("notes.home.arpa", True), ("notes.home.arpa", 8888),
                           ("podman.home.arpa", 18889)):
            with self.subTest(name=name, port=port), self.assertRaises(ValueError):
                self.render(initial | {name: port})
        with self.assertRaises(ValueError):
            self.render(initial | {"one.home.arpa": 18001, "two.home.arpa": 18001})
        with self.assertRaises(ValueError):
            self.namespace["decode"](b'{"version":1,"version":1,"routes":{}}')

    def test_ingress_is_bound_to_authorized_live_lease_and_original_destination(self):
        text = (TARGET / "etc/app-veth.nft.tmpl").read_text()
        broker = (TARGET / "usr/local/sbin/desktop/app-veth").read_text()
        self.assertIn("set self_hosted_https { type ifname; }", text)
        self.assertIn('if app in {"chromium", "vivaldi"} and not policy["block_lan"] and not self.offline:', broker)
        self.assertIn('element("self_hosted_https",', broker)
        self.assertIn("iifname . ip saddr != @sources counter jump deny_source", text)
        self.assertIn("ip daddr __DNS_ADDRESS__ tcp dport 443 iifname != @self_hosted_https counter jump deny_private_tls", text)
        self.assertIn("iifname @self_hosted_https iifname != @lan_blocked ip daddr __DNS_ADDRESS__ tcp dport 443 dnat ip to 127.0.0.2:443", text)
        host = text.split("chain host_guard {", 1)[1].split("chain forward_guard {", 1)[0]
        self.assertLess(host.index("ct original ip daddr __DNS_ADDRESS__ ct original proto-dst 443 accept"),
                        host.index("iifname @web_browsers"))
        self.assertLess(host.index('iifname != "lo" ip daddr 127.0.0.2 tcp dport 443 counter jump deny_loopback'),
                        host.index("iifname @web_browsers"))
        self.assertIn("iifname @links ip daddr __DNS_ADDRESS__ tcp dport 443 counter jump deny_private_tls",
                      text.split("chain forward_guard {", 1)[1])
        self.assertNotIn("dnat ip to 127.0.0.2:80", text)

    def test_private_dns_zone_never_forwards_to_public_resolver(self):
        self.assertFalse((TARGET / "etc/dnsmasq-app-veth.conf.tmpl").exists())
        dns_lua = (TARGET / "etc/labwc/managed-network/dns.lua.tmpl").read_text()
        self.assertIn('["home.arpa"] = {', dns_lua)
        self.assertIn('action = "local_only"', dns_lua)
        dns_owner = (TARGET.parents[1] / "scripts/native/networking/managed_network_dns.nim").read_text()
        self.assertIn('local=/home.arpa/', dns_owner)

    def test_installer_masks_vendor_service_before_package_stage(self):
        seed = TARGET.parents[1]
        pre = (seed / "hooks/installer/pre-pkgsel.d/50-class-plan.sh").read_text()
        self.assertLess(pre.index("for caddy_unit in caddy.service caddy-api.service"),
                        pre.index('stage_file='))
        self.assertIn("installer_apt_safe_path", pre)
        self.assertNotIn('ln -s "${DIR_DEV}/null" "$caddy_mask"', pre)
        self.assertIn("'disable caddy.service' 'disable caddy-api.service'", pre)
        self.assertIn("'ConditionPathExists=!/'", pre)
        self.assertLess(pre.index("ConditionPathExists=!/"), pre.index('rm -- "$caddy_mask"'))
        dispatch = (TARGET.parents[1] / "scripts/late/dispatch.sh").read_text()
        self.assertIn('ln -s "${DIR_DEV}/null" "$caddy_mask"', dispatch)
        self.assertLess(dispatch.index('ln -s "${DIR_DEV}/null" "$caddy_mask"'),
                        dispatch.index('late_dispatch_module_source() {'))
        late = (seed / "scripts/late/security.sh").read_text()
        self.assertIn("configure_target_home_arpa_proxy", late)
        self.assertIn("vendor Caddy unit was not safely inhibited", late)
        self.assertIn("stage_target_systemd_unit_enabled caddy-home-arpa.service system", late)
        for suite in ("forky", "trixie"):
            roles = seed.parent / suite / "classes/class-select/role/desktop"
            for role in ("medium", "full"):
                pkg = next(line for line in (roles / (role + ".cfg")).read_text().splitlines()
                           if line.startswith("d-i pkgsel/include string ")).split()
                self.assertIn("caddy", pkg)
                self.assertIn("libnss3-tools", pkg)
                self.assertIn("python3-gunicorn", pkg)
                self.assertIn("podman", pkg)
            self.assertNotIn(" caddy ", (roles / "base.cfg").read_text())

    def test_modern_nss_database_is_persistent_in_both_browsers(self):
        source = (TARGET / "usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/profiles.py.tmpl").read_text()
        for app in ("chromium", "vivaldi"):
            self.assertIn(f'".config/{app}", ".pki/nssdb", ".local/share/pki/nssdb"', source)
        chromium = (TARGET / "etc/apparmor.d/desktop/local/chromium").read_text()
        self.assertIn("owner @{HOME}/.local/share/pki/nssdb/** rwkl,", chromium)

    def test_fingerprint_pin_and_explicit_trust(self):
        import base64
        import hashlib
        import hmac
        trust = TARGET / "usr/local/bin/desktop/home-arpa-trust"
        parsed = ast.parse(trust.read_text())
        nodes = [node for node in parsed.body if isinstance(node, ast.FunctionDef)
                 and node.name in {"fingerprint", "require_fingerprint", "database_paths"}]
        import os
        from unittest.mock import patch
        context = {"base64": base64, "hashlib": hashlib, "hmac": hmac, "re": re, "os": os,
                   "PEM": re.compile(rb"-----BEGIN CERTIFICATE-----\r?\n([A-Za-z0-9+/=\r\n]+)-----END CERTIFICATE-----\r?\n?")}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "pure-trust-fixture", "exec"), context)
        raw = b"-----BEGIN CERTIFICATE-----\nYWJj\n-----END CERTIFICATE-----\n"
        expected = hashlib.sha256(b"abc").hexdigest()
        self.assertEqual(context["fingerprint"](raw), expected)
        context["require_fingerprint"](raw, expected)
        with self.assertRaises(ValueError):
            context["require_fingerprint"](raw, "0" * 64)
        with self.assertRaises(ValueError):
            context["fingerprint"](raw + raw)
        home = Path("/fixture")
        modern = home / ".local/share/pki/nssdb"
        with patch.object(os.path, "lexists", side_effect=lambda path: path == modern):
            self.assertEqual(context["database_paths"](home, True), [modern])
        helper = HELPER.read_text()
        self.assertIn("verify_ca_pin()", helper)
        self.assertIn("Enrolled CA identity changed", helper)
        self.assertIn("CA_KEY.lstat()", helper)
        self.assertNotIn("CA_KEY.read", helper)
        sandbox = (TARGET / "usr/local/lib/desktop/python3/dist-packages/labwc_managed_app/sandbox.py").read_text()
        self.assertIn("existing or (legacy,)", sandbox)

    def test_route_registration_uses_only_exact_loopback_publication(self):
        source = (TARGET / "usr/local/bin/desktop/home-arpa-route").read_text()
        nodes = [node for node in ast.parse(source).body
                 if isinstance(node, ast.FunctionDef)
                 and node.name in {"unique_object", "allowed_port", "validate_registry", "verify_binding"}]
        namespace = {"json": json, "re": re, "MAX": 16384, "MAX_ROUTES": 64,
                     "REQUIRED": {"search.home.arpa", "podman.home.arpa"},
                     "NAME": re.compile(r"[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.home\.arpa")}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "pure-route-fixture", "exec"), namespace)
        validate = namespace["validate_registry"]
        for route in ("searxng-tls:" + "a" * 64, 8888, None):
            value = {"version": 1, "routes": {"search.home.arpa": route, "podman.home.arpa": None}}
            self.assertEqual(validate(json.dumps(value).encode()), value)
        with self.assertRaises(ValueError):
            validate(json.dumps({"version": 1, "routes": {"search.home.arpa": "searxng-tls:bad", "podman.home.arpa": None}}).encode())
        check = namespace["verify_binding"]
        for ip in ("0.0.0.0", "::", "192.168.1.1", "", "127.0.0.2"):
            with self.subTest(ip=ip), self.assertRaises(ValueError):
                check(b"true\n" + json.dumps({"8080/tcp": [{"HostIp": ip, "HostPort": "8888"}]}).encode(), 8888)
        check(b'true\n{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"8888"}]}', 8888)
        with self.assertRaises(ValueError):
            check(b'false\n{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"8888"}]}', 8888)
        with self.assertRaises(ValueError):
            check(b'true\n{"8080/udp":[{"HostIp":"127.0.0.1","HostPort":"8888"}]}', 8888)
        with self.assertRaises(ValueError):
            check(b'true\n{"8080/tcp":[{"HostIp":"127.0.0.1","HostPort":"8888"},{"HostIp":"0.0.0.0","HostPort":"8888"}]}', 8888)
        self.assertIn('"--remote", "--url=unix://" + str(SOCKET)', source)
        self.assertIn("publish(previous)", source)
        self.assertIn("live gateway state uncertain", source)
        self.assertNotIn("systemctl start", source)

    def test_management_route_cannot_forward_engine_socket(self):
        rendered = self.render({"search.home.arpa": 8888, "podman.home.arpa": "managed-ui"})
        self.assertIn("reverse_proxy unix/__INSTALLER_PATH_DIR_RUN__/podman-home-arpa/ui.sock", rendered)
        self.assertNotIn("podman-devops/podman.sock", rendered)
        self.assertNotIn("header_up -Authorization", rendered)
        unit = (TARGET / "etc/systemd/desktop/system/podman-home-arpa.service").read_text()
        self.assertIn("User=devops\nGroup=caddy\nSupplementaryGroups=devops", unit)
        self.assertIn("LoadCredential=auth.json:", unit)
        self.assertIn("RestrictAddressFamilies=AF_UNIX", unit)
        self.assertIn("gunicorn.app.wsgiapp", unit)

    def management_fixture(self):
        import types
        source = (TARGET / "usr/local/lib/desktop/python3/dist-packages/podman_home_arpa.py").read_text()
        # The isolated fixture imports declarations only. All native I/O
        # entrypoints are mocked before any WSGI application request.
        module = types.ModuleType("podman_management_fixture")
        exec(compile(source, "podman-management-fixture", "exec"), module.__dict__)
        return module

    def test_management_auth_and_csrf_contract(self):
        import base64
        import hashlib
        from urllib.parse import urlencode
        m = self.management_fixture()
        password = b"fixture-long-password-only"
        salt, key = b"s" * 32, b"k" * 32
        digest = hashlib.scrypt(password, salt=salt, n=32768, r=8, p=1, maxmem=64 * 1024 * 1024, dklen=32)
        header = "Basic " + base64.b64encode(b"admin:" + password).decode()
        self.assertTrue(m.authenticate(header, (salt, digest, key)))
        self.assertFalse(m.authenticate("Basic YWRtaW46eA==", (salt, digest, key)))
        cid, nonce = "a" * 64, "b" * 32
        token = m.csrf_token(key, 1, cid, "restart", "running", nonce)
        fields = {"id": cid, "action": "restart", "state": "running", "nonce": nonce, "csrf": token}
        form = urlencode(fields).encode()
        self.assertEqual(m.parse_action(form, key, 300), (cid, "restart", "running", nonce))
        self.assertEqual(m.parse_action(form, key, 599), (cid, "restart", "running", nonce))
        with self.assertRaises(ValueError):
            m.parse_action(form, key, 900)
        for change in ({"action": "stop"}, {"action": "exec"}, {"id": "c" * 64},
                       {"nonce": "d" * 32}, {"state": "paused"}, {"csrf": "0" * 64}):
            with self.subTest(change=change), self.assertRaises(ValueError):
                m.parse_action(urlencode(fields | change).encode(), key, 300)
        with self.assertRaises(ValueError):
            m.parse_action(form + b"&action=stop", key, 300)

    def test_management_inventory_projection_and_endpoint_allowlist(self):
        from unittest import mock
        m = self.management_fixture()
        cid = "a" * 64
        raw = [{"Id": cid, "Names": ["/<unsafe>"], "Image": "test:1", "State": "running",
                "Status": "Up 3 minutes (healthy)", "Labels": {"password": "do-not-display"},
                "Command": "private-command", "Mounts": [{"Source": "/private"}],
                "Ports": [{"IP": "127.0.0.1", "PrivatePort": 8080, "PublicPort": 18001, "Type": "tcp"}]}]
        with mock.patch.object(m, "engine_request", return_value=raw) as api:
            records = m.list_containers()
            api.assert_called_once_with("GET", "containers/json?all=1")
            html = m.container_page("", "all", 1).decode()
        self.assertEqual(records[0]["health"], "healthy")
        self.assertEqual(records[0]["ports"], ["127.0.0.1:18001 → 8080/tcp"])
        self.assertEqual(m.published_ports([{"PrivatePort": 8080, "PublicPort": 18001, "Type": "tcp"}]),
                         ["Address not reported:18001 → 8080/tcp"])
        self.assertEqual(m.published_ports([{"IP": 42, "PrivatePort": 8080, "PublicPort": 18001, "Type": "tcp"}]), [])
        self.assertEqual(m.clean("invalid\ud800field"), "invalid field")
        self.assertIn("&lt;unsafe&gt;", html)
        self.assertNotIn("<unsafe>", html)
        self.assertNotIn("do-not-display", html)
        self.assertNotIn("private-command", html)
        self.assertNotIn("/private", html)
        self.assertTrue(m.allowed_endpoint("POST", "containers/" + cid + "/restart?t=10"))
        self.assertTrue(m.allowed_endpoint("GET", "containers/" + cid + "/stats?stream=false"))
        for path in ("containers/" + cid + "/json", "containers/" + cid + "/logs",
                     "containers/" + cid + "/stats?stream=true", "images/create", "../info"):
            self.assertFalse(m.allowed_endpoint("GET", path))
            self.assertFalse(m.allowed_endpoint("POST", path))
        self.assertFalse(m.allowed_endpoint("DELETE", "containers/" + cid))
        self.assertFalse(m.allowed_endpoint("POST", "containers/" + cid + "/stop?t=999"))
        self.assertEqual(m.query_options("q=hello&state=running&page=2", "containers"), ("hello", "running", 2))
        for query in ("q=a&q=b", "state=invalid", "page=0", "url=http://external"):
            with self.assertRaises(ValueError):
                m.query_options(query, "containers")

    def test_management_writes_require_current_state_and_single_confirmation(self):
        from contextlib import nullcontext
        from unittest import mock
        m = self.management_fixture()
        cid, nonce = "a" * 64, "b" * 32
        with mock.patch.object(m, "mutation_lock", return_value=nullcontext()), \
                mock.patch.object(m, "find_container", return_value={"state": "paused"}), \
                mock.patch.object(m, "consume_nonce") as receipt, \
                mock.patch.object(m, "engine_request") as api:
            with self.assertRaises(m.Conflict):
                m.perform_action(cid, "restart", "running", nonce)
            receipt.assert_not_called()
            api.assert_not_called()
            m.perform_action(cid, "unpause", "paused", nonce)
            receipt.assert_called_once()
            api.assert_called_once_with("POST", "containers/" + cid + "/unpause")
            receipt.side_effect = m.Conflict("Repeated confirmation")
            with self.assertRaises(m.Conflict):
                m.perform_action(cid, "unpause", "paused", nonce)
            self.assertEqual(api.call_count, 1)

    def test_management_wsgi_rejects_foreign_origin_and_unauthenticated_reads(self):
        import io
        from unittest import mock
        m = self.management_fixture()
        base = {"HTTP_HOST": m.HOST, "REQUEST_METHOD": "GET", "PATH_INFO": "/", "QUERY_STRING": "",
                "HTTP_AUTHORIZATION": "Basic fixture"}
        def request(env):
            response = []
            body = b"".join(m.application(env, lambda status, headers: response.append((status, headers))))
            return response[0], body
        with mock.patch.object(m, "read_auth", return_value=(b"s" * 32, b"d" * 32, b"k" * 32)), \
                mock.patch.object(m, "auth_status", return_value=401) as auth, \
                mock.patch.object(m, "engine_request") as api:
            result, _ = request(base)
            self.assertEqual(result[0], "401 Unauthorized")
            self.assertIn("WWW-Authenticate", dict(result[1]))
            api.assert_not_called()
            auth.return_value = 200
            result, _ = request(base | {"REQUEST_METHOD": "POST", "PATH_INFO": "/action",
                                      "HTTP_ORIGIN": "https://foreign.example", "wsgi.input": io.BytesIO(b"")})
            self.assertEqual(result[0], "403 Forbidden")
            api.assert_not_called()
            result, _ = request(base | {"HTTP_HOST": "foreign.example"})
            self.assertEqual(result[0], "400 Bad Request")
            api.assert_not_called()
        self.assertIn("style-src 'sha256-" + m.STYLE_HASH + "'", dict(m.HEADERS)["Content-Security-Policy"])
        self.assertNotIn("unsafe-inline", dict(m.HEADERS)["Content-Security-Policy"])
        self.assertNotIn("<script", m.layout("Test", "").decode())

    def test_management_details_snapshot_and_confirm_dispatch(self):
        import io
        from urllib.parse import urlencode
        from unittest import mock
        m = self.management_fixture()
        cid = "a" * 64
        row = {"id": cid, "name": "<fixture>", "image": "example:1", "state": "running",
               "health": "healthy", "status": "Up", "ports": ["127.0.0.1:18001 → 8080/tcp"]}
        base = {"HTTP_HOST": m.HOST, "REQUEST_METHOD": "GET", "QUERY_STRING": "",
                "HTTP_AUTHORIZATION": "Basic fixture"}
        key = b"k" * 32
        def request(env):
            response = []
            body = b"".join(m.application(env, lambda status, headers: response.append((status, headers))))
            return response[0], body.decode()
        with mock.patch.object(m, "read_auth", return_value=(b"s" * 32, b"d" * 32, key)), \
                mock.patch.object(m, "auth_status", return_value=200), \
                mock.patch.object(m, "find_container", return_value=row) as find, \
                mock.patch.object(m, "engine_request", return_value={"memory_stats": {"usage": 1048576}}) as api, \
                mock.patch.object(m, "perform_action") as act, \
                mock.patch.object(m.secrets, "token_hex", return_value="b" * 32), \
                mock.patch.object(m.time, "monotonic", return_value=300):
            result, html = request(base | {"PATH_INFO": "/container/" + cid})
            self.assertEqual(result[0], "200 OK")
            self.assertIn("&lt;fixture&gt;", html)
            self.assertIn("Take snapshot", html)
            api.assert_not_called()
            result, html = request(base | {"PATH_INFO": "/container/" + cid + "/stats"})
            self.assertEqual(result[0], "200 OK")
            self.assertIn("1.0 MiB", html)
            api.assert_called_once_with("GET", "containers/" + cid + "/stats?stream=false")
            api.reset_mock()
            result, html = request(base | {"PATH_INFO": "/confirm/" + cid + "/restart"})
            self.assertEqual(result[0], "200 OK")
            self.assertIn("Confirm restart", html)
            act.assert_not_called()
            nonce = "b" * 32
            token = m.csrf_token(key, 1, cid, "restart", "running", nonce)
            self.assertIn(token, html)
            raw = urlencode({"id": cid, "action": "restart", "state": "running",
                             "nonce": nonce, "csrf": token}).encode()
            result, _ = request(base | {"REQUEST_METHOD": "POST", "PATH_INFO": "/action",
                "CONTENT_LENGTH": str(len(raw)), "CONTENT_TYPE": "application/x-www-form-urlencoded",
                "HTTP_ORIGIN": m.ORIGIN, "HTTP_SEC_FETCH_SITE": "same-origin", "wsgi.input": io.BytesIO(raw)})
            self.assertEqual(result[0], "303 See Other")
            self.assertEqual(dict(result[1])["Location"], "/containers")
            act.assert_called_once_with(cid, "restart", "running", nonce)
            api.assert_not_called()

    def test_management_receipts_survive_worker_reentry_and_expire(self):
        # Actual files are confined to the approved disposable fixture.
        import os
        import tempfile
        from unittest import mock
        m = self.management_fixture()
        with tempfile.TemporaryDirectory(prefix="podman-ui-") as directory:
            runtime = Path(directory)
            runtime.chmod(0o750)
            with mock.patch.object(m, "RUNTIME", runtime):
                with m.mutation_lock():
                    m.consume_nonce("b" * 32, 300)
                    with self.assertRaises(m.Conflict):
                        m.consume_nonce("b" * 32, 301)
                    with self.assertRaises(m.Conflict):
                        with m.mutation_lock():
                            self.fail("overlapping operation entered")
                receipt = runtime / "action-receipts.json"
                self.assertEqual(receipt.stat().st_mode & 0o777, 0o600)
                self.assertEqual(json.loads(receipt.read_text()), {"b" * 32: 900})
                with m.mutation_lock():
                    m.consume_nonce("b" * 32, 901)
                self.assertEqual(json.loads(receipt.read_text()), {"b" * 32: 1501})
                receipt.unlink()
                receipt.symlink_to(runtime / "not-owned")
                with m.mutation_lock(), self.assertRaises(OSError):
                    m.consume_nonce("c" * 32, 901)
                self.assertFalse((runtime / "not-owned").exists())

    def test_management_inventory_resource_and_authentication_limits(self):
        from unittest import mock
        m = self.management_fixture()
        with mock.patch.object(m, "engine_request", return_value={"Volumes": None}):
            self.assertEqual(m.inventory("volumes"), [])
        with mock.patch.object(m, "engine_request", return_value=[{"Name": "v", "Driver": "local",
                    "Scope": "local", "Mountpoint": "/sensitive"}]):
            with self.assertRaises(m.EngineUnavailable):
                m.inventory("volumes")
        with mock.patch.object(m, "engine_request", return_value={"Volumes": [{"Name": "v",
                    "Driver": "local", "Scope": "local", "Mountpoint": "/sensitive"}]}):
            self.assertEqual(m.inventory("volumes"), [("v", "local", "local")])
        self.assertEqual(dict(m.resource_values({}))["CPU utilization"], "Unavailable")
        self.assertEqual(dict(m.resource_values({"memory_stats": {"usage": 1048576, "limit": 2097152},
                                                "pids_stats": {"current": 3}}))["Memory reported"], "1.0 MiB")
        auth = (b"s" * 32, b"d" * 32, b"k" * 32)
        with mock.patch.object(m.time, "monotonic", return_value=10), \
                mock.patch.object(m, "authenticate", return_value=True) as verify:
            self.assertEqual(m.auth_status("Basic fixture", auth), 200)
            self.assertEqual(m.auth_status("Basic fixture", auth), 200)
            verify.assert_called_once()
            verify.return_value = False
            for index in range(8):
                self.assertEqual(m.auth_status("Basic wrong", auth), 401)
            self.assertEqual(m.auth_status("Basic wrong", auth), 429)
            self.assertEqual(m.auth_status("Basic fixture", auth), 200)

    def route_fixture(self):
        import types
        source = (TARGET / "usr/local/bin/desktop/home-arpa-route").read_text()
        module = types.ModuleType("home_arpa_route_fixture")
        exec(compile(source, "home-arpa-route-fixture", "exec"), module.__dict__)
        return module

    def test_search_ca_registration_probes_before_publication(self):
        from unittest import mock
        m = self.route_fixture()
        pin = "a" * 64
        source = Path("/fixture/public-ca.crt")
        with mock.patch.object(m, "read_search_ca", side_effect=[b"ca", FileNotFoundError]), \
                mock.patch.object(m, "search_ca_context", return_value="verified-context"), \
                mock.patch.object(m, "probe_search_tls", side_effect=ValueError("not healthy")) as probe, \
                mock.patch.object(m, "publish_file") as publish:
            with self.assertRaisesRegex(ValueError, "not healthy"):
                m.register_search_ca(source, pin)
            probe.assert_called_once_with("verified-context")
            publish.assert_not_called()
        with mock.patch.object(m, "read_search_ca", side_effect=[b"ca", FileNotFoundError]), \
                mock.patch.object(m, "search_ca_context", return_value="verified-context"), \
                mock.patch.object(m, "probe_search_tls") as probe, \
                mock.patch.object(m, "publish_file") as publish:
            self.assertEqual(m.register_search_ca(source, pin), "searxng-tls:" + pin)
            probe.assert_called_once_with("verified-context")
            publish.assert_called_once_with(m.CONFIG.parent / ("search-ca-" + pin + ".crt"), b"ca", 0o644)
        with mock.patch.object(m, "read_search_ca", return_value=b"ca"), \
                mock.patch.object(m, "search_ca_context", side_effect=ValueError("fingerprint mismatch")), \
                mock.patch.object(m, "probe_search_tls") as probe, \
                mock.patch.object(m, "publish_file") as publish:
            with self.assertRaisesRegex(ValueError, "fingerprint mismatch"):
                m.register_search_ca(source, pin)
            probe.assert_not_called()
            publish.assert_not_called()

    def test_required_search_acceptance_rejects_unenrolled_routes(self):
        import hashlib
        import hmac
        import ssl
        from unittest import mock
        source = (TARGET / "usr/local/bin/desktop/home-arpa-accept").read_text()
        nodes = [node for node in ast.parse(source).body
                 if isinstance(node, ast.FunctionDef) and node.name == "search_backend_context"]
        read = mock.Mock(return_value=b"not a certificate")
        ns = {"re": re, "hashlib": hashlib, "hmac": hmac, "ssl": ssl, "read_config": read}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "pure-search-acceptance", "exec"), ns)
        for route in (None, 8888, "searxng-tls:../ca"):
            with self.assertRaises(ValueError):
                ns["search_backend_context"](route)
        read.assert_not_called()
        pin = "a" * 64
        with self.assertRaises(ValueError):
            ns["search_backend_context"]("searxng-tls:" + pin)
        read.assert_called_once_with("search-ca-" + pin + ".crt", 16384)
        self.assertIn('if args.require_search and not search_active:', source)
        self.assertIn('verify_search_backend(search)', source)

    def test_management_reconcile_avoids_rewrite_and_restores_previous_selection(self):
        from unittest import mock
        m = self.route_fixture()
        previous = b"fixture"
        with mock.patch.object(m, "run") as run, mock.patch.object(m, "publish") as publish:
            m.transaction(previous, previous)
            run.assert_not_called()
            m.transaction(previous, previous, reconcile=True)
            publish.assert_not_called()
            self.assertEqual(run.call_args.args[0], [m.SYSTEMCTL, "reload", m.SERVICE])
            run.reset_mock()
            with mock.patch.object(m, "management_state", return_value=("inactive", "disabled")):
                m.restore_management(("inactive", "disabled"))
            self.assertEqual([call.args[0] for call in run.call_args_list], [
                [m.SYSTEMCTL, "stop", m.MANAGEMENT], [m.SYSTEMCTL, "disable", m.MANAGEMENT]])
            run.reset_mock()
            with mock.patch.object(m, "management_state", return_value=("active", "disabled")):
                m.restore_management(("active", "disabled"))
            run.assert_called_once_with([m.SYSTEMCTL, "disable", m.MANAGEMENT])

    def test_management_interrupted_registry_reload_restores_previous_bytes(self):
        from unittest import mock
        m = self.route_fixture()
        with mock.patch.object(m, "run", side_effect=[b"", KeyboardInterrupt(), b""]) as run, \
                mock.patch.object(m, "publish") as publish:
            with self.assertRaisesRegex(ValueError, "previous registry restored"):
                m.transaction(b"previous", b"candidate")
            self.assertEqual(publish.call_args_list, [mock.call(b"candidate"), mock.call(b"previous")])
            self.assertEqual(run.call_args.args[0], [m.SYSTEMCTL, "reload", m.SERVICE])

    def test_management_activation_failure_restores_only_unregistered_backend(self):
        from unittest import mock
        m = self.route_fixture()
        for prior in (None, "managed-ui"):
            value = {"routes": {"search.home.arpa": None, "podman.home.arpa": prior}}
            with self.subTest(prior=prior), \
                    mock.patch.object(m, "run"), mock.patch.object(m, "auth_exists", return_value=True), \
                    mock.patch.object(m, "management_state", return_value=("inactive", "disabled")), \
                    mock.patch.object(m, "wait_management_ready", side_effect=ValueError("fixture failure")), \
                    mock.patch.object(m, "restore_management") as restore, \
                    mock.patch.object(m, "transaction") as transaction:
                with self.assertRaises(ValueError):
                    m.configure_management("enable-podman", b"previous", value)
                transaction.assert_not_called()
                if prior is None:
                    restore.assert_called_once_with(("inactive", "disabled"))
                else:
                    restore.assert_not_called()

    def test_authenticated_acceptance_checks_actual_portal_html_and_csp(self):
        import types
        m = self.management_fixture()
        source = (TARGET / "usr/local/bin/desktop/home-arpa-accept").read_text()
        probe = types.ModuleType("home_arpa_accept_fixture")
        exec(compile(source, "home-arpa-accept-fixture", "exec"), probe.__dict__)
        headers = {key.lower(): value for key, value in m.HEADERS}
        body = m.layout("Containers", "<h1>Containers</h1>")
        probe.validate_management_html(headers, body, "Containers")
        with self.assertRaises(ValueError):
            probe.validate_management_html(headers, body.replace(b"<style>", b"<style> "), "Containers")
        with self.assertRaises(ValueError):
            probe.validate_management_html(headers, body.replace(b"</body>", b"<script>bad</script></body>"), "Containers")
        with self.assertRaises(ValueError):
            probe.validate_management_html(headers, body, "Images")

    def test_lifecycle_acceptance_extracts_only_exact_fixture_confirmation(self):
        import types
        m = self.management_fixture()
        source = (TARGET / "usr/local/bin/desktop/home-arpa-accept").read_text()
        probe = types.ModuleType("home_arpa_lifecycle_fixture")
        exec(compile(source, "home-arpa-lifecycle-fixture", "exec"), probe.__dict__)
        row = {"id": "a" * 64, "state": "running", "name": probe.FIXTURE_NAME, "image": "fixture"}
        raw = m.confirmation(row, "restart", b"x" * 32, 1234)
        fields = probe.confirmation_body(raw, row["id"], "restart", ("running",))
        self.assertEqual(set(fields), {"id", "action", "state", "nonce", "csrf"})
        with self.assertRaises(ValueError):
            probe.confirmation_body(raw, "b" * 64, "restart", ("running",))
        with self.assertRaises(ValueError):
            probe.confirmation_body(raw, row["id"], "stop", ("running",))
        with self.assertRaises(ValueError):
            probe.confirmation_body(raw, row["id"], "restart", ("paused",))
        with self.assertRaises(ValueError):
            probe.confirmation_body(raw.replace(b'name="csrf"', b'name="nonce"'), row["id"], "restart", ("running",))

    def test_lifecycle_acceptance_refuses_nonfixture_before_any_http(self):
        import types
        from unittest import mock
        source = (TARGET / "usr/local/bin/desktop/home-arpa-accept").read_text()
        probe = types.ModuleType("home_arpa_lifecycle_fixture")
        exec(compile(source, "home-arpa-lifecycle-fixture", "exec"), probe.__dict__)
        cid = "a" * 64
        row = {"Id": cid, "Name": probe.FIXTURE_NAME, "Config": {
            "User": "65532:65532", "Env": ["HOME_ARPA_ACCEPT_FIXTURE=disposable-v1"],
            "Labels": {probe.FIXTURE_LABEL: "disposable-v1"}},
            "HostConfig": {"Privileged": False, "ReadonlyRootfs": True, "NetworkMode": "bridge",
                           "PortBindings": {"8080/tcp": [{"HostIp": "127.0.0.1", "HostPort": "18099"}]}},
            "Mounts": [], "State": {"Status": "running", "StartedAt": "fixture-start"}}
        with mock.patch.object(probe.os, "getuid", return_value=1000), \
                mock.patch.object(probe.os, "geteuid", return_value=1000), \
                mock.patch.object(probe.pwd, "getpwuid", return_value=types.SimpleNamespace(pw_dir="/fixture")), \
                mock.patch.object(probe, "native_command", return_value=json.dumps([row])) as command, \
                mock.patch.object(probe, "management_request") as http, \
                mock.patch.object(probe, "websocket_echo") as echo:
            self.assertEqual(probe.fixture_state(cid), ("running", "fixture-start"))
            self.assertEqual(command.call_args.args[0], [probe.MANAGED_CLIENT, "container", "inspect", cid])
            row["Config"]["Labels"] = {}
            command.return_value = json.dumps([row])
            with self.assertRaisesRegex(ValueError, "non-fixture"):
                probe.accept_lifecycle(None, "fixture", cid)
            http.assert_not_called()
            echo.assert_not_called()

    def test_disposable_echo_fixture_frame_contract(self):
        import io
        import types
        source = (Path(__file__).resolve().parents[3] / "tools/home_arpa_echo_fixture.py").read_text()
        fixture = types.ModuleType("home_arpa_echo_fixture")
        exec(compile(source, "home-arpa-echo-fixture", "exec"), fixture.__dict__)
        handler = fixture.Handler.__new__(fixture.Handler)
        payload = b"home-arpa-accept-" + b"0" * 16
        mask = b"test"
        encoded = bytes(value ^ mask[i % 4] for i, value in enumerate(payload))
        handler.rfile = io.BytesIO(bytes((0x81, 0x80 | len(payload))) + mask + encoded)
        self.assertEqual(handler.frame(1), payload)
        handler.wfile = io.BytesIO()
        handler.send_frame(1, payload)
        self.assertEqual(handler.wfile.getvalue(), bytes((0x81, len(payload))) + payload)
        for malformed in (b"\x81\x01x", b"\x01\x80test", b"\x81\xfe", b"\x81\x81"):
            handler.rfile = io.BytesIO(malformed)
            with self.assertRaises(ValueError):
                handler.frame(1)
        self.assertIn(b"wss://echo.home.arpa/", fixture.SCRIPT)
        self.assertIn(b"event.wasClean", fixture.SCRIPT)
        self.assertIn(b"i < 3", fixture.SCRIPT)

    def test_lifecycle_acceptance_executes_all_five_and_rejects_replay(self):
        import types
        from urllib.parse import parse_qs
        from unittest import mock
        m = self.management_fixture()
        source = (TARGET / "usr/local/bin/desktop/home-arpa-accept").read_text()
        probe = types.ModuleType("home_arpa_lifecycle_fixture")
        exec(compile(source, "home-arpa-lifecycle-fixture", "exec"), probe.__dict__)
        cid, key, now = "a" * 64, b"x" * 32, 1234
        state = ["running", "start-1"]
        consumed, operations = set(), []
        headers = {name.lower(): value for name, value in m.HEADERS}

        def request(ctx, authorization, path, *, method="GET", body=None, origin=None, timeout=15):
            if method == "GET":
                action = path.rsplit("/", 1)[1]
                row = {"id": cid, "state": state[0], "name": probe.FIXTURE_NAME, "image": "fixture"}
                return 200, headers, m.confirmation(row, action, key, now)
            if origin != "https://podman.home.arpa":
                return 403, {}, b""
            try:
                identifier, action, expected, nonce = m.parse_action(body, key, now)
            except ValueError:
                return 400, {}, b""
            if identifier != cid or expected != state[0] or nonce in consumed:
                return 409, {}, b""
            consumed.add(nonce)
            operations.append(action)
            state[0] = {"pause": "paused", "unpause": "running", "stop": "exited",
                        "start": "running", "restart": "running"}[action]
            if action in ("start", "restart"):
                state[1] = "start-" + str(len(operations))
            return 303, {"location": "/containers"}, b""

        with mock.patch.object(probe, "fixture_state", side_effect=lambda identifier: tuple(state)), \
                mock.patch.object(probe, "management_request", side_effect=request), \
                mock.patch.object(probe, "websocket_echo") as echo:
            probe.accept_lifecycle(None, "fixture", cid)
        self.assertEqual(operations, ["pause", "unpause", "stop", "start", "restart"])
        self.assertEqual(len(consumed), 5)
        self.assertEqual(echo.call_count, 2)
        self.assertEqual(state[0], "running")

    def test_browser_acceptance_checks_exact_veth_peer_and_authorized_set(self):
        import types
        source = (TARGET / "usr/local/bin/desktop/home-arpa-accept").read_text()
        probe = types.ModuleType("home_arpa_browser_fixture")
        exec(compile(source, "home-arpa-browser-fixture", "exec"), probe.__dict__)
        guest = [{"ifname": "lo"}, {"ifname": "eth0", "ifindex": 2, "link_index": 23,
                                  "linkinfo": {"info_kind": "veth"}}]
        host = [{"ifname": "veth23", "ifindex": 23, "link_index": 2, "linkinfo": {"info_kind": "veth"}}]
        self.assertEqual(probe.veth_peer(guest, host), "veth23")
        with self.assertRaises(ValueError):
            probe.veth_peer(guest, [host[0] | {"link_index": 3}])
        with self.assertRaises(ValueError):
            probe.veth_peer(guest + [{"ifname": "eth1"}], host)
        row = {"family": "inet", "table": "app_veth", "name": "self_hosted_https",
               "type": "ifname", "elem": ["veth23", {"elem": {"val": "veth24"}}]}
        self.assertEqual(probe.nft_ifnames({"nftables": [{"set": row}]}, "self_hosted_https"), {"veth23", "veth24"})
        with self.assertRaises(ValueError):
            probe.nft_ifnames({"nftables": [{"set": row | {"table": "other"}}]}, "self_hosted_https")
        with self.assertRaises(ValueError):
            probe.nft_ifnames({"nftables": [{"set": row | {"elem": ["invalid interface"]}}]}, "self_hosted_https")
        self.assertEqual(probe.browser_process("chromium:42"), ("chromium", "42"))

    def test_native_acceptance_requires_enforcing_current_service(self):
        import types
        from unittest import mock
        source = (TARGET / "usr/local/bin/desktop/home-arpa-accept").read_text()
        probe = types.ModuleType("home_arpa_native_fixture")
        exec(compile(source, "home-arpa-native-fixture", "exec"), probe.__dict__)
        state = {"ActiveState": "active", "SubState": "running", "Result": "success",
                 "MainPID": "123", "InvocationID": "a" * 32,
                 "ExecStartPre": "{ argv[]=python " + probe.PROXY_HELPER +
                 " prepare ; ignore_errors=no ; code=exited ; status=0 }"}
        with mock.patch.object(probe, "service_properties", return_value=state), \
                mock.patch.object(probe.Path, "read_text", return_value="caddy-home-arpa (enforce)"):
            probe.enforced_service("caddy-home-arpa.service", "caddy-home-arpa", caddy=True)
        for label in ("unconfined", "caddy-home-arpa (complain)"):
            with mock.patch.object(probe, "service_properties", return_value=state), \
                    mock.patch.object(probe.Path, "read_text", return_value=label):
                with self.assertRaisesRegex(ValueError, "non-enforcing"):
                    probe.enforced_service("caddy-home-arpa.service", "caddy-home-arpa", caddy=True)
        with mock.patch.object(probe, "service_properties", side_effect=[state, state | {"MainPID": "124"}]), \
                mock.patch.object(probe.Path, "read_text", return_value="caddy-home-arpa (enforce)"):
            with self.assertRaisesRegex(ValueError, "changed"):
                probe.enforced_service("caddy-home-arpa.service", "caddy-home-arpa", caddy=True)
        with mock.patch.object(probe, "service_properties", return_value=state | {"ExecStartPre": "status=1"}):
            with self.assertRaisesRegex(ValueError, "preparation"):
                probe.enforced_service("caddy-home-arpa.service", "caddy-home-arpa", caddy=True)

    def test_native_acceptance_does_not_load_policy_and_requires_new_boot(self):
        import types
        from unittest import mock
        source = (TARGET / "usr/local/bin/desktop/home-arpa-accept").read_text()
        probe = types.ModuleType("home_arpa_native_fixture")
        exec(compile(source, "home-arpa-native-fixture", "exec"), probe.__dict__)
        boot = "a" * 8 + "-aaaa-aaaa-aaaa-" + "a" * 12
        with mock.patch.object(probe.os, "geteuid", return_value=0), \
                mock.patch.object(probe.Path, "read_text", return_value=boot), \
                mock.patch.object(probe, "native_command") as command, \
                mock.patch.object(probe, "enforced_service") as enforced, \
                mock.patch.object(probe, "service_properties", return_value={"ActiveState": "active"}):
            with self.assertRaisesRegex(ValueError, "different"):
                probe.accept_native(management=True, search=True, previous_boot_id=boot)
            command.assert_not_called()
            probe.accept_native(management=True, search=True, previous_boot_id=boot.replace("a", "b"))
            self.assertEqual(len(command.call_args_list), 2)
            for call in command.call_args_list:
                self.assertEqual(call.args[0][1:6], ["-Q", "-K", "-T", "-j", "1"])
                self.assertEqual(call.kwargs["timeout"], 30)
            self.assertEqual(len(enforced.call_args_list), 2)

    def test_reload_rollback_and_management_readiness(self):
        helper = HELPER.read_text()
        self.assertNotIn("if reload and bounded_file(active", helper)
        route = (TARGET / "usr/local/bin/desktop/home-arpa-route").read_text()
        self.assertIn("wait_management_ready()", route)
        self.assertIn("reply.status == 401", route)
        self.assertIn("or not management_inactive()", route)
        self.assertIn("Registry rollback failed; live gateway state uncertain", route)

    def test_wss_probe_checks_standard_handshake_and_masking(self):
        import base64
        import hashlib
        import hmac
        import secrets
        source = (TARGET / "usr/local/bin/desktop/home-arpa-accept").read_text()
        nodes = [node for node in ast.parse(source).body
                 if isinstance(node, ast.FunctionDef)
                 and node.name in {"accept_key", "validate_upgrade", "client_frame"}]
        ns = {"base64": base64, "hashlib": hashlib, "hmac": hmac, "re": re, "secrets": secrets,
              "WS_GUID": "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"}
        exec(compile(ast.Module(body=nodes, type_ignores=[]), "pure-websocket-fixture", "exec"), ns)
        key = "dGhlIHNhbXBsZSBub25jZQ=="
        expected = "s3pPLMBiTxaQ9kYGzzhZRbK+xOo="
        self.assertEqual(ns["accept_key"](key), expected)
        raw = ("HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n"
               "Sec-WebSocket-Accept: " + expected).encode("ascii")
        ns["validate_upgrade"](raw, key)
        with self.assertRaises(ValueError):
            ns["validate_upgrade"](raw.replace(expected.encode(), b"wrong"), key)
        frame = ns["client_frame"](1, b"echo")
        self.assertEqual(frame[:2], b"\x81\x84")
        self.assertEqual(bytes(value ^ frame[2 + i % 4] for i, value in enumerate(frame[6:])), b"echo")
        self.assertIn("ssl.PROTOCOL_TLS_CLIENT", source)
        self.assertNotIn("ssl.CERT_NONE", source)
        self.assertNotIn("check_hostname = False", source)

    def test_firstboot_gateway_contract_does_not_require_optional_backends_or_enrollment(self):
        validation = (TARGET.parents[1] / "scripts/firstboot/04-validation.sh.tmpl").read_text()
        block = validation.split("check_command desktop-home-arpa-installation", 1)[1]
        block = block.split("INFO home-arpa:", 1)[0]
        self.assertIn("caddy.service caddy-api.service", block)
        self.assertIn("multi-user.target.wants/caddy-home-arpa.service", block)
        self.assertIn("home-arpa-accept", block)
        self.assertNotIn("ca.crt", block)
        self.assertNotIn("podman-auth.json", block)
        self.assertNotIn("systemctl start", block)

    def test_gateway_services_bound_restarts_and_require_engine_readiness(self):
        management = (UNIT.parent / "podman-home-arpa.service").read_text()
        for source in (UNIT.read_text(), management):
            self.assertIn("StartLimitIntervalSec=5min", source)
            self.assertIn("StartLimitBurst=5", source)
        self.assertIn("Requires=apparmor.service podman-devops.socket podman-devops-bootstrap.service", management)

    def test_unit_is_separate_from_rootless_engine(self):
        unit = UNIT.read_text()
        self.assertIn("User=caddy\nGroup=caddy", unit)
        self.assertIn("StateDirectoryMode=0700", unit)
        self.assertIn("RuntimeDirectoryMode=0700", unit)
        self.assertIn("NoNewPrivileges=yes", unit)
        self.assertIn("CapabilityBoundingSet=CAP_NET_BIND_SERVICE", unit)
        self.assertIn("InaccessiblePaths=-__INSTALLER_PATH_DIR_RUN__/podman-devops", unit)
        self.assertIn("ProtectSystem=strict", unit)
        self.assertIn("ProtectHome=yes", unit)
        self.assertIn("ExecReload=", unit)
        self.assertIn("AppArmorProfile=caddy-home-arpa", unit)
        self.assertIn("IPAddressDeny=any", unit)
        self.assertIn("IPAddressAllow=localhost __INSTALLER_APP_VETH_IPV4_CIDR__", unit)

    def test_rendered_caddyfile_uses_canonical_tab_indentation(self):
        pin = "a" * 64
        for rendered in (
            self.namespace["render"](ROUTES.read_bytes()).decode(),
            self.render({"search.home.arpa": "searxng-tls:" + pin, "podman.home.arpa": "managed-ui", "notes.home.arpa": 18001}),
        ):
            self.assertIn("\tadmin ", rendered)
            for line in rendered.splitlines():
                self.assertFalse(line.startswith(" "), f"unexpected space indent in Caddyfile line: {line!r}")


if __name__ == "__main__":
    unittest.main()
