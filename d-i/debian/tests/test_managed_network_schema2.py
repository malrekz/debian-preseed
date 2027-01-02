"""Complete managed-network schema-2 data-only fixture (disposable guest)."""
from pathlib import Path
import sys
sys.path.insert(0, str(Path(__file__).resolve().parents[3] / "tools"))
from isolation import require_test_isolation
require_test_isolation()

import importlib.util
import json
import runpy
import shutil
import subprocess
import tempfile
import unittest
from fixture_render import rendered_path_text

SEED = Path(__file__).resolve().parents[1]
NATIVE = SEED / "scripts/native"
FIXTURES = SEED / "tests/fixtures"
INITIAL = SEED / "hooks/target/etc/labwc/managed-network"
def initial_source(leaf):
    return INITIAL / leaf


def initial_products():
    helper = runpy.run_path(str(SEED / "scripts/late/stubby-config.py"), run_name="network_fixture")
    render = helper["render_initial_network"]
    render.__globals__["PUBLIC_CA"] = "/fixture/ca.pem"
    values = json.loads((FIXTURES / "managed-network-initial-values.json").read_text(encoding="utf-8"))
    mapping = "".join(key + "=" + value + "\n" for key, value in values.items()).encode("ascii")
    sources = {leaf: initial_source(leaf).read_text(encoding="utf-8") for leaf in helper["NETWORK_SOURCES"]}
    return {leaf: data.decode("utf-8") for leaf, data in render(sources, mapping).items()}


class ManagedNetworkSchema2Tests(unittest.TestCase):
    def test_broker_link_exclusion_tracks_creation_alias(self):
        leaf = "etc/udev/rules.d/79-app-veth.rules"
        rules = (SEED / "hooks/target" / leaf).read_text().splitlines()
        rule, = [line for line in rules if line and not line.startswith("#")]
        self.assertIn('SUBSYSTEM=="net"', rule)
        self.assertIn('ATTR{ifalias}=="app-veth:' + '[0-9a-f]' * 32 + '"', rule)
        self.assertIn('ENV{NM_UNMANAGED}:="1"', rule)
        self.assertIn('ENV{ID_NET_MANAGED_BY}:="org.labwc.ManagedNetwork"', rule)
        installer = (SEED / "scripts/late/security.sh").read_text()
        desktop = installer.split("configure_target_app_veth() {", 1)[1].split("\n}", 1)[0]
        self.assertIn(leaf, desktop)
        self.assertLess(desktop.index(leaf), desktop.index("stage_target_systemd_unit_enabled"))

    def test_desktop_resolver_is_required_for_every_role(self):
        for suite in ("forky", "trixie"):
            for role in ("base", "medium", "full"):
                with self.subTest(suite=suite, role=role):
                    role_file = SEED.parent / suite / "classes/class-select/role/desktop" / (role + ".cfg")
                    packages = [
                        package
                        for line in role_file.read_text().splitlines()
                        if line.startswith("d-i pkgsel/include string ")
                        for package in line.split()[3:]
                    ]
                    self.assertIn("systemd-resolved", packages)
        for family in ("btrfs", "f2fs"):
            late = (SEED / "scripts/late" / (family + "-family.sh")).read_text()
            self.assertIn("\nprepare_target_desktop_resolver_and_mullvad\n", late)
        security = (SEED / "scripts/late/security.sh").read_text()
        desktop = security.split("configure_target_app_veth() {", 1)[1].split("\n}", 1)[0]
        self.assertLess(desktop.index("stage_target_systemd_unit_enabled systemd-resolved.service system"),
                        desktop.index("stage_target_systemd_unit_enabled app-veth.service system"))
        resolver = (SEED / "scripts/late/mullvad.sh").read_text()
        dispatch = resolver.split("prepare_target_desktop_resolver_and_mullvad() (", 1)[1]
        self.assertIn("installer_desktop_class_selected || exit 0", dispatch)
        base = dispatch.split('if [ "$mullvad_selected" = false ]; then', 1)[1].split("\n  fi", 1)[0]
        self.assertIn("mullvad_installed_package_status systemd-resolved", base)
        self.assertIn("mullvad_capture_target_resolver", base)
        self.assertIn("mullvad_seed_target_resolved_stub desktop-base-resolver", base)
        self.assertIn("exit 0", base)

    def test_initial_template_graph_matches_verified_fixture(self):
        actual = initial_products()
        self.assertEqual(len(actual), 8)
        self.assertEqual(actual, json.loads((FIXTURES / "managed-network-schema2.json").read_text(encoding="utf-8")))

    def test_complete_candidate_compilation_and_effective_selection(self):
        if not shutil.which("nim") or not shutil.which("gcc"):
            self.skipTest("native compiler required in the isolated guest")
        spec = importlib.util.spec_from_file_location(
            "managed_network_native_fixture", NATIVE / "build-waybar-run.py")
        compiler = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(compiler)
        modules = {
            "core/serialization.nim": "native_serialization.nim",
            "labwc-appearance/sha256_identity.nim": "sha256_identity.nim",
        }
        for module in (
            "managed_network_catalog.nim",
            "managed_network_eval.c", "managed_network_transport.nim",
            "managed_network_firewall.nim", "managed_network_proxy.nim",
            "managed_network_veth_tuning.nim", "managed_network_dns.nim",
            "managed_network_generation.nim",
        ):
            modules["networking/" + module] = module
        with tempfile.TemporaryDirectory(prefix="managed-network-schema2-") as name:
            work = Path(name)
            for original, staged in modules.items():
                (work / staged).write_text(
                    rendered_path_text((NATIVE / original).read_text(encoding="utf-8")),
                    encoding="utf-8",
                )
            # Exercise the production release verifier's complete pure self-test.
            (work / "source.nim").write_text(
                rendered_path_text((NATIVE / "networking/managed_network_validate.nim").read_text(
                    encoding="utf-8")), encoding="utf-8")
            binary = compiler.build(work, "managed-network-validate")
            compiler.executable_admission_smoke(binary, work, "managed-network-validate")
            compiler.appearance_smoke(binary, work, "managed-network-validate")
        with tempfile.TemporaryDirectory(prefix="managed-network-effective-") as name:
            work = Path(name)
            for original, staged in modules.items():
                (work / staged).write_text(
                    rendered_path_text((NATIVE / original).read_text(encoding="utf-8")),
                    encoding="utf-8",
                )
            (work / "source.nim").write_bytes(
                (FIXTURES / "managed-network-schema2.nim").read_bytes())
            (work / "candidate.json").write_text(json.dumps(initial_products()), encoding="utf-8")
            binary = compiler.build(work, "managed-network-validate")
            subprocess.run([str(binary), str(work / "candidate.json")],
                           cwd=work, env=compiler.environment(work),
                           check=True, capture_output=True, timeout=15)

    def test_managed_network_hardening_raii_watchdog_and_evaluator_invariants(self):
        unit = (SEED / "hooks/target/etc/systemd/desktop/system/app-veth.service").read_text(encoding="utf-8")
        self.assertIn("WatchdogSec=120s", unit.splitlines())
        self.assertIn("OOMPolicy=continue", unit.splitlines())

        evaluator = (NATIVE / "networking/managed_network_eval.c").read_text(encoding="utf-8")
        self.assertIn("KEY_ARENA_LIMIT", evaluator)
        self.assertNotIn("lua_getfield(", evaluator)
        self.assertIn("lua_rawget(", evaluator)
        self.assertIn("lua_atpanic(", evaluator)
        alloc = evaluator.split("static void *bounded_allocator(", 1)[1].split("\n}\n", 1)[0]
        self.assertLess(alloc.index("if (!new_size)"), alloc.index("if (budget->aborted) return NULL;"))
        self.assertLess(alloc.index("if (block && new_size <= capacity) return old;"),
                        alloc.index("if (budget->aborted) return NULL;"))
        eval_fn = evaluator.split("static int evaluate_json_internal(", 1)[1].split("\n}\n", 1)[0]
        self.assertLess(eval_fn.index("e.source_keys ="), eval_fn.index("lua_cpcall("))
        self.assertLess(eval_fn.index("lua_close(state);"), eval_fn.index("free(e.source_keys);"))

        resolved = (NATIVE / "networking/managed_network_resolved.nim").read_text(encoding="utf-8")
        resolved_destroy = resolved.split("proc `=destroy`*(o: ResolvedOwnerObj)", 1)[1].split("\nproc ", 1)[0]
        self.assertNotIn("o.host.fd", resolved_destroy)
        proxy_owner = (NATIVE / "networking/managed_network_proxy_owner.nim").read_text(encoding="utf-8")
        proxy_destroy = proxy_owner.split("proc `=destroy`*(p: PrivateProxyOwnerObj)", 1)[1].split("\nproc ", 1)[0]
        self.assertNotIn("p.parent.fd", proxy_destroy)
        self.assertNotIn("p.network.fd", proxy_destroy)
        bpf = (NATIVE / "networking/managed_network_bpf.nim").read_text(encoding="utf-8")
        self.assertIn("not o.prepared and not o.quarantined and not o.ownerInserted", bpf)
        self.assertIn("p.handle != nil and p.owners.len == 0", bpf)


if __name__ == "__main__":
    unittest.main()
