"""Data-only checks for the versioned placeholder registry.

The repository test guard keeps this module out of development-host execution;
the checks themselves only parse source bytes and registry JSON.
"""
from __future__ import annotations

from pathlib import Path
import json
import sys
import unittest
from unittest import mock

ROOT = Path(__file__).resolve().parents[3]
sys.path.insert(0, str(ROOT / "tools"))
from isolation import require_test_isolation

require_test_isolation()

import validate_placeholder_registry as registry_tool
from validate_placeholder_registry import exact_tokens, build_registry, validate


class PlaceholderRegistryContractTests(unittest.TestCase):
    def test_adjacent_tokens_are_two_exact_tokens(self):
        self.assertEqual(
            exact_tokens("__INSTALLER_PATH_A____INSTALLER_PATH_B__"),
            ["__INSTALLER_PATH_A__", "__INSTALLER_PATH_B__"],
        )

    def test_offline_mirror_protocol_is_not_an_installer_placeholder(self):
        marker = "installer-offline-mirror-pending://unresolved"
        old = "__" + "installer_offline_mirror_pending" + "__"
        adapter = (registry_tool.SEED / "scripts/preseed/base-apt-adapter.sh").read_text(encoding="utf-8")
        helper = (registry_tool.SEED / "scripts/preseed/debootstrap-cache.sh").read_text(encoding="utf-8")
        self.assertEqual(exact_tokens(marker), [])
        self.assertIn("installer_local_mirror=" + marker, adapter)
        self.assertIn(marker + '|"$local_mirror")', helper)
        for source in (adapter, helper):
            self.assertNotIn(old, exact_tokens(source))
        self.assertNotIn(old, {entry["token"] for entry in build_registry()["entries"]})

    def test_amd64_seccomp_macros_have_exact_source_ownership(self):
        members = {
            "scripts/native/labwc-appearance/extension_sandbox.c",
            "scripts/native/application/preferences_eval.c",
            "scripts/native/networking/managed_network_service_owner.nim",
            "scripts/native/tomat_config_eval.c",
        }
        names = {"ILP32", "x86_64"}
        for member in members:
            with self.subTest(member=member):
                source = (registry_tool.SEED / member).read_text(encoding="utf-8")
                literals = {token for token in exact_tokens(source) if not token.startswith("__INSTALLER_")}
                self.assertEqual(literals, {"__" + name + "__" for name in names})
                self.assertIn("AUDIT_ARCH_X86_64", source)
                self.assertNotIn("AUDIT_ARCH_AARCH64", source)
                self.assertIn("#error", source)
        registry = build_registry()
        entries = {entry["name"]: entry for entry in registry["entries"]}
        self.assertFalse({"AARCH64EB", "aarch64"} & entries.keys())
        for name in names:
            with self.subTest(name=name):
                entry = entries[name]
                self.assertEqual(entry["namespace"], "APPLICATION_GRAMMAR")
                self.assertEqual(entry["consumer"]["source_members"], sorted(members))
                self.assertEqual(entry["literal_members"], [])
                self.assertFalse(entry["must_be_absent_from_final_target"])
                self.assertEqual(registry_tool.APPLICATION_SCOPED_MEMBERS[name], members)

    def test_amd64_macro_scope_and_unknown_markers_fail_closed(self):
        sandbox = registry_tool.SEED / "scripts/native/labwc-appearance/extension_sandbox.c"
        preferences = registry_tool.SEED / "scripts/native/application/preferences_eval.c"
        foreign = registry_tool.SEED / "scripts/native/foreign.c"
        for name in ("ILP32", "x86_64"):
            token = "__" + name + "__"
            with self.subTest(token=token), \
                    mock.patch.object(registry_tool, "production_files", return_value=[sandbox, preferences, foreign]), \
                    mock.patch.object(registry_tool, "read_text", return_value=token):
                with self.assertRaisesRegex(ValueError, "application grammar outside declared source"):
                    build_registry()
        for name in ("AARCH64EB", "aarch64"):
            token = "__" + name + "__"
            with self.subTest(token=token), \
                    mock.patch.object(registry_tool, "production_files", return_value=[sandbox, preferences]), \
                    mock.patch.object(registry_tool, "read_text", return_value=token):
                with self.assertRaisesRegex(ValueError, "unsupported compiler architecture macro"):
                    build_registry()
        for token in ("__UNDECLARED_COMPILER_ABI__", "__INSTALLER_UNDECLARED_ABI__"):
            with self.subTest(token=token), \
                    mock.patch.object(registry_tool, "production_files", return_value=[sandbox]), \
                    mock.patch.object(registry_tool, "read_text", return_value=token):
                with self.assertRaisesRegex(ValueError, "new scalar requires an explicit producer/consumer declaration"):
                    build_registry()

    def test_validation_rejects_widened_amd64_macro_registry(self):
        registry = build_registry()
        entry = next(entry for entry in registry["entries"] if entry["name"] == "x86_64")
        entry["consumer"]["source_members"].append("scripts/native/foreign.c")
        with self.assertRaisesRegex(ValueError, "application grammar outside declared source"):
            validate(registry, tsv_text=registry_tool.render_tsv(registry))

    def test_managed_network_bpf_endian_macros_are_source_scoped_grammar(self):
        member = "scripts/native/networking/managed_network_bpf_abi.h"
        header = (registry_tool.SEED / member).read_text(encoding="utf-8")
        self.assertIn("#if __BYTE_ORDER__ != __ORDER_LITTLE_ENDIAN__", header)
        self.assertIn('#error "managed network socket receipt requires little endian"', header)
        entries = {entry["name"]: entry for entry in build_registry()["entries"]}
        for name in ("BYTE_ORDER", "ORDER_LITTLE_ENDIAN"):
            with self.subTest(name=name):
                token = "__" + name + "__"
                self.assertIn(token, exact_tokens(header))
                entry = entries[name]
                self.assertEqual(entry["namespace"], "APPLICATION_GRAMMAR")
                self.assertEqual(entry["consumer"]["source_members"], [member])
                self.assertEqual(entry["literal_members"], [])
                self.assertFalse(entry["must_be_absent_from_final_target"])
                self.assertEqual(registry_tool.APPLICATION_SCOPED_MEMBERS[name], {member})

    def test_managed_network_bpf_endian_macro_scope_fails_closed(self):
        header = registry_tool.SEED / "scripts/native/networking/managed_network_bpf_abi.h"
        foreign = registry_tool.SEED / "scripts/native/foreign.c"
        for name in ("BYTE_ORDER", "ORDER_LITTLE_ENDIAN"):
            token = "__" + name + "__"
            with self.subTest(token=token), \
                    mock.patch.object(registry_tool, "production_files", return_value=[header, foreign]), \
                    mock.patch.object(registry_tool, "read_text", return_value=token):
                with self.assertRaisesRegex(ValueError, "application grammar outside declared source"):
                    build_registry()
        with mock.patch.object(registry_tool, "production_files", return_value=[header]), \
                mock.patch.object(registry_tool, "read_text", return_value="__ORDER_BIG_ENDIAN__"):
            with self.assertRaisesRegex(ValueError, "new scalar requires an explicit producer/consumer declaration"):
                build_registry()

    def test_validation_rejects_widened_or_scalar_bpf_endian_registry(self):
        registry = build_registry()
        for name in ("BYTE_ORDER", "ORDER_LITTLE_ENDIAN"):
            entry = next(entry for entry in registry["entries"] if entry["name"] == name)
            with self.subTest(name=name, mutation="source"):
                entry["consumer"]["source_members"].append("scripts/native/foreign.c")
                try:
                    with self.assertRaisesRegex(ValueError, "application grammar outside declared source"):
                        validate(registry, tsv_text=registry_tool.render_tsv(registry))
                finally:
                    entry["consumer"]["source_members"].pop()
            with self.subTest(name=name, mutation="namespace"):
                entry["namespace"] = "SCALAR"
                try:
                    with self.assertRaisesRegex(ValueError, "application grammar outside declared source"):
                        validate(registry, tsv_text=registry_tool.render_tsv(registry))
                finally:
                    entry["namespace"] = "APPLICATION_GRAMMAR"

    def test_refresh_declares_private_gateway_and_direct_fuzzel_consumers(self):
        registry = build_registry()
        entries = {entry["name"]: entry for entry in registry["entries"]}
        for name, member in (
            ("INSTALLER_APP_VETH_DNS_ADDRESS", "hooks/target/etc/labwc/managed-network/dns.lua.tmpl"),
            ("INSTALLER_APP_VETH_IPV4_CIDR", "hooks/target/etc/systemd/desktop/system/caddy-home-arpa.service"),
            ("INSTALLER_LOG_APPS_SOCKET", "hooks/target/usr/local/lib/desktop/python3/dist-packages/labwc_fuzzel_logging.py.tmpl"),
            ("INSTALLER_LOG_APPS_SOCKET", "scripts/native/application-log-supervisor.nim"),
            ("INSTALLER_LOG_APPS_SOCKET", "scripts/native/labwc-computer-management.nim"),
            ("INSTALLER_LOG_APPS_SOCKET", "scripts/native/labwc-fuzzel-supervisor.nim"),
            ("INSTALLER_LOG_APPS_SOCKET", "scripts/native/labwc-adb-menu.nim"),
            ("INSTALLER_LOG_CHATGPT_SOCKET", "scripts/native/application-log-supervisor.nim"),
        ):
            with self.subTest(name=name):
                entry = entries[name]
                self.assertIn(member, entry["consumer"]["source_members"])
                self.assertNotIn(member, entry["literal_members"])
                self.assertTrue(entry["must_be_absent_from_final_target"])

    def test_native_logging_consumers_are_explicit_and_fail_closed(self):
        registry = build_registry()
        entries = {entry["name"]: entry for entry in registry["entries"]}
        expected = {
            "INSTALLER_LOG_APPS_SOCKET": {
                "scripts/native/application-log-supervisor.nim",
                "scripts/native/labwc-computer-management.nim",
                "scripts/native/labwc-fuzzel-supervisor.nim",
                "scripts/native/labwc-adb-menu.nim",
            },
            "INSTALLER_LOG_CHATGPT_SOCKET": {
                "scripts/native/application-log-supervisor.nim",
            },
            "INSTALLER_LOG_CHATGPT_RUNTIME_DIR": {
                "scripts/native/application/policy.json",
            },
        }
        for name, native_members in expected.items():
            with self.subTest(name=name):
                entry = entries[name]
                self.assertEqual(
                    {member for member in entry["consumer"]["source_members"]
                     if member.startswith("scripts/native/")}, native_members)
                self.assertEqual(entry["namespace"], "SCALAR")
                self.assertEqual(entry["default_policy"], "fail-closed")
                self.assertTrue(entry["required"])
                self.assertTrue(entry["must_be_absent_from_final_target"])
                self.assertEqual(entry["literal_members"], [])

    def test_managed_network_proxy_driver_scalar_is_explicit_and_fail_closed(self):
        member = "hooks/target/etc/labwc/managed-network/proxies.lua.tmpl"
        foreign = "hooks/target/etc/labwc/managed-network/foreign.lua.tmpl"
        token = "__INSTALLER_MANAGED_NETWORK_PROXY_DRIVER__"
        self.assertEqual(registry_tool.ADDITIONAL_SCALAR_CONSUMERS[token[2:-2]], {member})
        self.assertIn(token, exact_tokens((registry_tool.SEED / member).read_text(encoding="utf-8")))
        registry = build_registry()
        entries = {entry["name"]: entry for entry in registry["entries"]}
        entry = entries["INSTALLER_MANAGED_NETWORK_PROXY_DRIVER"]
        self.assertEqual(entry["namespace"], "SCALAR")
        self.assertEqual(entry["owner"], {
            "module": "scripts/late/security.sh",
            "function": "managed_network_initial_placeholder_map",
            "phase": "late-command",
        })
        self.assertEqual(entry["producer_map"], "managed_network_initial_placeholder_map")
        self.assertEqual(entry["publication_kind"], "template-input")
        self.assertEqual(entry["consumer"]["source_members"], [member])
        self.assertEqual(entry["literal_members"], [])
        self.assertTrue(entry["must_be_absent_from_final_target"])
        with mock.patch.object(registry_tool, "production_files",
                               return_value=[registry_tool.SEED / member, registry_tool.SEED / foreign]), \
                mock.patch.object(registry_tool, "read_text", return_value=token):
            with self.assertRaisesRegex(ValueError, "scalar source family has no declared consumer: " +
                                        token + r" in hooks/target/etc/labwc/managed-network/foreign\.lua\.tmpl$"):
                build_registry()

    def test_chatgpt_runtime_directory_rejects_undeclared_native_consumer(self):
        member = "scripts/native/application/policy.json"
        foreign = "scripts/native/foreign.json"
        token = "__INSTALLER_LOG_CHATGPT_RUNTIME_DIR__"
        self.assertEqual(registry_tool.ADDITIONAL_SCALAR_CONSUMERS[token[2:-2]], {member})
        self.assertIn(token, exact_tokens((registry_tool.SEED / member).read_text(encoding="utf-8")))
        with mock.patch.object(registry_tool, "production_files",
                               return_value=[registry_tool.SEED / member, registry_tool.SEED / foreign]), \
                mock.patch.object(registry_tool, "read_text", return_value=token):
            with self.assertRaisesRegex(ValueError, "scalar source family has no declared consumer: " +
                                        token + r" in scripts/native/foreign\.json$"):
                build_registry()

    def test_refresh_preserves_runtime_field_ownership_and_appearance_literals(self):
        registry = build_registry()
        entries = {entry["name"]: entry for entry in registry["entries"]}
        ruleset = "hooks/target/etc/app-veth.nft.tmpl"
        consumer = "hooks/target/usr/local/sbin/desktop/app-veth"
        for name in ("APP_INTERFACES", "DNS_ADDRESS", "DNS_HOST_ADDRESS", "DNS_HOST_PORT"):
            with self.subTest(name=name):
                entry = entries[name]
                expected = {ruleset, consumer} if name == "APP_INTERFACES" else {ruleset}
                self.assertEqual(set(entry["literal_members"]), expected)
                self.assertEqual(entry["owner"], {"module": consumer,
                    "function": "apply_network_identity", "phase": "target-asset"})
                self.assertTrue(entry["must_be_absent_from_final_target"])
        appearance = "hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl"
        shadows = ("INTERNAL_ACTIVE", "INTERNAL_PANEL", "EXTERNAL_ACTIVE", "EXTERNAL_PANEL",
                   "SHARED_MENU", "SHARED_MENU_HOVER")
        for field in shadows:
            name = "INSTALLER_LABWC_WAYBAR_" + field + "_SHADOW"
            with self.subTest(name=name):
                self.assertIn(appearance, entries[name]["literal_members"])
                self.assertTrue(entries[name]["must_be_absent_from_final_target"])

    def test_session_relocations_preserve_scalar_authority(self):
        registry = build_registry()
        for leaf in ("labwc-greeter-session.tmpl", "labwc-session.tmpl"):
            with self.subTest(leaf=leaf):
                old = "hooks/target/usr/local/bin/desktop/" + leaf
                new = "hooks/target/usr/local/libexec/desktop/" + leaf
                entries = [entry for entry in registry["entries"]
                           if new in entry["consumer"]["source_members"]]
                self.assertTrue(any(entry["namespace"] == "SCALAR" for entry in entries))
                self.assertFalse(any(old in entry["consumer"]["source_members"] for entry in registry["entries"]))
                self.assertFalse(any(entry["owner"]["module"] == old for entry in registry["entries"]))

    def test_rejected_refresh_does_not_publish_candidate_artifacts(self):
        # A mocked source-only failure needs no host paths, files or commands.
        with mock.patch.object(sys, "argv", ["validate_placeholder_registry.py", "--refresh"]), \
                mock.patch.object(registry_tool, "build_registry", return_value={"entries": []}), \
                mock.patch.object(registry_tool, "render_tsv", return_value="candidate"), \
                mock.patch.object(registry_tool, "validate", side_effect=ValueError("rejected candidate")) as validate_candidate, \
                mock.patch.object(registry_tool, "REGISTRY") as json_target, \
                mock.patch.object(registry_tool, "REGISTRY_TSV") as tsv_target:
            self.assertEqual(registry_tool.main(), 1)
            validate_candidate.assert_called_once_with({"entries": []}, tsv_text="candidate")
            json_target.parent.mkdir.assert_not_called()
            json_target.write_text.assert_not_called()
            tsv_target.write_text.assert_not_called()

    def test_candidate_projection_matches_checked_in_tsv_encoding(self):
        registry = json.loads((ROOT / "d-i/debian/catalog/placeholder-registry.json").read_text())
        self.assertEqual(registry_tool.render_tsv(registry),
                         (ROOT / "d-i/debian/catalog/placeholder-registry.tsv").read_text())
        registry_tool.validate_tsv(registry, tsv_text=registry_tool.render_tsv(registry))

    def test_checked_in_registry_covers_current_production_source(self):
        registry = json.loads((ROOT / "d-i/debian/catalog/placeholder-registry.json").read_text())
        report = validate(registry)
        self.assertEqual(report["unknown_production_tokens"], [])
        self.assertEqual(report["canonical_missing"], [])
        self.assertEqual(report["production_tokens"], report["registry_entries"])

    def test_tsv_carries_failure_diagnostic_ownership(self):
        rows = (ROOT / "d-i/debian/catalog/placeholder-registry.tsv").read_text(
            encoding="utf-8"
        ).splitlines()
        self.assertEqual(rows[0].split("\t")[:2], ["format", "2"])
        columns = rows[1].split("\t")
        self.assertEqual(columns[0], "token")
        self.assertIn("owner_module", columns)
        self.assertIn("owner_phase", columns)
        self.assertIn("source_members", columns)
        self.assertTrue(all(len(row.split("\t")) == len(columns) for row in rows[2:]))

    def test_finish_validator_uses_registry_and_rejects_unknown_markers(self):
        validator = (
            ROOT / "d-i/debian/hooks/installer/finish-install.d/94zz-99-validate-target"
        ).read_text(encoding="utf-8")
        self.assertIn("placeholder-registry.tsv", validator)
        self.assertIn("DIR_INSTALLER_TARGET_OWNERSHIP", validator)
        scanner = (ROOT / "d-i/debian/scripts/common/target-owned-scan.awk").read_text(encoding="utf-8")
        self.assertIn("owner=unknown source=%s phase=%s", scanner)
        self.assertIn("source=%s phase=%s", scanner)
        self.assertIn("installer_target_context_path", validator)

    def test_desktop_blocks_use_the_shared_batch_publication_owner(self):
        adapter = (ROOT / 'd-i/debian/scripts/desktop/components/rendering-access.sh').read_text(encoding='utf-8')
        renderer = (ROOT / 'd-i/debian/scripts/common/render.pl').read_text(encoding='utf-8')
        body = adapter.split('desktop_render_target_template_impl() {', 1)[1].split('\n}\n', 1)[0]
        for field in ('BLOCK_LABWC_WORKSPACE_NAME_LINES', 'BLOCK_LABWC_WORKSPACE_KEYBIND_LINES',
                      'BLOCK_LABWC_RECORDING_KEYBIND_LINES'):
            self.assertIn(field, body)
        self.assertIn('installer_asset_publish', body)
        self.assertNotIn('desktop_render_declared_template_blocks', adapter)
        self.assertNotIn('fetch_hook', body)
        self.assertIn('declared publication line block must occur exactly once', renderer)
        publication = renderer.split('sub publish_assets {', 1)[1].split('sub main {', 1)[0]
        self.assertLess(publication.index('publication_render('), publication.index('write_file($path,'))
        self.assertIn('primary and future publication outputs exceed batch limit', publication)

    def test_final_target_roots_and_allowlisted_application_grammar_are_declared(self):
        registry = json.loads((ROOT / "d-i/debian/catalog/placeholder-registry.json").read_text())
        entries = registry["entries"]
        members = {
            member
            for entry in entries
            for member in entry["consumer"]["source_members"]
        }
        self.assertTrue(any("perl" in member for member in members))
        self.assertTrue(any("/share/" in member for member in members))
        self.assertTrue(any("generated" in member or "state" in member for member in members))
        allowlisted = [
            entry for entry in entries
            if entry["namespace"] == "APPLICATION_GRAMMAR"
            and entry["must_be_absent_from_final_target"] is False
        ]
        self.assertIn("__PACKAGE__", [entry["token"] for entry in allowlisted])
        self.assertNotIn("__DESKTOP_APPARMOR_STATE__", [entry["token"] for entry in allowlisted])
        self.assertTrue(all(
            entry["must_be_absent_from_final_target"] is True
            for entry in entries
            if entry not in allowlisted
        ))


if __name__ == "__main__":
    raise SystemExit(unittest.main())
