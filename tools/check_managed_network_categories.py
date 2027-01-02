#!/usr/bin/env python3
"""Check Schema 2 source closure without executing policy or project code."""
import ast
from pathlib import Path
import re

ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / "d-i/debian"
NATIVE = SEED / "scripts/native"
NETWORK = NATIVE / "networking"
TARGET = SEED / "hooks/target"
POLICY = TARGET / "etc/labwc/managed-network"
SOURCES = ("defaults.lua", "profiles.lua", "backends.lua", "proxies.lua.tmpl",
           "firewall.lua.tmpl", "dns.lua.tmpl", "veth.lua.tmpl", "limits.lua")
FILES = tuple(name.removesuffix(".tmpl") for name in SOURCES)
LEGACY = ("proxy.lua", "tun2socks.lua", "managed-network-config/", "loadPinnedPolicyGeneration")


def require(ok, message):
    if not ok:
        raise SystemExit(f"managed network: {message}")


def source(path):
    require(path.is_file() and not path.is_symlink(), f"missing or unsafe {path}")
    return path.read_text(encoding="utf-8")


def section(text, start, end):
    _, found, rest = text.partition(start)
    body, closed, _ = rest.partition(end)
    require(found and closed, f"missing section {start}")
    return body


def contains(text, *tokens):
    for token in tokens:
        require(token in text, f"missing {token!r}")


def excludes(text, *tokens):
    for token in tokens:
        require(token not in text, f"unexpected {token!r}")


def check_membership():
    require(not POLICY.is_symlink() and
            {p.name for p in POLICY.iterdir()} == set(SOURCES) | {"AGENTS.md"},
            "unexpected policy source inventory")
    for name in SOURCES:
        text = source(POLICY / name)
        require(re.search(r"\breturn\s*\{\s*schema\s*=\s*2\s*[,}]", text), name)
    evaluator = source(NETWORK / "managed_network_eval.c")
    contains(evaluator, "#define SCHEMA2_SNAPSHOT_LIMIT 8U",
             "s->count==s->expected_count&&check_members(s)", "if(!allowed)return -1;",
             "KEY_ARENA_LIMIT", "lua_rawget(", "lua_atpanic(", "budget->aborted")
    excludes(evaluator, "lua_getfield(")
    opener = section(evaluator, "void *managed_network_snapshot_open_v2(", "\n}")
    contains(opener, "return snapshot_open(path, schema2_leaves, SCHEMA2_SNAPSHOT_LIMIT);")
    excludes(opener, "schema1", *LEGACY)
    generation = source(NETWORK / "managed_network_generation.nim")
    for table in (section(evaluator, "schema2_leaves[", "};"),
                  section(generation, "const candidateLeaves*", "\nconst immutableFileBytes")):
        require(tuple(re.findall(r'"([^"\n]+\.lua)"', table)) == FILES,
                "native snapshot membership or order changed")
    contains(generation, "parseTransportCatalog(", "compileFirewall(", "parseProxyCatalog(",
             "parseDnsCatalog(", "parseVethCatalog(", "candidateCurrent(revision,result.digest)",
             "candidate.firewall.policies[result.transport.profile.firewall]")
    excludes(generation, *LEGACY, "categoryApplication", "rawApplications", "max_application_overlays")


def check_overlays():
    catalog = source(NETWORK / "managed_network_catalog.nim")
    names = []
    for group in ("Desktop", "Service"):
        body = section(catalog, f"const canonical{group}Applications* = [", "]")
        names.extend(re.findall(r'"([a-z0-9-]+)"', body))
    overlays = POLICY.parent / "managed-apps/applications.d"
    leaves = {("tuta" if name == "tutanota" else name) + ".lua" for name in names}
    require(len(names) == len(leaves), "canonical workload inventory mismatch")
    actual = {p.name for p in overlays.glob("*.lua")}
    webapp_leaves = {"webapp.lua"} if 'webappNetworkFamily* = "webapp"' in catalog else set()
    generic_leaves = {name for name in actual if name.endswith(".desktop.lua")}
    require(actual == leaves | webapp_leaves | generic_leaves,
            "canonical workload inventory mismatch")
    for leaf in sorted(leaves | webapp_leaves):
        text = source(overlays / leaf)
        blocks = re.findall(r'(?m)^  network\s*=\s*\{(?:\n    [^\n]*)*\n  \},$', text)
        require(len(blocks) == 1
                and re.search(r'(?m)^    profile\s*=\s*"[\w-]+",', blocks[0]) is not None
                and not re.search(r'\bfirewall\s*=', text), leaf)
    for leaf in sorted(generic_leaves):
        text = source(overlays / leaf)
        blocks = re.findall(r'(?m)^  network\s*=\s*\{(?:\n    [^\n]*)*\n  \},$', text)
        require(len(blocks) == 1
                and re.search(r'(?m)^    enabled\s*=\s*true,', blocks[0]) is not None
                and not re.search(r'\bprofile\s*=', blocks[0])
                and not re.search(r'\bfirewall\s*=', text), leaf)
    transport = source(NETWORK / "managed_network_transport.nim")
    contains(transport, 'not overlay.hasKey("firewall")',
             'let net = overlay["network"]', 'shape(net, where & ".network",',
             'check(profile.enabled,', 'check(backend.available,', "proc checkReservation*")
    firewall = source(NETWORK / "managed_network_firewall.nim")
    contains(firewall, "proc compileFirewall*", "proc flowtableDecision*", "for rule in policy.denies:")
    resources = source(NATIVE / "application/persistent_resources.nim")
    browser = section(resources, "proc prepareBrowserResources*", "proc expandNamedLayout*")
    excludes(browser, "nativeTransport", *FILES, *LEGACY)
    excludes(resources, "proxyResourcePolicy")


def check_publication():
    renderer = source(SEED / "scripts/late/stubby-config.py")
    declared = ast.literal_eval("(" + section(renderer, "NETWORK_SOURCES = (", "\n)") + ")")
    require(len(declared) == len(SOURCES) and set(declared) == set(SOURCES), "installer membership")
    contains(renderer, "'--verify-schema2-candidate'", "sync_directory(stage)",
             "rename_new(stage, destination)", "sync_directory(destination.parent)")
    security = source(SEED / "scripts/late/security.sh")
    fresh = section(security, "configure_target_fresh_managed_network() (", "\n)\n")
    for name, leaf in zip(SOURCES, FILES):
        require(fresh.count("hooks/target/etc/labwc/managed-network/" + name) == 2, name)
        kind = "template" if name.endswith(".tmpl") else "plain"
        contains(fresh, f'"${{DIR_ETC}}/labwc/managed-network/{leaf}" {kind} 0644')
    for helper in ("managed-network-validate", "managed-network-ctl", "managed-veth-broker"):
        contains(fresh, "installer_compile_native_helper " + helper)
    desktop = section(security, "configure_target_app_veth() {", "\n}")
    contains(desktop, "configure_target_fresh_managed_network",
             "configure_target_stubby desktop_host_stubby_dns_placeholder_map",
             "55-stubby.conf",
             "stage_target_systemd_unit_enabled stubby.service",
             "stage_target_systemd_unit_enabled systemd-resolved.service",
             "stage_target_systemd_unit_enabled app-veth.service")
    excludes(desktop,
             "security_mask_target_systemd_unit_if_available stubby.service",
             "security_mask_target_systemd_unit_if_available dnsmasq.service")
    stage = source(SEED / "scripts/desktop/components/target-assets.sh")
    excludes(fresh + desktop + stage, "managed-network/applications.d", *LEGACY)
    unit = source(TARGET / "etc/systemd/desktop/system/app-veth.service")
    contains(unit, "ExecStart=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/managed-veth-broker",
             "WatchdogSec=120s", "OOMPolicy=continue")
    verifier = source(NETWORK / "managed_network_validate.nim")
    control = source(NETWORK / "managed_network_ctl.nim")
    broker = source(NETWORK / "managed_veth_broker.nim")
    for owner in (verifier, control, broker):
        contains(owner, "loadPinnedDeploymentCandidate(revision)")
        excludes(owner, "managed_network_policy", *LEGACY)
    contains(verifier, "transportSelfTest()", "firewallSelfTest()", "proxySelfTest()", "dnsCatalogSelfTest()")
    contains(control, "requestAdmin(AdminRequest")
    contains(broker, '"--check-activation"', '"--installer-self-test"', "liveAdmissionAuthorize(",
             "releasePrivateServicePath(", "releasePrivatePayloadGates(", "liveRetirementComplete(",
             "verifyPrivateProbeRelaySockets(", "mb_watchdog_interval_ms", "maybeNotifyWatchdog(",
             "readyQueries:array[4,int]")
    proxy = source(NETWORK / "managed_network_proxy_owner.nim")
    contains(proxy, "generateCredentials(", "stagePrivateProxyConfig(", "stagePrivateHevConfig(",
             "stagePrivateHevServerConfig(", "stagePrivateHevServerAuth(", "srHevProxy",
             "verifyPrivateProbeRelaySockets*(", "retirePrivateProxy*(")


if __name__ == "__main__":
    check_membership()
    check_overlays()
    check_publication()
    print("PASS: Schema 2 source inventory, workload selectors and desktop publication contracts")
