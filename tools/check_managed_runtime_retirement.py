#!/usr/bin/env python3
"""Static check of the actual published runtime. Never import target code."""
import ast
import re
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
SEED = ROOT / "d-i/debian"
TARGET = SEED / "hooks/target"
PACKAGE = TARGET / "usr/local/lib/desktop/python3/dist-packages/labwc_managed_app"
RETIRED = {"bootstrap", "browsers", "cli", "commands", "compat_gpu", "compat_instance",
           "compat_portal", "compat_protocol", "dbus_proxy", "diagnostics", "electron", "environment", "generic",
           "gpu", "identity", "mounts", "profiles", "recovery", "sandbox", "session", "user_state", "wayland_compat", "bubblewrap", "network_namespace"}


def main():
    assets = (SEED / "scripts/desktop/components/apps.sh").read_text()
    manifest = tuple(assets.split("cat <<'EOF'", 1)[1].split("EOF", 1)[0].split())
    source = ast.parse((PACKAGE / "integrity.py").read_text())
    core = next(ast.literal_eval(n.value) for n in source.body if isinstance(n, ast.Assign)
                and any(isinstance(t, ast.Name) and t.id == "CORE_MODULES" for t in n.targets))
    assert manifest == core and set(core) == {p.name for p in PACKAGE.iterdir() if p.name != "__pycache__"}
    active = {Path(name).stem for name in core}
    assert len(active) == 6 and not RETIRED & active
    for path in PACKAGE.glob("*.py"):
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom) and node.level == 1:
                assert (node.module in active if node.module else
                        all(n.name in active for n in node.names)), (path, node.lineno)
    consumers = [TARGET / path for path in (
        "data/codex/lib/codex.tmpl",
        "usr/local/libexec/desktop/labwc-admin-action.tmpl", "usr/local/libexec/desktop/labwc-firewall-menu",
        "usr/local/libexec/desktop/labwc-recovery-action.tmpl")]
    for path in consumers:
        for node in ast.walk(ast.parse(path.read_text())):
            if isinstance(node, ast.ImportFrom) and node.module:
                if node.module.startswith("labwc_managed_app."):
                    assert node.module.split(".")[1] in active, (path, node.lineno)
                elif node.module == "labwc_managed_app":
                    assert all(n.name in active for n in node.names), (path, node.lineno)
    client = (PACKAGE / "network_client.py").read_text()
    namespace = (SEED / "scripts/native/application/torrent_session.nim").read_text()
    assert "class Lease:" not in client and "class NativeLease:" in client
    assert "def configured_network_policy(" not in client and "def resolver_configuration(" not in client
    assert "proc superviseDedicatedTorrent*" in namespace and "owner.acquire(" not in namespace
    assert "operation:woTorrentLaunch" in namespace and "operation:woAttach" in namespace
    gate = (SEED / "scripts/native/entrypoints/payload_gate.nim").read_text()
    assert "torrentThemeMounts(account)" in gate
    assert "RESOLVE_NO_SYMLINKS | RESOLVE_NO_MAGICLINKS" in gate
    assert "RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS" in gate
    assert "requireBrokerTorrentSession()" in gate and "validateNamedCommand(command, prefix" in gate
    perl = (TARGET / "usr/local/lib/common/perl5/site_perl/apt-repo-local/APTRepoLocal/Servicing/Bitwarden.pm").read_text()
    assert "labwc_managed_app/" not in perl and "_native_owner_valid" in perl
    for suite in ("trixie", "forky"):
        with tarfile.open(ROOT / "d-i" / suite / "payload.tar.gz") as archive:
            names = archive.getnames()
            members = {Path(n).name for n in names if "/labwc_managed_app/" in n and Path(n).suffix == ".py"}
            assert members == set(core), (suite, members)
            assert all(f"scripts/native/{path}" in names for path in (
                "entrypoints/torrent_launcher.nim", "application/torrent_session.nim",
                "main_menu_contract.nim", "labwc-debug-session.nim")), suite
            assert not any(n in names for n in (
                "hooks/target/usr/local/bin/desktop/labwc-main-menu.tmpl",
                "hooks/target/usr/local/bin/desktop/labwc-qbittorrent",
                "hooks/target/usr/local/libexec/desktop/labwc-debug-session")), suite
            assert not any("managed-app-reference" in n or n.endswith(("/labwc-app-prepare", "/labwc-compat-open-uri", "/labwc-wayland-compat-app")) for n in names)
    print("PASS: exact 6-module runtime closure; retired modules absent from both installer payloads; native torrent and servicing contracts")


if __name__ == "__main__":
    main()
