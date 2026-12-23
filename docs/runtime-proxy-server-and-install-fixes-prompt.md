# Operator Execution Prompt: `RUNTIME_PROXY_SERVER` (`hev-socks5-server` / `3proxy`) & Installer Failure Remediation

Copy and send everything below the horizontal rule to the executing AI coding agent.

---

Act as a Principal Linux/Debian Systems Engineer and Debugger working in the `debian-preseed` repository. Strictly obey root `AGENTS.md` and every applicable nested `AGENTS.md`:
- Initialize/use the repository's configured Git workflow on `work` (never reset, rebase, force-push, stash, or touch `main`).
- **Never run** builds, compilers (`nim`, `gcc`, `clang`, `make`), unit/integration tests, generators/renderers, or scripts under `tools/`. Only perform source reading/editing, ordinary Git operations, and safe syntax-only checks (`preseed-tools/scripts/source_check.py <changed-files>`).
- **Preserve generated release products byte-for-byte** (`d-i/{forky,trixie}/{preseed.cfg,source.sh,payload.tar.gz,payload.manifest,receipt.json,support-matrix.json}`, `d-i/debian/catalog/placeholder-registry.{json,tsv}`); report them as stale for operator regeneration.
- **Production code is authoritative:** align all affected tests, fixtures, and static checks under `d-i/debian/tests/` and `tools/` to the updated production contracts without ever weakening production security guards, APT policy, or native invariants.
- **Never write literal forbidden placeholder prefixes** inside `.tmpl` comments/regexes.
- Target **Debian Forky desktop exclusively** for managed-network / Labwc / Waybar changes; keep server-only paths and Trixie untouched.

### Primary Specification

Read and execute the complete implementation plan in:
`docs/runtime-proxy-server-and-install-fixes-plan.md`

Load only the applicable repository skills/references as needed for the exact owners you modify (`preseed-network`, `preseed-native`, `preseed-security`, `preseed-installer`, `preseed-waybar`, `preseed-tools`).

### Mandatory Execution Sequence

#### Step 1 — Pre-Implementation Verification (Do NOT Skip Before Editing)
1. Verify exact upstream `hev-socks5-server` `2.15.0` behavior from public authoritative sources (`heiher/hev-socks5-server` tag `2.15.0` and its bundled `hev-socks5-core`, without disclosing any private repository source):
   - Exact `conf/main.yml` / `src/hev-config.c` keys and whether `2.15.0` supports inline `auth: username/password` (Branch A) or requires `auth: file:` (Branch B — dual sealed `memfd` on FD 4) and exact auth file line format (`<user> <pass>\n`).
   - Exact socket family (`AF_INET` vs `AF_INET6` + `IPV6_V6ONLY=0` mapped `::ffff:127.0.0.1`) used for TCP listener, `UDP ASSOCIATE` (`udp-port: 0`, `udp-listen-address: '127.0.0.1'`), and outbound sockets.
   - Exact `BND.ADDR`/`BND.PORT` returned on RFC 1928 `CONNECT` and `UDP ASSOCIATE`, whether `UDP ASSOCIATE` relay sockets remain unconnected, and exact RFC 1929 negative-auth response bytes.
   - Exact `Makefile` offline compilation behavior and output path (`bin/hev-socks5-server`).
2. Read the remaining uninspected sections listed in Phase 1 of the plan:
   - `d-i/debian/scripts/native/networking/managed_network_dns_nft.nim` (E-namespace `lo` rules for live proxy <-> engine UDP and `startup_relay` set).
   - `d-i/debian/scripts/native/networking/managed_network_generation.nim` (lines 2340–2580, `candidateLiteralSelfTest`, `privateStartupPolicySelfTest`).
   - `d-i/debian/scripts/native/networking/managed_veth_broker.nim` (`external.enabled` handling, `verifyPrivateProbeRelayOwner`, `privateStartupSocketsState`).
   - `d-i/debian/hooks/target/usr/local/libexec/common/debugsys.py.tmpl` (`MANAGED_PROXY_LABELS`).
   - `tools/themes.py`, `d-i/debian/scripts/late/theme-validate.awk`, and Waybar/theme tests for `WAYBAR_DROPDOWN_SYSTEM_APPLICATIONS_OTHER_ICON_NAME` and `session_sync_launchers`.

#### Step 2 — Remediate Installation Failures & Log Anomalies (Phase 2 of Plan)
1. Fix the fatal `waybar` native menu validation failure (`ValueError: unknown system-menu backend action: session_sync_launchers` from `todo/installer.log:5045–5068`):
   - Remove the orphaned `session_sync_launchers` `GtkMenuItem` from `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/gtk/system-menu.xml.tmpl` and its mapping from `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/system.tmpl`.
   - Retire or reconcile `WAYBAR_DROPDOWN_SYSTEM_APPLICATIONS_OTHER_ICON_NAME` per Step 1's theme-schema check.
2. Eliminate the misleading `dnsmasq.service` mask warning in `d-i/debian/scripts/late/security.sh` when only `dnsmasq-base` is installed (while still masking `dnsmasq.service` whenever a vendor unit exists).
3. Add a final idempotent desktop `apparmor-modes-run --no-reload` reconciliation pass in `d-i/debian/scripts/late/dispatch.sh` after all late stages finish (so `web-apps` and other late-staged binaries are reconciled on disk before firstboot).

#### Step 3 — Implement `RUNTIME_PROXY_SERVER` & Pinned `hev-socks5-server` Acquisition/Build Pipeline (Phase 3 of Plan)
1. In `d-i/debian/hosts/profiles/shared.env` (and `d-i/debian/hosts/README.md`), add `RUNTIME_PROXY_SERVER` (`'hev'` | `'3proxy'`) and pinned `HEV_SERVER_*` variables using the exact operator-supplied pins:
   - `HEV_SERVER_SOURCE_BUILD="0"`
   - `HEV_SERVER_VERSION="2.15.0"`
   - `HEV_SERVER_URL="https://github.com/heiher/hev-socks5-server/releases/download/2.15.0/hev-socks5-server-linux-x86_64"`
   - `HEV_SERVER_SHA256="d83ea7f8de81e42e09d017a72fa0556fbafa23fbc236e1d3a6353e97fd5cd195"`
   - `HEV_SERVER_SOURCE_URL="https://github.com/heiher/hev-socks5-server/releases/download/2.15.0/hev-socks5-server-2.15.0.tar.xz"`
   - `HEV_SERVER_SOURCE_SHA256="4ebf76c217c726d20c5899513bcf1da2c2795fcf8e7d0a158e49bead3937ddc0"`
   - Both `/usr/bin/hev-socks5-server` and `/usr/bin/3proxy` remain installed; `RUNTIME_PROXY_SERVER` selects which single server is active in `/etc/labwc/managed-network/proxies.lua`, disabling the other at runtime.
2. Wire `server` identically to `tproxy` and `tunnel` across `external-storage.sh` (`installer_hev_source_select`, `installer_runtime_proxy_server_driver`, prefetch), `offline-snapshot.sh`, `hev-source-build.py`, and `security.sh` (`stage_target_native_hev_engines`).
3. Convert `d-i/debian/hooks/target/etc/labwc/managed-network/proxies.lua` to `proxies.lua.tmpl`, wire `MANAGED_NETWORK_PROXY_DRIVER` through `managed_network_initial_placeholder_map()` (`security.sh`) and `render_initial_network()` (`stubby-config.py`), and keep the installed 8-file Schema-2 layout intact.
4. Add the dedicated least-privilege `app-veth-hev-server` AppArmor profile (zero capabilities, zero `/etc/resolv.conf` or `/etc/hosts` access, exact memfd/FD rules) and `app-veth-native` transitions/ptrace/signal rules in `d-i/debian/hooks/target/etc/apparmor.d/desktop/app-veth.tmpl`.
5. Update `d-i/debian/scripts/firstboot/04-validation.sh.tmpl` and `d-i/debian/hooks/target/usr/local/libexec/common/debugsys.py.tmpl` to validate and inspect both `hev-socks5-server` and `3proxy`.

#### Step 4 — Full Native Nim, C/eBPF & nftables Engine Support for TCP & UDP (Phase 4 of Plan)
1. Implement complete `pdHevServer` (`hev-socks5-server`) support across:
   - `managed_network_proxy.nim`: `ProxyDriver`, `ProxyUdpMode`, `HevServerOptions`, `parseProxyCatalog` (fail closed on enabled `local_http` or unsupported `external` under `pdHevServer`), `mn_secret_render`, sealed YAML (and sealed auth `memfd` if Branch B), `SocksFlowProbe` (`AF_INET6`-mapped `::ffff:127.0.0.1` on `sfAssociate`, unspecified `BND` on `sfConnect`, optional `sfFwdUdp` if `udp_mode = "tcp"` is added), and expanded `proxySelfTest()`.
   - `managed_network_service_owner.nim`: `srHevProxy` role (`caps = 0`, `/usr/bin/hev-socks5-server`, `app-veth-hev-server`), optional FD 4 sealed auth memfd in `ms_spawn` if Branch B, strictly scoped `allow_mapped_v4` loopback `SOCK_DIAG` readback for `pdHevServer` without weakening native-only checks for `3proxy`/DNS/host listeners, and updated `serviceOwnerSelfTest()`.
   - `managed_network_proxy_owner.nim`: driver-selected `srHevProxy`/`srProxy` launch, tight coroutine `pids.max` (`hardTasks`) for `pdHevServer`, `mp_tcp_connected_by_owner()` unique-socket verification if `2.15.0` returns unspecified `BND.ADDR:0`, and family-accurate relay verification.
   - `managed_network_cgroup.bpf.c`, `managed_network_bpf_abi.h`, `managed_network_bpf_loader.c`, `managed_network_bpf.nim`:
     - Strictly scoped `AF_INET6`-mapped `::ffff:127.0.0.1` loopback support for `MN_PRIVATE_PROXY` (`mn_bind6`, `mn_post6`, `mn_release`, `address_check`, `private_startup_relay`, `private_live_relay`, `private_proxy_loopback_packet`, `private_packet_allowed`, `mn_bpf_set_live_relay`, `privateUdpCookieRaw`), including IPv4-only profiles without opening native IPv6 egress.
     - Complete O(1) atomic live runtime UDP relay cookie pairing (`MN_LIVE_RELAY_PENDING_BIT` -> `MN_LIVE_RELAY_BIT` using the broker-pinned `engine->congestion` proxy reference + `mn_relay_port_key` atomic CAS) so live UDP flows work deterministically and with zero polling for **both** `3proxy` and `hev-socks5-server`!
   - `managed_network_dns_nft.nim`, `managed_network_firewall.nim`, `managed_network_generation.nim`, `managed_network_bootstrap.nim`, `managed_veth_broker.nim`:
     - Ensure E-namespace `lo` nftables allows live loopback UDP strictly between the instance's `proxy` and UDP `engine` cgroups/UIDs after `startup_relay` flush.
     - Ensure `equivalentEffective()` and `ikAdminProxy` reload equivalence detect `proxy.driver` and `proxy.hevServer` changes.
     - Keep `candidateLiteralSelfTest()` and `privateStartupPolicySelfTest()` fully aligned and passing.

#### Step 5 — Align Tests, Fixtures & Tools + Static Checks + Publish
1. Update all affected tests, fixtures, and static checkers (`test_hev_offline_release.py`, `test_hev_source_release.py`, `test_managed_network_schema2.py`, `fixtures/managed-network-initial-values.json`, `fixtures/managed-network-schema2.{json,nim}`, `test_stubby_dns.py`, `test_proxy3_configuration.py`, `test_debugsys_diagnostics.py`, Waybar menu tests, `tools/check_managed_network_categories.py`, `tools/check_managed_network_checkpoint.py`, `tools/nim_compile_test.py`, `tools/tests/test_manual_nim_compile.py`).
2. Run `preseed-tools/scripts/source_check.py <all-changed-files>` and fix any syntax/template/placeholder findings before committing.
3. Publish coherent incremental commits to `work` using the configured Git workflow (`dirty=0`), and deliver a final report listing: published commit SHA(s), verified upstream `hev-socks5-server` `2.15.0` facts (Branch A vs Branch B, socket family, BND behavior), all modified files, static checks run, stale generated products awaiting operator regeneration (`make check && make test && make build && make validate`), and any remaining operator acceptance steps.
