# Comprehensive Implementation Plan: Selectable `RUNTIME_PROXY_SERVER` (`hev-socks5-server` / `3proxy`), Full Network & UDP Compatibility, and Installer Failure Remediation

**Repository:** `debian-preseed`  
**Target Scope:** Debian Forky Desktop (`role/desktop/{base,medium,full}`) managed-network Schema-2 architecture, installer acquisition/source-build/offline-snapshot pipeline, Native Nim + C + eBPF + nftables + AppArmor runtime enforcement, and desktop `late_command` remediation.  
**Audit Sources:** Live repository source tree, Git history (`76f7863759e7732a82c0ab68f9f06291f897350d`), `todo/installer.log` (5,068 lines, `2026-12-23T16:07Z`), `todo/syslog` (15,529 lines, `2026-12-23T16:07Z`), and prior run `../todo/installer.log` (`2026-12-23T13:22Z`).

---

## 1. Executive Summary

This plan delivers two tightly scoped, production-grade engineering workstreams adhering to `debian-preseed`'s core principles: **lean, native, deterministic, event-driven, zero-polling, fail-closed least privilege, single authority per state, and production-authoritative test alignment**.

1. **Workstream A — Selectable Runtime Proxy Server (`RUNTIME_PROXY_SERVER`):**
   - Add `RUNTIME_PROXY_SERVER` (`'hev'` for `hev-socks5-server`, `'3proxy'` for `3proxy`) and pinned `hev-socks5-server` `2.15.0` binary/source-build variables (`HEV_SERVER_SOURCE_BUILD`, `HEV_SERVER_VERSION`, `HEV_SERVER_URL`, `HEV_SERVER_SHA256`, `HEV_SERVER_SOURCE_URL`, `HEV_SERVER_SOURCE_SHA256`) in `d-i/debian/hosts/profiles/shared.env`.
   - **Dual-installed, single-active semantics:** Both `/usr/bin/hev-socks5-server` and `/usr/bin/3proxy` remain installed on Forky desktops (with `3proxy.service` masked and no host daemon unit for `hev-socks5-server`), while `RUNTIME_PROXY_SERVER` selects the active driver rendered into `/etc/labwc/managed-network/proxies.lua` (`driver = "hev-socks5-server"` vs `driver = "3proxy"`), completely disabling the unselected server at runtime.
   - Extend the installer's authenticated acquisition, `DEBIAN_CACHE` prefetch, strict offline snapshot inventory, offline `unshare --net` source compilation, ELF header validation, and atomic publication pipeline (`external-storage.sh`, `offline-snapshot.sh`, `hev-source-build.py`, `security.sh`, `stubby-config.py`) to treat `hev-socks5-server` as a first-class HEV release identical to `hev-socks5-tproxy` and `hev-socks5-tunnel`.
   - Architect full end-to-end compatibility for `hev-socks5-server` `2.15.0` across **every layer of the managed-network stack** — Schema-2 Lua policy (`proxies.lua.tmpl`), Native Nim (`managed_network_proxy.nim`, `managed_network_service_owner.nim`, `managed_network_proxy_owner.nim`, `managed_network_bpf.nim`, `managed_network_firewall.nim`, `managed_network_generation.nim`, `managed_network_transport.nim`, `managed_network_bootstrap.nim`, `managed_veth_broker.nim`), C/eBPF (`managed_network_cgroup.bpf.c`, `managed_network_bpf_abi.h`, `managed_network_bpf_loader.c`), nftables (`managed_network_dns_nft.nim`), AppArmor (`app-veth.tmpl`), firstboot validation (`04-validation.sh.tmpl`), and diagnostics (`debugsys.py.tmpl`) — with **explicit, verified TCP + UDP support** addressing all four kernel/protocol incompatibilities identified during this audit.

2. **Workstream B — Installer Failure & Log Anomaly Remediation (`todo/installer.log` & `todo/syslog`):**
   - Fix the fatal `late_command` failure in the `waybar` native helper build (`ValueError: unknown system-menu backend action: session_sync_launchers`) caused by commit `76f78637` retiring `session_sync_launchers` from `labwc-system-menu-action` while leaving orphaned entries in `system-menu.xml.tmpl` and `modules/system.tmpl`.
   - Remediate every secondary log warning and lifecycle ordering defect observed across `todo/installer.log` and `todo/syslog`: `dnsmasq.service` unavailable-unit warning on `dnsmasq-base`-only desktops, `apparmor-modes-run --no-reload` ordering before late-staged desktop/software/devops binaries, and `3proxy.service` / `hev-socks5-server` packaging hygiene.

---

## 2. Complete Log Audit Findings (`todo/installer.log` & `todo/syslog`)

### 2.1 Fatal Failure: `waybar` Native Menu Validator Rejects `session_sync_launchers`

- **Exact Log Evidence:**
  - `todo/installer.log:5045–5068`:
    ```text
    File "/tmp/installer-native-helper.AQfso2/build.py", line 3074, in main
      count = validator.validate(Path('/etc/skel-desktop/.config/waybar'), output, reference, status)
    File "/tmp/installer-native-helper.AQfso2/menu-validation.py", line 185, in validate_entries
      validate_dispatch(runner, dispatcher, system_menu, arguments)
    File "/tmp/installer-native-helper.AQfso2/menu-validation.py", line 58, in validate_dispatch
      raise ValueError('unknown system-menu backend action: ' + command[1])
    ValueError: unknown system-menu backend action: session_sync_launchers
    2026-12-23T15:51:03Z stage=late_command level=error component=late-command required native helper build failed (waybar, exit=1); no runtime fallback (status=1; source=scripts/late/desktop.sh line=35 operation=desktop_late_command)
    ```
  - `todo/syslog:15525–15527` records the identical fatal exit after `duration_seconds=3023` (~50 minutes into installation).
- **Verified Root Cause:**
  1. `git show 76f7863759e7732a82c0ab68f9f06291f897350d` ("migrated to native Nim") intentionally removed `'session_sync_launchers'` and `'session_refresh_dock_launchers'` from `COMMANDS` in `d-i/debian/hooks/target/usr/local/libexec/desktop/labwc-system-menu-action`.
  2. Verified in `d-i/debian/hooks/target/usr/local/libexec/desktop/labwc-sync-application-launchers.tmpl:364–374` and `d-i/debian/hooks/target/etc/skel-desktop/.config/systemd/user/labwc-sync-application-launchers.service`: the helper now **only** handles `--bitwarden-autostart` and `--tuta-mime` (`Description=Normalize Bitwarden autostart entry`), and explicitly states *"The user's application directory is neither opened nor created by this helper."* Launcher catalog discovery is now native Nim.
  3. Two Waybar templates were missed in commit `76f78637`:
     - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/gtk/system-menu.xml.tmpl:337–362`: still contains `<object class="GtkMenuItem" id="session_sync_launchers">` ("Refresh application launchers") using icon token `THEME_WAYBAR_DROPDOWN_SYSTEM_APPLICATIONS_OTHER_ICON_NAME`.
     - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/system.tmpl:25`: still maps `"session_sync_launchers"` to `labwc-system-menu-action session_sync_launchers`.
  4. `d-i/debian/scripts/desktop/waybar-menus.py` strictly validates 1:1 parity between `GtkMenuItem` leaf IDs, `menu-actions` keys, and `labwc-system-menu-action.action_allowed()`.
- **Full Audit of ALL Other Waybar Modules (Verified):**
  - Audited every module under `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/` (`backlight.tmpl`, `bluetooth.tmpl`, `clock.tmpl`, `external-launcher.tmpl`, `pulseaudio.tmpl`, `screenshot.tmpl`, `system.tmpl`, `wayscriber.tmpl`).
  - Only `pulseaudio.tmpl` (`audio_mute`, `audio_mic_mute`) and `system.tmpl` (all 77 entries including all 15 `SCX_SCHEDULERS`) invoke `labwc-system-menu-action`.
  - Every other action in `pulseaudio.tmpl` and `system.tmpl` matches `COMMANDS`, `SCX_SCHEDULERS`, or `display_wlsunset_toggle` in `labwc-system-menu-action`. **`session_sync_launchers` is the sole orphaned action.**
- **Required Fix:**
  1. Remove the `<child>` block containing `<object class="GtkMenuItem" id="session_sync_launchers">` from `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/gtk/system-menu.xml.tmpl` (lines 337–362).
  2. Remove `"session_sync_launchers"` from `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/system.tmpl` (line 25).
  3. **Theme Token Hygiene:** `WAYBAR_DROPDOWN_SYSTEM_APPLICATIONS_OTHER_ICON_NAME` is referenced *only* in `system-menu.xml.tmpl:348`, `d-i/debian/hosts/themes/base.env:1085`, and `d-i/debian/hosts/themes/theme-schema.tsv:1049`. Audit `tools/themes.py`, `d-i/debian/scripts/late/theme-validate.awk`, and `d-i/debian/tests/` (`test_template_placeholder_contracts.py`, `test_placeholder_registry_contract.py`, `test_waybar_*`, theme tests) to determine whether unused theme keys are flagged by validation; if flagged (or to avoid dead schema debt), retire `WAYBAR_DROPDOWN_SYSTEM_APPLICATIONS_OTHER_ICON_NAME` cleanly from `base.env`, `theme-schema.tsv`, and affected tests in the same commit.
  4. Audit and update any unit tests under `d-i/debian/tests/` that reference `session_sync_launchers` or assert the exact item count in `system-menu.xml.tmpl` / `modules/system.tmpl`.

### 2.2 Secondary Log Anomalies & Lifecycle Ordering Audit

| # | Evidence (`todo/installer.log` / `todo/syslog`) | Root Cause | Concrete Resolution |
|---|---|---|---|
| **1** | `installer.log:1919`: `level=warning component=late-command target system unit is unavailable; skipping security mask: dnsmasq.service` | `configure_target_app_veth()` (`scripts/late/security.sh:2139`) calls `security_mask_target_systemd_unit_if_available dnsmasq.service system`. Forky desktop roles intentionally install `dnsmasq-base` (binary only, no systemd unit file) rather than `dnsmasq`. `security_mask_target_systemd_unit_if_available` (`security.sh:1573–1597`) emits `installer_warn` whenever `target_systemd_unit_path` returns empty. | Extend `security_mask_target_systemd_unit_if_available` with an optional 3rd parameter (e.g., `optional_unit=false`, or a clean `optional` flag) used specifically for `dnsmasq.service` when `dnsmasq-base` is installed without `dnsmasq`: still masks `dnsmasq.service` whenever a vendor unit exists, and logs `installer_info` (not `installer_warn`) when no unit file is packaged. Preserve `installer_warn` for units expected to exist. |
| **2** | `installer.log:1290–1320`: `apparmor-modes: skipping profile web-apps; executable is absent: /usr/local/libexec/labwc-webapp-runtime` (and `gitbuild`, `chatgpt`, `tor-browser`, `1password`, etc.) | `security.sh:2275–2278` runs `apparmor-modes-run --no-reload` inside `desktop.storage` *before* `desktop.session`, `desktop.software`, and `devops` stage `/usr/local/libexec/labwc-webapp-runtime`, `/opt/tor-browser/Browser/firefox.real`, `/usr/local/bin/gitbuild`, etc. Note: `hardware-tuning.sh:135` and `devops/gitbuild.sh:84` re-run `apparmor-modes-run --no-reload`, and `apparmor-modes.service` runs at boot, **but** if `gitbuild` or `hardware-tuning` is disabled or runs before `web-apps` / `software.sh`, `if-executable` profiles like `web-apps` remain unreconciled on disk until firstboot. | Audit `d-i/debian/scripts/late/dispatch.sh` (right around `finalize_desktop_broker_package_hook`, lines 231–233): after ALL late stages (`desktop.storage`, `desktop.software`, `desktop.session`, `devops`, etc.) finish and before `render.pl --cleanup`, execute a single final idempotent `apparmor-modes-run --no-reload` reconciliation pass on Forky desktops whenever `/usr/local/libexec/apparmor-modes-run` is present. This guarantees `/etc/apparmor.d/disable/` and mode directives match the final installed executables (including `web-apps` and `app-veth` with `hev-socks5-server`) on disk before first boot. |
| **3** | `syslog:12393–12394`: `update-rc.d: error: no runlevel symlinks to modify, aborting!` and `/var/lib/dpkg/info/3proxy.postinst: 17: /usr/sbin/chkconfig: not found` | Upstream vendor `3proxy` `.deb` postinst invokes legacy SysV/chkconfig hooks; exits 0 and is non-fatal. `services.sh:150` already masks `3proxy.service` via `desktop_mask_unit_if_available 3proxy.service system`. | Keep `3proxy.service` masked regardless of `RUNTIME_PROXY_SERVER`. Do **not** create any systemd unit for `hev-socks5-server` (strictly broker-owned). Document in plan/validation that `3proxy.postinst` chkconfig output is benign upstream package noise. |
| **4** | `syslog:11811–11812`, `14516`; `installer.log:631`, `656–664`, `943–944`, `1241–1242`, `2452`, `2497–2498`, `3164–3278` | Benign installer-chroot/upstream artifacts: `oxygen` icon cache trigger, `dbus-broker` replacing SysV `/etc/init.d/dbus`, `unshare` dpkg-divert warning, expected `cuda-legacy` sqv notice, partman alignment tolerance notices, EFI nvram warning in VM/chroot, `glycin` bwrap-in-chroot warning, `apparmor_parser` kernel-interface notice inside d-i chroot. | Confirmed non-fatal and expected in Debian d-i chroot; **do not weaken any security check or alter unrelated installer guards**. |
| **5** | Earlier run `../todo/installer.log:1590–1669` (`2026-12-23T13:20Z`) | Previous failure in `managed-veth-broker` compile-time policy acceptance (`schemaGeneration.candidateLiteralSelfTest`, `schemaGeneration.privateStartupPolicySelfTest`) and `hev-socks5-tproxy` source build output check — both already fixed and passing in the `15:51Z` run (`installer.log:1573–1696`). | Serves as a mandatory regression bar: all new `hev-socks5-server` Schema-2 / Nim / BPF / source-build changes MUST keep `candidateLiteralSelfTest`, `privateStartupPolicySelfTest`, `proxySelfTest`, `serviceOwnerSelfTest`, and `HEV_SERVER_SOURCE_BUILD=1` (`bin/hev-socks5-server`) 100% passing. |

---

## 3. Architecture & Design: `RUNTIME_PROXY_SERVER` (`hev-socks5-server` vs `3proxy`)

### 3.1 Configuration Contract in `shared.env`

Add the runtime proxy selector and pinned `hev-socks5-server` `2.15.0` release variables in `d-i/debian/hosts/profiles/shared.env` directly beside `HEV_TPROXY_*` and `HEV_TUNNEL_*` (lines 137–150):

```sh
# Managed-network private SOCKS5 server selector for Forky desktop roles.
# Both binaries remain installed (/usr/bin/hev-socks5-server and /usr/bin/3proxy,
# with 3proxy.service masked and no standalone systemd unit for hev-socks5-server).
# This setting selects the single active driver in /etc/labwc/managed-network/proxies.lua,
# disabling the other proxy server at runtime:
#   "hev"    -> driver = "hev-socks5-server"
#   "3proxy" -> driver = "3proxy"
RUNTIME_PROXY_SERVER="hev"

# Versioned HEV releases. Set *_SOURCE_BUILD="1" to compile from the pinned
# source archive instead of installing the pinned upstream Linux x86_64 binary.
HEV_SERVER_SOURCE_BUILD="0"
HEV_SERVER_VERSION="2.15.0"
HEV_SERVER_URL="https://github.com/heiher/hev-socks5-server/releases/download/2.15.0/hev-socks5-server-linux-x86_64"
HEV_SERVER_SHA256="d83ea7f8de81e42e09d017a72fa0556fbafa23fbc236e1d3a6353e97fd5cd195"
HEV_SERVER_SOURCE_URL="https://github.com/heiher/hev-socks5-server/releases/download/2.15.0/hev-socks5-server-2.15.0.tar.xz"
HEV_SERVER_SOURCE_SHA256="4ebf76c217c726d20c5899513bcf1da2c2795fcf8e7d0a158e49bead3937ddc0"
```

*(Host profiles under `d-i/debian/hosts/profiles/desktop/*.env` inherit `shared.env` and may override `RUNTIME_PROXY_SERVER` or `HEV_SERVER_SOURCE_BUILD` cleanly. Server profiles under `server/` never invoke desktop managed-network provisioning and remain unaffected.)*

**Validation & Mapping Rule (`installer_runtime_proxy_server_driver`):**
- Add a single authoritative POSIX shell validator `installer_runtime_proxy_server_driver()` in `d-i/debian/scripts/common/modules/external-storage.sh` (or `app-veth-identity.sh`, sourced by both `security.sh` and tests):
  ```sh
  installer_runtime_proxy_server_driver() {
    case "${RUNTIME_PROXY_SERVER:-}" in
      hev) printf 'hev-socks5-server\n' ;;
      3proxy) printf '3proxy\n' ;;
      *) return 1 ;;
    esac
  }
  ```
- Fail closed on empty, uppercase, whitespace, or any value other than exact `hev` or `3proxy`. Never silently default to one server if an invalid value is configured.

---

### 3.2 Installer Acquisition, Offline Source Compilation, Prefetch & Snapshot Pipeline

Mirror `tproxy` and `tunnel` byte-for-byte in structure and security invariants across all four installer owners:

1. **`d-i/debian/scripts/common/modules/external-storage.sh`:**
   - Extend `installer_hev_source_select()` (lines 1244–1290) with a `server)` branch:
     ```sh
     server)
       hev_source_build=${HEV_SERVER_SOURCE_BUILD:-}
       hev_version=${HEV_SERVER_VERSION:-}
       hev_binary_url=${HEV_SERVER_URL:-}
       hev_binary_digest=${HEV_SERVER_SHA256:-}
       hev_source_url=${HEV_SERVER_SOURCE_URL:-}
       hev_source_digest=${HEV_SERVER_SOURCE_SHA256:-}
       ;;
     ```
     The existing `hev_name="hev-socks5-$1"` logic automatically resolves `hev-socks5-server` and enforces exact upstream GitHub URLs:
     - `hev_source_build=0`: `https://github.com/heiher/hev-socks5-server/releases/download/${hev_version}/hev-socks5-server-linux-x86_64`
     - `hev_source_build=1`: `https://github.com/heiher/hev-socks5-server/releases/download/${hev_version}/hev-socks5-server-${hev_version}.tar.xz`
   - Update the prefetch loop (`external-storage.sh:1397–1401`):
     ```sh
     for hev_role in tproxy tunnel server; do
       if installer_hev_source_select "$hev_role"; then
         external_prefetch_add "$work" "$hev_digest" "$hev_url" "$hev_archive_max" || :
       fi
     done
     ```

2. **`d-i/debian/scripts/common/modules/offline-snapshot.sh`:**
   - Update `offline_selection_direct_artifacts()` (line 342):
     ```sh
     for hev_role in tproxy tunnel server; do
       installer_hev_source_select "$hev_role" || exit 1
       printf '%s|%s\n' "$hev_digest" "$hev_archive_max"
     done
     ```
   - Because all three roles (`tproxy`, `tunnel`, `server`) are always included on Forky desktop, offline cache snapshots remain complete even if `RUNTIME_PROXY_SERVER` is overridden per host.

3. **`d-i/debian/scripts/desktop/hev-source-build.py`:**
   - Line 17: extend `ENGINES`:
     ```python
     ENGINES = {"hev-socks5-tproxy", "hev-socks5-tunnel", "hev-socks5-server"}
     ```
   - **Mandatory Phase-1 Verification on `hev-socks5-server-2.15.0.tar.xz` and `hev-socks5-server-linux-x86_64`:**
     - Confirm release tarball layout (flat or single root `hev-socks5-server` / `hev-socks5-server-2.15.0` with `Makefile`), all submodules vendored (`third-part/yaml`, `third-part/hev-task-system`, `src/core` — zero network access required under `unshare --net`), compiled output path is `bin/hev-socks5-server`, and sizes fit within `hev_archive_max=16777216` / `hev_extracted_max=67108864`.
     - Confirm both the upstream binary and source-built binary pass `verify_program_headers()` (little-endian ELF64, `e_machine=62` amd64, no RWX `PT_LOAD`, no executable `PT_GNU_STACK`, static or glibc/musl `PT_INTERP`).

4. **`d-i/debian/scripts/late/security.sh`:**
   - `stage_target_native_hev_engines()` (lines 1942 and 2027): extend both loops to `for hev_role in tproxy tunnel server; do`.
     - Acquires/extracts/builds/verifies **all three** (`hev-socks5-tproxy`, `hev-socks5-tunnel`, `hev-socks5-server`) before atomically publishing any of them to `/usr/bin/hev-socks5-*` (`0755 root:root`, `ln -T` no-replace publication, `installer_target_ownership_record generated`).
   - `managed_network_initial_placeholder_map()` (lines 1805–1824):
     - Emit `MANAGED_NETWORK_PROXY_DRIVER=$(installer_runtime_proxy_server_driver)` (exact validated scalar: `hev-socks5-server` or `3proxy`).
     - Update the `awk` key allowlist and exact count check (`count != 19` instead of `count != 18`) to include `MANAGED_NETWORK_PROXY_DRIVER`.
   - `configure_target_fresh_managed_network()` (lines 2088–2125):
     - Stage `hooks/target/etc/labwc/managed-network/proxies.lua.tmpl` -> `$network_stage/config/proxies.lua.tmpl`.
     - Record target ownership as `template 0644` for `${DIR_ETC}/labwc/managed-network/proxies.lua`.

5. **`d-i/debian/scripts/late/stubby-config.py`:**
   - Update `NETWORK_SOURCES` (lines 246–249): replace `'proxies.lua'` with `'proxies.lua.tmpl'`.
   - Update `render_initial_network()` (lines 256–320):
     - Add `'MANAGED_NETWORK_PROXY_DRIVER'` to `required`.
     - Validate `values['MANAGED_NETWORK_PROXY_DRIVER'] in ('hev-socks5-server', '3proxy')` (raise `ValueError` otherwise).
     - Add `'MANAGED_NETWORK_PROXY_DRIVER': values['MANAGED_NETWORK_PROXY_DRIVER']` to `strings` so its quoted placeholder token in `proxies.lua.tmpl` is replaced cleanly with `"hev-socks5-server"` or `"3proxy"` and checked for exact count `== 1`.
   - `managed-network-validate --verify-schema2-candidate` then validates all 8 rendered files atomically before `renameat2(RENAME_NOREPLACE)` publishes `/etc/labwc/managed-network/`.

---

### 3.3 Schema-2 Configuration Contract (`proxies.lua.tmpl`)

Rename `d-i/debian/hooks/target/etc/labwc/managed-network/proxies.lua` to `d-i/debian/hooks/target/etc/labwc/managed-network/proxies.lua.tmpl` (still installed as `/etc/labwc/managed-network/proxies.lua`, preserving the exact 8-file `schema2_leaves` contract in `managed_network_eval.c:488` and `managed_network_generation.nim:118`).

**Rendered Structure:**
```lua
return {
    schema = 2,
    driver = "<rendered from MANAGED_NETWORK_PROXY_DRIVER: 'hev-socks5-server' or '3proxy'>",
    service = "local_socks5",
    defaults = {
        timeouts = {
            -- 3proxy second-based timeouts (retained for seamless driver switching)
            byte_short_seconds = 1,
            byte_long_seconds = 5,
            string_short_seconds = 30,
            string_long_seconds = 60,
            connection_short_seconds = 180,
            connection_long_seconds = 900,
            dns_seconds = 15,
            chain_seconds = 60,
            connect_seconds = 15,
            connectback_seconds = 5,
        },
        hev = {
            workers = 1,
            task_stack_size_bytes = 86016,
            tcp_buffer_bytes = 65536,
            udp_receive_buffer_bytes = 1048576,
            udp_copy_buffers = 10,
            udp_mode = "udp",
            connect_ms = 10000,
            tcp_idle_ms = 300000,
            udp_new_session_timeout_ms = 10000,
            udp_idle_ms = 60000,
            log_level = "warn",
        },
        logging = {
            connection_summaries = false,
        },
    },
    services = {
        local_socks5 = {
            enabled = true,
            protocol = "socks5",
            listen = {
                address = "127.0.0.1",
                port = 3129,
            },
            authentication = "username_password",
        },
        local_http = {
            enabled = false,
            protocol = "http",
            listen = {
                address = "127.0.0.1",
                port = 3128,
            },
            authentication = "username_password",
        },
    },
}
```

*(Note: in the actual `.tmpl` file, use the exact installer placeholder token `MANAGED_NETWORK_PROXY_DRIVER` wrapped in double-underscore installer placeholder syntax, and never include raw placeholder prefixes in comments.)*

**Strict Schema-2 Semantic Rules in `parseProxyCatalog()` (`managed_network_proxy.nim`):**
1. Add `ProxyDriver* = enum pd3proxy, pdHevServer` and `ProxyUdpMode* = enum pumUdp, pumTcp` and `HevServerOptions* = object`.
2. Parse `driver` via `enumField(node, "driver", path, ["3proxy", "hev-socks5-server"])`.
3. `defaults.hev` is optional in `shape(d, ...)` when `driver == pd3proxy` (populated with canonical defaults if omitted by legacy test fixtures) and **validated strictly** when present (and required when `driver == pdHevServer`):
   - `workers`: `1..1` (single-listener invariant — see Section 3.4.4; reject `> 1` unless multi-listener cookie sets are explicitly implemented).
   - `task_stack_size_bytes`: `8192..1048576` (default `86016` — `20480 + 65536`, matching upstream HEV low-memory/high-throughput formula).
   - `tcp_buffer_bytes`: `4096..16777216` (default `65536`).
   - `udp_receive_buffer_bytes`: `65536..16777216` (default `1048576`).
   - `udp_copy_buffers`: `1..1024` (default `10`).
   - `udp_mode`: `["udp", "tcp"]` (default `"udp"`). Reject `udp_mode == "tcp"` if `driver == pd3proxy` (3proxy does not implement HEV `FWD UDP`).
   - `connect_ms`, `tcp_idle_ms`, `udp_new_session_timeout_ms`, `udp_idle_ms`: `1..86400000`.
   - `log_level`: `["debug", "info", "warn", "error"]`.
4. **Fail-Closed Driver Capability Checks:**
   - **HTTP CONNECT (`local_http`):** `hev-socks5-server` does **not** implement HTTP/HTTPS CONNECT. If `result.driver == pdHevServer` and any service has `enabled == true and protocol == ppHttp`, reject immediately in `parseProxyCatalog()` (and double-check in `selectedAdminHttp()` / `stageAdminHttpProxy()`).
   - **External Proxy Chaining (`service.external.enabled == true`):** Audit all consumers of `external.enabled` in `managed_veth_broker.nim` and `managed_network_proxy.nim`. If external upstream chaining relies on `3proxy` `parent` directives, reject `service.external.enabled == true` when `driver == pdHevServer`.
5. **Generation Reload Equivalence (`managed_network_generation.nim:3009` and `4427`):**
   - Update `equivalentEffective()` (line 3009) so changing `proxy.driver` OR `proxy.hevServer` forces a full generation replacement of active private proxy instances (never silently keeping a running `3proxy` instance after switching `proxies.lua` to `hev-socks5-server`, or vice versa!).
   - Update `ikAdminProxy` equivalence (line 4427) to also compare `previous.proxy.driver == current.proxy.driver`.

---

### 3.4 Deep Network Architecture Audit: Achieving 100% TCP & UDP Compatibility with `hev-socks5-server` `2.15.0`

Our line-by-line audit of `managed_network_cgroup.bpf.c`, `managed_network_bpf_abi.h`, `managed_network_bpf_loader.c`, `managed_network_bpf.nim`, `managed_network_service_owner.nim`, `managed_network_proxy.nim`, `managed_network_proxy_owner.nim`, `managed_network_firewall.nim`, `managed_network_dns_nft.nim`, and `managed_veth_broker.nim` uncovered **FIVE critical architectural points** that MUST all be addressed coherently for `hev-socks5-server` to work reliably with full TCP + UDP and zero security regressions.

#### 3.4.1 Critical Finding #1: `hev-socks5-server` Dual-Stack `AF_INET6` (`::ffff:127.0.0.1`) vs Native IPv4-Only Guards

`hev-socks5-server` / `hev-socks5-core` creates sockets with `AF_INET6` + `IPV6_V6ONLY=0` and IPv4-mapped addresses (`::ffff:127.0.0.1`) even when configured with `listen-address: '127.0.0.1'` and `udp-listen-address: '127.0.0.1'`. (Phase-1 verification against `2.15.0` `src/hev-socks5-server.c` and `src/core/src/hev-socks5-server.c` will confirm exact socket family for TCP listen, UDP ASSOCIATE relay, and outbound sockets.)

Currently, **ALL FOUR** enforcement layers hard-reject `AF_INET6` mapped `::ffff:127.0.0.1` for `MN_PRIVATE_PROXY`:

1. **eBPF Socket Creation & Family Bitmask (`managed_network_bpf.nim:573` + `managed_network_cgroup.bpf.c:628`):**
   - In `privateServiceBpfSpec()` (`managed_network_bpf.nim:573`):
     ```nim
     result.value = outboundValue(projection, true, role != privateProbeRole and ingress.ipv6Ready)
     ```
   - On an **IPv4-only** profile (`ipv4Ready == true`, `ipv6Ready == false`), `o->families` is `1` (`MN_INET` only — bit 1 for `MN_INET6` is `0`)!
   - If `hev-socks5-server` calls `socket(AF_INET6, SOCK_STREAM/SOCK_DGRAM, ...)` with `IPV6_V6ONLY=0` to serve `::ffff:127.0.0.1` and outbound `::ffff:<ipv4>`, **`mn_create` (`cgroup/sock_create`) will deny socket creation with `EPERM`!**
   - **Fix (Strict, Least-Privilege, No IPv6 Leak):**
     - When `driver == pdHevServer` and `role == privateProxyRole` on an IPv4-only profile (`ipv6Ready == false`):
       - Still keep `projection` strictly IPv4-only (zero native IPv6 rows in `mn_addresses` / `mn_ports`, so native IPv6 `connect6`/`sendmsg6`/`egress` ALWAYS fail closed in `tuple()`!).
       - Permit `AF_INET6` socket creation for `MN_PRIVATE_PROXY` (`o->families |= 2`, OR better: introduce a dedicated flag bit in `o->related_errors` or `o->listener_channels` — e.g., `MN_PROXY_MAPPED_V4_LOOPBACK` — so `mn_create` allows `AF_INET6` TCP/UDP sockets strictly for `pdHevServer` while keeping `selected(o, MN_INET6, ...)` closed for native IPv6 destinations unless `ipv6Ready == true`!).
       - **Verify `mn_sockopt` (`managed_network_cgroup.bpf.c:892`):** `IPV6_V6ONLY` is already permitted! Ensure `SO_REUSEADDR` and `SO_REUSEPORT` remain permitted for `MN_PRIVATE_PROXY` (already allowed when `o->host_local == 0`).

2. **eBPF Loopback Bind, Post-Bind, Release, Address-Check, and Packet Hooks (`managed_network_cgroup.bpf.c` + `managed_network_bpf_loader.c`):**
   - Add an inline helper `private_loopback4_mapped6(const __u32 ip[4])`:
     ```c
     static __always_inline int private_loopback4_mapped6(const __u32 ip[4])
     {
         return !ip[0] && !ip[1] && ip[2] == bpf_htonl(0x0000ffffU) &&
                ip[3] == bpf_htonl(0x7f000001U);
     }
     ```
   - **`mn_bind6` (line 746):** Currently rejects every private role except `MN_PRIVATE_TPROXY`! Extend strictly for `role == MN_PRIVATE_PROXY` when `private_loopback4_mapped6(ip)`:
     - Allow TCP bind on `::ffff:127.0.0.1` ONLY when `port == private_listener_port(o)`.
     - Allow UDP bind on `::ffff:127.0.0.1` ONLY when `private_channel(o, IPPROTO_UDP) && !port` (ephemeral `port == 0` for `UDP ASSOCIATE`).
     - Still **deny** `::`, `::1`, `::ffff:0.0.0.0`, or any non-loopback IPv6 bind!
   - **`mn_post6` (line 790):** Mirror `mn_post4` (lines 760–789) strictly for `role == MN_PRIVATE_PROXY && sk->protocol == IPPROTO_UDP && private_loopback4_mapped6(ip) && private_channel(o, IPPROTO_UDP)`: register `mn_live_relay_pending((__u16)sk->src_port)` on `row->listener_receipt` and publish `MN_RELAY_PORT_PROTO` (`mn_relay_port_key(id, sk->src_port)`).
   - **`mn_release` (line 679):** Change `if(row.protocol==IPPROTO_UDP && row.family==MN_INET)` to `if(row.protocol==IPPROTO_UDP && (row.family==MN_INET || row.family==MN_INET6))` so `MN_RELAY_PORT_PROTO` is always cleaned up on close for `AF_INET6`-mapped proxy UDP sockets too (zero stale port-key leaks!).
   - **`private_startup_relay` (line 274) & `private_live_relay` (line 289):**
     - For `role == MN_PRIVATE_PROXY`, accept `row->family == MN_INET || row->family == MN_INET6` (still checking exact `row->cgroup == id`, `same_scope`, `row->protocol == IPPROTO_UDP`, and exact cookie/port receipt).
   - **`address_check` (lines 568–577):**
     - When `role == MN_PRIVATE_PROXY` and `ctx->sk->family == MN_INET6`, verify `private_loopback4_mapped6(ctx->sk->src_ip6)` and `!ctx->sk->dst_port && !(dst_ip6[0]|dst_ip6[1]|dst_ip6[2]|dst_ip6[3])` before delegating to `private_startup_relay` / `private_live_relay`.
   - **`private_packet_allowed` (lines 1068–1077) & `private_proxy_loopback_packet` (lines 292–307):**
     - On `cgroup_skb/ingress` and `cgroup_skb/egress`, the IP packet header is IPv4 (`family == MN_INET`, `127.0.0.1`), while `skb->family` on a dual-stack socket is `MN_INET6` with `skb->local_ip6 == ::ffff:127.0.0.1` and `skb->remote_ip6 == ::ffff:127.0.0.1` (or `::` if unconnected)!
     - Update both helpers for `role == MN_PRIVATE_PROXY` to verify exact `skb->family == MN_INET && skb->local_ip4 == 127.0.0.1` **OR** `skb->family == MN_INET6 && private_loopback4_mapped6(skb->local_ip6)` (and matching remote loopback / unconnected zero check).
   - **`managed_network_bpf_loader.c` (`mn_bpf_set_live_relay` line 552) & `managed_network_bpf.nim` (`publishStartupProbeRelay:1407`, `publishLiveRelay:1460`):**
     - Allow `row.family == AF_INET || row.family == AF_INET6` for the proxy's `relayCookie` (keeping `AF_INET`-only for `probe` and `engine` if they bind native IPv4; or passing the observed socket family from `SOCK_DIAG` so `privateUdpCookieRaw` checks the exact verified family!).
   - **`managed_network_bpf_abi.h` (`mn_socket_listener_port_valid` line 388):**
     - `MN_RELAY_PORT_PROTO` uses `family == 2` as its sentinel (unchanged), and UDP rows already allow `row->family == 2 || row->family == 10`.

3. **Kernel `NETLINK_SOCK_DIAG` Verification (`managed_network_service_owner.nim`):**
   - Currently, `ms_native4_classify` (line 1726), `ms_startup_inventory_row` (line 1951), and `ms_control_pair_row` (line 2005) **reject** `AF_INET6` mapped `::ffff:127.0.0.1`.
   - **CRITICAL SECURITY RULE:** Do **NOT** weaken `ms_native4_classify` globally (DNS, host listeners, and `3proxy` must keep rejecting mapped sockets!).
   - Instead, introduce a strictly scoped `allow_mapped_v4` parameter (only `1` when `catalog.driver == pdHevServer` and inspecting the `labwc-mn-proxy` cgroup):
     - In `ms_owned_proxy_loopback_socket` (used for `labwc-mn-proxy` TCP listener & UDP relay socket): when `allow_mapped_v4 == 1`, accept **either** exact `AF_INET 127.0.0.1` **or** exact `AF_INET6 ::ffff:127.0.0.1` (with `INET_DIAG_SKV6ONLY == 0`), still rejecting `::`, `0.0.0.0`, `::1`, `::ffff:0.0.0.0`, wrong `uid`, wrong `cgroup`, or wrong socket options (`transparent`/`freebind`/`hdrincl`/`bind_address_no_port`), and still enforcing `*matched == 1` across `AF_INET` + `AF_INET6` combined!
     - In `ms_startup_inventory_row`: when `allow_mapped_v4 == 1`, accept `d->idiag_family == AF_INET6` ONLY if `d->id.idiag_src` is exact `::ffff:127.0.0.1` and `d->id.idiag_dst` is all-zero.
     - In `ms_control_pair_row`: when `allow_mapped_v4 == 1`, allow `side == 1` (proxy's accepted TCP socket) to be `AF_INET6` ONLY if `idiag_src == ::ffff:127.0.0.1` AND `idiag_dst == ::ffff:127.0.0.1` (keeping `side == 0` probe socket strictly native `AF_INET`).
   - Also return the observed `socketFamily` (`AF_INET` or `AF_INET6`) from relay verification so `publishStartupProbeRelay` / `publishLiveRelay` checks the exact matching family in `mn_socket_ids`!

4. **SOCKS5 Probe Reply Parsing (`managed_network_proxy.nim`):**
   - Pass `driver: ProxyDriver` into `beginSocksFlowProbe()`.
   - **`sfAssociate` (`acceptSocksTail` line 1094):**
     - For `pd3proxy`: preserve exact `ATYP=1` (`127.0.0.1`) requirement.
     - For `pdHevServer`: accept `ATYP=1` (`127.0.0.1`) OR `ATYP=4` (`::ffff:127.0.0.1`, normalized via `normalizeAddress` to exact `127.0.0.1`). Reject any other IPv4/IPv6 address, wildcard, or zero port.
   - **`sfConnect` (`acceptSocksTail` lines 1074–1091 & `managed_network_proxy_owner.nim:777–788`):**
     - Inspect `hev-socks5-server` `2.15.0` `CONNECT` reply: if it returns the real outbound `getsockname()` tuple, existing `mp_tcp_connected` works unchanged.
     - If `2.15.0` returns `0.0.0.0:0` or `:: :0` (unspecified `BND.ADDR`/`BND.PORT`, which is legal under RFC 1928), accept it **only** for `pdHevServer` and verify outbound socket ownership via a new `mp_tcp_connected_by_owner(target, dport, proxyUid, proxyCgroup, deadline, &cookie)` in `managed_network_proxy_owner.nim`:
       - Scans `AF_INET` and `AF_INET6` `TCP_ESTABLISHED` sockets matching exact `(uid == proxyUid, cgroup == proxyCgroup, dst == target (or ::ffff:target), dport == targetPort, mark == 0, !transparent, !freebind, !hdrincl)`.
       - Requires `seen == 1` (unique outbound connection) and exact same `cookie` before AND after the 32-byte nonce echo. Zero relaxation of ownership security!

---

#### 3.4.2 Critical Finding #2: Live Runtime UDP Association Architecture (Closing the Live UDP Gap for BOTH `3proxy` and `hev-socks5-server`!)

**Audit Discovery (High Severity):**
During this audit, we discovered that while **startup qualification** UDP works via `ProbeRelayReceipt` + `startup_relay` nft set + `publishStartupProbeRelay()`, **live runtime UDP** between `hev-socks5-tproxy`/`hev-socks5-tunnel` and the private SOCKS5 server is currently incomplete in the codebase:
- `managed_network_bpf.nim:520` explicitly states: *"HEV roles stay closed for local UDP until a live association owner is implemented."*
- `managed_network_proxy_owner.nim:655` defines `admitLiveRelayAssociation()` and `managed_network_bpf.nim:1443` defines `publishLiveRelay()`, and `mn_post4` (`managed_network_cgroup.bpf.c:760–789`) registers proxy UDP sockets with `MN_LIVE_RELAY_PENDING_BIT` + `MN_RELAY_PORT_PROTO`, **but `managed_veth_broker.nim` never invokes `admitLiveRelayAssociation()`, AND `managed_network_cgroup.bpf.c` never promotes `MN_LIVE_RELAY_PENDING_BIT` to `MN_LIVE_RELAY_BIT`, AND E-namespace nftables (`managed_network_dns_nft.nim`) must be checked for live loopback UDP rules!**

**Complete, Performance-Oriented Dual Solution for Live UDP:**

1. **Primary / Universal Live RFC 1928 `UDP ASSOCIATE` (`udp_mode = "udp"`) — Works for BOTH `hev-socks5-server` AND `3proxy`:**
   - **Audit `managed_network_dns_nft.nim` & `managed_network_generation.nim` (`2340–2580`) first:** Verify what nftables rules govern `lo` inside private namespace `E` for `proxy` <-> `engine` UDP (`udp sport/dport` with `meta skuid` / `socket cgroupv2`). If E-namespace `lo` only permits `startup_relay` set entries (which are flushed after startup qualification!), add an exact `lo` rule in namespace `E` permitting IPv4 loopback UDP strictly between `labwc-mn-proxy` (in `scopes.proxy.path`) and the exact active UDP engine leaves (`scopes.engines[i].path` with `labwc-mn-tproxy` / `labwc-mn-tunnel` UIDs), bounded by `ct state new` rate/limit quotas — while cgroup BPF enforces exact 1-to-1 socket-cookie pairing!
   - **Complete the Live Relay Cookie Pairing Path (Two Options — Evaluate & Implement the Cleaner Event-Driven Path):**
     - **Option 1 (Zero-Latency, Event-Driven In-Kernel Exact Cookie Pairing — Preferred for Performance & Simplicity):**
       - Look at what is **already in place**:
         1. `bindPrivateEngineProxy()` (`managed_network_bpf.nim:1426`) ALREADY pins `(proxy_cg_id, proxy_scope)` into `engine->congestion[0..15]` while the engine's BPF gate is closed!
         2. `mn_post4` (and new `mn_post6` for `::ffff:127.0.0.1`) ALREADY records `MN_LIVE_RELAY_PENDING_BIT` on the proxy's ephemeral loopback UDP relay socket AND publishes `mn_relay_port_key(proxy_cg, relay_port) -> proxy_relay_cookie` into `mn_socket_ids`!
         3. The proxy's ephemeral loopback UDP socket was ONLY created because the engine authenticated via RFC 1929 over TCP (`127.0.0.1:3129`) and sent `UDP ASSOCIATE`, and NO other process exists in namespace `E` besides this instance's pinned proxy and its pinned engines!
       - **Exact Atomic Handshake in `managed_network_cgroup.bpf.c` (`address_check` on `MN_PRIVATE_TPROXY` / `MN_PRIVATE_TUNNEL` `sendmsg4` to `127.0.0.1:relay_port`):**
         - If `private_live_relay(...)` already matches, fast-path return `1` (O(1) single hash lookup).
         - Otherwise, if `!connecting && !receiving` (engine's first `sendto`/`sendmsg` to `127.0.0.1:relay_port`) and `engine_row->listener_receipt == 0`:
           1. Read pinned `(proxy_cg, proxy_scope)` from `o->congestion[0..15]` and look up `proxy_owner = owner(proxy_cg)`. Verify `proxy_owner` is open, `MN_PRIVATE_PROXY`, `UDP` channel enabled, and `same_scope(proxy_owner->scope, proxy_scope)`.
           2. Look up `port_key = mn_relay_port_key(proxy_cg, relay_port)` in `mn_socket_ids`. Verify `reg->protocol == MN_RELAY_PORT_PROTO && reg->cgroup == proxy_cg && same_scope(reg->scope, proxy_scope)`.
           3. Look up `proxy_cookie = reg->listener_receipt` in `mn_socket_ids`. Verify `proxy_row->cgroup == proxy_cg && same_scope(proxy_row->scope, proxy_scope) && proxy_row->protocol == IPPROTO_UDP` and `mn_live_relay_pending_port(proxy_row->listener_receipt) == relay_port`.
           4. Atomically claim the proxy socket via `__sync_val_compare_and_swap(&proxy_row->listener_receipt, pending, mn_live_relay_receipt(relay_port, engine_local_port, 1))`! Because it's a single atomic CAS from `PENDING` -> `LIVE`, **no second socket can ever hijack or double-pair that relay socket!**
           5. Atomically stamp `&engine_row->listener_receipt` via CAS `0 -> mn_live_relay_receipt(engine_local_port, relay_port, 1)` (if that fails, revert proxy CAS and deny!).
           6. Both `mn_send4`/`mn_recv4`/`mn_send6`/`mn_recv6`/`mn_egress`/`mn_ingress` now pass `private_live_relay` in O(1) for the entire lifetime of that UDP association, and `mn_release` automatically deletes both cookies and `port_key` when either socket closes!
         - **Note on Security Contract:** Update the comment in `managed_network_cgroup.bpf.c:278` and `managed_network_bpf.nim:520` clearly documenting why this is strictly scoped: only the broker-pinned `proxy_cg` + `proxy_scope` (written while closed by `bindPrivateEngineProxy`) can supply a `PENDING` loopback relay cookie, each `PENDING` relay cookie can be claimed **at most once** by an atomic CAS, and it never weakens destination ACLs (outbound WAN/LAN UDP from `labwc-mn-proxy` is still independently enforced per-packet by BPF `mn_addresses`/`mn_ports` AND E-namespace nftables!).
     - **Option 2 (Alternative: `BPF_MAP_TYPE_RINGBUF` Notification -> Broker `admitLiveRelayAssociation()`):**
       - Only if strict userspace control-stream `INET_DIAG` verification per live UDP association is mandatory over Option 1; note this adds latency and packet drop on first datagram (UDP has no automatic retry at socket layer unlike TCP SYN!), which degrades DNS/QUIC/WebRTC first-packet latency. **Option 1 is decisively superior for UDP performance and reliability.**

2. **High-Performance `hev-socks5-server` Native `FWD UDP` Mode (`udp_mode = "tcp"`, `CMD=0x04` — Optional Optimization for `driver == "hev-socks5-server"`):**
   - `hev-socks5-tproxy` (`2.15.0`), `hev-socks5-tunnel` (`2.21.0`), AND `hev-socks5-server` (`2.15.0`) all natively implement HEV `FWD UDP` (`socks5.udp: 'tcp'`).
   - **How it works:**
     - Between HEV client and `hev-socks5-server` on private namespace `lo` (`127.0.0.1:3129`), each UDP session opens a dedicated authenticated TCP stream on `lo` (64 KiB MTU, ~10 µs RTT, 0% packet loss, zero cross-flow HoL blocking) and sends `CMD=0x04` (`FWD UDP`) instead of `CMD=0x03` (`UDP ASSOCIATE`).
     - **`hev-socks5-server` still transmits and receives native `SOCK_DGRAM` UDP packets on the external interface** (still 100% subject to `labwc-mn-proxy` BPF destination ACLs, socket quotas, rate limits, and E-namespace nftables!).
     - Eliminates loopback UDP relay sockets completely (saves 2 FDs + `bind()` + BPF relay pairing per UDP flow).
   - **If enabling `udp_mode = "tcp"` support:**
     - Pass `udpMode: ProxyUdpMode` into `mn_secret_render()` so `afHev` emits `udp: 'udp'` (when `pumUdp`) or `udp: 'tcp'` (when `pumTcp`, valid ONLY when `catalog.driver == pdHevServer`).
     - Extend `SocksFlowProbe` (`managed_network_proxy.nim`) with `sfFwdUdp` (`CMD=0x04` qualification over the authenticated control socket with 2-byte length + RFC 1928 UDP header + 32-byte nonce echo) so startup qualification still proves live end-to-end UDP forwarding through `hev-socks5-server`!
     - Keep `udp_mode = "udp"` as the default in `proxies.lua.tmpl` until `udp_mode = "tcp"` is explicitly opted into by the operator, guaranteeing full RFC 1928 parity out of the box.

---

#### 3.4.3 Critical Finding #3: `hev-socks5-server` `2.15.0` Authentication Config (`auth: file:` vs Inline `auth: username/password`)

Upstream `hev-socks5-server` `2.15.0` documents multi-user file authentication (`auth:\n  file: <path>` with `USERNAME PASSWORD [MARK]` lines) and historically supported inline `auth:\n  username:\n  password:`.

**Mandatory Phase-1 Check:** Inspect `src/hev-config.c` in `hev-socks5-server-2.15.0.tar.xz` (or GitHub tag `2.15.0`):

- **Branch A — If `2.15.0` `src/hev-config.c` supports inline `auth: username: / password:`:**
  - Single sealed `memfd` (`/proc/self/fd/3`) — zero changes to `ms_spawn` FD layout!
  - Add `afHevServer` to `AuthFragment* = enum afProxy, afHev, afHevServer` in `managed_network_proxy.nim`.
  - Extend `mn_secret_render()` (lines 536–549) with `kind == 2`:
    ```c
    else if (kind == 2)
        n = snprintf(out, cap, "auth:\n  username: '%s'\n  password: '%s'\n", user, pass);
    ```

- **Branch B — If `2.15.0` `src/hev-config.c` ONLY supports `auth: file:` (Highly Likely — Verify in Phase 1!):**
  - **Zero-Disk Sealed Dual-Memfd Design (Zero Security Compromise):**
    1. Allocate a second sealed `memfd` via `mn_config_open_named("managed-network-auth")` (`MFD_CLOEXEC|MFD_ALLOW_SEALING`, `0400`, `F_SEAL_SEAL|F_SEAL_SHRINK|F_SEAL_GROW|F_SEAL_WRITE`) owned by `uid:gid` (via `ms_config(auth_fd, uid, gid)` inside `ms_spawn`).
    2. Stream exact line `<32-hex-user> <64-hex-pass>\n` (confirm space-delimited vs colon-delimited format in `2.15.0` `src/hev-socks5-authenticator.c`! Upstream `README.md` shows `jerry pass 1a`, i.e., **space-separated**, optional hex `MARK` omitted so outbound mark stays `0`!).
    3. Main YAML config on FD `3` references:
       ```yaml
       auth:
         file: '/proc/self/fd/4'
       ```
    4. Extend `ms_spawn()` (`managed_network_service_owner.nim:877–914`) with `int auth_cfg` (`-1` for all roles except `srHevProxy` when dual-memfd is active):
       - Validate `auth_cfg == -1` unless `role == srHevProxy` (fail closed!).
       - When `auth_cfg >= 3`: validate `ms_config(auth_cfg, uid, gid)`, dup `cfg -> 3` (no `O_CLOEXEC`), `auth_cfg -> 4` (no `O_CLOEXEC`), `bin -> 5` (`O_CLOEXEC`), `err -> 6` (`O_CLOEXEC`), `close_range(7, ~0U, 0)`, and `execveat(5, "", argv, env, AT_EMPTY_PATH)`!
       - Close parent `auth_cfg` in `finally:` immediately after `startService()` returns.
    5. Grant exact least-privilege AppArmor rules in `profile app-veth-hev-server`:
       ```apparmor
       owner "/memfd:managed-network-auth{, (deleted)}" r,
       owner @{PROC}/@{pid}/fd/4 r,
       ```
    - **Confirm `/proc/self/fd/4` readability by `hev-socks5-server`:** Since `auth_cfg` is a `memfd` chowned to `uid:gid` with mode `0400` and `lseek(0, SEEK_SET)`, `fopen("/proc/self/fd/4", "r")` works cleanly inside `hev-socks5-server` even with `PR_SET_DUMPABLE=0` (verify in Phase 1 / operator test whether `hev-socks5-server` opens `/proc/self/fd/4` cleanly under `PR_SET_DUMPABLE=0` — on Linux, `/proc/self/fd/N` for a process's own inherited FD is owned by `root:root` when `dumpable=0` yet readable by the process itself via `proc_fd_permission` / `ptrace_may_access(PTRACE_MODE_READ_FSCREDS)`, which is already how `/proc/self/fd/3` works for `3proxy`, `hev-socks5-tproxy`, and `hev-socks5-tunnel`!).

**Complete `hev-socks5-server` YAML Rendered into FD 3 (`withHevServerConfig`):**
```yaml
main:
  workers: 1
  port: 3129
  listen-address: '127.0.0.1'
  listen-ipv6-only: false
  udp-port: 0
  udp-listen-address: '127.0.0.1'
  bind-address: ''
  bind-interface: ''
  domain-address-type: unspec
auth:
  # Branch A: username/password  OR  Branch B: file: '/proc/self/fd/4'
misc:
  task-stack-size: 86016
  tcp-buffer-size: 65536
  udp-recv-buffer-size: 1048576
  udp-copy-buffer-nums: 10
  connect-timeout: 10000
  tcp-read-write-timeout: 300000
  udp-new-timeout: 10000
  udp-read-write-timeout: 60000
  log-file: stderr
  log-level: warn
  limit-nofile: <nofile>
```
*(Verify every key name against `2.15.0` `src/hev-config.c` in Phase 1 — e.g., confirm whether `bind-address-v4`/`bind-address-v6` replaced `bind-address`, whether `udp-recv-buffer-size` / `udp-copy-buffer-nums` / `tcp-buffer-size` / `udp-new-timeout` are valid in `hev-socks5-server` `2.15.0` vs only `hev-socks5-tunnel`, and omit any key not parsed by `hev-socks5-server` `2.15.0`! Never emit `pid-file`, `mark`, or `udp-public-address-*`.)*

---

#### 3.4.4 Critical Finding #4: Resource Accounting, Thread Model & `pids.max`

- **`3proxy` (`pd3proxy`):** Thread-per-connection architecture (`pthread_create` per accepted session). Requires `hardTasks: int(total) + 16` (`managed_network_proxy_owner.nim:1045`).
- **`hev-socks5-server` (`pdHevServer`):** Event-driven `epoll` + `hev-task-system` stackful coroutines!
  - OS thread count = `workers` (1 leader thread + `workers - 1` pthreads; zero per-session OS threads).
  - With `workers = 1` (single TCP listener cookie invariant, matching `mp_control_receipt.listener_cookie` and `verifyPrivateProxyListeners`), `hev-socks5-server` runs in **1 OS thread** while multiplexing thousands of concurrent TCP & UDP flows!
  - In `allocatePrivateServices()` (`managed_network_proxy_owner.nim:1045`):
    - For `pd3proxy`: keep `hardTasks: int(total) + 16`.
    - For `pdHevServer`: set `hardTasks: max(8, candidate.proxy.hevServer.workers + 4)` (e.g., `8` for `workers = 1`), giving a tight `pids.max` ceiling while leaving safe headroom for libc/signal internals, and keeping `workers: 0` in `ServiceAllocation` so proxy leaf CPU affinity/accounting stays uniform with `proxyAllocation.workers == 0` invariants (lines 971, 1142).
  - `nofile`: retain `64 + 5 * total` for both drivers (covers TCP + UDP sockets + epoll/eventfds cleanly), and pass `nofile` into `misc.limit-nofile`.
  - `memoryBytes`: same page-aligned partition from the lease's reserved pool; note `hev-socks5-server`'s coroutine stack (`task-stack-size: 86016` = 84 KiB per active session) fits comfortably inside the standard/interactive/high_concurrency memory budgets.

---

#### 3.4.5 Critical Finding #5: Security, ACL, DNS Isolation, Service Role & Dedicated AppArmor Profile

1. **Zero DNS Escape & Independent Firewall Enforcement (`hev-socks5-server` has no `fakeresolve` or built-in ACL):**
   - `managed_network_proxy_owner.nim` continues compiling `instance.acl = compileCandidateProxyAcl(...)` identically for both drivers — `instance.acl` feeds **both** `privateServiceBpfSpecs()` (cgroup BPF LPM tries for `labwc-mn-proxy`) **and** `privateProxyOutbound()` (namespace `E` nftables egress rules).
   - Verify in `managed_network_firewall.nim` and `managed_network_bpf.nim` that `labwc-mn-proxy` cannot reach `127.0.0.1:53`, `::1:53`, `127.0.0.53:53`, or external TCP/UDP ports 53/853 unless explicitly allowed by `firewall.lua`.
   - In `profile app-veth-hev-server`, **omit** `/etc/resolv.conf`, `/etc/hosts`, `/etc/nsswitch.conf`, and `/run/systemd/resolve/*` (unlike `app-veth-dns-tls`), so even if an `ATYP=3` (domain name) SOCKS5 request were ever crafted, glibc/musl DNS resolution inside `hev-socks5-server` fails closed at both AppArmor and BPF/nftables boundaries.
   - Note: `hev-socks5-tproxy` and `hev-socks5-tunnel` intercept L3/L4 packets (raw numeric IPs, never hostnames) and always send `ATYP=1` (IPv4) or `ATYP=4` (IPv6) — never `ATYP=3`.

2. **Dedicated Service Role (`managed_network_service_owner.nim`):**
   - Extend `ServiceRole* = enum srProxy, srHevProxy, srTproxy, srTunnel, srResolver, srCache`.
   - Update:
     - `serviceProfile(srHevProxy)` -> `"app-veth-hev-server"`
     - `serviceArguments(srHevProxy)` -> `@["hev-socks5-server", "/proc/self/fd/3"]`
     - `privateServiceExecutable(srHevProxy)` -> `"__INSTALLER_PATH_DIR_USR__/bin/hev-socks5-server"`
     - Update ALL `role in {srProxy, srTproxy, srTunnel}` and `role in {srProxy, srTunnel}` guards (`managed_network_service_owner.nim:2822, 2824, 3112`) to include `srHevProxy` with **zero capabilities (`caps = 0`)**.
     - Keep `startHostAdminProxy()` strictly on `srProxy` (`3proxy`) and keep `hostDns` check (`line 3092`) excluding `srHevProxy`.
   - Update `managed_network_proxy_owner.nim`:
     - In `startProxy()` (line 1452): select `let role = if instance.catalog.driver == pdHevServer: srHevProxy else: srProxy`.
     - Keep `privateServiceLayout()` cgroup tag (`srProxy`, ordinal `0`) OR align tag consistently across `privateServiceIntents()` and crash recovery (keeping cgroup tag `mn-<tx>-<res>-srproxy-0` for the private proxy slot avoids changing `managed_network_generation.nim` / nftables cgroup path matchers!). **Confirm in `managed_network_generation.nim` where `srproxy` tag is referenced!**

3. **Dedicated AppArmor Profile (`d-i/debian/hooks/target/etc/apparmor.d/desktop/app-veth.tmpl`):**
   - Inside `profile app-veth-native`:
     - Line 113: add `__INSTALLER_PATH_DIR_USR__/bin/hev-socks5-server rPx -> app-veth-hev-server,`
     - Lines 262, 266, 267: add `app-veth-hev-server` to `ptrace (read) peer={...}` and `signal (send/receive) ... peer={...}`.
   - Add `profile app-veth-hev-server` immediately after `profile app-veth-private-proxy` (line 303):
     ```apparmor
     profile app-veth-hev-server flags=(attach_disconnected, mediate_deleted) {
       #include <abstractions/base>
       __INSTALLER_PATH_DIR_USR__/bin/hev-socks5-server mr,
       owner "/memfd:managed-network-config{, (deleted)}" r,
       owner @{PROC}/@{pid}/fd/3 r,
       __INSTALLER_PATH_DIR_DEV__/null rw,
       network inet stream,
       network inet dgram,
       network inet6 stream,
       network inet6 dgram,
       ptrace (readby) peer=app-veth-native,
       signal (receive) set=(term,kill) peer=app-veth-native,
       signal (send) set=(chld) peer=app-veth-native,
     }
     ```
     *(If Phase-1 verification selects Branch B dual-memfd auth, also include `owner "/memfd:managed-network-auth{, (deleted)}" r,` and `owner @{PROC}/@{pid}/fd/4 r,`.)*
   - Note: `app-veth` is already `enforce required app-veth -` in `d-i/debian/hooks/target/etc/apparmor/desktop/modes.conf.tmpl:54`, so `app-veth-hev-server` is automatically enforced with zero changes needed to `modes.conf.tmpl`!

4. **Firstboot Validation & Diagnostics:**
   - **`d-i/debian/scripts/firstboot/04-validation.sh.tmpl`:**
     - Around line 1470 (`desktop-proxy-policy-metadata`): verify `[ -x __INSTALLER_PATH_DIR_USR_BIN__/hev-socks5-server ]` AND `[ -x __INSTALLER_PATH_DIR_USR_BIN__/3proxy ]` AND verify `/etc/labwc/managed-network/proxies.lua` exists with mode `0644 root:root` and passes `managed-network-validate --check`.
     - Around line 2245 (`desktop_command` loop): add `hev-socks5-server`, `hev-socks5-tproxy`, and `hev-socks5-tunnel` alongside `3proxy` (keeping `3proxy` since both binaries remain installed!).
   - **`d-i/debian/hooks/target/usr/local/libexec/common/debugsys.py.tmpl`:**
     - Line 825 (`exe != '.../3proxy'` and `MANAGED_PROXY_LABELS`): update to accept `('__INSTALLER_PATH_DIR_USR__/bin/3proxy', '__INSTALLER_PATH_DIR_USR__/bin/hev-socks5-server')` and include `'app-veth-hev-server (enforce)'` / `'app-veth-hev-server'` in `MANAGED_PROXY_LABELS`!
     - Line 1153 (`['ps', '-C', '3proxy', '-o', 'pid=']`): update to `['ps', '-C', '3proxy,hev-socks5-server', '-o', 'pid=']` so `debugsys` collects private proxy TCP/network counters regardless of which `RUNTIME_PROXY_SERVER` is active!

---

## 4. Phased Implementation Plan & Exact File Ownership

### Phase 1 — Upstream & Codebase Pre-Implementation Verification (Read-Only Gate)
1. **Verify `hev-socks5-server` `2.15.0` exact C source (`heiher/hev-socks5-server` tag `2.15.0` + bundled `hev-socks5-core`):**
   - `conf/main.yml` and `src/hev-config.c`: exact YAML section/key names (`main`, `auth`, `misc`), inline `auth: username/password` vs `auth: file:` (Branch A vs Branch B), and exact auth file line delimiter (`<user> <pass>\n` vs `<user>:<pass>`).
   - `src/hev-socks5-server.c`, `src/hev-socks5-session.c`, `src/core/src/hev-socks5-server.c`, `src/core/src/hev-socks5-udp.c`:
     - Socket family used for TCP listen and `UDP ASSOCIATE` relay (`AF_INET` vs `AF_INET6` + `IPV6_V6ONLY=0`).
     - Whether `UDP ASSOCIATE` relay socket stays unconnected or calls `connect()`.
     - Exact `BND.ADDR`/`BND.PORT` returned on `CONNECT` (`getsockname()` vs `0.0.0.0:0`/`:::0`) and `UDP ASSOCIATE` (`ATYP=1` vs `ATYP=4 ::ffff:127.0.0.1`).
     - Exact RFC 1929 auth failure reply bytes (`[5, 255]` for no-auth, `[1, non-zero]` for wrong password).
     - `Makefile` offline build requirements (vendored `third-part/yaml`, `third-part/hev-task-system`, `src/core`) and output binary path (`bin/hev-socks5-server`).
2. **Audit remaining uninspected sections of the repository:**
   - `d-i/debian/scripts/native/networking/managed_network_dns_nft.nim` (exact E-namespace `lo` rules for live proxy <-> engine UDP and `startup_relay` set lifecycle).
   - `d-i/debian/scripts/native/networking/managed_network_generation.nim` (`2340–2580` for E-namespace cgroup path matchers and `candidateLiteralSelfTest` / `privateStartupPolicySelfTest`).
   - `d-i/debian/scripts/native/networking/managed_veth_broker.nim` (`external.enabled` consumers, `verifyPrivateProbeRelayOwner`, `privateStartupSocketsState`).
   - `tools/themes.py`, `d-i/debian/scripts/late/theme-validate.awk`, and `d-i/debian/tests/` for `WAYBAR_DROPDOWN_SYSTEM_APPLICATIONS_OTHER_ICON_NAME` and `session_sync_launchers` references.
   - `d-i/debian/hooks/target/usr/local/libexec/common/debugsys.py.tmpl` definition of `MANAGED_PROXY_LABELS`.

### Phase 2 — Installer Failure & Log Anomaly Remediation (`todo/installer.log` & `todo/syslog`)
- [ ] `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/gtk/system-menu.xml.tmpl`: remove `<object class="GtkMenuItem" id="session_sync_launchers">` block (lines 337–362).
- [ ] `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/system.tmpl`: remove `"session_sync_launchers"` entry (line 25).
- [ ] `d-i/debian/hosts/themes/base.env` & `theme-schema.tsv` (only if Phase-1 theme audit confirms retiring `WAYBAR_DROPDOWN_SYSTEM_APPLICATIONS_OTHER_ICON_NAME` cleanly).
- [ ] `d-i/debian/scripts/late/security.sh`: update `security_mask_target_systemd_unit_if_available` so optional `dnsmasq.service` absence on `dnsmasq-base`-only desktops logs `info` instead of `warning` while still masking if present.
- [ ] `d-i/debian/scripts/late/dispatch.sh`: add final desktop `apparmor-modes-run --no-reload` reconciliation pass after all late stages complete and before `render.pl --cleanup`.

### Phase 3 — Profile Variables, HEV Server Acquisition/Build & Template Publication
- [ ] `d-i/debian/hosts/profiles/shared.env`: add `RUNTIME_PROXY_SERVER="hev"` and the 6 pinned `HEV_SERVER_*` variables (`2.15.0` binary + source URLs and SHA-256 digests).
- [ ] `d-i/debian/hosts/README.md`: document `RUNTIME_PROXY_SERVER` and `HEV_SERVER_*`.
- [ ] `d-i/debian/scripts/common/modules/external-storage.sh`: add `server)` to `installer_hev_source_select()`, add `installer_runtime_proxy_server_driver()`, extend prefetch loop to `tproxy tunnel server`.
- [ ] `d-i/debian/scripts/common/modules/offline-snapshot.sh`: extend `offline_selection_direct_artifacts()` loop to `tproxy tunnel server`.
- [ ] `d-i/debian/scripts/desktop/hev-source-build.py`: add `"hev-socks5-server"` to `ENGINES`.
- [ ] `d-i/debian/scripts/late/security.sh`: extend both loops in `stage_target_native_hev_engines()` to `tproxy tunnel server`; add `MANAGED_NETWORK_PROXY_DRIVER` to `managed_network_initial_placeholder_map()` (`count != 19`); switch `configure_target_fresh_managed_network()` to `proxies.lua.tmpl` (`template 0644`).
- [ ] `d-i/debian/scripts/late/stubby-config.py`: update `NETWORK_SOURCES` (`proxies.lua.tmpl`) and `render_initial_network()` (`MANAGED_NETWORK_PROXY_DRIVER` strict enum validation + single-occurrence substitution).
- [ ] Rename `d-i/debian/hooks/target/etc/labwc/managed-network/proxies.lua` -> `proxies.lua.tmpl` with `driver` placeholder and `defaults.hev` block.
- [ ] `d-i/debian/hooks/target/etc/apparmor.d/desktop/app-veth.tmpl`: add `app-veth-hev-server` profile and `app-veth-native` `rPx`/ptrace/signal rules.
- [ ] `d-i/debian/scripts/firstboot/04-validation.sh.tmpl` & `d-i/debian/hooks/target/usr/local/libexec/common/debugsys.py.tmpl`: add `hev-socks5-server` validation and diagnostic inspection alongside `3proxy`.

### Phase 4 — Native Nim, C/eBPF & nftables Network Engine (`d-i/debian/scripts/native/networking/`)
- [ ] `managed_network_proxy.nim`:
  - `ProxyDriver` (`pd3proxy`, `pdHevServer`), `ProxyUdpMode` (`pumUdp`, `pumTcp`), `HevServerOptions`.
  - Extend `parseProxyCatalog()` (fail closed on enabled `ppHttp` or unsupported `external` under `pdHevServer`).
  - Extend `AuthFragment` (`afHevServer`), `mn_secret_render()`, `hevServerNonsecretConfig()`, `withHevServerConfig()`, `stagePrivateProxyConfig()` (plus sealed auth `memfd` helper if Branch B).
  - Update `withHevConfig()` / `mn_secret_render(afHev)` if `udp_mode == pumTcp` is supported.
  - Update `SocksFlowProbe` (`acceptSocksTail` for `::ffff:127.0.0.1` on `sfAssociate` and unspecified `BND` on `sfConnect` strictly for `pdHevServer`; plus `sfFwdUdp` if `pumTcp` is supported).
  - Expand `proxySelfTest()` to cover both `3proxy` and `hev-socks5-server` parsing, YAML rendering, auth framing, fail-closed `local_http` rejection, and flow probe transitions.
- [ ] `managed_network_service_owner.nim`:
  - Add `srHevProxy` to `ServiceRole`, `serviceProfile`, `serviceArguments`, `privateServiceExecutable`, `startServiceInternal` (`caps = 0`, optional `auth_cfg` FD 4 if Branch B), and `serviceOwnerSelfTest()`.
  - Add strictly scoped `allow_mapped_v4` loopback `SOCK_DIAG` verification for `pdHevServer` (`ms_owned_proxy_loopback_socket`, `ms_startup_inventory_row`, `ms_control_pair_row`) and return observed socket family (`AF_INET`/`AF_INET6`) without weakening native-only checks for `3proxy`, DNS, or host listeners.
- [ ] `managed_network_proxy_owner.nim`:
  - Select `srHevProxy` vs `srProxy` in `startProxy()` based on `instance.catalog.driver`.
  - Apply tight coroutine `pids.max` (`hardTasks`) for `pdHevServer` in `allocatePrivateServices()`.
  - Implement `mp_tcp_connected_by_owner()` fallback when `pdHevServer` returns unspecified `BND.ADDR:0` on `CONNECT` (still proving unique `seen == 1` outbound socket in `proxyUid`/`proxyCgroup` with persistent cookie across nonce echo).
  - Pass `allowMappedV4 = (instance.catalog.driver == pdHevServer)` to startup/listener/relay `SOCK_DIAG` checks and pass observed relay socket family to `publishStartupProbeRelay()`.
- [ ] `managed_network_cgroup.bpf.c`, `managed_network_bpf_abi.h`, `managed_network_bpf_loader.c`, `managed_network_bpf.nim`:
  - Support `AF_INET6`-mapped `::ffff:127.0.0.1` strictly for `MN_PRIVATE_PROXY` (`mn_bind6`, `mn_post6`, `mn_release`, `address_check`, `private_startup_relay`, `private_live_relay`, `private_proxy_loopback_packet`, `private_packet_allowed`, `mn_bpf_set_live_relay`, `privateUdpCookieRaw`), including IPv4-only profiles without opening native IPv6 egress.
  - Complete atomic live runtime UDP relay cookie pairing (`MN_LIVE_RELAY_PENDING_BIT` -> `MN_LIVE_RELAY_BIT` via pinned `engine->congestion` proxy reference + `mn_relay_port_key` CAS) so live UDP works end-to-end for **both** `3proxy` and `hev-socks5-server` with zero polling and O(1) hot path!
- [ ] `managed_network_dns_nft.nim`, `managed_network_firewall.nim`, `managed_network_generation.nim`, `managed_network_bootstrap.nim`, `managed_veth_broker.nim`:
  - Verify/add E-namespace `lo` live UDP rule scoped strictly to `scopes.proxy` <-> UDP `scopes.engines` so live runtime UDP is not blocked after `startup_relay` flush.
  - Update `equivalentEffective()` and `ikAdminProxy` reload checks to track `proxy.driver` and `proxy.hevServer`.
  - Update `candidateLiteralSelfTest()` and `privateStartupPolicySelfTest()` to validate both `3proxy` and `hev-socks5-server` configurations.

### Phase 5 — Tooling, Tests, Fixtures & Agent-Allowed Static Syntax Verification
Align **every** affected test, fixture, and static checker with the new authoritative production contracts (never weaken production code to pass stale tests):
- [ ] `d-i/debian/tests/test_hev_offline_release.py`: assert `HEV_SERVER_SOURCE_BUILD == '0'`, verify 3-item offline inventory (`tproxy`, `tunnel`, `server`) for binary/source/mixed modes, test invalid `HEV_SERVER_*` pins and invalid `RUNTIME_PROXY_SERVER` values fail closed.
- [ ] `d-i/debian/tests/test_hev_source_release.py`: cover `hev-socks5-server` source extraction, binary digest/ELF verification, and `for hev_role in tproxy tunnel server; do` assertion.
- [ ] `d-i/debian/tests/fixtures/managed-network-initial-values.json`, `fixtures/managed-network-schema2.json`, `fixtures/managed-network-schema2.nim`, `test_managed_network_schema2.py`, `test_stubby_dns.py`: update to 19 scalar inputs (`MANAGED_NETWORK_PROXY_DRIVER`), `proxies.lua.tmpl`, and test both `hev-socks5-server` and `3proxy` driver graphs.
- [ ] `d-i/debian/tests/test_proxy3_configuration.py`, `test_debugsys_diagnostics.py`, `test_placeholder_registry_contract.py`, `test_template_placeholder_contracts.py`, Waybar menu tests.
- [ ] `tools/check_managed_network_categories.py`, `tools/check_managed_network_checkpoint.py`, `tools/nim_compile_test.py`, `tools/tests/test_manual_nim_compile.py`: update `proxies.lua` -> `proxies.lua.tmpl` and new BPF/proxy/AppArmor assertions.
- [ ] Run agent-allowed syntax-only validation: `preseed-tools/scripts/source_check.py <changed-files>` (do **NOT** run compilers, builds, unit tests, generators, or scripts under `tools/` as an agent; leave generated release artifacts under `d-i/{forky,trixie}/` and `d-i/debian/catalog/placeholder-registry.*` untouched for operator regeneration).

---

## 5. Operator Verification & Acceptance Protocol (Operator-Owned)

After the executing agent publishes coherent source commits to `work`, the operator runs:

1. **Static, Unit & Native Compile Verification:**
   ```sh
   make check
   make test
   make audit
   python3 -B tools/nim_compile_test.py
   ```
   Confirm `managed-network-validate`, `managed-network-ctl`, `managed-veth-broker` (including `proxySelfTest`, `serviceOwnerSelfTest`, `candidateLiteralSelfTest`, `privateStartupPolicySelfTest`), and BPF CO-RE object compile with zero errors.
2. **Release Regeneration:**
   ```sh
   make build
   make validate
   ```
   Verify all six generated files per suite (`preseed.cfg`, `source.sh`, `payload.tar.gz`, `payload.manifest`, `receipt.json`, `support-matrix.json`) and placeholder registries refresh cleanly.
3. **Source-Build & Binary Acquisition Matrix (Forky Desktop):**
   - Test `HEV_SERVER_SOURCE_BUILD="0"` (pinned upstream x86_64 ELF) -> `/usr/bin/hev-socks5-server` installed `0755 root:root`, SHA-256 verified.
   - Test `HEV_SERVER_SOURCE_BUILD="1"` (pinned `2.15.0` `.tar.xz`, compiled offline under `unshare --net`) -> `/usr/bin/hev-socks5-server` installed `0755 root:root`, ELF verified.
   - Test `EXTERNAL_CACHE_ENABLE="true"` prefetch + strict `INSTALLATION_MODE="offline"` snapshot replay.
4. **End-to-End Runtime Acceptance (`RUNTIME_PROXY_SERVER="hev"`):**
   - Complete unattended Debian Forky desktop install (`late_command` exits `0`, `waybar` native menu build passes, zero `dnsmasq.service` warning, `apparmor-modes-run` reconciles `web-apps` and `app-veth`).
   - Confirm `firstboot` (`04-validation.sh`) passes `100%` (`PASS` on `/usr/bin/hev-socks5-server`, `/usr/bin/3proxy`, `/etc/labwc/managed-network/proxies.lua`, `managed-network-validate --check`, `apparmor-modes-loaded`).
   - Confirm `3proxy.service` is masked and zero `3proxy` processes run while `RUNTIME_PROXY_SERVER="hev"` is active.
   - Launch managed workloads using `browser` (`hev-socks5-tproxy`), `browser_tun` (`hev-socks5-tunnel`), and `high_concurrency` (`hev-socks5-tproxy-high-concurrency`):
     - Verify `app-veth.service` qualifies `hev-socks5-server` via `app-veth-proxy-probe` (no-auth rejected, wrong-password rejected, correct-auth accepted, TCP CONNECT nonce echoed, UDP ASSOCIATE nonce echoed on both IPv4 and IPv6 where ready).
     - Verify `aa-status` shows `hev-socks5-server` confined under `app-veth-hev-server (enforce)` with zero AppArmor denials in `journalctl -k`.
     - Verify live TCP (HTTPS/TLS) AND live UDP (HTTP/3 QUIC, WebRTC / UDP echo) pass cleanly through both `hev-socks5-tproxy` and `hev-socks5-tunnel` -> `hev-socks5-server`, while disallowed destinations/ports and direct DNS bypass attempts are blocked by BPF + nftables.
     - Run `debugsys` and confirm `proxy_network_evidence` captures `hev-socks5-server` counters cleanly.
5. **Regression Acceptance (`RUNTIME_PROXY_SERVER="3proxy"`):**
   - Switch `RUNTIME_PROXY_SERVER="3proxy"` (or edit `/etc/labwc/managed-network/proxies.lua` to `driver = "3proxy"` and reload) and confirm `3proxy` starts under `app-veth-private-proxy`, zero `hev-socks5-server` processes run, and TCP + UDP workloads pass identically.
