# Debian Forky Desktop Install-Readiness, Managed Stack & Waybar Remediation Plan

> **Execution root:** All paths, references, and commands in this plan assume execution from the repository root (`workspace/debian-preseed/`).
> **Suite & Role Architecture:**
> - **Debian Trixie is strictly server-only** and will **never** install any desktop role. All server-only paths (both Trixie servers and Forky servers) remain clean and isolated from desktop-only assets, native desktop binaries, and desktop services.
> - **Debian Forky targets both servers and all desktop roles (`desktop/base`, `desktop/medium`, `desktop/full`).** All Native Nim desktop components, Labwc, Waybar, `labwc-appearance`, `managed-network` desktop enforcement, `managed-apps`, and `web-apps` belong exclusively to **Forky desktop**.
> - **Reviewed cross-suite APT selectors in Forky MUST be preserved:** Packages intentionally sourced from `trixie` or `trixie-backports` (e.g., `clang-21/trixie-backports`, `libllvm21/trixie-backports`, `apparmor-profiles-extra/trixie`, `zabbly-incus-stable-debian-trixie`, vendor Debian 13 archives, and package-scoped Experimental pins) are required where Forky lacks native equivalents and must remain intact.
> **Engineering invariants:** Native compiled Nim (`--mm:arc`, `--opt:speed`), narrow C ABI bridges, LuaJIT 5.1 literal-only Schema 2 policy evaluation, enforcing AppArmor confinement, fail-closed admission, strictly event-driven/signal-driven lifecycles with zero healthy-idle polling or `sleep()` cleanup loops, and strict template placeholder hygiene.

---

## 1. Executive Audit Summary

A complete, end-to-end source audit of the Forky installation pipeline (`preseed`, `early`, `partman`, `pkgsel`, `late`, `desktop`, `firstboot`), `managed-network`, `managed-apps`, `web-apps`, Waybar UI/CSS/cursor behavior, `labwc-appearance`, static lint gates, and `AGENTS.md` governance confirmed **12 live, verified defects (`D01–D12`)**:

1. **Placeholder Registry Validation Blocker (`D01`) & Missing Prevention Gates (`D02`):**
   - `d-i/debian/scripts/firstboot/04-validation.sh.tmpl` (L1228) embeds a literal `"__THEME_|__INSTALLER_"` regex inside a `.tmpl` asset, causing `python3 tools/validate_placeholder_registry.py --refresh` to fail with `malformed production placeholder __INSTALLER_" __`.
   - `.agents/skills/preseed-tools/scripts/source_check.py` and the `AGENTS.md` / skill hierarchy lack automated checks and codified rules for malformed `.tmpl` placeholder fragments, Waybar 0.16+ custom-module hover selectors, and Waybar module `"cursor": true` contracts.
2. **Waybar 0.16.0 Custom Module Hover Failure Across All 13 Reported Buttons (`D03`) & Missing Battery Cursor (`D04`):**
   - Debian Forky ships **Waybar 0.16.0**, where `custom/*` modules wrap their named `#custom-*` `GtkLabel` inside an unnamed `GtkBox` (`box`) that receives `GTK_STATE_FLAG_PRELIGHT` (`:hover`) on pointer enter, and `GtkEventBox`'s actual GTK3 CSS node name is `widget` (not `eventbox`).
   - Consequently, all 13 reported buttons — **Menu, Tomat, Wayscriber, Task view, App drawer (+ drawer children), Battery, Quick settings, Keyboard layout, Satty/Screenshot, System settings, Notifications, Lock, and Power** — fail to show hover highlight colors, and `#custom-battery` loses its 4-edge animated status outline in `style-common.css.tmpl`.
   - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/battery.tmpl` omits `"cursor": true` and has no click/menu handler, so Waybar never renders a pointer cursor over the Battery button (and other interactive custom/quick-control modules omit explicit `"cursor": true`).
   - Existing GTK3 fixtures (`waybar-icon-colors-gtk.py`, `test_icon_colors_20260923.py`, `test_drawer_native_icons_20260920.py`) do not test `GtkBox` (`box`) parent hover or background highlight paint, and contain stale `bar['battery']` / raw-string CSS assertions.
3. **Broken Pre-Flush Web-Apps Stylesheet Verification in `target-assets.sh` (`D05`):**
   - `d-i/debian/scripts/desktop/components/target-assets.sh` (L454–461) queues `labwc-webapp-manager/style.css.tmpl` into the active `desktop-assets` publication batch and immediately executes `grep` on the destination path *before* `installer_asset_batch_flush` writes it (failing `ENOENT` and silently bypassing verification), while mis-invoking `apply_placeholder_map_to_target` with a file path instead of a map-generator function.
4. **Enforcing AppArmor & PipeWire Sandbox Showstoppers in Web-Apps (`D06`, `D07`, `D08`):**
   - `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl` (L160, L211, L413) specifies `peer=(label=labwc)` instead of the real compositor profile `peer=(label=labwc-compositor)` (`labwc-session` L6), blocking Wayland socket IPC under enforcing AppArmor for `labwc-app//webapp-runtime`, `labwc-app//webapp-wpe-aux`, and `labwc-webapp-manager`.
   - `labwc-app//webapp-runtime` and `labwc-app//webapp-wpe-aux` lack PipeWire/SPA client plugin & config read/mmap rules (`/usr/lib/x86_64-linux-gnu/{pipewire-0.3,spa-0.2}/** mr`, `/usr/share/{pipewire,spa-0.2}/{,**} r`, `/etc/pipewire/{,**} r`, plus explicit `/dev/snd/**` and `/dev/sound/**` denials), and `webapp_supervisor.nim` omits `/etc/pipewire` from `roEtc` and does not set `GST_REGISTRY_FORK=no`, causing `gstreamer1.0-pipewire` audio failures under enforcing confinement.
   - `d-i/debian/scripts/native/session/dispatch.nim` (L547) does not assert `launcherConfinementLabel() == "labwc-app (enforce)\n"` on the `webapp` dispatch path.
5. **Managed-Apps Vulkan ICD Pinning Gap (`D09`) & Core `sleep(10)` Fallback Teardown Loops (`D10`):**
   - `d-i/debian/scripts/native/application/generic_prepare.nim` emits Vulkan toolkit variables (`GSK_RENDERER=vulkan`, `QSG_RHI_BACKEND=vulkan`, `SDL_RENDER_DRIVER=vulkan`, `ANGLE_DEFAULT_PLATFORM=vulkan`, `WGPU_BACKEND=vulkan`) without calling `resolveVulkanIcd()` or emitting `VK_DRIVER_FILES`/`VK_ICD_FILENAMES`/`MESA_VK_DEVICE_SELECT`/`__VK_LAYER_NV_optimus` via `gpuEnvironment()`.
   - `d-i/debian/scripts/native/core/{child_process,sandbox_process}.nim` retain `sleep(10)` loops on their `pidfd < 0` fallback teardown paths.
6. **Forky `desktop/base` BPF Build Closure Verification (`D11`) & Dedicated Web Apps Overlay Theming in `labwc-appearance` (`D12`):**
   - `d-i/forky/classes/class-select/role/desktop/base.cfg` L65 (`clang-21/trixie-backports libbpf-dev libelf-dev libnftables-dev`) must be verified against `d-i/debian/apt/llvm-closure.tsv`, `20-vendors.pref`, and `managed-veth-broker` BPF compilation under `pkgsel/install-recommends boolean false` (retaining `trixie-backports` pins!) so `desktop/base`, `desktop/medium`, and `desktop/full` all compile `managed_network_cgroup.bpf.o` cleanly.
   - `d-i/debian/hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl` currently abuses `__THEME_CALENDAR_POPUP_*__` variables instead of owning its own clean `WEBAPP_MANAGER_*` theme tokens, and is not registered in `labwc-appearance`. Plan gives Web Apps Manager its own dedicated **`WEBAPP_MANAGER_*`** variables in `hosts/themes/{base.env,theme-schema.tsv}` and wires BOTH overlays (`Calendar Popup` and `Web Apps Manager`) as **two separate, independently editable overlay categories under the same `"Overlays"` component** in the `labwc-appearance` GTK4 app (mirroring how `Fuzzel` exposes `"Menu"` and `"Computer Management Menu"` as two separate categories with independent variables under one component).

Executing **Work Packages W01–W05** closes every verified defect, aligns all three Forky desktop roles (`desktop/base`, `desktop/medium`, `desktop/full`) for clean installation and live operation, and installs permanent static lint + `AGENTS.md` safeguards so these defect classes cannot recur.

---

## 2. Verified Defect Ledger (`D01–D12`)

| ID | Severity | Subsystem | Verified Source Location | Concrete Defect |
|---|---|---|---|---|
| **D01** | Critical (Gate Blocker) | Firstboot / Placeholders | `d-i/debian/scripts/firstboot/04-validation.sh.tmpl` L1228 | Literal `"__THEME_|__INSTALLER_"` inside a `.tmpl` file causes `tools/validate_placeholder_registry.py --refresh` to fail with `malformed production placeholder __INSTALLER_" __`. |
| **D02** | High (Governance) | Lint / `AGENTS.md` / Skills | `.agents/skills/preseed-tools/scripts/source_check.py`; `AGENTS.md`, `d-i/debian/AGENTS.md`, `d-i/debian/apt/AGENTS.md`, `d-i/debian/hooks/target/AGENTS.md`, `d-i/debian/scripts/desktop/AGENTS.md`, `.agents/skills/{preseed-installer,preseed-waybar,preseed-tools,preseed-appearance}/SKILL.md` | `source_check.py` does not reject malformed `.tmpl` placeholder fragments, missing Waybar 0.16+ `box:hover >` selectors, or missing `"cursor": true` on `modules/battery.tmpl`; `AGENTS.md` and owner skills do not codify these permanent invariants (or the strict Forky-only desktop / Trixie server-only boundary and cross-suite APT pin preservation). |
| **D03** | Critical (Desktop UX) | Waybar 0.16.0 CSS / Hover | `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/{menu,tomat,wayscriber,taskview,apps,battery,system,notifications,lock,power}.css.tmpl`; `style-common.css.tmpl` L407, L413 | Waybar 0.16.0 wraps `custom/*` `#custom-*` `GtkLabel`s in an unnamed `GtkBox` (`box`) that receives `:hover` (`PRELIGHT`), and `GtkEventBox`'s GTK3 CSS node is `widget` (not `eventbox`). All 13 reported buttons fail to highlight on hover, and `#custom-battery` loses its animated outline. GTK3/CSS fixtures (`waybar-icon-colors-gtk.py`, `test_icon_colors_20260923.py`, `test_drawer_native_icons_20260920.py`) miss `GtkBox` hover + background highlight paint and contain stale `bar['battery']` / raw-string CSS checks. |
| **D04** | High (Desktop UX) | Waybar Modules | `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/battery.tmpl` (+ interactive module audit across `internal-launcher`, `external-launcher`, `window-switcher`, `apps`, `app-*`, `system`, `keyboard`, `screenshot`, `network`, `bluetooth`) | `custom/battery` omits `"cursor": true` and has no click/menu handler, so Waybar never changes the pointer cursor on hover; other interactive modules also omit explicit `"cursor": true`. |
| **D05** | Critical (Installer) | Desktop Staging | `d-i/debian/scripts/desktop/components/target-assets.sh` L454–461 | Checks `labwc-webapp-manager/style.css` *before* `installer_asset_batch_flush` writes it (silently skipping verification), calls `apply_placeholder_map_to_target` with a file path instead of a map function name, and embeds a raw `'__THEME_|__INSTALLER_'` fragment. |
| **D06** | Critical (Runtime) | Web-Apps / AppArmor | `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl` L160, L211, L413 | Uses wrong Wayland compositor peer label `peer=(label=labwc)` instead of the real compositor profile `peer=(label=labwc-compositor)` (`labwc-session` L6), causing enforcing AppArmor to deny Wayland socket IPC for `webapp-runtime`, `webapp-wpe-aux`, and `labwc-webapp-manager`. |
| **D07** | Critical (Runtime) | Web-Apps / PipeWire / AppArmor | `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl` L118–225; `d-i/debian/scripts/native/application/webapp_supervisor.nim` L750–820 | `webapp-runtime` and `webapp-wpe-aux` lack PipeWire/SPA client plugin & config read/mmap rules and raw `/dev/snd/**` denials; `webapp_supervisor.nim` omits `/etc/pipewire` from `roEtc` and does not set `GST_REGISTRY_FORK=no`, causing GStreamer PipeWire audio failures under enforcing confinement. |
| **D08** | Medium (Security) | Web-Apps / Dispatch | `d-i/debian/scripts/native/session/dispatch.nim` L547–567 | `runSessionDispatch()` handles `webapp` launches without asserting `launcherConfinementLabel() == "labwc-app (enforce)\n"`, leaving a domain-guard asymmetry with `profile labwc-session-dispatch`. |
| **D09** | High (Graphics) | Managed-Apps / Vulkan | `d-i/debian/scripts/native/application/generic_prepare.nim` L226–264, L321–335 | Emits Vulkan toolkit variables without calling `resolveVulkanIcd()` or pinning `VK_DRIVER_FILES`/`VK_ICD_FILENAMES`/`MESA_VK_DEVICE_SELECT`/`__VK_LAYER_NV_optimus` via `gpuEnvironment()`, breaking hybrid GPU Vulkan pinning on generic managed apps. |
| **D10** | Medium (Perf/Rel) | Core Process Lifecycle | `d-i/debian/scripts/native/core/child_process.nim` L184; `d-i/debian/scripts/native/core/sandbox_process.nim` L375 | Retain `sleep(10)` loops on the `pidfd < 0` fallback teardown path instead of bounded `signalfd(SIGCHLD)` / synchronous `waitpid` after `SIGKILL`. |
| **D11** | High (Packaging) | Forky `desktop/base` | `d-i/forky/classes/class-select/role/desktop/base.cfg` L65 vs `d-i/debian/apt/llvm-closure.tsv` & `20-vendors.pref` | Must verify `base.cfg`'s `clang-21/trixie-backports libbpf-dev libelf-dev libnftables-dev` closure compiles `managed_network_cgroup.bpf.o` cleanly under `pkgsel/install-recommends boolean false` (preserving `trixie-backports` selectors and adding only exact missing `trixie-backports` BPF build dependencies if required). |
| **D12** | Medium (Theming / Appearance) | `labwc-appearance` / Web-Apps | `d-i/debian/hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl`; `d-i/debian/hosts/themes/{base.env,theme-schema.tsv}`; `d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl`; `d-i/debian/scripts/native/labwc-appearance/{registry.nim,journal.nim,anchor-sources.tsv,preset_render.nim,bounded_transport.nim,session_ops.nim,core_test.nim}`; `d-i/debian/hooks/target/etc/apparmor.d/desktop/labwc-appearance` | `labwc-webapp-manager/style.css.tmpl` improperly reuses `__THEME_CALENDAR_POPUP_*__` variables instead of dedicated `WEBAPP_MANAGER_*` tokens, and `labwc-webapp-manager/style.css` is not editable in the `labwc-appearance` GTK4 app. Must separate `WEBAPP_MANAGER_*` tokens from `CALENDAR_POPUP_*` and expose both overlays as two separate categories (`Calendar Popup` and `Web Apps Manager`) under one shared `Overlays` component in the Appearance GTK app. |

---

## 3. Verified Healthy Baseline (Preserve Without Regression)

The audit confirmed that the following components across `managed-network`, `managed-apps`, and `web-apps` are properly integrated and must be **preserved intact**:

- **Managed-Network (Schema 2):**
  - All 8 authored Lua files (`defaults.lua`, `profiles.lua`, `backends.lua`, `proxies.lua`, `firewall.lua.tmpl`, `dns.lua.tmpl`, `veth.lua.tmpl`, `limits.lua`) are staged and validated via `managed-network-validate --check` in `late/security.sh` and `desktop/labwc.sh`.
  - `managed_network_generation.nim` derives `lan_access` in `webappNetworkProjectionJson()` from actual compiled firewall LAN grants (`firewallAllowsLan`) with zero hardcoded policy names.
  - `managed_veth_broker.nim` fails closed (`require(...)`) on `writeWebAppNetworkProjection()` errors, `app-veth.tmpl` permits `webapp-profiles.json` + `.webapp-profiles.json.tmp.*` and `labwc-webapp-manager` ptrace/signal peers, `app-veth-podman.nim` uses `SYS_pidfd_send_signal` with zero `nanosleep` fallback, and `hev-socks5-{tproxy,tunnel}` are built offline from pinned vendored source in `late/security.sh`.
  - `late/security.sh` masks standalone `stubby.service` and `dnsmasq.service` while enabling `systemd-resolved.service` and `app-veth.service`.
- **Managed-Apps:**
  - `session/dispatch.nim` uses the exact `WebSetting` enum identifiers (`memoryMax`, `startTimeout`, `stopTimeout`); `hardware/gpu_selection.nim` validates vendor Vulkan ICD manifests under `/usr/share/vulkan/icd.d/` (permitted by `abstractions/native-gpu-selection`); `supervisor.nim` and `named_prepare.nim` pin Vulkan ICDs cleanly; `target-publication.sh` `cleanup_native_build()` forgets all staged `native_webapp_*` inputs and uses accurate `web-apps` inventory error labels.
- **Web-Apps (Forky Desktop Only):**
  - `gstreamer1.0-pipewire` and `mesa-vulkan-drivers` are present in `d-i/forky/classes/class-select/role/desktop/{base,medium,full}.cfg`.
  - `registry.nim` provides `openRegistrySnapshot()` for read-only launch/supervision callers (`dispatch.nim`, `webapp_prepare.nim`, `webapp_supervisor.nim`); `cli_main.nim` and `manager_model.nim` gate `r.recover()` on `if mutating:`.
  - `manager_main.nim` uses `std/locks` (`Lock` + `Cond`) zero-spin bounded queues; `manager_control.nim` waits via `waitGoneRaw` on `closing`; `manager_gtk.c` tracks `clone_dlg`, preserves inherited permissions via `explicit_permissions`, renders root-denied permissions with `Admin Locked`, and zeroes all `GSource` IDs (`s_comp`, `s_ctrl`, `s_term`, `s_int`, `c_hup`, `c_term`, `c_int`, `timer_id`) in their removal callbacks.
  - `engine_wpe.c` keeps `enable-media = TRUE` under `autoplay = "deny"`, reference-counts `FileChooserCtx`/`DownloadCtx`, and tracks popup `toplevel-state-changed` for `background_audio`.
  - `labwc-webapp-manager.service` sets `Type=notify` and `NoNewPrivileges=no` (allowing `rPx -> labwc-app`), and `user-config.sh` reconciles single-connector Waybar `config` includes.
  - `installer_webapp_target_enabled()` (`target-publication.sh` L277–283) cleanly restricts web-apps publication to `forky:desktop:desktop/{base,medium,full}`, keeping Forky servers and Trixie servers completely free of desktop web-app assets.

---

## 4. Detailed Implementation Plan (Work Packages W01–W05)

Implement **W01 → W05** in strict order. Every edit must stay strictly scoped to its real owner, preserve existing unrelated behavior, and never mutate operator-generated artifacts (`d-i/forky/{payload.tar.gz,payload.manifest,source.sh,receipt.json,support-matrix.json,preseed.cfg}`, `d-i/trixie/*`, `d-i/debian/catalog/placeholder-registry.*`, `d-i/debian/catalog/compiled/*`).

---

### Package W01 — Placeholder Registry Fix, Batch Staging Fix & Permanent Prevention Gates (`D01`, `D02`, `D05`)

#### 1.1 Fix Malformed Placeholder in Firstboot Validation (`D01`)
- **File:** `d-i/debian/scripts/firstboot/04-validation.sh.tmpl` (line 1228)
- **Change:** Replace literal `"__THEME_|__INSTALLER_"` inside the `grep -qE` pattern with a POSIX ERE bracket-split that matches the exact same strings at runtime without forming a raw `__INSTALLER_` or `__THEME_` prefix in `.tmpl` source:
  ```sh
  check_command desktop-webapp-style-rendered sh -c '! grep -qE "[_][_]THEME_|[_][_]INSTALLER_" __INSTALLER_PATH_DIR_ETC_SKEL_DESKTOP_CONFIG__/labwc-webapp-manager/style.css'
  ```
- **Verification:** Confirm zero other `.tmpl` files under `d-i/debian/` (outside `FRAGMENT_ALLOWLIST`) contain any malformed `__INSTALLER_` or `__THEME_` substring.

#### 1.2 Fix Pre-Flush Staging & Placeholder Check for `labwc-webapp-manager/style.css` (`D05`)
- **File:** `d-i/debian/scripts/desktop/components/target-assets.sh` (lines 449–462 & post-flush verification after line 607 / inside lines 742–750)
- **Root cause:** Line 454 queues `hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl` into the active `desktop-assets` batch (started at line 275, flushed at line 607). Lines 455–461 immediately run `grep` on the un-flushed target path (failing `ENOENT` and silently skipping verification) and pass a file path (`$INSTALLER_THEME_MAP`) to `apply_placeholder_map_to_target` (which expects a shell function name).
- **Change:**
  1. At lines 449–455, keep only the clean canonical batch staging calls (identical to `labwc-calendar-popup/style.css.tmpl` at line 335, which the base-stage batch renderer renders with the validated theme map on `installer_asset_batch_flush`):
     ```sh
     if installer_webapp_target_enabled; then
       desktop_stage_role_asset hooks/target/etc/labwc/web-apps/defaults.lua __INSTALLER_PATH_DIR_ETC__/labwc/web-apps/defaults.lua 0644 || return $?
       desktop_stage_role_asset hooks/target/etc/labwc/web-apps/policy.lua __INSTALLER_PATH_DIR_ETC__/labwc/web-apps/policy.lua 0644 || return $?
       desktop_stage_role_asset hooks/target/etc/labwc/managed-apps/applications.d/webapp.lua __INSTALLER_PATH_DIR_ETC__/labwc/managed-apps/applications.d/webapp.lua 0644 || return $?
       desktop_stage_role_asset hooks/target/etc/skel-desktop/.config/systemd/user/labwc-webapp-manager.service __INSTALLER_PATH_DIR_ETC__/skel-desktop/.config/systemd/user/labwc-webapp-manager.service 0644 || return $?
       desktop_stage_role_asset hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl __INSTALLER_PATH_DIR_ETC__/skel-desktop/.config/labwc-webapp-manager/style.css 0644 || return $?
     fi
     ```
  2. Immediately **after** `installer_asset_batch_flush` (at line 607 or inside the post-flush `if installer_webapp_target_enabled;` block at lines 742–750), verify that `$TARGET_ROOT__INSTALLER_PATH_DIR_ETC__/skel-desktop/.config/labwc-webapp-manager/style.css` exists as a regular non-symlink file, render via `installer_theme_render_file` only if unprepared (non-batch fallback), and fail closed if any unresolved installer or theme placeholder remains using `target_asset_assert_no_unresolved_installer_placeholders` and `! grep -qE '[_][_]THEME_'`.

#### 1.3 Upgrade Static Data-Only Gate in `source_check.py` (`D02`)
- **File:** `.agents/skills/preseed-tools/scripts/source_check.py`
- **Changes (strictly read-only data parsing, zero project imports/execution, standalone-safe):**
  1. **Malformed `.tmpl` placeholder check:** For any checked file under `d-i/debian/` ending in `.tmpl` (excluding the exact `FRAGMENT_ALLOWLIST`: `scripts/common/modules/files-logging.sh`, `scripts/common/render.pl`, `scripts/late/templates.sh`), apply the exact same marker scan as `tools/validate_placeholder_registry.py` L719–732:
     - Every occurrence of `__INSTALLER_` must close with `__` and match `^__INSTALLER_[A-Z][A-Z0-9_]*__$`.
     - Every occurrence of `__THEME_` must close with `__` and match `^__THEME_[A-Z][A-Z0-9_]*__$`.
     - Emit line-numbered failures (`malformed placeholder fragment at line N`) for **all** `.tmpl` files, including files that would otherwise return `shell-template-syntax` or `deferred:template` (never short-circuit before this scan!).
  2. **Waybar 0.16+ CSS & Module Contract Lint (pure text/JSON data checks):**
     - For `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/*.css.tmpl` and `style-common.css.tmpl`: fail if any hover selector list targets `eventbox:hover > #custom-` or `#custom-[a-z0-9-]+:hover` without also including a matching `box:hover > #custom-` selector in the same selector list.
     - For `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/battery.tmpl`: fail if `"cursor": true` is absent from `"custom/battery"`.
  3. Update `.agents/skills/preseed-tools/tests/` (if applicable) to cover the new `source_check.py` guards.

#### 1.4 Codify Permanent Governance Rules in `AGENTS.md` and Owner Skills (`D02`)
Update concisely without bloat:
- **`AGENTS.md`:**
  - Clarify the suite/role architecture explicitly: **Trixie is server-only** (never installs desktop roles); **Forky serves both servers and all desktop roles (`desktop/{base,medium,full}`)**; all Native Nim desktop components, Labwc, Waybar, `labwc-appearance`, `managed-network` desktop, `managed-apps`, and `web-apps` target **Forky desktop exclusively**; preserve reviewed cross-suite APT selectors (`trixie`, `trixie-backports`, etc.) in Forky roles/fragments where packages are absent from Forky.
  - Add the `.tmpl` placeholder hygiene law: never write literal `__INSTALLER_` or `__THEME_` fragments inside `.tmpl` files (including `grep`/regexes/comments); split literal pattern checks (e.g., `[_][_]INSTALLER_`) and run `.agents/skills/preseed-tools/scripts/source_check.py <changed-files>` on every modified template, script, or stylesheet before checkpointing.
- **`d-i/debian/AGENTS.md`:** Codify the `.tmpl` malformed-placeholder rule (`validate_placeholder_registry.py` scans every `.tmpl` file for raw `__INSTALLER_` / `__THEME_` prefixes) and note that batched `stage_target_asset` / `desktop_stage_role_asset` writes are not on disk until `installer_asset_batch_flush`.
- **`d-i/debian/hooks/target/AGENTS.md`:** Codify the Waybar 0.16+ CSS & cursor contract (never rely solely on `#custom-*:hover` or `eventbox:hover >`; always pair `box:hover > #custom-*` and `widget:hover > #custom-*`, preserve exact 1-based line numbers referenced by `labwc-appearance/fields.json.tmpl`, and set `"cursor": true` on hoverable modules lacking click/menu handlers).
- **`d-i/debian/scripts/desktop/AGENTS.md`:** Document the batch-flush boundary before inspecting staged files, Forky-only desktop scope (Trixie is server-only), and Waybar CSS/`fields.json.tmpl` line-number coupling.
- **`d-i/debian/apt/AGENTS.md`:** Explicitly affirm preservation of reviewed cross-suite `trixie` / `trixie-backports` selectors in Forky classes/fragments for packages absent from Forky (such as `clang-21/trixie-backports` and `apparmor-profiles-extra/trixie`).
- **`.agents/skills/{preseed-installer,preseed-waybar,preseed-tools,preseed-appearance}/SKILL.md`** (and `preseed-waybar/references/owner.md`): Mirror the `.tmpl` fragment rule, batch-flush ordering, Waybar 0.16.0 `GtkBox` (`box:hover >`) + `"cursor": true` rules, `source_check.py` checks, and separate `CALENDAR_POPUP_*` / `WEBAPP_MANAGER_*` overlay theming under the shared `Overlays` appearance component.

---

### Package W02 — Waybar 0.16.0 Custom Module Hover Highlight Restoration (All 13 Buttons) & Battery Cursor (`D03`, `D04`)

#### 2.1 Preserve `fields.json.tmpl` 1-Based Line-Number Invariant
`d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl` maps exact 1-based line numbers inside every `waybar/style/*.css.tmpl` and `waybar/modules/battery.tmpl`.
- **Mandatory Rule:** Every CSS selector update below MUST remain on its **exact existing single line** (zero added or removed newlines in any `waybar/style/*.css.tmpl` file!). In `modules/battery.tmpl`, append `"cursor": true` at the **end** of `"custom/battery"` (immediately after `"tooltip": true`) so every existing line number (`1..26`) stays identical.

#### 2.2 Update All 11 Waybar CSS Templates for Waybar 0.16.0 `GtkBox` (`box`) Hover
In every selector list below, pair `box:hover >` (Waybar 0.16.0 unnamed `GtkBox` wrapper receiving `PRELIGHT`) and `widget:hover >` (GTK3 real CSS node name for `GtkEventBox`) alongside `eventbox:hover >` and `:hover` so hover highlighting works deterministically across Waybar 0.15, 0.16.0, and future upstream releases:

1. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/menu.css.tmpl`** (L21 — Menu):
   - `box:hover > #custom-launcher, widget:hover > #custom-launcher, eventbox:hover > #custom-launcher, #custom-launcher:hover {`
2. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/tomat.css.tmpl`** (L22 — Tomat):
   - `box:hover > #custom-tomat, widget:hover > #custom-tomat, eventbox:hover > #custom-tomat, #custom-tomat:hover, #custom-tomat:active {`
3. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/wayscriber.css.tmpl`** (L21, L32, L36 — Wayscriber):
   - Prepend `box:hover > #custom-wayscriber, widget:hover > #custom-wayscriber,` on L21, and `window#waybar.{internal,external} box:hover > #custom-wayscriber, window#waybar.{internal,external} widget:hover > #custom-wayscriber,` on L32 and L36.
4. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/taskview.css.tmpl`** (L22, L28, L33 — Task view):
   - Prepend `box:hover > #custom-window-switcher, widget:hover > #custom-window-switcher,` on L22, and `window#waybar.{internal,external}` variants on L28 and L33.
5. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/apps.css.tmpl`** (L118, L128, L134, L142, L150, L158, L163, L168, L173, L178, L183, L188, L193, L198, L203, L208, L213 — App drawer leader `#custom-apps` and all 5 drawer children `#custom-app-{sleek,terminal,files,tuta,notes}`):
   - L118: `box:hover > #custom-apps, widget:hover > #custom-apps, eventbox:hover > #custom-apps, #custom-apps:hover {`
   - L128 (direct pointer hover outranking latched `#apps:hover #custom-apps`): `#apps box:hover > #custom-apps, #apps widget:hover > #custom-apps, #apps eventbox:hover > #custom-apps, #apps #custom-apps:hover {`
   - L134–L213: prepend `box:hover > #custom-app-<name>, widget:hover > #custom-app-<name>,` (and `window#waybar.{internal,external}` variants on internal/external shadow lines) for all 5 drawer buttons.
6. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/battery.css.tmpl`** (L26, L31, L36 — Battery):
   - Prepend `box:hover > #custom-battery, widget:hover > #custom-battery,` on L26, and `window#waybar.{internal,external}` variants on L31 and L36.
7. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style-common.css.tmpl`** (L407, L413 — Battery 4-edge animated hover outline):
   - L407: `window#waybar.internal box:hover > #custom-battery, window#waybar.internal widget:hover > #custom-battery, window#waybar.internal #custom-battery:hover,`
   - L413: `window#waybar.external box:hover > #custom-battery, window#waybar.external widget:hover > #custom-battery, window#waybar.external #custom-battery:hover,`
8. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/system.css.tmpl`** (L15, L45, L61, L65, L104, L116, L123, L169, L179–184 — Quick settings, Network, Bluetooth, Keyboard layout, Satty/Screenshot, System settings):
   - Update every `eventbox:hover >` rule in `system.css.tmpl` (for `#custom-system`, `#network`, `#bluetooth`, `#custom-keyboard`, `#custom-screenshot` idle/recording, and `#custom-settings`, including the unified palette block at L179–184) to pair `box:hover >` and `widget:hover >` alongside `eventbox:hover >` and `:hover` on the exact same line.
9. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/notifications.css.tmpl`** (L14, L20, L25, L30 — Notifications):
   - L14: `box:hover > #custom-notifications, box:hover > #custom-notifications.error, widget:hover > #custom-notifications, widget:hover > #custom-notifications.error, eventbox:hover > #custom-notifications, eventbox:hover > #custom-notifications.error, #custom-notifications:hover, #custom-notifications:active {`
   - L20/L25: add matching `window#waybar.{internal,external} box:hover >` and `widget:hover >` selectors.
   - Verify L30 (`#custom-notifications.error:not(:hover)` specificity `(1,2,0)`) is strictly outranked by `box:hover > #custom-notifications.error` (`(1,2,1)`) and `widget:hover > #custom-notifications.error` (`(1,2,1)`) so error-state hover color renders accurately.
10. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/lock.css.tmpl`** (L10, L16, L21 — Lock):
    - Prepend `box:hover > #custom-lock, widget:hover > #custom-lock,` on L10, and `window#waybar.{internal,external}` variants on L16 and L21.
11. **`d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/power.css.tmpl`** (L35, L41, L46 — Power):
    - Prepend `box:hover > #custom-power, widget:hover > #custom-power,` on L35, and `window#waybar.{internal,external}` variants on L41 and L46.

#### 2.3 Fix Missing Battery Cursor & Audit Interactive Module Cursors (`D04`)
- **File:** `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/battery.tmpl`
  - Append `"cursor": true` at the end of `"custom/battery"` (after `"tooltip": true`) so all existing line numbers referenced by `fields.json.tmpl` stay unchanged.
- **Interactive Module Cursor Parity:** Explicitly set `"cursor": true` on `internal-launcher.tmpl`, `external-launcher.tmpl`, `window-switcher.tmpl`, `apps.tmpl`, `app-terminal.tmpl`, `app-files.tmpl`, `app-tuta.tmpl`, `app-notes.tmpl`, `app-sleek.tmpl`, `system.tmpl` (both `custom/system` and `custom/settings`), `keyboard.tmpl`, `screenshot.tmpl`, `network.tmpl`, and `bluetooth.tmpl`.
  - Verify strict JSON validity and full compatibility with `d-i/debian/scripts/desktop/waybar-menus.py`.

#### 2.4 Upgrade Headless GTK3 & CSS Regression Fixtures (`D03`, `D04`)
- **`d-i/debian/tests/fixtures/waybar-icon-colors-gtk.py`:**
  - Add a complete Waybar 0.16+ **`GtkBox` (`box`) hover matrix** covering **all 13 reported buttons** (`custom-launcher`, `custom-tomat`, `custom-wayscriber`, `custom-window-switcher`, `custom-apps`, `custom-app-{terminal,files,tuta,notes,sleek}`, `custom-battery`, `custom-system`, `network`, `bluetooth`, `custom-keyboard`, `custom-screenshot` idle/recording, `custom-settings`, `custom-notifications` normal/dnd/error, `custom-lock`, `custom-power`) across both `internal` and `external` layouts.
  - Wrap each named `GtkLabel` inside an unnamed `GtkBox` (and `#apps` / `#quick-controls` container where applicable), set `GTK_STATE_FLAG_PRELIGHT` (`2`) ONLY on the unnamed `GtkBox`, clear `PRELIGHT` on the child `GtkLabel`, and assert **BOTH**:
    1. Rendered **background highlight** (via Cairo surface paint so linear gradients on Lock/Power and flat backgrounds on all other buttons are verified against normal state and theme hover tokens).
    2. Resolved **foreground/icon color** (including `#custom-notifications.error` under `box:hover`).
  - Retain `GtkEventBox` (`widget`) hover tests and emit both `box_hover_cases` and `eventbox_hover_cases`.
- **`d-i/debian/tests/test_icon_colors_20260923.py`:**
  - Assert `report['box_hover_cases']` equals the full matrix count alongside `eventbox_hover_cases`.
  - Fix stale `bar['battery']` lookup at L205 to target `bar['custom/battery']['format-icons']` (matching live `modules/battery.tmpl`) and assert `bar['custom/battery']['cursor'] is True`.
- **`d-i/debian/tests/test_drawer_native_icons_20260920.py`:**
  - Update L112–114 to parse CSS selector lists cleanly and assert both `box:hover > #custom-{notifications,lock,power}` and `#custom-{notifications,lock,power}:hover` carry the expected hover backgrounds.

---

### Package W03 — Web-Apps Enforcing AppArmor, PipeWire Sandbox & Dispatch Confinement (`D06`, `D07`, `D08`)

#### 3.1 Fix Compositor AppArmor Peer Label & Add PipeWire/SPA Client Rules (`D06`, `D07`)
- **File:** `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl`
  1. Replace the wrong Wayland peer label `peer=(label=labwc)` with the actual compositor profile `peer=(label=labwc-compositor)` at:
     - `profile labwc-app//webapp-runtime` (L160)
     - `profile labwc-app//webapp-wpe-aux` (L211)
     - `profile labwc-webapp-manager` (L413)
  2. Add socket-only PipeWire/SPA client read/mmap rules (matching `abstractions/pipewire-audio` without widening home or PulseAudio permissions) to `profile labwc-app//webapp-runtime` and `profile labwc-app//webapp-wpe-aux`:
     - `__INSTALLER_PATH_DIR_USR__/lib/x86_64-linux-gnu/pipewire-0.3/** mr,`
     - `__INSTALLER_PATH_DIR_USR__/lib/x86_64-linux-gnu/spa-0.2/** mr,`
     - `__INSTALLER_PATH_DIR_USR_SHARE__/pipewire/{,**} r,`
     - `__INSTALLER_PATH_DIR_USR_SHARE__/spa-0.2/{,**} r,`
     - `__INSTALLER_PATH_DIR_ETC__/pipewire/{,**} r,`
     - Explicit raw sound-device denials (fail-closed defense-in-depth):
       `deny __INSTALLER_PATH_DIR_DEV__/snd/{,**} rwklm,`
       `deny __INSTALLER_PATH_DIR_DEV__/sound/{,**} rwklm,`

#### 3.2 Mount Read-Only `/etc/pipewire` & Set `GST_REGISTRY_FORK=no` in Sandbox (`D07`)
- **File:** `d-i/debian/scripts/native/application/webapp_supervisor.nim` (L750–820)
  1. When `rtReq.audio` is enabled (and not maintenance mode), bind `__INSTALLER_PATH_DIR_ETC__/pipewire` read-only if `dirExists(...)` so managed PipeWire client defaults (`20-volume-ceiling.conf`) apply inside the sandbox.
  2. Add `("GST_REGISTRY_FORK", "no")` to `envPairsList` so GStreamer inspects plugins in-process under `webapp-runtime` / `webapp-wpe-aux` rather than attempting to fork `gst-plugin-scanner`.

#### 3.3 Enforce Explicit `labwc-app` Confinement on Web-App Dispatch (`D08`)
- **File:** `d-i/debian/scripts/native/session/dispatch.nim` (L547, `if resolved.len == 5 and resolved[0] == "webapp":`)
  - Assert `if launcherConfinementLabel() != "labwc-app (enforce)\n": reject()` immediately on the `webapp` branch so web-app launches can only execute under `profile labwc-app` (never under `profile labwc-session-dispatch`).

---

### Package W04 — Managed-Apps Vulkan ICD Parity, Core Zero-Sleep Teardown & Managed-Network Verification (`D09`, `D10`)

#### 4.1 Complete Vulkan ICD Pinning in `generic_prepare.nim` (`D09`)
- **File:** `d-i/debian/scripts/native/application/generic_prepare.nim` (L226–264 `applyGraphics`, L306–368 `temporaryCommand`)
- **Changes:**
  1. In `temporaryCommand()`: when `effectiveGfx.acceleration and selection.available and effectiveGfx.vulkan`, call `resolveVulkanIcd(gpuRoots, 0, selection.vendor)`. If empty: reject when `not effectiveGfx.fallbackSoftware`, otherwise fall back cleanly (`effectiveGfx.vulkan = false`). Pass `vulkan = effectiveGfx.vulkan, vulkanIcd = vulkanIcd` through `projectGenericGraphics` → `gpuEnvironment()`.
  2. In `applyGraphics()` (direct account-owned generic launches such as `l3afpad.desktop` / `thunar.desktop` when an administrator configures `renderer = "vulkan"`): discover the selected GPU and resolve `vulkanIcd = resolveVulkanIcd(gpuRoots, 0, selection.vendor)` before emitting `GSK_RENDERER=vulkan` / `QSG_RHI_BACKEND=vulkan` / `SDL_RENDER_DRIVER=vulkan`, emitting `VK_DRIVER_FILES`, `VK_ICD_FILENAMES`, and vendor device pinning (`__VK_LAYER_NV_optimus` or `MESA_VK_DEVICE_SELECT` + `MESA_VK_DEVICE_SELECT_FORCE_DEFAULT_DEVICE`) via `gpuEnvironment()`, and failing closed when no vendor ICD exists unless `gpu_fallback = "software"`.
  3. Extend `genericPreparationSelfTest()` to cover Vulkan ICD pinning and fail-closed rejection when `vulkanIcd` is absent under `gpu_fallback = "reject"`.

#### 4.2 Eliminate Residual `sleep(10)` Fallback Loops in Core Process Helpers (`D10`)
- **Files:** `d-i/debian/scripts/native/core/child_process.nim` (L184) and `d-i/debian/scripts/native/core/sandbox_process.nim` (L375)
- **Changes:**
  - Replace the `sleep(10)` fallback loop when `pidfd < 0` with `signalfd(SIGCHLD)` + `poll()` (for bounded grace waits) and synchronous `waitpid(pid, &status, 0)` after `SIGKILL` (matching `app-veth-podman.nim`), eliminating sleep-polling from the shared managed-apps and managed-network process lifecycle primitives.

#### 4.3 End-to-End Managed-Network Verification
- Verify across `d-i/debian/hooks/target/etc/labwc/managed-network/*.lua*`, `d-i/debian/scripts/late/security.sh`, and `d-i/debian/scripts/native/networking/` that all Schema 2 invariants hold cleanly for Forky desktop roles (`managed-network-validate --check`, `app-veth.service` + `profile app-veth-native`, masked standalone `stubby.service`/`dnsmasq.service`, enabled `systemd-resolved.service`, fail-closed `webapp-profiles.json` publication, and `firewallAllowsLan` LAN detection).

---

### Package W05 — Forky Desktop Role Packaging Closure, Separate Web Apps Overlay Theming in `labwc-appearance`, Firstboot & Source Contracts (`D11`, `D12`)

#### 5.1 Verify Forky `desktop/base.cfg` LLVM 21 / BPF Build Closure (Preserving `trixie-backports` Pins) (`D11`)
- **Files:** `d-i/forky/classes/class-select/role/desktop/{base,medium,full}.cfg`, cross-checked against `d-i/debian/apt/llvm-closure.tsv`, `d-i/forky/hooks/target/etc/apt/desktop/preferences.d/20-vendors.pref`, and `d-i/debian/tests/test_apt_llvm_runtime_selection_20261129.py`.
- **Action:**
  - **Preserve all reviewed cross-suite `trixie` and `trixie-backports` selectors in Forky roles and fragments.** Never remove or alter valid `trixie` / `trixie-backports` pins.
  - Verify that `base.cfg` L65 (`clang-21/trixie-backports libbpf-dev libelf-dev libnftables-dev`) paired with `20-vendors.pref` (`Pin-Priority: 1001` for the full LLVM 21 closure on `trixie-backports`) provides every runtime binary/library required by `build-waybar-run.py`'s `clang-21 -target bpf` command under `pkgsel/install-recommends boolean false`; if `llvm-21-linker-tools/trixie-backports` or any exact companion from `llvm-closure.tsv` is required for `desktop/base`, add only those exact `/trixie-backports` tokens to `base.cfg` L65.
  - Confirm `desktop/base`, `desktop/medium`, and `desktop/full` all include the complete runtime and build closures for `managed-network`, `managed-apps`, `web-apps`, and `waybar` (`libwpewebkit-2.0-1`, `libwpewebkit-2.0-dev`, `gstreamer1.0-pipewire`, `mesa-vulkan-drivers`, `libgtk4-layer-shell0`, `libgtk4-layer-shell-dev`, `luajit`, `libluajit-5.1-dev`, `bubblewrap`, `xdg-dbus-proxy`, `3proxy`, `dnsmasq-base`, `stubby`, `dns-root-data`, `systemd-resolved`, `waybar`, `labwc`).

#### 5.2 Separate Web Apps Manager Overlay Theme Tokens & Dual-Overlay Appearance GTK Integration (`D12`)
Give Web Apps Manager its own clean, dedicated theme variables — **zero `CALENDAR_POPUP_*` variables in `labwc-webapp-manager/style.css.tmpl`** — and expose **Calendar Popup** and **Web Apps Manager** as **two separate overlay categories under the same `"Overlays"` component** in the `labwc-appearance` GTK4 editor (following the exact `Fuzzel` multi-category pattern of `"Menu"` + `"Computer Management Menu"`):

1. **Define dedicated `WEBAPP_MANAGER_*` theme tokens:**
   - **`d-i/debian/hosts/themes/base.env`:** Add a dedicated `# Web Apps Manager overlay appearance.` block (9 independent tokens):
     ```sh
     # Web Apps Manager overlay appearance.
     WEBAPP_MANAGER_ROOT_BACKGROUND_COLOR="rgba(14, 21, 40, 0.97)"
     WEBAPP_MANAGER_ROOT_TEXT_COLOR="#edf4ff"
     WEBAPP_MANAGER_ROOT_BORDER_COLOR="rgba(111, 177, 255, 0.88)"
     WEBAPP_MANAGER_HEADER_TEXT_COLOR="#f7fbff"
     WEBAPP_MANAGER_ACCENT_BACKGROUND_COLOR="#4f8cff"
     WEBAPP_MANAGER_ACCENT_TEXT_COLOR="#071326"
     WEBAPP_MANAGER_MUTED_TEXT_COLOR="#a9c4e8"
     WEBAPP_MANAGER_BORDER_COLOR="rgba(111, 177, 255, 0.34)"
     WEBAPP_MANAGER_DIM_OPACITY="0.48"
     ```
   - **`d-i/debian/hosts/themes/theme-schema.tsv`:** Register all 9 `base` entries with their exact types (`gtk4-css-color` for the 8 color tokens and `decimal` for `WEBAPP_MANAGER_DIM_OPACITY`).
2. **Switch `labwc-webapp-manager/style.css.tmpl` strictly to `__THEME_WEBAPP_MANAGER_*__`:**
   - **`d-i/debian/hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl`:** Replace every `__THEME_CALENDAR_POPUP_*__` placeholder with its dedicated `__THEME_WEBAPP_MANAGER_*__` counterpart:
     - L11: `  background-color: __THEME_WEBAPP_MANAGER_ROOT_BACKGROUND_COLOR__;`
     - L12: `  color: __THEME_WEBAPP_MANAGER_ROOT_TEXT_COLOR__;`
     - L13: `  border: 1px solid __THEME_WEBAPP_MANAGER_ROOT_BORDER_COLOR__;`
     - L19: `  color: __THEME_WEBAPP_MANAGER_HEADER_TEXT_COLOR__;`
     - L34: `  border: 1px solid __THEME_WEBAPP_MANAGER_BORDER_COLOR__;`
     - L41: `  background-color: __THEME_WEBAPP_MANAGER_ACCENT_BACKGROUND_COLOR__;`
     - L42: `  color: __THEME_WEBAPP_MANAGER_ACCENT_TEXT_COLOR__;`
     - L67: `  color: __THEME_WEBAPP_MANAGER_MUTED_TEXT_COLOR__;`
     - L88: `  border: 1px solid __THEME_WEBAPP_MANAGER_BORDER_COLOR__;`
     - L95: `  color: __THEME_WEBAPP_MANAGER_MUTED_TEXT_COLOR__;`
     - L96: `  border-top: 1px solid __THEME_WEBAPP_MANAGER_BORDER_COLOR__;`
     - L102: `  opacity: __THEME_WEBAPP_MANAGER_DIM_OPACITY__;`
3. **Register two independent overlay categories under the same `"Overlays"` component in `fields.json.tmpl`:**
   - **`d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl`:**
     - Keep the stable component `id: "CALENDAR_POPUP"` (preserving `ComponentNames` and all existing `CALENDAR_POPUP_*` field keys), set its UI label to `"label": "Overlays"` (and `"component_label": "Overlays"` on its fields), and update `"field_count": 19` (`10` Calendar Popup fields + `9` Web Apps Manager fields).
     - Keep all 10 `CALENDAR_POPUP_*` fields cleanly scoped to `category: "Calendar Popup"` (mapping exclusively to `labwc-calendar-popup/style.css`).
     - Add 9 brand-new, independent `WEBAPP_MANAGER_*` fields under the same component (`component: "CALENDAR_POPUP"`, `component_label: "Overlays"`) with `category: "Web Apps Manager"` mapping exclusively to `labwc-webapp-manager/style.css`:
       - `WEBAPP_MANAGER_ROOT_BACKGROUND_COLOR` (`gtk4-css-color`, L11)
       - `WEBAPP_MANAGER_ROOT_TEXT_COLOR` (`gtk4-css-color`, L12)
       - `WEBAPP_MANAGER_ROOT_BORDER_COLOR` (`gtk4-css-color`, L13)
       - `WEBAPP_MANAGER_HEADER_TEXT_COLOR` (`gtk4-css-color`, L19)
       - `WEBAPP_MANAGER_ACCENT_BACKGROUND_COLOR` (`gtk4-css-color`, L41)
       - `WEBAPP_MANAGER_ACCENT_TEXT_COLOR` (`gtk4-css-color`, L42)
       - `WEBAPP_MANAGER_MUTED_TEXT_COLOR` (`gtk4-css-color`, L67, L95)
       - `WEBAPP_MANAGER_BORDER_COLOR` (`gtk4-css-color`, L34, L88, L96)
       - `WEBAPP_MANAGER_DIM_OPACITY` (`decimal`, L102)
   - Result in the Appearance GTK4 app: selecting **Component → Overlays** gives the user a clean **Category** dropdown with **`Calendar Popup`** and **`Web Apps Manager`** completely separate — editing one overlay never mutates the other, while applying a whole-overlay preset recolors both CSS targets cleanly.
4. **Wire `labwc-webapp-manager/style.css` target & service refresh in `labwc-appearance`:**
   - **`d-i/debian/scripts/native/labwc-appearance/registry.nim`:** Update `TargetId* = range[0 .. 41]` and add `(path: "labwc-webapp-manager/style.css", owner: cCalendarPopup, privileged: false)` right after `labwc-calendar-popup/style.css`.
   - **`d-i/debian/scripts/native/labwc-appearance/journal.nim`:** Add `"labwc-webapp-manager/style.css"` alongside `"labwc-calendar-popup/style.css"`.
   - **`d-i/debian/scripts/native/labwc-appearance/anchor-sources.tsv`:** Add `labwc-webapp-manager/style.css	hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl`.
   - **`d-i/debian/scripts/native/labwc-appearance/preset_render.nim`:** Add `elif base.startsWith("labwc-webapp-manager/"): result.owner = scopeCalendarPopup`.
   - **`d-i/debian/scripts/native/labwc-appearance/bounded_transport.nim`:** Add `webappManagerUnit` (`"labwc-webapp-manager.service"`) to `DesktopUnit`, `UnitNames`, and the `stopUnit` allowlist (`if unit notin {dockUnit, calendarPopupUnit, webappManagerUnit}:`).
   - **`d-i/debian/scripts/native/labwc-appearance/session_ops.nim`:** Include `webappManagerUnit` in `refreshScopes()` when `scopeCalendarPopup in scopes` and stop it via `stopUnit` (just like `calendarPopupUnit`, since both are transient `Restart=no` user overlays) so reopening Web Apps Manager picks up the updated CSS immediately.
   - **`d-i/debian/scripts/native/labwc-appearance/core_test.nim`:** Update L529 `doAssert authored.fields.len == 589 and authored.components.len == 11`.
   - **`d-i/debian/hooks/target/etc/apparmor.d/desktop/labwc-appearance`:** Add `labwc-webapp-manager` to the `~/.config/{...}/ rw` (L63) and `.managed-*` (L92) rules, and add `owner @{HOME}/.config/labwc-webapp-manager/style.css{,.internal,.external} rw,` right after L77.
   - **`d-i/debian/tests/test_appearance_assets_20261026.py`:** Update inventory assertions (`len(fields) == 589`, `authored == 701`, `sources == 42`, `targets == 42`), add `/labwc-webapp-manager/style.css.tmpl` to `test_calendar_and_gtk_menu_repeated_declarations_are_distinct`, and add `test_webapp_manager_owns_each_authored_theme_marker_once` verifying every `__THEME_WEBAPP_MANAGER_*__` token is mapped once and zero `__THEME_CALENDAR_POPUP_*__` tokens exist in `labwc-webapp-manager/style.css.tmpl`.

#### 5.3 Firstboot Validation & Source-Contract Test Closure (`D01–D12`)
- **`d-i/debian/scripts/firstboot/04-validation.sh.tmpl`:**
  - Keep L1228 fixed with `[_][_]THEME_|[_][_]INSTALLER_` (zero malformed placeholders).
  - Add concise rendered-asset checks (using zero raw `__INSTALLER_` / `__THEME_` fragments!) verifying:
    - Rendered `/etc/skel-desktop/.config/waybar/modules/battery` declares `"cursor": true`.
    - Rendered `/etc/skel-desktop/.config/waybar/style/{menu,tomat,wayscriber,taskview,apps,battery,system,notifications,lock,power}.css` and `style-common.css` contain `box:hover >` rules.
    - Rendered `/etc/apparmor.d/web-apps` uses `peer=(label=labwc-compositor)` (zero occurrences of `peer=(label=labwc)`) and includes PipeWire/SPA plugin rules.
- **`d-i/debian/tests/test_webapp_contracts.py` & `tools/check_managed_desktop_publication.py`:**
  - Add source-contract assertions locking in `D01–D12`:
    - `web-apps.tmpl`: `peer=(label=labwc-compositor)` (zero `peer=(label=labwc)`), PipeWire/SPA plugin + config rules, explicit `/dev/snd/**` and `/dev/sound/**` denials.
    - `webapp_supervisor.nim`: read-only `/etc/pipewire` bind when audio enabled + `GST_REGISTRY_FORK=no`.
    - `session/dispatch.nim`: `labwc-app (enforce)` assertion on `webapp` branch.
    - `generic_prepare.nim`: `resolveVulkanIcd()` + `gpuEnvironment(..., vulkan, vulkanIcd)`.
    - `target-assets.sh`: post-flush `labwc-webapp-manager/style.css` verification (never pre-flush, never raw `__THEME_|__INSTALLER_`).
    - `04-validation.sh.tmpl`: zero malformed `__INSTALLER_` or `__THEME_` fragments.
    - `labwc-webapp-manager/style.css.tmpl` & `labwc-appearance`: uses exclusively `__THEME_WEBAPP_MANAGER_*__` (zero `__THEME_CALENDAR_POPUP_*__`), registered under separate `"Web Apps Manager"` category in `fields.json.tmpl`, `registry.nim`, `journal.nim`, `anchor-sources.tsv`, `bounded_transport.nim`, `session_ops.nim`, and `etc/apparmor.d/desktop/labwc-appearance`.

---

## 5. Agent Scoped Checks vs. Operator Acceptance Gates

### 5.1 Agent-Allowed Read-Only Syntax & Data Checks (Run Before Each Checkpoint)
After each work package (W01–W05), run ONLY the permitted scoped data-only checks from repository root:
```sh
/usr/bin/python3 -I -B .agents/skills/preseed-tools/scripts/source_check.py <explicit-changed-files>
/usr/bin/python3 -I -B .agents/skills/preseed-tools/scripts/skill_check.py preseed-installer preseed-waybar preseed-tools preseed-appearance
```
Never run compilers, `nim check`, `Makefile` targets, `tools/*` scripts, unit tests, payload generators, or host mutations as an agent. Never edit generated artifacts (`d-i/forky/{payload.tar.gz,payload.manifest,source.sh,receipt.json,support-matrix.json,preseed.cfg}`, `d-i/trixie/*`, `d-i/debian/catalog/placeholder-registry.*`, `d-i/debian/catalog/compiled/*`).

### 5.2 Operator Post-Implementation Refresh & Install-Readiness Acceptance Sequence
After reviewing and merging the authored source changes, the **operator** runs:
1. **Refresh generated placeholder registry & suite payloads:**
   ```sh
   python3 tools/validate_placeholder_registry.py --refresh
   make build
   ```
2. **Full static, syntax, theme, and contract validation:**
   ```sh
   make check
   make audit
   make test
   make validate
   ```
3. **Isolated Forky native compile matrix:**
   - Run the operator isolated native compile matrix for Forky `amd64` desktop roles (`desktop/base`, `desktop/medium`, `desktop/full`), confirming all `managed-network`, `managed-apps`, `web-apps`, `labwc-appearance`, and `waybar` native binaries compile cleanly and pass ELF/self-test admission.
4. **Live Forky Desktop Acceptance Verification:**
   - Fresh install test for `desktop/base`, `desktop/medium`, and `desktop/full` confirming zero firstboot failures (`04-validation.sh`).
   - Hover over all 13 Waybar buttons (Menu, Tomat, Wayscriber, Task view, App drawer + drawer children, Battery, Quick settings, Keyboard layout, Satty/Screenshot, System settings, Notifications, Lock, Power) and confirm visible hover highlight colors AND pointer cursor on Battery (and all interactive buttons).
   - Open `labwc-desktop-appearance` → **Overlays** → verify **`Calendar Popup`** and **`Web Apps Manager`** appear as two independent categories with their own colors/settings, edit each independently, and verify each overlay updates only its own stylesheet (`labwc-calendar-popup/style.css` vs `labwc-webapp-manager/style.css`).
   - Launch `labwc-webapp-manager --toggle` from Quick Settings right-click, create/edit/launch a WPE web app, verify Wayland rendering + PipeWire audio + enforcing AppArmor (`aa-status` + zero `DENIED` audit entries) + `managed-networkctl verify` + `managed-networkctl verify-native-dns`.
