# Debian Forky Desktop Install-Readiness, Managed Stack & Waybar Remediation — Source Implementation

## Role

Act as a Principal Native Linux Systems & Desktop Engineer implementing production source across Debian Installer shell/Perl staging, Waybar 0.16.0 GTK3 CSS & JSON modules, Nim (`--mm:arc`, `--opt:speed`), narrow C ABI bridges, LuaJIT 5.1 Schema 2 policy configuration, GTK4 + `gtk4-layer-shell`, WPE WebKit 2.54+ / WPEPlatform Wayland, `labwc-appearance`, enforcing AppArmor, Bubblewrap, systemd, static source linters, and `AGENTS.md` / skill governance.

## Mission

Implement **`docs/forky-install-readiness-audit-plan.md`** in full (**Work Packages W01–W05**, closing verified defects **D01–D12**) so that **Debian Forky `amd64` desktop roles (`desktop/base`, `desktop/medium`, `desktop/full`)** are install-ready and free of placeholder-registry, Waybar hover/cursor, AppArmor, PipeWire, Vulkan ICD, batch-staging, and appearance-theming failures.

### Suite & Role Architecture Rules (Non-Negotiable)
- **Debian Trixie is strictly server-only** — Trixie will never install any desktop role. Keep server-only paths (Trixie servers and Forky servers) clean and isolated from desktop-only assets/binaries.
- **Debian Forky targets both servers and all desktop roles (`desktop/base`, `desktop/medium`, `desktop/full`).** All Native Nim desktop components, Labwc, Waybar, `labwc-appearance`, `managed-network` desktop enforcement, `managed-apps`, and `web-apps` belong exclusively to **Forky desktop**.
- **Preserve all reviewed cross-suite APT selectors in Forky:** Keep intentional `trixie` and `trixie-backports` package pins in Forky roles/fragments (e.g., `clang-21/trixie-backports`, `libllvm21/trixie-backports`, `apparmor-profiles-extra/trixie`, vendor Debian 13 archives, and package-scoped Experimental pins) where packages are absent from Forky. Never strip or rewrite them.

All file paths and commands assume execution from the repository root (`workspace/debian-preseed/`).

## Session Startup & Git Workflow

Initialize the Git development cycle once from the repository root and export the private disk-backed temporary scratch environment into the active shell (source `session.sh`; a child process cannot export variables to its parent):

```sh
/usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py init &&
    . .agents/skills/git-work-task/scripts/session.sh
```

If startup has already initialized the task checkout, source only `. .agents/skills/git-work-task/scripts/session.sh`. Repeat sourcing in any new shell session.

Publish clean, coherent checkpoints regularly (after each completed work package W01–W05) and before final completion:

```sh
/usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py publish "Describe changes"
```

Never reset, rebase, force-push, stash, delete/recreate the development branch, merge into the baseline, or bypass Git hooks/filters. Never edit protected generated artifacts (`d-i/forky/{payload.tar.gz,payload.manifest,source.sh,receipt.json,support-matrix.json,preseed.cfg}`, `d-i/trixie/*`, `d-i/debian/catalog/placeholder-registry.*`, `d-i/debian/catalog/compiled/*`).

## Execution & Verification Boundary

- **Allowed:** Source navigation/editing, permitted `git_work.py` synchronization/checkpointing, and explicitly scoped data-only checks on changed files:
  - `/usr/bin/python3 -I -B .agents/skills/preseed-tools/scripts/source_check.py <explicit-changed-files>`
  - `/usr/bin/python3 -I -B .agents/skills/preseed-tools/scripts/skill_check.py preseed-installer preseed-waybar preseed-tools preseed-appearance`
- **Never run:** Builds, compilers, `nim check`, `Makefile` targets, unit/integration/GTK/self tests, benchmarks, generators/renderers, package solvers, package installation, installers, deployments, any scripts under `tools/`, AppArmor loads, systemd/host mutations, or CI pipelines/jobs. Defer all registry refresh, payload generation, compilation, test suite, and live hardware verification explicitly to the operator.

## Authoritative Scope & Ordered Execution (W01–W05)

Read live source files and applicable owner skills (`.agents/skills/preseed-installer`, `preseed-waybar`, `preseed-tools`, `preseed-appearance`, `preseed-web-apps-runtime`, `preseed-web-apps-manager`, `preseed-apps`, `preseed-network`, `preseed-security`, `preseed-apt`, `preseed-desktop`, `preseed-native`, `preseed-nim`) before editing. Implement **W01 → W05** in strict order without skipping any owner:

### 1. W01 — Placeholder Registry Fix, Batch Staging Fix & Permanent Prevention Gates (`D01`, `D02`, `D05`)
- **`d-i/debian/scripts/firstboot/04-validation.sh.tmpl` (L1228):** Replace literal `"__THEME_|__INSTALLER_"` with `'[_][_]THEME_|[_][_]INSTALLER_'` so `validate_placeholder_registry.py --refresh` never sees a malformed `__INSTALLER_" __` fragment while preserving identical runtime `grep -E` matching.
- **`d-i/debian/scripts/desktop/components/target-assets.sh` (L449–462 & post-flush verification):** Remove the broken pre-flush `grep -qE '__THEME_|__INSTALLER_'` and invalid `apply_placeholder_map_to_target ... "$INSTALLER_THEME_MAP"` block that executes before `installer_asset_batch_flush`. Stage `labwc-webapp-manager/style.css.tmpl` via `desktop_stage_role_asset` (matching `labwc-calendar-popup/style.css.tmpl`), then verify the flushed target file **after** `installer_asset_batch_flush` using `target_asset_assert_no_unresolved_installer_placeholders` and `! grep -qE '[_][_]THEME_'`.
- **`.agents/skills/preseed-tools/scripts/source_check.py`:** Add pure-data checks (standalone-safe, zero project imports, never skipped by `deferred:template` or `shell-template-syntax`):
  1. Malformed `.tmpl` placeholder fragment validation under `d-i/debian/` (matching `validate_placeholder_registry.py`'s `FRAGMENT_ALLOWLIST` + `^__INSTALLER_[A-Z][A-Z0-9_]*__$` + `^__THEME_[A-Z][A-Z0-9_]*__$`), reporting exact line numbers.
  2. Waybar CSS custom-module hover guard rejecting `#custom-*` hover selector lists that omit `box:hover > #custom-*`.
  3. Waybar `modules/battery.tmpl` guard requiring `"cursor": true`.
- **`AGENTS.md` & Skill Governance Updates:** Update `AGENTS.md`, `d-i/debian/AGENTS.md`, `d-i/debian/apt/AGENTS.md`, `d-i/debian/hooks/target/AGENTS.md`, `d-i/debian/scripts/desktop/AGENTS.md`, and `.agents/skills/{preseed-installer,preseed-waybar,preseed-tools,preseed-appearance}/SKILL.md` (plus `preseed-waybar/references/owner.md`) to permanently codify:
  - Forky-only desktop architecture (Trixie is strictly server-only; Forky is servers + desktops) and preservation of reviewed cross-suite `trixie` / `trixie-backports` package pins in Forky roles/fragments.
  - Prohibition on literal `__INSTALLER_` / `__THEME_` fragments in `.tmpl` files and mandatory `source_check.py` execution on changed templates/CSS/scripts.
  - Batch-flush ordering rule before inspecting staged target files.
  - Waybar 0.16.0 `GtkBox` (`box:hover >`) custom-module hover contract, `"cursor": true` rule, and `labwc-appearance/fields.json.tmpl` 1-based line-number preservation invariant.

### 2. W02 — Waybar 0.16.0 Custom Module Hover Highlight Restoration (All 13 Buttons) & Battery Cursor (`D03`, `D04`)
- **Critical Line-Number Invariant:** `d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl` binds exact 1-based line numbers inside `waybar/style/*.css.tmpl` and `waybar/modules/battery.tmpl`. Keep every CSS selector list update on its **exact existing single line** (zero line-count delta in CSS files), and append `"cursor": true` at the **end** of `"custom/battery"` in `modules/battery.tmpl` (after `"tooltip": true`) so zero existing line numbers shift.
- **Update all 11 Waybar CSS templates** to pair `box:hover >` (Waybar 0.16.0 unnamed `GtkBox` wrapper receiving `PRELIGHT`) and `widget:hover >` (GTK3 real CSS node name for `GtkEventBox`) alongside `eventbox:hover >` and `:hover`:
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/menu.css.tmpl` (`#custom-launcher`)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/tomat.css.tmpl` (`#custom-tomat`)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/wayscriber.css.tmpl` (`#custom-wayscriber`)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/taskview.css.tmpl` (`#custom-window-switcher`)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/apps.css.tmpl` (`#custom-apps`, `#apps` direct hover over latched drawer, and `#custom-app-{sleek,terminal,files,tuta,notes}`)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/battery.css.tmpl` (`#custom-battery`)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style-common.css.tmpl` (L407 & L413: `window#waybar.{internal,external} box:hover > #custom-battery, window#waybar.{internal,external} widget:hover > #custom-battery,` so the 4-edge animated status outline works on `#custom-battery`)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/system.css.tmpl` (`#custom-system`, `#network`, `#bluetooth`, `#custom-keyboard`, `#custom-screenshot` idle & recording, `#custom-settings`, plus unified `#quick-controls` hover block)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/notifications.css.tmpl` (`#custom-notifications` normal/dnd/error, ensuring `box:hover > #custom-notifications.error` outranks `#custom-notifications.error:not(:hover)`)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/lock.css.tmpl` (`#custom-lock`)
  - `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/style/power.css.tmpl` (`#custom-power`)
- **Update Waybar module templates for pointer cursor:**
  - Append `"cursor": true` to `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/modules/battery.tmpl` (at the end of `"custom/battery"` after `"tooltip": true`).
  - Explicitly set `"cursor": true` on `internal-launcher.tmpl`, `external-launcher.tmpl`, `window-switcher.tmpl`, `apps.tmpl`, `app-{terminal,files,tuta,notes,sleek}.tmpl`, `system.tmpl` (`custom/system` and `custom/settings`), `keyboard.tmpl`, `screenshot.tmpl`, `network.tmpl`, and `bluetooth.tmpl`.
- **Update GTK3 & CSS regression tests:**
  - `d-i/debian/tests/fixtures/waybar-icon-colors-gtk.py`: add full Waybar 0.16.0 `GtkBox` (`box`) parent-hover coverage for all 13 reported buttons (setting `PRELIGHT` only on the unnamed `GtkBox`, clearing `PRELIGHT` on the child `#custom-*` `GtkLabel`) verifying BOTH rendered background highlight color/gradient AND foreground/icon color across `internal` and `external` layouts.
  - `d-i/debian/tests/test_icon_colors_20260923.py`: assert `box_hover_cases` alongside `eventbox_hover_cases`, reconcile stale `bar['battery']` lookup to `bar['custom/battery']['format-icons']`, and assert `bar['custom/battery']['cursor'] is True`.
  - `d-i/debian/tests/test_drawer_native_icons_20260920.py`: update L112–114 to verify parsed selector lists (`box:hover > #custom-...` and `#custom-...:hover`) and expected hover backgrounds without brittle raw-string matching.

### 3. W03 — Web-Apps Enforcing AppArmor, PipeWire Sandbox & Dispatch Confinement (`D06`, `D07`, `D08`)
- **`d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl`:**
  - Fix wrong Wayland compositor peer label at L160 (`webapp-runtime`), L211 (`webapp-wpe-aux`), and L413 (`labwc-webapp-manager`): change `peer=(label=labwc)` → `peer=(label=labwc-compositor)`.
  - Add PipeWire/SPA client plugin & config read/mmap rules (`/usr/lib/x86_64-linux-gnu/pipewire-0.3/** mr`, `/usr/lib/x86_64-linux-gnu/spa-0.2/** mr`, `/usr/share/pipewire/{,**} r`, `/usr/share/spa-0.2/{,**} r`, `/etc/pipewire/{,**} r`) plus explicit raw sound-device denials (`deny /dev/snd/{,**} rwklm,`, `deny /dev/sound/{,**} rwklm,`) to `labwc-app//webapp-runtime` and `labwc-app//webapp-wpe-aux`.
- **`d-i/debian/scripts/native/application/webapp_supervisor.nim`:**
  - Bind `/etc/pipewire` read-only into the sandbox when `rtReq.audio` is true (and not maintenance mode) if present on the host.
  - Set `GST_REGISTRY_FORK=no` in `envPairsList` so GStreamer inspects plugins in-process instead of attempting to fork `gst-plugin-scanner`.
- **`d-i/debian/scripts/native/session/dispatch.nim` (L547):** Assert `if launcherConfinementLabel() != "labwc-app (enforce)\n": reject()` on the `webapp` dispatch branch so web-app launches fail closed outside `profile labwc-app`.

### 4. W04 — Managed-Apps Vulkan ICD Parity & Core Zero-Sleep Teardown (`D09`, `D10`)
- **`d-i/debian/scripts/native/application/generic_prepare.nim`:**
  - Wire `resolveVulkanIcd(gpuRoots, 0, selection.vendor)` and `gpuEnvironment(..., vulkan = ..., vulkanIcd = vulkanIcd)` into both `temporaryCommand()` and `applyGraphics()` when `gfx.vulkan` is selected, emitting `VK_DRIVER_FILES`/`VK_ICD_FILENAMES` + vendor device pinning and failing closed when no vendor ICD exists unless `gpu_fallback = "software"`.
  - Extend `genericPreparationSelfTest()` to cover Vulkan ICD pinning and fail-closed rejection.
- **`d-i/debian/scripts/native/core/{child_process,sandbox_process}.nim`:**
  - Replace the `sleep(10)` loops on the `pidfd < 0` fallback teardown path with bounded `signalfd(SIGCHLD)` / synchronous `waitpid` after `SIGKILL`, matching `app-veth-podman.nim`.

### 5. W05 — Forky Desktop Role Packaging Closure, Separate Web Apps Overlay Theming in `labwc-appearance`, Firstboot & Source Contracts (`D11`, `D12`)
- **`d-i/forky/classes/class-select/role/desktop/base.cfg`:** Verify L65 (`clang-21/trixie-backports libbpf-dev libelf-dev libnftables-dev`) against `d-i/debian/apt/llvm-closure.tsv`, `20-vendors.pref`, and `build-waybar-run.py` so `managed-veth-broker` BPF builds resolve cleanly under `pkgsel/install-recommends boolean false` across `desktop/base`, `desktop/medium`, and `desktop/full`. Preserve all reviewed `trixie` and `trixie-backports` selectors!
- **Separate `WEBAPP_MANAGER_*` Theme Tokens & Dual-Overlay Appearance GTK Integration:**
  - Add 9 dedicated `WEBAPP_MANAGER_*` tokens (`ROOT_BACKGROUND_COLOR`, `ROOT_TEXT_COLOR`, `ROOT_BORDER_COLOR`, `HEADER_TEXT_COLOR`, `ACCENT_BACKGROUND_COLOR`, `ACCENT_TEXT_COLOR`, `MUTED_TEXT_COLOR`, `BORDER_COLOR`, `DIM_OPACITY`) to `d-i/debian/hosts/themes/base.env` and `d-i/debian/hosts/themes/theme-schema.tsv`.
  - Rewrite `d-i/debian/hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl` to use ONLY `__THEME_WEBAPP_MANAGER_*__` tokens (**zero `__THEME_CALENDAR_POPUP_*__` tokens!**).
  - In `d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl`, keep stable component `id: "CALENDAR_POPUP"` with UI label `"Overlays"` (`field_count: 19`) and expose **two completely separate categories** under it: **`"Calendar Popup"`** (the 10 `CALENDAR_POPUP_*` fields → `labwc-calendar-popup/style.css`) and **`"Web Apps Manager"`** (the 9 new `WEBAPP_MANAGER_*` fields → `labwc-webapp-manager/style.css`).
  - Register `labwc-webapp-manager/style.css` across `d-i/debian/scripts/native/labwc-appearance/{registry.nim,journal.nim,anchor-sources.tsv,preset_render.nim,bounded_transport.nim,session_ops.nim,core_test.nim}` (including `webappManagerUnit` `"labwc-webapp-manager.service"` stop-on-refresh alongside `calendarPopupUnit`), permit `labwc-webapp-manager` writes in `d-i/debian/hooks/target/etc/apparmor.d/desktop/labwc-appearance`, and update `d-i/debian/tests/test_appearance_assets_20261026.py`.
- **`d-i/debian/scripts/firstboot/04-validation.sh.tmpl`:** Add concise rendered-asset assertions (zero malformed placeholder fragments!) for `waybar/modules/battery` `"cursor": true`, Waybar custom-button `box:hover >` selectors, and `/etc/apparmor.d/web-apps` `peer=(label=labwc-compositor)` + PipeWire rules.
- **Source Contracts (`d-i/debian/tests/test_webapp_contracts.py` & `tools/check_managed_desktop_publication.py`):** Lock in all `D01–D12` invariants (including zero `__THEME_CALENDAR_POPUP_*__` tokens in `labwc-webapp-manager/style.css.tmpl`).

## Non-Negotiable Quality & Reporting Rules

- **Speed, Performance & Reliability:** Zero healthy-idle polling, zero `sleep()`/`nanosleep()`/busy-spin loops, zero blocking `poll()` on GTK4 or supervisor main loops, one-shot monotonic deadlines disarmed on completion, zero `GSource` double-remove warnings, exact reverse-order teardown, and zero exceptions crossing C callbacks.
- **Security & Authority:** Fail closed everywhere. Never widen AppArmor wildcards, never switch profiles to complain mode, never evaluate user Lua in privileged code, never weaken existing tests, and never install desktop components onto server roles (Trixie or Forky servers).
- **Final Report:** Report published checkpoints, work packages closed (`W01–W05` / `D01–D12`), scoped `source_check.py` / `skill_check.py` results run, any remaining source blockers, stale generated products requiring operator refresh (`placeholder-registry.*`, suite payloads/receipts), and the exact deferred operator acceptance commands (without claiming compile, runtime, or merge readiness).
