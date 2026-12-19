# Managed-Network, Managed-Apps & Web-Apps End-to-End Remediation Plan

> **Execution root:** All paths, references, and commands in this plan assume execution from the repository root (`workspace/debian-preseed/`).
> **Target scope:** Debian Forky `amd64` desktop roles (`desktop/base`, `desktop/medium`, `desktop/full`). Debian Trixie and all server roles remain unchanged.
> **Authoritative invariants:** Native compiled Nim (`--mm:arc`, `--opt:speed`), narrow C ABI bridges, LuaJIT 5.1 literal-only policy evaluation (JIT disabled), Schema 2 managed-network and managed-apps authority separation, enforcing AppArmor confinement, fail-closed admission, and strictly event-driven/signal-driven lifecycles with zero healthy-idle polling.

---

## 1. Executive Audit Summary

A complete source-level audit of the **managed-network**, **managed-apps**, and **web-apps** implementations across native Nim/C code, Lua Schema 2 configuration, AppArmor profiles, systemd units, Debian Forky role packaging, installer target publication, desktop staging/reconciliation, firstboot validation, and source-contract suites uncovered **18 concrete defects (F01–F18)**:

- **1 hard compilation failure** on Debian Forky (`F01`: nonexistent `WebSetting` enum identifiers in `session/dispatch.nim` breaking `session-dispatch` and `app-launcher`).
- **6 critical live-runtime AppArmor / systemd blockers** that would prevent web apps and managed-network projection from working under enforcing confinement on a fresh Forky desktop (`F04`, `F05`, `F06`, `F07`, `F08`).
- **2 Forky desktop role packaging & Vulkan ICD gaps** (`F03`: missing `gstreamer1.0-pipewire` and `mesa-vulkan-drivers` under `pkgsel/install-recommends boolean false`; `F09`: missing Vulkan ICD manifest validation and `VK_DRIVER_FILES`/`VK_ICD_FILENAMES`/`MESA_VK_DEVICE_SELECT` pinning in `hardware/gpu_selection.nim`).
- **4 correctness, memory-safety & Schema 2 contract bugs** (`F10`: hardcoded `browser_lan` firewall name check in `managed_network_generation.nim`; `F12`: `autoplay = "deny"` disabling all HTML5 media via `enable-media = FALSE` in `engine_wpe.c`; `F13`: async D-Bus portal `Response` vs call-finish double-free/UAF race + popup focus mute bug in `engine_wpe.c`; `F15`: read-only CLI/manager calls still invoking `r.recover()` and acquiring `r.lock`).
- **4 performance, event-driven lifecycle & GTK4 UX defects** (`F11`: `nanosleep` fallback loop and raw `kill()` in `app-veth-podman.nim`; `F16`: worker-thread 100% CPU `trySend` busy-spin in `manager_main.nim` and missing `closing`-state wait in `manager_control.nim`; `F17`: Clone dialog hang on shutdown, permission inheritance clobbering, missing `Admin Locked` badge on root-denied permissions, and double `g_source_remove` GLib criticals in `manager_gtk.c`; `F02`: target-ownership tracking leak for staged `native_webapp_*` files in `target-publication.sh`).
- **1 desktop reconciliation, theme sync & validation gap** (`F18`: existing-user Waybar multi-output `config` reconciliation, optional `labwc-appearance` CSS sync for `labwc-webapp-manager/style.css`, and firstboot/contract coverage for F01–F18).

Closing **R01–R06** resolves every confirmed defect so that all three Forky desktop roles (`desktop/base`, `desktop/medium`, `desktop/full`) build cleanly, install cleanly, pass all firstboot checks, and run smoothly under enforcing AppArmor with full event-driven performance and reliability.

---

## 2. Verified Defect Ledger (F01–F18)

| ID | Severity | Subsystem | Verified Location | Concrete Defect |
|---|---|---|---|---|
| **F01** | Critical (Compile) | Web-Apps / Managed-Apps | `d-i/debian/scripts/native/session/dispatch.nim` L582–591 | References nonexistent `WebSetting` identifiers `memoryMaxBytes`, `startTimeoutSec`, `stopTimeoutSec`; actual enum members in `d-i/debian/scripts/native/web-apps/preferences.nim` L32–33 are `memoryMax`, `startTimeout`, `stopTimeout`. Breaks compilation of `session-dispatch` and `app-launcher` on Forky. |
| **F02** | High (Installer) | Installer / Publication | `d-i/debian/scripts/common/modules/target-publication.sh` L709–722, L760–1065, L1235–1257 | Stages 10 `native_webapp_*` inputs for `app-launcher`, `session-dispatch`, and `sandbox-supervisor`, but `cleanup_native_build()` never calls `installer_target_ownership_forget` for any of them. Also emits misleading `'calendar compiler input inventory'` error text when validating `scripts/native/web-apps/build-inputs.tsv`. |
| **F03** | High (Packaging) | Forky Desktop Roles | `d-i/forky/classes/class-select/role/desktop/{base,medium,full}.cfg` | With `pkgsel/install-recommends boolean false`, all three Forky desktop roles omit `gstreamer1.0-pipewire` (causing silent WPE WebKit audio because `webapp_supervisor.nim` binds only `pipewire-0`) and omit `mesa-vulkan-drivers` (needed for managed-apps `renderer = "vulkan"` on Intel/AMD Mesa). |
| **F04** | Critical (Runtime) | Managed-Network / AppArmor | `d-i/debian/hooks/target/etc/apparmor.d/desktop/app-veth.tmpl` L204; `d-i/debian/scripts/native/networking/managed_veth_broker.nim` L17424, L18708 | `profile app-veth-native` omits `webapp-profiles.json` and `.webapp-profiles.json.tmp.*` under `__INSTALLER_PATH_DIR_RUN__/labwc/managed-network/`. AppArmor denies atomic publication of `/run/labwc/managed-network/webapp-profiles.json`, and `managed_veth_broker.nim` silently `discard`s the failure. |
| **F05** | Critical (Runtime) | Web-Apps / AppArmor | `d-i/debian/hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl` L6144–6204 | `profile labwc-session-discover` lacks read traversal rules for `@{HOME}/.config/{,labwc/,labwc/web-apps/,labwc/web-apps/applications.d/,labwc/web-apps/applications.d/*.lua}`. Every `local.webapp.*` launch fails with `EACCES` in `disc_webapp_registered()` (`session/discovery.nim` L488–510). |
| **F06** | Critical (Runtime) | Web-Apps / AppArmor / Registry | `d-i/debian/hooks/target/etc/apparmor.d/desktop/{web-apps.tmpl,desktop-wrappers.tmpl}`; `d-i/debian/scripts/native/web-apps/registry.nim` L141–160 | `registry_fs.c` (`webapp_home`, `root_directory`) walks component-by-component from `/` through `/etc/labwc/web-apps` and `/home/<user>/.config/...`, `.local/state/...`, `.local/share/...`, `.cache/...`. `labwc-app//webapp-supervisor`, `labwc-webapp`, `labwc-webapp-manager`, and `labwc-app` miss required ancestor directory read rules (`/`, `/etc/`, `/etc/labwc/`, `/home/`, `@{HOME}/`, `.config/`, `.local/`, etc.). Additionally, `openRegistry()` opens `.local/share/applications` and `.local/share/icons/hicolor/128x128/apps` even for read-only launch/supervision callers (`dispatch.nim`, `webapp_prepare.nim`, `webapp_supervisor.nim`), triggering `EACCES` in `labwc-app` and `labwc-app//webapp-supervisor`. |
| **F07** | Critical (Runtime) | Web-Apps Manager / Systemd / AppArmor | `d-i/debian/hooks/target/etc/skel-desktop/.config/systemd/user/labwc-webapp-manager.service`; `d-i/debian/hooks/target/etc/apparmor.d/desktop/{web-apps.tmpl,desktop-wrappers.tmpl}` | `labwc-webapp-manager.service` enables `NoNewPrivileges=yes` and NNP-inducing unprivileged user-manager sandboxing (`ProtectSystem=strict`, `RestrictAddressFamilies=`, `RestrictNamespaces=`, etc.), which causes the kernel to deny AppArmor `rPx -> labwc-app` with `EPERM` (`info="no new privs"`), breaking Launch, Save & Launch, Restart, Temporary launch, and Offline Maintenance from the overlay. Furthermore, `profile labwc-app` lacks `signal` rules for `labwc-webapp` and `labwc-webapp-manager`, and `labwc-webapp-manager` lacks explicit secret-path denials matching `labwc-webapp`. |
| **F08** | Critical (Runtime) | Web-Apps / Managed-Network / AppArmor | `d-i/debian/hooks/target/etc/apparmor.d/desktop/{app-veth.tmpl,web-apps.tmpl}` | `webapp_supervisor.nim` L992 spawns `labwc-webapp-manager --consent-fd` inside the broker workload cgroup leaf, but `app-veth-native` omits `labwc-webapp-manager` from `ptrace (read)` and `signal (send)` peers (and `labwc-webapp-manager` omits `ptrace (readby)` / `signal (receive)` from `app-veth-native`). Also `labwc-app//webapp-supervisor` lacks `owner @{PROC}/@{pid}/attr/{,apparmor/}exec w,` required by `aa-exec --profile=labwc-app//webapp-runtime` inside `payload_gate.nim`. |
| **F09** | High (Graphics) | Managed-Apps / GPU | `d-i/debian/scripts/native/hardware/gpu_selection.nim` L314–331; `d-i/debian/scripts/native/application/{supervisor.nim,named_prepare.nim,generic_prepare.nim}` | `gpuSelectorNames` and `named_prepare.nim` scrub `VK_*`/`MESA_VK_*`, but `gpuEnvironment()` never validates Vulkan ICD manifests under `/usr/share/vulkan/icd.d/` or emits `VK_DRIVER_FILES`/`VK_ICD_FILENAMES` (+ `MESA_VK_DEVICE_SELECT` / `__VK_LAYER_NV_optimus`) when `renderer == "vulkan"`. On hybrid Intel+NVIDIA hosts, Vulkan launches lack exact GPU/ICD pinning. |
| **F10** | Medium (Schema 2) | Managed-Network | `d-i/debian/scripts/native/networking/managed_network_generation.nim` L3155 | `webappNetworkProjectionJson()` hardcodes `"lan_access": fw.localDns == ldAllow and p.firewall == "browser_lan"`, violating Schema 2's administrator-defined policy name rule. Must derive LAN access from compiled firewall LAN-zone grants. |
| **F11** | Medium (Perf/Rel) | Managed-Network / Podman | `d-i/debian/scripts/native/app-veth-podman.nim` L145–166 | `pv_cleanup_child()` uses raw `kill(pid, SIGKILL)` instead of `SYS_pidfd_send_signal` when `pidfd >= 0`, and falls back to a `10 ms nanosleep` polling loop when `pidfd < 0`. |
| **F12** | High (Runtime) | Web-Apps Runtime | `d-i/debian/scripts/native/web-apps/engine_wpe.c` L1552–1553 | `webkit_settings_set_enable_media(settings, g_strcmp0(cfg->autoplay, "deny") != 0)` disables all HTML5 `<audio>`/`<video>` playback when `autoplay = "deny"`, instead of only governing autoplay behavior. |
| **F13** | High (Memory/UX) | Web-Apps Runtime | `d-i/debian/scripts/native/web-apps/engine_wpe.c` L710–911, L1159–1172, L1628–1635 | Async D-Bus `FileChooser` (`OpenFile`) and download (`SaveFile`) contexts can double-free / use-after-free when `on_*_response` and `on_*_called` race or during shutdown cancellation. Also `on_toplevel_state` tracks only the main window's `WPE_TOPLEVEL_STATE_ACTIVE`, erroneously muting audio when a popup toplevel is focused and `background_audio = false`. |
| **F14** | High (Audio) | Web-Apps Runtime / Supervisor | `d-i/debian/scripts/native/application/webapp_supervisor.nim` L786–787; `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl` | WPE audio inside `webapp-runtime` relies strictly on PipeWire (`pipewire-0`). Ensuring `gstreamer1.0-pipewire` is installed in all Forky desktop roles (F03) and verifying PipeWire socket admission/firstboot presence guarantees clean native PipeWire audio without widening pulse/ALSA attack surface. |
| **F15** | High (Lock/Safety) | Web-Apps Registry | `d-i/debian/scripts/native/web-apps/{manager_model.nim,cli_main.nim}` (L194, L243) | Both `manager_model.nim` and `cli_main.nim` unconditionally call `r.recover()` immediately after `openRegistry(mutating)` even when `mutating == false`, causing read-only commands (`list`, `info`, `validate`, `status`, `details`, `export`, `launch`) to acquire `r.lock` and mutate the journal. |
| **F16** | High (Perf/Race) | Web-Apps Manager | `d-i/debian/scripts/native/web-apps/{manager_main.nim,manager_control.nim}` | `manager_main.nim` L39–42 and L169–171 busy-spin at 100% CPU when `replies`/`jobs` channels are full. `manager_control.nim` L88–135 skips `waitGoneRaw` when `alive and curState == "closing"`, racing `StartUnit("replace")` against the exiting overlay so reopen becomes a silent no-op. |
| **F17** | High (UX/Stability) | Web-Apps Manager GTK4 | `d-i/debian/scripts/native/web-apps/manager_gtk.c` L501–510, L1279–1288, L1456–1476, L1756–1840, L2490–2494, L2687–2694; `manager_model.nim` | (1) `on_clone_clicked` sets `m->modal_open = TRUE` without storing `CloneDlgCtx` on `Manager`, so `close_now()` hangs until `TimeoutStopSec` SIGKILL if dismissed while Clone dialog is open. (2) `populate_form_from_json` populates all 14 permission dropdowns from compiled fallback defaults (`"ask"`/`"deny"`), causing Save to materialize all 14 permissions and break inheritance; also ignores `administrator_denied`, leaving root-denied permissions (`geolocation`, `midi`, `gamepad`) appearing unlocked and editable. (3) Unconditional `g_source_remove()` after handlers return `G_SOURCE_REMOVE` triggers GLib critical warnings on exit. |
| **F18** | Medium (Integration) | Desktop Reconciliation & Validation | `d-i/debian/scripts/desktop/components/user-config.sh`; `d-i/debian/scripts/firstboot/04-validation.sh.tmpl`; `tools/check_managed_desktop_publication.py`; `d-i/debian/tests/test_webapp_*.py` | Existing-user reconciliation copies `internal-system`/`external-system` modules without updating `waybar/config` includes for single-connector bars; `labwc-webapp-manager/style.css` is not synced on live theme switches via `labwc-appearance`; firstboot and source-contract checks do not yet enforce F01–F18 (including live `/run/labwc/managed-network/webapp-profiles.json` presence). |

---

## 3. Ordered Implementation Packages (R01–R06)

Execute packages strictly in order **R01 → R06**. Publish a clean, coherent Git checkpoint after each package (or tightly coupled pair) using the `git-work-task` helper.

---

### Package R01 — Compilation Fix, Target-Publication Cleanup & Forky Role Packaging (F01, F02, F03)

**Goal:** Eliminate the Forky compilation failure, close target-ownership tracking leaks, and guarantee required Forky desktop runtime packages (`gstreamer1.0-pipewire`, `mesa-vulkan-drivers`) across `desktop/{base,medium,full}`.

#### Concrete Edits

1. **`d-i/debian/scripts/native/session/dispatch.nim` (L579–592):**
   - Replace undefined enum names with the exact `WebSetting` members from `d-i/debian/scripts/native/web-apps/preferences.nim`:
     - `memoryMaxBytes` → `memoryMax`
     - `startTimeoutSec` → `startTimeout`
     - `stopTimeoutSec` → `stopTimeout`
   - Verify every other `WebSetting` identifier referenced in `dispatch.nim`, `webapp_prepare.nim`, `webapp_supervisor.nim`, `registry.nim`, `manager_model.nim`, and `cli_main.nim` matches `web-apps/preferences.nim` verbatim.

2. **`d-i/debian/scripts/common/modules/target-publication.sh`:**
   - In `cleanup_native_build()` (L830–875), mirror the exact `installer_webapp_target_enabled` staging blocks (L1235–1258) with matching `installer_target_ownership_forget` calls:
     - For `app-launcher` when `installer_webapp_target_enabled`: forget `native_webapp_prepare.nim`.
     - For `session-dispatch` or `app-launcher` when `installer_webapp_target_enabled`: forget `native_webapp_identity.nim`, `native_webapp_identity_glib.c`, `native_webapp_literal.nim`, `native_webapp_preferences.nim`, `native_webapp_registry.nim`, `native_webapp_registry_fs.c`, `native_webapp_control_ipc.nim`.
     - For `sandbox-supervisor` when `installer_webapp_target_enabled`: forget those 7 files plus `native_webapp_runtime_policy.nim` and `native_webapp_supervisor.nim`.
   - In the shared hierarchical inventory validation block (L705–725), compute a `native_inventory_label` (`web-apps` for `webapp-*`, `calendar` for `calendar-*`) so fatal diagnostics accurately identify the failing inventory.

3. **`d-i/forky/classes/class-select/role/desktop/{base,medium,full}.cfg`:**
   - Add `gstreamer1.0-pipewire` and `mesa-vulkan-drivers` to the `d-i pkgsel/include string` package line in **all three** Forky desktop role files (`base.cfg`, `medium.cfg`, `full.cfg`).
   - Do **not** modify any Trixie files or any server role files.
   - Verify `desktop/base.cfg` continues to resolve `clang-21/trixie-backports` via `20-vendors.pref` (`Pin-Priority: 1001` for the full LLVM-21 closure in `trixie-backports`) and inherits `nftables` from `d-i/forky/fragments/apt.cfg`.

4. **`d-i/debian/tests/test_webapp_role_packages.py`:**
   - Add `gstreamer1.0-pipewire` to the Forky-desktop-only `WPE` package assertion set (and assert `mesa-vulkan-drivers` is present on Forky desktop roles while keeping `WPE` absent on Trixie and all server roles).

#### Completion Criteria (R01)
- `dispatch.nim` uses exact `WebSetting` enum names (`cpuWeight`, `memoryMax`, `tasksMax`, `startTimeout`, `stopTimeout`).
- Every file staged by `target-publication.sh` for every managed-network, managed-apps, and web-apps build owner has a matching `installer_target_ownership_forget` in `cleanup_native_build()`.
- All three Forky desktop roles include `gstreamer1.0-pipewire` and `mesa-vulkan-drivers`; Trixie and server roles are untouched.

---

### Package R02 — AppArmor Enforce-Mode Confinement, Openat2 Traversal & Systemd NNP Fix (F04, F05, F06, F07, F08)

**Goal:** Guarantee zero AppArmor enforce-mode denials and zero NNP `EPERM` failures across the entire managed-network → managed-apps → web-apps call graph (`managed-veth-broker`, `labwc-session-discover`, `labwc-app`, `labwc-app//webapp-supervisor`, `labwc-app//webapp-runtime`, `labwc-app//webapp-dbus-proxy`, `labwc-webapp`, and `labwc-webapp-manager`).

#### Concrete Edits

1. **`d-i/debian/hooks/target/etc/apparmor.d/desktop/app-veth.tmpl` (`profile app-veth-native`):**
   - Extend the `/run/labwc/managed-network/` rule (L204) to permit atomic publication and removal of the web-app profile projection:
     `__INSTALLER_PATH_DIR_RUN__/labwc/managed-network/{activation.lock,active,transaction.json,admin.sock,webapp-profiles.json,.active.tmp-*,.transaction.json.tmp-*,.webapp-profiles.json.tmp.*} rwk,`
   - Add `labwc-webapp-manager` to `ptrace (read) peer={...}` and `signal (send) set=(exists,term,kill) peer={...}` (L214–215) so broker cgroup inspection and teardown work cleanly while a `--consent-fd` prompt is active in a workload leaf.

2. **`d-i/debian/scripts/native/networking/managed_veth_broker.nim` (L17424, L18708):**
   - Replace silent `discard schemaGeneration.writeWebAppNetworkProjection(...)` with checked publication:
     - On initial startup (`activateBrokerGeneration` call site L18708): `require(schemaGeneration.writeWebAppNetworkProjection(candidate), "broker", "failed to publish webapp network capability projection")` (inside `when defined(webappEnabled):`).
     - On live reload (`L17424`): `check(schemaGeneration.writeWebAppNetworkProjection(desired), "reload", "failed to refresh webapp network capability projection")` (or fail-closed with clean error logging before releasing rollback guard).

3. **`d-i/debian/scripts/native/web-apps/registry.nim` (L141–205, L325–352):**
   - Add `openRegistrySnapshot*(account: DesktopAccount): Registry` (or `snapshotOnly = false` parameter on `openRegistry`) that opens ONLY `home`, `config`, `records`, and `state` — skipping `receipts`, `desktops` (`.local/share/applications`), and `icons` (`.local/share/icons/hicolor/128x128/apps`).
   - Update `d-i/debian/scripts/native/session/dispatch.nim` (L574), `d-i/debian/scripts/native/application/webapp_prepare.nim` (L109), and `d-i/debian/scripts/native/application/webapp_supervisor.nim` (L593) to call `openRegistrySnapshot(account)`.
   - Ensure `registrySnapshot()` works cleanly when `r.receipts == -1`, `r.desktops == -1`, `r.icons == -1` (it only needs `r.home`, `r.config`, `r.records`, and `r.state` for the `pending` journal check!).

4. **`d-i/debian/hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl`:**
   - In **`profile labwc-session-discover`** (L6144–6204): add read-only user web-app registration existence check rules:
     ```
     owner @{HOME}/.config/ r,
     owner @{HOME}/.config/labwc/ r,
     owner @{HOME}/.config/labwc/web-apps/ r,
     owner @{HOME}/.config/labwc/web-apps/applications.d/ r,
     owner @{HOME}/.config/labwc/web-apps/applications.d/*.lua r,
     ```
   - In **`profile labwc-app`** (L2852–2856 & L2945–2953):
     - Add `labwc-webapp` and `labwc-webapp-manager` to `signal (receive) set=(term kill) peer={...}` and `signal (send) set=(chld) peer={...}`.
     - Add ancestor directory traversal and read-only `pending` journal check rules needed by `openRegistrySnapshot` (`registry_fs.c`):
       ```
       owner @{HOME}/ r,
       owner @{HOME}/.config/ r,
       owner @{HOME}/.config/labwc/ r,
       owner @{HOME}/.local/ r,
       owner @{HOME}/.local/state/ r,
       owner @{HOME}/.local/state/labwc/ r,
       owner @{HOME}/.local/state/labwc/web-apps/ r,
       owner @{HOME}/.local/state/labwc/web-apps/pending r,
       ```

5. **`d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl`:**
   - **`profile labwc-app//webapp-supervisor`:**
     - Add `openat2` ancestor directory read rules:
       `/ r,`, `__INSTALLER_PATH_DIR_ETC__/ r,`, `__INSTALLER_PATH_DIR_ETC__/labwc/ r,`, `__INSTALLER_PATH_DIR_HOME__/ r,`, `owner @{HOME}/ r,`, `owner @{HOME}/.config/ r,`, `owner @{HOME}/.config/labwc/ r,`.
     - Add `owner __INSTALLER_PATH_DIR_PROC__/@{pid}/attr/{,apparmor/}exec w,` so `aa-exec --profile=labwc-app//webapp-runtime` inside `payload_gate.nim` succeeds under enforce mode.
   - **`profile labwc-app//webapp-runtime`:**
     - Add explicit `owner __INSTALLER_PATH_DIR_PROC__/@{pid}/attr/{,apparmor/}current r,` so `runtime_domain()` reading `/proc/self/attr/current` is explicitly guaranteed independent of distro `abstractions/base` variance.
   - **`profile labwc-webapp`:**
     - Add `openat2` ancestor directory read rules: `/ r,`, `__INSTALLER_PATH_DIR_ETC__/ r,`, `__INSTALLER_PATH_DIR_ETC__/labwc/ r,`, `__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps/ r,`, `__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps/applications.d/ r,`, `__INSTALLER_PATH_DIR_HOME__/ r,`, `owner @{HOME}/ r,`, `owner @{HOME}/.config/ r,`, `owner @{HOME}/.local/ r,`, `owner @{HOME}/.local/share/ r,`, `owner @{HOME}/.local/state/ r,`, `owner @{HOME}/.cache/ r,`.
     - Add `signal (send) set=(term kill) peer=labwc-app,` and `signal (receive) set=(chld) peer=labwc-app,`.
   - **`profile labwc-webapp-manager`:**
     - Add `openat2` ancestor directory read rules: `/ r,`, `__INSTALLER_PATH_DIR_ETC__/ r,`, `__INSTALLER_PATH_DIR_ETC__/labwc/ r,`, `__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps/ r,`, `__INSTALLER_PATH_DIR_ETC__/labwc/managed-apps/applications.d/ r,`, `__INSTALLER_PATH_DIR_HOME__/ r,`, `owner @{HOME}/ r,`, `owner @{HOME}/.config/ r,`, `owner @{HOME}/.local/ r,`, `owner @{HOME}/.local/share/ r,`, `owner @{HOME}/.local/state/ r,`, `owner @{HOME}/.cache/ r,`.
     - Add `ptrace (readby) peer=app-veth-native,` and `signal (receive) set=(exists,term,kill,int,hup) peer=app-veth-native,` (for `--consent-fd` spawned inside broker cgroup).
     - Add `signal (send) set=(term kill) peer=labwc-app,` and `signal (receive) set=(chld) peer=labwc-app,`.
     - Add explicit secret denials matching `labwc-webapp` (defense-in-depth now that user-unit NNP directives are removed for `rPx`):
       ```
       deny @{HOME}/.{ssh,gnupg,password-store,aws,kube}/** rwk,
       deny @{HOME}/.netrc rwk,
       deny @{HOME}/.local/share/keyrings/** rwk,
       deny @{HOME}/.config/{chromium,vivaldi,microsoft-edge,Bitwarden,Filen,obsidian,keepassxc,tuta-mail}/** rwk,
       ```

6. **`d-i/debian/hooks/target/etc/skel-desktop/.config/systemd/user/labwc-webapp-manager.service`:**
   - Remove NNP-inducing user-manager directives (`NoNewPrivileges=yes`, `PrivateTmp=yes`, `ProtectSystem=strict`, `ProtectKernelTunables=yes`, `ProtectKernelModules=yes`, `ProtectControlGroups=yes`, `RestrictAddressFamilies=AF_UNIX`, `RestrictNamespaces=yes`, `RestrictRealtime=yes`, `RestrictSUIDSGID=yes`, `LockPersonality=yes`, `SystemCallArchitectures=native`, `ReadWritePaths=`, `InaccessiblePaths=`).
   - Set `NoNewPrivileges=no` with an explicit comment explaining that enforcing AppArmor (`labwc-webapp-manager`) owns filesystem/network/secret confinement and requires non-NNP exec to perform `rPx -> labwc-app` on launch/restart/maintenance (matching `codex-app-server.service` and `waybar.service`).
   - Retain `Type=notify`, `NotifyAccess=main`, `EnvironmentFile=-%t/labwc/web-apps/manager.env`, `Restart=no`, `KillMode=control-group`, `TimeoutStartSec=10s`, `TimeoutStopSec=10s`, `UMask=0077`, `LimitNOFILE=1024`, `TasksMax=64`, `LimitCORE=0`, `Environment=GDK_BACKEND=wayland`, and `UnsetEnvironment=LD_PRELOAD LD_AUDIT LD_LIBRARY_PATH PYTHONPATH PYTHONHOME GI_TYPELIB_PATH GIO_MODULE_DIR GTK_MODULES DISPLAY XAUTHORITY`.

#### Completion Criteria (R02)
- Every `openat2` walk in `registry_fs.c`, `discovery.nim`, `control_ipc.nim`, `icon_store.c`, and `managed_network_generation.nim` is explicitly permitted by its owning enforcing AppArmor profile without wildcard widening.
- `labwc-webapp-manager.service` can cleanly `rPx -> labwc-app` without `EPERM` while retaining enforcing AppArmor confinement and explicit secret denials.
- `managed-veth-broker` fails closed if `webapp-profiles.json` cannot be published on Forky targets.

---

### Package R03 — Managed-Network & Managed-Apps Vulkan ICD Pinning, Schema 2 Parity & Zero-Polling Cleanup (F09, F10, F11)

**Goal:** Complete Vulkan GPU/ICD isolation in `managed-apps`, remove the hardcoded policy name from `managed-network`, and eliminate the remaining `nanosleep` fallback in `app-veth-podman.nim`.

#### Concrete Edits

1. **`d-i/debian/scripts/native/hardware/gpu_selection.nim` & consumers (`supervisor.nim`, `named_prepare.nim`, `generic_prepare.nim`, `session/dispatch.nim`, `entrypoints/gpu_select.nim`):**
   - Extend `GpuRoots` with `vulkanIcd*: string` (default `"__INSTALLER_PATH_DIR_USR_SHARE__/vulkan/icd.d"`).
   - Add `resolveVulkanIcd*(roots: GpuRoots; owner: uint32; vendor: string): string` that reads and validates root-owned JSON manifests under `roots.vulkanIcd` using the same bounded `parseManagedJson` helper as `validateEgl`:
     - For `vendor == "nvidia"`: exact `nvidia_icd.json` (`ICD.library_path` contains `libGLX_nvidia.so`).
     - For `vendor == "intel"`: exact `intel_icd.x86_64.json` (or `intel_hasvk_icd.x86_64.json` fallback only if `intel_icd.x86_64.json` absent; verify exact Debian Forky `mesa-vulkan-drivers` filename).
     - For `vendor == "amd"`: exact `radeon_icd.x86_64.json`.
   - Extend `gpuEnvironment(selection, devRoot, eglRoot, vulkan = false, vulkanIcd = "")`:
     - When `vulkan == true`: require a validated `vulkanIcd` manifest path; set `VK_DRIVER_FILES = vulkanIcd`, `VK_ICD_FILENAMES = vulkanIcd`, and for `nvidia` set `__VK_LAYER_NV_optimus = "NVIDIA_only"` (for `intel`/`amd`, set `MESA_VK_DEVICE_SELECT_FORCE_DEFAULT_DEVICE = "1"` when vendor/device IDs are known from sysfs).
     - Never inject Vulkan ICD variables when `vulkan == false` (keep existing `gpuSelectionSelfTest` behavior intact for default OpenGL path and add explicit Vulkan ICD test vectors!).
   - In `supervisor.nim`, `named_prepare.nim`, `generic_prepare.nim`, and `dispatch.nim` (`projectGenericGraphics`), when `gfx.vulkan` is true:
     - Resolve `vulkanIcd` via `resolveVulkanIcd`; if unavailable, fall back to software ONLY if `gfx.fallbackSoftware` is true (updating `gfx.vulkan = false`, `gfx.acceleration = false`, `gfx.renderer = "software"`), otherwise reject fail-closed!
     - Ensure `desktop-wrappers.tmpl` / `abstractions/native-gpu-selection` permits reading `__INSTALLER_PATH_DIR_USR_SHARE__/vulkan/icd.d/{,*.json}`.

2. **`d-i/debian/scripts/native/networking/managed_network_generation.nim` (L3135–3170):**
   - Add a pure helper `firewallAllowsLan*(fw: FirewallPolicy): bool` (inspecting compiled allow rules in `fw` for destination zone `lan` or RFC1918/ULA LAN targets rather than matching a hardcoded policy name).
   - Replace `"lan_access": fw.localDns == ldAllow and p.firewall == "browser_lan"` with `"lan_access": firewallAllowsLan(fw)`.
   - Add a unit assertion in `candidateLiteralSelfTest` verifying that a custom LAN-allowing firewall policy reports `lan_access == true` while `browser` reports `lan_access == false`.

3. **`d-i/debian/scripts/native/app-veth-podman.nim` (L145–166):**
   - In `pv_cleanup_child(pid_t pid, int pidfd)`:
     - When `pidfd >= 0`: use `syscall(SYS_pidfd_send_signal, pidfd, SIGKILL, NULL, 0U)` instead of raw `kill(pid, SIGKILL)`, then `poll(&f, 1, left)` on `pidfd` until exit and reap with `waitpid(pid, &status, WNOHANG)`.
     - When `pidfd < 0` (only if `pidfd_open` failed immediately after `fork()`): send `kill(pid, SIGKILL)` and reap synchronously via `waitpid(pid, &status, 0)` (retrying only `EINTR`), completely removing the `10 ms nanosleep` polling loop and `<time.h>` sleep dependency.

#### Completion Criteria (R03)
- Vulkan selection validates real vendor ICD manifests, pins `VK_DRIVER_FILES`/`VK_ICD_FILENAMES`, and fails closed (or falls back strictly under explicit same-layer `gpu_fallback = "software"`) when ICDs are missing.
- `webappNetworkProjectionJson()` derives `lan_access` purely from compiled Schema 2 firewall rules (zero hardcoded policy names).
- `app-veth-podman.nim` contains zero `nanosleep` calls and uses `SYS_pidfd_send_signal` whenever `pidfd >= 0`.

---

### Package R04 — WPE WebKit 2.54+ Runtime Correctness, Memory Safety & Audio Parity (F12, F13, F14)

**Goal:** Fix media/autoplay semantics, eliminate async portal callback UAF/double-free races, fix popup focus muting, and verify clean PipeWire audio in `webapp_supervisor.nim` and `engine_wpe.c`.

#### Concrete Edits

1. **`d-i/debian/scripts/native/web-apps/engine_wpe.c`:**
   - **Autoplay & Media Playback (L1552–1553):**
     - Do **not** disable all HTML5 audio/video elements with `webkit_settings_set_enable_media(settings, FALSE)` when `autoplay = "deny"`.
     - Keep `webkit_settings_set_enable_media(settings, TRUE)` and `webkit_settings_set_media_playback_requires_user_gesture(settings, TRUE)` (which enforces user-gesture playback gating).
     - Inspect installed Forky WPE WebKit 2.54 headers (`WebKitSettings.h` / `WebKitWebView.h`) during implementation to verify whether a separate strict autoplay-deny API exists; if WPE WebKit 2.54 only exposes `media-playback-requires-user-gesture`, document/mark `"deny"` vs `"user-gesture"` accurately (e.g., if `"deny"` is enforced as muted-until-gesture or strictly requires `enable-media=TRUE` + `media-playback-requires-user-gesture=TRUE` + no unprompted playback, never silently break user-clicked media playback).
   - **Reference-Counted Async Portal Contexts (L710–911, L1628–1635):**
     - Add `int refcount;` and `gboolean completed;` to `FileChooserCtx` and `DownloadCtx` (`refcount = 2`: one for the D-Bus signal subscription/lifecycle and one for the in-flight `g_dbus_connection_call` async callback, plus `+1` when `g_file_copy_async` starts).
     - Provide `file_chooser_ctx_unref(ctx)` / `download_ctx_unref(d)` so `g_free()` executes **only** when `refcount == 0`, while idempotent cancellation (`file_chooser_ctx_cancel` / `download_ctx_cancel`) unsubscribes D-Bus signals, cancels WebKit requests/downloads, unlinks `temp_path`, detaches from `engine->active_*`, and clears `ctx->engine = NULL`.
     - Eliminates every race between `on_open_file_response` / `on_open_file_called`, `on_save_file_response` / `on_save_file_called`, and shutdown teardown!
     - Also handle `OpenFile`/`SaveFile` returning a request object path `(o)` that differs from the predicted `req_path` (if `returned_path != req_path`, re-subscribe to `returned_path` immediately, otherwise keep the pre-subscribed `req_path` to preserve subscribe-before-call).
   - **Popup Focus & Background Audio (L605–623, L1159–1172):**
     - Connect `toplevel-state-changed` on every popup's `WPEView` (`pv`) as well as the main `platform_view`.
     - In `on_toplevel_state`, compute `any_active` across the main `e->top` AND all active `e->popups[0..popup_count-1]` toplevels; update `e->last_maximized` only when `view == webkit_web_view_get_wpe_view(e->view)`; mute `e->view` and `e->popups[]` only when `!any_active` and `e->cfg->audio && !e->cfg->background_audio`.

2. **`d-i/debian/scripts/native/application/webapp_supervisor.nim` (L786–787):**
   - Keep strict PipeWire-only audio bind mount (`pipewire-0`) paired with `gstreamer1.0-pipewire` installed on all Forky desktop roles (F03). Do not widen to raw ALSA devices. Verify `isOwnedSocketRaw` checks `S_ISSOCK`, `st_uid == uid`, `st_nlink == 1`, `(st_mode & 0077) == 0`.

#### Completion Criteria (R04)
- HTML5 audio/video playback works cleanly on user gesture under both `autoplay = "user-gesture"` and `autoplay = "deny"`, with PipeWire audio functional on fresh Forky desktop installs.
- Zero UAF/double-free paths in async `FileChooser`/`SaveFile`/`g_file_copy_async` callbacks under concurrent completion or cancellation.
- Focusing an OAuth/restricted popup does not mute audio when `background_audio = false`.

---

### Package R05 — Registry Read-Only Isolation, Zero-Spin Worker, Toggle State Machine & GTK4 Form Integrity (F15, F16, F17)

**Goal:** Guarantee zero lock/journal mutation on read-only registry calls, zero CPU spin in the worker thread, race-free rapid toggle during overlay close, clean shutdown with open Clone dialogs, accurate permission inheritance + `Admin Locked` UI, and zero GLib source-removal criticals.

#### Concrete Edits

1. **`d-i/debian/scripts/native/web-apps/manager_model.nim` & `cli_main.nim`:**
   - Replace unconditional `r.recover()` (in `manager_model.nim` L194 and `cli_main.nim` L243) with `if mutating: r.recover()`.
   - In `manager_model.nim` `details` (L214–238) and `defaults` (L239–251), include an explicit `"explicit_permissions"` JSON object containing **only** the permissions explicitly stored in `rec.settings[permissions]` (for `details`) or `personal[permissions]` (for `defaults`), leaving inherited/compiled fallback permissions absent from `"explicit_permissions"`.
   - In `manager_model.nim` `new-form` (L205–213), emit `"explicit_permissions": {}`.

2. **`d-i/debian/scripts/native/web-apps/manager_main.nim` (L30–62, L161–176):**
   - Eliminate the `while not shuttingDown.load(): if replies.trySend(reply): ...` 100% CPU busy-spin and the shutdown `while not jobs.trySend(...)` busy-spin:
     - Protect the bounded `jobs` (cap 16) and `replies` (cap 32) queues with a `Lock` + `Cond` (from `std/locks`, available under `--threads:on`) and `shuttingDown` flag:
       - Worker blocks on `jobsCond.wait(qLock)` until a job is available or `shuttingDown` is true; after producing a reply, waits on `repliesSpaceCond.wait(qLock)` if `replies` is full (waking immediately on `shuttingDown` or `drain()`).
       - `drain()` pops all pending replies under `qLock` and signals `repliesSpaceCond` so the worker never spins.
       - Shutdown sets `shuttingDown = true`, broadcasts both `jobsCond` and `repliesSpaceCond`, and calls `joinThread(thread)` cleanly with zero busy-wait and zero deadlock.

3. **`d-i/debian/scripts/native/web-apps/manager_control.nim` (L88–135):**
   - When `alive and curState == "closing"`:
     - For `action == "close"`: return `0` (already closing).
     - For `action in ["open", "toggle"]`: call `if waitGoneRaw(dir.cstring, sock.cstring, 5000) != 0: return 1` BEFORE writing `manager.env` and calling `startUnitRaw(8000)`, ensuring the exiting service finishes retiring before `StartUnit("replace")` starts a fresh overlay.

4. **`d-i/debian/scripts/native/web-apps/manager_gtk.c`:**
   - **Clone dialog lifecycle (L283–350, L501–510, L1756–1840):**
     - Add `void *clone_dlg;` to `Manager`. Set `m->clone_dlg = c;` in `on_clone_clicked`, clear `m->clone_dlg = NULL;` in `clone_dlg_close`, destroy `m->clone_dlg` inside `close_now()`, and in `clone_dlg_close()` call `if (m->closing && !m->busy) g_main_loop_quit(m->loop);`.
   - **Permission inheritance & `Admin Locked` badges (L1279–1288, L1456–1476):**
     - Read `explicit_permissions` from top-level reply JSON and `administrator_denied` array from `perm_obj`.
     - For each permission `i`:
       - Check whether `PERMISSION_KEYS[i]` appears in `administrator_denied` (exact JSON string element match, not `strstr`!). If denied by root policy, select `"deny"`, set `gtk_widget_set_sensitive(GTK_WIDGET(m->f_perms[i]), FALSE)`, show `m->f_perm_badges[i]` (`"Admin Locked"`), and set tooltip `"Admin Locked by /etc/labwc/web-apps/policy.lua"`.
       - Otherwise set sensitive `TRUE`, hide badge, and select the explicit value from `explicit_permissions` if present, else `"inherit"` (with tooltip showing the effective inherited decision from `perm_eff`, e.g., `"Inherited (ask)"`).
     - In `build_form_json()`, omit `"permissions"` or emit only non-`"inherit"` non-locked explicit overrides (and emit `"permissions": null` only if the app/defaults previously had explicit permissions and all were reset to `"inherit"`).
   - **Safe `GSource` ID teardown (L2469–2494, L2686–2694):**
     - Store `s_comp`, `s_ctrl`, `s_term`, `s_int` on `Manager` and `c_hup`, `c_term`, `c_int` on `ConsentCtx`.
     - Zero each ID inside any callback that returns `G_SOURCE_REMOVE` (`on_worker_complete`, `on_control_socket`, `on_signal_close`, `on_consent_fd_hup`, `on_consent_sig`), and check `if (m.s_comp) { g_source_remove(m.s_comp); m.s_comp = 0; }` (etc.) on teardown so GLib never emits `Source ID was not found` criticals.

#### Completion Criteria (R05)
- Read-only CLI and manager queries never call `r.recover()` or acquire `r.lock`.
- Worker thread uses condition-variable blocking (zero `trySend` spin loops).
- Rapid toggle during overlay close waits via inotify (`waitGoneRaw`) before calling `StartUnit`.
- Dismissing/stopping the overlay while Clone dialog is open exits immediately with zero hang.
- Saving a web app preserves inherited permissions and accurately locks root-denied permissions (`geolocation`, `midi`, `gamepad`).
- Zero GLib `g_source_remove` critical warnings on shutdown or consent termination.

---

### Package R06 — Existing-User Waybar Reconciliation, Appearance Sync, Firstboot & Source-Contract Closure (F18)

**Goal:** Close upgrade/existing-user reconciliation gaps and lock every F01–F18 fix into firstboot validation and automated source-contract suites.

#### Concrete Edits

1. **`d-i/debian/scripts/desktop/components/user-config.sh` (L124–140):**
   - After reconciling `.config/waybar/modules/{system,internal-system,external-system}`, if `$account_home/.config/waybar/config` exists as a regular non-symlink user-owned file and either `internal-system` or `external-system` was reconciled from `$payload_defaults`, safely update single-connector `internal`/`external` bar entries in `$account_home/.config/waybar/config` that still reference `"~/.config/waybar/modules/system"` to reference `"~/.config/waybar/modules/<bar>-system"` (preserving user-customized bar definitions and atomic `0600` `$uid:$gid` ownership).

2. **Optional Forky-safe `labwc-appearance` stylesheet sync (check existing `labwc-appearance` contracts before editing):**
   - Verify whether `d-i/debian/scripts/native/labwc-appearance/` can refresh `~/.config/labwc-webapp-manager/style.css` when the file exists (using the same `__THEME_CALENDAR_POPUP_*` tokens already shared with `labwc-calendar-popup/style.css.tmpl`) without breaking any existing `labwc-appearance` unit/contract test or Trixie behavior.
   - If wiring into `labwc-appearance` requires expanding the canonical component/field schema (`catalog.json`, `fields.json.tmpl`, `anchor-sources.tsv`, `registry.nim`, `journal.nim`, `preset_render.nim`, `core_test.nim`), keep it strictly scoped to the existing `calendar-popup` token set or add a clean dedicated Forky-aware optional target only if all `labwc-appearance` invariants remain 100% consistent; otherwise document explicitly in the completion ledger if deferred to a dedicated appearance increment.

3. **`d-i/debian/scripts/firstboot/04-validation.sh.tmpl`:**
   - Inside the Forky web-apps validation block (`if [ -e .../labwc-webapp-runtime ]; then`):
     - Verify `/run/labwc/managed-network/webapp-profiles.json` exists, is root-owned `0644`, and parses as valid schema-1 JSON with `enabled == true` (after `app-veth.service` is active).
     - Verify `labwc-webapp-manager.service` uses `Type=notify` AND `NoNewPrivileges=no` (no `NoNewPrivileges=yes`).
     - Verify `gstreamer1.0-pipewire` plugin (`libgstpipewire.so`) is installed on Forky desktop roles.

4. **Source-Contract Suites (`tools/check_managed_desktop_publication.py`, `d-i/debian/tests/test_webapp_contracts.py`, `d-i/debian/tests/test_webapp_role_packages.py`):**
   - Add regression assertions covering **F01–F18**:
     - `dispatch.nim` uses `memoryMax`, `startTimeout`, `stopTimeout` (never `memoryMaxBytes`/`startTimeoutSec`/`stopTimeoutSec`).
     - `target-publication.sh` `cleanup_native_build()` forgets all staged `native_webapp_*` files.
     - `app-veth.tmpl` permits `webapp-profiles.json` + `.webapp-profiles.json.tmp.*` and includes `labwc-webapp-manager` in `ptrace`/`signal` peer sets.
     - `desktop-wrappers.tmpl` `labwc-session-discover` permits `~/.config/labwc/web-apps/applications.d/*.lua`, and `labwc-app` permits `signal` peers `labwc-webapp`/`labwc-webapp-manager` and read-only `.local/state/labwc/web-apps/pending`.
     - `web-apps.tmpl` includes `openat2` ancestor traversal rules, `attr/{,apparmor/}exec w` on `webapp-supervisor`, `app-veth-native` peers on `labwc-webapp-manager`, and secret denials on `labwc-webapp-manager`.
     - `labwc-webapp-manager.service` has `Type=notify` and `NoNewPrivileges=no` (not `NoNewPrivileges=yes`).
     - `gpu_selection.nim` validates Vulkan ICDs and emits `VK_DRIVER_FILES`/`VK_ICD_FILENAMES`.
     - `managed_network_generation.nim` derives `lan_access` from firewall rules (no hardcoded `p.firewall == "browser_lan"`).
     - `app-veth-podman.nim` has zero `nanosleep` calls and uses `SYS_pidfd_send_signal`.
     - `engine_wpe.c` keeps `enable-media = TRUE` (never disabling all media on `autoplay = "deny"`) and reference-counts `FileChooserCtx`/`DownloadCtx`.
     - `manager_model.nim` and `cli_main.nim` gate `r.recover()` on `if mutating:`.
     - `manager_main.nim` uses `Cond`/`Lock` (no `while not shuttingDown.load(): if replies.trySend` spin).
     - `manager_control.nim` waits via `waitGoneRaw` when `curState == "closing"`.
     - `manager_gtk.c` tracks `clone_dlg` on `Manager`, consumes `administrator_denied` + `explicit_permissions`, and guards `g_source_remove`.

#### Completion Criteria (R06)
- Fresh installs and existing-user reconciliations on Forky desktop roles have consistent per-output Waybar routes, rendered styles, and working `labwc-webapp-manager.service`.
- All F01–F18 contracts are enforced in authored firstboot and regression source files.

---

## 4. Protected Artifacts & Deferred Operator Verification

Do **not** edit protected generated artifacts directly (`d-i/forky/{payload.tar.gz,payload.manifest,source.sh,receipt.json,support-matrix.json,preseed.cfg}`, `d-i/trixie/*`, `d-i/debian/catalog/placeholder-registry.*`, `d-i/debian/catalog/compiled/*`). Report stale generated products explicitly at completion.

After source publication on `work`, the operator runs:
1. `python3 tools/nim_compile_test.py` across Debian Forky (and Trixie regression) matrices to confirm F01/F09/F11/F13/F16/F17 compile, link-order, and `--installer-self-test` parity.
2. `python3 tools/validate.py`, `python3 tools/check_managed_desktop_publication.py`, `python3 -m unittest d-i/debian/tests/test_webapp_contracts.py d-i/debian/tests/test_webapp_role_packages.py d-i/debian/tests/test_managed_network_schema2.py d-i/debian/tests/test_native_gpu_selection_20261025.py`.
3. Refresh generated Forky/Trixie payloads, manifests, preseeds, receipts, and placeholder registries.
4. Live Debian Forky `amd64` desktop hardware acceptance across `desktop/base`, `desktop/medium`, and `desktop/full`:
   - Zero AppArmor denials (`aa-status` enforce mode) across `managed-veth-broker`, `labwc-session-discover`, `labwc-app`, `labwc-app//webapp-supervisor`, `labwc-app//webapp-runtime`, `labwc-webapp`, and `labwc-webapp-manager`.
   - `/run/labwc/managed-network/webapp-profiles.json` present and refreshed across `managed-networkctl reload`.
   - Launch, Save & Launch, Restart, Temporary Profile, Offline Maintenance, Clone, Consent prompt (`--consent-fd`), rapid multi-output Waybar toggle (including during `closing`), and PipeWire HTML5 audio playback all working end-to-end.
   - Managed-apps `renderer = "vulkan"` pinned to exact Intel/NVIDIA ICD via `VK_DRIVER_FILES`/`VK_ICD_FILENAMES`.
