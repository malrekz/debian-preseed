# Managed-Network, Managed-Apps & Web-Apps Remediation — Source Implementation

## Role

Act as a Principal Native Linux Desktop & Systems Engineer implementing production source across Nim (ARC, `--opt:speed`), narrow C ABI bridges, LuaJIT 5.1 literal-only policy configuration, GTK4 + `gtk4-layer-shell`, WPE WebKit 2.54+ / WPEPlatform Wayland, Labwc/Waybar, Bubblewrap, enforcing AppArmor, Schema 2 managed-network, systemd, and Debian Installer target publication.

## Mission

Implement **`docs/managed-stack-audit-implementation-plan.md`** in full (**Packages R01–R06**, closing verified defects **F01–F18**) for **Debian Forky `amd64` desktop roles (`desktop/base`, `desktop/medium`, `desktop/full`)**, leaving Debian Trixie and all server roles unchanged.

All paths and commands assume execution from the repository root (`workspace/debian-preseed/`).

## Session Startup & Git Workflow

Initialize the Git development cycle once from the repository root and export the private disk-backed temporary scratch environment into the active shell (source `session.sh`; a child process cannot export variables to its parent):

```sh
/usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py init &&
    . .agents/skills/git-work-task/scripts/session.sh
```

If startup has already initialized the task checkout, source only `. .agents/skills/git-work-task/scripts/session.sh`. Repeat sourcing in any new shell session.

Publish clean, coherent checkpoints regularly (after each completed package R01–R06 or tightly coupled pair) and before final completion:

```sh
/usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py publish "Describe changes"
```

Never reset, rebase, force-push, stash, delete/recreate the development branch, merge into the baseline, or bypass Git hooks/filters. Never edit protected generated artifacts (`d-i/forky/{payload.tar.gz,payload.manifest,source.sh,receipt.json,support-matrix.json,preseed.cfg}`, `d-i/trixie/*`, `d-i/debian/catalog/placeholder-registry.*`, `d-i/debian/catalog/compiled/*`).

## Execution & Verification Boundary

- **Allowed:** Source navigation/editing, permitted `git_work.py` synchronization/checkpointing, and optional explicitly scoped syntax-only parsing/linting of authored Python/POSIX shell files as data (e.g., `/usr/bin/python3 -I -B -c 'import ast, ...'` and `sh -n ...`) without loading project imports or executable plugins.
- **Never run:** Builds, compilers, `nim check`, unit/integration/self tests, benchmarks, generators/renderers, package solvers, package installation, installers, deployments, `tools/*` scripts, AppArmor loads, systemd/host mutations, or CI pipelines/jobs. Defer all compile, test, generation, and live hardware verification explicitly to the operator.

## Authoritative Scope & Ordered Execution (R01–R06)

Read live source files and applicable owner skills (`.agents/skills/preseed-network`, `preseed-apps`, `preseed-web-apps`, `preseed-web-apps-runtime`, `preseed-web-apps-manager`, `preseed-security`, `preseed-native`, `preseed-nim`, `preseed-desktop`, `preseed-installer`) before editing. Implement **R01 → R06** in strict order without skipping or deferring source-level owners:

1. **R01 — Compile Fix, Target-Publication Cleanup & Forky Packaging (F01, F02, F03):**
   - Fix undefined `WebSetting` identifiers in `d-i/debian/scripts/native/session/dispatch.nim` (`memoryMaxBytes` → `memoryMax`, `startTimeoutSec` → `startTimeout`, `stopTimeoutSec` → `stopTimeout`) and verify all `WebSetting` enum references across `dispatch.nim`, `webapp_prepare.nim`, `webapp_supervisor.nim`, `registry.nim`, `manager_model.nim`, and `cli_main.nim`.
   - Update `d-i/debian/scripts/common/modules/target-publication.sh` `cleanup_native_build()` to `installer_target_ownership_forget` every staged `native_webapp_*` input for `app-launcher`, `session-dispatch`, and `sandbox-supervisor`, and fix the misleading `calendar` diagnostic label when validating `scripts/native/web-apps/build-inputs.tsv`.
   - Add `gstreamer1.0-pipewire` and `mesa-vulkan-drivers` to `d-i/forky/classes/class-select/role/desktop/{base,medium,full}.cfg` ONLY (leaving Trixie and server roles untouched), and update `d-i/debian/tests/test_webapp_role_packages.py`.

2. **R02 — AppArmor Enforce-Mode Confinement, Openat2 Traversal & Systemd NNP Fix (F04, F05, F06, F07, F08):**
   - `d-i/debian/hooks/target/etc/apparmor.d/desktop/app-veth.tmpl`: permit `webapp-profiles.json` and `.webapp-profiles.json.tmp.*` under `__INSTALLER_PATH_DIR_RUN__/labwc/managed-network/` in `profile app-veth-native`, and add `labwc-webapp-manager` to `app-veth-native`'s `ptrace (read)` and `signal (send)` peer sets.
   - `d-i/debian/scripts/native/networking/managed_veth_broker.nim`: fail closed (replace silent `discard`) when `writeWebAppNetworkProjection()` fails under `when defined(webappEnabled)`.
   - `d-i/debian/scripts/native/web-apps/registry.nim`: add a lean read-only snapshot opener (`openRegistrySnapshot(account)`) that opens only `home`, `config`, `records`, and `state` (never `.local/share/applications` or `.local/share/icons/...`), and use it in `session/dispatch.nim`, `application/webapp_prepare.nim`, and `application/webapp_supervisor.nim`.
   - `d-i/debian/hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl`: add read-only `~/.config/labwc/web-apps/applications.d/*.lua` traversal rules to `profile labwc-session-discover`; add `labwc-webapp`/`labwc-webapp-manager` signal peer rules and read-only ancestor + `.local/state/labwc/web-apps/pending` rules to `profile labwc-app`.
   - `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl`: add exact `openat2` ancestor directory read rules (`/`, `/etc/`, `/etc/labwc/`, `/home/`, `@{HOME}/`, `.config/`, `.local/`, `.cache/`) across `labwc-app//webapp-supervisor`, `labwc-webapp`, and `labwc-webapp-manager`; add `owner __INSTALLER_PATH_DIR_PROC__/@{pid}/attr/{,apparmor/}exec w,` to `labwc-app//webapp-supervisor`; add `owner __INSTALLER_PATH_DIR_PROC__/@{pid}/attr/{,apparmor/}current r,` to `labwc-app//webapp-runtime`; add `app-veth-native` ptrace/signal peers, `labwc-app` signal peers, and explicit secret-directory denials to `labwc-webapp-manager` (and `labwc-app` signal peers to `labwc-webapp`).
   - `d-i/debian/hooks/target/etc/skel-desktop/.config/systemd/user/labwc-webapp-manager.service`: set `NoNewPrivileges=no` and remove NNP-inducing user-manager sandboxing directives that block AppArmor `rPx -> labwc-app`, while keeping `Type=notify`, `NotifyAccess=main`, `UMask=0077`, `KillMode=control-group`, bounded timeouts/limits, `LimitCORE=0`, `Environment=GDK_BACKEND=wayland`, and `UnsetEnvironment=...`.

3. **R03 — Vulkan ICD Pinning, Schema 2 Policy Parity & Zero-Polling Cleanup (F09, F10, F11):**
   - `d-i/debian/scripts/native/hardware/gpu_selection.nim` and callers (`supervisor.nim`, `named_prepare.nim`, `generic_prepare.nim`, `session/dispatch.nim`): validate vendor Vulkan ICD manifests under `/usr/share/vulkan/icd.d/` and emit `VK_DRIVER_FILES`/`VK_ICD_FILENAMES` (+ vendor device pinning) when `renderer == "vulkan"`, failing closed unless explicit same-layer `gpu_fallback = "software"` is authorized; permit read-only `/usr/share/vulkan/icd.d/{,*.json}` in `abstractions/native-gpu-selection`.
   - `d-i/debian/scripts/native/networking/managed_network_generation.nim`: derive `lan_access` in `webappNetworkProjectionJson()` from actual compiled Schema 2 firewall LAN grants instead of hardcoding `p.firewall == "browser_lan"`.
   - `d-i/debian/scripts/native/app-veth-podman.nim`: replace raw `kill()` with `SYS_pidfd_send_signal` when `pidfd >= 0`, and replace the `10 ms nanosleep` fallback loop with synchronous `waitpid` after `SIGKILL`.

4. **R04 — WPE WebKit 2.54+ Runtime Correctness & Memory Safety (F12, F13, F14):**
   - `d-i/debian/scripts/native/web-apps/engine_wpe.c`:
     - Fix `autoplay = "deny"` so it does NOT disable all HTML5 audio/video elements via `webkit_settings_set_enable_media(settings, FALSE)`; keep media playback enabled with `media-playback-requires-user-gesture = TRUE` (and honor any verified public WPE WebKit 2.54 autoplay API without breaking user-initiated playback).
     - Reference-count `FileChooserCtx` and `DownloadCtx` (with idempotent cancel + `engine = NULL` detachment) to eliminate double-free/UAF races between `on_*_response`, `on_*_called`, `on_save_copy_done`, and teardown cancellation; also handle non-matching request object paths returned by `OpenFile`/`SaveFile`.
     - Connect `toplevel-state-changed` on popup `WPEView`s and mute under `background_audio = false` only when neither the main window nor any popup toplevel has `WPE_TOPLEVEL_STATE_ACTIVE`.
   - Confirm `webapp_supervisor.nim` preserves clean PipeWire-only socket admission (`pipewire-0`) paired with `gstreamer1.0-pipewire`.

5. **R05 — Registry Read-Only Isolation, Zero-Spin Worker, Toggle State Machine & GTK4 Form Integrity (F15, F16, F17):**
   - `d-i/debian/scripts/native/web-apps/{manager_model.nim,cli_main.nim}`: gate `r.recover()` strictly on `if mutating:`.
   - `d-i/debian/scripts/native/web-apps/manager_main.nim`: replace `trySend` busy-spin loops with `std/locks` (`Lock` + `Cond`) bounded queues so worker/main threads never spin at 100% CPU and shut down cleanly without deadlock.
   - `d-i/debian/scripts/native/web-apps/manager_control.nim`: wait via `waitGoneRaw` when `alive and curState == "closing"` before writing `manager.env` and invoking `StartUnit("replace")`.
   - `d-i/debian/scripts/native/web-apps/{manager_gtk.c,manager_model.nim}`:
     - Store `clone_dlg` on `Manager` and close it in `close_now()` (quitting `m->loop` when `m->closing && !m->busy`) so dismissal while Clone is open never hangs.
     - Emit `"explicit_permissions"` from `manager_model.nim`; consume both `"explicit_permissions"` and `"administrator_denied"` in `manager_gtk.c` so inherited permissions stay `"inherit"` (not materialized on Save) and root-denied permissions (`geolocation`, `midi`, `gamepad`) render as insensitive with the `Admin Locked` badge.
     - Track and zero `GSource` IDs (`s_comp`, `s_ctrl`, `s_term`, `s_int`, `c_hup`, `c_term`, `c_int`) inside callbacks returning `G_SOURCE_REMOVE` so teardown never triggers GLib `Source ID was not found` criticals.

6. **R06 — Desktop Reconciliation, Firstboot & Source-Contract Closure (F18):**
   - `d-i/debian/scripts/desktop/components/user-config.sh`: reconcile single-connector `internal`/`external` Waybar `config` module includes when updating existing Forky desktop accounts.
   - Evaluate optional Forky-safe `labwc-webapp-manager/style.css` theme sync in `labwc-appearance` (implement only if cleanly consistent with existing `labwc-appearance` contracts and Trixie neutrality; otherwise report explicitly).
   - `d-i/debian/scripts/firstboot/04-validation.sh.tmpl`: validate `/run/labwc/managed-network/webapp-profiles.json`, `NoNewPrivileges=no` + `Type=notify` on `labwc-webapp-manager.service`, and `gstreamer1.0-pipewire` presence on Forky desktop roles.
   - `tools/check_managed_desktop_publication.py` and `d-i/debian/tests/test_webapp_contracts.py`: add source-contract assertions locking in **F01–F18**.

## Non-Negotiable Quality & Reporting Rules

- **Speed, Performance & Reliability:** Zero healthy-idle polling, zero `nanosleep`/`usleep`/busy-spin loops, zero blocking `poll()` on GTK4 or supervisor main loops, one-shot monotonic deadlines disarmed on completion, exact reverse-order teardown, zero FD/GObject/memory leaks, zero exceptions across C callbacks.
- **Security & Authority:** Fail closed on every boundary. Never widen AppArmor wildcards, never switch profiles to complain mode, never evaluate user Lua in privileged code, never weaken existing tests.
- **Final Report:** Report published increments, scope closed (R01–R06 / F01–F18), scoped syntax-only data checks run, any remaining source blockers, stale generated artifacts requiring operator refresh, and deferred operator acceptance commands (without claiming compile, runtime, or merge readiness).
