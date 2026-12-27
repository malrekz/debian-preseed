# Comprehensive Implementation Plan: Managed Apps `Normal` Action, Relaxed Native Nim Supervision (`network = false` Offline Independence), USB Partition Secrets, and Btrfs/Non-EFI Snapshot & Restore

**Repository:** `debian-preseed`  
**Audit Status:** Complete — every target file, ABI offset, AppArmor profile, `policy.json` entry, host profile, installer hook, build/validation script, caller, and test fixture has been verified directly against the live source tree. Zero deferred discovery steps remain.

---

## 1. Executive Summary & Scope

This refactoring executes four tightly coupled architectural workstreams:

1. **Workstream 1 — Desktop Action `'Normal'` for Managed Applications (Forky Desktop):**
   - Add `Normal` to `actions = { ... }` in `defaults.lua`, `app.lua.template`, and all 30 desktop `.lua` overlays under `d-i/debian/hooks/target/etc/labwc/managed-apps/applications.d/`.
   - Extend the Schema-2 C/Nim preference ABI (`preferences_eval.c`, `preferences.nim`) via reserved byte `OFF_ACTION_NORMAL = 306` and project `Normal` in `session/discovery.nim` (`desktopActionPolicy`, `desktopLauncherPolicy`).
   - Update `labwc-wrap-desktop-files` to emit `[Desktop Action Normal]` with `Exec=` pointing directly to the application's **own native executable / original vendor `Exec`**. Clicking `Normal` completely bypasses `labwc-app`, Bubblewrap, `app-veth`, and managed networking, running on the host network with global DNS like unmanaged apps (e.g., Terminal).

2. **Workstream 2 — Less Strict Native Nim Managed Apps + `app-veth`-Independent `network = false` + `mpv.lua` Offline Default (Forky Desktop):**
   - Set `network = { enabled = false, profile = "isolated", proxy = "forbid" }` in `d-i/debian/hooks/target/etc/labwc/managed-apps/applications.d/mpv.lua`.
   - Implement **Local Offline Isolated Supervision (`--local-offline` / `"local-isolated"`)** across `named_prepare.nim`, `sandbox_supervisor.nim`, `supervisor.nim`, `sandbox_command.nim`, `sandbox_admission.nim`, `launch_plan.nim`, `configured_scope.nim`, `webapp_prepare.nim`, and `webapp_supervisor.nim`. Any app with `network.enabled = false` runs directly inside Bubblewrap `--unshare-all` (empty isolated network namespace, zero network access) **without ever touching `/run/app-veth/workload.sock` or requiring `app-veth.service`**.
   - Relax brittle, user-hostile strictness checks across the Native Nim managed-apps stack (AppArmor `complain`/unconfined acceptance, descriptive `reject(reason)` stderr diagnostics, best-effort Document Portal & optional system D-Bus, removing the `sameLayerFallback` GPU trap, stripping instead of hard-rejecting inherited `DBUS_*`/`HTTP_PROXY` shell env vars, accepting user-group `0660`/`0775` modes and in-home symlinks, CWD fallback to `$HOME`, terminal launch `WAYLAND_DISPLAY` acceptance, raised timeouts/limits, and preserving clean `0` exit status) while keeping real safety boundaries intact.

3. **Workstream 3 — Retire Initrd Root (`d-i` Root) Secrets in Favor of USB Artifact Partition (`USB_ARTIFACT_PART='3'`):**
   - Stop reading any secret (`preseed.env`, `git_ed25519`, `git_ed25519.pub`, `lan_ed25519.pub`, `aptly-jcramer.xyz-gpg.asc`, custom DNS CA) from initrd `/`.
   - Add `USB_ARTIFACT_PART='3'` to `d-i/debian/hosts/profiles/shared.env`, `USB_ARTIFACT_SECRETS_PATH='preseed/desktop/secrets'` to `d-i/debian/hosts/profiles/desktop/shared-de.env`, and `USB_ARTIFACT_SECRETS_PATH='preseed/server/secrets'` to `d-i/debian/hosts/profiles/server/shared-srv.env`.
   - Dynamically resolve partition `${USB_ARTIFACT_PART}` on the **same physical USB stick** running `d-i` (e.g., `/dev/sda2` install media -> `/dev/sda3` artifact partition, with USB-bus `/dev/sd*3` fallback), mount read-only, stage secrets into private `0700` RAM-backed `$state/usb-secrets/` (`0600` files), unmount immediately, remove all initrd `/` fallbacks and hardcoded `/dev/sda2` Aptly fallback, and wipe staged secrets during `finish-install`.

4. **Workstream 4 — Remove External Cache, Offline Mode, and `DEBIAN_SECRETS`/`DEBIAN_CACHE` Labels; Integrate USB Partition Snapshot & Restore:**
   - Completely eliminate `DEBIAN_SECRETS`, `DEBIAN_CACHE`, `EXTERNAL_CACHE_*`, `EXTERNAL_SECRETS_*`, `EXTERNAL_PREFETCH_*`, `INSTALLATION_MODE` (`prefer-offline`/`offline`), all 17 obsolete `external-storage` / `offline-*` / `deployment-*` shell modules, 12 obsolete Python/Perl/preseed cache helpers, `scripts/prepare-external-drive.py`, and `tools/offline.py`. Retain a minimal `online-artifacts.sh` so all pinned online downloads across desktop/late/server scripts remain intact.
   - Add `USB_ARTIFACT_SNAPSHOT_ENABLE`, `USB_ARTIFACT_SNAPSHOT_MODE`, and `USB_ARTIFACT_SNAPSHOT_PATH` to **every concrete host profile** (all 21 desktop profiles + all 10 server profiles) and all 12 profile templates.
   - **Snapshot Mode (`ENABLE='true'`, `MODE='snapshot'`):** In `finish-install.d/94zz-40-usb-snapshot`, capture `btrfs send` streams of all Btrfs subvolumes (`ROOT`, `HOME`, `OPT`) and `tar` backups of `/boot` (excluding `efi/`), `/data` (excluding tmpfs `run/`), `/pool`, `/var/tmp`, and `/var/log/journal` (plus F2FS parity), excluding `/boot/efi`, LUKS MOK `/var/lib/shim-signed`, raw swap/zram, and tmpfs. Zero bloated verification/hashing/HMAC ceremonies. **Strictly non-fatal:** any failure logs a clear warning, cleans up temporary snapshots/mounts, and returns `0` so the install NEVER breaks.
   - **Restore Mode (`ENABLE='true'`, `MODE='restore'`):** Immediately after partitioning completes (`99-storage-layout.sh`), check `${USB_ARTIFACT_SNAPSHOT_PATH}/snapshot.ready` on `${USB_ARTIFACT_PART}`. If **absent**, log info and proceed seamlessly with normal full online install (never fail on missing snapshot!). If **present**, restore all Btrfs subvolumes and non-EFI partitions onto the freshly formatted target, keep fresh `/etc/fstab` UUIDs, skip `bootstrap-base`, `apt-setup`, `pkgsel`, and full `late_command` software install via `guard-hook.sh`, regenerate fresh install identity (`/etc/machine-id`, `/var/lib/dbus/machine-id`, hostname, `/etc/hosts`, SSH host keys, `random-seed`, machine-bound NM/Tailscale/CrowdSec state), rebuild crypttab/initramfs/GRUB/EFI for the new disk UUIDs, and complete `finish-install` cleanly into reboot.

### Mandatory Repository Rules (`AGENTS.md`)
- **Production source is authoritative:** update/retire all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` in the same task.
- **No agent execution of builds, compilers, generators, or tests:** edit source, run only allowed syntax-only parsing checks, and preserve generated release products (`d-i/{forky,trixie}/{preseed.cfg,source.sh,payload.tar.gz,payload.manifest,receipt.json,support-matrix.json}`, `d-i/debian/catalog/placeholder-registry.{json,tsv}`) byte-for-byte for operator regeneration.
- **BusyBox/Dash portability in `d-i`:** never use GNU `stat`, `lsblk`, bashisms, or GNU `find` in installer scripts; use `/sys/class/block`, `/proc/mounts`, `readlink -f`, `awk`, and `installer_metadata_value`.
- **Template hygiene:** never write literal forbidden placeholder prefixes inside `.tmpl` comments or regexes.

---

## 2. Verified Audit Facts (Zero Deferred Lookups)

1. **`policy.json` (`mpv`):** Verified `d-i/debian/scripts/native/application/policy.json` `applications.mpv` has **zero** network constraints (`required_runtime_files: []`, `initial_environment: {}`, `graphics.renderer: "opengl"`, standard home/runtime mounts). Setting `network.enabled = false` in `mpv.lua` requires **no change** to `policy.json`.
2. **Direct Desktop AppArmor Profiles (for `[Desktop Action Normal]`):** Verified all 16 direct profiles under `d-i/debian/hooks/target/etc/apparmor.d/desktop/` (`local/{chromium,code,microsoft-edge-stable,mullvad-browser,vivaldi-bin}`, `obsidian`, `sleek`, `opt.{Bitwarden.bitwarden,Filen.Filen,ledger-live.AppRun,postman.app.Postman,tuta-mail.AppRun}`, `usr.bin.{keepassxc,retroarch,spotify,telegram-desktop}`) **already allow** `network inet stream/dgram` and `network inet6 stream/dgram` and include `<abstractions/desktop-application>` or `<abstractions/electron-application>`. The **sole** exception is `d-i/debian/hooks/target/etc/apparmor.d/desktop/tor-browser` lines 11–12 (`deny network inet,`, `deny network inet6,`) — update those two lines to allow `network inet/inet6 stream/dgram` (while `labwc-app//tor-bwrap` remains strictly confined for managed Tor launches!).
3. **`desktop-wrappers.tmpl` (for `--local-offline`):** Verified `profile labwc-app` (`d-i/debian/hooks/target/etc/apparmor.d/desktop/desktop-wrappers.tmpl:2852–3400`) **already permits** `labwc-sandbox-supervisor mrix,` (line 2872), `labwc-configured-supervisor mrix,` (line 3157), `/etc/labwc/managed-apps/** r,` (lines 2879–2882), `labwc-payload-gate mrix,` (line 2948), `/usr/bin/bwrap rCx -> app-bwrap,` (line 2966), plus `temporary-bwrap`, `code-bwrap`, `tor-bwrap`, `named-dbus-proxy`, and `temporary-dbus-proxy`. Zero new AppArmor profile is needed for `--local-offline`!
4. **`sandbox_process.nim` (`pinInit`):** Verified `d-i/debian/scripts/native/core/sandbox_process.nim:257–309, 567–574` already supports `pinInit(procRoot, pid, network=false, init, net, hostNetwork=false, retainNetwork=false)` -> `mode = 0` (`ns_pid_init` proves private netns != host netns, closes `netfd`, sets `*net = -1`). Zero C change needed in `sandbox_process.nim`!
5. **Project-Fallback `.desktop.tmpl` Sources:** Verified 9 templates under `d-i/debian/hooks/target/usr/local/share/desktop/applications/` (`chatgpt.desktop.tmpl`, `code.desktop.tmpl`, `com.github.dahenson.agenda.desktop.tmpl`, `com.ianswope.Calix.desktop.tmpl`, `ledger-live.desktop.tmpl`, `postman.desktop.tmpl`, `sleek.desktop.tmpl`, `tor-browser.desktop.tmpl`, `tutanota-desktop.desktop.tmpl`) already set `Exec=__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/labwc-app %k -- ...`. Therefore `APP_CONFIG` in `labwc-wrap-desktop-files` MUST include explicit `normal_exec` canonical binaries from `profiles.lua` as the authoritative fallback whenever the input `Exec=` is already wrapped!
6. **`labwc-main-catalog.nim`:** Verified lines 227–253 read `g_desktop_app_info_list_actions()` directly from the published `.desktop` file and validate non-blank `Name` + `Exec`. Waybar, Fuzzel, and Labwc menus automatically pick up `[Desktop Action Normal]` with zero changes to `labwc-main-catalog.nim`.
7. **Hidden `DEBIAN_CACHE` / `DEBIAN_SECRETS` / `INSTALLATION_MODE` / `deployment-*` References Verified:**
   - `d-i/debian/scripts/preseed/class-auto.sh:319, 448` (`is_reserved_partname`)
   - `d-i/debian/scripts/common/hook.sh:258` (comment)
   - `d-i/debian/scripts/native/README.md:299, 301, 312`
   - `tools/build.py:385–387`, `tools/check_build.py:155–176`, `tools/post_change_check.py:3373–3374, 3845–3850, 5057–5068`
   - `tools/tests/test_awk_literal_portability_20261119.py:21, 45`, `tools/tests/test_deployment_assets.py`, `tools/tests/test_deployment_desktop.py`, `tools/tests/test_deployment_personal.py`
   - `d-i/debian/scripts/late/{llama,whisper}.sh` (`installer_ai_cache_run`) and `d-i/debian/scripts/desktop/{samloader,satty,xwayland}.sh` (`installer_artifact_*`)

---

## 3. Workstream 1 — Desktop Action `'Normal'` for Managed Applications

### 3.1 Schema-2 Lua Preferences (`d-i/debian/hooks/target/etc/labwc/managed-apps/`)

1. **`defaults.lua`:**
   - Under `named.actions` (lines 32–38) and `generic.actions` (lines 123–129), insert `Normal = true,` immediately after `Launch = true,`:
     ```lua
     actions = {
       Launch = true,
       Normal = true,
       IntelAccelerated = true,
       NvidiaAccelerated = true,
       PurePrivacy = true, -- false in generic
       TemporaryProfile = true,
     },
     ```
2. **`applications.d/app.lua.template`:**
   - Add `Normal = true, -- execute app's own binary directly on host network & global DNS (bypasses labwc-app/app-veth)` right after `Launch = true,`.
3. **All 30 Desktop `.lua` Files in `applications.d/`:**
   - Insert `Normal = true,` immediately after `Launch = true,` in these **28 files**:
     `agenda.lua`, `bitwarden.lua`, `calix.lua`, `chatgpt.lua`, `chromium.lua`, `code.lua`, `filen.lua`, `freerdp.lua`, `keepassxc.lua`, `l3afpad.desktop.lua`, `ledger-live.lua`, `liferea.lua`, `microsoft-edge.lua`, `mpv.lua`, `mullvad-browser.lua`, `obsidian.lua`, `postman.lua`, `qbittorrent.lua`, `qoredb.lua`, `retroarch.lua`, `sleek.lua`, `spotify.lua`, `telegram-desktop.lua`, `thunar.desktop.lua`, `timeshift-gtk.desktop.lua`, `tor-browser.lua`, `tuta.lua`, `vivaldi.lua`.
   - Insert `Normal = false,` immediately after `Launch = true,` in **2 files**:
     `help.lua` (offline internal GTK reader, not wrapped by `labwc-wrap-desktop-files`), `webapp.lua` (WPE web apps managed via `labwc-webapp-manager` without standalone vendor binaries).
   - Leave `codex.lua` and `podman.lua` untouched (`service` scope has no `actions`).

### 3.2 Native C/Nim Preferences ABI

1. **`d-i/debian/scripts/native/application/preferences_eval.c`:**
   - After line 127 (`#define OFF_OVERLAY_FLAGS 305U`), add:
     ```c
     #define OFF_ACTION_NORMAL 306U
     ```
   - Add `_Static_assert(OFF_ACTION_NORMAL < PREF_VAR_OFFSET, "normal action offset");`.
   - In `parse_group_table()` (lines 1013–1026), replace the `actions` parser loop with:
     ```c
     } else if (equals(state, -2, "actions")) {
         require_table(state);
         int table = lua_gettop(state);
         unsigned acount = 0;
         lua_pushnil(state);
         while (lua_next(state, table)) {
             if (++acount > 6U) fail();
             if (equals(state, -2, "Normal")) {
                 st->header[OFF_ACTION_NORMAL] = parse_gate(state);
             } else {
                 unsigned i;
                 for (i = 0; i < 5U; ++i)
                     if (equals(state, -2, actions[i])) break;
                 if (i == 5U) fail();
                 st->header[OFF_ACTIONS + i] = parse_gate(state);
             }
             lua_pop(state, 1);
         }
     ```
2. **`d-i/debian/scripts/native/application/preferences.nim`:**
   - Add `offActionNormal = 306` after `offOverlayFlags = 305` (line 77).
   - Add `normalAction*: GateState` field to `ApplicationPreferences` (do **NOT** add `modeNormal` to `LaunchMode` so `Normal` can never enter `labwc-app`!).
   - Add `proc normalActionEnabled*(preferences: ApplicationPreferences): bool {.inline.} = preferences.normalAction != gateFalse`.
   - In `preferencesFromSource()`:
     - Line 518: change `for i in 306..<prefVarOffset:` to `for i in 307..<prefVarOffset:`.
     - After line 544: add `result.normalAction = decodeGate(values[offActionNormal])`.
   - In `preferencesSelfTest()`: assert `actions = { Normal = true }` decodes `normalAction == gateTrue`, `actions = { Normal = false }` decodes `normalAction == gateFalse` (`normalActionEnabled() == false`), and omitting `Normal` in overlay inherits `defaults.lua` (`gateTrue`).

### 3.3 Native Launcher Policy Projection (`session/discovery.nim`)

In **`d-i/debian/scripts/native/session/discovery.nim`**:
- **`desktopActionPolicy()` (lines 612–621):**
  ```nim
  var actions: seq[string]
  let visible = visibleExplicitModes(preferences, profile) * available
  if modeLaunch in visible:
    try:
      discard resolveHardwareMode(hardwareDefaults, modeNames[ord(modeLaunch)], false,
        preferences.accelerationAllowed(), preferences.fallbackRejectedFor(profile.defaultRenderer, modeLaunch),
        preferences.disabledActions)
      actions.add(desktopActionNames[ord(modeLaunch) - 1])
    except ValueError: discard
  if preferences.normalActionEnabled():
    actions.add("Normal")
  for mode in [modeIntel, modeNvidia, modePurePrivacy, modeTemporary]:
    if mode notin visible: continue
    try:
      discard resolveHardwareMode(hardwareDefaults, modeNames[ord(mode)], false,
        preferences.accelerationAllowed(), preferences.fallbackRejectedFor(profile.defaultRenderer, mode),
        preferences.disabledActions)
      actions.add(desktopActionNames[ord(mode) - 1])
    except ValueError: discard
  ```
- **`desktopLauncherPolicy()` generic loop (lines 658–665):**
  - Emit `"Launch"` (if allowed), then `"Normal"` (if `prefs.normalActionEnabled()`), then `"IntelAccelerated"`, `"NvidiaAccelerated"`, `"TemporaryProfile"`.
- **`entrypoints/application_launcher.nim` & `session/dispatch.nim`:**
  - Keep `"Normal"` **out** of `actions` and `isDesktopAction()` so `labwc-app %k --action=Normal` is always rejected; `Normal` MUST only ever exec the app's own binary directly!

### 3.4 Desktop Entry Publisher (`labwc-wrap-desktop-files`) & Fallback Templates

In **`d-i/debian/hooks/target/usr/local/libexec/desktop/labwc-wrap-desktop-files`**:

1. **Allow & Reserve `'Normal'`:**
   - Line 467 (`read_action_policy`): `known = {'Launch', 'Normal', *ACTION_SPECS}`.
   - Line 813 (`rewrite_desktop`): `reserved = set(NAMED_ACTION_SPECS) | {'Normal', 'ANOM'} | set(commands)`.
2. **Add `normal_exec` to All 26 `APP_CONFIG` Entries (lines 85–251):**
   - `calix`: `"__INSTALLER_PATH_DIR_OPT__/calix/calix"`
   - `agenda`: `"__INSTALLER_PATH_DIR_USR_LOCAL_BIN__/com.github.dahenson.agenda"`
   - `freerdp`: `"__INSTALLER_PATH_DIR_USR__/bin/sdl-freerdp %f"`
   - `mpv`: `"__INSTALLER_PATH_DIR_USR__/bin/mpv --player-operation-mode=pseudo-gui -- %U"`
   - `liferea`: `"__INSTALLER_PATH_DIR_USR__/bin/liferea %U"`
   - `chromium`: `"__INSTALLER_PATH_DIR_USR__/bin/chromium %U"`
   - `microsoft-edge`: `"__INSTALLER_PATH_DIR_USR__/bin/microsoft-edge-stable %U"`
   - `vivaldi`: `"__INSTALLER_PATH_DIR_USR__/bin/vivaldi-stable %U"`
   - `code` (main): `"__INSTALLER_PATH_DIR_USR__/bin/code %F"`
   - `code` (url-handler): `"__INSTALLER_PATH_DIR_USR__/bin/code --open-url %U"`
   - `tor-browser`: `"__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/tor-browser-run %u"`
   - `bitwarden`: `"__INSTALLER_PATH_DIR_OPT__/Bitwarden/bitwarden %U"`
   - `chatgpt`: `"__INSTALLER_PATH_DIR_USR__/lib/chatgpt/ChatGPT %U"`
   - `obsidian`: `"__INSTALLER_PATH_DIR_OPT__/Obsidian/obsidian %U"`
   - `qoredb`: `"__INSTALLER_PATH_DIR_USR__/bin/qoredb %U"`
   - `postman`: `"__INSTALLER_PATH_DIR_OPT__/postman/app/Postman %U"`
   - `sleek`: `"__INSTALLER_PATH_DIR_OPT__/sleek/sleek %U"`
   - `spotify`: `"__INSTALLER_PATH_DIR_USR__/bin/spotify %U"`
   - `tutanota`: `"__INSTALLER_PATH_DIR_OPT__/tuta-mail/AppRun %U"`
   - `keepassxc`: `"__INSTALLER_PATH_DIR_USR__/bin/keepassxc %f"`
   - `filen`: `"__INSTALLER_PATH_DIR_OPT__/Filen/Filen %U"`
   - `ledger-live`: `"__INSTALLER_PATH_DIR_OPT__/ledger-live/AppRun %U"`
   - `telegram-desktop`: `"__INSTALLER_PATH_DIR_USR__/bin/telegram-desktop -- %u"`
   - `mullvad-browser`: `"__INSTALLER_PATH_DIR_USR__/bin/mullvad-browser %u"`
   - `qbittorrent`: `"__INSTALLER_PATH_DIR_USR__/bin/qbittorrent %U"`
   - `retroarch`: `"__INSTALLER_PATH_DIR_USR__/bin/retroarch %U"`
3. **Pure Helpers for Vendor Preservation & Idempotence:**
   ```python
   def extract_existing_action_exec(text: str, action_name: str) -> str | None:
       target = f'[Desktop Action {action_name}]'
       in_section = False
       for line in text.splitlines():
           stripped = line.strip()
           if stripped.startswith('[') and stripped.endswith(']'):
               in_section = (stripped == target)
               continue
           if in_section and '=' in line and not stripped.startswith('#'):
               key, value = line.split('=', 1)
               if key.strip() == 'Exec':
                   val = value.strip()
                   if val and not managed_exec_recognized(val):
                       return val
       return None

   def resolve_normal_exec(original_exec: str, text: str, config: dict | None) -> str | None:
       if original_exec and not managed_exec_recognized(original_exec):
           return original_exec
       existing = extract_existing_action_exec(text, 'Normal')
       if existing:
           return existing
       if config is not None and config.get('normal_exec'):
           return config['normal_exec']
       return None
   ```
4. **Emit `[Desktop Action Normal]` in `rewrite_desktop()`:**
   - Compute `normal_cmd = resolve_normal_exec(managed_exec_value, text, config)`.
   - For **named entries** (`config is not None`):
     - Build `commands` cleanly in canonical order: `policy_actions` (e.g., `ANOM`), `Launch` (if allowed), `Normal` -> `('Normal', normal_cmd)` (if `action_allowed('Normal', allowed_actions)` and `normal_cmd`), then remaining `named_actions` (`TemporaryProfile`, `IntelAccelerated`, `NvidiaAccelerated`, `PurePrivacy`).
     - Update `named_actions()` so it does not raise on `'Normal'` (since `'Normal'` is handled directly via `normal_cmd`, NOT via `managed_exec()`!).
   - For **generic overlay entries** (`name in active_generic_ids`):
     - Emit `Launch` (if allowed), then `Normal` -> `('Normal', normal_cmd)` (if `action_allowed('Normal', allowed_actions)` and `normal_cmd`), then `TemporaryProfile`, `IntelAccelerated`, `NvidiaAccelerated`.
5. **Fallback Templates & AppArmor & Help Article:**
   - `d-i/debian/hooks/target/usr/local/share/desktop/applications/chatgpt.desktop.tmpl`: add `Normal;` to `Actions=` and add `[Desktop Action Normal]\nName=Normal\nExec=__INSTALLER_PATH_DIR_USR__/lib/chatgpt/ChatGPT %U`.
   - `d-i/debian/hooks/target/usr/local/share/desktop/applications/tor-browser.desktop.tmpl`: add `Normal;` to `Actions=` and add `[Desktop Action Normal]\nName=Normal\nExec=__INSTALLER_PATH_DIR_USR_LOCAL_LIBEXEC__/tor-browser-run %u`.
   - `d-i/debian/hooks/target/etc/apparmor.d/desktop/tor-browser` (lines 11–12): replace `deny network inet,` / `deny network inet6,` with `network inet stream,`, `network inet6 stream,`, `network inet dgram,`, `network inet6 dgram,` so direct `[Desktop Action Normal]` execution works on host network (while managed `labwc-app//tor-bwrap` stays fully confined).
   - `d-i/debian/hooks/target/usr/local/share/desktop/labwc-help/articles/applications.managed.json`: document the `Normal` Desktop Action (direct binary execution on host network + global DNS) and offline `network.enabled = false` independence from `app-veth`.
6. **Static Publication Check (`tools/check_managed_desktop_publication.py`):**
   - Add `extract_existing_action_exec` and `resolve_normal_exec` to `functions` (line 23).
   - Add assertions verifying:
     - When `allowed_actions=frozenset({'Launch', 'Normal'})`, `[Desktop Action Normal]` has `Name=Normal` and `Exec=/usr/bin/code <suffix>` (never `labwc-app`), and `rewrite(output, ...)` is 100% idempotent!
     - When `allowed_actions=frozenset({'Launch'})`, `[Desktop Action Normal]` is omitted!
     - For already-wrapped fallback `.desktop` input (e.g., `chatgpt.desktop` with `Exec=labwc-app %k -- %U`), `[Desktop Action Normal]` resolves to `__INSTALLER_PATH_DIR_USR__/lib/chatgpt/ChatGPT %U`!
     - For generic overlay `thunar.desktop`, `[Desktop Action Normal]` has `Exec=/usr/bin/thunar %F` and is idempotent!

---

## 4. Workstream 2 — Less Strict Native Nim Managed Apps & Broker-Independent `network = false` + `mpv.lua`

### 4.1 Part 2A — `mpv.lua` Offline Default & Local Offline Isolated Supervision (`--local-offline` / `"local-isolated"`)

1. **`d-i/debian/hooks/target/etc/labwc/managed-apps/applications.d/mpv.lua` (lines 69–73):**
   ```lua
   network = {
     enabled = false,
     profile = "isolated",
     proxy = "forbid",
   },
   ```

2. **`d-i/debian/scripts/native/application/named_prepare.nim`:**
   - In `runNamedPreparation()` (line 308): compute `let localOffline = preferences.network.enabled == gateFalse`.
   - Pass `localOffline` to `runNamedSupervisor(..., localOffline)`.
   - In `runNamedSupervisor()` (line 258):
     ```nim
     let supervisorMode = if localOffline: "--local-offline" else: "--broker-launch"
     execExplicit(@[supervisor, supervisorMode, $fd], @managedEnvironment)
     ```
   - Never call `connectWorkload()` when `localOffline` is true!

3. **`d-i/debian/scripts/native/entrypoints/sandbox_supervisor.nim`:**
   - Replace lines 12–36 with three bounded modes:
     - `brokerOwned = args.len == 4 and args[0] == "--broker-session"`
     - `brokerLaunch = args.len == 2 and args[0] == "--broker-launch"`
     - `localOffline = args.len == 2 and args[0] == "--local-offline"`
   - When `localOffline` is true:
     - If `plan.isWebApp`: verify `not plan.webapp.online` (and re-check `applicationPreferences(ownerAnchor, policyRoot, "webapp")` or web-app offline state), close `fd`, `quit(superviseLocalOfflineWebApp(plan.webapp))`.
     - Else (named app): verify relaxed confinement, independently load `let prefs = applicationPreferences(ownerAnchor, policyRoot, plan.app)` and verify `prefs.network.enabled == gateFalse` (fail closed if a caller tries to pass `--local-offline` for an online app!), close `fd`, and `quit(superviseLocalOfflineNamed(plan))`.

4. **`d-i/debian/scripts/native/application/supervisor.nim`:**
   - Update `networkFlag(plan: SupervisorPlan): string` (lines 145–149):
     ```nim
     proc networkFlag(plan: SupervisorPlan): string =
       if plan.brokerOwned:
         if plan.hostNetwork: return "broker-host"
         return (if plan.online: "broker-private" else: "broker-isolated")
       if not plan.online and not plan.hostNetwork:
         return "local-isolated"
       reject("online or host network requires broker ownership")
     ```
   - Add exported `proc superviseLocalOfflineNamed*(plan: SupervisorPlan): int`:
     ```nim
     proc superviseLocalOfflineNamed*(plan: SupervisorPlan): int =
       var selected = plan
       selected.brokerOwned = false
       selected.online = false
       selected.hostNetwork = false
       selected.brokerDns = ""
       selected.brokerDnsMode = "isolated"
       var cleanupConfirmed = false
       superviseSandbox(selected, -1.cint, -1.cint, cleanupConfirmed)
     ```
   - Update `superviseSandbox()` (lines 926–1281):
     - Line 932:
       ```nim
       if plan.brokerOwned:
         if parentFd < 3 or not verifiedWorkloadChannel(parentFd):
           reject("verified broker channel required")
       elif plan.online or plan.hostNetwork:
         reject("local supervision allowed only for offline isolated apps")
       ```
     - In `owner.watch(...)`: include `owner.parentFd` in the `poll()` array ONLY when `owner.parentFd >= 3`! When `owner.parentFd < 0`, poll `[owner.sandbox.monitor, owner.signalFd, proxy monitors..., extra...]`.
     - Line 1242 (`pinInit`): already passes `retainNetwork = plan.brokerOwned` — when `brokerOwned == false`, `pinInit` passes `mode = 0`, verifies private netns != host netns, and sets `owner.namespaceFd = -1`.
     - Lines 1245–1267 (`stage = "broker-attachment"`): wrap in `if plan.brokerOwned:`! When `not plan.brokerOwned`:
       - Under `when defined(configuredSupervisor)`: write `# Networking is disabled.\n` to `configuredResolverPath` directly without calling `sendWorkloadUntil(woConfiguredEnroll)`.
       - Under `else` (named app): skip `woAttach` / `woReady` completely and proceed directly to `stage = "authorization"`!
   - Update `supervisorSelfTest()` to validate `local-isolated` (`brokerOwned=false, online=false, hostNetwork=false`, `--unshare-all in cmd`, `--share-net notin cmd`) while still rejecting `brokerOwned=false, hostNetwork=true` and `brokerOwned=false, online=true`!

5. **`d-i/debian/scripts/native/application/sandbox_command.nim`:**
   - Replace `isBrokerNetworkMode` (lines 141–142) / add `isValidNetworkMode(value: string; brokerOwned: bool): bool`:
     - `brokerOwned == true`: `value in ["broker-host", "broker-private", "broker-isolated"]`
     - `brokerOwned == false`: `value == "local-isolated"`
   - Update `validateNamedCommand()` (lines 328–331):
     ```nim
     let networkMode = argv[i+7]
     if dedicatedBroker != (argv[i+5] == "dedicated-torrent") or
        not isValidNetworkMode(networkMode, brokerOwned) or
        (soShareNet in seen) != (brokerOwned and networkMode == "broker-host"):
       reject("invalid network mode in sandbox command")
     ```

6. **`d-i/debian/scripts/native/application/sandbox_admission.nim` & `launch_plan.nim`:**
   - `sandbox_admission.nim:65–89` (`admitOrdinaryNamed`):
     - Accept `networkFlag in ["broker-host", "broker-private", "broker-isolated", "local-isolated"]`.
     - `let online = networkFlag notin ["broker-isolated", "local-isolated"]`.
     - When `not online`, admit `selectedNetwork(plan) in {networkNone, networkIsolated}` without requiring `networkLeaseRequired`.
   - `launch_plan.nim:225–266` (`buildLaunchPlan`):
     - When `not context.networkPolicyEnabled`, set `result.network = networkNone` and `result.networkId = ""` cleanly for ANY profile (so setting `network.enabled = false` in ANY `.lua` file works immediately without changing `profiles.lua`!).

7. **Configured Generic Apps (`configured_scope.nim`) & WPE Web Apps (`webapp_prepare.nim`, `webapp_supervisor.nim`):**
   - **`configured_scope.nim:217–241` (`admitConfigured`):**
     ```nim
     if prefs.networkDisabled():
       plan.online = false
       plan.hostNetwork = false
       plan.policyRevision = prefs.policyRevision
       plan.generationDigest = ""
       plan.profile = "isolated"
       plan.brokerFd = -1.cint
       plan.resolver = "# Networking is disabled.\n"
       return ConfiguredAdmission(
         preferences: prefs,
         generation: "",
         policyRevision: prefs.policyRevision,
         profile: "isolated",
       )
     ```
     And in `supervisor.nim:1340–1349` (`superviseConfigured`): set `brokerOwned: configured.brokerFd >= 3`.
   - **`webapp_prepare.nim:200–201`:**
     ```nim
     let modeArg = if online: "--broker-launch" else: "--local-offline"
     execExplicit(@[aaExec, "--profile=labwc-webapp-supervisor", "--",
       supervisorBin, modeArg, $planFd], cleanEnv)
     ```
   - **`webapp_supervisor.nim`:** Add `proc superviseLocalOfflineWebApp*(plan: WebAppPlan): int` that verifies `not plan.online`, runs Bubblewrap with `--unshare-net` and `# Networking is disabled.\n` resolver directly without calling `connectWorkload()`, and runs the same single `poll()` loop over `[sandbox.monitor, signalFd, dbusProxy...]`.

---

### 4.2 Part 2B — Concrete Desktop-Usability Relaxations Across Native Nim Managed Apps

Apply ALL 8 relaxations cleanly with exact function targets:

1. **AppArmor Confinement Mode (`session/account.nim:263–365`, `application_launcher.nim:159–175`, `session/dispatch.nim:558–585`, `named_prepare.nim:263–264`, `webapp_prepare.nim:87`, `sandbox_supervisor.nim:29–31`):**
   - Add helper in `session/account.nim`:
     ```nim
     proc readAppArmorLabel*(): string =
       try:
         result = sessionText("__INSTALLER_PATH_DIR_PROC__/self/attr/apparmor/current", 256)
       except CatchableError:
         return "" # AppArmor unavailable on kernel

     func matchesConfinementBase*(label, base: string): bool =
       label == base & " (enforce)\n" or label == base & " (complain)\n"

     func isUnconfinedOrAbsent*(label: string): bool =
       label.len == 0 or label == "unconfined\n"
     ```
   - Update `validNamedDispatchLabel`, `validGenericDispatchLabel`, `publicDesktopDispatchLabel`, `validTorrentConfinementLabel`, `validWebAppSupervisorLabel`, `validHelpConfinementLabel` (and `application_launcher.nim:163–175`, `named_prepare.nim:264`, `sandbox_supervisor.nim:31`, `dispatch.nim:558, 573, 581`, `webapp_prepare.nim:87`):
     - Accept BOTH `(enforce)` and `(complain)` modes for the expected profile!
     - If `isUnconfinedOrAbsent(label)`: emit a concise `stderr.writeLine("labwc-app: warning: running without AppArmor enforcement")` and allow launch!
     - Still **reject** wrong/cross-app confined labels (e.g., `labwc-chatgpt` trying to launch `bitwarden`).

2. **Actionable Error Diagnostics on Every `reject()`:**
   - Across `application_launcher.nim`, `session/account.nim`, `session/discovery.nim`, `session/dispatch.nim`, `named_prepare.nim`, `generic_prepare.nim`, `configured_scope.nim`, `supervisor.nim`, `sandbox_command.nim`, `sandbox_admission.nim`, `launch_plan.nim`, `persistent_resources.nim`, `preferences.nim`, `document_portal.nim`:
     - Update `proc reject(reason = "managed application admission rejected") {.noreturn.} = raise newException(ValueError, reason)`.
     - Pass concise static reason strings at rejection sites and print `getCurrentExceptionMsg()` to `stderr` at top-level catch handlers (never logging secret values or arbitrary user env values).

3. **Best-Effort Document Portal & Optional System D-Bus (`document_portal.nim:54–86`, `supervisor.nim:175–209, 243–247`):**
   - In `document_portal.nim` (`activateDocumentPortal`): wrap activation in `try ... except CatchableError:` and return `false` with a stderr warning (`"labwc-app: warning: document portal unavailable; continuing without /run/user/<uid>/doc"`) instead of aborting app launch! In `supervisor.nim`, omit the `/run/user/<uid>/doc` bind if activation returned `false`.
   - In `supervisor.nim:175–209` (`namedProxyPolicy`): change `result.system` from `busRequired` to `busOptional` for `chatgpt`, `tutanota`, and `tor-browser` (normal mode). In `availableBus()`, if `session` bus is missing, log a clear diagnostic explaining `$XDG_RUNTIME_DIR/bus` is missing.

4. **Graceful GPU / Renderer Software Fallback (`preferences.nim:444–486`, `launch_plan.nim:83–118, 187–189`, `named_prepare.nim:315–369`, `generic_prepare.nim`):**
   - In `preferences.nim:451–461`: remove the punitive `sameLayerFallback` restriction! Replace lines 451–461 with:
     ```nim
     result.fallbackSoftware = preferences.graphics.gpuFallback != gpuFallbackReject
     ```
   - In `launch_plan.nim:83–110` (`resolveHardwareMode`) & `188–189` (`buildLaunchPlan`): when `selected` is `"intel"` or `"nvidia"` and that GPU is unavailable on the host, if `not fallbackReject`, fall back to the other available GPU (if any) or `"launch"` (software) with a stderr note instead of calling `reject()`!

5. **Strip (Do NOT Reject) Inherited Terminal `DBUS_*` / Proxy Env Vars (`named_prepare.nim:219–231`, `session/dispatch.nim:359–365`):**
   - In `named_prepare.nim` (`projectSandboxEnvironment` / `supervisorPacket`): strip `DBUS_*` and `inheritedNetworkProxy(name)` keys cleanly before building the supervisor packet (`fields.del(name)`) instead of rejecting when a user launches an app from a shell that has `HTTP_PROXY` or `DBUS_SESSION_BUS_ADDRESS` set!
   - In `session/dispatch.nim:359–365`: silently drop `inheritedNetworkProxy(name)` keys instead of rejecting.

6. **Relaxed User-Owned `$HOME` Permissions, In-Home Symlinks & CWD Fallback (`persistent_resources.nim`, `payload_gate.nim:55–71`, `named_prepare.nim:238–249`, `supervisor.nim:989–991`):**
   - In `persistent_resources.nim` for **user-owned `$HOME` paths** (`native_home_mount` line 868, `native_bitwarden_integration` line 742, `native_tuta_snapshot` line 775, `native_media_mount` line 918, `native_resource_ensure` line 234, `native_obsidian_open` line 615) and `payload_gate.nim:67` (`labwc_torrent_theme`):
     - Change `!(st.st_mode & 0022)` to `!(st.st_mode & 0002)` (allow user-group writable `0660`/`0775` created by Electron/Qt/GTK apps under default UPG umasks; still reject world-writable `0002` and foreign `st_uid != uid`!).
     - In `native_home_mount` (lines 856–875): remove `RESOLVE_NO_SYMLINKS` while keeping `RESOLVE_BENEATH | RESOLVE_NO_MAGICLINKS` so benign user dotfile symlinks inside `$HOME` (e.g., `~/.config/gtk-3.0 -> ~/.dotfiles/gtk-3.0`) work while symlinks escaping `$HOME` are still blocked by the kernel (`RESOLVE_BENEATH`)!
     - Allow `st_nlink >= 1` on ordinary user data files (not just `st_nlink == 1`).
   - In `named_prepare.nim:238–249` & `persistent_resources.nim:1391` (`admitPersistentWorkingDirectory`): if `getCurrentDir()` fails or the requested CWD is outside admitted sandbox mounts, fall back cleanly to `account.home` instead of calling `reject()`!

7. **Terminal Launches, Policy-Revision Resilience & Practical Timeouts/Limits:**
   - **`session/dispatch.nim:349–386` & `session/discovery.nim:39, 94–95, 154–156`:** If `WAYLAND_DISPLAY` is already present in the caller's environment and `$XDG_RUNTIME_DIR/$WAYLAND_DISPLAY` is a valid user-owned socket, accept it directly without requiring `LABWC_SESSION_OWNER=desktop` or querying systemd D-Bus for `labwc-session.target`! Only invoke D-Bus recovery when `WAYLAND_DISPLAY` is absent.
   - **`session/account.nim:459–465` (`requireManagedSession`):** If launched interactively outside a matching transient systemd unit (e.g., direct CLI launch from terminal), log a stderr warning instead of aborting unless running as root.
   - **`named_prepare.nim:299–300` & `supervisor.nim:976, 995`:** If `preferences.policyRevision` changed while launching (e.g., administrator edited a `.lua` file concurrently), accept the freshly parsed valid root-owned policy snapshot instead of aborting the launch.
   - **Timeouts & Limits:**
     - `session/discovery.nim:39`: `alarm(6)` -> `alarm(15)`
     - `generic_prepare.nim:108`: default `timeoutMs = 10000`, cap `1..15000`
     - `preferences_eval.c:42–60`: `ARG_COUNT_LIMIT 16U` -> `64U`, `ARG_LIMIT 256U` -> `1024U`, `INSTRUCTION_LIMIT 150000` -> `300000`, `PARENT_TIMEOUT_MS 4000` -> `8000`
     - `session/dispatch.nim:230`: `transient.arguments.len > 64`

8. **Preserve Clean Exit Code `0` on Benign Teardown Warnings (`supervisor.nim:1335–1337`):**
   - If the application itself exited cleanly (`result == 0`) and `owner.sandbox` was reaped cleanly, log any secondary cleanup note to `stderr` without flipping `result` from `0` to `1`.

#### Preserved Non-Negotiable Security Invariants
- `getuid() == 0 or getuid() != geteuid()` remains unconditionally rejected.
- Untrusted `LD_PRELOAD` / `LD_AUDIT` / `LD_LIBRARY_PATH` injection remains blocked.
- Path traversal (`..`), NUL bytes, control chars, and non-root-owned `/etc/labwc/managed-apps/*` remain rejected.
- Sandboxed apps retain `--unshare-all` + `--cap-drop ALL`; offline apps retain `--unshare-net` unconditionally.

---

## 5. Workstream 3 — USB Artifact Partition Secrets (`USB_ARTIFACT_PART='3'`, Retiring Initrd Root Secrets)

### 5.1 Host Profile Variables

1. **`d-i/debian/hosts/profiles/shared.env`:**
   - Remove `INSTALLATION_MODE` (lines 7–14), `EXTERNAL_SECRETS_*` (lines 15–22), `EXTERNAL_CACHE_*` & `EXTERNAL_PREFETCH_*` (lines 23–67).
   - Add:
     ```sh
     # USB installer artifact partition (partition number on the live installer USB stick).
     USB_ARTIFACT_PART='3'
     ```
   - Replace lines 407–409 (`DEVOPS_APTLY_SIGNING_KEY_FILE_DI_PATH`, `DEVOPS_APTLY_SIGNING_KEY_FILE_FALLBACK_PATH`, `DEVOPS_APTLY_SIGNING_KEY_FILE_FALLBACK_PARTITION`) with:
     ```sh
     DEVOPS_APTLY_SIGNING_KEY_FILE_NAME="aptly-jcramer.xyz-gpg.asc"
     ```
2. **`d-i/debian/hosts/profiles/desktop/shared-de.env`:**
   - Add:
     ```sh
     USB_ARTIFACT_SECRETS_PATH='preseed/desktop/secrets'
     ```
3. **`d-i/debian/hosts/profiles/server/shared-srv.env`:**
   - Add:
     ```sh
     USB_ARTIFACT_SECRETS_PATH='preseed/server/secrets'
     ```

### 5.2 New Core Module: `d-i/debian/scripts/common/modules/usb-artifacts.sh` (Secrets Part)

Implement strictly BusyBox/Dash-compatible functions (using `/sys/class/block`, `/proc/mounts`, `/proc/cmdline`, `readlink -f`, `awk`, `installer_metadata_value` — zero `stat`, zero `lsblk`):

1. **`usb_artifact_partition_path <parent_disk> <part_num>`:**
   - `nvme*n*|mmcblk*` -> `/dev/${parent_disk}p${part_num}`
   - `sd*|vd*|xvd*` -> `/dev/${parent_disk}${part_num}`
2. **`usb_artifact_parent_disk <dev_path>`:**
   - Resolve `real=$(readlink -f "$dev_path")`, `leaf=${real##*/}`.
   - If `/sys/class/block/$leaf/partition` exists: `sys=$(readlink -f "/sys/class/block/$leaf")`, `parent=${sys%/*}`, return `${parent##*/}` (e.g., `/dev/sda2` -> `sda`, `/dev/sdb1` -> `sdb`).
   - Else if `/sys/class/block/$leaf` exists: return `$leaf`.
3. **`usb_artifact_is_install_disk <dev_path>`:**
   - If `${DEV_INSTALL_DISK:-}` is set, compare parent disk of `<dev_path>` with parent disk of `$DEV_INSTALL_DISK` — return `0` (forbidden!) if equal so the target install disk is NEVER mistaken for the USB artifact disk.
4. **`usb_artifact_resolve_partition`:**
   - Validate `USB_ARTIFACT_PART` is a decimal integer `1..128` (default `3`).
   - **Cache hit:** If `$state/usb-artifacts.part` exists, read device; if `[ -b "$dev" ]` and not on `DEV_INSTALL_DISK`, print and return `0`.
   - **Optional cmdline override:** Check `/proc/cmdline` for `usb_artifact_dev=/dev/...` (must be `-b` and not on `DEV_INSTALL_DISK`).
   - **Priority 1 (Same physical USB stick running `d-i`):**
     - Scan `/proc/mounts` for mountpoints `/cdrom`, `/hd-media`, `/media`, `/lib/live/mount/medium` with `/dev/*` source (skipping `/dev/loop*`, `/dev/ram*`).
     - Also scan `/proc/cmdline` for `cdrom-detect/cdrom_device=*`, `iso-scan/device=*`, `shared/enter_device=*`.
     - Resolve parent disk -> `part=$(usb_artifact_partition_path "$parent" "$USB_ARTIFACT_PART")`.
     - If `[ -b "$part" ]` and not on `DEV_INSTALL_DISK`: persist to `$state/usb-artifacts.part` (`0600`) and return `$part`!
   - **Priority 2 (Fallback USB-bus `/dev/sd*${USB_ARTIFACT_PART}` scan):**
     - Walk `/sys/class/block/sd*` (whole disks without `/partition`), require USB bus (sysfs ancestor `subsystem` -> `usb` or `removable == 1`) and not `DEV_INSTALL_DISK`.
     - Check `part=/dev/${disk}${USB_ARTIFACT_PART}` (`[ -b "$part" ]`).
     - Briefly mount `ro,nodev,nosuid,noexec` to confirm `[ -d "$mnt/$USB_ARTIFACT_SECRETS_PATH" ]` (or `[ -d "$mnt/${USB_ARTIFACT_SNAPSHOT_PATH%/*}" ]`), unmount, persist `$part` to `$state/usb-artifacts.part`, and return `$part`.
5. **`installer_usb_artifact_secrets_prepare`:**
   - Idempotent: if `$state/usb-secrets/.ready` exists and `$state/usb-secrets/.profile` equals `$INSTALLER_HOST_PROFILE_ENV_NAME`, return `0`.
   - Resolve `usb_part=$(usb_artifact_resolve_partition)` (fatal with clear message if unavailable).
   - Mount `mount -o ro,nodev,nosuid,noexec "$usb_part" "$mnt"` (auto-detects `ext4`, `btrfs`, `xfs`, `vfat`, `exfat`) with an `EXIT`/`HUP`/`INT`/`TERM` trap guaranteeing `umount "$mnt"` + `rmdir "$mnt"`.
   - Verify `$mnt/$USB_ARTIFACT_SECRETS_PATH` is a real directory (`[ -d "$src" ] && [ ! -L "$src" ]`).
   - Stage into `$state/.usb-secrets.XXXXXX` (`0700`) and atomically `mv` to `$state/usb-secrets`, copying regular non-symlink files with bounded size and `chmod 0600` (inside d-i tmpfs, `0:0` owned regardless of USB filesystem type):
     - `preseed.env` (<= 64 KiB)
     - `git_ed25519` (<= 16 KiB) & `git_ed25519.pub` (<= 4 KiB) (require both if either present)
     - `lan_ed25519.pub` (<= 4 KiB)
     - `${DEVOPS_APTLY_SIGNING_KEY_FILE_NAME:-aptly-jcramer.xyz-gpg.asc}` -> `aptly-jcramer.xyz-gpg.asc` (<= 1 MiB)
     - Custom DNS CA: if staged `preseed.env` defines `PRESEED_DNS_UPSTREAM_TLS_CA_NAME_CUSTOM`, validate with `installer_secret_ca_name_valid` and copy `$src/$ca_name` -> `dns-upstream-ca` + write `$ca_name` into `dns-upstream-ca.name`.
     - Write `.profile` and `.ready`.
   - Immediately `umount "$mnt"` and `rmdir "$mnt"`.

### 5.3 Retire All Initrd Root Secret Paths

1. **`d-i/debian/scripts/common/credentials.sh`:**
   - `installer_secret_staged_root()` (line 227): change `$state/external-secrets` -> `$state/usb-secrets`.
   - `installer_secret_asset_path()` (lines 236–259):
     - Whitelist: `preseed.env|git_ed25519|git_ed25519.pub|lan_ed25519.pub|aptly-jcramer.xyz-gpg.asc` (drop `native-cache.key`).
     - **Delete `printf '/%s\n' "$name"` (line 258)!** Return `1` when absent from `$state/usb-secrets`, `2` on unsafe metadata.
   - `installer_secret_ca_path()` (lines 268–284):
     - **Delete `printf '/%s\n' "$name"` (line 283)!** Return `1` when absent from `$state/usb-secrets`.
   - `preseed_env_read_value()` (lines 294–299):
     - Remove `/preseed.env` default; when `INSTALLER_PRESEED_ENV_FILE` is unset, resolve strictly via `installer_secret_asset_path preseed.env` (returning `1` if missing).
2. **`d-i/debian/scripts/preseed/answers.sh` (line 415) & `d-i/debian/hooks/installer/d-i/early.sh` (line 227):**
   - Replace `installer_external_secrets_prepare` with `installer_usb_artifact_secrets_prepare`.
3. **`d-i/debian/scripts/late/devops/signing-key.sh` (lines 5–136):**
   - Delete initrd `/aptly-jcramer.xyz-gpg.asc` primary lookup and delete hardcoded `/dev/sda2` `/aptly-signing/aptly-jcramer.xyz-gpg.asc` mount fallback completely!
   - Resolve strictly via:
     ```sh
     signing_source_key=$(installer_secret_asset_path "${DEVOPS_APTLY_SIGNING_KEY_FILE_NAME:-aptly-jcramer.xyz-gpg.asc}") ||
       devops_fatal "Aptly signing key is absent from staged USB secrets (${USB_ARTIFACT_SECRETS_PATH:-unset}/${DEVOPS_APTLY_SIGNING_KEY_FILE_NAME:-aptly-jcramer.xyz-gpg.asc})"
     ```
   - Retain the bounded `dd` copy into target Aptly root, GPG import, fingerprint check (`DEVOPS_APTLY_REPOSITORY_KEY_FINGERPRINT`), and transient file cleanup.
4. **`d-i/debian/scripts/common/ssh.sh` (lines 85–89, 540–545, 631–695) & `d-i/debian/scripts/late/ssh/ssh-install.py`:**
   - Read `lan_ed25519.pub`, `git_ed25519`, `git_ed25519.pub` strictly via `installer_secret_asset_path` (no `/git_ed25519` or `/lan_ed25519.pub` initrd assumptions).
   - Remove `installer_private_git_bundle`, `installer_private_git_cache_enabled`, `installer_offline_stage_git_bundle`, and `source_installation_mode_*` calls from `ssh.sh` lines 631–695.
5. **`d-i/debian/hooks/installer/finish-install.d/94zz-90-usb-artifacts-cleanup` (NEW, replacing `94zz-90-external-storage`):**
   - Runs `installer_dkms_budget_finish` (if available) and securely deletes all files inside `$state/usb-secrets` (`.profile`, `.ready`, `preseed.env`, `git_ed25519`, `git_ed25519.pub`, `lan_ed25519.pub`, `aptly-jcramer.xyz-gpg.asc`, `dns-upstream-ca`, `dns-upstream-ca.name`) + `rmdir "$state/usb-secrets"`.
6. **`tools/check-installer-credentials.sh`:**
   - Require or accept `<preseed.env-path>` argument cleanly (no `/preseed.env` initrd assumption; label source `usb-secrets-env`).

---

## 6. Workstream 4 — Remove External Cache & Offline; Implement USB Artifact Snapshot & Restore

### 6.1 Complete Deletion Manifest (32 Files to Delete)

Delete these obsolete cache, offline, and legacy-deployment files completely:
- **17 modules in `d-i/debian/scripts/common/modules/`:**
  `external-storage.sh`, `external-apt-cache.sh`, `offline-apt.sh`, `offline-apt-replay.sh`, `offline-bootstrap.sh`, `offline-public.sh`, `offline-python.sh`, `offline-snapshot.sh`, `deployment-base.sh`, `deployment-filesystems.sh`, `deployment-images.sh`, `deployment-inventory.sh`, `deployment-layout.sh`, `deployment-multivolume.sh`, `deployment-personal.sh`, `deployment-reconciliation.sh`, `deployment-retention.sh`
- **8 helpers in `d-i/debian/scripts/common/`:**
  `apt-archive-spool.pl`, `deployment-assets.py`, `deployment-desktop.py`, `deployment-personal.py`, `offline-apt-method.py`, `offline_apt_replay.py`, `offline_bootstrap_capture.py`, `offline_snapshot.py`
- **4 helpers in `d-i/debian/scripts/preseed/`:**
  `debootstrap-cache.sh`, `pkgsel-cache.sh`, `pkgsel-include-adapter.sh`, `personal-recovery.sh`
- **2 finish-install hooks in `d-i/debian/hooks/installer/finish-install.d/`:**
  `94zz-40-deployment-inventory`, `94zz-90-external-storage`
- **2 repository tools:**
  `scripts/prepare-external-drive.py`, `tools/offline.py`

### 6.2 New Lean Online Artifact Module (`d-i/debian/scripts/common/modules/online-artifacts.sh`)

Create a tiny, zero-cache online helper module sourced in `d-i/debian/scripts/common/lib.sh` alongside `usb-artifacts.sh`:
- `installer_digest_valid <sha256>`: validates 64-char lowercase hex SHA-256.
- `installer_artifact_stage_candidate <dest> <sha256> <max_bytes>`: checks/verifies a locally downloaded file's size & SHA-256.
- `installer_artifact_target_stage_create <label>`, `installer_artifact_target_stage_path <stage>`, `installer_artifact_target_stage_cleanup <stage>`, `installer_artifact_native_cleanup`: creates/cleans private `0700` temp staging directory inside `$TARGET_ROOT/tmp` for target-side Python installers (zero `DEBIAN_CACHE` bind mounts or publish calls!).
- `installer_hev_source_select <prefix> <name>`: preserves the online `HEV_*_SOURCE_BUILD` vs prebuilt binary selection logic for `hev-socks5-{tproxy,tunnel,server}` without any `DEBIAN_CACHE` or offline branches!

### 6.3 Exact Retained Caller Cleanup Table (Every Single File & Line Audited)

Every retained file that previously referenced external cache, offline mode, `DEBIAN_CACHE`, `DEBIAN_SECRETS`, `INSTALLATION_MODE`, or `deployment-*` MUST be updated as follows:

| File | Exact Lines & Required Edit |
|---|---|
| `d-i/debian/scripts/common/lib.sh` | Lines 24–40: remove all 17 deleted module lines; add `scripts/common/modules/usb-artifacts.sh` and `scripts/common/modules/online-artifacts.sh`. |
| `d-i/debian/scripts/common/source.sh` | Lines 774–840, 948, 1229–1670: remove `source_installation_mode_*`, `source_offline_pin`, `source_network_acquisition_allowed` (allow online HTTP directly in `source_http_get`), `external_find_volume` (`DEBIAN_CACHE\|DEBIAN_SECRETS`), `external_marker_matches`, `external_cache_identity`, `source_payload_cache_*`. Simplify `source_prepare_payload` to fetch/verify directly from local seed media or HTTP. |
| `d-i/debian/scripts/partman/detect-disk.sh` | Lines 52–58, 114–224, 281–284: remove `disk_is_reserved_label` (`DEBIAN_CACHE\|DEBIAN_SECRETS`) and `disk_check_reserved_*`. Existing `disk_is_external_bus()`, `removable != 0`, `/proc/mounts`, and `/proc/cmdline` checks already protect the installer USB stick. |
| `d-i/debian/scripts/preseed/class-auto.sh` | Lines 316–322, 447–463: remove `is_reserved_partname` (`DEBIAN_CACHE\|DEBIAN_SECRETS`) and reserved-label check; keep `sysfs_is_external_bus` + `removable != 0` checks. |
| `d-i/debian/scripts/common/hook.sh` | Line 258: update comment to remove `DEBIAN_CACHE/DEBIAN_SECRETS` wording. |
| `d-i/debian/scripts/common/apt-sources.sh` | Lines 169–210, 266–268, 306–308: remove `source_installation_mode_effective`, `installer_offline_apt_*`, and `EXTERNAL_CACHE_APT` / `external_cache_mount_root` branches. |
| `d-i/debian/scripts/common/filen.sh` | Lines 62–67, 84–86: remove `installer_artifact_directory`, `installer_external_prefetch_wait`, `installer_artifact_restore`, `installer_artifact_publish_verified`; download online directly. |
| `d-i/debian/scripts/common/firmware.sh` | Lines 40, 47, 55–59, 66–67: remove `source_installation_mode_effective` and `installer_artifact_target_prepare` / `installer_artifact_target_collect`; keep online `snander` build directly. |
| `d-i/debian/scripts/common/modules/context-target.sh` | Lines 559–615, 914–918: remove `source_installation_mode_effective`, `installer_artifact_hint_*`, and `installer_offline_apt_render_config`; always fetch repository keys online via HTTPS. |
| `d-i/debian/scripts/common/modules/target-publication.sh` | Lines 1855–2285: remove `EXTERNAL_CACHE_*`, `external_cache_*`, `installer_offline_*`, `installer_prefer_cached_public`, `source_installation_mode_effective`, `source_network_acquisition_allowed`; keep direct online authenticated download + SHA-256 verification. |
| `d-i/debian/scripts/desktop/android-platform-tools.sh` | Lines 118–120, 183–184: remove `installer_external_prefetch_wait`, `installer_artifact_restore`, `installer_artifact_publish_verified`. |
| `d-i/debian/scripts/desktop/components/artifacts-identities.sh` | Lines 277–415: remove `EXTERNAL_CACHE_PYTHON`, `installer_offline_*_python*`, `installer_prefer_*`, `installer_artifact_restore`, `installer_artifact_publish_verified`, `source_installation_mode_effective`; install Python tools directly online. |
| `d-i/debian/scripts/desktop/components/compz.sh` | Lines 16–45: remove `source_installation_mode_effective`, `installer_artifact_target_prepare/collect`; keep direct online build. |
| `d-i/debian/scripts/desktop/components/release-assets.sh` | Lines 42–70: remove `installer_external_prefetch_wait`, `installer_artifact_restore`, `installer_artifact_publish_verified`, `installer_offline_record_public`, `source_network_acquisition_allowed`; download online with SHA-256 check. |
| `d-i/debian/scripts/desktop/{digital-assets,fonts,samloader,satty,scrcpy,waypaper,xwayland}.sh` | Remove all `installer_artifact_restore*`, `installer_artifact_publish_verified`, `installer_artifact_target_prepare/collect`, `EXTERNAL_CACHE_PYTHON`, `source_installation_mode_effective` lines; perform direct online verified downloads. |
| `d-i/debian/scripts/late/{crowdsec,dbus-broker,mullvad,network-sharing,tor-browser}.sh` & `d-i/debian/scripts/server/hardware.sh` | Remove `if [ "${EXTERNAL_CACHE_DEPLOYMENT_PERSONAL:-false}..." ]; then installer_deployment_late_requests_record ...; fi` blocks. |
| `d-i/debian/scripts/late/grub.sh` | Lines 1259–1260, 1362–1363, 1388–1393: remove `EXTERNAL_CACHE_DEPLOYMENT_PERSONAL`, `installer_deployment_late_requests_record`, and `installer_external_apt_checkpoint*`. |
| `d-i/debian/scripts/late/dispatch.sh` | Lines 83, 197, 205, 236, 245: remove `installer_deployment_personal_publish_mounts`, `installer_deployment_late_requests_*`, and `installer_external_apt_checkpoint_optional`. |
| `d-i/debian/scripts/late/{llama,whisper}.sh` | Lines 844 (`llama.sh`), 965 (`whisper.sh`): replace `installer_ai_cache_run <scope> <rel_pin> <model_pin> <model> <public> <label> <cmd...>` with direct `run_in_target "$label" "$DIR_USR_BIN/env" AI_CACHE_MODE=online AI_CACHE_STAGE="" <cmd...>`. |
| `d-i/debian/scripts/late/security.sh` | Lines 1889–2120: remove `installer_artifact_restore_wait`, `installer_artifact_publish_verified`, `source_installation_mode_effective`, `source_network_acquisition_allowed`; retain `installer_hev_source_select` and direct online authenticated HEV download/source-build! |
| `d-i/debian/scripts/late/software.sh.tmpl` | Lines 926–1050+: remove all `EXTERNAL_CACHE_*`, `external_cache_*`, `installer_artifact_hint_*`, `installer_artifact_restore*`, `installer_artifact_publish_verified`, `installer_offline_*`, `installer_prefer_cached_public`, `installer_deployment_late_requests_record`, `source_installation_mode_effective`, `source_network_acquisition_allowed`; retain direct online download + SHA-256 verification. |
| `d-i/debian/scripts/late/devops/{account-execution,bazelisk-node,codex-release,tool-configs,upstream-rust}.sh` | Remove `source_installation_mode_effective`, `installer_artifact_target_prepare/collect`, `installer_external_prefetch_wait`, `installer_artifact_publish_verified`, `installer_ai_retain_used`, `installer_offline_*_dependency`, `installer_prefer_*`, `EXTERNAL_CACHE_ARTIFACTS`; retain direct online downloads & builds. |
| `d-i/debian/scripts/server/services.sh` | Lines 20–21: remove `source_installation_mode_effective` offline check. |
| `d-i/debian/scripts/preseed/answers.sh` | Lines 391, 415, 511: remove `installer_offline_select_mode` and `source_installation_mode_effective`; replace `installer_external_secrets_prepare` with `installer_usb_artifact_secrets_prepare`. |
| `d-i/debian/scripts/preseed/network-apt.sh` | Lines 85–87: remove `installer_external_apt_checkpoint_optional` and `installer_offline_capture_apt_metadata`. |
| `d-i/debian/scripts/preseed/base-apt-adapter.sh` | Remove all `mode == offline`, `mode == prefer-offline`, `deployment == true`, and `debootstrap-cache.sh` branches; keep only `INSTALLER_NETWORK_APT_ADAPTER_V1` (`waypoint 3 installer_network_apt_update`) and `--local-repo-upgrade`. |
| `d-i/debian/hooks/installer/base-stage.d/00rendertarget` | Lines 32–52, 90–116: remove `deployment-personal.exact`, `installer_external_prefetch_start`, `installer_deployment_reconciliation_prepare`, `installer_external_debootstrap_checkpoint`, `installer_offline_capture_target_packages`, `external_cache_mount_root`, `installer_deployment_assets_restore`. |
| `d-i/debian/hooks/installer/base-stage.d/10-apt-install-policy` | Lines 44–45: remove `installer_external_apt_spool_prepare`. |
| `d-i/debian/hooks/installer/pre-pkgsel.d/50-class-plan.sh` | Lines 36–39, 121–127, 203–209: remove `installer_external_apt_checkpoint_optional`, `source_installation_mode_effective`, and `installer_offline_capture_apt_metadata`. |
| `d-i/debian/hooks/installer/d-i/early.sh` | Lines 141–182, 227–263, 307–315: install `94zz-40-usb-snapshot` + `94zz-90-usb-artifacts-cleanup`; remove `debootstrap-cache.sh`, `pkgsel-cache.sh`, `pkgsel-include-adapter.sh`, `personal-recovery.sh`, `installer_external_cache_*`, `installer_external_payload_publish`, `installer_deployment_personal_preselect`, `installer_offline_personal_resolve`, `installer_external_prefetch_start`; call `installer_usb_artifact_secrets_prepare`. |
| `d-i/debian/repo.env` | Line 13: remove `DIR_OFFLINE_WORK` (and remove `DIR_OFFLINE_WORK` from `source_repo_supported` in `source.sh:1134`). |
| `tools/class_compiler.py`, `tools/build.py`, `tools/check_build.py`, `tools/post_change_check.py`, `d-i/debian/scripts/common/modules/profiles.sh` | Remove `INSTALLATION_MODE` compilation/validation/receipt normalization; remove `deployment-inventory.sh`/`deployment_compatibility_key` check from `post_change_check.py:5057–5068` and update `post_change_check.py:3373–3374` (from `/git_ed25519` to `installer_secret_asset_path`); add strict validation for `USB_ARTIFACT_PART`, `USB_ARTIFACT_SECRETS_PATH`, `USB_ARTIFACT_SNAPSHOT_ENABLE`, `USB_ARTIFACT_SNAPSHOT_MODE`, `USB_ARTIFACT_SNAPSHOT_PATH`! |
| `d-i/debian/scripts/native/README.md`, `d-i/debian/hosts/README.md`, `d-i/debian/hooks/installer/AGENTS.md`, `d-i/debian/scripts/partman/AGENTS.md`, `d-i/debian/scripts/native/application/AGENTS.md`, `POLICY.md` | Remove all `DEBIAN_CACHE`/`DEBIAN_SECRETS`/offline-cache documentation and document USB partition 3 secrets + snapshot/restore + `Normal` action + local-offline `network = false`. |

---

### 6.4 Host Profile Snapshot Variables (All 31 Concrete Profiles + 12 Templates)

Add this block to **every single host profile** (so each host defaults safely to `false` and points to its own named folder, while letting the user change the folder name anytime):

```sh
# USB artifact snapshot policy.
USB_ARTIFACT_SNAPSHOT_ENABLE='false'
USB_ARTIFACT_SNAPSHOT_MODE='snapshot'
USB_ARTIFACT_SNAPSHOT_PATH='preseed/<desktop|server>/snapshot/<profile-name>'
```

- **21 Desktop Profiles (`d-i/debian/hosts/profiles/desktop/` -> `preseed/desktop/snapshot/<name>`):**
  `btrfs-de-duo.env`, `btrfs-de-flex-duo.env`, `btrfs-de-flex-trio.env`, `btrfs-de-flex.env`, `btrfs-de-hp8570.env`, `btrfs-de-p15s-duo.env`, `btrfs-de-p15s-trio.env`, `btrfs-de-p15s.env`, `btrfs-de-trio.env`, `btrfs-de.env`, `f2fs-de-300e.env`, `f2fs-de-hp14-duo.env`, `f2fs-de-hp14-trio.env`, `f2fs-de-hp14.env`, `f2fs-de-hp14g7.env`, `f2fs-de-hp8570.env`, `f2fs-de-x360-duo.env`, `f2fs-de-x360-trio.env`, `f2fs-de-x360.env`, `f2fs-de-x360g2.env`, `f2fs-de-x360g3.env`.
- **10 Server Profiles (`d-i/debian/hosts/profiles/server/` -> `preseed/server/snapshot/<name>`):**
  `btrfs-srv-flex-duo.env`, `btrfs-srv-flex-trio.env`, `btrfs-srv-flex.env`, `btrfs-srv-hp8570.env`, `f2fs-srv-300e.env`, `f2fs-srv-hp14.env`, `f2fs-srv-hp14g7.env`, `f2fs-srv-hp8570.env`, `f2fs-srv-x360g2.env`, `f2fs-srv-x360g3.env`.
- **12 Profile Templates (`d-i/debian/hosts/profiles/templates/`):**
  `btrfs-desktop.env`, `btrfs-desktop-duo.env`, `btrfs-desktop-trio.env`, `btrfs-server.env`, `btrfs-server-duo.env`, `btrfs-server-trio.env`, `f2fs-desktop.env`, `f2fs-desktop-duo.env`, `f2fs-desktop-trio.env`, `f2fs-server.env`, `f2fs-server-duo.env`, `f2fs-server-trio.env`.

---

### 6.5 Snapshot Mode (`finish-install.d/94zz-40-usb-snapshot` + `installer_usb_snapshot_capture`)

1. **Trigger & Non-Fatal Wrapper (`d-i/debian/hooks/installer/finish-install.d/94zz-40-usb-snapshot`):**
   - Installed by `early.sh` as `${DIR_INSTALLER_FINISH_INSTALL_D}/94zz-40-usb-snapshot` (runs AFTER `94zz-10-normalize-finish`, `94zz-20-normalize-apt`, `94zz-30-custom-apt`, BEFORE `94zz-90-usb-artifacts-cleanup`, `94zz-99-archive-logs`, `95umount`).
   - Loads `common-lib.sh`, `context.env`, `host.env`, `runtime.env`.
   - Exits `0` immediately if `USB_ARTIFACT_SNAPSHOT_ENABLE != true`, `USB_ARTIFACT_SNAPSHOT_MODE != snapshot`, or `$LC_STATE/usb-snapshot.restored` exists.
   - Calls `installer_usb_snapshot_capture` inside `if ...; then installer_info ...; else installer_warn "USB snapshot capture failed (status=$?); installation continues normally"; fi` and **ALWAYS exits `0`** so snapshot failure can NEVER crash or break an installation!
2. **Backup Execution (`installer_usb_snapshot_capture` in `usb-artifacts.sh`):**
   - Resolves `usb_part=$(usb_artifact_resolve_partition)` and mounts `rw,nodev,nosuid,noexec` to temp `$usb_mnt` (with `EXIT`/`HUP`/`INT`/`TERM` trap that deletes any temp `.usb-snap-*` RO subvolumes, unmounts temp `subvolid=5` mounts, and unmounts `$usb_mnt`).
   - Prepares `$dest="$usb_mnt/$USB_ARTIFACT_SNAPSHOT_PATH"`: removes any prior `snapshot.ready` and stale snapshot files under `$dest`, creates `$dest/btrfs/{root,home,opt}` and `$dest/partitions`.
   - **Btrfs profiles (`btrfs`/`vm`):**
     - Mount `DEV_PART_ROOT` (`subvolid=5`) -> for each existing subvolume in `@ @root @srv @usr_local @var_spool`: `btrfs subvolume snapshot -r "$top/$sub" "$top/.usb-snap-$sub"` -> `btrfs send -f "$dest/btrfs/root/${sub}.btrfs" "$top/.usb-snap-$sub"` -> `btrfs subvolume delete "$top/.usb-snap-$sub"`.
     - Mount `DEV_PART_HOME` (`subvolid=5`) -> for each existing subvolume in `@home @home_documents @home_downloads @home_public @home_pictures @home_workspace @home_syncthing`: same `snapshot -r` -> `btrfs send` -> `subvolume delete`.
     - Mount `DEV_PART_OPT` (`subvolid=5`) -> `@opt`: same `snapshot -r` -> `btrfs send` -> `subvolume delete`.
     - Non-EFI partitions via target GNU `tar` (`"$TARGET_ROOT/bin/tar"` or `tar`, with `--numeric-owner --xattrs --acls --one-file-system` when supported, fallback to `--numeric-owner --one-file-system`):
       - `boot.tar`: `-C "$TARGET_ROOT/boot" --exclude=./efi --exclude=./efi/* .`
       - `data.tar`: `-C "$TARGET_ROOT/data" --exclude=./run --exclude=./run/* .` (if mounted)
       - `pool.tar`: `-C "$TARGET_ROOT/pool" .` (if mounted)
       - `var_tmp.tar`: `-C "$TARGET_ROOT/var/tmp" .` (if mounted)
       - `var_log_journal.tar`: `-C "$TARGET_ROOT/var/log/journal" .` (if mounted)
   - **F2FS profiles (`f2fs`):**
     - Archive mounted non-EFI partitions into `$dest/partitions/`: `root.tar` (`-C "$TARGET_ROOT" --one-file-system .`), `home.tar` (if separate), `pool.tar` (if separate), `boot.tar` (excluding `./efi`), `var_log_journal.tar`.
   - **Explicitly Excluded:** `/boot/efi`, `/var/lib/shim-signed` (LUKS MOK), raw swap/zram, tmpfs mounts.
   - **Zero bloated verifications:** Write simple `$dest/snapshot.meta` (`FAMILY=...`, `PROFILE=...`, `CREATED_UTC=...`) and `$dest/snapshot.ready` last, call `sync`, unmount cleanly.
   - Document in `d-i/debian/hosts/README.md` that USB partition 3 should be formatted `ext4` or `btrfs` (not FAT32, which caps files at 4 GiB).

---

### 6.6 Restore Mode (`99-storage-layout.sh` + `guard-hook.sh` + Fresh-Install Finalization)

1. **Immediate Post-Partitioning Restore (`d-i/debian/hooks/installer/partman/finish.d/99-storage-layout.sh`):**
   - Replace `installer_deployment_layout_preflight` calls at lines 1245–1252 (Btrfs) and 1654–1664 (F2FS) with `installer_usb_snapshot_try_restore btrfs` / `installer_usb_snapshot_try_restore f2fs`.
   - **`installer_usb_snapshot_try_restore <family>` (in `usb-artifacts.sh`):**
     1. If `USB_ARTIFACT_SNAPSHOT_ENABLE != true` or `USB_ARTIFACT_SNAPSHOT_MODE != restore`: return `0`.
     2. Resolve `usb_part=$(usb_artifact_resolve_partition)`. If unavailable: `installer_info "USB snapshot restore enabled, but USB artifact partition unavailable; continuing normal installation"` and return `0`!
     3. Mount `ro,nodev,nosuid,noexec` to temp `$usb_mnt` (with `EXIT` unmount trap).
     4. Check `[ -f "$usb_mnt/$USB_ARTIFACT_SNAPSHOT_PATH/snapshot.ready" ]` and matching `FAMILY=<family>` in `snapshot.meta`.
     5. **Graceful Miss:** If absent or mismatched -> log `installer_info "no matching snapshot at ${USB_ARTIFACT_SNAPSHOT_PATH}; continuing normal installation"`, unmount USB, return `0`!
     6. **Snapshot Hit:**
        - Save freshly generated `$TARGET_ROOT/etc/fstab`, `$TARGET_ROOT/etc/fstab.layout-cache`, `$TARGET_ROOT/etc/fstab.orig` (and `crypttab` if present) into RAM `$work/fresh-etc/`.
        - **Btrfs restore:**
          - Unmount `/target` subvolumes & partitions (deepest-first).
          - For each `(group, dev)` in `(root, DEV_PART_ROOT)`, `(home, DEV_PART_HOME)`, `(opt, DEV_PART_OPT)`:
            - Mount `subvolid=5` (`rw,noatime,nodev,nosuid,noexec`) to `$work/top`.
            - For each `$stream` in `$snap_dir/btrfs/$group/*.btrfs`:
              - `sub=${stream##*/}; sub=${sub%.btrfs}`
              - Delete empty initial subvolume `[ ! -d "$work/top/$sub" ] || btrfs subvolume delete "$work/top/$sub"`.
              - `btrfs receive -f "$stream" "$work/top"` (creates `.usb-snap-$sub` RO).
              - `btrfs subvolume snapshot "$work/top/.usb-snap-$sub" "$work/top/$sub"` (creates writable canonical subvolume).
              - `btrfs subvolume delete "$work/top/.usb-snap-$sub"`.
            - Unmount `$work/top`.
          - Remount all Btrfs subvolumes and non-Btrfs partitions (`DATA`, `POOL`, `BOOT`, `EFI`, `VAR_TMP`, `VAR_LOG_JOURNAL`) onto `$TARGET_ROOT` using `99-storage-layout.sh`'s mount options!
        - **Non-EFI partition restore:**
          - Extract each existing tarball (`boot.tar` -> `$TARGET_ROOT/boot` keeping `/boot/efi` untouched, `data.tar` -> `$TARGET_ROOT/data`, `pool.tar` -> `$TARGET_ROOT/pool`, `var_tmp.tar` -> `$TARGET_ROOT/var/tmp`, `var_log_journal.tar` -> `$TARGET_ROOT/var/log/journal`; for F2FS: `root.tar`, `home.tar`, `pool.tar`, `boot.tar`, `var_log_journal.tar`).
        - **Re-apply fresh partitioning `fstab`:** copy `$work/fresh-etc/fstab*` back into `$TARGET_ROOT/etc/` (mode `0644`) so the NEW disk's partition UUIDs remain authoritative!
        - Write `$LC_STATE/usb-snapshot.restored` (`0600`) and unmount USB!

2. **Skip Base/Software Install & Run Boot/Identity Finalization (`d-i/debian/scripts/preseed/guard-hook.sh`):**
   - Replace the old `deployment-personal.selected` / `offline` / `pkgsel_capture` blocks (lines 103–171) with:
     - When `[ -f "$LC_STATE/usb-snapshot.restored" ]`:
       - `hook-component-bootstrap-base.postinst` -> skip `debootstrap`, log info, mark `.done`, exit `0`!
       - `hook-component-apt-setup-udeb.postinst` -> skip APT setup, mark `.done`, exit `0`!
       - `hook-component-pkgsel.postinst` -> skip software install (`pkgsel`), mark `.done`, exit `0`!
       - `hook-component-grub-installer.postinst` -> run `installer_usb_snapshot_finalize_restored_target`, mark `.done`, exit `0`!
       - `hook-finish-07preseed` (`late_command.sh`) -> skip full provisioning, touch `$LC_STATE/late.done`, mark `.done`, exit `0`!
       - `hook-finish-09-cuda-legacy-cleanup`, `hook-finish-10-nvidia-legacy-cleanup`, `hook-finish-94zz-20-normalize-apt`, `hook-finish-94zz-30-custom-apt`, `hook-finish-94zz-40-usb-snapshot` -> no-op success, mark `.done`, exit `0`!
       - `hook-finish-00-installer-guard`, `hook-finish-94zz-10-normalize-finish`, `hook-finish-94zz-90-usb-artifacts-cleanup`, `hook-finish-94zz-99-archive-logs`, `hook-finish-95umount`, `hook-finish-99reboot` -> execute normally!

3. **Fresh-Install Identity & Bootloader Rebind (`installer_usb_snapshot_finalize_restored_target` in `usb-artifacts.sh`):**
   - Bind-mount `/dev`, `/dev/pts`, `/proc`, `/sys`, and (if present) `/sys/firmware/efi/efivars` into `$TARGET_ROOT` with an `EXIT` unmount trap.
   - **Fresh Machine ID & Journal:**
     - `rm -f "$TARGET_ROOT/etc/machine-id" "$TARGET_ROOT/var/lib/dbus/machine-id"`
     - Remove old machine-id directories under `$TARGET_ROOT/var/log/journal/*` (keep `$TARGET_ROOT/var/log/journal` with `2755`).
     - `chroot "$TARGET_ROOT" /usr/bin/systemd-machine-id-setup`
     - If `[ -d "$TARGET_ROOT/var/lib/dbus" ]`: `ln -sf /etc/machine-id "$TARGET_ROOT/var/lib/dbus/machine-id"`.
   - **Fresh Hostname & `/etc/hosts`:**
     - Load current install's `HOSTNAME` from `$DIR_INSTALLER_RUNTIME_STATE/runtime.env`.
     - Write `$TARGET_ROOT/etc/hostname` and update `127.0.1.1` line in `$TARGET_ROOT/etc/hosts`.
   - **Fresh Entropy, SSH Host Keys & Cloned Machine State:**
     - `rm -f "$TARGET_ROOT/var/lib/systemd/random-seed"`
     - If `[ -x "$TARGET_ROOT/usr/bin/ssh-keygen" ]` and `[ -d "$TARGET_ROOT/etc/ssh" ]`: `rm -f "$TARGET_ROOT"/etc/ssh/ssh_host_*_key "$TARGET_ROOT"/etc/ssh/ssh_host_*_key.pub && chroot "$TARGET_ROOT" /usr/bin/ssh-keygen -A`.
     - `rm -f "$TARGET_ROOT"/var/lib/NetworkManager/*.lease "$TARGET_ROOT"/var/lib/NetworkManager/timestamps "$TARGET_ROOT"/var/lib/NetworkManager/secret_key`
     - `rm -f "$TARGET_ROOT/var/lib/tailscale/tailscaled.state" "$TARGET_ROOT/etc/crowdsec/local_api_credentials.yaml" "$TARGET_ROOT/etc/crowdsec/online_api_credentials.yaml"`
   - **Fresh LUKS/Crypttab, Initramfs, GRUB & UEFI Boot Entry:**
     - Run `$BOOTSTRAP_PREPARED_SOURCE_ROOT/scripts/late/crypto.sh` (publishes fresh `/etc/crypttab` & LUKS MOK signing partition).
     - Load `scripts/late/{core,target-assets,grub,btrfs-family,f2fs-family}.sh` and run:
       - `chroot "$TARGET_ROOT" /usr/sbin/update-initramfs -u -k all`
       - `refresh_target_grub_efi`
       - `install_target_grub_profiles`
       - `run_target_grub_config_update`
       - Secure Boot MOK reset/close if `SECURE_BOOT_STATE_MODE=luks` (`prepare_target_secure_boot_runtime`, `finalize_target_secure_boot_mok_reset`, `close_target_secure_boot_state`).

---

## 7. Complete Test & Fixture Alignment Matrix

### Delete 13 Obsolete Cache/Offline/Legacy-Deployment Tests
- `tools/tests/test_deployment_assets.py`
- `tools/tests/test_deployment_cache.py`
- `tools/tests/test_deployment_desktop.py`
- `tools/tests/test_deployment_personal.py`
- `tools/tests/test_offline_replay.py`
- `tools/tests/test_prepare_external_drive.py`
- `d-i/debian/tests/test_artifact_prefetch_coordinator.py`
- `d-i/debian/tests/test_external_apt_checkpoint.py`
- `d-i/debian/tests/test_external_cache_maintenance.py`
- `d-i/debian/tests/test_hev_offline_release.py`
- `d-i/debian/tests/test_offline_apt_capture_deadline.py`
- `d-i/debian/tests/test_offline_checksum_batch_20261205.py`
- `d-i/debian/tests/test_python_wheelhouse_cache.py`

### Create 1 New Comprehensive USB Secrets & Snapshot/Restore Contract Test
- **`d-i/debian/tests/test_usb_artifact_snapshots.py`:**
  - Verifies `USB_ARTIFACT_PART='3'` in `shared.env`, `USB_ARTIFACT_SECRETS_PATH` in `shared-de.env` & `shared-srv.env`, and `USB_ARTIFACT_SNAPSHOT_{ENABLE,MODE,PATH}` in all 31 concrete profiles + 12 templates.
  - Verifies zero occurrences of `DEBIAN_SECRETS`, `DEBIAN_CACHE`, `EXTERNAL_CACHE_`, `EXTERNAL_SECRETS_`, `INSTALLATION_MODE` across `d-i/debian/` and `tools/` (excluding `docs/`).
  - Verifies `credentials.sh` has zero initrd `/` fallback and `signing-key.sh` uses `installer_secret_asset_path` with zero `/dev/sda2` fallback.
  - Verifies `94zz-40-usb-snapshot` is strictly non-fatal (always exits `0`), `99-storage-layout.sh` calls `installer_usb_snapshot_try_restore` with graceful miss fallback, `guard-hook.sh` skips `bootstrap-base`/`apt-setup`/`pkgsel`/`late_command` on `$LC_STATE/usb-snapshot.restored`, and `installer_usb_snapshot_finalize_restored_target` regenerates `machine-id`, hostname, SSH host keys, crypttab, initramfs, and GRUB/EFI.

### Update All Affected Existing Tests (25 Files)
- **Workstreams 1 & 2:** `tools/check_managed_desktop_publication.py`, `d-i/debian/tests/test_system_desktop_overrides.py`, `test_desktop_sandbox.py`, `test_native_application_capabilities.py`, `test_native_desktop_launch_policy_20261208.py`, `test_categorized_menu.py`, `test_obsidian_desktop_id_20261006.py`, `test_compat_gpu_portal.py`, `test_session_repairs_20260919.py`, `test_webapp_contracts.py`.
- **Workstreams 3 & 4:** `tools/tests/test_installer_modules.py`, `tools/tests/test_awk_literal_portability_20261119.py` (remove `deployment-inventory.sh` entry at lines 21, 45), `d-i/debian/tests/test_external_secrets_fallback.py` (align to USB partition 3 secrets, no initrd fallback), `test_initrd_credentials.py`, `test_ssh_installer_wiring.py`, `test_installer_hardening.py`, `test_installer_contracts_20261115.py`, `test_installer_package_batch_20261119.py`, `test_apt_policy_publication.py`, `test_artifact_publication_integrity_20261205.py`, `test_codex_clone_staging.py`, `test_desktop_release_download_20261026.py`, `test_repository_key_preparation.py`, `test_root_login.py`, `test_placeholder_registry_contract.py`, `test_crowdsec_firstboot_retry.py`, `test_home_arpa_proxy.py`, `d-i/debian/tests/fixtures/contracts/pre-pkgsel-plan.sh`.

---

## 8. Final Audit & Operator Handoff Checklist

Before publishing the final Git checkpoint on `work`:
1. Confirm via grep that **zero** references to `DEBIAN_SECRETS`, `DEBIAN_CACHE`, `EXTERNAL_CACHE_`, `EXTERNAL_SECRETS_`, `INSTALLATION_MODE`, `debootstrap-cache.sh`, `pkgsel-cache.sh`, `personal-recovery.sh`, `94zz-40-deployment-inventory`, `94zz-90-external-storage`, `prepare-external-drive.py`, `tools/offline.py`, or initrd `/preseed.env` fallback remain in active source or tests.
2. Run allowed syntax-only parsing checks on every authored/modified Python, shell, Lua, C, and Nim file (never run builds, compilers, or test suites).
3. Verify byte-for-byte preservation of `d-i/{forky,trixie}/{preseed.cfg,source.sh,payload.tar.gz,payload.manifest,receipt.json,support-matrix.json}` and `d-i/debian/catalog/placeholder-registry.{json,tsv}`, and report them as stale for operator regeneration (`tools/build.py`, `tools/check_build.py`, `tools/validate.py`, `tools/check_managed_desktop_publication.py`, `tools/nim_compile_test.py`, `pytest d-i/debian/tests/ tools/tests/`).
