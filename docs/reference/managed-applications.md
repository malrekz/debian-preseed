# Managed applications operator reference

Managed applications use declarative Schema 2 Lua configuration under `/etc/labwc/managed-apps/`. Preferences narrow or select within compiled native capability ceilings (`profiles.lua`, `policy.json`); they never authorize arbitrary executables, host mount paths, raw environment variables or firewall rules.

## File layout and precedence

- `/etc/labwc/managed-apps/defaults.lua` — scoped Schema 2 baseline (`schema = 2`, `common`, `named`, `generic`, `service`). Cannot set global `display.xwayland_compatibility = true`, a non-empty `network.profile`, `display.window_id`, `transient.arguments` or per-app path maps.
- `/etc/labwc/managed-apps/applications.lua` — strict `schema = 2` exact mapping from desktop entry IDs/aliases to canonical application IDs (`tutanota` resolves to `applications.d/tuta.lua`).
- `/etc/labwc/managed-apps/applications.d/<app>.lua` — complete per-application or service-only (`codex.lua`, `podman.lua`) overlay.
- `/etc/labwc/managed-apps/applications.d/<desktop-id>.lua` — complete overlay for pinned or custom generic Wayland desktop entries (`thunar.desktop.lua`, `l3afpad.desktop.lua`, or administrator-added `<full-desktop-id>.lua`). Generic entries selecting an enrolled `network.profile` use the native `labwc-configured-supervisor` MN2 boundary; ordinary generic entries remain unenrolled.
- `/etc/labwc/managed-apps/applications.d/app.lua.template` — complete reference template; never loaded or evaluated.

Effective precedence (highest to lowest):

1. Compiled native security/capability ceiling and AppArmor/sandbox confinement.
2. Mandatory mode constraints (`PurePrivacy` synthetic/disposable isolation, Tor RAM-only, required online/GPG/portal contracts).
3. Explicit admitted user-selected desktop action (`--action=<ID>`).
4. Administrator per-application overlay (`applications.d/<app>.lua`).
5. Administrator defaults (`defaults.lua`).

Unknown keys, duplicate lexical keys, missing `schema = 2`, conflicting combinations, or requesting denial of a required resource or unisolated direct-host feature fail closed before launch.

## Schema 2 fields

| Section | Fields | Notes |
|---|---|---|
| Top-level | `schema = 2`, `mode` | `mode`: `"auto" \| "launch" \| "intel" \| "nvidia" \| "pure-privacy" \| "temporary" \| "not-applicable"` (services only). |
| `actions` | `Launch`, `IntelAccelerated`, `NvidiaAccelerated`, `PurePrivacy`, `TemporaryProfile` | `true \| false \| "not-applicable"`. A disabled action is blocked for both desktop projection and `Default` (`auto`) resolution. |
| `display` | `backend`, `xwayland_compatibility`, `window_id` | `backend`: `"wayland" \| "none"`. `xwayland_compatibility` is shipped `false` everywhere; opt-in only for eligible persistent apps. `window_id`: exact compositor app ID or `""`. |
| `graphics` | `acceleration`, `renderer`, `video_decode`, `video_encode`, `webgl`, `webgpu`, `gpu_fallback` | `renderer`: `"auto" \| "opengl" \| "vulkan" \| "software" \| "cairo"`. Single authoritative renderer selector (redundant `opengl`/`vulkan` booleans removed). `gpu_fallback`: `"software" \| "reject"` (implicit default only). `webgpu` projects merged Chromium/Electron `WebGPUService` control. |
| `storage` | `mode`, `persist_{config,data,cache,state}`, `share_temp`, `document_portal`, `home_mounts`, `persistent_paths`, `runtime_members`, `absolute_members`, `integration_members`, `integration.*` | `home_mounts` values: `"deny" \| "ro" \| "rw"` (cannot escalate read-only catalog mounts to `"rw"` or deny required entries). `absolute_members` and `integration_members` use closed catalog logical IDs, never raw host paths. Fixed audio sockets are capability-owned, not public `runtime_members`. |
| `network` | `enabled`, `profile`, `proxy` | `enabled = false` selects broker-isolated offline topology. `profile` selects an enrolled `/etc/labwc/managed-network/` profile. `proxy`: `"profile" \| "forbid"`. Firewall rules, DNS, routing and proxy credentials remain exclusively in `managed-network/`. |
| `resources` | `camera`, `usb`, `usb_hotplug`, `hidraw`, `game_devices`, `gpu_devices`, `screen_capture`, `printing`, `removable_media`, `ssh_agent`, `gpg_agent`, `devops`, `container_api` | Boolean controls (`true \| false`). Audio and clipboard are fixed host/compositor capabilities, not public switches. `usb_hotplug` requires `usb = true` and admits only exact filtered device/interface/HID descriptors. |
| `dbus` | `portals`, `notifications`, `secrets`, `status_notifier`, `media_player`, `upower`, `login_inhibitor`, `portal_services.{file_chooser,documents,open_uri,screen_cast,screenshot,print,notification}` | Controls filtered `xdg-dbus-proxy` rules and associated portal mounts; never exposes a raw host bus. `media_player = true` requires a reviewed MPRIS identity (`vivaldi`, `spotify`, `chromium`, `microsoft-edge`, `mpv`). |
| `diagnostics` | `enabled`, `profile`, `record_{environment,gpu,lifecycle}`, `max_bytes`, `retention_count` | Shipped disabled (`profile = "none"`). `max_bytes`: `65536..8388608`, `retention_count`: `1..10`. Disabled launches emit no diagnostic files and reject inherited debug overrides. Redacted, account-private output only. |
| `transient` | `cpu_weight`, `io_weight`, `nice`, `memory_max_bytes`, `tasks_max`, `timeout_start_sec`, `timeout_stop_sec`, `arguments` | `cpu_weight`/`io_weight`: `1..10000 \| "default"` (`"not-applicable"` allowed for `io_weight` on services). `nice`: `0..19 \| "default"`. `memory_max_bytes`: `0` (inherit) or `64 MiB..1 TiB`. `tasks_max`: `0` or `1..65535`. `timeout_start_sec`: `1..120`, `timeout_stop_sec`: `1..20`. `arguments`: up to 16 literal vendor tokens (max 256 bytes each; sandbox/proxy/loader bypass flags rejected). |

## Editing and policy replacement

1. Edit individual files as root under `/etc/labwc/managed-apps/applications.d/` (mode `0644`, root-owned).
2. System desktop action projection (`labwc-system-desktop-overrides.path`) automatically reconciles managed `.desktop` entries and Crystal-Dock projections when overlay content changes.
3. Network profile/enabled/proxy changes take effect through the managed-network broker generation activation; existing leases remain bound to their admitted generation and policy revision until replaced or stopped.
4. Policy snapshots are bound by SHA-256 revision at launch admission and independently re-admitted at the sandbox supervisor and payload gate before payload release.
