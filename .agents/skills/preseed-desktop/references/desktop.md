# Cross-desktop ownership

Use one primary leaf skill; read this reference when an interface crosses components.

| Change | Focused skill |
|---|---|
| Session/compositor/output/DPMS | `preseed-labwc` |
| Waybar native module/menu/status and geometry | `preseed-waybar` |
| Dock launchers/panels | `preseed-crystal-dock` |
| Launcher/picker | `preseed-fuzzel` |
| Ordinary GTK4 presentation | `preseed-gtk4` |
| Monitor-aware overlays/OSD | `preseed-gtk4-layer-shell` |
| Events/tasks/reminders/DAV | `preseed-calendar` |
| Theme field and model | `preseed-appearance` |
| Intel/NVIDIA policy and leases | `preseed-hardware` |
| Web-app registry, CLI, Lua policy split, icons and staging | `preseed-web-apps` |
| WPE WebKit runtime, webapp supervisor, MN2 and confinement | `preseed-web-apps-runtime` |
| Web Apps Manager GTK4 layer-shell overlay, toggle and consent | `preseed-web-apps-manager` |

## Stable paths and boundaries

Start with `d-i/debian/scripts/desktop/components/{user-session.sh,core-renderers.sh.tmpl,desktop-config.sh,target-assets.sh}`; follow actual role staging, native publication, firstboot, unit and AppArmor. User-facing desktop entry/GIO/service `ExecStart` interfaces in `/usr/local/bin` stay there when callers/policy require them; private workers belong in `/usr/local/libexec`. Relocation requires updating all callers, allowlists, paths, renderers, verification and deferred payload refresh, not aesthetic refactoring. Keep client-specific compositor allocator workarounds confined to their private client rather than applying them globally.

Ordinary GTK4 windows use SSD; GTK4 overlays use layer shell; Waybar native menus and `labwc-waybar-menu` use GTK3. No blanket conversion or fabricated active class. Coordinate topology-owned dock/panel lifecycle and startup readiness; menu-only scheduler ownership remains Waybar. Preserve presentation-only theme authority, profile geometry and application identity; use `preseed-apps` (or `preseed-web-apps*` for reserved `local.webapp.*` apps) for admission rather than desktop presentation.
