# Administrator Managed Application Policy

## Scope and entrypoints
- `d-i/debian/hooks/target/etc/labwc/managed-apps/` (`defaults.lua`, `applications.lua`, and `applications.d/*.lua`, including `applications.d/webapp.lua` and `applications.d/app.lua.template`) owns administrator application policy on Debian Forky desktop roles.
- Runtime consumers live in `d-i/debian/scripts/native/application/` (and `d-i/debian/scripts/native/web-apps/` for reserved `local.webapp.*` separation); network authorization lives in `d-i/debian/hooks/target/etc/labwc/managed-network/firewall.lua.tmpl`.

## Requirements
- Separate user preferences, administrator grants, and launch identity. Preserve explicit application identity, actions, resource limits, and network profile selection; `managed-network/firewall.lua.tmpl` owns network grants—never add app-name bypasses or duplicate network policy here.
- Private-display opt-in remains disabled by default, with no enabled shipped overlays; never allow global XWayland or ambient display/network/loader fallback.
- Keep all policy files strictly declarative Lua literals; never execute or evaluate them as an agent.

## Change closure
- Reconcile actual launch plans, native admission/supervisors, desktop `Exec=`/actions, staging (`target-assets.sh`), AppArmor profiles, and affected tests together.
