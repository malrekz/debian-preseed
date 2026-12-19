# Administrator managed application policy

## Ownership and skill
- Use `preseed-apps` (and `preseed-web-apps` / `preseed-web-apps-runtime` for `applications.d/webapp.lua` and reserved `local.webapp.*` separation). `defaults.lua`, `applications.lua`, and `applications.d/` overlays own administrator policy consumed by native application owners on Debian Forky desktop roles.

## Requirements
- Separate user preferences, administrator grants, and launch identity. Preserve explicit app identity/actions/resources and network profile selection; `firewall.lua` owns network grants. No app-name bypass or duplicate network policy.
- Private-display opt-in remains off by default, with no enabled shipped overlays; no global XWayland or ambient display/network/loader fallback.
- Keep policy declarative; do not evaluate it.

## Change closure
- Reconcile actual launch plan, native admission/supervisor, desktop Exec/actions, staging, and confinement as affected.
