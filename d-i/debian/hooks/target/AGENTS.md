# Authored Target Assets

## Scope and entrypoints
- `d-i/debian/hooks/target/` owns authored files staged onto target systems across `common`, `desktop`, and `server` roles.
- Publication and staging owners: `d-i/debian/scripts/common/modules/target-publication.sh`, `d-i/debian/scripts/desktop/components/target-assets.sh`, and `d-i/debian/scripts/common/render.pl`.
- Desktop appearance line mappings live in `d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl`; Waybar templates live under `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/`.

## Requirements
- Trace every asset to its actual installed consumer and owning publication/staging step. Preserve role family (`common`/`desktop`/`server`), exact path, mode, owner, and activation ordering.
- Use `d-i/debian/hosts/installer/runtime.env` authority and the canonical renderer; never duplicate path roots, embed unresolved installer-only state, or add per-caller token substitution.
- Development `AGENTS.md`, `AGENTS.override.md`, private inputs, and inert templates remain excluded from staged target assets.
- **Waybar 0.16+ CSS and cursor contract:** never rely solely on `#custom-*:hover` or `eventbox:hover >`; always pair `box:hover > #custom-*` and `widget:hover > #custom-*` on the exact existing single line (preserving 1-based line numbers bound by `usr/local/share/desktop/labwc-appearance/fields.json.tmpl`), and set `"cursor": true` on hoverable modules lacking click/menu handlers (including `etc/skel-desktop/.config/waybar/modules/battery.tmpl`).

## Change closure
- Reconcile the actual executable, consumer, systemd units, AppArmor profiles, resource ownership, and regression fixtures together; never introduce ambient fallbacks.
