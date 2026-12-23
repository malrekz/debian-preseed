# Authored target assets

## Ownership and skill
- Use the asset's subsystem skill; preseed-installer for staging/rendering/path changes.

## Requirements
- Trace actual installed consumer and owning target-publication, desktop target-assets or other stage. Preserve family, exact path, mode, owner and activation ordering.
- Use runtime.env authority and canonical renderer; no duplicate roots, unresolved installer state or per-caller token substitution.
- Development AGENTS, skills and inert templates remain excluded from target assets.
- Waybar 0.16+ CSS & cursor contract: never rely solely on `#custom-*:hover` or `eventbox:hover >`; always pair `box:hover > #custom-*` and `widget:hover > #custom-*` on the exact existing single line (preserving 1-based line numbers bound by `labwc-appearance/fields.json.tmpl`), and set `"cursor": true` on hoverable modules lacking click/menu handlers (including `modules/battery.tmpl`).

## Change closure
- Reconcile actual executable, consumer, units, AppArmor, resource ownership and regression fixture. No ambient fallback.
