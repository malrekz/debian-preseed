# Desktop rendering and integration

## Ownership and skill
- Select `preseed-labwc`, `preseed-waybar`, `preseed-crystal-dock`, `preseed-fuzzel`, `preseed-gtk4`, `preseed-gtk4-layer-shell`, `preseed-calendar`, `preseed-appearance`, `preseed-hardware`, `preseed-web-apps`, `preseed-web-apps-runtime`, or `preseed-web-apps-manager` by the actual owner. Use `preseed-desktop` only for cross-component integration.

## Requirements
- **Desktop components target Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — Trixie is strictly server-only; never target or adapt desktop work for Trixie or leak desktop assets onto server roles.
- Trace the renderer, `target-assets.sh` stage, native owner, and installed consumer; preserve exact path, mode, role, and activation lifecycle. Never inspect batched `desktop_stage_role_asset` targets before `installer_asset_batch_flush`, and preserve exact 1-based line numbers in Waybar CSS/module templates bound by `labwc-appearance/fields.json.tmpl`.
- Keep host profile geometry, themes, app policy, and credential/network grants distinct. Preserve Wayland, SSD for ordinary windows, and the real popup/menu ABI and event ownership.

## Change closure
- Reconcile affected component unit, fixed action, appearance mapping, firstboot/AppArmor, and fixtures; use the focused skill's detailed contract.
