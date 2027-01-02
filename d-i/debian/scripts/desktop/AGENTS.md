# Desktop Rendering and Integration

## Scope and entrypoints
- `d-i/debian/scripts/desktop/` owns Forky desktop rendering, asset staging, and session integration (`components/target-assets.sh`, `components/core-renderers.sh.tmpl`, `components/stage-assets.sh`, `components/services.sh`, `components/user-session.sh`, `appearance_setup/`, `labwc.sh`, `xwayland.sh`, `waybar*.py`, `calendar-*.py`).
- Native desktop binaries live under `d-i/debian/scripts/native/`; authored target assets live under `d-i/debian/hooks/target/`.

## Requirements
- **Desktop components target Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively**—Trixie is strictly server-only; never target or adapt desktop work for Trixie or leak desktop assets onto server roles.
- Trace every change through the renderer, `components/target-assets.sh` staging step, native owner, and installed consumer; preserve exact path, mode, role, and activation lifecycle.
- Never inspect batched `desktop_stage_role_asset` targets before `installer_asset_batch_flush`, and preserve exact 1-based line numbers in Waybar CSS and module templates bound by `usr/local/share/desktop/labwc-appearance/fields.json.tmpl`.
- Keep host profile geometry, themes, application policy, and credential/network grants distinct. Preserve Wayland-first behavior, SSD for ordinary windows, and the real popup/menu ABI and event ownership.

## Change closure
- Reconcile affected systemd units, fixed actions, appearance mappings, firstboot hooks, AppArmor profiles, and regression fixtures under `d-i/debian/tests/` and `tools/tests/` together.
