# Native Forky WPE Web Apps implementation

## Ownership and skill
- Select by component boundary:
  - `preseed-web-apps`: registry, CLI (`cli_main.nim`), Lua policy split, `identity*`, `preferences.nim`, `icon_store*`, desktop projection, role gating, and staging.
  - `preseed-web-apps-runtime`: WPE WebKit runtime (`runtime_main.nim`, `runtime_policy.nim`, `engine_wpe.c`), `webapp_prepare.nim`/`webapp_supervisor.nim`, `control_ipc.nim`, filtered portals, MN2 leases, and `web-apps.tmpl` AppArmor.
  - `preseed-web-apps-manager`: GTK4 Layer Shell overlay (`manager_main.nim`, `manager_model.nim`, `manager_gtk.c`, `manager_control*`), user unit, CSS template, and Waybar handoff.

## Requirements
- **Debian Forky desktop roles only** (`desktop/{base,medium,full}`); never enable or stage on Trixie or server roles.
- Enforce strict dependency isolation: zero GTK in `labwc-webapp-runtime`; zero WebKit/WPE in `labwc-webapp` and `labwc-webapp-manager`; link `gtk4-layer-shell` ahead of `wayland-client` in `labwc-webapp-manager`.
- Signal-driven and fail-closed: single `GMainContext`/`GMainLoop`, real kernel/toolkit events, zero healthy-idle polling, one-shot monotonic deadlines disarmed on completion, exact reverse-order teardown, and honest `unsupported` reporting when target WPE headers lack an enforceable public API.

## Change closure
- Keep `build-inputs.tsv`, `build-waybar-run.py`, `target-publication.sh`, `target-assets.sh`, `core-renderers.sh.tmpl`, AppArmor, and `d-i/debian/tests/test_webapp_*.py` synchronized without executing builds or tests.
