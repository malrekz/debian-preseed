# Native Forky WPE Web Apps Implementation

## Scope and entrypoints
- **Registry, CLI, policy & icons (`labwc-webapp`):** `cli_main.nim`, `registry.nim`, `registry_fs.c`, `preferences.nim`, `identity.nim`, `identity_glib.c`, `icon_store.nim`, `icon_store.c`, `literal.nim`, `predefined.nim`, `build-inputs.tsv`, and `d-i/debian/hooks/target/etc/labwc/web-apps/{defaults,policy}.lua`.
- **WPE WebKit runtime & supervision (`labwc-webapp-runtime`):** `runtime_main.nim`, `runtime_policy.nim`, `engine_wpe.c`, `control_ipc.nim`, `d-i/debian/scripts/native/application/webapp_{prepare,supervisor}.nim`, and `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl`.
- **GTK4 Layer Shell manager overlay (`labwc-webapp-manager`):** `manager_main.nim`, `manager_model.nim`, `manager_gtk.c`, `manager_control.nim`, `manager_control.c`, plus user systemd unit, CSS template, and Waybar handoff.

## Requirements
- **Debian Forky desktop roles exclusively** (`desktop/{base,medium,full}`); never enable or stage on Trixie or server roles.
- Enforce strict library isolation: zero GTK in `labwc-webapp-runtime`; zero WebKit/WPE in `labwc-webapp` and `labwc-webapp-manager`; link `gtk4-layer-shell` ahead of `wayland-client` in `labwc-webapp-manager`.
- Stay signal-driven and fail-closed: single `GMainContext`/`GMainLoop`, real kernel/toolkit events, zero healthy-idle polling, one-shot monotonic deadlines disarmed on completion, exact reverse-order teardown, explicit secret zeroization (`http_auth`), and honest `unsupported` reporting when target WPE headers lack an enforceable public API.

## Change closure
- Keep `build-inputs.tsv`, `d-i/debian/scripts/native/build-waybar-run.py`, `d-i/debian/scripts/common/modules/target-publication.sh`, `d-i/debian/scripts/desktop/components/target-assets.sh`, `d-i/debian/scripts/desktop/components/core-renderers.sh.tmpl`, `etc/apparmor.d/desktop/web-apps.tmpl`, `contract_fixture.nim`, and `d-i/debian/tests/test_webapp_*.py` synchronized without executing builds or tests.
