# Native application admission and supervision

## Ownership and skill
- Use `preseed-apps`, `preseed-native` for ABI/lifecycle, and `preseed-web-apps-runtime` / `preseed-web-apps` for `webapp_prepare.nim`, `webapp_supervisor.nim`, and reserved `local.webapp.*` admission. Policy data resides in `hooks/target/etc/labwc/managed-apps/` and `hooks/target/etc/labwc/web-apps/`. Begin with the actual preferences/launch/sandbox/supervisor/adapter entrypoint.

## Requirements
- Desktop application supervision targets Debian Forky desktop roles exclusively.
- Bind exact executable, peer, FD, resource, and lease identity through admission, IPC, process, and teardown; preserve filtered D-Bus, explicit actions and resources, `--unshare-all` + `--cap-drop ALL`, and fail-closed confinement. Firewall owns network grants.
- Desktop action `'Normal'` is projected directly to the application's native vendor `Exec=` in `.desktop` files (bypassing `labwc-app` and `app-veth`) and is never admitted into `LaunchMode`.
- Applications with `network.enabled = false` run under local-offline isolated supervision (`--local-offline` / `"local-isolated"`) with Bubblewrap `--unshare-all` without connecting to `app-veth`.
- Preserve desktop usability relaxations (AppArmor enforce/complain/unconfined acceptance, descriptive stderr rejection diagnostics, best-effort Document Portal / optional system D-Bus, graceful GPU fallback unless `gpu_fallback = "reject"`, stripping inherited D-Bus/proxy env, user-owned `$HOME` `0002` + `RESOLVE_BENEATH` symlinks + CWD fallback, active `WAYLAND_DISPLAY` acceptance). No root execution, untrusted `LD_PRELOAD`/`LD_AUDIT`, `..` traversal, or global XWayland.

## Change closure
- Reconcile manifest, policy, actual launchers/entrypoints, target assets, AppArmor, and affected fixture.
