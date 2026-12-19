# Native application admission and supervision

## Ownership and skill
- Use `preseed-apps`, `preseed-native` for ABI/lifecycle, and `preseed-web-apps-runtime` / `preseed-web-apps` for `webapp_prepare.nim`, `webapp_supervisor.nim`, and reserved `local.webapp.*` admission. Policy data resides in `hooks/target/etc/labwc/managed-apps/` and `hooks/target/etc/labwc/web-apps/`. Begin with the actual preferences/launch/sandbox/supervisor/adapter entrypoint.

## Requirements
- Desktop application supervision targets Debian Forky desktop roles exclusively.
- Bind exact executable, peer, FD, resource, and lease identity through admission, IPC, process, and teardown; preserve filtered D-Bus, explicit actions and resources, and fail-closed confinement. Firewall owns network grants.
- No ambient environment/display/network fallback, app-name bypass, or retired Python/Perl owner. Private-display opt-in remains off by default; no global XWayland.

## Change closure
- Reconcile manifest, policy, actual launchers/entrypoints, target assets, AppArmor, and affected fixture.
