# Native Application Admission and Supervision

## Scope and entrypoints
- `d-i/debian/scripts/native/application/` owns application preference evaluation (`preferences.nim`, `preferences_eval.c`), launch planning (`launch_plan.nim`), sandbox admission and command assembly (`sandbox_admission.nim`, `sandbox_command.nim`, `generic_prepare.nim`, `named_prepare.nim`, `webapp_prepare.nim`), persistent resource leases (`persistent_resources.nim`, `configured_scope.nim`, `document_portal.nim`, `private_display.nim`), and runtime supervision (`supervisor.nim`, `webapp_supervisor.nim`, `torrent_session.nim`).
- Administrator policy lives in `d-i/debian/hooks/target/etc/labwc/managed-apps/` and `d-i/debian/hooks/target/etc/labwc/web-apps/`; entrypoints live in `d-i/debian/scripts/native/entrypoints/`.

## Requirements
- Desktop application supervision targets **Debian Forky desktop roles exclusively**.
- Bind exact executable, peer, FD, resource, and lease identity through admission, IPC, process lifecycle, and teardown; preserve filtered D-Bus, explicit actions and resources, `--unshare-all` + `--cap-drop ALL`, and fail-closed confinement. `managed-network/firewall.lua.tmpl` owns network grants.
- Desktop action `'Normal'` projects directly to the application's native vendor `Exec=` in `.desktop` files (bypassing `labwc-app` and `app-veth`) and is never admitted into `LaunchMode`.
- Applications with `network.enabled = false` run under local-offline isolated supervision (`--local-offline` / `"local-isolated"`) with Bubblewrap `--unshare-all` without connecting to `app-veth`.
- Preserve desktop usability relaxations (AppArmor enforce/complain/unconfined acceptance, descriptive stderr rejection diagnostics, best-effort Document Portal / optional system D-Bus, graceful GPU fallback unless `gpu_fallback = "reject"`, stripping inherited D-Bus/proxy env, user-owned `$HOME` `0002` + `RESOLVE_BENEATH` symlinks + CWD fallback, active `WAYLAND_DISPLAY` acceptance). Never allow root execution, untrusted `LD_PRELOAD`/`LD_AUDIT`, `..` traversal, or global XWayland.

## Change closure
- Reconcile build manifests (`build-waybar-run.py`), policy files, entrypoints, target assets, AppArmor profiles, and affected tests (`d-i/debian/tests/test_desktop_sandbox.py`, `test_managed_app_*.py`, `test_webapp_contracts.py`, `tools/check_named_supervisor_contract.py`, `tools/check_filtered_bus_contract.py`) together.
