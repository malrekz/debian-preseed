# Web Apps runtime, supervisor and confinement contracts

Verify exact symbols, API availability, ABI minimums, and AppArmor profile labels against the live source and target suite headers.

## Runtime payload and C bridge

- `d-i/debian/scripts/native/web-apps/{runtime_main.nim,runtime_policy.nim,engine_wpe.c}`: Nim owns admission/policy projection and IPC; `engine_wpe.c` owns only the public WPE WebKit / WPEPlatform Wayland ABI, single `GMainContext`/`GMainLoop` signal handlers, and filtered portal calls.
- Check `build-waybar-run.py` and `build-inputs.tsv` for active pkg-config probes, compile flags, and dependency-hygiene assertions (zero GTK in runtime, zero WPE/WebKit in CLI or manager).
- Keep navigation scope, popup sharing, permission/consent evaluation, downloads, uploads, notifications, TLS/HTTP auth, and `WebKitWebsiteDataManager` maintenance honest and fail-closed. Where a public API is missing or unverified in the target suite, return unsupported and reject non-default requests.

## Supervision, filtered bus and confinement

- `d-i/debian/scripts/native/application/{webapp_prepare.nim,webapp_supervisor.nim}` owns reentry validation, exclusive persistent/maintenance writer lock, mandatory filtered session bus (`d-i/debian/scripts/native/ipc/dbus_proxy.nim`), isolated mount projection, sealed payload/control descriptors, and reverse-order cleanup.
- `d-i/debian/scripts/native/entrypoints/payload_gate.nim` strips ambient engine overrides and handles narrow AppArmor transitions.
- `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl` defines supervisor, runtime, proxy, auxiliary, bwrap, CLI, and manager confinement domains. Keep transitions consistent across `app-veth.tmpl`, `desktop-wrappers.tmpl`, and `labwc-session`; preserve deliberate denials.

## Network and fixtures

- Coordinate MN2 workload admission/revocation through `d-i/debian/scripts/native/networking/` without ambient host fallback; offline instances stay isolated in a loopback-only namespace.
- Regression sources and local HTML fixtures live under `d-i/debian/tests/` (`test_webapp_contracts.py` and `d-i/debian/tests/fixtures/web-apps/`). Author cases without executing them.
