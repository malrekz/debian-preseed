# Web Apps Manager overlay and toggle contracts

Inspect live C/Nim sources, user unit hardening, and `build-waybar-run.py` link checks before modifying modes, IPC frames, or CSS rules.

## Modes and lifecycle

- `manager_main.nim` dispatches pure self-test, fast non-GTK controller verbs (`--toggle`, `--open`, `--close`), transient overlay (`--service`), and trusted consent prompt (`--consent-fd`) — verify exact live flags in `manager_main.nim` before changing callers.
- `manager_control.{nim,c}` coordinates the single-owner session socket and direct `org.freedesktop.systemd1` activation via `StartUnit` and `JobRemoved` signals without `systemctl` forks or polling.
- `manager_model.nim` executes blocking/IO work on one bounded worker thread; `manager_gtk.c` owns GTK4/layer-shell widgets strictly on the main context. Keep no-op updates, dirty-form guards, bounded LRU icon decoding, and exact teardown on close/failure/compositor loss.

## Unit, styling and Waybar route

- `d-i/debian/hooks/target/etc/skel-desktop/.config/systemd/user/labwc-webapp-manager.service` keeps strict user-unit hardening (`Type=notify`, `AF_UNIX`, private temp, read-write scoping, secret-dir exclusion) and exits cleanly on dismissal.
- `d-i/debian/hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl` follows the theme placeholder renderer; keep unresolved-placeholder checks intact in `target-assets.sh`.
- Check `d-i/debian/scripts/desktop/components/core-renderers.sh.tmpl` and `d-i/debian/scripts/native/labwc-waybar-exec.nim` for exact bar event bindings, connector propagation, and allowlist matching.

## Fixtures

Review and update matching cases in `d-i/debian/tests/` (`test_webapp_contracts.py` and adjacent manager/Waybar fixtures); leave test execution to the operator.
