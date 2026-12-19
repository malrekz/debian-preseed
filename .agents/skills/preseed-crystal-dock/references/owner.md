# Crystal-Dock source contracts

## Ownership and service integration

Configuration and unit: `d-i/debian/hooks/target/etc/skel-desktop/.config/crystal-dock/labwc/{panel_1.conf,appearance.conf.tmpl}`, `systemd/user/crystal-dock.service`, and its resource-class drop-in. Inspect the live unit file for exact ordering (`After`, `Requisite`, `PartOf`), `PrivateUsers`, Wayland-only Qt environment, and read-only current-output readiness predicate. Do not add a full-privilege `ExecCondition` or inherited X11/loader injection.

Check the live target Crystal Dock package behavior regarding `Exec` field-code truncation before removing or changing the activation view (`XDG_DATA_DIRS` placing the managed activation view before system entries, user data home first). `d-i/debian/hooks/target/usr/local/libexec/desktop/labwc-wrap-desktop-files` implements dock projection reconciliation using `gio launch` on the canonical entry and receipt-owned projection. Follow `labwc-system-desktop-overrides.path` for source notifications; do not duplicate application identity or invoke arbitrary `Exec`.

Native `labwc-panel-run.nim` owns exact child and signal/pipe readiness with bounded broken-channel cleanup; `labwc-output-engine.nim` avoids joining dock start before output READY. Keep profile geometry and theme fields separate. Trace `d-i/debian/scripts/desktop/components/{core-renderers.sh.tmpl,target-assets.sh,desktop-config.sh}` and `d-i/debian/scripts/common/modules/target-publication.sh`. Locate matching regression tests under `d-i/debian/tests/` (`output_native_fixture.py`, `*multimonitor*`, `*output_transport*`, `*appearance_assets*`, `*session_reliability*`).
