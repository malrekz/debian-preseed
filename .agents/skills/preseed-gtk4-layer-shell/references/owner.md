# GTK4 Layer Shell source contracts

## Actual owners and modes

- Calendar: `d-i/debian/scripts/native/calendar/popup_gtk.c` owns GTK objects and copies model values; Nim popup projection/owner/control own state and lifetime. Centered below clock, theme-aware fallback, no window movement/reserved work area. Dismissal surfaces use compositor event routing, mouse/touch including other outputs, Escape and explicit close; remove on output changes/owner exit. No global pointer polling or replay. Preserve `d-i/debian/hooks/target/etc/skel-desktop/.config/{labwc-calendar-popup/style.css.tmpl,systemd/user/labwc-calendar-popup.service}` and calendar native manifests.
- Tomat: `d-i/debian/scripts/native/tomat_surface_gtk4.c` owns its confined main context, explicit modal lock surfaces, presentation countdown, per-monitor overlay and exclusive keyboard mode on intended monitor. It must not be changed into dismiss-on-outside calendar behavior. Its precise input region/unmap/cleanup and admission remain authoritative.
- Web Apps Manager overlay: owned by `preseed-web-apps-manager` (`d-i/debian/scripts/native/web-apps/manager_gtk.c`); link `gtk4-layer-shell` ahead of `wayland-client`.
- GTK3 `libgtk-layer-shell` in `labwc-waybar-menu.nim` is not GTK4.

Trace `d-i/debian/scripts/common/modules/target-publication.sh` and relevant AppArmor profiles (`calendars`, `tomat`, `web-apps.tmpl`). Locate matching fixtures under `d-i/debian/tests/` (`fixtures/calendar-native-popup-model.nim`, `*calendar*`, `*tomat*`, `*webapp*`).
