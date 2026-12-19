# GTK4 source contracts

## Actual bindings

- `d-i/debian/scripts/native/calendar/{gtk_client.nim,gtk_view.c,gtk_view.h}`: typed C structs/borrowed text and C `GTask` bounded socket I/O; no journal, network or wallet linked into UI.
- `d-i/debian/scripts/native/labwc-appearance/{gtk_editor.nim,editor_async.c,editor_async.h}`: bounded transport with owned copied job buffers and completion callback; worker never touches widgets.
- `d-i/debian/scripts/native/labwc-help/{gtk_api.nim,gtk_shell.c,lane.c,mailbox.nim}`: coalescible read slots and generation-aware results.

Maintain the header ABI and live `build-inputs.tsv` closures. Use header-declared callback types; capture only owned context and immutable request IDs, copy borrowed text before asynchronous work. Connect signals after state ownership is established, remove sources on owning main context, reject stale replies, release holds on every path. Keep a dispatched mutation's completion distinct from superseded render/read. Bound queues and skip no-op model updates; preserve focus and keyboard accessibility. No `GTask` worker with UI authority.

Locate matching fixtures under `d-i/debian/tests/` (`fixtures/calendar-native-*`, `*appearance*`, `*help_native*`). Follow the relevant subsystem skill for domain rules and `preseed-gtk4-layer-shell` for overlay ABI.
