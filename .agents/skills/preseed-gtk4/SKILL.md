---
name: preseed-gtk4
description: Implement Debian Forky desktop ordinary GTK4 custom windows, dialog controls, C/Nim signal bindings, models, and non-blocking asynchronous presentation.
---

## Scope & Applicability

Use for ordinary top-level GTK4 windows, dialogs, and non-blocking C/Nim UI bindings (calendar client, appearance editor, help viewer). **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles. For layer-shell popups/overlays, select `preseed-gtk4-layer-shell` or `preseed-web-apps-manager`.

## Primary Owners

- Calendar client: `d-i/debian/scripts/native/calendar/{gtk_client.nim,gtk_view.c,gtk_view.h}`.
- Appearance editor: `d-i/debian/scripts/native/labwc-appearance/{gtk_editor.nim,editor_async.c,editor_async.h}`.
- Help viewer: `d-i/debian/scripts/native/labwc-help/{gtk_api.nim,gtk_shell.c,lane.c,mailbox.nim}`.

Inspect live C headers and each component's `build-inputs.tsv` before altering callback signatures or struct layouts.

## Core Invariants & Best Practices

- Configure Labwc server-side decoration before toolkit init; use accessible content rows rather than client-side frames, headerbars, or new `libadwaita` dependencies.
- Mutate UI strictly on the owning `GMainContext`. Never perform synchronous socket, network, credential, or subprocess work inside GTK callbacks.
- Use bounded async transport with generation tokens and cancellation: copy borrowed strings before background work, coalesce replaceable reads, never coalesce distinct writes/mutation receipts, and reject stale replies.
- Preserve unchanged widget/model instances; release GLib sources, `GObject`/`GError`, holds, and signal handlers exactly once on close, failure, and cancellation. Never propagate Nim exceptions across C callbacks, and never execute builds or tests.

## References & Related Skills

Read [GTK4 owner contracts](references/owner.md) and use the [signal/async checklist](assets/templates/change-checklist.md) for new bindings or jobs. Pair with `preseed-native` for event-first async lifecycle patterns, `preseed-tools` for domain discovery (`gtk4`), and `git-work-task` for checkpoints.
