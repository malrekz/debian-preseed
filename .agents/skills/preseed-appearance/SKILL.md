---
name: preseed-appearance
description: Change Debian Forky desktop appearance field schema, theme data, mapping descriptors, draft/preview/apply revisions, or renderer-owned presentation for Labwc, Waybar, Crystal-Dock, Fuzzel, and web-app manager styles.
---

## Scope & Applicability

Use for theme palettes, field schema/mappings, live preview/apply state, and presentation CSS/config rendering. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles.

## Primary Owners

- Theme data and schema: `d-i/debian/hosts/themes/{base.env,apps.env,office.env,theme-schema.tsv}`.
- Descriptor template: `d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl`.
- Native editor/model/dispatch: `d-i/debian/scripts/native/labwc-appearance/`.
- Renderers and staging: `d-i/debian/scripts/desktop/components/{appearance.sh,core-renderers.sh.tmpl,target-assets.sh}`.

Inspect live schema rows, descriptors, and `build-inputs.tsv` rather than assuming fixed field IDs or token positions.

## Core Invariants & Best Practices

- Keep presentation strictly separate from authority: theme fields must never grant launch, security, network, or filesystem permissions.
- Preserve stable field IDs, source-line/token mapping grammar, validation, draft/preview/apply revision tracking, atomic writes, and dark/light/palette boundaries. Keep `CALENDAR_POPUP_*` (`labwc-calendar-popup/style.css`), `TOMAT_OVERLAY_*` (`tomat/overlay.css`), and `WEBAPP_MANAGER_*` (`labwc-webapp-manager/style.css`) strictly separate as three independent categories (`Calendar Popup`, `Tomat Screen`, and `Web Apps Manager`) under the shared `Overlays` component (`id: "CALENDAR_POPUP"`), and preserve exact 1-based line numbers in Waybar CSS/module templates bound by `fields.json.tmpl`.
- Keep Fuzzel host geometry/sizing in `hosts/profiles/` rather than theme font/color data.
- Maintain GTK main-context ownership and bounded async job transport: discard stale read results, preserve distinct apply/mutation receipts, skip identical writes and unnecessary service restarts, and keep unchanged widgets/models intact.
- Event-driven and fail-closed: use real notifiers with zero healthy-idle polling, one-shot monotonic deadlines disarmed on completion, and deterministic cleanup.
- Source-only edits: never manufacture placeholder registries, generated products, or renderer tokens, and never run builds or tests.

## References & Related Skills

Read [field model contracts](references/owner.md) and use the [field checklist](assets/templates/change-checklist.md) for new mappings. Pair with `preseed-gtk4` for editor callbacks, `preseed-native` for event-first async lifecycle patterns, `preseed-tools` for domain discovery (`appearance`), and `git-work-task` for checkpoints.
