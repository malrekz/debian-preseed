---
name: preseed-crystal-dock
description: Change Debian Forky desktop Crystal-Dock configuration, GIO launcher activation view, appearance fields, current-output readiness admission, or panel supervisor lifecycle.
---

## Scope & Applicability

Use for Crystal-Dock panel layout, appearance templates, launcher projection, systemd user service integration, and output-aware panel supervision. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles.

## Primary Owners

- Dock config & user service: `d-i/debian/hooks/target/etc/skel-desktop/.config/crystal-dock/labwc/` and `.config/systemd/user/crystal-dock.service`.
- Native panel & output supervision: `d-i/debian/scripts/native/labwc-panel-run.nim`, `d-i/debian/scripts/native/labwc-output-engine.nim`.
- Launcher projection: `d-i/debian/hooks/target/usr/local/libexec/desktop/labwc-wrap-desktop-files`.

## Core Invariants & Best Practices

- Preserve Wayland-only Qt environment, `PrivateUsers`, read-only current-output readiness predicate, `After`/`Requisite`/`PartOf` ordering, and topology-owned panel lifecycle. Never join a dock start before output `READY` or restart panels on unchanged output/presentation state.
- Reconcile GIO activation view and desktop launcher field-code handling while preserving user XDG data priority and managed application authority (`local.webapp.*` and managed apps). Verify live Forky Crystal-Dock field-code behavior before altering the activation view.
- Keep host profile geometry separate from theme appearance fields, and preserve exact installed paths.
- Event-driven supervision: wait on real readiness/signal/child descriptors with bounded broken-channel cleanup; zero idle child polling. Do not introduce a second launcher or compositor owner, and never execute builds or tests.

## References & Related Skills

Read [owner contracts](references/owner.md) and use the [change checklist](assets/templates/change-checklist.md) for launch/activation edits. Pair with `preseed-labwc` for output topology interfaces, `preseed-appearance` for theme fields, `preseed-native` for event-first child lifecycle patterns, `preseed-tools` for domain discovery (`crystal-dock`), and `git-work-task` for checkpoints.
