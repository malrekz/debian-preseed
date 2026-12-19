---
name: preseed-fuzzel
description: Change Debian Forky desktop Fuzzel launcher/dmenu configuration, host geometry vs theme styling, native picker transport, catalog caching, or menu navigation.
---

## Scope & Applicability

Use for Fuzzel INI templates, native picker frontend/supervisor, main menu catalog/UI, and picker lease/cancellation handling. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles.

## Primary Owners

- Templates: `d-i/debian/hooks/target/etc/skel-desktop/.config/fuzzel/`.
- Native owners: `d-i/debian/scripts/native/{fuzzel-frontend,labwc-fuzzel-supervisor,labwc-main-ui,labwc-main-catalog}.nim`.
- Staging & rendering: `d-i/debian/scripts/common/modules/target-publication.sh` and `d-i/debian/scripts/desktop/components/{core-renderers.sh.tmpl,target-assets.sh}`.

Inspect the live option/icon grammar in `fuzzel-frontend.nim` before modifying flags.

## Core Invariants & Best Practices

- Keep theme font/color (`hosts/themes/`) strictly separate from host geometry/sizing (`hosts/profiles/`).
- Validate literal options and icon rules; resolve target output from the live topology cache (never guess monitor from a window title).
- Maintain single picker/lease ownership with bounded input/output, fixed argv, redacted custom-input logging, and explicit protocol states for selected/back/cancel/failure/unknown outcomes. Never invoke `--check-config` at runtime or wrap in a shell.
- Event-driven child wait/reap (`signalfd` + pipe); reuse active picker/catalog/session without duplicate scans, second supervisors, or healthy-idle polling.
- Check live `target-publication.sh` for compiled outputs; required native build failure is fatal (never fall back to an interpreted template). Never execute builds or tests.

## References & Related Skills

Read [owner contracts](references/owner.md) and use the [picker checklist](assets/templates/change-checklist.md) for new picker operations. Pair with `preseed-native` for event-first child lifecycle patterns, `preseed-tools` for domain discovery (`fuzzel`), and `git-work-task` for checkpoints.
