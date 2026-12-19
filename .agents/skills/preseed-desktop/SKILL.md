---
name: preseed-desktop
description: Coordinate cross-component Debian Forky desktop session orchestration, shared renderers, target-asset staging, user-config reconciliation, and presentation integration.
---

## Scope & Applicability

Use ONLY when a change spans multiple desktop subsystems or shared desktop staging/rendering scripts. For single-subsystem changes, pick the leaf skill directly (`preseed-labwc`, `preseed-waybar`, `preseed-crystal-dock`, `preseed-fuzzel`, `preseed-gtk4`, `preseed-gtk4-layer-shell`, `preseed-calendar`, `preseed-appearance`, `preseed-hardware`, `preseed-web-apps`, `preseed-web-apps-runtime`, `preseed-web-apps-manager`).

**Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target, expand, or backport desktop features to Trixie desktop roles.

## Primary Owners

- Shared desktop components: `d-i/debian/scripts/desktop/components/{user-session.sh,core-renderers.sh.tmpl,desktop-config.sh,target-assets.sh,user-config.sh}`.
- Target user skeleton: `d-i/debian/hooks/target/etc/skel-desktop/`.
- Native publication closure: `d-i/debian/scripts/common/modules/target-publication.sh`.

## Core Invariants & Best Practices

- Preserve canonical renderer ownership, installed binary boundaries (`/usr/local/bin` for user/GIO/service interfaces, `/usr/local/libexec` for private workers), Wayland-only new design, and server-side decorations for ordinary windows.
- Keep host profile geometry, theme presentation, application admission, credentials, and network grants strictly separated; UI never owns credentials, network, or filesystem policy.
- Preserve real session readiness, output/panel lifecycle, exact launcher/app admission, and no-op suppression (no unnecessary process/restart/rewrite churn).
- Event-driven and fail-closed baseline: real kernel/toolkit notifiers, one-shot monotonic deadlines disarmed on completion, explicit cancellation, zero healthy-idle polling, and deterministic cleanup. Never execute builds, renderers, or tests.

## References & Related Skills

Read [desktop integration](references/desktop.md) for the leaf-owner routing table and path boundaries. Pair with `preseed-native`, `preseed-apps`, `preseed-security`, or `preseed-installer` at affected interfaces, `preseed-tools` for domain discovery (`desktop`), and `git-work-task` for checkpoints.
