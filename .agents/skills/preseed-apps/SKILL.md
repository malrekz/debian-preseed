---
name: preseed-apps
description: Change Debian Forky desktop managed application policy, launch plans, user preferences, Bubblewrap sandbox admission, private-display opt-in, launcher reconciliation, and workload adapters.
---

## Scope & Applicability

Use for administrator-managed desktop application policy, launch planning, sandbox admission, private-display compatibility, and launcher normalization. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles. For reserved `local.webapp.*` WPE web apps, select `preseed-web-apps`, `preseed-web-apps-runtime`, or `preseed-web-apps-manager`.

## Primary Owners

- Policy data: `d-i/debian/hooks/target/etc/labwc/managed-apps/{defaults.lua,applications.lua,applications.d/}`.
- Native admission/supervision: `d-i/debian/scripts/native/application/` and `d-i/debian/scripts/native/{entrypoints,session,adapters}/`.
- Staging & launchers: `d-i/debian/scripts/common/modules/target-publication.sh`, `d-i/debian/scripts/desktop/components/target-assets.sh`, and launcher assets under `d-i/debian/hooks/target/`.

Follow the live entrypoint and [owner map](references/owners.md) before editing.

## Core Invariants & Best Practices

- Separate administrator grants, user preferences, and exact launch identity. Reconcile system/account launchers to one managed `Exec` and explicit actions; discard vendor action sections. Keep network grants firewall-owned (`managed-network/firewall.lua`); only profile selection belongs here.
- Fail closed on executable, resource, peer, and FD admission; preserve filtered D-Bus, enforcing AppArmor confinement, and vendor trust/architecture. Never allow ambient display/network/loader fallback, app-name authorization, or retired Python/Perl launch owners.
- Keep generic private-display opt-in (`xwayland_compatibility`) off by default with no enabled shipped overlays and no global XWayland; consult [private-display contract](references/private-display.md) only when modifying that feature.
- Preserve exact USB/hidraw hotplug bindings and active-seat ACL where hardware devices are admitted.
- Event-driven lifecycle: real kernel/toolkit readiness notifiers, bounded one-shot monotonic deadlines, explicit cancellation, zero healthy-idle polling, and deterministic reverse-order cleanup.
- Inspect live callers before assuming a retained compatibility module is still active or safe to remove. Never execute builds, compilers, or tests.

## References & Related Skills

Read [owner map](references/owners.md) and [private-display contract](references/private-display.md) as needed. Pair with `preseed-web-apps` / `preseed-web-apps-runtime` for reserved `local.webapp.*` apps, `preseed-native` for ABI/event-first contracts, `preseed-network` for MN2 profiles, `preseed-security` for confinement, `preseed-tools` for domain discovery (`apps`), and `git-work-task` for checkpoints.
