---
name: preseed-labwc
description: Change Debian Forky desktop Labwc compositor/session rules, output topology transactions, multi-monitor hotplug, workspaces, or DPMS restoration.
---

## Scope & Applicability

Use for Labwc compositor config (`rc.xml`, `menu.xml`, session units), output topology/hotplug engine, workspace/DPMS state, and session supervision. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles.

## Primary Owners

- Compositor config & units: `d-i/debian/hooks/target/etc/skel-desktop/.config/labwc/` and `.config/systemd/user/{labwc-compositor.service,labwc-session.target,labwc-output-watch.service}`.
- Native session & output engine: `d-i/debian/scripts/native/{labwc-output-engine,labwc-output-monitor,labwc-session-supervisor,output-state,output-topology,output-transaction,output-wayland,output-workspace}.nim`.
- Profiles & publication: `d-i/debian/hosts/profiles/`, `d-i/debian/scripts/common/modules/target-publication.sh`, and `d-i/debian/scripts/desktop/components/`.

## Core Invariants & Best Practices

- Keep one topology transaction owner: compare full output inventory and state (not just serials), check generations, coalesce bursts cleanly, open a fresh transaction connection after any uncertain submission, restore DPMS/workspaces accurately, and preserve explicit output identity.
- Subscribe to DRM and Wayland events before taking a snapshot; wait on real events and readiness with zero periodic healthy-idle discovery. Keep bounded initial retries and cancellation; duplicate or unchanged observations must never restart panels.
- Preserve Wayland-only new design, server-side decorations, target path/role separation, and client-before-compositor logout ordering. Never spawn a parallel watcher or introduce global XWayland.
- Required native compilation fails closed rather than falling back to an interpreted script. Never execute builds, compositor checks, or tests.

## References & Related Skills

Read [owner contracts](references/owner.md) and use the [change checklist](assets/templates/change-checklist.md) for new rules or transitions. Pair with `preseed-native` for event-first session/topology lifecycle patterns, `preseed-crystal-dock` / `preseed-waybar` for panel interfaces, `preseed-tools` for domain discovery (`labwc`), and `git-work-task` for checkpoints.
