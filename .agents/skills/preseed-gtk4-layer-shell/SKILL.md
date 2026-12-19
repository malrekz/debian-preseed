---
name: preseed-gtk4-layer-shell
description: Implement Debian Forky desktop GTK4 layer-shell popups, overlays, OSDs, monitor/anchor/keyboard-mode setup, link-order hygiene, and dismissal/teardown lifecycle.
---

## Scope & Applicability

Use for GTK4 layer-shell surface ABI, monitor/anchor/input configuration, dismissal rules, and teardown across calendar popups, Tomat modal overlays, and shared layer-shell patterns. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles. For the Web Apps Manager overlay specifically, select `preseed-web-apps-manager`.

## Primary Owners

- Calendar popup: `d-i/debian/scripts/native/calendar/{popup_gtk.c,popup_control.c,popup_owner.nim,popup_main.nim}`.
- Tomat surface: `d-i/debian/scripts/native/{tomat_surface_gtk4.c,tomat_surface_gtk4.h,labwc-tomat-surface.nim}`.
- Build & link hygiene: `d-i/debian/scripts/native/build-waybar-run.py` and `d-i/debian/scripts/common/modules/target-publication.sh`.

Always use GTK4 layer-shell headers/ABI (never Waybar's GTK3 `libgtk-layer-shell`) and ensure `libgtk4-layer-shell` links ahead of `libwayland-client` where required.

## Core Invariants & Best Practices

- Establish role, namespace, selected monitor, layer, anchors, exclusive-zone, and keyboard mode before mapping. Transient popups reserve no workspace, remain frameless/transparent outside, and honor actual monitor geometry.
- Respect role-specific dismissal policy: transient popups/overlays dismiss cleanly on outside mouse/touch, Escape, output removal, and teardown without permanent invisible blockers, event replay, or global pointer hooks; intentionally modal lock/countdown surfaces (Tomat) keep their separate policy.
- Mutate GTK strictly on the owning `GMainContext`; bound transient owners/buffers; cancel/retire cleanly on close, compositor loss, and failure; remove exact GLib sources and surface refs; zero healthy-idle polling; zero Nim exceptions across C callbacks. Never execute builds or tests.

## References & Related Skills

Read [owner contracts](references/owner.md) and use the [role checklist](assets/templates/change-checklist.md) for new or changed roles. Pair with `preseed-web-apps-manager` for the Web Apps overlay, `preseed-native` for event-first async ownership, `preseed-tools` for domain discovery (`gtk4-layer-shell`), and `git-work-task` for checkpoints.
