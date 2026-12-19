---
name: preseed-waybar
description: Change Debian Forky desktop Waybar modules, native GTK3 menus, fixed action dispatch, bar geometry, netlink/GIO status events, right-release overlay routes, or styles.
---

## Scope & Applicability

Use for Waybar config/module templates, GTK3 menu XML/dispatch, geometry tables, native battery/event readers, and Forky right-release integrations (calendar popup and Web Apps Manager toggle). **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles.

## Primary Owners

- Config, modules, menus, styles: `d-i/debian/hooks/target/etc/skel-desktop/.config/waybar/{config.tmpl,modules/,gtk/,style/,style-common.css.tmpl}`.
- Native helpers & contracts: `d-i/debian/scripts/native/{labwc-waybar-run,labwc-waybar-exec,labwc-waybar-state-read,labwc-waybar-battery,labwc-waybar-events,labwc-waybar-menu}.nim`, `waybar-status-contract.json`, `build-waybar-run.py`.
- Renderers & geometry: `d-i/debian/scripts/desktop/{waybar-menus.py,waybar-geometry.tsv,waybar_geometry.py,components/core-renderers.sh.tmpl}`.

## Core Invariants & Best Practices

- Keep packaged module types, native GTK3 menu behavior, and fixed secondary actions consistent across module JSON, GtkBuilder leaf IDs, fixed argv allowlists (`labwc-waybar-exec.nim`), renderers, AppArmor, and appearance fields. Never fabricate an active CSS class.
- Inspect live module `.tmpl` files and `core-renderers.sh.tmpl` for active click/right-release routes (including Forky-gated Web Apps Manager toggles with exact clicked-output connector propagation across multi-connector bars).
- Keep Apps drawer marker/signal protocol distinct from native menus, and keep SCX scheduler selection owned by its Waybar menu unless live policy changes.
- Event-driven status: netlink + `signalfd` battery reader with deduplicated output/backpressure; GIO event reader with single-flight cancellable reads, generation filtering, and its configured loss-reconciliation interval. Zero per-status polling processes.
- `labwc-waybar-menu.nim` uses GTK3 `libgtk-layer-shell` — do not convert it to GTK4 by analogy. Never execute builds, renderers, or tests.
- Waybar 0.16.0 hover & cursor contract: `custom/*` modules wrap `#custom-*` `GtkLabel`s in an unnamed `GtkBox` (`box`) that receives `PRELIGHT`, and `GtkEventBox`'s GTK3 CSS node is `widget`. Always pair `box:hover > #custom-*` and `widget:hover > #custom-*` alongside `eventbox:hover >` and `:hover` on the exact existing single line (preserving 1-based line numbers in `labwc-appearance/fields.json.tmpl`), and explicitly set `"cursor": true` on `modules/battery.tmpl` and interactive modules.

## References & Related Skills

Read [menu/status contracts](references/owner.md) and use the [menu checklist](assets/templates/change-checklist.md) for new menu actions. Pair with `preseed-web-apps-manager` for Forky Web Apps toggle routes, `preseed-calendar` for clock popup routes, `preseed-native` for event-first lifecycle patterns, `preseed-tools` for domain discovery (`waybar`), and `git-work-task` for checkpoints.
