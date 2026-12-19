---
name: preseed-web-apps-manager
description: Change the Debian Forky desktop GTK4 Layer Shell Web Apps Manager overlay, non-GTK toggle/open/close controller, trusted consent prompt, user systemd unit, CSS theme template, or Waybar output handoff.
---

## Scope & Applicability

Use for `labwc-webapp-manager` UI/model/controller code, its transient user unit, themed stylesheet, and Waybar right-release connector handoff. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never stage, enable, or adapt for Trixie or server roles.

## Primary Owners

- Native UI, model & controller: `d-i/debian/scripts/native/web-apps/{manager_main.nim,manager_model.nim,manager_gtk.c,manager_control.nim,manager_control.c,control_ipc.nim}` and `build-inputs.tsv`.
- User unit & styling: `d-i/debian/hooks/target/etc/skel-desktop/.config/systemd/user/labwc-webapp-manager.service` and `d-i/debian/hooks/target/etc/skel-desktop/.config/labwc-webapp-manager/style.css.tmpl`.
- Waybar handoff & build checks: `d-i/debian/scripts/desktop/components/core-renderers.sh.tmpl`, `d-i/debian/scripts/native/labwc-waybar-exec.nim`, and `d-i/debian/scripts/native/build-waybar-run.py`.

Inspect live files for exact CLI flags, socket framing, theme placeholders, and ELF link-order checks rather than relying on static snapshots.

## Core Invariants & Best Practices

- Enforce dependency isolation: zero WebKit/WPE in `labwc-webapp-manager`; keep `--toggle`/`--open`/`--close` on fast non-GTK paths; preserve `libgtk4-layer-shell` link ordering ahead of `libwayland-client` as verified by `build-waybar-run.py`.
- Maintain one transient session-owned overlay with a clean state machine (`closed -> starting -> mapped -> closing -> closed`) and exact clicked-connector handoff across multi-output bars (no guessed primary output, no duplicate processes, no resident daemon remaining after dismissal).
- Mutate GTK strictly on the owning `GMainContext`. Run registry, Lua, icon, journal, and control-socket I/O on the bounded worker thread notifying the main loop via `eventfd`, guarded by generation tokens and `GCancellable` so stale reads never win while distinct mutation receipts are preserved.
- Use kernel/toolkit reactivity only (`GFileMonitor` rate-limited refresh, `GUnixFDSource`, `GSignal`, direct `org.freedesktop.systemd1` `StartUnit`/`JobRemoved` signals without `systemctl` forks) — zero periodic polling timers, zero per-row subprocesses, zero background website fetches. Decode icons lazily into a bounded revision-scoped LRU.
- Handle outside-click dismissal, Escape, output removal, modal-dialog suppression, dirty-form discard guards, and `--consent-fd` out-of-content prompts cleanly without permanent invisible blockers or leaked handlers/FDs/GObjects. Show honest provenance/locked/unavailable states for policy-capped or unsupported features. Never execute builds, compilers, or tests.

## References & Related Skills

Read [owner contracts](references/owner.md) for mode routing, styling boundaries, and test coverage pointers. Pair with `preseed-gtk4-layer-shell` for layer-shell ABI details, `preseed-waybar` for bar click routes, `preseed-web-apps` for registry/icon/CLI contracts, `preseed-web-apps-runtime` for consent/control IPC, `preseed-tools` for domain discovery (`web-apps-manager`), and `git-work-task` for checkpoints.
