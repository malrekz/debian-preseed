---
name: preseed-web-apps-runtime
description: Change Debian Forky desktop WPE WebKit runtime, WPEPlatform Wayland bridge, webapp supervisor, Bubblewrap isolation, enforcing AppArmor profiles, MN2 network leases, or mandatory filtered D-Bus portals.
---

## Scope & Applicability

Use for `labwc-webapp-runtime`, `webapp_prepare.nim`/`webapp_supervisor.nim`, `payload_gate.nim` WPE transitions, filtered `webapp-session-bus` portals, MN2 web-app instance leases, and `web-apps.tmpl` AppArmor domains. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never stage, enable, or adapt for Trixie or server roles.

## Primary Owners

- Runtime payload & C bridge: `d-i/debian/scripts/native/web-apps/{runtime_main.nim,runtime_policy.nim,engine_wpe.c}` and `build-inputs.tsv`.
- Reentry & supervision: `d-i/debian/scripts/native/application/{webapp_prepare.nim,webapp_supervisor.nim}` (plus `supervisor.nim`, `capabilities.nim`, `policy_compiler.py`, `entrypoints/payload_gate.nim` where interfaces cross).
- IPC, filtered bus & network: `d-i/debian/scripts/native/web-apps/control_ipc.nim`, `d-i/debian/scripts/native/ipc/dbus_proxy.nim`, and `d-i/debian/scripts/native/networking/`.
- Confinement: `d-i/debian/hooks/target/etc/apparmor.d/desktop/web-apps.tmpl` and adjacent `app-veth.tmpl`, `desktop-wrappers.tmpl`, `labwc-session`.

Treat the installed Forky WPE WebKit and WPEPlatform headers as final ABI authority; inspect live headers, `build-inputs.tsv`, and `runtime_policy.nim` instead of assuming versions or property names.

## Core Invariants & Best Practices

- Keep runtime dependencies minimal: zero GTK in `labwc-webapp-runtime`, zero legacy WPE backends (`wpebackend-fdo`/`libwpe-1.0`), no WebKitGTK/Chromium/Firefox/Cog fallbacks, and explicit Wayland display creation rather than auto-probing.
- Fail closed across every boundary: strip ambient `WEBKIT_*`/`WPE_*` overrides in `payload_gate.nim`, verify kernel peer identity/AppArmor labels on control sockets, enforce dedicated non-default network sessions with strict TLS/mixed-content policies, keep internal WebKit sandbox active, and report honest `unsupported` (rejecting explicit non-default requests) when target headers lack an enforceable public API.
- Route persistent and ephemeral instances identically through admission, Bubblewrap, enforcing AppArmor domains, MN2 managed-network lease (or isolated offline loopback netns), and mandatory filtered session D-Bus/portals. Never fall back to host networking, generic account launch, or raw D-Bus.
- Signal-driven lifecycle: single `GMainContext`/`GMainLoop` or `poll()` loop driven by real kernel/toolkit events (`GSignal`, `pidfd`, `SO_PEERPIDFD`/`SO_PEERCRED`/`SO_PEERSEC`, `GUnixFDSource`, signals, D-Bus signals). Zero healthy-idle polling timers or sleep loops; one-shot monotonic deadlines disarmed on completion; exact reverse-order teardown; exclusive persistent/maintenance writer lock; no live SQLite deletion outside maintenance mode; zero Nim exceptions across C callbacks. Never execute builds, compilers, policy loads, or tests.

## References & Related Skills

Read [owner contracts](references/owner.md) for confinement domains, IPC roles, and regression pointers. Pair with `preseed-native` for cross-language ABI/lifecycle patterns, `preseed-network` for MN2 broker/firewall changes, `preseed-security` for AppArmor/privilege transitions, `preseed-web-apps` for registry/CLI contracts, `preseed-tools` for domain discovery (`web-apps-runtime`), and `git-work-task` for checkpoints.
