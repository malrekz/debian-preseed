---
name: preseed-web-apps
description: Change Debian Forky desktop web-app registry, labwc-webapp CLI, root/user Lua policy split, local raster icon store, desktop launcher projection, role package gating, or installer staging.
---

## Scope & Applicability

Use for `labwc-webapp` CLI, user-owned registry transactions, system `/etc/labwc/web-apps/` defaults/ceilings, `managed-apps/applications.d/webapp.lua`, safe local icon ingestion, `.desktop` projection, and Forky desktop role gating/staging. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never stage, enable, or adapt for Trixie or server roles.

## Primary Owners

- System policy & ceilings: `d-i/debian/hooks/target/etc/labwc/web-apps/{defaults.lua,policy.lua}` and `d-i/debian/hooks/target/etc/labwc/managed-apps/applications.d/webapp.lua`.
- Shared registry, CLI, identity, preferences, icons & IPC: `d-i/debian/scripts/native/web-apps/` (`cli_main.nim`, `registry.nim`, `registry_fs.c`, `preferences.nim`, `literal.nim`, `identity.nim`, `identity_glib.c`, `icon_store.{nim,c}`, `control_ipc.nim`, `contract_fixture.nim`, `build-inputs.tsv`).
- Role gating, staging & Waybar route: `d-i/debian/scripts/common/modules/target-publication.sh`, `d-i/debian/scripts/desktop/components/{target-assets.sh,core-renderers.sh.tmpl,user-config.sh}`, and `d-i/debian/scripts/native/labwc-waybar-exec.nim`.

Inspect current files and `build-inputs.tsv` rather than assuming fixed limits, verb lists, or package versions.

## Core Invariants & Best Practices

- Separate authority strictly: root-owned `/etc/labwc/web-apps/` and existing `managed-apps`/`managed-network` policies govern ceilings and grants; ordinary-account registrations, icons, profiles, and `.desktop` projections stay user-owned under verified canonical `$HOME` via descriptor-relative no-symlink operations (`openat2`). Never elevate ordinary CRUD or evaluate user Lua in privileged code.
- Keep `local.webapp.<id>` identity validation consistent across registry, desktop projection, AppArmor, dock/launcher sync, and managed-app admission; preserve reserved-namespace rejection on generic/vendor routes.
- Route launch, status, stop, restart, and profile-maintenance verbs strictly through the managed launcher/supervisor or peer-verified instance sockets. `labwc-webapp` must never execute `labwc-webapp-runtime` directly, link WebKit/WPE/GTK, or open ambient network sockets.
- Gate icon ingestion strictly to validated local raster inputs (bounded bytes and pre-allocation dimension checks; reject SVG/XML/vector/unknown formats and network fetches). Never delete live SQLite profile files from CLI/registry code.
- Keep `installer_webapp_target_enabled` and Forky desktop role `.cfg` gating strict so disabled suites/roles (Trixie and all server roles) never stage web-app packages, binaries, policies, units, or Waybar routes.
- Event-driven and fail-closed baseline: real kernel/toolkit events, zero healthy-idle polling, one-shot monotonic deadlines disarmed on completion, bounded queues, exact reverse-order cleanup, and honest unsupported/error outcomes. Never execute builds, compilers, or tests.

## References & Related Skills

Read [owner contracts](references/owner.md) for integration boundaries and fixture locations. Pair with `preseed-web-apps-runtime` for WPE engine, supervisor, MN2 lease, or AppArmor changes; `preseed-web-apps-manager` for overlay UI/toggle work; `preseed-waybar` for bar module/menu changes; `preseed-installer` for staging/placeholder tokens; `preseed-tools` for domain discovery (`web-apps`); and `git-work-task` for checkpoints.
