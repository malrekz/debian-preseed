# Web Apps registry, CLI and staging contracts

Inspect the live files directly before changing schemas, CLI verbs, icon limits, or staging conditions.

## Ownership split

- Root policy: `d-i/debian/hooks/target/etc/labwc/web-apps/defaults.lua` (overridable safe defaults) and `policy.lua` (restrictive ceilings), plus managed-apps family ceiling `d-i/debian/hooks/target/etc/labwc/managed-apps/applications.d/webapp.lua`.
- Shared CLI and transaction core: `d-i/debian/scripts/native/web-apps/{cli_main.nim,registry.nim,registry_fs.c,preferences.nim,literal.nim,identity.nim,identity_glib.c,icon_store.nim,icon_store.c,control_ipc.nim,contract_fixture.nim}`. Keep `build-inputs.tsv` synchronized whenever modules change.
- Canonical identity: inspect `identity.nim` and `identity_glib.c` for exact slug/ID rules and GLib validation; ensure desktop entries and launcher sync preserve reserved `local.webapp.` ownership without letting vendor/generic routes claim it.

## Staging and role gating

- Check `installer_webapp_target_enabled` in `d-i/debian/scripts/common/modules/target-publication.sh` and the active invocations in `d-i/debian/scripts/desktop/components/target-assets.sh` and `core-renderers.sh.tmpl` (do not assume a standalone component file exists unless added later).
- Confirm role package lists under `d-i/debian/` suite role `.cfg` files match the gating predicate; disabled suites and server roles must not stage web-app packages, binaries, policies, units, or routes.
- Preserve existing placeholder grammar and theme rendering boundaries in `target-assets.sh` and `style.css.tmpl`; never hand-edit generated products.

## Fixtures

Locate matching regression sources in `d-i/debian/tests/` (`test_webapp_contracts.py`, `test_webapp_role_packages.py`, and any adjacent web-app suites). Author deterministic cases covering identity validation, policy ceilings, icon rejection paths, and suite/role gating; leave test execution to the operator.
