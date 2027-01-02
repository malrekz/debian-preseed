# Installer Phase Hooks

## Scope and entrypoints
- `d-i/debian/hooks/installer/di.env` owns installer-only paths and state; `class-dispatch.tsv` and `suite-policy.tsv` own hook dispatch and suite policy tables.
- Phase entrypoints: `d-i/early.sh`, `base-stage.d/`, `apt-setup/generators/`, `partman/`, `pre-pkgsel.d/`, `late_command.sh`, and `finish-install.d/`.
- Shared lifecycle helpers live in `d-i/debian/scripts/common/lifecycle.sh` and `d-i/debian/scripts/common/modules/usb-artifacts.sh`.

## Requirements
- Maintain canonical mounted-target/runtime paths, authenticated source membership, and the shared target renderer (`scripts/common/render.pl`).
- Restricted BusyBox/udeb and Dash compatibility is mandatory: never call external `stat`; use `installer_metadata_value` from `d-i/debian/scripts/common/lifecycle.sh` with explicit type, owner, mode, and link-count checks. Do not rely on GNU `find` extensions or assume directory link counts.
- Preserve `early`/`base`/`partman`/`pre-pkgsel`/`pkgsel`/`late`/`finish` ordering and fail-closed admission: protect APT policy before dependent transactions, preserve USB partition 3 secrets staging (`usb-artifacts.sh`, cleaned up by `finish-install.d/94zz-90-usb-artifacts-cleanup`), non-fatal `finish-install.d/94zz-40-usb-snapshot` capture, post-partitioning restore with graceful online fallback, and the selected physical disk contract.

## Change closure
- Update the actual hook delegate, authored consumer declarations, and affected regression sources under `d-i/debian/tests/` and `tools/tests/` together.
