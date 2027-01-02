# Shared Installer Configuration and Publication

## Scope and entrypoints
- `d-i/debian/repo.env` owns repository roots.
- `d-i/debian/hosts/installer/runtime.env` (and `d-i/debian/suites/{forky,trixie}/runtime.env`) own installed target paths and runtime state.
- `d-i/debian/hooks/installer/di.env` owns installer-only runtime paths and state.
- `d-i/debian/scripts/common/render.pl` owns canonical template rendering; `d-i/debian/scripts/common/modules/target-publication.sh` and `d-i/debian/scripts/common/target.sh` own target publication.

## Requirements
- Use the restricted data parsers and canonical renderer (`render.pl`); never `source`/`eval` untrusted data or duplicate path roots across callers.
- Preserve exact authenticated physical member identity, target paths/modes/owners, and source labels while retaining suite-specific contracts.
- Never embed raw `__INSTALLER_` or `__THEME_` fragments in `.tmpl` files (`tools/validate_placeholder_registry.py` scans every `.tmpl` file outside its allowlist); split literal regex checks (e.g., `[_][_]INSTALLER_` / `[_][_]THEME_`).
- Batched `stage_target_asset` and `desktop_stage_role_asset` writes are not on disk until `installer_asset_batch_flush`; inspect or verify staged target files only after the batch flush.

## Change closure
- Update the actual input, source declaration, immediate consumer, and affected fixture together; preserve generated products and development-only exclusions (`AGENTS.md`, `AGENTS.override.md`, private inputs).
- **Production code is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase in the same task without weakening production code or security invariants.
