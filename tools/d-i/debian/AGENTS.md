# Shared installer configuration and publication

## Ownership and skill
- Use preseed-installer for path, rendering and phase ownership; select actual subsystem for other source.

## Requirements
- repo.env owns repository roots; hosts/installer/runtime.env owns installed paths/state; hooks/installer/di.env owns installer-only state. Use restricted data parsers and canonical renderer, never source/eval data or duplicate roots.
- Preserve exact authenticated physical member identity, target paths/modes and source labels; retain suite-specific contracts.
- Never embed raw `__INSTALLER_` or `__THEME_` fragments in `.tmpl` files (`validate_placeholder_registry.py` and `source_check.py` scan every `.tmpl` file outside `FRAGMENT_ALLOWLIST`); split literal regex checks (e.g., `[_][_]INSTALLER_`).
- Batched `stage_target_asset` / `desktop_stage_role_asset` writes are not on disk until `installer_asset_batch_flush`; inspect or verify staged target files only after the batch flush.

## Change closure
- Update actual input, source declaration, immediate consumer and affected fixture together; preserve generated products and development-only exclusions.
- **Production code is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase before checkpointing/publication (never weaken production code to fit stale tests).
