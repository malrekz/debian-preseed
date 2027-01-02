# Installer Suite and Authored Source Boundaries

## Scope and entrypoints
- Suite-specific classes, fragments, and APT policy live under `d-i/forky/` and `d-i/trixie/`.
- Shared installer implementation, target assets, profiles, themes, native owners, and tests live under `d-i/debian/`.
- Start at the affected suite's `classes/`, `fragments/`, or `hooks/target/etc/apt/`, then trace shared consumers in `d-i/debian/`.

## Requirements
- Forky and Trixie maintain separate authored classes, fragments, and suite/family APT policies; shared source lives in `d-i/debian/`.
- **Desktop roles (`desktop/{base,medium,full}`) target Debian Forky exclusively**—Trixie is strictly server-only. Leave Trixie desktop files untouched unless explicitly instructed, and do not promote suite-specific choices into unconditional shared defaults.
- Preserve physical host/role topology, authenticated phase boundaries, and canonical paths. The six flat release products per suite (`preseed.cfg`, `source.sh`, `payload.tar.gz`, `payload.manifest`, `receipt.json`, `support-matrix.json`) and compiled catalogs/placeholder registries under `d-i/debian/catalog/` are strictly operator-generated.
- Exclude development guidance (`AGENTS.md`, `AGENTS.override.md`) and private inputs from runtime payloads.

## Change closure
- Reconcile affected authored suite/role inputs, shared consumers, and regression sources together.
- **Production code is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase in the same task without weakening production code, APT policy, or security guards.
