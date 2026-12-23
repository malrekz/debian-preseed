# Installer suite and authored source boundaries

## Ownership and skill
- Use `preseed-installer` for shared phases/config/publication, `preseed-apt` for archive policy, `preseed-web-apps*` for Forky Web Apps, and the actual subsystem skill otherwise.

## Requirements
- Forky and Trixie have separate authored classes, fragments, and suite/family APT policy; shared source lives in `debian/`. **Desktop roles (`desktop/{base,medium,full}`) target Debian Forky exclusively** — never target or expand Trixie desktop roles (Trixie is server/legacy-only; leave Trixie desktop files untouched unless explicitly instructed). Propagate shared contract changes only to affected counterparts; do not convert suite-specific choices to shared unconditional defaults.
- Preserve physical host/role topology, authenticated phase boundaries, and canonical paths. Six flat products per suite (`preseed.cfg`, `source.sh`, `payload.tar.gz`, `payload.manifest`, `receipt.json`, `support-matrix.json`) and compiled catalogs/placeholder registries stay operator-generated.
- Exclude development guidance and helpers from runtime payloads.

## Change closure
- Reconcile affected authored suite/role inputs and regression sources.
- **Production code is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase before checkpointing/publication (never weaken production code, APT policy, or security guards to fit stale tests).
