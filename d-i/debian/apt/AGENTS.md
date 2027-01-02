# Signed Archive and APT Policy

## Scope and entrypoints
- `d-i/debian/apt/llvm-closure.tsv` owns the approved LLVM binary closure matrix.
- Suite/family APT preferences and sources live under `d-i/{forky,trixie}/hooks/target/etc/apt/` and `d-i/{forky,trixie}/fragments/apt.cfg`.
- Pre-pkgsel publication and archive management live in `d-i/debian/hooks/installer/apt-setup/generators/99-apt-preferences`, `d-i/debian/hooks/installer/pre-pkgsel.d/`, and `d-i/debian/scripts/common/apt-sources.sh`.

## Requirements
- Preserve signed selected-archive provenance, native-suite `curl`/`libcurl`/OpenSSL/`libssl` (security and updates included), and native-allow followed by version-wide deny rules; never introduce an Experimental or `libssl4` fallback.
- Preserve exact LLVM 21/22/24 approved binary closures (`llvm-closure.tsv`) and package-scoped Experimental exceptions; never add blanket positive pins or broad release selectors.
- Preserve reviewed cross-suite `trixie` and `trixie-backports` selectors in Forky classes and fragments for packages absent from Forky (such as `clang-21/trixie-backports`, `libllvm21/trixie-backports`, and `apparmor-profiles-extra/trixie`).
- Keep `base-installer/includes` to plain package names and exact approved APT request selectors; never weaken policy or tests to satisfy a package solver.

## Change closure
- Reconcile affected suite/family preferences, role classes, archive/phase consumers, repair hooks, and regression sources (`d-i/debian/tests/test_apt_*.py`, `test_cuda_legacy_apt.py`, `test_hev_source_release.py`, `tools/tests/test_apt_*.py`, `test_persisted_package_policy.py`).
- **Production APT policy is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase in the same task without weakening policy or security invariants.
