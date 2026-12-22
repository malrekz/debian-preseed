# Signed archive and APT policy

## Ownership and skill
- Use preseed-apt; start at affected suite/family preference and role class, trace pre-pkgsel publication and package consumer.

## Requirements
- Preserve signed selected archive provenance, native suite curl/libcurl/OpenSSL/libssl (security/updates included), native allow then version-wide deny; no Experimental/libssl4 fallback.
- Preserve exact LLVM 21/22/24 approved binary closures and package-scoped Experimental exceptions; no blanket positive pin or broad release selector.
- Preserve reviewed cross-suite `trixie` and `trixie-backports` selectors in Forky classes/fragments for packages absent from Forky (such as `clang-21/trixie-backports`, `libllvm21/trixie-backports`, and `apparmor-profiles-extra/trixie`).
- Keep base-installer/includes plain package names and exact approved APT request selectors; no policy/test weakening to satisfy a solver.

## Change closure
- Reconcile affected suite/family, archive and phase/repair consumers and regression source. Detail pin matrices in preseed-apt reference.
- **Production APT policy is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase before checkpointing/publication without weakening policy or security invariants.
