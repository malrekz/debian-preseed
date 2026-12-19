# APT archive and dependency contracts

Choose the affected closure or publication topic; use preseed-apt for the owner and shared domain lookup `apt` for unknown paths.

Applies to Forky (desktop and server) and Trixie (server/shared/legacy only — desktop roles target Debian Forky exclusively; never expand Trixie desktop roles). Do not remove, downgrade or replace protected selections or weaken policy to resolve a solver failure; changes require user authorization.

## Native curl and OpenSSL ABI

- The entire curl/OpenSSL binary and source-package families must follow the
  selected native Debian suite (including its security and updates archives).
  In particular preserve `curl`, `libcurl4t64`, the GnuTLS curl variants,
  curl development libraries, `openssl`, `libssl3t64`, `libssl-dev`,
  OpenSSL providers, and any matching binary companions. Preserve the authored
  archive and dependency closure, including exact-version dependencies and ABI transitions;
  use supplied metadata where available. User acceptance verifies live archive metadata.
  Do not hard-code current package versions or infer compatibility from a package name.
- Never select curl, libcurl, OpenSSL, or libssl from Experimental, even
  transitively through LLVM, vendor packages, optional classes, or a repair
  transaction. Do not admit Experimental `libssl4` to satisfy a foreign curl
  dependency. The reported Experimental curl/libssl4 mismatch is an illustrative regression
  case only — never hard-code those versions as pins or requirements.
- Preserve the native package-specific allow records at priority 1001 in
  every suite/family `preferences.d/00-suite.pref`, followed by the
  package-specific `Pin: version *` rejection at priority -1. Keep the
  explicit binary names, architecture coverage and source-family coverage.
  Review APT's first-matching specific record and generic-record precedence;
  no earlier, later, vendor or optional preference may circumvent this
  boundary. Native security updates must remain eligible.
- Preserve explicit native-suite requests for curl, libcurl4t64, openssl and
  libssl3t64 in `fragments/apt.cfg` pkgsel/include, and for libssl-dev and
  related protected packages wherever selected in role classes. Conversely,
  `base-installer/includes` is a debootstrap package-name list: never put
  APT release selectors or version expressions there.

## LLVM closure and Experimental isolation

- Retain the complete versioned LLVM/Clang 21, 22 and 24 closures in desktop
  medium/full and server devops roles for both suites. The existing
  `d-i/debian/apt/llvm-closure.tsv` records their approved archive ownership:
  LLVM 21 uses signed Debian Trixie Backports, LLVM 22 uses signed Debian
  Forky, and LLVM 24 uses signed Debian Experimental. Preserve every selected
  runtime, development, linker, tool and LLDB/Python binding package. Do not
  add generic LLVM/Clang/LLDB aliases, mix incompatible builds, or substitute
  apt.llvm.org or a vendor rebuild. Do not invent Forky Backports.
- LLVM 24 requests must be plain versioned binary package names, without
  `/experimental` or `/rc-buggy` suffixes. Its exact binary allowlist in
  `00-suite.pref` selects `o=Debian,a=experimental` at priority 1001,
  followed by a matching package-specific version-wide rejection at -1.
  Preserve the selected binary closure and its signed archive; do not replace
  its positive pins with source-only pins or blanket archive preferences.
- Keep the generic Experimental policy at priority -1 (both the Experimental
  suite and rc-buggy codename). A release-qualified request can propagate a
  requested release into dependencies even when ordinary pins appear correct.
  Never reintroduce Experimental release selectors, `-t experimental`,
  `APT::Default-Release` targeting Experimental, a broad positive
  Experimental pin, or a fallback that bypasses the selected package policy.
  Only explicitly approved, package-scoped exceptions may use that archive.
  If a newer toolchain truly requires an incompatible foreign TLS ABI, report
  the exact unsatisfiable dependency and obtain authorization for any policy
  or package-selection change instead of weakening these invariants.

## Installer publication and operator solver cases

- Preserve the phase boundary: the apt-setup generator
  `hooks/installer/apt-setup/generators/99-apt-preferences` and
  `installer_stage_suite_apt_preferences` publish the complete selected
  preference set before pkgsel and pre-pkgsel package transactions. Check
  actual target preference filenames, ordering, source availability, frozen
  class plan, optional NVIDIA/CUDA policy, late APT normalization and target
  repair paths together. Do not defer the protecting pins until late_command.
- In `scripts/preseed/answers.sh`, compare required Secure Boot package
  identities separately from APT suite/architecture selectors. Preserve the
  exact selected APT requests in the published policy and subsequent repairs;
  normalize selectors only at installed-package identity checks such as
  dpkg-query in `scripts/late/grub.sh`. Missing or conflicting required
  packages must remain fatal. Never strip native APT selectors merely to
  satisfy a package-membership check or bypass Secure Boot validation.
- For an APT-affecting change, update the affected policy in both suites, both families, relevant
  roles and optional overlays, including authored package lists and all
  effective preference records, not just the first failing dependency. Keep
  the matching APT/LLVM/curl/Secure Boot regression modules under
  `d-i/debian/tests/` (`*apt*`, `*llvm*`, `*curl*`) and
  `tools/post_change_check.py` aligned with these requirements. Do not delete, skip or weaken a regression to obtain
  a passing result.
- User acceptance runs the real-APT synthetic-index solver regression and full selected pkgsel transaction against authenticated archive metadata in a disposable target. Inspect candidate versions/origins, solver output, proposed removals, transitive dependencies and optional overlays; reject incompatible Experimental curl dependency. Static source evidence is not a verified installation.
- Preserve both suites' source/product equality requirements, manifest and receipt pins. The user refreshes and regenerates products and executes acceptance after development publication. Never claim solver or installation success without actual evidence.
