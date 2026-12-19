---
name: preseed-apt
description: Change Debian package selections, signed archive preferences, exact dependency closures, LLVM/Experimental isolation, Secure Boot package checks, or pre-pkgsel APT staging.
---

## Scope & Applicability

Use for role package lists, APT preference pins, signed archive provenance, dependency closures, and pre-pkgsel APT staging. **Desktop roles (`desktop/{base,medium,full}`) target Debian Forky exclusively** — never add or maintain desktop packages for Trixie desktop roles (keep Trixie focused on server/shared/legacy-compatible contracts and leave Trixie desktop untouched unless explicitly requested).

## Primary Owners

- Suite/family APT policy and closures: `d-i/debian/apt/` (including `llvm-closure.tsv`).
- Role classes and fragments: `d-i/forky/{classes,fragments}/` (desktop and server) and `d-i/trixie/{classes,fragments}/` (server/shared only).
- Installer APT staging & validation: `d-i/debian/hooks/installer/apt-setup/generators/99-apt-preferences` and `d-i/debian/scripts/preseed/answers.sh`.

Inspect live `00-suite.pref`, `llvm-closure.tsv`, and role `.cfg` files as final authority rather than assuming package versions.

## Core Invariants & Best Practices

- Keep native-suite `curl`/`libcurl`/`openssl`/`libssl` (including security/updates) pinned to the selected native suite with package-specific allow records followed by version-wide deny; never pull them from Experimental or admit a foreign TLS ABI.
- Preserve approved signed LLVM closures and package-scoped Experimental exceptions recorded in `llvm-closure.tsv`; never add blanket positive Experimental pins, `-t experimental`, `APT::Default-Release` targeting Experimental, or unapproved third-party repos.
- Stage complete protecting preferences before `pkgsel`/`pre-pkgsel` (never defer to `late_command`). Use plain package names in `base-installer/includes` and exact suite selectors at the APT request boundary. Missing/conflicting required Secure Boot packages remain fatal.
- Never weaken policies or solver tests to silence a conflict; never execute APT or package solvers as an agent.

## References & Related Skills

Read [archive policy](references/archive-policy.md) for pin precedence, closure boundaries, and regression-source alignment. Pair with `preseed-installer` for phase boundaries, `preseed-web-apps` for Forky desktop WPE package gating, `preseed-tools` for domain discovery (`apt`), and `git-work-task` for checkpoints.
