---
name: preseed-installer
description: Change Debian Installer (d-i) phase hooks, canonical repo/runtime/di environment contracts, source membership, placeholder grammar, or target publication staging.
---

## Scope & Applicability

Use for d-i phase scripts, canonical path contracts, physical member capture, placeholder declarations, and target-publication staging. **Debian Trixie is strictly server-only; desktop staging and desktop roles target Debian Forky exclusively** (preserve reviewed cross-suite `trixie` / `trixie-backports` package pins in Forky roles/fragments where packages are absent from Forky, and keep server-only paths clean).

## Primary Owners

- Configuration contracts: `d-i/debian/repo.env`, `d-i/debian/hosts/installer/runtime.env`, `d-i/debian/hooks/installer/di.env`.
- Phase & publication scripts: `d-i/debian/scripts/{preseed,common,early,late,firstboot}/`, `d-i/debian/hooks/{installer,target}/`, and `d-i/debian/scripts/common/modules/target-publication.sh`.

## Core Invariants & Best Practices

- Keep `repo.env` (restricted AWK `source_load_repo_env` data), `runtime.env` (installed target paths), and `di.env` (installer-only state) strictly separated. Never source/`eval` repository data, duplicate canonical roots, or invent a second renderer.
- Obey d-i BusyBox/udeb and Dash portability: never invoke external `stat` or GNU `find`; use `installer_metadata_value` from `scripts/common/lifecycle.sh` with explicit failure/type/owner/mode checks, and never apply single-hard-link checks to directories.
- Preserve phase/target root boundaries, physical authenticated membership, exact target modes, and source labels. Keep development guidance (`AGENTS.md`, `.agents/`) out of runtime payloads.
- Trace every placeholder's producer, membership, grammar, and consumer before editing declarations. Never write raw `__INSTALLER_` or `__THEME_` fragments in `.tmpl` files (split regex literals like `[_][_]INSTALLER_`), never inspect batched `stage_target_asset` / `desktop_stage_role_asset` outputs before `installer_asset_batch_flush`, and never hand-edit generated products (`preseed.cfg`, payloads, manifests, receipts, placeholder registries) or run generators/builds/tests.

## References & Related Skills

Read [source contracts](references/source-contracts.md) for path, membership, placeholder, and BusyBox rules. Pair with `preseed-storage`, `preseed-apt`, `preseed-native`, `preseed-security`, or `preseed-web-apps` at affected interfaces, `preseed-tools` for domain discovery (`installer`), and `git-work-task` for checkpoints.
