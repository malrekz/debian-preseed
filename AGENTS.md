# Repository Source Development

## Authority and task completion

- Implement accepted scope end-to-end across actual owner, consumer, configuration, policy, lifecycle, publication, and regression sources. Preserve existing work and unrelated behavior. Do not add stubs or disconnected settings; retire old runtimes only after integrated replacement.
- **The codebase is authoritative; tests and fixtures ALWAYS align to the codebase, NEVER vice versa.** Never weaken, revert, or distort production code, APT policy, security guards, or native contracts to make stale tests pass. After every task that changes production behavior, APT policy, Native Nim/C/LuaJIT interfaces, or storage/cache contracts, audit and update all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` in the same task.
- Read current source and applicable ancestor `AGENTS.md` files before editing; consult adjacent scopes only for changed interfaces. Subdirectory `AGENTS.md` files refine—never bypass or weaken—this root policy.
- Complete accepted source scope or report a concrete blocker. Distinguish real source gaps from deferred operator validation.

## Repository architecture and ownership map

Read known paths directly; for an unknown owner, use bounded targeted literal searches and read full changed definitions and callers. Treat `README.md` as operator overview.

| Domain | Authoritative paths | Local guidance |
|---|---|---|
| Suite classes, fragments, suite APT hooks & release products | `d-i/forky/`, `d-i/trixie/` | `d-i/AGENTS.md` |
| Shared roots, runtime/installer env & canonical renderer | `d-i/debian/repo.env`, `d-i/debian/hosts/installer/runtime.env`, `d-i/debian/hooks/installer/di.env`, `d-i/debian/scripts/common/render.pl`, `d-i/debian/scripts/common/modules/target-publication.sh` | `d-i/debian/AGENTS.md` |
| Signed archive, LLVM closure & APT pin policy | `d-i/debian/apt/llvm-closure.tsv`, `d-i/{forky,trixie}/hooks/target/etc/apt/`, `d-i/{forky,trixie}/fragments/apt.cfg`, `d-i/debian/scripts/common/apt-sources.sh` | `d-i/debian/apt/AGENTS.md` |
| Installer phase hooks & USB artifacts/snapshot restore | `d-i/debian/hooks/installer/`, `d-i/debian/scripts/common/lifecycle.sh`, `d-i/debian/scripts/common/modules/usb-artifacts.sh` | `d-i/debian/hooks/installer/AGENTS.md` |
| Selected disk, partman, Btrfs/F2FS, crypto, swap & ZRAM | `d-i/debian/scripts/partman/`, `d-i/debian/hooks/installer/partman/`, `d-i/debian/hosts/installer/{btrfs,f2fs,layout,zram}.env`, `d-i/debian/scripts/native/zram-*.nim` | `d-i/debian/scripts/partman/AGENTS.md` |
| Physical host & role profiles | `d-i/debian/hosts/profiles/`, `d-i/debian/hosts/installer/` | `d-i/debian/hosts/profiles/AGENTS.md` |
| Theme data, schema & field mappings | `d-i/debian/hosts/themes/`, `d-i/debian/hooks/target/usr/local/share/desktop/labwc-appearance/fields.json.tmpl`, `d-i/debian/scripts/desktop/appearance_setup/` | `d-i/debian/hosts/themes/AGENTS.md` |
| Authored target assets, systemd units & Waybar/Labwc templates | `d-i/debian/hooks/target/` | `d-i/debian/hooks/target/AGENTS.md` |
| AppArmor confinement profiles | `d-i/debian/hooks/target/etc/apparmor.d/` | `d-i/debian/hooks/target/etc/apparmor.d/AGENTS.md` |
| Desktop rendering, Labwc, Waybar, Crystal-Dock & Fuzzel | `d-i/debian/scripts/desktop/` | `d-i/debian/scripts/desktop/AGENTS.md` |
| Native Nim/C/C++/eBPF/LuaJIT build & all 122 owners | `d-i/debian/scripts/native/`, `d-i/debian/scripts/native/build-waybar-run.py` | `d-i/debian/scripts/native/AGENTS.md` |
| Managed applications policy, admission & sandbox supervisors | `d-i/debian/hooks/target/etc/labwc/managed-apps/`, `d-i/debian/scripts/native/application/` | `d-i/debian/hooks/target/etc/labwc/managed-apps/AGENTS.md`, `d-i/debian/scripts/native/application/AGENTS.md` |
| Schema 2 managed-network policy, veth broker, eBPF & proxies | `d-i/debian/hooks/target/etc/labwc/managed-network/`, `d-i/debian/scripts/native/networking/` | `d-i/debian/hooks/target/etc/labwc/managed-network/AGENTS.md`, `d-i/debian/scripts/native/networking/AGENTS.md` |
| Forky WPE Web Apps (policy, registry, CLI, runtime & manager) | `d-i/debian/hooks/target/etc/labwc/web-apps/`, `d-i/debian/scripts/native/web-apps/` | `d-i/debian/hooks/target/etc/labwc/web-apps/AGENTS.md`, `d-i/debian/scripts/native/web-apps/AGENTS.md` |
| Regression test suites & fixtures (authored source only) | `d-i/debian/tests/`, `tools/tests/` | `d-i/debian/tests/AGENTS.md` |
| Operator build, check & validation tooling | `tools/`, `Makefile` | `tools/AGENTS.md` |

## Suite and role boundaries

- **Debian Trixie is strictly server-only** and never installs desktop roles. Leave `d-i/trixie/` desktop files untouched unless explicitly instructed, and keep server/shared native owners compatible with Trixie's GCC 14 + backported Nim 2.4 toolchain.
- **Debian Forky targets both servers and all desktop roles (`desktop/{base,medium,full}`).** All Native Nim desktop components, Labwc, Waybar, Crystal-Dock, `labwc-appearance`, `labwc-help`, `calendar`, `managed-network` desktop enforcement, `managed-apps`, and `web-apps` target **Forky desktop exclusively**; keep server-only paths clean and never leak desktop assets onto server roles.
- **Preserve reviewed cross-suite APT selectors** (`trixie`, `trixie-backports`, vendor Debian 13 archives, `d-i/debian/apt/llvm-closure.tsv`, and package-scoped Experimental pins) in Forky classes/fragments where packages are absent from Forky.

## Execution boundaries and protected artifacts

- **Allowed:** source navigation and editing, ordinary non-destructive Git inspection/operations, and optional explicitly scoped syntax-only checks of modified authored files as data using prepared system tools (`python3 -m py_compile <file.py>`, `sh -n <file.sh>`, `shellcheck <file.sh>`, `python3 -m json.tool <file.json>`). Do not load project imports, execute plugins, or run whole-tree checks.
- **Never run:** builds, compilers, or semantic compiler checks (`nim`, `nim check`, `gcc`, `clang`, `luajit`), tests/self-tests (`unittest`, `pytest`), benchmarks, regression/integration suites, generators/renderers (`make *`, `render.pl`), package solvers (`apt-get`/`apt-cache`), dependency installation, installers, deployments, runtime/application code, or any script under `tools/`. No indirect execution, dry runs, isolated guests, wrappers, copied-tool workarounds, or delegated exceptions. Author fixtures, CI, and build inputs without executing them.
- **Generated products are operator-owned:** Preserve the six generated release files per suite (`d-i/{forky,trixie}/{preseed.cfg,source.sh,payload.tar.gz,payload.manifest,receipt.json,support-matrix.json}`), compiled catalogs, and `d-i/debian/catalog/placeholder-registry.{json,tsv}` byte-for-byte. Identify stale products only when actual inputs changed; never forge checksums or hand-edit rendered outputs.
- **Host, secret, and CI boundaries:** Do not inspect or mutate host services, devices, mounts, packages, networking, credentials, or private inputs (`preseed.env`, SSH keys). Never disclose or commit secrets or alter sandbox/trust boundaries. CI (`.gitlab-ci.yml`) is strictly operator-only and manual via web pipeline; preserve web-only manual rules and never trigger, play, retry, or poll CI.

## Engineering, security, and lifecycle invariants

- **Single ownership and strict separation:** One owner per state, configuration, and lifecycle. Separate repository/installer/target, suite/role, admin/user, privileged/unprivileged, and workload/host authority. Match actual ABI, FFI widths, typed IPC contracts, and modes; no guessed APIs or flags.
- **Fail closed and least privilege:** Fail closed on incomplete admission, authorization, or verification. Preserve exact peer/FD/process identities, AppArmor, Bubblewrap, seccomp, Landlock, eBPF, DNS/firewall authority, artifact authentication, and credential secrecy (`explicit_bzero`, redacted diagnostics). Never grant ambient fallback or weaken protections.
- **Event-first readiness and bounded recovery:** Use real event notifiers (`poll`, `signalfd`, `pidfd`, `inotify`, `GMainContext`), bounded absolute deadlines, bounded memory/queues, explicit cancellation, transactional ownership, rollback, and crash recovery. Healthy idle waits for events; avoid gratuitous polling, scans, or blind retries on unknown mutation outcomes.
- **Native toolchain and staging integrity:** Preserve `--mm:arc -d:useMalloc`, narrow C ABI, and bounded LuaJIT evaluators. Never add `-Wno-*`/`-w` warning suppression hacks or mutate system libraries. Whenever native module inputs change, synchronize `d-i/debian/scripts/native/build-waybar-run.py`, `d-i/debian/scripts/common/modules/target-publication.sh`, `d-i/debian/scripts/desktop/components/target-assets.sh`, and affected test fixtures together.
- **Template and batched-staging rules:** Never write literal `__INSTALLER_` or `__THEME_` fragments inside `.tmpl` files (including `grep`, regexes, or comments); split literal pattern checks (e.g., `[_][_]INSTALLER_` / `[_][_]THEME_`). Batched `stage_target_asset` and `desktop_stage_role_asset` writes are not on disk until `installer_asset_batch_flush`.
- **Minimal, cohesive diffs:** Avoid speculative abstractions, compatibility wrappers, global rewrites, and unrelated format sweeps. Never claim unverified runtime or performance improvements.

## Git discipline and delivery

- Preserve unrelated local staged/unstaged edits. Never reset, rebase, force-push, stash, delete/recreate existing branches, or merge into main; the operator performs final merges. Read-only tasks must not mutate branches, commits, or Git identity configuration.
- Stage/commit only intended Git-visible authored files when publishing; keep unrelated edits, private inputs, and generated products out. Never bypass Git hooks or filters.
- Work directly by default. Delegate only independent scoped read-only analysis or disjoint-file edits; the primary agent integrates changes and reports results.
- Report exact modified paths, static syntax checks executed (with outcomes), any stale generated products requiring operator refresh, concrete blockers if any, and the exact operator validation commands (`Makefile` targets and/or `tools/nim_compile_test.py`). Source changes are never proof of merge or install readiness.
