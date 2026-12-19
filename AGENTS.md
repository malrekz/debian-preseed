# Repository source development

## Task and completion

- Implement accepted scope through actual owner, consumer, configuration, policy, lifecycle, publication and regression source. Preserve existing work and unrelated behavior. No stubs or disconnected settings; retire old runtime only after integrated replacement.
- Complete source scope or report a concrete blocker. Publish coherent source despite deferred operator acceptance; distinguish source gaps from unchecked behavior.
- Read current source and applicable ancestor AGENTS.md, adjacent scopes only for changed interfaces. Narrow scopes refine, never bypass root; all clients, agents, delegates, goals and helpers obey it.

## Git workflow

Use an authorized repository-root checkout with configured Git authentication and prepared Linux semantics (WSL where appropriate). Never assume client-specific paths, tools or permissions. [Git Work Task](.agents/skills/git-work-task/SKILL.md) owns local synchronization and checkpointing; refs, approved local author defaults and protected paths are declared in [.agents/skills/git-work-task/git-work-task.json](.agents/skills/git-work-task/git-work-task.json) (mirrored in `preseed-tools` for standalone uploads).

Initialize once per new source task unless environment setup already initialized, then source the session setup in each shell used for source work:
```sh
/usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py init &&
    . .agents/skills/git-work-task/scripts/session.sh
```
If setup already initialized Git, source only `session.sh`; a child process cannot export variables to the parent shell. A read-only local check can source the script without running Git init (no branch or identity mutation). Stop local execution if preparation/export fails.

Publish coherent increments regularly and before completion:
```sh
/usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py publish "Describe changes"
```

- Resume local work from live origin/work; never sync existing remote work from main. A verified remote deletion ends the cycle: initialize a new clean cycle from origin/mcr/main, retain unique cached history locally and never republish it. Keep original task base and last verified work SHA across continuations. Init fills each absent/empty local author field independently; retain valid local values and never modify global/system Git identity.
- Prepared disposable-checkout startup uses the [fresh helper and matching pinned policy bootstrap](docs/agent-development.md) with `init --recover-cache`. Never run stale cached initialization first. Clean cache recovery retains stale unique tips under local `auto-recovery-*` refs; ordinary local-ahead work is preserved and published only when history is safe.
- No reset, rebase, force-push, stash, delete/recreate existing work, automatic baseline merge or merge into main. User performs final merge. Read-only tasks must not mutate branches or identity configuration.
- Stage/publish only intended Git-visible authored changes; keep unrelated staged/unstaged work, private inputs and generated outputs out. Use documented explicit-file checkpoint only to separate independent changes. Successful published SHA dirty=0 confirms publication. Stop on failure, retain commits/edits, reconcile before retry; push an already committed clean checkpoint after resolution. Never bypass hooks/filters.
- For an authorized remote Git connector without a checkout, use its guarded Git workflow and coherent remote commits; do not claim local init/publish execution. Only initialize new ref after confirmed absence under the same branch-cycle policy.

## Execution and protected sources

**Allowed:** source navigation/editing, ordinary Git operations, optional explicitly scoped syntax-only parsing, linting and formatting of authored files as data with prepared safe tools. Do not load project imports or executable plugins. Optional checks are not a phase or publication gate; do not run all-catalog or whole-tree checks as an agent.

**Never run:** builds, compilers or semantic compiler checks (including Nim check), tests/self-tests, benchmarks, regression/integration suites, generators/renderers, package solvers, dependency installation, installers, deployments, application/runtime code, full acceptance or existing scripts under tools/. No indirect execution, dry runs, isolated guests, wrappers, copied tool workaround or delegated exception. Author fixtures, CI and build inputs without executing them.

- Preserve generated preseeds, payloads, manifests, receipts, compiled catalogs, placeholder registries and offline products byte-for-byte; operator owns refresh/generation/acceptance. Identify stale products only when actual inputs changed. No forged checksums or rendered guesses.
- No host service, device, mount, package, networking, credentials or private-input inspection/mutation. Never disclose or publish credentials; do not alter sandbox, approval, trust or tool permissions. Use configured authentication; stop if hooks/filters or other delegates would execute prohibited work, never bypass safeguards.
- Git init/session setup creates only ignored `.build/validation/bin` (prepared tools) and private `.build/validation/tmp` (scratch). The operator supplies a disk-backed checkout and approved tools. Export TMPDIR, TEMP and TMP to the absolute `tmp` path in the current shell; no system temporary directories, tmpfs, tool installation or other scratch/runtime provisioning during source work. Never publish or reuse an unsafe or linked directory.
- CI is operator-only: preserve web-only pipeline creation and explicitly manual optional jobs. No automatic pipeline/job execution on push, MR, merge, schedule, API, trigger or other event; agents never create/play/retry/wait/poll CI.

## Source navigation and skill selection

Known path: read directly; unknown owner: use Git Work Task search/files/read or the [shared owner map and commands](.agents/skills/preseed-tools/references/development-commands.md). Use one primary skill by actual owner and requested change; open only the necessary reference section and a secondary skill for a changed interface. Do not preload compulsory parents or unrelated skills. Use this table even if the advertised skill catalog is truncated.

| Scope | Primary skill |
|---|---|
| Git initialization/checkpoint/recovery | [git-work-task](.agents/skills/git-work-task/SKILL.md) |
| Discovery, optional data checks, development/operator tool source | [preseed-tools](.agents/skills/preseed-tools/SKILL.md) |
| App preferences, launchers, admission and adapters | [preseed-apps](.agents/skills/preseed-apps/SKILL.md) |
| Classes, packages, archive and APT | [preseed-apt](.agents/skills/preseed-apt/SKILL.md) |
| d-i phases, paths, placeholders, target publication | [preseed-installer](.agents/skills/preseed-installer/SKILL.md) |
| Cross-desktop orchestration, renderer/staging | [preseed-desktop](.agents/skills/preseed-desktop/SKILL.md) |
| Cross-language native ABI, IPC, lifecycle and publication | [preseed-native](.agents/skills/preseed-native/SKILL.md) |
| Network profiles, DNS, IPv4/IPv6, proxies, enforcement | [preseed-network](.agents/skills/preseed-network/SKILL.md) |
| AppArmor, authorization, credentials and recovery trust | [preseed-security](.agents/skills/preseed-security/SKILL.md) |
| Partitioning, Btrfs, offline recovery, boot, swap/ZRAM | [preseed-storage](.agents/skills/preseed-storage/SKILL.md) |
| Labwc compositor/session, topology, workspace/DPMS | [preseed-labwc](.agents/skills/preseed-labwc/SKILL.md) |
| Waybar modules, native GTK3 menus, geometry/status | [preseed-waybar](.agents/skills/preseed-waybar/SKILL.md) |
| Crystal-Dock launcher view, panel/output lifecycle | [preseed-crystal-dock](.agents/skills/preseed-crystal-dock/SKILL.md) |
| Fuzzel picker/dmenu/native catalog/navigation | [preseed-fuzzel](.agents/skills/preseed-fuzzel/SKILL.md) |
| Ordinary GTK4 windows, signals/models/async UI | [preseed-gtk4](.agents/skills/preseed-gtk4/SKILL.md) |
| GTK4 layer-shell popup/overlay/OSD | [preseed-gtk4-layer-shell](.agents/skills/preseed-gtk4-layer-shell/SKILL.md) |
| Nim procedure, FFI and resource/build ownership | [preseed-nim](.agents/skills/preseed-nim/SKILL.md) |
| Calendar domain, appointments/tasks/reminders/DAV | [preseed-calendar](.agents/skills/preseed-calendar/SKILL.md) |
| Theme/field schema, revision/preview/apply | [preseed-appearance](.agents/skills/preseed-appearance/SKILL.md) |
| Intel/NVIDIA power/tuning and hardware leases | [preseed-hardware](.agents/skills/preseed-hardware/SKILL.md) |
| Web-app registry, CLI, Lua policy split, icons and staging | [preseed-web-apps](.agents/skills/preseed-web-apps/SKILL.md) |
| WPE WebKit runtime, webapp supervisor, MN2 and confinement | [preseed-web-apps-runtime](.agents/skills/preseed-web-apps-runtime/SKILL.md) |
| Web Apps Manager GTK4 layer-shell overlay, toggle and consent | [preseed-web-apps-manager](.agents/skills/preseed-web-apps-manager/SKILL.md) |

Use bounded targeted literal searches; read full changed definitions and contracts. Maps are candidates, not proof of installed behavior or absence. Expand for concrete dependencies, reuse immutable evidence; no routine whole-tree surveys, repeat inventory/diffs or historical startup READMEs. [Reference index](docs/development-reference-index.md) locates deeper optional owner topics. Root README is operator overview.

## Engineering and integration

- One owner per state, configuration and lifecycle. Separate repository/installer/target, suite/role, admin/user, privileged/unprivileged and workload/host authority. **Debian Trixie is strictly server-only** (never installs desktop roles); **Debian Forky targets both servers and all desktop roles (`desktop/{base,medium,full}`)** — all Native Nim desktop components, Labwc, Waybar, `labwc-appearance`, `managed-network` desktop enforcement, `managed-apps`, and `web-apps` target **Forky desktop exclusively** (keep server-only paths clean and leave Trixie desktop untouched). **Preserve all reviewed cross-suite APT selectors (`trixie`, `trixie-backports`, vendor Debian 13 archives, package-scoped Experimental pins) in Forky roles/fragments** where packages are absent from Forky. Match actual ABI, typed inputs/messages and modes; no guessed APIs or flags. Research version-sensitive facts through public authoritative sources without disclosing private source.
- Fail closed on incomplete admission/authorization. Preserve least privilege, exact identities, AppArmor, DNS/firewall authority, artifact authentication and credential secrecy. Never grant ambient fallback or weaken protections to pass.
- Implement event-first readiness with actual notifiers, bounded absolute deadlines/queues/resources, cancellation, ownership, rollback and crash recovery. Healthy idle waits for events; no gratuitous scans, polling, processes/restarts/rewrites. Preserve necessary schedules, loss recovery, security and durability; [event-first contract](.agents/skills/preseed-native/references/event-driven.md) supplies concrete patterns. Compare effective state, reject stale replies, handle unknown mutation outcomes without blind retries or foreign cleanup.
- Preserve established native/toolchain and actual consumer contracts. Avoid gratuitous abstractions, compatibility layers, wrappers, global rewrites and unrelated format sweeps. Regression source covers relevant success/failure/identity/cancellation/recovery without weakening other tests. No claims of measured improvement without evidence.
- Review intended changed source/integration before incremental publication. Never write literal `__INSTALLER_` or `__THEME_` fragments inside `.tmpl` files (including `grep`, regexes, or comments); split literal pattern checks (e.g., `[_][_]INSTALLER_` / `[_][_]THEME_`). Run `.agents/skills/preseed-tools/scripts/source_check.py <changed-files>` on every modified template, script, or stylesheet before checkpointing (plus `source_format.py` and `skill_check.py SKILL` as applicable); [commands](.agents/skills/preseed-tools/references/development-commands.md) explains flags and unchecked results. Missing coverage/tool is not success; do not install dependencies.

## Continuation and delivery

- Work directly by default. Delegate only independent scoped read-only mapping/research/review or disjoint edits; no recursion, overlapping writes or delegate publication. Primary integrates/publishes.
- Retain accepted scope/base, branch, initialized state, confirmed head, completed increments/current edits, next concrete source action, constraints, actual checks and deferred operator verification. Reconcile only mutable state after compaction; no reinit or repeated audit. Preserve explicit goal state; no unrelated goals or continuation past completion/blocker.
- Client-specific configuration belongs outside repository policy. Preserve the selected model, effort, context and permissions; do not assume any provider feature. [Optional role guidance](.agents/roles.md) applies only to explicitly authorized delegation.
- Review: actionable path/symbol evidence, confirmed defects vs risks. Report published changes/SHA, scope, source blockers, failed/deferred checks and stale products; source publication is not proof of merge/install readiness.
