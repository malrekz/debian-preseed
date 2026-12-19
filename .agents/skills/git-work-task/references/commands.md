# Commands

`G = /usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py`, from repository root. Inspect the live script docstring for interpreter and runtime requirements. The tracked `git-work-task.json` inside this skill folder (`.agents/skills/git-work-task/git-work-task.json`) defines remote, development, baseline refs, local author defaults, and protected paths; never sync existing development from the baseline. Legacy `.agents/git-work-task.json` is accepted only when the canonical file is absent, and conflicting dual files fail closed.

| Command | Behavior |
|---|---|
| init | Fetch live refs; resume the configured development ref into local work; fast-forward when behind, publish local work when ahead. If remote work is genuinely absent, start a new clean cycle at the configured baseline ref, preserving unique stale local history under auto-recovery-* and never republishing it. Create ignored `.build/validation/bin` and private `.build/validation/tmp`. |
| init --recover-cache | Prepared disposable-checkout startup only: align the clean cached checkout to the live configured development ref, or start a new cycle at the configured baseline ref if absent. Archive any local history not contained in the target rather than publishing it. |
| --policy POLICY -C DEST init --url URL [--depth N] | Clone if needed, then initialize; depth only for new clones. |
| prepare-env | Provision only ignored validation directories; print the absolute temporary directory. No Git synchronization or identity mutation. Use the sourceable shell helper for persistent export. |
| status [-l] | HEAD, dirty count, cached ahead/behind; optional paths. |
| fetch / pull | Refresh refs / fast-forward local work from the configured development ref without publishing. |
| files [PATH...] | Tracked and nonignored untracked; --tracked for tracked only. |
| search PATTERN PATH... | Scoped authored-file search; skips protected/nonregular paths, -F literal preferred, -n lines, -i ignore case, --context N. |
| read PATH [START [END]] | Inclusive numbered authored-source lines; long lines are bounded. |
| diff [PATH...] | Tracked working tree vs HEAD; --staged, --base, --ref REF/RANGE; --patch, --names, --stat, --context N. |
| check FILE... | Quiet `git diff --check` against HEAD; explicit tracked/staged files only. Refuses configured filters and private/generated inputs; use source text lint for untracked files. Nonzero on failure or unchecked scope. |
| apply [PATCH] | Apply patch file or stdin (-); --index. Preflight both source and destination; reject protected, ignored, linked or nonregular paths. |
| commit [MSG] | Automatically stage and commit Git-visible changes. |
| push | Push pinned local work HEAD to the configured development ref; verify live remote. |
| publish [MSG] | Automatic stage and commit on local work, push to the configured development ref, verify remote tip and clean status. |
| log [-n N] [PATH...] | Five commits by default; --ref REF. |
| show REF [PATH] | Commit summary or one regular source blob at ref. |
| branches | Cached branches. |

All existing staged/unstaged changes and nonignored untracked files are eligible. Latest worktree content wins over partial staging. No secret scanning; do not stage secrets or generated products. Dirty submodules or staged gitlink changes block automatic commit. Optional exceptional scoped commit/publish `MSG FILE...` or `--paths-from LIST MSG` remains available; normal publication must not enumerate files. Global `-C`, `--limit`, `--offset`, `--chars` precede command. Output is a bounded preview, not patch export. Nonzero exit means failure; preserve local state, never blindly retry. No empty commits, automatic resets, force-push or base merges. A missing origin, absent base, inaccessible remote, dirty transition, concurrent ref change or ordinary local divergence needs explicit resolution. Confirmed missing remote work starts a new cycle from the fetched baseline; clean old work, unique cached tracking history and unreferenced detached tips are kept in local `auto-recovery-*` branches without reset, branch deletion, force-push, stash or garbage collection. Recovery branches are never published by the helper. In shallow caches, uncertain ancestry is preserved rather than treated as a blocker. Init independently establishes missing local author fields using the policy; configure authentication beforehand.

The checkpoint guard rejects known generated/private paths before staging or pushing; preserve protected user edits. Previews stream without temporary files. NUL-delimited path metadata has byte/record caps; narrow owner scope if inspection exceeds them, never treat a clipped inventory as exhaustive. This is not a secret scanner: keep credentials and scratch ignored or outside the checkout. Root execution policy applies, including hooks/filters.

## Session environment

From the repository root, initialize the Git task once, then source the Dash-compatible shell helper:

```sh
/usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py init &&
    . .agents/skills/git-work-task/scripts/session.sh
```

[session.sh](../scripts/session.sh) calls `prepare-env`, validates or creates the same ignored directories, and exports the absolute `.build/validation/tmp` path as `TMPDIR`, `TEMP` and `TMP` for the current shell and its children. If Git has already been initialized, source the helper alone; for a different shell session source it again. Operators performing read-only local checks can source it without running init; it does not fetch, switch, commit, push or edit identity. A subprocess cannot set its caller's variables. Do not proceed on a nonzero result. The operator must supply a disk-backed checkout; the helper refuses tracked/unignored storage, symlinks, foreign ownership, writable-by-others paths, nonprivate temp storage, and different filesystem boundaries. It does not install tools, chmod existing directories or clean existing scratch/bin files.

The checkout must ignore `.build/` (or both validation directories). Put only approved individual tools in `.build/validation/bin`; no PATH mutation or dependency installation. No fallback to a system temporary directory.

## Operator-only cache regression fixtures

With the prepared private disk-backed `TMPDIR` exported, the operator can run the isolated [cache recovery regression source](../tests/test_cache_recovery.py):

```sh
/usr/bin/python3 -I -B .agents/skills/git-work-task/tests/test_cache_recovery.py
```

The fixtures use disposable local bare repositories, not the configured project remote. They cover merged/deleted, squashed/deleted, tracking-only, shallow, recreated remote work, dirty state, ordinary local-ahead publication, disposable-cache local-ahead archival, legacy-policy compatibility, conflicting dual-policy rejection, inaccessible-remote behavior, ignored/owned scratch preparation and shell export success/failure. Agents author the tests but never execute them or trigger CI.

## Portable repository policy

Place a bounded JSON object at `.agents/skills/git-work-task/git-work-task.json` before using mutation or synchronization commands. Required fields:

```json
{"remote":"upstream","base":"release","development":"develop",
 "author":{"name":"Approved Name","email":"approved@example.invalid"},
 "protected":{"paths":["generated.json"],"prefixes":["products"],"basenames":["private.key"]}}
```

Exact normalized repository-relative paths, directory prefixes and basenames only; no globs or executable policy. Generic Git/private/scratch protections also apply. Read-only explicit source commands can work without a policy; malformed or missing tracked policy fails closed, and conflicting canonical and legacy files fail closed. For new clones supply a trusted policy with global `--policy`; the cloned policy must agree. For prepared disposable checkouts, retrieve both policy and helper from the same immutable live ref and use the explicit policy during initial cache alignment. The next normal invocation uses the checkout's tracked policy. Both modes validate effective author and committer identity without printing them; no global or system configuration is modified. Conflicting duplicate local fields require operator resolution.

The helper refuses executable hooks and active unqualified external filters rather than disabling them; configured but unused filters need not block an existing checkout. A fresh clone with configured external filter drivers or active template/global hooks requires an operator-prepared checkout. Otherwise clone without checkout, qualify the actual new checkout's delegates, then populate only the fresh empty destination. If a target transition cannot inspect attributes in the selected tree, it fails safely. Explicit `--policy` is for trusted init/clone/bootstrap only, never a publication override. Outgoing history, including intermediate additions/deletions and gitlinks, must be inspectable within the bounded guard. Normal fetch and push also retain a unique cached tracking tip before replacing it. An explicit bootstrap policy must agree with the fetched target before a checkout transition or publication. Git metadata streams and ordinary commands have operation deadlines; after timeout inspect actual Git state before retrying. A page is a bounded display, not a guarantee of bounded Git processing; narrow owner scope when necessary.

Remote branch deletion/recreation is an operator-controlled cycle boundary. Separate Git ref discovery and normal non-force push cannot form an atomic ref lease across concurrent operator deletion; do not merge/delete the development branch while a task is publishing. The helper does not use a force-with-lease push to work around that constraint.
