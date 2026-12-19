# Agent-neutral repository development

[AGENTS.md](../AGENTS.md) is authoritative in every local or hosted client. This operator reference covers preparation and recovery, not mandatory task startup reading.

## Portable configuration

- [Repository skills](../.agents/skills/) use SKILL.md as the client-independent entrypoint. Repository-local `agents/metadata.yaml` stores display labels for the bundle linter; it is not a provider manifest, and clients may ignore it. No provider integration is required. Use the root routing table when discovery is unavailable.
- [Git workflow policy](../.agents/skills/git-work-task/git-work-task.json) owns refs, allowed local identity defaults and protected paths (mirrored identically inside `preseed-tools/` for standalone skill uploads; legacy `.agents/git-work-task.json` is accepted only for older refs when the canonical file is absent).
- [Role guidance](../.agents/roles.md) supplies optional read-only/disjoint roles, not an instruction to enable delegation.
- Configure model, context, reasoning, permissions, trust, and any client adapters outside this repository. Preserve selected settings; never assume a provider's features or bypass actual permission boundaries.

Prepare an authorized Linux checkout (WSL where appropriate), Git authentication, disk-backed workspace and approved tools. The helpers use Linux descriptor semantics and fixed Python interpreters. No agent-initiated package installation, runtime work, builds, tests, generation or CI.

## Initialize and export the shell environment

From the repository root:

```sh
/usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py init &&
    . .agents/skills/git-work-task/scripts/session.sh
```

Init establishes the development ref and missing local identity fields, checks or creates ignored `.build/validation/bin` and private `.build/validation/tmp`, and uses the latter for its child processes. Place approved optional checks/formatters in the bin directory independently of agent work. The shell helper is **sourced**, not run as an executable: it exports TMPDIR, TEMP and TMP to the absolute tmp path for this shell and its children. If Git was already initialized, source the helper alone; repeat in every independent shell session. For an operator-only read-only check, source it directly without Git init; it provisions ignored directories but does not synchronize branches or change identity. A nonzero result blocks local execution until corrected. No tool or private input is copied, no PATH is changed, and existing scratch and bin files are not cleaned. The checkout must be disk-backed and ignore the validation directories; do not use links, another owner's storage or tmpfs.

Use [Git Work Task commands](../.agents/skills/git-work-task/references/commands.md) for checkpoints and [scoped development commands](../.agents/skills/preseed-tools/references/development-commands.md) for optional checks.

## Hosted environment preparation

The operator-supplied, agent-neutral `scripts/cloud-env-install.sh` is intentionally ignored and distributed separately. Save it at that path in an authorized private checkout, or supply its Bash contents in the client's environment preparation field. It discovers the checkout from the current directory (or `./debian-preseed`); set `PRESEED_CHECKOUT` to an absolute path when the client starts elsewhere. It requires an existing ordinary checkout of `computes/system/debian-preseed` and Linux system tools; it does not clone, assume a client-specific path, or create a competing branch workflow.

Example preparation from the checkout root:

```sh
PRESEED_INSTALL_TOOLS=1 bash scripts/cloud-env-install.sh
```

Omit `PRESEED_INSTALL_TOOLS=1` when system prerequisites are already available. Only this explicit operator setup option uses the host's configured APT repositories (root or non-interactive sudo required); it does not add repositories, install the target desktop, or run compilation, tests or generators. Missing optional source tools are reported; independently prepared checkers/formatters belong in `.build/validation/bin`, with the existing fixed system-tool fallback. Do not install tools during source tasks.

Configure authentication through the hosting client's secret injection mechanism, never plaintext script settings, prompts or tracked files:

| Setting | Meaning |
|---|---|
| `GIT_SSH_PRIVATE_KEY` | Complete multiline dedicated GitLab SSH private key. `SSH_PRIVATE_KEY` is an alternative name. |
| `GIT_SSH_PRIVATE_KEY_FILE` | Alternative absolute path to a mounted private-key secret; use instead of the value. |
| `PRESEED_SSH_PORT` | 22 (default) or 443 for GitLab.com's alternative SSH endpoint. |
| `PRESEED_USE_EXISTING_AUTH=1` | Explicitly retain operator-qualified existing Git authentication instead of supplying a key. |
| `PRESEED_INIT_ON_INSTALL=1` | Initialize the disposable checkout immediately rather than at task startup; do not initialize twice for that same task. |

Authorize the corresponding public key for the project, preferably as a dedicated, revocable deploy key permitted to publish to the development branch. A key injected during preparation or startup is copied with mode 0600 into a private mode-0700 directory under the environment user's home, outside the checkout. The installer configures only this repository's Git SSH command and verified origin fetch/push URLs, pins GitLab.com's published Ed25519 host key, rejects host-key mismatch and disables interactive password prompts. Inject secrets only into a private environment, not a shared or reusable image snapshot. If setup is shared/cached, prepare without secrets and inject them at private task startup; revoke/rotate keys when the environment is retired. Keep SSH command overrides out of source-task shells. Outbound SSH access to the selected endpoint is necessary.

The preparation script generates the reusable, secret-free launcher at `.build/validation/bin/start-work.sh`. Start each **new disposable task** from the repository root with:

```sh
bash .build/validation/bin/start-work.sh &&
    . .agents/skills/git-work-task/scripts/session.sh
```

The launcher queries live `work` (falling back to `mcr/main` only on confirmed absence), fetches the exact helper and policy together, and calls the recovery initialization described below. It never installs packages at task startup. Source `session.sh` in the actual work shell because a child launcher cannot export TMPDIR, TEMP or TMP to its parent. All three refer to the private disk-backed `.build/validation/tmp`; the executables directory is separate. If startup already initialized the task, only source the session helper. Use ordinary initialization for intentional active local development, never disposable-cache recovery to replace it. The environment preparation and live SSH authentication must be verified by the operator in the actual hosted client.

## Prepared disposable checkout recovery

An operator may merge/delete a development branch while a cached checkout still retains prior local work, tracking refs, a detached tip or older helper code. Confirmed remote deletion ends the old development cycle. A new cycle starts at the current baseline, preserving unique old tips in local `auto-recovery-*` branches. Existing recovery refs are never renamed, deleted or pushed.

For a **disposable prepared checkout**, refresh the helper and policy from the same immutable live ref before running initialization. Ordinary development uses plain init, preserving legitimate local-ahead commits and refusing divergence. Explicit `--recover-cache` aligns a clean disposable checkout to the exact live development tip instead of publishing cached local-only commits. Never use that mode to replace intentional active local work.

The operator owns the external startup launcher. Before this block, establish the verified private, ignored, disk-backed `.build/validation/tmp` directory and export TMPDIR/TEMP/TMP to it; do not execute stale cached helpers to obtain it. Run from the repository root with configured authentication and qualified Git delegates.

```sh
(
  set -eu
  if git ls-remote --exit-code --heads -- origin refs/heads/work >/dev/null; then
    source_ref=refs/heads/work
  else
    rc=$?
    test "$rc" -eq 2 || exit "$rc"
    source_ref=refs/heads/mcr/main
  fi
  git fetch --quiet --no-tags --no-recurse-submodules --no-prune --refmap= -- origin "$source_ref"
  source_sha=$(git rev-parse --verify 'FETCH_HEAD^{commit}')
  bootstrap=$(mktemp -d "$TMPDIR/git-work-init.XXXXXXXX")
  trap 'rm -f -- "$bootstrap/git_work.py" "$bootstrap/policy.json"; rmdir -- "$bootstrap"' 0
  git show --no-ext-diff --no-textconv "$source_sha:.agents/skills/git-work-task/scripts/git_work.py" > "$bootstrap/git_work.py"
  if ! git show --no-ext-diff --no-textconv "$source_sha:.agents/skills/git-work-task/git-work-task.json" > "$bootstrap/policy.json" 2>/dev/null; then
    git show --no-ext-diff --no-textconv "$source_sha:.agents/git-work-task.json" > "$bootstrap/policy.json"
  fi
  /usr/bin/python3 -I -B "$bootstrap/git_work.py" --policy "$bootstrap/policy.json" init --recover-cache
) &&
    . .agents/skills/git-work-task/scripts/session.sh
```

Do not reinitialize in the same task after successful startup. If the launcher runs as a child process, source session.sh again in the actual work shell. Use the updated flag and paths in saved environment launchers; repository changes alone cannot update external settings. Authentication/transport failure is not branch absence. Dirty/in-progress Git state, linked worktree ownership, ignored-file collisions, missing baseline and concurrent ref changes fail safely. Never reset, force-push, discard cached history, republish an ended cycle or merge into the baseline.

## Scope, context and collaboration

Keep startup short: read root/applicable scoped instructions, select one actual owner skill and its necessary reference, use known paths directly and bounded discovery for unknown owners. Preserve exact accepted scope, original base, initialized state, confirmed head, current edits, completed increments, outstanding source interfaces, next concrete action and deferred verification across continuations. Reconcile only mutable state.

Work directly by default; only explicitly authorized independent read-only or disjoint work may be delegated. The primary integrates and publishes. No overlapping writes, recursive delegation or delegate publication. All roles obey the same root execution boundary.

## Operator verification

Confirm the actual client loads applicable AGENTS.md and selected skills, and that session setup exports the same absolute TMPDIR, TEMP and TMP. Inspect the live branch SHA and verify ordinary vs disposable-cache recovery behavior with the isolated [Git fixtures](../.agents/skills/git-work-task/tests/test_cache_recovery.py). Optional [named helper and skill checks](../.agents/skills/preseed-tools/references/development-commands.md) cover resource syntax/links, scratch ownership, recovery and source-anchor coverage through the separate operator fixtures. The [manual CI job](../.gitlab-ci.yml) checks supported source syntax and bundle structure only. These are operator-only verification and do not establish native installation or client feature support.
