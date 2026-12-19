---
name: git-work-task
description: Initialize a policy-defined Git development cycle, export private validation scratch, recover disposable checkout caches, inspect bounded source, and publish clean checkpoints safely without resets, rebases, force-pushes, or baseline merges.
---

## Scope & Applicability

Use whenever initializing a task checkout, preparing `TMPDIR`/`TEMP`/`TMP` validation scratch, performing bounded repo search/read/diff, recovering a disposable cache, or checkpointing/publishing source changes. Applies to all suites and roles.

This bundle ships its canonical declarative policy at [git-work-task.json](git-work-task.json) (loaded automatically in-repo at `.agents/skills/git-work-task/git-work-task.json`, with conflict-checked fallback to legacy `.agents/git-work-task.json` for older refs). Keep the mirror in `preseed-tools` byte-identical whenever policy changes.

## Primary Entrypoints

From repository root, `G = /usr/bin/python3 -I -B .agents/skills/git-work-task/scripts/git_work.py`.

- Initialize once per new task (unless prepared startup already initialized): `G init`, then source `. .agents/skills/git-work-task/scripts/session.sh` in each task shell (sourcing exports `TMPDIR`, `TEMP`, and `TMP` to `.build/validation/tmp`; running it as a child process cannot export to the caller).
- Publish coherent increments regularly and before completion: `G publish "Describe changes"`.
- Bounded discovery when ownership is unknown: `G search -F SYMBOL OWNER_PATH`, `G files OWNER_PATH`, or `G read PATH START END`.

## Core Invariants & Best Practices

- Resume local work from the live development ref (`origin/work`); never sync existing remote development from the baseline (`mcr/main`). Confirmed remote deletion ends the cycle and starts cleanly from the baseline, preserving stale local tips in `auto-recovery-*` refs without republishing them.
- For prepared disposable caches, fetch both helper and policy from one immutable live ref and run `G --policy POLICY init --recover-cache`. Ordinary `init` preserves legitimate local-ahead commits.
- Never reset, rebase, force-push, stash, delete/recreate an active development branch, merge into the baseline, or bypass Git hooks/filters.
- Exclude protected/generated/private paths declared in `git-work-task.json`. On failure, stop, retain local state, reconcile, and run `G push` after resolving the blocker.
- In a hosted/cloud sandbox without a live checkout or network access, treat Git mutations as operator-run commands rather than claiming execution.

## References & Related Skills

Read [commands and portable policy](references/commands.md) for full subcommand behavior, protected-path rules, and operator-only fixtures. Pair with `preseed-tools` for domain discovery and scoped syntax/format/skill checks.
