---
name: preseed-tools
description: Discover source owners by domain, run optional explicit-file syntax/format/skill-bundle checks with prepared safe tools, or edit development and operator tooling under tools/.
---

## Scope & Applicability

Use for unknown-owner discovery (`domain.py`), optional scoped data-only checks (`source_check.py`, `source_format.py`, `skill_check.py`), and source-only edits to `tools/` or `.agents/skills/` scripts/tests. Applies across the repository.

This bundle ships a mirrored copy of [git-work-task.json](git-work-task.json) (canonical copy lives in `git-work-task/`) so protected-path filtering stays available even when uploaded standalone. Keep both copies byte-identical whenever policy changes. Live Git-backed commands (`owners`, `changed`, `find`, `files`, and validation-storage checks) require the sibling `git-work-task` skill script in a repository checkout.

## Primary Entrypoints

Prefix script calls from repository root with `/usr/bin/python3 -I -B`:
- List domains/groups: `.agents/skills/preseed-tools/scripts/domain.py --list-domains`
- Direct owner anchors (works even standalone): `.agents/skills/preseed-tools/scripts/domain.py DOMAIN paths`
- Scoped literal search / inventory: `domain.py DOMAIN find SYMBOL --group GROUP [-n]` or `domain.py DOMAIN owners --group GROUP --list`
- Optional explicit-file checks: `source_check.py FILE...`, `source_format.py [--write] FILE...`, `skill_check.py SKILL...`

## Core Invariants & Best Practices

- Read known paths directly before running discovery; narrow broad scopes with `--group` and `--path`.
- Optional checks/formatters accept explicit authored paths only, use `.build/validation/bin` and private `.build/validation/tmp` (after sourcing `git-work-task`'s `session.sh`), and never act as publication gates. `source_check.py` also enforces pure-data `.tmpl` malformed placeholder fragment checks (`__INSTALLER_` / `__THEME_`), Waybar 0.16+ `box:hover > #custom-*` CSS selector guards, and `modules/battery.tmpl` `"cursor": true` verification. Do not install tools, run `--all` / whole-tree lint as an agent, or execute any script under `tools/`.
- `skill_check.py` enforces portable frontmatter (`name`, `description`), distinct 25–64-char `agents/metadata.yaml` descriptions, internal-only Markdown links (rejecting cross-skill `../` links), `git-work-task.json` schema and cross-bundle equality, Python AST, Dash syntax, 500 KB standalone bundle budget, and zero cache/bytecode/OS junk files.
- Edit `tools/` and test suites strictly as source; leave execution and generated-product refresh to the operator.

## References & Related Skills

Read [commands and groups](references/development-commands.md) for all domain names (including `web-apps`, `web-apps-runtime`, `web-apps-manager`) and checker flags, and [operator validation](references/user-validation.md) for operator handoff procedures only. Pair with `git-work-task` for Git initialization, session export, and checkpoints.
