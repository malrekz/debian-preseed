# Scoped development commands

From repository root, prefix script commands with `/usr/bin/python3 -I -B`. Initialize Git and source `git-work-task`'s `scripts/session.sh` as documented in `git-work-task`; for read-only local checks source it without Git init. No dependency installation; no builds, tests, generation or runtime execution.

## Select the smallest useful operation

- Known path: read/edit directly; do not inventory first.
- Unknown path: `.agents/skills/git-work-task/scripts/git_work.py search -F SYMBOL OWNER_PATH` (add `-n` for lines), or domain group search below.
- Publish with `git-work-task`. Optional checks are never publication gates.

## Domain helper

Use `.agents/skills/preseed-tools/scripts/domain.py DOMAIN COMMAND`. Domains: `apps`, `apt`, `desktop`, `installer`, `native`, `network`, `security`, `storage`; focused: `labwc`, `waybar`, `crystal-dock`, `fuzzel`, `gtk4`, `gtk4-layer-shell`, `nim`, `calendar`, `appearance`, `hardware`, `web-apps`, `web-apps-runtime`, `web-apps-manager`. Existing `preseed-DOMAIN/scripts/work.py COMMAND` wrappers remain compatible in-repo and fail cleanly when `preseed-tools` is absent; use the shared command for newer leaves. Inspect live script imports/docstrings for exact Python interpreter requirements (`tomllib` requires stdlib support).

| Command | Result |
|---|---|
| `--list-domains` | List all configured domains and their owner groups (works standalone) |
| `--help` | Commands and group names |
| `paths [--group GROUP]` | Direct configured owner anchors, no inventory scan (works standalone) |
| `owners [--group GROUP] [--list]` | Counts; list requires group |
| `changed [--group GROUP] [--list]` | Unpublished paths/counts |
| `find SYMBOL --group GROUP [-n]` | Literal search, paths by default |
| `check FILE...` | Scoped source check |
| `format [--write] FILE...` | Scoped formatter, check-only by default |

Leaf groups are owner, target (where applicable), publication and fixtures. One file may belong to multiple groups; total files count unique paths, group counts are memberships; combined lists show each path once with its selected groups. Parent domains enumerate the requested groups' candidate roots rather than all roots. `--path` intersects those roots; an unrelated path returns no candidates without scanning the checkout. The map is a candidate selector, not proof of installed ownership. Git grep uses the same protected, Git-visible eligible paths as direct search. Oversized scopes return an actionable error; narrow `--path`, not a false no-match. Display paging drains full Git output to retain exit/error evidence; it does not cap total native processing. Discovery supports `--path OWNER_PATH`, `--limit N`, `--offset N`, `--chars N`; repeat --group up to three times. Defaults are bounded. Do not read all pages unless the task needs them.

## Source checks

Approved optional tools (`busybox`, `shellcheck`, `luajit`, `shfmt`, `clang-format`, `ruff`) are resolved individually from `.build/validation/bin` or fixed system `/usr/bin:/bin`; Bash and Dash use the fixed system path. No PATH changes. External checks/formatters independently verify the ignored, untracked validation storage contract and the qualified private `.build/validation/tmp`, passing it as TMPDIR, TEMP and TMP (even if a shell session is not shared). Pure data parsers do not need scratch. Missing or unsafe preparation is nonzero, not a reason to provision tools or use a system temp directory.

`.agents/skills/preseed-tools/scripts/source_check.py [OPTIONS] FILE...`

- Default: Bash/Dash/BusyBox syntax, error-level ShellCheck, Python AST, LuaJIT text parsing, JSON/YAML/TOML/XML.
- `--syntax-only`: skip shell lint. `--lint-level warning`: stricter ShellCheck. `--python-lint`: optional isolated Ruff Pyflakes checks.
- `--text-only`: UTF-8/whitespace/conflict-marker lint; `--text-fallback`: use text lint only for otherwise unsupported types. Neither proves Nim/C/AppArmor syntax or semantics.
- Silent on success. Explicit unchecked files exit 2; failures exit 1. `--summary` gives counts. `--all` is manual user/CI only.
- Source selection reuses Git Work Task's bounded inventory and ignore rules; manual catalog-wide checks keep a bounded worker queue. Private, ignored, generated, nonregular and unsupported files are refused or reported; unresolved templates/DTD handling remains deferred. Missing tools are not installed.

## Formatting

`.agents/skills/preseed-tools/scripts/source_format.py [--write] FILE...`

Check-only by default. shfmt (shell), clang-format (C), Ruff (Python), stdin with fixed options, no repo plugins/config/cache, no include sorting. `--write` replaces explicitly selected files only, requiring private same-filesystem `.build/validation/tmp` scratch (temporary creation and replacement are directory-descriptor anchored); refuses templates, restricted env data and special file metadata. Review edits. No whole-tree sweeps. Success is silent; `--summary` is optional.

`git_work.py check FILE...` performs quiet tracked/staged whitespace/conflict-marker lint. Configured Git filters and untracked paths are refused; use explicit source text lint instead.

## Skill bundle lint

`.agents/skills/preseed-tools/scripts/skill_check.py SKILL [SKILL ...]` checks named bundles' frontmatter, portable `agents/metadata.yaml` (exact interface fields and distinct 25–64-character short descriptions within the selected bundles), bundled `git-work-task.json` policy schema and cross-bundle equality (required in `git-work-task` and `preseed-tools`), Git-visible internal-only Markdown links (rejecting cross-skill `../` links), Python script and fixture ASTs, Dash helper syntax, and recognized inert UTF-8 LF resources and text templates (no reserved renderer tokens or mandatory script) without executing the scripts. Silent on success; `--summary` is optional. Prepared PyYAML is required. `--all` is user/CI only; the existing manual CI job checks the catalog. This is a local structure lint, not proof of effective client skill discovery or runtime behavior.

## Operator-only helper fixtures

With prepared private `TMPDIR` and PyYAML, the operator may run the [helper contracts](../tests/test_helpers.py) and [owner-map fixtures](../tests/test_owner_map.py):

```sh
/usr/bin/python3 -I -B .agents/skills/preseed-tools/tests/test_helpers.py
/usr/bin/python3 -I -B .agents/skills/preseed-tools/tests/test_owner_map.py
```

These cover group routing, narrowing, qualifying Git delegates, validation storage and tool environment, skill metadata and inert resources, and whether every configured owner anchor and parent candidate rule remains aligned with the actual Git-visible source. The second fixture performs a full tracked source inventory. Agents author fixture source only; never execute it.
