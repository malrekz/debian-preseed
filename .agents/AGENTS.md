# Development skill authoring

## Ownership and skill
- Use `preseed-tools` for shared discovery/lint and `git-work-task` for Git tooling. Bundles are development-only and excluded from runtime payloads.

## Requirements
- Align frontmatter `name` with the directory; keep frontmatter strictly to `name` and `description` (<= 1024 chars, trigger-focused) so each skill folder can be zipped and uploaded standalone to Gemini skills with `SKILL.md` at archive root. Use unique task triggers and distinct 25–64-character `short_description` values in portable `agents/metadata.yaml`.
- Keep actionable local owners, Forky-only desktop applicability (never Trixie desktop roles), non-negotiable invariants, and workflow boundaries in `SKILL.md`; place deeper contracts in focused internal `references/`. Never add cross-skill `../` links (name sibling skills in prose instead).
- Store canonical `git-work-task.json` in `git-work-task/` and keep the identical copy in `preseed-tools/` so both policy-reading skills work standalone; do not duplicate it into skills that do not read it. Keep shared bounded scripts safe when siblings are absent. Retain valid wrapper and sourceable Dash entrypoints; scriptless skills are valid. Add small inert templates only for real repeatable patterns; no executable generators or reserved installer tokens.
- Avoid brittle version pins, fixed file counts, or date-stamped test filenames; direct agents to inspect live owner files, headers, and build manifests. Preserve precise owner/consumer, non-obvious constraints, and resource containment. No duplicate policy or filler resources.

## Change closure
- Update actual routing (`AGENTS.md`, scoped `AGENTS.md`, `preseed.py`, `docs/development-reference-index.md`), metadata, links, and affected fixture source together. Optional named-bundle lint: `/usr/bin/python3 -I -B .agents/skills/preseed-tools/scripts/skill_check.py SKILL`.
