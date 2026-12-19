# Operator-operated source tooling

## Ownership and skill
- Use preseed-tools; start at the actual tool, callers, source inputs/outputs and relevant fixtures. [Operator validation](../.agents/skills/preseed-tools/references/user-validation.md) is handoff only.

## Requirements
- Never execute/import/delegate to tools/ scripts, including dry runs, copied or isolated workarounds. Optional prepared external data-only parsing of explicit files, no project execution.
- Preserve validation strength, trust/isolation and fail-closed behavior; separate pure generation from validation/runtime. Maintain exact membership/deterministic outputs; no forged generated results or weakened fixtures.

## Change closure
- Update affected callers, fixture source and operator docs for changed contracts.
