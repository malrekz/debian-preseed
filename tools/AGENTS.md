# Operator-Operated Source Tooling

## Scope and entrypoints
- `tools/` owns operator-run release building (`build.py`, `class_compiler.py`, `publication.py`, `release_pointer.py`, `release_audit.py`), profile/theme generation (`profile.py`, `themes.py`), validation and static linting (`validate.py`, `post_change_check.py`, `validate_placeholder_registry.py`, `isolation.py`, `check_*.py`), host native compile matrix (`nim_compile_test.py`, `native_build_plan.py`, `native_compile_matrix.py`), and tooling unit tests (`tools/tests/`).
- Operator entrypoints are exposed via root `Makefile`.

## Requirements
- Agents must **never** execute, import, or delegate to scripts under `tools/` (including dry runs, copied scripts, or isolated workarounds). Only explicitly scoped syntax-only parsing of modified files as data (e.g., `python3 -m py_compile <file.py>`, `sh -n <file.sh>`) is allowed.
- Preserve validation strictness, test isolation (`isolation.py`), and fail-closed checks; keep pure generation separate from validation/runtime logic. Maintain exact membership and deterministic outputs—never forge generated artifacts or weaken fixtures.

## Change closure
- Update affected callers, fixture sources, and operator documentation for changed contracts.
- **Production code is authoritative:** align all affected tests and fixtures under `tools/tests/` and `d-i/debian/tests/` to the codebase in the same task without weakening production checks or security invariants.
