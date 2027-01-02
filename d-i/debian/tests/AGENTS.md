# Regression Source Ownership

## Scope and entrypoints
- `d-i/debian/tests/` owns unit/contract test suites (`test_*.py`), shared fixtures (`*_fixture.py`, `fixtures/`), and static codebase auditing (`audit_codebase.py`).
- Every test module enforces host-isolation refusal via `tools/isolation.py` (`require_test_isolation()`). Tests are authored source only and must never be executed by agents.

## Requirements
- Desktop regression suites target **Debian Forky desktop roles**; keep server and shared suites aligned with their declared suites (`forky` / `trixie`).
- Author deterministic success, error, cancellation, recovery, isolation, identity, and lifecycle test cases against real production interfaces. Preserve fixture identities, source membership, and suite/toolchain constraints.
- Never depend on host services, devices, credentials, or ambient network/install state. Never delete, skip, or weaken unrelated checks to manufacture a pass.

## Change closure
- **The codebase is authoritative; tests and fixtures ALWAYS align to the codebase, NEVER vice versa.** Never push weakened security guards or stale APT/runtime expectations into production code to satisfy outdated tests.
- Reconcile all affected tests and fixtures immediately in the same task as every production change while preserving security and invariant assertions. Report unexecuted suites as deferred operator verification, never as proven passes.
