# Regression source ownership

## Ownership and skill
- Select the actual tested production owner and existing fixture family (including `preseed-web-apps*` for `test_webapp_*.py` and `fixtures/web-apps/`); tests are authored source only.

## Requirements
- Desktop regression suites target Debian Forky desktop roles; keep server/shared suites aligned with their declared suites.
- Author deterministic relevant success, error, cancel, recovery, isolation, identity, and lifecycle cases against real interfaces. Preserve fixture identities, source membership, and applicable suite/toolchain constraints.
- No host services/devices/credentials or ambient network/install dependencies. Never delete, skip, or weaken unrelated checks to manufacture a pass.

## Change closure
- Align changed expectations only with intentional production contract changes; report unexecuted fixtures as deferred operator verification, not proven behavior.
