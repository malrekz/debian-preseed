---
name: preseed-nim
description: Implement Nim procedures, typed C FFI, ARC/ORC memory and FD/child ownership, bounded deadlines, and authored build-inputs.tsv closure across native components.
---

## Scope & Applicability

Use for Nim implementation, C FFI wrappers, deterministic resource/FD/child ownership, and `build-inputs.tsv` wiring. **Desktop native targets are Debian Forky exclusively** (never Trixie desktop roles); server/common native helpers follow their declared suite manifests. For cross-language IPC/architecture policy, pair with `preseed-native`.

## Primary Owners

- Shared native core primitives: `d-i/debian/scripts/native/core/{deadlines.nim,child_process.nim,descriptors.nim}`.
- Build manifests & publication: owner `build-inputs.tsv` files (`calendar/`, `labwc-appearance/`, `labwc-help/`, `web-apps/`), `d-i/debian/scripts/common/modules/target-publication.sh`, and `tools/native_build_plan.py` (source only).

## Core Invariants & Best Practices

- Reuse `core/deadlines.nim`, `core/child_process.nim`, `core/descriptors.nim`, and typed IPC before inventing a new runner or reactor.
- Preserve the live suite toolchain, ABI, owner-specific ARC/ORC mode, overflow/bounds/assertion checks, threading, optimization, and library closure declared in active manifests and `target-publication.sh` (never assume fixed compiler/GTK/Nim versions or add speculative flags/casts/suppressions).
- Match C-sized types (`cint`/`cuint`/`csize_t`), real header structs, `cdecl` calling conventions, and borrowed vs owned lifetimes. Use narrow `defer`/`finally` for owned resources, preserve distinct failure/cancelled/unknown outcomes, avoid shells for native ownership, and never let Nim exceptions cross C callbacks.
- Connect new or moved modules through their actual `build-inputs.tsv`, `target-publication.sh`, entrypoint, AppArmor profile, and fixture; never compile or run `nim check` or tests.

## References & Related Skills

Read [implementation patterns](references/owner.md) and use the [integration template](assets/templates/change-checklist.md) for new owners. Pair with `preseed-native` for cross-language IPC and event-first reactor patterns, `preseed-tools` for domain discovery (`nim`), and `git-work-task` for checkpoints.
