---
name: preseed-native
description: Maintain cross-language native ABI, C/Nim FFI, typed IPC, process/FD lifecycle, event-first reactors, LuaJIT literal policy boundaries, and authored native publication.
---

## Scope & Applicability

Use for cross-language C/Nim boundaries, typed IPC protocols, child/FD/signal supervision, event-first reactor design, and shared native publication contracts. **Desktop native owners target Debian Forky exclusively** (never Trixie desktop roles); server/common native helpers follow their declared suite manifests. For Nim-specific idioms/flags, select `preseed-nim`; for domain behavior, select the owning subsystem skill.

## Primary Owners

- Shared native core & IPC: `d-i/debian/scripts/native/{core,ipc,entrypoints,session,adapters}/`.
- Publication & build metadata: `d-i/debian/scripts/common/modules/target-publication.sh`, `d-i/debian/scripts/native/build-waybar-run.py`, `tools/native_*.py`, and owner `build-inputs.tsv` manifests.

## Core Invariants & Best Practices

- Keep trusted runtime in compiled Nim, narrow C strictly for kernel/library ABI, and LuaJIT strictly for bounded literal policy/extensions (never a second authority or untrusted FFI/IO). Required native builds fail closed; never revive retired Python/Perl runtimes.
- Match exact C widths, signedness, calling conventions, borrowed/owned lifetimes, peer/FD/process identities, absolute executables, and bounded argv/messages/queues. Release every resource exactly once; never propagate Nim exceptions across C callbacks or blindly retry unknown mutation outcomes.
- Follow [event-first lifecycle](references/event-driven.md): real kernel/toolkit notifiers, subscribe-before-snapshot, one-shot monotonic deadlines disarmed on completion, explicit cancellation, no-op suppression, and zero healthy-idle polling or service churn.
- Keep build manifests, target publication, systemd units, AppArmor profiles, and fixtures synchronized; never run compilers, Nim check, or tests.

## References & Related Skills

Read [event-first lifecycle](references/event-driven.md) for reactor/hot-path contracts and [native ABI, LuaJIT and publication](references/engineering.md) for cross-language boundaries. Pair with `preseed-nim`, `preseed-web-apps-runtime`, `preseed-gtk4`, `preseed-tools` (`native`), and `git-work-task` as needed.
