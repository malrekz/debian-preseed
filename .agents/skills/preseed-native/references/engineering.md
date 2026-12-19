# Native ABI, lifecycle and authored publication

Pair with `preseed-nim` for implementation/flags and `preseed-gtk4` for presentation; [event-first lifecycle](event-driven.md) is the common reactor and readiness contract. Use these references only when their interface changes.

## FFI and lifecycle

Match C widths, signedness, calling convention, struct layouts, varargs promotions and borrowed/owned lifetimes. Use typed zero/one C booleans. Hold backing strings/arrays for synchronous calls; copy across asynchronous ownership boundaries. Release GObject/GVariant/GError, descriptors, sockets, timers, tasks and processes exactly once. No unrelated-thread access to Nim-managed objects or exceptions across C callbacks; clear invalid handles before reentry.

Use explicit absolute executable identity, bounded fixed argv/environment, close-on-exec and exact passed-FD sets, typed messages and validated IPC peers. Direct child owner waits/reaps; never signal an unproven numeric PID or reused group. Bound TERM/KILL escalation, reap and namespace cleanup; distinct not-started, exited, timeout, cancellation and uncertain outcomes. Configured operation/cleanup timeouts are ceilings owned by the unit or helper, not mandatory delays. Firstboot exposes actual startup/shutdown failures. Preserve exact activation/READY order in real systemd units.

## LuaJIT

Optional bounded extension/policy, not a second authority. Do not force it into Nim-only owners. Constrain admitted workers' input, memory, time and capabilities, deny untrusted FFI, process/shell execution, arbitrary IO, network and credentials. Validate results against closed typed schemas; no secret/user-data caches or diagnostics. Bytecode validation alone is not sandbox acceptance.

## Build and operator acceptance

Nim owns trusted runtime, C exact library/kernel ABI. Preserve Debian/vendor runtimes, Waypaper and approved development/build tooling. Do not infer a live interpreted fallback from older native README or retained compiler reference: target-publication.sh fails required native compile instead of accepting an interpreted entrypoint. Inspect actual owner and installed consumer.

Maintain owner-specific authored build manifests, flags, exact source/library closure, target publication and firstboot executable admission for affected suites (Debian Forky exclusively for desktop roles; Trixie for server/shared targets only). No competing recipes or guessed symbols/flags; older interfaces may use reviewed build-time adapters, not unrelated runtime fallbacks. Operator verifies actual toolchain/pkg-config versions, native build diagnostics, GTK ABI, Lua admission/limits/teardown, deterministic fixtures and isolated startup/shutdown. No agent build, test, compiler or bytecode execution.
