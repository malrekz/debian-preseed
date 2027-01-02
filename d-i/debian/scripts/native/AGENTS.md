# Native Implementation and Publication

## Scope and entrypoints
- `d-i/debian/scripts/native/` owns all 122 Native Nim, C, C++, eBPF, and LuaJIT-embedded owners and shared modules (`core/`, `ipc/`, `session/`, `security/`, `adapters/`, `entrypoints/`, `application/`, `networking/`, `web-apps/`, `calendar/`, `hardware/`, `labwc-appearance/`, `labwc-help/`, `transfer/`, `filen/`).
- Build manifest and compiler driver: `d-i/debian/scripts/native/build-waybar-run.py`.
- Staging and publication closure: `d-i/debian/scripts/common/modules/target-publication.sh` and `d-i/debian/scripts/desktop/components/target-assets.sh`.
- Host compile matrix (operator-only): `tools/nim_compile_test.py`; static Nim/C/LuaJIT lint gates (operator-only): `tools/post_change_check.py`.

## Requirements
- Desktop native components target **Debian Forky desktop exclusively**; keep server/shared native owners compatible with both Forky (GCC 16) and Trixie (GCC 14) toolchains and declared build manifests.
- Keep trusted Nim (`--mm:arc -d:useMalloc`), narrow C ABI, and bounded LuaJIT evaluators (`lua_newstate` allocator caps or `RLIMIT_AS` + seccomp); preserve declared owner flags, library dependencies, and source closures. Never add `-Wno-*` or `-w` warning suppression hacks.
- Use Nim 2.4 value-based `=destroy(x: T)` hooks and non-copyable RAII splits (`FooObj*` + `Foo* = ref FooObj` + `=copy* {.error.}` + `=destroy* {.raises: [].}`) for raw-FD/mmap/handle owners; guard FD closes with `>= 3` and never close borrowed handles.
- Match FFI widths, ownership lifetimes, and calling conventions; validate typed IPC, exact peer/FD/process identity, bounded buffers, and bounded cancellation. Keep GTK main contexts nonblocking; never introduce competing runtimes, busy-polling, or blind retries on unknown mutation outcomes.

## Change closure
- Keep `build-waybar-run.py` (`NATIVE_OWNER_INPUTS`), `target-publication.sh`, `target-assets.sh`, systemd units, AppArmor profiles, and standalone test fixtures synchronized whenever module inputs or interfaces change; retire obsolete runtimes only after integrated replacement.
- **Production Native Nim/C/LuaJIT source is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase in the same task without weakening security or invariant assertions.
