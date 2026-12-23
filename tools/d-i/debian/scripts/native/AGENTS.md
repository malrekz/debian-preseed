# Native implementation and publication

## Ownership and skill
- Select the actual subsystem (`preseed-labwc`, `preseed-waybar`, `preseed-crystal-dock`, `preseed-fuzzel`, `preseed-gtk4`, `preseed-gtk4-layer-shell`, `preseed-calendar`, `preseed-appearance`, `preseed-hardware`, `preseed-web-apps`, `preseed-web-apps-runtime`, `preseed-web-apps-manager`, `preseed-apps`, `preseed-network`, `preseed-storage`). Use `preseed-nim` for Nim implementation and `preseed-native` for cross-language ABI, IPC, or lifecycle.

## Requirements
- Desktop native components target Debian Forky exclusively; keep server/shared components aligned with their declared suite toolchain and build manifest.
- Keep trusted Nim, narrow C ABI, and optional bounded LuaJIT; preserve declared suite/toolchain, owner flags, library, and source closure.
- Match FFI widths, lifetime, and calling convention; validate typed IPC, exact peer/FD/process identity, and bounded cancellation. Keep GTK main context nonblocking; no competing runtime or unknown-outcome retry.

## Change closure
- Connect owner manifest, entrypoint, target publication, unit/AppArmor, and affected fixture; retire obsolete runtime only after real replacement. Apply the event-first contract for changed readiness/hot paths.
- **Production Native Nim/C source is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase before checkpointing/publication without weakening security or invariant assertions.
