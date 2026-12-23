# Selected-disk and partition ownership

## Ownership and skill
- Use preseed-storage; preseed-installer for changed phase/path boundaries. Start with selected partman owner and frozen layout.

## Requirements
- Preserve selected physical devices, role topology, internal-device exclusion, stable PARTUUID and d-i portability.
- Pin authenticated complete personal recovery before public-cache qualification or destructive partitioning. Identity independent of suite; selected recovery failure never silently clean-installs.
- Preserve nested Btrfs, captured metadata, crypto/boot/mount rebind, separate media, ZRAM and layout-owned swap fallback. No competing authority, foreign-device changes or partition/mount execution.

## Change closure
- Maintain metadata/identity, failure/rollback evidence, recovery material and affected fixtures.
- **Production storage/disk-isolation source is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase before checkpointing/publication without weakening isolation or fail-closed assertions.
