# Selected-Disk and Partition Ownership

## Scope and entrypoints
- `d-i/debian/scripts/partman/` (`detect-disk.sh`, `dispatch.sh`, `select-recipe.sh`) and `d-i/debian/hooks/installer/partman/` (`early.sh`, `btrfs-early.sh`, `f2fs-early.sh`, `layout-option.sh`, `f2fs-backend/`, `finish.d/`) own physical disk selection and partitioning.
- Layout catalogs live in `d-i/debian/hosts/installer/{btrfs,f2fs,layout,zram}.env`; USB snapshot restore lives in `d-i/debian/scripts/common/modules/usb-artifacts.sh`; native ZRAM owners live in `d-i/debian/scripts/native/zram-*.nim`.

## Requirements
- Preserve selected physical devices, role topology, external/removable media exclusion, stable `PARTUUID` bindings, and BusyBox/d-i portability.
- USB partition snapshot restore (`installer_usb_snapshot_try_restore`) runs after partitioning completes; a missing or mismatched snapshot falls back gracefully to normal online installation, while a restored target preserves fresh `/etc/fstab*` and regenerates host identity and bootloader bindings.
- Preserve nested Btrfs subvolumes, captured metadata, crypto/boot/mount rebinding, separate media exclusion, ZRAM ownership, and layout-owned swap fallback. Never introduce competing authorities, foreign-device mutations, or host partition/mount execution.

## Change closure
- Maintain metadata/identity contracts, failure/rollback evidence, recovery material, and affected regression fixtures (`d-i/debian/tests/test_dynamic_storage_sizing_*.py`, `test_btrfs_locale_boundary.py`, `test_zram_*.py`, `test_initrd_*.py`) together.
- **Production storage and disk-isolation source is authoritative:** align all affected tests and fixtures under `d-i/debian/tests/` and `tools/tests/` to the codebase in the same task without weakening isolation or fail-closed assertions.
