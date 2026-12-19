---
name: preseed-storage
description: Change disk partitioning, Btrfs subvolume topology, snapshot-first offline personal recovery, boot/PARTUUID rebinding, swap fallback, or event-driven ZRAM ownership.
---

## Scope & Applicability

Use for partman layouts, Btrfs snapshot-first personal recovery, offline/prefer-offline capture and restore, boot/crypto/mount identity rebinding, swap fallback, and ZRAM controller/maintenance. Applies across Forky desktop/server and Trixie server/legacy recovery contracts (cross-suite personal recovery restores the captured OS independently of installer suite).

## Primary Owners

- Partitioning & recovery scripts: `d-i/debian/scripts/partman/`, `d-i/debian/scripts/preseed/personal-recovery.sh`, `d-i/debian/scripts/common/modules/offline-*`, and `d-i/debian/scripts/late/zram-swap.sh`.
- Native ZRAM owner: `d-i/debian/scripts/native/zram-*.nim` and `d-i/debian/hosts/installer/zram.env`.

## Core Invariants & Best Practices

- Snapshot-first in `prefer-offline` and `offline`: prefer a verified complete private personal image before public caches or destructive partitioning. Index by registered physical host/account/topology (independent of suite/class/CPU) and restore captured OS, packages, nested Btrfs subvolumes, and metadata without fresh provisioning.
- Rebind only necessary device/crypto/mount/boot/ZRAM identities; publish verified captures atomically while retaining the prior known-good generation. Fall back only on a genuine unpinned miss; offline stays disconnected, and a failed selected recovery never silently clean-installs.
- Keep public cache and private checkpoint trust boundaries separate, exclude internal disks, resolve exact `PARTUUID`s, and keep `swap-fallback.conf` owned by the shared storage foundation.
- Preserve ZRAM PSI/control/deadline events, deliberate maintenance dwell, encrypted backing identity, wear accounting, and unchanged-state checkpoint suppression; no new periodic sampler. Never run partition/mount/block commands or tests.

## References & Related Skills

Read [recovery/ZRAM contracts](references/recovery.md) for capture/restore, miss/failure, and ZRAM details. Pair with `preseed-native` for event-first deadline/lifecycle patterns, `preseed-installer` for d-i phase/BusyBox rules, `preseed-tools` for domain discovery (`storage`), and `git-work-task` for checkpoints.
