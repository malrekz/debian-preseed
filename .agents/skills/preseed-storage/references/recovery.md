# Complete personal recovery

Use the relevant section; root execution policy applies.

## Snapshot-first admission and captured state

The host profile identifies one registered physical computer. Full personal
recovery is a separate installation lifecycle, not a package cache or a
fresh install followed by an import. These are runtime implementation requirements and user acceptance properties, not instructions to execute them or claims that an untested revision satisfies them.

- Both `prefer-offline` and `offline` must discover and prefer a usable
  complete personal checkpoint before public package, artifact, bootstrap,
  Python or compiler-cache qualification and before destructive partitioning.
  Do not make a full personal recovery depend on a public replay inventory,
  a matching boot-medium label, current archive availability, an online
  connection or a cold-install package plan. Do not require strict public
  replay simply because the requested mode is offline.
- Index the personal checkpoint by its registered host profile and verified
  compatible account, architecture and persistent role topology. A changed
  Debian suite/codename, release, installer version, class/package selection
  or reported CPU flags is not a different computer. Restore the operating
  system actually captured, irrespective of the selected installer suite
  (including both Trixie-to-Forky and Forky-to-Trixie installer combinations).
  Preserve supported historical records and do not add a suite-equality
  requirement to personal-image admission. Validate the captured operating
  system's own metadata and usable boot contract instead.
- Capture the complete configured system after successful final installation:
  installed package database, persistent system and account files, native
  applications, credentials and settings within the authorized private
  boundary, every selected persistent filesystem/role, nested Btrfs
  subvolumes, snapshot relationships, read-only flags, quota topology and
  required metadata. Do not confuse a public debootstrap image, package
  cohort or desktop asset cache with this complete private checkpoint.
  Preserve modes, ownership, ACLs, xattrs, links and sparse data. Keep
  temporary mounts, installer scratch and secrets out of public caches.
- Validate the selected private medium, owner/account/layout, complete
  generation, associated inventory, stream length and digest. Pin the exact
  generation before destructive operations. Publish new verified captures
  atomically, retain the previous known-good generation, and never replace a
  valid snapshot with a partial or failed capture. Protect personal data and
  do not treat a content hash as proof that an untrusted medium is authorized.
## Restore and device rebinding

- On a personal hit, restore and verify the captured package and filesystem
  state, without rerunning current-suite APT, pkgsel, native builds, account
  provisioning, application installation or other destructive reconciliation.
  Rebind only necessary device-specific state: mounts/fstab, encryption
  identifiers, TPM enrollment, ZRAM and swap backing PARTUUIDs, initramfs,
  signed boot chain, ESP and GRUB. Recreate native storage topology and verify
  the final package inventory and bootability. Do not silently downgrade,
  upgrade, erase or replace captured applications and user data.
## Miss, failure and performance

- Prefer-offline may use normal authenticated cache-first/network
  acquisition only on a genuine, unpinned miss. Offline stays disconnected;
  on a genuine miss it may use available validated local installation inputs
  or report their absence before formatting. Never require these fallback
  inputs for a valid complete snapshot. A selected image failing verification,
  incomplete cleanup, or uncertain target mutation is not a cache miss;
  stop with actionable diagnostics rather than silently installing afresh.
- Optimize recovery for direct verified Btrfs receive, native snapshot
  creation, bounded transfers and reuse of validated data; avoid unnecessary
  copies, downloads, compilation, package reconciliation and duplicate
  expensive work. The goal is the fastest complete recovery possible, not a
  fixed duration claim. User acceptance covers capture, latest/previous fallback, both
  installation modes, both cross-suite directions, snapshot-only media,
  corruption, interruption, disk-layout rebind and an actual isolated reboot.
  Preserve the distinct public-cache and private-image trust boundaries.

The shared storage foundation is the only writer of swap-fallback.conf, deriving the raw partition from the frozen partman layout and resolving its PARTUUID before activation. A legacy direct-device spelling is accepted only when proven to be the same block device; use the stable by-partuuid identity thereafter. Retain private recovery material on incomplete cleanup; normal fallback requires a genuine unpinned miss. Keep public cache and private secrets separate. Preserve bounded event-driven supervision; configured operation timeouts are ceilings, not sleeps.

## ZRAM reactor and backing identity

d-i/debian/scripts/native/{zram-controller-owner,zram-controller,zram-maintenance,zram-setup-owner,zram-storage,zram-config,zram-client,zram-native}.nim, late/zram-swap.sh and hosts/installer/zram.env under d-i/debian retain exact device and backing identity. Keep PSI trigger scope distinct from cgroup-specific pressure, existing control/socket/signalfd and absolute deadline fallback; no new generic sampler or periodic daemon. Maintenance dwell is deliberate, not healthy-idle polling. Preserve bounded writeback and lease, encrypted backing identity, wear/accounting, and unchanged-state checkpoint suppression; do not skip actual durability/rollback on mutation. Pair with `preseed-native` for the event-first lifecycle contract and locate matching ZRAM fixtures under `d-i/debian/tests/` (`*zram*`). Preserve real setup/activation and failure-closed boundaries.
