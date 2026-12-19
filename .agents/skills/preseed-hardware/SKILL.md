---
name: preseed-hardware
description: Change Intel/NVIDIA native hardware tuning, host hardware policy, socket-activated broker/worker leases, device admission, or power profiles.
---

## Scope & Applicability

Use for Intel/NVIDIA tuning backends, broker/worker lease management, power profile switching, and host hardware policy. Desktop tuning/UI integration targets **Debian Forky desktop roles exclusively** (never Trixie desktop roles); server/common hardware units follow their declared suite manifests.

## Primary Owners

- Native broker/workers: `d-i/debian/scripts/native/hardware/`, `d-i/debian/scripts/native/hardware-tuning-lease-wait.nim`, `d-i/debian/scripts/native/hardware-tuning-power-profiles.nim`.
- Host profiles & units: `d-i/debian/hosts/profiles/`, `d-i/debian/hooks/target/etc/systemd/common/system/hardware-tuning.service.tmpl`, `d-i/debian/hooks/target/etc/systemd/common/system/hardware-tuning.socket.tmpl`, D-Bus policy, and AppArmor `common/hardware-tuning`.

## Core Invariants & Best Practices

- Preserve socket activation, authenticated bounded queues, lease/`pidfd`/cgroup/peer identity, batched releases (`reconcileNow=false`) followed by one reconcile, strict policy/broker/privileged-worker separation, device-specific capability checks, readback verification, and transactional rollback.
- Preserve `READY`/stop ordering and deliberate configured health deadlines; wait on real events otherwise. Never add a per-device polling daemon, repeated reconciles, or privileged writes inside UI/broker code.
- Keep SCX scheduler selection owned by its Waybar menu unless live policy changes; do not force scheduler or power policy elsewhere.
- Trace AppArmor, D-Bus policy, sleep/autostart/desktop units, native publication, and fixtures together; never execute builds, hardware probes, or tests.

## References & Related Skills

Read [owner contracts](references/owner.md) and use the [operation checklist](assets/templates/change-checklist.md) for new operations. Pair with `preseed-native` for event-first broker/worker lifecycle patterns, `preseed-waybar` for tuning/scheduler menus, `preseed-tools` for domain discovery (`hardware`), and `git-work-task` for checkpoints.
