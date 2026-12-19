---
name: preseed-security
description: Change enforcing AppArmor profiles, narrow privilege transitions, exact peer/FD/device authorization, credential secrecy, or transactional recovery trust boundaries.
---

## Scope & Applicability

Use for AppArmor confinement, privilege/NNP transitions, authorization checks, credential isolation, active-seat device admission, and transactional publication/rollback trust boundaries. **Desktop confinement targets Debian Forky desktop roles exclusively** (never Trixie desktop roles); common/server security units follow their declared suite manifests.

## Primary Owners

- Confinement & audit: `d-i/debian/hooks/target/etc/apparmor.d/` (including `desktop/web-apps.tmpl`, `desktop/app-veth.tmpl`, `desktop/desktop-wrappers.tmpl`, `desktop/labwc-session`, `common/hardware-tuning`) and `etc/audit/`.
- Native security & IPC: `d-i/debian/scripts/native/{security,ipc}/`.
- Firstboot & late hardening: `d-i/debian/scripts/{firstboot,late,common}/`.

## Core Invariants & Best Practices

- Enforce least privilege: exact executable mappings, profile transitions, loader/config reads, same-UID sockets, D-Bus peers, child-domain hardening, and deliberate denials. Never treat a diagnostic log as authorization, widen wildcards/capabilities, switch to complain mode, or bypass NNP globally.
- Bind exact candidate/lock/identity (`pidfd`, `SO_PEERPIDFD`/`SO_PEERCRED`/`SO_PEERSEC`, `openat2` no-symlink) to durable publication, atomic reload, rollback, and bounded cleanup. Retain private recovery material when outcomes are uncertain; never blindly retry uncertain mutations or delete foreign state.
- Keep same-UID mutable desktop data outside privileged import authority; keep secrets out of command arguments, diagnostics, and public caches; distinguish content hashes, vendor signatures, and local repository signing accurately.
- Never load AppArmor policy, inspect host credentials/services, or execute runtime qualification as an agent.

## References & Related Skills

Read [authority and recovery](references/authority.md) for confinement, concurrency, recovery, and device rules. Pair with `preseed-native` for event-first deadlines/cancellation, `preseed-web-apps-runtime` for WPE web-app confinement, `preseed-tools` for domain discovery (`security`), and `git-work-task` for checkpoints.
