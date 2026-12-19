---
name: preseed-calendar
description: Change Debian Forky desktop native calendar Events, Tasks, Reminders, CalDAV/DAV sync, recurrence, timezone handling, local scheduling, or calendar account/popup integration.
---

## Scope & Applicability

Use for calendar domain logic, DAV client/protocol, local journal/store, recurrence/timezone math, deadline scheduling, and calendar credential/popup coordination. **Targets Debian Forky desktop roles (`desktop/{base,medium,full}`) exclusively** — never target or adapt Trixie desktop roles.

## Primary Owners

- Native calendar core & build manifest: `d-i/debian/scripts/native/calendar/` (`build-inputs.tsv`, DAV, journal, scheduler, coordinator, popup projection).
- Provisioning & units: `d-i/debian/scripts/desktop/{calendar-install.py,calendar-native-provision.py,components/calendar.sh}` and `d-i/debian/hooks/target/etc/skel-desktop/.config/{labwc-calendar-popup/,systemd/user/labwc-calendar-*}`.

Inspect live modules and unit files directly before editing.

## Core Invariants & Best Practices

- Keep local vs remote DAV account and resource identity strictly separated (selected calendar, UID/ETag, conditional create/update/delete, confirmed series mutations, unknown-outcome journal recovery). Report unsupported recurrence honestly; never destructively replace entries.
- Separate UI presentation, network/DAV transport, secret/credential storage, and coordinator ownership; preserve vendor Calix/Agenda contracts.
- Event-first scheduling: indexed deadlines (`scheduler.nim`), real descriptor multiplexing (`coordinator_loop.nim`), and absolute realtime `timerfd` (`schedule_wake.nim`) disarmed when idle and recalculated on clock jump/resume. Never add periodic empty-queue refreshes or schedule scans.
- Distinguish replaceable reads from noncoalescible writes; cancel obsolete work cleanly and preserve mutation receipts. Do not run builds, compilers, or tests.

## References & Related Skills

Read [calendar owner contracts](references/owner.md) and use the [operation checklist](assets/templates/change-checklist.md) for new operations. Pair with `preseed-gtk4` for ordinary calendar windows, `preseed-gtk4-layer-shell` for the clock popup overlay, `preseed-waybar` for clock click integration, `preseed-native` for event-first reactor patterns, `preseed-tools` for domain discovery (`calendar`), and `git-work-task` for checkpoints.
