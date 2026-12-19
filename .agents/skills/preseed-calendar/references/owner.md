# Calendar source contracts

## Domain and boundaries

`d-i/debian/scripts/native/calendar/` holds DAV protocol/client, journal/store, recurrence/local-time/credentials, coordinator, popup projection and `build-inputs.tsv`. `d-i/debian/scripts/desktop/{calendar-install.py,calendar-native-provision.py,components/calendar.sh}` publishes the real owners; corresponding user units under `d-i/debian/hooks/target/etc/skel-desktop/.config/systemd/user/` (`labwc-calendar-*`) bind the real entrypoints. Keep remote DAV account/resource and local identities distinct including selected calendar, UID/ETag, conditional create/update/delete, confirmed series changes, unknown completion and recovery. Preserve event start/end, task start/due, recurrence, timezone exceptions, description/location, alarms and local reminder delivery; no destructive substitution. Preserve vendor Calix/Agenda contracts.

UI has model/presentation only; credential owner handles secrets and DAV owner owns network. Ordinary GTK4 windows and popup layer roles follow their respective skills; clock fixed action is separate from native menu.

## Scheduling and regression

Inspect `scheduler.nim`, `coordinator_loop.nim`, and `schedule_wake.nim` for bounded indexed deadlines, multiplexed descriptors (listener, cancellation, sound/readiness, linked workers), and absolute realtime `timerfd` handling (`TFD_TIMER_ABSTIME|TFD_TIMER_CANCEL_ON_SET` or current live equivalent). Disarm empty queues, recalculate on clock jump/resume, wait for the earliest pending operation, and avoid periodic empty refreshes. Cancel before executing new work; preserve noncoalescible writes and journal receipts rather than adding a competing scheduler.

Locate matching deterministic fixtures under `d-i/debian/tests/` (`fixtures/calendar-native-*.nim` and `*calendar*` test modules) and author affected cases without executing them.
