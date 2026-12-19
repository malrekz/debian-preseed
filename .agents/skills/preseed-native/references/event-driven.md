# Event-first lifecycle and hot-path contract

Use only for persistent services, UI/reactors and affected hot paths. Preserve existing behavior; do not remove recovery timers merely to claim no polling.

## Observation and readiness

- Use the existing owner and actual DRM/udev, Wayland, netlink, D-Bus, pidfd/signalfd, socket, inotify or GLib events. Blocking poll/ppoll is event-driven; select poll/epoll/GLib according to real scale/toolkit. Subscribe before snapshot, validate identity and relevant state; distinguish startup ready from process created. Healthy quiescence waits indefinitely when no deadline exists.
- Bound event drains and debounce latency; handle duplicates, bursts, out-of-order and lost observations, reconnect/resume/replacement. Reconcile validated actual state after loss; reject stale generations and replies, old descriptors and invalidated event batches. Prioritize security revocation and cancellation with fairness.
- Coalesce only replaceable reads; never coalesce distinct writes, close, retirement, revocation or mutation receipts. Cancel obsolete work and retain exact completion/unknown-outcome evidence.

## Deadlines and churn

Use one-shot absolute monotonic operation, retry, debounce and cleanup deadlines; choose earliest pending deadline and disarm when unused. Absolute realtime calendars handle clock jumps and suspend. Preserve necessary protocol lease/health, loss-recovery, startup, user countdown and configured hardware sampling; bound work/backoff and stop when no longer needed. No zero-timeout spin or new healthy-idle observer.

Compare effective state, not serials. Deduplicate status, preserve unchanged model/widget/index entries; single-flight read and bounded revision-aware cache; batch real lease/flow/profile changes. Skip identical durable writes and avoid restarting healthy services on presentation-only/no-op changes. Avoid duplicate scans, parse/copy, reloads, forks, fsync and monitoring daemons; retain durability at actual transaction boundaries.

## Ownership and failure

Limit bytes, objects, queues, workers, FDs, memory and work per wakeup; backpressure instead of losing critical events. Absolute operation and separate cleanup budgets; validate exact peer/child/FD and compensate only owned mutations. No signals after identity loss or blind retry of unknown result. Release subscriptions, timer/FD, GObject/GError, GLib sources and work items exactly once; no exceptions across C callbacks or blocking UI. Fail-closed admission and rollback outrank throughput.

Systemd: inspect the real service/socket/path/timer type and activation relation. READY follows actual initialized listener/infrastructure, not process spawn; dependencies must not deadlock readiness. Propagate cancellation, distinguish failed and uncertain cleanup, use existing stop/retirement ownership and avoid new service/restart loops. Keep one owner for readiness/notification and resource release.

## Evidence

Author deterministic idle/no-op, burst/bounded debounce, duplicate/loss/resync, stale generation, simultaneous readiness, timeout/cancel, lost acknowledgement, rollback, queue/fairness and cleanup cases in actual fixture families. No new continuous instrumentation or automatic benchmarks. Operator compares equivalent workload/suite/flags/hardware; measure relevant latency, CPU/wakeups, RSS, allocations/copies, process creation/restarts, durable writes and teardown. No measured improvement claim without evidence.
