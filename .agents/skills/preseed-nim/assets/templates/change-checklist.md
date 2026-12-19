# Inert Nim change checklist

Use only for the affected existing owner. Substitute real checked source names; do not install, execute or render this template.

## Small source ownership patterns

```nim
# Existing exported typed result contract from core/child_process.nim;
# import/use it, do not redeclare it:
type
  ChildKind* = enum childExited, childSpawnFailed, childTimedOut, childCancelled,
                    childWaitFailed, childCleanupUncertain
# For an acquired resource, keep one owner and defer its exact release;
# do not close a borrowed FD from the deadline helper.
```

An actual authored build-input row pattern (tabs; substitute only real owner kind/source/staged module):
```text
calendar-coordinator	scripts/native/calendar/coordinator_loop.nim	calendar/coordinator_loop.nim
```

- [ ] Read the real procedure/header, use actual C widths and callback convention; no arbitrary foreign pointer or ownership transfer.
- [ ] Keep absolute deadline and bounded queue; cancel/reap/release exact objects on every path.
- [ ] Add owner manifest row, native publication, consumer and affected fixture; no generation or compiler execution.
