## Bounded, indexed deadline queue for the single calendar state owner.
## Derived in-memory index only: taking a due entry is not delivery admission.
## No clock reads, timers, storage writes, network calls or child processes.
import std/[options, tables]
import ./identity

const
  MaxDueEntries* = 4096
  MaxDueBatch* = 64
  MaxDueKeyBytes* = 16512

type
  DueEntry* = object
    key*: DeliveryKey
    dueUnixSeconds*: int64
    revision*: Revision
  DueQueue* = object
    heap: seq[DueEntry]
    positions: Table[string, int]

proc invalid() {.noreturn.} =
  raise newException(ValueError, "invalid calendar deadline queue operation")

proc validate(entry: DueEntry) =
  let key = string(entry.key)
  if key.len < 1 or key.len > MaxDueKeyBytes or entry.dueUnixSeconds < 0 or
      int64(entry.revision) < 0:
    invalid()

proc earlier(a, b: DueEntry): bool =
  a.dueUnixSeconds < b.dueUnixSeconds or
    (a.dueUnixSeconds == b.dueUnixSeconds and string(a.key) < string(b.key))

proc len*(queue: DueQueue): int = queue.heap.len

proc exchange(queue: var DueQueue; a, b: int) =
  swap(queue.heap[a], queue.heap[b])
  queue.positions[string(queue.heap[a].key)] = a
  queue.positions[string(queue.heap[b].key)] = b

proc rise(queue: var DueQueue; start: int) =
  var child = start
  while child > 0:
    let parent = (child - 1) div 2
    if not earlier(queue.heap[child], queue.heap[parent]): break
    queue.exchange(child, parent)
    child = parent

proc sink(queue: var DueQueue; start: int) =
  var parent = start
  while true:
    let left = parent * 2 + 1
    if left >= queue.heap.len: break
    let right = left + 1
    var child = left
    if right < queue.heap.len and earlier(queue.heap[right], queue.heap[left]):
      child = right
    if not earlier(queue.heap[child], queue.heap[parent]): break
    queue.exchange(parent, child)
    parent = child

proc repair(queue: var DueQueue; index: int) =
  if index > 0 and earlier(queue.heap[index], queue.heap[(index - 1) div 2]):
    queue.rise(index)
  else:
    queue.sink(index)

proc upsert*(queue: var DueQueue; entry: DueEntry): bool =
  ## The durable coordinator supplies canonical delivery keys and revisions.
  ## Same revision with differing time is a conflict, not an implicit edit.
  validate(entry)
  let key = string(entry.key)
  if queue.positions.hasKey(key):
    let index = queue.positions[key]
    let old = queue.heap[index]
    if int64(entry.revision) < int64(old.revision): return false
    if int64(entry.revision) == int64(old.revision):
      if entry.dueUnixSeconds != old.dueUnixSeconds: invalid()
      return false
    queue.heap[index] = entry
    queue.repair(index)
  else:
    if queue.heap.len >= MaxDueEntries: invalid()
    let index = queue.heap.len
    queue.heap.add(entry)
    queue.positions[key] = index
    queue.rise(index)
  true

proc removeAt(queue: var DueQueue; index: int): DueEntry =
  result = queue.heap[index]
  queue.positions.del(string(result.key))
  let last = queue.heap.high
  if index != last:
    queue.heap[index] = queue.heap[last]
    queue.positions[string(queue.heap[index].key)] = index
  queue.heap.setLen(last)
  if index < queue.heap.len: queue.repair(index)

proc cancel*(queue: var DueQueue; key: DeliveryKey; expected: Revision): bool =
  let raw = string(key)
  if not queue.positions.hasKey(raw): return false
  let index = queue.positions[raw]
  if int64(queue.heap[index].revision) != int64(expected): return false
  discard queue.removeAt(index)
  true

proc nextDue*(queue: DueQueue): Option[DueEntry] =
  if queue.heap.len == 0: none(DueEntry) else: some(queue.heap[0])

proc takeDue*(queue: var DueQueue; nowUnixSeconds: int64;
              limit = MaxDueBatch): seq[DueEntry] =
  ## Work for one event-loop turn only. Before dispatch, reload and validate
  ## durable state, commit the reservation, and reinsert eligible deferrals.
  ## Rebuild this index from authoritative rows after restart, never replay
  ## a removed entry merely because its deadline has elapsed.
  if nowUnixSeconds < 0 or limit < 1 or limit > MaxDueBatch: invalid()
  while queue.heap.len > 0 and result.len < limit and
      queue.heap[0].dueUnixSeconds <= nowUnixSeconds:
    result.add(queue.removeAt(0))

proc nextDelayMillis*(queue: DueQueue; nowUnixSeconds: int64;
                      maxWaitMillis: int64): Option[int64] =
  ## Relative sleep hint only. The event-loop owner must rearm when state,
  ## realtime clock, timezone, resume or provider readiness changes.
  if nowUnixSeconds < 0 or maxWaitMillis <= 0: invalid()
  if queue.heap.len == 0: return none(int64)
  let due = queue.heap[0].dueUnixSeconds
  if due <= nowUnixSeconds: return some(0'i64)
  let seconds = due - nowUnixSeconds
  if seconds > maxWaitMillis div 1000:
    return some(maxWaitMillis)
  some(seconds * 1000)
