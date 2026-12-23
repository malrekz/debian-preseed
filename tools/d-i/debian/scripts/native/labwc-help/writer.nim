## Pure latest-intent protocol. All transitions have one owner.
## The I/O worker receives an immutable snapshot, never this coordinator.
type
  SaveOutcome* = enum saveCommitted, saveUnchanged, saveBusy, savePrecommitFailure,
    saveConflict, saveRejected, saveUnknown
  Snapshot* = object
    generation*: uint64
    bytes*: string
  Writer* = object
    desired, inFlight: Snapshot
    committed: string
    committedKnown, active, stopped, closing: bool
    nextGeneration, acknowledged*: uint64
    outcome*: SaveOutcome

const MaxStateBytes* = 64 * 1024

func newWriter*(observed: string): Writer =
  ## Call only after a successful private-state read, including known absence.
  Writer(committed: observed, committedKnown: true, outcome: saveUnchanged)

func desiredGeneration*(w: Writer): uint64 = w.desired.generation
func writing*(w: Writer): bool = w.active
func blocked*(w: Writer): bool = w.stopped

proc reconcile(w: var Writer) =
  if not w.active and not w.stopped and w.committedKnown and
      w.desired.generation != 0 and w.desired.bytes == w.committed:
    w.acknowledged = w.desired.generation
    w.outcome = saveUnchanged

proc submit*(w: var Writer; bytes: sink string): bool =
  if w.closing or w.stopped or not w.committedKnown or bytes.len == 0 or
      bytes.len > MaxStateBytes or w.nextGeneration == high(uint64): return false
  inc w.nextGeneration
  # Replace desired FIRST, even if it equals an older active/durable snapshot.
  w.desired = Snapshot(generation: w.nextGeneration, bytes: move(bytes))
  w.reconcile()
  true

proc beginSave*(w: var Writer; snapshot: var Snapshot; expected: var string): bool =
  if w.active or w.stopped or not w.committedKnown: return false
  w.reconcile()
  if w.desired.generation == 0 or w.acknowledged == w.desired.generation: return false
  w.inFlight = w.desired
  w.active = true
  snapshot = w.inFlight
  expected = w.committed
  true

proc complete*(w: var Writer; generation: uint64; outcome: SaveOutcome): bool =
  if not w.active or generation != w.inFlight.generation: return false
  w.active = false
  w.outcome = outcome
  case outcome
  of saveCommitted, saveUnchanged:
    w.committed = move(w.inFlight.bytes)
    w.committedKnown = true
    w.acknowledged = generation
    w.reconcile()
  of saveBusy, savePrecommitFailure:
    # The committed bytes did not change. If the newest intent returned to
    # those bytes, acknowledge it immediately instead of consuming a retry
    # or reporting a false durability failure when the retry budget expires.
    w.reconcile()
  of saveConflict, saveRejected, saveUnknown:
    w.stopped = true
    w.committedKnown = false
  w.inFlight = Snapshot()
  true

proc failTransport*(w: var Writer) =
  ## A missing or malformed acknowledgement does not prove that the write
  ## failed before publication. Invalidate the observed identity and prevent
  ## replay even if the latest intent equals the old bytes.
  if w.active:
    discard w.complete(w.inFlight.generation, saveUnknown)
  else:
    w.stopped = true
    w.committedKnown = false
    w.outcome = saveUnknown

proc close*(w: var Writer) =
  w.closing = true

func settled*(w: Writer): bool =
  not w.active and (w.stopped or w.desired.generation == w.acknowledged)
