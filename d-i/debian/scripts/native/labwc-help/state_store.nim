## State capability adapter: exactly state.json, state.lock and own temporaries.
## Instantiate on the dedicated state lane only. No GTK references.
import safe_fs # exact shared descriptor C implementation, staged once
import writer

{.compile: "private_state.c".}
type
  StoreHandle {.importc: "HelpStore", header: "\"private_state.h\"", incompleteStruct.} = object
  StateStore* = object
    handle: ptr StoreHandle
  StateReadKind* = enum stateReady, stateAbsent, stateBusy, stateRejected
  StateRead* = object
    kind*: StateReadKind
    bytes*: string

{.push importc, cdecl, header: "\"private_state.h\"".}
proc help_state_open(home: cstring; store: ptr ptr StoreHandle): cint
proc help_state_close(store: ptr StoreHandle)
proc help_state_read(store: ptr StoreHandle; bytes: ptr cstring; length: ptr csize_t): cint
proc help_state_free(bytes: pointer)
proc help_state_commit(store: ptr StoreHandle; expected: cstring; expectedLen: csize_t;
    candidate: cstring; candidateLen: csize_t): cint
{.pop.}

proc close*(store: var StateStore) =
  if store.handle != nil:
    help_state_close(store.handle)
    store.handle = nil

proc `=destroy`*(store: StateStore) {.raises: [].} =
  if store.handle != nil:
    help_state_close(store.handle)
proc `=copy`*(destination: var StateStore; source: StateStore) {.error: "state capability is move-only".}

proc openState*(home: string): StateStore =
  if home.len == 0 or home.len > 4096 or '\0' in home: return
  discard help_state_open(home.cstring, addr result.handle)

proc read*(store: var StateStore): StateRead =
  if store.handle == nil: return StateRead(kind: stateRejected)
  var bytes: cstring
  var length: csize_t
  let rc = help_state_read(store.handle, addr bytes, addr length)
  defer: help_state_free(cast[pointer](bytes))
  if rc < 0 or rc > cint(ord(high(StateReadKind))) or length > csize_t(MaxStateBytes):
    return StateRead(kind: stateRejected)
  result.kind = StateReadKind(rc)
  if result.kind == stateReady:
    if bytes == nil: return StateRead(kind: stateRejected)
    result.bytes = newString(int(length))
    if length != 0: copyMem(addr result.bytes[0], bytes, int(length))

proc commit*(store: var StateStore; expected, candidate: string): SaveOutcome =
  if store.handle == nil or expected.len > MaxStateBytes or
      candidate.len == 0 or candidate.len > MaxStateBytes: return saveRejected
  let rc = help_state_commit(store.handle, expected.cstring, csize_t(expected.len),
    candidate.cstring, csize_t(candidate.len))
  if rc < 0 or rc > cint(ord(high(SaveOutcome))): return saveUnknown
  SaveOutcome(rc)
