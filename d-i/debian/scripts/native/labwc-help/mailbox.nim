## C-owned POD buffers; Nim's thread entry is initialized by createThread.
## No GC/ARC-managed objects or GTK pointers are shared across threads.
{.compile: "lane.c".}
type
  Lane* {.importc: "HelpLane", header: "\"lane.h\"", incompleteStruct.} = object
  RawMessage {.importc: "HelpMessage", header: "\"lane.h\"", incompleteStruct.} = object
  WorkKind* = enum workInitialize, workArticle, workQuery, workFind, workIndexReady,
    workStateRead, workStateWrite, workFailure
  Message* = object
    kind*: WorkKind
    generation*: uint64
    status*: int
    bytes*: string

{.push importc, cdecl, header: "\"lane.h\"".}
proc help_lane_new(): ptr Lane
proc help_lane_stop(lane: ptr Lane)
proc help_lane_stopping(lane: ptr Lane): cint
proc help_lane_mark_done(lane: ptr Lane)
proc help_lane_done(lane: ptr Lane): cint
proc help_lane_drained(lane: ptr Lane): cint
proc help_lane_free(lane: ptr Lane)
proc help_lane_fd(lane: ptr Lane): cint
proc help_lane_ack(lane: ptr Lane)
proc help_lane_supersede(lane: ptr Lane; kind: cint; generation: uint64)
proc help_lane_current(lane: ptr Lane; kind: cint; generation: uint64): cint
proc help_lane_submit(lane: ptr Lane; kind: cint; generation: uint64; status: cint; data: cstring; length: csize_t): cint
proc help_lane_take(lane: ptr Lane; wait: cint): ptr RawMessage
proc help_lane_publish(lane: ptr Lane; kind: cint; generation: uint64; status: cint; data: cstring; length: csize_t): cint
proc help_lane_result(lane: ptr Lane): ptr RawMessage
proc help_message_kind(message: ptr RawMessage): cint
proc help_message_generation(message: ptr RawMessage): uint64
proc help_message_status(message: ptr RawMessage): cint
proc help_message_bytes(message: ptr RawMessage): cstring
proc help_message_length(message: ptr RawMessage): csize_t
proc help_message_free(message: ptr RawMessage)
{.pop.}

proc newLane*(): ptr Lane = help_lane_new()
proc stop*(lane: ptr Lane) = help_lane_stop(lane)
proc stopping*(lane: ptr Lane): bool = help_lane_stopping(lane) != 0
proc markDone*(lane: ptr Lane) = help_lane_mark_done(lane)
proc done*(lane: ptr Lane): bool = help_lane_done(lane) != 0
proc drained*(lane: ptr Lane): bool = help_lane_drained(lane) != 0
proc freeLane*(lane: ptr Lane) = help_lane_free(lane)
proc fd*(lane: ptr Lane): cint = help_lane_fd(lane)
proc ack*(lane: ptr Lane) = help_lane_ack(lane)
proc supersede*(lane: ptr Lane; kind: WorkKind; generation: uint64) =
  # The state lane always retains its in-flight durable outcome.
  if kind in {workArticle, workQuery, workFind}:
    help_lane_supersede(lane, cint(ord(kind)), generation)
proc current*(lane: ptr Lane; msg: Message): bool =
  help_lane_current(lane, cint(ord(msg.kind)), msg.generation) != 0

proc submit*(lane: ptr Lane; msg: Message): bool =
  help_lane_submit(lane, cint(ord(msg.kind)), msg.generation, cint(msg.status),
    msg.bytes.cstring, csize_t(msg.bytes.len)) != 0
proc publish*(lane: ptr Lane; msg: Message): bool =
  help_lane_publish(lane, cint(ord(msg.kind)), msg.generation, cint(msg.status),
    msg.bytes.cstring, csize_t(msg.bytes.len)) != 0

proc copyMessage(raw: ptr RawMessage; message: var Message): bool =
  if raw == nil: return false
  defer: help_message_free(raw)
  let kind = help_message_kind(raw)
  let size = help_message_length(raw)
  if kind < 0 or kind > cint(ord(high(WorkKind))) or size > 2 * 1024 * 1024:
    return false
  message = Message(kind: WorkKind(kind), generation: help_message_generation(raw),
    status: int(help_message_status(raw)), bytes: newString(int(size)))
  if size != 0: copyMem(addr message.bytes[0], help_message_bytes(raw), int(size))
  true

proc take*(lane: ptr Lane; message: var Message; wait = true): bool =
  copyMessage(help_lane_take(lane, cint(wait)), message)
proc receive*(lane: ptr Lane; message: var Message): bool =
  copyMessage(help_lane_result(lane), message)
