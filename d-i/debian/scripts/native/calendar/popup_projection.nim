## Read-only popup/coordinator protocol.  Requests contain civil dates and a
## validated display zone only.  Responses contain normalized projections and
## opaque snapshot tokens.  No URL, credential, raw iCalendar or mutation
## capability crosses this boundary.
import std/[json, strutils, unicode]
import "../labwc-appearance/bounded_json"
import ./[identity, popup_model]

type
  PopupSource* = enum fruuxPopup, deviceLocalPopup
  PopupVerb* = enum monthOverview, dayOverview, detailOverview, refreshOverview
  PopupRequest* = object
    id*: OperationId
    verb*: PopupVerb
    source*: PopupSource
    year*, month*: int
    date*: string
    zone*: DisplayZone
    includeEvents*, includePendingTasks*, includeCompletedTasks*: bool
    calendars*: seq[string]
    snapshot*: string
  PopupDay* = object
    date*: CivilDate
    summary*: DaySummary
  PopupReply* = object
    id*: OperationId
    verb*: PopupVerb
    accountGeneration*: Generation
    snapshotRevision*: Revision
    freshness*: Freshness
    completeness*: Completeness
    lastUpdated*: string
    token*: string
    days*: seq[PopupDay]
    rows*: seq[Occurrence]
    undatedTaskCount*, overflow*: int

const
  PopupRequestLimit* = 64 * 1024
  PopupReplyLimit* = 256 * 1024
  RequestLimits = JsonLimits(bytes: PopupRequestLimit, depth: 6, nodes: 256,
    members: 32, stringBytes: 16384)
  ReplyLimits = JsonLimits(bytes: PopupReplyLimit, depth: 8, nodes: 4096,
    members: 256, stringBytes: 16384)
  MaxCalendars* = 32
  MaxCalendarNameBytes* = 256
  MaxSnapshotBytes* = 128
  MaxRows* = 500

proc invalid(message: string) {.noreturn.} =
  raise newException(ValueError, "invalid calendar popup protocol: " & message)

proc verbText*(value: PopupVerb): string =
  case value
  of monthOverview: "month-overview"
  of dayOverview: "day-overview"
  of detailOverview: "detail-overview"
  of refreshOverview: "refresh-overview"

proc parseVerb(value: string): PopupVerb =
  for verb in PopupVerb:
    if verb.verbText == value: return verb
  invalid("unknown verb")

proc freshnessText(value: Freshness): string =
  case value
  of notSynced: "not-synced"
  of refreshing: "refreshing"
  of fresh: "fresh"
  of cached: "cached"
  of unavailable: "unavailable"
  of incomplete: "incomplete"

proc parseFreshness(value: string): Freshness =
  for item in Freshness:
    if item.freshnessText == value: return item
  invalid("unknown freshness")

proc completenessText*(value: Completeness): string =
  case value
  of completeRange: "complete"
  of partialRange: "partial"
  of unsupportedRange: "unsupported"
  of authUnavailableRange: "auth-unavailable"
  of networkUnavailableRange: "network-unavailable"
  of truncatedRange: "truncated"

proc parseCompleteness*(value: string): Completeness =
  for item in Completeness:
    if item.completenessText == value: return item
  invalid("unknown completeness")

proc occurrenceKindText(value: OccurrenceKind): string =
  if value == eventOccurrence: "event" else: "task"

proc parseOccurrenceKind(value: string): OccurrenceKind =
  case value
  of "event": eventOccurrence
  of "task": taskOccurrence
  else: invalid("unknown occurrence kind")

proc textField(value: string; minimum, maximum: int): string =
  if value.len < minimum or value.len > maximum or validateUtf8(value) != -1 or value.find('\0') >= 0:
    invalid("invalid text field")
  for ch in value:
    if ord(ch) < 32 or ord(ch) == 127: invalid("control character in text field")
  value

proc boolField(node: JsonNode): bool =
  if node == nil or node.kind != JBool: invalid("expected boolean")
  node.getBool()

proc parseCalendars(node: JsonNode): seq[string] =
  requireArray(node, 0, MaxCalendars)
  for item in node.items:
    let value = requireText(item, 1, MaxCalendarNameBytes)
    result.add(textField(value, 1, MaxCalendarNameBytes))

proc validate*(request: PopupRequest) =
  discard operationId(string(request.id))
  discard displayZone(string(request.zone))
  if request.calendars.len > MaxCalendars: invalid("too many calendars")
  if request.source==deviceLocalPopup and request.calendars.len!=0:
    invalid("local calendar has no remote collection filter")
  for name in request.calendars:
    discard textField(name, 1, MaxCalendarNameBytes)
  if request.snapshot.len > MaxSnapshotBytes or request.snapshot.find('\0') >= 0:
    invalid("snapshot token is too large")
  for ch in request.snapshot:
    if ch notin {'0' .. '9', 'a' .. 'f', '-', '_'}: invalid("invalid snapshot token")
  case request.verb
  of monthOverview:
    if request.year notin MinimumYear .. MaximumYear or request.month notin 1 .. 12 or
        request.date.len != 0: invalid("invalid month bounds")
  of dayOverview, detailOverview:
    discard parseCivilDate(request.date)
    if request.year != 0 or request.month != 0: invalid("day request carries month fields")
    if request.snapshot.len == 0: invalid("day request has no snapshot token")
  of refreshOverview:
    if request.year notin 0 .. MaximumYear or request.month notin 0 .. 12 or
        (request.year == 0 and request.month != 0) or
        (request.year != 0 and request.month == 0): invalid("invalid refresh bounds")
    if request.date.len != 0: invalid("refresh request carries a day")

proc decodeRequest*(raw: string): PopupRequest =
  let node = strictJson(raw, RequestLimits)
  var keys= @["version", "id", "verb", "year", "month", "date", "display_zone",
    "include_events", "include_pending_tasks", "include_completed_tasks", "calendars", "snapshot"]
  var source=fruuxPopup
  if node.hasKey("source"):
    keys.add("source")
    if requireText(node["source"],5,5)!="local":invalid("unknown calendar source")
    source=deviceLocalPopup
  exactKeys(node,keys)
  discard requireInt(node["version"], 1, 1)
  if node["year"].kind != JInt or node["month"].kind != JInt: invalid("invalid month fields")
  result = PopupRequest(id: operationId(requireText(node["id"], 32, 32)),
    verb: parseVerb(requireText(node["verb"], 1, 32)), source:source,
    year: int(node["year"].getBiggestInt()), month: int(node["month"].getBiggestInt()),
    date: requireText(node["date"], 0, 10),
    zone: displayZone(requireText(node["display_zone"], 1, 128)),
    includeEvents: boolField(node["include_events"]),
    includePendingTasks: boolField(node["include_pending_tasks"]),
    includeCompletedTasks: boolField(node["include_completed_tasks"]),
    calendars: parseCalendars(node["calendars"]),
    snapshot: requireText(node["snapshot"], 0, MaxSnapshotBytes))
  result.validate()

proc encodeRequest*(request: PopupRequest): string =
  request.validate()
  var calendars = newJArray()
  for value in request.calendars: calendars.add(newJString(value))
  var node = %*{"version": 1, "id": string(request.id), "verb": request.verb.verbText,
    "year": request.year, "month": request.month, "date": request.date,
    "display_zone": string(request.zone), "include_events": request.includeEvents,
    "include_pending_tasks": request.includePendingTasks,
    "include_completed_tasks": request.includeCompletedTasks,
    "calendars": calendars, "snapshot": request.snapshot}
  if request.source==deviceLocalPopup:node["source"]= %"local"
  result = $node
  if result.len > PopupRequestLimit: invalid("request exceeds byte limit")

proc optionalDateText(value: CivilDate): string =
  if value.valid: value.text else: ""

proc optionalDate(node: JsonNode): CivilDate =
  let value = requireText(node, 0, 10)
  if value.len == 0: CivilDate() else: parseCivilDate(value)

proc occurrenceNode*(value: Occurrence): JsonNode =
  if not value.validOccurrence: invalid("invalid occurrence projection")
  %*{"identity": textField(value.identity, 1, 4096),
    "kind": value.kind.occurrenceKindText, "title": textField(value.title, 0, MaximumTitleBytes),
    "location": textField(value.location, 0, 4096),
    "calendar": textField(value.calendarLabel, 0, 256), "start_date": optionalDateText(value.startDate),
    "end_date": optionalDateText(value.endDateExclusive), "due_date": optionalDateText(value.dueDate),
    "start_minutes": value.startMinutes, "end_minutes": value.endMinutes,
    "due_minutes": value.dueMinutes, "all_day": value.allDay,
    "continuation": value.continuation, "completed": value.completed,
    "cancelled": value.cancelled, "read_only": value.readOnly, "undated": value.undated}

proc occurrenceFrom*(node: JsonNode): Occurrence =
  exactKeys(node, ["identity", "kind", "title", "location", "calendar", "start_date",
    "end_date", "due_date", "start_minutes", "end_minutes", "due_minutes", "all_day",
    "continuation", "completed", "cancelled", "read_only", "undated"])
  result = Occurrence(identity: textField(requireText(node["identity"], 1, 4096), 1, 4096),
    kind: parseOccurrenceKind(requireText(node["kind"], 1, 8)),
    title: textField(requireText(node["title"], 0, MaximumTitleBytes), 0, MaximumTitleBytes),
    location: textField(requireText(node["location"], 0, 4096), 0, 4096),
    calendarLabel: textField(requireText(node["calendar"], 0, 256), 0, 256),
    startDate: optionalDate(node["start_date"]),
    endDateExclusive: optionalDate(node["end_date"]),
    dueDate: optionalDate(node["due_date"]),
    startMinutes: requireInt(node["start_minutes"], 0, MinutesPerDay),
    endMinutes: requireInt(node["end_minutes"], 0, MinutesPerDay),
    dueMinutes: requireInt(node["due_minutes"], 0, MinutesPerDay),
    allDay: boolField(node["all_day"]), continuation: boolField(node["continuation"]),
    completed: boolField(node["completed"]), cancelled: boolField(node["cancelled"]),
    readOnly: boolField(node["read_only"]), undated: boolField(node["undated"]))
  if not result.validOccurrence: invalid("invalid occurrence projection")

proc summaryNode(value: DaySummary): JsonNode =
  %*{"events": value.eventCount, "pending_tasks": value.pendingTaskCount,
    "completed_tasks": value.completedTaskCount, "overflow": value.overflow,
    "completeness": value.completeness.completenessText}

proc summaryFrom(node: JsonNode): DaySummary =
  exactKeys(node, ["events", "pending_tasks", "completed_tasks", "overflow", "completeness"])
  summary(requireInt(node["events"], 0, MaxRows), requireInt(node["pending_tasks"], 0, MaxRows),
    requireInt(node["completed_tasks"], 0, MaxRows),
    completeness = parseCompleteness(requireText(node["completeness"], 1, 32)),
    overflow = requireInt(node["overflow"], 0, MaxRows))

proc dayNode(value: PopupDay): JsonNode =
  %*{"date": text(value.date), "summary": summaryNode(value.summary)}

proc dayFrom(node: JsonNode): PopupDay =
  exactKeys(node, ["date", "summary"])
  PopupDay(date: parseCivilDate(requireText(node["date"], 10, 10)),
    summary: summaryFrom(node["summary"]))

proc encodeReply*(reply: PopupReply): string =
  discard operationId(string(reply.id))
  discard generation(int64(reply.accountGeneration))
  discard revision(int64(reply.snapshotRevision))
  if reply.token.len > MaxSnapshotBytes: invalid("reply token is too large")
  if reply.days.len > GridCellCount or reply.rows.len > MaxRows or reply.undatedTaskCount < 0 or
      reply.overflow < 0: invalid("reply exceeds row limits")
  var days = newJArray()
  for day in reply.days: days.add(dayNode(day))
  var rows = newJArray()
  for row in reply.rows: rows.add(occurrenceNode(row))
  result = $(%*{"version": 1, "id": string(reply.id), "verb": reply.verb.verbText,
    "account_generation": int64(reply.accountGeneration),
    "snapshot_revision": int64(reply.snapshotRevision), "freshness": reply.freshness.freshnessText,
    "completeness": reply.completeness.completenessText, "last_updated": reply.lastUpdated,
    "token": reply.token, "days": days, "rows": rows,
    "undated_tasks": reply.undatedTaskCount, "overflow": reply.overflow})
  if result.len > PopupReplyLimit: invalid("reply exceeds byte limit")

proc decodeReply*(raw: string; request: PopupRequest): PopupReply =
  request.validate()
  let node = strictJson(raw, ReplyLimits)
  exactKeys(node, ["version", "id", "verb", "account_generation", "snapshot_revision", "freshness",
    "completeness", "last_updated", "token", "days", "rows", "undated_tasks", "overflow"])
  discard requireInt(node["version"], 1, 1)
  result = PopupReply(id: operationId(requireText(node["id"], 32, 32)),
    verb: parseVerb(requireText(node["verb"], 1, 32)),
    accountGeneration: generation(int64(requireInt(node["account_generation"], 1, high(int)))),
    snapshotRevision: revision(int64(requireInt(node["snapshot_revision"], 0, high(int)))),
    freshness: parseFreshness(requireText(node["freshness"], 1, 32)),
    completeness: parseCompleteness(requireText(node["completeness"], 1, 32)),
    lastUpdated: requireText(node["last_updated"], 0, 64),
    token: requireText(node["token"], 0, MaxSnapshotBytes),
    undatedTaskCount: requireInt(node["undated_tasks"], 0, MaxRows),
    overflow: requireInt(node["overflow"], 0, MaxRows))
  if string(result.id) != string(request.id) or result.verb != request.verb:
    invalid("reply correlation mismatch")
  requireArray(node["days"], 0, GridCellCount)
  requireArray(node["rows"], 0, MaxRows)
  for day in node["days"].items: result.days.add(dayFrom(day))
  for row in node["rows"].items: result.rows.add(occurrenceFrom(row))
