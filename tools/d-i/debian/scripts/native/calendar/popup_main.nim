## Native GTK4 Layer Shell calendar popup.  The process owns only the
## read-only presentation.  Calendar data is requested from the coordinator
## through the typed popup protocol in a follow-up generation, so the first
## frame never waits for credentials, discovery or network I/O.
import std/[os, strutils, times]
import posix
import ./[identity, popup_model, popup_projection, ui_async, borrowed_text]

{.compile: "popup_gtk.c".}
type
  GtkPopupDay {.importc: "struct lc_popup_day", header: "popup_gtk.h", bycopy.} = object
    label, date: BorrowedText
    outsideMonth {.importc: "outside_month".}: cint
    today, selected, weekend: cint
    eventCount {.importc: "event_count".}: cint
    pendingTaskCount {.importc: "pending_task_count".}: cint
    completedTaskCount {.importc: "completed_task_count".}: cint
    incomplete, known: cint
  GtkPopupRow {.importc: "struct lc_popup_row", header: "popup_gtk.h", bycopy.} = object
    label, kind: BorrowedText
    stale, incomplete: cint
  PopupEvent = proc(view: pointer; event: cint; value: BorrowedText; data: pointer) {.cdecl, raises: [].}

proc cbool(value: bool): cint {.inline.} =
  if value: 1.cint else: 0.cint

{.push importc, cdecl, header: "popup_gtk.h".}
proc lc_popup_run(argc: cint; argv: cstringArray; callback: PopupEvent; data: pointer): cint
proc lc_popup_present(view: pointer)
proc lc_popup_set_month(view: pointer; label: cstring)
proc lc_popup_set_status(view: pointer; message: cstring; busy: cint)
proc lc_popup_set_days(view: pointer; days: ptr GtkPopupDay; count: csize_t)
proc lc_popup_set_agenda(view: pointer; rows: ptr GtkPopupRow; count: csize_t;
                         heading: cstring; undatedTasks, overflow: cint)
proc lc_popup_close(view: pointer)
proc lc_popup_local_zone(output: ptr char; capacity: csize_t): cint
proc lc_popup_id(output: ptr char): cint
proc lc_popup_set_detail(view: pointer; label: cstring)
{.pop.}

const
  PopupReady = 1
  PopupClose = 2
  PopupPrevious = 3
  PopupNext = 4
  PopupToday = 5
  PopupDay = 6
  PopupRow = 7
  PopupRefresh = 8
  PopupKey = 9
  PopupSourceChanged = 10

type PopupFlight = object
  busy: bool
  epoch: uint64
  request: PopupRequest

type PopupState = object
  view: pointer
  failed: bool
  today, selected: CivilDate
  month: YearMonth
  output: string
  days: MonthGrid
  runtime: string
  zone: DisplayZone
  source: PopupSource
  zoneReady: bool
  monthReply, dayReply: PopupReply
  monthReady, dayReady: bool
  pending, refreshRequested, automaticRefreshUsed: bool
  gridDirty, agendaDirty, statusRendered, renderedBusy: bool
  renderedAgendaKey, renderedStatus: string
  epoch: uint64
  flights: array[PopupSource, PopupFlight]
  notice: string

var state: PopupState

proc busy(): bool = state.flights[state.source].busy

proc localToday(): CivilDate =
  let value = now()
  civilDate(value.year, int(value.month), int(value.monthday))

proc outputName(value: string): string =
  if value.len == 0 or value.len > 128: raise newException(ValueError, "invalid output")
  for ch in value:
    if ch notin {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '.', '_', '-'}:
      raise newException(ValueError, "invalid output")
  value

proc selectedIndex(): int =
  for index, cell in state.days.cells:
    if cell.date == state.selected: return index
  0

proc clockText(minutes:int):string =
  ($(minutes div 60)).align(2,'0') & ":" & ($(minutes mod 60)).align(2,'0')

proc rowText(row:Occurrence):string =
  let prefix=if row.allDay:
      (if row.kind==eventOccurrence and row.startDate<state.selected:"All day · continues" else:"All day")
    elif row.kind==taskOccurrence:"Due " & clockText(row.dueMinutes)
    else:(if row.continuation:"Continues · " else:"") & clockText(row.startMinutes) & "–" & clockText(row.endMinutes)
  let title=if row.title.len==0:"Untitled" else:row.title
  (if row.kind==taskOccurrence:
    (if row.completed:"✓ " else:"Task · ")
    else:"") & prefix & "  " & title

proc render() =
  if state.view == nil: return
  if state.gridDirty:
    var labels: array[GridCellCount,string]
    var dates: array[GridCellCount,string]
    var native: array[GridCellCount,GtkPopupDay]
    for index, cell in state.days.cells:
      labels[index] = $cell.date.day
      dates[index]=cell.date.text
      var counts:DaySummary
      if state.monthReady:counts=state.monthReply.days[index].summary
      native[index] = GtkPopupDay(label: borrowText(labels[index].cstring),date:borrowText(dates[index].cstring),
        outsideMonth: cbool(cell.outsideMonth), today: cbool(cell.today),
        selected: cbool(cell.selected), weekend: cbool(cell.weekend),
        eventCount: cint(counts.eventCount), pendingTaskCount: cint(counts.pendingTaskCount),
        completedTaskCount: cint(counts.completedTaskCount),
        incomplete: cbool(state.monthReady and counts.completeness!=completeRange),known:cbool(state.monthReady))
    const names=["January","February","March","April","May","June","July","August","September","October","November","December"]
    lc_popup_set_month(state.view,(names[state.month.month-1] & " " & $state.month.year).cstring)
    lc_popup_set_days(state.view, addr native[0], csize_t(native.len))
    state.gridDirty=false
  let pending = busy() or state.pending
  let status=if pending:
      (if state.monthReady:"Loading selected day…" elif state.source==deviceLocalPopup:"Reading local Calix events…" else:"Syncing Fruux…")
    elif state.notice.len!=0:state.notice
    elif state.monthReady and state.monthReply.completeness!=completeRange:
      "Partial calendar data · some items could not be displayed"
    elif state.monthReady:
      (if state.source==deviceLocalPopup:"Local · Calix · " else:"Fruux · ") & state.monthReply.lastUpdated
    else:"Not synced — showing the local calendar grid"
  if not state.statusRendered or status!=state.renderedStatus or pending!=state.renderedBusy:
    lc_popup_set_status(state.view,status.cstring,cbool(pending))
    state.renderedStatus=status
    state.renderedBusy=pending
    state.statusRendered=true
  var heading=state.selected.text
  let rowCount=if state.dayReady:state.dayReply.rows.len else:0
  if state.dayReady:
    if rowCount==0:
      heading.add(if state.dayReply.completeness==completeRange:
        " · No scheduled items" else:" · No verified items")
  else:heading.add(if pending:" · Loading agenda…" else:" · Agenda unavailable")
  let agendaKey= $ord(state.source) & ":" & $state.epoch & ":" & heading & ":" &
    (if state.dayReady:state.dayReply.token else:"")
  # Skip formatting and allocation as well as GTK row replacement on
  # status-only updates. Every accepted day reply invalidates the rows;
  # a matching snapshot token alone does not establish display equality.
  if not state.agendaDirty and agendaKey==state.renderedAgendaKey:return
  if rowCount>MaximumDayRows:
    raise newException(ValueError,"calendar agenda exceeds display bound")
  var rows:array[MaximumDayRows,GtkPopupRow]
  var rowLabels:array[MaximumDayRows,string]
  if state.dayReady:
    for index,row in state.dayReply.rows:
      rowLabels[index]=rowText(row)
      rows[index]=GtkPopupRow(label:borrowText(rowLabels[index].cstring),
        kind:borrowText(if row.kind==taskOccurrence:"task".cstring else:"event".cstring),
        stale:0,incomplete:cbool(state.dayReply.completeness!=completeRange))
  # GTK copies these borrowed strings synchronously; the arrays remain
  # live through the call and are never handed to a worker.
  lc_popup_set_agenda(state.view, (if rowCount > 0: addr rows[0] else: nil),
    csize_t(rowCount), heading.cstring,
    cint(if state.dayReady:state.dayReply.undatedTaskCount else:0),
    cint(if state.dayReady:state.dayReply.overflow else:0))
  lc_popup_set_detail(state.view,"".cstring)
  state.renderedAgendaKey=agendaKey
  state.agendaDirty=false

proc closePopup(view:pointer) {.raises: [].} =
  state.view=nil
  state.pending=false
  if view!=nil: lc_popup_close(view)

proc failPopup() {.raises: [].} =
  # Never unwind through GLib or GTK, including a failure while rendering
  # an error. Revoke the borrowed view before any reentrant destruction.
  state.failed=true
  closePopup(state.view)

proc fetch() {.raises: [CatchableError].}

proc completeTransport(transport:cint; output:BorrowedText; length:csize_t; data:pointer) =
  let flight=cast[ptr PopupFlight](data)
  if flight==nil:return
  flight.busy=false
  if state.view==nil:return
  # Each source owns at most one read. A stalled online request must not
  # block offline browsing, and its reply cannot repaint local data.
  if flight.request.source!=state.source:return
  try:
    # Obsolete month generations never repaint the current selection.
    if flight.epoch==state.epoch:
      let request=flight.request
      let currentDay=request.verb!=dayOverview or
        (request.date==state.selected.text and request.snapshot==state.monthReply.token)
      if currentDay:
        if transport!=0 or output.absent or length==0 or length>csize_t(PopupReplyLimit):
          raise newException(IOError,"calendar coordinator unavailable")
        let raw=output.copyBytes(int(length))
        let reply=decodeReply(raw,request)
        if reply.token.len==0 and request.verb==dayOverview and not state.automaticRefreshUsed:
          # A committed edit or an expired snapshot invalidates a day
          # token. Reload the month once; never spin on persistent failure.
          state.automaticRefreshUsed=true
          inc state.epoch
          state.monthReady=false
          state.dayReady=false
          state.monthReply=PopupReply()
          state.dayReply=PopupReply()
          state.gridDirty=true
          state.agendaDirty=true
          state.refreshRequested=true
          state.pending=true
          state.notice=""
        elif reply.token.len==0:
          state.pending=false
          state.notice=if reply.completeness==authUnavailableRange:
            "Calendar account credentials unavailable"
            elif request.verb==dayOverview:"Snapshot unavailable · use Refresh"
            else:"Calendar unavailable · use Refresh"
        elif request.verb==dayOverview:
          if reply.token!=state.monthReply.token or
              int64(reply.snapshotRevision)!=int64(state.monthReply.snapshotRevision) or
              reply.days.len!=0 or reply.rows.len>MaximumDayRows:
            raise newException(ValueError,"calendar day correlation mismatch")
          for row in reply.rows:
            if row.undated or row.cancelled or not row.overlaps(state.selected):
              raise newException(ValueError,"calendar day range mismatch")
          state.dayReply=reply
          state.dayReady=true
          state.agendaDirty=true
          state.notice=""
          state.pending=false
        else:
          if reply.days.len!=GridCellCount or reply.rows.len!=0:
            raise newException(ValueError,"calendar month projection incomplete")
          for index,day in reply.days:
            if day.date!=state.days.cells[index].date:
              raise newException(ValueError,"calendar month correlation mismatch")
          state.monthReply=reply
          state.monthReady=true
          state.gridDirty=true
          state.notice=""
          state.pending=true
  except CatchableError:
    state.pending=false
    state.notice="Calendar connection or response unavailable · use Refresh"
  render()
  fetch()

proc transportDone(transport:cint; output:BorrowedText; length:csize_t; data:pointer) {.cdecl, raises: [].} =
  try:
    completeTransport(transport,output,length,data)
  except CatchableError:
    failPopup()

proc fetch() {.raises: [CatchableError].} =
  if state.view==nil or busy() or not state.pending:return
  state.pending=false
  if not state.zoneReady or state.runtime.len==0:
    state.notice="Calendar timezone or session is unavailable"
    render()
    return
  try:
    var bytes:array[33,char]
    if lc_popup_id(addr bytes[0])==0:raise newException(IOError,"request identity unavailable")
    var request=PopupRequest(id:operationId($cast[cstring](addr bytes[0])),
      source:state.source,zone:state.zone,includeEvents:true,includePendingTasks:true,includeCompletedTasks:true)
    if state.monthReady:
      request.verb=dayOverview
      request.date=state.selected.text
      request.snapshot=state.monthReply.token
    else:
      request.verb=if state.refreshRequested:refreshOverview else:monthOverview
      request.year=state.month.year
      request.month=state.month.month
    state.refreshRequested=false
    let flight=addr state.flights[state.source]
    flight.request=request
    flight.epoch=state.epoch
    flight.busy=startUiRequest(state.runtime,encodeRequest(request),transportDone,flight)
    if not flight.busy:state.notice="Calendar connection unavailable · use Refresh"
  except CatchableError:
    state.flights[state.source].busy=false
    state.notice="Calendar request unavailable · use Refresh"
  render()

proc selectDate(date:CivilDate; refresh=false) =
  let target=month(date)
  # Reject navigation outside the supported civil grid before mutating
  # the displayed generation. Rendering/transport failures must reach
  # the outer callback boundary, not be mistaken for an invalid date.
  var nextGrid: MonthGrid
  try: nextGrid=grid(target,state.today,date)
  except ValueError: return
  if target!=state.month or refresh:
    inc state.epoch
    state.monthReady=false
    state.monthReply=PopupReply()
    state.refreshRequested=refresh
  state.month=target
  state.selected=date
  state.days=nextGrid
  state.gridDirty=true
  state.automaticRefreshUsed=false
  state.dayReady=false
  state.dayReply=PopupReply()
  state.notice=""
  state.pending=true
  render()
  fetch()

proc clampSelection(month: YearMonth; day: int): CivilDate =
  civilDate(month.year, month.month, min(day, daysInMonth(month.year, month.month)))

proc changeMonth(delta: int) =
  let day = state.selected.day
  var date: CivilDate
  try:
    let target=if delta < 0: previousMonth(state.month) else: nextMonth(state.month)
    date=clampSelection(target,day)
  except ValueError:
    return
  selectDate(date)

proc moveSelection(delta: int) =
  let index = selectedIndex()
  let target = max(0, min(GridCellCount - 1, index + delta))
  selectDate(state.days.cells[target].date)

proc handleKey(value: string) =
  case value
  of "Left": moveSelection(-1)
  of "Right": moveSelection(1)
  of "Up": moveSelection(-7)
  of "Down": moveSelection(7)
  of "Home": moveSelection(-(selectedIndex() mod 7))
  of "End": moveSelection(6 - selectedIndex() mod 7)
  of "Page_Up": changeMonth(-1)
  of "Page_Down": changeMonth(1)
  of "Return", "space": discard
  of "Escape": closePopup(state.view)
  else: discard

proc handleEvent(view: pointer; eventCode: cint; value: BorrowedText; data: pointer) =
  let current = cast[ptr PopupState](data)
  if current != addr(state) or view == nil: return
  if eventCode == PopupReady:
    if state.failed or state.view!=nil:return
    current.view = view
    state.days=grid(state.month,state.today,state.selected)
    state.gridDirty=true
    state.agendaDirty=true
    state.statusRendered=false
    render()
    lc_popup_present(view)
    state.pending=true
    fetch()
    return
  if state.view!=view:return
  if eventCode == PopupClose:
    closePopup(view)
  elif eventCode == PopupPrevious:
    changeMonth(-1)
  elif eventCode == PopupNext:
    changeMonth(1)
  elif eventCode == PopupToday:
    current.today = localToday()
    selectDate(current.today)
  elif eventCode == PopupDay:
    if value.absent:return
    var index: int
    try: index = parseInt(value.copyText(32))
    except ValueError: return
    if index in 0 ..< GridCellCount:
      selectDate(current.days.cells[index].date)
  elif eventCode == PopupKey:
    if not value.absent:handleKey(value.copyText(32))
  elif eventCode == PopupSourceChanged:
    if value.absent:return
    let source=case value.copyText(32)
      of "local":deviceLocalPopup
      of "fruux":fruuxPopup
      else:return
    if source!=state.source:
      state.source=source
      selectDate(current.selected,true)
  elif eventCode == PopupRefresh:
    selectDate(current.selected,true)
  elif eventCode == PopupRow and state.dayReady:
    if value.absent:return
    var index: int
    try: index=parseInt(value.copyText(32))
    except ValueError:return
    if index in 0..<state.dayReply.rows.len:
      let row=state.dayReply.rows[index]
      let detail=rowText(row) & (if row.calendarLabel.len!=0:" · " & row.calendarLabel else:"") &
        (if row.location.len!=0:" · " & row.location else:"")
      lc_popup_set_detail(view,detail.cstring)

proc event(view: pointer; eventCode: cint; value: BorrowedText; data: pointer) {.cdecl, raises: [].} =
  try:
    handleEvent(view,eventCode,value,data)
  except CatchableError:
    failPopup()

proc checkArguments(): bool =
  if paramCount() notin 0 .. 1: return false
  if paramCount() == 1 and paramStr(1) != "--service": return false
  true

proc main*(): int =
  if getuid() == 0 or getuid() != geteuid(): return 64
  if not checkArguments(): return 64
  let display = getEnv("WAYLAND_DISPLAY")
  if display.len == 0 or display == "bus": return 64
  # This small CPU-rendered surface does not need EGL, Vulkan or DMA-BUF.
  # Keep the session/compositor renderer policy unchanged.
  putEnv("GSK_RENDERER","cairo")
  putEnv("GDK_DISABLE","gl,vulkan,dmabuf")
  try:
    state.today = localToday()
    state.selected = state.today
    state.month = month(state.today)
    state.output = outputName(getEnv("LABWC_CALENDAR_POPUP_OUTPUT", "primary"))
    state.runtime=getEnv("XDG_RUNTIME_DIR")
    if state.runtime!="__INSTALLER_PATH_DIR_RUN_USER__/" & $getuid():state.runtime=""
    var zoneBuffer:array[129,char]
    try:
      if lc_popup_local_zone(addr zoneBuffer[0],csize_t(zoneBuffer.len))!=0:
        state.zone=displayZone($cast[cstring](addr zoneBuffer[0]))
        state.zoneReady=true
    except CatchableError:discard
    var argv = @[getAppFilename()]
    let vector = allocCStringArray(argv)
    defer: deallocCStringArray(vector)
    # The C view is stack-owned by lc_popup_run. Invalidate the borrowed
    # pointer even if the application stops without a PopupClose event.
    defer:
      state.view=nil
      state.pending=false
    result = int(lc_popup_run(cint(argv.len), vector, event, addr state))
    if state.failed and result==0: result=1
  except CatchableError:
    result = 64

when isMainModule:
  quit(main())
