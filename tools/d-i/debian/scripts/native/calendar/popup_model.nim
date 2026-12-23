## Pure calendar-popup model.  This module has no GTK, Wayland, DAV, wallet,
## clock or filesystem dependency.  It owns civil-date arithmetic and the
## bounded day projection used by both the popup and headless fixtures.
import std/[algorithm, strutils]

type
  CivilDate* = object
    year*, month*, day*: int
  YearMonth* = object
    year*, month*: int
  DateInterval* = object
    first*, last*: CivilDate # half-open [first, last)
  DisplayZone* = distinct string
  Completeness* = enum completeRange, partialRange, unsupportedRange,
    authUnavailableRange, networkUnavailableRange, truncatedRange
  Freshness* = enum notSynced, refreshing, fresh, cached, unavailable, incomplete
  OccurrenceKind* = enum eventOccurrence, taskOccurrence
  Occurrence* = object
    identity*: string
    kind*: OccurrenceKind
    title*, location*, calendarLabel*: string
    startDate*, endDateExclusive*, dueDate*: CivilDate
    startMinutes*, endMinutes*, dueMinutes*: int
    allDay*, continuation*, completed*, cancelled*, readOnly*, undated*: bool
  DaySummary* = object
    eventCount*, pendingTaskCount*, completedTaskCount*, overflow*: int
    completeness*: Completeness
  DayAgenda* = object
    date*: CivilDate
    events*, pendingTasks*, completedTasks*: seq[Occurrence]
    undatedTaskCount*, overflow*: int
    completeness*: Completeness
  GridCell* = object
    date*: CivilDate
    isoWeek*: int
    outsideMonth*, today*, selected*, weekend*: bool
  MonthGrid* = object
    month*: YearMonth
    cells*: array[42, GridCell]

const
  MinimumYear* = 1
  MaximumYear* = 9999
  GridCellCount* = 42
  MaximumDayRows* = 6
  MinutesPerDay* = 24 * 60
  MaximumTitleBytes* = 4096

proc invalid(message: string) {.noreturn.} =
  raise newException(ValueError, message)

proc leapYear*(year: int): bool =
  year mod 4 == 0 and (year mod 100 != 0 or year mod 400 == 0)

proc daysInMonth*(year, month: int): int =
  if year notin MinimumYear .. MaximumYear or month notin 1 .. 12:
    invalid("calendar month is outside the supported civil range")
  case month
  of 1, 3, 5, 7, 8, 10, 12: 31
  of 4, 6, 9, 11: 30
  of 2: (if leapYear(year): 29 else: 28)
  else: 0

proc valid*(value: CivilDate): bool =
  value.year in MinimumYear .. MaximumYear and value.month in 1 .. 12 and
    value.day in 1 .. daysInMonth(value.year, value.month)

proc civilDate*(year, month, day: int): CivilDate =
  result = CivilDate(year: year, month: month, day: day)
  if not result.valid:
    invalid("invalid civil date")

proc yearMonth*(year, month: int): YearMonth =
  result = YearMonth(year: year, month: month)
  if year notin MinimumYear .. MaximumYear or month notin 1 .. 12:
    invalid("invalid calendar month")

proc valid*(value: YearMonth): bool =
  value.year in MinimumYear .. MaximumYear and value.month in 1 .. 12

proc month*(value: CivilDate): YearMonth =
  yearMonth(value.year, value.month)

proc cmp*(a, b: CivilDate): int =
  if a.year != b.year: return system.cmp(a.year, b.year)
  if a.month != b.month: return system.cmp(a.month, b.month)
  system.cmp(a.day, b.day)

proc `==`*(a, b: CivilDate): bool =
  a.year == b.year and a.month == b.month and a.day == b.day

proc `<`*(a, b: CivilDate): bool = cmp(a, b) < 0
proc `<=`*(a, b: CivilDate): bool = cmp(a, b) <= 0

proc daysBeforeYear(year: int): int64 =
  let n = int64(year - 1)
  365'i64 * n + n div 4 - n div 100 + n div 400

proc ordinal*(value: CivilDate): int64 =
  if not value.valid: invalid("invalid civil date")
  result = daysBeforeYear(value.year)
  for currentMonth in 1 ..< value.month:
    result += int64(daysInMonth(value.year, currentMonth))
  result += int64(value.day - 1)

proc fromOrdinal(day: int64): CivilDate =
  if day < 0 or day >= daysBeforeYear(MaximumYear + 1):
    invalid("civil date ordinal is outside the supported range")
  var low = MinimumYear
  var high = MaximumYear + 1
  while high - low > 1:
    let middle = (low + high) div 2
    if daysBeforeYear(middle) <= day: low = middle else: high = middle
  var remaining = int(day - daysBeforeYear(low))
  var currentMonth = 1
  while remaining >= daysInMonth(low, currentMonth):
    remaining -= daysInMonth(low, currentMonth)
    inc currentMonth
  civilDate(low, currentMonth, remaining + 1)

proc addDays*(value: CivilDate; delta: int): CivilDate =
  let target = value.ordinal + int64(delta)
  fromOrdinal(target)

proc daysBetween*(first, last: CivilDate): int =
  int(last.ordinal - first.ordinal)

proc weekday*(value: CivilDate): int =
  ## Monday is zero.  0001-01-01 was a Monday in the proleptic Gregorian
  ## calendar used by the popup and by ISO week calculations.
  int(value.ordinal mod 7)

proc previousMonth*(value: YearMonth): YearMonth =
  if not value.valid: invalid("invalid calendar month")
  if value.month == 1: yearMonth(value.year - 1, 12)
  else: yearMonth(value.year, value.month - 1)

proc nextMonth*(value: YearMonth): YearMonth =
  if not value.valid: invalid("invalid calendar month")
  if value.month == 12: yearMonth(value.year + 1, 1)
  else: yearMonth(value.year, value.month + 1)

proc isoWeek*(value: CivilDate): int =
  if not value.valid: invalid("invalid civil date")
  let thursday = value.addDays(3 - value.weekday)
  let jan4 = civilDate(thursday.year, 1, 4)
  let weekOne = jan4.addDays(-jan4.weekday)
  1 + daysBetween(weekOne, thursday) div 7

proc isoWeekYear*(value: CivilDate): int =
  let thursday = value.addDays(3 - value.weekday)
  thursday.year

proc parseCivilDate*(raw: string): CivilDate =
  if raw.len != 10 or raw[4] != '-' or raw[7] != '-':
    invalid("calendar date must use YYYY-MM-DD")
  for index in [0, 1, 2, 3, 5, 6, 8, 9]:
    if raw[index] notin {'0' .. '9'}: invalid("calendar date contains invalid digits")
  civilDate(parseInt(raw[0 .. 3]), parseInt(raw[5 .. 6]), parseInt(raw[8 .. 9]))

proc text*(value: CivilDate): string =
  if not value.valid: invalid("invalid civil date")
  result = $(value.year)
  while result.len < 4: result = "0" & result
  result.add('-')
  result.add(($value.month).align(2, '0'))
  result.add('-')
  result.add(($value.day).align(2, '0'))

proc text*(value: YearMonth): string =
  let full = civilDate(value.year, value.month, 1).text
  full[0 .. 6]

proc displayZone*(value: string): DisplayZone =
  ## This is syntax admission only.  The network/timezone owner must resolve
  ## the name against installed IANA data before projecting a resource.
  if value.len < 1 or value.len > 128 or value[0] == '/' or value[^1] == '/':
    invalid("invalid display timezone")
  if value in ["UTC", "Etc/UTC"]: return DisplayZone(value)
  if value.find('/') < 1: invalid("display timezone must be a named IANA zone")
  for ch in value:
    if ch notin {'A' .. 'Z', 'a' .. 'z', '0' .. '9', '/', '_', '+', '-', '.'}:
      invalid("invalid display timezone")
  for part in value.split('/'):
    if part.len == 0 or part in [".", ".."]: invalid("invalid display timezone")
  DisplayZone(value)

proc zoneText*(value: DisplayZone): string = string(value)

proc grid*(month: YearMonth; today, selected: CivilDate): MonthGrid =
  if not month.valid or not today.valid or not selected.valid:
    invalid("cannot build a calendar grid from an invalid date")
  let first = civilDate(month.year, month.month, 1)
  let start = first.addDays(-first.weekday)
  result.month = month
  for index in 0 ..< GridCellCount:
    let date = start.addDays(index)
    result.cells[index] = GridCell(date: date, isoWeek: date.isoWeek,
      outsideMonth: yearMonth(date.year, date.month) != month, today: date == today,
      selected: date == selected, weekend: date.weekday >= 5)

proc summary*(eventCount, pendingTaskCount, completedTaskCount: int;
              completeness = completeRange; overflow = 0): DaySummary =
  if eventCount < 0 or pendingTaskCount < 0 or completedTaskCount < 0 or
      overflow < 0: invalid("negative calendar summary count")
  DaySummary(eventCount: eventCount, pendingTaskCount: pendingTaskCount,
    completedTaskCount: completedTaskCount, overflow: overflow,
    completeness: completeness)

proc validOccurrence*(value: Occurrence): bool =
  value.identity.len in 1 .. 4096 and value.title.len <= MaximumTitleBytes and
    value.startMinutes in 0 .. MinutesPerDay and value.endMinutes in 0 .. MinutesPerDay and
    value.dueMinutes in 0 .. MinutesPerDay and
    (value.kind == taskOccurrence and value.undated or value.startDate.valid) and
    (value.kind == taskOccurrence or not value.allDay or value.endDateExclusive.valid) and
    (value.kind == eventOccurrence or value.undated or value.dueDate.valid)

proc occurrenceDate*(value: Occurrence): CivilDate =
  if not value.validOccurrence: invalid("invalid calendar occurrence")
  if value.kind == taskOccurrence: value.dueDate
  else: value.startDate

proc overlaps*(value: Occurrence; date: CivilDate): bool =
  if not value.validOccurrence or not date.valid: invalid("invalid occurrence overlap input")
  if value.kind == taskOccurrence:
    return not value.undated and value.dueDate == date
  if not value.endDateExclusive.valid:
    return value.startDate == date
  value.startDate <= date and date < value.endDateExclusive

proc sortOccurrences*(values: var seq[Occurrence]) =
  values.sort(proc(a, b: Occurrence): int =
    if a.allDay != b.allDay: return if a.allDay: -1 else: 1
    let aTime = if a.kind == taskOccurrence: a.dueMinutes else: a.startMinutes
    let bTime = if b.kind == taskOccurrence: b.dueMinutes else: b.startMinutes
    if aTime != bTime: return system.cmp(aTime, bTime)
    let aEnd = if a.kind == taskOccurrence: a.dueMinutes else: a.endMinutes
    let bEnd = if b.kind == taskOccurrence: b.dueMinutes else: b.endMinutes
    if aEnd != bEnd: return system.cmp(aEnd, bEnd)
    let titleOrder = cmpIgnoreCase(a.title, b.title)
    if titleOrder != 0: return titleOrder
    system.cmp(a.identity, b.identity))

proc agenda*(date: CivilDate; values: openArray[Occurrence];
             completeness = completeRange; maximumRows = 100): DayAgenda =
  if not date.valid or maximumRows < 1 or maximumRows > 500:
    invalid("invalid calendar agenda bounds")
  result.date = date
  result.completeness = completeness
  var rows: seq[Occurrence]
  for occurrence in values:
    if not occurrence.validOccurrence: invalid("invalid occurrence in agenda")
    if occurrence.cancelled: continue
    if occurrence.undated:
      if occurrence.kind == taskOccurrence: inc result.undatedTaskCount
      continue
    if occurrence.overlaps(date):
      var row = occurrence
      if row.kind == eventOccurrence and not row.allDay:
        if row.startDate < date:
          row.continuation = true
          row.startMinutes = 0
        if row.endDateExclusive.valid and date.addDays(1) < row.endDateExclusive:
          row.endMinutes = MinutesPerDay
      rows.add(row)
  rows.sortOccurrences()
  if rows.len > maximumRows: result.overflow = rows.len - maximumRows
  let visible = min(rows.len, maximumRows)
  for index in 0 ..< visible:
    if rows[index].kind == eventOccurrence: result.events.add(rows[index])
    elif rows[index].completed: result.completedTasks.add(rows[index])
    elif not rows[index].cancelled: result.pendingTasks.add(rows[index])

proc freshness*(completeness: Completeness; hasSnapshot, refreshingNow: bool): Freshness =
  if refreshingNow: return refreshing
  if not hasSnapshot: return if completeness == authUnavailableRange or
      completeness == networkUnavailableRange: unavailable else: notSynced
  if completeness == completeRange: fresh
  elif completeness == partialRange or completeness == truncatedRange: incomplete
  else: unavailable
