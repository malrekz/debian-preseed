## Bounded civil recurrence projection for the confined calendar worker.
## This module consumes normalized libical fields, never raw iCalendar bytes.
## Named-zone conversion stays at the worker boundary.  Unsupported rules are
## reported explicitly instead of being flattened into a one-shot occurrence.
import std/[algorithm, options, sequtils, sets, strutils]
import ./popup_model

type
  RecurrenceFrequency* = enum secondlyFrequency, minutelyFrequency, hourlyFrequency,
    dailyFrequency, weeklyFrequency, monthlyFrequency, yearlyFrequency
  RecurrenceRule* = object
    frequency*: RecurrenceFrequency
    interval*, count*: int
    until*: Option[CivilDate]
    weekdays*: seq[int] # Monday=0, Sunday=6
    monthDays*: seq[int]
    unsupported*: bool
  RecurrenceSet* = object
    master*: Occurrence
    rule*: Option[RecurrenceRule]
    rdates*, exdates*: seq[CivilDate]
    maximumOccurrences*: int
  OccurrenceExpansionError* = enum invalidRule, unsupportedRule, recurrenceLimit,
    recurrenceHorizon
  OccurrenceExpansionFailure* = object of CatchableError
    kind*: OccurrenceExpansionError

const
  DefaultMaximumOccurrences* = 512
  MaximumMaximumOccurrences* = 4096

proc fail(kind: OccurrenceExpansionError; message: string) {.noreturn.} =
  var error = newException(OccurrenceExpansionFailure, message)
  error.kind = kind
  raise error

proc parseFrequency(value: string): RecurrenceFrequency =
  case value.toUpperAscii()
  of "SECONDLY": secondlyFrequency
  of "MINUTELY": minutelyFrequency
  of "HOURLY": hourlyFrequency
  of "DAILY": dailyFrequency
  of "WEEKLY": weeklyFrequency
  of "MONTHLY": monthlyFrequency
  of "YEARLY": yearlyFrequency
  else: fail(unsupportedRule, "unsupported recurrence frequency")

proc parseDateValue(value: string): CivilDate =
  if value.len != 8 or value.anyIt(it notin {'0' .. '9'}):
    fail(invalidRule, "invalid recurrence date")
  civilDate(parseInt(value[0 .. 3]), parseInt(value[4 .. 5]), parseInt(value[6 .. 7]))

proc parseIntegerList(value: string; minimum, maximum: int): seq[int] =
  if value.len == 0: fail(invalidRule, "empty recurrence list")
  for item in value.split(','):
    if item.len == 0 or item.len > 4: fail(invalidRule, "invalid recurrence list item")
    var sign = 1
    var first = 0
    if item[0] == '-': sign = -1; first = 1
    if first == item.len: fail(invalidRule, "invalid recurrence list item")
    for index in first ..< item.len:
      if item[index] notin {'0' .. '9'}: fail(invalidRule, "invalid recurrence list item")
    let number = sign * parseInt(item[first .. ^1])
    if number < minimum or number > maximum: fail(invalidRule, "recurrence list item outside range")
    if number notin result: result.add(number)

proc parseWeekday(value: string): int =
  let token = value.toUpperAscii()
  let name = if token.len > 2: token[^2 .. ^1] else: token
  case name
  of "MO": 0
  of "TU": 1
  of "WE": 2
  of "TH": 3
  of "FR": 4
  of "SA": 5
  of "SU": 6
  else: fail(invalidRule, "invalid recurrence weekday")

proc parseRule*(raw: string): RecurrenceRule =
  if raw.len < 7 or raw.len > 4096: fail(invalidRule, "invalid recurrence rule size")
  result.interval = 1
  result.count = 0
  var seen = initHashSet[string]()
  for field in raw.split(';'):
    let parts = field.split('=', 1)
    if parts.len != 2 or parts[0].len == 0 or parts[0] in seen:
      fail(invalidRule, "duplicate or malformed recurrence field")
    seen.incl(parts[0])
    let key = parts[0].toUpperAscii()
    let value = parts[1]
    case key
    of "FREQ": result.frequency = parseFrequency(value)
    of "INTERVAL":
      if value.len == 0 or value.anyIt(it notin {'0' .. '9'}): fail(invalidRule, "invalid recurrence interval")
      result.interval = parseInt(value)
      if result.interval notin 1 .. 366: fail(invalidRule, "recurrence interval outside bound")
    of "COUNT":
      if value.len == 0 or value.anyIt(it notin {'0' .. '9'}): fail(invalidRule, "invalid recurrence count")
      result.count = parseInt(value)
      if result.count notin 1 .. MaximumMaximumOccurrences: fail(invalidRule, "recurrence count outside bound")
    of "UNTIL": result.until = some(parseDateValue(value))
    of "BYDAY":
      for token in value.split(','):
        if token.len notin 2 .. 4: fail(unsupportedRule, "ordinal BYDAY is not admitted")
        if token.len > 2: fail(unsupportedRule, "ordinal BYDAY is not admitted")
        let day = parseWeekday(token)
        if day notin result.weekdays: result.weekdays.add(day)
    of "BYMONTHDAY": result.monthDays = parseIntegerList(value, -31, 31)
    of "BYMONTH": discard parseIntegerList(value, 1, 12)
    else: result.unsupported = true
  if "FREQ" notin seen or (result.count > 0 and result.until.isSome):
    fail(invalidRule, "recurrence requires one FREQ and one horizon")
  if result.frequency in {secondlyFrequency, minutelyFrequency, hourlyFrequency}:
    fail(unsupportedRule, "sub-day recurrence requires timezone-aware worker expansion")
  if result.unsupported: fail(unsupportedRule, "recurrence field is not admitted")

proc recurrenceDate*(master: CivilDate; rule: RecurrenceRule; index: int): Option[CivilDate] =
  if index < 0 or rule.interval < 1: fail(invalidRule, "invalid recurrence index")
  case rule.frequency
  of dailyFrequency:
    some(master.addDays(index * rule.interval))
  of weeklyFrequency:
    let weekdays = if rule.weekdays.len > 0: rule.weekdays else: @[master.weekday]
    let week = index div weekdays.len
    let dayIndex = weekdays[index mod weekdays.len]
    let start = master.addDays(week * 7 * rule.interval)
    let offset = (dayIndex - start.weekday + 7) mod 7
    some(start.addDays(offset))
  of monthlyFrequency:
    let monthNumber = int64(master.year - 1) * 12 + master.month - 1 + int64(index * rule.interval)
    let year = int(monthNumber div 12) + 1
    let month = int(monthNumber mod 12) + 1
    if year > MaximumYear: none(CivilDate)
    else:
      let day = if rule.monthDays.len > 0:
        let requested = rule.monthDays[index mod rule.monthDays.len]
        if requested > 0: requested else: daysInMonth(year, month) + requested + 1
      else: master.day
      if day < 1 or day > daysInMonth(year, month): none(CivilDate)
      else: some(civilDate(year, month, day))
  of yearlyFrequency:
    let year = master.year + index * rule.interval
    if year > MaximumYear: none(CivilDate)
    else: some(civilDate(year, master.month, min(master.day, daysInMonth(year, master.month))))
  else: none(CivilDate)

proc overlap(value: Occurrence; interval: DateInterval): bool =
  value.startDate < interval.last and interval.first < value.endDateExclusive

proc copyAtDate(master: Occurrence; date: CivilDate; index: int): Occurrence =
  result = master
  result.startDate = date
  if master.endDateExclusive.valid:
    result.endDateExclusive = date.addDays(max(1, daysBetween(master.startDate, master.endDateExclusive)))
  result.identity = master.identity & "#" & date.text & ":" & $index

proc expand*(set: RecurrenceSet; interval: DateInterval): seq[Occurrence] =
  if not interval.first.valid or not interval.last.valid or interval.first >= interval.last:
    fail(recurrenceHorizon, "invalid recurrence interval")
  if not set.master.validOccurrence: fail(invalidRule, "invalid recurrence master")
  let maximum = if set.maximumOccurrences == 0: DefaultMaximumOccurrences else: set.maximumOccurrences
  if maximum notin 1 .. MaximumMaximumOccurrences: fail(recurrenceLimit, "invalid recurrence cap")
  var excluded = initHashSet[string]()
  for date in set.exdates:
    if not date.valid: fail(invalidRule, "invalid recurrence exception")
    excluded.incl(date.text)
  var seen = initHashSet[string]()
  proc add(date: CivilDate; index: int) =
    if date.text in excluded: return
    let occurrence = copyAtDate(set.master, date, index)
    if not occurrence.overlap(interval) or string(occurrence.identity) in seen: return
    if result.len >= maximum: fail(recurrenceLimit, "recurrence expansion cap exceeded")
    seen.incl(occurrence.identity)
    result.add(occurrence)
  add(set.master.startDate, 0)
  if set.rule.isSome:
    let rule = set.rule.get()
    var index = 1
    while index <= maximum:
      if rule.count > 0 and index >= rule.count: break
      let date = recurrenceDate(set.master.startDate, rule, index)
      if date.isNone: break
      if rule.until.isSome and date.get() > rule.until.get(): break
      add(date.get(), index)
      inc index
  for index, date in set.rdates:
    add(date, maximum + index)
  result.sortOccurrences()
