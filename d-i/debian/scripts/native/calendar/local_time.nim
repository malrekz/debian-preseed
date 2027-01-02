## Standalone reminder civil-time domain. Recurrence arithmetic operates on
## the original civil date, not elapsed UTC seconds. A timezone is resolved
## once for the operation and never changes the process-global timezone.
import std/[options, strutils]
import ./local_form
export local_form

{.compile: "local_time.c".}
type
  CivilTime* {.importc:"struct lc_civil",header:"\"local_time.h\"",bycopy.} = object
    year*,month*,day*,hour*,minute*,second*:cint
{.push importc,cdecl,header:"\"local_time.h\"".}
proc lc_zone_open(identifier:cstring):pointer
proc lc_zone_system():pointer
proc lc_zone_identifier(zone:pointer; output:ptr char; capacity:csize_t):csize_t
proc lc_zone_close(zone:pointer)
proc lc_civil_candidates(zone:pointer; civil:ptr CivilTime; first,second:ptr int64):cint
proc lc_civil_project(zone:pointer; epoch:int64; civil:ptr CivilTime; offset:ptr cint):cint
{.pop.}

type
  LocalTimeErrorKind* = enum badCivil,badZone,nonexistentTime,ambiguousTime,outsideHorizon
  LocalTimeError* = object of CatchableError
    kind*:LocalTimeErrorKind
  LocalZone* = object
    handle:pointer
    name:string
  OccurrenceTime* = object
    civil*:CivilTime
    epoch*:int64
    offsetSeconds*:int

const
  MaxEpoch* = 253402300799'i64 # 9999-12-31T23:59:59Z
  MaxSearch = 366

proc fail(kind:LocalTimeErrorKind) {.noreturn.} =
  var error = newException(LocalTimeError,"calendar civil time " & $kind)
  error.kind = kind
  raise error

proc close*(zone:var LocalZone) =
  if zone.handle != nil:lc_zone_close(zone.handle)
  zone.handle = nil
proc `=destroy`*(zone: LocalZone) {.raises: [].} =
  if zone.handle != nil: lc_zone_close(zone.handle)
  `=destroy`(zone.name)
proc `=copy`*(dest: var LocalZone; source: LocalZone)
  {.error: "Local timezone handles are move-only".}

proc openZone*(name:string):LocalZone =
  if not validZoneName(name):fail(badZone)
  # Bounded named-zone syntax; GLib resolves installed timezone data.
  # No absolute paths, traversal, raw offset or comma-delimited TZ rules.
  result.handle = lc_zone_open(name.cstring)
  if result.handle == nil:fail(badZone)
  result.name = name

proc openSystemZone*():LocalZone =
  ## The fixed worker environment omits TZ. Avoid reinterpreting a system
  ## zone identifier as a caller-supplied path or silently assuming UTC.
  result.handle=lc_zone_system()
  if result.handle==nil:fail(badZone)
  # Copy the borrowed GLib identifier once, into Nim-owned storage.
  var identifier=newString(129)
  let length=lc_zone_identifier(result.handle,addr identifier[0],csize_t(identifier.len))
  if length>0 and length<csize_t(identifier.len):
    identifier.setLen(int(length))
    if validZoneName(identifier):result.name=move(identifier)

proc zoneName*(zone:LocalZone):string =
  if zone.handle == nil:fail(badZone)
  zone.name

proc recurrence*(value:string):LocalRecurrence =
  for kind in LocalRecurrence:
    if RecurrenceNames[kind] == value:return kind
  fail(badCivil)

proc leap(year:int):bool = year mod 4 == 0 and (year mod 100 != 0 or year mod 400 == 0)
proc monthDays(year,month:int):int {.inline.} =
  result = 0
  case month
  of 1,3,5,7,8,10,12: result = 31
  of 4,6,9,11: result = 30
  of 2:
    result = 28
    if leap(year): inc result
  else: discard

proc valid*(value:CivilTime):bool =
  value.year in 1..9999 and value.month in 1..12 and
    value.day >= 1 and int(value.day) <= monthDays(int(value.year),int(value.month)) and
    value.hour in 0..23 and value.minute in 0..59 and value.second in 0..59

proc sameCivil*(a,b:CivilTime):bool =
  a.year == b.year and a.month == b.month and a.day == b.day and
    a.hour == b.hour and a.minute == b.minute and a.second == b.second

proc fixed(value:int; digits:int):string =
  result = $value
  if result.len < digits:result = repeat("0",digits-result.len) & result

proc civilText*(civil:CivilTime):string =
  if not valid(civil):fail(badCivil)
  fixed(int(civil.year),4) & "-" & fixed(int(civil.month),2) & "-" &
    fixed(int(civil.day),2) & "T" & fixed(int(civil.hour),2) & ":" &
    fixed(int(civil.minute),2) & ":" & fixed(int(civil.second),2)

proc number(raw:string; start,count:int):cint =
  for i in start..<start+count:
    if raw[i] notin {'0'..'9'}:fail(badCivil)
    result = result*10+cint(ord(raw[i])-ord('0'))

proc parseCivil*(raw:string):CivilTime =
  if raw.len != 19 or raw[4] != '-' or raw[7] != '-' or raw[10] != 'T' or
      raw[13] != ':' or raw[16] != ':':fail(badCivil)
  result = CivilTime(year:number(raw,0,4),month:number(raw,5,2),day:number(raw,8,2),
    hour:number(raw,11,2),minute:number(raw,14,2),second:number(raw,17,2))
  if not valid(result):fail(badCivil)

proc project*(zone:LocalZone; epoch:int64):OccurrenceTime =
  if zone.handle == nil:fail(badZone)
  if epoch notin 0'i64..MaxEpoch:fail(outsideHorizon)
  var offset:cint
  if lc_civil_project(zone.handle,epoch,addr result.civil,addr offset) == 0 or
      not valid(result.civil):fail(outsideHorizon)
  result.epoch = epoch
  result.offsetSeconds = int(offset)

proc candidates(zone:LocalZone; civil:CivilTime):tuple[status:int,first,second:int64] =
  if zone.handle == nil:fail(badZone)
  if not valid(civil):fail(badCivil)
  var value = civil
  result.status = int(lc_civil_candidates(zone.handle,addr value,addr result.first,addr result.second))
  if result.status notin 0..2:fail(badCivil)

proc resolve*(zone:LocalZone; civil:CivilTime;
              explicitOffset:Option[int] = none(int)):OccurrenceTime =
  ## Naive ambiguous input is refused. Explicit offsets must actually
  ## match a named-zone candidate; an arbitrary offset cannot redefine it.
  let found = candidates(zone,civil)
  if found.status == 1:fail(nonexistentTime)
  if found.status == 2 and explicitOffset.isNone:fail(ambiguousTime)
  let first = project(zone,found.first)
  if explicitOffset.isNone or first.offsetSeconds == explicitOffset.get():return first
  if found.status == 2:
    let second = project(zone,found.second)
    if second.offsetSeconds == explicitOffset.get():return second
  fail(badCivil)

proc daysBeforeYear(year:int):int64 =
  let n = int64(year-1)
  365*n+n div 4-n div 100+n div 400

proc ordinal(civil:CivilTime):int64 =
  if not valid(civil):fail(badCivil)
  result = daysBeforeYear(int(civil.year))
  for month in 1..<int(civil.month):
    result += int64(monthDays(int(civil.year),month))
  result += int64(civil.day)-1

proc fromOrdinal(day:int64; clock:CivilTime):CivilTime =
  if day < 0 or day >= daysBeforeYear(10000):fail(outsideHorizon)
  var lo = 1
  var hi = 10000
  while hi-lo>1:
    let middle = (hi+lo) div 2
    if daysBeforeYear(middle) <= day:lo = middle
    else:hi = middle
  var remaining = int(day-daysBeforeYear(lo))
  var month = 1
  while remaining >= monthDays(lo,month):
    remaining -= monthDays(lo,month)
    inc month
  result = CivilTime(year:cint(lo),month:cint(month),day:cint(remaining+1),
    hour:clock.hour,minute:clock.minute,second:clock.second)

proc dayStep(kind:LocalRecurrence):int64 =
  case kind
  of dailyLocal,weekdaysLocal,weekendsLocal:1
  of every2DaysLocal:2
  of every3DaysLocal:3
  of every4DaysLocal:4
  of every5DaysLocal:5
  of weeklyLocal:7
  of every2WeeksLocal:14
  else:0

proc monthStep(kind:LocalRecurrence):int64 =
  case kind
  of monthlyLocal:1
  of every2MonthsLocal:2
  of quarterlyLocal:3
  of yearlyLocal:12
  else:0

proc monthOrdinal(civil:CivilTime):int64 =
  int64(civil.year-1)*12+int64(civil.month-1)

proc nextOccurrence*(zone:LocalZone; original:OccurrenceTime;
                     kind:LocalRecurrence; afterEpoch:int64):Option[OccurrenceTime] =
  ## Strictly after both the original and the caller's horizon. Jump near
  ## the target date (O(1) initial step), then skip invalid monthly dates
  ## or DST gaps. Folds choose the earlier UTC instant, matching legacy
  ## recurring fold=0. The original explicit offset is never overwritten.
  let verified = project(zone,original.epoch)
  if not sameCivil(verified.civil,original.civil) or
      verified.offsetSeconds != original.offsetSeconds:fail(badCivil)
  if afterEpoch notin 0'i64..MaxEpoch:fail(outsideHorizon)
  if kind == onceLocal:return none(OccurrenceTime)
  let threshold = max(original.epoch,afterEpoch)
  let target = project(zone,threshold).civil
  let days = dayStep(kind)
  let months = monthStep(kind)
  let start = if days>0:max(1'i64,(ordinal(target)-ordinal(original.civil)) div days)
              else:max(1'i64,(monthOrdinal(target)-monthOrdinal(original.civil)) div months)
  for index in start..<start+MaxSearch:
    var civil:CivilTime
    if days>0:
      let day = ordinal(original.civil)+days*index
      civil = fromOrdinal(day,original.civil)
      let weekday = int(day mod 7) # 0001-01-01 was Monday.
      if kind == weekdaysLocal and weekday>=5:continue
      if kind == weekendsLocal and weekday<5:continue
    else:
      let month = monthOrdinal(original.civil)+months*index
      let year = month div 12+1
      if year>9999:break
      civil = original.civil
      civil.year = cint(year)
      civil.month = cint(month mod 12+1)
      if not valid(civil):continue
    let found = candidates(zone,civil)
    if found.status == 1:continue
    if found.first>threshold:return some(project(zone,found.first))
  fail(outsideHorizon)

proc notificationEpoch*(occurrence:OccurrenceTime; leadMinutes:int):int64 =
  if leadMinutes notin LocalLeadMinutes or
      occurrence.epoch<int64(leadMinutes)*60:fail(badCivil)
  occurrence.epoch-int64(leadMinutes)*60
