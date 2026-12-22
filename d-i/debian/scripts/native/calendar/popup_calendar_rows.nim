## Pure shared civil-date recurrence and popup projection.
## Expand only the requested 42-day interval; do not walk years of occurrences.
## DATE values remain civil; UTC recurrence times are converted for display
## after shifting the original UTC date, including across daylight saving.
import std/strutils
import ./[identity,remote_form,local_time,popup_model,popup_projection]

type
  LocalMonthProjection* = object
    rows*:seq[Occurrence]
    completeness*:Completeness
  CalendarSeries* = object
    token*,label*:string
    kind*:CalendarKind
    form*:RemoteForm
    completed*:bool

proc rawDate(raw:string):CivilDate =
  validateDate(raw)
  parseCivilDate(raw[0..<4] & "-" & raw[4..<6] & "-" & raw[6..<8])

proc shifted(raw:string; delta:int):string =
  if raw.len==0:return ""
  result=raw.rawDate().addDays(delta).text.replace("-","")
  if raw.len>8:result.add(raw[8..^1])

proc displayTime(raw:string; zone,utc:LocalZone):tuple[date:CivilDate,minutes:int,epoch:int64,allDay:bool] =
  let date=raw.rawDate()
  if raw.len==8:return (date,0,0'i64,true)
  let civil=parseCivil(date.text & "T" & raw[9..10] & ":" & raw[11..12] & ":" & raw[13..14])
  let instant=resolve(utc,civil)
  let local=project(zone,instant.epoch).civil
  (civilDate(int(local.year),int(local.month),int(local.day)),
    int(local.hour)*60+int(local.minute),instant.epoch,false)

proc rowAt(record:CalendarSeries; delta:int; zone,utc:LocalZone):Occurrence =
  let form=record.form
  result=Occurrence(identity:record.token & ":" & $delta,
    kind:(if record.kind==eventKind:eventOccurrence else:taskOccurrence),
    title:form.summary,location:form.location.replace("\n"," ").replace("\t"," "),
    calendarLabel:record.label,readOnly:true,completed:record.completed)
  if record.kind==taskKind:
    if form.due.len==0:result.undated=true
    else:
      let due=displayTime(shifted(form.due,delta),zone,utc)
      result.dueDate=due.date
      result.startDate=due.date
      result.dueMinutes=due.minutes
      result.allDay=due.allDay
  else:
    let start=displayTime(shifted(form.start,delta),zone,utc)
    let finish=displayTime(shifted(form.finish,delta),zone,utc)
    result.startDate=start.date
    result.startMinutes=start.minutes
    result.allDay=start.allDay
    if start.allDay:
      result.endDateExclusive=finish.date
      result.endMinutes=MinutesPerDay
    elif finish.date>start.date and finish.minutes==0:
      result.endDateExclusive=finish.date
      result.endMinutes=MinutesPerDay
    else:
      result.endDateExclusive=finish.date.addDays(1)
      result.endMinutes=finish.minutes
  if not result.validOccurrence:raise newException(ValueError,"invalid local occurrence")

proc intersects(row:Occurrence; first,last:CivilDate):bool =
  if row.undated:return true
  if row.kind==taskOccurrence:return first<=row.dueDate and row.dueDate<last
  row.startDate<last and first<row.endDateExclusive

proc monthNumber(date:CivilDate):int = (date.year-1)*12+date.month-1

proc expandLocal*(record:CalendarSeries; first,last:CivilDate; zone,utc:LocalZone;
                 projection:var LocalMonthProjection) =
  # Undated tasks are counted once, not once per recurrence.
  if record.form.recurrence==remoteOnce or (record.kind==taskKind and record.form.due.len==0):
    let row=rowAt(record,0,zone,utc)
    if row.intersects(first,last):
      if projection.rows.len>=MaxRows:projection.completeness=truncatedRange
      else:projection.rows.add(row)
    return
  let anchor=record.form.start.rawDate()
  let endpoint=(if record.kind==eventKind:record.form.finish else:record.form.due).rawDate()
  let duration=max(0,daysBetween(anchor,endpoint))
  # UTC vs local civil dates differ by at most two days; extend the search
  # conservatively and filter the converted occurrences exactly afterwards.
  let lo=first.addDays(-min(int(first.ordinal),duration+2))
  let hi=last.addDays(min(2,daysBetween(last,civilDate(MaximumYear,12,31))))
  if hi<anchor:return
  var index=case record.form.recurrence
    of remoteDaily:max(0,daysBetween(anchor,lo))
    of remoteWeekly:max(0,daysBetween(anchor,lo) div 7)
    of remoteMonthly:max(0,monthNumber(lo)-monthNumber(anchor))
    of remoteYearly:max(0,lo.year-anchor.year)
    of remoteOnce:0
  # Bounded by actual candidates, not elapsed years. Missing calendar dates
  # (31st in shorter months, February 29 in nonleap years) are skipped.
  var rowRem = MaxRows + 1
  while rowRem > 0:
    dec rowRem
    var date: CivilDate
    case record.form.recurrence
    of remoteDaily,remoteWeekly:
      let delta=index*(if record.form.recurrence==remoteWeekly:7 else:1)
      if delta>daysBetween(anchor,hi):return
      date=anchor.addDays(delta)
    of remoteMonthly,remoteYearly:
      let number=monthNumber(anchor)+index*(if record.form.recurrence==remoteYearly:12 else:1)
      if number>monthNumber(hi):return
      let year=number div 12+1
      let month=number mod 12+1
      if anchor.day>daysInMonth(year,month):
        inc index
        continue
      date=civilDate(year,month,anchor.day)
    of remoteOnce:return
    if hi<date:return
    let row=rowAt(record,daysBetween(anchor,date),zone,utc)
    if row.intersects(first,last):
      if projection.rows.len>=MaxRows:
        projection.completeness=truncatedRange
        return
      projection.rows.add(row)
    inc index
  projection.completeness=truncatedRange

