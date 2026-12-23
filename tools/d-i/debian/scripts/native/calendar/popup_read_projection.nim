## Read-only, bounded presentation of a verified resource. Raw ICS, URLs,
## credentials and mutation capabilities stay in the network process.
## Unsupported recurrence or embedded TZID semantics are reported to the
## caller as incomplete, never flattened into an apparently complete day.
import std/[options, strutils, unicode]
import "../labwc-appearance/sha256_identity"
import ./[dav_client, identity, local_time, popup_model]

proc unsupported() {.noreturn.} =
  raise newException(ValueError, "unsupported popup calendar occurrence")

proc clean(value:string; maximum:int):string =
  if validateUtf8(value) != -1:unsupported()
  for rune in value.runes:
    let part=toUTF8(rune)
    if result.len+part.len>maximum:break
    if int(rune)<32 or int(rune)==127:result.add(' ')
    else:result.add(part)

proc day(civil:CivilTime):CivilDate =
  civilDate(int(civil.year),int(civil.month),int(civil.day))

proc temporal(raw,tzid:string; zone,utc:LocalZone):tuple[date:CivilDate,minutes:int,epoch:int64,dateOnly:bool] =
  if tzid.len!=0 or raw.len notin [8,15,16]:unsupported()
  if raw.len==16 and raw[15]!='Z':unsupported()
  if raw.len>8 and raw[8]!='T':unsupported()
  let date=raw[0..3] & "-" & raw[4..5] & "-" & raw[6..7]
  if raw.len==8:
    result.date=parseCivilDate(date)
    result.dateOnly=true
    return
  let civil=parseCivil(date & "T" & raw[9..10] & ":" & raw[11..12] & ":" & raw[13..14])
  let instant=if raw.len==16:resolve(utc,civil) else:resolve(zone,civil)
  let local=project(zone,instant.epoch)
  result.date=day(local.civil)
  result.minutes=int(local.civil.hour)*60+int(local.civil.minute)
  result.epoch=instant.epoch

proc popupOccurrence*(item:FreshItem; label:string; zone,utc:LocalZone):Option[Occurrence] =
  let p=item.projection
  let status=p.status.get("").toUpperAscii()
  if status=="CANCELLED":return
  if p.recurring or p.duration.isSome:unsupported()
  var row=Occurrence(identity:sha256Hex(string(nonRecurringOccurrence(item.identity))),
    kind:(if item.identity.kind==eventKind:eventOccurrence else:taskOccurrence),
    title:clean(p.summary.get(""),1024),location:clean(p.location.get(""),1024),
    calendarLabel:clean(label,256),readOnly:true)
  if row.kind==taskOccurrence:
    row.completed=status=="COMPLETED" or p.percentComplete.get(-1)==100
    if p.due.isNone:
      row.undated=true
    else:
      let due=temporal(p.due.get(),p.dueTzid.get(""),zone,utc)
      row.dueDate=due.date
      row.startDate=due.date
      row.dueMinutes=due.minutes
      row.allDay=due.dateOnly
  else:
    if p.start.isNone:unsupported()
    let start=temporal(p.start.get(),p.startTzid.get(""),zone,utc)
    row.startDate=start.date
    row.startMinutes=start.minutes
    row.allDay=start.dateOnly
    row.endDateExclusive=start.date.addDays(1)
    row.endMinutes=if row.allDay:MinutesPerDay else:start.minutes
    if p.finish.isSome:
      let finish=temporal(p.finish.get(),p.finishTzid.get(""),zone,utc)
      if finish.dateOnly!=start.dateOnly:unsupported()
      if row.allDay:
        if finish.date<=start.date:unsupported()
        row.endDateExclusive=finish.date
      else:
        if finish.epoch<start.epoch or finish.date<start.date:unsupported()
        if finish.date>start.date and finish.minutes==0:
          row.endDateExclusive=finish.date
          row.endMinutes=MinutesPerDay
        else:
          row.endDateExclusive=finish.date.addDays(1)
          row.endMinutes=finish.minutes
  if not row.validOccurrence:unsupported()
  some(row)
