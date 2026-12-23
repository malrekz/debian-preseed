## Typed event/task construction. The wire may never supply raw ICS,
## parameters, property names, arbitrary recurrence rules or a UTC stamp.
import std/[unicode,json,times]
import "../labwc-appearance/bounded_json" as bounded
import ./identity

type
  RemoteRecurrence* = enum remoteOnce, remoteDaily, remoteWeekly, remoteMonthly, remoteYearly
  RemoteForm* = object
    summary*,description*,location*:string
    # Empty for an undated task. Otherwise an exact DATE or UTC DATE-TIME.
    start*,finish*,due*:string
    recurrence*:RemoteRecurrence

proc reject() {.noreturn.}=raise newException(ValueError,"invalid calendar creation form")

proc remoteRecurrenceText*(value:RemoteRecurrence):string =
  case value
  of remoteOnce:"once"
  of remoteDaily:"daily"
  of remoteWeekly:"weekly"
  of remoteMonthly:"monthly"
  of remoteYearly:"yearly"

proc parseRemoteRecurrence*(value:string):RemoteRecurrence =
  for recurrence in RemoteRecurrence:
    if remoteRecurrenceText(recurrence)==value:return recurrence
  reject()

proc textField(value:string; minimum,maximum:int; multiline=false) =
  if value.len notin minimum..maximum or validateUtf8(value) != -1:reject()
  for ch in value:
    if (ord(ch)<32 and not (multiline and ch in {'\n','\t'})) or ord(ch)==127:reject()

proc number(raw:string; first,count:int):int =
  for i in first..<first+count:
    if raw[i] notin {'0'..'9'}:reject()
    result=result*10+ord(raw[i])-ord('0')

proc validateDate*(value:string; requireUtc=false) =
  if value.len notin [8,16] or (requireUtc and value.len!=16):reject()
  let year=number(value,0,4)
  let month=number(value,4,2)
  let day=number(value,6,2)
  if year notin 1..9999 or month notin 1..12:reject()
  let leap=year mod 4==0 and (year mod 100!=0 or year mod 400==0)
  let days=case month
    of 2:(if leap:29 else:28)
    of 4,6,9,11:30
    else:31
  if day notin 1..days:reject()
  if value.len==16:
    if value[8]!='T' or value[15]!='Z' or number(value,9,2)>23 or
        number(value,11,2)>59 or number(value,13,2)>59:reject()

proc parseRemoteDateInput*(value:string):string =
  ## Human-readable date or explicit UTC instant, or already canonical
  ## compact iCalendar input. Never infer a timezone or normalize invalid days.
  case value.len
  of 0:return ""
  of 8,16:result=value
  of 10:
    if value[4]!='-' or value[7]!='-':reject()
    result=value[0..<4] & value[5..<7] & value[8..<10]
  of 20:
    if value[4]!='-' or value[7]!='-' or value[10]!='T' or
        value[13]!=':' or value[16]!=':' or value[19]!='Z':reject()
    result=value[0..<4] & value[5..<7] & value[8..<10] & "T" &
      value[11..<13] & value[14..<16] & value[17..<19] & "Z"
  else:reject()
  validateDate(result)

const MaxTaskDurationMinutes* = 7 * 24 * 60
const TaskUtcFormat = "yyyyMMdd'T'HHmmss'Z'"

proc taskDueFromDuration*(start:string; minutes:int):string =
  ## Preserve the existing DUE wire/ICS field. UTC arithmetic does not
  ## depend on machine timezone or daylight-saving transitions.
  validateDate(start,true)
  if minutes notin 1..MaxTaskDurationMinutes:reject()
  let epoch=parse(start,TaskUtcFormat,utc()).toTime.toUnix
  result=fromUnix(epoch+int64(minutes)*60).utc.format(TaskUtcFormat)
  validateDate(result,true)
  if result<=start:reject()

proc taskDurationMinutes*(start,due:string):int =
  ## Do not round or silently migrate old all-day/undated tasks.
  if start.len!=16 or due.len!=16:return 0
  validateDate(start,true)
  validateDate(due,true)
  let seconds=parse(due,TaskUtcFormat,utc()).toTime.toUnix -
    parse(start,TaskUtcFormat,utc()).toTime.toUnix
  if seconds>0 and seconds mod 60==0 and seconds div 60<=MaxTaskDurationMinutes:
    result=int(seconds div 60)

proc validate*(form:RemoteForm; kind:CalendarKind) =
  textField(form.summary,1,1024)
  textField(form.description,0,16384,true)
  textField(form.location,0,4096,true)
  for value in [form.start,form.finish,form.due]:
    if value.len!=0:validateDate(value)
  if form.recurrence!=remoteOnce and form.start.len==0:reject()
  case kind
  of eventKind:
    if form.start.len==0 or form.finish.len!=form.start.len or form.due.len!=0 or
        form.finish<=form.start:reject()
  of taskKind:
    if form.finish.len!=0:reject()
    if form.start.len!=0 and form.due.len!=0 and
        (form.start.len!=form.due.len or form.due<=form.start):reject()

proc escaped(value:string):string =
  for ch in value:
    case ch
    of '\\',',',';':result.add('\\');result.add(ch)
    of '\n':result.add("\\n")
    else:result.add(ch)

proc line(target:var string; value:string) =
  # RFC 5545 fold at <=75 octets, without splitting a UTF-8 code point.
  var first=0
  var limit=75
  while value.len-first>limit:
    var stop=first+limit
    while (ord(value[stop]) and 0xc0)==0x80:dec stop
    if stop<=first:reject()
    target.add(value[first..<stop] & "\r\n ")
    first=stop
    limit=74
  target.add(value[first..^1] & "\r\n")

proc dateLine(target:var string; field,value:string) =
  if value.len!=0:
    target.line(field & (if value.len==8:";VALUE=DATE:" else:":") & value)

proc creationIcs*(form:RemoteForm; kind:CalendarKind; uid:CalendarUid; utcStamp:string):string =
  form.validate(kind)
  validateDate(utcStamp,true)
  let id=string(uid)
  discard calendarUid(id)
  textField(id,1,4096)
  let component=if kind==eventKind:"VEVENT" else:"VTODO"
  for value in ["BEGIN:VCALENDAR","VERSION:2.0","PRODID:-//Labwc//Calendar Native//EN",
      "BEGIN:" & component,"UID:" & escaped(id),"DTSTAMP:" & utcStamp,
      "SUMMARY:" & escaped(form.summary)]:
    result.line(value)
  if form.description.len!=0:result.line("DESCRIPTION:" & escaped(form.description))
  if form.location.len!=0:result.line("LOCATION:" & escaped(form.location))
  result.dateLine("DTSTART",form.start)
  result.dateLine("DTEND",form.finish)
  result.dateLine("DUE",form.due)
  case form.recurrence
  of remoteOnce:discard
  of remoteDaily:result.line("RRULE:FREQ=DAILY")
  of remoteWeekly:result.line("RRULE:FREQ=WEEKLY")
  of remoteMonthly:result.line("RRULE:FREQ=MONTHLY")
  of remoteYearly:result.line("RRULE:FREQ=YEARLY")
  if kind==taskKind:result.line("STATUS:NEEDS-ACTION")
  result.line("END:" & component)
  result.line("END:VCALENDAR")

proc remoteFormJson*(form:RemoteForm):JsonNode =
  result= %*{"summary":form.summary,"description":form.description,"location":form.location,
    "start":form.start,"finish":form.finish,"due":form.due}
  if form.recurrence!=remoteOnce:result["recurrence"]= %remoteRecurrenceText(form.recurrence)

proc readRemoteForm*(f:JsonNode):RemoteForm =
  if f.kind!=JObject:reject()
  if f.hasKey("recurrence"):
    bounded.exactKeys(f,["summary","description","location","start","finish","due","recurrence"])
  else:bounded.exactKeys(f,["summary","description","location","start","finish","due"])
  if f["description"].kind!=JString or f["location"].kind!=JString:reject()
  RemoteForm(summary:bounded.requireText(f["summary"],1,1024),
    description:f["description"].getStr(),location:f["location"].getStr(),
    start:bounded.requireText(f["start"],0,16),finish:bounded.requireText(f["finish"],0,16),
    due:bounded.requireText(f["due"],0,16),
    recurrence:(if f.hasKey("recurrence"):parseRemoteRecurrence(bounded.requireText(f["recurrence"],1,7)) else:remoteOnce))

