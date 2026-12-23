## Shared declarative local editor vocabulary. No timezone lookup, journal,
## credentials, filesystem, provider or GTK access in this client closure.
import std/[json,options,unicode,strutils]
import "../labwc-appearance/bounded_json" as bounded

type
  LocalRecurrence* = enum onceLocal,dailyLocal,weekdaysLocal,weekendsLocal,
    every2DaysLocal,every3DaysLocal,every4DaysLocal,every5DaysLocal,weeklyLocal,
    every2WeeksLocal,monthlyLocal,every2MonthsLocal,quarterlyLocal,yearlyLocal
  LocalForm* = object
    title*,body*,civil*,timezone*,urgency*:string
    offset*:Option[int] # Explicit seconds east of UTC, only when chosen.
    recurrence*:LocalRecurrence
    leadMinutes*:int
    sound*,allowDnd*,paused*:bool

const
  RecurrenceNames*:array[LocalRecurrence,string] = ["none","daily","weekdays","weekends",
    "every-2-days","every-3-days","every-4-days","every-5-days","weekly","every-2-weeks",
    "monthly","every-2-months","quarterly","yearly"]
  RecurrenceLabels*:array[LocalRecurrence,string] = ["Does not repeat","Daily","Weekdays",
    "Weekends","Every 2 days","Every 3 days","Every 4 days","Every 5 days","Weekly",
    "Every 2 weeks","Monthly","Every 2 months","Quarterly","Yearly"]
  LocalLeadMinutes* = [0,5,10,15,30,60,120,180,240,300,360,720,1440]
  LocalUrgencies* = ["low","normal","critical"]

proc badForm() {.noreturn.} =
  raise newException(ValueError,"invalid local reminder form")

proc textField(value:string; minimum,maximum:int; multiline=false) =
  if value.len<minimum or value.len>maximum or validateUtf8(value) != -1:badForm()
  for ch in value:
    if (ord(ch)<32 or ord(ch)==127) and not (multiline and ch in {'\n','\t'}):
      badForm()

proc validZoneName*(value:string):bool =
  if value.len notin 1..128 or value[0] notin {'a'..'z','A'..'Z'}:return false
  for part in value.split('/'):
    if part in ["",".",".."]:return false
    for ch in part:
      if ch notin {'a'..'z','A'..'Z','0'..'9','_','-','+'}:return false
  true

proc validateForm*(form:LocalForm) =
  textField(form.title,1,512)
  textField(form.body,0,8192,true)
  if not validZoneName(form.timezone) or form.urgency notin LocalUrgencies or
      form.leadMinutes notin LocalLeadMinutes:badForm()
  if form.civil.len!=19:badForm()
  for i,ch in form.civil:
    case i
    of 4,7:
      if ch!='-':badForm()
    of 10:
      if ch!='T':badForm()
    of 13,16:
      if ch!=':':badForm()
    else:
      if ch notin {'0'..'9'}:badForm()
  if form.offset.isSome and form.offset.get() notin -86399..86399:badForm()
  # Full calendar/date and named-zone verification belongs to the owner.

proc parseFormRecurrence*(value:string):LocalRecurrence =
  for kind in LocalRecurrence:
    if RecurrenceNames[kind]==value:return kind
  badForm()

proc parseOffset*(raw:string):Option[int] =
  if raw.len==0:return none(int)
  if raw.len notin [6,9] or raw[0] notin {'+','-'} or raw[3]!=':' or
      (raw.len==9 and raw[6]!=':'):badForm()
  proc pair(at:int):int =
    if raw[at] notin {'0'..'9'} or raw[at+1] notin {'0'..'9'}:badForm()
    (ord(raw[at])-48)*10+ord(raw[at+1])-48
  let hours=pair(1)
  let minutes=pair(4)
  let seconds=if raw.len==9:pair(7) else:0
  if hours>23 or minutes>59 or seconds>59:badForm()
  let offset=hours*3600+minutes*60+seconds
  some(if raw[0]=='-': -offset else:offset)

proc formJson*(form:LocalForm):JsonNode =
  validateForm(form)
  let offset=if form.offset.isSome: %form.offset.get() else:newJNull()
  %*{"title":form.title,"body":form.body,"civil":form.civil,"timezone":form.timezone,
    "offset":offset,"recurrence":RecurrenceNames[form.recurrence],"lead":form.leadMinutes,
    "urgency":form.urgency,"sound":form.sound,"allow_dnd":form.allowDnd,"paused":form.paused}

proc readForm*(node:JsonNode):LocalForm =
  bounded.exactKeys(node,["title","body","civil","timezone","offset","recurrence",
    "lead","urgency","sound","allow_dnd","paused"])
  if node["body"].kind!=JString:badForm()
  result=LocalForm(title:bounded.requireText(node["title"],1,512),body:node["body"].getStr(),
    civil:bounded.requireText(node["civil"],19,19),timezone:bounded.requireText(node["timezone"],1,128),
    urgency:bounded.requireText(node["urgency"],1,16),leadMinutes:bounded.requireInt(node["lead"],0,1440),
    recurrence:parseFormRecurrence(bounded.requireText(node["recurrence"],1,32)),
    sound:bounded.requireBool(node["sound"]),allowDnd:bounded.requireBool(node["allow_dnd"]),
    paused:bounded.requireBool(node["paused"]))
  if node["offset"].kind!=JNull:
    result.offset=some(bounded.requireInt(node["offset"],-86399,86399))
  validateForm(result)


proc sameFormSchedule*(a,b:LocalForm):bool =
  a.civil==b.civil and a.timezone==b.timezone and a.offset==b.offset and
    a.recurrence==b.recurrence and a.leadMinutes==b.leadMinutes

proc formatOffset*(seconds:int):string =
  if seconds notin -86399..86399:badForm()
  let value=abs(seconds)
  proc pair(n:int):string =
    (if n<10:"0" else:"") & $n
  result=(if seconds<0:"-" else:"+") & pair(value div 3600) & ":" &
    pair((value div 60) mod 60)
  if value mod 60!=0:result.add(":" & pair(value mod 60))
