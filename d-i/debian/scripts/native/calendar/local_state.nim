## Typed standalone reminder state. The coordinator owns all revisions and
## generations. No provider, wallet, filesystem, GUI or global clock access.
import std/[json, options, unicode]
import "../labwc-appearance/bounded_json" as bounded
import "../labwc-appearance/sha256_identity"
import ./[identity, local_time]

type
  LocalDraft* = object
    title*,body*,timezone*,urgency*:string
    anchor*:OccurrenceTime
    recurrence*:LocalRecurrence
    leadMinutes*:int
    sound*,allowDnd*:bool
  LocalRecord* = object
    id*:LocalReminderId
    revision*:Revision
    generation*:Generation
    lifecycle*:ReminderLifecycle
    reviewRequired*,archived*:bool
    draft*:LocalDraft
    current*:OccurrenceTime
  LocalDispatch* = object
    id*:LocalReminderId
    key*:DeliveryKey
    revision*:Revision
    title*,body*,urgency*:string
    sound*,allowDnd*:bool
  LocalOutcome* = enum localAccepted,localUnknown,localRejected,localDeferred,localNotSent
  LocalChange* = enum pauseReminder,resumeReminder,completeReminder,cancelReminder

const MaxLocalReminders* = MaxBulkItems

proc invalid() {.noreturn.} =
  raise newException(ValueError,"invalid standalone reminder state")

proc checkedText(value:string; minimum,maximum:int; multiline=false) =
  if value.len<minimum or value.len>maximum or validateUtf8(value) != -1:invalid()
  for ch in value:
    if (ord(ch)<32 or ord(ch)==127) and not (multiline and ch in {'\n','\t'}):
      invalid()

proc validateShape(draft:LocalDraft) =
  checkedText(draft.title,1,512)
  checkedText(draft.body,0,8192,true)
  checkedText(draft.timezone,1,128)
  if draft.urgency notin LocalUrgencies:invalid()
  discard civilText(draft.anchor.civil)
  if draft.anchor.epoch notin 0'i64..MaxEpoch or draft.anchor.offsetSeconds notin -86400..86400:
    invalid()
  discard notificationEpoch(draft.anchor,draft.leadMinutes)

proc sameTime(a,b:OccurrenceTime):bool =
  a.epoch==b.epoch and a.offsetSeconds==b.offsetSeconds and sameCivil(a.civil,b.civil)

proc sameSchedule(a,b:LocalDraft):bool =
  sameTime(a.anchor,b.anchor) and a.timezone==b.timezone and
    a.recurrence==b.recurrence and a.leadMinutes==b.leadMinutes

proc verifyDraft*(draft:LocalDraft) =
  validateShape(draft)
  var zone = openZone(draft.timezone)
  let verified = resolve(zone,draft.anchor.civil,some(draft.anchor.offsetSeconds))
  if not sameTime(verified,draft.anchor):invalid()

proc draftFromForm*(form:LocalForm):LocalDraft =
  validateForm(form)
  var zone=openZone(form.timezone)
  result=LocalDraft(title:form.title,body:form.body,timezone:form.timezone,
    urgency:form.urgency,anchor:resolve(zone,parseCivil(form.civil),form.offset),
    recurrence:form.recurrence,leadMinutes:form.leadMinutes,
    sound:form.sound,allowDnd:form.allowDnd)
  validateShape(result)

proc formForRecord*(record:LocalRecord):LocalForm =
  let draft=record.draft
  LocalForm(title:draft.title,body:draft.body,civil:civilText(draft.anchor.civil),
    timezone:draft.timezone,offset:some(draft.anchor.offsetSeconds),
    recurrence:draft.recurrence,leadMinutes:draft.leadMinutes,urgency:draft.urgency,
    sound:draft.sound,allowDnd:draft.allowDnd,paused:record.lifecycle==paused)

proc verifyOccurrence*(record:LocalRecord) =
  ## A persisted UTC value is not independent temporal authority. Recheck
  ## just the selected record, rather than resolving every zone on each scan.
  validateShape(record.draft)
  var zone = openZone(record.draft.timezone)
  let anchor = resolve(zone,record.draft.anchor.civil,some(record.draft.anchor.offsetSeconds))
  if not sameTime(anchor,record.draft.anchor):invalid()
  let verified = project(zone,record.current.epoch)
  if not sameTime(verified,record.current):invalid()
  if sameTime(record.current,record.draft.anchor):return
  if record.draft.recurrence==onceLocal or record.current.epoch<=record.draft.anchor.epoch:
    invalid()
  let expected = nextOccurrence(zone,record.draft.anchor,record.draft.recurrence,
                                record.current.epoch-1)
  if expected.isNone or not sameTime(expected.get(),record.current):invalid()

proc localKey*(record:LocalRecord):DeliveryKey =
  deliveryKey(localOccurrence(record.id,civilText(record.current.civil)),0,
              desktopChannel,record.generation)

proc localScope*(id:LocalReminderId):string =
  discard localReminderId(string(id))
  sha256Hex("calendar-local-scope:1:" & string(id))

proc dueEpoch*(record:LocalRecord):int64 =
  notificationEpoch(record.current,record.draft.leadMinutes)

proc updatedLocal*(prior:Option[LocalRecord]; id:LocalReminderId; draft:LocalDraft;
                   expected,newRevision:Revision; reschedule=false):LocalRecord =
  discard localReminderId(string(id))
  verifyDraft(draft)
  if int64(newRevision)<=int64(expected):invalid()
  if prior.isNone:
    if int64(expected)!=0:invalid()
    return LocalRecord(id:id,revision:newRevision,generation:generation(1),
      lifecycle:scheduled,draft:draft,current:draft.anchor)
  let old = prior.get()
  if old.archived or string(old.id)!=string(id) or int64(old.revision)!=int64(expected):invalid()
  if not sameSchedule(old.draft,draft) and not reschedule:invalid()
  result = old
  result.draft = draft
  result.revision = newRevision
  if reschedule:
    # Explicit reviewed new schedule; old receipts remain in the journal.
    result.generation = nextGeneration(old.generation)
    result.current = draft.anchor
    result.lifecycle = scheduled
    result.reviewRequired = false

proc editedLocalForm*(record:LocalRecord; form:LocalForm; expected,newRevision:Revision;
                      reschedule:bool; now:int64):LocalRecord =
  ## Ordinary edits preserve the exact stored schedule, even after a timezone
  ## database update. Only explicit rescheduling resolves a replacement anchor.
  validateForm(form)
  if record.archived or record.reviewRequired or record.lifecycle notin {scheduled,paused} or
      int64(record.revision)!=int64(expected) or int64(newRevision)<=int64(expected) or
      form.paused!=(record.lifecycle==paused):invalid()
  if not reschedule:
    if not sameFormSchedule(form,formForRecord(record)):invalid()
    result=record
    result.revision=newRevision
    result.draft.title=form.title
    result.draft.body=form.body
    result.draft.urgency=form.urgency
    result.draft.sound=form.sound
    result.draft.allowDnd=form.allowDnd
    validateShape(result.draft)
  else:
    # A new generation is fresh consent, not a way to replay the current
    # or original occurrence. A replacement alert must be in the future.
    let draft=draftFromForm(form)
    if now notin 0'i64..MaxEpoch or
        notificationEpoch(draft.anchor,draft.leadMinutes)<=now or
        sameTime(draft.anchor,record.current) or sameTime(draft.anchor,record.draft.anchor) or
        sameCivil(draft.anchor.civil,record.current.civil) or
        sameCivil(draft.anchor.civil,record.draft.anchor.civil):invalid()
    result=updatedLocal(some(record),record.id,draft,expected,newRevision,true)
    result.lifecycle=record.lifecycle # Global and individual pause are independent.

proc changedLocal*(record:LocalRecord; change:LocalChange; expected,newRevision:Revision):LocalRecord =
  if record.archived or int64(record.revision)!=int64(expected) or int64(newRevision)<=int64(expected):invalid()
  result = record
  case change
  of pauseReminder:
    if record.lifecycle!=scheduled:invalid()
    result.lifecycle = paused
  of resumeReminder:
    if record.lifecycle!=paused or record.reviewRequired:invalid()
    result.lifecycle = scheduled
  of completeReminder:
    if record.lifecycle notin {scheduled,paused}:invalid()
    result.lifecycle = completed
  of cancelReminder:
    if record.lifecycle==cancelled:invalid()
    result.lifecycle = cancelled
  result.revision = newRevision

proc dispatchFor*(record:LocalRecord):LocalDispatch =
  LocalDispatch(id:record.id,key:localKey(record),revision:record.revision,
    title:record.draft.title,body:record.draft.body,urgency:record.draft.urgency,
    sound:record.draft.sound,allowDnd:record.draft.allowDnd)

proc advanceAccepted*(record:LocalRecord; now:int64; newRevision:Revision):LocalRecord =
  ## The provider has already acknowledged. Even a temporal recalculation
  ## failure must persist that receipt and stop this occurrence from replay.
  result = record
  result.revision = newRevision
  if record.draft.recurrence==onceLocal:
    result.lifecycle = delivered
    return
  try:
    if now notin 0'i64..MaxEpoch or now>MaxEpoch-int64(record.draft.leadMinutes)*60:
      invalid()
    var zone = openZone(record.draft.timezone)
    let threshold = max(record.current.epoch,now+int64(record.draft.leadMinutes)*60)
    let next = nextOccurrence(zone,record.draft.anchor,record.draft.recurrence,threshold)
    if next.isNone:invalid()
    result.current = next.get()
  except CatchableError:
    result.lifecycle = paused
    result.reviewRequired = true

proc timeJson(value:OccurrenceTime):JsonNode =
  %*{"civil":civilText(value.civil),"epoch":value.epoch,"offset":value.offsetSeconds}

proc number(node:JsonNode):int64 =
  if node==nil or node.kind!=JInt or node.getBiggestInt()<0:invalid()
  int64(node.getBiggestInt())

proc readTime(node:JsonNode):OccurrenceTime =
  bounded.exactKeys(node,["civil","epoch","offset"])
  result = OccurrenceTime(civil:parseCivil(bounded.requireText(node["civil"],19,19)),
    epoch:number(node["epoch"]),offsetSeconds:bounded.requireInt(node["offset"],-86400,86400))
  if result.epoch>MaxEpoch:invalid()

proc draftJson(draft:LocalDraft):JsonNode =
  validateShape(draft)
  %*{"title":draft.title,"body":draft.body,"timezone":draft.timezone,"urgency":draft.urgency,
     "anchor":timeJson(draft.anchor),"recurrence":RecurrenceNames[draft.recurrence],
     "lead":draft.leadMinutes,"sound":draft.sound,"allow_dnd":draft.allowDnd}

proc readDraft(node:JsonNode):LocalDraft =
  bounded.exactKeys(node,["title","body","timezone","urgency","anchor","recurrence",
    "lead","sound","allow_dnd"])
  if node["body"].kind!=JString:invalid()
  result = LocalDraft(title:bounded.requireText(node["title"],1,512),body:node["body"].getStr(),
    timezone:bounded.requireText(node["timezone"],1,128),urgency:bounded.requireText(node["urgency"],1,16),
    anchor:readTime(node["anchor"]),recurrence:recurrence(bounded.requireText(node["recurrence"],1,32)),
    leadMinutes:bounded.requireInt(node["lead"],0,1440),sound:bounded.requireBool(node["sound"]),
    allowDnd:bounded.requireBool(node["allow_dnd"]))
  validateShape(result)

proc localJson*(record:LocalRecord):JsonNode =
  %*{"id":string(record.id),"revision":int64(record.revision),"generation":int64(record.generation),
     "lifecycle":ord(record.lifecycle),"review_required":record.reviewRequired,"archived":record.archived,
     "draft":draftJson(record.draft),"current":timeJson(record.current)}

proc readLocal*(node:JsonNode):LocalRecord =
  bounded.exactKeys(node,["id","revision","generation","lifecycle","review_required","archived","draft","current"])
  result = LocalRecord(id:localReminderId(bounded.requireText(node["id"],32,32)),
    revision:revision(number(node["revision"])),generation:generation(number(node["generation"])),
    lifecycle:ReminderLifecycle(bounded.requireInt(node["lifecycle"],0,ord(high(ReminderLifecycle)))),
    reviewRequired:bounded.requireBool(node["review_required"]),archived:bounded.requireBool(node["archived"]),
    draft:readDraft(node["draft"]),
    current:readTime(node["current"]))
  if int64(result.revision)<=0 or result.current.epoch<result.draft.anchor.epoch or
      (result.reviewRequired and result.lifecycle==scheduled) or
      (result.archived and (result.reviewRequired or result.lifecycle notin {delivered,expired,cancelled})):invalid()
  discard dueEpoch(result)
