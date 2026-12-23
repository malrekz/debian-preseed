## Single-instance and explicitly verified simple-series temporal admission. A fresh item GET
## supplies delivery authority. Unknown recurrence/custom TZID semantics
## are refused, not flattened into a one-shot or guessed from the host TZ.
import std/[options,strutils,unicode]
import "../labwc-appearance/sha256_identity"
import ./[identity,linked_state,local_time,network_wire,dav_protocol,dav_origin,remote_form,local_link_schedule]

type
  ScheduleObservation* = object
    identity*:RemoteIdentity
    epoch*:int64
    digest*,title*,whenText*:string
  VerifiedLinked* = object
    observation*:ScheduleObservation
    link*:LinkRecord
    startedWall*,startedMono*:int64

const LinkedFreshMillis* = 60000'i64

proc refuse() {.noreturn.} =
  raise newException(ValueError,"unsupported or unverified linked schedule")

proc frame(raw:var string; value:string) =
  raw.add($value.len & ":" & value)

proc civilValue(raw:string):CivilTime =
  if raw.len notin [8,15,16]:refuse()
  if raw.len==16 and raw[15]!='Z':refuse()
  if raw.len>8 and raw[8]!='T':refuse()
  let day=raw[0..3] & "-" & raw[4..5] & "-" & raw[6..7]
  let clock=if raw.len==8:"00:00:00" else:raw[9..10] & ":" & raw[11..12] & ":" & raw[13..14]
  parseCivil(day & "T" & clock)

proc observeSchedule*(item:ItemProjection; zoneName:string):ScheduleObservation =
  if item.recurring or not strongEtag(item.etag) or
      item.status.toUpperAscii() in ["COMPLETED","CANCELLED"]:refuse()
  if item.identity.kind==eventKind and item.start.len==0:refuse()
  let useDue=item.identity.kind==taskKind and item.start.len==0
  let anchor=if useDue:item.due else:item.start
  let tzid=if useDue:item.dueTzid else:item.startTzid
  # The network projection does not prove equivalence of embedded VTIMEZONE
  # and system tzdata. Accept explicit UTC, DATE and floating local only.
  if tzid.len!=0 or anchor.len==0:refuse()
  var displayZone=openZone(zoneName)
  var anchorZone=openZone(if anchor.len==16:"UTC" else:zoneName)
  let resolved=resolve(anchorZone,civilValue(anchor))
  let local=project(displayZone,resolved.epoch)
  var material="calendar-linked-schedule:1:"
  for value in [string(nonRecurringOccurrence(item.identity)),zoneName,
                (if useDue:"due" else:"start"),anchor,$resolved.epoch]:
    material.frame(value)
  result=ScheduleObservation(identity:item.identity,epoch:resolved.epoch,
    digest:sha256Hex(material),whenText:civilText(local.civil) & " " & zoneName)
  # The network projection has already sanitized control characters; keep
  # the provider payload within both notification and phone protocol limits.
  for rune in item.title.runes:
    let part=toUTF8(rune)
    if result.title.len+part.len>512:break
    result.title.add(part)
  if result.title.len==0:result.title="Calendar reminder"

proc observeLocalSchedule*(target:RemoteIdentity; form:RemoteForm; zoneName:string; epoch:int64):ScheduleObservation =
  if not target.isDeviceLinkedIdentity:refuse()
  ScheduleObservation(identity:target,epoch:epoch,digest:localLinkDigest(target,form,zoneName),
    title:localLinkTitle(form),whenText:localLinkWhen(epoch,zoneName))

proc linkedReadRequest*(record:LinkRecord; id:OperationId):NetworkRequest =
  let target=record.identity
  if target.isDeviceLinkedIdentity:refuse()
  result=NetworkRequest(id:id,action:itemQuery,account:string(target.account),
    accountGeneration:record.accountGeneration,kind:target.kind,collection:string(target.collection),
    resource:string(target.resource),uid:string(target.uid))
  result.validate()

proc current*(verified:VerifiedLinked; wall,mono:int64):bool =
  if wall notin 0'i64..MaxLinkEpoch or mono<verified.startedMono or
      verified.startedMono<0 or verified.startedWall notin 0'i64..MaxLinkEpoch:return false
  let elapsed=mono-verified.startedMono
  elapsed<=LinkedFreshMillis and abs(wall-verified.startedWall-elapsed div 1000)<=2

proc observeSchedules*(item:ItemProjection; zoneName:string; wall:int64):seq[ScheduleObservation] =
  if not item.recurring:return @[observeSchedule(item,zoneName)]
  # Only the existing libical adapter's exact simple DATE/UTC recurrence
  # projection qualifies. Detached exceptions, TZIDs, UNTIL, COUNT and BY*
  # forms are never interpreted as an unbounded simple series.
  if not strongEtag(item.etag) or item.status.toUpperAscii() in ["COMPLETED","CANCELLED"] or
      item.scheduleRecurrence.len==0 or item.startTzid.len!=0 or item.finishTzid.len!=0 or item.dueTzid.len!=0:refuse()
  let recurrence=parseRemoteRecurrence(item.scheduleRecurrence)
  if recurrence==remoteOnce:refuse()
  let form=RemoteForm(summary:item.title,description:item.description,location:item.location,
    start:item.start,finish:item.finish,due:item.due,recurrence:recurrence)
  form.validate(item.identity.kind)
  var material="calendar-linked-simple-series:1:"
  for value in [string(nonRecurringOccurrence(item.identity)),zoneName,form.start,form.finish,form.due,
                remoteRecurrenceText(form.recurrence)]:material.frame(value)
  let digest=sha256Hex(material)
  for epoch in localLinkEpochs(form,item.identity.kind,zoneName,wall):
    result.add(ScheduleObservation(identity:item.identity,epoch:epoch,digest:digest,
      title:localLinkTitle(form),whenText:localLinkWhen(epoch,zoneName)))

proc verifiedSchedules*(record:LinkRecord; request:NetworkRequest; reply:NetworkReply;
                        startedWall,startedMono,wall,mono:int64):seq[VerifiedLinked] =
  if record.retired or request.action!=itemQuery or reply.action!=itemQuery or
      reply.outcome!=davSuccess or reply.items.len!=1 or reply.omitted!=0 or
      reply.account!=string(record.identity.account) or string(request.id)!=string(reply.id) or
      int64(request.accountGeneration)!=int64(record.accountGeneration):return
  try:
    let expected=string(nonRecurringOccurrence(record.identity))
    if string(nonRecurringOccurrence(request.targetIdentity()))!=expected or
        string(nonRecurringOccurrence(reply.items[0].identity))!=expected:return
    if reply.items[0].recurring!=record.settings.simpleSeries:return
    for observation in observeSchedules(reply.items[0],record.settings.timezone,wall):
      if observation.digest!=record.settings.scheduleDigest:
        result.setLen(0)
        return
      let verified=VerifiedLinked(observation:observation,link:record,
        startedWall:startedWall,startedMono:startedMono)
      if not verified.current(wall,mono):
        result.setLen(0)
        return
      result.add(verified)
  except CatchableError:result.setLen(0)

proc verifiedSchedule*(record:LinkRecord; request:NetworkRequest; reply:NetworkReply;
                       startedWall,startedMono,wall,mono:int64):Option[VerifiedLinked] =
  let values=verifiedSchedules(record,request,reply,startedWall,startedMono,wall,mono)
  if values.len>0:some(values[0]) else:none(VerifiedLinked)

proc consentPlan*(observation:ScheduleObservation; zoneName:string; prior:Option[LinkRecord];
                  desktop,phone:LinkChannel; sound,allowDnd:bool; urgency:string;
                  now:int64):LinkPlan =
  consentForSchedule(observation.digest,observation.title,zoneName,observation.epoch,
    prior,desktop,phone,sound,allowDnd,urgency,now)

proc plannedItem*(target:RemoteIdentity; form:RemoteForm):ItemProjection =
  form.validate(target.kind)
  ItemProjection(identity:target,etag:"\"planned\"",title:form.summary,
    description:form.description,location:form.location,start:form.start,finish:form.finish,
    due:form.due,recurring:form.recurrence!=remoteOnce,
    scheduleRecurrence:remoteRecurrenceText(form.recurrence))

proc itemConsentPlan*(item:ItemProjection; prefs:LinkPreferences; prior:Option[LinkRecord];
                      now:int64; retirePast=false):LinkPlan =
  if not prefs.wantsDelivery:return LinkPlan(kind:retireLink)
  for observation in observeSchedules(item,prefs.timezone,now):
    if observation.epoch<now:continue
    result=channelPlan(observation.digest,observation.title,observation.epoch,prior,prefs,now)
    result.settings.simpleSeries=item.recurring
    return
  if retirePast and prior.isSome:return LinkPlan(kind:retireLink)
  refuse()

proc remoteFormPlan*(target:RemoteIdentity; form:RemoteForm; prefs:LinkPreferences;
                     prior:Option[LinkRecord]; now:int64):LinkPlan =
  itemConsentPlan(plannedItem(target,form),prefs,prior,now,retirePast=true)
