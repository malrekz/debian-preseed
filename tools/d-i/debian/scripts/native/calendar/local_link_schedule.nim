## Pure device-local calendar scheduling. No DAV, filesystem state owner
## or delivery provider. The original DATE/UTC civil anchor is authoritative.
import std/[options,unicode]
import "../labwc-appearance/sha256_identity"
import ./[identity,remote_form,local_time,linked_state]

proc localLinkAnchor*(form:RemoteForm; kind:CalendarKind):string =
  if kind==taskKind and form.start.len==0:form.due
  else:form.start

proc localLinkDigest*(target:RemoteIdentity; form:RemoteForm; zone:string):string =
  if not target.isDeviceLinkedIdentity:raise newException(ValueError,"not a device-local item")
  form.validate(target.kind)
  # Preserve the current canonical digest domains: tasks with distinct
  # DTSTART and DUE consent to the start, not an alternative due anchor.
  let distinctTaskDates=target.kind==taskKind and form.start.len>0 and
    form.due.len>0 and form.start!=form.due
  var material=if distinctTaskDates:"calendar-device-local-schedule:2:"
               else:"calendar-device-local-schedule:1:"
  for value in [string(nonRecurringOccurrence(target)),zone,form.start,form.finish,form.due,
                remoteRecurrenceText(form.recurrence)]:
    material.add($value.len & ":" & value)
  sha256Hex(material)

proc localLinkDigestMatches*(target:RemoteIdentity; form:RemoteForm; zone,digest:string):bool =
  localLinkDigest(target,form,zone)==digest

proc localLinkTitle*(form:RemoteForm):string =
  for rune in form.summary.runes:
    let part=toUTF8(rune)
    if result.len+part.len>512:break
    result.add(part)
  if result.len==0:result="Local calendar reminder"

proc rawCivil(raw:string):CivilTime =
  validateDate(raw)
  let date=raw[0..<4] & "-" & raw[4..<6] & "-" & raw[6..<8]
  let clock=if raw.len==8:"00:00:00" else:raw[9..10] & ":" & raw[11..12] & ":" & raw[13..14]
  parseCivil(date & "T" & clock)

proc following(zone:LocalZone; original:OccurrenceTime; recurrence:LocalRecurrence;
               after:int64):Option[OccurrenceTime] =
  try:return nextOccurrence(zone,original,recurrence,after)
  except LocalTimeError as error:
    if error.kind==outsideHorizon:return none(OccurrenceTime)
    raise

proc localLinkEpochs*(form:RemoteForm; kind:CalendarKind; zoneName:string; wall:int64):seq[int64] =
  ## At most the catch-up interval, all occurrences within the longest
  ## configured lead (24h), and the first subsequent anchor. Recurrence is
  ## anchored to DTSTART, with DUE as a fallback for undated starts.
  ## DATE values use the selected zone; UTC values retain exact instants.
  if wall notin 0'i64..MaxLinkEpoch:raise newException(ValueError,"invalid calendar clock")
  form.validate(kind)
  let raw=localLinkAnchor(form,kind)
  if raw.len==0:return
  var utc=openZone("UTC")
  var display=openZone(zoneName)
  let original=resolve(utc,rawCivil(raw))
  let lower=max(0'i64,wall-LinkedCatchupSeconds)
  let upper=min(MaxLinkEpoch,wall+86400)
  let recurrence=case form.recurrence
    of remoteOnce:onceLocal
    of remoteDaily:dailyLocal
    of remoteWeekly:weeklyLocal
    of remoteMonthly:monthlyLocal
    of remoteYearly:yearlyLocal
  var civilLower=lower
  if raw.len==8:
    var midnight=project(display,lower).civil
    midnight.hour=0
    midnight.minute=0
    midnight.second=0
    civilLower=resolve(utc,midnight).epoch
  let threshold=max(0'i64,civilLower)
  var candidate=some(original)
  if original.epoch<threshold:
    if recurrence==onceLocal:return
    candidate=following(utc,original,recurrence,max(0'i64,threshold-1))
  # Daily is the shortest recurrence; extra candidates permit a skipped
  # nonexistent/ambiguous midnight without guessing its delivery time.
  var dayRem = 8
  while dayRem > 0:
    dec dayRem
    if candidate.isNone:return
    let start=candidate.get().epoch
    if start>MaxLinkEpoch:return
    var epoch=start
    var valid=true
    if raw.len==8:
      try:epoch=resolve(display,project(utc,epoch).civil).epoch
      except LocalTimeError as error:
        if error.kind notin {nonexistentTime,ambiguousTime}:raise
        valid=false
    if valid and epoch>=lower:
      result.add(epoch)
      if epoch>upper:return
    if recurrence==onceLocal:return
    candidate=following(utc,original,recurrence,start)
  raise newException(ValueError,"local recurrence window exceeds bound")

proc localLinkWhen*(epoch:int64; zoneName:string):string =
  var zone=openZone(zoneName)
  civilText(project(zone,epoch).civil) & " " & zoneName

proc localFormPlan*(target:RemoteIdentity; form:RemoteForm; prefs:LinkPreferences;
                    prior:Option[LinkRecord]; now:int64):LinkPlan =
  if not prefs.wantsDelivery:return LinkPlan(kind:retireLink)
  let epochs=localLinkEpochs(form,target.kind,prefs.timezone,now)
  for epoch in epochs:
    if epoch>=now:
      return channelPlan(localLinkDigest(target,form,prefs.timezone),localLinkTitle(form),
        epoch,prior,prefs,now)
  if prior.isSome:return LinkPlan(kind:retireLink)
  raise newException(ValueError,"no future linked reminder occurrence")
