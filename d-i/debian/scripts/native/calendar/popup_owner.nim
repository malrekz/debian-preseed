## Coordinator-only normalized read snapshot. Retain one bounded occurrence
## set, not copies of it per day; no persistent cache, credentials or URLs.
import "../labwc-appearance/sha256_identity"
import ./[identity,popup_model,popup_projection,network_wire,dav_protocol]

const SnapshotLifetimeMillis* = 120000'i64
type PopupOwner* = object
  request: PopupRequest
  token: string
  rev: Revision
  updated: string
  expires: int64
  completeness: Completeness
  rows: seq[Occurrence]

proc invalidate*(owner:var PopupOwner) =
  owner.token.setLen(0)
  owner.rows.setLen(0)
  owner.updated.setLen(0)
  owner.expires=0

proc failure*(request:PopupRequest; completeness=networkUnavailableRange):PopupReply =
  PopupReply(id:request.id,verb:request.verb,accountGeneration:generation(1),
    snapshotRevision:revision(0),freshness:unavailable,completeness:completeness)

proc requestGrid(request:PopupRequest):MonthGrid =
  let first=civilDate(request.year,request.month,1)
  grid(yearMonth(request.year,request.month),first,first)

proc networkCommand*(request:PopupRequest):NetworkRequest =
  request.validate()
  if request.source!=fruuxPopup or request.verb notin {monthOverview,refreshOverview} or request.calendars.len!=0 or
      request.snapshot.len!=0:
    raise newException(ValueError,"unsupported popup catalog selection")
  let cells=requestGrid(request).cells
  result=NetworkRequest(id:request.id,action:popupCatalogQuery,kind:eventKind,
    accountGeneration:generation(1),displayZone:string(request.zone),
    rangeStart:cells[0].date.text,rangeEnd:cells[^1].date.addDays(1).text)
  result.validate()

proc snapshotReply(owner:PopupOwner; request:PopupRequest; age:bool):PopupReply =
  result=PopupReply(id:request.id,verb:request.verb,accountGeneration:generation(1),
    snapshotRevision:owner.rev,completeness:owner.completeness,
    lastUpdated:owner.updated,token:owner.token)
  result.freshness=if owner.completeness!=completeRange:incomplete
    elif age:cached else:fresh

proc includeRow(request:PopupRequest; row:Occurrence):bool =
  if row.cancelled:return false
  if row.kind==eventOccurrence:return request.includeEvents
  if row.completed:return request.includeCompletedTasks
  request.includePendingTasks

proc publishRows*(owner:var PopupOwner; request:PopupRequest; rows:openArray[Occurrence];
                  completeness:Completeness; authority:string; nowMillis:int64; updated:string):PopupReply =
  owner.invalidate()
  if request.verb notin {monthOverview,refreshOverview} or rows.len>MaxRows or nowMillis<0:
    return failure(request)
  let cells=requestGrid(request).cells
  owner.request=request
  owner.rev=nextRevision(owner.rev)
  owner.completeness=completeness
  owner.expires=nowMillis+SnapshotLifetimeMillis
  owner.updated=updated
  for row in rows:
    if not row.validOccurrence:
      owner.invalidate()
      return failure(request)
    if includeRow(request,row):owner.rows.add(row)
  owner.token=sha256Hex(authority & ":" & $ord(request.source) & ":" & string(request.id) & ":" & $int64(owner.rev))
  result=owner.snapshotReply(request,false)
  for cell in cells:
    var counts=summary(0,0,0,owner.completeness)
    for row in owner.rows:
      if row.undated or not row.overlaps(cell.date):continue
      if row.kind==eventOccurrence:inc counts.eventCount
      elif row.completed:inc counts.completedTaskCount
      else:inc counts.pendingTaskCount
    counts.overflow=max(0,counts.eventCount+counts.pendingTaskCount+
      counts.completedTaskCount-MaximumDayRows)
    result.days.add(PopupDay(date:cell.date,summary:counts))

proc publish*(owner:var PopupOwner; request:PopupRequest; reply:NetworkReply;
              nowMillis:int64; updated:string):PopupReply =
  owner.invalidate()
  if request.source!=fruuxPopup or reply.action!=popupCatalogQuery or string(reply.id)!=string(request.id):
    return failure(request)
  if reply.outcome!=davSuccess:
    return failure(request,if reply.outcome==davAuthentication:authUnavailableRange
      else:networkUnavailableRange)
  discard accountId(reply.account)
  owner.publishRows(request,reply.occurrences,reply.popupCompleteness,reply.account,nowMillis,updated)

proc dayReply*(owner:var PopupOwner; request:PopupRequest; nowMillis:int64):PopupReply =
  if owner.token.len==0 or nowMillis<0 or nowMillis>=owner.expires:
    owner.invalidate()
    return failure(request)
  if request.verb!=dayOverview or request.source!=owner.request.source or request.snapshot!=owner.token or
      string(request.zone)!=string(owner.request.zone) or request.calendars.len!=0 or
      request.includeEvents!=owner.request.includeEvents or
      request.includePendingTasks!=owner.request.includePendingTasks or
      request.includeCompletedTasks!=owner.request.includeCompletedTasks:
    return failure(request,unsupportedRange)
  let date=parseCivilDate(request.date)
  let cells=requestGrid(owner.request).cells
  if date<cells[0].date or cells[^1].date<date:return failure(request,unsupportedRange)
  let day=agenda(date,owner.rows,owner.completeness,MaximumDayRows)
  result=owner.snapshotReply(request,true)
  result.rows=day.events & day.pendingTasks & day.completedTasks
  result.undatedTaskCount=day.undatedTaskCount
  result.overflow=day.overflow
