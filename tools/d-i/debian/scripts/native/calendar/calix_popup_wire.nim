## Private Calix leaf -> coordinator month projection, not a public popup
## reply. Only redacted occurrence rows and a correlated request ID cross.
import std/[json,sets]
import "../labwc-appearance/bounded_json"
import ./[identity,popup_model,popup_projection,popup_calendar_rows]

const CalixPopupLimit* = 4*1024*1024
const Limits=JsonLimits(bytes:CalixPopupLimit,depth:6,nodes:20000,members:MaxRows,stringBytes:4096)

proc encodeCalixMonth*(id:OperationId; projection:LocalMonthProjection):string =
  discard operationId(string(id))
  if projection.rows.len>MaxRows:raise newException(ValueError,"Calix month overflow")
  var rows=newJArray()
  for row in projection.rows:
    if row.kind!=eventOccurrence or row.undated or row.cancelled:
      raise newException(ValueError,"invalid Calix event projection")
    rows.add(occurrenceNode(row))
  result = $(%*{"version":1,"id":string(id),"completeness":completenessText(projection.completeness),"rows":rows})
  if result.len>CalixPopupLimit:raise newException(ValueError,"Calix month byte limit")

proc decodeCalixMonth*(raw:string; request:PopupRequest):LocalMonthProjection =
  let node=strictJson(raw,Limits)
  exactKeys(node,["version","id","completeness","rows"])
  discard requireInt(node["version"],1,1)
  if requireText(node["id"],32,32)!=string(request.id):raise newException(ValueError,"Calix month correlation")
  result.completeness=parseCompleteness(requireText(node["completeness"],1,32))
  requireArray(node["rows"],0,MaxRows)
  if result.completeness notin {completeRange,partialRange,truncatedRange} and node["rows"].len!=0:
    raise newException(ValueError,"failed Calix month carries events")
  let first=civilDate(request.year,request.month,1)
  let cells=grid(yearMonth(request.year,request.month),first,first).cells
  let last=cells[^1].date.addDays(1)
  var seen=initHashSet[string]()
  for item in node["rows"].items:
    let row=occurrenceFrom(item)
    if row.kind!=eventOccurrence or row.undated or row.cancelled or not row.endDateExclusive.valid or
        not (row.startDate<last and cells[0].date<row.endDateExclusive) or row.identity in seen:
      raise newException(ValueError,"invalid Calix month event")
    seen.incl(row.identity)
    result.rows.add(row)
