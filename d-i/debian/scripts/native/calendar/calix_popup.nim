## Read-only month projection in the SQLite worker. The UI never opens
## Calix and the coordinator receives only the bounded visible range.
import std/[options,unicode]
import ./[calix_store,identity,local_time,popup_model,popup_projection,popup_calendar_rows]

proc label(value:string):string =
  for rune in value.runes:
    let part=toUTF8(rune)
    if result.len+part.len>256:break
    result.add(part)

proc projectCalixMonth*(db:CalixDb; request:PopupRequest):LocalMonthProjection =
  request.validate()
  if request.source!=deviceLocalPopup or request.verb notin {monthOverview,refreshOverview}:
    raise newException(ValueError,"invalid Calix month request")
  result.completeness=completeRange
  if not request.includeEvents:return
  let first=civilDate(request.year,request.month,1)
  let cells=grid(yearMonth(request.year,request.month),first,first).cells
  let last=cells[^1].date.addDays(1)
  # A two-day margin permits UTC offsets while the pure occurrence model
  # applies exact civil-day intersection after timezone conversion.
  let lo=cells[0].date.addDays(-min(2,int(cells[0].date.ordinal)))
  let hi=last.addDays(min(2,daysBetween(last,civilDate(MaximumYear,12,31))))
  var zone=openZone(string(request.zone))
  var utc=openZone("UTC")
  let items=db.events(popup=true,rangeStart=lo.text & "T00:00:00Z",rangeEnd=hi.text & "T00:00:00Z")
  for index,event in items:
    if index>=1000:
      result.completeness=truncatedRange
      break
    if not event.visible:continue
    if event.form.isNone:
      if result.completeness==completeRange:result.completeness=partialRange
      continue
    try:
      expandLocal(CalendarSeries(token:string(event.row.token),label:label(event.calendarLabel),
        kind:eventKind,form:event.form.get()),cells[0].date,last,zone,utc,result)
    except CatchableError:
      if result.completeness==completeRange:result.completeness=partialRange
    if result.completeness==truncatedRange:break
