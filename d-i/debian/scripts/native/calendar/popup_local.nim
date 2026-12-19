## Coordinator projection of native task records. Shared recurrence logic
## is pure and can also be used inside the isolated Calix worker.
import ./[identity,journal_store,local_time,popup_model,popup_projection,popup_calendar_rows]
export popup_calendar_rows

proc projectLocalMonth*(owner:var JournalOwner; request:PopupRequest; tasksOnly=false):LocalMonthProjection =
  request.validate()
  if request.source!=deviceLocalPopup or request.verb notin {monthOverview,refreshOverview}:
    raise newException(ValueError,"invalid local month request")
  let first=civilDate(request.year,request.month,1)
  let cells=grid(yearMonth(request.year,request.month),first,first).cells
  let last=cells[^1].date.addDays(1)
  var zone=openZone(string(request.zone))
  var utc=openZone("UTC")
  result.completeness=completeRange
  for kind in CalendarKind:
    if kind==eventKind and (tasksOnly or not request.includeEvents):continue
    for record in owner.localCalendarRows(kind):
      if kind==taskKind and ((record.completed and not request.includeCompletedTasks) or
          (not record.completed and not request.includePendingTasks)):continue
      try:expandLocal(CalendarSeries(token:record.token,label:(if kind==taskKind:"Local tasks" else:"Local calendar"),kind:kind,form:record.form,completed:record.completed),cells[0].date,last,zone,utc,result)
      except CatchableError:
        if result.completeness!=truncatedRange:result.completeness=partialRange
      if result.completeness==truncatedRange:return
