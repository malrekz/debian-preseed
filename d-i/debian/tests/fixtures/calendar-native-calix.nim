## Exercise the project-owned adapter, never a live Calix database.
import std/[os,options,strutils]
import ../../scripts/native/core/deadlines
import ../../scripts/native/calendar/[identity,presentation,remote_form,ui_contract,calix_store,calix_contract,calix_popup,calix_popup_wire,popup_model,popup_projection]

doAssert paramCount()==2
let home=paramStr(1)
let mode=paramStr(2)
var deadline=deadlineAfter(12000)
if mode=="reject-schema":
  var rejected=false
  try:
    var db=openCalix(home,true,deadline)
    db.execute("BEGIN IMMEDIATE")
    db.verifySchema()
  except CatchableError:rejected=true
  doAssert rejected
  quit(0)

doAssert mode=="create"
let timed=RemoteForm(summary:"Timed 'quoted' fixture",description:"A bound SQL value\nnot a statement",location:"Room 1",
  start:"20261209T120000Z",finish:"20261209T130000Z",recurrence:remoteWeekly)
let allDay=RemoteForm(summary:"All-day fixture",start:"20261215",finish:"20261216",recurrence:remoteWeekly)
let daily=RemoteForm(summary:"Daily fixture",start:"20261207T190000Z",finish:"20261207T210000Z",recurrence:remoteDaily)
let sample=calixSchedule(allDay,"Europe/Stockholm")
doAssert sample.allDay and sample.start=="2026-12-14T23:00:00Z" and sample.finish=="2026-12-15T23:00:00Z"
doAssert sample.recurrence=="FREQ=WEEKLY"
let dst=calixSchedule(RemoteForm(summary:"DST",start:"20260329",finish:"20260330"),"Europe/Stockholm")
doAssert dst.start=="2026-03-28T23:00:00Z" and dst.finish=="2026-03-29T22:00:00Z"

block:
  var db=openCalix(home,true,deadline)
  db.execute("BEGIN IMMEDIATE")
  db.verifySchema()
  let calendars=db.calendars()
  doAssert calendars.len==1 and calendars[0].id==7
  doAssert db.events().len==0
  let token=calendars[0].choice.token
  let request=ViewRequest(id:operationId(repeat("1",32)),scope:eventsView,source:calixCalendar,
    verb:remoteCreateView,collectionToken:token,remoteForm:timed)
  let decoded=ui_contract.decodeRequest(ui_contract.encodeRequest(request))
  doAssert decoded.source==calixCalendar
  doAssert decoded.remoteForm==timed
  var rejected=false
  try:db.insertEvent(rowToken(repeat("f",32)),timed)
  except CatchableError:rejected=true
  doAssert rejected
  let created=db.insertEvent(token,timed)
  let ready=CalixSnapshot(id:request.id,token:created.row.token,locator:created.locator(),prior:revision(0),form:timed,zone:"Europe/Stockholm")
  validateReady(request,decodeSnapshot(encodeSnapshot(ready),request.id))
  doAssert calixPermit(request,ready).len>0
  let probe=CalixProbe(id:request.id,token:created.row.token,locator:created.locator())
  let observed=CalixSnapshot(id:request.id,token:created.row.token,locator:created.locator(),prior:created.row.revision,form:timed,zone:"Europe/Stockholm")
  doAssert observed.matches(decodeProbe(encodeProbe(probe)))
  let plan=calixConsentPlan(ready,LinkPreferences(timezone:"Europe/Stockholm",desktopEnabled:true,desktopLead:5,phoneLead:15,urgency:"normal"),none(LinkRecord),1796810400'i64)
  doAssert plan.kind==replaceLink and plan.settings.calix.isSome and plan.settings.desktop.enabled and not plan.settings.phone.enabled
  discard db.insertEvent(token,allDay)
  discard db.insertEvent(token,daily)
  db.execute("COMMIT")
block:
  var db=openCalix(home,false,deadline)
  db.execute("BEGIN")
  db.verifySchema()
  let rows=db.events()
  doAssert rows.len==3
  for event in rows:doAssert event.row.editable and event.form.isSome
block:
  var db=openCalix(home,false,deadline)
  db.execute("BEGIN")
  db.verifySchema()
  let month=PopupRequest(id:operationId(repeat("3",32)),verb:monthOverview,
    source:deviceLocalPopup,year:2026,month:12,zone:displayZone("Europe/Stockholm"),
    includeEvents:true)
  let projection=decodeCalixMonth(encodeCalixMonth(month.id,projectCalixMonth(db,month)),month)
  doAssert projection.completeness==completeRange
  var timedCount,allDayCount,dailyCount=0
  for row in projection.rows:
    doAssert row.calendarLabel=="Fixture local"
    if row.title==timed.summary:
      inc timedCount
      doAssert row.startMinutes==13*60 and row.endMinutes==14*60
    elif row.title==allDay.summary:
      inc allDayCount
      doAssert row.allDay and row.endDateExclusive==row.startDate.addDays(1)
    elif row.title==daily.summary:inc dailyCount
  doAssert timedCount>0 and allDayCount>0 and dailyCount>timedCount
block:
  # Verify stale-row rejection, changed schedule, and delete isolation. Roll
  # back this extra transaction so the Python fixture still checks creation.
  var db=openCalix(home,true,deadline)
  db.execute("BEGIN IMMEDIATE")
  db.verifySchema()
  let original=db.byId(7,2)
  var modified=original.form.get()
  modified.summary="Edited fixture"
  let changed=db.updateEvent(original.row.token,original.row.revision,modified)
  doAssert changed.form.get()==modified
  doAssert int64(changed.row.revision)!=int64(original.row.revision)
  var rejected=false
  try:discard db.deleteEvent(original.row.token,original.row.revision)
  except CatchableError:rejected=true
  doAssert rejected
  discard db.deleteEvent(changed.row.token,changed.row.revision)
  doAssert db.events().len==2
  db.execute("ROLLBACK")
