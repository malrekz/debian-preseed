import std/[json,options,strutils,os,times]
import ../../scripts/native/core/deadlines
import ../../scripts/native/calendar/[identity,remote_form,network_wire,network_main,
  icalendar,mutation_contract,dav_protocol,dav_origin,dav_transport,private_worker,
  network_read_owner,schedule_wake,popup_model,popup_projection,popup_owner]
template rejects(body:untyped) =
  block:
    var rejected=false
    try:body
    except CatchableError:rejected=true
    doAssert rejected

# Child mode uses only the inherited fixture socket; no wallet/network.
if commandLineParams() == @["--private-worker","network"]:
  var channel=adoptWorkerChannel()
  let at=deadlineAfter(5000)
  let request=decodeNetworkRequest(channel.receive(at,limit=NetworkRequestLimit))
  let mode=string(request.id)[0]
  if mode=='c':quit(0)
  if mode=='d':
    # Wait for the owner's explicit cancellation; no response or external I/O.
    try:discard channel.receive(at,limit=16)
    except CatchableError:discard
    quit(0)
  let reply=NetworkReply(id:(if mode=='b':operationId(repeat('e',32)) else:request.id),
    action:request.action,account:request.account,outcome:davSuccess)
  channel.send(encodeNetworkReply(reply),at,limit=NetworkReplyLimit)
  quit(0)

let id=operationId(repeat('a',32))
let account=repeat('b',32)
let collection="https://example.invalid/cal/"
let resource=collection & "fixture.ics"
let form=RemoteForm(summary:"Title,;\\",description:"Description\nBEGIN:VEVENT\nUID:injected",
  start:"20261206T150000Z",finish:"20261206T160000Z")
let request=NetworkRequest(id:id,action:mutationQuery,account:account,accountGeneration:generation(1),
  kind:eventKind,collection:collection,resource:resource,uid:"fixture",etag:"*",form:some(form))
var malformed=parseJson(encodeNetworkRequest(request))
malformed["form"]["description"]=newJNull()
rejects:discard decodeNetworkRequest($malformed)
let decoded=decodeNetworkRequest(encodeNetworkRequest(request))
doAssert decoded.form.get().summary==form.summary
let ics=creationIcs(decoded.form.get(),eventKind,calendarUid("fixture"),"20261206T120000Z")
let projection=inspectCalendar(ics,eventKind)
doAssert string(projection.uid)=="fixture"
var repeated=form
repeated.recurrence=remoteWeekly
var repeatedRequest=request
repeatedRequest.form=some(repeated)
let repeatedDecoded=decodeNetworkRequest(encodeNetworkRequest(repeatedRequest))
doAssert repeatedDecoded.form.get().recurrence==remoteWeekly
let recurringProjection=inspectCalendar(creationIcs(repeatedDecoded.form.get(),eventKind,calendarUid("recurring-fixture"),"20261206T120000Z"),eventKind)
doAssert recurringProjection.recurring and not recurringProjection.readOnly
rejects:RemoteForm(summary:"Undated recurrence",recurrence:remoteDaily).validate(taskKind)
rejects:discard parseRemoteRecurrence("FREQ=SECONDLY")
doAssert projection.summary.get()==form.summary
doAssert projection.description.get()==form.description
rejects:validateDate("20260229")
rejects:validateDate("20261206T240000Z")
var bad=request
bad.form=some(RemoteForm(summary:"Invalid",start:"20261207",finish:"20261206"))
rejects:discard encodeNetworkRequest(bad)
bad=request
bad.resource="https://other.invalid/cal/item.ics"
rejects:discard encodeNetworkRequest(bad)
rejects:RemoteForm(summary:"Equal",start:"20261206",due:"20261206").validate(taskKind)
let task=RemoteForm(summary:"Undated")
discard inspectCalendar(creationIcs(task,taskKind,calendarUid("task"),"20261206T120000Z"),taskKind)
let query=NetworkRequest(id:id,action:itemsQuery,account:account,accountGeneration:generation(1),
  kind:taskKind,collection:collection)
let item=ItemProjection(identity:RemoteIdentity(account:accountId(account),collection:collectionId(collection),
  resource:resourceId(resource),uid:calendarUid("fixture"),kind:taskKind),etag:"\"1\"",title:"Task")
let reply=NetworkReply(id:id,action:itemsQuery,account:account,outcome:davSuccess,items: @[item])
doAssert decodeNetworkReply(encodeNetworkReply(reply),query).items.len==1
malformed=parseJson(encodeNetworkReply(reply))
malformed["items"][0]["location"]=newJNull()
rejects:discard decodeNetworkReply($malformed)
var wrong=reply
wrong.items[0].identity.account=accountId(repeat('c',32))
rejects:discard decodeNetworkReply(encodeNetworkReply(wrong),query)
doAssert networkMain(@["invalid"])==64

# Aggregate reply is limited to positively admitted readable collections.
let secondCollection="https://example.invalid/second/"
let catalog=NetworkRequest(id:id,action:catalogQuery,account:account,
  accountGeneration:generation(1),kind:taskKind)
doAssert decodeNetworkRequest(encodeNetworkRequest(catalog)).action==catalogQuery
var secondItem=item
secondItem.identity.collection=collectionId(secondCollection)
secondItem.identity.resource=resourceId(secondCollection & "fixture.ics")
let aggregate=NetworkReply(id:id,action:catalogQuery,account:account,outcome:davSuccess,
  collections: @[CollectionProjection(url:collection,name:"One",readable:true),
    CollectionProjection(url:secondCollection,name:"Two",readable:true)],items: @[item,secondItem],omitted:1)
doAssert decodeNetworkReply(encodeNetworkReply(aggregate),catalog).items.len==2
var badCatalog=parseJson(encodeNetworkReply(aggregate))
badCatalog["collections"][1]["readable"]= %false
rejects:discard decodeNetworkReply($badCatalog,catalog)
badCatalog=parseJson(encodeNetworkReply(aggregate))
badCatalog["items"][1]["collection"]= %"https://example.invalid/unlisted/"
rejects:discard decodeNetworkReply($badCatalog,catalog)
badCatalog=parseJson(encodeNetworkReply(aggregate))
badCatalog["omitted"]= %499
rejects:discard decodeNetworkReply($badCatalog,catalog)

type Scripted = object
  responses:seq[DavResponse]
  methods:seq[DavMethod]
  cursor:int
proc perform(client:var Scripted; request:DavRequest; budget:var DavBudget;
             account:AccountId; generation:Generation):DavResponse =
  doAssert client.cursor<client.responses.len
  client.methods.add(requestMethod(request))
  result=client.responses[client.cursor]
  inc client.cursor
proc xml(content:string):string =
  "<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">" &
    content & "</d:multistatus>"
proc row(href,properties:string):string =
  "<d:response><d:href>" & href & "</d:href><d:propstat><d:prop>" & properties &
    "</d:prop><d:status>HTTP/1.1 200 Fixture</d:status></d:propstat></d:response>"
proc xmlReply(content:string):DavResponse =
  DavResponse(outcome:davSuccess,status:207,body:xml(content))
let cap="<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>" &
  "<c:supported-calendar-component-set><c:comp name=\"VTODO\"/></c:supported-calendar-component-set>"
let taskIcs=creationIcs(task,taskKind,calendarUid("task"),"20261206T120000Z")
let props="<d:getetag>\"v1\"</d:getetag><c:calendar-data>" & taskIcs & "</c:calendar-data>"
let completedProps="<d:getetag>\"v1\"</d:getetag><c:calendar-data>" &
  taskIcs.replace("END:VTODO","PERCENT-COMPLETE:100\r\nEND:VTODO") & "</c:calendar-data>"
var scripted=Scripted(responses: @[
  xmlReply(row("/","<d:current-user-principal><d:href>/principal/</d:href></d:current-user-principal>")),
  xmlReply(row("/principal/","<c:calendar-home-set><d:href>/</d:href></c:calendar-home-set>")),
  xmlReply(row("/cal/",cap) & row("/second/",cap) & row("/blocked/",cap &
    "<d:current-user-privilege-set><d:privilege><d:bind/></d:privilege></d:current-user-privilege-set>")),
  xmlReply(row("/cal/fixture.ics",props)),
  xmlReply(row("/second/fixture.ics",completedProps))])
var budget:DavBudget
let snapshot=readNetwork(scripted,budget,parseOrigin("https://example.invalid"),catalog)
doAssert scripted.methods == @[discoverProperties,discoverProperties,discoverProperties,queryCollection,queryCollection]
doAssert snapshot.collections.len==3 and snapshot.items.len==2
doAssert snapshot.items[0].status!="COMPLETED" and snapshot.items[1].status=="COMPLETED"
doAssert decodeNetworkReply(encodeNetworkReply(snapshot),catalog).items.len==2

# Popup reads both supported component kinds in one discovery pass. The
# bounded worker projection contains no collection/resource URLs or raw ICS.
let popupRequest=NetworkRequest(id:id,action:popupCatalogQuery,account:account,
  accountGeneration:generation(1),kind:eventKind,rangeStart:"2026-12-01",
  rangeEnd:"2027-01-12",displayZone:"Europe/Stockholm")
var popupScript=Scripted(responses:scripted.responses)
var popupBudget:DavBudget
let popupReply=readNetwork(popupScript,popupBudget,parseOrigin("https://example.invalid"),popupRequest)
doAssert popupScript.methods == @[discoverProperties,discoverProperties,discoverProperties,queryCollection,queryCollection]
doAssert popupReply.occurrences.len==2 and popupReply.items.len==0
doAssert popupReply.popupCompleteness==partialRange # blocked collection
for occurrence in popupReply.occurrences:
  doAssert occurrence.undated and occurrence.identity.len==64
let popupEncoded=encodeNetworkReply(popupReply)
doAssert "https://example.invalid" notin popupEncoded
doAssert decodeNetworkReply(popupEncoded,popupRequest).occurrences.len==2
var popupInvalid=popupRequest
popupInvalid.rangeEnd="2027-03-01"
rejects:discard encodeNetworkRequest(popupInvalid)

# Exercise the real child transport, with fake replies only. The runner
# passes an isolated fixture directory and never starts a real provider.
let binary=paramStr(0)
let root=getCurrentDir()
doAssert binary.isAbsolute and root.isAbsolute
for mode in ['a','b','c','d']:
  var session:NetworkReadSession
  var request=catalog
  request.id=operationId(repeat(mode,32))
  let at=deadlineAfter(5000)
  doAssert session.startRead(binary,root,root,request,at)
  doAssert not session.startRead(binary,root,root,request,at)
  doAssert session.responseDescriptor()>=0 and session.deadline().get()==at
  if mode=='d':
    session.abortRead()
    session.abortRead()
  else:
    var wake=openScheduleWake()
    wake.arm(some(getTime().toUnix()+6))
    while session.active():
      let reasons=wake.wait(-1,-1,worker=session.responseDescriptor())
      if workerWake in reasons or dueWake in reasons:discard session.advanceRead()
  let outcome=session.readResult()
  doAssert not outcome.stopRequired and session.responseDescriptor()<0 and session.deadline().isNone
  case mode
  of 'a':doAssert outcome.state==readComplete and outcome.reply.isSome
  of 'b':doAssert outcome.state==readInvalid and outcome.reply.isNone
  else:doAssert outcome.state==readInterrupted and outcome.reply.isNone

# The coordinator can request only the enrolled catalog before knowing its
# account identity. All item identities must still match the bound reply.
var enrolled=catalog
enrolled.account=""
doAssert decodeNetworkRequest(encodeNetworkRequest(enrolled)).account==""
doAssert decodeNetworkReply(encodeNetworkReply(aggregate),enrolled).account==account
var foreign=aggregate
foreign.items[0].identity.account=accountId(repeat('f',32))
rejects:discard decodeNetworkReply(encodeNetworkReply(foreign),enrolled)
var unboundItem=query
unboundItem.account=""
rejects:discard encodeNetworkRequest(unboundItem)

doAssert parseRemoteDateInput("2028-02-29")=="20280229"
rejects:discard parseRemoteDateInput("2026-02-29")
rejects:discard parseRemoteDateInput("2026-12-06T09:30:00+01:00")

# Read-only coordinator snapshot correlation, navigation and invalidation.
var popupOwner:PopupOwner
let monthRequest=PopupRequest(id:id,verb:monthOverview,year:2026,month:12,
  zone:displayZone("Europe/Stockholm"),includeEvents:true,
  includePendingTasks:true,includeCompletedTasks:true)
# The wire contract must preserve admitted calendar labels and reject bad
# labels on both the producer and consumer sides.
var filtered=monthRequest
filtered.calendars = @["Work", "Calendar"]
doAssert decodeRequest(encodeRequest(filtered)).calendars == filtered.calendars
for label in ["", "bad\nname", repeat('x', MaxCalendarNameBytes + 1), "\xff"]:
  var invalid=monthRequest
  invalid.calendars = @[label]
  rejects:discard encodeRequest(invalid)
  var requestNode=parseJson(encodeRequest(monthRequest))
  requestNode["calendars"] = %*[label]
  rejects:discard decodeRequest($requestNode)
var tooMany=monthRequest
tooMany.calendars=newSeq[string](MaxCalendars + 1)
for name in tooMany.calendars.mitems:name="Calendar"
rejects:discard encodeRequest(tooMany)
let nativeCommand=networkCommand(monthRequest)
doAssert nativeCommand.action==popupCatalogQuery and
  daysBetween(parseCivilDate(nativeCommand.rangeStart),parseCivilDate(nativeCommand.rangeEnd))==42
let monthReply=popupOwner.publish(monthRequest,popupReply,1000,"2026-12-06T12:00:00Z")
doAssert monthReply.days.len==42 and monthReply.token.len==64
let decodedMonth=decodeReply(encodeReply(monthReply),monthRequest)
doAssert decodedMonth.token==monthReply.token
doAssert decodedMonth.days.len==GridCellCount
doAssert encodeReply(decodedMonth)==encodeReply(monthReply)
var wrongMonth=monthRequest
wrongMonth.id=operationId(repeat('e',32))
rejects:discard decodeReply(encodeReply(monthReply),wrongMonth)
var malformedMonth=parseJson(encodeReply(monthReply))
malformedMonth["days"][0]["summary"]["events"]=newJNull()
rejects:discard decodeReply($malformedMonth,monthRequest)
let dayRequest=PopupRequest(id:operationId(repeat('f',32)),verb:dayOverview,
  date:"2026-12-06",zone:monthRequest.zone,includeEvents:true,
  includePendingTasks:true,includeCompletedTasks:true,snapshot:monthReply.token)
let dayResult=popupOwner.dayReply(dayRequest,1100)
doAssert dayResult.undatedTaskCount==2 and dayResult.rows.len==0
doAssert encodeReply(decodeReply(encodeReply(dayResult),dayRequest))==encodeReply(dayResult)
# Nonempty row projection must retain the validated decoded occurrence.
var populatedDay=dayResult
let selectedDay=parseCivilDate(dayRequest.date)
populatedDay.rows.add(Occurrence(identity:repeat('a',64),kind:eventOccurrence,
  title:"Fixture event",calendarLabel:"Work",startDate:selectedDay,
  endDateExclusive:selectedDay.addDays(1),startMinutes:540,endMinutes:600,readOnly:true))
let decodedDay=decodeReply(encodeReply(populatedDay),dayRequest)
doAssert decodedDay.rows.len==1 and decodedDay.rows[0].title=="Fixture event"
doAssert decodedDay.rows[0].overlaps(selectedDay)
doAssert encodeReply(decodedDay)==encodeReply(populatedDay)
var malformedDay=parseJson(encodeReply(populatedDay))
malformedDay["rows"][0]["start_minutes"]= %(MinutesPerDay+1)
rejects:discard decodeReply($malformedDay,dayRequest)
var wrongDay=dayRequest
wrongDay.snapshot=repeat('0',64)
doAssert popupOwner.dayReply(wrongDay,1100).token.len==0
doAssert popupOwner.dayReply(dayRequest,1000+SnapshotLifetimeMillis).token.len==0
