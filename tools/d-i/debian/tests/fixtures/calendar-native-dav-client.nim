## Scripted worker transport, real native XML and libical. No network/wallet.
import std/[options, strutils]
import ../../scripts/native/calendar/[identity, dav_origin, dav_protocol,
  dav_transport, dav_xml, dav_client, icalendar, mutation_contract, dav_mutations]
type Scripted = object
  responses: seq[DavResponse]
  requests: seq[DavRequest]
  cursor: int
proc perform(client: var Scripted; request: DavRequest; budget: var DavBudget;
             account: AccountId; authGeneration: Generation): DavResponse =
  doAssert int64(authGeneration) == 1
  doAssert string(account) == repeat("a",32)
  doAssert client.cursor < client.responses.len
  client.requests.add(request)
  result = client.responses[client.cursor]
  inc client.cursor

let origin = parseOrigin("https://fixture.invalid")
let account = accountId(repeat("a",32))
let authGen = generation(1)
var budget: DavBudget # Mock never reads time.
proc xml(content: string): string =
  "<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">" &
    content & "</d:multistatus>"
proc row(href, props: string; code = "200"): string =
  "<d:response><d:href>" & href & "</d:href><d:propstat><d:prop>" & props &
    "</d:prop><d:status>HTTP/1.1 " & code & " Fixture</d:status></d:propstat></d:response>"
proc reply(raw: string): DavResponse = DavResponse(outcome:davSuccess,status:207,body:raw)
let types = "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>"
let components = "<c:supported-calendar-component-set><c:comp name=\"VTODO\"/></c:supported-calendar-component-set>"
let grant = "<d:current-user-privilege-set><d:privilege><d:read/></d:privilege>" &
  "<d:privilege><d:write-content/></d:privilege></d:current-user-privilege-set>"
var client = Scripted(responses: @[
  reply(xml(row("/", "<d:current-user-principal><d:href>/principal/me/</d:href></d:current-user-principal>"))),
  reply(xml(row("/principal/me/", "<c:calendar-home-set><d:href>one/</d:href><d:href>two/</d:href></c:calendar-home-set>"))),
  reply(xml(row("/principal/me/one/cal/", types & components & grant & "<d:displayname>Alpha</d:displayname>"))),
  reply(xml(row("/principal/me/two/cal/", types & "<d:displayname>Beta</d:displayname>")))
])
let calendars = discoverCalendars(client,budget,origin,account,authGen,taskKind)
doAssert calendars.len == 2
doAssert urlText(requestUrl(client.requests[2])) == "https://fixture.invalid/principal/me/one/"
doAssert urlText(requestUrl(client.requests[3])) == "https://fixture.invalid/principal/me/two/"
doAssert calendars[0].updateAllowed and not calendars[0].createAllowed
doAssert not calendars[1].componentSupportKnown and not calendars[1].updateAllowed
let collection = calendars[0].url
let ics = "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Fixture//EN\r\nBEGIN:VTODO\r\nUID:one\r\nSUMMARY:Task\r\nEND:VTODO\r\nEND:VCALENDAR\r\n"
client.responses.add(DavResponse(outcome:davSuccess,status:200,etag:"\"v1\"",body:ics))
let item = freshResource(client,budget,account,authGen,collection,"one.ics",taskKind,some(calendarUid("one")))
doAssert string(item.identity.uid) == "one" and not item.readOnly
client.responses.add(DavResponse(outcome:davSuccess,status:200,etag:"\"v2\"",body:ics))
var conflict = false
try:
  discard freshResource(client,budget,account,authGen,collection,"one.ics",taskKind,some(calendarUid("other")))
except DavClientError as error: conflict = error.outcome == davConflict
doAssert conflict
let props = "<d:getetag>\"v1\"</d:getetag><c:calendar-data>" & ics & "</c:calendar-data>"
client.responses.add(reply(xml(row("one.ics",props) &
  row("broken.ics","<d:getetag>\"v2\"</d:getetag><c:calendar-data>broken</c:calendar-data>"))))
let listed = listCollection(client,budget,account,authGen,collection,taskKind)
doAssert listed.observations.len == 2
doAssert listed.observations[0].issue == itemAvailable
doAssert listed.observations[1].issue == itemInvalid
client.responses.add(reply(xml(row("one.ics",props) &
  "<d:response><d:href>gone.ics</d:href><d:status>HTTP/1.1 410 Gone</d:status></d:response>")))
let refreshed = refreshResources(client,budget,account,authGen,collection,
  [resourceIn(collection,"one.ics"), resourceIn(collection,"gone.ics")],taskKind)
doAssert refreshed.observations[1].issue == itemMissing
client.responses.add(reply(xml(row("one.ics",props))))
var incomplete = false
try:
  discard refreshResources(client,budget,account,authGen,collection,
    [resourceIn(collection,"one.ics"), resourceIn(collection,"gone.ics")],taskKind)
except DavClientError: incomplete = true
doAssert incomplete


# Preparation performs fresh discovery and GET, not a mutation. A matching
# one-use permit admits one conditional request. Wrong/duplicate permits
# cannot cross the fake transport boundary.
block:
  let selected = item.identity
  let id = operationId(repeat("b",32))
  let p1 = reply(xml(row("/", "<d:current-user-principal><d:href>/principal/me/</d:href></d:current-user-principal>")))
  let p2 = reply(xml(row("/principal/me/", "<c:calendar-home-set><d:href>one/</d:href></c:calendar-home-set>")))
  let p3 = reply(xml(row("/principal/me/one/cal/",types & components & grant)))
  let get = DavResponse(outcome:davSuccess,status:200,etag:"\"v1\"",body:ics)
  client.responses.add(@[p1,p2,p3,get])
  let before = client.requests.len
  var prepared = preflight(client,budget,origin,id,selected,authGen,
    editCalendarMetadata,"\"v1\"",MetadataPatch(summary:some("Changed")),"20261206T120000Z")
  doAssert client.requests.len == before+4
  let descriptor = prepared.describe()
  let permit = DispatchPermit(descriptor:descriptor,fenceRevision:revision(10))
  var wrong = permit
  wrong.descriptor.bodyDigest = repeat("0",64)
  var refused = false
  try: discard prepared.dispatch(wrong,client,budget)
  except MutationPreparationError: refused = true
  doAssert refused and client.requests.len == before+4
  client.responses.add(DavResponse(outcome:davSuccess,status:204,etag:"\"v2\""))
  let receipt = prepared.dispatch(permit,client,budget)
  doAssert validates(receipt,permit) and receipt.kind == mutationAcknowledged
  doAssert requestMethod(client.requests[^1]) == replaceResource
  doAssert requestEtag(client.requests[^1]) == "\"v1\""
  refused = false
  try: discard prepared.dispatch(permit,client,budget)
  except MutationPreparationError: refused = true
  doAssert refused and client.requests.len == before+5
  client.responses.add(@[p1,p2,p3,DavResponse(outcome:davSuccess,status:200,etag:"\"v3\"",body:ics)])
  refused = false
  try:
    discard preflight(client,budget,origin,operationId(repeat("c",32)),selected,authGen,
      editCalendarMetadata,"\"v1\"",MetadataPatch(summary:some("Changed")),"20261206T120000Z")
  except MutationPreparationError as error: refused = error.outcome == davConflict
  doAssert refused
