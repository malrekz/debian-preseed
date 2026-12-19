## Pure XML fixtures. No network, external paths, real account or wallet.
import std/[options, strutils]
import ../../scripts/native/calendar/[identity, dav_origin, dav_xml]
template rejects(code: untyped) =
  block:
    var matched = false
    try: code
    except DavXmlError, DavUrlError: matched = true
    doAssert matched
let origin = parseOrigin("https://fixture.invalid")
let base = collectionUrl(origin, "/cal/")
proc envelope(content: string): string =
  "<d:multistatus xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">" &
    content & "</d:multistatus>"
proc row(href, props: string; code = "200"): string =
  "<d:response><d:href>" & href & "</d:href><d:propstat><d:prop>" & props &
    "</d:prop><d:status>HTTP/1.1 " & code & " Fixture</d:status></d:propstat></d:response>"
let props = "<d:getetag>\"v1\"</d:getetag><c:calendar-data>BEGIN:VCALENDAR&#10;" &
  "END:VCALENDAR&#10;</c:calendar-data>"
let good = parseMultiStatus(envelope(row("a.ics", props) &
  "<d:response><d:href>b.ics</d:href><d:status>HTTP/1.1 404 Missing</d:status></d:response>"),
  origin, base)
doAssert good.rows.len == 2
doAssert property(good.rows[0], dataProp).get().text == "BEGIN:VCALENDAR\nEND:VCALENDAR\n"
doAssert good.rows[1].explicitAbsence()
verifyMultiget(good, base, [resourceIn(base,"a.ics"), resourceIn(base,"b.ics")])
rejects:
  verifyMultiget(good, base, [resourceIn(base,"a.ics")])
let denied = parseMultiStatus(envelope(row("a.ics",props,"403")), origin, base)
doAssert not denied.rows[0].explicitAbsence()
doAssert property(denied.rows[0], dataProp).isNone
doAssert denied.rows[0].properties[dataProp].get().status == 403
rejects:
  verifyMultiget(denied, base, [resourceIn(base,"a.ics")])
let discovery = parseMultiStatus(envelope(row("/principal/me/",
  "<c:calendar-home-set><d:href>one/</d:href><d:href>two/</d:href></c:calendar-home-set>")),
  origin, base)
let homes = property(discovery.rows[0], homesProp).get().hrefs
doAssert urlText(homes[0]) == "https://fixture.invalid/principal/me/one/"
doAssert urlText(homes[1]) == "https://fixture.invalid/principal/me/two/"
let cap = parseMultiStatus(envelope(row("/cal/",
  "<d:resourcetype><d:collection/><c:calendar/></d:resourcetype>" &
  "<c:supported-calendar-component-set><c:comp name=\"VTODO\"/></c:supported-calendar-component-set>" &
  "<d:current-user-privilege-set><d:privilege><d:write-content/></d:privilege></d:current-user-privilege-set>")),
  origin, base)
doAssert property(cap.rows[0], typeProp).get().calendar
doAssert property(cap.rows[0], componentsProp).get().kinds == {taskKind}
doAssert property(cap.rows[0], privilegesProp).get().privileges == {contentPrivilege}
for bad in [
  envelope(row("a.ics",props) & row("%61.ics",props)),
  envelope(row("https://other.invalid/a.ics",props)),
  envelope(row("a.ics",props & "<d:getetag>\"v2\"</d:getetag>")),
  envelope(row("a.ics","<c:calendar-data>" & repeat("x",256*1024+1) & "</c:calendar-data>")),
  envelope(row("a.ics","<c:calendar-data><c:comp name=\"VEVENT\"/></c:calendar-data>")),
  "<!DOCTYPE x [<!ENTITY fixture 'blocked'>]>" & envelope(""),
  envelope("<x:include xmlns:x=\"http://www.w3.org/2001/XInclude\" href=\"blocked\"/>"),
  envelope(repeat("<d:response>",25) & repeat("</d:response>",25)),
  "<multistatus/>"]:
  rejects:
    discard parseMultiStatus(bad, origin, base)
