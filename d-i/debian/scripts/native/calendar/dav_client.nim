## CalDAV discovery and fresh-resource read composition for the network role.
## Uses the fixed request constructors, bounded HTTP and libxml2 decoding.
## No wallet access, database, GTK, cache-authorized writes, or retry loop.
import std/[algorithm, options, sets, strutils]
import ./[identity, dav_origin, dav_protocol, dav_transport, dav_xml, icalendar, popup_model]

type
  DavClientError* = object of CatchableError
    outcome*: DavOutcome
  CollectionCapability* = object
    url*: DavUrl
    name*: string
    kinds*: set[CalendarKind]
    componentSupportKnown*: bool
    readAllowed*, createAllowed*, updateAllowed*, deleteAllowed*: bool
  FreshItem* = object
    # Worker-only projection; raw body never enters GTK or Lua.
    identity*: RemoteIdentity
    etag*: string
    projection*: IcalProjection
    raw*: string
    readOnly*: bool
  ReadIssue* = enum itemAvailable, itemInvalid, itemUnsupported, itemMissing,
    itemUnverified
  ItemObservation* = object
    url*: DavUrl
    issue*: ReadIssue
    item*: Option[FreshItem]
  CollectionListing* = object
    observations*: seq[ItemObservation]

const
  MaxCollections* = 64
  MaxItems* = 500
  PropfindPrefix = "<d:propfind xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\"><d:prop>"
  PropfindSuffix = "</d:prop></d:propfind>"
  PrincipalQuery* = PropfindPrefix & "<d:current-user-principal/>" & PropfindSuffix
  HomesQuery* = PropfindPrefix & "<c:calendar-home-set/>" & PropfindSuffix
  CollectionsQuery* = PropfindPrefix & "<d:resourcetype/><d:displayname/>" &
    "<d:current-user-privilege-set/><c:supported-calendar-component-set/>" & PropfindSuffix

proc fail(outcome = davRejected) {.noreturn.} =
  var error = newException(DavClientError, "calendar discovery or read " & $outcome)
  error.outcome = outcome
  raise error

proc sameUrl(a, b: DavUrl): bool = urlText(a) == urlText(b)

proc kindName(kind: CalendarKind): string =
  if kind == eventKind: "VEVENT" else: "VTODO"

proc propertiesResponse[T](client: var T; budget: var DavBudget;
                           account: AccountId; authGeneration: Generation;
                           target: DavUrl; body: string; depth: int): DavMultiStatus =
  ## T is the native worker session or a private scripted fixture. It is
  ## never selected by a caller or loaded dynamically.
  mixin perform
  var request = properties(target, body, depth)
  let origin = originOf(target)
  for hop in 0..3:
    let response = client.perform(request, budget, account, authGeneration)
    if response.outcome == davRedirect:
      if response.location.len == 0 or hop == 3: fail()
      request = redirectProperties(request, response.location, hop)
      continue
    if response.outcome != davSuccess: fail(response.outcome)
    if response.status != 207: fail()
    result = parseMultiStatus(response.body, origin, requestUrl(request))
    if depth == 0 and (result.rows.len != 1 or
        not sameUrl(result.rows[0].url, requestUrl(request))):
      fail()
    return
  fail()

proc requiredProperty(row: DavRow; key: DavProperty): DavPropertyValue =
  let value = property(row, key)
  if value.isNone: fail()
  value.get()

proc inHome(home, url: DavUrl): bool =
  if not sameOrigin(originOf(home), originOf(url)): return false
  let prefix = pathOf(home)
  let path = pathOf(url)
  if not prefix.endsWith("/") or not path.endsWith("/") or not path.startsWith(prefix):
    return false
  if path == prefix: return true
  let tail = path[prefix.len ..< path.len - 1]
  tail.len > 0 and '/' notin tail

proc capabilitiesFor(rows: DavMultiStatus; home: DavUrl;
                     kinds: set[CalendarKind]): seq[CollectionCapability] =
  for row in rows.rows:
    let types = property(row, typeProp)
    if types.isNone or not types.get().calendar: continue
    if not inHome(home, row.url) or not types.get().collection: fail()
    let components = property(row, componentsProp)
    # Legacy discovery admitted both kinds when the optional property was
    # missing. Keep read discovery, but do not grant mutation capability
    # until actual component support is positively verified.
    let supported = if components.isSome: components.get().kinds else: {eventKind, taskKind}
    if (kinds * supported) == {}: continue
    let grants = property(row, privilegesProp)
    let known = components.isSome and grants.isSome
    let privileges: set[DavPrivilege] = if grants.isSome: grants.get().privileges else: {}
    let allWrite = allPrivilege in privileges or writePrivilege in privileges
    let name = property(row, displayNameProp)
    var label = if name.isSome: name.get().text else: ""
    if label.len == 0: label = "Calendar"
    # Bound presentation; keep whole valid UTF-8 bytes or use generic label.
    if label.len > 1024: label = "Calendar"
    result.add(CollectionCapability(url: row.url, name: label, kinds: supported,
      componentSupportKnown: components.isSome,
      readAllowed: grants.isNone or readPrivilege in privileges or allPrivilege in privileges,
      createAllowed: known and (allWrite or bindPrivilege in privileges),
      updateAllowed: known and (allWrite or contentPrivilege in privileges),
      deleteAllowed: known and (allWrite or unbindPrivilege in privileges)))

proc capabilities*(rows: DavMultiStatus; home: DavUrl;
                   kind: CalendarKind): seq[CollectionCapability] =
  capabilitiesFor(rows, home, {kind})

proc discoverCalendarKinds*[T](client: var T; budget: var DavBudget; origin: DavOrigin;
                              account: AccountId; authGeneration: Generation;
                              kinds: set[CalendarKind]): seq[CollectionCapability] =
  if kinds == {}: fail()
  let principalRows = propertiesResponse(client, budget, account, authGeneration,
                                         rootUrl(origin), PrincipalQuery, 0)
  let principal = requiredProperty(principalRows.rows[0], principalProp).hrefs[0]
  let homeRows = propertiesResponse(client, budget, account, authGeneration,
                                    principal, HomesQuery, 0)
  # Capture the complete canonical home set before any per-home response.
  let homes = requiredProperty(homeRows.rows[0], homesProp).hrefs
  var seen = initHashSet[string]()
  for home in homes:
    if not pathOf(home).endsWith("/"): fail()
    let rows = propertiesResponse(client, budget, account, authGeneration,
                                   home, CollectionsQuery, 1)
    for cap in capabilitiesFor(rows, home, kinds):
      let canonical = urlText(cap.url)
      if canonical in seen or result.len >= MaxCollections: fail()
      seen.incl(canonical)
      result.add(cap)
  if result.len == 0: fail(davAbsent)
  result.sort(proc(a, b: CollectionCapability): int =
    result = cmp(a.name.toLowerAscii(), b.name.toLowerAscii())
    if result == 0: result = cmp(urlText(a.url), urlText(b.url)))

proc discoverCalendars*[T](client: var T; budget: var DavBudget; origin: DavOrigin;
                          account: AccountId; authGeneration: Generation;
                          kind: CalendarKind): seq[CollectionCapability] =
  discoverCalendarKinds(client, budget, origin, account, authGeneration, {kind})

proc decodeItem(account: AccountId; collection, url: DavUrl; kind: CalendarKind;
                raw, etag: string): FreshItem =
  let resource = resourceIn(collection, urlText(url))
  let projection = inspectCalendar(raw, kind)
  result = FreshItem(identity: RemoteIdentity(account: account,
    collection: collectionId(urlText(collection)),
    resource: resourceId(urlText(resource)), uid: projection.uid, kind: kind),
    etag: etag, projection: projection, raw: raw,
    readOnly: projection.readOnly or not strongEtag(etag))

proc freshResource*[T](client: var T; budget: var DavBudget; account: AccountId;
                       authGeneration: Generation; collection: DavUrl;
                       href: string; kind: CalendarKind;
                       expectedUid: Option[CalendarUid] = none(CalendarUid)): FreshItem =
  mixin perform
  let request = getResource(collection, href)
  let response = client.perform(request, budget, account, authGeneration)
  if response.outcome != davSuccess: fail(response.outcome)
  if response.status != 200: fail()
  result = decodeItem(account, collection, requestUrl(request), kind,
                      response.body, response.etag)
  if expectedUid.isSome and string(expectedUid.get()) != string(result.identity.uid):
    fail(davConflict)

proc calendarQuery*(kind: CalendarKind): string =
  "<c:calendar-query xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">" &
    "<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter>" &
    "<c:comp-filter name=\"VCALENDAR\"><c:comp-filter name=\"" & kindName(kind) &
    "\"/></c:comp-filter></c:filter></c:calendar-query>"

proc utcBoundary(value: string): string =
  let date = parseCivilDate(value)
  date.text.replace("-", "") & "T000000Z"

proc calendarRangeQuery*(kind: CalendarKind; first, last: string): string =
  let start = utcBoundary(first)
  let finish = utcBoundary(last)
  if parseCivilDate(first) >= parseCivilDate(last): fail()
  result = "<c:calendar-query xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">" &
    "<d:prop><d:getetag/><c:calendar-data/></d:prop><c:filter>" &
    "<c:comp-filter name=\"VCALENDAR\"><c:comp-filter name=\"" & kindName(kind) &
    "\"><c:time-range start=\"" & start & "\" end=\"" & finish &
    "\"/></c:comp-filter></c:comp-filter></c:filter></c:calendar-query>"
  if result.len > MaxDavRequest: fail()

proc xmlText(value: string): string =
  for ch in value:
    case ch
    of '&': result.add("&amp;")
    of '<': result.add("&lt;")
    of '>': result.add("&gt;")
    else: result.add(ch)

proc multigetQuery*(collection: DavUrl; urls: openArray[DavUrl]): string =
  if urls.len notin 1..64: fail()
  result = "<c:calendar-multiget xmlns:d=\"DAV:\" xmlns:c=\"urn:ietf:params:xml:ns:caldav\">" &
    "<d:prop><d:getetag/><c:calendar-data/></d:prop>"
  var seen = initHashSet[string]()
  for url in urls:
    let resource = resourceIn(collection, urlText(url))
    let canonical = urlText(resource)
    if canonical in seen: fail()
    seen.incl(canonical)
    result.add("<d:href>" & xmlText(pathOf(resource)) & "</d:href>")
  result.add("</c:calendar-multiget>")
  if result.len > MaxDavRequest: fail()

proc observations*(decoded: DavMultiStatus; account: AccountId;
                   collection: DavUrl; kind: CalendarKind;
                   allowExplicitAbsence = false): CollectionListing =
  if decoded.rows.len > MaxItems: fail()
  for row in decoded.rows:
    let url = resourceIn(collection, urlText(row.url))
    var observation = ItemObservation(url: url, issue: itemUnverified)
    if row.explicitAbsence():
      if allowExplicitAbsence: observation.issue = itemMissing
    else:
      let data = property(row, dataProp)
      let etag = property(row, etagProp)
      if data.isSome and etag.isSome and row.directStatus in [0,200]:
        try:
          let item = decodeItem(account, collection, url, kind, data.get().text, etag.get().text)
          observation.item = some(item)
          observation.issue = itemAvailable
        except IcalError as error:
          observation.issue = if error.kind in {unsupportedIcal, scheduledIcal}: itemUnsupported else: itemInvalid
        except ValueError:
          observation.issue = itemInvalid
    # A bad resource gets its own redacted result; do not make a whole
    # valid response set vanish or treat malformed content as deletion.
    result.observations.add(observation)

proc listCollection*[T](client: var T; budget: var DavBudget; account: AccountId;
                        authGeneration: Generation; collection: DavUrl;
                        kind: CalendarKind): CollectionListing =
  mixin perform
  let request = reportCollection(collection, calendarQuery(kind))
  let response = client.perform(request, budget, account, authGeneration)
  if response.outcome != davSuccess: fail(response.outcome)
  if response.status != 207: fail()
  observations(parseMultiStatus(response.body, originOf(collection), collection),
               account, collection, kind)

proc listCollectionRange*[T](client: var T; budget: var DavBudget; account: AccountId;
                             authGeneration: Generation; collection: DavUrl;
                             kind: CalendarKind; first, last: string): CollectionListing =
  mixin perform
  let request = reportCollection(collection, calendarRangeQuery(kind, first, last))
  let response = client.perform(request, budget, account, authGeneration)
  if response.outcome != davSuccess: fail(response.outcome)
  if response.status != 207: fail()
  observations(parseMultiStatus(response.body, originOf(collection), collection),
               account, collection, kind)

proc refreshResources*[T](client: var T; budget: var DavBudget; account: AccountId;
                          authGeneration: Generation; collection: DavUrl;
                          urls: openArray[DavUrl]; kind: CalendarKind): CollectionListing =
  mixin perform
  let request = reportCollection(collection, multigetQuery(collection, urls))
  let response = client.perform(request, budget, account, authGeneration)
  if response.outcome != davSuccess: fail(response.outcome)
  if response.status != 207: fail()
  let decoded = parseMultiStatus(response.body, originOf(collection), collection)
  # Require the exact requested set before treating any explicit absence as
  # authoritative. Missing/forbidden properties remain unverified.
  if decoded.rows.len != urls.len: fail()
  var expected = initHashSet[string]()
  for url in urls: expected.incl(urlText(resourceIn(collection, urlText(url))))
  for row in decoded.rows:
    let canonical = urlText(resourceIn(collection, urlText(row.url)))
    if canonical notin expected: fail()
    expected.excl(canonical)
  if expected.len != 0: fail()
  observations(decoded, account, collection, kind, allowExplicitAbsence = true)
