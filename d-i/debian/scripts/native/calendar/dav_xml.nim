## Typed CalDAV multistatus decoder. Consumes one response subtree at a
## time, never an arbitrary libxml2 DOM. Unknown extension properties have
## no authority. No secret, network, filesystem or UI access.
import std/[options, strutils, sets]
from std/unicode import validateUtf8
import ./[identity, dav_origin, dav_protocol, borrowed_text]

{.compile: "dav_xml.c".}
type
  XmlEvent {.importc: "struct lc_xml_event", header: "\"dav_xml.h\"", bycopy.} = object
    kind, depth, empty: cint
    name, ns, text: BorrowedText
    text_len: csize_t
{.push importc, cdecl, header: "\"dav_xml.h\"".}
proc lc_xml_open(raw: cstring; length: csize_t): pointer
proc lc_xml_close(reader: pointer)
proc lc_xml_next(reader: pointer; event: ptr XmlEvent): cint
proc lc_xml_component_name(reader: pointer; output: cstring; capacity: csize_t): cint
{.pop.}

type
  DavXmlError* = object of CatchableError
  DavProperty* = enum principalProp, homesProp, typeProp, displayNameProp,
    privilegesProp, componentsProp, etagProp, dataProp, syncTokenProp
  DavPrivilege* = enum allPrivilege, writePrivilege, bindPrivilege,
    contentPrivilege, unbindPrivilege, readPrivilege
  DavPropertyValue* = object
    status*: int
    text*: string
    hrefs*: seq[DavUrl]
    calendar*, collection*: bool
    kinds*: set[CalendarKind]
    privileges*: set[DavPrivilege]
  DavRow* = object
    url*: DavUrl
    directStatus*: int # 0 = propstat response
    properties*: array[DavProperty, Option[DavPropertyValue]]
  DavMultiStatus* = object
    rows*: seq[DavRow]
    syncToken*: Option[string]
  Element {.acyclic.} = ref object
    ns, name, text, componentName: string
    children: seq[Element]

const
  DavNs = "DAV:"
  CalNs = "urn:ietf:params:xml:ns:caldav"
  MaxRows* = 501
  MaxCalendarData = 256 * 1024

proc reject() {.noreturn.} =
  raise newException(DavXmlError, "invalid calendar multistatus response")

proc tag(node: Element; ns, name: string): bool =
  node.ns == ns and node.name == name

proc plain(node: Element; limit: int; empty = false): string =
  if node.children.len != 0 or node.text.len > limit or
      (not empty and node.text.len == 0) or validateUtf8(node.text) != -1: reject()
  node.text

proc container(node: Element) =
  if node.text.strip().len != 0: reject()

proc one(node: Element; ns, name: string; required = true): Element =
  for child in node.children:
    if child.tag(ns, name):
      if result != nil: reject()
      result = child
  if required and result == nil: reject()

proc statusCode(node: Element): int =
  let value = plain(node, 512).strip()
  for ch in value:
    if ord(ch) < 32 or ord(ch) == 127: reject()
  let fields = value.split(' ', maxsplit = 2)
  if fields.len < 2 or not fields[0].startsWith("HTTP/") or
      fields[0].len <= 5 or fields[1].len != 3: reject()
  for ch in fields[0][5 .. ^1]:
    if ch notin {'0'..'9','.'}: reject()
  for ch in fields[1]:
    if ch notin {'0'..'9'}: reject()
    result = result * 10 + ord(ch) - ord('0')
  if result notin 100..599: reject()

proc propertyId(node: Element): Option[DavProperty] =
  if node.ns == DavNs:
    case node.name
    of "current-user-principal": return some(principalProp)
    of "resourcetype": return some(typeProp)
    of "displayname": return some(displayNameProp)
    of "current-user-privilege-set": return some(privilegesProp)
    of "getetag": return some(etagProp)
    of "sync-token": return some(syncTokenProp)
    else: discard
  elif node.ns == CalNs:
    case node.name
    of "calendar-home-set": return some(homesProp)
    of "supported-calendar-component-set": return some(componentsProp)
    of "calendar-data": return some(dataProp)
    else: discard
  none(DavProperty)

proc propertyValue(node: Element; kind: DavProperty; status: int;
                   origin: DavOrigin; base: DavUrl): DavPropertyValue =
  result.status = status
  # A non-200 property cannot contribute any value or capability.
  if status != 200: return
  case kind
  of principalProp, homesProp:
    container(node)
    var seen = initHashSet[string]()
    for child in node.children:
      if not child.tag(DavNs, "href"): reject()
      let url = resolveHref(origin, base, plain(child, MaxDavUrl).strip())
      let canonical = urlText(url)
      if canonical in seen: reject()
      seen.incl(canonical)
      result.hrefs.add(url)
    if kind == principalProp and result.hrefs.len != 1: reject()
    if kind == homesProp and result.hrefs.len notin 1..4: reject()
  of typeProp:
    container(node)
    for child in node.children:
      if child.tag(CalNs, "calendar"):
        if result.calendar: reject()
        result.calendar = true
      elif child.tag(DavNs, "collection"):
        if result.collection: reject()
        result.collection = true
  of componentsProp:
    container(node)
    var seen = initHashSet[string]()
    for child in node.children:
      if not child.tag(CalNs, "comp") or child.componentName.len == 0 or
          child.componentName in seen: reject()
      seen.incl(child.componentName)
      case child.componentName
      of "VEVENT": result.kinds.incl(eventKind)
      of "VTODO": result.kinds.incl(taskKind)
      else: discard
  of privilegesProp:
    container(node)
    for child in node.children:
      if not child.tag(DavNs, "privilege"): reject()
      container(child)
      if child.children.len != 1: reject()
      let grant = child.children[0]
      if grant.ns != DavNs: continue
      case grant.name
      of "all": result.privileges.incl(allPrivilege)
      of "write": result.privileges.incl(writePrivilege)
      of "bind": result.privileges.incl(bindPrivilege)
      of "write-content": result.privileges.incl(contentPrivilege)
      of "unbind": result.privileges.incl(unbindPrivilege)
      of "read": result.privileges.incl(readPrivilege)
      else: discard
  of displayNameProp:
    result.text = plain(node, 4096, empty = true)
  of etagProp:
    result.text = plain(node, 258)
  of dataProp:
    result.text = plain(node, MaxCalendarData)
  of syncTokenProp:
    result.text = plain(node, 4096)

proc decodeRow(node: Element; origin: DavOrigin; base: DavUrl): DavRow =
  container(node)
  let href = one(node, DavNs, "href")
  result.url = resolveHref(origin, base, plain(href, MaxDavUrl).strip())
  let status = one(node, DavNs, "status", required = false)
  if status != nil: result.directStatus = statusCode(status)
  var groups = 0
  for child in node.children:
    if child.tag(DavNs, "href") or child.tag(DavNs, "status") or
        child.tag(DavNs, "responsedescription") or child.tag(DavNs, "error"):
      continue
    if not child.tag(DavNs, "propstat"): reject()
    inc groups
    container(child)
    let code = statusCode(one(child, DavNs, "status"))
    let props = one(child, DavNs, "prop")
    container(props)
    for member in child.children:
      if not (member.tag(DavNs, "status") or member.tag(DavNs, "prop") or
              member.tag(DavNs, "responsedescription") or member.tag(DavNs, "error")):
        reject()
    for prop in props.children:
      let id = propertyId(prop)
      if id.isNone: continue
      let kind = id.get()
      if result.properties[kind].isSome: reject()
      result.properties[kind] = some(propertyValue(prop, kind, code, origin, result.url))
  if groups == 0 and result.directStatus == 0: reject()
  if groups > 0 and result.directStatus notin [0, 200]: reject()
  if groups == 0 and result.directStatus == 200: reject()

proc property*(row: DavRow; kind: DavProperty): Option[DavPropertyValue] =
  let value = row.properties[kind]
  if value.isSome and value.get().status == 200: value
  else: none(DavPropertyValue)

proc explicitAbsence*(row: DavRow): bool = row.directStatus in [404, 410]

proc parseMultiStatus*(raw: string; origin: DavOrigin; base: DavUrl): DavMultiStatus =
  if raw.len notin 1..MaxDavResponse or validateUtf8(raw) != -1 or
      not sameOrigin(origin, originOf(base)): reject()
  let reader = lc_xml_open(raw.cstring, csize_t(raw.len))
  if reader == nil: reject()
  defer: lc_xml_close(reader)
  var stack: seq[Element]
  var started, ended = false
  var seen = initHashSet[string]()
  var totalText = 0
  var decoded: DavMultiStatus
  proc finish(node: Element) =
    if node.tag(DavNs, "response"):
      if decoded.rows.len >= MaxRows: reject()
      let row = decodeRow(node, origin, base)
      let canonical = urlText(row.url)
      if canonical in seen: reject()
      seen.incl(canonical)
      decoded.rows.add(row)
    elif node.tag(DavNs, "sync-token"):
      if decoded.syncToken.isSome: reject()
      decoded.syncToken = some(plain(node, 4096))
    elif not node.tag(DavNs, "responsedescription"): reject()
  var event: XmlEvent
  while true:
    let rc = lc_xml_next(reader, addr event)
    if rc < 0: reject()
    if rc == 0: break
    let depth = int(event.depth)
    case event.kind
    of 1:
      let ns = event.ns.copyText(4096)
      let name = event.name.copyText(128)
      if depth == 0:
        if started or ns != DavNs or name != "multistatus": reject()
        started = true
        ended = event.empty != 0
      else:
        if not started or ended or depth != stack.len + 1: reject()
        let node = Element(ns: ns, name: name)
        if node.tag(CalNs, "comp"):
          var value: array[128, char]
          if lc_xml_component_name(reader, cast[cstring](addr value[0]), csize_t(value.len)) == 0:
            reject()
          node.componentName = $cast[cstring](addr value[0])
        if stack.len > 0: stack[^1].children.add(node)
        if event.empty != 0:
          if stack.len == 0: finish(node)
        else:
          stack.add(node)
    of 2:
      if depth == 0:
        if not started or ended or stack.len != 0 or
            not event.ns.sameText(DavNs,4096) or not event.name.sameText("multistatus",128): reject()
        ended = true
      else:
        if stack.len != depth: reject()
        let node = stack.pop()
        if not event.ns.sameText(node.ns,4096) or not event.name.sameText(node.name,128): reject()
        if stack.len == 0: finish(node)
    of 3:
      if event.text_len > csize_t(MaxDavResponse - totalText): reject()
      let length = int(event.text_len)
      totalText += length
      if length == 0: continue
      let value = event.text.copyBytes(length)
      if stack.len == 0:
        if value.strip().len != 0: reject()
      else:
        let node = stack[^1]
        let limit = if node.tag(CalNs, "calendar-data"): MaxCalendarData else: MaxDavResponse
        if length > limit - node.text.len: reject()
        node.text.add(value)
    else: reject()
  if not started or not ended or stack.len != 0: reject()
  result = move(decoded)

proc verifyMultiget*(decoded: DavMultiStatus; collection: DavUrl;
                     expected: openArray[DavUrl]) =
  ## Exact response set; missing/forbidden property is not deletion evidence.
  if expected.len notin 1..64 or decoded.rows.len != expected.len: reject()
  var wanted = initHashSet[string]()
  for url in expected:
    let canonical = urlText(resourceIn(collection, urlText(url)))
    if canonical in wanted: reject()
    wanted.incl(canonical)
  for row in decoded.rows:
    let canonical = urlText(resourceIn(collection, urlText(row.url)))
    if canonical notin wanted: reject()
    wanted.excl(canonical)
    if row.explicitAbsence(): continue
    if row.directStatus notin [0,200] or property(row, etagProp).isNone or
        property(row, dataProp).isNone: reject()
  if wanted.len != 0: reject()
