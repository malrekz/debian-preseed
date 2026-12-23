## Canonical CalDAV endpoint admission. No resolver, credential or I/O.
## V1 parity supports HTTPS DNS/ASCII host names and the default TLS port.
## Reject unsupported IPv6 literals, ambiguous hosts and path encodings until
## their canonicalization and transport behavior have isolated fixtures.
import std/[strutils, unicode]

type
  DavOrigin* = object
    authority: string
  DavUrl* = object
    origin: DavOrigin
    path: string
  DavUrlError* = object of CatchableError

const
  MaxDavUrl* = 4096
  Unreserved = {'a'..'z','A'..'Z','0'..'9','-','.','_','~'}
  Pchar = Unreserved + {'!','$','&','\'','(',')','*','+',',',';', '=', ':','@'}

proc reject() {.noreturn.} =
  raise newException(DavUrlError, "unsafe calendar endpoint")

proc authorityText(value: string): string =
  if value.len notin 1..259: reject()
  var host = value
  let colon = host.find(':')
  if colon >= 0:
    if host[colon .. ^1] != ":443": reject()
    host = host[0 ..< colon]
  if host.len notin 1..253 or host[^1] == '.': reject()
  result = host.toLowerAscii()
  let labels = result.split('.')
  for label in labels:
    if label.len notin 1..63 or label[0] == '-' or label[^1] == '-': reject()
    for ch in label:
      if ch notin {'a'..'z','0'..'9','-'}: reject()
  # Curl recognizes noncanonical numeric addresses (octal, short IPv4,
  # hexadecimal). Admit only DNS names with an alphabetic final label or
  # canonical four-octet dotted decimal IPv4.
  let finalLabel = labels[^1]
  if finalLabel[0] in {'0'..'9'}:
    if labels.len != 4: reject()
    for label in labels:
      if label.len > 3 or (label.len > 1 and label[0] == '0'): reject()
      var octet = 0
      for ch in label:
        if ch notin {'0'..'9'}: reject()
        octet = octet * 10 + ord(ch) - ord('0')
      if octet > 255: reject()

proc parseOrigin*(raw: string): DavOrigin =
  if raw.len notin 9..MaxDavUrl or not raw.startsWith("https://"): reject()
  var authority = raw[8 .. ^1]
  if authority.endsWith("/"): authority.setLen(authority.len - 1)
  result.authority = authorityText(authority)

proc originText*(origin: DavOrigin): string =
  if origin.authority.len == 0: reject()
  "https://" & origin.authority

proc hexDigit(ch: char): int =
  case ch
  of '0'..'9': ord(ch) - ord('0')
  of 'a'..'f': ord(ch) - ord('a') + 10
  of 'A'..'F': ord(ch) - ord('A') + 10
  else: reject()

proc normalizePath(raw: string): string =
  if raw.len notin 1..MaxDavUrl or raw[0] != '/': reject()
  const hex = "0123456789ABCDEF"
  var decoded = newStringOfCap(raw.len)
  var pos = 0
  while pos < raw.len:
    let ch = raw[pos]
    if ch == '%':
      if raw.len - pos < 3: reject()
      let value = hexDigit(raw[pos+1]) * 16 + hexDigit(raw[pos+2])
      let byte = char(value)
      if value < 32 or value == 127 or byte in {'/','\\','%'}: reject()
      decoded.add(byte)
      if byte in Unreserved: result.add(byte)
      else:
        result.add('%')
        result.add(hex[value shr 4])
        result.add(hex[value and 15])
      pos += 3
    else:
      if ch != '/' and ch notin Pchar: reject()
      decoded.add(ch)
      result.add(ch)
      inc pos
  if validateUtf8(decoded) != -1 or "//" in decoded: reject()
  for part in decoded.split('/'):
    if part in [".",".."]: reject()

proc urlText*(url: DavUrl): string =
  if url.path.len == 0: reject()
  result = originText(url.origin) & url.path
  if result.len > MaxDavUrl: reject()

proc originOf*(url: DavUrl): DavOrigin = url.origin
proc pathOf*(url: DavUrl): string = url.path

proc rootUrl*(origin: DavOrigin): DavUrl =
  discard originText(origin)
  DavUrl(origin: origin, path: "/")

proc sameOrigin*(a,b: DavOrigin): bool =
  a.authority.len > 0 and a.authority == b.authority

proc resolveHref*(origin: DavOrigin; base: DavUrl; href: string): DavUrl =
  if not sameOrigin(origin, base.origin) or base.path.len == 0 or
      href.len notin 1..MaxDavUrl: reject()
  var path: string
  if href.startsWith("https://"):
    let slash = href.find('/', 8)
    let authority = if slash < 0: href[8 .. ^1] else: href[8 ..< slash]
    if not sameOrigin(origin, DavOrigin(authority: authorityText(authority))): reject()
    path = if slash < 0: "/" else: href[slash .. ^1]
  elif href.startsWith("//"):
    # Network-path references are unnecessary for the managed Fruux API and
    # ambiguous with authority substitution; require an explicit HTTPS URL.
    reject()
  elif href[0] == '/':
    path = href
  else:
    # URI schemes in relative references, fragments and queries are forbidden.
    let first = href.split('/', maxsplit = 1)[0]
    if ':' in first: reject()
    path = base.path[0 .. base.path.rfind('/')] & href
  result = DavUrl(origin: origin, path: normalizePath(path))
  discard urlText(result)

proc canonicalUrl*(origin: DavOrigin; href: string): DavUrl =
  resolveHref(origin, rootUrl(origin), href)

proc collectionUrl*(origin: DavOrigin; href: string): DavUrl =
  result = canonicalUrl(origin, href)
  if not result.path.endsWith("/"): reject()

proc resourceIn*(collection: DavUrl; href: string): DavUrl =
  if collection.path.len == 0 or not collection.path.endsWith("/"): reject()
  result = resolveHref(collection.origin, collection, href)
  if not result.path.startsWith(collection.path) or result.path.len <= collection.path.len:
    reject()
  if '/' in result.path[collection.path.len .. ^1]: reject()

proc discoveryRedirect*(origin: DavOrigin; prior: DavUrl; location: string;
                        hopsAlreadyUsed: int): DavUrl =
  if hopsAlreadyUsed < 0 or hopsAlreadyUsed >= 3: reject()
  resolveHref(origin, prior, location)

proc strongEtag*(value: string): bool =
  # Match managed v1 parity; deliberately refuse weak and empty tags.
  if value.len notin 3..258 or value[0] != '"' or value[^1] != '"': return false
  for i in 1 ..< value.len-1:
    if ord(value[i]) notin 0x21..0x7e or value[i] == '"': return false
  true
