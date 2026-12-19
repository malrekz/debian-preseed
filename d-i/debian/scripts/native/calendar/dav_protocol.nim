## Data-only HTTP request/response contract for the dedicated CalDAV owner.
## UI never receives arbitrary HTTP methods, XML bodies or credentials.
import std/[unicode, strutils]
import ./dav_origin

type
  DavMethod* = enum readResource, discoverProperties, queryCollection,
    createResource, replaceResource, removeResource
  DavRequest* = object
    verb: DavMethod
    target: DavUrl
    payload, etag: string
    depth: int
  DavOutcome* = enum davSuccess, davRedirect, davConflict, davReadOnly,
    davAuthentication, davAbsent, davRejected, davUnavailable, davUnknown
  DavContractError* = object of CatchableError

const
  MaxDavRequest* = 256 * 1024
  MaxDavResponse* = 4 * 1024 * 1024
  MaxDavAggregate* = 12 * 1024 * 1024
  MaxDavHeaderBytes* = 64 * 1024
  MaxDavRequestMillis* = 8000
  MaxDavOperationMillis* = 40000

proc reject() {.noreturn.} =
  raise newException(DavContractError, "invalid calendar transport request")

proc validBody(body: string) =
  if body.len notin 1..MaxDavRequest or '\0' in body or validateUtf8(body) != -1: reject()

proc getResource*(collection: DavUrl; href: string): DavRequest =
  DavRequest(verb: readResource, target: resourceIn(collection, href))

proc properties*(url: DavUrl; body: string; depth: int): DavRequest =
  discard urlText(url)
  validBody(body)
  if depth notin [0,1]: reject()
  DavRequest(verb: discoverProperties, target: url, payload: body, depth: depth)

proc reportCollection*(collection: DavUrl; body: string): DavRequest =
  discard urlText(collection)
  if not pathOf(collection).endsWith("/"): reject()
  validBody(body)
  DavRequest(verb: queryCollection, target: collection, payload: body, depth: 1)

proc createItem*(collection: DavUrl; href, body: string): DavRequest =
  validBody(body)
  DavRequest(verb: createResource, target: resourceIn(collection, href), payload: body, etag: "*")

proc replaceItem*(collection: DavUrl; href, body, etag: string): DavRequest =
  validBody(body)
  if not strongEtag(etag): reject()
  DavRequest(verb: replaceResource, target: resourceIn(collection, href), payload: body, etag: etag)

proc removeItem*(collection: DavUrl; href, etag: string): DavRequest =
  if not strongEtag(etag): reject()
  DavRequest(verb: removeResource, target: resourceIn(collection, href), etag: etag)

proc requestMethod*(request: DavRequest): DavMethod = request.verb
proc requestUrl*(request: DavRequest): DavUrl = request.target
proc requestBody*(request: DavRequest): string = request.payload
proc requestEtag*(request: DavRequest): string = request.etag
proc requestDepth*(request: DavRequest): int = request.depth
proc isMutation*(request: DavRequest): bool =
  request.verb in {createResource, replaceResource, removeResource}

proc classify*(request: DavRequest; status: int; transportOk: bool): DavOutcome =
  if not transportOk:
    return (if request.isMutation: davUnknown else: davUnavailable)
  if request.isMutation:
    case status
    of 200,201,204: davSuccess
    of 412,409,423: davConflict
    of 401: davAuthentication
    of 403: davReadOnly
    of 404,410: davAbsent
    of 405,413,415: davRejected
    else: davUnknown
  else:
    case status
    of 200,207: davSuccess
    of 301,302,307,308:
      if request.verb == discoverProperties: davRedirect else: davRejected
    of 401: davAuthentication
    of 403: davReadOnly
    of 404,410: davAbsent
    of 429,503: davUnavailable
    else: davRejected

proc redirectProperties*(request: DavRequest; location: string; hops: int): DavRequest =
  if request.verb != discoverProperties: reject()
  result = request
  let target = request.target
  result.target = discoveryRedirect(originOf(target), target, location, hops)
