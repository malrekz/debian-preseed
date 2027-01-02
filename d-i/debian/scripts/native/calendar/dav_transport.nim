## Account-scoped native HTTP owner candidate. Never import in GTK.
## The verified wallet/account adapter must supply the credentials for this
## exact origin and generation. No call is made by the installed runtime yet.
import std/unicode
import ../core/deadlines
import ./[identity, dav_origin, dav_protocol, borrowed_text]

{.compile: "dav_http.c".}
type
  RawReply {.importc: "struct lc_dav_reply", header: "\"dav_http.h\"", bycopy.} = object
    status: clong
    body: pointer
    body_len: csize_t
    etag: array[259,char]
    location: array[4097,char]

{.push importc, cdecl, header: "\"dav_http.h\"".}
proc lc_dav_open(origin, username: cstring; password: BorrowedText): pointer
proc lc_dav_close(session: pointer)
proc lc_dav_perform(session: pointer; meth: cint; url, body: cstring;
                    bodyLen: csize_t; etag: cstring; depth: cint;
                    timeoutMs: clong; bodyLimit: csize_t; reply: ptr RawReply): cint
proc lc_dav_clear(reply: ptr RawReply)
{.pop.}

type
  DavSession* = object
    handle: pointer
    origin: DavOrigin
    account: AccountId
    generation: Generation
  DavBudget* = object
    deadline: int64
    remaining: int
  DavResponse* = object
    outcome*: DavOutcome
    status*: int
    etag*, location*, body*: string

proc close*(session: var DavSession) =
  if session.handle != nil:
    lc_dav_close(session.handle)
    session.handle = nil

proc `=destroy`*(session: DavSession) {.raises: [].} =
  if session.handle != nil:
    lc_dav_close(session.handle)
  `=destroy`((unsafeAddr session.origin)[])
  `=destroy`((unsafeAddr session.account)[])
proc `=copy`*(dest: var DavSession; source: DavSession)
  {.error: "CalDAV sessions are move-only".}

proc validSecret(value: string) =
  if value.len notin 1..4096 or validateUtf8(value) != -1:
    raise newException(DavContractError, "calendar credentials unavailable")
  for ch in value:
    if ord(ch) < 32 or ord(ch) == 127:
      raise newException(DavContractError, "calendar credentials unavailable")

proc openDavSessionBorrowed*(origin: DavOrigin; account: AccountId; authGeneration: Generation;
                             username:string; password:BorrowedText): DavSession =
  ## Network-role adapter only. The validated C secret is borrowed solely
  ## for this call; curl's owning transport copies it before returning.
  discard accountId(string(account))
  discard generation(int64(authGeneration))
  validSecret(username)
  if ':' in username or password.absent:
    raise newException(DavContractError, "calendar credentials unavailable")
  let canonical = originText(origin)
  result.handle = lc_dav_open(canonical.cstring, username.cstring, password)
  if result.handle == nil:
    raise newException(DavContractError, "calendar HTTPS transport unavailable")
  result.origin = origin
  result.account = account
  result.generation = authGeneration

proc openDavSession*(origin: DavOrigin; account: AccountId; authGeneration: Generation;
                     username,password:string):DavSession =
  validSecret(password)
  openDavSessionBorrowed(origin,account,authGeneration,username,borrowText(password.cstring))

proc newDavBudget*(): DavBudget =
  DavBudget(deadline: deadlineAfter(MaxDavOperationMillis), remaining: MaxDavAggregate)

proc perform*(session: var DavSession; request: DavRequest; budget: var DavBudget;
              account: AccountId; expectedGeneration: Generation): DavResponse =
  ## Call only after coordinator admission and committed mutation fence.
  ## This does not retry, follow redirects, or make any storage decision.
  if session.handle == nil or string(session.account) != string(account) or
      int64(session.generation) != int64(expectedGeneration) or
      not sameOrigin(session.origin, originOf(requestUrl(request))):
    raise newException(DavContractError, "calendar account generation changed")
  let left = remainingMillis(budget.deadline)
  if left <= 0 or budget.remaining <= 0:
    raise newException(DavContractError, "calendar operation budget exhausted")
  let timeout = min(int64(MaxDavRequestMillis), left)
  let limit = min(budget.remaining, MaxDavResponse)
  let url = urlText(requestUrl(request))
  let body = requestBody(request)
  let etag = requestEtag(request)
  var raw: RawReply
  defer: lc_dav_clear(addr raw)
  let ok = lc_dav_perform(session.handle, cint(ord(requestMethod(request))), url.cstring,
    body.cstring, csize_t(body.len), etag.cstring, cint(requestDepth(request)),
    clong(timeout), csize_t(limit), addr raw) != 0
  if raw.body_len > csize_t(limit):
    budget.remaining = 0
    result.outcome = classify(request, 0, false)
    return
  budget.remaining -= int(raw.body_len)
  if not ok:
    # Failed transfer also invalidates this connection/operation budget.
    budget.remaining = 0
    session.close()
    result.outcome = classify(request, 0, false)
    return
  result.status = int(raw.status)
  result.outcome = classify(request, result.status, true)
  result.etag = $cast[cstring](addr raw.etag[0])
  result.location = $cast[cstring](addr raw.location[0])
  if not request.isMutation and result.outcome == davSuccess and raw.body_len > 0:
    if raw.body == nil:
      result.outcome = davUnavailable
      return
    result.body = newString(int(raw.body_len))
    copyMem(addr result.body[0], raw.body, result.body.len)

