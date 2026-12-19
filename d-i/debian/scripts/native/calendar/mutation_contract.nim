## Private coordinator/network-worker effect vocabulary. No credentials,
## filesystem, libcurl, GTK or journal authority. The installed transport
## must authenticate the worker peer; a permit is not an authentication key.
import std/strutils
import "../labwc-appearance/sha256_identity"
import ./[identity, dav_origin, dav_protocol]

type
  MutationAction* = enum createCalendarItem, editCalendarMetadata,
    completeCalendarTask, deleteCalendarItem
  MutationDescriptor* = object
    id*: OperationId
    identity*: RemoteIdentity
    accountGeneration*: Generation
    action*: MutationAction
    expectedEtag*, bodyDigest*: string
  DispatchPermit* = object
    descriptor*: MutationDescriptor
    fenceRevision*: Revision
  MutationResultKind* = enum mutationAcknowledged, mutationRejected, mutationUnknown
  MutationReceipt* = object
    id*: OperationId
    fingerprint*: string
    fenceRevision*: Revision
    kind*: MutationResultKind
    # Redacted HTTP outcome; no response body, headers, URL or credentials.
    status*: int
    etag*: string

proc invalid() {.noreturn.} =
  raise newException(ValueError, "invalid calendar mutation contract")

proc digestText(value: string) =
  if value.len != 64: invalid()
  for ch in value:
    if ch notin {'0'..'9','a'..'f'}: invalid()

proc validate*(descriptor: MutationDescriptor) =
  discard operationId(string(descriptor.id))
  discard generation(int64(descriptor.accountGeneration))
  discard nonRecurringOccurrence(descriptor.identity)
  digestText(descriptor.bodyDigest)
  let collection = string(descriptor.identity.collection)
  if not collection.startsWith("https://"): invalid()
  let slash = collection.find('/',8)
  if slash < 0: invalid()
  let origin = parseOrigin(collection[0 ..< slash])
  let parent = collectionUrl(origin,collection)
  let url = resourceIn(parent,string(descriptor.identity.resource))
  if urlText(parent) != collection or urlText(url) != string(descriptor.identity.resource):
    invalid()
  if descriptor.action == createCalendarItem:
    if descriptor.expectedEtag != "*": invalid()
  elif not strongEtag(descriptor.expectedEtag): invalid()
  if descriptor.action == completeCalendarTask and descriptor.identity.kind != taskKind:
    invalid()
  if descriptor.action == deleteCalendarItem and descriptor.bodyDigest != sha256Hex(""):
    invalid()

proc fingerprint*(descriptor: MutationDescriptor): string =
  validate(descriptor)
  var framed = "calendar-mutation:1:"
  for value in [string(descriptor.id),string(nonRecurringOccurrence(descriptor.identity)),
                $int64(descriptor.accountGeneration),$descriptor.action,
                descriptor.expectedEtag,descriptor.bodyDigest]:
    framed.add($value.len & ":" & value)
  sha256Hex(framed)

proc describe*(id: OperationId; identity: RemoteIdentity; authGeneration: Generation;
               action: MutationAction; request: DavRequest): MutationDescriptor =
  let expectedMethod = case action
    of createCalendarItem: dav_protocol.createResource
    of editCalendarMetadata,completeCalendarTask: replaceResource
    of deleteCalendarItem: removeResource
  if requestMethod(request) != expectedMethod or
      urlText(requestUrl(request)) != string(identity.resource): invalid()
  result = MutationDescriptor(id:id,identity:identity,accountGeneration:authGeneration,
    action:action,expectedEtag:requestEtag(request),bodyDigest:sha256Hex(requestBody(request)))
  validate(result)

proc matches*(descriptor: MutationDescriptor; permit: DispatchPermit): bool =
  int64(permit.fenceRevision) > 0 and
    fingerprint(descriptor) == fingerprint(permit.descriptor)

proc receiptFor*(permit: DispatchPermit; kind: MutationResultKind;
                  status: int; etag = ""): MutationReceipt =
  if int64(permit.fenceRevision) <= 0 or status notin 0..599: invalid()
  if etag.len > 0 and (kind != mutationAcknowledged or not strongEtag(etag)): invalid()
  MutationReceipt(id:permit.descriptor.id,fingerprint:fingerprint(permit.descriptor),
    fenceRevision:permit.fenceRevision,kind:kind,status:status,etag:etag)

proc validates*(receipt: MutationReceipt; permit: DispatchPermit): bool =
  if string(receipt.id) != string(permit.descriptor.id) or
      receipt.fingerprint != fingerprint(permit.descriptor) or
      int64(receipt.fenceRevision) != int64(permit.fenceRevision) or
      receipt.status notin 0..599: return false
  if receipt.etag.len > 0 and
      (receipt.kind != mutationAcknowledged or not strongEtag(receipt.etag)): return false
  case receipt.kind
  of mutationAcknowledged: receipt.status in [200,201,204]
  of mutationRejected: receipt.status in [401,403,404,405,409,410,412,413,415,423]
  of mutationUnknown: true
