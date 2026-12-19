## Exact private mutation control protocol. No resource bodies, credentials,
## arbitrary executables, paths outside the canonical resource identity or
## unknown extensions. Authenticated transport must admit the expected role.
import std/json
import "../labwc-appearance/bounded_json" as bounded
import ./[identity, dav_origin, mutation_contract]

const
  MutationWireLimit* = 64 * 1024
  WireVersion = 1
  WireLimits = bounded.JsonLimits(bytes:MutationWireLimit,depth:8,
    nodes:128,members:32,stringBytes:8192)

type MutationWireError* = object of CatchableError

proc reject() {.noreturn.} =
  raise newException(MutationWireError,"invalid private calendar mutation message")

proc actionText(action: MutationAction): string =
  case action
  of createCalendarItem: "create"
  of editCalendarMetadata: "edit-metadata"
  of completeCalendarTask: "complete-task"
  of deleteCalendarItem: "delete"

proc readAction(raw: string): MutationAction =
  case raw
  of "create": createCalendarItem
  of "edit-metadata": editCalendarMetadata
  of "complete-task": completeCalendarTask
  of "delete": deleteCalendarItem
  else: reject()

proc resultText(kind: MutationResultKind): string =
  case kind
  of mutationAcknowledged: "acknowledged"
  of mutationRejected: "rejected"
  of mutationUnknown: "unknown"

proc readResult(raw: string): MutationResultKind =
  case raw
  of "acknowledged": mutationAcknowledged
  of "rejected": mutationRejected
  of "unknown": mutationUnknown
  else: reject()

proc integer(node: JsonNode): int64 =
  if node == nil or node.kind != JInt or node.getBiggestInt() < 0: reject()
  int64(node.getBiggestInt())

proc descriptorJson(descriptor: MutationDescriptor): JsonNode =
  validate(descriptor)
  let d = descriptor
  %*{"request_id":string(d.id),"account":string(d.identity.account),
     "collection":string(d.identity.collection),"resource":string(d.identity.resource),
     "uid":string(d.identity.uid),"kind":(if d.identity.kind == eventKind: "VEVENT" else: "VTODO"),
     "account_generation":int64(d.accountGeneration),"action":actionText(d.action),
     "etag":d.expectedEtag,"body_digest":d.bodyDigest}

proc readDescriptor(node: JsonNode): MutationDescriptor =
  bounded.exactKeys(node,["request_id","account","collection","resource","uid","kind",
    "account_generation","action","etag","body_digest"])
  let kind = case bounded.requireText(node["kind"],5,6)
    of "VEVENT": eventKind
    of "VTODO": taskKind
    else: reject()
  result = MutationDescriptor(id:operationId(bounded.requireText(node["request_id"],32,32)),
    identity:RemoteIdentity(account:accountId(bounded.requireText(node["account"],32,32)),
      collection:collectionId(bounded.requireText(node["collection"],1,4096)),
      resource:resourceId(bounded.requireText(node["resource"],1,4096)),
      uid:calendarUid(bounded.requireText(node["uid"],1,4096)),kind:kind),
    accountGeneration:generation(integer(node["account_generation"])),
    action:readAction(bounded.requireText(node["action"],1,32)),
    expectedEtag:bounded.requireText(node["etag"],1,258),
    bodyDigest:bounded.requireText(node["body_digest"],64,64))
  validate(result)

proc digestText(value:string): string =
  if value.len != 64: reject()
  for ch in value:
    if ch notin {'0'..'9','a'..'f'}: reject()
  value

proc validateReceiptShape(receipt: MutationReceipt) =
  discard operationId(string(receipt.id))
  discard digestText(receipt.fingerprint)
  if int64(receipt.fenceRevision) <= 0 or receipt.status notin 0..599: reject()
  if receipt.etag.len > 0 and
      (receipt.kind != mutationAcknowledged or not strongEtag(receipt.etag)): reject()
  case receipt.kind
  of mutationAcknowledged:
    if receipt.status notin [200,201,204]: reject()
  of mutationRejected:
    if receipt.status notin [401,403,404,405,409,410,412,413,415,423]: reject()
  of mutationUnknown: discard

proc envelope(node: JsonNode; kind: string; fields: openArray[string]) =
  bounded.exactKeys(node,fields)
  if integer(node["schema_version"]) != WireVersion or
      bounded.requireText(node["type"],1,16) != kind: reject()

proc packet(node: JsonNode): string =
  result = $node
  if result.len > MutationWireLimit: reject()

proc encodeReady*(descriptor: MutationDescriptor): string =
  packet(%*{"schema_version":WireVersion,"type":"ready","descriptor":descriptorJson(descriptor),
    "fingerprint":fingerprint(descriptor)})

proc decodeReady*(raw:string): MutationDescriptor =
  try:
    let node = bounded.strictJson(raw,WireLimits)
    envelope(node,"ready",["schema_version","type","descriptor","fingerprint"])
    result = readDescriptor(node["descriptor"])
    if digestText(bounded.requireText(node["fingerprint"],64,64)) != fingerprint(result):
      reject()
  except MutationWireError: raise
  except CatchableError: reject()

proc encodePermit*(permit: DispatchPermit): string =
  if int64(permit.fenceRevision) <= 0: reject()
  packet(%*{"schema_version":WireVersion,"type":"dispatch",
    "descriptor":descriptorJson(permit.descriptor),"fingerprint":fingerprint(permit.descriptor),
    "fence_revision":int64(permit.fenceRevision)})

proc decodePermit*(raw:string): DispatchPermit =
  try:
    let node = bounded.strictJson(raw,WireLimits)
    envelope(node,"dispatch",["schema_version","type","descriptor","fingerprint","fence_revision"])
    result = DispatchPermit(descriptor:readDescriptor(node["descriptor"]),
      fenceRevision:revision(integer(node["fence_revision"])))
    if int64(result.fenceRevision) <= 0 or
        digestText(bounded.requireText(node["fingerprint"],64,64)) != fingerprint(result.descriptor):
      reject()
  except MutationWireError: raise
  except CatchableError: reject()

proc encodeReceipt*(receipt: MutationReceipt): string =
  validateReceiptShape(receipt)
  packet(%*{"schema_version":WireVersion,"type":"receipt","request_id":string(receipt.id),
    "fingerprint":receipt.fingerprint,"fence_revision":int64(receipt.fenceRevision),
    "result":resultText(receipt.kind),"status":receipt.status,"etag":receipt.etag})

proc decodeReceipt*(raw:string): MutationReceipt =
  try:
    let node = bounded.strictJson(raw,WireLimits)
    envelope(node,"receipt",["schema_version","type","request_id","fingerprint","fence_revision",
      "result","status","etag"])
    result = MutationReceipt(id:operationId(bounded.requireText(node["request_id"],32,32)),
      fingerprint:digestText(bounded.requireText(node["fingerprint"],64,64)),
      fenceRevision:revision(integer(node["fence_revision"])),
      kind:readResult(bounded.requireText(node["result"],1,16)),
      status:bounded.requireInt(node["status"],0,599),etag:bounded.requireText(node["etag"],0,258))
    validateReceiptShape(result)
  except MutationWireError: raise
  except CatchableError: reject()
