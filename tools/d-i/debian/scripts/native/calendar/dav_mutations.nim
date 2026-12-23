## Native network role: fresh discovery/GET and immutable request preparation.
## No journal, filesystem authority, UI or secret retrieval here. The caller
## passes an account-bound native session (or scripted fixture).
import std/options
import ./[identity, dav_origin, dav_protocol, dav_transport, dav_client, icalendar,
          mutation_contract]

type
  MutationPreparationError* = object of CatchableError
    outcome*: DavOutcome
  PreparedMutation* = object
    descriptor: MutationDescriptor
    request: DavRequest
    ready: bool

proc `=copy`(destination: var PreparedMutation; source: PreparedMutation)
  {.error: "Prepared calendar mutations are move-only".}

proc fail(outcome = davRejected) {.noreturn.} =
  var error = newException(MutationPreparationError, "calendar mutation preparation " & $outcome)
  error.outcome = outcome
  raise error

proc describe*(candidate: PreparedMutation): MutationDescriptor =
  if not candidate.ready: fail()
  candidate.descriptor

proc abandon*(candidate: var PreparedMutation) =
  candidate.ready = false
  candidate.request = default(DavRequest)

proc freshCapability[T](client: var T; budget: var DavBudget; origin: DavOrigin;
                        identity: RemoteIdentity; authGeneration: Generation;
                        action: MutationAction): DavUrl =
  result = collectionUrl(origin,string(identity.collection))
  if urlText(result) != string(identity.collection) or
      urlText(resourceIn(result,string(identity.resource))) != string(identity.resource):
    fail()
  let capabilities = discoverCalendars(client,budget,origin,identity.account,
                                       authGeneration,identity.kind)
  for capability in capabilities:
    if urlText(capability.url) != urlText(result): continue
    let allowed = case action
      of createCalendarItem: capability.createAllowed
      of editCalendarMetadata,completeCalendarTask: capability.updateAllowed
      of deleteCalendarItem: capability.deleteAllowed
    if not capability.componentSupportKnown or not allowed: fail(davReadOnly)
    return
  fail(davAbsent)

proc preflight*[T](client: var T; budget: var DavBudget; origin: DavOrigin;
                   id: OperationId; identity: RemoteIdentity; authGeneration: Generation;
                   action: MutationAction; expectedEtag: string;
                   patch: MetadataPatch = default(MetadataPatch);
                   utcStamp = ""; creationBody = ""; confirmSeries = false): PreparedMutation =
  ## The creation body must come from the trusted typed domain constructor,
  ## not directly from an arbitrary UI or Lua request. All other changes
  ## patch the fresh representation, preserving unrelated ICS fields.
  discard operationId(string(id))
  discard generation(int64(authGeneration))
  discard nonRecurringOccurrence(identity)
  if action == createCalendarItem:
    if expectedEtag != "*" or creationBody.len == 0: fail()
  elif not strongEtag(expectedEtag) or creationBody.len != 0: fail()
  if action == completeCalendarTask and identity.kind != taskKind: fail()
  if action != editCalendarMetadata and
      (patch.summary.isSome or patch.description.isSome or patch.location.isSome or patch.form.isSome): fail()
  let collection = freshCapability(client,budget,origin,identity,authGeneration,action)
  let href = string(identity.resource)
  var request: DavRequest
  if action == createCalendarItem:
    let projection = inspectCalendar(creationBody,identity.kind)
    if string(projection.uid) != string(identity.uid) or projection.readOnly or
        projection.scheduled: fail(davReadOnly)
    request = createItem(collection,href,creationBody)
  else:
    let prior = freshResource(client,budget,identity.account,authGeneration,collection,
                               href,identity.kind,some(identity.uid))
    if prior.etag != expectedEtag: fail(davConflict)
    if prior.readOnly or prior.projection.scheduled: fail(davReadOnly)
    case action
    of editCalendarMetadata:
      if (prior.projection.recurring or patch.form.isSome) and not confirmSeries: fail(davReadOnly)
      let changed = patchMetadata(prior.raw,identity.kind,patch,utcStamp)
      if changed == prior.raw: fail()
      request = replaceItem(collection,href,changed,expectedEtag)
    of completeCalendarTask:
      if prior.projection.recurring: fail(davReadOnly)
      request = replaceItem(collection,href,completeTask(prior.raw,utcStamp),expectedEtag)
    of deleteCalendarItem:
      if prior.projection.recurring and not confirmSeries: fail(davReadOnly)
      request = removeItem(collection,href,expectedEtag)
    of createCalendarItem: fail()
  result.descriptor = mutation_contract.describe(id,identity,authGeneration,action,request)
  result.request = request
  result.ready = true

proc dispatch*[T](candidate: var PreparedMutation; permit: DispatchPermit;
                   client: var T; budget: var DavBudget): MutationReceipt =
  ## A matching permit is consumed before making exactly one transport call.
  ## On any exception after this point, return unknown, never retry. The
  ## caller must have already committed the coordinator's durable fence.
  mixin perform
  if not candidate.ready or not matches(candidate.descriptor,permit): fail()
  let request = candidate.request
  candidate.abandon()
  try:
    let reply = client.perform(request,budget,permit.descriptor.identity.account,
                               permit.descriptor.accountGeneration)
    if reply.outcome == davSuccess and reply.status in [200,201,204]:
      let tag = if strongEtag(reply.etag): reply.etag else: ""
      return receiptFor(permit,mutationAcknowledged,reply.status,tag)
    if reply.status in [401,403,404,405,409,410,412,413,415,423] and
        reply.outcome in {davConflict,davReadOnly,davAuthentication,davAbsent,davRejected}:
      return receiptFor(permit,mutationRejected,reply.status)
    return receiptFor(permit,mutationUnknown,reply.status)
  except CatchableError:
    return receiptFor(permit,mutationUnknown,0)
