## State owner side of the private mutation protocol. No libcurl, wallet,
## GTK or external dispatch. Authenticated IPC is still required to connect
## these exact transitions to the separately confined network worker.
import std/options
import ./[identity, effects, journal, journal_store, mutation_contract]

proc toWriteKind(action: MutationAction): WriteKind =
  case action
  of createCalendarItem: createResource
  of editCalendarMetadata,completeCalendarTask: updateResource
  of deleteCalendarItem: deleteResource

proc issuePermit*(owner: var JournalOwner; descriptor: MutationDescriptor;
                  plan: LinkPlan; linkRevision, expected: Revision): DispatchPermit =
  ## Never reconstruct a permit for a prior ID after restart, even when
  ## the stored phase is Prepared. A new explicit user intent is required
  ## to abandon/review that operation before another admission.
  validate(descriptor)
  if descriptor.action in {completeCalendarTask,deleteCalendarItem} and plan.kind != retireLink:
    fail(badJournal)
  let intent = WriteIntent(id:descriptor.id,identity:descriptor.identity,
    accountGeneration:descriptor.accountGeneration,writeKind:toWriteKind(descriptor.action),
    expectedEtag:descriptor.expectedEtag,intendedDigest:descriptor.bodyDigest,
    effectFingerprint:fingerprint(descriptor),
    expectedRevision:linkRevision,projection:plan)
  if not owner.prepareOperation(intent,expected): fail(recoveryNeeded)
  let preparedRevision = owner.ownerRevision()
  owner.changeOperation(descriptor.id,preparedRevision,beginDispatch)
  let durable = owner.operationRecord(descriptor.id)
  if durable.isNone or durable.get().phase != dispatching: fail(recoveryNeeded)
  DispatchPermit(descriptor:descriptor,fenceRevision:durable.get().revision)

proc verifyIntent(record: OperationRecord; permit: DispatchPermit) =
  let intent = record.intent
  let d = permit.descriptor
  if string(intent.id) != string(d.id) or
      string(nonRecurringOccurrence(intent.identity)) != string(nonRecurringOccurrence(d.identity)) or
      int64(intent.accountGeneration) != int64(d.accountGeneration) or
      intent.writeKind != toWriteKind(d.action) or intent.expectedEtag != d.expectedEtag or
      intent.intendedDigest != d.bodyDigest or intent.effectFingerprint != fingerprint(d) or
      int64(record.revision) != int64(permit.fenceRevision) or
      record.phase != dispatching: fail(revisionConflict)

proc recordReceipt*(owner: var JournalOwner; permit: DispatchPermit;
                    receipt: MutationReceipt): OperationPhase =
  ## The caller authenticates the fixed network-worker peer and correlation
  ## before invoking this method. A malformed receipt cannot clear a fence.
  if not validates(receipt,permit): fail(badJournal)
  let record = owner.operationRecord(permit.descriptor.id)
  if record.isNone: fail(badJournal)
  verifyIntent(record.get(),permit)
  let expected = owner.ownerRevision()
  case receipt.kind
  of mutationAcknowledged:
    owner.changeOperation(permit.descriptor.id,expected,acknowledgeRemote,receipt.etag)
    # Durable acknowledgement first. A crash or disk error during subsequent
    # reconciliation never causes the remote mutation to be repeated.
    discard owner.reconcileAcknowledged(permit.descriptor.id,owner.ownerRevision())
    committed
  of mutationRejected:
    owner.changeOperation(permit.descriptor.id,expected,rejectRemote)
    remoteRejected
  of mutationUnknown:
    owner.changeOperation(permit.descriptor.id,expected,loseRemoteOutcome)
    operationUnknown
