## Incremental standalone scheduling index. No network, GUI, wallet,
## notification execution or autonomous state writer. The event-loop owner
## supplies current time/readiness and commits through the private journal.
import std/[options, tables, sets]
import ./[identity, journal, journal_store, local_time, scheduler, notification_wire]
export notification_wire

type
  LocalReady* = object
    id*:LocalReminderId
    entry*:DueEntry
  LocalIndex* = object
    queue:DueQueue
    byKey:Table[string,LocalReminderId]
    byId:Table[string,DueEntry]
    parked:HashSet[string]

proc detach(index:var LocalIndex; id:LocalReminderId) =
  let key = string(id)
  if not index.byId.hasKey(key):return
  let entry = index.byId[key]
  discard index.queue.cancel(entry.key,entry.revision)
  index.byKey.del(string(entry.key))
  index.byId.del(key)

proc attach(index:var LocalIndex; id:LocalReminderId; entry:DueEntry) =
  if index.byKey.hasKey(string(entry.key)):
    fail(badJournal)
  discard index.queue.upsert(entry)
  index.byKey[string(entry.key)] = id
  index.byId[string(id)] = entry

proc refresh*(index:var LocalIndex; owner:var JournalOwner; id:LocalReminderId) =
  ## Call on the exact changed item (including edits/reschedule/receipt).
  ## A new revision may make previously parked work eligible again.
  index.detach(id)
  index.parked.excl(string(id))
  let deadline = owner.localDeadline(id)
  if deadline.isSome:index.attach(id,deadline.get())

proc rebuild*(index:var LocalIndex; owner:var JournalOwner) =
  ## Startup, global pause or time/zone/resume discontinuity only. Not a
  ## periodic full-state scan. A fresh derived queue replaces the old one.
  # Verify the durable owner once. Build a replacement before publishing
  # it so an error cannot leave a partially rebuilt scheduling index.
  var rebuilt:LocalIndex
  for item in owner.localEntries():
    rebuilt.attach(item.id,item.entry)
  index = move(rebuilt)

proc nextDeadline*(index:LocalIndex):Option[int64] =
  let entry = index.queue.nextDue()
  if entry.isSome:some(entry.get().dueUnixSeconds)
  else:none(int64)

proc parkedCount*(index:LocalIndex):int = index.parked.len

proc takeReady*(index:var LocalIndex; now:int64; limit=MaxDueBatch):seq[LocalReady] =
  for entry in index.queue.takeDue(now,limit):
    let key = string(entry.key)
    if not index.byKey.hasKey(key):fail(badJournal)
    let id = index.byKey[key]
    index.byKey.del(key)
    index.byId.del(string(id))
    result.add(LocalReady(id:id,entry:entry))

proc park*(index:var LocalIndex; id:LocalReminderId) =
  ## No immediate reinsert of an already-due blocked item. A provider/DND
  ## readiness event (or separately bounded health wake) owns reconsideration.
  index.detach(id)
  index.parked.incl(string(id))

proc readinessChanged*(index:var LocalIndex; owner:var JournalOwner) =
  var affected:seq[string]
  for id in index.parked.items:affected.add(id)
  for id in affected:
    index.refresh(owner,localReminderId(id))

proc admit*(index:var LocalIndex; owner:var JournalOwner; ready:LocalReady;
             now:int64; readiness:ProviderReadiness):Option[LocalDispatch] =
  let current = owner.localRecord(ready.id)
  if current.isNone:return none(LocalDispatch)
  let record = current.get()
  if int64(record.revision)!=int64(ready.entry.revision) or
      string(localKey(record))!=string(ready.entry.key):
    index.refresh(owner,ready.id)
    return none(LocalDispatch)
  if readiness==providerUnavailable or
      (readiness in {dndActive,dndUnknown} and not record.draft.allowDnd):
    index.park(ready.id)
    return none(LocalDispatch)
  try:
    result = owner.reserveLocal(ready.id,record.revision,owner.localPause().revision,
      owner.ownerRevision(),now,readiness==providerReady)
  except LocalTimeError:
    # Installed timezone data can invalidate a previously projected instant.
    # Preserve the item and stop its scheduling; never silently shift a slot.
    owner.quarantineLocal(ready.id,record.revision,owner.ownerRevision())
    index.refresh(owner,ready.id)
    return none(LocalDispatch)
  except ValueError:
    owner.quarantineLocal(ready.id,record.revision,owner.ownerRevision())
    index.refresh(owner,ready.id)
    return none(LocalDispatch)
  if result.isNone:
    let deadline = owner.localDeadline(ready.id)
    if deadline.isSome and deadline.get().dueUnixSeconds<=now:
      index.park(ready.id)
    else:
      index.refresh(owner,ready.id)

proc finish*(index:var LocalIndex; owner:var JournalOwner; dispatch:LocalDispatch;
              outcome:LocalOutcome; now:int64; retryAt=0'i64) =
  owner.settleLocal(dispatch,outcome,owner.ownerRevision(),now,retryAt)
  index.refresh(owner,dispatch.id)
