## Bounded coordinator-owned derived cache.  The cache contains normalized
## read projections only and never becomes the calendar journal or mutation
## authority.  Callers pass monotonic milliseconds so wall-clock changes do
## not extend a stale entry.
import std/[options, strutils, tables]
import ./[identity, popup_model, popup_projection]

type
  PopupSnapshot* = object
    key*: string
    accountGeneration*: Generation
    month*: YearMonth
    zone*: DisplayZone
    filterFingerprint*: string
    revision*: Revision
    publishedMillis*: int64
    lastAccessMillis*: int64
    completeness*: Completeness
    freshness*: Freshness
    days*: seq[DaySummary]
    agendas*: Table[string, DayAgenda]
    bytes*: int
  PopupCache* = object
    entries: Table[string, PopupSnapshot]
    maxEntries*, maxBytes*: int
    usedBytes*: int

const
  DefaultMaximumEntries* = 6
  DefaultMaximumBytes* = 8 * 1024 * 1024
  MaximumSnapshotBytes* = 8 * 1024 * 1024

proc invalid(message: string) {.noreturn.} =
  raise newException(ValueError, "invalid popup cache: " & message)

proc initPopupCache*(maxEntries = DefaultMaximumEntries;
                     maxBytes = DefaultMaximumBytes): PopupCache =
  if maxEntries < 1 or maxEntries > 32 or maxBytes < 64 * 1024 or
      maxBytes > MaximumSnapshotBytes: invalid("invalid cache budget")
  PopupCache(entries: initTable[string, PopupSnapshot](), maxEntries: maxEntries,
    maxBytes: maxBytes, usedBytes: 0)

proc estimate(snapshot: PopupSnapshot): int =
  var total = 256 + snapshot.key.len + string(snapshot.zone).len +
    snapshot.filterFingerprint.len
  total += snapshot.days.len * 64
  for key, agenda in snapshot.agendas:
    total += key.len + 128
    for row in agenda.events: total += row.identity.len + row.title.len + row.location.len + 96
    for row in agenda.pendingTasks: total += row.identity.len + row.title.len + row.location.len + 96
    for row in agenda.completedTasks: total += row.identity.len + row.title.len + row.location.len + 96
  total

proc snapshotKey*(accountGeneration: Generation; month: YearMonth; zone: DisplayZone;
                  filterFingerprint: string): string =
  discard generation(int64(accountGeneration))
  if not month.valid or filterFingerprint.len > 256: invalid("invalid snapshot identity")
  discard displayZone(string(zone))
  if filterFingerprint.find('\0') >= 0: invalid("invalid filter identity")
  $int64(accountGeneration) & ":" & text(civilDate(month.year, month.month, 1))[0 .. 6] & ":" &
    string(zone) & ":" & filterFingerprint

proc remove(cache: var PopupCache; key: string) =
  if not cache.entries.hasKey(key): return
  cache.usedBytes -= cache.entries[key].bytes
  cache.entries.del(key)

proc evict(cache: var PopupCache) =
  while cache.entries.len > cache.maxEntries or cache.usedBytes > cache.maxBytes:
    if cache.entries.len == 0: break
    var oldestKey = ""
    var oldest = high(int64)
    for key, entry in cache.entries:
      if entry.lastAccessMillis < oldest or
          (entry.lastAccessMillis == oldest and (oldestKey.len == 0 or key < oldestKey)):
        oldest = entry.lastAccessMillis
        oldestKey = key
    if oldestKey.len == 0: break
    cache.remove(oldestKey)

proc publish*(cache: var PopupCache; snapshot: var PopupSnapshot) =
  if not snapshot.month.valid or snapshot.days.len > GridCellCount or snapshot.bytes < 0:
    invalid("invalid snapshot")
  if int64(snapshot.accountGeneration) <= 0 or int64(snapshot.revision) < 0:
    invalid("invalid snapshot generation")
  let expectedKey = snapshotKey(snapshot.accountGeneration, snapshot.month,
    snapshot.zone, snapshot.filterFingerprint)
  if snapshot.key.len != 0 and snapshot.key != expectedKey:
    invalid("snapshot key does not match its identity")
  snapshot.key = expectedKey
  if snapshot.agendas.len > GridCellCount:
    invalid("too many day agendas")
  for key, agenda in snapshot.agendas:
    if not agenda.date.valid or key != agenda.date.text or
        agenda.events.len + agenda.pendingTasks.len + agenda.completedTasks.len > MaxRows:
      invalid("invalid cached day agenda")
  let actual = estimate(snapshot)
  if actual > cache.maxBytes or actual > MaximumSnapshotBytes:
    invalid("snapshot exceeds cache budget")
  snapshot.bytes = actual
  if cache.entries.hasKey(snapshot.key): cache.remove(snapshot.key)
  cache.entries[snapshot.key] = snapshot
  cache.usedBytes += snapshot.bytes
  cache.evict()

proc lookup*(cache: var PopupCache; key: string; nowMillis: int64): Option[PopupSnapshot] =
  if key.len == 0 or nowMillis < 0: invalid("invalid cache lookup")
  if not cache.entries.hasKey(key): return none(PopupSnapshot)
  var snapshot = cache.entries[key]
  snapshot.lastAccessMillis = nowMillis
  cache.entries[key] = snapshot
  some(snapshot)

proc lookup*(cache: var PopupCache; generation: Generation; month: YearMonth;
             zone: DisplayZone; filterFingerprint: string; nowMillis: int64):
             Option[PopupSnapshot] =
  cache.lookup(snapshotKey(generation, month, zone, filterFingerprint), nowMillis)

proc invalidateGeneration*(cache: var PopupCache; accountGeneration: Generation) =
  discard generation(int64(accountGeneration))
  var doomed: seq[string]
  for key, snapshot in cache.entries:
    if int64(snapshot.accountGeneration) != int64(accountGeneration): continue
    doomed.add(key)
  for key in doomed: cache.remove(key)

proc invalidateZone*(cache: var PopupCache; zone: DisplayZone) =
  discard displayZone(string(zone))
  var doomed: seq[string]
  for key, snapshot in cache.entries:
    if string(snapshot.zone) == string(zone): doomed.add(key)
  for key in doomed: cache.remove(key)

proc clear*(cache: var PopupCache) =
  cache.entries.clear()
  cache.usedBytes = 0

proc len*(cache: PopupCache): int = cache.entries.len

proc bytesUsed*(cache: PopupCache): int = cache.usedBytes
