## Calendar identity and lifecycle types. No I/O, system clock or credentials.
## Keep canonical identity separate from presentation fields and due-time edits.
import std/unicode

type
  AccountId* = distinct string
  CollectionId* = distinct string
  ResourceId* = distinct string
  CalendarUid* = distinct string
  LocalReminderId* = distinct string
  OccurrenceKey* = distinct string
  DeliveryKey* = distinct string
  OperationId* = distinct string
  Revision* = distinct int64
  Generation* = distinct int64
  CalixLocator* = object
    calendarId*,eventId*:int64
    revision*:Revision

  CalendarKind* = enum eventKind, taskKind
  TemporalKind* = enum dateOnly, floatingLocal, zonedLocal, utcInstant
  TemporalIdentity* = object
    kind*: TemporalKind
    original*: string  # Canonical original recurrence-ID, not effective time.
    tzid*: string
  RemoteIdentity* = object
    account*: AccountId
    collection*: CollectionId
    resource*: ResourceId
    uid*: CalendarUid
    kind*: CalendarKind
  Channel* = enum desktopChannel, phoneChannel
  ReminderLifecycle* = enum
    scheduled, paused, completed, delivered, expired, cancelled
  ChannelPreference* = object
    enabled*: bool
    generation*: Generation
    revision*: Revision
  LocalBulkAction* = enum clearExpiredItems,clearPausedItems
  LocalBulkReview* = object
    action*:LocalBulkAction
    revision*:Revision
    count*:int
    fingerprint*:string
  ReminderControl* = object
    globalPaused*: bool
    revision*: Revision

proc invalid() {.noreturn.} =
  raise newException(ValueError, "invalid calendar identity")

proc checkedText(value: string; maximum: int): string =
  if value.len == 0 or value.len > maximum or validateUtf8(value) != -1:
    invalid()
  for ch in value:
    if ord(ch) < 32 or ord(ch) == 127: invalid()
  value

proc opaqueId(value: string): string =
  if value.len != 32: invalid()
  for ch in value:
    if ch notin {'0'..'9', 'a'..'f'}: invalid()
  value

proc accountId*(value: string): AccountId = AccountId(opaqueId(value))
proc collectionId*(value: string): CollectionId = CollectionId(checkedText(value, 4096))
proc resourceId*(value: string): ResourceId = ResourceId(checkedText(value, 4096))
proc calendarUid*(value: string): CalendarUid = CalendarUid(checkedText(value, 4096))
proc localReminderId*(value: string): LocalReminderId = LocalReminderId(opaqueId(value))
proc operationId*(value: string): OperationId = OperationId(opaqueId(value))

proc revision*(value: int64): Revision =
  if value < 0: invalid()
  Revision(value)

proc generation*(value: int64): Generation =
  if value <= 0: invalid()
  Generation(value)

const MaxBulkItems* = 500

proc validateBulkReview*(review:LocalBulkReview) =
  discard revision(int64(review.revision))
  if review.count notin 0..MaxBulkItems or review.fingerprint.len!=64:invalid()
  for ch in review.fingerprint:
    if ch notin {'0'..'9','a'..'f'}:invalid()

proc sameBulkReview*(a,b:LocalBulkReview):bool =
  a.action==b.action and int64(a.revision)==int64(b.revision) and
    a.count==b.count and a.fingerprint==b.fingerprint

proc nextRevision*(value: Revision): Revision =
  let n = int64(value)
  if n < 0 or n == high(int64): invalid()
  revision(n + 1)

proc nextGeneration*(value: Generation): Generation =
  let n = int64(value)
  if n <= 0 or n == high(int64): invalid()
  generation(n + 1)

proc appendPart(target: var string; value: string) =
  # Length framing avoids delimiter collisions and is unambiguous in UTF-8.
  target.add($value.len)
  target.add(':')
  target.add(value)

proc remotePrefix(identity: RemoteIdentity): string =
  result = "remote:1:"
  result.appendPart(opaqueId(string(identity.account)))
  result.appendPart(checkedText(string(identity.collection), 4096))
  result.appendPart(checkedText(string(identity.resource), 4096))
  result.appendPart(checkedText(string(identity.uid), 4096))
  result.appendPart(if identity.kind == eventKind: "VEVENT" else: "VTODO")

proc nonRecurringOccurrence*(identity: RemoteIdentity): OccurrenceKey =
  var key = remotePrefix(identity)
  key.appendPart("single")
  OccurrenceKey(key)

# Internal namespace, never a CalDAV collection or resource URL. The
# journal verifies the store, kind and exact item token before using it.
const LocalCalendarNamespace* = "device-local-calendar:1"

proc localCalendarIdentity*(store:OperationId; token:string; kind:CalendarKind):RemoteIdentity =
  let item=opaqueId(token)
  RemoteIdentity(account:accountId(string(store)),collection:collectionId(LocalCalendarNamespace),
    resource:resourceId(LocalCalendarNamespace & ":" & item),uid:calendarUid(item),kind:kind)

proc isLocalCalendarIdentity*(target:RemoteIdentity):bool =
  string(target.collection)==LocalCalendarNamespace

const CalixNamespace* = "calix-local-event:1"
const CalixAccount = "00000000000000000000000000000001"

proc calixIdentity*(token:string):RemoteIdentity =
  let item=opaqueId(token)
  RemoteIdentity(account:accountId(CalixAccount),collection:collectionId(CalixNamespace),
    resource:resourceId(CalixNamespace & ":" & item),uid:calendarUid(item),kind:eventKind)

proc isCalixIdentity*(target:RemoteIdentity):bool =
  string(target.collection)==CalixNamespace

proc validateCalixIdentity*(target:RemoteIdentity) =
  if not target.isCalixIdentity or string(nonRecurringOccurrence(target))!=
      string(nonRecurringOccurrence(calixIdentity(string(target.uid)))):invalid()

proc validate*(locator:CalixLocator) =
  if locator.calendarId<=0 or locator.eventId<=0 or int64(locator.revision)<=0:invalid()

proc isDeviceLinkedIdentity*(target:RemoteIdentity):bool =
  target.isLocalCalendarIdentity or target.isCalixIdentity

proc localCalendarOccurrence*(target:RemoteIdentity; epoch:int64):OccurrenceKey =
  if not target.isDeviceLinkedIdentity or epoch<0:invalid()
  var key="local-calendar:1:"
  key.appendPart(string(nonRecurringOccurrence(target)))
  key.appendPart($epoch)
  OccurrenceKey(key)

proc recurringOccurrence*(identity: RemoteIdentity; recurrence: TemporalIdentity): OccurrenceKey =
  # The iCalendar parser must supply a validated, canonical original value.
  # This function does not resolve an unknown TZID or infer a recurrence from
  # an effective start/due epoch; that would collapse moved exceptions.
  var key = remotePrefix(identity)
  key.appendPart("recurring")
  key.appendPart($recurrence.kind)
  key.appendPart(checkedText(recurrence.original, 128))
  if recurrence.kind == zonedLocal:
    key.appendPart(checkedText(recurrence.tzid, 128))
  else:
    if recurrence.tzid.len != 0: invalid()
    key.appendPart("")
  OccurrenceKey(key)

proc localOccurrence*(id: LocalReminderId; originalCivilAnchor: string): OccurrenceKey =
  var key = "local:1:"
  key.appendPart(opaqueId(string(id)))
  key.appendPart(checkedText(originalCivilAnchor, 256))
  OccurrenceKey(key)

proc deliveryKey*(occurrence: OccurrenceKey; slot: int64; channel: Channel;
                  authorizedGeneration: Generation): DeliveryKey =
  if slot < 0 or int64(authorizedGeneration) <= 0: invalid()
  var key = "delivery:1:"
  key.appendPart(checkedText(string(occurrence), 16384))
  key.appendPart($slot)
  key.appendPart($channel)
  key.appendPart($int64(authorizedGeneration))
  DeliveryKey(key)

proc phoneDeliveryKey*(base:DeliveryKey; provider:int):DeliveryKey =
  ## Separate provider namespaces: acceptance by one does not prove another.
  let value=string(base)
  if provider notin 0..1 or value.len notin 1..16460:invalid()
  DeliveryKey("phone:1:" & $provider & ":" & $value.len & ":" & value)

proc eligible*(lifecycle: ReminderLifecycle; preference: ChannelPreference;
               control: ReminderControl): bool =
  lifecycle == scheduled and preference.enabled and not control.globalPaused and
    int64(preference.generation) > 0 and int64(preference.revision) >= 0 and
    int64(control.revision) >= 0

proc changePause*(control: ReminderControl; expected: Revision;
                  value: bool): ReminderControl =
  if int64(control.revision) != int64(expected):
    raise newException(ValueError, "calendar revision conflict")
  result = control
  if value != control.globalPaused:
    result.globalPaused = value
    result.revision = nextRevision(control.revision)

