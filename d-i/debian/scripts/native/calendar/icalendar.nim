## Bounded, isolated libical adapter. The caller supplies verified resource
## bytes and an explicit timestamp. No external effect or authority here.
import std/[options, unicode]
import ./[identity,remote_form,borrowed_text]

{.compile: "ical_adapter.c".}
{.push importc, cdecl, header: "\"ical_adapter.h\"".}
proc lc_ical_open(raw: cstring; length: csize_t; kind: cint; handle: ptr pointer): cint
proc lc_ical_close(handle: pointer)
proc lc_ical_text(handle: pointer; field: cint): BorrowedText
proc lc_ical_tzid(handle: pointer; field: cint): BorrowedText
proc lc_ical_flags(handle: pointer): cint
proc lc_ical_simple_recurrence(handle: pointer): cint
proc lc_ical_replace_schedule(handle,replacement: pointer): cint
proc lc_ical_sequence(handle: pointer): cint
proc lc_ical_percent_complete(handle: pointer): cint
proc lc_ical_patch(handle: pointer; dirty: cuint; summary, description, location,
                   stamp: cstring; complete: cint): cint
proc lc_ical_serialize(handle: pointer; output: ptr cstring; length: ptr csize_t): cint
proc lc_ical_free_bytes(bytes: cstring)
{.pop.}

type
  IcalErrorKind* = enum invalidIcal, limitIcal, scheduledIcal, unsupportedIcal, memoryIcal
  IcalError* = object of CatchableError
    kind*: IcalErrorKind
  IcalProjection* = object
    uid*: CalendarUid
    summary*, description*, location*, status*: Option[string]
    start*, finish*, due*, duration*: Option[string]
    startTzid*, finishTzid*, dueTzid*: Option[string]
    sequence*: int
    percentComplete*: Option[int]
    recurring*, scheduled*, readOnly*: bool
    simpleRecurrence*: Option[RemoteRecurrence]
  MetadataPatch* = object
    ## none = untouched; some("") removes description/location, not summary.
    summary*, description*, location*: Option[string]
    form*: Option[RemoteForm]

const MaxIcalResource* = 256 * 1024

proc checked(code: cint) =
  if code == 0: return
  var error = newException(IcalError, "calendar resource could not be admitted")
  error.kind = case code
    of 2: limitIcal
    of 3: scheduledIcal
    of 4: unsupportedIcal
    of 5: memoryIcal
    else: invalidIcal
  raise error

proc openDocument(raw: string; kind: CalendarKind): pointer =
  if raw.len == 0 or raw.len > MaxIcalResource: checked(2)
  if validateUtf8(raw) != -1: checked(1)
  checked(lc_ical_open(raw.cstring, csize_t(raw.len), cint(ord(kind)), addr result))
  if result == nil: checked(1)

proc copyField(value: BorrowedText; maximum: int): Option[string] =
  if value.absent: return none(string)
  let length = value.boundedLength(maximum)
  if length < 0: checked(2)
  let text = value.copyBytes(length)
  if validateUtf8(text) != -1: checked(2)
  some(text)

proc project(handle: pointer): IcalProjection =
  let uid = copyField(lc_ical_text(handle, 0), 4096)
  if uid.isNone: checked(1)
  result.uid = calendarUid(uid.get())
  result.summary = copyField(lc_ical_text(handle, 1), MaxIcalResource)
  result.description = copyField(lc_ical_text(handle, 2), MaxIcalResource)
  result.location = copyField(lc_ical_text(handle, 3), MaxIcalResource)
  result.status = copyField(lc_ical_text(handle, 4), 128)
  result.start = copyField(lc_ical_text(handle, 5), 128)
  result.finish = copyField(lc_ical_text(handle, 6), 128)
  result.due = copyField(lc_ical_text(handle, 7), 128)
  result.duration = copyField(lc_ical_text(handle, 8), 128)
  result.startTzid = copyField(lc_ical_tzid(handle, 5), 128)
  result.finishTzid = copyField(lc_ical_tzid(handle, 6), 128)
  result.dueTzid = copyField(lc_ical_tzid(handle, 7), 128)
  result.sequence = int(lc_ical_sequence(handle))
  let percent = int(lc_ical_percent_complete(handle))
  if percent notin -1..100: checked(1)
  if percent >= 0: result.percentComplete = some(percent)
  let flags = lc_ical_flags(handle)
  if flags < 0 or result.sequence < 0: checked(1)
  result.recurring = (flags and 1) != 0
  result.scheduled = (flags and 2) != 0
  result.readOnly = (flags and 4) != 0 or result.scheduled
  let recurrence=lc_ical_simple_recurrence(handle)
  if recurrence in 0.cint..cint(ord(high(RemoteRecurrence))):
    result.simpleRecurrence=some(RemoteRecurrence(recurrence))

proc inspectCalendar*(raw: string; kind: CalendarKind): IcalProjection =
  let handle = openDocument(raw, kind)
  defer: lc_ical_close(handle)
  project(handle)

proc editableForm*(projection:IcalProjection; kind:CalendarKind):Option[RemoteForm] =
  if projection.readOnly or projection.simpleRecurrence.isNone:return
  let form=RemoteForm(summary:projection.summary.get(""),description:projection.description.get(""),
    location:projection.location.get(""),start:projection.start.get(""),finish:projection.finish.get(""),
    due:projection.due.get(""),recurrence:projection.simpleRecurrence.get())
  try:
    form.validate(kind)
    result=some(form)
  except ValueError:discard

proc checkPatchValue(value: string; maximum: int; allowEmpty: bool) =
  if value.len > maximum or (not allowEmpty and value.len == 0) or
      validateUtf8(value) != -1 or '\0' in value:
    checked(1)

proc serialize(handle: pointer; kind: CalendarKind; expectedUid: CalendarUid): string =
  var output: cstring
  var length: csize_t
  checked(lc_ical_serialize(handle, addr output, addr length))
  defer: lc_ical_free_bytes(output)
  if output == nil or length == 0 or length > csize_t(MaxIcalResource): checked(2)
  result = newString(int(length))
  copyMem(addr result[0], output, result.len)
  # Reparse and verify identity before returning a candidate to the mutation
  # layer. Conditional network authorization is a separate worker concern.
  let verified = inspectCalendar(result, kind)
  if string(verified.uid) != string(expectedUid): checked(1)

proc patchMetadata*(raw: string; kind: CalendarKind; patch: MetadataPatch;
                    utcStamp: string): string =
  let handle = openDocument(raw, kind)
  defer: lc_ical_close(handle)
  let prior = project(handle)
  var changes=patch
  if patch.form.isSome:
    if patch.summary.isSome or patch.description.isSome or patch.location.isSome:checked(1)
    let original=prior.editableForm(kind)
    if original.isNone:checked(4)
    let form=patch.form.get()
    form.validate(kind)
    if form==original.get():return raw
    # Construct only typed schedule properties in a separate libical tree.
    # Preserve UID, alarms, status, unknown fields and other VCALENDAR members.
    if form.start!=original.get().start or form.finish!=original.get().finish or
        form.due!=original.get().due or form.recurrence!=original.get().recurrence:
      let replacement=openDocument(creationIcs(form,kind,prior.uid,utcStamp),kind)
      defer:lc_ical_close(replacement)
      checked(lc_ical_replace_schedule(handle,replacement))
    # Updating SUMMARY with the same value also advances SEQUENCE/DTSTAMP
    # for a schedule-only edit, preserving the existing property's parameters.
    changes.summary=some(form.summary)
    if form.description!=original.get().description:changes.description=some(form.description)
    if form.location!=original.get().location:changes.location=some(form.location)
  let summary = changes.summary.get("")
  let description = changes.description.get("")
  let location = changes.location.get("")
  var dirty: cuint
  if changes.summary.isSome:
    checkPatchValue(summary, 1024, false)
    dirty = dirty or 1
  if changes.description.isSome:
    checkPatchValue(description, 16384, true)
    dirty = dirty or 2
  if changes.location.isSome:
    checkPatchValue(location, 4096, true)
    dirty = dirty or 4
  if dirty == 0: return raw
  checkPatchValue(utcStamp, 16, false)
  checked(lc_ical_patch(handle, dirty, summary.cstring, description.cstring,
                        location.cstring, utcStamp.cstring, 0))
  serialize(handle, kind, prior.uid)

proc completeTask*(raw, utcStamp: string): string =
  let handle = openDocument(raw, taskKind)
  defer: lc_ical_close(handle)
  let prior = project(handle)
  checkPatchValue(utcStamp, 16, false)
  checked(lc_ical_patch(handle, 0, nil, nil, nil, utcStamp.cstring, 1))
  serialize(handle, taskKind, prior.uid)
