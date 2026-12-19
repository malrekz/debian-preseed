## Isolated native libical parity fixtures. No timezone lookup, bus or HTTP.
import std/[options, strutils]
import ../../scripts/native/calendar/[identity, icalendar, remote_form, borrowed_text]

# Borrowed text is copied exactly once; null and boundary behavior is
# explicit, and the original provider's bytes remain unchanged.
let borrowed = borrowText("abc".cstring)
doAssert borrowed.boundedLength(3) == 3
doAssert borrowed.boundedLength(2) == -1
doAssert borrowed.copyText(3) == "abc"
doAssert borrowed.copyBytes(2) == "ab"
doAssert borrowed.sameText("abc", 3)
doAssert not borrowed.sameText("ab", 3)
doAssert not borrowed.sameText("abc", 2)
doAssert not borrowed.sameText("abd", 3)
doAssert not borrowText(nil).sameText("", 0)
doAssert borrowText("".cstring).sameText("", 0)
doAssert borrowText(nil).absent
doAssert borrowText(nil).copyText(0) == ""
var rejectedBorrow = false
try: discard borrowed.copyText(2)
except ValueError: rejectedBorrow = true
doAssert rejectedBorrow
doAssert borrowed.copyText(3) == "abc"

const stamp = "20261206T120000Z"
proc calendar(parts: string): string =
  "BEGIN:VCALENDAR\r\nVERSION:2.0\r\nPRODID:-//Labwc fixture//EN\r\n" &
    parts & "END:VCALENDAR\r\n"
proc todo(properties: string): string =
  "BEGIN:VTODO\r\nUID:fixture-uid\r\n" & properties & "END:VTODO\r\n"
proc event(properties: string): string =
  "BEGIN:VEVENT\r\nUID:fixture-uid\r\n" & properties & "END:VEVENT\r\n"

template rejected(expected: IcalErrorKind; code: untyped) =
  block:
    var failed = false
    try:
      code
    except IcalError as error:
      failed = error.kind == expected
    doAssert failed

let raw = calendar(todo("DTSTART:20261206T090023\r\nDURATION:PT2H\r\n" &
  "X-FIXTURE:keep-me\r\nDESCRIPTION:keep notes\r\n" &
  "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:reminder\r\nEND:VALARM\r\n"))
let original = inspectCalendar(raw, taskKind)
doAssert original.summary.isNone
doAssert original.start.get() == "20261206T090023"
doAssert original.duration.get() == "PT2H"
doAssert original.due.isNone
doAssert original.percentComplete.isNone
doAssert patchMetadata(raw, taskKind, MetadataPatch(), stamp) == raw
let modified = patchMetadata(raw, taskKind, MetadataPatch(description: some("updated")), stamp)
let projection = inspectCalendar(modified, taskKind)
doAssert projection.summary.isNone
doAssert projection.start == original.start
doAssert projection.duration == original.duration
doAssert projection.description.get() == "updated"
doAssert projection.sequence == 1
doAssert "X-FIXTURE:keep-me" in modified
doAssert "BEGIN:VALARM" in modified
let complete = completeTask(raw, stamp)
doAssert inspectCalendar(complete, taskKind).status.get() == "COMPLETED"
doAssert "PERCENT-COMPLETE:100" in complete
doAssert inspectCalendar(complete, taskKind).percentComplete.get() == 100
doAssert inspectCalendar(calendar(todo("PERCENT-COMPLETE:0\r\n")),taskKind).percentComplete.get()==0
rejected(invalidIcal):
  discard inspectCalendar(calendar(todo("PERCENT-COMPLETE:101\r\n")),taskKind)
rejected(invalidIcal):
  discard inspectCalendar(calendar(todo("PERCENT-COMPLETE:-1\r\n")),taskKind)
doAssert "COMPLETED:20261206T120000Z" in complete
doAssert inspectCalendar(complete, taskKind).sequence == 1

let withZone = calendar(event("DTSTART;TZID=Europe/Stockholm:20261206T090023\r\n" &
  "SUMMARY:Before\r\nRRULE:FREQ=DAILY\r\n"))
let renamed = patchMetadata(withZone, eventKind, MetadataPatch(summary: some("After")), stamp)
let eventProjection = inspectCalendar(renamed, eventKind)
doAssert eventProjection.start.get() == "20261206T090023"
doAssert eventProjection.startTzid.get() == "Europe/Stockholm"
doAssert eventProjection.finish.isNone
doAssert eventProjection.recurring

let protected = calendar(todo("DTSTART:20261206T090000Z\r\nRRULE:FREQ=DAILY\r\n") &
  todo("RECURRENCE-ID:20261207T090000Z\r\nORGANIZER:mailto:fixture@example.invalid\r\n"))
doAssert inspectCalendar(protected, taskKind).scheduled
rejected(scheduledIcal):
  discard patchMetadata(protected, taskKind, MetadataPatch(summary: some("Unsafe")), stamp)
rejected(unsupportedIcal):
  discard completeTask(calendar(todo("DTSTART:20261206T090000Z\r\nRRULE:FREQ=DAILY\r\n")), stamp)
rejected(invalidIcal):
  discard completeTask(calendar(todo("SEQUENCE:2147483647\r\n")), stamp)
rejected(invalidIcal):
  discard inspectCalendar(calendar(todo("UID:second\r\n")), taskKind)
rejected(invalidIcal):
  discard inspectCalendar(calendar(todo("RRULE:FREQ=DAILY\r\n") &
    todo("RECURRENCE-ID:20261207T090000Z\r\n") &
    todo("RECURRENCE-ID:20261207T090000Z\r\n")), taskKind)
rejected(invalidIcal):
  discard inspectCalendar("BEGIN:VCALENDAR\r\nBEGIN:VTODO\r\nEND:VCALENDAR\r\n", taskKind)
rejected(limitIcal):
  discard inspectCalendar(repeat("x", MaxIcalResource + 1), taskKind)
rejected(limitIcal):
  discard inspectCalendar(calendar(todo("DESCRIPTION:" & repeat("x", 33000) & "\r\n")), taskKind)

# Existing events/tasks are patched in place, not recreated. Verify UID,
# alarms, arbitrary metadata, sequence, and recurrence changes.
let repeating = calendar(event("SUMMARY:Meeting\r\nDTSTART:20261206T090000Z\r\n" &
  "DTEND:20261206T100000Z\r\nRRULE:FREQ=DAILY\r\nX-FIXTURE:keep-me\r\n" &
  "BEGIN:VALARM\r\nACTION:DISPLAY\r\nTRIGGER:-PT15M\r\nDESCRIPTION:reminder\r\nEND:VALARM\r\n"))
let originalEvent = inspectCalendar(repeating,eventKind)
doAssert originalEvent.editableForm(eventKind).isSome
var eventEdit = originalEvent.editableForm(eventKind).get()
eventEdit.start = "20261208T130000Z"
eventEdit.finish = "20261208T140000Z"
eventEdit.recurrence = remoteWeekly
let editedEvent = patchMetadata(repeating,eventKind,MetadataPatch(form:some(eventEdit)),stamp)
let newEvent = inspectCalendar(editedEvent,eventKind)
doAssert string(newEvent.uid) == string(originalEvent.uid)
doAssert newEvent.start.get() == eventEdit.start and newEvent.finish.get() == eventEdit.finish
doAssert newEvent.simpleRecurrence.get() == remoteWeekly and newEvent.sequence == 1
doAssert "X-FIXTURE:keep-me" in editedEvent and "BEGIN:VALARM" in editedEvent

let existingTask = calendar(todo("SUMMARY:Task\r\nDTSTART;VALUE=DATE:20261206\r\nDUE;VALUE=DATE:20261207\r\nRRULE:FREQ=MONTHLY\r\n"))
var taskEdit = inspectCalendar(existingTask,taskKind).editableForm(taskKind).get()
taskEdit.start = "20261210"
taskEdit.due = "20261212"
taskEdit.recurrence = remoteOnce
let editedTask = inspectCalendar(patchMetadata(existingTask,taskKind,
  MetadataPatch(form:some(taskEdit)),stamp),taskKind)
doAssert editedTask.start.get() == taskEdit.start and editedTask.due.get() == taskEdit.due
doAssert not editedTask.recurring and editedTask.simpleRecurrence.get() == remoteOnce

let complex = calendar(event("SUMMARY:Complex\r\nDTSTART:20261206T090000Z\r\n" &
  "DTEND:20261206T100000Z\r\nRRULE:FREQ=WEEKLY;BYDAY=MO,WE\r\n"))
doAssert inspectCalendar(complex,eventKind).editableForm(eventKind).isNone
rejected(unsupportedIcal):
  discard patchMetadata(complex,eventKind,MetadataPatch(form:some(eventEdit)),stamp)
