## Isolated GLib timezone fixture. No wall clock, home, network or service.
import std/options
import ../../scripts/native/calendar/local_time

template rejects(kind:LocalTimeErrorKind; code:untyped) =
  block:
    var matched = false
    try:code
    except LocalTimeError as error:matched = error.kind == kind
    doAssert matched

var stockholm = openZone("Europe/Stockholm")
rejects(nonexistentTime):
  discard resolve(stockholm,parseCivil("2026-03-29T02:30:00"))
rejects(ambiguousTime):
  discard resolve(stockholm,parseCivil("2026-10-25T02:30:00"))
let early = resolve(stockholm,parseCivil("2026-10-25T02:30:00"),some(7200))
let late = resolve(stockholm,parseCivil("2026-10-25T02:30:00"),some(3600))
doAssert late.epoch-early.epoch == 3600
rejects(badCivil):
  discard resolve(stockholm,parseCivil("2026-10-25T02:30:00"),some(0))
let spring = resolve(stockholm,parseCivil("2026-03-28T02:30:00"))
let afterGap = nextOccurrence(stockholm,spring,dailyLocal,spring.epoch).get()
doAssert civilText(afterGap.civil) == "2026-03-30T02:30:00"
let evening = resolve(stockholm,parseCivil("2026-03-28T09:00:00"))
let nextMorning = nextOccurrence(stockholm,evening,dailyLocal,evening.epoch).get()
doAssert nextMorning.epoch-evening.epoch == 23*3600
let beforeFold = resolve(stockholm,parseCivil("2026-10-24T02:30:00"))
doAssert nextOccurrence(stockholm,beforeFold,dailyLocal,beforeFold.epoch).get().epoch == early.epoch
doAssert notificationEpoch(early,15) == early.epoch-900

var utc = openZone("UTC")
let jan31 = resolve(utc,parseCivil("2026-01-31T12:15:30"))
let march31 = nextOccurrence(utc,jan31,monthlyLocal,jan31.epoch).get()
doAssert civilText(march31.civil) == "2026-03-31T12:15:30"
let leap = resolve(utc,parseCivil("2024-02-29T10:00:00"))
doAssert civilText(nextOccurrence(utc,leap,yearlyLocal,leap.epoch).get().civil) == "2028-02-29T10:00:00"
let friday = resolve(utc,parseCivil("2026-12-04T09:00:00"))
doAssert civilText(nextOccurrence(utc,friday,weekdaysLocal,friday.epoch).get().civil) == "2026-12-07T09:00:00"
doAssert civilText(nextOccurrence(utc,friday,weekendsLocal,friday.epoch).get().civil) == "2026-12-05T09:00:00"
let later = resolve(utc,parseCivil("2070-06-15T10:00:00"))
doAssert civilText(nextOccurrence(utc,friday,dailyLocal,later.epoch).get().civil) == "2070-06-16T09:00:00"
doAssert nextOccurrence(utc,friday,onceLocal,later.epoch).isNone
rejects(badCivil):
  discard parseCivil("2026-02-29T09:00:00")
rejects(badZone):
  var unsafe = openZone("../UTC")
  unsafe.close()


# A historical political rollback whose two offsets were not necessarily
# distinguished by a DST flag. Both candidates must round-trip.
var moscow = openZone("Europe/Moscow")
let political = parseCivil("2014-10-26T01:30:00")
rejects(ambiguousTime):
  discard resolve(moscow,political)
let beforeRollback = resolve(moscow,political,some(14400))
let afterRollback = resolve(moscow,political,some(10800))
doAssert afterRollback.epoch-beforeRollback.epoch == 3600
