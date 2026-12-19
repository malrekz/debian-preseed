## Pure popup model fixture.  It intentionally has no GTK, Wayland, network,
## clock, wallet or filesystem dependency.
import ../../scripts/native/calendar/popup_model

let leap = yearMonth(2024, 2)
doAssert daysInMonth(2024, 2) == 29
doAssert daysInMonth(2100, 2) == 28
doAssert daysInMonth(2000, 2) == 29
doAssert civilDate(2024, 2, 29).addDays(1) == civilDate(2024, 3, 1)
doAssert civilDate(2023, 12, 31).addDays(1) == civilDate(2024, 1, 1)
doAssert civilDate(2021, 1, 4).weekday == 0
doAssert civilDate(2021, 1, 4).isoWeek == 1
doAssert civilDate(2022, 1, 1).isoWeek == 52
doAssert civilDate(2022, 1, 1).isoWeekYear == 2021

let today = civilDate(2026, 12, 6)
let grid = grid(leap, today, today)
doAssert grid.cells.len == GridCellCount
doAssert grid.cells[0].date == civilDate(2024, 1, 29)
doAssert grid.cells[31].date == civilDate(2024, 2, 29)
doAssert grid.cells[31].selected == false

let event = Occurrence(identity: "event-1", kind: eventOccurrence,
  title: "Appointment", calendarLabel: "Work", startDate: today,
  endDateExclusive: today.addDays(1), startMinutes: 9 * 60, endMinutes: 10 * 60,
  dueDate: today, dueMinutes: 0)
let allDay = Occurrence(identity: "event-2", kind: eventOccurrence,
  title: "All day", calendarLabel: "Personal", startDate: today,
  endDateExclusive: today.addDays(2), allDay: true, dueDate: today)
let task = Occurrence(identity: "task-1", kind: taskOccurrence,
  title: "Due", calendarLabel: "Tasks", startDate: today, endDateExclusive: today,
  dueDate: today, dueMinutes: 15 * 60)
let day = agenda(today, [event, allDay, task])
doAssert day.events.len == 2
doAssert day.pendingTasks.len == 1
doAssert day.events[0].identity == "event-2"
doAssert day.events[1].identity == "event-1"
doAssert string(displayZone("Europe/Stockholm")) == "Europe/Stockholm"

# A task belongs to its due day, not its creation/start day.
var laterTask = task
laterTask.identity = "task-later"
laterTask.dueDate = today.addDays(2)
doAssert agenda(today, [laterTask]).pendingTasks.len == 0
doAssert agenda(today.addDays(2), [laterTask]).pendingTasks.len == 1

# Cancelled remote items neither render nor consume the visible row budget.
var cancelledEvent = event
cancelledEvent.cancelled = true
doAssert agenda(today, [cancelledEvent, event], maximumRows = 1).events.len == 1
doAssert agenda(today, [cancelledEvent, event], maximumRows = 1).overflow == 0
doAssert grid.cells[0].outsideMonth
doAssert not grid.cells[31].outsideMonth

# Timed events spanning midnight are included on every covered civil day.
var overnight = event
overnight.endDateExclusive = today.addDays(2)
overnight.startMinutes = 23 * 60
overnight.endMinutes = 60
let firstDay = agenda(today, [overnight])
let secondDay = agenda(today.addDays(1), [overnight])
doAssert firstDay.events[0].endMinutes == MinutesPerDay
doAssert secondDay.events[0].continuation
doAssert secondDay.events[0].startMinutes == 0
doAssert secondDay.events[0].endMinutes == 60
doAssert agenda(today.addDays(2), [overnight]).events.len == 0
let undated = Occurrence(identity:"undated",kind:taskOccurrence,undated:true)
doAssert agenda(today,[undated]).undatedTaskCount == 1
