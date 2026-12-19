## Fixed activation vocabulary for GTK4 clients. Activation is not a
## mutation acknowledgement; actual effects require a separate coordinator
## operation and durable receipt.
import std/json
import ../core/serialization
import ./identity

type
  CalendarAction* = enum
    eventCreate, eventManage, tasksPending, tasksAll, taskCreate, taskEdit,
    taskDetails, taskComplete, taskDelete
  ManagerAction* = enum
    managerDefault, pauseLocal, resumeLocal, pausePhone, resumePhone,
    upcoming, overdue, completeSelected, editSelected, deleteSelected, clearExpired
  Surface* = enum calendarSurface, managerSurface, newReminderSurface
  Activation* = object
    requestId*: OperationId
    case surface*: Surface
    of calendarSurface: calendarAction*: CalendarAction
    of managerSurface: managerAction*: ManagerAction
    of newReminderSurface: discard
  ReplyStatus* = enum
    success, cancelledReply, unavailable, busy, deadline, conflict,
    readOnly, invalid, protocolError, recoveryRequired, unknownReply

const ActivationLimit* = 4096

proc invalidActivation() {.noreturn.} =
  raise newException(ValueError, "invalid calendar activation")

proc parseCalendarAction*(token: string): CalendarAction =
  case token
  of "event-create": eventCreate
  of "event-manage": eventManage
  of "tasks-pending": tasksPending
  of "tasks-all": tasksAll
  of "task-create": taskCreate
  of "task-edit": taskEdit
  of "task-details": taskDetails
  of "task-complete": taskComplete
  of "task-delete": taskDelete
  else: invalidActivation()

proc parseManagerAction*(token: string): ManagerAction =
  case token
  of "": managerDefault
  of "--pause-local": pauseLocal
  of "--resume-local": resumeLocal
  of "--pause-phone": pausePhone
  of "--resume-phone": resumePhone
  of "--upcoming": upcoming
  of "--overdue": overdue
  of "--complete-selected": completeSelected
  of "--edit-selected": editSelected
  of "--delete-selected": deleteSelected
  of "--clear-expired": clearExpired
  else: invalidActivation()

proc kind*(action: CalendarAction): CalendarKind =
  if action in {eventCreate, eventManage}: eventKind else: taskKind

proc cliStatus*(status: ReplyStatus): int =
  case status
  of success: 0
  of cancelledReply: 2
  of unavailable, busy, deadline, readOnly: 3
  of recoveryRequired, unknownReply: 4
  of conflict, invalid, protocolError: 1

proc decodeActivation*(raw: string): Activation =
  let data = parseManagedJson(raw, ActivationLimit)
  if data.kind != JObject or data.len != 4:
    invalidActivation()
  for key in ["schema_version", "request_id", "surface", "action"]:
    if not data.hasKey(key): invalidActivation()
  if data["schema_version"].kind != JInt or
      data["schema_version"].getBiggestInt() != 1 or
      data["request_id"].kind != JString or data["surface"].kind != JString or
      data["action"].kind != JString:
    invalidActivation()
  let id = operationId(data["request_id"].getStr())
  let action = data["action"].getStr()
  case data["surface"].getStr()
  of "calendar":
    result = Activation(requestId: id, surface: calendarSurface,
                        calendarAction: parseCalendarAction(action))
  of "manager":
    result = Activation(requestId: id, surface: managerSurface,
                        managerAction: parseManagerAction(action))
  of "new":
    if action.len != 0: invalidActivation()
    result = Activation(requestId: id, surface: newReminderSurface)
  else: invalidActivation()
