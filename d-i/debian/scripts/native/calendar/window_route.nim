## Fixed activation-to-view routing. Pure; no GTK/session authority.
import ./[activation,ui_contract]

type WindowRoute* = object
  manager*:bool
  scope*:ViewScope
  filter*:LocalFilter
  notice*:string
  readOnly*,createLocal*,createRemote*:bool

proc windowCloseAllowed*(manager,active,fenced,dirty,confirming:bool):bool =
  ## A dispatched or unresolved mutation retains its recovery fence. A
  ## purely unsaved Events/Tasks form is not a reason to trap the window.
  not active and not fenced and (not manager or (not dirty and not confirming))

proc sourceSwitchAllowed*(manager,active,fenced,confirming,editing,creating,dirty:bool):bool =
  ## No source transition across a pending operation or entered form.
  not manager and not active and not fenced and not confirming and
    (not editing or (creating and not dirty))

proc route*(action:CalendarAction):WindowRoute =
  result.scope = if action in {eventCreate,eventManage}:eventsView
                 elif action==tasksPending:pendingTasksView else:allTasksView
  case action
  of eventCreate,taskCreate:
    result.createRemote=true
    result.notice = "Choose a writable calendar after discovery."
  of taskComplete:
    result.notice = "Select a task, load its current details, then choose Complete task and confirm."
  of taskDelete:
    result.notice = "Select a task, load its current details, then choose Delete item and confirm."
  of taskEdit:
    result.notice = "Open a task, choose Edit, then save your changes."
  of taskDetails:
    result.readOnly = true
    result.notice = "Open a task to inspect its current details. Switch views to manage items."
  else:discard

proc route*(action:ManagerAction):WindowRoute =
  result.manager = true
  result.scope = if action in {pausePhone,resumePhone}:linkedRemindersView else:localRemindersView
  case action
  of pauseLocal:result.notice="Review the current local delivery status, then choose Pause all."
  of resumeLocal:result.notice="Choose Resume all to clear only the global pause."
  of pausePhone:result.notice="Review the current phone delivery status, then choose Pause phone."
  of resumePhone:result.notice="Choose Resume phone to clear only the global phone pause."
  of completeSelected:result.notice="Select a reminder, choose Complete, then confirm."
  of deleteSelected:result.notice="Select a reminder, choose Cancel reminder, then confirm."
  of clearExpired:result.filter=archiveExpiredLocal
  of upcoming:result.filter=upcomingLocal
  of overdue:result.filter=overdueLocal
  of managerDefault,editSelected:discard

proc routeNew*():WindowRoute =
  WindowRoute(manager:true,scope:localRemindersView,createLocal:true)

proc startupMessage*(routed:WindowRoute):string =
  if routed.createRemote:
    return if routed.scope==eventsView:"Loading calendars for a new event…"
           else:"Loading calendars for a new task…"
  case routed.scope
  of eventsView:"Loading events…"
  of pendingTasksView:"Loading pending tasks…"
  of allTasksView:"Loading all tasks…"
  of localRemindersView:"Loading local reminders…"
  of linkedRemindersView:"Loading calendar-linked reminders…"

proc parseLaunch*(args:openArray[string]):WindowRoute =
  if args.len==2 and args[0]=="--calendar":return route(parseCalendarAction(args[1]))
  if args.len==1 and args[0]=="--manager":return route(managerDefault)
  if args.len==2 and args[0]=="--manager":return route(parseManagerAction(args[1]))
  if args.len==1 and args[0]=="--new":return routeNew()
  raise newException(ValueError,"invalid calendar frontend activation")

# Public executable names select fixed native surfaces; no interpreter or
# fallback is ever involved. GApplication receives only the canonical argv.
proc publicLaunchArgs*(name:string; args:seq[string]):seq[string] =
  case name
  of "labwc-calendar-actions":
    if args.len==1:return @["--calendar",args[0]]
  of "labwc-reminder-manager":
    if args.len<=1:return @["--manager"] & args
  of "labwc-new-local-reminder":
    if args.len==0:return @["--new"]
  of "labwc-calendar-native-ui":return args
  else:discard
  raise newException(ValueError,"invalid calendar launcher arguments")
