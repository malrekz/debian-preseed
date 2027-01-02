## Compile/link the actual GTK4 client closure without opening a display,
## bus, service, runtime path or real journal. Verify exact activation routing.
import ../../scripts/native/calendar/[gtk_client,window_route,activation,ui_contract,extension_preferences,presentation,identity]
for action in CalendarAction:
  let routed=route(action)
  doAssert not routed.manager
doAssert parseLaunch(["--calendar","event-manage"]).scope==eventsView
doAssert parseLaunch(["--calendar","tasks-pending"]).scope==pendingTasksView
doAssert parseLaunch(["--calendar","task-details"]).readOnly
doAssert parseLaunch(["--manager","--pause-phone"]).scope==linkedRemindersView
doAssert parseLaunch(["--new"]).manager and parseLaunch(["--new"]).createLocal
doAssert parseLaunch(["--calendar","task-delete"]).notice.len>0
var refused=false
try:discard parseLaunch(["--calendar","arbitrary-action"])
except ValueError:refused=true
doAssert refused

let preferences=decodeExtensionPreferences("appearance-extension-v1\nSORT\ttitle\n")
let rows = @[ViewRow(title:"Zulu",state:currentRow),ViewRow(title:"Alpha",state:pausedRow)]
doAssert orderedRows(rows,preferences)[0].title=="Alpha"
doAssert rows[0].title=="Zulu"
doAssert orderedRows(rows,ExtensionPreferences())[0].title=="Zulu"
let mixed = @[ViewRow(title:"Zulu",state:pausedRow),
              ViewRow(title:"alpha",state:currentRow),
              ViewRow(title:"ALPHA",state:pausedRow),
              ViewRow(title:"Beta",state:currentRow)]
let titles = orderedRows(mixed,preferences)
doAssert titles[0].title=="alpha" and titles[1].title=="ALPHA"
let lifecycle = orderedRows(mixed,ExtensionPreferences(order:lifecycleOrder))
doAssert lifecycle[0].title=="alpha" and lifecycle[1].title=="Beta"
doAssert lifecycle[2].title=="Zulu" and lifecycle[3].title=="ALPHA"
doAssert mixed[0].title=="Zulu" and mixed[1].title=="alpha"
doAssert orderedRows(newSeq[ViewRow](),ExtensionPreferences(order:lifecycleOrder)).len==0
for invalid in ["appearance-extension-v1\nSORT\ttitle\nSORT\tdefault\n",
                "appearance-extension-v1\nCOMMAND\tdelete\n",
                "appearance-extension-v1\nSORT\tarbitrary\n"]:
  var rejected=false
  try:discard decodeExtensionPreferences(invalid)
  except ValueError:rejected=true
  doAssert rejected

# Closing cancels unsubmitted calendar forms, not admitted mutations.
doAssert windowCloseAllowed(false,false,false,true,true)
doAssert not windowCloseAllowed(false,true,false,false,false)
doAssert not windowCloseAllowed(false,false,true,true,false)
doAssert not windowCloseAllowed(true,false,false,true,false)
doAssert sourceSwitchAllowed(false,false,false,false,true,true,false)
doAssert sourceSwitchAllowed(false,false,false,false,true,true,true)
doAssert not sourceSwitchAllowed(false,false,true,false,true,true,false)
doAssert not sourceSwitchAllowed(false,false,false,false,true,false,false)
doAssert not sourceSwitchAllowed(true,false,false,false,false,false,false)

doAssert parseLaunch(["--calendar","event-create"]).createRemote
doAssert parseLaunch(["--calendar","task-create"]).createRemote
doAssert route(eventManage).startupMessage()=="Loading events…"
doAssert route(tasksPending).startupMessage()=="Loading pending tasks…"
doAssert route(eventCreate).startupMessage()=="Loading calendars for a new event…"
doAssert route(taskCreate).startupMessage()=="Loading calendars for a new task…"
doAssert route(managerDefault).startupMessage()=="Loading local reminders…"
doAssert route(pausePhone).startupMessage()=="Loading calendar-linked reminders…"
doAssert not parseLaunch(["--calendar","task-edit"]).createRemote
doAssert parseRemoteDateInput("2026-12-06")=="20261206"
doAssert parseRemoteDateInput("2026-12-06T09:30:00Z")=="20261206T093000Z"
for minutes in [5,10,15,25,30,60,MaxTaskDurationMinutes]:
  let due=taskDueFromDuration("20261231T235900Z",minutes)
  doAssert taskDurationMinutes("20261231T235900Z",due)==minutes
doAssert taskDueFromDuration("20280229T235500Z",10)=="20280301T000500Z"
doAssert taskDueFromDuration("20261231T235900Z",5)=="20270101T000400Z"
doAssert taskDurationMinutes("20261206","20261207")==0
doAssert taskDurationMinutes("20261206T093000Z","20261206T093001Z")==0
doAssert taskDurationMinutes("","")==0
for minutes in [0,-1,MaxTaskDurationMinutes+1]:
  var rejected=false
  try:discard taskDueFromDuration("20261206T093000Z",minutes)
  except ValueError:rejected=true
  doAssert rejected
var dateOnlyRejected=false
try:discard taskDueFromDuration("20261206",5)
except ValueError:dateOnlyRejected=true
doAssert dateOnlyRejected
for invalid in ["2026-02-29","2026-12-06T09:30:00","2026/12/06","2026-12-06T25:00:00Z"]:
  var rejected=false
  try:discard parseRemoteDateInput(invalid)
  except ValueError:rejected=true
  doAssert rejected

# Timezone-aware wall-clock scheduling converts strictly to UTC and fails closed on DST gaps/folds.
doAssert parseScheduleInput("2026-01-15 10:30","Europe/Stockholm")=="20260115T093000Z"
doAssert parseScheduleInput("2026-07-15 10:30","Europe/Stockholm")=="20260715T083000Z"
doAssert parseScheduleInput("2026-01-15 10:30","America/New_York")=="20260115T153000Z"
doAssert parseScheduleInput("2026-12-06","Europe/Stockholm")=="20261206"
doAssert parseScheduleInput("2026-12-06T09:30:00Z","Europe/Stockholm")=="20261206T093000Z"
for bad in [("2026-03-29 02:30","Europe/Stockholm"),("2026-10-25 02:30","Europe/Stockholm"),
            ("2026-01-15 10:30","Not/AZone")]:
  var rejected=false
  try:discard parseScheduleInput(bad[0],bad[1])
  except ValueError:rejected=true
  doAssert rejected

# Public launcher names select the exact native surface, not a second binary.
doAssert parseLaunch(publicLaunchArgs("labwc-calendar-actions",@["task-create"])).createRemote
doAssert parseLaunch(publicLaunchArgs("labwc-new-local-reminder",@[])).createLocal
doAssert parseLaunch(publicLaunchArgs("labwc-reminder-manager",@["--upcoming"])).filter==upcomingLocal
for name in ["labwc-calendar","labwc-agenda"]:
  var rejected=false
  try:discard publicLaunchArgs(name,@[])
  except ValueError:rejected=true
  doAssert rejected
for name in ["labwc-new-local-reminder","unknown"]:
  var rejected=false
  try:discard publicLaunchArgs(name,@["--unexpected"])
  except ValueError:rejected=true
  doAssert rejected
