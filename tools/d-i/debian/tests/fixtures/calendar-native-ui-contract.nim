## Pure UI protocol fixtures, no display, socket, journal or provider.
import std/[options,strutils]
import ../../scripts/native/calendar/[identity,activation,presentation,ui_contract]

let id = operationId(repeat("a",32))
let token = rowToken(repeat("b",32))
let request = ViewRequest(id:id,scope:pendingTasksView,verb:editMetadataView,
  editToken:token,editRevision:revision(3),title:"Edited",description:"Line 1\nLine 2")
let restored = decodeRequest(encodeRequest(request))
doAssert restored.verb==editMetadataView and restored.description==request.description
doAssert string(restored.editToken)==string(token)
let row = ViewRow(token:token,kind:taskRow,revision:revision(3),title:"Task",
  subtitle:"Tomorrow",state:currentRow,editable:true)
let listing = ListReply(requestId:id,status:success,rows: @[row])
doAssert decodeListReply(encodeList(listing)).rows[0].title=="Task"
let detail = DetailReply(id:id,status:success,detail:some(DetailProjection(row:row,
  description:"Original\nDetails")))
doAssert decodeDetail(encodeDetail(detail)).detail.get().description=="Original\nDetails"
doAssert belongs(row,pendingTasksView) and not belongs(row,eventsView)
let recovery = MutationReply(requestId:id,status:recoveryRequired,effect:unknownEffect)
doAssert decodeMutationReply(encodeMutation(recovery)).effect==unknownEffect

template refused(code:untyped) =
  block:
    var matched = false
    try:code
    except CatchableError:matched = true
    doAssert matched
refused:
  discard decodeRequest(encodeRequest(request).replace("\"verb\":\"edit-metadata\"",
    "\"verb\":\"edit-metadata\",\"password\":\"fixture\""))
refused:
  discard decodeRequest(encodeRequest(request).replace("\"revision\":3","\"revision\":0"))
refused:
  discard encodeList(ListReply(requestId:id,status:success,rows: @[row,row]))
refused:
  discard encodeDetail(DetailReply(id:id,status:unavailable,detail:detail.detail))
refused:
  discard decodeDetail("{\"schema_version\":1,\"request_id\":\"" & string(id) &
    "\",\"status\":\"success\",\"detail\":null}")


# Pure creation vocabulary, no timezone lookup from the GTK/client codec.
let createForm=LocalForm(title:"Fixture",body:"Two\nlines",civil:"2026-10-25T02:30:07",
  timezone:"Europe/Stockholm",offset:parseOffset("+01:00"),recurrence:weeklyLocal,
  leadMinutes:15,urgency:"normal",sound:true,paused:true)
let createRequest=ViewRequest(id:operationId(repeat("c",32)),scope:localRemindersView,
  verb:localCreateView,form:createForm)
let restoredCreate=decodeRequest(encodeRequest(createRequest))
doAssert restoredCreate.form.offset.get()==3600
doAssert restoredCreate.form.civil=="2026-10-25T02:30:07"
doAssert restoredCreate.form.paused and restoredCreate.form.recurrence==weeklyLocal
doAssert parseOffset("").isNone
doAssert parseOffset("-03:30").get() == -12600
refused:
  discard parseOffset("+02:99")
refused:
  var invalidForm=createForm
  invalidForm.timezone="../UTC"
  discard formJson(invalidForm)
refused:
  var invalidForm=createForm
  invalidForm.leadMinutes=17
  discard formJson(invalidForm)


let originalForm=createForm
var policyForm=originalForm
policyForm.title="Edited"
policyForm.sound=false
policyForm.allowDnd=true
doAssert sameFormSchedule(policyForm,originalForm)
policyForm.civil="2026-10-26T02:30:07"
doAssert not sameFormSchedule(policyForm,originalForm)
doAssert formatOffset(3600)=="+01:00"
doAssert parseOffset(formatOffset(-12605)).get() == -12605
let formEdit=ViewRequest(id:operationId(repeat("d",32)),scope:localRemindersView,
  verb:localEditFormView,form:policyForm,formToken:rowToken(repeat("e",32)),
  formRevision:revision(12),reschedule:true)
let restoredEdit=decodeRequest(encodeRequest(formEdit))
doAssert restoredEdit.reschedule and int64(restoredEdit.formRevision)==12
doAssert string(restoredEdit.formToken)==repeat("e",32)
doAssert restoredEdit.form.civil==policyForm.civil

let filteredList=ViewRequest(id:operationId("abababababababababababababababab"),
  scope:localRemindersView,verb:listView,listFilter:upcomingLocal)
doAssert decodeRequest(encodeRequest(filteredList)).listFilter==upcomingLocal
refused:
  discard encodeRequest(ViewRequest(id:filteredList.id,scope:eventsView,
    verb:listView,listFilter:overdueLocal))

let deletion=ViewRequest(id:id,scope:eventsView,verb:remoteChangeView,
  changeToken:token,changeRevision:revision(3),change:cancelItem)
doAssert decodeRequest(encodeRequest(deletion)).verb==remoteChangeView
doAssert decodeRequest(encodeRequest(deletion)).change==cancelItem
refused:
  discard decodeRequest(encodeRequest(deletion).replace("\"delete\"","\"cancel\""))
refused:
  discard encodeRequest(ViewRequest(id:id,scope:eventsView,verb:remoteChangeView,
    changeToken:token,changeRevision:revision(3),change:completeItem))
refused:
  discard encodeRequest(ViewRequest(id:id,scope:localRemindersView,verb:remoteChangeView,
    changeToken:token,changeRevision:revision(3),change:cancelItem))

let collectionChoice=CollectionChoice(token:token,name:"Work")
let creation=ViewRequest(id:id,scope:eventsView,verb:remoteCreateView,
  collectionToken:token,remoteForm:RemoteForm(summary:"New",start:"20261206",finish:"20261207"))
doAssert decodeRequest(encodeRequest(creation)).remoteForm.finish=="20261207"
doAssert decodeListReply(encodeList(ListReply(requestId:id,status:success,
  collections: @[collectionChoice]))).collections[0].name=="Work"
refused:
  discard encodeList(ListReply(requestId:id,status:success,collections: @[collectionChoice,collectionChoice]))
refused:
  discard encodeRequest(ViewRequest(id:id,scope:eventsView,verb:remoteCreateView,
    collectionToken:token,remoteForm:RemoteForm(summary:"Invalid",start:"20261207",finish:"20261206")))

let schedule = RemoteForm(summary:"Edited",description:"Line 1\nLine 2",
  start:"20261210",due:"20261211",recurrence:remoteWeekly)
var scheduleEdit = ViewRequest(id:id,scope:pendingTasksView,verb:editMetadataView,
  editToken:token,editRevision:revision(3),title:schedule.summary,
  description:schedule.description,scheduleForm:some(schedule),confirmSchedule:true)
let decodedSchedule = decodeRequest(encodeRequest(scheduleEdit))
doAssert decodedSchedule.confirmSchedule and decodedSchedule.scheduleForm.get() == schedule
refused:
  scheduleEdit.confirmSchedule=false
  discard encodeRequest(scheduleEdit)
refused:
  discard decodeRequest(encodeRequest(decodedSchedule).replace(",\"confirm_schedule\":true",""))
let scheduledDetail = DetailReply(id:id,status:success,detail:some(DetailProjection(
  row:ViewRow(token:token,kind:taskRow,revision:revision(3),title:schedule.summary,
    subtitle:"Repeating",state:currentRow,editable:true),
  description:schedule.description,scheduleForm:some(schedule))))
doAssert decodeDetail(encodeDetail(scheduledDetail)).detail.get().scheduleForm.get() == schedule

# Source is explicit and bounded; no local request can fall through to a
# linked reminder or arbitrary provider command.
var localCreation=creation
localCreation.source=localCalendar
doAssert decodeRequest(encodeRequest(localCreation)).source==localCalendar
doAssert decodeRequest(encodeRequest(creation)).source==fruuxCalendar
refused:
  discard decodeRequest(encodeRequest(localCreation).replace("\"source\":\"local\"","\"source\":\"other\""))
refused:
  discard encodeRequest(ViewRequest(id:id,scope:localRemindersView,source:localCalendar,verb:listView))
refused:
  discard encodeRequest(ViewRequest(id:id,scope:pendingTasksView,source:localCalendar,verb:editMetadataView,
    editToken:token,editRevision:revision(3),title:"Missing typed schedule"))
