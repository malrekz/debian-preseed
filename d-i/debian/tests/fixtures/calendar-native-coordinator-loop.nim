## Compile the actual coordinator/notification entrypoint closure without
## accessing a real desktop, journal, bus or service.
import std/[options,strutils]
import ../../scripts/native/calendar/[coordinator_loop,notification_main,desktop_notify,readiness_owner,
  remote_ui,network_wire,identity,activation,presentation,ui_contract,dav_protocol,mutation_contract,
  linked_schedule,linked_delivery,linked_runtime,journal,service_gate,coordinator_main,provision_main,
  local_link_schedule,local_time,remote_form]
import "../../scripts/native/labwc-appearance/sha256_identity"

let clock=ClockSample(wall:1000,mono:100000)
doAssert plannedWake(none(int64),none(int64),clock).isNone
doAssert plannedWake(some(1010'i64),none(int64),clock).get()==1010
doAssert plannedWake(some(1040'i64),some(130000'i64),clock).get()==1030
doAssert plannedWake(some(1010'i64),some(130000'i64),clock).get()==1010
doAssert plannedWake(none(int64),some(100001'i64),clock).get()==1001
doAssert plannedWake(none(int64),some(99999'i64),clock).get()==1000
doAssert not discontinuity(clock,ClockSample(wall:1001,mono:101100))
doAssert discontinuity(clock,ClockSample(wall:2000,mono:101000))
doAssert discontinuity(clock,ClockSample(wall:900,mono:101000))
doAssert discontinuity(clock,ClockSample(wall:1000,mono:99000))
doAssert notificationMain(@["--wrong-role"])==64
doAssert notificationMain(@["--private-worker","network"])==64

doAssert readinessWatchSelfTest()
var watcher:ReadinessOwner
doAssert watcher.descriptor()<0
doAssert watcher.deadline(false,1000).isNone
doAssert watcher.retire(false,1000)==readinessIdle

# No provider, wallet, display or filesystem: projection and fresh-read
# correlation are exercised independently of the actual worker.
let request=ViewRequest(id:operationId(repeat('a',32)),scope:pendingTasksView,verb:listView)
let account=repeat('b',32)
let collection="https://fixture.invalid/cal/"
let target=RemoteIdentity(account:accountId(account),collection:collectionId(collection),
  resource:resourceId(collection & "task.ics"),uid:calendarUid("task"),kind:taskKind)
let item=ItemProjection(identity:target,etag:"\"v1\"",title:"Task",description:"Body",due:"20261206")
var completedItem=item
completedItem.identity.resource=resourceId(collection & "done.ics")
completedItem.identity.uid=calendarUid("done")
completedItem.status="COMPLETED"
var catalogue:RemoteCatalog
let listing=NetworkReply(id:request.id,action:catalogQuery,account:account,outcome:davSuccess,
  collections: @[CollectionProjection(url:collection,name:"Work",readable:true,creatable:true)],
  items: @[item,completedItem],omitted:1)
let rows=decodeListReply(catalogue.projectCatalog(request,listing))
doAssert rows.rows.len==1 and rows.omitted==1 and rows.rows[0].editable
doAssert rows.collections.len==1 and rows.collections[0].name=="Work"
let creation=ViewRequest(id:operationId(repeat('f',32)),scope:pendingTasksView,verb:remoteCreateView,
  collectionToken:rows.collections[0].token,remoteForm:RemoteForm(summary:"New task"))
let createCommand=catalogue.creationCommand(creation).get()
doAssert createCommand.mutation==createCalendarItem and createCommand.etag=="*"
doAssert createCommand.resource==collection & "labwc-" & string(creation.id) & ".ics"
doAssert createCommand.form.get().summary=="New task"
doAssert collection notin catalogue.projectCatalog(request,listing)
let row=rows.rows[0]
let detail=ViewRequest(id:operationId(repeat('c',32)),scope:pendingTasksView,verb:detailView,
  detailToken:row.token,detailRevision:row.revision)
let command=catalogue.detailRequest(detail).get()
doAssert command.action==itemQuery and command.account==account and command.resource==string(target.resource)
let edit=ViewRequest(id:operationId(repeat('d',32)),scope:pendingTasksView,verb:editMetadataView,
  editToken:row.token,editRevision:row.revision,title:"Changed",description:"Body")
doAssert catalogue.metadataCommand(edit,generation(1)).isNone
let response=NetworkReply(id:detail.id,action:itemQuery,account:account,outcome:davSuccess,items: @[item])
doAssert decodeDetail(catalogue.projectDetail(detail,response)).detail.get().description=="Body"
let patch=catalogue.metadataCommand(edit,generation(3)).get()
doAssert patch.action==mutationQuery and patch.mutation==editCalendarMetadata
doAssert patch.summary.get()=="Changed" and patch.description.isNone and patch.location.isNone
doAssert patch.etag==item.etag and int64(patch.accountGeneration)==3
let completion=ViewRequest(id:operationId(repeat('e',32)),scope:pendingTasksView,verb:remoteChangeView,
  changeToken:row.token,changeRevision:row.revision,change:completeItem)
doAssert catalogue.lifecycleCommand(completion,generation(3)).get().mutation==completeCalendarTask
var deletion=completion
deletion.change=cancelItem
doAssert catalogue.lifecycleCommand(deletion,generation(3)).get().mutation==deleteCalendarItem
var changed=response
changed.items[0].etag="\"v2\""
doAssert decodeDetail(catalogue.projectDetail(detail,changed)).status==conflict
doAssert catalogue.detailRequest(detail).isNone
doAssert catalogue.metadataCommand(edit,generation(1)).isNone
doAssert catalogue.lifecycleCommand(completion,generation(1)).isNone
discard catalogue.projectCatalog(request,listing)
doAssert catalogue.metadataCommand(edit,generation(1)).isNone
var failed=listing
failed.outcome=davUnavailable
failed.items.setLen(0)
failed.collections.setLen(0)
failed.omitted=0
doAssert decodeListReply(catalogue.projectCatalog(request,failed)).status==unavailable
doAssert catalogue.detailRequest(detail).isNone
doAssert catalogue.creationCommand(creation).isNone

# Linked observation identity and metadata independence; no network access.
let observed=observeSchedule(item,"UTC")
var renamed=item
renamed.title="New title"
renamed.etag="\"new\""
doAssert observeSchedule(renamed,"UTC").digest==observed.digest
var moved=item
moved.due="20261207"
doAssert observeSchedule(moved,"UTC").digest!=observed.digest
let consent=consentPlan(observed,"UTC",none(LinkRecord),
  LinkChannel(enabled:true,leadMinutes:5),LinkChannel(enabled:true,leadMinutes:15),
  true,false,"normal",observed.epoch-3600)
let linked=projectLink(none(LinkRecord),target,generation(1),consent,revision(0),revision(1)).get()
let linkedRequest=linkedReadRequest(linked,detail.id)
let verified=verifiedSchedule(linked,linkedRequest,response,1000,100000,1001,101000).get()
doAssert verified.current(1002,102000)
doAssert not verified.current(1061,161000)
doAssert not verified.current(2000,102000)
var other=response
other.items[0]=moved
doAssert verifiedSchedule(linked,linkedRequest,other,1000,100000,1001,101000).isNone
var recurring=item
recurring.recurring=true
var refused=false
try:discard observeSchedule(recurring,"UTC")
except ValueError:refused=true
doAssert refused
var delivery:LinkedDeliveryOwner
doAssert not delivery.active() and delivery.responseDescriptor()<0 and delivery.deadline().isNone

var linkedRuntime:LinkedRuntime
doAssert not linkedRuntime.active() and linkedRuntime.deadline().isNone

# UI preference input has no raw identity, schedule digest or consent cutoff.
let prefs=preferences(some(linked))
let settingsRequest=ViewRequest(id:operationId(repeat('1',32)),scope:pendingTasksView,
  verb:linkEditView,linkToken:row.token,linkRowRevision:row.revision,linkPreferences:prefs)
let decoded=decodeRequest(encodeRequest(settingsRequest))
doAssert decoded.verb==linkEditView and decoded.linkPreferences.phoneLead==15
doAssert "schedule_digest" notin encodeRequest(settingsRequest)
doAssert "consent_after" notin encodeRequest(settingsRequest)
doAssert collection notin encodeRequest(settingsRequest)
let phonePauseRequest=ViewRequest(id:operationId(repeat('2',32)),scope:linkedRemindersView,
  verb:localPauseView,pauseValue:true,controlRevision:revision(0))
doAssert decodeRequest(encodeRequest(phonePauseRequest)).scope==linkedRemindersView

# Pure installation identity admission; no installed state or session access.
doAssert coordinatorMain(@["--wrong-role"])==64
doAssert provisionMain(@["--wrong-role"])==64
let record="{\"version\":1,\"uid\":1000,\"journal_schema\":" & $JournalSchema &
  ",\"store_id\":\"" & repeat('a',32) & "\",\"installation_binding\":\"" &
  repeat('b',64) & "\"}"
let provisioned=decodeProvisioning(record,1000)
doAssert string(provisioned.store)==repeat('a',32)
doAssert provisioned.binding==repeat('b',64)
for bad in [record.replace("\"uid\":1000","\"uid\":0"),
            record.replace("\"uid\":1000","\"uid\":1001"),
            record.replace("\"version\":1","\"version\":2"),
            record.replace(repeat('b',64),repeat('z',64)),
            record[0..^2] & ",\"unexpected\":0}"]:
  var rejected=false
  try:discard decodeProvisioning(bad,1000)
  except CatchableError:rejected=true
  doAssert rejected

# Device-local schedules jump to the requested horizon, select DTSTART
# before DUE for dated tasks, and distinguish overlapping occurrence slots.
block:
  let identity=localCalendarIdentity(operationId(repeat('1',32)),repeat('2',32),taskKind)
  var utc=openZone("UTC")
  let march=resolve(utc,parseCivil("2026-03-01T00:00:00")).epoch
  let event=RemoteForm(summary:"Event",start:"20260301T010000Z",finish:"20260301T020000Z")
  doAssert localLinkEpochs(event,eventKind,"UTC",march) == @[march+3600]
  doAssert localLinkEpochs(RemoteForm(summary:"Undated"),taskKind,"UTC",march).len==0
  let monthly=RemoteForm(summary:"Monthly",start:"20260131",due:"20260201",recurrence:remoteMonthly)
  let marchEnd=resolve(utc,parseCivil("2026-03-31T00:00:00")).epoch
  doAssert localLinkEpochs(monthly,taskKind,"UTC",march) == @[marchEnd]
  # Construct the retired due-based digest as inert test data only.
  var oldMaterial="calendar-device-local-schedule:1:"
  for value in [string(nonRecurringOccurrence(identity)),"UTC",monthly.start,
                monthly.finish,monthly.due,remoteRecurrenceText(monthly.recurrence)]:
    oldMaterial.add($value.len & ":" & value)
  let retiredDigest=sha256Hex(oldMaterial)
  let current=localLinkDigest(identity,monthly,"UTC")
  doAssert retiredDigest!=current
  doAssert not localLinkDigestMatches(identity,monthly,"UTC",retiredDigest)
  doAssert localLinkDigestMatches(identity,monthly,"UTC",current)
  let dueOnly=RemoteForm(summary:"Due only",due:"20260301")
  doAssert localLinkEpochs(dueOnly,taskKind,"UTC",march) == @[march]
  var changedTitle=monthly
  changedTitle.summary="Renamed"
  doAssert localLinkDigest(identity,monthly,"UTC")==localLinkDigest(identity,changedTitle,"UTC")
  changedTitle.due="20260202"
  doAssert localLinkDigest(identity,monthly,"UTC")!=localLinkDigest(identity,changedTitle,"UTC")
  var stockholm=openZone("Europe/Stockholm")
  let first=resolve(stockholm,parseCivil("2026-03-29T00:00:00")).epoch
  let second=resolve(stockholm,parseCivil("2026-03-30T00:00:00")).epoch
  let daily=RemoteForm(summary:"Daily",start:"20260329",recurrence:remoteDaily)
  doAssert second-first==23*3600
  let epochs=localLinkEpochs(daily,taskKind,"Europe/Stockholm",first)
  doAssert epochs.len==3 and epochs[0]==first and epochs[1]==second
  let observation=observeLocalSchedule(identity,daily,"Europe/Stockholm",first)
  let plan=consentPlan(observation,"Europe/Stockholm",none(LinkRecord),
    LinkChannel(enabled:true,leadMinutes:0),LinkChannel(enabled:true,leadMinutes:1440,repeatMinutes:60),
    false,false,"normal",first-2*86400)
  let record=projectLink(none(LinkRecord),identity,generation(1),plan,revision(0),revision(1)).get()
  let a=record.slotAt(first,first,phoneChannel,0).get()
  let b=record.slotAt(second,first,phoneChannel,0).get()
  let c=record.slotAt(second,first,phoneChannel,1).get()
  doAssert a.slot==b.slot and string(a.key)!=string(b.key)
  doAssert string(b.key)!=string(c.key)
  var rejected=false
  try:discard linkedReadRequest(record,operationId(repeat('3',32)))
  except ValueError:rejected=true
  doAssert rejected
