## Fixed UI/coordinator vocabulary. GUI clients receive opaque tokens and
## redacted display data only; no URLs, credentials, raw ICS or filesystem
## capability. A request never constitutes authorization to mutate.
import std/[json, options, unicode]
import "../labwc-appearance/bounded_json" as bounded
import ./[identity,activation,presentation,local_form,remote_form,linked_state]
export local_form,remote_form,linked_state

type
  CalendarSource* = enum fruuxCalendar, localCalendar, calixCalendar
  ViewScope* = enum eventsView,pendingTasksView,allTasksView,localRemindersView,
    linkedRemindersView
  LocalFilter* = enum allLocal,upcomingLocal,overdueLocal,pausedLocal,finishedLocal,reviewLocal,archiveExpiredLocal,archivePausedLocal,archivedLocal
  ViewVerb* = enum listView,detailView,editMetadataView,recoverView,localChangeView,localPauseView,localCreateView,localEditFormView,localBulkView,remoteChangeView,remoteCreateView,linkEditView
  LocalViewAction* = enum pauseItem,resumeItem,completeItem,cancelItem
  ViewRequest* = object
    id*:OperationId
    scope*:ViewScope
    source*:CalendarSource
    creationPreferences*:Option[LinkPreferences]
    case verb*:ViewVerb
    of detailView:
      detailToken*:RowToken
      detailRevision*:Revision
    of editMetadataView:
      editToken*:RowToken
      editRevision*:Revision
      title*,description*:string
      scheduleForm*:Option[RemoteForm]
      confirmSchedule*:bool
    of localChangeView,remoteChangeView:
      changeToken*:RowToken
      changeRevision*:Revision
      change*:LocalViewAction
    of localPauseView:
      pauseValue*:bool
      controlRevision*:Revision
    of localCreateView,localEditFormView:
      form*:LocalForm
      formToken*:RowToken # Empty only for creation.
      formRevision*:Revision
      reschedule*:bool
    of localBulkView:
      bulk*:LocalBulkReview
    of remoteCreateView:
      collectionToken*:RowToken
      remoteForm*:RemoteForm
    of linkEditView:
      linkToken*:RowToken
      linkRowRevision*:Revision
      linkPreferences*:LinkPreferences
    of recoverView:
      operation*:OperationId
    of listView:listFilter*:LocalFilter
  DetailProjection* = object
    row*:ViewRow
    description*:string
    localForm*:Option[LocalForm]
    linkedForm*:Option[LinkPreferences]
    scheduleForm*:Option[RemoteForm]
  DetailReply* = object
    id*:OperationId
    status*:ReplyStatus
    detail*:Option[DetailProjection]

const
  UiRequestLimit* = 64*1024
  UiResponseLimit* = MaxProjectionBytes
  RequestLimits = bounded.JsonLimits(bytes:UiRequestLimit,depth:5,nodes:96,
    members:16,stringBytes:16384)
  ResponseLimits = bounded.JsonLimits(bytes:UiResponseLimit,depth:8,nodes:20000,
    members:MaxProjectionRows,stringBytes:16384)

proc invalid() {.noreturn.} =
  raise newException(ValueError,"invalid calendar UI contract")

proc scopeText(scope:ViewScope):string =
  case scope
  of eventsView:"events"
  of pendingTasksView:"pending-tasks"
  of allTasksView:"all-tasks"
  of localRemindersView:"local-reminders"
  of linkedRemindersView:"linked-reminders"

proc parseScope(value:string):ViewScope =
  for scope in ViewScope:
    if scopeText(scope)==value:return scope
  invalid()

const LocalFilterLabels*:array[LocalFilter,string]=["All reminders","Upcoming","Overdue","Individually paused","Finished","Recovery required","Review expired","Review paused","Archived history"]

proc filterText(filter:LocalFilter):string =
  case filter
  of allLocal:"all"
  of upcomingLocal:"upcoming"
  of overdueLocal:"overdue"
  of pausedLocal:"paused"
  of finishedLocal:"finished"
  of reviewLocal:"review"
  of archiveExpiredLocal:"archive-expired"
  of archivePausedLocal:"archive-paused"
  of archivedLocal:"archived"

proc bulkAction*(filter:LocalFilter):Option[LocalBulkAction] =
  case filter
  of archiveExpiredLocal:some(clearExpiredItems)
  of archivePausedLocal:some(clearPausedItems)
  else:none(LocalBulkAction)

proc parseFilter(value:string):LocalFilter =
  for filter in LocalFilter:
    if filterText(filter)==value:return filter
  invalid()

proc verbText(verb:ViewVerb):string =
  case verb
  of listView:"list"
  of detailView:"detail"
  of editMetadataView:"edit-metadata"
  of recoverView:"recover"
  of localChangeView:"local-change"
  of localPauseView:"local-pause"
  of localCreateView:"local-create"
  of localEditFormView:"local-edit-form"
  of localBulkView:"local-bulk"
  of remoteChangeView:"remote-change"
  of remoteCreateView:"remote-create"
  of linkEditView:"link-edit"

proc changeText(action:LocalViewAction):string =
  case action
  of pauseItem:"pause"
  of resumeItem:"resume"
  of completeItem:"complete"
  of cancelItem:"cancel"

proc parseChange(value:string):LocalViewAction =
  for action in LocalViewAction:
    if changeText(action)==value:return action
  invalid()

proc statusText*(status:ReplyStatus):string =
  case status
  of success:"success"
  of cancelledReply:"cancelled"
  of unavailable:"unavailable"
  of busy:"busy"
  of deadline:"deadline"
  of conflict:"conflict"
  of readOnly:"read_only"
  of activation.invalid:"invalid"
  of protocolError:"protocol_error"
  of recoveryRequired:"recovery_required"
  of unknownReply:"unknown"

proc rowKindText(kind:RowKind):string =
  case kind
  of eventRow:"event"
  of taskRow:"task"
  of reminderRow:"reminder"

proc rowStateText(state:RowState):string =
  case state
  of currentRow:"current"
  of completedRow:"completed"
  of pausedRow:"paused"
  of deliveredRow:"delivered"
  of expiredRow:"expired"
  of cancelledRow:"cancelled"
  of recoveryRow:"recovery"
  of archivedRow:"archived"

proc belongs*(row:ViewRow; scope:ViewScope):bool =
  case scope
  of eventsView:row.kind==eventRow
  of pendingTasksView:row.kind==taskRow and row.state==currentRow
  of allTasksView:row.kind==taskRow
  of localRemindersView,linkedRemindersView:row.kind==reminderRow

proc textValue(value:string; minimum,maximum:int; multiline=false) =
  if value.len<minimum or value.len>maximum or validateUtf8(value) != -1:invalid()
  for ch in value:
    if (ord(ch)<32 or ord(ch)==127) and not (multiline and ch in {'\n','\t'}):
      invalid()

proc integer(node:JsonNode):Revision =
  if node==nil or node.kind!=JInt or node.getBiggestInt()<=0:invalid()
  revision(int64(node.getBiggestInt()))

proc validate*(request:ViewRequest) =
  discard operationId(string(request.id))
  if request.creationPreferences.isSome:
    if request.verb!=remoteCreateView or int64(request.creationPreferences.get().expected)!=0:invalid()
    request.creationPreferences.get().validate()
  if request.source==calixCalendar:
    if request.scope!=eventsView or request.verb notin {listView,detailView,remoteCreateView,editMetadataView,remoteChangeView,linkEditView,recoverView}:invalid()
    if request.verb==editMetadataView and request.scheduleForm.isNone:invalid()
  if request.source==localCalendar:
    if request.scope notin {eventsView,pendingTasksView,allTasksView} or
        request.verb notin {listView,detailView,editMetadataView,remoteChangeView,remoteCreateView,linkEditView,recoverView}:invalid()
    if request.verb==editMetadataView and request.scheduleForm.isNone:invalid()
  case request.verb
  of listView:
    if request.scope!=localRemindersView and request.listFilter!=allLocal:invalid()
  of detailView:
    discard rowToken(string(request.detailToken))
    if int64(request.detailRevision)<=0:invalid()
  of editMetadataView:
    discard rowToken(string(request.editToken))
    if int64(request.editRevision)<=0:invalid()
    textValue(request.title,1,1024)
    textValue(request.description,0,16384,true)
    if request.scheduleForm.isSome:
      if not request.confirmSchedule or request.scope notin {eventsView,pendingTasksView,allTasksView}:invalid()
      let form=request.scheduleForm.get()
      if form.summary!=request.title or form.description!=request.description:invalid()
      form.validate(if request.scope==eventsView:eventKind else:taskKind)
    elif request.confirmSchedule:invalid()
  of localChangeView:
    if request.scope!=localRemindersView or int64(request.changeRevision)<=0:invalid()
    discard rowToken(string(request.changeToken))
  of remoteChangeView:
    if request.scope notin {eventsView,pendingTasksView,allTasksView} or
        request.change notin {completeItem,cancelItem} or
        (request.change==completeItem and request.scope==eventsView) or
        int64(request.changeRevision)<=0:invalid()
    discard rowToken(string(request.changeToken))
  of localPauseView:
    if request.scope notin {localRemindersView,linkedRemindersView} or int64(request.controlRevision)<0:invalid()
  of localCreateView,localEditFormView:
    if request.scope!=localRemindersView:invalid()
    validateForm(request.form)
    if request.verb==localCreateView:
      if string(request.formToken)!="" or int64(request.formRevision)!=0 or request.reschedule:invalid()
    else:
      discard rowToken(string(request.formToken))
      if int64(request.formRevision)<=0:invalid()
  of remoteCreateView:
    if request.scope notin {eventsView,pendingTasksView,allTasksView}:invalid()
    discard rowToken(string(request.collectionToken))
    request.remoteForm.validate(if request.scope==eventsView:eventKind else:taskKind)
  of localBulkView:
    if request.scope!=localRemindersView or request.bulk.count==0:invalid()
    validateBulkReview(request.bulk)
  of linkEditView:
    if request.scope notin {linkedRemindersView,eventsView,pendingTasksView,allTasksView} or
        int64(request.linkRowRevision)<=0:invalid()
    discard rowToken(string(request.linkToken))
    request.linkPreferences.validate()
  of recoverView:
    discard operationId(string(request.operation))
    if string(request.operation)==string(request.id):invalid()

proc encodeRequest*(request:ViewRequest):string =
  validate(request)
  var node = %*{"schema_version":1,"request_id":string(request.id),
    "scope":scopeText(request.scope),"verb":verbText(request.verb)}
  if request.source==localCalendar:node["source"]= %"local"
  elif request.source==calixCalendar:node["source"]= %"calix"
  if request.creationPreferences.isSome:node["creation_reminders"]=preferencesJson(request.creationPreferences.get())
  case request.verb
  of listView:
    if request.listFilter!=allLocal:node["filter"]= %filterText(request.listFilter)
  of detailView:
    node["token"] = %string(request.detailToken)
    node["revision"] = %int64(request.detailRevision)
  of editMetadataView:
    node["token"] = %string(request.editToken)
    node["revision"] = %int64(request.editRevision)
    node["title"] = %request.title
    node["description"] = %request.description
    if request.scheduleForm.isSome:
      node["schedule_form"]=remoteFormJson(request.scheduleForm.get())
      node["confirm_schedule"]= %request.confirmSchedule
  of localChangeView,remoteChangeView:
    node["token"] = %string(request.changeToken)
    node["revision"] = %int64(request.changeRevision)
    node["change"] = %(if request.verb==remoteChangeView and request.change==cancelItem:"delete" else:changeText(request.change))
  of localPauseView:
    node["paused"]= %request.pauseValue
    node["revision"]= %int64(request.controlRevision)
  of localCreateView,localEditFormView:
    node["form"]=formJson(request.form)
    if request.verb==localEditFormView:
      node["token"]= %string(request.formToken)
      node["revision"]= %int64(request.formRevision)
      node["reschedule"]= %request.reschedule
  of localBulkView:node["review"]=bulkReviewJson(request.bulk)
  of remoteCreateView:
    node["collection_token"]= %string(request.collectionToken)
    node["form"]=remoteFormJson(request.remoteForm)
  of linkEditView:
    node["token"]= %string(request.linkToken)
    node["revision"]= %int64(request.linkRowRevision)
    node["preferences"]=preferencesJson(request.linkPreferences)
  of recoverView:
    node["operation_id"] = %string(request.operation)
  result = $node
  if result.len>UiRequestLimit:invalid()

proc decodeRequest*(raw:string):ViewRequest =
  let node = bounded.strictJson(raw,RequestLimits)
  if node.kind!=JObject:invalid()
  if not node.hasKey("schema_version") or not node.hasKey("request_id") or
      not node.hasKey("scope") or not node.hasKey("verb"):invalid()
  if bounded.requireInt(node["schema_version"],1,1)!=1:invalid()
  let id = operationId(bounded.requireText(node["request_id"],32,32))
  let scope = parseScope(bounded.requireText(node["scope"],1,32))
  var source=fruuxCalendar
  if node.hasKey("source"):
    case bounded.requireText(node["source"],5,5)
    of "local":source=localCalendar
    of "calix":source=calixCalendar
    else:invalid()
    node.delete("source")
  var creationPreferences=none(LinkPreferences)
  if node.hasKey("creation_reminders"):
    creationPreferences=some(readPreferences(node["creation_reminders"]))
    node.delete("creation_reminders")
  case bounded.requireText(node["verb"],1,32)
  of "list":
    var filter=allLocal
    if node.hasKey("filter"):
      bounded.exactKeys(node,["schema_version","request_id","scope","verb","filter"])
      filter=parseFilter(bounded.requireText(node["filter"],1,32))
    else:bounded.exactKeys(node,["schema_version","request_id","scope","verb"])
    result = ViewRequest(id:id,scope:scope,verb:listView,listFilter:filter)
  of "detail":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","token","revision"])
    result = ViewRequest(id:id,scope:scope,verb:detailView,
      detailToken:rowToken(bounded.requireText(node["token"],32,32)),
      detailRevision:integer(node["revision"]))
  of "edit-metadata":
    var keys= @["schema_version","request_id","scope","verb","token","revision","title","description"]
    var schedule:Option[RemoteForm]
    var confirmed=false
    if node.hasKey("schedule_form"):
      keys.add("schedule_form")
      keys.add("confirm_schedule")
      schedule=some(readRemoteForm(node["schedule_form"]))
      if not node.hasKey("confirm_schedule") or node["confirm_schedule"].kind!=JBool:invalid()
      confirmed=node["confirm_schedule"].getBool()
    bounded.exactKeys(node,keys)
    if node["description"].kind!=JString:invalid()
    result = ViewRequest(id:id,scope:scope,verb:editMetadataView,
      editToken:rowToken(bounded.requireText(node["token"],32,32)),
      editRevision:integer(node["revision"]),title:bounded.requireText(node["title"],1,1024),
      description:node["description"].getStr(),scheduleForm:schedule,confirmSchedule:confirmed)
  of "local-change":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","token","revision","change"])
    result = ViewRequest(id:id,scope:scope,verb:localChangeView,
      changeToken:rowToken(bounded.requireText(node["token"],32,32)),
      changeRevision:integer(node["revision"]),
      change:parseChange(bounded.requireText(node["change"],1,16)))
  of "remote-change":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","token","revision","change"])
    let action=bounded.requireText(node["change"],1,16)
    if action notin ["complete","delete"]:invalid()
    result=ViewRequest(id:id,scope:scope,verb:remoteChangeView,
      changeToken:rowToken(bounded.requireText(node["token"],32,32)),
      changeRevision:integer(node["revision"]),
      change:(if action=="complete":completeItem else:cancelItem))
  of "local-pause":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","paused","revision"])
    if node["revision"].kind!=JInt:invalid()
    result=ViewRequest(id:id,scope:scope,verb:localPauseView,
      pauseValue:bounded.requireBool(node["paused"]),
      controlRevision:revision(int64(node["revision"].getBiggestInt())))
  of "local-create":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","form"])
    result=ViewRequest(id:id,scope:scope,verb:localCreateView,form:readForm(node["form"]))
  of "local-edit-form":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","form","token","revision","reschedule"])
    result=ViewRequest(id:id,scope:scope,verb:localEditFormView,form:readForm(node["form"]),
      formToken:rowToken(bounded.requireText(node["token"],32,32)),
      formRevision:integer(node["revision"]),reschedule:bounded.requireBool(node["reschedule"]))
  of "remote-create":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","collection_token","form"])
    result=ViewRequest(id:id,scope:scope,verb:remoteCreateView,
      collectionToken:rowToken(bounded.requireText(node["collection_token"],32,32)),
      remoteForm:readRemoteForm(node["form"]))
  of "local-bulk":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","review"])
    result=ViewRequest(id:id,scope:scope,verb:localBulkView,bulk:readBulkReview(node["review"]))
  of "link-edit":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","token","revision","preferences"])
    result=ViewRequest(id:id,scope:scope,verb:linkEditView,
      linkToken:rowToken(bounded.requireText(node["token"],32,32)),
      linkRowRevision:integer(node["revision"]),linkPreferences:readPreferences(node["preferences"]))
  of "recover":
    bounded.exactKeys(node,["schema_version","request_id","scope","verb","operation_id"])
    result = ViewRequest(id:id,scope:scope,verb:recoverView,
      operation:operationId(bounded.requireText(node["operation_id"],32,32)))
  else:invalid()
  result.source=source
  result.creationPreferences=creationPreferences
  validate(result)

proc rowJson(row:ViewRow):JsonNode =
  if int64(row.revision)<=0:invalid()
  discard rowToken(string(row.token))
  textValue(row.title,0,4096)
  textValue(row.subtitle,0,4096)
  if row.editable and row.state in {recoveryRow,archivedRow}:invalid()
  %*{"token":string(row.token),"kind":rowKindText(row.kind),"revision":int64(row.revision),
    "title":row.title,"subtitle":row.subtitle,"state":rowStateText(row.state),"editable":row.editable}

proc encodeList*(reply:ListReply):string =
  discard operationId(string(reply.requestId))
  if reply.rows.len>MaxProjectionRows or (reply.status!=success and reply.rows.len!=0):invalid()
  var rows = newJArray()
  for row in reply.rows:rows.add(rowJson(row))
  var node= %*{"schema_version":1,"request_id":string(reply.requestId),
    "status":statusText(reply.status),"rows":rows}
  if reply.collections.len>0:
    if reply.status!=success or reply.control.isSome or reply.bulk.isSome or reply.collections.len>64:invalid()
    var choices=newJArray()
    for choice in reply.collections:
      discard rowToken(string(choice.token))
      textValue(choice.name,1,1024)
      choices.add(%*{"token":string(choice.token),"name":choice.name})
    node["remote_collections"]=choices
  if reply.omitted!=0:
    if reply.status!=success or reply.control.isSome or reply.bulk.isSome or
        reply.omitted notin 1..MaxProjectionRows or reply.omitted+reply.rows.len>MaxProjectionRows:invalid()
    node["remote_omitted"]= %reply.omitted
  if reply.control.isSome:
    let control=reply.control.get()
    if reply.status!=success or int64(control.revision)<0:invalid()
    node["local_control"]= %*{"paused":control.globalPaused,"revision":int64(control.revision)}
  if reply.bulk.isSome:
    if reply.control.isNone or reply.bulk.get().count!=reply.rows.len:invalid()
    node["bulk_review"]=bulkReviewJson(reply.bulk.get())
  result = $node
  if result.len>UiResponseLimit:invalid()
  # Symmetric schema admission, including duplicate token refusal.
  discard decodeListReply(result)

proc encodeDetail*(reply:DetailReply):string =
  discard operationId(string(reply.id))
  if (reply.status==success)!=reply.detail.isSome:invalid()
  var node = newJNull()
  if reply.detail.isSome:
    let detail = reply.detail.get()
    textValue(detail.description,0,16384,true)
    node = %*{"row":rowJson(detail.row),"description":detail.description}
    if detail.localForm.isSome:
      let form=detail.localForm.get()
      if detail.row.kind!=reminderRow or form.title!=detail.row.title or
          form.body!=detail.description:invalid()
      node["local_form"]=formJson(form)
    if detail.linkedForm.isSome:
      if detail.localForm.isSome:invalid()
      node["linked_form"]=preferencesJson(detail.linkedForm.get())
    if detail.scheduleForm.isSome:
      let form=detail.scheduleForm.get()
      if detail.row.kind==reminderRow or not detail.row.editable or detail.localForm.isSome or
          form.summary!=detail.row.title or form.description!=detail.description:invalid()
      form.validate(if detail.row.kind==eventRow:eventKind else:taskKind)
      node["schedule_form"]=remoteFormJson(form)
  result = $(%*{"schema_version":1,"request_id":string(reply.id),
    "status":statusText(reply.status),"detail":node})
  if result.len>UiResponseLimit:invalid()

proc decodeDetail*(raw:string):DetailReply =
  let node = bounded.strictJson(raw,ResponseLimits)
  bounded.exactKeys(node,["schema_version","request_id","status","detail"])
  if bounded.requireInt(node["schema_version"],1,1)!=1:invalid()
  let status = bounded.requireText(node["status"],1,32)
  let id = operationId(bounded.requireText(node["request_id"],32,32))
  # Reuse the same row/status decoder as list projections.
  var rows = newJArray()
  if node["detail"].kind!=JNull:
    if node["detail"].kind!=JObject:invalid()
    var keys= @["row","description"]
    for field in ["local_form","linked_form","schedule_form"]:
      if node["detail"].hasKey(field):keys.add(field)
    if node["detail"].hasKey("local_form") and keys.len!=3:invalid()
    bounded.exactKeys(node["detail"],keys)
    rows.add(node["detail"]["row"])
  let list = decodeListReply($(%*{"schema_version":1,"request_id":string(id),
    "status":status,"rows":rows}))
  result = DetailReply(id:id,status:list.status)
  if result.status==success:
    if list.rows.len!=1 or int64(list.rows[0].revision)<=0 or
        node["detail"]["description"].kind!=JString:invalid()
    let description = node["detail"]["description"].getStr()
    textValue(description,0,16384,true)
    var detail=DetailProjection(row:list.rows[0],description:description)
    if node["detail"].hasKey("local_form"):
      let form=readForm(node["detail"]["local_form"])
      if detail.row.kind!=reminderRow or form.title!=detail.row.title or form.body!=description:invalid()
      detail.localForm=some(form)
    elif node["detail"].hasKey("linked_form"):
      detail.linkedForm=some(readPreferences(node["detail"]["linked_form"]))
    if node["detail"].hasKey("schedule_form"):
      let form=readRemoteForm(node["detail"]["schedule_form"])
      if detail.row.kind==reminderRow or not detail.row.editable or
          form.summary!=detail.row.title or form.description!=detail.description:invalid()
      form.validate(if detail.row.kind==eventRow:eventKind else:taskKind)
      detail.scheduleForm=some(form)
    result.detail=some(detail)
  elif node["detail"].kind!=JNull:invalid()

proc encodeMutation*(reply:MutationReply):string =
  let effect = case reply.effect
    of committedEffect:"committed"
    of rejectedEffect:"rejected"
    of unknownEffect:"unknown"
  result = $(%*{"schema_version":1,"request_id":string(reply.requestId),
    "status":statusText(reply.status),"effect":effect})
  discard decodeMutationReply(result)
