## Coordinator-side redacted calendar projection and one in-flight worker.
## A verified catalog is not mutation authority. Detail always rechecks
## the exact account/resource/UID; edits require a fresh detail and a
## durable one-use permit. No wallet, raw ICS, curl or GTK is linked here.
import std/[algorithm,options,tables,strutils,times]
import ../core/deadlines
import "../labwc-appearance/sha256_identity"
import ./[identity,activation,presentation,ui_contract,ui_endpoint,network_wire,
  network_read_owner,dav_protocol,dav_origin,private_worker,mutation_contract,
  mutation_exchange,journal,journal_store,effects,linked_schedule,local_link_schedule,local_ui,
  popup_owner,popup_projection,popup_local,calix_popup_wire,popup_model,calix_contract,local_time]

const RemoteReadMillis* = 40000
type
  RemoteEntry = object
    item:ItemProjection
    row:ViewRow
    collectionName:string
    detailVerified:bool
  RemoteCatalog* = object
    account:string
    entries:array[ViewScope,Table[string,RemoteEntry]]
    creations:array[ViewScope,Table[string,string]]
  RemoteUiOwner* = object
    catalog:RemoteCatalog
    read:NetworkReadSession
    mutation:MutationSession
    calixWorker:PrivateWorker
    calixInFlight,calixPopupInFlight:bool
    calixDeadline:int64
    calixDispatched:bool
    calixProbe:Option[CalixProbe]
    peer:UiConnection
    request:ViewRequest
    stopRequired:bool
    linkTarget:RemoteIdentity
    linkGeneration:Generation
    popup:PopupOwner
    localPopup:PopupOwner
    popupRequest:PopupRequest
    popupInFlight:bool
  RemoteStart* = object
    deferred*,replySent*:bool

proc remoteScope*(scope:ViewScope):bool =
  scope in {eventsView,pendingTasksView,allTasksView}

proc scopeKind(scope:ViewScope):CalendarKind =
  if not remoteScope(scope):raise newException(ValueError,"invalid remote view")
  if scope==eventsView:eventKind else:taskKind

proc statusFor(outcome:DavOutcome):ReplyStatus =
  case outcome
  of davSuccess:success
  of davConflict,davAbsent:conflict
  of davReadOnly:activation.readOnly
  else:unavailable

proc readFailure*(request:ViewRequest; status:ReplyStatus):string =
  case request.verb
  of listView:encodeList(ListReply(requestId:request.id,status:status))
  of detailView:encodeDetail(DetailReply(id:request.id,status:status))
  else:raise newException(ValueError,"not a remote read")

proc itemState(item:ItemProjection):RowState =
  result=currentRow
  if item.status.len!=9:return
  if cmpIgnoreCase(item.status,"COMPLETED")==0:result=completedRow
  elif cmpIgnoreCase(item.status,"CANCELLED")==0:result=cancelledRow

proc framed(target:var string; value:string) =
  target.add($value.len & ":" & value)

proc makeEntry(item:ItemProjection; scope:ViewScope; name:string):RemoteEntry =
  let key=string(nonRecurringOccurrence(item.identity))
  let token=rowToken(sha256Hex("calendar-remote-row:1:" & $scope & ":" & key)[0..<32])
  # Bind detail to the exact observed metadata, not a local clock or a
  # mutable list index. Include even display-only fields and weak/no ETag
  # observations; the worker independently verifies fresh identity and ETag.
  var bytes="calendar-remote-revision:1:"
  for value in [key,item.etag,item.title,item.description,item.location,item.status,
    item.start,item.finish,item.due,item.startTzid,item.finishTzid,item.dueTzid,
    $item.recurring,$item.readOnly,item.scheduleRecurrence,name]:bytes.framed(value)
  let digest=sha256Hex(bytes)
  var number=0'i64
  for ch in digest[0..<15]:
    number=number*16+int64(if ch<='9':ord(ch)-ord('0') else:ord(ch)-ord('a')+10)
  let instant=if item.identity.kind==taskKind and item.due.len>0:item.due else:item.start
  let zone=if item.identity.kind==taskKind and item.due.len>0:item.dueTzid else:item.startTzid
  var subtitle=name
  if instant.len>0:subtitle.add(" · " & instant)
  if zone.len>0:subtitle.add(" " & zone)
  if item.recurring:subtitle.add(" · Recurring")
  let title=if item.title.len==0:"(Untitled)" else:item.title
  result=RemoteEntry(item:item,collectionName:name,row:ViewRow(token:token,
    kind:(if item.identity.kind==eventKind:eventRow else:taskRow),
    revision:revision(number+1),title:title,subtitle:subtitle,state:itemState(item),
    editable:not item.readOnly and (not item.recurring or item.scheduleRecurrence.len!=0) and
      item.title.len in 1..1024 and strongEtag(item.etag)))

proc scheduleForm(item:ItemProjection):Option[RemoteForm] =
  if item.readOnly or item.scheduleRecurrence.len==0:return
  let form=RemoteForm(summary:item.title,description:item.description,location:item.location,
    start:item.start,finish:item.finish,due:item.due,
    recurrence:parseRemoteRecurrence(item.scheduleRecurrence))
  form.validate(item.identity.kind)
  some(form)

proc invalidate(catalog:var RemoteCatalog; scope:ViewScope) =
  catalog.entries[scope].clear()
  catalog.creations[scope].clear()

proc projectCatalog*(catalog:var RemoteCatalog; request:ViewRequest;
                     reply:NetworkReply):string =
  if request.verb!=listView or not remoteScope(request.scope) or
      reply.action!=catalogQuery or string(reply.id)!=string(request.id):
    raise newException(ValueError,"invalid calendar catalog correlation")
  catalog.invalidate(request.scope)
  if reply.outcome!=davSuccess:return readFailure(request,statusFor(reply.outcome))
  discard accountId(reply.account)
  if catalog.account!=reply.account:
    for scope in ViewScope:catalog.invalidate(scope)
    catalog.account=reply.account
  var names:Table[string,string]
  var choices:seq[CollectionChoice]
  var targets:Table[string,string]
  var counts:CountTable[string]
  for collection in reply.collections:
    if collection.readable and collection.creatable:counts.inc(collection.name)
  var ordinal:CountTable[string]
  for collection in reply.collections:
    if collection.readable:names[collection.url]=collection.name
    if collection.readable and collection.creatable:
      # Each token belongs to this exact verified catalog turn and scope.
      var material="calendar-create-target:1:"
      for value in [reply.account,$request.scope,string(request.id),collection.url]:material.framed(value)
      let token=rowToken(sha256Hex(material)[0..<32])
      if targets.hasKey(string(token)):raise newException(ValueError,"duplicate collection token")
      ordinal.inc(collection.name)
      let label=if counts[collection.name]>1:
        $ordinal[collection.name] & " / " & $counts[collection.name] & " · " & collection.name
        else:collection.name
      # Keep bounded UTF-8 labels; a very long duplicate label stays
      # identifiable using its numbered prefix instead of byte truncation.
      choices.add(CollectionChoice(token:token,name:(if label.len<=1024:label else:
        "Calendar " & $choices.len & " · duplicate name")))
      targets[string(token)]=collection.url
  if names.len==0:return readFailure(request,activation.readOnly)
  var fresh:Table[string,RemoteEntry]
  var rows:seq[ViewRow]
  for item in reply.items:
    if string(item.identity.account)!=reply.account or item.identity.kind!=scopeKind(request.scope):
      raise newException(ValueError,"invalid catalog identity")
    let collection=string(item.identity.collection)
    if not names.hasKey(collection):raise newException(ValueError,"unlisted calendar")
    let entry=makeEntry(item,request.scope,names[collection])
    if not belongs(entry.row,request.scope):continue
    let token=string(entry.row.token)
    if fresh.hasKey(token):raise newException(ValueError,"duplicate calendar token")
    rows.add(entry.row)
    fresh[token]=entry
  # Sort bounded projections by the provider's civil value, not by an
  # invented UTC conversion. Undated tasks come last. Actual timezone
  # resolution is reserved for the scheduling domain.
  rows.sort(proc(a,b:ViewRow):int =
    let ai=fresh[string(a.token)].item
    let bi=fresh[string(b.token)].item
    let at=if ai.due.len>0:ai.due elif ai.start.len>0:ai.start else:"9999"
    let bt=if bi.due.len>0:bi.due elif bi.start.len>0:bi.start else:"9999"
    result=cmp(at,bt)
    if result==0:result=cmp(a.title.toLowerAscii(),b.title.toLowerAscii())
    if result==0:result=cmp(string(a.token),string(b.token)))
  result=encodeList(ListReply(requestId:request.id,status:success,rows:rows,omitted:reply.omitted,
    collections:choices))
  catalog.entries[request.scope]=move(fresh)
  catalog.creations[request.scope]=move(targets)

proc selected(catalog:var RemoteCatalog; scope:ViewScope; token:RowToken;
              expected:Revision):Option[RemoteEntry] =
  if not remoteScope(scope):return
  let key=string(token)
  if catalog.entries[scope].hasKey(key):
    let entry=catalog.entries[scope][key]
    if int64(entry.row.revision)==int64(expected):return some(entry)

proc selected(catalog:var RemoteCatalog; request:ViewRequest):Option[RemoteEntry] =
  if request.verb!=detailView:return
  catalog.selected(request.scope,request.detailToken,request.detailRevision)

proc detailRequest*(catalog:var RemoteCatalog; request:ViewRequest):Option[NetworkRequest] =
  let found=catalog.selected(request)
  if found.isNone:return
  let id=found.get().item.identity
  # Read-only worker context; no durable account generation or link can
  # be created by this request.
  some(NetworkRequest(id:request.id,action:itemQuery,account:string(id.account),
    accountGeneration:generation(1),kind:id.kind,collection:string(id.collection),
    resource:string(id.resource),uid:string(id.uid)))

proc projectDetail*(catalog:var RemoteCatalog; request:ViewRequest;
                    reply:NetworkReply; priorLink:Option[LinkRecord] = none(LinkRecord)):string =
  let found=catalog.selected(request)
  if found.isNone:return readFailure(request,conflict)
  if reply.action!=itemQuery or string(reply.id)!=string(request.id):
    raise newException(ValueError,"invalid detail correlation")
  if reply.outcome!=davSuccess:
    catalog.entries[request.scope].del(string(request.detailToken))
    return readFailure(request,statusFor(reply.outcome))
  if reply.items.len!=1 or reply.account!=catalog.account:
    raise newException(ValueError,"invalid remote detail")
  let item=reply.items[0]
  let prior=found.get()
  let entry=makeEntry(item,request.scope,prior.collectionName)
  if string(entry.row.token)!=string(prior.row.token) or
      int64(entry.row.revision)!=int64(prior.row.revision):
    catalog.entries[request.scope].del(string(request.detailToken))
    return readFailure(request,conflict)
  var form:Option[LinkPreferences]
  let prefs=preferences(priorLink)
  try:
    discard observeSchedules(item,prefs.timezone,getTime().toUnix())
    form=some(prefs)
  except CatchableError:
    # Existing consent remains revocable even if the schedule is no longer
    # supported or current; enabling still requires fresh temporal proof.
    if priorLink.isSome:form=some(prefs)
  result=encodeDetail(DetailReply(id:request.id,status:success,
    detail:some(DetailProjection(row:entry.row,description:item.description,linkedForm:form,
      scheduleForm:(if entry.row.editable:scheduleForm(item) else:none(RemoteForm))))))
  catalog.entries[request.scope][string(request.detailToken)].detailVerified=true

proc metadataCommand*(catalog:var RemoteCatalog; request:ViewRequest;
                      authGeneration:Generation):Option[NetworkRequest] =
  if request.verb!=editMetadataView or not remoteScope(request.scope):return
  let chosen=catalog.selected(request.scope,request.editToken,request.editRevision)
  if chosen.isNone or not chosen.get().detailVerified or not chosen.get().row.editable:return
  let item=chosen.get().item
  let id=item.identity
  if string(id.account)!=catalog.account:return
  if request.scheduleForm.isSome:
    let original=item.scheduleForm()
    if not request.confirmSchedule or original.isNone or original.get()==request.scheduleForm.get():return
    let command=NetworkRequest(id:request.id,action:mutationQuery,account:string(id.account),
      accountGeneration:authGeneration,kind:id.kind,collection:string(id.collection),
      resource:string(id.resource),uid:string(id.uid),etag:item.etag,
      mutation:editCalendarMetadata,form:request.scheduleForm,confirmSeries:true)
    command.validate()
    return some(command)
  if item.recurring:return
  let summary=if request.title!=item.title:some(request.title) else:none(string)
  let description=if request.description!=item.description:some(request.description) else:none(string)
  if summary.isNone and description.isNone:return
  let command=NetworkRequest(id:request.id,action:mutationQuery,account:string(id.account),
    accountGeneration:authGeneration,kind:id.kind,collection:string(id.collection),
    resource:string(id.resource),uid:string(id.uid),etag:item.etag,
    mutation:editCalendarMetadata,summary:summary,description:description)
  command.validate()
  some(command)

proc mutationSelection(catalog:var RemoteCatalog; request:ViewRequest):Option[RemoteEntry] =
  if request.verb==editMetadataView:
    catalog.selected(request.scope,request.editToken,request.editRevision)
  elif request.verb==remoteChangeView:
    catalog.selected(request.scope,request.changeToken,request.changeRevision)
  else:none(RemoteEntry)

proc lifecycleCommand*(catalog:var RemoteCatalog; request:ViewRequest;
                       authGeneration:Generation):Option[NetworkRequest] =
  if request.verb!=remoteChangeView or not remoteScope(request.scope):return
  request.validate()
  let chosen=catalog.mutationSelection(request)
  if chosen.isNone or not chosen.get().detailVerified or not chosen.get().row.editable:return
  let entry=chosen.get()
  # A series schedule edit is not consent to delete or complete a series.
  if entry.item.recurring:return
  let id=entry.item.identity
  if string(id.account)!=catalog.account:return
  if request.change==completeItem and entry.row.state!=currentRow:return
  let command=NetworkRequest(id:request.id,action:mutationQuery,account:string(id.account),
    accountGeneration:authGeneration,kind:id.kind,collection:string(id.collection),
    resource:string(id.resource),uid:string(id.uid),etag:entry.item.etag,
    mutation:(if request.change==completeItem:completeCalendarTask else:deleteCalendarItem))
  command.validate()
  some(command)

proc creationCommand*(catalog:var RemoteCatalog; request:ViewRequest):Option[NetworkRequest] =
  if request.verb!=remoteCreateView or not remoteScope(request.scope):return
  request.validate()
  let key=string(request.collectionToken)
  if catalog.account.len==0 or not catalog.creations[request.scope].hasKey(key):return
  let collection=catalog.creations[request.scope][key]
  # Deterministic resource/UID derived only from the typed operation ID.
  # Fresh network preflight re-verifies create privilege and sends
  # If-None-Match: *; an existing resource can never be overwritten.
  let uid="labwc-" & string(request.id)
  let command=NetworkRequest(id:request.id,action:mutationQuery,account:catalog.account,
    accountGeneration:generation(1),kind:scopeKind(request.scope),collection:collection,
    resource:collection & uid & ".ics",uid:uid,etag:"*",mutation:createCalendarItem,
    form:some(request.remoteForm))
  command.validate()
  some(command)

proc active*(remote:var RemoteUiOwner):bool = remote.calixInFlight or remote.read.active() or remote.mutation.active()
proc responseDescriptor*(remote:var RemoteUiOwner):cint =
  if remote.calixInFlight:remote.calixWorker.responseDescriptor()
  elif remote.mutation.active():remote.mutation.responseDescriptor()
  else:remote.read.responseDescriptor()
proc deadline*(remote:var RemoteUiOwner):Option[int64] =
  if remote.calixInFlight:some(remote.calixDeadline)
  elif remote.mutation.active():remote.mutation.deadline() else:remote.read.deadline()
proc needsStop*(remote:var RemoteUiOwner):bool = remote.stopRequired

proc settleInterruptedCalix(remote:var RemoteUiOwner; owner:var JournalOwner) =
  if remote.request.verb notin CalixMutationVerbs:return
  try:
    let operation=owner.operationRecord(remote.request.id)
    if operation.isSome:
      case operation.get().phase
      of prepared:owner.changeOperation(remote.request.id,owner.ownerRevision(),abandonPrepared)
      of dispatching:owner.changeOperation(remote.request.id,owner.ownerRevision(),loseRemoteOutcome)
      else:discard
  except CatchableError:remote.stopRequired=true

proc abortRemote*(remote:var RemoteUiOwner; owner:var JournalOwner) =
  if remote.calixInFlight:
    if remote.calixWorker.stop().kind==workerUncertain:remote.stopRequired=true
    if not remote.calixPopupInFlight:remote.settleInterruptedCalix(owner)
    remote.calixInFlight=false
    remote.calixPopupInFlight=false
    remote.calixDispatched=false
    remote.calixProbe=none(CalixProbe)
  if remote.read.active():
    remote.read.abortRead()
    if remote.read.readResult().stopRequired:remote.stopRequired=true
  if remote.mutation.active():
    remote.mutation.abortMutation(owner)
    if remote.mutation.mutationResult().stopRequired:remote.stopRequired=true
  remote.peer.close()
  remote.popupInFlight=false
  remote.popup.invalidate()
  remote.localPopup.invalidate()

proc mutationReply(id:OperationId; status:ReplyStatus; effect:MutationEffect):string =
  encodeMutation(MutationReply(requestId:id,status:status,effect:effect))

proc calixFailure(request:ViewRequest; status:ReplyStatus; uncertain=false):string =
  if request.verb in {listView,detailView}:return readFailure(request,status)
  let id=if request.verb==recoverView:request.operation else:request.id
  mutationReply(id,(if uncertain:recoveryRequired else:status),
    (if uncertain:unknownEffect else:rejectedEffect))

proc phaseReply(id:OperationId; phase:OperationPhase):string

proc startCalix*(remote:var RemoteUiOwner; peer:var UiConnection; owner:var JournalOwner;
                 request:ViewRequest; trustedExecutable,home,runtime:string; cancel:cint):RemoteStart =
  request.validate()
  template respond(raw:string) =
    result.replySent=peer.sendResponse(raw,deadlineAfter(1000),cancel)
    return
  var command=encodeRequest(request)
  if request.verb==recoverView:
    let record=owner.operationRecord(request.operation)
    if record.isSome and record.get().intent.identity.isCalixIdentity:
      respond(phaseReply(request.operation,record.get().phase))
    if owner.localLinkedCommandCommitted(request.operation):respond(mutationReply(request.operation,success,committedEffect))
    respond(calixFailure(request,recoveryRequired,true))
  if remote.active() or remote.stopRequired:
    respond(calixFailure(request,busy))
  remote.calixProbe=none(CalixProbe)
  if request.verb in CalixMutationVerbs+{linkEditView} and
      (owner.operationRecord(request.id).isSome or owner.nonRemoteCommandCommitted(request.id)):
    respond(calixFailure(request,recoveryRequired,true))
  if request.verb==linkEditView:
    let target=if request.scope==linkedRemindersView:
      block:
        let found=owner.resolveLinked(request.linkToken,request.linkRowRevision)
        if found.isNone or not found.get().identity.isCalixIdentity:respond(calixFailure(request,conflict))
        found.get().identity
      else:calixIdentity(string(request.linkToken))
    let prior=owner.linkRecord(target)
    let expected=if prior.isSome:prior.get().revision else:revision(0)
    if int64(expected)!=int64(request.linkPreferences.expected):respond(calixFailure(request,conflict))
    if not request.linkPreferences.wantsDelivery:
      if prior.isNone:respond(calixFailure(request,activation.invalid))
      try:
        discard owner.editLinkCommand(request.id,target,generation(1),LinkPlan(kind:retireLink),expected,owner.ownerRevision())
      except JournalError as error:
        if error.kind in {revisionConflict,capacityReached,recoveryNeeded}:respond(calixFailure(request,conflict))
        remote.stopRequired=true
        respond(calixFailure(request,recoveryRequired,true))
      except CatchableError:
        remote.stopRequired=true
        respond(calixFailure(request,recoveryRequired,true))
      respond(mutationReply(request.id,success,committedEffect))
    if owner.remoteBlocked(target):respond(calixFailure(request,conflict))
    if request.scope==linkedRemindersView:
      if prior.isNone or prior.get().settings.calix.isNone:respond(calixFailure(request,conflict))
      let probe=CalixProbe(id:request.id,token:rowToken(string(target.uid)),locator:prior.get().settings.calix.get())
      command=encodeProbe(probe)
      remote.calixProbe=some(probe)
  elif request.source!=calixCalendar:raise newException(ValueError,"invalid Calix source")
  if trustedExecutable.len==0:respond(calixFailure(request,unavailable))
  try:
    remote.calixWorker=spawnWorker(trustedExecutable,calixRole,home,runtime)
    remote.calixDeadline=deadlineAfter(7000)
    remote.calixDispatched=false
    remote.calixWorker.send(command,deadlineAfter(1000),cancel,UiRequestLimit)
    remote.request=request
    remote.peer=move(peer)
    remote.calixInFlight=true
    result.deferred=true
  except WorkerError as error:
    if error.kind==workerCleanupUnknown:remote.stopRequired=true
    if remote.calixWorker.stop().kind==workerUncertain:remote.stopRequired=true
    respond(calixFailure(request,unavailable))
  except CatchableError:
    if remote.calixWorker.stop().kind==workerUncertain:remote.stopRequired=true
    respond(calixFailure(request,unavailable))

proc admitCalix(remote:var RemoteUiOwner; owner:var JournalOwner; ready:CalixSnapshot; cancel:cint) =
  let request=remote.request
  validateReady(request,ready)
  let target=calixIdentity(string(ready.token))
  let prior=owner.linkRecord(target)
  let expected=if prior.isSome:prior.get().revision else:revision(0)
  var plan=LinkPlan(kind:preserveLink)
  let now=getTime().toUnix()
  case request.verb
  of remoteCreateView:
    if prior.isSome and not prior.get().retired:raise newException(ValueError,"Calix row identity already linked")
    if request.creationPreferences.isSome and request.creationPreferences.get().wantsDelivery:
      plan=calixConsentPlan(ready,request.creationPreferences.get(),prior,now)
  of editMetadataView:
    if prior.isSome and not prior.get().retired:
      let locator=prior.get().settings.calix
      if locator.isNone or int64(locator.get().revision)!=int64(ready.prior):
        plan=LinkPlan(kind:retireLink)
      else:plan=calixConsentPlan(ready,preferences(prior),prior,now)
  of remoteChangeView:plan=LinkPlan(kind:retireLink)
  else:raise newException(ValueError,"invalid Calix mutation")
  let kind: WriteKind = case request.verb
    of remoteCreateView: WriteKind.createResource
    of editMetadataView: WriteKind.updateResource
    else: WriteKind.deleteResource
  let intent=WriteIntent(id:request.id,identity:target,accountGeneration:generation(1),writeKind:kind,
    expectedEtag:(if kind == WriteKind.createResource:"*" else:"\"" & $int64(ready.prior) & "\""),
    intendedDigest:sha256Hex(encodeRequest(request)),effectFingerprint:calixFingerprint(request,ready),
    expectedRevision:expected,projection:plan)
  if not owner.prepareOperation(intent,owner.ownerRevision()):raise newException(ValueError,"Calix operation already admitted")
  owner.changeOperation(request.id,owner.ownerRevision(),beginDispatch)
  remote.calixDispatched=true
  remote.calixWorker.send(calixPermit(request,ready),deadlineAfter(1000),cancel,UiRequestLimit)

proc finishCalixLink(remote:var RemoteUiOwner; owner:var JournalOwner; snapshot:CalixSnapshot) =
  let request=remote.request
  if remote.calixProbe.isSome:
    if not snapshot.matches(remote.calixProbe.get()):raise newException(ValueError,"Calix link changed")
  elif string(snapshot.token)!=string(request.linkToken) or
      int64(snapshot.locator.revision)!=int64(request.linkRowRevision):raise newException(ValueError,"Calix row changed")
  let target=calixIdentity(string(snapshot.token))
  let prior=owner.linkRecord(target)
  let expected=if prior.isSome:prior.get().revision else:revision(0)
  if int64(expected)!=int64(request.linkPreferences.expected):raise newException(ValueError,"Calix consent changed")
  let plan=calixConsentPlan(snapshot,request.linkPreferences,prior,getTime().toUnix())
  if plan.kind!=replaceLink:raise newException(ValueError,"no future Calix occurrence")
  discard owner.editLinkCommand(request.id,target,generation(1),plan,expected,owner.ownerRevision())

proc advanceCalix(remote:var RemoteUiOwner; owner:var JournalOwner; cancel:cint):bool =
  let request=remote.request
  var response:string
  try:
    let frame=remote.calixWorker.receiveStep(remote.calixDeadline,UiResponseLimit)
    if frame.isNone:return false
    response=frame.get()
    case request.verb
    of listView:
      let reply=decodeListReply(response)
      if string(reply.requestId)!=string(request.id) or reply.control.isSome or reply.bulk.isSome:
        raise newException(ValueError,"invalid Calix projection")
      for row in reply.rows:
        if row.kind!=eventRow:raise newException(ValueError,"invalid Calix row")
    of detailView:
      var reply=decodeDetail(response)
      if string(reply.id)!=string(request.id):raise newException(ValueError,"invalid Calix detail correlation")
      if reply.detail.isSome:
        var detail=reply.detail.get()
        if detail.row.kind!=eventRow or detail.localForm.isSome or detail.linkedForm.isSome or
            detail.row.editable!=detail.scheduleForm.isSome or string(detail.row.token)!=string(request.detailToken) or
            int64(detail.row.revision)!=int64(request.detailRevision):raise newException(ValueError,"invalid Calix detail")
        if detail.row.editable:
          let prior=owner.linkRecord(calixIdentity(string(detail.row.token)))
          var prefs=preferences(prior)
          if prior.isNone:
            var zone=openSystemZone()
            if validZoneName(zone.zoneName()):prefs.timezone=zone.zoneName()
          if prior.isSome and (prior.get().settings.calix.isNone or int64(prior.get().settings.calix.get().revision)!=int64(detail.row.revision)):
            prefs.desktopEnabled=false
            prefs.phoneEnabled=false
          detail.linkedForm=some(prefs)
          reply.detail=some(detail)
          response=encodeDetail(reply)
    of linkEditView:
      let snapshot=decodeSnapshot(response,request.id)
      remote.finishCalixLink(owner,snapshot)
      response=mutationReply(request.id,success,committedEffect)
    of remoteCreateView,editMetadataView,remoteChangeView:
      if not remote.calixDispatched:
        var ready=none(CalixSnapshot)
        try:ready=some(decodeSnapshot(response,request.id))
        except CatchableError:discard
        if ready.isSome:
          remote.admitCalix(owner,ready.get(),cancel)
          return false
        let rejected=decodeMutationReply(response)
        if string(rejected.requestId)!=string(request.id) or rejected.effect!=rejectedEffect:
          raise newException(ValueError,"invalid Calix preflight")
      else:
        let reply=decodeMutationReply(response)
        if string(reply.requestId)!=string(request.id):raise newException(ValueError,"invalid Calix acknowledgement")
        case reply.effect
        of committedEffect:
          owner.changeOperation(request.id,owner.ownerRevision(),acknowledgeRemote)
          discard owner.reconcileAcknowledged(request.id,owner.ownerRevision())
        of rejectedEffect:owner.changeOperation(request.id,owner.ownerRevision(),rejectRemote)
        of unknownEffect:owner.changeOperation(request.id,owner.ownerRevision(),loseRemoteOutcome)
    else:raise newException(ValueError,"invalid Calix response")
  except CatchableError:
    remote.settleInterruptedCalix(owner)
    let uncertain=remote.calixDispatched or remote.stopRequired
    response=calixFailure(request,conflict,uncertain)
    if request.verb==linkEditView:
      try:
        if owner.nonRemoteCommandCommitted(request.id):response=mutationReply(request.id,success,committedEffect)
      except CatchableError:
        remote.stopRequired=true
        response=calixFailure(request,recoveryRequired,true)
  if remote.calixWorker.stop().kind==workerUncertain:
    remote.stopRequired=true
    response=calixFailure(request,unavailable,remote.calixDispatched)
  remote.calixInFlight=false
  remote.calixDispatched=false
  remote.calixProbe=none(CalixProbe)
  if request.verb in CalixMutationVerbs:remote.localPopup.invalidate()
  discard remote.peer.sendResponse(response,deadlineAfter(1000),cancel)
  remote.peer.close()
  true

proc phaseReply(id:OperationId; phase:OperationPhase):string =
  case phase
  of committed:mutationReply(id,success,committedEffect)
  of remoteRejected:mutationReply(id,conflict,rejectedEffect)
  else:mutationReply(id,recoveryRequired,unknownEffect)

proc remoteRecovery*(owner:var JournalOwner; request:ViewRequest):string =
  if request.verb!=recoverView or not remoteScope(request.scope):
    raise newException(ValueError,"invalid calendar recovery scope")
  if owner.localLinkedCommandCommitted(request.operation):
    return mutationReply(request.operation,recoveryRequired,unknownEffect)
  if owner.linkedCommandCommitted(request.operation):
    return mutationReply(request.operation,success,committedEffect)
  let record=owner.operationRecord(request.operation)
  if record.isSome and record.get().intent.identity.kind==scopeKind(request.scope):
    return phaseReply(request.operation,record.get().phase)
  # Absence is not a committed receipt; never issue another dispatch.
  mutationReply(request.operation,recoveryRequired,unknownEffect)

proc startRemoteMutation*(remote:var RemoteUiOwner; peer:var UiConnection;
                          owner:var JournalOwner; request:ViewRequest;
                          trustedExecutable,home,runtime:string; cancel:cint):RemoteStart =
  if request.verb notin {editMetadataView,remoteChangeView,remoteCreateView} or not remoteScope(request.scope):
    raise newException(ValueError,"invalid calendar mutation command")
  if remote.active() or remote.stopRequired or trustedExecutable.len==0:
    result.replySent=peer.sendResponse(mutationReply(request.id,
      (if remote.active():busy else:unavailable),rejectedEffect),deadlineAfter(1000),cancel)
    return
  if owner.operationRecord(request.id).isSome or owner.nonRemoteCommandCommitted(request.id):
    result.replySent=peer.sendResponse(mutationReply(request.id,conflict,rejectedEffect),
      deadlineAfter(1000),cancel)
    return
  var command:Option[NetworkRequest]
  var priorLink=none(LinkRecord)
  var linkRevision=revision(0)
  if request.verb==remoteCreateView:
    command=remote.catalog.creationCommand(request)
    if command.isSome:
      let target=command.get().targetIdentity()
      if owner.remoteBlocked(target) or owner.linkRecord(target).isSome:command=none(NetworkRequest)
  else:
    let selected=remote.catalog.mutationSelection(request)
    if selected.isSome and selected.get().detailVerified and selected.get().row.editable:
      let target=selected.get().item.identity
      if not owner.remoteBlocked(target):
        let prior=owner.linkRecord(target)
        priorLink=prior
        let authGeneration=if prior.isSome:prior.get().accountGeneration else:generation(1)
        linkRevision=if prior.isSome:prior.get().revision else:revision(0)
        command=if request.verb==editMetadataView:remote.catalog.metadataCommand(request,authGeneration)
          else:remote.catalog.lifecycleCommand(request,authGeneration)
  if command.isNone:
    result.replySent=peer.sendResponse(mutationReply(request.id,conflict,rejectedEffect),
      deadlineAfter(1000),cancel)
    return
  var plan=LinkPlan(kind:(if request.verb==remoteChangeView:retireLink else:preserveLink))
  try:
    let target=command.get().targetIdentity()
    let stamp=getTime().toUnix()
    if request.verb==remoteCreateView and request.creationPreferences.isSome and request.creationPreferences.get().wantsDelivery:
      plan=remoteFormPlan(target,request.remoteForm,request.creationPreferences.get(),none(LinkRecord),stamp)
    elif request.verb==editMetadataView and priorLink.isSome and not priorLink.get().retired:
      if request.scheduleForm.isSome:
        plan=remoteFormPlan(target,request.scheduleForm.get(),preferences(priorLink),priorLink,stamp)
      else:
        var settings=priorLink.get().settings
        settings.displayLabel=localLinkTitle(RemoteForm(summary:request.title))
        plan=LinkPlan(kind:replaceLink,settings:settings)
  except CatchableError:
    result.replySent=peer.sendResponse(mutationReply(request.id,activation.invalid,rejectedEffect),deadlineAfter(1000),cancel)
    return
  let baseline=owner.ownerRevision()
  let at=deadlineAfter(RemoteReadMillis)
  var child:PrivateWorker
  try:
    let raw=encodeNetworkRequest(command.get())
    child=spawnWorker(trustedExecutable,networkRole,home,runtime)
    child.send(raw,min(at,deadlineAfter(250)),cancel,NetworkRequestLimit)
    remote.mutation=startNetworkMutation(child,command.get(),plan,linkRevision,baseline,at)
  except WorkerError as error:
    if error.kind==workerCleanupUnknown:remote.stopRequired=true
  except CatchableError:discard
  finally:
    if child.stop().kind==workerUncertain:remote.stopRequired=true
  if not remote.mutation.active():
    result.replySent=peer.sendResponse(mutationReply(request.id,unavailable,rejectedEffect),
      deadlineAfter(1000),cancel)
    return
  remote.request=request
  remote.peer=move(peer)
  result.deferred=true

proc invalidateLocalPopup*(remote:var RemoteUiOwner) = remote.localPopup.invalidate()

proc startPopupRead*(remote:var RemoteUiOwner; peer:var UiConnection;
                     owner:var JournalOwner; request:PopupRequest; trustedExecutable,home,runtime:string;
                     cancel:cint; trustedCalix:string = ""):RemoteStart =
  # A newer month/source selection supersedes only a popup read. Never
  # cancel an event mutation, a reminder edit, or an unrelated list request.
  if request.verb in {monthOverview,refreshOverview}:
    if remote.calixPopupInFlight:
      if remote.calixWorker.stop().kind==workerUncertain:remote.stopRequired=true
      remote.calixPopupInFlight=false
      remote.calixInFlight=false
      remote.localPopup.invalidate()
      remote.peer.close()
    elif remote.popupInFlight:
      remote.read.abortRead()
      if remote.read.readResult().stopRequired:remote.stopRequired=true
      remote.popupInFlight=false
      remote.popup.invalidate()
      remote.peer.close()
  if remote.stopRequired:
    result.replySent=peer.sendResponse(encodeReply(failure(request)),deadlineAfter(1000),cancel)
    return
  if request.source==deviceLocalPopup:
    if request.verb==dayOverview:
      let reply=remote.localPopup.dayReply(request,monotonicMillis())
      result.replySent=peer.sendResponse(encodeReply(reply),deadlineAfter(1000),cancel)
      return
    if remote.active() or trustedCalix.len==0:
      result.replySent=peer.sendResponse(encodeReply(failure(request)),deadlineAfter(1000),cancel)
      return
    remote.localPopup.invalidate()
    try:
      remote.calixWorker=spawnWorker(trustedCalix,calixRole,home,runtime)
      remote.calixDeadline=deadlineAfter(7000)
      remote.calixWorker.send(popup_projection.encodeRequest(request),deadlineAfter(1000),cancel,PopupRequestLimit)
      remote.popupRequest=request
      remote.peer=move(peer)
      remote.calixPopupInFlight=true
      remote.calixInFlight=true
      result.deferred=true
    except WorkerError as error:
      if error.kind==workerCleanupUnknown:remote.stopRequired=true
      if remote.calixWorker.stop().kind==workerUncertain:remote.stopRequired=true
      result.replySent=peer.sendResponse(encodeReply(failure(request)),deadlineAfter(1000),cancel)
    except CatchableError:
      if remote.calixWorker.stop().kind==workerUncertain:remote.stopRequired=true
      result.replySent=peer.sendResponse(encodeReply(failure(request)),deadlineAfter(1000),cancel)
    return
  if request.verb==dayOverview:
    let reply=remote.popup.dayReply(request,monotonicMillis())
    result.replySent=peer.sendResponse(encodeReply(reply),deadlineAfter(1000),cancel)
    return
  if remote.active() or trustedExecutable.len==0:
    result.replySent=peer.sendResponse(encodeReply(failure(request)),deadlineAfter(1000),cancel)
    return
  var command:NetworkRequest
  try:command=networkCommand(request)
  except CatchableError:
    result.replySent=peer.sendResponse(encodeReply(failure(request)),deadlineAfter(1000),cancel)
    return
  remote.popup.invalidate()
  if not remote.read.startRead(trustedExecutable,home,runtime,command,deadlineAfter(RemoteReadMillis),cancel):
    if remote.read.readResult().stopRequired:remote.stopRequired=true
    result.replySent=peer.sendResponse(encodeReply(failure(request)),deadlineAfter(1000),cancel)
    return
  remote.popupRequest=request
  remote.popupInFlight=true
  remote.peer=move(peer)
  result.deferred=true

proc startRemoteRead*(remote:var RemoteUiOwner; peer:var UiConnection;
                      request:ViewRequest; trustedExecutable,home,runtime:string;
                      cancel:cint):RemoteStart =
  ## The caller transfers the exact accepted peer only on successful
  ## asynchronous admission; all immediate responses are sent once.
  if not remoteScope(request.scope) or request.verb notin {listView,detailView}:
    raise newException(ValueError,"not a remote read")
  if remote.active() or remote.stopRequired or trustedExecutable.len==0:
    result.replySent=peer.sendResponse(readFailure(request,(if remote.active():busy else:unavailable)),
      deadlineAfter(1000),cancel)
    return
  var command:NetworkRequest
  if request.verb==listView:
    remote.catalog.invalidate(request.scope)
    command=NetworkRequest(id:request.id,action:catalogQuery,
      accountGeneration:generation(1),kind:scopeKind(request.scope))
  else:
    let chosen=remote.catalog.detailRequest(request)
    if chosen.isNone:
      result.replySent=peer.sendResponse(readFailure(request,conflict),deadlineAfter(1000),cancel)
      return
    command=chosen.get()
  if not remote.read.startRead(trustedExecutable,home,runtime,command,deadlineAfter(RemoteReadMillis),cancel):
    let failure=remote.read.readResult()
    if failure.stopRequired:remote.stopRequired=true
    result.replySent=peer.sendResponse(readFailure(request,unavailable),deadlineAfter(1000),cancel)
    return
  remote.request=request
  remote.peer=move(peer)
  result.deferred=true

proc startLinkEdit*(remote:var RemoteUiOwner; peer:var UiConnection; owner:var JournalOwner;
                    request:ViewRequest; trustedExecutable,home,runtime:string;
                    cancel:cint):RemoteStart =
  if request.verb!=linkEditView:raise newException(ValueError,"invalid linked command")
  request.validate()
  template respond(status:ReplyStatus; effect:MutationEffect) =
    result.replySent=peer.sendResponse(mutationReply(request.id,status,effect),deadlineAfter(1000),cancel)
    return
  if remote.active() or remote.stopRequired:respond(busy,rejectedEffect)
  if owner.nonRemoteCommandCommitted(request.id) or owner.operationRecord(request.id).isSome:
    respond(recoveryRequired,unknownEffect)
  var target:RemoteIdentity
  if request.scope==linkedRemindersView:
    let found=owner.resolveLinked(request.linkToken,request.linkRowRevision)
    if found.isNone:respond(conflict,rejectedEffect)
    target=found.get().identity
  else:
    let chosen=remote.catalog.selected(request.scope,request.linkToken,request.linkRowRevision)
    if chosen.isNone or not chosen.get().detailVerified:respond(conflict,rejectedEffect)
    target=chosen.get().item.identity
  if target.isDeviceLinkedIdentity:respond(conflict,rejectedEffect)
  let prior=owner.linkRecord(target)
  let expected=if prior.isSome:prior.get().revision else:revision(0)
  let prefs=request.linkPreferences
  if int64(expected)!=int64(prefs.expected):respond(conflict,rejectedEffect)
  let auth=if prior.isSome:prior.get().accountGeneration else:generation(1)
  if not prefs.desktopEnabled and not prefs.phoneEnabled:
    if prior.isNone:respond(activation.invalid,rejectedEffect)
    # Revocation must not depend on network availability.
    try:
      discard owner.editLinkCommand(request.id,target,auth,LinkPlan(kind:retireLink),
        expected,owner.ownerRevision())
    except JournalError as error:
      if error.kind in {revisionConflict,capacityReached,recoveryNeeded}:respond(conflict,rejectedEffect)
      remote.stopRequired=true
      respond(recoveryRequired,unknownEffect)
    except CatchableError:
      remote.stopRequired=true
      respond(recoveryRequired,unknownEffect)
    respond(success,committedEffect)
  if trustedExecutable.len==0 or owner.remoteBlocked(target):respond(unavailable,rejectedEffect)
  let command=NetworkRequest(id:request.id,action:itemQuery,account:string(target.account),
    accountGeneration:auth,kind:target.kind,collection:string(target.collection),
    resource:string(target.resource),uid:string(target.uid))
  if not remote.read.startRead(trustedExecutable,home,runtime,command,deadlineAfter(RemoteReadMillis),cancel):
    if remote.read.readResult().stopRequired:remote.stopRequired=true
    respond(unavailable,rejectedEffect)
  remote.linkTarget=target
  remote.linkGeneration=auth
  remote.request=request
  remote.peer=move(peer)
  result.deferred=true

proc finishLinkEdit(remote:var RemoteUiOwner; owner:var JournalOwner; reply:NetworkReply):string =
  let request=remote.request
  let prefs=request.linkPreferences
  template reject(status:ReplyStatus):untyped = mutationReply(request.id,status,rejectedEffect)
  if reply.outcome!=davSuccess or reply.items.len!=1:return reject(statusFor(reply.outcome))
  let item=reply.items[0]
  if string(nonRecurringOccurrence(item.identity))!=string(nonRecurringOccurrence(remote.linkTarget)):
    return reject(conflict)
  if request.scope!=linkedRemindersView:
    let chosen=remote.catalog.selected(request.scope,request.linkToken,request.linkRowRevision)
    if chosen.isNone or int64(makeEntry(item,request.scope,chosen.get().collectionName).row.revision)!=
        int64(request.linkRowRevision):return reject(conflict)
  let prior=owner.linkRecord(remote.linkTarget)
  let expected=if prior.isSome:prior.get().revision else:revision(0)
  if int64(expected)!=int64(prefs.expected):return reject(conflict)
  var plan:LinkPlan
  try:
    plan=itemConsentPlan(item,prefs,prior,getTime().toUnix())
  except CatchableError:return reject(activation.invalid)
  try:
    discard owner.editLinkCommand(request.id,remote.linkTarget,remote.linkGeneration,
      plan,expected,owner.ownerRevision())
    return mutationReply(request.id,success,committedEffect)
  except JournalError as error:
    if error.kind in {revisionConflict,capacityReached,recoveryNeeded}:return reject(conflict)
    remote.stopRequired=true
  except CatchableError:remote.stopRequired=true
  mutationReply(request.id,recoveryRequired,unknownEffect)

proc advanceCalixPopup(remote:var RemoteUiOwner; owner:var JournalOwner; cancel:cint):bool =
  let request=remote.popupRequest
  var reply=failure(request)
  try:
    let raw=remote.calixWorker.receiveStep(remote.calixDeadline,CalixPopupLimit)
    if raw.isNone:return false
    var projected=decodeCalixMonth(raw.get(),request)
    if projected.completeness in {completeRange,partialRange,truncatedRange}:
      let tasks=projectLocalMonth(owner,request,tasksOnly=true)
      for row in tasks.rows:
        if projected.rows.len>=MaxRows:
          projected.completeness=truncatedRange
          break
        projected.rows.add(row)
      if tasks.completeness==truncatedRange:projected.completeness=truncatedRange
      elif tasks.completeness==partialRange and projected.completeness==completeRange:
        projected.completeness=partialRange
      reply=remote.localPopup.publishRows(request,projected.rows,projected.completeness,
        "calix-local",monotonicMillis(),getTime().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'"))
  except CatchableError:remote.localPopup.invalidate()
  if remote.calixWorker.stop().kind==workerUncertain:
    remote.stopRequired=true
    remote.localPopup.invalidate()
    reply=failure(request)
  remote.calixPopupInFlight=false
  remote.calixInFlight=false
  discard remote.peer.sendResponse(encodeReply(reply),deadlineAfter(1000),cancel)
  remote.peer.close()
  true

proc advanceRemote*(remote:var RemoteUiOwner; owner:var JournalOwner; cancel:cint):bool =
  ## A single bounded worker response turn. The durable owner settles
  ## mutations before replying, and the same peer is never reused.
  if remote.calixPopupInFlight:return remote.advanceCalixPopup(owner,cancel)
  if remote.calixInFlight:return remote.advanceCalix(owner,cancel)
  if remote.mutation.active():
    if not remote.mutation.advanceMutation(owner,cancel):return false
    let outcome=remote.mutation.mutationResult()
    if outcome.stopRequired:remote.stopRequired=true
    var response:string
    if outcome.phase.isSome:
      response=phaseReply(remote.request.id,outcome.phase.get())
    elif outcome.stopRequired:
      response=mutationReply(remote.request.id,recoveryRequired,unknownEffect)
    else:
      let status=if outcome.preflightOutcome.isSome:statusFor(outcome.preflightOutcome.get())
        elif outcome.diagnostic==admissionFailed:conflict else:unavailable
      response=mutationReply(remote.request.id,status,rejectedEffect)
    remote.popup.invalidate()
    # Both task views can contain the changed identity. Require a fresh
    # list/detail before another edit, including after any rejection.
    for scope in [eventsView,pendingTasksView,allTasksView]:
      if scopeKind(scope)==scopeKind(remote.request.scope):remote.catalog.invalidate(scope)
    discard remote.peer.sendResponse(response,deadlineAfter(1000),cancel)
    remote.peer.close()
    return true
  if not remote.read.active():return false
  if not remote.read.advanceRead():return false
  let outcome=remote.read.readResult()
  if outcome.stopRequired:remote.stopRequired=true
  var response:string
  if remote.popupInFlight:
    remote.popupInFlight=false
    let request=remote.popupRequest
    var reply=failure(request)
    try:
      if not outcome.stopRequired and outcome.reply.isSome:
        reply=remote.popup.publish(request,outcome.reply.get(),monotonicMillis(),
          getTime().utc.format("yyyy-MM-dd'T'HH:mm:ss'Z'"))
      response=encodeReply(reply)
    except CatchableError:
      remote.popup.invalidate()
      response=encodeReply(failure(request))
    discard remote.peer.sendResponse(response,deadlineAfter(1000),cancel)
    remote.peer.close()
    return true
  if remote.request.verb==linkEditView:
    try:
      response=if outcome.reply.isSome:remote.finishLinkEdit(owner,outcome.reply.get())
        else:mutationReply(remote.request.id,unavailable,rejectedEffect)
    except CatchableError:
      remote.stopRequired=true
      response=mutationReply(remote.request.id,recoveryRequired,unknownEffect)
    discard remote.peer.sendResponse(response,deadlineAfter(1000),cancel)
    remote.peer.close()
    return true
  try:
    if outcome.reply.isSome:
      response=if remote.request.verb==listView:
        remote.catalog.projectCatalog(remote.request,outcome.reply.get())
        else:
          let reply=outcome.reply.get()
          let prior=if reply.items.len==1:owner.linkRecord(reply.items[0].identity) else:none(LinkRecord)
          remote.catalog.projectDetail(remote.request,reply,prior)
    else:
      remote.catalog.invalidate(remote.request.scope)
      response=readFailure(remote.request,(if outcome.state==readTimedOut:activation.deadline else:unavailable))
  except CatchableError:
    remote.catalog.invalidate(remote.request.scope)
    response=readFailure(remote.request,protocolError)
  discard remote.peer.sendResponse(response,deadlineAfter(1000),cancel)
  remote.peer.close()
  true
