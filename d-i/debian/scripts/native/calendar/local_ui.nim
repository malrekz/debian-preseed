## Local reminder UI projection and command handler. Only the single durable
## state owner may instantiate this catalog. No network, GTK or credentials.
## Stable row tokens are store-bound projections, not paths or authority.
import std/[algorithm,options,tables]
import "../labwc-appearance/sha256_identity"
import ./[identity,activation,presentation,ui_contract,journal,journal_store,
          local_runtime,local_time,local_link_schedule,linked_schedule]

type
  LocalUiCatalog* = object
    tokens:Table[string,LocalReminderId]
    store:OperationId
  UiDispatchResult* = object
    response*:string
    stopRequired*:bool

proc rowFor(store:OperationId; item:LocalViewRecord):ViewRow =
  let record = item.record
  let token = sha256Hex("calendar-local-view:1:" & string(store) & ":" & string(record.id))[0..<32]
  let lifecycle = if record.archived:archivedRow elif record.reviewRequired:recoveryRow else:
    case record.lifecycle
    of scheduled:currentRow
    of paused:pausedRow
    of completed:completedRow
    of delivered:deliveredRow
    of expired:expiredRow
    of cancelled:cancelledRow
  ViewRow(token:rowToken(token),kind:reminderRow,revision:record.revision,
    title:record.draft.title,subtitle:civilText(record.current.civil) & "  " &
      record.draft.timezone & "  ·  " & RecurrenceNames[record.draft.recurrence],
    state:lifecycle,editable:item.editable)

proc matchesLocalFilter*(item:LocalViewRecord; filter:LocalFilter; now:int64):bool =
  let record=item.record
  if record.archived:return filter==archivedLocal
  case filter
  of allLocal:true
  of upcomingLocal,overdueLocal:
    # Filter by the actual due instant, not lead time,
    # displayed date, or global pause. Uncertain items are reviewed separately.
    if now notin 0'i64..MaxEpoch:raise newException(ValueError,"missing local view clock")
    record.lifecycle==scheduled and not record.reviewRequired and
      (if filter==upcomingLocal:record.current.epoch>now else:record.current.epoch<=now)
  of pausedLocal:record.lifecycle==paused and not record.reviewRequired
  of finishedLocal:record.lifecycle in {completed,delivered,expired,cancelled} and not record.reviewRequired
  of reviewLocal:record.reviewRequired
  of archiveExpiredLocal,archivePausedLocal:true # Already preselected by durable owner.
  of archivedLocal:false

proc mutation(id:OperationId; status:ReplyStatus; effect:MutationEffect):string =
  encodeMutation(MutationReply(requestId:id,status:status,effect:effect))

proc unavailableReply*(request:ViewRequest):string =
  case request.verb
  of listView:encodeList(ListReply(requestId:request.id,status:unavailable))
  of detailView:encodeDetail(DetailReply(id:request.id,status:unavailable))
  of editMetadataView,localChangeView,localPauseView,localCreateView,localEditFormView,localBulkView,remoteChangeView,remoteCreateView,linkEditView:mutation(request.id,unavailable,rejectedEffect)
  of recoverView:mutation(request.operation,recoveryRequired,unknownEffect)

proc resolveToken(catalog:LocalUiCatalog; token:RowToken):Option[LocalReminderId] =
  let raw = string(token)
  if catalog.tokens.hasKey(raw):some(catalog.tokens[raw])
  else:none(LocalReminderId)

proc handleLocalUi*(catalog:var LocalUiCatalog; owner:var JournalOwner;
                    index:var LocalIndex; request:ViewRequest; now:int64 = -1):UiDispatchResult =
  validate(request)
  if request.scope!=localRemindersView:
    result.response=unavailableReply(request)
    return
  var committed = false
  try:
    case request.verb
    of listView:
      if request.listFilter in {upcomingLocal,overdueLocal,archiveExpiredLocal} and now notin 0'i64..MaxEpoch:
        result.response=unavailableReply(request)
        return
      let bulk=request.listFilter.bulkAction()
      var snapshot=if bulk.isSome:owner.localBulkPreview(bulk.get(),now) else:owner.localViews()
      var fresh=LocalUiCatalog(store:snapshot.store)
      var rows:seq[ViewRow]
      # Order by resolved current due instant across zones, not display text.
      snapshot.records.sort(proc(a,b:LocalViewRecord):int =
        result=cmp(a.record.current.epoch,b.record.current.epoch)
        if result==0:result=cmp(string(a.record.id),string(b.record.id)))
      for item in snapshot.records:
        if not matchesLocalFilter(item,request.listFilter,now):continue
        let row = rowFor(snapshot.store,item)
        let token = string(row.token)
        if fresh.tokens.hasKey(token):fail(badJournal)
        fresh.tokens[token]=item.record.id
        rows.add(row)
      result.response=encodeList(ListReply(requestId:request.id,status:success,rows:rows,
        control:some(snapshot.control),bulk:snapshot.bulk))
      catalog=move(fresh)
    of detailView:
      let id = catalog.resolveToken(request.detailToken)
      if id.isNone:
        result.response=encodeDetail(DetailReply(id:request.id,status:conflict))
        return
      let item = owner.localView(id.get())
      if item.isNone or int64(item.get().record.revision)!=int64(request.detailRevision):
        result.response=encodeDetail(DetailReply(id:request.id,status:conflict))
        return
      let record = item.get().record
      let row = rowFor(catalog.store,item.get())
      if string(row.token)!=string(request.detailToken):fail(badJournal)
      result.response=encodeDetail(DetailReply(id:request.id,status:success,
        detail:some(DetailProjection(row:row,description:record.draft.body,
          localForm:some(formForRecord(record))))))
    of editMetadataView:
      let id = catalog.resolveToken(request.editToken)
      if id.isNone:
        # A previous invocation may have committed before the service
        # restarted. Never label that operation a rejected fresh request.
        result.response=if owner.localCommandCommitted(request.id):
          mutation(request.id,recoveryRequired,unknownEffect)
          else:mutation(request.id,conflict,rejectedEffect)
        return
      if request.title.len>512 or request.description.len>8192:
        result.response=mutation(request.id,activation.invalid,rejectedEffect)
        return
      let changed=owner.editLocalMetadata(request.id,id.get(),request.editRevision,
        owner.ownerRevision(),request.title,request.description)
      committed=true
      result.response=mutation(request.id,success,committedEffect)
      if changed:index.refresh(owner,id.get())
    of localChangeView:
      let id=catalog.resolveToken(request.changeToken)
      if id.isNone:
        result.response=if owner.localCommandCommitted(request.id):
          mutation(request.id,recoveryRequired,unknownEffect)
          else:mutation(request.id,conflict,rejectedEffect)
        return
      let action=case request.change
        of pauseItem:pauseReminder
        of resumeItem:resumeReminder
        of completeItem:completeReminder
        of cancelItem:cancelReminder
      let changed=owner.changeLocalCommand(request.id,id.get(),action,
        request.changeRevision,owner.ownerRevision())
      committed=true
      result.response=mutation(request.id,success,committedEffect)
      if changed:index.refresh(owner,id.get())
    of localPauseView:
      let prior=owner.localPause()
      let changed=owner.setLocalPauseCommand(request.id,request.pauseValue,
        request.controlRevision,owner.ownerRevision())
      committed=true
      result.response=mutation(request.id,success,committedEffect)
      if changed and prior.globalPaused!=owner.localPause().globalPaused:index.rebuild(owner)
    of localCreateView:
      let creation=owner.createLocalCommand(request.id,request.form,owner.ownerRevision())
      committed=true
      result.response=mutation(request.id,success,committedEffect)
      if creation.created:index.refresh(owner,creation.id)
    of localEditFormView:
      let id=catalog.resolveToken(request.formToken)
      if id.isNone:
        result.response=if owner.localCommandCommitted(request.id):
          mutation(request.id,recoveryRequired,unknownEffect)
          else:mutation(request.id,conflict,rejectedEffect)
        return
      let changed=owner.editLocalFormCommand(request.id,id.get(),request.formRevision,
        owner.ownerRevision(),request.form,request.reschedule,now)
      committed=true
      result.response=mutation(request.id,success,committedEffect)
      if changed:index.refresh(owner,id.get())
    of localBulkView:
      let changed=owner.archiveLocalBulk(request.id,request.bulk,owner.ownerRevision(),now)
      committed=true
      result.response=mutation(request.id,success,committedEffect)
      for id in changed:index.refresh(owner,id)
    of remoteChangeView,remoteCreateView,linkEditView:
      result.response=unavailableReply(request)
    of recoverView:
      result.response=if owner.localCommandCommitted(request.operation):mutation(request.operation,success,committedEffect)
                      else:mutation(request.operation,recoveryRequired,unknownEffect)
  except JournalError as error:
    if committed:
      result.stopRequired=true
      result.response=mutation(request.id,success,committedEffect)
    elif request.verb in {editMetadataView,localChangeView,localPauseView,localCreateView,localEditFormView,localBulkView,remoteChangeView,remoteCreateView,linkEditView} and error.kind in {revisionConflict,capacityReached,invalidLocalForm}:
      result.response=mutation(request.id,
        (if error.kind==revisionConflict:conflict elif error.kind==invalidLocalForm:activation.invalid else:busy),rejectedEffect)
    else:
      result.stopRequired=true
      result.response=case request.verb
        of editMetadataView,localChangeView,localPauseView,localCreateView,localEditFormView,localBulkView,remoteChangeView,remoteCreateView,linkEditView:mutation(request.id,recoveryRequired,unknownEffect)
        of recoverView:mutation(request.operation,recoveryRequired,unknownEffect)
        else:unavailableReply(request)
  except CatchableError:
    # A descriptor publication or post-commit index update can fail.
    # Do not advertise a definitive rejection if the outcome is uncertain.
    result.stopRequired=true
    result.response=case request.verb
      of editMetadataView,localChangeView,localPauseView,localCreateView,localEditFormView,localBulkView,remoteChangeView,remoteCreateView,linkEditView:
        if committed:mutation(request.id,success,committedEffect)
        else:mutation(request.id,recoveryRequired,unknownEffect)
      of recoverView:mutation(request.operation,recoveryRequired,unknownEffect)
      else:unavailableReply(request)

proc linkedRow*(record:LinkRecord):ViewRow =
  let key=sha256Hex("calendar-linked-view:1:" & string(nonRecurringOccurrence(record.identity)))[0..<32]
  let desktop=record.settings.desktop
  let phone=record.settings.phone
  let label=if record.settings.displayLabel.len>0:record.settings.displayLabel
    elif record.identity.kind==eventKind:"Linked event" else:"Linked task"
  let enabled=(desktop.enabled and desktop.consentAfter>0) or (phone.enabled and phone.consentAfter>0)
  ViewRow(token:rowToken(key),kind:reminderRow,revision:record.revision,title:label,
    subtitle:(if record.identity.isCalixIdentity:"Calix · Local event · " elif record.identity.isLocalCalendarIdentity:"Local task · " else:"Fruux · ") &
      (if desktop.enabled:"Desktop: " & $desktop.leadMinutes & " min" else:"Desktop: off") &
      " · " & (if phone.enabled:"Phone: " & $phone.leadMinutes & " min" else:"Phone: off"),
    state:(if record.retired:cancelledRow elif enabled:currentRow else:pausedRow),editable:true)

proc resolveLinked*(owner:var JournalOwner; token:RowToken; expected:Revision):Option[LinkRecord] =
  for record in owner.linkedRecords():
    if string(linkedRow(record).token)==string(token) and
        int64(record.revision)==int64(expected):return some(record)

proc handleLinkedUi*(owner:var JournalOwner; request:ViewRequest):UiDispatchResult =
  validate(request)
  if request.scope!=linkedRemindersView:raise newException(ValueError,"invalid linked view")
  try:
    case request.verb
    of listView:
      var rows:seq[ViewRow]
      for record in owner.linkedRecords():rows.add(linkedRow(record))
      result.response=encodeList(ListReply(requestId:request.id,status:success,rows:rows,
        control:some(owner.phonePause())))
    of detailView:
      let record=owner.resolveLinked(request.detailToken,request.detailRevision)
      if record.isNone:
        result.response=encodeDetail(DetailReply(id:request.id,status:conflict))
      else:
        let local=record.get().identity.isLocalCalendarIdentity
        let live=if local:owner.localLinkedItem(record.get().identity) else:none(LocalCalendarRecord)
        let description=if record.get().identity.isCalixIdentity:
          "Native reminder linked to a local Calix event. Delivery requires a fresh matching event revision. Calix does not send these reminders."
          elif not local:
          "Last reviewed item label. A fresh calendar resource is required before delivery or new consent."
          elif live.isNone:"Local item completed or removed. Delivery has been retired."
          elif record.get().retired:"Local calendar reminder is retired. Review timing and enable channels to authorize delivery again."
          else:"Device-local item. New reminder consent uses the event or task start (task due when no start date). Existing due-based consent is preserved until re-saved. DATE values use midnight in the selected timezone. No Fruux connection is needed."
        let form=if not local or (live.isSome and localLinkAnchor(live.get().form,live.get().kind).len>0):
          some(preferences(record)) else:none(LinkPreferences)
        result.response=encodeDetail(DetailReply(id:request.id,status:success,
          detail:some(DetailProjection(row:linkedRow(record.get()),description:description,linkedForm:form))))
    of localPauseView:
      discard owner.setPhonePauseCommand(request.id,request.pauseValue,
        request.controlRevision,owner.ownerRevision())
      result.response=mutation(request.id,success,committedEffect)
    of recoverView:
      result.response=if owner.linkedCommandCommitted(request.operation):
        mutation(request.operation,success,committedEffect)
        else:mutation(request.operation,recoveryRequired,unknownEffect)
    else:result.response=unavailableReply(request)
  except JournalError as error:
    if request.verb==localPauseView and error.kind in {revisionConflict,capacityReached}:
      result.response=mutation(request.id,(if error.kind==revisionConflict:conflict else:busy),rejectedEffect)
    else:
      result.stopRequired=true
      result.response=if request.verb==localPauseView:mutation(request.id,recoveryRequired,unknownEffect)
        else:unavailableReply(request)
  except CatchableError:
    result.stopRequired=true
    result.response=if request.verb==localPauseView:mutation(request.id,recoveryRequired,unknownEffect)
      else:unavailableReply(request)

# Device-local calendars have a distinct collection and receipt namespace.
# Requests never enter the network worker or the standalone reminder index.
proc calendarDateLabel(value:string):string =
  if value.len==0:return "Undated"
  result=value[0..<4] & "-" & value[4..<6] & "-" & value[6..<8]
  if value.len==16:result.add("  " & value[9..<11] & ":" & value[11..<13] & " UTC")

proc calendarRow(record:LocalCalendarRecord):ViewRow =
  let date=if record.kind==taskKind and record.form.due.len>0:record.form.due else:record.form.start
  ViewRow(token:rowToken(record.token),kind:(if record.kind==eventKind:eventRow else:taskRow),
    revision:record.revision,title:record.form.summary,
    subtitle:calendarDateLabel(date) & "  ·  Local calendar",
    state:(if record.completed:completedRow else:currentRow),editable:true)

proc handleLocalLinkEdit*(owner:var JournalOwner; request:ViewRequest; now:int64):UiDispatchResult =
  validate(request)
  if request.verb!=linkEditView or (request.source!=localCalendar and request.scope!=linkedRemindersView):
    raise newException(ValueError,"invalid local link command")
  template respond(status:ReplyStatus; effect:MutationEffect) =
    result.response=mutation(request.id,status,effect)
    return
  try:
    # Lost replies are recovered by operation ID, never by creating a second
    # consent generation. The original request is not silently reapplied.
    if owner.nonRemoteCommandCommitted(request.id) or owner.operationRecord(request.id).isSome:
      respond(recoveryRequired,unknownEffect)
    var target:RemoteIdentity
    if request.scope==linkedRemindersView:
      let linked=owner.resolveLinked(request.linkToken,request.linkRowRevision)
      if linked.isNone or not linked.get().identity.isLocalCalendarIdentity:respond(conflict,rejectedEffect)
      target=linked.get().identity
    else:
      let item=owner.localCalendarRecord(string(request.linkToken))
      if item.isNone or int64(item.get().revision)!=int64(request.linkRowRevision) or
          not belongs(calendarRow(item.get()),request.scope):respond(conflict,rejectedEffect)
      target=owner.localCalendarTarget(item.get().token,item.get().kind)
    let prior=owner.linkRecord(target)
    let prefs=request.linkPreferences
    let expected=if prior.isSome:prior.get().revision else:revision(0)
    if int64(expected)!=int64(prefs.expected):respond(conflict,rejectedEffect)
    var plan:LinkPlan
    if not prefs.desktopEnabled and not prefs.phoneEnabled:
      if prior.isNone:respond(activation.invalid,rejectedEffect)
      plan=LinkPlan(kind:retireLink)
    else:
      let item=owner.localLinkedItem(target)
      if item.isNone:respond(conflict,rejectedEffect)
      if now notin 1'i64..MaxLinkEpoch:respond(unavailable,rejectedEffect)
      try:
        let epochs=localLinkEpochs(item.get().form,target.kind,prefs.timezone,now)
        var future=none(int64)
        for epoch in epochs:
          if epoch>=now:
            future=some(epoch)
            break
        if future.isNone:respond(activation.invalid,rejectedEffect)
        let observation=observeLocalSchedule(target,item.get().form,prefs.timezone,future.get())
        plan=consentPlan(observation,prefs.timezone,prior,
          LinkChannel(enabled:prefs.desktopEnabled,leadMinutes:prefs.desktopLead,repeatMinutes:prefs.desktopRepeat),
          LinkChannel(enabled:prefs.phoneEnabled,leadMinutes:prefs.phoneLead,repeatMinutes:prefs.phoneRepeat),
          prefs.sound,prefs.allowDnd,prefs.urgency,now)
      except CatchableError:respond(activation.invalid,rejectedEffect)
    discard owner.editLinkCommand(request.id,target,generation(1),plan,expected,owner.ownerRevision())
    respond(success,committedEffect)
  except JournalError as error:
    if error.kind in {revisionConflict,capacityReached,invalidLocalForm,recoveryNeeded}:
      respond((if error.kind==invalidLocalForm:activation.invalid elif error.kind==capacityReached:busy else:conflict),rejectedEffect)
    result.stopRequired=true
    respond(recoveryRequired,unknownEffect)
  except CatchableError:
    result.stopRequired=true
    respond(recoveryRequired,unknownEffect)

proc handleLocalCalendarUi*(owner:var JournalOwner; request:ViewRequest; now:int64 = -1):UiDispatchResult =
  validate(request)
  if request.source!=localCalendar:raise newException(ValueError,"invalid local calendar source")
  if request.verb==linkEditView:return owner.handleLocalLinkEdit(request,now)
  let kind=if request.scope==eventsView:eventKind else:taskKind
  let write=request.verb in {editMetadataView,remoteCreateView,remoteChangeView}
  try:
    case request.verb
    of listView:
      var rows:seq[ViewRow]
      for record in owner.localCalendarRows(kind):
        let row=calendarRow(record)
        if belongs(row,request.scope):rows.add(row)
      let collection=CollectionChoice(token:rowToken(owner.localCalendarCollection(kind)),name:(if kind==taskKind:"Local tasks" else:"Local calendar"))
      result.response=encodeList(ListReply(requestId:request.id,status:success,rows:rows,collections: @[collection]))
    of detailView:
      let record=owner.localCalendarRecord(string(request.detailToken))
      if record.isNone or record.get().kind!=kind or
          int64(record.get().revision)!=int64(request.detailRevision) or
          not belongs(calendarRow(record.get()),request.scope):
        result.response=encodeDetail(DetailReply(id:request.id,status:conflict))
      else:
        let item=record.get()
        let target=owner.localCalendarTarget(item.token,item.kind)
        let prior=owner.linkRecord(target)
        let linked=if not item.completed and localLinkAnchor(item.form,item.kind).len>0:
          some(preferences(prior)) else:none(LinkPreferences)
        result.response=encodeDetail(DetailReply(id:request.id,status:success,
          detail:some(DetailProjection(row:calendarRow(item),description:item.form.description,
            scheduleForm:some(item.form),linkedForm:linked))))
    of remoteCreateView:
      discard owner.changeLocalCalendar(request.id,kind,createLocalCalendarItem,string(request.collectionToken),
        revision(0),owner.ownerRevision(),request.remoteForm,request.creationPreferences,now)
      result.response=mutation(request.id,success,committedEffect)
    of editMetadataView:
      discard owner.changeLocalCalendar(request.id,kind,editLocalCalendarItem,string(request.editToken),
        request.editRevision,owner.ownerRevision(),request.scheduleForm.get(),now=now)
      result.response=mutation(request.id,success,committedEffect)
    of remoteChangeView:
      let action=if request.change==completeItem:completeLocalCalendarItem else:deleteLocalCalendarItem
      discard owner.changeLocalCalendar(request.id,kind,action,string(request.changeToken),
        request.changeRevision,owner.ownerRevision(),RemoteForm())
      result.response=mutation(request.id,success,committedEffect)
    of recoverView:
      result.response=if owner.localCalendarCommitted(request.operation) or owner.localLinkedCommandCommitted(request.operation):
                        mutation(request.operation,success,committedEffect)
                      else:mutation(request.operation,recoveryRequired,unknownEffect)
    else:result.response=unavailableReply(request)
  except JournalError as error:
    if write and error.kind in {revisionConflict,capacityReached,invalidLocalForm,recoveryNeeded}:
      result.response=mutation(request.id,
        (if error.kind in {revisionConflict,recoveryNeeded}:conflict elif error.kind==invalidLocalForm:activation.invalid else:busy),rejectedEffect)
    else:
      result.stopRequired=true
      result.response=if write:mutation(request.id,recoveryRequired,unknownEffect) else:unavailableReply(request)
  except CatchableError:
    result.stopRequired=true
    result.response=if write:mutation(request.id,recoveryRequired,unknownEffect) else:unavailableReply(request)
